// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Anonymous group socket. The first frame is `GroupOpen` or `GroupIdent`. No `Open`, no `Auth`.

use super::store::Store;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crate::SdkError;
use crate::gateway::{GatewayClientFrame, GatewayServerFrame, GroupHostReply};

use super::host::{b64, b64_bytes, fail};

/// Log high-water mark and logical timestamp at which uninterrupted live observation began on a
/// subscribed `GroupSocket`. Entries at `seq <= head_seq` or `appended_at_ms < since_ms` belong
/// to pre-session, offline, or post-suspend catch-up rather than live host withholding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LiveBaseline {
    pub head_seq: u64,
    pub since_ms: u64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct MemberOpMeta {
    pub live_baseline: Option<LiveBaseline>,
    pub call_elapsed_ms: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct TrackedMemberOp<'a> {
    pub op: &'a str,
    pub body: &'a [u8],
    pub now_ms: u64,
}

struct GroupSocket {
    /// QUIC connection owner; `None` when the TCP-TLS carrier won the dial.
    _transport: Option<ramflux_transport::QuicGatewayClient>,
    stream: Box<dyn ramflux_transport::GatewaySessionTransport + Send>,
    seq: u64,
    last_log_seq: Option<u64>,
    subscribed_head_seq: Option<u64>,
    live_since_ms: Option<u64>,
}

// The frame budget covers large catch-up pages. Connection liveness is separate: the QUIC
// carrier uses the gateway session's keep-alive (`SESSION_MAX_IDLE_TIMEOUT`, 20 s), so a lost
// gateway is noticed before the account command expires.
const GROUP_FRAME_TIMEOUT: Duration = Duration::from_secs(60);

async fn open(
    endpoint: &str,
    data_root: &Path,
    first: GatewayClientFrame,
    member: bool,
) -> Result<GroupSocket, SdkError> {
    super::transport_cause::phase(
        "open",
        "session.open",
        1,
        establish(connect(endpoint, data_root).await?, &first, member),
    )
    .await
}

async fn connect(endpoint: &str, data_root: &Path) -> Result<GroupSocket, SdkError> {
    super::transport_cause::phase(
        "connect",
        "session.connect",
        1,
        connect_once(endpoint, data_root),
    )
    .await
}

async fn connect_once(endpoint: &str, data_root: &Path) -> Result<GroupSocket, SdkError> {
    let record = crate::node::fetch_node_client_record(data_root, endpoint).await?;
    let profile = crate::node::NodeProfile::from_record(record, 0);
    let quic = profile
        .gateway_config(
            data_root,
            crate::gateway::GatewayQuicEndpointConfig {
                bind_addr: std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
                gateway_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 9)),
                server_name: String::new(),
                ca_cert: data_root.join("group-ca-unused.pem"),
                principal_id: String::new(),
                device_id: String::new(),
                target_delivery_id: String::new(),
                prekey_http_url: None,
            },
        )
        .await?;
    let tcp_addr = crate::node::resolve_node_addr(&profile.gateway.tcp_addr).await?;
    let target = ramflux_transport::GatewayDialTarget {
        bind_addr: quic.bind_addr,
        quic_addr: quic.gateway_addr,
        tcp_addr,
        server_name: quic.server_name,
        ca_cert: quic.ca_cert,
        handshake_timeout: GROUP_FRAME_TIMEOUT,
        session_timeout: GROUP_FRAME_TIMEOUT,
        #[cfg(all(feature = "http-connect-proxy", not(windows)))]
        http_proxy: None,
    };
    // The gateway session's `Auto` plan over the host's per-network path memory: QUIC first,
    // TCP-TLS one stagger later, first handshake wins; a carrier remembered as the only working
    // one is dialed alone. Both carriers reach the same group frame handler on the gateway.
    let monitor = crate::NetworkMonitor::for_anonymous_dials();
    let (network, plan) = monitor.auto_plan(false, std::time::Instant::now());
    let started = std::time::Instant::now();
    let dialed = match ramflux_transport::dial_gateway(target, &plan).await {
        Ok(dialed) => dialed,
        Err(error) => {
            monitor.record_dial_failure(network);
            // The discovered address did not answer; read the node's record again next time.
            crate::node::forget_node_client_record(endpoint);
            tracing::debug!(%error, "group session unreachable on every carrier");
            return Err(SdkError::from(error.into_transport_error()));
        }
    };
    monitor.record_success(network, dialed.carrier(), std::time::Instant::now());
    tracing::debug!(
        carrier = dialed.carrier().label(),
        elapsed_ms = started.elapsed().as_millis(),
        "group session carrier connected"
    );
    let (transport, stream) = dialed.into_parts();
    Ok(GroupSocket {
        _transport: transport,
        stream,
        seq: 0,
        last_log_seq: None,
        subscribed_head_seq: None,
        live_since_ms: None,
    })
}

fn parse_op_head_seq(op: &str, reply: &GroupHostReply) -> Option<u64> {
    if reply.status != "ok" {
        return None;
    }
    let bytes = reply_bytes(reply).ok()?;
    match op {
        "subscribe" | "status" => {
            let mut dec = ramflux_crypto::large_group::LgReader::new(&bytes);
            let _epoch = dec.u64().ok()?;
            dec.u64().ok()
        }
        "read" => {
            ramflux_crypto::large_group::ReadReply::decode(&bytes).ok().map(|page| page.last_seq)
        }
        "submit" => {
            let mut dec = ramflux_crypto::large_group::LgReader::new(&bytes);
            dec.u64().ok()
        }
        _ => None,
    }
}

async fn establish(
    mut socket: GroupSocket,
    first: &GatewayClientFrame,
    member: bool,
) -> Result<GroupSocket, SdkError> {
    crate::gateway::engine::write_gateway_client_frame(&mut *socket.stream, first).await?;
    let opened =
        tokio::time::timeout(std::time::Duration::from_secs(60), read_opened(&mut *socket.stream))
            .await
            .map_err(|_| fail("host_unreachable", "group open timed out"))??;
    if opened != "ok" {
        return Err(fail(status_code(&opened), opened));
    }
    if member {
        let reply = socket.call("subscribe", &[]).await?;
        if reply.status != "ok" {
            return Err(fail(status_code(&reply.status), reply.status));
        }
        let Some(head_seq) = parse_op_head_seq("subscribe", &reply) else {
            return Err(fail("bad_request", "group subscribe status"));
        };
        socket.subscribed_head_seq = Some(head_seq);
    }
    Ok(socket)
}

async fn read_opened(
    stream: &mut (dyn ramflux_transport::GatewaySessionTransport + Send),
) -> Result<String, SdkError> {
    for _ in 0..128 {
        let (frame, _bytes) =
            crate::gateway::engine::read_gateway_server_frame_bytes(&mut *stream).await?;
        match frame {
            GatewayServerFrame::GroupOpened { status } => return Ok(status),
            GatewayServerFrame::Nack { reason } | GatewayServerFrame::Close { reason } => {
                return Err(fail(status_code(&reason), reason));
            }
            _ => {}
        }
    }
    Err(fail("bad_request", "too many frames before group open"))
}

impl GroupSocket {
    async fn call(&mut self, op: &str, body: &[u8]) -> Result<GroupHostReply, SdkError> {
        super::transport_cause::phase(op, "session.exchange", 1, async {
            tokio::time::timeout(std::time::Duration::from_secs(60), self.exchange(op, body))
                .await
                .map_err(|_| fail("host_unreachable", "group operation timed out"))?
        })
        .await
    }
    async fn exchange(&mut self, op: &str, body: &[u8]) -> Result<GroupHostReply, SdkError> {
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| fail("internal", "group request sequence exhausted"))?;
        let request_id = format!("{:016x}", self.seq);
        let frame = GatewayClientFrame::Group {
            request_id: request_id.clone(),
            op: op.to_owned(),
            body: if body.is_empty() { String::new() } else { b64(body) },
        };
        crate::gateway::engine::write_gateway_client_frame(&mut *self.stream, &frame).await?;
        for _ in 0..128 {
            let (frame, _bytes) =
                crate::gateway::engine::read_gateway_server_frame_bytes(&mut *self.stream).await?;
            match frame {
                GatewayServerFrame::GroupReply { request_id: got, reply } if got == request_id => {
                    return Ok(reply);
                }
                GatewayServerFrame::GroupLogGrew { log_seq } => {
                    self.last_log_seq = Some(log_seq);
                }
                GatewayServerFrame::Nack { reason } | GatewayServerFrame::Close { reason } => {
                    return Err(fail(status_code(&reason), reason));
                }
                _ => {}
            }
        }
        Err(fail("bad_request", "too many unrelated group frames"))
    }
}

/// Deadline and connection failures. Protocol, verify, and storage errors are not included.
/// `Io` stays out: local files use the same variant.
pub(crate) fn is_host_unreachable(error: &SdkError) -> bool {
    matches!(
        error,
        SdkError::Transport(_)
            | SdkError::NodeTimeout { .. }
            | SdkError::NodeUnreachable { .. }
            | SdkError::GatewaySessionRejected(_)
            | SdkError::GatewaySessionNotEstablished
            | SdkError::Mls { code: "host_unreachable", .. }
    )
}

pub(crate) fn unreachable_retry_s(error: &SdkError) -> Option<u64> {
    match error {
        SdkError::NodeTimeout { retry_after_ms }
        | SdkError::NodeUnreachable { retry_after_ms, .. } => Some(retry_after_ms.div_ceil(1000)),
        _ => None,
    }
}

pub(crate) fn status_code(status: &str) -> &'static str {
    match status {
        "ok" => "ok",
        "group_dissolved" => "group_dissolved",
        "authority_conflict" => "authority_conflict",
        "operation_conflict" => "operation_conflict",
        "member_leaving" => "member_leaving",
        "role_unchanged" => "role_unchanged",
        "owner_must_transfer" => "owner_must_transfer",
        "forbidden" => "forbidden",
        "limit" | "authority_limit" => "authority_limit",
        "stale" => "stale",
        "not_owner" => "not_owner",
        "member_not_found" => "member_not_found",
        "owner_device_unavailable" => "owner_device_unavailable",
        "owner_unremovable" => "owner_protected",
        "ban_capacity" => "ban_capacity",
        "bad_request" => "bad_request",
        "not_found" => "not_found",
        "pruned" => "pruned",
        "invite_invalid" => "invite_invalid",
        "join_key_stale" => "join_key_stale",
        "join_rate_limited" => "join_rate_limited",
        "already_joined" => "already_member",
        "pending_full" => "queue_full",
        "leaf_cap" => "group_full",
        "rate_limited" | "quota" | "paced" => "rate_limited",
        "unauthorized" => "unauthorized",
        _ => "internal",
    }
}

pub(crate) fn reply_bytes(reply: &GroupHostReply) -> Result<Vec<u8>, SdkError> {
    if reply.body.is_empty() { Ok(Vec::new()) } else { b64_bytes(&reply.body) }
}

type PoolKey = (std::path::PathBuf, String, [u8; 32]);
struct HeldSocket {
    socket: tokio::sync::Mutex<Option<GroupSocket>>,
    interrupt: tokio::sync::Notify,
    /// Host network generation this slot last acted on.
    net_gen: std::sync::atomic::AtomicU64,
}

/// Advances when the host reports a different default network (`NetworkMonitor`).
static NETWORK_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Minimum time between two fresh Open issuances for one group that follow a gateway rejection.
const REISSUE_AFTER_REJECTION: std::time::Duration = std::time::Duration::from_secs(180);
const REISSUE_HOUR: std::time::Duration = std::time::Duration::from_secs(3600);
/// Most reissues of one group per hour, extra included.
const REISSUE_HOUR_MAX: usize = 20;
/// A rejection wave: this many groups of one account (or all of them, if it has fewer) rejected
/// within `WAVE_WINDOW`. A gateway restart rejects every retained proof at once.
const WAVE_GROUPS: usize = 3;
const WAVE_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
const REISSUE_TABLE_MAX: usize = 4096;
pub(super) type ReissueKey = (std::path::PathBuf, String, [u8; 32]);

#[derive(Default)]
struct Reissues {
    /// Issuances within the last hour, oldest first.
    at: Vec<std::time::Instant>,
    /// The extra issuance a rejection wave allowed inside a window, at most one per hour.
    extra: Option<std::time::Instant>,
}

static REISSUED: std::sync::Mutex<std::collections::BTreeMap<ReissueKey, Reissues>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());
static REJECTED: std::sync::Mutex<std::collections::BTreeMap<ReissueKey, std::time::Instant>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// Records a gateway rejection of a retained proof and tells whether it is part of a wave.
fn note_rejection(key: &ReissueKey, groups: usize) -> bool {
    let mut table = REJECTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = std::time::Instant::now();
    table.retain(|_, at| now.saturating_duration_since(*at) < WAVE_WINDOW);
    if table.len() < REISSUE_TABLE_MAX || table.contains_key(key) {
        table.insert(key.clone(), now);
    }
    let same =
        table.keys().filter(|(root, account, _)| *root == key.0 && *account == key.1).count();
    same >= WAVE_GROUPS.min(groups).max(1)
}

/// The host reported another network: every held group proof is dropped at its next use, so the
/// new path carries a fresh, unlinkable Open token (one Open per group per switch).
pub(crate) fn note_network_change() {
    NETWORK_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

/// Background turns do not reconnect for a group whose Open bucket just refused issuance.
const EXHAUSTED_BACKOFF: std::time::Duration = std::time::Duration::from_secs(60);
static EXHAUSTED: std::sync::Mutex<std::collections::BTreeMap<ReissueKey, std::time::Instant>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

fn wait_if_exhausted(key: &ReissueKey) -> Result<(), SdkError> {
    let mut table = EXHAUSTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = std::time::Instant::now();
    table.retain(|_, at| now.saturating_duration_since(*at) < EXHAUSTED_BACKOFF);
    match table.get(key) {
        Some(at) => {
            let wait = EXHAUSTED_BACKOFF.saturating_sub(now.saturating_duration_since(*at));
            Err(fail("rate_limited", format!("open:{}", wait.as_secs().max(1))))
        }
        None => Ok(()),
    }
}

fn note_exhausted(key: ReissueKey) {
    let mut table = EXHAUSTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if table.len() < REISSUE_TABLE_MAX {
        table.insert(key, std::time::Instant::now());
    }
}

/// One fresh issuance after a rejection per 3 minutes, at most 20 per hour; plus one extra per
/// hour when the rejection is part of a wave (a gateway restart), so that a second restart or an
/// eviction right after the first does not leave a legitimate send refused for 3 minutes. A
/// refusal keeps the stored proof.
fn allow_reissue(key: &ReissueKey, wave: bool) -> Result<(), SdkError> {
    let mut table = REISSUED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = std::time::Instant::now();
    let refuse =
        |wait: std::time::Duration| fail("rate_limited", format!("open:{}", wait.as_secs().max(1)));
    if table.len() >= REISSUE_TABLE_MAX && !table.contains_key(key) {
        table.retain(|_, held| {
            held.at.last().is_some_and(|at| now.saturating_duration_since(*at) < REISSUE_HOUR)
        });
        if table.len() >= REISSUE_TABLE_MAX {
            return Err(fail("rate_limited", "open"));
        }
    }
    let held = table.entry(key.clone()).or_default();
    held.at.retain(|at| now.saturating_duration_since(*at) < REISSUE_HOUR);
    if held.extra.is_some_and(|at| now.saturating_duration_since(at) >= REISSUE_HOUR) {
        held.extra = None;
    }
    if held.at.len() >= REISSUE_HOUR_MAX {
        let oldest = held.at.first().copied().unwrap_or(now);
        return Err(refuse(REISSUE_HOUR.saturating_sub(now.saturating_duration_since(oldest))));
    }
    if let Some(last) = held.at.last().copied() {
        let since = now.saturating_duration_since(last);
        if since < REISSUE_AFTER_REJECTION {
            if wave && held.extra.is_none() {
                held.extra = Some(now);
            } else {
                return Err(refuse(REISSUE_AFTER_REJECTION.saturating_sub(since)));
            }
        }
    }
    held.at.push(now);
    Ok(())
}

impl HeldSocket {
    async fn acquire(&self) -> tokio::sync::MutexGuard<'_, Option<GroupSocket>> {
        let acquire = self.socket.lock();
        tokio::pin!(acquire);
        std::future::poll_fn(|cx| {
            let result = std::future::Future::poll(acquire.as_mut(), cx);
            // Queue for the fair mutex BEFORE interrupting its idle reader. Otherwise
            // the reader could consume the notification and reacquire before we queue.
            if result.is_pending() {
                self.interrupt.notify_one();
            }
            result
        })
        .await
    }
}

type SocketSlot = Arc<HeldSocket>;
static HELD: tokio::sync::Mutex<std::collections::BTreeMap<PoolKey, SocketSlot>> =
    tokio::sync::Mutex::const_new(std::collections::BTreeMap::new());

#[derive(Clone, Copy)]
pub(crate) struct MemberContext<'a> {
    pub root: &'a Path,
    pub store: &'a Store,
}

/// Serializes one account/group socket without holding the pool lock during network I/O.
pub(crate) async fn member_op<F, Fut>(
    endpoint: &str,
    context: MemberContext<'_>,
    group_id: [u8; 32],
    op: &str,
    body: &[u8],
    open_frame: F,
) -> Result<GroupHostReply, SdkError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<GatewayClientFrame, SdkError>>,
{
    Ok(member_op_inner(
        endpoint,
        context,
        group_id,
        MemberCall { op, body, now_ms: None },
        open_frame,
    )
    .await?
    .0)
}

pub(crate) async fn member_op_tracked<F, Fut>(
    endpoint: &str,
    context: MemberContext<'_>,
    group_id: [u8; 32],
    request: TrackedMemberOp<'_>,
    open_frame: F,
) -> Result<(GroupHostReply, MemberOpMeta), SdkError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<GatewayClientFrame, SdkError>>,
{
    let call = MemberCall { op: request.op, body: request.body, now_ms: Some(request.now_ms) };
    member_op_inner(endpoint, context, group_id, call, open_frame).await
}

#[derive(Clone, Copy)]
struct MemberCall<'a> {
    op: &'a str,
    body: &'a [u8],
    now_ms: Option<u64>,
}

async fn member_op_inner<F, Fut>(
    endpoint: &str,
    context: MemberContext<'_>,
    group_id: [u8; 32],
    call: MemberCall<'_>,
    open_frame: F,
) -> Result<(GroupHostReply, MemberOpMeta), SdkError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<GatewayClientFrame, SdkError>>,
{
    let MemberCall { op, body, now_ms } = call;
    let MemberContext { root: data_root, store: owner } = context;
    let key = (data_root.to_path_buf(), owner.session_owner()?.to_owned(), group_id);
    let slot = HELD
        .lock()
        .await
        .entry(key)
        .or_insert_with(|| {
            Arc::new(HeldSocket {
                socket: tokio::sync::Mutex::new(None),
                interrupt: tokio::sync::Notify::new(),
                net_gen: std::sync::atomic::AtomicU64::new(
                    NETWORK_GEN.load(std::sync::atomic::Ordering::SeqCst),
                ),
            })
        })
        .clone();
    let paced_key = (data_root.to_path_buf(), owner.session_owner()?.to_owned(), group_id);
    // A background caller stays quiet for 30 to 60 s after the gateway's source gate refused this
    // group (cached-socket operations included); an explicit user operation is never held back.
    super::pacing::check_gateway_backoff(&paced_key)?;
    let mut socket = slot.acquire().await;
    let generation = NETWORK_GEN.load(std::sync::atomic::Ordering::SeqCst);
    if slot.net_gen.swap(generation, std::sync::atomic::Ordering::SeqCst) != generation {
        *socket = None;
        owner.forget_open_grant(&group_id)?;
    }
    if let Some(live) = socket.as_mut() {
        let prior_baseline = live
            .subscribed_head_seq
            .zip(live.live_since_ms)
            .map(|(head_seq, since_ms)| LiveBaseline { head_seq, since_ms });
        let started = std::time::Instant::now();
        tracing::debug!(op, "group cached exchange begin");
        if let Ok(reply) = live.call(op, body).await {
            let call_elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            if (live.subscribed_head_seq.is_none() || live.live_since_ms.is_none())
                && let Some(now_ms) = now_ms
            {
                if let Some(head) = parse_op_head_seq(op, &reply) {
                    live.subscribed_head_seq =
                        Some(live.subscribed_head_seq.map_or(head, |prev| prev.max(head)));
                }
                if live.subscribed_head_seq.is_some() && live.live_since_ms.is_none() {
                    live.live_since_ms = Some(now_ms);
                }
            }
            super::pacing::note_gateway_status(&paced_key, &reply.status);
            return Ok((reply, MemberOpMeta { live_baseline: prior_baseline, call_elapsed_ms }));
        }
        tracing::debug!(
            op,
            elapsed_ms = started.elapsed().as_millis(),
            "group cached exchange lost connection"
        );
        *socket = None;
    }
    let started = std::time::Instant::now();
    super::pacing::check_gateway_backoff(&paced_key)?;
    super::pacing::before_open(&slot.interrupt).await?;
    tracing::debug!("group session reopen begin");
    let mut fresh = member_socket(endpoint, data_root, owner, &group_id, open_frame).await?;
    tracing::debug!(
        elapsed_ms = started.elapsed().as_millis(),
        "group session reopened and subscribed"
    );
    let call_started = std::time::Instant::now();
    let result = fresh.call(op, body).await;
    let call_elapsed_ms = u64::try_from(call_started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if let Ok(reply) = &result {
        super::pacing::note_gateway_status(&paced_key, &reply.status);
        if let Some(head) = parse_op_head_seq(op, reply) {
            fresh.subscribed_head_seq =
                Some(fresh.subscribed_head_seq.map_or(head, |prev| prev.max(head)));
        }
        if let Some(now_ms) = now_ms
            && fresh.subscribed_head_seq.is_some()
        {
            fresh.live_since_ms = Some(now_ms);
        }
    }
    let reply = result?;
    *socket = Some(fresh);
    Ok((reply, MemberOpMeta { live_baseline: None, call_elapsed_ms }))
}

/// A transport error retains the exact proof. Only an explicit host refusal of
/// an already redeemed/retired proof permits one newly issued token.
async fn member_socket<F, Fut>(
    endpoint: &str,
    root: &Path,
    store: &Store,
    group: &[u8; 32],
    issue: F,
) -> Result<GroupSocket, SdkError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<GatewayClientFrame, SdkError>>,
{
    super::grant_forget::apply(root, store)?;
    if let Some(grant) = store.open_grant(group)? {
        let same_leaf = store.group(group)?.is_some_and(|row| row.owner_p == grant.leaf);
        if same_leaf {
            let key = (root.to_path_buf(), store.session_owner()?.to_owned(), *group);
            match open(endpoint, root, grant.frame(group), true).await {
                Ok(socket) => return Ok(socket),
                Err(SdkError::Mls { detail, .. })
                    if matches!(detail.as_str(), "token_spent" | "token_epoch_stale") =>
                {
                    let wave = note_rejection(&key, store.index_ids()?.len());
                    allow_reissue(&key, wave)?;
                }
                Err(error) => {
                    super::pacing::note_gateway_refusal(&key, &error);
                    return Err(error);
                }
            }
        }
        store.forget_open_grant(group)?;
    }
    // Do not debit the wallet before a failed connection. Once taken, the proof
    // is durable and reused even if its acknowledgement or subscription is lost.
    let exhausted = (root.to_path_buf(), store.session_owner()?.to_owned(), *group);
    wait_if_exhausted(&exhausted)?;
    let socket = connect(endpoint, root).await?;
    let first = match issue().await {
        Ok(first) => first,
        Err(error) => {
            if matches!(&error, SdkError::Mls { code: "rate_limited", detail } if detail.starts_with("open"))
            {
                note_exhausted(exhausted);
            }
            return Err(error);
        }
    };
    let result = establish(socket, &first, true).await;
    if let Err(error) = &result {
        super::pacing::note_gateway_refusal(&exhausted, error);
    }
    result
}

pub(crate) async fn ident_call(
    endpoint: &str,
    data_root: &Path,
    group_id: [u8; 32],
    op: &str,
    body: &[u8],
) -> Result<GroupHostReply, SdkError> {
    let mut socket = open(
        endpoint,
        data_root,
        GatewayClientFrame::GroupIdent { group_id: b64(&group_id) },
        false,
    )
    .await?;
    socket.call(op, body).await
}

async fn account_slots(root: &Path, account: &str) -> Vec<([u8; 32], SocketSlot)> {
    HELD.lock()
        .await
        .iter()
        .filter(|((owner, id, _), _)| owner == root && id == account)
        .map(|((_, _, group), slot)| (*group, Arc::clone(slot)))
        .collect()
}

/// Collect notices consumed by foreground exchanges without doing any idle I/O.
pub(crate) async fn notices(root: &Path, account: &str) -> Vec<[u8; 32]> {
    let mut ready = Vec::new();
    for (id, slot) in account_slots(root, account).await {
        let Ok(mut held) = slot.socket.try_lock() else { continue };
        if let Some(socket) = held.as_mut()
            && socket.last_log_seq.take().is_some()
        {
            ready.push(id);
        }
    }
    ready
}

/// Wait on the existing transports. Dropping these futures releases every socket
/// lock; the transport itself retains partial frames and their read deadlines.
pub(crate) async fn wait_for_notice(root: &Path, account: &str) -> [u8; 32] {
    let slots = account_slots(root, account).await;
    let mut readers: Vec<_> =
        slots.iter().map(|(id, slot)| Box::pin(wait_on_socket(*id, slot))).collect();
    std::future::poll_fn(|cx| {
        for reader in &mut readers {
            if let std::task::Poll::Ready(id) = std::future::Future::poll(reader.as_mut(), cx) {
                return std::task::Poll::Ready(id);
            }
        }
        std::task::Poll::Pending
    })
    .await
}

async fn wait_on_socket(id: [u8; 32], slot: &HeldSocket) -> [u8; 32] {
    loop {
        let mut held = slot.socket.lock().await;
        let Some(socket) = held.as_mut() else {
            // Reconnection belongs to the next scheduled turn, not an idle spin.
            drop(held);
            return std::future::pending().await;
        };
        if socket.last_log_seq.is_some() {
            return id;
        }
        let incoming = tokio::select! {
            biased;
            () = slot.interrupt.notified() => continue,
            incoming = socket.stream.recv_idle_frame() => incoming,
        };
        match incoming
            .map_err(SdkError::from)
            .and_then(crate::gateway::engine::decode_gateway_server_frame_bytes)
        {
            Ok((GatewayServerFrame::GroupLogGrew { log_seq }, _)) => {
                socket.last_log_seq = Some(log_seq);
                return id;
            }
            Ok((GatewayServerFrame::Close { .. } | GatewayServerFrame::Nack { .. }, _))
            | Err(_) => {
                tracing::debug!("group idle connection lost; scheduling resubscription");
                *held = None;
                return id;
            }
            _ => {}
        }
    }
}

pub(super) async fn held_groups(root: &Path, account: &str) -> Vec<[u8; 32]> {
    HELD.lock()
        .await
        .keys()
        .filter(|(owner, id, _)| owner == root && id == account)
        .map(|(_, _, group)| *group)
        .collect()
}

/// Reset live-withholding baselines after an OS suspend/freeze so post-wake catch-up never blames
/// local process suspension on the group host.
pub(super) async fn mark_resumed(root: &Path, account: &str) {
    for (_, slot) in account_slots(root, account).await {
        let mut held = slot.acquire().await;
        if let Some(socket) = held.as_mut() {
            socket.subscribed_head_seq = None;
            socket.live_since_ms = None;
        }
    }
}

pub(crate) async fn close(root: &Path, account: &str) {
    let sockets = {
        let mut held = HELD.lock().await;
        let keys: Vec<_> =
            held.keys().filter(|(owner, id, _)| owner == root && id == account).cloned().collect();
        keys.into_iter().filter_map(|key| held.remove(&key)).collect::<Vec<_>>()
    };
    for socket in sockets {
        socket.acquire().await.take();
    }
}

/// A departed leaf must close its transport and discard its local bearer proof.
pub(super) async fn close_departed(root: &Path, store: &Store) -> Result<(), SdkError> {
    let account = store.session_owner()?;
    for (group, _) in account_slots(root, account).await {
        if store
            .group(&group)?
            .is_some_and(|row| !row.member || row.removed || row.dissolved_seq.is_some())
        {
            let key = (root.to_path_buf(), account.to_owned(), group);
            let slot = HELD.lock().await.remove(&key);
            if let Some(slot) = slot {
                slot.acquire().await.take();
                tracing::debug!(group_id = %b64(&group), "group departed socket closed");
            }
            store.forget_open_grant(&group)?;
        }
    }
    Ok(())
}

/// Discard every local bearer proof of this account (device revocation, sign-out).
pub(crate) fn forget_all_grants(store: &Store) -> Result<(), SdkError> {
    for group in store.index_ids()? {
        store.forget_open_grant(&group)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ramflux_crypto::large_group::{LgWriter, ReadReply};

    fn host_reply(status: &str, body: &[u8]) -> GroupHostReply {
        GroupHostReply {
            status: status.to_owned(),
            body: b64(body),
            epoch: None,
            floor_seq: None,
            join_pk: None,
            te: None,
            retry_at_ms: None,
        }
    }

    #[test]
    fn parse_op_head_seq_extracts_baseline_sequences_across_group_ops() {
        let mut status_body = LgWriter::default();
        status_body.u64(3).u64(42).u32(7);
        let status_bytes = status_body.finish();
        let status_reply = host_reply("ok", &status_bytes);
        assert_eq!(
            parse_op_head_seq("subscribe", &status_reply),
            Some(42),
            "subscribe status reply must expose initial log_seq baseline"
        );
        assert_eq!(
            parse_op_head_seq("status", &status_reply),
            Some(42),
            "status reply must expose current log_seq baseline"
        );

        let read_page = ReadReply {
            genesis: vec![1, 2, 3],
            te: 7,
            epoch: 3,
            last_seq: 99,
            floor_seq: 1,
            now_ms: 1_700_000_000_000,
            admin_chain: Vec::new(),
            closure: None,
            entries: Vec::new(),
        };
        let read_reply = host_reply("ok", &read_page.encode());
        assert_eq!(
            parse_op_head_seq("read", &read_reply),
            Some(99),
            "read reply must expose last_seq baseline"
        );

        let mut submit_body = LgWriter::default();
        submit_body.u64(105).u64(1_700_000_005_000).fixed(&[8_u8; 32]).fixed(&[9_u8; 64]).var(&[]);
        let submit_reply = host_reply("ok", &submit_body.finish());
        assert_eq!(
            parse_op_head_seq("submit", &submit_reply),
            Some(105),
            "submit receipt must expose appended log_seq baseline"
        );

        let refused = host_reply("rate_limited", &status_bytes);
        assert_eq!(
            parse_op_head_seq("subscribe", &refused),
            None,
            "non-ok reply status must never seed a live baseline"
        );
    }
}

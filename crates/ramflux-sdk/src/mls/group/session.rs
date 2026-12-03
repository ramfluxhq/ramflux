// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Anonymous group socket. The first frame is `GroupOpen` or `GroupIdent`. No `Open`, no `Auth`.

use super::store::Store;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crate::SdkError;
use crate::gateway::{GatewayClientFrame, GatewayServerFrame, GroupHostReply};

use super::host::{b64, b64_bytes, fail};

struct GroupSocket {
    _transport: ramflux_transport::QuicGatewayClient,
    stream: Box<dyn ramflux_transport::GatewaySessionTransport + Send>,
    seq: u64,
    last_log_seq: Option<u64>,
}

// The frame budget covers large catch-up pages. Connection liveness is separate:
// QUIC keep-alives must detect a lost gateway before the account command expires.
const GROUP_CONNECTION_IDLE: Duration = Duration::from_secs(3);
const GROUP_KEEP_ALIVE: Duration = Duration::from_secs(1);
const GROUP_FRAME_TIMEOUT: Duration = Duration::from_secs(60);

async fn open(
    endpoint: &str,
    data_root: &Path,
    first: GatewayClientFrame,
    member: bool,
) -> Result<GroupSocket, SdkError> {
    establish(connect(endpoint, data_root).await?, &first, member).await
}

async fn connect(endpoint: &str, data_root: &Path) -> Result<GroupSocket, SdkError> {
    let record = crate::node::fetch_client_record(endpoint).await?;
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
    let config = ramflux_transport::quic_gateway_session_client_config(
        &quic.ca_cert,
        GROUP_CONNECTION_IDLE,
        GROUP_KEEP_ALIVE,
    )?;
    let transport = ramflux_transport::QuicGatewayClient::connect_pooled(
        quic.bind_addr,
        quic.gateway_addr,
        &quic.server_name,
        config,
        GROUP_FRAME_TIMEOUT,
        GROUP_FRAME_TIMEOUT,
    )
    .await
    .map_err(group_connect_error)?;
    let stream: Box<dyn ramflux_transport::GatewaySessionTransport + Send> =
        Box::new(transport.open_bidi_stream().await?);
    Ok(GroupSocket { _transport: transport, stream, seq: 0, last_log_seq: None })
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
    }
    Ok(socket)
}

fn group_connect_error(error: ramflux_transport::QuicConnectPhase) -> SdkError {
    use ramflux_transport::{QuicConnectPhase, TransportError};
    match error {
        QuicConnectPhase::Setup(message) | QuicConnectPhase::HandshakeFailed(message) => {
            TransportError::Quic(message).into()
        }
        QuicConnectPhase::HandshakeTimeout => fail("host_unreachable", "group handshake timed out"),
        QuicConnectPhase::HandshakeSecurity(message) => TransportError::Tls(message).into(),
    }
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
        tokio::time::timeout(std::time::Duration::from_secs(60), self.exchange(op, body))
            .await
            .map_err(|_| fail("host_unreachable", "group operation timed out"))?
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
    let mut socket = slot.acquire().await;
    let generation = NETWORK_GEN.load(std::sync::atomic::Ordering::SeqCst);
    if slot.net_gen.swap(generation, std::sync::atomic::Ordering::SeqCst) != generation {
        *socket = None;
        owner.forget_open_grant(&group_id)?;
    }
    if let Some(live) = socket.as_mut() {
        let started = std::time::Instant::now();
        tracing::debug!(op, "group cached exchange begin");
        if let Ok(reply) = live.call(op, body).await {
            return Ok(reply);
        }
        tracing::debug!(
            op,
            elapsed_ms = started.elapsed().as_millis(),
            "group cached exchange lost connection"
        );
        *socket = None;
    }
    let started = std::time::Instant::now();
    let paced_key = (data_root.to_path_buf(), owner.session_owner()?.to_owned(), group_id);
    super::pacing::check_gateway_backoff(&paced_key)?;
    super::pacing::before_open(&slot.interrupt).await?;
    tracing::debug!("group session reopen begin");
    let mut fresh = member_socket(endpoint, data_root, owner, &group_id, open_frame).await?;
    tracing::debug!(
        elapsed_ms = started.elapsed().as_millis(),
        "group session reopened and subscribed"
    );
    let result = fresh.call(op, body).await;
    if result.is_ok() {
        *socket = Some(fresh);
    }
    result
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
    if take_forget_marker(root, store.session_owner()?) {
        forget_all_grants(store)?;
    }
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

fn forget_marker_path(root: &Path, account: &str) -> Result<std::path::PathBuf, SdkError> {
    crate::custody::valid_id(account)?;
    Ok(root.join("group_open_forget").join(account))
}

/// Empty, owner-only marker file: "drop every group Open proof of this account at its next use".
pub(super) fn write_forget_marker(root: &Path, account: &str) -> Result<(), SdkError> {
    let path = forget_marker_path(root, account)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?;
    Ok(())
}

/// Consumes the marker; true when it was there. Runs before any group session of the account
/// opens, so no stale proof is ever presented after a sign-out.
fn take_forget_marker(root: &Path, account: &str) -> bool {
    forget_marker_path(root, account).is_ok_and(|path| std::fs::remove_file(path).is_ok())
}

/// Discard every local bearer proof of this account (device revocation, sign-out).
pub(crate) fn forget_all_grants(store: &Store) -> Result<(), SdkError> {
    for group in store.index_ids()? {
        store.forget_open_grant(&group)?;
    }
    Ok(())
}

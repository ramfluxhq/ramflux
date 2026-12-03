// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Anonymous direct group sessions (MLS-SPEC r1.2 2.1, 5). A `member` session opens with
//! `GroupOpen` (one `open` token), an `ident` session with `GroupIdent` (one signed or
//! invite-authorised op). Neither carries an account, a device or a session id, and the device
//! authorisation of the DM frames (`mls_dm.rs`) is never called here.
//!
//! The gateway keeps only the session kind, the group, the 32 MiB upload reservation and a
//! subscription in process-local memory, plus the per-source counters of `group_gate`. Calls to
//! the router carry the kind, the group and the op body, nothing about the source. This module
//! writes no log line and no trace event: no source key, address, session id or op can reach one.
use std::time::Duration;

use ramflux_node_core::{
    GROUP_BODY_B64_MAX, GROUP_HOST_ROUTER_PATH, GatewayClientFrame as Client,
    GatewayServerFrame as Server, GroupDirectKind, GroupHostCall, GroupHostReply, UploadCap,
};
use ramflux_transport::TransportError;

use crate::group_gate::{SourceGuard, gate, now_ms};
use crate::group_grants::{Grant, TeVerdict};
use crate::session::write_gateway_frame;
use crate::state::GatewayQuicContext;

type Sink = Box<dyn ramflux_transport::GatewaySessionFrameSink + Send>;
type Source = Box<dyn ramflux_transport::GatewaySessionFrameSource + Send>;

/// A member session with no frame for this long is closed.
const MEMBER_IDLE: Duration = Duration::from_secs(300);
/// Longest wait for the group's first status when a retained grant re-attaches.
const EPOCH_WAIT: Duration = Duration::from_secs(3);
/// An ident session must send its one op within this time.
const IDENT_WAIT: Duration = Duration::from_secs(10);
/// A stalled notice writer cannot retain a subscription indefinitely.
const NOTICE_WRITE_WAIT: Duration = Duration::from_secs(5);
/// Longest echoed request id.
const REQUEST_ID_MAX: usize = 64;
/// Routes one member session may register: a device keeps one route per group and replaces it
/// (delete on an ident session, register on a member session) about once a week, so a second
/// registration is the most an honest session ever sends. Anything beyond it would only fill the
/// group's shared route table.
const ROUTES_PER_SESSION: u8 = 2;
/// Largest frame (the transport's complete-frame bound).
const FRAME_MAX: usize = ramflux_protocol::message::outer::MAX_COMPLETE_FRAME_BYTES;

/// Whether `frame` starts a group session.
pub(crate) fn starts_direct_group(frame: &Client) -> bool {
    matches!(frame, Client::GroupOpen { .. } | Client::GroupIdent { .. })
}

pub(crate) struct State {
    kind: GroupDirectKind,
    group_id: String,
    uploads: UploadCap,
    routes: u8,
    subscribed: Option<crate::group_watch::Subscription>,
}

/// Runs one group session from its first frame to its end.
///
/// # Errors
/// Only a failed write to the client.
pub(crate) async fn run(
    mut send: Sink,
    mut recv: Source,
    context: GatewayQuicContext,
    first: Client,
) -> anyhow::Result<()> {
    let source = crate::pre_auth::source_key(context.remote_addr.ip());
    let guard = match gate().begin(&source, now_ms()) {
        Ok(guard) => guard,
        Err(status) => {
            return write_gateway_frame(&mut *send, &Server::GroupOpened { status: status.into() })
                .await;
        }
    };
    if matches!(first, Client::GroupOpen { .. }) {
        return run_member(send, recv, context, first, guard, source).await;
    }
    drop(source);
    let (status, state) = authorize(&context, first).await;
    write_gateway_frame(&mut *send, &Server::GroupOpened { status }).await?;
    let Some(mut state) = state else {
        return Ok(());
    };
    serve(&mut send, &mut recv, &context, &mut state, &guard).await
}

async fn authorize(context: &GatewayQuicContext, first: Client) -> (String, Option<State>) {
    let (kind, group_id, status) = match first {
        Client::GroupOpen { group_id, open_token, nonce } => {
            let parts = (
                ramflux_node_core::group_decode_b64::<32>(&group_id),
                ramflux_node_core::group_decode_b64::<32>(&nonce),
                ramflux_node_core::group_decode_b64::<68>(&open_token),
            );
            let status = if let (Some(_), Some(nonce), Some(token)) = parts {
                let mut body = nonce.to_vec();
                body.extend_from_slice(&token);
                let body = ramflux_protocol::encode_base64url(&body);
                call(&context.router, GroupDirectKind::Member, &group_id, "open", body).await.status
            } else {
                "bad_request".to_owned()
            };
            (GroupDirectKind::Member, group_id, status)
        }
        Client::GroupIdent { group_id } => {
            let status = if ramflux_node_core::group_decode_b64::<32>(&group_id).is_some() {
                "ok"
            } else {
                "bad_request"
            };
            (GroupDirectKind::Ident, group_id, status.to_owned())
        }
        _ => return ("bad_request".to_owned(), None),
    };
    let opened = status == "ok";
    (
        status,
        opened.then_some(State {
            kind,
            group_id,
            uploads: UploadCap::default(),
            routes: 0,
            subscribed: None,
        }),
    )
}

async fn run_member(
    mut send: Sink,
    mut recv: Source,
    context: GatewayQuicContext,
    first: Client,
    guard: SourceGuard,
    source: String,
) -> anyhow::Result<()> {
    let Client::GroupOpen { group_id, nonce, open_token } = &first else {
        return Ok(());
    };
    let decoded = (
        ramflux_node_core::group_decode_b64::<32>(group_id),
        ramflux_node_core::group_decode_b64::<32>(nonce),
        ramflux_node_core::group_decode_b64::<68>(open_token),
    );
    let (Some(group), Some(nonce), Some(token)) = decoded else {
        return opened(&mut send, "bad_request").await;
    };
    let grant = match context.hub.group_grants.get(&source, &group, &nonce, &token) {
        Ok(grant) => grant,
        Err(status) => return opened(&mut send, status).await,
    };
    let (generation, mut closed) = match grant.attach() {
        Ok(attached) => attached,
        Err(status) => return opened(&mut send, status).await,
    };
    let Ok(mut state) = tokio::time::timeout(IDENT_WAIT, grant.state.lock()).await else {
        return opened(&mut send, "busy").await;
    };
    if *closed.borrow() != generation {
        return Ok(());
    }
    let mut epoch = match context.hub.group_watches.subscribe(&context.router, group_id) {
        Ok(epoch) => epoch,
        Err(status) => {
            context.hub.group_grants.detach(&grant, generation);
            return opened(&mut send, status).await;
        }
    };
    if state.is_some() {
        // A retained grant must still be valid for the group's present token epoch.
        let _ = tokio::time::timeout(EPOCH_WAIT, epoch.initial()).await;
        if matches!(
            grant.te_verdict(epoch.current_te(), tokio::time::Instant::now()),
            TeVerdict::Gone
        ) {
            context.hub.group_grants.remove(&grant);
            return opened(&mut send, "token_epoch_stale").await;
        }
    }
    if state.is_none() {
        let (status, authorized) = authorize(&context, first).await;
        // Retain the grant BEFORE writing the acknowledgement: a lost reply is
        // a continuation of this session, never another blind-token redemption.
        *state = authorized;
        if state.is_none() {
            context.hub.group_grants.detach(&grant, generation);
            return opened(&mut send, &status).await;
        }
        context.hub.group_grants.confirm(&grant).map_err(anyhow::Error::msg)?;
    }
    if let Err(error) = opened(&mut send, "ok").await {
        context.hub.group_grants.detach(&grant, generation);
        return Err(error);
    }
    let Some(state) = state.as_mut() else {
        context.hub.group_grants.detach(&grant, generation);
        return Err(anyhow::anyhow!("group grant has no authorized state"));
    };
    let mut ended = false;
    let result = tokio::select! {
        biased;
        _ = closed.changed() => Ok(()),
        () = tokio::time::sleep_until(grant.expires) => Ok(()),
        () = epoch_passed(&mut epoch, &grant) => {
            ended = true;
            Ok(())
        }
        result = serve(&mut send, &mut recv, &context, state, &guard) => result,
    };
    state.subscribed = None;
    // A reservation belongs to the transport that made it.
    state.uploads = UploadCap::default();
    if ended {
        context.hub.group_grants.remove(&grant);
    } else {
        context.hub.group_grants.detach(&grant, generation);
    }
    result
}

/// Resolves when the group's token epoch has moved past the grant's token (grace spent).
async fn epoch_passed(epoch: &mut crate::group_watch::Subscription, grant: &Grant) {
    loop {
        match grant.te_verdict(epoch.current_te(), tokio::time::Instant::now()) {
            TeVerdict::Gone => return,
            TeVerdict::Until(deadline) => {
                tokio::select! {
                    () = tokio::time::sleep_until(deadline) => {}
                    alive = epoch.changed() => if !alive { std::future::pending::<()>().await },
                }
            }
            TeVerdict::Valid => {
                if !epoch.changed().await {
                    std::future::pending::<()>().await;
                }
            }
        }
    }
}

async fn opened(send: &mut Sink, status: &str) -> anyhow::Result<()> {
    write_gateway_frame(&mut **send, &Server::GroupOpened { status: status.to_owned() }).await
}

async fn serve(
    send: &mut Sink,
    recv: &mut Source,
    context: &GatewayQuicContext,
    state: &mut State,
    guard: &SourceGuard,
) -> anyhow::Result<()> {
    let wait = match state.kind {
        GroupDirectKind::Member => MEMBER_IDLE,
        GroupDirectKind::Ident => IDENT_WAIT,
    };
    loop {
        let deadline = tokio::time::Instant::now() + wait;
        let incoming = recv.recv_frame();
        tokio::pin!(incoming);
        let bytes = loop {
            tokio::select! {
                read = tokio::time::timeout_at(deadline, &mut incoming) => match read {
                    Ok(Ok(bytes)) => break bytes,
                    _ => return Ok(()),
                },
                notice = notice(&mut state.subscribed) => {
                    let frame = Server::GroupLogGrew { log_seq: notice? };
                    tokio::time::timeout(
                        NOTICE_WRITE_WAIT, write_gateway_frame(&mut **send, &frame),
                    ).await.map_err(|_| anyhow::anyhow!("group notice write timed out"))??;
                }
            }
        };
        let Some(_request) = ramflux_node_core::begin_service_request() else {
            return Ok(());
        };
        let parsed = if bytes.len() > FRAME_MAX {
            None
        } else {
            ramflux_protocol::parse_i_json::<Client>(&bytes).ok()
        };
        let Some(Client::Group { request_id, op, body }) = parsed else {
            let reason = "group_direct_frame_invalid".to_owned();
            return write_gateway_frame(&mut **send, &Server::Nack { reason }).await;
        };
        if request_id.len() > REQUEST_ID_MAX {
            let reason = "group_direct_frame_invalid".to_owned();
            return write_gateway_frame(&mut **send, &Server::Nack { reason }).await;
        }
        let reply = answer(context, state, guard, &op, body).await;
        write_gateway_frame(&mut **send, &Server::GroupReply { request_id, reply }).await?;
        if state.kind == GroupDirectKind::Ident {
            return Ok(());
        }
    }
}

/// One frame op: the session split, the size, the per-source count, the upload reservation, then
/// the router.
async fn answer(
    context: &GatewayQuicContext,
    state: &mut State,
    guard: &SourceGuard,
    op: &str,
    body: String,
) -> GroupHostReply {
    if !ramflux_node_core::group_frame_op_allowed(state.kind, op) {
        return GroupHostReply::status("session_scope");
    }
    if body.len() > GROUP_BODY_B64_MAX {
        return GroupHostReply::status("bad_request");
    }
    if !guard.allow_op(now_ms()) {
        return GroupHostReply::status("rate_limited");
    }
    match op {
        "subscribe" => {
            let mut subscription =
                match context.hub.group_watches.subscribe(&context.router, &state.group_id) {
                    Ok(subscription) => subscription,
                    Err(status) => return GroupHostReply::status(status),
                };
            let reply = subscription.initial().await;
            if reply.status == "ok" {
                state.subscribed = Some(subscription);
            }
            reply
        }
        "blob.put" => upload(context, state, body).await,
        "route.register" => {
            if state.routes >= ROUTES_PER_SESSION {
                return GroupHostReply::status("limit");
            }
            let reply = call(&context.router, state.kind, &state.group_id, op, body).await;
            if reply.status == "ok" {
                state.routes = state.routes.saturating_add(1);
            }
            reply
        }
        _ => call(&context.router, state.kind, &state.group_id, op, body).await,
    }
}

/// Chunk 0 reserves host MLS blob bytes; subsequent chunks belong to that session upload.
async fn upload(context: &GatewayQuicContext, state: &mut State, body: String) -> GroupHostReply {
    let Some(head) = ramflux_node_core::group_decode_body(&body)
        .and_then(|bytes| ramflux_node_core::group_blob_put_head(&bytes))
    else {
        return GroupHostReply::status("bad_request");
    };
    let op = "blob.put";
    if head.idx == 0 {
        if !state.uploads.holds_bytes(&head.blob_ref, head.total_bytes)
            && !state.uploads.begin(head.blob_ref, head.total_bytes)
        {
            return GroupHostReply::status("upload_cap");
        }
    } else if !state.uploads.holds(&head.blob_ref) {
        return GroupHostReply::status("blob_bad");
    }
    let reply = call(&context.router, state.kind, &state.group_id, op, body).await;
    let complete = reply_bytes(&reply).and_then(|bytes| bytes.get(4).copied()) == Some(1);
    if reply.status != "ok" || complete {
        state.uploads.finish(&head.blob_ref);
    }
    reply
}

/// With no subscription this branch parks; cancellation preserves the latest sequence.
async fn notice(
    subscription: &mut Option<crate::group_watch::Subscription>,
) -> anyhow::Result<u64> {
    match subscription {
        Some(subscription) => subscription.notice().await,
        None => std::future::pending().await,
    }
}

pub(crate) fn reply_bytes(reply: &GroupHostReply) -> Option<Vec<u8>> {
    ramflux_protocol::decode_base64url(&reply.body).ok()
}

/// `log_seq` of a `status` reply (`epoch u64, log_seq u64, ...`).
pub(crate) fn log_seq(reply: &GroupHostReply) -> Option<u64> {
    if reply.status != "ok" {
        return None;
    }
    let bytes = reply_bytes(reply)?;
    Some(u64::from_be_bytes(bytes.get(8..16)?.try_into().ok()?))
}

pub(crate) async fn call(
    router: &crate::state::RouterMeshClient,
    session: GroupDirectKind,
    group_id: &str,
    op: &str,
    body: String,
) -> GroupHostReply {
    let call = GroupHostCall { session, group_id: group_id.to_owned(), op: op.to_owned(), body };
    match crate::router_post_json_async::<_, GroupHostReply>(router, GROUP_HOST_ROUTER_PATH, &call)
        .await
    {
        Ok(reply) => reply,
        Err(TransportError::HttpStatus { status: 503, .. }) => {
            GroupHostReply::status("unavailable")
        }
        Err(_) => GroupHostReply::status("internal"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_reply_yields_the_log_sequence_only_when_ok() {
        let mut body = vec![0_u8; 8];
        body.extend(77_u64.to_be_bytes());
        body.extend([0_u8; 20]);
        let reply = GroupHostReply::ok(&body);
        assert_eq!(log_seq(&reply), Some(77));
        assert_eq!(log_seq(&GroupHostReply::status("not_found")), None);
        assert_eq!(log_seq(&GroupHostReply::ok(&[1, 2, 3])), None);
    }

    #[test]
    fn only_the_two_opening_frames_start_a_direct_group() {
        let ident = Client::GroupIdent { group_id: String::new() };
        let op =
            Client::Group { request_id: String::new(), op: "read".into(), body: String::new() };
        assert!(starts_direct_group(&ident));
        assert!(!starts_direct_group(&op));
        assert!(!starts_direct_group(&Client::KeyPackageStatus {}));
    }
}

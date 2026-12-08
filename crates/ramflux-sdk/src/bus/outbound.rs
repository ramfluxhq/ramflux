// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One bounded outbound queue; immutable producer scopes preserve subscription generations.

use crate::{LocalBusFrame, LocalBusFrameKind, SdkError};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::mpsc;

#[path = "outbound_session.rs"]
mod session;

static NEXT_GENERATION: AtomicU64 = AtomicU64::new(0);

const GROUP_DELIVERY_KEYS: usize = 256;
type GroupDeliveries = std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<[u8; 32]>>>;

#[derive(Clone)]
struct Scope {
    account: Option<String>,
    generation: u64,
    group_journal: bool,
}

#[derive(Clone)]
enum Channel {
    Plain(mpsc::Sender<LocalBusFrame>),
    Tagged(mpsc::Sender<Message>),
}

#[derive(Clone)]
pub(crate) struct LocalBusOutbound {
    channel: Channel,
    scope: Option<Scope>,
    fences: Option<std::sync::Arc<super::app_lock_fence::Fences>>,
    access: Option<super::app_lock_fence::Token>,
    generations: bool,
    control: tokio::sync::watch::Sender<Option<Message>>,
    groups: GroupDeliveries,
    /// Session frames stay off the app-lock watch slot and off the shared frame queue.
    session: Arc<session::SessionQueue>,
}

#[derive(Clone)]
pub(crate) struct Message {
    pub frame: LocalBusFrame,
    pub generation: Option<u64>,
    pub access: Option<super::app_lock_fence::Token>,
}

impl Message {
    fn take_frame(mut self) -> LocalBusFrame {
        std::mem::replace(
            &mut self.frame,
            LocalBusFrame::request("", None, "", "", serde_json::Value::Null),
        )
    }
}
impl Drop for Message {
    fn drop(&mut self) {
        super::secrets::wipe(&mut self.frame.body);
    }
}
pub(crate) enum Receiver {
    Tagged(
        mpsc::Receiver<Message>,
        tokio::sync::watch::Receiver<Option<Message>>,
        Arc<session::SessionQueue>,
    ),
}

impl From<mpsc::Sender<LocalBusFrame>> for LocalBusOutbound {
    fn from(sender: mpsc::Sender<LocalBusFrame>) -> Self {
        Self {
            channel: Channel::Plain(sender),
            scope: None,
            fences: None,
            access: None,
            generations: false,
            control: tokio::sync::watch::channel(None).0,
            groups: std::sync::Arc::default(),
            session: session::SessionQueue::new(),
        }
    }
}

impl LocalBusOutbound {
    pub fn with_fences(mut self, fences: std::sync::Arc<super::app_lock_fence::Fences>) -> Self {
        self.fences = Some(fences);
        self
    }
    pub fn for_request(mut self, request: &LocalBusFrame) -> Result<Self, SdkError> {
        self.access = match &self.fences {
            Some(fences) if !fences.open_for(&request.method, request.account_id.as_deref())? => {
                Some(fences.for_method(&request.method, request.account_id.as_deref())?)
            }
            _ => None,
        };
        Ok(self)
    }
    fn access(
        &self,
        frame: &LocalBusFrame,
    ) -> Result<Option<super::app_lock_fence::Token>, SdkError> {
        let exempt = match &self.fences {
            Some(fences) => fences.open_for(&frame.method, frame.account_id.as_deref())?,
            None => super::app_lock_fence::control(&frame.method),
        };
        if exempt {
            return Ok(None);
        }
        if let Some(access) = &self.access {
            return Ok(Some(access.clone()));
        }
        self.fences.as_ref().map(|fences| fences.token(frame.account_id.as_deref())).transpose()
    }

    pub fn channel(capacity: usize, tagged: bool) -> (Self, Receiver) {
        let (sender, receiver) = mpsc::channel(capacity);
        let (control, changes) = tokio::sync::watch::channel(None);
        let session = session::SessionQueue::new();
        (
            Self {
                channel: Channel::Tagged(sender),
                scope: None,
                fences: None,
                access: None,
                generations: tagged,
                control,
                groups: std::sync::Arc::default(),
                session: Arc::clone(&session),
            },
            Receiver::Tagged(receiver, changes, session),
        )
    }

    pub fn subscribe(&self, account: Option<String>) -> Result<Self, SdkError> {
        if matches!(self.channel, Channel::Plain(_)) {
            return Ok(self.clone());
        }
        let previous = NEXT_GENERATION
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .map_err(|_| SdkError::LocalBus("subscription generation exhausted".into()))?;
        let generation = previous
            .checked_add(1)
            .ok_or_else(|| SdkError::LocalBus("subscription generation exhausted".into()))?;
        let access =
            self.fences.as_ref().map(|fences| fences.token(account.as_deref())).transpose()?;
        Ok(Self {
            channel: self.channel.clone(),
            scope: Some(Scope { account, generation, group_journal: false }),
            fences: self.fences.clone(),
            access,
            generations: self.generations,
            control: self.control.clone(),
            groups: self.groups.clone(),
            session: Arc::clone(&self.session),
        })
    }

    pub fn for_account(&self, account: Option<&str>) -> Self {
        let scope =
            self.scope.as_ref().filter(|scope| scope.account.as_deref() == account).cloned();
        Self {
            channel: self.channel.clone(),
            scope,
            fences: self.fences.clone(),
            access: self.access.clone(),
            generations: self.generations,
            control: self.control.clone(),
            groups: self.groups.clone(),
            session: Arc::clone(&self.session),
        }
    }

    /// Bind a daemon job frame to its account's lock epoch without changing its daemon cursor.
    pub(in crate::bus) fn for_backup_job(&self, account: Option<&str>) -> Result<Self, SdkError> {
        let mut outbound = self.clone();
        outbound.access = self.fences.as_ref().map(|fences| fences.token(account)).transpose()?;
        Ok(outbound)
    }

    fn generation(&self, frame: &LocalBusFrame) -> Option<u64> {
        if !self.generations {
            return None;
        }
        let subscription_reply =
            matches!(frame.method.as_str(), "subscription.open" | "bus.subscribe");
        if frame.kind == LocalBusFrameKind::Event || subscription_reply {
            Some(
                self.scope
                    .as_ref()
                    .filter(|scope| scope.account == frame.account_id)
                    .map_or(0, |scope| scope.generation),
            )
        } else {
            None
        }
    }

    pub async fn send(
        &self,
        frame: LocalBusFrame,
    ) -> Result<(), Box<mpsc::error::SendError<LocalBusFrame>>> {
        if frame.method == super::session_event::METHOD {
            return self
                .enqueue_session(frame)
                .map_err(|frame| Box::new(mpsc::error::SendError(*frame)));
        }
        if frame.method == "account.app_lock.changed" {
            let generation = self.generation(&frame);
            self.control.send_replace(Some(Message { frame, generation, access: None }));
            return Ok(());
        }
        match &self.channel {
            Channel::Plain(sender) => sender.send(frame).await.map_err(Box::new),
            Channel::Tagged(sender) => {
                let generation = self.generation(&frame);
                let Ok(access) = self.access(&frame) else {
                    return Err(Box::new(mpsc::error::SendError(frame)));
                };
                sender
                    .send(Message { frame, generation, access })
                    .await
                    .map_err(|error| Box::new(mpsc::error::SendError(error.0.take_frame())))
            }
        }
    }

    pub fn try_send(
        &self,
        mut frame: LocalBusFrame,
    ) -> Result<(), Box<mpsc::error::TrySendError<LocalBusFrame>>> {
        let Some(seq) = frame.seq.filter(|_| frame.method == "group.event") else {
            return self.try_send_inner(frame);
        };
        let generation = self
            .scope
            .as_ref()
            .filter(|scope| scope.account == frame.account_id)
            .map_or(0, |scope| scope.generation);
        let mut hasher = blake3::Hasher::new();
        hasher.update(&generation.to_be_bytes());
        hasher.update(frame.account_id.as_deref().unwrap_or_default().as_bytes());
        hasher.update(&[0]);
        hasher.update(&seq.to_be_bytes());
        let key = *hasher.finalize().as_bytes();
        let Ok(mut seen) = self.groups.lock() else {
            return Err(Box::new(mpsc::error::TrySendError::Closed(frame)));
        };
        if seen.contains(&key) {
            super::secrets::wipe(&mut frame.body);
            return Ok(());
        }
        self.try_send_inner(frame)?;
        if seen.len() >= GROUP_DELIVERY_KEYS {
            seen.pop_front();
        }
        seen.push_back(key);
        Ok(())
    }

    fn try_send_inner(
        &self,
        frame: LocalBusFrame,
    ) -> Result<(), Box<mpsc::error::TrySendError<LocalBusFrame>>> {
        if frame.method == super::session_event::METHOD {
            return self
                .enqueue_session(frame)
                .map_err(|frame| Box::new(mpsc::error::TrySendError::Closed(*frame)));
        }
        if frame.method == "account.app_lock.changed" {
            let generation = self.generation(&frame);
            self.control.send_replace(Some(Message { frame, generation, access: None }));
            return Ok(());
        }
        match &self.channel {
            Channel::Plain(sender) => sender.try_send(frame).map_err(Box::new),
            Channel::Tagged(sender) => {
                let generation = self.generation(&frame);
                let Ok(access) = self.access(&frame) else {
                    return Err(Box::new(mpsc::error::TrySendError::Closed(frame)));
                };
                sender
                    .try_send(Message { frame, generation, access })
                    .map_err(|error| match error {
                        mpsc::error::TrySendError::Full(message) => {
                            mpsc::error::TrySendError::Full(message.take_frame())
                        }
                        mpsc::error::TrySendError::Closed(message) => {
                            mpsc::error::TrySendError::Closed(message.take_frame())
                        }
                    })
                    .map_err(Box::new)
            }
        }
    }

    pub(super) fn with_group_journal(mut self, active: bool) -> Self {
        if let Some(scope) = &mut self.scope {
            scope.group_journal = active;
        }
        self
    }

    pub(super) fn has_group_journal(&self) -> bool {
        self.scope.as_ref().is_some_and(|scope| scope.group_journal)
    }

    pub(super) fn requires_account_stream(&self) -> bool {
        self.generations || self.scope.is_some()
    }

    /// Close the current subscription through the bounded priority queue, even when
    /// its ordinary event queue is full or its access epoch has already been revoked.
    pub fn close_subscription(&self, account: &str) -> Result<(), SdkError> {
        let account_id = self
            .scope
            .as_ref()
            .map_or_else(|| Some(account.to_owned()), |scope| scope.account.clone());
        let request = LocalBusFrame::request(
            "subscription-closed",
            account_id,
            "stream",
            "subscription.close",
            serde_json::json!({}),
        );
        let mut frame = super::subscription::access_revoked(&request);
        frame.body["locked_account_id"] = serde_json::json!(account);
        match &self.channel {
            Channel::Plain(sender) => match sender.try_send(frame) {
                Ok(()) | Err(mpsc::error::TrySendError::Closed(_)) => Ok(()),
                Err(mpsc::error::TrySendError::Full(_)) => {
                    Err(SdkError::LocalBus("subscription close queue full".into()))
                }
            },
            Channel::Tagged(_) => {
                let generation = self.generation(&frame);
                // Account queue keys are nonempty. This reserved slot coalesces the
                // terminal notice for the connection's one current subscription.
                self.session.push(String::new(), Message { frame, generation, access: None });
                Ok(())
            }
        }
    }

    pub fn capacity(&self) -> usize {
        match &self.channel {
            Channel::Plain(sender) => sender.capacity(),
            Channel::Tagged(sender) => sender.capacity(),
        }
    }

    /// Frames currently queued for the socket writer.
    pub fn queued(&self) -> usize {
        match &self.channel {
            Channel::Plain(sender) => sender.max_capacity().saturating_sub(sender.capacity()),
            Channel::Tagged(sender) => sender.max_capacity().saturating_sub(sender.capacity()),
        }
    }

    /// Queue the final `stream.lagged` frame of an overflowing subscription. FIFO order is kept
    /// on purpose: the notice is the last frame of that subscription, after everything it
    /// delivered. A frame that cannot be queued is logged, never dropped silently.
    pub fn signal_lag(&self, frame: LocalBusFrame) {
        self.session.mark_lagged();
        if let Err(error) = self.try_send(frame) {
            let reason = match *error {
                mpsc::error::TrySendError::Full(_) => "outbound_full",
                mpsc::error::TrySendError::Closed(_) => "outbound_closed",
            };
            tracing::warn!(
                target: "ramflux_sdk::bus",
                reason,
                queued = self.queued(),
                "stream.lagged notice could not be queued; the client sees EOF and must resubscribe"
            );
        }
    }

    pub fn is_closed(&self) -> bool {
        match &self.channel {
            Channel::Plain(sender) => sender.is_closed(),
            Channel::Tagged(sender) => sender.is_closed(),
        }
    }

    pub async fn closed(&self) {
        match &self.channel {
            Channel::Plain(sender) => sender.closed().await,
            Channel::Tagged(sender) => sender.closed().await,
        }
    }

    /// Session frames never enter the app-lock slot or the shared bounded queue.
    fn enqueue_session(&self, frame: LocalBusFrame) -> Result<(), Box<LocalBusFrame>> {
        if self.is_closed() {
            return Err(Box::new(frame));
        }
        let Some(account) = session::account_key(&frame) else {
            return Ok(());
        };
        self.session.push(account, Message { frame, generation: None, access: None });
        Ok(())
    }
}

impl Receiver {
    /// Frames queued behind the one being written.
    pub fn queued(&self) -> usize {
        match self {
            Self::Tagged(receiver, _, _) => receiver.len(),
        }
    }

    /// True once a subscription on this connection was lagged.
    pub fn lag_signaled(&self) -> bool {
        match self {
            Self::Tagged(_, _, session) => session.lag_signaled(),
        }
    }

    pub async fn recv(&mut self) -> Option<Message> {
        match self {
            Self::Tagged(receiver, changes, session) => loop {
                if let Some(message) = session.pop() {
                    return Some(message);
                }
                tokio::select! {
                    biased;
                    () = session.notified() => {}
                    notification = changes.changed() => {
                        if notification.is_err() {
                            return receiver.recv().await;
                        }
                        if let Some(message) = changes.borrow_and_update().clone() {
                            return Some(message);
                        }
                    }
                    frame = receiver.recv() => return frame,
                }
            },
        }
    }
}

/// The source snapshot is serialized even when this frame drains after a later reopen.
pub(crate) async fn write<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    message: &Message,
) -> Result<(), SdkError> {
    if let Some(generation) = message.generation {
        #[derive(serde::Serialize)]
        struct Tagged<'a> {
            #[serde(flatten)]
            frame: &'a LocalBusFrame,
            subscription_generation: String,
        }
        let encoded = zeroize::Zeroizing::new(serde_json::to_vec(&Tagged {
            frame: &message.frame,
            subscription_generation: generation.to_string(),
        })?);
        super::io::write_encoded_local_bus_frame(writer, &encoded).await
    } else {
        super::io::write_local_bus_frame(writer, &message.frame).await
    }
}

#[cfg(all(test, feature = "c-abi"))]
mod tests {
    use super::*;
    use crate::LocalBusConfig;
    use crate::bus::state::LocalBusConnectionState;
    use crate::bus::{connection, data_root_lock::DataRootLock, supervisor::Supervisor};
    use std::time::Duration;

    #[tokio::test]
    async fn real_dispatcher_preserves_old_generation_after_close_and_reopen() {
        Box::pin(tokio::time::timeout(
            Duration::from_secs(10),
            tokio::task::LocalSet::new().run_until(async {
                let root = tempfile::tempdir().expect("test: isolated root");
                let supervisor = Supervisor::new(LocalBusConfig::new("", root.path()))
                    .expect("test: real supervisor");
                *supervisor.root_lease.borrow_mut() =
                    Some(DataRootLock::acquire(root.path()).expect("test: real writer lease"));
                let (outbound, mut receiver) = LocalBusOutbound::channel(64, true);
                let mut connection_state = LocalBusConnectionState::new(1, outbound);
                let body = serde_json::json!({"topics":["message.changed"]});
                let open = LocalBusFrame::request(
                    "open1",
                    Some("same-account".into()),
                    "account",
                    "subscription.open",
                    body.clone(),
                );
                connection::configure_subscription(&supervisor, &mut connection_state, &open)
                    .await
                    .expect("test: dispatch open");
                let first = receiver.recv().await.expect("test: first open reply");
                let first_generation = first.generation.expect("test: dispatcher generation");
                assert_ne!(first_generation, 0, "successful open must assign a generation");
                let old_producer = connection_state.outbound.clone();
                let close = LocalBusFrame::request(
                    "close",
                    Some("same-account".into()),
                    "account",
                    "subscription.close",
                    serde_json::json!({}),
                );
                connection::configure_subscription(&supervisor, &mut connection_state, &close)
                    .await
                    .expect("test: dispatch close");
                let closed = receiver.recv().await.expect("test: close acknowledgement");
                assert_eq!(closed.frame.body["subscribed"], false, "the real stream must close");
                let reopen = LocalBusFrame::request(
                    "open2",
                    Some("same-account".into()),
                    "account",
                    "subscription.open",
                    body,
                );
                connection::configure_subscription(&supervisor, &mut connection_state, &reopen)
                    .await
                    .expect("test: dispatch reopen");
                let second = receiver.recv().await.expect("test: second open reply");
                let second_generation = second.generation.expect("test: replacement generation");
                assert!(
                    second_generation > first_generation,
                    "same-account reopen must advance its generation"
                );
                let late = super::super::io::local_bus_event(
                    &open,
                    "same-account",
                    "account",
                    "message.changed",
                    serde_json::json!({"late":true}),
                );
                old_producer.send(late).await.expect("test: old producer completes after reopen");
                let late = receiver.recv().await.expect("test: late old frame");
                assert_eq!(
                    late.generation,
                    Some(first_generation),
                    "late data cannot inherit the replacement generation"
                );
                let mut encoded = Vec::new();
                write(&mut encoded, &late).await.expect("test: actual wire writer");
                let mut input = encoded.as_slice();
                let bytes = super::super::io::read_encoded_local_bus_frame(&mut input)
                    .await
                    .expect("test: actual frame decoder");
                let wire: serde_json::Value =
                    serde_json::from_slice(&bytes).expect("test: tagged wire JSON");
                assert_eq!(
                    wire["subscription_generation"],
                    first_generation.to_string(),
                    "native hosts must see the immutable old generation"
                );
                supervisor.disconnect(1);
                supervisor.shutdown().await.expect("test: real supervisor shutdown");
            }),
        ))
        .await
        .expect("test: bounded dispatcher lifecycle");
    }
}

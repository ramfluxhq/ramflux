// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded messages to the account writer; connection tasks never own an account DB.

use super::SessionMetadata;
use crate::{GatewaySessionConfig, SdkError};
use ramflux_storage::{
    ReceiveAckApplyResult, ReceiveAckOutcome, ReceiveAckResult, ReceiveExpectation,
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::{sync::oneshot, time::Instant};

/// Cooperative yield signal shared by background MLS/group passes: yields whenever either an
/// external actor command (`commands > 0`) or an urgent connection/receive item (`urgent > 0`)
/// is waiting for the account writer.
#[derive(Clone, Copy)]
pub(crate) struct CooperativeYield<'a> {
    commands: &'a AtomicUsize,
    urgent: Option<&'a AtomicUsize>,
}

impl<'a> CooperativeYield<'a> {
    #[must_use]
    pub(crate) const fn new(commands: &'a AtomicUsize, urgent: &'a AtomicUsize) -> Self {
        Self { commands, urgent: Some(urgent) }
    }

    #[must_use]
    pub(crate) const fn commands(commands: &'a AtomicUsize) -> Self {
        Self { commands, urgent: None }
    }

    #[must_use]
    pub(crate) fn requested(self) -> bool {
        self.commands.load(Ordering::Acquire) > 0
            || self.urgent.is_some_and(|urgent| urgent.load(Ordering::Acquire) > 0)
    }
}

impl<'a> From<&'a AtomicUsize> for CooperativeYield<'a> {
    fn from(commands: &'a AtomicUsize) -> Self {
        Self::commands(commands)
    }
}

/// RAII witness held while an urgent [`AccountWork`] item is in flight in `WorkSender::send`
/// or queued in `connection_work` / `deferred` awaiting `apply_connection_work`.
pub(crate) struct UrgentPermit(Arc<AtomicUsize>);

impl UrgentPermit {
    fn arm(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(counter))
    }
}

impl Drop for UrgentPermit {
    fn drop(&mut self) {
        let _ = self.0.try_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_sub(1));
    }
}

/// Exact WA result set the actor applies after `push_point::ack_batch`.
#[derive(Clone, Debug)]
pub(crate) struct AckFlushResults {
    pub incarnation: String,
    pub sequences: Vec<u64>,
    pub results: Vec<ReceiveAckResult>,
}

/// Actor answer to one [`AccountWork::AckFlush`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum AckFlushReply {
    /// Inactive discriminator: the caller must not send a batch.
    Inactive,
    /// Due sequences for this incarnation, possibly empty.
    Selected {
        incarnation: String,
        sequences: Vec<u64>,
    },
    Applied(ReceiveAckApplyResult),
    /// Compat proof-gated plan: `envelope_id` Some means send a legacy ACK first.
    Authorized {
        plans: Vec<CompatAckPlan>,
    },
}

/// One compat intent after `authorize_legacy_ack`. The connection child sends
/// when `envelope_id` is set, then WA-applies `outcome` (or Uncertain on send loss).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CompatAckPlan {
    pub sequence: u64,
    pub envelope_id: Option<String>,
    pub outcome: ReceiveAckOutcome,
}

/// Owned actor/durable coordinates carried on a receive turn. The commit fence
/// borrows this as `ReceiveExpectation`.
#[derive(Clone, Debug)]
pub(crate) struct ReceiveTurn {
    pub target: String,
    pub incarnation: String,
    pub cursor: u64,
    pub generation: u64,
    pub erasure_generation: i64,
    /// True on an activated Legacy/Compat session: W2 is `CompatTerminal`.
    pub compat: bool,
}

impl ReceiveTurn {
    #[must_use]
    pub(crate) fn expected(&self) -> ReceiveExpectation<'_> {
        ReceiveExpectation {
            target: &self.target,
            incarnation: &self.incarnation,
            cursor: self.cursor,
            generation: self.generation,
            erasure_generation: self.erasure_generation,
        }
    }
}

pub(crate) enum AccountWork {
    Stamped {
        stamp: Option<crate::client::call::signal_trace::Queued>,
        urgent: Option<UrgentPermit>,
        work: Box<AccountWork>,
    },
    GroupPoll {
        generation: u64,
        notices: Vec<[u8; 32]>,
        foreground: bool,
        reply: oneshot::Sender<()>,
    },
    Fatal {
        generation: u64,
        error: SdkError,
    },
    Courier(crate::bus::couriers::writer::Checkpoint),
    EnsureDm {
        generation: u64,
        anchor: Option<(String, String)>,
        manifest: Option<Box<crate::SdkDeviceManifestResponse>>,
        class: super::CallClass,
        reply: oneshot::Sender<Result<(), SdkError>>,
    },
    PrepareMlsReceive {
        generation: u64,
        entry: Box<crate::GatewayInboxEntry>,
        reply: oneshot::Sender<Result<(), SdkError>>,
    },
    Contacts(Box<crate::client::contact_requests::ContactWork>),
    OwnCopy(Box<crate::bus::own_device_copy::OwnCopyWork>),
    Receipts(Box<crate::bus::delivery_receipts::ReceiptWork>),
    Directory(Box<crate::bus::couriers::directory::DirectoryWork>),
    PrepareReceiveEpoch {
        generation: u64,
        incarnation: String,
        reply: oneshot::Sender<Result<Option<ReceiveTurn>, SdkError>>,
    },
    ResetReceiveEpoch {
        generation: u64,
        turn: Box<ReceiveTurn>,
        incarnation: String,
        page: Box<crate::gateway::push_resume::ResumePage>,
        reply: oneshot::Sender<Result<(), SdkError>>,
    },
    PrepareReceive {
        generation: u64,
        trigger: super::ReceiveTrigger,
        reply: oneshot::Sender<Result<super::ReceivePlan, SdkError>>,
    },
    ApplyPage {
        generation: u64,
        /// Prepare-time expectation captured at `PrepareReceive` when the ledger is
        /// active, so E/erase changes during `source::prepare` stay fenced. `None` on
        /// the live unactivated path and as a rescan fallback (the actor then captures
        /// only if active).
        turn: Option<Box<ReceiveTurn>>,
        entry: Box<super::receive::ReceiveEntry>,
        source: crate::bus::sync_driver::source::PreparedSource,
        backpressure: Box<crate::bus::contact_backpressure::Backpressure>,
        reply: oneshot::Sender<Result<super::receive::ReceiveApplied, SdkError>>,
    },
    #[allow(dead_code, reason = "no production sender; only the actor test seam constructs it")]
    SettleRetained {
        generation: u64,
        turn: Box<ReceiveTurn>,
        sequence: u64,
        reply: oneshot::Sender<Result<(), SdkError>>,
    },
    /// Pre-send ACK decision for an activated turn. No ACK leaves the process
    /// unless the actor answers `Permitted`.
    AckPermit {
        generation: u64,
        turn: Box<ReceiveTurn>,
        sequence: u64,
        reply: oneshot::Sender<
            Result<crate::bus::account_runtime::lifecycle_fence::AckRecord, SdkError>,
        >,
    },
    AckResults {
        generation: u64,
        /// Ledger coordinates captured with the turn. `None` keeps today's live
        /// `finish()` path (unactivated accounts). P19 WA tokens are not on this
        /// base; ACK emission stays on the live receive send.
        turn: Option<Box<ReceiveTurn>>,
        state: Box<crate::bus::sync_driver::AckState>,
        cursor: Box<Result<crate::GatewayCursor, SdkError>>,
        backpressure: Box<crate::bus::contact_backpressure::Backpressure>,
        reply: oneshot::Sender<Result<super::receive::ReceiveAcked, SdkError>>,
    },
    /// Activated-ledger WA flush: `results` is `None` to select a due batch, `Some` to
    /// apply the exact router result set. Inactive accounts never emit this arm.
    AckFlush {
        generation: u64,
        force: bool,
        now: i64,
        results: Option<AckFlushResults>,
        lookups: Option<Vec<(u64, crate::bus::push_receiver::compat::OwnedLookup)>>,
        reply: oneshot::Sender<Result<AckFlushReply, SdkError>>,
    },
    ReceiveObservation {
        generation: u64,
        event: super::ConnectionEvent,
    },
    /// Deliver intake: durable W0 on the account writer, then a reorder witness.
    StageIntake {
        generation: u64,
        entry: Box<crate::GatewayInboxEntry>,
        incarnation: String,
        retain_until: i64,
        reply: oneshot::Sender<
            Result<Option<(crate::bus::push_receiver::reorder::DurableW0, ReceiveTurn)>, SdkError>,
        >,
    },
    Metadata {
        metadata: Box<SessionMetadata>,
    },
    Prepare {
        generation: u64,
        deadline: Instant,
        reply: oneshot::Sender<Result<GatewaySessionConfig, SdkError>>,
    },
    Connected {
        metadata: Box<SessionMetadata>,
        reply: oneshot::Sender<Result<(), SdkError>>,
    },
    Failed {
        generation: u64,
        error: SdkError,
    },
    RemoteDeleted,
}

/// Stamps the existing bounded mailbox without changing its capacity or send semantics.
#[derive(Clone)]
pub(crate) struct WorkSender {
    sender: tokio::sync::mpsc::Sender<AccountWork>,
    label: Option<&'static str>,
    urgent_waiting: Arc<AtomicUsize>,
    track_urgent: bool,
}
impl From<tokio::sync::mpsc::Sender<AccountWork>> for WorkSender {
    fn from(sender: tokio::sync::mpsc::Sender<AccountWork>) -> Self {
        Self {
            sender,
            label: None,
            urgent_waiting: Arc::new(AtomicUsize::new(0)),
            track_urgent: false,
        }
    }
}
impl WorkSender {
    pub(crate) fn channel(capacity: usize) -> (Self, tokio::sync::mpsc::Receiver<AccountWork>) {
        let (sender, receiver) = tokio::sync::mpsc::channel(capacity);
        (sender.into(), receiver)
    }
    pub(crate) fn channel_with_urgent(
        capacity: usize,
    ) -> (Self, tokio::sync::mpsc::Receiver<AccountWork>) {
        let (mut sender, receiver) = Self::channel(capacity);
        sender.track_urgent = true;
        (sender, receiver)
    }
    pub(crate) fn named(mut self, label: &'static str) -> Self {
        self.label = Some(label);
        self
    }
    #[must_use]
    pub(crate) fn urgent_waiting(&self) -> &Arc<AtomicUsize> {
        &self.urgent_waiting
    }
    #[must_use]
    pub(crate) fn urgent_waiting_count(&self) -> usize {
        self.urgent_waiting.load(Ordering::Acquire)
    }
    pub(crate) async fn send(
        &self,
        work: AccountWork,
    ) -> Result<(), Box<tokio::sync::mpsc::error::SendError<AccountWork>>> {
        let urgent = (self.track_urgent && work.is_urgent())
            .then(|| UrgentPermit::arm(&self.urgent_waiting));
        let stamp = crate::client::call::signal_trace::Queued::new(
            self.label.unwrap_or_else(|| work.kind()),
        );
        let work = if stamp.is_some() || urgent.is_some() {
            AccountWork::Stamped { stamp, urgent, work: Box::new(work) }
        } else {
            work
        };
        self.sender.send(work).await.map_err(|error| {
            let work = match error.0 {
                AccountWork::Stamped { work, .. } => *work,
                other => other,
            };
            Box::new(tokio::sync::mpsc::error::SendError(work))
        })
    }
}
impl AccountWork {
    pub(crate) fn peek(&self) -> &Self {
        match self {
            Self::Stamped { work, .. } => work,
            other => other,
        }
    }
    #[must_use]
    pub(crate) fn is_urgent(&self) -> bool {
        matches!(
            self.peek(),
            Self::PrepareReceiveEpoch { .. }
                | Self::ResetReceiveEpoch { .. }
                | Self::PrepareReceive { .. }
                | Self::ApplyPage { .. }
                | Self::SettleRetained { .. }
                | Self::ReceiveObservation { .. }
                | Self::StageIntake { .. }
                | Self::PrepareMlsReceive { .. }
                | Self::AckPermit { .. }
                | Self::AckResults { .. }
                | Self::AckFlush { .. }
                | Self::Courier(_)
                | Self::Metadata { .. }
                | Self::Prepare { .. }
                | Self::Connected { .. }
                | Self::Failed { .. }
                | Self::Fatal { .. }
                | Self::RemoteDeleted
        )
    }
    pub(crate) fn take_stamp(self) -> (Self, Option<crate::client::call::signal_trace::Queued>) {
        match self {
            Self::Stamped { stamp, urgent: _urgent, work } => (*work, stamp),
            other => (other, None),
        }
    }
    pub(crate) fn kind(&self) -> &'static str {
        match self.peek() {
            Self::GroupPoll { .. } => "GroupPoll",
            Self::Fatal { .. } => "Fatal",
            Self::Courier(_) => "Courier",
            Self::EnsureDm { .. } => "EnsureDm",
            Self::PrepareMlsReceive { .. } => "PrepareMlsReceive",
            Self::Contacts(_) => "Contacts",
            Self::OwnCopy(_) => "OwnCopy",
            Self::Receipts(_) => "Receipts",
            Self::Directory(work) => match work.as_ref() {
                crate::bus::couriers::directory::DirectoryWork::HeadRefresh(_) => "Directory_head",
                crate::bus::couriers::directory::DirectoryWork::PrepareBackfill { .. } => {
                    "Directory_prepare_backfill"
                }
                crate::bus::couriers::directory::DirectoryWork::ApplyBackfill { .. } => {
                    "Directory_apply_backfill"
                }
                crate::bus::couriers::directory::DirectoryWork::PrepareSafety { .. } => {
                    "Directory_prepare_safety"
                }
                crate::bus::couriers::directory::DirectoryWork::ApplySafety { .. } => {
                    "Directory_apply_safety"
                }
            },
            Self::PrepareReceiveEpoch { .. } => "PrepareReceiveEpoch",
            Self::ResetReceiveEpoch { .. } => "ResetReceiveEpoch",
            Self::PrepareReceive { .. } => "PrepareReceive",
            Self::ApplyPage { .. } => "ApplyPage",
            Self::SettleRetained { .. } => "SettleRetained",
            Self::AckPermit { .. } => "AckPermit",
            Self::AckResults { .. } => "AckResults",
            Self::AckFlush { .. } => "AckFlush",
            Self::ReceiveObservation { .. } => "ReceiveObservation",
            Self::StageIntake { .. } => "StageIntake",
            Self::Metadata { .. } => "Metadata",
            Self::Prepare { .. } => "Prepare",
            Self::Connected { .. } => "Connected",
            Self::Failed { .. } => "Failed",
            Self::RemoteDeleted => "RemoteDeleted",
            Self::Stamped { .. } => "Stamped",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Poll, Waker};

    fn group_poll() -> AccountWork {
        let (reply, _rx) = oneshot::channel();
        AccountWork::GroupPoll { generation: 1, notices: Vec::new(), foreground: false, reply }
    }

    fn urgent_prepare() -> AccountWork {
        let (reply, _rx) = oneshot::channel();
        AccountWork::PrepareReceive {
            generation: 1,
            trigger: super::super::ReceiveTrigger::Connected,
            reply,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn urgent_permit_tracks_queued_and_blocked_sends_without_leaking_on_cancel_or_close()
    -> Result<(), Box<dyn std::error::Error>> {
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            let (plain_sender, mut plain_receiver) = WorkSender::channel(1);
            plain_sender.send(urgent_prepare()).await.map_err(|_| "plain send failed")?;
            assert_eq!(
                plain_sender.urgent_waiting_count(),
                0,
                "standalone WorkSender::channel must leave urgent tracking disabled"
            );
            assert!(
                matches!(
                    plain_receiver.recv().await.ok_or("missing plain item")?,
                    AccountWork::PrepareReceive { .. }
                ),
                "standalone WorkSender::channel must not wrap urgent AccountWork in Stamped"
            );

            let (sender, mut receiver) = WorkSender::channel_with_urgent(1);
            let commands = AtomicUsize::new(0);
            let signal = CooperativeYield::new(&commands, sender.urgent_waiting());
            assert!(!signal.requested(), "fresh channel must not request yield");

            sender.send(group_poll()).await.map_err(|_| "send failed")?;
            assert_eq!(
                sender.urgent_waiting_count(),
                0,
                "non-urgent GroupPoll must not arm UrgentPermit"
            );
            assert!(!signal.requested(), "non-urgent GroupPoll must not request yield");

            {
                let mut blocked = Box::pin(sender.send(urgent_prepare()));
                let mut cx = Context::from_waker(Waker::noop());
                assert!(
                    matches!(blocked.as_mut().poll(&mut cx), Poll::Pending),
                    "1-slot channel must block second send"
                );
                assert_eq!(
                    sender.urgent_waiting_count(),
                    1,
                    "blocked urgent send must immediately increment urgent_waiting"
                );
                assert!(
                    signal.requested(),
                    "idle UI (commands == 0) must yield to blocked urgent work"
                );
            }
            assert_eq!(
                sender.urgent_waiting_count(),
                0,
                "cancelled send future must release UrgentPermit on drop"
            );
            assert!(!signal.requested(), "cancelled send must clear yield request");

            let _ = receiver.recv().await.ok_or("missing group_poll")?.take_stamp();
            sender.send(urgent_prepare()).await.map_err(|_| "send failed")?;
            assert_eq!(
                sender.urgent_waiting_count(),
                1,
                "queued urgent work must hold UrgentPermit"
            );
            assert!(signal.requested(), "queued urgent work must request yield");
            let queued = receiver.recv().await.ok_or("missing urgent_prepare")?;
            assert_eq!(
                sender.urgent_waiting_count(),
                1,
                "still counted until actor unwraps take_stamp"
            );
            let _ = queued.take_stamp();
            assert_eq!(sender.urgent_waiting_count(), 0, "take_stamp must release UrgentPermit");

            drop(receiver);
            assert!(
                sender.send(urgent_prepare()).await.is_err(),
                "send on closed receiver must fail"
            );
            assert_eq!(
                sender.urgent_waiting_count(),
                0,
                "SendError on closed receiver must release UrgentPermit"
            );
            Ok::<_, Box<dyn std::error::Error>>(())
        })
        .await?
    }
}

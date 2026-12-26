// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Coordinator unit tests. Config is injected; no process environment.
use super::{
    PairingActor, PairingConfig, PairingIdentity, PairingNative, PairingTransport,
    validate_head_advance,
};
use crate::SdkError;
use ramflux_node_core::pairing_relay::{
    PairingClock, PairingRelayConfig, PairingRelayError, PairingRelayStore, TestPairingClock,
};
use ramflux_protocol::custody::DeviceRef;
use ramflux_protocol::custody::pairing::local_dto::{
    Approve, Begin, BeginResult, Confirm, Join, LocalResult, Outcome, StatusRequest, Update,
};
use ramflux_protocol::custody::pairing::native::{Create, CreateSpec, Created, Issued};
use ramflux_protocol::custody::pairing::relay::{
    Claim, Claimed, Close, Closed, Poll, Polled, RelayFrame, RendezvousClose, RendezvousClosed,
    RendezvousDeliver, RendezvousDelivered, RendezvousOpen, RendezvousOpened, RendezvousPoll,
    RendezvousPolled, Send, Sent,
};
use ramflux_protocol::encode_base64url;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
type BoxFut<T> = Pin<Box<dyn Future<Output = T> + std::marker::Send>>;
const WALL: u64 = 1_760_000_000;
const ORIGIN: &str = "https://relay.example:443";

pub(super) struct StoreNative {
    pub(super) store: Arc<Mutex<PairingRelayStore>>,
}

impl PairingNative for StoreNative {
    fn issue(&self, spec: CreateSpec) -> BoxFut<Result<Issued, SdkError>> {
        let store = Arc::clone(&self.store);
        Box::pin(async move { held(&store).issue(spec).map_err(relay_err) })
    }
    fn create(&self, create: Create) -> BoxFut<Result<Created, SdkError>> {
        let store = Arc::clone(&self.store);
        Box::pin(async move { held(&store).create(create).map_err(relay_err) })
    }
}

pub(super) struct MemoryRelay {
    pub(super) store: Arc<Mutex<PairingRelayStore>>,
}

impl PairingTransport for MemoryRelay {
    fn claim(&self, _origin: String, claim: Claim) -> BoxFut<Result<Claimed, SdkError>> {
        let store = Arc::clone(&self.store);
        Box::pin(async move {
            held(&store).claim(IpAddr::V4(Ipv4Addr::LOCALHOST), &claim).map_err(relay_err)
        })
    }
    fn send(&self, _origin: String, send: Send) -> BoxFut<Result<Sent, SdkError>> {
        let store = Arc::clone(&self.store);
        Box::pin(async move { held(&store).send(&send).map_err(relay_err) })
    }
    fn poll(&self, _origin: String, poll: Poll) -> BoxFut<Result<Polled, SdkError>> {
        let store = Arc::clone(&self.store);
        Box::pin(async move { held(&store).poll(&poll).map_err(relay_err) })
    }
    fn close(&self, _origin: String, close: Close) -> BoxFut<Result<Closed, SdkError>> {
        let store = Arc::clone(&self.store);
        Box::pin(async move { held(&store).close(&close).map_err(relay_err) })
    }
    fn rendezvous_open(
        &self,
        _origin: String,
        open: RendezvousOpen,
    ) -> BoxFut<Result<RendezvousOpened, SdkError>> {
        let store = Arc::clone(&self.store);
        Box::pin(async move {
            held(&store).rendezvous_open(IpAddr::V4(Ipv4Addr::LOCALHOST), &open).map_err(relay_err)
        })
    }
    fn rendezvous_deliver(
        &self,
        _origin: String,
        deliver: RendezvousDeliver,
    ) -> BoxFut<Result<RendezvousDelivered, SdkError>> {
        let store = Arc::clone(&self.store);
        Box::pin(async move { held(&store).rendezvous_deliver(&deliver).map_err(relay_err) })
    }
    fn rendezvous_poll(
        &self,
        _origin: String,
        poll: RendezvousPoll,
    ) -> BoxFut<Result<RendezvousPolled, SdkError>> {
        let store = Arc::clone(&self.store);
        Box::pin(async move { held(&store).rendezvous_poll(&poll).map_err(relay_err) })
    }
    fn rendezvous_close(
        &self,
        _origin: String,
        close: RendezvousClose,
    ) -> BoxFut<Result<RendezvousClosed, SdkError>> {
        let store = Arc::clone(&self.store);
        Box::pin(async move { held(&store).rendezvous_close(&close).map_err(relay_err) })
    }
}

struct Fixture {
    primary: PairingActor,
    recipient: PairingActor,
    clock: Arc<TestPairingClock>,
    store: Arc<Mutex<PairingRelayStore>>,
    _fixed: crate::time::FixedClock,
}

#[tokio::test]
async fn pairing_coordinator_requires_two_local_confirmations() -> TestResult {
    let mut fx = Fixture::open()?;
    let begun = begin_result(fx.primary.begin(begin_body()).await?)?;
    let secret = begun.invite_token.recipient_token.clone();
    let op = begun.operation_id.clone();
    let generation = begun.generation;
    assert_no_token(&fx.primary.status(&status_req(&op, generation)).await?, &secret)?;
    fx.recipient
        .join(Join {
            schema: "ramflux.pairing.Join.v2".into(),
            version: 2,
            token: begun.invite_token,
            display_name: "Recipient".into(),

            device_label: None,
            platform: None,
        })
        .await?;
    drive_sas(&mut fx, &op, generation).await?;
    fx.recipient.confirm(&confirm_ok(&fx.recipient, &op)?).await?;
    drive_once(&mut fx).await?;
    fx.primary.note_peer_confirmed_flag(true);
    assert_approve_refused(&mut fx.primary, &op).await?;
    fx.primary.confirm(&confirm_ok(&fx.primary, &op)?).await?;
    drive_once(&mut fx).await?;
    let approved = update(fx.primary.approve(&approve_ok(&fx.primary, &op)?).await?)?;
    assert_eq!(approved.phase, "proposal_pending");
    Ok(())
}

#[tokio::test]
async fn pairing_mismatch_rejects_sas() -> TestResult {
    let mut fx = Fixture::open()?;
    let (op, _) = joined(&mut fx).await?;
    let mut bad = confirm_ok(&fx.primary, &op)?;
    bad.r#match = false;
    let mismatch = update(fx.primary.confirm(&bad).await?)?;
    assert_eq!(
        (mismatch.phase.as_str(), mismatch.result.as_deref()),
        ("rejected", Some("SasMismatch"))
    );
    Ok(())
}

#[tokio::test]
async fn pairing_lock_background_and_head_change() -> TestResult {
    let mut fx = Fixture::open()?;
    let begun = begin_result(fx.primary.begin(begin_body()).await?)?;
    let locked = update(fx.primary.lock().await?)?;
    assert_eq!((locked.phase.as_str(), locked.result.as_deref()), ("cancelled", Some("Retired")));
    assert!(fx.primary.frontend_generation() > begun.generation);
    drop(fx);
    let mut fx = Fixture::open()?;
    let _ = begin_result(fx.primary.begin(begin_body()).await?)?;
    let expired = update(fx.primary.background().await?)?;
    assert_eq!((expired.phase.as_str(), expired.result.as_deref()), ("expired", Some("Expired")));
    drop(fx);
    let mut fx = Fixture::open()?;
    let _ = begin_result(fx.primary.begin(begin_body()).await?)?;
    let changed = update(fx.primary.note_head_change().await?)?;
    assert_eq!(
        (changed.phase.as_str(), changed.result.as_deref()),
        ("rejected", Some("HeadChanged"))
    );
    Ok(())
}

#[test]
fn pairing_head_advance_enforces_publisher_ref() -> TestResult {
    let publisher = DeviceRef {
        account_anchor: encode_base64url([2; 32]),
        device_id: "publisher".into(),
        device_epoch: 1,
    };
    let responder = DeviceRef {
        account_anchor: encode_base64url([2; 32]),
        device_id: "responder".into(),
        device_epoch: 1,
    };
    validate_head_advance("prepared", "submitted", &publisher, &publisher)?;
    validate_head_advance("submitted", "acknowledged", &publisher, &publisher)?;
    validate_head_advance("prepared", "acknowledged", &publisher, &responder)?;
    match validate_head_advance("prepared", "acknowledged", &publisher, &publisher) {
        Err(SdkError::PairingField("submitted_required")) => {}
        other => return Err(format!("publisher skip submitted: {other:?}").into()),
    }
    match validate_head_advance("prepared", "submitted", &publisher, &responder) {
        Err(SdkError::PairingField("responder_submitted")) => {}
        other => return Err(format!("responder submitted: {other:?}").into()),
    }
    Ok(())
}

#[tokio::test]
async fn pairing_disabled_without_opt_in() -> TestResult {
    let config = PairingConfig { enabled: false, extra_root_ca_pem: None };
    assert!(!config.enabled);
    let mut fx = Fixture::with_config(config)?;
    assert!(matches!(fx.primary.begin(begin_body()).await, Err(SdkError::PairingCode("NotFound"))));
    let root = tempfile::tempdir()?;
    assert!(
        matches!(
            super::install_actor(root.path(), "primary".into(), fx.primary),
            Err(SdkError::PairingCode("NotFound"))
        ),
        "disabled actor was installed"
    );
    Ok(())
}

#[tokio::test]
async fn pairing_disabled_status_and_relay_refuse_existing_ceremony() -> TestResult {
    let mut fx = Fixture::open()?;
    let (operation, generation) = joined(&mut fx).await?;
    let request = status_req(&operation, generation);
    fx.primary.set_enabled_for_test(false);
    for result in [
        fx.primary.status(&request).await,
        fx.primary.transfer_status(&request).await,
        fx.primary.sync_relay().await,
    ] {
        assert!(matches!(result, Err(SdkError::PairingCode("NotFound"))), "{result:?}");
    }
    fx.primary.set_enabled_for_test(true);
    fx.primary.status(&request).await?;
    Ok(())
}

#[tokio::test]
async fn pairing_stale_generation_is_refused() -> TestResult {
    let mut fx = Fixture::open()?;
    let (op, generation) = joined(&mut fx).await?;
    let mut stale = confirm_ok(&fx.primary, &op)?;
    stale.generation = generation.saturating_add(1);
    match fx.primary.confirm(&stale).await {
        Err(SdkError::PairingCode("WrongContext")) => {}
        Ok(result) => return Err(format!("stale confirm {}", update(result)?.phase).into()),
        Err(error) => return Err(format!("stale confirm {error}").into()),
    }
    Ok(())
}

#[tokio::test]
async fn pairing_forged_invitation_is_refused() -> TestResult {
    let mut fx = Fixture::open()?;
    let mut begun = begin_result(fx.primary.begin(begin_body()).await?)?;
    let mut raw = ramflux_protocol::decode_base64url(&begun.invite_token.invitation.signature)?;
    raw[0] ^= 1;
    begun.invite_token.invitation.signature = encode_base64url(raw);
    match fx
        .recipient
        .join(Join {
            schema: "ramflux.pairing.Join.v2".into(),
            version: 2,
            token: begun.invite_token,
            display_name: "Recipient".into(),

            device_label: None,
            platform: None,
        })
        .await
    {
        Err(SdkError::PairingCode("InvalidInput")) => Ok(()),
        other => Err(format!("forged invitation: {other:?}").into()),
    }
}

#[tokio::test]
async fn pairing_bad_mac_is_terminal() -> TestResult {
    let mut fx = Fixture::open()?;
    let begun = begin_result(fx.primary.begin(begin_body()).await?)?;
    let recipient_token = begun.invite_token.recipient_token.clone();
    let invitation_id = begun.invite_token.invitation.body.invitation_id.clone();
    let issuer_seq = begun.invite_token.invitation.body.issuer_seq;
    let op = begun.operation_id.clone();
    let generation = begun.generation;
    fx.recipient
        .join(Join {
            schema: "ramflux.pairing.Join.v2".into(),
            version: 2,
            token: begun.invite_token,
            display_name: "Recipient".into(),

            device_label: None,
            platform: None,
        })
        .await?;
    drive_sas(&mut fx, &op, generation).await?;
    let th = fx.primary.displayed_transcript()?;
    held(&fx.store).send(&Send {
        schema: "ramflux.pairing.Send.v2".into(),
        version: 2,
        invitation_id,
        issuer_seq,
        role: "responder".into(),
        token: recipient_token,
        seq: 2,
        frame: RelayFrame::Confirm {
            role: "responder".into(),
            transcript_hash: th,
            mac: encode_base64url([9u8; 32]),
        },
    })?;
    fx.clock.advance_ms(1_001);
    let rejected = update(fx.primary.sync_relay().await?)?;
    assert_eq!(
        (rejected.phase.as_str(), rejected.result.as_deref(), rejected.emoji_indices.is_none()),
        ("rejected", Some("SasMismatch"), true)
    );
    fx.clock.advance_ms(1_001);
    match fx.recipient.sync_relay().await {
        Ok(result) => {
            let polled = update(result)?;
            assert!(
                polled.phase == "cancelled"
                    || polled.phase == "rejected"
                    || polled.result.as_deref() == Some("Retired"),
                "{polled:?}"
            );
        }
        Err(SdkError::PairingCode("Retired")) => {}
        Err(error) => return Err(format!("close observe {error}").into()),
    }
    Ok(())
}

async fn joined(fx: &mut Fixture) -> TestResult<(String, u64)> {
    let begun = begin_result(Box::pin(fx.primary.begin(begin_body())).await?)?;
    let op = begun.operation_id.clone();
    let generation = begun.generation;
    Box::pin(fx.recipient.join(Join {
        schema: "ramflux.pairing.Join.v2".into(),
        version: 2,
        token: begun.invite_token,
        display_name: "Recipient".into(),

        device_label: None,
        platform: None,
    }))
    .await?;
    Box::pin(drive_sas(fx, &op, generation)).await?;
    Ok((op, generation))
}

async fn drive_sas(fx: &mut Fixture, op: &str, generation: u64) -> TestResult {
    let mut last = String::new();
    for _ in 0..24 {
        drive_once(fx).await?;
        let primary = phase(&mut fx.primary, op, generation).await?;
        let recipient = phase(&mut fx.recipient, op, generation).await?;
        last = format!(
            "primary={primary} recipient={recipient} frames={}/{}",
            fx.primary.frames_seen(),
            fx.recipient.frames_seen()
        );
        if primary == "sas_pending" && recipient == "sas_pending" {
            return Ok(());
        }
        if terminal_phase(&primary) || terminal_phase(&recipient) {
            return Err(last.into());
        }
    }
    Err(last.into())
}

async fn drive_once(fx: &mut Fixture) -> TestResult {
    fx.clock.advance_ms(1_001);
    let _ = fx.primary.sync_relay().await?;
    fx.clock.advance_ms(1_001);
    let _ = fx.recipient.sync_relay().await?;
    Ok(())
}

async fn phase(actor: &mut PairingActor, op: &str, generation: u64) -> TestResult<String> {
    Ok(update(actor.status(&status_req(op, generation)).await?)?.phase)
}

async fn assert_approve_refused(actor: &mut PairingActor, op: &str) -> TestResult {
    match actor.approve(&approve_ok(actor, op)?).await {
        Err(SdkError::PairingCode("WrongContext")) => Ok(()),
        Ok(result) => Err(format!("premature approval {}", update(result)?.phase).into()),
        Err(error) => Err(format!("approve {error}").into()),
    }
}

fn assert_no_token(result: &LocalResult, secret: &str) -> TestResult {
    let json = serde_json::to_string(result)?;
    if json.contains("invite_token") || json.contains(secret) {
        return Err("status re-exported token".into());
    }
    Ok(())
}

fn confirm_ok(actor: &PairingActor, op: &str) -> TestResult<Confirm> {
    Ok(Confirm {
        schema: "ramflux.pairing.Confirm.v2".into(),
        version: 2,
        operation_id: op.into(),
        generation: actor.actor_generation(),
        transcript_hash: actor.displayed_transcript()?,
        r#match: true,
    })
}

fn approve_ok(actor: &PairingActor, op: &str) -> TestResult<Approve> {
    Ok(Approve {
        schema: "ramflux.pairing.Approve.v2".into(),
        version: 2,
        operation_id: op.into(),
        generation: actor.actor_generation(),
        transcript_hash: actor.displayed_transcript()?,
        proposal_hash: actor.displayed_proposal()?,
        approved: true,
    })
}

fn begin_body() -> Begin {
    Begin {
        schema: "ramflux.pairing.Begin.v2".into(),
        version: 2,
        capabilities: vec!["message".into(), "register".into()],
        lease_not_before: WALL,
        lease_expires_at: WALL + 86_400,
        display_name: "Primary".into(),
        device_label: None,
        platform: None,
        rendezvous_qr: None,
    }
}

fn status_req(op: &str, generation: u64) -> StatusRequest {
    StatusRequest {
        schema: "ramflux.pairing.StatusRequest.v2".into(),
        version: 2,
        operation_id: op.into(),
        generation,
    }
}

fn begin_result(result: LocalResult) -> TestResult<BeginResult> {
    match result.outcome {
        Outcome::Begin { value } => Ok(*value),
        Outcome::Update { value } => Err(format!("begin {}", value.phase).into()),
        Outcome::Error { error } => Err(error.code.into()),
        Outcome::FullStatus { .. }
        | Outcome::Rendezvous { .. }
        | Outcome::RendezvousStatus { .. } => Err("unexpected full status".into()),
    }
}

fn update(result: LocalResult) -> TestResult<Update> {
    match result.outcome {
        Outcome::Update { value } => Ok(*value),
        Outcome::Begin { .. } => Err("update was begin".into()),
        Outcome::Error { error } => Err(error.code.into()),
        Outcome::FullStatus { .. }
        | Outcome::Rendezvous { .. }
        | Outcome::RendezvousStatus { .. } => Err("unexpected full status".into()),
    }
}

fn terminal_phase(phase: &str) -> bool {
    matches!(phase, "cancelled" | "expired" | "rejected" | "completed")
}

impl Fixture {
    fn open() -> TestResult<Self> {
        Self::with_config(PairingConfig { enabled: true, extra_root_ca_pem: None })
    }

    fn with_config(config: PairingConfig) -> TestResult<Self> {
        let fixed = crate::time::FixedClock::set(i64::try_from(WALL)?);
        let clock = TestPairingClock::new(WALL);
        let store = Arc::new(Mutex::new(PairingRelayStore::new(PairingRelayConfig {
            clock: Arc::clone(&clock) as Arc<dyn PairingClock>,
            node_seed: [7; 32],
            public_origin: ORIGIN.into(),
        })?));
        let native = Arc::new(StoreNative { store: Arc::clone(&store) });
        let relay = Arc::new(MemoryRelay { store: Arc::clone(&store) });
        Ok(Self {
            primary: PairingActor::new(
                identity("primary", true, true),
                Some(Arc::clone(&native) as _),
                Arc::clone(&relay) as _,
                config.clone(),
            ),
            recipient: PairingActor::new(identity("recipient", false, false), None, relay, config),
            clock,
            store,
            _fixed: fixed,
        })
    }
}

fn identity(device: &str, primary: bool, with_master: bool) -> PairingIdentity {
    PairingIdentity {
        account_id: device.into(),
        local_ref: DeviceRef {
            account_anchor: if primary { encode_base64url([1u8; 32]) } else { String::new() },
            device_id: device.into(),
            device_epoch: 1,
        },
        master_public_key: with_master
            .then(|| encode_base64url([3u8; ramflux_protocol::custody::HYBRID_PUBLIC_KEY_BYTES])),
        base_record_hash: encode_base64url([2u8; 32]),
        base_epoch: 1,
        is_primary: primary,
    }
}

fn held(store: &Mutex<PairingRelayStore>) -> MutexGuard<'_, PairingRelayStore> {
    store.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn relay_err(error: PairingRelayError) -> SdkError {
    SdkError::PairingCode(error.code())
}

#[tokio::test]
async fn pairing_join_commitment_uses_staged_identity() -> TestResult {
    use super::install_store;
    use super::recipient::RecipientStaging;
    use super::recipient::tests::{DiskVault, Phrase};
    use crate::custody::PrimaryVault;
    use crate::custody::pairing::local_credential::LocalCredentialProvider;
    let mut fx = Fixture::open()?;
    let root = tempfile::tempdir()?;
    let vault: Arc<dyn PrimaryVault> = Arc::new(DiskVault::open(root.path().join("disk-vault"))?);
    let provider: Arc<dyn LocalCredentialProvider> = Arc::new(Phrase::setup(b"852147"));
    fx.recipient.set_recipient_staging(Arc::new(RecipientStaging {
        root: root.path().to_path_buf(),
        account_id: "acct-stage-join".into(),
        vault,
        provider,
    }));
    let begun = begin_result(fx.primary.begin(begin_body()).await?)?;
    let op = begun.operation_id.clone();
    let generation = begun.generation;
    fx.recipient
        .join(Join {
            schema: "ramflux.pairing.Join.v2".into(),
            version: 2,
            token: begun.invite_token,
            display_name: "Recipient".into(),

            device_label: None,
            platform: None,
        })
        .await?;
    drive_sas(&mut fx, &op, generation).await?;
    let pending = install_store::list_pending(root.path(), "acct-stage-join")?;
    assert_eq!(pending.len(), 1);
    let observed = update(fx.primary.status(&status_req(&op, generation)).await?)?;
    let peer = observed.peer_ref.ok_or("primary did not receive staged commitment")?;
    let committed = peer.device_id;
    assert_eq!(committed, pending[0].recipient_ref.device_id);
    assert_ne!(committed, "recipient");
    Ok(())
}

#[tokio::test]
async fn pairing_staging_failure_queues_no_commit() -> TestResult {
    struct Fail;
    impl super::recipient::RecipientKeyStaging for Fail {
        fn stage(
            &self,
            _: &ramflux_protocol::custody::Envelope<
                ramflux_protocol::custody::pairing::native::Invitation,
            >,
            _: u64,
        ) -> Result<DeviceRef, SdkError> {
            Err(SdkError::PairingCode("VaultUnavailable"))
        }
    }
    let mut fx = Fixture::open()?;
    fx.recipient.set_recipient_staging(Arc::new(Fail));
    let begun = begin_result(fx.primary.begin(begin_body()).await?)?;
    let op = begun.operation_id.clone();
    let generation = begun.generation;
    fx.recipient
        .join(Join {
            schema: "ramflux.pairing.Join.v2".into(),
            version: 2,
            token: begun.invite_token,
            display_name: "Recipient".into(),

            device_label: None,
            platform: None,
        })
        .await?;
    match drive_sas(&mut fx, &op, generation).await {
        Err(error) if error.to_string().contains("VaultUnavailable") => {}
        other => return Err(format!("staging failure: {other:?}").into()),
    }
    assert!(fx.recipient.commitment_device_id().is_none());
    Ok(())
}

#[tokio::test]
async fn pairing_bus_actor_ownership_is_root_scoped_and_lock_retires_it() -> TestResult {
    let fx = Fixture::open()?;
    let first = tempfile::tempdir()?;
    let second = tempfile::tempdir()?;
    super::install_actor(first.path(), "primary".into(), fx.primary)?;
    let result = super::handle_bus(
        first.path(),
        "primary",
        "device.pair.begin",
        serde_json::to_value(begin_body())?,
    )
    .await?;
    let begun = begin_result(result)?;
    let request = serde_json::to_value(status_req(&begun.operation_id, begun.generation))?;
    assert!(matches!(
        super::handle_bus(second.path(), "primary", "device.pair.status", request.clone()).await,
        Err(SdkError::PairingCode("NotFound"))
    ));
    let aliased = first.path().join(".");
    assert_no_token(
        &super::handle_bus(&aliased, "primary", "device.pair.status", request.clone()).await?,
        &begun.invite_token.recipient_token,
    )?;
    let duplicate = PairingActor::new(
        identity("primary", true, true),
        None,
        Arc::new(MemoryRelay { store: fx.store.clone() }),
        PairingConfig { enabled: true, extra_root_ca_pem: None },
    );
    assert!(matches!(
        super::install_actor(&aliased, "primary".into(), duplicate),
        Err(SdkError::PairingCode("Busy"))
    ));
    super::remove_actor(&aliased, "primary")?;
    assert!(matches!(
        super::handle_bus(first.path(), "primary", "device.pair.status", request).await,
        Err(SdkError::PairingCode("NotFound"))
    ));
    Ok(())
}

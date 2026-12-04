// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Enrollment-history proof fixture on the generation-1 own-device carrier: received and
//! own-authored history both travel as exact-item pages carrying their original sender evidence.
//! The retired group codec, own-sync importer and authored courier are deleted and never return.
use super::*;
use crate::SdkError;
use crate::client::generated_history::producer::Outgoing;
use crate::client::routed::SendMaterial;
use crate::custody::tests::{Root, TestVault};
use std::sync::Arc;

const DM_TEXT: &str = "native first-hand history";
const ERASED_DM_TEXT: &str = "own-authored message erased before pairing";
const OWN_DM_TEXT: &str = "own-authored history before pairing";
const MAX_STEPS: usize = 16;

/// What `seed` authored or received before the enrollment.
pub(crate) struct Seeded {
    peer: Fixture,
    dm_id: Vec<u8>,
    own_dm_id: Vec<u8>,
    erased_dm_id: Vec<u8>,
    dm_conversation: String,
    peer_sessions: Vec<String>,
}

impl Fixture {
    /// Wrap an already initialized native client in the feature-test fixture surface. The vault,
    /// root and manifest are rebuilt from the account's current authority record; callers take the
    /// client back with `into_client` and the temporary directory is released.
    pub(crate) fn adopt(
        client: RamfluxClient,
        vault: Arc<TestVault>,
        id: &str,
        device: &str,
        record: ramflux_protocol::custody::Envelope<ramflux_protocol::custody::DeviceSet>,
    ) -> TestResult<Self> {
        let account_root = client.account_index()?.root().to_path_buf();
        Self::ready_in(
            client,
            Home { root: Root::new()?, account_root: &account_root },
            vault,
            id,
            device,
            record,
        )
    }
    pub(crate) fn into_client(self) -> RamfluxClient {
        self.client
    }
}

/// Seed received and own-authored first-hand DMs, before any enrollment.
pub(crate) async fn seed(source: &mut Fixture) -> TestResult<Seeded> {
    let mut peer = Fixture::new("enrollment-history-peer").await?;
    let (dm, _, dm_conversation) = Box::pin(history::receive_first_hand(source, &peer)).await?;
    let own_dm =
        Box::pin(history::author_first_hand(source, &mut peer, &dm_conversation, OWN_DM_TEXT, 1))
            .await?;
    // An own message erased before pairing must never reach the enrolled device.
    let erased = Box::pin(history::author_first_hand(
        source,
        &mut peer,
        &dm_conversation,
        ERASED_DM_TEXT,
        2,
    ))
    .await?;
    source.client.account_db()?.delete_direct_message(
        &dm_conversation,
        &ramflux_protocol::encode_base64url(&erased.id),
        "everyone",
        &ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?),
    )?;
    let peer_sessions = source.client.account_db()?.actor_state_keys("dm-pair/")?;
    assert!(!peer_sessions.is_empty(), "test: the source holds no live pair session to protect");
    Ok(Seeded {
        peer,
        dm_id: dm.id,
        own_dm_id: own_dm.id,
        erased_dm_id: erased.id,
        dm_conversation,
        peer_sessions,
    })
}

fn due(client: &RamfluxClient) -> TestResult {
    let db = client.account_db()?;
    db.write_transaction(|| {
        for key in db.actor_state_keys("history-out/transfer/")? {
            let mut row =
                db.load_actor_state::<Outgoing>(&key)?.ok_or(crate::SdkError::ReplayMismatch)?;
            row.next_at = 0;
            db.persist_actor_state(&key, &row)?;
        }
        Ok::<(), crate::SdkError>(())
    })?;
    Ok(())
}

/// Make both fixtures model what a running account has before the first ACK: each manifest lists
/// both own devices, and the source (the ACK recipient) has published the compiled message layer
/// that the ACK Control requires. Both declarations follow the production builders.
pub(crate) async fn ready_for_acks(source: &mut Fixture, target: &mut Fixture) -> TestResult {
    let mut native =
        source.manifest.custody.as_ref().ok_or("test: native manifest")?.as_ref().clone();
    if native.devices.len() < 2 {
        let other = target.manifest.custody.as_ref().ok_or("test: native target manifest")?;
        native.devices.extend(other.devices.iter().cloned());
        source.manifest = crate::prekey::SdkDeviceManifestResponse::from_native(native)?;
    }
    publish_primary_for_history(source).await?;
    // The sender's layer plan reads the verified authority on its own disk, so the enrolled
    // device must hold the source's new endorsement before it seals an ACK for the source.
    let native = source.manifest.custody.as_ref().ok_or("test: native manifest")?;
    let authority = ramflux_protocol::custody::CustodyAuthority {
        publication: native.publication.clone(),
        custodian_publication: native.custodian_publication.clone(),
    };
    let target_id = target.client.account_db()?.local_account_id.clone();
    let target_root = target.client.account_index()?.root().to_path_buf();
    let installed = target.client.born_v3_account.as_deref().ok_or("test: target authority")?;
    if ramflux_protocol::custody::object_hash(installed.record())?
        != ramflux_protocol::custody::object_hash(&authority.publication.record)?
    {
        let vault = target.client.born_v3_vault.clone().ok_or("test: target branch vault")?;
        crate::custody::pairing::refresh_authority(
            &target_root,
            target.client.account_db()?,
            vault.as_ref(),
            &target_id,
            &authority,
            crate::custody::network_now()?,
        )
        .map_err(|error| {
            format!("test: target installs the source layer declaration: {error:?}")
        })?;
        target.client.initialize_born_v3_branch(&target.config.device_id, vault).await?;
    }
    target.manifest = source.manifest.clone();
    target.client.persist_observed_identity_directory_now(&source.manifest)?;
    source.client.persist_observed_identity_directory_now(&source.manifest)?;
    Ok(())
}

/// Deliver every history page to the target through the production courier plan, seal and
/// complete steps, one gateway-accepted page at a time. Returns the number of pages delivered.
pub(crate) async fn deliver_pages(
    source: &mut Fixture,
    target: &mut Fixture,
    stop_after: Option<usize>,
    first_sequence: u64,
) -> TestResult<usize> {
    // History delivery assumes an established self group; group bootstrap is tested separately.
    super::mls::ensure_dm(&source.client, &target.client, 0)?;
    let mut delivered = 0;
    for _ in 0..MAX_STEPS {
        due(&source.client)?;
        let Some(plan) = source.client.prepare_generated_history_delivery(&source.config)? else {
            break;
        };
        let material = if plan.envelope.is_some() {
            SendMaterial { manifest: None, bundle: None }
        } else {
            source.material_for(target)?
        };
        let Some((plan, envelope)) = source.client.seal_generated_history_delivery(
            &crate::bus::connection_manager::SessionMetadata::sealing_config_for(&source.config)?,
            plan,
            material,
        )?
        else {
            continue;
        };
        if stop_after == Some(delivered) {
            // Sealed and retained but never accepted: the source is killed here.
            return Ok(delivered);
        }
        let sequence = first_sequence + u64::try_from(delivered)?;
        target.receive(envelope, sequence).await?;
        source.client.complete_generated_history_delivery(&plan)?;
        // The receiver's committed page produces an ACK on the own-device carrier. Only that
        // ACK, delivered back to the source, settles the retained page.
        let acks = deliver_acks(&*target, source, ACK_SEQUENCE_BASE + sequence).await?;
        assert_eq!(acks, 1, "test: the receiver must stage exactly one ACK per accepted page");
        delivered += 1;
    }
    Ok(delivered)
}

/// First inbox sequence used for ACKs travelling from the enrolled device back to the source.
const ACK_SEQUENCE_BASE: u64 = 1_000;

/// Seal every staged history ACK of `from` for `to` through the production own-copy sealing
/// path and deliver it to `to` as a gateway inbox entry. Returns the number of ACKs delivered.
async fn deliver_acks(from: &Fixture, to: &mut Fixture, sequence: u64) -> TestResult<usize> {
    use crate::client::own_device_copy::{OwnMessageInput, OwnPayloadKind};
    let db = from.client.account_db()?;
    let audience_device = to.client.owned_device_identity()?;
    let audience = ramflux_protocol::message::QualifiedDevice {
        account_anchor: audience_device.root_commitment().into(),
        device_id: audience_device.device_id().into(),
        device_epoch: to.client.device_branch.as_ref().ok_or("test: target branch")?.device_epoch,
    };
    let mut delivered = 0;
    for key in db.actor_state_key_page("own-device/send/", 16)? {
        let row = db
            .load_actor_state::<serde_json::Value>(&key)?
            .ok_or("test: staged own-device work vanished")?;
        let intent = &row["intent"];
        let conversation = intent["conversation"].as_str().ok_or("test: ack scope")?;
        if !conversation.starts_with("own-history:") {
            continue;
        }
        let body =
            ramflux_protocol::decode_base64url(intent["body"].as_str().ok_or("test: ack body")?)?;
        let mut draft = from
            .client
            .prepare_own_copy_draft(
                &from.config,
                OwnMessageInput {
                    payload_kind: OwnPayloadKind::Control,
                    id: intent["id"].as_str().ok_or("test: ack id")?,
                    created_at: intent["created_at"].as_i64().ok_or("test: ack time")?,
                    conversation,
                    body: &body,
                },
                from.manifest.clone(),
            )?
            .ok_or("test: ack draft")?;
        RamfluxClient::restrict_own_copy_target(&mut draft, &audience)?;
        let envelopes = from
            .client
            .seal_own_copy_generated(
                &crate::bus::connection_manager::SessionMetadata::sealing_config_for(&from.config)?,
                draft,
                vec![from.material_for(to)?],
            )
            .map_err(|e| format!("test: history ACK seal: {e:?}"))?;
        assert_eq!(envelopes.len(), 1, "test: an ACK is sealed for exactly the source device");
        let (_, envelope) = envelopes.into_iter().next().ok_or("test: ack envelope")?;
        to.receive(envelope, sequence + u64::try_from(delivered)?)
            .await
            .map_err(|e| format!("test: history ACK receive: {e:?}"))?;
        db.remove_actor_state(&key)?;
        delivered += 1;
    }
    Ok(delivered)
}

/// The enrolled device reads the pre-enrollment history through the generation-1 read model,
/// holds none of the source's pair sessions and keeps its own prekey identity.
pub(crate) async fn verify(
    source: &mut Fixture,
    target: &mut Fixture,
    seeded: &Seeded,
) -> TestResult {
    let own = target.client.owned_device_identity()?;
    let prekeys_before = serde_json::to_value(target.client.load_x3dh_private_state(&own)?.bundle)?;
    target.client.persist_observed_identity_directory_now(&source.manifest)?;
    source.client.persist_observed_identity_directory_now(&target.manifest)?;
    // Own-authored history may only name a peer the enrolled device already knows: its own
    // contact backfill projects the accepted contact and its conversation before any page is
    // imported. Without that, whichever own message sorts first in a one-second tie is refused.
    target.accept_peer(&seeded.peer)?;
    target.client.backfill_direct_conversations()?;
    ready_for_acks(source, target).await?;
    assert!(
        source.client.start_generated_history_transfer(&target.config.device_id)?,
        "test: no history transfer was staged for the enrolled device"
    );
    let pages = deliver_pages(source, target, None, 1).await?;
    assert!(pages > 0, "test: no history page reached the enrolled device");
    assert_eq!(
        source.client.generated_history_transfer_done(&own_ref(source, target)?)?,
        Some(true),
        "test: the transfer row is not done after every page was accepted"
    );
    // The enrollment job ends once every page is accepted, which is what releases authored copies.
    let db = source.client.account_db()?;
    if let Some(job) = db.next_pairing_own_sync(crate::custody::network_now()?)? {
        assert!(db.claim_pairing_own_sync(&job)?, "test: the enrollment history job was claimed");
        db.finish_pairing_own_sync(&job, None)?;
    }
    let dm_owner = ramflux_protocol::encode_base64url(&seeded.dm_id);
    let dm = target.client.generated_message_detail(&seeded.dm_conversation, &dm_owner)?;
    assert_eq!(
        dm.message.text.as_deref(),
        Some(DM_TEXT),
        "test: the enrolled device cannot read the pre-enrollment DM"
    );
    // Own-authored history travels in the same pages, with its retained original evidence;
    // there is no separate authored courier.
    assert_own_history(source, target, seeded)?;
    let target_sessions = target.client.account_db()?.actor_state_keys("dm-pair/")?;
    for session in &seeded.peer_sessions {
        assert!(
            !target_sessions.contains(session),
            "test: the enrolled device holds a source pair session {session}"
        );
    }
    assert_eq!(
        serde_json::to_value(target.client.load_x3dh_private_state(&own)?.bundle)?,
        prekeys_before,
        "test: history import replaced the enrolled device's own prekey identity"
    );
    for (name, client) in [("source", &source.client), ("enrolled", &target.client)] {
        full_transfer_inventory(name, client)?;
    }
    assert!(
        !seeded.peer.client.own_account_anchor()?.is_empty(),
        "test: the peer fixture stayed alive for the whole proof"
    );
    Ok(())
}

/// The owner's own pre-enrollment text is present, an erased one is absent, and the enrolled
/// conversation keeps the source's own and peer order.
fn assert_own_history(source: &Fixture, target: &Fixture, seeded: &Seeded) -> TestResult {
    let own_owner = ramflux_protocol::encode_base64url(&seeded.own_dm_id);
    let own_dm = target.client.generated_message_detail(&seeded.dm_conversation, &own_owner)?;
    assert_eq!(
        own_dm.message.text.as_deref(),
        Some(OWN_DM_TEXT),
        "test: the enrolled device cannot read the owner's own pre-enrollment DM"
    );
    let erased_owner = ramflux_protocol::encode_base64url(&seeded.erased_dm_id);
    assert!(
        target.client.direct_message_by_id(&erased_owner)?.is_none_or(|row| row.deleted),
        "test: an own message erased before pairing reappeared on the enrolled device"
    );
    let texts = |fixture: &Fixture| -> TestResult<Vec<String>> {
        Ok(fixture
            .client
            .generated_message_view_page(&seeded.dm_conversation, None, 10)?
            .messages
            .into_iter()
            .filter_map(|message| message.text)
            .collect())
    };
    let enrolled = texts(target)?;
    assert_eq!(enrolled.len(), 2, "test: the enrolled conversation must hold exactly two rows");
    assert_eq!(
        enrolled,
        texts(source)?,
        "test: own and peer rows must keep the source's order on the enrolled device"
    );
    Ok(())
}

pub(crate) fn own_ref(
    source: &Fixture,
    target: &Fixture,
) -> TestResult<ramflux_crypto::RootQualifiedDeviceRef> {
    Ok(source
        .client
        .device_identity_for_root(&source.client.own_account_anchor()?, &target.config.device_id)?)
}

#[tokio::test(flavor = "current_thread")]
async fn history_transfer_resumes_after_the_source_dies_between_pages() -> TestResult {
    watchdog::within(Box::pin(resume())).await?
}

async fn resume() -> TestResult {
    let now = crate::custody::network_now()?;
    let mut source =
        Fixture::with_device_at("resume-source", "primary", now.saturating_sub(2)).await?;
    publish_primary_for_history(&mut source).await?;
    let mut target = source.enroll_sibling("resume-target", "resume-device").await?;
    let first_peer = Fixture::new("resume-peer-a").await?;
    let second_peer = Fixture::new("resume-peer-b").await?;
    let (first, _, _) = Box::pin(history::receive_first_hand(&mut source, &first_peer)).await?;
    let (second, _, _) = Box::pin(history::receive_first_hand(&mut source, &second_peer)).await?;
    ready_for_acks(&mut source, &mut target).await?;
    let id = own_ref(&source, &target)?;
    assert!(source.client.start_generated_history_transfer(&target.config.device_id)?);
    assert_eq!(
        source.client.generated_history_transfer_done(&id)?,
        Some(false),
        "test: a staged transfer must be pending, not finished"
    );
    // Page 0 is durably accepted; page 1 is sealed and retained, then the source dies before the
    // gateway accepts it.
    assert_eq!(deliver_pages(&mut source, &mut target, Some(1), 1).await?, 1);
    assert_eq!(
        source.client.generated_history_transfer_done(&id)?,
        Some(false),
        "test: the job must stay pending while a page is not durably accepted"
    );
    source.restart_authored_source().await?;
    assert_eq!(
        source.client.generated_history_transfer_done(&id)?,
        Some(false),
        "test: a restart must not finish the transfer"
    );
    assert_eq!(
        deliver_pages(&mut source, &mut target, None, 10).await?,
        1,
        "test: the resumed source must send exactly the one remaining page"
    );
    assert_eq!(source.client.generated_history_transfer_done(&id)?, Some(true));
    let row = source
        .client
        .account_db()?
        .load_actor_state::<Outgoing>(&format!("history-out/transfer/{}", id.storage_key()))?
        .ok_or("test: transfer row")?;
    assert_eq!((row.next_page, row.exported), (2, 2), "test: one complete set of pages");
    for owner in [&first.id, &second.id] {
        assert!(
            target
                .client
                .account_db()?
                .message_content(&ramflux_protocol::encode_base64url(owner))?
                .is_some(),
            "test: a history message is missing after the resumed transfer"
        );
    }
    assert_eq!(
        target.client.account_db()?.all_direct_messages()?.len(),
        2,
        "test: the resumed transfer duplicated or dropped a message"
    );
    Ok(())
}

/// A generation-1 account that holds history, original-header evidence, transfer rows and raw
/// copies passes main's full-transfer schema inventory: every table is classified. Its actor
/// rows keep the OVP-12 refusal at typed-owner admission (Q3 typed-owners follow-up); no family
/// is silently skipped or declared transferable here.
fn full_transfer_inventory(name: &str, client: &RamfluxClient) -> TestResult {
    let rules = ramflux_storage::full_transfer_catalog();
    let db = client.account_db()?;
    let schema = db.inspect_full_transfer_schema(rules).map_err(|error| {
        format!("test: {name} generation-1 account failed the inventory: {error}")
    })?;
    assert!(
        !db.actor_state_keys("routed/")?.is_empty(),
        "test: {name} holds no activation actor state, so the inventory proves nothing"
    );
    assert!(
        matches!(
            schema.require_typed_owners(rules),
            Err(ramflux_storage::StorageError::PairingField("UnsupportedRecord"))
        ),
        "test: {name} actor rows must keep the OVP-12 typed-owner refusal"
    );
    Ok(())
}

struct FixturePublisher;
impl crate::custody::pairing::NodeHeadPersist for FixturePublisher {
    fn persist_head(
        &self,
        publication: &ramflux_protocol::custody::Publication,
        _now: u64,
    ) -> Result<String, SdkError> {
        Ok(ramflux_protocol::custody::object_hash(&publication.record)?)
    }
}

async fn publish_primary_for_history(source: &mut Fixture) -> TestResult {
    let now = crate::custody::network_now()?;
    let account_root = source.client.account_index()?.root().to_path_buf();
    let account_id = source.client.account_db()?.local_account_id.clone();
    let account = crate::custody::load_account(&account_root, &account_id, now)?;
    if !crate::custody::pairing::readiness::layer_ready(&account, now)? {
        let write = crate::custody::pairing::readiness::layer_write(&account, &account_id, now)?;
        let db =
            std::sync::Mutex::new(source.client.active_account_db.take().ok_or("test: source DB")?);
        let result = crate::custody::pairing::publish_head(
            &db,
            &account_root,
            source.vault.as_ref(),
            &write,
            &FixturePublisher,
        );
        source.client.active_account_db =
            Some(db.into_inner().map_err(|_| "test: source DB mutex")?);
        let publication = result?;
        let mut native = source.manifest.custody.as_ref().ok_or("test: manifest")?.as_ref().clone();
        native.publication.record = publication.record;
        for device in &mut native.devices {
            device.message_layer = native
                .publication
                .record
                .body
                .devices
                .iter()
                .find(|row| row.device_id == device.device_ref.device_id)
                .and_then(|row| row.message_layer.clone());
        }
        source.manifest = crate::prekey::SdkDeviceManifestResponse::from_native(native)?;
        source
            .client
            .initialize_born_v3_branch(&source.config.device_id, source.vault.clone())
            .await?;
    }
    Ok(())
}

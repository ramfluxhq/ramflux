// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Atomic signed group bootstrap and issuer-only current sender-key material.
use super::invalid;
use crate::client::identity_authority::HeadUse;
use crate::prelude::*;
use ramflux_crypto::{VerifiedGroupState, verify_group_state_snapshot};
use ramflux_protocol::group_state::GroupStateSnapshot;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub(crate) const PACKET_SCHEMA: &str = "ramflux.sdk.group_state.v2";
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SharedGroupPacket {
    pub(super) schema: String,
    pub(super) snapshot_base64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) distribution_base64: Option<Zeroizing<String>>,
}
pub(crate) enum PreparedSharedGroup {
    Snapshot(SnapshotPrepared),
    Invitation { state: VerifiedGroupState, body: Zeroizing<Vec<u8>> },
    Control(super::GroupControlPacket),
}
pub(crate) struct SnapshotPrepared {
    state: VerifiedGroupState,
    distribution: Option<Zeroizing<Vec<u8>>>,
}
fn packet(state: &VerifiedGroupState) -> Result<SharedGroupPacket, SdkError> {
    Ok(SharedGroupPacket {
        schema: PACKET_SCHEMA.into(),
        snapshot_base64: ramflux_protocol::encode_base64url(
            ramflux_protocol::canonical_json_bytes(state.snapshot())?,
        ),
        distribution_base64: None,
    })
}
pub(crate) fn is_packet(bytes: &[u8]) -> bool {
    super::snapshot_generated::decode(bytes).is_ok_and(|packet| packet.is_some())
        || super::generated::decode(bytes).is_ok_and(|packet| packet.is_some())
}
pub(crate) fn decode_packet(bytes: &[u8]) -> Result<Option<VerifiedGroupState>, SdkError> {
    if bytes.len() > ramflux_protocol::group_state::MAX_GROUP_STATE_BYTES * 2 {
        return Err(invalid("group state packet exceeds its byte budget"));
    }
    if let Some(packet) = super::snapshot_generated::decode(bytes)? {
        let canonical = ramflux_protocol::decode_base64url(&packet.snapshot_base64)
            .map_err(|_| invalid("snapshot encoding invalid"))?;
        return Ok(Some(verify_group_state_snapshot(GroupStateSnapshot::from_wire_bytes(
            &canonical,
        )?)?));
    }
    Ok(None)
}
impl RamfluxClient {
    pub(crate) fn shared_group_packet(
        &self,
        state: &VerifiedGroupState,
        recipient_is_member: bool,
    ) -> Result<Vec<u8>, SdkError> {
        self.generated_snapshot_packet(state, recipient_is_member)
    }
    pub(super) fn snapshot_material(
        &self,
        state: &VerifiedGroupState,
        recipient_is_member: bool,
    ) -> Result<SharedGroupPacket, SdkError> {
        let own = self.owned_device_identity()?;
        if !recipient_is_member
            || state.view().effective_role(own.root_commitment(), own.device_id()).is_none()
        {
            return packet(state);
        }
        if self.group_state(&state.view().group_id)?.group_epoch != state.view().epoch {
            return Err(SdkError::InboundPending(
                "group bootstrap state advanced before sealing".into(),
            ));
        }
        let mut packet = packet(state)?;
        packet.distribution_base64 =
            Some(Zeroizing::new(ramflux_protocol::encode_base64url(Zeroizing::new(
                self.export_group_sender_key_distribution(&state.view().group_id, own.device_id())?,
            ))));
        Ok(packet)
    }
    pub(crate) async fn prepare_shared_group_receive(
        &self,
        engine: &impl GatewaySessionAccess,
        opened: &crate::client::routed::Opened,
        entry: &GatewayInboxEntry,
        body: &[u8],
    ) -> Result<Option<PreparedSharedGroup>, SdkError> {
        self.prepare_shared_group_receive_with_directory(engine, opened, entry, body, None).await
    }
    pub(crate) async fn prepare_shared_group_receive_with_directory(
        &self,
        engine: &impl GatewaySessionAccess,
        opened: &crate::client::routed::Opened,
        entry: &GatewayInboxEntry,
        body: &[u8],
        directory: Option<&super::GroupDirectoryEvidence>,
    ) -> Result<Option<PreparedSharedGroup>, SdkError> {
        if opened.routing.kind != crate::client::routed::Kind::GroupControl {
            return Ok(None);
        }
        ramflux_protocol::message::dm_scope::validate_group(&opened.routing.conversation_id)
            .map_err(|_| invalid("reserved DM conversation namespace"))?;
        if let Some(decoded) = super::generated::decode(body)? {
            let packet = decoded.packet;
            if body.len() > ramflux_protocol::group_state::MAX_GROUP_STATE_BYTES {
                return Err(invalid("group control byte budget exceeded"));
            }
            if directory.is_some() {
                self.prepare_group_control_with_directory(
                    engine,
                    entry,
                    &opened.routing,
                    &packet,
                    directory,
                )
                .await?;
            } else {
                self.prepare_group_control(engine, entry, &opened.routing, &packet).await?;
            }
            return Ok(decoded.supported.then_some(PreparedSharedGroup::Control(packet)));
        }
        let Some(state) = decode_packet(body)? else { return Ok(None) };
        if opened.routing.group_id.as_deref() != Some(state.view().group_id.as_str())
            || opened.routing.conversation_id != state.view().conversation_id
        {
            return Err(invalid("group state routing mismatch"));
        }
        let consent = self.group_snapshot_requires_consent(&state);
        if matches!(
            &consent,
            Err(SdkError::Crypto(ramflux_crypto::CryptoError::Protocol(
                ramflux_protocol::ProtocolError::GroupTransferRequiresSync
            )))
        ) {
            self.verify_shared_group_directory(engine.config(), &state, entry, directory).await?;
            self.stage_stale_transfer_refusal(&state, &engine.config().target_delivery_id)?;
            return Err(super::transfer::requires_sync());
        }
        let needs_consent = consent?;
        self.verify_shared_group_directory(engine.config(), &state, entry, directory).await?;
        match self.account_db()?.validate_shared_group_removal_continuity(&state) {
            Ok(()) => {}
            Err(StorageError::Protocol(
                ramflux_protocol::ProtocolError::GroupTransferRequiresSync,
            )) if self.can_repair_group_removals(&state)? => {}
            Err(StorageError::Protocol(
                ramflux_protocol::ProtocolError::GroupTransferRequiresSync,
            )) => {
                self.stage_stale_transfer_refusal(&state, &engine.config().target_delivery_id)?;
                return Err(super::transfer::requires_sync());
            }
            Err(error) => return Err(error.into()),
        }
        self.authenticated_envelope_sender(HeadUse::NewAuthorization, entry)?;
        let prepared = self.prepare_shared_group_payload(state.clone(), body)?;
        if ramflux_protocol::message::validation::scan_inner(body).is_ok_and(|scanned| {
            scanned.outcome == ramflux_protocol::message::validation::ScanOutcome::Unsupported
        }) {
            return Ok(None);
        }
        if needs_consent {
            return Ok(Some(PreparedSharedGroup::Invitation {
                state,
                body: Zeroizing::new(body.to_vec()),
            }));
        }
        Ok(Some(prepared))
    }
    pub(super) fn prepare_shared_group_payload(
        &self,
        state: VerifiedGroupState,
        body: &[u8],
    ) -> Result<PreparedSharedGroup, SdkError> {
        ramflux_protocol::message::dm_scope::validate_group(&state.view().conversation_id)
            .map_err(|_| invalid("reserved DM conversation namespace"))?;
        let packet = super::snapshot_generated::decode(body)?
            .ok_or_else(|| invalid("typed group snapshot required"))?;
        let distribution = packet
            .distribution_base64
            .map(|encoded| {
                if encoded.len() > 4096 {
                    return Err(invalid("group bootstrap key exceeds byte budget"));
                }
                let bytes = Zeroizing::new(
                    ramflux_protocol::decode_base64url(&encoded)
                        .map_err(|_| invalid("invalid group bootstrap key encoding"))?,
                );
                let parsed = super::snapshot_generated::NativeDistribution(
                    ramflux_protocol::parse_i_json::<SdkGroupSenderKeyDistribution>(&bytes)?,
                );
                let issuer = &state.snapshot().issuer.identity;
                let source =
                    self.device_identity_for_root(&issuer.root_commitment, &issuer.device_id)?;
                let trusted = self.trusted_device(HeadUse::NewAuthorization, &source)?;
                if !matches!(
                    (parsed.schema.as_str(), parsed.version),
                    ("ramflux.sdk.group_sender_key.distribution.v4", 4)
                ) || parsed.group_state_hash.as_deref()
                    != Some(state.snapshot().state_hash.as_str())
                    || parsed.group_id != state.view().group_id
                    || parsed.group_key_epoch != state.view().epoch
                    || parsed.sender_id != issuer.device_id
                    || parsed.sender_device_signing_public_key.as_deref()
                        != Some(issuer.signing_public_key.as_str())
                    || trusted["principal_id"] != issuer.principal_id
                    || trusted["signing_public_key"] != issuer.signing_public_key
                {
                    return Err(invalid(
                        "group bootstrap key is not from the authenticated issuer",
                    ));
                }
                Self::verify_group_distribution_auth(&parsed, &source)?;
                Ok(bytes)
            })
            .transpose()?;
        Ok(PreparedSharedGroup::Snapshot(SnapshotPrepared { state, distribution }))
    }

    /// A stranger bootstrap may carry a creator snapshot. Hold that snapshot as an
    /// invitation. A snapshot that does not need consent is not joined here.
    pub(crate) fn stranger_invitation_packet(
        &self,
        route: &crate::client::routed::Routing,
        body: &[u8],
    ) -> Result<Option<PreparedSharedGroup>, SdkError> {
        if route.kind != crate::client::routed::Kind::GroupControl {
            return Ok(None);
        }
        let Some(state) = decode_packet(body)? else {
            return Ok(None);
        };
        if route.group_id.as_deref() != Some(state.view().group_id.as_str())
            || route.conversation_id != state.view().conversation_id
        {
            return Err(invalid("group state routing mismatch"));
        }
        if !self.group_snapshot_requires_consent(&state)? {
            return Err(invalid("stranger group snapshot is not an invitation"));
        }
        Ok(Some(PreparedSharedGroup::Invitation { state, body: Zeroizing::new(body.to_vec()) }))
    }

    pub(crate) fn authorize_prepared_shared_group(
        &self,
        prepared: &PreparedSharedGroup,
        entry: &GatewayInboxEntry,
        route: &crate::client::routed::Routing,
    ) -> Result<(), SdkError> {
        match prepared {
            PreparedSharedGroup::Control(packet) => {
                self.authorize_native_group_control_packet(entry, route, packet)?;
            }
            PreparedSharedGroup::Snapshot(snapshot) => {
                self.authorize_native_snapshot_state(&snapshot.state, entry, route)?;
            }
            PreparedSharedGroup::Invitation { state, .. } => {
                self.authorize_native_snapshot_state(state, entry, route)?;
            }
        }
        Ok(())
    }
    pub(crate) fn apply_prepared_shared_group(
        &self,
        prepared: &PreparedSharedGroup,
        local_target: &str,
    ) -> Result<bool, SdkError> {
        let prepared = match prepared {
            PreparedSharedGroup::Snapshot(snapshot) => snapshot,
            PreparedSharedGroup::Invitation { state, body } => {
                self.hold_group_invitation(state, body)?;
                return Ok(false);
            }
            PreparedSharedGroup::Control(packet) => return self.apply_group_control(packet),
        };
        let state = &prepared.state;
        if self.group_snapshot_requires_consent(state)? {
            return Err(invalid("group consent is pending"));
        }
        self.account_db()?.write_transaction(|| {
            let changed = self.accept_shared_group_state(state, local_target)?;
            if self
                .account_db()?
                .shared_group_state(&state.view().group_id)?
                .is_none_or(|current| current.snapshot().state_hash != state.snapshot().state_hash)
            {
                return Ok(changed);
            }
            let local = self.owned_device_identity()?;
            if changed
                && state.view().effective_role(local.root_commitment(), local.device_id()).is_some()
            {
                let epoch = self
                    .group_roster_epoch(local.root_commitment())?
                    .ok_or_else(|| invalid("group local device-set epoch missing"))?;
                self.stage_group_device_beacon(&state.view().group_id, local_target, epoch)?;
            }
            if let Some(bytes) = &prepared.distribution
                && state.view().effective_role(local.root_commitment(), local.device_id()).is_some()
            {
                let distribution: SdkGroupSenderKeyDistribution =
                    ramflux_protocol::parse_i_json(bytes)?;
                let issuer = &state.snapshot().issuer.identity;
                let source =
                    self.device_identity_for_root(&issuer.root_commitment, &issuer.device_id)?;
                self.account_db()?.materialize_shared_group_member(
                    &state.view().group_id,
                    &source,
                    issuer,
                )?;
                if distribution.version == 4 {
                    self.import_group_key_for_identity(bytes, &source)?;
                    return Ok(changed);
                }
                let checkpoint = crate::group::group_key_checkpoint(
                    &distribution.group_id,
                    &source,
                    distribution.group_key_epoch,
                    "recv",
                    distribution.group_state_hash.as_deref(),
                )?;
                let marker = format!(
                    "group/bootstrap-key/{}",
                    ramflux_protocol::hash_base64url(
                        "ramflux.group.bootstrap.key-id.v1",
                        checkpoint.as_bytes()
                    )
                );
                let fingerprint = ramflux_protocol::hash_base64url(
                    "ramflux.group.bootstrap.key-seed.v1",
                    &distribution.sender_key_seed,
                );
                if self
                    .account_db()?
                    .load_actor_state::<String>(&marker)?
                    .is_some_and(|old| old != fingerprint)
                {
                    return Err(invalid("group bootstrap key changed within the same epoch"));
                }
                // Repeated snapshots must never reset an already advanced receiver ratchet.
                if self.projection_checkpoint(&checkpoint)?.is_none() {
                    self.import_group_key_for_identity(bytes, &source)?;
                }
                self.account_db()?.persist_actor_state(&marker, &fingerprint)?;
            }
            Ok(changed)
        })
    }
}

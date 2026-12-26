// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Own-device replication of the agent record (AGENT-IDENTITY-01 E3, contract 4 and D8). A change
//! made on this device is broadcast to the other devices of the owner root as
//! `AgentHostPacket.metadata` on the `AgentSync` control. A receiver applies it through
//! `agent_record::apply_metadata`, after `client/agent_custody.rs` authorized the sender.
use crate::agent_record::{
    AgentRecordStore, Changes, LIFECYCLE_ACTIVE, LIFECYCLE_RETIRED, StoredAgentRecord,
    apply_metadata, edit_record, metadata_of, parse_cursor, retire,
};
use crate::bus::own_device_copy;
use crate::client::generated_control::control_from_payload;
use crate::client::own_device_copy::{OwnMessageInput, OwnPayloadKind};
use crate::custody::PrimaryVault;
use crate::custody::agent_creation::expected_scope;
use crate::custody::agent_creation::retire_agent_material;
use crate::{RamfluxClient, SdkError};
use prost::Message as _;
use ramflux_protocol::custody::DeviceRef;
use ramflux_protocol::message as g;
use ramflux_protocol::message::{AgentAccessPolicy, AgentPersona, EventIdentity};

/// Domain of the local message id of one metadata packet.
const SEND_DOMAIN: &str = "ramflux.sdk.agent_metadata_packet.v1";
const PROFILE_SEND_DOMAIN: &str = "ramflux.sdk.agent_profile_packet.v1";
const TARGETED_METADATA_ID_PREFIX: &str = "agent-metadata:";
const TARGETED_PROFILE_ID_PREFIX: &str = "agent-profile:";

/// Filename written under `<data_root>/custody_accounts/<agent_account_id>/` when the hosting
/// desktop re-signs an updated `AgentProfileEnvelope` (e.g. toggling `voice_enabled`).
pub(crate) const PUBLISHED_AGENT_PROFILE_FILE: &str = "published_agent_profile.json";

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
enum BroadcastStamp {
    Audience { change_seq: u64, siblings: std::collections::BTreeSet<String> },
    LegacySeq(u64),
}

/// Refuses an edit that the owner did not confirm on this device (contract 2: `confirmed` must be
/// present and true).
fn require_confirmed(confirmed: Option<bool>) -> Result<(), SdkError> {
    if confirmed == Some(true) {
        Ok(())
    } else {
        Err(SdkError::AgentCreationRefused("confirmation_required"))
    }
}

fn targeted_metadata_id(body: &[u8], sibling_key: &str) -> String {
    let mut id_input =
        Vec::with_capacity(body.len().saturating_add(sibling_key.len()).saturating_add(1));
    id_input.extend_from_slice(body);
    id_input.push(b':');
    id_input.extend_from_slice(sibling_key.as_bytes());
    format!(
        "{TARGETED_METADATA_ID_PREFIX}{}",
        ramflux_protocol::hash_base64url(SEND_DOMAIN, &id_input)
    )
}

fn targeted_profile_id(body: &[u8], sibling_key: &str) -> String {
    let mut id_input =
        Vec::with_capacity(body.len().saturating_add(sibling_key.len()).saturating_add(1));
    id_input.extend_from_slice(body);
    id_input.push(b':');
    id_input.extend_from_slice(sibling_key.as_bytes());
    format!(
        "{TARGETED_PROFILE_ID_PREFIX}{}",
        ramflux_protocol::hash_base64url(PROFILE_SEND_DOMAIN, &id_input)
    )
}

fn qualified(device: &DeviceRef) -> g::QualifiedDevice {
    g::QualifiedDevice {
        account_anchor: device.account_anchor.clone(),
        device_id: device.device_id.clone(),
        device_epoch: device.device_epoch,
    }
}

impl RamfluxClient {
    /// The agent record store of the unlocked human account of this client.
    /// # Errors
    /// Refuses a client without an unlocked human account.
    pub(crate) fn agent_record_store(&self) -> Result<AgentRecordStore, SdkError> {
        Ok(AgentRecordStore::at(self.agent_creation_store()?.agent_record_dir()))
    }

    /// This device as a record author: its root, device id and current epoch.
    ///
    /// The directory or roster epoch wins. A device that has not published either yet still
    /// knows the epoch on its own branch, which is what a local block decision has to stamp.
    pub(crate) fn own_device_ref(&self) -> Result<DeviceRef, SdkError> {
        let own = self.owned_device_identity()?;
        let device_epoch = match self.device_epoch_of(&own) {
            Ok(epoch) => epoch,
            Err(SdkError::InboundPending(reason))
                if reason == "agent custody device epoch missing" =>
            {
                self.local_branch_epoch(&own)?
            }
            Err(error) => return Err(error),
        };
        Ok(DeviceRef {
            account_anchor: own.root_commitment().into(),
            device_id: own.device_id().into(),
            device_epoch,
        })
    }

    fn local_branch_epoch(
        &self,
        own: &ramflux_crypto::RootQualifiedDeviceRef,
    ) -> Result<u64, SdkError> {
        let branch = self
            .device_branch
            .as_ref()
            .ok_or_else(|| SdkError::InboundPending("agent custody device epoch missing".into()))?;
        if branch.device_id != own.device_id() || branch.device_epoch == 0 {
            return Err(SdkError::InboundPending("agent custody device epoch missing".into()));
        }
        Ok(branch.device_epoch)
    }

    /// Persona edit on this device (contract 2 `AgentPersonaEdit`). `base` must be the stored
    /// identity; the change is broadcast to the other owner devices.
    /// # Errors
    /// `confirmation_required` without `confirmed`, `stale_base`, `agent_not_found`,
    /// `agent_retired`, and the persona refusals of `check_persona`.
    pub(crate) fn agent_persona_edit(
        &self,
        agent: &str,
        base: &EventIdentity,
        persona: AgentPersona,
        confirmed: Option<bool>,
        now: u64,
    ) -> Result<StoredAgentRecord, SdkError> {
        require_confirmed(confirmed)?;
        let author = self.own_device_ref()?;
        let record =
            edit_record(&self.agent_record_store()?, agent, base, &author, now, |record| {
                record.persona = persona;
            })?;
        let _ = self.fanout_agent_metadata(&record, now)?;
        Ok(record)
    }

    /// Access edit on this device (contract 2 `AgentAccessSet`), broadcast like the persona edit.
    /// # Errors
    /// As `agent_persona_edit`, with `access_policy_invalid` for a policy outside the closed shapes.
    pub(crate) fn agent_access_set(
        &self,
        agent: &str,
        base: &EventIdentity,
        access: AgentAccessPolicy,
        confirmed: Option<bool>,
        now: u64,
    ) -> Result<StoredAgentRecord, SdkError> {
        require_confirmed(confirmed)?;
        let author = self.own_device_ref()?;
        let record =
            edit_record(&self.agent_record_store()?, agent, base, &author, now, |record| {
                record.access = access;
            })?;
        let _ = self.fanout_agent_metadata(&record, now)?;
        Ok(record)
    }

    /// `agent.delete` (contract 2 `AgentMutation`, decision r22 item 2): only a record in state `U`
    /// can be deleted. The agent's vault items and local account go first (repeatable), then the
    /// retirement is written and broadcast (`identity_retired`).
    /// # Errors
    /// `confirmation_required` without `confirmed`; `unsupported` for any state but `U`;
    /// `agent_not_found`; the vault and store refusals.
    pub(crate) fn agent_delete(
        &self,
        vault: &dyn PrimaryVault,
        agent: &str,
        confirmed: Option<bool>,
        now: u64,
    ) -> Result<StoredAgentRecord, SdkError> {
        require_confirmed(confirmed)?;
        let current = self.agent_record_get(agent)?;
        if current.lifecycle != LIFECYCLE_ACTIVE {
            return Err(SdkError::AgentCreationRefused("unsupported"));
        }
        retire_agent_material(&self.agent_creation_store()?, vault, agent)?;
        self.agent_retire(agent, &current.identity, Some(true), now)
    }

    /// Retires the record on this device and broadcasts the retirement (`identity_retired`).
    /// # Errors
    /// As `agent_persona_edit`.
    pub(crate) fn agent_retire(
        &self,
        agent: &str,
        base: &EventIdentity,
        confirmed: Option<bool>,
        now: u64,
    ) -> Result<StoredAgentRecord, SdkError> {
        require_confirmed(confirmed)?;
        let author = self.own_device_ref()?;
        let record = retire(&self.agent_record_store()?, agent, base, &author, now)?;
        let _ = self.fanout_agent_metadata(&record, now)?;
        Ok(record)
    }

    /// Sets the parent link and broadcasts the record. The same parent is left as it is.
    ///
    /// # Errors
    /// `agent_not_found`, `agent_retired`, `stale_base`, and the store's refusals.
    pub(crate) fn agent_set_parent(
        &self,
        agent: &str,
        parent: Option<String>,
        now: u64,
    ) -> Result<StoredAgentRecord, SdkError> {
        let current = self.agent_record_get(agent)?;
        if current.parent == parent {
            return Ok(current);
        }
        let author = self.own_device_ref()?;
        let record = edit_record(
            &self.agent_record_store()?,
            agent,
            &current.identity,
            &author,
            now,
            |record| {
                record.parent = parent;
            },
        )?;
        let _ = self.fanout_agent_metadata(&record, now)?;
        Ok(record)
    }

    /// Updates `voice_enabled` / `voice_preset` on `agent` and fans out the updated metadata
    /// across all live `Sync`-authorized sibling devices of this owner root.
    ///
    /// # Errors
    /// `agent_not_found`, `agent_retired`, `stale_base`, or closed-shape validation refusals.
    #[allow(clippy::option_option)]
    pub(crate) fn agent_set_voice(
        &self,
        agent: &str,
        voice_enabled: Option<bool>,
        voice_preset: Option<Option<String>>,
        now: u64,
    ) -> Result<StoredAgentRecord, SdkError> {
        let current = self.agent_record_get(agent)?;
        let next_enabled = voice_enabled.or(current.voice_enabled);
        let next_preset = match voice_preset {
            Some(preset) => preset,
            None => current.voice_preset.clone(),
        };
        if next_enabled == current.voice_enabled && next_preset == current.voice_preset {
            return Ok(current);
        }
        let author = self.own_device_ref()?;
        let record = edit_record(
            &self.agent_record_store()?,
            agent,
            &current.identity,
            &author,
            now,
            |record| {
                record.voice_enabled = next_enabled;
                record.voice_preset = next_preset;
            },
        )?;
        let _ = self.fanout_agent_metadata(&record, now)?;
        Ok(record)
    }

    /// Advances the record identity and fans out metadata when `agent.pause` / `agent.resume` /
    /// `agent.update` toggles `enabled` (which changes `voice_call_capable`).
    ///
    /// # Errors
    /// Returns store or validation refusals.
    pub(crate) fn agent_broadcast_enabled_change(
        &self,
        agent: &str,
        enabled: bool,
        now: u64,
    ) -> Result<StoredAgentRecord, SdkError> {
        let current = self.agent_record_get(agent)?;
        let author = self.own_device_ref()?;
        let record = edit_record(
            &self.agent_record_store()?,
            agent,
            &current.identity,
            &author,
            now,
            |record| {
                record.enabled = Some(enabled);
            },
        )?;
        let _ = self.fanout_agent_metadata(&record, now)?;
        Ok(record)
    }

    fn metadata_packet_bytes(
        &self,
        record: &StoredAgentRecord,
    ) -> Result<(String, Vec<u8>), SdkError> {
        let owner = self.own_account_anchor()?;
        let device = self.own_device_ref()?;
        let scope = expected_scope(&owner, &record.agent_anchor)?;
        let packet = g::AgentHostPacket {
            owner_anchor: owner.clone(),
            source: Some(qualified(&device)),
            recipient: Some(g::QualifiedDevice {
                account_anchor: owner,
                device_id: device.device_id.clone(),
                device_epoch: device.device_epoch,
            }),
            correlation_id: format!("agent-metadata:{}", record.agent_anchor),
            body: Some(g::agent_host_packet::Body::Metadata(metadata_of(record))),
        };
        let body = control_from_payload(g::control::Payload::AgentSync(packet))?.encode_to_vec();
        Ok((scope, body))
    }

    /// Fans out `record` directly per live `Sync`-authorized sibling (`stage_agent_metadata_to`)
    /// so offline historical siblings on 8-device accounts cannot stall active secondary devices,
    /// falling back to coalesced broadcast staging only when sibling authority is not yet loaded.
    pub(crate) fn fanout_agent_metadata(
        &self,
        record: &StoredAgentRecord,
        now: u64,
    ) -> Result<usize, SdkError> {
        let (scope, body) = self.metadata_packet_bytes(record)?;
        let targets = match self.own_sync_sibling_targets() {
            Ok(targets) => targets,
            Err(SdkError::NetworkingPending) => Vec::new(),
            Err(error) => return Err(error),
        };
        if targets.is_empty() {
            let id = ramflux_protocol::hash_base64url(SEND_DOMAIN, &body);
            let created_at =
                i64::try_from(now).map_err(|_| SdkError::AgentCreationRefused("clock_range"))?;
            match own_device_copy::stage_coalesced(
                self,
                OwnMessageInput {
                    payload_kind: OwnPayloadKind::Control,
                    id: &id,
                    created_at,
                    conversation: &scope,
                    body: &body,
                },
                None,
            ) {
                Ok(()) => return Ok(1),
                Err(error) if own_device_copy::is_capacity_exceeded(&error) => return Ok(0),
                Err(error) => return Err(error),
            }
        }
        let key = format!("agent-record/broadcast/{}", record.agent_anchor);
        let db = self.account_db()?;
        let mut delivered = match db.load_actor_state::<BroadcastStamp>(&key)? {
            Some(BroadcastStamp::Audience { change_seq, siblings })
                if change_seq == record.change_seq =>
            {
                siblings
            }
            _ => std::collections::BTreeSet::new(),
        };
        let mut staged = 0_usize;
        for (sibling_key, target) in &targets {
            let id = targeted_metadata_id(&body, sibling_key);
            if delivered.contains(sibling_key) && own_device_copy::status(self, &id)? != "failed" {
                continue;
            }
            if own_device_copy::coalesce_targeted_control_topic(
                self,
                &scope,
                TARGETED_METADATA_ID_PREFIX,
                &id,
                target,
                &body,
            )? {
                delivered.insert(sibling_key.clone());
                continue;
            }
            own_device_copy::clear_failed_status(self, &id)?;
            match self.stage_agent_metadata_to(record, sibling_key, target, now) {
                Ok(()) => {
                    delivered.insert(sibling_key.clone());
                    staged = staged.saturating_add(1);
                }
                Err(SdkError::InboundPending(_)) => {}
                Err(error) if own_device_copy::is_capacity_exceeded(&error) => {
                    tracing::warn!(
                        agent_anchor = %record.agent_anchor,
                        sibling = %sibling_key,
                        "targeted agent metadata copy deferred at total queue ceiling"
                    );
                }
                Err(error) => return Err(error),
            }
        }
        if !delivered.is_empty() {
            db.persist_actor_state(
                &key,
                &BroadcastStamp::Audience { change_seq: record.change_seq, siblings: delivered },
            )?;
        }
        Ok(staged)
    }

    fn stage_agent_metadata_to(
        &self,
        record: &StoredAgentRecord,
        sibling_key: &str,
        target: &ramflux_crypto::RootQualifiedDeviceRef,
        now: u64,
    ) -> Result<(), SdkError> {
        let (scope, body) = self.metadata_packet_bytes(record)?;
        let id = targeted_metadata_id(&body, sibling_key);
        let created_at = i64::try_from(now)
            .map_err(|_| SdkError::AgentCreationRefused("clock_range"))?
            .min(crate::time::now_unix_timestamp());
        own_device_copy::stage_to(
            self,
            OwnMessageInput {
                payload_kind: OwnPayloadKind::Control,
                id: &id,
                created_at,
                conversation: &scope,
                body: &body,
            },
            target,
        )
    }

    fn own_sync_sibling_targets(
        &self,
    ) -> Result<Vec<(String, ramflux_crypto::RootQualifiedDeviceRef)>, SdkError> {
        let local = self.owned_device_identity()?;
        let now = crate::custody::network_now()?;
        let current = self
            .current_custody_authority(local.root_commitment(), now)?
            .ok_or(SdkError::NetworkingPending)?;
        let mut targets = Vec::new();
        for entry in &current.envelope().body.devices {
            if entry.device_id == local.device_id() {
                continue;
            }
            let reference = DeviceRef {
                account_anchor: local.root_commitment().into(),
                device_id: entry.device_id.clone(),
                device_epoch: entry.device_epoch,
            };
            if current.authorize(&reference, "sync", now).is_err() {
                continue;
            }
            let qualified = ramflux_crypto::RootQualifiedDeviceRef::from_custody_record(
                &current,
                &entry.device_id,
            )?;
            if self
                .require_native_operation(
                    &qualified,
                    crate::client::identity_authority::NativeOperation::Sync,
                )
                .is_err()
            {
                continue;
            }
            targets.push((format!("{}:{}", entry.device_id, entry.device_epoch), qualified));
        }
        targets.sort_by(|left, right| left.0.cmp(&right.0));
        Ok(targets)
    }

    /// Sends the records this device wrote (the author is this device) to the other devices of
    /// the root once per `(change_seq, sibling)` pair, including siblings paired after creation.
    /// Records that arrived from a sibling are not echoed back.
    /// # Errors
    /// The store's and the stage's refusals; a root without a sibling sends nothing yet.
    pub(crate) fn broadcast_own_agent_records(
        &self,
        dir: std::path::PathBuf,
        now: u64,
    ) -> Result<usize, SdkError> {
        let store = crate::agent_record::AgentRecordStore::at(dir);
        let own = self.own_device_ref()?;
        let targets = self.own_sync_sibling_targets()?;
        if targets.is_empty() {
            return Ok(0);
        }
        let mut staged = 0_usize;
        let mut cursor: Option<String> = None;
        loop {
            let (records, next) = store.page(cursor.as_deref(), 100)?;
            for record in records {
                let ours = record
                    .identity
                    .author
                    .as_ref()
                    .is_some_and(|author| author.device_id == own.device_id);
                if !ours {
                    continue;
                }
                let key = format!("agent-record/broadcast/{}", record.agent_anchor);
                let db = self.account_db()?;
                let previous = db.load_actor_state::<BroadcastStamp>(&key)?;
                let mut delivered = match previous.as_ref() {
                    Some(BroadcastStamp::Audience { change_seq, siblings })
                        if *change_seq == record.change_seq =>
                    {
                        siblings.clone()
                    }
                    _ => std::collections::BTreeSet::new(),
                };
                let (scope, body) = self.metadata_packet_bytes(&record)?;
                let mut updated = false;
                for (sibling_key, target) in &targets {
                    let id = targeted_metadata_id(&body, sibling_key);
                    if delivered.contains(sibling_key)
                        && own_device_copy::status(self, &id)? != "failed"
                    {
                        continue;
                    }
                    if own_device_copy::coalesce_targeted_control_topic(
                        self,
                        &scope,
                        TARGETED_METADATA_ID_PREFIX,
                        &id,
                        target,
                        &body,
                    )? {
                        if delivered.insert(sibling_key.clone()) {
                            updated = true;
                        }
                        continue;
                    }
                    own_device_copy::clear_failed_status(self, &id)?;
                    match self.stage_agent_metadata_to(&record, sibling_key, target, now) {
                        Ok(()) => {
                            delivered.insert(sibling_key.clone());
                            staged = staged.saturating_add(1);
                            updated = true;
                        }
                        Err(SdkError::InboundPending(_)) => {}
                        Err(error) if own_device_copy::is_capacity_exceeded(&error) => {
                            tracing::warn!(
                                agent_anchor = %record.agent_anchor,
                                sibling = %sibling_key,
                                "agent metadata broadcast deferred at total queue ceiling"
                            );
                        }
                        Err(error) => return Err(error),
                    }
                }
                if updated {
                    db.persist_actor_state(
                        &key,
                        &BroadcastStamp::Audience {
                            change_seq: record.change_seq,
                            siblings: delivered,
                        },
                    )?;
                }
                staged = staged.saturating_add(self.reconcile_stored_agent_profile_copies(
                    &record.agent_anchor,
                    &targets,
                    now,
                )?);
            }
            match next {
                Some(after) => cursor = Some(after),
                None => return Ok(staged),
            }
        }
    }

    /// Re-signs an updated `AgentProfileEnvelope` (with monotonic `profile_epoch` and current
    /// `voice_call_capable`) using the hosted agent's primary `SelfSigningKey` in `vault`,
    /// observes it locally, stages Layer-6 (`PROFILE_FLOOR`) copies to live paired siblings, and
    /// atomically publishes `published_agent_profile.json` for the hosted agent account to fan out
    /// to external accepted contacts. Never mutates `AgentCreationRecord.profile_b64`.
    pub(crate) fn resign_and_stage_agent_profile(
        &self,
        vault: &dyn PrimaryVault,
        record: &StoredAgentRecord,
        now: u64,
    ) -> Result<Option<Vec<u8>>, SdkError> {
        use ramflux_protocol::{
            agent_profile::{AgentProfileV1, decode_agent_profile, encode_agent_profile},
            custody::object_hash,
            domain,
        };

        let creation_store = self.agent_creation_store()?;
        let Some(material) =
            self.load_resign_profile_material(&creation_store, vault, &record.agent_anchor, now)?
        else {
            return Ok(None);
        };
        let ResignProfileMaterial {
            agent_account_id,
            base_profile,
            human_verified,
            agent_verified,
            self_signing,
        } = material;

        let current_agent_custody_hash =
            object_hash(agent_verified.envelope()).map_err(|_| SdkError::CustodySetupInvalid)?;
        let base_epoch = if base_profile.body.agent_custody_hash == current_agent_custody_hash {
            base_profile.body.profile_epoch
        } else {
            0
        };
        let db = self.account_db()?;
        let db_key = format!("identity/agent-profile/{}", record.agent_anchor);
        let db_epoch = db
            .load_actor_state::<Vec<u8>>(&db_key)?
            .and_then(|bytes| decode_agent_profile(&bytes).ok())
            .filter(|env| env.body.agent_custody_hash == current_agent_custody_hash)
            .map_or(0, |env| env.body.profile_epoch);
        let agent_dir = creation_store.root().join("custody_accounts").join(&agent_account_id);
        let file_epoch = read_bounded_agent_profile(&agent_dir.join(PUBLISHED_AGENT_PROFILE_FILE))
            .filter(|env| env.body.agent_custody_hash == current_agent_custody_hash)
            .map_or(0, |env| env.body.profile_epoch);
        let next_epoch = base_epoch.max(db_epoch).max(file_epoch).saturating_add(1);

        let candidate_body = AgentProfileV1 {
            schema: domain::AGENT_PROFILE.into(),
            version: 1,
            agent_anchor: record.agent_anchor.clone(),
            agent_custody_hash: current_agent_custody_hash,
            custodian_anchor: human_verified.envelope().body.account_anchor.clone(),
            custodian_primary: human_verified
                .envelope()
                .body
                .master_certificate
                .body
                .primary_device_ref
                .clone(),
            kind: "headless_ai".into(),
            profile_epoch: next_epoch,
            responsibility: base_profile.body.responsibility,
            provider: record
                .provider
                .clone()
                .filter(|s| !s.is_empty() && s.len() <= 64)
                .unwrap_or(base_profile.body.provider),
            model: record
                .model
                .clone()
                .filter(|s| !s.is_empty() && s.len() <= 128)
                .unwrap_or(base_profile.body.model),
            persona_version: base_profile.body.persona_version,
            persona_hash: base_profile.body.persona_hash,
            voice_call_capable: Some(record.voice_call_capable()),
        };
        let Ok(signed) =
            self_signing.sign_agent_profile(candidate_body, &agent_verified, &human_verified, now)
        else {
            return Ok(None);
        };
        let profile_bytes =
            encode_agent_profile(&signed).map_err(|_| SdkError::CustodySetupInvalid)?;

        let _ = self.observe_verified_agent_profile(
            &profile_bytes,
            &agent_verified,
            &human_verified,
            now,
        )?;
        if agent_dir.is_dir() {
            let _ = crate::custody::agent_creation::write_json_atomic(
                &agent_dir,
                PUBLISHED_AGENT_PROFILE_FILE,
                &profile_bytes,
            );
        }
        let _ = self.stage_resigned_agent_profile_copies(
            &record.agent_anchor,
            &signed.body.agent_custody_hash,
            &profile_bytes,
            next_epoch,
            now,
        )?;
        Ok(Some(profile_bytes))
    }

    fn load_resign_profile_material(
        &self,
        creation_store: &crate::custody::agent_creation::AgentCreationStore,
        vault: &dyn PrimaryVault,
        agent_anchor: &str,
        now: u64,
    ) -> Result<Option<ResignProfileMaterial>, SdkError> {
        use ramflux_protocol::{agent_profile::decode_agent_profile, decode_base64url};

        let mut best: Option<(u64, String, ramflux_protocol::agent_profile::AgentProfileEnvelope)> =
            None;
        for item in creation_store.records()? {
            let Some(account_id) = item.account_id.as_ref() else { continue };
            let Some(profile_b64) = item.profile_b64.as_deref() else { continue };
            let Ok(raw) = decode_base64url(profile_b64) else { continue };
            let Ok(decoded) = decode_agent_profile(&raw) else { continue };
            if decoded.body.agent_anchor != agent_anchor {
                continue;
            }
            if best.as_ref().is_none_or(|(range, _, _)| item.master_range >= *range) {
                best = Some((item.master_range, account_id.clone(), decoded));
            }
        }
        let Some((_, agent_account_id, base_profile)) = best else {
            return Ok(None);
        };
        let own_anchor = self.own_account_anchor()?;
        let human_verified =
            if let Some(verified) = self.current_custody_authority(&own_anchor, now)? {
                verified
            } else {
                let Some(born) = self.born_v3_account.as_ref() else {
                    return Ok(None);
                };
                born.verified().clone()
            };
        let agent_verified =
            if let Some(verified) = self.current_custody_authority(agent_anchor, now)? {
                verified
            } else if let Ok(loaded) =
                crate::custody::load_data_account(creation_store.root(), &agent_account_id, now)
            {
                loaded.verified().clone()
            } else {
                return Ok(None);
            };
        let reference = crate::custody::custody_vault_reference(
            creation_store.root(),
            &agent_account_id,
            agent_anchor,
        )?;
        let Ok(self_signing) = vault.load_primary(&reference) else {
            return Ok(None);
        };
        Ok(Some(ResignProfileMaterial {
            agent_account_id,
            base_profile,
            human_verified,
            agent_verified,
            self_signing,
        }))
    }

    fn reconcile_stored_agent_profile_copies(
        &self,
        agent_anchor: &str,
        targets: &[(String, ramflux_crypto::RootQualifiedDeviceRef)],
        now: u64,
    ) -> Result<usize, SdkError> {
        let db = self.account_db()?;
        let Some(profile_bytes) =
            db.load_actor_state::<Vec<u8>>(&format!("identity/agent-profile/{agent_anchor}"))?
        else {
            return Ok(0);
        };
        let Ok(decoded) = ramflux_protocol::agent_profile::decode_agent_profile(&profile_bytes)
        else {
            return Ok(0);
        };
        if decoded.body.agent_anchor != agent_anchor || decoded.body.profile_epoch == 0 {
            return Ok(0);
        }
        if let Some(current_agent) = self.current_custody_authority(agent_anchor, now)? {
            let Ok(expected_hash) =
                ramflux_protocol::custody::object_hash(current_agent.envelope())
            else {
                return Ok(0);
            };
            if decoded.body.agent_custody_hash != expected_hash {
                return Ok(0);
            }
        }
        self.fanout_agent_profile_copies_to_targets(
            agent_anchor,
            &decoded.body.agent_custody_hash,
            &profile_bytes,
            decoded.body.profile_epoch,
            targets,
            now,
        )
    }

    fn stage_resigned_agent_profile_copies(
        &self,
        agent_anchor: &str,
        agent_custody_hash: &str,
        profile_bytes: &[u8],
        profile_epoch: u64,
        now: u64,
    ) -> Result<usize, SdkError> {
        let targets = match self.own_sync_sibling_targets() {
            Ok(targets) => targets,
            Err(SdkError::NetworkingPending) => Vec::new(),
            Err(error) => return Err(error),
        };
        if !targets.is_empty() {
            return self.fanout_agent_profile_copies_to_targets(
                agent_anchor,
                agent_custody_hash,
                profile_bytes,
                profile_epoch,
                &targets,
                now,
            );
        }
        let control_bytes = control_from_payload(g::control::Payload::Avatar(g::AvatarAuthor {
            signed_record_json: profile_bytes.to_vec(),
        }))?
        .encode_to_vec();
        let profile_scope = format!("agent-profile:{agent_anchor}");
        let created_at =
            i64::try_from(now).map_err(|_| SdkError::AgentCreationRefused("clock_range"))?;
        let id = ramflux_protocol::hash_base64url(PROFILE_SEND_DOMAIN, &control_bytes);
        match own_device_copy::stage_coalesced(
            self,
            OwnMessageInput {
                payload_kind: OwnPayloadKind::Control,
                id: &id,
                created_at,
                conversation: &profile_scope,
                body: &control_bytes,
            },
            None,
        ) {
            Ok(()) => Ok(1),
            Err(error) if own_device_copy::is_capacity_exceeded(&error) => Ok(0),
            Err(error) => Err(error),
        }
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal per-custody-hash profile sibling fanout"
    )]
    fn fanout_agent_profile_copies_to_targets(
        &self,
        agent_anchor: &str,
        agent_custody_hash: &str,
        profile_bytes: &[u8],
        profile_epoch: u64,
        targets: &[(String, ramflux_crypto::RootQualifiedDeviceRef)],
        now: u64,
    ) -> Result<usize, SdkError> {
        let control_bytes = control_from_payload(g::control::Payload::Avatar(g::AvatarAuthor {
            signed_record_json: profile_bytes.to_vec(),
        }))?
        .encode_to_vec();
        let profile_scope = format!("agent-profile:{agent_anchor}");
        let created_at = i64::try_from(now)
            .map_err(|_| SdkError::AgentCreationRefused("clock_range"))?
            .min(crate::time::now_unix_timestamp());
        let stamp_prefix = format!("agent-profile/copy-broadcast/{agent_anchor}/");
        let stamp_key = format!("{stamp_prefix}{agent_custody_hash}");
        let db = self.account_db()?;
        let mut delivered = match db.load_actor_state::<BroadcastStamp>(&stamp_key)? {
            Some(BroadcastStamp::Audience { change_seq, siblings })
                if change_seq == profile_epoch =>
            {
                siblings
            }
            _ => std::collections::BTreeSet::new(),
        };
        let mut staged = 0_usize;
        let mut updated = false;
        for (sibling_key, target) in targets {
            let id = targeted_profile_id(&control_bytes, sibling_key);
            if delivered.contains(sibling_key) && own_device_copy::status(self, &id)? != "failed" {
                continue;
            }
            if own_device_copy::coalesce_targeted_control_topic(
                self,
                &profile_scope,
                TARGETED_PROFILE_ID_PREFIX,
                &id,
                target,
                &control_bytes,
            )? {
                if delivered.insert(sibling_key.clone()) {
                    updated = true;
                }
                continue;
            }
            own_device_copy::clear_failed_status(self, &id)?;
            match own_device_copy::stage_to(
                self,
                OwnMessageInput {
                    payload_kind: OwnPayloadKind::Control,
                    id: &id,
                    created_at,
                    conversation: &profile_scope,
                    body: &control_bytes,
                },
                target,
            ) {
                Ok(()) => {
                    delivered.insert(sibling_key.clone());
                    staged = staged.saturating_add(1);
                    updated = true;
                }
                Err(SdkError::InboundPending(_)) => {}
                Err(error) if own_device_copy::is_capacity_exceeded(&error) => {
                    tracing::warn!(
                        agent_anchor = %agent_anchor,
                        sibling = %sibling_key,
                        "targeted agent profile copy deferred at total queue ceiling"
                    );
                }
                Err(error) => return Err(error),
            }
        }
        if updated {
            for old_key in db.actor_state_keys(&stamp_prefix)? {
                if old_key != stamp_key {
                    db.remove_actor_state(&old_key)?;
                }
            }
            db.remove_actor_state(&format!("agent-profile/copy-broadcast/{agent_anchor}"))?;
            db.persist_actor_state(
                &stamp_key,
                &BroadcastStamp::Audience { change_seq: profile_epoch, siblings: delivered },
            )?;
        }
        Ok(staged)
    }

    /// One page of the agent records of this root (contract 2 `AgentList`).
    /// # Errors
    /// The store's listing and record refusals.
    pub(crate) fn agent_record_page(
        &self,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<(Vec<StoredAgentRecord>, Option<String>), SdkError> {
        self.agent_record_store()?.page(cursor, usize::try_from(limit).unwrap_or(usize::MAX))
    }

    /// The changes of this root after `cursor` (contract 2 `AgentWatch`, decision r22 item 1).
    /// # Errors
    /// `journal_cursor_invalid` for a malformed or future cursor, and the store's refusals.
    pub(crate) fn agent_record_changes(&self, cursor: &str) -> Result<Changes, SdkError> {
        self.agent_record_store()?.changes(parse_cursor(cursor)?)
    }

    /// The current change cursor of this root (the head); the value `agent.list` returns so that a
    /// watch can start where the list ends.
    /// # Errors
    /// The store's listing refusals.
    pub(crate) fn agent_record_head(&self) -> Result<u64, SdkError> {
        self.agent_record_store()?.head()
    }

    /// One stored agent record (contract 2 `AgentGet`).
    /// # Errors
    /// `agent_not_found` for no record of that agent on this root.
    pub(crate) fn agent_record_get(&self, agent: &str) -> Result<StoredAgentRecord, SdkError> {
        self.agent_record_store()?
            .load(agent)?
            .ok_or(SdkError::AgentCreationRefused("agent_not_found"))
    }

    /// Applies one authorized metadata body to this device's store (`EventOrder`, see
    /// `agent_record::apply_metadata`). Returns whether the stored record changed.
    /// # Errors
    /// The refusals of `apply_metadata` and the store.
    pub(crate) fn receive_agent_metadata(
        &self,
        metadata: &g::AgentMetadata,
    ) -> Result<bool, SdkError> {
        let owner = self.own_account_anchor()?;
        let changed = apply_metadata(&self.agent_record_store()?, &owner, metadata)?;
        if changed {
            if let Ok(db) = self.account_db() {
                let head = self.agent_record_head().unwrap_or(0);
                db.persist_actor_state(
                    &format!("agent-record/received/{}", metadata.agent_anchor),
                    &serde_json::json!({
                        "agent_anchor": metadata.agent_anchor,
                        "head": head,
                    }),
                )?;
            }
            // The file is already stored. Failing this call would skip a later retry that sees
            // the same record as not newer, so a refused acceptance waits for maintenance.
            if let Err(error) = self.accept_own_agent_anchor(&metadata.agent_anchor) {
                tracing::warn!(%error, "own-agent contact acceptance deferred");
            }
        }
        // Every receive retries a destroy that an earlier receive could not finish.
        self.destroy_retired_material(&metadata.agent_anchor)?;
        Ok(changed)
    }

    /// A retired record destroys this device's vault items for that agent. The phone has the
    /// record and no local agent account, which is not an error. No vault leaves the items for
    /// a later receive that has one.
    fn destroy_retired_material(&self, agent: &str) -> Result<(), SdkError> {
        let Some(record) = self.agent_record_store()?.load(agent)? else {
            return Ok(());
        };
        if record.lifecycle != LIFECYCLE_RETIRED {
            return Ok(());
        }
        let Some(vault) = &self.born_v3_vault else {
            return Ok(());
        };
        match retire_agent_material(&self.agent_creation_store()?, vault.as_ref(), agent) {
            Err(SdkError::AgentCreationRefused("agent_not_found")) => Ok(()),
            other => other,
        }
    }
}

struct ResignProfileMaterial {
    agent_account_id: String,
    base_profile: ramflux_protocol::agent_profile::AgentProfileEnvelope,
    human_verified: ramflux_crypto::custody::VerifiedRecord,
    agent_verified: ramflux_crypto::custody::VerifiedRecord,
    self_signing: ramflux_crypto::custody::SelfSigningKey,
}

fn read_bounded_agent_profile(
    path: &std::path::Path,
) -> Option<ramflux_protocol::agent_profile::AgentProfileEnvelope> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(ramflux_protocol::agent_profile::MAX_AGENT_PROFILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > ramflux_protocol::agent_profile::MAX_AGENT_PROFILE_BYTES {
        return None;
    }
    ramflux_protocol::agent_profile::decode_agent_profile(&bytes).ok()
}

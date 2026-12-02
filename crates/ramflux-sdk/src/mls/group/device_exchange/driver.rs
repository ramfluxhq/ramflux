// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Bounded scheduler turns; network retries always reauthorize the persisted binding.

use super::super::{GroupEngine, Parts, commit};
use super::{
    ACTIVE, Exchange, OFFER, PREPARED, PROOF, RECORDS, RETRY_MS, SIGNED, SdkError, Store,
    TARGET_WINDOW, TerminalState, authorize_pair, endpoint, expire, g, group_id, host, join,
    local_device, reconcile, refused, save, stage, target_roster, terminal, validate,
};

fn bytes(value: &serde_json::Value, name: &str) -> Result<Vec<u8>, SdkError> {
    host::b64_bytes(
        value
            .get(name)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| refused("device helper response"))?,
    )
}

fn present(store: &Store, packet: &g::OwnGroupDeviceExchange) -> Result<bool, SdkError> {
    let target = endpoint(packet.target.as_ref())?;
    Ok(store
        .roster(&group_id(packet)?)?
        .iter()
        .any(|row| row.anchor == target.account_anchor && row.devices.contains(&target.device_id)))
}

impl GroupEngine<'_> {
    pub(crate) async fn poll_device_exchanges(&self, now: u64) -> Result<(), SdkError> {
        let store = self.store_handle()?;
        let local = local_device(self.client)?;
        reconcile::schedule(self.client, &store, &local, now)?;
        reconcile::start(self.client, &store, &local, now)?;
        let active: Vec<[u8; 32]> = store.read(ACTIVE, b"all")?.unwrap_or_default();
        for key in active.into_iter().take(8) {
            let Some(mut record) = store.read::<Exchange>(RECORDS, &key)? else {
                continue;
            };
            let original = record.clone();
            if let Err(error) = self.drive_exchange(&store, &local, &mut record, now).await {
                tracing::debug!(group_id = %host::b64(&record.packet.group_id), %error, "own-device group exchange deferred");
                // Rotate even a deferred record so a bad peer cannot starve the bounded window.
                save(&store, &original)?;
            }
        }
        Ok(())
    }

    async fn drive_exchange(
        &self,
        store: &Store,
        local: &g::QualifiedDevice,
        record: &mut Exchange,
        now: u64,
    ) -> Result<(), SdkError> {
        let id = group_id(&record.packet)?;
        let is_source = record.packet.source.as_ref() == Some(local);
        if record.terminal.is_some() {
            return Ok(());
        }
        if self.observe_exchange_joined(store, local, record)? {
            return Ok(());
        }
        if record.packet.expires_at_ms <= now {
            return expire(store, local, record);
        }
        authorize_pair(self.client, &record.packet)?;
        let incoming = if is_source {
            matches!(record.packet.phase, PREPARED | SIGNED)
        } else {
            matches!(record.packet.phase, OFFER | PROOF)
        };
        if incoming {
            self.advance_exchange(store, record, now).await?;
        }
        if is_source && record.packet.phase == SIGNED {
            return save(store, record);
        }
        if now.saturating_sub(record.last_sent_ms) >= RETRY_MS {
            stage(self.client, &record.packet, now)?;
            record.last_sent_ms = now;
            if is_source && record.packet.phase == OFFER {
                tracing::debug!(group_id = %host::b64(&id), "own-device group offer staged");
            }
        }
        save(store, record)
    }

    async fn advance_exchange(
        &self,
        store: &Store,
        record: &mut Exchange,
        now: u64,
    ) -> Result<(), SdkError> {
        let id = group_id(&record.packet)?;
        let join_pk: [u8; 32] =
            record.packet.join_pk.as_slice().try_into().map_err(|_| refused("join key"))?;
        match record.packet.phase {
            OFFER => self.prepare_exchange(store, record, &id, join_pk, now),
            PREPARED => {
                let opened = target_roster(self.client, &record.packet)?;
                let group = commit::load_group(store, &id)?;
                require_group_binding(&group, &record.packet)?;
                authorize_pair(self.client, &record.packet)?;
                let proof = join::prepare_device_proof(&group, &record.packet.key_package, opened)?;
                record.packet.roster = bytes(&proof, "roster")?;
                record.packet.phase = PROOF;
                record.last_sent_ms = 0;
                validate(&record.packet)?;
                save(store, record)
            }
            PROOF => {
                target_roster(self.client, &record.packet)?;
                let pending = store.staging();
                authorize_pair(self.client, &record.packet)?;
                let signed = join::sign_device_request(
                    self.client,
                    &pending,
                    &id,
                    &join_pk,
                    &record.packet.roster,
                )?;
                record.packet.join_request = bytes(&signed, "join_request")?;
                record.packet.phase = SIGNED;
                record.last_sent_ms = 0;
                validate(&record.packet)?;
                save(&pending, record)?;
                pending.commit_projection()
            }
            SIGNED => {
                if record.submitted {
                    return Ok(());
                }
                // Re-read both current authority and the applied roster on every retry.
                let opened = target_roster(self.client, &record.packet)?;
                let group = commit::load_group(store, &id)?;
                require_group_binding(&group, &record.packet)?;
                if self.observe_exchange_joined(store, &local_device(self.client)?, record)? {
                    return Ok(());
                }
                let request =
                    ramflux_crypto::large_group::JoinRequest::decode(&record.packet.join_request)
                        .map_err(|_| refused("device join request encoding"))?;
                if request.key_package != record.packet.key_package {
                    return Err(refused("device join KeyPackage changed"));
                }
                let last: u64 = store.read("rf/lg/device-exchange-submit-at", b"all")?.unwrap_or(0);
                if now.saturating_sub(last) < RETRY_MS {
                    return Err(host::fail("rate_limited", "device exchange submission pacing"));
                }
                store.write("rf/lg/device-exchange-submit-at", b"all", &now)?;
                let parts =
                    Parts { mls: self.runtime.mls(), store, root: join::data_root(self.client)? };
                authorize_pair(self.client, &record.packet)?;
                join::submit_signed_device(&parts, &group, request, &opened, now).await?;
                record.submitted = true;
                save(store, record)
            }
            _ => Err(refused("device exchange phase")),
        }
    }

    fn observe_exchange_joined(
        &self,
        store: &Store,
        local: &g::QualifiedDevice,
        record: &mut Exchange,
    ) -> Result<bool, SdkError> {
        self.client.account_db()?.join_write(|| {
            let joined = if record.packet.source.as_ref() == Some(local) {
                present(store, &record.packet)?
            } else {
                store
                    .group(&group_id(&record.packet)?)?
                    .is_some_and(|group| group.member && !group.removed)
            };
            if joined {
                terminal(store, record, TerminalState::Joined)?;
            }
            Ok(joined)
        })
    }

    fn prepare_exchange(
        &self,
        store: &Store,
        record: &mut Exchange,
        id: &[u8; 32],
        join_pk: [u8; 32],
        now: u64,
    ) -> Result<(), SdkError> {
        let pending_rows = store.pending()?;
        if !pending_rows.iter().any(|row| row.group_id == *id) {
            let active: Vec<[u8; 32]> = store.read(ACTIVE, b"all")?.unwrap_or_default();
            let prepared = active.iter().try_fold(0usize, |count, key| {
                let row = store.read::<Exchange>(RECORDS, key)?;
                Ok::<_, SdkError>(
                    count
                        + usize::from(row.is_some_and(|row| {
                            row.packet.phase >= PREPARED
                                && row.packet.target == record.packet.target
                        })),
                )
            })?;
            if pending_rows.len() >= 84 || prepared >= TARGET_WINDOW {
                return Err(host::fail("rate_limited", "device exchange pending window"));
            }
        }
        authorize_pair(self.client, &record.packet)?;
        let pending = store.staging();
        let prepared = join::prepare_device(
            self.client,
            self.runtime.mls(),
            &pending,
            *id,
            &record.packet.host_node,
            join_pk,
            now,
        )?;
        record.packet.key_package = bytes(&prepared, "key_package")?;
        record.packet.roster = bytes(&prepared, "roster")?;
        record.packet.phase = PREPARED;
        record.last_sent_ms = 0;
        validate(&record.packet)?;
        save(&pending, record)?;
        pending.commit_projection()
    }
}

fn require_group_binding(
    group: &super::super::store::GroupRow,
    packet: &g::OwnGroupDeviceExchange,
) -> Result<(), SdkError> {
    if !group.member
        || group.removed
        || group.dissolved_seq.is_some()
        || group.applied_seq != group.log_seq
        || group.host_node_id != packet.host_node
        || group.join_pk.as_slice() != packet.join_pk
    {
        return Err(refused("device exchange member group binding"));
    }
    Ok(())
}

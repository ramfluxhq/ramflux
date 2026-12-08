// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bind encrypted routes to verified root-qualified devices and recheck current revocation.
//!
//! Delivery rechecks one owner per wake. The periodic revocation sweep is batched and bounded:
//! each call checks at most [`PUSH_ROUTE_SWEEP_LIMIT`] owners in batches of
//! [`PUSH_ROUTE_AUTHORITY_BATCH`], resuming where the previous call stopped.
use super::{DevicePushRoute, NOTIFY_ROUTE_TABLE, NotifyRedbStore, PushProviderKind, routes};
use crate::{DeviceAuthKeyResponse, NodeCoreError};
use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
pub(super) const OWNERS: TableDefinition<&str, &[u8]> =
    TableDefinition::new("notify_route_authority_v1");
/// Per-device `(client sequence, set at)` of the last deregistration. It only has to outlive a
/// registration still in flight (control freshness 30 s, gateway bound 10 s), so it expires
/// [`PUSH_ROUTE_FENCE_SECONDS`] after it was set, by notify's own clock, and the retention
/// sweep deletes it. A wrong client clock therefore delays registration by at most that long.
const FENCES: TableDefinition<&str, (u64, u64)> = TableDefinition::new("notify_route_fence_v2");
/// Lifetime of a deregistration fence.
pub const PUSH_ROUTE_FENCE_SECONDS: u64 = 600;
/// Persistent per-provider sequence high-water and the next route generation.
const HIGH_WATER: TableDefinition<&str, &[u8]> = TableDefinition::new("notify_route_high_water_v1");
/// Owners per authority lookup request.
pub const PUSH_ROUTE_AUTHORITY_BATCH: usize = 256;
/// Owners checked per revocation sweep call.
pub const PUSH_ROUTE_SWEEP_LIMIT: usize = 1_024;
pub(super) type RouteAuthorizer =
    dyn Fn(&[DeviceAuthKeyResponse]) -> Result<Vec<bool>, NodeCoreError> + Send + Sync;
fn error(value: impl std::fmt::Display) -> NodeCoreError {
    NodeCoreError::Redb(value.to_string())
}
pub(super) fn initialize(tx: &redb::WriteTransaction) -> Result<(), NodeCoreError> {
    tx.open_table(OWNERS).map_err(error)?;
    tx.open_table(FENCES).map_err(error)?;
    tx.open_table(HIGH_WATER).map_err(error)?;
    Ok(())
}
fn context(target: &str) -> Vec<u8> {
    format!("ramflux.notify.route_owner.v1\0{target}").into_bytes()
}

/// Owner binding for one delivery id. A first registration is `Absent`.
enum RegisteredOwner {
    Absent,
    Same,
    Foreign,
}

impl NotifyRedbStore {
    /// Only feature-gated synthetic provider fixtures may omit a real device owner.
    #[cfg(feature = "itest-http")]
    pub fn allow_itest_unbound_push_routes(&mut self) {
        self.allow_itest_unbound_routes = true;
    }

    /// Installs a per-device authority lookup (each check is a batch of one).
    pub fn set_push_route_authorizer<F>(&mut self, authorize: F)
    where
        F: Fn(&DeviceAuthKeyResponse) -> Result<bool, NodeCoreError> + Send + Sync + 'static,
    {
        self.route_authorizer = Some(Box::new(move |owners: &[DeviceAuthKeyResponse]| {
            owners.iter().map(&authorize).collect()
        }));
    }

    /// Production installs an authoritative batched router lookup before accepting or
    /// dispatching routes. The result must hold one verdict per owner, in order.
    pub fn set_push_route_batch_authorizer<F>(&mut self, authorize: F)
    where
        F: Fn(&[DeviceAuthKeyResponse]) -> Result<Vec<bool>, NodeCoreError> + Send + Sync + 'static,
    {
        self.route_authorizer = Some(Box::new(authorize));
    }

    fn authorize_owners(
        &self,
        owners: &[DeviceAuthKeyResponse],
    ) -> Result<Vec<bool>, NodeCoreError> {
        let authorize = self
            .route_authorizer
            .as_ref()
            .ok_or_else(|| error("route authority lookup unavailable"))?;
        let verdicts = authorize(owners)?;
        if verdicts.len() != owners.len() {
            return Err(error("route authority lookup returned a mismatched batch"));
        }
        Ok(verdicts)
    }
    /// # Errors
    /// Refuses unverified, revoked, substituted or unavailable device authority.
    pub fn register_authenticated_push_route(
        &self,
        authority: &DeviceAuthKeyResponse,
        route: &DevicePushRoute,
    ) -> Result<(), NodeCoreError> {
        self.register_authenticated_push_route_at(authority, route, None).map(|_| ())
    }

    /// Registers with the client's control sequence. Returns `false`, writing nothing, when a
    /// deregistration with a newer or equal sequence was already confirmed for this device.
    /// # Errors
    /// Refuses unverified, revoked, substituted or unavailable device authority.
    pub fn register_authenticated_push_route_at(
        &self,
        authority: &DeviceAuthKeyResponse,
        route: &DevicePushRoute,
        client_seq: Option<u64>,
    ) -> Result<bool, NodeCoreError> {
        authority.authenticated_device_identity()?;
        if authority.target_delivery_id != route.device_delivery_id
            || !self
                .authorize_owners(std::slice::from_ref(authority))?
                .first()
                .copied()
                .unwrap_or(false)
        {
            return Err(NodeCoreError::Unauthorized("push route owner rejected".into()));
        }
        let now = crate::now_unix_seconds();
        if route.registered_at_ms > super::device_route::now_unix_millis()
            || route.expires_at <= now
            || route.expires_at > now.saturating_add(crate::PUSH_ROUTE_TTL_SECONDS)
        {
            return Err(NodeCoreError::Unauthorized("push route lifetime rejected".into()));
        }
        let binding = self.route_key.seal(
            &context(&route.device_delivery_id),
            &serde_json::to_vec(authority).map_err(error)?,
        )?;
        let _writer = self
            .local_writer
            .try_lock()
            .map_err(|_| crate::send_authority::SendAuthorityError::Busy)?;
        self.resume_route_mutation(&route.device_delivery_id)?;
        let txn = self.db.begin_write().map_err(error)?;
        let fence = txn
            .open_table(FENCES)
            .map_err(error)?
            .get(route.device_delivery_id.as_str())
            .map_err(error)?
            .map(|value| value.value());
        let fenced = fence.is_some_and(|(seq, set_at)| {
            now.saturating_sub(set_at) < PUSH_ROUTE_FENCE_SECONDS && client_seq.unwrap_or(0) <= seq
        });
        if fenced {
            txn.abort().map_err(error)?;
            return Ok(false);
        }
        let mut stored = route.clone();
        {
            let mut marks_table = txn.open_table(HIGH_WATER).map_err(error)?;
            let mut marks = load_marks(&marks_table, route.device_delivery_id.as_str())?;
            let provider = provider_mark(&route.provider);
            if registration_is_stale(&marks, provider, client_seq) {
                drop(marks_table);
                txn.abort().map_err(error)?;
                return Ok(false);
            }
            stored.route_generation = take_generation(&mut marks)?;
            if let Some(seq) = client_seq {
                marks.providers.insert(provider.to_owned(), seq);
            }
            let marks_bytes = serde_json::to_vec(&marks)
                .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))?;
            marks_table
                .insert(route.device_delivery_id.as_str(), marks_bytes.as_slice())
                .map_err(error)?;
        }
        let same_owner = match self.registered_owner(&txn, authority)? {
            RegisteredOwner::Same => true,
            RegisteredOwner::Absent => false,
            RegisteredOwner::Foreign => {
                txn.abort().map_err(error)?;
                return Err(NodeCoreError::PushRouteOwnerMismatch);
            }
        };
        {
            let mut table = txn.open_table(NOTIFY_ROUTE_TABLE).map_err(error)?;
            let prior = table
                .get(route.device_delivery_id.as_str())
                .map_err(error)?
                .map(|v| v.value().to_vec());
            let mut values = prior
                .filter(|_| same_owner)
                .map(|bytes| routes::open(&self.route_key, &route.device_delivery_id, &bytes))
                .transpose()?
                .unwrap_or_default();
            values.retain(|prior| prior.provider != route.provider && prior.expires_at > now);
            values.push(stored);
            table
                .insert(
                    route.device_delivery_id.as_str(),
                    routes::seal(&self.route_key, &route.device_delivery_id, &values)?.as_slice(),
                )
                .map_err(error)?;
            txn.open_table(OWNERS)
                .map_err(error)?
                .insert(route.device_delivery_id.as_str(), binding.as_slice())
                .map_err(error)?;
        }
        self.commit_route_transaction(txn, &route.device_delivery_id)?;
        Ok(true)
    }
    /// Deletes the device's routes for `provider` (or all providers) on explicit deregistration.
    /// Only the device bound as the routes' owner may delete them, and only with current
    /// (non-revoked) authority; a revoked device's routes are removed by the revocation
    /// checks instead. Returns the number of removed routes.
    /// # Errors
    /// Rejects a caller that is not the bound owner and returns storage errors.
    pub fn delete_authenticated_push_routes(
        &self,
        authority: &DeviceAuthKeyResponse,
        provider: Option<&crate::PushProviderKind>,
    ) -> Result<usize, NodeCoreError> {
        self.delete_authenticated_push_routes_at(authority, provider, None)
    }

    /// Deletes like [`Self::delete_authenticated_push_routes`] and raises the device's fence to
    /// `client_seq`, so an older registration still in flight cannot recreate the route.
    /// # Errors
    /// Rejects a caller that is not the bound owner and returns storage errors.
    pub fn delete_authenticated_push_routes_at(
        &self,
        authority: &DeviceAuthKeyResponse,
        provider: Option<&crate::PushProviderKind>,
        client_seq: Option<u64>,
    ) -> Result<usize, NodeCoreError> {
        let caller = authority.authenticated_device_identity()?;
        let target = authority.target_delivery_id.as_str();
        let binding = self.owner_binding(target)?;
        if let Some(binding) = &binding
            && self.open_binding(target, binding)?.authenticated_device_identity()? != caller
        {
            return Err(NodeCoreError::PushRouteOwnerMismatch);
        }
        let _writer = self
            .local_writer
            .try_lock()
            .map_err(|_| crate::send_authority::SendAuthorityError::Busy)?;
        self.resume_route_mutation(target)?;
        let txn = self.db.begin_write().map_err(error)?;
        if let Some(seq) = client_seq {
            let now = crate::now_unix_seconds();
            {
                let mut fences = txn.open_table(FENCES).map_err(error)?;
                let current = fences.get(target).map_err(error)?.map(|value| value.value());
                let live = current
                    .filter(|(_, set_at)| now.saturating_sub(*set_at) < PUSH_ROUTE_FENCE_SECONDS)
                    .map_or(0, |(seq, _)| seq);
                fences.insert(target, (seq.max(live), now)).map_err(error)?;
            }
            raise_marks(&txn, target, provider, seq)?;
        }
        if binding.is_none() {
            self.commit_route_transaction(txn, target)?;
            return Ok(0);
        }
        let removed;
        {
            let mut table = txn.open_table(NOTIFY_ROUTE_TABLE).map_err(error)?;
            let bytes = table.get(target).map_err(error)?.map(|v| v.value().to_vec());
            let mut values = bytes
                .map(|bytes| routes::open(&self.route_key, target, &bytes))
                .transpose()?
                .unwrap_or_default();
            let before = values.len();
            values.retain(|route| provider.is_some_and(|provider| &route.provider != provider));
            removed = before - values.len();
            if values.is_empty() {
                table.remove(target).map_err(error)?;
                txn.open_table(OWNERS).map_err(error)?.remove(target).map_err(error)?;
            } else {
                table
                    .insert(target, routes::seal(&self.route_key, target, &values)?.as_slice())
                    .map_err(error)?;
            }
        }
        self.commit_route_transaction(txn, target)?;
        Ok(removed)
    }

    /// Delete one route only when the stored row still matches the send snapshot.
    ///
    /// A generation of zero never matches, so an unadmitted row cannot be removed
    /// by a provider response. A rotated token has a newer generation and stays.
    ///
    /// # Errors
    /// Returns an error when the route row cannot be read or written.
    pub fn delete_snapshotted_route(
        &self,
        snapshot: &DevicePushRoute,
    ) -> Result<bool, NodeCoreError> {
        if snapshot.route_generation == 0 {
            return Ok(false);
        }
        let _writer = self
            .local_writer
            .try_lock()
            .map_err(|_| crate::send_authority::SendAuthorityError::Busy)?;
        self.resume_route_mutation(&snapshot.device_delivery_id)?;
        let txn = self.db.begin_write().map_err(error)?;
        let target = snapshot.device_delivery_id.as_str();
        let clear_owner = {
            let mut table = txn.open_table(NOTIFY_ROUTE_TABLE).map_err(error)?;
            let bytes = table.get(target).map_err(error)?.map(|value| value.value().to_vec());
            let mut values = bytes
                .map(|bytes| routes::open(&self.route_key, target, &bytes))
                .transpose()?
                .unwrap_or_default();
            let before = values.len();
            values.retain(|route| !route_snapshot_matches(route, snapshot));
            if values.len() == before {
                None
            } else if values.is_empty() {
                table.remove(target).map_err(error)?;
                Some(true)
            } else {
                table
                    .insert(target, routes::seal(&self.route_key, target, &values)?.as_slice())
                    .map_err(error)?;
                Some(false)
            }
        };
        let Some(clear_owner) = clear_owner else {
            txn.abort().map_err(error)?;
            return Ok(false);
        };
        if clear_owner {
            txn.open_table(OWNERS).map_err(error)?.remove(target).map_err(error)?;
        }
        self.commit_route_transaction(txn, target)?;
        Ok(true)
    }

    fn registered_owner(
        &self,
        txn: &redb::WriteTransaction,
        current: &DeviceAuthKeyResponse,
    ) -> Result<RegisteredOwner, NodeCoreError> {
        let bytes = txn
            .open_table(OWNERS)
            .map_err(error)?
            .get(current.target_delivery_id.as_str())
            .map_err(error)?
            .map(|value| value.value().to_vec());
        let Some(bytes) = bytes else {
            return Ok(RegisteredOwner::Absent);
        };
        let previous: DeviceAuthKeyResponse = serde_json::from_slice(
            &self.route_key.open(&context(&current.target_delivery_id), &bytes)?,
        )
        .map_err(error)?;
        let same = previous.authenticated_device_identity()?
            == current.authenticated_device_identity()?
            && previous.device_epoch == current.device_epoch
            && previous.branch_public_key == current.branch_public_key;
        Ok(if same { RegisteredOwner::Same } else { RegisteredOwner::Foreign })
    }
    pub(super) fn prune_route_owners(&self) -> Result<(), NodeCoreError> {
        let _writer = self
            .local_writer
            .try_lock()
            .map_err(|_| crate::send_authority::SendAuthorityError::Busy)?;
        let keys = self.route_cleanup_page(true)?;
        for target in &keys {
            self.resume_route_mutation(target)?;
            let tx = self.db.begin_read().map_err(error)?;
            let absent = tx
                .open_table(NOTIFY_ROUTE_TABLE)
                .map_err(error)?
                .get(target.as_str())
                .map_err(error)?
                .is_none();
            drop(tx);
            if !absent {
                continue;
            }
            let tx = self.db.begin_write().map_err(error)?;
            tx.open_table(OWNERS).map_err(error)?.remove(target.as_str()).map_err(error)?;
            self.commit_route_transaction(tx, target)?;
        }
        self.finish_route_cleanup_page(true, &keys)?;
        Ok(())
    }

    fn route_cleanup_page(&self, owners: bool) -> Result<Vec<String>, NodeCoreError> {
        const LIMIT: usize = 128;
        let mut cursors = self.route_cleanup_cursors.lock().map_err(error)?;
        let [ownerless, orphan] = &mut *cursors;
        let cursor = if owners { orphan } else { ownerless };
        let tx = self.db.begin_read().map_err(error)?;
        let table =
            tx.open_table(if owners { OWNERS } else { NOTIFY_ROUTE_TABLE }).map_err(error)?;
        let range = match cursor.as_deref() {
            Some(start) => {
                table.range::<&str>((std::ops::Bound::Excluded(start), std::ops::Bound::Unbounded))
            }
            None => table.range::<&str>(..),
        }
        .map_err(error)?;
        let keys = range
            .take(LIMIT)
            .map(|entry| entry.map(|(key, _)| key.value().to_owned()).map_err(error))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(keys)
    }

    fn finish_route_cleanup_page(
        &self,
        owners: bool,
        keys: &[String],
    ) -> Result<(), NodeCoreError> {
        let mut cursors = self.route_cleanup_cursors.lock().map_err(error)?;
        let [ownerless, orphan] = &mut *cursors;
        let cursor = if owners { orphan } else { ownerless };
        *cursor = if keys.len() == 128 { keys.last().cloned() } else { None };
        Ok(())
    }

    fn owner_binding(&self, target: &str) -> Result<Option<Vec<u8>>, NodeCoreError> {
        let txn = self.db.begin_read().map_err(error)?;
        let table = match txn.open_table(OWNERS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(other) => return Err(error(other)),
        };
        Ok(table.get(target).map_err(error)?.map(|value| value.value().to_vec()))
    }

    fn open_binding(
        &self,
        target: &str,
        bytes: &[u8],
    ) -> Result<DeviceAuthKeyResponse, NodeCoreError> {
        serde_json::from_slice(&self.route_key.open(&context(target), bytes)?).map_err(error)
    }

    /// Deletes a revoked owner's routes, but only if the encrypted binding is unchanged, so a
    /// delayed lookup cannot delete a route that was re-registered meanwhile.
    fn revoke_if_unchanged(&self, target: &str, bytes: &[u8]) -> Result<bool, NodeCoreError> {
        let _writer = self
            .local_writer
            .try_lock()
            .map_err(|_| crate::send_authority::SendAuthorityError::Busy)?;
        self.resume_route_mutation(target)?;
        let txn = self.db.begin_write().map_err(error)?;
        let removed;
        {
            let mut owners = txn.open_table(OWNERS).map_err(error)?;
            removed = owners.get(target).map_err(error)?.is_some_and(|v| v.value() == bytes);
            if removed {
                owners.remove(target).map_err(error)?;
                txn.open_table(NOTIFY_ROUTE_TABLE).map_err(error)?.remove(target).map_err(error)?;
            }
        }
        self.commit_route_transaction(txn, target)?;
        Ok(removed)
    }

    pub(super) fn current_owner_epoch(&self, target: &str) -> Result<u64, NodeCoreError> {
        if self.route_authorizer.is_none() {
            return Ok(0);
        }
        let Some(bytes) = self.owner_binding(target)? else {
            return Ok(0);
        };
        let authority = self.open_binding(target, &bytes)?;
        if authority.revoked { Ok(0) } else { Ok(authority.device_epoch) }
    }

    pub(super) fn authorize_push_route(&self, target: &str) -> Result<bool, NodeCoreError> {
        if self.route_authorizer.is_none() {
            return Ok(true);
        }
        let Some(bytes) = self.owner_binding(target)? else {
            return Ok(self.allow_itest_unbound_routes);
        };
        let authority = self.open_binding(target, &bytes)?;
        if self
            .authorize_owners(std::slice::from_ref(&authority))?
            .first()
            .copied()
            .unwrap_or(false)
        {
            return Ok(true);
        }
        self.revoke_if_unchanged(target, &bytes)?;
        Ok(false)
    }

    /// Checks up to [`PUSH_ROUTE_SWEEP_LIMIT`] owners in batched lookups, continuing from the
    /// previous call, and deletes revoked owners' routes. Unowned stored routes are refused.
    /// # Errors
    /// Unavailable authority defers deletion; it never authorizes provider delivery.
    pub fn sweep_push_route_revocations(&self) -> Result<usize, NodeCoreError> {
        if self.route_authorizer.is_none() {
            return Ok(0);
        }
        self.reject_ownerless_routes()?;
        let mut removed = 0;
        let start = self.revocation_cursor.lock().map_err(error)?.clone();
        let txn = self.db.begin_read().map_err(error)?;
        let mut owners = Vec::new();
        if let Ok(table) = txn.open_table(OWNERS) {
            let rows = match start.as_deref() {
                Some(start) => table
                    .range::<&str>((std::ops::Bound::Excluded(start), std::ops::Bound::Unbounded)),
                None => table.range::<&str>(..),
            }
            .map_err(error)?;
            for row in rows.take(PUSH_ROUTE_SWEEP_LIMIT) {
                let (key, value) = row.map_err(error)?;
                owners.push((key.value().to_owned(), value.value().to_vec()));
            }
        }
        drop(txn);
        *self.revocation_cursor.lock().map_err(error)? = (owners.len() == PUSH_ROUTE_SWEEP_LIMIT)
            .then(|| owners.last().map(|(key, _)| key.clone()))
            .flatten();
        for batch in owners.chunks(PUSH_ROUTE_AUTHORITY_BATCH) {
            let authorities = batch
                .iter()
                .map(|(target, bytes)| self.open_binding(target, bytes))
                .collect::<Result<Vec<_>, _>>()?;
            for ((target, bytes), live) in batch.iter().zip(self.authorize_owners(&authorities)?) {
                if !live && self.revoke_if_unchanged(target, bytes)? {
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }

    /// Validate recovered route ownership; unbound rows require an explicit store reset.
    fn reject_ownerless_routes(&self) -> Result<(), NodeCoreError> {
        if self.allow_itest_unbound_routes
            || self.route_owners_checked.load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(());
        }
        let _writer = self
            .local_writer
            .try_lock()
            .map_err(|_| crate::send_authority::SendAuthorityError::Busy)?;
        let keys = self.route_cleanup_page(false)?;
        for target in &keys {
            self.resume_route_mutation(target)?;
            if self.owner_binding(target)?.is_none() {
                return Err(NodeCoreError::UnsupportedPersistedFormat("notify unowned route"));
            }
        }
        self.finish_route_cleanup_page(false, &keys)?;
        if keys.len() < 128 {
            self.route_owners_checked.store(true, std::sync::atomic::Ordering::Release);
        }
        Ok(())
    }

    /// Deletes current deregistration fences older than [`PUSH_ROUTE_FENCE_SECONDS`].
    pub(super) fn prune_route_fences(&self, now: u64) -> Result<usize, NodeCoreError> {
        let _writer = self
            .local_writer
            .try_lock()
            .map_err(|_| crate::send_authority::SendAuthorityError::Busy)?;
        let txn = self.db.begin_read().map_err(error)?;
        let table = txn.open_table(FENCES).map_err(error)?;
        let mut expired = Vec::new();
        for row in table.iter().map_err(error)? {
            let (key, value) = row.map_err(error)?;
            if now.saturating_sub(value.value().1) >= PUSH_ROUTE_FENCE_SECONDS {
                expired.push(key.value().to_owned());
            }
        }
        drop(table);
        drop(txn);
        let mut removed = 0;
        for target in &expired {
            self.resume_route_mutation(target)?;
            let txn = self.db.begin_write().map_err(error)?;
            let old = txn
                .open_table(FENCES)
                .map_err(error)?
                .get(target.as_str())
                .map_err(error)?
                .map(|v| v.value());
            if old.is_some_and(|(_, set_at)| now.saturating_sub(set_at) >= PUSH_ROUTE_FENCE_SECONDS)
            {
                txn.open_table(FENCES).map_err(error)?.remove(target.as_str()).map_err(error)?;
                self.commit_route_transaction(txn, target)?;
                removed += 1;
            } else {
                txn.abort().map_err(error)?;
            }
        }
        Ok(removed)
    }

    /// Test hook: places a fence as if it had been set at `set_at`.
    #[cfg(test)]
    pub(crate) fn set_route_fence_for_test(
        &self,
        target: &str,
        seq: u64,
        set_at: u64,
    ) -> Result<(), NodeCoreError> {
        let txn = self.db.begin_write().map_err(error)?;
        txn.open_table(FENCES).map_err(error)?.insert(target, (seq, set_at)).map_err(error)?;
        txn.commit().map_err(error)
    }

    /// Reads the persisted notify clock for deterministic retention-boundary tests.
    #[cfg(test)]
    pub(crate) fn route_fence_for_test(
        &self,
        target: &str,
    ) -> Result<Option<(u64, u64)>, NodeCoreError> {
        let txn = self.db.begin_read().map_err(error)?;
        let table = txn.open_table(FENCES).map_err(error)?;
        let fence = table.get(target).map_err(error)?.map(|value| value.value());
        Ok(fence)
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct RouteMarks {
    #[serde(default)]
    barrier: u64,
    #[serde(default)]
    next_generation: u64,
    #[serde(default)]
    providers: BTreeMap<String, u64>,
}

fn provider_mark(provider: &PushProviderKind) -> &'static str {
    match provider {
        PushProviderKind::Apns => "apns",
        PushProviderKind::ApnsVoip => "apns_voip",
        PushProviderKind::Fcm => "fcm",
        PushProviderKind::WebPush => "webpush",
    }
}

fn registration_is_stale(marks: &RouteMarks, provider: &str, client_seq: Option<u64>) -> bool {
    let floor = marks.barrier.max(marks.providers.get(provider).copied().unwrap_or(0));
    match client_seq {
        Some(seq) => seq <= floor,
        None => floor > 0,
    }
}

fn take_generation(marks: &mut RouteMarks) -> Result<u64, NodeCoreError> {
    let generation = marks.next_generation.max(1);
    marks.next_generation = generation.checked_add(1).ok_or_else(|| {
        NodeCoreError::InvalidConfiguration("route generation overflow".to_owned())
    })?;
    Ok(generation)
}

fn load_marks<T>(table: &T, key: &str) -> Result<RouteMarks, NodeCoreError>
where
    T: ReadableTable<&'static str, &'static [u8]>,
{
    let Some(bytes) = table.get(key).map_err(error)?.map(|value| value.value().to_vec()) else {
        return Ok(RouteMarks::default());
    };
    serde_json::from_slice(&bytes)
        .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))
}

fn raise_marks(
    txn: &redb::WriteTransaction,
    target: &str,
    provider: Option<&PushProviderKind>,
    seq: u64,
) -> Result<(), NodeCoreError> {
    let mut table = txn.open_table(HIGH_WATER).map_err(error)?;
    let mut marks = load_marks(&table, target)?;
    match provider {
        None => marks.barrier = marks.barrier.max(seq),
        Some(provider) => {
            let key = provider_mark(provider);
            let current = marks.providers.get(key).copied().unwrap_or(0);
            marks.providers.insert(key.to_owned(), current.max(seq));
        }
    }
    let bytes = serde_json::to_vec(&marks)
        .map_err(|source| NodeCoreError::SnapshotSerialization(source.to_string()))?;
    table.insert(target, bytes.as_slice()).map_err(error)?;
    Ok(())
}

fn route_snapshot_matches(route: &DevicePushRoute, snapshot: &DevicePushRoute) -> bool {
    route.provider == snapshot.provider
        && route.route_generation == snapshot.route_generation
        && route.token == snapshot.token
        && route.credential_id == snapshot.credential_id
}

#[cfg(test)]
mod generation_tests {
    use super::RouteMarks;

    #[test]
    fn route_generation_overflow_refuses() {
        let mut marks = RouteMarks { next_generation: u64::MAX, ..RouteMarks::default() };
        assert!(super::take_generation(&mut marks).is_err());
        assert_eq!(marks.next_generation, u64::MAX);
    }
}

#[cfg(test)]
mod tests;

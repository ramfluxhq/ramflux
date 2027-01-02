// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Atomic notify push-route harvest, terminal fencing, and queue/policy wipe on account deletion
//! or single-device branch self-revocation.

use super::policy::{DevicePolicyRecord, PolicyHoldRow};
use super::{
    NOTIFY_QUEUE_ENTRY_TABLE, NOTIFY_QUEUE_KEY, NOTIFY_QUEUE_TABLE, NOTIFY_ROUTE_TABLE,
    NOTIFY_WAKE_DUE, NOTIFY_WAKE_LEDGER, NodeCoreError, NotifyRedbStore,
    deserialize_notify_bounded_snapshot, deserialize_notify_queue_entry, ledger_row, routes,
    serialize_notify_value,
};
use crate::send_authority::{AuthorityRecord, AuthorityScope};
use ramflux_protocol::custody::PurgeRouteItem;
use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const NOTIFY_ACCOUNT_DELETE_PATH: &str = "/internal/notify/account-delete";
pub const MAX_NOTIFY_ACCOUNT_DELETE_BYTES: usize = 64 * 1024;

const OWNERS: TableDefinition<&str, &[u8]> = TableDefinition::new("notify_route_authority_v1");
const HIGH_WATER: TableDefinition<&str, &[u8]> = TableDefinition::new("notify_route_high_water_v1");
const FENCES: TableDefinition<&str, (u64, u64)> = TableDefinition::new("notify_route_fence_v2");
const POLICY_DEVICE: TableDefinition<&str, &[u8]> = TableDefinition::new("notify_policy_device_v1");
const POLICY_HOLDS: TableDefinition<&str, &[u8]> = TableDefinition::new("notify_policy_holds_v1");
const POLICY_NOTIFIED: TableDefinition<&str, u64> =
    TableDefinition::new("notify_policy_notified_v1");
const POLICY_CLEARS: TableDefinition<&str, u64> = TableDefinition::new("notify_policy_clears_v1");

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyAccountDeleteRequest {
    #[serde(default)]
    pub anchors: Vec<String>,
    #[serde(default)]
    pub device_delivery_ids: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyAccountDeleteResponse {
    pub routes: Vec<PurgeRouteItem>,
}

fn error(source: impl std::fmt::Display) -> NodeCoreError {
    NodeCoreError::Redb(source.to_string())
}

fn target_matches(target: &str, anchors: &BTreeSet<&str>, devices: &BTreeSet<&str>) -> bool {
    if devices.contains(target) || anchors.contains(target) {
        return true;
    }
    ramflux_protocol::parse_qualified_device_id(target)
        .ok()
        .flatten()
        .is_some_and(|(root, _)| anchors.contains(root.as_str()))
}

impl NotifyRedbStore {
    /// Harvest sealed central push routes `(rt, st)` for all matching account anchors and/or
    /// single-device delivery IDs, then atomically delete routes, route authority, high-water
    /// marks, policy state, pending queue entries, and wake ledger rows, and install terminal
    /// deregistration fences + revoked owner authority records.
    ///
    /// # Errors
    /// Returns storage, decryption, or send-authority fence errors.
    #[allow(
        clippy::too_many_lines,
        reason = "single atomic notify route harvest, fence, and 9-table wipe sequence"
    )]
    pub fn purge_account_delete(
        &self,
        anchors: &[String],
        device_delivery_ids: &[String],
        now: u64,
    ) -> Result<Vec<PurgeRouteItem>, NodeCoreError> {
        if anchors.len() > 256 || device_delivery_ids.len() > 256 {
            return Err(NodeCoreError::PayloadTooLarge);
        }
        let anchor_set: BTreeSet<&str> = anchors.iter().map(String::as_str).collect();
        let device_set: BTreeSet<&str> = device_delivery_ids.iter().map(String::as_str).collect();
        if anchor_set.is_empty() && device_set.is_empty() {
            return Ok(Vec::new());
        }
        let _writer =
            self.local_writer.lock().map_err(|_| NodeCoreError::Redb("writer poisoned".into()))?;

        let mut matched_targets: BTreeSet<String> =
            device_delivery_ids.iter().filter(|id| !id.is_empty()).cloned().collect();
        let mut harvested: BTreeSet<(String, String)> = BTreeSet::new();
        {
            let read_txn = self.db.begin_read().map_err(error)?;
            if let Ok(table) = read_txn.open_table(NOTIFY_ROUTE_TABLE) {
                for row in table.iter().map_err(error)? {
                    let (key, value) = row.map_err(error)?;
                    let target = key.value();
                    if target_matches(target, &anchor_set, &device_set) {
                        matched_targets.insert(target.to_owned());
                        let opened = routes::open(&self.route_key, target, value.value())?;
                        for route in opened {
                            if route.sealed
                                && !route.route_tag.is_empty()
                                && !route.token.is_empty()
                            {
                                harvested.insert((route.route_tag, route.token));
                            }
                        }
                    }
                }
            }
            for definition in [OWNERS, HIGH_WATER, POLICY_DEVICE] {
                if let Ok(table) = read_txn.open_table(definition) {
                    for row in table.iter().map_err(error)? {
                        let (key, _) = row.map_err(error)?;
                        if target_matches(key.value(), &anchor_set, &device_set) {
                            matched_targets.insert(key.value().to_owned());
                        }
                    }
                }
            }
            for definition in [POLICY_NOTIFIED, POLICY_CLEARS] {
                if let Ok(table) = read_txn.open_table(definition) {
                    for row in table.iter().map_err(error)? {
                        let (key, _) = row.map_err(error)?;
                        if target_matches(key.value(), &anchor_set, &device_set) {
                            matched_targets.insert(key.value().to_owned());
                        }
                    }
                }
            }
        }

        for target in &matched_targets {
            self.resume_route_mutation(target)?;
            let txn = self.db.begin_write().map_err(error)?;
            txn.open_table(NOTIFY_ROUTE_TABLE)
                .map_err(error)?
                .remove(target.as_str())
                .map_err(error)?;
            txn.open_table(OWNERS).map_err(error)?.remove(target.as_str()).map_err(error)?;
            txn.open_table(HIGH_WATER).map_err(error)?.remove(target.as_str()).map_err(error)?;
            txn.open_table(FENCES)
                .map_err(error)?
                .insert(target.as_str(), (ramflux_protocol::MAX_SAFE_JSON_INTEGER, now))
                .map_err(error)?;
            self.commit_route_transaction(txn, target)?;
            self.send_authority.evict_owner_cache(target)?;
            let owner_scope = AuthorityScope::Owner { target_delivery_id: target.clone() };
            if self.send_authority.origin_for_scope(&owner_scope)?.is_none() {
                let revoked = AuthorityRecord::Owner {
                    version: 1,
                    target_delivery_id: target.clone(),
                    owner: None,
                    branch_public_key: None,
                    custody_authority: None,
                    revoked: true,
                };
                self.send_authority.local_change(&owner_scope, &revoked, |_| Ok(()))?;
            }
        }

        let txn = self.db.begin_write().map_err(error)?;
        {
            if let Ok(mut table) = txn.open_table(POLICY_DEVICE) {
                let mut remove_keys = Vec::new();
                for row in table.iter().map_err(error)? {
                    let (key, value) = row.map_err(error)?;
                    let match_by_key = matched_targets.contains(key.value())
                        || target_matches(key.value(), &anchor_set, &device_set);
                    let match_by_group = ramflux_protocol::custody::decode::<DevicePolicyRecord>(
                        value.value(),
                        4096,
                    )
                    .is_ok_and(|rec| anchor_set.contains(rec.account_group.as_str()));
                    if match_by_key || match_by_group {
                        remove_keys.push(key.value().to_owned());
                    }
                }
                for key in remove_keys {
                    table.remove(key.as_str()).map_err(error)?;
                    matched_targets.insert(key);
                }
            }
            if let Ok(mut table) = txn.open_table(POLICY_HOLDS) {
                let mut remove_keys = Vec::new();
                for row in table.iter().map_err(error)? {
                    let (key, value) = row.map_err(error)?;
                    if let Ok(hold) =
                        ramflux_protocol::custody::decode::<PolicyHoldRow>(value.value(), 4096)
                        && (matched_targets.contains(&hold.device_delivery_id)
                            || target_matches(&hold.device_delivery_id, &anchor_set, &device_set)
                            || anchor_set.contains(hold.account_group.as_str()))
                    {
                        remove_keys.push(key.value().to_owned());
                    }
                }
                for key in remove_keys {
                    table.remove(key.as_str()).map_err(error)?;
                }
            }
            for definition in [POLICY_NOTIFIED, POLICY_CLEARS] {
                if let Ok(mut table) = txn.open_table(definition) {
                    for target in &matched_targets {
                        table.remove(target.as_str()).map_err(error)?;
                    }
                }
            }
            if let Ok(mut table) = txn.open_table(NOTIFY_QUEUE_ENTRY_TABLE) {
                let mut remove_keys = Vec::new();
                for row in table.iter().map_err(error)? {
                    let (key, value) = row.map_err(error)?;
                    let entry = deserialize_notify_queue_entry(value.value())?;
                    if matched_targets.contains(&entry.device_delivery_id)
                        || target_matches(&entry.device_delivery_id, &anchor_set, &device_set)
                    {
                        remove_keys.push(key.value().to_owned());
                    }
                }
                for key in remove_keys {
                    table.remove(key.as_str()).map_err(error)?;
                }
            }
            if let Ok(mut table) = txn.open_table(NOTIFY_QUEUE_TABLE) {
                let existing =
                    table.get(NOTIFY_QUEUE_KEY).map_err(error)?.map(|v| v.value().to_vec());
                if let Some(bytes) = existing {
                    let mut state = deserialize_notify_bounded_snapshot(&bytes)?;
                    let before = serialize_notify_value(&state)?;
                    state.entries_by_id.retain(|_, entry| {
                        !matched_targets.contains(&entry.device_delivery_id)
                            && !target_matches(&entry.device_delivery_id, &anchor_set, &device_set)
                    });
                    state.routes_by_device.retain(|device, _| {
                        !matched_targets.contains(device)
                            && !target_matches(device, &anchor_set, &device_set)
                    });
                    state.deferred_by_device.retain(|device, ids| {
                        if matched_targets.contains(device)
                            || target_matches(device, &anchor_set, &device_set)
                        {
                            return false;
                        }
                        ids.retain(|id| state.entries_by_id.contains_key(id));
                        !ids.is_empty()
                    });
                    let after = serialize_notify_value(&state)?;
                    if before != after {
                        table.insert(NOTIFY_QUEUE_KEY, after.as_slice()).map_err(error)?;
                    }
                }
            }
            let mut wake_keys = Vec::new();
            if let Ok(table) = txn.open_table(NOTIFY_WAKE_LEDGER) {
                for entry in table.iter().map_err(error)? {
                    let (key, _) = entry.map_err(error)?;
                    let wake_id = key.value().to_owned();
                    if let Some(row) = ledger_row(&table, &wake_id)? {
                        let root_match = row
                            .recipient_root
                            .as_deref()
                            .is_some_and(|root| anchor_set.contains(root));
                        let target_match =
                            self.send_authority.wake_target(&wake_id)?.is_some_and(|t| {
                                matched_targets.contains(&t)
                                    || target_matches(&t, &anchor_set, &device_set)
                            });
                        if root_match || target_match {
                            wake_keys.push((wake_id, row));
                        }
                    }
                }
            }
            for (wake_id, row) in wake_keys {
                super::send_gate::retire_wake_rows(&txn, &wake_id, &row)?;
                if let Ok(mut ledger) = txn.open_table(NOTIFY_WAKE_LEDGER) {
                    ledger.remove(wake_id.as_str()).map_err(error)?;
                }
                if let Ok(mut due) = txn.open_table(NOTIFY_WAKE_DUE) {
                    due.remove((row.retain_until, wake_id.as_str())).map_err(error)?;
                }
                let _ = self.send_authority.close_wake(&wake_id);
            }
        }
        txn.commit().map_err(error)?;

        if let Ok(mut presence) = self.policy_presence.lock() {
            for target in &matched_targets {
                presence.remove(target);
            }
        }
        if let Ok(mut groups) = self.policy_groups.lock() {
            *groups = None;
        }
        self.note_delivery_work();

        Ok(harvested.into_iter().map(|(rt, st)| PurgeRouteItem { rt, st }).collect())
    }
}

#[cfg(test)]
#[allow(clippy::too_many_lines)]
mod tests {
    use super::*;
    use crate::{
        DeviceAuthKeyResponse, DevicePushRoute, NodeSecret, NotifyRedbStore,
        PUSH_ROUTE_TTL_SECONDS, PushProviderKind, PushRouteCapability, PushRouteEnvironment,
        now_unix_seconds,
    };
    use ramflux_crypto::custody::{
        GenesisInput, MasterKey, RecoveryPhrase, SelfSigningKey, create_mobile_primary_genesis,
        sign_enrollment_layer, verify_record,
    };
    use ramflux_protocol::{
        PrincipalKind,
        custody::{
            BranchCertificate, CustodyAuthority, LINKED_SECONDARY_BRANCH_CAPABILITIES, Publication,
            object_hash,
        },
        encode_base64url,
    };
    use zeroize::Zeroizing;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    struct AccountOwners {
        anchor: String,
        phone: DeviceAuthKeyResponse,
        tablet: DeviceAuthKeyResponse,
    }

    fn build_owners(seed: u8, now: u64) -> TestResult<AccountOwners> {
        let issued_at = now.saturating_sub(60);
        let master = MasterKey::from_phrase(&RecoveryPhrase::from_entropy(&[seed; 32])?)?;
        let ssk = SelfSigningKey::from_vault_seed(&Zeroizing::new([seed.wrapping_add(1); 32]));
        let principal = format!("notify_user_{seed}");
        let phone_branch = ramflux_crypto::create_custody_device_branch(
            &principal,
            "phone",
            1,
            [seed.wrapping_add(2); 32],
        );
        let phone_agree = ramflux_crypto::X25519KeyPair::from_seed([seed.wrapping_add(3); 32]);
        let rec1 = create_mobile_primary_genesis(
            &master,
            &ssk,
            &phone_branch,
            &phone_agree,
            GenesisInput {
                principal_kind: PrincipalKind::Human,
                display_name: "Notify".into(),
                issued_at,
                master_cert_id: encode_base64url([seed.wrapping_add(4); 32]),
                branch_cert_id: encode_base64url([seed.wrapping_add(5); 32]),
                external_human_primary: None,
            },
        )?;
        let anchor = rec1.body.account_anchor.clone();
        let verified1 = verify_record(&rec1, issued_at, None, None)?;
        let tablet_branch = ramflux_crypto::create_custody_device_branch(
            &principal,
            "tablet",
            1,
            [seed.wrapping_add(6); 32],
        );
        let tablet_agree = ramflux_crypto::X25519KeyPair::from_seed([seed.wrapping_add(7); 32]);
        let tablet_cert_body = BranchCertificate {
            schema: ramflux_protocol::domain::CUSTODY_BRANCH_CERTIFICATE.into(),
            version: 1,
            account_anchor: anchor.clone(),
            master_certificate_hash: object_hash(&rec1.body.master_certificate)?,
            device_id: "tablet".into(),
            device_epoch: 1,
            principal_kind: PrincipalKind::Human,
            branch_signing_public_key: tablet_branch.hybrid_public_key()?,
            agreement_identity_public_key: encode_base64url(tablet_agree.public),
            capabilities: LINKED_SECONDARY_BRANCH_CAPABILITIES
                .iter()
                .map(|c| (*c).to_owned())
                .collect(),
            not_before: issued_at,
            expires_at: issued_at + 86_400,
            cert_id: encode_base64url([seed.wrapping_add(8); 32]),
        };
        let layer = sign_enrollment_layer(&tablet_branch, &tablet_cert_body)?;
        let rec2 =
            ssk.enroll_device(&verified1, ssk.certify_branch(tablet_cert_body)?, layer, issued_at)?;
        let authority = Box::new(CustodyAuthority {
            publication: Publication { record: rec2, compacted_ids: None },
            custodian_publication: None,
        });
        let phone_target = ramflux_protocol::qualified_device_id(&anchor, "phone")?;
        let tablet_target = ramflux_protocol::qualified_device_id(&anchor, "tablet")?;
        Ok(AccountOwners {
            anchor,
            phone: DeviceAuthKeyResponse {
                custody_authority: Some(authority.clone()),
                root_public_key: None,
                signed_device_set: None,
                principal_id: principal.clone(),
                device_id: "phone".into(),
                device_epoch: 1,
                branch_public_key: phone_branch.hybrid_public_key()?,
                target_delivery_id: phone_target,
                revoked: false,
            },
            tablet: DeviceAuthKeyResponse {
                custody_authority: Some(authority),
                root_public_key: None,
                signed_device_set: None,
                principal_id: principal,
                device_id: "tablet".into(),
                device_epoch: 1,
                branch_public_key: tablet_branch.hybrid_public_key()?,
                target_delivery_id: tablet_target,
                revoked: false,
            },
        })
    }

    fn make_route(
        target: &str,
        cred_id: &str,
        token: &str,
        route_tag: &str,
        sealed: bool,
        now: u64,
    ) -> DevicePushRoute {
        DevicePushRoute {
            device_delivery_id: target.to_owned(),
            provider: PushProviderKind::WebPush,
            credential_id: Some(cred_id.to_owned()),
            token: token.to_owned(),
            endpoint: "https://push.example.test:443/webpush".to_owned(),
            webpush_p256dh: None,
            webpush_auth: None,
            registered_at_ms: now * 1_000,
            sealed,
            needs_reseal: false,
            unserved_until_ms: 0,
            central_first_send: Vec::new(),
            expires_at: now + PUSH_ROUTE_TTL_SECONDS,
            route_generation: 0,
            route_tag: route_tag.to_owned(),
            environment: PushRouteEnvironment::Production,
            capability: PushRouteCapability::Alert,
        }
    }

    #[test]
    fn purge_account_delete_harvests_sealed_routes_wipes_tables_and_fences_reregistration()
    -> TestResult {
        let now = now_unix_seconds();
        let path =
            ramflux_test_support::TestPath::new().expect("test: fixture dir").child(format!(
                "notify-accdel-{}.redb",
                ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?)
            ));
        let key = NodeSecret::ephemeral()?;
        let mut store = NotifyRedbStore::open_with_route_key(&path, key)?;
        store.set_push_route_authorizer(|_| Ok(true));

        let primary_acct = build_owners(11, now)?;
        let sibling_acct = build_owners(31, now)?;
        let anchor = primary_acct.anchor;
        let target_phone = primary_acct.phone.target_delivery_id.clone();
        let target_tablet = primary_acct.tablet.target_delivery_id.clone();
        let target_other = sibling_acct.phone.target_delivery_id.clone();

        let owner_phone = primary_acct.phone;
        let owner_tablet = primary_acct.tablet;
        let owner_other = sibling_acct.phone;

        let sealed_phone = make_route(
            &target_phone,
            "phone",
            "sealed-token-phone",
            &encode_base64url([71; 16]),
            true,
            now,
        );
        let unsealed_tablet = make_route(
            &target_tablet,
            "tablet",
            "raw-fcm-tablet",
            "AAAAAAAAAAAAAAAAAAAAAA",
            false,
            now,
        );
        let sealed_other = make_route(
            &target_other,
            "phone",
            "sealed-token-other",
            &encode_base64url([72; 16]),
            true,
            now,
        );

        assert!(store.register_authenticated_push_route_at(
            &owner_phone,
            &sealed_phone,
            Some(1)
        )?);
        assert!(store.register_authenticated_push_route_at(
            &owner_tablet,
            &unsealed_tablet,
            Some(1)
        )?);
        assert!(store.register_authenticated_push_route_at(
            &owner_other,
            &sealed_other,
            Some(1)
        )?);

        let single_harvest =
            store.purge_account_delete(&[], std::slice::from_ref(&target_tablet), now)?;
        assert_eq!(single_harvest, Vec::<PurgeRouteItem>::new());
        assert_eq!(
            store.load_state()?.unwrap_or_default().push_routes(&target_tablet, now).len(),
            0
        );
        assert_eq!(
            store.load_state()?.unwrap_or_default().push_routes(&target_phone, now).len(),
            1
        );

        let harvested = store.purge_account_delete(std::slice::from_ref(&anchor), &[], now + 1)?;
        assert_eq!(
            harvested,
            vec![PurgeRouteItem {
                rt: sealed_phone.route_tag.clone(),
                st: "sealed-token-phone".into(),
            }]
        );
        assert_eq!(
            store.load_state()?.unwrap_or_default().push_routes(&target_phone, now + 1).len(),
            0
        );
        assert_eq!(
            store.load_state()?.unwrap_or_default().push_routes(&target_other, now + 1).len(),
            1
        );
        assert!(!store.register_authenticated_push_route_at(
            &owner_phone,
            &sealed_phone,
            Some(1_000_000)
        )?);

        // Regression: an account deleted without any prior push-route row writes a local
        // `AuthorityRecord::Owner { revoked: true }` under `notify`'s own local reservation.
        // Startup/periodic `sweep_retention` MUST keep that denial pinned before `SHARED_HORIZON`
        // (`7d + 120s`) and retire it cleanly without `send_authority_invalid` once the horizon
        // expires.
        let unrouted_anchor = encode_base64url([63; 32]);
        let unrouted_target = ramflux_protocol::qualified_device_id(&unrouted_anchor, "dev-0")?;
        assert_eq!(
            store.purge_account_delete(
                std::slice::from_ref(&unrouted_anchor),
                std::slice::from_ref(&unrouted_target),
                now + 2,
            )?,
            Vec::<PurgeRouteItem>::new()
        );
        // Before `SHARED_HORIZON` (`604_800 + 120`), `sweep_retention` after `orphan_horizon`
        // (`+120s`) must succeed without `send_authority_invalid` and keep the denial pinned.
        store.sweep_retention(now + 120)?;
        // After `SHARED_HORIZON` elapses, `sweep_retention` retires both the routed and unrouted
        // deleted-account local `Owner { revoked: true }` + `TargetRoutes` scopes cleanly!
        let retired = store.sweep_retention(now + 604_800 + 240)?;
        assert!(retired >= 2, "expected retired deleted-account local roots >= 2, got {retired}");
        Ok(())
    }
}

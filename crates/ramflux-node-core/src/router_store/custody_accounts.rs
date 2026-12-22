// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Atomic per-account authority rows and durable bounded new-principal admission receipts.
use crate::{
    IdentityRegistry, NodeCoreError, RouterRedbStore, custody_authority::CustodyAccountState,
};
use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub(crate) const ACCOUNTS: TableDefinition<&str, &[u8]> =
    TableDefinition::new("custody_accounts_v3");
const BUDGETS: TableDefinition<&str, &[u8]> =
    TableDefinition::new("custody_publication_budgets_v1");
const MAX_ACCOUNTS: u64 = 65_536;
#[derive(Clone, Copy)]
pub(crate) struct CustodyAccountWrite<'a> {
    pub anchor: &'a str,
    pub state: &'a CustodyAccountState,
    pub expected: Option<&'a CustodyAccountState>,
    pub is_new: bool,
    pub source: IpAddr,
    pub now: u64,
}
fn error(error: impl std::fmt::Display) -> NodeCoreError {
    NodeCoreError::Redb(error.to_string())
}
fn capacity() -> NodeCoreError {
    NodeCoreError::Capacity { resource: "new custody principals" }
}
#[derive(Clone, Default, Serialize, Deserialize)]
struct Budget {
    day: u64,
    daily: u64,
    minute: u64,
    burst: u64,
    total: u64,
}
impl Budget {
    fn daily_reset(&self) -> u64 {
        self.day.saturating_add(1).saturating_mul(86_400)
    }
    fn charge(
        &mut self,
        now: u64,
        daily_limit: u64,
        minute_limit: u64,
        global: bool,
    ) -> Result<(), NodeCoreError> {
        let day = now / 86_400;
        let minute = now / 60;
        // Clock rollback cannot reset the durable window or grant a fresh budget.
        if day < self.day || minute < self.minute {
            tracing::warn!(
                scope = if global { "global" } else { "prefix" },
                budget = "publication_clock",
                count = self.minute,
                limit = minute,
                refusal = "Capacity",
                "custody admission refused"
            );
            return Err(capacity());
        }
        if day > self.day {
            self.day = day;
            self.daily = 0;
        }
        if minute > self.minute {
            self.minute = minute;
            self.burst = 0;
        }
        for (budget, count, limit) in [
            ("publication_daily", self.daily, daily_limit),
            ("publication_minute", self.burst, minute_limit),
            ("publication_total", self.total, if global { MAX_ACCOUNTS } else { u64::MAX }),
        ] {
            if count >= limit {
                tracing::warn!(
                    scope = if global { "global" } else { "prefix" },
                    budget,
                    count,
                    limit,
                    refusal = "Capacity",
                    "custody admission refused"
                );
                return Err(if budget == "publication_daily" {
                    use ramflux_protocol::custody::{CapacityHint, CapacityScope};
                    NodeCoreError::CustodyDailyCapacity(CapacityHint {
                        scope: if global {
                            CapacityScope::GlobalDaily
                        } else {
                            CapacityScope::PrefixDaily
                        },
                        resets_at_unix: self.daily_reset(),
                    })
                } else {
                    capacity()
                });
            }
        }
        self.daily += 1;
        self.burst += 1;
        self.total += 1;
        Ok(())
    }
}
/// Read-only operator view of one durable admission window.
#[derive(Debug, Serialize)]
pub struct CustodyPublicationBudgetRow {
    pub scope: &'static str,
    pub prefix: Option<String>,
    pub budget: &'static str,
    pub count: u64,
    pub limit: u64,
    /// Unix seconds in UTC; `None` denotes the non-expiring global account ceiling.
    pub reset_at: Option<u64>,
}

impl RouterRedbStore {
    fn custody_budget_keys(&self, source: IpAddr) -> Vec<(String, u64, u64, bool)> {
        let mut keys = vec![(
            "global".to_owned(),
            self.custody_new_principals_per_day,
            self.custody_new_principals_per_minute,
            true,
        )];
        keys.extend(crate::custody_source_prefixes(source).into_iter().skip(1).enumerate().map(
            |(n, key)| {
                let daily = self.custody_prefix_daily_limit(n != 0);
                (key, daily, self.custody_new_principals_per_minute, false)
            },
        ));
        keys
    }
    fn custody_prefix_daily_limit(&self, wider: bool) -> u64 {
        super::custody_budget_policy::prefix_daily_limit(
            self.custody_new_principals_per_day,
            self.custody_new_principals_per_prefix_per_day,
            wider,
        )
    }

    /// Inspect durable publication receipts without charging, resetting, or pruning them.
    /// Counts refer to the retained window; a past reset time means its count has expired.
    /// Prefix identifiers are node-keyed truncated hashes, never addresses.
    ///
    /// # Errors
    /// Returns an error if durable receipts cannot be read or decoded.
    pub fn custody_publication_budgets(
        &self,
    ) -> Result<Vec<CustodyPublicationBudgetRow>, NodeCoreError> {
        let tx = self.db.begin_read().map_err(error)?;
        let table = match tx.open_table(BUDGETS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(error(e)),
        };
        let mut rows = Vec::new();
        for entry in table.iter().map_err(error)? {
            let (key, value) = entry.map_err(error)?;
            let key = key.value();
            let receipt: Budget = serde_json::from_slice(value.value()).map_err(error)?;
            let global = key == "global";
            let scope = if global { "global" } else { "prefix" };
            let prefix =
                (!global).then(|| crate::source_ip_hash(key).chars().take(16).collect::<String>());
            let daily_limit = if global {
                self.custody_new_principals_per_day
            } else {
                self.custody_prefix_daily_limit(key.ends_with("/48"))
            };
            for (budget, count, limit, reset_at) in [
                ("publication_daily", receipt.daily, daily_limit, Some(receipt.daily_reset())),
                (
                    "publication_minute",
                    receipt.burst,
                    self.custody_new_principals_per_minute,
                    Some(receipt.minute.saturating_add(1).saturating_mul(60)),
                ),
            ] {
                rows.push(CustodyPublicationBudgetRow {
                    scope,
                    prefix: prefix.clone(),
                    budget,
                    count,
                    limit,
                    reset_at,
                });
            }
            if global {
                rows.push(CustodyPublicationBudgetRow {
                    scope,
                    prefix,
                    budget: "publication_total",
                    count: receipt.total,
                    limit: MAX_ACCOUNTS,
                    reset_at: None,
                });
            }
        }
        Ok(rows)
    }

    pub(crate) fn check_custody_new_principal_budget(
        &self,
        source: IpAddr,
        now: u64,
    ) -> Result<(), NodeCoreError> {
        let tx = self.db.begin_read().map_err(error)?;
        let table = match tx.open_table(BUDGETS) {
            Ok(t) => t,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(()),
            Err(e) => return Err(error(e)),
        };
        for (key, daily_limit, minute_limit, global) in self.custody_budget_keys(source) {
            let mut budget: Budget = table
                .get(key.as_str())
                .map_err(error)?
                .map(|v| serde_json::from_slice(v.value()).map_err(error))
                .transpose()?
                .unwrap_or_default();
            budget.charge(now, daily_limit, minute_limit, global)?;
        }
        Ok(())
    }

    pub(crate) fn record_custody_account(
        &self,
        input: CustodyAccountWrite<'_>,
    ) -> Result<(), NodeCoreError> {
        let CustodyAccountWrite { anchor, state, expected, is_new, source, now } = input;
        self.prune_custody_history(now)?;
        let prepared = self.prepare_notify_owner(state, now)?;
        let tx = self.begin_write().map_err(error)?;
        self.record_custody_account_in_tx(
            &tx,
            CustodyAccountWrite { anchor, state, expected, is_new, source, now },
        )?;
        let committed = RouterRedbStore::commit_notify_owner(&tx, &prepared)?;
        tx.commit().map_err(error)?;
        self.publish_notify_owner(&prepared, &committed)?;
        self.observe_custody_publication_commit();
        Ok(())
    }
    pub(crate) fn observe_custody_publication_commit(&self) {
        self.custody_publication_writes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    pub(crate) fn record_custody_account_in_tx(
        &self,
        tx: &redb::WriteTransaction,
        input: CustodyAccountWrite<'_>,
    ) -> Result<(), NodeCoreError> {
        let CustodyAccountWrite { anchor, state, expected, is_new, source, now } = input;
        super::agent_publish::require_republish_owner(tx, anchor, state)?;
        super::open_account_policy::initialize(tx, anchor)?;
        let bytes = serde_json::to_vec(state).map_err(error)?;
        if bytes.len() > 16 * 1024 * 1024 {
            crate::custody_budget_log::refuse(
                "authority_bytes",
                bytes.len(),
                16 * 1024 * 1024,
                ramflux_protocol::custody::CustodyRefusal::Capacity,
                None,
            );
            return Err(NodeCoreError::Capacity { resource: "custody account authority bytes" });
        }
        {
            let mut accounts = tx.open_table(ACCOUNTS).map_err(error)?;
            let previous = match accounts
                .get(anchor)
                .map_err(error)?
                .map(|value| super::account_delete::decode_stored_custody_account(value.value()))
                .transpose()?
            {
                Some(super::account_delete::StoredCustodyAccount::Deleted(_)) => {
                    return Err(NodeCoreError::AccountDeleted);
                }
                Some(super::account_delete::StoredCustodyAccount::Active(state)) => Some(*state),
                None => None,
            };
            if previous.as_ref() == Some(state) {
                return Ok(());
            }
            if previous.as_ref() != expected {
                return Err(crate::send_authority::SendAuthorityError::Conflict.into());
            }
            if is_new {
                let mut budgets = tx.open_table(BUDGETS).map_err(error)?;
                for (key, daily_limit, minute_limit, global) in self.custody_budget_keys(source) {
                    let mut budget: Budget = budgets
                        .get(key.as_str())
                        .map_err(error)?
                        .map(|v| serde_json::from_slice(v.value()).map_err(error))
                        .transpose()?
                        .unwrap_or_default();
                    budget.charge(now, daily_limit, minute_limit, global)?;
                    let encoded = serde_json::to_vec(&budget).map_err(error)?;
                    budgets.insert(key.as_str(), encoded.as_slice()).map_err(error)?;
                }
                // Configured admissions create at most two prefix rows each, retained for two days.
                // No unexpired receipt is evicted to make room for another publisher.
                let expired: Vec<String> = budgets
                    .iter()
                    .map_err(error)?
                    .map(|entry| {
                        let (key, value) = entry.map_err(error)?;
                        let budget: Budget =
                            serde_json::from_slice(value.value()).map_err(error)?;
                        Ok((key.value().to_owned(), budget.day))
                    })
                    .collect::<Result<Vec<_>, NodeCoreError>>()?
                    .into_iter()
                    .filter(|(key, day)| key != "global" && day.saturating_add(2) <= now / 86_400)
                    .map(|(key, _)| key)
                    .collect();
                for key in expired {
                    budgets.remove(key.as_str()).map_err(error)?;
                }
            }
            if let Some(previous) = accounts.get(anchor).map_err(error)? {
                match super::account_delete::decode_stored_custody_account(previous.value())? {
                    super::account_delete::StoredCustodyAccount::Deleted(_) => {
                        return Err(NodeCoreError::AccountDeleted);
                    }
                    super::account_delete::StoredCustodyAccount::Active(previous) => {
                        super::custody_history::retain(
                            tx,
                            &previous.publication,
                            &state.publication,
                            now,
                        )?;
                    }
                }
            }
            accounts.insert(anchor, bytes.as_slice()).map_err(error)?;
        }
        Ok(())
    }
    /// Number of committed per-account custody updates in this store process.
    #[must_use]
    pub fn custody_publication_write_count(&self) -> u64 {
        self.custody_publication_writes.load(std::sync::atomic::Ordering::Relaxed)
    }
    pub(crate) fn custody_account_state(
        &self,
        anchor: &str,
    ) -> Result<Option<CustodyAccountState>, NodeCoreError> {
        let tx = self.db.begin_read().map_err(error)?;
        let table = match tx.open_table(ACCOUNTS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(error(e)),
        };
        let Some(value) = table.get(anchor).map_err(error)? else {
            return Ok(None);
        };
        if value.value().len() > 16 * 1024 * 1024 {
            return Err(capacity());
        }
        match super::account_delete::decode_stored_custody_account(value.value())? {
            super::account_delete::StoredCustodyAccount::Active(state) => Ok(Some(*state)),
            super::account_delete::StoredCustodyAccount::Deleted(_) => Ok(None),
        }
    }
    pub(crate) fn load_custody_accounts(
        &self,
        registry: &mut IdentityRegistry,
    ) -> Result<(), NodeCoreError> {
        let tx = self.db.begin_read().map_err(error)?;
        let accounts = match tx.open_table(ACCOUNTS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(()),
            Err(e) => return Err(error(e)),
        };
        for entry in accounts.iter().map_err(error)? {
            let (anchor, bytes) = entry.map_err(error)?;
            match super::account_delete::decode_stored_custody_account(bytes.value())? {
                super::account_delete::StoredCustodyAccount::Active(state) => {
                    registry.apply_custody_account(anchor.value().into(), *state)?;
                }
                super::account_delete::StoredCustodyAccount::Deleted(tombstone) => {
                    registry.apply_deleted_account_tombstone(anchor.value().into(), *tombstone)?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn custody_daily_capacity_hints_use_the_inspected_durable_window()
    -> Result<(), Box<dyn std::error::Error>> {
        use ramflux_protocol::custody::{
            CapacityHint, CapacityScope, CustodyRefusal, CustodyServerFrame,
        };
        let path = ramflux_test_support::TestPath::new()
            .expect("test: allocate fixture directory")
            .child(format!(
                "rf-quota-hint-{}.redb",
                ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?)
            ));
        {
            let mut store = RouterRedbStore::open_without_wal(&path)?;
            store.custody_new_principals_per_prefix_per_day = Some(8);
            for (key, daily, burst, total, expected) in [
                ("192.0.2.0/24", 8, 0, 8, Some(CapacityScope::PrefixDaily)),
                ("global", 65_536, 0, 65_536, Some(CapacityScope::GlobalDaily)),
                ("global", 0, 4_096, 4_096, None),
                ("global", 0, 0, MAX_ACCOUNTS, None),
            ] {
                let encoded =
                    serde_json::to_vec(&Budget { day: 1, daily, minute: 1440, burst, total })?;
                let tx = store.db.begin_write()?;
                {
                    let mut table = tx.open_table(BUDGETS)?;
                    table.remove("global")?;
                    table.remove("192.0.2.0/24")?;
                    table.insert(key, encoded.as_slice())?;
                }
                tx.commit()?;
                let error = store
                    .check_custody_new_principal_budget("192.0.2.1".parse()?, 86_400)
                    .err()
                    .ok_or("expected refusal")?;
                let frame =
                    crate::custody_service::publication_failure(error).response().unwrap_or_else(
                        |code| CustodyServerFrame::Refused { code, capacity: None, retry: None },
                    );
                let expected =
                    expected.map(|scope| CapacityHint { scope, resets_at_unix: 172_800 });
                assert_eq!(
                    frame,
                    CustodyServerFrame::Refused {
                        code: CustodyRefusal::Capacity,
                        capacity: expected,
                        retry: None,
                    }
                );
                if let Some(hint) = expected {
                    let rows = store.custody_publication_budgets()?;
                    let scope =
                        if hint.scope == CapacityScope::GlobalDaily { "global" } else { "prefix" };
                    let row = rows
                        .iter()
                        .find(|r| r.scope == scope && r.budget == "publication_daily")
                        .ok_or("inspection row missing")?;
                    assert_eq!(row.reset_at, Some(hint.resets_at_unix));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn configured_prefix_limits_cover_ipv4_and_ipv6_source_keys()
    -> Result<(), Box<dyn std::error::Error>> {
        let path = ramflux_test_support::TestPath::new()
            .expect("test: allocate fixture directory")
            .child(format!(
                "rf-custody-policy-{}.redb",
                ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?)
            ));
        {
            let mut store = RouterRedbStore::open_without_wal(&path)?;
            for source in ["192.0.2.9", "2001:db8:1:2::9"] {
                let keys = store.custody_budget_keys(source.parse()?);
                assert_eq!(keys[1].1, 65_536);
                if keys.len() == 3 {
                    assert_eq!(keys[2].1, 65_536);
                }
            }
            store.custody_new_principals_per_day = 1024;
            store.custody_new_principals_per_prefix_per_day = Some(128);
            let v4 = store.custody_budget_keys("192.0.2.9".parse()?);
            assert_eq!(v4[1].1, 128);
            let v6 = store.custody_budget_keys("2001:db8:1:2::9".parse()?);
            assert_eq!(v6[1].1, 128);
            assert_eq!(v6[2].1, 512);
        }
        Ok(())
    }

    #[test]
    fn inspection_preserves_durable_rows_and_redacts_prefixes_after_restart()
    -> Result<(), Box<dyn std::error::Error>> {
        let path = ramflux_test_support::TestPath::new()
            .expect("test: allocate fixture directory")
            .child(format!(
                "rf-custody-inspection-{}.redb",
                ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?)
            ));
        let encoded =
            serde_json::to_vec(&Budget { day: 1, daily: 8, minute: 1441, burst: 2, total: 8 })?;
        {
            let store = RouterRedbStore::open_without_wal(&path)?;
            assert!(store.custody_publication_budgets()?.is_empty());
            let tx = store.db.begin_write()?;
            {
                let mut table = tx.open_table(BUDGETS)?;
                table.insert("global", encoded.as_slice())?;
                table.insert("192.0.2.0/24", encoded.as_slice())?;
            }
            tx.commit()?;
        }
        {
            let mut store = RouterRedbStore::open_without_wal(&path)?;
            store.custody_new_principals_per_prefix_per_day = Some(8);
            let rows = store.custody_publication_budgets()?;
            assert_eq!(rows.len(), 5);
            let daily = rows
                .iter()
                .find(|r| r.scope == "prefix" && r.budget == "publication_daily")
                .ok_or("prefix row missing")?;
            assert_eq!((daily.count, daily.limit, daily.reset_at), (8, 8, Some(172_800)));
            assert_eq!(daily.prefix.as_ref().map(String::len), Some(16));
            assert!(!serde_json::to_string(&rows)?.contains("192.0.2"));
            let tx = store.db.begin_read()?;
            let table = tx.open_table(BUDGETS)?;
            assert_eq!(table.get("192.0.2.0/24")?.ok_or("row missing")?.value(), encoded);
            assert_eq!(store.custody_publication_write_count(), 0);
        }
        Ok(())
    }

    #[test]
    fn publication_budget_retains_daily_floor_on_restart_and_clock_rollback()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut budget = Budget::default();
        for _ in 0..8 {
            budget.charge(86_400, 8, 8, false)?;
        }
        let mut restored: Budget = serde_json::from_slice(&serde_json::to_vec(&budget)?)?;
        assert!(restored.charge(86_401, 8, 8, false).is_err());
        assert!(restored.charge(1, 8, 8, false).is_err());
        restored.charge(172_800, 8, 8, false)?;
        Ok(())
    }
    #[test]
    fn durable_publication_capacity_reports_current_window_and_limit()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::custody_budget_log::tests::assert_warning;
        if crate::custody_budget_log::tests::run_isolated()? {
            return Ok(());
        }
        let mut daily = Budget { day: 1, daily: 8, minute: 1440, burst: 0, total: 8 };
        assert_warning("publication_daily", 8, 8, || {
            assert!(daily.charge(86_400, 8, 16, false).is_err());
        });
        let mut minute = Budget { day: 1, daily: 2, minute: 1440, burst: 2, total: 2 };
        assert_warning("publication_minute", 2, 2, || {
            assert!(minute.charge(86_400, 100, 2, true).is_err());
        });
        let mut total = Budget { day: 1, total: MAX_ACCOUNTS, minute: 1440, ..Budget::default() };
        assert_warning("publication_total", 65_536, 65_536, || {
            assert!(total.charge(86_400, 100, 16, true).is_err());
        });
        Ok(())
    }
    #[test]
    fn custody_budget_configuration_refuses_invalid_or_out_of_range_values() {
        assert_eq!(super::super::custody_budget_value("BUDGET", None, 16, 1, 32).ok(), Some(16));
        assert_eq!(
            super::super::custody_budget_value("BUDGET", Some("32"), 16, 1, 32).ok(),
            Some(32)
        );
        for invalid in ["", "0", "33", "many"] {
            assert!(
                super::super::custody_budget_value("BUDGET", Some(invalid), 16, 1, 32).is_err(),
                "accepted {invalid}"
            );
        }
    }

    #[test]
    fn unset_minute_budget_clamps_default_to_explicit_daily_budget_and_rejects_excess_override()
    -> Result<(), Box<dyn std::error::Error>> {
        const CHILD: &str = "RAMFLUX_MINUTE_CONFIG_TEST_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let path = ramflux_test_support::TestPath::new()
                .expect("test: allocate fixture directory")
                .child(format!("rf-minute-clamp-{}.redb", std::process::id()));
            let store = crate::RouterRedbStore::open_without_wal(&path)?;
            drop(store);
            std::fs::remove_file(path)?;
            return Ok(());
        }
        assert_eq!(super::super::custody_minute_budget_value(None, 65_536)?, 4_096);
        assert_eq!(super::super::custody_minute_budget_value(None, 1_024)?, 1_024);
        assert_eq!(super::super::custody_minute_budget_value(None, 256)?, 256);
        assert_eq!(super::super::custody_minute_budget_value(None, 32)?, 32);
        assert_eq!(super::super::custody_minute_budget_value(Some("512"), 1_024)?, 512);
        assert!(
            super::super::custody_minute_budget_value(Some("1025"), 1_024).is_err(),
            "explicit minute budget above daily budget must still fail closed"
        );

        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "router_store::custody_accounts::tests::unset_minute_budget_clamps_default_to_explicit_daily_budget_and_rejects_excess_override",
            ])
            .env(CHILD, "1")
            .env(super::super::CUSTODY_NEW_PRINCIPALS_PER_DAY_ENV, "1024")
            .env_remove(super::super::CUSTODY_NEW_PRINCIPALS_PER_MINUTE_ENV)
            .output()?;
        assert!(
            output.status.success(),
            "RouterRedbStore failed startup with PER_DAY=1024 and unset PER_MINUTE: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        Ok(())
    }
}

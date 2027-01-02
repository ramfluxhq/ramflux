// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Charged manifests include their own encoded row; shares cannot borrow from another root.

use super::{BTreeMap, ReadableTable, SendAuthorityError, TableDefinition, reservation, storage};
const CHARGES: TableDefinition<&str, &[u8]> =
    TableDefinition::new("notification_resource_charges_v1");

pub(crate) struct ChargeProbe<'a> {
    pub root: &'a str,
    pub slot: Option<&'a str>,
    pub notify: bool,
    pub key: &'a str,
    pub units: u64,
    pub bytes: u64,
}

/// True when this charge is already stored. A missing table is not a match.
///
/// # Errors
/// Returns a storage error when the charge table cannot be read.
pub(crate) fn charge_matches(
    tx: &redb::ReadTransaction,
    probe: &ChargeProbe<'_>,
) -> Result<bool, SendAuthorityError> {
    let bucket = charge_bucket(probe.root, probe.slot, probe.notify)?;
    let table = match tx.open_table(CHARGES) {
        Ok(table) => table,
        Err(redb::TableError::TableDoesNotExist(_)) => return Ok(false),
        Err(error) => return Err(storage(error)),
    };
    let Some(value) = table.get(bucket.as_str()).map_err(storage)? else {
        return Ok(false);
    };
    if value.value().len() > 8 * 1024 * 1024 {
        return Err(SendAuthorityError::Capacity);
    }
    let rows: BTreeMap<String, (u64, u64)> =
        ramflux_protocol::parse_i_json(value.value()).map_err(storage)?;
    Ok(rows.get(probe.key) == Some(&(probe.units, probe.bytes)))
}

fn charge_bucket(
    root: &str,
    slot: Option<&str>,
    notify: bool,
) -> Result<String, SendAuthorityError> {
    String::from_utf8(
        ramflux_protocol::canonical_json_bytes(&(root, slot, notify)).map_err(storage)?,
    )
    .map_err(storage)
}

/// Maximum non-slot authority charge units per account root (aligned with the 32 MiB byte cap so
/// multi-device 24-hour wake replay/dedup retention cannot exhaust units at <1% of the byte cap,
/// while per-call slots remain strictly bounded at 16/48 units and 128/384 KiB).
const MAX_ROOT_CHARGE_UNITS: u64 = 65_536;
const MAX_ROOT_CHARGE_BYTES: u64 = 32 * 1024 * 1024;

/// Replace one actual row/mirror charge in the writer's authoritative transaction.
/// Each call's origin/notify partition is 48/16 units and 192/64 KiB.
pub(crate) fn charge(
    tx: &redb::WriteTransaction,
    root: &str,
    slot: Option<&str>,
    notify: bool,
    key: &str,
    (bytes, units): (usize, u64),
) -> Result<(), SendAuthorityError> {
    let bucket = charge_bucket(root, slot, notify)?;
    let mut table = tx.open_table(CHARGES).map_err(storage)?;
    let mut rows: BTreeMap<String, (u64, u64)> =
        match table.get(bucket.as_str()).map_err(storage)? {
            Some(value) => {
                if value.value().len() > 8 * 1024 * 1024 {
                    return Err(SendAuthorityError::Capacity);
                }
                ramflux_protocol::parse_i_json(value.value()).map_err(storage)?
            }
            None => BTreeMap::new(),
        };
    rows.insert(key.into(), (units, u64::try_from(bytes).map_err(storage)?));
    let encoded = ramflux_protocol::canonical_json_bytes(&rows).map_err(storage)?;
    let total_units = rows
        .values()
        .try_fold(1u64, |sum, (n, _)| sum.checked_add(*n))
        .ok_or(SendAuthorityError::Capacity)?;
    let total_bytes = rows
        .values()
        .try_fold(u64::try_from(encoded.len() + bucket.len()).map_err(storage)?, |sum, (_, n)| {
            sum.checked_add(*n)
        })
        .ok_or(SendAuthorityError::Capacity)?;
    let (max_units, max_bytes) = if root == reservation::system_root() {
        (MAX_ROOT_CHARGE_UNITS, MAX_ROOT_CHARGE_BYTES)
    } else if slot.is_some() {
        if notify { (16, 128 * 1024) } else { (48, 384 * 1024) }
    } else {
        (MAX_ROOT_CHARGE_UNITS, MAX_ROOT_CHARGE_BYTES)
    };
    if total_units > max_units || total_bytes > max_bytes {
        return Err(SendAuthorityError::Capacity);
    }
    table.insert(bucket.as_str(), encoded.as_slice()).map_err(storage)?;
    Ok(())
}

/// Charge actual origin call rows and indexes in the same transaction as their writes.
/// # Errors
/// Capacity refusal aborts every associated primary and auxiliary allocation.
pub(crate) fn origin_rows(
    tx: &redb::WriteTransaction,
    root: &str,
    slot: &str,
    rows: &[(String, usize)],
) -> Result<(), SendAuthorityError> {
    for (key, bytes) in rows {
        charge(tx, root, Some(slot), false, &format!("call:{key}"), (*bytes + key.len(), 1))?;
    }
    Ok(())
}

pub(crate) fn uncharge(
    tx: &redb::WriteTransaction,
    root: &str,
    slot: Option<&str>,
    notify: bool,
    key: &str,
) -> Result<(), SendAuthorityError> {
    let bucket = charge_bucket(root, slot, notify)?;
    let mut table = tx.open_table(CHARGES).map_err(storage)?;
    let mut rows: BTreeMap<String, (u64, u64)> =
        match table.get(bucket.as_str()).map_err(storage)? {
            Some(value) => ramflux_protocol::parse_i_json(value.value()).map_err(storage)?,
            None => return Ok(()),
        };
    rows.remove(key);
    if rows.is_empty() {
        table.remove(bucket.as_str()).map_err(storage)?;
    } else {
        table
            .insert(
                bucket.as_str(),
                ramflux_protocol::canonical_json_bytes(&rows).map_err(storage)?.as_slice(),
            )
            .map_err(storage)?;
    }
    Ok(())
}

pub(crate) fn retire_origin_rows(
    tx: &redb::WriteTransaction,
    root: &str,
    slot: &str,
    keys: &[String],
) -> Result<(), SendAuthorityError> {
    for key in keys {
        uncharge(tx, root, Some(slot), false, &format!("call:{key}"))?;
    }
    Ok(())
}

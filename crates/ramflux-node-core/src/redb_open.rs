// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded-cache helpers for opening production `redb` databases.

use std::path::Path;

/// Default `redb` page-cache size in MiB for the router store.
pub const DEFAULT_ROUTER_REDB_CACHE_MIB: usize = 64;

/// Default `redb` page-cache size in MiB for other node service stores.
pub const DEFAULT_SERVICE_REDB_CACHE_MIB: usize = 32;

const MIN_REDB_CACHE_MIB: usize = 8;
const MAX_REDB_CACHE_MIB: usize = 1024;
const MIB_BYTES: usize = 1024 * 1024;
const REDB_CACHE_ENV: &str = "RAMFLUX_REDB_CACHE_MB";

fn cache_bytes_for(override_mib: Option<usize>, default_mib: usize) -> usize {
    override_mib
        .unwrap_or(default_mib)
        .clamp(MIN_REDB_CACHE_MIB, MAX_REDB_CACHE_MIB)
        .saturating_mul(MIB_BYTES)
}

fn configured_cache_bytes(default_mib: usize) -> usize {
    cache_bytes_for(crate::environment::parsed::<usize>(REDB_CACHE_ENV), default_mib)
}

/// Creates or opens a `redb` database at `path` with a bounded page cache.
///
/// # Errors
/// Returns any [`redb::DatabaseError`] raised by `redb::Builder::create`.
pub fn create_bounded(
    path: impl AsRef<Path>,
    default_mib: usize,
) -> Result<redb::Database, redb::DatabaseError> {
    let mut builder = redb::Database::builder();
    builder.set_cache_size(configured_cache_bytes(default_mib));
    builder.create(path)
}

/// Opens an existing `redb` database at `path` with a bounded page cache.
///
/// # Errors
/// Returns any [`redb::DatabaseError`] raised by `redb::Builder::open`.
pub fn open_bounded(
    path: impl AsRef<Path>,
    default_mib: usize,
) -> Result<redb::Database, redb::DatabaseError> {
    let mut builder = redb::Database::builder();
    builder.set_cache_size(configured_cache_bytes(default_mib));
    builder.open(path)
}

/// Creates or opens the router `redb` database at `path` with [`DEFAULT_ROUTER_REDB_CACHE_MIB`].
///
/// # Errors
/// Returns any [`redb::DatabaseError`] raised by `redb::Builder::create`.
pub fn create_router(path: impl AsRef<Path>) -> Result<redb::Database, redb::DatabaseError> {
    create_bounded(path, DEFAULT_ROUTER_REDB_CACHE_MIB)
}

/// Opens the router `redb` database at `path` with [`DEFAULT_ROUTER_REDB_CACHE_MIB`].
///
/// # Errors
/// Returns any [`redb::DatabaseError`] raised by `redb::Builder::open`.
pub fn open_router(path: impl AsRef<Path>) -> Result<redb::Database, redb::DatabaseError> {
    open_bounded(path, DEFAULT_ROUTER_REDB_CACHE_MIB)
}

/// Creates or opens a service `redb` database at `path` with [`DEFAULT_SERVICE_REDB_CACHE_MIB`].
///
/// # Errors
/// Returns any [`redb::DatabaseError`] raised by `redb::Builder::create`.
pub fn create_service(path: impl AsRef<Path>) -> Result<redb::Database, redb::DatabaseError> {
    create_bounded(path, DEFAULT_SERVICE_REDB_CACHE_MIB)
}

/// Opens a service `redb` database at `path` with [`DEFAULT_SERVICE_REDB_CACHE_MIB`].
///
/// # Errors
/// Returns any [`redb::DatabaseError`] raised by `redb::Builder::open`.
pub fn open_service(path: impl AsRef<Path>) -> Result<redb::Database, redb::DatabaseError> {
    open_bounded(path, DEFAULT_SERVICE_REDB_CACHE_MIB)
}

#[cfg(test)]
mod tests {
    use super::*;
    use redb::{ReadableDatabase, ReadableTable, TableDefinition};

    const TEST_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("redb_open_test");

    #[test]
    fn clamps_cache_size_override_and_uses_default_when_absent() {
        assert_eq!(
            cache_bytes_for(Some(0), DEFAULT_SERVICE_REDB_CACHE_MIB),
            8 * MIB_BYTES,
            "zero override must clamp up to 8 MiB"
        );
        assert_eq!(
            cache_bytes_for(Some(2048), DEFAULT_SERVICE_REDB_CACHE_MIB),
            1024 * MIB_BYTES,
            "oversized override must clamp down to 1024 MiB"
        );
        assert_eq!(
            cache_bytes_for(None, DEFAULT_SERVICE_REDB_CACHE_MIB),
            32 * MIB_BYTES,
            "absent override must select service default"
        );
        assert_eq!(
            cache_bytes_for(None, DEFAULT_ROUTER_REDB_CACHE_MIB),
            64 * MIB_BYTES,
            "absent override must select router default"
        );
        assert_eq!(
            cache_bytes_for(Some(128), DEFAULT_SERVICE_REDB_CACHE_MIB),
            128 * MIB_BYTES,
            "in-range override must be respected"
        );
    }

    #[test]
    fn creates_and_reopens_bounded_database_in_tempdir() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::TempDir::new()?;
        let path = dir.path().join("bounded.redb");
        {
            let db = create_bounded(&path, DEFAULT_SERVICE_REDB_CACHE_MIB)?;
            let tx = db.begin_write()?;
            tx.open_table(TEST_TABLE)?.insert("key", b"value".as_slice())?;
            tx.commit()?;
        }
        let db = open_bounded(&path, DEFAULT_SERVICE_REDB_CACHE_MIB)?;
        let rx = db.begin_read()?;
        let table = rx.open_table(TEST_TABLE)?;
        let value = table.get("key")?.ok_or("missing persisted row")?;
        assert_eq!(value.value(), b"value", "reopened database must preserve committed row");
        Ok(())
    }
}

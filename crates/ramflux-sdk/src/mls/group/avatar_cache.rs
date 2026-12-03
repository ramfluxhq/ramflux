// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Atomic, bounded member-image cache and account lifecycle erasure.

use super::{
    host::{self, fail},
    settings,
    store::Store,
};
use crate::{RamfluxClient, SdkError};
use std::{
    io::{Read as _, Write as _},
    path::Path,
};

pub(super) fn write(path: &Path, bytes: &[u8]) -> Result<(), SdkError> {
    let dir = path.parent().ok_or_else(|| fail("storage", "avatar cache directory"))?;
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file()) {
        let mut cached = Vec::new();
        std::fs::File::open(path)?
            .take((settings::IMAGE_MAX + 1) as u64)
            .read_to_end(&mut cached)?;
        if cached == bytes {
            return Ok(());
        }
    }
    let temp = path.with_extension(format!("{}.tmp", host::b64(&host::random_bytes::<16>()?)));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let result = (|| -> std::io::Result<()> {
        let mut file = options.open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&temp, path)
    })();
    if result.is_err()
        && let Err(error) = std::fs::remove_file(&temp)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(%error, "avatar temporary file cleanup failed");
    }
    result.map_err(SdkError::from)
}

pub(crate) fn erase_account_cache(root: &Path, owner: &str) -> Result<(), SdkError> {
    let dir =
        root.join("group-avatar-cache").join(blake3::hash(owner.as_bytes()).to_hex().as_str());
    match std::fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_symlink() => std::fs::remove_file(dir)?,
        Ok(_) => std::fs::remove_dir_all(dir)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

pub(crate) fn erase_account_images(client: &RamfluxClient) -> Result<(), SdkError> {
    let db = client.account_db()?;
    let store = Store::with_owner(db.mls_kv(), db.local_account_id.clone());
    let pending = store.staging();
    for id in store.index_ids()? {
        // Keep the sequence fence: after unlock, mutations require an authenticated refresh.
        pending.remove("rf/lg/settings", &id)?;
        pending.remove("rf/lg/settings-proof", &id)?;
        pending.remove("rf/lg/settings-retained", &id)?;
    }
    pending.commit_projection()?;
    erase_account_cache(&super::join::data_root(client)?, &db.local_account_id)
}

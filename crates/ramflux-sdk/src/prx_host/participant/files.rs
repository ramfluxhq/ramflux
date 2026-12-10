// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Private generated participant files. Config contains paths and identifiers, never credentials.

use crate::SdkError;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub(super) fn directory(root: &Path, account: &str) -> Result<PathBuf, SdkError> {
    crate::custody::valid_id(account)?;
    // The native account eraser owns this tree. Never recreate a removed account directory.
    let base = root.join("custody_accounts").join(account);
    require_private_dir(&base)?;
    let path = base.join("agent_host");
    private_dir(&path)?;
    Ok(std::path::absolute(path)?)
}

pub(super) fn private_dir(path: &Path) -> Result<(), SdkError> {
    match crate::platform::fs::create_owner_only_dir(path) {
        Ok(()) => {}
        Err(SdkError::Io(error)) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    require_private_dir(path)
}

fn require_private_dir(path: &Path) -> Result<(), SdkError> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_dir()
        || meta.file_type().is_symlink()
        || meta.uid() != rustix::process::getuid().as_raw()
        || meta.permissions().mode() & 0o777 != 0o700
    {
        return Err(super::super::refused("host_directory_refused", "agent host directory"));
    }
    Ok(())
}

pub(super) fn write_config(
    directory: &Path,
    config: &serde_json::Value,
) -> Result<PathBuf, SdkError> {
    write_private(directory, "config.json", &serde_json::to_vec(config)?)
}

pub(super) fn write_private(
    directory: &Path,
    name: &str,
    bytes: &[u8],
) -> Result<PathBuf, SdkError> {
    if bytes.len() > 65_536 {
        return Err(SdkError::LocalBus("agent host file too large".into()));
    }
    let path = directory.join(name);
    // A random, exclusive temp prevents following a substituted link or truncating live config.
    let temporary = directory.join(format!(
        ".config-{}.tmp",
        ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?)
    ));
    let mut file = crate::platform::fs::create_new_owner_only(&temporary)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&temporary, &path)?;
        crate::platform::fs::sync_path(directory)?;
        Ok(path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(temporary);
    }
    result
}

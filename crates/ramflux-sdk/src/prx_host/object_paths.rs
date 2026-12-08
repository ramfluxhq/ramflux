// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Shared launch-time fence between host-owned objects and the PRX workspace.

use crate::SdkError;
use sha2::{Digest, Sha256};
use std::{fmt::Write as _, path::Path};

pub(super) fn validate(state_path: &Path, account: &str, workspace: &Path) -> Result<(), SdkError> {
    if !workspace.is_absolute() {
        return Err(super::refused("host_workspace_invalid", "PRX workspace must be absolute"));
    }
    let parent =
        state_path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let parent = std::fs::canonicalize(parent)
        .map_err(|_| super::refused("host_directory_refused", "host state directory"))?;
    super::runtime::check_dir(&parent, false)?;
    let workspace = std::fs::canonicalize(workspace)
        .map_err(|_| super::refused("host_workspace_invalid", "PRX workspace is unavailable"))?;
    if !workspace.is_dir() {
        return Err(super::refused("host_workspace_invalid", "PRX workspace must be a directory"));
    }
    let mut name = String::with_capacity(64);
    let hash = Sha256::digest(account.as_bytes());
    for byte in hash.as_slice() {
        write!(&mut name, "{byte:02x}")
            .map_err(|_| super::refused("host_path_invalid", "account object identity"))?;
    }
    let objects = parent.join("bridge-objects").join(name);
    if objects.starts_with(&workspace) || workspace.starts_with(&objects) {
        return Err(super::refused(
            "host_workspace_overlap",
            "PRX workspace overlaps host bridge objects",
        ));
    }
    Ok(())
}

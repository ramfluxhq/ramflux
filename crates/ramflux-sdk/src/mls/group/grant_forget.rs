// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Durable sign-out intent outside the locked account database. Directory operations
//! refuse links and keep the intent until every proof has been wiped.

use std::path::Path;

use super::store::Store;
use crate::SdkError;

#[cfg(unix)]
#[path = "grant_forget/marker_unix.rs"]
mod marker;
#[cfg(windows)]
#[path = "grant_forget/marker_windows.rs"]
mod marker;

use marker::MarkerDir;

const DIRECTORY: &str = "group_open_forget";

/// Record a locked account's intent without following either directory or file links.
pub(super) fn write(root: &Path, account: &str) -> Result<(), SdkError> {
    crate::custody::valid_id(account)?;
    let dir = MarkerDir::open(root, true)?
        .ok_or_else(|| std::io::Error::other("missing marker directory"))?;
    dir.create(account)?;
    Ok(())
}

/// Errors reading or wiping keep the marker and prevent presenting any retained proof.
pub(super) fn apply(root: &Path, store: &Store) -> Result<(), SdkError> {
    let account = store.session_owner()?;
    crate::custody::valid_id(account)?;
    let Some(dir) = MarkerDir::open(root, false)? else { return Ok(()) };
    if !dir.contains(account)? {
        return Ok(());
    }
    super::session::forget_all_grants(store)?;
    dir.remove(account)?;
    Ok(())
}

/// Account erasure removes its pending intent; removal never follows a marker link.
pub(crate) fn remove(root: &Path, account: &str) -> Result<(), SdkError> {
    crate::custody::valid_id(account)?;
    if let Some(dir) = MarkerDir::open(root, false)? {
        dir.remove(account)?;
    }
    Ok(())
}

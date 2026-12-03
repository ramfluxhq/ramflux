// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Durable sign-out intent outside the locked account database. Directory-relative
//! operations refuse symlinks and keep the intent until every proof has been wiped.

use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{self, AtFlags, Mode, OFlags};

use super::store::Store;
use crate::SdkError;

const DIRECTORY: &str = "group_open_forget";
const DIR_FLAGS: OFlags =
    OFlags::RDONLY.union(OFlags::DIRECTORY).union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);

fn directory(root: &Path, create: bool) -> std::io::Result<Option<OwnedFd>> {
    let root = fs::open(root, DIR_FLAGS, Mode::empty())?;
    if create {
        match fs::mkdirat(&root, DIRECTORY, Mode::RWXU) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(error) => return Err(error.into()),
        }
    }
    let dir = match fs::openat(&root, DIRECTORY, DIR_FLAGS, Mode::empty()) {
        Ok(dir) => dir,
        Err(rustix::io::Errno::NOENT) if !create => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    fs::fchmod(&dir, Mode::RWXU)?;
    fs::fsync(&root)?;
    Ok(Some(dir))
}

/// Record a locked account's intent without following either directory or file symlinks.
pub(super) fn write(root: &Path, account: &str) -> Result<(), SdkError> {
    crate::custody::valid_id(account)?;
    let dir =
        directory(root, true)?.ok_or_else(|| std::io::Error::other("missing marker directory"))?;
    let file = fs::openat(
        &dir,
        account,
        OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(std::io::Error::from)?;
    fs::fchmod(&file, Mode::RUSR | Mode::WUSR).map_err(std::io::Error::from)?;
    fs::fsync(&file).map_err(std::io::Error::from)?;
    fs::fsync(&dir).map_err(std::io::Error::from)?;
    Ok(())
}

/// Errors reading or wiping keep the marker and prevent presenting any retained proof.
pub(super) fn apply(root: &Path, store: &Store) -> Result<(), SdkError> {
    let account = store.session_owner()?;
    crate::custody::valid_id(account)?;
    let Some(dir) = directory(root, false)? else { return Ok(()) };
    match fs::openat(
        &dir,
        account,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(_) => {}
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(error) => return Err(std::io::Error::from(error).into()),
    }
    super::session::forget_all_grants(store)?;
    unlink(&dir, account)?;
    Ok(())
}

/// Account erasure removes its pending intent; unlink never follows a marker symlink.
pub(crate) fn remove(root: &Path, account: &str) -> Result<(), SdkError> {
    crate::custody::valid_id(account)?;
    if let Some(dir) = directory(root, false)? {
        unlink(&dir, account)?;
    }
    Ok(())
}

fn unlink(dir: &OwnedFd, account: &str) -> std::io::Result<()> {
    match fs::unlinkat(dir, account, AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(error.into()),
    }
    fs::fsync(dir)?;
    Ok(())
}

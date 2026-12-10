// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Directory-relative sign-out markers on Unix.

use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{self, AtFlags, Mode, OFlags};
use rustix::io::Errno;

const DIR_FLAGS: OFlags =
    OFlags::RDONLY.union(OFlags::DIRECTORY).union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);

/// The open marker directory; every operation is relative to its descriptor.
pub(super) struct MarkerDir(OwnedFd);

impl MarkerDir {
    /// `None` when the directory is absent and `create` is false.
    pub(super) fn open(root: &Path, create: bool) -> std::io::Result<Option<Self>> {
        let root = fs::open(root, DIR_FLAGS, Mode::empty())?;
        if create {
            match fs::mkdirat(&root, super::DIRECTORY, Mode::RWXU) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(error) => return Err(error.into()),
            }
        }
        let dir = match fs::openat(&root, super::DIRECTORY, DIR_FLAGS, Mode::empty()) {
            Ok(dir) => dir,
            Err(Errno::NOENT) if !create => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        fs::fchmod(&dir, Mode::RWXU)?;
        fs::fsync(&root)?;
        Ok(Some(Self(dir)))
    }

    pub(super) fn create(&self, account: &str) -> std::io::Result<()> {
        let file = fs::openat(
            &self.0,
            account,
            OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?;
        fs::fchmod(&file, Mode::RUSR | Mode::WUSR)?;
        fs::fsync(&file)?;
        fs::fsync(&self.0)?;
        Ok(())
    }

    pub(super) fn contains(&self, account: &str) -> std::io::Result<bool> {
        match fs::openat(
            &self.0,
            account,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(_) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn remove(&self, account: &str) -> std::io::Result<()> {
        match fs::unlinkat(&self.0, account, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(error) => return Err(error.into()),
        }
        fs::fsync(&self.0)?;
        Ok(())
    }
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Account-private object exchange with directory-relative, no-follow file operations.
use crate::{Error, Result};
use rustix::fs::{Mode, OFlags};
use std::{
    fs::{DirBuilder, File},
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub(in crate::bridge) struct Objects {
    path: PathBuf,
    exchange: File,
    pending_path: PathBuf,
    pending: File,
}

pub(in crate::bridge) struct Object {
    pub file: tokio::fs::File,
    pub identity: Identity,
}

#[derive(Clone)]
pub(in crate::bridge) struct Identity {
    device: u64,
    inode: u64,
}
impl Identity {
    fn new(metadata: &std::fs::Metadata) -> Self {
        Self { device: metadata.dev(), inode: metadata.ino() }
    }
    fn matches(&self, metadata: &std::fs::Metadata) -> bool {
        self.device == metadata.dev() && self.inode == metadata.ino()
    }
}

pub(in crate::bridge) fn plain_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 255
        || matches!(name, "." | "..")
        || name.chars().any(|ch| ch.is_control() || matches!(ch, '/' | '\\'))
    {
        return Err(Error::EngineRejected);
    }
    Ok(())
}

impl Objects {
    pub(in crate::bridge) fn new(parent: &Path, account: &str) -> Result<Self> {
        use sha2::{Digest as _, Sha256};
        let parent = std::fs::canonicalize(parent).map_err(|_| Error::Storage)?;
        ramflux_sdk::prx_host::validate_directory_ancestors(&parent)
            .map_err(|_| Error::BridgeObjectDirectory)?;
        let account = super::hex_digest(Sha256::digest(account.as_bytes()).into())?;
        let exchange_base = parent.join("bridge-objects");
        let pending_base = parent.join("bridge-pending");
        drop(private_directory(&exchange_base)?);
        drop(private_directory(&pending_base)?);
        let path = exchange_base.join(&account);
        let pending_path = pending_base.join(account);
        let exchange = private_directory(&path)?;
        let pending = private_directory(&pending_path)?;
        path.to_str().ok_or(Error::Config)?;
        Ok(Self { path, exchange, pending_path, pending })
    }
    pub(in crate::bridge) fn path(&self) -> Result<&str> {
        self.check()?;
        self.path.to_str().ok_or(Error::Config)
    }
    pub(in crate::bridge) fn sweep(
        &self,
        retained: &std::collections::BTreeSet<&str>,
    ) -> Result<()> {
        self.check()?;
        crate::bridge::object_lifecycle::sweep(&self.exchange, retained)?;
        crate::bridge::object_lifecycle::sweep(&self.pending, retained)?;
        self.check()
    }
    fn check(&self) -> Result<()> {
        directory_matches(&self.path, &self.exchange)?;
        directory_matches(&self.pending_path, &self.pending)
    }
    pub(in crate::bridge) fn fresh_name() -> Result<String> {
        Ok(format!("rf-{}", ramflux_sdk::new_surface_message_id().map_err(|_| Error::State)?))
    }
    pub(in crate::bridge) fn create_export(&self, name: &str) -> Result<Object> {
        plain_name(name)?;
        self.check()?;
        let fd = rustix::fs::openat(
            &self.exchange,
            name,
            OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|_| Error::Storage)?;
        let file = File::from(fd);
        file.set_permissions(std::fs::Permissions::from_mode(0o600)).map_err(|_| Error::Storage)?;
        let identity = Identity::new(&file.metadata().map_err(|_| Error::Storage)?);
        Ok(Object { file: tokio::fs::File::from_std(file), identity })
    }
    pub(in crate::bridge) fn claim(&self, name: &str, size: u64) -> Result<Object> {
        plain_name(name)?;
        self.check()?;
        match open_regular(&self.exchange, name, Some(size)) {
            Ok(before) => {
                let identity = Identity::new(&before.metadata().map_err(|_| Error::Storage)?);
                rustix::fs::renameat(&self.exchange, name, &self.pending, name)
                    .map_err(|_| Error::EngineRejected)?;
                let file = open_regular(&self.pending, name, Some(size))?;
                if !identity.matches(&file.metadata().map_err(|_| Error::Storage)?) {
                    return Err(Error::EngineRejected);
                }
                Ok(Object { file: tokio::fs::File::from_std(file), identity })
            }
            Err(Error::EngineUnavailable) => {
                let file = open_regular(&self.pending, name, Some(size)).map_err(|error| {
                    if matches!(error, Error::EngineUnavailable) {
                        Error::EngineRejected
                    } else {
                        error
                    }
                })?;
                let identity = Identity::new(&file.metadata().map_err(|_| Error::Storage)?);
                Ok(Object { file: tokio::fs::File::from_std(file), identity })
            }
            Err(error) => Err(error),
        }
    }
    pub(in crate::bridge) fn remove_export(
        &self,
        name: &str,
        identity: Option<&Identity>,
    ) -> Result<()> {
        self.check()?;
        remove(&self.exchange, name, identity)
    }
    pub(in crate::bridge) fn remove_pending(&self, name: &str) -> Result<()> {
        self.check()?;
        plain_name(name)?;
        match rustix::fs::unlinkat(&self.pending, name, rustix::fs::AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(rustix::io::Errno::ISDIR) => Err(Error::EngineRejected),
            Err(_) => Err(Error::Storage),
        }
    }
}

fn private_directory(path: &Path) -> Result<File> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return Err(Error::Storage),
    }
    let before = std::fs::symlink_metadata(path).map_err(|_| Error::Storage)?;
    private_metadata(&before)?;
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| Error::Config)?;
    let file = File::from(fd);
    if !Identity::new(&before).matches(&file.metadata().map_err(|_| Error::Storage)?) {
        return Err(Error::Config);
    }
    Ok(file)
}
fn private_metadata(metadata: &std::fs::Metadata) -> Result<()> {
    if !metadata.file_type().is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o7777 != 0o700
    {
        return Err(Error::Config);
    }
    Ok(())
}
fn directory_matches(path: &Path, file: &File) -> Result<()> {
    let current = std::fs::symlink_metadata(path).map_err(|_| Error::Storage)?;
    private_metadata(&current)?;
    if !Identity::new(&current).matches(&file.metadata().map_err(|_| Error::Storage)?) {
        return Err(Error::Config);
    }
    Ok(())
}
fn open_regular(directory: &File, name: &str, size: Option<u64>) -> Result<File> {
    plain_name(name)?;
    let fd = rustix::fs::openat(
        directory,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| {
        if error == rustix::io::Errno::NOENT {
            Error::EngineUnavailable
        } else {
            Error::EngineRejected
        }
    })?;
    let file = File::from(fd);
    let metadata = file.metadata().map_err(|_| Error::Storage)?;
    if !metadata.file_type().is_file()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.nlink() != 1
        || size.is_some_and(|size| size != metadata.len())
    {
        return Err(Error::EngineRejected);
    }
    Ok(file)
}
fn remove(directory: &File, name: &str, identity: Option<&Identity>) -> Result<()> {
    plain_name(name)?;
    let file = match open_regular(directory, name, None) {
        Ok(file) => file,
        Err(Error::EngineUnavailable) => return Ok(()),
        Err(error) => return Err(error),
    };
    if let Some(identity) = identity
        && !identity.matches(&file.metadata().map_err(|_| Error::Storage)?)
    {
        return Err(Error::EngineUnavailable);
    }
    rustix::fs::unlinkat(directory, name, rustix::fs::AtFlags::empty()).map_err(|_| Error::Storage)
}

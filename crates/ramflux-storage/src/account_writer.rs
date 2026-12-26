// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Process ownership of account writers, independent of database generations.

use crate::StorageError;
use fs2::FileExt;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock, Weak};

/// Retains this process's account writer ownership until the guard is dropped.
///
/// Used by quiesced restore and generation cleanup before opening or replacing
/// account database files. Ownership is process-local and never serialized.
#[must_use]
pub struct AccountWriterLease {
    pub(crate) owner: Arc<AccountWriter>,
}

impl crate::AccountIndex {
    /// Acquires local writer ownership for a live account or a prepared restore.
    ///
    /// Creates the account directory if needed. Same-process writer connections
    /// share ownership; another process is refused without waiting.
    /// # Errors
    /// Returns `AccountWriterBusy`, filesystem errors or an invalid account ID.
    pub fn acquire_account_writer(
        &self,
        account: &str,
    ) -> Result<AccountWriterLease, StorageError> {
        let id = Path::new(account);
        if id.components().count() != 1
            || id.components().any(|part| !matches!(part, std::path::Component::Normal(_)))
        {
            return Err(StorageError::AuthorizationRejected);
        }
        std::fs::create_dir_all(self.root().join("accounts").join(account))?;
        Ok(AccountWriterLease { owner: AccountWriter::acquire(self.root(), account)? })
    }
}

pub(crate) struct AccountWriter {
    // Drop explicitly unlocks before close; process exit also releases ownership.
    // Never unlink this inode or use file age to break ownership.
    // Suspend closes the descriptor and keeps this owner so the in-memory generation stays put.
    file: Mutex<Option<File>>,
    path: PathBuf,
    // An exclusive owner is never shared with, and refuses, any other in-process holder.
    exclusive: bool,
    pub(crate) id: u64,
    // Shared across all same-process writer connections on this account so a commit on one
    // handle immediately invalidates WriterStamp caches on every sibling handle.
    pub(crate) mutation_epoch: Arc<std::sync::atomic::AtomicU64>,
    // Every account worker shares this fence across selected database generations.
    pub(crate) generation: RwLock<u64>,
}

static NEXT_ACCOUNT_WRITER_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

type Owners = BTreeMap<PathBuf, Weak<AccountWriter>>;
struct OwnerRegistry {
    owners: Mutex<Owners>,
    teardown_complete: Condvar,
}

static OWNERS: OnceLock<OwnerRegistry> = OnceLock::new();

fn owners() -> &'static OwnerRegistry {
    OWNERS.get_or_init(|| OwnerRegistry {
        owners: Mutex::new(BTreeMap::new()),
        teardown_complete: Condvar::new(),
    })
}

#[cfg(test)]
type DropHook = Arc<dyn Fn(&Path) + Send + Sync>;
#[cfg(test)]
static DROP_HOOK: OnceLock<Mutex<Option<DropHook>>> = OnceLock::new();

#[cfg(test)]
pub(crate) fn set_drop_hook(hook: Option<DropHook>) -> Result<(), StorageError> {
    *DROP_HOOK
        .get_or_init(|| Mutex::new(None))
        .lock()
        .map_err(|_| std::io::Error::other("account writer drop hook poisoned"))? = hook;
    Ok(())
}

#[cfg(test)]
static UPGRADE_HOOK: OnceLock<Mutex<Option<DropHook>>> = OnceLock::new();

/// Runs right after a registry owner was upgraded, with the registry mutex held.
#[cfg(test)]
fn upgrade_hook(path: &Path) {
    let hook = UPGRADE_HOOK.get_or_init(|| Mutex::new(None)).lock().ok().and_then(|h| h.clone());
    if let Some(hook) = hook {
        hook(path);
    }
}

#[cfg(test)]
pub(crate) fn set_upgrade_hook(hook: Option<DropHook>) {
    *UPGRADE_HOOK
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = hook;
}

#[derive(Debug, thiserror::Error)]
#[error("account writer lock failed at {}: {source}", path.display())]
struct WriterLockIo {
    path: PathBuf,
    #[source]
    source: std::io::Error,
}

fn lock_io(path: &Path, source: std::io::Error) -> StorageError {
    StorageError::Io(std::io::Error::new(
        source.kind(),
        WriterLockIo { path: path.to_path_buf(), source },
    ))
}

impl AccountWriter {
    pub(crate) fn acquire(root: &Path, account: &str) -> Result<Arc<Self>, StorageError> {
        Self::acquire_mode(root, account, false)
    }

    /// Acquires ownership that no other holder in this or another process may share.
    pub(crate) fn acquire_exclusive(root: &Path, account: &str) -> Result<Arc<Self>, StorageError> {
        Self::acquire_mode(root, account, true)
    }

    fn acquire_mode(
        root: &Path,
        account: &str,
        exclusive: bool,
    ) -> Result<Arc<Self>, StorageError> {
        let directory = root.join("accounts").join(account).canonicalize()?;
        let path = directory.join(".writer.lock");
        let registry = owners();
        let mut registered =
            registry.owners.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        while let Some(owner) = registered.get(&path) {
            if let Some(owner) = owner.upgrade() {
                #[cfg(test)]
                upgrade_hook(&path);
                if exclusive || owner.exclusive || !owner.holds_lock() {
                    // The upgraded Arc may be the last one. Its Drop locks the registry, so
                    // the guard must be released first. A suspended owner keeps the registry
                    // entry and the generation, but its descriptor is closed.
                    drop(registered);
                    let busy = owner.account_label();
                    drop(owner);
                    return Err(StorageError::AccountWriterBusy(busy));
                }
                return Ok(owner);
            }
            // The final Arc is already running Drop and will remove the entry
            // only after closing its descriptor under this mutex.
            registered = registry
                .teardown_complete
                .wait(registered)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        let file = match open_exclusive(&path) {
            Ok(file) => file,
            Err(StorageError::AccountWriterBusy(_)) => {
                return Err(StorageError::AccountWriterBusy(account.to_owned()));
            }
            Err(error) => return Err(error),
        };
        let owner = Arc::new(Self {
            file: Mutex::new(Some(file)),
            path: path.clone(),
            exclusive,
            id: NEXT_ACCOUNT_WRITER_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            mutation_epoch: Arc::new(std::sync::atomic::AtomicU64::new(1)),
            generation: RwLock::new(0),
        });
        registered.insert(path, Arc::downgrade(&owner));
        Ok(owner)
    }
}

fn open_exclusive(path: &Path) -> Result<File, StorageError> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path).map_err(|source| lock_io(path, source))?;
    match file.try_lock_exclusive() {
        Ok(()) => Ok(file),
        Err(error)
            if error.kind() == std::io::ErrorKind::WouldBlock
                || error.raw_os_error() == fs2::lock_contended_error().raw_os_error() =>
        {
            Err(StorageError::AccountWriterBusy(path.display().to_string()))
        }
        Err(error) => Err(lock_io(path, error)),
    }
}

impl AccountWriter {
    pub(crate) fn holds_lock(&self) -> bool {
        self.file.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_some()
    }

    pub(crate) fn release_lock(&self) {
        let mut slot = self.file.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(file) = slot.take() {
            let _ = FileExt::unlock(&file);
        }
    }

    pub(crate) fn reacquire_lock(&self) -> Result<(), StorageError> {
        let mut slot = self
            .file
            .lock()
            .map_err(|_| StorageError::Io(std::io::Error::other("account writer lock poisoned")))?;
        if slot.is_some() {
            return Ok(());
        }
        *slot = Some(open_exclusive(&self.path).map_err(|error| match error {
            StorageError::AccountWriterBusy(_) => {
                StorageError::AccountWriterBusy(self.account_label())
            }
            other => other,
        })?);
        Ok(())
    }

    fn account_label(&self) -> String {
        self.path
            .parent()
            .and_then(|dir| dir.file_name())
            .and_then(|name| name.to_str())
            .unwrap_or("account")
            .to_owned()
    }
}

impl Drop for AccountWriter {
    fn drop(&mut self) {
        let registry = owners();
        let mut registered =
            registry.owners.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        #[cfg(test)]
        {
            let hook = DROP_HOOK
                .get_or_init(|| Mutex::new(None))
                .lock()
                .ok()
                .and_then(|hook| hook.clone());
            if let Some(hook) = hook {
                hook(&self.path);
            }
        }
        // Unlock and close the descriptor before releasing the registry mutex. An acquire
        // can therefore observe either the live shared owner or a released
        // kernel lock, never the stale interval between those two states.
        let mut slot = self.file.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(file) = slot.take() {
            let _ = FileExt::unlock(&file);
            drop(file);
        }
        drop(slot);
        registered.remove(&self.path);
        registry.teardown_complete.notify_all();
    }
}

#[cfg(test)]
pub(crate) fn poison_registry() {
    let thread = std::thread::spawn(|| {
        let _registered = owners().owners.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        panic!("test: injected account writer registry poison");
    });
    assert!(thread.join().is_err(), "test: registry poison worker must unwind");
}

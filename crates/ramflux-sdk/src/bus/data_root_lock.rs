// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Cross-process daemon ownership, retained by any detached custody commit worker.
use crate::SdkError;
use std::{fs::File, path::Path, sync::Arc};

pub(crate) struct DataRootLock {
    _file: File,
}

// A restart may wait this long for the previous daemon's flock to leave the
// kernel. A process that still holds the lock is excluded for the whole wait.
pub(crate) const PREVIOUS_HOLDER_WAIT: std::time::Duration = std::time::Duration::from_millis(250);
const PREVIOUS_HOLDER_POLL: std::time::Duration = std::time::Duration::from_millis(5);

impl DataRootLock {
    pub(super) fn try_acquire(root: &Path) -> Result<Arc<Self>, SdkError> {
        let file = crate::platform::fs::open_owner_only_read_write(&root.join("daemon.lock"))?;
        crate::platform::fs::try_lock_exclusive(&file).map_err(|error| {
            if error.kind() == std::io::ErrorKind::WouldBlock {
                SdkError::DataRootInUse
            } else {
                SdkError::Io(error)
            }
        })?;
        Ok(Arc::new(Self { _file: file }))
    }

    pub(crate) fn acquire(root: &Path) -> Result<Arc<Self>, SdkError> {
        Self::acquire_within(root, PREVIOUS_HOLDER_WAIT)
    }

    /// Like `acquire`, but waits up to `wait` for a holder to release the flock. The wait
    /// never signals the holder to yield; it only polls the kernel lock.
    pub(crate) fn acquire_within(
        root: &Path,
        wait: std::time::Duration,
    ) -> Result<Arc<Self>, SdkError> {
        // Never unlink this file: all daemon instances must lock the same inode.
        let path = root.join("daemon.lock");
        let file = crate::platform::fs::open_owner_only_read_write(&path)?;
        lock_until_previous_holder_exits(&file, wait).map_err(|error| {
            if error.kind() == std::io::ErrorKind::WouldBlock {
                SdkError::DataRootInUse
            } else {
                SdkError::Io(error)
            }
        })?;
        Ok(Arc::new(Self { _file: file }))
    }
}

fn lock_until_previous_holder_exits(
    file: &File,
    wait: std::time::Duration,
) -> Result<(), std::io::Error> {
    let deadline = std::time::Instant::now() + wait;
    loop {
        match crate::platform::fs::try_lock_exclusive(file) {
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(PREVIOUS_HOLDER_POLL);
            }
            result => return result,
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn custody_data_root_lease_outlives_the_daemon_while_a_commit_worker_holds_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = crate::custody::tests::Root::new()?;
        let owner = DataRootLock::acquire(&root.0)?;
        let worker = Arc::clone(&owner);
        assert!(matches!(DataRootLock::acquire(&root.0), Err(SdkError::DataRootInUse)));
        assert_eq!(crate::bus::io::local_bus_error_code(&SdkError::DataRootInUse), "DataRootInUse");
        assert_eq!(SdkError::DataRootInUse.to_string(), "data root is in use by another daemon");
        drop(owner);
        assert!(DataRootLock::acquire(&root.0).is_err());
        drop(worker);
        assert!(DataRootLock::acquire(&root.0).is_ok());
        Ok(())
    }
}

#[cfg(test)]
mod ceremony_tests {
    use super::*;
    use crate::custody::{
        CreationCeremony,
        tests::{Root, TestVault, input, words},
    };
    #[test]
    fn public_ceremony_refuses_while_daemon_holds_data_root()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = Root::new()?;
        let daemon = DataRootLock::acquire(&root.0)?;
        assert!(matches!(
            CreationCeremony::begin(&root.0, input("blocked"), 100),
            Err(SdkError::DataRootInUse)
        ));
        drop(daemon);
        assert!(CreationCeremony::begin(&root.0, input("allowed"), 100).is_ok());
        Ok(())
    }
    #[test]
    fn public_ceremony_excludes_concurrent_reconciliation_until_confirmation()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = Root::new()?;
        let mut ceremony = CreationCeremony::begin(&root.0, input("creating"), 100)?;
        let phrase = ceremony.show_once()?;
        let answers = words(&phrase, ceremony.hidden_challenge()?)?;
        let other_root = root.0.clone();
        std::thread::spawn(move || {
            assert!(matches!(DataRootLock::acquire(&other_root), Err(SdkError::DataRootInUse)));
        })
        .join()
        .map_err(|_| "reconciler panicked")?;
        ceremony.confirm(&answers, &TestVault::default(), 100)?;
        let lease = DataRootLock::acquire(&root.0)?;
        crate::custody::reconcile_incomplete_markers(&root.0, &lease)?;
        assert!(crate::custody::load_account(&root.0, "creating", 100).is_ok());
        Ok(())
    }
}

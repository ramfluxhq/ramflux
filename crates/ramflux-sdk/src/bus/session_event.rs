// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Connection-wide account session fan-out. Not a journal topic.

/// Bus method of the session event. It is an event, not a request.
pub(crate) const METHOD: &str = "account.session.changed";

/// Pending session frames kept per connection. One slot per account.
pub(crate) const QUEUE_LIMIT: usize = 32;

pub(in crate::bus) enum SessionState {
    Unlocked,
    Locked,
    Removed,
    Deleted,
    RemoteDeleted,
    Unlinked,
}

impl SessionState {
    pub(in crate::bus) const fn wire(self) -> &'static str {
        match self {
            Self::Unlocked => "unlocked",
            Self::Locked => "locked",
            Self::Removed => "removed",
            Self::Deleted => "deleted",
            Self::RemoteDeleted => "remote_deleted",
            Self::Unlinked => "unlinked",
        }
    }
}

pub(in crate::bus) enum SessionReason {
    Lock,
    SignOut,
    Unlock,
    Switch,
    Created,
    Restored,
    Removed,
    AppLock,
    AccountDeleted,
    SelfUnlinked,
}

impl SessionReason {
    pub(in crate::bus) const fn wire(self) -> &'static str {
        match self {
            Self::Lock => "lock",
            Self::SignOut => "sign_out",
            Self::Unlock => "unlock",
            Self::Switch => "switch",
            Self::Created => "created",
            Self::Restored => "restored",
            Self::Removed => "removed",
            Self::AppLock => "app_lock",
            Self::AccountDeleted => "account_deleted",
            Self::SelfUnlinked => "self_unlinked",
        }
    }
}

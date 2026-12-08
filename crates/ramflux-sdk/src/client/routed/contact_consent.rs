// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Joined DM traffic waits for independently authenticated sibling consent metadata.
use super::{GatewayInboxEntry, Kind, Opened, RamfluxClient, SdkError};
use crate::client::identity_authority::HeadUse;

impl RamfluxClient {
    /// This only defers receive; MLS membership never grants contact consent.
    /// Explicit contact refusals keep their existing terminal handling.
    pub(super) fn defer_admitted_contact_message(
        &self,
        entry: &GatewayInboxEntry,
        opened: &Opened,
    ) -> Result<(), SdkError> {
        if opened.routing.kind != Kind::Direct || Self::native_contact_root(&opened.body)?.is_some()
        {
            return Ok(());
        }
        let source = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        let root = source.root_commitment();
        if self.friend_rejection_reason(root)?.is_some() {
            return Ok(());
        }
        self.contact_request_admission(entry)?;
        if self
            .account_db()?
            .friend_link_for_peer(root)?
            .is_some_and(|link| link.state != "accepted")
        {
            return Ok(());
        }
        if !self.admitted_contact_scope(opened)? {
            return Ok(());
        }
        // The sibling's Welcome and a peer application can precede OwnContactSync.
        // A stale prepared bootstrap can also outlive that sync. Retry through the
        // normal classifier; projection still requires current consent at commit.
        Err(SdkError::InboundPending("joined DM awaits authenticated contact consent".into()))
    }

    pub(super) fn admitted_contact_scope(&self, opened: &Opened) -> Result<bool, SdkError> {
        if opened.routing.kind != Kind::Direct {
            return Ok(false);
        }
        let peer = self.mls_group_peer(&opened.group_id)?;
        let own = self.own_account_anchor()?;
        if peer != opened.remote_device.root_commitment() || peer == own {
            return Ok(false);
        }
        let scope = crate::mls::order::Scope::dm(&own, &peer)?;
        Ok(opened.routing.conversation_id.as_bytes() == scope.conversation_id.as_slice())
    }
}

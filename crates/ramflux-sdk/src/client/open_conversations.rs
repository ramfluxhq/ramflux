// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Reach-authorized direct conversations use the ordinary history, never request quarantine.
use crate::{RamfluxClient, SdkError};
use ramflux_protocol::account_reach::{ReachMode, ReachRecord};
use serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize)]
pub(crate) struct OpenConversation {
    pub peer_root: String,
    pub principal_id: String,
    pub conversation_id: String,
}
impl RamfluxClient {
    pub(crate) fn open_direct_allowed(
        &self,
        peer: &str,
        conversation: &str,
    ) -> Result<bool, SdkError> {
        if self.born_v3_account.is_none() {
            return Ok(false);
        }
        let db = self.account_db()?;
        let own = self.own_account_anchor()?;
        if ramflux_protocol::message::dm_scope::derive(&own, peer)
            .map_err(|_| ramflux_protocol::username_directory::DirectoryCode::OwnershipMismatch)?
            != conversation
        {
            return Ok(false);
        }
        if db.block_sync_pending(crate::time::now_unix_timestamp())?
            || crate::account_reach::sync_pending(db, &own)?
            || self.friend_rejection_reason(peer)?.is_some()
            || db
                .contact_request_fence(peer, crate::time::now_unix_timestamp())?
                .is_some_and(|(state, _)| state == "blocked")
        {
            return Ok(false);
        }
        if crate::reach_grants::permission(db, &own, peer)?.is_some() {
            return Ok(true);
        }
        Ok(db
            .load_actor_state::<ReachRecord>(&format!("reach/floor/{own}"))?
            .is_some_and(|record| record.policy.body.mode == ReachMode::Open))
    }
    pub(crate) fn remember_open_conversation(
        &self,
        peer: &str,
        principal: &str,
        conversation: &str,
    ) -> Result<(), SdkError> {
        let own = self.own_account_anchor()?;
        if ramflux_protocol::message::dm_scope::derive(&own, peer)
            .map_err(|_| ramflux_protocol::username_directory::DirectoryCode::OwnershipMismatch)?
            != conversation
        {
            return Err(SdkError::LocalBusPermissionDenied);
        }
        self.account_db()?.persist_actor_state(
            &format!("reach/conversation/{conversation}"),
            &OpenConversation {
                peer_root: peer.into(),
                principal_id: principal.into(),
                conversation_id: conversation.into(),
            },
        )?;
        Ok(())
    }
    pub(crate) fn open_conversation(
        &self,
        conversation: &str,
    ) -> Result<Option<OpenConversation>, SdkError> {
        if let Some(row) =
            self.account_db()?.load_actor_state(&format!("reach/conversation/{conversation}"))?
        {
            return Ok(Some(row));
        }
        // Derive placement after sibling sync or restore from the ordinary verified participant
        // binding. Reach-specific transient actor rows are deliberately not backup authority.
        let Some(own) = self.born_v3_account.as_ref() else {
            return Ok(None);
        };
        let Some(row) = self.account_db()?.client_record("conversation", conversation)? else {
            return Ok(None);
        };
        if row.get("kind").and_then(serde_json::Value::as_str) != Some("direct") {
            return Ok(None);
        }
        let Some(roots) = row.get("participant_roots").and_then(serde_json::Value::as_array) else {
            return Ok(None);
        };
        let own_root = &own.record().body.account_anchor;
        if roots.len() != 2 || !roots.iter().any(|root| root.as_str() == Some(own_root)) {
            return Ok(None);
        }
        let Some(peer) =
            roots.iter().filter_map(serde_json::Value::as_str).find(|root| *root != own_root)
        else {
            return Ok(None);
        };
        if ramflux_protocol::message::dm_scope::derive(own_root, peer).ok().as_deref()
            != Some(conversation)
        {
            return Ok(None);
        }
        let principal = row
            .get("participants")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            .find(|id| *id != own.record().body.principal_id)
            .unwrap_or(peer);
        Ok(Some(OpenConversation {
            peer_root: peer.into(),
            principal_id: principal.into(),
            conversation_id: conversation.into(),
        }))
    }
    pub(crate) fn conversation_placement(
        &self,
        conversation: &str,
    ) -> Result<Option<&'static str>, SdkError> {
        let Some(peer) = self.open_conversation(conversation)? else {
            return Ok(None);
        };
        let own = self.own_account_anchor()?;
        if self.friend_link_peer_is_accepted(&peer.peer_root)?
            || crate::reach_grants::permission(self.account_db()?, &own, &peer.peer_root)?
                .is_some_and(|grant| grant.accepted)
        {
            return Ok(Some("direct"));
        }
        Ok(Some("requests"))
    }
    pub(crate) fn open_conversation_can_accept(
        &self,
        conversation: &str,
    ) -> Result<bool, SdkError> {
        let Some(row) = self.open_conversation(conversation)? else {
            return Ok(false);
        };
        let own = self.own_account_anchor()?;
        let db = self.account_db()?;
        Ok(self.conversation_placement(conversation)? == Some("requests")
            && ramflux_protocol::message::dm_scope::derive(&own, &row.peer_root).ok().as_deref()
                == Some(conversation)
            && !db.block_sync_pending(crate::time::now_unix_timestamp())?
            && !crate::account_reach::sync_pending(db, &own)?
            && self.friend_rejection_reason(&row.peer_root)?.is_none()
            && db
                .contact_request_fence(&row.peer_root, crate::time::now_unix_timestamp())?
                .is_none_or(|(state, _)| state != "blocked"))
    }
}

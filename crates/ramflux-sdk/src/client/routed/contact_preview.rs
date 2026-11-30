// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Roll back a stranger's speculative decrypt before resolving delayed public evidence.
use super::{GatewayInboxEntry, Opened, RamfluxClient, Routing, SdkError};
use crate::client::identity_authority::HeadUse;
use crate::prekey::SdkDeviceManifestResponse;
use zeroize::Zeroizing;

const MAX_PENDING_OPENS: usize = 16;

#[derive(Clone)]
pub(crate) struct PendingOpen {
    opened: Opened,
    writes: crate::mls::ReceiveCapture,
}

fn binding(entry: &GatewayInboxEntry, local: &str) -> Result<[u8; 32], SdkError> {
    Ok(*blake3::hash(&ramflux_protocol::canonical_json_bytes(&(local, &entry.envelope))?)
        .as_bytes())
}

type Preview = Option<(Routing, Zeroizing<Vec<u8>>)>;
enum Rollback {
    Ready(Box<Option<PendingOpen>>),
    Failed(SdkError),
}
impl From<SdkError> for Rollback {
    fn from(error: SdkError) -> Self {
        Self::Failed(error)
    }
}
impl From<ramflux_storage::StorageError> for Rollback {
    fn from(error: ramflux_storage::StorageError) -> Self {
        Self::Failed(error.into())
    }
}

impl RamfluxClient {
    /// A rollback-only candidate open authenticated the exact envelope and MLS sender even
    /// when its temporary directory cache rolled back. Retention can reuse that proof;
    /// retry/application must still obtain current authority and contact consent normally.
    pub(crate) fn admitted_pending_contact_source(
        &self,
        entry: &GatewayInboxEntry,
        local: &str,
    ) -> Result<Option<ramflux_crypto::RootQualifiedDeviceRef>, SdkError> {
        let pending = self.pending_routed_opens.borrow();
        let Some(pending) = pending.get(&binding(entry, local)?) else { return Ok(None) };
        if pending.opened.local_device != self.local_device_identity(local)?
            || !self.admitted_contact_scope(&pending.opened)?
        {
            return Ok(None);
        }
        Ok(Some(pending.opened.remote_device.clone()))
    }

    fn stage_routed_open(
        &self,
        entry: &GatewayInboxEntry,
        local: &str,
    ) -> Result<PendingOpen, SdkError> {
        self.authenticated_envelope_sender(HeadUse::NewAuthorization, entry)?;
        if let Some(pending) =
            self.pending_routed_opens.borrow_mut().remove(&binding(entry, local)?)
        {
            return Ok(pending);
        }
        let writes =
            std::sync::Arc::new(std::sync::Mutex::new(crate::mls::ReceiveWrites::default()));
        let opened =
            self.open_routed_captured(entry, local, Some(std::sync::Arc::clone(&writes)))?;
        Ok(PendingOpen { opened, writes })
    }

    fn remember_routed_preview(
        &self,
        entry: &GatewayInboxEntry,
        local: &str,
        pending: Option<PendingOpen>,
    ) -> Result<Preview, SdkError> {
        let Some(pending) = pending else { return Ok(None) };
        let preview = (pending.opened.routing.clone(), pending.opened.body.clone());
        let mut held = self.pending_routed_opens.borrow_mut();
        if held.len() >= MAX_PENDING_OPENS {
            held.clear();
        }
        held.insert(binding(entry, local)?, pending);
        Ok(Some(preview))
    }

    pub(super) fn prepared_routed_open(
        &self,
        entry: &GatewayInboxEntry,
        local: &str,
    ) -> Result<Option<Opened>, SdkError> {
        let Some(pending) =
            self.pending_routed_opens.borrow().get(&binding(entry, local)?).cloned()
        else {
            return Ok(None);
        };
        let remote = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        self.authenticated_envelope_sender(HeadUse::NewAuthorization, entry)?;
        if remote != pending.opened.remote_device
            || self.local_device_identity(local)? != pending.opened.local_device
        {
            return Err(super::invalid("prepared receive device changed"));
        }
        let mut opened = pending.opened;
        opened.receive_writes = Some(pending.writes);
        Ok(Some(opened))
    }

    pub(super) fn open_routed_for_apply(
        &self,
        entry: &GatewayInboxEntry,
        local: &str,
    ) -> Result<Opened, SdkError> {
        if self.prepared_routed_open(entry, local)?.is_none() {
            self.preview_inbound_route(entry, local)?;
        }
        self.prepared_routed_open(entry, local)?
            .ok_or_else(|| super::invalid("prepared receive missing"))
    }

    /// The receive owner calls this inside the projection/receipt transaction. A changed MLS
    /// snapshot invalidates the preparation; no plaintext is recovered after a decrypt failure.
    pub(super) fn commit_prepared_mls(
        &self,
        entry: &GatewayInboxEntry,
        opened: &Opened,
    ) -> Result<(), SdkError> {
        let Some(writes) = &opened.receive_writes else { return Ok(()) };
        self.pending_routed_opens
            .borrow_mut()
            .remove(&binding(entry, opened.local_device.device_id())?);
        let kv = crate::mls::SqlMlsKv::new(self.account_db()?.mls_kv());
        if !kv.apply_received(writes).map_err(ramflux_mls::MlsError::from)? {
            return Err(SdkError::InboundPending(
                "MLS receive snapshot changed; preparation must be repeated".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn preview_inbound_route(
        &self,
        entry: &GatewayInboxEntry,
        local: &str,
    ) -> Result<Preview, SdkError> {
        let result: Result<(), Rollback> = self.account_db()?.write_transaction(|| {
            self.require_pair_device_active(&self.local_device_identity(local)?)?;
            // A foreground receive can settle this entry while source preparation awaits I/O.
            // Recheck its durable receipt on the writer before touching the sender ratchet.
            if self.routed_duplicate_delivery(entry)?.is_some()
                || self.retained_committed_receipt_key(entry)?.is_some()
            {
                tracing::debug!(inbox_seq = entry.inbox_seq, "routed preview already settled");
                return Err(Rollback::Ready(Box::new(None)));
            }
            let pending = self.stage_routed_open(entry, local)?;
            Err(Rollback::Ready(Box::new(Some(pending))))
        });
        match result {
            Err(Rollback::Ready(preview)) => self.remember_routed_preview(entry, local, *preview),
            Err(Rollback::Failed(error)) => Err(error),
            Ok(()) => Err(super::invalid("receive preview unexpectedly committed")),
        }
    }

    pub(crate) fn preview_native_contact_request(
        &self,
        entry: &GatewayInboxEntry,
        manifest: &SdkDeviceManifestResponse,
        local: &str,
    ) -> Result<Preview, SdkError> {
        let result: Result<(), Rollback> = self.account_db()?.write_transaction(|| {
            self.remember_contact_request_cache(manifest)?;
            self.persist_fetched_identity_directory(manifest)?;
            let receipt = self.authenticated_committed_key(HeadUse::NewAuthorization, entry)?;
            if self.account_db()?.actor_state_exists(&receipt)? {
                return Err(Rollback::Ready(Box::new(None)));
            }
            let pending = self.stage_routed_open(entry, local)?;
            // Authority and SQL effects roll back before awaiting public evidence. The opened
            // message and its guarded MLS writes pass to application without another decrypt.
            Err(Rollback::Ready(Box::new(Some(pending))))
        });
        match result {
            Err(Rollback::Ready(preview)) => self.remember_routed_preview(entry, local, *preview),
            Err(Rollback::Failed(error)) => Err(error),
            Ok(()) => Err(super::invalid("contact preview unexpectedly committed")),
        }
    }
}

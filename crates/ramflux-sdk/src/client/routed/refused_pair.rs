// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Consume only source-authenticated AEAD transport on a refused durable frame; no body effects.
use super::{
    GatewayInboxEntry, HeadUse, RamfluxClient, SdkError, decode, refuse_received_outer_fields,
    report,
};

impl RamfluxClient {
    pub(super) fn commit_authenticated_refused_transport(
        &self,
        entry: &GatewayInboxEntry,
        local: &str,
    ) -> Result<(), SdkError> {
        self.authenticated_envelope_sender(HeadUse::NewAuthorization, entry)?;
        refuse_received_outer_fields(&entry.envelope)?;
        let packet = decode(&entry.envelope)?;
        report::refuse_payload_outer_mismatch(&entry.envelope, &packet)?;
        self.local_device_identity(local)?;
        let remote = self.authenticated_device_identity(HeadUse::NewAuthorization, entry)?;
        if remote.root_commitment() != self.own_account_anchor()?
            && !self.friend_link_peer_is_accepted(remote.root_commitment())?
        {
            return Ok(());
        }
        if packet.x3dh.is_some() {
            return Err(super::invalid("refused MLS transport cannot bootstrap"));
        }
        let _opened = self.open_shared(&remote, &packet.ciphertext.ciphertext)?;
        Ok(())
    }
}

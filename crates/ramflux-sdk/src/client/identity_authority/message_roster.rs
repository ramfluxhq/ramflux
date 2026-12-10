// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Current message-capable custody devices, shared by recipient and membership gates.
use crate::{RamfluxClient, SdkError};
use ramflux_crypto::custody::VerifiedRecord;
use std::collections::BTreeSet;

pub(crate) struct MessageRoster {
    pub authority: VerifiedRecord,
    pub devices: BTreeSet<String>,
}

impl RamfluxClient {
    pub(crate) fn custody_message_roster(
        &self,
        root: &str,
        principal: &str,
    ) -> Result<Option<MessageRoster>, SdkError> {
        let Some(authority) =
            self.current_custody_authority(root, crate::custody::network_now()?)?
        else {
            return Ok(None);
        };
        let body = &authority.envelope().body;
        if body.principal_id != principal {
            return Err(super::invalid("custody principal mismatch"));
        }
        let devices = body
            .devices
            .iter()
            .filter(|device| {
                device.status == ramflux_protocol::DeviceSetStatus::Active
                    && !authority.revoked_ids().contains(&device.device_id)
                    && device.branch_certificate.as_ref().is_some_and(|certificate| {
                        certificate.body.capabilities.iter().any(|scope| scope == "message")
                    })
            })
            .map(|device| device.device_id.clone())
            .collect();
        Ok(Some(MessageRoster { authority, devices }))
    }
}

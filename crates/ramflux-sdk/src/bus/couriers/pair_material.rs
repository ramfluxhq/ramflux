// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Network-only pair-material acquisition; validation and ratchet changes stay on the actor.

use crate::bus::connection_manager::SessionContext;
use crate::client::routed::{SendMaterial, SendMaterialRequest};
use crate::{GatewaySessionConfig, SdkDeviceManifestResponse, SdkError};

pub(crate) async fn fetch(
    context: &SessionContext,
    config: &GatewaySessionConfig,
    request: SendMaterialRequest,
    class: crate::bus::connection_manager::CallClass,
) -> Result<SendMaterial, SdkError> {
    let manifest = if let Some(root) = request.root {
        let started = std::time::Instant::now();
        let response = crate::prekey::sdk_gateway_get_json::<Option<SdkDeviceManifestResponse>>(
            config,
            &format!("/mvp1/device-manifest/{root}"),
        )
        .await?
        .ok_or_else(|| SdkError::InboundPending("recipient authority unavailable".into()))?
        .fetched_from(started);
        Some((root, response))
    } else {
        None
    };
    if let Some((anchor, operation)) = request.dm {
        context
            .ensure_dm(anchor, operation, manifest.as_ref().map(|(_, value)| value.clone()))
            .await?;
    }
    let _ = (class, request.prekey);
    Ok(SendMaterial { manifest, bundle: None })
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

#![allow(unused_imports)]
#![allow(clippy::wildcard_imports)]
use super::*;

pub(crate) async fn handle_device(socket: PathBuf, command: DeviceCommand) -> Result<(), RfError> {
    if let DeviceAction::UnlinkSelf(unlink) = &command.action {
        #[cfg(feature = "itest-memory-vault")]
        if unlink.itest_noninteractive {
            crate::cli::require_itest_noninteractive()?;
            return super::account_ceremony::send_unlink_self_frame(&socket, unlink).await;
        }
        return super::account_ceremony::unlink_self(&socket, unlink).await;
    }
    let mut bus = LocalBusClient::connect(socket).await?;
    match command.action {
        DeviceAction::Refresh(refresh) => print_json(
            &bus.request(
                Some(refresh.account),
                "device",
                "device.refresh",
                serde_json::json!({"principal_commitment":refresh.principal_commitment}),
            )
            .await?,
        ),
        DeviceAction::Rename(rename) => print_json(
            &bus.request(
                Some(rename.account),
                "device",
                "device.rename",
                serde_json::json!({"device_id": rename.device, "label": rename.label}),
            )
            .await?,
        ),
        DeviceAction::Revoke(revoke) => {
            let request = LocalBusDeviceRevokeRequest { device_id: revoke.device };
            print_json(
                &bus.request(
                    Some(revoke.account),
                    "device",
                    "device.revoke",
                    serde_json::to_value(request)?,
                )
                .await?,
            )
        }
        DeviceAction::List(selector) => print_json(
            &bus.request(Some(selector.account), "device", "device.list", serde_json::json!({}))
                .await?,
        ),
        DeviceAction::Sync(sync) => handle_device_sync(&mut bus, sync).await,
        DeviceAction::PushPolicy(policy) => print_json(
            &bus.request(
                Some(policy.account),
                "device",
                "device.push_policy.set",
                serde_json::json!({"device_class": policy.class, "muted": policy.muted}),
            )
            .await?,
        ),
        DeviceAction::Activity(selector) => print_json(
            &bus.request(
                Some(selector.account),
                "device",
                "device.activity.report",
                serde_json::json!({}),
            )
            .await?,
        ),
        DeviceAction::NotificationsCleared(selector) => print_json(
            &bus.request(
                Some(selector.account),
                "device",
                "device.notifications.cleared",
                serde_json::json!({}),
            )
            .await?,
        ),
        DeviceAction::UnlinkSelf(_) => {
            Err(RfError::Message("device.unlink_self requires terminal confirmation.".into()))
        }
    }
}

async fn handle_device_sync(
    bus: &mut LocalBusClient,
    command: DeviceSyncCommand,
) -> Result<(), RfError> {
    match command.action {
        DeviceSyncAction::Export(export) => {
            let request = ramflux_sdk::LocalBusDeviceSyncExportRequest {
                target_device_id: export.target_device,
                relay_endpoint: export.relay_endpoint,
                relay_service_key_base64: None,
                chunk_size: export.chunk_size,
            };
            print_json(
                &bus.request(
                    Some(export.account),
                    "device",
                    "device.sync.export",
                    serde_json::to_value(request)?,
                )
                .await?,
            )
        }
    }
}

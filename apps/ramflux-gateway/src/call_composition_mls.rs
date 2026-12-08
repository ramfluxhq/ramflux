// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Real MLS router stores for the authenticated call-composition gateway fixture.

use ramflux_node_core::{
    DM_ORDER_ROUTER_PATH, DmCaller, DmOrderCall, DmOrderService, KEY_PACKAGE_FETCH_PATH,
    KEY_PACKAGE_PUBLISH_PATH, KEY_PACKAGE_STATUS_PATH, KeyPackageFetchCall, KeyPackageFetchLimits,
    KeyPackagePublishCall, KeyPackageStatusCall,
    test_support::notification_authority::NativeScenario,
};
use ramflux_transport::GatewayQuicRequest;
use serde_json::Value;

#[derive(Default)]
pub(super) struct Routes {
    order: DmOrderService,
    fetch_limits: KeyPackageFetchLimits,
}

impl Routes {
    pub(super) fn route(
        &self,
        request: &GatewayQuicRequest,
        system: &NativeScenario,
    ) -> anyhow::Result<Option<(u16, Value)>> {
        if !matches!(
            request.path.as_str(),
            DM_ORDER_ROUTER_PATH
                | KEY_PACKAGE_FETCH_PATH
                | KEY_PACKAGE_PUBLISH_PATH
                | KEY_PACKAGE_STATUS_PATH
        ) {
            return Ok(None);
        }
        anyhow::ensure!(request.method == "POST", "MLS router routes require POST");
        let now = ramflux_node_core::now_unix_seconds();
        let body = match request.path.as_str() {
            KEY_PACKAGE_STATUS_PATH => {
                let call: KeyPackageStatusCall = serde_json::from_value(request.body.clone())?;
                serde_json::to_value(system.router_store.key_package_status(
                    &call.anchor,
                    &call.device_id,
                    now,
                )?)?
            }
            KEY_PACKAGE_PUBLISH_PATH => {
                let call: KeyPackagePublishCall = serde_json::from_value(request.body.clone())?;
                serde_json::to_value(system.router_store.key_package_publish(
                    &call.anchor,
                    &call.device_id,
                    &call.request,
                    now,
                )?)?
            }
            KEY_PACKAGE_FETCH_PATH => {
                let call: KeyPackageFetchCall = serde_json::from_value(request.body.clone())?;
                if let Err(retry_after) =
                    self.fetch_limits.admit(None, call.requester.as_deref(), now)
                {
                    return Ok(Some((429, serde_json::json!({"retry_after":retry_after}))));
                }
                serde_json::to_value(system.router_store.key_package_fetch(&call.anchor, now)?)?
            }
            DM_ORDER_ROUTER_PATH => {
                let call: DmOrderCall = serde_json::from_value(request.body.clone())?;
                anyhow::ensure!(call.orderer_node.is_none(), "fixture orderer must be local");
                let caller =
                    DmCaller { anchor: &call.anchor, origin_node: "node-test", local: true };
                serde_json::to_value(self.order.handle(
                    &system.router_store,
                    &caller,
                    &call.op,
                    now,
                )?)?
            }
            _ => anyhow::bail!("unclassified MLS router route"),
        };
        Ok(Some((200, body)))
    }
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Chooses local delivery or a home forward for one gateway submit.

use crate::RouterMeshClient;
use crate::clients::router_post_json_async;

pub(crate) enum Route<'a> {
    Local,
    Remote(&'a str),
    Refused(&'static str),
}

pub(crate) fn route_frame<'a>(
    local_node: &str,
    submit: &'a ramflux_node_core::GatewaySubmitFrame,
) -> Route<'a> {
    let call = submit.call_intent.is_some()
        || submit.wake_id.is_some()
        || submit.call_ref.is_some()
        || submit.call_terminal.is_some()
        || submit.call_context.is_some();
    route(local_node, submit.target_node.as_deref(), call)
}

pub(crate) fn route<'a>(local_node: &str, target: Option<&'a str>, call: bool) -> Route<'a> {
    let _ = call;
    let Some(target) = target.map(str::trim).filter(|value| !value.is_empty()) else {
        return Route::Local;
    };
    if !node_id(target) {
        return Route::Refused("rejected_target_node");
    }
    if target == local_node {
        return Route::Local;
    }
    Route::Remote(target)
}

fn node_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=63).contains(&bytes.len())
        && !value.starts_with(['.', '-'])
        && !value.ends_with(['.', '-'])
        && bytes.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
        })
}

pub(crate) async fn ack_home_forward(
    send: &crate::state::GatewaySendHandle,
    runtime: &crate::state::GatewaySessionRuntime,
    response: &ramflux_node_core::EnvelopeSubmitResponse,
    envelope: &ramflux_protocol::Envelope,
) -> anyhow::Result<bool> {
    if response.outcome != "forwarded" {
        return Ok(false);
    }
    anyhow::ensure!(
        response.target_delivery_id == envelope.target_delivery_id,
        "forward acknowledgement target does not match submitted envelope"
    );
    let frame = if runtime.supports_forward_ack {
        ramflux_node_core::GatewayServerFrame::ForwardAck {
            ack: ramflux_node_core::GatewayForwardAck {
                envelope_id: envelope.envelope_id.clone(),
                target_delivery_id: response.target_delivery_id.clone(),
                inbox_seq: response.inbox_seq,
            },
        }
    } else {
        ramflux_node_core::GatewayServerFrame::Nack { reason: response.outcome.clone() }
    };
    crate::session::write_gateway_handle(send, &frame).await?;
    Ok(true)
}

pub(crate) async fn post(
    router: &RouterMeshClient,
    decision: Route<'_>,
    envelope: &ramflux_protocol::Envelope,
    send_cost: Option<&ramflux_protocol::send_cost::SendCost>,
    call: Option<ramflux_node_core::ForwardedCallMetadata>,
) -> Result<serde_json::Value, ramflux_transport::TransportError> {
    match decision {
        Route::Local | Route::Refused(_) => {
            let body = match send_cost {
                Some(send_cost) => {
                    serde_json::json!({"envelope": envelope, "send_cost": send_cost})
                }
                None => serde_json::to_value(envelope)
                    .map_err(ramflux_transport::TransportError::from)?,
            };
            router_post_json_async(router, "/mvp0/envelope", &body).await
        }
        Route::Remote(target_node) => {
            let body = ramflux_node_core::HomeSubmitForward {
                target_node: target_node.to_owned(),
                envelope: envelope.clone(),
                send_cost: send_cost.cloned(),
                call: call.filter(|c| !c.is_empty()),
            };
            router_post_json_async(router, "/internal/cross-node/submit", &body).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_submits_with_valid_remote_target_route_to_remote_while_malformed_is_refused()
    -> anyhow::Result<()> {
        let now = i64::try_from(ramflux_node_core::now_unix_seconds())?;
        let runtime = crate::session::submit_fixtures::test_runtime()?;
        let mut submit = crate::session::submit_fixtures::signed_submit(&runtime, now)?;
        submit.call_ref = Some("call-ref-1".to_owned());
        submit.call_terminal = Some("answer".to_owned());
        submit.target_node = Some("node-b.example".into());

        assert!(
            matches!(route_frame("node-a.example", &submit), Route::Remote("node-b.example")),
            "valid remote target_node on a call submit must route remotely"
        );

        submit.target_node = Some("node-a.example".into());
        assert!(
            matches!(route_frame("node-a.example", &submit), Route::Local),
            "same-node target_node must route locally"
        );

        submit.target_node = None;
        assert!(
            matches!(route_frame("node-a.example", &submit), Route::Local),
            "absent target_node must route locally"
        );

        submit.target_node = Some("Bad_Node!".into());
        assert!(
            matches!(
                route_frame("node-a.example", &submit),
                Route::Refused("rejected_target_node")
            ),
            "malformed target_node must still be refused"
        );
        Ok(())
    }
}

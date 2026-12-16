// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Internal gateway mesh handler for cross-node federated inbound delivery and offline wakes.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;

use ramflux_node_core::{
    GatewayFederatedDeliverRequest, GatewayFederatedDeliverResponse, GatewayServerFrame,
    InboxEntry, parse_mesh_spiffe_uri,
};
use ramflux_transport::MeshQuicAcceptedRequest;

/// Shared gateway context for handling inbound federated delivery notifications.
pub(crate) struct Context {
    quic: crate::GatewayQuicContext,
}

impl Context {
    pub(crate) fn from_listener(listener: &crate::serve::GatewayListenerContext) -> Self {
        Self {
            quic: crate::GatewayQuicContext {
                custody: listener.custody.clone(),
                node_id: listener.node_id.clone(),
                gateway_id: listener.gateway_id.clone(),
                peers: listener.peers.clone(),
                router: listener.router.clone(),
                notify: listener.notify.clone(),
                state: Arc::clone(&listener.state),
                store: Arc::clone(&listener.store),
                hub: Arc::clone(&listener.hub),
                remote_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
                frame_budget: Arc::clone(&listener.frame_budget),
            },
        }
    }
}

fn is_authorized_federation_peer(peer_spiffe_uri: Option<&str>, local_node_id: &str) -> bool {
    peer_spiffe_uri.and_then(|uri| parse_mesh_spiffe_uri(uri).ok()).is_some_and(|peer| {
        peer.node_id == local_node_id
            && peer.service_id == "ramflux-federation"
            && peer.instance_id.is_none()
    })
}

fn validate_request(request: &GatewayFederatedDeliverRequest) -> Result<(), &'static str> {
    if ramflux_protocol::ephemeral::require_durable(&request.envelope).is_err() {
        return Err("non_durable_envelope");
    }
    if request.envelope.target_delivery_id != request.target_delivery_id {
        return Err("target_delivery_id_mismatch");
    }
    if !matches!(request.outcome.as_str(), "online" | "offline_queued") {
        return Err("unsupported_delivery_outcome");
    }
    Ok(())
}

async fn admit_federated_call_intent(
    context: &Context,
    request: &GatewayFederatedDeliverRequest,
    intent: &ramflux_protocol::SignedCallIntentV1,
    owner: Option<&ramflux_node_core::DeliveryOwnerEpoch>,
) {
    if request.source_branch_public_key.is_empty() {
        tracing::warn!("federated call intent missing source branch public key");
        return;
    }
    let Some(owner) = owner else {
        tracing::warn!("federated call intent missing target owner epoch");
        return;
    };
    let input = crate::call_intent::IntentVerifyInput {
        branch_public_key: &request.source_branch_public_key,
        source_identity: &request.source_identity,
        source_epoch: request.source_epoch,
        envelope_id: &request.envelope.envelope_id,
        target_delivery_id: &request.target_delivery_id,
        delivery_class: request.envelope.delivery_class.clone(),
        envelope_created_at: request.envelope.created_at,
        envelope_ttl: request.envelope.ttl,
        encrypted_payload_len: request.envelope.encrypted_payload.len(),
        target_owner_epoch: owner.device_epoch,
        owner_device: &owner.owner_device,
    };
    let verified = match crate::call_intent::verify_intent_fields(
        &input,
        intent,
        ramflux_node_core::now_unix_seconds(),
    ) {
        Ok(verified) => verified,
        Err(error) => {
            tracing::warn!(%error, "federated call intent verification failed");
            return;
        }
    };
    let owned_intent = intent.clone();
    let owned_digest = verified.start_digest.clone();
    let owned_envelope_id = request.envelope.envelope_id.clone();
    let owned_source_id = request.source_identity.clone();
    let source_epoch = request.source_epoch;
    let ciphertext = request.envelope.encrypted_payload.as_bytes().to_vec();
    let admitted = crate::durable_work::run(&context.quic, None, move |quic| {
        Ok(quic.store.admit_verified_call_intent_with_expiry(
            &ramflux_node_core::CallIntentAdmission {
                signed: &owned_intent,
                start_digest: &owned_digest,
                envelope_id: &owned_envelope_id,
                source_identity: &owned_source_id,
                source_epoch,
                encrypted_invite: &ciphertext,
            },
            owned_intent.body.expires_at,
        )?)
    })
    .await;
    match admitted {
        Ok(ramflux_node_core::CallIntentEffect::Cancelled { wake_id: Some(wake_id) }) => {
            crate::session::dispatch_cancel_wake(
                &context.quic,
                intent,
                &verified.start_digest,
                &wake_id,
                intent.body.target_epoch,
            )
            .await;
        }
        Ok(_) => {}
        Err(error) => {
            tracing::warn!(%error, "federated call intent admission failed");
        }
    }
}

async fn apply_federated_call_terminal(
    context: &Context,
    request: &GatewayFederatedDeliverRequest,
    call_ref: &str,
    action: &str,
) {
    let owned_source_id = request.source_identity.clone();
    let source_epoch = request.source_epoch;
    let owned_call_ref = call_ref.to_owned();
    let owned_action = action.to_owned();
    let applied = crate::durable_work::run(&context.quic, None, move |quic| {
        let now = ramflux_node_core::now_unix_seconds();
        let lookup = ramflux_node_core::WakeOwnerLookup {
            owner_device: &owned_source_id,
            owner_epoch: source_epoch,
            wake_id: None,
            call_ref: Some(&owned_call_ref),
            now,
        };
        let wake_id = quic.store.apply_owner_terminal(&lookup, &owned_action)?;
        let cancel = if let Some(wake_id) = wake_id {
            quic.store.resolve_wake_for_owner(&lookup)?.and_then(|res| {
                ramflux_protocol::call_intent_digest(&res.signed_start)
                    .ok()
                    .map(|d| (res.signed_start, d, wake_id))
            })
        } else {
            None
        };
        Ok(cancel)
    })
    .await;
    match applied {
        Ok(Some((start, digest, wake_id))) => {
            crate::session::dispatch_cancel_wake(
                &context.quic,
                &start,
                &digest,
                &wake_id,
                start.body.target_epoch,
            )
            .await;
        }
        Ok(None) => {}
        Err(error) => {
            tracing::warn!(%error, "federated call terminal update failed");
        }
    }
}

async fn admit_federated_call_metadata(
    context: &Context,
    request: &GatewayFederatedDeliverRequest,
    call_meta: &ramflux_node_core::ForwardedCallMetadata,
    owner: Option<&ramflux_node_core::DeliveryOwnerEpoch>,
) {
    if let Some(intent) = call_meta.call_intent.as_ref() {
        admit_federated_call_intent(context, request, intent, owner).await;
    } else if let (Some(call_ref), Some(action)) =
        (call_meta.call_ref.as_deref(), call_meta.call_terminal.as_deref())
    {
        apply_federated_call_terminal(context, request, call_ref, action).await;
    }
}

async fn process_request(
    context: &Context,
    request: &GatewayFederatedDeliverRequest,
) -> anyhow::Result<GatewayFederatedDeliverResponse> {
    let owner =
        crate::lookup_target_owner_epoch(&context.quic.router, &request.target_delivery_id).await;
    if let Some(call_meta) = request.call.as_ref() {
        admit_federated_call_metadata(context, request, call_meta, owner.as_ref()).await;
    }
    if request.outcome == "online"
        && let Some(inbox_seq) = request.inbox_seq.filter(|seq| *seq > 0)
    {
        let frame = GatewayServerFrame::Deliver {
            entry: InboxEntry {
                inbox_seq,
                target_delivery_id: request.target_delivery_id.clone(),
                envelope: request.envelope.clone(),
            },
        };
        let local_delivered =
            context.quic.hub.send_delivery(&request.target_delivery_id, &frame, None).await;
        let forwarded = if local_delivered {
            false
        } else {
            crate::session::forward_deliver_on_local_miss(
                &context.quic,
                &request.target_delivery_id,
                &frame,
                None,
            )
            .await
            .unwrap_or(false)
        };
        if local_delivered || forwarded {
            return Ok(GatewayFederatedDeliverResponse {
                live_delivered: true,
                wake_dispatched: false,
            });
        }
    }
    let wake_dispatched = if let Some(owner) = owner {
        crate::session::dispatch_offline_wake(
            &context.quic,
            &request.source_identity,
            request.source_epoch,
            owner.device_epoch,
            &request.target_delivery_id,
            &request.envelope,
        )
        .await?;
        true
    } else {
        false
    };
    Ok(GatewayFederatedDeliverResponse { live_delivered: false, wake_dispatched })
}

pub(crate) async fn handle(
    accepted: MeshQuicAcceptedRequest,
    peer_spiffe_uri: Option<String>,
    context: Arc<Context>,
) -> anyhow::Result<()> {
    if !is_authorized_federation_peer(peer_spiffe_uri.as_deref(), &context.quic.node_id) {
        accepted
            .write_json_response(403, &serde_json::json!({"reason": "federation_role_required"}))
            .await?;
        return Ok(());
    }
    let request: GatewayFederatedDeliverRequest =
        match serde_json::from_value(accepted.request.body.clone()) {
            Ok(request) => request,
            Err(error) => {
                accepted.write_text_response(400, &error.to_string()).await?;
                return Ok(());
            }
        };
    if let Err(reason) = validate_request(&request) {
        accepted.write_text_response(400, reason).await?;
        return Ok(());
    }
    let response = process_request(&context, &request).await?;
    accepted.write_json_response(200, &response).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::Read;
    use std::path::Path;
    use std::process::Command;

    use crate::session_push::tests::support::{Fixture, ID, sink};
    use ramflux_node_core::GATEWAY_FEDERATED_DELIVER_PATH;
    use ramflux_transport::{MeshQuicServer, MeshTlsConfig, TransportError};

    struct TestCa {
        pem: String,
        cert: std::path::PathBuf,
        key: std::path::PathBuf,
    }

    struct TestPeerCerts {
        tls: MeshTlsConfig,
    }

    fn path_str(path: &Path) -> anyhow::Result<&str> {
        path.to_str().ok_or_else(|| anyhow::anyhow!("non-UTF-8 path {}", path.display()))
    }

    fn run_openssl(args: &[&str]) -> anyhow::Result<()> {
        let status = Command::new("openssl").args(args).status()?;
        anyhow::ensure!(
            status.success(),
            "openssl failed with status {status}: {}",
            args.join(" ")
        );
        Ok(())
    }

    fn issue_test_ca(root: &Path) -> anyhow::Result<TestCa> {
        let ca_key = root.join("ca-key.pem");
        let ca_cert = root.join("ca.pem");
        run_openssl(&["genpkey", "-algorithm", "ED25519", "-out", path_str(&ca_key)?])?;
        run_openssl(&[
            "req",
            "-x509",
            "-new",
            "-key",
            path_str(&ca_key)?,
            "-out",
            path_str(&ca_cert)?,
            "-days",
            "30",
            "-subj",
            "/CN=Ramflux Gateway Federated Deliver Test CA",
        ])?;
        let mut pem = String::new();
        std::fs::File::open(&ca_cert)?.take(65_537).read_to_string(&mut pem)?;
        anyhow::ensure!(pem.len() <= 65_536, "test CA cert exceeds 64 KiB");
        Ok(TestCa { pem, cert: ca_cert, key: ca_key })
    }

    fn issue_test_service_cert(
        ca: &TestCa,
        label: &str,
        node_id: &str,
        service_id: &str,
        instance_id: Option<&str>,
    ) -> anyhow::Result<TestPeerCerts> {
        let dir =
            ca.cert.parent().ok_or_else(|| anyhow::anyhow!("CA cert has no parent"))?.join(label);
        std::fs::create_dir_all(&dir)?;
        let service_key = dir.join(format!("{service_id}-key.pem"));
        let service_csr = dir.join(format!("{service_id}.csr"));
        let service_cert = dir.join(format!("{service_id}.pem"));
        let ext = dir.join(format!("{service_id}.ext"));
        run_openssl(&["genpkey", "-algorithm", "ED25519", "-out", path_str(&service_key)?])?;
        run_openssl(&[
            "req",
            "-new",
            "-key",
            path_str(&service_key)?,
            "-out",
            path_str(&service_csr)?,
            "-subj",
            &format!("/CN={service_id}"),
        ])?;
        let spiffe_uri = match instance_id {
            Some(instance) => format!("spiffe://{node_id}/{service_id}/{instance}"),
            None => format!("spiffe://{node_id}/{service_id}"),
        };
        std::fs::write(
            &ext,
            format!(
                "subjectAltName = DNS:{service_id}, DNS:localhost, URI:{spiffe_uri}\n\
                 extendedKeyUsage = serverAuth, clientAuth\nkeyUsage = digitalSignature\n"
            ),
        )?;
        run_openssl(&[
            "x509",
            "-req",
            "-in",
            path_str(&service_csr)?,
            "-CA",
            path_str(&ca.cert)?,
            "-CAkey",
            path_str(&ca.key)?,
            "-CAcreateserial",
            "-out",
            path_str(&service_cert)?,
            "-days",
            "30",
            "-extfile",
            path_str(&ext)?,
        ])?;
        Ok(TestPeerCerts {
            tls: MeshTlsConfig { ca_cert: ca.cert.clone(), service_cert, service_key },
        })
    }

    fn unused_loopback_http_endpoint() -> anyhow::Result<String> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        drop(listener);
        Ok(format!("http://{addr}"))
    }

    fn sample_request(
        outcome: &str,
        target: &str,
        inbox_seq: Option<u64>,
    ) -> anyhow::Result<GatewayFederatedDeliverRequest> {
        let now = i64::try_from(ramflux_node_core::now_unix_seconds())?;
        let mut envelope = crate::session::submit_fixtures::test_envelope(now);
        envelope.target_delivery_id = target.to_owned();
        Ok(GatewayFederatedDeliverRequest {
            source_identity: "root_source_test~alice_phone".to_owned(),
            source_epoch: 1,
            source_branch_public_key: String::new(),
            outcome: outcome.to_owned(),
            target_delivery_id: target.to_owned(),
            inbox_seq,
            envelope,
            call: None,
        })
    }

    fn spawn_federated_deliver_server(
        server_tls: &MeshTlsConfig,
        ca_pem: String,
        context: Arc<Context>,
    ) -> anyhow::Result<(String, tokio::task::JoinHandle<()>)> {
        let roots = Arc::new(move || Ok(vec![ca_pem.clone()]));
        let server =
            MeshQuicServer::bind_with_pem_roots_provider("127.0.0.1:0", server_tls, roots)?;
        let endpoint = server.local_addr()?.to_string();
        let task = tokio::spawn(async move {
            loop {
                let Ok(connection) = server.accept_connection().await else {
                    return;
                };
                let context = Arc::clone(&context);
                tokio::spawn(async move {
                    let peer_spiffe_uri = connection.peer_spiffe_uri().map(str::to_owned);
                    loop {
                        let Ok(accepted) =
                            MeshQuicServer::accept_request_on_connection(&connection).await
                        else {
                            return;
                        };
                        let context = Arc::clone(&context);
                        let peer_spiffe_uri = peer_spiffe_uri.clone();
                        tokio::spawn(async move {
                            let _ = handle(accepted, peer_spiffe_uri, context).await;
                        });
                    }
                });
            }
        });
        Ok((endpoint, task))
    }

    #[tokio::test]
    async fn spiffe_authorization_rejects_non_federation_and_cross_node_callers()
    -> anyhow::Result<()> {
        let root = ramflux_test_support::TestPath::new().expect("test: allocate temp root");
        let ca = issue_test_ca(&root)?;
        let mut fixture = Fixture::new("fed-deliver-auth")?;
        fixture.context.notify.endpoint = unused_loopback_http_endpoint()?;
        let node_id = fixture.context.node_id.clone();

        let gateway = issue_test_service_cert(
            &ca,
            "gw",
            &node_id,
            "ramflux-gateway",
            Some("ramflux-gateway"),
        )?;
        let same_node_fed =
            issue_test_service_cert(&ca, "same-fed", &node_id, "ramflux-federation", None)?;
        let same_node_router =
            issue_test_service_cert(&ca, "same-router", &node_id, "ramflux-router", None)?;
        let cross_node_fed = issue_test_service_cert(
            &ca,
            "cross-fed",
            "other-node.example",
            "ramflux-federation",
            None,
        )?;

        let target = "target-fed-auth";
        let (send, _frames) = sink();
        let _reg = fixture.context.hub.register(target.into(), "sess-auth".into(), send).await?;

        let context = Arc::new(Context { quic: fixture.context.clone() });
        let (endpoint, server_task) =
            spawn_federated_deliver_server(&gateway.tls, ca.pem.clone(), context)?;
        let request = sample_request("online", target, Some(1))?;

        for (label, peer) in
            [("same-node-router", &same_node_router), ("cross-node-federation", &cross_node_fed)]
        {
            let ca_pem = ca.pem.clone();
            let tls = peer.tls.clone();
            let endpoint = endpoint.clone();
            let req = request.clone();
            let result = tokio::task::spawn_blocking(move || {
                ramflux_transport::mesh_quic_post_json_with_peer_ca_pems::<
                    _,
                    GatewayFederatedDeliverResponse,
                >(
                    &endpoint,
                    GATEWAY_FEDERATED_DELIVER_PATH,
                    &tls,
                    "ramflux-gateway",
                    &[ca_pem],
                    &req,
                )
            })
            .await?;
            assert!(
                matches!(
                    &result,
                    Err(TransportError::HttpStatus { status: 403, body })
                        if body.contains("federation_role_required")
                ),
                "{label} must be rejected with 403 federation_role_required, got {result:?}"
            );
        }

        let ca_pem = ca.pem.clone();
        let tls = same_node_fed.tls.clone();
        let endpoint_ok = endpoint.clone();
        let req_ok = request.clone();
        let response = tokio::task::spawn_blocking(move || {
            ramflux_transport::mesh_quic_post_json_with_peer_ca_pems::<
                _,
                GatewayFederatedDeliverResponse,
            >(
                &endpoint_ok,
                GATEWAY_FEDERATED_DELIVER_PATH,
                &tls,
                "ramflux-gateway",
                &[ca_pem],
                &req_ok,
            )
        })
        .await??;
        assert_eq!(
            response,
            GatewayFederatedDeliverResponse { live_delivered: true, wake_dispatched: false },
            "same-node ramflux-federation caller must succeed"
        );

        server_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn online_with_live_session_delivers_immediately_without_wake() -> anyhow::Result<()> {
        let mut fixture = Fixture::new("fed-deliver-online")?;
        fixture.context.notify.endpoint = unused_loopback_http_endpoint()?;
        let target = "target-fed-online";
        let (send, frames) = sink();
        let _reg = fixture.context.hub.register(target.into(), "sess-online".into(), send).await?;

        let context = Context { quic: fixture.context.clone() };
        let request = sample_request("online", target, Some(7))?;
        let before_wakes = fixture.context.notify.wake_count();

        let response = process_request(&context, &request).await?;
        assert_eq!(
            response,
            GatewayFederatedDeliverResponse { live_delivered: true, wake_dispatched: false },
            "online delivery with active hub session must live-deliver without wake"
        );
        assert_eq!(
            fixture.context.notify.wake_count(),
            before_wakes,
            "live delivery must not dispatch offline wake"
        );
        fixture.context.hub.flushed(target).await?;
        let delivered = frames.lock().map_err(|_| anyhow::anyhow!("frames lock"))?.clone();
        assert_eq!(delivered.len(), 1, "expected exactly one delivered frame");
        assert_eq!(delivered[0]["frame_type"], "deliver");
        assert_eq!(delivered[0]["entry"]["inbox_seq"], 7);
        assert_eq!(delivered[0]["entry"]["target_delivery_id"], target);
        assert_eq!(delivered[0]["entry"]["envelope"]["envelope_id"], request.envelope.envelope_id);

        // Also verify session_push-capable registrations receive immediate Resync(NotPushed).
        let push_target = "target-fed-online-push";
        let (push_send, push_frames) = sink();
        let _push_reg = fixture
            .context
            .hub
            .register_session(push_target.into(), "sess-push".into(), push_send, Some(ID.into()))
            .await?;
        let push_req = sample_request("online", push_target, Some(9))?;
        let push_resp = process_request(&context, &push_req).await?;
        assert_eq!(
            push_resp,
            GatewayFederatedDeliverResponse { live_delivered: true, wake_dispatched: false },
            "session_push registration must report live_delivered"
        );
        fixture.context.hub.flushed(push_target).await?;
        let push_delivered =
            push_frames.lock().map_err(|_| anyhow::anyhow!("push frames lock"))?.clone();
        assert_eq!(push_delivered.len(), 1, "expected immediate resync hint frame");
        assert_eq!(push_delivered[0]["frame_type"], "resync");
        assert_eq!(push_delivered[0]["reason"], "not_pushed");
        Ok(())
    }

    #[tokio::test]
    async fn offline_and_hub_miss_dispatch_offline_wake() -> anyhow::Result<()> {
        let mut fixture = Fixture::new("fed-deliver-offline")?;
        fixture.context.notify.endpoint = unused_loopback_http_endpoint()?;

        for (label, outcome, target, seq) in [
            ("offline-queued", "offline_queued", "target-fed-offline", Some(3)),
            ("online-hub-miss", "online", "target-fed-zombie", Some(4)),
        ] {
            let mut req = sample_request(outcome, target, seq)?;
            req.envelope.envelope_id = format!("env-{label}");
            let before_wakes = fixture.context.notify.wake_count();

            let task = tokio::spawn({
                let quic = fixture.context.clone();
                let req = req.clone();
                async move {
                    let ctx = Context { quic };
                    process_request(&ctx, &req).await
                }
            });

            let router_req = fixture.next().await?;
            assert_eq!(
                router_req.path,
                format!("{}{}", ramflux_node_core::DELIVERY_OWNER_EPOCH_PREFIX, target),
                "{label}: expected delivery owner epoch lookup"
            );
            router_req
                .respond
                .send((200, serde_json::json!({"device_epoch": 5, "owner_device": target})))
                .map_err(|_| anyhow::anyhow!("router response channel closed"))?;

            let response = task.await??;
            assert_eq!(
                response,
                GatewayFederatedDeliverResponse { live_delivered: false, wake_dispatched: true },
                "{label}: expected wake_dispatched == true"
            );
            assert_eq!(
                fixture.context.notify.wake_count(),
                before_wakes + 1,
                "{label}: expected offline wake to be dispatched"
            );
        }

        // Non-durable envelope validation must fail.
        let mut non_durable = sample_request("offline_queued", "target-non-durable", Some(1))?;
        non_durable.envelope.delivery_mode = Some("ephemeral".to_owned());
        assert_eq!(
            validate_request(&non_durable),
            Err("non_durable_envelope"),
            "non-durable envelope must be refused"
        );
        Ok(())
    }

    struct CallScenarioSetup {
        _temp: tempfile::TempDir,
        system: ramflux_node_core::test_support::notification_authority::NativeScenario,
        now: u64,
        caller: ramflux_node_core::test_support::notification_authority::NativeDevice,
        target: ramflux_node_core::test_support::notification_authority::NativeDevice,
        start: ramflux_protocol::SignedCallIntentV1,
    }

    fn setup_call_scenario() -> anyhow::Result<CallScenarioSetup> {
        use ramflux_node_core::test_support::notification_authority::{
            NativeDevice, NativeScenario,
        };

        let temp = tempfile::TempDir::new()?;
        let system = NativeScenario::new(temp.path()).map_err(|e| anyhow::anyhow!("{e}"))?;
        let now = ramflux_node_core::now_unix_seconds();
        let caller =
            NativeDevice::new("caller.example", 10, now).map_err(|e| anyhow::anyhow!("{e}"))?;
        let target =
            NativeDevice::new("callee.example", 30, now).map_err(|e| anyhow::anyhow!("{e}"))?;
        system.publish(&caller, now).map_err(|e| anyhow::anyhow!("{e}"))?;
        system.publish(&target, now).map_err(|e| anyhow::anyhow!("{e}"))?;
        let start = caller
            .call_start(&target, "fed-invite-1", 41, now)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(CallScenarioSetup { _temp: temp, system, now, caller, target, start })
    }

    #[tokio::test]
    async fn federated_deliver_admits_call_intent_and_grants_call_wake() -> anyhow::Result<()> {
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            let setup = setup_call_scenario()?;

            let mut fixture = Fixture::new("fed-deliver-call-intent")?;
            fixture.context.notify.endpoint = unused_loopback_http_endpoint()?;
            fixture.context.store = Arc::clone(&setup.system.gateway);

            let mut envelope =
                crate::session::submit_fixtures::test_envelope(i64::try_from(setup.now)?);
            envelope.envelope_id = setup.start.body.source_event_id.clone();
            envelope.target_delivery_id = setup.target.target.clone();
            envelope.created_at = i64::try_from(setup.start.body.created_at)?;

            let inbound_start = GatewayFederatedDeliverRequest {
                source_identity: setup.caller.target.clone(),
                source_epoch: 1,
                source_branch_public_key: ramflux_protocol::encode_base64url(
                    setup.caller.branch.signing_key.verifying_key().to_bytes(),
                ),
                outcome: "offline_queued".to_owned(),
                target_delivery_id: setup.target.target.clone(),
                inbox_seq: Some(11),
                envelope,
                call: Some(ramflux_node_core::ForwardedCallMetadata {
                    call_intent: Some(setup.start.clone()),
                    call_ref: None,
                    call_terminal: None,
                }),
            };

            let target_owner = setup.target.target.clone();
            let task = tokio::spawn({
                let quic = fixture.context.clone();
                let req = inbound_start.clone();
                async move {
                    let ctx = Context { quic };
                    process_request(&ctx, &req).await
                }
            });

            let router_req = fixture.next().await?;
            assert_eq!(
                router_req.path,
                format!("{}{}", ramflux_node_core::DELIVERY_OWNER_EPOCH_PREFIX, target_owner),
                "expected delivery owner epoch lookup for federated call invite"
            );
            router_req
                .respond
                .send((200, serde_json::json!({"device_epoch": 1, "owner_device": target_owner})))
                .map_err(|_| anyhow::anyhow!("router response channel closed"))?;

            let response = task.await??;
            assert_eq!(
                response,
                GatewayFederatedDeliverResponse { live_delivered: false, wake_dispatched: true },
                "offline federated call invite must dispatch wake"
            );
            let grant = setup.system.gateway.call_grant(
                &setup.caller.target,
                1,
                &setup.start.body.source_event_id,
                &setup.target.target,
                setup.now,
            )?;
            assert!(
                matches!(grant, ramflux_node_core::CallGrant::Wake { .. }),
                "admitted federated Start intent must produce CallGrant::Wake, got {grant:?}"
            );
            Ok::<(), anyhow::Error>(())
        })
        .await?
    }

    #[tokio::test]
    async fn federated_deliver_applies_remote_answer_terminal() -> anyhow::Result<()> {
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            let setup = setup_call_scenario()?;
            let digest = ramflux_protocol::call_intent_digest(&setup.start)?;
            setup.system.gateway.admit_verified_call_intent_with_expiry(
                &ramflux_node_core::CallIntentAdmission {
                    signed: &setup.start,
                    start_digest: &digest,
                    envelope_id: &setup.start.body.source_event_id,
                    source_identity: &setup.caller.target,
                    source_epoch: 1,
                    encrypted_invite: b"encrypted invite",
                },
                setup.start.body.expires_at,
            )?;

            let mut fixture = Fixture::new("fed-deliver-call-answer")?;
            fixture.context.notify.endpoint = unused_loopback_http_endpoint()?;
            fixture.context.store = Arc::clone(&setup.system.gateway);
            let (send, _frames) = sink();
            let _reg = fixture
                .context
                .hub
                .register(setup.caller.target.clone(), "sess-caller".into(), send)
                .await?;

            let mut answer_envelope =
                crate::session::submit_fixtures::test_envelope(i64::try_from(setup.now)?);
            answer_envelope.envelope_id = "fed-answer-1".to_owned();
            answer_envelope.target_delivery_id = setup.caller.target.clone();
            let inbound_answer = GatewayFederatedDeliverRequest {
                source_identity: setup.target.target.clone(),
                source_epoch: 1,
                source_branch_public_key: ramflux_protocol::encode_base64url(
                    setup.target.branch.signing_key.verifying_key().to_bytes(),
                ),
                outcome: "online".to_owned(),
                target_delivery_id: setup.caller.target.clone(),
                inbox_seq: Some(12),
                envelope: answer_envelope,
                call: Some(ramflux_node_core::ForwardedCallMetadata {
                    call_intent: None,
                    call_ref: Some(setup.start.body.call_ref.clone()),
                    call_terminal: Some("answer".to_owned()),
                }),
            };

            let caller_ctx = Context { quic: fixture.context.clone() };
            let answer_resp = process_request(&caller_ctx, &inbound_answer).await?;
            assert_eq!(
                answer_resp,
                GatewayFederatedDeliverResponse { live_delivered: true, wake_dispatched: false },
                "online federated answer must live-deliver to caller"
            );

            let call_ctx = ramflux_protocol::CallSubmitContext {
                version: 1,
                session_id: "sess-caller".to_owned(),
                session_generation: ramflux_protocol::encode_base64url([5_u8; 32]),
                request_id: "req-1".to_owned(),
                envelope_id: "fed-answer-1".to_owned(),
                call_ref: setup.start.body.call_ref.clone(),
                start_digest: digest,
            };
            let resolution = setup.system.gateway.resolve_call_context(
                &call_ctx,
                &setup.caller.target,
                1,
                setup.now,
            )?;
            assert_eq!(
                resolution.state,
                ramflux_protocol::CallResolutionState::Answered,
                "federated answer terminal must transition caller CALL_INTENT to Answered"
            );
            Ok::<(), anyhow::Error>(())
        })
        .await?
    }
}

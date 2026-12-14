// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Internal gateway mesh handler for cross-node federated inbound delivery and offline wakes.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;

use ramflux_node_core::{
    GatewayFederatedDeliverRequest, GatewayFederatedDeliverResponse, GatewayServerFrame, InboxEntry,
    parse_mesh_spiffe_uri,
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

async fn process_request(
    context: &Context,
    request: &GatewayFederatedDeliverRequest,
) -> anyhow::Result<GatewayFederatedDeliverResponse> {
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
    let wake_dispatched = if let Some(owner) =
        crate::lookup_target_owner_epoch(&context.quic.router, &request.target_delivery_id).await
    {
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
    use std::time::Duration;

    use crate::session_push::tests::support::{Fixture, ID, sink};
    use ramflux_node_core::GATEWAY_FEDERATED_DELIVER_PATH;
    use ramflux_transport::{MeshQuicServer, MeshTlsConfig, TransportError};

    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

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
            outcome: outcome.to_owned(),
            target_delivery_id: target.to_owned(),
            inbox_seq,
            envelope,
        })
    }

    async fn spawn_federated_deliver_server(
        server_tls: MeshTlsConfig,
        ca_pem: String,
        context: Arc<Context>,
    ) -> anyhow::Result<(String, tokio::task::JoinHandle<()>)> {
        let roots = Arc::new(move || Ok(vec![ca_pem.clone()]));
        let server =
            MeshQuicServer::bind_with_pem_roots_provider("127.0.0.1:0", &server_tls, roots)?;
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
            spawn_federated_deliver_server(gateway.tls, ca.pem.clone(), context).await?;
        let request = sample_request("online", target, Some(1))?;

        for (label, peer) in [
            ("same-node-router", &same_node_router),
            ("cross-node-federation", &cross_node_fed),
        ] {
            let ca_pem = ca.pem.clone();
            let tls = peer.tls.clone();
            let endpoint = endpoint.clone();
            let req = request.clone();
            let result = tokio::time::timeout(
                TEST_TIMEOUT,
                tokio::task::spawn_blocking(move || {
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
                }),
            )
            .await??;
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
        let response = tokio::time::timeout(
            TEST_TIMEOUT,
            tokio::task::spawn_blocking(move || {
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
            }),
        )
        .await???;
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

        let response = tokio::time::timeout(TEST_TIMEOUT, process_request(&context, &request))
            .await
            .expect("test: process_request timeout")?;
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
        let push_resp = tokio::time::timeout(TEST_TIMEOUT, process_request(&context, &push_req))
            .await
            .expect("test: process_request push timeout")?;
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

            let mut task = tokio::spawn({
                let quic = fixture.context.clone();
                let req = req.clone();
                async move {
                    let ctx = Context { quic };
                    process_request(&ctx, &req).await
                }
            });

            let router_req = tokio::time::timeout(TEST_TIMEOUT, fixture.next())
                .await
                .expect("test: router owner epoch request timeout")?;
            assert_eq!(
                router_req.path,
                format!("{}{}", ramflux_node_core::DELIVERY_OWNER_EPOCH_PREFIX, target),
                "{label}: expected delivery owner epoch lookup"
            );
            router_req
                .respond
                .send((200, serde_json::json!({"device_epoch": 5, "owner_device": target})))
                .map_err(|_| anyhow::anyhow!("router response channel closed"))?;

            let response = tokio::time::timeout(TEST_TIMEOUT, &mut task)
                .await
                .expect("test: process_request completion timeout")??;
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
}

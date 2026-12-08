// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Actual TLS, bus ceremony, native admission and account-isolated sessions.
use super::*;
use ramflux_protocol::custody::*;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use zeroize::Zeroizing;
type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
pub(crate) struct Root(pub(crate) ramflux_test_support::TestPath);
struct Shutdown(tokio::sync::watch::Sender<bool>);
impl Drop for Shutdown {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}
async fn create(socket: &Path, id: &str, principal: &str) -> Result<String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut bus = loop {
        match CustodyBusClient::connect(socket).await {
            Ok(c) => break c,
            Err(crate::SdkError::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Err(e) => return Err(e.into()),
        }
    };
    let anchor = bus
        .begin(&CreateInput {
            local_account_id: id.into(),
            principal_id: principal.into(),
            device_id: "primary".into(),
            display_name: principal.into(),
            principal_kind: ramflux_protocol::PrincipalKind::Human,
            custodian_account_id: None,
        })
        .await?;
    let phrase = bus.show_once().await?;
    let words: Vec<_> =
        phrase.split_whitespace().map(|word| Zeroizing::new(word.to_string())).collect();
    drop(phrase);
    let positions = bus.hidden_challenge().await?;
    let confirm = std::array::from_fn(|i| words[usize::from(positions[i] - 1)].clone());
    let confirmed = bus.confirm(&confirm).await?;
    assert_eq!(confirmed.state, CreationState::NetworkingPending);
    Ok(anchor)
}
pub(crate) fn node(
    now: u64,
    certificate_hash: String,
) -> Result<ramflux_crypto::custody::VerifiedNodeRecord> {
    let key = ramflux_crypto::fixture_signing_key();
    let body = NodeIdentityRecord {
        schema: ramflux_protocol::domain::CUSTODY_NODE_RECORD.into(),
        version: 1,
        node_id: "node".into(),
        node_signing_public_key: ramflux_protocol::encode_base64url(key.verifying_key().to_bytes()),
        client_tls_certificate_sha256: Some(certificate_hash),
        epoch: 1,
        previous_record_hash: None,
        issued_at: now,
        receipt_keys: vec![],
        revoked_receipt_key_ids: vec![],
        proxy_keys: vec![],
        revoked_proxy_key_ids: vec![],
        channel_binding_modes: vec![BindingMode::DirectExporter],
    };
    let record = ramflux_crypto::custody::sign_node_identity_record(&key, body)?;
    Ok(ramflux_crypto::custody::verify_node_identity_record(
        &record,
        "node",
        &ramflux_crypto::fixture_public_key_base64url(),
        now,
    )?)
}
/// One reply fault a test arms on the server. It is consumed by the first matching reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReplyFault {
    /// Replace the first recovery `Published` reply (sent for a successor record) with a wrong hash.
    CorruptRecoveryAck,
    /// Close the connection instead of writing the first `AgentPublished` reply. The node has
    /// already admitted the publication, so only the reply is lost.
    DropAgentPublished,
    /// Like `DropAgentPublished`, after `skip` admitted `AgentPublished` replies have been written
    /// (the rebind's publication is the second one of a test that creates an agent first).
    DropAgentPublishedAfter(u8),
}
/// The armed fault of one test server, shared by its connection tasks.
type ReplyFaults = Arc<std::sync::Mutex<Option<ReplyFault>>>;
/// Consumes the armed drop fault when this reply is the `AgentPublished` the test drops.
fn drop_reply_fault(faults: &ReplyFaults, response: &CustodyServerFrame) -> bool {
    let mut armed = faults.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if !matches!(response, CustodyServerFrame::AgentPublished { .. }) {
        return false;
    }
    match *armed {
        Some(ReplyFault::DropAgentPublished | ReplyFault::DropAgentPublishedAfter(0)) => {
            *armed = None;
            true
        }
        Some(ReplyFault::DropAgentPublishedAfter(skip)) => {
            *armed = Some(ReplyFault::DropAgentPublishedAfter(skip.saturating_sub(1)));
            false
        }
        _ => false,
    }
}

/// Applies the armed fault to one reply, consuming it.
fn apply_reply_fault(faults: &ReplyFaults, replacement: bool, response: &mut CustodyServerFrame) {
    let mut armed = faults.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let (Some(ReplyFault::CorruptRecoveryAck), CustodyServerFrame::Published { record_hash }) =
        (*armed, response)
        && replacement
    {
        *armed = None;
        *record_hash = ramflux_protocol::encode_base64url([99; 32]);
    }
}
async fn tls_server(
    stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    router: Arc<ramflux_node_core::RouterCore>,
    store: Arc<ramflux_node_core::RouterRedbStore>,
    service: Arc<ramflux_node_core::CustodyService>,
    faults: ReplyFaults,
) -> Result {
    let mut stream = ramflux_transport::GatewayTcpTlsStream::Server(stream);
    let connection = ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?);
    loop {
        let bytes = match ramflux_transport::read_custody_tcp_frame(&mut stream).await {
            Ok(v) => v,
            Err(ramflux_transport::TransportError::Io(e))
                if e.kind() == std::io::ErrorKind::UnexpectedEof =>
            {
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        };
        let frame: CustodyClientFrame = decode(&bytes, MAX_CUSTODY_FRAME_BYTES)?;
        let exporter = if let CustodyClientFrame::Prove { proof, .. } = &frame {
            let nonce = ramflux_protocol::decode_base64url(&proof.body.challenge_nonce)?
                .try_into()
                .map_err(|_| "nonce")?;
            Some(ramflux_transport::custody_tcp_exporter(&stream, &nonce)?)
        } else {
            None
        };
        let replacement = matches!(&frame, CustodyClientFrame::Prove { action: CustodyProofAction::Publish { publication }, .. }
            if decode_epoch(publication.record.body.device_set_epoch)?.0 > 1);
        let mut response = service.tls(
            &router,
            &store,
            frame,
            ramflux_node_core::CustodyTlsContext {
                connection_id: &connection,
                remote_ip: "127.0.0.1",
                mode: BindingMode::DirectExporter,
                exporter,
            },
            super::network::now()?,
        );
        apply_reply_fault(&faults, replacement, &mut response);
        if drop_reply_fault(&faults, &response) {
            return Ok(());
        }
        ramflux_transport::write_custody_tcp_frame(&mut stream, &serde_json::to_vec(&response)?)
            .await?;
    }
}
async fn start_server(
    root: &Root,
) -> Result<(std::net::SocketAddr, PathBuf, tokio::task::JoinHandle<Result>)> {
    start_server_with_ack_fault(root, false).await
}
pub(crate) async fn start_server_with_ack_fault(
    root: &Root,
    corrupt_ack: bool,
) -> Result<(std::net::SocketAddr, PathBuf, tokio::task::JoinHandle<Result>)> {
    let fault = corrupt_ack.then_some(ReplyFault::CorruptRecoveryAck);
    start_server_with_faults(root, fault, if corrupt_ack { 4 } else { 3 }).await
}
async fn start_server_with_connections(
    root: &Root,
    corrupt_ack: bool,
    connections: u8,
) -> Result<(std::net::SocketAddr, PathBuf, tokio::task::JoinHandle<Result>)> {
    start_server_with_faults(
        root,
        corrupt_ack.then_some(ReplyFault::CorruptRecoveryAck),
        connections,
    )
    .await
}
/// Starts a real TLS custody server that accepts exactly `connections` connections (at most eight, the
/// bound of the two-transfer rebind test), with at most one armed `fault`. The server ends when every accepted connection has closed.
pub(crate) async fn start_server_with_faults(
    root: &Root,
    fault: Option<ReplyFault>,
    connections: u8,
) -> Result<(std::net::SocketAddr, PathBuf, tokio::task::JoinHandle<Result>)> {
    if connections == 0 || connections > 8 {
        return Err("test: TLS fixture connection bound".into());
    }
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let ca = root.0.join("ca.pem");
    let cert = root.0.join("tls.pem");
    let key = root.0.join("tls.key");
    std::fs::write(&ca, certificate.cert.pem())?;
    std::fs::write(&cert, certificate.cert.pem())?;
    std::fs::write(&key, certificate.signing_key.serialize_pem())?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
        ramflux_transport::tcp_gateway_server_config(&ramflux_transport::MeshTlsConfig {
            ca_cert: ca.clone(),
            service_cert: cert.clone(),
            service_key: key,
        })?,
    ));
    let router = Arc::new(ramflux_node_core::RouterCore::new());
    let store = Arc::new(ramflux_node_core::RouterRedbStore::open(root.0.join("router.redb"))?);
    store.save_router(&router)?;
    let service = Arc::new(ramflux_node_core::CustodyService::new(
        node(super::network::now()?, ramflux_transport::custody_certificate_file_hash(&cert)?)?,
        false,
        &store,
        super::network::now()?,
    )?);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let mut clients = Vec::new();
        let faults: ReplyFaults = Arc::new(std::sync::Mutex::new(fault));
        for _ in 0..connections {
            let (stream, _) = listener.accept().await?;
            let acceptor = acceptor.clone();
            let router = Arc::clone(&router);
            let store = Arc::clone(&store);
            let service = Arc::clone(&service);
            let faults = Arc::clone(&faults);
            clients.push(tokio::spawn(async move {
                tls_server(acceptor.accept(stream).await?, router, store, service, faults).await
            }));
        }
        for client in clients {
            client.await??;
        }
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    });
    Ok((address, ca, server))
}

#[tokio::test]
async fn custody_live_bus_creation_tls_registration_sessions_and_name_conflict() -> Result {
    let root = Root(
        ramflux_test_support::TestPath::new().expect("test: allocate fixture directory").child(
            format!(
                "cv-{}",
                ramflux_protocol::encode_base64url(&ramflux_crypto::random_32()?[..8])
            ),
        ),
    );
    std::fs::create_dir(&root.0)?;
    let (address, ca, server) = start_server(&root).await?;
    let socket = root.0.join("bus.sock");
    let vault = Arc::new(super::memory_vault::MemoryPrimaryVault::default());
    let mut config = crate::LocalBusConfig::new(&socket, &root.0);

    config.custody_vault = Some(vault.clone());
    let (stop, receiver) = tokio::sync::watch::channel(false);
    let flow = async {
        let _stop = Shutdown(stop);
        let _alice_anchor = create(&socket, "alice", "Alice").await?;
        let _bob_anchor = create(&socket, "bob", "Bob").await?;
        create(&socket, "impostor", "Alice").await?;
        let network = |id: &str| CustodyNetworkConfig {
            pairing_admission: None,
            account_root: root.0.to_path_buf(),
            account_id: id.into(),
            device_id: "primary".into(),
            gateway_address: address,
            server_name: "localhost".into(),
            ca_certificate: ca.clone(),
            node_id: "node".into(),
            node_public_key: ramflux_crypto::fixture_public_key_base64url(),
            audience: "node".into(),
            binding_mode: BindingMode::DirectExporter,
            allow_no_channel_binding: false,
            timeout: Duration::from_secs(15),
        };
        let alice = CustodyConnection::connect(network("alice"), vault.clone()).await?;
        let bob = CustodyConnection::connect(network("bob"), vault.clone()).await?;
        assert_eq!(alice.account().state(), CreationState::Live);
        assert_eq!(bob.account().state(), CreationState::Live);
        assert_ne!(
            alice.session().map(|session| &session.session_id),
            bob.session().map(|session| &session.session_id)
        );
        let conflict = CustodyConnection::connect(network("impostor"), vault.clone()).await;
        assert!(matches!(
            conflict,
            Err(crate::SdkError::CustodyNetwork(CustodyRefusal::PrincipalIdTaken))
        ));
        assert_eq!(
            load_account(&root.0, "impostor", super::network::now()?)?.state(),
            CreationState::NetworkingPending
        );
        assert_eq!(
            load_account(&root.0, "alice", super::network::now()?)?.state(),
            CreationState::Live
        );
        drop(alice);
        drop(bob);
        server.await??;
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    let (daemon, result) = tokio::join!(crate::serve_local_bus_until(config, receiver), flow);
    daemon?;
    result?;
    Ok(())
}

mod pairing_discovery;

mod pairing_publication;

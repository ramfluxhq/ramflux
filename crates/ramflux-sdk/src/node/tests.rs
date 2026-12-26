// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use super::{NodePinSource, NodeProfile, NodeStore};
use crate::prelude::*;
use ramflux_protocol::WellKnownClientRecord;

// A scoped client is an explicit network fixture, isolated from parallel tests and production.
tokio::task_local! {
    pub(crate) static DISCOVERY_CLIENT: reqwest::Client;
}

struct TestRoot(ramflux_test_support::TestPath);
impl TestRoot {
    fn new() -> Result<Self, SdkError> {
        Ok(Self(
            ramflux_test_support::TestPath::new().expect("test: allocate fixture directory").child(
                format!(
                    "ramflux-node-test-{}",
                    ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?)
                ),
            ),
        ))
    }
}
fn record(seed: u8) -> Result<WellKnownClientRecord, SdkError> {
    let mut record = WellKnownClientRecord {
        schema: ramflux_protocol::WELL_KNOWN_CLIENT_SCHEMA.to_owned(),
        node_id: "node.example.com".to_owned(),
        node_public_key: ramflux_crypto::public_key_base64url_from_seed(&[seed; 32]),
        node_ca_cert_pem: "test CA".to_owned(),
        gateway_quic_addr: "127.0.0.1:7443".to_owned(),
        gateway_tcp_addr: "127.0.0.1:7444".to_owned(),
        gateway_server_name: "gateway.example.com".to_owned(),
        relay_quic_addr: "127.0.0.1:17447".to_owned(),
        relay_server_name: "relay.example.com".to_owned(),
        key_package_http_url: "https://node.example.com".to_owned(),
        signaling_turn_addr: "node.example.com:3478".to_owned(),
        protocol_versions: vec!["v1".to_owned()],
        client_capabilities: vec!["key_package".to_owned()],
        version: "0.2.0 (abcdef123456)".to_owned(),
        updated_at: 1000,
        expires_at: 2000,
        signature: String::new(),
    };
    record.signature = ramflux_crypto::sign_canonical_bytes_with_seed(
        &ramflux_protocol::client_discovery_signing_bytes(&record)?,
        [seed; 32],
    );
    Ok(record)
}

#[test]
fn tofu_key_change_warning_survives_restart_until_operator_pin() -> Result<(), SdkError> {
    let root = TestRoot::new()?;
    let first = record(1)?;
    let mut store = NodeStore::default();
    let profile = store.confirm(first.clone(), NodePinSource::Tofu, None, 1500)?;
    assert!(profile.safety_warnings.contains("tofu_unverified"));
    let changed = record(2)?;
    assert!(store.observe(&changed));
    store.save(&root.0)?;
    let mut store = NodeStore::load(&root.0, &[])?;
    assert!(!store.observe(&first));
    assert!(store.profiles[&first.node_id].safety_warnings.contains("key_changed"));
    assert!(store.confirm(changed.clone(), NodePinSource::Tofu, None, 1500).is_err());
    assert!(
        store
            .confirm(changed.clone(), NodePinSource::Operator, Some(&first.node_public_key), 1500)
            .is_err()
    );
    let profile = store.confirm(
        changed.clone(),
        NodePinSource::Operator,
        Some(&changed.node_public_key),
        1500,
    )?;
    assert!(profile.safety_warnings.is_empty());
    assert_eq!(profile.pin_source, NodePinSource::Operator);
    assert!(store.confirm(changed, NodePinSource::Tofu, None, 1500).is_err());
    Ok(())
}

#[test]
fn disabled_builtin_remains_disabled_after_restart_and_requires_pin() -> Result<(), SdkError> {
    let root = TestRoot::new()?;
    let mut builtin = NodeProfile::from_record(record(1)?, 1500);
    builtin.builtin = true;
    builtin.pin_source = NodePinSource::Builtin;
    builtin.safety_warnings.clear();
    let mut injected = serde_json::to_value(&builtin)?;
    let fields =
        injected.as_object_mut().ok_or_else(|| super::node_error("profile is not an object"))?;
    for name in ["discovery_url", "signaling_turn_addr", "protocol_versions", "client_capabilities"]
    {
        fields.remove(name);
    }
    let from_client: NodeProfile = serde_json::from_value(injected)?;
    assert_eq!(from_client.discovery_url, "");
    let mut store = NodeStore::load(&root.0, &[from_client])?;
    store
        .profiles
        .get_mut(&builtin.node_id)
        .ok_or_else(|| super::node_error("missing builtin"))?
        .enabled = false;
    store.save(&root.0)?;
    let store = NodeStore::load(&root.0, &[builtin.clone()])?;
    assert!(store.selected(Some(&builtin.node_id), false).is_err());
    assert!(store.selected(Some(&builtin.node_id), true)?.is_some());
    builtin.node_public_key.clear();
    assert!(NodeStore::load(&root.0, &[builtin]).is_err());
    Ok(())
}

fn gateway() -> Result<GatewayQuicEndpointConfig, SdkError> {
    Ok(serde_json::from_value(serde_json::json!({
        "bind_addr":"0.0.0.0:0", "gateway_addr":"127.0.0.1:1", "server_name":"override", "ca_cert":"override.pem", "principal_id":"principal", "device_id":"device", "target_delivery_id":"target", "prekey_http_url":null
    }))?)
}

#[test]
fn profile_endpoints_take_priority_over_environment_and_development_options()
-> Result<(), Box<dyn std::error::Error>> {
    const CHILD: &str = "RAMFLUX_NODE_PROFILE_TEST_CHILD";
    if std::env::var(CHILD).as_deref() != Ok("1") {
        let status = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", "node::tests::profile_endpoints_take_priority_over_environment_and_development_options"])
            .env(CHILD,"1").env("RAMFLUX_SDK_RELAY_QUIC_ADDR","bad override")
            .env_remove("RAMFLUX_SDK_RELAY_QUIC_SERVER_NAME").env_remove("RAMFLUX_SDK_RELAY_QUIC_CA_CERT").status()?;
        assert!(status.success());
        return Ok(());
    }
    let root = TestRoot::new()?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async {
        let profile = NodeProfile::from_record(record(1)?, 1500);
        let endpoint = profile.gateway_config(&root.0, gateway()?).await?;
        assert_eq!(endpoint.gateway_addr.to_string(), profile.gateway.quic_addr);
        assert_eq!(endpoint.server_name, profile.gateway.server_name);
        assert_eq!(std::fs::read_to_string(&endpoint.ca_cert)?, profile.ca_cert_pem);
        let mut client = RamfluxClient::new();
        client.node_relay_options = Some(profile.relay_options(&root.0, "principal").await?);
        let options = client
            .relay_transfer_options(Some("http://override".to_owned()), None, None)?
            .ok_or_else(|| super::node_error("missing relay options"))?;
        assert_eq!(options.relay_quic_peer_addr.as_deref(), Some("127.0.0.1:17447"));
        assert_eq!(options.relay_owner_home_node_id.as_deref(), Some("node.example.com"));
        Ok::<_, SdkError>(())
    })?;
    Ok(())
}

#[test]
fn structured_bus_error_retains_nested_socket_errno_without_inference() -> Result<(), SdkError> {
    let io = std::io::Error::from_raw_os_error(65);
    let expected_kind = format!("{:?}", io.kind());
    let error = SdkError::Transport(ramflux_transport::TransportError::Io(io));
    let body = crate::bus::io::local_bus_error_body(&error);
    let encoded = serde_json::to_value(&body)?;
    assert_eq!(encoded["cause"]["raw_os_error"], 65);
    assert_eq!(encoded["cause"]["kind"], expected_kind);
    // Existing peers can still send error bodies with no cause field.
    let legacy: LocalBusErrorBody = serde_json::from_value(
        serde_json::json!({"code":"ValidationFailed","message":"failed","retry_after_ms":null}),
    )?;
    assert!(legacy.cause.is_none());
    let timeout = crate::bus::io::local_bus_error_body(&SdkError::Io(std::io::Error::from(
        std::io::ErrorKind::TimedOut,
    )));
    assert_eq!(serde_json::to_value(timeout)?["cause"]["raw_os_error"], serde_json::Value::Null);
    Ok(())
}

#[tokio::test]
async fn discovery_retains_socket_source_and_strips_request_url() -> Result<(), SdkError> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    let port = listener.local_addr()?.port();
    drop(listener);
    let origin = format!("http://127.0.0.1:{port}/private?token=secret");
    let error = super::fetch_client_record(&origin)
        .await
        .err()
        .ok_or_else(|| super::node_error("expected connect failure"))?;
    let encoded = serde_json::to_value(crate::bus::io::local_bus_error_body(&error))?;
    assert_eq!(encoded["cause"]["kind"], "ConnectionRefused");
    assert!(encoded["cause"]["raw_os_error"].is_number());
    let diagnostic = format!("{error:?}");
    assert!(!diagnostic.contains("http://") && !diagnostic.contains("token=secret"));
    assert!(super::fetch_client_record("http://user:password@127.0.0.1").await.is_err());
    Ok(())
}

#[tokio::test]
async fn gateway_probe_retains_tcp_socket_cause_in_failed_health_response() -> Result<(), SdkError>
{
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    let addr = listener.local_addr()?;
    drop(listener);
    let root = TestRoot::new()?;
    let mut profile = record(1)?;
    profile.gateway_tcp_addr = addr.to_string();
    let probe = super::probe_gateway_pre_account(&profile, &root.0.join("missing.pem")).await;
    assert_eq!(probe.transport["tcp"], "failed");
    assert_eq!(probe.errors["tcp"]["cause"]["kind"], "ConnectionRefused");
    assert!(probe.errors["tcp"]["cause"]["raw_os_error"].is_number());
    Ok(())
}

#[test]
fn loading_saved_discovery_urls_persists_origins_without_changing_pins() -> Result<(), SdkError> {
    let root = TestRoot::new()?;
    let mut store = NodeStore::default();
    let mut profile = NodeProfile::from_record(record(1)?, 1500);
    profile.discovery_url = "https://NODE.example.com:443/start?secret=value#section".into();
    let pin = profile.node_public_key.clone();
    store.profiles.insert(profile.node_id.clone(), profile);
    store.save(&root.0)?;
    let loaded = NodeStore::load(&root.0, &[])?;
    assert_eq!(loaded.profiles["node.example.com"].discovery_url, "https://node.example.com");
    assert_eq!(loaded.profiles["node.example.com"].node_public_key, pin);
    let persisted: NodeStore = serde_json::from_slice(&std::fs::read(root.0.join("nodes.json"))?)?;
    assert_eq!(persisted.profiles["node.example.com"].discovery_url, "https://node.example.com");
    assert!(super::discovery_origin("https://user:password@node.example.com").is_err());
    assert!(super::discovery_origin("file:///tmp/node").is_err());
    Ok(())
}

#[test]
fn normalized_node_profiles_remain_loadable_when_migration_writeback_fails() -> Result<(), SdkError>
{
    let root = TestRoot::new()?;
    let mut store = NodeStore::default();
    let mut profile = NodeProfile::from_record(record(1)?, 1500);
    profile.discovery_url = "https://NODE.example.com:443/".into();
    let pin = profile.node_public_key.clone();
    store.profiles.insert(profile.node_id.clone(), profile);
    store.save(&root.0)?;
    // A directory at the temporary-file path deterministically refuses write-back, even as root.
    std::fs::create_dir(root.0.join("nodes.json.tmp"))?;
    let loaded = NodeStore::load(&root.0, &[])?;
    assert_eq!(loaded.profiles["node.example.com"].discovery_url, "https://node.example.com");
    assert_eq!(loaded.profiles["node.example.com"].node_public_key, pin);
    let saved: NodeStore = serde_json::from_slice(&std::fs::read(root.0.join("nodes.json"))?)?;
    assert_eq!(saved.profiles["node.example.com"].discovery_url, "https://NODE.example.com:443/");
    Ok(())
}

fn signed_record(capabilities: Vec<String>) -> Result<WellKnownClientRecord, SdkError> {
    let now = super::now_unix_timestamp().unsigned_abs();
    let mut discovered = record(4)?;
    discovered.protocol_versions.push(ramflux_protocol::MESSAGE_SCHEMA_V1_PROFILE.to_owned());
    discovered.client_capabilities = capabilities;
    discovered.gateway_quic_addr = "127.0.0.1:1".to_owned();
    discovered.gateway_tcp_addr = "127.0.0.1:1".to_owned();
    discovered.relay_quic_addr = "127.0.0.1:1".to_owned();
    discovered.key_package_http_url = "https://127.0.0.1:1".to_owned();
    discovered.updated_at = now;
    discovered.expires_at = now.saturating_add(3600);
    discovered.signature = ramflux_crypto::sign_canonical_bytes_with_seed(
        &ramflux_protocol::client_discovery_signing_bytes(&discovered)?,
        [4; 32],
    );
    Ok(discovered)
}

const FIXTURE_IO_LIMIT: std::time::Duration = std::time::Duration::from_secs(2);
const PROBE_SCENARIO_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);
const REQUEST_BUFFER: usize = 2048;

/// One local discovery response. `accept` blocks until a client connects. Drop joins the thread
/// on every path, including a scenario timeout, by connecting once so `accept` returns.
struct ServedRecord {
    origin: String,
    addr: std::net::SocketAddr,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    worker: Option<std::thread::JoinHandle<Result<(), std::io::Error>>>,
}

impl ServedRecord {
    fn finish(mut self) -> Result<(), SdkError> {
        self.wake();
        let Some(worker) = self.worker.take() else {
            return Ok(());
        };
        worker
            .join()
            .map_err(|_| SdkError::LocalBus("discovery fixture thread panicked".to_owned()))??;
        Ok(())
    }

    fn wake(&self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        if let Ok(stream) = std::net::TcpStream::connect(self.addr) {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
    }
}

impl Drop for ServedRecord {
    fn drop(&mut self) {
        if self.worker.is_none() {
            return;
        }
        self.wake();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn serve_record(body: &[u8]) -> Result<ServedRecord, SdkError> {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
    let addr = listener.local_addr()?;
    let payload = body.to_vec();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_for_thread = std::sync::Arc::clone(&stop);
    let worker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept()?;
        if stop_for_thread.load(std::sync::atomic::Ordering::Acquire) {
            return Ok(());
        }
        stream.set_read_timeout(Some(FIXTURE_IO_LIMIT))?;
        stream.set_write_timeout(Some(FIXTURE_IO_LIMIT))?;
        let mut buffer = [0_u8; REQUEST_BUFFER];
        let read = std::io::Read::read(&mut stream, &mut buffer)?;
        let request = buffer.get(..read).unwrap_or(&[]);
        if request.is_empty() {
            return Ok(());
        }
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        std::io::Write::write_all(&mut stream, header.as_bytes())?;
        std::io::Write::write_all(&mut stream, &payload)?;
        Ok(())
    });
    Ok(ServedRecord { origin: format!("http://{addr}"), addr, stop, worker: Some(worker) })
}

#[tokio::test]
async fn probe_json_includes_fetched_client_capabilities() -> Result<(), SdkError> {
    tokio::time::timeout(PROBE_SCENARIO_DEADLINE, fetched_client_capabilities())
        .await
        .map_err(|_| SdkError::NodeTimeout { retry_after_ms: 5_000 })?
}

async fn fetched_client_capabilities() -> Result<(), SdkError> {
    let capabilities = vec![
        "opaque_delivery".to_owned(),
        "key_package".to_owned(),
        "object_relay".to_owned(),
        ramflux_protocol::GATEWAY_SESSION_PUSH_CAPABILITY.to_owned(),
        ramflux_protocol::ephemeral::GATEWAY_EPHEMERAL_CAPABILITY.to_owned(),
    ];
    let discovered = signed_record(capabilities.clone())?;
    let served = serve_record(&serde_json::to_vec(&discovered)?)?;
    let root = TestRoot::new()?;
    let mut profile = NodeProfile::from_record(record(4)?, 1);
    profile.discovery_url = served.origin.clone();
    profile.client_capabilities = vec!["stored-only".to_owned()];
    let mut nodes = NodeStore::default();
    nodes.profiles.insert(profile.node_id.clone(), profile);
    let mut state = LocalBusDaemonState {
        config: LocalBusConfig::new(root.0.join("bus.sock"), &root.0),
        account_index: None,
        nodes,
        accounts: std::collections::BTreeMap::new(),
        active_account_id: None,
        attended_accounts: std::collections::BTreeSet::new(),
        subscribers: std::collections::BTreeMap::new(),
    };
    let request = LocalBusFrame::request(
        "probe-caps",
        None,
        "rf",
        "node.probe",
        serde_json::json!({"node_id": "node.example.com"}),
    );
    let probed = super::probe::dispatch_probe(&request, &mut state).await;
    let served_result = served.finish();
    let result = probed?;
    served_result?;
    assert_eq!(
        result.response_body["client_capabilities"],
        serde_json::json!(capabilities),
        "probe JSON must copy the fetched record, not the stored profile"
    );
    assert_ne!(
        result.response_body["client_capabilities"],
        serde_json::json!(["stored-only"]),
        "a stored profile list must not replace the fetched capabilities"
    );
    Ok(())
}

#[tokio::test]
async fn probe_persists_refreshed_expires_at_and_preserves_pin_source()
-> Result<(), Box<dyn std::error::Error>> {
    let capabilities =
        vec!["opaque_delivery".to_owned(), "key_package".to_owned(), "object_relay".to_owned()];
    let discovered = signed_record(capabilities)?;
    let served = serve_record(&serde_json::to_vec(&discovered)?)?;
    let root = TestRoot::new()?;
    let mut stale_profile = NodeProfile::from_record(discovered.clone(), 1);
    stale_profile.discovery_url = served.origin.clone();
    stale_profile.expires_at = 1;
    stale_profile.pin_source = NodePinSource::Operator;
    stale_profile.safety_warnings.clear();
    let mut nodes = NodeStore::default();
    nodes.profiles.insert(stale_profile.node_id.clone(), stale_profile);
    nodes.save(&root.0)?;

    let mut state = LocalBusDaemonState {
        config: LocalBusConfig::new(root.0.join("bus.sock"), &root.0),
        account_index: None,
        nodes,
        accounts: std::collections::BTreeMap::new(),
        active_account_id: None,
        attended_accounts: std::collections::BTreeSet::new(),
        subscribers: std::collections::BTreeMap::new(),
    };
    let request = LocalBusFrame::request(
        "probe-renew",
        None,
        "rf",
        "node.probe",
        serde_json::json!({"node_id": "node.example.com"}),
    );
    let probed = super::probe::dispatch_probe(&request, &mut state).await;
    let served_result = served.finish();
    let _ = probed?;
    served_result?;

    let persisted = NodeStore::load(&root.0, &[])?;
    let reloaded = persisted.profiles.get("node.example.com").ok_or("reloaded profile")?;
    assert_eq!(reloaded.expires_at, discovered.expires_at);
    assert!(reloaded.expires_at > crate::time::now_unix_timestamp().unsigned_abs());
    assert_eq!(reloaded.pin_source, NodePinSource::Operator);
    Ok(())
}

#[tokio::test]
async fn expired_home_profile_auto_renews_on_export_and_refuses_key_changed_or_disabled()
-> Result<(), Box<dyn std::error::Error>> {
    let discovered = signed_record(vec!["opaque_delivery".into()])?;
    let native = crate::client::native_test_support::Fixture::new("home-renew-acc")
        .await
        .map_err(|e| SdkError::LocalBus(e.to_string()))?;
    let acc_root = native.root.0.clone();
    let anchor = native.manifest.principal_commitment.clone();
    native.client.account_db()?.persist_actor_state("account/node-id", &"node.example.com")?;
    let served_export = serve_record(&serde_json::to_vec(&discovered)?)?;
    let mut expired_home = NodeProfile::from_record(discovered.clone(), 1);
    expired_home.discovery_url = served_export.origin.clone();
    expired_home.expires_at = 1;
    expired_home.safety_warnings.clear();
    let mut acc_nodes = NodeStore::default();
    acc_nodes.profiles.insert("node.example.com".into(), expired_home);
    acc_nodes.save(&acc_root)?;

    let mut acc_config = LocalBusConfig::new(acc_root.join("bus.sock"), &acc_root);
    acc_config.custody_vault = Some(native.vault.clone());
    let mut acc_state = LocalBusDaemonState {
        config: acc_config,
        account_index: None,
        nodes: acc_nodes,
        accounts: std::collections::BTreeMap::from([(
            "home-renew-acc".into(),
            crate::prelude::LocalBusAccountState::disconnected(
                native.client,
                native.config,
                anchor,
            ),
        )]),
        active_account_id: Some("home-renew-acc".into()),
        attended_accounts: std::collections::BTreeSet::new(),
        subscribers: std::collections::BTreeMap::new(),
    };
    let export_req = |id: &str| {
        LocalBusFrame::request(
            id,
            Some("home-renew-acc".into()),
            "contact",
            "contact.card.export",
            serde_json::json!({}),
        )
    };
    let exported = crate::bus::dispatch::contact::dispatch_contact_bus_request(
        &export_req("exp-1"),
        &mut acc_state,
    )
    .await?;
    served_export.finish()?;
    assert!(
        exported.response_body["card"].as_str().is_some_and(|c| c.starts_with("ramflux-card:"))
    );
    assert_eq!(
        NodeStore::load(&acc_root, &[])?.profiles["node.example.com"].expires_at,
        discovered.expires_at
    );

    acc_state
        .nodes
        .profiles
        .get_mut("node.example.com")
        .ok_or("home profile")?
        .safety_warnings
        .insert("key_changed".into());
    acc_state.nodes.save(&acc_root)?;
    let Err(key_changed_err) = crate::bus::dispatch::contact::dispatch_contact_bus_request(
        &export_req("exp-key-changed"),
        &mut acc_state,
    )
    .await
    else {
        return Err("key_changed profile must fail closed".into());
    };
    assert!(matches!(
        key_changed_err,
        SdkError::ContactInput(crate::ContactReason::HomeProfileStale)
    ));

    let stored_mut = acc_state.nodes.profiles.get_mut("node.example.com").ok_or("home profile")?;
    stored_mut.safety_warnings.clear();
    stored_mut.enabled = false;
    acc_state.nodes.save(&acc_root)?;
    let Err(disabled_err) = crate::bus::dispatch::contact::dispatch_contact_bus_request(
        &export_req("exp-disabled"),
        &mut acc_state,
    )
    .await
    else {
        return Err("disabled home profile must fail closed".into());
    };
    assert!(matches!(disabled_err, SdkError::ContactInput(crate::ContactReason::HomeProfileStale)));
    Ok(())
}

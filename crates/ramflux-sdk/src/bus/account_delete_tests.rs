// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! End-to-end in-process tests for mobile-only `account.delete` (`reauth`, `recovery_phrase`,
//! inline `"mobile_account_delete"` upgrade, child `headless_ai` cascade wipe), pre-auth
//! `account.delete_with_recovery`, secondary `device.unlink_self`, passive `remote_deleted`
//! convergence, Desktop L1 `mobile_client_required` refusals, and RFC §6.2 capability probes.

#![allow(clippy::too_many_lines)]

use crate::custody::agent_creation::{
    AgentCreationStore, BeginInput, PrimarySigning, apply_decision, begin, commit_approved,
    primary_sign_decision,
};
use crate::custody::memory_vault::MemoryPrimaryVault;
use crate::custody::pairing::{
    CredentialOutcome, LocalCredentialProvider, SecretUtf8, private_credential::PairingBusClient,
};
use crate::custody::{BornAccount, CustodyConnection, CustodyNetworkConfig, PrimaryVault};
use crate::node::NodeStore;
use crate::{
    LocalBusClient, LocalBusConfig, LocalBusCreationClient, LocalBusFrame, NodeGateway,
    NodePinSource, NodeProfile, NodeRelay, SdkError,
};
use ramflux_crypto::custody::{MasterKey, RecoveryPhrase};
use ramflux_node_core::{
    CustodyService, CustodyTlsContext, NodeServiceSigningKey, RouterCore, RouterRedbStore,
};
use ramflux_protocol::PrincipalKind;
use ramflux_protocol::custody::{
    AgentRegisterProfile, BindingMode, CustodyClientFrame, CustodyProofAction, CustodyServerFrame,
    DeviceRef, GENESIS_BRANCH_CAPABILITIES, LINKED_SECONDARY_BRANCH_CAPABILITIES,
    MAX_CUSTODY_FRAME_BYTES, RegisterOutcome, decode, object_hash,
};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;
use zeroize::Zeroizing;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const VALID_PIN: &str = "482917";
const WRONG_PIN: &str = "719284";

struct DaemonStop(watch::Sender<bool>);
impl Drop for DaemonStop {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

struct TestSecretProvider {
    unlock: Mutex<Option<String>>,
    phrase: Mutex<Option<String>>,
}

impl TestSecretProvider {
    fn with_unlock(pin: &str) -> Arc<Self> {
        Arc::new(Self { unlock: Mutex::new(Some(pin.to_owned())), phrase: Mutex::new(None) })
    }

    fn with_phrase(words: &str) -> Arc<Self> {
        Arc::new(Self { unlock: Mutex::new(None), phrase: Mutex::new(Some(words.to_owned())) })
    }
}

impl LocalCredentialProvider for TestSecretProvider {
    fn provide(
        &self,
        request: &ramflux_protocol::custody::pairing::local_dto::CredentialRequest,
    ) -> Result<CredentialOutcome, SdkError> {
        let value = match request.action.as_str() {
            "unlock" => {
                self.unlock.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
            }
            "phrase" => {
                self.phrase.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
            }
            _ => None,
        };
        match value {
            Some(secret) => Ok(CredentialOutcome::Provided {
                passphrase: SecretUtf8::from_bytes(secret.as_bytes())?,
                confirmation: None,
            }),
            None => Ok(CredentialOutcome::Refused),
        }
    }
}

struct LiveHomeNode {
    _dir: ramflux_test_support::TestPath,
    address: SocketAddr,
    ca_path: PathBuf,
    store: Arc<RouterRedbStore>,
    shutdown: Option<watch::Sender<bool>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl LiveHomeNode {
    async fn start() -> TestResult<Self> {
        let dir = ramflux_test_support::TestPath::new()?;
        let node_dir = dir.child("home-node");
        std::fs::create_dir_all(&node_dir)?;
        let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let ca_path = node_dir.join("ca.pem");
        let cert_path = node_dir.join("tls.pem");
        let key_path = node_dir.join("tls.key");
        std::fs::write(&ca_path, certificate.cert.pem())?;
        std::fs::write(&cert_path, certificate.cert.pem())?;
        std::fs::write(&key_path, certificate.signing_key.serialize_pem())?;

        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
            ramflux_transport::tcp_gateway_server_config(&ramflux_transport::MeshTlsConfig {
                ca_cert: ca_path.clone(),
                service_cert: cert_path.clone(),
                service_key: key_path,
            })?,
        ));
        let now = crate::custody::network_now()?;
        let router = Arc::new(RouterCore::new());
        let store = Arc::new(RouterRedbStore::open(node_dir.join("router.redb"))?);
        store.save_router(&router)?;
        let key = ramflux_crypto::fixture_signing_key();
        let mut modes = vec![BindingMode::DirectExporter, BindingMode::HomeRelayReceipt];
        modes.sort();
        let signed_node = ramflux_crypto::custody::sign_node_identity_record(
            &key,
            ramflux_protocol::custody::NodeIdentityRecord {
                schema: ramflux_protocol::domain::CUSTODY_NODE_RECORD.into(),
                version: 1,
                node_id: "node".into(),
                node_signing_public_key: ramflux_crypto::fixture_public_key_base64url(),
                client_tls_certificate_sha256: Some(
                    ramflux_transport::custody_certificate_file_hash(&cert_path)?,
                ),
                epoch: 1,
                previous_record_hash: None,
                issued_at: now,
                receipt_keys: Vec::new(),
                revoked_receipt_key_ids: Vec::new(),
                proxy_keys: Vec::new(),
                revoked_proxy_key_ids: Vec::new(),
                channel_binding_modes: modes,
            },
        )?;
        let node_record = ramflux_crypto::custody::verify_node_identity_record(
            &signed_node,
            "node",
            &ramflux_crypto::fixture_public_key_base64url(),
            now,
        )?;
        let signer =
            NodeServiceSigningKey::from_seed(ramflux_crypto::fixture_signing_key().to_bytes());
        let service = Arc::new(
            CustodyService::new(node_record, false, &store, now)?
                .with_account_delete_signer(signer)
                .map_err(|e| format!("{e:?}"))?,
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let store_clone = Arc::clone(&store);
        let service_clone = Arc::clone(&service);

        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    accepted = listener.accept() => accepted,
                };
                let Ok((tcp, _)) = accepted else { break };
                let acceptor = acceptor.clone();
                let router = Arc::clone(&router);
                let store = Arc::clone(&store_clone);
                let service = Arc::clone(&service_clone);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else { return };
                    let _ = serve_home_node_stream(tls, router, store, service).await;
                });
            }
        });

        Ok(Self {
            _dir: dir,
            address,
            ca_path,
            store,
            shutdown: Some(shutdown_tx),
            task: Some(task),
        })
    }

    fn stop_now(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(true);
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }

    fn profile(&self) -> TestResult<NodeProfile> {
        let addr = self.address.to_string();
        Ok(NodeProfile {
            discovery_url: "https://node.test".into(),
            node_id: "node".into(),
            node_public_key: ramflux_crypto::fixture_public_key_base64url(),
            pin_source: NodePinSource::Operator,
            ca_cert_pem: std::fs::read_to_string(&self.ca_path)?,
            gateway: NodeGateway {
                quic_addr: addr.clone(),
                tcp_addr: addr.clone(),
                server_name: "localhost".into(),
            },
            relay: NodeRelay { quic_addr: addr, server_name: "localhost".into() },
            key_package_http_url: "https://node.test".into(),
            signaling_turn_addr: String::new(),
            protocol_versions: Vec::new(),
            client_capabilities: vec![
                ramflux_protocol::AGENT_CUSTODY_AUTHORIZATION_CAPABILITY.to_owned(),
            ],
            discovered_at: 1,
            expires_at: u64::MAX,
            enabled: true,
            builtin: false,
            safety_warnings: std::collections::BTreeSet::new(),
        })
    }

    fn custody_config(
        &self,
        root: &Path,
        account_id: &str,
        device_id: &str,
    ) -> CustodyNetworkConfig {
        CustodyNetworkConfig {
            pairing_admission: None,
            account_root: root.to_path_buf(),
            account_id: account_id.to_owned(),
            device_id: device_id.to_owned(),
            gateway_address: self.address,
            server_name: "localhost".into(),
            ca_certificate: self.ca_path.clone(),
            node_id: "node".into(),
            node_public_key: ramflux_crypto::fixture_public_key_base64url(),
            audience: "node".into(),
            binding_mode: BindingMode::DirectExporter,
            allow_no_channel_binding: false,
            timeout: Duration::from_secs(10),
        }
    }

    async fn publish_account(
        &self,
        root: &Path,
        account_id: &str,
        vault: Arc<dyn PrimaryVault>,
    ) -> TestResult {
        let now = crate::custody::network_now()?;
        let born = crate::custody::load_data_account(root, account_id, now)?;
        let device_id = born.local_device_id()?.to_owned();
        let cfg = self.custody_config(root, account_id, &device_id);
        let mut conn = CustodyConnection::connect_for_proof(cfg, vault).await?;
        let publication = conn.account().publication();
        let expected_hash = object_hash(&publication.record)?;
        let frame =
            conn.prove(CustodyProofAction::Publish { publication: Box::new(publication) }).await?;
        match frame {
            CustodyServerFrame::Published { record_hash } if record_hash == expected_hash => Ok(()),
            other => Err(format!("unexpected Publish reply: {other:?}").into()),
        }
    }
}

impl Drop for LiveHomeNode {
    fn drop(&mut self) {
        self.stop_now();
    }
}

async fn serve_home_node_stream(
    tls: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    router: Arc<RouterCore>,
    store: Arc<RouterRedbStore>,
    service: Arc<CustodyService>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut stream = ramflux_transport::GatewayTcpTlsStream::Server(tls);
    let connection_id = ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?);
    let mut session_mode = BindingMode::DirectExporter;
    loop {
        let Ok(bytes) = ramflux_transport::read_custody_tcp_frame(&mut stream).await else {
            return Ok(());
        };
        let raw: serde_json::Value = serde_json::from_slice(&bytes)?;
        if raw.get("method").and_then(serde_json::Value::as_str) == Some("GET")
            && let Some(path) = raw.get("path").and_then(serde_json::Value::as_str)
            && let Some(anchor) = path.strip_prefix("/mvp1/device-manifest/")
        {
            let now = crate::custody::network_now()?;
            let body = match router.ordinary_device_manifest(anchor, now, &store)? {
                Some(manifest) => serde_json::to_value(manifest)?,
                None => serde_json::Value::Null,
            };
            let reply = ramflux_transport::GatewayQuicResponse { status: 200, body };
            ramflux_transport::write_custody_tcp_frame(&mut stream, &serde_json::to_vec(&reply)?)
                .await?;
            continue;
        }
        let frame: CustodyClientFrame = decode(&bytes, MAX_CUSTODY_FRAME_BYTES)?;
        if let CustodyClientFrame::CustodyOpen { binding_mode } = &frame {
            session_mode = *binding_mode;
        }
        let exporter = match &frame {
            CustodyClientFrame::Prove { proof, .. }
            | CustodyClientFrame::DeleteAccount { proof, .. } => {
                let nonce: [u8; 32] =
                    ramflux_protocol::decode_base64url(&proof.body.challenge_nonce)?
                        .try_into()
                        .map_err(|_| "nonce length")?;
                Some(ramflux_transport::custody_tcp_exporter(&stream, &nonce)?)
            }
            _ => None,
        };
        let now = crate::custody::network_now()?;
        let response = if session_mode == BindingMode::HomeRelayReceipt {
            match frame {
                CustodyClientFrame::CustodyOpen { .. } => service.mesh(
                    &router,
                    &store,
                    ramflux_protocol::custody::CustodyMeshRequest::NodeIdentity {
                        record_hash: None,
                    },
                    "ramflux-gateway",
                    now,
                ),
                CustodyClientFrame::NodeIdentity { record_hash } => service.mesh(
                    &router,
                    &store,
                    ramflux_protocol::custody::CustodyMeshRequest::NodeIdentity { record_hash },
                    "ramflux-gateway",
                    now,
                ),
                CustodyClientFrame::Challenge { device_ref, action } => service.mesh(
                    &router,
                    &store,
                    ramflux_protocol::custody::CustodyMeshRequest::Challenge {
                        device_ref,
                        action,
                        binding_mode: BindingMode::HomeRelayReceipt,
                        client_source: "127.0.0.1".into(),
                        connection_id: connection_id.clone(),
                    },
                    "ramflux-gateway",
                    now,
                ),
                other => service.tls(
                    &router,
                    &store,
                    other,
                    CustodyTlsContext {
                        connection_id: &connection_id,
                        remote_ip: "127.0.0.1",
                        mode: session_mode,
                        exporter,
                    },
                    now,
                ),
            }
        } else {
            service.tls(
                &router,
                &store,
                frame,
                CustodyTlsContext {
                    connection_id: &connection_id,
                    remote_ip: "127.0.0.1",
                    mode: session_mode,
                    exporter,
                },
                now,
            )
        };
        ramflux_transport::write_custody_tcp_frame(&mut stream, &serde_json::to_vec(&response)?)
            .await?;
    }
}

fn save_default_node(root: &Path, profile: NodeProfile) -> TestResult {
    let store = NodeStore {
        default_node_id: Some(profile.node_id.clone()),
        profiles: std::collections::BTreeMap::from([(profile.node_id.clone(), profile)]),
        ..NodeStore::default()
    };
    store.save(root)?;
    Ok(())
}

async fn wait_for_bus(socket: &Path) -> TestResult<LocalBusClient> {
    let _ready = super::custody_setup_tests::connect(socket).await?;
    Ok(LocalBusClient::connect(socket).await?)
}

async fn expect_session_changed_before_terminal_lagged(
    client: &mut LocalBusClient,
    expected_id: &str,
    expected_state: &str,
    expected_reason: &str,
) -> TestResult {
    let mut saw_session_changed = false;
    let mut seen_methods = Vec::new();
    for _ in 0..256 {
        let event =
            crate::client::native_test_support::watchdog::within(client.next_event()).await??;
        seen_methods.push(event.method.clone());
        if event.method == "account.session.changed" {
            assert_eq!(event.body["local_account_id"], expected_id);
            assert_eq!(event.body["state"], expected_state);
            assert_eq!(event.body["reason"], expected_reason);
            saw_session_changed = true;
            continue;
        }
        if event.method == "stream.lagged" {
            assert!(
                saw_session_changed,
                "terminal stream.lagged arrived BEFORE account.session.changed ({seen_methods:?})"
            );
            assert_eq!(event.body["terminal"], true);
            assert_eq!(event.body["reason"], "app_locked");
            return Ok(());
        }
    }
    Err(format!(
        "did not observe account.session.changed -> stream.lagged within 256 frames: {:?}",
        seen_methods.get(seen_methods.len().saturating_sub(12)..)
    )
    .into())
}

async fn create_mobile_account_over_bus(
    socket: &Path,
    display_name: &str,
    pin: &str,
) -> TestResult<(String, Zeroizing<String>)> {
    let _ready = wait_for_bus(socket).await?;
    let mut client = LocalBusCreationClient::connect(socket).await?;
    client.begin(display_name, PrincipalKind::Human).await?;
    let phrase = client.show_once().await?;
    let positions = client.hidden_challenge().await?;
    let mut words = std::array::from_fn(|_| Zeroizing::new(String::new()));
    for (slot, pos) in words.iter_mut().zip(positions) {
        let idx = usize::from(pos).saturating_sub(1);
        *slot = Zeroizing::new(
            phrase.split_whitespace().nth(idx).ok_or("missing challenge word")?.to_owned(),
        );
    }
    let created = client.confirm(&words, &Zeroizing::new(pin.to_owned())).await?;
    Ok((created.account_id, phrase))
}

fn strip_mobile_delete_capability_for_legacy_simulation(
    root: &Path,
    account_id: &str,
    vault: &dyn PrimaryVault,
) -> TestResult {
    let now = crate::custody::network_now()?;
    let born = crate::custody::load_data_account(root, account_id, now)?;
    let primary_signing = vault.load_primary(born.primary_vault_ref())?;
    let mut body = born.record().body.clone();
    let primary_id = body.master_certificate.body.primary_device_ref.device_id.clone();
    for dev in &mut body.devices {
        if dev.device_id == primary_id
            && let Some(cert_env) = &dev.branch_certificate
        {
            let mut cert = cert_env.body.clone();
            cert.capabilities =
                GENESIS_BRANCH_CAPABILITIES.into_iter().map(str::to_owned).collect();
            dev.branch_certificate = Some(primary_signing.certify_branch(cert)?);
        }
    }
    let downgraded = primary_signing.sign_record(body)?;
    let verified_downgraded = ramflux_crypto::custody::verify_record(&downgraded, now, None, None)?;
    // Also enroll a linked secondary desktop ("desktop-1") so agent_creation::commit_approved
    // can bind a distinct desktop DeviceRef when attaching a child headless_ai account.
    let desk_branch = ramflux_crypto::create_custody_device_branch(
        &downgraded.body.principal_id,
        "desktop-1",
        1,
        ramflux_crypto::random_32()?,
    );
    let desk_agreement = ramflux_crypto::X25519KeyPair::from_seed(ramflux_crypto::random_32()?);
    let mut desk_cert = downgraded.body.devices[0]
        .branch_certificate
        .as_ref()
        .ok_or("primary branch cert")?
        .body
        .clone();
    desk_cert.device_id = "desktop-1".into();
    desk_cert.device_epoch = 1;
    desk_cert.capabilities =
        LINKED_SECONDARY_BRANCH_CAPABILITIES.into_iter().map(str::to_owned).collect();
    desk_cert.branch_signing_public_key = desk_branch.hybrid_public_key()?;
    desk_cert.agreement_identity_public_key =
        ramflux_protocol::encode_base64url(desk_agreement.public);
    desk_cert.cert_id = ramflux_protocol::encode_base64url(ramflux_crypto::random_32()?);
    let desk_layer = ramflux_crypto::custody::sign_enrollment_layer(&desk_branch, &desk_cert)?;
    let with_desktop = primary_signing.enroll_device(
        &verified_downgraded,
        primary_signing.certify_branch(desk_cert)?,
        desk_layer,
        now,
    )?;
    let verified = ramflux_crypto::custody::verify_record(&with_desktop, now, None, None)?;
    let mut pins = ramflux_crypto::custody::AuthorityPins::default();
    pins.observe(&verified)?;
    let account_dir = root.join("custody_accounts").join(account_id);
    let authority_path = account_dir.join("authority.json");
    let temp_path = account_dir.join(".authority-legacy-test.tmp");
    let mut raw: serde_json::Value = serde_json::from_slice(&std::fs::read(&authority_path)?)?;
    raw["record"] = serde_json::to_value(&with_desktop)?;
    raw["pins"] = serde_json::to_value(&pins)?;
    std::fs::write(&temp_path, ramflux_protocol::canonical_json_bytes(&raw)?)?;
    std::fs::rename(&temp_path, &authority_path)?;
    Ok(())
}

fn delete_request_frame(
    account_id: Option<String>,
    method: &str,
    body: serde_json::Value,
    operation_id: &str,
) -> LocalBusFrame {
    let mut frame = LocalBusFrame::request(String::new(), account_id, "account", method, body);
    frame.operation_id = Some(operation_id.to_owned());
    frame
}

fn commit_child_agent_for_human(
    root: &Path,
    human_id: &str,
    human: &BornAccount,
    vault: &MemoryPrimaryVault,
    now: u64,
) -> TestResult<(String, String)> {
    let agent_store = AgentCreationStore::open(root.to_path_buf(), human_id)?;
    let primary_dev = human.record().body.master_certificate.body.primary_device_ref.clone();
    let primary_pub = human.record().body.master_certificate.body.self_signing_public_key.clone();
    let branch_pub = human
        .record()
        .body
        .devices
        .iter()
        .find(|d| d.device_id == primary_dev.device_id)
        .and_then(|d| d.branch_certificate.as_ref())
        .ok_or("missing primary branch certificate")?
        .body
        .branch_signing_public_key
        .clone();
    let begun = begin(
        &agent_store,
        vault,
        &BeginInput {
            request_id: "req-child-1".into(),
            owner_anchor: human.record().body.account_anchor.clone(),
            human_head_hash: object_hash(human.record())?,
            human_primary: primary_dev.clone(),
            desktop: DeviceRef {
                account_anchor: human.record().body.account_anchor.clone(),
                device_id: "desktop-1".into(),
                device_epoch: 1,
            },
            principal_id: "agent-principal-1".into(),
            display_name: "Child Agent".into(),
            profile: AgentRegisterProfile {
                responsibility: "Assist owner".into(),
                provider: "provider-a".into(),
                model: "model-a".into(),
                persona_version: 1,
                persona_hash: ramflux_protocol::encode_base64url([4_u8; 32]),
                profile_epoch: 1,
            },
            primary_branch_expires_at: now + 86_400,
            parent: None,
        },
        now,
    )?;
    vault.approve_agent_decision_once_for_test(&begun.request_hash)?;
    let decision = primary_sign_decision(
        vault,
        &PrimarySigning {
            primary_device: &primary_dev,
            primary_reference: human.primary_vault_ref(),
            expected_primary_public_key: &primary_pub,
            branch_reference: human.branch_vault_ref(),
            principal_id: &human.record().body.principal_id,
        },
        &begun.plan_bytes,
        RegisterOutcome::Approve,
        now,
    )?;
    let approved =
        apply_decision(&agent_store, vault, &begun.request_id, &decision, &branch_pub, now)?;
    let committed = commit_approved(
        &agent_store,
        vault,
        human_id,
        &approved.request_id,
        &[ramflux_protocol::AGENT_CUSTODY_AUTHORIZATION_CAPABILITY.to_owned()],
        now,
    )?;
    let child_id = committed.account_id.ok_or("child account_id")?;
    let prov_ref = committed
        .vault_refs
        .into_iter()
        .find(|r| r.starts_with("agent-provisioning:"))
        .ok_or("agent-provisioning ref")?;
    Ok((child_id, prov_ref))
}

#[tokio::test]
async fn account_delete_primary_reauth_upgrades_inline_and_cascades_child_agents() -> TestResult {
    let home = LiveHomeNode::start().await?;
    let temp = ramflux_test_support::TestPath::new()?;
    let root = temp.child("client-root");
    std::fs::create_dir_all(&root)?;
    let external_prx_dir = temp.child("external-prx-workspace");
    std::fs::create_dir_all(&external_prx_dir)?;
    let external_marker = external_prx_dir.join("keep.txt");
    std::fs::write(&external_marker, b"user external workspace")?;

    save_default_node(&root, home.profile()?)?;
    let vault = Arc::new(MemoryPrimaryVault::default());
    let socket = root.join("bus.sock");
    let mut config = LocalBusConfig::new(&socket, &root);
    config.custody_vault = Some(vault.clone());
    config.rebind_binding_mode = Some(BindingMode::DirectExporter);

    let (stop_tx, stop_rx) = watch::channel(false);
    let test_flow = async {
        let _stop = DaemonStop(stop_tx.clone());
        let (account_id, _phrase) =
            create_mobile_account_over_bus(&socket, "Alice Mobile", VALID_PIN).await?;
        let now = crate::custody::network_now()?;
        let minted = crate::custody::load_data_account(&root, &account_id, now)?;
        assert!(
            !crate::custody::primary_lacks_mobile_delete_capability(minted.record()),
            "mobile genesis must mint mobile_account_delete capability"
        );

        // Lock the account temporarily so we can downgrade its primary branch certificate to the
        // pre-upgrade 5-capability set and verify inline capability upgrade during account.delete.
        let mut bus = LocalBusClient::connect(&socket).await?;
        let status = bus
            .request(Some(account_id.clone()), "account", "account.status", serde_json::json!({}))
            .await?;
        assert_eq!(status["local_device_is_primary"], true);
        assert_eq!(status["can_delete_account"], true);
        assert_eq!(status["account_delete_mode"], "primary_reauth");
        assert!(status["account_delete_unavailable_reason"].is_null());

        bus.request(Some(account_id.clone()), "account", "account.lock", serde_json::json!({}))
            .await?;
        strip_mobile_delete_capability_for_legacy_simulation(&root, &account_id, vault.as_ref())?;
        let legacy = crate::custody::load_data_account(&root, &account_id, now)?;
        assert!(crate::custody::primary_lacks_mobile_delete_capability(legacy.record()));
        let anchor = legacy.record().body.account_anchor.clone();
        home.publish_account(&root, &account_id, vault.clone()).await?;

        // Attach a child headless_ai account + agent-master:* vault item owned by this human.
        let (child_id, child_prov_ref) =
            commit_child_agent_for_human(&root, &account_id, &legacy, vault.as_ref(), now)?;
        assert!(root.join("custody_accounts").join(&child_id).is_dir());
        assert!(vault.load_provisioning_secret(&child_prov_ref).is_ok());

        // Wrong confirmation refuses with 1 / confirmation_required before any prompt.
        let mut wrong_confirm =
            PairingBusClient::connect(&socket, TestSecretProvider::with_unlock(VALID_PIN)).await?;
        let err = wrong_confirm
            .request(
                Some(account_id.clone()),
                "account",
                "account.delete",
                serde_json::json!({ "confirmation": "wrong-id" }),
            )
            .await
            .expect_err("wrong confirmation must refuse");
        match err {
            SdkError::LocalBusRefused { code, body, .. } => {
                assert_eq!(code, "InvalidArgument");
                assert_eq!(body["reason_code"], "confirmation_required");
                assert_eq!(body["details"]["retryable"], false);
            }
            other => return Err(format!("unexpected error: {other:?}").into()),
        }

        // Wrong 6-digit PIN refuses with 5 AuthFailed / wrong_passphrase and keeps local data intact.
        let mut wrong_pin_client =
            PairingBusClient::connect(&socket, TestSecretProvider::with_unlock(WRONG_PIN)).await?;
        let err = wrong_pin_client
            .request(
                Some(account_id.clone()),
                "account",
                "account.delete",
                serde_json::json!({ "confirmation": account_id }),
            )
            .await
            .expect_err("wrong PIN must refuse");
        match err {
            SdkError::LocalBusRefused { code, body, .. } => {
                assert_eq!(code, "AuthFailed");
                assert_eq!(body["reason_code"], "wrong_passphrase");
                assert_eq!(body["details"]["retryable"], true);
            }
            other => return Err(format!("unexpected error: {other:?}").into()),
        }
        assert!(crate::custody::account_exists(&root, &account_id)?);

        // Correct 6-digit PIN upgrades capability inline, deletes on Home Node, cascades child agent,
        // and emits account.session.changed { state: "deleted", reason: "account_deleted" }
        // strictly BEFORE terminal stream.lagged { terminal: true, reason: "app_locked" }.
        let mut sub_client = wait_for_bus(&socket).await?;
        sub_client
            .request(
                Some(account_id.clone()),
                "account",
                "subscription.open",
                serde_json::json!({ "topics": ["state.changed"] }),
            )
            .await?;
        let mut delete_client =
            PairingBusClient::connect(&socket, TestSecretProvider::with_unlock(VALID_PIN)).await?;
        let deleted = delete_client
            .request_frame(delete_request_frame(
                Some(account_id.clone()),
                "account.delete",
                serde_json::json!({
                    "confirmation": account_id,
                    "auth_mode": "reauth",
                    "release_username": true,
                    "retire_owned_agents": true,
                }),
                "op_test_primary_delete_01",
            ))
            .await?;
        expect_session_changed_before_terminal_lagged(
            &mut sub_client,
            &account_id,
            "deleted",
            "account_deleted",
        )
        .await?;
        let post_list = crate::client::native_test_support::watchdog::within(sub_client.request(
            None,
            "account",
            "account.list",
            serde_json::json!({}),
        ))
        .await??;
        assert_eq!(post_list["accounts"].as_array().map(Vec::len), Some(0));
        assert_eq!(deleted["account_id"], account_id);
        assert_eq!(deleted["operation_id"], "op_test_primary_delete_01");
        assert_eq!(deleted["deleted"], true);
        assert_eq!(deleted["node_deleted"], true);
        assert_eq!(deleted["local_erased"], true);
        assert_eq!(deleted["username_vacated"], false);
        assert!(deleted["cooldown_until"].is_null());

        assert!(home.store.is_account_deleted_in_db(&anchor)?);
        assert!(!crate::custody::account_exists(&root, &account_id)?);
        assert!(!root.join("custody_accounts").join(&child_id).exists());
        assert!(
            vault.load_primary(legacy.primary_vault_ref()).is_err(),
            "primary self-signing key must be erased from vault"
        );
        assert!(
            vault.load_provisioning_secret(&child_prov_ref).is_err(),
            "child agent vault items must be erased on owner deletion"
        );
        assert!(external_marker.is_file(), "external workspace outside data_root must stay intact");

        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let (daemon_res, flow_res) =
        tokio::join!(crate::serve_local_bus_until(config, stop_rx), test_flow);
    daemon_res?;
    flow_res?;
    Ok(())
}

#[tokio::test]
async fn account_delete_network_unreachable_preserves_local_data() -> TestResult {
    let mut home = LiveHomeNode::start().await?;
    let profile = home.profile()?;
    let temp = ramflux_test_support::TestPath::new()?;
    let root = temp.child("offline-root");
    std::fs::create_dir_all(&root)?;
    save_default_node(&root, profile)?;
    let vault = Arc::new(MemoryPrimaryVault::default());
    let socket = root.join("bus.sock");
    let mut config = LocalBusConfig::new(&socket, &root);
    config.custody_vault = Some(vault.clone());
    config.rebind_binding_mode = Some(BindingMode::DirectExporter);

    let (stop_tx, stop_rx) = watch::channel(false);
    let flow = async {
        let _stop = DaemonStop(stop_tx.clone());
        let (account_id, _phrase) =
            create_mobile_account_over_bus(&socket, "Offline Alice", VALID_PIN).await?;
        let now = crate::custody::network_now()?;
        let born = crate::custody::load_data_account(&root, &account_id, now)?;
        home.stop_now();

        let mut delete_client =
            PairingBusClient::connect(&socket, TestSecretProvider::with_unlock(VALID_PIN)).await?;
        let err = delete_client
            .request(
                Some(account_id.clone()),
                "account",
                "account.delete",
                serde_json::json!({ "confirmation": account_id }),
            )
            .await
            .expect_err("unreachable Home Node must refuse without erasing local data");
        match err {
            SdkError::LocalBusRefused { code, body, .. } => {
                assert!(matches!(code.as_str(), "TransportUnavailable" | "Timeout"), "got {code}");
                assert_eq!(body["reason_code"], "home_node_unreachable");
                assert_eq!(body["details"]["retryable"], true);
            }
            other => return Err(format!("unexpected error: {other:?}").into()),
        }
        assert!(crate::custody::account_exists(&root, &account_id)?);
        assert!(vault.load_primary(born.primary_vault_ref()).is_ok());
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let (daemon_res, flow_res) = tokio::join!(crate::serve_local_bus_until(config, stop_rx), flow);
    daemon_res?;
    flow_res?;
    Ok(())
}

#[tokio::test]
async fn account_delete_with_recovery_deletes_active_is_idempotent_and_refuses_unknown()
-> TestResult {
    let home = LiveHomeNode::start().await?;
    let temp = ramflux_test_support::TestPath::new()?;

    // Device A creates and publishes the account on the Home Node.
    let root_a = temp.child("phone-a");
    std::fs::create_dir_all(&root_a)?;
    save_default_node(&root_a, home.profile()?)?;
    let vault_a = Arc::new(MemoryPrimaryVault::default());
    let socket_a = root_a.join("bus.sock");
    let mut config_a = LocalBusConfig::new(&socket_a, &root_a);
    config_a.custody_vault = Some(vault_a.clone());
    config_a.rebind_binding_mode = Some(BindingMode::DirectExporter);

    let (stop_a_tx, stop_a_rx) = watch::channel(false);
    let create_flow = async {
        let _stop = DaemonStop(stop_a_tx.clone());
        let (account_id, phrase) =
            create_mobile_account_over_bus(&socket_a, "Lost Phone Owner", VALID_PIN).await?;
        home.publish_account(&root_a, &account_id, vault_a.clone()).await?;
        let now = crate::custody::network_now()?;
        let anchor = crate::custody::load_data_account(&root_a, &account_id, now)?
            .record()
            .body
            .account_anchor
            .clone();
        Ok::<_, Box<dyn std::error::Error>>((anchor, phrase))
    };
    let (daemon_a, created) =
        tokio::join!(crate::serve_local_bus_until(config_a, stop_a_rx), create_flow);
    daemon_a?;
    let (anchor, phrase) = created?;

    // Device B (fresh phone with ZERO local accounts) runs account.delete_with_recovery.
    let root_b = temp.child("phone-b");
    std::fs::create_dir_all(&root_b)?;
    save_default_node(&root_b, home.profile()?)?;
    let socket_b = root_b.join("bus.sock");
    let mut config_b = LocalBusConfig::new(&socket_b, &root_b);
    config_b.custody_vault = Some(Arc::new(MemoryPrimaryVault::default()));
    config_b.rebind_binding_mode = Some(BindingMode::DirectExporter);

    let (stop_b_tx, stop_b_rx) = watch::channel(false);
    let recovery_delete_flow = async {
        let _stop = DaemonStop(stop_b_tx.clone());
        let _ready = wait_for_bus(&socket_b).await?;

        // 1. Unknown 24-word recovery phrase refuses with 5 AuthFailed / recovery_anchor_not_found.
        let unknown_phrase = RecoveryPhrase::generate()?;
        let unknown_words = unknown_phrase.display_words();
        let unknown_master = MasterKey::from_phrase(&unknown_phrase)?;
        let unknown_anchor =
            ramflux_crypto::custody::root_commitment_from_base64url(&unknown_master.public_key())?;

        let mut unknown_client =
            PairingBusClient::connect(&socket_b, TestSecretProvider::with_phrase(&unknown_words))
                .await?;
        let err = unknown_client
            .request_frame(delete_request_frame(
                None,
                "account.delete_with_recovery",
                serde_json::json!({ "home_node_id": "node" }),
                "op_unknown_recovery_01",
            ))
            .await
            .expect_err("unknown recovery anchor must refuse");
        match err {
            SdkError::LocalBusRefused { code, body, .. } => {
                assert_eq!(code, "AuthFailed");
                assert_eq!(body["reason_code"], "recovery_anchor_not_found");
                assert_eq!(body["details"]["retryable"], false);
            }
            other => return Err(format!("unexpected error: {other:?}").into()),
        }
        assert!(
            !home.store.is_account_deleted_in_db(&unknown_anchor)?,
            "unknown anchor refusal must not write a tombstone"
        );

        // 2. Active account's 24-word recovery phrase deletes the account without local DB.
        let mut active_client =
            PairingBusClient::connect(&socket_b, TestSecretProvider::with_phrase(&phrase)).await?;
        let resp = active_client
            .request_frame(delete_request_frame(
                None,
                "account.delete_with_recovery",
                serde_json::json!({
                    "home_node_id": "node",
                    "release_username": true,
                    "retire_owned_agents": true,
                }),
                "op_recovery_del_01",
            ))
            .await?;
        assert!(resp["account_id"].is_null());
        assert_eq!(resp["account_anchor"], anchor);
        assert_eq!(resp["operation_id"], "op_recovery_del_01");
        assert_eq!(resp["deleted"], true);
        assert_eq!(resp["node_deleted"], true);
        assert_eq!(resp["local_erased"], false);
        assert!(home.store.is_account_deleted_in_db(&anchor)?);

        // 3. Re-running account.delete_with_recovery on the already-tombstoned anchor is idempotent.
        let mut idem_client =
            PairingBusClient::connect(&socket_b, TestSecretProvider::with_phrase(&phrase)).await?;
        let idem_resp = idem_client
            .request_frame(delete_request_frame(
                None,
                "account.delete_with_recovery",
                serde_json::json!({ "home_node_id": "node" }),
                "op_recovery_del_02",
            ))
            .await?;
        assert_eq!(idem_resp["account_anchor"], anchor);
        assert_eq!(idem_resp["deleted"], true);
        assert_eq!(idem_resp["node_deleted"], true);
        assert_eq!(idem_resp["local_erased"], false);

        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let (daemon_b, flow_b) =
        tokio::join!(crate::serve_local_bus_until(config_b, stop_b_rx), recovery_delete_flow);
    daemon_b?;
    flow_b?;
    Ok(())
}

fn release_fixture_db_locks(state: &mut crate::bus::state::LocalBusAccountState) {
    state.client.active_account_db = None;
    state.client.account_index = None;
}

#[test]
fn secondary_mobile_phrase_delete_device_unlink_self_and_passive_remote_deleted() -> TestResult {
    let (mut phone_state, phrase) =
        crate::client::native_test_support::people::native_person_keeping_phrase(
            "owner-sec",
            "phone",
        )?;
    let mut secondary_a = crate::client::native_test_support::people::native_sibling(
        &mut phone_state,
        "sec-a",
        "secondary-phone",
    )?;
    let mut secondary_b = crate::client::native_test_support::people::native_sibling(
        &mut phone_state,
        "sec-b",
        "secondary-desktop",
    )?;
    let mut secondary_c = crate::client::native_test_support::people::native_sibling(
        &mut phone_state,
        "sec-c",
        "secondary-offline",
    )?;
    release_fixture_db_locks(&mut phone_state);
    release_fixture_db_locks(&mut secondary_a);
    release_fixture_db_locks(&mut secondary_b);
    release_fixture_db_locks(&mut secondary_c);
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    runtime.block_on(async move {
        let mut home = LiveHomeNode::start().await?;
        let phone_root = crate::custody::agent_creation::test_support::root_of(&phone_state)?;
        let phone_vault =
            crate::custody::agent_creation::test_support::vault_of(&phone_state.client)?;
        let phone_id = phone_state
            .client
            .born_v3_account
            .as_ref()
            .ok_or("phone born account")?
            .local_account_id()
            .to_owned();
        save_default_node(&phone_root, home.profile()?)?;
        home.publish_account(&phone_root, &phone_id, phone_vault.clone()).await?;

        // 1. Primary device MUST refuse device.unlink_self with 12 / primary_device_cannot_unlink_self.
        {
            let socket = phone_root.join("phone.sock");
            let mut cfg = LocalBusConfig::new(&socket, &phone_root);
            cfg.custody_vault = Some(phone_vault.clone());
            cfg.rebind_binding_mode = Some(BindingMode::DirectExporter);
            let (stop_tx, stop_rx) = watch::channel(false);
            let flow = async {
                let _stop = DaemonStop(stop_tx.clone());
                let bus = wait_for_bus(&socket).await?;
                let resp = bus
                    .request_frame_response(LocalBusFrame::request(
                        "unlink-primary",
                        Some(phone_id.clone()),
                        "device",
                        "device.unlink_self",
                        serde_json::json!({ "confirmation": phone_id }),
                    ))
                    .await?;
                assert_eq!(resp.kind, crate::LocalBusFrameKind::Error);
                let err = resp.error.ok_or("expected error body")?;
                assert_eq!(err.code, "PermissionDenied");
                assert_eq!(err.reason_code.as_deref(), Some("primary_device_cannot_unlink_self"));
                assert!(crate::custody::account_exists(&phone_root, &phone_id)?);
                Ok::<_, Box<dyn std::error::Error>>(())
            };
            let (d, f) = tokio::join!(crate::serve_local_bus_until(cfg, stop_rx), flow);
            d?;
            f?;
        }

        // 2. Secondary device B unlinks itself against the live Home Node (SelfRevokeBranch + local wipe).
        {
            let sec_b_root = crate::custody::agent_creation::test_support::root_of(&secondary_b)?;
            let sec_b_vault =
                crate::custody::agent_creation::test_support::vault_of(&secondary_b.client)?;
            let sec_b_id = secondary_b
                .client
                .born_v3_account
                .as_ref()
                .ok_or("sec_b born")?
                .local_account_id()
                .to_owned();
            save_default_node(&sec_b_root, home.profile()?)?;
            let socket = sec_b_root.join("sec-b.sock");
            let mut cfg = LocalBusConfig::new(&socket, &sec_b_root);
            cfg.custody_vault = Some(sec_b_vault);
            cfg.rebind_binding_mode = Some(BindingMode::DirectExporter);
            let (stop_tx, stop_rx) = watch::channel(false);
            let flow = async {
                let _stop = DaemonStop(stop_tx.clone());
                let mut bus = wait_for_bus(&socket).await?;
                let mut frame = LocalBusFrame::request(
                    "unlink-sec-b",
                    Some(sec_b_id.clone()),
                    "device",
                    "device.unlink_self",
                    serde_json::json!({ "confirmation": sec_b_id }),
                );
                frame.operation_id = Some("op_unlink_sec_b".into());
                let out = bus.request_frame(frame).await?;
                assert_eq!(out["account_id"], sec_b_id);
                assert_eq!(out["operation_id"], "op_unlink_sec_b");
                assert_eq!(out["unlinked"], true);
                assert_eq!(out["remote_revoked"], true);
                assert_eq!(out["local_erased"], true);
                assert!(!crate::custody::account_exists(&sec_b_root, &sec_b_id)?);

                let _ = &mut bus;
                Ok::<_, Box<dyn std::error::Error>>(())
            };
            let (d, f) = tokio::join!(crate::serve_local_bus_until(cfg, stop_rx), flow);
            d?;
            f?;
        }

        // 3. Secondary mobile A probes secondary capabilities, refuses default `reauth` with 28,
        // and succeeds with `auth_mode: "recovery_phrase"`.
        {
            let sec_a_root = crate::custody::agent_creation::test_support::root_of(&secondary_a)?;
            let sec_a_vault =
                crate::custody::agent_creation::test_support::vault_of(&secondary_a.client)?;
            let sec_a_born = secondary_a.client.born_v3_account.as_ref().ok_or("sec_a born")?;
            let sec_a_id = sec_a_born.local_account_id().to_owned();
            let anchor = sec_a_born.record().body.account_anchor.clone();
            save_default_node(&sec_a_root, home.profile()?)?;
            let socket = sec_a_root.join("sec-a.sock");
            let mut cfg = LocalBusConfig::new(&socket, &sec_a_root);
            cfg.custody_vault = Some(sec_a_vault);
            cfg.rebind_binding_mode = Some(BindingMode::DirectExporter);
            let (stop_tx, stop_rx) = watch::channel(false);
            let flow = async {
                let _stop = DaemonStop(stop_tx.clone());
                let mut bus = wait_for_bus(&socket).await?;
                let list =
                    bus.request(None, "account", "account.list", serde_json::json!({})).await?;
                let detail = &list["account_details"][0];
                assert_eq!(detail["local_device_is_primary"], false);
                assert_eq!(detail["can_delete_account"], true);
                assert_eq!(detail["account_delete_mode"], "recovery_phrase_only");
                assert_eq!(
                    detail["account_delete_unavailable_reason"],
                    "secondary_mobile_requires_recovery_phrase"
                );

                // Default reauth on secondary mobile refuses with 28 / primary_mobile_or_recovery_phrase_required.
                let mut reauth_client =
                    PairingBusClient::connect(&socket, TestSecretProvider::with_unlock(VALID_PIN))
                        .await?;
                let err = reauth_client
                    .request(
                        Some(sec_a_id.clone()),
                        "account",
                        "account.delete",
                        serde_json::json!({ "confirmation": sec_a_id }),
                    )
                    .await
                    .expect_err("secondary mobile reauth must refuse");
                match err {
                    SdkError::LocalBusRefused { code, body, .. } => {
                        assert_eq!(code, "PairingRefused");
                        assert_eq!(
                            body["reason_code"],
                            "primary_mobile_or_recovery_phrase_required"
                        );
                        assert_eq!(body["details"]["retryable"], false);
                    }
                    other => return Err(format!("unexpected error: {other:?}").into()),
                }

                // 24-word recovery_phrase mode on secondary mobile succeeds!
                let mut phrase_client =
                    PairingBusClient::connect(&socket, TestSecretProvider::with_phrase(&phrase))
                        .await?;
                let deleted = phrase_client
                    .request_frame(delete_request_frame(
                        Some(sec_a_id.clone()),
                        "account.delete",
                        serde_json::json!({
                            "confirmation": sec_a_id,
                            "auth_mode": "recovery_phrase",
                        }),
                        "op_sec_phrase_del",
                    ))
                    .await?;
                assert_eq!(deleted["deleted"], true);
                assert_eq!(deleted["node_deleted"], true);
                assert_eq!(deleted["local_erased"], true);
                assert!(home.store.is_account_deleted_in_db(&anchor)?);
                assert!(!crate::custody::account_exists(&sec_a_root, &sec_a_id)?);
                Ok::<_, Box<dyn std::error::Error>>(())
            };
            let (d, f) = tokio::join!(crate::serve_local_bus_until(cfg, stop_rx), flow);
            d?;
            f?;
        }

        // 3b. Linked secondary reconnect (`gateway::custody::prepare`) against the live Home Node
        // after `account.delete` receives HTTP 200 `null` from `ordinary_device_manifest`, probes
        // `CustodyConnection::probe_anchor_deleted_over` over HomeRelayReceipt, and surfaces
        // `CustodyRefusal::AccountDeleted` — while failing closed (`InboundPending`, never
        // `AccountDeleted`) against a wrong node key (MITM) or an untombstoned node returning null!
        {
            // Negative control 1 (MITM / mismatched pinned node_public_key against deleted anchor):
            // even though `home` returns 200 `null` and would return `AccountDeleted` to `Challenge`,
            // `open_stream` rejects the unauthenticated node identity before trusting the refusal.
            let mitm_endpoint = crate::GatewayTcpTlsEndpointConfig {
                bind_addr: "127.0.0.1:0".parse()?,
                gateway_addr: home.address,
                server_name: "localhost".into(),
                ca_cert: home.ca_path.clone(),
                principal_id: String::new(),
                device_id: "phone".into(),
                target_delivery_id: String::new(),
                prekey_http_url: None,
            };
            let wrong_node_pub = ramflux_protocol::encode_base64url([0x42; 32]);
            let mitm_gateway = crate::GatewaySessionConfig::tcp_tls(mitm_endpoint)
                .with_tcp_gateway_addr(home.address)
                .with_native_custody(crate::GatewayCustodyConfig {
                    account_root: phone_root.clone(),
                    account_id: phone_id.clone(),
                    node_id: "node".into(),
                    node_public_key: wrong_node_pub,
                    vault: phone_vault.clone(),
                });
            let Err(mitm_err) = crate::client::native_test_support::watchdog::within(
                crate::gateway::custody::prepare(&mitm_gateway),
            )
            .await?
            else {
                return Err("mismatched node key prepare must fail closed".into());
            };
            assert!(
                matches!(mitm_err, SdkError::InboundPending(_)),
                "unauthenticated node must return InboundPending, got {mitm_err:?}"
            );
            assert_eq!(mitm_err.custody_refusal(), None);

            // Negative control 2 (transient directory `null` on an untombstoned Home Node):
            // `ordinary_device_manifest` returns 200 `null` and `CustodyService::challenge` returns
            // `Challenge` (not `AccountDeleted`), so `prepare` must return `InboundPending`!
            let mut untombstoned_home = LiveHomeNode::start().await?;
            let transient_endpoint = crate::GatewayTcpTlsEndpointConfig {
                bind_addr: "127.0.0.1:0".parse()?,
                gateway_addr: untombstoned_home.address,
                server_name: "localhost".into(),
                ca_cert: untombstoned_home.ca_path.clone(),
                principal_id: String::new(),
                device_id: "phone".into(),
                target_delivery_id: String::new(),
                prekey_http_url: None,
            };
            let transient_gateway = crate::GatewaySessionConfig::tcp_tls(transient_endpoint)
                .with_tcp_gateway_addr(untombstoned_home.address)
                .with_native_custody(crate::GatewayCustodyConfig {
                    account_root: phone_root.clone(),
                    account_id: phone_id.clone(),
                    node_id: "node".into(),
                    node_public_key: ramflux_crypto::fixture_public_key_base64url(),
                    vault: phone_vault.clone(),
                });
            let Err(transient_err) = crate::client::native_test_support::watchdog::within(
                crate::gateway::custody::prepare(&transient_gateway),
            )
            .await?
            else {
                return Err("untombstoned null directory prepare must fail closed".into());
            };
            untombstoned_home.stop_now();
            assert!(
                matches!(transient_err, SdkError::InboundPending(_)),
                "untombstoned null directory must return InboundPending, got {transient_err:?}"
            );
            assert_eq!(transient_err.custody_refusal(), None);

            // Positive control: pinned Home Node with authoritative deletion tombstone returns
            // `CustodyRefusal::AccountDeleted`.
            let probe_endpoint = crate::GatewayTcpTlsEndpointConfig {
                bind_addr: "127.0.0.1:0".parse()?,
                gateway_addr: home.address,
                server_name: "localhost".into(),
                ca_cert: home.ca_path.clone(),
                principal_id: String::new(),
                device_id: "phone".into(),
                target_delivery_id: String::new(),
                prekey_http_url: None,
            };
            let probe_gateway = crate::GatewaySessionConfig::tcp_tls(probe_endpoint)
                .with_tcp_gateway_addr(home.address)
                .with_native_custody(crate::GatewayCustodyConfig {
                    account_root: phone_root.clone(),
                    account_id: phone_id.clone(),
                    node_id: "node".into(),
                    node_public_key: ramflux_crypto::fixture_public_key_base64url(),
                    vault: phone_vault.clone(),
                });
            let Err(probe_err) = crate::client::native_test_support::watchdog::within(
                crate::gateway::custody::prepare(&probe_gateway),
            )
            .await?
            else {
                return Err("deleted account prepare must refuse".into());
            };
            assert_eq!(
                probe_err.custody_refusal(),
                Some(ramflux_protocol::custody::CustodyRefusal::AccountDeleted),
                "deleted-anchor manifest None + channel-bound probe must surface AccountDeleted"
            );
        }

        // 4. Offline secondary device C: refuses without allow_offline_force_local, succeeds with it;
        // also test passive handle_remote_deleted on phone_root.
        home.stop_now();
        {
            let sec_c_root = crate::custody::agent_creation::test_support::root_of(&secondary_c)?;
            let sec_c_vault =
                crate::custody::agent_creation::test_support::vault_of(&secondary_c.client)?;
            let sec_c_id = secondary_c
                .client
                .born_v3_account
                .as_ref()
                .ok_or("sec_c born")?
                .local_account_id()
                .to_owned();
            save_default_node(&sec_c_root, home.profile()?)?;
            let socket = sec_c_root.join("sec-c.sock");
            let mut cfg = LocalBusConfig::new(&socket, &sec_c_root);
            cfg.custody_vault = Some(sec_c_vault);
            cfg.rebind_binding_mode = Some(BindingMode::DirectExporter);
            let (stop_tx, stop_rx) = watch::channel(false);
            let flow = async {
                let _stop = DaemonStop(stop_tx.clone());
                let bus = wait_for_bus(&socket).await?;
                let refused = bus
                    .request_frame_response(LocalBusFrame::request(
                        "unlink-offline-refuse",
                        Some(sec_c_id.clone()),
                        "device",
                        "device.unlink_self",
                        serde_json::json!({
                            "confirmation": sec_c_id,
                            "allow_offline_force_local": false,
                        }),
                    ))
                    .await?;
                assert_eq!(refused.kind, crate::LocalBusFrameKind::Error);
                assert_eq!(
                    refused.error.as_ref().and_then(|e| e.reason_code.as_deref()),
                    Some("home_node_unreachable")
                );
                assert!(crate::custody::account_exists(&sec_c_root, &sec_c_id)?);

                let mut sub_c = wait_for_bus(&socket).await?;
                sub_c
                    .request(
                        Some(sec_c_id.clone()),
                        "account",
                        "subscription.open",
                        serde_json::json!({ "topics": ["state.changed"] }),
                    )
                    .await?;
                let forced = bus
                    .request_frame(LocalBusFrame::request(
                        "unlink-offline-force",
                        Some(sec_c_id.clone()),
                        "device",
                        "device.unlink_self",
                        serde_json::json!({
                            "confirmation": sec_c_id,
                            "allow_offline_force_local": true,
                        }),
                    ))
                    .await?;
                assert_eq!(forced["unlinked"], true);
                assert_eq!(forced["remote_revoked"], false);
                assert_eq!(forced["local_erased"], true);
                assert!(!crate::custody::account_exists(&sec_c_root, &sec_c_id)?);
                expect_session_changed_before_terminal_lagged(
                    &mut sub_c,
                    &sec_c_id,
                    "unlinked",
                    "self_unlinked",
                )
                .await?;
                Ok::<_, Box<dyn std::error::Error>>(())
            };
            let (d, f) = tokio::join!(crate::serve_local_bus_until(cfg, stop_rx), flow);
            d?;
            f?;
        }

        // 5. Passive remote_deleted convergence wipes phone_root and emits remote_deleted session
        // event strictly BEFORE terminal stream.lagged (app_locked).
        tokio::task::LocalSet::new()
            .run_until(async {
                let mut cfg = LocalBusConfig::new(phone_root.join("passive.sock"), &phone_root);
                cfg.custody_vault = Some(phone_vault);
                let supervisor = super::supervisor::Supervisor::new(cfg)?;
                let (outbound, mut out_rx) = super::outbound::LocalBusOutbound::channel(16, true);
                let scoped = outbound.subscribe(Some(phone_id.clone()))?;
                drop(outbound);
                supervisor.controls.borrow_mut().insert(77, scoped);
                supervisor.stream_accounts.borrow_mut().insert(77, Some(phone_id.clone()));
                supervisor.handle_remote_deleted(&phone_id).await;
                supervisor.controls.borrow_mut().remove(&77);
                assert!(!crate::custody::account_exists(&phone_root, &phone_id)?);
                let msg = crate::client::native_test_support::watchdog::within(out_rx.recv())
                    .await?
                    .ok_or("missing remote_deleted session event")?;
                assert_eq!(msg.frame.method, "account.session.changed");
                assert_eq!(msg.frame.body["local_account_id"], phone_id);
                assert_eq!(msg.frame.body["state"], "remote_deleted");
                assert_eq!(msg.frame.body["reason"], "account_deleted");
                let closed = crate::client::native_test_support::watchdog::within(out_rx.recv())
                    .await?
                    .ok_or("missing terminal stream.lagged event")?;
                assert_eq!(closed.frame.method, "stream.lagged");
                assert_eq!(closed.frame.body["terminal"], true);
                assert_eq!(closed.frame.body["reason"], "app_locked");
                Ok::<_, Box<dyn std::error::Error>>(())
            })
            .await?;

        Ok(())
    })
}

#[tokio::test]
async fn desktop_l1_simulation_refuses_all_mobile_only_methods_and_reports_unavailable_probes()
-> TestResult {
    let temp = ramflux_test_support::TestPath::new()?;
    let root = temp.child("desktop-l1");
    std::fs::create_dir_all(&root)?;
    let vault = Arc::new(MemoryPrimaryVault::default());

    // First create one account in mobile mode so we can also test account.list / account.status
    // / account.delete / account.recover.begin under Desktop L1 simulation on an existing root.
    let account_id = {
        let socket = root.join("setup.sock");
        let mut cfg = LocalBusConfig::new(&socket, &root);
        cfg.custody_vault = Some(vault.clone());
        let (stop_tx, stop_rx) = watch::channel(false);
        let flow = async {
            let _stop = DaemonStop(stop_tx.clone());
            let (id, _) =
                create_mobile_account_over_bus(&socket, "Desktop Check", VALID_PIN).await?;
            Ok::<_, Box<dyn std::error::Error>>(id)
        };
        let (d, f) = tokio::join!(crate::serve_local_bus_until(cfg, stop_rx), flow);
        d?;
        f?
    };

    let socket = root.join("desktop.sock");
    let mut cfg = LocalBusConfig::new(&socket, &root);
    cfg.custody_vault = Some(vault);
    cfg.simulate_desktop_l1 = true;

    let (stop_tx, stop_rx) = watch::channel(false);
    let flow = async {
        let _stop = DaemonStop(stop_tx.clone());
        let mut bus = wait_for_bus(&socket).await?;

        let list = bus.request(None, "account", "account.list", serde_json::json!({})).await?;
        let detail = &list["account_details"][0];
        assert_eq!(detail["local_device_is_primary"], false);
        assert_eq!(detail["can_delete_account"], false);
        assert_eq!(detail["account_delete_mode"], "unavailable");
        assert_eq!(detail["account_delete_unavailable_reason"], "mobile_client_required");

        let status = bus
            .request(Some(account_id.clone()), "account", "account.status", serde_json::json!({}))
            .await?;
        assert_eq!(status["local_device_is_primary"], false);
        assert_eq!(status["can_delete_account"], false);
        assert_eq!(status["account_delete_mode"], "unavailable");
        assert_eq!(status["account_delete_unavailable_reason"], "mobile_client_required");

        for (acct, api, method, body) in [
            (
                Some(account_id.clone()),
                "account",
                "account.delete",
                serde_json::json!({ "confirmation": account_id }),
            ),
            (
                None,
                "account",
                "account.delete_with_recovery",
                serde_json::json!({ "home_node_id": "node" }),
            ),
            (None, "account", "account.restore.install", serde_json::json!({})),
            (
                Some("new-transfer-dest".into()),
                "device",
                "device.transfer.join",
                serde_json::json!({}),
            ),
            (
                Some("new-transfer-dest".into()),
                "device",
                "device.transfer.prepare",
                serde_json::json!({ "operation_id": "op_1" }),
            ),
        ] {
            let resp = bus
                .request_frame_response(LocalBusFrame::request(
                    format!("desk-{method}"),
                    acct,
                    api,
                    method,
                    body,
                ))
                .await?;
            assert_eq!(resp.kind, crate::LocalBusFrameKind::Error, "{method}");
            let err = resp.error.ok_or("missing error")?;
            assert_eq!(err.code, "PermissionDenied", "{method}");
            assert_eq!(err.reason_code.as_deref(), Some("mobile_client_required"), "{method}");
        }

        let mut create_ceremony = LocalBusCreationClient::connect(&socket).await?;
        let create_err = create_ceremony
            .begin("Desktop Human", PrincipalKind::Human)
            .await
            .expect_err("Desktop account.create.begin must refuse");
        match create_err {
            SdkError::LocalBusRefused { code, body, .. } => {
                assert_eq!(code, "PermissionDenied");
                assert_eq!(body["reason_code"], "mobile_client_required");
            }
            other => return Err(format!("unexpected ceremony error: {other:?}").into()),
        }

        let mut recover_ceremony = crate::LocalBusRecoveryClient::connect(&socket).await?;
        let recover_err = recover_ceremony
            .begin(&account_id)
            .await
            .expect_err("Desktop account.recover.begin must refuse");
        match recover_err {
            SdkError::LocalBusRefused { code, body, .. } => {
                assert_eq!(code, "PermissionDenied");
                assert_eq!(body["reason_code"], "mobile_client_required");
            }
            other => return Err(format!("unexpected recovery error: {other:?}").into()),
        }

        assert!(crate::custody::account_exists(&root, &account_id)?);
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    let (d, f) = tokio::join!(crate::serve_local_bus_until(cfg, stop_rx), flow);
    d?;
    f?;
    Ok(())
}

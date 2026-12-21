// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use super::actor::AccountInitializer;
use super::supervisor::Supervisor;
use crate::platform::listener::BusListener;
use crate::prelude::*;
use ramflux_transport::{GatewaySessionFrameSink, GatewaySessionFrameSource, TransportError};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

/// Hang guard for real-time waits in tests. It is far above any loaded-host latency; the
/// assertions themselves are causal (events, barriers, paused time), never a latency bound.
const HANG: Duration = Duration::from_secs(30);
use tokio::sync::oneshot;

type GatewaySessionFrameFuture<'a, T> =
    std::pin::Pin<Box<dyn Future<Output = Result<T, TransportError>> + Send + 'a>>;

struct Gateway {
    last: Option<GatewayClientFrame>,
    pending_cursor: Option<GatewayCursor>,
    blocked: Option<GatewayBlock>,
    cancelled: Arc<AtomicBool>,
    submits: Arc<AtomicUsize>,
    cancelled_notice: Option<oneshot::Sender<()>>,
}
struct Cancelled {
    flag: Arc<AtomicBool>,
    notice: Option<oneshot::Sender<()>>,
}
struct GatewayBlock {
    entered: oneshot::Sender<()>,
    submit_envelope: Option<String>,
    relay_token: bool,
}
impl Drop for Cancelled {
    fn drop(&mut self) {
        self.flag.store(true, Ordering::SeqCst);
        if let Some(notice) = self.notice.take() {
            let _ = notice.send(());
        }
    }
}
impl GatewaySessionFrameSink for Gateway {
    fn send_frame<'a>(&'a mut self, frame: &'a [u8]) -> GatewaySessionFrameFuture<'a, ()> {
        Box::pin(async move {
            let decoded = serde_json::from_slice(frame)
                .map_err(|error| TransportError::Quic(error.to_string()))?;
            if matches!(decoded, GatewayClientFrame::Submit { .. }) {
                self.submits.fetch_add(1, Ordering::SeqCst);
            }
            self.last = Some(decoded);
            Ok(())
        })
    }
    fn finish(&mut self) -> Result<(), TransportError> {
        Ok(())
    }
}
impl GatewaySessionFrameSource for Gateway {
    fn recv_idle_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        // This request/reply fixture has no unsolicited frames. Idle silence must
        // not manufacture a Nack or consume a request-specific hold barrier.
        Box::pin(std::future::pending())
    }

    fn recv_frame(&mut self) -> GatewaySessionFrameFuture<'_, Vec<u8>> {
        Box::pin(async move {
            let block = self
                .blocked
                .as_ref()
                .and_then(|block| block.submit_envelope.as_deref())
                .is_none_or(|id| {
                    matches!(&self.last, Some(GatewayClientFrame::Submit { submit }) if submit.envelope.envelope_id == id)
                });
            let block = block
                && self.blocked.as_ref().is_none_or(|block| {
                    !block.relay_token
                        || matches!(self.last, Some(GatewayClientFrame::RelayTokenV3Issue { .. }))
                });
            if block && let Some(blocked) = self.blocked.take() {
                let _guard = Cancelled {
                    flag: Arc::clone(&self.cancelled),
                    notice: self.cancelled_notice.take(),
                };
                let _ = blocked.entered.send(());
                return std::future::pending().await;
            }
            if let Some(cursor) = self.pending_cursor.take() {
                return serde_json::to_vec(&GatewayServerFrame::Cursor { cursor: Some(cursor) })
                    .map_err(|error| TransportError::Quic(error.to_string()));
            }
            let response = match self.last.take() {
                Some(GatewayClientFrame::Heartbeat { now }) => {
                    GatewayServerFrame::Heartbeat { now }
                }
                Some(GatewayClientFrame::Resume { .. }) => {
                    GatewayServerFrame::Resume { entries: Vec::new() }
                }
                Some(GatewayClientFrame::Ack { ack }) => {
                    let cursor = GatewayCursor {
                        target_delivery_id: "target".into(),
                        inbox_seq: 1,
                        last_envelope_id: Some(ack.envelope_id.clone()),
                        acked_envelope_ids: vec![ack.envelope_id],
                        nacked_envelope_ids: BTreeMap::new(),
                    };
                    self.pending_cursor = Some(cursor.clone());
                    GatewayServerFrame::Ack { cursor }
                }
                Some(GatewayClientFrame::Submit { submit }) => GatewayServerFrame::Deliver {
                    entry: GatewayInboxEntry {
                        forwarded: false,
                        inbox_seq: 1,
                        target_delivery_id: "target".to_owned(),
                        envelope: submit.envelope,
                    },
                },
                None => return std::future::pending().await,
                _ => {
                    GatewayServerFrame::Nack { reason: "unexpected test gateway frame".to_owned() }
                }
            };
            serde_json::to_vec(&response).map_err(|error| TransportError::Quic(error.to_string()))
        })
    }
}

pub(crate) fn root(_name: &str) -> ramflux_test_support::TestPath {
    ramflux_test_support::TestPath::new().expect("test: allocate actor directory").child("a")
}
pub(crate) fn account(
    root: &Path,
    id: &str,
    blocked: Option<oneshot::Sender<()>>,
    cancelled: Arc<AtomicBool>,
) -> Result<LocalBusAccountState, SdkError> {
    account_with_setup(
        root,
        id,
        blocked,
        cancelled,
        Arc::new(AtomicUsize::new(0)),
        AccountSetup::default(),
    )
}
fn account_with_counter(
    root: &Path,
    id: &str,
    blocked: Option<oneshot::Sender<()>>,
    cancelled: Arc<AtomicBool>,
    submits: Arc<AtomicUsize>,
    index: Option<AccountIndex>,
) -> Result<LocalBusAccountState, SdkError> {
    account_with_setup(
        root,
        id,
        blocked,
        cancelled,
        submits,
        AccountSetup { index, ..AccountSetup::default() },
    )
}
#[derive(Default)]
struct AccountSetup {
    index: Option<AccountIndex>,
    blocked_submit_envelope: Option<String>,
    blocked_relay_token: bool,
    cancelled_notice: Option<oneshot::Sender<()>>,
}
fn account_with_setup(
    root: &Path,
    id: &str,
    blocked: Option<oneshot::Sender<()>>,
    cancelled: Arc<AtomicBool>,
    submits: Arc<AtomicUsize>,
    setup: AccountSetup,
) -> Result<LocalBusAccountState, SdkError> {
    let mut client = RamfluxClient::new();
    client.account_index = setup.index;
    let root_seed = ramflux_crypto::blake3_256("ramflux.test.account.root.v1", id.as_bytes());
    let identity = client.create_identity_root(id, root_seed);
    let commitment =
        ramflux_crypto::identity_root_commitment(&identity.signing_key.verifying_key());
    client.create_device_branch(id, &format!("device-{id}"), 1, [0x62; 32]);
    client.open_account_index(root)?;
    if matches!(client.account_index()?.account(id), Err(StorageError::AccountNotFound(_))) {
        client.create_account(id, &commitment)?;
    }
    client.unlock_account(id, b"actor-test-secret")?;
    client.account_db()?.establish_friend_link("friend", id, "alice")?;
    let endpoint = GatewayQuicEndpointConfig {
        bind_addr: "127.0.0.1:0"
            .parse()
            .map_err(|error| SdkError::LocalBus(format!("test addr: {error}")))?,
        gateway_addr: "127.0.0.1:1"
            .parse()
            .map_err(|error| SdkError::LocalBus(format!("test addr: {error}")))?,
        server_name: "test-gateway".to_owned(),
        ca_cert: root.join("ca.pem"),
        principal_id: id.to_owned(),
        device_id: format!("device-{id}"),
        target_delivery_id: "target".to_owned(),
        prekey_http_url: None,
    };
    let config = GatewaySessionConfig::quic(endpoint).with_account_identity(&client)?;
    let engine = GatewaySessionEngine::with_test_transport(
        config,
        Box::new(Gateway {
            last: None,
            pending_cursor: None,
            blocked: blocked.map(|entered| GatewayBlock {
                entered,
                submit_envelope: setup.blocked_submit_envelope,
                relay_token: setup.blocked_relay_token,
            }),
            cancelled,
            submits,
            cancelled_notice: setup.cancelled_notice,
        }),
    );
    Ok(LocalBusAccountState::new(client, engine, commitment))
}

/// Install a real native account beside the fixture's device branch.
///
/// `account` stays rootless so the missing-root pin still refuses. The ceremony uses its own
/// directory because the fixture index already reserved this account id. Call this only after
/// any step that must sign with that branch, and only on a fixture that opens a live gateway.
pub(crate) fn graft_explicit_native_root(
    client: &mut RamfluxClient,
    account_id: &str,
) -> Result<(), SdkError> {
    if client.born_v3_account.is_some() {
        return Ok(());
    }
    let parent = client
        .account_index
        .as_ref()
        .ok_or(SdkError::CustodySetupInvalid)?
        .root()
        .join("explicit-native-root");
    std::fs::create_dir_all(&parent).map_err(|error| SdkError::LocalBus(error.to_string()))?;
    let device =
        client.device_branch.as_ref().ok_or(SdkError::IdentityRootMissing)?.device_id.clone();
    let now = crate::custody::network_now()?;
    let account = crate::custody::tests::create_with_device(
        &parent,
        account_id,
        &device,
        &crate::custody::tests::TestVault::default(),
        now,
    )
    .map_err(|error| SdkError::LocalBus(error.to_string()))?;
    client.born_v3_account = Some(Box::new(account));
    Ok(())
}

/// Make `account.status` able to read the grafted account from the fixture index.
///
/// Status reloads `custody_accounts/<id>` and checks the index anchor. The ceremony cannot
/// reserve an id the fixture already owns, so this copies the live authority and points the
/// existing row at that anchor.
pub(crate) fn publish_grafted_authority_for_status(
    client: &mut RamfluxClient,
    account_id: &str,
) -> Result<(), SdkError> {
    let index_root =
        client.account_index.as_ref().ok_or(SdkError::CustodySetupInvalid)?.root().to_path_buf();
    let side = index_root.join("explicit-native-root");
    let account = client.born_v3_account.as_mut().ok_or(SdkError::IdentityRootMissing)?;
    account.mark_live_for_test(&side).map_err(|error| SdkError::LocalBus(error.to_string()))?;
    let anchor = account.record().body.account_anchor.clone();
    let source = side.join("custody_accounts").join(account_id).join("authority.json");
    let destination = index_root.join("custody_accounts").join(account_id);
    std::fs::create_dir_all(&destination).map_err(|error| SdkError::LocalBus(error.to_string()))?;
    std::fs::copy(source, destination.join("authority.json"))
        .map_err(|error| SdkError::LocalBus(error.to_string()))?;
    client.create_account(account_id, &anchor)?;
    Ok(())
}

fn scripted_engine(
    config: GatewaySessionConfig,
    blocked: Option<oneshot::Sender<()>>,
    cancelled: Arc<AtomicBool>,
) -> GatewaySessionEngine {
    GatewaySessionEngine::with_test_transport(
        config,
        Box::new(Gateway {
            last: None,
            pending_cursor: None,
            blocked: blocked.map(|entered| GatewayBlock {
                entered,
                submit_envelope: None,
                relay_token: false,
            }),
            cancelled,
            submits: Arc::new(AtomicUsize::new(0)),
            cancelled_notice: None,
        }),
    )
}

pub(crate) struct BornAccount {
    pub state: LocalBusAccountState,
    pub manifest: crate::prekey::SdkDeviceManifestResponse,
}

pub(crate) async fn born_account(
    root: &Path,
    account_id: &str,
    principal_id: &str,
    device_id: &str,
    passphrase: &[u8],
    target_delivery_id: &str,
) -> Result<BornAccount, SdkError> {
    std::fs::create_dir_all(root)?;
    let vault = Arc::new(crate::custody::tests::TestVault::default());
    let now = crate::custody::network_now()?;
    let mut input = crate::custody::tests::input(account_id);
    input.principal_id = principal_id.into();
    input.device_id = device_id.into();
    let mut ceremony = crate::custody::CreationCeremony::begin(root, input, now)?;
    let phrase = ceremony.show_once()?;
    let positions = ceremony.hidden_challenge()?;
    let created = ceremony.confirm(
        &crate::custody::tests::words(&phrase, positions)
            .map_err(|error| SdkError::LocalBus(error.to_string()))?,
        vault.as_ref(),
        now,
    )?;
    let anchor = created.record().body.account_anchor.clone();
    let mut client = RamfluxClient::new();
    client.open_account_index(root)?;
    client.seal_new_account_data(account_id, &anchor, passphrase)?;
    client.unlock_account(account_id, passphrase)?;
    client.initialize_born_v3_branch(device_id, vault.clone()).await?;
    let manifest = native_manifest(&client, device_id)?;
    client.persist_observed_identity_directory_now(&manifest)?;
    mark_account_live(&mut client, root, account_id)?;
    let branch = client.device_branch.clone().ok_or(SdkError::CustodySetupInvalid)?;
    let identity = client.owned_device_identity()?;
    let endpoint = GatewayQuicEndpointConfig {
        bind_addr: "127.0.0.1:0"
            .parse()
            .map_err(|error| SdkError::LocalBus(format!("test addr: {error}")))?,
        gateway_addr: "127.0.0.1:1"
            .parse()
            .map_err(|error| SdkError::LocalBus(format!("test addr: {error}")))?,
        server_name: "test-gateway".to_owned(),
        ca_cert: root.join("ca.pem"),
        principal_id: principal_id.to_owned(),
        device_id: device_id.to_owned(),
        target_delivery_id: target_delivery_id.to_owned(),
        prekey_http_url: None,
    };
    let mut config = GatewaySessionConfig::quic(endpoint);
    config.device_epoch = branch.device_epoch;
    config.device_branch = Some(Arc::new(branch));
    config.source_identity = Some(identity);
    let engine = scripted_engine(config, None, Arc::new(AtomicBool::new(false)));
    let state = LocalBusAccountState::new(client, engine, manifest.principal_commitment.clone());
    Ok(BornAccount { state, manifest })
}

fn mark_account_live(client: &mut RamfluxClient, root: &Path, id: &str) -> Result<(), SdkError> {
    let now = crate::custody::network_now()?;
    crate::custody::tests::mark_live(root, id, now)
        .map_err(|error| SdkError::LocalBus(error.to_string()))?;
    client.born_v3_account = Some(Box::new(crate::custody::load_account(root, id, now)?));
    Ok(())
}

/// Persist a native account protected by the actor-test passphrase, for restart and unlock tests.
pub(crate) async fn persisted_native(root: &Path, id: &str) -> Result<(), SdkError> {
    drop(
        born_account(root, id, id, &format!("device-{id}"), b"actor-test-secret", "target").await?,
    );
    Ok(())
}

/// Reopen an account made by `persisted_native` as a live, disconnected actor state.
pub(crate) fn native_state(
    root: &Path,
    id: &str,
    index: AccountIndex,
) -> Result<LocalBusAccountState, SdkError> {
    let mut client = RamfluxClient::new();
    client.account_index = Some(index);
    client.open_account_index(root)?;
    client.unlock_account(id, b"actor-test-secret")?;
    let native = client.born_v3_account.as_ref().ok_or(SdkError::CustodySetupInvalid)?;
    let anchor = native.record().body.account_anchor.clone();
    let endpoint = GatewayQuicEndpointConfig {
        bind_addr: "127.0.0.1:0".parse().map_err(|_| SdkError::CustodySetupInvalid)?,
        gateway_addr: "127.0.0.1:1".parse().map_err(|_| SdkError::CustodySetupInvalid)?,
        server_name: "localhost".into(),
        ca_cert: root.join("ca.pem"),
        principal_id: native.record().body.principal_id.clone(),
        device_id: format!("device-{id}"),
        target_delivery_id: client.owned_device_identity()?.storage_key().into(),
        prekey_http_url: None,
    };
    let gateway = GatewaySessionConfig::auto(endpoint).with_born_v3_account(native);
    Ok(LocalBusAccountState::disconnected(client, gateway, anchor))
}

pub(crate) fn native_initializer(root: &Path, id: &str) -> AccountInitializer {
    let root = root.to_path_buf();
    let id = id.to_owned();
    Box::new(move |index| native_state(&root, &id, index))
}

fn native_manifest(
    client: &RamfluxClient,
    device_id: &str,
) -> Result<crate::prekey::SdkDeviceManifestResponse, SdkError> {
    let account = client.born_v3_account.as_ref().ok_or(SdkError::CustodySetupInvalid)?;
    let identity = client.owned_device_identity()?;
    let bundle = client.load_x3dh_private_state(&identity)?.bundle;
    let epoch = account
        .record()
        .body
        .devices
        .iter()
        .find(|device| device.device_id == device_id)
        .map(|device| device.device_epoch)
        .ok_or(SdkError::CustodySetupInvalid)?;
    let anchor = account.record().body.account_anchor.clone();
    crate::prekey::SdkDeviceManifestResponse::from_native(
        ramflux_protocol::custody::CustodyManifest {
            publication: account.publication(),
            custodian_publication: account.custodian_publication(
                client.account_index()?.root(),
                crate::custody::network_now()?,
            )?,
            devices: vec![ramflux_protocol::custody::CustodyManifestDevice {
                device_ref: ramflux_protocol::custody::DeviceRef {
                    account_anchor: anchor,
                    device_id: device_id.into(),
                    device_epoch: epoch,
                },
                target_delivery_id: identity.storage_key().into(),
                prekey_bundle: serde_json::to_value(bundle)?,
                message_layer: None,
            }],
        },
    )
}

pub(crate) fn born_directory_initializer(
    id: String,
    passphrase: &'static [u8],
    branch: ramflux_crypto::DeviceBranch,
    commitment: String,
    blocked: Option<oneshot::Sender<()>>,
    cancelled: Arc<AtomicBool>,
) -> AccountInitializer {
    let root_device = branch.device_id.clone();
    Box::new(move |index| {
        let mut client = RamfluxClient::new();
        client.open_account_index(index.root())?;
        client.unlock_account(&id, passphrase)?;
        client.device_branch = Some(branch.clone());
        client
            .active_account_db
            .as_mut()
            .ok_or(SdkError::AccountDbNotUnlocked)?
            .set_device_signer(branch.clone());
        let identity = client.owned_device_identity()?;
        let endpoint = GatewayQuicEndpointConfig {
            bind_addr: "127.0.0.1:0"
                .parse()
                .map_err(|error| SdkError::LocalBus(format!("test addr: {error}")))?,
            gateway_addr: "127.0.0.1:1"
                .parse()
                .map_err(|error| SdkError::LocalBus(format!("test addr: {error}")))?,
            server_name: "test-gateway".to_owned(),
            ca_cert: index.root().join("ca.pem"),
            principal_id: id,
            device_id: root_device,
            target_delivery_id: "target".to_owned(),
            prekey_http_url: None,
        };
        let mut config = GatewaySessionConfig::quic(endpoint);
        config.device_epoch = branch.device_epoch;
        config.device_branch = Some(Arc::new(branch));
        config.source_identity = Some(identity);
        let engine = scripted_engine(config, blocked, cancelled);
        Ok(LocalBusAccountState::new(client, engine, commitment))
    })
}

pub(super) fn actor_account(
    root: &Path,
    id: &str,
    blocked: Option<oneshot::Sender<()>>,
    cancelled: Arc<AtomicBool>,
) -> AccountInitializer {
    actor_account_with_counter(root, id, blocked, cancelled, Arc::new(AtomicUsize::new(0)))
}
fn actor_account_with_counter(
    root: &Path,
    id: &str,
    blocked: Option<oneshot::Sender<()>>,
    cancelled: Arc<AtomicBool>,
    submits: Arc<AtomicUsize>,
) -> AccountInitializer {
    let root = root.to_path_buf();
    let id = id.to_owned();
    Box::new(move |index| {
        account_with_setup(
            &root,
            &id,
            blocked,
            cancelled,
            submits,
            AccountSetup { index: Some(index), ..AccountSetup::default() },
        )
    })
}
fn supervisor(
    root: &Path,
    accounts: BTreeMap<String, AccountInitializer>,
) -> Result<Rc<Supervisor>, SdkError> {
    Supervisor::from_initializers(
        &LocalBusConfig::new(root.join("bus.sock"), root),
        accounts.into_iter().collect(),
        None,
    )
}
fn request(id: &str, account: &str, method: &str, body: serde_json::Value) -> LocalBusFrame {
    LocalBusFrame::request(id, Some(account.to_owned()), "test", method, body)
}
async fn client(
    supervisor: Rc<Supervisor>,
    id: u64,
) -> Result<(LocalBusClient, tokio::task::JoinHandle<Result<(), SdkError>>), SdkError> {
    let path = root("socket");
    std::fs::create_dir_all(&path)?;
    let socket = path.join("bus.sock");
    #[cfg(unix)]
    let listener = UnixListener::bind(&socket)
        .map_err(|error| failure(&format!("test socket bind {}: {error}", socket.display())))?;
    #[cfg(windows)]
    let listener = crate::platform::listener::bind(&socket)?;
    let client = LocalBusClient::connect(&socket).await?;
    #[cfg(unix)]
    let (stream, _) = listener.accept().await?;
    #[cfg(windows)]
    let stream = listener.accept().await?;
    let task = tokio::task::spawn_local(super::connection::handle(stream, supervisor, id));
    std::fs::remove_file(socket)?;
    std::fs::remove_dir(path)?;
    Ok((client, task))
}

#[tokio::test(flavor = "current_thread")]
async fn slow_gateway_does_not_block_other_account_send_or_socket_reads() -> Result<(), SdkError> {
    // This is a deadlock watchdog, not a latency assertion for account startup or fsync.
    tokio::time::timeout(
        Duration::from_secs(60),
        Box::pin(LocalSet::new().run_until(Box::pin(async {
            let pair = native_actor::pair()
                .await
                .map_err(|error| failure(&format!("native pair: {error}")))?;
            let conversation =
                pair.conversation().map_err(|error| failure(&format!("conversation: {error}")))?;
            let (entered, blocked) = oneshot::channel();
            let (cancelled_notice, cancellation) = oneshot::channel();
            let cancelled = Arc::new(AtomicBool::new(false));
            let stalled = native_actor::gateway(
                Some(native_actor::stall(entered, "slow-envelope")),
                Arc::clone(&cancelled),
                Arc::default(),
                Some(cancelled_notice),
            );
            let quiet =
                native_actor::gateway(None, Arc::new(AtomicBool::new(false)), Arc::default(), None);
            let alice = pair.alice.initializer(&pair.data_root, &pair.bob.manifest, stalled);
            let bob = pair.bob.initializer(&pair.data_root, &pair.alice.manifest, quiet);
            let root = pair.data_root.clone();
            let supervisor = supervisor(
                &root,
                BTreeMap::from([("alice".to_owned(), alice), ("bob".to_owned(), bob)]),
            )?;
            let (one, server_one) = client(Rc::clone(&supervisor), 1).await?;
            let (two, server_two) = client(Rc::clone(&supervisor), 2).await?;
            let (alice, bob) = (&pair.alice, &pair.bob);
            // Warm the sending accounts before timing isolation from Alice's blocked gateway.
            // The checked send below keeps its original 500 ms deadline and unique response id.
            let warm = ("warm-message", "warm-envelope");
            let warm_alice = ("warm-alice-message", "warm-alice-envelope");
            two.request_frame(bob.submit_request(alice, &conversation, "warm-send", warm, b"warm"))
                .await?;
            one.request_frame(alice.submit_request(
                bob,
                &conversation,
                "warm-alice",
                warm_alice,
                b"warm",
            ))
            .await?;
            // Background receive polls cannot consume this foreground submit's blocking signal.
            let slow_client = one.clone();
            let slow_frame = alice.submit_request(
                bob,
                &conversation,
                "slow",
                ("slow-message", "slow-envelope"),
                b"opaque",
            );
            let slow =
                tokio::task::spawn_local(
                    async move { slow_client.request_frame(slow_frame).await },
                );
            blocked.await.map_err(|_| failure("gateway dropped before entering its stall"))?;
            assert!(!slow.is_finished());
            assert!(!cancelled.load(Ordering::SeqCst));
            let sent = two
                .request_frame(bob.submit_request(
                    alice,
                    &conversation,
                    "send",
                    ("message", "envelope"),
                    b"opaque",
                ))
                .await?;
            assert_eq!(sent["envelope"]["envelope_id"], "envelope");
            let read = one
                .request_frame(request(
                    "read",
                    "alice",
                    "message.read",
                    serde_json::json!({"conversation_id":conversation}),
                ))
                .await?;
            assert!(read["messages"].is_array());
            let other_read = two
                .request_frame(request("list", "bob", "conversation.list", serde_json::json!({})))
                .await?;
            assert_eq!(other_read["conversations"].as_array().map(Vec::len), Some(1));
            // A completed receive or network timeout must not turn serialization into a false pass.
            assert!(
                !slow.is_finished(),
                "the other account and both reads must finish during Alice's stall"
            );
            assert!(!cancelled.load(Ordering::SeqCst), "Alice's gateway must still be stalled");
            slow.abort();
            let _ = slow.await;
            drop(one);
            drop(two);
            let _ = server_one.await;
            let _ = server_two.await;
            cancellation.await.map_err(|_| failure("gateway call not cancelled on disconnect"))?;
            assert!(cancelled.load(Ordering::SeqCst));
            supervisor.shutdown().await?;
            drop(supervisor);
            Ok(())
        }))),
    )
    .await
    .map_err(|_| failure("cross-account progress or cancellation deadlocked"))?
}

fn failure(message: &str) -> SdkError {
    SdkError::LocalBus(message.to_owned())
}

// Hold only this upload's v3 token request; background gateway traffic must keep flowing.
fn actor_account_with_blocked_upload(
    root: &Path,
    entered: oneshot::Sender<()>,
    cancelled: Arc<AtomicBool>,
) -> AccountInitializer {
    let account_root = root.to_path_buf();
    let cancelled_network = cancelled;
    Box::new(move |index| {
        let mut account = account_with_setup(
            &account_root,
            "alice",
            Some(entered),
            cancelled_network,
            Arc::default(),
            AccountSetup {
                index: Some(index),
                blocked_relay_token: true,
                ..AccountSetup::default()
            },
        )?;
        graft_explicit_native_root(&mut account.client, "alice")?;
        account.client.node_relay_options = Some(RelayTransferOptions {
            relay_endpoint: "https://relay.invalid".into(),

            interrupt_after_chunks: None,
            relay_quic_peer_addr: None,
            relay_quic_server_name: None,
            relay_quic_ca_cert: None,
            relay_owner_home_node_id: Some("home".into()),
            relay_owner_principal_id: Some("alice".into()),
            relay_audience_node_id: Some("relay".into()),
        });
        Ok(account)
    })
}

#[tokio::test(flavor = "current_thread")]
async fn object_upload_keeps_same_account_reads_live_and_disconnect_cancels_network()
-> Result<(), SdkError> {
    LocalSet::new().run_until(async {
        let root = root("object");
        let (entered, blocked) = oneshot::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let account = actor_account_with_blocked_upload(&root, entered, Arc::clone(&cancelled));
        let supervisor = supervisor(&root, BTreeMap::from([("alice".to_owned(), account)]))?;
        let (one, server) = client(Rc::clone(&supervisor), 1).await?;
        let upload_client = one.clone();
        let upload = tokio::task::spawn_local(async move {
            upload_client.request_frame(request("upload", "alice", "object.put", serde_json::json!({
                "object_id":"object", "operation_id":"upload-operation", "plaintext_base64":ramflux_protocol::encode_base64url(b"object contents"),
                "chunk_size":4096, "relay_endpoint":"https://relay.invalid"
            }))).await
        });
        tokio::time::timeout(Duration::from_secs(2), blocked).await.map_err(|_| failure("upload did not reach gateway"))?.map_err(|_| failure("upload gateway closed"))?;
        for (id, method, body) in [
            ("messages", "message.read", serde_json::json!({"conversation_id":"conversation"})),
            ("conversations", "conversation.list", serde_json::json!({})),
        ] {
            tokio::time::timeout(Duration::from_millis(500), one.request_frame(request(id, "alice", method, body))).await.map_err(|_| failure("upload blocked read"))??;
        }
        drop(one);
        // The upload clone keeps the socket alive until the caller cancels it too.
        upload.abort();
        let _ = upload.await;
        let _ = server.await;
        tokio::time::timeout(Duration::from_millis(500), async {
            while !cancelled.load(Ordering::SeqCst) { tokio::task::yield_now().await; }
        }).await.map_err(|_| failure("upload network was not cancelled"))?;
        supervisor.shutdown().await?;
        drop(supervisor);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }).await
}

#[tokio::test(flavor = "current_thread")]
async fn mutation_key_applies_once_and_survives_account_actor_restart() -> Result<(), SdkError> {
    Box::pin(LocalSet::new().run_until(Box::pin(async {
        let pair = native_actor::pair()
            .await
            .map_err(|error| failure(&format!("native pair: {error}")))?;
        let conversation =
            pair.conversation().map_err(|error| failure(&format!("conversation: {error}")))?;
        let root = pair.data_root.clone();
        let submits = Arc::new(AtomicUsize::new(0));
        let now = now_unix_timestamp();
        let body = pair.bob.submit_body(
            &pair.alice,
            &conversation,
            ("message", "envelope"),
            b"opaque",
            now,
        );
        let mut expected = None;
        for round in 0..2 {
            let bob = pair.bob.initializer(
                &root,
                &pair.alice.manifest,
                native_actor::gateway(
                    None,
                    Arc::new(AtomicBool::new(false)),
                    Arc::clone(&submits),
                    None,
                ),
            );
            let supervisor = supervisor(&root, BTreeMap::from([("bob".to_owned(), bob)]))?;
            let (client, server) = client(Rc::clone(&supervisor), 1).await?;
            for retry in 0..2 {
                let mut frame = request(
                    &format!("send-{round}-{retry}"),
                    "bob",
                    "message.submit",
                    body.clone(),
                );
                frame.operation_id = Some("send-operation".to_owned());
                let result = client.request_frame(frame).await?;
                if let Some(expected) = &expected {
                    assert_eq!(&result, expected);
                } else {
                    expected = Some(result);
                }
            }
            let mut conflict = request(
                "conflict",
                "bob",
                "message.submit",
                serde_json::json!({"different":"intent"}),
            );
            conflict.operation_id = Some("send-operation".to_owned());
            assert!(client.request_frame(conflict).await.is_err());
            let messages = client
                .request_frame(request(
                    "messages",
                    "bob",
                    "message.read",
                    serde_json::json!({"conversation_id":conversation}),
                ))
                .await?;
            assert_eq!(messages["messages"].as_array().map(Vec::len), Some(1));
            drop(client);
            let _ = server.await;
            supervisor.shutdown().await?;
        }
        assert_eq!(submits.load(Ordering::SeqCst), 1);
        Ok(())
    })))
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn lock_waits_for_writer_and_readers_to_stop_and_unlock_starts_new_actor()
-> Result<(), SdkError> {
    LocalSet::new()
        .run_until(async {
            let root = root("lifecycle");
            persisted_native(&root, "alice").await?;
            let account = native_initializer(&root, "alice");
            let supervisor = supervisor(&root, BTreeMap::from([("alice".to_owned(), account)]))?;
            let (client, server) = client(Rc::clone(&supervisor), 1).await?;
            let old = supervisor.account_actor("alice").ok_or_else(|| failure("missing actor"))?;
            let locked = client
                .request_frame(request("lock", "alice", "account.lock", serde_json::json!({})))
                .await?;
            assert_eq!(locked["locked"], true);
            assert!(old.has_stopped(), "lock ACK follows the actor/DB-thread teardown");
            assert!(!old.is_open());
            assert!(
                client
                    .request_frame(request(
                        "locked-read",
                        "alice",
                        "conversation.list",
                        serde_json::json!({})
                    ))
                    .await
                    .is_err()
            );
            let unlocked = client
                .request_frame(request(
                    "unlock",
                    "alice",
                    "account.unlock",
                    serde_json::json!({"passphrase":"actor-test-secret"}),
                ))
                .await?;
            assert_eq!(unlocked["account_id"], "alice");
            assert!(
                supervisor
                    .account_actor("alice")
                    .is_some_and(|actor| actor.is_open() && !actor.has_stopped())
            );
            client
                .request_frame(request("read", "alice", "conversation.list", serde_json::json!({})))
                .await?;
            drop(client);
            let _ = server.await;
            supervisor.shutdown().await?;
            drop(supervisor);
            std::fs::remove_dir_all(root)?;
            Ok(())
        })
        .await
}

#[tokio::test(flavor = "current_thread")]
async fn expired_or_queued_deadlines_do_not_apply_mutations() -> Result<(), SdkError> {
    LocalSet::new().run_until(async {
        let root = root("deadline");
        let (entered, blocked) = oneshot::channel();
        let account = actor_account(&root, "alice", Some(entered), Arc::new(AtomicBool::new(false)));
        let supervisor = supervisor(&root, BTreeMap::from([("alice".to_owned(), account)]))?;
        let (client, server) = client(Rc::clone(&supervisor), 1).await?;
        let mut expired = request("expired", "alice", "contact.add", serde_json::json!({"link_id":"expired", "requester_id":"alice", "target_id":"target"}));
        expired.deadline_ms = Some(1);
        assert!(client.request_frame(expired).await.is_err());
        let held = client.clone();
        let slow = tokio::task::spawn_local(async move { held.request_frame(request("hold", "alice", "message.receive", serde_json::json!({"limit":1}))).await });
        tokio::time::timeout(Duration::from_secs(2), blocked).await.map_err(|_| failure("gateway not entered"))?.map_err(|_| failure("gateway dropped"))?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |time| u64::try_from(time.as_millis()).unwrap_or(u64::MAX));
        let mut queued = request("queued", "alice", "contact.add", serde_json::json!({"link_id":"queued", "requester_id":"alice", "target_id":"target"}));
        queued.deadline_ms = Some(now.saturating_add(100));
        let rejected = client.request_frame(queued).await;
        assert!(rejected.is_err());
        slow.abort();
        let _ = slow.await;
        drop(client);
        let _ = server.await;
        supervisor.shutdown().await?;
        drop(supervisor);
        let index = AccountIndex::open(&root)?;
        // Reopen through the public SDK so the wrapped random account key is respected.
        let mut verifier = RamfluxClient::new();
        verifier.open_account_index(&root)?;
        verifier.unlock_account("alice", b"actor-test-secret")?;
        assert!(verifier.account_db()?.friend_link("expired").is_err());
        assert!(verifier.account_db()?.friend_link("queued").is_err());
        drop(index);
        drop(verifier);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }).await
}

#[tokio::test(flavor = "current_thread")]
async fn committed_unpublished_outbox_is_routed_when_account_starts() -> Result<(), SdkError> {
    LocalSet::new()
        .run_until(async {
            let root = root("outbox-replay");
            let initialize = actor_account(&root, "alice", None, Arc::new(AtomicBool::new(false)));
            let account: AccountInitializer = Box::new(move |index| {
                let account = initialize(index)?;
                account.client.append_event("before-publish", "test", b"durable domain change")?;
                Ok(account)
            });
            let supervisor = supervisor(&root, BTreeMap::from([("alice".to_owned(), account)]))?;
            let (mut client, server) = client(Rc::clone(&supervisor), 1).await?;
            client
                .request_frame(request(
                    "subscribe",
                    "alice",
                    "subscription.open",
                    serde_json::json!({"topics":["state.changed"]}),
                ))
                .await?;
            client
                .request_frame(request("read", "alice", "conversation.list", serde_json::json!({})))
                .await?;
            let mut found = false;
            let mut friend = false;
            let mut sequence = 0;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
            for _ in 0..2 {
                let event = tokio::time::timeout_at(
                    deadline.min(tokio::time::Instant::now() + Duration::from_secs(2)),
                    client.next_event(),
                )
                .await
                .map_err(|_| failure("outbox replay timed out"))??;
                assert_eq!(event.method, "state.changed");
                assert_eq!(event.account_id.as_deref(), Some("alice"));
                let next = event.body["sequence"].as_i64().ok_or_else(|| failure("sequence"))?;
                assert!(next > sequence);
                sequence = next;
                match event.body["table_name"].as_str() {
                    Some("friend_link_projection") => {
                        assert_eq!(event.body["keys"]["link_id"], "friend");
                        friend = true;
                    }
                    Some("local_event_log") => found = true,
                    _ => return Err(failure("unexpected startup outbox change")),
                }
            }
            assert!(found && friend);
            drop(client);
            let _ = server.await;
            supervisor.shutdown().await?;
            drop(supervisor);
            std::fs::remove_dir_all(root)?;
            Ok(())
        })
        .await
}

#[test]
fn evicted_object_cache_entries_reload_from_encrypted_db() -> Result<(), SdkError> {
    let root = root("object-cache");
    let mut account = account(&root, "alice", None, Arc::new(AtomicBool::new(false)))?;
    account.client.object_store.set_cache_capacity(2);
    for id in ["one", "two", "three", "four"] {
        account.client.put_encrypted_object(id, id.as_bytes())?;
    }
    assert_eq!(account.client.object_store.objects().len(), 2);
    assert!(account.client.object_store.cached_object("one").is_none());
    assert_eq!(account.client.decrypt_object("one")?, b"one");
    account.client.tombstone_object("one")?;
    assert!(account.client.decrypt_object("one").is_err());
    assert_eq!(account.client.persisted_objects()?.len(), 4);
    assert!(account.client.object_store.objects().len() <= 2);
    drop(account);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn pipelined_mutations_keep_mailbox_order_and_account_config_survives_restart()
-> Result<(), SdkError> {
    LocalSet::new()
        .run_until(async {
            let root = root("control-order");
            for round in 0..2 {
                let account_root = root.clone();
                let initialize: AccountInitializer = Box::new(move |index| {
                    let account = account_with_setup(
                        &account_root,
                        "alice",
                        None,
                        Arc::new(AtomicBool::new(false)),
                        Arc::new(AtomicUsize::new(0)),
                        AccountSetup { index: Some(index), ..AccountSetup::default() },
                    )?;
                    account.client.initialize_and_publish_prekey_bundle(
                        "alice",
                        "device-alice",
                        "target",
                        [0x62; 32],
                        None,
                    )?;
                    let authority =
                        crate::client::identity_authority::test_support::manifest(&account.client)?;
                    account.client.persist_identity_directory(&authority)?;
                    account.client.record_owned_proof_published(now_unix_timestamp())?;
                    Ok(account)
                });
                let supervisor =
                    supervisor(&root, BTreeMap::from([("alice".to_owned(), initialize)]))?;
                let (client, server) = client(Rc::clone(&supervisor), 1).await?;
                if round == 0 {
                    // Both writes use the mutation mailbox; the later value must persist.
                    let first = client.request_frame(request(
                        "first",
                        "alice",
                        "account.config.set",
                        serde_json::json!({"offline_retention_secs":3600}),
                    ));
                    let second = client.request_frame(request(
                        "second",
                        "alice",
                        "account.config.set",
                        serde_json::json!({"offline_retention_secs":7200}),
                    ));
                    let (first, second) = tokio::join!(first, second);
                    assert_eq!(first?["offline_retention_secs"], 3600);
                    assert_eq!(second?["offline_retention_secs"], 7200);
                }
                let restored = client
                    .request_frame(request(
                        "current",
                        "alice",
                        "account.config.get",
                        serde_json::json!({}),
                    ))
                    .await?;
                assert_eq!(restored["offline_retention_secs"], 7200);
                drop(client);
                let _ = server.await;
                supervisor.shutdown().await?;
            }
            std::fs::remove_dir_all(root)?;
            Ok(())
        })
        .await
}

#[cfg(unix)]
#[tokio::test]
async fn client_rejects_wrong_response_kinds_and_fails_later_requests_without_hanging()
-> Result<(), SdkError> {
    let root = root("client-protocol");
    std::fs::create_dir_all(&root)?;
    let socket = root.join("bus.sock");
    let listener = UnixListener::bind(&socket)?;
    let client = LocalBusClient::connect(&socket).await?;
    let (mut stream, _) = listener.accept().await?;
    let server = tokio::spawn(async move {
        let frame = read_local_bus_frame(&mut stream).await?;
        write_local_bus_frame(&mut stream, &frame).await?;
        std::future::pending::<Result<(), SdkError>>().await
    });
    let response = tokio::time::timeout(
        Duration::from_millis(500),
        client.request_frame(request(
            "wrong-kind",
            "alice",
            "conversation.list",
            serde_json::json!({}),
        )),
    )
    .await
    .map_err(|_| failure("malformed response hung client"))?;
    assert!(response.is_err());
    let response = tokio::time::timeout(
        Duration::from_millis(500),
        client.request_frame(request(
            "after-close",
            "alice",
            "conversation.list",
            serde_json::json!({}),
        )),
    )
    .await
    .map_err(|_| failure("closed connection accepted hanging request"))?;
    assert!(response.is_err());
    server.abort();
    let _ = server.await;
    drop(client);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn lifecycle_keys_remain_idempotent_after_lock_and_process_supervisor_restart()
-> Result<(), SdkError> {
    LocalSet::new()
        .run_until(async {
            let root = root("lifecycle-keys");
            persisted_native(&root, "alice").await?;
            let initialize = native_initializer(&root, "alice");
            let supervisor = supervisor(&root, BTreeMap::from([("alice".to_owned(), initialize)]))?;
            let (client, server) = client(Rc::clone(&supervisor), 1).await?;
            let mut lock = request("lock", "alice", "account.lock", serde_json::json!({}));
            lock.operation_id = Some("lock-once".to_owned());
            let first = client.request_frame(lock.clone()).await?;
            lock.request_id = "lock-retry".to_owned();
            lock.frame_id = "frame_lock-retry".to_owned();
            assert_eq!(client.request_frame(lock).await?, first);
            let mut unlock = request(
                "unlock",
                "alice",
                "account.unlock",
                serde_json::json!({"passphrase":"actor-test-secret"}),
            );
            unlock.operation_id = Some("unlock-once".to_owned());
            let opened = client.request_frame(unlock.clone()).await?;
            client
                .request_frame(request(
                    "lock-again",
                    "alice",
                    "account.lock",
                    serde_json::json!({}),
                ))
                .await?;
            assert_eq!(client.request_frame(unlock.clone()).await?, opened);
            assert!(
                supervisor.account_actor("alice").is_none(),
                "a cached unlock receipt must not reopen a subsequently locked account"
            );
            drop(client);
            let _ = server.await;
            supervisor.shutdown().await?;
            drop(supervisor);
            let config = LocalBusConfig::new(root.join("bus.sock"), &root);
            let restarted = Supervisor::from_initializers(&config, Vec::new(), None)?;
            let (client, server) = self::client(Rc::clone(&restarted), 2).await?;
            assert_eq!(client.request_frame(unlock).await?, opened);
            assert!(restarted.account_actor("alice").is_none());
            let index = AccountIndex::open(&root)?;
            assert_eq!(index.account("alice")?.account_state, "locked");
            drop(index);
            drop(client);
            let _ = server.await;
            restarted.shutdown().await?;
            drop(restarted);
            std::fs::remove_dir_all(root)?;
            Ok(())
        })
        .await
}

#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn daemon_stop_cancels_network_flushes_outbox_and_removes_socket() -> Result<(), SdkError> {
    // Stop must cancel a live network operation and finish durable cleanup; neither phase is a 2 s SLA.
    tokio::time::timeout(Duration::from_secs(60), LocalSet::new().run_until(async {
        let root = root("stop-drain");
        let (entered,blocked) = oneshot::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let initialize = actor_account_with_blocked_upload(&root, entered, Arc::clone(&cancelled));
        let supervisor = supervisor(&root,BTreeMap::from([("alice".to_owned(),initialize)]))?;
        let actor = supervisor.account_actor("alice").ok_or_else(|| failure("missing actor"))?;
        let socket = root.join("daemon.sock"); let listener = UnixListener::bind(&socket)?;
        let listener = crate::platform::listener::UnixBusListener::from_bound(listener, &socket);
        let owner = listener.owner()?;
        let (_shutdown,receiver) = watch::channel(false);
        let server = tokio::task::spawn_local(super::connection::accept(listener,owner,Rc::clone(&supervisor),receiver));
        let client = LocalBusClient::connect(&socket).await?;
        let upload_client = client.clone();
        let mut upload = tokio::task::spawn_local(async move { upload_client.request_frame(request("upload","alice","object.put",serde_json::json!({"object_id":"object","operation_id":"upload-operation","plaintext_base64":ramflux_protocol::encode_base64url(b"durable upload"),"chunk_size":4096,"relay_endpoint":"https://relay.invalid"}))).await });
        tokio::select! {
            result = blocked => result.map_err(|_| failure("gateway dropped before the upload stalled"))?,
            result = &mut upload => panic!("upload finished before reaching its gateway barrier: {result:?}"),
        }
        assert!(!upload.is_finished());
        assert!(!actor.has_stopped());
        assert!(!cancelled.load(Ordering::SeqCst));
        let stop_client = LocalBusClient::connect(&socket).await?;
        let response = stop_client.request_frame(LocalBusFrame::request("stop",None,"daemon","daemon.stop",serde_json::json!({}))).await?;
        assert_eq!(response["stopping"],true);
        server.await.map_err(|error| failure(&error.to_string()))??;
        assert!(!socket.exists()); assert!(actor.has_stopped()); assert!(cancelled.load(Ordering::SeqCst));
        let _ = upload.await; drop(client); drop(stop_client); drop(supervisor);
        let mut verifier = RamfluxClient::new(); verifier.open_account_index(&root)?; verifier.unlock_account("alice",b"actor-test-secret")?;
        assert_eq!(verifier.account_db()?.pending_outbox(256)?,Vec::new());
        assert_eq!(verifier.object_operation("object")?.map(|operation| operation.state),Some(OBJECT_OPERATION_LOCAL_COMMITTED.to_owned()));
        drop(verifier); std::fs::remove_dir_all(root)?;
        Ok(())
    })).await.map_err(|_| failure("daemon cancellation or durable shutdown deadlocked"))?
}

#[tokio::test]
async fn daemon_stop_works_through_the_public_embedded_entrypoint() -> Result<(), SdkError> {
    let root = root("public-stop");
    let socket = root.join("daemon.sock");
    let (_shutdown, receiver) = watch::channel(false);
    let config = LocalBusConfig::new(&socket, &root);
    let server = tokio::spawn(async move { serve_local_bus_until(config, receiver).await });
    let mut client = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match LocalBusClient::connect(&socket).await {
                Ok(client) => break client,
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    })
    .await
    .map_err(|_| failure("public daemon did not start"))?;
    let response = client.request(None, "daemon", "daemon.stop", serde_json::json!({})).await?;
    assert_eq!(response["stopping"], true);
    tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .map_err(|_| failure("public daemon did not stop"))?
        .map_err(|error| failure(&error.to_string()))??;
    assert!(!socket.exists());
    drop(client);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn client_directories_progress_while_gateway_is_blocked() -> Result<(), SdkError> {
    Box::pin(LocalSet::new().run_until(async {
        let root = root("directories-progress");
        let (entered, blocked) = oneshot::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let born =
            born_account(&root, "alice", "alice", "device-alice", b"actor-test-secret", "target")
                .await?;
        let branch =
            born.state.client.device_branch.clone().ok_or(SdkError::CustodySetupInvalid)?;
        let commitment = born.manifest.principal_commitment.clone();
        drop(born);
        let initialize = born_directory_initializer(
            "alice".into(),
            b"actor-test-secret",
            branch,
            commitment,
            Some(entered),
            cancelled,
        );
        let supervisor = supervisor(&root, BTreeMap::from([("alice".to_owned(), initialize)]))?;
        let (one, server) = client(Rc::clone(&supervisor), 1).await?;
        let slow_client = one.clone();
        let slow = tokio::task::spawn_local(async move {
            slow_client
                .request_frame(request(
                    "slow",
                    "alice",
                    "message.receive",
                    serde_json::json!({"limit":1}),
                ))
                .await
        });
        tokio::time::timeout(Duration::from_secs(2), blocked)
            .await
            .map_err(|_| failure("gateway not entered"))?
            .map_err(|_| failure("gateway dropped"))?;
        for method in [
            "conversation.directory",
            "identity.directory",
            "object.directory",
            "mcp.server.list",
            "mcp.approval.list",
        ] {
            let result = tokio::time::timeout(
                Duration::from_millis(500),
                one.request_frame(request(method, "alice", method, serde_json::json!({"limit":5}))),
            )
            .await
            .map_err(|_| failure("directory blocked behind gateway"))??;
            assert!(result.get("next_cursor").is_some());
        }
        slow.abort();
        let _ = slow.await;
        drop(one);
        let _ = server.await;
        supervisor.shutdown().await?;
        std::fs::remove_dir_all(root)?;
        Ok(())
    }))
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn approval_directory_and_events_preserve_origin_context() -> Result<(), SdkError> {
    LocalSet::new().run_until(async {
        let root=root("approval-context");let initialize=actor_account(&root,"alice",None,Arc::new(AtomicBool::new(false)));
        let supervisor=supervisor(&root,BTreeMap::from([("alice".to_owned(),initialize)]))?;
        let (mut socket,server)=client(Rc::clone(&supervisor),1).await?;
        socket.request_frame(request("subscribe","alice","subscription.open",serde_json::json!({"topics":["mcp.approval.request"]}))).await?;
        socket.request_frame(request("server","alice","mcp.server.add",serde_json::json!({"server_id":"server","command":"stdio-echo","tool_name":"echo","capability":"read_conversation","risk_level":"low"}))).await?;
        socket.request_frame(request("tool","alice","mcp.tool.started",serde_json::json!({"server_id":"server","tool_name":"echo","arguments":{"text":"context"},"conversation_id":"thread","context_id":"context"}))).await?;
        let event=tokio::time::timeout(Duration::from_secs(2),socket.next_event()).await.map_err(|_|failure("approval event missing"))??;
        assert_eq!(event.body["conversation_id"],"thread");
        let approvals=socket.request_frame(request("approvals","alice","mcp.approval.list",serde_json::json!({"limit":10}))).await?;
        assert_eq!(approvals["approvals"][0]["conversation_id"],"thread");assert_eq!(approvals["approvals"][0]["context_id"],"context");
        drop(socket);let _=server.await;supervisor.shutdown().await?;std::fs::remove_dir_all(root)?;Ok(())
    }).await
}

mod metadata;
mod push_clear;
mod stream;

#[tokio::test]
async fn inbound_resume_ignores_obsolete_surface_delivery_rows() -> Result<(), SdkError> {
    let root = root("surface-outbound-isolation");
    let mut account = account(&root, "alice", None, Arc::new(AtomicBool::new(false)))?;
    graft_explicit_native_root(&mut account.client, "alice")?;
    account.client.account_db()?.persist_actor_state(
        "surface/transport/00000000000000000001",
        &serde_json::json!({"corrupt":true}),
    )?;
    account
        .client
        .account_db()?
        .persist_actor_state("surface/forward_job/corrupt", &serde_json::json!({"corrupt":true}))?;
    // Obsolete surface-specific queues are never decoded or scheduled.
    assert_eq!(super::sync_driver::run(&mut account).await?, 0);
    assert!(account.session_client().await.is_ok());
    drop(account);
    Ok(())
}

#[tokio::test]
async fn gateway_live_without_native_root_is_identity_root_missing() -> Result<(), SdkError> {
    tokio::time::timeout(std::time::Duration::from_secs(30), async {
        let root = root("proof-refresh-status");
        let mut account = account(&root, "alice", None, Arc::new(AtomicBool::new(false)))?;
        let error = account
            .ensure_gateway_live()
            .await
            .err()
            .ok_or_else(|| SdkError::LocalBus("expected a missing identity root".into()))?;
        assert!(matches!(error, SdkError::IdentityRootMissing));
        drop(account);
        Ok(())
    })
    .await
    .expect("scenario deadline")
}
mod contact_state;

mod status_snapshot;

mod native_actor;

#[path = "runtime_tests/native_busy.rs"]
mod native_busy;

mod contact_verification;

mod agent_routing;

#[cfg(unix)]
mod lifecycle;
mod lifecycle_registry;

#[cfg(unix)]
mod lifecycle_takeover;

#[cfg(unix)]
mod reconciliation;

#[tokio::test(flavor = "current_thread")]
async fn stream_transient_subscription_is_live_only_and_removed_on_resubscribe()
-> Result<(), SdkError> {
    LocalSet::new()
        .run_until(async {
            let root = root("transient-subscription");
            let account = actor_account(&root, "alice", None, Arc::new(AtomicBool::new(false)));
            let supervisor = supervisor(&root, BTreeMap::from([("alice".into(), account)]))?;
            let (client, server) = client(Rc::clone(&supervisor), 1).await?;
            client
                .request_frame(request("open", "alice", "conversation.list", serde_json::json!({})))
                .await?;
            let (tx, mut rx) = mpsc::channel(16);
            let connection = LocalBusConnectionState::new(2, tx);
            let mut event = request(
                "",
                "alice",
                ramflux_protocol::message::TRANSIENT_TOPIC,
                serde_json::json!({"live":true}),
            );
            event.kind = LocalBusFrameKind::Event;
            event.seq = Some(0);
            event.frame_id = "before-subscribe".into();
            supervisor.broadcast(&[event.clone()]);
            supervisor
                .subscribe_stream(
                    request(
                        "subscribe",
                        "alice",
                        "bus.subscribe",
                        serde_json::json!({"topics":["message.transient"]}),
                    ),
                    &connection,
                )
                .await?;
            let ack = rx.recv().await.ok_or_else(|| failure("subscription acknowledgement"))?;
            assert_eq!(ack.kind, LocalBusFrameKind::Response);
            assert!(rx.try_recv().is_err(), "transient subscription replayed old traffic");
            event.frame_id = "after-subscribe".into();
            supervisor.broadcast(&[event.clone()]);
            let received = rx.try_recv().map_err(|_| failure("missing live transient event"))?;
            assert_eq!(received.frame_id, "after-subscribe");
            assert_eq!(received.seq, Some(0));
            supervisor
                .subscribe_stream(
                    request(
                        "resubscribe",
                        "alice",
                        "bus.subscribe",
                        serde_json::json!({"topics":[]}),
                    ),
                    &connection,
                )
                .await?;
            assert_eq!(
                rx.recv().await.ok_or_else(|| failure("resubscribe acknowledgement"))?.kind,
                LocalBusFrameKind::Response
            );
            supervisor.broadcast(&[event]);
            assert!(rx.try_recv().is_err(), "resubscribe retained a stale transient subscriber");
            supervisor.disconnect(2);
            drop(client);
            let _ = server.await;
            supervisor.shutdown().await?;
            drop(supervisor);
            std::fs::remove_dir_all(root)?;
            Ok(())
        })
        .await
}

#[tokio::test]
async fn failed_pairing_join_discards_shell_actor_and_recovers_after_selecting_default_node()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::node::{NodeGateway, NodePinSource, NodeProfile, NodeRelay};
    use ramflux_protocol::custody::{
        DeviceRef,
        pairing::{
            local_dto::Join,
            native::{Invitation, InviteToken, invitation_signing_bytes},
        },
        types::Envelope,
    };
    let work = crate::bus::credentials::contract_tests::deadline(async {
        let root = root("pairing-join-node-poison");
        std::fs::create_dir_all(&root)?;
        let mut config = LocalBusConfig::new(root.join("bus.sock"), &root);
        config.pairing =
            Some(crate::custody::pairing::PairingConfig { enabled: true, extra_root_ca_pem: None });
        let supervisor = Supervisor::from_initializers(&config, Vec::new(), None)?;
        let (client, server) = client(Rc::clone(&supervisor), 1).await?;

        let now = crate::custody::network_now()?;
        let node_seed = [0x52_u8; 32];
        let node_key = ramflux_crypto::public_key_base64url_from_seed(&node_seed);
        let anchor = ramflux_protocol::encode_base64url([0x31_u8; 32]);
        let invitation_body = Invitation {
            schema: "ramflux.pairing.Invitation.v2".into(),
            version: 2,
            invitation_id: ramflux_protocol::encode_base64url([0x32_u8; 32]),
            issuer_seq: 1,
            request_id: ramflux_protocol::encode_base64url([0x33_u8; 32]),
            node_key: node_key.clone(),
            public_origin: "https://vd2.example.org:8443".into(),
            account_anchor: anchor.clone(),
            primary_ref: DeviceRef {
                account_anchor: anchor,
                device_id: "phone".into(),
                device_epoch: 1,
            },
            base_record_hash: ramflux_protocol::encode_base64url([0x34_u8; 32]),
            base_epoch: 1,
            purpose: "device_pairing".into(),
            recipient_mode: "new".into(),
            destination_ref: None,
            capabilities: vec!["message".into(), "register".into(), "sync".into()],
            lease_not_before: now,
            lease_expires_at: now + 86_400,
            data_selection: Vec::new(),
            transfer_id: None,
            created_at: now,
            expires_at: now + 300,
        };
        let sig_bytes = invitation_signing_bytes(&invitation_body)
            .map_err(|error| failure(&format!("invitation signing bytes: {error}")))?;
        let signature = ramflux_crypto::sign_canonical_bytes_with_seed(&sig_bytes, node_seed);
        let join_body = serde_json::to_value(Join {
            schema: "ramflux.pairing.Join.v2".into(),
            version: 2,
            token: InviteToken {
                schema: "ramflux.pairing.InviteToken.v2".into(),
                version: 2,
                invitation: Envelope { body: invitation_body, signature },
                recipient_token: ramflux_protocol::encode_base64url([0x35_u8; 32]),
            },
            display_name: "QA-Desktop".into(),
            device_label: None,
            platform: None,
        })?;

        // Step 1: initial `device.pair.join` without a default node fails with NoNodeSelected
        // and MUST discard the transient shell actor instead of poisoning `supervisor.accounts`.
        let first = client
            .request_frame_response(request(
                "join-1",
                "qa-desktop",
                "device.pair.join",
                join_body.clone(),
            ))
            .await?;
        assert_eq!(first.ok, Some(false), "join without default node must fail");
        assert_eq!(
            first.error.as_ref().map(|err| err.code.as_str()),
            Some("NoNodeSelected"),
            "expected NoNodeSelected on first join attempt, got {first:?}"
        );
        assert!(
            !supervisor.accounts.borrow().contains_key("qa-desktop"),
            "failed creating_pairing route must discard its unopen shell actor"
        );

        // Step 2: select a default node on the live supervisor (without restarting `rfd`).
        let profile = NodeProfile {
            discovery_url: "https://vd2.example.org:8443".into(),
            node_id: "vd2-live".into(),
            node_public_key: node_key,
            pin_source: NodePinSource::Tofu,
            ca_cert_pem: String::new(),
            gateway: NodeGateway {
                quic_addr: "127.0.0.1:443".into(),
                tcp_addr: "127.0.0.1:443".into(),
                server_name: "ramflux-gateway".into(),
            },
            relay: NodeRelay {
                quic_addr: "127.0.0.1:17447".into(),
                server_name: "ramflux-relay".into(),
            },
            key_package_http_url: "https://vd2.example.org:8443".into(),
            signaling_turn_addr: String::new(),
            protocol_versions: vec!["2".into()],
            client_capabilities: vec!["key_package".into()],
            discovered_at: 0,
            expires_at: u64::MAX,
            enabled: true,
            builtin: false,
            safety_warnings: std::collections::BTreeSet::new(),
        };
        supervisor.nodes.borrow_mut().profiles.insert("vd2-live".into(), profile);
        let set_default = client
            .request_frame_response(LocalBusFrame::request(
                "set-node",
                None,
                "test",
                "node.set_default",
                serde_json::json!({ "node_id": "vd2-live" }),
            ))
            .await?;
        assert_eq!(set_default.ok, Some(true), "node.set_default must succeed: {set_default:?}");

        // Step 3: retry `device.pair.join` on the same daemon; must NOT stay stuck on NoNodeSelected.
        let second = client
            .request_frame_response(request("join-2", "qa-desktop", "device.pair.join", join_body))
            .await?;
        assert_eq!(second.ok, Some(false));
        assert_ne!(
            second.error.as_ref().map(|err| err.code.as_str()),
            Some("NoNodeSelected"),
            "retry after node.set_default must not remain poisoned on NoNodeSelected: {second:?}"
        );
        assert!(
            second.error.as_ref().is_some_and(|err| err.message.contains("device_pairing_v2")),
            "retry must reach the newly selected node profile check, got {second:?}"
        );
        assert!(
            !supervisor.accounts.borrow().contains_key("qa-desktop"),
            "second failed join must also clean up its shell actor"
        );

        drop(client);
        let _ = server.await;
        supervisor.shutdown().await?;
        drop(supervisor);
        std::fs::remove_dir_all(root)?;
        Ok(())
    });
    tokio::task::LocalSet::new().run_until(work).await
}

#[tokio::test]
async fn account_unlock_during_pairing_staging_refuses_publication_pending_without_overwriting_reservation()
-> Result<(), Box<dyn std::error::Error>> {
    let work = crate::bus::credentials::contract_tests::deadline(async {
        let root = root("pairing-unlock-guard");
        std::fs::create_dir_all(&root)?;
        let joining_dir = root.join("custody_accounts").join("joining-device");
        std::fs::create_dir_all(&joining_dir)?;
        let reservation_path = joining_dir.join("pairing-reservation.json");
        let original_bytes = br#"{"keep":true}"#;
        std::fs::write(&reservation_path, original_bytes)?;

        let abandoned_dir = root.join("custody_accounts").join("abandoned-genesis");
        std::fs::create_dir_all(&abandoned_dir)?;

        let config = LocalBusConfig::new(root.join("bus.sock"), &root);
        let supervisor = Supervisor::from_initializers(&config, Vec::new(), None)?;
        let (client, server) = client(Rc::clone(&supervisor), 1).await?;

        // 1. Live `account.list` on Supervisor must keep `joining-device` free of false
        //    `CustodySetupInvalid` while still flagging `abandoned-genesis`.
        let listed = client
            .request_frame_response(LocalBusFrame::request(
                "list-1",
                None,
                "account",
                "account.list",
                serde_json::json!({}),
            ))
            .await?;
        assert_eq!(listed.ok, Some(true), "account.list failed: {listed:?}");
        let details = listed
            .body
            .get("account_details")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| failure("missing account_details array"))?;
        let joining_row = details
            .iter()
            .find(|row| row.get("id").and_then(serde_json::Value::as_str) == Some("joining-device"))
            .ok_or_else(|| failure("joining-device missing from account_details"))?;
        assert_eq!(joining_row.get("setup_incomplete"), Some(&serde_json::json!(true)));
        assert_eq!(joining_row.get("setup_failed"), Some(&serde_json::json!(false)));
        assert!(
            joining_row.get("setup_error").is_none_or(serde_json::Value::is_null),
            "in-progress pairing row must not carry setup_error: {joining_row:?}"
        );
        let abandoned_row = details
            .iter()
            .find(|row| {
                row.get("id").and_then(serde_json::Value::as_str) == Some("abandoned-genesis")
            })
            .ok_or_else(|| failure("abandoned-genesis missing from account_details"))?;
        assert_eq!(abandoned_row.get("setup_failed"), Some(&serde_json::json!(true)));
        assert_eq!(
            abandoned_row.get("setup_error"),
            Some(&serde_json::json!("CustodySetupInvalid"))
        );

        // 2. Private-channel `account.unlock` (no passphrase -> `credentials::unlock_secret`)
        //    must refuse with `PublicationPending` and leave `pairing-reservation.json` intact.
        let unlock_code = client
            .request_frame_response(request(
                "unlock-code",
                "joining-device",
                "account.unlock",
                serde_json::json!({}),
            ))
            .await?;
        assert_eq!(unlock_code.ok, Some(false));
        assert_eq!(
            unlock_code.error.as_ref().map(|err| err.code.as_str()),
            Some("PublicationPending"),
            "private unlock during pairing staging must return PublicationPending: {unlock_code:?}"
        );
        assert_eq!(
            std::fs::read(&reservation_path)?.as_slice(),
            original_bytes,
            "private unlock must not overwrite pairing-reservation.json"
        );
        assert!(!supervisor.accounts.borrow().contains_key("joining-device"));

        // 3. Passphrase `account.unlock` (`dispatch_account_bus_request`) must likewise
        //    refuse with `PublicationPending` and discard the shell actor.
        let unlock_pass = client
            .request_frame_response(request(
                "unlock-pass",
                "joining-device",
                "account.unlock",
                serde_json::json!({ "passphrase": "not-yet-published" }),
            ))
            .await?;
        assert_eq!(unlock_pass.ok, Some(false));
        assert_eq!(
            unlock_pass.error.as_ref().map(|err| err.code.as_str()),
            Some("PublicationPending"),
            "passphrase unlock during pairing staging must return PublicationPending: {unlock_pass:?}"
        );
        assert_eq!(std::fs::read(&reservation_path)?.as_slice(), original_bytes);
        assert!(!supervisor.accounts.borrow().contains_key("joining-device"));

        // 4. Negative control: abandoned pre-authority directory still refuses with CustodySetupFailed.
        let unlock_abandoned = client
            .request_frame_response(request(
                "unlock-abandoned",
                "abandoned-genesis",
                "account.unlock",
                serde_json::json!({ "passphrase": "unused" }),
            ))
            .await?;
        assert_eq!(unlock_abandoned.ok, Some(false));
        assert_eq!(
            unlock_abandoned.error.as_ref().map(|err| err.code.as_str()),
            Some("CustodySetupFailed"),
            "abandoned genesis directory must still fail CustodySetupFailed: {unlock_abandoned:?}"
        );
        assert_eq!(
            unlock_abandoned.error.as_ref().and_then(|err| err.reason_code.as_deref()),
            Some("setup_failed_before_authority"),
            "abandoned genesis directory must report setup_failed_before_authority: {unlock_abandoned:?}"
        );

        drop(client);
        let _ = server.await;
        supervisor.shutdown().await?;
        drop(supervisor);
        std::fs::remove_dir_all(root)?;
        Ok(())
    });
    tokio::task::LocalSet::new().run_until(work).await
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Actual account command owner stays available while source preparation/native begin waits.
use super::*;
use crate::{custody::pairing::*, prelude::*};
use ramflux_protocol::custody::{CustodyAuthority, DeviceRef, Publication, object_hash};
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, watch};
type TestResult = Result<(), Box<dyn std::error::Error>>;
struct HoldIssue(Mutex<Option<oneshot::Sender<()>>>);
impl PairingNative for HoldIssue {
    fn issue(
        &self,
        _: ramflux_protocol::custody::pairing::native::CreateSpec,
    ) -> std::pin::Pin<
        Box<
            dyn Future<
                    Output = Result<ramflux_protocol::custody::pairing::native::Issued, SdkError>,
                > + Send,
        >,
    > {
        let entered = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        Box::pin(async move {
            if let Some(entered) = entered {
                let _ = entered.send(());
            }
            std::future::pending().await
        })
    }
    fn create(
        &self,
        _: ramflux_protocol::custody::pairing::native::Create,
    ) -> std::pin::Pin<
        Box<
            dyn Future<
                    Output = Result<ramflux_protocol::custody::pairing::native::Created, SdkError>,
                > + Send,
        >,
    > {
        Box::pin(async { Err(SdkError::PairingCode("WrongContext")) })
    }
}
struct NoPublication(CustodyAuthority);
impl NodeHeadPersist for NoPublication {
    fn persist_head(&self, _: &Publication, _: u64) -> Result<String, SdkError> {
        Err(SdkError::PairingCode("WrongContext"))
    }
}
impl PairingAuthorityQuery for NoPublication {
    fn current_authority(&self, anchor: &str) -> Result<CustodyAuthority, SdkError> {
        if anchor != self.0.publication.record.body.account_anchor {
            return Err(SdkError::PairingCode("WrongContext"));
        }
        Ok(self.0.clone())
    }
}
struct NoCredential;
impl LocalCredentialProvider for NoCredential {
    fn provide(
        &self,
        _: &ramflux_protocol::custody::pairing::local_dto::CredentialRequest,
    ) -> Result<CredentialOutcome, SdkError> {
        Err(SdkError::PairingCode("WrongContext"))
    }
}
fn command(
    id: &str,
    method: &str,
    body: serde_json::Value,
) -> (AccountCommand, oneshot::Receiver<Result<ActorResponse, SdkError>>) {
    let (reply, receive) = oneshot::channel();
    let (outbound, _events) = mpsc::channel(1);
    (
        AccountCommand {
            admission: None,
            private: None,
            request: LocalBusFrame::request("courier", Some(id.into()), "test", method, body),
            connection_id: 1,
            topics: BTreeSet::new(),
            attended: true,
            nodes: None,
            outbound: outbound.into(),
            reply: Some(reply),
        },
        receive,
    )
}
#[tokio::test]
async fn pairing_full_source_begin_courier_keeps_account_commands_and_lock_responsive() -> TestResult
{
    crate::bus::credentials::contract_tests::deadline(Box::pin(run())).await
}
async fn run() -> TestResult {
    let root = tempfile::tempdir()?;
    let id = "source-courier";
    let now = crate::custody::network_now()?;
    let SourceFixture { client, participant, mut issue, signal, anchor } =
        prepare_source(root.path(), id, now)?;
    let (mut runtime, _lifetime) = runtime(client, root.path(), id, &anchor)?;
    let (begin, mut result) = command(
        id,
        "device.transfer.begin",
        serde_json::to_value(ramflux_protocol::custody::pairing::local_dto::FullTransferBegin {
            schema: "ramflux.pairing.TransferBegin.v3".into(),
            version: 3,
            recipient_mode: "new".into(),
            destination_ref: None,
            display_name: "Phone".into(),
            capabilities: vec!["message".into(), "register".into(), "sync".into()],
            lease_not_before: now,
            lease_expires_at: now + 86_400,
            data_selection:
                ramflux_protocol::custody::pairing::context_v3::DataSelectionV3::FullAccountDataV1(
                    ramflux_protocol::custody::pairing::context_v3::FullAccountData {},
                ),
            transfer_profile:
                ramflux_protocol::custody::pairing::context_v3::TransferProfile::FullAccountDataV1,

            device_label: None,
            platform: None,
        })?,
    );
    assert!(!runtime.apply(begin).await?, "test: long source begin stopped its account owner");
    loop {
        tokio::select! {
            entered=&mut issue=>{entered?;break;},
            finished=&mut result=>{return match finished {
                Ok(Err(error))=>Err(format!("test: source begin refused before held native Issue: {error}").into()),
                _=>Err("test: source begin ended before its held native Issue".into()),
            };},
            ()=signal.notified()=>Box::pin(runtime.service_pairing_data()).await,
        }
    }
    assert!(
        matches!(result.try_recv(), Err(oneshot::error::TryRecvError::Empty)),
        "test: source begin returned before its held native operation completed"
    );
    let account = runtime.state.accounts.get(id).ok_or("test: actual frontend")?;
    assert!(
        account.client.account_db()?.pairing_live_rows()?.is_empty(),
        "test: pre-Issue preparation created a live operation"
    );
    account.client.account_db()?.persist_actor_state("test/ordinary-after-pin", &true)?;
    let (second, refused) = command(id, "device.transfer.begin", serde_json::json!({}));
    runtime.apply(second).await?;
    assert!(
        matches!(refused.await?, Err(SdkError::PairingCode("Busy"))),
        "test: a second source begin waited behind the active bulk/native work"
    );
    let (mut ordinary, _unused) = command(id, "account.authorize-backup", serde_json::json!({}));
    let (reply, authorized) = oneshot::channel();
    ordinary.private =
        Some(crate::bus::actor::PrivateCommand::AuthorizeBackup { generation: 0, reply });
    runtime.apply(ordinary).await?;
    authorized.await??;
    let (lock, locked) = command(id, "account.lock", serde_json::json!({}));
    assert!(
        runtime.apply(lock).await?,
        "test: account lock did not complete with an active source begin"
    );
    locked.await??;
    assert!(result.await?.is_err(), "test: lifecycle cancellation returned a source invitation");
    assert!(
        participant.db.lock().map_err(|_| "test: participant mutex")?.is_none(),
        "test: source courier parked or retained the ordinary frontend database"
    );
    assert!(
        crate::custody::pairing::work_signal(root.path(), id).is_none(),
        "test: account lock left a pairing service alive"
    );
    Ok(())
}
struct SourceFixture {
    client: RamfluxClient,
    participant: Arc<LocalPairingParticipant>,
    issue: oneshot::Receiver<()>,
    signal: Arc<tokio::sync::Notify>,
    anchor: String,
}
fn prepare_source(
    root: &std::path::Path,
    id: &str,
    now: u64,
) -> Result<SourceFixture, Box<dyn std::error::Error>> {
    let vault = Arc::new(crate::custody::tests::TestVault::default());
    let native = crate::custody::tests::create_with_device(root, id, "phone", vault.as_ref(), now)?;
    let anchor = native.record().body.account_anchor.clone();
    let identity = PairingIdentity {
        account_id: id.into(),
        local_ref: DeviceRef {
            account_anchor: anchor.clone(),
            device_id: "phone".into(),
            device_epoch: 1,
        },
        master_public_key: Some(
            native.record().body.master_certificate.body.master_public_key.clone(),
        ),
        base_record_hash: object_hash(native.record())?,
        base_epoch: native.record().body.device_set_epoch,
        is_primary: true,
    };
    let mut client = RamfluxClient::new();
    client.open_account_index(root)?;
    client.seal_new_account_data(id, &anchor, b"source-courier-original-password")?;
    client.unlock_account(id, b"source-courier-original-password")?;
    let head = Arc::new(NoPublication(CustodyAuthority {
        publication: native.publication(),
        custodian_publication: None,
    }));
    let participant = Arc::new(LocalPairingParticipant {
        root: root.into(),
        account_id: id.into(),
        vault,
        provider: Arc::new(NoCredential),
        db: Mutex::new(None),
        persist: head.clone(),
        query: head,
    });
    let (entered, issue) = oneshot::channel();
    let config = PairingConfig { enabled: true, extra_root_ca_pem: None };
    let mut pairing = PairingActor::new(
        identity,
        Some(Arc::new(HoldIssue(Mutex::new(Some(entered))))),
        Arc::new(HttpRelay::from_config(&config)?),
        config,
    );
    pairing.set_participant(participant.clone());
    let service = pairing.bind_frontend_writer(client.account_db()?)?;
    crate::custody::pairing::install_actor_with_writer(root, id.into(), pairing, Some(service))?;
    let signal =
        crate::custody::pairing::work_signal(root, id).ok_or("test: pairing service signal")?;
    Ok(SourceFixture { client, participant, issue, signal, anchor })
}
struct RuntimeOwners {
    _preempt: watch::Sender<u64>,
    _shutdown: watch::Sender<bool>,
}

fn runtime(
    client: RamfluxClient,
    root: &std::path::Path,
    id: &str,
    anchor: &str,
) -> Result<(AccountRuntime, RuntimeOwners), SdkError> {
    let gateway = GatewaySessionConfig::auto(GatewayQuicEndpointConfig {
        bind_addr: "127.0.0.1:0".parse().map_err(|_| SdkError::CustodySetupInvalid)?,
        gateway_addr: "127.0.0.1:1".parse().map_err(|_| SdkError::CustodySetupInvalid)?,
        server_name: "unused.example".into(),
        ca_cert: root.join("unused.pem"),
        principal_id: anchor.into(),
        device_id: "phone".into(),
        target_delivery_id: String::new(),
        prekey_http_url: None,
    });
    let account =
        crate::bus::state::LocalBusAccountState::disconnected(client, gateway, anchor.into());
    let (_commands, receiver) = mpsc::channel(1);
    let (_lifecycle, lifecycle) = mpsc::channel(1);
    let (preempt_owner, preempt) = watch::channel(0);
    let (shutdown_owner, shutdown) = watch::channel(false);
    let (events, _batches) = mpsc::channel(1);
    let (connection_sender, connection_work) =
        crate::bus::connection_manager::WorkSender::channel(1);
    let (head_completion_sender, head_rx) = crate::bus::connection_manager::WorkSender::channel(1);
    Ok((
        AccountRuntime {
            attachment_sends:
                crate::bus::account_runtime::attachment_sends::AttachmentSends::default(),
            send_flights: crate::bus::account_runtime::send_flights::Flights::default(),
            timeouts: crate::bus::runtime_limits::RuntimeTimeouts::default(),
            id: id.into(),
            state: crate::bus::state::LocalBusDaemonState {
                account_index: Some(AccountIndex::open(root)?),
                config: LocalBusConfig::new(root.join("bus.sock"), root),
                nodes: crate::node::NodeStore::default(),
                accounts: BTreeMap::from([(id.into(), account)]),
                active_account_id: None,
                attended_accounts: BTreeSet::new(),
                subscribers: BTreeMap::new(),
            },
            receiver,
            lifecycle,
            preempt,
            journal_wake: watch::channel(0_u64).0,
            command_waiting: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            readers: Arc::new(Mutex::new(None)),
            events,
            shutdown,
            courier: None,
            networking_expiry_pending: None,
            networking_expiry_warned: false,
            networking_observation_warned: false,
            transfers: crate::bus::account_runtime::uploads::Transfers::start(),
            connection_sender,
            connection_work,
            head_completion_sender,
            head_rx,
            deferred: std::collections::VecDeque::new(),
            ledger: None,
            publications: std::collections::VecDeque::new(),
            ready_commands: crate::bus::account_runtime::ready_commands::Queue::default(),
            resume_receive_until: None,
            groups: None,
            transient: super::super::TransientHost::default(),
            pairing: crate::bus::account_runtime::pairing_calls::Calls::default(),
            username: crate::bus::account_runtime::username_calls::Calls::default(),
            open_cost: crate::bus::account_runtime::open_cost_calls::Calls::default(),
            receive_gate_hook: None,
            courier_events: None,
        },
        RuntimeOwners { _preempt: preempt_owner, _shutdown: shutdown_owner },
    ))
}

fn signed_new_join_body(now: u64) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    use ramflux_protocol::custody::pairing::{
        local_dto::Join,
        native::{Invitation, InviteToken, invitation_signing_bytes},
    };
    let node_seed = [0x41_u8; 32];
    let node_key = ramflux_crypto::public_key_base64url_from_seed(&node_seed);
    let anchor = ramflux_protocol::encode_base64url([0x12_u8; 32]);
    let invitation_body = Invitation {
        schema: "ramflux.pairing.Invitation.v2".into(),
        version: 2,
        invitation_id: ramflux_protocol::encode_base64url([0x21_u8; 32]),
        issuer_seq: 1,
        request_id: ramflux_protocol::encode_base64url([0x22_u8; 32]),
        node_key,
        public_origin: "https://vd2.example.org:8443".into(),
        account_anchor: anchor.clone(),
        primary_ref: DeviceRef {
            account_anchor: anchor,
            device_id: "phone".into(),
            device_epoch: 1,
        },
        base_record_hash: ramflux_protocol::encode_base64url([0x23_u8; 32]),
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
    let sig_bytes = invitation_signing_bytes(&invitation_body)?;
    let signature = ramflux_crypto::sign_canonical_bytes_with_seed(&sig_bytes, node_seed);
    let join = Join {
        schema: "ramflux.pairing.Join.v2".into(),
        version: 2,
        token: InviteToken {
            schema: "ramflux.pairing.InviteToken.v2".into(),
            version: 2,
            invitation: ramflux_protocol::custody::types::Envelope {
                body: invitation_body,
                signature,
            },
            recipient_token: ramflux_protocol::encode_base64url([0x24_u8; 32]),
        },
        display_name: "QA-Desktop".into(),
        device_label: None,
        platform: None,
    };
    Ok(serde_json::to_value(join)?)
}

fn non_pairing_node_store() -> crate::node::NodeStore {
    use crate::node::{NodeGateway, NodePinSource, NodeProfile, NodeRelay, NodeStore};
    let profile = NodeProfile {
        discovery_url: "https://vd2.example.org:8443".into(),
        node_id: "vd2-test".into(),
        node_public_key: ramflux_crypto::public_key_base64url_from_seed(&[0x41_u8; 32]),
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
        safety_warnings: BTreeSet::new(),
    };
    let mut store = NodeStore::default();
    store.profiles.insert("vd2-test".into(), profile);
    store.default_node_id = Some("vd2-test".into());
    store
}

#[tokio::test]
async fn start_pairing_begin_refreshes_runtime_nodes_from_command_snapshot() -> TestResult {
    crate::bus::credentials::contract_tests::deadline(Box::pin(async {
        let root = tempfile::tempdir()?;
        let id = "joining-runtime";
        let now = crate::custody::network_now()?;
        let (mut runtime, _owners) =
            runtime(RamfluxClient::new(), root.path(), id, "unused-anchor")?;
        runtime.state.accounts.clear();
        runtime.state.config.pairing =
            Some(PairingConfig { enabled: true, extra_root_ca_pem: None });
        let join_body = signed_new_join_body(now)?;

        // Negative control: before any default node is selected, `device.pair.join` refuses NoNodeSelected.
        let (first, first_rx) = command(id, "device.pair.join", join_body.clone());
        runtime.apply(first).await?;
        assert!(
            matches!(first_rx.await?, Err(SdkError::NoNodeSelected)),
            "joining without a default node must fail closed with NoNodeSelected"
        );

        // After supervisor attaches an updated NodeStore snapshot (`command.nodes`), the same runtime
        // must refresh `self.state.nodes` instead of remaining poisoned on `NoNodeSelected`.
        let (mut second, second_rx) = command(id, "device.pair.join", join_body);
        second.nodes = Some(non_pairing_node_store());
        runtime.apply(second).await?;
        let outcome = second_rx.await?;
        let outcome_err = outcome.err();
        assert!(
            matches!(outcome_err, Some(SdkError::CapabilityDenied(ref msg)) if msg.contains("device_pairing_v2")),
            "expected refreshed NodeStore to advance past NoNodeSelected to capability check, got {outcome_err:?}"
        );
        assert_eq!(
            runtime.state.nodes.default_node_id.as_deref(),
            Some("vd2-test"),
            "runtime.state.nodes must retain the refreshed default node"
        );
        Ok(())
    }))
    .await
}

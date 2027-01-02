// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Native custody admission reuses the shared account/root and home-genesis authority.
use crate::{MigrationNode, NodeCoreError, RouterCore, RouterRedbStore};
use ramflux_crypto::RootQualifiedDeviceRef;
use ramflux_protocol::{home_migration as home, username_directory as wire};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsernameHomeCall {
    pub request: wire::NativeUsernameRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<home::ResolveResult>,
    pub authority: ramflux_protocol::custody::Envelope<ramflux_protocol::custody::DeviceSet>,
}

/// Home-local relationship and reply-permission actions whose sole authority is the
/// authenticated owner session on this home node rather than an external username centre.
#[must_use]
pub const fn action_is_home_local(action: &wire::NativeUsernameAction) -> bool {
    matches!(
        action,
        wire::NativeUsernameAction::RelationshipReport { .. }
            | wire::NativeUsernameAction::ReplyAuthorize { .. }
            | wire::NativeUsernameAction::ReplyDelete { .. }
    )
}

pub const USERNAME_LOCAL_PATH: &str = "/internal/username-directory";
pub const USERNAME_HISTORY_PATH: &str = "/mvp1/username/home-history";

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalUsernameCall {
    pub admin_token: String,
    pub budget_ms: u64,
    pub call: UsernameHomeCall,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsernameHistoryRequest {
    pub root: String,
}

/// Receives only a current native root and the shared store's real home history.
pub trait UsernameHomeBackend: Send + Sync {
    /// # Errors
    /// Returns unavailable/uncertain transport failures; never manufactures a committed reply.
    fn execute(
        &self,
        call: UsernameHomeCall,
        deadline: Instant,
    ) -> Result<wire::NativeUsernameReply, NodeCoreError>;
}

pub struct NativeUsernameService {
    node: Arc<MigrationNode>,
    backend: Arc<dyn UsernameHomeBackend>,
    center: super::CenterPin,
}

impl NativeUsernameService {
    #[must_use]
    pub fn from_home_authority(
        service: &crate::HomeMigrationService,
        backend: Arc<dyn UsernameHomeBackend>,
        center: super::CenterPin,
    ) -> Self {
        Self::new(Arc::clone(&service.node), backend, center)
    }
    pub(crate) fn matches_node(&self, node: &str, key: &str) -> bool {
        self.node.node_id() == node && self.node.public_key() == key
    }
    #[must_use]
    pub fn new(
        node: Arc<MigrationNode>,
        backend: Arc<dyn UsernameHomeBackend>,
        center: super::CenterPin,
    ) -> Self {
        Self { node, backend, center }
    }

    /// # Errors
    /// Refuses unbound sessions, wrong roots/homes, missing current native authority and genesis.
    pub fn execute(
        &self,
        router: &RouterCore,
        store: &RouterRedbStore,
        source: &RootQualifiedDeviceRef,
        request: wire::NativeUsernameRequest,
        now: u64,
    ) -> Result<wire::NativeUsernameReply, NodeCoreError> {
        request.validate().map_err(|e| NodeCoreError::InvalidConfiguration(e.to_string()))?;
        let home_local = action_is_home_local(&request.action);
        if !wire::enabled() || (!home_local && request.center != self.center.public_identity()) {
            return Ok(wire::NativeUsernameReply::Refused {
                failure: super::failure(wire::DirectoryCode::OwnershipMismatch),
            });
        }
        if let Some(declaration) = &request.declaration {
            if declaration.body.account_anchor != source.root_commitment()
                || declaration.body.home_node != self.node.node_id()
            {
                return Err(NodeCoreError::Unauthorized(
                    "username declaration owner mismatch".into(),
                ));
            }
            router.ensure_home_genesis(store, &self.node, declaration, now)?;
        }
        if let wire::NativeUsernameAction::Mutate { operation, .. }
        | wire::NativeUsernameAction::Recover { operation, .. } = &request.action
            && operation.body.principal_commitment != source.root_commitment()
        {
            return Err(NodeCoreError::Unauthorized("username operation owner mismatch".into()));
        }
        let _lease = store.acquire_home_operation(source.root_commitment())?;
        let authority = router
            .custody_record(source.root_commitment(), now)?
            .ok_or_else(|| NodeCoreError::Unauthorized("reach authority unavailable".into()))?;
        router.verify_custody_possession_authority(&authority, now, true)?;
        let history = if home_local && store.migration_home(source.root_commitment())?.is_none() {
            None
        } else {
            Some(self.history(router, store, source.root_commitment(), now)?)
        };
        if let wire::NativeUsernameAction::ReachSet { policy } = &request.action {
            if source.device_id()
                != authority.record.body.master_certificate.body.primary_device_ref.device_id
            {
                return Err(NodeCoreError::Unauthorized("reach requires primary".into()));
            }
            ramflux_crypto::account_reach::verify_reach_policy(policy, &authority.record)
                .map_err(|error| NodeCoreError::Unauthorized(error.to_string()))?;
        }
        self.backend.execute(
            UsernameHomeCall { request, history, authority: authority.record },
            Instant::now() + Duration::from_secs(10),
        )
    }

    /// Internal federation read never creates a missing genesis or imports client history.
    /// # Errors
    /// Refuses inactive roots, stale native authority, unknown history and nonterminal homes.
    pub fn history(
        &self,
        router: &RouterCore,
        store: &RouterRedbStore,
        root: &str,
        now: u64,
    ) -> Result<home::ResolveResult, NodeCoreError> {
        let _lease = store.acquire_home_operation(root)?;
        let publication = router.custody_record(root, now)?.ok_or_else(|| {
            NodeCoreError::Unauthorized("native username root unavailable".into())
        })?;
        router.verify_custody_possession_authority(&publication, now, true)?;
        let history = store.resolve_migration_home(root, None, home::MAX_CHAIN_RECORDS)?;
        let first = history.predecessors.first().unwrap_or(&history.home);
        let verified = ramflux_crypto::home_migration::verify_home_chain(&history, first, now)
            .map_err(|e| NodeCoreError::Unauthorized(e.to_string()))?;
        if verified.home() != (self.node.node_id(), self.node.public_key()) {
            return Err(NodeCoreError::Unauthorized(
                "username reporter is not terminal home".into(),
            ));
        }
        Ok(history)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::custody_sessions::Driver;
    use crate::{CustodyService, MigrationEndpoints};
    use ramflux_crypto::custody::verify_record;
    use ramflux_protocol::custody::CustodyServerFrame;
    use std::sync::Mutex;

    const NOW: u64 = 1_760_000_000;

    struct RecordingBackend {
        calls: Mutex<Vec<UsernameHomeCall>>,
    }

    impl UsernameHomeBackend for RecordingBackend {
        fn execute(
            &self,
            call: UsernameHomeCall,
            _deadline: Instant,
        ) -> Result<wire::NativeUsernameReply, NodeCoreError> {
            let reply = match &call.request.action {
                wire::NativeUsernameAction::RelationshipReport { .. } => {
                    wire::NativeUsernameReply::Relationship {
                        revision: 1,
                        conflict: false,
                        decisions: Vec::new(),
                    }
                }
                wire::NativeUsernameAction::ReplyAuthorize {
                    accepted,
                    peer_root,
                    conversation_id,
                    operation_id,
                } => wire::NativeUsernameReply::ReplyAuthorized {
                    permission: ramflux_protocol::account_reach::ReplyPermission {
                        owner_root: call.authority.body.account_anchor.clone(),
                        peer_root: peer_root.clone(),
                        conversation_id: conversation_id.clone(),
                        operation_id: operation_id.clone(),
                        accepted: *accepted,
                        revision: 1,
                    },
                },
                wire::NativeUsernameAction::ReplyDelete { peer_root } => {
                    wire::NativeUsernameReply::ReplyDeleted { peer_root: peer_root.clone() }
                }
                _ => wire::NativeUsernameReply::Refused {
                    failure: super::super::failure(wire::DirectoryCode::DirectoryUnavailable),
                },
            };
            self.calls.lock().map_err(|_| NodeCoreError::Redb("backend lock".into()))?.push(call);
            Ok(reply)
        }
    }

    fn center_pin(host: &str, key_byte: u8) -> super::super::CenterPin {
        super::super::CenterPin {
            url: format!("https://{host}"),
            id: host.to_owned(),
            public_key: ramflux_protocol::encode_base64url([key_byte; 32]),
            generation: 1,
            ca_file: std::path::PathBuf::new(),
            tls_server_name: host.to_owned(),
        }
    }

    type Setup = (
        RouterCore,
        RouterRedbStore,
        RootQualifiedDeviceRef,
        Arc<RecordingBackend>,
        NativeUsernameService,
    );

    fn setup_service() -> std::result::Result<Setup, Box<dyn std::error::Error>> {
        let path = ramflux_test_support::TestPath::new()?.child("native-username-home-local.redb");
        let store = RouterRedbStore::open_without_wal(&path)?;
        let router = RouterCore::new();
        store.bootstrap_router(&router)?;

        let human = Driver::new("home-local-human", 21)?;
        let custody = CustodyService::new(human.node.clone(), false, &store, NOW)?;
        assert!(matches!(
            human.run(&custody, &router, &store, human.publish())?,
            CustodyServerFrame::Published { .. }
        ));
        let verified = verify_record(&human.publication.record, NOW, None, None)?;
        let device = &human.publication.record.body.devices[0];
        let source = RootQualifiedDeviceRef::from_custody_record(&verified, &device.device_id)?;
        assert!(
            store.migration_home(source.root_commitment())?.is_none(),
            "precondition: account has no migration_home genesis row yet"
        );

        let mig_node = MigrationNode::new(
            human.node.envelope().clone(),
            [8; 32],
            MigrationEndpoints {
                gateway_tcp_addr: "127.0.0.1:443".into(),
                federation_endpoint: "https://node".into(),
                discovery_hash: ramflux_protocol::encode_base64url([1; 32]),
                server_record_hash: ramflux_protocol::encode_base64url([2; 32]),
            },
            NOW,
        )?;
        let backend = Arc::new(RecordingBackend { calls: Mutex::new(Vec::new()) });
        let service = NativeUsernameService::new(
            Arc::new(mig_node),
            backend.clone(),
            center_pin("central-qa.example.org", 0x41),
        );
        Ok((router, store, source, backend, service))
    }

    #[test]
    fn home_local_relationship_report_succeeds_with_mismatched_center_and_no_migration_genesis_while_center_actions_refuse()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let (router, store, source, backend, service) = setup_service()?;
        let client_mismatched_center =
            center_pin("central-prod.example.org", 0x52).public_identity();
        let peer_root = ramflux_protocol::encode_base64url([0x77; 32]);

        let report_reply = service.execute(
            &router,
            &store,
            &source,
            wire::NativeUsernameRequest {
                center: client_mismatched_center.clone(),
                declaration: None,
                action: wire::NativeUsernameAction::RelationshipReport {
                    expected_revision: 0,
                    accepted: vec![peer_root.clone()],
                    blocked: Vec::new(),
                    decisions: Vec::new(),
                },
            },
            NOW,
        )?;
        assert!(
            matches!(
                report_reply,
                wire::NativeUsernameReply::Relationship { revision: 1, conflict: false, .. }
            ),
            "home-local RelationshipReport must succeed with mismatched center pin: {report_reply:?}"
        );
        {
            let recorded = backend.calls.lock().map_err(|_| "lock")?;
            assert_eq!(recorded.len(), 1);
            assert!(recorded[0].history.is_none());
            assert_eq!(recorded[0].authority.body.account_anchor, source.root_commitment());
        }

        let delete_reply = service.execute(
            &router,
            &store,
            &source,
            wire::NativeUsernameRequest {
                center: client_mismatched_center.clone(),
                declaration: None,
                action: wire::NativeUsernameAction::ReplyDelete { peer_root },
            },
            NOW,
        )?;
        assert!(matches!(delete_reply, wire::NativeUsernameReply::ReplyDeleted { .. }));

        let resolve_reply = service.execute(
            &router,
            &store,
            &source,
            wire::NativeUsernameRequest {
                center: client_mismatched_center.clone(),
                declaration: None,
                action: wire::NativeUsernameAction::Resolve {
                    name: "alice".into(),
                    nonce: ramflux_protocol::encode_base64url([0x99; 32]),
                },
            },
            NOW,
        )?;
        assert!(
            matches!(
                resolve_reply,
                wire::NativeUsernameReply::Refused {
                    failure: wire::DirectoryFailure {
                        code: wire::DirectoryCode::OwnershipMismatch,
                        ..
                    }
                }
            ),
            "negative control: centre-bound Resolve must still reject mismatched center pin: {resolve_reply:?}"
        );

        let stranger = Driver::new("unregistered-stranger", 55)?;
        let stranger_verified = verify_record(&stranger.publication.record, NOW, None, None)?;
        let stranger_source = RootQualifiedDeviceRef::from_custody_record(
            &stranger_verified,
            &stranger.publication.record.body.devices[0].device_id,
        )?;
        let unauthorized = service.execute(
            &router,
            &store,
            &stranger_source,
            wire::NativeUsernameRequest {
                center: client_mismatched_center,
                declaration: None,
                action: wire::NativeUsernameAction::RelationshipReport {
                    expected_revision: 0,
                    accepted: Vec::new(),
                    blocked: Vec::new(),
                    decisions: Vec::new(),
                },
            },
            NOW,
        );
        assert!(
            matches!(unauthorized, Err(NodeCoreError::Unauthorized(_))),
            "negative control: unregistered account root must fail closed: {unauthorized:?}"
        );
        Ok(())
    }
}

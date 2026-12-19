// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

mod account_delete;
mod admin_http;
mod attachment_reader;
mod attachment_renewal;
mod discovery;
mod dm_order;
#[cfg(test)]
mod durable_ingress_registry;
mod durable_mode;
mod flow;
mod helpers;
mod home_migration;
mod http_connections;
mod http_limits;
#[cfg(test)]
mod http_listener_tests;
#[cfg(test)]
mod http_request_limits_tests;
mod http_response;
#[cfg(test)]
mod http_worker_tests;
mod inbound_trust;
mod ingress_limits;
mod ingress_policy;
#[cfg(feature = "itest-http")]
mod itest_http;
mod key_migration;
mod mesh;
mod mesh_auth;
mod node_directory;
mod node_push;
mod node_report;
mod pairing_full;
mod pairing_http;
mod pairing_scratch;
mod peer_pin;
mod public_http;
mod public_source_limits;
mod source_home;
mod state;
#[cfg(test)]
mod test_certificates;
#[cfg(test)]
mod test_directories;
#[cfg(unix)]
mod username_directory;

use std::sync::Arc;

pub(crate) use admin_http::{FederationAdminHttpContext, serve_admin_http};
pub(crate) use discovery::{federation_discovery_surface, federation_node_signing_seed};
pub(crate) use flow::{
    handle_s8_forward_envelope, handle_s8_receive_envelope, handle_s12_discovery_resolve,
    start_outbound_spool_retry_loop,
};
pub(crate) use helpers::{
    mesh_tls_config, mesh_transport_error, notify_gateway_federated_deliver, now_unix_seconds,
    router_get_json, router_mesh_client, router_post_json,
};
#[cfg(feature = "itest-http")]
pub(crate) use itest_http::serve_itest_http;
pub(crate) use mesh::serve_federation_mesh_mtls;
pub(crate) use state::{
    FederationAdminDiscoverRequest, FederationAdminPeerRequest, FederationAdminPeerResponse,
    FederationDiscoverySurface, FederationMeshObservability, MeshInboundTransport,
    RouterAsyncMeshClient, RouterMeshClient, S12DiscoveryResolveRequest,
    SharedFederationTrustState, SharedMeshObservability,
};
#[cfg(feature = "itest-http")]
pub(crate) use state::{ItestMvp4CanDeliverResponse, ItestMvp4TrustStatusRequest};

fn main() {
    if let Err(error) = run_service("ramflux-federation") {
        eprintln!("ramflux-federation: {error}");
        std::process::exit(2);
    }
}

#[allow(clippy::too_many_lines, reason = "startup coordinates federation runtime services")]
fn run_service(service: &'static str) -> Result<(), ramflux_node_core::NodeCoreError> {
    ramflux_node_core::home_migration_enabled()?;
    ramflux_node_core::device_pairing_enabled()?;
    if std::env::args().any(|arg| arg == "--health-check") {
        println!("{service}:healthy");
        return Ok(());
    }
    let shutdown = ramflux_node_core::ServiceShutdown::install(service)?;
    let _tracing_guard = init_tracing();
    if let Some(config) =
        ramflux_node_core::load_config_from_args_reporting(std::env::args().skip(1), service)?
    {
        #[cfg(unix)]
        if username_directory::start(&config)? {
            return shutdown.wait_and_finalize(|| Ok(()));
        }
        validate_migration_config(&config)?;
        let redb_path = ramflux_node_core::effective_redb_path(&config);
        let mut store = ramflux_node_core::FederationRedbStore::open(&redb_path)?;
        let mut state = match store.load_state()? {
            Some(state) => state,
            None => ramflux_node_core::FederationTrustState::new(),
        };
        if let Some(path) = std::env::args().skip_while(|arg| arg != "--export-signing-seed").nth(1)
        {
            ramflux_node_core::NodeSecret::require_external_path(
                std::path::Path::new(&path),
                std::path::Path::new(&redb_path),
            )?;
            key_migration::export(&state, &path)?;
            return Ok(());
        }
        let node_signing_seed = load_mounted_identity(&mut store, &mut state, &redb_path)?;
        tracing::info!(service, node_id = config.node_id, "federation trust store initialized");
        let ingress_limits = ingress_policy::load(&store)?;
        tracing::info!(?ingress_limits, "federation ingress limits in force");
        let state = Arc::new(SharedFederationTrustState::new(state));
        let store = Arc::new(store);
        let router = Arc::new(router_mesh_client(&config)?);
        let mesh_observability = Arc::new(FederationMeshObservability::default());
        let discovery = federation_discovery_surface(&config, node_signing_seed);
        node_report::start(&config, &discovery, node_signing_seed)?;
        node_push::start(&discovery, node_signing_seed).map_err(|error| {
            ramflux_node_core::NodeCoreError::InvalidConfiguration(format!("push_central: {error}"))
        })?;
        #[cfg(unix)]
        username_directory::start_home(&config, Arc::clone(&router), &discovery).map_err(
            |error| {
                ramflux_node_core::NodeCoreError::InvalidConfiguration(format!(
                    "username home: {error}"
                ))
            },
        )?;
        start_outbound_spool_retry_loop(
            Arc::clone(&store),
            Arc::clone(&state),
            Arc::clone(&router),
            node_signing_seed,
            &discovery,
        );
        serve_federation_mesh_mtls(
            &config,
            &state,
            &store,
            &router,
            &mesh_observability,
            &discovery,
        )?;
        serve_public_surface(&router, &discovery)?;
        let admin_addr = ramflux_node_core::environment::var("RAMFLUX_FEDERATION_ADMIN_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:18089".to_owned());
        serve_admin_http(
            &admin_addr,
            FederationAdminHttpContext {
                store: Arc::clone(&store),
                state: Arc::clone(&state),
                router: Arc::clone(&router),
                discovery: discovery.clone(),
                mesh_observability: Arc::clone(&mesh_observability),
                admin_token: ramflux_node_core::environment::var("RAMFLUX_FEDERATION_ADMIN_TOKEN")
                    .ok(),
            },
        )?;
        #[cfg(feature = "itest-http")]
        if ramflux_node_core::environment::var("RAMFLUX_ITEST_HTTP").as_deref() == Ok("1") {
            start_itest_http(&store, &state, &router, &discovery, &mesh_observability)?;
        }
        if std::env::args().any(|arg| arg == "--once") {
            return Ok(());
        }
        return finish_shutdown(shutdown, store, state, router, mesh_observability, discovery);
    }
    tracing::info!(
        service,
        version = ramflux_node_core::version::VERSION_SHA,
        "service initialized"
    );
    if std::env::args().any(|arg| arg == "--once") {
        return Ok(());
    }
    shutdown.wait_and_finalize(|| Ok(()))
}

fn serve_public_surface(
    router: &Arc<RouterMeshClient>,
    discovery: &FederationDiscoverySurface,
) -> Result<(), ramflux_node_core::NodeCoreError> {
    let public_addr = ramflux_node_core::environment::var("RAMFLUX_FEDERATION_PUBLIC_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:18082".to_owned());
    public_http::serve_public_http(
        &public_addr,
        public_http::public_context(Arc::clone(router), discovery.clone())?,
    )
    .map(|_| ())
}

fn finish_shutdown(
    shutdown: ramflux_node_core::ServiceShutdown,
    store: Arc<ramflux_node_core::FederationRedbStore>,
    state: Arc<SharedFederationTrustState>,
    router: Arc<RouterMeshClient>,
    observability: SharedMeshObservability,
    discovery: FederationDiscoverySurface,
) -> Result<(), ramflux_node_core::NodeCoreError> {
    shutdown.wait_and_finalize(move || {
        if Arc::strong_count(&store) != 1 {
            return Err(ramflux_node_core::NodeCoreError::ServiceShutdown(
                "store owners remain after connection drain".into(),
            ));
        }
        drop((store, state, router, observability, discovery));
        Ok(())
    })
}

#[cfg(feature = "itest-http")]
fn start_itest_http(
    store: &Arc<ramflux_node_core::FederationRedbStore>,
    state: &Arc<SharedFederationTrustState>,
    router: &Arc<RouterMeshClient>,
    discovery: &FederationDiscoverySurface,
    mesh_observability: &SharedMeshObservability,
) -> Result<(), ramflux_node_core::NodeCoreError> {
    let store = Arc::clone(store);
    let state = Arc::clone(state);
    let router = Arc::clone(router);
    let discovery = discovery.clone();
    let observability = Arc::clone(mesh_observability);
    ramflux_node_core::spawn_service_worker("ramflux-federation-itest-http", move |_| {
        if let Err(error) = serve_itest_http(&store, &state, &router, &discovery, &observability) {
            tracing::error!(%error, "federation itest HTTP listener stopped");
        }
    })
}

fn load_mounted_identity(
    store: &mut ramflux_node_core::FederationRedbStore,
    state: &mut ramflux_node_core::FederationTrustState,
    redb_path: &std::path::Path,
) -> Result<[u8; 32], ramflux_node_core::NodeCoreError> {
    let secret_path =
        ramflux_node_core::environment::var_os("RAMFLUX_FEDERATION_NODE_SIGNING_SEED_FILE")
            .ok_or_else(|| {
                ramflux_node_core::NodeCoreError::Unauthorized(
                    "mounted federation secret required".into(),
                )
            })?;
    ramflux_node_core::NodeSecret::require_external_path(
        std::path::Path::new(&secret_path),
        redb_path,
    )?;
    let had_legacy_seed = state.node_signing_seed().is_some();
    let node_signing_seed = federation_node_signing_seed(state)?;
    store.verify_mounted_signing_identity(node_signing_seed)?;
    store.save_state(state)?;
    if had_legacy_seed {
        store.compact_migrated_secrets()?;
    }
    Ok(node_signing_seed)
}

fn init_tracing() -> tracing_appender::non_blocking::WorkerGuard {
    let (writer, guard) = tracing_appender::non_blocking(std::io::stdout());
    let filter = tracing_subscriber::EnvFilter::try_from_env("RUST_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).with_target(false).with_writer(writer).init();
    guard
}

fn validate_migration_config(
    config: &ramflux_node_core::NodeServiceConfig,
) -> Result<(), ramflux_node_core::NodeCoreError> {
    if ramflux_node_core::home_migration_enabled()? {
        validate_enabled_migration_config(config)?;
    }
    Ok(())
}

fn validate_enabled_migration_config(
    config: &ramflux_node_core::NodeServiceConfig,
) -> Result<(), ramflux_node_core::NodeCoreError> {
    let signer = ramflux_node_core::require_node_service_signing_key(config)?;
    let mounted =
        ramflux_node_core::NodeSecret::required_env("RAMFLUX_FEDERATION_NODE_SIGNING_SEED_FILE")?;
    let public = mounted.with_bytes(ramflux_crypto::public_key_base64url_from_seed);
    if signer.public_key_base64url() != public {
        return Err(ramflux_node_core::NodeCoreError::InvalidConfiguration(
            "migration node signer differs from federation identity".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod release_tests {
    #[test]
    fn migration_env_enabled_refuses_startup_while_release_gate_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        if std::env::var_os("RAMFLUX_RELEASE_TEST_CHILD").is_some() {
            // Keep the P1 regression name as the release interlock's opt-in matrix.
            let enabled = std::env::var("RAMFLUX_HOME_MIGRATION_ENABLED").as_deref() == Ok("1");
            assert_eq!(ramflux_node_core::home_migration_enabled()?, enabled);
            return Ok(());
        }
        for flag in [None, Some("0"), Some("1")] {
            let mut command = std::process::Command::new(std::env::current_exe()?);
            command.args(["--exact", "release_tests::migration_env_enabled_refuses_startup_while_release_gate_closed"])
                .env("RAMFLUX_RELEASE_TEST_CHILD", "1").env_remove("RAMFLUX_HOME_MIGRATION_ENABLED");
            if let Some(flag) = flag {
                command.env("RAMFLUX_HOME_MIGRATION_ENABLED", flag);
            }
            let output = command.output()?;
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            assert!(
                String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"),
                "child must run exactly one test: {}",
                String::from_utf8_lossy(&output.stdout)
            );
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "migration_startup_tests.rs"]
mod migration_startup_tests;

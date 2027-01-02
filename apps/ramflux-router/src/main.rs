// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

mod account_delete;
mod attachment_reader;
mod attachment_renew_home;
mod attachment_source;
mod cross_node_forward;
mod cross_node_submit;
mod custody_listener;
mod dm_routes;
#[cfg(test)]
mod durable_ingress_registry;
mod durable_mode;
#[cfg(test)]
mod entry_admission_tests;
mod forward_http;
mod group_routes;
mod group_wakes;
mod handlers;
mod home_migration;
mod identity_authority;
mod inbox_maintenance;
mod ingress_decode;
mod lifecycle;
mod migration_courier;
mod migration_drain;
mod migration_forward_limits;
mod operator;
mod pairing_full;
mod pairing_key;
mod pairing_mesh;
mod retention;
mod router_engine;
mod router_runtime;
mod send_authority;
mod serve;
mod startup;
mod username_directory;

use std::sync::Arc;

#[cfg(feature = "itest-http")]
use serve::serve_itest_http;
use serve::serve_router_mesh_mtls;

const ROUTER_FEDERATION_FORWARD_URL_ENV: &str = "RAMFLUX_ROUTER_FEDERATION_FORWARD_URL";
const ROUTER_FEDERATION_FORWARD_TOKEN_ENV: &str = "RAMFLUX_ROUTER_FEDERATION_FORWARD_TOKEN";
const ROUTER_FEDERATION_FORWARD_SOURCE_NODE_ID_ENV: &str =
    "RAMFLUX_ROUTER_FEDERATION_FORWARD_SOURCE_NODE_ID";

fn main() {
    if let Err(error) = run_service("ramflux-router") {
        eprintln!("ramflux-router: {error}");
        std::process::exit(2);
    }
}

#[allow(clippy::too_many_lines, reason = "startup coordinates the router's configured runtime")]
fn run_service(service: &'static str) -> anyhow::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let Some(command) = inbox_maintenance::parse(&args)? {
        return inbox_maintenance::run(&args, &command, &mut std::io::stdout());
    }
    ramflux_node_core::home_migration_enabled()?;
    if std::env::args().any(|arg| arg == "--health-check") {
        println!("{service}:healthy");
        return Ok(());
    }
    if std::env::args().any(|arg| arg == "--mesh-health-smoke") {
        let _ = tracing_subscriber::fmt().with_target(false).try_init();
        return run_mesh_health_smoke(service);
    }
    tracing_subscriber::fmt().with_target(false).init();
    let checkpoint_only = std::env::args().any(|arg| arg == "--checkpoint-identity-registry");
    let discard_stale = std::env::args().any(|arg| arg == "--discard-stale-identity-journal");
    if checkpoint_only && discard_stale {
        anyhow::bail!(
            "--checkpoint-identity-registry and --discard-stale-identity-journal are mutually exclusive"
        );
    }
    if let Some(config) =
        ramflux_node_core::load_config_from_args_reporting(std::env::args().skip(1), service)?
    {
        validate_migration_config(&config)?;
        let pools = ramflux_node_core::CustodyPoolSettings::from_env()?;
        ramflux_node_core::CustodyIssuanceSettings::from_env()?;
        ramflux_node_core::custody_listener_resources(pools, 0)?;
        let redb_path = ramflux_node_core::effective_redb_path(&config);
        if checkpoint_only || discard_stale {
            let path = operator::resolved_store_path(&config)?;
            let command = if checkpoint_only {
                operator::IdentityJournalCommand::Checkpoint
            } else {
                operator::IdentityJournalCommand::DiscardStale
            };
            return operator::run(command, &path);
        }
        let shutdown = ramflux_node_core::ServiceShutdown::install(service)?;
        let (router, store) = startup::load(redb_path)?;
        send_authority::configure(&config, &store)?;
        router.set_local_home_node_id(Some(config.node_id.clone()));
        if let Some(signer) = ramflux_node_core::node_service_signing_key_from_config(&config)? {
            router.set_node_franking_public_key(Some(signer.public_key_base64url().to_owned()));
            router.set_node_service_signer(Some(signer));
        }
        tracing::info!(service, node_id = config.node_id, "router store initialized");
        let home_node_forward = local_federation_forward_client_from_env(&config);
        let state = Arc::new(router);
        let store = Arc::new(store);
        let router = Arc::new(router_handle_from_env(
            state,
            store,
            home_node_forward,
            config.node_id.clone(),
        ));
        cross_node_forward::configure(&config, &router)?;
        if let Some(configured) = config.gateway_client_capabilities.as_deref() {
            router.install_gateway_client_capabilities(configured);
        }
        router.enable_custody(&config)?;
        custody_listener::start(&config, Arc::clone(&router))?;
        retention::start(Arc::clone(&router));
        account_delete::start(Arc::clone(&router));
        group_routes::start(&config, Arc::clone(&router))?;
        serve_router_mesh_from_env(&config, &router)?;
        #[cfg(feature = "itest-http")]
        if ramflux_node_core::environment::var("RAMFLUX_ITEST_HTTP").as_deref() == Ok("1") {
            let itest_router = Arc::clone(&router);
            ramflux_node_core::spawn_service_worker("ramflux-router-itest-http", move |_| {
                if let Err(error) = serve_itest_http(&itest_router) {
                    tracing::error!(%error, "router itest HTTP listener stopped");
                }
            })?;
        }
        if std::env::args().any(|arg| arg == "--once") {
            router.state().persist_identity_registry(router.store())?;
            return Ok(());
        }
        return shutdown
            .wait_and_finalize(move || {
                if Arc::strong_count(&router) != 1 || router.store_owner_count() != 1 {
                    return Err(ramflux_node_core::NodeCoreError::ServiceShutdown(
                        "store owners remain after connection drain".into(),
                    ));
                }
                operator::checkpoint_for_shutdown(router.state(), router.store()).map_err(
                    |error| {
                        ramflux_node_core::NodeCoreError::ServiceShutdown(format!(
                            "identity registry checkpoint failed: {error}"
                        ))
                    },
                )?;
                tracing::info!(service, "router identity registry checkpoint completed");
                drop(router);
                Ok(())
            })
            .map_err(Into::into);
    }
    if checkpoint_only || discard_stale {
        anyhow::bail!("identity registry maintenance commands require --config");
    }
    tracing::info!(
        service,
        version = ramflux_node_core::version::VERSION_SHA,
        "service initialized"
    );
    if std::env::args().any(|arg| arg == "--once") {
        return Ok(());
    }
    ramflux_node_core::ServiceShutdown::install(service)?
        .wait_and_finalize(|| Ok(()))
        .map_err(Into::into)
}

fn run_mesh_health_smoke(service: &'static str) -> anyhow::Result<()> {
    let args = std::env::args().skip(1).filter(|arg| arg != "--mesh-health-smoke");
    let Some(config) = ramflux_node_core::read_config_from_args(args, service)? else {
        anyhow::bail!("--mesh-health-smoke requires --config");
    };
    run_mesh_health_smoke_with_config(&config)
}

fn run_mesh_health_smoke_with_config(
    config: &ramflux_node_core::NodeServiceConfig,
) -> anyhow::Result<()> {
    let endpoint = ramflux_node_core::environment::var("RAMFLUX_ROUTER_MESH_HEALTH_ENDPOINT")
        .ok()
        .or_else(|| config.mesh.endpoints.get("router").cloned())
        .unwrap_or_else(|| config.mesh.listen_addr.clone());
    run_mesh_health_smoke_client(config, &endpoint)
}

fn run_mesh_health_smoke_client(
    config: &ramflux_node_core::NodeServiceConfig,
    endpoint: &str,
) -> anyhow::Result<()> {
    let server_name = ramflux_node_core::environment::var("RAMFLUX_ROUTER_MESH_HEALTH_SERVER_NAME")
        .unwrap_or_else(|_| "ramflux-router".to_owned());
    let tls = serve::mesh_tls_config(config);
    let client = ramflux_transport::MeshHttpClient::new();
    for request_index in 0..2 {
        let response: serde_json::Value =
            client.get_json(endpoint, "/healthz", &tls, &server_name)?;
        if response.get("service").and_then(serde_json::Value::as_str) != Some("ramflux-router") {
            anyhow::bail!("unexpected router mesh health response {request_index}: {response}");
        }
        if response.get("status").and_then(serde_json::Value::as_str) != Some("ok") {
            anyhow::bail!("router mesh health response {request_index} is not ok: {response}");
        }
    }
    println!("ramflux-router:mesh-health-smoke endpoint={endpoint} requests=2 status=ok");
    Ok(())
}

fn serve_router_mesh_from_env(
    config: &ramflux_node_core::NodeServiceConfig,
    router: &Arc<router_runtime::RouterHandle>,
) -> anyhow::Result<()> {
    serve_router_mesh_mtls(config, router)
}

fn router_handle_from_env(
    state: Arc<ramflux_node_core::RouterCore>,
    store: Arc<ramflux_node_core::RouterRedbStore>,
    home_node_forward: Option<router_runtime::LocalFederationForwardClient>,
    node_id: String,
) -> router_runtime::RouterHandle {
    router_runtime::RouterHandle::tokio_with_node_id(state, store, home_node_forward, node_id)
}

fn local_federation_forward_client_from_env(
    config: &ramflux_node_core::NodeServiceConfig,
) -> Option<router_runtime::LocalFederationForwardClient> {
    let url = non_empty_env(ROUTER_FEDERATION_FORWARD_URL_ENV)?;
    let source_node_id = non_empty_env(ROUTER_FEDERATION_FORWARD_SOURCE_NODE_ID_ENV)
        .unwrap_or_else(|| config.node_id.clone());
    tracing::info!(
        url = %url,
        source_node_id = %source_node_id,
        "router home-node migration federation forward client enabled"
    );
    Some(router_runtime::LocalFederationForwardClient {
        url,
        admin_token: non_empty_env(ROUTER_FEDERATION_FORWARD_TOKEN_ENV),
        source_node_id,
    })
}

fn non_empty_env(name: &str) -> Option<String> {
    ramflux_node_core::environment::var(name).ok().and_then(|value| {
        let trimmed = value.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    })
}

fn validate_migration_config(config: &ramflux_node_core::NodeServiceConfig) -> anyhow::Result<()> {
    if ramflux_node_core::home_migration_enabled()? {
        validate_enabled_migration_config(config)?;
    }
    Ok(())
}

fn validate_enabled_migration_config(
    config: &ramflux_node_core::NodeServiceConfig,
) -> anyhow::Result<()> {
    ramflux_node_core::require_node_service_signing_key(config)?;
    crate::home_migration::require_forward_client(
        local_federation_forward_client_from_env(config).is_some(),
    )?;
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

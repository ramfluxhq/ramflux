// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

mod turn_control;

fn main() {
    if let Err(error) = run_service("ramflux-signaling") {
        eprintln!("ramflux-signaling: {error}");
        std::process::exit(2);
    }
}

fn run_service(service: &'static str) -> anyhow::Result<()> {
    if std::env::args().any(|arg| arg == "--health-check") {
        println!("{service}:healthy");
        return Ok(());
    }
    let shutdown = ramflux_node_core::ServiceShutdown::install(service)?;
    tracing_subscriber::fmt().with_target(false).init();
    if let Some(config) =
        ramflux_node_core::load_config_from_args(std::env::args().skip(1), service)?
    {
        let redb_path = ramflux_node_core::effective_redb_path(&config);
        let store = ramflux_node_core::SignalingRedbStore::open(redb_path)?;
        let state = match store.load_state()? {
            Some(state) => state,
            None => ramflux_node_core::SignalingState::new(),
        };
        store.save_state(&state)?;
        tracing::info!(service, node_id = config.node_id, "signaling state initialized");
        turn_control::start(&config)?;
        tracing::info!(
            service,
            version = ramflux_node_core::version::VERSION_SHA,
            "service initialized"
        );
        if std::env::args().any(|arg| arg == "--once") {
            return Ok(());
        }
        return shutdown
            .wait_and_finalize(move || {
                drop((state, store));
                Ok(())
            })
            .map_err(Into::into);
    }
    tracing::info!(
        service,
        version = ramflux_node_core::version::VERSION_SHA,
        "service initialized"
    );
    if std::env::args().any(|arg| arg == "--once") {
        return Ok(());
    }
    shutdown.wait_and_finalize(|| Ok(())).map_err(Into::into)
}

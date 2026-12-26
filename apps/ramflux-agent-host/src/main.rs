// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC
use clap::Parser;
use ramflux_agent_host::{
    AgentHost, BridgeEngine, Config, CredentialVault, EngineConfig, EngineProvider, Error,
    PrxEngine, RuleEngine, SyncTask, import_provisioning_bundle, unlock_provisioned_account,
};
use std::path::PathBuf;
mod reconnect;
mod supervision;
#[derive(Parser)]
#[command(about = "Deterministic headless participant using an existing rfd account")]
struct Args {
    #[arg(long)]
    config: PathBuf,
    #[arg(long)]
    provisioning_bundle: Option<PathBuf>,
    /// rfd owns account unlock and keeps stdin open for the child's lifetime.
    #[arg(long)]
    supervised: bool,
    #[cfg(feature = "itest-memory-vault")]
    #[arg(long)]
    itest_memory_vault: bool,
}
#[tokio::main]
async fn main() -> std::process::ExitCode {
    match Box::pin(run()).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("agent host stopped: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
async fn run() -> ramflux_agent_host::Result<()> {
    use tracing_subscriber::prelude::*;
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_ansi(false)
                .with_filter(tracing_subscriber::filter::filter_fn(|metadata| {
                    metadata.target() == "ramflux_agent_host::bridge::delivery"
                })),
        )
        .try_init()
        .map_err(|_| Error::Config)?;
    let args = Args::parse();
    let config = Config::load(&args.config)?;
    if args.supervised && args.provisioning_bundle.is_some() {
        return Err(Error::Config);
    }
    if !args.supervised {
        #[cfg(feature = "itest-memory-vault")]
        let vault = if args.itest_memory_vault {
            CredentialVault::itest_memory()
        } else {
            CredentialVault::production()
        };
        #[cfg(not(feature = "itest-memory-vault"))]
        let vault = CredentialVault::production();
        if let Some(path) = &args.provisioning_bundle {
            import_provisioning_bundle(&vault, path, &config.account_id)?;
        }
        unlock_provisioned_account(&vault, &config.socket, &config.account_id).await?;
    }
    if let Some(EngineConfig::Bridge { bridge }) = &config.engine {
        let provider = BridgeEngine::new(bridge, &config.account_id)?;
        let sync = bridge.sync.as_ref().map(|sync| {
            SyncTask::spawn(sync, &config.state_file, &config.socket, &config.account_id)
        });
        let result = Box::pin(run_provider(config, provider, args.supervised)).await;
        if let Some(sync) = sync {
            if args.supervised {
                drop(sync);
            } else {
                sync.shutdown().await;
            }
        }
        result
    } else if let Some(EngineConfig::Prx { prx }) = &config.engine {
        let provider = PrxEngine::new(prx, config.max_pending_turns)?;
        let sync = SyncTask::spawn(prx, &config.state_file, &config.socket, &config.account_id);
        let result = Box::pin(run_provider(config, provider, args.supervised)).await;
        if args.supervised {
            drop(sync);
        } else {
            sync.shutdown().await;
        }
        result
    } else {
        let provider = RuleEngine::new(&config)?;
        Box::pin(run_provider(config, provider, args.supervised)).await
    }
}
async fn run_provider(
    config: Config,
    provider: impl EngineProvider,
    supervised: bool,
) -> ramflux_agent_host::Result<()> {
    let mut host = AgentHost::new(config.clone(), provider)?;
    let mut backoff = reconnect::ReconnectBackoff::default();
    let mut owner = None;
    let parent = supervision::parent_closed(supervised);
    tokio::pin!(parent);
    loop {
        let started = std::time::Instant::now();
        // The attempt future borrows `host`. Drop it before `stop_host` borrows `host` again.
        let outcome = tokio::select! {
            result = reconnect::one_attempt(&config, &mut host, &mut owner) => result,
            result = tokio::signal::ctrl_c() => {
                result.map_err(|_| Error::State)?;
                return finish_provider(&mut host, supervised).await;
            }
            result = &mut parent => { result?; return finish_provider(&mut host, supervised).await; }
        };
        let error = match outcome {
            Err(error) if !error.stops_host() => error,
            Err(error) => return stop_host(&mut host, error).await,
            Ok(()) => return Ok(()),
        };
        let delay = backoff.failed(started.elapsed());
        // No response bodies, plaintext, credentials or endpoint paths enter logs.
        eprintln!("agent host reconnecting: {error}; retry in {}s", delay.as_secs());
        if backoff.failures() >= 4 {
            eprintln!(
                "agent host retry backoff: {} consecutive failures; next attempt in {}s",
                backoff.failures(),
                delay.as_secs()
            );
        }
        let wait = tokio::select! {
            wait = reconnect::wait_and_forward(&config, &mut host, &mut owner, delay) => wait?,
            result = &mut parent => { result?; return finish_provider(&mut host, supervised).await; }
        };
        if wait == reconnect::Wait::Stop {
            return finish_provider(&mut host, supervised).await;
        }
    }
}

async fn finish_provider(
    host: &mut AgentHost<impl EngineProvider>,
    supervised: bool,
) -> ramflux_agent_host::Result<()> {
    // Parent death may also remove the bus. Cancellation is bounded before process teardown.
    if supervised {
        let _ =
            tokio::time::timeout(std::time::Duration::from_millis(400), host.cancel_live_runs())
                .await;
    }
    Ok(())
}

async fn stop_host(
    host: &mut AgentHost<impl EngineProvider>,
    error: Error,
) -> ramflux_agent_host::Result<()> {
    if matches!(error, Error::IdentityLost)
        && let Err(cancel_error) = host.cancel_live_runs().await
    {
        eprintln!("prx run cancel was not stored: {cancel_error}");
    }
    Err(error)
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Local-gateway-only relay credentials. Coturn owns all STUN/TURN data sockets.
use ramflux_node_core::{
    NodeServiceConfig, TurnCredentialError, TurnCredentialIssuer, TurnCredentialService,
};
use std::io::Read as _;
use std::sync::{Arc, Mutex};

struct State {
    credentials: TurnCredentialService,
    issuer: TurnCredentialIssuer,
}

pub(super) fn start(config: &NodeServiceConfig) -> anyhow::Result<()> {
    let secret = ramflux_node_core::environment::var_os("RAMFLUX_TURN_SECRET_FILE");
    let urls = ramflux_node_core::environment::var("RAMFLUX_TURN_URLS").ok();
    let (secret, urls) = match (secret, urls) {
        (None, None) => return Ok(()),
        (Some(secret), Some(urls)) => (secret, urls),
        _ => anyhow::bail!("TURN secret file and URLs must be configured together"),
    };
    let issuer =
        TurnCredentialIssuer::from_file(secret, urls.split(',').map(str::to_owned).collect())?;
    let tls = ramflux_transport::MeshTlsConfig {
        ca_cert: config.mesh.ca_cert.clone().into(),
        service_cert: config.mesh.service_cert.clone().into(),
        service_key: config.mesh.service_key.clone().into(),
    };
    let server = ramflux_transport::MeshTlsServer::bind(&config.mesh.listen_addr, &tls)?;
    server.set_nonblocking(true)?;
    let server = Arc::new(server);
    let state =
        Arc::new(Mutex::new(State { credentials: TurnCredentialService::default(), issuer }));
    for _ in 0..4 {
        let server = Arc::clone(&server);
        let state = Arc::clone(&state);
        let node_id = config.node_id.clone();
        ramflux_node_core::spawn_service_worker("signaling-turn-control", move |shutdown| {
            while !shutdown.is_cancelled() {
                match server.accept_authenticated() {
                    Ok(accepted) => {
                        // Deliberately omit error/source/body: credentials and device identifiers
                        // must never appear in logs, including transport/parse error messages.
                        if serve(accepted, &node_id, &state).is_err() {
                            tracing::debug!("TURN control request refused");
                        }
                    }
                    Err(ramflux_transport::TransportError::Io(error))
                        if error.kind() == std::io::ErrorKind::WouldBlock =>
                    {
                        std::thread::park_timeout(std::time::Duration::from_millis(25));
                    }
                    Err(_) => tracing::debug!("TURN control connection refused"),
                }
            }
        })?;
    }
    tracing::info!("authenticated TURN credential control initialized");
    Ok(())
}

fn serve(
    accepted: ramflux_transport::MeshTlsAcceptedStream,
    node_id: &str,
    state: &Mutex<State>,
) -> anyhow::Result<()> {
    let peer = ramflux_node_core::parse_mesh_spiffe_uri(
        accepted.peer_spiffe_uri.as_deref().unwrap_or_default(),
    )?;
    anyhow::ensure!(
        peer.node_id == node_id && peer.service_id == "ramflux-gateway",
        "TURN control identity refused"
    );
    let mut stream = accepted.stream;
    stream.sock.set_read_timeout(Some(std::time::Duration::from_secs(2)))?;
    stream.sock.set_write_timeout(Some(std::time::Duration::from_secs(2)))?;
    let Some(request) =
        ramflux_transport::read_mesh_http_request_limited(&mut (&mut stream).take(8192), 4096)?
    else {
        return Ok(());
    };
    if request.method != "POST" || request.path != ramflux_protocol::TURN_CREDENTIAL_PATH {
        ramflux_transport::write_mesh_text_response(
            &mut stream,
            "400 Bad Request",
            "invalid TURN control",
        )?;
        return Ok(());
    }
    let response = apply(state, &request.body);
    match response {
        Ok(response) => {
            ramflux_transport::write_mesh_json_response(&mut stream, "200 OK", &response)?;
        }
        Err(error)
            if matches!(
                error.downcast_ref::<TurnCredentialError>(),
                Some(TurnCredentialError::RateLimited)
            ) =>
        {
            ramflux_transport::write_mesh_text_response(
                &mut stream,
                "429 Too Many Requests",
                "TURN credential request rate limited",
            )?;
        }
        Err(_) => ramflux_transport::write_mesh_text_response(
            &mut stream,
            "403 Forbidden",
            "TURN control refused",
        )?,
    }
    ramflux_transport::close_mesh_server_stream(&mut stream)?;
    Ok(())
}

fn apply(state: &Mutex<State>, bytes: &[u8]) -> anyhow::Result<ramflux_protocol::TurnCredentials> {
    let request: ramflux_protocol::TurnRelayRequest = ramflux_protocol::parse_i_json(bytes)?;
    let mut state = state.lock().map_err(|_| anyhow::anyhow!("TURN issuer unavailable"))?;
    let State { credentials, issuer } = &mut *state;
    Ok(credentials.issue(&request, issuer, ramflux_node_core::now_unix_seconds())?)
}

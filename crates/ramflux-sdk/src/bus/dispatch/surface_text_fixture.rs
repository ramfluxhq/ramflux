// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Authenticated loopback directory and recording gateway for group surface load tests.
use crate::prelude::*;
use ramflux_transport::{GatewaySessionFrameSink, GatewaySessionFrameSource, TransportError};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type FrameFuture<'a, T> =
    std::pin::Pin<Box<dyn Future<Output = Result<T, TransportError>> + Send + 'a>>;
pub(crate) struct RecordingGateway {
    last: Option<GatewayClientFrame>,
    cursor: Option<GatewayCursor>,
    pub inbox: Vec<GatewayInboxEntry>,
    pub fail_after: Option<usize>,
    pub fail_target: Option<String>,
    /// Nacks every submit with this exact reason (the envelope is recorded as attempted).
    pub nack_reason: Option<String>,
    /// Every submitted envelope, whatever the gateway answered.
    pub attempted: Arc<Mutex<Vec<ramflux_protocol::Envelope>>>,
    pub fail_own_ack: bool,
    pub fail_own_target: Option<String>,
    pub fail_ack: bool,
    pub ack_target: String,
    pub own_delay: Duration,
    pub own_completed_at: Arc<Mutex<Option<i64>>>,
    pub prekeys: BTreeMap<String, crate::prekey::SdkPrekeyResponse>,
    pub own: Arc<Mutex<Vec<ramflux_protocol::Envelope>>>,
    pub frame_lengths: Arc<Mutex<Vec<usize>>>,
    pub delivered: Arc<Mutex<Vec<ramflux_protocol::Envelope>>>,
}
impl RecordingGateway {
    async fn delayed_own_response(&self) {
        if !self.own_delay.is_zero() {
            tokio::time::sleep(self.own_delay).await;
        }
        *self.own_completed_at.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(now_unix_timestamp());
    }

    pub fn new(delivered: Arc<Mutex<Vec<ramflux_protocol::Envelope>>>) -> Self {
        Self {
            last: None,
            cursor: None,
            inbox: Vec::new(),
            fail_after: None,
            fail_target: None,
            nack_reason: None,
            attempted: Arc::default(),
            fail_own_ack: false,
            fail_own_target: None,
            fail_ack: false,
            ack_target: "sender".into(),
            own_delay: Duration::ZERO,
            own_completed_at: Arc::default(),
            prekeys: BTreeMap::new(),
            own: Arc::default(),
            frame_lengths: Arc::default(),
            delivered,
        }
    }
}
impl GatewaySessionFrameSink for RecordingGateway {
    fn send_frame<'a>(&'a mut self, bytes: &'a [u8]) -> FrameFuture<'a, ()> {
        Box::pin(async move {
            assert!(
                bytes.len() + 64 * 1024 < ramflux_transport::MAX_GATEWAY_FRAME_BYTES,
                "actual encoded gateway frame {} plus reserved overhead exceeds transport limit {}",
                bytes.len(),
                ramflux_transport::MAX_GATEWAY_FRAME_BYTES
            );
            if self.fail_after.is_some_and(|limit| {
                matches!(
                    serde_json::from_slice::<GatewayClientFrame>(bytes),
                    Ok(GatewayClientFrame::Submit { .. })
                ) && self.delivered.lock().unwrap_or_else(std::sync::PoisonError::into_inner).len()
                    >= limit
            }) {
                return Err(TransportError::Quic("injected submit failure".into()));
            }
            self.frame_lengths
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(bytes.len());
            if self.fail_ack
                && matches!(
                    serde_json::from_slice::<GatewayClientFrame>(bytes),
                    Ok(GatewayClientFrame::Ack { .. })
                )
            {
                return Err(TransportError::Quic("injected lost inbox ACK".into()));
            }
            let frame: GatewayClientFrame =
                serde_json::from_slice(bytes).map_err(|e| TransportError::Quic(e.to_string()))?;
            if let GatewayClientFrame::Submit { submit } = &frame {
                self.attempted
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(submit.envelope.clone());
            }
            self.last = Some(frame);
            Ok(())
        })
    }
    fn finish(&mut self) -> Result<(), TransportError> {
        Ok(())
    }
}
impl GatewaySessionFrameSource for RecordingGateway {
    fn recv_idle_frame(&mut self) -> FrameFuture<'_, Vec<u8>> {
        // This fixture has no unsolicited frames; request replies are emitted by recv_frame.
        Box::pin(std::future::pending())
    }
    fn recv_frame(&mut self) -> FrameFuture<'_, Vec<u8>> {
        Box::pin(async move {
            if self.last.is_none()
                && let Some(cursor) = self.cursor.take()
            {
                return serde_json::to_vec(&GatewayServerFrame::Cursor { cursor: Some(cursor) })
                    .map_err(|e| TransportError::Quic(e.to_string()));
            }
            let response = match self.last.take() {
                Some(GatewayClientFrame::Submit { submit }) if own_target(&submit.envelope) => {
                    self.own
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(submit.envelope.clone());
                    // The gateway answers (or loses its answer) only after the configured delay.
                    self.delayed_own_response().await;
                    if self.fail_own_ack {
                        return Err(TransportError::Quic("injected lost own-copy ACK".into()));
                    }
                    if self.fail_own_target.as_deref().is_some_and(|target| {
                        own_target_device(&submit.envelope).as_deref() == Some(target)
                    }) {
                        GatewayServerFrame::Nack { reason: "injected own target failure".into() }
                    } else {
                        GatewayServerFrame::Deliver {
                            entry: GatewayInboxEntry {
                                forwarded: false,
                                inbox_seq: 1,
                                target_delivery_id: submit.envelope.target_delivery_id.clone(),
                                envelope: submit.envelope,
                            },
                        }
                    }
                }
                Some(GatewayClientFrame::Submit { .. }) if self.nack_reason.is_some() => {
                    GatewayServerFrame::Nack {
                        reason: self.nack_reason.clone().unwrap_or_default(),
                    }
                }
                Some(GatewayClientFrame::Submit { submit })
                    if self.fail_target.as_ref() == Some(&submit.envelope.target_delivery_id) =>
                {
                    // Recipient refusal leaves the stream usable. A transport write failure
                    // instead retires the resident session and cannot model one failed device.
                    GatewayServerFrame::Nack { reason: "injected target failure".into() }
                }
                Some(GatewayClientFrame::Submit { submit }) => {
                    self.delivered
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(submit.envelope.clone());
                    GatewayServerFrame::Deliver {
                        entry: GatewayInboxEntry {
                            forwarded: false,
                            inbox_seq: 1,
                            target_delivery_id: submit.envelope.target_delivery_id.clone(),
                            envelope: submit.envelope,
                        },
                    }
                }
                Some(GatewayClientFrame::OwnDeviceFanout { .. }) => {
                    return Err(TransportError::Quic(
                        "test: retired own-device fanout frame".into(),
                    ));
                }
                Some(GatewayClientFrame::PrekeyFetch { device_id }) => GatewayServerFrame::Prekey {
                    response: self.prekeys.get(&device_id).cloned().unwrap_or_else(|| {
                        crate::prekey::SdkPrekeyResponse {
                            target_delivery_id: Some(
                                device_id.trim_start_matches("device-").to_owned(),
                            ),
                            device_id,
                            bundle: None,
                            principal_commitment: String::new(),
                        }
                    }),
                },
                Some(GatewayClientFrame::Resume { .. }) => {
                    GatewayServerFrame::Resume { entries: std::mem::take(&mut self.inbox) }
                }
                Some(GatewayClientFrame::Ack { ack }) => {
                    let cursor = GatewayCursor {
                        target_delivery_id: self.ack_target.clone(),
                        inbox_seq: 1,
                        last_envelope_id: Some(ack.envelope_id.clone()),
                        acked_envelope_ids: vec![ack.envelope_id],
                        nacked_envelope_ids: BTreeMap::new(),
                    };
                    self.cursor = Some(cursor.clone());
                    GatewayServerFrame::Ack { cursor }
                }
                Some(GatewayClientFrame::Heartbeat { now }) => {
                    GatewayServerFrame::Heartbeat { now }
                }
                _ => GatewayServerFrame::Nack { reason: "unexpected group test frame".into() },
            };
            serde_json::to_vec(&response).map_err(|e| TransportError::Quic(e.to_string()))
        })
    }
}
pub(in crate::bus::dispatch) fn manifest(
    client: &RamfluxClient,
) -> Result<crate::prekey::SdkDeviceManifestResponse, SdkError> {
    if let Some(material) = &client.native_bus_fixture {
        return Ok(material.manifest.clone());
    }
    crate::client::identity_authority::test_support::public_manifest(client)
}
pub(crate) async fn directory(
    root: &Path,
    manifests: BTreeMap<String, serde_json::Value>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), Box<dyn std::error::Error>> {
    let (address, task, _) = directory_live(root, manifests).await?;
    Ok((address, task))
}

pub(in crate::bus) async fn directory_live(
    root: &Path,
    manifests: BTreeMap<String, serde_json::Value>,
) -> Result<
    (SocketAddr, tokio::task::JoinHandle<()>, Arc<Mutex<BTreeMap<String, serde_json::Value>>>),
    Box<dyn std::error::Error>,
> {
    std::fs::create_dir_all(root)?;
    let certified = rcgen::generate_simple_self_signed(vec!["test-gateway".into()])?;
    std::fs::write(root.join("ca.pem"), certified.cert.pem())?;
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(
        vec![certified.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()).into(),
    )?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let manifests = Arc::new(Mutex::new(manifests));
    let served = Arc::clone(&manifests);
    let task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let manifests = Arc::clone(&manifests);
            tokio::spawn(async move {
                let result = async {
                    let mut stream = acceptor.accept(tcp).await?;
                    let len = stream.read_u32().await?;
                    if len > 1024 * 1024 {
                        return Err(std::io::Error::other("test frame too large"));
                    }
                    let mut bytes = vec![0; len as usize];
                    stream.read_exact(&mut bytes).await?;
                    let request: ramflux_transport::GatewayQuicRequest =
                        serde_json::from_slice(&bytes)?;
                    let commitment =
                        request.path.strip_prefix("/mvp1/device-manifest/").unwrap_or("");
                    let body = manifests
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get(commitment)
                        .cloned()
                        .unwrap_or(serde_json::Value::Null);
                    let response = serde_json::to_vec(
                        &serde_json::json!({"status":if body.is_null(){404}else{200},"body":body}),
                    )?;
                    stream
                        .write_u32(u32::try_from(response.len()).map_err(std::io::Error::other)?)
                        .await?;
                    stream.write_all(&response).await?;
                    stream.flush().await?;
                    Ok::<_, std::io::Error>(())
                }
                .await;
                if let Err(error) = result {
                    eprintln!("group test directory: {error}");
                }
            });
        }
    });
    Ok((address, task, served))
}

fn own_target(envelope: &ramflux_protocol::Envelope) -> bool {
    ramflux_protocol::parse_qualified_device_id(&envelope.target_delivery_id)
        .ok()
        .flatten()
        .is_some_and(|(root, _)| {
            envelope.ext.ext.get("source_root_commitment").and_then(serde_json::Value::as_str)
                == Some(root.as_str())
        })
}

fn own_target_device(envelope: &ramflux_protocol::Envelope) -> Option<String> {
    ramflux_protocol::parse_qualified_device_id(&envelope.target_delivery_id)
        .ok()
        .flatten()
        .map(|(_, device)| device)
}

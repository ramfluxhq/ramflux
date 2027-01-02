// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Adversarial positive and negative-control tests for `aura_host`, `aura.host.manage`,
//! and full-duplex `SessionMode::CallTranslation` + `"call.translation"` bilingual subtitles.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ramflux_webrtc::{CallMaterial, TransportConfig, VoiceTransport};
use serde_json::{Value, json};
use tokio::net::UnixListener;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::client::{VoiceClientError, VoiceHostClient, read_voice_frame, write_voice_frame};
use super::protocol::{
    ClientControl, HostEvent, Lane, LiveEngineCounts, LocalMixPolicy, ProblemReport, SessionMode,
    VOICE_BASELINE_CONTEXT_TOKENS, VOICE_PCM_BYTES_PER_FRAME, VOICE_PCM_SAMPLE_RATE_HZ,
    VOICE_PCM_SAMPLES_PER_FRAME, VOICE_RPC_PROTOCOL_VERSION, VoiceFrame, VoiceFrameKind,
    VoiceHostErrorCode,
};
use super::{
    Action, CallTranslationRegistry, ManageOutcome, Request, TranslationAttachSpec, manage,
};
use crate::client::native_test_support::watchdog::within;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[derive(Clone, Copy)]
enum MockHostBehavior {
    Ready,
    ModelsNotReady,
}

struct MockAuraServer {
    _dir: tempfile::TempDir,
    data_dir: PathBuf,
    socket_path: PathBuf,
    received_near_pcm: Arc<Mutex<Vec<Vec<u8>>>>,
    inject_tx: mpsc::Sender<VoiceFrame>,
}

fn setup_secure_socket_dir()
-> Result<(tempfile::TempDir, PathBuf, PathBuf), Box<dyn std::error::Error>> {
    let dir = tempfile::Builder::new().prefix("rf-aura-").tempdir_in("/tmp")?;
    let data_dir = dir.path().join("aura");
    let run_dir = data_dir.join("run");
    std::fs::create_dir_all(&run_dir)?;
    std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700))?;
    std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700))?;
    let socket_path = run_dir.join("voice-host.sock");
    Ok((dir, data_dir, socket_path))
}

#[allow(clippy::too_many_lines)]
fn spawn_mock_aura_host(
    behavior: MockHostBehavior,
) -> Result<MockAuraServer, Box<dyn std::error::Error>> {
    let (dir, data_dir, socket_path) = setup_secure_socket_dir()?;
    let listener = UnixListener::bind(&socket_path)?;
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;

    let received_near_pcm = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let near_sink = Arc::clone(&received_near_pcm);
    let (inject_tx, inject_rx) = mpsc::channel::<VoiceFrame>(64);
    let inject_slot = Arc::new(tokio::sync::Mutex::new(Some(inject_rx)));

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let near_sink = Arc::clone(&near_sink);
            let slot_for_conn = Arc::clone(&inject_slot);
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.into_split();
                let mut opt_rx: Option<mpsc::Receiver<VoiceFrame>> = None;
                let mut seq = 1_u32;
                loop {
                    tokio::select! {
                        frame_res = read_voice_frame(&mut reader) => {
                            let Ok(Some(frame)) = frame_res else { break };
                            match frame.header.kind {
                                VoiceFrameKind::ControlJson => {
                                    let Ok(ctrl) = frame.decode_json::<ClientControl>() else { break };
                                    let is_session_open = matches!(ctrl, ClientControl::SessionOpen(_));
                                    let reply = match ctrl {
                                        ClientControl::HostStatus => {
                                            let ready = matches!(behavior, MockHostBehavior::Ready);
                                            HostEvent::HostStatusReply {
                                                protocol_version: VOICE_RPC_PROTOCOL_VERSION.to_owned(),
                                                baseline_context_tokens: VOICE_BASELINE_CONTEXT_TOKENS,
                                                ready,
                                                live_engines: LiveEngineCounts {
                                                    tts: usize::from(ready),
                                                    mt: usize::from(ready),
                                                    asr: usize::from(ready),
                                                    refine: 0,
                                                    vad: usize::from(ready),
                                                },
                                                active_sessions: 0,
                                                problems: if ready {
                                                    Vec::new()
                                                } else {
                                                    vec![ProblemReport {
                                                        role: Some("asr".into()),
                                                        slot: "primary".into(),
                                                        kind: "model_not_installed".into(),
                                                        message: "ASR bundle missing".into(),
                                                        model_id: Some("sensevoice-small".into()),
                                                        size_bytes: Some(123_456),
                                                    }]
                                                },
                                            }
                                        }
                                        ClientControl::EnsureModels { .. } => {
                                            let ready = matches!(behavior, MockHostBehavior::Ready);
                                            HostEvent::EnsureModelsReply {
                                                ready,
                                                problems: if ready {
                                                    Vec::new()
                                                } else {
                                                    vec![ProblemReport {
                                                        role: Some("mt".into()),
                                                        slot: "primary".into(),
                                                        kind: "model_not_installed".into(),
                                                        message: "MT model missing".into(),
                                                        model_id: None,
                                                        size_bytes: None,
                                                    }]
                                                },
                                            }
                                        }
                                        ClientControl::SessionOpen(req) => match behavior {
                                            MockHostBehavior::Ready => HostEvent::SessionOpened {
                                                session_id: req.session_id,
                                                protocol_version: VOICE_RPC_PROTOCOL_VERSION.to_owned(),
                                                baseline_context_tokens: req.baseline_context_tokens,
                                                mode: req.mode,
                                                sample_rate_hz: VOICE_PCM_SAMPLE_RATE_HZ,
                                                frame_ms: 20,
                                            },
                                            MockHostBehavior::ModelsNotReady => HostEvent::SessionRejected {
                                                session_id: Some(req.session_id),
                                                error: VoiceHostErrorCode::ModelsNotReady,
                                                message: "required models are not installed".into(),
                                                problems: vec![ProblemReport {
                                                    role: Some("tts".into()),
                                                    slot: "primary".into(),
                                                    kind: "model_not_installed".into(),
                                                    message: "Kokoro weights missing".into(),
                                                    model_id: Some("kokoro-82m".into()),
                                                    size_bytes: None,
                                                }],
                                            },
                                        },
                                        ClientControl::SessionClose { session_id } => {
                                            HostEvent::SessionClosed {
                                                session_id,
                                                reason: "client_closed".into(),
                                            }
                                        }
                                        _ => continue,
                                    };
                                    let Ok(out) = VoiceFrame::control_json(seq, &reply) else { break };
                                    seq = seq.wrapping_add(1);
                                    if write_voice_frame(&mut writer, &out).await.is_err() {
                                        break;
                                    }
                                    if is_session_open && opt_rx.is_none() {
                                        opt_rx = slot_for_conn.lock().await.take();
                                    }
                                }
                                VoiceFrameKind::AudioPcm => {
                                    if frame.header.lane.to_media_lane() == Ok(Lane::Near) {
                                        near_sink
                                            .lock()
                                            .unwrap_or_else(PoisonError::into_inner)
                                            .push(frame.payload);
                                    }
                                }
                                VoiceFrameKind::Ping | VoiceFrameKind::Pong => {}
                            }
                        }
                        injected = async {
                            match opt_rx.as_mut() {
                                Some(rx) => rx.recv().await,
                                None => std::future::pending().await,
                            }
                        } => {
                            let Some(out_frame) = injected else {
                                opt_rx = None;
                                continue;
                            };
                            if write_voice_frame(&mut writer, &out_frame).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    Ok(MockAuraServer { _dir: dir, data_dir, socket_path, received_near_pcm, inject_tx })
}

#[tokio::test]
async fn aura_host_manage_reports_status_models_and_enforces_socket_and_confirmation_guards()
-> TestResult {
    within(async {
        let server = spawn_mock_aura_host(MockHostBehavior::Ready)?;

        // Positive control 1: status query against live mock rfa-voice-host.
        let status_out = manage(Request {
            action: Action::Status,
            data_dir: Some(server.data_dir.clone()),
            socket_path: Some(server.socket_path.clone()),
            ..Request::default()
        })
        .await?;
        let ManageOutcome::Status(status) = status_out else {
            return Err("expected Status outcome".into());
        };
        assert_eq!(status.state, "running");
        assert!(status.ready);
        assert_eq!(status.protocol_version, VOICE_RPC_PROTOCOL_VERSION);
        assert_eq!(status.baseline_context_tokens, VOICE_BASELINE_CONTEXT_TOKENS);

        // Positive control 2: EnsureModels query for CallTranslation zh<->en.
        let models_out = manage(Request {
            action: Action::Models,
            mode: SessionMode::CallTranslation,
            near_lang: "zh".into(),
            far_lang: "en".into(),
            data_dir: Some(server.data_dir.clone()),
            socket_path: Some(server.socket_path.clone()),
            ..Request::default()
        })
        .await?;
        let ManageOutcome::Models(report) = models_out else {
            return Err("expected Models outcome".into());
        };
        assert!(report.ready);
        assert_eq!(report.problems, Vec::<ProblemReport>::new());

        // Negative control 1: mutating action without confirmed=true fails closed before process spawn.
        let unconfirmed = super::check(&Request {
            action: Action::Start,
            confirmed: false,
            ..Request::default()
        });
        assert!(
            matches!(
                unconfirmed,
                Err(crate::SdkError::LocalBusRefused { ref code, .. }) if code == "confirmation_required"
            ),
            "unconfirmed start must refuse with confirmation_required: {unconfirmed:?}"
        );

        // Negative control 2: world-writable socket (0666) is rejected by VoiceHostClient::connect.
        let (bad_dir, _, bad_sock) = setup_secure_socket_dir()?;
        let _bad_listener = UnixListener::bind(&bad_sock)?;
        std::fs::set_permissions(&bad_sock, std::fs::Permissions::from_mode(0o666))?;
        let bad_conn = VoiceHostClient::connect(&bad_sock).await;
        assert!(
            matches!(bad_conn, Err(VoiceClientError::UntrustedSocket(_))),
            "0666 socket must fail closed with UntrustedSocket"
        );
        drop(bad_dir);

        // Negative control 3: wire aura.host.manage rejects binary, data_dir, and socket_path overrides.
        for mut forbidden in [
            json!({"action": "status", "binary": "/tmp/evil"}),
            json!({"action": "status", "data_dir": "/tmp/evil-dir"}),
            json!({"action": "status", "socket_path": "/tmp/evil.sock"}),
        ] {
            let snapshot = forbidden.clone();
            let decoded = crate::bus::aura_manage::decode_wire_body_for_validation(&mut forbidden);
            assert!(
                matches!(
                    decoded,
                    Err(crate::SdkError::LocalBusRefused { ref code, .. }) if code == "field_invalid"
                ),
                "wire aura.host.manage must reject path/binary override {snapshot}: {decoded:?}"
            );
        }
        Ok::<(), Box<dyn std::error::Error>>(())
    })
    .await?
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn call_translation_registry_streams_bidirectional_48khz_pcm_and_bilingual_subtitles_and_fails_closed_when_unready()
-> TestResult {
    within(async {
        let material = CallMaterial {
            epoch: 1,
            own_leaf: 0,
            base_key: Zeroizing::new([0x42_u8; 32]),
            member_leaves: vec![0, 1],
        };
        let (transport, _offer) =
            VoiceTransport::offer(&material, &TransportConfig::default()).await?;

        // Negative control: ModelsNotReady host refuses CallTranslation attach fail-closed.
        let unready = spawn_mock_aura_host(MockHostBehavior::ModelsNotReady)?;
        let registry = CallTranslationRegistry::default();
        let refused = registry
            .attach(
                TranslationAttachSpec {
                    call_id: "call-unready".into(),
                    near_lang: "zh".into(),
                    far_lang: "en".into(),
                    near_mix_policy: LocalMixPolicy::TranslationOnly,
                    far_mix_policy: LocalMixPolicy::TranslationOnly,
                    voice_id: None,
                    peer_voice_cloning: false,
                    socket_path: Some(unready.socket_path.clone()),
                },
                transport.clone(),
            )
            .await;
        assert!(
            matches!(
                refused,
                Err(crate::SdkError::LocalBusRefused { ref code, .. }) if code == "models_not_ready"
            ),
            "ModelsNotReady must fail closed with models_not_ready: {refused:?}"
        );
        assert!(!registry.is_active("call-unready"));

        // Negative control 2: invalid language tag or path-traversal voice_id fails closed before socket connect.
        let bad_lang = registry
            .attach(
                TranslationAttachSpec {
                    call_id: "call-bad-lang".into(),
                    near_lang: "zh;rm".into(),
                    far_lang: "en".into(),
                    near_mix_policy: LocalMixPolicy::TranslationOnly,
                    far_mix_policy: LocalMixPolicy::TranslationOnly,
                    voice_id: None,
                    peer_voice_cloning: false,
                    socket_path: Some(unready.socket_path.clone()),
                },
                transport.clone(),
            )
            .await;
        assert!(
            matches!(
                bad_lang,
                Err(crate::SdkError::LocalBusRefused { ref code, .. }) if code == "field_invalid"
            ),
            "invalid near_lang must fail closed with field_invalid: {bad_lang:?}"
        );
        let bad_voice = registry
            .attach(
                TranslationAttachSpec {
                    call_id: "call-bad-voice".into(),
                    near_lang: "zh".into(),
                    far_lang: "en".into(),
                    near_mix_policy: LocalMixPolicy::TranslationOnly,
                    far_mix_policy: LocalMixPolicy::TranslationOnly,
                    voice_id: Some("../escape".into()),
                    peer_voice_cloning: false,
                    socket_path: Some(unready.socket_path.clone()),
                },
                transport.clone(),
            )
            .await;
        assert!(
            matches!(
                bad_voice,
                Err(crate::SdkError::LocalBusRefused { ref code, .. }) if code == "field_invalid"
            ),
            "invalid voice_id must fail closed with field_invalid: {bad_voice:?}"
        );

        // Positive control: Ready host attaches CallTranslation, exchanges 48 kHz 20 ms 1,920-byte PCM,
        // and emits bilingual `call.translation` subtitles.
        let ready = spawn_mock_aura_host(MockHostBehavior::Ready)?;
        let attached: Value = registry
            .attach(
                TranslationAttachSpec {
                    call_id: "call-live-1".into(),
                    near_lang: "zh".into(),
                    far_lang: "en".into(),
                    near_mix_policy: LocalMixPolicy::TranslationOnly,
                    far_mix_policy: LocalMixPolicy::DuckOriginal,
                    voice_id: Some("aura-warm-zh".into()),
                    peer_voice_cloning: false,
                    socket_path: Some(ready.socket_path.clone()),
                },
                transport.clone(),
            )
            .await?;
        assert_eq!(attached["enabled"], json!(true));
        assert!(registry.is_active("call-live-1"));
        let session_id = attached["session_id"].as_str().ok_or("missing session_id")?.to_owned();

        // Push one 20 ms 48 kHz mono i16le Near PCM frame (1,920 bytes).
        let near_in: Vec<u8> = (0..VOICE_PCM_SAMPLES_PER_FRAME)
            .flat_map(|idx| i16::try_from((idx % 200) + 100).unwrap_or(0).to_le_bytes())
            .collect();
        assert_eq!(near_in.len(), VOICE_PCM_BYTES_PER_FRAME);
        let push_res = registry
            .try_push_near_pcm("call-live-1", &near_in)
            .await
            .ok_or("active translation tap must intercept near PCM")?;
        push_res?;

        let mut poll = tokio::time::interval(Duration::from_millis(15));
        loop {
            poll.tick().await;
            let got = ready.received_near_pcm.lock().unwrap_or_else(PoisonError::into_inner).len();
            if got >= 1 {
                break;
            }
        }
        assert_eq!(
            ready.received_near_pcm.lock().unwrap_or_else(PoisonError::into_inner)[0],
            near_in,
            "mock rfa-voice-host must receive exact 1,920-byte Near PCM frame"
        );

        // Inject translated Near speaker audio (1,920 bytes) + bilingual TranslationEvent from host.
        let mut expected_samples = [0_i16; VOICE_PCM_SAMPLES_PER_FRAME];
        for (idx, sample) in expected_samples.iter_mut().enumerate() {
            *sample = i16::try_from((idx % 500) + 42).unwrap_or(0);
        }
        let near_out_bytes: Vec<u8> =
            expected_samples.iter().flat_map(|s| s.to_le_bytes()).collect();
        let audio_frame =
            VoiceFrame::audio_pcm(Lane::Near, 10, VOICE_PCM_SAMPLE_RATE_HZ, 0, near_out_bytes)?;
        let subtitle_event = HostEvent::TranslationEvent {
            session_id,
            source_lane: Lane::Far,
            target_lane: Lane::Near,
            segment_id: 7,
            clause_index: 0,
            src_text: "Good morning from London".into(),
            dst_text: "来自伦敦的早安".into(),
            provisional: false,
        };
        let subtitle_frame = VoiceFrame::control_json(11, &subtitle_event)?;
        ready.inject_tx.send(audio_frame).await?;
        ready.inject_tx.send(subtitle_frame).await?;

        let rendered = loop {
            poll.tick().await;
            if let Some(Some(samples)) = registry.try_take_near_pcm("call-live-1") {
                break samples;
            }
        };
        assert_eq!(rendered, expected_samples, "translated 48 kHz Near PCM must arrive intact");

        let subtitles = loop {
            let batch = registry.drain_subtitles();
            if !batch.is_empty() {
                break batch;
            }
            poll.tick().await;
        };
        assert_eq!(subtitles.len(), 1);
        let (_, payload) = &subtitles[0];
        assert_eq!(payload["call_id"], json!("call-live-1"));
        assert_eq!(payload["source_lane"], json!("far"));
        assert_eq!(payload["target_lane"], json!("near"));
        assert_eq!(payload["src_text"], json!("Good morning from London"));
        assert_eq!(payload["dst_text"], json!("来自伦敦的早安"));
        assert_eq!(payload["provisional"], json!(false));

        assert!(registry.detach("call-live-1"));
        assert!(!registry.is_active("call-live-1"));
        let _ = transport.close().await;
        Ok::<(), Box<dyn std::error::Error>>(())
    })
    .await?
}

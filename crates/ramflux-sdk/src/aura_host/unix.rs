// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Desktop Unix lifecycle management for single-instance `rfa-voice-host` (`aura-voice-rpc/v1`).

use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use super::client::{FAST_PROBE_TIMEOUT, VoiceClientError, VoiceHostClient};
use super::protocol::{
    AURA_DATA_DIR_ENV, DEFAULT_VOICE_HOST_SOCKET_NAME, HostEvent, LiveEngineCounts,
    VOICE_BASELINE_CONTEXT_TOKENS, VOICE_RPC_PROTOCOL_VERSION,
};
use super::{
    Action, ManageOutcome, ModelsReport, Request, Status, lang_tag_ok, refused, voice_id_ok,
};
use crate::SdkError;

const PID_FILE_NAME: &str = "voice-host.pid";
const STARTUP_POLL_STEPS: usize = 50;
const STARTUP_POLL_INTERVAL: Duration = Duration::from_millis(100);

pub(super) fn resolve_data_dir(override_dir: Option<&Path>) -> Result<PathBuf, SdkError> {
    if let Some(dir) = override_dir {
        return Ok(dir.to_path_buf());
    }
    if let Some(env_dir) = std::env::var_os(AURA_DATA_DIR_ENV).filter(|val| !val.is_empty()) {
        return Ok(PathBuf::from(env_dir));
    }
    let home =
        std::env::var_os("HOME").ok_or_else(|| refused("home_missing", "HOME is not set"))?;
    #[cfg(target_os = "macos")]
    {
        Ok(PathBuf::from(home).join("Library/Application Support/org.ramflux.aura"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|val| !val.is_empty()) {
            Ok(PathBuf::from(xdg).join("aura"))
        } else {
            Ok(PathBuf::from(home).join(".local/share/aura"))
        }
    }
}

pub(super) fn resolve_socket_path(data_dir: Option<&Path>) -> Result<PathBuf, SdkError> {
    Ok(resolve_data_dir(data_dir)?.join("run").join(DEFAULT_VOICE_HOST_SOCKET_NAME))
}

pub(super) fn validate(request: &Request) -> Result<(), SdkError> {
    if matches!(request.action, Action::Start | Action::Stop) && !request.confirmed {
        return Err(refused("confirmation_required", "confirmed"));
    }
    if !lang_tag_ok(&request.near_lang) {
        return Err(refused("field_invalid", "near_lang"));
    }
    if !lang_tag_ok(&request.far_lang) {
        return Err(refused("field_invalid", "far_lang"));
    }
    if let Some(voice) = request.voice_id.as_deref()
        && !voice_id_ok(voice)
    {
        return Err(refused("field_invalid", "voice_id"));
    }
    Ok(())
}

pub(super) async fn manage(request: Request) -> Result<ManageOutcome, SdkError> {
    validate(&request)?;
    let data_dir = resolve_data_dir(request.data_dir.as_deref())?;
    let socket_path = request
        .socket_path
        .clone()
        .unwrap_or_else(|| data_dir.join("run").join(DEFAULT_VOICE_HOST_SOCKET_NAME));
    match request.action {
        Action::Status => Ok(ManageOutcome::Status(status_of(&data_dir, &socket_path).await?)),
        Action::Start => {
            Ok(ManageOutcome::Status(start(&request.binary, &data_dir, &socket_path).await?))
        }
        Action::Stop => Ok(ManageOutcome::Status(stop(&data_dir, &socket_path).await?)),
        Action::Models => Ok(ManageOutcome::Models(models(&request, &socket_path).await?)),
    }
}

async fn status_of(data_dir: &Path, socket_path: &Path) -> Result<Status, SdkError> {
    let pid = read_live_pid(data_dir);
    if !socket_path.exists() {
        return Ok(Status {
            state: if pid > 0 { "starting" } else { "absent" }.to_owned(),
            protocol_version: String::new(),
            baseline_context_tokens: 0,
            ready: false,
            socket_path: socket_path.display().to_string(),
            pid,
            active_sessions: 0,
            live_engines: LiveEngineCounts::default(),
            problems: Vec::new(),
        });
    }
    match probe_status(socket_path, FAST_PROBE_TIMEOUT).await {
        Ok(mut status) => {
            status.pid = pid;
            Ok(status)
        }
        Err(VoiceClientError::UntrustedSocket(reason)) => Err(refused("socket_untrusted", reason)),
        Err(_) => Ok(Status {
            state: "stopped".to_owned(),
            protocol_version: String::new(),
            baseline_context_tokens: 0,
            ready: false,
            socket_path: socket_path.display().to_string(),
            pid: 0,
            active_sessions: 0,
            live_engines: LiveEngineCounts::default(),
            problems: Vec::new(),
        }),
    }
}

async fn probe_status(socket_path: &Path, timeout: Duration) -> Result<Status, VoiceClientError> {
    let mut client = VoiceHostClient::connect_timeout(socket_path, timeout).await?;
    match client.host_status(timeout).await? {
        HostEvent::HostStatusReply {
            protocol_version,
            baseline_context_tokens,
            ready,
            live_engines,
            active_sessions,
            problems,
        } => {
            let state = if ready
                && protocol_version == VOICE_RPC_PROTOCOL_VERSION
                && baseline_context_tokens >= VOICE_BASELINE_CONTEXT_TOKENS
            {
                "running"
            } else {
                "unready"
            };
            Ok(Status {
                state: state.to_owned(),
                protocol_version,
                baseline_context_tokens,
                ready: state == "running",
                socket_path: socket_path.display().to_string(),
                pid: 0,
                active_sessions,
                live_engines,
                problems,
            })
        }
        other => Err(VoiceClientError::UnexpectedReply(format!("{other:?}"))),
    }
}

async fn start(binary: &Path, data_dir: &Path, socket_path: &Path) -> Result<Status, SdkError> {
    ensure_private_run_dir(data_dir, socket_path)?;
    if socket_path.exists() {
        match probe_status(socket_path, FAST_PROBE_TIMEOUT).await {
            Ok(mut live) => {
                live.pid = read_live_pid(data_dir);
                return Ok(live);
            }
            Err(VoiceClientError::UntrustedSocket(reason)) => {
                return Err(refused("socket_untrusted", reason));
            }
            Err(_) => {}
        }
    }
    let pid = spawn_daemon(binary, data_dir, socket_path)?;
    write_pid_file(data_dir, pid)?;
    for _ in 0..STARTUP_POLL_STEPS {
        if let Ok(mut live) = probe_status(socket_path, FAST_PROBE_TIMEOUT).await {
            live.pid = pid;
            return Ok(live);
        }
        if !process_alive(pid) {
            let _ = remove_pid_file(data_dir);
            return Err(refused("aura_startup_failed", "rfa-voice-host exited during startup"));
        }
        tokio::time::sleep(STARTUP_POLL_INTERVAL).await;
    }
    Err(refused("aura_startup_timeout", "rfa-voice-host socket did not become responsive"))
}

async fn stop(data_dir: &Path, socket_path: &Path) -> Result<Status, SdkError> {
    let pid = read_live_pid(data_dir);
    if pid > 1 && pid != std::process::id() {
        // Verify process belongs to our effective UID by checking `/dev/null` kill(pid, SIGTERM).
        let raw_pid = i32::try_from(pid).map_err(|_| refused("field_invalid", "pid"))?;
        if let Some(proc_pid) = rustix::process::Pid::from_raw(raw_pid) {
            let _ = rustix::process::kill_process(proc_pid, rustix::process::Signal::TERM);
        }
        for _ in 0..30 {
            if !process_alive(pid) && !socket_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    let _ = remove_pid_file(data_dir);
    status_of(data_dir, socket_path).await
}

async fn models(request: &Request, socket_path: &Path) -> Result<ModelsReport, SdkError> {
    let mut client = VoiceHostClient::connect_timeout(socket_path, FAST_PROBE_TIMEOUT)
        .await
        .map_err(map_client_error)?;
    let reply = client
        .ensure_models(
            request.mode,
            request.near_lang.clone(),
            request.far_lang.clone(),
            request.voice_id.clone(),
            Duration::from_secs(2),
        )
        .await
        .map_err(map_client_error)?;
    match reply {
        HostEvent::EnsureModelsReply { ready, problems } => Ok(ModelsReport {
            ready,
            mode: request.mode,
            near_lang: request.near_lang.clone(),
            far_lang: request.far_lang.clone(),
            voice_id: request.voice_id.clone(),
            problems,
        }),
        _ => Err(refused("aura_protocol_error", "unexpected EnsureModels reply")),
    }
}

fn map_client_error(error: VoiceClientError) -> SdkError {
    match error {
        VoiceClientError::UntrustedSocket(msg) => refused("socket_untrusted", msg),
        VoiceClientError::Timeout => refused("aura_timeout", "rfa-voice-host probe timed out"),
        VoiceClientError::Rejected { code, message, .. } => refused(code.as_str(), message),
        VoiceClientError::Io(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => {
            refused("aura_offline", "rfa-voice-host socket is not running")
        }
        VoiceClientError::Io(io_err) if io_err.kind() == std::io::ErrorKind::ConnectionRefused => {
            refused("aura_offline", "rfa-voice-host socket connection refused")
        }
        other => refused("aura_unavailable", other.to_string()),
    }
}

fn ensure_private_run_dir(data_dir: &Path, socket_path: &Path) -> Result<(), SdkError> {
    create_private_dir(data_dir)?;
    let run_dir = data_dir.join("run");
    create_private_dir(&run_dir)?;
    if let Some(parent) = socket_path.parent()
        && parent != run_dir
    {
        create_private_dir(parent)?;
    }
    crate::prx_host::validate_directory_ancestors(&run_dir)
}

fn create_private_dir(dir: &Path) -> Result<(), SdkError> {
    std::fs::create_dir_all(dir)?;
    let meta = std::fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(refused("ancestor_rejected", format!("{} is not a directory", dir.display())));
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn spawn_daemon(binary: &Path, data_dir: &Path, socket_path: &Path) -> Result<u32, SdkError> {
    let path_env = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned());
    let home = std::env::var("HOME").map_err(|_| refused("home_missing", "HOME is not set"))?;
    let mut cmd = Command::new(binary);
    cmd.arg("--data-dir")
        .arg(data_dir)
        .arg("--socket")
        .arg(socket_path)
        .env_clear()
        .env("PATH", path_env)
        .env("HOME", home)
        .env(AURA_DATA_DIR_ENV, data_dir)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for key in ["USER", "XDG_RUNTIME_DIR", "XDG_DATA_HOME", "XDG_CONFIG_HOME"] {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    let mut child = cmd.spawn().map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            refused("aura_missing", "rfa-voice-host binary not found")
        } else {
            SdkError::Io(err)
        }
    })?;
    let pid = child.id();
    let _ = std::thread::Builder::new().name("aura-host-reaper".into()).spawn(move || {
        let _ = child.wait();
    });
    Ok(pid)
}

fn pid_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join("run").join(PID_FILE_NAME)
}

fn write_pid_file(data_dir: &Path, pid: u32) -> Result<(), SdkError> {
    let path = pid_file_path(data_dir);
    let tmp = data_dir.join("run").join(format!(".{PID_FILE_NAME}.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut file =
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    let content = format!("{pid}\n");
    if let Err(err) = file.write_all(content.as_bytes()).and_then(|()| file.sync_all()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err.into());
    }
    drop(file);
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

fn read_live_pid(data_dir: &Path) -> u32 {
    let path = pid_file_path(data_dir);
    let Ok(meta) = std::fs::symlink_metadata(&path) else { return 0 };
    if meta.file_type().is_symlink()
        || !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o777 != 0o600
    {
        return 0;
    }
    let Ok(mut file) = std::fs::File::open(&path) else { return 0 };
    let mut buf = [0_u8; 32];
    let Ok(n) = file.read(&mut buf) else { return 0 };
    let Ok(text) = std::str::from_utf8(buf.get(..n).unwrap_or(&[])) else { return 0 };
    let Ok(pid) = text.trim().parse::<u32>() else { return 0 };
    if pid > 1 && pid != std::process::id() && process_alive(pid) { pid } else { 0 }
}

fn remove_pid_file(data_dir: &Path) -> Result<(), SdkError> {
    let path = pid_file_path(data_dir);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(refused("runtime_mode", "voice-host.pid must be a regular file"));
            }
            std::fs::remove_file(&path)?;
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn process_alive(pid: u32) -> bool {
    let Ok(raw_pid) = i32::try_from(pid) else { return false };
    let Some(proc_pid) = rustix::process::Pid::from_raw(raw_pid) else { return false };
    rustix::process::test_kill_process(proc_pid).is_ok()
}

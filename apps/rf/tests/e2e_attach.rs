// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! ATTACH-SEND-01 r2 (review M1): real accounts, real daemons, the real gateway and the real
//! relay. A file is sent in a DM, received, imported by every
//! recipient and by the sender, revoked, and then refused. No seeded rows, no test plane.
#![cfg(all(unix, feature = "itest-memory-vault"))]

#[path = "e2e/mod.rs"]
mod e2e;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use e2e::{
    Account, Daemon, Stack, boot_stack_with_relay, configure_node, contains_all_texts,
    create_account, dm_conversation, dump_logs, rf_json, rf_json_timeout, rf_output_with_timeout,
    start_daemon, unique,
};
use serde_json::Value;

/// Budget of one step, retries included. The runner terminates the test at 60 s, so every
/// step must fail with its own diagnostics well before that; a normal step takes under 7 s.
const STEP: Duration = Duration::from_secs(30);
/// Floor for the last call of a step, so a call is never started with no time at all.
const MIN_CALL: Duration = Duration::from_secs(1);

/// Names the step on stderr, so a run the runner terminates still shows where it was.
fn step(name: &str, started: Instant) {
    eprintln!("e2e_attach step {name} at {:.1}s", started.elapsed().as_secs_f64());
}

/// Time left in a step, never below [`MIN_CALL`].
fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now()).max(MIN_CALL)
}

fn file_bytes(length: usize, seed: u8) -> Vec<u8> {
    (0..length).map(|index| u8::try_from(index % 241).unwrap_or(0).wrapping_add(seed)).collect()
}

/// Runs a CLI call until it succeeds, for refusals that clear once the session is live or the
/// peer's layer declaration is published.
fn until_ok(daemon: &Daemon, args: &[&str]) -> e2e::Result<Value> {
    let deadline = Instant::now() + STEP;
    let mut first = None;
    loop {
        match rf_json_timeout(&daemon.socket, args, remaining(deadline)) {
            Ok(value) => return Ok(value),
            Err(error) if Instant::now() >= deadline => {
                let log = std::fs::read_to_string(daemon.data_root.join("daemon.log"))
                    .unwrap_or_default();
                let tail: String =
                    log.chars().rev().take(6000).collect::<Vec<_>>().into_iter().rev().collect();
                return Err(format!(
                    "{args:?} never succeeded: {error}; first refusal: {first:?}; daemon_log_tail={tail}"
                )
                .into());
            }
            Err(error) => {
                first.get_or_insert_with(|| error.to_string());
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
}

/// Sends with a fresh operation id per attempt: a refused send leaves its operation pending
/// by design, so a retry of the same id is a reconciliation, not a resend.
fn send_fresh(
    daemon: &Daemon,
    prefix: &str,
    build: impl Fn(&str) -> Vec<String>,
) -> e2e::Result<Value> {
    let deadline = Instant::now() + STEP;
    let mut refusals = Vec::new();
    loop {
        let message = unique(prefix);
        let owned = build(&message);
        let args: Vec<&str> = owned.iter().map(String::as_str).collect();
        match rf_json_timeout(&daemon.socket, &args, remaining(deadline)) {
            Ok(value) => return Ok(value),
            Err(error) if Instant::now() >= deadline => {
                refusals.push(error.to_string());
                let all: Vec<String> = refusals
                    .iter()
                    .map(|text| {
                        text.chars().rev().take(300).collect::<Vec<_>>().into_iter().rev().collect()
                    })
                    .collect();
                let log = std::fs::read_to_string(daemon.data_root.join("daemon.log"))
                    .unwrap_or_default();
                let tail: String =
                    log.chars().rev().take(4000).collect::<Vec<_>>().into_iter().rev().collect();
                return Err(format!(
                    "send never succeeded; refusals: {all:#?}; daemon_log_tail={tail}"
                )
                .into());
            }
            Err(error) => {
                refusals.push(error.to_string());
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
}

/// Polls one CLI command until `ready` accepts its JSON, within one [`STEP`]. A timeout names
/// the command and carries the last value or refusal seen.
fn poll_step(daemon: &Daemon, args: &[&str], ready: impl Fn(&Value) -> bool) -> e2e::Result<Value> {
    let deadline = Instant::now() + STEP;
    loop {
        let last = match rf_json_timeout(&daemon.socket, args, remaining(deadline)) {
            Ok(value) if ready(&value) => return Ok(value),
            Ok(value) => value.to_string(),
            Err(error) => error.to_string(),
        };
        if Instant::now() >= deadline {
            let tail: String = last.chars().take(2000).collect();
            return Err(format!("{args:?} not ready within {STEP:?}; last={tail}").into());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn declared(daemon: &Daemon, account: &Account) -> e2e::Result<()> {
    poll_step(daemon, &["account", "status", "--account", &account.id], |value| {
        value["layer_declaration"]["state"] == "fresh"
    })?;
    Ok(())
}

/// Whether `owner`'s contact list names `peer` (same fields the shared helper accepts).
fn lists_peer(value: &Value, peer: &Account) -> bool {
    value["contacts"].as_array().is_some_and(|rows| {
        rows.iter().any(|row| {
            row["principal_id"] == peer.principal_id.as_str()
                || row["root_commitment"] == peer.principal_commitment.as_str()
                || row["target_id"] == peer.principal_id.as_str()
                || row["requester_id"] == peer.principal_id.as_str()
        })
    })
}

/// The account's contact card, retried while its publication is pending, within one [`STEP`].
fn contact_card(daemon: &Daemon, account: &Account) -> e2e::Result<String> {
    let deadline = Instant::now() + STEP;
    loop {
        let args = ["contact", "card", "--account", account.id.as_str()];
        match rf_json_timeout(&daemon.socket, &args, remaining(deadline)) {
            Ok(value) => {
                return value["card"]
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| format!("contact card without card: {value}").into());
            }
            Err(error)
                if error.to_string().contains("PublicationPending")
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(error) => return Err(format!("contact card: {error}").into()),
        }
    }
}

/// Exchanges contact cards and waits until each side lists the other, every wait bounded by
/// [`STEP`].
fn exchange(a: &Daemon, alice: &Account, b: &Daemon, bob: &Account) -> e2e::Result<()> {
    let alice_card = contact_card(a, alice)?;
    let bob_card = contact_card(b, bob)?;
    let cards = tempfile::TempDir::new()?;
    let alice_path = cards.path().join("alice.card");
    let bob_path = cards.path().join("bob.card");
    std::fs::write(&alice_path, &alice_card)?;
    std::fs::write(&bob_path, &bob_card)?;
    let alice_path_str = alice_path.to_str().ok_or("non-utf8 alice card path")?;
    let bob_path_str = bob_path.to_str().ok_or("non-utf8 bob card path")?;
    rf_json(&b.socket, &["contact", "add", "--account", &bob.id, "--card-file", alice_path_str])?;
    rf_json(&a.socket, &["contact", "add", "--account", &alice.id, "--card-file", bob_path_str])?;
    poll_step(a, &["contact", "list", "--account", &alice.id], |value| lists_peer(value, bob))?;
    poll_step(b, &["contact", "list", "--account", &bob.id], |value| lists_peer(value, alice))?;
    Ok(())
}

fn enable(daemon: &Daemon, account: &Account) -> e2e::Result<()> {
    let value =
        until_ok(daemon, &["attachment", "enable", "--account", &account.id, "--from-node"])?;
    assert_eq!(value["enabled"], true, "the pin is stored: {value}");
    Ok(())
}

fn import(
    daemon: &Daemon,
    account: &Account,
    message: &str,
    output: &Path,
    timeout: Duration,
) -> std::io::Result<std::process::Output> {
    let output_text = output.to_string_lossy().into_owned();
    rf_output_with_timeout(
        &daemon.socket,
        &[
            "attachment",
            "import",
            "--account",
            &account.id,
            "--message",
            message,
            "--index",
            "0",
            "--output",
            &output_text,
        ],
        timeout,
    )
}

/// Observe asynchronous retirement without accepting another CLI failure as pending.
fn revoke_status(
    daemon: &Daemon,
    account: &Account,
    message: &str,
    timeout: Duration,
) -> e2e::Result<Value> {
    let args = ["object", "revoke", "--account", &account.id, "--message", message];
    let output = rf_output_with_timeout(&daemon.socket, &args, timeout)?;
    let value: Value = serde_json::from_slice(&output.stdout)?;
    let settled = output.status.success() && value["state"] == "relay_erased";
    // The CLI deliberately exits 1 until the authenticated source acknowledges erasure.
    // Only that exact status, state and refusal may reach the existing bounded poll loop.
    let pending = output.status.code() == Some(1)
        && value["state"] == "retirement_pending"
        && String::from_utf8_lossy(&output.stderr).trim() == "retirement_pending";
    if settled || pending {
        return Ok(value);
    }
    Err(format!(
        "rf {args:?} unexpected retirement result ({}): stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
    .into())
}

/// Imports until it succeeds: the message may still be settling on the receiving daemon.
fn import_ok(
    daemon: &Daemon,
    account: &Account,
    message: &str,
    output: &Path,
) -> e2e::Result<Vec<u8>> {
    let deadline = Instant::now() + STEP;
    loop {
        let result = import(daemon, account, message, output, remaining(deadline))?;
        if result.status.success() {
            return Ok(std::fs::read(output)?);
        }
        if Instant::now() >= deadline {
            let log =
                std::fs::read_to_string(daemon.data_root.join("daemon.log")).unwrap_or_default();
            let tail: String =
                log.chars().rev().take(3000).collect::<Vec<_>>().into_iter().rev().collect();
            return Err(format!(
                "import of {message} never succeeded: {}; daemon_log_tail={tail}",
                String::from_utf8_lossy(&result.stderr)
            )
            .into());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn message_id(view: &Value, text: &str) -> e2e::Result<String> {
    view["messages"]
        .as_array()
        .and_then(|rows| rows.iter().find(|row| row["text"] == text))
        .and_then(|row| row["id"].as_str())
        .map(str::to_owned)
        .ok_or_else(|| format!("no message with text {text:?} in {view}").into())
}

fn scratch(daemon: &Daemon, name: &str) -> e2e::Result<PathBuf> {
    let dir = daemon.data_root.join("attach-e2e");
    std::fs::create_dir_all(&dir)?;
    Ok(dir.join(name))
}

#[ignore = "cli e2e: CI job cli-e2e only; not a local lane gate"]
#[test]
fn a_file_is_sent_received_imported_revoked_and_then_refused() -> e2e::Result<()> {
    let started = Instant::now();
    step("boot", started);
    let stack = boot_stack_with_relay()?;
    let alice_d = start_daemon(&stack, "alice")?;
    let bob_d = start_daemon(&stack, "bob")?;
    run(&stack, &alice_d, &bob_d, started)
        .map_err(|error| format!("{error}; logs={}", dump_logs(&stack, &[&alice_d, &bob_d])))?;
    step("done", started);
    Ok(())
}

/// The scenario after boot; every error leaves through the caller, which adds the node and
/// daemon logs.
fn run(stack: &Stack, alice_d: &Daemon, bob_d: &Daemon, started: Instant) -> e2e::Result<()> {
    step("configure nodes", started);
    configure_node(alice_d, &stack.discovery_url)?;
    configure_node(bob_d, &stack.discovery_url)?;
    step("create accounts", started);
    let alice = create_account(alice_d, "Alice")?;
    let bob = create_account(bob_d, "Bob")?;
    step("exchange contacts", started);
    exchange(alice_d, &alice, bob_d, &bob)?;
    let conversation = dm_conversation(&alice, &bob)?;
    step("enable attachments", started);
    enable(alice_d, &alice)?;
    enable(bob_d, &bob)?;

    // Five MiB: two segments and ten network chunks through the gateway and the relay.
    let source = scratch(alice_d, "source.bin")?;
    let original = file_bytes(5 * 1024 * 1024, 7);
    std::fs::write(&source, &original)?;
    let source_text = source.to_string_lossy().into_owned();
    step("layer declarations", started);
    declared(alice_d, &alice)?;
    declared(bob_d, &bob)?;
    step("send", started);
    let caption = "a real file over the real wire";
    let sent = send_fresh(alice_d, "attach", |message| {
        [
            "dm",
            "send",
            "--account",
            &alice.id,
            "--conversation",
            &conversation,
            "--message",
            message,
            "--envelope",
            message,
            "--source-principal",
            &alice.principal_id,
            "--sender",
            &alice.device_id,
            "--recipient-device",
            &bob.device_id,
            "--recipient-principal-commitment",
            &bob.principal_commitment,
            "--target",
            &bob.target_delivery_id,
            "--body",
            caption,
            "--attach",
            &source_text,
        ]
        .map(str::to_owned)
        .to_vec()
    })?;
    assert_eq!(sent["delivery_state"], "submitted", "the send reached every device: {sent}");
    let sent_id = sent["message_id"].as_str().ok_or("sent message id")?.to_owned();

    step("receive", started);
    let received = poll_step(
        bob_d,
        &["dm", "read", "--account", &bob.id, "--conversation", &conversation],
        |value| contains_all_texts(value, &[caption]),
    )?;
    let received_id = message_id(&received, caption)?;
    assert_eq!(received_id, sent_id, "sender and receiver name the message the same way");

    step("recipient import", started);
    let bob_out = scratch(bob_d, "received.bin")?;
    let bob_bytes = import_ok(bob_d, &bob, &received_id, &bob_out)?;
    assert_eq!(bob_bytes, original, "the recipient imports the exact bytes");

    step("sender import", started);
    let alice_out = scratch(alice_d, "own-copy.bin")?;
    let alice_bytes = import_ok(alice_d, &alice, &sent_id, &alice_out)?;
    assert_eq!(alice_bytes, original, "the sender imports its own file");

    // Revoke at the sender, then every later import is refused and a failed import keeps
    // the earlier output untouched.
    step("revoke", started);
    let deadline = Instant::now() + STEP;
    let erased = loop {
        let state = revoke_status(alice_d, &alice, &sent_id, remaining(deadline))?;
        if state["state"] == "relay_erased" || Instant::now() >= deadline {
            break state;
        }
        std::thread::sleep(Duration::from_millis(500));
    };
    assert_eq!(erased["state"], "relay_erased", "the relay confirmed the cleanup: {erased}");

    step("refused imports", started);
    let refused = import(bob_d, &bob, &received_id, &bob_out, STEP)?;
    assert!(!refused.status.success(), "a revoked file must not import again");
    let reason = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(
        reason.contains("attachment_deleted"),
        "the recipient is refused with the stable code, got {reason:?}"
    );
    assert_eq!(std::fs::read(&bob_out)?, original, "a failed import never touches its output");
    let own = import(alice_d, &alice, &sent_id, &alice_out, STEP)?;
    assert!(!own.status.success(), "the sender is refused as well");
    assert_eq!(std::fs::read(&alice_out)?, original, "the sender's earlier output stays");
    Ok(())
}

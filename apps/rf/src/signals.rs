// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Process stop signals for `rf daemon start`. A first signal asks the local bus to stop through
//! the same path `daemon.stop` uses; a second signal, or the deadline, exits the process.

use std::time::Duration;
use tokio::sync::watch;

/// Upper bound from the first signal to process exit; the bus stop phases sum to about 4 s.
pub(crate) const STOP_DEADLINE: Duration = Duration::from_secs(8);
/// Exit code of a forced exit (128 + SIGINT).
const FORCED_EXIT: i32 = 130;

/// Resolves with the name of the signal that arrived.
#[cfg(unix)]
struct Signals {
    term: tokio::signal::unix::Signal,
    int: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl Signals {
    fn new() -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self { term: signal(SignalKind::terminate())?, int: signal(SignalKind::interrupt())? })
    }

    async fn next(&mut self) -> &'static str {
        tokio::select! {
            _ = self.term.recv() => "SIGTERM",
            _ = self.int.recv() => "SIGINT",
        }
    }
}

#[cfg(windows)]
struct Signals {
    c: tokio::signal::windows::CtrlC,
    brk: tokio::signal::windows::CtrlBreak,
}

#[cfg(windows)]
impl Signals {
    fn new() -> std::io::Result<Self> {
        Ok(Self {
            c: tokio::signal::windows::ctrl_c()?,
            brk: tokio::signal::windows::ctrl_break()?,
        })
    }

    async fn next(&mut self) -> &'static str {
        tokio::select! {
            _ = self.c.recv() => "CTRL_C",
            _ = self.brk.recv() => "CTRL_BREAK",
        }
    }
}

/// Installs the handlers and returns the receiver to hand to the local bus. Handlers are
/// registered before this returns, so no signal after it takes the default disposition.
pub(crate) fn install() -> std::io::Result<watch::Receiver<bool>> {
    let mut signals = Signals::new()?;
    let (stop, receiver) = watch::channel(false);
    tokio::spawn(async move {
        let first = signals.next().await;
        tracing::info!(signal = first, "stop signal received; shutting down");
        stop.send_replace(true);
        tokio::select! {
            second = signals.next() => {
                tracing::warn!(signal = second, "second stop signal; exiting now");
            }
            () = tokio::time::sleep(STOP_DEADLINE) => {
                tracing::warn!(deadline_ms = STOP_DEADLINE.as_millis(), "stop deadline passed; exiting");
            }
        }
        std::process::exit(FORCED_EXIT);
    });
    Ok(receiver)
}

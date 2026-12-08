// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Media tasks share the upstream bounded reactor pool, independently of account work.

use std::future::Future;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::sync::oneshot;
use tracing::instrument::WithSubscriber;
use webrtc::runtime::Runtime;

use crate::error::Error;

/// One process-wide media reactor thread; the SDK admits one in-process audio session.
pub(crate) const REACTOR_THREADS: usize = 1;
static REACTOR: OnceLock<Handle> = OnceLock::new();
const ADMISSION_WAIT: Duration = Duration::from_secs(2);

/// Validate upstream reactor admission before a peer connection can be published.
/// Upstream intentionally falls back to the ambient runtime on a failed thread spawn;
/// that does not meet this transport's isolation requirement, so refuse the call.
pub(crate) async fn admit_reactor(runtime: &Arc<dyn Runtime>) -> Result<(), Error> {
    if REACTOR.get().is_some() {
        return Ok(());
    }
    let ambient = Handle::try_current()
        .map_err(|_| Error::rejected("media runtime context is unavailable"))?;
    let (send, receive) = oneshot::channel();
    let probe = runtime.spawn_reactor(
        REACTOR_THREADS,
        Box::pin(async move {
            let _ = send.send(Handle::try_current().ok());
        }),
    );
    let admitted = tokio::time::timeout(ADMISSION_WAIT, receive).await;
    probe.abort();
    let Ok(Ok(Some(handle))) = admitted else {
        return Err(Error::rejected("media reactor did not start"));
    };
    if handle.id() == ambient.id() {
        return Err(Error::rejected("media reactor isolation is unavailable"));
    }
    let _ = REACTOR.set(handle);
    Ok(())
}

/// Owned media work. Dropping or aborting it cancels the underlying task.
#[must_use = "dropping the media task cancels it"]
pub struct MediaTask {
    task: tokio::task::JoinHandle<()>,
    stopped: oneshot::Receiver<()>,
}

impl MediaTask {
    /// Cancel at the next asynchronous suspension point.
    pub fn abort(&self) {
        self.task.abort();
    }

    /// Wait until the task, including its frame copies, has stopped.
    pub async fn stopped(&mut self) {
        let _ = (&mut self.stopped).await;
    }
}

impl Drop for MediaTask {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Run bounded media work on the already admitted upstream peer-connection reactor.
/// A synchronous host caller does not need an ambient Tokio context.
///
/// # Errors
/// No peer connection has successfully admitted the dedicated reactor.
pub fn spawn_media(future: impl Future<Output = ()> + Send + 'static) -> Result<MediaTask, Error> {
    let reactor = REACTOR.get().ok_or_else(|| Error::rejected("media reactor is unavailable"))?;
    let (stopped, receiver) = oneshot::channel();
    let task = reactor.spawn(
        async move {
            let _stopped = stopped;
            future.await;
        }
        .with_current_subscriber(),
    );
    Ok(MediaTask { task, stopped: receiver })
}

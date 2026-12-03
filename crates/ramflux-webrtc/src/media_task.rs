// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Media tasks share the upstream bounded reactor pool, independently of account work.

use std::future::Future;
use tokio::sync::oneshot;
use webrtc::runtime::JoinHandle;

use crate::error::Error;
use crate::factory::shared_runtime;

/// One process-wide media reactor thread; the SDK admits one in-process audio session.
pub(crate) const REACTOR_THREADS: usize = 1;

/// Owned media work. Dropping or aborting it cancels the underlying task.
#[must_use = "dropping the media task cancels it"]
pub struct MediaTask {
    task: Box<dyn JoinHandle>,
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

/// Run bounded media work on the same upstream pool as the peer-connection reactor.
///
/// # Errors
/// The configured WebRTC runtime is unavailable.
pub fn spawn_media(future: impl Future<Output = ()> + Send + 'static) -> Result<MediaTask, Error> {
    let (stopped, receiver) = oneshot::channel();
    let task = shared_runtime()?.spawn_reactor(
        REACTOR_THREADS,
        Box::pin(async move {
            let _stopped = stopped;
            future.await;
        }),
    );
    Ok(MediaTask { task, stopped: receiver })
}

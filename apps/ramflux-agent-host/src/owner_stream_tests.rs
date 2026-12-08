// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC
//! Wire-level owner lag and restart recovery, with a separate agent subscription.
use super::*;
use crate::{AgentHost, RuleEngine};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::{Notify, mpsc},
    task::JoinSet,
};
// Reuse the existing host fixture; its other scenarios belong to the integration suite.
#[allow(dead_code)]
#[path = "../tests/host/support.rs"]
mod support;
type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

const MAX_TEST_FRAME_BYTES: u32 = 65_536;
const MAX_TEST_CONNECTIONS: usize = 8;
const MAX_TEST_REQUESTS: usize = 512;

async fn read_frame(stream: &mut UnixStream) -> TestResultFrame {
    let len = stream.read_u32().await?;
    if len > MAX_TEST_FRAME_BYTES {
        return Err("test: oversized bus frame".into());
    }
    let mut bytes = vec![0; usize::try_from(len)?];
    stream.read_exact(&mut bytes).await?;
    Ok(serde_json::from_slice(&bytes)?)
}
type TestResultFrame = std::result::Result<LocalBusFrame, Box<dyn std::error::Error + Send + Sync>>;
async fn write_frame(stream: &mut UnixStream, frame: &LocalBusFrame) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(frame)?;
    stream.write_u32(u32::try_from(bytes.len()).map_err(std::io::Error::other)?).await?;
    stream.write_all(&bytes).await
}

struct Server {
    tasks: JoinSet<()>,
    tails: Arc<AtomicUsize>,
    recovered: Arc<Notify>,
    lagged: Arc<Notify>,
    recovering: Arc<Notify>,
    release_recovery: Arc<Notify>,
}
impl Server {
    fn start(socket: &std::path::Path, lag: bool) -> std::io::Result<Self> {
        let listener = UnixListener::bind(socket)?;
        let tails = Arc::new(AtomicUsize::new(0));
        let recovered = Arc::new(Notify::new());
        let lagged = Arc::new(Notify::new());
        let recovering = Arc::new(Notify::new());
        let release_recovery = Arc::new(Notify::new());
        let (counts, ready) = (Arc::clone(&tails), Arc::clone(&recovered));
        let (notice, release) = (Arc::clone(&lagged), Arc::clone(&release_recovery));
        let entered = Arc::clone(&recovering);
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let mut children = JoinSet::new();
            for _ in 0..MAX_TEST_CONNECTIONS {
                let Ok((mut stream, _)) = listener.accept().await else { return };
                let (counts, ready) = (Arc::clone(&counts), Arc::clone(&ready));
                let (notice, release) = (Arc::clone(&notice), Arc::clone(&release));
                let entered = Arc::clone(&entered);
                children.spawn(async move {
                    for _ in 0..MAX_TEST_REQUESTS {
                        let Ok(mut request) = read_frame(&mut stream).await else { return };
                        let method = request.method.clone();
                        request.kind = LocalBusFrameKind::Response;
                        request.body = if method == "stream.read" {
                            let cursor = request.body["since_seq"].as_u64().expect("test: cursor");
                            // 198 exceeds the live queue capacity. Recovery must pull two pages.
                            let head = if lag && counts.load(Ordering::SeqCst) > 0 { 199 } else { 198 };
                            if lag && head == 199 {
                                entered.notify_one();
                                release.notified().await;
                            }
                            let next = cursor.saturating_add(128).min(head);
                            let events = ((cursor+1)..=next).map(|seq| json!({
                                "seq":seq,"topic":if seq>=198 {"agent.approval"} else {"group.event"},
                                "body":{"approval_id":"pending-before-restart","source":"prx","status":"pending"}
                            })).collect::<Vec<_>>();
                            json!({"bounds":{"head_seq":head},"resync_required":false,"next_cursor":next,"events":events})
                        } else {
                            assert_eq!(method, "bus.subscribe", "test: owner must use only journal reads and tail");
                            assert!(request.body["since_seq"].as_u64().is_some_and(|n| n>=198), "live replay must start after bounded recovery");
                            json!({"head_seq":198,"subscribed":true})
                        };
                        if write_frame(&mut stream, &request).await.is_err() { return; }
                        if method == "bus.subscribe" {
                            let count = counts.fetch_add(1, Ordering::SeqCst);
                            if lag && count == 0 {
                                request.kind = LocalBusFrameKind::Event;
                                request.method = "stream.lagged".into();
                                request.body = json!({"last_delivered_seq":198});
                                if write_frame(&mut stream, &request).await.is_err() { return; }
                                notice.notify_one();
                            } else { ready.notify_one(); }
                        }
                    }
                });
            }
        });
        Ok(Self { tasks, tails, recovered, lagged, recovering, release_recovery })
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.tasks.abort_all();
    }
}

struct Agent {
    inner: support::Fake,
    events: mpsc::Receiver<Result<LocalBusFrame>>,
    submitted: Arc<Notify>,
}
impl AgentBus for Agent {
    async fn request(&mut self, method: &str, body: Value, op: Option<&str>) -> Result<Value> {
        let result = self.inner.request(method, body, op).await;
        if method == "message.submit" {
            self.submitted.notify_one();
        }
        result
    }
    async fn next_event(&mut self) -> Result<LocalBusFrame> {
        self.events.recv().await.ok_or(Error::Bus)?
    }
}

#[tokio::test]
async fn owner_lag_recovers_without_restarting_agent_subscription_or_cursor() -> TestResult {
    tokio::time::timeout(Duration::from_secs(10), async {
        let f = support::Fixture::new()?;
        let server = Server::start(&f.config.socket, true)?;
        let (send, events) = mpsc::channel(4);
        let submitted = Arc::new(Notify::new());
        let mut agent =
            Agent { inner: support::Fake::default(), events, submitted: Arc::clone(&submitted) };
        let mut host = AgentHost::new(f.config.clone(), RuleEngine::new(&f.config)?)?;
        host.start(&mut agent).await?;
        let mut owner = Some(OwnerStream::new(f.config.socket.clone(), "owner".into()));
        let drive = async {
            server.lagged.notified().await;
            server.recovering.notified().await;
            send.send(Ok(support::incoming(11, false)))
                .await
                .expect("test: agent still running after owner lag");
            submitted.notified().await;
            server.release_recovery.notify_one();
            server.recovered.notified().await;
            send.send(Err(Error::Bus)).await.expect("test: controlled agent stop");
        };
        let (result, ()) = tokio::join!(host.run_paired(&mut agent, &mut owner), drive);
        assert!(
            matches!(result, Err(Error::Bus)),
            "only the deliberate agent disconnect may end the loop"
        );
        assert_eq!(server.tails.load(Ordering::SeqCst), 2, "owner must recover its lagged tail");
        assert_eq!(
            agent.inner.requests.iter().filter(|(m, _)| m == "bus.subscribe").count(),
            1,
            "owner lag must not resubscribe the agent"
        );
        assert_eq!(
            host.checkpoint().cursor,
            Some(11),
            "agent cursor must advance across owner lag"
        );
        assert_eq!(agent.inner.replies.len(), 1, "agent input must still produce its reply");
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn pending_approval_before_restart_is_recovered_from_bounded_pages() -> TestResult {
    tokio::time::timeout(Duration::from_secs(10), async {
        let f = support::Fixture::new()?;
        let _server = Server::start(&f.config.socket, false)?;
        for _ in 0..2 {
            let mut owner = OwnerStream::new(f.config.socket.clone(), "owner".into());
            let frame = owner.next_event().await?;
            assert_eq!(
                frame.seq,
                Some(198),
                "restart must recover the old approval beyond the first page"
            );
            assert_eq!(
                frame.body["approval_id"], "pending-before-restart",
                "stored approval must remain visible"
            );
        }
        Ok(())
    })
    .await?
}

#[derive(Default)]
struct Snapshot {
    full: bool,
}
impl AgentBus for Snapshot {
    fn request(
        &mut self,
        method: &str,
        _: Value,
        _: Option<&str>,
    ) -> impl std::future::Future<Output = Result<Value>> {
        let result = match method {
            "stream.read" => Ok(json!({"bounds":{"head_seq":198},"resync_required":true})),
            "agent.approval.list" => {
                let mut rows = vec![
                    json!({"approval_id":"saved","status":"decided","source":"owner","decision":"approved"});
                    if self.full { SNAPSHOT_CAP } else { 2 }
                ];
                rows.last_mut().expect("test: nonempty snapshot")["approval_id"] = json!("second");
                Ok(json!({"approvals":rows}))
            }
            _ => Err(Error::Bus),
        };
        std::future::ready(result)
    }
    fn next_event(&mut self) -> impl std::future::Future<Output = Result<LocalBusFrame>> {
        std::future::ready(Err(Error::Bus))
    }
}
#[tokio::test]
async fn pruned_history_recovers_snapshot_but_full_snapshot_never_advances_cursor() -> TestResult {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut replay = Replay::new("owner".into());
        assert!(
            matches!(replay.page(&mut Snapshot { full: true }).await, Err(Error::Limit)),
            "possibly truncated snapshot must fail closed"
        );
        assert_eq!(replay.cursor, 0, "failed recovery must retain its retry point");
        assert!(
            replay.page(&mut Snapshot::default()).await?,
            "complete snapshot catches up to its captured head"
        );
        let first = replay.pending.pop_front().expect("test: recovered decision");
        let second = replay.pending.pop_front().expect("test: second recovered decision");
        assert_eq!(
            first.body["approval_id"], "saved",
            "pruning must not lose the durable approval"
        );
        assert_ne!(
            first.frame_id, second.frame_id,
            "retry deduplication must preserve distinct recovered approvals"
        );
        Ok(())
    })
    .await?
}

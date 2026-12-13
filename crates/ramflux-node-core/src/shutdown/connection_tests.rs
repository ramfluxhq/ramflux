// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

use super::connections::*;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn sockets() -> std::io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let peer = TcpStream::connect(listener.local_addr()?)?;
    let (socket, _) = listener.accept()?;
    Ok((socket, peer))
}

#[test]
fn capacity_rejects_and_guard_drop_releases_slot() -> Result<(), Box<dyn std::error::Error>> {
    let set = ConnectionSet::new(1);
    let (socket, _peer) = sockets()?;
    let guard = set.register(&socket)?.ok_or("first admission refused")?;
    let (other, mut peer) = sockets()?;
    assert!(set.register(&other)?.is_none());
    peer.set_read_timeout(Some(Duration::from_secs(1)))?;
    assert_eq!(peer.read(&mut [0; 1])?, 0);
    drop(guard);
    assert!(set.is_empty());
    Ok(())
}

#[test]
fn drain_count_reaches_zero_after_context_clones_drop() -> Result<(), Box<dyn std::error::Error>> {
    struct CountedContext(Arc<ConnectionSet>, Arc<()>, std::sync::mpsc::Sender<()>);
    impl Drop for CountedContext {
        fn drop(&mut self) {
            assert_eq!(self.0.len(), 1, "membership released before context drop");
            assert_eq!(Arc::strong_count(&self.1), 2);
            assert!(self.2.send(()).is_ok());
        }
    }
    let set = ConnectionSet::new(1);
    let store = Arc::new(());
    let (done, receive) = std::sync::mpsc::channel();
    let (socket, _peer) = sockets()?;
    set.spawn(socket, CountedContext(Arc::clone(&set), Arc::clone(&store), done), |_, _, _| {})?;
    receive.recv_timeout(Duration::from_secs(1))?;
    assert_eq!(set.wait_empty(Instant::now() + Duration::from_secs(1)), 0);
    assert_eq!(Arc::strong_count(&store), 1);
    Ok(())
}

#[test]
fn idle_read_is_interrupted_without_waiting_for_socket_timeout()
-> Result<(), Box<dyn std::error::Error>> {
    let set = ConnectionSet::new(1);
    let (socket, _peer) = sockets()?;
    set.spawn(socket, (), |mut socket, (), _| {
        let _ = socket.read(&mut [0; 1]);
    })?;
    set.stop_idle();
    assert_eq!(set.wait_empty(Instant::now() + Duration::from_secs(1)), 0);
    Ok(())
}

#[test]
fn force_close_interrupts_blocked_response_write() -> Result<(), Box<dyn std::error::Error>> {
    let set = ConnectionSet::new(1);
    let (socket, _peer) = sockets()?;
    let (sender, receiver) = std::sync::mpsc::channel();
    set.spawn(socket, (), move |mut socket, (), connection| {
        let Some(_request) = connection.begin_request() else {
            return;
        };
        let _ = sender.send(());
        let bytes = vec![0; 65536];
        while socket.write_all(&bytes).is_ok() {}
    })?;
    receiver.recv_timeout(Duration::from_secs(1))?;
    set.stop_idle();
    assert!(!set.is_empty());
    set.force_close();
    assert_eq!(set.wait_empty(Instant::now() + Duration::from_secs(1)), 0);
    Ok(())
}

#[test]
fn connection_context_drops_before_membership_even_when_slow()
-> Result<(), Box<dyn std::error::Error>> {
    struct SlowContext {
        set: Arc<ConnectionSet>,
        observed: Arc<std::sync::atomic::AtomicBool>,
        dropping: std::sync::mpsc::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
    }
    impl Drop for SlowContext {
        fn drop(&mut self) {
            let _ = self.dropping.send(());
            // Held by the test; a failed test drops its sender, which also ends this wait.
            let _ = self.release.recv();
            self.observed.store(self.set.len() == 1, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let set = ConnectionSet::new(1);
    let (socket, _peer) = sockets()?;
    let observed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (dropping, started) = std::sync::mpsc::channel();
    let (finish, release) = std::sync::mpsc::channel();
    let context =
        SlowContext { set: Arc::clone(&set), observed: Arc::clone(&observed), dropping, release };
    set.spawn(socket, context, |_, _, _| {})?;
    started.recv_timeout(Duration::from_secs(1))?;
    assert_eq!(set.len(), 1, "membership released while the context was still dropping");
    finish.send(())?;
    assert_eq!(set.wait_empty(Instant::now() + Duration::from_secs(2)), 0);
    assert!(
        observed.load(std::sync::atomic::Ordering::SeqCst),
        "membership released before context"
    );
    Ok(())
}

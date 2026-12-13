// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! The supervising daemon holds stdin open. EOF fences an orphan without PID polling or secrets.

use ramflux_agent_host::{Error, Result};
use tokio::io::AsyncReadExt;
use tokio::net::unix::pipe::Receiver;

pub(crate) async fn parent_closed(supervised: bool) -> Result<()> {
    if !supervised {
        return std::future::pending().await;
    }
    let pipe = rustix::io::dup(std::io::stdin()).map_err(|_| Error::State)?;
    rustix::io::fcntl_setfd(&pipe, rustix::io::FdFlags::CLOEXEC).map_err(|_| Error::State)?;
    let mut pipe = Receiver::from_owned_fd(pipe).map_err(|_| Error::State)?;
    let mut byte = [0_u8; 1];
    loop {
        match pipe.read(&mut byte).await {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(Error::Config),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(Error::State),
        }
    }
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Debug-only driver barriers tied to actual ordered group state.

use crate::SdkError;
use crate::gateway::access::{GatewayCallFuture, MlsFrameAccess};
use crate::mls::{key_packages, order};
use std::path::PathBuf;
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) struct Access<'a, A> {
    inner: &'a mut A,
    socket: Option<PathBuf>,
}

impl<'a, A> Access<'a, A> {
    pub(super) fn new(inner: &'a mut A, socket: Option<PathBuf>) -> Self {
        Self { inner, socket }
    }
}

fn rejected(message: impl std::fmt::Display) -> SdkError {
    SdkError::LocalBus(format!("debug ordered-submit barrier: {message}"))
}

#[cfg(unix)]
async fn arrive(path: PathBuf, group_id: &[u8], epoch: u64) -> Result<(), SdkError> {
    if !path.is_absolute() || group_id.len() != 32 {
        return Err(rejected("absolute socket and32-byte group id required"));
    }
    let exchange = async {
        let mut socket = tokio::net::UnixStream::connect(path).await.map_err(rejected)?;
        socket.write_all(group_id).await.map_err(rejected)?;
        socket.write_all(&epoch.to_be_bytes()).await.map_err(rejected)?;
        let mut release = [0_u8; 1];
        socket.read_exact(&mut release).await.map_err(rejected)?;
        if release != [1] {
            return Err(rejected("driver did not release staged submissions"));
        }
        Ok(())
    };
    tokio::time::timeout(std::time::Duration::from_secs(15), exchange)
        .await
        .map_err(|_| rejected("15-second deadline"))?
}

#[cfg(not(unix))]
fn arrive(_path: PathBuf, _group_id: &[u8], _epoch: u64) -> GatewayCallFuture<'_, ()> {
    Box::pin(async { Err(rejected("staged-submit socket barrier requires Unix")) })
}

const RECOVERY_BARRIER: &str = "mls-debug/recovery-barrier";

#[derive(serde::Serialize, serde::Deserialize)]
struct RecoveryBarrier {
    scope: Vec<u8>,
    socket: PathBuf,
}

pub(super) fn arm_recovery(
    client: &crate::RamfluxClient,
    scope: &[u8],
    socket: PathBuf,
) -> Result<(), SdkError> {
    if !socket.is_absolute() || socket.as_os_str().len() > 100 {
        return Err(rejected("bounded absolute recovery socket required"));
    }
    let kv = crate::mls::SqlMlsKv::new(client.account_db()?.mls_kv());
    if order::ConvStore::new(&kv).get(scope)?.is_none() {
        return Err(rejected("recovery barrier requires an admitted scope"));
    }
    client.account_db()?.persist_actor_state(
        RECOVERY_BARRIER,
        &RecoveryBarrier { scope: scope.to_vec(), socket },
    )?;
    Ok(())
}

pub(crate) async fn before_recovery(
    client: &crate::RamfluxClient,
    scope: &order::Scope,
) -> Result<(), SdkError> {
    let db = client.account_db()?;
    let Some(armed) = db.load_actor_state::<RecoveryBarrier>(RECOVERY_BARRIER)? else {
        return Ok(());
    };
    if armed.scope != scope.conversation_id {
        return Ok(());
    }
    db.remove_actor_state(RECOVERY_BARRIER)?;
    let runtime = crate::mls::MlsRuntime::open(client)?;
    let state = order::ConvStore::new(runtime.mls().kv())
        .get(&scope.conversation_id)?
        .ok_or_else(|| rejected("recovery scope disappeared"))?;
    let epoch = runtime.mls().status(&state.group_id)?.epoch;
    arrive(armed.socket, &state.group_id, epoch).await
}

impl<A: MlsFrameAccess + Send> MlsFrameAccess for Access<'_, A> {
    fn publish_key_packages(
        &mut self,
        request: key_packages::KeyPackagePublishRequest,
    ) -> GatewayCallFuture<'_, key_packages::KeyPackagePublishOutcome> {
        self.inner.publish_key_packages(request)
    }

    fn key_package_status(
        &mut self,
    ) -> GatewayCallFuture<'_, key_packages::KeyPackageStatusResponse> {
        self.inner.key_package_status()
    }

    fn fetch_key_packages<'a>(
        &'a mut self,
        anchor: &'a str,
    ) -> GatewayCallFuture<'a, key_packages::KeyPackageFetchResponse> {
        self.inner.fetch_key_packages(anchor)
    }

    fn dm_order(
        &mut self,
        request: order::DmOrderOp,
        orderer_node: Option<String>,
    ) -> GatewayCallFuture<'_, order::DmOrderReply> {
        Box::pin(async move {
            if let order::DmOrderOp::Submit(submit) = &request
                && submit.flag.is_none()
                && let Some(path) = self.socket.take()
            {
                arrive(path, &submit.group_id, submit.epoch).await?;
            }
            self.inner.dm_order(request, orderer_node).await
        })
    }
}

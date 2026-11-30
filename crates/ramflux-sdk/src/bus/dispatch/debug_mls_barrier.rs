// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

//! Debug-only driver barrier after staging, before an actual ordered commit submission.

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
async fn arrive(path: PathBuf, request: &order::DmSubmit) -> Result<(), SdkError> {
    if !path.is_absolute() || request.group_id.len() != 32 {
        return Err(rejected("absolute socket and32-byte group id required"));
    }
    let exchange = async {
        let mut socket = tokio::net::UnixStream::connect(path).await.map_err(rejected)?;
        socket.write_all(&request.group_id).await.map_err(rejected)?;
        socket.write_all(&request.epoch.to_be_bytes()).await.map_err(rejected)?;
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
fn arrive(_path: PathBuf, _request: &order::DmSubmit) -> GatewayCallFuture<'_, ()> {
    Box::pin(async { Err(rejected("staged-submit socket barrier requires Unix")) })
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
    ) -> GatewayCallFuture<'_, order::DmOrderReply> {
        Box::pin(async move {
            if let order::DmOrderOp::Submit(submit) = &request
                && submit.flag.is_none()
                && let Some(path) = self.socket.take()
            {
                arrive(path, submit).await?;
            }
            self.inner.dm_order(request).await
        })
    }
}

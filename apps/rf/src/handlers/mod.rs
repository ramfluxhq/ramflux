// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

#![allow(unused_imports)]

pub(crate) mod a2i;
pub(crate) mod account;
mod account_backup;
mod account_ceremony;
#[cfg(feature = "itest-memory-vault")]
mod account_itest;
pub(crate) mod admin;
pub(crate) mod agent;
pub(crate) mod attachment;
pub(crate) mod bot;
pub(crate) mod call;
#[cfg(unix)]
pub(crate) mod centre;
pub(crate) mod contact;
pub(crate) mod conversation_ops;
pub(crate) mod daemon;
#[cfg(feature = "itest-mls-debug")]
pub(crate) mod debug;
pub(crate) mod device;
pub(crate) mod diag;
pub(crate) mod dm;
pub(crate) mod grant;
pub(crate) mod group;
pub(crate) mod keychain;
pub(crate) mod mcp;
pub(crate) mod node;
mod terminal_provider;
#[cfg(not(unix))]
pub(crate) mod centre {
    pub(crate) fn handle(_: &crate::cli::CentreCommand) -> Result<(), crate::RfError> {
        Err(crate::RfError::Message(
            "centre key material requires Unix descriptor-relative filesystem support".into(),
        ))
    }
}
#[cfg(unix)]
mod node_custody;
#[cfg(unix)]
pub(crate) mod pairing;
#[cfg(not(unix))]
#[path = "pairing_unsupported.rs"]
pub(crate) mod pairing;
pub(crate) mod prx;
pub(crate) mod root;
pub(crate) mod username;
#[cfg(windows)]
mod windows_console;
#[cfg(not(unix))]
mod node_custody {
    pub(crate) fn provision(_: &crate::cli::NodeCustody, _: bool) -> Result<(), crate::RfError> {
        Err(crate::RfError::Message(
            "custody provisioning requires Unix descriptor-relative filesystem support".into(),
        ))
    }
}
pub(crate) mod object;
pub(crate) mod surface;
pub(crate) mod task;

#[cfg(not(target_os = "linux"))]
pub(crate) use crate::DEFAULT_DATA_ROOT;
pub(crate) use crate::RfError;
pub(crate) use crate::cli::*;
pub(crate) use crate::utils::*;
pub(crate) use ramflux_sdk::{
    GatewayQuicEndpointConfig, LocalBusA2iAcknowledgeRequest, LocalBusA2iAppendRequest,
    LocalBusAccountCreateRequest, LocalBusAccountPassphraseRotateRequest,
    LocalBusAccountUnlockRequest, LocalBusBotInstallRequest, LocalBusBotRevokeRequest,
    LocalBusBotTrustAddRequest, LocalBusCallAnswerRequest, LocalBusCallHangupRequest,
    LocalBusCallInviteRequest, LocalBusClient, LocalBusConfig, LocalBusContactAddRequest,
    LocalBusContactFederatedRequest, LocalBusContactLinkRequest, LocalBusContactRemoveRequest,
    LocalBusContactSafetyRequest, LocalBusConversationDisappearingExpireRequest,
    LocalBusConversationDisappearingSetRequest, LocalBusConversationMuteRequest,
    LocalBusConversationRequest, LocalBusDeviceRevokeRequest, LocalBusFederationRoute,
    LocalBusGrantRequest, LocalBusGrantRevokeRequest, LocalBusGroupCreateRequest,
    LocalBusGroupMemberAddRequest, LocalBusGroupMemberKickRequest,
    LocalBusGroupMemberRemoveRequest, LocalBusGroupNameSetRequest, LocalBusGroupReceiveRequest,
    LocalBusGroupRequest, LocalBusGroupRoleSetRequest, LocalBusGroupSendRequest,
    LocalBusMcpApprovalDecisionRequest, LocalBusMcpServerAddRequest, LocalBusMcpToolCallRequest,
    LocalBusMessageAckRequest, LocalBusMessageAttachmentInput, LocalBusMessageDeleteRequest,
    LocalBusMessageReceiptDeliveredRequest, LocalBusMessageReceiptReadRequest,
    LocalBusMessageSubmitRequest, LocalBusObjectDeleteRequest, LocalBusObjectGetBeginRequest,
    LocalBusObjectGetFinishRequest, LocalBusObjectGetReadRequest, LocalBusObjectGetRequest,
    LocalBusObjectImportRequest, LocalBusObjectPutBeginRequest, LocalBusObjectPutChunkRequest,
    LocalBusObjectPutFinishRequest, LocalBusObjectPutRequest, LocalBusObjectPutStatusRequest,
    LocalBusObjectRevokeRequest, LocalBusObjectShareRequest, LocalBusObjectTransferResumeRequest,
    LocalBusObjectTransferStatusRequest, MAX_LOCAL_BUS_CHUNK_PAYLOAD_BYTES,
    MAX_LOCAL_BUS_OBJECT_BYTES, MAX_LOCAL_BUS_ONE_SHOT_OBJECT_BYTES, OBJECT_PUT_PROTOCOL_VERSION,
    bindings,
};
pub(crate) use std::net::SocketAddr;
pub(crate) use std::path::PathBuf;
/// Serializes CLI request structs into the owned SDK request boundary.
async fn request_body<T: serde::Serialize>(
    bus: &mut LocalBusClient,
    account: Option<String>,
    api: &str,
    method: &str,
    body: T,
) -> Result<serde_json::Value, RfError> {
    Ok(bus.request(account, api, method, serde_json::to_value(body)?).await?)
}

mod agent_export;

pub(crate) mod vault;

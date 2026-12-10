// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! One exhaustive session-frame classification and per-helper reply registry.

use super::GatewayServerFrame;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum FrameKind {
    PushRouteRegistered,
    PushRouteRefused,
    PushRouteDeregistered,
    PushRouteTested,
    VoiceLease,
    TurnCredentials,
    Attachment,
    SessionEstablished,
    Deliver,
    ForwardAck,
    OwnDeviceFanout,
    IdentityRegistered,
    IdentityRegistrationRejected,
    PrincipalManifest,
    PrekeyPublished,
    Prekey,
    KeyPackagePublished,
    KeyPackageStatus,
    KeyPackages,
    DmOrder,
    RelayTokenV3Issued,
    Ack,
    Cursor,
    Resume,
    Nack,
    Heartbeat,
    Drain,
    InBandWake,
    NotificationsCleared,
    PushKeyset,
    Ephemeral,
    EphemeralResult,
    Close,
    /// A capable `resync` event (negotiated sessions only).
    Resync,
    CallResolved,
    GrantRenewed,
    GroupOpened,
    GroupReply,
    GroupLogGrew,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FrameClass {
    PushRoute,
    Reply,
    Event,
    Terminal,
    Unexpected,
}

impl FrameKind {
    pub(crate) const fn of(frame: &GatewayServerFrame) -> Self {
        match frame {
            GatewayServerFrame::PushRouteRegistered { .. } => Self::PushRouteRegistered,
            GatewayServerFrame::PushRouteRefused { .. } => Self::PushRouteRefused,
            GatewayServerFrame::PushRouteDeregistered { .. } => Self::PushRouteDeregistered,
            GatewayServerFrame::PushRouteTested { .. } => Self::PushRouteTested,
            GatewayServerFrame::VoiceLease { .. } => Self::VoiceLease,
            GatewayServerFrame::TurnCredentials { .. } => Self::TurnCredentials,
            GatewayServerFrame::Attachment { .. } => Self::Attachment,
            GatewayServerFrame::SessionEstablished { .. } => Self::SessionEstablished,
            GatewayServerFrame::Deliver { .. } => Self::Deliver,
            GatewayServerFrame::ForwardAck { .. } => Self::ForwardAck,
            GatewayServerFrame::OwnDeviceFanout { .. } => Self::OwnDeviceFanout,
            GatewayServerFrame::IdentityRegistered { .. } => Self::IdentityRegistered,
            GatewayServerFrame::IdentityRegistrationRejected { .. } => {
                Self::IdentityRegistrationRejected
            }
            GatewayServerFrame::PrincipalManifest { .. } => Self::PrincipalManifest,
            GatewayServerFrame::PrekeyPublished { .. } => Self::PrekeyPublished,
            GatewayServerFrame::Prekey { .. } => Self::Prekey,
            GatewayServerFrame::KeyPackagePublished { .. } => Self::KeyPackagePublished,
            GatewayServerFrame::KeyPackageStatus { .. } => Self::KeyPackageStatus,
            GatewayServerFrame::KeyPackages { .. } => Self::KeyPackages,
            GatewayServerFrame::DmOrder { .. } => Self::DmOrder,
            GatewayServerFrame::RelayTokenV3Issued { .. } => Self::RelayTokenV3Issued,
            GatewayServerFrame::Ack { .. } => Self::Ack,
            GatewayServerFrame::Cursor { .. } => Self::Cursor,
            GatewayServerFrame::Resume { .. } => Self::Resume,
            GatewayServerFrame::Nack { .. } => Self::Nack,
            GatewayServerFrame::Heartbeat { .. } => Self::Heartbeat,
            GatewayServerFrame::Drain { .. } => Self::Drain,
            GatewayServerFrame::InBandWake { .. } => Self::InBandWake,
            GatewayServerFrame::NotificationsCleared {} => Self::NotificationsCleared,
            GatewayServerFrame::PushKeyset { .. } => Self::PushKeyset,
            GatewayServerFrame::Ephemeral { .. } => Self::Ephemeral,
            GatewayServerFrame::EphemeralResult { .. } => Self::EphemeralResult,
            GatewayServerFrame::Close { .. } => Self::Close,
            GatewayServerFrame::CallResolved { .. } => Self::CallResolved,
            GatewayServerFrame::GrantRenewed { .. } => Self::GrantRenewed,
            GatewayServerFrame::GroupOpened { .. } => Self::GroupOpened,
            GatewayServerFrame::GroupReply { .. } => Self::GroupReply,
            GatewayServerFrame::GroupLogGrew { .. } => Self::GroupLogGrew,
        }
    }

    /// The kind a subscriber filters on; a capable deliver shares `Deliver` with legacy.
    pub(crate) const fn of_capable(event: &super::session_push::CapableEvent) -> Self {
        match event {
            super::session_push::CapableEvent::Deliver { .. } => Self::Deliver,
            super::session_push::CapableEvent::Resync { .. } => Self::Resync,
        }
    }

    pub(crate) const fn class(self) -> FrameClass {
        match self {
            Self::PushRouteRegistered
            | Self::PushRouteRefused
            | Self::PushRouteDeregistered
            | Self::PushRouteTested => FrameClass::PushRoute,
            Self::Deliver
            | Self::InBandWake
            | Self::NotificationsCleared
            | Self::PushKeyset
            | Self::Resync
            | Self::Ephemeral
            | Self::CallResolved
            | Self::GroupLogGrew => FrameClass::Event,
            Self::Drain | Self::Close => FrameClass::Terminal,
            Self::SessionEstablished => FrameClass::Unexpected,
            Self::VoiceLease
            | Self::TurnCredentials
            | Self::Attachment
            | Self::ForwardAck
            | Self::OwnDeviceFanout
            | Self::IdentityRegistered
            | Self::IdentityRegistrationRejected
            | Self::PrincipalManifest
            | Self::PrekeyPublished
            | Self::Prekey
            | Self::KeyPackagePublished
            | Self::KeyPackageStatus
            | Self::KeyPackages
            | Self::DmOrder
            | Self::RelayTokenV3Issued
            | Self::Ack
            | Self::Cursor
            | Self::Resume
            | Self::Nack
            | Self::Heartbeat
            | Self::EphemeralResult
            | Self::GrantRenewed
            | Self::GroupOpened
            | Self::GroupReply => FrameClass::Reply,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExpectedReply {
    Heartbeat,
    Submit,
    EphemeralSubmit,
    Fanout,
    Ack,
    Cursor,
    Resume,
    Identity,
    PublishPrekey,
    Manifest,
    Prekey,
    PublishKeyPackages,
    KeyPackageStatus,
    FetchKeyPackages,
    DmOrder,
    RelayTokenV3,
    VoiceLease,
    TurnCredentials,
    Attachment,
    PushRoute,
    GrantRenew,
}

impl ExpectedReply {
    pub(crate) const fn accepts(self, kind: FrameKind) -> bool {
        if matches!(kind, FrameKind::Nack) {
            return true;
        }
        match self {
            Self::Heartbeat => matches!(kind, FrameKind::Heartbeat),
            Self::Submit => matches!(kind, FrameKind::ForwardAck),
            Self::EphemeralSubmit => matches!(kind, FrameKind::EphemeralResult),
            Self::Fanout => matches!(kind, FrameKind::OwnDeviceFanout),
            Self::Ack => matches!(kind, FrameKind::Ack),
            Self::Cursor => matches!(kind, FrameKind::Cursor),
            Self::Resume => matches!(kind, FrameKind::Resume),
            Self::Identity => matches!(
                kind,
                FrameKind::IdentityRegistered | FrameKind::IdentityRegistrationRejected
            ),
            Self::PublishPrekey => matches!(kind, FrameKind::PrekeyPublished),
            Self::Manifest => matches!(kind, FrameKind::PrincipalManifest),
            Self::Prekey => matches!(kind, FrameKind::Prekey),
            Self::PublishKeyPackages => matches!(kind, FrameKind::KeyPackagePublished),
            Self::KeyPackageStatus => matches!(kind, FrameKind::KeyPackageStatus),
            Self::FetchKeyPackages => matches!(kind, FrameKind::KeyPackages),
            Self::DmOrder => matches!(kind, FrameKind::DmOrder),
            Self::RelayTokenV3 => matches!(kind, FrameKind::RelayTokenV3Issued),
            Self::VoiceLease => matches!(kind, FrameKind::VoiceLease),
            Self::TurnCredentials => matches!(kind, FrameKind::TurnCredentials),
            Self::Attachment => matches!(kind, FrameKind::Attachment),
            Self::PushRoute => matches!(
                kind,
                FrameKind::PushRouteRegistered
                    | FrameKind::PushRouteRefused
                    | FrameKind::PushRouteDeregistered
                    | FrameKind::PushRouteTested
            ),
            Self::GrantRenew => matches!(kind, FrameKind::GrantRenewed),
        }
    }
}

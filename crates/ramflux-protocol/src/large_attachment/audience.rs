// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! The authenticated reader of a native grant, independent of its uploader.

use super::native::{Cursor, identity};
use super::{FormatError, QualifiedOwner, digest, requester_digest};

/// Exactly one reader identity. An opaque key contains no account or routing identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachmentAudience {
    Device(QualifiedOwner),
    OpaqueKey([u8; 32]),
}

impl From<QualifiedOwner> for AttachmentAudience {
    fn from(device: QualifiedOwner) -> Self {
        Self::Device(device)
    }
}

impl AttachmentAudience {
    /// # Errors
    /// Refuses an opaque audience at a device-only authority boundary.
    pub fn device(&self) -> Result<&QualifiedOwner, FormatError> {
        match self {
            Self::Device(device) => Ok(device),
            Self::OpaqueKey(_) => Err(FormatError("device audience required")),
        }
    }

    /// # Errors
    /// Refuses an opaque audience at a device-only authority boundary.
    pub fn device_mut(&mut self) -> Result<&mut QualifiedOwner, FormatError> {
        match self {
            Self::Device(device) => Ok(device),
            Self::OpaqueKey(_) => Err(FormatError("device audience required")),
        }
    }

    #[must_use]
    pub fn signing_public_key(&self) -> &[u8; 32] {
        match self {
            Self::Device(device) => &device.signing_public_key,
            Self::OpaqueKey(key) => key,
        }
    }

    /// Stable reader identity, excluding the device's routing home.
    /// # Errors
    /// Refuses malformed device identities or opaque public keys.
    pub fn requester_digest(&self) -> Result<[u8; 32], FormatError> {
        match self {
            Self::Device(device) => requester_digest(device),
            Self::OpaqueKey(key) => {
                valid_key(key)?;
                digest("ramflux.attachment.opaque_requester.v1", key)
            }
        }
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) -> Result<(), FormatError> {
        match self {
            Self::Device(device) => {
                out.push(1);
                qualified(out, device)
            }
            Self::OpaqueKey(key) => {
                valid_key(key)?;
                out.push(2);
                out.extend(key);
                Ok(())
            }
        }
    }

    pub(super) fn decode(cursor: &mut Cursor<'_>) -> Result<Self, FormatError> {
        match cursor.take(1)? {
            [1] => Ok(Self::Device(read_qualified(cursor)?)),
            [2] => {
                let key = cursor.array()?;
                valid_key(&key)?;
                Ok(Self::OpaqueKey(key))
            }
            _ => Err(FormatError("grant audience")),
        }
    }
}

fn valid_key(key: &[u8; 32]) -> Result<(), FormatError> {
    let key = ed25519_dalek::VerifyingKey::from_bytes(key)
        .map_err(|_| FormatError("opaque audience key"))?;
    if key.is_weak() {
        return Err(FormatError("opaque audience key"));
    }
    Ok(())
}

pub(super) fn qualified(out: &mut Vec<u8>, device: &QualifiedOwner) -> Result<(), FormatError> {
    identity(out, &device.account_anchor)?;
    identity(out, &device.device_id)?;
    if device.device_epoch == 0 {
        return Err(FormatError("device epoch"));
    }
    out.extend(device.device_epoch.to_be_bytes());
    out.extend(device.signing_public_key);
    identity(out, &device.home_node_id)
}

pub(super) fn read_qualified(cursor: &mut Cursor<'_>) -> Result<QualifiedOwner, FormatError> {
    Ok(QualifiedOwner {
        account_anchor: cursor.identity()?,
        device_id: cursor.identity()?,
        device_epoch: cursor.u64()?,
        signing_public_key: cursor.array()?,
        home_node_id: cursor.identity()?,
    })
}

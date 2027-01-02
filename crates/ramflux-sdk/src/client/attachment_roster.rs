// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Media-target roster for an attachment send. Every device, key and layer comes from a
//! verified custody record (CARD-HEAD-PIN B+: same anchor and master certificate, current
//! epoch and head), never from a raw directory entry, and a layer counts only inside the
//! window of its own signed declaration. The roster is rebuilt at wrapping and again at
//! admission, so a device that stopped being a target is never granted a key it should not have.

use std::collections::BTreeMap;

use crate::RamfluxClient;
use crate::SdkError;
use crate::attachment_send::{CODE_AUTHORITY_UNAVAILABLE, MediaDevice, MediaScope, choose_targets};

/// What the roster is for.
pub(crate) enum RosterScope<'a> {
    Dm { peer_root: &'a str },
    Notepad,
}

/// A frozen set of media targets plus the membership generation it was read at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MediaRoster {
    pub targets: Vec<MediaDevice>,
    pub epoch: u64,
}

impl MediaRoster {
    /// The identity of the set: the ordered `(anchor, device, epoch)` triples.
    #[must_use]
    pub(crate) fn keys(&self) -> Vec<(String, String, u64)> {
        let mut keys: Vec<_> = self
            .targets
            .iter()
            .map(|device| {
                (device.account_anchor.clone(), device.device_id.clone(), device.device_epoch)
            })
            .collect();
        keys.sort();
        keys
    }
}

impl RamfluxClient {
    /// Plans the media targets from the verified cache. `homes` maps a root commitment to its
    /// home node. The sender's own device is never a target.
    /// # Errors
    /// Returns `authority_unavailable` for a missing verified record, the same family with
    /// reason `home_unpinned` for a missing home pin, and
    /// the `choose_targets` refusals (`peer_upgrade_required`, `recipient_empty`,
    /// `recipient_limit`).
    pub(crate) fn plan_media_roster(
        &self,
        scope: &RosterScope<'_>,
        homes: &BTreeMap<String, String>,
        group_epoch: u64,
    ) -> Result<MediaRoster, SdkError> {
        let now = u64::try_from(crate::time::now_unix_timestamp())
            .map_err(|_| SdkError::LocalBus("clock".into()))?;
        let own_root = self.own_account_anchor()?;
        let sender = self
            .device_branch
            .as_ref()
            .map(|branch| (branch.device_id.clone(), branch.device_epoch))
            .ok_or(SdkError::IdentityRootMissing)?;
        let mut devices = Vec::new();
        let media_scope = match scope {
            RosterScope::Dm { peer_root } => {
                self.collect((peer_root, false), &sender, homes, now, &mut devices)?;
                self.collect((&own_root, true), &sender, homes, now, &mut devices)?;
                devices.retain(|device| {
                    !(device.account_anchor == own_root
                        && device.device_id == sender.0
                        && device.device_epoch == sender.1)
                });
                MediaScope::Dm
            }
            RosterScope::Notepad => {
                self.collect((&own_root, true), &sender, homes, now, &mut devices)?;
                MediaScope::Notepad
            }
        };
        let targets = choose_targets(media_scope, &devices)?;
        Ok(MediaRoster { targets, epoch: group_epoch })
    }

    fn collect(
        &self,
        (root, own): (&str, bool),
        sender: &(String, u64),
        homes: &BTreeMap<String, String>,
        now: u64,
        out: &mut Vec<MediaDevice>,
    ) -> Result<(), SdkError> {
        let roster = self.cached_roster(root)?.ok_or_else(|| {
            crate::attachment_send::because(
                CODE_AUTHORITY_UNAVAILABLE,
                "no verified authority record is cached for a recipient root",
            )
        })?;
        let home = homes.get(root).filter(|home| !home.is_empty()).ok_or_else(|| {
            crate::attachment_send::home_unpinned("no home node is pinned for a recipient root")
        })?;
        for device in roster.media_devices(now) {
            let observed = own
                .then(|| self.observed_own_sibling_layer_window(&roster, &device.device_id, now))
                .flatten()
                .filter(|(_, valid_from, valid_until)| *valid_from <= now && now <= *valid_until)
                .map_or(0, |(max_layer, _, _)| max_layer);
            let local_compiled =
                if own && device.device_id == sender.0 && device.device_epoch == sender.1 {
                    ramflux_protocol::message::registry::COMPILED_LAYER
                } else {
                    0
                };
            out.push(MediaDevice {
                account_anchor: device.account_anchor,
                device_id: device.device_id,
                device_epoch: device.device_epoch,
                signing_public: device.signing_public,
                home_node_id: home.clone(),
                hpke_public: device.agreement_public,
                layer: device.layer.max(observed).max(local_compiled),
                own,
            });
        }
        Ok(())
    }
}

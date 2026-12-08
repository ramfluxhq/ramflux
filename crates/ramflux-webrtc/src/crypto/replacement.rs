// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Bounded receive-only grace transferred from a permanently retired transport.
use super::{
    EPOCH_GRACE, FrameCrypto, MAX_LEAVES, Prior, REPLAY_TOLERANCE, ReplayAttackProtectionStore,
    Tolerance,
};
use crate::{Error, kid};
use std::{collections::HashMap, time::Instant};

/// Opaque, take-once receive keys and replay windows; contains no sender or exporter key.
/// Expiry is anchored when the previous transport is retired, never on adoption.
pub struct ReceiveGrace {
    prior: Prior,
}

impl ReceiveGrace {
    /// Keep only identities still present in the new group, remapping their leaf indices.
    /// # Errors
    /// Refuses more entries than the transport's member bound.
    pub fn retain_members(&mut self, mapping: &[(u32, u32)]) -> Result<(), Error> {
        if mapping.len() > MAX_LEAVES {
            return Err(Error::rejected("receive grace member bound"));
        }
        let next: HashMap<_, _> = mapping.iter().copied().collect();
        let map: HashMap<_, _> = match self.prior.leaf_map.as_ref() {
            Some(previous) => previous
                .iter()
                .filter_map(|(original, intermediate)| {
                    next.get(intermediate).map(|current| (*original, *current))
                })
                .collect(),
            None => next,
        };
        self.prior
            .keys
            .retain(|old, _| kid::decode(*old).is_ok_and(|id| map.contains_key(&id.leaf)));
        self.prior.leaf_map = Some(map);
        Ok(())
    }
}

impl FrameCrypto {
    pub(crate) fn take_receive_grace(&mut self) -> Result<ReceiveGrace, Error> {
        let tolerance = Tolerance::try_new(REPLAY_TOLERANCE).map_err(Error::from)?;
        let replay =
            std::mem::replace(&mut self.replay, ReplayAttackProtectionStore::new(tolerance));
        Ok(ReceiveGrace {
            prior: Prior {
                keys: std::mem::take(&mut self.receive),
                replay,
                until: Instant::now()
                    .checked_add(EPOCH_GRACE)
                    .ok_or_else(|| Error::rejected("receive grace deadline overflow"))?,
                leaf_map: None,
            },
        })
    }

    pub(crate) fn install_receive_grace(
        &mut self,
        mut previous: ReceiveGrace,
    ) -> Result<(), Error> {
        if previous.prior.leaf_map.is_none() || self.replacement.is_some() {
            return Err(Error::rejected("receive grace mapping missing or already installed"));
        }
        previous.prior.keys.retain(|kid, _| !self.receive.contains_key(kid));
        if previous.prior.until > Instant::now() && !previous.prior.keys.is_empty() {
            self.replacement = Some(previous.prior);
        }
        Ok(())
    }

    pub(super) fn drop_replacement_leaf(&mut self, new_kid: u64) {
        let Ok(new) = kid::decode(new_kid) else { return };
        let Some(prior) = self.replacement.as_mut() else { return };
        prior.keys.retain(|old, _| {
            kid::decode(*old).is_ok_and(|id| {
                prior.leaf_map.as_ref().and_then(|map| map.get(&id.leaf)).copied() != Some(new.leaf)
            })
        });
        if prior.keys.is_empty() {
            self.replacement = None;
        }
    }
}

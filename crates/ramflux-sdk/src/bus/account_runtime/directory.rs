// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Writer-only preparation and conditional application of public directory responses.

use super::AccountRuntime;
use crate::bus::connection_manager::AccountWork;
use crate::bus::couriers::directory::{
    BackfillKind, BackfillPlan, BackfillPreparation, BackfillProgress, DirectoryWork, SafetyPlan,
};
use crate::{SdkError, time::now_unix_timestamp};

impl AccountRuntime {
    pub(super) async fn apply_directory_pausing(
        &mut self,
        mut work: DirectoryWork,
    ) -> Result<(), SdkError> {
        loop {
            ramflux_storage::writer_budget::begin_attempt();
            let saved = {
                let _scope = ramflux_storage::writer_budget::PauseScope::enter();
                match self.apply_directory_work(work) {
                    Err(SdkError::WriterPause) => {
                        let Some(saved) = crate::bus::couriers::directory::take_paused() else {
                            tracing::warn!(
                                account_id = %self.id,
                                "directory writer pause dropped an unstashed attempt"
                            );
                            return Ok(());
                        };
                        saved
                    }
                    other => return other,
                }
            };
            work = saved;
            self.prefer_demanded_head().await?;
            self.service_waiting_commands().await?;
            self.service_urgent_connection_work().await?;
            // The demanded head is applied above. Resume this backfill only
            // after the command that asked for the head has left the writer.
            if super::head_demand::demand_active() && !is_head_refresh(&work) {
                self.defer_paused(AccountWork::Directory(Box::new(work)));
                return Ok(());
            }
        }
    }

    fn apply_directory_work(&mut self, work: DirectoryWork) -> Result<(), SdkError> {
        let Some(account) = self.state.accounts.get_mut(&self.id) else {
            return Ok(());
        };
        let Some(connection) = account.connection.as_ref() else {
            return Ok(());
        };
        let generation = connection.generation();
        match work {
            DirectoryWork::HeadRefresh(work) => {
                let result = crate::bus::couriers::head_refresh::apply_work(account, work);
                if let Some(connection) = &account.connection {
                    connection.note_command_readiness();
                }
                result?;
            }
            DirectoryWork::PrepareBackfill { generation: requested, reply } => {
                if requested != generation || reply.is_closed() {
                    return Ok(());
                }
                match prepare_backfill(account) {
                    Err(error @ SdkError::WriterPause) => {
                        return Err(stash_if_pause(
                            DirectoryWork::PrepareBackfill { generation: requested, reply },
                            error,
                        ));
                    }
                    result => {
                        let _ = reply.send(result);
                    }
                }
            }
            DirectoryWork::ApplyBackfill { generation: requested, plan, outcome, reply } => {
                apply_backfill(account, generation, requested, plan, outcome, reply)?;
            }
            DirectoryWork::PrepareSafety { generation: requested, root, reply } => {
                if requested != generation || reply.is_closed() {
                    return Ok(());
                }
                match prepare_safety(account, root.clone()) {
                    Err(error @ SdkError::WriterPause) => {
                        return Err(stash_if_pause(
                            DirectoryWork::PrepareSafety { generation: requested, root, reply },
                            error,
                        ));
                    }
                    result => {
                        let _ = reply.send(result);
                    }
                }
            }
            work @ DirectoryWork::ApplySafety { .. } => {
                apply_safety(account, generation, work)?;
            }
        }
        Ok(())
    }
}

fn is_head_refresh(work: &DirectoryWork) -> bool {
    matches!(work, DirectoryWork::HeadRefresh(_))
}

fn stash_if_pause(work: DirectoryWork, error: SdkError) -> SdkError {
    if matches!(error, SdkError::WriterPause) {
        crate::bus::couriers::directory::stash_paused(work);
    }
    error
}

fn load_checkpoint(
    account: &crate::bus::state::LocalBusAccountState,
    key: &str,
) -> Result<serde_json::Value, SdkError> {
    Ok(account
        .client
        .account_db()?
        .load_actor_state::<serde_json::Value>(key)?
        .unwrap_or(serde_json::Value::Null))
}

fn apply_backfill(
    account: &mut crate::bus::state::LocalBusAccountState,
    generation: u64,
    requested: u64,
    plan: Box<BackfillPlan>,
    outcome: Result<crate::SdkDeviceManifestResponse, SdkError>,
    reply: tokio::sync::oneshot::Sender<Result<BackfillProgress, SdkError>>,
) -> Result<(), SdkError> {
    if requested != generation || reply.is_closed() {
        return Ok(());
    }
    let current = match load_checkpoint(account, plan.checkpoint_key) {
        Ok(current) => current,
        Err(error) => {
            return Err(stash_if_pause(
                DirectoryWork::ApplyBackfill { generation: requested, plan, outcome, reply },
                error,
            ));
        }
    };
    let links = match account.client.friend_links() {
        Ok(links) => links,
        Err(error) => {
            return Err(stash_if_pause(
                DirectoryWork::ApplyBackfill { generation: requested, plan, outcome, reply },
                error,
            ));
        }
    };
    let accepted = matches!(plan.kind, BackfillKind::Own)
        || links.iter().any(|link| {
            link.state == "accepted"
                && (link.requester_id == plan.root || link.target_id == plan.root)
        });
    if current != plan.checkpoint || !accepted {
        let _ = reply.send(Err(crate::ContactReason::UnknownPrincipal.into()));
        return Ok(());
    }
    match plan.kind {
        BackfillKind::Own => finish_own_backfill(account, requested, plan, outcome, reply),
        BackfillKind::Peer => finish_peer_backfill(account, requested, plan, outcome, reply),
    }
}

fn finish_own_backfill(
    account: &mut crate::bus::state::LocalBusAccountState,
    requested: u64,
    plan: Box<BackfillPlan>,
    outcome: Result<crate::SdkDeviceManifestResponse, SdkError>,
    reply: tokio::sync::oneshot::Sender<Result<BackfillProgress, SdkError>>,
) -> Result<(), SdkError> {
    let manifest = match outcome {
        Ok(manifest) => manifest,
        Err(error) => {
            let _ = reply.send(Err(error));
            return Ok(());
        }
    };
    // The clone is the attempt. The original stays so a pause can retry this apply.
    match account.client.accept_fetched_device_manifest(
        manifest.clone(),
        &plan.root,
        "own-contact-backfill",
    ) {
        Err(error @ SdkError::WriterPause) => {
            return Err(stash_if_pause(
                DirectoryWork::ApplyBackfill {
                    generation: requested,
                    plan,
                    outcome: Ok(manifest),
                    reply,
                },
                error,
            ));
        }
        Err(error) => {
            let _ = reply.send(Err(error));
            return Ok(());
        }
        Ok(_) => {}
    }
    reply_staged(account, requested, plan, Ok(manifest), reply)
}

fn finish_peer_backfill(
    account: &mut crate::bus::state::LocalBusAccountState,
    requested: u64,
    plan: Box<BackfillPlan>,
    mut outcome: Result<crate::SdkDeviceManifestResponse, SdkError>,
    reply: tokio::sync::oneshot::Sender<Result<BackfillProgress, SdkError>>,
) -> Result<(), SdkError> {
    if let Ok(manifest) = &outcome {
        match account.client.accept_fetched_device_manifest(
            manifest.clone(),
            &plan.root,
            "own-contact-peer-backfill",
        ) {
            Err(error @ SdkError::WriterPause) => {
                return Err(stash_if_pause(
                    DirectoryWork::ApplyBackfill { generation: requested, plan, outcome, reply },
                    error,
                ));
            }
            Err(error) => {
                tracing::debug!(%error, "peer backfill refresh deferred; using verified local material");
                outcome = Err(error);
            }
            Ok(_) => {}
        }
    } else if let Err(error) = &outcome {
        tracing::debug!(%error, "peer backfill refresh deferred; using verified local material");
    }
    reply_staged(account, requested, plan, outcome, reply)
}

fn reply_staged(
    account: &mut crate::bus::state::LocalBusAccountState,
    requested: u64,
    plan: Box<BackfillPlan>,
    outcome: Result<crate::SdkDeviceManifestResponse, SdkError>,
    reply: tokio::sync::oneshot::Sender<Result<BackfillProgress, SdkError>>,
) -> Result<(), SdkError> {
    match stage_backfill(account) {
        Err(error @ SdkError::WriterPause) => Err(stash_if_pause(
            DirectoryWork::ApplyBackfill { generation: requested, plan, outcome, reply },
            error,
        )),
        other => {
            let _ = reply.send(other.map(|progress| {
                if outcome.is_err() { BackfillProgress::Pending } else { progress }
            }));
            Ok(())
        }
    }
}

fn apply_safety(
    account: &mut crate::bus::state::LocalBusAccountState,
    generation: u64,
    work: DirectoryWork,
) -> Result<(), SdkError> {
    let DirectoryWork::ApplySafety { generation: requested, plan, own, peer, reply } = work else {
        return Ok(());
    };
    if requested != generation || reply.is_closed() {
        return Ok(());
    }
    let links = match account.client.friend_links() {
        Ok(links) => links,
        Err(error) => {
            return Err(stash_if_pause(
                DirectoryWork::ApplySafety { generation: requested, plan, own, peer, reply },
                error,
            ));
        }
    };
    // A removal while the task was fetching cannot resurrect a contact cache.
    let accepted = links.iter().any(|link| {
        link.state == "accepted"
            && (link.requester_id == plan.peer || link.target_id == plan.peer)
            && serde_json::to_value(link).ok().as_ref() == Some(&plan.link)
    });
    if !accepted {
        let _ = reply.send(Err(crate::ContactReason::UnknownPrincipal.into()));
        return Ok(());
    }
    let own_root = plan.own.clone();
    let peer_root = plan.peer.clone();
    // Clones are this attempt. The originals stay so a pause can retry the same apply.
    let own_attempt = (*own).clone();
    let peer_attempt = peer.clone();
    match account.client.accept_fetched_device_manifest(
        own_attempt,
        &own_root,
        "contact.safety_number",
    ) {
        Err(error @ SdkError::WriterPause) => {
            return Err(stash_if_pause(
                DirectoryWork::ApplySafety { generation: requested, plan, own, peer, reply },
                error,
            ));
        }
        Err(error) => {
            let _ = reply.send(Err(error));
            return Ok(());
        }
        Ok(_) => {}
    }
    match account.client.accept_fetched_device_manifest(
        peer_attempt,
        &peer_root,
        "contact.safety_number",
    ) {
        Err(error @ SdkError::WriterPause) => {
            return Err(stash_if_pause(
                DirectoryWork::ApplySafety { generation: requested, plan, own, peer, reply },
                error,
            ));
        }
        Err(error) => {
            let _ = reply.send(Err(error));
            return Ok(());
        }
        Ok(_) => {}
    }
    match account.client.contact_safety_number(&peer_root) {
        Err(error @ SdkError::WriterPause) => Err(stash_if_pause(
            DirectoryWork::ApplySafety { generation: requested, plan, own, peer, reply },
            error,
        )),
        other => {
            let _ = reply.send(other.map(|_| ()));
            Ok(())
        }
    }
}

const OWN_BACKFILL_REFRESH_SECS: i64 = 60;
const LAST_REFRESH_KEY: &str = "own-contact/last-refresh";
const LAST_UNREACHABLE_EPOCH_KEY: &str = "own-contact/last-unreachable-epoch";

fn own_refresh_due(
    client: &crate::RamfluxClient,
    now: i64,
) -> Result<(bool, Option<u64>), SdkError> {
    let db = client.account_db()?;
    let last = db.load_actor_state::<i64>(LAST_REFRESH_KEY)?.unwrap_or(0);
    if last > now {
        return Ok((false, None));
    }
    let unreachable_epoch = client.own_contact_unreachable_sibling_epoch()?;
    if now.saturating_sub(last) >= OWN_BACKFILL_REFRESH_SECS {
        return Ok((true, unreachable_epoch));
    }
    let Some(epoch) = unreachable_epoch else {
        return Ok((false, None));
    };
    let probed_epoch = db.load_actor_state::<u64>(LAST_UNREACHABLE_EPOCH_KEY)?;
    Ok((probed_epoch != Some(epoch), Some(epoch)))
}

fn prepare_backfill(
    account: &crate::bus::state::LocalBusAccountState,
) -> Result<BackfillPreparation, SdkError> {
    let client = &account.client;
    let db = client.account_db()?;
    let now = now_unix_timestamp();
    let (due, unreachable_epoch) = own_refresh_due(client, now)?;
    let (kind, root) = if due {
        db.persist_actor_state(LAST_REFRESH_KEY, &now)?;
        if let Some(epoch) = unreachable_epoch {
            db.persist_actor_state(LAST_UNREACHABLE_EPOCH_KEY, &epoch)?;
        }
        (BackfillKind::Own, client.owned_device_identity()?.root_commitment().to_owned())
    } else if let Some(root) = client.claim_contact_backfill_refresh(now)? {
        (BackfillKind::Peer, root)
    } else {
        let progress = stage_backfill(account)?;
        return Ok(BackfillPreparation::Staged(progress));
    };
    let checkpoint_key = match kind {
        BackfillKind::Own => LAST_REFRESH_KEY,
        BackfillKind::Peer => "own-contact/backfill",
    };
    let checkpoint = db
        .load_actor_state::<serde_json::Value>(checkpoint_key)?
        .unwrap_or(serde_json::Value::Null);
    Ok(BackfillPreparation::Fetch(Box::new(BackfillPlan {
        kind,
        root,
        config: account.gateway_config.clone(),
        checkpoint_key,
        checkpoint,
    })))
}

fn stage_backfill(
    account: &crate::bus::state::LocalBusAccountState,
) -> Result<BackfillProgress, SdkError> {
    let db = account.client.account_db()?;
    let before_stamp = db.exclusive_writer_stamp();
    let backfill_already_complete = account.client.contact_backfill_complete()?;
    let before_backfill = if backfill_already_complete {
        None
    } else {
        db.load_actor_state::<serde_json::Value>("own-contact/backfill")?
    };
    let staged = account.client.stage_contact_backfill_batch()?;
    let local_progress = if staged > 0 {
        true
    } else if backfill_already_complete
        || (before_stamp.is_some() && before_stamp == db.exclusive_writer_stamp())
    {
        false
    } else {
        before_backfill != db.load_actor_state::<serde_json::Value>("own-contact/backfill")?
    };
    if staged > 0
        && let Some(connection) = &account.connection
    {
        connection.wake_courier("own-device-copy");
    }
    let now = now_unix_timestamp();
    let (needs_own_refresh, _) = own_refresh_due(&account.client, now)?;
    if !needs_own_refresh && account.client.contact_backfill_complete()? {
        Ok(BackfillProgress::Idle)
    } else if !needs_own_refresh
        && local_progress
        && account.client.contact_backfill_local_work_ready(now)?
    {
        Ok(BackfillProgress::Active)
    } else {
        Ok(BackfillProgress::Pending)
    }
}

fn prepare_safety(
    account: &crate::bus::state::LocalBusAccountState,
    root: String,
) -> Result<Option<SafetyPlan>, SdkError> {
    account.client.friend_links().and_then(|links| {
        links
            .into_iter()
            .find(|link| {
                link.state == "accepted" && (link.requester_id == root || link.target_id == root)
            })
            .map(|link| {
                Ok(SafetyPlan {
                    link: serde_json::to_value(&link)?,
                    own: if link.requester_id == root { link.target_id } else { link.requester_id },
                    peer: root,
                    config: account.gateway_config.clone(),
                })
            })
            .transpose()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::state::LocalBusAccountState;
    use crate::client::native_test_support::Fixture;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[tokio::test(flavor = "current_thread")]
    async fn unreachable_sibling_probes_once_per_epoch_and_obeys_refresh_cooldown_without_busy_spin()
    -> TestResult {
        crate::client::native_test_support::watchdog::within(async {
            let mut primary =
                Fixture::named("dir-spin-owner", "dir-spin-owner", "primary").await?;
            let stale_manifest = primary.manifest.clone();
            primary.client.persist_identity_directory(&stale_manifest)?;
            let own_root = primary.manifest.principal_commitment.clone();

            let _offline_old = primary.enroll_sibling("dir-spin-old-1", "old-desk-1").await?;
            primary
                .client
                .account_db()?
                .persist_actor_state(&format!("identity/manifest-root/{own_root}"), &stale_manifest)?;
            let now = now_unix_timestamp();
            primary.client.account_db()?.persist_actor_state(LAST_REFRESH_KEY, &(now - 5))?;

            let account = LocalBusAccountState::disconnected(
                primary.client,
                primary.config.clone(),
                own_root.clone(),
            );
            assert!(account.client.own_contact_has_unreachable_sibling()?);
            let epoch_1 = account
                .client
                .own_contact_unreachable_sibling_epoch()?
                .ok_or("unreachable sibling epoch")?;

            // Positive control: a newly enrolled sibling epoch triggers one immediate own-manifest fetch.
            match prepare_backfill(&account)? {
                BackfillPreparation::Fetch(plan) => {
                    assert!(matches!(plan.kind, BackfillKind::Own));
                    assert_eq!(plan.root, own_root);
                }
                BackfillPreparation::Staged(other) => {
                    return Err(format!("expected one immediate Own fetch, got {other:?}").into());
                }
            }
            assert_eq!(
                account.client.account_db()?.load_actor_state::<u64>(LAST_UNREACHABLE_EPOCH_KEY)?,
                Some(epoch_1)
            );

            // Negative control (anti-spin): when the historical sibling remains offline/absent in the
            // same second and within OWN_BACKFILL_REFRESH_SECS, neither prepare_backfill nor
            // stage_backfill may re-enter Fetch(Own) or loop indefinitely in Active.
            let first_stage = stage_backfill(&account)?;
            assert!(matches!(first_stage, BackfillProgress::Active | BackfillProgress::Idle));
            let settled_stage = stage_backfill(&account)?;
            assert_eq!(
                settled_stage,
                BackfillProgress::Idle,
                "unreachable historical sibling after epoch probe must settle to Idle instead of spinning"
            );
            for _ in 0..3 {
                match prepare_backfill(&account)? {
                    BackfillPreparation::Staged(progress) => {
                        assert_eq!(progress, BackfillProgress::Idle);
                    }
                    BackfillPreparation::Fetch(plan) => {
                        return Err(format!(
                            "historical unreachable sibling must not spin Fetch({:?}) inside cooldown",
                            plan.kind
                        )
                        .into());
                    }
                }
            }

            // Sensitivity control: enrolling another sibling advances device_set_epoch and re-arms once.
            primary.client = account.client;
            let _offline_new = primary.enroll_sibling("dir-spin-old-2", "old-desk-2").await?;
            primary
                .client
                .account_db()?
                .persist_actor_state(&format!("identity/manifest-root/{own_root}"), &stale_manifest)?;
            let account = LocalBusAccountState::disconnected(primary.client, primary.config, own_root);
            let epoch_2 = account
                .client
                .own_contact_unreachable_sibling_epoch()?
                .ok_or("second unreachable sibling epoch")?;
            assert!(epoch_2 > epoch_1);
            assert!(matches!(prepare_backfill(&account)?, BackfillPreparation::Fetch(_)));
            assert!(matches!(prepare_backfill(&account)?, BackfillPreparation::Staged(_)));
            Ok(())
        })
        .await?
    }

    #[tokio::test(flavor = "current_thread")]
    async fn full_own_device_queue_degrades_stage_backfill_to_pending_instead_of_active_spin()
    -> TestResult {
        crate::client::native_test_support::watchdog::within(async {
            let mut primary =
                Fixture::named("dir-cap-owner", "dir-cap-owner", "primary").await?;
            let peer = Fixture::named("dir-cap-peer", "dir-cap-peer", "peer").await?;
            let _sibling = primary.enroll_sibling("dir-cap-desk", "desktop").await?;
            primary.client.persist_identity_directory(&primary.manifest)?;
            primary.client.persist_identity_directory(&peer.manifest)?;
            let own_root = primary.manifest.principal_commitment.clone();
            primary.client.establish_friend_link(
                "cap-accepted",
                &own_root,
                &peer.manifest.principal_commitment,
            )?;

            let now = now_unix_timestamp();
            let db = primary.client.account_db()?;
            db.persist_actor_state(LAST_REFRESH_KEY, &now)?;
            for idx in 0..256_u16 {
                db.persist_actor_state(
                    &format!("own-device/send/fill-{idx:03}"),
                    &serde_json::json!({"placeholder": idx}),
                )?;
            }

            let account = LocalBusAccountState::disconnected(primary.client, primary.config, own_root);
            // Pass 1 advances restrictions_done (0 restricted links); Pass 2 hits own-device capacity
            // with staged == 0 and zero cursor progress, so it MUST return Pending (never Active spin).
            let pass1 = stage_backfill(&account)?;
            assert_eq!(pass1, BackfillProgress::Active, "empty restriction phase flips once");
            let pass2 = stage_backfill(&account)?;
            assert_eq!(
                pass2,
                BackfillProgress::Pending,
                "zero-progress capacity backpressure must back off as Pending instead of 10ms Active spin"
            );
            assert!(
                account.client.contact_backfill_local_work_ready(now)?,
                "contact work remains logically ready while queue capacity blocks staging"
            );
            for _ in 0..3 {
                match prepare_backfill(&account)? {
                    BackfillPreparation::Staged(progress) => {
                        assert_eq!(progress, BackfillProgress::Pending);
                    }
                    BackfillPreparation::Fetch(plan) => {
                        return Err(format!("unexpected Fetch({:?}) while queue is full", plan.kind).into());
                    }
                }
            }

            // Positive control: once queue headroom opens, stage_backfill stages the contact and idles.
            let db = account.client.account_db()?;
            for idx in 0..16_u16 {
                db.remove_actor_state(&format!("own-device/send/fill-{idx:03}"))?;
            }
            let recovered = stage_backfill(&account)?;
            assert_eq!(recovered, BackfillProgress::Idle);
            assert!(account.client.contact_backfill_complete()?);
            Ok(())
        })
        .await?
    }
}

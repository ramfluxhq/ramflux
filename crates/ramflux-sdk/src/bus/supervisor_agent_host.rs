// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Participant eligibility follows the account session, owner session and durable agent fences.

use super::Supervisor;
use crate::SdkError;

impl Supervisor {
    pub(in crate::bus) fn agent_host_status(&self) -> serde_json::Value {
        #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
        {
            self.agent_hosts.borrow().status(|launch| {
                self.host_account_open(&launch.account).unwrap_or(false)
                    && self.host_account_open(&launch.owner).unwrap_or(false)
            })
        }
        #[cfg(not(all(unix, not(any(target_os = "android", target_os = "ios")))))]
        {
            serde_json::json!([])
        }
    }

    pub(super) async fn stop_agent_hosts_for(&self, id: &str) -> Result<(), SdkError> {
        #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
        {
            let _control = self.agent_host_control.lock().await;
            let children = self.agent_hosts.borrow_mut().stop_for(id);
            crate::prx_host::participant::stop(children).await?;
        }
        let _ = id;
        Ok(())
    }

    pub(super) fn allow_agent_hosts_for(&self, id: &str) {
        #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
        self.agent_hosts.borrow_mut().allow(id);
        let _ = id;
    }

    pub(super) async fn shutdown_agent_hosts(&self) -> Result<(), SdkError> {
        #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
        {
            let _control = self.agent_host_control.lock().await;
            let children = self.agent_hosts.borrow_mut().shutdown();
            crate::prx_host::participant::stop(children).await?;
        }
        Ok(())
    }

    /// Bootstrap can attach a newly installed runtime without restarting rfd.
    pub(in crate::bus) async fn configure_agent_hosts(
        &self,
        status: &crate::prx_host::Status,
        action: &str,
    ) -> Result<(), SdkError> {
        #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
        if matches!(action, "install" | "update" | "restart" | "stop" | "uninstall")
            || (action == "status" && status.fresh && self.config.prx_client().is_none())
        {
            let _control = self.agent_host_control.lock().await;
            if action == "status" && self.config.prx_client().is_some() {
                return Ok(());
            }
            let children = self.agent_hosts.borrow_mut().shutdown();
            crate::prx_host::participant::stop(children).await?;
            if status.fresh && !matches!(action, "stop" | "uninstall") {
                let directory = std::path::Path::new(&status.runtime_path)
                    .parent()
                    .ok_or_else(|| crate::prx_host::refused("runtime_invalid", "runtime path"))?;
                let client = std::sync::Arc::new(
                    ramflux_prx_client::PrxClient::new(&ramflux_prx_client::ClientConfig::new(
                        &status.api_base,
                        directory.join("owner.token"),
                    ))
                    .map_err(|_| crate::prx_host::refused("prx_unconfigured", "runtime client"))?,
                );
                let existing = self.agent_host_settings.borrow().clone();
                let mut settings = match existing {
                    Some(settings) => settings,
                    None => crate::prx_host::participant::Settings::bridge(
                        &directory.join("workspace"),
                        std::sync::Arc::clone(&client),
                    )?,
                };
                settings.attach(&directory.join("workspace"), std::sync::Arc::clone(&client))?;
                self.config.prx.send_replace(Some(client));
                *self.agent_host_settings.borrow_mut() = Some(settings);
                self.agent_hosts.borrow_mut().resume();
            }
        }
        let _ = (status, action);
        Ok(())
    }

    pub(in crate::bus) async fn maintain_agent_hosts(&self) {
        #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
        {
            // Only lifecycle transitions wait. A tick/read skips an already owned transition;
            // this prevents replacement before its predecessor has actually been reaped.
            let Ok(_control) = self.agent_host_control.try_lock() else { return };
            if self.agent_host_settings.borrow().is_none() {
                return;
            }
            let desired = self.agent_host_candidates();
            let children = self.agent_hosts.borrow_mut().prune(&desired);
            if !self.reap_agent_hosts(children).await {
                return;
            }
            // Lock/retire/shutdown may have run while the removed children were being reaped.
            let mut desired = self.agent_host_candidates();
            // Eligibility above keeps running hosts through a network blip (prune uses it). A
            // host is only started or restarted once its account connection is live: the host's
            // first identity check reads a not-yet-live connection as revoked authority. Hosts
            // skipped here are retried by the next maintenance tick; none is stopped.
            desired.retain(|launch| !self.agent_awaits_live_networking(&launch.account));
            let Some(settings) = self.agent_host_settings.borrow().clone() else { return };
            let children = self.agent_hosts.borrow_mut().maintain(
                desired,
                &settings,
                &self.config.data_root,
                &self.config.socket_path,
            );
            self.reap_agent_hosts(children).await;
        }
    }

    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    async fn reap_agent_hosts(&self, children: Vec<tokio::process::Child>) -> bool {
        if crate::prx_host::participant::stop(children).await.is_ok() {
            return true;
        }
        // Uncertain termination must never allow a replacement beside its predecessor.
        let children = self.agent_hosts.borrow_mut().shutdown();
        let _ = crate::prx_host::participant::stop(children).await;
        tracing::warn!(reason_code = "host_stop_failed", "agent host launcher fenced");
        false
    }

    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    fn agent_host_candidates(&self) -> Vec<crate::prx_host::participant::Launch> {
        use crate::prx_host::participant::MAX_HOSTS;
        use std::sync::atomic::Ordering;
        if self.shutdown_started.get() || self.config.background.load(Ordering::Acquire) {
            return Vec::new();
        }
        let ids: Vec<String> = self.accounts.borrow().keys().cloned().collect();
        let mut desired = Vec::new();
        for id in ids {
            if desired.len() == MAX_HOSTS {
                break;
            }
            match self.agent_host_candidate(&id) {
                Ok(Some(launch)) => desired.push(launch),
                Ok(None) => {}
                Err(_) => {
                    // A corrupt or fenced account must not stop unrelated owners' children.
                    tracing::debug!(account_id = %id, reason_code = "host_eligibility_unavailable", "agent host fenced");
                }
            }
        }
        desired
    }

    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    fn agent_host_candidate(
        &self,
        id: &str,
    ) -> Result<Option<crate::prx_host::participant::Launch>, SdkError> {
        use crate::custody::agent_creation::{AgentCreationStore, require_agent_operable};
        use crate::prx_host::participant::Launch;
        let root = &self.config.data_root;
        if !self.host_account_open(id)? {
            return Ok(None);
        }
        let now = super::super::custody_setup::now()?;
        let (owner, anchor) = {
            let mut caches = self.host_authority_caches.borrow_mut();
            if !caches.contains_key(id) && caches.len() >= 32 {
                caches.clear();
            }
            let cache = caches.entry(id.to_owned()).or_default();
            let account =
                match crate::custody::load_account_with_cache_and_hash(root, id, now, cache) {
                    Ok((account, _)) => account,
                    Err(SdkError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                        return Ok(None);
                    }
                    Err(error) => {
                        // Preserve exact pre-check refusal codes when an agent has no custodian or
                        // is fenced before its full authority verifies.
                        let Some(owner) = crate::custody::stored_custodian_id(root, id)? else {
                            return Ok(None);
                        };
                        if !self.host_account_open(&owner)? {
                            return Ok(None);
                        }
                        self.refuse_unusable_agent(id)?;
                        require_agent_operable(root, id)?;
                        return Err(error);
                    }
                };
            let Some(owner) = account.custodian_account_id().map(str::to_owned) else {
                return Ok(None);
            };
            (owner, account.record().body.account_anchor.clone())
        };
        if !self.host_account_open(&owner)? {
            return Ok(None);
        }
        self.refuse_unusable_agent(id)?;
        require_agent_operable(root, id)?;
        if !root.join("custody_accounts").join(&owner).join("agent_creation").is_dir() {
            return Ok(None);
        }
        let store = AgentCreationStore::open(root, &owner)?;
        let Some(record) =
            crate::agent_record::AgentRecordStore::at(store.agent_record_dir()).load(&anchor)?
        else {
            return Ok(None);
        };
        if record.lifecycle != crate::agent_record::LIFECYCLE_ACTIVE
            || record.enabled == Some(false)
        {
            return Ok(None);
        }
        Ok(Some(Launch {
            account: id.to_owned(),
            owner,
            name: crate::prx_owner::name_from_anchor(&anchor)?.as_str().to_owned(),
        }))
    }

    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    fn agent_awaits_live_networking(&self, id: &str) -> bool {
        self.accounts.borrow().get(id).is_some_and(super::AccountActor::awaiting_live_networking)
    }

    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    fn host_account_open(&self, id: &str) -> Result<bool, SdkError> {
        let epoch = self.app_fences.epoch(id)?;
        Ok(self.account_is_open(id) && !epoch.locked && !epoch.expired())
    }
}

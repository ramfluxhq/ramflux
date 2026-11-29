// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Span Brain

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
        if matches!(action, "install" | "update" | "restart" | "stop" | "uninstall") {
            let _control = self.agent_host_control.lock().await;
            let children = self.agent_hosts.borrow_mut().shutdown();
            crate::prx_host::participant::stop(children).await?;
            if status.fresh && !matches!(action, "stop" | "uninstall") {
                let directory = std::path::Path::new(&status.runtime_path)
                    .parent()
                    .ok_or_else(|| crate::prx_host::refused("runtime_invalid", "runtime path"))?;
                let mut settings = self.agent_host_settings.borrow().clone().unwrap_or_else(|| {
                    crate::prx_host::participant::Settings::http(
                        &status.api_base,
                        &directory.join("owner.token"),
                    )
                });
                settings.base_url.clone_from(&status.api_base);
                settings.token_file = directory.join("owner.token");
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
            if crate::prx_host::participant::stop(children).await.is_err() {
                tracing::warn!(reason_code = "host_stop_failed", "agent host stop failed");
                return;
            }
            // Lock/retire/shutdown may have run while the removed children were being reaped.
            let desired = self.agent_host_candidates();
            let Some(settings) = self.agent_host_settings.borrow().clone() else { return };
            self.agent_hosts.borrow_mut().maintain(
                desired,
                &settings,
                &self.config.data_root,
                &self.config.socket_path,
            );
        }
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
        let Some(owner) = crate::custody::stored_custodian_id(root, id)? else { return Ok(None) };
        if !self.host_account_open(&owner)? {
            return Ok(None);
        }
        self.refuse_unusable_agent(id)?;
        require_agent_operable(root, id)?;
        let account = crate::custody::load_account(root, id, super::super::custody_setup::now()?)?;
        let anchor = &account.record().body.account_anchor;
        if !root.join("custody_accounts").join(&owner).join("agent_creation").is_dir() {
            return Ok(None);
        }
        let store = AgentCreationStore::open(root, &owner)?;
        let Some(record) =
            crate::agent_record::AgentRecordStore::at(store.agent_record_dir()).load(anchor)?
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
            name: crate::prx_owner::name_from_anchor(anchor)?.as_str().to_owned(),
        }))
    }

    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    fn host_account_open(&self, id: &str) -> Result<bool, SdkError> {
        let epoch = self.app_fences.epoch(id)?;
        Ok(self.account_is_open(id) && !epoch.locked && !epoch.expired())
    }
}

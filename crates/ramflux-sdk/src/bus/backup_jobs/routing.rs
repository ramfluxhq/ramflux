// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Human-only daemon job requests; installation quiesces only the affected account.
use super::service::refused;
use crate::bus::{actor::ActorResponse, supervisor::Supervisor};
use crate::prelude::*;
impl Supervisor {
    pub(crate) async fn backup_request(
        &self,
        mut request: LocalBusFrame,
        connection: &LocalBusConnectionState,
    ) -> Result<ActorResponse, SdkError> {
        if request.method == "account.restore.install"
            && !crate::custody::mobile_primary_allowed(&self.config)
        {
            crate::bus::secrets::wipe(&mut request.body);
            return Err(crate::custody::mobile_client_required());
        }
        let scope = self.authorize_backup(request.account_id.as_deref(), connection)?;
        if request.method == "account.backup.jobs" {
            let body = self.backup_jobs_listing(&request, scope.as_deref()).await?;
            return Ok(ActorResponse { body, events: Vec::new(), nodes: None, owner_copy: None });
        }
        if matches!(request.method.as_str(), "account.backup.cancel" | "account.restore.install") {
            let id = request
                .body
                .get("job_id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| refused("unknown_job"))?;
            if !self.backup_jobs.scoped_job_visible(id, scope.as_deref(), &self.app_fences)? {
                return Err(refused("unknown_job"));
            }
        }
        let method = request.method.clone();
        let row = match method.as_str() {
            "account.backup.create" => {
                let id = request_account_id(&request)?;
                let actor = self.account_actor(id).ok_or_else(|| refused("account_locked"))?;
                let path = request
                    .body
                    .get("output_path")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| refused("not_writable"))?
                    .to_owned();
                let secret = take_secret(&mut request)?;
                // The archive keeps its own long-secret rule; a six-digit code is refused here.
                crate::passphrase::admit_new_archive_passphrase(secret.as_bytes())?;
                let allow = request
                    .body
                    .get("allow_missing_attachments")
                    .map(|value| {
                        value.as_bool().ok_or_else(|| refused("invalid_attachment_policy"))
                    })
                    .transpose()?
                    .unwrap_or(false);
                self.backup_jobs.create(path, secret, actor, allow)?
            }
            "account.restore.verify" => {
                let path = request
                    .body
                    .get("input_path")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| refused("unreadable"))?
                    .to_owned();
                let secret = take_secret(&mut request)?;
                self.backup_jobs.verify(path, secret)?
            }
            "account.backup.cancel" => {
                let id = request
                    .body
                    .get("job_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| refused("unknown_job"))?;
                self.backup_jobs.cancel(id).await?
            }
            "account.restore.install" => {
                let id = request
                    .body
                    .get("job_id")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| refused("unknown_job"))?
                    .to_owned();
                self.install_backup_request(&id, &mut request).await?
            }
            _ => return Err(refused("unsupported_version")),
        };
        self.backup_jobs.bind_request_scope(&row.job_id, scope)?;
        Ok(ActorResponse {
            body: serde_json::json!({"job":row}),
            events: Vec::new(),
            nodes: None,
            owner_copy: None,
        })
    }
    async fn install_backup_request(
        &self,
        id: &str,
        request: &mut LocalBusFrame,
    ) -> Result<crate::backup::BackupJob, SdkError> {
        let account = self.backup_jobs.install_account(id)?;
        let key = self.native_install_key(&account).await?;
        let setup = self.native_restore_setup(request)?;
        if key.is_none() && setup.is_none() {
            return Err(SdkError::RestoreSetupRequired);
        }
        if key.is_some() && setup.is_some() {
            return Err(SdkError::CustodySetupInvalid);
        }
        let supervisor = self.owned_backup_handle()?;
        let (row, stage) = self.backup_jobs.begin_install(id)?;
        self.installing.borrow_mut().insert(account.clone());
        let job = row.clone();
        self.backup_jobs.task(tokio::task::spawn_local(async move {
            let result = async {
                let was_open =
                    supervisor.account_actor(&account).is_some_and(|actor| actor.is_open());
                if let Some(actor) = supervisor.account_actor(&account) {
                    actor.stop().await?;
                }
                supervisor.remove_backup_actor(&account);
                if was_open {
                    supervisor.emit_session_changed(
                        &account,
                        crate::bus::session_event::SessionState::Locked,
                        crate::bus::session_event::SessionReason::Lock,
                    );
                }
                let service = supervisor.backup_jobs.clone();
                let work = job.clone();
                tokio::task::spawn_blocking(move || {
                    service.install_generation(&work, stage, key, setup)
                })
                .await
                .map_err(|_| refused("interrupted"))?
            }
            .await;
            supervisor.installing.borrow_mut().remove(&account);
            let reopened = if supervisor.index.account(&account).is_ok() {
                supervisor.restart_backup_actor(&account)
            } else {
                Ok(())
            };
            if reopened.is_ok() {
                supervisor.clear_restore_state(&account);
            }
            // Reopening releases the supervisor's old reader projections. Retry
            // reclamation only after that drain, before publishing job completion.
            supervisor.backup_jobs.cleanup_committed_generations();
            match result {
                Err(error) => supervisor.backup_jobs.fail_install(&job.job_id, &error),
                Ok((installed_account, restored, kept_newer)) => {
                    if reopened.is_err() {
                        tracing::warn!("restored account will reopen on next unlock");
                    }
                    let _ = supervisor.backup_jobs.change(|registry| {
                        registry.installed(
                            &job.job_id,
                            installed_account,
                            restored,
                            kept_newer,
                            super::service::now(),
                        )
                    });
                }
            }
        }))?;
        Ok(row)
    }

    fn native_restore_setup(
        &self,
        request: &mut LocalBusFrame,
    ) -> Result<Option<super::NativeRestoreSetup>, SdkError> {
        let Some(value) = request.body.get_mut("passphrase") else {
            return Ok(None);
        };
        let secret = match value.take() {
            serde_json::Value::String(secret) => zeroize::Zeroizing::new(secret),
            mut invalid => {
                crate::bus::secrets::wipe(&mut invalid);
                return Err(SdkError::CustodySetupInvalid);
            }
        };
        crate::passphrase::admit_new_passphrase(secret.as_bytes())?;
        Ok(Some(super::NativeRestoreSetup {
            vault: super::super::custody_setup::primary_provider(&self.config),
            passphrase: secret,
        }))
    }
    async fn native_install_key(
        &self,
        id: &str,
    ) -> Result<Option<super::NativeInstallKey>, SdkError> {
        if !crate::custody::account_exists(&self.config.data_root, id)? {
            return Ok(None);
        }
        let actor = self.account_actor(id).ok_or(SdkError::AccountDbNotUnlocked)?;
        let captured = actor.capture_backup().await?;
        // Transfer only the unlocked data key through existing private snapshot APIs.
        // The random wrapping key and its ciphertext remain in RAM and are never serialized.
        let wrapping = zeroize::Zeroizing::new(ramflux_crypto::random_32()?);
        let wrapped = captured.reader.wrap_current_db_key(&wrapping)?;
        Ok(Some(super::NativeInstallKey {
            account_id: id.into(),
            key: ramflux_storage::unwrap_with_vault_secret(&wrapping, &wrapped)?,
        }))
    }
    pub(in crate::bus) fn backup_human_scope(&self, id: Option<&str>) -> Result<(), SdkError> {
        if let Some(id) = id {
            if crate::custody::account_exists(&self.config.data_root, id)? {
                let native = crate::custody::load_data_account(
                    &self.config.data_root,
                    id,
                    crate::custody::network_now()?,
                )?;
                if native.record().body.principal_kind != ramflux_protocol::PrincipalKind::Human {
                    return Err(SdkError::CapabilityDenied(
                        "backup jobs require a human account".into(),
                    ));
                }
                return Ok(());
            }
            return Err(crate::bus::account_local::missing());
        }
        Ok(())
    }
    pub(in crate::bus) fn authorize_backup(
        &self,
        requested: Option<&str>,
        connection: &LocalBusConnectionState,
    ) -> Result<Option<String>, SdkError> {
        let scope = match connection.attended_account_id.as_deref() {
            Some(attended) => {
                if requested.is_some_and(|id| id != attended) {
                    return Err(SdkError::CapabilityDenied("backup account scope mismatch".into()));
                }
                Some(attended.to_owned())
            }
            None if self.daemon_attended.borrow().contains(&connection.connection_id) => {
                requested.map(str::to_owned)
            }
            None => {
                return Err(SdkError::CapabilityDenied(
                    "backup jobs require an attended human frontend".into(),
                ));
            }
        };
        self.backup_human_scope(scope.as_deref())?;
        Ok(scope)
    }

    async fn backup_jobs_listing(
        &self,
        request: &LocalBusFrame,
        scope: Option<&str>,
    ) -> Result<serde_json::Value, SdkError> {
        if let Some(id) = request.body.get("job_id").and_then(serde_json::Value::as_str) {
            if !self.backup_jobs.scoped_job_visible(id, scope, &self.app_fences)? {
                return Err(refused("unknown_job"));
            }
            self.backup_jobs
                .missing_page(
                    id,
                    request
                        .body
                        .get("missing_after")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(""),
                )
                .await
        } else {
            self.backup_jobs.scoped_visible_jobs(scope, &self.app_fences)
        }
    }
    fn restart_backup_actor(&self, id: &str) -> Result<(), SdkError> {
        if crate::custody::account_exists(&self.config.data_root, id)? {
            // Native data passphrases are not persisted. Reopen only on an explicit unlock.
            return Ok(());
        }
        Err(crate::bus::account_local::missing())
    }
}

fn take_secret(request: &mut LocalBusFrame) -> Result<zeroize::Zeroizing<String>, SdkError> {
    let value =
        request.body.get_mut("passphrase").ok_or_else(|| refused("wrong_passphrase"))?.take();
    match value {
        serde_json::Value::String(secret) => Ok(zeroize::Zeroizing::new(secret)),
        mut invalid => {
            crate::bus::secrets::wipe(&mut invalid);
            Err(refused("wrong_passphrase"))
        }
    }
}

#[cfg(test)]
mod passphrase_policy_tests {
    use super::Supervisor;
    use crate::prelude::*;
    use serde_json::json;
    use tokio::task::LocalSet;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    #[tokio::test(flavor = "current_thread")]
    async fn restore_install_refuses_codes_that_are_not_six_digits() -> TestResult {
        LocalSet::new()
            .run_until(async {
                let root = crate::bus::runtime_tests::root("restore-passphrase-refused");
                let config = LocalBusConfig::new(root.join("bus.sock"), &root);
                let supervisor = Supervisor::from_initializers(&config, Vec::new(), None)?;
                for (passphrase, expected) in [
                    ("12345", crate::PassphrasePolicyError::NotSixDigits),
                    ("films+pic+galeries", crate::PassphrasePolicyError::NotSixDigits),
                ] {
                    let mut request = LocalBusFrame::request(
                        "restore-policy",
                        None,
                        "account",
                        "account.restore.install",
                        json!({"job_id": "absent", "passphrase": passphrase}),
                    );
                    let Err(error) = supervisor.native_restore_setup(&mut request) else {
                        return Err("test: restore passphrase was accepted".into());
                    };
                    assert!(
                        matches!(error, SdkError::PassphrasePolicy(got) if got == expected),
                        "test: restore refusal was {error}, expected {expected:?}"
                    );
                }
                assert_eq!(
                    supervisor.backup_jobs.jobs()?["jobs"],
                    json!([]),
                    "test: a refused restore wrote a job row"
                );
                assert!(
                    supervisor.installing.borrow().is_empty(),
                    "test: a refused restore marked an account installing"
                );
                supervisor.shutdown().await?;
                drop(supervisor);
                std::fs::remove_dir_all(root)?;
                Ok(())
            })
            .await
    }
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Reader-pool installation, snapshot publication and teardown.

use super::{AccountRuntime, stopped};
use crate::bus::readers::AccountReaders;
use crate::prelude::{LocalBusFrame, SdkError, now_unix_timestamp};

impl AccountRuntime {
    pub(super) fn install_journal_observer(&self) {
        if let Some(account) = self.state.accounts.get(&self.id)
            && let Ok(db) = account.client.account_db()
        {
            let sender = self.journal_wake.clone();
            db.set_journal_observer(Some(std::sync::Arc::new(move || {
                sender.send_modify(|seq| *seq = seq.wrapping_add(1));
            })));
        }
    }

    pub(super) fn initialize_readers(&mut self) -> Result<(), SdkError> {
        let missing = self.readers.lock().map_err(|_| stopped())?.is_none();
        if missing && let Some(account) = self.state.accounts.get_mut(&self.id) {
            account.client.object_store.set_cache_capacity(8);
            super::super::control_state::trim(account);
            super::super::read_model::initialize(account)?;
            let db = account.client.account_db()?;
            let node_id = if account.client.born_v3_account.is_some() {
                db.load_actor_state::<String>("account/node-id")?
            } else {
                None
            };
            db.persist_actor_state("sync/node-id", &node_id)?;
            let tick = db.journal_bounds()?.head_seq;
            db.append_journal(
                &format!("account:unlocked:{tick}"),
                "account.state",
                &serde_json::json!({"local_account_id":self.id,"state":"unlocked"}),
                now_unix_timestamp(),
                None,
            )?;
            let pool = AccountReaders::start(db, account.client.owned_device_identity().ok())?;
            pool.set_account_view(&self.state, &self.id)?;
            *self.readers.lock().map_err(|_| stopped())? = Some(pool);
            self.install_journal_observer();
            self.journal_wake.send_modify(|seq| *seq = seq.wrapping_add(1));
        }
        Ok(())
    }

    pub(super) async fn close_readers(&self) {
        let pool = self.readers.lock().ok().and_then(|mut readers| readers.take());
        if let Some(pool) = pool {
            pool.stop().await;
        }
    }

    pub(super) async fn publish(&self, request: &LocalBusFrame) -> Result<(), SdkError> {
        if let Some(account) = self.state.accounts.get(&self.id) {
            super::super::media::reconcile(account);
            if let Some(pool) = self.readers.lock().map_err(|_| stopped())?.as_ref() {
                pool.set_identity(account.client.owned_device_identity().ok())?;
                pool.set_account_view(&self.state, &self.id)?;
            }
            let expiry = self
                .networking_expiry_pending
                .map(|sequence| (sequence, self.networking_expiry_request()));
            super::super::events::publish(
                &account.client,
                &self.id,
                request,
                expiry.as_ref().map(|(sequence, frame)| (*sequence, frame)),
                &self.events,
            )
            .await?;
        }
        Ok(())
    }

    pub(super) fn publish_queued(&self, request: &LocalBusFrame) -> Result<(), SdkError> {
        if let Some(account) = self.state.accounts.get(&self.id) {
            if let Some(pool) = self.readers.lock().map_err(|_| stopped())?.as_ref() {
                pool.set_identity(account.client.owned_device_identity().ok())?;
                pool.set_account_view(&self.state, &self.id)?;
            }
            let expiry = self
                .networking_expiry_pending
                .map(|sequence| (sequence, self.networking_expiry_request()));
            super::super::events::publish_queued(
                &account.client,
                &self.id,
                request,
                expiry.as_ref().map(|(sequence, frame)| (*sequence, frame)),
                &self.events,
            )?;
        }
        Ok(())
    }
}

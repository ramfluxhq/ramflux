// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! The account writer yields cancellable maintenance to its next ordered command.
use super::AccountRuntime;
use crate::bus::actor::AccountCommand;
use tokio::sync::mpsc;

pub(super) enum Maintenance {
    Completed(bool),
    Command(Box<AccountCommand>),
    Username(Box<super::username_calls::Completion>),
    Interrupted,
    Stopped,
}
impl AccountRuntime {
    pub(super) async fn maintain_until_command(&mut self) -> Maintenance {
        // Move the existing mailbox into this select, retaining its sender and FIFO order.
        // Sync never reads the mailbox; the closed replacement is unobservable to callers.
        let (_, empty) = mpsc::channel(1);
        let mut commands = std::mem::replace(&mut self.receiver, empty);
        let mut usernames = std::mem::take(&mut self.username);
        let mut shutdown = self.shutdown.clone();
        let mut preempt = self.preempt.clone();
        let command_service = self.ready_commands.service_gate();
        let account_id = self.id.clone();
        let mut deferred_outcome: Option<Maintenance> = None;
        let outcome = {
            let sync_fut = self.sync();
            tokio::pin!(sync_fut);
            loop {
                if !command_service.is_active()
                    && let Some(outcome) = deferred_outcome.take()
                {
                    break outcome;
                }
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => break Maintenance::Stopped,
                    () = command_service.notified(), if deferred_outcome.is_some() => {
                        if !command_service.is_active()
                            && let Some(outcome) = deferred_outcome.take()
                        {
                            break outcome;
                        }
                    }
                    _ = preempt.changed(), if deferred_outcome.is_none() => {
                        if !command_service.is_active() {
                            break Maintenance::Interrupted;
                        }
                        deferred_outcome = Some(Maintenance::Interrupted);
                    }
                    command = commands.recv(), if deferred_outcome.is_none() => {
                        let next = match command {
                            Some(command) => Maintenance::Command(Box::new(command)),
                            None => Maintenance::Stopped,
                        };
                        if !command_service.is_active() || matches!(next, Maintenance::Stopped) {
                            break next;
                        }
                        deferred_outcome = Some(next);
                    }
                    completion = usernames.receive(), if deferred_outcome.is_none() => {
                        let next = match completion {
                            Some(completion) => Maintenance::Username(Box::new(completion)),
                            None => Maintenance::Interrupted,
                        };
                        if !command_service.is_active() {
                            break next;
                        }
                        deferred_outcome = Some(next);
                    }
                    result = &mut sync_fut => {
                        let completed = Maintenance::Completed(match result {
                            Ok(active) => active,
                            Err(error) => {
                                tracing::warn!(%account_id, %error,
                                    error_code = crate::prelude::local_bus_error_code(&error),
                                    "background synchronization deferred; account remains open");
                                false
                            }
                        });
                        break deferred_outcome.take().unwrap_or(completed);
                    }
                }
            }
        };
        self.receiver = commands;
        self.username = usernames;
        if matches!(outcome, Maintenance::Interrupted) {
            self.preempt.borrow_and_update();
        }
        outcome
    }
}

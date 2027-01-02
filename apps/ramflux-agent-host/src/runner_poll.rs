// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Poll the bounded inbox and provider work without per-conversation pacing.
use crate::{AgentBus, AgentHost, EngineProvider, Error, OutputRefusal, Result};

impl<E: EngineProvider> AgentHost<E> {
    /// Poll the authenticated inbox and recheck due surface actions without sleeping per conversation.
    ///
    /// # Errors
    /// Returns only identity/storage loss or a transport/stream failure requiring reconnect.
    pub async fn poll(&mut self, bus: &mut impl AgentBus, now_ms: u64) -> Result<()> {
        self.poll_with(bus, now_ms, true).await
    }

    /// `jobs` is false when the bus tick is inside the job-status gap.
    /// Inbox maintenance and approval drive still run.
    pub(crate) async fn poll_with(
        &mut self,
        bus: &mut impl AgentBus,
        now_ms: u64,
        jobs: bool,
    ) -> Result<()> {
        if self.poll_backoff.is_active_at(now_ms) {
            for signal in self.voice.drain_ready_signals() {
                self.process_voice_signal(bus, signal, now_ms).await?;
            }
            self.flush_voice_speech_deltas()?;
            if self.engine.has_parked_submit() {
                let parked_events = self.engine.poll_parked(now_ms).await?;
                self.save_engine_state_if_changed()?;
                self.commit_submission_seqs()?;
                if !parked_events.is_empty() {
                    let seq = self.state.cursor.unwrap_or(0);
                    self.handle_engine_events(bus, parked_events, seq, now_ms).await?;
                }
            }
            return Ok(());
        }
        match bus.poll_inbox_receive().await {
            Ok(crate::bus::PollInboxOutcome::Ready) => {
                self.poll_backoff.reset();
            }
            Ok(crate::bus::PollInboxOutcome::Backoff(reason)) => {
                let _delay_ms = self.poll_backoff.record_transient(
                    self.config.poll_interval_ms,
                    now_ms,
                    &self.config.account_id,
                    reason,
                );
                for signal in self.voice.drain_ready_signals() {
                    self.process_voice_signal(bus, signal, now_ms).await?;
                }
                self.flush_voice_speech_deltas()?;
                if self.engine.has_parked_submit() {
                    let parked_events = self.engine.poll_parked(now_ms).await?;
                    self.save_engine_state_if_changed()?;
                    self.commit_submission_seqs()?;
                    if !parked_events.is_empty() {
                        let seq = self.state.cursor.unwrap_or(0);
                        self.handle_engine_events(bus, parked_events, seq, now_ms).await?;
                    }
                }
                return Ok(());
            }
            Err(error) => {
                if error.stops_host() || matches!(error, Error::Bus | Error::Resync) {
                    return Err(error);
                }
                let refusal = OutputRefusal {
                    conversation_id: String::new(),
                    surface_id: None,
                    reason: crate::runner_policy::refusal(&error),
                };
                if self.state.last_refusal.as_ref() != Some(&refusal) {
                    self.state.last_refusal = Some(refusal);
                    self.store.save(&self.state)?;
                }
            }
        }
        self.recover_pending(bus).await?;
        for signal in self.voice.drain_ready_signals() {
            self.process_voice_signal(bus, signal, now_ms).await?;
        }
        self.voice.pump_bus_fallback(bus).await;
        let seq = self.state.cursor.unwrap_or(0);
        let provider_events = if jobs || self.engine.is_bridge() {
            self.engine.poll_with_bus(bus, now_ms).await?
        } else if self.engine.has_parked_submit() {
            self.engine.poll_parked(now_ms).await?
        } else {
            Vec::new()
        };
        self.flush_voice_speech_deltas()?;
        self.save_engine_state_if_changed()?;
        self.commit_submission_seqs()?;
        self.handle_engine_events(bus, provider_events, seq, now_ms).await?;
        self.flush_voice_speech_deltas()?;
        for note in self.engine.take_stop_notices()? {
            let conversation =
                note.get("conversation_id").and_then(|value| value.as_str()).unwrap_or("");
            let turn = note.get("turn_id").and_then(|value| value.as_str());
            if !conversation.is_empty() {
                crate::runner::publish_stop_miss(bus, &self.config.account_id, conversation, turn)
                    .await?;
            }
        }
        for note in self.engine.pending_progress()? {
            match bus.request("agent.progress", note.clone(), None).await {
                Ok(_) => self.engine.acknowledge_progress(&note)?,
                Err(Error::SurfaceRefused(refusal)) => {
                    eprintln!("agent-host retiring refused progress event ({refusal:?})");
                    self.engine.acknowledge_progress(&note)?;
                }
                Err(error) => return Err(error),
            }
        }
        let approval_events = self.drive_approvals(bus, now_ms).await?;
        self.handle_engine_events(bus, approval_events, seq, now_ms).await?;
        Ok(())
    }
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC
//! Bounded in-memory guard against agent-to-agent ping-pong in groups. Blocked messages stay in the
//! group; they are only not forwarded to the engine. Nothing here is persisted.
use std::collections::VecDeque;

/// Consecutive agent-triggered forwards allowed per conversation and agent pair.
const MAX_HOPS: u32 = 1_024;
/// Forwards allowed per pair inside `RATE_WINDOW_MS`.
const MAX_PER_WINDOW: usize = 10_000;
const RATE_WINDOW_MS: u64 = 60_000;
/// Tracked (conversation, pair) entries; the least recently used one is evicted first.
const MAX_ENTRIES: usize = 4_096;
/// Deduplicate the bounded recent own-publication observations for each pair.
const MAX_OUTGOING_IDS: usize = 16;

/// Kind of a message author, from the MLS roster AI flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuthorKind {
    Human,
    Agent,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Forward,
    HopLimit,
    RateLimit,
}

impl Verdict {
    #[must_use]
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Forward => "forward",
            Self::HopLimit => "hop_limit",
            Self::RateLimit => "rate_limit",
        }
    }
}

/// Outcome of one admission, with the counters that were compared (for the block log line).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Admission {
    pub(crate) verdict: Verdict,
    /// Consecutive agent-triggered forwards for the pair in this conversation.
    pub(crate) hops: u32,
    /// Forwards for the pair inside the rate window.
    pub(crate) window: usize,
}

struct Entry {
    conversation: String,
    pair: (String, String),
    hops: u32,
    forwards: VecDeque<u64>,
    last_message: String,
    outgoing: VecDeque<String>,
    last_used_ms: u64,
}

#[derive(Default)]
pub(crate) struct LoopGuard {
    entries: Vec<Entry>,
}

impl LoopGuard {
    /// A human message ends every agent chain in the conversation (the rate window is kept).
    pub(crate) fn human_message(&mut self, conversation: &str) {
        for entry in self.entries.iter_mut().filter(|entry| entry.conversation == conversation) {
            entry.hops = 0;
        }
    }

    /// Count our published side of the same exchange without spending an inbound rate slot.
    /// Both hosts see the same group posts, so four hops bounds the entire pair's exchange.
    pub(crate) fn outgoing(
        &mut self,
        conversation: &str,
        own: &str,
        peer: &str,
        message_id: &str,
        now_ms: u64,
    ) {
        let Some(entry) = self.entry(conversation, own, peer, now_ms) else { return };
        if !entry.outgoing.iter().any(|id| id == message_id) {
            entry.hops = entry.hops.saturating_add(1).min(MAX_HOPS);
            if entry.outgoing.len() >= MAX_OUTGOING_IDS {
                entry.outgoing.pop_front();
            }
            entry.outgoing.push_back(message_id.to_owned());
        }
        entry.last_used_ms = now_ms;
    }

    /// Decides whether an agent-authored message may become an inbound turn, and counts it.
    pub(crate) fn admit(
        &mut self,
        conversation: &str,
        own: &str,
        author: &str,
        message_id: &str,
        now_ms: u64,
    ) -> Admission {
        let Some(entry) = self.entry(conversation, own, author, now_ms) else {
            return Admission { verdict: Verdict::HopLimit, hops: 0, window: 0 };
        };
        entry.last_used_ms = now_ms;
        if entry.last_message == message_id {
            return Admission {
                verdict: Verdict::Forward,
                hops: entry.hops,
                window: entry.forwards.len(),
            };
        }
        while entry.forwards.front().is_some_and(|at| now_ms.saturating_sub(*at) >= RATE_WINDOW_MS)
        {
            entry.forwards.pop_front();
        }
        let verdict = if entry.hops >= MAX_HOPS {
            Verdict::HopLimit
        } else if entry.forwards.len() >= MAX_PER_WINDOW {
            Verdict::RateLimit
        } else {
            entry.hops += 1;
            entry.forwards.push_back(now_ms);
            message_id.clone_into(&mut entry.last_message);
            Verdict::Forward
        };
        Admission { verdict, hops: entry.hops, window: entry.forwards.len() }
    }

    fn entry(
        &mut self,
        conversation: &str,
        own: &str,
        author: &str,
        now_ms: u64,
    ) -> Option<&mut Entry> {
        let pair = if own <= author {
            (own.to_owned(), author.to_owned())
        } else {
            (author.to_owned(), own.to_owned())
        };
        let found = self
            .entries
            .iter()
            .position(|entry| entry.conversation == conversation && entry.pair == pair);
        let index = if let Some(index) = found {
            index
        } else {
            if self.entries.len() >= MAX_ENTRIES
                && let Some(oldest) = self
                    .entries
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, entry)| entry.last_used_ms)
                    .map(|(index, _)| index)
            {
                self.entries.swap_remove(oldest);
            }
            self.entries.push(Entry {
                conversation: conversation.to_owned(),
                pair,
                hops: 0,
                forwards: VecDeque::new(),
                last_message: String::new(),
                outgoing: VecDeque::new(),
                last_used_ms: now_ms,
            });
            self.entries.len().checked_sub(1)?
        };
        self.entries.get_mut(index)
    }
}

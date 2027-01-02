// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Preserve the historical snapshot array while maintaining ordered live rows.
use super::{BTreeMap, InboxEntry, PendingInboxRow};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
type Rows = BTreeMap<String, BTreeMap<crate::inbox_page::SequenceKey, PendingInboxRow>>;
pub(super) fn serialize<S: Serializer>(rows: &Rows, serializer: S) -> Result<S::Ok, S::Error> {
    let mut cache = crate::router_wal::RouterWalFileCache::default();
    let mut arrays: BTreeMap<&String, Vec<std::borrow::Cow<'_, InboxEntry>>> = BTreeMap::new();
    for (target, entries) in rows {
        let mut list = Vec::with_capacity(entries.len());
        for row in entries.values() {
            let entry = row.resolve_cached(&mut cache).map_err(serde::ser::Error::custom)?;
            list.push(entry);
        }
        arrays.insert(target, list);
    }
    arrays.serialize(serializer)
}
pub(super) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Rows, D::Error> {
    let arrays = BTreeMap::<String, Vec<InboxEntry>>::deserialize(deserializer)?;
    Ok(arrays
        .into_iter()
        .map(|(target, entries)| {
            (
                target,
                entries
                    .into_iter()
                    .map(|entry| (entry.inbox_seq.into(), PendingInboxRow::from_entry(entry)))
                    .collect(),
            )
        })
        .collect())
}

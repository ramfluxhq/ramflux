// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! The fixed public signing-floor projection of encrypted actor state.
use super::{
    CellRule, CellType, CodecRule, Disposition, FamilyRule, FamilySelector, FieldRule, MergeRule,
    U64,
};
pub(super) const RULE: FamilyRule = table_rule!(
    "sql/runtime_actor_state/custody-issued-revision",
    "runtime_actor_state",
    Transfer,
    CursorMax,
    false,
    ["state_kind"],
    [
        ("state_kind", Utf8, true, Transfer, Immutable, CodecRule::SqlCustodyRevisionKey),
        ("state_json", Bytes, false, Transfer, CursorMax, CodecRule::SqlCustodyRevision),
    ]
);

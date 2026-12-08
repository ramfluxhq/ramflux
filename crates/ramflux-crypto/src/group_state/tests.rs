// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Single-writer authority, arbitrary lag, transfer and stale requester regressions.
use super::*;
use ramflux_protocol::GroupChangeStatus;
use zeroize::Zeroizing;
struct Person {
    root: IdentityRoot,
    branch: DeviceBranch,
    actor: GroupStateActor,
}
struct NativePerson {
    primary: crate::custody::SelfSigningKey,
    branch: DeviceBranch,
    actor: GroupStateActor,
}
fn native_person(
    principal: &str,
    device: &str,
    seed: u8,
    now: u64,
) -> Result<NativePerson, CryptoError> {
    let phrase = crate::custody::RecoveryPhrase::from_entropy(&[seed; 32])?;
    let master = crate::custody::MasterKey::from_phrase(&phrase)?;
    let primary = crate::custody::SelfSigningKey::from_vault_seed(&Zeroizing::new([seed + 1; 32]));
    let branch = crate::create_device_branch(principal, device, 1, [seed + 2; 32]);
    let agreement = crate::X25519KeyPair::from_seed([seed + 3; 32]);
    let record = crate::custody::create_genesis(
        &master,
        &primary,
        &branch,
        &agreement,
        crate::custody::GenesisInput {
            principal_kind: ramflux_protocol::PrincipalKind::Human,
            display_name: principal.into(),
            issued_at: now,
            master_cert_id: encode_base64url([seed + 4; 32]),
            branch_cert_id: encode_base64url([seed + 5; 32]),
            external_human_primary: None,
        },
    )?;
    let verified = crate::custody::verify_record(&record, now, None, None)?;
    let actor = certify_native_group_state_actor(
        &verified,
        &branch,
        &ramflux_protocol::qualified_device_id(&record.body.account_anchor, device)?,
        now,
    )?;
    Ok(NativePerson { primary, branch, actor })
}
fn renew_native_actor(
    person: &NativePerson,
    not_before: u64,
    cert_seed: u8,
) -> Result<GroupStateActor, CryptoError> {
    let mut actor = person.actor.clone();
    let authority = actor.native_authority.as_mut().ok_or_else(|| invalid("native authority"))?;
    let mut body = authority.branch_certificate.body.clone();
    body.not_before = not_before;
    body.expires_at = not_before + 3600;
    body.cert_id = encode_base64url([cert_seed; 32]);
    authority.branch_certificate = person.primary.certify_branch(body)?;
    verify_group_state_actor_at(&actor, Some(not_before))?;
    Ok(actor)
}
fn add_native_member(
    owner: &NativePerson,
    state: &VerifiedGroupState,
    member: GroupMemberIdentity,
    role: SharedGroupRole,
    now: i64,
) -> Result<VerifiedGroupState, CryptoError> {
    snapshot::advance_as_with_native_signer(
        &owner.primary,
        &owner.branch,
        &owner.actor,
        state,
        snapshot::Apply::clock(
            &owner.actor,
            GroupStateChange::Add { member, role },
            now,
            state.snapshot().epoch,
        )?,
    )
}
fn person(
    principal: &str,
    device: &str,
    root_seed: u8,
    branch_seed: u8,
) -> Result<Person, CryptoError> {
    let root = crate::create_identity_root(principal, [root_seed; 32]);
    let branch = crate::create_device_branch(principal, device, 1, [branch_seed; 32]);
    let actor = certify_group_state_actor(&root, &branch, &format!("target-{device}"))?;
    Ok(Person { root, branch, actor })
}
fn create(owner: &Person) -> Result<VerifiedGroupState, CryptoError> {
    create_group_state(
        &owner.root,
        &owner.branch,
        &owner.actor,
        GroupStateCreateInput {
            group_id: "group",
            conversation_id: "thread",
            max_members: 200,
            new_member_history: "no_history",
            name: Some("Checklist".into()),
            now: 1000,
        },
    )
}
fn step(
    state: &VerifiedGroupState,
    owner: &Person,
    change: GroupStateChange,
) -> Result<VerifiedGroupState, CryptoError> {
    advance_group_state(&owner.root, &owner.branch, &owner.actor, state, change)
}
fn transfer(
    state: &VerifiedGroupState,
    owner: &Person,
    next: &Person,
) -> Result<VerifiedGroupState, CryptoError> {
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| invalid("test clock"))?
            .as_secs(),
    )
    .map_err(|_| invalid("test clock"))?;
    let acceptance =
        accept_group_transfer(&next.branch, &next.actor, state, &encode_base64url([7; 32]), now)?;
    step(
        state,
        owner,
        GroupStateChange::TransferOwnership {
            creator: next.actor.clone(),
            acceptance: Box::new(acceptance),
        },
    )
}
fn add(
    state: &VerifiedGroupState,
    owner: &Person,
    peer: &Person,
    role: SharedGroupRole,
) -> Result<VerifiedGroupState, CryptoError> {
    step(state, owner, GroupStateChange::Add { member: peer.actor.identity.clone(), role })
}
#[test]
fn full_snapshot_bootstraps_peer_and_implicit_owner_sibling() -> Result<(), CryptoError> {
    let owner = person("owner", "phone", 11, 12)?;
    let peer = person("peer", "phone", 21, 22)?;
    let sibling = person("owner", "laptop", 11, 32)?;
    let second = add(&create(&owner)?, &owner, &peer, SharedGroupRole::Member)?;
    assert_eq!(
        second.view().effective_role(&sibling.actor.identity.root_commitment, "laptop"),
        Some(SharedGroupRole::Owner)
    );
    let third = add(&second, &owner, &sibling, SharedGroupRole::Member)?;
    assert_eq!(verify_group_state_snapshot(third.snapshot().clone())?.view(), third.view());
    assert_eq!(third.view().epoch, 3);
    assert_eq!(third.view().members.len(), 3);
    assert_ne!(
        third.member_storage_key(&owner.actor.identity)?,
        third.member_storage_key(&peer.actor.identity)?
    );
    Ok(())
}
#[test]
fn more_than_sixty_four_epochs_fast_forward_in_one_snapshot() -> Result<(), CryptoError> {
    let owner = person("owner", "phone", 11, 12)?;
    let first = create(&owner)?;
    let mut state = first.clone();
    for epoch in 2..=132 {
        state = step(&state, &owner, GroupStateChange::SetName { name: format!("Name {epoch}") })?;
    }
    assert_eq!(state.relation_to(&first)?, GroupStateRelation::Extension);
    assert_eq!(state.view().epoch, 132);
    assert_eq!(
        state.snapshot().service_events.len(),
        131,
        "each rename is one signed service event"
    );
    assert_eq!(
        state.view().name.as_deref(),
        Some("Name 132"),
        "the roster keeps only the current name"
    );
    assert!(
        canonical_json_bytes(state.snapshot())?.len() < MAX_GROUP_STATE_BYTES,
        "the signed service log stays inside the snapshot budget"
    );
    Ok(())
}
#[test]
fn admins_request_but_never_sign_state_and_demoted_requests_cannot_undo_removal()
-> Result<(), CryptoError> {
    let owner = person("owner", "phone", 11, 12)?;
    let admin = person("admin", "phone", 21, 22)?;
    let victim = person("victim", "phone", 31, 32)?;
    let base = add(
        &add(&create(&owner)?, &owner, &admin, SharedGroupRole::Admin)?,
        &owner,
        &victim,
        SharedGroupRole::Member,
    )?;
    let change = GroupStateChange::Remove {
        root_commitment: victim.actor.identity.root_commitment.clone(),
        device_id: "phone".into(),
    };
    let request = sign_group_change_request(
        &admin.branch,
        &admin.actor,
        &base,
        GroupChangeRequestInput {
            request_id: "remove-offline".into(),
            change: change.clone(),
            now: 1000,
        },
    )?;
    assert!(step(&base, &admin, GroupStateChange::SetName { name: "forged".into() }).is_err());
    let demoted = step(
        &base,
        &owner,
        GroupStateChange::SetRole {
            root_commitment: admin.actor.identity.root_commitment.clone(),
            device_id: "phone".into(),
            role: SharedGroupRole::Member,
        },
    )?;
    assert!(
        apply_group_change_request(
            &owner.root,
            &owner.branch,
            &owner.actor,
            &demoted,
            &request,
            1001
        )
        .is_err()
    );
    let refused = sign_group_change_result(
        &owner.root,
        &owner.actor,
        &request,
        &demoted,
        GroupChangeStatus::PermissionDenied,
        1001,
    )?;
    verify_group_change_result(&refused, &request, &demoted, 1001)?;
    assert_eq!(refused.status, GroupChangeStatus::PermissionDenied);
    // An honest offline admin's intent is valid when the creator returns, even at a newer base.
    let renamed = step(&base, &owner, GroupStateChange::SetName { name: "newer".into() })?;
    let applied = apply_group_change_request(
        &owner.root,
        &owner.branch,
        &owner.actor,
        &renamed,
        &request,
        1001,
    )?;
    assert!(
        applied.view().effective_role(&victim.actor.identity.root_commitment, "phone").is_none()
    );
    let duplicate = apply_group_change_request(
        &owner.root,
        &owner.branch,
        &owner.actor,
        &applied,
        &request,
        1002,
    )?;
    assert_eq!(duplicate.snapshot().state_hash, applied.snapshot().state_hash);
    assert!(verify_group_change_request(&request, request.expires_at).is_err());
    Ok(())
}

#[test]
fn native_admin_lease_authorizes_its_version_after_creation_branch_expires()
-> Result<(), CryptoError> {
    let owner = native_person("native-owner", "owner-device", 40, 1000)?;
    let admin = native_person("native-admin", "admin-device", 60, 1000)?;
    let victim = person("victim", "victim-device", 80, 81)?;
    let mut state = create_native_group_state(
        &owner.primary,
        &owner.branch,
        &owner.actor,
        GroupStateCreateInput {
            group_id: "native-group",
            conversation_id: "native-thread",
            max_members: 200,
            new_member_history: "no_history",
            name: None,
            now: 1000,
        },
    )?;
    state = add_native_member(
        &owner,
        &state,
        admin.actor.identity.clone(),
        SharedGroupRole::Admin,
        1001,
    )?;
    state = add_native_member(
        &owner,
        &state,
        victim.actor.identity.clone(),
        SharedGroupRole::Member,
        1002,
    )?;
    let creation_expiry = owner
        .actor
        .native_authority
        .as_ref()
        .ok_or_else(|| invalid("native authority"))?
        .branch_certificate
        .body
        .expires_at;
    let mutation_time = creation_expiry + 301;
    let owner_current = renew_native_actor(&owner, mutation_time, 90)?;
    let admin_current = renew_native_actor(&admin, mutation_time, 91)?;
    let change = GroupStateChange::Remove {
        root_commitment: victim.actor.identity.root_commitment.clone(),
        device_id: victim.actor.identity.device_id.clone(),
    };
    assert!(
        sign_group_change_request(
            &admin.branch,
            &admin.actor,
            &state,
            GroupChangeRequestInput {
                request_id: "expired-admin-lease".into(),
                change: change.clone(),
                now: i64::try_from(mutation_time).map_err(|_| invalid("test clock"))?,
            },
        )
        .is_err(),
        "an expired admin branch must not authorize a mutation"
    );
    let request = sign_group_change_request(
        &admin.branch,
        &admin_current,
        &state,
        GroupChangeRequestInput {
            request_id: "fresh-admin-lease".into(),
            change,
            now: i64::try_from(mutation_time).map_err(|_| invalid("test clock"))?,
        },
    )?;
    let changed = apply_native_group_change_request(
        &owner.primary,
        &owner.branch,
        &owner_current,
        &state,
        &request,
        i64::try_from(mutation_time).map_err(|_| invalid("test clock"))?,
    )?;
    assert!(
        changed
            .view()
            .effective_role(
                &victim.actor.identity.root_commitment,
                &victim.actor.identity.device_id
            )
            .is_none()
    );
    assert_eq!(changed.creator(), &owner_current);
    assert_eq!(changed.snapshot().issuer, owner_current);
    Ok(())
}
#[test]
fn creator_devices_choose_the_same_snapshot_and_other_roots_cannot_forge_it()
-> Result<(), CryptoError> {
    let owner = person("owner", "phone", 11, 12)?;
    let sibling = person("owner", "laptop", 11, 32)?;
    let other = person("other", "phone", 21, 22)?;
    let base = create(&owner)?;
    let a = step(&base, &owner, GroupStateChange::SetName { name: "a".into() })?;
    let b = step(&base, &sibling, GroupStateChange::SetName { name: "b".into() })?;
    let (winner, loser) = if a.relation_to(&b)? == GroupStateRelation::IncomingPreferred {
        (&a, &b)
    } else {
        (&b, &a)
    };
    assert_eq!(winner.relation_to(loser)?, GroupStateRelation::IncomingPreferred);
    assert_eq!(loser.relation_to(winner)?, GroupStateRelation::ExistingPreferred);
    let mut forged = a.snapshot().clone();
    forged.state.name = Some("attacker".into());
    assert!(verify_group_state_snapshot(forged).is_err());
    assert!(resign_group_state_snapshot(&other.branch, &other.actor, &a).is_err());
    let mut copied = a.snapshot().clone();
    copied.creator = other.actor;
    assert!(verify_group_state_snapshot(copied).is_err());
    Ok(())
}

#[test]
fn native_genesis_actor_is_bound_to_its_signed_creation_time() -> Result<(), CryptoError> {
    let owner = native_person("genesis-owner", "owner", 40, 1000)?;
    let authority = owner.actor.native_authority.as_ref().ok_or_else(|| invalid("authority"))?;
    let expires = authority.branch_certificate.body.expires_at;
    let create_at = |now| {
        create_native_group_state(
            &owner.primary,
            &owner.branch,
            &owner.actor,
            GroupStateCreateInput {
                group_id: "genesis-time",
                conversation_id: "thread",
                max_members: 200,
                new_member_history: "no_history",
                name: None,
                now,
            },
        )
    };
    for now in [700, i64::try_from(expires + 300).map_err(|_| invalid("clock"))?] {
        let state = create_at(now)?;
        assert_eq!(state.genesis().issued_at, u64::try_from(now).ok());
        verify_group_state_snapshot(state.snapshot().clone())?;
    }
    for now in [699, i64::try_from(expires + 301).map_err(|_| invalid("clock"))?] {
        assert!(matches!(create_at(now), Err(CryptoError::GroupLeaseUnavailable)));
    }
    let state = create_at(1000)?;
    let mut missing = state.snapshot().clone();
    missing.genesis.issued_at = None;
    assert!(verify_group_state_snapshot(missing).is_err());
    let mut future = state.snapshot().clone();
    future.genesis.issued_at = Some(1301);
    assert!(verify_group_state_snapshot(future).is_err());
    // A later version with fresh authority remains valid after the genesis lease expires.
    let now = expires + 301;
    let current = renew_native_actor(&owner, now, 91)?;
    let later = snapshot::advance_as_with_native_signer(
        &owner.primary,
        &owner.branch,
        &current,
        &state,
        snapshot::Apply::clock(
            &current,
            GroupStateChange::SetName { name: "Later".into() },
            i64::try_from(now).map_err(|_| invalid("clock"))?,
            state.snapshot().epoch,
        )?,
    )?;
    verify_group_state_snapshot(later.snapshot().clone())?;
    let mut expired_genesis = later.snapshot().clone();
    expired_genesis.genesis.issued_at = Some(now);
    assert!(matches!(
        verify_group_state_snapshot(expired_genesis),
        Err(CryptoError::GroupLeaseUnavailable)
    ));
    let skewed = snapshot::advance_as_with_native_signer(
        &owner.primary,
        &owner.branch,
        &owner.actor,
        &state,
        snapshot::Apply::clock(
            &owner.actor,
            GroupStateChange::SetName { name: "Skewed sibling".into() },
            700,
            state.snapshot().epoch,
        )?,
    )?;
    verify_group_state_snapshot(skewed.snapshot().clone())?;
    Ok(())
}

#[test]
fn legacy_owner_refresh_preserves_the_original_snapshot_encoding() -> Result<(), CryptoError> {
    let owner = person("owner", "phone", 11, 12)?;
    let sibling = person("owner", "laptop", 11, 32)?;
    let base = create(&owner)?;
    let state = step(&base, &sibling, GroupStateChange::SetName { name: "Sibling edit".into() })?;
    assert_eq!(state.creator(), base.creator());
    assert_eq!(canonical_json_bytes(state.genesis())?, canonical_json_bytes(base.genesis())?);
    assert!(
        serde_json::to_value(state.genesis())
            .map_err(|_| invalid("genesis JSON"))?
            .get("issued_at")
            .is_none()
    );
    let mut expected = state.snapshot().clone();
    expected.creator = base.creator().clone();
    let expected = snapshot::sign(&owner.root, &sibling.branch, &sibling.actor, expected)?;
    assert_eq!(canonical_json_bytes(state.snapshot())?, canonical_json_bytes(expected.snapshot())?);
    Ok(())
}
#[test]
fn ownership_transfer_certifies_new_root_and_old_root_loses_writes() -> Result<(), CryptoError> {
    let owner = person("owner", "phone", 11, 12)?;
    let next = person("next", "phone", 21, 22)?;
    let base = add(&create(&owner)?, &owner, &next, SharedGroupRole::Member)?;
    let transferred = transfer(&base, &owner, &next)?;
    let state = step(&transferred, &next, GroupStateChange::SetName { name: "new owner".into() })?;
    assert_eq!(state.relation_to(&base)?, GroupStateRelation::Extension);
    assert!(
        step(&transferred, &owner, GroupStateChange::SetName { name: "former owner".into() })
            .is_err()
    );
    let former = step(&base, &owner, GroupStateChange::SetName { name: "stale fork".into() })?;
    let former = step(&former, &owner, GroupStateChange::SetName { name: "old root".into() })?;
    assert_eq!(former.relation_to(&transferred)?, GroupStateRelation::Unrelated);
    let mut forged = state.snapshot().clone();
    forged.transfers[0].creator = owner.actor.clone();
    assert!(verify_group_state_snapshot(forged).is_err());
    Ok(())
}
#[test]
fn member_roots_and_explicit_devices_have_distinct_typed_caps() -> Result<(), CryptoError> {
    let owner = person("owner", "d0", 11, 12)?;
    let mut state = create(&owner)?;
    for index in 1..16 {
        let sibling = person("owner", &format!("d{index}"), 11, 20 + index)?;
        state = add(&state, &owner, &sibling, SharedGroupRole::Member)?;
    }
    let excess = person("owner", "overflow", 11, 90)?;
    assert!(matches!(
        add(&state, &owner, &excess, SharedGroupRole::Member),
        Err(CryptoError::Protocol(ramflux_protocol::ProtocolError::GroupStateLimit(
            GroupStateLimit::Devices
        )))
    ));
    let peer = person("peer", "phone", 21, 22)?;
    assert!(
        add(&state, &owner, &peer, SharedGroupRole::Member).is_ok(),
        "one root cannot wedge another"
    );
    assert!(
        step(&state, &owner, GroupStateChange::SetName { name: "bad\u{202e}text".into() }).is_err()
    );
    Ok(())
}
#[test]
fn removal_excludes_siblings_and_transport_certificates_never_sign_creator_state()
-> Result<(), CryptoError> {
    let owner = person("owner", "phone", 11, 12)?;
    let sibling = person("owner", "laptop", 11, 32)?;
    let peer = person("peer", "phone", 21, 22)?;
    let base = add(
        &add(&create(&owner)?, &owner, &sibling, SharedGroupRole::Member)?,
        &owner,
        &peer,
        SharedGroupRole::Admin,
    )?;
    let removed = step(
        &base,
        &owner,
        GroupStateChange::Remove {
            root_commitment: owner.actor.identity.root_commitment.clone(),
            device_id: "laptop".into(),
        },
    )?;
    assert!(
        removed.view().effective_role(&owner.actor.identity.root_commitment, "laptop").is_none()
    );
    assert!(resign_group_state_snapshot(&sibling.branch, &sibling.actor, &removed).is_err());
    let forwarded = resign_group_state_snapshot(&peer.branch, &peer.actor, &removed)?;
    assert_eq!(forwarded.snapshot().root_signature, removed.snapshot().root_signature);
    let mut forged = forwarded.snapshot().clone();
    forged.epoch += 1;
    forged.state.epoch += 1;
    forged.signature = crate::sign_with_device_branch(&peer.branch, &transport_body(&forged)?)?;
    assert!(verify_group_state_snapshot(forged).is_err());
    Ok(())
}

#[test]
fn r5_group_only_exclusions_survive_while_the_root_remains_a_member() -> Result<(), CryptoError> {
    let owner = person("owner", "phone", 11, 12)?;
    let sibling = person("owner", "laptop", 11, 32)?;
    let base = add(&create(&owner)?, &owner, &sibling, SharedGroupRole::Member)?;
    let removed = snapshot::advance_as(
        &owner.root,
        &owner.branch,
        &owner.actor,
        &base,
        snapshot::Apply::clock(
            &owner.actor,
            GroupStateChange::Remove {
                root_commitment: owner.actor.identity.root_commitment.clone(),
                device_id: "laptop".into(),
            },
            1000,
            base.snapshot().epoch,
        )?,
    )?;
    assert!(
        removed.view().effective_role(&owner.actor.identity.root_commitment, "laptop").is_none()
    );
    let pruned = snapshot::advance_as(
        &owner.root,
        &owner.branch,
        &owner.actor,
        &removed,
        snapshot::Apply::clock(
            &owner.actor,
            GroupStateChange::SetName { name: "After boundary".into() },
            1000 + GROUP_REQUEST_TTL_SECONDS,
            removed.snapshot().epoch,
        )?,
    )?;
    assert_eq!(pruned.view().excluded.len(), 1);
    assert!(
        pruned.view().effective_role(&owner.actor.identity.root_commitment, "laptop").is_none()
    );
    assert!(add(&pruned, &owner, &sibling, SharedGroupRole::Member).is_err());
    Ok(())
}

#[test]
fn ownership_transfer_budget_has_a_typed_capacity_refusal() -> Result<(), CryptoError> {
    let owner = person("owner", "phone", 11, 12)?;
    let mut current = create(&owner)?;
    for _ in 0..MAX_GROUP_CREATOR_TRANSFERS {
        current = transfer(&current, &owner, &owner)?;
    }
    assert!(matches!(
        transfer(&current, &owner, &owner),
        Err(CryptoError::Protocol(ramflux_protocol::ProtocolError::GroupStateLimit(
            GroupStateLimit::Transfers
        )))
    ));
    Ok(())
}

#[test]
fn r6_fresh_transfer_wins_same_epoch_edit_and_follows_the_higher_creator_head()
-> Result<(), CryptoError> {
    let alice = person("alice", "phone", 11, 12)?;
    let laptop = person("alice", "laptop", 11, 32)?;
    let bob = person("bob", "phone", 21, 22)?;
    let base = add(&create(&alice)?, &alice, &bob, SharedGroupRole::Member)?;
    let handover = transfer(&base, &alice, &bob)?;
    // Exercise both hash orders rather than depending on one favorable golden.
    for index in 0..8 {
        let edit =
            step(&base, &laptop, GroupStateChange::SetName { name: format!("racing-{index}") })?;
        assert_eq!(handover.relation_to(&edit)?, GroupStateRelation::Extension);
        assert_eq!(edit.relation_to(&handover)?, GroupStateRelation::Unrelated);
    }
    let mut fork = base;
    for index in 0..8 {
        fork = step(&fork, &laptop, GroupStateChange::SetName { name: format!("fork-{index}") })?;
    }
    // R6: issue a fresh handover from the newer creator head instead of
    // allowing an earlier transfer to roll that head back.
    let fresh = transfer(&fork, &laptop, &bob)?;
    let bob_head = step(&fresh, &bob, GroupStateChange::SetName { name: "new owner".into() })?;
    assert!(bob_head.view().epoch > fork.view().epoch);
    assert_eq!(bob_head.relation_to(&fork)?, GroupStateRelation::Extension);
    assert_eq!(fork.relation_to(&bob_head)?, GroupStateRelation::Ancestor);
    let after_handover = step(&bob_head, &alice, GroupStateChange::SetName { name: "undo".into() });
    assert!(after_handover.is_err());
    Ok(())
}

#[test]
fn r5_known_handover_rejects_replacement_content_signed_by_the_former_creator()
-> Result<(), CryptoError> {
    let alice = person("alice", "phone", 11, 12)?;
    let bob = person("bob", "phone", 21, 22)?;
    let base = add(&create(&alice)?, &alice, &bob, SharedGroupRole::Member)?;
    let known = transfer(&base, &alice, &bob)?;
    let mut forged = known.snapshot().clone();
    forged.state.name = Some("replaced handover".into());
    let replacement = snapshot::sign(&alice.root, &alice.branch, &alice.actor, forged)?;
    assert_eq!(known.snapshot().transfers, replacement.snapshot().transfers);
    assert_ne!(known.snapshot().state_hash, replacement.snapshot().state_hash);
    assert_eq!(replacement.relation_to(&known)?, GroupStateRelation::Unrelated);
    let successor = step(&known, &bob, GroupStateChange::SetName { name: "final".into() })?;
    assert_eq!(replacement.relation_to(&successor)?, GroupStateRelation::Unrelated);
    assert_eq!(known.relation_to(&known)?, GroupStateRelation::Same);
    Ok(())
}

#[test]
fn r6_stale_owner_handover_cannot_reinstate_an_accepted_root_removal() -> Result<(), CryptoError> {
    let alice = person("alice", "phone", 11, 12)?;
    let laptop = person("alice", "laptop", 11, 32)?;
    let bob = person("bob", "phone", 21, 22)?;
    let mallory = person("mallory", "phone", 31, 42)?;
    let base = add(
        &add(&create(&alice)?, &alice, &bob, SharedGroupRole::Member)?,
        &alice,
        &mallory,
        SharedGroupRole::Member,
    )?;
    let removed = step(
        &base,
        &alice,
        GroupStateChange::Remove {
            root_commitment: mallory.actor.identity.root_commitment.clone(),
            device_id: "phone".into(),
        },
    )?;
    let stale = transfer(&base, &laptop, &bob)?;
    assert_eq!(removed.view().epoch, stale.view().epoch);
    assert!(
        removed.view().effective_role(&mallory.actor.identity.root_commitment, "phone").is_none()
    );
    assert!(
        !matches!(
            stale.relation_to(&removed),
            Ok(GroupStateRelation::Extension | GroupStateRelation::IncomingPreferred)
        ),
        "a stale handover must not silently re-admit the removed root"
    );
    Ok(())
}

#[test]
fn r6_stale_transfer_cannot_displace_a_newer_creator_head() -> Result<(), CryptoError> {
    let alice = person("alice", "phone", 11, 12)?;
    let laptop = person("alice", "laptop", 11, 32)?;
    let bob = person("bob", "phone", 21, 22)?;
    let base = add(&create(&alice)?, &alice, &bob, SharedGroupRole::Member)?;
    let changed = step(
        &step(&base, &alice, GroupStateChange::SetName { name: "current".into() })?,
        &alice,
        GroupStateChange::SetName { name: "newer".into() },
    )?;
    let stale = transfer(&base, &laptop, &bob)?;
    let successor =
        step(&stale, &bob, GroupStateChange::SetName { name: "stale successor".into() })?;
    assert!(
        matches!(
            successor.relation_to(&changed),
            Err(CryptoError::Protocol(ramflux_protocol::ProtocolError::GroupTransferRequiresSync))
        ),
        "stale base must produce a typed sync refusal even after successor writes"
    );
    Ok(())
}

#[test]
fn r6_transfer_acceptance_binds_base_target_and_sixty_second_lease() -> Result<(), CryptoError> {
    let alice = person("alice", "phone", 11, 12)?;
    let bob = person("bob", "phone", 21, 22)?;
    let base = add(&create(&alice)?, &alice, &bob, SharedGroupRole::Member)?;
    let nonce = encode_base64url([44; 32]);
    let acceptance = accept_group_transfer(&bob.branch, &bob.actor, &base, &nonce, 1000)?;
    let change = |acceptance| GroupStateChange::TransferOwnership {
        creator: bob.actor.clone(),
        acceptance: Box::new(acceptance),
    };
    let expired = snapshot::advance_as(
        &alice.root,
        &alice.branch,
        &alice.actor,
        &base,
        snapshot::Apply::clock(
            &alice.actor,
            change(acceptance.clone()),
            1061,
            base.snapshot().epoch,
        )?,
    );
    assert!(matches!(
        expired,
        Err(CryptoError::Protocol(ramflux_protocol::ProtocolError::GroupTransferRequiresSync))
    ));
    let changed = step(&base, &alice, GroupStateChange::SetName { name: "new base".into() })?;
    assert!(
        snapshot::advance_as(
            &alice.root,
            &alice.branch,
            &alice.actor,
            &changed,
            snapshot::Apply::clock(
                &alice.actor,
                change(acceptance.clone()),
                1001,
                changed.snapshot().epoch,
            )?
        )
        .is_err()
    );
    let mut forged = acceptance;
    forged.base_hash = changed.snapshot().state_hash.clone();
    assert!(verify_group_transfer_acceptance(&forged).is_err());
    Ok(())
}
#[test]
fn r6_device_exclusion_survives_a_transferred_sibling_fork() -> Result<(), CryptoError> {
    let alice = person("alice", "phone", 11, 12)?;
    let sibling = person("alice", "laptop", 11, 32)?;
    let bob = person("bob", "phone", 21, 22)?;
    let base = add(
        &add(&create(&alice)?, &alice, &sibling, SharedGroupRole::Member)?,
        &alice,
        &bob,
        SharedGroupRole::Member,
    )?;
    let removed = step(
        &base,
        &alice,
        GroupStateChange::Remove {
            root_commitment: alice.actor.identity.root_commitment.clone(),
            device_id: "laptop".into(),
        },
    )?;
    let stale = transfer(&base, &alice, &bob)?;
    assert!(matches!(
        stale.relation_to(&removed),
        Err(CryptoError::Protocol(ramflux_protocol::ProtocolError::GroupTransferRequiresSync))
    ));
    Ok(())
}

#[test]
fn group_genesis_cannot_squat_reserved_dm_namespace() -> Result<(), CryptoError> {
    let owner = person("owner", "phone", 11, 12)?;
    for conversation in ["dm:", "dm:malformed", "dm:kMnoa9jDpfKsJjopJ4NV7ScM259q2dzi2X3NpgG6bFQ"] {
        assert!(
            create_group_state(
                &owner.root,
                &owner.branch,
                &owner.actor,
                GroupStateCreateInput {
                    group_id: "group",
                    conversation_id: conversation,
                    max_members: 200,
                    new_member_history: "no_history",
                    name: None,
                    now: 1000,
                }
            )
            .is_err(),
            "group squatted {conversation}"
        );
    }
    assert_eq!(create(&owner)?.view().conversation_id, "thread");
    Ok(())
}

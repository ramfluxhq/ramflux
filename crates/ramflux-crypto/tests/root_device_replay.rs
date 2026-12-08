// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Revocation and proof replay cannot cross accounts that reuse a device name.
use ramflux_crypto::*;

#[test]
fn copied_device_names_and_proof_ids_do_not_share_revocation_or_replay_state()
-> Result<(), CryptoError> {
    let alice = create_identity_root("alice", [1; 32]);
    let mallory = create_identity_root("mallory", [2; 32]);
    let alice_branch = create_device_branch("alice", "bob", 1, [3; 32]);
    let mallory_branch = create_device_branch("mallory", "bob", 1, [4; 32]);
    let honest = RootQualifiedDeviceRef::for_owned_device(&alice, &alice_branch)?;
    let attacker = RootQualifiedDeviceRef::for_owned_device(&mallory, &mallory_branch)?;
    let proof = |root: &IdentityRoot, branch: &DeviceBranch, id: &str| {
        let mut proof = authorize_device_branch_v2(
            root,
            branch,
            ramflux_crypto::BranchAuthorization {
                audience: "node",
                capability_scope: vec!["send".into()],
                issued_at: 100,
                expires_at: 1000,
                principal_kind: ramflux_protocol::PrincipalKind::Human,
                agreement_identity_public_key: ramflux_crypto::X25519KeyPair::from_seed([5; 32])
                    .public,
            },
        )?;
        proof.proof_id = id.into();
        proof.signature = sign_canonical_bytes_with_seed(
            &branch_proof_signing_bytes(&proof)?,
            root.signing_key.to_bytes(),
        );
        Ok::<_, CryptoError>(proof)
    };
    let first = proof(&mallory, &mallory_branch, "next-proof")?;
    let genuine = proof(&alice, &alice_branch, "next-proof")?;
    let mut guard = DeviceRevocationReplayGuard::new();
    guard.accept_branch_proof(BranchProofAdmission {
        source: &attacker,
        root_public_key: &mallory.signing_key.verifying_key(),
        proof: &first,
        audience: "node",
        required_capability: "send",
        now: 101,
    })?;
    guard.accept_branch_proof(BranchProofAdmission {
        source: &honest,
        root_public_key: &alice.signing_key.verifying_key(),
        proof: &genuine,
        audience: "node",
        required_capability: "send",
        now: 101,
    })?;
    assert!(matches!(
        guard.accept_branch_proof(BranchProofAdmission {
            source: &honest,
            root_public_key: &alice.signing_key.verifying_key(),
            proof: &genuine,
            audience: "node",
            required_capability: "send",
            now: 101
        }),
        Err(CryptoError::BranchProofReplay)
    ));
    guard.revoke_device(&attacker);
    let next = proof(&alice, &alice_branch, "later-proof")?;
    let mut forged = next.clone();
    forged.signature = ramflux_protocol::encode_base64url([0; 64]);
    assert!(
        guard
            .accept_branch_proof(BranchProofAdmission {
                source: &honest,
                root_public_key: &alice.signing_key.verifying_key(),
                proof: &forged,
                audience: "node",
                required_capability: "send",
                now: 101
            })
            .is_err()
    );
    guard.accept_branch_proof(BranchProofAdmission {
        source: &honest,
        root_public_key: &alice.signing_key.verifying_key(),
        proof: &next,
        audience: "node",
        required_capability: "send",
        now: 101,
    })?;
    assert!(
        guard
            .accept_branch_proof(BranchProofAdmission {
                source: &attacker,
                root_public_key: &alice.signing_key.verifying_key(),
                proof: &next,
                audience: "node",
                required_capability: "send",
                now: 101
            })
            .is_err()
    );
    Ok(())
}

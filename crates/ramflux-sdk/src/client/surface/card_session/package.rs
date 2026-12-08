// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Verify the SDK-bundled ABI 5 library. The release seed stays outside the repository.
//! The ABI 4 development key and release 1:3 are retired. `policy.json` admits only
//! the release 1:4 descriptor
//! `08d7a320300221428e029c1b170faee9b5c38c13007e9065da44d04d11530391`.
use super::super::invalid;
use super::gate::card_err;
use crate::SdkError;
use ramflux_card::{AcceptancePolicy, SignedPackage};

pub(super) fn bundled() -> Result<SignedPackage, SdkError> {
    let bytecode = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/include/card/library.qjb"));
    let descriptor = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/include/card/library.descriptor.json"
    ));
    let signature =
        include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/include/card/library.sig"));
    let public = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/include/card/library.pub"));
    let policy_bytes =
        include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/include/card/policy.json"));
    let signature: [u8; 64] =
        signature.as_slice().try_into().map_err(|_| invalid("card package signature"))?;
    let public: [u8; 32] = public.as_slice().try_into().map_err(|_| invalid("card package key"))?;
    let policy: AcceptancePolicy =
        serde_json::from_slice(policy_bytes).map_err(|_| invalid("card package policy"))?;
    SignedPackage::verify(bytecode, descriptor, &signature, &public, &policy).map_err(card_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    /// The public release 1:3 descriptor, signature and key retired by release 1:4.
    const RETIRED_DESCRIPTOR: &str = "{\"app_id\":\"ramflux.native\",\"bytecode_sha256\":\"b20e57e7d22608925c07c338bf1066fe303f0ee8620d8f9cecc73d920d10b7ad\",\"catalog\":\"urn:ramflux:catalog:rf-card:1.0\",\"catalog_sha256\":\"1c0aad5a05bd59bd14faf0750b3bfb778d06fa10bdbba588ca9c0abb5bb35d1b\",\"engine\":\"rquickjs=0.14.0;rquickjs-core=0.14.0;rquickjs-sys=0.14.0;quickjs-ng=0.16.2;bytecode=le\",\"host_abi\":5,\"package_id\":\"ramflux.card.library\",\"security_epoch\":1,\"version\":3}";
    const RETIRED_SIGNATURE: &str =
        "YdnxD7S3rKeim2e-hPjNhcei0LEYiM0eyAph2BbvJJV77GCVLX0F_X7qI6CM80M-xtEjoPiWCTg-u3cwvkfqDQ";
    const RETIRED_KEY: &str = "93EEHTDjAdzDehN0xHbGDHeIjBqvaDjyXlGhkeTAC5A";

    #[test]
    fn retired_release_1_3_descriptor_is_refused_by_the_bundled_policy() {
        bundled().expect("test: bundled release 1:4 is admitted");
        let decode = |text: &str| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text).expect("test: base64url")
        };
        let signature: [u8; 64] =
            decode(RETIRED_SIGNATURE).try_into().expect("test: 64-byte signature");
        let key: [u8; 32] = decode(RETIRED_KEY).try_into().expect("test: 32-byte key");
        let bytecode =
            include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/include/card/library.qjb"));
        let policy: AcceptancePolicy = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/include/card/policy.json"
        )))
        .expect("test: bundled policy");
        assert!(
            SignedPackage::verify(
                bytecode,
                RETIRED_DESCRIPTOR.as_bytes(),
                &signature,
                &key,
                &policy
            )
            .is_err(),
            "release 1:3 is no longer admitted"
        );
    }
}

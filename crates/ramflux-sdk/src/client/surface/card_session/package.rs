// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! Verify the SDK-bundled ABI 5 library. The release seed stays outside the repository.
//! The ABI 4 development key and releases 1:3 and 1:4 are retired. `policy.json` admits only
//! the release 1:5 descriptor
//! `054c117ce21e1d25fec536b0c1ebc716a550db18d6b5bf400ab7ae11a363c431`.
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

    /// The public release 1:3 descriptor, signature and key retired before release 1:5.
    const RETIRED_1_3_DESCRIPTOR: &str = "{\"app_id\":\"ramflux.native\",\"bytecode_sha256\":\"b20e57e7d22608925c07c338bf1066fe303f0ee8620d8f9cecc73d920d10b7ad\",\"catalog\":\"urn:ramflux:catalog:rf-card:1.0\",\"catalog_sha256\":\"1c0aad5a05bd59bd14faf0750b3bfb778d06fa10bdbba588ca9c0abb5bb35d1b\",\"engine\":\"rquickjs=0.14.0;rquickjs-core=0.14.0;rquickjs-sys=0.14.0;quickjs-ng=0.16.2;bytecode=le\",\"host_abi\":5,\"package_id\":\"ramflux.card.library\",\"security_epoch\":1,\"version\":3}";
    const RETIRED_1_3_SIGNATURE: &str =
        "YdnxD7S3rKeim2e-hPjNhcei0LEYiM0eyAph2BbvJJV77GCVLX0F_X7qI6CM80M-xtEjoPiWCTg-u3cwvkfqDQ";
    const RETIRED_1_3_KEY: &str = "93EEHTDjAdzDehN0xHbGDHeIjBqvaDjyXlGhkeTAC5A";

    /// The public release 1:4 descriptor, signature and key retired by release 1:5.
    const RETIRED_1_4_DESCRIPTOR: &str = "{\"app_id\":\"ramflux.native\",\"bytecode_sha256\":\"b20e57e7d22608925c07c338bf1066fe303f0ee8620d8f9cecc73d920d10b7ad\",\"catalog\":\"urn:ramflux:catalog:rf-card:1.0\",\"catalog_sha256\":\"3aea60db3411681cf9381f19d1e85c5030847d322b0e29b896efe1ea703913a0\",\"engine\":\"rquickjs=0.14.0;rquickjs-core=0.14.0;rquickjs-sys=0.14.0;quickjs-ng=0.16.2;bytecode=le\",\"host_abi\":5,\"package_id\":\"ramflux.card.library\",\"security_epoch\":1,\"version\":4}";
    const RETIRED_1_4_SIGNATURE: &str =
        "aJFO0BaKhuCovT6hbN04fLxWus1fG-F8OjbrUdPRvripzZVv2IGra-i6UUnpzoma7eHxcRxEm_GXJwYXHBLJBw";
    const RETIRED_1_4_KEY: &str = "1kTfylpcnGkUK6HTQAcxjwwiOJglLIs1h1AHeJLy7Q0";

    #[test]
    fn retired_release_1_3_and_1_4_descriptors_are_refused_by_the_bundled_policy() {
        bundled().expect("test: bundled release 1:5 is admitted");
        let decode = |text: &str| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(text).expect("test: base64url")
        };
        let bytecode =
            include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/include/card/library.qjb"));
        let policy: AcceptancePolicy = serde_json::from_slice(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/include/card/policy.json"
        )))
        .expect("test: bundled policy");
        for (label, descriptor, sig_b64, key_b64) in [
            ("1:3", RETIRED_1_3_DESCRIPTOR, RETIRED_1_3_SIGNATURE, RETIRED_1_3_KEY),
            ("1:4", RETIRED_1_4_DESCRIPTOR, RETIRED_1_4_SIGNATURE, RETIRED_1_4_KEY),
        ] {
            let signature: [u8; 64] = decode(sig_b64).try_into().expect("test: 64-byte signature");
            let key: [u8; 32] = decode(key_b64).try_into().expect("test: 32-byte key");
            assert!(
                SignedPackage::verify(bytecode, descriptor.as_bytes(), &signature, &key, &policy)
                    .is_err(),
                "release {label} is no longer admitted"
            );
        }
    }
}

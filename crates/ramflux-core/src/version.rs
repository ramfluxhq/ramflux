// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Sylvode LLC

//! The product version every binary reports: one `SemVer` line shared by all Ramflux repos,
//! plus the git commit the binary was built from.

/// Product `SemVer` from `[workspace.package]`, for example `0.2.0`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// First 12 characters of the build commit, or `unknown` when the source had no git metadata.
pub const GIT_SHA: &str = env!("RAMFLUX_GIT_SHA");

/// Full 40-character build commit, or empty when the build source was not a full commit.
pub const GIT_COMMIT: &str = env!("RAMFLUX_GIT_COMMIT");

/// [`GIT_COMMIT`] when the build carried a full commit id.
#[must_use]
pub fn git_commit() -> Option<&'static str> {
    (!GIT_COMMIT.is_empty()).then_some(GIT_COMMIT)
}

/// `0.2.0 (abcdef123456)`: the form carried in discovery records and probe output.
pub const VERSION_SHA: &str =
    concat!(env!("CARGO_PKG_VERSION"), " (", env!("RAMFLUX_GIT_SHA"), ")");

/// `ramflux 0.2.0 (abcdef123456)`: the form printed by `rf --version` and logged at startup.
pub const BANNER: &str =
    concat!("ramflux ", env!("CARGO_PKG_VERSION"), " (", env!("RAMFLUX_GIT_SHA"), ")");

#[cfg(test)]
#[path = "../build_sha.rs"]
mod build_sha;

#[cfg(test)]
mod tests {
    use super::*;

    const FULL: &str = "0123456789abcdef0123456789abcdef01234567";

    #[test]
    fn banner_is_version_then_twelve_char_sha_or_unknown() {
        assert_eq!(
            BANNER,
            format!("ramflux {VERSION_SHA}"),
            "banner must be 'ramflux ' + VERSION_SHA"
        );
        assert_eq!(
            VERSION_SHA,
            format!("{VERSION} ({GIT_SHA})"),
            "VERSION_SHA must join version and sha"
        );
        assert!(
            GIT_SHA == "unknown"
                || (GIT_SHA.len() == 12 && GIT_SHA.bytes().all(|b| b.is_ascii_hexdigit())),
            "GIT_SHA must be 12 hex characters or 'unknown', got {GIT_SHA}"
        );
        let mut parts = VERSION.split('.');
        for _ in 0..3 {
            assert!(
                parts.next().is_some_and(|p| p.parse::<u32>().is_ok()),
                "VERSION must be numeric X.Y.Z, got {VERSION}"
            );
        }
    }

    #[test]
    fn git_commit_is_empty_or_the_full_form_of_git_sha() {
        match git_commit() {
            None => assert!(GIT_COMMIT.is_empty(), "no full commit means an empty constant"),
            Some(commit) => {
                assert_eq!(commit.len(), 40, "a full commit has 40 characters, got {commit}");
                assert!(
                    commit.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                    "a full commit is lowercase hex, got {commit}"
                );
                assert!(commit.starts_with(GIT_SHA), "GIT_SHA must be the prefix of {commit}");
            }
        }
    }

    #[test]
    fn full_commit_only_for_forty_lowercase_hex_from_the_chosen_source() {
        assert_eq!(build_sha::full_commit(Some(FULL), None), Some(FULL.to_owned()), "override");
        assert_eq!(build_sha::full_commit(None, Some(FULL)), Some(FULL.to_owned()), "git head");
        assert_eq!(
            build_sha::full_commit(Some("  "), Some(FULL)),
            Some(FULL.to_owned()),
            "blank override is unset"
        );
        assert_eq!(
            build_sha::full_commit(Some("abcdef012345"), Some(FULL)),
            None,
            "a short override wins over git and carries no full commit"
        );
        let upper = FULL.to_ascii_uppercase();
        let long = format!("{FULL}0");
        for bad in
            [upper.as_str(), long.as_str(), "unknown", "0123456789abcdef0123456789abcdef0123456"]
        {
            assert_eq!(build_sha::full_commit(None, Some(bad)), None, "not a full commit: {bad}");
        }
        assert_eq!(build_sha::full_commit(None, None), None, "no source");
    }

    #[test]
    fn valid_overrides_are_cut_to_twelve_characters() {
        assert_eq!(
            build_sha::resolve(Some(FULL), None),
            Ok("0123456789ab".to_owned()),
            "a full commit is cut to 12"
        );
        assert_eq!(
            build_sha::resolve(Some("abcdef012345"), Some(FULL)),
            Ok("abcdef012345".to_owned()),
            "override beats git"
        );
    }

    #[test]
    fn malformed_overrides_fail_without_echoing_the_input() {
        for bad in [
            "abc",
            "ABCDEF012345",
            "0123456789ag",
            "secret-token-value",
            "abcdef0123
45",
        ] {
            let error = build_sha::resolve(Some(bad), Some(FULL))
                .expect_err("test: malformed override must be refused");
            assert!(!error.contains(bad), "the refusal must not echo the rejected value");
        }
    }

    #[test]
    fn missing_or_unusable_metadata_falls_back_to_unknown() {
        assert_eq!(
            build_sha::resolve(None, None),
            Ok("unknown".to_owned()),
            "no git and no override"
        );
        assert_eq!(
            build_sha::resolve(Some("  "), None),
            Ok("unknown".to_owned()),
            "blank override is unset"
        );
        assert_eq!(
            build_sha::resolve(None, Some("not-a-commit")),
            Ok("unknown".to_owned()),
            "non-hex git output"
        );
        assert_eq!(
            build_sha::resolve(None, Some(FULL)),
            Ok("0123456789ab".to_owned()),
            "git head is used"
        );
    }
}

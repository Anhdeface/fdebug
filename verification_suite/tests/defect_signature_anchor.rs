#![allow(unused_imports, dead_code)]
#![cfg(target_os = "windows")]

//! # Code Signing Is Not Anchored: a patched binary still verifies
//!
//! ## The gap this closes
//!
//! `defect_cross_view_patch` proves that every integrity reference derives from
//! the launched artifact, so patching the file before launch defeats all of
//! them. The only anchor that is not on the attacker's disk is a **signer
//! identity**: the private key never ships in the binary.
//!
//! Without a signature check, a patched binary is indistinguishable from the
//! original: nothing in the process knows what the original *was*.
//!
//! ## What this file proves
//!
//! Given a configured signer thumbprint, `authenticode` must report:
//! - `Unsigned` for an unsigned binary (the test executable is not signed), and
//! - `SignedByOther` / rejection for a binary signed by a different identity.
//!
//! Before the fix there is no such API at all, so this file does not compile --
//! that is the "fails first" evidence. After the fix it passes.
//!
//! ## Policy (chosen deliberately)
//!
//! Signature enforcement is **opt-in by configured thumbprint**
//! (`SignaturePolicy::require_signer`): a project that has not configured a
//! signer keeps working, while a project that has cannot be patched by an
//! unsigned rebuild. This is why the API returns an enum instead of a bool:
//! the caller decides what "unsigned" means for it.

use verification_suite::protector::authenticode::{self, SignaturePolicy, SignatureVerdict};
use verification_suite::protector::build_identity;

/// The test executable is not Authenticode-signed, so with no policy the
/// verdict must be `Unsigned` rather than an error.
#[test]
fn prop_unsigned_binary_is_reported_as_unsigned() {
    let verdict = authenticode::inspect_current_image(None);
    assert!(
        matches!(verdict, SignatureVerdict::Unsigned),
        "an unsigned binary must be reported as Unsigned, got {verdict:?}"
    );
}

/// With a signer required, an unsigned binary must be rejected: this is the
/// fail-closed half of the policy.
#[test]
fn prop_unsigned_binary_rejected_when_signer_required() {
    let policy = SignaturePolicy::require_signer([0x11; 20]);
    let verdict = authenticode::inspect_current_image(Some(&policy));
    assert!(
        !verdict.is_trusted(Some(&policy)),
        "an unsigned binary must not be trusted when a signer is required, got {verdict:?}"
    );
}

/// A signed-but-different-identity binary must not be trusted either. The test
/// executable is unsigned, so this asserts the same fail-closed property with a
/// thumbprint that cannot match anything.
#[test]
fn prop_wrong_signer_thumbprint_is_not_trusted() {
    let policy = SignaturePolicy::require_signer([0xAB; 20]);
    let verdict = authenticode::inspect_current_image(Some(&policy));
    assert!(
        matches!(
            verdict,
            SignatureVerdict::Unsigned | SignatureVerdict::SignedByOther { .. }
        ) && !verdict.is_trusted(Some(&policy)),
        "a binary whose signer does not match must not be trusted, got {verdict:?}"
    );
}

/// **Option 2: the build-time source digest is pinned and exact.**
///
/// It identifies the source tree, so a mismatch against an externally supplied
/// value is a reliable signal. Note what this does NOT prove: an attacker who
/// patches the binary can patch this constant too -- see the module docs. The
/// check is meaningful only when `expected` comes from off-machine.
#[test]
fn prop_source_digest_is_pinned_and_exact() {
    let actual = build_identity::SOURCE_TREE_DIGEST;
    assert_ne!(actual, (0, 0), "digest must not be degenerate");
    assert!(
        build_identity::matches_expected_source_digest(actual),
        "the digest must match itself"
    );
    assert!(
        !build_identity::matches_expected_source_digest((actual.0 ^ 1, actual.1)),
        "a one-bit change must be detected"
    );
    assert_eq!(build_identity::source_tree_digest_hex().len(), 32);
}

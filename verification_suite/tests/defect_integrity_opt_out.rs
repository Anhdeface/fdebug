#![allow(unused_imports, dead_code)]
#![cfg(target_os = "windows")]

//! # Integrity Binding Cannot Be Switched Off
//!
//! ## The gap
//!
//! `SecretCommitment::with_integrity_bound(false)` used to be a one-line
//! opt-out: `verify_commitment_coupled` fell back to a software-only domain
//! binding, skipped `verify_all_shards_integrity()`, and still returned `Ok`.
//! A developer (or a patcher flipping the flag byte) could therefore disable
//! the entire `.text` patch-resistance layer while every test stayed green --
//! the failure mode is invisible because verification still succeeds.
//!
//! ## What this file proves
//!
//! A commitment with `integrity_bound == false` must be rejected
//! (`IntegrityTampered`), not silently downgraded. Before the fix this test
//! FAILS (verification returns `Ok`); after the fix it PASSES.

use verification_suite::protector::{
    EnvironmentPolicy, Protector, SecretCommitment, VerificationError,
};

/// **A commitment that opts out of integrity binding must not verify.**
#[test]
fn prop_integrity_binding_cannot_be_disabled() {
    let secret = b"FDBG-INTEGRITY-OPT-OUT-MUST-FAIL-01";
    let commitment =
        SecretCommitment::from_secret(secret, *b"no-int-salt-0001", *b"no-int-ctx--0001", 8)
            // The opt-out is requested explicitly.
            .with_integrity_bound(false);
    assert!(!commitment.integrity_bound);

    let protector = Protector::new(0x2026_1122);
    let result = protector.verify_secret(secret, &commitment);

    assert!(
        matches!(result, Err(VerificationError::IntegrityTampered)),
        "opting out of integrity binding must be a hard failure, not a silent \
         downgrade; got {:?}",
        result.map(|_| "Ok(VerifiedCapability)")
    );
}

/// Control: the same commitment with binding enabled verifies, so the test
/// above fails for the right reason (the flag) and not because the secret or
/// environment is wrong.
#[test]
fn prop_integrity_binding_enabled_still_verifies() {
    let secret = b"FDBG-INTEGRITY-OPT-IN-STILL-WORKS";
    let commitment =
        SecretCommitment::from_secret(secret, *b"yes-int-salt-012", *b"yes-int-ctx--012", 8);
    assert!(commitment.integrity_bound);

    let protector = Protector::new(0x2026_1122);
    assert!(
        protector.verify_secret(secret, &commitment).is_ok(),
        "control: a bound commitment must still verify"
    );
}

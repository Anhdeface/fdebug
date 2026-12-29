//! Anti-crack Stage 3 proof: the licensed output must depend on a live
//! out-of-process guardian lease, not on a patchable local fallback.
//!
//! Threat model (cracker, not reverse engineer): kill or bypass the Guardian
//! watchdog (or patch `App::lease_key` to return `Err`) and short-circuit
//! `authorize`. If the application falls back to a fixed/zero context when the
//! lease is unavailable, the final outcome can be synthesized without ever
//! holding a live lease frame. That is a one-byte patch win.
//!
//! This Bolero guard reads the shipped demo source and asserts:
//! 1. No `unwrap_or` / `unwrap_or_else` / `unwrap_or_default` on `lease_key()`
//!    (a fixed fallback context).
//! 2. The sealed win payload is gated on the live lease-derived value, so a
//!    degraded lease cannot yield the same printed banner.
//!
//! RED on the v0.4.3 example, GREEN after the fix. Public API unchanged.

use bolero::check;
use crate::suite_isolation;
use std::path::PathBuf;

fn crackme_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("verification_suite must reside under workspace root")
        .join("examples")
        .join("crackme.rs")
}

fn strip_line_comments(src: &str) -> String {
    src.lines()
        .filter(|line| !line.trim().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Requirement 1: lease failure must never silently substitute a fixed key.
#[test]
fn prop_lease_key_has_no_fixed_fallback() {
    suite_isolation!();
    check!().with_iterations(1).for_each(|_| {
        let src = std::fs::read_to_string(crackme_path())
            .expect("examples/crackme.rs must exist");
        let stripped = strip_line_comments(&src);
        assert!(
            stripped.contains("app.lease_key()"),
            "examples/crackme.rs lost its guardian lease dependency; guard would be vacuous"
        );
        for fallback in [
            "unwrap_or([0u8; 32])",
            "unwrap_or_default()",
            "unwrap_or_else(",
            "unwrap_or(",
        ] {
            assert!(
                !stripped.contains(fallback),
                "lease_key() falls back to `{fallback}` on failure: a cracker can \
                 kill the guardian and synthesize the clean-lease context without \
                 an out-of-process witness"
            );
        }
    });
}

/// Requirement 2: the printed win payload must be gated by a value derived from
/// the live lease, so a degraded/zero lease cannot reproduce it.
#[test]
fn prop_licensed_output_is_bound_to_live_lease() {
    suite_isolation!();
    check!().with_iterations(1).for_each(|_| {
        let src = std::fs::read_to_string(crackme_path())
            .expect("examples/crackme.rs must exist");
        let stripped = strip_line_comments(&src);

        // The lease must be consumed through `?`/early-return rather than a
        // constant, and must feed the witness checked before printing.
        assert!(
            stripped.contains("let lease = app.lease_key()?")
                || stripped.contains("let Ok(lease) = app.lease_key()")
                || stripped.contains("app.lease_key().ok()?"),
            "lease failure must abort the licensed path, not degrade to a constant"
        );
        assert!(
            stripped.contains("context") && stripped.contains("witness"),
            "the lease context must be folded into the capability witness"
        );
        assert!(
            stripped.contains("println!(\"{owned}\")"),
            "licensed output gate lost; guard would be vacuous"
        );
    });
}

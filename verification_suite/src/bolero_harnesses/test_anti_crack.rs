//! Anti-crack structural proof harness (Stage 1: cheap success-label / oracle elimination).
//!
//! This is a Bolero guard over the shipped example demos. Unlike ordinary unit
//! tests it proves a *property* over the source surface that a cracker can
//! patch with a single byte: a public "Access granted"/"Access denied" label,
//! a fallback success message on unseal failure, or a printed capability/key
//! oracle that turns a patched branch into an observable result without ever
//! recovering `VerifiedCapability::capability_key`.
//!
//! The harness is intentionally red against the v0.4.3 baseline and turns
//! green only after the demos remove those cheap win signals while preserving
//! the public crate API.

use bolero::check;
use crate::suite_isolation;
use std::path::{Path, PathBuf};

fn examples_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("verification_suite must reside directly under workspace root")
        .join("examples")
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Strip `//` line comments so that documentation about forbidden strings does
/// not itself trip the guard (mirrors `test_obfuscation_guard`).
fn strip_line_comments(src: &str) -> String {
    src.lines()
        .filter(|line| !line.trim().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Requirement 1: a single patched branch must not yield a human-readable
/// "granted" / "denied" verdict or identical exit code for both outcomes.
#[test]
fn prop_no_cheap_granted_or_denied_label_in_examples() {
    suite_isolation!();
    check!().with_iterations(1).for_each(|_| {
        let dir = examples_dir();
        let mut files = Vec::new();
        collect_rs_files(&dir, &mut files);
        assert!(!files.is_empty(), "no example sources found");

        let forbidden = [
            "Access granted",
            "Access denied",
            "wrong license key",
            "binary was modified",
            "runtime state looks tampered",
            "environment policy rejected",
            "VM path commitment mismatch",
            "banner unavailable",
            "OPERATIONAL ENVIRONMENT SAFE",
            "DATA INTEGRITY COMPROMISED",
        ];

        let mut violations = Vec::new();
        for file in &files {
            let Ok(src) = std::fs::read_to_string(file) else {
                continue;
            };
            let stripped = strip_line_comments(&src);
            for needle in forbidden {
                if stripped.contains(needle) {
                    violations.push(format!("{}: {needle}", file.display()));
                }
            }
        }
        assert!(
            violations.is_empty(),
            "cheap success/failure labels let a cracker flip one branch instead of \
             recovering the capability key:\n  {}",
            violations.join("\n  ")
        );
    });
}

/// Requirement 2: the public demo must not print derived key material or a
/// computed witness that can be used as a static win oracle.
#[test]
fn prop_no_capability_or_key_oracle_printed_in_examples() {
    suite_isolation!();
    check!().with_iterations(1).for_each(|_| {
        let dir = examples_dir();
        let mut files = Vec::new();
        collect_rs_files(&dir, &mut files);

        let forbidden = [
            "Session key:",
            "Session material:",
            "Protection level:",
            "capability_key",
            "derive_subkey",
            "session_key",
        ];

        let mut violations = Vec::new();
        for file in &files {
            let Ok(src) = std::fs::read_to_string(file) else {
                continue;
            };
            let stripped = strip_line_comments(&src);
            for needle in forbidden {
                if stripped.contains(needle) {
                    violations.push(format!("{}: {needle}", file.display()));
                }
            }
        }
        assert!(
            violations.is_empty(),
            "printing derived secret material or capability state gives a cracker \
             a static oracle for a patched verification branch:\n  {}",
            violations.join("\n  ")
        );
    });
}

/// Requirement 3: unseal failure on a patched branch must not silently fall
/// back to a success message. The `unwrap_or_else(|_| ...)` around
/// `unseal_static` in `examples/crackme.rs` is exactly such a fallback.
#[test]
fn prop_no_success_fallback_after_unseal_failure() {
    suite_isolation!();
    check!().with_iterations(1).for_each(|_| {
        let dir = examples_dir();
        let mut files = Vec::new();
        collect_rs_files(&dir, &mut files);

        let mut violations = Vec::new();
        for file in &files {
            let Ok(src) = std::fs::read_to_string(file) else {
                continue;
            };
            let stripped = strip_line_comments(&src);
            if stripped.contains("unwrap_or_else(|_|")
                && stripped.contains("unseal_static")
            {
                violations.push(file.display().to_string());
            }
        }
        assert!(
            violations.is_empty(),
            "unseal failure must not fall back to a success path: {}",
            violations.join(", ")
        );
    });
}

/// Requirement 4: success and failure must be distinguishable only by the
/// sealed payload itself (capability-gated output), not by a bare match arm
/// that returns an exit code immediately after `authorize`.
#[test]
fn prop_authorize_result_must_gate_sealed_payload_only() {
    suite_isolation!();
    check!().with_iterations(1).for_each(|_| {
        let crackme = examples_dir().join("crackme.rs");
        let src = std::fs::read_to_string(&crackme)
            .expect("examples/crackme.rs must exist");
        let stripped = strip_line_comments(&src);

        assert!(
            stripped.contains("app.authorize("),
            "examples/crackme.rs lost its authorize call; guard would be vacuous"
        );
        assert!(
            stripped.contains("unseal_static("),
            "examples/crackme.rs lost its sealed-payload check; guard would be vacuous"
        );
        assert!(
            !stripped.contains("match result {"),
            "matching directly on the authorize Result creates a one-byte branch \
             patch target; gate on the unsealed payload instead"
        );
    });
}

/// Requirement 5: no success/failure verdict label printed from an unseal
/// branch. A cracker who flips the `if let Ok(...)` arms only needs to relabel
/// stdout to claim success; only the authenticated payload itself should be
/// emitted on the success path.
#[test]
fn prop_unseal_branch_must_not_print_verdict_label() {
    suite_isolation!();
    check!().with_iterations(1).for_each(|_| {
        let dir = examples_dir();
        let mut files = Vec::new();
        collect_rs_files(&dir, &mut files);

        let forbidden = [
            "[+] Authenticated runtime payload unsealed:",
            "[!] Runtime unseal failed:",
            "[+] Licensed payload:",
        ];
        let mut violations = Vec::new();
        for file in &files {
            let Ok(src) = std::fs::read_to_string(file) else {
                continue;
            };
            let stripped = strip_line_comments(&src);
            for needle in forbidden {
                if stripped.contains(needle) {
                    violations.push(format!("{}: {needle}", file.display()));
                }
            }
        }
        assert!(
            violations.is_empty(),
            "printed unseal verdict labels let a cracker flip one branch for a \
             canned win signal:\n  {}",
            violations.join("\n  ")
        );
    });
}

/// Requirement 6: examples must fail closed on verification/unseal failure
/// rather than silently falling through to normal output, and must not expose
/// a `match ... { Ok / Err }` verdict branch around unsealing.
#[test]
fn prop_examples_fail_closed_on_unseal_failure() {
    suite_isolation!();
    check!().with_iterations(1).for_each(|_| {
        let basic = examples_dir().join("basic_protection.rs");
        let src = std::fs::read_to_string(&basic)
            .expect("examples/basic_protection.rs must exist");
        let stripped = strip_line_comments(&src);
        assert!(
            stripped.contains("verify_secret(") && stripped.contains("unseal_authenticated("),
            "examples/basic_protection.rs lost its verification path; guard would be vacuous"
        );
        assert!(
            !stripped.contains("if let Ok(capability)")
                && !stripped.contains("match protector.unseal_authenticated"),
            "silent `if let Ok` / `match Ok/Err` fallthrough on unseal failure \
             gives a cracker a no-output patch target instead of failing closed"
        );
    });
}

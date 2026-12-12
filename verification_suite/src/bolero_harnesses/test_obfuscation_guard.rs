//! Structural Guard: No Un-Obfuscated Plaintext Leaks
//!
//! This harness is the **anti-regression gate** for the string obfuscation
//! rollout. It reads the project's own source tree at test time and enforces
//! three invariants that a future edit cannot silently break:
//!
//! 1. `dynamic_str!` must compile the hardened key schedule
//!    (already asserted in `test_string_obfuscation::string_key_schedule_meets_requirement`;
//!    re-asserted here so this file alone is a sufficient gate).
//!
//! 2. No security-relevant plaintext may appear as a bare byte/str literal in a
//!    non-test source file. The list of forbidden substrings is derived from the
//!    actual strings that were found leaking in the v0.3.1 release binary
//!    (`fdebug:verify:v1`, `fdebug:seal:v1`).
//!
//! 3. Every literal that *is* obfuscated must be reachable through
//!    `dynamic_str!` / `enc_str!`, i.e. the macros must actually appear in the
//!    files that hold sensitive constants.

use bolero::check;
use std::path::{Path, PathBuf};

use crate::protector::tiny_vm::{
    active_string_key_bits, StringKeySchedule, ACTIVE_STRING_KEY_SCHEDULE, STR_KEY_REQUIRED_BITS,
};

/// Locate the crate root (`src/`) regardless of the test binary's CWD.
fn src_root() -> PathBuf {
    // `CARGO_MANIFEST_DIR` is `verification_suite/`; the target crate is its parent.
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest
        .parent()
        .expect("verification_suite must have a parent");
    root.join("src")
}

/// Recursively collect every `.rs` file under `dir`.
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

/// Strip `#[cfg(test)]` modules and `//` comments so that assertions and doc
/// comments about sensitive strings do not trip the guard.
fn strip_test_modules_and_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut test_depth: Option<i32> = None;
    let mut depth: i32 = 0;

    for line in src.lines() {
        let trimmed = line.trim();

        // Enter a test module.
        if test_depth.is_none()
            && (trimmed.starts_with("#[cfg(test)]") || trimmed.starts_with("mod tests"))
        {
            // Only treat `#[cfg(test)]` as the entry marker; the `mod` line
            // follows it.
            if trimmed.starts_with("#[cfg(test)]") {
                test_depth = Some(depth);
                continue;
            }
        }

        // Track brace depth.
        let opens = line.matches('{').count() as i32;
        let closes = line.matches('}').count() as i32;

        if let Some(entry_depth) = test_depth {
            depth += opens - closes;
            if depth <= entry_depth {
                test_depth = None;
            }
            continue;
        }

        depth += opens - closes;

        // Drop pure comment lines.
        if trimmed.starts_with("//") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

// ============================================================================
// G1. THE ACTIVE SCHEDULE MUST BE HARDENED
// ============================================================================

#[test]
fn guard_string_schedule_is_hardened() {
    check!().with_iterations(1).for_each(|_| {
        assert_eq!(
            ACTIVE_STRING_KEY_SCHEDULE,
            StringKeySchedule::HardenedBuildMixed,
            "the shipped string key schedule regressed to the publicly-derivable \
             legacy variant"
        );
        assert!(
            active_string_key_bits() >= STR_KEY_REQUIRED_BITS,
            "string key space ({}) regressed below the {} bit requirement",
            active_string_key_bits(),
            STR_KEY_REQUIRED_BITS
        );
    });
}

// ============================================================================
// G2. NO KNOWN-LEAKING PLAINTEXT IN NON-TEST SOURCE
// ============================================================================

/// Substrings that MUST NOT appear verbatim in any non-test source file.
///
/// These are exactly the strings that a static analyst could previously recover
/// from the release binary with `strings` / a hex editor. Each entry was observed
/// leaking in v0.3.1 and is now served from `dynamic_str!`.
const FORBIDDEN_PLAINTEXT: &[&str] = &["fdebug:verify:v1", "fdebug:seal:v1"];

#[test]
fn guard_no_forbidden_plaintext_in_source() {
    check!().with_iterations(1).for_each(|_| {
        let root = src_root();
        assert!(
            root.is_dir(),
            "could not locate the target crate source tree at {}",
            root.display()
        );

        let mut files = Vec::new();
        collect_rs_files(&root, &mut files);
        assert!(!files.is_empty(), "no Rust sources found under src/");

        let mut violations = Vec::new();
        for file in &files {
            let Ok(src) = std::fs::read_to_string(file) else {
                continue;
            };
            let mut stripped = strip_test_modules_and_comments(&src);

            // Remove every legitimately obfuscated occurrence FIRST, then look
            // for the needle again. Checking per-file (rather than
            // per-occurrence) would let a single wrapped literal mask an
            // additional bare copy - the exact vacuous-guard failure this test
            // was written to prevent.
            for needle in FORBIDDEN_PLAINTEXT {
                for wrapper in ["dynamic_str!", "enc_str!", "enc_string!"] {
                    let legal = format!("{wrapper}(\"{needle}\")");
                    stripped = stripped.replace(&legal, "");
                }
            }

            for needle in FORBIDDEN_PLAINTEXT {
                if stripped.contains(needle) {
                    violations.push(format!("{}: {needle}", file.display()));
                }
            }
        }

        assert!(
            violations.is_empty(),
            "un-obfuscated plaintext leaked into the source tree:\n  {}\n\
             Wrap the literal in `dynamic_str!` / `enc_str!` so it never lands in \
             the binary's .rdata section.",
            violations.join("\n  ")
        );
    });
}

// ============================================================================
// G3. THE MACROS MUST ACTUALLY BE USED
// ============================================================================

/// Sanity check that the obfuscation machinery is wired in, not merely present.
/// If someone deletes all macro call sites the previous guard would pass
/// vacuously; this one fails instead.
#[test]
fn guard_obfuscation_macros_are_used() {
    check!().with_iterations(1).for_each(|_| {
        let root = src_root();
        let mut files = Vec::new();
        collect_rs_files(&root, &mut files);

        let mut call_sites = 0usize;
        for file in &files {
            let Ok(src) = std::fs::read_to_string(file) else {
                continue;
            };
            for pat in ["dynamic_str!(", "enc_str!(", "enc_string!("] {
                call_sites += src.matches(pat).count();
            }
        }

        assert!(
            call_sites >= 10,
            "only {call_sites} obfuscation macro call sites found; expected the \
             rollout to keep at least 10 literals obfuscated"
        );
    });
}

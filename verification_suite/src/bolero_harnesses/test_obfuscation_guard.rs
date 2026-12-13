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
    active_string_key_bits, hardened_string_key, string_keystream_byte, StringKeySchedule,
    ACTIVE_STRING_KEY_SCHEDULE, STR_KEY_REQUIRED_BITS,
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

// ============================================================================
// G4. THE BUILD SECRET MUST COME FROM A REAL ENTROPY SOURCE
// ============================================================================

/// Widening the key type to 128 bits is worthless if the entropy injected at
/// build time does not have 128 bits of unpredictability. A timestamp-based
/// seed is guessable: an attacker who knows roughly when the release was built
/// can brute-force a window of nanoseconds, so the effective key space would be
/// far below the nominal width.
///
/// This guard reads `build.rs` and requires the OS CSPRNG path to be present and
/// wired to the emitted `dynamic_seed128.rs`, so a future refactor cannot quietly
/// revert to a clock-only seed while `active_string_key_bits()` still reports 128.
#[test]
fn guard_build_secret_uses_os_csprng() {
    check!().with_iterations(1).for_each(|_| {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("verification_suite must live inside the crate root");
        let build_rs =
            std::fs::read_to_string(root.join("build.rs")).expect("build.rs must be readable");

        // 1. The 128-bit artifact must be emitted.
        assert!(
            build_rs.contains("dynamic_seed128.rs"),
            "build.rs no longer emits the 128-bit build secret"
        );

        // 2. An OS CSPRNG must be consulted, not just the clock.
        let has_os_entropy = build_rs.contains("RtlGenRandom")
            && build_rs.contains("SystemFunction036")
            && build_rs.contains("/dev/urandom");
        assert!(
            has_os_entropy,
            "build.rs must source the build secret from the OS CSPRNG \
             (RtlGenRandom/SystemFunction036 on Windows, /dev/urandom on unix); \
             a timestamp-only seed makes the 128-bit claim cosmetic"
        );

        // 3. The secret must be assembled at full width. A `u32`/`u64` return
        //    type here would silently cap the entropy below the advertised bits.
        assert!(
            build_rs.contains("fn generate_build_secret_u128() -> u128"),
            "build.rs must generate the build secret as a u128"
        );
        assert!(
            !build_rs.contains("fn generate_build_secret_u64"),
            "build.rs regressed to a 64-bit build secret"
        );
    });
}

/// The crate must consume the full 128 bits, not just the low half. If
/// `BUILD_TIME_SECRET_U128` were truncated anywhere, the schedule would collapse
/// back to 64 bits even though `active_string_key_bits()` still says 128.
#[test]
fn guard_build_secret_is_consumed_at_full_width() {
    check!().with_iterations(1).for_each(|_| {
        assert_eq!(
            active_string_key_bits(),
            128,
            "the active string key schedule must expose exactly 128 bits"
        );

        // Exercise the real consumer: two secrets that differ ONLY in the high
        // 64 bits must produce different keys and different keystreams.
        let low = 0x0123_4567_89AB_CDEFu128;
        let a = hardened_string_key(low, 0x1111_2222, 0x3333_4444);
        let b = hardened_string_key(
            low | (0xFFFF_FFFF_FFFF_FFFFu128 << 64),
            0x1111_2222,
            0x3333_4444,
        );
        assert_ne!(
            a, b,
            "the high 64 bits of the build secret do not affect the key - the \
             schedule has silently collapsed to 64 bits"
        );

        let ks_a: Vec<u8> = (0..32).map(|p| string_keystream_byte(a, p)).collect();
        let ks_b: Vec<u8> = (0..32).map(|p| string_keystream_byte(b, p)).collect();
        assert_ne!(
            ks_a, ks_b,
            "high-half build secret bits never reach the keystream"
        );
    });
}

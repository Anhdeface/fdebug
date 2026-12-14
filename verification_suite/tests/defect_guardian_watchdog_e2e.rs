#![allow(unused_imports, dead_code)]
#![cfg(target_os = "windows")]

//! # Guardian watchdog end-to-end plumbing
//!
//! ## The gap the unit proofs leave
//!
//! `defect_guardian_lease.rs` proves the *lease protocol* in isolation: given
//! bytes, the validator rejects stale/forged/torn/replayed frames. It says
//! nothing about whether the real plumbing ever produces those bytes -- whether
//! handles actually cross the process boundary, whether the key really travels
//! over the pipe, and whether a guardian that dies is noticed.
//!
//! ## What this file proves
//!
//! Against a real spawned guardian process:
//!
//! 1. `spawn_with_exe` succeeds and the guardian publishes a lease the parent
//!    can decode with the key it never wrote to shared memory.
//! 2. The lease is fresh and quiet while the guardian runs.
//! 3. Once the guardian is killed, `check()` reports failure instead of
//!    continuing to return the last frame -- the dead-man switch.
//!
//! ## What it does NOT prove
//!
//! That an attacker with admin rights cannot kill the guardian. They can.
//! This is a cost-raiser, and these tests pin the *detection*, not immunity.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use verification_suite::protector::watchdog::{GuardianLink, LeaseError};

/// Locates the helper binary by walking up from the test executable.
///
/// Cargo may place the test binary under `target/debug/build/<pkg>/<hash>/out`,
/// so the depth is not fixed; search ancestors for `target/debug`.
fn helper() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let mut dir = exe.parent()?;
    loop {
        let candidate = dir.join("guardian_helper.exe");
        if candidate.exists() {
            return Some(candidate);
        }
        let deps = dir.join("deps").join("guardian_helper.exe");
        if deps.exists() {
            return Some(deps);
        }
        dir = dir.parent()?;
    }
}

/// **A real guardian publishes a lease the parent can authenticate.**
#[test]
fn prop_real_guardian_publishes_authentic_lease() {
    let Some(helper) = helper() else {
        eprintln!("guardian_helper not built; skipping");
        return;
    };
    let Some(mut link) = GuardianLink::spawn_with_exe(&helper) else {
        panic!("guardian spawn failed");
    };

    // The guardian needs a moment to read the key and publish.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut status = None;
    while Instant::now() < deadline {
        match link.check() {
            Ok(s) => {
                status = Some(s);
                break;
            }
            Err(LeaseError::Empty) | Err(LeaseError::Stale) => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => panic!("unexpected lease error: {e:?}"),
        }
    }
    let status = status.expect("guardian never published a lease");
    assert!(status.quiet, "a clean guardian must report no anomaly");
    assert!(link.guardian_alive());
}

/// **Killing the guardian flips the parent to a failure state.**
#[test]
fn prop_dead_guardian_is_detected() {
    let Some(helper) = helper() else {
        eprintln!("guardian_helper not built; skipping");
        return;
    };
    let Some(mut link) = GuardianLink::spawn_with_exe(&helper) else {
        panic!("guardian spawn failed");
    };

    // Wait for the first lease.
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if link.check().is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(link.check().is_ok(), "guardian never came up");

    link.terminate_guardian();

    // Either the process-exit check or the staleness check must fire; both are
    // acceptable, silently returning the last frame is not.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut failed = false;
    while Instant::now() < deadline {
        if link.check().is_err() {
            failed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(failed, "dead guardian was never detected");
}

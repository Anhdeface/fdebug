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

/// **Guarded mode: the guardian owns the debug port and blocks attach.**
///
/// This runs against a dedicated victim process rather than the test runner:
/// in Guarded mode the guardian sets kill-on-exit, so a guardian dying would
/// take its target with it. Attaching the test runner to itself would make a
/// hung test indistinguishable from a killed one.
#[test]
fn prop_guarded_mode_blocks_attach() {
    let Some(helper) = helper() else {
        eprintln!("guardian_helper not built; skipping");
        return;
    };
    let mut victim = std::process::Command::new(&helper)
        .arg("victim")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn victim");

    // The victim prints its pid once its guardian is up.
    let pid = {
        use std::io::{BufRead, BufReader};
        let out = victim.stdout.take().expect("victim stdout");
        let mut line = String::new();
        BufReader::new(out)
            .read_line(&mut line)
            .expect("read victim line");
        line.trim()
            .strip_prefix("VICTIM ready pid=")
            .and_then(|p| p.parse::<u32>().ok())
            .unwrap_or_else(|| panic!("unexpected victim output: {line:?}"))
    };

    // A third party must not be able to attach while the guardian holds the
    // debug port.
    let attacker = std::process::Command::new(&helper)
        .env("FDBG_ATTACK_PID", pid.to_string())
        .arg("attack")
        .output()
        .expect("spawn attacker");
    let out = String::from_utf8_lossy(&attacker.stdout).to_string();
    assert!(
        out.contains("ATTACK ok=false"),
        "attacker attached despite guarded mode: {out}"
    );

    let _ = victim.kill();
    let _ = victim.wait();
}

/// **The working key depends on a live guardian, and so does the process.**
///
/// The victim reports its key while guarded; once its guardian is killed, the
/// kernel terminates the victim (kill-on-exit), so there is no "after" state in
/// which the process keeps running with a dead watchdog. That termination is
/// the real dependency -- stronger than any in-process check.
#[test]
fn prop_working_key_depends_on_guardian() {
    let Some(helper) = helper() else {
        eprintln!("guardian_helper not built; skipping");
        return;
    };
    let output = std::process::Command::new(&helper)
        .arg("victim-key")
        .output()
        .expect("run victim-key");
    let out = String::from_utf8_lossy(&output.stdout).to_string();
    assert!(
        out.contains("KEY guarded=ok"),
        "victim should hold a real key while guarded: {out}"
    );
    // Kill-on-exit: the victim must not survive its guardian.
    assert!(
        !output.status.success(),
        "victim survived its guardian: status={:?} out={out}",
        output.status
    );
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

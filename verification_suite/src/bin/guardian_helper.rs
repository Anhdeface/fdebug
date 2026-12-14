//! Guardian helper binary for the verification suite.
//!
//! It exists so the e2e proof can exercise the *real* watchdog plumbing
//! (inherited handles, one-time key pipe, lease publication, guarded attach)
//! against a throwaway executable rather than the production entry point.
//!
//! Behaviour is driven by arguments and the environment the parent sets:
//! - `FDBG_GUARDIAN_ROLE` present  -> act as a guardian.
//! - `FDBG_GUARDIAN_HALT_AFTER_MS` -> keep the process alive but stop
//!   publishing the lease after that delay, which models a frozen guardian.
//! - `attack` with `FDBG_ATTACK_PID` -> try to debug-attach to that pid and
//!   report the outcome, modelling a third-party debugger.

fn main() {
    if std::env::args().any(|a| a == "attack") {
        attack();
        return;
    }
    if std::env::args().any(|a| a == "victim") {
        victim(false);
        return;
    }
    if std::env::args().any(|a| a == "victim-key") {
        victim(true);
        return;
    }

    let halt_after: Option<u64> = std::env::var("FDBG_GUARDIAN_HALT_AFTER_MS")
        .ok()
        .and_then(|v| v.parse().ok());

    match halt_after {
        // A guardian that stops publishing but stays alive: the parent must
        // detect it through staleness alone, not through process exit.
        Some(ms) => {
            fuckDebug::protector::watchdog::run_guardian_if_requested();
            std::thread::sleep(std::time::Duration::from_millis(ms));
            std::thread::sleep(std::time::Duration::from_secs(30));
        }
        None => {
            fuckDebug::protector::watchdog::run_guardian_if_requested();
        }
    }
}

/// A process that starts its own guardian, then reports what it observes.
///
/// `report_key` additionally prints the working key before and after the
/// guardian is killed, which is what proves the key is bound to a live lease
/// rather than to a stored constant.
#[cfg(target_os = "windows")]
fn victim(report_key: bool) {
    use fuckDebug::protector::watchdog::GuardianLink;
    use std::io::Write;

    // The e2e test drives Guarded mode through the library entry point.
    let Some(mut link): Option<GuardianLink> = GuardianLink::spawn_guarded() else {
        println!("VICTIM no-guardian");
        return;
    };

    // Wait for the first lease before announcing readiness.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        let r = link.check();
        if r.is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }

    if report_key {
        let before = link.working_key();
        println!("KEY guarded={}", if before.is_ok() { "ok" } else { "err" });
        link.terminate_guardian();
        // Give the validator a moment to observe the dead guardian.
        std::thread::sleep(std::time::Duration::from_millis(200));
        let after = link.working_key();
        println!(
            "KEY after_kill={}",
            if after.is_ok() { "ok" } else { "err" }
        );
        std::io::stdout().flush().ok();
        return;
    }

    println!("VICTIM ready pid={}", std::process::id());
    std::io::stdout().flush().ok();
    // Stay alive so the attacker has a target to try.
    std::thread::sleep(std::time::Duration::from_secs(10));
}

#[cfg(not(target_os = "windows"))]
fn victim(_report_key: bool) {
    println!("VICTIM unsupported");
}

/// Attempts `DebugActiveProcess` against `FDBG_ATTACK_PID` and prints the
/// result. Success means the target was attachable.#[cfg(target_os = "windows")]
fn attack() {
    use windows::Win32::System::Diagnostics::Debug::DebugActiveProcess;

    let pid: u32 = std::env::var("FDBG_ATTACK_PID")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(0);
    // SAFETY: attaching to a pid supplied by the test harness.
    let r = unsafe { DebugActiveProcess(pid) };
    println!("ATTACK ok={} pid={pid}", r.is_ok());
}

#[cfg(not(target_os = "windows"))]
fn attack() {
    println!("ATTACK ok=false unsupported");
}

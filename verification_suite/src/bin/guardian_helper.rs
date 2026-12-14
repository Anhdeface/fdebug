//! Guardian helper binary for the verification suite.
//!
//! It exists so the e2e proof can exercise the *real* watchdog plumbing
//! (inherited handles, one-time key pipe, lease publication) against a
//! throwaway executable rather than the production entry point.
//!
//! Behaviour is driven by the environment the parent sets:
//! - `FDBG_GUARDIAN_ROLE` present  -> act as a guardian.
//! - `FDBG_GUARDIAN_HALT_AFTER_MS` -> keep the process alive but stop
//!   publishing the lease after that delay, which models a frozen guardian.

fn main() {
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

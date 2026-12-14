#![allow(unused_imports, dead_code)]
#![cfg(target_os = "windows")]

//! # The default API cannot overstate the protection it has
//!
//! ## The risk this addresses
//!
//! A protection library fails most expensively when it *silently* does
//! nothing. If `guard()` always claimed `Guarded`, a developer would never
//! learn that the guardian failed to attach, and a test suite would never
//! notice that the enforcement was absent.
//!
//! ## What these tests pin
//!
//! - `GuardianSession::attach()` never panics and always reports a level.
//! - Under a test/CI environment (which is where these run) it reports
//!   `Unwitnessed`, and says so by returning `Err` from `check()` rather than
//!   a fabricated clean status.
//! - The working key is still usable when unwitnessed, so applications and
//!   tests keep working -- but it is *not* presented as a leased key.
//! - Two independent sessions never share a key.

use verification_suite::protector::watchdog::{GuardianSession, ProtectionLevel};

/// **The session always reports a truthful level.**
#[test]
fn prop_session_reports_truthful_level() {
    let session = GuardianSession::attach();
    // In a test harness there is no guardian to attach.
    assert_eq!(session.level(), ProtectionLevel::Unwitnessed);
}

/// **An unwitnessed session never fabricates a clean lease.**
#[test]
fn prop_unwitnessed_check_is_not_ok() {
    let mut session = GuardianSession::attach();
    assert!(
        session.check().is_err(),
        "an unwitnessed session must not report a clean lease"
    );
}

/// **The key stays usable when unwitnessed, without pretending to be leased.**
#[test]
fn prop_unwitnessed_key_is_usable() {
    let mut session = GuardianSession::attach();
    let key = session.working_key();
    let key = key.expect("unwitnessed sessions fall back to a local key");
    assert_ne!(key, [0u8; 32]);
}

/// **Two sessions never share a working key.**
#[test]
fn prop_sessions_do_not_share_keys() {
    let mut a = GuardianSession::attach();
    let mut b = GuardianSession::attach();
    let ka = a.working_key().unwrap_or([0; 32]);
    let kb = b.working_key().unwrap_or([0; 32]);
    assert_ne!(ka, kb, "independent sessions must not share a key");
}

/// **`protected_main` runs the body exactly once and hands it a session.**
#[test]
fn prop_protected_main_runs_body() {
    let seed = verification_suite::protector::get_dynamic_seed();
    let protector = verification_suite::protector::Protector::new(seed);
    let mut calls = 0;
    let level = protector.protected_main(|session| {
        calls += 1;
        session.level()
    });
    assert_eq!(calls, 1);
    assert_eq!(level, ProtectionLevel::Unwitnessed);
}

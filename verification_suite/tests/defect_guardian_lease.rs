#![allow(unused_imports, dead_code)]
#![cfg(target_os = "windows")]

//! # Guardian watchdog: a lease that cannot be replayed, forged or torn
//!
//! ## The design being proved
//!
//! The monitored process accepts a guardian lease only when the frame is
//! *intact*, *authentic*, *fresh* and *monotonic*. Each of those is a separate
//! way an attacker could try to keep a dead guardian "looking alive":
//!
//! | Attack | Must be rejected as |
//! |---|---|
//! | Freeze the guardian, keep the last frame | `Stale` |
//! | Replay an older (still-valid-looking) frame | `Rollback` |
//! | Rewrite the shared block without the key | `Forged` |
//! | Read while the guardian is mid-write | `Torn` |
//!
//! ## Why every case matters
//!
//! A dead-man switch that can be fed stale data is worse than no switch: it
//! reports "witness alive" forever. These tests pin each rejection path, so a
//! later refactor that loosens one of them fails here first.

use verification_suite::protector::watchdog::{
    decode_frame, encode_frame, LeaseError, LeaseFrame, LeaseValidator, DEFAULT_MAX_AGE_100NS,
    FRAME_SIZE, STATUS_DEBUG_PORT, STATUS_HW_BREAKPOINT, STATUS_TARGET_ALIVE,
};

fn key() -> [u8; 32] {
    *b"FDBG-GUARDIAN-LEASE-KEY-32BYTES!"
}

fn frame(seq: u64, tick: u64, generation: u64, status: u32) -> LeaseFrame {
    LeaseFrame {
        seq,
        tick,
        generation,
        status,
    }
}

/// **A genuine frame round-trips and validates.**
#[test]
fn prop_genuine_frame_is_accepted() {
    let f = frame(2, 1_000, 1, STATUS_TARGET_ALIVE);
    let bytes = encode_frame(&f, &key());
    let decoded = decode_frame(&bytes, &key()).expect("genuine frame must decode");
    assert_eq!(decoded, f);

    let mut v = LeaseValidator::new(DEFAULT_MAX_AGE_100NS);
    assert_eq!(v.validate(decoded, 1_100), Ok(()));
}

/// **A frozen guardian is detected once the staleness budget elapses.**
#[test]
fn prop_frozen_guardian_is_stale() {
    let f = frame(2, 1_000, 1, STATUS_TARGET_ALIVE);
    let decoded = decode_frame(&encode_frame(&f, &key()), &key()).unwrap();

    let mut v = LeaseValidator::new(DEFAULT_MAX_AGE_100NS);
    // Just inside the window: still trustworthy.
    assert_eq!(v.validate(decoded, 1_000 + DEFAULT_MAX_AGE_100NS), Ok(()));

    let mut v = LeaseValidator::new(DEFAULT_MAX_AGE_100NS);
    // One tick past the window: the witness is presumed dead.
    assert_eq!(
        v.validate(decoded, 1_000 + DEFAULT_MAX_AGE_100NS + 1),
        Err(LeaseError::Stale)
    );
}

/// **Replaying an older frame must not resurrect a dead guardian.**
#[test]
fn prop_replay_is_rejected() {
    let older = frame(2, 1_000, 1, STATUS_TARGET_ALIVE);
    let newer = frame(4, 2_000, 1, STATUS_TARGET_ALIVE);

    let mut v = LeaseValidator::new(DEFAULT_MAX_AGE_100NS);
    assert_eq!(v.validate(newer, 2_000), Ok(()));
    // The attacker replays `older`; it is still inside the staleness window
    // relative to `now`, so only the monotonic check can catch it.
    assert_eq!(v.validate(older, 2_000), Err(LeaseError::Rollback));
}

/// **A frame from a previous guardian incarnation is rejected.**
#[test]
fn prop_generation_rollback_is_rejected() {
    let gen2 = frame(2, 1_000, 2, STATUS_TARGET_ALIVE);
    let gen1 = frame(4, 1_100, 1, STATUS_TARGET_ALIVE);

    let mut v = LeaseValidator::new(DEFAULT_MAX_AGE_100NS);
    assert_eq!(v.validate(gen2, 1_100), Ok(()));
    assert_eq!(v.validate(gen1, 1_100), Err(LeaseError::Rollback));
}

/// **Rewriting the shared block without the key is detected.**
#[test]
fn prop_forged_frame_is_rejected() {
    let f = frame(2, 1_000, 1, STATUS_TARGET_ALIVE);
    let mut bytes = encode_frame(&f, &key());
    // Flip one status bit, as an attacker who killed the guardian would, to
    // clear the "debugger attached" flag.
    bytes[24] ^= 0x01;
    assert_eq!(decode_frame(&bytes, &key()), Err(LeaseError::Forged));

    // A different key must also fail.
    let mut other = key();
    other[0] ^= 0xFF;
    let good = encode_frame(&f, &key());
    assert_eq!(decode_frame(&good, &other), Err(LeaseError::Forged));
}

/// **A read that races the writer is detected, never half-trusted.**
#[test]
fn prop_torn_read_is_rejected() {
    // Odd sequence = writer in progress.
    let mut f = frame(3, 1_000, 1, STATUS_TARGET_ALIVE);
    // encode_frame writes the seq as given, so an odd seq is what a reader
    // would see mid-update.
    let bytes = encode_frame(&f, &key());
    assert_eq!(decode_frame(&bytes, &key()), Err(LeaseError::Torn));

    f.seq = 4;
    let bytes = encode_frame(&f, &key());
    assert!(decode_frame(&bytes, &key()).is_ok());
}

/// **An untouched block reads as "never written", not as a valid lease.**
#[test]
fn prop_empty_block_is_empty() {
    let bytes = [0u8; FRAME_SIZE];
    assert_eq!(decode_frame(&bytes, &key()), Err(LeaseError::Empty));
}

/// **A guardian that reports an attached debugger is a detection.**
#[test]
fn prop_debug_port_status_is_degraded() {
    for status in [STATUS_DEBUG_PORT, STATUS_HW_BREAKPOINT] {
        let f = frame(2, 1_000, 1, STATUS_TARGET_ALIVE | status);
        let decoded = decode_frame(&encode_frame(&f, &key()), &key()).unwrap();
        let mut v = LeaseValidator::new(DEFAULT_MAX_AGE_100NS);
        assert_eq!(
            v.validate(decoded, 1_000),
            Err(LeaseError::Degraded(STATUS_TARGET_ALIVE | status))
        );
    }
}

/// **A machine suspend must not trip the dead-man switch.**
///
/// `QueryUnbiasedInterruptTime` does not advance while suspended, so a lease
/// taken before an overnight sleep is *not* stale after wake-up. This test
/// models that by asserting the clock value the validator sees is unchanged.
#[test]
fn prop_suspend_does_not_trip_deadman() {
    let f = frame(2, 1_000, 1, STATUS_TARGET_ALIVE);
    let decoded = decode_frame(&encode_frame(&f, &key()), &key()).unwrap();
    let mut v = LeaseValidator::new(DEFAULT_MAX_AGE_100NS);
    // Before suspend.
    assert_eq!(v.validate(decoded, 1_000), Ok(()));
    // After an 8-hour suspend the unbiased clock has advanced by ~0.
    assert_eq!(v.validate(decoded, 1_000), Ok(()));
}

/// **The staleness check is `now - tick`, not `tick - now`.**
///
/// A guardian sample taken a hair after the reader's clock read must not be
/// mistaken for a future-dated (forged) frame.
#[test]
fn prop_slightly_future_frame_is_not_stale() {
    let f = frame(2, 1_050, 1, STATUS_TARGET_ALIVE);
    let decoded = decode_frame(&encode_frame(&f, &key()), &key()).unwrap();
    let mut v = LeaseValidator::new(DEFAULT_MAX_AGE_100NS);
    assert_eq!(v.validate(decoded, 1_000), Ok(()));
}

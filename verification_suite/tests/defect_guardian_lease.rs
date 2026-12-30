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
    DEFAULT_MAX_GAP_100NS, FRAME_SIZE, STATUS_DEBUG_PORT, STATUS_DEGRADED_MASK,
    STATUS_GUARDIAN_DEBUGGED, STATUS_GUARDIAN_UNTRUSTED, STATUS_HW_BREAKPOINT, STATUS_TARGET_ALIVE,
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
    for status in [
        STATUS_DEBUG_PORT,
        STATUS_HW_BREAKPOINT,
        STATUS_GUARDIAN_DEBUGGED,
        STATUS_GUARDIAN_UNTRUSTED,
    ] {
        let f = frame(2, 1_000, 1, STATUS_TARGET_ALIVE | status);
        let decoded = decode_frame(&encode_frame(&f, &key()), &key()).unwrap();
        let mut v = LeaseValidator::new(DEFAULT_MAX_AGE_100NS);
        assert_eq!(
            v.validate(decoded, 1_000),
            Err(LeaseError::Degraded(STATUS_TARGET_ALIVE | status))
        );
    }
}

/// **A guardian being debugged is rejected even when the target looks fine.**
///
/// This is the case the original status bits could not express. In Guarded
/// mode the target's debug port is owned by the guardian itself, so it is
/// *not* reported as an anomaly -- only a bit about the guardian can
/// distinguish "my witness is tracing me" from "my witness is doing its job".
#[test]
fn prop_guardian_debugged_is_distinct_from_target_debug_port() {
    let healthy = frame(2, 1_000, 1, STATUS_TARGET_ALIVE);
    let traced = frame(2, 1_000, 1, STATUS_TARGET_ALIVE | STATUS_GUARDIAN_DEBUGGED);
    let mut v = LeaseValidator::new(DEFAULT_MAX_AGE_100NS);
    assert_eq!(v.validate(healthy, 1_000), Ok(()));
    let mut v = LeaseValidator::new(DEFAULT_MAX_AGE_100NS);
    assert!(matches!(
        v.validate(traced, 1_000),
        Err(LeaseError::Degraded(_))
    ));
}

/// **Every degraded bit is covered by `STATUS_DEGRADED_MASK`.**
///
/// A bit that is defined but missing from the mask would be silently ignored
/// by both `validate` and `GuardianStatus::quiet`.
#[test]
fn prop_degraded_mask_covers_every_degraded_bit() {
    for bit in [
        STATUS_DEBUG_PORT,
        STATUS_HW_BREAKPOINT,
        STATUS_GUARDIAN_DEBUGGED,
        STATUS_GUARDIAN_UNTRUSTED,
    ] {
        assert_ne!(STATUS_DEGRADED_MASK & bit, 0, "{bit:#x} missing from mask");
    }
    // The liveness bit is not a degradation: a target that is alive is good.
    assert_eq!(STATUS_DEGRADED_MASK & STATUS_TARGET_ALIVE, 0);
}

/// **A generation going backwards is a rejected replay.**
///
/// This is only meaningful because the parent now issues a fresh generation
/// per guardian incarnation; with a constant generation the check could never
/// fire. The test pins the validator's side of that contract.
#[test]
fn prop_validator_rejects_generation_regression() {
    let mut v = LeaseValidator::new(DEFAULT_MAX_AGE_100NS);
    let newer = frame(2, 1_000, 7, STATUS_TARGET_ALIVE);
    assert_eq!(v.validate(newer, 1_000), Ok(()));
    let older = frame(4, 1_100, 6, STATUS_TARGET_ALIVE);
    assert_eq!(v.validate(older, 1_100), Err(LeaseError::Rollback));
    // Same generation is accepted: the guardian legitimately republishes.
    let same = frame(6, 1_200, 7, STATUS_TARGET_ALIVE);
    assert_eq!(v.validate(same, 1_200), Ok(()));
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

/// **A guardian that stops publishing is caught by cadence, not just age.**
///
/// The case `max_age` misses: a debugger suspends the guardian for a moment,
/// then lets it run. The next frame is perfectly fresh (`now - tick` is tiny),
/// so an age-only check sees nothing -- but the gap between consecutive
/// frames betrays the suspension, because the guardian cannot advance the
/// clock while it is stopped.
#[test]
fn prop_pause_between_frames_is_detected_by_cadence() {
    let mut v = LeaseValidator::new(DEFAULT_MAX_AGE_100NS);

    let first = frame(2, 10_000, 1, STATUS_TARGET_ALIVE);
    assert_eq!(
        v.validate(
            decode_frame(&encode_frame(&first, &key()), &key()).unwrap(),
            10_000
        ),
        Ok(())
    );

    // Guardian was frozen for 3 s, then resumed and published at t = 13 s.
    // The frame is *fresh* (age 0) but the gap is 3 s > DEFAULT_MAX_GAP_100NS.
    let resumed = frame(4, 13_000_000, 1, STATUS_TARGET_ALIVE);
    assert_eq!(
        v.validate(
            decode_frame(&encode_frame(&resumed, &key()), &key()).unwrap(),
            13_000_000
        ),
        Err(LeaseError::Stale),
        "a 3 s pause must be caught even though the frame itself is fresh"
    );
}

/// **Normal cadence is not a false positive.**
#[test]
fn prop_normal_cadence_is_accepted() {
    let mut v = LeaseValidator::new(DEFAULT_MAX_AGE_100NS);
    // 200 ms period, well under the 1 s gap budget.
    for i in 0..10u64 {
        let tick = 10_000 + i * 2_000;
        let f = frame(2 + i * 2, tick, 1, STATUS_TARGET_ALIVE);
        assert_eq!(
            v.validate(
                decode_frame(&encode_frame(&f, &key()), &key()).unwrap(),
                tick
            ),
            Ok(()),
            "frame {i} at normal cadence must be accepted"
        );
    }
}

/// **Re-reading the same frame is not a rollback.**
///
/// A reader may poll faster than the guardian publishes; the same `seq` seen
/// twice is the same frame, not a replay.
#[test]
fn prop_rereading_same_frame_is_not_rollback() {
    let f = frame(2, 1_000, 1, STATUS_TARGET_ALIVE);
    let decoded = decode_frame(&encode_frame(&f, &key()), &key()).unwrap();
    let mut v = LeaseValidator::new(DEFAULT_MAX_AGE_100NS);
    assert_eq!(v.validate(decoded, 1_000), Ok(()));
    assert_eq!(v.validate(decoded, 1_000), Ok(()));
}

/// **Cadence can be disabled explicitly.**
#[test]
fn prop_max_gap_can_be_disabled() {
    let mut v = LeaseValidator::new(DEFAULT_MAX_AGE_100NS).with_max_gap(u64::MAX);
    let a = frame(2, 1_000, 1, STATUS_TARGET_ALIVE);
    assert_eq!(
        v.validate(
            decode_frame(&encode_frame(&a, &key()), &key()).unwrap(),
            1_000
        ),
        Ok(())
    );
    let b = frame(4, 4_000_000, 1, STATUS_TARGET_ALIVE);
    assert_eq!(
        v.validate(
            decode_frame(&encode_frame(&b, &key()), &key()).unwrap(),
            4_000_000
        ),
        Ok(())
    );
}

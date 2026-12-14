#![allow(unused_imports, dead_code)]
#![cfg(target_os = "windows")]

//! # The working key is bound to the guardian, byte for byte
//!
//! ## The requirement
//!
//! "The main process must be alive *because of* the watchdog, not merely
//! pinged by it -- not one byte off, or it destroys everything."
//!
//! ## What can and cannot be enforced
//!
//! A process fully controlled by an attacker can always patch out a check, so
//! "cannot run without the watchdog" is not achievable as a boolean. What *is*
//! achievable is making the value the process needs -- its working key -- a
//! function of the lease:
//!
//! ```text
//! working_key = HMAC(session_key, identity || frame_body)
//! ```
//!
//! There is no fallback branch: a dead guardian, a stale frame, or a single
//! flipped byte yields a [different 32-byte value][DEGRADED_SEED], never the
//! previous key. Patching the check cannot recover the key, because the key
//! was never stored anywhere -- it is recomputed from data the attacker cannot
//! forge without `session_key`.
//!
//! ## What these tests pin
//!
//! | Change | Must produce |
//! |---|---|
//! | One bit flipped in the frame | a different key |
//! | Guardian restarted (generation) | a different key |
//! | Frame from another target process | a different key |
//! | Frame from before a reboot | a different key |
//! | Dead guardian | `Err(garbage)`, never `Ok(old_key)` |

use verification_suite::protector::watchdog::{
    derive_working_key, encode_frame, guarded_key, LeaseError, LeaseFrame, SessionIdentity,
    STATUS_TARGET_ALIVE,
};

fn session_key() -> [u8; 32] {
    *b"FDBG-GUARDIAN-SESSION-KEY-32-BYT"
}

fn identity() -> SessionIdentity {
    SessionIdentity {
        guardian_pid: 4242,
        target_pid: 1337,
        boot_id: 0xDEAD_BEEF_0000_1111,
        target_created: 133_000_000_000_000_000,
        generation: 1,
    }
}

fn frame() -> LeaseFrame {
    LeaseFrame {
        seq: 2,
        tick: 1_000_000,
        generation: 1,
        status: STATUS_TARGET_ALIVE,
    }
}

/// **A genuine lease yields a stable, non-degenerate key.**
#[test]
fn prop_genuine_lease_yields_key() {
    let k = derive_working_key(&session_key(), &identity(), &frame());
    assert_ne!(k, [0u8; 32]);
    assert_ne!(k, session_key());
    // Deterministic for the same inputs.
    assert_eq!(k, derive_working_key(&session_key(), &identity(), &frame()));
}

/// **Not one byte off: every byte of the frame matters.**
///
/// Flipping a single bit anywhere in the frame must change the whole key, not
/// nudge it. This is what makes "sai 1 byte" a total failure rather than a
/// partial one.
#[test]
fn prop_single_bit_flip_changes_key() {
    let base = derive_working_key(&session_key(), &identity(), &frame());
    let mut f = frame();
    for byte in [0usize, 7, 8, 15, 16, 23, 24, 27] {
        let mut bytes = [0u8; 32];
        bytes[0..8].copy_from_slice(&f.seq.to_le_bytes());
        bytes[8..16].copy_from_slice(&f.tick.to_le_bytes());
        bytes[16..24].copy_from_slice(&f.generation.to_le_bytes());
        bytes[24..28].copy_from_slice(&f.status.to_le_bytes());
        bytes[byte] ^= 0x01;
        f = LeaseFrame {
            seq: u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
            tick: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            generation: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            status: u32::from_le_bytes(bytes[24..28].try_into().unwrap()),
        };
        let flipped = derive_working_key(&session_key(), &identity(), &f);
        assert_ne!(flipped, base, "flipping byte {byte} must change the key");
    }
}

/// **A frame from another guardian incarnation is useless.**
#[test]
fn prop_generation_is_bound() {
    let mut other = identity();
    other.generation = 2;
    assert_ne!(
        derive_working_key(&session_key(), &identity(), &frame()),
        derive_working_key(&session_key(), &other, &frame())
    );
}

/// **A frame from another target process is useless.**
#[test]
fn prop_target_pid_is_bound() {
    let mut other = identity();
    other.target_pid = 9999;
    assert_ne!(
        derive_working_key(&session_key(), &identity(), &frame()),
        derive_working_key(&session_key(), &other, &frame())
    );
}

/// **A frame from before a reboot is useless.**
#[test]
fn prop_boot_id_is_bound() {
    let mut other = identity();
    other.boot_id ^= 1;
    assert_ne!(
        derive_working_key(&session_key(), &identity(), &frame()),
        derive_working_key(&session_key(), &other, &frame())
    );
}

/// **A recycled pid is not enough to impersonate the guardian.**
#[test]
fn prop_target_creation_time_is_bound() {
    let mut other = identity();
    other.target_created += 1;
    assert_ne!(
        derive_working_key(&session_key(), &identity(), &frame()),
        derive_working_key(&session_key(), &other, &frame())
    );
}

/// **A dead guardian yields garbage, never the previous key.**
///
/// Every failure mode must return `Err`, and the garbage must differ from the
/// genuine key and from other failure modes.
#[test]
fn prop_dead_guardian_never_returns_genuine_key() {
    let genuine = derive_working_key(&session_key(), &identity(), &frame());
    let failures = [
        LeaseError::Empty,
        LeaseError::Torn,
        LeaseError::Forged,
        LeaseError::Stale,
        LeaseError::Rollback,
        LeaseError::Degraded(0),
    ];
    let mut seen = vec![genuine];
    for e in failures {
        match guarded_key(&session_key(), &identity(), Err(e)) {
            Ok(_) => panic!("{e:?} must not produce a usable key"),
            Err(garbage) => {
                assert_ne!(garbage, genuine, "{e:?} leaked the genuine key");
                assert!(!seen.contains(&garbage), "{e:?} reused another value");
                seen.push(garbage);
            }
        }
    }
}

/// **A valid lease produces `Ok`, and it matches `derive_working_key`.**
#[test]
fn prop_valid_lease_is_ok() {
    let f = frame();
    let bytes = encode_frame(&f, &session_key());
    let decoded =
        verification_suite::protector::watchdog::decode_frame(&bytes, &session_key()).unwrap();
    let key = guarded_key(&session_key(), &identity(), Ok(decoded)).expect("valid lease");
    assert_eq!(
        key,
        derive_working_key(&session_key(), &identity(), &decoded)
    );
}

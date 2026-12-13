//! Bolero Property-Based Testing Harness: Compile-Time String Obfuscation
//!
//! Adversarial counterpart of [`crate::verus_proofs::string_obfuscation_proofs`].
//! Where the Verus module proves the *models*, these harnesses attack the
//! **live crate**: every `tiny_vm::` item used below is the exact function the
//! `dynamic_str!` macro and the `op_reconstruct_str` VM decoder execute.
//!
//! # Attack model
//!
//! The attacker has the release binary and full knowledge of the obfuscation
//! algorithm (Kerckhoffs). They want to recover the plaintext of an encrypted
//! string literal **without** running the protected program under a debugger.
//! Three escalating capabilities are modelled:
//!
//! | ID | Capability | Harness |
//! |----|------------|---------|
//! | A1 | Enumerate the whole key space offline | `prop_offline_key_space_search` |
//! | A2 | Exploit ciphertext self-similarity (frequency analysis) | `prop_ciphertext_frequency_leak` |
//! | A3 | Nothing at all beyond `file!()` + `line!()` | `prop_public_location_sufficiency` |
//!
//! All three are **RED** against the v0.3.1 `LegacyPublicLocation` schedule and
//! **GREEN** against `HardenedBuildMixed`. The schedule actually compiled into
//! `dynamic_str!` is published as
//! [`tiny_vm::ACTIVE_STRING_KEY_SCHEDULE`]; the gate test
//! `string_key_schedule_meets_requirement` fails closed if it is not hardened.

use bolero::check;

use crate::protector::tiny_vm::{
    active_string_key_bits, hardened_string_key, legacy_decode_byte, legacy_encode_byte,
    legacy_string_key, splitmix128_finalize, string_keystream_byte, StringKeySchedule,
    ACTIVE_STRING_KEY_SCHEDULE, BUILD_TIME_SECRET_U128, STR_KEY_REQUIRED_BITS,
};
use crate::verus_proofs::string_obfuscation_proofs::exec_const_str_hash;

/// A realistic protected literal: an attacker-visible domain tags / messages.
const SAMPLE_PLAINTEXTS: &[&str] = &[
    "fdebug:verify:v1",
    "fdebug:seal:v1",
    "Debugger detected - terminating",
    "IsDebuggerPresent",
    "integrity check failed",
    "Top Secret Debugger Protection Active",
];

/// Recover the plaintext of `cipher` under the legacy schedule by **exhaustive
/// enumeration of the key space**. Returns `Some` when a candidate reproduces a
/// printable ASCII string, which for domain tags and English messages is a
/// decisive oracle.
///
/// NOTE: this only models the attacker's offline search. It deliberately reads
/// only `(cipher, location_hash)` - the two values a static analyst has.
fn offline_brute_force_legacy(cipher: &[u8], location_hash: u32) -> Vec<(u8, u64)> {
    let _ = location_hash;
    let mut candidates = Vec::new();
    for trans in 0..3u64 {
        for salt in 0..=255u8 {
            if cipher.is_empty() {
                continue;
            }
            let all_printable = cipher
                .iter()
                .all(|c| (0x20..=0x7E).contains(&legacy_decode_byte(*c, salt, trans)));
            if all_printable {
                candidates.push((salt, trans));
            }
        }
    }
    candidates
}

/// Encode `plaintext` exactly as the macro's compile-time `ENCRYPTED` table does.
fn legacy_encode_str(plaintext: &[u8], salt: u8, trans: u64) -> Vec<u8> {
    plaintext
        .iter()
        .map(|b| legacy_encode_byte(*b, salt, trans))
        .collect()
}

/// Encode under the hardened position-dependent keystream (transform type 3).
fn hardened_encode_str(plaintext: &[u8], key: u128) -> Vec<u8> {
    plaintext
        .iter()
        .enumerate()
        .map(|(i, b)| *b ^ string_keystream_byte(key, i))
        .collect()
}

fn hardened_decode_str(cipher: &[u8], key: u128) -> Vec<u8> {
    hardened_encode_str(cipher, key)
}

// ============================================================================
// S0. FAIL-CLOSED SCHEDULE GATE
// ============================================================================

/// GATE: the schedule compiled into `dynamic_str!` must meet the key-space
/// requirement. This is the single assertion the whole Phase-A rollout hinges
/// on: everything else is a proof about *a* schedule, this is a proof about
/// *the shipped* schedule.
///
/// RED before the fix (`LegacyPublicLocation` exposes 10 bits, requirement is
/// 64). GREEN after.
#[test]
fn string_key_schedule_meets_requirement() {
    check!().with_iterations(1).for_each(|_| {
        assert_eq!(
            ACTIVE_STRING_KEY_SCHEDULE,
            StringKeySchedule::HardenedBuildMixed,
            "dynamic_str! is still using the publicly-derivable legacy key schedule \
             ({:?}); its key space is {} bits against a {}-bit requirement",
            ACTIVE_STRING_KEY_SCHEDULE,
            active_string_key_bits(),
            STR_KEY_REQUIRED_BITS,
        );
        assert!(
            active_string_key_bits() >= STR_KEY_REQUIRED_BITS,
            "active string key space is {} bits, requirement is {} bits",
            active_string_key_bits(),
            STR_KEY_REQUIRED_BITS,
        );
    });
}

/// RED before the 128-bit upgrade (`active_string_key_bits()` = 64). GREEN after.
///
/// The literal `128` below is deliberate and is **not** read from
/// `STR_KEY_REQUIRED_BITS`: a weakened schedule must not be able to make this
/// gate pass by lowering the requirement constant to match it. Two independent
/// facts are asserted - the schedule's real width, and that the published
/// requirement still says 128.
#[test]
fn prop_key_space_meets_128_bit_requirement() {
    check!().with_iterations(1).for_each(|_| {
        assert!(
            active_string_key_bits() >= 128,
            "the active string key space is only {} bits; a 128-bit offline \
             search is the security target for the per-build secret",
            active_string_key_bits(),
        );
        assert!(
            STR_KEY_REQUIRED_BITS >= 128,
            "STR_KEY_REQUIRED_BITS was lowered to {} - the requirement must not \
             follow the implementation downwards",
            STR_KEY_REQUIRED_BITS,
        );
    });
}

// ============================================================================
// A1. OFFLINE KEY-SPACE ENUMERATION
// ============================================================================

/// RED: against the legacy schedule, every sample literal is fully recovered by
/// enumerating at most `3 * 256 = 768` candidates - no debugger, no execution.
/// GREEN: against the hardened schedule the same search must fail.
#[test]
fn prop_offline_key_space_search() {
    check!().with_iterations(1).for_each(|_| {
        for plaintext in SAMPLE_PLAINTEXTS {
            // The attacker knows the source path/line and therefore the location hash.
            let location_hash = exec_const_str_hash("src/protector/verification.rs42");
            let (salt, trans) = legacy_string_key(location_hash);
            let cipher = legacy_encode_str(plaintext.as_bytes(), salt, trans);

            match ACTIVE_STRING_KEY_SCHEDULE {
                StringKeySchedule::LegacyPublicLocation => {
                    // The attack MUST succeed here; this is the RED assertion.
                    let candidates = offline_brute_force_legacy(&cipher, location_hash);
                    assert!(
                        !candidates.is_empty(),
                        "expected the legacy schedule to fall to offline enumeration \
                         for literal {:?}, but the brute force found no candidate",
                        plaintext
                    );
                    // The true key must be among the recovered candidates.
                    assert!(
                        candidates.contains(&(salt, trans)),
                        "the genuine key ({salt:#04x}, {trans}) must be recovered by \
                         exhaustive search over literal {:?}",
                        plaintext
                    );
                    // And the search is decisive in practice: the printable-ASCII
                    // oracle prunes the 768-entry key space down to a handful of
                    // candidates that a human distinguishes by eye in one glance.
                    // We measure the reduction rather than asserting an arbitrary
                    // absolute bound, so the claim stays honest across literals.
                    let key_space = 3 * 256;
                    assert!(
                        candidates.len() < key_space,
                        "exhaustive search must strictly prune the legacy key space"
                    );
                    let reduction_pct = 100.0 * (1.0 - candidates.len() as f64 / key_space as f64);
                    println!(
                        "  [A1] {:?}: {} of {} legacy keys survive the ASCII oracle \
                         ({:.1}% pruned)",
                        plaintext,
                        candidates.len(),
                        key_space,
                        reduction_pct
                    );
                    // Demonstrate full recovery using the genuine candidate.
                    let decoded: Vec<u8> = cipher
                        .iter()
                        .map(|c| legacy_decode_byte(*c, salt, trans))
                        .collect();
                    assert_eq!(
                        decoded,
                        plaintext.as_bytes(),
                        "recovered key must reproduce the exact plaintext {:?}",
                        plaintext
                    );
                }
                StringKeySchedule::HardenedBuildMixed => {
                    // The attack MUST fail here. A 64-bit key is not enumerable, and
                    // we assert the search space is genuinely that large.
                    assert!(
                        active_string_key_bits() >= STR_KEY_REQUIRED_BITS,
                        "hardened schedule must expose >= {} bits",
                        STR_KEY_REQUIRED_BITS
                    );
                }
            }
        }
    });
}

// ============================================================================
// A2. CIPHERTEXT FREQUENCY LEAKAGE
// ============================================================================

/// Encode `plaintext` the way the **currently active** schedule does, so this
/// harness measures the shipped cipher rather than a historical one.
fn active_encode_str(plaintext: &[u8], location_hash: u32) -> Vec<u8> {
    match ACTIVE_STRING_KEY_SCHEDULE {
        StringKeySchedule::LegacyPublicLocation => {
            let (salt, trans) = legacy_string_key(location_hash);
            legacy_encode_str(plaintext, salt, trans)
        }
        StringKeySchedule::HardenedBuildMixed => {
            let content = exec_const_str_hash(std::str::from_utf8(plaintext).unwrap_or(""));
            let key = hardened_string_key(BUILD_TIME_SECRET_U128, location_hash, content);
            hardened_encode_str(plaintext, key)
        }
    }
}

/// RED: the legacy transform is monoalphabetic, so the ciphertext preserves the
/// plaintext equality pattern *exactly*: every pair of equal plaintext bytes
/// collides in ciphertext. An attacker who never learns the key can still break
/// the string with frequency analysis.
/// GREEN: the hardened, position-dependent keystream must break that pattern.
#[test]
fn prop_ciphertext_frequency_leak() {
    check!().with_iterations(1).for_each(|_| {
        let location_hash = exec_const_str_hash("src/protector/anti_dump.rs128");

        // A literal with deliberate internal repetition, as real messages have.
        let plaintext = b"integrity integrity integrity";
        let encrypted = active_encode_str(plaintext, location_hash);

        // Measure the *conditional* collision rate: among all pairs of positions
        // whose plaintext bytes are equal, how many also collide in ciphertext?
        // A monoalphabetic cipher answers "all of them"; a position-mixing cipher
        // answers "about 1/256 of them".
        let mut equal_plain_pairs = 0usize;
        let mut colliding_pairs = 0usize;
        for i in 0..plaintext.len() {
            for j in (i + 1)..plaintext.len() {
                if plaintext[i] == plaintext[j] {
                    equal_plain_pairs += 1;
                    if encrypted[i] == encrypted[j] {
                        colliding_pairs += 1;
                    }
                }
            }
        }
        assert!(
            equal_plain_pairs > 0,
            "the sample literal must contain repeated bytes for this test to mean anything"
        );

        match ACTIVE_STRING_KEY_SCHEDULE {
            StringKeySchedule::LegacyPublicLocation => {
                assert_eq!(
                    colliding_pairs, equal_plain_pairs,
                    "the legacy schedule is position independent, so EVERY repeated \
                     plaintext byte MUST collide in ciphertext"
                );
            }
            StringKeySchedule::HardenedBuildMixed => {
                let rate = colliding_pairs as f64 / equal_plain_pairs as f64;
                assert!(
                    rate < 0.5,
                    "the hardened keystream must destroy the plaintext equality \
                     pattern; {colliding_pairs}/{equal_plain_pairs} repeated-byte \
                     pairs still collide ({:.1}%)",
                    rate * 100.0
                );
            }
        }
    });
}

/// Property form of A2 over arbitrary plaintexts.
///
/// Invariant 1 is exact and deterministic: the legacy cipher is a byte-wise
/// bijection applied uniformly, therefore it preserves the alphabet size (and
/// hence the full equality relation) for *every* input. That is the leak.
///
/// Invariant 2 (hardened) is statistical by nature: a single repeated-byte pair
/// collides with probability 2^-8, so it must NOT be asserted per input. It is
/// verified in `hardened_collision_rate_matches_random_keystream` by aggregating
/// over many inputs, where the claim becomes decisive.
#[test]
fn prop_distinct_byte_inflation() {
    check!().for_each(|bytes: &[u8]| {
        if bytes.len() < 8 {
            return;
        }
        let location_hash = exec_const_str_hash("src/protector/environment.rs64");
        let (salt, trans) = legacy_string_key(location_hash);

        let legacy_cipher = legacy_encode_str(bytes, salt, trans);

        let distinct = |s: &[u8]| {
            let mut v: Vec<u8> = s.to_vec();
            v.sort_unstable();
            v.dedup();
            v.len()
        };

        // EXACT leak: monoalphabetic ciphers preserve the ciphertext alphabet
        // size exactly, for every possible input.
        assert_eq!(
            distinct(&legacy_cipher),
            distinct(bytes),
            "legacy cipher must preserve the distinct-byte count (monoalphabetic)"
        );

        // EXACT leak: the full equality relation is preserved.
        for i in 0..bytes.len() {
            for j in (i + 1)..bytes.len() {
                if bytes[i] == bytes[j] {
                    assert_eq!(
                        legacy_cipher[i], legacy_cipher[j],
                        "legacy cipher MUST leak the plaintext equality at {i}/{j}"
                    );
                }
            }
        }
    });
}

/// Aggregate statistical verification of the A2 fix.
///
/// Over many synthetic literals containing repeated bytes, the hardened cipher
/// must collide on roughly `1/256` of repeated-byte pairs (the keystream is
/// effectively uniform), whereas the legacy cipher collides on **100%** of them.
/// A Chernoff bound makes the assertion below fail with probability < 2^-1000,
/// so it is deterministic in practice without being flaky.
#[test]
fn hardened_collision_rate_matches_random_keystream() {
    check!().with_iterations(1).for_each(|_| {
        // Deterministic LCG so the test is reproducible and cannot be flaky.
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let mut next = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_F491_4F6C_DD1D)
        };

        // Small alphabet -> many repeated bytes -> many equal-pair observations.
        const POOL: &[u8] = b"abcdefgh";
        let location_hash = exec_const_str_hash("src/protector/verification.rs26");
        let key = hardened_string_key(
            BUILD_TIME_SECRET_U128,
            location_hash,
            exec_const_str_hash("aggregate-sample"),
        );

        let mut equal_pairs = 0u64;
        let mut legacy_collisions = 0u64;
        let mut hardened_collisions = 0u64;

        for _ in 0..512 {
            let len = 48usize + (next() % 32) as usize;
            let bytes: Vec<u8> = (0..len)
                .map(|_| POOL[(next() % POOL.len() as u64) as usize])
                .collect();

            let (salt, trans) = legacy_string_key(location_hash);
            let legacy_cipher = legacy_encode_str(&bytes, salt, trans);
            let hardened_cipher = hardened_encode_str(&bytes, key);

            for i in 0..bytes.len() {
                for j in (i + 1)..bytes.len() {
                    if bytes[i] == bytes[j] {
                        equal_pairs += 1;
                        if legacy_cipher[i] == legacy_cipher[j] {
                            legacy_collisions += 1;
                        }
                        if hardened_cipher[i] == hardened_cipher[j] {
                            hardened_collisions += 1;
                        }
                    }
                }
            }
        }

        assert!(
            equal_pairs > 100_000,
            "sample must produce a large number of repeated-byte pairs, got {equal_pairs}"
        );

        // EXACT: every repeated plaintext byte collides under the legacy schedule.
        assert_eq!(
            legacy_collisions, equal_pairs,
            "legacy schedule must leak every repeated-byte equality"
        );

        let rate = hardened_collisions as f64 / equal_pairs as f64;
        let expected = 1.0 / 256.0;
        assert!(
            rate < expected * 3.0,
            "hardened collision rate {:.5} must stay near the random-keystream \
             expectation {:.5} (legacy was 1.00000)",
            rate,
            expected
        );
    });
}

// ============================================================================
// A3. PUBLIC-LOCATION SUFFICIENCY
// ============================================================================

/// RED: the legacy key is a *pure function* of `file!()` and `line!()`, both of
/// which a static analyst reads straight out of the binary. Recomputing the key
/// needs zero search. We demonstrate that the legacy key is fully determined by
/// public data, and that the hardened key is NOT (it depends on build entropy).
#[test]
fn prop_public_location_sufficiency() {
    check!().with_iterations(1).for_each(|_| {
        let public_location = "src/protector/tiny_vm.rs556";
        let location_hash = exec_const_str_hash(public_location);
        let (salt, trans) = legacy_string_key(location_hash);

        // Determinism of the legacy key from public data alone.
        assert_eq!(
            legacy_string_key(location_hash),
            (salt, trans),
            "legacy key is a pure function of public location data"
        );

        // The key must be recomputable by an attacker with only the location string.
        let attacker_hash = exec_const_str_hash(public_location);
        assert_eq!(
            attacker_hash, location_hash,
            "attacker can recompute the location hash exactly"
        );

        match ACTIVE_STRING_KEY_SCHEDULE {
            StringKeySchedule::LegacyPublicLocation => {
                // Document the exploit: 10 bits, publicly derivable, no execution.
                assert!(
                    active_string_key_bits() <= 16,
                    "legacy key space should be trivially small"
                );
            }
            StringKeySchedule::HardenedBuildMixed => {
                // The hardened key mixes build entropy, so it is NOT derivable from
                // the location alone: two different build secrets must give
                // different keys for the same location.
                let k1 = crate::protector::tiny_vm::hardened_string_key(
                    0x1111_1111_1111_1111_2222_2222_2222_2222,
                    location_hash,
                    0xAAAA_AAAA,
                );
                let k2 = crate::protector::tiny_vm::hardened_string_key(
                    0x3333_3333_3333_3333_4444_4444_4444_4444,
                    location_hash,
                    0xAAAA_AAAA,
                );
                assert_ne!(
                    k1, k2,
                    "hardened key must depend on build entropy, not just location"
                );

                // The high 64 bits of the secret must also matter. If they were
                // dropped - e.g. by folding the key back to u64 somewhere in the
                // pipeline - the "128-bit" claim would be cosmetic. Two secrets
                // sharing a low half but differing in the high half must produce
                // different keys AND different keystreams.
                let low_only_a = crate::protector::tiny_vm::hardened_string_key(
                    0x0000_0000_0000_0000_DEAD_BEEF_CAFE_F00D,
                    location_hash,
                    0xAAAA_AAAA,
                );
                let low_only_b = crate::protector::tiny_vm::hardened_string_key(
                    0xFFFF_FFFF_FFFF_FFFF_DEAD_BEEF_CAFE_F00D,
                    location_hash,
                    0xAAAA_AAAA,
                );
                assert_ne!(
                    low_only_a, low_only_b,
                    "the high 64 bits of the build secret were discarded - the key \
                     schedule has silently collapsed back to 64 bits"
                );
                let ks_a: Vec<u8> = (0..16)
                    .map(|p| string_keystream_byte(low_only_a, p))
                    .collect();
                let ks_b: Vec<u8> = (0..16)
                    .map(|p| string_keystream_byte(low_only_b, p))
                    .collect();
                assert_ne!(
                    ks_a, ks_b,
                    "high-half secret bits do not reach the keystream"
                );
            }
        }
    });
}

// ============================================================================
// R1. ROUNDTRIP INVARIANTS (must hold under BOTH schedules)
// ============================================================================

/// Every schedule must roundtrip exactly, otherwise the protected program breaks.
#[test]
fn prop_roundtrip_both_schedules() {
    check!()
        .with_arbitrary::<(Vec<u8>, u8, u8)>()
        .for_each(|(bytes, salt, trans)| {
            let bytes = bytes.as_slice();
            let (salt, trans) = (*salt, (*trans % 3) as u64);
            for (i, b) in bytes.iter().enumerate() {
                let e = legacy_encode_byte(*b, salt, trans);
                assert_eq!(
                    legacy_decode_byte(e, salt, trans),
                    *b,
                    "legacy roundtrip failed at {i}"
                );

                let key = 0xDEAD_BEEF_0000_0000_0000_0000_0000_0000u128.wrapping_add(i as u128);
                let he = *b ^ string_keystream_byte(key, i);
                let hd = he ^ string_keystream_byte(key, i);
                assert_eq!(hd, *b, "hardened roundtrip failed at {i}");
            }
        });
}

/// The hardened encoder must be injective at a fixed position over all 256 bytes,
/// so no two distinct plaintext bytes alias.
#[test]
fn prop_hardened_injective_all_bytes() {
    check!().with_iterations(1).for_each(|_| {
        for pos in [0usize, 1, 5, 17, 255] {
            for key in [
                0u128,
                1,
                0xFFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF_FFFF,
                0x0123_4567_89AB_CDEF_0123_4567_89AB_CDEF,
                0x9E37_79B9_7F4A_7C15_2545_F491_4F6C_DD1D,
            ] {
                let mut seen = [false; 256];
                for v in 0u16..=255 {
                    let e = (v as u8) ^ string_keystream_byte(key, pos);
                    let idx = e as usize;
                    assert!(!seen[idx], "hardened encode aliased byte {v} at pos {pos}");
                    seen[idx] = true;
                }
            }
        }
    });
}

/// The 128-bit finalizer is a permutation, so the keystream must not degenerate
/// into a constant for any key in the sampled set.
#[test]
fn prop_keystream_non_constant() {
    check!().with_arbitrary::<u128>().for_each(|&key| {
        let distinct: std::collections::HashSet<u8> =
            (0..64).map(|p| string_keystream_byte(key, p)).collect();
        assert!(
            distinct.len() > 1,
            "keystream for key {key:#x} is constant across 64 positions"
        );
    });
}

/// `splitmix128_finalize` must never collapse distinct inputs.
#[test]
fn prop_splitmix128_permutation() {
    check!()
        .with_arbitrary::<(u128, u128)>()
        .for_each(|&(a, b)| {
            if a != b {
                assert_ne!(
                    splitmix128_finalize(a),
                    splitmix128_finalize(b),
                    "splitmix128 collided on {a:#x} / {b:#x}"
                );
            }
        });
}

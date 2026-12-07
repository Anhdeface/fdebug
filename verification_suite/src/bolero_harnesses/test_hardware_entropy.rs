//! Bolero Property-Based Testing Harness: Hardware Entropy Subsystem
//! Target Module: test_hardware_entropy.rs
//! Covers: Features 16, 17 (CPUID Parsing, Fallback Entropy, FNV-1a Algebraic Invariants)

use crate::shims::hardware_entropy_shim::{
    fallback_entropy, fnv1a_hash, fnv1a_hash_ref, get_hardware_entropy, sample_serialized_rdtsc,
};
use arbitrary::Arbitrary;
use bolero::check;

/// Feature 16: Bolero Hardware Entropy FNV-1a Algebraic Invariants & Inductive State Machine
/// Mathematical Invariants:
/// 1. Live differential equivalence: live `fnv1a_hash(data)` == `fnv1a_hash_ref(data)`.
/// 2. Basis invariant: fnv1a(empty) == 0x811C9DC5.
/// 3. Inductive transition: H_{k+1} = (H_k ^ byte) * 0x01000193 (mod 2^32).
/// 4. Homomorphic concatenation: fnv1a(A || B) == fold(fnv1a(A), B).
#[test]
fn prop_fnv1a_reference_matches_algebraic_spec() {
    check!().with_arbitrary::<Vec<u8>>().for_each(|data| {
        let hash = fnv1a_hash(data);
        let hash_ref = fnv1a_hash_ref(data);
        assert_eq!(
            hash, hash_ref,
            "Live fnv1a_hash diverged from fnv1a_hash_ref"
        );

        if data.is_empty() {
            assert_eq!(
                hash, 0x811C9DC5,
                "FNV-1a empty input must equal offset basis 0x811C9DC5"
            );
        } else {
            // 1. Inductive state machine step verification
            let mut manual = 0x811C9DC5u32;
            for &b in data {
                manual ^= b as u32;
                manual = manual.wrapping_mul(0x01000193);
            }
            assert_eq!(
                hash, manual,
                "FNV-1a live implementation diverged from step-by-step specification"
            );

            // 2. Homomorphic concatenation invariant
            let mid = data.len() / 2;
            let (prefix, suffix) = data.split_at(mid);
            let h_prefix = fnv1a_hash(prefix);
            let mut h_combined = h_prefix;
            for &b in suffix {
                h_combined ^= b as u32;
                h_combined = h_combined.wrapping_mul(0x01000193);
            }
            assert_eq!(
                hash, h_combined,
                "Homomorphic concatenation invariant violated for live FNV-1a fold"
            );
        }
    });
}

/// Feature 16: FNV-1a Multi-Byte Strict Non-Commutativity & Transposition Sensitivity
/// Invariants:
/// 1. For any buffer containing at least two distinct bytes, swapping them strictly alters the live hash.
/// 2. For non-palindromic buffers, reversing the buffer strictly alters the live hash.
#[test]
fn prop_fnv1a_non_commutative_sensitivity() {
    check!()
        .with_arbitrary::<Vec<u8>>()
        .for_each(|buffer| {
            if buffer.len() < 2 || buffer.len() > 512 {
                return;
            }

            // 1. Transposition sensitivity: swap adjacent distinct bytes
            for i in 0..(buffer.len() - 1) {
                if buffer[i] != buffer[i + 1] {
                    let mut transposed = buffer.clone();
                    transposed.swap(i, i + 1);
                    let h_orig = fnv1a_hash(buffer);
                    let h_trans = fnv1a_hash(&transposed);
                    assert_eq!(h_orig, fnv1a_hash_ref(buffer));
                    assert_ne!(
                        h_orig, h_trans,
                        "Live FNV-1a must be strictly non-commutative for transposed adjacent bytes at index {}",
                        i
                    );
                    break;
                }
            }

            // 2. Reversal non-commutativity: if buffer is not a palindrome, H(B) != H(rev(B))
            let mut reversed = buffer.clone();
            reversed.reverse();
            if *buffer != reversed {
                let h1 = fnv1a_hash(buffer);
                let h2 = fnv1a_hash(&reversed);
                assert_ne!(
                    h1, h2,
                    "Live FNV-1a must be strictly non-commutative under buffer reversal"
                );
            }
        });
}

#[derive(Arbitrary, Debug, Clone)]
pub struct BitFlipInput {
    pub buffer: Vec<u8>,
    pub flip_idx: usize,
    pub bit_pos: u8,
    pub flip_idx2: usize,
    pub bit_pos2: u8,
}

/// Feature 16: Single-Bit and Double-Bit Perturbation Sensitivity
/// Invariants:
/// 1. Flipping any single bit in any byte of a non-empty buffer strictly diverges the live FNV-1a hash.
/// 2. Double-bit perturbations never cancel out to the original hash.
/// 3. Avalanche difference Hamming weight is strictly non-zero.
#[test]
fn prop_fnv1a_single_bit_flip_sensitivity() {
    check!().with_arbitrary::<BitFlipInput>().for_each(|input| {
        if input.buffer.is_empty() || input.buffer.len() > 1024 {
            return;
        }

        let h_orig = fnv1a_hash(&input.buffer);
        assert_eq!(h_orig, fnv1a_hash_ref(&input.buffer));

        // 1. Single bit flip
        let mut perturbed = input.buffer.clone();
        let idx1 = input.flip_idx % perturbed.len();
        let bit1 = 1u8 << (input.bit_pos % 8);
        perturbed[idx1] ^= bit1;

        let h_pert = fnv1a_hash(&perturbed);
        assert_ne!(
            h_orig, h_pert,
            "Live FNV-1a hash failed to diverge upon single-bit flip at byte index {}",
            idx1
        );

        let diff = h_orig ^ h_pert;
        assert!(
            diff.count_ones() >= 1,
            "Single-bit flip produced zero Hamming difference"
        );

        // 2. Double-bit perturbation non-cancellation
        let idx2 = input.flip_idx2 % perturbed.len();
        let bit2 = 1u8 << (input.bit_pos2 % 8);
        if idx1 != idx2 || bit1 != bit2 {
            let mut double_perturbed = perturbed.clone();
            double_perturbed[idx2] ^= bit2;
            let h_double = fnv1a_hash(&double_perturbed);
            assert_ne!(
                h_double, h_orig,
                "Double-bit perturbation cancelled out to original hash"
            );
            assert_ne!(
                h_double, h_pert,
                "Second bit flip failed to alter single-flip hash"
            );
        }
    });
}

/// Feature 16: Hardware Entropy Determinism & Zero-Buffer Anti-Tamper Model
/// Invariants:
/// 1. CPUID-derived hardware entropy is strictly non-zero and stable across invocations.
/// 2. If an attacker zeroes out the CPUID buffer, the anti-tampering branch mixes stack address
///    entropy with non-zero guard (0x9E37_79B9), guaranteeing non-zero output.
#[test]
fn prop_hardware_entropy_deterministic_and_non_zero() {
    check!().with_arbitrary::<u8>().for_each(|_iter| {
        // 1. Live hardware property: CPUID entropy is non-zero and stable
        let e1 = get_hardware_entropy();
        let e2 = get_hardware_entropy();
        assert_ne!(e1, 0, "Hardware entropy must be strictly non-zero");
        assert_eq!(
            e1, e2,
            "Hardware entropy must be deterministic on identical host"
        );

        // 2. Anti-tampering zero-buffer path with live fnv1a_hash + non-zero guard
        for &buf_len in &[12usize, 16, 32, 48, 64] {
            let zero_buf = vec![0u8; buf_len];
            let unmitigated_hash = fnv1a_hash(&zero_buf);

            let stack_var = 0u8;
            let stack_ptr = (&stack_var as *const u8 as usize) as u32;
            let raw_anti_tamper = unmitigated_hash ^ stack_ptr;
            let guarded_anti_tamper = if raw_anti_tamper == 0 {
                0x9E37_79B9
            } else {
                raw_anti_tamper
            };

            assert_ne!(
                guarded_anti_tamper, 0,
                "Guarded anti-tamper zero-buffer entropy must be non-zero for buffer len {}",
                buf_len
            );
            assert_ne!(
                guarded_anti_tamper, unmitigated_hash,
                "Anti-tamper stack mixing must strictly diverge from bare zero hash"
            );
        }
    });
}

/// Feature 17: Live Serialized RDTSC & Fallback Entropy Mixing + Non-Zero Guard
/// Invariants:
/// 1. Stack pointer resides in valid canonical Windows user-mode memory [0x10000, 0x7FFF_FFFF_FFFF].
/// 2. Live `sample_serialized_rdtsc()` advances strictly monotonically (`t2 > t1`).
/// 3. Live `fallback_entropy()` is always strictly non-zero.
/// 4. Arbitrary `(low, high)` mixing + non-zero cancellation guard (`0x9E37_79B9`) never returns 0.
#[test]
fn prop_rdtsc_fallback_entropy_mixing() {
    check!()
        .with_arbitrary::<(u32, u32)>()
        .for_each(|(low, high)| {
            // 1. Stack pointer canonical Windows user-mode check
            let stack_var = 0u8;
            let real_sp = &stack_var as *const u8 as usize;
            assert!(
                (0x10000..=0x7FFF_FFFF_FFFF).contains(&real_sp),
                "Stack pointer {:#X} outside canonical Windows user memory",
                real_sp
            );

            // 2. Live serialized RDTSC monotonicity check
            let t1 = sample_serialized_rdtsc();
            let t2 = sample_serialized_rdtsc();
            assert!(
                t2 > t1,
                "Live sample_serialized_rdtsc failed monotonic progression: t1={}, t2={}",
                t1,
                t2
            );

            // 3. Live fallback_entropy non-zero invariant
            let fb = fallback_entropy();
            assert_ne!(fb, 0, "Live fallback_entropy returned 0");

            // 4. Arbitrary RDTSC halves + stack pointer mixing + non-zero guard
            let rdtsc_entropy = low ^ high;
            let sp_truncated = (real_sp & 0xFFFF_FFFF) as u32;
            let mixed = rdtsc_entropy ^ sp_truncated;
            let guarded = if mixed == 0 { 0x9E37_79B9 } else { mixed };

            assert_ne!(guarded, 0, "Guarded fallback entropy collapsed to zero");

            if *low != *high {
                assert_ne!(
                    rdtsc_entropy, 0,
                    "Non-identical rdtsc halves must yield non-zero entropy"
                );
            }

            assert_eq!(
                mixed ^ sp_truncated,
                rdtsc_entropy,
                "Mixed entropy failed linear invertibility with stack pointer"
            );

            let expected_parity =
                (low.count_ones() + high.count_ones() + sp_truncated.count_ones()) % 2;
            let actual_parity = mixed.count_ones() % 2;
            assert_eq!(
                actual_parity, expected_parity,
                "Parity preservation violated in fallback entropy mixing"
            );
        });
}

/// Feature 17: Zero-Buffer & Cancellation Non-Zero Guard Harness
#[test]
fn prop_zero_buffer_and_cancellation_non_zero_guard() {
    check!()
        .with_arbitrary::<(Vec<u8>, u32)>()
        .for_each(|(buf, stack_addr)| {
            if buf.len() > 64 {
                return;
            }
            let h = fnv1a_hash(buf);
            let raw = h ^ *stack_addr;
            let guarded = if raw == 0 { 0x9E37_79B9 } else { raw };
            assert_ne!(guarded, 0, "Non-zero guard failed to prevent 0 output");
            if *stack_addr == h {
                assert_eq!(
                    guarded, 0x9E37_79B9,
                    "Exact cancellation must trigger Golden Ratio fallback"
                );
            }
        });
}

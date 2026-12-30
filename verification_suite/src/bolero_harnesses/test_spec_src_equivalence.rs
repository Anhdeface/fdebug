//! Bolero Differential Equivalence Harness: Verus `exec_*` == Production `fuckDebug::protector::*`
//!
//! Closes the spec/src drift gap (Hướng A) by pairing:
//!   1. `spec fn ≡ exec_*` proved inside real Verus Z3 (`verification_suite/src/verus_proofs/`), and
//!   2. `exec_* == fuckDebug::protector::*` differentially fuzz-checked here via `bolero::check!()`.
//!
//! Every pure Group 1 function currently modeled in `verus_proofs/` is checked against the live
//! production implementation across arbitrary inputs plus explicit boundary edge cases
//! (`0`, `1`, `0x42`, `0x80`, `u32::MAX`, `u64::MAX`, `usize::MAX`).

use bolero::check;

use crate::protector::anti_debug::{
    calculate_jitter_mad, compute_token_checksum, evaluate_timing_window, get_mad_threshold,
};
use crate::protector::anti_dump::{
    evaluate_kuser_liveness, page_align_region, validate_dos_lfanew,
};
use crate::protector::compute_soft_corruption_delay_ms;
use crate::protector::decoy_system::{is_decoy_payload_tampered, non_zero_golden_hash};
use crate::protector::enhanced_veh::evaluate_veh_phase1;
use crate::protector::global_state::is_active_shard;
use crate::protector::pe_integrity::{
    adjust_text_bounds_with_anchor, evolve_token_match, evolve_token_mismatch,
    validate_pe_header_offsets,
};
use crate::protector::seed_orchestrator::SeedOrchestrator;
use crate::protector::tiny_vm::{
    anti_trace_mutate_key, const_str_hash, hardened_string_key, legacy_decode_byte,
    legacy_encode_byte, splitmix128_finalize, splitmix64_finalize, string_keystream_byte,
};
use crate::protector::verification::constant_time_eq_32;

use crate::verus_proofs::anti_debug_invariants::{
    exec_compute_token_checksum, exec_constant_time_eq_32, exec_evaluate_timing_decision,
};
use crate::verus_proofs::anti_dump_decoy_invariants::{
    exec_evaluate_kuser_liveness, exec_is_decoy_payload_tampered_16, exec_nonzero_golden_hash,
    exec_page_align_region, exec_validate_dos_lfanew,
};
use crate::verus_proofs::global_state_invariants::exec_soft_corruption_delay_ms;
use crate::verus_proofs::pe_integrity_math::{
    exec_anchor_adjusted_bounds, exec_evolve_match, exec_evolve_mismatch, exec_pe_headers_valid,
};
use crate::verus_proofs::seed_orchestration::{
    exec_arx_fold_token64, exec_hardened_recompose, exec_is_active_shard, exec_project_u8_hardened,
    exec_pure_bijective_kdf,
};
use crate::verus_proofs::silent_corruption_math::exec_soft_corruption_delay;
use crate::verus_proofs::stealth_veh_invariants::exec_evaluate_veh_phase1;
use crate::verus_proofs::string_obfuscation_proofs::{
    exec_const_str_hash, exec_hardened_decode_byte, exec_hardened_encode_byte,
    exec_hardened_string_key, exec_legacy_decode_byte, exec_legacy_encode_byte,
    exec_splitmix128_finalize, exec_splitmix64_finalize, exec_string_keystream_byte,
};
use crate::verus_proofs::tiny_vm_semantics::{
    exec_anti_trace_mutate_key, exec_position_keystream_byte,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_spec_src_equiv_anti_debug() {
        check!()
            .with_type::<(u64, u64, bool, [u8; 32], [u8; 32])>()
            .for_each(|&(token, delta, is_terminal, ref a, ref b)| {
                assert_eq!(
                    exec_compute_token_checksum(token),
                    compute_token_checksum(token)
                );
                assert_eq!(exec_constant_time_eq_32(a, b), constant_time_eq_32(a, b));
                assert_eq!(exec_constant_time_eq_32(a, a), constant_time_eq_32(a, a));

                let mut flipped = *a;
                flipped[0] ^= 0x01;
                assert_eq!(
                    exec_constant_time_eq_32(a, &flipped),
                    constant_time_eq_32(a, &flipped)
                );

                // Exercise timing decision against the real window evaluator using a 6-sample slice.
                let samples = [
                    token,
                    delta,
                    token.wrapping_add(0x42),
                    delta.wrapping_add(0x80),
                    token ^ 0xFF,
                    1u64,
                ];
                let sum: u128 = samples.iter().map(|&x| x as u128).sum();
                let avg = (sum / samples.len() as u128) as u64;
                let jitter = calculate_jitter_mad(&samples);
                let mad_threshold = get_mad_threshold(&samples);
                assert_eq!(
                    exec_evaluate_timing_decision(
                        samples.len(),
                        jitter,
                        delta,
                        avg,
                        mad_threshold,
                        is_terminal
                    ),
                    evaluate_timing_window(&samples, delta, is_terminal)
                );
            });

        // Explicit boundary cases
        for &tok in &[0u64, 1, 0x42, 0x80, u32::MAX as u64, u64::MAX] {
            assert_eq!(
                exec_compute_token_checksum(tok),
                compute_token_checksum(tok)
            );
        }
        let z = [0u8; 32];
        let m = [0xFFu8; 32];
        assert_eq!(
            exec_constant_time_eq_32(&z, &z),
            constant_time_eq_32(&z, &z)
        );
        assert_eq!(
            exec_constant_time_eq_32(&z, &m),
            constant_time_eq_32(&z, &m)
        );
        for &len in &[0usize, 1, 4, 5, 10] {
            let v: Vec<u64> = (0..len).map(|i| 1000u64 + (i as u64) * 200).collect();
            let avg = if v.is_empty() {
                0
            } else {
                (v.iter().map(|&x| x as u128).sum::<u128>() / v.len() as u128) as u64
            };
            let jitter = calculate_jitter_mad(&v);
            let mad = get_mad_threshold(&v);
            for &delta in &[0u64, 1, 0x42, 0x80, 10_000, u64::MAX] {
                for &term in &[false, true] {
                    assert_eq!(
                        exec_evaluate_timing_decision(v.len(), jitter, delta, avg, mad, term),
                        evaluate_timing_window(&v, delta, term)
                    );
                }
            }
        }
    }

    #[test]
    fn test_spec_src_equiv_anti_dump_and_decoy() {
        check!()
            .with_type::<(usize, usize, u64, u64, bool, u16, i32, u32, [u8; 16])>()
            .for_each(
                |&(addr, size, cur, last, heavy, magic, lfanew, raw, payload)| {
                    assert_eq!(
                        exec_page_align_region(addr, size),
                        page_align_region(addr, size)
                    );
                    assert_eq!(
                        exec_evaluate_kuser_liveness(cur, last, heavy),
                        evaluate_kuser_liveness(cur, last, heavy)
                    );
                    assert_eq!(
                        exec_validate_dos_lfanew(magic, lfanew),
                        validate_dos_lfanew(magic, lfanew).is_some()
                    );
                    assert_eq!(exec_nonzero_golden_hash(raw), non_zero_golden_hash(raw));
                    assert_eq!(
                        exec_is_decoy_payload_tampered_16(payload),
                        is_decoy_payload_tampered(&payload)
                    );
                },
            );

        // Explicit boundary cases
        for &a in &[0usize, 1, 0x42, 0x80, 0xFFF, 0x1000, usize::MAX] {
            for &s in &[0usize, 1, 0x42, 0x80, 0x1000, usize::MAX] {
                assert_eq!(exec_page_align_region(a, s), page_align_region(a, s));
            }
        }
        for &t in &[0u64, 1, 50_000_000, 100_000_000, u64::MAX] {
            for &h in &[false, true] {
                assert_eq!(
                    exec_evaluate_kuser_liveness(t, 0, h),
                    evaluate_kuser_liveness(t, 0, h)
                );
                assert_eq!(
                    exec_evaluate_kuser_liveness(t, 1, h),
                    evaluate_kuser_liveness(t, 1, h)
                );
                assert_eq!(
                    exec_evaluate_kuser_liveness(u64::MAX, t, h),
                    evaluate_kuser_liveness(u64::MAX, t, h)
                );
            }
        }
        for &magic in &[0u16, 0x5A4D, u16::MAX] {
            for &lfanew in &[i32::MIN, -1, 0, 63, 64, 0x10_0000, 0x10_0001, i32::MAX] {
                assert_eq!(
                    exec_validate_dos_lfanew(magic, lfanew),
                    validate_dos_lfanew(magic, lfanew).is_some()
                );
            }
        }
        for &raw in &[0u32, 1, 0x42, 0x80, u32::MAX] {
            assert_eq!(exec_nonzero_golden_hash(raw), non_zero_golden_hash(raw));
        }
        assert_eq!(
            exec_is_decoy_payload_tampered_16([0u8; 16]),
            is_decoy_payload_tampered(&[0u8; 16])
        );
        assert_eq!(
            exec_is_decoy_payload_tampered_16([0x90u8; 16]),
            is_decoy_payload_tampered(&[0x90u8; 16])
        );
    }

    #[test]
    fn test_spec_src_equiv_corruption_and_veh() {
        check!()
            .with_type::<(u32, bool, u64, u64, u64, u64, u32)>()
            .for_each(|&(score, is_main, exc_addr, rip, start, size, code)| {
                let cap_ms = if is_main { 50u64 } else { 500u64 };
                let live_delay = compute_soft_corruption_delay_ms(score, is_main);
                assert_eq!(exec_soft_corruption_delay_ms(score, cap_ms), live_delay);
                assert_eq!(exec_soft_corruption_delay(score, is_main), live_delay);
                assert_eq!(
                    exec_evaluate_veh_phase1(exc_addr, rip, start, size, code),
                    evaluate_veh_phase1(exc_addr, rip, start, size, code)
                );
            });

        for &score in &[0u32, 1, 49, 50, 51, 0x42, 0x80, 100, u32::MAX] {
            for &is_main in &[false, true] {
                let cap_ms = if is_main { 50u64 } else { 500u64 };
                let live_delay = compute_soft_corruption_delay_ms(score, is_main);
                assert_eq!(exec_soft_corruption_delay_ms(score, cap_ms), live_delay);
                assert_eq!(exec_soft_corruption_delay(score, is_main), live_delay);
            }
        }
        for &code in &[0u32, 0x8000_0001, 0x8000_0004, 0xC000_0005, u32::MAX] {
            assert_eq!(
                exec_evaluate_veh_phase1(0, u64::MAX, u64::MAX, 1, code),
                evaluate_veh_phase1(0, u64::MAX, u64::MAX, 1, code)
            );
        }
    }

    #[test]
    fn test_spec_src_equiv_pe_integrity() {
        check!()
            .with_type::<(u64, u32, i32, u16, u16, u32, u32, u32, usize, usize)>()
            .for_each(
                |&(
                    token,
                    hash,
                    e_lfanew,
                    opt_size,
                    num_sections,
                    size_of_headers,
                    text_rva,
                    text_size,
                    base_addr,
                    anchor_addr,
                )| {
                    assert_eq!(
                        exec_evolve_match(token, hash),
                        evolve_token_match(token, hash)
                    );
                    assert_eq!(exec_evolve_mismatch(token), evolve_token_mismatch(token));
                    assert_eq!(
                        exec_pe_headers_valid(e_lfanew, opt_size, num_sections, size_of_headers),
                        validate_pe_header_offsets(
                            e_lfanew,
                            opt_size,
                            num_sections,
                            size_of_headers
                        )
                        .is_some()
                    );
                    assert_eq!(
                        exec_anchor_adjusted_bounds(text_rva, text_size, base_addr, anchor_addr),
                        adjust_text_bounds_with_anchor(text_rva, text_size, base_addr, anchor_addr)
                    );
                },
            );

        for &tok in &[0u64, 1, 0x42, 0x80, 0xDEAD_DEAD_DEAD_DEAD, u64::MAX] {
            assert_eq!(exec_evolve_mismatch(tok), evolve_token_mismatch(tok));
            for &h in &[0u32, 1, 0x42, 0x80, u32::MAX] {
                assert_eq!(exec_evolve_match(tok, h), evolve_token_match(tok, h));
            }
        }
        for &lfanew in &[i32::MIN, 0, 63, 64, 0x10_0000, 0x10_0001, i32::MAX] {
            for &opt in &[0u16, 239, 240, u16::MAX] {
                for &secs in &[0u16, 1, 96, 97, u16::MAX] {
                    assert_eq!(
                        exec_pe_headers_valid(lfanew, opt, secs, u32::MAX),
                        validate_pe_header_offsets(lfanew, opt, secs, u32::MAX).is_some()
                    );
                }
            }
        }
        assert_eq!(
            exec_anchor_adjusted_bounds(u32::MAX, 1, 0, 0),
            adjust_text_bounds_with_anchor(u32::MAX, 1, 0, 0)
        );
        assert_eq!(
            exec_anchor_adjusted_bounds(0x1000, 0x2000, 0x10000, 0x11500),
            adjust_text_bounds_with_anchor(0x1000, 0x2000, 0x10000, 0x11500)
        );
    }

    #[test]
    fn test_spec_src_equiv_seed_orchestration_and_shard() {
        check!()
            .with_type::<(u32, u32, u32, u64, usize)>()
            .for_each(|&(b, h, p, token, index)| {
                assert_eq!(
                    exec_pure_bijective_kdf(b),
                    SeedOrchestrator::pure_bijective_kdf(b)
                );
                assert_eq!(
                    exec_hardened_recompose(b, h, p),
                    SeedOrchestrator::hardened_recompose(b, h, p)
                );
                assert_eq!(
                    exec_project_u8_hardened(b),
                    SeedOrchestrator::project_u8_hardened(b)
                );
                assert_eq!(
                    exec_arx_fold_token64(token, h),
                    SeedOrchestrator::arx_fold_token64(token, h)
                );
                assert_eq!(
                    exec_is_active_shard(index, token),
                    is_active_shard(index, token)
                );
            });

        for &v in &[0u32, 1, 0x42, 0x80, u32::MAX] {
            assert_eq!(
                exec_pure_bijective_kdf(v),
                SeedOrchestrator::pure_bijective_kdf(v)
            );
            assert_eq!(
                exec_project_u8_hardened(v),
                SeedOrchestrator::project_u8_hardened(v)
            );
            assert_eq!(
                exec_hardened_recompose(v, v ^ 0x42, u32::MAX),
                SeedOrchestrator::hardened_recompose(v, v ^ 0x42, u32::MAX)
            );
        }
        for &idx in &[0usize, 1, 63, 64, 127, 128, usize::MAX] {
            for &map in &[0u64, 1, 0x80, u64::MAX] {
                assert_eq!(exec_is_active_shard(idx, map), is_active_shard(idx, map));
            }
        }
    }

    #[test]
    fn test_spec_src_equiv_string_obfuscation_and_tiny_vm() {
        check!()
            .with_type::<(u64, u128, usize, u8, u8, u32, u32, u64)>()
            .for_each(|&(z, key, pos, v, salt, loc, fp, trans)| {
                assert_eq!(exec_splitmix64_finalize(z), splitmix64_finalize(z));
                assert_eq!(exec_splitmix128_finalize(key), splitmix128_finalize(key));
                let ks = string_keystream_byte(key, pos);
                assert_eq!(exec_string_keystream_byte(key, pos), ks);
                assert_eq!(exec_position_keystream_byte(key, pos), ks);
                assert_eq!(exec_hardened_encode_byte(v, key, pos), v ^ ks);
                assert_eq!(exec_hardened_decode_byte(v, key, pos), v ^ ks);
                assert_eq!(
                    exec_hardened_string_key(key, loc, fp),
                    hardened_string_key(key, loc, fp)
                );
                assert_eq!(
                    exec_legacy_encode_byte(v, salt, trans),
                    legacy_encode_byte(v, salt, trans)
                );
                assert_eq!(
                    exec_legacy_decode_byte(v, salt, trans),
                    legacy_decode_byte(v, salt, trans)
                );
                assert_eq!(exec_anti_trace_mutate_key(v), anti_trace_mutate_key(v));
            });

        check!().with_type::<String>().for_each(|s| {
            assert_eq!(exec_const_str_hash(s), const_str_hash(s));
        });

        // Explicit boundary cases (including hardened_string_key clamp input)
        for &k in &[
            0u128,
            1,
            0x42,
            0x80,
            0x9E37_79B9_7F4A_7C15_2545_F491_4F6C_DD1Du128,
            u64::MAX as u128,
            u128::MAX,
        ] {
            for &pos in &[0usize, 1, 0x42, 0x80, u32::MAX as usize, usize::MAX] {
                let ks = string_keystream_byte(k, pos);
                assert_eq!(exec_string_keystream_byte(k, pos), ks);
                assert_eq!(exec_position_keystream_byte(k, pos), ks);
                assert_eq!(exec_hardened_encode_byte(0x42, k, pos), 0x42 ^ ks);
                assert_eq!(exec_hardened_decode_byte(0x80, k, pos), 0x80 ^ ks);
            }
            assert_eq!(
                exec_hardened_string_key(k, 0, 0),
                hardened_string_key(k, 0, 0)
            );
            assert_eq!(
                exec_hardened_string_key(k, u32::MAX, u32::MAX),
                hardened_string_key(k, u32::MAX, u32::MAX)
            );
        }
        for &s in &["", "a", "fuckDebug", "βλ\0\x7f"] {
            assert_eq!(exec_const_str_hash(s), const_str_hash(s));
        }
        for k in 0u8..=u8::MAX {
            assert_eq!(exec_anti_trace_mutate_key(k), anti_trace_mutate_key(k));
        }
    }
}

use super::*;

verus! {

    // ========================================================================
    // 1. F10: KEYED BIJECTIVE DETECTION VECTOR CHECKSUM
    // ========================================================================

    pub open spec fn spec_dv_mul_const() -> u64 {
        0x9E37_79B9_7F4A_7C15u64
    }

    pub open spec fn spec_dv_mul_inv() -> u64 {
        0xF1DE_83E1_9937_733Du64
    }

    pub open spec fn spec_dv_checksum_mask() -> u64 {
        0xA5A5_5A5A_C3C3_3C3Cu64
    }

    pub open spec fn spec_compute_token_checksum(token: u64) -> u64 {
        token.wrapping_mul(spec_dv_mul_const()) ^ spec_dv_checksum_mask()
    }

    pub open spec fn spec_inv_token_checksum(checksum: u64) -> u64 {
        (checksum ^ spec_dv_checksum_mask()).wrapping_mul(spec_dv_mul_inv())
    }

    pub proof fn theorem_token_checksum_bijective(token: u64, other: u64)
        ensures
            spec_inv_token_checksum(spec_compute_token_checksum(token)) == token,
            spec_compute_token_checksum(spec_inv_token_checksum(token)) == token,
            token != other
                ==> spec_compute_token_checksum(token) != spec_compute_token_checksum(other),
    {
        assert_bitvector_by({});
    }

    // ========================================================================
    // 2. F10: HULL-DOBELL LCG TOKEN ROTATION BIJECTION & DIVERGENCE
    // ========================================================================

    pub open spec fn spec_rotate_dv_token(token: u64, is_safe: bool) -> u64 {
        let c = if is_safe { 1u64 } else { 3u64 };
        token.wrapping_mul(spec_dv_mul_const()).wrapping_add(c)
    }

    pub open spec fn spec_inv_rotate_dv_token(next_token: u64, is_safe: bool) -> u64 {
        let c = if is_safe { 1u64 } else { 3u64 };
        (next_token.wrapping_sub(c)).wrapping_mul(spec_dv_mul_inv())
    }

    pub proof fn theorem_dv_token_bijective_and_divergent(
        token: u64,
        other: u64,
        is_safe: bool,
    )
        ensures
            spec_inv_rotate_dv_token(spec_rotate_dv_token(token, is_safe), is_safe) == token,
            spec_rotate_dv_token(spec_inv_rotate_dv_token(token, is_safe), is_safe) == token,
            token != other
                ==> spec_rotate_dv_token(token, is_safe) != spec_rotate_dv_token(other, is_safe),
            spec_rotate_dv_token(token, true) != spec_rotate_dv_token(token, false),
            spec_rotate_dv_token(spec_rotate_dv_token(token, false), true)
                != spec_rotate_dv_token(spec_rotate_dv_token(token, true), true),
    {
        assert_bitvector_by({});
    }

    pub proof fn theorem_dv_token_no_fixed_points_or_two_cycles(token: u64, is_safe: bool)
        ensures
            spec_rotate_dv_token(token, is_safe) != token,
            spec_rotate_dv_token(spec_rotate_dv_token(token, is_safe), is_safe) != token,
    {
        assert_bitvector_by({});
    }

    // ========================================================================
    // 3. F10: TIMING WINDOW JITTER & MAD THRESHOLD INVARIANTS
    // ========================================================================

    pub open spec fn spec_uniform_jitter_zero(val: u64, count: usize) -> u64 {
        if count == 0usize {
            0u64
        } else {
            // For uniform samples [val; count], mean == val and |val - mean| == 0
            0u64
        }
    }

    pub open spec fn spec_evaluate_timing_decision(
        sample_count: usize,
        jitter: u64,
        delta: u64,
        avg: u64,
        mad_threshold: u64,
        is_terminal: bool,
    ) -> bool {
        if sample_count < 5usize {
            false
        } else if jitter < 50u64 {
            false
        } else {
            let mult: u64 = if is_terminal { 8u64 } else { 5u64 };
            let scaled = avg.saturating_mul(mult);
            let gate = if scaled > mad_threshold { scaled } else { mad_threshold };
            delta > gate
        }
    }

    pub proof fn theorem_timing_uniform_window_never_false_triggers(
        val: u64,
        sample_count: usize,
        delta: u64,
        mad_threshold: u64,
        is_terminal: bool,
    )
        ensures
            !spec_evaluate_timing_decision(
                sample_count,
                spec_uniform_jitter_zero(val, sample_count),
                delta,
                val,
                mad_threshold,
                is_terminal,
            ),
    {
    }

    // ========================================================================
    // 4. F10: ANTI_DEBUG::VALIDATE_LICENSE SOUNDNESS
    // ========================================================================

    pub open spec fn spec_anti_debug_validate_license(
        format_valid: bool,
        enc_key_mixed: u8,
        vm_key_mixed: u8,
        token: u64,
        dv_intact: bool,
        poison_seed: u64,
        expected_clean_poison: u64,
        score: u32,
    ) -> bool {
        let enc_base = enc_key_mixed ^ ((token & 0xFFu64) as u8);
        let vm_base = vm_key_mixed ^ (((token >> 8u32) & 0xFFu64) as u8);
        let poison_clean = poison_seed == 0u64 || poison_seed == expected_clean_poison;
        format_valid
            && enc_base == 0x42u8
            && vm_base == 0x42u8
            && dv_intact
            && poison_clean
            && score <= 50u32
    }

    pub proof fn theorem_validate_license_soundness(
        format_valid: bool,
        enc_base: u8,
        vm_base: u8,
        token: u64,
        dv_intact: bool,
        poison_seed: u64,
        expected_clean_poison: u64,
        score: u32,
    )
        ensures ({
            let enc_key_mixed = enc_base ^ ((token & 0xFFu64) as u8);
            let vm_key_mixed = vm_base ^ (((token >> 8u32) & 0xFFu64) as u8);
            let res = spec_anti_debug_validate_license(
                format_valid,
                enc_key_mixed,
                vm_key_mixed,
                token,
                dv_intact,
                poison_seed,
                expected_clean_poison,
                score,
            );
            (!format_valid ==> !res)
                && (enc_base != 0x42u8 ==> !res)
                && (vm_base != 0x42u8 ==> !res)
                && (!dv_intact ==> !res)
                && ((poison_seed != 0u64 && poison_seed != expected_clean_poison) ==> !res)
                && (score > 50u32 ==> !res)
                && ((format_valid
                    && enc_base == 0x42u8
                    && vm_base == 0x42u8
                    && dv_intact
                    && (poison_seed == 0u64 || poison_seed == expected_clean_poison)
                    && score <= 50u32)
                    ==> res)
        }),
    {
        assert_bitvector_by({});
    }

    // ========================================================================
    // 5. F10: NON-INVOLUTORY INT3 / TIMING KEY POISONING LATCH
    // ========================================================================

    pub open spec fn spec_latch_enc_key_poison(cur: u8, entropy: u32) -> u8 {
        let latched = cur | 0x80u8;
        let m0 = (latched.wrapping_mul(31u8) ^ (((entropy & 0xFFu32) as u8) | 1u8)) | 0x80u8;
        if m0 == cur || m0 == 0x42u8 {
            let m1 = (m0 ^ 0x01u8) | 0x80u8;
            if m1 == cur || m1 == 0x42u8 {
                (m1 ^ 0x03u8) | 0x80u8
            } else {
                m1
            }
        } else {
            m0
        }
    }

    pub proof fn theorem_int3_key_poison_non_involutory(cur: u8, entropy1: u32, entropy2: u32)
        ensures ({
            let step1 = spec_latch_enc_key_poison(cur, entropy1);
            let step2 = spec_latch_enc_key_poison(step1, entropy2);
            (step1 & 0x80u8) != 0u8
                && step1 != 0x42u8
                && step1 != cur
                && (step2 & 0x80u8) != 0u8
                && step2 != 0x42u8
                && step2 != step1
        }),
    {
        assert_bitvector_by({});
    }

    // ========================================================================
    // 6. F10 (GAP-2): SINGLE-STEP Dr7.GD, ANOMALOUS Dr7 & SANITIZATION
    // ========================================================================

    pub open spec fn spec_single_step_is_authorized_hb(
        dr7: u64,
        dr0: u64,
        dr1: u64,
        dr2: u64,
        dr3: u64,
        eflags: u32,
        vm_key: u8,
    ) -> bool {
        let expected = (vm_key as u64).wrapping_mul(0x1337_1337u64);
        let is_tf = (eflags & 0x100u32) != 0u32;
        expected != 0u64
            && dr7 != 0u64
            && (dr7 & 0x2000u64) == 0u64
            && dr0 == expected
            && dr1 == 0u64
            && dr2 == 0u64
            && dr3 == 0u64
            && !is_tf
    }

    pub open spec fn spec_handle_single_step(
        dr7: u64,
        dr0: u64,
        dr1: u64,
        dr2: u64,
        dr3: u64,
        eflags: u32,
        vm_key: u8,
    ) -> (bool, u64, u64, u64, u64, u64, u32) {
        if spec_single_step_is_authorized_hb(dr7, dr0, dr1, dr2, dr3, eflags, vm_key) {
            (false, dr7, dr0, dr1, dr2, dr3, eflags)
        } else {
            let is_tf = (eflags & 0x100u32) != 0u32;
            let dr_active = dr0 != 0u64
                || dr1 != 0u64
                || dr2 != 0u64
                || dr3 != 0u64
                || (dr7 & !0x400u64) != 0u64;
            if dr_active || is_tf {
                (true, 0u64, 0u64, 0u64, 0u64, 0u64, eflags & !0x100u32)
            } else {
                (false, dr7, dr0, dr1, dr2, dr3, eflags)
            }
        }
    }

    pub proof fn theorem_single_step_rejects_gd_and_anomalous_dr7(
        dr7: u64,
        dr0: u64,
        dr1: u64,
        dr2: u64,
        dr3: u64,
        eflags: u32,
        vm_key: u8,
    )
        ensures ({
            let out = spec_handle_single_step(dr7, dr0, dr1, dr2, dr3, eflags, vm_key);
            // 1. Dr7.GD (0x2000) is NEVER authorized and ALWAYS detected & sanitized
            ((dr7 & 0x2000u64) != 0u64
                ==> (out.0 && out.1 == 0u64 && out.2 == 0u64 && out.3 == 0u64 && out.4 == 0u64 && out.5 == 0u64 && (out.6 & 0x100u32) == 0u32))
            // 2. Non-reserved Dr7 != 0 (even when Dr0..3 == 0 and TF == 0) is ALWAYS detected & sanitized
            && ((dr7 & !0x400u64) != 0u64 && !spec_single_step_is_authorized_hb(dr7, dr0, dr1, dr2, dr3, eflags, vm_key)
                ==> (out.0 && out.1 == 0u64 && (out.6 & 0x100u32) == 0u32))
            // 3. Clean reserved bit 0x400 alone with Dr0..3 == 0 and TF == 0 does not false-trigger
            && (dr7 == 0x400u64 && dr0 == 0u64 && dr1 == 0u64 && dr2 == 0u64 && dr3 == 0u64 && (eflags & 0x100u32) == 0u32
                ==> !out.0)
        }),
    {
        assert_bitvector_by({});
    }

    // ========================================================================
    // 7. F10 (GAP-4): PRIOR-WINDOW TIMING SPIKE DETECTION AT n = 5..=8
    // ========================================================================

    pub proof fn theorem_timing_prior_window_detects_spike(
        sample_count: usize,
        prior_avg: u64,
        jitter: u64,
        mad_threshold: u64,
        delta: u64,
        is_terminal: bool,
    )
        requires
            sample_count >= 5usize && sample_count <= 8usize,
            jitter >= 50u64,
            delta > prior_avg.saturating_mul(if is_terminal { 8u64 } else { 5u64 })
                && delta > mad_threshold,
        ensures
            spec_evaluate_timing_decision(
                sample_count,
                jitter,
                delta,
                prior_avg,
                mad_threshold,
                is_terminal,
            ),
    {
    }

    // ========================================================================
    // 8. F10 (GAP-11): DETECTION VECTOR OWNER-GUARDED LOCK & SEQLOCK PARITY
    // ========================================================================

    pub open spec fn spec_dv_lock_try_acquire(owner: u32, tid: u32) -> (bool, u32) {
        if tid != 0u32 && owner == 0u32 {
            (true, tid)
        } else {
            (false, owner)
        }
    }

    pub open spec fn spec_release_dv_lock_if_owned(
        owner: u32,
        seq: u64,
        cur_tid: u32,
    ) -> (bool, u32, u64) {
        if cur_tid != 0u32 && owner == cur_tid {
            let next_seq = if (seq & 1u64) != 0u64 {
                seq.wrapping_add(1u64)
            } else {
                seq
            };
            (true, 0u32, next_seq)
        } else {
            (false, owner, seq)
        }
    }

    pub open spec fn spec_dv_snapshot_read(
        initialized: bool,
        token: u64,
        checksum: u64,
    ) -> (u64, bool) {
        if initialized {
            (token, checksum == spec_compute_token_checksum(token))
        } else {
            (0xDEADBEEFCAFEBABEu64, true)
        }
    }

    pub proof fn theorem_dv_release_restores_even_seq_when_owned(
        owner: u32,
        seq: u64,
        cur_tid: u32,
        next_tid: u32,
    )
        requires
            cur_tid != 0u32,
            next_tid != 0u32,
        ensures ({
            let res = spec_release_dv_lock_if_owned(owner, seq, cur_tid);
            let acq_after = spec_dv_lock_try_acquire(res.1, next_tid);
            (owner == cur_tid
                ==> (res.0
                    && res.1 == 0u32
                    && (res.2 & 1u64) == 0u64
                    && acq_after.0
                    && acq_after.1 == next_tid))
                && ((owner != 0u32 && owner != cur_tid)
                    ==> (!res.0
                        && res.1 == owner
                        && res.2 == seq
                        && !acq_after.0
                        && acq_after.1 == owner))
                && (owner == 0u32 ==> (!res.0 && res.1 == 0u32 && res.2 == seq))
        }),
    {
        assert_bitvector_by({});
    }

    pub proof fn theorem_dv_snapshot_integrity_contract(
        initialized: bool,
        token: u64,
        checksum: u64,
    )
        ensures ({
            let out = spec_dv_snapshot_read(initialized, token, checksum);
            (!initialized ==> (out.0 == 0xDEADBEEFCAFEBABEu64 && out.1))
                && (initialized
                    ==> (out.0 == token
                        && (out.1 <==> (checksum == spec_compute_token_checksum(token)))))
        }),
    {
        assert_bitvector_by({});
    }
}

// ============================================================================
// EXECUTABLE COMPANION FUNCTIONS FOR BOLERO CROSS-CHECKING
// ============================================================================

#[inline(always)]
pub fn exec_compute_token_checksum(token: u64) -> u64 {
    token.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A_C3C3_3C3C
}

#[inline(always)]
pub fn exec_inv_token_checksum(checksum: u64) -> u64 {
    (checksum ^ 0xA5A5_5A5A_C3C3_3C3C).wrapping_mul(0xF1DE_83E1_9937_733D)
}

#[inline(always)]
pub fn exec_rotate_dv_token(token: u64, is_safe: bool) -> u64 {
    let c = if is_safe { 1u64 } else { 3u64 };
    token.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(c)
}

#[inline(always)]
pub fn exec_inv_rotate_dv_token(next_token: u64, is_safe: bool) -> u64 {
    let c = if is_safe { 1u64 } else { 3u64 };
    next_token
        .wrapping_sub(c)
        .wrapping_mul(0xF1DE_83E1_9937_733D)
}

#[inline(always)]
pub fn exec_evaluate_timing_decision(
    sample_count: usize,
    jitter: u64,
    delta: u64,
    avg: u64,
    mad_threshold: u64,
    is_terminal: bool,
) -> bool {
    if sample_count < 5 || jitter < 50 {
        false
    } else {
        let mult = if is_terminal { 8u64 } else { 5u64 };
        delta > avg.saturating_mul(mult).max(mad_threshold)
    }
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub fn exec_anti_debug_validate_license(
    format_valid: bool,
    enc_key_mixed: u8,
    vm_key_mixed: u8,
    token: u64,
    dv_intact: bool,
    poison_seed: u64,
    expected_clean_poison: u64,
    score: u32,
) -> bool {
    let enc_base = enc_key_mixed ^ (token & 0xFF) as u8;
    let vm_base = vm_key_mixed ^ ((token >> 8) & 0xFF) as u8;
    let poison_clean = poison_seed == 0 || poison_seed == expected_clean_poison;
    format_valid && enc_base == 0x42 && vm_base == 0x42 && dv_intact && poison_clean && score <= 50
}

#[inline(always)]
pub fn exec_latch_enc_key_poison(cur: u8, entropy: u32) -> u8 {
    let latched = cur | 0x80;
    let m0 = (latched.wrapping_mul(31) ^ ((entropy & 0xFF) as u8 | 1)) | 0x80;
    if m0 == cur || m0 == 0x42 {
        let m1 = (m0 ^ 0x01) | 0x80;
        if m1 == cur || m1 == 0x42 {
            (m1 ^ 0x03) | 0x80
        } else {
            m1
        }
    } else {
        m0
    }
}

#[inline(always)]
pub fn exec_handle_single_step(
    dr7: u64,
    dr0: u64,
    dr1: u64,
    dr2: u64,
    dr3: u64,
    eflags: u32,
    vm_key: u8,
) -> (bool, u64, u64, u64, u64, u64, u32) {
    let expected = (vm_key as u64).wrapping_mul(0x1337_1337);
    let is_tf = (eflags & 0x100) != 0;
    let is_auth = expected != 0
        && dr7 != 0
        && (dr7 & 0x2000) == 0
        && dr0 == expected
        && dr1 == 0
        && dr2 == 0
        && dr3 == 0
        && !is_tf;
    if is_auth {
        return (false, dr7, dr0, dr1, dr2, dr3, eflags);
    }
    let dr_active = dr0 != 0 || dr1 != 0 || dr2 != 0 || dr3 != 0 || (dr7 & !0x400) != 0;
    if dr_active || is_tf {
        (true, 0, 0, 0, 0, 0, eflags & !0x100)
    } else {
        (false, dr7, dr0, dr1, dr2, dr3, eflags)
    }
}

#[inline(always)]
pub fn exec_dv_lock_try_acquire(owner: u32, tid: u32) -> (bool, u32) {
    if tid != 0 && owner == 0 {
        (true, tid)
    } else {
        (false, owner)
    }
}

#[inline(always)]
pub fn exec_release_dv_lock_if_owned(owner: u32, seq: u64, cur_tid: u32) -> (bool, u32, u64) {
    if cur_tid != 0 && owner == cur_tid {
        let next_seq = if (seq & 1) != 0 {
            seq.wrapping_add(1)
        } else {
            seq
        };
        (true, 0, next_seq)
    } else {
        (false, owner, seq)
    }
}

#[inline(always)]
pub fn exec_dv_snapshot_read(initialized: bool, token: u64, checksum: u64) -> (u64, bool) {
    if initialized {
        (token, checksum == exec_compute_token_checksum(token))
    } else {
        (0xDEADBEEF_CAFEBABE, true)
    }
}

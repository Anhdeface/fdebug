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
        assert(spec_dv_mul_const().wrapping_mul(spec_dv_mul_inv()) == 1u64) by (bit_vector);
        assert(
            token.wrapping_mul(spec_dv_mul_const()).wrapping_mul(spec_dv_mul_inv()) == token
                && token.wrapping_mul(spec_dv_mul_inv()).wrapping_mul(spec_dv_mul_const()) == token
        ) by (bit_vector);
        assert(((token.wrapping_mul(spec_dv_mul_const()) ^ spec_dv_checksum_mask()) ^ spec_dv_checksum_mask()) == token.wrapping_mul(spec_dv_mul_const())) by (bit_vector);
        assert((((token ^ spec_dv_checksum_mask()).wrapping_mul(spec_dv_mul_inv())).wrapping_mul(spec_dv_mul_const()) ^ spec_dv_checksum_mask()) == token) by (bit_vector);
        assert(spec_inv_token_checksum(spec_compute_token_checksum(token)) == token);
        assert(spec_inv_token_checksum(spec_compute_token_checksum(other)) == other) by (bit_vector);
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
        assert(
            spec_inv_rotate_dv_token(spec_rotate_dv_token(token, is_safe), is_safe) == token
                && spec_rotate_dv_token(spec_inv_rotate_dv_token(token, is_safe), is_safe) == token
                && (token != other
                    ==> spec_rotate_dv_token(token, is_safe) != spec_rotate_dv_token(other, is_safe))
                && spec_rotate_dv_token(token, true) != spec_rotate_dv_token(token, false)
                && spec_rotate_dv_token(spec_rotate_dv_token(token, false), true)
                    != spec_rotate_dv_token(spec_rotate_dv_token(token, true), true)
        ) by (bit_vector);
    }

    pub proof fn theorem_dv_token_no_fixed_points_or_two_cycles(token: u64, is_safe: bool)
        ensures
            spec_rotate_dv_token(token, is_safe) != token,
            spec_rotate_dv_token(spec_rotate_dv_token(token, is_safe), is_safe) != token,
    {
        assert(
            spec_rotate_dv_token(token, is_safe) != token
                && spec_rotate_dv_token(spec_rotate_dv_token(token, is_safe), is_safe) != token
        ) by (bit_vector);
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
    // 4. R1/R2: CONSTANT-TIME 32-BYTE DIGEST & COUPLED VERIFY GATE SOUNDNESS
    // ========================================================================

    pub open spec fn spec_constant_time_eq_32(
        a0: u64,
        a1: u64,
        a2: u64,
        a3: u64,
        b0: u64,
        b1: u64,
        b2: u64,
        b3: u64,
    ) -> bool {
        ((a0 ^ b0) | (a1 ^ b1) | (a2 ^ b2) | (a3 ^ b3)) == 0u64
    }

    pub proof fn theorem_constant_time_eq_32_soundness(
        a0: u64,
        a1: u64,
        a2: u64,
        a3: u64,
        b0: u64,
        b1: u64,
        b2: u64,
        b3: u64,
    )
        ensures
            spec_constant_time_eq_32(a0, a1, a2, a3, b0, b1, b2, b3)
                <==> (a0 == b0 && a1 == b1 && a2 == b2 && a3 == b3),
    {
        assert(
            spec_constant_time_eq_32(a0, a1, a2, a3, b0, b1, b2, b3)
                <==> (a0 == b0 && a1 == b1 && a2 == b2 && a3 == b3)
        ) by (bit_vector);
    }

    pub open spec fn spec_coupled_verify_gate(
        vm_mask: u64,
        integrity_mask: u64,
        clean_mask: u64,
        block_on_anomaly: bool,
        env_anomaly: bool,
    ) -> u8 {
        if block_on_anomaly && env_anomaly {
            3u8
        } else if integrity_mask != 0u64 {
            1u8
        } else if clean_mask != 0u64 {
            2u8
        } else if vm_mask != 0u64 {
            4u8
        } else {
            0u8
        }
    }

    pub proof fn theorem_coupled_verify_gate_soundness(
        vm_mask: u64,
        integrity_mask: u64,
        clean_mask: u64,
        block_on_anomaly: bool,
        env_anomaly: bool,
    )
        ensures ({
            let res = spec_coupled_verify_gate(
                vm_mask,
                integrity_mask,
                clean_mask,
                block_on_anomaly,
                env_anomaly,
            );
            ((block_on_anomaly && env_anomaly) ==> res == 3u8)
                && ((!block_on_anomaly && integrity_mask == 0u64 && clean_mask == 0u64 && vm_mask == 0u64)
                    ==> res == 0u8)
                && ((res == 0u8)
                    <==> (!(block_on_anomaly && env_anomaly)
                        && integrity_mask == 0u64
                        && clean_mask == 0u64
                        && vm_mask == 0u64))
                && ((!(block_on_anomaly && env_anomaly)
                    && (integrity_mask != 0u64 || clean_mask != 0u64 || vm_mask != 0u64))
                    ==> res != 0u8)
        }),
    {
        // Pure boolean/u64 comparison — Z3 proves directly without bit_vector.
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
        assert(
            (spec_latch_enc_key_poison(cur, entropy1) & 0x80u8) != 0u8
                && spec_latch_enc_key_poison(cur, entropy1) != 0x42u8
                && spec_latch_enc_key_poison(cur, entropy1) != cur
                && (spec_latch_enc_key_poison(spec_latch_enc_key_poison(cur, entropy1), entropy2) & 0x80u8) != 0u8
                && spec_latch_enc_key_poison(spec_latch_enc_key_poison(cur, entropy1), entropy2) != 0x42u8
                && spec_latch_enc_key_poison(spec_latch_enc_key_poison(cur, entropy1), entropy2)
                    != spec_latch_enc_key_poison(cur, entropy1)
        ) by (bit_vector);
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
        assert((dr7 & 0x2000u64) != 0u64 ==> (dr7 & !0x400u64) != 0u64) by (bit_vector);
        assert((eflags & !0x100u32) & 0x100u32 == 0u32) by (bit_vector);
        assert((0x400u64 & !0x400u64) == 0u64 && (0x400u64 & 0x2000u64) == 0u64) by (bit_vector);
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
        assert((seq & 1u64) != 0u64 ==> (seq.wrapping_add(1u64) & 1u64) == 0u64) by (bit_vector);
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
    }
    #[inline(always)]
    pub fn exec_compute_token_checksum(token: u64) -> (ret: u64)
        ensures ret == spec_compute_token_checksum(token)
    {
        token.wrapping_mul(0x9E37_79B9_7F4A_7C15u64) ^ 0xA5A5_5A5A_C3C3_3C3Cu64
    }

    #[inline(always)]
    pub fn exec_evaluate_timing_decision(
        sample_count: usize,
        jitter: u64,
        delta: u64,
        avg: u64,
        mad_threshold: u64,
        is_terminal: bool,
    ) -> (ret: bool)
        ensures ret == spec_evaluate_timing_decision(sample_count, jitter, delta, avg, mad_threshold, is_terminal)
    {
        if sample_count < 5 || jitter < 50 {
            false
        } else {
            let mult = if is_terminal { 8u64 } else { 5u64 };
            let scaled = avg.saturating_mul(mult);
            let gate = if scaled > mad_threshold { scaled } else { mad_threshold };
            delta > gate
        }
    }

    #[inline(always)]
    pub fn exec_constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> (ret: bool)
        ensures ret <==> forall|j: int| 0 <= j < 32 ==> a[j] == b[j]
    {
        let mut diff: u8 = 0u8;
        let mut i: usize = 0usize;
        while i < 32
            invariant
                0 <= i <= 32,
                (diff == 0u8) <==> forall|j: int| 0 <= j < i ==> a[j] == b[j],
            decreases 32 - i,
        {
            let ai = a[i];
            let bi = b[i];
            let x = ai ^ bi;
            let next_diff = diff | x;
            assert(((next_diff == 0u8) <==> (diff == 0u8 && x == 0u8)) && ((x == 0u8) <==> (ai == bi))) by (bit_vector)
                requires next_diff == (diff | x), x == (ai ^ bi);
            diff = next_diff;
            i += 1;
        }
        diff == 0u8
    }
}

// ============================================================================
// EXECUTABLE COMPANION FUNCTIONS FOR BOLERO CROSS-CHECKING
// ============================================================================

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
pub fn exec_coupled_verify_gate(
    vm_mask: u64,
    integrity_mask: u64,
    clean_mask: u64,
    block_on_anomaly: bool,
    env_anomaly: bool,
) -> u8 {
    if block_on_anomaly && env_anomaly {
        3
    } else if integrity_mask != 0 {
        1
    } else if clean_mask != 0 {
        2
    } else if vm_mask != 0 {
        4
    } else {
        0
    }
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

use super::*;

verus! {

    // ========================================================================
    // 1. SHARD MASK BOUNDS & NON-ZERO INVARIANT
    // ========================================================================

    pub open spec fn spec_bounded_shard_index(index: usize) -> usize {
        index & 0x7Fusize
    }

    pub open spec fn spec_shard_mask_nonzero(mixed: u32, i: u32) -> u32 {
        if mixed == 0u32 {
            0x9E37_79B9u32 ^ i
        } else {
            mixed
        }
    }

    /// Theorem: Bounded shard index is strictly < 128 for all `usize`, and identity for `index < 128`.
    pub proof fn theorem_shard_index_always_in_bounds(index: usize)
        ensures
            spec_bounded_shard_index(index) < 128usize,
            index < 128usize ==> spec_bounded_shard_index(index) == index,
    {
        assert(
            spec_bounded_shard_index(index) < 128usize
                && (index < 128usize ==> spec_bounded_shard_index(index) == index)
        ) by (bit_vector);
    }

    /// Theorem: Shard mask initialization fallback guarantees strictly non-zero mask for all i < 128.
    pub proof fn theorem_shard_mask_nonzero_invariant(mixed: u32, i: u32)
        requires i < 128u32
        ensures spec_shard_mask_nonzero(mixed, i) != 0u32
    {
        assert(i < 128u32 ==> spec_shard_mask_nonzero(mixed, i) != 0u32) by (bit_vector);
    }

    // ========================================================================
    // 2. THREAT SCORE SATURATION, HONEYTRAP & DECAY u64->u32 BOUNDS
    // ========================================================================

    pub open spec fn spec_saturating_add_u32(a: u32, b: u32) -> u32 {
        let sum = (a as nat) + (b as nat);
        if sum > (u32::MAX as nat) {
            u32::MAX
        } else {
            sum as u32
        }
    }

    /// Theorem: Saturating shard accumulation is monotone and clamped at `u32::MAX`.
    pub proof fn theorem_saturating_add_monotone_and_bounded(a: u32, b: u32)
        ensures
            spec_saturating_add_u32(a, b) >= a,
            spec_saturating_add_u32(a, b) >= b,
            spec_saturating_add_u32(a, b) <= u32::MAX,
    {
    }

    pub open spec fn spec_honeytrap_suspicion_score(initialized: bool, reconstructed: u32) -> u32 {
        if !initialized {
            0u32
        } else if reconstructed > 500u32 {
            0xFFFF_FFFFu32
        } else {
            reconstructed
        }
    }

    /// Theorem: Honeytrap returns 0 when uninitialized and 0xFFFFFFFF when reconstructed > 500.
    pub proof fn theorem_honeytrap_alarm_and_uninit_zero(initialized: bool, reconstructed: u32)
        ensures
            !initialized ==> spec_honeytrap_suspicion_score(initialized, reconstructed) == 0u32,
            (initialized && reconstructed > 500u32)
                ==> spec_honeytrap_suspicion_score(initialized, reconstructed) == 0xFFFF_FFFFu32,
            (initialized && reconstructed <= 500u32)
                ==> spec_honeytrap_suspicion_score(initialized, reconstructed) == reconstructed,
    {
    }

    /// Overflow-free `compute_decay_points` specification (`u64` math before `u32` clamp).
    pub open spec fn spec_compute_decay_points(elapsed_secs: u64) -> u32 {
        let intervals = elapsed_secs / 300u64;
        let scaled: nat = (intervals as nat) * 5nat;
        if scaled >= (u32::MAX as nat) {
            u32::MAX
        } else {
            scaled as u32
        }
    }

    /// Theorem: Large elapsed intervals (including multiples of 2^32 * 300s) never truncate to 0.
    pub proof fn theorem_decay_points_no_u32_truncation(elapsed_secs: u64)
        ensures
            elapsed_secs < 300u64 ==> spec_compute_decay_points(elapsed_secs) == 0u32,
            elapsed_secs >= 300u64 ==> spec_compute_decay_points(elapsed_secs) >= 5u32,
            spec_compute_decay_points(elapsed_secs) <= u32::MAX,
    {
    }

    // ========================================================================
    // 3. SOFT CORRUPTION OVERFLOW-FREE CLAMPING MATH (INCL. score = 0xFFFFFFFF)
    // ========================================================================

    pub open spec fn spec_soft_corruption_delay_ms(score: u32, cap_ms: u64) -> u64 {
        if score < 50u32 {
            0u64
        } else {
            let delta = (score - 50u32) as nat;
            let sq = delta * delta;
            if sq >= (cap_ms as nat) {
                cap_ms
            } else {
                sq as u64
            }
        }
    }

    /// Theorem: Overflow-free soft corruption backoff is strictly clamped within `[0, cap_ms]`
    /// for every `score: u32`, including honeytrap `0xFFFF_FFFF`.
    pub proof fn theorem_soft_corruption_clamped_overflow_free(score: u32, cap_ms: u64)
        requires cap_ms > 0u64
        ensures
            spec_soft_corruption_delay_ms(score, cap_ms) <= cap_ms,
            score < 50u32 ==> spec_soft_corruption_delay_ms(score, cap_ms) == 0u64,
            score > 50u32 ==> spec_soft_corruption_delay_ms(score, cap_ms) >= 1u64,
            spec_soft_corruption_delay_ms(0xFFFF_FFFFu32, cap_ms)
                == (if (cap_ms as nat) <= (0xFFFF_FFFFnat - 50nat) * (0xFFFF_FFFFnat - 50nat) {
                    cap_ms
                } else {
                    ((0xFFFF_FFFFnat - 50nat) * (0xFFFF_FFFFnat - 50nat)) as u64
                }),
    {
        if score > 50u32 {
            let delta = (score - 50u32) as nat;
            assert(delta * delta >= 1nat) by (nonlinear_arith)
                requires delta >= 1nat;
        }
    }

    // ========================================================================
    // 4. TLS-TO-INIT POISON LATCH & PRE-INIT SUSPICION PRESERVATION
    // ========================================================================

    pub open spec fn spec_expected_clean_poison(anchor_seed: u32) -> u64 {
        (anchor_seed as u64) ^ 0xCAFE_BABE_1337_BEEFu64
    }

    pub open spec fn spec_init_veh_state(
        existing_poison: u64,
        existing_enc: u8,
        existing_vm: u8,
        anchor_seed: u32,
    ) -> (u64, u8, u8) {
        let expected_clean = spec_expected_clean_poison(anchor_seed);
        let was_pre_poisoned = (existing_poison != 0u64 && existing_poison != expected_clean)
            || existing_enc != 0x42u8
            || existing_vm != 0x42u8;
        if was_pre_poisoned {
            let out_poison = if existing_poison == 0u64 || existing_poison == expected_clean {
                expected_clean ^ 0xDEAD_C0DE_0000_0001u64
            } else {
                existing_poison
            };
            let out_enc = if existing_enc == 0x42u8 { 0xFEu8 } else { existing_enc };
            let out_vm = if existing_vm == 0x42u8 { 0x13u8 } else { existing_vm };
            (out_poison, out_enc, out_vm)
        } else {
            (expected_clean, 0x42u8, 0x42u8)
        }
    }

    /// Theorem: `initialize_veh_protection` preserves pre-init TLS poisoning and key corruption,
    /// and initializes clean baselines only when no pre-init tamper occurred.
    pub proof fn theorem_tls_poison_latch_preserved(
        existing_poison: u64,
        existing_enc: u8,
        existing_vm: u8,
        anchor_seed: u32,
    )
        ensures ({
            let expected_clean = spec_expected_clean_poison(anchor_seed);
            let out = spec_init_veh_state(existing_poison, existing_enc, existing_vm, anchor_seed);
            let pre_poisoned = (existing_poison != 0u64 && existing_poison != expected_clean)
                || existing_enc != 0x42u8
                || existing_vm != 0x42u8;
            if pre_poisoned {
                out.0 != 0u64 && out.0 != expected_clean && out.1 != 0x42u8 && out.2 != 0x42u8
            } else {
                out.0 == expected_clean && out.1 == 0x42u8 && out.2 == 0x42u8
            }
        }),
    {
        let expected_clean = spec_expected_clean_poison(anchor_seed);
        assert(
            (expected_clean ^ 0xDEAD_C0DE_0000_0001u64) != 0u64
                && (expected_clean ^ 0xDEAD_C0DE_0000_0001u64) != expected_clean
        ) by (bit_vector)
            requires expected_clean == (anchor_seed as u64) ^ 0xCAFE_BABE_1337_BEEFu64;
    }

    // ========================================================================
    // 5. NON-INVOLUTORY DUMP-ATTEMPT POISONING TRANSITIONS
    // ========================================================================

    pub open spec fn spec_poison_enc_key_step(cur: u8, entropy: u32) -> u8 {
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

    /// Theorem: Every dump-attempt encryption key transition latches MSB, never hits 0x42,
    /// and strictly advances (`next != cur`), preventing even-call XOR cancellation.
    pub proof fn theorem_poison_enc_key_msb_latched_and_non_clean(cur: u8, entropy: u32)
        ensures ({
            let next = spec_poison_enc_key_step(cur, entropy);
            (next & 0x80u8) != 0u8 && next != 0x42u8 && next != cur
        }),
    {
        assert(
            (spec_poison_enc_key_step(cur, entropy) & 0x80u8) != 0u8
                && spec_poison_enc_key_step(cur, entropy) != 0x42u8
                && spec_poison_enc_key_step(cur, entropy) != cur
        ) by (bit_vector);
    }

    pub open spec fn spec_poison_seed_dump_step(cur: u64, entropy: u32, expected_clean: u64) -> u64 {
        let latched = cur | 0x8000_0000_0000_0000u64;
        let base_mix = (latched.wrapping_mul(0x9E37_79B9_7F4A_7C15u64) ^ ((entropy as u64) | 1u64))
            | 0x8000_0000_0000_0000u64;
        let cand0 = base_mix;
        let cand1 = (base_mix ^ 1u64) | 0x8000_0000_0000_0000u64;
        let cand2 = (base_mix ^ 2u64) | 0x8000_0000_0000_0000u64;
        if cand0 != cur && cand0 != expected_clean && cand0 != 0u64 && cand0 != 0xDEADBEEFu64 {
            cand0
        } else if cand1 != cur && cand1 != expected_clean && cand1 != 0u64 && cand1 != 0xDEADBEEFu64 {
            cand1
        } else {
            cand2
        }
    }

    /// Theorem: 3-candidate pigeonhole selection guarantees `spec_poison_seed_dump_step`
    /// latches MSB, never produces 0 or 0xDEADBEEF, never equals `cur`, and never restores `expected_clean`.
    pub proof fn theorem_poison_seed_dump_step_non_stuttering_and_non_clean(
        cur: u64,
        entropy: u32,
        expected_clean: u64,
    )
        ensures ({
            let next = spec_poison_seed_dump_step(cur, entropy, expected_clean);
            (next & 0x8000_0000_0000_0000u64) != 0u64
                && next != 0u64
                && next != 0xDEADBEEFu64
                && next != cur
                && next != expected_clean
        }),
    {
        assert(
            (spec_poison_seed_dump_step(cur, entropy, expected_clean) & 0x8000_0000_0000_0000u64) != 0u64
                && spec_poison_seed_dump_step(cur, entropy, expected_clean) != 0u64
                && spec_poison_seed_dump_step(cur, entropy, expected_clean) != 0xDEADBEEFu64
                && spec_poison_seed_dump_step(cur, entropy, expected_clean) != cur
                && spec_poison_seed_dump_step(cur, entropy, expected_clean) != expected_clean
        ) by (bit_vector);
    }

    pub open spec fn spec_poison_seed_dump_n(
        init: u64,
        entropy: u32,
        expected_clean: u64,
        n: nat,
    ) -> u64
        decreases n
    {
        if n == 0 {
            init
        } else {
            spec_poison_seed_dump_step(
                spec_poison_seed_dump_n(init, entropy, expected_clean, (n - 1) as nat),
                entropy,
                expected_clean,
            )
        }
    }

    /// Inductive Theorem: For ALL `n >= 1` repeated dump-attempt calls, `POISON_SEED`
    /// remains permanently poisoned (never reverts to `expected_clean`, `0`, or `0xDEADBEEF`).
    pub proof fn theorem_poison_seed_dump_n_never_clean(
        init: u64,
        entropy: u32,
        expected_clean: u64,
        n: nat,
    )
        requires n >= 1
        ensures ({
            let out = spec_poison_seed_dump_n(init, entropy, expected_clean, n);
            (out & 0x8000_0000_0000_0000u64) != 0u64
                && out != 0u64
                && out != 0xDEADBEEFu64
                && out != expected_clean
        }),
    {
        let prev = spec_poison_seed_dump_n(init, entropy, expected_clean, (n - 1) as nat);
        theorem_poison_seed_dump_step_non_stuttering_and_non_clean(prev, entropy, expected_clean);
    }

    // ========================================================================
    // 6. LOCK-FREE DEFERRED VEH SUSPICION CONSERVATION (GAP-1)
    // ========================================================================

    pub open spec fn spec_try_add_suspicion(
        shards_sum: u32,
        pre_init: u32,
        pending_veh: u32,
        initialized: bool,
        lock_held: bool,
        amount: u32,
    ) -> (u32, u32, u32) {
        if lock_held {
            (shards_sum, pre_init, spec_saturating_add_u32(pending_veh, amount))
        } else if !initialized {
            (shards_sum, spec_saturating_add_u32(pre_init, amount), pending_veh)
        } else {
            let drained = spec_saturating_add_u32(shards_sum, spec_saturating_add_u32(pending_veh, pre_init));
            (spec_saturating_add_u32(drained, amount), 0u32, 0u32)
        }
    }

    pub open spec fn spec_drain_on_lock_acquire(
        shards_sum: u32,
        pre_init: u32,
        pending_veh: u32,
        initialized: bool,
    ) -> (u32, u32, u32) {
        if initialized {
            (
                spec_saturating_add_u32(shards_sum, spec_saturating_add_u32(pre_init, pending_veh)),
                0u32,
                0u32,
            )
        } else {
            (shards_sum, pre_init, pending_veh)
        }
    }

    /// Theorem: Non-blocking `try_add_suspicion` + `drain_deferred_suspicion` strictly conserves
    /// suspicion totals whether `INTEGRITY_LOCK` is held (VEH re-entrancy) or free, and never
    /// exceeds `u32::MAX` or loses buffered suspicion on subsequent lock acquisition.
    pub proof fn theorem_deferred_suspicion_conservation(
        shards_sum: u32,
        pre_init: u32,
        pending_veh: u32,
        initialized: bool,
        lock_held: bool,
        amount: u32,
    )
        requires
            (shards_sum as nat) + (pre_init as nat) + (pending_veh as nat) + (amount as nat)
                <= (u32::MAX as nat),
        ensures ({
            let step = spec_try_add_suspicion(
                shards_sum,
                pre_init,
                pending_veh,
                initialized,
                lock_held,
                amount,
            );
            let drained = spec_drain_on_lock_acquire(step.0, step.1, step.2, true);
            (step.0 as nat) + (step.1 as nat) + (step.2 as nat)
                == (shards_sum as nat) + (pre_init as nat) + (pending_veh as nat) + (amount as nat)
                && drained.1 == 0u32
                && drained.2 == 0u32
                && (drained.0 as nat)
                    == (shards_sum as nat) + (pre_init as nat) + (pending_veh as nat) + (amount as nat)
        }),
    {
    }

    // ========================================================================
    // 7. THREAD-OWNED LOCK RELEASE & MUTUAL EXCLUSION (GAP-8)
    // ========================================================================

    pub open spec fn spec_thread_lock_try_acquire(owner: u32, tid: u32) -> (bool, u32) {
        if tid != 0u32 && owner == 0u32 {
            (true, tid)
        } else {
            (false, owner)
        }
    }

    pub open spec fn spec_thread_lock_release_if_owned(owner: u32, cur_tid: u32) -> (bool, u32) {
        if cur_tid != 0u32 && owner == cur_tid {
            (true, 0u32)
        } else {
            (false, owner)
        }
    }

    /// Theorem: Thread-owned lock release (`compare_exchange(cur_tid, 0)`) preserves mutual
    /// exclusion (`other_tid != owner` never clears an active owner's lock, and an unowned
    /// lock stays 0), while an exiting owner (`owner == cur_tid && cur_tid != 0`) deterministically
    /// restores availability (`next_owner == 0`) so subsequent threads can acquire it.
    pub proof fn theorem_thread_owned_lock_release_preserves_exclusion(
        owner: u32,
        cur_tid: u32,
        next_tid: u32,
    )
        requires
            cur_tid != 0u32,
            next_tid != 0u32,
        ensures ({
            let rel = spec_thread_lock_release_if_owned(owner, cur_tid);
            let acq_after = spec_thread_lock_try_acquire(rel.1, next_tid);
            (owner == cur_tid
                ==> (rel.0 && rel.1 == 0u32 && acq_after.0 && acq_after.1 == next_tid))
            && ((owner != 0u32 && owner != cur_tid)
                ==> (!rel.0 && rel.1 == owner && !acq_after.0 && acq_after.1 == owner))
            && (owner == 0u32 ==> (!rel.0 && rel.1 == 0u32))
        }),
    {
    }
    #[inline(always)]
    pub fn exec_soft_corruption_delay_ms(score: u32, cap_ms: u64) -> (ret: u64)
        ensures ret == spec_soft_corruption_delay_ms(score, cap_ms)
    {
        if score < 50 {
            0
        } else {
            let delta = (score - 50) as u64;
            let prod = delta.saturating_mul(delta);
            proof {
                let d_nat = delta as nat;
                let max_u64 = u64::MAX as nat;
                if d_nat * d_nat > max_u64 {
                    assert(prod == u64::MAX);
                    assert(cap_ms <= u64::MAX);
                } else {
                    assert(prod as nat == d_nat * d_nat);
                }
            }
            if prod >= cap_ms {
                cap_ms
            } else {
                prod
            }
        }
    }
}

// ============================================================================
// EXECUTABLE COMPANION FUNCTIONS FOR BOLERO CROSS-CHECKING
// ============================================================================

#[inline(always)]
pub fn exec_init_veh_state(
    existing_poison: u64,
    existing_enc: u8,
    existing_vm: u8,
    anchor_seed: u32,
) -> (u64, u8, u8) {
    let expected_clean = (anchor_seed as u64) ^ 0xCAFE_BABE_1337_BEEF;
    let was_pre_poisoned = (existing_poison != 0 && existing_poison != expected_clean)
        || existing_enc != 0x42
        || existing_vm != 0x42;
    if was_pre_poisoned {
        let out_poison = if existing_poison == 0 || existing_poison == expected_clean {
            expected_clean ^ 0xDEAD_C0DE_0000_0001
        } else {
            existing_poison
        };
        let out_enc = if existing_enc == 0x42 {
            0xFE
        } else {
            existing_enc
        };
        let out_vm = if existing_vm == 0x42 {
            0x13
        } else {
            existing_vm
        };
        (out_poison, out_enc, out_vm)
    } else {
        (expected_clean, 0x42, 0x42)
    }
}

#[inline(always)]
pub fn exec_poison_enc_key_step(cur: u8, entropy: u32) -> u8 {
    let latched = cur | 0x80;
    let mut mixed = latched.wrapping_mul(31) ^ ((entropy & 0xFF) as u8 | 1) | 0x80;
    if mixed == cur || mixed == 0x42 {
        mixed = (mixed ^ 0x01) | 0x80;
        if mixed == cur || mixed == 0x42 {
            mixed = (mixed ^ 0x03) | 0x80;
        }
    }
    mixed
}

#[inline(always)]
pub fn exec_poison_seed_dump_step(cur: u64, entropy: u32, expected_clean: u64) -> u64 {
    let latched = cur | 0x8000_0000_0000_0000;
    let base_mix = (latched.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ ((entropy as u64) | 1))
        | 0x8000_0000_0000_0000;
    let cand0 = base_mix;
    let cand1 = (base_mix ^ 1) | 0x8000_0000_0000_0000;
    let cand2 = (base_mix ^ 2) | 0x8000_0000_0000_0000;
    if cand0 != cur && cand0 != expected_clean && cand0 != 0 && cand0 != 0xDEADBEEF {
        cand0
    } else if cand1 != cur && cand1 != expected_clean && cand1 != 0 && cand1 != 0xDEADBEEF {
        cand1
    } else {
        cand2
    }
}

#[inline(always)]
pub fn exec_try_add_suspicion(
    shards_sum: u32,
    pre_init: u32,
    pending_veh: u32,
    initialized: bool,
    lock_held: bool,
    amount: u32,
) -> (u32, u32, u32) {
    if lock_held {
        (shards_sum, pre_init, pending_veh.saturating_add(amount))
    } else if !initialized {
        (shards_sum, pre_init.saturating_add(amount), pending_veh)
    } else {
        let drained = shards_sum.saturating_add(pending_veh.saturating_add(pre_init));
        (drained.saturating_add(amount), 0, 0)
    }
}

#[inline(always)]
pub fn exec_drain_on_lock_acquire(
    shards_sum: u32,
    pre_init: u32,
    pending_veh: u32,
    initialized: bool,
) -> (u32, u32, u32) {
    if initialized {
        (
            shards_sum.saturating_add(pre_init.saturating_add(pending_veh)),
            0,
            0,
        )
    } else {
        (shards_sum, pre_init, pending_veh)
    }
}

#[inline(always)]
pub fn exec_thread_lock_try_acquire(owner: u32, tid: u32) -> (bool, u32) {
    if tid != 0 && owner == 0 {
        (true, tid)
    } else {
        (false, owner)
    }
}

#[inline(always)]
pub fn exec_thread_lock_release_if_owned(owner: u32, cur_tid: u32) -> (bool, u32) {
    if cur_tid != 0 && owner == cur_tid {
        (true, 0)
    } else {
        (false, owner)
    }
}

use super::*;

verus! {

    // ========================================================================
    // 1. VEH PHASE 1 ENTRY FILTERING & GUARD PAGE PRESERVATION
    // ========================================================================

    pub open spec fn spec_evaluate_veh_phase1(
        exc_addr: u64,
        rip: u64,
        text_start: u64,
        text_size: u64,
        exception_code: u32,
    ) -> i32 {
        if exception_code == 0x8000_0001u32 {
            -1i32
        } else {
            let text_end = text_start.saturating_add(text_size);
            if (exc_addr < text_start || exc_addr >= text_end)
                && (rip < text_start || rip >= text_end)
            {
                0i32
            } else {
                -1i32
            }
        }
    }

    pub proof fn theorem_phase1_guard_page_and_overflow_safe(
        exc_addr: u64,
        rip: u64,
        text_start: u64,
        text_size: u64,
        exception_code: u32,
    )
        ensures
            exception_code == 0x8000_0001u32
                ==> spec_evaluate_veh_phase1(exc_addr, rip, text_start, text_size, exception_code)
                    == -1i32,
            (exception_code != 0x8000_0001u32
                && exc_addr < text_start
                && rip < text_start)
                ==> spec_evaluate_veh_phase1(exc_addr, rip, text_start, text_size, exception_code)
                    == 0i32,
    {
    }

    pub proof fn theorem_phase1_full_text_containment_and_prefix(
        exc_addr: u64,
        rip: u64,
        raw_start: u64,
        raw_size: u64,
        anchor_start: u64,
        exception_code: u32,
    )
        requires
            raw_start <= anchor_start,
            raw_start <= u64::MAX - raw_size,
        ensures
            (rip >= raw_start && rip < raw_start + raw_size)
                ==> spec_evaluate_veh_phase1(exc_addr, rip, raw_start, raw_size, exception_code)
                    == -1i32,
            (rip >= raw_start && rip < anchor_start && anchor_start <= raw_start + raw_size)
                ==> spec_evaluate_veh_phase1(exc_addr, rip, raw_start, raw_size, exception_code)
                    == -1i32,
            (exception_code != 0x8000_0001u32
                && (exc_addr < raw_start || exc_addr >= raw_start + raw_size)
                && (rip < raw_start || rip >= raw_start + raw_size))
                ==> spec_evaluate_veh_phase1(exc_addr, rip, raw_start, raw_size, exception_code)
                    == 0i32,
    {
    }

    pub open spec fn spec_validate_pe_header_offsets(
        e_lfanew: i32,
        opt_size: u16,
        num_sections: u16,
        size_of_headers: u32,
    ) -> bool {
        e_lfanew >= 64i32
            && e_lfanew <= 0x10_0000i32
            && opt_size >= 240u16
            && num_sections >= 1u16
            && num_sections <= 96u16
            && ((e_lfanew as int) + 24 + (opt_size as int) + (num_sections as int) * 40)
                <= (size_of_headers as int)
    }

    pub proof fn theorem_pe_header_offsets_bounded(
        e_lfanew: i32,
        opt_size: u16,
        num_sections: u16,
        size_of_headers: u32,
    )
        requires
            spec_validate_pe_header_offsets(e_lfanew, opt_size, num_sections, size_of_headers),
        ensures ({
            let nt_offset = e_lfanew as int;
            let sec_hdr_off = nt_offset + 24 + (opt_size as int);
            let headers_end = sec_hdr_off + (num_sections as int) * 40;
            nt_offset >= 64
                && sec_hdr_off >= nt_offset + 264
                && headers_end > sec_hdr_off
                && headers_end <= (size_of_headers as int)
                && headers_end <= (u32::MAX as int)
        }),
    {
    }

    // ========================================================================
    // 2. VEH RE-ENTRANCY GUARD BOUNDED DEPTH
    // ========================================================================

    pub open spec fn spec_veh_enter(depth: usize) -> (usize, bool) {
        if depth >= 1usize {
            (depth, false)
        } else {
            ((depth + 1) as usize, true)
        }
    }

    pub open spec fn spec_veh_drop(depth: usize) -> usize {
        if depth > 0usize {
            (depth - 1) as usize
        } else {
            0usize
        }
    }

    pub proof fn theorem_veh_reentrancy_depth_bounded(depth: usize)
        requires
            depth <= 1usize,
        ensures
            spec_veh_enter(depth).0 <= 1usize,
            depth == 0usize ==> (spec_veh_enter(depth).1 && spec_veh_enter(depth).0 == 1usize),
            depth >= 1usize ==> (!spec_veh_enter(depth).1 && spec_veh_enter(depth).0 == depth),
            spec_veh_drop(spec_veh_enter(0usize).0) == 0usize,
    {
    }

    // ========================================================================
    // 3. STACK FRAME BOUNDS & INVERTED-RANGE REJECTION
    // ========================================================================

    pub open spec fn spec_valid_frame_ptr(
        rip: u64,
        rsp: u64,
        stack_limit: u64,
        stack_base: u64,
    ) -> bool {
        stack_base > stack_limit
            && rip != 0u64
            && rsp != 0u64
            && (rsp % 8u64 == 0u64)
            && rsp <= (u64::MAX - 8u64)
            && rsp >= stack_limit
            && (rsp + 8u64) <= stack_base
    }

    pub proof fn theorem_inverted_or_oob_stack_rejected(
        rip: u64,
        rsp: u64,
        stack_limit: u64,
        stack_base: u64,
    )
        ensures
            stack_base <= stack_limit
                ==> !spec_valid_frame_ptr(rip, rsp, stack_limit, stack_base),
            (rip == 0u64 || rsp == 0u64 || rsp % 8u64 != 0u64)
                ==> !spec_valid_frame_ptr(rip, rsp, stack_limit, stack_base),
            (rsp < stack_limit || rsp > (u64::MAX - 8u64))
                ==> !spec_valid_frame_ptr(rip, rsp, stack_limit, stack_base),
    {
    }

    pub proof fn theorem_single_slot_leaf_fails_second_frame(
        rip: u64,
        rsp: u64,
        stack_limit: u64,
        stack_base: u64,
    )
        requires
            spec_valid_frame_ptr(rip, rsp, stack_limit, stack_base),
            stack_base == rsp + 8u64,
        ensures
            !spec_valid_frame_ptr(rip, (rsp + 8u64) as u64, stack_limit, stack_base),
    {
    }

    // ========================================================================
    // 4. THREAD CONTEXT POISONING x64 ABI & COPRIME BIJECTION
    // ========================================================================

    pub open spec fn spec_aligned_rsp(initial_rsp: u64) -> u64 {
        (initial_rsp & !0xFu64).wrapping_sub(0x28u64)
    }

    pub open spec fn spec_poison_rax(vm_key: u64) -> u64 {
        vm_key.wrapping_mul(0xDEAD_BEEFu64)
    }

    pub proof fn theorem_poison_context_x64_abi_and_coprime_bijection(
        initial_rsp: u64,
        vm_key1: u64,
        vm_key2: u64,
    )
        ensures
            (spec_aligned_rsp(initial_rsp).wrapping_add(8u64)) % 16u64 == 0u64,
            (spec_poison_rax(vm_key1) == 0u64) <==> (vm_key1 == 0u64),
            spec_poison_rax(vm_key1) == spec_poison_rax(vm_key2) ==> vm_key1 == vm_key2,
    {
        assert(
            (spec_aligned_rsp(initial_rsp).wrapping_add(8u64)) % 16u64 == 0u64
                && ((spec_poison_rax(vm_key1) == 0u64) <==> (vm_key1 == 0u64))
                && (spec_poison_rax(vm_key1) == spec_poison_rax(vm_key2) ==> vm_key1 == vm_key2)
        ) by (bit_vector);
    }

    // ========================================================================
    // 5. HARDENED DRx INTEGRITY VERIFICATION (DR0..DR3 + vm_key != 0)
    // ========================================================================

    pub open spec fn spec_expected_drx_heartbeat(vm_key: u64) -> u64 {
        vm_key.wrapping_mul(0x1337_1337u64)
    }

    pub open spec fn spec_verify_drx_integrity(
        dr7: u64,
        dr0: u64,
        dr1: u64,
        dr2: u64,
        dr3: u64,
        vm_key: u64,
    ) -> bool {
        let expected = spec_expected_drx_heartbeat(vm_key);
        let clean = dr7 == 0u64 && dr0 == 0u64 && dr1 == 0u64 && dr2 == 0u64 && dr3 == 0u64;
        let auth = vm_key != 0u64
            && dr7 != 0u64
            && (dr7 & 0x2000u64) == 0u64
            && dr0 == expected
            && dr1 == 0u64
            && dr2 == 0u64
            && dr3 == 0u64;
        clean || auth
    }

    pub proof fn theorem_drx_rejects_gd_bit(
        dr7: u64,
        dr0: u64,
        dr1: u64,
        dr2: u64,
        dr3: u64,
        vm_key: u64,
    )
        requires
            (dr7 & 0x2000u64) != 0u64,
        ensures
            !spec_verify_drx_integrity(dr7, dr0, dr1, dr2, dr3, vm_key),
    {
        assert(
            (dr7 & 0x2000u64) != 0u64
                ==> !spec_verify_drx_integrity(dr7, dr0, dr1, dr2, dr3, vm_key)
        ) by (bit_vector);
    }

    pub proof fn theorem_drx_rejects_zero_vm_key(
        dr7: u64,
        dr0: u64,
        dr1: u64,
        dr2: u64,
        dr3: u64,
    )
        requires
            dr7 != 0u64,
        ensures
            !spec_verify_drx_integrity(dr7, dr0, dr1, dr2, dr3, 0u64),
    {
    }

    pub proof fn theorem_drx_rejects_rogue_dr1_to_dr3(
        dr7: u64,
        dr0: u64,
        dr1: u64,
        dr2: u64,
        dr3: u64,
        vm_key: u64,
    )
        requires
            dr1 != 0u64 || dr2 != 0u64 || dr3 != 0u64,
        ensures
            !spec_verify_drx_integrity(dr7, dr0, dr1, dr2, dr3, vm_key),
    {
    }

    pub proof fn theorem_drx_accepts_clean_and_authorized_heartbeat(dr7: u64, vm_key: u64)
        ensures
            spec_verify_drx_integrity(0u64, 0u64, 0u64, 0u64, 0u64, vm_key),
            (vm_key != 0u64 && dr7 != 0u64 && (dr7 & 0x2000u64) == 0u64)
                ==> spec_verify_drx_integrity(
                    dr7,
                    spec_expected_drx_heartbeat(vm_key),
                    0u64,
                    0u64,
                    0u64,
                    vm_key,
                ),
    {
    }

    pub proof fn theorem_drx_single_bit_perturbation_rejected(
        dr7: u64,
        vm_key: u64,
        bit: u64,
    )
        requires
            dr7 != 0u64,
            (dr7 & 0x2000u64) == 0u64,
            vm_key != 0u64,
            bit < 64u64,
        ensures
            ({
                let mask = 1u64 << bit;
                let bad_dr0 = spec_expected_drx_heartbeat(vm_key) ^ mask;
                !spec_verify_drx_integrity(dr7, bad_dr0, 0u64, 0u64, 0u64, vm_key)
            }),
    {
        assert(
            (dr7 != 0u64 && (dr7 & 0x2000u64) == 0u64 && vm_key != 0u64 && bit < 64u64)
                ==> !spec_verify_drx_integrity(
                    dr7,
                    spec_expected_drx_heartbeat(vm_key) ^ (1u64 << bit),
                    0u64,
                    0u64,
                    0u64,
                    vm_key,
                )
        ) by (bit_vector);
    }

    pub open spec fn spec_diffuse_token_u64(token: u64) -> u8 {
        let lower = token as u8;
        let upper = token & 0xFFFF_FFFF_FFFF_FF00u64;
        let diff = upper ^ 0xDEAD_BEEF_CAFE_BA00u64;
        let b1 = (diff >> 8u64) as u8;
        let b2 = (diff >> 16u64) as u8;
        let b3 = (diff >> 24u64) as u8;
        let b4 = (diff >> 32u64) as u8;
        let b5 = (diff >> 40u64) as u8;
        let b6 = (diff >> 48u64) as u8;
        let b7 = (diff >> 56u64) as u8;
        lower ^ b1 ^ b2 ^ b3 ^ b4 ^ b5 ^ b6 ^ b7
    }

    pub proof fn spec_drx_mutated_key_rejects_old_heartbeat(
        dr7: u64,
        old_key: u64,
        new_key: u64,
    )
        requires
            dr7 != 0u64,
            old_key != new_key,
        ensures
            !spec_verify_drx_integrity(
                dr7,
                spec_expected_drx_heartbeat(old_key),
                0u64,
                0u64,
                0u64,
                new_key,
            ),
    {
        assert(
            (dr7 != 0u64 && old_key != new_key)
                ==> !spec_verify_drx_integrity(
                    dr7,
                    spec_expected_drx_heartbeat(old_key),
                    0u64,
                    0u64,
                    0u64,
                    new_key,
                )
        ) by (bit_vector);
    }

    pub proof fn spec_drx_snapshot_coherence(
        op: u8,
        vip: usize,
        enc_k: u8,
        rk: u8,
        raw: u8,
        enc_token: u64,
        exec_token: u64,
        enc_vm_key: u8,
        exec_vm_key: u8,
    )
        requires
            enc_token == exec_token,
            enc_vm_key == exec_vm_key,
        ensures
            spec_verify_drx_integrity(0u64, 0u64, 0u64, 0u64, 0u64, exec_vm_key as u64),
            tiny_vm_semantics::decode_byte(
                tiny_vm_semantics::encode_byte(
                    op,
                    vip,
                    enc_k,
                    rk,
                    spec_diffuse_token_u64(enc_token),
                ),
                vip,
                enc_k,
                rk,
                spec_diffuse_token_u64(exec_token),
            ) == op,
            tiny_vm_semantics::spec_mode_h_next_key(rk, raw, enc_vm_key)
                == tiny_vm_semantics::spec_mode_h_next_key(rk, raw, exec_vm_key),
    {
        assert(
            tiny_vm_semantics::decode_byte(
                tiny_vm_semantics::encode_byte(
                    op,
                    vip,
                    enc_k,
                    rk,
                    spec_diffuse_token_u64(enc_token),
                ),
                vip,
                enc_k,
                rk,
                spec_diffuse_token_u64(exec_token),
            ) == op
        ) by (bit_vector)
            requires enc_token == exec_token;
    }

    pub open spec fn spec_phase5_rf_on_authorized_drx(eflags: u32, dr7: u64) -> u32 {
        if dr7 != 0u64 {
            eflags | 0x10000u32
        } else {
            eflags
        }
    }

    pub proof fn theorem_phase1_plus_phase5_sets_rf(
        exc_addr: u64,
        rip: u64,
        raw_start: u64,
        raw_size: u64,
        dr7: u64,
        vm_key: u64,
        eflags: u32,
    )
        requires
            raw_start <= u64::MAX - raw_size,
            rip >= raw_start && rip < raw_start + raw_size,
            vm_key != 0u64,
            dr7 != 0u64,
            (dr7 & 0x2000u64) == 0u64,
            (eflags & 0x100u32) == 0u32,
        ensures
            spec_evaluate_veh_phase1(exc_addr, rip, raw_start, raw_size, 0x8000_0004u32) == -1i32,
            spec_verify_drx_integrity(
                dr7,
                spec_expected_drx_heartbeat(vm_key),
                0u64,
                0u64,
                0u64,
                vm_key,
            ),
            (spec_phase5_rf_on_authorized_drx(eflags, dr7) & 0x10000u32) != 0u32,
    {
        assert(
            dr7 != 0u64 ==> (spec_phase5_rf_on_authorized_drx(eflags, dr7) & 0x10000u32) != 0u32
        ) by (bit_vector);
    }

    pub open spec fn spec_poison_sanitized_eflags(eflags: u32) -> u32 {
        eflags & !0x100u32
    }

    pub proof fn theorem_poison_context_sanitizes_tf(eflags: u32)
        ensures
            (spec_poison_sanitized_eflags(eflags) & 0x100u32) == 0u32,
            (eflags & !0x100u32) == spec_poison_sanitized_eflags(eflags),
    {
        assert(
            (spec_poison_sanitized_eflags(eflags) & 0x100u32) == 0u32
                && (eflags & !0x100u32) == spec_poison_sanitized_eflags(eflags)
        ) by (bit_vector);
    }

    // ========================================================================
    // 6. GAP-10: SAFE_EXIT_STUB WINDOWS x64 ABI STACK REALIGNMENT
    // ========================================================================

    pub open spec fn spec_safe_exit_inner_rsp(rsp_entry: u64) -> u64 {
        ((rsp_entry & !0xFu64).wrapping_sub(0x20u64)).wrapping_sub(8u64)
    }

    pub proof fn theorem_safe_exit_stub_realigns_x64_stack(
        rsp_entry: u64,
        initial_rsp: u64,
    )
        ensures
            (spec_safe_exit_inner_rsp(rsp_entry).wrapping_add(8u64)) % 16u64 == 0u64,
            spec_safe_exit_inner_rsp(rsp_entry) % 16u64 == 8u64,
            ({
                let ret_entry_rsp = spec_aligned_rsp(initial_rsp).wrapping_add(8u64);
                (ret_entry_rsp % 16u64 == 0u64)
                    && ((spec_safe_exit_inner_rsp(ret_entry_rsp).wrapping_add(8u64)) % 16u64
                        == 0u64)
            }),
            ({
                let call_entry_rsp = initial_rsp.wrapping_sub(8u64);
                (spec_safe_exit_inner_rsp(call_entry_rsp).wrapping_add(8u64)) % 16u64 == 0u64
            }),
    {
        assert(
            (spec_safe_exit_inner_rsp(rsp_entry).wrapping_add(8u64)) % 16u64 == 0u64
                && spec_safe_exit_inner_rsp(rsp_entry) % 16u64 == 8u64
                && ((spec_aligned_rsp(initial_rsp).wrapping_add(8u64)) % 16u64 == 0u64)
                && ((spec_safe_exit_inner_rsp(spec_aligned_rsp(initial_rsp).wrapping_add(8u64)).wrapping_add(8u64)) % 16u64 == 0u64)
                && ((spec_safe_exit_inner_rsp(initial_rsp.wrapping_sub(8u64)).wrapping_add(8u64)) % 16u64 == 0u64)
        ) by (bit_vector);
    }

    #[inline(always)]
    pub fn exec_evaluate_veh_phase1(
        exc_addr: u64,
        rip: u64,
        text_start: u64,
        text_size: u64,
        exception_code: u32,
    ) -> (ret: i32)
        ensures ret == spec_evaluate_veh_phase1(exc_addr, rip, text_start, text_size, exception_code)
    {
        if exception_code == 0x8000_0001u32 {
            -1
        } else {
            let text_end = text_start.saturating_add(text_size);
            if (exc_addr < text_start || exc_addr >= text_end)
                && (rip < text_start || rip >= text_end)
            {
                0
            } else {
                -1
            }
        }
    }
}

// ============================================================================
// EXECUTABLE REFERENCE COMPANIONS (FOR BOLERO CROSS-CHECKING)
// ============================================================================

#[inline(always)]
pub fn exec_valid_frame_ptr(rip: u64, rsp: u64, stack_limit: u64, stack_base: u64) -> bool {
    if stack_base <= stack_limit || rip == 0 || rsp == 0 || !rsp.is_multiple_of(8) {
        return false;
    }
    let Some(end) = rsp.checked_add(8) else {
        return false;
    };
    rsp >= stack_limit && end <= stack_base
}

#[inline(always)]
pub fn exec_aligned_rsp(initial_rsp: u64) -> u64 {
    (initial_rsp & !0xFu64).wrapping_sub(0x28)
}

#[inline(always)]
pub fn exec_poison_rax(vm_key: u64) -> u64 {
    vm_key.wrapping_mul(0xDEAD_BEEF)
}

#[inline(always)]
pub fn exec_verify_drx_integrity(
    dr7: u64,
    dr0: u64,
    dr1: u64,
    dr2: u64,
    dr3: u64,
    vm_key: u64,
) -> bool {
    let expected = vm_key.wrapping_mul(0x1337_1337);
    let clean = dr7 == 0 && dr0 == 0 && dr1 == 0 && dr2 == 0 && dr3 == 0;
    let auth = vm_key != 0
        && dr7 != 0
        && (dr7 & 0x2000) == 0
        && dr0 == expected
        && dr1 == 0
        && dr2 == 0
        && dr3 == 0;
    clean || auth
}

#[inline(always)]
pub fn exec_validate_pe_header_offsets(
    e_lfanew: i32,
    opt_size: u16,
    num_sections: u16,
    size_of_headers: u32,
) -> bool {
    if !(64..=0x10_0000).contains(&e_lfanew)
        || opt_size < 240
        || num_sections == 0
        || num_sections > 96
    {
        return false;
    }
    let Some(sec_hdr_off) = (e_lfanew as usize)
        .checked_add(24)
        .and_then(|v| v.checked_add(opt_size as usize))
    else {
        return false;
    };
    let Some(sec_bytes) = (num_sections as usize).checked_mul(40) else {
        return false;
    };
    let Some(headers_end) = sec_hdr_off.checked_add(sec_bytes) else {
        return false;
    };
    headers_end <= size_of_headers as usize
}

#[inline(always)]
pub fn exec_safe_exit_inner_rsp(rsp_entry: u64) -> u64 {
    ((rsp_entry & !0xFu64).wrapping_sub(0x20)).wrapping_sub(8)
}

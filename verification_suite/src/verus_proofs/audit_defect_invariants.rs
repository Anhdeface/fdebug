use super::*;

verus! {

    // ========================================================================
    // AUDIT-02: NON-INVOLUTORY MSB-LATCHED VM KEY POISONING
    // ========================================================================

    pub open spec fn spec_latch_vm_key_step(cur_vm: u8, entropy_byte: u8) -> u8 {
        let latched = cur_vm | 0x80u8;
        let mixed = (latched.wrapping_mul(37u8) ^ (entropy_byte | 1u8)) | 0x80u8;
        if mixed == cur_vm || mixed == 0x42u8 {
            (mixed ^ 1u8) | 0x80u8
        } else {
            mixed
        }
    }

    pub open spec fn spec_latch_vm_key_n(k: u8, entropy_byte: u8, n: nat) -> u8
        decreases n,
    {
        if n == 0 {
            k
        } else {
            spec_latch_vm_key_step(spec_latch_vm_key_n(k, entropy_byte, (n - 1) as nat), entropy_byte)
        }
    }

    pub proof fn theorem_vm_key_latch_single_step(cur_vm: u8, entropy_byte: u8)
        ensures
            spec_latch_vm_key_step(cur_vm, entropy_byte) != 0x42u8,
            spec_latch_vm_key_step(cur_vm, entropy_byte) != cur_vm,
            (spec_latch_vm_key_step(cur_vm, entropy_byte) & 0x80u8) == 0x80u8,
    {
        assert(
            spec_latch_vm_key_step(cur_vm, entropy_byte) != 0x42u8
                && spec_latch_vm_key_step(cur_vm, entropy_byte) != cur_vm
                && (spec_latch_vm_key_step(cur_vm, entropy_byte) & 0x80u8) == 0x80u8
        ) by (bit_vector);
    }

    pub proof fn theorem_vm_key_latch_non_involutory(k: u8, entropy_byte: u8, n: nat)
        requires
            n >= 1,
        ensures
            spec_latch_vm_key_n(k, entropy_byte, n) != 0x42u8,
            (spec_latch_vm_key_n(k, entropy_byte, n) & 0x80u8) == 0x80u8,
        decreases n,
    {
        let prev = spec_latch_vm_key_n(k, entropy_byte, (n - 1) as nat);
        theorem_vm_key_latch_single_step(prev, entropy_byte);
        if n > 1 {
            theorem_vm_key_latch_non_involutory(k, entropy_byte, (n - 1) as nat);
        }
    }

    // ========================================================================
    // AUDIT-03: NON-DECOY GUARD PAGE PASS-THROUGH BEFORE PHASE 2
    // ========================================================================

    pub open spec fn spec_master_veh_guard_gate(
        exc_code: u32,
        is_decoy: bool,
        stack_valid: bool,
    ) -> i32 {
        if exc_code == 0x8000_0001u32 {
            if !is_decoy {
                0i32
            } else {
                // Decoy guard pages are intercepted regardless of stack validity
                let _ = stack_valid;
                -1i32
            }
        } else if !stack_valid {
            -1i32
        } else {
            0i32
        }
    }

    pub proof fn theorem_non_decoy_guard_page_passes_through(
        exc_code: u32,
        is_decoy: bool,
        stack_valid: bool,
    )
        ensures
            (exc_code == 0x8000_0001u32 && !is_decoy)
                ==> spec_master_veh_guard_gate(exc_code, is_decoy, stack_valid) == 0i32,
            (exc_code == 0x8000_0001u32 && is_decoy)
                ==> spec_master_veh_guard_gate(exc_code, is_decoy, stack_valid) == -1i32,
    {
    }

    // ========================================================================
    // AUDIT-05: LEASE VALIDATOR MONOTONIC HIGH-WATER MARK
    // ========================================================================

    pub struct SpecLeaseState {
        pub has_last: bool,
        pub last_tick: u64,
        pub last_seq: u64,
        pub last_gen: u64,
        pub max_age: u64,
        pub max_gap: u64,
    }

    // Status codes: 0 = Ok, 1 = Stale, 2 = Rollback, 3 = Degraded
    pub open spec fn spec_lease_validate(
        st: SpecLeaseState,
        frame_seq: u64,
        frame_tick: u64,
        frame_gen: u64,
        is_degraded: bool,
        now: u64,
    ) -> (SpecLeaseState, u8) {
        let age = if now >= frame_tick { (now - frame_tick) as u64 } else { 0u64 };
        if age > st.max_age {
            (st, 1u8)
        } else if st.has_last && frame_tick < st.last_tick {
            (st, 2u8)
        } else if frame_seq < st.last_seq || frame_gen < st.last_gen {
            (st, 2u8)
        } else if st.has_last
            && frame_tick >= st.last_tick
            && ((frame_tick - st.last_tick) as u64) > st.max_gap
        {
            let next = SpecLeaseState {
                has_last: true,
                last_tick: frame_tick,
                last_seq: frame_seq,
                last_gen: frame_gen,
                max_age: st.max_age,
                max_gap: st.max_gap,
            };
            (next, 1u8)
        } else {
            let next = SpecLeaseState {
                has_last: true,
                last_tick: frame_tick,
                last_seq: frame_seq,
                last_gen: frame_gen,
                max_age: st.max_age,
                max_gap: st.max_gap,
            };
            if is_degraded {
                (next, 3u8)
            } else {
                (next, 0u8)
            }
        }
    }

    pub proof fn theorem_lease_validator_preserves_monotonic_hwm(
        st: SpecLeaseState,
        frame_seq: u64,
        frame_tick: u64,
        frame_gen: u64,
        is_degraded: bool,
        now: u64,
    )
        ensures ({
            let (next, code) = spec_lease_validate(
                st,
                frame_seq,
                frame_tick,
                frame_gen,
                is_degraded,
                now,
            );
            let age = if now >= frame_tick { (now - frame_tick) as u64 } else { 0u64 };
            next.last_seq >= st.last_seq
                && next.last_gen >= st.last_gen
                && ((age <= st.max_age && (frame_seq < st.last_seq || frame_gen < st.last_gen))
                    ==> (code == 2u8
                        && next.last_seq == st.last_seq
                        && next.last_gen == st.last_gen))
        }),
    {
    }

    // ========================================================================
    // AUDIT-06: TINYVM SUPER_DUP_ADD EMPTY-STACK EQUIVALENCE
    // ========================================================================

    pub open spec fn spec_vm_op_dup(sp: usize, top0: u64, top1: u64) -> (usize, u64, u64) {
        if sp >= 1usize && sp < 32usize {
            ((sp + 1) as usize, top0, top0)
        } else {
            (sp, top0, top1)
        }
    }

    pub open spec fn spec_vm_op_add(sp: usize, top0: u64, top1: u64) -> (usize, u64) {
        if sp >= 2usize {
            ((sp - 1) as usize, top1.wrapping_add(top0))
        } else {
            (sp, top0)
        }
    }

    pub open spec fn spec_vm_op_super_dup_add(sp: usize, top0: u64, top1: u64) -> (usize, u64) {
        if sp >= 1usize {
            if sp < 32usize {
                (sp, top0.wrapping_add(top0))
            } else {
                ((sp - 1) as usize, top1.wrapping_add(top0))
            }
        } else {
            (sp, top0)
        }
    }

    pub proof fn theorem_super_dup_add_matches_dup_then_add(sp: usize, top0: u64, top1: u64)
        requires
            sp <= 32usize,
        ensures ({
            let d = spec_vm_op_dup(sp, top0, top1);
            let a = spec_vm_op_add(d.0, d.1, d.2);
            let s = spec_vm_op_super_dup_add(sp, top0, top1);
            a.0 == s.0 && a.1 == s.1
        }),
    {
    }

    // ========================================================================
    // AUDIT-08: READ-ONLY SECTION EXTENT COVERS VIRTUAL AND RAW SIZES
    // ========================================================================

    pub open spec fn spec_readonly_section_extent(virtual_size: u32, size_of_raw_data: u32) -> u32 {
        if virtual_size >= size_of_raw_data {
            virtual_size
        } else {
            size_of_raw_data
        }
    }

    pub open spec fn spec_section_within_image(va: u32, extent: u32, size_of_image: u32) -> bool {
        (va as int) + (extent as int) <= (size_of_image as int)
    }

    pub proof fn theorem_readonly_section_extent_covers_both_virtual_and_raw(
        va: u32,
        virtual_size: u32,
        size_of_raw_data: u32,
        size_of_image: u32,
        probe_off: u32,
    )
        ensures ({
            let ext = spec_readonly_section_extent(virtual_size, size_of_raw_data);
            ext >= virtual_size
                && ext >= size_of_raw_data
                && ((probe_off < virtual_size || probe_off < size_of_raw_data)
                    ==> probe_off < ext)
                && (spec_section_within_image(va, ext, size_of_image)
                    ==> ((va as int) + (ext as int) <= (size_of_image as int)))
        }),
    {
    }

    // ========================================================================
    // AUDIT-04b: WATCHDOG SHARED-MEMORY SEQLOCK PROTOCOL
    // ========================================================================

    // Status: 0 = Empty (seq1 == 0), 1 = Torn/Retry (odd or seq1 != seq2), 2 = Consistent
    pub open spec fn spec_seqlock_read_status(seq1: u64, seq2: u64) -> u8 {
        if seq1 == 0u64 {
            0u8
        } else if (seq1 % 2u64) == 1u64 || seq1 != seq2 {
            1u8
        } else {
            2u8
        }
    }

    pub proof fn theorem_seqlock_protocol_rejects_odd_or_torn_reads(seq1: u64, seq2: u64)
        ensures
            seq1 == 0u64 ==> spec_seqlock_read_status(seq1, seq2) == 0u8,
            ((seq1 != 0u64 && ((seq1 % 2u64) == 1u64 || seq1 != seq2))
                ==> spec_seqlock_read_status(seq1, seq2) == 1u8),
            (spec_seqlock_read_status(seq1, seq2) == 2u8
                <==> (seq1 != 0u64 && (seq1 % 2u64) == 0u64 && seq1 == seq2)),
    {
    }

    #[inline(always)]
    pub fn exec_latch_vm_key_step(cur_vm: u8, entropy_byte: u8) -> (ret: u8)
        ensures ret == spec_latch_vm_key_step(cur_vm, entropy_byte)
    {
        let latched = cur_vm | 0x80u8;
        let mixed = (latched.wrapping_mul(37u8) ^ (entropy_byte | 1u8)) | 0x80u8;
        if mixed == cur_vm || mixed == 0x42u8 {
            (mixed ^ 1u8) | 0x80u8
        } else {
            mixed
        }
    }

    #[inline(always)]
    pub fn exec_readonly_section_extent(virtual_size: u32, size_of_raw_data: u32) -> (ret: u32)
        ensures ret == spec_readonly_section_extent(virtual_size, size_of_raw_data)
    {
        if virtual_size >= size_of_raw_data {
            virtual_size
        } else {
            size_of_raw_data
        }
    }

    #[inline(always)]
    pub fn exec_seqlock_read_status(seq1: u64, seq2: u64) -> (ret: u8)
        ensures ret == spec_seqlock_read_status(seq1, seq2)
    {
        if seq1 == 0 {
            0
        } else if (seq1 % 2) != 0 || seq1 != seq2 {
            1
        } else {
            2
        }
    }

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audit_defect_invariants_runtime_cross_check() {
        for cur in [0u8, 0x42, 0x80, 0xFF] {
            for ent in [0u8, 1, 0x5A, 0xFF] {
                let next = exec_latch_vm_key_step(cur, ent);
                assert_ne!(next, 0x42);
                assert_ne!(next, cur);
                assert_ne!(next & 0x80, 0);
            }
        }
        assert_eq!(exec_readonly_section_extent(100, 512), 512);
        assert_eq!(exec_readonly_section_extent(1024, 512), 1024);

        assert_eq!(exec_seqlock_read_status(0, 0), 0);
        assert_eq!(exec_seqlock_read_status(0, 2), 0);
        assert_eq!(exec_seqlock_read_status(1, 1), 1);
        assert_eq!(exec_seqlock_read_status(2, 4), 1);
        assert_eq!(exec_seqlock_read_status(3, 4), 1);
        assert_eq!(exec_seqlock_read_status(2, 2), 2);
        assert_eq!(exec_seqlock_read_status(4, 4), 2);
    }
}

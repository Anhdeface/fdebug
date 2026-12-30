use super::*;

verus! {

    // ========================================================================
    // 1. F6: OVERFLOW-FREE 4KB PAGE ALIGNMENT
    // ========================================================================

    pub open spec fn spec_page_align_base(addr: usize) -> usize {
        addr & !0xFFFusize
    }

    pub open spec fn spec_page_align_size(addr: usize, size: usize) -> usize {
        if size == 0usize {
            0usize
        } else {
            let aligned_base = spec_page_align_base(addr);
            let end_unaligned = addr.saturating_add(size);
            let end_aligned = end_unaligned.saturating_add(0xFFFusize) & !0xFFFusize;
            end_aligned.saturating_sub(aligned_base)
        }
    }

    pub proof fn theorem_page_align_region_containment_and_alignment(addr: usize, size: usize)
        requires
            size > 0usize,
            (addr as nat) + (size as nat) <= (usize::MAX as nat) - 0xFFFnat,
        ensures
            ({
                let base = spec_page_align_base(addr);
                let sz = spec_page_align_size(addr, size);
                (base & 0xFFFusize) == 0usize
                    && (sz & 0xFFFusize) == 0usize
                    && base <= addr
                    && sz >= size
                    && (base as nat) + (sz as nat) >= (addr as nat) + (size as nat)
            }),
    {
        let base = spec_page_align_base(addr);
        let end_unaligned = addr.saturating_add(size);
        let end_aligned = end_unaligned.saturating_add(0xFFFusize) & !0xFFFusize;
        let sz = spec_page_align_size(addr, size);
        assert(((addr & !0xFFFusize) & 0xFFFusize) == 0usize) by (bit_vector);
        assert((addr & !0xFFFusize) <= addr) by (bit_vector);
        assert(((addr & !0xFFFusize) as nat) + 0xFFFnat >= (addr as nat)) by (bit_vector);
        assert(end_unaligned == (addr + size) as usize);
        let end_plus = end_unaligned.saturating_add(0xFFFusize);
        assert(end_plus == (end_unaligned + 0xFFFusize) as usize);
        assert(end_aligned == (end_plus & !0xFFFusize));
        assert((end_plus & !0xFFFusize) & 0xFFFusize == 0usize) by (bit_vector);
        assert((end_plus & !0xFFFusize) as nat + 0xFFFnat >= end_plus as nat) by (bit_vector);
        assert(end_aligned >= end_unaligned);
        assert(end_aligned >= base);
        assert(sz == (end_aligned - base) as usize);
        assert((base & 0xFFFusize == 0usize && end_aligned & 0xFFFusize == 0usize && end_aligned >= base) ==> ((end_aligned - base) as usize & 0xFFFusize) == 0usize) by (bit_vector);
    }

    pub proof fn theorem_page_align_region_zero_size(addr: usize)
        ensures
            (spec_page_align_base(addr) & 0xFFFusize) == 0usize,
            spec_page_align_size(addr, 0usize) == 0usize,
    {
        assert(
            (spec_page_align_base(addr) & 0xFFFusize) == 0usize
                && spec_page_align_size(addr, 0usize) == 0usize
        ) by (bit_vector);
    }

    pub proof fn theorem_page_align_region_overflow_safe(addr: usize, size: usize)
        ensures
            (spec_page_align_base(addr) & 0xFFFusize) == 0usize,
            (spec_page_align_size(addr, size) & 0xFFFusize) == 0usize,
    {
        let base = spec_page_align_base(addr);
        assert((addr & !0xFFFusize) & 0xFFFusize == 0usize) by (bit_vector);
        if size == 0usize {
            assert((0usize & 0xFFFusize) == 0usize) by (bit_vector);
        } else {
            let end_unaligned = addr.saturating_add(size);
            let end_plus = end_unaligned.saturating_add(0xFFFusize);
            let end_aligned = end_plus & !0xFFFusize;
            assert((end_plus & !0xFFFusize) & 0xFFFusize == 0usize) by (bit_vector);
            if end_aligned >= base {
                assert(spec_page_align_size(addr, size) == (end_aligned - base) as usize);
                assert(
                    (base & 0xFFFusize == 0usize
                        && end_aligned & 0xFFFusize == 0usize
                        && end_aligned >= base)
                        ==> (((end_aligned - base) as usize & 0xFFFusize) == 0usize)
                ) by (bit_vector);
                assert((spec_page_align_size(addr, size) & 0xFFFusize) == 0usize);
            } else {
                assert(spec_page_align_size(addr, size) == 0usize);
                assert((0usize & 0xFFFusize) == 0usize) by (bit_vector);
            }
        }
    }

    // ========================================================================
    // 2. F6: KUSER LIVENESS & DOS e_lfanew BOUNDS
    // ========================================================================

    pub open spec fn spec_evaluate_kuser_liveness(
        current_time: u64,
        last_heartbeat: u64,
        is_heavy_load: bool,
    ) -> bool {
        if last_heartbeat == 0u64 {
            false
        } else {
            let threshold = if is_heavy_load { 100_000_000u64 } else { 50_000_000u64 };
            current_time.saturating_sub(last_heartbeat) > threshold
        }
    }

    pub proof fn theorem_kuser_liveness_monotonic_and_skew_safe(
        current_time: u64,
        last_heartbeat: u64,
        is_heavy_load: bool,
    )
        ensures
            last_heartbeat == 0u64
                ==> !spec_evaluate_kuser_liveness(current_time, last_heartbeat, is_heavy_load),
            current_time <= last_heartbeat
                ==> !spec_evaluate_kuser_liveness(current_time, last_heartbeat, is_heavy_load),
            spec_evaluate_kuser_liveness(current_time, last_heartbeat, true)
                ==> spec_evaluate_kuser_liveness(current_time, last_heartbeat, false),
    {
    }

    pub open spec fn spec_validate_dos_lfanew(e_magic: u16, e_lfanew: i32) -> bool {
        e_magic == 0x5A4Du16 && e_lfanew >= 64i32 && e_lfanew <= 0x10_0000i32
    }

    pub proof fn theorem_dos_lfanew_positive_and_bounded(e_magic: u16, e_lfanew: i32)
        ensures
            spec_validate_dos_lfanew(e_magic, e_lfanew)
                ==> (e_magic == 0x5A4Du16 && e_lfanew >= 64i32 && e_lfanew <= 0x10_0000i32),
            e_lfanew < 0i32 ==> !spec_validate_dos_lfanew(e_magic, e_lfanew),
    {
    }

    // ========================================================================
    // 3. F8: INSTRUCTION-BOUNDARY DECOY PAYLOAD SCANNER & GOLDEN CHECKSUM
    // ========================================================================

    pub open spec fn spec_byte_at(p: [u8; 16], idx: usize) -> u8 {
        if idx == 0usize { p[0] }
        else if idx == 1usize { p[1] }
        else if idx == 2usize { p[2] }
        else if idx == 3usize { p[3] }
        else if idx == 4usize { p[4] }
        else if idx == 5usize { p[5] }
        else if idx == 6usize { p[6] }
        else if idx == 7usize { p[7] }
        else if idx == 8usize { p[8] }
        else if idx == 9usize { p[9] }
        else if idx == 10usize { p[10] }
        else if idx == 11usize { p[11] }
        else if idx == 12usize { p[12] }
        else if idx == 13usize { p[13] }
        else if idx == 14usize { p[14] }
        else if idx == 15usize { p[15] }
        else { 0u8 }
    }

    pub open spec fn spec_decoy_nop_entry(p: [u8; 16]) -> usize {
        if p[0] != 0x90u8 {
            0usize
        } else if p[1] != 0x90u8 {
            1usize
        } else if p[2] != 0x90u8 {
            2usize
        } else {
            3usize
        }
    }

    pub open spec fn spec_decoy_has_abs_detour(p: [u8; 16], entry: usize) -> bool {
        let d12 = entry + 12usize <= 16usize
            && (spec_byte_at(p, entry) & 0xF8u8) == 0x48u8
            && spec_byte_at(p, (entry + 1) as usize) >= 0xB8u8
            && spec_byte_at(p, (entry + 1) as usize) <= 0xBFu8
            && spec_byte_at(p, (entry + 10) as usize) == 0xFFu8
            && ((spec_byte_at(p, (entry + 11) as usize) >= 0xD0u8
                && spec_byte_at(p, (entry + 11) as usize) <= 0xD7u8)
                || (spec_byte_at(p, (entry + 11) as usize) >= 0xE0u8
                    && spec_byte_at(p, (entry + 11) as usize) <= 0xE7u8));
        let d13 = entry + 13usize <= 16usize
            && (spec_byte_at(p, entry) & 0xF8u8) == 0x48u8
            && spec_byte_at(p, (entry + 1) as usize) >= 0xB8u8
            && spec_byte_at(p, (entry + 1) as usize) <= 0xBFu8
            && (spec_byte_at(p, (entry + 10) as usize) & 0xF0u8) == 0x40u8
            && spec_byte_at(p, (entry + 11) as usize) == 0xFFu8
            && ((spec_byte_at(p, (entry + 12) as usize) >= 0xD0u8
                && spec_byte_at(p, (entry + 12) as usize) <= 0xD7u8)
                || (spec_byte_at(p, (entry + 12) as usize) >= 0xE0u8
                    && spec_byte_at(p, (entry + 12) as usize) <= 0xE7u8));
        d12 || d13
    }

    pub open spec fn spec_decoy_is_legacy_prefix(b: u8) -> bool {
        b == 0x66u8 || b == 0x67u8 || b == 0xF0u8 || b == 0xF2u8 || b == 0xF3u8
            || b == 0x26u8 || b == 0x2Eu8 || b == 0x36u8 || b == 0x3Eu8
            || b == 0x64u8 || b == 0x65u8
    }

    pub open spec fn spec_decoy_modrm_len(p: [u8; 16], modrm_idx: usize) -> usize {
        if modrm_idx >= 16usize {
            0usize
        } else {
            let modrm = spec_byte_at(p, modrm_idx);
            let mod_bits = modrm >> 6u8;
            let rm = modrm & 7u8;
            if mod_bits == 3u8 {
                1usize
            } else if mod_bits == 0u8 {
                if rm == 4u8 {
                    if modrm_idx + 1usize >= 16usize {
                        0usize
                    } else if (spec_byte_at(p, (modrm_idx + 1) as usize) & 7u8) == 5u8 {
                        6usize
                    } else {
                        2usize
                    }
                } else if rm == 5u8 {
                    5usize
                } else {
                    1usize
                }
            } else if mod_bits == 1u8 {
                if rm == 4u8 { 3usize } else { 2usize }
            } else if rm == 4u8 {
                6usize
            } else {
                5usize
            }
        }
    }

    pub open spec fn spec_decoy_consume_prefixes(p: [u8; 16], ip: usize) -> (usize, bool, bool) {
        let idx0 = ip;
        let p0 = idx0 < 16usize && spec_decoy_is_legacy_prefix(spec_byte_at(p, idx0));
        let idx1 = if p0 { (idx0 + 1) as usize } else { idx0 };
        let h66_0 = p0 && spec_byte_at(p, idx0) == 0x66u8;

        let p1 = p0 && idx1 < 16usize && spec_decoy_is_legacy_prefix(spec_byte_at(p, idx1));
        let idx2 = if p1 { (idx1 + 1) as usize } else { idx1 };
        let h66_1 = h66_0 || (p1 && spec_byte_at(p, idx1) == 0x66u8);

        let p2 = p1 && idx2 < 16usize && spec_decoy_is_legacy_prefix(spec_byte_at(p, idx2));
        let idx3 = if p2 { (idx2 + 1) as usize } else { idx2 };
        let h66_2 = h66_1 || (p2 && spec_byte_at(p, idx2) == 0x66u8);

        let p3 = p2 && idx3 < 16usize && spec_decoy_is_legacy_prefix(spec_byte_at(p, idx3));
        let idx4 = if p3 { (idx3 + 1) as usize } else { idx3 };
        let has_66 = h66_2 || (p3 && spec_byte_at(p, idx3) == 0x66u8);

        let is_rex = idx4 < 16usize
            && spec_byte_at(p, idx4) >= 0x40u8
            && spec_byte_at(p, idx4) <= 0x4Fu8;
        let has_rex_w = is_rex && (spec_byte_at(p, idx4) & 0x08u8) != 0u8;
        let op_idx = if is_rex { (idx4 + 1) as usize } else { idx4 };
        (op_idx, has_66, has_rex_w)
    }

    pub open spec fn spec_decoy_step(p: [u8; 16], ip: usize) -> (bool, usize) {
        if ip >= 5usize || ip >= 16usize {
            (false, 16usize)
        } else {
            let (op_idx, has_66, has_rex_w) = spec_decoy_consume_prefixes(p, ip);
            if op_idx >= 5usize || op_idx >= 16usize {
                (false, 16usize)
            } else {
                let op = spec_byte_at(p, op_idx);
                if op == 0xC3u8 || op == 0xCCu8 || op == 0xEBu8 || op == 0xE9u8 {
                    (true, (op_idx + 1) as usize)
                } else if op == 0xFFu8
                    && op_idx + 1usize < 16usize
                    && (spec_byte_at(p, (op_idx + 1) as usize) & 0x38u8) == 0x20u8
                {
                    (true, (op_idx + 2) as usize)
                } else {
                    let imm_word: usize = if has_66 && !has_rex_w { 2usize } else { 4usize };
                    if (op >= 0x50u8 && op <= 0x5Fu8)
                        || op == 0x90u8
                        || op == 0x9Cu8
                        || op == 0x9Du8
                        || op == 0xC9u8
                    {
                        (false, (op_idx + 1) as usize)
                    } else if op == 0x6Au8
                        || (op >= 0xB0u8 && op <= 0xB7u8)
                        || op == 0x04u8
                        || op == 0x0Cu8
                        || op == 0x14u8
                        || op == 0x1Cu8
                        || op == 0x24u8
                        || op == 0x2Cu8
                        || op == 0x34u8
                        || op == 0x3Cu8
                        || op == 0xA8u8
                    {
                        (false, (op_idx + 2) as usize)
                    } else if op == 0x68u8 {
                        let ret_ip = (op_idx + 1 + imm_word) as usize;
                        if ret_ip < 16usize && spec_byte_at(p, ret_ip) == 0xC3u8 {
                            (true, (ret_ip + 1) as usize)
                        } else {
                            (false, ret_ip)
                        }
                    } else if op == 0x05u8
                        || op == 0x0Du8
                        || op == 0x15u8
                        || op == 0x1Du8
                        || op == 0x25u8
                        || op == 0x2Du8
                        || op == 0x35u8
                        || op == 0x3Du8
                        || op == 0xA9u8
                    {
                        (false, (op_idx + 1 + imm_word) as usize)
                    } else if op >= 0xB8u8 && op <= 0xBFu8 {
                        let imm_sz: usize = if has_rex_w { 8usize } else { imm_word };
                        (false, (op_idx + 1 + imm_sz) as usize)
                    } else if op == 0x80u8
                        || op == 0x82u8
                        || op == 0x83u8
                        || op == 0xC0u8
                        || op == 0xC1u8
                        || op == 0xC6u8
                        || op == 0x6Bu8
                    {
                        let ml = spec_decoy_modrm_len(p, (op_idx + 1) as usize);
                        if ml == 0usize { (false, 16usize) } else { (false, (op_idx + 1 + ml + 1) as usize) }
                    } else if op == 0x81u8 || op == 0xC7u8 || op == 0x69u8 {
                        let ml = spec_decoy_modrm_len(p, (op_idx + 1) as usize);
                        if ml == 0usize { (false, 16usize) } else { (false, (op_idx + 1 + ml + imm_word) as usize) }
                    } else if op == 0xF6u8 {
                        let ml = spec_decoy_modrm_len(p, (op_idx + 1) as usize);
                        let reg = (spec_byte_at(p, (op_idx + 1) as usize) >> 3u8) & 7u8;
                        let extra: usize = if reg <= 1u8 { 1usize } else { 0usize };
                        if ml == 0usize { (false, 16usize) } else { (false, (op_idx + 1 + ml + extra) as usize) }
                    } else if op == 0xF7u8 {
                        let ml = spec_decoy_modrm_len(p, (op_idx + 1) as usize);
                        let reg = (spec_byte_at(p, (op_idx + 1) as usize) >> 3u8) & 7u8;
                        let extra: usize = if reg <= 1u8 { imm_word } else { 0usize };
                        if ml == 0usize { (false, 16usize) } else { (false, (op_idx + 1 + ml + extra) as usize) }
                    } else if (op <= 0x03u8)
                        || (op >= 0x08u8 && op <= 0x0Bu8)
                        || (op >= 0x10u8 && op <= 0x13u8)
                        || (op >= 0x18u8 && op <= 0x1Bu8)
                        || (op >= 0x20u8 && op <= 0x23u8)
                        || (op >= 0x28u8 && op <= 0x2Bu8)
                        || (op >= 0x30u8 && op <= 0x33u8)
                        || (op >= 0x38u8 && op <= 0x3Bu8)
                        || op == 0x63u8
                        || (op >= 0x84u8 && op <= 0x8Bu8)
                        || op == 0x8Du8
                        || op == 0x8Fu8
                        || (op >= 0xD0u8 && op <= 0xD3u8)
                        || op == 0xFEu8
                        || op == 0xFFu8
                    {
                        let ml = spec_decoy_modrm_len(p, (op_idx + 1) as usize);
                        if ml == 0usize { (false, 16usize) } else { (false, (op_idx + 1 + ml) as usize) }
                    } else if op == 0x0Fu8 {
                        if op_idx + 1usize >= 16usize {
                            (false, 16usize)
                        } else {
                            let op2 = spec_byte_at(p, (op_idx + 1) as usize);
                            if op2 >= 0x80u8 && op2 <= 0x8Fu8 {
                                (false, (op_idx + 6) as usize)
                            } else if (op2 >= 0x10u8 && op2 <= 0x1Fu8)
                                || (op2 >= 0x28u8 && op2 <= 0x2Fu8)
                                || (op2 >= 0x40u8 && op2 <= 0x4Fu8)
                                || op2 == 0xAFu8
                                || op2 == 0xB6u8
                                || op2 == 0xB7u8
                                || op2 == 0xBEu8
                                || op2 == 0xBFu8
                            {
                                let ml = spec_decoy_modrm_len(p, (op_idx + 2) as usize);
                                if ml == 0usize { (false, 16usize) } else { (false, (op_idx + 2 + ml) as usize) }
                            } else {
                                (false, 16usize)
                            }
                        }
                    } else {
                        (false, 16usize)
                    }
                }
            }
        }
    }

    pub open spec fn spec_is_decoy_payload_tampered_16(p: [u8; 16]) -> bool {
        let all_zero = p[0] == 0u8 && p[1] == 0u8 && p[2] == 0u8 && p[3] == 0u8
            && p[4] == 0u8 && p[5] == 0u8 && p[6] == 0u8 && p[7] == 0u8
            && p[8] == 0u8 && p[9] == 0u8 && p[10] == 0u8 && p[11] == 0u8
            && p[12] == 0u8 && p[13] == 0u8 && p[14] == 0u8 && p[15] == 0u8;
        if all_zero {
            false
        } else {
            let entry = spec_decoy_nop_entry(p);
            if entry >= 3usize {
                true
            } else if spec_decoy_has_abs_detour(p, entry) {
                true
            } else {
                let (h0, ip1) = spec_decoy_step(p, entry);
                let (h1, ip2) = spec_decoy_step(p, ip1);
                let (h2, ip3) = spec_decoy_step(p, ip2);
                let (h3, ip4) = spec_decoy_step(p, ip3);
                let (h4, _) = spec_decoy_step(p, ip4);
                h0 || h1 || h2 || h3 || h4
            }
        }
    }

    pub proof fn theorem_clean_x64_prologues_not_tampered(stack_alloc: u8)
        ensures
            !spec_is_decoy_payload_tampered_16([
                0x55u8, 0x48u8, 0x89u8, 0xE5u8, 0x48u8, 0x83u8, 0xECu8, stack_alloc,
                0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
            ]),
            !spec_is_decoy_payload_tampered_16([
                0x48u8, 0x89u8, 0x5Cu8, 0x24u8, 0x08u8, 0x57u8, 0x48u8, 0x83u8,
                0xECu8, stack_alloc, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
            ]),
            !spec_is_decoy_payload_tampered_16([
                0x48u8, 0x81u8, 0xECu8, 0xE9u8, 0x00u8, 0x00u8, 0x00u8, 0x48u8,
                0x89u8, 0x5Cu8, 0x24u8, 0x20u8, 0x33u8, 0xC0u8, 0x48u8, 0x83u8,
            ]),
            !spec_is_decoy_payload_tampered_16([
                0x48u8, 0x81u8, 0xECu8, 0xCCu8, 0x00u8, 0x00u8, 0x00u8, 0x48u8,
                0x89u8, 0x5Cu8, 0x24u8, 0x20u8, 0x33u8, 0xC0u8, 0x48u8, 0x83u8,
            ]),
            !spec_is_decoy_payload_tampered_16([
                0x48u8, 0x89u8, 0x5Cu8, 0x24u8, 0xEBu8, 0x48u8, 0x83u8, 0xECu8,
                0x20u8, 0x33u8, 0xC0u8, 0x48u8, 0x83u8, 0xC4u8, 0x20u8, 0xC3u8,
            ]),
    {
        assert(
            (0x48u8 & 0xF8u8) == 0x48u8
                && (0x49u8 & 0xF8u8) == 0x48u8
                && (0x41u8 & 0xF0u8) == 0x40u8
                && (0x5Cu8 >> 6u8) == 1u8
                && (0x5Cu8 & 7u8) == 4u8
                && (0x25u8 & 0x38u8) == 0x20u8
        ) by (bit_vector);
    }

    pub proof fn theorem_hook_opcodes_always_detected(p: [u8; 16])
        requires
            p[0] == 0xC3u8 || p[0] == 0xCCu8 || p[0] == 0xEBu8 || p[0] == 0xE9u8
                || (p[0] == 0xFFu8 && p[1] == 0x25u8)
                || (p[0] == 0x68u8 && p[5] == 0xC3u8)
                || (p[0] == 0x90u8 && p[1] == 0x68u8 && p[6] == 0xC3u8)
                || (p[0] == 0x90u8 && p[1] == 0xC3u8)
                || (p[0] == 0x90u8 && p[1] == 0xFFu8 && p[2] == 0x25u8)
                || (p[0] == 0x90u8 && p[1] == 0x90u8 && (p[2] == 0x90u8 || p[2] == 0xC3u8))
                || (p[0] == 0x48u8 && p[1] == 0xB8u8 && p[10] == 0xFFu8 && (p[11] == 0xE0u8 || p[11] == 0xD0u8))
                || (p[0] == 0x49u8 && p[1] == 0xBBu8 && p[10] == 0x41u8 && p[11] == 0xFFu8 && (p[12] == 0xE3u8 || p[12] == 0xD3u8)),
        ensures
            spec_is_decoy_payload_tampered_16(p),
    {
        assert(
            (0x48u8 & 0xF8u8) == 0x48u8
                && (0x49u8 & 0xF8u8) == 0x48u8
                && (0x41u8 & 0xF0u8) == 0x40u8
                && (0x25u8 & 0x38u8) == 0x20u8
        ) by (bit_vector);
    }

    pub open spec fn spec_nonzero_golden_hash(raw: u32) -> u32 {
        if raw == 0u32 { 0x9E37_79B9u32 } else { raw }
    }

    pub proof fn theorem_nonzero_golden_hash_never_zero(raw: u32)
        ensures
            spec_nonzero_golden_hash(raw) != 0u32,
            raw != 0u32 ==> spec_nonzero_golden_hash(raw) == raw,
    {
    }

    pub open spec fn spec_decoy_checksum_step(acc: u32, byte: u8) -> u32 {
        acc.wrapping_add(byte as u32).wrapping_mul(31u32).wrapping_add(1u32)
    }

    pub proof fn theorem_decoy_checksum_step_injective_in_byte(
        acc: u32,
        b1: u8,
        b2: u8,
    )
        requires
            spec_decoy_checksum_step(acc, b1) == spec_decoy_checksum_step(acc, b2),
        ensures
            b1 == b2,
    {
        assert(
            spec_decoy_checksum_step(acc, b1) == spec_decoy_checksum_step(acc, b2)
                ==> b1 == b2
        ) by (bit_vector);
    }

    pub proof fn theorem_decoy_checksum_two_byte_non_commutative(b1: u8, b2: u8)
        requires
            b1 != b2,
        ensures
            spec_decoy_checksum_step(spec_decoy_checksum_step(0u32, b1), b2)
                != spec_decoy_checksum_step(spec_decoy_checksum_step(0u32, b2), b1),
    {
        assert(
            b1 != b2
                ==> spec_decoy_checksum_step(spec_decoy_checksum_step(0u32, b1), b2)
                    != spec_decoy_checksum_step(spec_decoy_checksum_step(0u32, b2), b1)
        ) by (bit_vector);
    }

    // ========================================================================
    // 4. F6 / GAP-9: DECOY WRITE LOCK OWNER-GUARDED RELEASE & SEQLOCK PARITY
    // ========================================================================

    pub open spec fn spec_release_decoy_write_lock_if_owned(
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

    pub proof fn theorem_decoy_release_restores_even_seq_when_owned(
        owner: u32,
        seq: u64,
        cur_tid: u32,
    )
        requires
            cur_tid != 0u32,
        ensures ({
            let res = spec_release_decoy_write_lock_if_owned(owner, seq, cur_tid);
            (owner == cur_tid ==> (res.0 && res.1 == 0u32 && (res.2 & 1u64) == 0u64))
                && (owner != cur_tid ==> (!res.0 && res.1 == owner && res.2 == seq))
        }),
    {
        assert((seq & 1u64) != 0u64 ==> (seq.wrapping_add(1u64) & 1u64) == 0u64) by (bit_vector);
    }

    // Verified executable companions locked to `spec_*` by Z3 postconditions
    #[inline(always)]
    pub fn exec_page_align_region(addr: usize, size: usize) -> (ret: (usize, usize))
        ensures ret == (spec_page_align_base(addr), spec_page_align_size(addr, size))
    {
        let aligned_base = addr & !0xFFFusize;
        if size == 0 {
            return (aligned_base, 0);
        }
        let end_unaligned = addr.saturating_add(size);
        let end_aligned = end_unaligned.saturating_add(0xFFFusize) & !0xFFFusize;
        (aligned_base, end_aligned.saturating_sub(aligned_base))
    }

    #[inline(always)]
    pub fn exec_evaluate_kuser_liveness(
        current_time: u64,
        last_heartbeat: u64,
        is_heavy_load: bool,
    ) -> (ret: bool)
        ensures ret == spec_evaluate_kuser_liveness(current_time, last_heartbeat, is_heavy_load)
    {
        if last_heartbeat == 0 {
            return false;
        }
        let threshold = if is_heavy_load {
            100_000_000u64
        } else {
            50_000_000u64
        };
        current_time.saturating_sub(last_heartbeat) > threshold
    }

    #[inline(always)]
    pub fn exec_validate_dos_lfanew(e_magic: u16, e_lfanew: i32) -> (ret: bool)
        ensures ret == spec_validate_dos_lfanew(e_magic, e_lfanew)
    {
        e_magic == 0x5A4Du16 && e_lfanew >= 64i32 && e_lfanew <= 0x10_0000i32
    }

    #[inline(always)]
    pub fn exec_nonzero_golden_hash(raw: u32) -> (ret: u32)
        ensures ret == spec_nonzero_golden_hash(raw)
    {
        if raw == 0 {
            0x9E37_79B9u32
        } else {
            raw
        }
    }

    #[inline(always)]
    pub fn exec_decoy_checksum_step(acc: u32, byte: u8) -> (ret: u32)
        ensures ret == spec_decoy_checksum_step(acc, byte)
    {
        acc.wrapping_add(byte as u32)
            .wrapping_mul(31u32)
            .wrapping_add(1u32)
    }
}

// ============================================================================
// EXECUTABLE REFERENCE COMPANIONS (FOR BOLERO CROSS-CHECKING)
// ============================================================================

#[inline]
fn exec_decoy_modrm_len(p: &[u8; 16], modrm_idx: usize) -> usize {
    if modrm_idx >= 16 {
        return 0;
    }
    let modrm = p[modrm_idx];
    let mod_bits = modrm >> 6;
    let rm = modrm & 7;
    if mod_bits == 3 {
        1
    } else if mod_bits == 0 {
        if rm == 4 {
            if modrm_idx + 1 >= 16 {
                0
            } else if (p[modrm_idx + 1] & 7) == 5 {
                6
            } else {
                2
            }
        } else if rm == 5 {
            5
        } else {
            1
        }
    } else if mod_bits == 1 {
        if rm == 4 {
            3
        } else {
            2
        }
    } else if rm == 4 {
        6
    } else {
        5
    }
}

#[inline]
fn exec_decoy_consume_prefixes(p: &[u8; 16], ip: usize) -> (usize, bool, bool) {
    let mut idx = ip;
    let mut has_66 = false;
    let mut prefix_count = 0usize;
    while idx < 16 && prefix_count < 4 {
        let b = p[idx];
        if matches!(
            b,
            0x66 | 0x67 | 0xF0 | 0xF2 | 0xF3 | 0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65
        ) {
            if b == 0x66 {
                has_66 = true;
            }
            idx += 1;
            prefix_count += 1;
        } else {
            break;
        }
    }
    let mut has_rex_w = false;
    if idx < 16 && (0x40..=0x4F).contains(&p[idx]) {
        has_rex_w = (p[idx] & 0x08) != 0;
        idx += 1;
    }
    (idx, has_66, has_rex_w)
}

#[inline]
fn exec_decoy_step(p: &[u8; 16], ip: usize) -> (bool, usize) {
    if ip >= 5 || ip >= 16 {
        return (false, 16);
    }
    let (op_idx, has_66, has_rex_w) = exec_decoy_consume_prefixes(p, ip);
    if op_idx >= 5 || op_idx >= 16 {
        return (false, 16);
    }
    let op = p[op_idx];
    if matches!(op, 0xC3 | 0xCC | 0xEB | 0xE9) {
        return (true, op_idx + 1);
    }
    if op == 0xFF && op_idx + 1 < 16 && (p[op_idx + 1] & 0x38) == 0x20 {
        return (true, op_idx + 2);
    }
    let imm_word = if has_66 && !has_rex_w { 2 } else { 4 };
    match op {
        0x50..=0x5F | 0x90 | 0x9C | 0x9D | 0xC9 => (false, op_idx + 1),
        0x6A | 0xB0..=0xB7 | 0x04 | 0x0C | 0x14 | 0x1C | 0x24 | 0x2C | 0x34 | 0x3C | 0xA8 => {
            (false, op_idx + 2)
        }
        0x68 => {
            let ret_ip = op_idx + 1 + imm_word;
            if ret_ip < 16 && p[ret_ip] == 0xC3 {
                (true, ret_ip + 1)
            } else {
                (false, ret_ip)
            }
        }
        0x05 | 0x0D | 0x15 | 0x1D | 0x25 | 0x2D | 0x35 | 0x3D | 0xA9 => {
            (false, op_idx + 1 + imm_word)
        }
        0xB8..=0xBF => (false, op_idx + 1 + if has_rex_w { 8 } else { imm_word }),
        0x80 | 0x82 | 0x83 | 0xC0 | 0xC1 | 0xC6 | 0x6B => {
            let ml = exec_decoy_modrm_len(p, op_idx + 1);
            if ml == 0 {
                (false, 16)
            } else {
                (false, op_idx + 1 + ml + 1)
            }
        }
        0x81 | 0xC7 | 0x69 => {
            let ml = exec_decoy_modrm_len(p, op_idx + 1);
            if ml == 0 {
                (false, 16)
            } else {
                (false, op_idx + 1 + ml + imm_word)
            }
        }
        0xF6 => {
            let ml = exec_decoy_modrm_len(p, op_idx + 1);
            let reg = (p[op_idx + 1] >> 3) & 7;
            let extra = usize::from(reg <= 1);
            if ml == 0 {
                (false, 16)
            } else {
                (false, op_idx + 1 + ml + extra)
            }
        }
        0xF7 => {
            let ml = exec_decoy_modrm_len(p, op_idx + 1);
            let reg = (p[op_idx + 1] >> 3) & 7;
            let extra = if reg <= 1 { imm_word } else { 0 };
            if ml == 0 {
                (false, 16)
            } else {
                (false, op_idx + 1 + ml + extra)
            }
        }
        0x00..=0x03
        | 0x08..=0x0B
        | 0x10..=0x13
        | 0x18..=0x1B
        | 0x20..=0x23
        | 0x28..=0x2B
        | 0x30..=0x33
        | 0x38..=0x3B
        | 0x63
        | 0x84..=0x8B
        | 0x8D
        | 0x8F
        | 0xD0..=0xD3
        | 0xFE
        | 0xFF => {
            let ml = exec_decoy_modrm_len(p, op_idx + 1);
            if ml == 0 {
                (false, 16)
            } else {
                (false, op_idx + 1 + ml)
            }
        }
        0x0F => {
            if op_idx + 1 >= 16 {
                (false, 16)
            } else {
                let op2 = p[op_idx + 1];
                if (0x80..=0x8F).contains(&op2) {
                    (false, op_idx + 6)
                } else if matches!(
                    op2,
                    0x10..=0x1F | 0x28..=0x2F | 0x40..=0x4F | 0xAF | 0xB6 | 0xB7 | 0xBE | 0xBF
                ) {
                    let ml = exec_decoy_modrm_len(p, op_idx + 2);
                    if ml == 0 {
                        (false, 16)
                    } else {
                        (false, op_idx + 2 + ml)
                    }
                } else {
                    (false, 16)
                }
            }
        }
        _ => (false, 16),
    }
}

#[inline]
pub fn exec_is_decoy_payload_tampered_16(p: [u8; 16]) -> bool {
    if p == [0u8; 16] {
        return false;
    }
    let entry = if p[0] != 0x90 {
        0
    } else if p[1] != 0x90 {
        1
    } else if p[2] != 0x90 {
        2
    } else {
        3
    };
    if entry >= 3 {
        return true;
    }
    let d12 = entry + 12 <= 16
        && (p[entry] & 0xF8) == 0x48
        && (0xB8..=0xBF).contains(&p[entry + 1])
        && p[entry + 10] == 0xFF
        && ((0xD0..=0xD7).contains(&p[entry + 11]) || (0xE0..=0xE7).contains(&p[entry + 11]));
    let d13 = entry + 13 <= 16
        && (p[entry] & 0xF8) == 0x48
        && (0xB8..=0xBF).contains(&p[entry + 1])
        && (p[entry + 10] & 0xF0) == 0x40
        && p[entry + 11] == 0xFF
        && ((0xD0..=0xD7).contains(&p[entry + 12]) || (0xE0..=0xE7).contains(&p[entry + 12]));
    if d12 || d13 {
        return true;
    }
    let (h0, ip1) = exec_decoy_step(&p, entry);
    let (h1, ip2) = exec_decoy_step(&p, ip1);
    let (h2, ip3) = exec_decoy_step(&p, ip2);
    let (h3, ip4) = exec_decoy_step(&p, ip3);
    let (h4, _) = exec_decoy_step(&p, ip4);
    h0 || h1 || h2 || h3 || h4
}

#[inline(always)]
pub fn exec_release_decoy_write_lock_if_owned(
    owner: u32,
    seq: u64,
    cur_tid: u32,
) -> (bool, u32, u64) {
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

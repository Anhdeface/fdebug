use super::*;

verus! {

    // ========================================================================
    // 1. SPLITMIX64 & MISMATCH ARX CONSTANTS AND MOD-2^64 INVERSES
    // ========================================================================

    pub open spec fn sm_c1() -> u64 { 0x9E37_79B9_7F4A_7C15u64 }
    pub open spec fn sm_c1_inv() -> u64 { 0xF1DE_83E1_9937_733Du64 }
    pub open spec fn sm_c2() -> u64 { 0xBF58_476D_1CE4_E5B9u64 }
    pub open spec fn sm_c2_inv() -> u64 { 0x96DE_1B17_3F11_9089u64 }
    pub open spec fn sm_c3() -> u64 { 0x94D0_49BB_1331_11EBu64 }
    pub open spec fn sm_c3_inv() -> u64 { 0x3196_42B2_D24D_8EC3u64 }

    pub open spec fn mismatch_xor() -> u64 { 0xBAAD_F00D_CAFE_BABEu64 }
    pub open spec fn mismatch_mul() -> u64 { 0x517C_C1B7_2722_0A95u64 }
    pub open spec fn mismatch_mul_inv() -> u64 { 0x2040_003D_7809_70BDu64 }

    pub open spec fn trapdoor_mask() -> u64 { 0x1337_C0DE_5A5A_A5A5u64 }
    pub open spec fn dead_token() -> u64 { 0xDEAD_DEAD_DEAD_DEADu64 }
    pub open spec fn canonical_clean_token() -> u64 { 0xAB36_3CF8_9382_3D04u64 }

    pub open spec fn spec_rotl64_13(x: u64) -> u64 {
        (x << 13u64) | (x >> 51u64)
    }

    pub open spec fn spec_rotr64_13(x: u64) -> u64 {
        (x >> 13u64) | (x << 51u64)
    }

    /// Theorem: All SplitMix64 and mismatch multipliers have exact 64-bit modular inverses.
    pub proof fn lemma_splitmix64_constants_inverses()
        ensures
            sm_c1().wrapping_mul(sm_c1_inv()) == 1u64,
            sm_c1_inv().wrapping_mul(sm_c1()) == 1u64,
            sm_c2().wrapping_mul(sm_c2_inv()) == 1u64,
            sm_c2_inv().wrapping_mul(sm_c2()) == 1u64,
            sm_c3().wrapping_mul(sm_c3_inv()) == 1u64,
            sm_c3_inv().wrapping_mul(sm_c3()) == 1u64,
            mismatch_mul().wrapping_mul(mismatch_mul_inv()) == 1u64,
            mismatch_mul_inv().wrapping_mul(mismatch_mul()) == 1u64,
    {
        assert(
            sm_c1().wrapping_mul(sm_c1_inv()) == 1u64
                && sm_c1_inv().wrapping_mul(sm_c1()) == 1u64
                && sm_c2().wrapping_mul(sm_c2_inv()) == 1u64
                && sm_c2_inv().wrapping_mul(sm_c2()) == 1u64
                && sm_c3().wrapping_mul(sm_c3_inv()) == 1u64
                && sm_c3_inv().wrapping_mul(sm_c3()) == 1u64
                && mismatch_mul().wrapping_mul(mismatch_mul_inv()) == 1u64
                && mismatch_mul_inv().wrapping_mul(mismatch_mul()) == 1u64
        ) by (bit_vector);
    }

    // ========================================================================
    // 2. MATCH EVOLUTION: SPLITMIX64 BIJECTIVITY & TRAPDOOR ESCAPE
    // ========================================================================

    pub open spec fn spec_splitmix64_core(token: u64, current_hash: u32) -> u64 {
        let y0 = spec_rotl64_13(token) ^ (current_hash as u64);
        let m1 = y0.wrapping_mul(sm_c1());
        let y1 = m1 ^ (m1 >> 30u64);
        let m2 = y1.wrapping_mul(sm_c2());
        let y2 = m2 ^ (m2 >> 27u64);
        let m3 = y2.wrapping_mul(sm_c3());
        m3 ^ (m3 >> 31u64)
    }

    pub open spec fn spec_inv_splitmix64_core(evolved: u64, current_hash: u32) -> u64 {
        let m3 = evolved ^ (evolved >> 31u64) ^ (evolved >> 62u64);
        let y2 = m3.wrapping_mul(sm_c3_inv());
        let m2 = y2 ^ (y2 >> 27u64) ^ (y2 >> 54u64);
        let y1 = m2.wrapping_mul(sm_c2_inv());
        let m1 = y1 ^ (y1 >> 30u64) ^ (y1 >> 60u64);
        let y0 = m1.wrapping_mul(sm_c1_inv());
        spec_rotr64_13(y0 ^ (current_hash as u64))
    }

    pub open spec fn spec_evolve_match(token: u64, current_hash: u32) -> u64 {
        let core = spec_splitmix64_core(token, current_hash);
        if core == 0u64 || core == dead_token() {
            core ^ trapdoor_mask()
        } else {
            core
        }
    }

    /// Theorem: SplitMix64 match core is a two-sided bijection on Z_{2^64}.
    proof fn lemma_sm_xorshift31_inv(x: u64)
        ensures
            ((x ^ (x >> 31u64)) ^ ((x ^ (x >> 31u64)) >> 31u64) ^ ((x ^ (x >> 31u64)) >> 62u64)) == x,
            ((x ^ (x >> 31u64) ^ (x >> 62u64)) ^ ((x ^ (x >> 31u64) ^ (x >> 62u64)) >> 31u64)) == x,
    {
        assert(
            ((x ^ (x >> 31u64)) ^ ((x ^ (x >> 31u64)) >> 31u64) ^ ((x ^ (x >> 31u64)) >> 62u64)) == x
                && ((x ^ (x >> 31u64) ^ (x >> 62u64)) ^ ((x ^ (x >> 31u64) ^ (x >> 62u64)) >> 31u64)) == x
        ) by (bit_vector);
    }

    proof fn lemma_sm_xorshift27_inv(x: u64)
        ensures
            ((x ^ (x >> 27u64)) ^ ((x ^ (x >> 27u64)) >> 27u64) ^ ((x ^ (x >> 27u64)) >> 54u64)) == x,
            ((x ^ (x >> 27u64) ^ (x >> 54u64)) ^ ((x ^ (x >> 27u64) ^ (x >> 54u64)) >> 27u64)) == x,
    {
        assert(
            ((x ^ (x >> 27u64)) ^ ((x ^ (x >> 27u64)) >> 27u64) ^ ((x ^ (x >> 27u64)) >> 54u64)) == x
                && ((x ^ (x >> 27u64) ^ (x >> 54u64)) ^ ((x ^ (x >> 27u64) ^ (x >> 54u64)) >> 27u64)) == x
        ) by (bit_vector);
    }

    proof fn lemma_sm_xorshift30_inv(x: u64)
        ensures
            ((x ^ (x >> 30u64)) ^ ((x ^ (x >> 30u64)) >> 30u64) ^ ((x ^ (x >> 30u64)) >> 60u64)) == x,
            ((x ^ (x >> 30u64) ^ (x >> 60u64)) ^ ((x ^ (x >> 30u64) ^ (x >> 60u64)) >> 30u64)) == x,
    {
        assert(
            ((x ^ (x >> 30u64)) ^ ((x ^ (x >> 30u64)) >> 30u64) ^ ((x ^ (x >> 30u64)) >> 60u64)) == x
                && ((x ^ (x >> 30u64) ^ (x >> 60u64)) ^ ((x ^ (x >> 30u64) ^ (x >> 60u64)) >> 30u64)) == x
        ) by (bit_vector);
    }

    proof fn lemma_sm_mul_inv(x: u64, c: u64, cinv: u64)
        requires c.wrapping_mul(cinv) == 1u64
        ensures
            x.wrapping_mul(c).wrapping_mul(cinv) == x,
            x.wrapping_mul(cinv).wrapping_mul(c) == x,
    {
        assert(
            c.wrapping_mul(cinv) == 1u64
                ==> (x.wrapping_mul(c).wrapping_mul(cinv) == x
                    && x.wrapping_mul(cinv).wrapping_mul(c) == x)
        ) by (bit_vector);
    }

    proof fn lemma_sm_rot13_inv(x: u64)
        ensures
            spec_rotr64_13(spec_rotl64_13(x)) == x,
            spec_rotl64_13(spec_rotr64_13(x)) == x,
    {
        assert(
            spec_rotr64_13(spec_rotl64_13(x)) == x
                && spec_rotl64_13(spec_rotr64_13(x)) == x
        ) by (bit_vector);
    }

    pub proof fn theorem_splitmix64_core_invertible(token: u64, current_hash: u32)
        ensures
            spec_inv_splitmix64_core(spec_splitmix64_core(token, current_hash), current_hash) == token,
            spec_splitmix64_core(spec_inv_splitmix64_core(token, current_hash), current_hash) == token,
    {
        lemma_splitmix64_constants_inverses();
        // Forward -> inverse
        let y0 = spec_rotl64_13(token) ^ (current_hash as u64);
        let m1 = y0.wrapping_mul(sm_c1());
        let y1 = m1 ^ (m1 >> 30u64);
        let m2 = y1.wrapping_mul(sm_c2());
        let y2 = m2 ^ (m2 >> 27u64);
        let m3 = y2.wrapping_mul(sm_c3());
        lemma_sm_xorshift31_inv(m3);
        lemma_sm_mul_inv(y2, sm_c3(), sm_c3_inv());
        lemma_sm_xorshift27_inv(m2);
        lemma_sm_mul_inv(y1, sm_c2(), sm_c2_inv());
        lemma_sm_xorshift30_inv(m1);
        lemma_sm_mul_inv(y0, sm_c1(), sm_c1_inv());
        assert(((spec_rotl64_13(token) ^ (current_hash as u64)) ^ (current_hash as u64)) == spec_rotl64_13(token)) by (bit_vector);
        lemma_sm_rot13_inv(token);
        // Inverse -> forward
        let im3 = token ^ (token >> 31u64) ^ (token >> 62u64);
        let iy2 = im3.wrapping_mul(sm_c3_inv());
        let im2 = iy2 ^ (iy2 >> 27u64) ^ (iy2 >> 54u64);
        let iy1 = im2.wrapping_mul(sm_c2_inv());
        let im1 = iy1 ^ (iy1 >> 30u64) ^ (iy1 >> 60u64);
        let iy0 = im1.wrapping_mul(sm_c1_inv());
        lemma_sm_rot13_inv(iy0 ^ (current_hash as u64));
        assert(((iy0 ^ (current_hash as u64)) ^ (current_hash as u64)) == iy0) by (bit_vector);
        lemma_sm_mul_inv(im1, sm_c1(), sm_c1_inv());
        lemma_sm_xorshift30_inv(iy1);
        lemma_sm_mul_inv(im2, sm_c2(), sm_c2_inv());
        lemma_sm_xorshift27_inv(iy2);
        lemma_sm_mul_inv(im3, sm_c3(), sm_c3_inv());
        lemma_sm_xorshift31_inv(token);
    }

    /// Theorem: SplitMix64 match core is injective in `token` for any fixed hash.
    pub proof fn theorem_splitmix64_core_injective_in_token(t1: u64, t2: u64, current_hash: u32)
        requires t1 != t2
        ensures spec_splitmix64_core(t1, current_hash) != spec_splitmix64_core(t2, current_hash)
    {
        theorem_splitmix64_core_invertible(t1, current_hash);
        theorem_splitmix64_core_invertible(t2, current_hash);
    }

    /// Theorem: SplitMix64 match core is injective in `current_hash` for any fixed token.
    pub proof fn theorem_splitmix64_core_injective_in_hash(token: u64, h1: u32, h2: u32)
        requires h1 != h2
        ensures spec_splitmix64_core(token, h1) != spec_splitmix64_core(token, h2)
    {
        assert(
            h1 != h2 ==> (spec_rotl64_13(token) ^ (h1 as u64)) != (spec_rotl64_13(token) ^ (h2 as u64))
        ) by (bit_vector);
        let y0_1 = spec_rotl64_13(token) ^ (h1 as u64);
        let y0_2 = spec_rotl64_13(token) ^ (h2 as u64);
        lemma_splitmix64_constants_inverses();
        lemma_sm_mul_inv(y0_1, sm_c1(), sm_c1_inv());
        lemma_sm_mul_inv(y0_2, sm_c1(), sm_c1_inv());
        let m1_1 = y0_1.wrapping_mul(sm_c1());
        let m1_2 = y0_2.wrapping_mul(sm_c1());
        lemma_sm_xorshift30_inv(m1_1);
        lemma_sm_xorshift30_inv(m1_2);
        let y1_1 = m1_1 ^ (m1_1 >> 30u64);
        let y1_2 = m1_2 ^ (m1_2 >> 30u64);
        lemma_sm_mul_inv(y1_1, sm_c2(), sm_c2_inv());
        lemma_sm_mul_inv(y1_2, sm_c2(), sm_c2_inv());
        let m2_1 = y1_1.wrapping_mul(sm_c2());
        let m2_2 = y1_2.wrapping_mul(sm_c2());
        lemma_sm_xorshift27_inv(m2_1);
        lemma_sm_xorshift27_inv(m2_2);
        let y2_1 = m2_1 ^ (m2_1 >> 27u64);
        let y2_2 = m2_2 ^ (m2_2 >> 27u64);
        lemma_sm_mul_inv(y2_1, sm_c3(), sm_c3_inv());
        lemma_sm_mul_inv(y2_2, sm_c3(), sm_c3_inv());
        let m3_1 = y2_1.wrapping_mul(sm_c3());
        let m3_2 = y2_2.wrapping_mul(sm_c3());
        lemma_sm_xorshift31_inv(m3_1);
        lemma_sm_xorshift31_inv(m3_2);
    }

    /// Theorem: Trapdoor escape guarantees `evolve_token_match` never outputs 0 or DEAD_TOKEN.
    pub proof fn theorem_evolve_match_trapdoor_escape(token: u64, current_hash: u32)
        ensures
            spec_evolve_match(token, current_hash) != 0u64,
            spec_evolve_match(token, current_hash) != dead_token(),
    {
        assert(
            spec_evolve_match(token, current_hash) != 0u64
                && spec_evolve_match(token, current_hash) != dead_token()
        ) by (bit_vector);
    }

    // ========================================================================
    // 3. MISMATCH EVOLUTION: BIJECTIVITY, ESCAPE & CANONICAL NON-INVOLUTION
    // ========================================================================

    pub open spec fn spec_evolve_mismatch_core(token: u64) -> u64 {
        let x = spec_rotl64_13(token ^ mismatch_xor());
        x.wrapping_mul(mismatch_mul()).wrapping_add(1u64)
    }

    pub open spec fn spec_inv_evolve_mismatch_core(evolved: u64) -> u64 {
        let unadd = evolved.wrapping_sub(1u64);
        let unmul = unadd.wrapping_mul(mismatch_mul_inv());
        spec_rotr64_13(unmul) ^ mismatch_xor()
    }

    pub open spec fn spec_evolve_mismatch(token: u64) -> u64 {
        let core = spec_evolve_mismatch_core(token);
        if core == 0u64 || core == dead_token() {
            core ^ trapdoor_mask()
        } else {
            core
        }
    }

    /// Theorem: Mismatch core is a two-sided bijection on Z_{2^64}.
    pub proof fn theorem_mismatch_core_invertible(token: u64)
        ensures
            spec_inv_evolve_mismatch_core(spec_evolve_mismatch_core(token)) == token,
            spec_evolve_mismatch_core(spec_inv_evolve_mismatch_core(token)) == token,
    {
        lemma_splitmix64_constants_inverses();
        let x = spec_rotl64_13(token ^ mismatch_xor());
        let p = x.wrapping_mul(mismatch_mul());
        assert(p.wrapping_add(1u64).wrapping_sub(1u64) == p) by (bit_vector);
        lemma_sm_mul_inv(x, mismatch_mul(), mismatch_mul_inv());
        lemma_sm_rot13_inv(token ^ mismatch_xor());
        assert(((token ^ mismatch_xor()) ^ mismatch_xor()) == token) by (bit_vector);

        let unadd = token.wrapping_sub(1u64);
        let unmul = unadd.wrapping_mul(mismatch_mul_inv());
        let rx = spec_rotr64_13(unmul) ^ mismatch_xor();
        assert((((spec_rotr64_13(token.wrapping_sub(1u64).wrapping_mul(mismatch_mul_inv())) ^ mismatch_xor()) ^ mismatch_xor()) == spec_rotr64_13(token.wrapping_sub(1u64).wrapping_mul(mismatch_mul_inv())))) by (bit_vector);
        lemma_sm_rot13_inv(unmul);
        lemma_sm_mul_inv(unadd, mismatch_mul(), mismatch_mul_inv());
        assert(token.wrapping_sub(1u64).wrapping_add(1u64) == token) by (bit_vector);
    }

    /// Theorem: Mismatch core is strictly injective on u64.
    pub proof fn theorem_mismatch_core_injective(t1: u64, t2: u64)
        requires t1 != t2
        ensures spec_evolve_mismatch_core(t1) != spec_evolve_mismatch_core(t2)
    {
        theorem_mismatch_core_invertible(t1);
        theorem_mismatch_core_invertible(t2);
    }

    /// Theorem: Trapdoor escape guarantees `evolve_token_mismatch` never outputs 0 or DEAD_TOKEN.
    pub proof fn theorem_evolve_mismatch_trapdoor_escape(token: u64)
        ensures
            spec_evolve_mismatch(token) != 0u64,
            spec_evolve_mismatch(token) != dead_token(),
    {
        assert(
            spec_evolve_mismatch(token) != 0u64
                && spec_evolve_mismatch(token) != dead_token()
        ) by (bit_vector);
    }

    /// Theorem: Non-fixed-point and non-involution on canonical golden/clean tokens (1..3 steps).
    pub proof fn theorem_evolve_mismatch_canonical_non_involution()
        ensures
            spec_evolve_mismatch(canonical_clean_token()) != canonical_clean_token(),
            spec_evolve_mismatch(spec_evolve_mismatch(canonical_clean_token())) != canonical_clean_token(),
            spec_evolve_mismatch(spec_evolve_mismatch(spec_evolve_mismatch(canonical_clean_token()))) != canonical_clean_token(),
            spec_evolve_mismatch(0u64) != 0u64,
            spec_evolve_mismatch(spec_evolve_mismatch(0u64)) != 0u64,
            spec_evolve_mismatch(dead_token()) != dead_token(),
            spec_evolve_mismatch(spec_evolve_mismatch(dead_token())) != dead_token(),
            spec_evolve_mismatch(0xDEADBEEFCAFEBABEu64) != 0xDEADBEEFCAFEBABEu64,
            spec_evolve_mismatch(spec_evolve_mismatch(0xDEADBEEFCAFEBABEu64)) != 0xDEADBEEFCAFEBABEu64,
    {
        assert(
            spec_evolve_mismatch(canonical_clean_token()) != canonical_clean_token()
                && spec_evolve_mismatch(spec_evolve_mismatch(canonical_clean_token())) != canonical_clean_token()
                && spec_evolve_mismatch(spec_evolve_mismatch(spec_evolve_mismatch(canonical_clean_token()))) != canonical_clean_token()
                && spec_evolve_mismatch(0u64) != 0u64
                && spec_evolve_mismatch(spec_evolve_mismatch(0u64)) != 0u64
                && spec_evolve_mismatch(dead_token()) != dead_token()
                && spec_evolve_mismatch(spec_evolve_mismatch(dead_token())) != dead_token()
                && spec_evolve_mismatch(0xDEADBEEFCAFEBABEu64) != 0xDEADBEEFCAFEBABEu64
                && spec_evolve_mismatch(spec_evolve_mismatch(0xDEADBEEFCAFEBABEu64)) != 0xDEADBEEFCAFEBABEu64
        ) by (bit_vector);
    }

    // Verified executable companions locked to `spec_*` by Z3 postconditions
    #[inline(always)]
    pub fn exec_splitmix64_core(token: u64, current_hash: u32) -> (ret: u64)
        ensures ret == spec_splitmix64_core(token, current_hash)
    {
        let mut mixed =
            (token.rotate_left(13) ^ (current_hash as u64)).wrapping_mul(0x9E37_79B9_7F4A_7C15u64);
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9u64);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EBu64);
        let res = mixed ^ (mixed >> 31);
        assert(token.rotate_left(13) == spec_rotl64_13(token)) by (bit_vector);
        res
    }

    #[inline(always)]
    pub fn exec_evolve_match(token: u64, current_hash: u32) -> (ret: u64)
        ensures ret == spec_evolve_match(token, current_hash)
    {
        let core = exec_splitmix64_core(token, current_hash);
        if core == 0 || core == 0xDEAD_DEAD_DEAD_DEADu64 {
            core ^ 0x1337_C0DE_5A5A_A5A5u64
        } else {
            core
        }
    }

    #[inline(always)]
    pub fn exec_evolve_mismatch_core(token: u64) -> (ret: u64)
        ensures ret == spec_evolve_mismatch_core(token)
    {
        let res = (token ^ 0xBAAD_F00D_CAFE_BABEu64)
            .rotate_left(13)
            .wrapping_mul(0x517C_C1B7_2722_0A95u64)
            .wrapping_add(1);
        assert((token ^ 0xBAAD_F00D_CAFE_BABEu64).rotate_left(13) == spec_rotl64_13(token ^ 0xBAAD_F00D_CAFE_BABEu64)) by (bit_vector);
        res
    }

    #[inline(always)]
    pub fn exec_evolve_mismatch(token: u64) -> (ret: u64)
        ensures ret == spec_evolve_mismatch(token)
    {
        let core = exec_evolve_mismatch_core(token);
        if core == 0 || core == 0xDEAD_DEAD_DEAD_DEADu64 {
            core ^ 0x1337_C0DE_5A5A_A5A5u64
        } else {
            core
        }
    }

    // ========================================================================
    // 4. 1KB SHARD PARTITIONING & PE HEADER / ANCHOR BOUNDS SAFETY
    // ========================================================================

    pub open spec fn spec_num_shards(text_size: nat) -> nat {
        (text_size + 1023nat) / 1024nat
    }

    pub open spec fn spec_shard_offset(shard_idx: nat) -> nat {
        shard_idx * 1024nat
    }

    pub open spec fn spec_shard_chunk_size(text_size: nat, shard_idx: nat) -> nat {
        let off = spec_shard_offset(shard_idx);
        let rem = if text_size > off { (text_size - off) as nat } else { 0nat };
        if rem <= 1024nat { rem } else { 1024nat }
    }

    /// Theorem: Shard indexing and slice length stay strictly within `[0, text_size]`.
    pub proof fn theorem_shard_bounds_safety(text_size: nat, shard_idx: nat)
        requires
            text_size > 0,
            shard_idx < spec_num_shards(text_size),
        ensures
            spec_shard_offset(shard_idx) < text_size,
            spec_shard_chunk_size(text_size, shard_idx) > 0,
            spec_shard_chunk_size(text_size, shard_idx) <= 1024,
            spec_shard_offset(shard_idx) + spec_shard_chunk_size(text_size, shard_idx) <= text_size,
    {
    }

    /// Specification of `validate_pe_header_offsets` bounds invariants.
    /// Section header size on PE32+ is 40 bytes.
    pub open spec fn spec_pe_headers_valid(
        e_lfanew: int,
        opt_size: int,
        num_sections: int,
        size_of_headers: int,
    ) -> bool {
        e_lfanew >= 64
            && e_lfanew <= 0x10_0000
            && opt_size >= 240
            && opt_size <= 0xFFFF
            && num_sections > 0
            && num_sections <= 96
            && (e_lfanew + 24 + opt_size + num_sections * 40) <= size_of_headers
    }

    /// Theorem: Validated PE headers guarantee strictly ordered, overflow-free offsets within SizeOfHeaders.
    pub proof fn theorem_pe_header_bounds_safe(
        e_lfanew: int,
        opt_size: int,
        num_sections: int,
        size_of_headers: int,
    )
        requires
            spec_pe_headers_valid(e_lfanew, opt_size, num_sections, size_of_headers),
            size_of_headers <= 0xFFFF_FFFF,
        ensures ({
            let nt_offset = e_lfanew;
            let sec_hdr_off = nt_offset + 24 + opt_size;
            let headers_end = sec_hdr_off + num_sections * 40;
            nt_offset >= 64
                && sec_hdr_off > nt_offset
                && headers_end > sec_hdr_off
                && headers_end <= size_of_headers
        }),
    {
    }

    /// Specification of `adjust_text_bounds_with_anchor`.
    pub open spec fn spec_anchor_adjusted_bounds(
        text_rva: u32,
        text_size: u32,
        base_addr: usize,
        anchor_addr: usize,
    ) -> (u32, u32) {
        let text_end = (text_rva as nat) + (text_size as nat);
        if anchor_addr >= base_addr && (anchor_addr - base_addr) <= (u32::MAX as nat) {
            let anchor_rva = (anchor_addr - base_addr) as u32;
            if anchor_rva >= text_rva && (anchor_rva as nat) < text_end {
                (anchor_rva, (text_end - (anchor_rva as nat)) as u32)
            } else {
                (text_rva, text_size)
            }
        } else {
            (text_rva, text_size)
        }
    }

    /// Theorem: Anchor adjustment preserves end bound, non-zero size, and u32 non-overflow.
    pub proof fn theorem_anchor_adjustment_bounded(
        text_rva: u32,
        text_size: u32,
        base_addr: usize,
        anchor_addr: usize,
    )
        requires
            text_size > 0,
            (text_rva as nat) + (text_size as nat) <= (u32::MAX as nat),
        ensures ({
            let res = spec_anchor_adjusted_bounds(text_rva, text_size, base_addr, anchor_addr);
            res.0 >= text_rva
                && res.1 > 0
                && res.1 <= text_size
                && ((res.0 as nat) + (res.1 as nat)) == ((text_rva as nat) + (text_size as nat))
        }),
    {
    }
    #[inline(always)]
    pub fn exec_pe_headers_valid(
        e_lfanew: i32,
        opt_size: u16,
        num_sections: u16,
        size_of_headers: u32,
    ) -> (ret: bool)
        ensures
            ret == spec_pe_headers_valid(
                e_lfanew as int,
                opt_size as int,
                num_sections as int,
                size_of_headers as int,
            ),
    {
        if e_lfanew < 64 || e_lfanew > 0x10_0000 {
            return false;
        }
        if opt_size < 240 || num_sections == 0 || num_sections > 96 {
            return false;
        }
        let sec_hdr_off = (e_lfanew as usize) + 24 + (opt_size as usize);
        let sec_bytes = (num_sections as usize) * 40;
        let headers_end = sec_hdr_off + sec_bytes;
        headers_end <= (size_of_headers as usize)
    }

    #[inline(always)]
    pub fn exec_anchor_adjusted_bounds(
        text_rva: u32,
        text_size: u32,
        base_addr: usize,
        anchor_addr: usize,
    ) -> (ret: Option<(u32, u32)>)
        ensures
            match ret {
                Some(pair) => {
                    (text_rva as nat) + (text_size as nat) <= (u32::MAX as nat)
                        && pair == spec_anchor_adjusted_bounds(text_rva, text_size, base_addr, anchor_addr)
                }
                None => (text_rva as nat) + (text_size as nat) > (u32::MAX as nat),
            },
    {
        let text_end = match text_rva.checked_add(text_size) {
            Some(v) => v,
            None => return None,
        };
        if anchor_addr >= base_addr {
            let delta = anchor_addr - base_addr;
            if delta <= (u32::MAX as usize) {
                let anchor_rva = delta as u32;
                if anchor_rva >= text_rva && anchor_rva < text_end {
                    return Some((anchor_rva, text_end - anchor_rva));
                }
            }
        }
        Some((text_rva, text_size))
    }
}

// ============================================================================
// EXECUTABLE COMPANION FUNCTIONS FOR BOLERO DIFFERENTIAL CROSS-CHECKING
// ============================================================================

#[inline(always)]
pub fn exec_inv_splitmix64_core(evolved: u64, current_hash: u32) -> u64 {
    let m3 = evolved ^ (evolved >> 31) ^ (evolved >> 62);
    let y2 = m3.wrapping_mul(0x3196_42B2_D24D_8EC3);
    let m2 = y2 ^ (y2 >> 27) ^ (y2 >> 54);
    let y1 = m2.wrapping_mul(0x96DE_1B17_3F11_9089);
    let m1 = y1 ^ (y1 >> 30) ^ (y1 >> 60);
    let y0 = m1.wrapping_mul(0xF1DE_83E1_9937_733D);
    (y0 ^ (current_hash as u64)).rotate_right(13)
}

#[inline(always)]
pub fn exec_inv_evolve_mismatch_core(evolved: u64) -> u64 {
    let unadd = evolved.wrapping_sub(1);
    let unmul = unadd.wrapping_mul(0x2040_003D_7809_70BD);
    unmul.rotate_right(13) ^ 0xBAAD_F00D_CAFE_BABE
}

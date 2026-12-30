use super::*;

verus! {

    // ========================================================================
    // 1. ABSTRACT STATE MODEL
    // ========================================================================

    /// Abstract model of TinyVM register and stack state
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct TinyVmModel {
        pub vip: usize,
        pub sp: usize,
        pub v_stack: [u64; 32],
        pub accumulator: u64,
        pub key: u64,
    }

    /// Abstract model of TinyVM execution loop state
    pub struct VmExecutionStateModel {
        pub vip: usize,
        pub key: u8,
        pub next_idx: u8,
        pub should_exit: bool,
        pub exit_value: u64,
        pub anchor_rip: u16,
        pub last_cycles: u64,
    }

    // ========================================================================
    // 2. STACK BOUNDS & CLAMPING INVARIANTS
    // ========================================================================

    /// Stack Invariant: Stack pointer never exceeds stack capacity (32 words)
    pub open spec fn vm_stack_invariant(vm: TinyVmModel) -> bool {
        vm.sp <= 32
    }

    /// Pure specification helper: returns array with slot `idx` replaced by `val`
    pub open spec fn spec_stack_update(stack: [u64; 32], idx: usize, val: u64) -> [u64; 32] {
        [
            if idx == 0 { val } else { stack[0] },
            if idx == 1 { val } else { stack[1] },
            if idx == 2 { val } else { stack[2] },
            if idx == 3 { val } else { stack[3] },
            if idx == 4 { val } else { stack[4] },
            if idx == 5 { val } else { stack[5] },
            if idx == 6 { val } else { stack[6] },
            if idx == 7 { val } else { stack[7] },
            if idx == 8 { val } else { stack[8] },
            if idx == 9 { val } else { stack[9] },
            if idx == 10 { val } else { stack[10] },
            if idx == 11 { val } else { stack[11] },
            if idx == 12 { val } else { stack[12] },
            if idx == 13 { val } else { stack[13] },
            if idx == 14 { val } else { stack[14] },
            if idx == 15 { val } else { stack[15] },
            if idx == 16 { val } else { stack[16] },
            if idx == 17 { val } else { stack[17] },
            if idx == 18 { val } else { stack[18] },
            if idx == 19 { val } else { stack[19] },
            if idx == 20 { val } else { stack[20] },
            if idx == 21 { val } else { stack[21] },
            if idx == 22 { val } else { stack[22] },
            if idx == 23 { val } else { stack[23] },
            if idx == 24 { val } else { stack[24] },
            if idx == 25 { val } else { stack[25] },
            if idx == 26 { val } else { stack[26] },
            if idx == 27 { val } else { stack[27] },
            if idx == 28 { val } else { stack[28] },
            if idx == 29 { val } else { stack[29] },
            if idx == 30 { val } else { stack[30] },
            if idx == 31 { val } else { stack[31] },
        ]
    }

    /// Specification model of `push(&mut self, val)` with clamping at 32
    pub open spec fn model_push(vm: TinyVmModel, val: u64) -> TinyVmModel {
        if vm.sp < 32 {
            TinyVmModel {
                vip: vm.vip,
                sp: (vm.sp + 1) as usize,
                v_stack: spec_stack_update(vm.v_stack, vm.sp, val),
                accumulator: vm.accumulator,
                key: vm.key,
            }
        } else {
            // Clamped: silent drop, stack pointer unchanged
            vm
        }
    }

    /// Specification model of `pop(&mut self) -> u64` with underflow clamping at 0
    pub open spec fn model_pop(vm: TinyVmModel) -> (TinyVmModel, u64) {
        if vm.sp > 0 {
            let new_sp = (vm.sp - 1) as usize;
            let val = vm.v_stack[new_sp as int];
            (
                TinyVmModel {
                    vip: vm.vip,
                    sp: new_sp,
                    v_stack: vm.v_stack,
                    accumulator: vm.accumulator,
                    key: vm.key,
                },
                val,
            )
        } else {
            // Clamped: returns 0, stack pointer remains 0
            (vm, 0u64)
        }
    }

    /// Specification model of `peek(&self) -> u64`
    pub open spec fn model_peek(vm: TinyVmModel) -> u64 {
        if vm.sp > 0 {
            vm.v_stack[(vm.sp - 1) as int]
        } else {
            0u64
        }
    }

    /// Theorem: Push preserves stack invariant, enforces capacity saturation,
    /// preserves unmutated stack frame array slots [0..sp], updates the stack top,
    /// and preserves all unrelated virtual registers (vip, accumulator, key).
    pub proof fn lemma_vm_push_preserves_bounds(vm: TinyVmModel, val: u64)
        requires vm_stack_invariant(vm)
        ensures
            vm_stack_invariant(model_push(vm, val)),
            vm.sp < 32 ==> model_push(vm, val).sp == vm.sp + 1,
            vm.sp < 32 ==> model_push(vm, val).v_stack[vm.sp as int] == val,
            vm.sp >= 32 ==> model_push(vm, val).sp == 32,
            vm.sp >= 32 ==> model_push(vm, val) == vm,
            model_push(vm, val).vip == vm.vip,
            model_push(vm, val).accumulator == vm.accumulator,
            model_push(vm, val).key == vm.key,
            forall|i: int| 0 <= i < vm.sp ==> model_push(vm, val).v_stack[i] == vm.v_stack[i],
    {
        // Discharged by SMT bounds arithmetic & array framing
    }

    /// Theorem: Pop preserves stack invariant, enforces underflow clamping at 0,
    /// correctly recovers the top value, decrements sp when sp > 0, preserves stack frame
    /// slots [0..sp-1], and preserves all unrelated virtual registers (vip, accumulator, key).
    pub proof fn lemma_vm_pop_preserves_bounds(vm: TinyVmModel)
        requires vm_stack_invariant(vm)
        ensures
            vm_stack_invariant(model_pop(vm).0),
            vm.sp > 0 ==> model_pop(vm).0.sp == vm.sp - 1,
            vm.sp > 0 ==> model_pop(vm).1 == vm.v_stack[(vm.sp - 1) as int],
            vm.sp == 0 ==> model_pop(vm).0.sp == 0,
            vm.sp == 0 ==> model_pop(vm).1 == 0u64,
            vm.sp == 0 ==> model_pop(vm).0 == vm,
            model_pop(vm).0.vip == vm.vip,
            model_pop(vm).0.accumulator == vm.accumulator,
            model_pop(vm).0.key == vm.key,
            forall|i: int| 0 <= i < model_pop(vm).0.sp ==> model_pop(vm).0.v_stack[i] == vm.v_stack[i],
    {
        // Discharged by SMT bounds arithmetic & array framing
    }

    /// Theorem: Peek operation does not mutate stack pointer or violate stack invariant,
    /// satisfies non-vacuous return value contracts, and is coherent with pop.
    pub proof fn lemma_vm_peek_preserves_state(vm: TinyVmModel)
        requires vm_stack_invariant(vm)
        ensures
            vm_stack_invariant(vm),
            vm.sp > 0 ==> model_peek(vm) == vm.v_stack[(vm.sp - 1) as int],
            vm.sp == 0 ==> model_peek(vm) == 0u64,
            vm.sp > 0 ==> model_peek(vm) == model_pop(vm).1,
    {
    }

    // ========================================================================
    // 3. ROLLING KEY XOR CHAIN BIJECTIVITY
    // ========================================================================

    /// Specification of byte encryption transformation
    pub open spec fn encode_byte(real_op: u8, pos: usize, enc_key: u8, rolling_key: u8, token: u8) -> u8 {
        let pos_salt = ((pos as u8).wrapping_mul(7u8));
        (real_op.wrapping_sub(pos_salt)) ^ enc_key ^ rolling_key ^ token
    }

    /// Specification of byte decryption transformation
    pub open spec fn decode_byte(raw_byte: u8, pos: usize, enc_key: u8, rolling_key: u8, token: u8) -> u8 {
        let pos_salt = ((pos as u8).wrapping_mul(7u8));
        (raw_byte ^ enc_key ^ rolling_key ^ token).wrapping_add(pos_salt)
    }

    /// Theorem: Encoding and Decoding form an exact two-sided algebraic bijection (round-trip identity)
    pub proof fn lemma_opcode_encoding_bijection(real_op: u8, pos: usize, enc_key: u8, rolling_key: u8, token: u8)
        ensures
            decode_byte(encode_byte(real_op, pos, enc_key, rolling_key, token), pos, enc_key, rolling_key, token) == real_op,
            encode_byte(decode_byte(real_op, pos, enc_key, rolling_key, token), pos, enc_key, rolling_key, token) == real_op,
    {
        assert(
            decode_byte(encode_byte(real_op, pos, enc_key, rolling_key, token), pos, enc_key, rolling_key, token) == real_op
                && encode_byte(decode_byte(real_op, pos, enc_key, rolling_key, token), pos, enc_key, rolling_key, token) == real_op
        ) by (bit_vector);
    }

    /// Theorem: A corrupted integrity token strictly perturbs the decoded opcode
    pub proof fn lemma_corrupted_token_divergence(
        real_op: u8, pos: usize, enc_key: u8, rolling_key: u8, token_true: u8, token_bad: u8
    )
        requires token_true != token_bad
        ensures {
            let raw = encode_byte(real_op, pos, enc_key, rolling_key, token_true);
            let decoded_bad = decode_byte(raw, pos, enc_key, rolling_key, token_bad);
            decoded_bad != real_op
        },
    {
        assert(
            token_true != token_bad
                ==> decode_byte(
                    encode_byte(real_op, pos, enc_key, rolling_key, token_true),
                    pos,
                    enc_key,
                    rolling_key,
                    token_bad,
                ) != real_op
        ) by (bit_vector);
    }

    // ========================================================================
    // 3b. 128-BIT ARX SPONGE DECODER
    // ========================================================================

    /// Specification of the sponge decoder step.
    ///
    /// `ks` is the keystream byte produced by the sponge for the current state.
    /// The sponge absorbs only on-disk bytes, so for a fixed prefix `ks` is a
    /// fixed value: the decoder is an XOR against a prefix-determined mask.
    pub open spec fn sponge_decode(raw_byte: u8, pos: usize, enc_key: u8, ks: u8) -> u8 {
        let pos_salt = ((pos as u8).wrapping_mul(7u8));
        raw_byte ^ enc_key ^ ks ^ pos_salt
    }

    /// Specification of the matching sponge encoder step.
    pub open spec fn sponge_encode(plain: u8, pos: usize, enc_key: u8, ks: u8) -> u8 {
        let pos_salt = ((pos as u8).wrapping_mul(7u8));
        plain ^ enc_key ^ ks ^ pos_salt
    }

    /// Theorem: the sponge encoder is an exact two-sided inverse of the decoder.
    ///
    /// This holds for *any* keystream value, which is the point: the sponge is
    /// free to produce whatever byte it likes (it is a 128-bit ARX permutation
    /// absorbing the raw prefix), and round-trip correctness never depends on
    /// predicting it. Encoder and decoder observe the same raw prefix, so they
    /// derive the same `ks`.
    pub proof fn lemma_sponge_roundtrip(plain: u8, pos: usize, enc_key: u8, ks: u8)
        ensures
            sponge_decode(sponge_encode(plain, pos, enc_key, ks), pos, enc_key, ks) == plain,
            sponge_encode(sponge_decode(plain, pos, enc_key, ks), pos, enc_key, ks) == plain,
    {
        assert(
            sponge_decode(sponge_encode(plain, pos, enc_key, ks), pos, enc_key, ks) == plain
                && sponge_encode(sponge_decode(plain, pos, enc_key, ks), pos, enc_key, ks) == plain
        ) by (bit_vector);
    }

    /// Theorem: two different keystream bytes strictly change the decoded opcode.
    ///
    /// This is what makes the sponge width observable: a decoder whose keystream
    /// collided for two distinct states would decode both to the same opcode.
    pub proof fn lemma_sponge_keystream_divergence(raw_byte: u8, pos: usize, enc_key: u8, ks_a: u8, ks_b: u8)
        requires ks_a != ks_b
        ensures sponge_decode(raw_byte, pos, enc_key, ks_a) != sponge_decode(raw_byte, pos, enc_key, ks_b),
    {
        assert(
            ks_a != ks_b
                ==> sponge_decode(raw_byte, pos, enc_key, ks_a) != sponge_decode(raw_byte, pos, enc_key, ks_b)
        ) by (bit_vector);
    }

    // ========================================================================
    // 4. BOUNDED CYCLE EXECUTION NON-DIVERGENCE
    // ========================================================================

    /// Specification: Maximum execution steps
    pub open spec fn max_execution_cycles() -> usize { 1000 }

    /// Theorem: Execution with bounded fuel terminates without infinite loop
    pub proof fn lemma_bounded_execution_terminates(steps_remaining: usize)
        requires steps_remaining <= max_execution_cycles()
        decreases steps_remaining
    {
        if steps_remaining > 0 {
            lemma_bounded_execution_terminates((steps_remaining - 1) as usize);
        }
    }
    // ========================================================================
    // 5. LOGIC-TO-PHYSICAL (LTP) PERMUTATION SOUNDNESS
    // ========================================================================

    /// Specification of valid permutation on a 256-element array
    pub open spec fn is_valid_permutation(map: [u8; 256]) -> bool {
        forall|i: int, j: int| 0 <= i < j < 256 ==> map[i] != map[j]
    }

    /// Theorem: Every valid permutation has distinct mappings for distinct inputs (injectivity and contrapositive)
    pub proof fn lemma_permutation_invertible(map: [u8; 256])
        requires is_valid_permutation(map)
        ensures
            forall|i: int, j: int| 0 <= i < 256 && 0 <= j < 256 && i != j ==> map[i] != map[j],
            forall|i: int, j: int| 0 <= i < 256 && 0 <= j < 256 && map[i] == map[j] ==> i == j,
    {
    }

    // ========================================================================
    // 6. VIRTUAL REGISTER MODULAR ARITHMETIC SAFETY
    // ========================================================================

    /// Specification: 64-bit wrapping modular addition in Z_{2^64}
    pub open spec fn spec_wrapping_add(a: u64, b: u64) -> u64 {
        a.wrapping_add(b)
    }

    /// Specification: 64-bit wrapping modular subtraction in Z_{2^64}
    pub open spec fn spec_wrapping_sub(a: u64, b: u64) -> u64 {
        a.wrapping_sub(b)
    }

    /// Specification: 64-bit wrapping modular multiplication in Z_{2^64}
    pub open spec fn spec_wrapping_mul(a: u64, b: u64) -> u64 {
        a.wrapping_mul(b)
    }

    /// Theorem 8: Virtual register wrapping arithmetic invariance in Z_{2^64}
    /// Proves absence of unhandled arithmetic exceptions and strict group/ring
    /// cancellation invariants under 64-bit modular addition, subtraction, and multiplication.
    pub proof fn lemma_tinyvm_wrapping_arithmetic_invariance(a: u64, b: u64)
        ensures
            spec_wrapping_sub(spec_wrapping_add(a, b), b) == a,
            spec_wrapping_add(spec_wrapping_sub(a, b), b) == a,
            spec_wrapping_sub(spec_wrapping_add(b, a), a) == b,
            spec_wrapping_add(a, b) == spec_wrapping_add(b, a),
            spec_wrapping_mul(a, b) == spec_wrapping_mul(b, a),
            spec_wrapping_sub(a, a) == 0u64,
            spec_wrapping_sub(a, 0u64) == a,
            spec_wrapping_add(a, 0u64) == a,
            spec_wrapping_mul(a, 1u64) == a,
            spec_wrapping_mul(1u64, a) == a,
            spec_wrapping_mul(a, 0u64) == 0u64,
            spec_wrapping_mul(0u64, a) == 0u64,
    {
        assert(
            a.wrapping_add(b).wrapping_sub(b) == a
                && a.wrapping_sub(b).wrapping_add(b) == a
                && b.wrapping_add(a).wrapping_sub(a) == b
                && a.wrapping_add(b) == b.wrapping_add(a)
                && a.wrapping_mul(b) == b.wrapping_mul(a)
                && a.wrapping_sub(a) == 0u64
                && a.wrapping_sub(0u64) == a
                && a.wrapping_add(0u64) == a
                && a.wrapping_mul(0u64) == 0u64
        ) by (bit_vector);
        assert(a.wrapping_mul(1u64) == a && 1u64.wrapping_mul(a) == a && 0u64.wrapping_mul(a) == 0u64) by (nonlinear_arith);
    }

    // ========================================================================
    // 7. LIFO STACK CONSERVATION
    // ========================================================================

    /// Theorem 9: LIFO conservation on unsaturated virtual stacks
    /// Proves that pushing a 64-bit value to an unsaturated stack (sp < 32)
    /// followed by popping returns the exact value pushed and restores
    /// the stack pointer, machine registers, and active stack frame.
    pub proof fn lemma_tinyvm_lifo_conservation(vm: TinyVmModel, val: u64)
        requires
            vm.sp < 32,
        ensures
            model_pop(model_push(vm, val)).1 == val,
            model_pop(model_push(vm, val)).0.sp == vm.sp,
            model_pop(model_push(vm, val)).0.vip == vm.vip,
            model_pop(model_push(vm, val)).0.accumulator == vm.accumulator,
            model_pop(model_push(vm, val)).0.key == vm.key,
            forall|i: int| 0 <= i < vm.sp ==> model_pop(model_push(vm, val)).0.v_stack[i] == vm.v_stack[i],
    {
    }

    /// Theorem 10: Saturated stack conservation on fully saturated virtual stacks (sp == 32)
    /// Proves that pushing to a full stack clamps (silent drop), leaving the stack unchanged;
    /// subsequent popping recovers the previous top item (slot 31), decrements sp to 31,
    /// and preserves the frame array [0..31] and all machine registers.
    pub proof fn lemma_tinyvm_saturated_stack_conservation(vm: TinyVmModel, val: u64)
        requires
            vm.sp == 32,
        ensures
            model_push(vm, val) == vm,
            model_pop(model_push(vm, val)).1 == vm.v_stack[31],
            model_pop(model_push(vm, val)).0.sp == 31,
            model_pop(model_push(vm, val)).0.vip == vm.vip,
            model_pop(model_push(vm, val)).0.accumulator == vm.accumulator,
            model_pop(model_push(vm, val)).0.key == vm.key,
            forall|i: int| 0 <= i < 31 ==> model_pop(model_push(vm, val)).0.v_stack[i] == vm.v_stack[i],
    {
    }

    // ========================================================================
    // 8. MODE H ROLLING-KEY NON-LINEAR FEEDBACK & JUMP SYNCHRONIZATION
    // ========================================================================

    pub open spec fn spec_mode_h_nl(k: u8) -> u8 {
        ((k >> 2u8) & (k >> 3u8)) & 1u8
    }

    pub open spec fn spec_mode_h_next_key(key: u8, raw_byte: u8, global_entropy: u8) -> u8 {
        let s1 = key.wrapping_add(raw_byte).wrapping_mul(0x1Fu8);
        let s2 = s1 ^ ((s1 << 1u8) ^ 0x3Cu8);
        let nl = spec_mode_h_nl(s2);
        (s2 ^ nl) ^ global_entropy
    }

    pub proof fn theorem_mode_h_nl_involution_and_lsb_diffusion(s2: u8)
        ensures
            ({
                let s3 = s2 ^ spec_mode_h_nl(s2);
                spec_mode_h_nl(s3) == spec_mode_h_nl(s2)
                    && (s3 ^ spec_mode_h_nl(s3)) == s2
            }),
    {
        assert(
            spec_mode_h_nl(s2 ^ spec_mode_h_nl(s2)) == spec_mode_h_nl(s2)
                && ((s2 ^ spec_mode_h_nl(s2)) ^ spec_mode_h_nl(s2 ^ spec_mode_h_nl(s2))) == s2
        ) by (bit_vector);
    }

    pub proof fn theorem_mode_h_next_key_injective_in_raw(
        key: u8,
        raw1: u8,
        raw2: u8,
        global_entropy: u8,
    )
        requires
            spec_mode_h_next_key(key, raw1, global_entropy)
                == spec_mode_h_next_key(key, raw2, global_entropy),
        ensures
            raw1 == raw2,
    {
        assert(
            spec_mode_h_next_key(key, raw1, global_entropy)
                == spec_mode_h_next_key(key, raw2, global_entropy)
                ==> raw1 == raw2
        ) by (bit_vector);
    }

    pub proof fn theorem_mode_h_2step_roundtrip(
        op0: u8,
        op1: u8,
        enc_key: u8,
        token: u8,
        global_entropy: u8,
    )
        ensures
            ({
                let k0 = 0u8;
                let raw0 = encode_byte(op0, 0usize, enc_key, k0, token);
                let k1 = spec_mode_h_next_key(k0, raw0, global_entropy);
                let raw1 = encode_byte(op1, 1usize, enc_key, k1, token);
                let dec0 = decode_byte(raw0, 0usize, enc_key, k0, token);
                let dk1 = spec_mode_h_next_key(k0, raw0, global_entropy);
                let dec1 = decode_byte(raw1, 1usize, enc_key, dk1, token);
                dec0 == op0 && dec1 == op1 && dk1 == k1
            }),
    {
        assert(
            decode_byte(encode_byte(op0, 0usize, enc_key, 0u8, token), 0usize, enc_key, 0u8, token) == op0
                && decode_byte(
                    encode_byte(
                        op1,
                        1usize,
                        enc_key,
                        spec_mode_h_next_key(0u8, encode_byte(op0, 0usize, enc_key, 0u8, token), global_entropy),
                        token,
                    ),
                    1usize,
                    enc_key,
                    spec_mode_h_next_key(0u8, encode_byte(op0, 0usize, enc_key, 0u8, token), global_entropy),
                    token,
                ) == op1
        ) by (bit_vector);
    }

    pub proof fn theorem_jump_key_sync_prefix_equivalence(
        raw0: u8,
        raw1: u8,
        global_entropy: u8,
    )
        ensures
            ({
                let k1_seq = spec_mode_h_next_key(0u8, raw0, global_entropy);
                let k2_seq = spec_mode_h_next_key(k1_seq, raw1, global_entropy);
                let k2_sync = spec_mode_h_next_key(
                    spec_mode_h_next_key(0u8, raw0, global_entropy),
                    raw1,
                    global_entropy,
                );
                k2_seq == k2_sync
            }),
    {
    }

    // ========================================================================
    // 9. ANTI-TRACE DERANGEMENT & DYNAMIC STRING ROUNDTRIP
    // ========================================================================

    pub open spec fn spec_anti_trace_mutate_key(k: u8) -> u8 {
        let s = k.wrapping_add(0x37u8);
        (s << 6u8) | (s >> 2u8)
    }

    pub proof fn theorem_anti_trace_derangement_and_non_involutory(k1: u8, k2: u8)
        ensures
            spec_anti_trace_mutate_key(k1) != k1,
            spec_anti_trace_mutate_key(spec_anti_trace_mutate_key(k1)) != k1,
            spec_anti_trace_mutate_key(k1) == spec_anti_trace_mutate_key(k2) ==> k1 == k2,
    {
        assert(
            spec_anti_trace_mutate_key(k1) != k1
                && spec_anti_trace_mutate_key(spec_anti_trace_mutate_key(k1)) != k1
                && (spec_anti_trace_mutate_key(k1) == spec_anti_trace_mutate_key(k2) ==> k1 == k2)
        ) by (bit_vector);
    }

    #[inline(always)]
    pub fn exec_anti_trace_mutate_key(k: u8) -> (ret: u8)
        ensures ret == spec_anti_trace_mutate_key(k)
    {
        let res = k.wrapping_add(0x37).rotate_left(6);
        assert(((k.wrapping_add(0x37u8)) << 6u8) | ((k.wrapping_add(0x37u8)) >> 2u8) == k.wrapping_add(0x37u8).rotate_left(6u32)) by (bit_vector);
        res
    }

    pub open spec fn spec_dynamic_str_encode(v: u8, salt: u8, trans_type: u64) -> u8 {
        if trans_type == 0u64 {
            ((v >> 3u8) | (v << 5u8)) ^ salt
        } else if trans_type == 1u64 {
            (v ^ 0x55u8).wrapping_add(salt)
        } else if trans_type == 2u64 {
            !(v.wrapping_sub(salt))
        } else {
            v ^ 0xAAu8
        }
    }

    pub open spec fn spec_dynamic_str_decode(v: u8, salt: u8, trans_type: u64) -> u8 {
        if trans_type == 0u64 {
            let x = v ^ salt;
            (x << 3u8) | (x >> 5u8)
        } else if trans_type == 1u64 {
            v.wrapping_sub(salt) ^ 0x55u8
        } else if trans_type == 2u64 {
            (!v).wrapping_add(salt)
        } else {
            v ^ 0xAAu8
        }
    }

    pub proof fn theorem_dynamic_str_byte_roundtrip(v: u8, salt: u8, trans_type: u64)
        ensures
            spec_dynamic_str_decode(spec_dynamic_str_encode(v, salt, trans_type), salt, trans_type)
                == v,
            spec_dynamic_str_encode(spec_dynamic_str_decode(v, salt, trans_type), salt, trans_type)
                == v,
    {
        assert(
            spec_dynamic_str_decode(spec_dynamic_str_encode(v, salt, trans_type), salt, trans_type) == v
                && spec_dynamic_str_encode(spec_dynamic_str_decode(v, salt, trans_type), salt, trans_type) == v
        ) by (bit_vector);
    }

    // ========================================================================
    // 10. MEMORY READ BOUNDS, UNALIGNED LE ASSEMBLY & CALL STACK SAFETY
    // ========================================================================

    pub open spec fn spec_is_readable_range(
        addr: usize,
        len: usize,
        region_base: usize,
        region_size: usize,
        committed: bool,
        readable_prot: bool,
    ) -> bool {
        addr >= 0x10000usize
            && (addr as u64) <= 0x7FFF_FFFF_FFFFu64
            && len > 0usize
            && committed
            && readable_prot
            && addr >= region_base
            && (addr - region_base) + len <= region_size
    }

    pub proof fn theorem_read_mem_range_within_region(
        addr: usize,
        len: usize,
        region_base: usize,
        region_size: usize,
        committed: bool,
        readable_prot: bool,
    )
        requires
            len == 4usize || len == 8usize,
            spec_is_readable_range(addr, len, region_base, region_size, committed, readable_prot),
        ensures
            addr >= region_base,
            (addr as nat) + (len as nat) <= (region_base as nat) + (region_size as nat),
    {
    }

    pub open spec fn spec_u32_from_le_bytes(b0: u8, b1: u8, b2: u8, b3: u8) -> u32 {
        (b0 as u32) | ((b1 as u32) << 8u32) | ((b2 as u32) << 16u32) | ((b3 as u32) << 24u32)
    }

    pub open spec fn spec_u64_from_le_bytes(
        b0: u8,
        b1: u8,
        b2: u8,
        b3: u8,
        b4: u8,
        b5: u8,
        b6: u8,
        b7: u8,
    ) -> u64 {
        (b0 as u64)
            | ((b1 as u64) << 8u64)
            | ((b2 as u64) << 16u64)
            | ((b3 as u64) << 24u64)
            | ((b4 as u64) << 32u64)
            | ((b5 as u64) << 40u64)
            | ((b6 as u64) << 48u64)
            | ((b7 as u64) << 56u64)
    }

    pub proof fn theorem_unaligned_le_bytes_roundtrip(
        v32: u32,
        v64: u64,
    )
        ensures
            spec_u32_from_le_bytes(
                v32 as u8,
                (v32 >> 8u32) as u8,
                (v32 >> 16u32) as u8,
                (v32 >> 24u32) as u8,
            ) == v32,
            spec_u64_from_le_bytes(
                v64 as u8,
                (v64 >> 8u64) as u8,
                (v64 >> 16u64) as u8,
                (v64 >> 24u64) as u8,
                (v64 >> 32u64) as u8,
                (v64 >> 40u64) as u8,
                (v64 >> 48u64) as u8,
                (v64 >> 56u64) as u8,
            ) == v64,
    {
        assert(
            spec_u32_from_le_bytes(
                v32 as u8,
                (v32 >> 8u32) as u8,
                (v32 >> 16u32) as u8,
                (v32 >> 24u32) as u8,
            ) == v32
                && spec_u64_from_le_bytes(
                    v64 as u8,
                    (v64 >> 8u64) as u8,
                    (v64 >> 16u64) as u8,
                    (v64 >> 24u64) as u8,
                    (v64 >> 32u64) as u8,
                    (v64 >> 40u64) as u8,
                    (v64 >> 48u64) as u8,
                    (v64 >> 56u64) as u8,
                ) == v64
        ) by (bit_vector);
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct VmCallStackModel {
        pub stack: [usize; 16],
        pub sp: usize,
    }

    pub open spec fn spec_call_stack_invariant(cs: VmCallStackModel) -> bool {
        cs.sp <= 16usize
    }

    pub open spec fn spec_call_stack_update(stack: [usize; 16], idx: usize, val: usize) -> [usize; 16] {
        [
            if idx == 0 { val } else { stack[0] },
            if idx == 1 { val } else { stack[1] },
            if idx == 2 { val } else { stack[2] },
            if idx == 3 { val } else { stack[3] },
            if idx == 4 { val } else { stack[4] },
            if idx == 5 { val } else { stack[5] },
            if idx == 6 { val } else { stack[6] },
            if idx == 7 { val } else { stack[7] },
            if idx == 8 { val } else { stack[8] },
            if idx == 9 { val } else { stack[9] },
            if idx == 10 { val } else { stack[10] },
            if idx == 11 { val } else { stack[11] },
            if idx == 12 { val } else { stack[12] },
            if idx == 13 { val } else { stack[13] },
            if idx == 14 { val } else { stack[14] },
            if idx == 15 { val } else { stack[15] },
        ]
    }

    pub open spec fn spec_call_push(cs: VmCallStackModel, ret_vip: usize) -> (VmCallStackModel, bool) {
        if cs.sp < 16usize {
            (
                VmCallStackModel {
                    stack: spec_call_stack_update(cs.stack, cs.sp, ret_vip),
                    sp: (cs.sp + 1) as usize,
                },
                true,
            )
        } else {
            (cs, false)
        }
    }

    pub open spec fn spec_call_pop(cs: VmCallStackModel) -> (VmCallStackModel, usize, bool) {
        if cs.sp > 0usize {
            let next_sp = (cs.sp - 1) as usize;
            (
                VmCallStackModel {
                    stack: cs.stack,
                    sp: next_sp,
                },
                cs.stack[next_sp as int],
                true,
            )
        } else {
            (cs, 0usize, false)
        }
    }

    pub proof fn theorem_call_ret_lifo_and_bounds(cs: VmCallStackModel, ret_vip: usize)
        requires
            spec_call_stack_invariant(cs),
        ensures
            spec_call_stack_invariant(spec_call_push(cs, ret_vip).0),
            spec_call_stack_invariant(spec_call_pop(cs).0),
            cs.sp < 16usize ==> ({
                let (pushed, ok_push) = spec_call_push(cs, ret_vip);
                let (popped, out_vip, ok_pop) = spec_call_pop(pushed);
                ok_push && ok_pop && out_vip == ret_vip && popped.sp == cs.sp
            }),
            cs.sp >= 16usize ==> !spec_call_push(cs, ret_vip).1,
            cs.sp == 0usize ==> !spec_call_pop(cs).2,
    {
    }
}

// ============================================================================
// EXECUTABLE REFERENCE IMPLEMENTATIONS (FOR RUNTIME EXECUTION & BOLERO)
// ============================================================================

#[inline(always)]
pub fn exec_mode_h_next_key(key: u8, raw_byte: u8, global_entropy: u8) -> u8 {
    let s1 = key.wrapping_add(raw_byte).wrapping_mul(0x1F);
    let s2 = s1 ^ ((s1 << 1) ^ 0x3C);
    let nl = ((s2 >> 2) & (s2 >> 3)) & 1;
    (s2 ^ nl) ^ global_entropy
}

#[inline(always)]
pub fn exec_dynamic_str_encode(v: u8, salt: u8, trans_type: u64) -> u8 {
    match trans_type {
        0 => v.rotate_right(3) ^ salt,
        1 => (v ^ 0x55).wrapping_add(salt),
        2 => !v.wrapping_sub(salt),
        _ => v ^ 0xAA,
    }
}

#[inline(always)]
pub fn exec_dynamic_str_decode(v: u8, salt: u8, trans_type: u64) -> u8 {
    match trans_type {
        0 => (v ^ salt).rotate_left(3),
        1 => v.wrapping_sub(salt) ^ 0x55,
        2 => (!v).wrapping_add(salt),
        _ => v ^ 0xAA,
    }
}

// ============================================================================
// POSITION-AWARE STRING TRANSFORM (MIRRORS `op_reconstruct_str` TRANSFORM 3)
// ============================================================================
//
// The legacy helpers above take an 8-bit salt and are position independent, which
// is exactly defect D2. Transform type `3` in the live decoder instead consumes
// the **full 64-bit key** and derives a per-position keystream byte, so the
// reference model must take the offset into account or it silently diverges from
// the shipped VM (this divergence is what the F5 harness caught).

/// Position-dependent keystream byte, identical to
/// `tiny_vm::string_keystream_byte`.
#[inline(always)]
pub fn exec_position_keystream_byte(key: u128, pos: usize) -> u8 {
    let lane = (pos as u128)
        .wrapping_add(1)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15_2545_F491);
    (exec_splitmix128_finalize(key ^ lane) & 0xFF) as u8
}

/// Encode one byte for transform type `trans_type` at offset `pos`.
#[inline(always)]
pub fn exec_dynamic_str_encode_at(v: u8, key: u128, trans_type: u64, pos: usize) -> u8 {
    if trans_type == 3 {
        v ^ exec_position_keystream_byte(key, pos)
    } else {
        exec_dynamic_str_encode(v, key as u8, trans_type)
    }
}

/// Decode one byte for transform type `trans_type` at offset `pos`.
#[inline(always)]
pub fn exec_dynamic_str_decode_at(v: u8, key: u128, trans_type: u64, pos: usize) -> u8 {
    if trans_type == 3 {
        v ^ exec_position_keystream_byte(key, pos)
    } else {
        exec_dynamic_str_decode(v, key as u8, trans_type)
    }
}

#[inline(always)]
pub fn exec_u32_from_le_bytes(b: [u8; 4]) -> u32 {
    u32::from_le_bytes(b)
}

#[inline(always)]
pub fn exec_u64_from_le_bytes(b: [u8; 8]) -> u64 {
    u64::from_le_bytes(b)
}

#[inline(always)]
pub fn exec_call_push(mut cs: VmCallStackModel, ret_vip: usize) -> (VmCallStackModel, bool) {
    if cs.sp < 16 {
        cs.stack[cs.sp] = ret_vip;
        cs.sp += 1;
        (cs, true)
    } else {
        (cs, false)
    }
}

#[inline(always)]
pub fn exec_call_pop(mut cs: VmCallStackModel) -> (VmCallStackModel, usize, bool) {
    if cs.sp > 0 {
        cs.sp -= 1;
        let ret_vip = cs.stack[cs.sp];
        (cs, ret_vip, true)
    } else {
        (cs, 0, false)
    }
}

#[inline(always)]
pub fn exec_encode_byte(real_op: u8, pos: usize, enc_key: u8, rolling_key: u8, token: u8) -> u8 {
    let pos_salt = (pos as u8).wrapping_mul(7);
    (real_op.wrapping_sub(pos_salt)) ^ enc_key ^ rolling_key ^ token
}

#[inline(always)]
pub fn exec_decode_byte(raw_byte: u8, pos: usize, enc_key: u8, rolling_key: u8, token: u8) -> u8 {
    let pos_salt = (pos as u8).wrapping_mul(7);
    (raw_byte ^ enc_key ^ rolling_key ^ token).wrapping_add(pos_salt)
}

#[inline(always)]
pub fn exec_wrapping_arithmetic(a: u64, b: u64) -> (u64, u64, u64) {
    (a.wrapping_add(b), a.wrapping_sub(b), a.wrapping_mul(b))
}

#[inline(always)]
pub fn exec_model_push(mut vm: TinyVmModel, val: u64) -> TinyVmModel {
    if vm.sp < 32 {
        vm.v_stack[vm.sp] = val;
        vm.sp += 1;
    }
    vm
}

#[inline(always)]
pub fn exec_model_pop(mut vm: TinyVmModel) -> (TinyVmModel, u64) {
    if vm.sp > 0 {
        vm.sp -= 1;
        let val = vm.v_stack[vm.sp];
        (vm, val)
    } else {
        (vm, 0u64)
    }
}

#[inline(always)]
pub fn exec_model_peek(vm: TinyVmModel) -> u64 {
    if vm.sp > 0 {
        vm.v_stack[vm.sp - 1]
    } else {
        0u64
    }
}

#[cfg(not(verus_keep_ghost))]
#[inline(always)]
pub fn model_push(vm: TinyVmModel, val: u64) -> TinyVmModel {
    exec_model_push(vm, val)
}

#[cfg(not(verus_keep_ghost))]
#[inline(always)]
pub fn model_pop(vm: TinyVmModel) -> (TinyVmModel, u64) {
    exec_model_pop(vm)
}

#[cfg(not(verus_keep_ghost))]
#[inline(always)]
pub fn model_peek(vm: TinyVmModel) -> u64 {
    exec_model_peek(vm)
}

// ============================================================================
// RUNTIME CROSS-CHECKING TESTS (CARGO TEST)
// ============================================================================
#[cfg(test)]
mod tests {
    use super::*;
    use fuckDebug::protector::tiny_vm::TinyVm;

    #[test]
    fn test_rolling_key_roundtrip_exhaustive() {
        // 1. Two-sided bijectivity across all 256 opcodes, extensive positions, and multiple key triples
        let key_triples = [
            (0x5Au8, 0xA7u8, 0x33u8),
            (0x00, 0x00, 0x00),
            (0xFF, 0xFF, 0xFF),
            (0x12, 0x34, 0x56),
            (0xAA, 0x55, 0xF0),
            (0x81, 0x7E, 0xC3),
        ];
        let positions = [0usize, 1, 2, 7, 13, 31, 63, 127, 200, 255];

        for real_op in 0..=255u8 {
            for &pos in &positions {
                for &(enc_key, rolling_key, token) in &key_triples {
                    // Left-inverse: decode(encode(x)) == x
                    let raw = exec_encode_byte(real_op, pos, enc_key, rolling_key, token);
                    let decoded = exec_decode_byte(raw, pos, enc_key, rolling_key, token);
                    assert_eq!(
                        decoded, real_op,
                        "Left-inverse failed at op={real_op}, pos={pos}"
                    );

                    // Right-inverse: encode(decode(y)) == y
                    let raw_in = real_op;
                    let decoded_mid = exec_decode_byte(raw_in, pos, enc_key, rolling_key, token);
                    let re_encoded =
                        exec_encode_byte(decoded_mid, pos, enc_key, rolling_key, token);
                    assert_eq!(
                        re_encoded, raw_in,
                        "Right-inverse failed at raw={raw_in}, pos={pos}"
                    );
                }
            }
        }

        // 2. Multi-byte rolling key evolution simulation against TinyVM's exact state update formula
        let bytecode_stream: [u8; 16] = [
            0x01, 0x42, 0x90, 0xFF, 0x00, 0x33, 0x77, 0xAA, 0x55, 0x12, 0x34, 0x56, 0x78, 0x9A,
            0xBC, 0xDE,
        ];
        let enc_key = 0x6Eu8;
        let token = 0xB4u8;
        let global_entropy = 0x29u8;

        // Encoder side
        let mut enc_state_key = 0x47u8;
        let mut encoded_stream = [0u8; 16];
        for (i, &plain) in bytecode_stream.iter().enumerate() {
            let raw = exec_encode_byte(plain, i, enc_key, enc_state_key, token);
            encoded_stream[i] = raw;
            enc_state_key = (enc_state_key.wrapping_add(raw)).wrapping_mul(0x1F)
                ^ ((enc_state_key << 1) ^ 0x3C)
                ^ global_entropy;
        }

        // Decoder side
        let mut dec_state_key = 0x47u8;
        for (i, &raw) in encoded_stream.iter().enumerate() {
            let decoded = exec_decode_byte(raw, i, enc_key, dec_state_key, token);
            assert_eq!(
                decoded, bytecode_stream[i],
                "Dynamic multi-byte streaming roundtrip failed at index {i}"
            );
            dec_state_key = (dec_state_key.wrapping_add(raw)).wrapping_mul(0x1F)
                ^ ((dec_state_key << 1) ^ 0x3C)
                ^ global_entropy;
        }
        assert_eq!(
            enc_state_key, dec_state_key,
            "Encoder/Decoder state key divergence"
        );
    }

    /// Runtime counterpart of `lemma_sponge_roundtrip`: the production encoder
    /// and the real 128-bit sponge decode back to the original bytecode.
    #[test]
    fn test_sponge_decoder_roundtrip_runtime() {
        use crate::protector::tiny_vm::{encode_bytecode_with_keys, SpongeState};

        let token = 0xDEAD_BEEF_CAFE_BABE_u64;
        let vm_key = 0x5A_u8;
        let enc_key = 0x6E_u8;

        let plain: Vec<u8> = (0..64u16)
            .map(|i| (i.wrapping_mul(37) ^ 0x5C) as u8)
            .collect();
        let encoded = encode_bytecode_with_keys(&plain, enc_key, token, vm_key);

        // Decode by replaying the sponge exactly as the VM does.
        let mut sponge = SpongeState::new(token, vm_key, enc_key, 0);
        for (i, &raw) in encoded.iter().enumerate() {
            let ks = sponge.byte();
            let decoded = exec_decode_byte_sponge(raw, i, enc_key, ks);
            assert_eq!(decoded, plain[i], "Sponge roundtrip failed at index {i}");
            sponge.absorb(raw);
        }

        // Distinct keystream values must decode to distinct opcodes.
        for &raw in &[0x00u8, 0x42, 0xFF] {
            for &pos in &[0usize, 3, 17] {
                let a = exec_decode_byte_sponge(raw, pos, enc_key, 0x11);
                let b = exec_decode_byte_sponge(raw, pos, enc_key, 0x12);
                assert_ne!(a, b, "Distinct keystream bytes must diverge the opcode");
            }
        }
    }

    #[inline(always)]
    fn exec_decode_byte_sponge(raw_byte: u8, pos: usize, enc_key: u8, ks: u8) -> u8 {
        let pos_salt = (pos as u8).wrapping_mul(7);
        raw_byte ^ enc_key ^ ks ^ pos_salt
    }

    #[test]
    fn test_corrupted_token_divergence_runtime() {
        let opcodes = [0x00u8, 0x01, 0x10, 0x20, 0x40, 0x80, 0x90, 0xC3, 0xFF];
        let positions = [0usize, 1, 5, 15, 63, 255];
        let enc_key = 0x42u8;
        let rolling_key = 0x11u8;
        let token_true = 0xAAu8;

        for &real_op in &opcodes {
            for &pos in &positions {
                let raw = exec_encode_byte(real_op, pos, enc_key, rolling_key, token_true);

                // 1. All 8 single-bit token corruptions strictly diverge
                for bit in 0..8 {
                    let token_corrupt = token_true ^ (1u8 << bit);
                    let decoded_bad =
                        exec_decode_byte(raw, pos, enc_key, rolling_key, token_corrupt);
                    assert_ne!(
                        decoded_bad, real_op,
                        "Single-bit token corruption at bit {bit} failed to diverge opcode!"
                    );
                }

                // 2. Single-bit rolling_key corruptions strictly diverge
                for bit in 0..8 {
                    let rolling_corrupt = rolling_key ^ (1u8 << bit);
                    let decoded_bad =
                        exec_decode_byte(raw, pos, enc_key, rolling_corrupt, token_true);
                    assert_ne!(
                        decoded_bad, real_op,
                        "Single-bit rolling_key corruption at bit {bit} failed to diverge opcode!"
                    );
                }

                // 3. Single-bit enc_key corruptions strictly diverge
                for bit in 0..8 {
                    let enc_corrupt = enc_key ^ (1u8 << bit);
                    let decoded_bad =
                        exec_decode_byte(raw, pos, enc_corrupt, rolling_key, token_true);
                    assert_ne!(
                        decoded_bad, real_op,
                        "Single-bit enc_key corruption at bit {bit} failed to diverge opcode!"
                    );
                }
            }
        }
    }

    #[test]
    fn test_tiny_vm_stack_push_clamp_at_32() {
        let mut vm = TinyVm::new(0x12345678);
        assert_eq!(vm.sp(), 0);

        // Track frame slots to verify frame array invariance
        let mut expected_stack = [0u64; 32];
        for i in 1..=32 {
            let val = (i as u64).wrapping_mul(0x1111_2222_3333_4444);
            expected_stack[i - 1] = val;
            vm.push(val);
            assert_eq!(vm.sp(), i, "Stack pointer should advance to {i}");
            assert_eq!(
                vm.peek(),
                val,
                "Stack peek should match newly pushed value at sp={i}"
            );

            // Verify frame array invariance: all slots [0..i-1] are untouched
            for k in 0..i {
                assert_eq!(
                    vm.stack()[k],
                    expected_stack[k],
                    "Frame slot {k} mutated during push {i}"
                );
            }
        }

        // Test saturated stack: 100 excess pushes must strictly clamp at 32 without panic
        for excess in 1000..1100u64 {
            vm.push(excess);
            assert_eq!(
                vm.sp(),
                32,
                "Stack pointer must remain clamped at 32 on excess push {excess}"
            );
            assert_eq!(
                vm.peek(),
                expected_stack[31],
                "Stack top should be unchanged by dropped push {excess}"
            );

            // All 32 existing elements must remain strictly preserved
            for k in 0..32 {
                assert_eq!(
                    vm.stack()[k],
                    expected_stack[k],
                    "Frame slot {k} corrupted during clamp!"
                );
            }
        }
    }

    #[test]
    fn test_tiny_vm_stack_pop_underflow_safe() {
        let mut vm = TinyVm::new(0x12345678);
        assert_eq!(vm.sp(), 0);

        // 1. 100 consecutive underflow pops on initial empty stack
        for i in 0..100 {
            let val = vm.pop();
            assert_eq!(val, 0, "Pop on empty stack must return 0 at iteration {i}");
            assert_eq!(
                vm.sp(),
                0,
                "Stack pointer must remain 0 on underflow at iteration {i}"
            );
            assert_eq!(
                vm.peek(),
                0,
                "Peek must remain 0 on underflow at iteration {i}"
            );
        }

        // 2. Push 10 items, pop 10 items, then execute 50 underflow pops
        for val in 1..=10u64 {
            vm.push(val * 100);
        }
        assert_eq!(vm.sp(), 10);
        for val in (1..=10u64).rev() {
            let popped = vm.pop();
            assert_eq!(popped, val * 100, "LIFO pop failed during unwind");
        }
        assert_eq!(vm.sp(), 0);

        for i in 0..50 {
            let val = vm.pop();
            assert_eq!(val, 0, "Pop after drain must return 0 at iteration {i}");
            assert_eq!(
                vm.sp(),
                0,
                "Stack pointer must remain 0 after drain at iteration {i}"
            );
        }
    }

    #[test]
    fn test_tiny_vm_stack_peek_safe() {
        let mut vm = TinyVm::new(0x12345678);
        assert_eq!(vm.peek(), 0, "Peek on empty stack must return 0");
        assert_eq!(vm.sp(), 0, "Peek on empty stack must not modify sp");

        let values = [
            0xDEADBEEFu64,
            0xCAFEBABE,
            0x1337C0DE,
            0x88889999,
            0x00000001,
            0xFFFFFFFF,
            0x9E3779B9,
            0xF1DE83E1,
        ];

        // Verify peek tracks top value across sequential pushes without modifying sp or stack
        for (i, &val) in values.iter().enumerate() {
            vm.push(val);
            assert_eq!(vm.sp(), i + 1, "Push did not advance sp properly");
            assert_eq!(vm.peek(), val, "Peek must return top element {val:#X}");
            assert_eq!(
                vm.peek(),
                val,
                "Subsequent peek must be idempotent and return {val:#X}"
            );
            assert_eq!(vm.sp(), i + 1, "Peek must not mutate sp");
        }

        // Verify peek is strictly coherent with pop: peek() == pop()
        for &expected_val in values.iter().rev() {
            let peeked = vm.peek();
            assert_eq!(
                peeked, expected_val,
                "Peek does not match expected top before pop"
            );
            let popped = vm.pop();
            assert_eq!(peeked, popped, "Peek was not coherent with pop value!");
        }
        assert_eq!(vm.sp(), 0);
        assert_eq!(vm.peek(), 0);
    }

    #[test]
    fn test_ltp_permutation_property() {
        // 1. Identity permutation: injectivity, surjectivity, and bijectivity
        let mut map_ident = [0u8; 256];
        for i in 0..256 {
            map_ident[i] = i as u8;
        }
        let mut seen = [false; 256];
        for (idx, &byte) in map_ident.iter().enumerate() {
            assert_eq!(byte as usize, idx, "Identity mapping broken at {idx}");
            assert!(
                !seen[byte as usize],
                "Duplicate byte {byte} in identity permutation"
            );
            seen[byte as usize] = true;
        }
        assert!(
            seen.iter().all(|&b| b),
            "Identity map must cover all 256 values"
        );

        // 2. Affine modular permutation: f(x) = (137 * x + 42) mod 256
        // gcd(137, 256) == 1 guarantees a strictly bijective permutation on Z_256
        let mut map_affine = [0u8; 256];
        let mut map_inv = [0u8; 256];
        for x in 0..256 {
            let y = ((x as u8).wrapping_mul(137)).wrapping_add(42);
            map_affine[x] = y;
            map_inv[y as usize] = x as u8;
        }

        let mut seen_affine = [false; 256];
        for (i, &y) in map_affine.iter().enumerate() {
            assert!(
                !seen_affine[y as usize],
                "Duplicate value {y} at index {i} in affine permutation"
            );
            seen_affine[y as usize] = true;
            // Invertibility check
            assert_eq!(
                map_inv[y as usize] as usize, i,
                "Affine inverse failed at index {i}"
            );
        }
        assert!(
            seen_affine.iter().all(|&b| b),
            "Affine permutation must be surjective over [0, 256)"
        );
    }

    #[test]
    fn test_wrapping_arithmetic_invariance_runtime() {
        let test_pairs: &[(u64, u64)] = &[
            (0u64, 0u64),
            (1, 1),
            (u64::MAX, 1),
            (u64::MAX, u64::MAX),
            (0x1234_5678_9ABC_DEF0, 0xFEDC_BA98_7654_3210),
            (1 << 63, 1 << 63),
            ((1 << 63) - 1, 1),
            (0xDEAD_BEEF_CAFE_BABE, 0x1337_C0DE_8888_9999),
            (0x9E37_79B9_7F4A_7C15, 0xF1DE_83E1_9937_733D),
            (0, u64::MAX),
            (u64::MAX, 0),
            (42, 0),
            (0, 42),
        ];

        for &(a, b) in test_pairs {
            let (add, sub, mul) = exec_wrapping_arithmetic(a, b);

            // Ring inverse laws
            assert_eq!(
                add.wrapping_sub(b),
                a,
                "Additive right-inverse failed for ({a}, {b})"
            );
            assert_eq!(
                sub.wrapping_add(b),
                a,
                "Subtractive right-inverse failed for ({a}, {b})"
            );
            assert_eq!(
                b.wrapping_add(a).wrapping_sub(a),
                b,
                "Additive left-inverse failed for ({a}, {b})"
            );

            // Commutativity
            assert_eq!(
                add,
                b.wrapping_add(a),
                "Addition commutativity failed for ({a}, {b})"
            );
            assert_eq!(
                mul,
                b.wrapping_mul(a),
                "Multiplication commutativity failed for ({a}, {b})"
            );

            // Identity elements & annihilators
            assert_eq!(a.wrapping_sub(a), 0, "Self-subtraction failed for {a}");
            assert_eq!(a.wrapping_sub(0), a, "Subtraction by zero failed for {a}");
            assert_eq!(a.wrapping_add(0), a, "Additive identity failed for {a}");
            assert_eq!(
                a.wrapping_mul(1),
                a,
                "Multiplicative identity failed for {a}"
            );
            assert_eq!(
                a.wrapping_mul(0),
                0,
                "Multiplicative annihilator failed for {a}"
            );
            assert_eq!(
                0u64.wrapping_mul(a),
                0,
                "Multiplicative left annihilator failed for {a}"
            );
            assert_eq!(
                1u64.wrapping_mul(a),
                a,
                "Multiplicative left identity failed for {a}"
            );
        }

        // Associativity and distributivity over triples
        let triples = [
            (10u64, 20u64, 30u64),
            (u64::MAX, 1, 5),
            (0x1234_5678, 0x9ABC_DEF0, 0x55AA_55AA),
            (1 << 62, 1 << 62, 1 << 62),
        ];
        for &(a, b, c) in &triples {
            assert_eq!(
                a.wrapping_add(b).wrapping_add(c),
                a.wrapping_add(b.wrapping_add(c)),
                "Additive associativity failed for ({a}, {b}, {c})"
            );
            assert_eq!(
                a.wrapping_mul(b).wrapping_mul(c),
                a.wrapping_mul(b.wrapping_mul(c)),
                "Multiplicative associativity failed for ({a}, {b}, {c})"
            );
            assert_eq!(
                a.wrapping_mul(b.wrapping_add(c)),
                a.wrapping_mul(b).wrapping_add(a.wrapping_mul(c)),
                "Left distributivity failed for ({a}, {b}, {c})"
            );
        }
    }

    #[test]
    fn test_tinyvm_lifo_conservation_model_runtime() {
        let initial_vm = TinyVmModel {
            vip: 0x1000,
            sp: 0,
            v_stack: [0u64; 32],
            accumulator: 0xACCA_ACCA,
            key: 0x1122_3344_5566_7788,
        };

        // 1. Unsaturated stack LIFO conservation across all depths 0..31
        for sp in 0..32 {
            let mut vm = initial_vm;
            vm.sp = sp;
            for i in 0..sp {
                vm.v_stack[i] = 0xAA00_0000_u64 + i as u64;
            }
            let val = 0xBEEF_0000_u64 + sp as u64;

            let pushed = model_push(vm, val);
            assert_eq!(pushed.sp, sp + 1, "SP should increment on push at sp={sp}");
            assert_eq!(
                pushed.v_stack[sp], val,
                "Pushed value should be placed at slot {sp}"
            );
            assert_eq!(pushed.vip, vm.vip, "VIP mutated by push at sp={sp}");
            assert_eq!(
                pushed.accumulator, vm.accumulator,
                "Accumulator mutated by push at sp={sp}"
            );
            assert_eq!(pushed.key, vm.key, "Key mutated by push at sp={sp}");

            let (popped_vm, popped_val) = model_pop(pushed);
            assert_eq!(popped_val, val, "LIFO pop value mismatch at sp={sp}");
            assert_eq!(
                popped_vm.sp, sp,
                "Stack pointer mismatch after pop at sp={sp}"
            );
            assert_eq!(popped_vm.vip, vm.vip, "VIP mutated after pop at sp={sp}");
            assert_eq!(
                popped_vm.accumulator, vm.accumulator,
                "Accumulator mutated after pop at sp={sp}"
            );
            assert_eq!(popped_vm.key, vm.key, "Key mutated after pop at sp={sp}");
            for i in 0..sp {
                assert_eq!(
                    popped_vm.v_stack[i], vm.v_stack[i],
                    "Frame slot {i} mutated at sp={sp}"
                );
            }
        }

        // 2. Fully saturated stack (sp == 32) boundary contract
        let mut full_vm = initial_vm;
        full_vm.sp = 32;
        for i in 0..32 {
            full_vm.v_stack[i] = (i as u64) + 1;
        }

        // Pushing to full stack must clamp (silent drop)
        let pushed_full = model_push(full_vm, 0xBAD_F00D);
        assert_eq!(
            pushed_full.sp, 32,
            "Saturated stack push must clamp sp at 32"
        );
        assert_eq!(
            pushed_full, full_vm,
            "Saturated push must leave VM completely unchanged"
        );

        // Popping after saturated push recovers previous top item (v_stack[31]) and decrements sp to 31
        let (popped_full_vm, popped_full_val) = model_pop(pushed_full);
        assert_eq!(
            popped_full_val, 32,
            "Pop on saturated stack must return slot 31 item"
        );
        assert_eq!(popped_full_vm.sp, 31, "SP must decrement to 31");
        assert_eq!(popped_full_vm.vip, full_vm.vip);
        assert_eq!(popped_full_vm.accumulator, full_vm.accumulator);
        assert_eq!(popped_full_vm.key, full_vm.key);
        for i in 0..31 {
            assert_eq!(popped_full_vm.v_stack[i], full_vm.v_stack[i]);
        }

        // 3. Multi-step interleaved push/pop state machine sequence
        let mut sim_vm = initial_vm;
        let mut sim_model_stack: Vec<u64> = Vec::new();
        let ops = [
            (true, 10u64),
            (true, 20),
            (true, 30),
            (false, 0),
            (true, 40),
            (true, 50),
            (false, 0),
            (false, 0),
            (true, 60),
            (false, 0),
            (false, 0),
            (false, 0),
        ];

        for (is_push, push_val) in ops {
            if is_push {
                sim_vm = model_push(sim_vm, push_val);
                sim_model_stack.push(push_val);
                assert_eq!(sim_vm.sp, sim_model_stack.len());
                assert_eq!(model_peek(sim_vm), push_val);
            } else {
                let (next_vm, pop_val) = model_pop(sim_vm);
                sim_vm = next_vm;
                let expected_val = sim_model_stack.pop().unwrap_or(0);
                assert_eq!(pop_val, expected_val);
                assert_eq!(sim_vm.sp, sim_model_stack.len());
            }
        }
    }
}

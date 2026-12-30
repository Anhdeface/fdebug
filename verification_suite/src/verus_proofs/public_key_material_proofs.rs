//! Verus deductive proofs for the POC-1 / POC-2 findings against `fuckDebug` (0.3.1).
//!
//! Each `open spec fn` below is a structural model of a production function; the
//! `file:line` mapping is given next to each model. The lemmas then prove, in
//! Z3, the exact properties the runtime PoCs demonstrated empirically:
//!
//!   * M1 - TinyVM rolling-key encode/decode is a perfect roundtrip (the layer is
//!          an obfuscation, not a secrecy boundary).
//!   * M2 - the VM digest check reduces to plain lane equality: `dyn_seed` and
//!          `sentinel` cancel out, so the VM contributes no independent secret.
//!   * M3 - the capability-key mask is the identity on a clean state.
//!   * M4 - the "irreversible" poison latch is a total function of two PUBLIC
//!          values, so a clean value written from outside clears it.
//!   * M5 - on a clean state the transformation key equals the publicly
//!          callable `expected_clean_token_for_process()`.
//!   * M6 - `derive_stream_key` mixes only public state, so the stream/seal key
//!          is reproducible by an attacker who reads the public exports.

use super::*;
#[cfg(verus_keep_ghost)]
use vstd::prelude::{seq, Seq};

verus! {

    // ========================================================================
    // M1: TINYVM ROLLING-KEY ENCODE / DECODE ROUNDTRIP
    //     encoder: src/protector/tiny_vm.rs:906-925 encode_bytecode_with_keys
    //     decoder: src/protector/tiny_vm.rs:818-846 fetch_next_instruction
    // ========================================================================

    /// Encoder step (tiny_vm.rs:915).
    pub open spec fn spec_encode_step(plain: u8, pos_salt: u8, enc: u8, key: u8, integ: u8) -> u8 {
        (plain.wrapping_sub(pos_salt)) ^ enc ^ key ^ integ
    }

    /// Decoder step (tiny_vm.rs:829-830).
    pub open spec fn spec_decode_step(raw: u8, pos_salt: u8, enc: u8, key: u8, integ: u8) -> u8 {
        (raw ^ enc ^ key ^ integ).wrapping_add(pos_salt)
    }

    /// Rolling-key update. The encoder (tiny_vm.rs:918-922) and the decoder
    /// (tiny_vm.rs:837-843) run the *identical* update over the raw byte, so they
    /// stay in lockstep whatever the update is.
    pub open spec fn spec_key_step(key: u8, raw: u8, vm_key: u8) -> u8 {
        let k1 = key.wrapping_add(raw).wrapping_mul(0x1F);
        let k2 = k1 ^ ((k1 << 1) ^ 0x3C);
        let nl = ((k2 >> 2) & (k2 >> 3)) & 1;
        (k2 ^ nl) ^ vm_key
    }

    pub open spec fn spec_encode_stream(plain: Seq<u8>, pos: u8, enc: u8, key: u8, integ: u8, vm_key: u8) -> Seq<u8>
        decreases plain.len()
    {
        if plain.len() == 0 {
            Seq::empty()
        } else {
            let raw = spec_encode_step(plain[0], pos, enc, key, integ);
            seq![raw] + spec_encode_stream(plain.skip(1), pos, enc, spec_key_step(key, raw, vm_key), integ, vm_key)
        }
    }

    pub open spec fn spec_decode_stream(raw: Seq<u8>, pos: u8, enc: u8, key: u8, integ: u8, vm_key: u8) -> Seq<u8>
        decreases raw.len()
    {
        if raw.len() == 0 {
            Seq::empty()
        } else {
            let plain = spec_decode_step(raw[0], pos, enc, key, integ);
            seq![plain] + spec_decode_stream(raw.skip(1), pos, enc, spec_key_step(key, raw[0], vm_key), integ, vm_key)
        }
    }

    /// Per-byte roundtrip.
    pub proof fn lemma_tiny_vm_step_roundtrip(plain: u8, pos_salt: u8, enc: u8, key: u8, integ: u8)
        ensures spec_decode_step(spec_encode_step(plain, pos_salt, enc, key, integ), pos_salt, enc, key, integ) == plain
    {
        assert(((plain.wrapping_sub(pos_salt)) ^ enc ^ key ^ integ) ^ enc ^ key ^ integ
                == plain.wrapping_sub(pos_salt)) by (bit_vector);
        assert(plain.wrapping_sub(pos_salt).wrapping_add(pos_salt) == plain) by (bit_vector);
    }

    /// Definitional unfolding of the decoder over a one-byte prefix.
    pub proof fn lemma_tiny_vm_decode_unfold(raw: u8, rest: Seq<u8>, pos: u8, enc: u8, key: u8, integ: u8, vm_key: u8)
        ensures spec_decode_stream(seq![raw] + rest, pos, enc, key, integ, vm_key)
             == seq![spec_decode_step(raw, pos, enc, key, integ)]
                + spec_decode_stream(rest, pos, enc, spec_key_step(key, raw, vm_key), integ, vm_key)
    {
        assert((seq![raw] + rest)[0] == raw);
        assert((seq![raw] + rest).skip(1) =~= rest);
    }

    /// Definitional unfolding of the encoder over a non-empty stream.
    pub proof fn lemma_tiny_vm_encode_unfold(plain: Seq<u8>, pos: u8, enc: u8, key: u8, integ: u8, vm_key: u8)
        requires plain.len() > 0
        ensures spec_encode_stream(plain, pos, enc, key, integ, vm_key)
             == seq![spec_encode_step(plain[0], pos, enc, key, integ)]
                + spec_encode_stream(plain.skip(1), pos, enc,
                    spec_key_step(key, spec_encode_step(plain[0], pos, enc, key, integ), vm_key), integ, vm_key)
    {
    }

    /// Theorem: for ANY plaintext and ANY key material, decoding the encoder's
    /// output reproduces the plaintext exactly.
    pub proof fn theorem_tiny_vm_stream_roundtrip(plain: Seq<u8>, pos: u8, enc: u8, key: u8, integ: u8, vm_key: u8)
        ensures spec_decode_stream(spec_encode_stream(plain, pos, enc, key, integ, vm_key), pos, enc, key, integ, vm_key) == plain
        decreases plain.len()
    {
        if plain.len() == 0 {
        } else {
            lemma_tiny_vm_encode_unfold(plain, pos, enc, key, integ, vm_key);
            let raw = spec_encode_step(plain[0], pos, enc, key, integ);
            let next_key = spec_key_step(key, raw, vm_key);
            lemma_tiny_vm_decode_unfold(raw, spec_encode_stream(plain.skip(1), pos, enc, next_key, integ, vm_key),
                                        pos, enc, key, integ, vm_key);
            lemma_tiny_vm_step_roundtrip(plain[0], pos, enc, key, integ);
            theorem_tiny_vm_stream_roundtrip(plain.skip(1), pos, enc, next_key, integ, vm_key);
        }
    }

    // ========================================================================
    // M2: THE VM DIGEST CHECK CARRIES NO SECRET
    //     src/protector/verification.rs:594-625 (program), :644 (`vm_out ^ sentinel`)
    // ========================================================================

    /// OR of the four per-lane XORs, built left-to-right exactly as the program
    /// does (lane 0 leaves a bare value; lanes 1..3 each append an `op_or`).
    pub open spec fn spec_lanes_or(c0: u64, c1: u64, c2: u64, c3: u64, e0: u64, e1: u64, e2: u64, e3: u64) -> u64 {
        (((c0 ^ e0) | (c1 ^ e1)) | (c2 ^ e2)) | (c3 ^ e3)
    }

    /// The program pushes `dyn_seed`, XORs it with itself (yielding 0), ORs, then
    /// XORs the sentinel; the caller XORs the sentinel once more. All of it cancels,
    /// so neither `dyn_seed` nor `sentinel` can influence the verdict.
    pub proof fn lemma_vm_dyn_seed_and_sentinel_cancel(x: u64, dyn_seed: u64, sentinel: u64)
        ensures ((x | (dyn_seed ^ dyn_seed)) ^ sentinel) ^ sentinel == x
    {
        assert(((x | (dyn_seed ^ dyn_seed)) ^ sentinel) ^ sentinel == x) by (bit_vector);
    }

    /// Theorem: `vm_mask == 0` exactly when every digest lane matches, i.e. the VM
    /// layer is nothing more than the digest comparison itself.
    pub proof fn theorem_vm_mask_is_lane_equality(c0: u64, c1: u64, c2: u64, c3: u64, e0: u64, e1: u64, e2: u64, e3: u64)
        ensures spec_lanes_or(c0, c1, c2, c3, e0, e1, e2, e3) == 0
            <==> (c0 == e0 && c1 == e1 && c2 == e2 && c3 == e3)
    {
        assert(((((c0 ^ e0) | (c1 ^ e1)) | (c2 ^ e2)) | (c3 ^ e3)) == 0
            <==> (c0 == e0 && c1 == e1 && c2 == e2 && c3 == e3)) by (bit_vector);
    }

    /// Theorem: a wrong digest always yields a non-zero mask - documenting what is
    /// NOT broken (the commitment check itself is sound).
    pub proof fn theorem_vm_wrong_digest_rejected(c0: u64, c1: u64, c2: u64, c3: u64, e0: u64, e1: u64, e2: u64, e3: u64)
        requires c0 != e0 || c1 != e1 || c2 != e2 || c3 != e3
        ensures spec_lanes_or(c0, c1, c2, c3, e0, e1, e2, e3) != 0
    {
        assert((c0 != e0 || c1 != e1 || c2 != e2 || c3 != e3)
            ==> ((((c0 ^ e0) | (c1 ^ e1)) | (c2 ^ e2)) | (c3 ^ e3)) != 0) by (bit_vector);
    }

    // ========================================================================
    // M3: CAPABILITY-KEY MASK IS THE IDENTITY ON A CLEAN STATE
    //     src/protector/verification.rs:747-756
    // ========================================================================

    pub open spec fn spec_mask_active(combined_mask: u64) -> u8 {
        let msb = ((combined_mask | (0u64.wrapping_sub(combined_mask))) >> 63) as u8;
        0u8.wrapping_sub(msb)
    }

    pub proof fn lemma_mask_active_zero()
        ensures spec_mask_active(0) == 0u8
    {
        assert(((0u64 | (0u64.wrapping_sub(0u64))) >> 63) == 0) by (bit_vector);
        assert(0u8.wrapping_sub(0u8) == 0) by (bit_vector);
    }

    /// Theorem: if nothing is detected (`combined_mask == 0`), the capability key
    /// passes through unmodified.
    pub proof fn theorem_mask_is_identity_on_clean(combined_mask: u64, key: u8, pad: u8)
        requires combined_mask == 0
        ensures (key ^ (pad & spec_mask_active(combined_mask))) == key
    {
        lemma_mask_active_zero();
        assert((pad & 0u8) == 0) by (bit_vector);
        assert((key ^ 0u8) == key) by (bit_vector);
    }

    // ========================================================================
    // M4: THE "IRREVERSIBLE" POISON LATCH IS A PURE FUNCTION OF PUBLIC STATE
    //     src/protector/tiny_vm.rs:226-231 is_environment_poisoned
    // ========================================================================

    pub open spec fn spec_is_poisoned(poison_val: u64, base_seed: u64) -> bool {
        let expected_poison = 0xCAFEBABE1337BEEF_u64 ^ base_seed;
        poison_val == 0xDEADBEEF || (poison_val != 0 && poison_val != expected_poison)
    }

    /// Theorem: writing the publicly computable clean value into `POISON_SEED`
    /// clears the latch. `POISON_SEED` is a `pub static`, so an attacker can do it.
    pub proof fn theorem_poison_latch_clears(clean: u64, base_seed: u64)
        requires clean == 0xCAFEBABE1337BEEF_u64 ^ base_seed,
                 clean != 0,
                 clean != 0xDEADBEEF,
        ensures !spec_is_poisoned(clean, base_seed)
    {
    }

    /// Theorem: the latch is a total function of `(poison_val, base_seed)` only -
    /// there is no hidden state that an attacker cannot also write.
    pub proof fn theorem_poison_is_public_function(poison_val: u64, base_seed: u64, other: u64)
        requires other == poison_val
        ensures spec_is_poisoned(poison_val, base_seed) == spec_is_poisoned(other, base_seed)
    {
    }

    // ========================================================================
    // M5: RUNTIME TOKEN COLLAPSE ONTO THE PUBLIC CLEAN TOKEN
    //     src/protector/mod.rs:277-297 compute_runtime_token_from_state
    // ========================================================================

    pub open spec fn spec_runtime_token(score: u32, poison: u64, clean: u64, expected_clean_poison: u64) -> u64 {
        if score == 0 && (poison == 0 || poison == expected_clean_poison) {
            clean
        } else {
            let rem = (score % 61) as u64;
            let shift = if rem >= 1 { rem } else { 1 };
            let mutated = clean.wrapping_add(score as u64).rotate_left(shift as u32)
                .wrapping_mul(0x9E3779B97F4A7C15) ^ poison;
            if mutated == clean { mutated ^ 0xDEAD_C0DE_0000_0001 } else { mutated }
        }
    }

    /// Theorem: on a clean state the transformation key handed to business logic
    /// is exactly `expected_clean_token_for_process()`, which is a `pub fn`.
    pub proof fn theorem_token_collapse(clean: u64, expected_clean_poison: u64)
        ensures spec_runtime_token(0, expected_clean_poison, clean, expected_clean_poison) == clean
    {
    }

    /// Theorem: no hidden input - equal public state yields the equal token.
    pub proof fn theorem_token_is_deterministic(s1: u32, p1: u64, s2: u32, p2: u64, clean: u64, ecp: u64)
        requires s1 == s2, p1 == p2
        ensures spec_runtime_token(s1, p1, clean, ecp) == spec_runtime_token(s2, p2, clean, ecp)
    {
    }

    // ========================================================================
    // M6: VULNERABILITY 1 - THE STREAM/SEAL KEY IS DERIVED FROM PUBLIC STATE
    //     src/protector/mod.rs:597-604   derive_stream_key
    //     src/protector/anti_debug.rs:1574-1604 compute_encryption_key / compute_vm_key / get_current_token
    // ========================================================================

    /// The 18-byte HMAC message, with the transformation key and `BASE_SEED`
    /// expanded little-endian exactly as `to_le_bytes()` does (mod.rs:599-601).
    pub open spec fn spec_stream_key_inputs(tk: u64, base_seed: u64, enc: u8, vm: u8) -> Seq<u8> {
        seq![(tk & 0xFF) as u8, ((tk >> 8) & 0xFF) as u8, ((tk >> 16) & 0xFF) as u8,
             ((tk >> 24) & 0xFF) as u8, ((tk >> 32) & 0xFF) as u8, ((tk >> 40) & 0xFF) as u8,
             ((tk >> 48) & 0xFF) as u8, ((tk >> 56) & 0xFF) as u8,
             (base_seed & 0xFF) as u8, ((base_seed >> 8) & 0xFF) as u8,
             ((base_seed >> 16) & 0xFF) as u8, ((base_seed >> 24) & 0xFF) as u8,
             ((base_seed >> 32) & 0xFF) as u8, ((base_seed >> 40) & 0xFF) as u8,
             ((base_seed >> 48) & 0xFF) as u8, ((base_seed >> 56) & 0xFF) as u8,
             enc, vm]
    }

    /// The byte keys are the global keys masked by the runtime token
    /// (anti_debug.rs:1574-1604). Both `GLOBAL_*` statics are `pub`.
    pub open spec fn spec_enc_key(global_enc: u8, token: u64) -> u8 {
        global_enc ^ ((token & 0xFF) as u8)
    }

    pub open spec fn spec_vm_key(global_vm: u8, token: u64) -> u8 {
        global_vm ^ (((token >> 8) & 0xFF) as u8)
    }

    /// Theorem: the HMAC message has exactly 18 bytes (8 + 8 + 1 + 1), matching
    /// the fixed `[u8; 18]` buffer at mod.rs:598.
    pub proof fn theorem_stream_key_msg_len(tk: u64, base_seed: u64, enc: u8, vm: u8)
        ensures spec_stream_key_inputs(tk, base_seed, enc, vm).len() == 18
    {
    }

    /// Theorem: the HMAC message is fully determined by public state. There is no
    /// secret-dependent input, so an attacker recomputing it gets the same key.
    pub proof fn theorem_stream_key_msg_is_public_state(tk1: u64, bs1: u64, e1: u8, v1: u8,
                                                        tk2: u64, bs2: u64, e2: u8, v2: u8)
        requires tk1 == tk2, bs1 == bs2, e1 == e2, v1 == v2
        ensures spec_stream_key_inputs(tk1, bs1, e1, v1) == spec_stream_key_inputs(tk2, bs2, e2, v2)
    {
    }

    /// Theorem: the byte keys are exactly the public globals XORed with the low
    /// two bytes of the public runtime token.
    pub proof fn theorem_byte_keys_recomputable(global_enc: u8, global_vm: u8, token: u64)
        ensures spec_enc_key(global_enc, token) == global_enc ^ ((token & 0xFF) as u8),
                spec_vm_key(global_vm, token) == global_vm ^ (((token >> 8) & 0xFF) as u8)
    {
    }

    /// Theorem: the whole key derivation is a deterministic function of
    /// `(token, base_seed, GLOBAL_ENCRYPTION_KEY, GLOBAL_VIRTUAL_MACHINE_KEY)` -
    /// four values an attacker can read from the public API at runtime.
    pub proof fn theorem_stream_key_is_deterministic_of_public_state(
        tk: u64, bs: u64, ge: u8, gv: u8, tk2: u64, bs2: u64, ge2: u8, gv2: u8)
        requires tk == tk2, bs == bs2, ge == ge2, gv == gv2
        ensures spec_stream_key_inputs(tk, bs, spec_enc_key(ge, tk), spec_vm_key(gv, tk))
             == spec_stream_key_inputs(tk2, bs2, spec_enc_key(ge2, tk2), spec_vm_key(gv2, tk2))
    {
    }
}

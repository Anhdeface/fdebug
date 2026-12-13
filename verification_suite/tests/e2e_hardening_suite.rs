#![allow(non_snake_case)]

//! # Opaque-Box 4-Tier E2E Verification & Hardening Suite (`fdebug`)
//!
//! Requirement-driven, opaque-box end-to-end verification suite covering
//! `R1..R3` (`ORIGINAL_REQUEST.md`) and `F1..F12` (`PROJECT.md`):
//! - **R1 Strict Compliance**: Uses ONLY `bolero::check!` and dual-mode `verus!`
//!   (`verus_builtin` / `verus_builtin_macros`), with zero plain `#[test]`
//!   functions and zero unverified proof axioms or stubs.
//! - **Tier 1 (60 tests)**: Feature coverage (5+ checks per feature `F1..F12`).
//! - **Tier 2 (64 tests)**: Boundary & corner cases (5+ checks per feature `F1..F12`).
//! - **Tier 3 (12 tests)**: Pairwise cross-feature interactions.
//! - **Tier 4 (6 tests)**: Real-world application workflows & R1-R3 acceptance.
//!
//! Execution contract: `cargo test --test e2e_hardening_suite -- --test-threads=1`

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Barrier, Mutex, MutexGuard};
use std::thread;

use arbitrary::Arbitrary;
use bolero::check;
use fuckDebug::protector::seed_orchestrator::SeedOrchestrator;
use fuckDebug::protector::{
    self, anti_debug, anti_dump, assess_environment, decoy_system, enhanced_veh,
    expected_clean_token_for_process, get_dynamic_seed, get_dynamic_seed_u8, get_suspicion_score,
    global_state, is_ci_environment, pe_integrity, seal_with_secret, setup_anti_debug, tiny_vm,
    verification, Corruptible, CoupledLogic, DetectionSeverity, EnvironmentAssessment,
    EnvironmentPolicy, Protector, SecretCommitment, SecureResult, SecureVault, ShieldedExecution,
    StaticSealedPayload, VerificationError, VerifiedCapability,
};
use fuckDebug::{dynamic_str, enc_string, guarded_value};

#[cfg(not(verus_keep_ghost))]
#[allow(unused_imports)]
use verus_builtin::*;
#[cfg(not(verus_keep_ghost))]
use verus_builtin_macros::verus;

#[cfg(verus_keep_ghost)]
use builtin::*;
#[cfg(verus_keep_ghost)]
use builtin_macros::*;

// ============================================================================
// DUAL-MODE VERUS FORMAL SPECIFICATIONS, PROOFS & EXECUTABLE MODELS
// ============================================================================

verus! {
    // ------------------------------------------------------------------------
    // F1: FNV-1a Step & Fallback Entropy Non-Zero Guard
    // ------------------------------------------------------------------------
    pub open spec fn spec_fnv1a_step(hash: u32, byte: u8) -> u32 {
        (hash ^ (byte as u32)).wrapping_mul(0x0100_0193u32)
    }

    pub open spec fn spec_fallback_entropy_nonzero(mixed: u32) -> u32 {
        if mixed == 0u32 { 0x9E37_79B9u32 } else { mixed }
    }

    pub proof fn theorem_fallback_entropy_nonzero(mixed: u32)
        ensures
            spec_fallback_entropy_nonzero(mixed) != 0u32,
    {
        assert_bitvector_by({});
    }

    pub fn exec_fnv1a_step(hash: u32, byte: u8) -> (res: u32)
        ensures
            res == spec_fnv1a_step(hash, byte),
    {
        (hash ^ (byte as u32)).wrapping_mul(0x0100_0193u32)
    }

    pub fn exec_fallback_entropy_nonzero(mixed: u32) -> (res: u32)
        ensures
            res == spec_fallback_entropy_nonzero(mixed),
            res != 0u32,
    {
        if mixed == 0u32 { 0x9E37_79B9u32 } else { mixed }
    }

    // ------------------------------------------------------------------------
    // F3: ARX Shard Recomposition & Bijective KDF Round-Trip
    // ------------------------------------------------------------------------
    pub open spec fn spec_hardened_recompose(b: u32, h: u32, p: u32) -> u32 {
        let s1_a = (b.rotate_left(1u32)).wrapping_add(0x61C8_8647u32);
        let s1 = (s1_a ^ ((s1_a >> 15u32) << 1u32)).wrapping_mul(0xC2B2_AE35u32);

        let s2_a = (h ^ 0x85EB_CA6Bu32).wrapping_mul(0x9E37_79B9u32);
        let s2 = (s2_a ^ ((s2_a >> 16u32) << 1u32)).wrapping_mul(0xC2B2_AE35u32);

        let p0 = p ^ (p >> 1u32);
        let s3_a = (p0.rotate_left(14u32)).wrapping_add(0xC2B2_AE35u32);
        let s3 = (s3_a ^ ((s3_a >> 15u32) << 1u32)).wrapping_mul(0x61C8_8647u32);

        let combined = (s1 ^ s2).wrapping_add(s3);
        combined ^ (combined >> 16u32)
    }

    pub fn exec_hardened_recompose(b: u32, h: u32, p: u32) -> (res: u32)
        ensures
            res == spec_hardened_recompose(b, h, p),
    {
        let s1_a = (b.rotate_left(1u32)).wrapping_add(0x61C8_8647u32);
        let s1 = (s1_a ^ ((s1_a >> 15u32) << 1u32)).wrapping_mul(0xC2B2_AE35u32);

        let s2_a = (h ^ 0x85EB_CA6Bu32).wrapping_mul(0x9E37_79B9u32);
        let s2 = (s2_a ^ ((s2_a >> 16u32) << 1u32)).wrapping_mul(0xC2B2_AE35u32);

        let p0 = p ^ (p >> 1u32);
        let s3_a = (p0.rotate_left(14u32)).wrapping_add(0xC2B2_AE35u32);
        let s3 = (s3_a ^ ((s3_a >> 15u32) << 1u32)).wrapping_mul(0x61C8_8647u32);

        let combined = (s1 ^ s2).wrapping_add(s3);
        combined ^ (combined >> 16u32)
    }

    pub open spec fn spec_avalanche_mix(x0: u32) -> u32 {
        let x1 = x0 ^ (x0 >> 16u32);
        let x2 = x1.wrapping_mul(0x85EB_CA6Bu32);
        let x3 = x2 ^ (x2 >> 13u32);
        let x4 = x3.wrapping_mul(0xC2B2_AE35u32);
        x4 ^ (x4 >> 16u32)
    }

    pub open spec fn spec_inv_avalanche_mix(y0: u32) -> u32 {
        let x4 = y0 ^ (y0 >> 16u32);
        let x3 = x4.wrapping_mul(0x7ED1_B41Du32);
        let y3 = x3 ^ (x3 >> 13u32);
        let x2 = y3 ^ (y3 >> 26u32);
        let x1 = x2.wrapping_mul(0xA5CB_9243u32);
        x1 ^ (x1 >> 16u32)
    }

    pub open spec fn spec_pure_bijective_kdf(x: u32) -> u32 {
        spec_avalanche_mix(x ^ 0x9E37_79B9u32)
    }

    pub open spec fn spec_inv_pure_bijective_kdf(y: u32) -> u32 {
        spec_inv_avalanche_mix(y) ^ 0x9E37_79B9u32
    }

    pub proof fn theorem_bijective_kdf_roundtrip(x: u32)
        ensures
            spec_inv_pure_bijective_kdf(spec_pure_bijective_kdf(x)) == x,
            spec_pure_bijective_kdf(spec_inv_pure_bijective_kdf(x)) == x,
    {
        assert_bitvector_by({});
    }

    pub proof fn theorem_pure_bijective_kdf_nonzero_at_origin()
        ensures
            spec_pure_bijective_kdf(0u32) != 0u32,
    {
        assert_bitvector_by({});
    }

    pub fn exec_pure_bijective_kdf(x: u32) -> (res: u32)
        ensures
            res == spec_pure_bijective_kdf(x),
    {
        let mut v = x ^ 0x9E37_79B9u32;
        v ^= v >> 16u32;
        v = v.wrapping_mul(0x85EB_CA6Bu32);
        v ^= v >> 13u32;
        v = v.wrapping_mul(0xC2B2_AE35u32);
        v ^ (v >> 16u32)
    }

    pub fn exec_inv_pure_bijective_kdf(y: u32) -> (res: u32)
        ensures
            res == spec_inv_pure_bijective_kdf(y),
    {
        let mut v = y ^ (y >> 16u32);
        v = v.wrapping_mul(0x7ED1_B41Du32);
        v ^= (v >> 13u32) ^ (v >> 26u32);
        v = v.wrapping_mul(0xA5CB_9243u32);
        v ^= v >> 16u32;
        v ^ 0x9E37_79B9u32
    }

    // ------------------------------------------------------------------------
    // F4: Shard Index Bounds & Non-Involutory Poison Latch
    // ------------------------------------------------------------------------
    pub open spec fn spec_bound_shard_index(index: usize) -> usize {
        index % 128usize
    }

    pub open spec fn spec_poison_latch_step(cur: u64, entropy: u32, expected_clean: u64) -> u64 {
        let latched = cur | 0x8000_0000_0000_0000u64;
        let base_mix = (latched.wrapping_mul(0x9E37_79B9_7F4A_7C15u64) ^ ((entropy as u64) | 1u64))
            | 0x8000_0000_0000_0000u64;
        let cand0 = base_mix;
        let cand1 = (base_mix ^ 1u64) | 0x8000_0000_0000_0000u64;
        let cand2 = (base_mix ^ 2u64) | 0x8000_0000_0000_0000u64;
        if cand0 != cur && cand0 != expected_clean && cand0 != 0u64 && cand0 != 0xDEAD_BEEFu64 {
            cand0
        } else if cand1 != cur && cand1 != expected_clean && cand1 != 0u64 && cand1 != 0xDEAD_BEEFu64 {
            cand1
        } else {
            cand2
        }
    }

    pub proof fn theorem_shard_index_in_bounds(index: usize)
        ensures
            spec_bound_shard_index(index) < 128usize,
    {
    }

    pub proof fn theorem_poison_latch_irreversible(cur: u64, entropy: u32, expected_clean: u64)
        ensures
            (spec_poison_latch_step(cur, entropy, expected_clean) & 0x8000_0000_0000_0000u64) != 0u64,
            spec_poison_latch_step(cur, entropy, expected_clean) != 0u64,
            spec_poison_latch_step(cur, entropy, expected_clean) != 0xDEAD_BEEFu64,
            spec_poison_latch_step(cur, entropy, expected_clean) != cur,
            spec_poison_latch_step(cur, entropy, expected_clean) != expected_clean,
            cur == expected_clean ==> spec_poison_latch_step(
                spec_poison_latch_step(cur, entropy, expected_clean),
                entropy,
                expected_clean,
            ) != cur,
    {
        assert_bitvector_by({});
    }

    pub fn exec_bound_shard_index(index: usize) -> (res: usize)
        ensures
            res == spec_bound_shard_index(index),
            res < 128usize,
    {
        index % 128usize
    }

    pub fn exec_poison_latch_step(cur: u64, entropy: u32, expected_clean: u64) -> (res: u64)
        ensures
            res == spec_poison_latch_step(cur, entropy, expected_clean),
            (res & 0x8000_0000_0000_0000u64) != 0u64,
            res != cur,
            res != expected_clean,
    {
        let latched = cur | 0x8000_0000_0000_0000u64;
        let base_mix = (latched.wrapping_mul(0x9E37_79B9_7F4A_7C15u64) ^ ((entropy as u64) | 1u64))
            | 0x8000_0000_0000_0000u64;
        let cand0 = base_mix;
        let cand1 = (base_mix ^ 1u64) | 0x8000_0000_0000_0000u64;
        let cand2 = (base_mix ^ 2u64) | 0x8000_0000_0000_0000u64;
        if cand0 != cur && cand0 != expected_clean && cand0 != 0u64 && cand0 != 0xDEAD_BEEFu64 {
            cand0
        } else if cand1 != cur && cand1 != expected_clean && cand1 != 0u64 && cand1 != 0xDEAD_BEEFu64 {
            cand1
        } else {
            cand2
        }
    }

    // ------------------------------------------------------------------------
    // F6: Overflow-Safe Aligned VirtualProtect Bounds
    // ------------------------------------------------------------------------
    pub open spec fn spec_aligned_protect_base(addr: usize) -> usize {
        addr & !0xFFFusize
    }

    pub open spec fn spec_aligned_protect_size(addr: usize, size: usize) -> usize {
        if size == 0usize {
            0usize
        } else {
            let aligned_base = spec_aligned_protect_base(addr);
            let end_unaligned = addr.saturating_add(size);
            let end_aligned = end_unaligned.saturating_add(0xFFFusize) & !0xFFFusize;
            end_aligned.saturating_sub(aligned_base)
        }
    }

    pub proof fn theorem_aligned_protect_bounds_valid(addr: usize, size: usize)
        requires
            size > 0usize,
            (addr as nat) + (size as nat) <= (usize::MAX as nat) - 0xFFFnat,
        ensures ({
            let base = spec_aligned_protect_base(addr);
            let aligned_sz = spec_aligned_protect_size(addr, size);
            (base & 0xFFFusize) == 0usize
                && (aligned_sz & 0xFFFusize) == 0usize
                && base <= addr
                && aligned_sz >= size
                && (base as nat) + (aligned_sz as nat) >= (addr as nat) + (size as nat)
        }),
    {
        assert_bitvector_by({});
    }

    pub fn exec_aligned_protect_bounds(addr: usize, size: usize) -> (res: (usize, usize))
        ensures
            res.0 == spec_aligned_protect_base(addr),
            res.1 == spec_aligned_protect_size(addr, size),
    {
        let aligned_base = addr & !0xFFFusize;
        if size == 0usize {
            (aligned_base, 0usize)
        } else {
            let end_unaligned = addr.saturating_add(size);
            let end_aligned = end_unaligned.saturating_add(0xFFFusize) & !0xFFFusize;
            (aligned_base, end_aligned.saturating_sub(aligned_base))
        }
    }

    // ------------------------------------------------------------------------
    // F9: apply_soft_corruption Overflow-Safe Delay Calculation (u32::MAX safe)
    // ------------------------------------------------------------------------
    pub open spec fn spec_soft_corruption_delay_ms(score: u32, is_main: bool) -> u64 {
        if score < 50u32 {
            0u64
        } else {
            let delta = (score - 50u32) as u64;
            let raw = delta.saturating_mul(delta);
            let capped = if raw > 500u64 { 500u64 } else { raw };
            if is_main && capped > 50u64 { 50u64 } else { capped }
        }
    }

    pub proof fn theorem_soft_corruption_no_overflow(score: u32, is_main: bool)
        ensures
            spec_soft_corruption_delay_ms(score, is_main) <= 500u64,
            is_main ==> spec_soft_corruption_delay_ms(score, is_main) <= 50u64,
    {
    }

    pub fn exec_soft_corruption_delay_ms(score: u32, is_main: bool) -> (res: u64)
        ensures
            res == spec_soft_corruption_delay_ms(score, is_main),
            res <= 500u64,
    {
        if score < 50u32 {
            0u64
        } else {
            let delta = (score - 50u32) as u64;
            let raw = delta.saturating_mul(delta);
            let capped = if raw > 500u64 { 500u64 } else { raw };
            if is_main && capped > 50u64 { 50u64 } else { capped }
        }
    }

    // ------------------------------------------------------------------------
    // F5: TinyVM Anti-Trace Non-Involutory Permutation & Heartbeat Coverage
    // ------------------------------------------------------------------------
    pub open spec fn spec_anti_trace_mutate_key(k: u8) -> u8 {
        (k.wrapping_add(0x37u8)).rotate_left(6u32)
    }

    pub open spec fn spec_is_heartbeat_active(vip: usize, len: usize) -> bool {
        (vip & 0xFusize) == 0usize || (len <= 15usize && (vip == len || (vip & 0x3usize) == 0usize))
    }

    pub proof fn theorem_anti_trace_non_involutory(k: u8)
        ensures
            spec_anti_trace_mutate_key(k) != k,
            spec_anti_trace_mutate_key(spec_anti_trace_mutate_key(k)) != k,
    {
        assert_bitvector_by({});
    }

    pub proof fn theorem_short_program_heartbeat_active(len: usize)
        requires
            len <= 15usize,
        ensures
            spec_is_heartbeat_active(0usize, len),
            spec_is_heartbeat_active(len, len),
    {
    }

    pub fn exec_anti_trace_mutate_key(k: u8) -> (res: u8)
        ensures
            res == spec_anti_trace_mutate_key(k),
    {
        (k.wrapping_add(0x37u8)).rotate_left(6u32)
    }

    pub fn exec_is_heartbeat_active(vip: usize, len: usize) -> (res: bool)
        ensures
            res == spec_is_heartbeat_active(vip, len),
    {
        (vip & 0xFusize) == 0usize || (len <= 15usize && (vip == len || (vip & 0x3usize) == 0usize))
    }
}

// ============================================================================
// PROCESS-SAFE RAII GLOBAL STATE RESTORATION GUARD (--test-threads=1)
// ============================================================================

static E2E_MUTEX: Mutex<()> = Mutex::new(());

#[derive(Clone)]
struct GlobalStateSnapshot {
    shards: [u32; 128],
    decay_time: u64,
    baseline_latency: u64,
    integrity_hash: u64,
    enc_key: u8,
    vm_key: u8,
    poison_seed: u64,
    pre_init_suspicion: u32,
    pending_veh_suspicion: u32,
    diagnostic: bool,
    initialized: bool,
    siphash_v0: u64,
    siphash_v1: u64,
    siphash_v2: u64,
    siphash_v3: u64,
    last_vm_heartbeat: u64,
    triggered_checkpoints: [u32; 8],
    decoy_regions: [(usize, usize); global_state::MAX_DECOY_REGIONS],
    integrity_token: u64,
    expected_kernel_dbg_hash: u32,
    expected_proc_dbg_hash: u32,
    expected_anti_tamper_hash: u32,
    golden_marker_hash: u32,
    trip_latched: bool,
}

impl GlobalStateSnapshot {
    fn capture() -> Self {
        let mut shards = [0u32; 128];
        for (i, slot) in shards.iter_mut().enumerate() {
            *slot = global_state::SUSPICION_SHARDS[i].load(Ordering::SeqCst);
        }
        let mut triggered_checkpoints = [0u32; 8];
        for (i, slot) in triggered_checkpoints.iter_mut().enumerate() {
            *slot = global_state::TRIGGERED_CHECKPOINTS[i].load(Ordering::SeqCst);
        }
        let mut decoy_regions = [(0usize, 0usize); global_state::MAX_DECOY_REGIONS];
        for (i, slot) in decoy_regions.iter_mut().enumerate() {
            *slot = (
                global_state::DECOY_REGIONS[i].0.load(Ordering::SeqCst),
                global_state::DECOY_REGIONS[i].1.load(Ordering::SeqCst),
            );
        }

        Self {
            shards,
            decay_time: global_state::GLOBAL_LAST_DECAY_TIME.load(Ordering::SeqCst),
            baseline_latency: global_state::BASE_LINE_LATENCY.load(Ordering::SeqCst),
            integrity_hash: global_state::GLOBAL_INTEGRITY_HASH.load(Ordering::SeqCst),
            enc_key: global_state::GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst),
            vm_key: global_state::GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst),
            poison_seed: global_state::POISON_SEED.load(Ordering::SeqCst),
            pre_init_suspicion: global_state::PRE_INIT_SUSPICION.load(Ordering::SeqCst),
            pending_veh_suspicion: global_state::PENDING_VEH_SUSPICION.load(Ordering::SeqCst),
            diagnostic: global_state::DIAGNOSTIC_MODE.load(Ordering::SeqCst),
            initialized: global_state::GLOBAL_STATE_INITIALIZED.load(Ordering::SeqCst),
            siphash_v0: global_state::GLOBAL_SIPHASH_V0.load(Ordering::SeqCst),
            siphash_v1: global_state::GLOBAL_SIPHASH_V1.load(Ordering::SeqCst),
            siphash_v2: global_state::GLOBAL_SIPHASH_V2.load(Ordering::SeqCst),
            siphash_v3: global_state::GLOBAL_SIPHASH_V3.load(Ordering::SeqCst),
            last_vm_heartbeat: global_state::LAST_VM_HEARTBEAT.load(Ordering::SeqCst),
            triggered_checkpoints,
            decoy_regions,
            integrity_token: pe_integrity::INTEGRITY_TOKEN.load(Ordering::SeqCst),
            expected_kernel_dbg_hash: decoy_system::EXPECTED_KERNEL_DEBUGGER_HASH
                .load(Ordering::SeqCst),
            expected_proc_dbg_hash: decoy_system::EXPECTED_PROCESS_DEBUGGED_HASH
                .load(Ordering::SeqCst),
            expected_anti_tamper_hash: decoy_system::EXPECTED_ANTI_TAMPER_HASH
                .load(Ordering::SeqCst),
            golden_marker_hash: anti_debug::GOLDEN_MARKER_HASH.load(Ordering::SeqCst),
            trip_latched: global_state::is_poison_latched(),
        }
    }

    fn restore(&self) {
        for (i, &val) in self.shards.iter().enumerate() {
            global_state::SUSPICION_SHARDS[i].store(val, Ordering::SeqCst);
        }
        global_state::GLOBAL_LAST_DECAY_TIME.store(self.decay_time, Ordering::SeqCst);
        global_state::BASE_LINE_LATENCY.store(self.baseline_latency, Ordering::SeqCst);
        global_state::GLOBAL_INTEGRITY_HASH.store(self.integrity_hash, Ordering::SeqCst);
        global_state::GLOBAL_ENCRYPTION_KEY.store(self.enc_key, Ordering::SeqCst);
        global_state::GLOBAL_VIRTUAL_MACHINE_KEY.store(self.vm_key, Ordering::SeqCst);
        global_state::POISON_SEED.store(self.poison_seed, Ordering::SeqCst);
        global_state::set_trip_latch_for_tests(self.trip_latched);
        global_state::PRE_INIT_SUSPICION.store(self.pre_init_suspicion, Ordering::SeqCst);
        global_state::PENDING_VEH_SUSPICION.store(self.pending_veh_suspicion, Ordering::SeqCst);
        global_state::DIAGNOSTIC_MODE.store(self.diagnostic, Ordering::SeqCst);
        global_state::GLOBAL_SIPHASH_V0.store(self.siphash_v0, Ordering::SeqCst);
        global_state::GLOBAL_SIPHASH_V1.store(self.siphash_v1, Ordering::SeqCst);
        global_state::GLOBAL_SIPHASH_V2.store(self.siphash_v2, Ordering::SeqCst);
        global_state::GLOBAL_SIPHASH_V3.store(self.siphash_v3, Ordering::SeqCst);
        global_state::LAST_VM_HEARTBEAT.store(self.last_vm_heartbeat, Ordering::SeqCst);
        for (i, &val) in self.triggered_checkpoints.iter().enumerate() {
            global_state::TRIGGERED_CHECKPOINTS[i].store(val, Ordering::SeqCst);
        }
        for (i, &(base, size)) in self.decoy_regions.iter().enumerate() {
            global_state::DECOY_REGIONS[i]
                .1
                .store(size, Ordering::SeqCst);
            global_state::DECOY_REGIONS[i]
                .0
                .store(base, Ordering::SeqCst);
        }
        pe_integrity::INTEGRITY_TOKEN.store(self.integrity_token, Ordering::SeqCst);
        decoy_system::EXPECTED_KERNEL_DEBUGGER_HASH
            .store(self.expected_kernel_dbg_hash, Ordering::SeqCst);
        decoy_system::EXPECTED_PROCESS_DEBUGGED_HASH
            .store(self.expected_proc_dbg_hash, Ordering::SeqCst);
        decoy_system::EXPECTED_ANTI_TAMPER_HASH
            .store(self.expected_anti_tamper_hash, Ordering::SeqCst);
        anti_debug::GOLDEN_MARKER_HASH.store(self.golden_marker_hash, Ordering::SeqCst);
        global_state::GLOBAL_STATE_INITIALIZED.store(self.initialized, Ordering::SeqCst);
    }
}

struct E2eGlobalStateGuard {
    _lock: MutexGuard<'static, ()>,
    snapshot: GlobalStateSnapshot,
}

impl E2eGlobalStateGuard {
    fn acquire() -> Self {
        let lock = E2E_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let snapshot = GlobalStateSnapshot::capture();
        Self {
            _lock: lock,
            snapshot,
        }
    }
}

impl Drop for E2eGlobalStateGuard {
    fn drop(&mut self) {
        self.snapshot.restore();
        SeedOrchestrator::invalidate_cache();
        let _ = SeedOrchestrator::reconstruct();
    }
}

// ============================================================================
// SHARED OPAQUE-BOX TEST HELPERS
// ============================================================================

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("verification_suite must reside directly under workspace root")
        .to_path_buf()
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("Failed to read {dir:?}: {e}"));
    for entry in entries {
        let p = entry.expect("dir entry").path();
        if p.is_dir() {
            collect_rs_files(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

fn collect_md_files(root: &Path, dir: &Path, out: &mut Vec<String>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("Failed to read {dir:?}: {e}"));
    for entry in entries {
        let p = entry.expect("dir entry").path();
        if p.is_dir() {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(name, "target" | ".git" | ".agents") {
                continue;
            }
            collect_md_files(root, &p, out);
        } else if p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("md"))
        {
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            out.push(rel);
        }
    }
}

fn contains_whole_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(word) {
        let idx = start + rel;
        let before_ok =
            idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
        let end = idx + word.len();
        let after_ok =
            end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn strip_line_comments(src: &str) -> String {
    src.lines()
        .map(|line| match line.find("//") {
            Some(pos) => &line[..pos],
            None => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn ensure_clean_protector(seed: u32) -> Protector {
    let protector = setup_anti_debug!(seed);
    reset_clean_global_state(seed);
    protector
}

fn reset_clean_global_state(seed: u32) {
    global_state::PRE_INIT_SUSPICION.store(0, Ordering::SeqCst);
    global_state::PENDING_VEH_SUSPICION.store(0, Ordering::SeqCst);
    global_state::POISON_SEED.store(0, Ordering::SeqCst);
    global_state::GLOBAL_ENCRYPTION_KEY.store(0x42, Ordering::SeqCst);
    global_state::GLOBAL_VIRTUAL_MACHINE_KEY.store(0x42, Ordering::SeqCst);
    global_state::DIAGNOSTIC_MODE.store(true, Ordering::SeqCst);
    global_state::reset_trip_latch_for_tests();
    for cp in &global_state::TRIGGERED_CHECKPOINTS {
        cp.store(0, Ordering::SeqCst);
    }
    SeedOrchestrator::invalidate_cache();
    let _ = SeedOrchestrator::reconstruct();
    anti_debug::initialize_veh_protection();
    anti_debug::init_global_detection_vector(seed);
}

fn push_load_imm(bc: &mut Vec<u8>, val: u64) {
    bc.push(tiny_vm::VmOp::op_load_imm());
    bc.extend_from_slice(&val.to_le_bytes());
}

fn exec_plain_vm(plain_bc: &[u8], enc_key: u8, ctx_key: u64) -> u64 {
    let encoded = tiny_vm::encode_bytecode(plain_bc, enc_key);
    tiny_vm::vm_execute(&encoded, enc_key, ctx_key)
}

#[derive(Arbitrary, Debug, Clone)]
struct TripleU32Input {
    a: u32,
    b: u32,
    c: u32,
}

#[derive(Arbitrary, Debug, Clone)]
struct VmArithInput {
    a: u64,
    b: u64,
    c: u64,
    enc_key: u8,
}

#[derive(Arbitrary, Debug, Clone)]
struct SsnInput {
    ssn: u32,
    prefix_len: u8,
}

#[derive(Arbitrary, Debug, Clone)]
struct BoundsInput {
    addr: usize,
    size: usize,
}

// ============================================================================
// TIER 1: FEATURE COVERAGE (60 TESTS = 5 PER FEATURE F1..F12)
// ============================================================================

#[test]
fn tier1_f01_01_dynamic_seed_nonzero_and_cached() {
    check!().with_iterations(128).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        let s1 = get_dynamic_seed();
        let s2 = SeedOrchestrator::reconstruct();
        let s3 = protector::seed_orchestrator::reconstruct();
        assert_ne!(s1, 0);
        assert_eq!(s1, s2);
        assert_eq!(s2, s3);
    });
}

#[test]
fn tier1_f01_02_cpu_entropy_nonzero_and_varied() {
    check!().with_iterations(64).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        let mut any_nonzero = false;
        for _ in 0..8 {
            if anti_debug::get_cpu_entropy() != 0 {
                any_nonzero = true;
                break;
            }
        }
        assert!(any_nonzero, "CPU entropy must not collapse to constant 0");
    });
}

#[test]
fn tier1_f01_03_fnv1a_verus_model_determinism() {
    check!().with_iterations(256).for_each(|bytes: &[u8]| {
        let _guard = E2eGlobalStateGuard::acquire();
        let mut h1 = 0x811C_9DC5u32;
        let mut h2 = 0x811C_9DC5u32;
        for &b in bytes {
            h1 = exec_fnv1a_step(h1, b);
            h2 = (h2 ^ (b as u32)).wrapping_mul(0x0100_0193u32);
        }
        assert_eq!(h1, h2);
        let live_seed = get_dynamic_seed();
        assert_ne!(live_seed, 0);
        assert_ne!(pe_integrity::get_text_section_hash(), 0);
    });
}

#[test]
fn tier1_f01_04_fallback_entropy_nonzero_guard() {
    check!()
        .with_arbitrary::<u32>()
        .with_iterations(256)
        .for_each(|&mixed| {
            let out = exec_fallback_entropy_nonzero(mixed);
            assert_ne!(out, 0);
            if mixed != 0 {
                assert_eq!(out, mixed);
            }
        });
}

#[test]
fn tier1_f01_05_hardened_recompose_entropy_diffusion() {
    check!()
        .with_arbitrary::<TripleU32Input>()
        .with_iterations(256)
        .for_each(|input| {
            let base = SeedOrchestrator::hardened_recompose(input.a, input.b, input.c);
            assert_eq!(base, exec_hardened_recompose(input.a, input.b, input.c));
            assert_eq!(
                base,
                SeedOrchestrator::arx_recompose_shards(input.a, input.b, input.c)
            );
            assert_ne!(
                SeedOrchestrator::hardened_recompose(input.a ^ 1, input.b, input.c),
                base
            );
            assert_ne!(
                SeedOrchestrator::hardened_recompose(input.a, input.b ^ 1, input.c),
                base
            );
            assert_ne!(
                SeedOrchestrator::hardened_recompose(input.a, input.b, input.c ^ 1),
                base
            );
        });
}

#[test]
fn tier1_f02_01_init_shard_table_and_text_bounds() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        let ok = unsafe { pe_integrity::init_shard_table() };
        assert!(ok, "init_shard_table must succeed on live PE image");
        let bounds = pe_integrity::get_text_section_bounds();
        assert!(bounds.is_some());
        let (rva, size) = bounds.expect("bounds checked");
        assert!(rva > 0);
        assert!(size >= 1024);
    });
}

#[test]
fn tier1_f02_02_text_section_hash_nonzero_and_stable() {
    check!().with_iterations(32).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        let h1 = pe_integrity::get_text_section_hash();
        let h2 = pe_integrity::get_text_section_hash();
        assert_ne!(h1, 0);
        assert_ne!(h1, 0x0BAD_C0DE);
        assert_eq!(h1, h2);
    });
}

#[test]
fn tier1_f02_03_heartbeat_check_evolves_integrity_token() {
    check!()
        .with_arbitrary::<u32>()
        .with_iterations(128)
        .for_each(|&seed| {
            let _guard = E2eGlobalStateGuard::acquire();
            let before = pe_integrity::INTEGRITY_TOKEN.load(Ordering::SeqCst);
            let next = pe_integrity::heartbeat_check(seed);
            assert_ne!(next, 0);
            assert_ne!(next, 0xDEAD_DEAD_DEAD_DEAD);
            assert_ne!(next, before);
            assert_eq!(pe_integrity::INTEGRITY_TOKEN.load(Ordering::SeqCst), next);
            assert_ne!(global_state::LAST_VM_HEARTBEAT.load(Ordering::SeqCst), 0);
        });
}

#[test]
fn tier1_f02_04_inert_text_anchor_intact() {
    check!().with_iterations(1).for_each(|_| {
        assert_eq!(pe_integrity::INERT_TEXT_ANCHOR.len(), 1024);
        assert!(pe_integrity::INERT_TEXT_ANCHOR.iter().all(|&b| b == 0x90));
    });
}

#[test]
fn tier1_f02_05_heartbeat_token_non_repeating_chain() {
    check!()
        .with_arbitrary::<[u32; 4]>()
        .with_iterations(128)
        .for_each(|seeds| {
            let _guard = E2eGlobalStateGuard::acquire();
            let mut prev = pe_integrity::INTEGRITY_TOKEN.load(Ordering::SeqCst);
            for &s in seeds {
                let cur = pe_integrity::heartbeat_check(s);
                assert_ne!(cur, prev);
                assert_ne!(cur, 0);
                prev = cur;
            }
        });
}

#[test]
fn tier1_f03_01_pure_bijective_kdf_two_sided_inverse() {
    check!()
        .with_arbitrary::<u32>()
        .with_iterations(256)
        .for_each(|&x| {
            let y = SeedOrchestrator::pure_bijective_kdf(x);
            assert_eq!(y, exec_pure_bijective_kdf(x));
            let rt = SeedOrchestrator::inv_pure_bijective_kdf(y);
            assert_eq!(rt, exec_inv_pure_bijective_kdf(y));
            assert_eq!(rt, x);
            assert_eq!(
                SeedOrchestrator::pure_bijective_kdf(SeedOrchestrator::inv_pure_bijective_kdf(x)),
                x
            );
        });
}

#[test]
fn tier1_f03_02_hardened_kdf_avalanche_and_no_zero_fixed_point() {
    check!()
        .with_arbitrary::<(u32, u8)>()
        .with_iterations(256)
        .for_each(|&(x, bit)| {
            assert_ne!(SeedOrchestrator::hardened_kdf(0), 0);
            let flipped = x ^ (1u32 << (bit % 32));
            let h1 = SeedOrchestrator::hardened_kdf(x);
            let h2 = SeedOrchestrator::hardened_kdf(flipped);
            assert_ne!(h1, h2);
        });
}

#[test]
fn tier1_f03_03_project_u8_hardened_and_seed_u8() {
    check!()
        .with_arbitrary::<u32>()
        .with_iterations(256)
        .for_each(|&seed| {
            let _guard = E2eGlobalStateGuard::acquire();
            let p1 = SeedOrchestrator::project_u8_hardened(seed);
            let p2 = SeedOrchestrator::u8_projection(seed);
            assert_eq!(p1, p2);
            let live_seed = get_dynamic_seed();
            let live_u8 = get_dynamic_seed_u8();
            let hard_u8 = SeedOrchestrator::get_hardened_seed_u8();
            assert_ne!(live_u8, 0);
            assert_eq!(live_u8, SeedOrchestrator::xor_fold_u8(live_seed));
            assert_eq!(hard_u8, SeedOrchestrator::project_u8_hardened(live_seed));
        });
}

#[test]
fn tier1_f03_04_arx_fold_token64_non_cancellation() {
    check!()
        .with_arbitrary::<(u32, u32)>()
        .with_iterations(256)
        .for_each(|&(half, domain)| {
            let sym = ((half as u64) << 32) | (half as u64);
            let folded = SeedOrchestrator::arx_fold_token64(sym, domain);
            if half != 0 || domain != 0 {
                let alt = SeedOrchestrator::arx_fold_token64(sym ^ 1, domain);
                assert_ne!(folded, alt);
            }
        });
}

#[test]
fn tier1_f03_05_evaluate_dynamic_seed_and_reseed_epoch() {
    check!()
        .with_arbitrary::<(u32, u64)>()
        .with_iterations(128)
        .for_each(|&(score, poison)| {
            let _guard = E2eGlobalStateGuard::acquire();
            let base = SeedOrchestrator::reconstruct();
            let eval = SeedOrchestrator::evaluate_dynamic_seed(score, poison);
            assert_ne!(eval, 0);
            if score == 0 && poison == 0 {
                assert_eq!(eval, base);
            }
            let e_before = SeedOrchestrator::get_epoch();
            let reseeded = SeedOrchestrator::reseed_with_token(poison | 1);
            assert_ne!(reseeded, 0);
            assert!(SeedOrchestrator::get_epoch() > e_before);
            SeedOrchestrator::invalidate_cache();
            let _ = SeedOrchestrator::reconstruct();
        });
}

#[test]
fn tier1_f04_01_shard_mask_and_active_partition_balance() {
    use std::collections::HashSet;
    check!()
        .with_arbitrary::<u32>()
        .with_iterations(128)
        .for_each(|&seed| {
            let pair_map = global_state::mix_seed_to_u64(seed);
            let mut active = 0usize;
            let mut unique_masks = HashSet::with_capacity(128);
            for idx in 0..128 {
                if global_state::is_active_shard(idx, pair_map) {
                    active += 1;
                }
                let m = global_state::get_shard_mask(idx);
                assert_ne!(m, 0);
                assert_eq!(m, global_state::get_shard_mask(idx + 128));
                unique_masks.insert(m);
            }
            assert_eq!(active, 64);
            assert!(unique_masks.len() >= 127);
            for p in 0..64 {
                assert_ne!(
                    global_state::is_active_shard(2 * p, pair_map),
                    global_state::is_active_shard(2 * p + 1, pair_map)
                );
            }
        });
}

#[test]
fn tier1_f04_02_shard_rotation_shift_parity_decoupled() {
    check!()
        .with_arbitrary::<usize>()
        .with_iterations(256)
        .for_each(|&idx| {
            let shift = global_state::get_shard_rotation_shift(idx);
            assert!(shift < 32);
            assert_eq!(shift, ((idx as u32) ^ 1) % 32);
        });
}

#[test]
fn tier1_f04_03_add_suspicion_and_reconstruct_score() {
    check!().with_iterations(64).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x1357_2468);
        assert_eq!(global_state::reconstruct_threat_score(), 0);
        global_state::add_suspicion_at(DetectionSeverity::Medium, 1);
        let score = global_state::reconstruct_threat_score();
        assert!(score > 0);
        assert!(global_state::TRIGGERED_CHECKPOINTS[1].load(Ordering::SeqCst) > 0);
    });
}

#[test]
fn tier1_f04_04_global_integrity_validate_after_recalculate() {
    check!().with_iterations(64).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0xABCD_1234);
        global_state::recalculate_global_integrity();
        assert!(global_state::validate_global_integrity());
        assert_ne!(global_state::get_integrity_hash(), 0);
    });
}

#[test]
fn tier1_f04_05_trigger_silent_poisoning_latches_keys_and_seed() {
    check!().with_iterations(64).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0xCAFE_BABE);
        global_state::trigger_silent_poisoning();
        let ps = global_state::POISON_SEED.load(Ordering::SeqCst);
        let ek = global_state::get_current_encryption_key();
        let vk = global_state::get_current_vm_key();
        assert_ne!(ps & 0x8000_0000_0000_0000, 0);
        assert_ne!(ek & 0x80, 0);
        assert_ne!(vk & 0x80, 0);
        assert!(!global_state::DIAGNOSTIC_MODE.load(Ordering::SeqCst));
        assert!(!global_state::validate_global_integrity());
    });
}

#[test]
fn tier1_f05_01_vm_arithmetic_and_bitwise_pipeline() {
    check!()
        .with_arbitrary::<VmArithInput>()
        .with_iterations(128)
        .for_each(|input| {
            let _guard = E2eGlobalStateGuard::acquire();
            reset_clean_global_state(0x1122_3344);
            let mut bc = Vec::new();
            push_load_imm(&mut bc, input.a);
            push_load_imm(&mut bc, input.b);
            bc.push(tiny_vm::VmOp::op_add());
            push_load_imm(&mut bc, input.c);
            bc.push(tiny_vm::VmOp::op_xor());
            bc.push(tiny_vm::VmOp::op_exit());
            let expected = input.a.wrapping_add(input.b) ^ input.c;
            assert_eq!(exec_plain_vm(&bc, input.enc_key, 0), expected);
        });
}

#[test]
fn tier1_f05_02_vm_stack_dup_swap_pop_shift() {
    check!()
        .with_arbitrary::<(u64, u8, u8)>()
        .with_iterations(128)
        .for_each(|&(val, sh, key)| {
            let _guard = E2eGlobalStateGuard::acquire();
            reset_clean_global_state(0x2233_4455);
            let shift = (sh % 16) as u64;
            let mut bc = Vec::new();
            push_load_imm(&mut bc, val);
            bc.push(tiny_vm::VmOp::op_dup());
            push_load_imm(&mut bc, shift);
            bc.push(tiny_vm::VmOp::op_shl());
            bc.push(tiny_vm::VmOp::op_swap());
            bc.push(tiny_vm::VmOp::op_pop());
            bc.push(tiny_vm::VmOp::op_not());
            bc.push(tiny_vm::VmOp::op_exit());
            let expected = !val.wrapping_shl(shift as u32);
            assert_eq!(exec_plain_vm(&bc, key, 0), expected);
        });
}

#[test]
fn tier1_f05_03_vm_comparisons_and_conditional_jumps() {
    check!()
        .with_arbitrary::<(u64, u64, u8)>()
        .with_iterations(128)
        .for_each(|&(a, b, key)| {
            let _guard = E2eGlobalStateGuard::acquire();
            reset_clean_global_state(0x3344_5566);
            let mut bc = Vec::new();
            push_load_imm(&mut bc, a);
            push_load_imm(&mut bc, b);
            bc.push(tiny_vm::VmOp::op_cmp_gt());
            bc.push(tiny_vm::VmOp::op_jz());
            let jz_patch_pos = bc.len();
            bc.push(0); // placeholder target
            push_load_imm(&mut bc, 111);
            bc.push(tiny_vm::VmOp::op_exit());
            let else_target = bc.len() as u8;
            bc[jz_patch_pos] = else_target;
            push_load_imm(&mut bc, 222);
            bc.push(tiny_vm::VmOp::op_exit());
            let expected = if a > b { 111 } else { 222 };
            assert_eq!(exec_plain_vm(&bc, key, 0), expected);
        });
}

#[test]
fn tier1_f05_04_diffuse_token_and_anti_trace_mutate_key() {
    check!()
        .with_arbitrary::<(u64, u8, u8)>()
        .with_iterations(256)
        .for_each(|&(token, byte_idx, key)| {
            let shift = ((byte_idx % 7) + 1) * 8;
            let perturbed = token ^ (1u64 << shift);
            assert_ne!(
                tiny_vm::diffuse_token(token),
                tiny_vm::diffuse_token(perturbed)
            );
            let m1 = tiny_vm::anti_trace_mutate_key(key);
            let m2 = tiny_vm::anti_trace_mutate_key(m1);
            assert_eq!(m1, exec_anti_trace_mutate_key(key));
            assert_ne!(m1, key);
            assert_ne!(m2, key);
        });
}

#[test]
fn tier1_f05_05_dynamic_str_and_secure_buffer_zeroize() {
    check!().with_iterations(32).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x4455_6677);
        let recovered = enc_string!("HARDENING_CHECK");
        assert_eq!(&*recovered, b"HARDENING_CHECK");
        let dyn_buf = dynamic_str!("TINYVM_OK");
        assert_eq!(&*dyn_buf, b"TINYVM_OK");

        let mut slot = std::mem::MaybeUninit::<tiny_vm::SecureBuffer<16>>::zeroed();
        unsafe {
            assert_eq!((&*slot.as_ptr()).len(), 16);
            let ptr = (&mut *slot.as_mut_ptr()).as_mut_ptr();
            for i in 0..16usize {
                std::ptr::write_volatile(ptr.add(i), 0xA0u8.wrapping_add(i as u8));
            }
            assert_eq!(std::ptr::read_volatile(ptr), 0xA0);
            std::ptr::drop_in_place(slot.as_mut_ptr());
            let raw = slot.as_ptr() as *const u8;
            for i in 0..16usize {
                assert_eq!(
                    std::ptr::read_volatile(raw.add(i)),
                    0,
                    "SecureBuffer byte {i} must be zeroized on Drop"
                );
            }
        }
    });
}

#[test]
fn tier1_f06_01_parse_ssn_from_valid_x64_stub() {
    check!()
        .with_arbitrary::<SsnInput>()
        .with_iterations(256)
        .for_each(|input| {
            let ssn = (input.ssn % 0x0FFE) + 1;
            let mut stub = vec![0x90u8; (input.prefix_len % 16) as usize];
            stub.extend_from_slice(&[0x4C, 0x8B, 0xD1, 0xB8]);
            stub.extend_from_slice(&ssn.to_le_bytes());
            stub.extend_from_slice(&[0x0F, 0x05, 0xC3]);
            assert_eq!(anti_dump::parse_ssn_from_stub(&stub), Some(ssn));
            assert_eq!(
                anti_dump::extract_syscall_number_or_offset(&stub),
                Some(ssn)
            );
        });
}

#[test]
fn tier1_f06_02_decoy_region_register_and_clear() {
    check!().with_iterations(32).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        anti_dump::clear_decoy_regions();
        assert!(anti_dump::register_decoy_region(0x1000_0000, 0x1000));
        assert!(anti_dump::register_decoy_region(0x2000_0000, 0x2000));
        assert_eq!(
            anti_dump::DECOY_REGIONS[0].0.load(Ordering::SeqCst),
            0x1000_0000
        );
        anti_dump::clear_decoy_regions();
        assert_eq!(anti_dump::DECOY_REGIONS[0].0.load(Ordering::SeqCst), 0);
    });
}

#[test]
fn tier1_f06_03_kuser_time_lock_free_monotonic() {
    check!().with_iterations(64).for_each(|_| {
        let t1 = unsafe { anti_dump::read_kuser_time_lock_free(0x7FFE_0014) };
        let t2 = unsafe { anti_dump::read_kuser_time_lock_free(0x7FFE_0014) };
        assert!(t1 > 0);
        assert!(t2 >= t1);
    });
}

#[test]
fn tier1_f06_04_aligned_protect_bounds_verus_model() {
    check!()
        .with_arbitrary::<BoundsInput>()
        .with_iterations(256)
        .for_each(|input| {
            let (base, size) = exec_aligned_protect_bounds(input.addr, input.size);
            assert_eq!(base & 0xFFF, 0);
            assert_eq!(size & 0xFFF, 0);
            assert!(base <= input.addr);
            if input.size > 0 && input.addr.saturating_add(input.size) <= usize::MAX - 0xFFF {
                assert!(size >= input.size);
                assert!(base + size >= input.addr + input.size);
            }
        });
}

#[test]
fn tier1_f06_05_handle_guard_page_violation_on_owned_page() {
    use windows::Win32::System::Memory::{
        VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_GUARD, PAGE_READWRITE,
    };
    check!().with_iterations(8).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        anti_dump::clear_decoy_regions();
        let page = unsafe {
            VirtualAlloc(
                None,
                0x1000,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE | PAGE_GUARD,
            )
        };
        assert!(
            !page.is_null(),
            "VirtualAlloc must allocate test guard page"
        );
        let base = page as usize;
        assert!(anti_dump::register_decoy_region(base, 0x1000));

        let mut rec = global_state::EXCEPTION_RECORD {
            ExceptionCode: 0x8000_0001,
            ExceptionFlags: 0,
            ExceptionRecord: std::ptr::null_mut(),
            ExceptionAddress: std::ptr::null_mut(),
            NumberParameters: 2,
            ExceptionInformation: [0; 15],
        };
        rec.ExceptionInformation[1] = base + 32;
        let mut ctx = global_state::CONTEXT::default();
        let mut ep = global_state::EXCEPTION_POINTERS {
            ExceptionRecord: &mut rec,
            ContextRecord: &mut ctx,
        };
        let hit = unsafe { anti_dump::handle_guard_page_violation(&mut ep) };
        anti_dump::clear_decoy_regions();
        let freed = unsafe { VirtualFree(page, 0, MEM_RELEASE) };
        assert!(freed.is_ok());
        assert!(hit);
    });
}

#[test]
fn tier1_f07_01_evaluate_veh_phase1_text_and_guard_page() {
    check!()
        .with_arbitrary::<(u64, u64)>()
        .with_iterations(256)
        .for_each(|&(offset, ext)| {
            let text_start = 0x0000_7FF6_0000_1000u64;
            let text_size = 0x10_000u64;
            let in_text = text_start + (offset % text_size);
            assert_eq!(
                enhanced_veh::evaluate_veh_phase1(
                    in_text,
                    in_text,
                    text_start,
                    text_size,
                    0x8000_0003
                ),
                -1
            );
            let outside = 0x0000_0000_1000_0000u64 + (ext % 0x1000);
            assert_eq!(
                enhanced_veh::evaluate_veh_phase1(
                    outside,
                    outside,
                    text_start,
                    text_size,
                    0xC000_0005
                ),
                0
            );
            assert_eq!(
                enhanced_veh::evaluate_veh_phase1(
                    outside,
                    outside,
                    text_start,
                    text_size,
                    0x8000_0001
                ),
                -1
            );
        });
}

#[test]
fn tier1_f07_02_veh_reentrancy_guard_enter_drop() {
    check!().with_iterations(64).for_each(|_| {
        assert!(!enhanced_veh::is_veh_reentrant());
        assert_eq!(enhanced_veh::get_veh_reentrancy_depth(), 0);
        {
            let _rg = enhanced_veh::VehReentrancyGuard::enter().expect("first enter succeeds");
            assert!(enhanced_veh::is_veh_reentrant());
            assert_eq!(enhanced_veh::get_veh_reentrancy_depth(), 1);
        }
        assert!(!enhanced_veh::is_veh_reentrant());
        assert_eq!(enhanced_veh::get_veh_reentrancy_depth(), 0);
    });
}

#[test]
fn tier1_f07_03_get_teb_stack_limits_ordered() {
    check!().with_iterations(32).for_each(|_| {
        let (limit, base) = unsafe { enhanced_veh::get_teb_stack_limits() };
        assert_ne!(limit, 0);
        assert_ne!(base, 0);
        assert!(base > limit);
    });
}

#[test]
fn tier1_f07_04_validate_stack_frames_with_valid_leaf_chain() {
    check!().with_iterations(32).for_each(|_| {
        let mut fake_stack = [0u64; 16];
        // Synthetic leaf return addresses (non-null, non-.pdata so leaf-unwind pops them)
        fake_stack[0] = 0x0000_0000_1111_1000;
        fake_stack[1] = 0x0000_0000_2222_2000;
        let limit = fake_stack.as_ptr() as u64;
        let base = limit + (fake_stack.len() * std::mem::size_of::<u64>()) as u64;
        let ctx = global_state::CONTEXT {
            Rip: 0x0000_0000_3333_3000,
            Rsp: limit,
            ..Default::default()
        };
        let valid = unsafe {
            enhanced_veh::validate_stack_frames_with_bounds(
                &ctx,
                0x0000_0000_1000_0000,
                limit,
                base,
            )
        };
        assert!(valid);
    });
}

#[test]
fn tier1_f07_05_poison_thread_context_with_safe_stack() {
    check!().with_iterations(32).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x5566_7788);
        let base_seed = protector::seed_orchestrator::get_base_seed();
        let expected_clean = (base_seed as u64) ^ 0xCAFE_BABE_1337_BEEFu64;
        let clean_poison = global_state::POISON_SEED.load(Ordering::SeqCst);
        let clean_enc = global_state::get_current_encryption_key();
        let vm_key = global_state::get_current_vm_key() as u64;

        let mut fake_stack = [0u64; 32];
        let stack_mid = (fake_stack.as_mut_ptr() as u64 + 128) & !0xFu64;
        let mut ctx = global_state::CONTEXT {
            Rsp: stack_mid,
            Rip: 0x0000_7FF6_0000_1234,
            ..Default::default()
        };
        let exp1 = exec_poison_latch_step(clean_poison, base_seed, expected_clean);
        let ret = unsafe { enhanced_veh::poison_thread_context(&mut ctx) };
        assert_eq!(ret, -1);
        assert_eq!(ctx.Rsp, stack_mid.wrapping_sub(0x28));
        assert_eq!((ctx.Rsp.wrapping_add(8)) % 16, 0);
        let written_ret = unsafe { std::ptr::read_volatile(ctx.Rsp as *const u64) };
        assert_eq!(
            written_ret,
            enhanced_veh::safe_exit_stub as *const () as usize as u64
        );
        assert_eq!(
            ctx.Rip,
            decoy_system::is_process_being_debugged as *const () as usize as u64
        );
        assert_eq!(ctx.Rax, vm_key.wrapping_mul(0xDEAD_BEEF));

        let p1 = global_state::POISON_SEED.load(Ordering::SeqCst);
        assert_eq!(p1, exp1);
        assert_ne!(p1, 0);
        assert_ne!(p1, clean_poison);
        assert_ne!(p1, expected_clean);
        assert_ne!(p1, 0xDEAD_6666_BEEF);
        assert_ne!(p1, 0xDEAD_BEEF);
        assert_ne!(p1 & 0x8000_0000_0000_0000, 0);

        let enc1 = global_state::get_current_encryption_key();
        assert_ne!(enc1, clean_enc);
        assert_ne!(enc1 & 0x80, 0);
        assert!(!global_state::DIAGNOSTIC_MODE.load(Ordering::SeqCst));
        assert!(!global_state::validate_global_integrity());

        // Second call via poison_thread_context must remain non-involutory and MSB-latched
        let exp2 = exec_poison_latch_step(p1, base_seed, expected_clean);
        let mut ctx2 = global_state::CONTEXT {
            Rsp: stack_mid,
            Rip: 0x0000_7FF6_0000_5678,
            ..Default::default()
        };
        let ret2 = unsafe { enhanced_veh::poison_thread_context(&mut ctx2) };
        assert_eq!(ret2, -1);
        assert_eq!(ctx2.Rsp, stack_mid.wrapping_sub(0x28));
        assert_eq!((ctx2.Rsp.wrapping_add(8)) % 16, 0);
        let written_ret2 = unsafe { std::ptr::read_volatile(ctx2.Rsp as *const u64) };
        assert_eq!(
            written_ret2,
            enhanced_veh::safe_exit_stub as *const () as usize as u64
        );
        assert_eq!(
            ctx2.Rip,
            decoy_system::is_process_being_debugged as *const () as usize as u64
        );
        assert_eq!(ctx2.Rax, vm_key.wrapping_mul(0xDEAD_BEEF));

        let p2 = global_state::POISON_SEED.load(Ordering::SeqCst);
        assert_eq!(p2, exp2);
        assert_ne!(p2, p1);
        assert_ne!(p2, clean_poison);
        assert_ne!(p2, expected_clean);
        assert_ne!(p2, 0);
        assert_ne!(p2, 0xDEAD_6666_BEEF);
        assert_ne!(p2 & 0x8000_0000_0000_0000, 0);

        let enc2 = global_state::get_current_encryption_key();
        assert_ne!(enc2, enc1);
        assert_ne!(enc2, clean_enc);
        assert_ne!(enc2 & 0x80, 0);
        assert!(!global_state::DIAGNOSTIC_MODE.load(Ordering::SeqCst));
        assert!(!global_state::validate_global_integrity());
    });
}

#[test]
fn tier1_f08_01_init_decoy_system_sets_nonzero_hashes() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        decoy_system::init_decoy_system();
        assert_ne!(
            decoy_system::EXPECTED_KERNEL_DEBUGGER_HASH.load(Ordering::SeqCst),
            0
        );
        assert_ne!(
            decoy_system::EXPECTED_PROCESS_DEBUGGED_HASH.load(Ordering::SeqCst),
            0
        );
        assert_ne!(
            decoy_system::EXPECTED_ANTI_TAMPER_HASH.load(Ordering::SeqCst),
            0
        );
    });
}

#[test]
fn tier1_f08_02_is_decoy_payload_tampered_clean_x64_prologues() {
    check!().with_iterations(16).for_each(|_| {
        let clean_prologue_1: [u8; 16] = [
            0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x33, 0xDB, 0x48, 0x8B,
            0xF9, 0x90,
        ];
        let clean_prologue_2: [u8; 16] = [
            0x55, 0x48, 0x8B, 0xEC, 0x48, 0x83, 0xEC, 0x40, 0x48, 0x89, 0x4D, 0x10, 0x48, 0x8B,
            0x45, 0x10,
        ];
        assert!(
            !decoy_system::is_decoy_payload_tampered(&clean_prologue_1),
            "Clean x64 prologue must NOT be flagged as tampered"
        );
        assert!(
            !decoy_system::is_decoy_payload_tampered(&clean_prologue_2),
            "Clean frame-pointer prologue must NOT be flagged as tampered"
        );
    });
}

#[test]
fn tier1_f08_03_is_decoy_payload_tampered_hook_signatures() {
    check!().with_iterations(16).for_each(|_| {
        assert!(decoy_system::is_decoy_payload_tampered(&[0xC3; 16]));
        assert!(decoy_system::is_decoy_payload_tampered(&[0xCC; 16]));
        assert!(decoy_system::is_decoy_payload_tampered(&[
            0xEB, 0xFE, 0x90, 0x90
        ]));
        assert!(decoy_system::is_decoy_payload_tampered(&[
            0xE9, 0x12, 0x34, 0x56, 0x78
        ]));
    });
}

#[test]
fn tier1_f08_04_watchdog_and_anti_hooking_on_clean_code() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        decoy_system::init_decoy_system();
        let before = decoy_system::get_tamper_count();
        let newly_detected = decoy_system::watchdog_check_decoys();
        decoy_system::perform_anti_hooking_check();
        assert!(!newly_detected);
        assert_eq!(decoy_system::get_tamper_count(), before);
    });
}

#[test]
fn tier1_f08_05_is_process_being_debugged_returns_bool_clean() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        decoy_system::init_decoy_system();
        let before = decoy_system::get_tamper_count();
        let _res = decoy_system::is_process_being_debugged();
        assert_eq!(decoy_system::get_tamper_count(), before);
    });
}

#[test]
fn tier1_f09_01_protector_vault_and_guarded_value_clean() {
    check!()
        .with_arbitrary::<u64>()
        .with_iterations(64)
        .for_each(|&secret| {
            let _guard = E2eGlobalStateGuard::acquire();
            let protector = ensure_clean_protector(0x1234_5678);
            let clean_tok = expected_clean_token_for_process();
            let vault = SecureVault::new(secret);
            let unlocked = vault.unlock(&protector, |&v, key| (v, key));
            let guarded = guarded_value!(secret, protector);
            assert_eq!(unlocked.0, secret);
            assert_eq!(guarded.0, secret);
            assert_eq!(unlocked.1, guarded.1);
            assert_eq!(unlocked.1, clean_tok);
            assert!(protector.is_clean_token(unlocked.1));
        });
}

#[test]
fn tier1_f09_02_protector_encrypt_decrypt_roundtrip() {
    check!().with_iterations(64).for_each(|bytes: &[u8]| {
        let _guard = E2eGlobalStateGuard::acquire();
        let protector = ensure_clean_protector(0x9988_7766);
        let ct = protector.encrypt_data(bytes);
        assert_eq!(ct.len(), bytes.len());
        let pt = protector.decrypt_data(&ct);
        assert_eq!(pt.as_slice(), bytes);
    });
}

#[test]
fn tier1_f09_03_protector_verify_secret_and_capability() {
    check!().with_iterations(8).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        let protector = ensure_clean_protector(0x4242_4242);
        let secret = b"FDBG-DEMO-CAPA-9X7M-4K2P-8Q5W-3Z6J";
        let commitment =
            SecretCommitment::from_secret(secret, *b"t1-f09-salt-0001", *b"t1-f09-ctx--0001", 8);
        let sealed = seal_with_secret(
            secret,
            &commitment,
            *b"t1-f09-nonce-001",
            b"t1-aad",
            b"unlocked-payload",
        );
        let cap: VerifiedCapability = protector
            .verify_secret(secret, &commitment)
            .expect("valid secret must yield VerifiedCapability");
        assert_eq!(
            cap.unseal_authenticated(&sealed).as_deref(),
            Ok(b"unlocked-payload".as_slice())
        );
        assert!(matches!(
            protector.verify_secret(b"WRONG-SECRET", &commitment),
            Err(VerificationError::InvalidCredential)
        ));
    });
}

#[test]
fn tier1_f09_04_coupled_logic_clean_token_preserves_data() {
    check!()
        .with_arbitrary::<u32>()
        .with_iterations(64)
        .for_each(|&val| {
            let _guard = E2eGlobalStateGuard::acquire();
            let protector = ensure_clean_protector(0x7777_8888);
            let clean_tok = expected_clean_token_for_process();
            let out: u32 = protector.run_coupled(|token| {
                assert_eq!(token, clean_tok);
                val
            });
            assert_eq!(out, val);
        });
}

#[test]
fn tier1_f09_05_secure_result_clean_and_corrupted_behavior() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x3141_5926);
        let clean_u32 = SecureResult::new(42u32).into_inner();
        assert_eq!(clean_u32, 42);
        let clean_spec = SecureResult::new(42u32).into_inner_specialized();
        assert_eq!(clean_spec, 42);

        // Escalate suspicion > 50 (in debug builds score is halved, so two High = 60 > 50)
        global_state::add_suspicion(DetectionSeverity::High);
        global_state::add_suspicion(DetectionSeverity::High);
        assert!(get_suspicion_score() > 50);

        let corrupted_spec = SecureResult::new(true).into_inner_specialized();
        assert!(!corrupted_spec);
        let corrupted_bool = SecureResult::new(true).into_inner();
        assert!(!corrupted_bool);
    });
}

#[test]
fn tier1_f10_01_detection_vector_init_and_rotate() {
    check!()
        .with_arbitrary::<u32>()
        .with_iterations(128)
        .for_each(|&seed| {
            let mut dv = anti_debug::DetectionVector::new_with_seed(seed);
            let initial = dv.token;
            assert!(dv.verify_and_rotate());
            assert_ne!(dv.token, initial);
            let dv_rand = anti_debug::DetectionVector::new();
            let _ = dv_rand.token;
        });
}

#[test]
fn tier1_f10_02_anti_debug_encrypt_decrypt_roundtrip() {
    check!().with_iterations(128).for_each(|bytes: &[u8]| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x6655_4433);
        let ct = anti_debug::encrypt_data(bytes);
        assert_eq!(ct.len(), bytes.len());
        let pt = anti_debug::decrypt_data(&ct);
        assert_eq!(pt.as_slice(), bytes);
    });
}

#[test]
fn tier1_f10_03_anti_debug_checkpoints_execute_safely() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x5544_3322);
        let vm_k = global_state::get_current_vm_key();
        let enc_k = global_state::get_current_encryption_key();
        assert!(!anti_debug::checkpoint_memory_integrity());
        let timing_hit = anti_debug::checkpoint_timing_anomaly();
        assert!(!anti_debug::checkpoint_exception_handling());
        assert!(!anti_debug::checkpoint_hypervisor_detection());
        assert!(!anti_debug::checkpoint_integrity_self_hash());
        assert!(!anti_debug::checkpoint_integrity_self_hash());
        assert_ne!(anti_debug::GOLDEN_MARKER_HASH.load(Ordering::SeqCst), 0);
        assert_eq!(global_state::get_current_vm_key(), vm_k);
        if !timing_hit {
            assert_eq!(global_state::get_current_encryption_key(), enc_k);
            assert!(get_suspicion_score() <= 30);
        } else {
            assert_ne!(global_state::get_current_encryption_key(), enc_k);
            assert!(get_suspicion_score() > 0);
        }
    });
}

#[test]
fn tier1_f10_04_anti_debug_checker_decoy_guard_and_drivers() {
    check!().with_iterations(4).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x8899_AABB);
        let score_before = get_suspicion_score();
        let checker = anti_debug::AntiDebugChecker::new();
        assert_eq!(checker.detection_score, 0);
        {
            let _dg = anti_debug::DecoyGuard::new(1);
        }
        assert!(!anti_debug::check_decoy_tampering());
        let ws = anti_debug::working_set_monitor();
        let drv = anti_debug::check_drivers();
        let dev = anti_debug::check_device_drivers();
        assert!(!anti_debug::check_idt());
        if !ws && !drv && !dev {
            assert_eq!(get_suspicion_score(), score_before);
        } else {
            assert!(get_suspicion_score() > score_before);
        }
    });
}

#[test]
fn tier1_f10_05_ms_hv_encoded_and_handle_debug_exception_clean() {
    check!().with_iterations(32).for_each(|_| {
        let decoded: Vec<u8> = anti_debug::MS_HV_ENCODED
            .iter()
            .map(|&b| b ^ 0x5A)
            .collect();
        assert_eq!(decoded.as_slice(), b"Microsoft Hv");

        let mut rec = global_state::EXCEPTION_RECORD {
            ExceptionCode: 0xC000_0005, // ACCESS_VIOLATION (not breakpoint/single-step)
            ExceptionFlags: 0,
            ExceptionRecord: std::ptr::null_mut(),
            ExceptionAddress: std::ptr::null_mut(),
            NumberParameters: 0,
            ExceptionInformation: [0; 15],
        };
        let mut ctx = global_state::CONTEXT::default();
        let mut ep = global_state::EXCEPTION_POINTERS {
            ExceptionRecord: &mut rec,
            ContextRecord: &mut ctx,
        };
        assert!(!unsafe { anti_debug::handle_debug_exception(&mut ep) });
    });
}

#[test]
fn tier1_f11_01_root_cargo_manifest_valid() {
    check!().with_iterations(1).for_each(|_| {
        let root = workspace_root();
        let cargo_toml = fs::read_to_string(root.join("Cargo.toml"))
            .expect("root Cargo.toml must exist and be readable");
        assert!(cargo_toml.contains("name = \"fuckDebug\""));
        assert!(cargo_toml.contains("edition = \"2021\""));
        assert!(cargo_toml.contains("build = \"build.rs\""));
        for forbidden in ["proptest", "quickcheck", "rstest", "criterion", "kani"] {
            assert!(
                !cargo_toml.contains(forbidden),
                "Root Cargo.toml must not contain {forbidden}"
            );
        }
    });
}

#[test]
fn tier1_f11_02_verification_suite_cargo_manifest_valid() {
    check!().with_iterations(1).for_each(|_| {
        let vs_toml = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
            .expect("verification_suite Cargo.toml must exist");
        assert!(vs_toml.contains("bolero ="));
        assert!(vs_toml.contains("verus_builtin ="));
        assert!(vs_toml.contains("verus_builtin_macros ="));
        assert!(vs_toml.contains("verus_keep_ghost"));
        for forbidden in ["proptest", "quickcheck", "rstest", "criterion", "kani"] {
            assert!(
                !vs_toml.contains(forbidden),
                "verification_suite/Cargo.toml must not contain {forbidden}"
            );
        }
    });
}

#[test]
fn tier1_f11_03_baseline_docs_present_and_non_empty() {
    check!().with_iterations(1).for_each(|_| {
        let root = workspace_root();
        let readme = fs::read_to_string(root.join("README.md")).expect("README.md must exist");
        assert!(!readme.trim().is_empty());
        for doc in [
            "docs/architecture.md",
            "docs/api_reference.md",
            "docs/build_guide.md",
            "docs/formal_verification.md",
            "docs/integration_guide.md",
        ] {
            let content = fs::read_to_string(root.join(doc))
                .unwrap_or_else(|e| panic!("Missing doc {doc}: {e}"));
            assert!(!content.trim().is_empty(), "{doc} must be non-empty");
        }
    });
}

#[test]
fn tier1_f11_04_examples_exist_and_reference_crate() {
    check!().with_iterations(1).for_each(|_| {
        let root = workspace_root();
        for ex in [
            "examples/basic_protection.rs",
            "examples/custom_vm_op.rs",
            "examples/guarded_logic.rs",
            "examples/stealth_system.rs",
        ] {
            let content = fs::read_to_string(root.join(ex))
                .unwrap_or_else(|e| panic!("Missing example {ex}: {e}"));
            assert!(content.contains("fn main()"), "{ex} must define fn main()");
            assert!(
                content.contains("fuckDebug") || content.contains("tiny_vm"),
                "{ex} must reference fuckDebug or tiny_vm"
            );
        }
    });
}

#[test]
fn tier1_f11_05_build_rs_generates_nonzero_seed_logic() {
    check!().with_iterations(1).for_each(|_| {
        let root = workspace_root();
        let build_rs = fs::read_to_string(root.join("build.rs")).expect("build.rs must exist");
        assert!(build_rs.contains("dynamic_seed.rs"));
        assert!(build_rs.contains("OUT_DIR"));
    });
}

fn assert_r1_cross_file_compliance() {
    let root = workspace_root();
    let vs_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    for manifest in [root.join("Cargo.toml"), vs_dir.join("Cargo.toml")] {
        let txt = fs::read_to_string(&manifest).expect("manifest readable");
        for forbidden in [
            concat!("prop", "test"),
            concat!("quick", "check"),
            concat!("rs", "test"),
            concat!("criter", "ion"),
            concat!("ka", "ni"),
        ] {
            assert!(
                !txt.contains(forbidden),
                "{manifest:?} includes {forbidden}"
            );
        }
    }
    let forbidden_a = concat!("ass", "ume");
    let forbidden_b = concat!("ad", "mit");
    let forbidden_c = concat!("external_", "body");
    let e2e_path = vs_dir.join("tests").join("e2e_hardening_suite.rs");
    let e2e_src = fs::read_to_string(&e2e_path).expect("e2e_hardening_suite.rs");
    assert!(!contains_whole_word(&e2e_src, forbidden_a));
    assert!(!contains_whole_word(&e2e_src, forbidden_b));
    assert!(!contains_whole_word(&e2e_src, forbidden_c));

    let mut proof_and_harness_files = Vec::new();
    collect_rs_files(
        &vs_dir.join("src").join("verus_proofs"),
        &mut proof_and_harness_files,
    );
    collect_rs_files(
        &vs_dir.join("src").join("bolero_harnesses"),
        &mut proof_and_harness_files,
    );
    for p in &proof_and_harness_files {
        let s = fs::read_to_string(p).expect("read verus/bolero file");
        assert!(
            !contains_whole_word(&s, forbidden_a),
            "Unexpected axiom marker in {p:?}"
        );
        assert!(
            !contains_whole_word(&s, forbidden_b),
            "Unexpected axiom marker in {p:?}"
        );
        assert!(
            !contains_whole_word(&s, forbidden_c),
            "Unexpected axiom marker in {p:?}"
        );
        if p.parent()
            .and_then(|d| d.file_name())
            .and_then(|n| n.to_str())
            == Some("bolero_harnesses")
            && p.file_name().and_then(|n| n.to_str()) != Some("mod.rs")
        {
            let lines: Vec<&str> = s.lines().collect();
            let mut idx = 0usize;
            while idx < lines.len() {
                if lines[idx].trim() == "#[test]" {
                    let mut end = idx + 1;
                    while end < lines.len() && lines[end].trim() != "#[test]" {
                        end += 1;
                    }
                    let body = lines[idx..end].join("\n");
                    if !body.contains("test_isolated_protector_entry") {
                        assert!(
                            body.contains("check!()"),
                            "{p:?}:{} #[test] must invoke bolero::check!()",
                            idx + 1
                        );
                    }
                    idx = end;
                } else {
                    idx += 1;
                }
            }
        }
    }

    let mut src_files = Vec::new();
    collect_rs_files(&root.join("src"), &mut src_files);
    let assume_call = concat!("ass", "ume(");
    let admit_call = concat!("ad", "mit(");
    for p in src_files {
        let code = strip_line_comments(&fs::read_to_string(&p).expect("read src file"));
        assert!(
            !code.contains(assume_call),
            "{p:?} has Verus {assume_call} call"
        );
        assert!(
            !code.contains(admit_call),
            "{p:?} has Verus {admit_call} call"
        );
        assert!(
            !contains_whole_word(&code, forbidden_c),
            "{p:?} has {forbidden_c} marker"
        );
    }

    let forbidden_tokens = [
        concat!("prop", "test!"),
        concat!("use prop", "test"),
        concat!("#[quick", "check]"),
        concat!("use quick", "check"),
        concat!("#[rs", "test]"),
        concat!("use rs", "test"),
        concat!("criter", "ion_group!"),
        concat!("criter", "ion_main!"),
        concat!("use criter", "ion"),
        concat!("#[ka", "ni::"),
    ];
    let mut test_files = Vec::new();
    collect_rs_files(&vs_dir.join("tests"), &mut test_files);
    for p in test_files {
        let s = fs::read_to_string(&p).expect("read test file");
        for fw in forbidden_tokens {
            assert!(!s.contains(fw), "{p:?} includes forbidden {fw}");
        }
    }
}

#[test]
fn tier1_f12_01_r1_e2e_suite_uses_bolero_and_verus_only() {
    check!().with_iterations(1).for_each(|_| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("e2e_hardening_suite.rs");
        let src = fs::read_to_string(&path).expect("e2e_hardening_suite.rs must exist");
        assert!(
            src.contains("verus! {"),
            "Suite must include dual-mode verus! blocks"
        );
        let ignore_attr = concat!("#[", "ignore]");
        let zero_iter = concat!(".with_iterations(", "0)");
        let trivial_assert = concat!("assert!(", "true)");
        let banned_slice_struct = concat!("struct ", "Byte", "SliceInput");
        assert!(
            !src.contains(ignore_attr),
            "E2E suite must not contain ignore attribute"
        );
        assert!(
            !src.contains(zero_iter),
            "E2E suite must not contain zero-iteration checks"
        );
        assert!(
            !src.contains(trivial_assert),
            "E2E suite must not contain trivial assertions"
        );
        assert!(
            !src.contains(banned_slice_struct),
            "E2E suite must not use unbounded slice wrapper struct"
        );
        let mut test_count = 0usize;
        let lines: Vec<&str> = src.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if line.trim() == "#[test]" {
                test_count += 1;
                let window = lines[i..lines.len().min(i + 6)].join("\n");
                assert!(
                    window.contains("check!()"),
                    "Test at line {} must immediately invoke bolero::check!()",
                    i + 1
                );
            }
        }
        assert!(test_count >= 138);
        assert_r1_cross_file_compliance();
    });
}

#[test]
fn tier1_f12_02_r1_verus_proofs_axiom_free() {
    check!().with_iterations(1).for_each(|_| {
        let verus_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("verus_proofs");
        let forbidden_a = concat!("ass", "ume");
        let forbidden_b = concat!("ad", "mit");
        let forbidden_c = concat!("external_", "body");
        let mut file_count = 0usize;
        for entry in fs::read_dir(&verus_dir).expect("verus_proofs dir must exist") {
            let p = entry.expect("dir entry").path();
            if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                file_count += 1;
                let content = fs::read_to_string(&p).expect("read verus proof");
                assert!(!content.contains(forbidden_a), "Unexpected marker in {p:?}");
                assert!(!content.contains(forbidden_b), "Unexpected marker in {p:?}");
                assert!(!content.contains(forbidden_c), "Unexpected marker in {p:?}");
            }
        }
        assert!(file_count >= 4);
    });
}

#[test]
fn tier1_f12_03_r1_bolero_harnesses_use_bolero_only() {
    check!().with_iterations(1).for_each(|_| {
        let bolero_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src")
            .join("bolero_harnesses");
        let mut harness_files = 0usize;
        for entry in fs::read_dir(&bolero_dir).expect("bolero_harnesses dir must exist") {
            let p = entry.expect("dir entry").path();
            if p.extension().and_then(|e| e.to_str()) == Some("rs")
                && p.file_name().and_then(|n| n.to_str()) != Some("mod.rs")
            {
                harness_files += 1;
                let content = fs::read_to_string(&p).expect("read bolero harness");
                assert!(
                    content.contains("check!()"),
                    "{p:?} must use bolero::check!"
                );
                for forbidden in [
                    concat!("prop", "test!"),
                    concat!("#[quick", "check]"),
                    concat!("#[rs", "test]"),
                ] {
                    assert!(
                        !content.contains(forbidden),
                        "{p:?} uses forbidden {forbidden}"
                    );
                }
            }
        }
        assert!(harness_files >= 10);
    });
}

#[test]
fn tier1_f12_04_r3_root_public_surface_exports() {
    check!().with_iterations(1).for_each(|_| {
        let root = workspace_root();
        let lib_rs = fs::read_to_string(root.join("src/lib.rs")).expect("src/lib.rs must exist");
        assert!(lib_rs.contains("pub mod protector;"));
        let mod_rs =
            fs::read_to_string(root.join("src/protector/mod.rs")).expect("mod.rs must exist");
        assert!(mod_rs.contains("macro_rules! guarded_value"));
        assert!(mod_rs.contains("macro_rules! setup_anti_debug"));
        let vm_rs = fs::read_to_string(root.join("src/protector/tiny_vm.rs"))
            .expect("tiny_vm.rs must exist");
        assert!(vm_rs.contains("macro_rules! dynamic_str"));
        assert!(vm_rs.contains("macro_rules! enc_str"));
        assert!(vm_rs.contains("macro_rules! enc_string"));
    });
}

#[test]
fn tier1_f12_05_e2e_suite_minimum_test_density_audit() {
    check!().with_iterations(1).for_each(|_| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("e2e_hardening_suite.rs");
        let src = fs::read_to_string(path).expect("read e2e_hardening_suite.rs");
        let t1 = src.matches("fn tier1_").count();
        let t2 = src.matches("fn tier2_").count();
        let t3 = src.matches("fn tier3_").count();
        let t4 = src.matches("fn tier4_").count();
        assert!(t1 >= 60, "Tier 1 count {t1} < 60");
        assert!(t2 >= 60, "Tier 2 count {t2} < 60");
        assert!(t3 >= 12, "Tier 3 count {t3} < 12");
        assert!(t4 >= 6, "Tier 4 count {t4} < 6");
    });
}

// ============================================================================
// TIER 2: BOUNDARY & CORNER CASES (60 TESTS = 5 PER FEATURE F1..F12)
// ============================================================================

#[test]
fn tier2_f01_01_fnv1a_empty_and_extreme_bytes() {
    check!().with_iterations(64).for_each(|_| {
        let mut h_empty = 0x811C_9DC5u32;
        for &b in &[] as &[u8] {
            h_empty = exec_fnv1a_step(h_empty, b);
        }
        let h_zero = exec_fnv1a_step(0x811C_9DC5u32, 0x00);
        let h_max = exec_fnv1a_step(0x811C_9DC5u32, 0xFF);
        assert_eq!(h_empty, 0x811C_9DC5u32);
        assert_ne!(h_zero, h_empty);
        assert_ne!(h_max, h_zero);
    });
}

#[test]
fn tier2_f01_02_fallback_entropy_zero_and_max() {
    check!().with_iterations(16).for_each(|_| {
        assert_ne!(exec_fallback_entropy_nonzero(0), 0);
        assert_eq!(exec_fallback_entropy_nonzero(1), 1);
        assert_eq!(exec_fallback_entropy_nonzero(u32::MAX), u32::MAX);
    });
}

#[test]
fn tier2_f01_03_hardened_recompose_zero_and_max_shards() {
    check!()
        .with_arbitrary::<(u32, u32)>()
        .with_iterations(256)
        .for_each(|&(b, p)| {
            let z = SeedOrchestrator::hardened_recompose(0, 0, 0);
            let m = SeedOrchestrator::hardened_recompose(u32::MAX, u32::MAX, u32::MAX);
            assert_ne!(z, m);
            let kdf_z = SeedOrchestrator::pure_bijective_kdf(z);
            let kdf_m = SeedOrchestrator::pure_bijective_kdf(m);
            assert_ne!(kdf_z, 0);
            assert_ne!(kdf_m, 0);
            // Zero-sum kernel input (h = b ^ p) must remain injective & round-trip cleanly
            let zs = SeedOrchestrator::hardened_recompose(b, b ^ p, p);
            let kdf_zs = SeedOrchestrator::pure_bijective_kdf(zs);
            assert_eq!(SeedOrchestrator::inv_pure_bijective_kdf(kdf_zs), zs);
            let zs_alt = SeedOrchestrator::hardened_recompose(b ^ 1, b ^ p, p);
            assert_ne!(zs, zs_alt);
            assert_ne!(SeedOrchestrator::pure_bijective_kdf(zs_alt), kdf_zs);
            if zs == 0 {
                assert_ne!(kdf_zs, 0);
            }
        });
}

#[test]
fn tier2_f01_04_reconstruct_under_zero_poison_and_max_token() {
    check!().with_iterations(64).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        let base = SeedOrchestrator::reconstruct();
        assert_eq!(SeedOrchestrator::evaluate_dynamic_seed(0, 0), base);
        let extreme = SeedOrchestrator::evaluate_dynamic_seed(u32::MAX, u64::MAX);
        assert_ne!(extreme, 0);
        assert_ne!(extreme, base);
    });
}

#[test]
fn tier2_f01_05_get_dynamic_seed_concurrent_stability() {
    check!().with_iterations(8).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        let expected = get_dynamic_seed();
        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                let mut observed = Vec::with_capacity(8);
                for _ in 0..8 {
                    observed.push(get_dynamic_seed());
                }
                observed
            }));
        }
        for h in handles {
            let obs = h.join().expect("thread join");
            assert!(obs.into_iter().all(|s| s == expected && s != 0));
        }
    });
}

#[test]
fn tier2_f02_01_heartbeat_boundary_seeds() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        for s in [0u32, 1u32, u32::MAX] {
            let tok = pe_integrity::heartbeat_check(s);
            assert_ne!(tok, 0);
            assert_ne!(tok, 0xDEAD_DEAD_DEAD_DEAD);
        }
    });
}

#[test]
fn tier2_f02_02_heartbeat_zero_and_dead_token_recovery() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        for poisoned in [0u64, 0xDEAD_DEAD_DEAD_DEADu64] {
            pe_integrity::INTEGRITY_TOKEN.store(poisoned, Ordering::SeqCst);
            let recovered = pe_integrity::heartbeat_check(0x42);
            assert_ne!(recovered, 0);
            assert_ne!(recovered, 0xDEAD_DEAD_DEAD_DEAD);
        }
    });
}

#[test]
fn tier2_f02_03_heartbeat_concurrent_cas_contention() {
    check!().with_iterations(8).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        let _ = unsafe { pe_integrity::init_shard_table() };
        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();
        for tid in 0..4u32 {
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                let mut tokens = Vec::with_capacity(16);
                for iter in 0..16u32 {
                    tokens.push(pe_integrity::heartbeat_check(
                        tid.wrapping_mul(31).wrapping_add(iter),
                    ));
                }
                tokens
            }));
        }
        let mut all_tokens = Vec::new();
        for h in handles {
            let v = h.join().expect("heartbeat thread join");
            for &t in &v {
                assert_ne!(t, 0);
                assert_ne!(t, 0xDEAD_DEAD_DEAD_DEAD);
            }
            all_tokens.extend(v);
        }
        assert_eq!(all_tokens.len(), 64);
    });
}

#[test]
fn tier2_f02_04_text_bounds_within_module_address_space() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        assert!(unsafe { pe_integrity::init_shard_table() });
        let (rva, size) = pe_integrity::get_text_section_bounds().expect("bounds present");
        assert!(rva > 0 && size > 0);
        assert!((rva as u64).checked_add(size as u64).is_some());
    });
}

#[test]
fn tier2_f02_05_heartbeat_consecutively_non_involutory() {
    check!()
        .with_arbitrary::<u32>()
        .with_iterations(128)
        .for_each(|&seed| {
            let _guard = E2eGlobalStateGuard::acquire();
            let t0 = pe_integrity::INTEGRITY_TOKEN.load(Ordering::SeqCst);
            let t1 = pe_integrity::heartbeat_check(seed);
            let t2 = pe_integrity::heartbeat_check(seed);
            assert_ne!(t1, t0);
            assert_ne!(t2, t1);
            assert_ne!(t2, t0);
        });
}

#[test]
fn tier2_f03_01_kdf_boundary_values_zero_one_max() {
    check!().with_iterations(16).for_each(|_| {
        for v in [
            0u32,
            1u32,
            u32::MAX,
            protector::seed_orchestrator::GOLDEN_RATIO_32,
            0x8000_0000u32,
        ] {
            let enc = SeedOrchestrator::pure_bijective_kdf(v);
            assert_ne!(enc, v);
            assert_eq!(SeedOrchestrator::inv_pure_bijective_kdf(enc), v);
        }
    });
}

#[test]
fn tier2_f03_02_u8_projection_nullspace_00030201() {
    check!()
        .with_arbitrary::<(u32, u8)>()
        .with_iterations(256)
        .for_each(|&(v, delta)| {
            assert_eq!(SeedOrchestrator::xor_fold_u8(0x0003_0201), 0);
            let p_base = SeedOrchestrator::project_u8_hardened(0x0003_0201);
            assert_ne!(p_base, 0);
            let p_alt = SeedOrchestrator::project_u8_hardened(0x0003_0201 ^ 0x0001_0100);
            assert_ne!(p_base, p_alt);

            let pv = SeedOrchestrator::project_u8_hardened(v);
            assert_eq!(pv, SeedOrchestrator::u8_projection(v));
            assert_eq!(pv, SeedOrchestrator::hardened_u8_projection(v));
            let start_bit = (delta as u32) % 32;
            assert!((0..16u32).any(|j| {
                SeedOrchestrator::project_u8_hardened(v ^ (1u32 << ((start_bit + j) % 32))) != pv
            }));
        });
}

#[test]
fn tier2_f03_03_arx_fold_symmetric_and_zero_max_tokens() {
    check!().with_iterations(16).for_each(|_| {
        let z = SeedOrchestrator::arx_fold_token64(0, 0);
        let m = SeedOrchestrator::arx_fold_token64(u64::MAX, u32::MAX);
        let sym1 = SeedOrchestrator::arx_fold_token64(0x1234_5678_1234_5678, 0);
        let sym2 = SeedOrchestrator::arx_fold_token64(0x8765_4321_8765_4321, 0);
        assert_ne!(z, m);
        assert_ne!(sym1, sym2);
    });
}

#[test]
fn tier2_f03_04_evaluate_dynamic_seed_non_cancellation() {
    check!()
        .with_arbitrary::<u64>()
        .with_iterations(256)
        .for_each(|&poison| {
            let _guard = E2eGlobalStateGuard::acquire();
            let base = SeedOrchestrator::reconstruct();
            if poison != 0 {
                let eval = SeedOrchestrator::evaluate_dynamic_seed(0, poison);
                assert_ne!(eval, 0);
                assert_ne!(
                    eval, base,
                    "Non-zero poison token {poison:#x} must diverge dynamic seed from base"
                );
            }
        });
}

#[test]
fn tier2_f03_05_invalidate_cache_and_reseed_zero_token() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        let orig = SeedOrchestrator::reconstruct();
        let r0 = SeedOrchestrator::reseed_with_token(0);
        assert_eq!(r0, orig);
        let r1 = SeedOrchestrator::reseed_with_token(0xDEAD_BEEF_CAFE_BABE);
        assert_ne!(r1, orig);
        SeedOrchestrator::invalidate_cache();
        assert_eq!(SeedOrchestrator::reconstruct(), orig);
    });
}

#[test]
fn tier2_f04_01_get_shard_mask_oob_indices() {
    check!().with_iterations(16).for_each(|_| {
        for idx in [128usize, 129usize, 1024usize, usize::MAX] {
            let m = global_state::get_shard_mask(idx);
            let bounded = exec_bound_shard_index(idx);
            assert_ne!(m, 0);
            assert_eq!(m, global_state::get_shard_mask(bounded));
        }
    });
}

#[test]
fn tier2_f04_02_is_active_shard_oob_indices() {
    check!()
        .with_arbitrary::<u64>()
        .with_iterations(128)
        .for_each(|&pair_map| {
            assert!(!global_state::is_active_shard(128, pair_map));
            assert!(!global_state::is_active_shard(usize::MAX, pair_map));
        });
}

#[test]
fn tier2_f04_03_add_suspicion_when_uninitialized() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        global_state::GLOBAL_STATE_INITIALIZED.store(false, Ordering::SeqCst);
        let mut before = [0u32; 128];
        for (i, slot) in before.iter_mut().enumerate() {
            *slot = global_state::SUSPICION_SHARDS[i].load(Ordering::SeqCst);
        }
        global_state::add_suspicion(DetectionSeverity::Critical);
        for (i, &prev) in before.iter().enumerate() {
            assert_eq!(
                global_state::SUSPICION_SHARDS[i].load(Ordering::SeqCst),
                prev,
                "Shard {i} must not mutate while GLOBAL_STATE_INITIALIZED is false"
            );
        }
    });
}

#[test]
fn tier2_f04_04_poison_encryption_double_trigger_non_involutory() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x2468_ACE0);
        let base_seed = protector::seed_orchestrator::get_base_seed();
        let expected_clean = (base_seed as u64) ^ 0xCAFE_BABE_1337_BEEF;
        let clean_poison = global_state::POISON_SEED.load(Ordering::SeqCst);
        let clean_enc = global_state::get_current_encryption_key();
        let exp1 = exec_poison_latch_step(clean_poison, base_seed, expected_clean);
        global_state::poison_encryption_on_dump_attempt();
        assert_eq!(global_state::POISON_SEED.load(Ordering::SeqCst), exp1);
        let exp2 = exec_poison_latch_step(exp1, base_seed, expected_clean);
        global_state::poison_encryption_on_dump_attempt();
        assert_eq!(global_state::POISON_SEED.load(Ordering::SeqCst), exp2);
        assert_ne!(
            global_state::POISON_SEED.load(Ordering::SeqCst),
            clean_poison,
            "Double poison trigger must not cancel POISON_SEED back to clean"
        );
        assert_ne!(
            global_state::get_current_encryption_key(),
            clean_enc,
            "Double poison trigger must not cancel GLOBAL_ENCRYPTION_KEY back to clean"
        );
    });
}

#[test]
fn tier2_f04_05_honeytrap_threshold_above_500_returns_u32_max() {
    check!().with_iterations(8).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x1111_2222);
        for _ in 0..12 {
            global_state::add_suspicion(DetectionSeverity::Critical);
        }
        assert!(global_state::reconstruct_threat_score() > 500);
        assert_eq!(global_state::get_suspicion_score(), 0xFFFF_FFFF);
    });
}

#[test]
fn tier2_f05_01_vm_empty_and_truncated_bytecode() {
    check!()
        .with_arbitrary::<u8>()
        .with_iterations(64)
        .for_each(|&key| {
            let _guard = E2eGlobalStateGuard::acquire();
            reset_clean_global_state(0x3333_4444);
            assert_eq!(tiny_vm::vm_execute(&[], key, 0), 0);
            let truncated = tiny_vm::encode_bytecode(&[tiny_vm::VmOp::op_load_imm(), 0x12], key);
            assert_eq!(tiny_vm::vm_execute(&truncated, key, 0), 0);
        });
}

#[test]
fn tier2_f05_02_vm_infinite_jump_loop_step_limit() {
    check!().with_iterations(8).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x4444_5555);
        let bc = [tiny_vm::VmOp::op_jump(), 0u8];
        assert_eq!(exec_plain_vm(&bc, 0x33, 0), 0);
    });
}

#[test]
fn tier2_f05_03_vm_stack_underflow_and_overflow() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x5555_6666);
        let underflow = [
            tiny_vm::VmOp::op_pop(),
            tiny_vm::VmOp::op_not(),
            tiny_vm::VmOp::op_dup(),
            tiny_vm::VmOp::op_add(),
            tiny_vm::VmOp::op_exit(),
        ];
        let _ = exec_plain_vm(&underflow, 0x11, 0);

        let mut overflow = Vec::new();
        for i in 0..40u64 {
            push_load_imm(&mut overflow, i + 1);
        }
        overflow.push(tiny_vm::VmOp::op_exit());
        let res = exec_plain_vm(&overflow, 0x22, 0);
        assert_eq!(res, 32);
    });
}

#[test]
fn tier2_f05_04_vm_unaligned_read_mem_u32_u64() {
    check!().with_iterations(1).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x6666_7777);
        #[repr(align(8))]
        struct AlignedBuf([u8; 24]);
        let mut buf = AlignedBuf([0u8; 24]);
        for (i, b) in buf.0.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(0x10);
        }
        let unaligned_ptr = (buf.0.as_ptr() as usize + 1) as u64;
        let expected_u32 = u32::from_le_bytes([buf.0[1], buf.0[2], buf.0[3], buf.0[4]]) as u64;
        let expected_u64 = u64::from_le_bytes([
            buf.0[1], buf.0[2], buf.0[3], buf.0[4], buf.0[5], buf.0[6], buf.0[7], buf.0[8],
        ]);

        match std::env::var("FDEBUG_E2E_UNALIGNED_PROBE").as_deref() {
            Ok("u32") => {
                let mut bc32 = Vec::new();
                push_load_imm(&mut bc32, unaligned_ptr);
                bc32.push(tiny_vm::VmOp::op_read_mem_u32());
                bc32.push(tiny_vm::VmOp::op_exit());
                assert_eq!(exec_plain_vm(&bc32, 0x44, 0), expected_u32);
                return;
            }
            Ok("u64") => {
                let mut bc64 = Vec::new();
                push_load_imm(&mut bc64, unaligned_ptr);
                bc64.push(tiny_vm::VmOp::op_read_mem_u64());
                bc64.push(tiny_vm::VmOp::op_exit());
                assert_eq!(exec_plain_vm(&bc64, 0x44, 0), expected_u64);
                return;
            }
            _ => {}
        }

        // Aligned read_mem_u64 and unaligned read_mem_u8 execute safely in-process
        let aligned_ptr = buf.0.as_ptr() as u64;
        let mut bc_u8 = Vec::new();
        push_load_imm(&mut bc_u8, aligned_ptr + 1);
        bc_u8.push(tiny_vm::VmOp::op_read_mem_u8());
        bc_u8.push(tiny_vm::VmOp::op_exit());
        assert_eq!(exec_plain_vm(&bc_u8, 0x44, 0), buf.0[1] as u64);

        let mut bc_aligned = Vec::new();
        push_load_imm(&mut bc_aligned, aligned_ptr);
        bc_aligned.push(tiny_vm::VmOp::op_read_mem_u64());
        bc_aligned.push(tiny_vm::VmOp::op_exit());
        let expected_aligned_u64 = u64::from_le_bytes([
            buf.0[0], buf.0[1], buf.0[2], buf.0[3], buf.0[4], buf.0[5], buf.0[6], buf.0[7],
        ]);
        assert_eq!(exec_plain_vm(&bc_aligned, 0x44, 0), expected_aligned_u64);

        // Opaque-box child-process self-exec probes for unaligned op_read_mem_u32 & op_read_mem_u64
        let exe = std::env::current_exe().expect("current_exe must resolve");
        for probe_mode in ["u32", "u64"] {
            let output = std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "tier2_f05_04_vm_unaligned_read_mem_u32_u64",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("FDEBUG_E2E_UNALIGNED_PROBE", probe_mode)
                .output()
                .expect("spawn unaligned VM child probe");
            assert!(
                output.status.success(),
                "Unaligned VM {probe_mode} child probe failed (status={:?}): stdout={}, stderr={}",
                output.status.code(),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    });
}

#[test]
fn tier2_f05_05_vm_poisoned_environment_and_short_heartbeat() {
    check!()
        .with_generator(0usize..=15usize)
        .with_iterations(64)
        .for_each(|&len| {
            let _guard = E2eGlobalStateGuard::acquire();
            assert!(exec_is_heartbeat_active(0, len));
            assert!(exec_is_heartbeat_active(len, len));
            assert_eq!(
                tiny_vm::is_anti_trace_heartbeat_active(len, len),
                exec_is_heartbeat_active(len, len)
            );
            global_state::POISON_SEED.store(0xDEAD_BEEF, Ordering::SeqCst);
            let mut bc = Vec::new();
            push_load_imm(&mut bc, 999);
            bc.push(tiny_vm::VmOp::op_exit());
            assert_eq!(exec_plain_vm(&bc, 0x10, 0), 0);
        });
}

#[test]
fn tier2_f05_06_vm_call_ret_mode_l_and_high_score_stability() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x5656_7878);

        // 1. op_call / op_ret subroutine execution (stack-neutral side-effect probe)
        let mut call_flag: u8 = 0;
        let flag_ptr = (&mut call_flag as *mut u8) as u64;
        let mut bc_call = Vec::new();
        push_load_imm(&mut bc_call, 42);
        bc_call.push(tiny_vm::VmOp::op_call());
        let call_patch = bc_call.len();
        bc_call.push(0);
        bc_call.push(tiny_vm::VmOp::op_exit());
        let sub_offset = bc_call.len() as u8;
        bc_call[call_patch] = sub_offset;
        push_load_imm(&mut bc_call, flag_ptr);
        push_load_imm(&mut bc_call, 0x5A);
        bc_call.push(tiny_vm::VmOp::op_write_mem_u8());
        bc_call.push(tiny_vm::VmOp::op_ret());
        assert_eq!(exec_plain_vm(&bc_call, 0x2A, 0), 42);
        assert_eq!(call_flag, 0x5A);

        // 2. Side-effecting Mode H trap must return 0 cleanly without Mode L replay
        let mut mem_byte: u8 = 0;
        let mem_ptr = (&mut mem_byte as *mut u8) as u64;
        let mut bc_trap = Vec::new();
        push_load_imm(&mut bc_trap, mem_ptr);
        push_load_imm(&mut bc_trap, 0xAB);
        bc_trap.push(tiny_vm::VmOp::op_write_mem_u8());
        bc_trap.push(tiny_vm::VmOp::op_in_port());
        bc_trap.push(tiny_vm::VmOp::op_exit());
        assert_eq!(exec_plain_vm(&bc_trap, 0x1E, 0), 0);
        assert_eq!(mem_byte, 0xAB);

        // 3. Semantic stability at suspicion score > 100 (arithmetic/cmp must not invert)
        for _ in 0..4 {
            global_state::add_suspicion(DetectionSeverity::Critical);
        }
        assert!(get_suspicion_score() > 100);
        let mut bc_add = Vec::new();
        push_load_imm(&mut bc_add, 10);
        push_load_imm(&mut bc_add, 20);
        bc_add.push(tiny_vm::VmOp::op_add());
        bc_add.push(tiny_vm::VmOp::op_exit());
        assert_eq!(exec_plain_vm(&bc_add, 0x3C, 0), 30);

        let mut bc_cmp = Vec::new();
        push_load_imm(&mut bc_cmp, 0x1111);
        push_load_imm(&mut bc_cmp, 0x1111);
        bc_cmp.push(tiny_vm::VmOp::op_cmp_eq());
        bc_cmp.push(tiny_vm::VmOp::op_exit());
        assert_eq!(exec_plain_vm(&bc_cmp, 0x3C, 0), 1);
    });
}

#[test]
fn tier2_f06_01_parse_ssn_short_and_hooked_stubs() {
    check!().with_iterations(256).for_each(|bytes: &[u8]| {
        let short_stub = &bytes[..bytes.len().min(7)];
        assert_eq!(anti_dump::parse_ssn_from_stub(short_stub), None);
        if bytes.len() < 8 {
            assert_eq!(anti_dump::parse_ssn_from_stub(bytes), None);
        }
        for hook in [0xE9u8, 0xEBu8, 0xCCu8, 0xC3u8] {
            let hooked = [hook, 0x00, 0x00, 0x00, 0x12, 0x00, 0x00, 0x00];
            assert_eq!(anti_dump::parse_ssn_from_stub(&hooked), None);
        }
    });
}

#[test]
fn tier2_f06_02_parse_ssn_zero_and_oob_values() {
    check!().with_iterations(16).for_each(|_| {
        for bad_ssn in [0u32, 0x1000u32, 0x1001u32, u32::MAX] {
            let mut stub = vec![0x4C, 0x8B, 0xD1, 0xB8];
            stub.extend_from_slice(&bad_ssn.to_le_bytes());
            stub.extend_from_slice(&[0x0F, 0x05, 0xC3]);
            assert_eq!(anti_dump::parse_ssn_from_stub(&stub), None);
        }
    });
}

#[test]
fn tier2_f06_03_register_decoy_region_zero_and_capacity_limit() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        anti_dump::clear_decoy_regions();
        assert!(!anti_dump::register_decoy_region(0, 0x1000));
        assert!(!anti_dump::register_decoy_region(0x1000, 0));
        for i in 0..anti_dump::MAX_DECOY_REGIONS {
            assert!(anti_dump::register_decoy_region((i + 1) * 0x10_000, 0x1000));
        }
        assert!(!anti_dump::register_decoy_region(0x9999_0000, 0x1000));
        anti_dump::clear_decoy_regions();
    });
}

#[test]
fn tier2_f06_04_aligned_protect_bounds_overflow_safe() {
    check!().with_iterations(16).for_each(|_| {
        let (b1, s1) = exec_aligned_protect_bounds(usize::MAX - 10, 0x1000);
        assert_eq!(b1 & 0xFFF, 0);
        assert_eq!(s1 & 0xFFF, 0);
        let (b2, s2) = exec_aligned_protect_bounds(0x1234_5678, 0);
        assert_eq!(b2, 0x1234_5000);
        assert_eq!(s2, 0);
    });
}

#[test]
fn tier2_f06_05_handle_guard_page_null_and_wrong_exception() {
    check!().with_iterations(16).for_each(|_| {
        assert!(!unsafe { anti_dump::handle_guard_page_violation(std::ptr::null_mut()) });
        let mut ep_null_rec = global_state::EXCEPTION_POINTERS {
            ExceptionRecord: std::ptr::null_mut(),
            ContextRecord: std::ptr::null_mut(),
        };
        assert!(!unsafe { anti_dump::handle_guard_page_violation(&mut ep_null_rec) });

        let mut rec = global_state::EXCEPTION_RECORD {
            ExceptionCode: 0xC000_0005,
            ExceptionFlags: 0,
            ExceptionRecord: std::ptr::null_mut(),
            ExceptionAddress: std::ptr::null_mut(),
            NumberParameters: 1,
            ExceptionInformation: [0; 15],
        };
        let mut ep = global_state::EXCEPTION_POINTERS {
            ExceptionRecord: &mut rec,
            ContextRecord: std::ptr::null_mut(),
        };
        assert!(!unsafe { anti_dump::handle_guard_page_violation(&mut ep) });
    });
}

#[test]
fn tier2_f06_06_kuser_time_rollover_and_liveness_safety() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x6606_6606);
        #[repr(align(8))]
        struct KuserTimeBuf([u32; 3]);
        let buf1 = KuserTimeBuf([0xFFFF_FFFF, 0x0000_1234, 0x0000_1234]);
        let t1 = unsafe { anti_dump::read_kuser_time_lock_free(buf1.0.as_ptr() as usize) };
        assert_eq!(t1, 0x0000_1234_FFFF_FFFF);

        let buf2 = KuserTimeBuf([0x0000_0000, 0x7FFF_FFFF, 0x7FFF_FFFF]);
        let t2 = unsafe { anti_dump::read_kuser_time_lock_free(buf2.0.as_ptr() as usize) };
        assert_eq!(t2, 0x7FFF_FFFF_0000_0000);

        let clean_poison = global_state::POISON_SEED.load(Ordering::SeqCst);
        let clean_enc = global_state::get_current_encryption_key();
        let kuser_now = unsafe { anti_dump::read_kuser_time_lock_free(0x7FFE_0014) };
        global_state::LAST_VM_HEARTBEAT
            .store(kuser_now.saturating_add(100_000_000), Ordering::SeqCst);
        unsafe { anti_dump::check_system_liveness_via_kuser() };
        assert_eq!(
            global_state::POISON_SEED.load(Ordering::SeqCst),
            clean_poison
        );
        assert_eq!(global_state::get_current_encryption_key(), clean_enc);
        assert_eq!(global_state::reconstruct_threat_score(), 0);
    });
}

#[test]
fn tier2_f07_01_validate_stack_frames_null_and_unaligned_rsp() {
    check!().with_iterations(16).for_each(|_| {
        let fake_stack = [0x1111u64; 8];
        let limit = fake_stack.as_ptr() as u64;
        let base = limit + 64;
        let bad_cases = [
            global_state::CONTEXT {
                Rip: 0,
                Rsp: limit,
                ..Default::default()
            },
            global_state::CONTEXT {
                Rip: 0x1000,
                Rsp: 0,
                ..Default::default()
            },
            global_state::CONTEXT {
                Rip: 0x1000,
                Rsp: limit | 1,
                ..Default::default()
            },
        ];
        for ctx in &bad_cases {
            assert!(!unsafe {
                enhanced_veh::validate_stack_frames_with_bounds(ctx, 0x1000, limit, base)
            });
        }
    });
}

#[test]
fn tier2_f07_02_validate_stack_frames_inverted_bounds() {
    check!().with_iterations(16).for_each(|_| {
        let mut fake_stack = [0u64; 8];
        fake_stack[0] = 0x0000_0000_1111_1000;
        fake_stack[1] = 0x0000_0000_2222_2000;
        let ptr = fake_stack.as_ptr() as u64;
        let ctx = global_state::CONTEXT {
            Rip: 0x0000_0000_3333_3000,
            Rsp: ptr,
            ..Default::default()
        };
        assert!(
            !unsafe {
                enhanced_veh::validate_stack_frames_with_bounds(&ctx, 0x1000, ptr + 64, ptr)
            },
            "Inverted stack bounds (stack_base <= stack_limit) must be rejected"
        );
        assert!(
            !unsafe { enhanced_veh::validate_stack_frames_with_bounds(&ctx, 0x1000, 0, 0) },
            "Zero stack bounds must be rejected"
        );
    });
}

#[test]
fn tier2_f07_03_validate_stack_frames_out_of_bounds_rsp() {
    check!().with_iterations(16).for_each(|_| {
        let fake_stack = [0x1111u64; 8];
        let limit = fake_stack.as_ptr() as u64;
        let base = limit + 64;
        let ctx_below = global_state::CONTEXT {
            Rip: 0x1000,
            Rsp: limit - 8,
            ..Default::default()
        };
        let ctx_above = global_state::CONTEXT {
            Rip: 0x1000,
            Rsp: base,
            ..Default::default()
        };
        assert!(!unsafe {
            enhanced_veh::validate_stack_frames_with_bounds(&ctx_below, 0x1000, limit, base)
        });
        assert!(!unsafe {
            enhanced_veh::validate_stack_frames_with_bounds(&ctx_above, 0x1000, limit, base)
        });
    });
}

#[test]
fn tier2_f07_04_veh_reentrancy_nested_entry_rejected() {
    check!().with_iterations(32).for_each(|_| {
        let outer = enhanced_veh::VehReentrancyGuard::enter().expect("outer enter");
        let nested = enhanced_veh::VehReentrancyGuard::enter();
        assert!(nested.is_err());
        assert_eq!(enhanced_veh::get_veh_reentrancy_depth(), 1);
        drop(outer);
        assert_eq!(enhanced_veh::get_veh_reentrancy_depth(), 0);
    });
}

#[test]
fn tier2_f07_05_evaluate_veh_phase1_overflow_text_end() {
    check!().with_iterations(32).for_each(|_| {
        let start = u64::MAX - 16;
        let size = 64u64;
        assert_eq!(
            enhanced_veh::evaluate_veh_phase1(u64::MAX - 8, u64::MAX - 8, start, size, 0x8000_0003),
            -1
        );
        assert_eq!(
            enhanced_veh::evaluate_veh_phase1(0x1000, 0x1000, start, size, 0x8000_0003),
            0
        );
    });
}

#[test]
fn tier2_f07_06_handle_debug_exception_dr1_to_dr3_and_zero_vm_key() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        // 1. vm_key == 0 must NOT authorize hardware breakpoints
        reset_clean_global_state(0x7706_0001);
        global_state::GLOBAL_VIRTUAL_MACHINE_KEY.store(0, Ordering::SeqCst);
        let mut rec = global_state::EXCEPTION_RECORD {
            ExceptionCode: 0x8000_0004,
            ExceptionFlags: 0,
            ExceptionRecord: std::ptr::null_mut(),
            ExceptionAddress: std::ptr::null_mut(),
            NumberParameters: 0,
            ExceptionInformation: [0; 15],
        };
        let mut ctx_zero_key = global_state::CONTEXT {
            Dr0: 0xDEAD_BEEF,
            Dr7: 1,
            ..Default::default()
        };
        let mut ep_zero_key = global_state::EXCEPTION_POINTERS {
            ExceptionRecord: &mut rec,
            ContextRecord: &mut ctx_zero_key,
        };
        assert!(unsafe { anti_debug::handle_debug_exception(&mut ep_zero_key) });
        assert_eq!(ctx_zero_key.Dr0, 0);
        assert_eq!(ctx_zero_key.Dr7 & 0xFF, 0);

        // 2. Even with valid Dr0 heartbeat, active Dr1/Dr2/Dr3 must trigger detection and clear all DRx
        for slot in 1..=3 {
            reset_clean_global_state(0x7706_0002);
            let vm_key = global_state::get_current_vm_key() as u64;
            let expected_hb = vm_key.wrapping_mul(0x1337_1337);
            let mut ctx = global_state::CONTEXT {
                Dr0: expected_hb,
                Dr1: if slot == 1 { 0x1000 } else { 0 },
                Dr2: if slot == 2 { 0x2000 } else { 0 },
                Dr3: if slot == 3 { 0x3000 } else { 0 },
                Dr7: 1,
                ..Default::default()
            };
            let mut ep = global_state::EXCEPTION_POINTERS {
                ExceptionRecord: &mut rec,
                ContextRecord: &mut ctx,
            };
            assert!(
                unsafe { anti_debug::handle_debug_exception(&mut ep) },
                "DR{slot} must trigger hardware-breakpoint detection"
            );
            assert_eq!(ctx.Dr0, 0);
            assert_eq!(ctx.Dr1, 0);
            assert_eq!(ctx.Dr2, 0);
            assert_eq!(ctx.Dr3, 0);
            assert_eq!(ctx.Dr7 & 0xFF, 0);
        }
    });
}

#[test]
fn tier2_f08_01_decoy_payload_empty_and_zero_buffer() {
    check!().with_iterations(16).for_each(|_| {
        assert!(!decoy_system::is_decoy_payload_tampered(&[]));
        assert!(!decoy_system::is_decoy_payload_tampered(&[0u8; 16]));
    });
}

#[test]
fn tier2_f08_02_decoy_payload_all_hook_opcodes() {
    check!().with_iterations(16).for_each(|_| {
        for op in [0xC3u8, 0xCCu8, 0xEBu8, 0xE9u8] {
            assert!(decoy_system::is_decoy_payload_tampered(&[op]));
            let mut buf = [0x90u8; 16];
            buf[0] = op;
            assert!(decoy_system::is_decoy_payload_tampered(&buf));
        }
    });
}

#[test]
fn tier2_f08_03_decoy_payload_short_clean_slices() {
    check!().with_iterations(16).for_each(|_| {
        assert!(
            !decoy_system::is_decoy_payload_tampered(&[0x48, 0x83, 0xEC, 0x28]),
            "Clean sub rsp, 0x28 instruction must not be flagged as tampered"
        );
        assert!(
            !decoy_system::is_decoy_payload_tampered(&[0x53, 0x48, 0x89, 0xE5]),
            "Clean push rbx; mov rbp, rsp must not be flagged as tampered"
        );
    });
}

#[test]
fn tier2_f08_04_decoy_expected_hash_zero_reinit() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        decoy_system::EXPECTED_KERNEL_DEBUGGER_HASH.store(0, Ordering::SeqCst);
        decoy_system::init_decoy_system();
        assert_ne!(
            decoy_system::EXPECTED_KERNEL_DEBUGGER_HASH.load(Ordering::SeqCst),
            0
        );
    });
}

#[test]
fn tier2_f08_05_tamper_count_monotone_clean() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        decoy_system::init_decoy_system();
        let c0 = decoy_system::get_tamper_count();
        for _ in 0..4 {
            assert!(!decoy_system::watchdog_check_decoys());
        }
        assert_eq!(decoy_system::get_tamper_count(), c0);
    });
}

#[test]
fn tier2_f09_01_protector_encrypt_decrypt_empty_and_large() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        let protector = ensure_clean_protector(0x7654_3210);
        let empty_ct = protector.encrypt_data(&[]);
        assert!(empty_ct.is_empty());
        assert!(protector.decrypt_data(&empty_ct).is_empty());

        let large: Vec<u8> = (0..256u16).map(|i| (i & 0xFF) as u8).collect();
        let ct = protector.encrypt_data(&large);
        assert_eq!(protector.decrypt_data(&ct), large);
    });
}

#[test]
fn tier2_f09_02_verify_secret_boundary_inputs_and_errors() {
    check!().with_iterations(8).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        let protector = ensure_clean_protector(0x1357_9BDF);
        let secret = b"boundary-test-secret-32-bytes-ok";
        let commitment =
            SecretCommitment::from_secret(secret, *b"t2-f09-salt-0001", *b"t2-f09-ctx--0001", 8);
        assert!(matches!(
            protector.verify_secret(b"", &commitment),
            Err(VerificationError::InvalidCredential)
        ));
        assert!(matches!(
            protector.verify_secret(&[b'A'; 31], &commitment),
            Err(VerificationError::InvalidCredential)
        ));
        assert!(matches!(
            protector.verify_secret(&[b'A'; 33], &commitment),
            Err(VerificationError::InvalidCredential)
        ));
        let mut flipped = *secret;
        flipped[31] ^= 0x01;
        assert!(matches!(
            protector.verify_secret(&flipped, &commitment),
            Err(VerificationError::InvalidCredential)
        ));
        assert!(protector.verify_secret(secret, &commitment).is_ok());
    });
}

#[test]
fn tier2_f09_03_corruptible_empty_and_multibyte_utf8() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0xAAAA_BBBB);
        let clean_tok = expected_clean_token_for_process();
        let empty = Corruptible::corrupt_if_needed(String::new(), clean_tok ^ 0xFF);
        assert!(empty.is_empty());

        for sample in ["🦀", "🦀αβγδ"] {
            let out_corrupt = Corruptible::corrupt_if_needed(sample.to_string(), clean_tok ^ 1);
            assert!(!out_corrupt.is_empty());
            assert_ne!(
                out_corrupt, sample,
                "Corruptible must mutate multibyte UTF-8 string {sample:?}"
            );
        }

        global_state::add_suspicion(DetectionSeverity::High);
        global_state::add_suspicion(DetectionSeverity::High);
        assert!(get_suspicion_score() > 50);
        let ctx_out = SecureResult::new(String::from("🦀")).into_inner_specialized();
        assert!(!ctx_out.is_empty());
        assert_ne!(
            ctx_out, "🦀",
            "ContextualCorruption must mutate single-char 4-byte UTF-8 string"
        );
    });
}

#[test]
fn tier2_f09_04_soft_corruption_u32_max_no_overflow() {
    check!()
        .with_arbitrary::<(u32, bool)>()
        .with_iterations(256)
        .for_each(|&(score, is_main)| {
            let d = exec_soft_corruption_delay_ms(score, is_main);
            assert!(d <= 500);
            if is_main {
                assert!(d <= 50);
            }
            assert_eq!(exec_soft_corruption_delay_ms(49, false), 0);
            assert_eq!(exec_soft_corruption_delay_ms(50, false), 0);
            assert_eq!(exec_soft_corruption_delay_ms(51, false), 1);
            assert!(exec_soft_corruption_delay_ms(u32::MAX, false) <= 500);

            if bolero::current_context().is_some_and(|ctx| ctx.iteration == 0) {
                let _guard = E2eGlobalStateGuard::acquire();
                reset_clean_global_state(0x9999_8888);
                let clean_tok = expected_clean_token_for_process();
                for _ in 0..12 {
                    global_state::add_suspicion(DetectionSeverity::Critical);
                }
                assert_eq!(global_state::get_suspicion_score(), 0xFFFF_FFFF);
                let corrupted = Corruptible::corrupt_if_needed(42u32, clean_tok ^ 1);
                assert_ne!(corrupted, 42);
            }
        });
}

#[test]
fn tier2_f09_05_secure_result_threshold_50_vs_51() {
    check!().with_iterations(8).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x2222_1111);
        // Score = 30 <= 50 -> must remain clean
        global_state::add_suspicion(DetectionSeverity::High);
        assert!(get_suspicion_score() <= 50);
        assert_eq!(SecureResult::new(99u32).into_inner_specialized(), 99);

        // Score = 60 > 50 -> must corrupt
        global_state::add_suspicion(DetectionSeverity::High);
        assert!(get_suspicion_score() > 50);
        assert!(!SecureResult::new(true).into_inner_specialized());
    });
}

#[test]
fn tier2_f10_01_verify_secret_clean_vs_tampered_state_masks() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        let protector = ensure_clean_protector(0x9999_0001);
        let secret = b"tier2-f10-clean-vs-tampered-32ch";
        let commitment =
            SecretCommitment::from_secret(secret, *b"t2-f10-salt-0001", *b"t2-f10-ctx--0001", 8);
        assert!(protector.verify_secret(secret, &commitment).is_ok());

        global_state::GLOBAL_ENCRYPTION_KEY.store(0x99, Ordering::SeqCst);
        assert!(matches!(
            protector.verify_secret(secret, &commitment),
            Err(VerificationError::RuntimeStatePoisoned)
        ));
        global_state::GLOBAL_ENCRYPTION_KEY.store(0x42, Ordering::SeqCst);
    });
}

#[test]
fn tier2_f10_02_handle_debug_exception_breakpoint_int3() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x1010_2020);
        let key_before = global_state::get_current_encryption_key();
        let mut rec = global_state::EXCEPTION_RECORD {
            ExceptionCode: 0x8000_0003,
            ExceptionFlags: 0,
            ExceptionRecord: std::ptr::null_mut(),
            ExceptionAddress: std::ptr::null_mut(),
            NumberParameters: 0,
            ExceptionInformation: [0; 15],
        };
        let mut ctx = global_state::CONTEXT::default();
        let mut ep = global_state::EXCEPTION_POINTERS {
            ExceptionRecord: &mut rec,
            ContextRecord: &mut ctx,
        };
        assert!(unsafe { anti_debug::handle_debug_exception(&mut ep) });
        assert_ne!(global_state::get_current_encryption_key(), key_before);
        assert!(get_suspicion_score() > 0);
    });
}

#[test]
fn tier2_f10_03_handle_debug_exception_single_step_drx_and_tf() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x3030_4040);
        let mut rec = global_state::EXCEPTION_RECORD {
            ExceptionCode: 0x8000_0004,
            ExceptionFlags: 0,
            ExceptionRecord: std::ptr::null_mut(),
            ExceptionAddress: std::ptr::null_mut(),
            NumberParameters: 0,
            ExceptionInformation: [0; 15],
        };
        let mut ctx = global_state::CONTEXT {
            Dr0: 0xDEAD_0001,
            Dr7: 1,
            EFlags: 0x100,
            ..Default::default()
        };
        let mut ep = global_state::EXCEPTION_POINTERS {
            ExceptionRecord: &mut rec,
            ContextRecord: &mut ctx,
        };
        assert!(unsafe { anti_debug::handle_debug_exception(&mut ep) });
        assert_eq!(ctx.Dr0, 0);
        assert_eq!(ctx.Dr7 & 0xFF, 0);
        assert_eq!(ctx.EFlags & 0x100, 0);
        assert_eq!(
            global_state::POISON_SEED.load(Ordering::SeqCst),
            0x0DEA_DC0D_EBAD_C0DE
        );
    });
}

#[test]
fn tier2_f10_04_handle_debug_exception_authorized_heartbeat_passthrough() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x5050_6060);
        let vm_key = global_state::get_current_vm_key() as u64;
        assert_ne!(vm_key, 0);
        let expected_hb = vm_key.wrapping_mul(0x1337_1337);
        let mut rec = global_state::EXCEPTION_RECORD {
            ExceptionCode: 0x8000_0004,
            ExceptionFlags: 0,
            ExceptionRecord: std::ptr::null_mut(),
            ExceptionAddress: std::ptr::null_mut(),
            NumberParameters: 0,
            ExceptionInformation: [0; 15],
        };
        let mut ctx = global_state::CONTEXT {
            Dr0: expected_hb,
            Dr7: 1,
            EFlags: 0,
            ..Default::default()
        };
        let mut ep = global_state::EXCEPTION_POINTERS {
            ExceptionRecord: &mut rec,
            ContextRecord: &mut ctx,
        };
        assert!(!unsafe { anti_debug::handle_debug_exception(&mut ep) });
    });
}

#[test]
fn tier2_f10_05_checkpoint_timing_and_hypervisor_during_warmup_or_clean() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x7070_8080);
        let enc_k = global_state::get_current_encryption_key();
        let mut any_timing = false;
        for _ in 0..5 {
            if anti_debug::checkpoint_timing_anomaly() {
                any_timing = true;
            }
        }
        assert!(!anti_debug::checkpoint_hypervisor_detection());
        if !any_timing {
            assert_eq!(global_state::get_current_encryption_key(), enc_k);
            assert!(get_suspicion_score() <= 30);
        } else {
            assert_ne!(global_state::get_current_encryption_key(), enc_k);
            assert!(get_suspicion_score() > 0);
        }
    });
}

#[test]
fn tier2_f10_06_tls_poison_latch_preserved_across_init_and_dv_seed() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x1010_9999);
        let base_seed = protector::seed_orchestrator::get_base_seed();
        let expected_clean = (base_seed as u64) ^ 0xCAFE_BABE_1337_BEEF;

        // 1. Simulate pre-init TLS poison latch + pre-init suspicion before initialize_veh_protection
        global_state::GLOBAL_STATE_INITIALIZED.store(false, Ordering::SeqCst);
        global_state::POISON_SEED.store(expected_clean ^ 0xDEAD_0001, Ordering::SeqCst);
        global_state::GLOBAL_ENCRYPTION_KEY.store(0xFE, Ordering::SeqCst);
        global_state::GLOBAL_VIRTUAL_MACHINE_KEY.store(0x13, Ordering::SeqCst);
        global_state::add_suspicion(DetectionSeverity::High);
        global_state::initialize_veh_protection();

        assert!(global_state::GLOBAL_STATE_INITIALIZED.load(Ordering::SeqCst));
        assert_ne!(global_state::get_current_encryption_key(), 0x42);
        assert_ne!(global_state::get_current_vm_key(), 0x42);
        assert_ne!(
            global_state::POISON_SEED.load(Ordering::SeqCst),
            expected_clean
        );
        assert_eq!(global_state::PRE_INIT_SUSPICION.load(Ordering::SeqCst), 0);
        assert!(global_state::reconstruct_threat_score() > 0);

        // 2. init_global_detection_vector round-trips anti_debug stream encryption cleanly
        // and tampering GLOBAL_ENCRYPTION_KEY / POISON_SEED diverges decryption
        reset_clean_global_state(0x1111_2222);
        let first_ct = anti_debug::encrypt_data(b"PROBE");
        assert_eq!(anti_debug::decrypt_data(&first_ct), b"PROBE");
        for offset in 1..=8u32 {
            anti_debug::init_global_detection_vector(0x1111_2222u32.wrapping_add(offset));
            let ct = anti_debug::encrypt_data(b"PROBE");
            assert_eq!(anti_debug::decrypt_data(&ct), b"PROBE");
        }
        global_state::GLOBAL_ENCRYPTION_KEY.store(0x99, Ordering::SeqCst);
        assert_ne!(anti_debug::decrypt_data(&first_ct), b"PROBE");
        global_state::GLOBAL_ENCRYPTION_KEY.store(0x42, Ordering::SeqCst);
        global_state::POISON_SEED.store(expected_clean ^ 1, Ordering::SeqCst);
        assert_ne!(anti_debug::decrypt_data(&first_ct), b"PROBE");
    });
}

#[test]
fn tier2_f11_01_docs_valid_utf8_and_no_broken_paths() {
    check!().with_iterations(1).for_each(|_| {
        let docs_dir = workspace_root().join("docs");
        let stale_drive = concat!("D", ":\\");
        for entry in fs::read_dir(&docs_dir).expect("docs dir must exist") {
            let p = entry.expect("dir entry").path();
            if p.extension().and_then(|e| e.to_str()) == Some("md") {
                let text = fs::read_to_string(&p).expect("doc must be valid UTF-8");
                assert!(!text.is_empty());
                assert!(!text.contains(stale_drive), "{p:?} has stale drive path");
            }
        }
    });
}

#[test]
fn tier2_f11_02_verification_suite_tests_no_forbidden_frameworks() {
    check!().with_iterations(1).for_each(|_| {
        let root = workspace_root();
        let vs_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        for manifest in [root.join("Cargo.toml"), vs_dir.join("Cargo.toml")] {
            let txt = fs::read_to_string(&manifest).expect("manifest readable");
            for fw in [
                concat!("prop", "test"),
                concat!("quick", "check"),
                concat!("rs", "test"),
                concat!("criter", "ion"),
                concat!("ka", "ni"),
            ] {
                assert!(!txt.contains(fw), "{manifest:?} contains forbidden {fw}");
            }
        }
        let mut rs_files = Vec::new();
        collect_rs_files(&root.join("src"), &mut rs_files);
        collect_rs_files(&vs_dir.join("src"), &mut rs_files);
        collect_rs_files(&vs_dir.join("tests"), &mut rs_files);
        let forbidden_tokens = [
            concat!("prop", "test!"),
            concat!("use prop", "test"),
            concat!("prop", "test::"),
            concat!("#[quick", "check]"),
            concat!("use quick", "check"),
            concat!("quick", "check::"),
            concat!("#[rs", "test]"),
            concat!("use rs", "test"),
            concat!("criter", "ion_group!"),
            concat!("criter", "ion_main!"),
            concat!("use criter", "ion"),
            concat!("#[ka", "ni::"),
            concat!("ka", "ni::"),
        ];
        for p in rs_files {
            let src = fs::read_to_string(&p).expect("read rs file");
            for fw in forbidden_tokens {
                assert!(
                    !src.contains(fw),
                    "{p:?} uses forbidden framework token {fw}"
                );
            }
        }
    });
}

#[test]
fn tier2_f11_03_src_protector_no_todo_unwrap_hazards_in_public_docs() {
    check!().with_iterations(1).for_each(|_| {
        let root = workspace_root();
        let mut src_files = Vec::new();
        collect_rs_files(&root.join("src"), &mut src_files);
        let todo_macro = concat!("to", "do!(");
        let unimpl_macro = concat!("unimple", "mented!(");
        let todo_word = concat!("TO", "DO");
        let fixme_word = concat!("FIX", "ME");
        let lock_unwrap = concat!(".lock().", "unwrap()");
        let unwrap_call = concat!(".un", "wrap(");
        let panic_macro = concat!("pan", "ic!(");
        let malformed_doc = concat!("///", "!");

        for p in &src_files {
            let content = fs::read_to_string(p).expect("read src rs file");
            assert!(!content.contains(todo_macro), "{p:?} contains todo macro");
            assert!(
                !content.contains(unimpl_macro),
                "{p:?} contains unimplemented macro"
            );
            assert!(!content.contains(todo_word), "{p:?} contains TODO marker");
            assert!(!content.contains(fixme_word), "{p:?} contains FIXME marker");
            assert!(
                !content.contains(lock_unwrap),
                "{p:?} contains poisoned-mutex .lock().unwrap() hazard"
            );
            for (idx, line) in content.lines().enumerate() {
                let trimmed = line.trim_start();
                assert!(
                    !trimmed.starts_with(malformed_doc),
                    "{p:?}:{} has malformed ///! doc comment",
                    idx + 1
                );
                if trimmed.starts_with("///") || trimmed.starts_with("//!") {
                    assert!(
                        !trimmed.contains(unwrap_call)
                            && !trimmed.contains(panic_macro)
                            && !trimmed.contains(todo_macro)
                            && !trimmed.contains(unimpl_macro),
                        "{p:?}:{} doc comment contains panic/unwrap/todo hazard",
                        idx + 1
                    );
                }
            }
        }

        for critical in ["src/lib.rs", "src/protector/mod.rs"] {
            let txt = fs::read_to_string(root.join(critical)).expect("critical src file");
            assert!(!txt.is_empty());
            assert!(
                !txt.contains(unwrap_call),
                "{critical} must not contain .unwrap("
            );
        }

        for doc in [
            "docs/architecture.md",
            "docs/api_reference.md",
            "docs/formal_verification.md",
            "docs/integration_guide.md",
        ] {
            let txt = fs::read_to_string(root.join(doc)).expect("baseline doc");
            assert!(!txt.contains(unwrap_call), "{doc} contains .unwrap(");
            assert!(!txt.contains(todo_word), "{doc} contains TODO");
            assert!(!txt.contains(fixme_word), "{doc} contains FIXME");
        }
    });
}

#[test]
fn tier2_f11_04_verus_keep_ghost_cfg_configured() {
    check!().with_iterations(1).for_each(|_| {
        let vs_toml = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
            .expect("verification_suite/Cargo.toml");
        assert!(vs_toml.contains("unexpected_cfgs"));
        assert!(vs_toml.contains("cfg(verus_keep_ghost)"));
    });
}

#[test]
fn tier2_f11_05_examples_valid_utf8_and_have_main() {
    check!().with_iterations(1).for_each(|_| {
        let ex_dir = workspace_root().join("examples");
        let mut count = 0usize;
        for entry in fs::read_dir(ex_dir).expect("examples dir") {
            let p = entry.expect("entry").path();
            if p.extension().and_then(|e| e.to_str()) == Some("rs") {
                count += 1;
                let s = fs::read_to_string(&p).expect("valid UTF-8 example");
                assert!(s.contains("fn main()"));
            }
        }
        assert!(count >= 4);
    });
}

#[test]
fn tier2_f12_01_e2e_zero_plain_tests_audit() {
    check!().with_iterations(1).for_each(|_| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("e2e_hardening_suite.rs");
        let src = fs::read_to_string(path).expect("read e2e_hardening_suite.rs");
        let lines: Vec<&str> = src.lines().collect();
        for (idx, line) in lines.iter().enumerate() {
            if line.trim() == "#[test]" {
                let slice = lines[idx..lines.len().min(idx + 8)].join(" ");
                assert!(slice.contains("check!()"));
            }
        }
    });
}

#[test]
fn tier2_f12_02_e2e_zero_axiom_markers_audit() {
    check!().with_iterations(1).for_each(|_| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("e2e_hardening_suite.rs");
        let src = fs::read_to_string(path).expect("read e2e_hardening_suite.rs");
        let f1 = concat!("ass", "ume");
        let f2 = concat!("ad", "mit");
        let f3 = concat!("external_", "body");
        assert!(!contains_whole_word(&src, f1));
        assert!(!contains_whole_word(&src, f2));
        assert!(!contains_whole_word(&src, f3));
    });
}

#[test]
fn tier2_f12_03_e2e_no_hardcoded_drive_paths() {
    check!().with_iterations(1).for_each(|_| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("e2e_hardening_suite.rs");
        let src = fs::read_to_string(path).expect("read e2e_hardening_suite.rs");
        let d_bs = concat!("D", ":\\");
        let d_fs = concat!("D", ":/");
        let e_bs = concat!("E", ":\\Documents");
        assert!(!src.contains(d_bs));
        assert!(!src.contains(d_fs));
        assert!(!src.contains(e_bs));
    });
}

#[test]
fn tier2_f12_04_e2e_tier_coverage_minimums() {
    check!().with_iterations(1).for_each(|_| {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("e2e_hardening_suite.rs");
        let src = fs::read_to_string(path).expect("read e2e_hardening_suite.rs");
        for feat in 1..=12 {
            let t1_pat = format!("fn tier1_f{feat:02}_");
            let t2_pat = format!("fn tier2_f{feat:02}_");
            assert!(
                src.matches(&t1_pat).count() >= 5,
                "Missing Tier 1 coverage for F{feat}"
            );
            assert!(
                src.matches(&t2_pat).count() >= 5,
                "Missing Tier 2 coverage for F{feat}"
            );
        }
    });
}

#[test]
fn tier2_f12_05_r2_hardening_doc_contract_probe() {
    check!().with_iterations(1).for_each(|_| {
        let root = workspace_root();
        // Zero new/untracked documentation files allowed: reject standalone audit doc
        let forbidden_audit_doc = root.join("docs").join("defect_audit_and_hardening.md");
        assert!(
            !forbidden_audit_doc.exists(),
            "Zero-new-docs rule forbids creating docs/defect_audit_and_hardening.md"
        );

        let mut all_mds = Vec::new();
        collect_md_files(&root, &root, &mut all_mds);
        all_mds.sort();
        assert_eq!(
            all_mds,
            vec![
                "README.md".to_string(),
                "docs/api_reference.md".to_string(),
                "docs/architecture.md".to_string(),
                "docs/build_guide.md".to_string(),
                "docs/formal_verification.md".to_string(),
                "docs/integration_guide.md".to_string(),
            ],
            "Repository must contain strictly README.md + 5 canonical docs/*.md files and zero .md files elsewhere"
        );

        let fv_doc = root.join("docs").join("formal_verification.md");
        let content = fs::read_to_string(&fv_doc).expect("readable docs/formal_verification.md");
        assert!(
            content.len() >= 10_000,
            "docs/formal_verification.md must contain substantive M1-M3 findings and remediation ledger"
        );
        for heading in [
            "## 6. Consolidated Defect Audit, Remediation Options & Production Hardening",
            "## 7. Milestone M1 Findings & Hardening",
            "## 8. Milestone M2 Findings & Hardening",
            "## 9. Milestone M3 Findings & Hardening",
            "## 10. Additional Legacy Pre-Fix Divergence & Post-Hardening Summary",
        ] {
            assert!(
                content.contains(heading),
                "docs/formal_verification.md missing consolidated section: {heading}"
            );
        }
        let lower = content.to_lowercase();
        assert!(lower.contains("finding") || lower.contains("defect"));
        assert!(lower.contains("remediation") && lower.contains("implemented fix"));
        assert!(lower.contains("bolero") && lower.contains("verus"));
        for marker in [
            "hardware_entropy",
            "pe_integrity",
            "seed_orchestrator",
            "global_state",
            "tiny_vm",
            "anti_dump",
            "enhanced_veh",
            "decoy_system",
            "mod.rs",
            "anti_debug",
            "m3-chal-01",
            "m3-chal-02",
            "m3-chal-03",
        ] {
            assert!(
                lower.contains(marker),
                "docs/formal_verification.md must cover {marker}"
            );
        }

        let readme = fs::read_to_string(root.join("README.md")).expect("readable README.md");
        // README is an introduction and usage guide only; the audit detail lives
        // in docs/formal_verification.md (asserted above via `lower`).
        assert!(readme.contains("## Documentation"));
        assert!(readme.contains("docs/formal_verification.md"));
    });
}

// ============================================================================
// TIER 3: CROSS-FEATURE PAIRWISE COMBINATIONS (12 TESTS)
// ============================================================================

#[test]
fn tier3_p01_f1_f3_hardware_entropy_to_seed_orchestrator() {
    check!()
        .with_arbitrary::<u64>()
        .with_iterations(64)
        .for_each(|&token| {
            let _guard = E2eGlobalStateGuard::acquire();
            let ent = anti_debug::get_cpu_entropy();
            let s1 = get_dynamic_seed();
            let u8_hard = SeedOrchestrator::get_hardened_seed_u8();
            let recomposed = SeedOrchestrator::arx_recompose_shards(s1, ent, 0x1234_5678);
            assert_ne!(s1, 0);
            assert_eq!(u8_hard, SeedOrchestrator::project_u8_hardened(s1));
            let eval = SeedOrchestrator::evaluate_dynamic_seed(0, token | 1);
            assert_ne!(eval, 0);
            assert_ne!(eval, s1);
            assert_ne!(
                recomposed,
                SeedOrchestrator::arx_recompose_shards(s1, ent ^ 1, 0x1234_5678)
            );
        });
}

#[test]
fn tier3_p02_f2_f5_pe_heartbeat_to_tinyvm_execution() {
    check!()
        .with_arbitrary::<(u32, u64, u64)>()
        .with_iterations(64)
        .for_each(|&(hb_seed, x, y)| {
            let _guard = E2eGlobalStateGuard::acquire();
            reset_clean_global_state(0x1111_AAAA);
            let tok = pe_integrity::heartbeat_check(hb_seed);
            assert_ne!(tok, 0);
            let diffused = tiny_vm::diffuse_token(tok);
            assert_ne!(diffused, tiny_vm::diffuse_token(tok ^ (1u64 << 40)));
            let mut bc = Vec::new();
            push_load_imm(&mut bc, x);
            push_load_imm(&mut bc, y);
            bc.push(tiny_vm::VmOp::op_sub());
            bc.push(tiny_vm::VmOp::op_exit());
            let expected = x.wrapping_sub(y);
            assert_eq!(exec_plain_vm(&bc, diffused, tok), expected);
            let tag = 0x1357_9BDF_2468_ACE0u64 ^ (tok & 0xFFFF);
            let mut bc_tag = Vec::new();
            push_load_imm(&mut bc_tag, tag);
            bc_tag.push(tiny_vm::VmOp::op_exit());
            let encoded_tag = tiny_vm::encode_bytecode(&bc_tag, diffused);
            assert_eq!(tiny_vm::vm_execute(&encoded_tag, diffused, tok), tag);
            assert_ne!(tiny_vm::vm_execute(&encoded_tag, diffused ^ 0x55, tok), tag);
        });
}

#[test]
fn tier3_p03_f3_f4_reseed_token_to_global_state_shards() {
    check!()
        .with_arbitrary::<u64>()
        .with_iterations(64)
        .for_each(|&dyn_tok| {
            let _guard = E2eGlobalStateGuard::acquire();
            let _new_seed = SeedOrchestrator::reseed_with_token(dyn_tok | 1);
            global_state::initialize_veh_protection();
            assert_eq!(global_state::reconstruct_threat_score(), 0);
            assert!(global_state::validate_global_integrity());
            SeedOrchestrator::invalidate_cache();
            let _ = SeedOrchestrator::reconstruct();
        });
}

#[test]
fn tier3_p04_f4_f9_suspicion_poisoning_to_protector_corruption() {
    check!().with_iterations(8).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        let protector = ensure_clean_protector(0xCAFE_0001);
        let clean_tok = expected_clean_token_for_process();
        global_state::trigger_silent_poisoning();
        let vault = SecureVault::new(0x1234_5678u64);
        let (_, derived_key) = vault.unlock(&protector, |&v, k| (v, k));
        assert_ne!(derived_key, clean_tok);
        assert!(!protector.is_clean_token(derived_key));
        let corrupted = Corruptible::corrupt_if_needed(777u32, derived_key);
        assert_ne!(corrupted, 777);
    });
}

#[test]
fn tier3_p05_f5_f7_tinyvm_drx_semantics_with_veh_context() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x3333_7777);
        let vm_key = global_state::get_current_vm_key() as u64;
        let expected_hb = vm_key.wrapping_mul(0x1337_1337);
        let mut bc = Vec::new();
        push_load_imm(&mut bc, 0); // Dr7 == 0
        push_load_imm(&mut bc, 0);
        bc.push(tiny_vm::VmOp::op_cmp_eq());
        push_load_imm(&mut bc, expected_hb);
        push_load_imm(&mut bc, expected_hb);
        bc.push(tiny_vm::VmOp::op_cmp_eq());
        bc.push(tiny_vm::VmOp::op_or());
        bc.push(tiny_vm::VmOp::op_exit());
        assert_ne!(exec_plain_vm(&bc, 0x55, 0), 0);
    });
}

#[test]
fn tier3_p06_f6_f4_anti_dump_decoy_regions_and_global_state() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x6666_4444);
        let kuser_now = unsafe { anti_dump::read_kuser_time_lock_free(0x7FFE_0014) };
        global_state::LAST_VM_HEARTBEAT.store(kuser_now, Ordering::SeqCst);
        unsafe { anti_dump::check_system_liveness_via_kuser() };
        assert_eq!(global_state::reconstruct_threat_score(), 0);
        anti_dump::clear_decoy_regions();
        assert!(anti_dump::register_decoy_region(0x4000_0000, 0x1000));
    });
}

#[test]
fn tier3_p07_f7_f6_veh_phase1_and_guard_page_dispatch() {
    use windows::Win32::System::Memory::{
        VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_GUARD, PAGE_READWRITE,
    };
    check!().with_iterations(8).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0x7777_6666);
        assert_eq!(
            enhanced_veh::evaluate_veh_phase1(0x1000, 0x1000, 0x7FF6_0000, 0x1000, 0x8000_0001),
            -1
        );
        anti_dump::clear_decoy_regions();
        let page = unsafe {
            VirtualAlloc(
                None,
                0x1000,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE | PAGE_GUARD,
            )
        };
        assert!(!page.is_null());
        assert!(anti_dump::register_decoy_region(page as usize, 0x1000));
        let fake_stack = [0u64; 32];
        let stack_mid = (&fake_stack[16] as *const u64 as u64) & !0xFu64;
        let mut rec = global_state::EXCEPTION_RECORD {
            ExceptionCode: 0x8000_0001,
            ExceptionFlags: 0,
            ExceptionRecord: std::ptr::null_mut(),
            ExceptionAddress: std::ptr::null_mut(),
            NumberParameters: 2,
            ExceptionInformation: [0; 15],
        };
        rec.ExceptionInformation[1] = page as usize + 8;
        let mut ctx = global_state::CONTEXT {
            Rsp: stack_mid,
            ..Default::default()
        };
        let mut ep = global_state::EXCEPTION_POINTERS {
            ExceptionRecord: &mut rec,
            ContextRecord: &mut ctx,
        };
        let hit = unsafe { anti_dump::handle_guard_page_violation(&mut ep) };
        let veh_res = unsafe { enhanced_veh::poison_thread_context(&mut ctx) };
        anti_dump::clear_decoy_regions();
        assert!(unsafe { VirtualFree(page, 0, MEM_RELEASE) }.is_ok());
        assert!(hit);
        assert_eq!(veh_res, -1);
    });
}

#[test]
fn tier3_p08_f8_f9_decoy_watchdog_and_protector_coupled() {
    check!().with_iterations(8).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        let protector = ensure_clean_protector(0x8888_9999);
        decoy_system::init_decoy_system();
        assert!(!decoy_system::watchdog_check_decoys());
        let val = protector.run_coupled(|_token| 4242u32);
        assert_eq!(val, 4242);
    });
}

#[test]
fn tier3_p09_f9_f10_protector_facade_and_anti_debug_crypto_verify() {
    check!().with_iterations(64).for_each(|bytes: &[u8]| {
        let _guard = E2eGlobalStateGuard::acquire();
        let protector = ensure_clean_protector(0x9999_AAAA);
        let ct1 = protector.encrypt_data(bytes);
        assert_eq!(protector.decrypt_data(&ct1).as_slice(), bytes);
        let ct2 = anti_debug::encrypt_data(bytes);
        assert_eq!(anti_debug::decrypt_data(&ct2).as_slice(), bytes);
        let secret = b"1234567890ABCDEF1234567890ABCDEF";
        let commitment =
            SecretCommitment::from_secret(secret, *b"t3-p09-salt-0001", *b"t3-p09-ctx--0001", 4);
        assert!(protector.verify_secret(secret, &commitment).is_ok());
    });
}

#[test]
fn tier3_p10_f10_f4_debug_exception_to_global_state_escalation() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0xAAAA_4444);
        let mut rec = global_state::EXCEPTION_RECORD {
            ExceptionCode: 0x8000_0003,
            ExceptionFlags: 0,
            ExceptionRecord: std::ptr::null_mut(),
            ExceptionAddress: std::ptr::null_mut(),
            NumberParameters: 0,
            ExceptionInformation: [0; 15],
        };
        let mut ctx = global_state::CONTEXT::default();
        let mut ep = global_state::EXCEPTION_POINTERS {
            ExceptionRecord: &mut rec,
            ContextRecord: &mut ctx,
        };
        assert!(unsafe { anti_debug::handle_debug_exception(&mut ep) });
        let details = global_state::get_detection_details();
        assert!(details.score > 0);
        assert_ne!(global_state::get_combined_score(), 0);
    });
}

#[test]
fn tier3_p11_f11_f12_workspace_manifests_and_r1_compliance() {
    check!().with_iterations(1).for_each(|_| {
        let root = workspace_root();
        let root_toml = fs::read_to_string(root.join("Cargo.toml")).expect("root Cargo.toml");
        let vs_toml =
            fs::read_to_string(root.join("verification_suite/Cargo.toml")).expect("vs Cargo.toml");
        assert!(root_toml.contains("fuckDebug"));
        // The suite must depend on the crate by path and enable the test-only
        // `testing` feature (latch reset hooks); the shipped build never does.
        assert!(vs_toml.contains("fuckDebug = { path = \"..\", features = [\"testing\"] }"));
        assert!(root_toml.contains("testing = []"));
        assert!(vs_toml.contains("bolero ="));
        assert!(vs_toml.contains("verus_builtin ="));
    });
}

#[test]
fn tier3_p12_f1_f2_entropy_and_pe_integrity_bootstrap() {
    check!().with_iterations(16).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        let entropy = anti_debug::get_cpu_entropy();
        assert!(unsafe { pe_integrity::init_shard_table() });
        let text_hash = pe_integrity::get_text_section_hash();
        let token = pe_integrity::heartbeat_check(entropy ^ text_hash);
        assert_ne!(text_hash, 0);
        assert_ne!(token, 0);
        assert_ne!(token, 0xDEAD_DEAD_DEAD_DEAD);
    });
}

// ============================================================================
// TIER 4: REAL-WORLD APPLICATION SCENARIOS & R1-R3 ACCEPTANCE (6 TESTS)
// ============================================================================

#[test]
fn tier4_s01_full_protector_vault_and_coupled_workflow() {
    check!().with_iterations(1).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        let seed = get_dynamic_seed();
        assert_ne!(seed, 0);
        let protector = ensure_clean_protector(seed);
        let clean_poison = global_state::POISON_SEED.load(Ordering::SeqCst);
        let clean_tok = expected_clean_token_for_process();

        let vault = SecureVault::new(0x1337_C0DEu64);
        let (val, vkey) = vault.unlock(&protector, |&v, k| (v, k));
        assert_eq!(val, 0x1337_C0DEu64);
        assert_eq!(vkey, clean_tok);

        let (gval, gkey) = guarded_value!(1337u64, protector);
        assert_eq!(gval, 1337u64);
        assert_eq!(gkey, clean_tok);

        let payload = b"Production-Payload-2026";
        let encrypted = protector.encrypt_data(payload);
        let decrypted = protector.decrypt_data(&encrypted);
        assert_eq!(decrypted.as_slice(), payload);

        let sealed = protector.seal_authenticated(b"s01-aad", payload);
        assert_eq!(
            protector.unseal_authenticated(&sealed).as_deref(),
            Ok(payload.as_slice())
        );

        let coupled = protector.run_coupled(|tok| {
            assert_eq!(tok, clean_tok);
            String::from("CLEAN_REPORT")
        });
        assert_eq!(coupled, "CLEAN_REPORT");

        let sr = SecureResult::new(2026u32);
        assert_eq!(sr.clone().into_inner(), 2026u32);
        assert_eq!(sr.into_inner_specialized(), 2026u32);

        let details = protector.get_detection_details();
        assert_eq!(details.score, 0);
        assert_eq!(
            global_state::POISON_SEED.load(Ordering::SeqCst),
            clean_poison
        );
    });
}

#[test]
fn tier4_s02_stealth_anti_dump_and_kuser_liveness_workflow() {
    use windows::Win32::System::Memory::{
        VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_GUARD, PAGE_READWRITE,
    };
    check!().with_iterations(1).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        assert!(anti_dump::init_anti_dump());
        let t1 = unsafe { anti_dump::read_kuser_time_lock_free(0x7FFE_0014) };
        global_state::LAST_VM_HEARTBEAT.store(t1, Ordering::SeqCst);
        unsafe { anti_dump::check_system_liveness_via_kuser() };

        anti_dump::clear_decoy_regions();
        let page = unsafe {
            VirtualAlloc(
                None,
                0x1000,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE | PAGE_GUARD,
            )
        };
        assert!(!page.is_null());
        assert!(anti_dump::register_decoy_region(page as usize, 0x1000));

        let fake_stack = [0u64; 32];
        let stack_mid = (&fake_stack[16] as *const u64 as u64) & !0xFu64;
        let mut rec = global_state::EXCEPTION_RECORD {
            ExceptionCode: 0x8000_0001,
            ExceptionFlags: 0,
            ExceptionRecord: std::ptr::null_mut(),
            ExceptionAddress: std::ptr::null_mut(),
            NumberParameters: 2,
            ExceptionInformation: [0; 15],
        };
        rec.ExceptionInformation[1] = page as usize + 64;
        let mut ctx = global_state::CONTEXT {
            Rsp: stack_mid,
            Rip: 0x0000_7FF6_0000_1000,
            ..Default::default()
        };
        let mut ep = global_state::EXCEPTION_POINTERS {
            ExceptionRecord: &mut rec,
            ContextRecord: &mut ctx,
        };
        assert!(unsafe { anti_dump::handle_guard_page_violation(&mut ep) });
        assert_eq!(unsafe { enhanced_veh::poison_thread_context(&mut ctx) }, -1);
        anti_dump::clear_decoy_regions();
        assert!(unsafe { VirtualFree(page, 0, MEM_RELEASE) }.is_ok());
    });
}

#[test]
fn tier4_s03_vm_heartbeat_and_reseed_lifecycle() {
    check!().with_iterations(1).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0xABCD_EF01);
        let tok = pe_integrity::heartbeat_check(0x1234);
        assert_ne!(tok, 0);
        let reseeded = SeedOrchestrator::reseed_with_token(tok);
        assert_ne!(reseeded, 0);

        let mut bc = Vec::new();
        push_load_imm(&mut bc, 40);
        push_load_imm(&mut bc, 2);
        bc.push(tiny_vm::VmOp::op_add());
        bc.push(tiny_vm::VmOp::op_dup());
        push_load_imm(&mut bc, 42);
        bc.push(tiny_vm::VmOp::op_cmp_eq());
        bc.push(tiny_vm::VmOp::op_jnz());
        let jump_patch = bc.len();
        bc.push(0);
        push_load_imm(&mut bc, 0);
        bc.push(tiny_vm::VmOp::op_exit());
        let ok_target = bc.len() as u8;
        bc[jump_patch] = ok_target;
        bc.push(tiny_vm::VmOp::op_exit());

        let vm_out = exec_plain_vm(&bc, 0x3C, tok);
        assert_eq!(vm_out, 42);

        {
            let mut sb = tiny_vm::SecureBuffer::<32>::new();
            unsafe {
                std::ptr::write_volatile(sb.as_mut_ptr(), 0x7A);
            }
            assert_eq!(sb[0], 0x7A);
        }

        SeedOrchestrator::invalidate_cache();
        assert_ne!(SeedOrchestrator::reconstruct(), 0);
    });
}

#[test]
fn tier4_s04_threat_escalation_and_silent_corruption_workflow() {
    check!().with_iterations(1).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        reset_clean_global_state(0xFEED_FACE);
        global_state::add_suspicion(DetectionSeverity::Low);
        global_state::add_suspicion(DetectionSeverity::Medium);
        global_state::add_suspicion(DetectionSeverity::High);
        global_state::add_suspicion(DetectionSeverity::Medium);
        let score = global_state::reconstruct_threat_score();
        assert!(score > 50);
        assert!(global_state::validate_global_integrity());

        let combined = global_state::get_combined_score();
        assert_ne!(combined, 0);

        let sr = SecureResult::new(String::from("Secret2026"));
        assert_ne!(sr.clone().into_inner_specialized(), "Secret2026");
        assert_ne!(sr.into_inner(), "Secret2026");

        let corrupted =
            Corruptible::corrupt_if_needed(100u32, expected_clean_token_for_process() ^ 0x55AA);
        assert_ne!(corrupted, 100);
    });
}

#[test]
fn tier4_s05_r1_bolero_verus_only_audit() {
    check!().with_iterations(1).for_each(|_| {
        assert_r1_cross_file_compliance();
    });
}

#[test]
fn tier4_s06_r2_r3_docs_and_examples_contract() {
    check!().with_iterations(1).for_each(|_| {
        let root = workspace_root();
        // R2 under zero-new-docs rule: consolidated findings & remediation live in existing docs only
        assert!(
            !root.join("docs").join("defect_audit_and_hardening.md").exists(),
            "Zero-new-docs rule forbids docs/defect_audit_and_hardening.md"
        );

        let mut all_mds = Vec::new();
        collect_md_files(&root, &root, &mut all_mds);
        all_mds.sort();
        assert_eq!(
            all_mds,
            vec![
                "README.md".to_string(),
                "docs/api_reference.md".to_string(),
                "docs/architecture.md".to_string(),
                "docs/build_guide.md".to_string(),
                "docs/formal_verification.md".to_string(),
                "docs/integration_guide.md".to_string(),
            ],
            "Zero extra .md files allowed in repository (including verification_suite/, src/, examples/)"
        );

        let fv_txt = fs::read_to_string(root.join("docs/formal_verification.md"))
            .expect("read docs/formal_verification.md");
        let fv_lower = fv_txt.to_lowercase();
        assert!(
            fv_lower.contains("finding") && fv_lower.contains("remediation"),
            "docs/formal_verification.md must document consolidated findings & remediation"
        );
        assert!(
            fv_lower.contains("implemented fix"),
            "docs/formal_verification.md must document implemented fixes"
        );
        assert!(
            fv_lower.contains("bolero") && fv_lower.contains("verus"),
            "docs/formal_verification.md must document Bolero & Verus proofs"
        );
        assert!(fv_txt.contains("## 6. Consolidated Defect Audit"));
        for marker in [
            "hardware_entropy",
            "pe_integrity",
            "seed_orchestrator",
            "global_state",
            "tiny_vm",
            "anti_dump",
            "enhanced_veh",
            "decoy_system",
            "mod.rs",
            "anti_debug",
            "m3-chal-01",
            "m3-chal-02",
            "m3-chal-03",
        ] {
            assert!(
                fv_lower.contains(marker),
                "docs/formal_verification.md must cover {marker}"
            );
        }

        let readme_txt = fs::read_to_string(root.join("README.md")).expect("read README.md");
        assert!(!readme_txt.trim().is_empty());
        // README stays an introduction + usage guide; the hardening ledger is
        // documented in docs/formal_verification.md, not duplicated here.
        assert!(readme_txt.contains("## Usage"));
        assert!(readme_txt.contains("docs/formal_verification.md"));
        assert!(readme_txt.contains("SecretCommitment") || readme_txt.contains("VerifiedCapability"));
        assert!(readme_txt.contains("EnvironmentPolicy"));

        // R3: All 5 baseline docs and all 5 examples present and aligned
        for doc in [
            "docs/architecture.md",
            "docs/api_reference.md",
            "docs/build_guide.md",
            "docs/formal_verification.md",
            "docs/integration_guide.md",
        ] {
            let txt = fs::read_to_string(root.join(doc)).expect("baseline doc");
            assert!(!txt.trim().is_empty(), "{doc} empty");
        }
        for doc in [
            "docs/architecture.md",
            "docs/api_reference.md",
            "docs/integration_guide.md",
        ] {
            let txt = fs::read_to_string(root.join(doc)).expect("guidance doc");
            assert!(
                txt.contains("SecretCommitment") && txt.contains("EnvironmentPolicy"),
                "{doc} must document SecretCommitment and EnvironmentPolicy"
            );
        }
        for ex in [
            "examples/basic_protection.rs",
            "examples/custom_vm_op.rs",
            "examples/guarded_logic.rs",
            "examples/stealth_system.rs",
            "examples/crackme.rs",
        ] {
            let txt = fs::read_to_string(root.join(ex)).expect("example present");
            assert!(txt.contains("fn main()"));
            assert!(
                !txt.contains("validate_license"),
                "{ex} must not reference removed validate_license"
            );
            assert!(
                !txt.contains("CANONICAL_CLEAN_TOKEN"),
                "{ex} must not reference removed CANONICAL_CLEAN_TOKEN"
            );
        }
        let crackme_txt =
            fs::read_to_string(root.join("examples/crackme.rs")).expect("crackme.rs present");
        for forbidden_static in [
            "KEY_CHUNK_MASKS",
            "OBFUSCATED_KEY_CHUNKS",
            "FDBG-DEMO-CAPA-9X7M-4K2P-8Q5W-3Z6J",
        ] {
            assert!(
                !crackme_txt.contains(forbidden_static),
                "examples/crackme.rs must not embed static secret/XOR pair {forbidden_static}"
            );
        }
        assert!(crackme_txt.contains("SecretCommitment"));
    });
}

#[test]
fn tier4_s07_r1_non_invertible_commitment_domain_sep_and_text_shards() {
    check!().with_iterations(1).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        let protector = ensure_clean_protector(0x2026_0007);

        let secret = b"FDBG-DEMO-CAPA-9X7M-4K2P-8Q5W-3Z6J";
        let salt = *b"e2e-r1-salt-0001";
        let ctx = *b"e2e-r1-ctx--0001";
        assert_eq!(SecretCommitment::MIN_RECOMMENDED_ITERATIONS, 10_000);

        let verify_k = verification::derive_domain_key(&salt, b"fdebug:verify:v1", secret, 16);
        let seal_k = verification::derive_domain_key(&salt, b"fdebug:seal:v1\0\0", secret, 16);
        assert_ne!(verify_k, seal_k);
        assert_ne!(
            verification::derive_domain_key(&salt, b"fdebug:verify:v1", secret, 1),
            verify_k
        );

        let commitment = SecretCommitment::from_secret(secret, salt, ctx, 32);
        let sealed = seal_with_secret(
            secret,
            &commitment,
            *b"e2e-r1-nonce-001",
            b"e2e-r1-aad",
            b"non-invertible-capability-banner",
        );
        let static_view = StaticSealedPayload {
            nonce: &sealed.nonce,
            aad: &sealed.aad,
            ciphertext: &sealed.ciphertext,
            tag: &sealed.tag,
        };

        let cap = protector
            .verify_secret(secret, &commitment)
            .expect("valid commitment must yield VerifiedCapability");
        assert_eq!(cap.context_tag(), ctx);
        assert_ne!(cap.integrity_binding(), 0);
        assert_eq!(
            cap.unseal_static(&static_view).as_deref(),
            Ok(b"non-invertible-capability-banner".as_slice())
        );
        assert_ne!(cap.derive_subkey(b"sub1"), cap.derive_subkey(b"sub2"));

        // .text shard coverage
        assert!(pe_integrity::verify_all_shards_integrity().is_some());
        assert!(pe_integrity::verify_code_range_integrity(0x1000, 32).is_none());

        // Tampering POISON_SEED or wrong credential fails verification
        assert!(matches!(
            protector.verify_secret(b"wrong-candidate", &commitment),
            Err(VerificationError::InvalidCredential)
        ));
        global_state::POISON_SEED.store(0x8000_0000_1234_5678, Ordering::SeqCst);
        assert!(matches!(
            protector.verify_secret(secret, &commitment),
            Err(VerificationError::RuntimeStatePoisoned)
        ));
    });
}

#[test]
fn tier4_s08_r2_opt_in_ci_vm_env_isolation_and_error_precedence() {
    check!().with_iterations(1).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        struct EnvReset([(&'static str, Option<String>); 3]);
        impl Drop for EnvReset {
            fn drop(&mut self) {
                for (k, prev) in &self.0 {
                    match prev {
                        Some(v) => std::env::set_var(k, v),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }
        let _env = EnvReset([
            ("CI", std::env::var("CI").ok()),
            ("GITHUB_ACTIONS", std::env::var("GITHUB_ACTIONS").ok()),
            ("TF_BUILD", std::env::var("TF_BUILD").ok()),
        ]);
        std::env::set_var("CI", "true");
        std::env::set_var("GITHUB_ACTIONS", "true");
        std::env::set_var("TF_BUILD", "1");

        let protector = ensure_clean_protector(0x2026_0008);
        assert_eq!(protector.policy(), EnvironmentPolicy::default());
        assert!(is_ci_environment());
        assert_eq!(
            protector.assess_environment(),
            EnvironmentAssessment::default()
        );

        let secret = b"FDBG-DEMO-CAPA-9X7M-4K2P-8Q5W-3Z6J";
        let commitment =
            SecretCommitment::from_secret(secret, *b"e2e-r2-salt-0001", *b"e2e-r2-ctx--0001", 8);
        assert!(protector
            .verify_secret_with_env_gate(secret, &commitment)
            .is_ok());
        assert_eq!(get_suspicion_score(), 0);

        let advisory = assess_environment(EnvironmentPolicy::advisory());
        assert!(advisory.is_ci);
        assert_eq!(get_suspicion_score(), 0);

        let strict = Protector::new_with_policy(0x2026_0008, EnvironmentPolicy::strict_opt_in());
        reset_clean_global_state(0x2026_0008);
        assert!(matches!(
            strict.verify_secret_with_env_gate(b"wrong-key", &commitment),
            Err(VerificationError::EnvironmentBlocked)
        ));
        assert!(matches!(
            strict.verify_secret(b"wrong-key", &commitment),
            Err(VerificationError::InvalidCredential)
        ));
    });
}

#[test]
fn tier4_s09_r1_release_diagnostic_default_and_decoy_hash_hiding() {
    check!().with_iterations(1).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        let root = workspace_root();
        let gs_src =
            fs::read_to_string(root.join("src/protector/global_state.rs")).expect("global_state");
        assert!(gs_src.contains("AtomicBool::new(cfg!(debug_assertions))"));

        let decoy_src =
            fs::read_to_string(root.join("src/protector/decoy_system.rs")).expect("decoy_system");
        assert!(decoy_src.contains("const_fnv1a_bytes"));
        assert!(decoy_src.contains("detect_decoy_tampering_by_hash"));
        assert!(!decoy_src.contains("#[no_mangle]"));

        decoy_system::init_decoy_system();
        decoy_system::detect_decoy_tampering_by_hash(decoy_system::const_fnv1a_bytes(
            b"check_kernel_debugger",
        ));
        assert!(!decoy_system::is_decoy_tampered());
    });
}

#[test]
fn tier4_s10_r1_full_text_shard_coverage_covers_verification_core() {
    check!().with_iterations(1).for_each(|_| {
        let _guard = E2eGlobalStateGuard::acquire();
        unsafe {
            assert!(
                pe_integrity::init_shard_table(),
                "pe_integrity::init_shard_table() must succeed"
            );
        }

        let (text_start, text_end) =
            pe_integrity::get_text_va_bounds().expect(".text VA bounds must resolve");
        assert!(text_end > text_start);

        fn resolve_ilt_stub(addr: usize) -> usize {
            let mut cur = addr;
            for _ in 0..2 {
                let opcode = unsafe { *(cur as *const u8) };
                if opcode == 0xE9 {
                    let rel = unsafe { std::ptr::read_unaligned((cur + 1) as *const i32) };
                    cur = ((cur as isize) + 5 + (rel as isize)) as usize;
                } else {
                    break;
                }
            }
            cur
        }

        let targets = [
            (
                "Protector::verify_secret",
                resolve_ilt_stub(Protector::verify_secret as *const () as usize),
            ),
            (
                "pe_integrity::verify_all_shards_integrity",
                resolve_ilt_stub(pe_integrity::verify_all_shards_integrity as *const () as usize),
            ),
            (
                "verification::sha256",
                resolve_ilt_stub(verification::sha256 as *const () as usize),
            ),
            (
                "anti_debug::checkpoint_integrity_self_hash",
                resolve_ilt_stub(anti_debug::checkpoint_integrity_self_hash as *const () as usize),
            ),
        ];

        for (name, addr) in targets {
            assert!(
                addr >= text_start && addr < text_end,
                "{name} (0x{addr:X}) must lie inside full .text bounds [0x{text_start:X}, 0x{text_end:X})"
            );
            let check_len = 64usize.min(text_end - addr);
            assert!(
                pe_integrity::verify_code_range_integrity(addr, check_len).is_some(),
                "verify_code_range_integrity failed for {name} at 0x{addr:X}"
            );
        }
    });
}

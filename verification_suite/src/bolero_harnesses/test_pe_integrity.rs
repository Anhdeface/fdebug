//! Bolero Property-Based Testing Harness: PE Integrity & Section Sharding
//! Target Module: test_pe_integrity.rs
//! Covers: Features 22, 23 (1KB Sharding Algebra, PE Header Bounds, Heartbeat CAS & Token Evolution)

use arbitrary::Arbitrary;
use bolero::check;
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Barrier, Mutex};

use crate::protector::global_state::{
    self, DIAGNOSTIC_MODE, GLOBAL_ENCRYPTION_KEY, GLOBAL_INTEGRITY_HASH, GLOBAL_LAST_DECAY_TIME,
    GLOBAL_SIPHASH_V0, GLOBAL_SIPHASH_V1, GLOBAL_SIPHASH_V2, GLOBAL_SIPHASH_V3,
    GLOBAL_STATE_INITIALIZED, GLOBAL_VIRTUAL_MACHINE_KEY, LAST_VM_HEARTBEAT,
    PENDING_VEH_SUSPICION, POISON_SEED, PRE_INIT_SUSPICION, SUSPICION_SHARDS,
    TRIGGERED_CHECKPOINTS,
};
use crate::shims::pe_integrity_shim::{
    adjust_text_bounds_with_anchor, evolve_token_match, evolve_token_mismatch,
    get_shard_reference_hash, get_text_section_bounds, heartbeat_check, validate_pe_header_offsets,
    INTEGRITY_TOKEN,
};
use crate::verus_proofs::pe_integrity_math::{
    exec_anchor_adjusted_bounds, exec_evolve_match, exec_evolve_mismatch,
    exec_inv_evolve_mismatch_core, exec_inv_splitmix64_core, exec_pe_headers_valid,
    exec_splitmix64_core,
};

static PE_GUARD_MUTEX: &'static std::sync::Mutex<()> = crate::bolero_harnesses::isolation::SUITE_STATE_MUTEX_REF;

/// Unified RAII Guard preserving and restoring INTEGRITY_TOKEN, POISON_SEED, and LAST_VM_HEARTBEAT.
struct PeIntegrityStateGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
    token: u64,
    poison_seed: u64,
    last_vm_heartbeat: u64,
    shards: [u32; 128],
    checkpoints: [u32; 8],
    siphash_v0: u64,
    siphash_v1: u64,
    siphash_v2: u64,
    siphash_v3: u64,
    last_decay: u64,
    pre_init: u32,
    pending_veh: u32,
    initialized: bool,
    diagnostic_mode: bool,
    integrity_hash: u64,
    enc_key: u8,
    vm_key: u8,
    trip_latched: bool,
}

impl PeIntegrityStateGuard {
    fn acquire() -> Self {
        let lock = PE_GUARD_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let token = INTEGRITY_TOKEN.load(Ordering::SeqCst);
        let poison_seed = POISON_SEED.load(Ordering::SeqCst);
        let last_vm_heartbeat = LAST_VM_HEARTBEAT.load(Ordering::SeqCst);
        Self {
            _lock: lock,
            token,
            poison_seed,
            last_vm_heartbeat,
            shards: core::array::from_fn(|i| SUSPICION_SHARDS[i].load(Ordering::SeqCst)),
            checkpoints: core::array::from_fn(|i| TRIGGERED_CHECKPOINTS[i].load(Ordering::SeqCst)),
            siphash_v0: GLOBAL_SIPHASH_V0.load(Ordering::SeqCst),
            siphash_v1: GLOBAL_SIPHASH_V1.load(Ordering::SeqCst),
            siphash_v2: GLOBAL_SIPHASH_V2.load(Ordering::SeqCst),
            siphash_v3: GLOBAL_SIPHASH_V3.load(Ordering::SeqCst),
            last_decay: GLOBAL_LAST_DECAY_TIME.load(Ordering::SeqCst),
            pre_init: PRE_INIT_SUSPICION.load(Ordering::SeqCst),
            pending_veh: PENDING_VEH_SUSPICION.load(Ordering::SeqCst),
            initialized: GLOBAL_STATE_INITIALIZED.load(Ordering::SeqCst),
            diagnostic_mode: DIAGNOSTIC_MODE.load(Ordering::SeqCst),
            integrity_hash: GLOBAL_INTEGRITY_HASH.load(Ordering::SeqCst),
            enc_key: GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst),
            vm_key: GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst),
            trip_latched: global_state::is_poison_latched(),
        }
    }
}

impl Drop for PeIntegrityStateGuard {
    fn drop(&mut self) {
        INTEGRITY_TOKEN.store(self.token, Ordering::SeqCst);
        POISON_SEED.store(self.poison_seed, Ordering::SeqCst);
        LAST_VM_HEARTBEAT.store(self.last_vm_heartbeat, Ordering::SeqCst);
        for (i, &val) in self.shards.iter().enumerate() {
            SUSPICION_SHARDS[i].store(val, Ordering::SeqCst);
        }
        for (i, &val) in self.checkpoints.iter().enumerate() {
            TRIGGERED_CHECKPOINTS[i].store(val, Ordering::SeqCst);
        }
        GLOBAL_SIPHASH_V0.store(self.siphash_v0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V1.store(self.siphash_v1, Ordering::SeqCst);
        GLOBAL_SIPHASH_V2.store(self.siphash_v2, Ordering::SeqCst);
        GLOBAL_SIPHASH_V3.store(self.siphash_v3, Ordering::SeqCst);
        GLOBAL_LAST_DECAY_TIME.store(self.last_decay, Ordering::SeqCst);
        PRE_INIT_SUSPICION.store(self.pre_init, Ordering::SeqCst);
        PENDING_VEH_SUSPICION.store(self.pending_veh, Ordering::SeqCst);
        GLOBAL_STATE_INITIALIZED.store(self.initialized, Ordering::SeqCst);
        DIAGNOSTIC_MODE.store(self.diagnostic_mode, Ordering::SeqCst);
        GLOBAL_INTEGRITY_HASH.store(self.integrity_hash, Ordering::SeqCst);
        GLOBAL_ENCRYPTION_KEY.store(self.enc_key, Ordering::SeqCst);
        GLOBAL_VIRTUAL_MACHINE_KEY.store(self.vm_key, Ordering::SeqCst);
        global_state::set_trip_latch_for_tests(self.trip_latched);
    }
}

#[cfg(target_os = "windows")]
const PAGE_EXECUTE_READWRITE: u32 = 0x40;

#[cfg(target_os = "windows")]
#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(lpModuleName: *const u16) -> *mut u8;
    fn VirtualProtect(
        lpAddress: *mut std::ffi::c_void,
        dwSize: usize,
        flNewProtect: u32,
        lpflOldProtect: *mut u32,
    ) -> i32;
}

/// RAII Guard restoring tampered `.text` byte and original page protection on drop.
/// Always declare AFTER `PeIntegrityStateGuard` so memory is restored before mutex release.
#[cfg(target_os = "windows")]
struct MemoryTamperGuard {
    ptr: *mut u8,
    original_byte: u8,
    old_protect: u32,
}

#[cfg(target_os = "windows")]
impl Drop for MemoryTamperGuard {
    fn drop(&mut self) {
        unsafe {
            std::ptr::write_volatile(self.ptr, self.original_byte);
            let mut dummy = 0u32;
            let _ = VirtualProtect(
                self.ptr as *mut std::ffi::c_void,
                1,
                self.old_protect,
                &mut dummy,
            );
        }
    }
}

#[derive(Arbitrary, Debug, Clone)]
pub struct SectionShardingInput {
    pub text_size: u32,
    pub seed: u32,
}

/// Locate a byte offset **inside shard 0** of the live `.text` section that is
/// safe to tamper with.
///
/// `heartbeat_check(0)` re-hashes only shard 0 (the first `SHARD_SIZE` bytes of
/// `.text`), so a live tamper must land there. Targeting `text_rva + 0` is *not*
/// safe: the first byte of the section belongs to whichever function the linker
/// happened to place first, so flipping it corrupts live code and the process
/// dies with `STATUS_ACCESS_VIOLATION` (0xC0000005) before any assertion runs.
/// That is exactly what happened when the string-obfuscation work shifted the
/// code layout - the test passed only by accident of the previous layout.
///
/// This helper scans shard 0 for a compiler-emitted inter-function alignment
/// fill run (`INT3` = 0xCC, then NUL) which by construction is never part of an
/// instruction stream, and returns an offset in the middle of it.
#[cfg(target_os = "windows")]
unsafe fn find_safe_tamper_offset(text_ptr: *const u8, shard_len: usize) -> Option<usize> {
    const MIN_FILL_RUN: usize = 8;
    if shard_len < MIN_FILL_RUN {
        return None;
    }
    let slice = std::slice::from_raw_parts(text_ptr, shard_len);

    // Prefer INT3 padding: the compiler emits it purely as alignment filler
    // between functions, so it can never be reached by the instruction pointer.
    for fill in [0xCCu8, 0x00u8] {
        let mut run_start = 0usize;
        let mut run_len = 0usize;
        for (i, &b) in slice.iter().enumerate() {
            if b == fill {
                if run_len == 0 {
                    run_start = i;
                }
                run_len += 1;
                if run_len >= MIN_FILL_RUN {
                    return Some(run_start + run_len / 2);
                }
            } else {
                run_len = 0;
            }
        }
    }
    None
}

/// Feature 22: Bolero PE Integrity 1KB Section Sharding Bounds Algebra
/// Invariants:
/// 1. Bounds safety: 0 < chunk_size <= 1024, offset + chunk_size <= text_size.
/// 2. Partition completeness: Sum of all chunk sizes across all shards exactly equals text_size.
/// 3. Disjointness: Contiguous non-overlapping partitioning of .text section.
/// 4. Boundary alignment: Last chunk handles non-multiple remainder cleanly.
#[test]
fn prop_section_sharding_bounds_algebra() {
    check!()
        .with_arbitrary::<SectionShardingInput>()
        .for_each(|input| {
            if input.text_size == 0 || input.text_size > 100_000_000 {
                return;
            }

            const SHARD_SIZE: usize = 1024;
            let text_size = input.text_size as usize;
            let num_shards = text_size.div_ceil(SHARD_SIZE);
            assert!(num_shards >= 1, "Number of shards must be at least 1");

            let shard_idx = (input.seed as usize) % num_shards;
            let offset = shard_idx * SHARD_SIZE;
            let remaining = text_size.saturating_sub(offset);
            let chunk_size = std::cmp::min(remaining, SHARD_SIZE);

            // Invariant 1: Bounds safety
            assert!(offset < text_size, "Shard offset exceeded text size");
            assert!(chunk_size > 0, "Chunk size must be non-zero");
            assert!(chunk_size <= SHARD_SIZE, "Chunk size exceeded 1024 bytes");
            assert!(
                offset + chunk_size <= text_size,
                "Shard window exceeded text section boundary"
            );

            // Invariant 2: Disjointness and completeness of section partition
            let sum_chunks: usize = (0..num_shards)
                .map(|i| {
                    let off = i * SHARD_SIZE;
                    let rem = text_size.saturating_sub(off);
                    std::cmp::min(rem, SHARD_SIZE)
                })
                .sum();
            assert_eq!(
                sum_chunks, text_size,
                "Partition completeness violated: sum of shards != text_size"
            );

            // Invariant 3: Last shard boundary bound
            let last_chunk = text_size.saturating_sub((num_shards - 1) * SHARD_SIZE);
            assert!(last_chunk > 0 && last_chunk <= SHARD_SIZE);
            let expected_last = if text_size.is_multiple_of(SHARD_SIZE) {
                SHARD_SIZE
            } else {
                text_size % SHARD_SIZE
            };
            assert_eq!(
                last_chunk, expected_last,
                "Last shard size calculation diverged"
            );
        });
}

/// Feature 23: Bolero PE Integrity Heartbeat Check & Dynamic Evolution
/// Invariants:
/// 1. Dynamic heartbeat_check returns non-zero token on clean execution.
/// 2. Heartbeat does not return the instant poison error code 0xDEAD_DEAD_DEAD_DEAD.
/// 3. Deterministic evolution from identical state and seed, matching `evolve_token_match`.
#[test]
fn prop_token_evolution_deterministic_on_clean_state() {
    check!().with_arbitrary::<u32>().for_each(|seed| {
        let _guard = PeIntegrityStateGuard::acquire();

        let initial_token = 0xCAFE_BABE_1337_C0DEu64;
        INTEGRITY_TOKEN.store(initial_token, Ordering::SeqCst);

        let token1 = heartbeat_check(*seed);
        assert_ne!(token1, 0, "Heartbeat check must never produce a zero token");
        assert_ne!(
            token1, 0xDEAD_DEAD_DEAD_DEAD,
            "Heartbeat check returned instant poison failure"
        );

        if let Some(ref_hash) = get_shard_reference_hash(*seed) {
            assert_eq!(
                token1,
                evolve_token_match(initial_token, ref_hash),
                "Live heartbeat_check diverged from evolve_token_match"
            );
        }

        // Invariant: Determinism from identical state
        INTEGRITY_TOKEN.store(initial_token, Ordering::SeqCst);
        let token2 = heartbeat_check(*seed);
        assert_eq!(
            token1, token2,
            "Token evolution non-deterministic for identical initial state and seed"
        );
    });
}

/// Feature 23: Production SplitMix64/ARX Simulated Tamper Token Poisoning Cascade
/// Cross-checks live `evolve_token_match`/`evolve_token_mismatch` against Verus `exec_*` models:
/// 1. Differential Non-Cancellation Theorem: For any delta != 0, clean(T, h ^ delta) != clean(T, h).
/// 2. Poison trajectory divergence: clean(T, h) != corrupted(T).
/// 3. Non-Involution Theorem: g(g(T)) != T prevents reset attacks.
#[test]
fn prop_simulated_tamper_token_poisoning_cascade() {
    check!().with_arbitrary::<(u64, u32, u32)>().for_each(
        |(old_token, golden_hash, hash_perturbation)| {
            if *hash_perturbation == 0 {
                return;
            }

            let corrupted_hash = *golden_hash ^ *hash_perturbation;

            let clean_token = evolve_token_match(*old_token, *golden_hash);
            let tampered_clean_token = evolve_token_match(*old_token, corrupted_hash);
            let poisoned_token = evolve_token_mismatch(*old_token);

            assert_eq!(
                clean_token,
                exec_evolve_match(*old_token, *golden_hash),
                "Live evolve_token_match diverged from Verus exec_evolve_match"
            );
            assert_eq!(
                poisoned_token,
                exec_evolve_mismatch(*old_token),
                "Live evolve_token_mismatch diverged from Verus exec_evolve_mismatch"
            );

            // Invariant 1: Differential Non-Cancellation Theorem
            assert_ne!(
                clean_token, tampered_clean_token,
                "Tampered hash produced collision with clean trajectory (differential cancellation)"
            );

            // Invariant 2: Poison branch trajectory divergence
            assert_ne!(
                clean_token, poisoned_token,
                "Poisoned token collided with clean token trajectory"
            );

            // Invariant 3: Non-Involution Theorem
            let double_poisoned = evolve_token_mismatch(poisoned_token);
            assert_ne!(
                double_poisoned, *old_token,
                "Trap evolution is an involution (g(g(T)) == T), allowing reset attacks"
            );
        },
    );
}

/// Feature 23: Production SplitMix64 & Mismatch Core Bijectivity Verification
/// Invariant: Both `exec_splitmix64_core` and `exec_evolve_mismatch_core` are exact bijections over Z_{2^64}.
#[test]
fn prop_token_evolution_single_step_invertibility() {
    check!()
        .with_arbitrary::<(u64, u32)>()
        .for_each(|(token, hash)| {
            let evolved = exec_splitmix64_core(*token, *hash);
            let recovered = exec_inv_splitmix64_core(evolved, *hash);
            assert_eq!(
                recovered, *token,
                "SplitMix64/ARX step inversion failed for token {:#X}, hash {:#X}",
                token, hash
            );

            let dual_inverted = exec_inv_splitmix64_core(*token, *hash);
            let dual_recovered = exec_splitmix64_core(dual_inverted, *hash);
            assert_eq!(
                dual_recovered, *token,
                "Dual SplitMix64 inverse verification failed"
            );

            let mis_evolved =
                crate::verus_proofs::pe_integrity_math::exec_evolve_mismatch_core(*token);
            let mis_recovered = exec_inv_evolve_mismatch_core(mis_evolved);
            assert_eq!(
                mis_recovered, *token,
                "Mismatch core inversion failed for token {:#X}",
                token
            );
        });
}

/// Feature F2: Live `heartbeat_check` Mismatch Branch, Non-Involution & Single Poison Increment
#[cfg(target_os = "windows")]
#[test]
fn prop_live_heartbeat_mismatch_branch_non_involution_and_poison() {
    let _state_guard = PeIntegrityStateGuard::acquire();
    let _ = heartbeat_check(0);

    let (text_rva, text_size) =
        get_text_section_bounds().expect("PE .text bounds must be initialized");
    let base = unsafe { GetModuleHandleW(std::ptr::null()) };
    assert!(!base.is_null(), "GetModuleHandleW returned null");
    let text_ptr = unsafe { base.add(text_rva as usize) };

    // Tamper inside a shard that `heartbeat_check(shard_idx)` re-hashes, but
    // ONLY in compiler alignment filler, never in live instruction bytes - see
    // `find_safe_tamper_offset`.
    //
    // Which shard contains an INT3/zero fill run depends on code layout, and
    // layout legitimately shifts whenever a module is added. Pinning shard 0
    // made this test a layout canary rather than a proof of the mismatch
    // branch, so search for the first shard that actually has filler and drive
    // `heartbeat_check` with that shard's index instead.
    const SHARD_SIZE: usize = 1024;
    let num_shards = (text_size as usize).div_ceil(SHARD_SIZE);
    let (shard_idx, safe_off) = (0..num_shards)
        .find_map(|i| {
            let offset = i * SHARD_SIZE;
            let shard_len = std::cmp::min(SHARD_SIZE, text_size as usize - offset);
            // SAFETY: the shard lies inside `.text`, which is mapped readable.
            let found = unsafe { find_safe_tamper_offset(text_ptr.add(offset), shard_len) };
            found.map(|off| (i, offset + off))
        })
        .expect(".text must contain at least one alignment fill run to tamper with");
    let shard_seed = shard_idx as u32;
    let target_ptr = unsafe { text_ptr.add(safe_off) };
    let mut old_protect = 0u32;
    let ok = unsafe {
        VirtualProtect(
            target_ptr as *mut std::ffi::c_void,
            1,
            PAGE_EXECUTE_READWRITE,
            &mut old_protect,
        )
    };
    assert_ne!(ok, 0, "VirtualProtect failed");

    let original_byte = unsafe { std::ptr::read_volatile(target_ptr) };
    unsafe {
        std::ptr::write_volatile(target_ptr, original_byte ^ 0x5A);
    }
    let _mem_guard = MemoryTamperGuard {
        ptr: target_ptr,
        original_byte,
        old_protect,
    };

    check!()
        .with_arbitrary::<u64>()
        .with_iterations(64)
        .for_each(|init_tok| {
            INTEGRITY_TOKEN.store(*init_tok, Ordering::SeqCst);
            let poison_before = POISON_SEED.load(Ordering::SeqCst);
            let hb_before = LAST_VM_HEARTBEAT.load(Ordering::SeqCst);

            let tok1 = heartbeat_check(shard_seed);
            let tok2 = heartbeat_check(shard_seed);

            assert_eq!(
                tok1,
                evolve_token_mismatch(*init_tok),
                "Live mismatch branch diverged on step 1"
            );
            assert_eq!(
                tok2,
                evolve_token_mismatch(tok1),
                "Live mismatch branch diverged on step 2"
            );
            assert_ne!(tok1, 0);
            assert_ne!(tok1, 0xDEAD_DEAD_DEAD_DEAD);
            assert_ne!(tok2, 0);
            assert_ne!(tok2, 0xDEAD_DEAD_DEAD_DEAD);
            assert_ne!(
                tok2, *init_tok,
                "Live double mismatch reverted INTEGRITY_TOKEN to initial state"
            );
            assert_eq!(
                INTEGRITY_TOKEN.load(Ordering::SeqCst),
                tok2,
                "INTEGRITY_TOKEN atomic mismatch after two heartbeats"
            );
            assert_eq!(
                POISON_SEED.load(Ordering::SeqCst),
                poison_before.wrapping_add(0xBAD_C0DE_DEAD_1337u64.wrapping_mul(2)),
                "POISON_SEED must increment by exactly 1x per mismatch"
            );
            assert_eq!(
                LAST_VM_HEARTBEAT.load(Ordering::SeqCst),
                hb_before,
                "Mismatch branch must not advance LAST_VM_HEARTBEAT"
            );
        });
}

/// Feature F2: Concurrent `heartbeat_check` CAS Linearizability (Zero Lost Updates)
#[test]
fn prop_concurrent_heartbeat_cas_no_lost_updates() {
    let _state_guard = PeIntegrityStateGuard::acquire();
    let _ = heartbeat_check(0);
    let shard0_hash =
        get_shard_reference_hash(0).expect("Shard 0 reference hash must be available");

    check!()
        .with_arbitrary::<u64>()
        .with_iterations(16)
        .for_each(|init_tok| {
            INTEGRITY_TOKEN.store(*init_tok, Ordering::SeqCst);
            let poison_before = POISON_SEED.load(Ordering::SeqCst);

            const THREADS: usize = 4;
            const ITERS: usize = 25;
            let barrier = Arc::new(Barrier::new(THREADS));
            let mut handles = Vec::with_capacity(THREADS);

            for _ in 0..THREADS {
                let b = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    let mut out = Vec::with_capacity(ITERS);
                    b.wait();
                    for _ in 0..ITERS {
                        out.push(heartbeat_check(0));
                    }
                    out
                }));
            }

            let mut all_tokens = HashSet::with_capacity(THREADS * ITERS);
            for h in handles {
                let toks = h.join().expect("Heartbeat CAS thread panicked");
                for t in toks {
                    assert_ne!(t, 0, "Concurrent heartbeat produced zero token");
                    assert_ne!(
                        t, 0xDEAD_DEAD_DEAD_DEAD,
                        "Concurrent heartbeat produced instant poison"
                    );
                    all_tokens.insert(t);
                }
            }

            let expected = (0..(THREADS * ITERS))
                .fold(*init_tok, |acc, _| evolve_token_match(acc, shard0_hash));
            assert_eq!(
                INTEGRITY_TOKEN.load(Ordering::SeqCst),
                expected,
                "Concurrent heartbeat CAS lost updates or diverged from linearizable fold"
            );
            assert_eq!(
                all_tokens.len(),
                THREADS * ITERS,
                "Concurrent heartbeat CAS emitted duplicate tokens (lost update)"
            );
            assert_eq!(
                POISON_SEED.load(Ordering::SeqCst),
                poison_before,
                "Clean concurrent heartbeat CAS unexpectedly modified POISON_SEED"
            );
        });
}

/// Feature F2: PE Header Bounds & Anchor Adjustment Validation
#[test]
fn prop_pe_header_bounds_and_anchor_validation() {
    check!()
        .with_arbitrary::<(i32, u16, u16, u32, u32, u32, usize, usize)>()
        .for_each(
            |(
                e_lfanew,
                opt_size,
                num_sections,
                size_of_headers,
                text_rva,
                text_size,
                base_addr,
                anchor_addr,
            )| {
                let live_hdr = validate_pe_header_offsets(
                    *e_lfanew,
                    *opt_size,
                    *num_sections,
                    *size_of_headers,
                );
                let spec_ok =
                    exec_pe_headers_valid(*e_lfanew, *opt_size, *num_sections, *size_of_headers);
                assert_eq!(
                    live_hdr.is_some(),
                    spec_ok,
                    "validate_pe_header_offsets disagreed with Verus exec_pe_headers_valid"
                );

                if *e_lfanew <= 0 || *e_lfanew < 64 || *e_lfanew > 0x10_0000 {
                    assert!(live_hdr.is_none(), "Out-of-range e_lfanew must be rejected");
                }
                if *num_sections == 0 || *num_sections > 96 || *opt_size < 240 {
                    assert!(
                        live_hdr.is_none(),
                        "Invalid section count or opt_size must be rejected"
                    );
                }
                if let Some((nt_off, sec_off)) = live_hdr {
                    assert!(nt_off >= 64 && nt_off <= 0x10_0000);
                    assert_eq!(sec_off, nt_off + 24 + (*opt_size as usize));
                    assert!(sec_off + (*num_sections as usize) * 40 <= (*size_of_headers as usize));
                }

                let live_anchor =
                    adjust_text_bounds_with_anchor(*text_rva, *text_size, *base_addr, *anchor_addr);
                let spec_anchor =
                    exec_anchor_adjusted_bounds(*text_rva, *text_size, *base_addr, *anchor_addr);
                assert_eq!(
                    live_anchor, spec_anchor,
                    "adjust_text_bounds_with_anchor diverged from Verus spec"
                );
                if let Some((adj_rva, adj_size)) = live_anchor {
                    assert!(adj_rva >= *text_rva);
                    assert!(adj_size <= *text_size);
                    assert_eq!(
                        adj_rva.checked_add(adj_size),
                        text_rva.checked_add(*text_size)
                    );
                }
            },
        );
}

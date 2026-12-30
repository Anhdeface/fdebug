//! Bolero Property-Based Testing Harness: Enhanced Vectored Exception Handling (VEH)
//! Target Module: test_enhanced_veh.rs
//! Covers: F7 (5-Phase Pipeline Filtering, Master VEH Null/Bounds Safety, Stack Frame Bounds,
//! Context Poisoning with MSB-Latched Non-Involutory Poisoning, and Full DR0..DR3 + vm_key Verification)

use arbitrary::Arbitrary;
use bolero::check;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::protector::anti_dump::{erase_critical_headers, protected_virtual_protect};
use crate::protector::decoy_system::{
    init_decoy_system, is_decoy_tampered, EXPECTED_PROCESS_DEBUGGED_HASH,
};
use crate::protector::global_state::{
    add_suspicion, get_suspicion_score, initialize_veh_protection, reconstruct_threat_score,
    update_vm_key_with_result, with_integrity_lock, AddVectoredExceptionHandler, DetectionSeverity,
    CONTEXT, DIAGNOSTIC_MODE, EXCEPTION_POINTERS, EXCEPTION_RECORD, GLOBAL_ENCRYPTION_KEY,
    GLOBAL_INTEGRITY_HASH, GLOBAL_LAST_DECAY_TIME, GLOBAL_SIPHASH_V0, GLOBAL_SIPHASH_V1,
    GLOBAL_SIPHASH_V2, GLOBAL_SIPHASH_V3, GLOBAL_STATE_INITIALIZED, GLOBAL_VIRTUAL_MACHINE_KEY,
    LAST_VM_HEARTBEAT, PENDING_VEH_SUSPICION, POISON_SEED, PRE_INIT_SUSPICION, SUSPICION_SHARDS,
    TRIGGERED_CHECKPOINTS,
};
use crate::protector::pe_integrity::INTEGRITY_TOKEN;
use crate::protector::seed_orchestrator::{get_base_seed, SeedOrchestrator};
use crate::protector::{vm_execute, VmOp};
use crate::shims::enhanced_veh_shim::{
    evaluate_veh_phase1, get_full_text_section_bounds, get_veh_reentrancy_depth, make_drx_context,
    make_exception_pointers, make_exception_record, master_veh_handler, poison_thread_context,
    resolve_pe_text_bounds_from_base, safe_exit_stub, validate_stack_frames_with_bounds,
    verify_drx_integrity, VehReentrancyGuard,
};
use crate::verus_proofs::stealth_veh_invariants::{
    exec_aligned_rsp, exec_evaluate_veh_phase1, exec_poison_rax, exec_safe_exit_inner_rsp,
    exec_valid_frame_ptr, exec_validate_pe_header_offsets, exec_verify_drx_integrity,
};
use windows::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS,
    PAGE_PROTECTION_FLAGS, PAGE_READWRITE,
};

static VEH_SUITE_MUTEX: &'static std::sync::Mutex<()> =
    crate::bolero_harnesses::isolation::SUITE_STATE_MUTEX_REF;

/// Complete RAII Global-State Isolation Guard for Enhanced VEH Bolero harnesses (acquired inside `.for_each`)
struct VehGlobalStateGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
    shards: [u32; 128],
    initialized: bool,
    poison_seed: u64,
    enc_key: u8,
    vm_key: u8,
    integrity_hash: u64,
    diagnostic_mode: bool,
    pre_init_suspicion: u32,
    pending_veh_suspicion: u32,
    integrity_token: u64,
    last_vm_heartbeat: u64,
    trip_latched: bool,
    siphash_v0: u64,
    siphash_v1: u64,
    siphash_v2: u64,
    siphash_v3: u64,
    last_decay: u64,
    checkpoints: [u32; 8],
}

impl VehGlobalStateGuard {
    fn acquire() -> Self {
        let lock = VEH_SUITE_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let mut shards = [0u32; 128];
        for (i, slot) in shards.iter_mut().enumerate() {
            *slot = SUSPICION_SHARDS[i].load(Ordering::SeqCst);
        }
        Self {
            _lock: lock,
            shards,
            initialized: GLOBAL_STATE_INITIALIZED.load(Ordering::SeqCst),
            poison_seed: POISON_SEED.load(Ordering::SeqCst),
            enc_key: GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst),
            vm_key: GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst),
            integrity_hash: GLOBAL_INTEGRITY_HASH.load(Ordering::SeqCst),
            diagnostic_mode: DIAGNOSTIC_MODE.load(Ordering::SeqCst),
            pre_init_suspicion: PRE_INIT_SUSPICION.load(Ordering::SeqCst),
            pending_veh_suspicion: PENDING_VEH_SUSPICION.load(Ordering::SeqCst),
            integrity_token: INTEGRITY_TOKEN.load(Ordering::SeqCst),
            last_vm_heartbeat: LAST_VM_HEARTBEAT.load(Ordering::SeqCst),
            trip_latched: crate::protector::global_state::is_poison_latched(),
            siphash_v0: GLOBAL_SIPHASH_V0.load(Ordering::SeqCst),
            siphash_v1: GLOBAL_SIPHASH_V1.load(Ordering::SeqCst),
            siphash_v2: GLOBAL_SIPHASH_V2.load(Ordering::SeqCst),
            siphash_v3: GLOBAL_SIPHASH_V3.load(Ordering::SeqCst),
            last_decay: GLOBAL_LAST_DECAY_TIME.load(Ordering::SeqCst),
            checkpoints: core::array::from_fn(|i| TRIGGERED_CHECKPOINTS[i].load(Ordering::SeqCst)),
        }
    }

    fn reset_clean(&self, vm_key: u8) {
        for slot in SUSPICION_SHARDS.iter() {
            slot.store(0, Ordering::SeqCst);
        }
        for slot in TRIGGERED_CHECKPOINTS.iter() {
            slot.store(0, Ordering::SeqCst);
        }
        PRE_INIT_SUSPICION.store(0, Ordering::SeqCst);
        PENDING_VEH_SUSPICION.store(0, Ordering::SeqCst);
        GLOBAL_STATE_INITIALIZED.store(false, Ordering::SeqCst);
        POISON_SEED.store(0, Ordering::SeqCst);
        GLOBAL_ENCRYPTION_KEY.store(0x42, Ordering::SeqCst);
        GLOBAL_VIRTUAL_MACHINE_KEY.store(vm_key, Ordering::SeqCst);
        GLOBAL_LAST_DECAY_TIME.store(0, Ordering::SeqCst);
        GLOBAL_INTEGRITY_HASH.store(0x1234_5678_ABCDEF00, Ordering::SeqCst);
        GLOBAL_SIPHASH_V0.store(0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V1.store(0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V2.store(0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V3.store(0, Ordering::SeqCst);
        INTEGRITY_TOKEN.store(0xDEAD_BEEF_CAFE_BABE, Ordering::SeqCst);
        LAST_VM_HEARTBEAT.store(0, Ordering::SeqCst);
        crate::protector::global_state::reset_trip_latch_for_tests();
        SeedOrchestrator::invalidate_cache();
        let _ = SeedOrchestrator::reconstruct();
    }
}

impl Drop for VehGlobalStateGuard {
    fn drop(&mut self) {
        for (i, &val) in self.shards.iter().enumerate() {
            SUSPICION_SHARDS[i].store(val, Ordering::SeqCst);
        }
        PRE_INIT_SUSPICION.store(self.pre_init_suspicion, Ordering::SeqCst);
        PENDING_VEH_SUSPICION.store(self.pending_veh_suspicion, Ordering::SeqCst);
        GLOBAL_STATE_INITIALIZED.store(self.initialized, Ordering::SeqCst);
        POISON_SEED.store(self.poison_seed, Ordering::SeqCst);
        GLOBAL_ENCRYPTION_KEY.store(self.enc_key, Ordering::SeqCst);
        GLOBAL_VIRTUAL_MACHINE_KEY.store(self.vm_key, Ordering::SeqCst);
        GLOBAL_INTEGRITY_HASH.store(self.integrity_hash, Ordering::SeqCst);
        DIAGNOSTIC_MODE.store(self.diagnostic_mode, Ordering::SeqCst);
        INTEGRITY_TOKEN.store(self.integrity_token, Ordering::SeqCst);
        LAST_VM_HEARTBEAT.store(self.last_vm_heartbeat, Ordering::SeqCst);
        GLOBAL_SIPHASH_V0.store(self.siphash_v0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V1.store(self.siphash_v1, Ordering::SeqCst);
        GLOBAL_SIPHASH_V2.store(self.siphash_v2, Ordering::SeqCst);
        GLOBAL_SIPHASH_V3.store(self.siphash_v3, Ordering::SeqCst);
        GLOBAL_LAST_DECAY_TIME.store(self.last_decay, Ordering::SeqCst);
        for (i, &val) in self.checkpoints.iter().enumerate() {
            TRIGGERED_CHECKPOINTS[i].store(val, Ordering::SeqCst);
        }
        crate::protector::global_state::set_trip_latch_for_tests(self.trip_latched);
        SeedOrchestrator::invalidate_cache();
    }
}

#[derive(Arbitrary, Debug, Clone)]
pub struct DrxIntegrityEnsemble {
    pub dr7: u64,
    pub dr0: u64,
    pub vm_key: u64,
    pub perturbation: u64,
}

#[derive(Arbitrary, Debug, Clone)]
pub struct FullDrxEnsemble {
    pub dr7: u64,
    pub dr0: u64,
    pub dr1: u64,
    pub dr2: u64,
    pub dr3: u64,
    pub vm_key: u8,
    pub bit: u8,
}

#[derive(Arbitrary, Debug, Clone)]
pub struct VehPhase1Ensemble {
    pub exception_address: u64,
    pub rip: u64,
    pub text_start: u64,
    pub text_size: u64,
    pub exception_code: u32,
}

#[derive(Arbitrary, Debug, Clone)]
pub struct StackFrameEnsemble {
    pub rip: u64,
    pub rsp: u64,
    pub image_base: u64,
    pub deep_frames: Vec<u64>,
}

#[derive(Arbitrary, Debug, Clone)]
pub struct ContextPoisoningEnsemble {
    pub initial_rsp: u64,
    pub initial_rip: u64,
    pub initial_rax: u64,
    pub vm_key: u8,
}

// --- Shadow State Machines ---

/// Pure deterministic state model of stack unwinding bounds
#[derive(Debug, Clone)]
pub struct ShadowStackUnwinder;

impl ShadowStackUnwinder {
    pub fn walk(frames: &[u64], max_frames: usize) -> usize {
        let mut count = 0;
        for &rip in frames.iter().take(max_frames) {
            if rip == 0 {
                break;
            }
            count += 1;
        }
        count
    }
}

/// Pure deterministic state model of thread context poisoning and Windows x64 ABI redirection
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowContextPoisoner {
    pub poisoned_rsp: u64,
    pub poisoned_rip: u64,
    pub poisoned_rax: u64,
}

impl ShadowContextPoisoner {
    pub fn poison(initial_rsp: u64, vm_key: u64, decoy_fn_ptr: u64) -> Self {
        let aligned_rsp = exec_aligned_rsp(initial_rsp);
        let poisoned_rax = exec_poison_rax(vm_key);

        Self {
            poisoned_rsp: aligned_rsp,
            poisoned_rip: decoy_fn_ptr,
            poisoned_rax,
        }
    }
}

// --- Mathematical Reference Implementations matching enhanced_veh.rs ---

/// Reference evaluation of VEH Phase 1 entry filtering with guard page preservation (FLAW-04)
pub fn ref_evaluate_veh_phase1(
    exc_addr: u64,
    rip: u64,
    text_start: u64,
    text_size: u64,
    exception_code: u32,
) -> i32 {
    exec_evaluate_veh_phase1(exc_addr, rip, text_start, text_size, exception_code)
}

/// Reference stack unwinding loop bound
pub fn ref_simulate_stack_walk(frames: &[u64]) -> usize {
    ShadowStackUnwinder::walk(frames, 2)
}

/// Legacy 3-argument oracle spec retained for `m2_bolero_challenge.rs` & `adversarial_challenger_m1_2.rs`
pub fn ref_drx_integrity_spec(dr7: u64, dr0: u64, vm_key: u64) -> bool {
    let expected = vm_key.wrapping_mul(0x13371337);
    (dr7 == 0) || (dr0 == expected)
}

/// Legacy 3-argument TinyVM DRx oracle retained for `m2_bolero_challenge.rs` & `adversarial_challenger_m1_2.rs`
pub fn execute_drx_tinyvm_oracle(dr7: u64, dr0: u64, vm_key: u64) -> bool {
    let _guard = VehGlobalStateGuard::acquire();
    let expected = vm_key.wrapping_mul(0x13371337);
    let mut plain_bc = Vec::new();
    let k = 0x55u8;

    plain_bc.push(VmOp::op_load_imm());
    plain_bc.extend_from_slice(&dr7.to_le_bytes());
    plain_bc.push(VmOp::op_load_imm());
    plain_bc.extend_from_slice(&0u64.to_le_bytes());
    plain_bc.push(VmOp::op_cmp_eq());

    plain_bc.push(VmOp::op_load_imm());
    plain_bc.extend_from_slice(&dr0.to_le_bytes());
    plain_bc.push(VmOp::op_load_imm());
    plain_bc.extend_from_slice(&expected.to_le_bytes());
    plain_bc.push(VmOp::op_cmp_eq());

    plain_bc.push(VmOp::op_or());
    plain_bc.push(VmOp::op_exit());

    GLOBAL_STATE_INITIALIZED.store(false, Ordering::SeqCst);
    POISON_SEED.store(0, Ordering::SeqCst);

    let encoded = crate::protector::tiny_vm::encode_bytecode(&plain_bc, k);
    let result = vm_execute(&encoded, k, 0);
    result != 0
}

// --- Bolero Property Tests ---

/// Feature 31: Bolero Enhanced VEH DRx Hardware Breakpoint TinyVM Semantic Equivalence (Oracle)
#[test]
fn prop_enhanced_veh_drx_tinyvm_equivalence() {
    check!()
        .with_arbitrary::<DrxIntegrityEnsemble>()
        .with_iterations(48)
        .for_each(|input| {
            let spec_result = ref_drx_integrity_spec(input.dr7, input.dr0, input.vm_key);
            let vm_result = execute_drx_tinyvm_oracle(input.dr7, input.dr0, input.vm_key);
            assert_eq!(vm_result, spec_result);

            assert!(execute_drx_tinyvm_oracle(0, input.dr0, input.vm_key));

            let expected_dr0 = input.vm_key.wrapping_mul(0x13371337);
            let active_dr7 = if input.dr7 != 0 { input.dr7 } else { 0x1 };
            assert!(execute_drx_tinyvm_oracle(
                active_dr7,
                expected_dr0,
                input.vm_key
            ));

            let perturbed_dr0 = expected_dr0.wrapping_add(if input.perturbation != 0 {
                input.perturbation
            } else {
                1
            });
            if perturbed_dr0 != expected_dr0 {
                assert!(!execute_drx_tinyvm_oracle(
                    active_dr7,
                    perturbed_dr0,
                    input.vm_key
                ));
            }
        });
}

/// F7: Live `verify_drx_integrity` fuzzed over `Dr0..Dr3`, `Dr7`, `vm_key == 0` vs `!= 0`,
/// dormant `Dr0..3 != 0`, single-bit flips, and cross-checked with Verus `exec_verify_drx_integrity`.
#[test]
fn prop_enhanced_veh_verify_drx_integrity_full() {
    check!()
        .with_arbitrary::<FullDrxEnsemble>()
        .with_iterations(64)
        .for_each(|input| {
            let _guard = VehGlobalStateGuard::acquire();
            _guard.reset_clean(input.vm_key);

            let ctx = make_drx_context(
                0x1000, 0x2000, input.dr7, input.dr0, input.dr1, input.dr2, input.dr3,
            );
            let live = unsafe { verify_drx_integrity(&ctx) };
            let spec = exec_verify_drx_integrity(
                input.dr7,
                input.dr0,
                input.dr1,
                input.dr2,
                input.dr3,
                input.vm_key as u64,
            );
            assert_eq!(
                live, spec,
                "Live verify_drx_integrity diverged from Verus spec"
            );

            // 1. Clean state (all zero) passes
            let clean_ctx = make_drx_context(0x1000, 0x2000, 0, 0, 0, 0, 0);
            assert!(unsafe { verify_drx_integrity(&clean_ctx) });

            // 2. Dormant Dr0..Dr3 != 0 when Dr7 == 0 must be rejected
            let dormant = make_drx_context(
                0x1000,
                0x2000,
                0,
                input.dr0 | 1,
                input.dr1,
                input.dr2,
                input.dr3,
            );
            assert!(!unsafe { verify_drx_integrity(&dormant) });

            // 3. vm_key == 0 with active Dr7 must be rejected even if Dr0 == 0
            GLOBAL_VIRTUAL_MACHINE_KEY.store(0, Ordering::SeqCst);
            let zero_key_ctx = make_drx_context(0x1000, 0x2000, input.dr7 | 1, 0, 0, 0, 0);
            assert!(!unsafe { verify_drx_integrity(&zero_key_ctx) });

            // 4. Non-zero vm_key with authorized heartbeat (Dr7.GD == 0) passes, while Dr7.GD (0x2000),
            //    DR1..3, or 1-bit DR0 flips fail
            let nz_key = if input.vm_key == 0 {
                0x5Au8
            } else {
                input.vm_key
            };
            GLOBAL_VIRTUAL_MACHINE_KEY.store(nz_key, Ordering::SeqCst);
            let expected_hb = (nz_key as u64).wrapping_mul(0x1337_1337);
            let clean_dr7 = (input.dr7 | 1) & !0x2000;
            let auth_ctx = make_drx_context(0x1000, 0x2000, clean_dr7, expected_hb, 0, 0, 0);
            assert!(unsafe { verify_drx_integrity(&auth_ctx) });

            let gd_ctx = make_drx_context(0x1000, 0x2000, input.dr7 | 0x2000, expected_hb, 0, 0, 0);
            assert!(
                !unsafe { verify_drx_integrity(&gd_ctx) },
                "Dr7.GD (0x2000) must be rejected by verify_drx_integrity even with valid heartbeat"
            );

            let bad_dr1 = make_drx_context(0x1000, 0x2000, clean_dr7, expected_hb, 0x1000, 0, 0);
            let bad_dr2 = make_drx_context(0x1000, 0x2000, clean_dr7, expected_hb, 0, 0x2000, 0);
            let bad_dr3 = make_drx_context(0x1000, 0x2000, clean_dr7, expected_hb, 0, 0, 0x3000);
            assert!(!unsafe { verify_drx_integrity(&bad_dr1) });
            assert!(!unsafe { verify_drx_integrity(&bad_dr2) });
            assert!(!unsafe { verify_drx_integrity(&bad_dr3) });

            let flipped_hb = expected_hb ^ (1u64 << (input.bit % 64));
            let bad_hb = make_drx_context(0x1000, 0x2000, clean_dr7, flipped_hb, 0, 0, 0);
            assert!(!unsafe { verify_drx_integrity(&bad_hb) });

            // 5. Mutated vm_key rejects stale old_key * 0x13371337 heartbeat while accepting clean CONTEXT
            let new_key = nz_key ^ 0x01;
            GLOBAL_VIRTUAL_MACHINE_KEY.store(new_key, Ordering::SeqCst);
            assert!(!unsafe { verify_drx_integrity(&auth_ctx) });
            assert!(unsafe { verify_drx_integrity(&clean_ctx) });
        });
}

/// F7: Concurrent `GLOBAL_VIRTUAL_MACHINE_KEY` and `INTEGRITY_TOKEN` mutation during
/// `verify_drx_integrity` must never cause spurious failure on clean `CONTEXT::default()`.
#[test]
fn prop_enhanced_veh_verify_drx_integrity_concurrent_key_mutation() {
    check!()
        .with_arbitrary::<(u8, u64, u64, u64)>()
        .with_iterations(24)
        .for_each(|&(init_key, mut_seed, dr7_raw, rogue_dr1)| {
            let _guard = VehGlobalStateGuard::acquire();
            _guard.reset_clean(init_key);

            let stop = Arc::new(AtomicBool::new(false));
            let stop_c = Arc::clone(&stop);
            let mut _stop_guard =
                crate::bolero_harnesses::isolation::StopOnDrop::new(Arc::clone(&stop));
            let mutator = thread::spawn(move || {
                let mut i = 1u64;
                while !stop_c.load(Ordering::Relaxed) {
                    let mixed = i.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ mut_seed;
                    GLOBAL_VIRTUAL_MACHINE_KEY.store((mixed as u8) ^ 0x5A, Ordering::Relaxed);
                    update_vm_key_with_result(mixed);
                    INTEGRITY_TOKEN.store(mixed.rotate_left(13), Ordering::Relaxed);
                    i = i.wrapping_add(1);
                }
            });
            _stop_guard.track(mutator);

            let clean_ctx = CONTEXT::default();
            for _ in 0..500 {
                assert!(
                    unsafe { verify_drx_integrity(&clean_ctx) },
                    "verify_drx_integrity must never fail on clean CONTEXT::default() under concurrent key/token churn"
                );
            }

            let rogue_ctx1 =
                make_drx_context(0x1000, 0x2000, dr7_raw | 1, 0, rogue_dr1 | 1, 0, 0);
            let rogue_ctx2 = make_drx_context(0x1000, 0x2000, 0, rogue_dr1 | 1, 0, 0, 0);
            for _ in 0..100 {
                assert!(!unsafe { verify_drx_integrity(&rogue_ctx1) });
                assert!(!unsafe { verify_drx_integrity(&rogue_ctx2) });
            }

            stop.store(true, Ordering::Relaxed);
        });
}

/// Feature 31 / F7: Bolero Enhanced VEH Phase 1 .text Section Entry Filter & FLAW-04 Preservation
#[test]
fn prop_enhanced_veh_pipeline_phase1_bounds_filtering() {
    check!()
        .with_arbitrary::<VehPhase1Ensemble>()
        .for_each(|input| {
            let text_end = input.text_start.saturating_add(input.text_size);
            let in_text = (input.exception_address >= input.text_start
                && input.exception_address < text_end)
                || (input.rip >= input.text_start && input.rip < text_end);

            let verdict = ref_evaluate_veh_phase1(
                input.exception_address,
                input.rip,
                input.text_start,
                input.text_size,
                input.exception_code,
            );
            let prod_verdict = evaluate_veh_phase1(
                input.exception_address,
                input.rip,
                input.text_start,
                input.text_size,
                input.exception_code,
            );
            assert_eq!(verdict, prod_verdict);

            if input.exception_code == 0x80000001 {
                assert_eq!(verdict, -1);
            } else if !in_text {
                assert_eq!(verdict, 0);
            } else {
                assert_eq!(verdict, -1);
            }
        });
}

/// Feature 32 / F7: Live `validate_stack_frames_with_bounds` fuzzed across valid leaf chains,
/// inverted/zero bounds, null/unaligned/OOB/unmapped `Rsp`, and `RtlLookupFunctionEntry`.
#[test]
fn prop_enhanced_veh_stack_unwind_bounds_and_null_halt() {
    #[link(name = "kernel32")]
    extern "system" {
        fn RtlLookupFunctionEntry(
            control_pc: u64,
            image_base: *mut u64,
            history_table: *mut std::ffi::c_void,
        ) -> *mut std::ffi::c_void;
    }

    check!()
        .with_arbitrary::<StackFrameEnsemble>()
        .with_iterations(64)
        .for_each(|input| {
            // 1. Valid 2-frame leaf chain on real committed stack memory passes
            let mut leaf_stack = [0u64; 8];
            let ret1 = crate::protector::anti_dump::init_anti_dump as *const () as usize as u64;
            let leaf_pc = 0x1000u64; // outside module runtime function table -> leaf frame
            leaf_stack[0] = ret1;
            leaf_stack[1] = 0x2000u64;
            let limit = leaf_stack.as_ptr() as u64;
            let base = limit + 64;

            let valid_leaf_ctx = make_drx_context(leaf_pc, limit, 0, 0, 0, 0, 0);
            assert!(
                unsafe { validate_stack_frames_with_bounds(&valid_leaf_ctx, 0, limit, base) },
                "Valid 2-frame chain must pass validate_stack_frames_with_bounds"
            );

            // 2. Inverted (base <= limit) and zero bounds MUST be rejected
            assert!(!unsafe { validate_stack_frames_with_bounds(&valid_leaf_ctx, 0, base, limit) });
            assert!(!unsafe {
                validate_stack_frames_with_bounds(&valid_leaf_ctx, 0, limit, limit)
            });
            assert!(!unsafe { validate_stack_frames_with_bounds(&valid_leaf_ctx, 0, 0, 0) });

            // 3. Single-slot leaf frame fails second frame check
            assert!(!unsafe {
                validate_stack_frames_with_bounds(&valid_leaf_ctx, 0, limit, limit + 8)
            });

            // 4. Null, unaligned, OOB, and unmapped arbitrary Rsp/Rip rejected without segfault
            let bad_ctx = make_drx_context(input.rip, input.rsp, 0, 0, 0, 0, 0);
            let model_ok = exec_valid_frame_ptr(input.rip, input.rsp, limit, base);
            if !model_ok {
                assert!(!unsafe {
                    validate_stack_frames_with_bounds(&bad_ctx, input.image_base, limit, base)
                });
            }
            // Unmapped pointer inside fake range [0x10000, 0x20000] must be rejected by VirtualQuery
            let unmapped_ctx = make_drx_context(leaf_pc, 0x10000, 0, 0, 0, 0, 0);
            assert!(!unsafe {
                validate_stack_frames_with_bounds(&unmapped_ctx, 0, 0x10000, 0x20000)
            });

            // 5. Shadow unwinder & RtlLookupFunctionEntry checks
            let walked = ref_simulate_stack_walk(&[input.rip, input.rsp]);
            assert!(walked <= 2);
            let deep_walked = ShadowStackUnwinder::walk(&input.deep_frames, 2);
            assert!(deep_walked <= 2);

            let mut img_base = 0u64;
            let null_entry =
                unsafe { RtlLookupFunctionEntry(0, &mut img_base, std::ptr::null_mut()) };
            assert!(null_entry.is_null());
            let valid_entry =
                unsafe { RtlLookupFunctionEntry(ret1, &mut img_base, std::ptr::null_mut()) };
            assert!(!valid_entry.is_null());
            assert_ne!(img_base, 0);
        });
}

/// Feature 31 / F7: Live `poison_thread_context` verifying Windows x64 ABI synthesis,
/// MSB-latched non-involutory `POISON_SEED` preservation, and safe rejection of unmapped `Rsp`.
#[test]
fn prop_enhanced_veh_poisoning_redirection_values() {
    check!()
        .with_arbitrary::<ContextPoisoningEnsemble>()
        .with_iterations(64)
        .for_each(|input| {
            let _guard = VehGlobalStateGuard::acquire();
            _guard.reset_clean(input.vm_key);

            let clean_seed = 0xCAFEBABE1337BEEF_u64 ^ (get_base_seed() as u64);
            POISON_SEED.store(clean_seed, Ordering::SeqCst);

            let decoy_rip = crate::protector::decoy_system::is_process_being_debugged as *const ()
                as usize as u64;
            let poisoner =
                ShadowContextPoisoner::poison(input.initial_rsp, input.vm_key as u64, decoy_rip);

            // 1. Live execution on real writable stack buffer (also verifying Dr0..3/Dr7/TF sanitization)
            let mut fake_stack = [0u64; 32];
            let stack_top =
                (fake_stack.as_mut_ptr() as u64 + 128 + ((input.initial_rsp % 64) & !0xF)) | 0x8;
            let mut ctx = make_drx_context(
                input.initial_rip,
                stack_top,
                0x2003,
                0x1111,
                0x2222,
                0x3333,
                0x4444,
            );
            ctx.EFlags = 0x302;
            ctx.Rax = input.initial_rax;

            let ret = unsafe { poison_thread_context(&mut ctx) };
            assert_eq!(ret, -1);
            assert_eq!(ctx.Dr0, 0);
            assert_eq!(ctx.Dr1, 0);
            assert_eq!(ctx.Dr2, 0);
            assert_eq!(ctx.Dr3, 0);
            assert_eq!(ctx.Dr7, 0);
            assert_eq!(ctx.EFlags & 0x100, 0);
            assert_eq!(ctx.EFlags & 0x202, 0x202);
            assert_eq!((ctx.Rsp.wrapping_add(8)) % 16, 0);
            assert_eq!(ctx.Rip, decoy_rip);
            assert_eq!(ctx.Rax, (input.vm_key as u64).wrapping_mul(0xDEAD_BEEF));

            let written_ret = unsafe { std::ptr::read_volatile(ctx.Rsp as *const u64) };
            assert_eq!(written_ret, safe_exit_stub as *const () as usize as u64);

            // 2. MSB-latched non-involutory POISON_SEED (never 0, never clean, never 0xDEAD6666BEEF)
            let p1 = POISON_SEED.load(Ordering::SeqCst);
            assert_ne!(p1, 0);
            assert_ne!(p1, clean_seed);
            assert_ne!(p1, 0xDEAD_6666_BEEF);
            assert_ne!(p1 & 0x8000_0000_0000_0000, 0);

            // Second poisoning call must stay poisoned and never cancel back
            let mut ctx2 = make_drx_context(input.initial_rip, stack_top, 0, 0, 0, 0, 0);
            let _ = unsafe { poison_thread_context(&mut ctx2) };
            let p2 = POISON_SEED.load(Ordering::SeqCst);
            assert_ne!(p2, p1);
            assert_ne!(p2, clean_seed);
            assert_ne!(p2 & 0x8000_0000_0000_0000, 0);

            // 3. Unmapped / null RSP must NOT crash when VirtualQuery guards stack write
            let mut unmapped_ctx = make_drx_context(input.initial_rip, 0x1000, 0, 0, 0, 0, 0);
            let ret_unmapped = unsafe { poison_thread_context(&mut unmapped_ctx) };
            assert_eq!(ret_unmapped, -1);
            assert_eq!(unmapped_ctx.Rip, decoy_rip);
            assert_eq!((poisoner.poisoned_rsp.wrapping_add(8)) % 16, 0);
        });
}

/// F7: Live `master_veh_handler` null-pointer safety, external-exception passthrough,
/// and re-entrancy depth guard isolation.
#[test]
fn prop_enhanced_veh_master_handler_null_and_bounds_safety() {
    check!()
        .with_arbitrary::<(u32, u64, u64)>()
        .with_iterations(48)
        .for_each(|&(exc_code, exc_addr, rip)| {
            let _guard = VehGlobalStateGuard::acquire();

            // 1. Null EXCEPTION_POINTERS
            assert_eq!(unsafe { master_veh_handler(std::ptr::null_mut()) }, 0);

            // 2. Null ExceptionRecord or null ContextRecord must return EXCEPTION_CONTINUE_SEARCH (0)
            //    and MUST NOT leak re-entrancy depth
            let mut rec = make_exception_record(exc_code, exc_addr as *mut std::ffi::c_void);
            let mut ctx = make_drx_context(rip, 0, 0, 0, 0, 0, 0);

            let mut ep_null_rec =
                unsafe { make_exception_pointers(std::ptr::null_mut(), &mut ctx) };
            assert_eq!(unsafe { master_veh_handler(&mut ep_null_rec) }, 0);
            assert_eq!(get_veh_reentrancy_depth(), 0);

            let mut ep_null_ctx =
                unsafe { make_exception_pointers(&mut rec, std::ptr::null_mut()) };
            assert_eq!(unsafe { master_veh_handler(&mut ep_null_ctx) }, 0);
            assert_eq!(get_veh_reentrancy_depth(), 0);

            // 3. Re-entrancy guard active -> master_veh_handler returns 0 immediately
            let _re_guard = VehReentrancyGuard::enter().expect("depth 0 enter must succeed");
            let mut ep_valid = unsafe { make_exception_pointers(&mut rec, &mut ctx) };
            assert_eq!(unsafe { master_veh_handler(&mut ep_valid) }, 0);
            drop(_re_guard);
            assert_eq!(get_veh_reentrancy_depth(), 0);

            // 4. External non-guard exception at address 0x1000 passes through cleanly
            if exc_code != 0x8000_0001 {
                let mut ext_rec = make_exception_record(exc_code, 0x1000 as *mut std::ffi::c_void);
                let mut ext_ctx = make_drx_context(0x1000, 0, 0, 0, 0, 0, 0);
                let mut ep_ext = unsafe { make_exception_pointers(&mut ext_rec, &mut ext_ctx) };
                assert_eq!(unsafe { master_veh_handler(&mut ep_ext) }, 0);
                assert_eq!(get_veh_reentrancy_depth(), 0);
            }
        });
}

struct VehAllocPageGuard {
    ptr: *mut std::ffi::c_void,
}

impl VehAllocPageGuard {
    fn alloc_rw(size: usize) -> Option<Self> {
        let ptr = unsafe {
            VirtualAlloc(
                None,
                size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_PROTECTION_FLAGS(PAGE_READWRITE.0),
            )
        };
        if ptr.is_null() {
            None
        } else {
            Some(Self { ptr })
        }
    }
}

impl Drop for VehAllocPageGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                let _ = VirtualFree(self.ptr, 0, MEM_RELEASE);
            }
        }
    }
}

struct VehHandlerGuard {
    handle: *mut std::ffi::c_void,
}

impl VehHandlerGuard {
    unsafe fn register_first() -> Self {
        let handle = AddVectoredExceptionHandler(1, Some(master_veh_handler));
        assert!(
            !handle.is_null(),
            "AddVectoredExceptionHandler must return a non-null handle"
        );
        Self { handle }
    }
}

impl Drop for VehHandlerGuard {
    fn drop(&mut self) {
        #[link(name = "kernel32")]
        extern "system" {
            fn RemoveVectoredExceptionHandler(handle: *mut std::ffi::c_void) -> u32;
        }
        if !self.handle.is_null() {
            unsafe {
                let _ = RemoveVectoredExceptionHandler(self.handle);
            }
        }
    }
}

#[inline(never)]
unsafe fn invoke_synthetic_single_step_on_live_frame<F: FnOnce(&mut CONTEXT)>(f: F) {
    #[link(name = "kernel32")]
    extern "system" {
        fn RtlCaptureContext(context_record: *mut CONTEXT);
    }
    let mut ctx = CONTEXT::default();
    RtlCaptureContext(&mut ctx);
    f(&mut ctx);
}

/// F7: Verifies Phase 1 full `.text` section coverage (`[raw_start, anchor_start)` prefix included),
/// synthetic single-step handling + `EFlags.RF` setting, and unaligned/4-byte-aligned PE `.text` resolution
/// before and after `erase_critical_headers`.
#[test]
fn prop_enhanced_veh_full_text_phase1_and_synthetic_single_step() {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> *mut u8;
    }

    check!()
        .with_arbitrary::<(u8, u64, i32, u16, u16, u32)>()
        .with_iterations(16)
        .for_each(
            |&(nz_raw, dr7_raw, raw_lfanew, opt_size, num_sections, size_of_headers)| {
                let _guard = VehGlobalStateGuard::acquire();
                let nz_key = if nz_raw == 0 { 0x5Au8 } else { nz_raw };
                _guard.reset_clean(nz_key);

                // Cross-check Verus PE header offset validation companion
                let hdr_ok = exec_validate_pe_header_offsets(
                    raw_lfanew,
                    opt_size,
                    num_sections,
                    size_of_headers,
                );
                if !(64..=0x10_0000).contains(&raw_lfanew)
                    || opt_size < 240
                    || num_sections == 0
                    || num_sections > 96
                {
                    assert!(!hdr_ok);
                }

                // Populate shard table so pe_integrity::get_text_section_bounds() returns 100% of .text
                unsafe {
                    crate::protector::pe_integrity::init_shard_table();
                }
                let base = unsafe { GetModuleHandleW(std::ptr::null()) };
                assert!(!base.is_null());

                let (full_rva, full_size) = unsafe { get_full_text_section_bounds(base) }
                    .expect("full .text bounds must resolve");
                let (shard_rva, shard_size) =
                    crate::protector::pe_integrity::get_text_section_bounds()
                        .expect("shard .text bounds must resolve");
                assert_eq!(shard_rva, full_rva);
                // `pe_integrity` shards over `max(VirtualSize, SizeOfRawData)` so that
                // loader-mapped alignment padding is covered too, while
                // `get_full_text_section_bounds` reports `VirtualSize`. The shard table
                // must cover the full section, not match it byte for byte.
                assert!(
                    shard_size >= full_size,
                    "shard table must cover all of .text: shard {shard_size} < full {full_size}"
                );
                // The gap is loader alignment padding (`SizeOfRawData` rounding), never a
                // whole extra region: anything larger means the two resolvers disagree
                // about which section they are describing.
                assert!(
                    shard_size - full_size < 0x1000,
                    "shard/full .text bounds differ by more than one page"
                );

                let (anchor_rva, anchor_size) =
                    crate::protector::pe_integrity::adjust_text_bounds_with_anchor(
                        full_rva,
                        full_size,
                        base as usize,
                        crate::protector::pe_integrity::INERT_TEXT_ANCHOR.as_ptr() as usize,
                    )
                    .expect("anchor .text bounds must resolve");
                assert!(full_rva <= anchor_rva);
                assert_eq!(full_rva + full_size, anchor_rva + anchor_size);

                let base_usize = base as usize;
                let full_start = base_usize + full_rva as usize;
                let full_end = full_start + full_size as usize;
                let anchor_start = base_usize + anchor_rva as usize;

                let mvh_addr = master_veh_handler as *const () as usize;
                let decoy_addr =
                    crate::protector::decoy_system::is_process_being_debugged as *const () as usize;
                let outer_addr = invoke_synthetic_single_step_on_live_frame::<fn(&mut CONTEXT)>
                    as *const () as usize;

                for addr in [mvh_addr, decoy_addr, outer_addr] {
                    assert!(
                        addr >= full_start && addr < full_end,
                        "Real .text code must lie inside full .text bounds"
                    );
                    assert!(
                        addr < anchor_start,
                        "Normal .text functions link before INERT_TEXT_ANCHOR (.text$AAA)"
                    );
                }

                // 1. Clean EXCEPTION_SINGLE_STEP with live 2+ frame stack inside pre-anchor .text
                unsafe {
                    invoke_synthetic_single_step_on_live_frame(|ctx| {
                        ctx.Dr7 = 0;
                        ctx.Dr0 = 0;
                        ctx.Dr1 = 0;
                        ctx.Dr2 = 0;
                        ctx.Dr3 = 0;
                        ctx.EFlags = 0x202;
                        let mut rec = make_exception_record(
                            0x8000_0004,
                            ctx.Rip as usize as *mut std::ffi::c_void,
                        );
                        let mut ep = make_exception_pointers(&mut rec, ctx);
                        assert_eq!(master_veh_handler(&mut ep), -1);
                        assert_eq!(POISON_SEED.load(Ordering::SeqCst), 0);
                    });
                }

                // 2. Authorized heartbeat EXCEPTION_SINGLE_STEP (Dr7.GD == 0) sets EFlags.RF (0x10000) without poisoning
                _guard.reset_clean(nz_key);
                let expected_hb = (nz_key as u64).wrapping_mul(0x1337_1337);
                unsafe {
                    invoke_synthetic_single_step_on_live_frame(|ctx| {
                        ctx.Dr7 = (dr7_raw | 1) & !0x2000;
                        ctx.Dr0 = expected_hb;
                        ctx.Dr1 = 0;
                        ctx.Dr2 = 0;
                        ctx.Dr3 = 0;
                        ctx.EFlags = 0x202;
                        let mut rec = make_exception_record(
                            0x8000_0004,
                            ctx.Rip as usize as *mut std::ffi::c_void,
                        );
                        let mut ep = make_exception_pointers(&mut rec, ctx);
                        assert_eq!(master_veh_handler(&mut ep), -1);
                        assert_ne!(ctx.EFlags & 0x10000, 0);
                        assert_eq!(POISON_SEED.load(Ordering::SeqCst), 0);
                    });
                }

                // 2b. Dr7.GD (0x2000) even with valid Dr0 == expected_hb MUST be caught and sanitized
                _guard.reset_clean(nz_key);
                unsafe {
                    let anchor_leaf_pc =
                        crate::protector::pe_integrity::INERT_TEXT_ANCHOR.as_ptr() as u64;
                    let mut gd_stack = [0u64; 16];
                    let sp_idx = if ((&gd_stack[8] as *const u64 as u64) & 0xF) == 0 {
                        8
                    } else {
                        9
                    };
                    gd_stack[sp_idx] = anchor_leaf_pc + 4;
                    gd_stack[sp_idx + 1] = mvh_addr as u64;
                    let gd_rsp = &gd_stack[sp_idx] as *const u64 as u64;
                    let mut ctx = make_drx_context(
                        anchor_leaf_pc,
                        gd_rsp,
                        dr7_raw | 0x2000,
                        expected_hb,
                        0,
                        0,
                        0,
                    );
                    ctx.EFlags = 0x202;
                    let mut rec = make_exception_record(
                        0x8000_0004,
                        anchor_leaf_pc as usize as *mut std::ffi::c_void,
                    );
                    let mut ep = make_exception_pointers(&mut rec, &mut ctx);
                    assert_eq!(master_veh_handler(&mut ep), -1);
                    assert_eq!(ctx.Rip, decoy_addr as u64);
                    assert_eq!(ctx.Dr0, 0);
                    assert_eq!(ctx.Dr7, 0);
                }

                // 3. Rogue Dr1 triggers silent redirection to decoy + MSB-latched POISON_SEED
                //    Use a stack-allocated buffer inside TEB bounds so poison_thread_context's
                //    call-frame write at `(Rsp & !0xF) - 0x28` never overwrites a live Rust frame.
                _guard.reset_clean(nz_key);
                unsafe {
                    let anchor_leaf_pc =
                        crate::protector::pe_integrity::INERT_TEXT_ANCHOR.as_ptr() as u64;
                    let mut synthetic_stack = [0u64; 16];
                    let sp_idx = if ((&synthetic_stack[8] as *const u64 as u64) & 0xF) == 0 {
                        8
                    } else {
                        9
                    };
                    synthetic_stack[sp_idx] = anchor_leaf_pc + 4;
                    synthetic_stack[sp_idx + 1] = mvh_addr as u64;
                    let synthetic_rsp = &synthetic_stack[sp_idx] as *const u64 as u64;

                    let mut ctx = make_drx_context(
                        anchor_leaf_pc,
                        synthetic_rsp,
                        dr7_raw | 1,
                        expected_hb,
                        0x1000,
                        0,
                        0,
                    );
                    ctx.EFlags = 0x202;
                    let mut rec = make_exception_record(
                        0x8000_0004,
                        anchor_leaf_pc as usize as *mut std::ffi::c_void,
                    );
                    let mut ep = make_exception_pointers(&mut rec, &mut ctx);
                    assert_eq!(master_veh_handler(&mut ep), -1);
                    assert_eq!(ctx.Rip, decoy_addr as u64);
                    assert_ne!(
                        POISON_SEED.load(Ordering::SeqCst) & 0x8000_0000_0000_0000,
                        0
                    );
                    assert_eq!(
                        std::ptr::read_volatile(ctx.Rsp as *const u64),
                        safe_exit_stub as *const () as usize as u64
                    );
                }

                // 4. Null, unmapped, 4-byte-aligned e_lfanew=68 (before/after erase_critical_headers),
                //    and PAGE_NOACCESS straddle safety in resolve_pe_text_bounds_from_base
                assert_eq!(
                    unsafe { resolve_pe_text_bounds_from_base(std::ptr::null()) },
                    None
                );
                assert_eq!(
                    unsafe { resolve_pe_text_bounds_from_base(0x1000 as *const u8) },
                    None
                );

                if let Some(page) = VehAllocPageGuard::alloc_rw(0x2000) {
                    unsafe {
                        let page_slice =
                            std::slice::from_raw_parts_mut(page.ptr as *mut u8, 0x1000);
                        page_slice.fill(0);
                        let lfanew = 68usize;
                        let opt_sz = 240usize;
                        let sec_off = lfanew + 24 + opt_sz;
                        page_slice[0] = 0x4D;
                        page_slice[1] = 0x5A;
                        page_slice[0x3C..0x40].copy_from_slice(&(lfanew as i32).to_le_bytes());
                        page_slice[lfanew..lfanew + 4]
                            .copy_from_slice(&0x0000_4550u32.to_le_bytes());
                        page_slice[lfanew + 4 + 2..lfanew + 4 + 4]
                            .copy_from_slice(&1u16.to_le_bytes());
                        page_slice[lfanew + 4 + 16..lfanew + 4 + 18]
                            .copy_from_slice(&(opt_sz as u16).to_le_bytes());
                        page_slice[lfanew + 0x18..lfanew + 0x1A]
                            .copy_from_slice(&0x020Bu16.to_le_bytes());
                        page_slice[lfanew + 0x28..lfanew + 0x2C]
                            .copy_from_slice(&0x1000u32.to_le_bytes());
                        page_slice[lfanew + 0x50..lfanew + 0x54]
                            .copy_from_slice(&0x4000u32.to_le_bytes());
                        page_slice[lfanew + 0x54..lfanew + 0x58]
                            .copy_from_slice(&0x400u32.to_le_bytes());
                        page_slice[sec_off..sec_off + 8].copy_from_slice(b".text\0\0\0");
                        page_slice[sec_off + 8..sec_off + 12]
                            .copy_from_slice(&0x2000u32.to_le_bytes());
                        page_slice[sec_off + 12..sec_off + 16]
                            .copy_from_slice(&0x1000u32.to_le_bytes());

                        assert_eq!(
                            resolve_pe_text_bounds_from_base(page.ptr as *const u8),
                            Some((0x1000, 0x2000))
                        );

                        erase_critical_headers(page.ptr as *mut u8);
                        let mut old = 0u32;
                        let _ =
                            protected_virtual_protect(page.ptr, 0x1000, PAGE_READWRITE.0, &mut old);
                        assert_eq!(
                            resolve_pe_text_bounds_from_base(page.ptr as *const u8),
                            Some((0x1000, 0x2000))
                        );

                        // Straddle section headers across page 1 -> PAGE_NOACCESS page 2
                        let page2 = (page.ptr as usize + 0x1000) as *mut std::ffi::c_void;
                        let _ = protected_virtual_protect(page2, 0x1000, PAGE_NOACCESS.0, &mut old);
                        let straddle_lfanew = 0xEF0usize;
                        let straddle_sec = straddle_lfanew + 24 + opt_sz;
                        page_slice.fill(0);
                        page_slice[0] = 0x4D;
                        page_slice[1] = 0x5A;
                        page_slice[0x3C..0x40]
                            .copy_from_slice(&(straddle_lfanew as i32).to_le_bytes());
                        page_slice[straddle_lfanew..straddle_lfanew + 4]
                            .copy_from_slice(&0x0000_4550u32.to_le_bytes());
                        page_slice[straddle_lfanew + 4 + 2..straddle_lfanew + 4 + 4]
                            .copy_from_slice(&1u16.to_le_bytes());
                        page_slice[straddle_lfanew + 4 + 16..straddle_lfanew + 4 + 18]
                            .copy_from_slice(&(opt_sz as u16).to_le_bytes());
                        page_slice[straddle_lfanew + 0x18..straddle_lfanew + 0x1A]
                            .copy_from_slice(&0x020Bu16.to_le_bytes());
                        page_slice[straddle_lfanew + 0x54..straddle_lfanew + 0x58]
                            .copy_from_slice(&0x1400u32.to_le_bytes());
                        assert!(straddle_sec + 40 > 0x1000);
                        assert_eq!(
                            resolve_pe_text_bounds_from_base(page.ptr as *const u8),
                            None
                        );
                    }
                }
            },
        );
}

/// F7: Live OS `EXCEPTION_SINGLE_STEP` (`TF=1` via `pushfq; or qword ptr [rsp], 0x100; popfq; nop`)
/// on a Win32 `CreateThread` inside `.text` with RAII `AddVectoredExceptionHandler`/`RemoveVectoredExceptionHandler`.
#[test]
fn prop_enhanced_veh_live_os_tf_single_step() {
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateThread(
            thread_attributes: *const std::ffi::c_void,
            stack_size: usize,
            start_address: unsafe extern "system" fn(*mut std::ffi::c_void) -> u32,
            parameter: *mut std::ffi::c_void,
            creation_flags: u32,
            thread_id: *mut u32,
        ) -> *mut std::ffi::c_void;
        fn WaitForSingleObject(handle: *mut std::ffi::c_void, milliseconds: u32) -> u32;
        fn GetExitCodeThread(handle: *mut std::ffi::c_void, exit_code: *mut u32) -> i32;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    }

    unsafe extern "system" fn tf_single_step_thread(_: *mut std::ffi::c_void) -> u32 {
        std::arch::asm!("pushfq", "or qword ptr [rsp], 0x100", "popfq", "nop",);
        0
    }

    check!()
        .with_arbitrary::<u8>()
        .with_iterations(4)
        .for_each(|&vm_key| {
            let _guard = VehGlobalStateGuard::acquire();
            _guard.reset_clean(vm_key);
            let _veh_guard = unsafe { VehHandlerGuard::register_first() };

            unsafe {
                let mut tid = 0u32;
                let thread_handle = CreateThread(
                    std::ptr::null(),
                    0,
                    tf_single_step_thread,
                    std::ptr::null_mut(),
                    0,
                    &mut tid,
                );
                assert!(!thread_handle.is_null(), "CreateThread must succeed");
                let wait_res = WaitForSingleObject(thread_handle, 5000);
                let mut exit_code = 0xFFFF_FFFFu32;
                let got_code = GetExitCodeThread(thread_handle, &mut exit_code);
                let _ = CloseHandle(thread_handle);
                assert_eq!(wait_res, 0, "TF single-step thread must terminate cleanly");
                assert_ne!(got_code, 0);
                assert_eq!(
                    exit_code, 0,
                    "Live OS EXCEPTION_SINGLE_STEP inside .text must be intercepted by master_veh_handler"
                );
            }
        });
}

/// F7 / F4 (GAP-1): Live `master_veh_handler` while `INTEGRITY_LOCK` is held on the same thread
/// + isolated subprocess live OS hardware write watchpoint (`Dr0 = &GLOBAL_LAST_DECAY_TIME, Dr7 = 0x000D_0001`)
/// during `initialize_veh_protection()` must never spin-deadlock and must conserve deferred suspicion.
#[test]
fn prop_enhanced_veh_same_thread_integrity_lock_no_deadlock() {
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateThread(
            thread_attributes: *const std::ffi::c_void,
            stack_size: usize,
            start_address: unsafe extern "system" fn(*mut std::ffi::c_void) -> u32,
            parameter: *mut std::ffi::c_void,
            creation_flags: u32,
            thread_id: *mut u32,
        ) -> *mut std::ffi::c_void;
        fn GetThreadContext(h_thread: *mut std::ffi::c_void, lp_context: *mut CONTEXT) -> i32;
        fn SetThreadContext(h_thread: *mut std::ffi::c_void, lp_context: *const CONTEXT) -> i32;
        fn ResumeThread(h_thread: *mut std::ffi::c_void) -> u32;
        fn WaitForSingleObject(handle: *mut std::ffi::c_void, milliseconds: u32) -> u32;
        fn GetExitCodeThread(handle: *mut std::ffi::c_void, exit_code: *mut u32) -> i32;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    }

    unsafe extern "system" fn watchpoint_init_worker(_: *mut std::ffi::c_void) -> u32 {
        initialize_veh_protection();
        0
    }

    unsafe extern "system" fn post_watchpoint_lock_worker(_: *mut std::ffi::c_void) -> u32 {
        let _ = get_suspicion_score();
        add_suspicion(DetectionSeverity::Low);
        0
    }

    if let Ok(child_mode) = std::env::var("FUCKDEBUG_VEH_WATCHPOINT_CHILD") {
        check!().with_iterations(1).for_each(|_| {
            let _veh_guard = unsafe { VehHandlerGuard::register_first() };
            let expected_crit = if cfg!(debug_assertions) { 50u32 } else { 100u32 };
            let expected_high = if cfg!(debug_assertions) { 30u32 } else { 60u32 };
            let expected_low = if cfg!(debug_assertions) { 5u32 } else { 10u32 };

            initialize_veh_protection();
            if child_mode == "1c" {
                EXPECTED_PROCESS_DEBUGGED_HASH.store(0x1234_5678, Ordering::SeqCst);
            } else {
                init_decoy_system();
            }

            unsafe {
                let mut tid = 0u32;
                let h = CreateThread(
                    std::ptr::null(),
                    0,
                    watchpoint_init_worker,
                    std::ptr::null_mut(),
                    0x4, // CREATE_SUSPENDED
                    &mut tid,
                );
                assert!(!h.is_null());
                let mut tctx = CONTEXT {
                    ContextFlags: 0x0010_0010,
                    ..Default::default()
                };
                assert_ne!(GetThreadContext(h, &mut tctx), 0);
                tctx.ContextFlags = 0x0010_0010;
                tctx.Dr0 = &raw const GLOBAL_LAST_DECAY_TIME as u64;
                tctx.Dr1 = 0;
                tctx.Dr2 = 0;
                tctx.Dr3 = 0;
                tctx.Dr7 = 0x000D_0001;
                assert_ne!(SetThreadContext(h, &tctx), 0);
                assert_ne!(ResumeThread(h), u32::MAX);
                let wait_res = WaitForSingleObject(h, 5000);
                let mut exit_code = 0xFFFF_FFFFu32;
                let got = GetExitCodeThread(h, &mut exit_code);
                let _ = CloseHandle(h);
                assert_eq!(
                    wait_res, 0,
                    "Watchpoint VEH while holding INTEGRITY_LOCK deadlocked (mode={child_mode})!"
                );
                assert_ne!(got, 0);
                assert_eq!(exit_code, 0);

                let expected_pending = if child_mode == "1c" {
                    assert!(
                        is_decoy_tampered(),
                        "Expected decoy tamper detection on mismatched EXPECTED_PROCESS_DEBUGGED_HASH"
                    );
                    2 * expected_crit + expected_high
                } else {
                    2 * expected_crit
                };
                assert_eq!(
                    PENDING_VEH_SUSPICION.load(Ordering::SeqCst),
                    expected_pending,
                    "PENDING_VEH_SUSPICION mismatch after watchpoint ExitThread(0) (mode={child_mode})"
                );

                // Probe subsequent thread lock acquisition + drain (must complete immediately without deadlock)
                let mut post_tid = 0u32;
                let post_h = CreateThread(
                    std::ptr::null(),
                    0,
                    post_watchpoint_lock_worker,
                    std::ptr::null_mut(),
                    0,
                    &mut post_tid,
                );
                assert!(!post_h.is_null());
                let post_wait = WaitForSingleObject(post_h, 2000);
                let mut post_exit = 0xFFFF_FFFFu32;
                let post_got = GetExitCodeThread(post_h, &mut post_exit);
                let _ = CloseHandle(post_h);
                assert_eq!(
                    post_wait, 0,
                    "Post-ExitThread(0) INTEGRITY_LOCK deadlocked on subsequent thread (mode={child_mode})!"
                );
                assert_ne!(post_got, 0);
                assert_eq!(post_exit, 0);
                assert_eq!(
                    PENDING_VEH_SUSPICION.load(Ordering::SeqCst),
                    0,
                    "PENDING_VEH_SUSPICION must drain cleanly after lock release (mode={child_mode})"
                );
                assert_eq!(
                    reconstruct_threat_score(),
                    expected_pending + expected_low,
                    "Post-drain suspicion score mismatch (mode={child_mode})"
                );
            }
        });
        return;
    }

    let current_exe = std::env::current_exe().expect("Acquire test binary path");
    check!()
        .with_arbitrary::<(u8, u64)>()
        .with_iterations(8)
        .for_each(|&(nz_raw, dr7_noise)| {
            let _guard = VehGlobalStateGuard::acquire();
            let nz_key = if nz_raw == 0 { 0x5Au8 } else { nz_raw };
            _guard.reset_clean(nz_key);
            initialize_veh_protection();

            let anchor_leaf_pc =
                crate::protector::pe_integrity::INERT_TEXT_ANCHOR.as_ptr() as u64;
            let mvh_addr = master_veh_handler as *const () as usize as u64;
            let decoy_addr =
                crate::protector::decoy_system::is_process_being_debugged as *const () as usize
                    as u64;

            let mut fake_stack = [0u64; 16];
            let sp_idx = if ((&fake_stack[8] as *const u64 as u64) & 0xF) == 0 {
                8
            } else {
                9
            };
            fake_stack[sp_idx] = anchor_leaf_pc + 4;
            fake_stack[sp_idx + 1] = mvh_addr;
            let synthetic_rsp = &fake_stack[sp_idx] as *const u64 as u64;

            // 1. Live master_veh_handler on same thread while INTEGRITY_LOCK is held
            let mut ctx = make_drx_context(
                anchor_leaf_pc,
                synthetic_rsp,
                (dr7_noise & !0x400) | 0x2000,
                0,
                0xDEAD_1000,
                0,
                0,
            );
            ctx.EFlags = 0x302;
            let mut rec = make_exception_record(
                0x8000_0004,
                anchor_leaf_pc as usize as *mut std::ffi::c_void,
            );
            let mut ep = unsafe { make_exception_pointers(&mut rec, &mut ctx) };

            let veh_ret = with_integrity_lock(|| unsafe { master_veh_handler(&mut ep) });
            assert_eq!(veh_ret, -1);
            assert_eq!(ctx.Rip, decoy_addr);
            assert_eq!(ctx.Dr0, 0);
            assert_eq!(ctx.Dr1, 0);
            assert_eq!(ctx.Dr7, 0);
            assert_eq!(ctx.EFlags & 0x100, 0);

            let expected_crit = if cfg!(debug_assertions) { 50u32 } else { 100u32 };
            // Both handle_debug_exception (Critical) and poison_encryption_on_dump_attempt (Critical)
            // buffered into PENDING_VEH_SUSPICION while INTEGRITY_LOCK was held!
            assert_eq!(
                PENDING_VEH_SUSPICION.load(Ordering::SeqCst),
                2 * expected_crit
            );
            assert_eq!(reconstruct_threat_score(), 2 * expected_crit);
            assert_eq!(PENDING_VEH_SUSPICION.load(Ordering::SeqCst), 0);
            assert_eq!(get_suspicion_score(), 2 * expected_crit);

            // 2. Live OS hardware watchpoint probes (probe1b & probe1c) in isolated child processes
            if bolero::current_context().is_some_and(|c| c.iteration == 0) {
                for mode in ["1b", "1c"] {
                    let output = std::process::Command::new(&current_exe)
                        .arg("bolero_harnesses::test_enhanced_veh::prop_enhanced_veh_same_thread_integrity_lock_no_deadlock")
                        .arg("--exact")
                        .env("FUCKDEBUG_VEH_WATCHPOINT_CHILD", mode)
                        .output()
                        .expect("spawn child watchpoint probe");
                    assert!(
                        output.status.success(),
                        "Live OS watchpoint VEH child probe ({mode}) failed: {:?}\nstdout:\n{}\nstderr:\n{}",
                        output.status.code(),
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
            }
        });
}

/// F7 / GAP-10: Verifies `safe_exit_stub()` realigns `RSP` to the Windows x64 ABI before calling
/// `safe_exit_inner` -> `ExitThread(0)` (Verus alignment cross-check + live VEH `ExitThread(0)`
/// redirection with a registered `FlsAlloc` callback executing SSE `movaps` on a `#[repr(align(16))]`
/// stack local, verifying `wait_res == 0`, `exit_code == 0`, `fls_ran == 1`, zero `0xC0000005`).
#[test]
fn prop_enhanced_veh_safe_exit_stub_x64_abi_and_fls_sse_alignment() {
    type FlsCallback = unsafe extern "system" fn(*mut std::ffi::c_void);
    #[link(name = "kernel32")]
    extern "system" {
        fn FlsAlloc(lp_callback: Option<FlsCallback>) -> u32;
        fn FlsSetValue(dw_fls_index: u32, lp_fls_data: *mut std::ffi::c_void) -> i32;
        fn FlsFree(dw_fls_index: u32) -> i32;
        fn CreateThread(
            thread_attributes: *const std::ffi::c_void,
            stack_size: usize,
            start_address: unsafe extern "system" fn(*mut std::ffi::c_void) -> u32,
            parameter: *mut std::ffi::c_void,
            creation_flags: u32,
            thread_id: *mut u32,
        ) -> *mut std::ffi::c_void;
        fn GetThreadContext(h_thread: *mut std::ffi::c_void, lp_context: *mut CONTEXT) -> i32;
        fn SetThreadContext(h_thread: *mut std::ffi::c_void, lp_context: *const CONTEXT) -> i32;
        fn ResumeThread(h_thread: *mut std::ffi::c_void) -> u32;
        fn WaitForSingleObject(handle: *mut std::ffi::c_void, milliseconds: u32) -> u32;
        fn GetExitCodeThread(handle: *mut std::ffi::c_void, exit_code: *mut u32) -> i32;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    }

    static FLS_CALLBACK_RAN: AtomicU32 = AtomicU32::new(0);
    static FLS_SLOT_INDEX: AtomicU32 = AtomicU32::new(0xFFFF_FFFF);

    unsafe extern "system" fn fls_alignment_cb(lp_fls_data: *mut std::ffi::c_void) {
        if !lp_fls_data.is_null() {
            #[repr(align(16))]
            struct Aligned16([u64; 2]);
            let mut local = Aligned16([0u64; 2]);
            #[cfg(target_arch = "x86_64")]
            {
                let ptr = local.0.as_mut_ptr();
                std::arch::asm!(
                    "xorps xmm0, xmm0",
                    "movaps [{ptr}], xmm0",
                    ptr = in(reg) ptr,
                    out("xmm0") _,
                    options(nostack)
                );
            }
            std::hint::black_box(&local);
            FLS_CALLBACK_RAN.fetch_add(1, Ordering::SeqCst);
        }
    }

    unsafe extern "system" fn normal_fls_worker(_: *mut std::ffi::c_void) -> u32 {
        let idx = FLS_SLOT_INDEX.load(Ordering::Acquire);
        let _ = FlsSetValue(idx, 1usize as *mut std::ffi::c_void);
        0
    }

    unsafe extern "system" fn fls_watchpoint_worker(_: *mut std::ffi::c_void) -> u32 {
        let idx = FLS_SLOT_INDEX.load(Ordering::Acquire);
        let _ = FlsSetValue(idx, 1usize as *mut std::ffi::c_void);
        initialize_veh_protection();
        0
    }

    if std::env::var_os("FUCKDEBUG_VEH_FLS_CHILD").is_some() {
        check!().with_iterations(1).for_each(|_| {
            let _veh_guard = unsafe { VehHandlerGuard::register_first() };
            initialize_veh_protection();
            init_decoy_system();

            unsafe {
                let fls_idx = FlsAlloc(Some(fls_alignment_cb));
                assert_ne!(fls_idx, 0xFFFF_FFFF, "FlsAlloc failed");
                FLS_SLOT_INDEX.store(fls_idx, Ordering::Release);

                // 1. Baseline normal thread exit executes SSE movaps FLS callback
                FLS_CALLBACK_RAN.store(0, Ordering::SeqCst);
                let mut norm_tid = 0u32;
                let norm_h = CreateThread(
                    std::ptr::null(),
                    0,
                    normal_fls_worker,
                    std::ptr::null_mut(),
                    0,
                    &mut norm_tid,
                );
                assert!(!norm_h.is_null());
                let norm_wait = WaitForSingleObject(norm_h, 5000);
                let mut norm_exit = 0xFFFF_FFFFu32;
                let norm_got = GetExitCodeThread(norm_h, &mut norm_exit);
                let _ = CloseHandle(norm_h);
                assert_eq!(norm_wait, 0);
                assert_ne!(norm_got, 0);
                assert_eq!(norm_exit, 0);
                assert_eq!(FLS_CALLBACK_RAN.load(Ordering::SeqCst), 1);

                // 2. VEH-redirected ExitThread(0) via is_process_being_debugged -> ret -> safe_exit_stub
                //    must realign RSP before ExitThread(0) so FLS SSE movaps never hits 0xC0000005.
                FLS_CALLBACK_RAN.store(0, Ordering::SeqCst);
                let mut tid = 0u32;
                let h = CreateThread(
                    std::ptr::null(),
                    0,
                    fls_watchpoint_worker,
                    std::ptr::null_mut(),
                    0x4, // CREATE_SUSPENDED
                    &mut tid,
                );
                assert!(!h.is_null());
                let mut tctx = CONTEXT {
                    ContextFlags: 0x0010_0010,
                    ..Default::default()
                };
                assert_ne!(GetThreadContext(h, &mut tctx), 0);
                tctx.ContextFlags = 0x0010_0010;
                tctx.Dr0 = &raw const GLOBAL_LAST_DECAY_TIME as u64;
                tctx.Dr1 = 0;
                tctx.Dr2 = 0;
                tctx.Dr3 = 0;
                tctx.Dr7 = 0x000D_0001;
                assert_ne!(SetThreadContext(h, &tctx), 0);
                assert_ne!(ResumeThread(h), u32::MAX);

                let wait_res = WaitForSingleObject(h, 5000);
                let mut exit_code = 0xFFFF_FFFFu32;
                let got = GetExitCodeThread(h, &mut exit_code);
                let _ = CloseHandle(h);
                let _ = FlsFree(fls_idx);

                assert_eq!(wait_res, 0, "VEH-redirected FLS worker timed out");
                assert_ne!(got, 0);
                assert_eq!(exit_code, 0, "VEH-redirected FLS worker exited non-zero");
                assert_eq!(
                    FLS_CALLBACK_RAN.load(Ordering::SeqCst),
                    1,
                    "FLS SSE movaps callback did not run cleanly after safe_exit_stub ExitThread(0)"
                );
            }
        });
        return;
    }

    let current_exe = std::env::current_exe().expect("Acquire test binary path");
    let child_ran = AtomicBool::new(false);
    check!()
        .with_arbitrary::<u64>()
        .with_iterations(64)
        .for_each(|&initial_rsp| {
            let ret_entry_rsp = exec_aligned_rsp(initial_rsp).wrapping_add(8);
            assert_eq!(ret_entry_rsp % 16, 0);
            let inner_from_ret = exec_safe_exit_inner_rsp(ret_entry_rsp);
            assert_eq!(inner_from_ret % 16, 8);
            assert_eq!(inner_from_ret.wrapping_add(8) % 16, 0);

            let call_entry_rsp = initial_rsp.wrapping_sub(8);
            let inner_from_call = exec_safe_exit_inner_rsp(call_entry_rsp);
            assert_eq!(inner_from_call % 16, 8);
            assert_eq!(inner_from_call.wrapping_add(8) % 16, 0);

            let inner_any = exec_safe_exit_inner_rsp(initial_rsp);
            assert_eq!(inner_any % 16, 8);
            assert_eq!(inner_any.wrapping_add(8) % 16, 0);

            if !child_ran.swap(true, Ordering::SeqCst) {
                let output = std::process::Command::new(&current_exe)
                    .arg("bolero_harnesses::test_enhanced_veh::prop_enhanced_veh_safe_exit_stub_x64_abi_and_fls_sse_alignment")
                    .arg("--exact")
                    .env("FUCKDEBUG_VEH_FLS_CHILD", "1")
                    .output()
                    .expect("spawn FLS SSE alignment child probe");
                let stdout = String::from_utf8_lossy(&output.stdout);
                assert!(
                    output.status.success() && stdout.contains("1 passed"),
                    "Live VEH FLS SSE alignment child probe failed: {:?}\nstdout:\n{}\nstderr:\n{}",
                    output.status.code(),
                    stdout,
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        });
}

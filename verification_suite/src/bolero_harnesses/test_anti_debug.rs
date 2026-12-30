//! Bolero Property-Based Testing Harness: Anti-Debug Subsystem
//! Target Module: test_anti_debug.rs
//! Covers: Features 24, 25, 26 (Timing Jitter MAD, Context & DRx Sanitization, PEB Flags & Token Rotation)

use arbitrary::Arbitrary;
use bolero::check;
use std::sync::atomic::Ordering;
use std::sync::{Mutex, MutexGuard};

use crate::protector::anti_debug::{
    self, apply_tls_early_bird_result, calculate_jitter_mad, check_device_drivers, check_drivers,
    checkpoint_integrity_self_hash, compute_token_checksum, decrypt_data,
    detection_vector_token_addr, encrypt_data, erase_pe_header_at,
    evaluate_and_record_timing_sample, evaluate_timing_window, get_current_token,
    get_detection_vector_seq, get_mad_threshold, handle_debug_exception,
    init_global_detection_vector, is_driver_name_blacklisted, pe_nt_header_wipe_size,
    reset_global_detection_vector, reset_timing_window, step_detection_vector_token,
    verify_global_detection_vector_integrity, with_detection_vector_write_lock, DetectionVector,
    GOLDEN_MARKER_HASH,
};
use crate::protector::decoy_system;
use crate::protector::enhanced_veh::master_veh_handler;
use crate::protector::global_state::{
    self, get_current_encryption_key, get_current_vm_key, get_suspicion_score,
    initialize_veh_protection, reconstruct_threat_score, AddVectoredExceptionHandler, CONTEXT,
    DECOY_REGIONS, DIAGNOSTIC_MODE, EXCEPTION_POINTERS, EXCEPTION_RECORD, GLOBAL_ENCRYPTION_KEY,
    GLOBAL_INTEGRITY_HASH, GLOBAL_LAST_DECAY_TIME, GLOBAL_SIPHASH_V0, GLOBAL_SIPHASH_V1,
    GLOBAL_SIPHASH_V2, GLOBAL_SIPHASH_V3, GLOBAL_STATE_INITIALIZED, GLOBAL_VIRTUAL_MACHINE_KEY,
    LAST_VM_HEARTBEAT, MAX_DECOY_REGIONS, PENDING_VEH_SUSPICION, POISON_SEED, PRE_INIT_SUSPICION,
    SUSPICION_SHARDS, TRIGGERED_CHECKPOINTS,
};
use crate::protector::pe_integrity::INTEGRITY_TOKEN;
use crate::protector::seed_orchestrator::{get_base_seed, SeedOrchestrator};
use crate::protector::{seal_with_secret, Protector, SecretCommitment, VerificationError};
use crate::verus_proofs::anti_debug_invariants::{
    exec_compute_token_checksum, exec_constant_time_eq_32, exec_coupled_verify_gate,
    exec_dv_lock_try_acquire, exec_dv_snapshot_read, exec_evaluate_timing_decision,
    exec_handle_single_step, exec_inv_rotate_dv_token, exec_inv_token_checksum,
    exec_latch_enc_key_poison, exec_release_dv_lock_if_owned, exec_rotate_dv_token,
};

static ANTI_DEBUG_SUITE_MUTEX: &'static std::sync::Mutex<()> =
    crate::bolero_harnesses::isolation::SUITE_STATE_MUTEX_REF;

struct AntiDebugStateGuard {
    _lock: MutexGuard<'static, ()>,
    shards: [u32; 128],
    decay_time: u64,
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
    decoy_regions: [(usize, usize); MAX_DECOY_REGIONS],
    integrity_token: u64,
    expected_kernel_dbg_hash: u32,
    expected_proc_dbg_hash: u32,
    expected_anti_tamper_hash: u32,
    golden_marker_hash: u32,
    trip_latched: bool,
}

impl AntiDebugStateGuard {
    fn acquire() -> Self {
        let lock = ANTI_DEBUG_SUITE_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut shards = [0u32; 128];
        for (i, slot) in shards.iter_mut().enumerate() {
            *slot = SUSPICION_SHARDS[i].load(Ordering::SeqCst);
        }
        let mut triggered_checkpoints = [0u32; 8];
        for (i, slot) in triggered_checkpoints.iter_mut().enumerate() {
            *slot = TRIGGERED_CHECKPOINTS[i].load(Ordering::SeqCst);
        }
        let mut decoy_regions = [(0usize, 0usize); MAX_DECOY_REGIONS];
        for (i, slot) in decoy_regions.iter_mut().enumerate() {
            *slot = (
                DECOY_REGIONS[i].0.load(Ordering::SeqCst),
                DECOY_REGIONS[i].1.load(Ordering::SeqCst),
            );
        }
        Self {
            _lock: lock,
            shards,
            decay_time: GLOBAL_LAST_DECAY_TIME.load(Ordering::SeqCst),
            integrity_hash: GLOBAL_INTEGRITY_HASH.load(Ordering::SeqCst),
            enc_key: GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst),
            vm_key: GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst),
            poison_seed: POISON_SEED.load(Ordering::SeqCst),
            pre_init_suspicion: PRE_INIT_SUSPICION.load(Ordering::SeqCst),
            pending_veh_suspicion: PENDING_VEH_SUSPICION.load(Ordering::SeqCst),
            diagnostic: DIAGNOSTIC_MODE.load(Ordering::SeqCst),
            initialized: GLOBAL_STATE_INITIALIZED.load(Ordering::SeqCst),
            siphash_v0: GLOBAL_SIPHASH_V0.load(Ordering::SeqCst),
            siphash_v1: GLOBAL_SIPHASH_V1.load(Ordering::SeqCst),
            siphash_v2: GLOBAL_SIPHASH_V2.load(Ordering::SeqCst),
            siphash_v3: GLOBAL_SIPHASH_V3.load(Ordering::SeqCst),
            last_vm_heartbeat: LAST_VM_HEARTBEAT.load(Ordering::SeqCst),
            triggered_checkpoints,
            decoy_regions,
            integrity_token: INTEGRITY_TOKEN.load(Ordering::SeqCst),
            expected_kernel_dbg_hash: decoy_system::EXPECTED_KERNEL_DEBUGGER_HASH
                .load(Ordering::SeqCst),
            expected_proc_dbg_hash: decoy_system::EXPECTED_PROCESS_DEBUGGED_HASH
                .load(Ordering::SeqCst),
            expected_anti_tamper_hash: decoy_system::EXPECTED_ANTI_TAMPER_HASH
                .load(Ordering::SeqCst),
            golden_marker_hash: GOLDEN_MARKER_HASH.load(Ordering::SeqCst),
            trip_latched: crate::protector::global_state::is_poison_latched(),
        }
    }

    fn reset_clean(&self, seed: u32, initialized: bool) {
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
        GLOBAL_VIRTUAL_MACHINE_KEY.store(0x42, Ordering::SeqCst);
        DIAGNOSTIC_MODE.store(true, Ordering::SeqCst);
        GLOBAL_LAST_DECAY_TIME.store(0, Ordering::SeqCst);
        GLOBAL_INTEGRITY_HASH.store(0x1234_5678_ABCDEF00, Ordering::SeqCst);
        GLOBAL_SIPHASH_V0.store(0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V1.store(0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V2.store(0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V3.store(0, Ordering::SeqCst);
        LAST_VM_HEARTBEAT.store(0, Ordering::SeqCst);
        INTEGRITY_TOKEN.store(0xDEAD_BEEF_CAFE_BABE, Ordering::SeqCst);
        global_state::reset_trip_latch_for_tests();
        reset_timing_window();
        reset_global_detection_vector();
        SeedOrchestrator::invalidate_cache();
        let _ = SeedOrchestrator::reconstruct();
        if initialized {
            initialize_veh_protection();
            init_global_detection_vector(seed);
        }
    }
}

impl Drop for AntiDebugStateGuard {
    fn drop(&mut self) {
        for (i, &val) in self.shards.iter().enumerate() {
            SUSPICION_SHARDS[i].store(val, Ordering::SeqCst);
        }
        GLOBAL_LAST_DECAY_TIME.store(self.decay_time, Ordering::SeqCst);
        GLOBAL_INTEGRITY_HASH.store(self.integrity_hash, Ordering::SeqCst);
        GLOBAL_ENCRYPTION_KEY.store(self.enc_key, Ordering::SeqCst);
        GLOBAL_VIRTUAL_MACHINE_KEY.store(self.vm_key, Ordering::SeqCst);
        POISON_SEED.store(self.poison_seed, Ordering::SeqCst);
        PRE_INIT_SUSPICION.store(self.pre_init_suspicion, Ordering::SeqCst);
        PENDING_VEH_SUSPICION.store(self.pending_veh_suspicion, Ordering::SeqCst);
        DIAGNOSTIC_MODE.store(self.diagnostic, Ordering::SeqCst);
        GLOBAL_SIPHASH_V0.store(self.siphash_v0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V1.store(self.siphash_v1, Ordering::SeqCst);
        GLOBAL_SIPHASH_V2.store(self.siphash_v2, Ordering::SeqCst);
        GLOBAL_SIPHASH_V3.store(self.siphash_v3, Ordering::SeqCst);
        LAST_VM_HEARTBEAT.store(self.last_vm_heartbeat, Ordering::SeqCst);
        for (i, &val) in self.triggered_checkpoints.iter().enumerate() {
            TRIGGERED_CHECKPOINTS[i].store(val, Ordering::SeqCst);
        }
        for (i, &(base, size)) in self.decoy_regions.iter().enumerate() {
            DECOY_REGIONS[i].1.store(size, Ordering::SeqCst);
            DECOY_REGIONS[i].0.store(base, Ordering::SeqCst);
        }
        INTEGRITY_TOKEN.store(self.integrity_token, Ordering::SeqCst);
        decoy_system::EXPECTED_KERNEL_DEBUGGER_HASH
            .store(self.expected_kernel_dbg_hash, Ordering::SeqCst);
        decoy_system::EXPECTED_PROCESS_DEBUGGED_HASH
            .store(self.expected_proc_dbg_hash, Ordering::SeqCst);
        decoy_system::EXPECTED_ANTI_TAMPER_HASH
            .store(self.expected_anti_tamper_hash, Ordering::SeqCst);
        GOLDEN_MARKER_HASH.store(self.golden_marker_hash, Ordering::SeqCst);
        GLOBAL_STATE_INITIALIZED.store(self.initialized, Ordering::SeqCst);
        crate::protector::global_state::set_trip_latch_for_tests(self.trip_latched);
        reset_timing_window();
        reset_global_detection_vector();
        SeedOrchestrator::invalidate_cache();
        let _ = SeedOrchestrator::reconstruct();
    }
}

// --- Arbitrary Ensembles ---

#[derive(Arbitrary, Debug, Clone)]
pub struct TimingSampleEnsemble {
    pub samples: Vec<u64>,
    pub scale_factor: u8,
    pub uniform_val: u64,
}

#[derive(Arbitrary, Debug, Clone)]
pub struct DrxContextEnsemble {
    pub exception_code: u32,
    pub dr0: u64,
    pub dr1: u64,
    pub dr2: u64,
    pub dr3: u64,
    pub dr7: u64,
    pub rax: u64,
    pub rip: u64,
}

#[derive(Arbitrary, Debug, Clone)]
pub struct PebInspectionEnsemble {
    pub initial_token: u64,
    pub being_debugged: u8,
    pub nt_global_flag: u32,
    pub elapsed_cycles: u64,
    pub sequence_len: u8,
}

// --- Shadow State Machines ---

/// Pure deterministic state model of sliding-window MAD timing calibration matching anti_debug.rs
#[derive(Debug, Clone)]
pub struct ShadowTimingCalibrator {
    pub window: Vec<u64>,
    pub max_window_size: usize,
}

impl ShadowTimingCalibrator {
    pub fn new(max_size: usize) -> Self {
        Self {
            window: Vec::with_capacity(max_size),
            max_window_size: max_size,
        }
    }

    pub fn push_sample(&mut self, sample: u64) {
        if self.window.len() >= self.max_window_size {
            self.window.remove(0);
        }
        self.window.push(sample);
    }

    pub fn compute_median(&self) -> u64 {
        if self.window.is_empty() {
            return 0;
        }
        let mut sorted = self.window.clone();
        sorted.sort_unstable();
        sorted[sorted.len() / 2]
    }

    pub fn compute_mad(&self) -> (u64, u64) {
        if self.window.is_empty() {
            return (0, 0);
        }
        let median = self.compute_median();
        let mut deviations: Vec<u64> = self.window.iter().map(|&x| x.abs_diff(median)).collect();
        deviations.sort_unstable();
        let mad = deviations[deviations.len() / 2];
        (median, mad)
    }

    pub fn compute_threshold(&self) -> u64 {
        let (median, mad) = self.compute_mad();
        median.saturating_add(mad.saturating_mul(8))
    }

    pub fn calculate_jitter(&self) -> u64 {
        ref_calculate_jitter_mad(&self.window)
    }
}

/// Pure deterministic shadow model of CPU DRx debug registers and sanitization state transitions
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowDrxEngine {
    pub dr0: u64,
    pub dr1: u64,
    pub dr2: u64,
    pub dr3: u64,
    pub dr7: u64,
    pub rax: u64,
    pub rip: u64,
    pub detected: bool,
}

impl ShadowDrxEngine {
    pub fn new(dr0: u64, dr1: u64, dr2: u64, dr3: u64, dr7: u64, rax: u64, rip: u64) -> Self {
        Self {
            dr0,
            dr1,
            dr2,
            dr3,
            dr7,
            rax,
            rip,
            detected: false,
        }
    }

    pub fn has_active_bps(&self) -> bool {
        self.dr0 != 0 || self.dr1 != 0 || self.dr2 != 0 || self.dr3 != 0
    }

    pub fn transition_single_step(&mut self) -> bool {
        if self.has_active_bps() {
            self.detected = true;
            // Sanitization: zero DR0-DR3 and clear all DR7 bits (enable, GD, R/W+LEN)
            self.dr0 = 0;
            self.dr1 = 0;
            self.dr2 = 0;
            self.dr3 = 0;
            self.dr7 = 0;
            true
        } else {
            false
        }
    }
}

// --- Mathematical Reference Implementations matching anti_debug.rs ---

/// Reference jitter using Mean Absolute Deviation (MAD) matching anti_debug.rs:283
pub fn ref_calculate_jitter_mad(samples: &[u64]) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    let sum: u128 = samples.iter().map(|&x| x as u128).sum();
    let mean = (sum / samples.len() as u128) as u64;

    let abs_dev_sum: u128 = samples.iter().map(|&s| s.abs_diff(mean) as u128).sum();

    (abs_dev_sum / samples.len() as u128) as u64
}

/// Reference MAD threshold calculation matching anti_debug.rs:get_mad_threshold
pub fn ref_mad_threshold(window_samples: &[u64]) -> u64 {
    let count = window_samples.len();
    if count == 0 {
        return 0;
    }

    let copy_len = std::cmp::min(count, 16);
    let mut samples = Vec::from(&window_samples[..copy_len]);
    samples.sort_unstable();

    let median = samples[copy_len / 2];

    let mut deviations: Vec<u64> = samples.iter().map(|&x| x.abs_diff(median)).collect();
    deviations.sort_unstable();

    let mad = deviations[copy_len / 2];
    median.saturating_add(mad.saturating_mul(8))
}

pub fn ref_peb_safe(being_debugged: u8, nt_global_flag: u32) -> bool {
    (being_debugged == 0) && ((nt_global_flag & 0x70) == 0)
}

pub fn ref_rotate_token(token: u64, is_safe: bool) -> u64 {
    step_detection_vector_token(token, is_safe)
}

// --- Bolero Property Tests ---

/// Feature 24: Bolero Anti-Debug Timing Anomaly Calibration & MAD Invariants (Live + Shadow)
#[test]
fn prop_anti_debug_timing_mad_threshold_invariants() {
    check!()
        .with_arbitrary::<TimingSampleEnsemble>()
        .with_iterations(128)
        .for_each(|input| {
            let threshold = ref_mad_threshold(&input.samples);
            let jitter = ref_calculate_jitter_mad(&input.samples);

            // Live anti_debug function equivalence
            assert_eq!(calculate_jitter_mad(&input.samples), jitter);
            assert_eq!(get_mad_threshold(&input.samples), threshold);

            if input.samples.is_empty() {
                assert_eq!(threshold, 0, "Threshold must be 0 for empty samples");
                assert_eq!(jitter, 0, "Jitter must be 0 for empty samples");
                assert!(!evaluate_timing_window(&[], input.uniform_val, false));
                return;
            }

            let copy_len = std::cmp::min(input.samples.len(), 16);
            let mut window = Vec::from(&input.samples[..copy_len]);
            window.sort_unstable();
            let median = window[copy_len / 2];
            assert!(
                threshold >= median,
                "Threshold {} fell below sample median {}",
                threshold,
                median
            );

            let mut calibrator = ShadowTimingCalibrator::new(16);
            for &s in &input.samples[..copy_len] {
                calibrator.push_sample(s);
            }
            assert_eq!(calibrator.compute_threshold(), threshold);
            assert_eq!(calibrator.calculate_jitter(), jitter);

            // Unpadded uniform window must have 0 jitter and never false-trigger evaluate_timing_window
            for len in [1usize, 4, 5, 8, 10] {
                let uniform_vec = vec![input.uniform_val; len];
                let u_threshold = get_mad_threshold(&uniform_vec);
                let u_jitter = calculate_jitter_mad(&uniform_vec);
                assert_eq!(u_jitter, 0, "Jitter must be zero for uniform samples");
                assert_eq!(u_threshold, input.uniform_val);
                assert!(!evaluate_timing_window(&uniform_vec, u64::MAX, false));
                assert!(!evaluate_timing_window(&uniform_vec, u64::MAX, true));
            }

            // Cross-check live evaluate_timing_window against Verus companion model
            let sum: u128 = input.samples.iter().map(|&x| x as u128).sum();
            let avg = (sum / input.samples.len() as u128) as u64;
            for is_term in [false, true] {
                assert_eq!(
                    evaluate_timing_window(&input.samples, input.uniform_val, is_term),
                    exec_evaluate_timing_decision(
                        input.samples.len(),
                        jitter,
                        input.uniform_val,
                        avg,
                        threshold,
                        is_term
                    )
                );
            }

            if let (Some(&min), Some(&max)) =
                (input.samples.iter().min(), input.samples.iter().max())
            {
                assert!(jitter <= max - min);
            }

            let scale = (input.scale_factor % 32) as u64 + 1;
            let bounded_samples: Vec<u64> = input
                .samples
                .iter()
                .map(|&x| (x >> 16) % 1_000_000)
                .collect();
            let base_jitter = calculate_jitter_mad(&bounded_samples);
            let scaled_samples: Vec<u64> = bounded_samples.iter().map(|&x| x * scale).collect();
            let scaled_jitter = calculate_jitter_mad(&scaled_samples);
            let diff = (scaled_jitter as i128 - (base_jitter * scale) as i128).abs();
            assert!(diff <= bounded_samples.len() as i128);

            // GAP-4: Prior-window spike detection at n = 5..=8 (non-terminal & terminal)
            let guard = AntiDebugStateGuard::acquire();
            guard.reset_clean(0x5555_1234, true);
            let baseline = [100u64, 300, 150, 350, 200, 120, 320, 180];
            let n_prior = ((input.scale_factor as usize) % 4) + 5; // 5..=8
            for &s in &baseline[..n_prior] {
                assert!(!evaluate_and_record_timing_sample(s, false));
            }
            for is_term in [false, true] {
                // Spike MUST be detected at n = 5..=8 without self-masking, and MUST NOT pollute
                // subsequent window evaluations!
                assert!(
                    evaluate_and_record_timing_sample(50_000, is_term),
                    "Spike missed at n={n_prior} (is_terminal={is_term})"
                );
                assert!(
                    evaluate_and_record_timing_sample(60_000, is_term),
                    "Prior spike polluted window at n={n_prior}"
                );
            }
            // Atomic CAS GOLDEN_MARKER_HASH initialization must be strictly non-zero and clean
            GOLDEN_MARKER_HASH.store(0, Ordering::SeqCst);
            assert!(!checkpoint_integrity_self_hash());
            assert_ne!(GOLDEN_MARKER_HASH.load(Ordering::SeqCst), 0);
            assert!(!checkpoint_integrity_self_hash());
        });
}

/// Feature 25: Bolero Anti-Debug Context, Null-Pointer Safety, INT3 Non-Involutory Latch & DRx Sanitization
#[test]
fn prop_anti_debug_drx_detection_and_sanitization() {
    check!()
        .with_arbitrary::<DrxContextEnsemble>()
        .with_iterations(64)
        .for_each(|input| {
            let guard = AntiDebugStateGuard::acquire();
            guard.reset_clean(0x4242_1337, true);

            // Null-pointer safety checks
            assert!(!unsafe { handle_debug_exception(std::ptr::null_mut()) });
            let mut ep_null_rec = EXCEPTION_POINTERS {
                ExceptionRecord: std::ptr::null_mut(),
                ContextRecord: std::ptr::null_mut(),
            };
            assert!(!unsafe { handle_debug_exception(&mut ep_null_rec) });

            let mut ctx: CONTEXT = unsafe { std::mem::zeroed() };
            ctx.Dr0 = input.dr0;
            ctx.Dr1 = input.dr1;
            ctx.Dr2 = input.dr2;
            ctx.Dr3 = input.dr3;
            ctx.Dr7 = input.dr7;
            ctx.Rax = input.rax;
            ctx.Rip = input.rip;

            let mut record: EXCEPTION_RECORD = unsafe { std::mem::zeroed() };
            record.ExceptionCode = input.exception_code;

            let mut ep = EXCEPTION_POINTERS {
                ExceptionRecord: &mut record,
                ContextRecord: &mut ctx,
            };

            let is_dr_active = input.dr0 != 0
                || input.dr1 != 0
                || input.dr2 != 0
                || input.dr3 != 0
                || (input.dr7 & !0x400) != 0;
            const EXCEPTION_SINGLE_STEP: u32 = 0x80000004;
            const EXCEPTION_BREAKPOINT: u32 = 0x80000003;

            let vm_key = get_current_vm_key();
            let expected_hb = (vm_key as u64).wrapping_mul(0x1337_1337);
            let is_authorized_hb = expected_hb != 0
                && input.dr7 != 0
                && (input.dr7 & 0x2000) == 0
                && input.dr0 == expected_hb
                && input.dr1 == 0
                && input.dr2 == 0
                && input.dr3 == 0;

            let mut shadow = ShadowDrxEngine::new(
                input.dr0, input.dr1, input.dr2, input.dr3, input.dr7, input.rax, input.rip,
            );

            let detected = unsafe { handle_debug_exception(&mut ep) };

            if input.exception_code == EXCEPTION_SINGLE_STEP {
                let model = exec_handle_single_step(
                    input.dr7, input.dr0, input.dr1, input.dr2, input.dr3, ctx.EFlags, vm_key,
                );
                assert_eq!(detected, model.0);
                assert_eq!(ctx.Dr7, model.1);
                assert_eq!(ctx.Dr0, model.2);
                assert_eq!(ctx.Dr1, model.3);
                assert_eq!(ctx.Dr2, model.4);
                assert_eq!(ctx.Dr3, model.5);
                assert_eq!(ctx.EFlags, model.6);
            }

            if input.exception_code == EXCEPTION_SINGLE_STEP && is_dr_active && !is_authorized_hb {
                if shadow.has_active_bps() {
                    let shadow_detected = shadow.transition_single_step();
                    assert_eq!(detected, shadow_detected);
                }
                assert!(detected);
                assert_eq!(ctx.Dr0, 0);
                assert_eq!(ctx.Dr1, 0);
                assert_eq!(ctx.Dr2, 0);
                assert_eq!(ctx.Dr3, 0);
                assert_eq!(ctx.Dr7, 0);
                assert_eq!(ctx.EFlags & 0x100, 0);
                assert_eq!(ctx.Rax, input.rax);
                assert_eq!(ctx.Rip, input.rip);
                assert_eq!(POISON_SEED.load(Ordering::SeqCst), 0xDEADC0DEBADC0DE);
                assert!(get_suspicion_score() > 0);

                // Second single-step on sanitized context must not retrigger
                assert!(!unsafe { handle_debug_exception(&mut ep) });
            } else if input.exception_code == EXCEPTION_BREAKPOINT {
                assert!(detected);
                // Repeated INT3 triggers (1..=6) must remain MSB-latched, != 0x42, and strictly advance
                let mut prev_k = get_current_encryption_key();
                assert_ne!(prev_k, 0x42);
                assert_ne!(prev_k & 0x80, 0);
                for _ in 0..5 {
                    assert!(unsafe { handle_debug_exception(&mut ep) });
                    let cur_k = get_current_encryption_key();
                    assert_ne!(cur_k, 0x42);
                    assert_ne!(cur_k & 0x80, 0);
                    assert_ne!(cur_k, prev_k);
                    prev_k = cur_k;
                }
                // Cross-check Verus INT3 latch companion
                let verus_step = exec_latch_enc_key_poison(0x42, input.exception_code);
                assert_ne!(verus_step, 0x42);
                assert_ne!(verus_step & 0x80, 0);
            } else {
                assert!(!detected);
                assert_eq!(ctx.Dr0, input.dr0);
                assert_eq!(ctx.Dr7, input.dr7);
            }

            // Explicit upper-bits Dr7 (R/W+LEN bits 16..31) + TF sanitization check
            let mut rogue_dr0 = input.dr0 | 0xDEAD_0001;
            if rogue_dr0 == expected_hb {
                rogue_dr0 ^= 0x1000;
            }
            let mut upper_rec: EXCEPTION_RECORD = unsafe { std::mem::zeroed() };
            upper_rec.ExceptionCode = EXCEPTION_SINGLE_STEP;
            let mut upper_ctx: CONTEXT = unsafe { std::mem::zeroed() };
            upper_ctx.Dr0 = rogue_dr0;
            upper_ctx.Dr7 = 0x0003_0001 | (input.dr7 & 0xFFFF_0000);
            upper_ctx.EFlags = 0x100;
            let mut upper_ep = EXCEPTION_POINTERS {
                ExceptionRecord: &mut upper_rec,
                ContextRecord: &mut upper_ctx,
            };
            assert!(unsafe { handle_debug_exception(&mut upper_ep) });
            assert_eq!(upper_ctx.Dr0, 0);
            assert_eq!(upper_ctx.Dr7, 0);
            assert_eq!(upper_ctx.EFlags & 0x100, 0);

            // Explicit GAP-2 checks:
            // (a) Dr7.GD (0x2000) with Dr0 == 0 AND with Dr0 == expected_hb MUST be detected & zeroed
            for dr0_val in [0u64, expected_hb] {
                guard.reset_clean(0x4242_1337, true);
                let mut gd_ctx: CONTEXT = unsafe { std::mem::zeroed() };
                gd_ctx.Dr0 = dr0_val;
                gd_ctx.Dr7 = 0x2000 | (input.dr7 & 1);
                let mut gd_ep = EXCEPTION_POINTERS {
                    ExceptionRecord: &mut upper_rec,
                    ContextRecord: &mut gd_ctx,
                };
                assert!(unsafe { handle_debug_exception(&mut gd_ep) });
                assert_eq!(gd_ctx.Dr0, 0);
                assert_eq!(gd_ctx.Dr7, 0);
            }

            // (b) Anomalous Dr7 = 0x1 with Dr0..3 == 0 & TF == 0 MUST be detected & zeroed
            guard.reset_clean(0x4242_1337, true);
            let mut l0_zero_ctx: CONTEXT = unsafe { std::mem::zeroed() };
            l0_zero_ctx.Dr7 = 0x1;
            let mut l0_ep = EXCEPTION_POINTERS {
                ExceptionRecord: &mut upper_rec,
                ContextRecord: &mut l0_zero_ctx,
            };
            assert!(unsafe { handle_debug_exception(&mut l0_ep) });
            assert_eq!(l0_zero_ctx.Dr7, 0);

            // (c) x86 reserved bit 10 (Dr7 = 0x400) alone with Dr0..3 == 0 & TF == 0 is clean
            guard.reset_clean(0x4242_1337, true);
            let mut res_ctx: CONTEXT = unsafe { std::mem::zeroed() };
            res_ctx.Dr7 = 0x400;
            let mut res_ep = EXCEPTION_POINTERS {
                ExceptionRecord: &mut upper_rec,
                ContextRecord: &mut res_ctx,
            };
            assert!(!unsafe { handle_debug_exception(&mut res_ep) });
            assert_eq!(res_ctx.Dr7, 0x400);

            // Explicit authorized heartbeat passthrough verification (Dr7.GD == 0)
            let mut hb_rec: EXCEPTION_RECORD = unsafe { std::mem::zeroed() };
            hb_rec.ExceptionCode = EXCEPTION_SINGLE_STEP;
            let mut hb_ctx: CONTEXT = unsafe { std::mem::zeroed() };
            hb_ctx.Dr0 = expected_hb;
            hb_ctx.Dr7 = 1;
            let mut hb_ep = EXCEPTION_POINTERS {
                ExceptionRecord: &mut hb_rec,
                ContextRecord: &mut hb_ctx,
            };
            assert!(!unsafe { handle_debug_exception(&mut hb_ep) });
        });
}

/// Feature 26: Bolero Anti-Debug PEB & Hull-Dobell Token Rotation Divergence (Live + Verus)
#[test]
fn prop_anti_debug_peb_flags_and_token_rotation_divergence() {
    check!()
        .with_arbitrary::<PebInspectionEnsemble>()
        .with_iterations(128)
        .for_each(|input| {
            let is_safe = ref_peb_safe(input.being_debugged, input.nt_global_flag);
            let expected_safe = (input.being_debugged == 0) && ((input.nt_global_flag & 0x70) == 0);
            assert_eq!(is_safe, expected_safe);

            if input.being_debugged == 0 {
                assert!(!ref_peb_safe(0, 0x10));
                assert!(!ref_peb_safe(0, 0x20));
                assert!(!ref_peb_safe(0, 0x40));
                assert!(ref_peb_safe(0, 0x00));
            }

            // Bijection, zero fixed points, zero 2-cycles across ALL tokens (including 0)
            for safe_flag in [false, true] {
                let s1 = step_detection_vector_token(input.initial_token, safe_flag);
                let s2 = step_detection_vector_token(s1, safe_flag);
                assert_eq!(s1, exec_rotate_dv_token(input.initial_token, safe_flag));
                assert_eq!(exec_inv_rotate_dv_token(s1, safe_flag), input.initial_token);
                assert_ne!(s1, input.initial_token);
                assert_ne!(s2, input.initial_token);
            }

            let steps = (input.sequence_len % 32) as usize + 1;
            let mut safe_traj = input.initial_token;
            let mut unsafe_traj = input.initial_token;
            for step in 1..=steps {
                safe_traj = ref_rotate_token(safe_traj, true);
                unsafe_traj = ref_rotate_token(unsafe_traj, false);
                assert_ne!(safe_traj, unsafe_traj, "Collision at step {step}");
            }

            let mut mixed_traj = ref_rotate_token(input.initial_token, false);
            for _ in 1..steps {
                mixed_traj = ref_rotate_token(mixed_traj, true);
            }
            assert_ne!(mixed_traj, safe_traj);
        });
}

/// F10 Live Harness 4: Runtime `DetectionVector` keyed checksum, tamper detection, and global mutex recovery
#[test]
fn prop_anti_debug_detection_vector_runtime() {
    check!()
        .with_arbitrary::<u32>()
        .with_iterations(32)
        .for_each(|seed| {
            let guard = AntiDebugStateGuard::acquire();
            guard.reset_clean(*seed, true);

            let mut dv = DetectionVector::new_with_seed(*seed);
            assert!(dv.verify_integrity());
            assert_eq!(
                compute_token_checksum(dv.token),
                exec_compute_token_checksum(dv.token)
            );
            assert_eq!(
                exec_inv_token_checksum(compute_token_checksum(dv.token)),
                dv.token
            );

            let mut last_token = dv.token;
            let rotation_count = ((*seed % 20) + 5) as usize;
            for step in 0..rotation_count {
                assert!(dv.verify_and_rotate(), "step {step}");
                assert!(dv.verify_integrity(), "checksum mismatch at step {step}");
                assert_ne!(dv.token, last_token);
                last_token = dv.token;
            }

            // In-memory tamper without checksum update must be detected and raise suspicion
            dv.token ^= 0x1000_0001;
            assert!(!dv.verify_integrity());
            let score_before = get_suspicion_score();
            assert!(dv.verify_and_rotate());
            assert!(dv.verify_integrity());
            assert!(get_suspicion_score() > score_before);

            // Global DetectionVector integrity check
            assert!(verify_global_detection_vector_integrity());
            let dv_alt = DetectionVector::new_with_seed(seed.wrapping_add(0x1337_BEEF));
            assert_ne!(dv.token, dv_alt.token);
        });
}

/// F10 Live Harness 5: Coupled `SecretCommitment` + `Protector::verify_secret` and
/// `anti_debug::encrypt_data`/`decrypt_data` (`sha256_ctr_xor`) across arbitrary seeds,
/// wrong secrets, single/symmetric key corruption, `POISON_SEED` tampering, and suspicion `> 50`.
#[test]
fn prop_anti_debug_coupled_verify_and_stream_cipher() {
    check!()
        .with_arbitrary::<(u32, u8, u8, Vec<u8>)>()
        .with_iterations(16)
        .for_each(|(seed, enc_bad, vm_bad, payload)| {
            let guard = AntiDebugStateGuard::acquire();
            guard.reset_clean(*seed, true);
            let protector = Protector::new(*seed);
            // Reset clean after Protector::new one-time init
            guard.reset_clean(*seed, true);

            let salt = *b"ad-verify-salt01";
            let ctx = *b"ad-verify-ctx-01";
            let secret = b"FDBG-ANTIDEBUG-TEST-SECRET-32CHR";
            let commitment = SecretCommitment::from_secret(secret, salt, ctx, 4);
            let sealed = seal_with_secret(
                secret,
                &commitment,
                *b"ad-nonce-16bytes",
                b"ad-aad",
                b"capability-unlocked-secret",
            );

            // Clean verification yields VerifiedCapability that unseals payload
            let cap = protector
                .verify_secret(secret, &commitment)
                .expect("clean secret must verify");
            assert_eq!(
                cap.unseal_authenticated(&sealed).as_deref(),
                Ok(b"capability-unlocked-secret".as_slice())
            );
            assert!(matches!(
                protector.verify_secret(b"wrong-secret-candidate-32-bytes!", &commitment),
                Err(VerificationError::InvalidCredential)
            ));

            // Cross-check Verus constant-time 32-byte eq and coupled gate specs
            let cand_ok = commitment.compute_candidate_digest(secret);
            let cand_bad = commitment.compute_candidate_digest(b"wrong");
            assert!(exec_constant_time_eq_32(
                &cand_ok,
                &commitment.expected_digest
            ));
            assert!(!exec_constant_time_eq_32(
                &cand_bad,
                &commitment.expected_digest
            ));
            assert_eq!(exec_coupled_verify_gate(0, 0, 0, false, true), 0);
            assert_eq!(exec_coupled_verify_gate(1, 0, 0, true, true), 3);
            assert_eq!(exec_coupled_verify_gate(1, 0, 0, false, false), 4);

            // Single & symmetric dual-key corruption must fail with RuntimeStatePoisoned
            if *enc_bad != 0x42 {
                GLOBAL_ENCRYPTION_KEY.store(*enc_bad, Ordering::SeqCst);
                assert!(matches!(
                    protector.verify_secret(secret, &commitment),
                    Err(VerificationError::RuntimeStatePoisoned)
                ));
                GLOBAL_ENCRYPTION_KEY.store(0x42, Ordering::SeqCst);
            }
            if *vm_bad != 0x42 {
                GLOBAL_VIRTUAL_MACHINE_KEY.store(*vm_bad, Ordering::SeqCst);
                assert!(matches!(
                    protector.verify_secret(secret, &commitment),
                    Err(VerificationError::RuntimeStatePoisoned)
                ));
                GLOBAL_ENCRYPTION_KEY.store(*vm_bad, Ordering::SeqCst);
                assert!(matches!(
                    protector.verify_secret(secret, &commitment),
                    Err(VerificationError::RuntimeStatePoisoned)
                ));
                GLOBAL_ENCRYPTION_KEY.store(0x42, Ordering::SeqCst);
                GLOBAL_VIRTUAL_MACHINE_KEY.store(0x42, Ordering::SeqCst);
            }

            // Stream cipher roundtrip when clean & divergence when poisoned
            let ct = encrypt_data(payload);
            assert_eq!(ct.len(), payload.len());
            assert_eq!(&decrypt_data(&ct), payload);

            // Poison seed corruption must fail verification and diverge stream decryption
            let clean_poison = (get_base_seed() as u64) ^ 0xCAFE_BABE_1337_BEEF;
            POISON_SEED.store(clean_poison ^ 1, Ordering::SeqCst);
            assert!(matches!(
                protector.verify_secret(secret, &commitment),
                Err(VerificationError::RuntimeStatePoisoned)
            ));
            if !payload.is_empty() {
                assert_ne!(&decrypt_data(&ct), payload);
            }
            POISON_SEED.store(clean_poison, Ordering::SeqCst);

            // Suspicion > 50 must fail verification
            global_state::add_suspicion(global_state::DetectionSeverity::High);
            global_state::add_suspicion(global_state::DetectionSeverity::High);
            assert!(get_suspicion_score() > 50);
            assert!(matches!(
                protector.verify_secret(secret, &commitment),
                Err(VerificationError::RuntimeStatePoisoned)
            ));
        });
}

/// F10 Live Harness 6: Early-bird TLS poison retention across `initialize_veh_protection()`.
#[test]
fn prop_anti_debug_tls_early_bird_poison_retention() {
    check!()
        .with_arbitrary::<(u32, bool)>()
        .with_iterations(16)
        .for_each(|&(seed, detected)| {
            let guard = AntiDebugStateGuard::acquire();
            guard.reset_clean(seed, false);
            let expected_clean = (get_base_seed() as u64) ^ 0xCAFE_BABE_1337_BEEF;

            apply_tls_early_bird_result(detected);
            initialize_veh_protection();

            if detected {
                assert_ne!(POISON_SEED.load(Ordering::SeqCst), 0);
                assert_ne!(POISON_SEED.load(Ordering::SeqCst), expected_clean);
                assert_ne!(get_current_encryption_key(), 0x42);
                assert_ne!(get_current_vm_key(), 0x42);
                assert_eq!(PRE_INIT_SUSPICION.load(Ordering::SeqCst), 0);
                assert!(reconstruct_threat_score() > 0);
            } else {
                assert_eq!(POISON_SEED.load(Ordering::SeqCst), expected_clean);
                assert_eq!(get_current_encryption_key(), 0x42);
                assert_eq!(get_current_vm_key(), 0x42);
                assert_eq!(reconstruct_threat_score(), 0);
            }
        });
}

/// F10 Live Harness 7: Case-insensitive driver blacklist matching & leak-free OS driver/device scans.
#[test]
fn prop_anti_debug_driver_and_device_blacklist_matching() {
    check!()
        .with_arbitrary::<String>()
        .with_iterations(32)
        .for_each(|candidate| {
            let guard = AntiDebugStateGuard::acquire();
            guard.reset_clean(0xABCD_1234, true);

            assert!(is_driver_name_blacklisted("vboxguest.sys"));
            assert!(is_driver_name_blacklisted("VBOXGUEST.SYS"));
            assert!(is_driver_name_blacklisted("X64DBG.SYS"));
            assert!(!is_driver_name_blacklisted("ntoskrnl.exe"));

            let expected = matches!(
                candidate.to_ascii_lowercase().as_str(),
                "vboxguest.sys"
                    | "vmmouse.sys"
                    | "vboxsf.sys"
                    | "vboxvideo.sys"
                    | "vmsrvc.sys"
                    | "vmtools.sys"
                    | "wineusa.sys"
                    | "titanhide.sys"
                    | "x64dbg.sys"
                    | "processhacker.sys"
                    | "dbk64.sys"
                    | "dbk32.sys"
            );
            assert_eq!(is_driver_name_blacklisted(candidate), expected);

            // Repeated check_drivers / check_device_drivers calls must execute cleanly without handle leaks
            let _ = check_drivers();
            let _ = check_device_drivers();
            let _ = anti_debug::check_idt();
        });
}

/// F10 Live Harness 8 (GAP-3): `erase_pe_header_at` bounds, `VirtualQuery` multi-region validation,
/// unaligned `e_lfanew = 65`, `0x10_0000`, `0xFF0` page-straddling into `PAGE_NOACCESS`, invalid magic,
/// insufficient `SizeOfHeaders`, and full `e_lfanew + 264` erasure on valid `PAGE_READONLY` mock PEs.
#[test]
fn prop_anti_debug_erase_pe_header_at_safety() {
    use windows::Win32::System::Memory::{
        VirtualAlloc, VirtualFree, VirtualProtect, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE,
        PAGE_NOACCESS, PAGE_PROTECTION_FLAGS, PAGE_READONLY, PAGE_READWRITE,
    };

    struct MockPeAllocGuard {
        ptr: *mut std::ffi::c_void,
    }
    impl MockPeAllocGuard {
        fn alloc(size: usize) -> Option<Self> {
            let ptr = unsafe { VirtualAlloc(None, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
            if ptr.is_null() {
                None
            } else {
                Some(Self { ptr })
            }
        }
    }
    impl Drop for MockPeAllocGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                unsafe {
                    let _ = VirtualFree(self.ptr, 0, MEM_RELEASE);
                }
            }
        }
    }

    let populate_pe = |slice: &mut [u8], lfanew: usize, magic: u16, size_of_headers: u32| {
        slice.fill(0xAA);
        slice[0] = 0x4D;
        slice[1] = 0x5A;
        slice[0x3C..0x40].copy_from_slice(&(lfanew as i32).to_le_bytes());
        if lfanew + 264 <= slice.len() {
            slice[lfanew..lfanew + 4].copy_from_slice(&0x0000_4550u32.to_le_bytes());
            slice[lfanew + 0x18..lfanew + 0x1A].copy_from_slice(&magic.to_le_bytes());
            slice[lfanew + 0x54..lfanew + 0x58].copy_from_slice(&size_of_headers.to_le_bytes());
        }
    };

    check!()
        .with_arbitrary::<u16>()
        .with_iterations(32)
        .for_each(|&bad_magic_raw| {
            // Null & unmapped bases must be safely ignored
            unsafe {
                erase_pe_header_at(std::ptr::null_mut());
                erase_pe_header_at(0x1000 as *mut u8);
            }

            let Some(alloc) = MockPeAllocGuard::alloc(0x2000) else {
                return;
            };
            let base = alloc.ptr as *mut u8;
            let page2 = (alloc.ptr as usize + 0x1000) as *mut std::ffi::c_void;
            let mut old = PAGE_PROTECTION_FLAGS(0);
            unsafe {
                let _ = VirtualProtect(page2, 0x1000, PAGE_NOACCESS, &mut old);
            }

            let page1 = unsafe { std::slice::from_raw_parts_mut(base, 0x1000) };

            // 1. e_lfanew = 0x10_0000 (past 1-page VirtualAlloc) must NOT crash
            populate_pe(page1, 0x80, 0x020B, 0x400);
            page1[0x3C..0x40].copy_from_slice(&0x10_0000i32.to_le_bytes());
            unsafe { erase_pe_header_at(base) };
            assert_eq!(page1[0], 0x4D);

            // 2. e_lfanew = 0xFF0 (page-straddling into PAGE_NOACCESS) must NOT crash
            populate_pe(page1, 0x80, 0x020B, 0x1400);
            page1[0x3C..0x40].copy_from_slice(&0x0FF0i32.to_le_bytes());
            unsafe { erase_pe_header_at(base) };
            assert_eq!(page1[0], 0x4D);

            // 3. Invalid optional_header.magic != 0x020B must NOT erase
            let bad_magic = if bad_magic_raw == 0x020B {
                0x010B
            } else {
                bad_magic_raw
            };
            populate_pe(page1, 0x80, bad_magic, 0x400);
            unsafe { erase_pe_header_at(base) };
            assert_eq!(page1[0], 0x4D);

            // 4. e_lfanew + 264 > size_of_headers must NOT erase
            populate_pe(page1, 0x80, 0x020B, 0x80 + 263);
            unsafe { erase_pe_header_at(base) };
            assert_eq!(page1[0], 0x4D);

            // 5. Unaligned e_lfanew = 65 must erase cleanly without alignment panic!
            populate_pe(page1, 65, 0x020B, 0x400);
            unsafe { erase_pe_header_at(base) };
            let wipe = pe_nt_header_wipe_size();
            assert!(page1[..65 + wipe].iter().all(|&b| b == 0));
            assert_eq!(page1[65 + wipe], 0xAA);

            // 6. Valid e_lfanew = 0x80 on PAGE_READONLY wipes full 0x80 + 264 bytes and restores PAGE_READONLY
            populate_pe(page1, 0x80, 0x020B, 0x400);
            unsafe {
                let _ = VirtualProtect(alloc.ptr, 0x1000, PAGE_READONLY, &mut old);
                erase_pe_header_at(base);
                let _ = VirtualProtect(alloc.ptr, 0x1000, PAGE_READWRITE, &mut old);
                assert_eq!(old, PAGE_READONLY);
            }
            assert!(page1[..0x80 + wipe].iter().all(|&b| b == 0));
            assert_eq!(page1[0x80 + wipe], 0xAA);
        });
}

/// F10 Live Harness 9 (GAP-11): Verifies lock-free seqlock + thread-ID-owned `DV_LOCK_OWNER` /
/// `DV_SEQ` recovery under live OS VEH `ExitThread(0)` (hardware write watchpoint during
/// `init_global_detection_vector` / `reset_global_detection_vector`, execute BP during
/// `verify_global_detection_vector_integrity`, and non-owner preservation) alongside Verus
/// `exec_release_dv_lock_if_owned` / `exec_dv_snapshot_read` cross-checks.
#[test]
fn prop_anti_debug_detection_vector_seqlock_recovery_under_veh() {
    use std::sync::atomic::AtomicBool;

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
        fn RemoveVectoredExceptionHandler(handle: *mut std::ffi::c_void) -> u32;
    }

    struct LocalVehGuard(*mut std::ffi::c_void);
    impl Drop for LocalVehGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = RemoveVectoredExceptionHandler(self.0);
                }
            }
        }
    }

    unsafe extern "system" fn dv_init_watchpoint_worker(_: *mut std::ffi::c_void) -> u32 {
        init_global_detection_vector(0x1337);
        0
    }

    unsafe extern "system" fn dv_reset_watchpoint_worker(_: *mut std::ffi::c_void) -> u32 {
        reset_global_detection_vector();
        0
    }

    unsafe extern "system" fn dv_verify_bp_worker(_: *mut std::ffi::c_void) -> u32 {
        let verify_fn =
            std::hint::black_box(verify_global_detection_vector_integrity as fn() -> bool);
        let token_fn = std::hint::black_box(get_current_token as fn() -> u64);
        let _ = verify_fn();
        let _ = token_fn();
        0
    }

    unsafe extern "system" fn non_owner_veh_worker(_: *mut std::ffi::c_void) -> u32 {
        initialize_veh_protection();
        0
    }

    unsafe extern "system" fn post_verify_secret_worker(_: *mut std::ffi::c_void) -> u32 {
        let p = Protector::new(0x1337);
        let c = SecretCommitment::from_secret(
            b"veh-probe-secret",
            *b"veh-salt-16bytes",
            *b"veh-ctx--16bytes",
            1,
        );
        let _ = p.verify_secret(b"veh-probe-secret", &c);
        0
    }

    unsafe extern "system" fn post_encrypt_decrypt_worker(_: *mut std::ffi::c_void) -> u32 {
        let ct = encrypt_data(b"gap11_probe_payload");
        let _ = decrypt_data(&ct);
        0
    }

    unsafe extern "system" fn post_verify_worker(_: *mut std::ffi::c_void) -> u32 {
        let _ = verify_global_detection_vector_integrity();
        let _ = get_current_token();
        0
    }

    unsafe extern "system" fn post_reinit_worker(_: *mut std::ffi::c_void) -> u32 {
        init_global_detection_vector(0x5678);
        assert!(verify_global_detection_vector_integrity());
        0
    }

    if let Ok(child_mode) = std::env::var("FUCKDEBUG_DV_VEH_CHILD") {
        check!().with_iterations(1).for_each(|_| {
            let veh_handle = unsafe { AddVectoredExceptionHandler(1, Some(master_veh_handler)) };
            assert!(!veh_handle.is_null());
            let _veh_guard = LocalVehGuard(veh_handle);

            initialize_veh_protection();
            decoy_system::init_decoy_system();
            reset_global_detection_vector();

            if child_mode == "reset_watchpoint" || child_mode == "verify_bp" {
                init_global_detection_vector(0x2222);
            }

            if child_mode == "non_owner" {
                with_detection_vector_write_lock(|| unsafe {
                    let mut tid = 0u32;
                    let h = CreateThread(
                        std::ptr::null(),
                        0,
                        non_owner_veh_worker,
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
                    assert_eq!(wait_res, 0);
                    assert_ne!(got, 0);
                    assert_eq!(exit_code, 0);

                    // Non-owning thread exiting via VEH ExitThread(0) MUST NOT clear our lock;
                    // a competing try_acquire via executive release check or normal release works after Drop.
                });
                // Now lock is released via Drop; subsequent init must succeed immediately
                init_global_detection_vector(0x9999);
                assert!(verify_global_detection_vector_integrity());
                assert_eq!(get_detection_vector_seq() & 1, 0);
                return;
            }

            let (worker_fn, dr0, dr7): (
                unsafe extern "system" fn(*mut std::ffi::c_void) -> u32,
                u64,
                u64,
            ) = match child_mode.as_str() {
                "init_watchpoint" => (
                    dv_init_watchpoint_worker,
                    detection_vector_token_addr() as u64,
                    0x000D_0001,
                ),
                "reset_watchpoint" => (
                    dv_reset_watchpoint_worker,
                    detection_vector_token_addr() as u64,
                    0x000D_0001,
                ),
                "verify_bp" => (
                    dv_verify_bp_worker,
                    verify_global_detection_vector_integrity as *const () as usize as u64,
                    0x0000_0001,
                ),
                other => panic!("Unknown FUCKDEBUG_DV_VEH_CHILD mode: {other}"),
            };

            unsafe {
                let mut tid = 0u32;
                let h = CreateThread(
                    std::ptr::null(),
                    0,
                    worker_fn,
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
                tctx.Dr0 = dr0;
                tctx.Dr1 = 0;
                tctx.Dr2 = 0;
                tctx.Dr3 = 0;
                tctx.Dr7 = dr7;
                assert_ne!(SetThreadContext(h, &tctx), 0);
                assert_ne!(ResumeThread(h), u32::MAX);

                let watch_wait = WaitForSingleObject(h, 5000);
                let mut watch_exit = 0xFFFF_FFFFu32;
                let watch_got = GetExitCodeThread(h, &mut watch_exit);
                let _ = CloseHandle(h);
                assert_eq!(watch_wait, 0, "DV VEH worker timed out (mode={child_mode})");
                assert_ne!(watch_got, 0);
                assert_eq!(watch_exit, 0);

                // Even DV_SEQ parity must be restored immediately after VEH ExitThread(0)
                assert_eq!(
                    get_detection_vector_seq() & 1,
                    0,
                    "DV_SEQ remained odd after VEH ExitThread(0) (mode={child_mode})"
                );

                for (label, post_fn) in [
                    (
                        "verify_secret",
                        post_verify_secret_worker
                            as unsafe extern "system" fn(*mut std::ffi::c_void) -> u32,
                    ),
                    ("encrypt_decrypt", post_encrypt_decrypt_worker),
                    ("verify_dv", post_verify_worker),
                    ("reinit_dv", post_reinit_worker),
                ] {
                    let mut ptid = 0u32;
                    let ph = CreateThread(
                        std::ptr::null(),
                        0,
                        post_fn,
                        std::ptr::null_mut(),
                        0,
                        &mut ptid,
                    );
                    assert!(!ph.is_null());
                    let pwait = WaitForSingleObject(ph, 1000);
                    let mut pexit = 0xFFFF_FFFFu32;
                    let pgot = GetExitCodeThread(ph, &mut pexit);
                    let _ = CloseHandle(ph);
                    assert_eq!(
                        pwait,
                        0,
                        "Post-VEH {label} hung / deadlocked (mode={child_mode}, seq={})",
                        get_detection_vector_seq()
                    );
                    assert_ne!(pgot, 0);
                    assert_eq!(pexit, 0);
                    assert_eq!(get_detection_vector_seq() & 1, 0);
                }
            }
        });
        return;
    }

    let current_exe = std::env::current_exe().expect("Acquire test binary path");
    let child_ran = AtomicBool::new(false);
    check!()
        .with_arbitrary::<(u32, u64, u32, u32, u64, u64, bool)>()
        .with_iterations(48)
        .for_each(|&(owner, seq, cur_raw, next_raw, token, bad_checksum, init)| {
            let cur_tid = if cur_raw == 0 { 1 } else { cur_raw };
            let next_tid = if next_raw == 0 { 2 } else { next_raw };

            // 1. Cross-check Verus owner-guarded DV_LOCK_OWNER + DV_SEQ recovery model
            let (released, next_owner, next_seq) =
                exec_release_dv_lock_if_owned(owner, seq, cur_tid);
            let acq_after = exec_dv_lock_try_acquire(next_owner, next_tid);
            if owner == cur_tid {
                assert!(released);
                assert_eq!(next_owner, 0);
                assert_eq!(next_seq & 1, 0);
                assert_eq!(acq_after, (true, next_tid));
            } else {
                assert!(!released);
                assert_eq!(next_owner, owner);
                assert_eq!(next_seq, seq);
                if owner == 0 {
                    assert_eq!(acq_after, (true, next_tid));
                } else {
                    assert_eq!(acq_after, (false, owner));
                }
            }

            // 2. Cross-check Verus seqlock snapshot read model
            let expected_cs = exec_compute_token_checksum(token);
            assert_eq!(
                exec_dv_snapshot_read(false, token, bad_checksum),
                (0xDEADBEEF_CAFEBABE, true)
            );
            assert_eq!(
                exec_dv_snapshot_read(true, token, expected_cs),
                (token, true)
            );
            if bad_checksum != expected_cs {
                assert_eq!(
                    exec_dv_snapshot_read(true, token, bad_checksum),
                    (token, false)
                );
            }

            // 3. Live runtime zero-stale & even-seq invariant
            let guard = AntiDebugStateGuard::acquire();
            guard.reset_clean(cur_tid, init);
            assert_eq!(get_detection_vector_seq() & 1, 0);
            if init {
                assert!(verify_global_detection_vector_integrity());
            } else {
                assert_eq!(get_current_token(), 0xDEADBEEF_CAFEBABE);
                assert!(verify_global_detection_vector_integrity());
            }

            // 4. Isolated live VEH ExitThread(0) child probes
            if !child_ran.swap(true, Ordering::SeqCst) {
                for mode in [
                    "init_watchpoint",
                    "reset_watchpoint",
                    "verify_bp",
                    "non_owner",
                ] {
                    let output = std::process::Command::new(&current_exe)
                        .arg("bolero_harnesses::test_anti_debug::prop_anti_debug_detection_vector_seqlock_recovery_under_veh")
                        .arg("--exact")
                        .env("FUCKDEBUG_DV_VEH_CHILD", mode)
                        .output()
                        .expect("spawn DV VEH child probe");
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    assert!(
                        output.status.success() && stdout.contains("1 passed"),
                        "Live DV VEH child probe ({mode}) failed: {:?}\nstdout:\n{}\nstderr:\n{}",
                        output.status.code(),
                        stdout,
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
            }
        });
}

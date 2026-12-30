//! Bolero Property-Based Testing Harness: Global State & Suspicion Mesh
//! Target Module: test_global_state.rs
//! Covers: Features 18, 19, 20, 21 (Suspicion Scattering, Zero-Memory Defense, SipHash Integrity,
//! Time Decay, Pre-Init TLS Poison Retention, Reseed Coherence & Non-Involutory Dump Poisoning)

use arbitrary::Arbitrary;
use bolero::check;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};

use crate::protector::global_state::{
    add_suspicion, compute_decay_points, get_shard_mask, get_shard_rotation_shift,
    get_suspicion_score, initialize_veh_protection, is_system_under_heavy_load,
    poison_encryption_on_dump_attempt, recalculate_global_integrity, reconstruct_threat_score,
    trigger_silent_poisoning, try_add_suspicion, validate_global_integrity, with_integrity_lock,
    DetectionSeverity, DIAGNOSTIC_MODE, GLOBAL_ENCRYPTION_KEY, GLOBAL_INTEGRITY_HASH,
    GLOBAL_LAST_DECAY_TIME, GLOBAL_SIPHASH_V0, GLOBAL_SIPHASH_V1, GLOBAL_SIPHASH_V2,
    GLOBAL_SIPHASH_V3, GLOBAL_STATE_INITIALIZED, GLOBAL_VIRTUAL_MACHINE_KEY, LAST_VM_HEARTBEAT,
    PENDING_VEH_SUSPICION, POISON_SEED, PRE_INIT_SUSPICION, SUSPICION_SHARDS,
    TRIGGERED_CHECKPOINTS,
};
use crate::protector::pe_integrity::INTEGRITY_TOKEN;
use crate::protector::seed_orchestrator::{get_base_seed, SeedOrchestrator};
use crate::verus_proofs::global_state_invariants::{
    exec_drain_on_lock_acquire, exec_init_veh_state, exec_poison_enc_key_step,
    exec_poison_seed_dump_step, exec_soft_corruption_delay_ms, exec_thread_lock_release_if_owned,
    exec_thread_lock_try_acquire, exec_try_add_suspicion,
};

static SUITE_MUTEX: &'static std::sync::Mutex<()> =
    crate::bolero_harnesses::isolation::SUITE_STATE_MUTEX_REF;

/// Complete RAII Guard preserving and restoring ALL global state atomics across tests.
struct GlobalStateRestoreGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
    shards: [u32; 128],
    integrity_hash: u64,
    last_decay: u64,
    initialized: bool,
    poison_seed: u64,
    enc_key: u8,
    vm_key: u8,
    diagnostic_mode: bool,
    siphash_v0: u64,
    siphash_v1: u64,
    siphash_v2: u64,
    siphash_v3: u64,
    checkpoints: [u32; 8],
    pre_init_suspicion: u32,
    pending_veh_suspicion: u32,
    trip_latched: bool,
    integrity_token: u64,
    last_vm_heartbeat: u64,
}

impl GlobalStateRestoreGuard {
    fn acquire() -> Self {
        let lock = SUITE_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let mut shards = [0u32; 128];
        for (i, slot) in shards.iter_mut().enumerate() {
            *slot = SUSPICION_SHARDS[i].load(Ordering::SeqCst);
        }
        let mut checkpoints = [0u32; 8];
        for (i, slot) in checkpoints.iter_mut().enumerate() {
            *slot = TRIGGERED_CHECKPOINTS[i].load(Ordering::SeqCst);
        }
        Self {
            _lock: lock,
            shards,
            integrity_hash: GLOBAL_INTEGRITY_HASH.load(Ordering::SeqCst),
            last_decay: GLOBAL_LAST_DECAY_TIME.load(Ordering::SeqCst),
            initialized: GLOBAL_STATE_INITIALIZED.load(Ordering::SeqCst),
            poison_seed: POISON_SEED.load(Ordering::SeqCst),
            enc_key: GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst),
            vm_key: GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst),
            diagnostic_mode: DIAGNOSTIC_MODE.load(Ordering::SeqCst),
            siphash_v0: GLOBAL_SIPHASH_V0.load(Ordering::SeqCst),
            siphash_v1: GLOBAL_SIPHASH_V1.load(Ordering::SeqCst),
            siphash_v2: GLOBAL_SIPHASH_V2.load(Ordering::SeqCst),
            siphash_v3: GLOBAL_SIPHASH_V3.load(Ordering::SeqCst),
            checkpoints,
            pre_init_suspicion: PRE_INIT_SUSPICION.load(Ordering::SeqCst),
            pending_veh_suspicion: PENDING_VEH_SUSPICION.load(Ordering::SeqCst),
            trip_latched: crate::protector::global_state::is_poison_latched(),
            integrity_token: INTEGRITY_TOKEN.load(Ordering::SeqCst),
            last_vm_heartbeat: LAST_VM_HEARTBEAT.load(Ordering::SeqCst),
        }
    }
}

impl Drop for GlobalStateRestoreGuard {
    fn drop(&mut self) {
        for (i, &val) in self.shards.iter().enumerate() {
            SUSPICION_SHARDS[i].store(val, Ordering::SeqCst);
        }
        for (i, &val) in self.checkpoints.iter().enumerate() {
            TRIGGERED_CHECKPOINTS[i].store(val, Ordering::SeqCst);
        }
        PRE_INIT_SUSPICION.store(self.pre_init_suspicion, Ordering::SeqCst);
        PENDING_VEH_SUSPICION.store(self.pending_veh_suspicion, Ordering::SeqCst);
        GLOBAL_LAST_DECAY_TIME.store(self.last_decay, Ordering::SeqCst);
        GLOBAL_INTEGRITY_HASH.store(self.integrity_hash, Ordering::SeqCst);
        POISON_SEED.store(self.poison_seed, Ordering::SeqCst);
        GLOBAL_ENCRYPTION_KEY.store(self.enc_key, Ordering::SeqCst);
        GLOBAL_VIRTUAL_MACHINE_KEY.store(self.vm_key, Ordering::SeqCst);
        DIAGNOSTIC_MODE.store(self.diagnostic_mode, Ordering::SeqCst);
        GLOBAL_SIPHASH_V0.store(self.siphash_v0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V1.store(self.siphash_v1, Ordering::SeqCst);
        GLOBAL_SIPHASH_V2.store(self.siphash_v2, Ordering::SeqCst);
        GLOBAL_SIPHASH_V3.store(self.siphash_v3, Ordering::SeqCst);
        GLOBAL_STATE_INITIALIZED.store(self.initialized, Ordering::SeqCst);
        INTEGRITY_TOKEN.store(self.integrity_token, Ordering::SeqCst);
        LAST_VM_HEARTBEAT.store(self.last_vm_heartbeat, Ordering::SeqCst);
        crate::protector::global_state::set_trip_latch_for_tests(self.trip_latched);
    }
}

/// Independent pure reference for 64-bit pair map generation
#[inline(always)]
pub fn mix_seed_to_u64_ref(seed: u32) -> u64 {
    let mut x = seed as u64;
    x = x.wrapping_mul(0x9E3779B97F4A7C15);
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58476D1CE4E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D049BB133111EB);
    x ^= x >> 31;
    x
}

/// Independent pure reference for Active vs Decoy shard classification
#[inline(always)]
pub fn is_active_shard_ref(index: usize, pair_map: u64) -> bool {
    if index >= 128 {
        return false;
    }
    let pair_index = index / 2;
    let is_second = (index % 2) == 1;
    let bit_value = ((pair_map >> pair_index) & 1) == 1;
    is_second == bit_value
}

/// Feature 18 & 19: 128-Shard Active/Decoy Exact 64/64 Partition Invariant
#[test]
fn prop_shard_partition_exact_64_active_64_decoy() {
    check!().with_arbitrary::<u32>().for_each(|seed| {
        let pair_map = mix_seed_to_u64_ref(*seed);
        let mut active_count = 0;
        let mut decoy_count = 0;

        for pair_idx in 0..64 {
            let s0 = pair_idx * 2;
            let s1 = pair_idx * 2 + 1;
            let a0 = is_active_shard_ref(s0, pair_map);
            let a1 = is_active_shard_ref(s1, pair_map);

            // Invariant 1: Mutual exclusion within pair
            assert!(
                a0 ^ a1,
                "Pair {} violated mutual exclusion for seed {:#X}",
                pair_idx,
                seed
            );

            if a0 {
                active_count += 1;
            } else {
                decoy_count += 1;
            }
            if a1 {
                active_count += 1;
            } else {
                decoy_count += 1;
            }
        }

        // Invariant 2: Total exact count
        assert_eq!(active_count, 64, "Active shards != 64 for seed {:#X}", seed);
        assert_eq!(decoy_count, 64, "Decoy shards != 64 for seed {:#X}", seed);

        // Invariant 3: Bitwise partition sensitivity
        if *seed != 0 {
            let perturbed_map = mix_seed_to_u64_ref(seed ^ 0x55555555);
            assert_ne!(
                pair_map, perturbed_map,
                "Distinct seeds produced identical pair maps"
            );
        }
    });
}

/// Feature 18: Additive Scattering Conservation & Suspicion Mesh Isolation
#[test]
fn prop_additive_scattering_conservation_math() {
    check!().with_arbitrary::<u8>().for_each(|sev_idx| {
        let _guard = GlobalStateRestoreGuard::acquire();
        initialize_veh_protection();

        let score_before = reconstruct_threat_score();

        let severity = match sev_idx % 4 {
            0 => DetectionSeverity::Low,
            1 => DetectionSeverity::Medium,
            2 => DetectionSeverity::High,
            _ => DetectionSeverity::Critical,
        };

        add_suspicion(severity);
        let score_after = reconstruct_threat_score();

        // Invariant 1: Monotonic strictly positive increase
        assert!(
            score_after > score_before,
            "Threat score failed to increase on add_suspicion (before={}, after={})",
            score_before,
            score_after
        );

        // Invariant 2: Additive conservation matching debug/release scaling
        let expected_added = if cfg!(debug_assertions) {
            let mut amt = severity.score() / 2;
            if amt == 0 {
                amt = 1;
            }
            amt
        } else {
            severity.score()
        };
        assert_eq!(
            score_after.saturating_sub(score_before),
            expected_added,
            "Additive conservation violated for severity {:?}",
            severity
        );

        // Invariant 3: SipHash integrity coherence after addition
        assert!(
            validate_global_integrity(),
            "Dynamic SipHash integrity invalidated after genuine suspicion addition"
        );
    });
}

/// Feature 19: Zero-Memory Self-Defense Honeytrap Invariant
#[test]
fn prop_zero_memory_self_defense_honeytrap() {
    check!().with_arbitrary::<u32>().for_each(|seed| {
        let _guard = GlobalStateRestoreGuard::acquire();
        initialize_veh_protection();

        // Zero out all 128 suspicion shards (simulating debugger or memory-scrub attack)
        for shard in SUSPICION_SHARDS.iter() {
            shard.store(0, Ordering::SeqCst);
        }

        // Invariant 1: Reconstructed score exceeds honeytrap ceiling (> 500)
        let zeroed_threat = reconstruct_threat_score();
        assert!(
            zeroed_threat > 500,
            "Zero-memory threat score was {} (expected > 500) for seed {:#X}",
            zeroed_threat,
            seed
        );

        // Invariant 2: get_suspicion_score emits maximum alarm 0xFFFFFFFF
        let alarm_score = get_suspicion_score();
        assert_eq!(
            alarm_score, 0xFFFFFFFF,
            "get_suspicion_score failed to emit 0xFFFFFFFF alarm under zero-memory attack"
        );
    });
}

/// Feature 18: Shard Encoding and Decoding Round-Trip Identity
#[test]
fn prop_shard_encoding_roundtrip_identity() {
    check!()
        .with_arbitrary::<(u32, usize)>()
        .for_each(|(val, idx_raw)| {
            let idx = idx_raw % 128;
            let mask = get_shard_mask(idx);
            let shift = (idx % 32) as u32;

            let encoded = val.rotate_left(shift) ^ mask;
            let decoded = (encoded ^ mask).rotate_right(shift);

            // Invariant 1: Exact roundtrip reconstruction
            assert_eq!(
                decoded, *val,
                "Shard encoding roundtrip failed at index {}",
                idx
            );

            // Invariant 2: Non-zero encoded value for zero score
            if *val == 0 {
                assert_eq!(encoded, mask, "Encoded 0 score must equal raw mask");
                assert_ne!(
                    encoded, 0,
                    "Shard mask at index {} must be strictly non-zero",
                    idx
                );
            }
        });
}

/// Feature 20: SipHash Dynamic Integrity Multi-Dimensional Tampering Verification
#[test]
fn prop_global_integrity_siphash_validation_roundtrip() {
    check!()
        .with_arbitrary::<(u8, u8)>()
        .for_each(|(bit_idx, shard_raw)| {
            let _guard = GlobalStateRestoreGuard::acquire();
            initialize_veh_protection();
            recalculate_global_integrity();
            assert!(
                validate_global_integrity(),
                "Freshly recalculated global integrity must validate as true"
            );

            // 1. Perturb arbitrary bit in 64-bit integrity hash
            let mask = 1u64 << (bit_idx % 64);
            GLOBAL_INTEGRITY_HASH.fetch_xor(mask, Ordering::SeqCst);
            assert!(
                !validate_global_integrity(),
                "Tampered integrity hash (bit {}) passed validation",
                bit_idx % 64
            );
            GLOBAL_INTEGRITY_HASH.fetch_xor(mask, Ordering::SeqCst);
            assert!(
                validate_global_integrity(),
                "Restored integrity hash failed validation"
            );

            // 2. Direct active shard memory tampering detection
            let seed = get_base_seed();
            let pair_map = mix_seed_to_u64_ref(seed);
            let pair = (shard_raw % 64) as usize;
            let active_bit = ((pair_map >> pair) & 1) as usize;
            let active_shard_idx = pair * 2 + active_bit;
            assert!(is_active_shard_ref(active_shard_idx, pair_map));

            SUSPICION_SHARDS[active_shard_idx].fetch_xor(0x1337C0DE, Ordering::SeqCst);
            assert!(
                !validate_global_integrity(),
                "Direct active shard tampering at index {} went undetected",
                active_shard_idx
            );
            SUSPICION_SHARDS[active_shard_idx].fetch_xor(0x1337C0DE, Ordering::SeqCst);
            assert!(
                validate_global_integrity(),
                "Restored active shard failed validation"
            );

            // 3. Decoy shard isolation: tampering with decoy shard does not affect active threat score or fail integrity
            let decoy_shard_idx = pair * 2 + (1 - active_bit);
            assert!(!is_active_shard_ref(decoy_shard_idx, pair_map));
            SUSPICION_SHARDS[decoy_shard_idx].fetch_xor(0x1337C0DE, Ordering::SeqCst);
            assert!(
                validate_global_integrity(),
                "Decoy shard tampering improperly affected integrity validation"
            );
            SUSPICION_SHARDS[decoy_shard_idx].fetch_xor(0x1337C0DE, Ordering::SeqCst);
            assert!(
                validate_global_integrity(),
                "Restored decoy shard failed validation"
            );
        });
}

/// Feature 21: Bolero Global State Time Decay Math & Invariant Bounds (Overflow-Free)
#[test]
fn prop_time_decay_math_bounds() {
    check!()
        .with_arbitrary::<(u32, u64)>()
        .for_each(|(initial_score, elapsed_seconds)| {
            let decay_intervals = elapsed_seconds / 300;
            let total_decay = compute_decay_points(*elapsed_seconds);
            let decayed_score = initial_score.saturating_sub(total_decay);

            // Invariant 1: Monotonicity
            assert!(
                decayed_score <= *initial_score,
                "Decayed score exceeded initial score"
            );

            // Invariant 2: Sub-300s invariance
            if *elapsed_seconds < 300 {
                assert_eq!(
                    decayed_score, *initial_score,
                    "Sub-300s elapsed time must not alter score"
                );
            } else {
                assert!(
                    total_decay >= 5,
                    "Elapsed >= 300s must yield at least 5 decay points without u32 truncation"
                );
            }

            // Invariant 3: Exact decay difference or complete saturation at zero
            if total_decay >= *initial_score {
                assert_eq!(decayed_score, 0, "Score should have saturated at 0");
            } else {
                assert_eq!(
                    *initial_score - decayed_score,
                    total_decay,
                    "Decay rate diverged from 5 points per 300s"
                );
            }

            // Invariant 4: Fractional remainder conservation
            let remainder = elapsed_seconds % 300;
            assert_eq!(
                elapsed_seconds - remainder,
                decay_intervals * 300,
                "Decay interval time conservation violated"
            );
        });
}

/// Feature F4: `get_shard_mask` Safe Bounds for Arbitrary `usize` (No OOB Panic)
#[test]
fn prop_get_shard_mask_arbitrary_index_no_panic() {
    check!().with_arbitrary::<usize>().for_each(|idx| {
        let mask = get_shard_mask(*idx);
        let wrapped = get_shard_mask(*idx % 128);
        assert_eq!(mask, wrapped, "get_shard_mask failed mod-128 wrapping");
        assert_ne!(mask, 0, "Shard mask must never be zero");
        let rot = get_shard_rotation_shift(*idx);
        assert!(rot < 32);
    });
}

/// Feature F4: Pre-Init `add_suspicion` Buffering & TLS Poison Retention Across `initialize_veh_protection`
#[test]
fn prop_uninitialized_add_suspicion_and_tls_poison_retention() {
    check!()
        .with_arbitrary::<(u64, u8, u8, u8)>()
        .with_iterations(64)
        .for_each(|(raw_poison, enc_k, vm_k, sev_idx)| {
            let _guard = GlobalStateRestoreGuard::acquire();

            // Simulate pre-init state
            GLOBAL_STATE_INITIALIZED.store(false, Ordering::SeqCst);
            PRE_INIT_SUSPICION.store(0, Ordering::SeqCst);
            for shard in SUSPICION_SHARDS.iter() {
                shard.store(0, Ordering::SeqCst);
            }
            GLOBAL_LAST_DECAY_TIME.store(0, Ordering::SeqCst);

            let base_seed = get_base_seed();
            let expected_clean = (base_seed as u64) ^ 0xCAFEBABE1337BEEF;
            let tls_poison = if *raw_poison == 0 || *raw_poison == expected_clean {
                0xDEADBEEF_1337_0001
            } else {
                *raw_poison
            };
            let tls_enc = if *enc_k == 0x42 { 0xFE } else { *enc_k };
            let tls_vm = if *vm_k == 0x42 { 0x13 } else { *vm_k };

            POISON_SEED.store(tls_poison, Ordering::SeqCst);
            GLOBAL_ENCRYPTION_KEY.store(tls_enc, Ordering::SeqCst);
            GLOBAL_VIRTUAL_MACHINE_KEY.store(tls_vm, Ordering::SeqCst);

            let sev = match sev_idx % 4 {
                0 => DetectionSeverity::Low,
                1 => DetectionSeverity::Medium,
                2 => DetectionSeverity::High,
                _ => DetectionSeverity::Critical,
            };
            add_suspicion(sev);

            // Uninitialized invariants: shards and decay timestamp untouched, score == 0
            assert_eq!(reconstruct_threat_score(), 0);
            assert_eq!(get_suspicion_score(), 0);
            assert_eq!(GLOBAL_LAST_DECAY_TIME.load(Ordering::SeqCst), 0);
            assert!(PRE_INIT_SUSPICION.load(Ordering::SeqCst) > 0);

            // Now run initialize_veh_protection() and verify TLS poison + pre-init suspicion preserved
            let expected_state = exec_init_veh_state(tls_poison, tls_enc, tls_vm, base_seed);
            initialize_veh_protection();

            assert_eq!(POISON_SEED.load(Ordering::SeqCst), expected_state.0);
            assert_eq!(
                GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst),
                expected_state.1
            );
            assert_eq!(
                GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst),
                expected_state.2
            );
            assert_ne!(POISON_SEED.load(Ordering::SeqCst), expected_clean);
            assert_ne!(GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst), 0x42);
            assert_ne!(GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst), 0x42);
            assert_eq!(PRE_INIT_SUSPICION.load(Ordering::SeqCst), 0);
            assert!(
                reconstruct_threat_score() > 0,
                "Pre-init suspicion was dropped by initialize_veh_protection"
            );
            assert!(
                !validate_global_integrity(),
                "Pre-init TLS poisoned state must fail validate_global_integrity"
            );
        });
}

/// Feature F4: Concurrent `add_suspicion` + `validate_global_integrity` Linearizability
#[test]
fn prop_concurrent_add_suspicion_validate_integrity_no_false_alarm() {
    check!()
        .with_arbitrary::<u8>()
        .with_iterations(16)
        .for_each(|_| {
            let _guard = GlobalStateRestoreGuard::acquire();
            initialize_veh_protection();
            assert!(validate_global_integrity());

            let barrier = Arc::new(Barrier::new(4));
            let mut handles = Vec::with_capacity(4);

            for tid in 0..2 {
                let b = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    b.wait();
                    for i in 0..15 {
                        let sev = if (tid + i) % 2 == 0 {
                            DetectionSeverity::Low
                        } else {
                            DetectionSeverity::Medium
                        };
                        add_suspicion(sev);
                    }
                }));
            }

            for _ in 0..2 {
                let b = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    b.wait();
                    for _ in 0..30 {
                        assert!(
                            validate_global_integrity(),
                            "Concurrent validate_global_integrity observed TOCTOU tear!"
                        );
                    }
                }));
            }

            for h in handles {
                h.join().expect("Concurrent integrity thread panicked");
            }

            assert!(validate_global_integrity());
        });
}

/// Feature F4: Repeated `poison_encryption_on_dump_attempt` Strictly Non-Involutory
#[test]
fn prop_poison_encryption_on_dump_attempt_non_involutory() {
    check!()
        .with_arbitrary::<(u8, u32)>()
        .with_iterations(32)
        .for_each(|(calls_raw, score_sample)| {
            let _guard = GlobalStateRestoreGuard::acquire();
            initialize_veh_protection();

            let base_seed = get_base_seed();
            let expected_clean = (base_seed as u64) ^ 0xCAFEBABE1337BEEF;
            let num_calls = ((*calls_raw % 4) + 1) * 2; // Even counts: 2, 4, 6, 8

            for _ in 0..num_calls {
                let prev_enc = GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst);
                let prev_poison = POISON_SEED.load(Ordering::SeqCst);
                let exp_enc = exec_poison_enc_key_step(prev_enc, base_seed);
                let exp_poison = exec_poison_seed_dump_step(prev_poison, base_seed, expected_clean);

                poison_encryption_on_dump_attempt();

                let cur_enc = GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst);
                let cur_poison = POISON_SEED.load(Ordering::SeqCst);

                assert_eq!(cur_enc, exp_enc);
                assert_eq!(cur_poison, exp_poison);
                assert_ne!(cur_enc, 0x42, "Encryption key reverted to clean 0x42");
                assert_ne!(cur_enc & 0x80, 0, "Encryption key MSB latch missing");
                assert_ne!(cur_enc, prev_enc, "Encryption key stuttered");
                assert_ne!(cur_poison, expected_clean, "POISON_SEED reverted to clean");
                assert_ne!(cur_poison, 0);
                assert_ne!(cur_poison, 0xDEADBEEF);
                assert_ne!(cur_poison & 0x8000_0000_0000_0000, 0);
                assert_ne!(cur_poison, prev_poison, "POISON_SEED stuttered");
                assert!(!DIAGNOSTIC_MODE.load(Ordering::SeqCst));
                assert!(!validate_global_integrity());
            }

            // Cross-check overflow-free soft corruption clamping including 0xFFFFFFFF
            assert_eq!(exec_soft_corruption_delay_ms(0xFFFF_FFFF, 50), 50);
            assert!(exec_soft_corruption_delay_ms(*score_sample, 50) <= 50);
        });
}

/// RAII Guard ensuring `SeedOrchestrator` cache is restored even on panic unwind.
struct SeedResetGuard;

impl Drop for SeedResetGuard {
    fn drop(&mut self) {
        SeedOrchestrator::invalidate_cache();
        let _ = SeedOrchestrator::reconstruct();
    }
}

/// Feature F4: `reseed_with_token` Coherence with `SHARD_MASKS_CACHE` / `pair_map` / Integrity
#[test]
fn prop_reseed_with_token_global_state_coherence() {
    check!()
        .with_arbitrary::<u64>()
        .with_iterations(32)
        .for_each(|token| {
            let _guard = GlobalStateRestoreGuard::acquire();
            let _seed_guard = SeedResetGuard;
            SeedOrchestrator::invalidate_cache();
            let _ = SeedOrchestrator::reconstruct();
            initialize_veh_protection();

            let masks_before: [u32; 128] = core::array::from_fn(get_shard_mask);
            assert!(validate_global_integrity());

            let _ = SeedOrchestrator::reseed_with_token(*token);
            assert!(
                validate_global_integrity(),
                "reseed_with_token broke global_state integrity coherence!"
            );

            add_suspicion(DetectionSeverity::Medium);
            assert!(reconstruct_threat_score() > 0);
            assert!(validate_global_integrity());

            for (i, &m) in masks_before.iter().enumerate() {
                assert_eq!(get_shard_mask(i), m);
            }
        });
}

/// Feature F4: Large Interval `apply_decay` / `compute_decay_points` Zero u32 Truncation
#[test]
fn prop_apply_decay_large_interval_no_u32_truncation() {
    check!().with_arbitrary::<u32>().for_each(|mult| {
        let k = (*mult % 16) as u64 + 1;
        // Exact multiple of 2^32 intervals (previously truncated `(intervals as u32)` to 0!)
        let huge_elapsed = (k << 32).saturating_mul(300);
        let points = compute_decay_points(huge_elapsed);
        assert_eq!(
            points,
            u32::MAX,
            "Large interval decay points truncated instead of saturating to u32::MAX"
        );
    });
}

/// Feature F4: Active Shard Swap Tampering Detected While Decoy Isolation Preserved
#[test]
fn prop_active_shard_swap_detected_while_decoy_isolated() {
    check!()
        .with_arbitrary::<u16>()
        .with_iterations(32)
        .for_each(|delta_raw| {
            let _guard = GlobalStateRestoreGuard::acquire();
            initialize_veh_protection();
            add_suspicion(DetectionSeverity::Critical);
            assert!(validate_global_integrity());

            let seed = get_base_seed();
            let pair_map = mix_seed_to_u64_ref(seed);
            let mut actives = (0..128).filter(|&i| is_active_shard_ref(i, pair_map));
            let a0 = actives.next().unwrap();
            let a1 = actives.next().unwrap();

            let k = (*delta_raw % 200) as u32 + 1;
            let encode = |idx: usize, val: u32| -> u32 {
                val.rotate_left((idx % 32) as u32) ^ get_shard_mask(idx)
            };
            let decode = |idx: usize, enc: u32| -> u32 {
                (enc ^ get_shard_mask(idx)).rotate_right((idx % 32) as u32)
            };

            let v0 = decode(a0, SUSPICION_SHARDS[a0].load(Ordering::SeqCst));
            let v1 = decode(a1, SUSPICION_SHARDS[a1].load(Ordering::SeqCst));
            // Swap +k on a0 and +k on another, or move k from a0.. Wait: keep total sum identical!
            let total_before = reconstruct_threat_score();
            let move_amt = v0.min(k);
            if move_amt > 0 {
                SUSPICION_SHARDS[a0].store(encode(a0, v0 - move_amt), Ordering::SeqCst);
                SUSPICION_SHARDS[a1]
                    .store(encode(a1, v1.saturating_add(move_amt)), Ordering::SeqCst);
                assert_eq!(reconstruct_threat_score(), total_before);
                assert!(
                    !validate_global_integrity(),
                    "Zero-sum active shard permutation bypassed SipHash integrity!"
                );
            }
        });
}

/// Feature F4 (Challenger P4.2b): Concurrent `initialize_veh_protection` + `validate_global_integrity`
/// must never trigger false-positive tamper alarms once `GLOBAL_STATE_INITIALIZED` is published.
#[test]
fn prop_concurrent_init_veh_and_validate_integrity_no_false_alarm() {
    check!()
        .with_arbitrary::<u8>()
        .with_iterations(48)
        .for_each(|pre_susp_raw| {
            let _guard = GlobalStateRestoreGuard::acquire();

            // Reset to clean uninitialized state (mirroring Challenger P4.2b)
            GLOBAL_STATE_INITIALIZED.store(false, Ordering::SeqCst);
            let pre_susp = (*pre_susp_raw % 50) as u32;
            PRE_INIT_SUSPICION.store(pre_susp, Ordering::SeqCst);
            POISON_SEED.store(0, Ordering::SeqCst);
            GLOBAL_ENCRYPTION_KEY.store(0x42, Ordering::SeqCst);
            GLOBAL_VIRTUAL_MACHINE_KEY.store(0x42, Ordering::SeqCst);
            GLOBAL_INTEGRITY_HASH.store(0x12345678ABCDEF00, Ordering::SeqCst);

            let barrier = Arc::new(Barrier::new(3));
            let mut handles = Vec::with_capacity(3);

            let b_init = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b_init.wait();
                initialize_veh_protection();
            }));

            for _ in 0..2 {
                let b_read = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    b_read.wait();
                    while !GLOBAL_STATE_INITIALIZED.load(Ordering::Acquire) {
                        std::hint::spin_loop();
                    }
                    for _ in 0..32 {
                        assert!(
                            validate_global_integrity(),
                            "Concurrent initialize_veh_protection + validate_global_integrity triggered false tamper alarm!"
                        );
                    }
                }));
            }

            for h in handles {
                h.join().expect("Concurrent init/validate thread panicked");
            }

            assert!(GLOBAL_STATE_INITIALIZED.load(Ordering::Acquire));
            assert_eq!(PRE_INIT_SUSPICION.load(Ordering::SeqCst), 0);
            assert_eq!(reconstruct_threat_score(), pre_susp);
            assert!(validate_global_integrity());
        });
}

/// Feature F4 (Challenger P4.3b/P4.3c): Concurrent `add_suspicion(Critical)` vs
/// `reconstruct_threat_score()` and `get_suspicion_score()` must never observe torn 3-shard reads.
#[test]
fn prop_concurrent_add_suspicion_and_score_reads_no_torn_reads() {
    check!()
        .with_arbitrary::<u8>()
        .with_iterations(32)
        .for_each(|rounds_raw| {
            let _guard = GlobalStateRestoreGuard::acquire();
            initialize_veh_protection();

            let step: u32 = if cfg!(debug_assertions) { 50 } else { 100 };
            // Exercise both sub-500 scores (0..=500) and honeytrap transition (> 500)
            let num_adds: u32 = ((*rounds_raw % 8) as u32) + 8;

            let barrier = Arc::new(Barrier::new(3));
            let writer_done = Arc::new(AtomicBool::new(false));
            let mut handles = Vec::with_capacity(3);

            // Writer: sequentially adds DetectionSeverity::Critical (3-shard scatter)
            let b_w = Arc::clone(&barrier);
            let done_w = Arc::clone(&writer_done);
            handles.push(std::thread::spawn(move || {
                b_w.wait();
                for _ in 0..num_adds {
                    add_suspicion(DetectionSeverity::Critical);
                }
                done_w.store(true, Ordering::Release);
            }));

            // Reader 1 (P4.3b): reconstruct_threat_score()
            let b_r1 = Arc::clone(&barrier);
            let done_r1 = Arc::clone(&writer_done);
            handles.push(std::thread::spawn(move || {
                b_r1.wait();
                let mut prev = 0u32;
                let mut reads = 0u32;
                while !done_r1.load(Ordering::Acquire) || reads < 32 {
                    let score = reconstruct_threat_score();
                    assert!(
                        score >= prev,
                        "reconstruct_threat_score() regressed: prev={}, cur={}",
                        prev,
                        score
                    );
                    assert_eq!(
                        score % step,
                        0,
                        "reconstruct_threat_score() observed torn partial-split score {} (step={})",
                        score,
                        step
                    );
                    prev = score;
                    reads += 1;
                    if reads % 64 == 0 {
                        std::thread::yield_now();
                    }
                }
            }));

            // Reader 2 (P4.3c): get_suspicion_score()
            let b_r2 = Arc::clone(&barrier);
            let done_r2 = Arc::clone(&writer_done);
            handles.push(std::thread::spawn(move || {
                b_r2.wait();
                let mut prev = 0u32;
                let mut reads = 0u32;
                while !done_r2.load(Ordering::Acquire) || reads < 32 {
                    let score = get_suspicion_score();
                    assert!(
                        score >= prev,
                        "get_suspicion_score() regressed: prev={}, cur={}",
                        prev,
                        score
                    );
                    if score != 0xFFFF_FFFF {
                        assert!(
                            score <= 500,
                            "get_suspicion_score() returned non-honeytrap score {} > 500",
                            score
                        );
                        assert_eq!(
                            score % step,
                            0,
                            "get_suspicion_score() observed torn sub-500 score {} (step={})",
                            score,
                            step
                        );
                    }
                    prev = score;
                    reads += 1;
                    if reads % 64 == 0 {
                        std::thread::yield_now();
                    }
                }
            }));

            for h in handles {
                h.join()
                    .expect("Concurrent score reader/writer thread panicked");
            }

            assert_eq!(reconstruct_threat_score(), num_adds * step);
        });
}

/// Feature F4 (Challenger Probe 1D): Concurrent `initialize_veh_protection` + `add_suspicion(Critical)`
/// must never strand increments in `PRE_INIT_SUSPICION`.
#[test]
fn prop_concurrent_init_veh_and_add_suspicion_no_stranded_pre_init() {
    check!()
        .with_arbitrary::<u8>()
        .with_iterations(64)
        .for_each(|jitter| {
            let _guard = GlobalStateRestoreGuard::acquire();

            GLOBAL_STATE_INITIALIZED.store(false, Ordering::SeqCst);
            PRE_INIT_SUSPICION.store(0, Ordering::SeqCst);
            for shard in SUSPICION_SHARDS.iter() {
                shard.store(0, Ordering::SeqCst);
            }
            GLOBAL_LAST_DECAY_TIME.store(0, Ordering::SeqCst);
            POISON_SEED.store(0, Ordering::SeqCst);
            GLOBAL_ENCRYPTION_KEY.store(0x42, Ordering::SeqCst);
            GLOBAL_VIRTUAL_MACHINE_KEY.store(0x42, Ordering::SeqCst);
            GLOBAL_INTEGRITY_HASH.store(0x12345678ABCDEF00, Ordering::SeqCst);

            let step: u32 = if cfg!(debug_assertions) { 50 } else { 100 };
            let spin_count = (*jitter as usize % 32) * 3;
            let barrier = Arc::new(Barrier::new(3));
            let mut handles = Vec::with_capacity(3);

            let b_init = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b_init.wait();
                for _ in 0..spin_count {
                    std::hint::spin_loop();
                }
                initialize_veh_protection();
            }));

            for _ in 0..2 {
                let b_add = Arc::clone(&barrier);
                handles.push(std::thread::spawn(move || {
                    b_add.wait();
                    add_suspicion(DetectionSeverity::Critical);
                }));
            }

            for h in handles {
                h.join()
                    .expect("Concurrent init/add_suspicion thread panicked");
            }

            assert!(GLOBAL_STATE_INITIALIZED.load(Ordering::Acquire));
            assert_eq!(
                PRE_INIT_SUSPICION.load(Ordering::SeqCst),
                0,
                "PRE_INIT_SUSPICION was stranded after concurrent initialize_veh_protection + add_suspicion!"
            );
            assert_eq!(
                reconstruct_threat_score(),
                2 * step,
                "Threat score missing pre-init/concurrent add_suspicion contribution"
            );
            assert!(validate_global_integrity());
        });
}

/// Feature F4 (Challenger Probe 1E): Concurrent `initialize_veh_protection` vs
/// `poison_encryption_on_dump_attempt` / `trigger_silent_poisoning` must never wipe poisoning.
#[test]
fn prop_concurrent_init_veh_and_poison_no_wipe() {
    check!()
        .with_arbitrary::<(bool, u8)>()
        .with_iterations(96)
        .for_each(|(use_silent, jitter)| {
            let _guard = GlobalStateRestoreGuard::acquire();

            GLOBAL_STATE_INITIALIZED.store(false, Ordering::SeqCst);
            PRE_INIT_SUSPICION.store(0, Ordering::SeqCst);
            for shard in SUSPICION_SHARDS.iter() {
                shard.store(0, Ordering::SeqCst);
            }
            GLOBAL_LAST_DECAY_TIME.store(0, Ordering::SeqCst);
            POISON_SEED.store(0, Ordering::SeqCst);
            GLOBAL_ENCRYPTION_KEY.store(0x42, Ordering::SeqCst);
            GLOBAL_VIRTUAL_MACHINE_KEY.store(0x42, Ordering::SeqCst);
            GLOBAL_INTEGRITY_HASH.store(0x12345678ABCDEF00, Ordering::SeqCst);
            DIAGNOSTIC_MODE.store(true, Ordering::SeqCst);

            let expected_clean = (get_base_seed() as u64) ^ 0xCAFEBABE1337BEEF;
            let spin_count = (*jitter as usize % 64) * 3;
            let silent = *use_silent;
            let barrier = Arc::new(Barrier::new(2));
            let mut handles = Vec::with_capacity(2);

            let b_init = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b_init.wait();
                initialize_veh_protection();
            }));

            let b_poison = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b_poison.wait();
                for _ in 0..spin_count {
                    std::hint::spin_loop();
                }
                if silent {
                    trigger_silent_poisoning();
                } else {
                    poison_encryption_on_dump_attempt();
                }
            }));

            for h in handles {
                h.join().expect("Concurrent init/poison thread panicked");
            }

            let cur_enc = GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst);
            let cur_vm = GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst);
            let cur_poison = POISON_SEED.load(Ordering::SeqCst);

            assert!(GLOBAL_STATE_INITIALIZED.load(Ordering::Acquire));
            assert_ne!(
                cur_enc, 0x42,
                "initialize_veh_protection wiped GLOBAL_ENCRYPTION_KEY back to clean 0x42!"
            );
            assert_ne!(cur_poison, 0, "POISON_SEED remained 0 after poisoning");
            assert_ne!(
                cur_poison, expected_clean,
                "initialize_veh_protection wiped POISON_SEED back to expected_clean!"
            );
            if silent {
                assert_ne!(
                    cur_vm, 0x42,
                    "initialize_veh_protection wiped GLOBAL_VIRTUAL_MACHINE_KEY back to clean 0x42!"
                );
            }
            assert!(!DIAGNOSTIC_MODE.load(Ordering::SeqCst));
            assert!(
                !validate_global_integrity(),
                "validate_global_integrity returned true after concurrent poisoning!"
            );
        });
}

/// Feature F4 (GAP-1): Lock-free `try_add_suspicion` deferred accumulation under held
/// `INTEGRITY_LOCK`, `is_system_under_heavy_load()` non-blocking behavior, and Verus conservation.
#[test]
fn prop_try_add_suspicion_deferred_conservation_and_non_blocking() {
    check!()
        .with_arbitrary::<(u8, u8, bool, bool, u32)>()
        .with_iterations(48)
        .for_each(|&(sev_a, sev_b, init_flag, lock_held, amount_raw)| {
            let _guard = GlobalStateRestoreGuard::acquire();
            PRE_INIT_SUSPICION.store(0, Ordering::SeqCst);
            PENDING_VEH_SUSPICION.store(0, Ordering::SeqCst);
            POISON_SEED.store(0, Ordering::SeqCst);
            GLOBAL_ENCRYPTION_KEY.store(0x42, Ordering::SeqCst);
            GLOBAL_VIRTUAL_MACHINE_KEY.store(0x42, Ordering::SeqCst);

            // 1. Cross-check Verus deferred-suspicion conservation model
            let bounded_amt = amount_raw % 1000;
            let step = exec_try_add_suspicion(10, 5, 7, init_flag, lock_held, bounded_amt);
            let drained = exec_drain_on_lock_acquire(step.0, step.1, step.2, true);
            assert_eq!(drained.1, 0);
            assert_eq!(drained.2, 0);
            assert_eq!(drained.0, 22u32.saturating_add(bounded_amt));

            let map_sev = |idx: u8| match idx % 4 {
                0 => DetectionSeverity::Low,
                1 => DetectionSeverity::Medium,
                2 => DetectionSeverity::High,
                _ => DetectionSeverity::Critical,
            };
            let expected_scaled = |sev: DetectionSeverity| -> u32 {
                if cfg!(debug_assertions) {
                    (sev.score() / 2).max(1)
                } else {
                    sev.score()
                }
            };

            let s1 = map_sev(sev_a);
            let s2 = map_sev(sev_b);
            let e1 = expected_scaled(s1);
            let e2 = expected_scaled(s2);

            // 2. Live initialized test: uncontended try_add_suspicion == immediate shard update
            initialize_veh_protection();
            assert_eq!(PENDING_VEH_SUSPICION.load(Ordering::SeqCst), 0);
            try_add_suspicion(s1);
            assert_eq!(PENDING_VEH_SUSPICION.load(Ordering::SeqCst), 0);
            assert_eq!(reconstruct_threat_score(), e1);
            assert!(validate_global_integrity());

            // 3. Same-thread held INTEGRITY_LOCK: try_add_suspicion MUST NOT deadlock and buffers
            //    into PENDING_VEH_SUSPICION, then drains cleanly on next lock-acquiring call
            with_integrity_lock(|| {
                try_add_suspicion(s2);
                assert_eq!(PENDING_VEH_SUSPICION.load(Ordering::SeqCst), e2);
                let _ = is_system_under_heavy_load();
            });

            assert_eq!(reconstruct_threat_score(), e1 + e2);
            assert_eq!(PENDING_VEH_SUSPICION.load(Ordering::SeqCst), 0);
            assert!(validate_global_integrity());
            assert_eq!(get_suspicion_score(), e1 + e2);
        });
}

/// Feature F4 (GAP-8): Thread-owned lock release (`INTEGRITY_LOCK_OWNER` & `DECOY_WRITE_LOCK_OWNER`)
/// preserves mutual exclusion across threads (Verus model + live `safe_exit_stub` exclusion check).
#[test]
fn prop_thread_owned_lock_release_preserves_exclusion() {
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

    unsafe extern "system" fn non_owning_safe_exit_worker(_: *mut std::ffi::c_void) -> u32 {
        crate::protector::enhanced_veh::safe_exit_stub();
        0
    }

    check!()
        .with_arbitrary::<(u32, u32, u32)>()
        .with_iterations(64)
        .for_each(|&(owner, cur_raw, next_raw)| {
            let cur_tid = if cur_raw == 0 { 1 } else { cur_raw };
            let next_tid = if next_raw == 0 { 2 } else { next_raw };

            // 1. Cross-check Verus thread-owned lock release model
            let (released, after_owner) = exec_thread_lock_release_if_owned(owner, cur_tid);
            let (acquired_next, final_owner) = exec_thread_lock_try_acquire(after_owner, next_tid);
            if owner == cur_tid {
                assert!(released);
                assert_eq!(after_owner, 0);
                assert!(acquired_next);
                assert_eq!(final_owner, next_tid);
            } else if owner != 0 {
                assert!(!released);
                assert_eq!(after_owner, owner);
                assert!(!acquired_next);
                assert_eq!(final_owner, owner);
            } else {
                assert!(!released);
                assert_eq!(after_owner, 0);
                assert!(acquired_next);
                assert_eq!(final_owner, next_tid);
            }

            // 2. Live exclusion check: non-owning thread calling safe_exit_stub() -> ExitThread(0)
            //    must NEVER release the calling thread's held INTEGRITY_LOCK_OWNER.
            if bolero::current_context().is_some_and(|c| c.iteration < 4) {
                let _guard = GlobalStateRestoreGuard::acquire();
                PRE_INIT_SUSPICION.store(0, Ordering::SeqCst);
                PENDING_VEH_SUSPICION.store(0, Ordering::SeqCst);
                POISON_SEED.store(0, Ordering::SeqCst);
                GLOBAL_ENCRYPTION_KEY.store(0x42, Ordering::SeqCst);
                GLOBAL_VIRTUAL_MACHINE_KEY.store(0x42, Ordering::SeqCst);
                initialize_veh_protection();

                let expected_low = if cfg!(debug_assertions) { 5u32 } else { 10u32 };
                with_integrity_lock(|| unsafe {
                    let mut tid = 0u32;
                    let h = CreateThread(
                        std::ptr::null(),
                        0,
                        non_owning_safe_exit_worker,
                        std::ptr::null_mut(),
                        0,
                        &mut tid,
                    );
                    assert!(!h.is_null());
                    let wait_res = WaitForSingleObject(h, 2000);
                    let mut exit_code = 0xFFFF_FFFFu32;
                    let got = GetExitCodeThread(h, &mut exit_code);
                    let _ = CloseHandle(h);
                    assert_eq!(wait_res, 0);
                    assert_ne!(got, 0);
                    assert_eq!(exit_code, 0);

                    // Parent thread MUST still own INTEGRITY_LOCK_OWNER, so try_add_suspicion buffers
                    try_add_suspicion(DetectionSeverity::Low);
                    assert_eq!(
                        PENDING_VEH_SUSPICION.load(Ordering::SeqCst),
                        expected_low,
                        "Non-owning thread safe_exit_stub() cleared active INTEGRITY_LOCK_OWNER!"
                    );
                });

                assert_eq!(reconstruct_threat_score(), expected_low);
                assert_eq!(PENDING_VEH_SUSPICION.load(Ordering::SeqCst), 0);
                assert!(validate_global_integrity());
            }
        });
}

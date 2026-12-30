//! Bolero Property-Based Testing Harness: Top-Level Protector & Mandatory Enforcement
//! Target Module: test_protector.rs
//! Covers: Features 36, 37, 38 (SecureVault, Golden Ratio Key Derivation, DEF-03 Commutativity Defect, Subprocess Isolation)

use arbitrary::Arbitrary;
use bolero::check;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::sync::{Mutex, MutexGuard};

use crate::protector::anti_debug;
use crate::protector::decoy_system;
use crate::protector::global_state::{
    self, DetectionSeverity, DECOY_REGIONS, DIAGNOSTIC_MODE, GLOBAL_ENCRYPTION_KEY,
    GLOBAL_INTEGRITY_HASH, GLOBAL_LAST_DECAY_TIME, GLOBAL_SIPHASH_V0, GLOBAL_SIPHASH_V1,
    GLOBAL_SIPHASH_V2, GLOBAL_SIPHASH_V3, GLOBAL_STATE_INITIALIZED, GLOBAL_VIRTUAL_MACHINE_KEY,
    LAST_VM_HEARTBEAT, MAX_DECOY_REGIONS, PENDING_VEH_SUSPICION, POISON_SEED, PRE_INIT_SUSPICION,
    SUSPICION_SHARDS, TRIGGERED_CHECKPOINTS,
};
use crate::protector::pe_integrity::INTEGRITY_TOKEN;
use crate::protector::seed_orchestrator::{get_base_seed, SeedOrchestrator};
use crate::protector::{
    compute_soft_corruption_delay_ms, evaluate_stealth_header_state,
    expected_clean_token_for_process, seal_with_secret, setup_anti_debug, ContextualCorruption,
    Corruptible, CoupledLogic, EnvironmentPolicy, Protector, SecretCommitment, SecureResult,
    SecureVault, ShieldedExecution, StaticSealedPayload, VerificationError,
};
use crate::verus_proofs::silent_corruption_math::{
    exec_capability_mask_coupling, exec_corrupt_non_ascii_scalar, exec_process_clean_token,
    exec_soft_corruption_delay, exec_stream_xor_roundtrip,
};

static PROTECTOR_SUITE_MUTEX: &'static std::sync::Mutex<()> =
    crate::bolero_harnesses::isolation::SUITE_STATE_MUTEX_REF;

struct ProtectorStateGuard {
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

impl ProtectorStateGuard {
    fn acquire() -> Self {
        let lock = PROTECTOR_SUITE_MUTEX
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
            golden_marker_hash: anti_debug::GOLDEN_MARKER_HASH.load(Ordering::SeqCst),
            trip_latched: crate::protector::global_state::is_poison_latched(),
        }
    }

    fn reset_clean(&self, seed: u32) {
        for slot in SUSPICION_SHARDS.iter() {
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
        INTEGRITY_TOKEN.store(0xDEAD_BEEF_CAFE_BABE, Ordering::SeqCst);
        LAST_VM_HEARTBEAT.store(0, Ordering::SeqCst);
        crate::protector::global_state::reset_trip_latch_for_tests();
        for slot in TRIGGERED_CHECKPOINTS.iter() {
            slot.store(0, Ordering::SeqCst);
        }
        anti_debug::reset_timing_window();
        SeedOrchestrator::invalidate_cache();
        let _ = SeedOrchestrator::reconstruct();
        anti_debug::initialize_veh_protection();
        anti_debug::init_global_detection_vector(seed);
    }

    fn ensure_clean_protector(&self, seed: u32) -> Protector {
        let protector = setup_anti_debug!(seed);
        self.reset_clean(seed);
        protector
    }
}

impl Drop for ProtectorStateGuard {
    fn drop(&mut self) {
        for (i, &val) in self.shards.iter().enumerate() {
            SUSPICION_SHARDS[i].store(val, Ordering::SeqCst);
        }
        GLOBAL_LAST_DECAY_TIME.store(self.decay_time, Ordering::SeqCst);
        GLOBAL_INTEGRITY_HASH.store(self.integrity_hash, Ordering::SeqCst);
        GLOBAL_ENCRYPTION_KEY.store(self.enc_key, Ordering::SeqCst);
        GLOBAL_VIRTUAL_MACHINE_KEY.store(self.vm_key, Ordering::SeqCst);
        POISON_SEED.store(self.poison_seed, Ordering::SeqCst);
        crate::protector::global_state::set_trip_latch_for_tests(self.trip_latched);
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
        anti_debug::GOLDEN_MARKER_HASH.store(self.golden_marker_hash, Ordering::SeqCst);
        GLOBAL_STATE_INITIALIZED.store(self.initialized, Ordering::SeqCst);
        anti_debug::reset_timing_window();
        anti_debug::reset_global_detection_vector();
        SeedOrchestrator::invalidate_cache();
        let _ = SeedOrchestrator::reconstruct();
    }
}

#[derive(Arbitrary, Debug, Clone)]
pub struct StealthHeaderEnsemble {
    pub lfanew: i32,
    pub entry_point: u32,
    pub size_of_image: u32,
    pub e_magic_delta: u16,
    pub sig_delta: u32,
    pub opt_magic_delta: u16,
    pub ep_delta: u32,
    pub sz_delta: u32,
}

#[derive(Arbitrary, Debug, Clone)]
pub struct LicenseProbeEnsemble {
    pub seed: u32,
    pub chars: [u8; 32],
    pub extra_len: u8,
    pub corrupt_idx: u8,
}

#[derive(Arbitrary, Debug, Clone)]
pub struct Utf8CorruptionEnsemble {
    pub text: String,
    pub token_delta: u64,
    pub non_ascii_cp: u32,
}

#[derive(Arbitrary, Debug, Clone)]
pub struct VaultCommutativityEnsemble {
    pub plaintext: Vec<u8>,
    pub vault_key: u64,
    pub anti_debug_key: u8,
}

#[derive(Arbitrary, Debug, Clone)]
pub struct GoldenRatioDerivationEnsemble {
    pub seed: u32,
    pub score: u32,
    pub poison: u64,
    pub poison_alt: u64,
}

// --- Independent Mathematical Reference Oracles ---

/// Reference golden ratio transformation key derivation matching Protector::run_secure (src/protector/mod.rs:325-338)
pub fn ref_golden_ratio_derive(seed: u32, score: u32, poison: u64) -> u64 {
    let mut key = (seed as u64) ^ 0x61C8864680B583EB;
    if score > 0 {
        key = key
            .wrapping_add(score as u64)
            .rotate_left(score % 61)
            .wrapping_mul(0x9E3779B97F4A7C15);
    }
    key ^ poison
}

/// Exact mathematical inverse of golden ratio transformation key derivation
/// Using modular multiplicative inverse:
/// (0x9E3779B97F4A7C15)^-1 = 0xF1DE83E19937733D (mod 2^64)
pub fn ref_golden_ratio_invert(derived: u64, score: u32, poison: u64) -> u64 {
    const C_INV: u64 = 0xF1DE83E19937733D;
    let mut unpoisoned = derived ^ poison;
    if score > 0 {
        unpoisoned = unpoisoned
            .wrapping_mul(C_INV)
            .rotate_right(score % 61)
            .wrapping_sub(score as u64);
    }
    unpoisoned
}

/// Emulates Protector::encrypt_data logic (src/protector/mod.rs:209-221)
pub fn sim_protector_encrypt(data: &[u8], key: u64, anti_debug_key: u8) -> Vec<u8> {
    let mut result = data.to_vec();
    if !result.is_empty() {
        for i in 0..std::cmp::min(8, result.len()) {
            let shift = ((key >> (i * 2)) & 0x7) as u32;
            result[i] = result[i].rotate_left(shift) ^ (key as u8);
        }
    }
    for byte in &mut result {
        *byte ^= anti_debug_key;
    }
    result
}

/// Emulates Protector::decrypt_data logic (remediated per DEF-03)
pub fn sim_protector_decrypt(data: &[u8], key: u64, anti_debug_key: u8) -> Vec<u8> {
    sim_corrected_decrypt(data, key, anti_debug_key)
}

/// Corrected decryption reversing operations in strict inverse algebraic order
pub fn sim_corrected_decrypt(data: &[u8], key: u64, anti_debug_key: u8) -> Vec<u8> {
    let mut result = data.to_vec();
    // Step 1: Strip anti_debug XOR first
    for byte in &mut result {
        *byte ^= anti_debug_key;
    }
    // Step 2: Invert vault transformation second
    if !result.is_empty() {
        for i in 0..std::cmp::min(8, result.len()) {
            let shift = ((key >> (i * 2)) & 0x7) as u32;
            result[i] = (result[i] ^ (key as u8)).rotate_right(shift);
        }
    }
    result
}

/// Buggy uncorrected decryption inverting vault transformation BEFORE stripping anti-debug XOR (DEF-03 defect)
pub fn sim_uncorrected_decrypt(data: &[u8], key: u64, anti_debug_key: u8) -> Vec<u8> {
    let mut result = data.to_vec();
    // DEF-03 Buggy order: Invert vault transformation FIRST on unstripped ciphertext!
    if !result.is_empty() {
        for i in 0..std::cmp::min(8, result.len()) {
            let shift = ((key >> (i * 2)) & 0x7) as u32;
            result[i] = (result[i] ^ (key as u8)).rotate_right(shift);
        }
    }
    // Step 2: Strip anti_debug XOR second
    for byte in &mut result {
        *byte ^= anti_debug_key;
    }
    result
}

// --- Bolero Property Tests ---

/// Feature 37: Bolero Protector Golden Ratio Key Derivation Bijectivity & Invertibility
/// Invariant:
/// 1. The key derivation function is a strict bijection in Z_{2^64} for any fixed (score, poison).
/// 2. Recovered base key via modular inverse 0xF1DE83E19937733D identically equals (seed ^ 0x61C8864680B583EB).
/// 3. If score > 0, derived key strictly diverges from uncorrupted key.
/// 4. Linear poison diffusion: derived_1 ^ derived_2 == poison_1 ^ poison_2 for identical (seed, score).
#[test]
fn prop_protector_golden_ratio_derivation_invertibility() {
    check!()
        .with_arbitrary::<GoldenRatioDerivationEnsemble>()
        .for_each(|input| {
            let expected_base = (input.seed as u64) ^ 0x61C8864680B583EB;
            let derived = ref_golden_ratio_derive(input.seed, input.score, input.poison);
            let recovered = ref_golden_ratio_invert(derived, input.score, input.poison);

            // Invariant 1: Exact round-trip recovery in Z_{2^64}
            assert_eq!(
                recovered, expected_base,
                "Golden ratio key derivation must be bijective and reversible via C_INV"
            );

            // Invariant 2: Divergence under suspicion
            if input.score > 0 {
                let uncorrupted = expected_base ^ input.poison;
                assert_ne!(
                    derived, uncorrupted,
                    "Suspicion score > 0 must strictly alter derived transformation key"
                );
            }

            // Invariant 3: Linear poison diffusion
            let derived_alt = ref_golden_ratio_derive(input.seed, input.score, input.poison_alt);
            assert_eq!(
                derived ^ derived_alt,
                input.poison ^ input.poison_alt,
                "Poison seed must exhibit perfect linear diffusion"
            );
        });
}

/// Feature 36: SecureVault & DEF-03 Commutativity Defect Probing
/// Invariant:
/// 1. Corrected decryption ALWAYS restores plaintext (100% round-trip bijectivity).
/// 2. Remediated sim_protector_decrypt matches corrected decryption and plaintext for 100% of inputs.
/// 3. Defect DEF-03 Mathematical Proof:
///    In uncorrected decryption, byte i (for i < 8) is corrupted by delta = (K_A >>> shift) ^ K_A.
///    Whenever delta != 0 (which occurs whenever shift > 0 and K_A is not rotation-invariant),
///    the uncorrected decryption strictly diverges from plaintext, proving DEF-03.
#[test]
fn prop_protector_vault_commutativity_defect_and_correction() {
    check!()
        .with_arbitrary::<VaultCommutativityEnsemble>()
        .for_each(|input| {
            let ciphertext = sim_protector_encrypt(&input.plaintext, input.vault_key, input.anti_debug_key);

            // Invariant 1: Corrected decryption is 100% bijective
            let correct_decrypted = sim_corrected_decrypt(&ciphertext, input.vault_key, input.anti_debug_key);
            assert_eq!(
                correct_decrypted, input.plaintext,
                "Corrected decryption must perfectly round-trip for all inputs"
            );

            // Invariant 2: Remediated sim_protector_decrypt matches corrected decryption and plaintext
            let decrypted = sim_protector_decrypt(&ciphertext, input.vault_key, input.anti_debug_key);
            assert_eq!(
                decrypted, input.plaintext,
                "Remediated decrypt_data must perfectly round-trip for all inputs"
            );

            // Invariant 3: DEF-03 Mathematical Defect Formal Proof
            let uncorrected = sim_uncorrected_decrypt(&ciphertext, input.vault_key, input.anti_debug_key);
            let limit = std::cmp::min(8, input.plaintext.len());

            for i in 0..limit {
                let shift = ((input.vault_key >> (i * 2)) & 0x7) as u32;
                let delta = input.anti_debug_key.rotate_right(shift) ^ input.anti_debug_key;

                // Algebraic proof: uncorrected[i] == plaintext[i] ^ delta
                assert_eq!(
                    uncorrected[i],
                    input.plaintext[i] ^ delta,
                    "DEF-03 algebraic formula uncorrected[i] == plaintext[i] ^ delta violated at byte {}",
                    i
                );

                if delta != 0 {
                    assert_ne!(
                        uncorrected[i],
                        input.plaintext[i],
                        "DEF-03: Uncorrected composition must corrupt plaintext byte {} when delta != 0",
                        i
                    );
                } else {
                    assert_eq!(
                        uncorrected[i],
                        input.plaintext[i],
                        "When delta == 0, uncorrected byte {} must match plaintext",
                        i
                    );
                }
            }

            // Bytes beyond 8 are only XOR'd with anti_debug_key, so they commute
            for i in limit..input.plaintext.len() {
                assert_eq!(
                    uncorrected[i],
                    input.plaintext[i],
                    "Bytes beyond 8 must commute because no rotation was applied"
                );
            }
        });
}

/// Feature 38: Subprocess Isolation Entry Point
/// Called exclusively inside isolated child processes to execute Protector::new.
/// If executed directly without FUCKDEBUG_SUBPROCESS_TEST, returns immediately.
#[test]
fn test_isolated_protector_entry() {
    if std::env::var("FUCKDEBUG_SUBPROCESS_TEST").is_err() {
        return;
    }
    let seed = std::env::var("FUCKDEBUG_TEST_SEED")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0x1337);
    // Inside child subprocess: execute Protector::new which triggers anti-dump & VEH traps
    let protector = crate::protector::Protector::new(seed);
    if std::env::var("FUCKDEBUG_SUBPROCESS_ERASE_PE").is_ok() {
        assert_eq!(anti_debug::pe_nt_header_wipe_size(), 264);
        let clean_tok = expected_clean_token_for_process();
        let vault = SecureVault::new(seed);
        let (_, k1) = vault.unlock(&protector, |&v, k| (v, k));
        assert_eq!(k1, clean_tok);
        anti_debug::erase_pe_header();
        let (_, k2) = vault.unlock(&protector, |&v, k| (v, k));
        assert_eq!(k2, clean_tok);
        assert_eq!(global_state::get_suspicion_score(), 0);
    }
}

/// F9 Live Harness (M3-CHAL-01): `anti_debug::erase_pe_header()` zeroes the full 264-byte
/// `IMAGE_NT_HEADERS64` (matching `Protector::verify_stealth_state()`) so post-`init_protector()`
/// `erase_pe_header()` never triggers false-positive dump poisoning.
#[test]
fn prop_live_erase_pe_header_post_init_stealth_parity() {
    assert_eq!(anti_debug::pe_nt_header_wipe_size(), 264);
    let current_exe = std::env::current_exe().expect("Acquire test binary path");
    check!()
        .with_arbitrary::<u32>()
        .with_iterations(4)
        .for_each(|seed| {
            let output = Command::new(&current_exe)
                .arg("bolero_harnesses::test_protector::test_isolated_protector_entry")
                .arg("--nocapture")
                .arg("--exact")
                .env("FUCKDEBUG_SUBPROCESS_TEST", "1")
                .env("FUCKDEBUG_SUBPROCESS_ERASE_PE", "1")
                .env("FUCKDEBUG_TEST_SEED", seed.to_string())
                .output();

            assert!(
                output.is_ok(),
                "Parent test runner failed to spawn isolated erase_pe_header subprocess"
            );
            if let Ok(out) = output {
                assert_eq!(
                    out.status.code().map(|c| c as u32),
                    Some(0),
                    "Post-init erase_pe_header subprocess must exit cleanly with expected_clean_token_for_process()"
                );
                assert!(out.status.success());
            }
        });
}

/// Feature 38: Bolero Protector Process Isolation Runner
/// Invariant:
/// Executing Protector::new in an isolated subprocess prevents known guard-page crash
/// from terminating the primary test runner.
/// Eliminates one-shot bypass: Subprocess isolation executes across arbitrary seeds.
#[test]
fn prop_protector_subprocess_isolation() {
    let current_exe = std::env::current_exe().expect("Acquire test binary path");
    check!()
        .with_arbitrary::<u32>()
        .with_iterations(4)
        .for_each(|seed| {
            let output = Command::new(&current_exe)
                .arg("bolero_harnesses::test_protector::test_isolated_protector_entry")
                .arg("--nocapture")
                .arg("--exact")
                .env("FUCKDEBUG_SUBPROCESS_TEST", "1")
                .env("FUCKDEBUG_TEST_SEED", seed.to_string())
                .output();

            assert!(
                output.is_ok(),
                "Parent test runner failed to spawn isolated subprocess"
            );
            if let Ok(out) = output {
                let code = out.status.code().map(|c| c as u32);
                assert_eq!(
                    code,
                    Some(0),
                    "Child process executing Protector::new must exit with code 0 after remediation"
                );
                assert!(
                    out.status.success(),
                    "Child process must report successful exit after remediation"
                );
            }
        });
}

/// F9 Live Harness 1: Clean `Protector::new`, `SecureVault::unlock`, `guarded_value!`, and `CoupledLogic::run_coupled`
/// must produce `expected_clean_token_for_process()` with zero false-positive dump poisoning.
#[test]
fn prop_live_protector_new_and_clean_run_secure() {
    check!()
        .with_arbitrary::<(u32, u64)>()
        .with_iterations(16)
        .for_each(|&(seed, secret)| {
            let guard = ProtectorStateGuard::acquire();
            let protector = guard.ensure_clean_protector(seed);
            let poison_before = POISON_SEED.load(Ordering::SeqCst);
            let clean_tok = expected_clean_token_for_process();
            assert_ne!(clean_tok, 0);

            let vault = SecureVault::new(secret);
            let (v1, k1) = vault.unlock(&protector, |&v, k| (v, k));
            let (v2, k2) = fuckDebug::guarded_value!(secret, protector);
            let coupled = protector.run_coupled(|tok| {
                assert_eq!(tok, clean_tok);
                (secret as u32) ^ (tok as u32)
            });

            assert_eq!(v1, secret);
            assert_eq!(v2, secret);
            assert_eq!(k1, clean_tok);
            assert_eq!(k2, clean_tok);
            assert_eq!(coupled, (secret as u32) ^ (clean_tok as u32));
            assert_eq!(global_state::get_suspicion_score(), 0);
            assert_eq!(POISON_SEED.load(Ordering::SeqCst), poison_before);

            let expected_clean_poison = (get_base_seed() as u64) ^ 0xCAFE_BABE_1337_BEEF;
            assert_eq!(
                exec_process_clean_token(clean_tok, 0, poison_before, expected_clean_poison),
                clean_tok
            );
            assert_ne!(
                exec_process_clean_token(clean_tok, 1, poison_before, expected_clean_poison),
                clean_tok
            );
        });
}

/// F9 Live Harness 2: `evaluate_stealth_header_state` must accept post-`erase_critical_headers` baselines,
/// full-zero `erase_pe_header` wipes, and pre-init `None` valid PE headers while rejecting header tampering.
#[test]
fn prop_live_evaluate_stealth_header_state() {
    assert_eq!(anti_debug::pe_nt_header_wipe_size(), 264);
    check!()
        .with_arbitrary::<StealthHeaderEnsemble>()
        .with_iterations(256)
        .for_each(|input| {
            let lfanew = 64 + (input.lfanew.unsigned_abs() as i32 % (0x10_0000 - 64));
            let sz_obfuscated = input.size_of_image & 0x00FF_FFFF;
            let baseline = Some((lfanew as usize, input.entry_point, sz_obfuscated, false));

            // 1. Exact post-erase_critical_headers baseline passes
            assert!(evaluate_stealth_header_state(
                0x5A4D,
                lfanew,
                0x0000_4550,
                0x020B,
                input.entry_point,
                sz_obfuscated,
                false,
                false,
                baseline,
            ));

            // 2. Full-zero erase_pe_header passes regardless of baseline
            assert!(evaluate_stealth_header_state(
                0, 0, 0, 0, 0, 0, true, true, baseline
            ));

            // 3. Partial zeroing must fail
            assert!(!evaluate_stealth_header_state(
                0, 0, 0, 0, 0, 0, true, false, baseline
            ));

            // 4. Pre-init baseline == None must accept valid PE headers even if SizeOfImage > 0x00FF_FFFF
            assert!(evaluate_stealth_header_state(
                0x5A4D,
                lfanew,
                0x0000_4550,
                0x020B,
                input.entry_point,
                sz_obfuscated | 0x0200_0000,
                false,
                false,
                None,
            ));

            // 5. Tampered baseline fields must fail
            if input.ep_delta != 0 {
                assert!(!evaluate_stealth_header_state(
                    0x5A4D,
                    lfanew,
                    0x0000_4550,
                    0x020B,
                    input.entry_point ^ input.ep_delta,
                    sz_obfuscated,
                    false,
                    false,
                    baseline,
                ));
            }
            if input.sig_delta != 0 {
                assert!(!evaluate_stealth_header_state(
                    0x5A4D,
                    lfanew,
                    0x0000_4550 ^ input.sig_delta,
                    0x020B,
                    input.entry_point,
                    sz_obfuscated,
                    false,
                    false,
                    baseline,
                ));
            }
            if input.e_magic_delta != 0 {
                assert!(!evaluate_stealth_header_state(
                    0x5A4D ^ input.e_magic_delta,
                    lfanew,
                    0x0000_4550,
                    0x020B,
                    input.entry_point,
                    sz_obfuscated,
                    false,
                    false,
                    baseline,
                ));
            }
            if input.opt_magic_delta != 0 {
                assert!(!evaluate_stealth_header_state(
                    0x5A4D,
                    lfanew,
                    0x0000_4550,
                    0x020B ^ input.opt_magic_delta,
                    input.entry_point,
                    sz_obfuscated,
                    false,
                    false,
                    baseline,
                ));
            }
            if input.sz_delta != 0 {
                assert!(!evaluate_stealth_header_state(
                    0x5A4D,
                    lfanew,
                    0x0000_4550,
                    0x020B,
                    input.entry_point,
                    sz_obfuscated ^ input.sz_delta,
                    false,
                    false,
                    baseline,
                ));
            }
            // Full-wiped baseline rejects reappearing headers
            assert!(!evaluate_stealth_header_state(
                0x5A4D,
                lfanew,
                0x0000_4550,
                0x020B,
                input.entry_point,
                sz_obfuscated,
                false,
                false,
                Some((0, 0, 0, true)),
            ));
        });
}

/// F9 Live Harness 3: Live `Protector::encrypt_data` / `decrypt_data` (`sha256_ctr_xor`) and
/// `Protector::seal_authenticated` / `unseal_authenticated` roundtrip cleanly, match the Verus
/// stream XOR model, reject ciphertext tampering, and diverge when poisoned.
#[test]
fn prop_live_protector_encrypt_decrypt_roundtrip() {
    check!()
        .with_arbitrary::<(u32, Vec<u8>)>()
        .with_iterations(24)
        .for_each(|(seed, payload)| {
            let guard = ProtectorStateGuard::acquire();
            let protector = guard.ensure_clean_protector(*seed);

            let ct = protector.encrypt_data(payload);
            assert_eq!(ct.len(), payload.len());
            let pt = protector.decrypt_data(&ct);
            assert_eq!(&pt, payload);

            // Authenticated seal/unseal roundtrip with fresh nonces
            let sealed1 = protector.seal_authenticated(b"aad-v1", payload);
            let sealed2 = protector.seal_authenticated(b"aad-v1", payload);
            assert_ne!(sealed1.nonce, sealed2.nonce);
            assert_eq!(
                protector.unseal_authenticated(&sealed1).as_deref(),
                Ok(payload.as_slice())
            );
            let mut tampered = sealed1.clone();
            tampered.tag[0] ^= 0xFF;
            assert!(matches!(
                protector.unseal_authenticated(&tampered),
                Err(VerificationError::InvalidCredential)
            ));

            // Cross-check Verus stream XOR involution spec
            let ks_word = expected_clean_token_for_process();
            let pt_word = u64::from_le_bytes({
                let mut buf = [0u8; 8];
                let take = payload.len().min(8);
                buf[..take].copy_from_slice(&payload[..take]);
                buf
            });
            let enc_word = exec_stream_xor_roundtrip(pt_word, ks_word);
            assert_eq!(exec_stream_xor_roundtrip(enc_word, ks_word), pt_word);
            assert_ne!(exec_stream_xor_roundtrip(enc_word, ks_word ^ 1), pt_word);

            if !payload.is_empty() {
                global_state::trigger_silent_poisoning();
                let poisoned_pt = protector.decrypt_data(&ct);
                assert_ne!(&poisoned_pt, payload);
                assert!(matches!(
                    protector.unseal_authenticated(&sealed1),
                    Err(VerificationError::RuntimeStatePoisoned)
                ));
            }
        });
}

/// F9 Live Harness 4: Coupled `Protector::verify_secret`, domain separation, branchless
/// capability mask coupling, and opt-in `EnvironmentPolicy` gate (`EnvironmentBlocked` vs `InvalidCredential`).
#[test]
fn prop_live_protector_verify_secret_and_env_policy() {
    check!()
        .with_arbitrary::<LicenseProbeEnsemble>()
        .with_iterations(16)
        .for_each(|input| {
            let guard = ProtectorStateGuard::acquire();
            let protector = guard.ensure_clean_protector(input.seed);

            assert_eq!(
                SecretCommitment::MIN_RECOMMENDED_ITERATIONS,
                10_000,
                "Minimum recommended iterations must remain 10,000"
            );

            let salt = *b"prot-harness-slt";
            let ctx = *b"prot-harness-ctx";
            let commitment = SecretCommitment::from_secret(&input.chars, salt, ctx, 4);
            let sealed = seal_with_secret(
                &input.chars,
                &commitment,
                *b"prot-nonce-16byt",
                b"harness-aad",
                b"verified-payload",
            );
            let static_sealed = StaticSealedPayload {
                nonce: &sealed.nonce,
                aad: &sealed.aad,
                ciphertext: &sealed.ciphertext,
                tag: &sealed.tag,
            };

            // Domain separation: expected_digest (verify) cannot unseal seal payload
            assert_ne!(commitment.expected_digest, sealed.tag);

            // Default policy does not block CI environments
            let prev_ci = std::env::var("CI").ok();
            std::env::set_var("CI", "true");
            let cap = protector
                .verify_secret_with_env_gate(&input.chars, &commitment)
                .expect("valid secret must succeed under default policy even in CI");
            assert_eq!(
                cap.unseal_authenticated(&sealed).as_deref(),
                Ok(b"verified-payload".as_slice())
            );
            assert_eq!(
                cap.unseal_static(&static_sealed).as_deref(),
                Ok(b"verified-payload".as_slice())
            );
            assert_ne!(cap.derive_subkey(b"a"), cap.derive_subkey(b"b"));

            // Strict opt-in blocks CI deterministically before credential error
            let strict = Protector::new_with_policy(input.seed, EnvironmentPolicy::strict_opt_in());
            guard.reset_clean(input.seed);
            let mut wrong = input.chars;
            wrong[(input.corrupt_idx as usize) % 32] ^= 0x01;
            assert!(matches!(
                strict.verify_secret_with_env_gate(&wrong, &commitment),
                Err(VerificationError::EnvironmentBlocked)
            ));
            assert!(matches!(
                strict.verify_secret(&wrong, &commitment),
                Err(VerificationError::InvalidCredential)
            ));

            match prev_ci {
                Some(v) => std::env::set_var("CI", v),
                None => std::env::remove_var("CI"),
            }

            // Verus capability mask coupling check
            assert_eq!(
                exec_capability_mask_coupling(0xCAFE_BABE, 0x1234_5678, 0, 0, 0),
                0xCAFE_BABE
            );
            assert_ne!(
                exec_capability_mask_coupling(0xCAFE_BABE, 0x1234_5678, 1, 0, 0),
                0xCAFE_BABE
            );

            // Poisoned environment must reject even valid secrets
            global_state::trigger_silent_poisoning();
            assert!(matches!(
                protector.verify_secret(&input.chars, &commitment),
                Err(VerificationError::RuntimeStatePoisoned)
            ));
        });
}

/// F9 Live Harness 5: `SecureResult::into_inner()` genuinely corrupts when `score > 50`
/// (matching `into_inner_specialized()`), while `into_inner_unsafe()` preserves the raw value.
#[test]
fn prop_live_secure_result_into_inner() {
    check!()
        .with_arbitrary::<(u32, u32, i64, bool, String)>()
        .with_iterations(16)
        .for_each(|(seed, val_u32, val_i64, val_bool, val_str)| {
            let guard = ProtectorStateGuard::acquire();
            guard.reset_clean(*seed);

            // Clean threshold <= 50 (single High adds 30 in debug, 50 in release -> <= 50)
            global_state::add_suspicion(DetectionSeverity::High);
            assert!(global_state::get_suspicion_score() <= 50);
            assert_eq!(SecureResult::new(*val_u32).into_inner(), *val_u32);
            assert_eq!(SecureResult::new(*val_i64).into_inner(), *val_i64);
            assert_eq!(SecureResult::new(*val_bool).into_inner(), *val_bool);
            assert_eq!(SecureResult::new(val_str.clone()).into_inner(), *val_str);

            // Escalate > 50 (second High puts score >= 60 > 50)
            global_state::add_suspicion(DetectionSeverity::High);
            assert!(global_state::get_suspicion_score() > 50);
            assert_ne!(SecureResult::new(*val_u32).into_inner(), *val_u32);
            assert_ne!(SecureResult::new(*val_i64).into_inner(), *val_i64);
            assert_eq!(SecureResult::new(*val_i64).into_inner_unsafe(), *val_i64);
            assert_ne!(SecureResult::new(*val_bool).into_inner(), *val_bool);
            assert_eq!(
                SecureResult::new(*val_bool).into_inner(),
                SecureResult::new(*val_bool).into_inner_specialized()
            );
            assert_eq!(
                SecureResult::new(val_str.clone()).into_inner_unsafe(),
                *val_str
            );
            if !val_str.is_empty() {
                let corrupted_str = SecureResult::new(val_str.clone()).into_inner();
                assert_ne!(&corrupted_str, val_str);
            }
        });
}

/// F9 Live Harness 6: Overflow-free `compute_soft_corruption_delay_ms` (including `u32::MAX` honeytrap)
/// and UTF-8 safe `Corruptible` / `ContextualCorruption` mutation for arbitrary multi-byte strings.
#[test]
fn prop_live_corruptible_utf8_and_soft_corruption_u32_max() {
    check!()
        .with_arbitrary::<Utf8CorruptionEnsemble>()
        .with_iterations(64)
        .for_each(|input| {
            // 1. Pure delay clamping & Verus companion equivalence
            for score in [0u32, 49, 50, 51, 70, 65_586, 1_000_000, u32::MAX] {
                for is_main in [false, true] {
                    let live = compute_soft_corruption_delay_ms(score, is_main);
                    let verus_exec = exec_soft_corruption_delay(score, is_main);
                    assert_eq!(live, verus_exec);
                    assert!(live <= if is_main { 50 } else { 500 });
                }
            }
            assert_eq!(compute_soft_corruption_delay_ms(u32::MAX, true), 50);
            assert_eq!(compute_soft_corruption_delay_ms(u32::MAX, false), 500);

            // 2. Non-ASCII Unicode scalar bit-0 flip safety (Verus companion)
            let candidate_cp = 0x80 + (input.non_ascii_cp % (0x10_FFFF - 0x80 + 1));
            if let Some(ch) = char::from_u32(candidate_cp) {
                let mutated = exec_corrupt_non_ascii_scalar(ch as u32);
                assert_ne!(mutated, ch as u32);
                assert!(char::from_u32(mutated).is_some());
            }

            let guard = ProtectorStateGuard::acquire();
            guard.reset_clean(0x5566_7788);
            let clean_tok = expected_clean_token_for_process();

            // 3. UTF-8 Corruptible on arbitrary strings and multi-byte crab probes
            let poisoned_tok = clean_tok ^ (input.token_delta | 1);
            let out = Corruptible::corrupt_if_needed(input.text.clone(), poisoned_tok);
            assert_eq!(out.chars().count(), input.text.chars().count());
            if input.text.is_empty() {
                assert!(out.is_empty());
            } else {
                assert_ne!(out, input.text);
            }

            for crab in ["🦀", "🦀αβγδ"] {
                for tok in [1u64, clean_tok ^ 1] {
                    let mutated = Corruptible::corrupt_if_needed(crab.to_string(), tok);
                    assert_ne!(mutated, crab);
                    assert_eq!(mutated.chars().count(), crab.chars().count());
                }
            }

            // Clean i64 Corruptible must be exact identity
            for sample_i64 in [0i64, -1, i64::MIN, i64::MAX, input.token_delta as i64] {
                assert_eq!(
                    Corruptible::corrupt_if_needed(sample_i64, clean_tok),
                    sample_i64
                );
                assert_ne!(Corruptible::corrupt_if_needed(sample_i64, 0u64), sample_i64);
                assert_ne!(
                    Corruptible::corrupt_if_needed(sample_i64, poisoned_tok),
                    sample_i64
                );
            }

            // 4. Honeytrap 0xFFFF_FFFF soft + hard corruption without panic
            for _ in 0..12 {
                global_state::add_suspicion(DetectionSeverity::Critical);
            }
            assert_eq!(global_state::get_suspicion_score(), u32::MAX);
            let corrupted_num = Corruptible::corrupt_if_needed(42u32, clean_tok ^ 1);
            assert_ne!(corrupted_num, 42);
            let corrupted_i64 = Corruptible::corrupt_if_needed(-42i64, clean_tok);
            assert_ne!(corrupted_i64, -42);
            let ctx_i64 = SecureResult::new(12345i64).into_inner();
            assert_ne!(ctx_i64, 12345i64);
            let ctx_crab = SecureResult::new(String::from("🦀")).into_inner();
            assert_ne!(ctx_crab, "🦀");
        });
}

//! Bolero Property-Based Testing Harness: Public Key Material
//!
//! Executable counterpart of `verus_proofs::public_key_material_proofs`. Where the
//! Verus module proves the *models*, these harnesses run the same claims against the
//! live crate, using only the public API an out-of-tree attacker can reach.
//!
//! Vulnerability 1 (stream/seal key derived from public state) - now remediated:
//! `deterministic_public_state_cannot_reproduce_keystream` was RED before the fix
//! (the byte-key pair `(enc, vm)` was found by brute force over public state) and
//! is GREEN after it.
//!
//! Vulnerability 2 (resettable poison latch) - still open:
//! `prop_poison_latch_and_suspicion_are_externally_resettable` documents that the
//! "irreversible" latch lives in a `pub static`, so an attacker can write the
//! publicly computable clean value back and clear `is_environment_poisoned()`.

use arbitrary::Arbitrary;
use bolero::check;
use std::sync::atomic::Ordering;
use std::sync::{Mutex, MutexGuard};

use crate::protector::global_state::{
    self, DIAGNOSTIC_MODE, GLOBAL_ENCRYPTION_KEY, GLOBAL_INTEGRITY_HASH, GLOBAL_LAST_DECAY_TIME,
    GLOBAL_SIPHASH_V0, GLOBAL_SIPHASH_V1, GLOBAL_SIPHASH_V2, GLOBAL_SIPHASH_V3,
    GLOBAL_STATE_INITIALIZED, GLOBAL_VIRTUAL_MACHINE_KEY, LAST_VM_HEARTBEAT, PENDING_VEH_SUSPICION,
    POISON_SEED, PRE_INIT_SUSPICION, SUSPICION_SHARDS, TRIGGERED_CHECKPOINTS,
};
use crate::protector::pe_integrity::INTEGRITY_TOKEN;
use crate::protector::seed_orchestrator::{get_base_seed, SeedOrchestrator};
use crate::protector::tiny_vm::is_environment_poisoned;
use crate::protector::verification::{hmac_sha256, sha256};
use crate::protector::{
    expected_clean_token_for_process, get_suspicion_score, Protector, SecureVault,
    ShieldedExecution,
};

static PUBLIC_KEY_SUITE_MUTEX: &'static std::sync::Mutex<()> =
    crate::bolero_harnesses::isolation::SUITE_STATE_MUTEX_REF;

/// Isolation guard for the global protector state (mirrors the suite convention).
struct PublicStateGuard {
    _lock: MutexGuard<'static, ()>,
    shards: [u32; 128],
    poison_seed: u64,
    enc_key: u8,
    vm_key: u8,
    initialized: bool,
    pre_init: u32,
    pending_veh: u32,
    diagnostic_mode: bool,
    integrity_hash: u64,
    siphash_v0: u64,
    siphash_v1: u64,
    siphash_v2: u64,
    siphash_v3: u64,
    last_decay: u64,
    checkpoints: [u32; 8],
    integrity_token: u64,
    last_vm_heartbeat: u64,
    trip_latched: bool,
}

impl PublicStateGuard {
    fn acquire() -> Self {
        let lock = PUBLIC_KEY_SUITE_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut shards = [0u32; 128];
        for (i, slot) in shards.iter_mut().enumerate() {
            *slot = SUSPICION_SHARDS[i].load(Ordering::SeqCst);
        }
        Self {
            _lock: lock,
            shards,
            poison_seed: POISON_SEED.load(Ordering::SeqCst),
            enc_key: GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst),
            vm_key: GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst),
            initialized: GLOBAL_STATE_INITIALIZED.load(Ordering::SeqCst),
            pre_init: PRE_INIT_SUSPICION.load(Ordering::SeqCst),
            pending_veh: PENDING_VEH_SUSPICION.load(Ordering::SeqCst),
            diagnostic_mode: DIAGNOSTIC_MODE.load(Ordering::SeqCst),
            integrity_hash: GLOBAL_INTEGRITY_HASH.load(Ordering::SeqCst),
            siphash_v0: GLOBAL_SIPHASH_V0.load(Ordering::SeqCst),
            siphash_v1: GLOBAL_SIPHASH_V1.load(Ordering::SeqCst),
            siphash_v2: GLOBAL_SIPHASH_V2.load(Ordering::SeqCst),
            siphash_v3: GLOBAL_SIPHASH_V3.load(Ordering::SeqCst),
            last_decay: GLOBAL_LAST_DECAY_TIME.load(Ordering::SeqCst),
            checkpoints: core::array::from_fn(|i| TRIGGERED_CHECKPOINTS[i].load(Ordering::SeqCst)),
            integrity_token: INTEGRITY_TOKEN.load(Ordering::SeqCst),
            last_vm_heartbeat: LAST_VM_HEARTBEAT.load(Ordering::SeqCst),
            trip_latched: global_state::is_poison_latched(),
        }
    }

    fn reset_clean(&self) {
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
        INTEGRITY_TOKEN.store(0xDEAD_BEEF_CAFE_BABE, Ordering::SeqCst);
        LAST_VM_HEARTBEAT.store(0, Ordering::SeqCst);
        // Test-only: the trip latch is one-way in production, so the suite needs
        // the `testing` feature hook to set up a clean process between properties.
        global_state::reset_trip_latch_for_tests();
        SeedOrchestrator::invalidate_cache();
        let _ = SeedOrchestrator::reconstruct();
    }
}

impl Drop for PublicStateGuard {
    fn drop(&mut self) {
        for (i, &val) in self.shards.iter().enumerate() {
            SUSPICION_SHARDS[i].store(val, Ordering::SeqCst);
        }
        POISON_SEED.store(self.poison_seed, Ordering::SeqCst);
        GLOBAL_ENCRYPTION_KEY.store(self.enc_key, Ordering::SeqCst);
        GLOBAL_VIRTUAL_MACHINE_KEY.store(self.vm_key, Ordering::SeqCst);
        GLOBAL_STATE_INITIALIZED.store(self.initialized, Ordering::SeqCst);
        PRE_INIT_SUSPICION.store(self.pre_init, Ordering::SeqCst);
        PENDING_VEH_SUSPICION.store(self.pending_veh, Ordering::SeqCst);
        DIAGNOSTIC_MODE.store(self.diagnostic_mode, Ordering::SeqCst);
        GLOBAL_INTEGRITY_HASH.store(self.integrity_hash, Ordering::SeqCst);
        GLOBAL_SIPHASH_V0.store(self.siphash_v0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V1.store(self.siphash_v1, Ordering::SeqCst);
        GLOBAL_SIPHASH_V2.store(self.siphash_v2, Ordering::SeqCst);
        GLOBAL_SIPHASH_V3.store(self.siphash_v3, Ordering::SeqCst);
        GLOBAL_LAST_DECAY_TIME.store(self.last_decay, Ordering::SeqCst);
        for (i, &val) in self.checkpoints.iter().enumerate() {
            TRIGGERED_CHECKPOINTS[i].store(val, Ordering::SeqCst);
        }
        INTEGRITY_TOKEN.store(self.integrity_token, Ordering::SeqCst);
        LAST_VM_HEARTBEAT.store(self.last_vm_heartbeat, Ordering::SeqCst);
        global_state::set_trip_latch_for_tests(self.trip_latched);
        SeedOrchestrator::invalidate_cache();
    }
}

// ---------------------------------------------------------------------------
// Attacker-side re-implementations built ONLY from the public surface
// ---------------------------------------------------------------------------

/// `compute_runtime_token_from_state` (src/protector/mod.rs:277-297) rebuilt from
/// public functions and public statics - no internal access.
fn attacker_runtime_token() -> u64 {
    let base_seed = get_base_seed() as u64;
    let expected_clean_poison = base_seed ^ 0xCAFE_BABE_1337_BEEF;
    let poison = POISON_SEED.load(Ordering::SeqCst);
    let score = get_suspicion_score();
    let clean_token = expected_clean_token_for_process();
    // The framework's clean verdict is also visible through the public latch
    // accessors, so an attacker models it exactly the way the framework does.
    let poison_clean =
        (poison == 0 || poison == expected_clean_poison) && global_state::poison_state_is_clean();
    if score == 0 && poison_clean {
        clean_token
    } else {
        let shift = (score % 61).max(1);
        let mutated = clean_token
            .wrapping_add(score as u64)
            .rotate_left(shift)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ poison;
        if mutated == clean_token {
            mutated ^ 0xDEAD_C0DE_0000_0001
        } else {
            mutated
        }
    }
}

/// `sha256_ctr_xor` (src/protector/verification.rs:265-288) rebuilt from the public
/// `sha256`, since the real one is `pub(crate)`.
fn attacker_ctr_xor(key: &[u8; 32], nonce: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let ks = keystream(key, nonce, data.len());
    data.iter().zip(ks.iter()).map(|(d, k)| d ^ k).collect()
}

/// The stream nonce is a fixed SHA-256 of a public constant (mod.rs:300-305).
fn attacker_stream_nonce() -> [u8; 16] {
    let h = sha256(b"fdebug:protector-stream-nonce:v1");
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&h[..16]);
    nonce
}

#[derive(Arbitrary, Debug, Clone)]
pub struct StreamAttackInput {
    pub seed: u32,
    pub payload: Vec<u8>,
    pub poison: bool,
}

/// Brute-force space for the two public byte keys: `enc` and `vm` are each one byte
/// (`GLOBAL_*_KEY ^ token_byte`), so an attacker can simply try all 65536 pairs.
/// This removes any dependence on the timing-sensitive detection-vector token.
const BYTE_KEY_SPACE: u32 = 256;

fn keystream(key: &[u8; 32], nonce: &[u8; 16], len: usize) -> Vec<u8> {
    let mut block_in = [0u8; 56];
    block_in[..32].copy_from_slice(key);
    block_in[32..48].copy_from_slice(nonce);
    let mut out = Vec::with_capacity(len);
    let mut counter = 0u64;
    while out.len() < len {
        block_in[48..56].copy_from_slice(&counter.to_le_bytes());
        let ks = sha256(&block_in);
        let take = std::cmp::min(32, len - out.len());
        out.extend_from_slice(&ks[..take]);
        counter += 1;
    }
    out
}

/// Returns the `(enc, vm)` pair that reproduces `real_ks`, if any. Existence of such a
/// pair means the framework's stream key is a function of public state only.
fn find_public_byte_key_pair(
    transformation_key: u64,
    base_seed: u64,
    nonce: &[u8; 16],
    real_ks: &[u8],
) -> Option<(u8, u8)> {
    for e in 0..BYTE_KEY_SPACE {
        for v in 0..BYTE_KEY_SPACE {
            let mut msg = [0u8; 18];
            msg[..8].copy_from_slice(&transformation_key.to_le_bytes());
            msg[8..16].copy_from_slice(&base_seed.to_le_bytes());
            msg[16] = e as u8;
            msg[17] = v as u8;
            let key = hmac_sha256(&msg, b"fdebug:protector-stream-key:v1");
            if keystream(&key, nonce, real_ks.len()) == real_ks {
                return Some((e as u8, v as u8));
            }
        }
    }
    None
}

/// Vulnerability 1 (post-remediation property), deterministic form.
///
/// The applied keystream is fully observable (`ciphertext XOR plaintext`). An
/// external attacker knows every public export and can enumerate all `2^16`
/// `(enc, vm)` byte-key pairs, so if ANY pair reproduces the keystream the key
/// is a function of public state only.
///
/// History: before the fix this test was RED - the pair `(154, 1)` reproduced the
/// framework keystream exactly. After the fix no pair exists.
#[test]
fn deterministic_public_state_cannot_reproduce_keystream() {
    check!()
        .with_arbitrary::<u32>()
        .with_iterations(4)
        .for_each(|seed| {
            let guard = PublicStateGuard::acquire();
            guard.reset_clean();
            let protector = crate::protector::setup_anti_debug!(*seed);
            guard.reset_clean();

            let payload = b"fdebug-public-state-probe-0123456789".to_vec();
            let ciphertext = protector.obfuscate(&payload);
            let real_ks: Vec<u8> = ciphertext
                .as_bytes()
                .iter()
                .zip(payload.iter())
                .map(|(c, p)| c ^ p)
                .collect();

            // Non-vacuity: a genuine keystream was applied.
            assert!(
                real_ks.iter().any(|&b| b != 0),
                "framework keystream must not be all-zero"
            );

            let nonce = attacker_stream_nonce();
            let base_seed = get_base_seed() as u64;
            // Every transformation key an attacker can compute from public state.
            let tk_candidates = [expected_clean_token_for_process(), attacker_runtime_token()];
            for tk in tk_candidates {
                let hit = find_public_byte_key_pair(tk, base_seed, &nonce, &real_ks);
                assert!(
                    hit.is_none(),
                    "stream key was reproduced from public state alone via (enc={:?}, vm={:?})",
                    hit.map(|p| p.0),
                    hit.map(|p| p.1)
                );
            }

            // The legitimate holder must still round-trip.
            assert_eq!(protector.decrypt_data(&ciphertext), payload);
        });
}

#[derive(Arbitrary, Debug, Clone)]
pub struct LatchResetInput {
    pub seed: u32,
    pub shard_val: u32,
}

/// Vulnerability 2 (post-remediation property).
///
/// The poison state used to be judged only from `POISON_SEED` and the shard
/// array, all `pub static` whose "clean" values are computable from public
/// exports, so an attacker could restore a clean verdict at will.
///
/// Now a private one-way trip latch backs the verdict. This property lets the
/// attacker do everything they still can from outside - rewrite `POISON_SEED`
/// with the public clean value, zero every shard, clear both accumulators - and
/// asserts the process still reports poisoned and the token still differs from
/// the clean one.
///
/// History: before the fix this test was RED (`is_environment_poisoned()`
/// returned false and the token collapsed onto the clean token).
#[test]
fn prop_trip_latch_and_suspicion_cannot_be_externally_reset() {
    check!()
        .with_arbitrary::<LatchResetInput>()
        .with_iterations(32)
        .for_each(|input| {
            let guard = PublicStateGuard::acquire();
            guard.reset_clean();
            let _protector = crate::protector::setup_anti_debug!(input.seed);
            guard.reset_clean();

            // 1. Framework poisons itself.
            global_state::trigger_silent_poisoning();
            POISON_SEED.fetch_or(1 << 63, Ordering::SeqCst);
            SUSPICION_SHARDS[(input.shard_val % 128) as usize]
                .store(input.shard_val | 1, Ordering::SeqCst);
            assert!(
                is_environment_poisoned() || get_suspicion_score() > 0,
                "precondition: state must be observably poisoned"
            );

            // 2. Attacker writes the publicly computable clean value back and
            //    wipes every shard/accumulator they can still reach.
            let base_seed = get_base_seed() as u64;
            POISON_SEED.store(0xCAFE_BABE_1337_BEEF ^ base_seed, Ordering::SeqCst);
            for slot in SUSPICION_SHARDS.iter() {
                slot.store(0, Ordering::SeqCst);
            }
            PRE_INIT_SUSPICION.store(0, Ordering::SeqCst);
            PENDING_VEH_SUSPICION.store(0, Ordering::SeqCst);

            // 3. The latch must hold: no external write can restore a clean verdict.
            assert!(
                is_environment_poisoned(),
                "one-way trip latch must survive rewriting POISON_SEED with the public clean value"
            );
            assert!(
                global_state::is_poison_latched(),
                "one-way trip latch must remain armed"
            );
            assert!(
                !global_state::poison_state_is_clean(),
                "poison state must not report clean once the latch is armed"
            );
            assert_ne!(
                attacker_runtime_token(),
                expected_clean_token_for_process(),
                "token must not collapse back onto the public clean token"
            );
        });
}

//! Suite-wide global state isolation for Bolero property harnesses.
//!
//! # Root cause
//!
//! `fdebug` stores its runtime security state in process-global atomics
//! (`POISON_SEED`, `SUSPICION_SHARDS`, `INTEGRITY_TOKEN`, `GLOBAL_SIPHASH_V*`,
//! the one-way `TRIP_LATCH`, ...). The property harnesses mutate these globals
//! directly to set up adversarial preconditions. Historically each harness file
//! defined its own RAII guard and its own `Mutex`, and several harnesses
//! restored only a subset of the globals. Under `--test-threads=1` the test
//! runner still executes tests from different modules sequentially in a single
//! process, so an un-restored atomic or an overlapping per-module mutex leaks
//! state into the next property and produces order-dependent failures.
//!
//! # Fix
//!
//! A single process-wide `Mutex` plus a complete RAII snapshot/restore of every
//! global atomic touched by the core. Every harness acquires `SuiteStateGuard`
//! at the start of each property iteration (or test), which serializes the
//! entire suite and restores the exact pre-test state on drop. This is a test
//! harness isolation fix: no production behavior, public API, or property
//! assertion is changed.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use fuckDebug::protector::anti_debug;
use fuckDebug::protector::decoy_system;
use fuckDebug::protector::global_state::{
    self, DIAGNOSTIC_MODE, GLOBAL_ENCRYPTION_KEY, GLOBAL_INTEGRITY_HASH, GLOBAL_LAST_DECAY_TIME,
    GLOBAL_SIPHASH_V0, GLOBAL_SIPHASH_V1, GLOBAL_SIPHASH_V2, GLOBAL_SIPHASH_V3,
    GLOBAL_STATE_INITIALIZED, GLOBAL_VIRTUAL_MACHINE_KEY, LAST_VM_HEARTBEAT, PENDING_VEH_SUSPICION,
    POISON_SEED, PRE_INIT_SUSPICION, SUSPICION_SHARDS, TRIGGERED_CHECKPOINTS,
};
use fuckDebug::protector::pe_integrity::INTEGRITY_TOKEN;
use fuckDebug::protector::seed_orchestrator::SeedOrchestrator;

/// One mutex for the whole verification suite. Every harness that touches
/// global core state acquires this lock so properties cannot interleave.
pub static SUITE_STATE_MUTEX: Mutex<()> = Mutex::new(());

/// Shared static reference so each harness can alias the same lock without
/// attempting to move the non-`Copy` `Mutex` out of a `static` item.
pub static SUITE_STATE_MUTEX_REF: &'static Mutex<()> = &SUITE_STATE_MUTEX;

/// Acquires the suite-wide isolation guard at the start of a property test.
/// Use via `suite_isolation!();` as the first statement in each `#[test]`.
#[macro_export]
macro_rules! suite_isolation {
    () => {
        let _suite_guard = $crate::bolero_harnesses::isolation::SuiteStateGuard::acquire();
    };
}

struct Snapshot {
    shards: [u32; 128],
    checkpoints: [u32; 8],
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
    pre_init_suspicion: u32,
    pending_veh_suspicion: u32,
    integrity_token: u64,
    last_vm_heartbeat: u64,
    trip_latched: bool,
    golden_marker_hash: u32,
    expected_kernel_dbg_hash: u32,
    expected_proc_dbg_hash: u32,
    expected_anti_tamper_hash: u32,
}

/// RAII snapshot/restore guard holding the suite-wide serialization lock.
pub struct SuiteStateGuard {
    _lock: MutexGuard<'static, ()>,
    snapshot: Snapshot,
}

impl SuiteStateGuard {
    /// Acquires the global suite lock and snapshots all core global atomics.
    #[must_use]
    pub fn acquire() -> Self {
        let lock = SUITE_STATE_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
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
            snapshot: Snapshot {
                shards,
                checkpoints,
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
                pre_init_suspicion: PRE_INIT_SUSPICION.load(Ordering::SeqCst),
                pending_veh_suspicion: PENDING_VEH_SUSPICION.load(Ordering::SeqCst),
                integrity_token: INTEGRITY_TOKEN.load(Ordering::SeqCst),
                last_vm_heartbeat: LAST_VM_HEARTBEAT.load(Ordering::SeqCst),
                trip_latched: global_state::is_poison_latched(),
                golden_marker_hash: anti_debug::GOLDEN_MARKER_HASH.load(Ordering::SeqCst),
                expected_kernel_dbg_hash: decoy_system::EXPECTED_KERNEL_DEBUGGER_HASH
                    .load(Ordering::SeqCst),
                expected_proc_dbg_hash: decoy_system::EXPECTED_PROCESS_DEBUGGED_HASH
                    .load(Ordering::SeqCst),
                expected_anti_tamper_hash: decoy_system::EXPECTED_ANTI_TAMPER_HASH
                    .load(Ordering::SeqCst),
            },
        }
    }

    /// Restores the pristine clean baseline for a property iteration. Only the
    /// test-only trip latch hook (gated by the `testing` feature) is used;
    /// production security behavior is untouched.
    pub fn reset_clean(&self) {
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
        GLOBAL_INTEGRITY_HASH.store(0x1234_5678_ABCDEF00, Ordering::SeqCst);
        GLOBAL_LAST_DECAY_TIME.store(0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V0.store(0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V1.store(0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V2.store(0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V3.store(0, Ordering::SeqCst);
        INTEGRITY_TOKEN.store(0xDEAD_BEEF_CAFE_BABE, Ordering::SeqCst);
        LAST_VM_HEARTBEAT.store(0, Ordering::SeqCst);
        anti_debug::reset_timing_window();
        anti_debug::reset_global_detection_vector();
        global_state::reset_trip_latch_for_tests();
        SeedOrchestrator::invalidate_cache();
        let _ = SeedOrchestrator::reconstruct();
    }
}

impl Drop for SuiteStateGuard {
    fn drop(&mut self) {
        let s = &self.snapshot;
        for (i, &val) in s.shards.iter().enumerate() {
            SUSPICION_SHARDS[i].store(val, Ordering::SeqCst);
        }
        for (i, &val) in s.checkpoints.iter().enumerate() {
            TRIGGERED_CHECKPOINTS[i].store(val, Ordering::SeqCst);
        }
        PRE_INIT_SUSPICION.store(s.pre_init_suspicion, Ordering::SeqCst);
        PENDING_VEH_SUSPICION.store(s.pending_veh_suspicion, Ordering::SeqCst);
        GLOBAL_LAST_DECAY_TIME.store(s.last_decay, Ordering::SeqCst);
        GLOBAL_INTEGRITY_HASH.store(s.integrity_hash, Ordering::SeqCst);
        POISON_SEED.store(s.poison_seed, Ordering::SeqCst);
        GLOBAL_ENCRYPTION_KEY.store(s.enc_key, Ordering::SeqCst);
        GLOBAL_VIRTUAL_MACHINE_KEY.store(s.vm_key, Ordering::SeqCst);
        DIAGNOSTIC_MODE.store(s.diagnostic_mode, Ordering::SeqCst);
        GLOBAL_SIPHASH_V0.store(s.siphash_v0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V1.store(s.siphash_v1, Ordering::SeqCst);
        GLOBAL_SIPHASH_V2.store(s.siphash_v2, Ordering::SeqCst);
        GLOBAL_SIPHASH_V3.store(s.siphash_v3, Ordering::SeqCst);
        GLOBAL_STATE_INITIALIZED.store(s.initialized, Ordering::SeqCst);
        INTEGRITY_TOKEN.store(s.integrity_token, Ordering::SeqCst);
        LAST_VM_HEARTBEAT.store(s.last_vm_heartbeat, Ordering::SeqCst);
        anti_debug::GOLDEN_MARKER_HASH.store(s.golden_marker_hash, Ordering::SeqCst);
        decoy_system::EXPECTED_KERNEL_DEBUGGER_HASH
            .store(s.expected_kernel_dbg_hash, Ordering::SeqCst);
        decoy_system::EXPECTED_PROCESS_DEBUGGED_HASH
            .store(s.expected_proc_dbg_hash, Ordering::SeqCst);
        decoy_system::EXPECTED_ANTI_TAMPER_HASH
            .store(s.expected_anti_tamper_hash, Ordering::SeqCst);
        global_state::set_trip_latch_for_tests(s.trip_latched);
        anti_debug::reset_timing_window();
        anti_debug::reset_global_detection_vector();
        SeedOrchestrator::invalidate_cache();
        let _ = SeedOrchestrator::reconstruct();
    }
}

/// RAII stop signal for background mutator threads spawned by a property.
///
/// If the property panics (the usual way a RED proof reports failure), the
/// `stop.store(true)` after the assertion loop is never reached and the
/// mutator keeps churning `GLOBAL_VIRTUAL_MACHINE_KEY` / `INTEGRITY_TOKEN`
/// forever, poisoning every subsequent test in the same process. Dropping
/// this guard on unwind sets the flag so the thread exits promptly instead.
pub struct StopOnDrop {
    flag: Arc<AtomicBool>,
    handles: Vec<std::thread::JoinHandle<()>>,
}

impl StopOnDrop {
    pub fn new(flag: Arc<AtomicBool>) -> Self {
        Self {
            flag,
            handles: Vec::new(),
        }
    }

    pub fn track(&mut self, handle: std::thread::JoinHandle<()>) {
        self.handles.push(handle);
    }

    pub fn join_all(&mut self) {
        self.flag.store(true, Ordering::Relaxed);
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.flag.store(true, Ordering::Relaxed);
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

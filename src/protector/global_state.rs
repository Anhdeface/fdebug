#![allow(
    non_snake_case,
    dead_code,
    unused_variables,
    unused_imports,
    clippy::all
)]
//! Global state management for the anti-debug system with SipHash-based encryption
//! 128-shard architecture with 50% Active/Decoy distribution for enhanced obfuscation
// github.com/anhdeface
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
/// Diagnostic mode for debugging false positives (disabled by default in release builds)
pub static DIAGNOSTIC_MODE: AtomicBool = AtomicBool::new(cfg!(debug_assertions));

/// Explicitly enable or disable diagnostic mode at runtime
pub fn set_diagnostic_mode(enabled: bool) {
    DIAGNOSTIC_MODE.store(enabled, Ordering::SeqCst);
}
/// Guard to ensure shards are initialized before adding or reconstructing suspicion
pub static GLOBAL_STATE_INITIALIZED: AtomicBool = AtomicBool::new(false);
/// Pre-initialization suspicion accumulator (drained on `initialize_veh_protection`)
pub static PRE_INIT_SUSPICION: AtomicU32 = AtomicU32::new(0);
/// Lock-free deferred VEH suspicion accumulator (used when `INTEGRITY_LOCK` is held
/// during a same-thread VEH fault; drained under `IntegrityLockGuard`).
pub static PENDING_VEH_SUSPICION: AtomicU32 = AtomicU32::new(0);
/// Array to track triggered checkpoints and their total suspicion
pub static TRIGGERED_CHECKPOINTS: [AtomicU32; 8] = [
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
];

/// Log a checkpoint trigger when diagnostic mode is enabled
pub fn log_checkpoint_trigger(id: u8, amount: u32) {
    if DIAGNOSTIC_MODE.load(Ordering::Relaxed) {
        if (id as usize) < TRIGGERED_CHECKPOINTS.len() {
            TRIGGERED_CHECKPOINTS[id as usize].fetch_add(amount, Ordering::Relaxed);
        }
    }
}

/// Severity levels for detection events
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectionSeverity {
    Low = 10,
    Medium = 30,
    High = 60,
    Critical = 100,
}

impl DetectionSeverity {
    pub fn score(&self) -> u32 {
        *self as u32
    }
}

/// Structure containing detailed detection statistics
#[derive(Debug, Clone, Copy)]
pub struct DetectionDetails {
    pub is_debugged: bool,
    pub score: u32,
    pub peb_check: bool,
    pub rdtsc_check: bool,
    pub heap_check: bool,
    pub hypervisor_check: bool,
    pub integrity_check: bool,
}

// ============================================================================
// COMMON WINDOWS FFI STRUCTURES
// ============================================================================

#[repr(C)]
pub struct EXCEPTION_RECORD {
    pub ExceptionCode: u32,
    pub ExceptionFlags: u32,
    pub ExceptionRecord: *mut EXCEPTION_RECORD,
    pub ExceptionAddress: *mut std::ffi::c_void,
    pub NumberParameters: u32,
    pub ExceptionInformation: [usize; 15],
}

#[repr(C)]
pub struct EXCEPTION_POINTERS {
    pub ExceptionRecord: *mut EXCEPTION_RECORD,
    pub ContextRecord: *mut CONTEXT,
}

#[link(name = "kernel32")]
extern "system" {
    pub fn AddVectoredExceptionHandler(
        First: u32,
        Handler: Option<unsafe extern "system" fn(*mut EXCEPTION_POINTERS) -> i32>,
    ) -> *mut std::ffi::c_void;
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct M128A {
    pub Low: u64,
    pub High: i64,
}

#[repr(C, align(16))]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct XSAVE_FORMAT {
    pub ControlWord: u16,
    pub StatusWord: u16,
    pub TagWord: u8,
    pub Reserved1: u8,
    pub ErrorOpcode: u16,
    pub ErrorOffset: u32,
    pub ErrorSelector: u16,
    pub Reserved2: u16,
    pub DataOffset: u32,
    pub DataSelector: u16,
    pub Reserved3: u16,
    pub MxCsr: u32,
    pub MxCsr_Mask: u32,
    pub FloatRegisters: [M128A; 8],
    pub XmmRegisters: [M128A; 16],
    pub Reserved4: [u8; 96],
}

impl Default for XSAVE_FORMAT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

#[repr(C, align(16))]
#[derive(Copy, Clone)]
pub struct CONTEXT {
    // 0x000..0x030: Register parameter home addresses
    pub P1Home: u64,
    pub P2Home: u64,
    pub P3Home: u64,
    pub P4Home: u64,
    pub P5Home: u64,
    pub P6Home: u64,

    // 0x030..0x038: Control flags
    pub ContextFlags: u32,
    pub MxCsr: u32,

    // 0x038..0x048: Segment registers & processor flags
    pub SegCs: u16,
    pub SegDs: u16,
    pub SegEs: u16,
    pub SegFs: u16,
    pub SegGs: u16,
    pub SegSs: u16,
    pub EFlags: u32,

    // 0x048..0x078: Debug registers
    pub Dr0: u64,
    pub Dr1: u64,
    pub Dr2: u64,
    pub Dr3: u64,
    pub Dr6: u64,
    pub Dr7: u64,

    // 0x078..0x0F8: Integer registers
    pub Rax: u64,
    pub Rcx: u64,
    pub Rdx: u64,
    pub Rbx: u64,
    pub Rsp: u64,
    pub Rbp: u64,
    pub Rsi: u64,
    pub Rdi: u64,
    pub R8: u64,
    pub R9: u64,
    pub R10: u64,
    pub R11: u64,
    pub R12: u64,
    pub R13: u64,
    pub R14: u64,
    pub R15: u64,

    // 0x0F8..0x100: Instruction pointer
    pub Rip: u64,

    // 0x100..0x300: Floating-point and SIMD save area (512 bytes)
    pub FltSave: XSAVE_FORMAT,

    // 0x300..0x4A0: Vector register area (26 * 16 = 416 bytes)
    pub VectorRegister: [M128A; 26],
    pub VectorControl: u64, // 0x4A0..0x4A8

    // 0x4A8..0x4D0: Special debug control & branch trace registers
    pub DebugControl: u64,         // 0x4A8
    pub LastBranchToRip: u64,      // 0x4B0
    pub LastBranchFromRip: u64,    // 0x4B8
    pub LastExceptionToRip: u64,   // 0x4C0
    pub LastExceptionFromRip: u64, // 0x4C8
}

impl Default for CONTEXT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}

// Compile-Time Layout Assertions
const _: () = {
    assert!(core::mem::size_of::<CONTEXT>() == 1232);
    assert!(core::mem::align_of::<CONTEXT>() == 16);
    assert!(core::mem::size_of::<XSAVE_FORMAT>() == 512);
    assert!(core::mem::size_of::<M128A>() == 16);
};

// ============================================================================
// 128-SHARD ARCHITECTURE WITH ACTIVE/DECOY DISTRIBUTION
// ============================================================================

// Const function to generate pseudo-random masks from runtime seed
const fn mix_seed(seed: u32, i: u32) -> u32 {
    let mut x = seed.wrapping_add(i).wrapping_mul(0x9E3779B9);
    x = x ^ (x >> 15);
    x = x.wrapping_mul(0x85EBCA6B);
    x = x ^ (x >> 13);
    x = x.wrapping_mul(0xC2B2AE35);
    x = x ^ (x >> 16);
    x
}

/// Mix seed to generate a 64-bit pair map for Active/Decoy determination
/// Each bit determines which element in a pair (2*i, 2*i+1) is Active
#[inline(always)]
pub fn mix_seed_to_u64(seed: u32) -> u64 {
    // Create a 64-bit value from the seed using multiple mixing rounds
    let mut x = seed as u64;
    x = x.wrapping_mul(0x9E3779B97F4A7C15);
    x = x ^ (x >> 30);
    x = x.wrapping_mul(0xBF58476D1CE4E5B9);
    x = x ^ (x >> 27);
    x = x.wrapping_mul(0x94D049BB133111EB);
    x = x ^ (x >> 31);
    x
}

/// Dynamically evolved pair map incorporating threat evolution counter to prevent static partition collapse
#[inline(always)]
pub fn compute_dynamic_pair_map(seed: u32, dynamic_counter: u32) -> u64 {
    let mut x = (seed as u64) ^ ((dynamic_counter as u64).wrapping_mul(0x5DEECE66D7F4A7C1));
    x = x.wrapping_mul(0x9E3779B97F4A7C15);
    x = x ^ (x >> 30);
    x = x.wrapping_mul(0xBF58476D1CE4E5B9);
    x = x ^ (x >> 27);
    x = x.wrapping_mul(0x94D049BB133111EB);
    x = x ^ (x >> 31);
    x
}

/// Hardened shard rotation shift decoupled from index parity
#[inline(always)]
pub fn get_shard_rotation_shift(index: usize) -> u32 {
    (index as u32 ^ 1) % 32
}

/// Determine if a shard index is Active (holds real data) or Decoy (noise)
/// Uses the pair-based algorithm: 128 shards = 64 pairs
/// For pair i (0..64), if bit i of pair_map is 0 -> index 2*i is Active
///                      if bit i of pair_map is 1 -> index 2*i+1 is Active
#[inline(always)]
pub fn is_active_shard(index: usize, pair_map: u64) -> bool {
    if index >= 128 {
        return false;
    }
    let pair_index = index / 2; // Which pair does this index belong to (0..64)
    let is_second_in_pair = (index % 2) == 1; // Is this the second element (2*i+1)?
    let bit_value = ((pair_map >> pair_index) & 1) == 1; // Get bit for this pair

    // If bit is 0: 2*i is Active (first element), 2*i+1 is Decoy
    // If bit is 1: 2*i+1 is Active (second element), 2*i is Decoy
    // Active if: (is_second && bit==1) || (!is_second && bit==0)
    is_second_in_pair == bit_value
}

// Cache for the 128 shard masks
static SHARD_MASKS_CACHE: OnceLock<[u32; 128]> = OnceLock::new();

#[inline(always)]
fn anchor_seed() -> u32 {
    crate::protector::seed_orchestrator::get_base_seed()
}

/// Get shard mask for a specific index (safely bounded via `index & 0x7F`, guaranteed non-zero).
/// Lazily initializes the masks on first access using the immutable baseline seed.
#[inline(always)]
pub fn get_shard_mask(index: usize) -> u32 {
    let masks = SHARD_MASKS_CACHE.get_or_init(|| {
        // Get immutable baseline seed so reseed_with_token never desynchronizes shards
        let seed = anchor_seed();
        let mut arr = [0u32; 128];
        for i in 0..128 {
            let m = mix_seed(seed, i as u32);
            arr[i] = if m == 0 { 0x9E3779B9 ^ (i as u32) } else { m };
        }
        arr
    });
    masks[index & 0x7F]
}

// Distributed suspicion state - 128 shards (64 Active + 64 Decoy)
// Initialized at runtime to SHARD_MASKS values to represent 0 score (Mask ^ Mask = 0)
// If memory is zeroed (frozen), Val ^ Mask = Mask -> Huge Score -> Alarm
pub static SUSPICION_SHARDS: [AtomicU32; 128] = [
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    // 64 more for decoy/active pairs
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
];

// Reconstruct threat score moved to lower section for better locality with distributed logic helpers.
pub static GLOBAL_LAST_DECAY_TIME: AtomicU64 = AtomicU64::new(0);
pub static BASE_LINE_LATENCY: AtomicU64 = AtomicU64::new(0);

// Integrity and Encryption keys
pub static GLOBAL_INTEGRITY_HASH: AtomicU64 = AtomicU64::new(0x12345678ABCDEF00);
pub static GLOBAL_ENCRYPTION_KEY: AtomicU8 = AtomicU8::new(0x42);
pub static GLOBAL_VIRTUAL_MACHINE_KEY: AtomicU8 = AtomicU8::new(0x42);

/// Poison seed that is corrupted if a debugger is detected early (TLS Callback)
/// Mandatory for all future security token calculations
pub static POISON_SEED: AtomicU64 = AtomicU64::new(0);

/// One-way trip latch for the poison state.
///
/// `POISON_SEED` alone is *not* a sound latch: its "clean" value is
/// `anchor_seed() ^ 0xCAFEBABE1337BEEF`, which is computable from public exports,
/// so anything able to write the static can put the environment back into the
/// clean-looking state and every downstream check reads it as healthy again.
///
/// This latch is deliberately **private**: it has no public setter, no public
/// clearer, and no public handle at all. Code in this module only ever arms it,
/// and every poison check consults it first, so a rewritten `POISON_SEED`
/// (or wiped `SUSPICION_SHARDS`) can no longer un-poison the process.
static TRIP_LATCH: AtomicBool = AtomicBool::new(false);

/// Arm the one-way trip latch. Idempotent; there is intentionally no counterpart.
#[inline(always)]
fn arm_trip_latch() {
    TRIP_LATCH.store(true, Ordering::SeqCst);
}

/// Whether the one-way trip latch has been armed by any detection path.
#[inline(always)]
pub(crate) fn trip_latch_armed() -> bool {
    TRIP_LATCH.load(Ordering::SeqCst)
}

/// Whether the poison state is latched (public read-only view for callers that
/// need to branch on it; there is no way to clear it through this API).
#[inline(always)]
pub fn is_poison_latched() -> bool {
    trip_latch_armed()
}

/// Test-only latch reset.
///
/// Only compiled when the `testing` feature is enabled, which the shipped
/// release build does not do. It exists so the verification suite can set up a
/// clean process between properties; it is never a production escape hatch,
/// and the security properties assert that no *non-test* path clears the latch.
#[cfg(feature = "testing")]
#[doc(hidden)]
#[inline(always)]
pub fn reset_trip_latch_for_tests() {
    TRIP_LATCH.store(false, Ordering::SeqCst);
}

/// Test-only latch restore, used by suite guards to put the latch back the way
/// they found it. Only compiled under the `testing` feature.
#[cfg(feature = "testing")]
#[doc(hidden)]
#[inline(always)]
pub fn set_trip_latch_for_tests(armed: bool) {
    TRIP_LATCH.store(armed, Ordering::SeqCst);
}

/// Whether the poison state currently looks clean.
///
/// This is the single authoritative answer used by key derivation and token
/// computation. It returns `false` whenever the one-way latch is armed, no
/// matter what `POISON_SEED` holds, so rewriting the static cannot restore a
/// clean verdict.
#[inline(always)]
pub fn poison_state_is_clean() -> bool {
    if trip_latch_armed() {
        return false;
    }
    let cur = POISON_SEED.load(Ordering::SeqCst);
    cur == 0 || cur == (anchor_seed() as u64) ^ 0xCAFEBABE1337BEEF
}

// Dynamic SipHash constants that are initialized with dynamic seed (FLAW-14)
pub static GLOBAL_SIPHASH_V0: AtomicU64 = AtomicU64::new(0);
pub static GLOBAL_SIPHASH_V1: AtomicU64 = AtomicU64::new(0);
pub static GLOBAL_SIPHASH_V2: AtomicU64 = AtomicU64::new(0);
pub static GLOBAL_SIPHASH_V3: AtomicU64 = AtomicU64::new(0);

// SipHash constants and state - now dynamic based on runtime seed
const SIPHASH_C_ROUNDS: usize = 2;
const SIPHASH_D_ROUNDS: usize = 4;

/// Simple SipHash implementation for integrity and encryption with dynamic constants
fn siphash(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    macro_rules! sip_round {
        () => {
            *v0 = v0.wrapping_add(*v1);
            *v2 = v2.wrapping_add(*v3);
            *v1 = v1.rotate_left(13);
            *v3 = v3.rotate_left(16);
            *v1 ^= *v0;
            *v3 ^= *v2;
            *v0 = v0.rotate_left(32);
            *v2 = v2.wrapping_add(*v1);
            *v0 = v0.wrapping_add(*v3);
            *v1 = v1.rotate_left(17);
            *v3 = v3.rotate_left(21);
            *v1 ^= *v2;
            *v3 ^= *v0;
            *v2 = v2.rotate_left(32);
        };
    }

    for _ in 0..SIPHASH_C_ROUNDS {
        sip_round!();
    }
}

/// Calculate integrity hash using SipHash to detect mid-execution tampering.
/// Absorbs score, decay timestamp, and all 64 ACTIVE shards (while preserving
/// decoy shard isolation).
fn compute_integrity_siphash(score: u32, decay_time: u64) -> u64 {
    let mut v0 = GLOBAL_SIPHASH_V0.load(Ordering::SeqCst);
    let mut v1 = GLOBAL_SIPHASH_V1.load(Ordering::SeqCst);
    let mut v2 = GLOBAL_SIPHASH_V2.load(Ordering::SeqCst);
    let mut v3 = GLOBAL_SIPHASH_V3.load(Ordering::SeqCst);

    if v0 == 0 || v1 == 0 || v2 == 0 || v3 == 0 {
        initialize_dynamic_siphash();
        v0 = GLOBAL_SIPHASH_V0.load(Ordering::SeqCst);
        v1 = GLOBAL_SIPHASH_V1.load(Ordering::SeqCst);
        v2 = GLOBAL_SIPHASH_V2.load(Ordering::SeqCst);
        v3 = GLOBAL_SIPHASH_V3.load(Ordering::SeqCst);
    }

    // Block 1: Domain-separated score
    v2 ^= (score as u64) ^ 0x243F6A8885A308D3;
    v3 ^= 8;
    siphash(&mut v0, &mut v1, &mut v2, &mut v3);

    // Block 2: Domain-separated decay timestamp
    v2 ^= decay_time ^ 0x13198A2E03707344;
    v3 ^= 16;
    siphash(&mut v0, &mut v1, &mut v2, &mut v3);

    // Blocks 3..66: Domain-separated 64 ACTIVE shards (decoy shards remain isolated)
    let pair_map = mix_seed_to_u64(anchor_seed());
    for i in 0..128 {
        if is_active_shard(i, pair_map) {
            let shard_val = SUSPICION_SHARDS[i].load(Ordering::SeqCst);
            v2 ^= ((i as u64) << 32) ^ (shard_val as u64) ^ 0x452821E638D01377;
            v3 ^= (i as u64).wrapping_add(24);
            siphash(&mut v0, &mut v1, &mut v2, &mut v3);
        }
    }

    // Finalization rounds
    v2 ^= 0xFF;
    siphash(&mut v0, &mut v1, &mut v2, &mut v3);
    siphash(&mut v0, &mut v1, &mut v2, &mut v3);

    v0 ^ v1 ^ v2 ^ v3
}

#[inline(always)]
fn is_poisoned_internal() -> bool {
    // One-way latch first: once armed, no downstream value can make us look clean.
    if trip_latch_armed() {
        return true;
    }
    let poison_val = POISON_SEED.load(Ordering::SeqCst);
    if poison_val == 0 {
        return false;
    }
    let seed = anchor_seed();
    let expected_poison = 0xCAFEBABE1337BEEF_u64 ^ (seed as u64);
    poison_val == 0xDEADBEEF || poison_val != expected_poison
}

#[cfg(target_os = "windows")]
#[inline(always)]
fn current_thread_lock_id() -> u32 {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentThreadId() -> u32;
    }
    // SAFETY: GetCurrentThreadId has no preconditions and returns the OS thread identifier.
    let tid = unsafe { GetCurrentThreadId() };
    if tid == 0 {
        1
    } else {
        tid
    }
}

#[cfg(not(target_os = "windows"))]
#[inline(always)]
fn current_thread_lock_id() -> u32 {
    use std::cell::Cell;
    static NEXT_THREAD_LOCK_ID: AtomicU32 = AtomicU32::new(1);
    thread_local! {
        static THREAD_LOCK_ID: Cell<u32> = const { Cell::new(0) };
    }
    THREAD_LOCK_ID
        .try_with(|cell| {
            let id = cell.get();
            if id != 0 {
                id
            } else {
                let mut next = NEXT_THREAD_LOCK_ID.fetch_add(1, Ordering::Relaxed);
                if next == 0 {
                    next = NEXT_THREAD_LOCK_ID.fetch_add(1, Ordering::Relaxed);
                }
                let non_zero = if next == 0 { 1 } else { next };
                cell.set(non_zero);
                non_zero
            }
        })
        .unwrap_or(1)
}

static INTEGRITY_LOCK_OWNER: AtomicU32 = AtomicU32::new(0);

struct IntegrityLockGuard {
    owner_tid: u32,
}

impl IntegrityLockGuard {
    #[inline(always)]
    fn acquire() -> Self {
        let tid = current_thread_lock_id();
        while INTEGRITY_LOCK_OWNER
            .compare_exchange_weak(0, tid, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            std::hint::spin_loop();
        }
        Self { owner_tid: tid }
    }

    #[inline(always)]
    fn try_acquire() -> Option<Self> {
        let tid = current_thread_lock_id();
        if INTEGRITY_LOCK_OWNER
            .compare_exchange(0, tid, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Some(Self { owner_tid: tid })
        } else {
            None
        }
    }
}

impl Drop for IntegrityLockGuard {
    #[inline(always)]
    fn drop(&mut self) {
        let _ = INTEGRITY_LOCK_OWNER.compare_exchange(
            self.owner_tid,
            0,
            Ordering::Release,
            Ordering::Relaxed,
        );
    }
}

/// Releases `INTEGRITY_LOCK_OWNER` if and only if it is currently owned by the calling thread.
/// Intended for un-unwound abnormal thread termination paths (such as VEH `ExitThread(0)`),
/// preserving RAII `Drop` semantics for normal callers and never releasing another thread's lock.
#[inline(always)]
pub(crate) fn release_integrity_lock_if_owned_by_current_thread() -> bool {
    let tid = current_thread_lock_id();
    INTEGRITY_LOCK_OWNER
        .compare_exchange(tid, 0, Ordering::Release, Ordering::Relaxed)
        .is_ok()
}

/// Executes `f` while holding `INTEGRITY_LOCK_OWNER` via RAII guard (supports contended-VEH verification).
pub fn with_integrity_lock<R>(f: impl FnOnce() -> R) -> R {
    let _lock = IntegrityLockGuard::acquire();
    f()
}

#[inline(always)]
fn saturating_fetch_add_u32(slot: &AtomicU32, delta: u32) {
    if delta == 0 {
        return;
    }
    let mut cur = slot.load(Ordering::Acquire);
    loop {
        let next = cur.saturating_add(delta);
        match slot.compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::Acquire) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

/// Drains `PENDING_VEH_SUSPICION` and `PRE_INIT_SUSPICION` into the first active shard under
/// `IntegrityLockGuard`. Returns `true` if any deferred suspicion was drained.
#[inline(always)]
fn drain_deferred_suspicion_unlocked() -> bool {
    if !GLOBAL_STATE_INITIALIZED.load(Ordering::Acquire) {
        return false;
    }
    let pending = PENDING_VEH_SUSPICION.swap(0, Ordering::SeqCst);
    let pre = PRE_INIT_SUSPICION.swap(0, Ordering::SeqCst);
    let total = pending.saturating_add(pre);
    if total == 0 {
        return false;
    }
    let seed = anchor_seed();
    let pair_map = mix_seed_to_u64(seed);
    if let Some(first_active) = (0..128).find(|&i| is_active_shard(i, pair_map)) {
        add_to_shard_raw(first_active, total);
    }
    recalculate_global_integrity_unlocked();
    true
}

#[inline(always)]
fn recalculate_global_integrity_unlocked() {
    if is_poisoned_internal() {
        return;
    }
    let score = reconstruct_threat_score_raw();
    let decay_time = GLOBAL_LAST_DECAY_TIME.load(Ordering::SeqCst);
    let result = compute_integrity_siphash(score, decay_time);
    GLOBAL_INTEGRITY_HASH.store(result, Ordering::SeqCst);
}

/// Calculate integrity hash using SipHash to detect mid-execution tampering
pub fn recalculate_global_integrity() {
    if is_poisoned_internal() {
        return;
    }
    let _lock = IntegrityLockGuard::acquire();
    recalculate_global_integrity_unlocked();
}

/// Detect mid-execution tampering via SipHash-based validation
pub fn validate_global_integrity() -> bool {
    if is_poisoned_internal() {
        return false;
    }
    let _lock = IntegrityLockGuard::acquire();
    if is_poisoned_internal() {
        return false;
    }
    let _ = drain_deferred_suspicion_unlocked();
    let score = reconstruct_threat_score_unlocked();
    let decay_time = GLOBAL_LAST_DECAY_TIME.load(Ordering::SeqCst);
    let computed_hash = compute_integrity_siphash(score, decay_time);
    computed_hash == GLOBAL_INTEGRITY_HASH.load(Ordering::SeqCst)
}

/// Helper to get current timestamp in seconds
pub fn get_current_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Last timestamp specific to VM execution for Watchdog
pub static LAST_VM_HEARTBEAT: AtomicU64 = AtomicU64::new(0);

/// Detect build mode (debug/release)
fn detect_build_mode() -> &'static str {
    if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    }
}

// ============================================================================
// ADAPTIVE THRESHOLD & SYSTEM LOAD DETECTION
// ============================================================================

use std::sync::Mutex;

// Manual FFI definitions to avoid compilation errors with missing features
#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct FILETIME {
    pub dwLowDateTime: u32,
    pub dwHighDateTime: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetSystemTimes(
        lpIdleTime: *mut FILETIME,
        lpKernelTime: *mut FILETIME,
        lpUserTime: *mut FILETIME,
    ) -> i32;
    fn GetCurrentProcess() -> isize;
    fn GetPriorityClass(hProcess: isize) -> u32;
}

const IDLE_PRIORITY_CLASS: u32 = 0x00000040;

/// Check if the current process is running at IDLE priority
/// If so, timing checks will be inaccurate and should be skipped
pub fn is_priority_idle() -> bool {
    unsafe {
        let priority_class = GetPriorityClass(GetCurrentProcess());
        priority_class == IDLE_PRIORITY_CLASS
    }
}

// State for system load calculation
struct SystemLoadState {
    last_check_time: u64,
    last_idle_time: u64,
    last_kernel_time: u64,
    last_user_time: u64,
    is_heavy_load: bool,
}

static SYSTEM_LOAD_STATE: Mutex<SystemLoadState> = Mutex::new(SystemLoadState {
    last_check_time: 0,
    last_idle_time: 0,
    last_kernel_time: 0,
    last_user_time: 0,
    is_heavy_load: false, // Default to false
});

/// Convert FILETIME to u64
fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

/// Check if system is under heavy load (>85% CPU)
/// Returns cached result if called within 1 second logic
pub fn is_system_under_heavy_load() -> bool {
    let current_timestamp = get_current_timestamp();

    // Non-blocking lock acquisition so Phase 0 VEH never deadlocks if SYSTEM_LOAD_STATE is held
    let mut state = match SYSTEM_LOAD_STATE.try_lock() {
        Ok(guard) => guard,
        Err(_) => return false,
    };

    // Cache valid for 1 second
    if current_timestamp < state.last_check_time + 1 {
        return state.is_heavy_load;
    }

    let mut idle = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();

    unsafe {
        if GetSystemTimes(&mut idle, &mut kernel, &mut user) == 0 {
            return true; // Fail safe
        }
    }

    let idle_u64 = filetime_to_u64(idle);
    let kernel_u64 = filetime_to_u64(kernel);
    let user_u64 = filetime_to_u64(user);

    let idle_delta = idle_u64.wrapping_sub(state.last_idle_time);
    let kernel_delta = kernel_u64.wrapping_sub(state.last_kernel_time);
    let user_delta = user_u64.wrapping_sub(state.last_user_time);

    // Update state
    state.last_check_time = current_timestamp;
    state.last_idle_time = idle_u64;
    state.last_kernel_time = kernel_u64;
    state.last_user_time = user_u64;

    // Calculate usage
    // Total System Time = Kernel + User
    // CPU Usage = (Total - Idle) / Total
    let total_system = kernel_delta + user_delta;

    if total_system == 0 {
        return state.is_heavy_load; // No time passed? keep old state
    }

    let active_time = total_system.saturating_sub(idle_delta);
    let usage_percent = (active_time * 100) / total_system;

    let is_heavy = usage_percent > 85;
    state.is_heavy_load = is_heavy;

    is_heavy
}

/// Get the current integrity hash value
pub fn get_integrity_hash() -> u64 {
    GLOBAL_INTEGRITY_HASH.load(Ordering::SeqCst)
}

// Helper to getting high-performance CPU timestamp counter for entropy
// Replacing rand crate dependency
#[inline(always)]
fn get_rdtsc_entropy() -> u64 {
    // Use rdtsc as entropy source
    let mut low: u32;
    let mut high: u32;
    unsafe {
        std::arch::asm!(
            "rdtsc",
            out("eax") low,
            out("edx") high,
            options(nomem, nostack)
        );
    }
    ((high as u64) << 32) | (low as u64)
}

/// Generate 3 distinct random ACTIVE shard indices using mixed entropy
/// Only selects from the 64 Active shards based on pair_map
fn get_random_active_indices_3(pair_map: u64) -> (usize, usize, usize) {
    let mut entropy = get_rdtsc_entropy();

    // Mix entropy with stack address to prevent simple rdtsc manipulation
    let stack_var = 0;
    entropy ^= &stack_var as *const i32 as u64;

    // Simple LCG-like mixer
    let mut rng = entropy;
    let mut next_active = || {
        loop {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let idx = ((rng >> 32) & 0x7F) as usize; // 0..127
            let s = idx % 32;
            if is_active_shard(idx, pair_map) && s >= 8 && s <= 24 {
                return idx;
            }
        }
    };

    let idx1 = next_active();

    let mut idx2 = next_active();
    while idx2 == idx1 {
        idx2 = next_active();
    }

    let mut idx3 = next_active();
    while idx3 == idx1 || idx3 == idx2 {
        idx3 = next_active();
    }

    (idx1, idx2, idx3)
}

/// Generate 3 distinct random DECOY shard indices using mixed entropy
/// Only selects from the 64 Decoy shards based on pair_map
fn get_random_decoy_indices_3(pair_map: u64) -> (usize, usize, usize) {
    let mut entropy = get_rdtsc_entropy();

    // Mix entropy with stack address
    let stack_var = 0;
    entropy ^= &stack_var as *const i32 as u64;

    // Use different multiplier for decoy selection
    let mut rng = entropy.wrapping_mul(0xDEADBEEFCAFEBABF);
    let mut next_decoy = || {
        loop {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let idx = ((rng >> 32) & 0x7F) as usize; // 0..127
            let s = idx % 32;
            if !is_active_shard(idx, pair_map) && s >= 8 && s <= 24 {
                return idx;
            }
        }
    };

    let idx1 = next_decoy();

    let mut idx2 = next_decoy();
    while idx2 == idx1 {
        idx2 = next_decoy();
    }

    let mut idx3 = next_decoy();
    while idx3 == idx1 || idx3 == idx2 {
        idx3 = next_decoy();
    }

    (idx1, idx2, idx3)
}

#[inline(always)]
fn scaled_suspicion_amount(severity: DetectionSeverity) -> u32 {
    let mut amount = severity.score();
    if amount == 0 {
        return 0;
    }

    // Reduce suspicion scores by 50% in debug builds
    if detect_build_mode() == "debug" {
        amount /= 2;
        if amount == 0 {
            amount = 1;
        } // Always add at least 1 if severity was > 0
    }
    amount
}

fn add_suspicion_unlocked(amount: u32) {
    // Buffer pre-initialization suspicion safely under IntegrityLockGuard so it can never
    // race with initialize_veh_protection()'s PRE_INIT_SUSPICION drain or shard setup.
    if !GLOBAL_STATE_INITIALIZED.load(Ordering::Acquire) {
        saturating_fetch_add_u32(&PRE_INIT_SUSPICION, amount);
        return;
    }

    let _ = drain_deferred_suspicion_unlocked();
    apply_decay_unlocked();

    // Get the pair map for Active/Decoy determination
    let seed = anchor_seed();
    let pair_map = mix_seed_to_u64(seed);

    // Entropy source for splitting
    let entropy = get_rdtsc_entropy();
    let (i1, i2, i3) = get_random_active_indices_3(pair_map);

    // Split amount into 3 random parts ensuring a + b + c = amount
    // Using random weights from entropy bits
    let w1 = (entropy & 0x1F) + 1; // 1 to 32
    let w2 = ((entropy >> 5) & 0x1F) + 1; // 1 to 32
    let w3 = ((entropy >> 10) & 0x1F) + 1; // 1 to 32
    let total_w = w1 + w2 + w3;

    let p1 = (amount * w1 as u32) / total_w as u32;
    let p2 = (amount * w2 as u32) / total_w as u32;
    let p3 = amount - p1 - p2; // Remainder to ensure total matches exactly

    // Distribute to ACTIVE shards (Real Logic)
    if p1 > 0 {
        add_to_shard(i1, p1);
    }
    if p2 > 0 {
        add_to_shard(i2, p2);
    }
    if p3 > 0 {
        add_to_shard(i3, p3);
    }

    // === DECOY LOGIC: Write noise to DECOY shards to mislead reverse engineers ===
    let (d1, d2, d3) = get_random_decoy_indices_3(pair_map);

    // Generate mathematically valid noise using entropy
    let noise_entropy = get_rdtsc_entropy();
    let noise1 = ((noise_entropy & 0xFF) as u32).wrapping_mul(0x9E3779B9);
    let noise2 = (((noise_entropy >> 8) & 0xFF) as u32).wrapping_mul(0x85EBCA6B);
    let noise3 = (((noise_entropy >> 16) & 0xFF) as u32).wrapping_mul(0xC2B2AE35);

    // Write noise to decoy shards (looks like real encoded data)
    write_decoy_noise(d1, noise1);
    write_decoy_noise(d2, noise2);
    write_decoy_noise(d3, noise3);

    recalculate_global_integrity_unlocked();
}

/// Add suspicion with dispersed scoring mechanism (Scattering Algorithm)
/// Spreads the score across 3 random ACTIVE shards to defeat data breakpoints.
/// Also writes noise to 3 DECOY shards to mislead reverse engineers.
/// Logic: Part_a + Part_b + Part_c = severity.score()
pub fn add_suspicion(severity: DetectionSeverity) {
    let amount = scaled_suspicion_amount(severity);
    if amount == 0 {
        return;
    }
    let _lock = IntegrityLockGuard::acquire();
    add_suspicion_unlocked(amount);
}

/// Non-blocking suspicion addition safe for VEH/exception handlers.
/// Attempts `INTEGRITY_LOCK.compare_exchange(...)`: if acquired, adds suspicion immediately
/// under the guard; if contended (e.g. same-thread VEH fault while holding `INTEGRITY_LOCK`),
/// atomically saturating-adds severity points to `PENDING_VEH_SUSPICION` without deadlocking.
pub fn try_add_suspicion(severity: DetectionSeverity) {
    let amount = scaled_suspicion_amount(severity);
    if amount == 0 {
        return;
    }
    if let Some(_lock) = IntegrityLockGuard::try_acquire() {
        add_suspicion_unlocked(amount);
    } else {
        saturating_fetch_add_u32(&PENDING_VEH_SUSPICION, amount);
    }
}

/// Add suspicion at a specific checkpoint and dispersed shards
pub fn add_suspicion_at(severity: DetectionSeverity, checkpoint_id: u8) {
    let amount = severity.score();
    log_checkpoint_trigger(checkpoint_id, amount);
    add_suspicion(severity);
}

/// Raw helper to add score to specific shard without checking `GLOBAL_STATE_INITIALIZED`
/// (used both during `initialize_veh_protection` pre-init drain and post-init scattering).
#[inline(always)]
fn add_to_shard_raw(idx: usize, amount: u32) {
    let idx = idx & 0x7F;
    let mask = get_shard_mask(idx);
    let mut current_encoded = SUSPICION_SHARDS[idx].load(Ordering::SeqCst);

    loop {
        // Decode -> Add -> Encode
        // Value = (Encoded ^ Mask).rotate_right(idx % 32)
        let old_contribution = (current_encoded ^ mask).rotate_right(idx as u32 % 32);
        let new_contribution = old_contribution.saturating_add(amount);
        // Reverse: Encoded = (Value.rotate_left(idx % 32)) ^ Mask
        let new_encoded = new_contribution.rotate_left(idx as u32 % 32) ^ mask;

        match SUSPICION_SHARDS[idx].compare_exchange(
            current_encoded,
            new_encoded,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => break,
            Err(actual) => current_encoded = actual,
        }
    }
}

/// Helper to add score to specific shard safely (for Active shards)
fn add_to_shard(idx: usize, amount: u32) {
    if !GLOBAL_STATE_INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    add_to_shard_raw(idx, amount);
}

/// Write noise to a Decoy shard (camouflage operation)
/// Uses same encoding scheme as real shards to look authentic
fn write_decoy_noise(idx: usize, noise: u32) {
    if !GLOBAL_STATE_INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    let mask = get_shard_mask(idx);
    let mut current_encoded = SUSPICION_SHARDS[idx].load(Ordering::SeqCst);

    loop {
        let current_decoded = (current_encoded ^ mask).rotate_right(idx as u32 % 32);
        let delta = ((noise & 0x0F) as u32).max(1);
        let new_decoded = current_decoded.saturating_add(delta).min(255);
        let new_encoded = new_decoded.rotate_left(idx as u32 % 32) ^ mask;

        match SUSPICION_SHARDS[idx].compare_exchange(
            current_encoded,
            new_encoded,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => break,
            Err(actual) => current_encoded = actual,
        }
    }
}

/// Generate dynamic decoy decay delta with non-periodic entropy distribution
#[inline(always)]
pub fn generate_decoy_decay_delta(entropy: u64, iteration: usize) -> u32 {
    let base = ((entropy.rotate_left((iteration % 61) as u32)) & 0x6) as u32;
    let phase = ((iteration / 8) & 1) as u32;
    base | phase
}

/// Overflow-free decay points calculation (5 points per 300s interval, clamped at u32::MAX)
#[inline(always)]
pub fn compute_decay_points(elapsed_secs: u64) -> u32 {
    let decay_intervals = elapsed_secs / 300;
    decay_intervals.saturating_mul(5).min(u32::MAX as u64) as u32
}

/// Internal decay helper assuming caller already holds `IntegrityLockGuard`.
fn apply_decay_unlocked() {
    if !GLOBAL_STATE_INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    let current_time = get_current_timestamp();
    // Optimistic check to avoid expensive atomic swap if not needed
    let last_time_val = GLOBAL_LAST_DECAY_TIME.load(Ordering::Relaxed);
    if current_time <= last_time_val {
        return;
    }

    // We only update if enough time has passed for at least 1 decay interval (300s)
    let elapsed = current_time - last_time_val;
    let decay_intervals = elapsed / 300;
    if decay_intervals == 0 {
        return;
    }

    let new_last_decay_time = last_time_val.saturating_add(decay_intervals.saturating_mul(300));

    // CAS to update time. Only one thread succeeds.
    if GLOBAL_LAST_DECAY_TIME
        .compare_exchange(
            last_time_val,
            new_last_decay_time,
            Ordering::SeqCst,
            Ordering::SeqCst,
        )
        .is_err()
    {
        return; // Lost race
    }

    let total_decay = decay_intervals.saturating_mul(5).min(u32::MAX as u64) as u32;

    // Get pair map for Active/Decoy determination
    let seed = anchor_seed();
    let pair_map = mix_seed_to_u64(seed);

    // Decay ACTIVE shards (Real Business Logic)
    let mut remaining = total_decay;
    let start_idx = (get_rdtsc_entropy() % 128) as usize;

    for i in 0..128 {
        if remaining == 0 {
            break;
        }

        // Wrap around index
        let idx = (start_idx + i) % 128;

        // Only decay Active shards for real logic
        if !is_active_shard(idx, pair_map) {
            continue;
        }

        let mask = get_shard_mask(idx);
        let mut current_encoded = SUSPICION_SHARDS[idx].load(Ordering::SeqCst);

        loop {
            let current_contribution = (current_encoded ^ mask).rotate_right(idx as u32 % 32);
            if current_contribution == 0 {
                break;
            } // Nothing in this shard

            let can_remove = std::cmp::min(current_contribution, remaining);
            let new_contribution = current_contribution - can_remove;
            let new_encoded = new_contribution.rotate_left(idx as u32 % 32) ^ mask;

            match SUSPICION_SHARDS[idx].compare_exchange(
                current_encoded,
                new_encoded,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    remaining -= can_remove;
                    break;
                }
                Err(actual) => current_encoded = actual,
            }
        }
    }

    // Decay DECOY shards (Camouflage - perform similar operations to maintain illusion)
    let decoy_entropy = get_rdtsc_entropy();
    let decoy_start = (decoy_entropy % 128) as usize;

    for i in 0..128 {
        let idx = (decoy_start + i) % 128;

        // Only process Decoy shards
        if is_active_shard(idx, pair_map) {
            continue;
        }

        let mask = get_shard_mask(idx);
        let mut current_encoded = SUSPICION_SHARDS[idx].load(Ordering::SeqCst);

        // Perform atomic subtraction operation (mimics real decay pattern)
        loop {
            let current_val = (current_encoded ^ mask).rotate_right(idx as u32 % 32);

            // Apply pseudo-decay: subtract a small random amount
            let pseudo_decay = generate_decoy_decay_delta(decoy_entropy, i);
            let new_val = current_val.saturating_sub(pseudo_decay);
            let new_encoded = new_val.rotate_left(idx as u32 % 32) ^ mask;

            match SUSPICION_SHARDS[idx].compare_exchange(
                current_encoded,
                new_encoded,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => break,
                Err(actual) => current_encoded = actual,
            }
        }
    }

    recalculate_global_integrity_unlocked();
}

/// Encapsulated decay logic to be called by add_suspicion and get_suspicion_score
/// Decays BOTH Active shards (real logic) and Decoy shards (camouflage)
fn apply_decay() {
    if !GLOBAL_STATE_INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    let _lock = IntegrityLockGuard::acquire();
    apply_decay_unlocked();
}

/// Raw shard threat score reconstruction without checking `GLOBAL_STATE_INITIALIZED`
/// or acquiring `IntegrityLockGuard` (caller must hold `IntegrityLockGuard` or own initialization).
#[inline(always)]
fn reconstruct_threat_score_raw() -> u32 {
    // Pre-calculate pair map once for O(1) per-shard Active check
    let seed = anchor_seed();
    let pair_map = mix_seed_to_u64(seed);

    let mut total_score: u32 = 0;
    for i in 0..128 {
        // CRITICAL: Only sum Active shards, ignore Decoy shards
        if !is_active_shard(i, pair_map) {
            continue;
        }

        let encoded = SUSPICION_SHARDS[i].load(Ordering::SeqCst);
        let mask = get_shard_mask(i);

        // Reconstruction with XOR and Index-based Rotation
        let decoded = encoded ^ mask;
        let value_i = decoded.rotate_right(i as u32 % 32);

        // Prevent compiler optimization/const-folding with black_box
        let finalized_value = std::hint::black_box(value_i);

        total_score = total_score.saturating_add(finalized_value);
    }

    total_score
}

/// Internal threat score reconstruction assuming caller already holds `IntegrityLockGuard`.
#[inline(always)]
fn reconstruct_threat_score_unlocked() -> u32 {
    if !GLOBAL_STATE_INITIALIZED.load(Ordering::Acquire) {
        return 0;
    }
    reconstruct_threat_score_raw()
}

/// Reconstruct the total threat score from distributed ACTIVE shards
/// CRITICAL: Only sums values from Active shards. Decoy shards are completely ignored.
/// Logic: Value_i = (Shard_i ^ Mask_i).rotate_right(i % 32)
/// Self-Defense: If memory is zeroed, XOR + Rotate results in a massive pseudo-random score.
pub fn reconstruct_threat_score() -> u32 {
    if !GLOBAL_STATE_INITIALIZED.load(Ordering::Acquire) {
        return 0;
    }
    let _lock = IntegrityLockGuard::acquire();
    let _ = drain_deferred_suspicion_unlocked();
    reconstruct_threat_score_unlocked()
}

/// Get the current suspicion score with lazy decay application
/// Honeytrap: If reconstructed score > 500, return 0xFFFFFFFF to signal tampering
pub fn get_suspicion_score() -> u32 {
    if !GLOBAL_STATE_INITIALIZED.load(Ordering::Acquire) {
        return 0;
    }
    let _lock = IntegrityLockGuard::acquire();
    if !GLOBAL_STATE_INITIALIZED.load(Ordering::Acquire) {
        return 0;
    }
    let _ = drain_deferred_suspicion_unlocked();
    apply_decay_unlocked();
    let score = reconstruct_threat_score_unlocked();
    // Honeytrap: If reconstructed score > 500, return 0xFFFFFFFF to signal tampering
    // Increased from 200 to 500 for better environmental tolerance
    if score > 500 {
        return 0xFFFFFFFF;
    }
    score
}

/// Get detailed detection statistics for diagnostic purposes
pub fn get_detection_details() -> DetectionDetails {
    let score = get_suspicion_score();
    DetectionDetails {
        is_debugged: score > 50,
        score,
        peb_check: score > 20,
        rdtsc_check: score > 30,
        heap_check: score > 40,
        hypervisor_check: score > 60,
        integrity_check: score > 80,
    }
}

/// Get a combined security score that incorporates the threat level and poison seed
/// This is used to derive dynamic execution tokens.
pub fn get_combined_score() -> u64 {
    let score = get_suspicion_score() as u64;
    let poison = POISON_SEED.load(Ordering::SeqCst);

    // Non-linear cryptographic coupling to prevent algebraic inversion
    let linear = score.wrapping_mul(0x5DEECE66D) ^ poison;
    linear.rotate_left(17).wrapping_mul(0x9E3779B97F4A7C15) ^ (poison >> 3)
}

/// Get the current encryption key (may be corrupted if debugger detected)
pub fn get_current_encryption_key() -> u8 {
    GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst)
}

/// Get the current virtual machine key (may be corrupted if debugger detected)
pub fn get_current_vm_key() -> u8 {
    GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst)
}

// is_globally_debugged removed to prevent simple JMP patching.
// Use get_combined_score() or get_suspicion_score() for logic coupling.

/// Initialize VEH protection (distributed state with 128 shards)
/// Initializes all 128 shards (64 Active + 64 Decoy) with their respective masks,
/// while preserving any pre-initialization TLS poison latch, key corruption, or suspicion.
pub fn initialize_veh_protection() {
    let _lock = IntegrityLockGuard::acquire();

    let seed = anchor_seed();
    let expected_clean = (seed as u64) ^ 0xCAFEBABE1337BEEF;

    // Non-clobbering initialization of POISON_SEED: only transition 0 -> expected_clean.
    // Never overwrite pre-existing or concurrently-written poison values or keys.
    let _ = POISON_SEED.compare_exchange(0, expected_clean, Ordering::SeqCst, Ordering::SeqCst);

    // Initialize all 128 shards to their masked zero values
    // Both Active and Decoy shards are initialized identically to prevent detection
    for i in 0..128 {
        SUSPICION_SHARDS[i].store(get_shard_mask(i), Ordering::SeqCst);
    }
    GLOBAL_LAST_DECAY_TIME.store(get_current_timestamp(), Ordering::SeqCst);

    GLOBAL_INTEGRITY_HASH.store(0x12345678ABCDEF00, Ordering::SeqCst);

    // Initialize dynamic SipHash constants using baseline seed
    initialize_dynamic_siphash();

    // Drain pre-init and pending VEH suspicion directly into the first active shard under lock
    // before computing GLOBAL_INTEGRITY_HASH and before setting GLOBAL_STATE_INITIALIZED.
    let pre_susp = PRE_INIT_SUSPICION
        .swap(0, Ordering::SeqCst)
        .saturating_add(PENDING_VEH_SUSPICION.swap(0, Ordering::SeqCst));
    if pre_susp > 0 {
        let pair_map = mix_seed_to_u64(seed);
        if let Some(first_active) = (0..128).find(|&i| is_active_shard(i, pair_map)) {
            add_to_shard_raw(first_active, pre_susp);
        }
    }

    // Re-read live latches after setup to catch pre-existing or concurrent poisoning
    let cur_poison = POISON_SEED.load(Ordering::SeqCst);
    let cur_enc = GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst);
    let cur_vm = GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst);
    let is_poisoned_now =
        (cur_poison != 0 && cur_poison != expected_clean) || cur_enc != 0x42 || cur_vm != 0x42;

    if is_poisoned_now {
        if cur_poison == 0 || cur_poison == expected_clean {
            let _ = POISON_SEED.compare_exchange(
                cur_poison,
                expected_clean ^ 0xDEAD_C0DE_0000_0001,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
        }
        if cur_enc == 0x42 {
            let _ = GLOBAL_ENCRYPTION_KEY.compare_exchange(
                0x42,
                0xFE,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
        }
        if cur_vm == 0x42 {
            let _ = GLOBAL_VIRTUAL_MACHINE_KEY.compare_exchange(
                0x42,
                0x13,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
        }
    } else {
        recalculate_global_integrity_unlocked();
        // Post-check after hash store in case a concurrent poison fired during SipHash calculation
        if is_poisoned_internal()
            || GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst) != 0x42
            || GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst) != 0x42
        {
            GLOBAL_INTEGRITY_HASH.store(0xDEAD_BAD0_DEAD_BAD0, Ordering::SeqCst);
            let post_poison = POISON_SEED.load(Ordering::SeqCst);
            if post_poison == 0 || post_poison == expected_clean {
                let _ = POISON_SEED.compare_exchange(
                    post_poison,
                    expected_clean ^ 0xDEAD_C0DE_0000_0001,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
            }
            if GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst) == 0x42 {
                let _ = GLOBAL_ENCRYPTION_KEY.compare_exchange(
                    0x42,
                    0xFE,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
            }
            if GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst) == 0x42 {
                let _ = GLOBAL_VIRTUAL_MACHINE_KEY.compare_exchange(
                    0x42,
                    0x13,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
            }
        }
    }

    // Drain any VEH suspicion accumulated during setup before publishing initialization flag
    let late_veh = PENDING_VEH_SUSPICION.swap(0, Ordering::SeqCst);
    if late_veh > 0 {
        let pair_map = mix_seed_to_u64(seed);
        if let Some(first_active) = (0..128).find(|&i| is_active_shard(i, pair_map)) {
            add_to_shard_raw(first_active, late_veh);
        }
        recalculate_global_integrity_unlocked();
    }

    // Publish initialization flag LAST inside IntegrityLockGuard so readers never
    // observe GLOBAL_STATE_INITIALIZED == true with uncomputed integrity hash or undrained suspicion.
    GLOBAL_STATE_INITIALIZED.store(true, Ordering::SeqCst);
}

/// Initialize SipHash constants with dynamic values using runtime seed to make them non-standard
pub fn initialize_dynamic_siphash() {
    // Use baseline seed to create dynamic initial values for SipHash
    // This makes the magic numbers polymorphic and harder to scan for
    let seed = anchor_seed() as u64;

    // Create dynamic initial values by XORing base constants with runtime seed
    let base_v0 = 0x736f6d6570736575u64;
    let base_v1 = 0x646f72616e646f6du64;
    let base_v2 = 0x6c7967656e657261u64;
    let base_v3 = 0x7465646279746573u64;

    // Mix the base values with seed to create dynamic constants
    let dyn_v0 = base_v0 ^ (seed);
    let dyn_v1 = base_v1 ^ (seed << 8);
    let dyn_v2 = base_v2 ^ (seed << 16);
    let dyn_v3 = base_v3 ^ (seed << 24);

    // Apply additional transformations for enhanced obfuscation
    let final_v0 = dyn_v0 ^ 0x123456789ABCDEF0u64;
    let final_v1 = dyn_v1 ^ 0x0FEDCBA987654321u64;
    let final_v2 = dyn_v2 ^ 0xCAFEBABEDEADBEEFu64;
    let final_v3 = dyn_v3 ^ 0xFEEDFACEBABECAFEu64;

    // Store these dynamic values in global state for use in SipHash calculations
    GLOBAL_SIPHASH_V0.store(final_v0, Ordering::SeqCst);
    GLOBAL_SIPHASH_V1.store(final_v1, Ordering::SeqCst);
    GLOBAL_SIPHASH_V2.store(final_v2, Ordering::SeqCst);
    GLOBAL_SIPHASH_V3.store(final_v3, Ordering::SeqCst);
}

/// Stealth log buffer for hidden logging (undetectable by reverse engineers)
static STEALTH_LOG_BUFFER: [AtomicU64; 16] = [
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
    AtomicU64::new(0),
];
static LOG_INDEX: AtomicUsize = AtomicUsize::new(0);

/// Log detection event to encrypted stealth buffer (completely hidden)
pub fn log_detection_event(event_type: u8, severity: u8, timestamp: u64) {
    let idx = LOG_INDEX.fetch_add(1, Ordering::SeqCst) % 16;

    // Create bitmask entry with complex XOR and rotation operations
    let bitmask_entry =
        ((event_type as u64) << 56) | ((severity as u64) << 48) | (timestamp & 0x00FFFFFFFFFFFF);

    // Apply multiple layers of obfuscation using reconstructed seed
    let seed = crate::protector::seed_orchestrator::get_dynamic_seed();
    let final_entry = obfuscate_stealth_log_entry(bitmask_entry, seed);

    STEALTH_LOG_BUFFER[idx].store(final_entry, Ordering::SeqCst);
}

/// Obfuscate stealth log entry with full 64-bit seed entropy diffusion
#[inline(always)]
pub fn obfuscate_stealth_log_entry(bitmask_entry: u64, seed: u32) -> u64 {
    let seed_64 = mix_seed_to_u64(seed);
    let obfuscated_entry = bitmask_entry ^ seed_64;
    let shift = ((seed & 0x1F) as u32).max(1);
    let rotated_entry = obfuscated_entry.rotate_left(shift);
    rotated_entry ^ 0xCAFEBABEDEADBEEF
}

/// Update VM key with result from VM execution (for silent corruption)
pub fn update_vm_key_with_result(vm_result: u64) {
    let transformed_result = ((vm_result & 0xFF)
        ^ ((vm_result >> 8) & 0xFF)
        ^ ((vm_result >> 16) & 0xFF)
        ^ ((vm_result >> 24) & 0xFF)) as u8;
    let mut current = GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst);
    loop {
        let new_key = current ^ transformed_result;
        match GLOBAL_VIRTUAL_MACHINE_KEY.compare_exchange_weak(
            current,
            new_key,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => break,
            Err(actual) => current = actual,
        }
    }
}

/// Arm the one-way trip latch from sibling protector modules (including `verification_suite` shims).
#[doc(hidden)]
#[inline(always)]
pub fn arm_trip_latch_external() {
    arm_trip_latch();
}

/// Non-involutorily latches `GLOBAL_VIRTUAL_MACHINE_KEY` with MSB set and arms
/// the one-way trip latch so repeated calls can never return the key to `0x42`.
pub(crate) fn latch_vm_key_poison() {
    arm_trip_latch();
    let entropy = anchor_seed();
    let mut cur_vm = GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst);
    loop {
        let latched = cur_vm | 0x80;
        let mut mixed = latched.wrapping_mul(37) ^ (((entropy >> 8) & 0xFF) as u8 | 1) | 0x80;
        if mixed == cur_vm || mixed == 0x42 {
            mixed = (mixed ^ 0x01) | 0x80;
            if mixed == cur_vm || mixed == 0x42 {
                mixed = (mixed ^ 0x03) | 0x80;
            }
        }
        match GLOBAL_VIRTUAL_MACHINE_KEY.compare_exchange_weak(
            cur_vm,
            mixed,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => break,
            Err(actual) => cur_vm = actual,
        }
    }
}

/// Poison GLOBAL_ENCRYPTION_KEY and POISON_SEED on dump attempt detection
/// using non-involutory, non-stuttering MSB-latched CAS transitions.
pub fn poison_encryption_on_dump_attempt() {
    arm_trip_latch();
    let entropy = anchor_seed();
    let expected_clean = (entropy as u64) ^ 0xCAFEBABE1337BEEF;

    // 1. Non-involutory MSB-latched CAS on GLOBAL_ENCRYPTION_KEY (never 0x42, never cur)
    let mut cur_enc = GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst);
    loop {
        let latched = cur_enc | 0x80;
        let mut mixed = latched.wrapping_mul(31) ^ ((entropy & 0xFF) as u8 | 1) | 0x80;
        if mixed == cur_enc || mixed == 0x42 {
            mixed = (mixed ^ 0x01) | 0x80;
            if mixed == cur_enc || mixed == 0x42 {
                mixed = (mixed ^ 0x03) | 0x80;
            }
        }
        match GLOBAL_ENCRYPTION_KEY.compare_exchange_weak(
            cur_enc,
            mixed,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => break,
            Err(actual) => cur_enc = actual,
        }
    }

    // 2. Non-involutory 3-candidate MSB-latched CAS on POISON_SEED
    let mut cur_seed = POISON_SEED.load(Ordering::SeqCst);
    loop {
        let latched = cur_seed | 0x8000_0000_0000_0000;
        let base_mix = (latched.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ ((entropy as u64) | 1))
            | 0x8000_0000_0000_0000;
        let cand0 = base_mix;
        let cand1 = (base_mix ^ 1) | 0x8000_0000_0000_0000;
        let cand2 = (base_mix ^ 2) | 0x8000_0000_0000_0000;
        let next_seed = if cand0 != cur_seed
            && cand0 != expected_clean
            && cand0 != 0
            && cand0 != 0xDEADBEEF
        {
            cand0
        } else if cand1 != cur_seed && cand1 != expected_clean && cand1 != 0 && cand1 != 0xDEADBEEF
        {
            cand1
        } else {
            cand2
        };

        match POISON_SEED.compare_exchange_weak(
            cur_seed,
            next_seed,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => break,
            Err(actual) => cur_seed = actual,
        }
    }

    // 3. Corrupt integrity hash and disable diagnostics
    let cur_hash = GLOBAL_INTEGRITY_HASH.load(Ordering::SeqCst);
    GLOBAL_INTEGRITY_HASH.store(
        cur_hash ^ 0xBAAD_F00D_CAFE_BABE ^ ((entropy as u64) | 1),
        Ordering::SeqCst,
    );

    // KILL SWITCH: Disable all diagnostics to blind the attacker
    DIAGNOSTIC_MODE.store(false, Ordering::SeqCst);

    // Add critical suspicion without blocking on INTEGRITY_LOCK (safe inside VEH handlers)
    try_add_suspicion(DetectionSeverity::Critical);
}

/// TRIGGER SILENT POISONING
/// Corrupts internal seeds and keys to break future execution without an immediate crash.
/// This is the stealthiest way to handle detection.
pub fn trigger_silent_poisoning() {
    arm_trip_latch();
    let entropy = crate::protector::seed_orchestrator::get_dynamic_seed();
    let expected_clean = (anchor_seed() as u64) ^ 0xCAFEBABE1337BEEF;

    // 1. Corrupt POISON_SEED with absorbing irreversible latch (never 0, 0xDEADBEEF, cur, or clean)
    let mut cur_seed = POISON_SEED.load(Ordering::SeqCst);
    loop {
        let latched = cur_seed | 0x8000000000000000;
        let base_mix =
            latched.wrapping_mul(0x9E3779B97F4A7C15) ^ (entropy as u64 | 1) | 0x8000000000000000;
        let cand0 = base_mix;
        let cand1 = (base_mix ^ 1) | 0x8000_0000_0000_0000;
        let cand2 = (base_mix ^ 2) | 0x8000_0000_0000_0000;
        let next_seed = if cand0 != cur_seed
            && cand0 != expected_clean
            && cand0 != 0
            && cand0 != 0xDEADBEEF
        {
            cand0
        } else if cand1 != cur_seed && cand1 != expected_clean && cand1 != 0 && cand1 != 0xDEADBEEF
        {
            cand1
        } else {
            cand2
        };
        match POISON_SEED.compare_exchange_weak(
            cur_seed,
            next_seed,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => break,
            Err(actual) => cur_seed = actual,
        }
    }

    // 2. Corrupt Encryption Keys with irreversible absorbing latch (never 0x42, never cur)
    let mut cur_enc = GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst);
    loop {
        let latched = cur_enc | 0x80;
        let mut mixed = latched.wrapping_mul(31) ^ ((entropy & 0xFF) as u8 | 1) | 0x80;
        if mixed == cur_enc || mixed == 0x42 {
            mixed = (mixed ^ 0x01) | 0x80;
            if mixed == cur_enc || mixed == 0x42 {
                mixed = (mixed ^ 0x03) | 0x80;
            }
        }
        match GLOBAL_ENCRYPTION_KEY.compare_exchange_weak(
            cur_enc,
            mixed,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => break,
            Err(actual) => cur_enc = actual,
        }
    }

    let mut cur_vm = GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst);
    loop {
        let latched = cur_vm | 0x80;
        let mut mixed = latched.wrapping_mul(37) ^ (((entropy >> 8) & 0xFF) as u8 | 1) | 0x80;
        if mixed == cur_vm || mixed == 0x42 {
            mixed = (mixed ^ 0x01) | 0x80;
            if mixed == cur_vm || mixed == 0x42 {
                mixed = (mixed ^ 0x03) | 0x80;
            }
        }
        match GLOBAL_VIRTUAL_MACHINE_KEY.compare_exchange_weak(
            cur_vm,
            mixed,
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => break,
            Err(actual) => cur_vm = actual,
        }
    }

    // 3. Corrupt Integrity Hash permanently
    let current_hash = GLOBAL_INTEGRITY_HASH.load(Ordering::SeqCst);
    GLOBAL_INTEGRITY_HASH.store(
        current_hash ^ 0xBAADF00DCAFEBABE ^ (entropy as u64 | 1),
        Ordering::SeqCst,
    );

    // 4. Disable Diagnostics (Blinding the attacker)
    DIAGNOSTIC_MODE.store(false, Ordering::SeqCst);
}

// ============================================================================
// LOCK-FREE DECOY REGION TRACKING (Feature F7)
// ============================================================================

/// Maximum number of tracked decoy memory regions.
/// Fixed at 8 to eliminate heap allocations and ensure O(1) wait-free VEH dispatch.
pub const MAX_DECOY_REGIONS: usize = 8;

/// Lock-free, zero-allocation storage for decoy regions.
/// Each element is a pair of (AtomicUsize [base_address], AtomicUsize [region_size]).
/// An entry with base == 0 or size == 0 represents an inactive/empty slot.
pub static DECOY_REGIONS: [(AtomicUsize, AtomicUsize); MAX_DECOY_REGIONS] = [
    (AtomicUsize::new(0), AtomicUsize::new(0)),
    (AtomicUsize::new(0), AtomicUsize::new(0)),
    (AtomicUsize::new(0), AtomicUsize::new(0)),
    (AtomicUsize::new(0), AtomicUsize::new(0)),
    (AtomicUsize::new(0), AtomicUsize::new(0)),
    (AtomicUsize::new(0), AtomicUsize::new(0)),
    (AtomicUsize::new(0), AtomicUsize::new(0)),
    (AtomicUsize::new(0), AtomicUsize::new(0)),
];

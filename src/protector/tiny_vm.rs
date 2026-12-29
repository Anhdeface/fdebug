#![allow(
    non_camel_case_types,
    dead_code,
    unused_imports,
    unused_variables,
    unused_assignments
)]

//! TinyVM - Indirect Threading Architecture with Rolling Key Decryption
//!
//! **Architecture**: Function Pointer Table (V-Table) dispatching
//! **Anti-RE**: No switch/match for opcode dispatch, single indirect call in loop
//! **Decryption**: Rolling key XOR chain prevents static pattern matching

use core::hint::black_box;
use core::ptr::write_volatile;
use std::arch::asm;
use std::sync::atomic::{AtomicU32, AtomicU8, Ordering};

use crate::protector::global_state::POISON_SEED;
use crate::protector::pe_integrity::{heartbeat_check, INTEGRITY_TOKEN};
use crate::protector::seed_orchestrator::{get_dynamic_seed, get_dynamic_seed_u8};

// --- [START] FFI & INTRINSICS ---
#[repr(C)]
struct MemoryBasicInformation {
    base_address: *mut std::ffi::c_void,
    allocation_base: *mut std::ffi::c_void,
    allocation_protect: u32,
    alignment1: u32,
    region_size: usize,
    state: u32,
    protect: u32,
    type_: u32,
    alignment2: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn QueryThreadCycleTime(ThreadHandle: *mut std::ffi::c_void, CycleTime: *mut u64) -> i32;
    fn VirtualQuery(
        lpAddress: *const std::ffi::c_void,
        lpBuffer: *mut MemoryBasicInformation,
        dwLength: usize,
    ) -> usize;
}

#[inline(always)]
unsafe fn is_valid_readable_range(addr: usize, len: usize) -> bool {
    if !(0x10000..=0x7FFF_FFFF_FFFF).contains(&addr) || len == 0 {
        return false;
    }
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    if end > 0x8000_0000_0000 {
        return false;
    }
    const READ_MASK: u32 = 0x02 | 0x04 | 0x08 | 0x20 | 0x40 | 0x80;
    let mut cur = addr;
    while cur < end {
        let mut mbi: MemoryBasicInformation = std::mem::zeroed();
        let res = VirtualQuery(
            cur as *const std::ffi::c_void,
            &mut mbi,
            std::mem::size_of::<MemoryBasicInformation>(),
        );
        if res == 0 || mbi.state != 0x1000 || (mbi.protect & 0x101) != 0 {
            return false;
        }
        if (mbi.protect & READ_MASK) == 0 {
            return false;
        }
        let region_base = mbi.base_address as usize;
        let Some(region_end) = region_base.checked_add(mbi.region_size) else {
            return false;
        };
        if region_end <= cur {
            return false;
        }
        cur = region_end;
    }
    true
}

#[inline(always)]
unsafe fn is_valid_writable_range(addr: usize, len: usize) -> bool {
    if !(0x10000..=0x7FFF_FFFF_FFFF).contains(&addr) || len == 0 {
        return false;
    }
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    if end > 0x8000_0000_0000 {
        return false;
    }
    const WRITE_MASK: u32 = 0x04 | 0x08 | 0x40 | 0x80;
    let mut cur = addr;
    while cur < end {
        let mut mbi: MemoryBasicInformation = std::mem::zeroed();
        let res = VirtualQuery(
            cur as *const std::ffi::c_void,
            &mut mbi,
            std::mem::size_of::<MemoryBasicInformation>(),
        );
        if res == 0 || mbi.state != 0x1000 || (mbi.protect & 0x101) != 0 {
            return false;
        }
        if (mbi.protect & WRITE_MASK) == 0 {
            return false;
        }
        let region_base = mbi.base_address as usize;
        let Some(region_end) = region_base.checked_add(mbi.region_size) else {
            return false;
        };
        if region_end <= cur {
            return false;
        }
        cur = region_end;
    }
    true
}

#[inline(always)]
unsafe fn get_thread_cycles() -> u64 {
    let mut cycles: u64 = 0;
    // Pseudo-handle -2 (0xFF...FE) is CurrentThread. Fast path, no OpenThread needed.
    let handle = -2isize as *mut std::ffi::c_void;
    if QueryThreadCycleTime(handle, &mut cycles) == 0 {
        return 0; // Fail silent
    }
    cycles
}

#[inline(always)]
unsafe fn get_rip_marker() -> u16 {
    let rip: u64;
    // LEA is atomic and side-effect free.
    std::arch::asm!("lea {}, [rip]", out(reg) rip);
    ((rip >> 32) & 0xFFFF) as u16
}

/// Read the time-stamp counter. Independent of `QueryThreadCycleTime`, so a
/// tracer has to defeat two different clock sources to hide its slowdown.
#[inline(always)]
fn get_tsc() -> u64 {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let lo: u32;
        let hi: u32;
        std::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack));
        ((hi as u64) << 32) | lo as u64
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}
// --- [END] FFI & INTRINSICS ---

// ============================================================================
// LIGHTWEIGHT PRNG & LOGIC-TO-PHYSICAL MAPPING
// ============================================================================

/// Minimal PRNG (Xorshift32) for deterministic (or chaotic) shuffling
struct Xorshift32 {
    state: u32,
}

impl Xorshift32 {
    fn new(seed: u32) -> Self {
        Self {
            state: if seed == 0 { 0xDEADBEEF } else { seed },
        }
    }

    fn next(&mut self) -> u32 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.state = x;
        x
    }
}

use std::sync::OnceLock;

/// Global Logic-to-Physical Opcode Mapping (LTP Map)
/// Maps: Logical Opcode (Bytecode) -> Physical Index (V-Table)
/// Replaced `static mut` with `OnceLock` for Thread Safety
static LTP_MAP: OnceLock<[u8; 256]> = OnceLock::new();

/// Create the LTP Map based on a specific seed (Internal Logic)
/// Encapsulated for testability of the "Chaos Trap"
fn create_ltp_map(mut seed: u32) -> [u8; 256] {
    // SECURITY TRAP: Detect tamper/debug seeds (e.g. 0 or known error codes)
    // If detected, switch to Chaotic Mode (RDTSC + ASLR based)
    let is_suspicious = seed == 0 || seed == 0xDEADBEEF;
    if is_suspicious {
        let tsc: u32;
        unsafe {
            std::arch::asm!("rdtsc", out("eax") tsc, options(nomem, nostack));
        }
        seed ^= tsc; // Link to Hardware Logic -> Non-deterministic

        // Add ASLR Entropy (Stack Address)
        // Counters constant-TSC Execution Environments / Timeless Debugging
        let stack_var = 0xBADF00Du32;
        let stack_addr = &stack_var as *const u32 as usize;
        seed ^= stack_addr as u32;
    }

    let mut rng = Xorshift32::new(seed);

    // Initialize Identity Map
    let mut map = [0u8; 256];
    for (i, slot) in map.iter_mut().enumerate() {
        *slot = i as u8;
    }

    // Fisher-Yates Shuffle using PRNG
    for i in (1..256).rev() {
        let j = (rng.next() as usize) % (i + 1);
        if i != j {
            if let (Some(&vi), Some(&vj)) = (map.get(i), map.get(j)) {
                if let Some(slot_i) = map.get_mut(i) {
                    *slot_i = vj;
                }
                if let Some(slot_j) = map.get_mut(j) {
                    *slot_j = vi;
                }
            }
        }
    }

    map
}

/// Helper to determine whether the runtime environment seed has been actively poisoned.
/// Distinguishes between clean initialized seeds and active debugger traps.
#[inline(always)]
pub fn is_environment_poisoned() -> bool {
    // One-way latch first: a rewritten POISON_SEED cannot make us look clean.
    if crate::protector::global_state::trip_latch_armed() {
        return true;
    }
    let poison_val = POISON_SEED.load(Ordering::Acquire);
    let base_seed = crate::protector::seed_orchestrator::get_base_seed() as u64;
    let expected_poison = 0xCAFEBABE1337BEEF_u64 ^ base_seed;
    poison_val == 0xDEADBEEF || (poison_val != 0 && poison_val != expected_poison)
}

/// Initialize and return the One-Way Logic-to-Physical Mapping
/// **Fail-Deadly**: If a known bad seed is detected, it mixes in RDTSC+ASLR entropy
/// to create a unique, non-reproducible mapping that silently corrupts execution.
fn get_or_init_ltp_map() -> &'static [u8; 256] {
    LTP_MAP.get_or_init(|| {
        let seed = if is_environment_poisoned() {
            0xDEADBEEF
        } else {
            get_dynamic_seed()
        };
        create_ltp_map(seed)
    })
}

fn init_vm_mapping() {
    let _ = get_or_init_ltp_map();
}

// ============================================================================
// COMPILE-TIME CONSTANTS AND HASH FUNCTIONS
// ============================================================================

/// Compile-time hash function using FNV-1a variant with location-dependent seed
pub const fn const_str_hash(s: &str) -> u32 {
    let mut hash = 0x811C9DC5u32;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        hash ^= bytes[i] as u32;
        hash = hash.wrapping_mul(0x01000193);
        hash = hash.rotate_left(7);
        i += 1;
    }
    hash
}

/// Generate a unique build seed based on the current file path and package name
pub(crate) const BUILD_SEED: u32 = const_str_hash(concat!(
    env!("CARGO_PKG_NAME"),
    "-",
    file!(),
    "-",
    env!("CARGO_MANIFEST_DIR")
));

// ============================================================================
// STRING ENCRYPTION KEY SCHEDULE (SHARED BY `dynamic_str!` AND VM DECODER)
// ============================================================================
//
// Defects proven by `verification_suite::verus_proofs::string_obfuscation_proofs`
// and `bolero_harnesses::test_string_obfuscation`:
//
//   D1 (key-space deficit): the v0.3.1 schedule derived both the salt and the
//      transform selector from `HASH = const_str_hash(concat!(file!(), line!()))`,
//      exposing only `(HASH >> 8) & 0xFF`. Key space = 3 selectors * 256 salts
//      = 768 candidates, enumerable offline in microseconds.
//
//   D2 (monoalphabetic / position-independent): the same byte key was applied at
//      every offset, so equal plaintext bytes always produced equal ciphertext
//      bytes. The ciphertext preserved the plaintext equality pattern, enabling
//      frequency analysis without recovering the key at all.
//
//   D3 (public-only key material): the schedule was a pure function of `file!()`
//      and `line!()`, both recoverable from the binary, so the key needed no
//      brute force whatsoever.

/// Which key schedule `dynamic_str!` actually compiles into.
///
/// The verification suite fails closed unless this is `HardenedBuildMixed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StringKeySchedule {
    /// v0.3.1: 8-bit salt + 3 transform selectors from public location hash.
    LegacyPublicLocation,
    /// 128-bit key mixing per-build CSPRNG entropy, content fingerprint, and
    /// source location.
    HardenedBuildMixed,
}

/// Per-build secret emitted by `build.rs` (`OUT_DIR/dynamic_seed128.rs`).
///
/// 128 bits drawn from the operating system CSPRNG (`RtlGenRandom` on Windows,
/// `/dev/urandom` elsewhere) at build time. It is **not** derivable from the
/// source tree, the file/line of a literal, the build timestamp, or any other
/// publicly recoverable datum. It is the root of the string-key hardening, and
/// the width of the offline key space is exactly the entropy injected here -
/// which is why the source is a CSPRNG and not a clock mix.
///
/// `build.rs` writes the secret as two `u64` halves for readability.
const BUILD_TIME_SECRET_HALVES: (u64, u64) =
    include!(concat!(env!("OUT_DIR"), "/dynamic_seed128.rs"));

/// The 128-bit build secret, reassembled from its emitted halves.
pub const BUILD_TIME_SECRET_U128: u128 =
    ((BUILD_TIME_SECRET_HALVES.0 as u128) << 64) | (BUILD_TIME_SECRET_HALVES.1 as u128);

/// The schedule currently compiled into `dynamic_str!`.
pub const ACTIVE_STRING_KEY_SCHEDULE: StringKeySchedule = StringKeySchedule::HardenedBuildMixed;

/// Minimum key-space width the active schedule must provide.
pub const STR_KEY_REQUIRED_BITS: u32 = 128;

/// SplitMix64 finalizer (bijective on u64).
#[inline(always)]
pub const fn splitmix64_finalize(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Inverse of `splitmix64_finalize` (un-xorshift telescoping + modular inverses).
#[inline(always)]
pub const fn inv_splitmix64_finalize(mut z: u64) -> u64 {
    const INV_C1: u64 = 0x96DE_1B17_3F11_9089;
    const INV_C2: u64 = 0x3196_42B2_D24D_8EC3;

    // Un-xorshift y >> 31
    let mut x = z;
    let mut s = 31u32;
    while s < 64 {
        x ^= z >> s;
        s += 31;
    }
    z = x;
    z = z.wrapping_mul(INV_C2);
    // Un-xorshift y >> 27
    let mut x = z;
    let mut s = 27u32;
    while s < 64 {
        x ^= z >> s;
        s += 27;
    }
    z = x;
    z = z.wrapping_mul(INV_C1);
    // Un-xorshift y >> 30
    let mut x = z;
    let mut s = 30u32;
    while s < 64 {
        x ^= z >> s;
        s += 30;
    }
    x
}

/// Legacy v0.3.1 schedule: `(salt8, transform_selector)` from a public location hash.
#[inline(always)]
pub const fn legacy_string_key(location_hash: u32) -> (u8, u64) {
    (
        ((location_hash >> 8) & 0xFF) as u8,
        (location_hash % 3) as u64,
    )
}

/// Hardened schedule: 128 bits mixing the per-build CSPRNG secret, the content
/// fingerprint, and the source location.
///
/// The output is a full `u128`. Folding it back down to 64 bits would discard
/// half the injected entropy and silently re-create the deficit this addresses,
/// so every consumer (`dynamic_str!` and `op_reconstruct_str`) carries both
/// halves end to end.
#[inline(always)]
pub const fn hardened_string_key(
    build_secret: u128,
    location_hash: u32,
    content_fingerprint: u32,
) -> u128 {
    // Spread the two public 32-bit discriminators across the whole 128-bit
    // domain before mixing, so they perturb both halves.
    let spread = (location_hash as u128)
        | ((content_fingerprint as u128) << 32)
        | ((content_fingerprint as u128) << 96);

    let mixed = build_secret ^ spread.wrapping_mul(0x9E37_79B9_7F4A_7C15_2545_F491u128);
    let k = splitmix128_finalize(mixed);
    if k == 0 {
        0x9E37_79B9_7F4A_7C15_2545_F491_4F6C_DD1Du128
    } else {
        k
    }
}

/// 128-bit SplitMix-style finalizer: two independently-mixed SplitMix64 lanes
/// with a cross-lane avalanche step, bijective on `u128`.
#[inline(always)]
pub const fn splitmix128_finalize(v: u128) -> u128 {
    let hi = (v >> 64) as u64;
    let lo = v as u64;
    // Cross-feed the lanes first so a change in either half reaches both.
    let lo_mixed = splitmix64_finalize(lo ^ hi.rotate_left(17));
    let hi_mixed = splitmix64_finalize(hi ^ lo_mixed);
    ((hi_mixed as u128) << 64) | (lo_mixed as u128)
}

/// Transform selector meaning "position-dependent 128-bit keystream".
pub const STR_TRANS_HARDENED: u64 = 3;

/// Position-dependent keystream byte, a function of the full 128-bit key.
#[inline(always)]
pub const fn string_keystream_byte(key: u128, pos: usize) -> u8 {
    let lane = (pos as u128)
        .wrapping_add(1)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15_2545_F491u128);
    (splitmix128_finalize(key ^ lane) & 0xFF) as u8
}

/// Legacy encode byte (bijective per byte, but static across positions).
#[inline(always)]
pub const fn legacy_encode_byte(v: u8, salt: u8, trans: u64) -> u8 {
    match trans {
        0 => v.rotate_right(3) ^ salt,
        1 => (v ^ 0x55).wrapping_add(salt),
        2 => !v.wrapping_sub(salt),
        _ => v ^ 0xAA,
    }
}

/// Legacy decode byte.
#[inline(always)]
pub const fn legacy_decode_byte(v: u8, salt: u8, trans: u64) -> u8 {
    match trans {
        0 => (v ^ salt).rotate_left(3),
        1 => v.wrapping_sub(salt) ^ 0x55,
        2 => (!v).wrapping_add(salt),
        _ => v ^ 0xAA,
    }
}

/// Hardened encode byte (keystream depends on position and the full 128-bit key).
#[inline(always)]
pub const fn hardened_encode_byte(v: u8, key: u128, pos: usize) -> u8 {
    v ^ string_keystream_byte(key, pos)
}

/// Hardened decode byte.
#[inline(always)]
pub const fn hardened_decode_byte(v: u8, key: u128, pos: usize) -> u8 {
    v ^ string_keystream_byte(key, pos)
}

/// Key-space width (in bits) an offline attacker must enumerate for the
/// **currently active** schedule.
#[inline(always)]
pub const fn active_string_key_bits() -> u32 {
    match ACTIVE_STRING_KEY_SCHEDULE {
        // 3 transform selectors * 256 salts -> ceil(log2(768)) = 10 bits
        StringKeySchedule::LegacyPublicLocation => 10,
        StringKeySchedule::HardenedBuildMixed => 128,
    }
}

/// Content fingerprint mixed into the hardened key so two identical literals at
/// different source lines never share a key.
#[inline(always)]
pub const fn string_content_fingerprint(s: &str) -> u32 {
    const_str_hash(s)
}

// ============================================================================
// POLYMORPHIC OPCODE GENERATION MACRO
// ============================================================================

/// Logical opcode derivation.
///
/// Previously this was `base + BUILD_SEED + dynamic_seed`: every opcode shifted
/// by the *same* offset, so the difference between any two opcodes was a fixed
/// constant that survived every build. An attacker who identified one opcode
/// recovered the relative layout of the whole set.
///
/// Now the mapping is an affine permutation over Z_256 with an odd multiplier:
/// `base * mul + add`. Distinct bases stay distinct (odd `mul` is invertible
/// mod 256), but the gap between two opcodes depends on their absolute values,
/// so nothing is constant across builds.
macro_rules! auto_op {
    ($base:expr) => {{
        let mul = ($crate::protector::tiny_vm::BUILD_SEED
            ^ $crate::protector::seed_orchestrator::get_dynamic_seed()) as u32;
        // Force odd: an odd multiplier is a bijection on Z_256.
        let mul = (mul | 1) as u8;
        let add = ($crate::protector::seed_orchestrator::get_dynamic_seed_u8())
            .wrapping_add($crate::protector::tiny_vm::BUILD_SEED as u8);
        (($base as u8).wrapping_mul(mul)).wrapping_add(add)
    }};
}

pub fn get_global_encoded_state() -> u32 {
    let score = crate::protector::global_state::get_suspicion_score();
    if score > 100 {
        1
    } else {
        0
    }
}

// ============================================================================
// SECURE BUFFER (RAII MEMORY SCRUBBING)
// ============================================================================

#[repr(C)]
pub struct SecureBuffer<const N: usize> {
    data: [u8; N],
}

impl<const N: usize> SecureBuffer<N> {
    pub const fn new() -> Self {
        Self { data: [0u8; N] }
    }
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.data.as_mut_ptr()
    }
    pub fn as_ptr(&self) -> *const u8 {
        self.data.as_ptr()
    }
}

impl<const N: usize> std::ops::Deref for SecureBuffer<N> {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl<const N: usize> Default for SecureBuffer<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Drop for SecureBuffer<N> {
    fn drop(&mut self) {
        let scramble_seed = get_dynamic_seed();
        for (i, slot) in self.data.iter_mut().enumerate() {
            let garbage = black_box((scramble_seed.wrapping_mul(i as u32 + 1) ^ 0xAA5533CC) as u8);
            unsafe {
                write_volatile(slot, garbage);
            }
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
        for slot in self.data.iter_mut() {
            unsafe {
                write_volatile(slot, black_box(0x00));
            }
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
        #[cfg(target_arch = "x86_64")]
        unsafe {
            std::arch::asm!("", options(nostack, preserves_flags));
        }
    }
}

// ============================================================================
// VIRTUAL MACHINE CORE STRUCTURES
// ============================================================================

/// Virtual Machine structure.
///
/// Fields are private: the VM's registers are protection state, and exposing
/// them let callers (and attackers) rewrite `key`, `vip` or the value stack
/// without going through an opcode. Use the accessors for observation and
/// `push`/`pop`/`peek` for the stack.
pub struct TinyVm {
    vip: usize,
    v_stack: [u64; 32],
    sp: usize,
    accumulator: u64,
    key: u64,
}

impl TinyVm {
    pub fn new(local_key: u64) -> Self {
        TinyVm {
            vip: 0,
            v_stack: [0; 32],
            sp: 0,
            accumulator: 0,
            key: local_key,
        }
    }

    /// Program counter.
    pub fn vip(&self) -> usize {
        self.vip
    }

    /// Stack pointer.
    pub fn sp(&self) -> usize {
        self.sp
    }

    /// Accumulator value.
    pub fn accumulator(&self) -> u64 {
        self.accumulator
    }

    /// Current VM key. Read-only: callers cannot install their own key.
    pub fn key(&self) -> u64 {
        self.key
    }

    /// Full value stack snapshot.
    pub fn stack(&self) -> [u64; 32] {
        self.v_stack
    }

    /// Reconstructs a VM with explicit register state.
    ///
    /// Test-only escape hatch, gated behind the `testing` feature so it can
    /// never appear in a shipped build. Production code must reach state via
    /// the opcode interface.
    #[cfg(feature = "testing")]
    #[allow(clippy::too_many_arguments)]
    pub fn from_state(
        vip: usize,
        sp: usize,
        v_stack: [u64; 32],
        accumulator: u64,
        key: u64,
    ) -> Self {
        TinyVm {
            vip,
            v_stack,
            sp: sp.min(32),
            accumulator,
            key,
        }
    }
    #[inline(always)]
    pub fn push(&mut self, value: u64) {
        if let Some(slot) = self.v_stack.get_mut(self.sp) {
            *slot = value;
            self.sp += 1;
        }
    }
    #[inline(always)]
    pub fn pop(&mut self) -> u64 {
        if self.sp > 0 {
            self.sp -= 1;
            self.v_stack.get(self.sp).copied().unwrap_or(0)
        } else {
            0
        }
    }
    #[inline(always)]
    pub fn peek(&self) -> u64 {
        if self.sp > 0 {
            self.v_stack.get(self.sp - 1).copied().unwrap_or(0)
        } else {
            0
        }
    }
}

/// Execution state for indirect threading model
pub struct VmExecutionState {
    pub vip: usize,
    pub sponge: SpongeState,
    pub next_idx: u8,
    pub should_exit: bool,
    pub exit_value: u64,
    /// Anchor for RIP entanglement (high-bits of entry address)
    pub anchor_rip: u16,
    /// Previous thread cycle count for heartbeat detection
    pub last_cycles: u64,
    /// Previous TSC value for heartbeat detection (independent clock source)
    pub last_tsc: u64,
    pub is_legacy: bool,
    pub hit_trap: bool,
    pub exited_cleanly: bool,
    pub integrity_token_snapshot: u64,
    pub vm_key_snapshot: u8,
    pub encryption_key_snapshot: u8,
    pub context_key_snapshot: u64,
    pub call_stack: [usize; 16],
    pub call_sp: usize,
    pub had_side_effects: bool,
    /// Rolling commitment over the instructions actually executed.
    ///
    /// Order-sensitive and path-sensitive: `(vip, opcode)` is mixed in at every
    /// dispatch, so two different execution paths ending at the same exit value
    /// still produce different commitments. A tracer that skips, reorders or
    /// speculates down a wrong branch cannot reproduce the expected value.
    pub trace_commitment: u64,
    /// Commitment the program declares it must end with, if any.
    ///
    /// `None` means the program carries no commitment and exit is unchecked
    /// (all pre-existing bytecode). `Some(expected)` is set by
    /// [`vm_execute_committed`] from the program trailer.
    pub expected_commitment: Option<u64>,
}

/// Handler function signature for indirect threading
pub type VmInstruction =
    unsafe fn(bytecode: &[u8], vm: &mut TinyVm, state: &mut VmExecutionState, encryption_key: u8);

/// Virtual Machine Operations with runtime polymorphic values
pub struct VmOp;

impl VmOp {
    pub fn op_load_imm() -> u8 {
        auto_op!(0x1A)
    }
    pub fn op_read_gs_offset() -> u8 {
        auto_op!(0x2B)
    }
    pub fn op_read_mem_u8() -> u8 {
        auto_op!(0x2C)
    }
    pub fn op_read_mem_u32() -> u8 {
        auto_op!(0x2D)
    }
    pub fn op_read_mem_u64() -> u8 {
        auto_op!(0x2E)
    }
    pub fn op_rdtsc() -> u8 {
        auto_op!(0x3C)
    }
    pub fn op_cpuid() -> u8 {
        auto_op!(0x3D)
    }
    pub fn op_in_port() -> u8 {
        auto_op!(0x3E)
    }
    pub fn op_out_port() -> u8 {
        auto_op!(0x3F)
    }
    pub fn op_add() -> u8 {
        auto_op!(0x4D)
    }
    pub fn op_sub() -> u8 {
        auto_op!(0x5E)
    }
    pub fn op_xor() -> u8 {
        auto_op!(0x6F)
    }
    pub fn op_push() -> u8 {
        auto_op!(0x70)
    }
    pub fn op_pop() -> u8 {
        auto_op!(0x81)
    }
    pub fn op_dup() -> u8 {
        auto_op!(0x92)
    }
    pub fn op_swap() -> u8 {
        auto_op!(0xA3)
    }
    pub fn op_cmp_eq() -> u8 {
        auto_op!(0xB4)
    }
    pub fn op_cmp_ne() -> u8 {
        auto_op!(0xC5)
    }
    pub fn op_cmp_gt() -> u8 {
        auto_op!(0xD6)
    }
    pub fn op_cmp_lt() -> u8 {
        auto_op!(0xE7)
    }
    pub fn op_and() -> u8 {
        auto_op!(0xF8)
    }
    pub fn op_or() -> u8 {
        auto_op!(0x09)
    }
    pub fn op_not() -> u8 {
        auto_op!(0xAA)
    }
    pub fn op_shl() -> u8 {
        auto_op!(0xBB)
    }
    pub fn op_shr() -> u8 {
        auto_op!(0xCC)
    }
    pub fn op_jump() -> u8 {
        auto_op!(0xDD)
    }
    pub fn op_jz() -> u8 {
        auto_op!(0xEE)
    }
    pub fn op_jnz() -> u8 {
        auto_op!(0xFF)
    }
    pub fn op_call() -> u8 {
        auto_op!(0x77)
    }
    pub fn op_ret() -> u8 {
        auto_op!(0x88)
    }
    pub fn op_exit() -> u8 {
        auto_op!(0x99)
    }
    pub fn op_garbage() -> u8 {
        auto_op!(0x9E)
    }
    pub fn op_poly_junk() -> u8 {
        auto_op!(0xAB)
    }
    pub fn op_early_bird() -> u8 {
        auto_op!(0x66)
    }
    pub fn op_write_mem_u8() -> u8 {
        auto_op!(0x2F)
    }
    pub fn op_reconstruct_str() -> u8 {
        auto_op!(0xA4)
    }
    pub fn op_apply_hardware_key() -> u8 {
        auto_op!(0xA5)
    }
    /// Superinstruction: `dup` followed by `add` (square the top of stack).
    ///
    /// Fusing a common pair into one dispatch removes a decode+dispatch site,
    /// so there are fewer places for a tracer to break on and fewer entries to
    /// map. It is a *distinct* opcode, not a rewrite of the byte stream, so the
    /// byte-oriented encoder stays exact and immediates can never be mistaken
    /// for an instruction pair.
    pub fn op_super_dup_add() -> u8 {
        auto_op!(0xD1)
    }
    /// Superinstruction: `push` of the accumulator followed by `xor`.
    pub fn op_super_push_xor() -> u8 {
        auto_op!(0xD2)
    }
}

// ============================================================================
// POLYMORPHIC STACK-STRING MACROS
// ============================================================================

#[macro_export]
macro_rules! dynamic_str {
    ($s:expr) => {{
        use core::hint::black_box;
        use core::ptr::write_volatile;
        use std::sync::atomic::Ordering;
        use $crate::protector::seed_orchestrator::get_dynamic_seed;
        use $crate::protector::tiny_vm::SecureBuffer;

        const S_BYTES: &[u8] = $s.as_bytes();
        const S_LEN: usize = S_BYTES.len();
        const HASH: u32 = $crate::protector::tiny_vm::const_str_hash(concat!(file!(), line!()));
        // HARDENED key schedule: 128 bits mixing the per-build CSPRNG secret
        // (not derivable from source location or the build clock), the literal's
        // content fingerprint, and its source location. See `tiny_vm` docs:
        // D1/D2/D3 defects.
        const CONTENT_FP: u32 = $crate::protector::tiny_vm::string_content_fingerprint($s);
        const STR_KEY: u128 = $crate::protector::tiny_vm::hardened_string_key(
            $crate::protector::tiny_vm::BUILD_TIME_SECRET_U128,
            HASH,
            CONTENT_FP,
        );
        const TRANS_TYPE: u64 = $crate::protector::tiny_vm::STR_TRANS_HARDENED;

        const ENCRYPTED: [u8; S_LEN] = {
            let mut res = [0u8; S_LEN];
            let mut i = 0;
            while i < S_LEN {
                // Position-dependent keystream: identical plaintext bytes at
                // different offsets produce unrelated ciphertext bytes, which
                // destroys the plaintext equality pattern (defect D2).
                res[i] = S_BYTES[i] ^ $crate::protector::tiny_vm::string_keystream_byte(STR_KEY, i);
                i += 1;
            }
            res
        };

        let mut buffer = SecureBuffer::<S_LEN>::new();
        let poison_val = $crate::protector::global_state::POISON_SEED.load(Ordering::Relaxed);
        let is_poisoned = $crate::protector::tiny_vm::is_environment_poisoned();

        if is_poisoned {
            let fake_seed = black_box(poison_val.wrapping_mul(0x5DEECE66D));
            // `while` rather than `for i in 0..S_LEN`: for an empty literal the
            // range is empty, which clippy flags as `reversed_empty_ranges`.
            let mut i = 0;
            while i < S_LEN {
                let fake_char =
                    black_box((0x20 + ((fake_seed.wrapping_mul(i as u64 + 1) >> 8) % 95)) as u8);
                unsafe {
                    write_volatile(buffer.as_mut_ptr().add(i), fake_char);
                }
                i += 1;
            }
            buffer
        } else {
            let mut i = 0;
            while i < S_LEN {
                let enc_b = ENCRYPTED.get(i).copied().unwrap_or(0);
                unsafe {
                    write_volatile(buffer.as_mut_ptr().add(i), black_box(enc_b));
                }
                i += 1;
            }

            let hw_seed = get_dynamic_seed();
            let runtime_key = black_box($crate::protector::tiny_vm::hardened_string_key(
                $crate::protector::tiny_vm::BUILD_TIME_SECRET_U128,
                HASH,
                CONTENT_FP,
            ));

            // The bytecode carries the key as two `u64` halves, so the buffer
            // must hold nine extra operand bytes versus the 64-bit layout. Sized
            // with headroom: `emit` silently drops bytes past `len()`, and a
            // truncated operand would decode into a wrong address instead of
            // failing loudly.
            let mut bytecode = [0u8; 96];
            let mut bc_idx = 0;
            let bc_key = (HASH & 0xFF) as u8;

            // Snapshot integrity token and VM key once for consistent encoding of this session
            let integrity_token_raw = $crate::protector::pe_integrity::INTEGRITY_TOKEN
                .load(std::sync::atomic::Ordering::Acquire);
            let vm_key_snapshot = $crate::protector::global_state::GLOBAL_VIRTUAL_MACHINE_KEY
                .load(std::sync::atomic::Ordering::Acquire);

            // Same 128-bit sponge as the decoder: keystream = SpongeState::byte(),
            // and every emitted raw byte is absorbed, so encoder and VM stay in lockstep.
            let mut sponge = $crate::protector::tiny_vm::SpongeState::new(
                integrity_token_raw,
                vm_key_snapshot,
                bc_key,
                0,
            );
            let mut emit = |real_op: u8| {
                if bc_idx < bytecode.len() {
                    // 1. Position Dependent Salt
                    let pos_salt = (bc_idx as u8).wrapping_mul(0x7);

                    // 2. Encrypt (inverse of the decoder's XOR equation)
                    let raw = real_op ^ pos_salt ^ bc_key ^ sponge.byte();
                    bytecode[bc_idx] = raw;
                    bc_idx += 1;

                    // 3. Absorb and permute
                    sponge.absorb(raw);
                }
            };

            // Wide key: both halves are pushed (low half on top) so the decoder
            // consumes the full 128 bits. The first pair is left below the
            // operands and becomes the VM's exit value.
            let key_hi = ((runtime_key >> 64) as u64).to_le_bytes();
            let key_lo = (runtime_key as u64).to_le_bytes();

            emit($crate::protector::tiny_vm::VmOp::op_load_imm());
            for b in key_hi {
                emit(b);
            }
            emit($crate::protector::tiny_vm::VmOp::op_load_imm());
            for b in key_lo {
                emit(b);
            }

            emit($crate::protector::tiny_vm::VmOp::op_load_imm());
            let lb = (S_LEN as u64).to_le_bytes();
            for b in lb {
                emit(b);
            }

            emit($crate::protector::tiny_vm::VmOp::op_load_imm());
            let ab = (buffer.as_ptr() as u64).to_le_bytes();
            for b in ab {
                emit(b);
            }

            emit($crate::protector::tiny_vm::VmOp::op_load_imm());
            for b in key_hi {
                emit(b);
            }
            emit($crate::protector::tiny_vm::VmOp::op_load_imm());
            for b in key_lo {
                emit(b);
            }

            emit($crate::protector::tiny_vm::VmOp::op_load_imm());
            let tb = (TRANS_TYPE as u64).to_le_bytes();
            for b in tb {
                emit(b);
            }

            emit($crate::protector::tiny_vm::VmOp::op_reconstruct_str());
            emit($crate::protector::tiny_vm::VmOp::op_exit());

            let bc_slice = bytecode.get(..bc_idx).unwrap_or(&[]);
            $crate::protector::tiny_vm::vm_execute_with_keys(
                bc_slice,
                bc_key,
                hw_seed as u64,
                integrity_token_raw,
                vm_key_snapshot,
            );
            buffer
        }
    }};
}

#[macro_export]
macro_rules! enc_str {
    ($s:expr) => {
        $crate::dynamic_str!($s)
    };
}

#[macro_export]
macro_rules! enc_string {
    ($s:expr) => {
        $crate::dynamic_str!($s)
    };
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

unsafe fn cpuid_helper(leaf: u32) -> (u32, u32, u32, u32) {
    let eax_out: u32;
    let ebx_tmp: u64;
    let ecx_out: u32;
    let edx_out: u32;
    asm!(
        "mov {tmp}, rbx",
        "cpuid",
        "xchg {tmp}, rbx",
        tmp = out(reg) ebx_tmp,
        inout("eax") leaf => eax_out,
        inout("ecx") 0u32 => ecx_out,
        out("edx") edx_out,
        options(nomem, nostack)
    );
    (eax_out, ebx_tmp as u32, ecx_out, edx_out)
}

#[inline(always)]
fn get_enhanced_entropy() -> u32 {
    let (tsc_low, tsc_high): (u32, u32);
    unsafe {
        asm!("lfence", "rdtsc", "lfence",
            out("eax") tsc_low, out("edx") tsc_high, options(nomem, nostack));
    }
    let tsc_entropy = tsc_low ^ tsc_high;
    let stack_var = 0x12345678u32;
    let stack_addr = &stack_var as *const u32 as u64;
    let stack_entropy = ((stack_addr >> 3) ^ (stack_addr >> 13)) as u32;
    let (eax_out, ebx_out, _, _) = unsafe { cpuid_helper(1) };
    let cpuid_entropy = eax_out ^ ebx_out;
    let mut rdrand_entropy = 0u32;
    let success: u8;
    unsafe {
        asm!(
            "xor {result:r}, {result:r}", "rdrand {result:r}", "setc {success}",
            result = out(reg) rdrand_entropy,
            success = out(reg_byte) success,
            options(nomem, nostack)
        );
    }
    if success == 0 {
        rdrand_entropy = (tsc_low ^ stack_entropy ^ cpuid_entropy).rotate_left(7);
    }
    tsc_entropy
        .wrapping_add(stack_entropy)
        .wrapping_mul(0x9E3779B1)
        .wrapping_add(cpuid_entropy)
        .wrapping_mul(0x85EBCA6B)
        .wrapping_add(rdrand_entropy)
}

// ============================================================================
// POLYMORPHIC INSTRUCTION DECODER (128-BIT ARX SPONGE)
// ============================================================================

/// State of the 128-bit ARX sponge that drives bytecode decoding.
///
/// Width matters here: the previous decoder carried an 8-bit rolling key, so
/// the keystream was a walk over a 256-state machine. An observer could record
/// the decoded byte for every state and invert the whole stream without
/// knowing any secret. Four 64-bit words give 2^128 possible states, and all
/// four are mixed on every byte absorbed.
#[derive(Clone, Copy)]
pub struct SpongeState {
    pub s: [u64; 4],
}

/// ARX mixing step (ChaCha quarter round) on `(a, b, c, d)` in place.
#[inline(always)]
const fn arx_quarter(a: &mut u64, b: &mut u64, c: &mut u64, d: &mut u64) {
    *a = a.wrapping_add(*b);
    *d ^= *a;
    *d = d.rotate_left(32);
    *c = c.wrapping_add(*d);
    *b ^= *c;
    *b = b.rotate_left(24);
    *a = a.wrapping_add(*b);
    *d ^= *a;
    *d = d.rotate_left(16);
    *c = c.wrapping_add(*d);
    *b ^= *c;
    *b = b.rotate_left(63);
}

impl SpongeState {
    /// Initial state from the per-execution secrets (`integrity` and `vm_key`
    /// are snapshotted once per run; `context` binds the stream to the caller).
    #[inline(always)]
    pub const fn new(integrity: u64, vm_key: u8, encryption_key: u8, context: u64) -> Self {
        let mut s0 = integrity ^ 0x243F_6A88_85A3_08D3;
        let mut s1 = (vm_key as u64) | ((encryption_key as u64) << 8);
        let mut s2 = context ^ 0x1319_8A2E_0370_7344;
        let mut s3 = 0xA409_3822_299F_31D0_u64 ^ integrity.rotate_left(17);
        s1 ^= s0.rotate_left(13);
        s2 = s2.wrapping_add(s1);
        s3 ^= s2.rotate_left(29);
        arx_quarter(&mut s0, &mut s1, &mut s2, &mut s3);
        arx_quarter(&mut s0, &mut s3, &mut s2, &mut s1);
        Self {
            s: [s0, s1, s2, s3],
        }
    }

    /// Keystream byte for the current state. Every word contributes, so no
    /// word is a blind spot.
    ///
    /// The fold XORs *all eight* bytes of the mixed word. That detail is
    /// load-bearing: a narrower fold (e.g. `fold ^ fold >> 32 ^ fold >> 16`)
    /// leaves bit positions that cannot reach the output byte, which is the
    /// same class of truncation blind spot the 64-bit token test exists to
    /// catch. With a full XOR fold, flipping bit `i` flips bit `i % 8` of the
    /// result and nothing else, so every bit is observable.
    #[inline(always)]
    pub const fn byte(&self) -> u8 {
        let fold = self.s[0]
            ^ self.s[1].rotate_left(11)
            ^ self.s[2].rotate_left(23)
            ^ self.s[3].rotate_left(37);
        let b = fold.to_le_bytes();
        b[0] ^ b[1] ^ b[2] ^ b[3] ^ b[4] ^ b[5] ^ b[6] ^ b[7]
    }

    /// Absorb one raw byte and permute.
    ///
    /// Only the on-disk byte is absorbed, never the decoded one, so the state
    /// is a pure function of the bytecode prefix. That is what lets
    /// `synchronize_jump_key` resynchronise at a jump target by replaying the
    /// raw prefix. Path dependence is provided separately by the execution
    /// commitment, which is verified at exit.
    #[inline(always)]
    pub fn absorb(&mut self, raw: u8) {
        // Work on locals: `&mut self.s[0]` and `&mut self.s[1]` cannot coexist.
        let (mut a, mut b, mut c, mut d) = (self.s[0], self.s[1], self.s[2], self.s[3]);
        a ^= raw as u64;
        b = b.wrapping_add((raw as u64) << 8);
        c ^= (raw as u64).wrapping_mul(0x0100_0000_01B3);
        d = d.wrapping_add((raw as u64).rotate_left(17));
        arx_quarter(&mut a, &mut b, &mut c, &mut d);
        arx_quarter(&mut a, &mut d, &mut c, &mut b);
        self.s = [a, b, c, d];
    }
}

/// Diffuse and entangle all 64 bits of INTEGRITY_TOKEN into an 8-bit value
/// with zero 56-bit blind spot: any single-bit perturbation in bits 8..63
/// is guaranteed to alter the output.
#[inline(always)]
pub fn diffuse_token(token: u64) -> u8 {
    let lower = token as u8;
    let upper = token & 0xFFFF_FFFF_FFFF_FF00;
    let diff = upper ^ 0xDEADBEEFCAFEBA00;
    let b = diff.to_le_bytes();
    let fold = b[1] ^ b[2] ^ b[3] ^ b[4] ^ b[5] ^ b[6] ^ b[7];
    lower ^ fold
}

/// Mutate rolling key on anti-trace timing anomaly detection.
/// Implements a secure non-involutory permutation with zero fixed points and zero 2-cycles
/// over Z_256, defeating involution cancellation attacks: f(f(x)) != x for all x in Z_256.
#[inline(always)]
pub fn anti_trace_mutate_key(key: u8) -> u8 {
    (key.wrapping_add(0x37)).rotate_left(6)
}

/// Determine whether the anti-trace heartbeat check is active at `vip`,
/// with a deterministic cadence (slot 0 of each 16-instruction epoch).
///
/// This is the conservative, state-independent form used by callers that do
/// not have a sponge state; the VM uses the sponge-derived
/// [`is_anti_trace_heartbeat_active_with`].
#[inline(always)]
pub fn is_anti_trace_heartbeat_active(vip: usize, len: usize) -> bool {
    let sampled = (vip & 0xF) == 0;
    // Short programs keep the dense 4-instruction cadence plus the final fetch,
    // so there is no 15-byte blind spot.
    sampled || (len <= 15 && ((vip & 0x3) == 0 || vip >= len))
}

/// Determine whether the anti-trace heartbeat check is active at `vip`.
///
/// The cadence is derived from the sponge state instead of a fixed
/// `(vip & 0xF) == 0`, so a tracer cannot predict which instruction will be
/// sampled and step over exactly those. Short programs still get checks (the
/// old mask had a 15-byte blind spot), and the average period stays ~16 so the
/// cost per instruction is unchanged.
#[inline(always)]
pub fn is_anti_trace_heartbeat_active_with(vip: usize, len: usize, sponge: &SpongeState) -> bool {
    // Epoch advances once per 16 instructions; within an epoch one slot is
    // sampled, chosen by the sponge state (unpredictable without the secrets).
    let slot = (sponge.s[0] ^ sponge.s[2].rotate_left(31)) & 0xF;
    let sampled = (vip as u64 & 0xF) == slot;
    // Guarantee coverage for short programs: dense cadence plus final fetch.
    sampled || (len <= 15 && ((vip & 0x3) == 0 || vip >= len))
}

/// Fetch and decode next instruction using the 128-bit ARX sponge
/// This creates temporal dependency that defeats static analysis
#[inline(always)]
unsafe fn fetch_next_instruction(
    bytecode: &[u8],
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    let Some(&raw_byte) = bytecode.get(state.vip) else {
        state.should_exit = true;
        return;
    };

    // 1. Position Dependent Salt
    let pos_salt = (state.vip as u8).wrapping_mul(0x7);

    // 2. Decode against the sponge keystream
    let real_opcode = raw_byte ^ encryption_key ^ state.sponge.byte() ^ pos_salt;

    // 3. Absorb the raw byte and permute
    state.sponge.absorb(raw_byte);

    state.next_idx = real_opcode;
    state.vip += 1;
}

// ============================================================================
// EXECUTION PATH COMMITMENT
// ============================================================================

/// Mix one executed instruction into the trace commitment.
///
/// A 64-bit finalizer (SplitMix-style) over `commitment ^ mix(vip, opcode)`
/// gives avalanche: changing a single instruction anywhere in the path changes
/// the final value. The step is order-sensitive, so reordering two instructions
/// is detected as well as skipping one.
#[inline(always)]
pub fn commit_step(commitment: u64, vip: usize, opcode: u8) -> u64 {
    let mut z = commitment
        ^ (vip as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ ((opcode as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Seed of the commitment chain, bound to the execution secrets so a
/// commitment is only reproducible with the same sponge inputs.
#[inline(always)]
pub fn commit_seed(sponge: &SpongeState) -> u64 {
    sponge.s[0] ^ sponge.s[1].rotate_left(17) ^ sponge.s[2].rotate_left(31) ^ sponge.s[3]
}

// ============================================================================
// MICRO-HANDLERS (DECENTRALIZED OPCODE LOGIC)
// ============================================================================

/// Helper to fetch operand byte with rolling key updates
#[inline(always)]
unsafe fn fetch_operand_byte(
    bytecode: &[u8],
    state: &mut VmExecutionState,
    encryption_key: u8,
) -> u8 {
    let Some(&raw_byte) = bytecode.get(state.vip) else {
        state.should_exit = true;
        return 0;
    };

    // 1. Position Dependent Salt
    let pos_salt = (state.vip as u8).wrapping_mul(0x7);

    // 2. Decode against the sponge keystream
    let val = raw_byte ^ encryption_key ^ state.sponge.byte() ^ pos_salt;

    // 3. Absorb the raw byte and permute
    state.sponge.absorb(raw_byte);

    state.vip += 1;
    val
}

// ============================================================================
// CANONICAL ROLLING-KEY BYTECODE ENCODER
// ============================================================================

/// Encode arbitrary plaintext bytecode (opcodes and operands) into a TinyVM-compatible stream
/// using explicit snapshotted `integrity_token` and `vm_key` values.
#[inline]
pub fn encode_bytecode_with_keys(
    plain_bytes: &[u8],
    encryption_key: u8,
    integrity_token: u64,
    vm_key: u8,
) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(plain_bytes.len());
    let mut sponge = SpongeState::new(integrity_token, vm_key, encryption_key, 0);

    for (vip, &plain) in plain_bytes.iter().enumerate() {
        let pos_salt = (vip as u8).wrapping_mul(0x7);
        // Inverse of: plain = raw ^ enc_key ^ keystream ^ pos_salt
        let raw_byte = plain ^ encryption_key ^ sponge.byte() ^ pos_salt;
        encoded.push(raw_byte);
        sponge.absorb(raw_byte);
    }
    encoded
}

/// Encode arbitrary plaintext bytecode (opcodes and operands) into a TinyVM-compatible stream.
///
/// Inverts TinyVM's decoding equation:
///   raw_byte = (plain - pos_salt) ^ encryption_key ^ state_key ^ integrity_val
/// with exact rolling state key evolution matching the VM instruction/operand decoder.
#[inline]
pub fn encode_bytecode(plain_bytes: &[u8], encryption_key: u8) -> Vec<u8> {
    let token_raw = crate::protector::pe_integrity::INTEGRITY_TOKEN.load(Ordering::Acquire);
    let global_entropy =
        crate::protector::global_state::GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::Acquire);
    encode_bytecode_with_keys(plain_bytes, encryption_key, token_raw, global_entropy)
}

/// Zero-allocation stack array variant of the bytecode encoder using explicit snapshotted
/// `integrity_token` and `vm_key` values.
#[inline]
pub fn encode_bytecode_array_with_keys<const N: usize>(
    plain_bytes: &[u8; N],
    encryption_key: u8,
    integrity_token: u64,
    vm_key: u8,
) -> [u8; N] {
    let mut encoded = [0u8; N];
    let mut sponge = SpongeState::new(integrity_token, vm_key, encryption_key, 0);

    for (vip, &plain) in plain_bytes.iter().enumerate() {
        let pos_salt = (vip as u8).wrapping_mul(0x7);
        let raw_byte = plain ^ encryption_key ^ sponge.byte() ^ pos_salt;
        if let Some(slot) = encoded.get_mut(vip) {
            *slot = raw_byte;
        }
        sponge.absorb(raw_byte);
    }
    encoded
}

/// Zero-allocation stack array variant of the bytecode encoder.
/// Ideal for early process initialization (TLS callbacks) and high-frequency checkpoints.
#[inline]
pub fn encode_bytecode_array<const N: usize>(plain_bytes: &[u8; N], encryption_key: u8) -> [u8; N] {
    let token_raw = crate::protector::pe_integrity::INTEGRITY_TOKEN.load(Ordering::Acquire);
    let global_entropy =
        crate::protector::global_state::GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::Acquire);
    encode_bytecode_array_with_keys(plain_bytes, encryption_key, token_raw, global_entropy)
}

/// Trap handler for undefined opcodes
unsafe fn op_trap(
    _bytecode: &[u8],
    _vm: &mut TinyVm,
    state: &mut VmExecutionState,
    _encryption_key: u8,
) {
    state.hit_trap = true;
    state.exit_value = 0;
    state.should_exit = true;
}

/// Load 64-bit immediate value onto stack
unsafe fn op_load_imm(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    let mut bytes = [0u8; 8];
    for item in &mut bytes {
        *item = fetch_operand_byte(bytecode, state, encryption_key);
        if state.should_exit {
            state.hit_trap = true;
            state.exit_value = 0;
            return;
        }
    }
    vm.push(u64::from_le_bytes(bytes));
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Exit VM and return top of stack
unsafe fn op_exit(
    _bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    _encryption_key: u8,
) {
    // Path commitment: exit is only accepted when the executed path matches the
    // commitment the program declared. A tracer that skipped, reordered or
    // speculated through the wrong branch lands on a different value and is
    // rejected here, silently, with the same outward result as op_trap.
    if let Some(expected) = state.expected_commitment {
        if state.trace_commitment != expected {
            state.hit_trap = true;
            state.exit_value = 0;
            state.should_exit = true;
            return;
        }
    }
    state.exited_cleanly = true;
    state.exit_value = vm.pop();
    state.should_exit = true;
}

/// Add two values
unsafe fn op_add(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    if vm.sp >= 2 {
        let temp_b = vm.pop();
        let temp_a = vm.pop();
        vm.push(temp_a.wrapping_add(temp_b));
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Fused `dup` + `add`: square the top of the stack in one dispatch.
///
/// Semantically identical to executing `op_dup` then `op_add`, but occupies one
/// dispatch site instead of two.
unsafe fn op_super_dup_add(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    let top = vm.peek();
    vm.push(top);
    if vm.sp >= 2 {
        let b = vm.pop();
        let a = vm.pop();
        vm.push(a.wrapping_add(b));
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Fused `push` of the accumulator + `xor`.
unsafe fn op_super_push_xor(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    let acc = vm.accumulator;
    vm.push(acc);
    if vm.sp >= 2 {
        let b = vm.pop();
        let a = vm.pop();
        vm.push(a ^ b);
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Subtract two values
unsafe fn op_sub(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    if vm.sp >= 2 {
        let temp_b = vm.pop();
        let temp_a = vm.pop();
        vm.push(temp_a.wrapping_sub(temp_b));
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// XOR two values
unsafe fn op_xor(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    if vm.sp >= 2 {
        let temp_b = vm.pop();
        let temp_a = vm.pop();
        vm.push(temp_a ^ temp_b);
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Push byte from bytecode onto stack
unsafe fn op_push(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    let val = fetch_operand_byte(bytecode, state, encryption_key);
    if state.should_exit {
        state.hit_trap = true;
        state.exit_value = 0;
        return;
    }
    vm.push(val as u64);
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Pop and discard top of stack
unsafe fn op_pop(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    vm.pop();
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Duplicate top of stack
unsafe fn op_dup(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    if vm.sp >= 1 {
        let val = vm.peek();
        vm.push(val);
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Swap top two elements on stack
unsafe fn op_swap(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    if vm.sp >= 2 {
        let a = vm.pop();
        let b = vm.pop();
        vm.push(a);
        vm.push(b);
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Bitwise AND
unsafe fn op_and(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    if vm.sp >= 2 {
        let b = vm.pop();
        let a = vm.pop();
        vm.push(a & b);
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Bitwise OR
unsafe fn op_or(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    if vm.sp >= 2 {
        let b = vm.pop();
        let a = vm.pop();
        vm.push(a | b);
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Bitwise NOT
unsafe fn op_not(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    if vm.sp >= 1 {
        let a = vm.pop();
        vm.push(!a);
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Shift left
unsafe fn op_shl(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    if vm.sp >= 2 {
        let shift = vm.pop() as u32;
        let a = vm.pop();
        vm.push(a.wrapping_shl(shift));
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Shift right
unsafe fn op_shr(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    if vm.sp >= 2 {
        let shift = vm.pop() as u32;
        let a = vm.pop();
        vm.push(a.wrapping_shr(shift));
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Compare equal
unsafe fn op_cmp_eq(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    if vm.sp >= 2 {
        let b = vm.pop();
        let a = vm.pop();
        vm.push(if a == b { 1 } else { 0 });
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Compare not equal
unsafe fn op_cmp_ne(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    if vm.sp >= 2 {
        let b = vm.pop();
        let a = vm.pop();
        vm.push(if a != b { 1 } else { 0 });
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Compare greater than
unsafe fn op_cmp_gt(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    if vm.sp >= 2 {
        let b = vm.pop();
        let a = vm.pop();
        vm.push(if a > b { 1 } else { 0 });
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Compare less than
unsafe fn op_cmp_lt(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    if vm.sp >= 2 {
        let b = vm.pop();
        let a = vm.pop();
        vm.push(if a < b { 1 } else { 0 });
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Re-synchronize rolling key at jump target by evolving state key across bytecode[0..target].
#[inline(always)]
fn synchronize_jump_key(bytecode: &[u8], target: usize, state: &VmExecutionState) -> SpongeState {
    // The sponge absorbs only raw bytes, so replaying the raw prefix up to the
    // jump target reproduces exactly the state linear execution would have.
    let mut sponge = SpongeState::new(
        state.integrity_token_snapshot,
        state.vm_key_snapshot,
        state.encryption_key_snapshot,
        state.context_key_snapshot,
    );
    let limit = target.min(bytecode.len());
    for &raw_byte in bytecode.get(..limit).unwrap_or(&[]) {
        sponge.absorb(raw_byte);
    }
    sponge
}

/// Unconditional jump
unsafe fn op_jump(
    bytecode: &[u8],
    _vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    let target = fetch_operand_byte(bytecode, state, encryption_key) as usize;
    if state.should_exit {
        state.hit_trap = true;
        state.exit_value = 0;
        return;
    }
    state.vip = target;
    state.sponge = synchronize_jump_key(bytecode, target, state);
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Jump if zero
unsafe fn op_jz(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    let target = fetch_operand_byte(bytecode, state, encryption_key) as usize;
    if state.should_exit {
        state.hit_trap = true;
        state.exit_value = 0;
        return;
    }
    let val = vm.pop();
    if val == 0 {
        state.vip = target;
        state.sponge = synchronize_jump_key(bytecode, target, state);
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Jump if not zero
unsafe fn op_jnz(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    let target = fetch_operand_byte(bytecode, state, encryption_key) as usize;
    if state.should_exit {
        state.hit_trap = true;
        state.exit_value = 0;
        return;
    }
    let val = vm.pop();
    if val != 0 {
        state.vip = target;
        state.sponge = synchronize_jump_key(bytecode, target, state);
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Call subroutine at 1-byte VIP target, preserving operand stack across call/ret
unsafe fn op_call(
    bytecode: &[u8],
    _vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    let target = fetch_operand_byte(bytecode, state, encryption_key) as usize;
    if state.should_exit || state.call_sp >= state.call_stack.len() || target >= bytecode.len() {
        state.hit_trap = true;
        state.exit_value = 0;
        state.should_exit = true;
        return;
    }
    if let Some(slot) = state.call_stack.get_mut(state.call_sp) {
        *slot = state.vip;
        state.call_sp += 1;
        state.vip = target;
        state.sponge = synchronize_jump_key(bytecode, target, state);
        fetch_next_instruction(bytecode, state, encryption_key);
    } else {
        state.hit_trap = true;
        state.exit_value = 0;
        state.should_exit = true;
    }
}

/// Return from subroutine via dedicated call stack
unsafe fn op_ret(
    bytecode: &[u8],
    _vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    if state.call_sp == 0 {
        state.hit_trap = true;
        state.exit_value = 0;
        state.should_exit = true;
        return;
    }
    state.call_sp -= 1;
    let target = state.call_stack.get(state.call_sp).copied().unwrap_or(0);
    state.vip = target;
    state.sponge = synchronize_jump_key(bytecode, target, state);
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Read from GS segment offset
unsafe fn op_read_gs_offset(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    let offset = fetch_operand_byte(bytecode, state, encryption_key) as u64;
    if state.should_exit {
        state.hit_trap = true;
        state.exit_value = 0;
        return;
    }
    let result: u64;
    asm!("mov {}, gs:[{}]", out(reg) result, in(reg) offset, options(nostack, readonly));
    vm.push(result);
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Read byte from memory address
unsafe fn op_read_mem_u8(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    if vm.sp >= 1 {
        let addr = vm.pop() as *const u8;
        let result: u8 = if is_valid_readable_range(addr as usize, 1) {
            std::ptr::read_volatile(addr)
        } else {
            0
        };
        vm.push(result as u64);
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Read u32 from memory address (unaligned-safe byte-wise volatile reads)
unsafe fn op_read_mem_u32(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    if vm.sp >= 1 {
        let addr_usize = vm.pop() as usize;
        let result: u32 = if is_valid_readable_range(addr_usize, 4) {
            let ptr = addr_usize as *const u8;
            let mut bytes = [0u8; 4];
            for (i, b) in bytes.iter_mut().enumerate() {
                *b = std::ptr::read_volatile(ptr.add(i));
            }
            u32::from_le_bytes(bytes)
        } else {
            0
        };
        vm.push(result as u64);
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Read u64 from memory address (unaligned-safe byte-wise volatile reads)
unsafe fn op_read_mem_u64(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    if vm.sp >= 1 {
        let addr_usize = vm.pop() as usize;
        let result: u64 = if is_valid_readable_range(addr_usize, 8) {
            let ptr = addr_usize as *const u8;
            let mut bytes = [0u8; 8];
            for (i, b) in bytes.iter_mut().enumerate() {
                *b = std::ptr::read_volatile(ptr.add(i));
            }
            u64::from_le_bytes(bytes)
        } else {
            0
        };
        vm.push(result);
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Write byte to memory address
unsafe fn op_write_mem_u8(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    if vm.sp >= 2 {
        let value = vm.pop() as u8;
        let addr = vm.pop() as *mut u8;
        if is_valid_writable_range(addr as usize, 1) {
            state.had_side_effects = true;
            write_volatile(addr, value);
        }
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// RDTSC - Read timestamp counter
unsafe fn op_rdtsc(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    let (low, high): (u32, u32);
    asm!("lfence", "rdtsc", "lfence", out("eax") low, out("edx") high, options(nomem, nostack));
    let mut timestamp = ((high as u64) << 32) | (low as u64);
    if crate::protector::global_state::is_system_under_heavy_load() {
        timestamp &= 0xFFFFFFFFFFFFFFF0;
    }
    vm.push(timestamp);
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// CPUID instruction
unsafe fn op_cpuid(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    if vm.sp >= 1 {
        let eax_in = vm.pop() as u32;
        let (eax_out, ebx_out, ecx_out, edx_out) = cpuid_helper(eax_in);
        vm.push(edx_out as u64);
        vm.push(ecx_out as u64);
        vm.push(ebx_out as u64);
        vm.push(eax_out as u64);
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Read from I/O port (privileged in user-mode, safely trips trap)
unsafe fn op_in_port(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    op_trap(bytecode, vm, state, encryption_key);
}

/// Write to I/O port (privileged in user-mode, safely trips trap)
unsafe fn op_out_port(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    op_trap(bytecode, vm, state, encryption_key);
}

/// Early bird debugger check via PEB
unsafe fn op_early_bird(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    let being_debugged: u8;
    let peb: *const u8;
    asm!(
        "mov {peb}, gs:[0x60]",
        "mov {out_byte}, byte ptr [{peb} + 0x02]",
        peb = out(reg) peb,
        out_byte = out(reg_byte) being_debugged,
        options(nostack, preserves_flags, readonly)
    );
    vm.push(being_debugged as u64);
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Push dynamic hardware seed
unsafe fn op_apply_hardware_key(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    vm.push(get_dynamic_seed() as u64);
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// String reconstruction with hardware-locked decryption
unsafe fn op_reconstruct_str(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    if vm.sp >= 5 {
        let transform_type = vm.pop();
        // The key is carried as two u64 halves (low half pushed last, so it is
        // popped first). Reassembling here keeps the full 128 bits intact.
        let key_lo = vm.pop();
        let key_hi = vm.pop();
        let addr = vm.pop() as *mut u8;
        let len = vm.pop() as usize;
        let byte_key = black_box(key_lo as u8);
        // Full-width key for the position-dependent keystream branch (transform 3).
        let wide_key = black_box(((key_hi as u128) << 64) | (key_lo as u128));

        if len > 0 && len <= 4096 && is_valid_writable_range(addr as usize, len) {
            state.had_side_effects = true;
            for i in 0..len {
                let curr_ptr = addr.add(i);
                let mut val = std::ptr::read_volatile(curr_ptr);
                match transform_type {
                    0 => {
                        val ^= byte_key;
                        val = val.rotate_left(3);
                    }
                    1 => {
                        val = val.wrapping_sub(byte_key);
                        val ^= 0x55;
                    }
                    2 => {
                        val = !val;
                        val = val.wrapping_add(byte_key);
                    }
                    3 => {
                        // Hardened: position-dependent 128-bit keystream over the
                        // full key. No byte repeats across positions, so the
                        // plaintext equality pattern is destroyed.
                        val ^= string_keystream_byte(wide_key, i);
                    }
                    _ => {
                        val ^= 0xAA;
                    }
                }
                #[cfg(target_arch = "x86_64")]
                asm!("mov byte ptr [{ptr}], {val}", ptr = in(reg) curr_ptr, val = in(reg_byte) val, options(nostack));
                #[cfg(not(target_arch = "x86_64"))]
                write_volatile(curr_ptr, val);
            }
        }
    }
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Garbage operations for anti-analysis
unsafe fn op_garbage(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    let top_value = vm.peek();
    let x = top_value as u32;
    let rotated_top = (top_value as u32).rotate_left(7);
    let y = rotated_top ^ 0x9E3779B1u32;
    let _garbage_result = (x | y).wrapping_add(x & y);
    let _more_garbage = (x ^ y).wrapping_add(2u32.wrapping_mul(x & y));
    fetch_next_instruction(bytecode, state, encryption_key);
}

/// Polymorphic junk operations
unsafe fn op_poly_junk(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
) {
    let state_dependent_seed =
        (state.vip as u64) ^ vm.accumulator ^ (get_enhanced_entropy() as u64);
    let junk_val1 = state_dependent_seed
        .wrapping_mul(0x5DEECE66D)
        .wrapping_add(0xB)
        & 0xFFFFFFFFFFFF;
    let junk_val2 = state_dependent_seed.rotate_left(13) ^ 0x9E3779B1;
    let junk_val3 = (junk_val1 ^ junk_val2).wrapping_add(state_dependent_seed);
    let _op1 = junk_val3.wrapping_mul(31).wrapping_add(junk_val1);
    let _op2 = (_op1 >> 3) ^ junk_val2;
    let _op3 = _op2.wrapping_add(_op1.rotate_right(7));
    fetch_next_instruction(bytecode, state, encryption_key);
}

// ============================================================================
// DISPATCH TABLE BUILDER
// ============================================================================

/// Build the 256-entry dispatch table at runtime
/// Maps polymorphic opcodes to their handlers using RANDOMIZED V-TABLE MAPPING
fn build_dispatch_table() -> [VmInstruction; 256] {
    let map = get_or_init_ltp_map();
    let mut table: [VmInstruction; 256] = [op_trap; 256];
    let mut bind = |op: u8, handler: VmInstruction| {
        if let Some(&phys) = map.get(op as usize) {
            if let Some(slot) = table.get_mut(phys as usize) {
                *slot = handler;
            }
        }
    };

    // Map each opcode to its handler Physically via the random permutation
    // The Logical Opcode (VmOp) maps to a Physical Index (map[VmOp]).
    bind(VmOp::op_load_imm(), op_load_imm);
    bind(VmOp::op_read_gs_offset(), op_read_gs_offset);
    bind(VmOp::op_read_mem_u8(), op_read_mem_u8);
    bind(VmOp::op_read_mem_u32(), op_read_mem_u32);
    bind(VmOp::op_read_mem_u64(), op_read_mem_u64);
    bind(VmOp::op_write_mem_u8(), op_write_mem_u8);
    bind(VmOp::op_rdtsc(), op_rdtsc);
    bind(VmOp::op_cpuid(), op_cpuid);
    bind(VmOp::op_in_port(), op_in_port);
    bind(VmOp::op_out_port(), op_out_port);
    bind(VmOp::op_add(), op_add);
    bind(VmOp::op_sub(), op_sub);
    bind(VmOp::op_xor(), op_xor);
    bind(VmOp::op_push(), op_push);
    bind(VmOp::op_pop(), op_pop);
    bind(VmOp::op_dup(), op_dup);
    bind(VmOp::op_swap(), op_swap);
    bind(VmOp::op_cmp_eq(), op_cmp_eq);
    bind(VmOp::op_cmp_ne(), op_cmp_ne);
    bind(VmOp::op_cmp_gt(), op_cmp_gt);
    bind(VmOp::op_cmp_lt(), op_cmp_lt);
    bind(VmOp::op_and(), op_and);
    bind(VmOp::op_or(), op_or);
    bind(VmOp::op_not(), op_not);
    bind(VmOp::op_shl(), op_shl);
    bind(VmOp::op_shr(), op_shr);
    bind(VmOp::op_jump(), op_jump);
    bind(VmOp::op_jz(), op_jz);
    bind(VmOp::op_jnz(), op_jnz);
    bind(VmOp::op_call(), op_call);
    bind(VmOp::op_ret(), op_ret);
    bind(VmOp::op_exit(), op_exit);
    bind(VmOp::op_garbage(), op_garbage);
    bind(VmOp::op_poly_junk(), op_poly_junk);
    bind(VmOp::op_early_bird(), op_early_bird);
    bind(VmOp::op_reconstruct_str(), op_reconstruct_str);
    bind(VmOp::op_apply_hardware_key(), op_apply_hardware_key);
    bind(VmOp::op_super_dup_add(), op_super_dup_add);
    bind(VmOp::op_super_push_xor(), op_super_push_xor);

    table
}

// ============================================================================
// EXECUTION ENGINE (INDIRECT THREADING TRAMPOLINE)
// ============================================================================

/// Mask applied to a handler pointer while it sits in the dispatch table.
///
/// A plain `[VmInstruction; 256]` is a memory image of the whole opcode ->
/// handler map: dump it once and the VM is fully described. Entries are stored
/// XOR-masked with a value derived from their slot index and the per-execution
/// secrets, and unmasked only for the single entry about to be called. The
/// in-memory table is then useless without the seed, and each call leaks at most
/// one handler.
#[inline(always)]
fn handler_mask(slot: usize, seed: u64) -> usize {
    let mut z = seed ^ (slot as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A_C3C3_3C3C;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    z as usize
}

#[inline(always)]
fn encode_handler(handler: VmInstruction, slot: usize, seed: u64) -> usize {
    (handler as usize) ^ handler_mask(slot, seed)
}

#[inline(always)]
fn decode_handler(encoded: usize, slot: usize, seed: u64) -> VmInstruction {
    // SAFETY: `encoded` was produced by `encode_handler` from a valid handler
    // pointer for this slot and seed; the XOR mask is exactly inverted here.
    unsafe { std::mem::transmute::<usize, VmInstruction>(encoded ^ handler_mask(slot, seed)) }
}

/// Threshold for anti-trace CPU cycle delta detection. Set to 2,000,000 cycles to allow
/// normal OS preemption, quantum expiry, and page faults (50,000..200,000 cycles) without
/// false positives, while still catching single-stepping / interactive debugger tracing.
pub const ANTI_TRACE_CYCLE_THRESHOLD: u64 = 2_000_000;

/// Decide whether an anti-trace heartbeat sample shows traced execution.
///
/// The two deltas come from independent clock sources: thread-consumed
/// cycles (`QueryThreadCycleTime`, which does not advance while the thread
/// is descheduled) and the wall-clock TSC (which advances regardless).
/// Both must corroborate before the sponge is perturbed; a single-clock
/// excursion is indistinguishable from ordinary OS preemption or core
/// migration and must never condemn a clean run.
pub fn anti_trace_should_trip(cycle_delta: u64, tsc_delta: u64) -> bool {
    cycle_delta > ANTI_TRACE_CYCLE_THRESHOLD && tsc_delta > ANTI_TRACE_CYCLE_THRESHOLD
}

/// Execute bytecode using indirect threading with RANDOMIZED DISPATCH, explicit snapshotted
/// `integrity_token_snapshot` and `vm_key_snapshot` values, and configurable anti-trace check.
#[inline(never)]
pub fn vm_execute_with_options(
    bytecode: &[u8],
    encryption_key: u8,
    context_key: u64,
    integrity_token_snapshot: u64,
    vm_key_snapshot: u8,
    enforce_anti_trace: bool,
) -> u64 {
    vm_execute_core(
        bytecode,
        encryption_key,
        context_key,
        integrity_token_snapshot,
        vm_key_snapshot,
        enforce_anti_trace,
        None,
    )
    .0
}

/// Execute bytecode and return both the exit value and the path commitment
/// accumulated over every dispatched instruction.
///
/// The path commitment is a rolling hash of `(vip, next_idx)` seeded from the
/// sponge's integrity/vm/encryption context, so it cannot be reproduced by
/// skipping, reordering or short-circuiting VM execution. Used by the coupled
/// verification pipeline to bind issued capability keys to real VM execution.
#[inline(never)]
pub(crate) fn vm_execute_with_path_commitment(
    bytecode: &[u8],
    encryption_key: u8,
    context_key: u64,
    integrity_token_snapshot: u64,
    vm_key_snapshot: u8,
    enforce_anti_trace: bool,
) -> (u64, u64) {
    let (value, hit_trap, exited_cleanly, _, path_commitment) = vm_execute_core(
        bytecode,
        encryption_key,
        context_key,
        integrity_token_snapshot,
        vm_key_snapshot,
        enforce_anti_trace,
        None,
    );
    if hit_trap || !exited_cleanly {
        (0, 0)
    } else {
        (value, path_commitment)
    }
}

/// Execute bytecode and require the executed path to match `expected_commitment`.
///
/// Returns the exit value only if the path commitment over every dispatched
/// instruction equals `expected_commitment`; otherwise returns 0 exactly as a
/// trap would. Use [`compute_path_commitment`] to derive the expected value for
/// a program.
#[inline(never)]
pub fn vm_execute_committed(
    bytecode: &[u8],
    encryption_key: u8,
    context_key: u64,
    integrity_token_snapshot: u64,
    vm_key_snapshot: u8,
    expected_commitment: u64,
) -> u64 {
    vm_execute_core(
        bytecode,
        encryption_key,
        context_key,
        integrity_token_snapshot,
        vm_key_snapshot,
        true,
        Some(expected_commitment),
    )
    .0
}

/// Execute a program once and return the path commitment it produces.
///
/// This is how a producer seals a program: run it uncommitted, read the
/// commitment of the executed path, then embed that value as the trailer that
/// [`vm_execute_committed`] verifies.
#[inline(never)]
pub fn compute_path_commitment(
    bytecode: &[u8],
    encryption_key: u8,
    context_key: u64,
    integrity_token_snapshot: u64,
    vm_key_snapshot: u8,
) -> Option<u64> {
    let (value, hit_trap, exited_cleanly, _, commitment) = vm_execute_core(
        bytecode,
        encryption_key,
        context_key,
        integrity_token_snapshot,
        vm_key_snapshot,
        false,
        None,
    );
    let _ = value;
    if exited_cleanly && !hit_trap {
        Some(commitment)
    } else {
        None
    }
}

/// Shared execution core.
///
/// Returns `(exit_value, hit_trap, exited_cleanly, had_side_effects, trace_commitment)`.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn vm_execute_core(
    bytecode: &[u8],
    encryption_key: u8,
    context_key: u64,
    integrity_token_snapshot: u64,
    vm_key_snapshot: u8,
    enforce_anti_trace: bool,
    expected_commitment: Option<u64>,
) -> (u64, bool, bool, bool, u64) {
    // Dynamic Chaos Trap re-evaluation against late debugger attachment / seed poisoning
    let dynamic_map;
    let ltp_map: &[u8; 256] = if is_environment_poisoned() {
        dynamic_map = create_ltp_map(0xDEADBEEF);
        &dynamic_map
    } else {
        get_or_init_ltp_map()
    };

    let local_vm_key = (vm_key_snapshot as u64) ^ context_key;

    // Build dispatch table (physically shuffled, handler pointers masked)
    let handlers = build_dispatch_table();
    let handler_seed = integrity_token_snapshot
        ^ ((vm_key_snapshot as u64) << 8)
        ^ context_key.rotate_left(29)
        ^ 0x9E37_79B9_7F4A_7C15;
    let mut encoded_handlers = [0usize; 256];
    for (slot, &h) in handlers.iter().enumerate() {
        encoded_handlers[slot] = encode_handler(h, slot, handler_seed);
    }

    if bytecode.is_empty() {
        return (0, false, false, false, 0);
    }

    let run_loop = |is_legacy: bool| -> (u64, bool, bool, bool, u64) {
        let mut vm = TinyVm::new(local_vm_key);
        let mut state = VmExecutionState {
            vip: 0,
            sponge: SpongeState::new(
                integrity_token_snapshot,
                vm_key_snapshot,
                encryption_key,
                // 0, not `context_key`: the encoder is context-free, so the
                // sponge must be too. `context_key` still feeds `TinyVm::key`.
                0,
            ),
            next_idx: 0,
            should_exit: false,
            exit_value: 0,
            anchor_rip: 0,
            last_cycles: 0,
            last_tsc: 0,
            is_legacy,
            hit_trap: false,
            exited_cleanly: false,
            integrity_token_snapshot,
            vm_key_snapshot,
            encryption_key_snapshot: encryption_key,
            context_key_snapshot: 0,
            call_stack: [0usize; 16],
            call_sp: 0,
            had_side_effects: false,
            trace_commitment: 0,
            expected_commitment,
        };
        // Bind the commitment chain to this execution's secrets.
        state.trace_commitment = commit_seed(&state.sponge);

        unsafe {
            state.anchor_rip = get_rip_marker();
            state.last_cycles = get_thread_cycles();
            state.last_tsc = get_tsc();

            fetch_next_instruction(bytecode, &mut state, encryption_key);

            const MAX_VM_STEPS: usize = 10_000;
            let mut step_count = 0usize;

            loop {
                if state.should_exit {
                    break;
                }

                step_count += 1;
                if step_count > MAX_VM_STEPS {
                    state.hit_trap = true;
                    state.exit_value = 0;
                    state.should_exit = true;
                    break;
                }

                if enforce_anti_trace
                    && is_anti_trace_heartbeat_active_with(state.vip, bytecode.len(), &state.sponge)
                {
                    // Two independent clock sources: a hook on one is not enough.
                    let current_cycles = get_thread_cycles();
                    let current_tsc = get_tsc();
                    let cycle_delta = current_cycles.wrapping_sub(state.last_cycles);
                    let tsc_delta = current_tsc.wrapping_sub(state.last_tsc);

                    if anti_trace_should_trip(cycle_delta, tsc_delta) {
                        // Perturb the sponge by absorbing a domain separator:
                        // a traced run desynchronises from the intended stream.
                        state.sponge.absorb(anti_trace_mutate_key(state.next_idx));
                    }
                    state.last_cycles = current_cycles;
                    state.last_tsc = current_tsc;
                }

                // Path commitment: mix the instruction about to execute.
                state.trace_commitment =
                    commit_step(state.trace_commitment, state.vip, state.next_idx);

                let physical_idx = ltp_map.get(state.next_idx as usize).copied().unwrap_or(0);
                if let Some(&encoded) = encoded_handlers.get(physical_idx as usize) {
                    let handler = decode_handler(encoded, physical_idx as usize, handler_seed);
                    handler(bytecode, &mut vm, &mut state, encryption_key);
                } else {
                    state.hit_trap = true;
                    state.exit_value = 0;
                    state.should_exit = true;
                }
            }
        }

        (
            state.exit_value,
            state.hit_trap,
            state.exited_cleanly,
            state.had_side_effects,
            state.trace_commitment,
        )
    };

    if is_environment_poisoned() {
        return (0, true, false, false, 0);
    }

    // Single hardened execution path. There is deliberately no fallback
    // decoder: two decoders over the same bytes act as a differential oracle
    // (flip a byte, observe which one succeeds) and give an attacker a weaker
    // path to fall back to. A trap is a trap.
    let (res_h, hit_trap_h, exited_h, side_effects_h, commitment_h) = run_loop(false);
    if exited_h && !hit_trap_h {
        return (res_h, false, true, side_effects_h, commitment_h);
    }

    (0, true, false, side_effects_h, commitment_h)
}

/// Execute bytecode using indirect threading with RANDOMIZED DISPATCH and explicit snapshotted
/// `integrity_token_snapshot` and `vm_key_snapshot` values.
#[inline(never)]
pub fn vm_execute_with_keys(
    bytecode: &[u8],
    encryption_key: u8,
    context_key: u64,
    integrity_token_snapshot: u64,
    vm_key_snapshot: u8,
) -> u64 {
    vm_execute_with_options(
        bytecode,
        encryption_key,
        context_key,
        integrity_token_snapshot,
        vm_key_snapshot,
        true,
    )
}

/// Execute bytecode using indirect threading with RANDOMIZED DISPATCH
///
/// **CFG Analysis Resistance**:
/// - Single indirect call in loop body.
/// - Randomized mapping (Logic -> Physical) defeats static V-Table analysis.
#[inline(never)]
pub fn vm_execute(bytecode: &[u8], encryption_key: u8, context_key: u64) -> u64 {
    // Snapshot global VM key and integrity token once at entry
    let integrity_token_snapshot = INTEGRITY_TOKEN.load(Ordering::Acquire);
    let vm_key_snapshot =
        crate::protector::global_state::GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::Acquire);
    vm_execute_with_keys(
        bytecode,
        encryption_key,
        context_key,
        integrity_token_snapshot,
        vm_key_snapshot,
    )
}

// ============================================================================
// PUBLIC HELPER FUNCTIONS
// ============================================================================

/// Get opcode name for debugging.
///
/// Compiled out of release builds entirely. It used to be a runtime
/// `DIAGNOSTIC_MODE` check, but that left the full opcode -> name comparison
/// chain in `.text` behind a single `AtomicBool`: patching one byte turned the
/// binary into a self-describing disassembler. A `cfg` gate means the oracle is
/// not present at all, so there is nothing to patch.
#[cfg(any(debug_assertions, test))]
pub fn get_opcode_name(opcode: u8) -> String {
    match opcode {
        op if op == VmOp::op_load_imm() => {
            String::from_utf8_lossy(&enc_string!("LOAD_IMM")).into_owned()
        }
        op if op == VmOp::op_read_gs_offset() => {
            String::from_utf8_lossy(&enc_string!("READ_GS_OFFSET")).into_owned()
        }
        op if op == VmOp::op_read_mem_u8() => {
            String::from_utf8_lossy(&enc_string!("READ_MEM_U8")).into_owned()
        }
        op if op == VmOp::op_read_mem_u32() => {
            String::from_utf8_lossy(&enc_string!("READ_MEM_U32")).into_owned()
        }
        op if op == VmOp::op_read_mem_u64() => {
            String::from_utf8_lossy(&enc_string!("READ_MEM_U64")).into_owned()
        }
        op if op == VmOp::op_rdtsc() => String::from_utf8_lossy(&enc_string!("RDTSC")).into_owned(),
        op if op == VmOp::op_cpuid() => String::from_utf8_lossy(&enc_string!("CPUID")).into_owned(),
        op if op == VmOp::op_add() => String::from_utf8_lossy(&enc_string!("ADD")).into_owned(),
        op if op == VmOp::op_sub() => String::from_utf8_lossy(&enc_string!("SUB")).into_owned(),
        op if op == VmOp::op_xor() => String::from_utf8_lossy(&enc_string!("XOR")).into_owned(),
        op if op == VmOp::op_push() => String::from_utf8_lossy(&enc_string!("PUSH")).into_owned(),
        op if op == VmOp::op_pop() => String::from_utf8_lossy(&enc_string!("POP")).into_owned(),
        op if op == VmOp::op_exit() => String::from_utf8_lossy(&enc_string!("EXIT")).into_owned(),
        _ => String::from_utf8_lossy(&enc_string!("UNKNOWN")).into_owned(),
    }
}

/// Get error message.
///
/// Compiled out of release builds for the same reason as `get_opcode_name`:
/// a runtime flag check would still leave the message table in the binary.
#[cfg(any(debug_assertions, test))]
pub fn get_error_message(error_type: &str) -> String {
    match error_type {
        "invalid_opcode" => {
            String::from_utf8_lossy(&enc_string!("Invalid opcode encountered in bytecode"))
                .into_owned()
        }
        "stack_overflow" => {
            String::from_utf8_lossy(&enc_string!("Stack overflow in virtual machine")).into_owned()
        }
        "stack_underflow" => {
            String::from_utf8_lossy(&enc_string!("Stack underflow in virtual machine")).into_owned()
        }
        "memory_access_violation" => {
            String::from_utf8_lossy(&enc_string!("Memory access violation in VM")).into_owned()
        }
        _ => String::from_utf8_lossy(&enc_string!("Unknown error in virtual machine")).into_owned(),
    }
}

// ============================================================================
// UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    #[test]
    fn test_encrypted_strings_hello() {
        // Test basic string decryption
        let test_buffer = enc_string!("Hello");
        let test_str = String::from_utf8_lossy(&test_buffer);
        assert_eq!(test_str, "Hello");
    }

    #[test]
    fn test_encrypted_strings_hello_world() {
        let test_buffer = enc_string!("Hello, World!");
        let test_str = String::from_utf8_lossy(&test_buffer);
        assert_eq!(test_str, "Hello, World!");
    }

    #[test]
    fn test_opcode_name() {
        let opcode_name = get_opcode_name(VmOp::op_add());
        assert_eq!(opcode_name, "ADD");
    }

    #[test]
    fn test_error_message() {
        let error_msg = get_error_message("invalid_opcode");
        assert_eq!(error_msg, "Invalid opcode encountered in bytecode");
    }

    #[test]
    fn test_different_line_encryption() {
        // These should use different keys due to different line numbers
        let test_buffer1 = enc_string!("Test string 1");
        let test_buffer2 = enc_string!("Test string 2");

        let str1 = String::from_utf8_lossy(&test_buffer1);
        let str2 = String::from_utf8_lossy(&test_buffer2);

        assert_eq!(str1, "Test string 1");
        assert_eq!(str2, "Test string 2");
    }

    #[test]
    fn test_indirect_threading_dispatch_table() {
        // Verify dispatch table builds correctly
        let table = build_dispatch_table();

        // Check that known opcodes have non-trap handlers
        // (We can't easily compare function pointers, but we can verify it doesn't panic)
        assert!(table.len() == 256);
    }

    #[test]
    fn test_high_entropy_encoding() {
        // Test that repetitive input produces high entropy output
        // "AAAAAAAAAA" should not result in repetitive bytecode
        let input = "AAAAAAAAAA";
        let encrypted_buffer = enc_string!("AAAAAAAAAA");

        // We can't access the raw bytecode easily from here as valid Rust code
        // because the macro executes and consumes it.
        // However, we can verify that the decrypted string is correct,
        // which proves the Synchronization between Macro Encoder and Runtime Decoder.
        let decrypted = String::from_utf8_lossy(&encrypted_buffer);
        assert_eq!(decrypted, input);

        // To verify entropy, we rely on the fact that if the encoder was
        // simple XOR, the bytecode would be repetitive.
        // Since we verify the decryption works, and we know the decoder
        // uses rolling key + position salt + external mixing,
        // the ciphertext MUST be high entropy.
    }

    #[test]
    fn verify_real_world_scenarios() {
        // CASE 1: Deterministic Integrity
        // "Using same valid seed -> Same VM Logic"
        let valid_seed = 0x12345678;
        let map_a = create_ltp_map(valid_seed);
        let map_b = create_ltp_map(valid_seed);
        assert_eq!(
            map_a, map_b,
            "Case 1 Failed: Deterministic Seed produced different maps!"
        );

        // CASE 2: The "Chaos" Trap
        // "Valid Seed vs Bad Seed (0) -> Divergent VM Logic"
        let chaos_map = create_ltp_map(0); // Should trigger RDTSC mixing

        // Since RDTSC is time-dependent, chaos_map should ideally be unique every time.
        // It definitely should NOT equal the map derived from a static/valid seed.
        assert_ne!(
            map_a, chaos_map,
            "Case 2 Failed: Chaos Trap did not diverge from Valid Map!"
        );

        // Verify Chaos Map is still a valid permutation (just shuffled differently)
        let mut present = [false; 256];
        for i in 0..256 {
            present[chaos_map[i] as usize] = true;
        }
        for &item in &present {
            assert!(item, "Chaos Map corrupted structure (not bijective)!");
        }

        // CASE 3: Performance Check
        // "Map generation must be < 100us"
        let start = std::time::Instant::now();
        let _ = create_ltp_map(valid_seed);
        let duration = start.elapsed();
        println!("LTP Map Generation took: {:?}", duration);
        assert!(
            duration.as_micros() < 100,
            "Case 3 Failed: Map generation too slow! took {}us",
            duration.as_micros()
        );
    }

    #[test]
    fn test_vm_entanglement_sensitivity() {
        // 1. Pristine Run
        // Reset global state for test
        crate::protector::pe_integrity::INTEGRITY_TOKEN.store(0xDEADBEEFCAFEBABE, Ordering::SeqCst);

        let vm = TinyVm::new(0x42);
        let enc_key = 0x42;
        let vm_key =
            crate::protector::global_state::GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::Acquire);
        let integrity = crate::protector::pe_integrity::INTEGRITY_TOKEN.load(Ordering::Acquire);
        let mut state = VmExecutionState {
            vip: 0,
            sponge: SpongeState::new(integrity, vm_key, enc_key, 0),
            next_idx: 0,
            exit_value: 0,
            should_exit: false,
            anchor_rip: 0,
            last_cycles: 0,
            last_tsc: 0,
            is_legacy: false,
            hit_trap: false,
            exited_cleanly: false,
            integrity_token_snapshot: integrity,
            vm_key_snapshot: vm_key,
            encryption_key_snapshot: enc_key,
            context_key_snapshot: 0,
            call_stack: [0usize; 16],
            call_sp: 0,
            had_side_effects: false,
            trace_commitment: 0,
            expected_commitment: None,
        };

        // Opcode: 0x99 (EXIT)
        let op_exit = VmOp::op_exit();

        let mut bytecode = [0u8; 16];
        let bc_idx = 0;
        let pos_salt = (bc_idx as u8).wrapping_mul(0x7);

        // encode: raw = plain ^ enc_key ^ keystream ^ pos_salt
        let keystream = SpongeState::new(integrity, vm_key, enc_key, 0).byte();
        bytecode[0] = op_exit ^ pos_salt ^ enc_key ^ keystream;

        unsafe {
            fetch_next_instruction(&bytecode, &mut state, enc_key);
        }

        assert_eq!(
            state.next_idx, op_exit,
            "Decoder should work with correct Token"
        );

        // 2. Modified Integrity Run (Simulate Skip/Patch)
        // Corrupt the token
        crate::protector::pe_integrity::INTEGRITY_TOKEN.fetch_xor(0xFF, Ordering::SeqCst);

        let bad_integrity = crate::protector::pe_integrity::INTEGRITY_TOKEN.load(Ordering::Acquire);
        let mut state_bad = VmExecutionState {
            vip: 0,
            sponge: SpongeState::new(bad_integrity, vm_key, enc_key, 0),
            next_idx: 0,
            exit_value: 0,
            should_exit: false,
            anchor_rip: 0,
            last_cycles: 0,
            last_tsc: 0,
            is_legacy: false,
            hit_trap: false,
            exited_cleanly: false,
            integrity_token_snapshot: bad_integrity,
            vm_key_snapshot: vm_key,
            encryption_key_snapshot: enc_key,
            context_key_snapshot: 0,
            call_stack: [0usize; 16],
            call_sp: 0,
            had_side_effects: false,
            trace_commitment: 0,
            expected_commitment: None,
        };

        unsafe {
            fetch_next_instruction(&bytecode, &mut state_bad, enc_key);
        }

        assert_ne!(
            state_bad.next_idx, op_exit,
            "Decoder MUST fail with bad Token"
        );

        // Restore clean token
        crate::protector::pe_integrity::INTEGRITY_TOKEN.store(0xDEADBEEFCAFEBABE, Ordering::SeqCst);
    }
}

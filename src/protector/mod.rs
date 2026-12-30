#![allow(non_camel_case_types, dead_code, unused_imports, unused_variables)]

//! # Anti-Debug Protection Library
//!
//! A modular anti-debugging solution that can be integrated into any Rust project.
//! Provides VM-based detection with silent corruption mechanisms.

use std::cell::RefCell;
use std::sync::atomic::Ordering;

// Runtime Seed Reconstruction Modules
#[cfg(target_os = "windows")]
mod hardware_entropy;
#[cfg(target_os = "windows")]
pub mod pe_integrity;

pub mod environment;
pub mod seed_orchestrator;
pub mod verification;

/// Authenticode signer verification: the one anchor not on the attacker's disk.
#[cfg(target_os = "windows")]
pub mod authenticode;

/// Build-time source digest: "built from what", paired with "built by whom".
pub mod build_identity;

// Re-export seed reconstruction functions for all platforms
pub use crate::protector::seed_orchestrator::{get_dynamic_seed, get_dynamic_seed_u8};
pub use environment::{
    assess_environment, is_ci_environment, EnvironmentAssessment, EnvironmentPolicy,
};
pub use verification::{
    seal_with_secret, SealedPayload, SecretCommitment, StaticSealedPayload, VerificationError,
    VerifiedCapability,
};

/// Everything [`Protector::report`] can say about the current process, in one
/// value. Read-only telemetry; never a capability.
#[derive(Clone, Copy, Debug)]
pub struct ProtectionReport {
    pub policy: EnvironmentPolicy,
    pub environment: EnvironmentAssessment,
    pub detection: DetectionDetails,
    /// Signer thumbprint the protector requires, if any.
    #[cfg(target_os = "windows")]
    pub signer_required: Option<authenticode::Thumbprint>,
    /// Whether the running image passed the policy above.
    #[cfg(target_os = "windows")]
    pub signer_trusted: bool,
}

#[cfg(not(target_os = "windows"))]
impl ProtectionReport {
    /// On non-Windows the only meaningful fields are policy and environment.
    pub fn is_clean(&self) -> bool {
        !self.environment.any_anomaly()
    }
}

#[cfg(target_os = "windows")]
impl ProtectionReport {
    /// Whether every check this protector knows about is quiet.
    pub fn is_clean(&self) -> bool {
        !self.environment.any_anomaly() && self.detection.score == 0 && self.signer_trusted
    }
}

pub mod watchdog;

#[cfg(not(target_os = "windows"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectionLevel {
    Unwitnessed,
}

#[cfg(not(target_os = "windows"))]
pub type GuardedKey = Result<[u8; 32], [u8; 32]>;
#[cfg(not(target_os = "windows"))]
pub const DEGRADED_SEED: [u8; 32] = [0xA5; 32];

/// Guardian watchdog surface: out-of-process liveness witness.
#[cfg(target_os = "windows")]
pub use watchdog::{
    guardian_entry, guardian_requested, run_guardian_if_requested, spawn_guardian, GuardianLink,
    GuardianSession, GuardianStatus, LeaseError, LeaseFrame, LeaseValidator, ProtectionLevel,
};

/// Key-binding surface: the guardian lease is folded into every working key.
#[cfg(target_os = "windows")]
pub use watchdog::{derive_working_key, guarded_key, GuardedKey, SessionIdentity, DEGRADED_SEED};

/// Legitimate-debugger registry used by Guarded mode.
#[cfg(target_os = "windows")]
pub use watchdog::legit_guardian;

/// Low-level anti-debug sensors.
///
/// Internal by design. Raw sensor primitives (`erase_pe_header`,
/// `latch_encryption_key_poison`, `reset_global_detection_vector`, ...) mutate
/// protection state; exposing them invites callers to break the protection by
/// accident. Reach them through [`Protector`] instead.
#[cfg(target_os = "windows")]
pub mod anti_debug;
#[cfg(target_os = "windows")]
pub mod anti_dump;
#[cfg(target_os = "windows")]
pub mod decoy_system;
#[cfg(target_os = "windows")]
pub mod enhanced_veh;
#[cfg(target_os = "windows")]
pub mod global_state;
#[cfg(target_os = "windows")]
pub mod tiny_vm;

// No glob re-exports. `pub use anti_debug::*; pub use tiny_vm::*;` used to make
// every internal helper reachable from the crate root, so a caller could tear
// down the protection without ever touching `Protector`. The curated facade is
// below, and `prelude` is the intended entry point.

/// Curated VM surface: the execution entry points and the opcode constructors
/// needed to build a program.
#[cfg(target_os = "windows")]
pub use tiny_vm::{
    encode_bytecode, encode_bytecode_array, encode_bytecode_array_with_keys,
    encode_bytecode_with_keys, vm_execute, vm_execute_committed, vm_execute_with_keys,
    vm_execute_with_options, VmOp, ANTI_TRACE_CYCLE_THRESHOLD,
};

/// Curated global-state surface: read-only observability.
#[cfg(target_os = "windows")]
pub use global_state::{get_detection_details, DetectionDetails};

/// Curated anti-debug surface: only the detectors, never the state mutators.
#[cfg(target_os = "windows")]
pub use anti_debug::{
    check_drivers, checkpoint_exception_handling, checkpoint_hypervisor_detection,
    checkpoint_integrity_self_hash, checkpoint_memory_integrity, checkpoint_timing_anomaly,
    is_safe_development_environment,
};

/// The recommended import set for applications.
///
/// ```ignore
/// use fdebug::protector::prelude::*;
/// ```
pub mod prelude {
    pub use super::{
        assess_environment, is_ci_environment, App, EnvironmentAssessment, EnvironmentPolicy,
        ProtectionReport, Protector, SealedPayload, SecretCommitment, SecureVault,
        StaticSealedPayload, VerificationError, VerifiedCapability,
    };
    #[cfg(target_os = "windows")]
    pub use super::{
        encode_bytecode, get_detection_details, get_suspicion_score, guardian_entry, vm_execute,
        vm_execute_committed, DetectionDetails, GuardianSession, ProtectionLevel, VmOp,
    };
}

/// One object for the whole job: start protected, authorize a secret, do the
/// licensed work.
///
/// This exists so an ordinary caller does not have to coordinate
/// `guardian_entry` -> `Protector::new_with_policy` -> `protected_main` ->
/// `working_key` -> `verify_secret` just to answer "is this a legitimate user
/// running an untampered binary under a live watchdog?".
///
/// ```ignore
/// use fdebug::protector::prelude::*;
///
/// fn main() {
///     App::run(EnvironmentPolicy::default(), |app| {
///         let key = read_key();
///         let cap = app.authorize(&key, &COMMITMENT)?;
///         // `cap` is a real capability, and `app.lease_key()` is bound to
///         // the live guardian lease for this whole call.
///         Ok(cap.unseal_static(&BANNER)?)
///     });
/// }
/// ```
///
/// `App::run` calls `guardian_entry()` first, builds the `Protector` with the
/// given policy, and runs the closure inside the guardian session. There is no
/// order to get wrong and no half-initialized state to leak.
pub struct App {
    protector: Protector,
    #[cfg(target_os = "windows")]
    session: GuardianSession,
}

impl App {
    /// Starts the application under the given policy and runs `body` while the
    /// guardian witness is alive.
    ///
    /// `guardian_entry()` is called first, so the guardian re-execution exits
    /// before `body` ever runs. On non-Windows the closure still runs with a
    /// `Protector`, minus the guardian session.
    pub fn run<F, R>(policy: EnvironmentPolicy, body: F) -> R
    where
        F: FnOnce(&mut App) -> R,
    {
        #[cfg(target_os = "windows")]
        guardian_entry();

        let protector = Protector::new_with_policy(get_dynamic_seed(), policy);
        #[cfg(target_os = "windows")]
        let mut app = {
            let session = protector.guard();
            App { protector, session }
        };
        #[cfg(not(target_os = "windows"))]
        let mut app = App { protector };
        body(&mut app)
    }

    /// Authorizes `candidate` against `commitment`, applying the policy passed
    /// to [`Self::run`].
    ///
    /// This is the single credential check: returns a `VerifiedCapability` or a
    /// typed `VerificationError`. Never a boolean.
    pub fn authorize(
        &self,
        candidate: &[u8],
        commitment: &SecretCommitment,
    ) -> Result<VerifiedCapability, VerificationError> {
        self.protector.authorize(candidate, commitment)
    }

    /// The working key bound to the live guardian lease.
    ///
    /// On success this key is a function of the session identity *and* the
    /// current lease frame; on failure it is `Err(garbage)` from
    /// [`DEGRADED_SEED`], never a cached key. On non-Windows it is a
    /// process-local secret.
    #[cfg(target_os = "windows")]
    pub fn lease_key(&mut self) -> GuardedKey {
        self.session.working_key()
    }

    #[cfg(not(target_os = "windows"))]
    pub fn lease_key(&mut self) -> GuardedKey {
        // No guardian on non-Windows; there is no lease to hand out, so the
        // same `Err(garbage)` shape applies. Callers never branch on platform.
        Err(DEGRADED_SEED)
    }

    /// What protection was *actually* achieved. On non-Windows there is no
    /// guardian, so this is always `ProtectionLevel::Unwitnessed`.
    pub fn level(&self) -> ProtectionLevel {
        #[cfg(target_os = "windows")]
        {
            self.session.level()
        }
        #[cfg(not(target_os = "windows"))]
        {
            ProtectionLevel::Unwitnessed
        }
    }

    /// One-shot telemetry bundle: policy, environment, detection state, signer.
    pub fn report(&self) -> ProtectionReport {
        self.protector.report()
    }

    /// Access to the underlying `Protector` for the less common operations
    /// (`seal_authenticated`, `run_coupled`, `require_signer`, ...).
    pub fn protector(&self) -> &Protector {
        &self.protector
    }
}

#[cfg(target_os = "windows")]
#[derive(Clone, Copy, Debug)]
struct StealthBaseline {
    lfanew: usize,
    entry_point: u32,
    size_of_image: u32,
    was_full_wiped: bool,
}

#[cfg(target_os = "windows")]
static STEALTH_BASELINE: std::sync::OnceLock<StealthBaseline> = std::sync::OnceLock::new();

#[cfg(target_os = "windows")]
unsafe fn is_valid_readable_range(addr: usize, len: usize) -> bool {
    use windows::Win32::System::Memory::{
        VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY,
        PAGE_READWRITE, PAGE_WRITECOPY,
    };

    if !(0x10000..=0x7FFF_FFFF_FFFF).contains(&addr) || len == 0 {
        return false;
    }
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    if end > 0x8000_0000_0000 {
        return false;
    }

    let read_mask: u32 = PAGE_READONLY.0
        | PAGE_READWRITE.0
        | PAGE_WRITECOPY.0
        | PAGE_EXECUTE_READ.0
        | PAGE_EXECUTE_READWRITE.0
        | PAGE_EXECUTE_WRITECOPY.0;

    let mut cur = addr;
    while cur < end {
        let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
        let res = VirtualQuery(
            Some(cur as *const std::ffi::c_void),
            &mut mbi,
            std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        );
        if res == 0
            || mbi.State != MEM_COMMIT
            || (mbi.Protect.0 & (PAGE_NOACCESS.0 | PAGE_GUARD.0)) != 0
            || (mbi.Protect.0 & read_mask) == 0
        {
            return false;
        }
        let region_base = mbi.BaseAddress as usize;
        let Some(region_end) = region_base.checked_add(mbi.RegionSize) else {
            return false;
        };
        if region_end <= cur {
            return false;
        }
        cur = region_end;
    }
    true
}

#[cfg(target_os = "windows")]
unsafe fn read_unaligned_u16(ptr: *const u8) -> u16 {
    std::ptr::read_unaligned(ptr as *const u16)
}

#[cfg(target_os = "windows")]
unsafe fn read_unaligned_i32(ptr: *const u8) -> i32 {
    std::ptr::read_unaligned(ptr as *const i32)
}

#[cfg(target_os = "windows")]
unsafe fn read_unaligned_u32(ptr: *const u8) -> u32 {
    std::ptr::read_unaligned(ptr as *const u32)
}

#[cfg(target_os = "windows")]
unsafe fn slice_all_zero_volatile(base: *const u8, len: usize) -> bool {
    for i in 0..len {
        if std::ptr::read_volatile(base.add(i)) != 0 {
            return false;
        }
    }
    true
}

/// Evaluates whether observed PE header fields match a valid stealth state
/// (either post-`erase_critical_headers` obfuscation, full-zero `erase_pe_header`,
/// or valid pre-init headers when `baseline` is `None`).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_stealth_header_state(
    e_magic: u16,
    e_lfanew: i32,
    signature: u32,
    opt_magic: u16,
    entry_point: u32,
    size_of_image: u32,
    dos_all_zero: bool,
    nt_all_zero: bool,
    baseline: Option<(usize, u32, u32, bool)>,
) -> bool {
    if dos_all_zero && nt_all_zero {
        return true;
    }
    if let Some((_, _, _, true)) = baseline {
        return false;
    }
    if e_magic != 0x5A4D || !(64..=0x10_0000).contains(&e_lfanew) {
        return false;
    }
    if signature != 0x0000_4550 || opt_magic != 0x020B {
        return false;
    }
    if let Some((exp_lfanew, exp_ep, exp_sz, false)) = baseline {
        return e_lfanew as usize == exp_lfanew
            && entry_point == exp_ep
            && size_of_image == exp_sz
            && size_of_image <= 0x00FF_FFFF;
    }
    true
}

#[cfg(target_os = "windows")]
unsafe fn capture_stealth_baseline() {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleW(lpModuleName: *const u16) -> *mut u8;
    }
    let base = GetModuleHandleW(std::ptr::null());
    if base.is_null() || !is_valid_readable_range(base as usize, 64) {
        return;
    }
    let dos_all_zero = slice_all_zero_volatile(base, 64);
    if dos_all_zero {
        let _ = STEALTH_BASELINE.set(StealthBaseline {
            lfanew: 0,
            entry_point: 0,
            size_of_image: 0,
            was_full_wiped: true,
        });
        return;
    }
    let e_magic = read_unaligned_u16(base);
    let e_lfanew = read_unaligned_i32(base.add(0x3C));
    if e_magic != 0x5A4D || !(64..=0x10_0000).contains(&e_lfanew) {
        return;
    }
    let Some(nt_addr) = (base as usize).checked_add(e_lfanew as usize) else {
        return;
    };
    if !is_valid_readable_range(nt_addr, 264) {
        return;
    }
    let nt = nt_addr as *const u8;
    let nt_all_zero = slice_all_zero_volatile(nt, 264);
    let signature = read_unaligned_u32(nt);
    let opt_magic = read_unaligned_u16(nt.add(0x18));
    if !nt_all_zero && (signature != 0x0000_4550 || opt_magic != 0x020B) {
        return;
    }
    let entry_point = read_unaligned_u32(nt.add(0x28));
    let size_of_image = read_unaligned_u32(nt.add(0x50));
    let _ = STEALTH_BASELINE.set(StealthBaseline {
        lfanew: e_lfanew as usize,
        entry_point,
        size_of_image,
        was_full_wiped: nt_all_zero,
    });
}

/// Initialize the unified memory stealth protection system
#[cfg(target_os = "windows")]
pub fn init_protector() {
    use std::sync::Once;
    static INIT: Once = Once::new();

    INIT.call_once(|| {
        // 1. Force full calculation of PE integrity hash and cache SHARD_TABLE
        crate::protector::pe_integrity::heartbeat_check(0);

        // 2. Initialize Master VEH FIRST before arming decoy traps
        enhanced_veh::init_master_veh();

        // 3. Initialize Decoy System baseline hashes (FLAW-07)
        crate::protector::decoy_system::init_decoy_system();

        // 4. Initialize Anti-Dump (Deploy Traps and Surgical Header Obfuscation)
        crate::protector::anti_dump::init_anti_dump();

        // 5. Snapshot post-anti-dump obfuscated PE header baseline for verify_stealth_state
        unsafe {
            capture_stealth_baseline();
        }
    });
}

#[cfg(not(target_os = "windows"))]
pub fn init_protector() {}

// ============================================================================
// HIDDEN PE HEADER VERIFICATION MOVED TO PROTECTOR IMPL
// ============================================================================

/// Derives the process-specific clean execution token from immutable `BASE_SEED`
/// via non-cancelling ARX + SplitMix64 mixing. Invariant across `reseed_with_token`
/// and free of any compile-time constant cancellation.
pub fn expected_clean_token_for_process() -> u64 {
    let base_seed = seed_orchestrator::get_base_seed();
    let k = seed_orchestrator::SeedOrchestrator::pure_bijective_kdf(base_seed);
    let folded = seed_orchestrator::SeedOrchestrator::arx_fold_token64(
        (k as u64) | ((base_seed as u64) << 32),
        seed_orchestrator::DOMAIN_INTEGRITY,
    );
    let mut x = ((folded as u64) << 32) | (k as u64);
    x = x.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    if x == 0 {
        0x9E37_79B9_7F4A_7C15
    } else {
        x
    }
}

pub(crate) fn compute_runtime_token_from_state(score: u32, poison: u64) -> u64 {
    let base_seed = seed_orchestrator::get_base_seed();
    let expected_clean_poison = (base_seed as u64) ^ 0xCAFE_BABE_1337_BEEF;
    // The one-way latch has the final say: a rewritten POISON_SEED cannot make
    // this look clean again. See global_state::poison_state_is_clean.
    let is_latch_clean = {
        #[cfg(target_os = "windows")]
        {
            global_state::poison_state_is_clean()
        }
        #[cfg(not(target_os = "windows"))]
        {
            true
        }
    };
    let poison_clean = (poison == 0 || poison == expected_clean_poison) && is_latch_clean;
    let clean_token = expected_clean_token_for_process();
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

/// Process-local stream secret.
///
/// Deliberately **private**: it is the one input to `derive_stream_key` that a
/// consumer of the public API cannot observe. Before this existed, the stream and
/// seal keys were a pure function of public state (`get_base_seed()`,
/// `expected_clean_token_for_process()`, `get_current_token()`, `POISON_SEED`,
/// `SUSPICION_SHARDS`, `GLOBAL_ENCRYPTION_KEY`, `GLOBAL_VIRTUAL_MACHINE_KEY`), so an
/// external attacker could reproduce them exactly and open `encrypt_data` output.
static STREAM_SECRET: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();

/// Returns the process-local secret mixed into every stream/seal key derivation.
pub(crate) fn stream_secret() -> &'static [u8; 32] {
    STREAM_SECRET.get_or_init(|| {
        static INIT_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = INIT_COUNTER.fetch_add(1, Ordering::Relaxed);

        let stack_probe = 0u64;
        let stack_addr = &stack_probe as *const u64 as usize as u64;

        let cpu_ent = {
            #[cfg(target_os = "windows")]
            {
                anti_debug::get_cpu_entropy() as u64
            }
            #[cfg(not(target_os = "windows"))]
            {
                0u64
            }
        };

        let time_ent = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);

        let mut material = [0u8; 32];
        material[..8].copy_from_slice(&stack_addr.to_le_bytes());
        material[8..16].copy_from_slice(&cpu_ent.to_le_bytes());
        material[16..24].copy_from_slice(&time_ent.to_le_bytes());
        material[24..32].copy_from_slice(&seq.to_le_bytes());

        let digest = verification::sha256(&material);
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&digest);
        secret
    })
}

#[inline]
fn protector_stream_nonce() -> [u8; 16] {
    // Deterministic on purpose: `encrypt_data`/`decrypt_data` promise
    // length-preserving obfuscation that can be reversed under identical
    // runtime state, and `docs/integration_guide.md` documents that contract.
    //
    // The consequence is that this is NOT a cipher: two plaintexts encrypted
    // under the same state share a keystream, so `C1 ^ C2 == P1 ^ P2`. Use
    // `seal_authenticated` / `unseal_authenticated` whenever confidentiality or
    // integrity actually matters. The type-level name is `Obfuscated` for this
    // reason - see `Protector::obfuscate`.
    let h = verification::sha256(b"fdebug:protector-stream-nonce:v1");
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&h[..16]);
    nonce
}

#[inline]
fn next_fresh_seal_nonce() -> [u8; 16] {
    static NONCE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let seq = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let cpu_ent = {
        #[cfg(target_os = "windows")]
        {
            anti_debug::get_cpu_entropy() as u64
        }
        #[cfg(not(target_os = "windows"))]
        {
            get_cpu_entropy() as u64
        }
    };
    let time_ent = {
        #[cfg(target_os = "windows")]
        {
            unsafe { anti_dump::read_kuser_time_lock_free(0x7FFE0014) }
        }
        #[cfg(not(target_os = "windows"))]
        {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0)
        }
    };
    let mut material = [0u8; 24];
    material[..8].copy_from_slice(&cpu_ent.to_le_bytes());
    material[8..16].copy_from_slice(&time_ent.to_le_bytes());
    material[16..24].copy_from_slice(&seq.to_le_bytes());
    let digest = verification::sha256(&material);
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&digest[..16]);
    nonce
}

#[cfg(not(target_os = "windows"))]
pub struct Protector {
    _seed: u32,
    policy: EnvironmentPolicy,
}

#[cfg(not(target_os = "windows"))]
impl Protector {
    pub fn new(seed: u32) -> Self {
        Self::new_with_policy(seed, EnvironmentPolicy::default())
    }

    pub fn new_with_policy(seed: u32, policy: EnvironmentPolicy) -> Self {
        init_protector();
        Protector {
            _seed: seed,
            policy,
        }
    }

    pub fn policy(&self) -> EnvironmentPolicy {
        self.policy
    }

    pub fn assess_environment(&self) -> EnvironmentAssessment {
        environment::assess_environment(self.policy)
    }

    /// Same telemetry bundle as the Windows build, without the Windows-only
    /// detection and signer fields.
    pub fn report(&self) -> ProtectionReport {
        ProtectionReport {
            policy: self.policy,
            environment: self.assess_environment(),
            detection: self.get_detection_details(),
        }
    }

    /// Guarded execution: runs `operation` with the runtime transformation
    /// token, after the same security checks as `run_secure`.
    ///
    /// The token is supplied for coupling only; it is not a capability and
    /// callers must not branch on its value.
    pub fn run_guarded<F, T>(&self, operation: F) -> T
    where
        F: FnOnce(u64) -> T,
    {
        self.run_secure(&SecureVault::new(()), |_unit, key| operation(key))
    }

    pub fn get_detection_details(&self) -> DetectionDetails {
        DetectionDetails {
            is_debugged: false,
            score: 0,
            peb_check: false,
            rdtsc_check: false,
            heap_check: false,
            hypervisor_check: false,
            integrity_check: false,
        }
    }

    fn derive_stream_key(&self, transformation_key: u64, domain: &[u8]) -> [u8; 32] {
        // 32 bytes of process-local secret first, then the public runtime state.
        // The secret is the only term an external observer cannot reproduce.
        let mut msg = [0u8; 50];
        msg[..32].copy_from_slice(stream_secret());
        msg[32..40].copy_from_slice(&transformation_key.to_le_bytes());
        msg[40..48].copy_from_slice(&(seed_orchestrator::get_base_seed() as u64).to_le_bytes());
        msg[48] = 0x42;
        msg[49] = 0x42;
        verification::hmac_sha256(&msg, domain)
    }

    /// Length-preserving, deterministic-at-runtime obfuscation.
    ///
    /// This is **not** a cipher and provides **no** integrity: repeated calls
    /// under the same runtime state reuse the same keystream, so two outputs
    /// XOR to the XOR of the two inputs. Use [`Self::seal_authenticated`] for
    /// anything that needs confidentiality or tamper detection.
    ///
    /// The return type is [`Obfuscated`] rather than `Vec<u8>` so a caller
    /// cannot mistake it for ciphertext: the only way back is
    /// [`Self::deobfuscate`].
    #[deprecated(
        note = "use seal_authenticated/unseal_authenticated; this is obfuscation, not encryption"
    )]
    pub fn encrypt_data(&self, plaintext: &[u8]) -> Obfuscated {
        self.obfuscate(plaintext)
    }

    /// Length-preserving, deterministic-at-runtime obfuscation.
    ///
    /// Same caveats as the deprecated `encrypt_data`: no confidentiality
    /// across calls, no integrity. Prefer [`Self::seal_authenticated`].
    pub fn obfuscate(&self, plaintext: &[u8]) -> Obfuscated {
        self.run_secure(&SecureVault::new(plaintext), |data, key| {
            let stream_key = self.derive_stream_key(key, b"fdebug:protector-stream-key:v1");
            let nonce = protector_stream_nonce();
            Obfuscated(verification::sha256_ctr_xor(&stream_key, &nonce, data))
        })
    }

    /// Reverses [`Self::obfuscate`]. Untrusted input: the result is not
    /// authenticated and is silently wrong if the bytes were modified.
    pub fn deobfuscate(&self, obfuscated: &Obfuscated) -> Vec<u8> {
        self.run_secure(&SecureVault::new(obfuscated), |data, key| {
            let stream_key = self.derive_stream_key(key, b"fdebug:protector-stream-key:v1");
            let nonce = protector_stream_nonce();
            verification::sha256_ctr_xor(&stream_key, &nonce, &data.0)
        })
    }

    #[deprecated(note = "use deobfuscate; this is obfuscation, not decryption")]
    pub fn decrypt_data(&self, ciphertext: &Obfuscated) -> Vec<u8> {
        self.deobfuscate(ciphertext)
    }

    /// Short name for [`Self::seal_authenticated`]: fresh nonce + HMAC-SHA256 tag.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> SealedPayload {
        self.seal_authenticated(aad, plaintext)
    }

    /// Short name for [`Self::unseal_authenticated`].
    pub fn unseal(&self, sealed: &SealedPayload) -> Result<Vec<u8>, VerificationError> {
        self.unseal_authenticated(sealed)
    }

    pub fn seal_authenticated(&self, aad: &[u8], plaintext: &[u8]) -> SealedPayload {
        self.run_secure(&SecureVault::new(plaintext), |data, key| {
            let seal_key = self.derive_stream_key(key, b"fdebug:protector-auth-seal:v1");
            let nonce = next_fresh_seal_nonce();
            let ciphertext = verification::sha256_ctr_xor(&seal_key, &nonce, data);
            let tag = verification::compute_aead_tag(&seal_key, &nonce, aad, &ciphertext);
            SealedPayload {
                nonce,
                aad: aad.to_vec(),
                ciphertext,
                tag,
            }
        })
    }

    pub fn unseal_authenticated(
        &self,
        sealed: &SealedPayload,
    ) -> Result<Vec<u8>, VerificationError> {
        self.run_secure(&SecureVault::new(sealed), |payload, key| {
            let seal_key = self.derive_stream_key(key, b"fdebug:protector-auth-seal:v1");
            let expected_tag = verification::compute_aead_tag(
                &seal_key,
                &payload.nonce,
                &payload.aad,
                &payload.ciphertext,
            );
            if !verification::constant_time_eq_32(&expected_tag, &payload.tag) {
                return Err(VerificationError::InvalidCredential);
            }
            Ok(verification::sha256_ctr_xor(
                &seal_key,
                &payload.nonce,
                &payload.ciphertext,
            ))
        })
    }

    #[deprecated(note = "use authorize; it applies the policy this Protector was built with")]
    pub fn verify_secret(
        &self,
        candidate: &[u8],
        commitment: &SecretCommitment,
    ) -> Result<VerifiedCapability, VerificationError> {
        verification::verify_commitment_coupled(
            candidate,
            commitment,
            self.policy.enable_timing_checks,
        )
    }

    #[deprecated(note = "use authorize; it applies the policy this Protector was built with")]
    pub fn verify_secret_with_env_gate(
        &self,
        candidate: &[u8],
        commitment: &SecretCommitment,
    ) -> Result<VerifiedCapability, VerificationError> {
        self.authorize(candidate, commitment)
    }

    pub fn authorize(
        &self,
        candidate: &[u8],
        commitment: &SecretCommitment,
    ) -> Result<VerifiedCapability, VerificationError> {
        if self.policy.block_on_anomaly && self.assess_environment().any_anomaly() {
            return Err(VerificationError::EnvironmentBlocked);
        }
        #[allow(deprecated)]
        self.verify_secret(candidate, commitment)
    }
}

#[cfg(not(target_os = "windows"))]
impl<T> ShieldedExecution<T> for Protector {
    fn run_secure<F, R>(&self, vault: &SecureVault<T>, f: F) -> R
    where
        F: FnOnce(&T, u64) -> R,
    {
        std::hint::black_box(f(&vault.inner, expected_clean_token_for_process()))
    }
}

#[cfg(not(target_os = "windows"))]
impl<T> CoupledLogic<T> for Protector
where
    T: Corruptible,
{
    fn run_coupled<F>(&self, operation: F) -> T
    where
        F: FnOnce(u64) -> T,
    {
        let default_token = expected_clean_token_for_process();
        let result = operation(default_token);
        result.corrupt_if_needed(default_token)
    }
}

#[cfg(target_os = "windows")]
pub struct Protector {
    _seed: u32,
    policy: EnvironmentPolicy,
    /// Optional required Authenticode signer. `None` keeps the developer's
    /// current behaviour; `Some` makes verification fail on a signer mismatch.
    signer: Option<authenticode::Thumbprint>,
}

#[cfg(target_os = "windows")]
impl Protector {
    pub fn new(seed: u32) -> Self {
        Self::new_with_policy(seed, EnvironmentPolicy::default())
    }

    pub fn new_with_policy(seed: u32, policy: EnvironmentPolicy) -> Self {
        // Ensure core protection is initialized (VEH, Traps, etc.)
        init_protector();

        use std::sync::Once;
        static INSTANCE_INIT: Once = Once::new();

        // Instance-specific initialization
        INSTANCE_INIT.call_once(|| {
            // Initialize Anti-Debug Globals which might need seed/warming
            anti_debug::init_global_detection_vector(seed);
            anti_debug::initialize_veh_protection();
        });

        Protector {
            _seed: seed,
            policy,
            signer: None,
        }
    }

    /// Requires the running image to be Authenticode-signed by `thumbprint`.
    ///
    /// This is the anchor that survives a pre-launch file patch: the private
    /// key is not in the binary, so a patched rebuild cannot impersonate the
    /// original signer. Opt-in on purpose -- see
    /// [`authenticode::SignaturePolicy`].
    pub fn require_signer(mut self, thumbprint: authenticode::Thumbprint) -> Self {
        self.signer = Some(thumbprint);
        self
    }

    /// The configured signer thumbprint, if any.
    pub fn required_signer(&self) -> Option<authenticode::Thumbprint> {
        self.signer
    }

    /// Inspects the running image's signature under the configured policy.
    pub fn signature_verdict(&self) -> authenticode::SignatureVerdict {
        let policy = self
            .signer
            .map(authenticode::SignaturePolicy::require_signer);
        authenticode::inspect_current_image(policy.as_ref())
    }

    pub fn policy(&self) -> EnvironmentPolicy {
        self.policy
    }

    /// Starts a guardian watchdog for this process.
    ///
    /// Defaults to **Guarded** mode: the guardian owns this process's debug
    /// port, so no other debugger can attach, and the kernel terminates this
    /// process if the guardian dies. Falls back to MonitorOnly when the
    /// platform refuses the attach.
    ///
    /// Returns `None` when a watchdog would be inappropriate or impossible:
    /// in CI, in a known-safe development environment, or when the platform
    /// refuses to spawn it. `None` means "no witness", never "compromised" --
    /// callers must not treat it as a detection.
    #[deprecated(note = "use App::run; it attaches and manages the guardian for you")]
    pub fn attach_guardian(&self) -> Option<GuardianLink> {
        if watchdog::guardian_requested()
            || is_ci_environment()
            || is_safe_development_environment()
        {
            return None;
        }
        match self.signer {
            Some(tp) => GuardianLink::spawn_guarded_with_signer(tp)
                .or_else(|| GuardianLink::spawn_with_signer(tp)),
            None => GuardianLink::spawn_guarded().or_else(GuardianLink::spawn),
        }
    }

    /// Starts a guardian and returns the session that owns it.
    ///
    /// This is the underlying primitive. For a whole application, prefer
    /// [`App::run`], which also calls `guardian_entry()` and owns the session
    /// for the duration of your code.
    pub fn guard(&self) -> GuardianSession {
        GuardianSession::attach_with_signer(self.signer)
    }

    /// Runs `body` under the strongest protection available, with the leased
    /// working key handed to it.
    ///
    /// Prefer [`App::run`]: one call instead of coordinating `guardian_entry`,
    /// `Protector::new`, and `protected_main`.
    #[deprecated(note = "use App::run")]
    pub fn protected_main<F, R>(&self, body: F) -> R
    where
        F: FnOnce(&mut GuardianSession) -> R,
    {
        let mut session = self.guard();
        body(&mut session)
    }

    pub fn assess_environment(&self) -> EnvironmentAssessment {
        environment::assess_environment(self.policy)
    }

    // `expected_clean_token` / `is_clean_token` were removed: exposing both made
    // `is_clean_token(expected_clean_token())` a tautology, which turned the
    // whole capability model into a no-op. Verification now yields a linear
    // `VerifiedCapability` via `verify_secret` instead.

    // github.com/anhdeface
    // Silent Heartbeat: Triggers suspicion if regular execution flow is interrupted
    fn heartbeat(&self) {
        use std::sync::atomic::Ordering;
        static CALL_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

        let count = CALL_COUNT.fetch_add(1, Ordering::SeqCst);
        if count.is_multiple_of(10) {
            if self.policy.enable_timing_checks {
                // Opt-in timing check during heartbeats
                anti_debug::checkpoint_timing_anomaly();
            }

            // Monitor decoy functions for patching
            decoy_system::watchdog_check_decoys();

            // Refresh watchdog timestamp to prevent heartbeat starvation (FLAW-05)
            pe_integrity::heartbeat_check(count as u32);

            if self.policy.enable_timing_checks {
                // Opt-in direct syscall liveness check
                unsafe {
                    anti_dump::check_system_liveness_via_kuser();
                }
            }
        }
    }

    fn derive_stream_key(&self, transformation_key: u64, domain: &[u8]) -> [u8; 32] {
        // 32 bytes of process-local secret first, then the public runtime state.
        // The secret is the only term an external observer cannot reproduce.
        let mut msg = [0u8; 50];
        msg[..32].copy_from_slice(stream_secret());
        msg[32..40].copy_from_slice(&transformation_key.to_le_bytes());
        msg[40..48].copy_from_slice(&(seed_orchestrator::get_base_seed() as u64).to_le_bytes());
        msg[48] = anti_debug::compute_encryption_key();
        msg[49] = anti_debug::compute_vm_key();
        verification::hmac_sha256(&msg, domain)
    }

    /// Length-preserving, deterministic-at-runtime obfuscation.
    ///
    /// This is **not** a cipher and provides **no** integrity: repeated calls
    /// under the same runtime state reuse the same keystream, so two outputs
    /// XOR to the XOR of the two inputs. Use [`Self::seal_authenticated`] for
    /// anything that needs confidentiality or tamper detection.
    #[deprecated(
        note = "use seal_authenticated/unseal_authenticated; this is obfuscation, not encryption"
    )]
    pub fn encrypt_data(&self, plaintext: &[u8]) -> Obfuscated {
        self.obfuscate(plaintext)
    }

    /// Length-preserving, deterministic-at-runtime obfuscation.
    ///
    /// Same caveats as the deprecated `encrypt_data`: no confidentiality
    /// across calls, no integrity. Prefer [`Self::seal_authenticated`].
    pub fn obfuscate(&self, plaintext: &[u8]) -> Obfuscated {
        self.run_secure(&SecureVault::new(plaintext), |data, key| {
            let stream_key = self.derive_stream_key(key, b"fdebug:protector-stream-key:v1");
            let nonce = protector_stream_nonce();
            Obfuscated(verification::sha256_ctr_xor(&stream_key, &nonce, data))
        })
    }

    /// Reverses [`Self::obfuscate`]. Untrusted input: the result is not
    /// authenticated and is silently wrong if the bytes were modified.
    pub fn deobfuscate(&self, obfuscated: &Obfuscated) -> Vec<u8> {
        self.run_secure(&SecureVault::new(obfuscated), |data, key| {
            let stream_key = self.derive_stream_key(key, b"fdebug:protector-stream-key:v1");
            let nonce = protector_stream_nonce();
            verification::sha256_ctr_xor(&stream_key, &nonce, &data.0)
        })
    }

    #[deprecated(note = "use deobfuscate; this is obfuscation, not decryption")]
    pub fn decrypt_data(&self, ciphertext: &Obfuscated) -> Vec<u8> {
        self.deobfuscate(ciphertext)
    }

    /// Short name for [`Self::seal_authenticated`]: fresh nonce + HMAC-SHA256 tag.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> SealedPayload {
        self.seal_authenticated(aad, plaintext)
    }

    /// Short name for [`Self::unseal_authenticated`].
    pub fn unseal(&self, sealed: &SealedPayload) -> Result<Vec<u8>, VerificationError> {
        self.unseal_authenticated(sealed)
    }

    pub fn seal_authenticated(&self, aad: &[u8], plaintext: &[u8]) -> SealedPayload {
        self.run_secure(&SecureVault::new(plaintext), |data, key| {
            let seal_key = self.derive_stream_key(key, b"fdebug:protector-auth-seal:v1");
            let nonce = next_fresh_seal_nonce();
            let ciphertext = verification::sha256_ctr_xor(&seal_key, &nonce, data);
            let tag = verification::compute_aead_tag(&seal_key, &nonce, aad, &ciphertext);
            SealedPayload {
                nonce,
                aad: aad.to_vec(),
                ciphertext,
                tag,
            }
        })
    }

    pub fn unseal_authenticated(
        &self,
        sealed: &SealedPayload,
    ) -> Result<Vec<u8>, VerificationError> {
        self.run_secure(&SecureVault::new(sealed), |payload, key| {
            let seal_key = self.derive_stream_key(key, b"fdebug:protector-auth-seal:v1");
            let expected_tag = verification::compute_aead_tag(
                &seal_key,
                &payload.nonce,
                &payload.aad,
                &payload.ciphertext,
            );
            if !verification::constant_time_eq_32(&expected_tag, &payload.tag) {
                if tiny_vm::is_environment_poisoned() || global_state::get_suspicion_score() > 0 {
                    return Err(VerificationError::RuntimeStatePoisoned);
                }
                return Err(VerificationError::InvalidCredential);
            }
            Ok(verification::sha256_ctr_xor(
                &seal_key,
                &payload.nonce,
                &payload.ciphertext,
            ))
        })
    }

    /// Non-invertible secret verification coupled to TinyVM, PE `.text` shard integrity,
    /// and runtime clean-state checks. Never triggers VM/CI/hypervisor blocking.
    pub fn verify_secret(
        &self,
        candidate: &[u8],
        commitment: &SecretCommitment,
    ) -> Result<VerifiedCapability, VerificationError> {
        // Signer anchor first: it is the only check that survives a
        // pre-launch file patch, so there is no point running the rest when
        // the image is not the one the developer signed.
        if !self.signature_verdict().is_trusted(
            self.signer
                .map(authenticode::SignaturePolicy::require_signer)
                .as_ref(),
        ) {
            return Err(VerificationError::IntegrityTampered);
        }
        verification::verify_commitment_coupled(
            candidate,
            commitment,
            self.policy.enable_timing_checks,
        )
    }

    /// Opt-in environment-gated secret verification. Evaluates `EnvironmentBlocked`
    /// deterministically before credential verification when `policy.block_on_anomaly` is `true`.
    #[deprecated(note = "use authorize; it applies the policy this Protector was built with")]
    pub fn verify_secret_with_env_gate(
        &self,
        candidate: &[u8],
        commitment: &SecretCommitment,
    ) -> Result<VerifiedCapability, VerificationError> {
        self.authorize(candidate, commitment)
    }

    /// Verifies a candidate secret, applying this protector's policy.
    ///
    /// This is the single verification entry point: it is
    /// [`Self::verify_secret`] plus the environment gate *when the policy asks
    /// for it* (`EnvironmentPolicy::block_on_anomaly`). Callers no longer have
    /// to pick between two functions and hope they picked the right one -- the
    /// choice they already made when constructing the `Protector` decides.
    ///
    /// ```ignore
    /// let protector = Protector::new_with_policy(get_dynamic_seed(), policy);
    /// match protector.authorize(&key, &COMMITMENT) {
    ///     Ok(capability) => { /* licensed */ }
    ///     Err(e) => { /* typed reason */ }
    /// }
    /// ```
    pub fn authorize(
        &self,
        candidate: &[u8],
        commitment: &SecretCommitment,
    ) -> Result<VerifiedCapability, VerificationError> {
        if self.policy.block_on_anomaly && self.assess_environment().any_anomaly() {
            return Err(VerificationError::EnvironmentBlocked);
        }
        self.verify_secret(candidate, commitment)
    }

    /// Everything this protector can currently say about the process, in one
    /// value.
    ///
    /// Replaces reading `policy()`, `assess_environment()`,
    /// `get_detection_details()`, `required_signer()` and `signature_verdict()`
    /// separately -- five calls whose results only make sense together.
    #[cfg(target_os = "windows")]
    pub fn report(&self) -> ProtectionReport {
        let signer_required = self.signer;
        ProtectionReport {
            policy: self.policy,
            environment: self.assess_environment(),
            detection: self.get_detection_details(),
            signer_required,
            signer_trusted: self.signature_verdict().is_trusted(
                signer_required
                    .map(authenticode::SignaturePolicy::require_signer)
                    .as_ref(),
            ),
        }
    }

    pub fn get_detection_details(&self) -> global_state::DetectionDetails {
        global_state::get_detection_details()
    }

    // Verify stealth state (Anti-Dump Success Check)
    // Returns true if secure, false if compromised
    #[inline(always)]
    fn verify_stealth_state(&self) -> bool {
        #[cfg(target_os = "windows")]
        unsafe {
            #[link(name = "kernel32")]
            extern "system" {
                fn GetModuleHandleW(lpModuleName: *const u16) -> *mut u8;
            }

            let base = GetModuleHandleW(std::ptr::null());
            if base.is_null() || !is_valid_readable_range(base as usize, 64) {
                return false;
            }

            let baseline = STEALTH_BASELINE
                .get()
                .map(|b| (b.lfanew, b.entry_point, b.size_of_image, b.was_full_wiped));

            let dos_all_zero = slice_all_zero_volatile(base, 64);
            if dos_all_zero {
                let nt_all_zero = if let Some((exp_lfanew, _, _, _)) = baseline {
                    if let Some(nt_addr) = (base as usize).checked_add(exp_lfanew) {
                        is_valid_readable_range(nt_addr, 264)
                            && slice_all_zero_volatile(nt_addr as *const u8, 264)
                    } else {
                        false
                    }
                } else {
                    false
                };
                return std::hint::black_box(evaluate_stealth_header_state(
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    true,
                    nt_all_zero,
                    baseline,
                ));
            }

            let e_magic = read_unaligned_u16(base);
            let e_lfanew = read_unaligned_i32(base.add(0x3C));
            if e_magic != 0x5A4D || !(64..=0x10_0000).contains(&e_lfanew) {
                return std::hint::black_box(evaluate_stealth_header_state(
                    e_magic, e_lfanew, 0, 0, 0, 0, false, false, baseline,
                ));
            }

            let Some(nt_addr) = (base as usize).checked_add(e_lfanew as usize) else {
                return false;
            };
            if !is_valid_readable_range(nt_addr, 264) {
                return false;
            }
            let nt = nt_addr as *const u8;
            let nt_all_zero = slice_all_zero_volatile(nt, 264);
            let signature = read_unaligned_u32(nt);
            let opt_magic = read_unaligned_u16(nt.add(0x18));
            let entry_point = read_unaligned_u32(nt.add(0x28));
            let size_of_image = read_unaligned_u32(nt.add(0x50));

            std::hint::black_box(evaluate_stealth_header_state(
                e_magic,
                e_lfanew,
                signature,
                opt_magic,
                entry_point,
                size_of_image,
                false,
                nt_all_zero,
                baseline,
            ))
        }
        #[cfg(not(target_os = "windows"))]
        true
    }
}

/// A container that requires a transformation key to access its data.
pub struct SecureVault<T> {
    inner: T,
}

/// Output of [`Protector::obfuscate`].
///
/// Deliberately a newtype instead of `Vec<u8>`: this is length-preserving
/// stream obfuscation with a reused keystream and no authentication tag, so it
/// must never be treated as ciphertext. The only way back is
/// [`Protector::deobfuscate`]; there is no `Deref` to `[u8]` on purpose.
#[derive(Clone, PartialEq, Eq)]
pub struct Obfuscated(Vec<u8>);

impl Obfuscated {
    /// Length of the obfuscated buffer (equal to the plaintext length).
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the obfuscated buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Raw obfuscated bytes.
    ///
    /// Exposed for interop (storage, transport, analysis) with the explicit
    /// warning that these bytes carry no integrity: there is no way to tell a
    /// valid buffer from a corrupted one, and no `Deref` is provided so this
    /// call is always a deliberate choice.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl core::fmt::Debug for Obfuscated {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Never print the bytes: they are a keystream XOR of the plaintext.
        write!(f, "Obfuscated({} bytes)", self.0.len())
    }
}

impl<T> SecureVault<T> {
    pub fn new(value: T) -> Self {
        SecureVault { inner: value }
    }

    /// Access the value by proving security state through the Protector.
    pub fn unlock<F, R>(&self, protector: &Protector, f: F) -> R
    where
        F: FnOnce(&T, u64) -> R,
    {
        protector.run_secure(self, f)
    }
}

/// Core trait for mandatory security integration.
pub trait ShieldedExecution<T> {
    /// Executes a closure with access to the vaulted data and a dynamic TRANSFORMATION_KEY.
    fn run_secure<F, R>(&self, vault: &SecureVault<T>, f: F) -> R
    where
        F: FnOnce(&T, u64) -> R;
}

#[cfg(target_os = "windows")]
impl<T> ShieldedExecution<T> for Protector {
    fn run_secure<F, R>(&self, vault: &SecureVault<T>, f: F) -> R
    where
        F: FnOnce(&T, u64) -> R,
    {
        // 1. Mandatory Heartbeat pulse
        self.heartbeat();

        // 2. Hidden Anti-Dump Verification (The "Cannot Bypass" Check)
        // If Anti-Dump failed to erase headers (or wasn't called), we poison everything.
        if !self.verify_stealth_state() {
            // Anti-Dump failed or was bypassed -> Trigger immediate corruption
            global_state::poison_encryption_on_dump_attempt();
        }

        // 2. Derivation of TRANSFORMATION_KEY
        // This key is strictly dependent on the environment being clean.
        let score = global_state::get_suspicion_score();
        let poison = global_state::POISON_SEED.load(Ordering::SeqCst);
        let transformation_key = compute_runtime_token_from_state(score, poison);

        // Force compiler to keep the check via black_box
        std::hint::black_box(f(&vault.inner, transformation_key))
    }
}

/// Macro to wrap a value and force a transformation-dependent calculation.
#[macro_export]
macro_rules! guarded_value {
    ($val:expr, $protector:expr) => {
        $protector.run_secure(&$crate::protector::SecureVault::new($val), |data, key| {
            // Force copy/clone to avoid lifetime issues with the temporary vault
            (*data, key)
        })
    };
}

use std::fmt::Display;

// State mutators re-exported for the verification suite only.
//
// These are exactly the primitives a caller must not reach for: they add
// suspicion, rewrite the global integrity hash and reset VEH state. They stay
// reachable so adversarial tests can simulate an attacker, but they are hidden
// from the docs and absent from `prelude`. Application code should go through
// `Protector`.
#[cfg(target_os = "windows")]
#[doc(hidden)]
pub use crate::protector::global_state::{
    add_suspicion, get_combined_score, get_current_vm_key, get_suspicion_score,
    initialize_veh_protection, log_checkpoint_trigger, recalculate_global_integrity,
    DetectionSeverity, EXCEPTION_POINTERS, EXCEPTION_RECORD,
};

#[cfg(not(target_os = "windows"))]
pub fn get_suspicion_score() -> u32 {
    0
}

// CPU entropy source for the corruption layer. Imported explicitly: this used
// to resolve through the `pub use anti_debug::*;` glob, which is precisely the
// hidden-coupling problem the facade removes.
#[cfg(target_os = "windows")]
use anti_debug::get_cpu_entropy;

#[cfg(not(target_os = "windows"))]
fn get_cpu_entropy() -> u32 {
    0x9E37_79B9
}

// ============================================================================
// COUPLED LOGIC LAYER - Anti-Debug Protection Integrated with Business Logic
// ============================================================================

/// Trait for coupled anti-debug protection with business logic
pub trait CoupledLogic<T> {
    /// Run a coupled operation with security token integration
    /// The operation receives a security token that must be used in calculations
    fn run_coupled<F>(&self, operation: F) -> T
    where
        F: FnOnce(u64) -> T;
}

/// Macro to couple data with the security token using random operations
/// This creates a dependency between business logic and security token
#[allow(unused_macros)]
macro_rules! couple_data {
    ($data:expr, $token:expr) => {{
        // Use the token to perform random mixing operations
        // The specific operation depends on the token value to make it unpredictable
        let op_selector = ($token % 4) as u8;
        match op_selector {
            0 => $data ^ ($token as u64),                  // XOR operation
            1 => $data.wrapping_add($token),               // Addition
            2 => $data.wrapping_sub($token),               // Subtraction
            3 => $data ^ (($token << 1) | ($token >> 63)), // XOR with shifted token
            _ => $data,                                    // Fallback
        }
    }};
}

/// Secure result wrapper that applies context-aware corruption when debugger is detected
#[derive(Debug, Clone)]
pub struct SecureResult<T> {
    value: T,
    is_corrupted: bool,
}

impl<T> SecureResult<T> {
    /// Create a new secure result
    pub fn new(value: T) -> Self {
        let suspicion_score = get_suspicion_score();
        let is_corrupted = suspicion_score > 50; // Threshold for corruption
        SecureResult {
            value,
            is_corrupted,
        }
    }
}

/// Trait for types that can be corrupted in context-aware ways
pub trait ContextualCorruption {
    fn corrupt_if_needed(self) -> Self;
}

impl<T> SecureResult<T>
where
    T: ContextualCorruption,
{
    /// Whether the protector state at construction time was suspicious enough
    /// that the value will be corrupted on extraction.
    pub fn is_corrupted(&self) -> bool {
        self.is_corrupted
    }

    /// Get the value, applying corruption if necessary.
    ///
    /// Corruption is silent by design (it must not tell an attacker that it
    /// fired), so this returns the value directly. Call [`Self::is_corrupted`]
    /// first if the caller needs to know - but note that branching on it in a
    /// shipped binary hands the attacker the same signal.
    pub fn into_inner(self) -> T {
        if self.is_corrupted {
            self.value.corrupt_if_needed()
        } else {
            self.value
        }
    }
}

fn mutate_char_for_corruption(ch: char) -> char {
    if ch.is_ascii_digit() {
        char::from((ch as u8 - b'0' + 1) % 10 + b'0')
    } else if ch.is_ascii_lowercase() {
        char::from((ch as u8 - b'a' + 1) % 26 + b'a')
    } else if ch.is_ascii_uppercase() {
        char::from((ch as u8 - b'A' + 1) % 26 + b'A')
    } else if (ch as u32) < 0x80 {
        char::from((ch as u8) ^ 0x20)
    } else {
        char::from_u32((ch as u32) ^ 1).unwrap_or('\u{FFFD}')
    }
}

fn corrupt_string_at_selector(s: String, selector: u64) -> String {
    if s.is_empty() {
        return s;
    }
    let mut chars: Vec<char> = s.chars().collect();
    let idx = (selector % chars.len() as u64) as usize;
    chars[idx] = mutate_char_for_corruption(chars[idx]);
    chars.into_iter().collect()
}

impl ContextualCorruption for f64 {
    fn corrupt_if_needed(self) -> Self {
        self * 0.99 // Small corruption that's hard to notice
    }
}

impl ContextualCorruption for String {
    fn corrupt_if_needed(self) -> Self {
        corrupt_string_at_selector(self, get_cpu_entropy() as u64)
    }
}

impl ContextualCorruption for Vec<u8> {
    fn corrupt_if_needed(self) -> Self {
        let mut vec = self;
        if !vec.is_empty() {
            let idx = (get_cpu_entropy() as usize) % vec.len();
            vec[idx] = vec[idx].wrapping_add(1); // Flip a bit
        }
        vec
    }
}

impl ContextualCorruption for bool {
    fn corrupt_if_needed(self) -> Self {
        !self // Flip the boolean value
    }
}

impl ContextualCorruption for u32 {
    fn corrupt_if_needed(self) -> Self {
        let e = get_cpu_entropy();
        let delta = if e == 0 { 1 } else { e };
        self.wrapping_add(delta) // Add some entropy
    }
}

impl ContextualCorruption for i64 {
    fn corrupt_if_needed(self) -> Self {
        let e = get_cpu_entropy() as i64;
        let delta = if e == 0 { 1 } else { e };
        self.wrapping_add(delta)
    }
}

// For the specific types we want to handle, we'll implement a different approach
// by creating specific functions for each type we want to handle
impl<T> SecureResult<T>
where
    T: ContextualCorruption,
{
    /// Get the value, applying corruption if necessary (specialized for types that implement ContextualCorruption)
    pub fn into_inner_specialized(self) -> T {
        if self.is_corrupted {
            self.value.corrupt_if_needed()
        } else {
            self.value
        }
    }
}

// For types that don't implement ContextualCorruption, we'll use the original method
impl<T> SecureResult<T> {
    /// Get the value without corruption for types that don't support contextual corruption
    pub fn into_inner_unsafe(self) -> T {
        self.value
    }
}

/// Opaque predicate function to compare state values without direct equality
/// This makes static analysis harder by hiding the actual comparison
#[inline(always)]
fn opaque_predicate_eq(value: u32, expected: u32) -> bool {
    // Use a complex mathematical expression that evaluates to true only when value == expected
    // This is equivalent to: value == expected
    let result = (value ^ expected).count_ones() == 0;

    // Additional obfuscation: add a check that doesn't change the result
    let extra_check = value.wrapping_sub(expected) == 0;

    result && extra_check
}

/// Opaque predicate function to determine branching based on boolean condition
/// This makes static analysis harder by hiding the direct boolean check
#[inline(always)]
fn opaque_predicate_branch(condition: bool) -> bool {
    // Use a complex mathematical expression that evaluates to the same value as condition
    // This is equivalent to: condition
    let int_condition = condition as u32;
    let result = (int_condition & 1) != 0;

    // Additional obfuscation: add a check that doesn't change the result
    let extra_check = !int_condition.is_multiple_of(2);

    result && extra_check
}

/// Get CPU entropy for randomization (imported from anti_debug module)
#[cfg(target_os = "windows")]
fn get_internal_entropy() -> u32 {
    use crate::protector::anti_debug::get_cpu_entropy as cpu_entropy;
    cpu_entropy()
}

#[cfg(target_os = "windows")]
impl<T> CoupledLogic<T> for Protector
where
    T: Corruptible,
{
    fn run_coupled<F>(&self, operation: F) -> T
    where
        F: FnOnce(u64) -> T,
    {
        // Redirect CoupledLogic to the run_secure infrastructure
        // This maintains compatibility with legacy code while using the token-based model.
        self.run_secure(&SecureVault::new(()), |_, token| {
            // Internal safety verification
            anti_debug::checkpoint_memory_integrity();

            // Execute business logic with the dynamic token
            let result = operation(token);

            // Apply silent corruption if the token is poisoned
            result.corrupt_if_needed(token)
        })
    }
}

/// Trait for types that can be silently corrupted based on protector state
pub trait Corruptible {
    fn corrupt_if_needed(self, token: u64) -> Self;
}

/// Pure overflow-free soft corruption backoff calculation (in milliseconds).
pub fn compute_soft_corruption_delay_ms(score: u32, is_main_thread: bool) -> u64 {
    if score < 50 {
        return 0;
    }
    let delta = score.saturating_sub(50) as u64;
    let cap_ms = if is_main_thread { 50u64 } else { 500u64 };
    delta.saturating_mul(delta).min(cap_ms)
}

/// Helper function to handle soft corruption (delays)
fn apply_soft_corruption(score: u32) {
    if score >= 50 {
        let current_thread = std::thread::current();
        let thread_name = current_thread.name().unwrap_or("unknown");
        let delay_ms = compute_soft_corruption_delay_ms(score, thread_name == "main");

        if delay_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(delay_ms));
        }
    }
}

impl Corruptible for String {
    fn corrupt_if_needed(self, token: u64) -> Self {
        let score = get_suspicion_score();

        // Apply Soft Corruption (Delay)
        apply_soft_corruption(score);

        // Apply Hard Corruption if score > 100 or token indicates tampering/corruption
        if score > 100 || token != expected_clean_token_for_process() {
            corrupt_string_at_selector(self, token)
        } else {
            self // Return unmodified if no hard corruption needed
        }
    }
}

impl Corruptible for Vec<u8> {
    fn corrupt_if_needed(self, token: u64) -> Self {
        let score = get_suspicion_score();

        // Apply Soft Corruption (Delay)
        apply_soft_corruption(score);

        // Apply Hard Corruption
        if score > 100 || token != expected_clean_token_for_process() {
            let mut vec = self;
            if !vec.is_empty() {
                let idx = (token % vec.len() as u64) as usize;
                if let Some(slot) = vec.get_mut(idx) {
                    *slot = slot.wrapping_add(1); // Flip a bit
                }
            }
            vec
        } else {
            self
        }
    }
}

impl Corruptible for bool {
    fn corrupt_if_needed(self, token: u64) -> Self {
        let score = get_suspicion_score();

        // Apply Soft Corruption (Delay)
        apply_soft_corruption(score);

        // Apply Hard Corruption
        if score > 100 || token != expected_clean_token_for_process() {
            !self // Flip the boolean value
        } else {
            self
        }
    }
}

impl Corruptible for u32 {
    fn corrupt_if_needed(self, token: u64) -> Self {
        let score = get_suspicion_score();

        // Apply Soft Corruption (Delay)
        apply_soft_corruption(score);

        // Apply Hard Corruption
        if score > 100 || token != expected_clean_token_for_process() {
            let delta = if (token as u32) == 0 { 1 } else { token as u32 };
            self.wrapping_add(delta) // Add some entropy from token
        } else {
            self
        }
    }
}

impl Corruptible for i64 {
    fn corrupt_if_needed(self, token: u64) -> Self {
        let score = get_suspicion_score();

        // Apply Soft Corruption (Delay)
        apply_soft_corruption(score);

        // Apply Hard Corruption
        if score > 100 || token != expected_clean_token_for_process() {
            let delta = if (token as i64) == 0 { 1 } else { token as i64 };
            self.wrapping_add(delta)
        } else {
            self
        }
    }
}

impl Corruptible for f64 {
    fn corrupt_if_needed(self, token: u64) -> Self {
        let score = get_suspicion_score();

        // Apply Soft Corruption (Delay)
        apply_soft_corruption(score);

        // Apply Hard Corruption
        if score > 100 || token != expected_clean_token_for_process() {
            self * (1.0 + (token as f64 * 0.0001)) // Small multiplication factor
        } else {
            self
        }
    }
}

// ============================================================================
// MANDATORY MACRO - The Only Way to Instantiate
// ============================================================================

/// Macro to safely construct the Protector.
/// Enforces consolidated initialization (VEH, Traps) before returning the instance.
#[macro_export]
macro_rules! setup_anti_debug {
    ($seed:expr) => {{
        // 1. Force strict initialization flow
        #[cfg(target_os = "windows")]
        {
            $crate::protector::init_protector();
        }

        // 2. Create Protector
        $crate::protector::Protector::new($seed)
    }};
}

// Export the setup macro
pub use setup_anti_debug;

#[cfg(not(target_os = "windows"))] // Structs moved to global_state.rs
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

#[cfg(target_os = "windows")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_protector_creation() {
        let protector = Protector::new(12345);
        assert_eq!(protector._seed, 12345);
    }

    #[test]
    fn test_detection_details() {
        let protector = Protector::new(12345);
        let details = protector.get_detection_details();
        // Score is either within bounded normal range [0, 500] or honeytrap u32::MAX
        assert!(details.score <= 500 || details.score == u32::MAX);
    }

    #[test]
    fn test_stream_obfuscation_roundtrip_and_keystream_reuse_is_documented() {
        let protector = Protector::new(12345);
        assert_eq!(protector.policy(), EnvironmentPolicy::default());

        let pt = b"Confidential telemetry payload 0123456789";
        let ct = protector.obfuscate(pt);
        assert_eq!(ct.len(), pt.len());
        assert_ne!(format!("{:?}", ct), format!("{:?}", pt));
        assert_eq!(protector.deobfuscate(&ct), pt);

        // Documented weakness, pinned as a test: the keystream is reused across
        // calls, so XOR of two outputs equals XOR of the two plaintexts. This is
        // why `obfuscate` is not `encrypt` and why `Obfuscated` is a newtype.
        let other = b"Another payload with a secret value!!";
        let ct_other = protector.obfuscate(other);
        let xored_cipher: Vec<u8> =
            ct.0.iter()
                .zip(ct_other.0.iter())
                .map(|(a, b)| a ^ b)
                .collect();
        let xored_plain: Vec<u8> = pt.iter().zip(other.iter()).map(|(a, b)| a ^ b).collect();
        assert_eq!(xored_cipher, xored_plain);

        // The authenticated path has no such weakness.
        let sealed = protector.seal_authenticated(b"aad:v1", pt);
        let sealed_other = protector.seal_authenticated(b"aad:v1", other);
        assert_ne!(sealed.nonce, sealed_other.nonce);
        assert_eq!(
            protector.unseal_authenticated(&sealed).as_deref(),
            Ok(pt.as_slice())
        );
    }

    #[test]
    fn test_obfuscated_newtype_does_not_leak_plaintext_or_bytes_via_deref() {
        let protector = Protector::new(4242);
        let pt = b"do-not-print-me";
        let obf = protector.obfuscate(pt);

        // Debug must never reveal the buffer: it is a keystream XOR of plaintext.
        let rendered = format!("{:?}", obf);
        assert_eq!(rendered, format!("Obfuscated({} bytes)", pt.len()));
        assert!(!rendered.contains("do-not-print-me"));

        // The bytes themselves are transformed, and `as_bytes` is the only
        // deliberate escape hatch - it round-trips through `deobfuscate`.
        assert_ne!(obf.as_bytes(), pt);
        assert_eq!(obf.as_bytes().len(), pt.len());
        assert_eq!(protector.deobfuscate(&obf), pt);
    }

    #[test]
    fn test_verify_secret_and_opt_in_ci_policy() {
        let prev_ci = std::env::var("CI").ok();
        std::env::set_var("CI", "true");

        let protector = Protector::new(999);
        let salt = *b"mod-test-salt-01";
        let ctx = *b"mod-test-ctx--01";
        let secret = b"high-entropy-secret-demo-32chars";
        let commitment = SecretCommitment::from_secret(secret, salt, ctx, 32);
        let sealed = seal_with_secret(secret, &commitment, *b"nonce-1234567890", b"aad", b"ok");

        // Default policy does NOT block CI/VM
        let cap_res = protector.verify_secret_with_env_gate(secret, &commitment);
        assert!(cap_res.is_ok());
        if let Ok(cap) = cap_res {
            assert_eq!(
                cap.unseal_authenticated(&sealed).as_deref(),
                Ok(b"ok".as_slice())
            );
        }

        // Strict opt-in blocks CI before credential check
        let strict = Protector::new_with_policy(999, EnvironmentPolicy::strict_opt_in());
        assert!(matches!(
            strict.verify_secret_with_env_gate(b"wrong-key", &commitment),
            Err(VerificationError::EnvironmentBlocked)
        ));
        // verify_secret itself still never blocks on CI
        assert!(matches!(
            strict.verify_secret(b"wrong-key", &commitment),
            Err(VerificationError::InvalidCredential)
        ));

        match prev_ci {
            Some(v) => std::env::set_var("CI", v),
            None => std::env::remove_var("CI"),
        }
    }
}

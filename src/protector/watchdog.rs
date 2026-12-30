//! Guardian watchdog: an out-of-process liveness witness ("MonitorOnly" mode).
//!
//! # Why this exists
//!
//! A single process cannot keep anti-debugging state honest against an
//! attacker who owns that process: every check, and every flag it reads, lives
//! in memory the attacker can patch. Moving the *judgement* into a second
//! process raises the cost, because the two processes must be subverted
//! consistently before the main process believes anything is wrong.
//!
//! # What "MonitorOnly" means
//!
//! The guardian does **not** take the target's debug port. It only
//! - opens the target with query rights,
//! - asks the kernel whether the target's debug port is populated,
//! - and reports the answer over a shared-memory lease.
//!
//! That keeps the parent/child relationship free of
//! `DEBUG_ONLY_THIS_PROCESS`, `WriteProcessMemory`, `VirtualAllocEx` and
//! `CreateRemoteThread` -- the API sequences AV/EDR actually score. A
//! "Guarded" mode that *does* own the debug port is a separate, opt-in tier.
//!
//! # The lease
//!
//! The guardian writes a fixed-size frame every [`LEASE_PERIOD_MS`]:
//!
//! ```text
//! [0..8]   seq          seqlock: odd = write in progress, even = stable
//! [8..16]  tick         QueryUnbiasedInterruptTime (100ns), monotonic
//! [16..24] generation   guardian incarnation, bumps on restart
//! [24..28] status       bit flags (see STATUS_*)
//! [28..32] reserved
//! [32..64] tag          HMAC-SHA256 over the preceding 32 bytes
//! ```
//!
//! The parent accepts a frame only if it is
//! 1. **intact** (seqlock parity matches, so no torn read),
//! 2. **authentic** (`tag` verifies under the run key),
//! 3. **fresh** (`now - tick <= max_age`),
//! 4. **monotonic** (`tick` never goes backwards -- kills replay).
//!
//! # Long-running behaviour
//!
//! Freshness uses `QueryUnbiasedInterruptTime`, which does not advance while
//! the machine is suspended. A laptop sleeping overnight therefore does not
//! trip the dead-man switch, while a target thread suspended for longer than
//! `max_age` does.
//!
//! # What this does NOT stop
//!
//! An attacker with admin rights can kill the guardian, or freeze both
//! processes, or read the shared block. This is a cost-raiser and a
//! *detection* channel, not a proof. Wiping secrets on a single missed lease
//! would be a false-positive data-loss bug; callers decide the policy.

use crate::protector::verification::hmac_sha256;

/// Bytes in one lease frame.
pub const FRAME_SIZE: usize = 64;
/// How often the guardian refreshes the lease.
pub const LEASE_PERIOD_MS: u64 = 200;
/// Default staleness budget before a lease is considered dead.
pub const DEFAULT_MAX_AGE_100NS: u64 = 5 * 10_000_000; // 5 seconds
/// Default budget for the gap between two consecutive frames.
///
/// The guardian publishes every [`LEASE_PERIOD_MS`] (200 ms). 1 second is five
/// missed periods -- far beyond ordinary scheduler jitter, short enough that a
/// debugger pausing the guardian is caught almost immediately.
pub const DEFAULT_MAX_GAP_100NS: u64 = 10_000_000; // 1 second

/// Guardian observed a populated debug port on the target.
pub const STATUS_DEBUG_PORT: u32 = 1 << 0;
/// Guardian observed the target alive.
pub const STATUS_TARGET_ALIVE: u32 = 1 << 1;
/// Guardian observed an unexpected hardware breakpoint register state.
pub const STATUS_HW_BREAKPOINT: u32 = 1 << 2;
/// Guardian observed a debugger attached to *itself* (debug port/object, PEB
/// flag, or armed hardware breakpoints on its own thread).
///
/// This is deliberately distinct from [`STATUS_DEBUG_PORT`], which describes
/// the *target*: in Guarded mode the target is legitimately debugged by this
/// guardian, while the guardian must never be debugged by anyone.
pub const STATUS_GUARDIAN_DEBUGGED: u32 = 1 << 3;
/// Guardian could not vouch for its own image (signature invalid, or not the
/// signer the parent required).
pub const STATUS_GUARDIAN_UNTRUSTED: u32 = 1 << 4;

/// Every status bit that makes a lease unusable.
pub const STATUS_DEGRADED_MASK: u32 =
    STATUS_DEBUG_PORT | STATUS_HW_BREAKPOINT | STATUS_GUARDIAN_DEBUGGED | STATUS_GUARDIAN_UNTRUSTED;

/// Why a lease frame was rejected (or accepted, for `Ok`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseError {
    /// No frame has ever been published.
    Empty,
    /// Writer was mid-update, or the sequence changed under the reader.
    Torn,
    /// HMAC did not verify.
    Forged,
    /// Frame is older than the staleness budget.
    Stale,
    /// Frame went backwards in time: a replay of an older frame.
    Rollback,
    /// Guardian reports a degraded condition (see `STATUS_*`).
    Degraded(u32),
}

/// One decoded lease frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaseFrame {
    pub seq: u64,
    pub tick: u64,
    pub generation: u64,
    pub status: u32,
}

impl LeaseFrame {
    fn body(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.seq.to_le_bytes());
        out[8..16].copy_from_slice(&self.tick.to_le_bytes());
        out[16..24].copy_from_slice(&self.generation.to_le_bytes());
        out[24..28].copy_from_slice(&self.status.to_le_bytes());
        out
    }

    fn tag(&self, key: &[u8; 32]) -> [u8; 32] {
        hmac_sha256(key, &self.body())
    }
}

/// Serialises a frame exactly as the guardian would publish it.
///
/// `seq` is written twice (odd before the payload, even after) so a reader can
/// detect a torn read without any locking.
pub fn encode_frame(frame: &LeaseFrame, key: &[u8; 32]) -> [u8; FRAME_SIZE] {
    let mut out = [0u8; FRAME_SIZE];
    out[0..8].copy_from_slice(&frame.seq.to_le_bytes());
    out[8..32].copy_from_slice(&frame.body()[8..]);
    out[32..64].copy_from_slice(&frame.tag(key));
    out
}

/// Parses a published frame, checking seqlock parity and the HMAC.
///
/// Returns [`LeaseError::Torn`] if the writer moved under us,
/// [`LeaseError::Forged`] if the tag does not verify.
pub fn decode_frame(bytes: &[u8; FRAME_SIZE], key: &[u8; 32]) -> Result<LeaseFrame, LeaseError> {
    let seq = u64::from_le_bytes(bytes[0..8].try_into().unwrap_or([0; 8]));
    if seq == 0 || seq % 2 == 1 {
        // 0 = never written, odd = writer in progress.
        return Err(if seq == 0 {
            LeaseError::Empty
        } else {
            LeaseError::Torn
        });
    }
    let mut tick_b = [0u8; 8];
    tick_b.copy_from_slice(&bytes[8..16]);
    let mut gen_b = [0u8; 8];
    gen_b.copy_from_slice(&bytes[16..24]);
    let mut st_b = [0u8; 4];
    st_b.copy_from_slice(&bytes[24..28]);

    let frame = LeaseFrame {
        seq,
        tick: u64::from_le_bytes(tick_b),
        generation: u64::from_le_bytes(gen_b),
        status: u32::from_le_bytes(st_b),
    };

    let mut expected_tag = [0u8; 32];
    expected_tag.copy_from_slice(&bytes[32..64]);
    let actual_tag = frame.tag(key);
    // Constant-time comparison: an attacker who can time this could otherwise
    // recover the tag byte by byte.
    let mut diff = 0u8;
    for (a, b) in expected_tag.iter().zip(actual_tag.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(LeaseError::Forged);
    }
    Ok(frame)
}

/// What the monitored process needs to know about its guardian session.
///
/// Callers must never use this as "the old value": a failed lease yields a
/// value that is *cryptographically unrelated* to the real one, so code that
/// keeps running on a dead guardian operates on garbage instead of secrets.
pub const DEGRADED_SEED: [u8; 32] = [0xA5; 32];

/// What the monitored process needs to know about its guardian session.
///
/// All of it is folded into the working key, so a mismatch in *any* byte --
/// wrong target, wrong guardian incarnation, wrong boot -- yields a different
/// key rather than a rejected boolean an attacker could patch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionIdentity {
    /// Guardian process id.
    pub guardian_pid: u64,
    /// Monitored process id.
    pub target_pid: u64,
    /// Windows boot id (`QueryUnbiasedInterruptTime` origin is per boot).
    pub boot_id: u64,
    /// Creation time of the monitored process, in 100ns since 1601.
    pub target_created: u64,
    /// Guardian incarnation; bumps when the guardian is restarted.
    pub generation: u64,
}

impl SessionIdentity {
    fn encode(&self) -> [u8; 40] {
        let mut out = [0u8; 40];
        out[0..8].copy_from_slice(&self.guardian_pid.to_le_bytes());
        out[8..16].copy_from_slice(&self.target_pid.to_le_bytes());
        out[16..24].copy_from_slice(&self.boot_id.to_le_bytes());
        out[24..32].copy_from_slice(&self.target_created.to_le_bytes());
        out[32..40].copy_from_slice(&self.generation.to_le_bytes());
        out
    }
}

/// Derives the working key for one lease frame.
///
/// This is the "not one byte off" rule in code: the key is
///
/// ```text
/// HKDF-ish HMAC(session_key, identity || frame_body)
/// ```
///
/// so the value depends on every byte of the frame *and* on the identity of
/// the session that produced it. Two consequences matter:
///
/// - A single flipped bit anywhere yields an unrelated 32-byte key, not a
///   slightly wrong one.
/// - A replayed frame from a previous guardian incarnation, or from a
///   different target process, yields an unrelated key even if its HMAC over
///   the frame alone would verify.
pub fn derive_working_key(
    session_key: &[u8; 32],
    identity: &SessionIdentity,
    frame: &LeaseFrame,
) -> [u8; 32] {
    let mut msg = [0u8; 72];
    msg[0..40].copy_from_slice(&identity.encode());
    msg[40..72].copy_from_slice(&frame.body());
    hmac_sha256(session_key, &msg)
}

/// Result of checking the guardian: either a usable working key or garbage.
///
/// The `Err` variant deliberately still carries 32 bytes ([`DEGRADED_SEED`]
/// mixed with the failure reason) so that call sites cannot accidentally
/// `unwrap_or_default()` their way back to a working key.
pub type GuardedKey = Result<[u8; 32], [u8; 32]>;

/// Turns a validation outcome into a working key.
pub fn guarded_key(
    session_key: &[u8; 32],
    identity: &SessionIdentity,
    outcome: Result<LeaseFrame, LeaseError>,
) -> GuardedKey {
    match outcome {
        Ok(frame) => Ok(derive_working_key(session_key, identity, &frame)),
        Err(e) => {
            // Mix the reason into the garbage so the degraded value differs per
            // failure mode, while remaining useless.
            let mut msg = [0u8; 41];
            msg[0..32].copy_from_slice(&DEGRADED_SEED);
            msg[32] = match e {
                LeaseError::Empty => 1,
                LeaseError::Torn => 2,
                LeaseError::Forged => 3,
                LeaseError::Stale => 4,
                LeaseError::Rollback => 5,
                LeaseError::Degraded(_) => 6,
            };
            Err(hmac_sha256(session_key, &msg))
        }
    }
}

/// Stateful freshness/replay checker held by the monitored process.#[derive(Clone, Debug)]
pub struct LeaseValidator {
    max_age: u64,
    max_gap: u64,
    last_tick: Option<u64>,
    last_seq: u64,
    last_generation: u64,
}

impl Default for LeaseValidator {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_AGE_100NS)
    }
}

impl LeaseValidator {
    pub fn new(max_age: u64) -> Self {
        Self {
            max_age,
            // A guardian publishes every LEASE_PERIOD_MS; allow generous
            // scheduling slack but still notice a stall well before `max_age`.
            max_gap: DEFAULT_MAX_GAP_100NS,
            last_tick: None,
            last_seq: 0,
            last_generation: 0,
        }
    }

    /// Sets the budget for the gap *between* two accepted frames.
    ///
    /// `max_age` bounds how old a frame may be; `max_gap` bounds how long the
    /// guardian may go quiet while the reader is watching. Both matter, and
    /// they catch different things: a guardian suspended and then resumed
    /// before the reader noticed still looks fresh by `max_age`, but the gap
    /// between its frames gives the suspension away. Pass `u64::MAX` to
    /// disable the cadence check.
    pub fn with_max_gap(mut self, max_gap: u64) -> Self {
        self.max_gap = max_gap;
        self
    }

    /// Validates a frame against `now` (100ns units, monotonic).
    ///
    /// On success the frame becomes the new high-water mark.
    pub fn validate(&mut self, frame: LeaseFrame, now: u64) -> Result<(), LeaseError> {
        // saturating_sub: `tick` may legitimately be a hair ahead of `now`
        // because the guardian sampled the clock after we did.
        if now.saturating_sub(frame.tick) > self.max_age {
            return Err(LeaseError::Stale);
        }
        // Strictly older is a replay. An equal `seq` is the same frame read
        // twice, which is legitimate: a reader may poll faster than the
        // guardian publishes, and re-reading must not be an error.
        if frame.seq < self.last_seq {
            return Err(LeaseError::Rollback);
        }
        if frame.generation < self.last_generation {
            return Err(LeaseError::Rollback);
        }
        if let Some(last) = self.last_tick {
            if frame.tick < last {
                return Err(LeaseError::Rollback);
            }
            // Cadence: the guardian must keep publishing while we watch. A
            // debugger that suspends the guardian -- even briefly -- shows up
            // as a gap the guardian never intended, because it cannot control
            // the clock while stopped. The frame is recorded first so a single
            // stall is one error, not a permanent wedge.
            if frame.tick.saturating_sub(last) > self.max_gap {
                self.last_tick = Some(frame.tick);
                self.last_seq = frame.seq;
                self.last_generation = frame.generation;
                return Err(LeaseError::Stale);
            }
        }
        self.last_tick = Some(frame.tick);
        self.last_seq = frame.seq;
        self.last_generation = frame.generation;

        if frame.status & STATUS_DEGRADED_MASK != 0 {
            return Err(LeaseError::Degraded(frame.status));
        }
        Ok(())
    }
}

// ============================================================================
// Legitimate-debugger registry
// ============================================================================

/// Remembers the one debugger this process is *supposed* to have: its guardian.
///
/// # Why this is not just a boolean
///
/// The obvious implementation -- a global `IS_GUARDED: AtomicBool` -- is a
/// single byte an attacker flips to silence every debug-port sensor. Instead
/// the exemption stores the guardian's pid *and* creation timestamp, and the
/// check re-reads the live process table entry for that pid: if the pid now
/// belongs to a different process (recycled), the creation time will not
/// match and the exemption does not apply.
///
/// # What it still is not
///
/// An attacker who controls this process can pass the same check by starting
/// their own process and claiming it. That is why the exemption only suppresses
/// the *debug-port* signal in Guarded mode: the cryptographic dependency on the
/// lease ([`derive_working_key`]) is what actually protects secrets.
pub mod legit_guardian {
    use std::sync::atomic::{AtomicU64, Ordering};

    static GUARDIAN_PID: AtomicU64 = AtomicU64::new(0);
    static GUARDIAN_CREATED: AtomicU64 = AtomicU64::new(0);

    /// Records the guardian identity. Called once, by the monitored process.
    pub fn install(pid: u64, created: u64) {
        GUARDIAN_CREATED.store(created, Ordering::SeqCst);
        GUARDIAN_PID.store(pid, Ordering::SeqCst);
    }

    /// Clears the exemption (used by tests).
    pub fn clear() {
        GUARDIAN_PID.store(0, Ordering::SeqCst);
        GUARDIAN_CREATED.store(0, Ordering::SeqCst);
    }

    /// The recorded guardian, if any.
    pub fn recorded() -> Option<(u64, u64)> {
        let pid = GUARDIAN_PID.load(Ordering::SeqCst);
        if pid == 0 {
            return None;
        }
        Some((pid, GUARDIAN_CREATED.load(Ordering::SeqCst)))
    }

    /// Whether a debugger currently attached to us is our guardian.
    ///
    /// Verifies the recorded pid still refers to the *same* process by
    /// comparing creation times, so a recycled pid is rejected.
    #[cfg(target_os = "windows")]
    pub fn is_legitimate_debugger() -> bool {
        use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION};
        let Some((pid, created)) = recorded() else {
            return false;
        };
        // SAFETY: opening a pid with query rights; failure is handled below.
        let Ok(handle) = (unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, false, pid as u32) })
        else {
            return false;
        };
        let actual = super::win::process_created(handle);
        // SAFETY: `handle` was opened above and is closed exactly once here.
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(handle);
        }
        actual != 0 && actual == created
    }

    #[cfg(not(target_os = "windows"))]
    pub fn is_legitimate_debugger() -> bool {
        recorded().is_some()
    }
}

// ============================================================================
// Windows plumbing
// ============================================================================

#[cfg(target_os = "windows")]
pub use win::{
    guardian_requested, run_guardian_if_requested, self_has_debug_port, unbiased_now, GuardianLink,
    GuardianSession, GuardianStatus, ProtectionLevel,
};

/// Convenience alias for [`GuardianLink::spawn`].
#[cfg(target_os = "windows")]
pub fn spawn_guardian() -> Option<GuardianLink> {
    GuardianLink::spawn()
}

/// Must be the first thing `main` does.
///
/// The guardian is a re-execution of the same binary with a role argument, so
/// without this call a spawned guardian would run the application a second
/// time (and spawn its own guardian, recursively). When this process *is* the
/// guardian, the guardian loop runs to completion and the process exits here.
///
/// ```ignore
/// fn main() {
///     fuckDebug::protector::guardian_entry();
///     // ... application
/// }
/// ```
#[cfg(target_os = "windows")]
pub fn guardian_entry() {
    if run_guardian_if_requested() {
        std::process::exit(0);
    }
}

/// No-op where the guardian is unavailable.
#[cfg(not(target_os = "windows"))]
pub fn guardian_entry() {}

#[cfg(target_os = "windows")]
mod win {
    use super::*;
    use std::ffi::c_void;
    use std::sync::atomic::{fence, AtomicU64, Ordering};

    /// Publishes a lease frame into the shared memory page using an aligned `[AtomicU64; 8]` seqlock.
    ///
    /// # Safety
    /// `base` must be non-null, 8-byte aligned, and point to at least `FRAME_SIZE` writable bytes.
    unsafe fn publish_frame_seqlock(base: *mut u8, frame: &LeaseFrame, key: &[u8; 32]) {
        assert!(!base.is_null() && (base as usize).is_multiple_of(8));
        assert!(frame.seq >= 2 && (frame.seq & 1) == 0);

        let encoded = encode_frame(frame, key);
        let mut words = [0u64; 8];
        let (chunks, _) = encoded.as_chunks::<8>();
        for (word, chunk) in words.iter_mut().zip(chunks.iter()) {
            *word = u64::from_le_bytes(*chunk);
        }

        // SAFETY: `base` is non-null, 8-byte aligned, and maps `FRAME_SIZE` (64) bytes.
        let slots = unsafe { &*(base as *const [AtomicU64; 8]) };
        slots[0].store(frame.seq.wrapping_sub(1), Ordering::Release);
        fence(Ordering::SeqCst);
        for i in 1..8 {
            slots[i].store(words[i], Ordering::Release);
        }
        fence(Ordering::SeqCst);
        slots[0].store(frame.seq, Ordering::Release);
    }

    /// Reads and validates a lease frame from the shared memory page using an aligned `[AtomicU64; 8]` seqlock.
    ///
    /// # Safety
    /// If `base` is non-null and 8-byte aligned, it must point to at least `FRAME_SIZE` readable bytes.
    unsafe fn read_frame_seqlock(
        base: *const u8,
        key: &[u8; 32],
    ) -> Result<LeaseFrame, LeaseError> {
        if base.is_null() || !(base as usize).is_multiple_of(8) {
            return Err(LeaseError::Torn);
        }

        // SAFETY: `base` is non-null, 8-byte aligned, and maps `FRAME_SIZE` (64) bytes.
        let slots = unsafe { &*(base as *const [AtomicU64; 8]) };
        for attempt in 0..4096u32 {
            let seq1 = slots[0].load(Ordering::Acquire);
            if seq1 == 0 {
                return Err(LeaseError::Empty);
            }
            if (seq1 & 1) != 0 {
                if attempt % 64 == 63 {
                    std::thread::yield_now();
                } else {
                    std::hint::spin_loop();
                }
                continue;
            }

            let mut bytes = [0u8; FRAME_SIZE];
            bytes[0..8].copy_from_slice(&seq1.to_le_bytes());
            for i in 1..8 {
                bytes[i * 8..(i + 1) * 8]
                    .copy_from_slice(&slots[i].load(Ordering::Acquire).to_le_bytes());
            }
            fence(Ordering::SeqCst);
            let seq2 = slots[0].load(Ordering::Acquire);
            if seq1 != seq2 {
                if attempt % 64 == 63 {
                    std::thread::yield_now();
                } else {
                    std::hint::spin_loop();
                }
                continue;
            }

            return decode_frame(&bytes, key);
        }

        Err(LeaseError::Torn)
    }

    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows::Win32::Security::SECURITY_ATTRIBUTES;
    use windows::Win32::Storage::FileSystem::{ReadFile, WriteFile};
    use windows::Win32::System::Memory::{
        CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, FILE_MAP_ALL_ACCESS,
        MEMORY_MAPPED_VIEW_ADDRESS, PAGE_READWRITE,
    };
    use windows::Win32::System::Pipes::CreatePipe;
    use windows::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
    use windows::Win32::System::Threading::{
        CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcessId,
        InitializeProcThreadAttributeList, OpenProcess, UpdateProcThreadAttribute,
        WaitForSingleObject, EXTENDED_STARTUPINFO_PRESENT, LPPROC_THREAD_ATTRIBUTE_LIST,
        PROCESS_INFORMATION, PROCESS_QUERY_INFORMATION, PROCESS_SYNCHRONIZE,
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST, STARTUPINFOEXW, STARTUPINFOW,
    };
    use windows::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime;

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(
            process: HANDLE,
            class: u32,
            info: *mut c_void,
            len: u32,
            ret: *mut u32,
        ) -> i32;
    }

    /// `ProcessDebugPort`: non-zero when a debugger is attached.
    const PROCESS_DEBUG_PORT: u32 = 7;
    /// `ProcessDebugObjectHandle`.
    const PROCESS_DEBUG_OBJECT: u32 = 30;
    /// `ProcessDebugFlags`: 0 means "debugged"; 1 means "no debugger".
    const PROCESS_DEBUG_FLAGS: u32 = 31;

    /// Whether the *current* process has a debugger attached.
    ///
    /// Three independent kernel-side sources are checked, because each can be
    /// absent in a different situation: the debug port is populated by classic
    /// attach, the debug object handle exists for debugger-created processes,
    /// and the flags word is zeroed whenever a debug object is present. The PEB
    /// `BeingDebugged` byte is also read, since `DebugActiveProcess` sets it.
    fn self_is_debugged() -> bool {
        use windows::Win32::System::Threading::GetCurrentProcess;
        let me = unsafe { GetCurrentProcess() };

        let mut port: usize = 0;
        let mut obj: usize = 0;
        let mut flags: u32 = 1;
        let mut ret = 0u32;
        // SAFETY: pseudo-handle is always valid; each out-buffer is sized for
        // its information class.
        let (port, obj, flags) = unsafe {
            let st_port = NtQueryInformationProcess(
                me,
                PROCESS_DEBUG_PORT,
                &mut port as *mut usize as *mut c_void,
                std::mem::size_of::<usize>() as u32,
                &mut ret,
            );
            let st_obj = NtQueryInformationProcess(
                me,
                PROCESS_DEBUG_OBJECT,
                &mut obj as *mut usize as *mut c_void,
                std::mem::size_of::<usize>() as u32,
                &mut ret,
            );
            let st_flags = NtQueryInformationProcess(
                me,
                PROCESS_DEBUG_FLAGS,
                &mut flags as *mut u32 as *mut c_void,
                std::mem::size_of::<u32>() as u32,
                &mut ret,
            );
            (
                if st_port >= 0 { port } else { 0 },
                if st_obj >= 0 { obj } else { 0 },
                if st_flags >= 0 { flags } else { 1 },
            )
        };

        // PEB.BeingDebugged: PEB at gs:[0x60], flag at +0x02.
        //
        // Reading gs:[0x62] directly would be wrong -- that is part of the PEB
        // pointer itself, not the flag (this was FLAW-01).
        let being_debugged: u8;
        // SAFETY: gs:[0x60] is the TEB's PEB pointer on x86-64 Windows, and
        // +0x02 is the BeingDebugged byte.
        unsafe {
            std::arch::asm!(
                "mov {peb}, gs:[0x60]",
                "mov {out}, byte ptr [{peb} + 0x02]",
                peb = out(reg) _,
                out = out(reg_byte) being_debugged,
                options(nostack, preserves_flags)
            );
        }

        port != 0 || obj != 0 || flags == 0 || being_debugged != 0
    }

    /// Whether this thread has armed hardware breakpoints.
    ///
    /// Hardware breakpoints are the classic way to trace a supervisor: they
    /// leave no debug port, no debug object, and no PEB flag, so every check in
    /// [`self_is_debugged`] passes while `Dr0..Dr3` silently stop execution.
    ///
    /// A clean thread has `Dr7 == 0`. This guardian never arms DRx for its own
    /// use -- unlike the protected process, which uses a TinyVM heartbeat in
    /// `Dr0` -- so any non-zero `Dr7`, any populated `Dr0..Dr3`, or `Dr7.GD`
    /// (the "general detect" bit, which fires on any debug-register access) is
    /// treated as hostile.
    fn self_has_hw_breakpoints() -> bool {
        use windows::Win32::System::Diagnostics::Debug::{
            GetThreadContext, CONTEXT, CONTEXT_DEBUG_REGISTERS_AMD64,
        };
        use windows::Win32::System::Threading::GetCurrentThread;

        // `GetThreadContext` requires the CONTEXT buffer to be 16-byte aligned
        // (the Windows SDK declares `DECLSPEC_ALIGN(16)`), but the `windows`
        // crate's CONTEXT only promises 8. Passing it directly fails with
        // `ERROR_NOACCESS` depending on stack layout, so the buffer is forced
        // to the alignment the API actually requires.
        #[repr(C, align(16))]
        struct AlignedContext(CONTEXT);

        let mut ctx = AlignedContext(CONTEXT::default());
        ctx.0.ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64;
        // SAFETY: pseudo-handle is valid, and the buffer is a correctly sized,
        // 16-byte aligned CONTEXT with debug registers requested.
        let ok = unsafe { GetThreadContext(GetCurrentThread(), &mut ctx.0) }.is_ok();
        if !ok {
            // Cannot tell: report hostile rather than silently clean. A failure
            // here means the thread is already under someone else's control, or
            // the context was rejected -- neither is a quiet state.
            return true;
        }
        let ctx = ctx.0;
        let armed = ctx.Dr7 != 0 || ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0;
        armed || (ctx.Dr7 & 0x2000) != 0
    }

    /// Whether the guardian's own image is trustworthy.
    ///
    /// `required_signer` is `None` when the parent configured no signer, which
    /// keeps unsigned development builds usable. A *present but broken*
    /// signature is always rejected, because that is evidence of tampering
    /// rather than of an unconfigured build.
    fn self_image_is_trusted(required_signer: Option<[u8; 20]>) -> bool {
        use crate::protector::authenticode::{SignaturePolicy, SignatureVerdict};

        let policy = required_signer.map(SignaturePolicy::require_signer);
        match crate::protector::authenticode::inspect_current_image(policy.as_ref()) {
            SignatureVerdict::Invalid => false,
            v => v.is_trusted(policy.as_ref()),
        }
    }

    /// Whether this process currently has a populated debug port.
    ///
    /// Used to report the *actual* protection level rather than the requested
    /// one: in Guarded mode the guardian's attach is asynchronous, so claiming
    /// "guarded" before verifying would be exactly the kind of silent
    /// overstatement this API is meant to remove.
    pub fn self_has_debug_port() -> bool {
        use windows::Win32::System::Threading::GetCurrentProcess;
        let mut port: usize = 0;
        let mut ret = 0u32;
        // SAFETY: pseudo-handle is always valid; the out-buffer is sized for
        // this information class.
        let st = unsafe {
            NtQueryInformationProcess(
                GetCurrentProcess(),
                PROCESS_DEBUG_PORT,
                &mut port as *mut usize as *mut c_void,
                std::mem::size_of::<usize>() as u32,
                &mut ret,
            )
        };
        st >= 0 && port != 0
    }

    /// Monotonic 100ns clock that does not advance while the machine sleeps.
    pub fn unbiased_now() -> u64 {
        let mut t = 0u64;
        // SAFETY: `t` is a valid out-pointer; the call has no other preconditions.
        unsafe {
            let _ = QueryUnbiasedInterruptTime(&mut t);
        }
        t
    }

    /// Wall-clock time in 100ns since 1601, used only for identity binding.
    pub fn filetime_now() -> u64 {
        // SAFETY: no preconditions; the call returns a value type.
        let ft = unsafe { GetSystemTimeAsFileTime() };
        ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64
    }

    /// Identifies the current boot.
    ///
    /// `QueryUnbiasedInterruptTime` is measured from boot, so subtracting it
    /// from wall-clock time yields a stable per-boot constant. A lease minted
    /// before a reboot therefore cannot validate after one.
    fn boot_id() -> u64 {
        filetime_now().wrapping_sub(unbiased_now())
    }

    /// Creation time of the current process, in 100ns since 1601.
    ///
    /// PID alone is forgeable by starting a process with a recycled pid; the
    /// creation time is not.
    pub(super) fn process_created(handle: HANDLE) -> u64 {
        use windows::Win32::Foundation::FILETIME;
        use windows::Win32::System::Threading::GetProcessTimes;
        let (mut c, mut e, mut k, mut u) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        // SAFETY: all four out-pointers are valid; `handle` has query rights.
        let ok = unsafe { GetProcessTimes(handle, &mut c, &mut e, &mut k, &mut u) };
        if ok.is_err() {
            return 0;
        }
        ((c.dwHighDateTime as u64) << 32) | c.dwLowDateTime as u64
    }

    /// Per-run HMAC key: hardware entropy mixed with the process id and a
    /// stack address, so two runs never share a key.
    fn derive_run_key() -> [u8; 32] {
        use crate::protector::hardware_entropy::get_hardware_entropy;
        use crate::protector::seed_orchestrator::get_dynamic_seed;
        use crate::protector::verification::sha256;

        let mut material = [0u8; 16];
        material[0..4].copy_from_slice(&get_dynamic_seed().to_le_bytes());
        material[4..8].copy_from_slice(&get_hardware_entropy().to_le_bytes());
        let stack = std::process::id() as u64 ^ (&material as *const _ as usize as u64);
        material[8..16].copy_from_slice(&stack.to_le_bytes());
        sha256(&material)
    }

    const ARG_ROLE: &str = "--fdbg-guardian";
    /// Present when the guardian should own the target's debug port.
    const ARG_GUARDED: &str = "--fdbg-guarded";
    /// Optional signer thumbprint (40 hex chars) the guardian must verify itself against.
    const ARG_SIGNER: &str = "--fdbg-signer";

    /// Whether this process was launched as a guardian.
    ///
    /// Handles are passed on the command line rather than through the
    /// environment: mutating the parent's environment is process-global and
    /// racy when the caller has other threads.
    pub fn guardian_requested() -> bool {
        std::env::args().any(|a| a == ARG_ROLE)
    }

    /// Guardian-side entry point. Call this as early as possible in `main`.
    ///
    /// Returns `true` if this process was the guardian and has now finished
    /// (the caller should exit).
    pub fn run_guardian_if_requested() -> bool {
        if !guardian_requested() {
            return false;
        }
        guardian_loop();
        true
    }

    fn guardian_args() -> Option<(usize, usize, usize, u64)> {
        let args: Vec<String> = std::env::args().collect();
        let idx = args.iter().position(|a| a == ARG_ROLE)?;
        let map = args.get(idx + 1)?.parse().ok()?;
        let target = args.get(idx + 2)?.parse().ok()?;
        let pipe = args.get(idx + 3)?.parse().ok()?;
        let generation = args.get(idx + 4).and_then(|g| g.parse().ok()).unwrap_or(1);
        Some((map, target, pipe, generation))
    }

    /// Parses the optional `--fdbg-signer <40 hex chars>` argument.
    ///
    /// Passed on the command line like the handles, so it needs no extra
    /// channel; it is a public thumbprint, not a secret.
    fn guardian_required_signer() -> Option<[u8; 20]> {
        let args: Vec<String> = std::env::args().collect();
        let idx = args.iter().position(|a| a == ARG_SIGNER)?;
        let hex = args.get(idx + 1)?;
        if hex.len() != 40 {
            return None;
        }
        let mut out = [0u8; 20];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(out)
    }

    /// Drains debug events for the attached target.
    ///
    /// A debugger that stops calling `ContinueDebugEvent` freezes the target,
    /// so this must run on its own thread from attach until detach.
    fn debug_event_pump() {
        use windows::Win32::Foundation::{DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED};
        use windows::Win32::System::Diagnostics::Debug::{
            ContinueDebugEvent, WaitForDebugEvent, DEBUG_EVENT, EXCEPTION_DEBUG_EVENT,
            EXIT_PROCESS_DEBUG_EVENT,
        };

        // The very first breakpoint is the attach notification, not a program
        // exception: the target has no handler for it, so passing it through
        // (`DBG_EXCEPTION_NOT_HANDLED`) would terminate the target. Every later
        // exception is passed through so the target's own VEH still runs.
        let mut seen_initial_breakpoint = false;
        loop {
            let mut event: DEBUG_EVENT = unsafe { std::mem::zeroed() };
            if unsafe { WaitForDebugEvent(&mut event, u32::MAX) }.is_err() {
                return;
            }
            let status = if event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT {
                let code = unsafe { event.u.Exception.ExceptionRecord.ExceptionCode };
                let is_breakpoint = code == windows::Win32::Foundation::EXCEPTION_BREAKPOINT;
                if is_breakpoint && !seen_initial_breakpoint {
                    seen_initial_breakpoint = true;
                    DBG_CONTINUE
                } else {
                    DBG_EXCEPTION_NOT_HANDLED
                }
            } else {
                DBG_CONTINUE
            };
            let exiting = event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT;
            // SAFETY: the event we just received is the one being continued.
            unsafe {
                let _ = ContinueDebugEvent(event.dwProcessId, event.dwThreadId, status);
            }
            if exiting {
                return;
            }
        }
    }

    fn guardian_loop() {
        let Some((map_raw, target_raw, pipe_raw, generation)) = guardian_args() else {
            return;
        };

        let map = HANDLE(map_raw as isize);
        let target = HANDLE(target_raw as isize);
        let pipe = HANDLE(pipe_raw as isize);

        // One-time key handoff: the parent writes 32 bytes then closes its end,
        // so the key never lands in the shared block where it could be read.
        let mut key = [0u8; 32];
        let mut read = 0u32;
        // SAFETY: pipe handle is inherited and only we hold the read end.
        let ok = unsafe { ReadFile(pipe, Some(&mut key), Some(&mut read), None) };
        // SAFETY: pipe is no longer needed after reading the key.
        unsafe {
            let _ = CloseHandle(pipe);
        }
        if ok.is_err() || read as usize != 32 {
            // SAFETY: close inherited handles on early exit.
            unsafe {
                let _ = CloseHandle(map);
                let _ = CloseHandle(target);
            }
            return;
        }
        // SAFETY: inherited mapping handle, valid in this process.
        let view = unsafe { MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, FRAME_SIZE) };
        let base = view.Value as *mut u8;
        if base.is_null() {
            // SAFETY: close inherited handles on early exit.
            unsafe {
                let _ = CloseHandle(map);
                let _ = CloseHandle(target);
            }
            return;
        }

        let guarded = std::env::args().any(|a| a == ARG_GUARDED);
        // Optional signer requirement, passed by the parent as 20 hex bytes.
        let required_signer = guardian_required_signer();

        let mut seq: u64 = 0;
        loop {
            // Stop when the target exits: no point leasing to a dead process.
            // SAFETY: `target` is an inherited handle to the monitored process.
            let wait = unsafe { WaitForSingleObject(target, 0) };
            let alive = wait == WAIT_TIMEOUT;

            let mut status = 0u32;
            if alive {
                status |= STATUS_TARGET_ALIVE;
                let mut port: usize = 0;
                let mut ret = 0u32;
                // SAFETY: out-buffers are sized for the query class.
                let st = unsafe {
                    NtQueryInformationProcess(
                        target,
                        PROCESS_DEBUG_PORT,
                        &mut port as *mut usize as *mut c_void,
                        std::mem::size_of::<usize>() as u32,
                        &mut ret,
                    )
                };
                // In Guarded mode the port *should* be populated -- by this
                // guardian. Reporting it as an anomaly would make every guarded
                // lease degraded and train callers to ignore the bit. What
                // matters there is that this guardian still owns it, which is
                // covered by kill-on-exit and by the guardian's self-audit.
                if st >= 0 && port != 0 && !guarded {
                    status |= STATUS_DEBUG_PORT;
                }
                let mut obj: usize = 0;
                // SAFETY: as above.
                let st2 = unsafe {
                    NtQueryInformationProcess(
                        target,
                        PROCESS_DEBUG_OBJECT,
                        &mut obj as *mut usize as *mut c_void,
                        std::mem::size_of::<usize>() as u32,
                        &mut ret,
                    )
                };
                // Same reasoning as the debug port above: in Guarded mode this
                // guardian legitimately created the debug object.
                if st2 >= 0 && obj != 0 && !guarded {
                    status |= STATUS_DEBUG_PORT;
                }
            }

            // The guardian audits *itself* every round. This is the only place
            // that can notice a debugger attached to the supervisor rather than
            // to the supervised process, which is the natural way to trace a
            // watchdog: leave the target's debug port alone and instrument the
            // witness instead.
            if self_is_debugged() {
                status |= STATUS_GUARDIAN_DEBUGGED;
            }
            if self_has_hw_breakpoints() {
                status |= STATUS_GUARDIAN_DEBUGGED;
                status |= STATUS_HW_BREAKPOINT;
            }
            if !self_image_is_trusted(required_signer) {
                status |= STATUS_GUARDIAN_UNTRUSTED;
            }

            seq += 2;
            let frame = LeaseFrame {
                seq,
                tick: unbiased_now(),
                generation,
                status,
            };
            // SAFETY: `base` is page-aligned and maps FRAME_SIZE writable bytes.
            unsafe {
                publish_frame_seqlock(base, &frame, &key);
            }

            // Attach only after the first lease is published: attaching freezes
            // the target, so it must never be waiting on a lease we have not
            // written yet.
            if guarded && seq == 2 {
                attach_guarded(target);
            }

            if !alive {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(LEASE_PERIOD_MS));
        }

        // SAFETY: unmap view and close inherited handles cleanly on exit.
        unsafe {
            let _ = UnmapViewOfFile(view);
            let _ = CloseHandle(map);
            let _ = CloseHandle(target);
        }
    }

    /// Takes the target's debug port and arms kill-on-exit.
    ///
    /// This is the one enforcement an attacker cannot patch out of user mode:
    /// with `DebugSetProcessKillOnExit(TRUE)` the kernel terminates the target
    /// when this guardian exits, however it exits.
    ///
    /// Attach and the event loop must run on the *same* thread: Windows
    /// delivers debug events only to the thread that called
    /// `DebugActiveProcess`. Attaching here and waiting elsewhere leaves the
    /// target frozen forever, so the whole sequence lives in the worker.
    fn attach_guarded(target: HANDLE) {
        use windows::Win32::System::Threading::GetProcessId;
        // SAFETY: `target` is an inherited handle with query rights.
        let target_pid = unsafe { GetProcessId(target) };
        std::thread::spawn(move || {
            use windows::Win32::System::Diagnostics::Debug::{
                DebugActiveProcess, DebugSetProcessKillOnExit,
            };
            // SAFETY: attaching to the target we were handed; failure is
            // non-fatal and simply downgrades us to MonitorOnly.
            unsafe {
                if DebugActiveProcess(target_pid).is_ok() {
                    let _ = DebugSetProcessKillOnExit(windows::Win32::Foundation::TRUE);
                    debug_event_pump();
                }
            }
        });
    }

    /// What the parent sees when it checks the lease.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct GuardianStatus {
        pub quiet: bool,
        pub generation: u64,
    }

    /// How strongly a process is currently protected.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ProtectionLevel {
        /// A guardian owns the debug port: attach is blocked and the kernel
        /// kills this process if the guardian dies.
        Guarded,
        /// A guardian witnesses this process but does not hold its debug port.
        Monitored,
        /// No guardian: CI, a safe development environment, or a platform
        /// refusal. Protection is knowingly reduced, never silently assumed.
        Unwitnessed,
    }

    /// Owns the guardian and hands out the lease-bound working key.
    ///
    /// This is the ergonomic surface: it is impossible to forget to register
    /// the guardian as a legitimate debugger, or to check the lease before
    /// deriving a key, because the type does both.
    pub struct GuardianSession {
        link: Option<GuardianLink>,
        level: ProtectionLevel,
        /// Process-local key used only when [`ProtectionLevel::Unwitnessed`],
        /// so CI and unit tests still function without pretending to be
        /// protected.
        local_key: [u8; 32],
    }

    impl GuardianSession {
        /// Attaches a guardian if the environment warrants one.
        ///
        /// Never fails: in CI, in a safe development environment, or when the
        /// platform refuses, the session is simply [`ProtectionLevel::Unwitnessed`].
        pub fn attach() -> Self {
            Self::attach_with_signer(None)
        }

        pub(crate) fn attach_with_signer(required_signer: Option<[u8; 20]>) -> Self {
            // Per-session nonce: `derive_run_key` is deterministic within a
            // process, so without this two independent sessions would share a
            // key and one could decode the other's data.
            let local_key = {
                use std::sync::atomic::{AtomicU64, Ordering};
                static NEXT: AtomicU64 = AtomicU64::new(1);
                let n = NEXT.fetch_add(1, Ordering::SeqCst);
                let mut material = [0u8; 40];
                material[0..32].copy_from_slice(&derive_run_key());
                material[32..40].copy_from_slice(&n.to_le_bytes());
                crate::protector::verification::sha256(&material)
            };
            if guardian_requested() || is_ci_or_dev() {
                return Self {
                    link: None,
                    level: ProtectionLevel::Unwitnessed,
                    local_key,
                };
            }
            let guarded_link = match required_signer {
                Some(tp) => GuardianLink::spawn_guarded_with_signer(tp),
                None => GuardianLink::spawn_guarded(),
            };
            if let Some(link) = guarded_link {
                link.register_as_legitimate_debugger();
                let level = if wait_for_debug_port(std::time::Duration::from_millis(500)) {
                    ProtectionLevel::Guarded
                } else {
                    // The guardian runs but never took the port: report what is
                    // true, not what was asked for.
                    ProtectionLevel::Monitored
                };
                return Self {
                    link: Some(link),
                    level,
                    local_key,
                };
            }
            let monitor_link = match required_signer {
                Some(tp) => GuardianLink::spawn_with_signer(tp),
                None => GuardianLink::spawn(),
            };
            if let Some(link) = monitor_link {
                link.register_as_legitimate_debugger();
                return Self {
                    link: Some(link),
                    level: ProtectionLevel::Monitored,
                    local_key,
                };
            }
            Self {
                link: None,
                level: ProtectionLevel::Unwitnessed,
                local_key,
            }
        }

        pub fn level(&self) -> ProtectionLevel {
            self.level
        }

        /// The key to encrypt/decrypt with.
        ///
        /// While witnessed this is an HMAC over the session identity and the
        /// live lease, so it changes if the guardian dies. When unwitnessed
        /// (CI/dev only) it is a process-local secret, which keeps tests
        /// working without pretending a guardian exists.
        pub fn working_key(&mut self) -> GuardedKey {
            match self.link.as_mut() {
                Some(link) => link.working_key(),
                None => Ok(self.local_key),
            }
        }

        /// Whether the guardian is alive and reporting a clean lease.
        pub fn check(&mut self) -> Result<GuardianStatus, LeaseError> {
            match self.link.as_mut() {
                Some(link) => link.check(),
                None => Err(LeaseError::Empty),
            }
        }

        /// The underlying link, for callers that need to terminate or inspect
        /// the guardian.
        pub fn link(&mut self) -> Option<&mut GuardianLink> {
            self.link.as_mut()
        }
    }

    fn is_ci_or_dev() -> bool {
        crate::protector::is_ci_environment()
            || crate::protector::anti_debug::is_safe_development_environment()
    }

    /// Polls until this process has a debug port, or the budget elapses.
    fn wait_for_debug_port(budget: std::time::Duration) -> bool {
        let deadline = std::time::Instant::now() + budget;
        while std::time::Instant::now() < deadline {
            if self_has_debug_port() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        self_has_debug_port()
    }

    /// Parent-side handle to the guardian and its lease.
    pub struct GuardianLink {
        map: HANDLE,
        target: HANDLE,
        process: HANDLE,
        base: *mut u8,
        key: [u8; 32],
        validator: LeaseValidator,
        generation: u64,
        guardian_pid: u64,
        guardian_created: u64,
        target_pid: u64,
        boot_id: u64,
        target_created: u64,
    }

    // The raw HANDLEs and mapping pointer are owned by this struct and only
    // used from the owning thread; moving it between threads is sound because
    // no aliasing handle is duplicated.
    unsafe impl Send for GuardianLink {}

    impl GuardianLink {
        /// Spawns a guardian for the current process (MonitorOnly mode).
        ///
        /// Returns `None` if the platform refuses (for example in a sandboxed
        /// CI runner); callers must treat `None` as "no watchdog", not as
        /// "compromised".
        pub fn spawn() -> Option<Self> {
            let exe = std::env::current_exe().ok()?;
            Self::spawn_with_exe(&exe)
        }

        /// Spawns a guardian that owns this process's debug port (Guarded mode).
        ///
        /// This is the strongest enforcement available in user mode: while the
        /// guardian lives, no other debugger can attach; and because the
        /// guardian sets `DebugSetProcessKillOnExit`, the kernel terminates
        /// this process when the guardian dies. An attacker who kills the
        /// watchdog therefore kills the application.
        ///
        /// The cost is that this process *is* being debugged, so
        /// [`crate::protector::anti_debug`] sensors will report a debug port
        /// until the guardian is recognized as legitimate.
        pub fn spawn_guarded() -> Option<Self> {
            let exe = std::env::current_exe().ok()?;
            Self::spawn_inner(&exe, true, None)
        }

        /// [`Self::spawn_guarded`] with a required signer thumbprint.
        ///
        /// The guardian verifies its *own* image against `signer` every lease
        /// round and reports [`STATUS_GUARDIAN_UNTRUSTED`] if it does not match.
        /// A guardian that cannot vouch for itself is not a witness worth
        /// trusting, so the parent's lease degrades.
        pub fn spawn_guarded_with_signer(signer: [u8; 20]) -> Option<Self> {
            let exe = std::env::current_exe().ok()?;
            Self::spawn_inner(&exe, true, Some(signer))
        }

        /// [`Self::spawn`] with a required signer thumbprint.
        pub(crate) fn spawn_with_signer(signer: [u8; 20]) -> Option<Self> {
            let exe = std::env::current_exe().ok()?;
            Self::spawn_inner(&exe, false, Some(signer))
        }

        /// [`Self::spawn_guarded`] against an explicit guardian executable.
        pub fn spawn_guarded_with_exe(exe: &std::path::Path) -> Option<Self> {
            Self::spawn_inner(exe, true, None)
        }

        /// [`Self::spawn`] against an explicit guardian executable.
        ///
        /// Exposed so the verification suite can drive the real plumbing
        /// (inherited handles, key pipe, process lifetime) with a helper
        /// binary instead of the production entry point.
        pub fn spawn_with_exe(exe: &std::path::Path) -> Option<Self> {
            Self::spawn_inner(exe, false, None)
        }

        fn spawn_inner(
            exe: &std::path::Path,
            guarded: bool,
            required_signer: Option<[u8; 20]>,
        ) -> Option<Self> {
            // SAFETY: standard Win32 object creation; handles are checked below.
            unsafe {
                let sa = SECURITY_ATTRIBUTES {
                    nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                    lpSecurityDescriptor: std::ptr::null_mut(),
                    bInheritHandle: windows::Win32::Foundation::TRUE,
                };

                let map = CreateFileMappingW(
                    HANDLE::default(),
                    Some(&sa),
                    PAGE_READWRITE,
                    0,
                    FRAME_SIZE as u32,
                    windows::core::PCWSTR::null(),
                )
                .ok()?;
                let view = MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, FRAME_SIZE);
                let base = view.Value as *mut u8;
                if base.is_null() {
                    let _ = CloseHandle(map);
                    return None;
                }

                // Inheritable read end of the key pipe.
                let mut key_read = HANDLE::default();
                let mut key_write = HANDLE::default();
                if CreatePipe(&mut key_read, &mut key_write, Some(&sa), 0).is_err() {
                    let _ = UnmapViewOfFile(view);
                    let _ = CloseHandle(map);
                    return None;
                }

                let pid = GetCurrentProcessId();
                let target =
                    match OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SYNCHRONIZE, true, pid) {
                        Ok(h) => h,
                        Err(_) => {
                            let _ = UnmapViewOfFile(view);
                            let _ = CloseHandle(map);
                            let _ = CloseHandle(key_read);
                            let _ = CloseHandle(key_write);
                            return None;
                        }
                    };

                // Only these three handles cross the boundary.
                let mut inherited: [HANDLE; 3] = [map, target, key_read];
                let mut attr_size = 0usize;
                let _ = InitializeProcThreadAttributeList(
                    LPPROC_THREAD_ATTRIBUTE_LIST(std::ptr::null_mut()),
                    1,
                    0,
                    &mut attr_size,
                );
                let mut attr_buf = vec![0u8; attr_size.max(1)];
                let attr_list = LPPROC_THREAD_ATTRIBUTE_LIST(attr_buf.as_mut_ptr() as *mut c_void);
                if InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size).is_err() {
                    let _ = UnmapViewOfFile(view);
                    let _ = CloseHandle(map);
                    let _ = CloseHandle(key_read);
                    let _ = CloseHandle(key_write);
                    let _ = CloseHandle(target);
                    return None;
                }
                let upd = UpdateProcThreadAttribute(
                    attr_list,
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    Some(inherited.as_mut_ptr() as *const c_void),
                    std::mem::size_of::<[HANDLE; 3]>(),
                    None,
                    None,
                );

                // Each spawned guardian gets a fresh incarnation number, so a
                // lease from a previous guardian cannot be replayed into this
                // session: `LeaseValidator` rejects any generation that goes
                // backwards. A constant here would make that check inert.
                let generation = {
                    use std::sync::atomic::{AtomicU64, Ordering};
                    static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);
                    NEXT_GENERATION.fetch_add(1, Ordering::SeqCst)
                };
                let guarded_arg = if guarded {
                    format!(" {ARG_GUARDED}")
                } else {
                    String::new()
                };
                let signer_arg = match required_signer {
                    Some(tp) => {
                        let mut hex = String::with_capacity(40);
                        for b in tp {
                            hex.push_str(&format!("{b:02x}"));
                        }
                        format!(" {ARG_SIGNER} {hex}")
                    }
                    None => String::new(),
                };
                let mut cmdline: Vec<u16> = format!(
                    "\"{}\" {ARG_ROLE} {} {} {} {}{}{}",
                    exe.display(),
                    map.0 as usize,
                    target.0 as usize,
                    key_read.0 as usize,
                    generation,
                    guarded_arg,
                    signer_arg
                )
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();

                let mut si = STARTUPINFOEXW::default();
                si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
                si.lpAttributeList = attr_list;
                let mut pi = PROCESS_INFORMATION::default();

                let spawned = upd.is_ok()
                    && CreateProcessW(
                        None,
                        PWSTR(cmdline.as_mut_ptr()),
                        None,
                        None,
                        true,
                        EXTENDED_STARTUPINFO_PRESENT,
                        None,
                        None,
                        &si.StartupInfo as *const STARTUPINFOW,
                        &mut pi,
                    )
                    .is_ok();

                DeleteProcThreadAttributeList(attr_list);
                if !spawned {
                    let _ = UnmapViewOfFile(view);
                    let _ = CloseHandle(map);
                    let _ = CloseHandle(key_read);
                    let _ = CloseHandle(key_write);
                    let _ = CloseHandle(target);
                    return None;
                }

                // Hand the key over exactly once, then drop the write end.
                let key = derive_run_key();
                let mut written = 0u32;
                let _ = WriteFile(key_write, Some(&key), Some(&mut written), None);
                let _ = CloseHandle(key_write);
                let _ = CloseHandle(key_read);
                let _ = CloseHandle(pi.hThread);

                Some(Self {
                    map,
                    target,
                    process: pi.hProcess,
                    base,
                    key,
                    validator: LeaseValidator::default(),
                    generation,
                    guardian_pid: pi.dwProcessId as u64,
                    guardian_created: process_created(pi.hProcess),
                    target_pid: pid as u64,
                    boot_id: boot_id(),
                    target_created: process_created(target),
                })
            }
        }

        /// Whether the guardian process is still running.
        pub fn guardian_alive(&self) -> bool {
            // SAFETY: `process` is a live handle owned by `self`.
            unsafe { WaitForSingleObject(self.process, 0) == WAIT_TIMEOUT }
        }

        /// Kills the guardian process.
        ///
        /// Only for tests and for orderly shutdown; production code should let
        /// the guardian exit on its own when the target dies.
        pub fn terminate_guardian(&self) {
            // SAFETY: `process` is a live handle with terminate rights.
            unsafe {
                let _ = windows::Win32::System::Threading::TerminateProcess(self.process, 1);
                let _ = WaitForSingleObject(self.process, 5_000);
            }
        }

        /// Reads and validates the current lease.
        pub fn check(&mut self) -> Result<GuardianStatus, LeaseError> {
            let frame = self.read_frame()?;
            Ok(GuardianStatus {
                quiet: frame.status & STATUS_DEGRADED_MASK == 0,
                generation: frame.generation,
            })
        }

        /// Reads, validates and *binds* the current lease into a working key.
        ///
        /// This is the real dependency: the returned key is an HMAC over the
        /// session identity and every byte of the frame. If the guardian is
        /// dead, the frame is stale, or any byte was altered, the `Err`
        /// variant carries unrelated garbage -- there is no path that falls
        /// back to the previous key.
        pub fn working_key(&mut self) -> GuardedKey {
            let identity = self.identity();
            let outcome = self.read_frame();
            guarded_key(&self.key, &identity, outcome)
        }

        /// The session identity folded into every working key.
        pub fn identity(&self) -> SessionIdentity {
            SessionIdentity {
                guardian_pid: self.guardian_pid,
                target_pid: self.target_pid,
                boot_id: self.boot_id,
                target_created: self.target_created,
                generation: self.generation,
            }
        }

        /// Registers this guardian as the legitimate debugger of this process.
        ///
        /// In Guarded mode the process *is* being debugged -- by its own
        /// guardian -- so the anti-debug sensors would otherwise flag it. The
        /// exemption is keyed on the guardian's pid *and* its creation time,
        /// both re-read from the kernel at check time: an attacker who tries to
        /// reuse this path has to occupy both values, which pid recycling alone
        /// does not give them.
        pub fn register_as_legitimate_debugger(&self) {
            legit_guardian::install(self.guardian_pid, self.guardian_created);
        }
        fn read_frame(&mut self) -> Result<LeaseFrame, LeaseError> {
            if !self.guardian_alive() {
                return Err(LeaseError::Stale);
            }
            // SAFETY: `self.base` is page-aligned and maps FRAME_SIZE readable bytes for our lifetime.
            let frame = unsafe { read_frame_seqlock(self.base as *const u8, &self.key)? };
            self.validator.validate(frame, unbiased_now())?;
            Ok(frame)
        }
    }

    impl Drop for GuardianLink {
        fn drop(&mut self) {
            // SAFETY: each handle is closed exactly once, here.
            unsafe {
                let _ = UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: self.base as *mut c_void,
                });
                let _ = CloseHandle(self.map);
                let _ = CloseHandle(self.target);
                let _ = CloseHandle(self.process);
            }
        }
    }
}

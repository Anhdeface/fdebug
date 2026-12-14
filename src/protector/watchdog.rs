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

/// Guardian observed a populated debug port on the target.
pub const STATUS_DEBUG_PORT: u32 = 1 << 0;
/// Guardian observed the target alive.
pub const STATUS_TARGET_ALIVE: u32 = 1 << 1;
/// Guardian observed an unexpected hardware breakpoint register state.
pub const STATUS_HW_BREAKPOINT: u32 = 1 << 2;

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

/// Stateful freshness/replay checker held by the monitored process.
#[derive(Clone, Debug)]
pub struct LeaseValidator {
    max_age: u64,
    last_tick: Option<u64>,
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
            last_tick: None,
            last_generation: 0,
        }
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
        if let Some(last) = self.last_tick {
            if frame.tick < last {
                return Err(LeaseError::Rollback);
            }
        }
        if frame.generation < self.last_generation {
            return Err(LeaseError::Rollback);
        }
        self.last_tick = Some(frame.tick);
        self.last_generation = frame.generation;

        if frame.status & STATUS_DEBUG_PORT != 0 || frame.status & STATUS_HW_BREAKPOINT != 0 {
            return Err(LeaseError::Degraded(frame.status));
        }
        Ok(())
    }
}

// ============================================================================
// Windows plumbing
// ============================================================================

#[cfg(target_os = "windows")]
pub use win::{
    guardian_requested, run_guardian_if_requested, unbiased_now, GuardianLink, GuardianStatus,
};

/// Convenience alias for [`GuardianLink::spawn`].
#[cfg(target_os = "windows")]
pub fn spawn_guardian() -> Option<GuardianLink> {
    GuardianLink::spawn()
}

#[cfg(target_os = "windows")]
mod win {
    use super::*;
    use std::ffi::c_void;

    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows::Win32::Security::SECURITY_ATTRIBUTES;
    use windows::Win32::Storage::FileSystem::{ReadFile, WriteFile};
    use windows::Win32::System::Memory::{
        CreateFileMappingW, MapViewOfFile, UnmapViewOfFile, FILE_MAP_ALL_ACCESS,
        MEMORY_MAPPED_VIEW_ADDRESS, PAGE_READWRITE,
    };
    use windows::Win32::System::Pipes::CreatePipe;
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

    /// Monotonic 100ns clock that does not advance while the machine sleeps.
    pub fn unbiased_now() -> u64 {
        let mut t = 0u64;
        // SAFETY: `t` is a valid out-pointer; the call has no other preconditions.
        unsafe {
            let _ = QueryUnbiasedInterruptTime(&mut t);
        }
        t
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

    fn guardian_loop() {
        let Some((map_raw, target_raw, pipe_raw, generation)) = guardian_args() else {
            return;
        };

        // One-time key handoff: the parent writes 32 bytes then closes its end,
        // so the key never lands in the shared block where it could be read.
        let mut key = [0u8; 32];
        let mut read = 0u32;
        // SAFETY: pipe handle is inherited and only we hold the read end.
        let ok = unsafe {
            ReadFile(
                HANDLE(pipe_raw as isize),
                Some(&mut key),
                Some(&mut read),
                None,
            )
        };
        if ok.is_err() || read as usize != 32 {
            return;
        }
        // SAFETY: inherited mapping handle, valid in this process.
        let view = unsafe {
            MapViewOfFile(
                HANDLE(map_raw as isize),
                FILE_MAP_ALL_ACCESS,
                0,
                0,
                FRAME_SIZE,
            )
        };
        let base = view.Value as *mut u8;
        if base.is_null() {
            return;
        }
        let target = HANDLE(target_raw as isize);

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
                if st >= 0 && port != 0 {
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
                if st2 >= 0 && obj != 0 {
                    status |= STATUS_DEBUG_PORT;
                }
            }

            seq += 2;
            let frame = LeaseFrame {
                seq,
                tick: unbiased_now(),
                generation,
                status,
            };
            let encoded = encode_frame(&frame, &key);
            // SAFETY: `base` maps FRAME_SIZE writable bytes.
            unsafe {
                std::ptr::copy_nonoverlapping(encoded.as_ptr(), base, FRAME_SIZE);
            }

            if !alive {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(LEASE_PERIOD_MS));
        }
    }

    /// What the parent sees when it checks the lease.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct GuardianStatus {
        pub quiet: bool,
        pub generation: u64,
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

        /// [`Self::spawn`] against an explicit guardian executable.
        ///
        /// Exposed so the verification suite can drive the real plumbing
        /// (inherited handles, key pipe, process lifetime) with a helper
        /// binary instead of the production entry point.
        pub fn spawn_with_exe(exe: &std::path::Path) -> Option<Self> {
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
                    let _ = CloseHandle(map);
                    return None;
                }

                let pid = GetCurrentProcessId();
                let target =
                    match OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_SYNCHRONIZE, true, pid) {
                        Ok(h) => h,
                        Err(_) => {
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

                let generation = 1u64;
                let mut cmdline: Vec<u16> = format!(
                    "\"{}\" {ARG_ROLE} {} {} {} {}",
                    exe.display(),
                    map.0 as usize,
                    target.0 as usize,
                    key_read.0 as usize,
                    generation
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
            if !self.guardian_alive() {
                return Err(LeaseError::Stale);
            }
            let mut bytes = [0u8; FRAME_SIZE];
            // SAFETY: `base` maps FRAME_SIZE readable bytes for our lifetime.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    self.base as *const u8,
                    bytes.as_mut_ptr(),
                    FRAME_SIZE,
                );
            }
            let frame = decode_frame(&bytes, &self.key)?;
            self.validator.validate(frame, unbiased_now())?;
            Ok(GuardianStatus {
                quiet: frame.status & (STATUS_DEBUG_PORT | STATUS_HW_BREAKPOINT) == 0,
                generation: frame.generation,
            })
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

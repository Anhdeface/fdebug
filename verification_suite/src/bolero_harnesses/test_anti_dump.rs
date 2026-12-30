//! Bolero Property-Based Testing Harness: Anti-Dump & Stealth Traps
//! Target Module: test_anti_dump.rs
//! Covers: F6 (Decoy Guard Pages, Syscall Parsing, Page Alignment, Header Erasure, KUSER Watchdog)

use arbitrary::Arbitrary;
use bolero::check;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use windows::Win32::System::Memory::{
    VirtualAlloc, VirtualFree, VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_RELEASE,
    MEM_RESERVE, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
};

use crate::protector::anti_dump::{
    check_system_liveness_via_kuser, clear_decoy_regions, erase_critical_headers,
    evaluate_kuser_liveness, get_decoy_seq, handle_guard_page_violation, page_align_region,
    parse_ssn_from_stub, protected_virtual_protect, read_decoy_regions_snapshot,
    read_kuser_time_lock_free, register_decoy_region, validate_dos_lfanew, DECOY_REGIONS,
    MAX_DECOY_REGIONS,
};
use crate::protector::decoy_system::init_decoy_system;
use crate::protector::global_state::{
    self, initialize_veh_protection, AddVectoredExceptionHandler, CONTEXT, DIAGNOSTIC_MODE,
    EXCEPTION_POINTERS, EXCEPTION_RECORD, GLOBAL_ENCRYPTION_KEY, GLOBAL_INTEGRITY_HASH,
    GLOBAL_LAST_DECAY_TIME, GLOBAL_SIPHASH_V0, GLOBAL_SIPHASH_V1, GLOBAL_SIPHASH_V2,
    GLOBAL_SIPHASH_V3, GLOBAL_STATE_INITIALIZED, GLOBAL_VIRTUAL_MACHINE_KEY, LAST_VM_HEARTBEAT,
    PENDING_VEH_SUSPICION, POISON_SEED, PRE_INIT_SUSPICION, SUSPICION_SHARDS,
    TRIGGERED_CHECKPOINTS,
};
use crate::protector::pe_integrity::INTEGRITY_TOKEN;
use crate::shims::enhanced_veh_shim::master_veh_handler;
use crate::verus_proofs::anti_dump_decoy_invariants::{
    exec_evaluate_kuser_liveness, exec_page_align_region, exec_release_decoy_write_lock_if_owned,
    exec_validate_dos_lfanew,
};

static ANTI_DUMP_SUITE_MUTEX: &'static std::sync::Mutex<()> =
    crate::bolero_harnesses::isolation::SUITE_STATE_MUTEX_REF;

/// RAII Global-State Isolation Guard for Anti-Dump Bolero harnesses (acquired inside `.for_each`)
struct AntiDumpStateGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
    regions: [(usize, usize); MAX_DECOY_REGIONS],
    last_heartbeat: u64,
    poison_seed: u64,
    enc_key: u8,
    vm_key: u8,
    integrity_hash: u64,
    diagnostic_mode: bool,
    shards: [u32; 128],
    checkpoints: [u32; 8],
    siphash_v0: u64,
    siphash_v1: u64,
    siphash_v2: u64,
    siphash_v3: u64,
    last_decay: u64,
    pre_init: u32,
    pending_veh: u32,
    initialized: bool,
    integrity_token: u64,
    trip_latched: bool,
}

impl AntiDumpStateGuard {
    fn acquire() -> Self {
        let lock = ANTI_DUMP_SUITE_MUTEX
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut regions = [(0usize, 0usize); MAX_DECOY_REGIONS];
        for (i, slot) in DECOY_REGIONS.iter().enumerate() {
            regions[i] = (slot.0.load(Ordering::SeqCst), slot.1.load(Ordering::SeqCst));
        }
        Self {
            _lock: lock,
            regions,
            last_heartbeat: LAST_VM_HEARTBEAT.load(Ordering::SeqCst),
            poison_seed: POISON_SEED.load(Ordering::SeqCst),
            enc_key: GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst),
            vm_key: GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst),
            integrity_hash: GLOBAL_INTEGRITY_HASH.load(Ordering::SeqCst),
            diagnostic_mode: DIAGNOSTIC_MODE.load(Ordering::SeqCst),
            shards: core::array::from_fn(|i| SUSPICION_SHARDS[i].load(Ordering::SeqCst)),
            checkpoints: core::array::from_fn(|i| TRIGGERED_CHECKPOINTS[i].load(Ordering::SeqCst)),
            siphash_v0: GLOBAL_SIPHASH_V0.load(Ordering::SeqCst),
            siphash_v1: GLOBAL_SIPHASH_V1.load(Ordering::SeqCst),
            siphash_v2: GLOBAL_SIPHASH_V2.load(Ordering::SeqCst),
            siphash_v3: GLOBAL_SIPHASH_V3.load(Ordering::SeqCst),
            last_decay: GLOBAL_LAST_DECAY_TIME.load(Ordering::SeqCst),
            pre_init: PRE_INIT_SUSPICION.load(Ordering::SeqCst),
            pending_veh: PENDING_VEH_SUSPICION.load(Ordering::SeqCst),
            initialized: GLOBAL_STATE_INITIALIZED.load(Ordering::SeqCst),
            integrity_token: INTEGRITY_TOKEN.load(Ordering::SeqCst),
            trip_latched: global_state::is_poison_latched(),
        }
    }
}

impl Drop for AntiDumpStateGuard {
    fn drop(&mut self) {
        clear_decoy_regions();
        for &(base, size) in &self.regions {
            if base != 0 && size != 0 {
                let _ = register_decoy_region(base, size);
            }
        }
        LAST_VM_HEARTBEAT.store(self.last_heartbeat, Ordering::SeqCst);
        POISON_SEED.store(self.poison_seed, Ordering::SeqCst);
        GLOBAL_ENCRYPTION_KEY.store(self.enc_key, Ordering::SeqCst);
        GLOBAL_VIRTUAL_MACHINE_KEY.store(self.vm_key, Ordering::SeqCst);
        GLOBAL_INTEGRITY_HASH.store(self.integrity_hash, Ordering::SeqCst);
        DIAGNOSTIC_MODE.store(self.diagnostic_mode, Ordering::SeqCst);
        for (i, &val) in self.shards.iter().enumerate() {
            SUSPICION_SHARDS[i].store(val, Ordering::SeqCst);
        }
        for (i, &val) in self.checkpoints.iter().enumerate() {
            TRIGGERED_CHECKPOINTS[i].store(val, Ordering::SeqCst);
        }
        GLOBAL_SIPHASH_V0.store(self.siphash_v0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V1.store(self.siphash_v1, Ordering::SeqCst);
        GLOBAL_SIPHASH_V2.store(self.siphash_v2, Ordering::SeqCst);
        GLOBAL_SIPHASH_V3.store(self.siphash_v3, Ordering::SeqCst);
        GLOBAL_LAST_DECAY_TIME.store(self.last_decay, Ordering::SeqCst);
        PRE_INIT_SUSPICION.store(self.pre_init, Ordering::SeqCst);
        PENDING_VEH_SUSPICION.store(self.pending_veh, Ordering::SeqCst);
        GLOBAL_STATE_INITIALIZED.store(self.initialized, Ordering::SeqCst);
        INTEGRITY_TOKEN.store(self.integrity_token, Ordering::SeqCst);
        global_state::set_trip_latch_for_tests(self.trip_latched);
    }
}

/// RAII VirtualAlloc Page Guard ensuring committed test pages are always freed
struct VirtualAllocPageGuard {
    ptr: *mut std::ffi::c_void,
}

impl VirtualAllocPageGuard {
    fn alloc_rw(size: usize, protect: u32) -> Option<Self> {
        let ptr = unsafe {
            VirtualAlloc(
                None,
                size,
                MEM_COMMIT | MEM_RESERVE,
                windows::Win32::System::Memory::PAGE_PROTECTION_FLAGS(protect),
            )
        };
        if ptr.is_null() {
            None
        } else {
            Some(Self { ptr })
        }
    }
}

impl Drop for VirtualAllocPageGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                let _ = VirtualFree(self.ptr, 0, MEM_RELEASE);
            }
        }
    }
}

#[derive(Arbitrary, Debug, Clone)]
pub struct GuardRegionEnsemble {
    pub regions: Vec<(usize, usize)>,
    pub fault_address: usize,
    pub exception_code: u32,
}

#[derive(Arbitrary, Debug, Clone)]
pub struct PageAlignmentEnsemble {
    pub base_addr: usize,
    pub size: usize,
}

#[derive(Arbitrary, Debug, Clone)]
pub struct WatchdogEnsemble {
    pub current_time: u64,
    pub last_heartbeat: u64,
    pub is_heavy_load: bool,
    pub uptime_seconds: u64,
}

#[derive(Arbitrary, Debug, Clone)]
pub struct SyscallStubEnsemble {
    pub ssn: u32,
    pub prefix_pad: Vec<u8>,
    pub postfix_pad: Vec<u8>,
    pub stub_offset: u8,
}

// --- Shadow State Machines ---

/// Pure deterministic state model of active decoy guard page memory intervals
#[derive(Debug, Clone)]
pub struct ShadowDecoyRegionTracker {
    pub regions: Vec<(usize, usize)>,
}

impl ShadowDecoyRegionTracker {
    pub fn new(regions: Vec<(usize, usize)>) -> Self {
        Self { regions }
    }

    pub fn is_hit(&self, fault_addr: usize) -> bool {
        self.regions
            .iter()
            .any(|&(base, size)| fault_addr >= base && fault_addr < base.saturating_add(size))
    }
}

/// Pure deterministic state machine of KUSER-based system liveness watchdog
#[derive(Debug, Clone)]
pub struct ShadowLivenessWatchdog {
    pub uptime_seconds: u64,
    pub last_heartbeat: u64,
    pub is_heavy_load: bool,
    pub poison_latched: bool,
}

impl ShadowLivenessWatchdog {
    pub fn new(uptime_seconds: u64, last_heartbeat: u64, is_heavy_load: bool) -> Self {
        Self {
            uptime_seconds,
            last_heartbeat,
            is_heavy_load,
            poison_latched: false,
        }
    }

    pub fn evaluate_time(&mut self, current_time: u64) -> bool {
        if self.uptime_seconds < 10 {
            return false;
        }
        if evaluate_kuser_liveness(current_time, self.last_heartbeat, self.is_heavy_load) {
            self.poison_latched = true;
            true
        } else {
            false
        }
    }
}

// --- Mathematical Reference Implementations matching anti_dump.rs ---

/// Page alignment arithmetic matching `anti_dump::page_align_region`
pub fn ref_page_align_region(addr: usize, size: usize) -> (usize, usize) {
    page_align_region(addr, size)
}

/// Canonical SSN opcode scanner matching `anti_dump::parse_ssn_from_stub`
pub fn ref_parse_ssn_from_stub(stub: &[u8]) -> Option<u32> {
    parse_ssn_from_stub(stub)
}

/// Non-Destructive Synthetic PE Memory Generator
pub fn create_mock_pe_buffer() -> Vec<u8> {
    let mut buf = vec![0u8; 1024];
    // DOS Header: e_magic = 'MZ' (0x5A4D)
    buf[0] = 0x4D;
    buf[1] = 0x5A;
    // e_lfanew at 0x3C points to offset 0x80
    buf[0x3C] = 0x80;

    // NT Signature at 0x80: 'PE\0\0' (0x00004550)
    buf[0x80] = 0x50;
    buf[0x81] = 0x45;

    // OptionalHeader.Magic at 0x80 + 0x18 = 0x98: PE32+ (0x020B)
    buf[0x98] = 0x0B;
    buf[0x99] = 0x02;

    // OptionalHeader.AddressOfEntryPoint at 0x80 + 0x18 + 0x10 = 0xA8
    buf[0xA9] = 0x10;

    // OptionalHeader.SizeOfImage at 0x80 + 0x18 + 0x38 = 0xD0
    buf[0xD1] = 0x40;

    buf
}

/// Surgical PE obfuscator matching `anti_dump::erase_critical_headers`
pub fn ref_obfuscate_pe_headers(pe: &mut [u8], entropy: u64) {
    if pe.len() < 0xE0 {
        return;
    }
    if pe[0] != 0x4D || pe[1] != 0x5A {
        return;
    }
    let entry_corruption = ((entropy >> 13) & 0xFFFFFFFF) as u32;
    pe[0xA8..0xAC].copy_from_slice(&entry_corruption.to_le_bytes());

    let size_corruption = ((entropy >> 7) & 0xFFFFFF) as u32;
    pe[0xD0..0xD4].copy_from_slice(&size_corruption.to_le_bytes());
}

// --- Bolero Property Tests ---

/// Feature 27 / F6: Live `register_decoy_region`, `clear_decoy_regions`, and
/// `handle_guard_page_violation` interval boundary precision.
#[test]
fn prop_anti_dump_guard_page_interval_classification() {
    check!()
        .with_arbitrary::<GuardRegionEnsemble>()
        .with_iterations(64)
        .for_each(|input| {
            let _guard = AntiDumpStateGuard::acquire();
            clear_decoy_regions();

            // 1. Zero base/size rejection & 8-slot table capacity limit
            assert!(!register_decoy_region(0, 0x1000));
            assert!(!register_decoy_region(0x1000, 0));

            let mut registered = Vec::new();
            for (i, &(raw_b, raw_s)) in input.regions.iter().take(10).enumerate() {
                let base = if raw_b == 0 {
                    (i + 1) * 0x10_0000
                } else {
                    raw_b
                };
                let size = if raw_s == 0 { 0x1000 } else { raw_s };
                let ok = register_decoy_region(base, size);
                if registered.iter().any(|&(rb, _)| rb == base) {
                    assert!(ok, "Updating existing decoy base must succeed");
                    if let Some(entry) = registered.iter_mut().find(|(rb, _)| *rb == base) {
                        entry.1 = size;
                    }
                } else if registered.len() < MAX_DECOY_REGIONS {
                    assert!(ok, "Registering within 8-slot capacity must succeed");
                    registered.push((base, size));
                } else {
                    assert!(!ok, "Registering past 8-slot capacity must return false");
                }
            }

            // 2. Non-guard exception or insufficient NumberParameters never triggers hit
            const STATUS_GUARD_PAGE_VIOLATION: u32 = 0x8000_0001;
            let mut record: EXCEPTION_RECORD = unsafe { std::mem::zeroed() };
            record.ExceptionCode = input.exception_code;
            record.NumberParameters = 2;
            record.ExceptionAddress = input.fault_address as *mut std::ffi::c_void;
            record.ExceptionInformation[1] = input.fault_address;

            let mut ctx: CONTEXT = unsafe { std::mem::zeroed() };
            let mut ep = EXCEPTION_POINTERS {
                ExceptionRecord: &mut record,
                ContextRecord: &mut ctx,
            };

            if input.exception_code != STATUS_GUARD_PAGE_VIOLATION {
                let detected = unsafe { handle_guard_page_violation(&mut ep) };
                assert!(
                    !detected,
                    "Non-guard violations must never trigger decoy hit"
                );
            }

            record.ExceptionCode = STATUS_GUARD_PAGE_VIOLATION;
            record.NumberParameters = 1;
            assert!(!unsafe { handle_guard_page_violation(&mut ep) });

            // 3. Live high-memory saturating containment check (no real VirtualProtect hit on unmapped addr)
            clear_decoy_regions();
            let high_base = usize::MAX - 0x1000;
            assert!(register_decoy_region(high_base, 0x4000));
            record.NumberParameters = 2;
            record.ExceptionInformation[1] = usize::MAX - 1;
            assert!(
                unsafe { handle_guard_page_violation(&mut ep) },
                "High-memory saturating interval must classify usize::MAX - 1 as hit"
            );

            // 4. ShadowDecoyRegionTracker boundary precision
            let valid_regions: Vec<(usize, usize)> = input
                .regions
                .iter()
                .filter_map(|&(b, s)| {
                    if s > 0
                        && b.checked_add(s).is_some()
                        && b.saturating_add(s) < usize::MAX - 4096
                    {
                        Some((b, s))
                    } else {
                        None
                    }
                })
                .collect();

            let tracker = ShadowDecoyRegionTracker::new(valid_regions.clone());
            for &(b, s) in &valid_regions {
                assert!(tracker.is_hit(b));
                assert!(tracker.is_hit(b + s - 1));
                let past_end = b + s;
                if !valid_regions
                    .iter()
                    .any(|&(ob, os)| past_end >= ob && past_end < ob + os)
                {
                    assert!(!tracker.is_hit(past_end));
                }
                if b > 0 {
                    let before_b = b - 1;
                    if !valid_regions
                        .iter()
                        .any(|&(ob, os)| before_b >= ob && before_b < ob + os)
                    {
                        assert!(!tracker.is_hit(before_b));
                    }
                }
            }
        });
}

/// Feature 28 / F6: Live `page_align_region`, Verus `exec_page_align_region` cross-check,
/// and live `protected_virtual_protect` on an isolated `VirtualAlloc` page.
#[test]
fn prop_anti_dump_page_alignment_arithmetic() {
    check!()
        .with_arbitrary::<PageAlignmentEnsemble>()
        .with_iterations(64)
        .for_each(|input| {
            // 1. Full usize edge-case fuzzing (including usize::MAX and size == 0)
            let (raw_b, raw_s) = page_align_region(input.base_addr, input.size);
            let (verus_b, verus_s) = exec_page_align_region(input.base_addr, input.size);
            assert_eq!((raw_b, raw_s), (verus_b, verus_s));
            assert_eq!(raw_b & 0xFFF, 0);
            assert_eq!(raw_s & 0xFFF, 0);

            // 2. Bounded non-overflowing containment, idempotence, and minimality
            let addr = input.base_addr & 0x0000_7FFF_FFFF_FFFF;
            let size = input.size & 0x0000_0000_FFFF_FFFF;
            let (aligned_addr, aligned_size) = page_align_region(addr, size);
            assert_eq!(aligned_addr % 4096, 0);
            assert_eq!(aligned_size % 4096, 0);
            assert!(aligned_addr <= addr);
            assert!(aligned_addr.saturating_add(aligned_size) >= addr.saturating_add(size));

            let (re_addr, re_size) = page_align_region(aligned_addr, aligned_size);
            assert_eq!(re_addr, aligned_addr);
            assert_eq!(re_size, aligned_size);

            if size == 0 {
                assert_eq!(aligned_size, 0);
            } else if aligned_size >= 4096 {
                assert!(aligned_addr + (aligned_size - 4096) < addr + size);
            }

            // 3. Live protected_virtual_protect safety & functional check
            let mut old = 0u32;
            assert!(!unsafe {
                protected_virtual_protect(std::ptr::null_mut(), 0x1000, 0x04, &mut old)
            });
            if let Some(page) = VirtualAllocPageGuard::alloc_rw(0x1000, PAGE_READWRITE.0) {
                assert!(!unsafe { protected_virtual_protect(page.ptr, 0, 0x04, &mut old) });
                assert!(!unsafe {
                    protected_virtual_protect(page.ptr, 0x100, 0x02, std::ptr::null_mut())
                });
                let ok_ro = unsafe {
                    protected_virtual_protect(
                        (page.ptr as usize + 17) as *mut std::ffi::c_void,
                        64,
                        PAGE_READONLY.0,
                        &mut old,
                    )
                };
                assert!(
                    ok_ro,
                    "protected_virtual_protect must succeed on unaligned offset in RW page"
                );
                let ok_rw = unsafe {
                    protected_virtual_protect(page.ptr, 0x1000, PAGE_READWRITE.0, &mut old)
                };
                assert!(ok_rw);
            }
        });
}

/// Feature 28 / F6: Live `parse_ssn_from_stub` across canonical stubs, hooks, OOB SSNs, and raw fuzz bytes.
#[test]
fn prop_anti_dump_syscall_stub_ssn_parsing() {
    check!()
        .with_arbitrary::<SyscallStubEnsemble>()
        .for_each(|input| {
            let valid_ssn = (input.ssn % 0x0FFF).max(1);
            let prefix_len = (input.stub_offset as usize) % 20;
            let mut stub = vec![0x90u8; prefix_len];
            stub.extend_from_slice(&[0x4C, 0x8B, 0xD1, 0xB8]);
            stub.extend_from_slice(&valid_ssn.to_le_bytes());
            stub.extend_from_slice(&[0x0F, 0x05, 0xC3]);
            if input.postfix_pad.len() <= 32 {
                stub.extend_from_slice(&input.postfix_pad);
            }

            assert_eq!(parse_ssn_from_stub(&stub), Some(valid_ssn));

            // Out-of-window stub (>32 offset)
            let mut oob_stub = vec![0x90u8; 33];
            oob_stub.extend_from_slice(&[0x4C, 0x8B, 0xD1, 0xB8]);
            oob_stub.extend_from_slice(&valid_ssn.to_le_bytes());
            assert_eq!(parse_ssn_from_stub(&oob_stub), None);

            // Hooked & OOB SSN stubs
            for hook in [0xE9u8, 0xEBu8, 0xCCu8, 0xC3u8] {
                let hooked = [hook, 0x8B, 0xD1, 0xB8, 0x18, 0x00, 0x00, 0x00];
                assert_eq!(parse_ssn_from_stub(&hooked), None);
            }
            for bad_ssn in [0u32, 0x1000u32, u32::MAX] {
                let mut bad = vec![0x4C, 0x8B, 0xD1, 0xB8];
                bad.extend_from_slice(&bad_ssn.to_le_bytes());
                assert_eq!(parse_ssn_from_stub(&bad), None);
            }

            // Arbitrary prefix bytes fuzzing
            assert_eq!(
                parse_ssn_from_stub(&input.prefix_pad[..input.prefix_pad.len().min(7)]),
                None
            );

            // Hooked EDR stubs followed by adjacent clean stub within 32B MUST return None
            let mut clean_tail = vec![0x4C, 0x8B, 0xD1, 0xB8];
            clean_tail.extend_from_slice(&valid_ssn.to_le_bytes());
            clean_tail.extend_from_slice(&[0x0F, 0x05, 0xC3]);

            let edr_hooks: [&[u8]; 7] = [
                &[0xE9, 0x11, 0x22, 0x33, 0x44],
                &[0xEB, 0x08, 0x90, 0x90],
                &[0xFF, 0x25, 0x00, 0x00, 0x00, 0x00],
                &[0x48, 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00],
                &[0x49, 0xBB, 1, 2, 3, 4, 5, 6, 7, 8, 0x41, 0xFF, 0xE3],
                &[0x90, 0xE9, 0x11, 0x22, 0x33, 0x44],
                &[0x68, 0x11, 0x22, 0x33, 0x44, 0xC3],
            ];
            for hook in edr_hooks {
                let mut hooked_with_adjacent = hook.to_vec();
                hooked_with_adjacent.extend_from_slice(&clean_tail);
                assert_eq!(
                    parse_ssn_from_stub(&hooked_with_adjacent),
                    None,
                    "Hooked stub {:?} must not steal adjacent stub SSN",
                    hook
                );
            }

            // Preserve 8B FF hotpatch preamble
            let mut hotpatch = vec![0x8B, 0xFF];
            hotpatch.extend_from_slice(&clean_tail);
            assert_eq!(parse_ssn_from_stub(&hotpatch), Some(valid_ssn));
        });
}

/// Feature 29 / F6: Live `validate_dos_lfanew` and live `erase_critical_headers` on isolated PE page.
#[test]
fn prop_anti_dump_pe_header_erasure_non_destructive_mock() {
    check!()
        .with_arbitrary::<(u64, u16, i32)>()
        .with_iterations(64)
        .for_each(|&(entropy, magic, raw_lfanew)| {
            // 1. Live validate_dos_lfanew cross-checked with Verus model
            let prod_valid = validate_dos_lfanew(magic, raw_lfanew).is_some();
            let model_valid = exec_validate_dos_lfanew(magic, raw_lfanew);
            assert_eq!(prod_valid, model_valid);
            if raw_lfanew < 0 || raw_lfanew > 0x10_0000 || raw_lfanew < 64 {
                assert!(validate_dos_lfanew(0x5A4D, raw_lfanew).is_none());
            }

            // 2. Null & malformed PE pointer safety in live erase_critical_headers
            unsafe {
                erase_critical_headers(std::ptr::null_mut());
            }

            if let Some(page) = VirtualAllocPageGuard::alloc_rw(0x2000, PAGE_READWRITE.0) {
                let mock_pe = create_mock_pe_buffer();
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        mock_pe.as_ptr(),
                        page.ptr as *mut u8,
                        mock_pe.len(),
                    );
                    let mut old = 0u32;
                    let page2 = (page.ptr as usize + 0x1000) as *mut std::ffi::c_void;
                    let _ = protected_virtual_protect(page2, 0x1000, PAGE_NOACCESS.0, &mut old);

                    // Negative e_lfanew must be safely ignored
                    let lfanew_ptr = (page.ptr as *mut u8).add(0x3C) as *mut i32;
                    lfanew_ptr.write(-16);
                    erase_critical_headers(page.ptr as *mut u8);

                    // Oversized in-range e_lfanew (0x10_0000) pointing to unmapped memory must NOT crash
                    lfanew_ptr.write(0x10_0000);
                    erase_critical_headers(page.ptr as *mut u8);

                    // Page-straddling e_lfanew (0xFF0) into adjacent PAGE_NOACCESS must NOT crash
                    lfanew_ptr.write(0xFF0);
                    erase_critical_headers(page.ptr as *mut u8);

                    let slice = std::slice::from_raw_parts(page.ptr as *const u8, mock_pe.len());
                    assert_eq!(
                        u32::from_le_bytes(slice[0x80..0x84].try_into().unwrap()),
                        0x0000_4550
                    );
                    assert_eq!(
                        u32::from_le_bytes(slice[0xA8..0xAC].try_into().unwrap()),
                        0x1000
                    );

                    // Valid PE image obfuscates EntryPoint and SizeOfImage while preserving 0x00004550
                    lfanew_ptr.write(0x80);
                    erase_critical_headers(page.ptr as *mut u8);
                    let _ = protected_virtual_protect(page.ptr, 0x1000, PAGE_READWRITE.0, &mut old);
                    assert_eq!(
                        u32::from_le_bytes(slice[0x80..0x84].try_into().unwrap()),
                        0x0000_4550
                    );
                    assert_eq!(slice[0], 0x4D);
                    assert_eq!(slice[1], 0x5A);

                    // Unaligned (65) and 4-byte-aligned (68) e_lfanew must obfuscate safely without UB/panic
                    for unaligned_lfanew in [65usize, 68usize] {
                        let page_slice =
                            std::slice::from_raw_parts_mut(page.ptr as *mut u8, 0x1000);
                        page_slice.fill(0);
                        page_slice[0] = 0x4D;
                        page_slice[1] = 0x5A;
                        page_slice[0x3C..0x40]
                            .copy_from_slice(&(unaligned_lfanew as i32).to_le_bytes());
                        page_slice[unaligned_lfanew..unaligned_lfanew + 4]
                            .copy_from_slice(&0x0000_4550u32.to_le_bytes());
                        page_slice[unaligned_lfanew + 0x18..unaligned_lfanew + 0x1A]
                            .copy_from_slice(&0x020Bu16.to_le_bytes());
                        page_slice[unaligned_lfanew + 0x28..unaligned_lfanew + 0x2C]
                            .copy_from_slice(&0x1000u32.to_le_bytes());
                        page_slice[unaligned_lfanew + 0x50..unaligned_lfanew + 0x54]
                            .copy_from_slice(&0x4000u32.to_le_bytes());

                        erase_critical_headers(page.ptr as *mut u8);
                        let _ =
                            protected_virtual_protect(page.ptr, 0x1000, PAGE_READWRITE.0, &mut old);
                        assert_eq!(
                            u32::from_le_bytes(
                                page_slice[unaligned_lfanew..unaligned_lfanew + 4]
                                    .try_into()
                                    .unwrap()
                            ),
                            0x0000_4550
                        );
                    }
                }
            }

            let mut pe = create_mock_pe_buffer();
            ref_obfuscate_pe_headers(&mut pe, entropy);
            assert_eq!(
                u32::from_le_bytes(pe[0x80..0x84].try_into().unwrap()),
                0x0000_4550
            );
        });
}

/// Feature 30 / F6: Live `evaluate_kuser_liveness` (wraparound/skew-safe), `read_kuser_time_lock_free`,
/// and RAII-guarded live `check_system_liveness_via_kuser`.
#[test]
fn prop_anti_dump_kuser_watchdog_threshold_decision() {
    check!()
        .with_arbitrary::<WatchdogEnsemble>()
        .with_iterations(64)
        .for_each(|input| {
            let _guard = AntiDumpStateGuard::acquire();

            // 1. Live read_kuser_time_lock_free null guard, overflow guard, and synthetic untorn read
            assert_eq!(unsafe { read_kuser_time_lock_free(0) }, 0);
            assert_eq!(unsafe { read_kuser_time_lock_free(usize::MAX - 4) }, 0);
            #[repr(align(8))]
            struct KuserWords([u32; 3]);
            let kw = KuserWords([0xFFFF_FFFF, 0x0000_0042, 0x0000_0042]);
            assert_eq!(
                unsafe { read_kuser_time_lock_free(kw.0.as_ptr() as usize) },
                0x0000_0042_FFFF_FFFF
            );

            // Concurrent KSYSTEM_TIME 32-bit LowPart rollover stress (zero torn reads)
            let rollover_words = Arc::new(KuserWords([0xFFFF_FFFC, 1, 1]));
            let rollover_addr = rollover_words.0.as_ptr() as usize;
            let stop_rollover = Arc::new(AtomicBool::new(false));
            let mut _stop_guard_rollover =
                crate::bolero_harnesses::isolation::StopOnDrop::new(Arc::clone(&stop_rollover));
            let stop_w = Arc::clone(&stop_rollover);
            let words_w = Arc::clone(&rollover_words);
            let writer = thread::spawn(move || {
                let base = words_w.0.as_ptr() as *mut u32;
                let start_ts: u64 = (1u64 << 32) | 0xFFFF_FFFC;
                let mut step: u64 = 0;
                while !stop_w.load(Ordering::Relaxed) {
                    step = (step + 1) % 5000;
                    let ts = start_ts + step;
                    let hi = (ts >> 32) as u32;
                    let lo = ts as u32;
                    unsafe {
                        base.add(2).write_volatile(hi);
                        std::sync::atomic::fence(Ordering::SeqCst);
                        base.write_volatile(lo);
                        std::sync::atomic::fence(Ordering::SeqCst);
                        base.add(1).write_volatile(hi);
                        std::sync::atomic::fence(Ordering::SeqCst);
                    }
                }
            });
            _stop_guard_rollover.track(writer);
            let min_ts: u64 = (1u64 << 32) | 0xFFFF_FFFC;
            let max_ts: u64 = min_ts + 5000;
            for _ in 0..500 {
                let ts = unsafe { read_kuser_time_lock_free(rollover_addr) };
                assert!(
                    (min_ts..=max_ts).contains(&ts),
                    "Torn KUSER rollover timestamp observed: {:#018X}",
                    ts
                );
            }
            stop_rollover.store(true, Ordering::Relaxed);
            drop(rollover_words);

            // 2. Live evaluate_kuser_liveness cross-checked with Verus model
            let prod = evaluate_kuser_liveness(
                input.current_time,
                input.last_heartbeat,
                input.is_heavy_load,
            );
            let verus_model = exec_evaluate_kuser_liveness(
                input.current_time,
                input.last_heartbeat,
                input.is_heavy_load,
            );
            assert_eq!(prod, verus_model);

            // Skew/rollover safety: current_time < last_heartbeat MUST NOT poison
            if input.current_time <= input.last_heartbeat || input.last_heartbeat == 0 {
                assert!(!prod, "Clock skew or zero heartbeat must never trigger poisoning");
            }

            let mut watchdog = ShadowLivenessWatchdog::new(
                input.uptime_seconds,
                input.last_heartbeat,
                input.is_heavy_load,
            );
            let triggered = watchdog.evaluate_time(input.current_time);
            if input.uptime_seconds < 10 || input.last_heartbeat == 0 {
                assert!(!triggered);
            } else {
                assert_eq!(triggered, prod);
            }

            // 3. RAII-guarded live check_system_liveness_via_kuser execution
            let clean_poison = POISON_SEED.load(Ordering::SeqCst);
            let now = unsafe { read_kuser_time_lock_free(0x7FFE_0014) };
            LAST_VM_HEARTBEAT.store(now.saturating_add(100_000_000), Ordering::SeqCst);
            unsafe {
                check_system_liveness_via_kuser();
            }
            assert_eq!(
                POISON_SEED.load(Ordering::SeqCst),
                clean_poison,
                "Future heartbeat skew must not trigger poisoning in check_system_liveness_via_kuser"
            );
        });
}

/// F6: Live `handle_guard_page_violation` hit path quarantining `PAGE_GUARD` -> `PAGE_NOACCESS`.
#[test]
fn prop_anti_dump_handle_guard_page_hit_quarantine() {
    check!()
        .with_arbitrary::<u16>()
        .with_iterations(32)
        .for_each(|&offset_raw| {
            let _guard = AntiDumpStateGuard::acquire();
            clear_decoy_regions();

            if let Some(page) =
                VirtualAllocPageGuard::alloc_rw(0x1000, PAGE_READWRITE.0 | PAGE_GUARD.0)
            {
                let base = page.ptr as usize;
                assert!(register_decoy_region(base, 0x1000));

                let mut record: EXCEPTION_RECORD = unsafe { std::mem::zeroed() };
                record.ExceptionCode = 0x8000_0001; // STATUS_GUARD_PAGE_VIOLATION
                record.NumberParameters = 2;
                record.ExceptionInformation[1] = base + (offset_raw as usize % 0x1000);
                let mut ctx: CONTEXT = unsafe { std::mem::zeroed() };
                let mut ep = EXCEPTION_POINTERS {
                    ExceptionRecord: &mut record,
                    ContextRecord: &mut ctx,
                };

                let hit = unsafe { handle_guard_page_violation(&mut ep) };
                assert!(
                    hit,
                    "Guard page hit inside registered decoy region must return true"
                );

                let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
                let q = unsafe {
                    VirtualQuery(
                        Some(page.ptr as *const std::ffi::c_void),
                        &mut mbi,
                        std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                    )
                };
                assert_ne!(q, 0);
                assert_eq!(
                    mbi.Protect, PAGE_NOACCESS,
                    "Triggered decoy region must be quarantined to PAGE_NOACCESS"
                );
            }
        });
}

/// F6: Concurrent `register_decoy_region` / `clear_decoy_regions` / `read_decoy_regions_snapshot`
/// stress verifying zero ABA tears, zero zombie `(base, 0)` slots, and zero duplicate bases.
#[test]
fn prop_anti_dump_decoy_regions_concurrency_and_snapshot() {
    check!()
        .with_arbitrary::<u8>()
        .with_iterations(8)
        .for_each(|&tag_seed| {
            let _guard = AntiDumpStateGuard::acquire();
            clear_decoy_regions();

            let stop = Arc::new(AtomicBool::new(false));
            let mut _stop_guard =
                crate::bolero_harnesses::isolation::StopOnDrop::new(Arc::clone(&stop));
            let mut handles = Vec::new();
            for tid in 1..=3usize {
                let stop_t = Arc::clone(&stop);
                let seed_offset = (tag_seed as usize & 0xF) * 0x1000;
                handles.push(thread::spawn(move || {
                    let mut iter = 0usize;
                    while !stop_t.load(Ordering::Relaxed) {
                        let slot = iter % 4;
                        let base = (tid << 24) | ((slot + 1) << 16) | seed_offset;
                        let size = (tid << 12) | ((slot + 1) << 4);
                        let _ = register_decoy_region(base, size);
                        iter = iter.wrapping_add(1);
                    }
                }));
            }
            let stop_c = Arc::clone(&stop);
            handles.push(thread::spawn(move || {
                while !stop_c.load(Ordering::Relaxed) {
                    clear_decoy_regions();
                    std::hint::spin_loop();
                }
            }));
            for h in handles.drain(..) {
                _stop_guard.track(h);
            }

            let check_snapshot = |snap: &[(usize, usize); MAX_DECOY_REGIONS]| {
                let mut seen_bases = [0usize; MAX_DECOY_REGIONS];
                let mut seen_count = 0usize;
                for &(b, s) in snap.iter() {
                    if b == 0 && s == 0 {
                        continue;
                    }
                    assert!(
                        b != 0 && s != 0,
                        "Zombie decoy slot observed in snapshot: ({:#X}, {:#X})",
                        b,
                        s
                    );
                    let tid = b >> 24;
                    let slot_plus_1 = (b >> 16) & 0xF;
                    let expected_size = (tid << 12) | (slot_plus_1 << 4);
                    assert_eq!(
                        s, expected_size,
                        "ABA tear observed in snapshot: base={:#X}, expected size={:#X}, got {:#X}",
                        b, expected_size, s
                    );
                    assert!(
                        !seen_bases[..seen_count].contains(&b),
                        "Duplicate decoy base {:#X} observed in snapshot",
                        b
                    );
                    seen_bases[seen_count] = b;
                    seen_count += 1;
                }
            };

            for _ in 0..250 {
                let snap = read_decoy_regions_snapshot();
                check_snapshot(&snap);
            }

            stop.store(true, Ordering::Relaxed);
            _stop_guard.join_all();

            let final_snap = read_decoy_regions_snapshot();
            check_snapshot(&final_snap);
        });
}

/// F6 / GAP-9: Verifies `release_decoy_write_lock_if_owned_by_current_thread()` repairs odd
/// `DECOY_SEQ` parity back to even before releasing `DECOY_WRITE_LOCK_OWNER` under live OS
/// hardware write watchpoints (`Dr0 = &DECOY_REGIONS[0].1`) during both `register_decoy_region`
/// and `clear_decoy_regions`, so `read_decoy_regions_snapshot()` and `handle_guard_page_violation()`
/// never spin-deadlock.
#[test]
fn prop_anti_dump_decoy_write_lock_seqlock_recovery_under_veh() {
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

    unsafe extern "system" fn register_watchpoint_worker(_: *mut std::ffi::c_void) -> u32 {
        let _ = register_decoy_region(0x4000_0000, 0x2000);
        0
    }

    unsafe extern "system" fn clear_watchpoint_worker(_: *mut std::ffi::c_void) -> u32 {
        clear_decoy_regions();
        0
    }

    unsafe extern "system" fn post_register_worker(_: *mut std::ffi::c_void) -> u32 {
        assert!(register_decoy_region(0x5000_0000, 0x1000));
        0
    }

    unsafe extern "system" fn post_snapshot_worker(_: *mut std::ffi::c_void) -> u32 {
        let _ = read_decoy_regions_snapshot();
        0
    }

    unsafe extern "system" fn post_guard_page_worker(_: *mut std::ffi::c_void) -> u32 {
        if let Some(page) = VirtualAllocPageGuard::alloc_rw(0x1000, PAGE_READWRITE.0 | PAGE_GUARD.0)
        {
            let base = page.ptr as usize;
            assert!(register_decoy_region(base, 0x1000));
            let mut rec: EXCEPTION_RECORD = std::mem::zeroed();
            rec.ExceptionCode = 0x8000_0001;
            rec.NumberParameters = 2;
            rec.ExceptionInformation[1] = base + 16;
            let mut ctx: CONTEXT = std::mem::zeroed();
            let mut ep = EXCEPTION_POINTERS {
                ExceptionRecord: &mut rec,
                ContextRecord: &mut ctx,
            };
            assert!(handle_guard_page_violation(&mut ep));
        }
        0
    }

    if let Ok(child_mode) = std::env::var("FUCKDEBUG_DECOY_WATCHPOINT_CHILD") {
        check!().with_iterations(1).for_each(|_| {
            let veh_handle = unsafe { AddVectoredExceptionHandler(1, Some(master_veh_handler)) };
            assert!(!veh_handle.is_null());
            let _veh_guard = LocalVehGuard(veh_handle);

            initialize_veh_protection();
            init_decoy_system();
            clear_decoy_regions();

            if child_mode == "register_pass1" || child_mode == "clear" {
                assert!(register_decoy_region(0x4000_0000, 0x1000));
            }

            let worker_fn: unsafe extern "system" fn(*mut std::ffi::c_void) -> u32 =
                if child_mode == "clear" {
                    clear_watchpoint_worker
                } else {
                    register_watchpoint_worker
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
                tctx.Dr0 = &raw const DECOY_REGIONS[0].1 as u64;
                tctx.Dr1 = 0;
                tctx.Dr2 = 0;
                tctx.Dr3 = 0;
                tctx.Dr7 = 0x000D_0001;
                assert_ne!(SetThreadContext(h, &tctx), 0);
                assert_ne!(ResumeThread(h), u32::MAX);

                let watch_wait = WaitForSingleObject(h, 5000);
                let mut watch_exit = 0xFFFF_FFFFu32;
                let watch_got = GetExitCodeThread(h, &mut watch_exit);
                let _ = CloseHandle(h);
                assert_eq!(
                    watch_wait, 0,
                    "Watchpoint worker timed out (mode={child_mode})"
                );
                assert_ne!(watch_got, 0);
                assert_eq!(watch_exit, 0);

                // Even DECOY_SEQ parity must already be restored immediately after ExitThread(0)
                assert_eq!(
                    get_decoy_seq() & 1,
                    0,
                    "DECOY_SEQ remained odd after VEH ExitThread(0) (mode={child_mode})"
                );

                // Subsequent register, snapshot, and guard-page handler calls must all complete with 0 timeout
                for (label, post_fn) in [
                    (
                        "register",
                        post_register_worker
                            as unsafe extern "system" fn(*mut std::ffi::c_void) -> u32,
                    ),
                    ("snapshot", post_snapshot_worker),
                    ("guard_page", post_guard_page_worker),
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
                        "Post-watchpoint {label} timed out / hung (mode={child_mode}, seq={})",
                        get_decoy_seq()
                    );
                    assert_ne!(pgot, 0);
                    assert_eq!(pexit, 0);
                    assert_eq!(get_decoy_seq() & 1, 0);
                }
            }
        });
        return;
    }

    let current_exe = std::env::current_exe().expect("Acquire test binary path");
    let child_ran = AtomicBool::new(false);
    check!()
        .with_arbitrary::<(u32, u64, u32)>()
        .with_iterations(48)
        .for_each(|&(owner, seq, cur_raw)| {
            let cur_tid = if cur_raw == 0 { 1 } else { cur_raw };
            let (released, next_owner, next_seq) =
                exec_release_decoy_write_lock_if_owned(owner, seq, cur_tid);
            if owner == cur_tid {
                assert!(released);
                assert_eq!(next_owner, 0);
                assert_eq!(next_seq & 1, 0);
            } else {
                assert!(!released);
                assert_eq!(next_owner, owner);
                assert_eq!(next_seq, seq);
            }

            if !child_ran.swap(true, Ordering::SeqCst) {
                for mode in ["register_pass1", "register_pass2", "clear"] {
                    let output = std::process::Command::new(&current_exe)
                        .arg("bolero_harnesses::test_anti_dump::prop_anti_dump_decoy_write_lock_seqlock_recovery_under_veh")
                        .arg("--exact")
                        .env("FUCKDEBUG_DECOY_WATCHPOINT_CHILD", mode)
                        .output()
                        .expect("spawn decoy watchpoint child probe");
                    let stdout = String::from_utf8_lossy(&output.stdout);
                    assert!(
                        output.status.success() && stdout.contains("1 passed"),
                        "Live decoy watchpoint child probe ({mode}) failed: {:?}\nstdout:\n{}\nstderr:\n{}",
                        output.status.code(),
                        stdout,
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
            }
        });
}

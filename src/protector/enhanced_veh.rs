#![allow(non_snake_case)]

//! Enhanced Vectored Exception Handler (VEH)
//!
//! Implements a 5-phase exception filtering system:
//! 1. Entry Filtering (Bounds Check)
//! 2. Stack Validation (RtlVirtualUnwind)
//! 3. Anti-Dump Dispatch (Guard Page Traps)
//! 4. Anti-Debug Dispatch (INT3 / Hardware Breakpoints)
//! 5. Internal VM Integrity Check (TinyVM Heartbeat)
//! 6. Silent Redirection (Poisoning)

use core::ffi::c_void;
use core::ptr;
use std::arch::asm;
use std::cell::Cell;
use std::sync::atomic::Ordering;
use std::sync::OnceLock;

use crate::protector::global_state::{
    AddVectoredExceptionHandler, CONTEXT, EXCEPTION_POINTERS, GLOBAL_VIRTUAL_MACHINE_KEY,
};
use crate::protector::pe_integrity::get_text_section_bounds;
use crate::protector::tiny_vm::VmOp;

// ============================================================================
// FFI DEFINITIONS (Strict Zero-Dependency)
// ============================================================================

#[repr(C)]
struct MemoryBasicInformation {
    base_address: *mut c_void,
    allocation_base: *mut c_void,
    allocation_protect: u32,
    alignment1: u32,
    region_size: usize,
    state: u32,
    protect: u32,
    type_: u32,
    alignment2: u32,
}

#[repr(C)]
pub struct RUNTIME_FUNCTION {
    pub begin_address: u32,
    pub end_address: u32,
    pub unwind_info_address: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(lpModuleName: *const u16) -> *mut u8;
    fn VirtualQuery(
        lpAddress: *const c_void,
        lpBuffer: *mut MemoryBasicInformation,
        dwLength: usize,
    ) -> usize;
    // RtlCaptureContext not strictly needed here if we only use ContextRecord
    fn RtlLookupFunctionEntry(
        control_pc: u64,
        image_base: *mut u64,
        history_table: *mut c_void,
    ) -> *mut RUNTIME_FUNCTION;
    fn RtlVirtualUnwind(
        handler_type: u32,
        image_base: u64,
        control_pc: u64,
        function_entry: *mut RUNTIME_FUNCTION,
        context: *mut CONTEXT,
        handler_data: *mut *mut c_void,
        establisher_frame: *mut u64,
        context_pointers: *mut c_void,
    ) -> *mut c_void;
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
            cur as *const c_void,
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
    let mut mbi: MemoryBasicInformation = std::mem::zeroed();
    let res = VirtualQuery(
        addr as *const c_void,
        &mut mbi,
        std::mem::size_of::<MemoryBasicInformation>(),
    );
    if res == 0 || mbi.state != 0x1000 || (mbi.protect & 0x101) != 0 {
        return false;
    }
    const WRITE_MASK: u32 = 0x04 | 0x08 | 0x40 | 0x80;
    if (mbi.protect & WRITE_MASK) == 0 {
        return false;
    }
    let offset_in_region = addr.saturating_sub(mbi.base_address as usize);
    offset_in_region.saturating_add(len) <= mbi.region_size
}

// Exception Constants
const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
const EXCEPTION_SINGLE_STEP: u32 = 0x80000004;

// ============================================================================
// PE .TEXT SECTION BOUNDS RESOLUTION (M2-SCOPED FULL SECTION COVERAGE)
// ============================================================================

#[repr(C)]
struct PeDosHeader {
    e_magic: u16,
    _res: [u8; 58],
    e_lfanew: i32,
}

#[repr(C)]
struct PeFileHeader {
    _machine: u16,
    number_of_sections: u16,
    _pad: [u8; 12],
    size_of_optional_header: u16,
    _pad2: u16,
}

#[repr(C)]
struct PeOptionalHeader64 {
    magic: u16,
    _pad1: [u8; 54],
    _size_of_image: u32,
    size_of_headers: u32,
    _pad2: [u8; 176],
}

#[repr(C)]
struct PeNtHeaders64 {
    signature: u32,
    file_header: PeFileHeader,
    optional_header: PeOptionalHeader64,
}

#[repr(C)]
struct PeSectionHeader {
    name: [u8; 8],
    virtual_size: u32,
    virtual_address: u32,
    _size_of_raw_data: u32,
    _pointer_to_raw_data: u32,
    _res: [u8; 16],
}

const _: () = {
    assert!(std::mem::size_of::<PeDosHeader>() == 64);
    assert!(std::mem::size_of::<PeOptionalHeader64>() == 240);
    assert!(std::mem::size_of::<PeNtHeaders64>() == 264);
    assert!(std::mem::size_of::<PeSectionHeader>() == 40);
};

static FULL_TEXT_BOUNDS: OnceLock<(usize, u32, u32)> = OnceLock::new();

/// Parses the full PE32+ `.text` section `(virtual_address, virtual_size)` from `base_addr`.
///
/// Does NOT rely on `AddressOfEntryPoint` or `SizeOfImage` (which `anti_dump::erase_critical_headers`
/// obfuscates) and uses `VirtualQuery` + `ptr::read_unaligned` for safety on arbitrary bases.
///
/// # Safety
/// `base_addr` may be null or any virtual address; memory reads are gated by `VirtualQuery`.
pub unsafe fn resolve_pe_text_bounds_from_base(base_addr: *const u8) -> Option<(u32, u32)> {
    if base_addr.is_null() {
        return None;
    }
    let base_usize = base_addr as usize;
    if !is_valid_readable_range(base_usize, std::mem::size_of::<PeDosHeader>()) {
        return None;
    }
    let dos = ptr::read_unaligned(base_addr as *const PeDosHeader);
    if dos.e_magic != 0x5A4D || !(64..=0x10_0000).contains(&dos.e_lfanew) {
        return None;
    }

    let nt_offset = dos.e_lfanew as usize;
    let nt_addr = base_usize.checked_add(nt_offset)?;
    if !is_valid_readable_range(nt_addr, std::mem::size_of::<PeNtHeaders64>()) {
        return None;
    }
    let nt = ptr::read_unaligned(nt_addr as *const PeNtHeaders64);
    if nt.signature != 0x0000_4550 || nt.optional_header.magic != 0x020B {
        return None;
    }

    let opt_size = nt.file_header.size_of_optional_header;
    let num_sections = nt.file_header.number_of_sections;
    let size_of_headers = nt.optional_header.size_of_headers;
    if opt_size < 240 || num_sections == 0 || num_sections > 96 {
        return None;
    }

    let sec_hdr_off = nt_offset
        .checked_add(4 + 20)?
        .checked_add(opt_size as usize)?;
    let sec_bytes = (num_sections as usize).checked_mul(std::mem::size_of::<PeSectionHeader>())?;
    let headers_end = sec_hdr_off.checked_add(sec_bytes)?;
    if headers_end > size_of_headers as usize {
        return None;
    }

    let sec_addr = base_usize.checked_add(sec_hdr_off)?;
    if !is_valid_readable_range(sec_addr, sec_bytes) {
        return None;
    }

    let sec_ptr = sec_addr as *const PeSectionHeader;
    let mut fallback_text: Option<(u32, u32)> = None;
    for i in 0..(num_sections as usize) {
        let sec = ptr::read_unaligned(sec_ptr.add(i));
        if sec.virtual_address > 0
            && sec.virtual_size > 0
            && sec.virtual_address.checked_add(sec.virtual_size).is_some()
        {
            if sec.name == *b".text\0\0\0" {
                return Some((sec.virtual_address, sec.virtual_size));
            }
            if fallback_text.is_none() && sec.name.get(..5) == Some(b".text".as_slice()) {
                fallback_text = Some((sec.virtual_address, sec.virtual_size));
            }
        }
    }
    fallback_text
}

/// Returns full `.text` section `(rva, size)` for `base_addr`, caching the primary image
/// result in `FULL_TEXT_BOUNDS` and falling back to `pe_integrity::get_text_section_bounds()`.
///
/// # Safety
/// `base_addr` may be null or point to a mapped PE module base.
pub unsafe fn get_full_text_section_bounds(base_addr: *const u8) -> Option<(u32, u32)> {
    if base_addr.is_null() {
        return get_text_section_bounds();
    }
    let base_usize = base_addr as usize;
    if let Some(&(cached_base, rva, size)) = FULL_TEXT_BOUNDS.get() {
        if cached_base == base_usize {
            return Some((rva, size));
        }
    }
    if let Some((rva, size)) = resolve_pe_text_bounds_from_base(base_addr) {
        let _ = FULL_TEXT_BOUNDS.set((base_usize, rva, size));
        return Some((rva, size));
    }
    get_text_section_bounds()
}

// ============================================================================
// VEH LOGIC
// ============================================================================

/// **MASTER INITIALIZATION**: Register the one and only VEH handler.
/// This should be called exactly once during protector startup.
pub fn init_master_veh() {
    use std::sync::atomic::AtomicU8;
    static INIT_STATE: AtomicU8 = AtomicU8::new(0);

    if INIT_STATE.load(Ordering::Acquire) == 2 {
        return;
    }

    if INIT_STATE
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        unsafe {
            let base = GetModuleHandleW(ptr::null());
            if !base.is_null() {
                let _ = get_full_text_section_bounds(base);
            }
            // Register as FIRST handler (1) to pre-empt everything else
            AddVectoredExceptionHandler(1, Some(master_veh_handler));
        }
        INIT_STATE.store(2, Ordering::Release);
    } else {
        while INIT_STATE.load(Ordering::Acquire) != 2 {
            std::hint::spin_loop();
        }
    }
}

/// Reference evaluation of VEH Phase 1 entry filtering with guard page exception preservation (FLAW-04)
pub fn evaluate_veh_phase1(
    exc_addr: u64,
    rip: u64,
    text_start: u64,
    text_size: u64,
    exception_code: u32,
) -> i32 {
    const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
    const EXCEPTION_INTERCEPTED: i32 = -1; // Proceeds to Phase 2..5

    // STATUS_GUARD_PAGE_VIOLATION is 0x80000001
    if exception_code == 0x80000001 {
        return EXCEPTION_INTERCEPTED;
    }

    let text_end = text_start.saturating_add(text_size);
    if (exc_addr < text_start || exc_addr >= text_end) && (rip < text_start || rip >= text_end) {
        EXCEPTION_CONTINUE_SEARCH
    } else {
        EXCEPTION_INTERCEPTED
    }
}

/// The MASTER VEH handler implementing the multi-phase protection logic.
///
/// # Safety
/// `exception_info` must be null or point to a valid `EXCEPTION_POINTERS` structure.
pub unsafe extern "system" fn master_veh_handler(exception_info: *mut EXCEPTION_POINTERS) -> i32 {
    if exception_info.is_null() {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    let ep = &*exception_info;
    if ep.ExceptionRecord.is_null() || ep.ContextRecord.is_null() {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    // ========================================================================
    // RE-ENTRANCY DEPTH GUARD (Feature F3)
    // ========================================================================
    let _depth_guard = match VehReentrancyGuard::enter() {
        Ok(guard) => guard,
        Err(_) => {
            // Nested exception triggered within VEH handler!
            // Immediately return EXCEPTION_CONTINUE_SEARCH to prevent infinite recursion
            return EXCEPTION_CONTINUE_SEARCH;
        }
    };

    let record = &mut *ep.ExceptionRecord;
    let context = &mut *ep.ContextRecord;

    // ========================================================================
    // PHASE 0: WATCHDOG & LIVENESS CHECK
    // ========================================================================
    // Check if the VM or system heartbeat has been frozen (Suspension Detection)
    unsafe {
        crate::protector::anti_dump::check_system_liveness_via_kuser();
    }

    // ========================================================================
    // PHASE 1: ENTRY FILTERING
    // ========================================================================
    // Ensure the exception occurs within the legitimate .text section

    let base_addr = GetModuleHandleW(ptr::null());
    if base_addr.is_null() {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    let exc_addr = record.ExceptionAddress as u64;
    let rip = context.Rip;
    let exc_code = record.ExceptionCode;

    // Guard page violations (0x80000001) from decoy honeytraps must NOT be dropped by Phase 1!
    // Non-decoy guard page faults (e.g., OS thread stack growth / foreign DLL guard pages)
    // must pass straight through to the OS before Phase 2 stack validation.
    let is_guard_page = exc_code == 0x80000001;

    if is_guard_page {
        if !crate::protector::anti_dump::is_decoy_guard_page_fault(exception_info) {
            return EXCEPTION_CONTINUE_SEARCH;
        }
    } else if let Some((rva, size)) = get_full_text_section_bounds(base_addr) {
        let Some(start) = (base_addr as u64).checked_add(rva as u64) else {
            return EXCEPTION_CONTINUE_SEARCH;
        };
        if evaluate_veh_phase1(exc_addr, rip, start, size as u64, exc_code)
            == EXCEPTION_CONTINUE_SEARCH
        {
            // Exception from outside .text -> External code/hooks/system
            return EXCEPTION_CONTINUE_SEARCH;
        }
    } else {
        // Validation data not ready, fail open to avoid crashing legitimate early exceptions
        return EXCEPTION_CONTINUE_SEARCH;
    }

    // ========================================================================
    // PHASE 2: STACK VALIDATION
    // ========================================================================
    // Shallow stack walk (2 frames) to verify call stack integrity using RtlVirtualUnwind

    if !validate_stack_frames(context, base_addr as u64) {
        // Stack looks spoofed or invalid -> Tampering
        return poison_thread_context(context);
    }

    // ========================================================================
    // PHASE 3: ANTI-DUMP DISPATCH
    // ========================================================================
    // Delegate to anti_dump module for Guard Page violations (Decoy Traps)

    if crate::protector::anti_dump::handle_guard_page_violation(exception_info) {
        // Honeypot hit: poison state and redirect instruction pointer away from guarded page
        return poison_thread_context(context);
    }

    // ========================================================================
    // PHASE 4: ANTI-DEBUG DISPATCH
    // ========================================================================
    // Delegate to anti_debug module for INT3 and HW Breakpoints

    if crate::protector::anti_debug::handle_debug_exception(exception_info) {
        // Debugger artifact detected (INT3 or DRx).
        // Logic already applied side-effects (poisoning).
        // Now we divert execution flow to confuse the attacker further.
        return poison_thread_context(context);
    }

    // ========================================================================
    // PHASE 5: INTERNAL VM INTEGRITY CHECK (Backup Heartbeat)
    // ========================================================================

    if record.ExceptionCode == EXCEPTION_SINGLE_STEP {
        // Enforce Integrity Heartbeat during Debugging/Stepping
        // If an attacker steps through, we verify memory integrity using their current location as entropy
        crate::protector::pe_integrity::heartbeat_check(context.Rip as u32);

        let is_tf = (context.EFlags & 0x100) != 0;

        // If CPU Trap Flag is set, or if DRx verification fails, poison context
        if is_tf || !verify_drx_integrity(context) {
            context.EFlags &= !0x100; // Clear TF
            return poison_thread_context(context);
        }

        // Authorized heartbeat verified cleanly: set Resume Flag (RF) if hardware DRx is active
        // so an execute breakpoint on RIP advances instead of re-faulting indefinitely.
        if context.Dr7 != 0 {
            context.EFlags |= 0x10000;
        }
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    // Pass through legitimate system exceptions (Access Violation, etc.)
    // to inner handlers or crash reporter if they are valid
    EXCEPTION_CONTINUE_SEARCH
}

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
unsafe extern "system" fn safe_exit_inner() {
    let _ = crate::protector::global_state::release_integrity_lock_if_owned_by_current_thread();
    let _ = crate::protector::anti_dump::release_decoy_write_lock_if_owned_by_current_thread();
    let _ =
        crate::protector::anti_debug::release_detection_vector_lock_if_owned_by_current_thread();
    windows::Win32::System::Threading::ExitThread(0);
}

/// Graceful exit stub for redirected threads when decoy returns.
///
/// Realigns `RSP` to the Windows x64 ABI (`and rsp, -16; sub rsp, 0x20; call safe_exit_inner`)
/// so `safe_exit_inner` enters with `RSP % 16 == 8` and 32-byte shadow space regardless of whether
/// `safe_exit_stub` was entered via `ret` (`RSP % 16 == 0`) or `call` (`RSP % 16 == 8`).
/// Releases any thread-owned global spinlocks (`INTEGRITY_LOCK_OWNER`, `DECOY_WRITE_LOCK_OWNER`,
/// `DV_LOCK_OWNER`, plus odd `DECOY_SEQ` / `DV_SEQ` parity repair) if and only if owned by the
/// exiting thread before calling `ExitThread(0)`, because VEH `Rip` redirection bypasses Rust
/// stack unwinding (`Drop`).
///
/// # Safety
/// Terminates the calling thread via Windows `ExitThread(0)`.
#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "system" fn safe_exit_stub() {
    core::arch::naked_asm!(
        "and rsp, -16",
        "sub rsp, 0x20",
        "call {inner}",
        "ud2",
        inner = sym safe_exit_inner,
    );
}

/// Graceful exit stub for redirected threads when decoy returns (non-x86_64 fallback).
///
/// # Safety
/// Terminates the calling thread via Windows `ExitThread(0)`.
#[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
#[no_mangle]
pub unsafe extern "system" fn safe_exit_stub() {
    let _ = crate::protector::global_state::release_integrity_lock_if_owned_by_current_thread();
    let _ = crate::protector::anti_dump::release_decoy_write_lock_if_owned_by_current_thread();
    let _ =
        crate::protector::anti_debug::release_detection_vector_lock_if_owned_by_current_thread();
    windows::Win32::System::Threading::ExitThread(0);
}

// Helper function (Phase 6 implementation)
/// Phase 6: Silent Redirection & Poisoning with Call Frame Synthesis (FLAW-10)
///
/// # Safety
/// `context` must be a valid mutable `CONTEXT` reference. Stack write is gated by `VirtualQuery`.
pub unsafe fn poison_thread_context(context: &mut CONTEXT) -> i32 {
    // 1. Update Global State (Poisoning) via non-involutory MSB-latched function
    crate::protector::global_state::poison_encryption_on_dump_attempt();

    // 2. Sanitize hardware debug registers and CPU Trap Flag so redirected execution
    //    never retains armed breakpoints, Dr7.GD, or TF single-stepping.
    context.Dr0 = 0;
    context.Dr1 = 0;
    context.Dr2 = 0;
    context.Dr3 = 0;
    context.Dr7 = 0;
    context.EFlags &= !0x100;

    // 2. Synthesize valid call frame on stack before redirection to prevent RET crash
    // Windows x64 ABI requires:
    // - RSP aligned to 16 bytes minus 8 on entry to called function
    // - 32-byte shadow space ([Rsp+8..Rsp+32])
    // - [Rsp] contains return address (pointing to safe_exit_stub)
    let aligned_rsp = (context.Rsp & !0xFu64).wrapping_sub(0x28);
    let ret_addr = safe_exit_stub as *const () as usize as u64;
    if is_valid_writable_range(aligned_rsp as usize, 8) {
        ptr::write_volatile(aligned_rsp as *mut u64, ret_addr);
    }
    context.Rsp = aligned_rsp;

    // 3. Set RIP to Decoy function
    context.Rip =
        crate::protector::decoy_system::is_process_being_debugged as *const () as usize as u64;

    // 4. Set RAX to Poison Value (derived from VM Key)
    let key = GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::Relaxed) as u64;
    context.Rax = key.wrapping_mul(0xDEADBEEF);

    EXCEPTION_CONTINUE_EXECUTION
}

thread_local! {
    static VEH_REENTRANCY_DEPTH: Cell<usize> = const { Cell::new(0) };
}

/// RAII guard to decrement VEH re-entrancy depth on scope exit
pub struct VehReentrancyGuard;

impl Drop for VehReentrancyGuard {
    #[inline(always)]
    fn drop(&mut self) {
        let _ = VEH_REENTRANCY_DEPTH.try_with(|d| {
            let cur = d.get();
            d.set(cur.saturating_sub(1));
        });
    }
}

impl VehReentrancyGuard {
    #[inline(always)]
    pub fn enter() -> Result<Self, usize> {
        match VEH_REENTRANCY_DEPTH.try_with(|d| {
            let cur = d.get();
            if cur >= 1 {
                Err(cur)
            } else {
                d.set(cur + 1);
                Ok(VehReentrancyGuard)
            }
        }) {
            Ok(res) => res,
            Err(_) => Err(1),
        }
    }

    #[inline(always)]
    pub fn current_depth() -> usize {
        VEH_REENTRANCY_DEPTH.try_with(|d| d.get()).unwrap_or(0)
    }
}

#[inline(always)]
pub fn get_veh_reentrancy_depth() -> usize {
    VehReentrancyGuard::current_depth()
}

#[inline(always)]
pub fn is_veh_reentrant() -> bool {
    VehReentrancyGuard::current_depth() > 0
}

/// Query current thread stack bounds from Windows x64 TEB
/// gs:[0x08] = StackBase (high memory bound)
/// gs:[0x10] = StackLimit (low memory bound)
///
/// # Safety
/// Reads Windows x64 `gs:[0x08]` and `gs:[0x10]` TEB fields.
#[inline(always)]
pub unsafe fn get_teb_stack_limits() -> (u64, u64) {
    let mut stack_base: u64;
    let mut stack_limit: u64;
    asm!(
        "mov {}, gs:[0x08]",
        "mov {}, gs:[0x10]",
        out(reg) stack_base,
        out(reg) stack_limit,
        options(nostack, readonly, preserves_flags)
    );
    (stack_limit, stack_base)
}

/// Strict stack frame validation with explicit boundary parameters (supports testing & shims)
///
/// # Safety
/// `initial_context` must be a valid `CONTEXT` reference. Stack reads are gated by bounds
/// and `VirtualQuery` readability checks.
pub unsafe fn validate_stack_frames_with_bounds(
    initial_context: &CONTEXT,
    _image_base: u64,
    stack_limit: u64,
    stack_base: u64,
) -> bool {
    // 1. Initial frame and bounds validation (reject inverted or zero stack bounds)
    if stack_base <= stack_limit
        || initial_context.Rip == 0
        || initial_context.Rsp == 0
        || !initial_context.Rsp.is_multiple_of(8)
    {
        return false;
    }

    let Some(init_end) = initial_context.Rsp.checked_add(8) else {
        return false;
    };
    if initial_context.Rsp < stack_limit || init_end > stack_base {
        return false;
    }

    let mut ctx = ptr::read(initial_context);
    let mut frames_walked = 0;

    // Walk at least 2 frames (Caller -> Callee)
    while frames_walked < 2 {
        if ctx.Rip == 0 || ctx.Rsp == 0 || !ctx.Rsp.is_multiple_of(8) {
            return false;
        }

        let Some(frame_end) = ctx.Rsp.checked_add(8) else {
            return false;
        };
        if ctx.Rsp < stack_limit || frame_end > stack_base {
            return false;
        }
        if !is_valid_readable_range(ctx.Rsp as usize, 8) {
            return false;
        }

        let mut image_base_out = 0u64;
        let entry = RtlLookupFunctionEntry(ctx.Rip, &mut image_base_out, ptr::null_mut());

        if entry.is_null() {
            // Leaf function unwinding: ret_addr is stored at [Rsp]
            // Safe leaf frame dereference: RSP is 8-byte aligned, in bounds, and VirtualQuery-readable
            let ret_addr = ptr::read_volatile(ctx.Rsp as *const u64);
            if ret_addr == 0 {
                return false;
            }
            ctx.Rip = ret_addr;
            ctx.Rsp = frame_end;
        } else {
            // Non-leaf function: RtlVirtualUnwind
            let mut handler_data: *mut c_void = ptr::null_mut();
            let mut establisher_frame: u64 = 0;

            RtlVirtualUnwind(
                0, // UNW_FLAG_NHANDLER
                image_base_out,
                ctx.Rip,
                entry,
                &mut ctx,
                &mut handler_data,
                &mut establisher_frame,
                ptr::null_mut(),
            );
        }

        if ctx.Rip == 0 {
            return false;
        }

        frames_walked += 1;
    }

    // Mathematical Invariant: frames_walked MUST be at least 2
    frames_walked >= 2
}

/// Production entry point querying live TEB stack bounds
///
/// # Safety
/// Reads TEB stack bounds and unwinds the current thread's stack frames.
#[inline(always)]
pub unsafe fn validate_stack_frames(initial_context: &CONTEXT, image_base: u64) -> bool {
    let (stack_limit, stack_base) = get_teb_stack_limits();
    validate_stack_frames_with_bounds(initial_context, image_base, stack_limit, stack_base)
}

/// Verify DRx registers using TinyVM.
///
/// Enforces:
/// 1. Clean state: `Dr7 == 0 && Dr0 == 0 && Dr1 == 0 && Dr2 == 0 && Dr3 == 0`
/// 2. Authorized heartbeat: `vm_key != 0 && Dr7 != 0 && (Dr7 & 0x2000) == 0 && Dr0 == vm_key * 0x13371337 && Dr1 == 0 && Dr2 == 0 && Dr3 == 0`
///
/// # Safety
/// `context` must be a valid `CONTEXT` reference.
pub unsafe fn verify_drx_integrity(context: &CONTEXT) -> bool {
    let dr7 = context.Dr7;
    let dr0 = context.Dr0;
    let dr1 = context.Dr1;
    let dr2 = context.Dr2;
    let dr3 = context.Dr3;

    // Snapshot vm_key and integrity_token ONCE so encoder and TinyVM share identical state
    let vm_key_u8 = GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::Acquire);
    let integrity_token = crate::protector::pe_integrity::INTEGRITY_TOKEN.load(Ordering::Acquire);
    let vm_key = vm_key_u8 as u64;
    let expected_heartbeat = vm_key.wrapping_mul(0x13371337);

    // Zero-allocation stack bytecode buffer (99 + 139 + 2 = 240 bytes)
    let mut plain_bc = [0u8; 240];
    let mut idx = 0usize;
    let k = 0x55u8;

    let push_byte = |bc: &mut [u8; 240], cursor: &mut usize, b: u8| {
        if let Some(slot) = bc.get_mut(*cursor) {
            *slot = b;
            *cursor += 1;
        }
    };
    let push_u64 = |bc: &mut [u8; 240], cursor: &mut usize, v: u64| {
        let end = cursor.saturating_add(8);
        if let Some(slice) = bc.get_mut(*cursor..end) {
            slice.copy_from_slice(&v.to_le_bytes());
            *cursor = end;
        }
    };
    let push_eq = |bc: &mut [u8; 240], cursor: &mut usize, a: u64, b: u64| {
        push_byte(bc, cursor, VmOp::op_load_imm());
        push_u64(bc, cursor, a);
        push_byte(bc, cursor, VmOp::op_load_imm());
        push_u64(bc, cursor, b);
        push_byte(bc, cursor, VmOp::op_cmp_eq());
    };
    let push_ne = |bc: &mut [u8; 240], cursor: &mut usize, a: u64, b: u64| {
        push_byte(bc, cursor, VmOp::op_load_imm());
        push_u64(bc, cursor, a);
        push_byte(bc, cursor, VmOp::op_load_imm());
        push_u64(bc, cursor, b);
        push_byte(bc, cursor, VmOp::op_cmp_ne());
    };

    // Branch A: clean = (dr7 == 0) & (dr0 == 0) & (dr1 == 0) & (dr2 == 0) & (dr3 == 0)
    push_eq(&mut plain_bc, &mut idx, dr7, 0);
    push_eq(&mut plain_bc, &mut idx, dr0, 0);
    push_byte(&mut plain_bc, &mut idx, VmOp::op_and());
    push_eq(&mut plain_bc, &mut idx, dr1, 0);
    push_byte(&mut plain_bc, &mut idx, VmOp::op_and());
    push_eq(&mut plain_bc, &mut idx, dr2, 0);
    push_byte(&mut plain_bc, &mut idx, VmOp::op_and());
    push_eq(&mut plain_bc, &mut idx, dr3, 0);
    push_byte(&mut plain_bc, &mut idx, VmOp::op_and());

    // Branch B: auth = (vm_key != 0) & (dr7 != 0) & ((dr7 & 0x2000) == 0) & (dr0 == expected_heartbeat) & (dr1 == 0) & (dr2 == 0) & (dr3 == 0)
    push_ne(&mut plain_bc, &mut idx, vm_key, 0);
    push_ne(&mut plain_bc, &mut idx, dr7, 0);
    push_byte(&mut plain_bc, &mut idx, VmOp::op_and());
    push_eq(&mut plain_bc, &mut idx, dr7 & 0x2000, 0);
    push_byte(&mut plain_bc, &mut idx, VmOp::op_and());
    push_eq(&mut plain_bc, &mut idx, dr0, expected_heartbeat);
    push_byte(&mut plain_bc, &mut idx, VmOp::op_and());
    push_eq(&mut plain_bc, &mut idx, dr1, 0);
    push_byte(&mut plain_bc, &mut idx, VmOp::op_and());
    push_eq(&mut plain_bc, &mut idx, dr2, 0);
    push_byte(&mut plain_bc, &mut idx, VmOp::op_and());
    push_eq(&mut plain_bc, &mut idx, dr3, 0);
    push_byte(&mut plain_bc, &mut idx, VmOp::op_and());

    // Result = clean | auth
    push_byte(&mut plain_bc, &mut idx, VmOp::op_or());
    push_byte(&mut plain_bc, &mut idx, VmOp::op_exit());
    debug_assert_eq!(idx, 240);

    let encoded = crate::protector::tiny_vm::encode_bytecode_array_with_keys(
        &plain_bc,
        k,
        integrity_token,
        vm_key_u8,
    );
    crate::protector::tiny_vm::vm_execute_with_keys(&encoded, k, 0, integrity_token, vm_key_u8) != 0
}

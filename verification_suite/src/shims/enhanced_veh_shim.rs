//! Enhanced VEH Shim
//!
//! Re-exports hardened `fuckDebug::protector::enhanced_veh` APIs and provides
//! zero-dependency test constructors for `EXCEPTION_RECORD`, `CONTEXT`, and
//! `EXCEPTION_POINTERS` isolation in Bolero verification harnesses.

pub use fuckDebug::protector::enhanced_veh::{
    evaluate_veh_phase1, get_full_text_section_bounds, get_teb_stack_limits,
    get_veh_reentrancy_depth, init_master_veh, is_veh_reentrant, master_veh_handler,
    poison_thread_context, resolve_pe_text_bounds_from_base, safe_exit_stub, validate_stack_frames,
    validate_stack_frames_with_bounds, verify_drx_integrity, VehReentrancyGuard, RUNTIME_FUNCTION,
};
pub use fuckDebug::protector::global_state::{CONTEXT, EXCEPTION_POINTERS, EXCEPTION_RECORD};

/// Constructs a zeroed `EXCEPTION_RECORD` with the given code and address.
#[inline(always)]
pub fn make_exception_record(
    exception_code: u32,
    exception_address: *mut std::ffi::c_void,
) -> EXCEPTION_RECORD {
    EXCEPTION_RECORD {
        ExceptionCode: exception_code,
        ExceptionFlags: 0,
        ExceptionRecord: std::ptr::null_mut(),
        ExceptionAddress: exception_address,
        NumberParameters: 0,
        ExceptionInformation: [0; 15],
    }
}

/// Constructs a zeroed `CONTEXT` with explicit `Rip`, `Rsp`, and `Dr0..Dr3`, `Dr7`.
#[inline(always)]
pub fn make_drx_context(
    rip: u64,
    rsp: u64,
    dr7: u64,
    dr0: u64,
    dr1: u64,
    dr2: u64,
    dr3: u64,
) -> CONTEXT {
    CONTEXT {
        Rip: rip,
        Rsp: rsp,
        Dr7: dr7,
        Dr0: dr0,
        Dr1: dr1,
        Dr2: dr2,
        Dr3: dr3,
        ..Default::default()
    }
}

/// Constructs an `EXCEPTION_POINTERS` bundle from mutable record and context references.
///
/// # Safety
/// Returned `EXCEPTION_POINTERS` contains raw pointers to `record` and `context`; caller
/// must ensure both outlive its use.
#[inline(always)]
pub unsafe fn make_exception_pointers(
    record: *mut EXCEPTION_RECORD,
    context: *mut CONTEXT,
) -> EXCEPTION_POINTERS {
    EXCEPTION_POINTERS {
        ExceptionRecord: record,
        ContextRecord: context,
    }
}

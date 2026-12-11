#![allow(dead_code)]

//! Decoy System - Honey Pot Pattern for Anti-Reverse Engineering
//! Contains decoy functions that look important but are designed to catch hackers who try to patch them
//!
//! # Zero-Dependency Policy
//! This module uses PURE FFI declarations only. No windows-rs or winapi crates.

use std::arch::asm;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

// ============================================================================
// PURE FFI DECLARATIONS (Zero-Dependency Policy)
// ============================================================================

#[link(name = "kernel32")]
extern "system" {
    /// Win32 API: Determines whether the calling process is being debugged by a user-mode debugger.
    /// Returns non-zero if the process is being debugged, zero otherwise.
    ///
    /// # Safety
    /// This is a safe Win32 API with no side effects. It simply queries the PEB's BeingDebugged flag.
    fn IsDebuggerPresent() -> i32;
}

// ============================================================================
// GLOBAL STATE
// ============================================================================

// Global atomic flag to track if decoy functions have been tampered with
static DECOY_TAMPERED: AtomicBool = AtomicBool::new(false);

// Counter for how many times tampering has been detected
static TAMPER_DETECTION_COUNT: AtomicUsize = AtomicUsize::new(0);

pub static EXPECTED_KERNEL_DEBUGGER_HASH: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(0);
pub static EXPECTED_PROCESS_DEBUGGED_HASH: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(0);
pub static EXPECTED_ANTI_TAMPER_HASH: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(0);

/// Maps a raw 32-bit checksum into a strictly non-zero golden hash so `0` remains unambiguous
/// as the "uninitialized" sentinel in atomic checksum slots.
#[inline(always)]
pub fn non_zero_golden_hash(raw: u32) -> u32 {
    if raw == 0 {
        0x9E37_79B9
    } else {
        raw
    }
}

/// Pre-computes and initializes golden checksums for decoy functions at system startup (FLAW-07)
pub fn init_decoy_system() {
    let k_ptr = check_kernel_debugger as *const fn() -> bool as *const u8;
    let p_ptr = is_process_being_debugged as *const fn() -> bool as *const u8;
    let a_ptr = anti_tamper_validation as *const fn() -> bool as *const u8;

    unsafe {
        if !is_function_patched(k_ptr) {
            let h = non_zero_golden_hash(calculate_checksum(k_ptr, 16));
            EXPECTED_KERNEL_DEBUGGER_HASH.store(h, Ordering::SeqCst);
        }
        if !is_function_patched(p_ptr) {
            let h = non_zero_golden_hash(calculate_checksum(p_ptr, 16));
            EXPECTED_PROCESS_DEBUGGED_HASH.store(h, Ordering::SeqCst);
        }
        if !is_function_patched(a_ptr) {
            let h = non_zero_golden_hash(calculate_checksum(a_ptr, 16));
            EXPECTED_ANTI_TAMPER_HASH.store(h, Ordering::SeqCst);
        }
    }
}

#[inline]
fn decoy_modrm_len(payload: &[u8], modrm_idx: usize) -> Option<usize> {
    let modrm = *payload.get(modrm_idx)?;
    let mod_bits = modrm >> 6;
    let rm = modrm & 7;
    match mod_bits {
        3 => Some(1),
        0 => {
            if rm == 4 {
                let sib = *payload.get(modrm_idx.checked_add(1)?)?;
                let base = sib & 7;
                if base == 5 {
                    Some(6)
                } else {
                    Some(2)
                }
            } else if rm == 5 {
                Some(5)
            } else {
                Some(1)
            }
        }
        1 => Some(if rm == 4 { 3 } else { 2 }),
        _ => Some(if rm == 4 { 6 } else { 5 }),
    }
}

#[inline]
fn decoy_decode_next_ip(payload: &[u8], ip: usize) -> Option<(bool, usize)> {
    if ip >= 5 || ip >= payload.len() {
        return None;
    }

    let mut idx = ip;
    let mut has_66 = false;
    let mut prefix_count = 0usize;
    while prefix_count < 4 {
        let Some(&b) = payload.get(idx) else {
            break;
        };
        if matches!(
            b,
            0x66 | 0x67 | 0xF0 | 0xF2 | 0xF3 | 0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65
        ) {
            if b == 0x66 {
                has_66 = true;
            }
            idx += 1;
            prefix_count += 1;
        } else {
            break;
        }
    }

    let mut has_rex_w = false;
    if let Some(&rex) = payload.get(idx) {
        if (0x40..=0x4F).contains(&rex) {
            has_rex_w = (rex & 0x08) != 0;
            idx += 1;
        }
    }

    let op_idx = idx;
    if op_idx >= 5 {
        return None;
    }
    let op = *payload.get(op_idx)?;
    if matches!(op, 0xC3 | 0xCC | 0xEB | 0xE9) {
        return Some((true, op_idx + 1));
    }
    if op == 0xFF {
        if let Some(&next_b) = payload.get(op_idx + 1) {
            if (next_b & 0x38) == 0x20 {
                return Some((true, op_idx + 2));
            }
        }
    }

    let imm_word = if has_66 && !has_rex_w { 2 } else { 4 };
    let next_ip = match op {
        0x50..=0x5F | 0x90 | 0x9C | 0x9D | 0xC9 => op_idx + 1,
        0x6A | 0xB0..=0xB7 | 0x04 | 0x0C | 0x14 | 0x1C | 0x24 | 0x2C | 0x34 | 0x3C | 0xA8 => {
            op_idx + 2
        }
        0x68 => {
            let ret_ip = op_idx + 1 + imm_word;
            if payload.get(ret_ip).copied() == Some(0xC3) {
                return Some((true, ret_ip + 1));
            }
            ret_ip
        }
        0x05 | 0x0D | 0x15 | 0x1D | 0x25 | 0x2D | 0x35 | 0x3D | 0xA9 => op_idx + 1 + imm_word,
        0xB8..=0xBF => op_idx + 1 + if has_rex_w { 8 } else { imm_word },
        0x80 | 0x82 | 0x83 | 0xC0 | 0xC1 | 0xC6 | 0x6B => {
            let ml = decoy_modrm_len(payload, op_idx + 1)?;
            op_idx + 1 + ml + 1
        }
        0x81 | 0xC7 | 0x69 => {
            let ml = decoy_modrm_len(payload, op_idx + 1)?;
            op_idx + 1 + ml + imm_word
        }
        0xF6 => {
            let ml = decoy_modrm_len(payload, op_idx + 1)?;
            let reg = (*payload.get(op_idx + 1)? >> 3) & 7;
            op_idx + 1 + ml + usize::from(reg <= 1)
        }
        0xF7 => {
            let ml = decoy_modrm_len(payload, op_idx + 1)?;
            let reg = (*payload.get(op_idx + 1)? >> 3) & 7;
            op_idx + 1 + ml + if reg <= 1 { imm_word } else { 0 }
        }
        0x00..=0x03
        | 0x08..=0x0B
        | 0x10..=0x13
        | 0x18..=0x1B
        | 0x20..=0x23
        | 0x28..=0x2B
        | 0x30..=0x33
        | 0x38..=0x3B
        | 0x63
        | 0x84..=0x8B
        | 0x8D
        | 0x8F
        | 0xD0..=0xD3
        | 0xFE
        | 0xFF => {
            let ml = decoy_modrm_len(payload, op_idx + 1)?;
            op_idx + 1 + ml
        }
        0x0F => {
            let op2 = *payload.get(op_idx + 1)?;
            if (0x80..=0x8F).contains(&op2) {
                op_idx + 2 + 4
            } else if matches!(
                op2,
                0x10..=0x1F | 0x28..=0x2F | 0x40..=0x4F | 0xAF | 0xB6 | 0xB7 | 0xBE | 0xBF
            ) {
                let ml = decoy_modrm_len(payload, op_idx + 2)?;
                op_idx + 2 + ml
            } else {
                return None;
            }
        }
        _ => return None,
    };

    Some((false, next_ip))
}

/// Helper to evaluate whether a hook payload represents a tampered decoy function (FLAW-07 / F8).
/// Uses x86-64 instruction-boundary decoding over the 5-byte entry window plus 12/13-byte
/// `mov r64, imm64; jmp r64` trampolines and 3+ NOP sleds, eliminating false positives on
/// clean compiler prologues containing `0xCC`/`0xEB`/`0xE9` in immediate or displacement operands.
pub fn is_decoy_payload_tampered(payload: &[u8]) -> bool {
    if payload.is_empty() || payload.iter().all(|&b| b == 0) {
        return false;
    }

    // 1. Leading NOP sled (>= 3 NOPs)
    let mut nop_count = 0usize;
    while payload.get(nop_count).copied() == Some(0x90) {
        nop_count += 1;
        if nop_count >= 3 {
            return true;
        }
    }

    let entry = nop_count;
    if entry >= payload.len() {
        return false;
    }

    // 2. 12-byte and 13-byte absolute register-detour trampolines (`mov r64, imm64; jmp/call r64`)
    if let Some(win12) = payload.get(entry..entry + 12) {
        if (win12[0] & 0xF8) == 0x48
            && (0xB8..=0xBF).contains(&win12[1])
            && win12[10] == 0xFF
            && ((0xD0..=0xD7).contains(&win12[11]) || (0xE0..=0xE7).contains(&win12[11]))
        {
            return true;
        }
    }
    if let Some(win13) = payload.get(entry..entry + 13) {
        if (win13[0] & 0xF8) == 0x48
            && (win13[1] & 0xF8) == 0xB8
            && (win13[10] & 0xF0) == 0x40
            && win13[11] == 0xFF
            && ((0xD0..=0xD7).contains(&win13[12]) || (0xE0..=0xE7).contains(&win13[12]))
        {
            return true;
        }
    }

    // 3. Up to 5-step x86-64 instruction-boundary decode within entry window (op_idx < 5)
    let mut ip = entry;
    for _ in 0..5 {
        match decoy_decode_next_ip(payload, ip) {
            Some((true, _)) => return true,
            Some((false, next_ip)) => ip = next_ip,
            None => break,
        }
    }

    false
}

/// Compile-time FNV-1a 32-bit hash over byte slices (eliminates plaintext probe names from `.rdata`).
pub const fn const_fnv1a_bytes(bytes: &[u8]) -> u32 {
    let mut hash = 0x811C_9DC5u32;
    let mut i = 0;
    while i < bytes.len() {
        hash ^= bytes[i] as u32;
        hash = hash.wrapping_mul(0x0100_0193);
        i += 1;
    }
    hash
}

const HASH_CHECK_KERNEL_DEBUGGER: u32 = const_fnv1a_bytes(b"check_kernel_debugger");
const HASH_IS_PROCESS_BEING_DEBUGGED: u32 = const_fnv1a_bytes(b"is_process_being_debugged");
const HASH_ANTI_TAMPER_VALIDATION: u32 = const_fnv1a_bytes(b"anti_tamper_validation");

#[inline(never)]
/// Fake kernel debugger check - looks important but does minimal checking
fn check_kernel_debugger() -> bool {
    // Prevent compiler from stripping this function or its logic
    std::hint::black_box(());

    // Basic check that's easy to bypass but looks important
    let result = std::hint::black_box(unsafe {
        // SAFETY: IsDebuggerPresent is a pure query function with no side effects.
        // It reads the PEB's BeingDebugged flag and returns 0 or non-zero.
        // This function cannot cause undefined behavior or memory corruption.
        IsDebuggerPresent() != 0
    });

    // Perform tamper detection after the check
    detect_decoy_tampering_by_hash(HASH_CHECK_KERNEL_DEBUGGER);

    result // Return the result directly
}

#[inline(never)]
/// Fake process debugging check - another decoy that looks critical
pub fn is_process_being_debugged() -> bool {
    std::hint::black_box(());

    // Simple check that's easy to fool but looks important
    let result = std::hint::black_box(unsafe {
        // SAFETY: IsDebuggerPresent is a pure query function with no side effects.
        // It reads the PEB's BeingDebugged flag and returns 0 or non-zero.
        // This function cannot cause undefined behavior or memory corruption.
        IsDebuggerPresent() != 0
    });

    // Perform tamper detection after the check
    detect_decoy_tampering_by_hash(HASH_IS_PROCESS_BEING_DEBUGGED);

    !result // Return true if no debugger detected (opposite to confuse)
}

#[inline(never)]
/// Fake anti-tamper validation - sounds important but is just a trap
fn anti_tamper_validation() -> bool {
    std::hint::black_box(());

    // Simple check that looks complex
    let entropy = get_cpu_entropy();
    let fake_threshold = 0x12345678u32;

    // This check is meaningless but looks important
    let result = std::hint::black_box((entropy ^ fake_threshold) != 0);

    // Perform tamper detection after the check
    detect_decoy_tampering_by_hash(HASH_ANTI_TAMPER_VALIDATION);

    result
}

/// Detect decoy function tampering using precomputed FNV-1a probe hashes.
pub fn detect_decoy_tampering_by_hash(fn_hash: u32) {
    let (func_ptr, target_atomic) = match fn_hash {
        HASH_CHECK_KERNEL_DEBUGGER => (
            check_kernel_debugger as *const fn() -> bool as *const u8,
            &EXPECTED_KERNEL_DEBUGGER_HASH,
        ),
        HASH_IS_PROCESS_BEING_DEBUGGED => (
            is_process_being_debugged as *const fn() -> bool as *const u8,
            &EXPECTED_PROCESS_DEBUGGED_HASH,
        ),
        HASH_ANTI_TAMPER_VALIDATION => (
            anti_tamper_validation as *const fn() -> bool as *const u8,
            &EXPECTED_ANTI_TAMPER_HASH,
        ),
        _ => return,
    };

    // Check for common patch patterns first (this catches RET patches immediately)
    let is_patched = unsafe { is_function_patched(func_ptr) };

    // Calculate a simple checksum of the function prologue (first 16 bytes), mapped non-zero
    let checksum = non_zero_golden_hash(unsafe { calculate_checksum(func_ptr, 16) });

    // Compare with expected checksums using Acquire/CAS ordering
    let expected = target_atomic.load(Ordering::Acquire);
    let is_checksum_modified = if expected == 0 {
        if is_patched {
            true
        } else {
            match target_atomic.compare_exchange(0, checksum, Ordering::SeqCst, Ordering::Acquire) {
                Ok(_) => false,
                Err(actual) => checksum != actual,
            }
        }
    } else {
        checksum != expected
    };

    // If either patch pattern is detected OR checksum is modified, trigger tamper detection
    if is_patched || is_checksum_modified {
        // Set the tamper flag if modification is detected
        DECOY_TAMPERED.store(true, Ordering::SeqCst);

        // Increment tamper detection counter
        TAMPER_DETECTION_COUNT.fetch_add(1, Ordering::SeqCst);

        // Add suspicion score through the global state with high penalty
        add_tamper_suspicion();
    }
}

/// Function to detect if decoy functions have been tampered with
/// Uses checksums and pattern detection to detect if the function code has been modified
pub fn detect_decoy_tampering(function_name: &str) {
    detect_decoy_tampering_by_hash(const_fnv1a_bytes(function_name.as_bytes()));
}

/// Calculate a simple checksum of memory region.
///
/// # Safety
/// `ptr` must be null or valid for volatile reads of `len` bytes.
pub unsafe fn calculate_checksum(ptr: *const u8, len: usize) -> u32 {
    if ptr.is_null() || len == 0 {
        return 0;
    }

    let mut checksum = 0u32;

    for i in 0..len {
        let byte = std::ptr::read_volatile(ptr.add(i));
        checksum = checksum
            .wrapping_add(byte as u32)
            .wrapping_mul(31)
            .wrapping_add(1);
    }

    checksum
}

/// Check if the function has been patched with common patch patterns.
///
/// # Safety
/// `ptr` must be null or point to at least 16 readable bytes of executable code.
pub unsafe fn is_function_patched(ptr: *const u8) -> bool {
    if ptr.is_null() {
        return false;
    }

    let mut buf = [0u8; 16];
    for (i, slot) in buf.iter_mut().enumerate() {
        *slot = std::ptr::read_volatile(ptr.add(i));
    }
    is_decoy_payload_tampered(&buf)
}

/// Get CPU entropy for additional checks
fn get_cpu_entropy() -> u32 {
    let mut result: u32 = 0;
    let success: u8;

    unsafe {
        asm!(
            "xor {result:r}, {result:r}",      // Clear result
            "rdrand {result:r}",             // Try to get random value from CPU
            "setc {success}",              // Set success flag based on carry flag
            result = out(reg) result,
            success = out(reg_byte) success,
            options(nomem, nostack)
        );
    }

    // If RDRAND failed, fall back to a combination of RDTSC and other sources
    if success == 0 {
        let (low, high): (u32, u32);
        unsafe {
            asm!(
                "lfence",
                "rdtsc",
                "lfence",
                out("eax") low,
                out("edx") high,
                options(nomem, nostack)
            );
        }
        result = low ^ high;
    }

    result
}

/// Add suspicion when tampering is detected (non-blocking so redirected VEH frames never deadlock)
fn add_tamper_suspicion() {
    use crate::protector::global_state::DetectionSeverity;
    // Use lock-free deferred fallback if INTEGRITY_LOCK_OWNER is currently held (e.g., inside VEH ExitThread redirection)
    crate::protector::global_state::try_add_suspicion(DetectionSeverity::High);
}

/// Check if any decoy function has been tampered with
pub fn is_decoy_tampered() -> bool {
    DECOY_TAMPERED.load(Ordering::SeqCst)
}

/// Get the number of times tampering has been detected
pub fn get_tamper_count() -> usize {
    TAMPER_DETECTION_COUNT.load(Ordering::SeqCst)
}

/// Restore decoy tamper state and expected hashes (for RAII test isolation)
pub fn restore_tamper_state(
    tampered: bool,
    count: usize,
    kernel_hash: u32,
    process_hash: u32,
    anti_tamper_hash: u32,
) {
    DECOY_TAMPERED.store(tampered, Ordering::SeqCst);
    TAMPER_DETECTION_COUNT.store(count, Ordering::SeqCst);
    EXPECTED_KERNEL_DEBUGGER_HASH.store(kernel_hash, Ordering::SeqCst);
    EXPECTED_PROCESS_DEBUGGED_HASH.store(process_hash, Ordering::SeqCst);
    EXPECTED_ANTI_TAMPER_HASH.store(anti_tamper_hash, Ordering::SeqCst);
}

/// Reset the tamper detection state (for testing purposes)
#[cfg(test)]
pub fn reset_tamper_detection() {
    restore_tamper_state(false, 0, 0, 0, 0);
}

/// Function to perform anti-hooking checks in real system functions
/// This should be called from actual protection functions to detect tampering
pub fn perform_anti_hooking_check() {
    // Perform integrity checks on all decoy functions using hashed identifiers
    detect_decoy_tampering_by_hash(HASH_CHECK_KERNEL_DEBUGGER);
    detect_decoy_tampering_by_hash(HASH_IS_PROCESS_BEING_DEBUGGED);
    detect_decoy_tampering_by_hash(HASH_ANTI_TAMPER_VALIDATION);
}

/// Watchdog function that performs random checks on decoy functions
/// This is called externally to monitor the decoy functions without them knowing
pub fn watchdog_check_decoys() -> bool {
    // Perform checks on all decoy functions and return if any tampering was detected
    let original_tampered = is_decoy_tampered();

    // Perform integrity checks on all decoy functions using hashed identifiers
    detect_decoy_tampering_by_hash(HASH_CHECK_KERNEL_DEBUGGER);
    detect_decoy_tampering_by_hash(HASH_IS_PROCESS_BEING_DEBUGGED);
    detect_decoy_tampering_by_hash(HASH_ANTI_TAMPER_VALIDATION);

    // Return true if tampering was detected during this check
    is_decoy_tampered() && !original_tampered // Only return true if newly detected
}

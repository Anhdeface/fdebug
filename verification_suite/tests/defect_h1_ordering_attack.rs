#![allow(unused_imports, dead_code)]

//! # H1 End-to-End Proof: Anchor-From-Live-Memory Ordering Attack
//!
//! Companion to `defect_patch_resistance.rs`. That file proves the *shape* of
//! the weakness (the `.text` anchor is runtime-derived). This file proves the
//! *consequence* with real patched bytes.
//!
//! ## The attack
//!
//! `init_shard_table()` hashes the loaded `.text` image and caches the result
//! in `SHARD_TABLE` (`OnceLock`). Reference and subject come from the same
//! mutable memory. Initialization happens at process attach (TLS callback), so
//! an attacker cannot patch "before init" *after* the process starts -- but
//! they do not need to: patch the executable **on disk** and the very first
//! snapshot already describes the patched image. Every later integrity check
//! then agrees with itself.
//!
//! ## How it is proven
//!
//! 1. Copy the current test executable to a temp path.
//! 2. Flip one byte inside `INERT_TEXT_ANCHOR` (1024 bytes of `0x90` living in
//!    `.text`, never executed) *in the file*, via its PE file offset.
//! 3. Run the copy; it reports `verdict_some=true`, i.e. the integrity layer
//!    validates a modified image.
//!
//! ## Controls
//!
//! "Tampering is undetectable" only means something if the detector works at
//! all, so:
//! - the unpatched copy must verify (`verdict_some=true`), proving the copy and
//!   patch machinery did not merely break the binary;
//! - the same byte patch applied **after** initialization, in-process, must be
//!   caught (`verdict_some=false`, trap token evolved).
//!
//! ## Scope (what this does NOT claim)
//!
//! It demonstrates that the integrity layer is neutralizable by ordering. It
//! does not by itself obtain a `VerifiedCapability` for a wrong license key,
//! because `verify_secret` also couples the VM mask and the clean-state mask.

use std::process::Command;
use std::sync::atomic::Ordering;

use bolero::check;

use verification_suite::protector::{global_state, pe_integrity};

#[cfg(target_os = "windows")]
extern "system" {
    fn VirtualProtect(
        lpAddress: *mut std::ffi::c_void,
        dwSize: usize,
        flNewProtect: u32,
        lpflOldProtect: *mut u32,
    ) -> i32;
    fn GetModuleHandleW(lpModuleName: *const u16) -> *mut u8;
}

#[cfg(target_os = "windows")]
const PAGE_EXECUTE_READ: u32 = 0x20;
#[cfg(target_os = "windows")]
const PAGE_EXECUTE_READWRITE: u32 = 0x40;

/// Env var selecting the scenario inside the child process.
const SCENARIO_ENV: &str = "FDBG_PATCH_SCENARIO";
/// Env var carrying the byte index inside the inert anchor to flip.
const OFFSET_ENV: &str = "FDBG_PATCH_OFFSET";

const SCENARIO_CHECK_ONLY: &str = "check-only";
const SCENARIO_TAMPER_AFTER_INIT: &str = "tamper-after-init";

/// Parses the loaded module's PE headers: returns `(text_va, text_size,
/// text_raw_ptr, text_raw_size)` for `.text`, or `None`.
#[cfg(target_os = "windows")]
unsafe fn text_section_layout(base: *mut u8) -> Option<(usize, usize, u32, u32)> {
    let dos = base as *const u8;
    let lfanew = *(dos.add(0x3C) as *const u32) as usize;
    let nt = dos.add(lfanew);
    let num_sections = *(nt.add(6) as *const u16) as usize;
    let opt_size = *(nt.add(20) as *const u16) as usize;
    for i in 0..num_sections {
        let sec = nt.add(24 + opt_size + i * 40);
        if &*(sec as *const [u8; 5]) == b".text" {
            let vsize = *(sec.add(8) as *const u32) as usize;
            let vaddr = *(sec.add(12) as *const u32) as usize;
            let raw_size = *(sec.add(16) as *const u32);
            let raw_ptr = *(sec.add(20) as *const u32);
            return Some((base as usize + vaddr, vsize, raw_ptr, raw_size));
        }
    }
    None
}

/// Child-process entry point: performs one scenario and prints a machine
/// readable verdict line.
///
/// The parent invokes it as `--exact test_h1_subprocess_entry`. A normal test
/// run never sets `SCENARIO_ENV`, so this returns immediately.
#[cfg(target_os = "windows")]
#[test]
fn test_h1_subprocess_entry() {
    let Ok(scenario) = std::env::var(SCENARIO_ENV) else {
        return; // Not a child invocation.
    };
    let index: usize = std::env::var(OFFSET_ENV)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
        % pe_integrity::INERT_TEXT_ANCHOR.len();

    match scenario.as_str() {
        SCENARIO_CHECK_ONLY => {
            let verdict = pe_integrity::verify_all_shards_integrity();
            println!("H1_CHILD verdict_some={}", verdict.is_some());
        }
        SCENARIO_TAMPER_AFTER_INIT => {
            // CONTROL: the table is already initialized on the clean image
            // (TLS attach), so patch afterwards and expect detection.
            assert!(
                pe_integrity::verify_all_shards_integrity().is_some(),
                "child: clean baseline must verify"
            );

            let base = unsafe { GetModuleHandleW(std::ptr::null()) };
            assert!(!base.is_null(), "child: module base");
            let (text_start, text_size, _, _) =
                unsafe { text_section_layout(base) }.expect("child: .text section");

            let anchor = pe_integrity::INERT_TEXT_ANCHOR.as_ptr() as usize;
            assert!(
                anchor >= text_start
                    && anchor + pe_integrity::INERT_TEXT_ANCHOR.len() <= text_start + text_size,
                "child: INERT_TEXT_ANCHOR must live inside .text"
            );

            let target = (anchor + index) as *mut u8;
            let mut old = 0u32;
            let ok = unsafe {
                VirtualProtect(
                    target as *mut core::ffi::c_void,
                    1,
                    PAGE_EXECUTE_READWRITE,
                    &mut old,
                )
            };
            assert_ne!(ok, 0, "child: VirtualProtect must succeed");

            let token_before = pe_integrity::INTEGRITY_TOKEN.load(Ordering::Acquire);
            unsafe { *target ^= 0xA5 };
            let verdict = pe_integrity::verify_all_shards_integrity();
            let token_after = pe_integrity::INTEGRITY_TOKEN.load(Ordering::Acquire);

            // Restore before printing so the child exits cleanly.
            unsafe {
                *target ^= 0xA5;
                let mut restored = 0u32;
                let _ = VirtualProtect(
                    target as *mut core::ffi::c_void,
                    1,
                    PAGE_EXECUTE_READ,
                    &mut restored,
                );
            }

            println!(
                "H1_CHILD verdict_some={} token_changed={}",
                verdict.is_some(),
                token_before != token_after
            );
        }
        other => panic!("child: unknown scenario {other}"),
    }
}

/// Spawns `exe` for `scenario` at `index` and returns its combined output.
#[cfg(target_os = "windows")]
fn run_child(exe: &std::path::Path, scenario: &str, index: usize) -> String {
    let out = Command::new(exe)
        .arg("--exact")
        .arg("test_h1_subprocess_entry")
        .arg("--nocapture")
        .env(SCENARIO_ENV, scenario)
        .env(OFFSET_ENV, index.to_string())
        .output()
        .expect("spawn child");
    let mut s = String::from_utf8_lossy(&out.stdout).to_string();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    s
}

/// Copies the test executable into a temp dir and returns its path.
#[cfg(target_os = "windows")]
fn fresh_copy(tag: &str) -> std::path::PathBuf {
    let src = std::env::current_exe().expect("current test exe");
    let dir = std::env::temp_dir().join(format!("fdbg_h1_{}_{}", std::process::id(), tag));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let dst = dir.join("h1_child.exe");
    std::fs::copy(&src, &dst).expect("copy exe");
    dst
}

/// Flips one byte of `INERT_TEXT_ANCHOR` inside the **file** `path`, using the
/// PE mapping `rva -> PointerToRawData` of the running image.
#[cfg(target_os = "windows")]
fn patch_anchor_on_disk(path: &std::path::Path, index: usize) {
    use std::io::{Read, Seek, SeekFrom, Write};

    let base = unsafe { GetModuleHandleW(std::ptr::null()) };
    assert!(!base.is_null());
    let (text_start, text_size, raw_ptr, raw_size) =
        unsafe { text_section_layout(base) }.expect(".text section");

    let anchor = pe_integrity::INERT_TEXT_ANCHOR.as_ptr() as usize;
    assert!(anchor >= text_start && anchor < text_start + text_size);
    let rva = (anchor - text_start) as u32 + index as u32;
    assert!(rva < raw_size, "anchor byte must be file-backed");

    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("open copy");
    let file_off = raw_ptr as u64 + rva as u64;
    let mut byte = [0u8; 1];
    f.seek(SeekFrom::Start(file_off)).expect("seek");
    f.read_exact(&mut byte).expect("read byte");
    let original = byte[0];
    byte[0] ^= 0xA5;
    f.seek(SeekFrom::Start(file_off)).expect("seek");
    f.write_all(&byte).expect("write byte");
    f.flush().expect("flush");

    // Read back: the proof is only meaningful if the file really changed.
    f.seek(SeekFrom::Start(file_off)).expect("seek");
    f.read_exact(&mut byte).expect("read back");
    assert_eq!(
        byte[0],
        original ^ 0xA5,
        "on-disk patch must be persisted (rva={rva})"
    );
    assert_ne!(byte[0], original, "on-disk patch must change the byte");
}

// ============================================================================
// H1 PROOF: an on-disk patch is adopted as the reference state
// ============================================================================

/// Sanity control: the unpatched copy behaves like the original executable.
#[cfg(target_os = "windows")]
#[test]
fn test_h1_control_unpatched_copy_verifies() {
    let exe = fresh_copy("clean");
    let out = run_child(&exe, SCENARIO_CHECK_ONLY, 0);
    assert!(
        out.contains("H1_CHILD verdict_some=true"),
        "CONTROL: unpatched copy must verify. Child output:\n{out}"
    );
}

/// **H1 (PROVEN end-to-end): a `.text` byte patched on disk before loading is
/// accepted as the reference state.**
///
/// `verdict_some=true` on a modified image is the exploit: the integrity layer
/// cannot distinguish "clean" from "patched before first snapshot", because
/// the anchor is computed from the same memory it later validates.
#[cfg(target_os = "windows")]
#[test]
fn prop_h1_on_disk_patch_is_accepted() {
    check!()
        .with_arbitrary::<u16>()
        .with_iterations(3)
        .for_each(|&raw| {
            let index = raw as usize % pe_integrity::INERT_TEXT_ANCHOR.len();
            let exe = fresh_copy(&format!("patched_{index}"));
            patch_anchor_on_disk(&exe, index);

            let out = run_child(&exe, SCENARIO_CHECK_ONLY, index);
            assert!(
                out.contains("H1_CHILD verdict_some=true"),
                "H1: after an on-disk .text patch, integrity must still report success \
                 (index={index}). Child output:\n{out}"
            );

            let _ = std::fs::remove_dir_all(exe.parent().unwrap());
        });
}

/// **CONTROL (must be detected): the same byte patch applied after
/// initialization is caught.**
///
/// This is what makes the H1 proof non-vacuous: the detector demonstrably
/// works against a stale table, so `verdict_some=true` above really is the
/// ordering bypass and not a broken check.
#[cfg(target_os = "windows")]
#[test]
fn prop_h1_control_tamper_after_init_is_detected() {
    check!()
        .with_arbitrary::<u16>()
        .with_iterations(3)
        .for_each(|&raw| {
            let index = raw as usize % pe_integrity::INERT_TEXT_ANCHOR.len();
            let exe = fresh_copy(&format!("after_{index}"));
            let out = run_child(&exe, SCENARIO_TAMPER_AFTER_INIT, index);

            assert!(
                out.contains("H1_CHILD verdict_some=false"),
                "CONTROL: tampering after init must fail verification (index={index}). \
                 Child output:\n{out}"
            );
            assert!(
                out.contains("token_changed=true"),
                "CONTROL: the trap token must evolve on detection (index={index}). \
                 Child output:\n{out}"
            );

            let _ = std::fs::remove_dir_all(exe.parent().unwrap());
        });
}

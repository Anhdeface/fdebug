#![allow(unused_imports, dead_code)]

//! # Uncovered `.text` Tail: executable bytes the integrity layer never hashes
//!
//! ## The gap
//!
//! `init_shard_table()` covers `[.text VirtualAddress, +VirtualSize)`. But the
//! loader maps the section up to `SizeOfRawData` (page-rounded), and the section
//! carries `IMAGE_SCN_MEM_EXECUTE`. So the byte range
//!
//! ```text
//! [text_start + VirtualSize, text_start + SizeOfRawData)
//! ```
//!
//! is mapped, executable, and **never hashed by any shard**. An attacker only
//! needs a code cave there (or a redirect into it) to run arbitrary code that
//! the integrity layer cannot see -- no key recovery, no VM reversal.
//!
//! ## What this file proves
//!
//! In a child process, patch one byte inside that tail, then run
//! `verify_all_shards_integrity()`. The expected (post-fix) verdict is
//! `verdict_some=false`. Before the fix it is `true`, i.e. the proof FAILS --
//! which is exactly the evidence that the gap exists.

use std::process::Command;

use verification_suite::protector::pe_integrity;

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

const SCENARIO_ENV: &str = "FDBG_TAIL_SCENARIO";
const SCENARIO_TAIL_PATCH: &str = "tail-patch";

/// `(text_va, virtual_size, size_of_raw_data)` of `.text`, read from the
/// loaded module headers.
#[cfg(target_os = "windows")]
unsafe fn text_layout(base: *mut u8) -> (usize, usize, usize) {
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
            let raw = *(sec.add(16) as *const u32) as usize;
            return (base as usize + vaddr, vsize, raw);
        }
    }
    panic!("child: .text section missing");
}

/// Child entry point. A normal run never sets `SCENARIO_ENV`.
#[cfg(target_os = "windows")]
#[test]
fn test_tail_subprocess_entry() {
    let Ok(scenario) = std::env::var(SCENARIO_ENV) else {
        return;
    };
    assert_eq!(scenario, SCENARIO_TAIL_PATCH);

    let base = unsafe { GetModuleHandleW(std::ptr::null()) };
    assert!(!base.is_null());
    let (text_start, vsize, raw) = unsafe { text_layout(base) };

    // Report the geometry so the proof is self-documenting.
    println!("TAIL_CHILD virtual_size={vsize} raw_size={raw}");

    if raw <= vsize {
        // Nothing to prove if the section is fully covered by raw padding.
        println!("TAIL_CHILD no_gap=true verdict_some=true");
        return;
    }

    // Pick a byte inside the executable-but-unhashed tail.
    let offset = vsize + (raw - vsize) / 2;
    let target = (text_start + offset) as *mut u8;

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

    unsafe { *target ^= 0xA5 };

    let verdict = pe_integrity::verify_all_shards_integrity();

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
        "TAIL_CHILD offset={offset} no_gap=false verdict_some={}",
        verdict.is_some()
    );
}

#[cfg(target_os = "windows")]
fn run_child() -> String {
    let exe = std::env::current_exe().expect("current test exe");
    let out = Command::new(exe)
        .arg("--exact")
        .arg("test_tail_subprocess_entry")
        .arg("--nocapture")
        .env(SCENARIO_ENV, SCENARIO_TAIL_PATCH)
        .output()
        .expect("spawn child");
    let mut s = String::from_utf8_lossy(&out.stdout).to_string();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    s
}

/// **A patch in the executable-but-unhashed `.text` tail must be detected.**
///
/// FAILS before the fix (`verdict_some=true`: the patch is invisible),
/// PASSES after (`verdict_some=false`).
#[cfg(target_os = "windows")]
#[test]
fn prop_text_tail_is_covered_by_integrity() {
    let out = run_child();
    assert!(
        out.contains("TAIL_CHILD"),
        "child must report geometry. Output:\n{out}"
    );
    if out.contains("no_gap=true") {
        return;
    }
    assert!(
        out.contains("verdict_some=false"),
        "a patch in [VirtualSize, SizeOfRawData) must be detected. Child output:\n{out}"
    );
}

#![allow(unused_imports, dead_code)]
#![cfg(target_os = "windows")]

//! # Read-Only Data Sections Are Not Integrity-Protected
//!
//! ## The gap
//!
//! Only `.text` is hashed. But the values an attacker actually wants to change
//! -- `SecretCommitment::expected_digest`, `salt`, `iterations`,
//! `integrity_bound` -- are `const`/static data that live in `.rdata`. A patcher
//! never has to touch executable code, never has to understand the VM, and never
//! trips the shard check: rewrite `expected_digest` to the digest of a key they
//! know, and `verify_digest_via_vm` compares their value against their own
//! value.
//!
//! ## What this file proves
//!
//! [`.rdata` is read-only at runtime, so a legitimate program never changes it.]
//! A byte patched inside `.rdata` must therefore be detected by the integrity
//! layer. Before the fix it is invisible (`verdict_some=true`), after the fix it
//! is caught (`verdict_some=false`).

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
const PAGE_READWRITE: u32 = 0x04;
#[cfg(target_os = "windows")]
const PAGE_READONLY: u32 = 0x02;

const SCENARIO_ENV: &str = "FDBG_RDATA_SCENARIO";

/// `(va, virtual_size)` of `.rdata`.
#[cfg(target_os = "windows")]
unsafe fn rdata_layout(base: *mut u8) -> Option<(usize, usize)> {
    let dos = base as *const u8;
    let lfanew = *(dos.add(0x3C) as *const u32) as usize;
    let nt = dos.add(lfanew);
    let num_sections = *(nt.add(6) as *const u16) as usize;
    let opt_size = *(nt.add(20) as *const u16) as usize;
    for i in 0..num_sections {
        let sec = nt.add(24 + opt_size + i * 40);
        if &*(sec as *const [u8; 6]) == b".rdata" {
            let vsize = *(sec.add(8) as *const u32) as usize;
            let vaddr = *(sec.add(12) as *const u32) as usize;
            return Some((base as usize + vaddr, vsize));
        }
    }
    None
}

/// Child entry point. A normal run never sets `SCENARIO_ENV`.
#[cfg(target_os = "windows")]
#[test]
fn test_rdata_subprocess_entry() {
    if std::env::var(SCENARIO_ENV).is_err() {
        return;
    }

    let base = unsafe { GetModuleHandleW(std::ptr::null()) };
    assert!(!base.is_null());
    let (start, size) = unsafe { rdata_layout(base) }.expect("child: .rdata section");

    // Patch a byte roughly in the middle: somewhere among the constants.
    let target = (start + size / 2) as *mut u8;
    let mut old = 0u32;
    let ok = unsafe {
        VirtualProtect(
            target as *mut core::ffi::c_void,
            1,
            PAGE_READWRITE,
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
            PAGE_READONLY,
            &mut restored,
        );
    }

    println!("RDATA_CHILD verdict_some={}", verdict.is_some());
}

#[cfg(target_os = "windows")]
fn run_child() -> String {
    let exe = std::env::current_exe().expect("current test exe");
    let out = Command::new(exe)
        .arg("--exact")
        .arg("test_rdata_subprocess_entry")
        .arg("--nocapture")
        .env(SCENARIO_ENV, "patch")
        .output()
        .expect("spawn child");
    let mut s = String::from_utf8_lossy(&out.stdout).to_string();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    s
}

/// **A patch in read-only `.rdata` must be detected.**
#[cfg(target_os = "windows")]
#[test]
fn prop_rdata_is_covered_by_integrity() {
    let out = run_child();
    assert!(
        out.contains("RDATA_CHILD"),
        "child must report. Output:\n{out}"
    );
    assert!(
        out.contains("RDATA_CHILD verdict_some=false"),
        "a patch to read-only constant data must be detected. Child output:\n{out}"
    );
}

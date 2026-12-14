#![allow(unused_imports, dead_code)]
#![cfg(target_os = "windows")]

//! # Cross-View Patch: rewriting a constant on disk defeats every reference
//!
//! ## The attack
//!
//! The integrity layer compares three views of the image:
//!
//! 1. live memory,
//! 2. the on-disk file as it was at init,
//! 3. the on-disk file as it is now.
//!
//! All three are derived from *the same artifact*: the executable file. An
//! attacker who patches that file **before launching it** does not have to
//! touch memory at all -- the loader maps the patched bytes, so memory and both
//! disk references agree from the first instruction. There is no "stale
//! reference" to catch, and no key to recover: the value being compared against
//! is rewritten together with the value it is compared to.
//!
//! This is strictly stronger than patching memory after init (which is caught)
//! and does not require understanding the TinyVM.
//!
//! ## The proof
//!
//! The test binary contains a `static` `SecretCommitment` in `.rdata`. The
//! parent copies the executable, rewrites the 32 bytes of `expected_digest` in
//! the **file** with the digest of an attacker-chosen secret, and runs the copy.
//! The child then verifies that attacker secret successfully -- a complete
//! bypass of the VM digest check, the capability check, and every integrity
//! reference.
//!
//! ## Scope
//!
//! This is a documented residual limitation, not a solved problem: closing it
//! requires an anchor that is not derived from the launched artifact (e.g. a
//! signature verified with a public key embedded in code, or a build-time hash
//! baked into the shards).

use std::process::Command;

use verification_suite::protector::{Protector, SecretCommitment};

#[cfg(target_os = "windows")]
extern "system" {
    fn GetModuleHandleW(lpModuleName: *const u16) -> *mut u8;
}

/// Attacker-chosen secret. They do not know the legitimate one.
const ATTACKER_SECRET: &[u8] = b"attacker-chosen-secret";

/// The legitimate secret, used only to build the control payload that the
/// forged capability must NOT be able to open.
const LEGIT_SECRET: &[u8] = b"legitimate-victim-secret";

/// Salt/context/iterations are public parameters of the commitment.
const SALT: [u8; 16] = *b"cross-view-salt1";
const CTX: [u8; 16] = *b"cross-view-ctx-1";
const ITERS: u32 = 8;

/// The victim commitment. Its `expected_digest` is deliberately a placeholder:
/// an attacker only needs to rewrite it, not read it.
#[used]
static VICTIM: SecretCommitment = SecretCommitment::new(SALT, CTX, [0xAA; 32], ITERS);

const MODE_ENV: &str = "FDBG_CROSS_MODE";

/// Child entry point. A normal run never sets `MODE_ENV`.
#[test]
fn test_cross_view_entry() {
    let Ok(mode) = std::env::var(MODE_ENV) else {
        return;
    };

    let protector = Protector::new(0x2026_3344);
    // "anchor" mode: the developer has required a signer, so an unsigned
    // (or repatched) image must fail even though the data patch succeeded.
    let protector = if mode == "anchor" {
        protector.require_signer([0x5A; 20])
    } else {
        protector
    };
    let result = protector.verify_secret(ATTACKER_SECRET, &VICTIM);
    let ok = result.is_ok();

    // The forged capability's key derives from the attacker secret, so it is a
    // DIFFERENT key from the legitimate one. The bypass is therefore one of
    // authorization (the API returns a valid capability for a wrong secret),
    // not of decryption: existing payloads sealed under the real key stay shut.
    let crosses_key = match &result {
        Ok(cap) => {
            cap.derive_subkey(b"probe") != {
                let legit = SecretCommitment::from_secret(LEGIT_SECRET, SALT, CTX, ITERS);
                protector
                    .verify_secret(LEGIT_SECRET, &legit)
                    .map(|c| c.derive_subkey(b"probe"))
                    .unwrap_or([0u8; 32])
            }
        }
        Err(_) => false,
    };

    println!("CROSS_CHILD mode={mode} ok={ok} different_key={crosses_key}");
}

/// Converts a runtime VA into a file offset using the loaded PE headers.
fn va_to_file_offset(va: usize) -> u64 {
    unsafe {
        let base = GetModuleHandleW(std::ptr::null());
        assert!(!base.is_null());
        let base = base as usize;
        let dos = base as *const u8;
        let lfanew = *(dos.add(0x3C) as *const u32) as usize;
        let nt = base + lfanew;
        let num_sections = *(nt as *const u16).add(3) as usize; // NumberOfSections
        let opt_size = *(nt as *const u16).add(10) as usize; // SizeOfOptionalHeader
        let sec_base = nt + 24 + opt_size;

        for i in 0..num_sections {
            let sec = sec_base + i * 40;
            let vsize = *(sec as *const u32).add(2) as usize;
            let vaddr = *(sec as *const u32).add(3) as usize;
            let raw_size = *(sec as *const u32).add(4) as usize;
            let raw_ptr = *(sec as *const u32).add(5) as usize;
            let span = vsize.max(raw_size);
            if va >= base + vaddr && va < base + vaddr + span {
                return (raw_ptr + (va - base - vaddr)) as u64;
            }
        }
        panic!("VA 0x{va:X} not inside any section");
    }
}

/// Copies the test executable to a temp path and returns it.
fn fresh_copy(tag: &str) -> std::path::PathBuf {
    let src = std::env::current_exe().expect("current test exe");
    let dir = std::env::temp_dir().join(format!("fdbg_cross_{}_{}", std::process::id(), tag));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let dst = dir.join("cross_child.exe");
    std::fs::copy(&src, &dst).expect("copy exe");
    dst
}

fn run_child(exe: &std::path::Path, mode: &str) -> String {
    let out = Command::new(exe)
        .arg("--exact")
        .arg("test_cross_view_entry")
        .arg("--nocapture")
        .env(MODE_ENV, mode)
        .output()
        .expect("spawn child");
    let mut s = String::from_utf8_lossy(&out.stdout).to_string();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    s
}

/// Rewrites `expected_digest` inside the **file** with the digest of
/// `ATTACKER_SECRET`. Memory is never touched.
fn patch_expected_digest_on_disk(path: &std::path::Path) {
    use std::io::{Read, Seek, SeekFrom, Write};

    // Locate the field in our own image; the copy has an identical layout.
    let victim_addr = &VICTIM as *const SecretCommitment as usize;
    let digest_addr = &VICTIM.expected_digest as *const [u8; 32] as usize;
    let field_off = digest_addr - victim_addr;
    let file_off = va_to_file_offset(digest_addr);

    let forged = VICTIM.compute_candidate_digest(ATTACKER_SECRET);

    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("open copy");
    f.seek(SeekFrom::Start(file_off)).expect("seek");
    f.write_all(&forged).expect("write forged digest");
    f.flush().expect("flush");

    // Read back: the proof is meaningless if the write did not land.
    let mut check = [0u8; 32];
    f.seek(SeekFrom::Start(file_off)).expect("seek");
    f.read_exact(&mut check).expect("read back");
    assert_eq!(check, forged, "forged digest must be persisted in the file");
    assert_ne!(
        check, [0xAA; 32],
        "file must actually differ from the original"
    );

    println!("CROSS_PARENT field_off={field_off} file_off={file_off}");
}

/// Control: on an unpatched copy the attacker secret is rejected, so the
/// bypass below is caused by the file patch and nothing else.
#[test]
fn test_cross_view_control_unpatched_rejects() {
    let exe = fresh_copy("control");
    let out = run_child(&exe, "control");
    assert!(
        out.contains("CROSS_CHILD mode=control ok=false"),
        "CONTROL: the attacker secret must be rejected on an unpatched copy. Output:\n{out}"
    );
    let _ = std::fs::remove_dir_all(exe.parent().unwrap());
}

/// **PROVEN: a pure on-disk patch of one constant fully bypasses verification.**
///
/// No memory patch, no debugger, no key recovery, no VM analysis.
#[test]
fn prop_cross_view_disk_patch_bypasses_verification() {
    let exe = fresh_copy("patched");
    patch_expected_digest_on_disk(&exe);

    let out = run_child(&exe, "patched");
    assert!(
        out.contains("CROSS_CHILD mode=patched ok=true"),
        "a file-only patch of expected_digest must yield a successful \
         verification for the attacker secret. Output:\n{out}"
    );
    // Precise impact: the forged capability is ACCEPTED (authorization
    // bypass), and its key differs from the legitimate one, so previously
    // sealed payloads are not decrypted by it. Record both facts rather than
    // overstating what the bypass yields.
    assert!(
        out.contains("different_key=true"),
        "the forged capability must be a different key from the legitimate \
         one, i.e. this is an authorization bypass, not a key-recovery \
         break. Output:\n{out}"
    );

    let _ = std::fs::remove_dir_all(exe.parent().unwrap());
}

/// **PROVEN FIX: requiring a signer defeats the same on-disk patch.**
///
/// The identical patch is applied, but the child's `Protector` requires an
/// Authenticode signer. The copy is unsigned, so verification must return an
/// error even though the patched `expected_digest` matches the attacker secret.
///
/// This is what makes the anchor qualitatively different from every other
/// reference: it does not depend on any byte of the launched file being intact,
/// and the private key needed to satisfy it is not present in the binary.
#[test]
fn prop_signer_anchor_defeats_cross_view_patch() {
    let exe = fresh_copy("anchored");
    patch_expected_digest_on_disk(&exe);

    let out = run_child(&exe, "anchor");
    assert!(
        out.contains("CROSS_CHILD mode=anchor ok=false"),
        "with a required signer, the patched image must not verify even though \
         expected_digest matches the attacker secret. Output:\n{out}"
    );

    let _ = std::fs::remove_dir_all(exe.parent().unwrap());
}

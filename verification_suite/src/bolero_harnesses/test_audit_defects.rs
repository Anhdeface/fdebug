//! Bolero Property-Based & Red-First Defect Proofs (`AUDIT-01` .. `AUDIT-08`)
//!
//! Each harness demonstrates an audited defect on unpatched `HEAD` (`7c3b236`)
//! and verifies the core-only fix without altering any pre-existing proofs.

use bolero::check;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use crate::bolero_harnesses::isolation::SuiteStateGuard;
use crate::protector::anti_debug;
use crate::protector::enhanced_veh;
use crate::protector::global_state::{
    self, DECOY_REGIONS, GLOBAL_ENCRYPTION_KEY, GLOBAL_VIRTUAL_MACHINE_KEY, MAX_DECOY_REGIONS,
    POISON_SEED,
};
use crate::protector::pe_integrity;
use crate::protector::seed_orchestrator::get_base_seed;
use crate::protector::tiny_vm::{
    self, encode_bytecode_array_with_keys, vm_execute_with_options, VmOp,
};
use crate::protector::verification;
use crate::protector::watchdog::{
    GuardianLink, LeaseError, LeaseFrame, LeaseValidator, DEFAULT_MAX_AGE_100NS,
    DEFAULT_MAX_GAP_100NS, STATUS_TARGET_ALIVE,
};
use crate::verus_proofs::audit_defect_invariants::{
    exec_latch_vm_key_step, exec_readonly_section_extent, exec_seqlock_read_status,
};

const CHILD_ENV: &str = "FDBG_AUDIT_CHILD_MODE";

#[cfg(target_os = "windows")]
const PAGE_EXECUTE_READWRITE: u32 = 0x40;
#[cfg(target_os = "windows")]
const PAGE_READWRITE: u32 = 0x04;
#[cfg(target_os = "windows")]
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

#[cfg(target_os = "windows")]
#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(lpModuleName: *const u16) -> *mut u8;
    fn VirtualProtect(
        lpAddress: *mut std::ffi::c_void,
        dwSize: usize,
        flNewProtect: u32,
        lpflOldProtect: *mut u32,
    ) -> i32;
}

#[cfg(target_os = "windows")]
struct MemoryPatchGuard {
    ptr: *mut u8,
    original_byte: u8,
    old_protect: u32,
}

#[cfg(target_os = "windows")]
impl Drop for MemoryPatchGuard {
    fn drop(&mut self) {
        unsafe {
            std::ptr::write_volatile(self.ptr, self.original_byte);
            let mut dummy = 0u32;
            let _ = VirtualProtect(
                self.ptr as *mut std::ffi::c_void,
                1,
                self.old_protect,
                &mut dummy,
            );
        }
    }
}

#[cfg(target_os = "windows")]
struct DecoyRegionsGuard {
    saved: [(usize, usize); MAX_DECOY_REGIONS],
}

#[cfg(target_os = "windows")]
impl DecoyRegionsGuard {
    fn clear_temporarily() -> Self {
        let mut saved = [(0usize, 0usize); MAX_DECOY_REGIONS];
        for (i, slot) in saved.iter_mut().enumerate() {
            let base = DECOY_REGIONS[i].0.swap(0, Ordering::SeqCst);
            let size = DECOY_REGIONS[i].1.swap(0, Ordering::SeqCst);
            *slot = (base, size);
        }
        Self { saved }
    }
}

#[cfg(target_os = "windows")]
impl Drop for DecoyRegionsGuard {
    fn drop(&mut self) {
        for (i, &(base, size)) in self.saved.iter().enumerate() {
            DECOY_REGIONS[i].1.store(size, Ordering::SeqCst);
            DECOY_REGIONS[i].0.store(base, Ordering::SeqCst);
        }
    }
}

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
struct PebBeingDebuggedGuard {
    ptr: *mut u8,
    original: u8,
}

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
impl PebBeingDebuggedGuard {
    unsafe fn set_one() -> Self {
        let peb: *mut u8;
        std::arch::asm!(
            "mov {}, gs:[0x60]",
            out(reg) peb,
            options(nostack, readonly, preserves_flags)
        );
        let ptr = peb.add(0x02);
        let original = std::ptr::read_volatile(ptr);
        std::ptr::write_volatile(ptr, 1);
        Self { ptr, original }
    }
}

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
impl Drop for PebBeingDebuggedGuard {
    fn drop(&mut self) {
        unsafe {
            std::ptr::write_volatile(self.ptr, self.original);
        }
    }
}

#[cfg(target_os = "windows")]
unsafe fn find_safe_filler_offset(text_ptr: *const u8, shard_len: usize) -> Option<usize> {
    const MIN_FILL_RUN: usize = 8;
    if shard_len < MIN_FILL_RUN {
        return None;
    }
    let slice = std::slice::from_raw_parts(text_ptr, shard_len);
    for fill in [0xCCu8, 0x00u8] {
        let mut run_start = 0usize;
        let mut run_len = 0usize;
        for (i, &b) in slice.iter().enumerate() {
            if b == fill {
                if run_len == 0 {
                    run_start = i;
                }
                run_len += 1;
                if run_len >= MIN_FILL_RUN {
                    return Some(run_start + run_len / 2);
                }
            } else {
                run_len = 0;
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
unsafe fn find_readonly_tail_target(base: *mut u8) -> Option<(*mut u8, u32, u32)> {
    let dos = base as *const u8;
    if *(dos as *const u16) != 0x5A4D {
        return None;
    }
    let lfanew = *(dos.add(0x3C) as *const i32);
    if lfanew <= 0 {
        return None;
    }
    let nt = dos.add(lfanew as usize);
    if *(nt as *const u32) != 0x0000_4550 {
        return None;
    }
    let num_sections = *(nt.add(6) as *const u16) as usize;
    let opt_size = *(nt.add(20) as *const u16) as usize;
    for i in 0..num_sections {
        let sec = nt.add(24 + opt_size + i * 40);
        let name = std::slice::from_raw_parts(sec, 8);
        let vsize = *(sec.add(8) as *const u32);
        let vaddr = *(sec.add(12) as *const u32);
        let raw_size = *(sec.add(16) as *const u32);
        let chars = *(sec.add(36) as *const u32);
        if (chars & IMAGE_SCN_MEM_WRITE) != 0 {
            continue;
        }
        if name.get(..5) == Some(b".text".as_slice()) {
            continue;
        }
        if vaddr == 0 || vsize == 0 || raw_size <= vsize {
            continue;
        }
        let extent = exec_readonly_section_extent(vsize, raw_size);
        assert!(extent >= raw_size && extent >= vsize);
        let target = base.add(vaddr as usize + vsize as usize);
        return Some((target, vsize, raw_size));
    }
    None
}

fn spawn_audit_child(test_name: &str, mode: &str) {
    let exe = std::env::current_exe().expect("current test exe");
    let full_name = format!("bolero_harnesses::test_audit_defects::{test_name}");
    let out = std::process::Command::new(exe)
        .arg("--exact")
        .arg(&full_name)
        .arg("--nocapture")
        .env(CHILD_ENV, mode)
        .output()
        .expect("spawn audit child");
    assert!(
        out.status.success(),
        "Audit child ({test_name}, mode={mode}) failed with {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

// ============================================================================
// AUDIT-01: anti_debug::derive_antidebug_stream_key must not be reconstructible
//           from public global state + base_seed alone
// ============================================================================

#[cfg(target_os = "windows")]
#[test]
fn prop_audit_01_antidebug_stream_key_not_publicly_reconstructible() {
    let guard = SuiteStateGuard::acquire();
    guard.reset_clean();
    global_state::initialize_veh_protection();
    anti_debug::init_global_detection_vector(0x1122_3344);

    let nonce_digest = verification::sha256(b"fdebug:antidebug-stream-nonce:v1");
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_digest[..16]);

    check!()
        .with_arbitrary::<[u8; 32]>()
        .with_iterations(2)
        .for_each(|pt| {
            let ct = anti_debug::encrypt_data(pt);
            assert_eq!(ct.len(), 32);
            let mut real_ks = [0u8; 32];
            for i in 0..32 {
                real_ks[i] = ct[i] ^ pt[i];
            }

            let base_seed = get_base_seed();
            let cur_poison = POISON_SEED.load(Ordering::SeqCst);
            let poison_clean = global_state::poison_state_is_clean();
            let mut msg = Vec::with_capacity(38);
            msg.extend_from_slice(b"fdebug:antidebug-stream-key:v1");
            if !poison_clean {
                msg.extend_from_slice(&cur_poison.to_le_bytes());
            }

            for enc_base in 0u8..=255 {
                for vm_base in 0u8..=255 {
                    let state_bytes = [enc_base, vm_base, u8::from(poison_clean)];
                    let base_hmac =
                        verification::hmac_sha256(&state_bytes, &base_seed.to_le_bytes());
                    let cand_key = verification::hmac_sha256(&base_hmac, &msg);
                    let mut block_in = [0u8; 56];
                    block_in[..32].copy_from_slice(&cand_key);
                    block_in[32..48].copy_from_slice(&nonce);
                    let cand_ks = verification::sha256(&block_in);
                    assert_ne!(
                        cand_ks, real_ks,
                        "AUDIT-01: recovered anti_debug stream key from public state \
                         (enc_base={enc_base:#x}, vm_base={vm_base:#x})"
                    );
                }
            }
        });
}

// ============================================================================
// AUDIT-02: pe_integrity & anti_debug detections must arm irreversible latch
//           and prevent 2x checkpoint_memory_integrity XOR cancellation
// ============================================================================

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
#[test]
fn prop_audit_02_integrity_and_debug_detections_arm_irreversible_latch() {
    if let Ok(mode) = std::env::var(CHILD_ENV) {
        check!().with_iterations(1).for_each(|_| match mode.as_str() {
            "text_tamper" => {
                let _ = pe_integrity::heartbeat_check(0);
                let (text_rva, text_size) =
                    pe_integrity::get_text_section_bounds().expect(".text bounds");
                let base = unsafe { GetModuleHandleW(std::ptr::null()) };
                assert!(!base.is_null());
                let text_ptr = unsafe { base.add(text_rva as usize) };
                const SHARD_SIZE: usize = 1024;
                let num_shards = (text_size as usize).div_ceil(SHARD_SIZE);
                let (shard_idx, safe_off) = (0..num_shards)
                    .find_map(|i| {
                        let offset = i * SHARD_SIZE;
                        let len = std::cmp::min(SHARD_SIZE, text_size as usize - offset);
                        unsafe { find_safe_filler_offset(text_ptr.add(offset), len) }
                            .map(|off| (i, offset + off))
                    })
                    .expect(".text filler offset");
                let target_ptr = unsafe { text_ptr.add(safe_off) };
                let mut old_protect = 0u32;
                let ok = unsafe {
                    VirtualProtect(
                        target_ptr as *mut std::ffi::c_void,
                        1,
                        PAGE_EXECUTE_READWRITE,
                        &mut old_protect,
                    )
                };
                assert_ne!(ok, 0);
                let orig = unsafe { std::ptr::read_volatile(target_ptr) };
                unsafe { std::ptr::write_volatile(target_ptr, orig ^ 0x5A) };
                let patch_guard = MemoryPatchGuard {
                    ptr: target_ptr,
                    original_byte: orig,
                    old_protect,
                };
                let _ = pe_integrity::heartbeat_check(shard_idx as u32);
                assert!(pe_integrity::verify_all_shards_integrity().is_none());
                drop(patch_guard);

                let clean_poison = (get_base_seed() as u64) ^ 0xCAFE_BABE_1337_BEEF;
                POISON_SEED.store(clean_poison, Ordering::SeqCst);
                assert!(
                    global_state::is_poison_latched() && tiny_vm::is_environment_poisoned(),
                    "AUDIT-02 Part A: pe_integrity tamper did not arm irreversible TRIP_LATCH"
                );
            }
            "peb_2x_checkpoint" => {
                let guard = SuiteStateGuard::acquire();
                guard.reset_clean();
                global_state::initialize_veh_protection();
                assert_eq!(GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst), 0x42);

                let peb_guard = unsafe { PebBeingDebuggedGuard::set_one() };
                let d1 = anti_debug::checkpoint_memory_integrity();
                let d2 = anti_debug::checkpoint_memory_integrity();
                drop(peb_guard);
                assert!(d1 && d2, "BeingDebugged=1 must trigger memory integrity check");

                let vm_after = GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst);
                assert_ne!(
                    vm_after, 0x42,
                    "AUDIT-02 Part C: 2x checkpoint_memory_integrity XOR-cancelled VM key back to 0x42"
                );
                assert!(
                    global_state::is_poison_latched(),
                    "AUDIT-02 Part C: checkpoint_memory_integrity did not arm TRIP_LATCH"
                );
            }
            other => panic!("unexpected AUDIT-02 child mode: {other}"),
        });
        return;
    }

    let guard = SuiteStateGuard::acquire();
    check!().with_iterations(1).for_each(|_| {
        // Cross-check Verus non-involutory VM-key latch model
        let stepped = exec_latch_vm_key_step(0x42, 0x5A);
        assert_ne!(stepped, 0x42);
        assert_ne!(stepped & 0x80, 0);

        // Part A: .text tamper latch in isolated child
        spawn_audit_child(
            "prop_audit_02_integrity_and_debug_detections_arm_irreversible_latch",
            "text_tamper",
        );

        // Part C: 2x checkpoint_memory_integrity under PEB.BeingDebugged=1 in isolated child
        spawn_audit_child(
            "prop_audit_02_integrity_and_debug_detections_arm_irreversible_latch",
            "peb_2x_checkpoint",
        );

        // Part B: handle_debug_exception (INT3 + DR1) must arm TRIP_LATCH
        for is_bp in [true, false] {
            guard.reset_clean();
            global_state::initialize_veh_protection();
            let mut rec = global_state::EXCEPTION_RECORD {
                ExceptionCode: if is_bp { 0x8000_0003 } else { 0x8000_0004 },
                ExceptionFlags: 0,
                ExceptionRecord: std::ptr::null_mut(),
                ExceptionAddress: std::ptr::null_mut(),
                NumberParameters: 0,
                ExceptionInformation: [0; 15],
            };
            let mut ctx = global_state::CONTEXT {
                Dr1: if is_bp { 0 } else { 0x1000 },
                Dr7: if is_bp { 0 } else { 1 },
                ..Default::default()
            };
            let mut ep = global_state::EXCEPTION_POINTERS {
                ExceptionRecord: &mut rec,
                ContextRecord: &mut ctx,
            };
            assert!(unsafe { anti_debug::handle_debug_exception(&mut ep) });

            let clean_poison = (get_base_seed() as u64) ^ 0xCAFE_BABE_1337_BEEF;
            POISON_SEED.store(clean_poison, Ordering::SeqCst);
            GLOBAL_ENCRYPTION_KEY.store(0x42, Ordering::SeqCst);
            assert!(
                global_state::is_poison_latched() && tiny_vm::is_environment_poisoned(),
                "AUDIT-02 Part B: handle_debug_exception (is_bp={is_bp}) did not arm TRIP_LATCH"
            );
        }
    });
}

// ============================================================================
// AUDIT-03: enhanced_veh::master_veh_handler must pass through non-decoy
//           STATUS_GUARD_PAGE_VIOLATION without poisoning
// ============================================================================

#[cfg(target_os = "windows")]
#[test]
fn prop_audit_03_non_decoy_guard_page_passes_through() {
    let guard = SuiteStateGuard::acquire();
    check!().with_iterations(4).for_each(|_| {
        guard.reset_clean();
        global_state::initialize_veh_protection();
        let _decoy_guard = DecoyRegionsGuard::clear_temporarily();

        let external_addr: u64 = 0x0000_7FFF_0000_1000;
        let non_decoy_target: usize = 0x0000_1234_5678_0000;
        let mut rec = global_state::EXCEPTION_RECORD {
            ExceptionCode: 0x8000_0001,
            ExceptionFlags: 0,
            ExceptionRecord: std::ptr::null_mut(),
            ExceptionAddress: external_addr as *mut std::ffi::c_void,
            NumberParameters: 2,
            ExceptionInformation: [0, non_decoy_target, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        };
        let mut ctx = global_state::CONTEXT {
            Rip: external_addr,
            Rsp: 0,
            ..Default::default()
        };
        let mut ep = global_state::EXCEPTION_POINTERS {
            ExceptionRecord: &mut rec,
            ContextRecord: &mut ctx,
        };

        let verdict = unsafe { enhanced_veh::master_veh_handler(&mut ep) };
        assert_eq!(
            verdict, 0,
            "AUDIT-03: non-decoy guard page fault must return EXCEPTION_CONTINUE_SEARCH (0)"
        );
        assert_eq!(
            ctx.Rip, external_addr,
            "AUDIT-03: non-decoy guard page fault redirected Rip"
        );
        assert!(
            !global_state::is_poison_latched(),
            "AUDIT-03: non-decoy guard page fault armed TRIP_LATCH"
        );
    });
}

// ============================================================================
// AUDIT-04: GuardianLink::spawn_inner must unmap MapViewOfFile on error paths
// ============================================================================

#[cfg(target_os = "windows")]
#[test]
fn prop_audit_04_watchdog_spawn_failure_no_mapped_view_leak() {
    use windows::Win32::System::Memory::{
        VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_MAPPED,
    };

    fn count_mapped_regions() -> usize {
        let mut count = 0usize;
        let mut addr = 0x1_0000usize;
        let limit = 0x7FFF_FFFF_0000usize;
        while addr < limit {
            let mut mbi = MEMORY_BASIC_INFORMATION::default();
            let got = unsafe {
                VirtualQuery(
                    Some(addr as *const std::ffi::c_void),
                    &mut mbi,
                    std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if got == 0 || mbi.RegionSize == 0 {
                break;
            }
            if mbi.State == MEM_COMMIT && mbi.Type == MEM_MAPPED {
                count += 1;
            }
            match addr.checked_add(mbi.RegionSize) {
                Some(next) if next > addr => addr = next,
                _ => break,
            }
        }
        count
    }

    check!().with_iterations(1).for_each(|_| {
        let missing = Path::new(r"C:\__fdebug_missing_guardian__.exe");
        let before_count = count_mapped_regions();
        for _ in 0..8 {
            assert!(GuardianLink::spawn_with_exe(missing).is_none());
        }
        let after_count = count_mapped_regions();
        assert_eq!(
            after_count, before_count,
            "AUDIT-04: failed GuardianLink::spawn_with_exe leaked MEM_MAPPED views \
             (before={before_count}, after={after_count})"
        );
    });
}

// ============================================================================
// AUDIT-05: LeaseValidator::validate must check Rollback before max_gap update
// ============================================================================

#[test]
fn prop_audit_05_lease_validator_rejects_rollback_across_gap() {
    check!()
        .with_arbitrary::<(u64, u64, u64, u64)>()
        .with_iterations(64)
        .for_each(|&(raw_seq, raw_tick, raw_gen, raw_delta)| {
            let seq_hi = (raw_seq % 10_000).saturating_add(10);
            let seq_lo = seq_hi - 1 - (raw_delta % (seq_hi - 1));
            let gen_hi = (raw_gen % 1_000).saturating_add(5);
            let gen_lo = gen_hi - 1 - (raw_delta % (gen_hi - 1));
            let t0 = (raw_tick % 1_000_000).saturating_add(10_000);
            let t_gap = t0 + DEFAULT_MAX_GAP_100NS + 100;

            let mut validator = LeaseValidator::new(DEFAULT_MAX_AGE_100NS);
            let hi_frame = LeaseFrame {
                seq: seq_hi,
                tick: t0,
                generation: gen_hi,
                status: STATUS_TARGET_ALIVE,
            };
            assert_eq!(validator.validate(hi_frame, t0), Ok(()));

            let rollback_frame = LeaseFrame {
                seq: seq_lo,
                tick: t_gap,
                generation: gen_lo,
                status: STATUS_TARGET_ALIVE,
            };
            assert_eq!(
                validator.validate(rollback_frame, t_gap),
                Err(LeaseError::Rollback),
                "AUDIT-05: rollback across max_gap must return Err(Rollback)"
            );

            let replay_frame = LeaseFrame {
                seq: seq_lo.saturating_add(2),
                tick: t_gap + 100,
                generation: gen_lo,
                status: STATUS_TARGET_ALIVE,
            };
            assert_eq!(
                validator.validate(replay_frame, t_gap + 100),
                Err(LeaseError::Rollback),
                "AUDIT-05: subsequent old-generation replay was accepted after gap"
            );
        });
}

// ============================================================================
// AUDIT-06: TinyVM op_super_dup_add must match op_dup + op_add on empty stack
// ============================================================================

#[cfg(target_os = "windows")]
#[test]
fn prop_audit_06_super_dup_add_empty_stack_equivalence() {
    let guard = SuiteStateGuard::acquire();
    check!()
        .with_arbitrary::<(u8, u64, u64)>()
        .with_iterations(64)
        .for_each(|&(enc_key, ctx_key, raw_val)| {
            guard.reset_clean();
            let val = raw_val | 1;
            let vb = val.to_le_bytes();

            let ref_plain = [
                VmOp::op_dup(),
                VmOp::op_add(),
                VmOp::op_load_imm(),
                vb[0],
                vb[1],
                vb[2],
                vb[3],
                vb[4],
                vb[5],
                vb[6],
                vb[7],
                VmOp::op_swap(),
                VmOp::op_exit(),
            ];
            let fused_plain = [
                VmOp::op_super_dup_add(),
                VmOp::op_load_imm(),
                vb[0],
                vb[1],
                vb[2],
                vb[3],
                vb[4],
                vb[5],
                vb[6],
                vb[7],
                VmOp::op_swap(),
                VmOp::op_exit(),
            ];

            let vm_key = 0x42u8;
            let tok = 0xDEAD_BEEF_CAFE_BABEu64;
            let ref_bc = encode_bytecode_array_with_keys(&ref_plain, enc_key, tok, vm_key);
            let fused_bc = encode_bytecode_array_with_keys(&fused_plain, enc_key, tok, vm_key);

            let ref_out = vm_execute_with_options(&ref_bc, enc_key, ctx_key, tok, vm_key, false);
            let fused_out =
                vm_execute_with_options(&fused_bc, enc_key, ctx_key, tok, vm_key, false);
            assert_eq!(ref_out, val);
            assert_eq!(
                fused_out, ref_out,
                "AUDIT-06: op_super_dup_add diverged from op_dup; op_add on empty stack \
                 (fused={fused_out:#x}, ref={ref_out:#x})"
            );
        });
}

// ============================================================================
// AUDIT-07: Non-Windows Protector::authorize & verify_commitment_coupled parity
// ============================================================================

#[test]
fn prop_audit_07_non_windows_protector_defines_authorize() {
    check!().with_iterations(1).for_each(|_| {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("repo root")
            .to_path_buf();
        let mod_src = std::fs::read_to_string(root.join("src").join("protector").join("mod.rs"))
            .expect("read src/protector/mod.rs");

        let start_marker = "#[cfg(not(target_os = \"windows\"))]\nimpl Protector {";
        let end_marker =
            "#[cfg(not(target_os = \"windows\"))]\nimpl<T> ShieldedExecution<T> for Protector";
        let start = mod_src
            .find(start_marker)
            .expect("non-Windows impl Protector start marker");
        let end = mod_src[start..]
            .find(end_marker)
            .map(|rel| start + rel)
            .expect("non-Windows impl Protector end marker");
        let non_win_impl = &mod_src[start..end];

        assert!(
            non_win_impl.contains("pub fn authorize("),
            "AUDIT-07: non-Windows impl Protector is missing pub fn authorize"
        );
        assert!(
            non_win_impl.contains("#[deprecated("),
            "AUDIT-07: non-Windows verify_secret_with_env_gate is missing #[deprecated]"
        );

        let ver_src =
            std::fs::read_to_string(root.join("src").join("protector").join("verification.rs"))
                .expect("read src/protector/verification.rs");
        let vc_start = ver_src
            .find("fn verify_commitment_coupled(")
            .expect("verify_commitment_coupled");
        let vc_slice = &ver_src[vc_start..vc_start + 1800.min(ver_src.len() - vc_start)];
        let non_win_cfg = vc_slice
            .find("#[cfg(not(target_os = \"windows\"))]")
            .expect("non-Windows cfg in verify_commitment_coupled");
        let non_win_branch =
            &vc_slice[non_win_cfg..non_win_cfg + 400.min(vc_slice.len() - non_win_cfg)];
        assert!(
            non_win_branch.contains("!commitment.integrity_bound"),
            "AUDIT-07: non-Windows verify_commitment_coupled ignores !commitment.integrity_bound"
        );
    });
}

// ============================================================================
// AUDIT-08: pe_integrity read-only section [VirtualSize, SizeOfRawData) tail
// ============================================================================

#[cfg(target_os = "windows")]
#[test]
fn prop_audit_08_pe_integrity_readonly_section_covers_raw_tail() {
    if let Ok(mode) = std::env::var(CHILD_ENV) {
        check!().with_iterations(1).for_each(|_| {
            assert_eq!(mode, "ro_tail");
            let base = unsafe { GetModuleHandleW(std::ptr::null()) };
            assert!(!base.is_null());
            let (target_ptr, vsize, raw_size) = unsafe { find_readonly_tail_target(base) }
                .expect("PE binary must have a read-only section with SizeOfRawData > VirtualSize");
            assert!(raw_size > vsize);

            assert!(
                pe_integrity::verify_all_shards_integrity().is_some(),
                "clean verify_all_shards_integrity must pass before tail tamper"
            );

            let mut old_protect = 0u32;
            let ok = unsafe {
                VirtualProtect(
                    target_ptr as *mut std::ffi::c_void,
                    1,
                    PAGE_READWRITE,
                    &mut old_protect,
                )
            };
            assert_ne!(ok, 0, "VirtualProtect on read-only section tail failed");
            let orig = unsafe { std::ptr::read_volatile(target_ptr) };
            unsafe { std::ptr::write_volatile(target_ptr, orig ^ 0xA5) };
            let _patch_guard = MemoryPatchGuard {
                ptr: target_ptr,
                original_byte: orig,
                old_protect,
            };

            let verdict = pe_integrity::verify_all_shards_integrity();
            assert!(
                verdict.is_none(),
                "AUDIT-08: read-only section tail patch in [VirtualSize={vsize}, SizeOfRawData={raw_size}) \
                 was ignored by verify_all_shards_integrity()"
            );
        });
        return;
    }

    check!().with_iterations(1).for_each(|_| {
        spawn_audit_child(
            "prop_audit_08_pe_integrity_readonly_section_covers_raw_tail",
            "ro_tail",
        );
    });
}

// ============================================================================
// AUDIT-04b: GuardianLink::read_frame must implement seqlock retry protocol
// ============================================================================

#[cfg(target_os = "windows")]
struct TempDirGuard {
    dir: PathBuf,
}

#[cfg(target_os = "windows")]
impl TempDirGuard {
    fn create(prefix: &str) -> Self {
        let unique = format!(
            "{prefix}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).expect("create temp probe dir");
        Self { dir }
    }
}

#[cfg(target_os = "windows")]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(target_os = "windows")]
#[test]
fn prop_audit_04b_watchdog_seqlock_handles_concurrent_writer() {
    check!().with_iterations(1).for_each(|_| {
        assert_eq!(exec_seqlock_read_status(0, 0), 0);
        assert_eq!(exec_seqlock_read_status(3, 3), 1);
        assert_eq!(exec_seqlock_read_status(2, 4), 1);
        assert_eq!(exec_seqlock_read_status(2, 2), 2);

        let temp = TempDirGuard::create("fdebug_seqlock_probe");
        let probe_rs = temp.dir.join("fdebug_seqlock_probe.rs");
        let probe_exe = temp.dir.join("fdebug_seqlock_probe.exe");

        let probe_src = r#"
use std::ffi::c_void;
use std::sync::atomic::{fence, AtomicU64, Ordering};
use std::time::{Duration, Instant};

const WAIT_TIMEOUT: u32 = 0x0000_0102;
const FILE_MAP_ALL_ACCESS: u32 = 0x000F_001F;
const STATUS_TARGET_ALIVE: u32 = 1 << 1;

#[link(name = "kernel32")]
extern "system" {
    fn ReadFile(
        hFile: isize,
        lpBuffer: *mut u8,
        nNumberOfBytesToRead: u32,
        lpNumberOfBytesRead: *mut u32,
        lpOverlapped: *mut c_void,
    ) -> i32;
    fn CloseHandle(hObject: isize) -> i32;
    fn MapViewOfFile(
        hFileMappingObject: isize,
        dwDesiredAccess: u32,
        dwFileOffsetHigh: u32,
        dwFileOffsetLow: u32,
        dwNumberOfBytesToMap: usize,
    ) -> *mut c_void;
    fn UnmapViewOfFile(lpBaseAddress: *const c_void) -> i32;
    fn WaitForSingleObject(hHandle: isize, dwMilliseconds: u32) -> u32;
    fn QueryUnbiasedInterruptTime(UnbiasedTime: *mut u64) -> i32;
}

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        let vals = [a, b, c, d, e, f, g, hh];
        for i in 0..8 {
            h[i] = h[i].wrapping_add(vals[i]);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

fn hmac_sha256(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha256(&inner);
    let mut outer = [0u8; 96];
    outer[..64].copy_from_slice(&opad);
    outer[64..96].copy_from_slice(&inner_hash);
    sha256(&outer)
}

fn unbiased_now() -> u64 {
    let mut t = 0u64;
    unsafe {
        let _ = QueryUnbiasedInterruptTime(&mut t);
    }
    t
}

fn build_frame(seq: u64, tick: u64, generation: u64, status: u32, key: &[u8; 32]) -> [u64; 8] {
    let mut body = [0u8; 32];
    body[0..8].copy_from_slice(&seq.to_le_bytes());
    body[8..16].copy_from_slice(&tick.to_le_bytes());
    body[16..24].copy_from_slice(&generation.to_le_bytes());
    body[24..28].copy_from_slice(&status.to_le_bytes());
    let tag = hmac_sha256(key, &body);
    let mut raw = [0u8; 64];
    raw[0..32].copy_from_slice(&body);
    raw[32..64].copy_from_slice(&tag);
    let mut words = [0u64; 8];
    for i in 0..8 {
        words[i] = u64::from_le_bytes([
            raw[i * 8],
            raw[i * 8 + 1],
            raw[i * 8 + 2],
            raw[i * 8 + 3],
            raw[i * 8 + 4],
            raw[i * 8 + 5],
            raw[i * 8 + 6],
            raw[i * 8 + 7],
        ]);
    }
    words
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let Some(idx) = args.iter().position(|a| a == "--fdbg-guardian") else {
        return;
    };
    let map: isize = args[idx + 1].parse::<usize>().unwrap() as isize;
    let target: isize = args[idx + 2].parse::<usize>().unwrap() as isize;
    let pipe: isize = args[idx + 3].parse::<usize>().unwrap() as isize;
    let generation: u64 = args[idx + 4].parse::<u64>().unwrap();

    let mut key = [0u8; 32];
    let mut read = 0u32;
    let ok = unsafe { ReadFile(pipe, key.as_mut_ptr(), 32, &mut read, std::ptr::null_mut()) };
    unsafe {
        let _ = CloseHandle(pipe);
    }
    if ok == 0 || read != 32 {
        unsafe {
            let _ = CloseHandle(map);
            let _ = CloseHandle(target);
        }
        return;
    }

    let base = unsafe { MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, 64) };
    if base.is_null() {
        unsafe {
            let _ = CloseHandle(map);
            let _ = CloseHandle(target);
        }
        return;
    }

    let words = unsafe { &*(base as *const [AtomicU64; 8]) };
    let mut seq = 2u64;
    let init = build_frame(seq, unbiased_now(), generation, STATUS_TARGET_ALIVE, &key);
    for i in 1..8 {
        words[i].store(init[i], Ordering::Relaxed);
    }
    fence(Ordering::SeqCst);
    words[0].store(seq, Ordering::Release);

    std::thread::sleep(Duration::from_millis(30));

    let end = Instant::now() + Duration::from_millis(1200);
    while Instant::now() < end && unsafe { WaitForSingleObject(target, 0) } == WAIT_TIMEOUT {
        seq += 2;
        let next = build_frame(seq, unbiased_now(), generation, STATUS_TARGET_ALIVE, &key);
        words[0].store(seq - 1, Ordering::Release);
        fence(Ordering::SeqCst);
        for i in 1..8 {
            words[i].store(next[i], Ordering::Relaxed);
            for _ in 0..16 {
                std::hint::spin_loop();
            }
        }
        fence(Ordering::SeqCst);
        words[0].store(seq, Ordering::Release);
        for _ in 0..32 {
            std::hint::spin_loop();
        }
    }

    unsafe {
        let _ = UnmapViewOfFile(base);
        let _ = CloseHandle(map);
        let _ = CloseHandle(target);
    }
}
"#;
        std::fs::write(&probe_rs, probe_src).expect("write seqlock probe source");
        let rustc = std::process::Command::new("rustc")
            .arg("--edition")
            .arg("2021")
            .arg("-O")
            .arg(&probe_rs)
            .arg("-o")
            .arg(&probe_exe)
            .output()
            .expect("invoke rustc for seqlock probe");
        assert!(
            rustc.status.success(),
            "rustc seqlock probe failed:\n{}",
            String::from_utf8_lossy(&rustc.stderr)
        );

        let mut link =
            GuardianLink::spawn_with_exe(&probe_exe).expect("spawn seqlock probe via GuardianLink");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let mut ready = false;
        while std::time::Instant::now() < deadline {
            match link.check() {
                Ok(_) => {
                    ready = true;
                    break;
                }
                Err(LeaseError::Empty) | Err(LeaseError::Torn) => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(e) => panic!("AUDIT-04b: initial probe check failed: {e:?}"),
            }
        }
        assert!(ready, "seqlock probe did not publish initial frame within 3s");

        // Allow the probe to enter its concurrent seqlock write loop.
        std::thread::sleep(std::time::Duration::from_millis(45));

        for poll_idx in 0..400 {
            if let Err(e) = link.check() {
                panic!(
                    "AUDIT-04b: concurrent seqlock poll #{poll_idx} failed with {e:?} \
                     (expected seqlock retry in GuardianLink::read_frame)"
                );
            }
        }
    });
}

// ============================================================================
// AUDIT-05b: Protector::guard() must forward self.signer set by require_signer
// ============================================================================

#[cfg(target_os = "windows")]
#[test]
fn prop_audit_05b_protector_guard_forwards_require_signer() {
    check!().with_iterations(1).for_each(|_| {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("repo root")
            .to_path_buf();
        let release_target = std::env::temp_dir().join("fdebug_audit_release_target");
        let temp = TempDirGuard::create("fdebug_signer_guard_probe");
        let src_dir = temp.dir.join("src");
        std::fs::create_dir_all(&src_dir).expect("create probe src dir");
        let probe_rs = src_dir.join("main.rs");
        let probe_toml = temp.dir.join("Cargo.toml");

        let root_escaped = root.display().to_string().replace('\\', "\\\\");
        let cargo_toml_src = format!(
            "[package]\n\
             name = \"signer_guard_probe\"\n\
             version = \"0.1.0\"\n\
             edition = \"2021\"\n\
             publish = false\n\n\
             [dependencies]\n\
             fuckDebug = {{ path = \"{root_escaped}\" }}\n\n\
             [profile.release]\n\
             opt-level = 3\n\
             lto = \"thin\"\n\
             panic = \"abort\"\n\
             strip = \"symbols\"\n"
        );
        std::fs::write(&probe_toml, cargo_toml_src).expect("write probe Cargo.toml");
        std::fs::copy(root.join("Cargo.lock"), temp.dir.join("Cargo.lock"))
            .expect("copy Cargo.lock");

        let probe_src = r#"
use fuckDebug::protector::watchdog::STATUS_GUARDIAN_UNTRUSTED;
use fuckDebug::protector::{run_guardian_if_requested, LeaseError, Protector};
use std::time::{Duration, Instant};

fn main() {
    if run_guardian_if_requested() {
        return;
    }
    let mut session = Protector::new(0x1234_5678)
        .require_signer([0xAA; 20])
        .guard();
    let level = session.level();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut last = session.check();
    while Instant::now() < deadline {
        match last {
            Err(LeaseError::Empty) | Err(LeaseError::Stale) => {
                std::thread::sleep(Duration::from_millis(25));
                last = session.check();
            }
            _ => break,
        }
    }
    let untrusted = matches!(
        last,
        Err(LeaseError::Degraded(bits)) if (bits & STATUS_GUARDIAN_UNTRUSTED) != 0
    );
    println!("LEVEL={level:?} CHECK={last:?} UNTRUSTED_BIT={untrusted}");
}
"#;
        std::fs::write(&probe_rs, probe_src).expect("write signer_guard_probe main.rs");

        let build = std::process::Command::new("cargo")
            .arg("build")
            .arg("--release")
            .arg("--offline")
            .arg("--manifest-path")
            .arg(&probe_toml)
            .arg("--target-dir")
            .arg(&release_target)
            .output()
            .expect("cargo build --release signer_guard_probe");
        assert!(
            build.status.success(),
            "release signer_guard_probe build failed:\n{}",
            String::from_utf8_lossy(&build.stderr)
        );

        let probe_exe = release_target
            .join("release")
            .join("signer_guard_probe.exe");
        assert!(probe_exe.exists(), "expected {}", probe_exe.display());

        let mut run = std::process::Command::new(&probe_exe);
        for var in [
            "CI",
            "GITHUB_ACTIONS",
            "GITLAB_CI",
            "TF_BUILD",
            "JENKINS_URL",
            "BUILDKITE",
            "CIRCLECI",
            "TRAVIS",
            "APPVEYOR",
            "TEAMCITY_VERSION",
        ] {
            run.env_remove(var);
        }
        let out = run.output().expect("execute signer_guard_probe");
        assert!(
            out.status.success(),
            "signer_guard_probe exited with {:?}\nstderr:\n{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("LEVEL=Guarded") || stdout.contains("LEVEL=Monitored"),
            "AUDIT-05b: expected Guarded/Monitored level in release probe, got: {stdout}"
        );
        assert!(
            stdout.contains("UNTRUSTED_BIT=true"),
            "AUDIT-05b: Protector::guard() dropped require_signer thumbprint; \
             unsigned guardian was not flagged STATUS_GUARDIAN_UNTRUSTED: {stdout}"
        );
    });
}

// ============================================================================
// AUDIT-07b: Non-Windows target compilation must succeed cleanly
// ============================================================================

#[test]
fn prop_audit_07b_non_windows_target_compiles() {
    check!().with_iterations(1).for_each(|_| {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("repo root")
            .to_path_buf();
        let manifest = root.join("Cargo.toml");
        let output = std::process::Command::new("cargo")
            .arg("check")
            .arg("--manifest-path")
            .arg(&manifest)
            .arg("--target")
            .arg("aarch64-unknown-linux-gnu")
            .output()
            .expect("invoke cargo check --target aarch64-unknown-linux-gnu");
        assert!(
            output.status.success(),
            "AUDIT-07b: cargo check --target aarch64-unknown-linux-gnu failed with {:?}\nstderr:\n{}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
    });
}

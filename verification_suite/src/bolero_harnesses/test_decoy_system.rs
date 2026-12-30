//! Bolero Property-Based Testing Harness: Decoy & Honey Pot System
//! Target Module: test_decoy_system.rs
//! Covers: F8 (Decoy Honeypots, Live Prologue Tamper Scanner, Null-Pointer Safety,
//! Non-Zero Golden Checksum Guard, and `detect_decoy_tampering` Concurrency/Latching)

use arbitrary::Arbitrary;
use bolero::check;
use std::sync::atomic::Ordering;
use std::sync::Mutex;

use crate::protector::decoy_system::{
    calculate_checksum, const_fnv1a_bytes, detect_decoy_tampering, detect_decoy_tampering_by_hash,
    get_tamper_count, init_decoy_system, is_decoy_payload_tampered, is_decoy_tampered,
    is_function_patched, is_process_being_debugged, non_zero_golden_hash,
    perform_anti_hooking_check, restore_tamper_state, watchdog_check_decoys,
    EXPECTED_ANTI_TAMPER_HASH, EXPECTED_KERNEL_DEBUGGER_HASH, EXPECTED_PROCESS_DEBUGGED_HASH,
};
use crate::protector::global_state::{
    self, DIAGNOSTIC_MODE, GLOBAL_ENCRYPTION_KEY, GLOBAL_INTEGRITY_HASH, GLOBAL_LAST_DECAY_TIME,
    GLOBAL_SIPHASH_V0, GLOBAL_SIPHASH_V1, GLOBAL_SIPHASH_V2, GLOBAL_SIPHASH_V3,
    GLOBAL_STATE_INITIALIZED, GLOBAL_VIRTUAL_MACHINE_KEY, LAST_VM_HEARTBEAT, PENDING_VEH_SUSPICION,
    POISON_SEED, PRE_INIT_SUSPICION, SUSPICION_SHARDS, TRIGGERED_CHECKPOINTS,
};
use crate::protector::pe_integrity::INTEGRITY_TOKEN;
use crate::verus_proofs::anti_dump_decoy_invariants::{
    exec_decoy_checksum_step, exec_is_decoy_payload_tampered_16, exec_nonzero_golden_hash,
};

static DECOY_SUITE_MUTEX: &'static std::sync::Mutex<()> =
    crate::bolero_harnesses::isolation::SUITE_STATE_MUTEX_REF;

/// RAII Global-State Isolation Guard for Decoy System Bolero harnesses (acquired inside `.for_each`)
struct DecoySystemStateGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
    tampered: bool,
    tamper_count: usize,
    k_hash: u32,
    p_hash: u32,
    a_hash: u32,
    shards: [u32; 128],
    pre_init_suspicion: u32,
    pending_veh_suspicion: u32,
    initialized: bool,
    integrity_hash: u64,
    poison_seed: u64,
    enc_key: u8,
    vm_key: u8,
    diagnostic_mode: bool,
    siphash_v0: u64,
    siphash_v1: u64,
    siphash_v2: u64,
    siphash_v3: u64,
    last_decay: u64,
    checkpoints: [u32; 8],
    integrity_token: u64,
    last_vm_heartbeat: u64,
    trip_latched: bool,
}

impl DecoySystemStateGuard {
    fn acquire() -> Self {
        let lock = DECOY_SUITE_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let mut shards = [0u32; 128];
        for (i, slot) in shards.iter_mut().enumerate() {
            *slot = SUSPICION_SHARDS[i].load(Ordering::SeqCst);
        }
        Self {
            _lock: lock,
            tampered: is_decoy_tampered(),
            tamper_count: get_tamper_count(),
            k_hash: EXPECTED_KERNEL_DEBUGGER_HASH.load(Ordering::SeqCst),
            p_hash: EXPECTED_PROCESS_DEBUGGED_HASH.load(Ordering::SeqCst),
            a_hash: EXPECTED_ANTI_TAMPER_HASH.load(Ordering::SeqCst),
            shards,
            pre_init_suspicion: PRE_INIT_SUSPICION.load(Ordering::SeqCst),
            pending_veh_suspicion: PENDING_VEH_SUSPICION.load(Ordering::SeqCst),
            initialized: GLOBAL_STATE_INITIALIZED.load(Ordering::SeqCst),
            integrity_hash: GLOBAL_INTEGRITY_HASH.load(Ordering::SeqCst),
            poison_seed: POISON_SEED.load(Ordering::SeqCst),
            enc_key: GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst),
            vm_key: GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst),
            diagnostic_mode: DIAGNOSTIC_MODE.load(Ordering::SeqCst),
            siphash_v0: GLOBAL_SIPHASH_V0.load(Ordering::SeqCst),
            siphash_v1: GLOBAL_SIPHASH_V1.load(Ordering::SeqCst),
            siphash_v2: GLOBAL_SIPHASH_V2.load(Ordering::SeqCst),
            siphash_v3: GLOBAL_SIPHASH_V3.load(Ordering::SeqCst),
            last_decay: GLOBAL_LAST_DECAY_TIME.load(Ordering::SeqCst),
            checkpoints: core::array::from_fn(|i| TRIGGERED_CHECKPOINTS[i].load(Ordering::SeqCst)),
            integrity_token: INTEGRITY_TOKEN.load(Ordering::SeqCst),
            last_vm_heartbeat: LAST_VM_HEARTBEAT.load(Ordering::SeqCst),
            trip_latched: global_state::is_poison_latched(),
        }
    }

    fn reset_clean(&self) {
        restore_tamper_state(false, 0, 0, 0, 0);
        for slot in SUSPICION_SHARDS.iter() {
            slot.store(0, Ordering::SeqCst);
        }
        for slot in TRIGGERED_CHECKPOINTS.iter() {
            slot.store(0, Ordering::SeqCst);
        }
        PRE_INIT_SUSPICION.store(0, Ordering::SeqCst);
        PENDING_VEH_SUSPICION.store(0, Ordering::SeqCst);
        GLOBAL_STATE_INITIALIZED.store(false, Ordering::SeqCst);
        POISON_SEED.store(0, Ordering::SeqCst);
        GLOBAL_ENCRYPTION_KEY.store(0x42, Ordering::SeqCst);
        GLOBAL_VIRTUAL_MACHINE_KEY.store(0x42, Ordering::SeqCst);
        DIAGNOSTIC_MODE.store(true, Ordering::SeqCst);
        GLOBAL_LAST_DECAY_TIME.store(0, Ordering::SeqCst);
        GLOBAL_INTEGRITY_HASH.store(0x1234_5678_ABCDEF00, Ordering::SeqCst);
        GLOBAL_SIPHASH_V0.store(0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V1.store(0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V2.store(0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V3.store(0, Ordering::SeqCst);
        INTEGRITY_TOKEN.store(0xDEAD_BEEF_CAFE_BABE, Ordering::SeqCst);
        LAST_VM_HEARTBEAT.store(0, Ordering::SeqCst);
        global_state::reset_trip_latch_for_tests();
    }
}

impl Drop for DecoySystemStateGuard {
    fn drop(&mut self) {
        restore_tamper_state(
            self.tampered,
            self.tamper_count,
            self.k_hash,
            self.p_hash,
            self.a_hash,
        );
        for (i, &val) in self.shards.iter().enumerate() {
            SUSPICION_SHARDS[i].store(val, Ordering::SeqCst);
        }
        PRE_INIT_SUSPICION.store(self.pre_init_suspicion, Ordering::SeqCst);
        PENDING_VEH_SUSPICION.store(self.pending_veh_suspicion, Ordering::SeqCst);
        GLOBAL_STATE_INITIALIZED.store(self.initialized, Ordering::SeqCst);
        GLOBAL_INTEGRITY_HASH.store(self.integrity_hash, Ordering::SeqCst);
        POISON_SEED.store(self.poison_seed, Ordering::SeqCst);
        GLOBAL_ENCRYPTION_KEY.store(self.enc_key, Ordering::SeqCst);
        GLOBAL_VIRTUAL_MACHINE_KEY.store(self.vm_key, Ordering::SeqCst);
        DIAGNOSTIC_MODE.store(self.diagnostic_mode, Ordering::SeqCst);
        GLOBAL_SIPHASH_V0.store(self.siphash_v0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V1.store(self.siphash_v1, Ordering::SeqCst);
        GLOBAL_SIPHASH_V2.store(self.siphash_v2, Ordering::SeqCst);
        GLOBAL_SIPHASH_V3.store(self.siphash_v3, Ordering::SeqCst);
        GLOBAL_LAST_DECAY_TIME.store(self.last_decay, Ordering::SeqCst);
        for (i, &val) in self.checkpoints.iter().enumerate() {
            TRIGGERED_CHECKPOINTS[i].store(val, Ordering::SeqCst);
        }
        INTEGRITY_TOKEN.store(self.integrity_token, Ordering::SeqCst);
        LAST_VM_HEARTBEAT.store(self.last_vm_heartbeat, Ordering::SeqCst);
        global_state::set_trip_latch_for_tests(self.trip_latched);
    }
}

#[derive(Arbitrary, Debug, Clone)]
pub struct PrologueEnsemble {
    pub bytes: [u8; 16],
    pub patch_offset: u8,
}

#[derive(Arbitrary, Debug, Clone)]
pub struct CleanPrologueEnsemble {
    pub style: u8,
    pub reg_choice: u8,
    pub stack_alloc: u8,
    pub padding: [u8; 8],
}

#[derive(Arbitrary, Debug, Clone)]
pub struct ChecksumEnsemble {
    pub buffer: Vec<u8>,
    pub bit_flip_idx: usize,
    pub bit_pos: u8,
    pub byte_delta: u8,
}

#[derive(Arbitrary, Debug, Clone)]
pub struct TranspositionEnsemble {
    pub buffer: Vec<u8>,
    pub idx_a: usize,
    pub idx_b: usize,
}

// --- Shadow State Machines ---

/// Pure deterministic state model of honeypot decoy trap state transitions
#[derive(Debug, Clone)]
pub struct ShadowHoneypotMachine {
    pub tamper_count: usize,
    pub is_tampered: bool,
    pub golden_checksum: u32,
}

impl ShadowHoneypotMachine {
    pub fn new(golden_checksum: u32) -> Self {
        Self {
            tamper_count: 0,
            is_tampered: false,
            golden_checksum,
        }
    }

    pub fn evaluate_probe(&mut self, payload: &[u8]) -> bool {
        let patched = ref_is_decoy_payload_tampered_decoded(payload);
        let checksum_diverged = ref_polynomial_checksum(payload) != self.golden_checksum;
        if patched || checksum_diverged {
            self.is_tampered = true;
            self.tamper_count += 1;
            true
        } else {
            false
        }
    }
}

// --- Mathematical Reference Implementations matching decoy_system.rs ---

/// Legacy 5-byte prologue scan reference kept intact for `verification_suite/tests/m2_bolero_challenge.rs`
/// cross-suite compatibility (`test_challenge_prologue_scanner_soundness_and_defects`).
pub fn ref_is_function_patched(b: &[u8]) -> bool {
    if b.is_empty() || b.iter().all(|&byte| byte == 0) {
        return false;
    }
    if b[0] == 0xC3 {
        return true;
    }
    if b.iter()
        .take(5)
        .any(|&byte| byte == 0xEB || byte == 0xE9 || byte == 0xCC)
    {
        return true;
    }
    if b.len() >= 2 && b[0] == 0x90 && b[1] == 0xC3 {
        return true;
    }
    if b.len() >= 3 && b[0] == 0x90 && b[1] == 0x90 && (b[2] == 0x90 || b[2] == 0xC3) {
        return true;
    }
    if b.len() >= 2 && b[0] == 0xFF && b[1] == 0x25 {
        return true;
    }
    if b.len() >= 12 && b[0] == 0x48 && b[1] == 0xB8 && b[10] == 0xFF && b[11] == 0xE0 {
        return true;
    }
    false
}

fn ref_modrm_len(payload: &[u8], modrm_idx: usize) -> Option<usize> {
    if modrm_idx >= payload.len() {
        return None;
    }
    let modrm = payload[modrm_idx];
    let mod_bits = modrm >> 6;
    let rm = modrm & 7;
    match mod_bits {
        3 => Some(1),
        0 => {
            if rm == 4 {
                if modrm_idx + 1 >= payload.len() {
                    return None;
                }
                let base = payload[modrm_idx + 1] & 7;
                Some(if base == 5 { 6 } else { 2 })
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

fn ref_decode_next_ip(payload: &[u8], ip: usize) -> Option<(bool, usize)> {
    if ip >= 5 || ip >= payload.len() {
        return None;
    }
    let mut idx = ip;
    let mut has_66 = false;
    let mut prefix_count = 0usize;
    while idx < payload.len() && prefix_count < 4 {
        let b = payload[idx];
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
    if idx < payload.len() && (0x40..=0x4F).contains(&payload[idx]) {
        has_rex_w = (payload[idx] & 0x08) != 0;
        idx += 1;
    }
    let op_idx = idx;
    if op_idx >= 5 || op_idx >= payload.len() {
        return None;
    }
    let op = payload[op_idx];
    if matches!(op, 0xC3 | 0xCC | 0xEB | 0xE9) {
        return Some((true, op_idx + 1));
    }
    if op == 0xFF && op_idx + 1 < payload.len() && (payload[op_idx + 1] & 0x38) == 0x20 {
        return Some((true, op_idx + 2));
    }
    let imm_word = if has_66 && !has_rex_w { 2 } else { 4 };
    let next_ip = match op {
        0x50..=0x5F | 0x90 | 0x9C | 0x9D | 0xC9 => op_idx + 1,
        0x6A | 0xB0..=0xB7 | 0x04 | 0x0C | 0x14 | 0x1C | 0x24 | 0x2C | 0x34 | 0x3C | 0xA8 => {
            op_idx + 2
        }
        0x68 => {
            let ret_ip = op_idx + 1 + imm_word;
            if ret_ip < payload.len() && payload[ret_ip] == 0xC3 {
                return Some((true, ret_ip + 1));
            }
            ret_ip
        }
        0x05 | 0x0D | 0x15 | 0x1D | 0x25 | 0x2D | 0x35 | 0x3D | 0xA9 => op_idx + 1 + imm_word,
        0xB8..=0xBF => op_idx + 1 + if has_rex_w { 8 } else { imm_word },
        0x80 | 0x82 | 0x83 | 0xC0 | 0xC1 | 0xC6 | 0x6B => {
            op_idx + 1 + ref_modrm_len(payload, op_idx + 1)? + 1
        }
        0x81 | 0xC7 | 0x69 => op_idx + 1 + ref_modrm_len(payload, op_idx + 1)? + imm_word,
        0xF6 => {
            let ml = ref_modrm_len(payload, op_idx + 1)?;
            let reg = (payload[op_idx + 1] >> 3) & 7;
            op_idx + 1 + ml + usize::from(reg <= 1)
        }
        0xF7 => {
            let ml = ref_modrm_len(payload, op_idx + 1)?;
            let reg = (payload[op_idx + 1] >> 3) & 7;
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
        | 0xFF => op_idx + 1 + ref_modrm_len(payload, op_idx + 1)?,
        0x0F => {
            if op_idx + 1 >= payload.len() {
                return None;
            }
            let op2 = payload[op_idx + 1];
            if (0x80..=0x8F).contains(&op2) {
                op_idx + 6
            } else if matches!(
                op2,
                0x10..=0x1F | 0x28..=0x2F | 0x40..=0x4F | 0xAF | 0xB6 | 0xB7 | 0xBE | 0xBF
            ) {
                op_idx + 2 + ref_modrm_len(payload, op_idx + 2)?
            } else {
                return None;
            }
        }
        _ => return None,
    };
    Some((false, next_ip))
}

/// Hardened instruction-boundary-aware reference matching `decoy_system::is_decoy_payload_tampered`
/// and Verus `exec_is_decoy_payload_tampered_16`.
pub fn ref_is_decoy_payload_tampered_decoded(payload: &[u8]) -> bool {
    if payload.is_empty() || payload.iter().all(|&b| b == 0) {
        return false;
    }
    let mut nop_count = 0usize;
    while nop_count < payload.len() && payload[nop_count] == 0x90 {
        nop_count += 1;
        if nop_count >= 3 {
            return true;
        }
    }
    let entry = nop_count;
    if entry >= payload.len() {
        return false;
    }
    if entry + 12 <= payload.len()
        && (payload[entry] & 0xF8) == 0x48
        && (0xB8..=0xBF).contains(&payload[entry + 1])
        && payload[entry + 10] == 0xFF
        && ((0xD0..=0xD7).contains(&payload[entry + 11])
            || (0xE0..=0xE7).contains(&payload[entry + 11]))
    {
        return true;
    }
    if entry + 13 <= payload.len()
        && (payload[entry] & 0xF8) == 0x48
        && (payload[entry + 1] & 0xF8) == 0xB8
        && (payload[entry + 10] & 0xF0) == 0x40
        && payload[entry + 11] == 0xFF
        && ((0xD0..=0xD7).contains(&payload[entry + 12])
            || (0xE0..=0xE7).contains(&payload[entry + 12]))
    {
        return true;
    }
    let mut ip = entry;
    for _ in 0..5 {
        match ref_decode_next_ip(payload, ip) {
            Some((true, _)) => return true,
            Some((false, next_ip)) => ip = next_ip,
            None => break,
        }
    }
    false
}

/// Reference polynomial rolling checksum matching `decoy_system::calculate_checksum`
pub fn ref_polynomial_checksum(data: &[u8]) -> u32 {
    let mut checksum = 0u32;
    for &byte in data {
        checksum = exec_decoy_checksum_step(checksum, byte);
    }
    checksum
}

// --- Bolero Property Tests ---

/// Feature 34 / F8: Live `is_decoy_payload_tampered` and live `is_function_patched` soundness,
/// completeness, and null-pointer safety.
#[test]
fn prop_decoy_system_prologue_scanner_soundness_and_completeness() {
    check!()
        .with_arbitrary::<PrologueEnsemble>()
        .for_each(|input| {
            // Null pointer safety
            assert!(!unsafe { is_function_patched(std::ptr::null()) });

            // Equivalence between live is_decoy_payload_tampered, decoded reference, Verus companion, and live is_function_patched
            assert_eq!(
                is_decoy_payload_tampered(&input.bytes),
                ref_is_decoy_payload_tampered_decoded(&input.bytes)
            );
            assert_eq!(
                is_decoy_payload_tampered(&input.bytes),
                exec_is_decoy_payload_tampered_16(input.bytes)
            );
            assert_eq!(
                unsafe { is_function_patched(input.bytes.as_ptr()) },
                is_decoy_payload_tampered(&input.bytes)
            );

            // Completeness check 1: Instruction-boundary hook opcodes within 5-byte entry window
            for op in [0xC3u8, 0xCCu8, 0xEBu8, 0xE9u8] {
                let mut at0 = input.bytes;
                at0[0] = op;
                assert!(is_decoy_payload_tampered(&at0));
                assert!(unsafe { is_function_patched(at0.as_ptr()) });

                let mut after_nop = input.bytes;
                after_nop[0] = 0x90;
                after_nop[1] = op;
                assert!(is_decoy_payload_tampered(&after_nop));

                let mut after_push = input.bytes;
                after_push[0] = 0x55;
                after_push[1] = op;
                assert!(is_decoy_payload_tampered(&after_push));

                let mut after_fp = [
                    0x55, 0x48, 0x89, 0xE5, op, 0x90, 0x90, 0x90, 0, 0, 0, 0, 0, 0, 0, 0,
                ];
                after_fp[8..16].copy_from_slice(&input.bytes[8..16]);
                assert!(is_decoy_payload_tampered(&after_fp));
            }

            // Completeness check 2: NOP sleds & [0x90, 0xC3] & [0x90, 0xFF, 0x25]
            let mut nop_buf = input.bytes;
            nop_buf[0] = 0x90;
            nop_buf[1] = 0x90;
            nop_buf[2] = 0x90;
            assert!(is_decoy_payload_tampered(&nop_buf));
            assert!(unsafe { is_function_patched(nop_buf.as_ptr()) });

            let mut nop_ret = input.bytes;
            nop_ret[0] = 0x90;
            nop_ret[1] = 0xC3;
            assert!(is_decoy_payload_tampered(&nop_ret));

            let mut nop_ff25 = input.bytes;
            nop_ff25[0] = 0x90;
            nop_ff25[1] = 0xFF;
            nop_ff25[2] = 0x25;
            assert!(is_decoy_payload_tampered(&nop_ff25));
            assert!(unsafe { is_function_patched(nop_ff25.as_ptr()) });

            // Completeness check 3: x64 indirect FF 25, 12-byte 48 B8 .. FF E0, and 13-byte 49 BB .. 41 FF E3
            let mut ff25 = input.bytes;
            ff25[0] = 0xFF;
            ff25[1] = 0x25;
            assert!(is_decoy_payload_tampered(&ff25));
            assert!(unsafe { is_function_patched(ff25.as_ptr()) });

            let mut abs_detour = input.bytes;
            abs_detour[0] = 0x48;
            abs_detour[1] = 0xB8;
            abs_detour[10] = 0xFF;
            abs_detour[11] = 0xE0;
            assert!(is_decoy_payload_tampered(&abs_detour));
            assert!(unsafe { is_function_patched(abs_detour.as_ptr()) });

            let mut r11_detour = input.bytes;
            r11_detour[0] = 0x49;
            r11_detour[1] = 0xBB;
            r11_detour[10] = 0x41;
            r11_detour[11] = 0xFF;
            r11_detour[12] = 0xE3;
            assert!(is_decoy_payload_tampered(&r11_detour));
            assert!(unsafe { is_function_patched(r11_detour.as_ptr()) });

            // Completeness check 4 (GAP-6): push imm32; ret (0x68 .. 0xC3) and mov r64, imm64; call r64 (0xD0..=0xD7)
            let mut push_ret = input.bytes;
            push_ret[0] = 0x68;
            push_ret[5] = 0xC3;
            assert!(is_decoy_payload_tampered(&push_ret));
            assert!(unsafe { is_function_patched(push_ret.as_ptr()) });

            let mut nop_push_ret = input.bytes;
            nop_push_ret[0] = 0x90;
            nop_push_ret[1] = 0x68;
            nop_push_ret[6] = 0xC3;
            assert!(is_decoy_payload_tampered(&nop_push_ret));

            let mut mov_call12 = input.bytes;
            mov_call12[0] = 0x48;
            mov_call12[1] = 0xB8;
            mov_call12[10] = 0xFF;
            mov_call12[11] = 0xD0 + (input.patch_offset % 8);
            assert!(is_decoy_payload_tampered(&mov_call12));

            let mut mov_call13 = input.bytes;
            mov_call13[0] = 0x49;
            mov_call13[1] = 0xBB;
            mov_call13[10] = 0x41;
            mov_call13[11] = 0xFF;
            mov_call13[12] = 0xD0 + (input.patch_offset % 8);
            assert!(is_decoy_payload_tampered(&mov_call13));

            // Soundness: 0xC3 inside push imm32 operand without trailing ret is NOT flagged
            let push_imm_c3_clean: [u8; 16] = [
                0x68, 0xC3, 0x00, 0x00, 0x00, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00,
            ];
            assert!(!is_decoy_payload_tampered(&push_imm_c3_clean));

            // Boundary check: INT3 at offset 5 with clean prefix is outside 5-byte window
            let mut clean_prefix = [
                0x55, 0x48, 0x89, 0xE5, 0x48, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00,
            ];
            clean_prefix[5] = 0xCC;
            assert!(!is_decoy_payload_tampered(&clean_prefix));
            assert!(!unsafe { is_function_patched(clean_prefix.as_ptr()) });

            // Soundness check: clean compiler prologues with 0xCC/0xEB/0xE9 in imm32 or disp8
            let sub_rsp_e9: [u8; 16] = [
                0x48, 0x81, 0xEC, 0xE9, 0x00, 0x00, 0x00, 0x48, 0x89, 0x5C, 0x24, 0x20, 0x33, 0xC0,
                0x48, 0x83,
            ];
            let sub_rsp_cc: [u8; 16] = [
                0x48, 0x81, 0xEC, 0xCC, 0x00, 0x00, 0x00, 0x48, 0x89, 0x5C, 0x24, 0x20, 0x33, 0xC0,
                0x48, 0x83,
            ];
            let mov_rsp_eb: [u8; 16] = [
                0x48, 0x89, 0x5C, 0x24, 0xEB, 0x48, 0x83, 0xEC, 0x20, 0x33, 0xC0, 0x48, 0x83, 0xC4,
                0x20, 0xC3,
            ];
            assert!(!is_decoy_payload_tampered(&sub_rsp_e9));
            assert!(!is_decoy_payload_tampered(&sub_rsp_cc));
            assert!(!is_decoy_payload_tampered(&mov_rsp_eb));
        });
}

/// Feature 34 / F8: Live `is_decoy_payload_tampered` and `is_function_patched` clean x64 prologue soundness.
#[test]
fn prop_decoy_system_clean_prologue_soundness() {
    check!()
        .with_arbitrary::<CleanPrologueEnsemble>()
        .for_each(|input| {
            let mut prologue = [0u8; 16];

            match input.style % 4 {
                0 => {
                    prologue[0] = 0x55;
                    prologue[1] = 0x48;
                    prologue[2] = 0x89;
                    prologue[3] = 0xE5;
                    prologue[4] = 0x48;
                    prologue[5] = 0x83;
                    prologue[6] = 0xEC;
                    prologue[7] = input.stack_alloc;
                }
                1 => {
                    let non_vol_regs = [0x53u8, 0x56, 0x57];
                    prologue[0] = non_vol_regs[(input.reg_choice as usize) % 3];
                    prologue[1] = 0x48;
                    prologue[2] = 0x83;
                    prologue[3] = 0xEC;
                    prologue[4] = ((input.stack_alloc % 8) + 1) * 16;
                }
                2 => {
                    prologue[0] = 0x48;
                    prologue[1] = 0x89;
                    prologue[2] = 0x5C;
                    prologue[3] = 0x24;
                    prologue[4] = 0x08;
                    prologue[5] = 0x57;
                }
                _ => {
                    prologue[0] = 0x48;
                    prologue[1] = 0x89;
                    prologue[2] = 0x54;
                    prologue[3] = 0x24;
                    prologue[4] = 0x10;
                }
            }

            prologue[8..16].copy_from_slice(&input.padding);

            // Guard against accidental FF E0 at [10..12] when padding happens to match 12-byte detour
            if (input.style % 4) >= 2 && prologue[0] == 0x48 && prologue[1] == 0xB8 {
                prologue[1] = 0x89;
            }

            assert!(
                !is_decoy_payload_tampered(&prologue),
                "Clean compiler-generated prologue style {} flagged false positive",
                input.style % 4
            );
            assert!(!unsafe { is_function_patched(prologue.as_ptr()) });
            assert!(!is_decoy_payload_tampered(&[]));
            assert!(!is_decoy_payload_tampered(&[0u8; 16]));
            assert!(!is_decoy_payload_tampered(&[0x48, 0x83, 0xEC, 0x28]));
            assert!(!is_decoy_payload_tampered(&[0x53, 0x48, 0x89, 0xE5]));

            // Clean prologues with arbitrary imm32 (`sub rsp, imm32`) or disp8 (`mov [rsp+disp8], rbx`)
            let sub_imm32 = [
                0x48,
                0x81,
                0xEC,
                input.stack_alloc,
                input.padding[0],
                0x00,
                0x00,
                0x48,
                0x89,
                0x5C,
                0x24,
                0x20,
                0x33,
                0xC0,
                0x48,
                0x83,
            ];
            let mov_disp8 = [
                0x48,
                0x89,
                0x5C,
                0x24,
                input.stack_alloc,
                0x48,
                0x83,
                0xEC,
                0x20,
                0x33,
                0xC0,
                0x48,
                0x83,
                0xC4,
                0x20,
                0xC3,
            ];
            assert!(!is_decoy_payload_tampered(&sub_imm32));
            assert!(!is_decoy_payload_tampered(&mov_disp8));
        });
}

/// Feature 35 / F8: Live `calculate_checksum` perturbation sensitivity & null/empty guards.
#[test]
fn prop_decoy_system_polynomial_rolling_hash_sensitivity() {
    check!()
        .with_arbitrary::<ChecksumEnsemble>()
        .for_each(|input| {
            assert_eq!(unsafe { calculate_checksum(std::ptr::null(), 16) }, 0);
            assert_eq!(unsafe { calculate_checksum(input.buffer.as_ptr(), 0) }, 0);

            if input.buffer.is_empty() || input.buffer.len() > 256 {
                return;
            }

            let h1 = unsafe { calculate_checksum(input.buffer.as_ptr(), input.buffer.len()) };
            assert_eq!(h1, ref_polynomial_checksum(&input.buffer));

            let idx = input.bit_flip_idx % input.buffer.len();

            let mut bit_perturbed = input.buffer.clone();
            bit_perturbed[idx] ^= 1u8 << (input.bit_pos % 8);
            let h2 = unsafe { calculate_checksum(bit_perturbed.as_ptr(), bit_perturbed.len()) };
            assert_ne!(h1, h2);

            let delta = if input.byte_delta != 0 {
                input.byte_delta
            } else {
                1
            };
            let mut delta_perturbed = input.buffer.clone();
            delta_perturbed[idx] = delta_perturbed[idx].wrapping_add(delta);
            let h3 = unsafe { calculate_checksum(delta_perturbed.as_ptr(), delta_perturbed.len()) };
            assert_ne!(h1, h3);
        });
}

/// Feature 35 / F8: Live `calculate_checksum` strict non-commutativity & transposition sensitivity.
#[test]
fn prop_decoy_system_polynomial_hash_non_commutative() {
    check!()
        .with_arbitrary::<TranspositionEnsemble>()
        .for_each(|input| {
            if input.buffer.len() >= 2 {
                let b1 = input.buffer[0];
                let b2 = input.buffer[1];
                if b1 != b2 {
                    let h1 = unsafe { calculate_checksum([b1, b2].as_ptr(), 2) };
                    let h2 = unsafe { calculate_checksum([b2, b1].as_ptr(), 2) };
                    assert_eq!(h1, ref_polynomial_checksum(&[b1, b2]));
                    assert_ne!(h1, h2);
                }

                let len = input.buffer.len();
                let i = input.idx_a % len;
                let j = input.idx_b % len;

                if i != j && input.buffer[i] != input.buffer[j] {
                    let h_orig = unsafe { calculate_checksum(input.buffer.as_ptr(), len) };
                    let mut transposed = input.buffer.clone();
                    transposed.swap(i, j);
                    let h_trans = unsafe { calculate_checksum(transposed.as_ptr(), len) };
                    assert_ne!(h_orig, h_trans);
                }
            }
        });
}

/// Feature 33 / F8: RAII-guarded live `init_decoy_system`, `is_process_being_debugged`,
/// `perform_anti_hooking_check`, and `watchdog_check_decoys`.
#[test]
fn prop_decoy_honeypot_trap_execution() {
    check!()
        .with_arbitrary::<u8>()
        .with_iterations(48)
        .for_each(|_iter| {
            let _guard = DecoySystemStateGuard::acquire();
            _guard.reset_clean();

            init_decoy_system();
            assert_ne!(EXPECTED_KERNEL_DEBUGGER_HASH.load(Ordering::SeqCst), 0);
            assert_ne!(EXPECTED_PROCESS_DEBUGGED_HASH.load(Ordering::SeqCst), 0);
            assert_ne!(EXPECTED_ANTI_TAMPER_HASH.load(Ordering::SeqCst), 0);

            let res = is_process_being_debugged();
            assert!(
                res,
                "Clean test execution without debugger must evaluate to true"
            );
            assert_eq!(get_tamper_count(), 0);
            assert!(!is_decoy_tampered());

            let fn_ptr = is_process_being_debugged as *const () as *const u8;
            assert!(!unsafe { is_function_patched(fn_ptr) });
            let mut prologue = [0u8; 16];
            unsafe {
                std::ptr::copy_nonoverlapping(fn_ptr, prologue.as_mut_ptr(), 16);
            }
            assert!(!is_decoy_payload_tampered(&prologue));

            let orig_checksum = unsafe { calculate_checksum(fn_ptr, 16) };
            assert_eq!(orig_checksum, ref_polynomial_checksum(&prologue));

            let mut shadow_honeypot = ShadowHoneypotMachine::new(orig_checksum);
            assert!(!shadow_honeypot.evaluate_probe(&prologue));
            assert_eq!(shadow_honeypot.tamper_count, 0);

            let mut patched_prologue = prologue;
            patched_prologue[0] = 0xC3;
            assert!(shadow_honeypot.evaluate_probe(&patched_prologue));
            assert_eq!(shadow_honeypot.tamper_count, 1);
            assert!(shadow_honeypot.is_tampered);

            perform_anti_hooking_check();
            assert!(!watchdog_check_decoys());
            assert_eq!(get_tamper_count(), 0);
        });
}

/// F8: RAII-guarded live `detect_decoy_tampering` (lazy CAS initialization, mismatched hash tamper
/// latching, unknown-name no-op) and `non_zero_golden_hash` vs Verus companion model.
#[test]
fn prop_decoy_detect_tampering_and_zero_collision_guard() {
    check!()
        .with_arbitrary::<u32>()
        .with_iterations(64)
        .for_each(|&raw_hash| {
            let _guard = DecoySystemStateGuard::acquire();
            _guard.reset_clean();

            // 1. non_zero_golden_hash strictly non-zero and matches Verus companion
            let nz = non_zero_golden_hash(raw_hash);
            assert_eq!(nz, exec_nonzero_golden_hash(raw_hash));
            assert_ne!(nz, 0);

            // 2. Lazy initialization from 0 -> non-zero without false tamper (both string and hash APIs)
            detect_decoy_tampering("check_kernel_debugger");
            detect_decoy_tampering_by_hash(const_fnv1a_bytes(b"is_process_being_debugged"));
            let initialized_k = EXPECTED_KERNEL_DEBUGGER_HASH.load(Ordering::SeqCst);
            assert_ne!(initialized_k, 0);
            assert_ne!(EXPECTED_PROCESS_DEBUGGED_HASH.load(Ordering::SeqCst), 0);
            assert!(!is_decoy_tampered());
            assert_eq!(get_tamper_count(), 0);

            // 3. Unknown function name is a clean no-op
            detect_decoy_tampering("unknown_decoy_fn");
            assert!(!is_decoy_tampered());
            assert_eq!(get_tamper_count(), 0);

            // 4. Mismatched golden hash latches DECOY_TAMPERED, increments count, and adds suspicion
            let bad_hash = if raw_hash == 0 || raw_hash == initialized_k {
                initialized_k ^ 0x0001_0001
            } else {
                raw_hash
            };
            EXPECTED_KERNEL_DEBUGGER_HASH.store(bad_hash, Ordering::SeqCst);
            detect_decoy_tampering("check_kernel_debugger");
            assert!(is_decoy_tampered());
            assert_eq!(get_tamper_count(), 1);
        });
}

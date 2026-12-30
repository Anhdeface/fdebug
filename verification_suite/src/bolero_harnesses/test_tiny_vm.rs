//! Bolero Property-Based Testing Harness: TinyVM Execution Engine
//! Target Module: test_tiny_vm.rs
//! Covers: F5 (Opcode Execution across all 37 VmOps, Stack Safety, Mode H Rolling Key,
//! LTP Permutation, Unaligned Memory Reads, Entry Snapshot Isolation, Mode L Side-Effect Guard,
//! Score > 100 Semantic Stability, and Base-Seed Poisoning)

use arbitrary::Arbitrary;
use bolero::check;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::protector::global_state::{
    add_suspicion, get_suspicion_score, DetectionSeverity, DIAGNOSTIC_MODE, GLOBAL_ENCRYPTION_KEY,
    GLOBAL_INTEGRITY_HASH, GLOBAL_LAST_DECAY_TIME, GLOBAL_SIPHASH_V0, GLOBAL_SIPHASH_V1,
    GLOBAL_SIPHASH_V2, GLOBAL_SIPHASH_V3, GLOBAL_STATE_INITIALIZED, GLOBAL_VIRTUAL_MACHINE_KEY,
    LAST_VM_HEARTBEAT, PENDING_VEH_SUSPICION, POISON_SEED, PRE_INIT_SUSPICION, SUSPICION_SHARDS,
    TRIGGERED_CHECKPOINTS,
};
use crate::protector::pe_integrity::INTEGRITY_TOKEN;
use crate::protector::seed_orchestrator::{get_base_seed, SeedOrchestrator};
use crate::protector::tiny_vm::{
    anti_trace_mutate_key, anti_trace_should_trip, diffuse_token, encode_bytecode,
    encode_bytecode_array, encode_bytecode_array_with_keys, encode_bytecode_with_keys,
    is_anti_trace_heartbeat_active, is_environment_poisoned, vm_execute_with_keys, TinyVm, VmOp,
    ANTI_TRACE_CYCLE_THRESHOLD,
};
use crate::protector::vm_execute;
use crate::verus_proofs::tiny_vm_semantics::{
    exec_anti_trace_mutate_key, exec_call_pop, exec_call_push, exec_decode_byte,
    exec_dynamic_str_decode, exec_dynamic_str_decode_at, exec_dynamic_str_encode,
    exec_dynamic_str_encode_at, exec_encode_byte, exec_mode_h_next_key, exec_u32_from_le_bytes,
    exec_u64_from_le_bytes, VmCallStackModel,
};

static TINYVM_SUITE_MUTEX: &'static std::sync::Mutex<()> =
    crate::bolero_harnesses::isolation::SUITE_STATE_MUTEX_REF;

/// RAII Global-State Isolation Guard for TinyVM Bolero harnesses (acquired inside `.for_each`)
struct TinyVmStateGuard {
    _lock: std::sync::MutexGuard<'static, ()>,
    shards: [u32; 128],
    initialized: bool,
    poison_seed: u64,
    enc_key: u8,
    vm_key: u8,
    integrity_hash: u64,
    diagnostic_mode: bool,
    pre_init_suspicion: u32,
    pending_veh_suspicion: u32,
    integrity_token: u64,
    trip_latched: bool,
    siphash_v0: u64,
    siphash_v1: u64,
    siphash_v2: u64,
    siphash_v3: u64,
    last_decay: u64,
    checkpoints: [u32; 8],
    last_vm_heartbeat: u64,
}

impl TinyVmStateGuard {
    fn acquire() -> Self {
        let lock = TINYVM_SUITE_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
        let mut shards = [0u32; 128];
        for (i, slot) in shards.iter_mut().enumerate() {
            *slot = SUSPICION_SHARDS[i].load(Ordering::SeqCst);
        }
        Self {
            _lock: lock,
            shards,
            initialized: GLOBAL_STATE_INITIALIZED.load(Ordering::SeqCst),
            poison_seed: POISON_SEED.load(Ordering::SeqCst),
            enc_key: GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst),
            vm_key: GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst),
            integrity_hash: GLOBAL_INTEGRITY_HASH.load(Ordering::SeqCst),
            diagnostic_mode: DIAGNOSTIC_MODE.load(Ordering::SeqCst),
            pre_init_suspicion: PRE_INIT_SUSPICION.load(Ordering::SeqCst),
            pending_veh_suspicion: PENDING_VEH_SUSPICION.load(Ordering::SeqCst),
            integrity_token: INTEGRITY_TOKEN.load(Ordering::SeqCst),
            trip_latched: crate::protector::global_state::is_poison_latched(),
            siphash_v0: GLOBAL_SIPHASH_V0.load(Ordering::SeqCst),
            siphash_v1: GLOBAL_SIPHASH_V1.load(Ordering::SeqCst),
            siphash_v2: GLOBAL_SIPHASH_V2.load(Ordering::SeqCst),
            siphash_v3: GLOBAL_SIPHASH_V3.load(Ordering::SeqCst),
            last_decay: GLOBAL_LAST_DECAY_TIME.load(Ordering::SeqCst),
            checkpoints: core::array::from_fn(|i| TRIGGERED_CHECKPOINTS[i].load(Ordering::SeqCst)),
            last_vm_heartbeat: LAST_VM_HEARTBEAT.load(Ordering::SeqCst),
        }
    }

    fn reset_clean(&self) {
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
        GLOBAL_VIRTUAL_MACHINE_KEY.store(0x42, Ordering::SeqCst);
        GLOBAL_ENCRYPTION_KEY.store(0x42, Ordering::SeqCst);
        DIAGNOSTIC_MODE.store(true, Ordering::SeqCst);
        GLOBAL_LAST_DECAY_TIME.store(0, Ordering::SeqCst);
        GLOBAL_INTEGRITY_HASH.store(0x1234_5678_ABCDEF00, Ordering::SeqCst);
        GLOBAL_SIPHASH_V0.store(0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V1.store(0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V2.store(0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V3.store(0, Ordering::SeqCst);
        INTEGRITY_TOKEN.store(0xDEAD_BEEF_CAFE_BABE, Ordering::SeqCst);
        LAST_VM_HEARTBEAT.store(0, Ordering::SeqCst);
        crate::protector::global_state::reset_trip_latch_for_tests();
        SeedOrchestrator::invalidate_cache();
        let _ = SeedOrchestrator::reconstruct();
    }
}

impl Drop for TinyVmStateGuard {
    fn drop(&mut self) {
        for (i, &val) in self.shards.iter().enumerate() {
            SUSPICION_SHARDS[i].store(val, Ordering::SeqCst);
        }
        PRE_INIT_SUSPICION.store(self.pre_init_suspicion, Ordering::SeqCst);
        PENDING_VEH_SUSPICION.store(self.pending_veh_suspicion, Ordering::SeqCst);
        GLOBAL_STATE_INITIALIZED.store(self.initialized, Ordering::SeqCst);
        POISON_SEED.store(self.poison_seed, Ordering::SeqCst);
        GLOBAL_ENCRYPTION_KEY.store(self.enc_key, Ordering::SeqCst);
        GLOBAL_VIRTUAL_MACHINE_KEY.store(self.vm_key, Ordering::SeqCst);
        GLOBAL_INTEGRITY_HASH.store(self.integrity_hash, Ordering::SeqCst);
        DIAGNOSTIC_MODE.store(self.diagnostic_mode, Ordering::SeqCst);
        INTEGRITY_TOKEN.store(self.integrity_token, Ordering::SeqCst);
        GLOBAL_SIPHASH_V0.store(self.siphash_v0, Ordering::SeqCst);
        GLOBAL_SIPHASH_V1.store(self.siphash_v1, Ordering::SeqCst);
        GLOBAL_SIPHASH_V2.store(self.siphash_v2, Ordering::SeqCst);
        GLOBAL_SIPHASH_V3.store(self.siphash_v3, Ordering::SeqCst);
        GLOBAL_LAST_DECAY_TIME.store(self.last_decay, Ordering::SeqCst);
        for (i, &val) in self.checkpoints.iter().enumerate() {
            TRIGGERED_CHECKPOINTS[i].store(val, Ordering::SeqCst);
        }
        LAST_VM_HEARTBEAT.store(self.last_vm_heartbeat, Ordering::SeqCst);
        crate::protector::global_state::set_trip_latch_for_tests(self.trip_latched);
        SeedOrchestrator::invalidate_cache();
    }
}

/// Operations for testing TinyVm virtual stack safety and clamping contracts
#[derive(Arbitrary, Debug, Clone)]
pub enum VmStackAction {
    Push(u64),
    Pop,
    Peek,
    LoadImm(u64),
    RepeatedPush(u64, u8),
    RepeatedPop(u8),
}

/// Adversarial sequence of stack operations
#[derive(Arbitrary, Debug, Clone)]
pub struct VmStackSequence {
    pub initial_key: u64,
    pub actions: Vec<VmStackAction>,
}

/// Feature 11: Bolero TinyVM Stack Safety
/// Mathematical Invariant:
/// \forall k >= 0: 0 <= vm.sp() <= 32
/// Push(v) clamps sp at 32 without overflow panic.
/// Pop() clamps sp at 0 and returns 0 on empty stack without underflow panic.
#[test]
fn prop_tiny_vm_stack_clamping_and_bounds() {
    check!()
        .with_arbitrary::<VmStackSequence>()
        .for_each(|seq| {
            let mut vm = TinyVm::new(seq.initial_key);
            let mut shadow_stack: Vec<u64> = Vec::with_capacity(32);

            for action in &seq.actions {
                match action {
                    VmStackAction::Push(val) | VmStackAction::LoadImm(val) => {
                        let prev_stack = vm.stack();
                        vm.push(*val);
                        if shadow_stack.len() < 32 {
                            shadow_stack.push(*val);
                        } else {
                            assert_eq!(vm.sp(), 32, "Clamped SP exceeded 32 on overflow push");
                            assert_eq!(
                                vm.stack(),
                                prev_stack,
                                "Overflow push must not alter clamped stack contents"
                            );
                        }
                    }
                    VmStackAction::Pop => {
                        let prev_sp = vm.sp();
                        let actual = vm.pop();
                        let expected = shadow_stack.pop().unwrap_or(0);
                        assert_eq!(actual, expected, "Pop value mismatch against shadow model");
                        if prev_sp == 0 {
                            assert_eq!(vm.sp(), 0, "Underflow pop must leave sp == 0");
                            assert_eq!(actual, 0, "Underflow pop must return 0");
                        }
                    }
                    VmStackAction::Peek => {
                        let actual = vm.peek();
                        let expected = shadow_stack.last().copied().unwrap_or(0);
                        assert_eq!(actual, expected, "Peek value mismatch against shadow model");
                    }
                    VmStackAction::RepeatedPush(val, count) => {
                        let iters = (*count % 40) as usize;
                        for _ in 0..iters {
                            vm.push(*val);
                            if shadow_stack.len() < 32 {
                                shadow_stack.push(*val);
                            }
                        }
                    }
                    VmStackAction::RepeatedPop(count) => {
                        let iters = (*count % 40) as usize;
                        for _ in 0..iters {
                            let actual = vm.pop();
                            let expected = shadow_stack.pop().unwrap_or(0);
                            assert_eq!(actual, expected, "RepeatedPop value mismatch");
                        }
                    }
                }

                assert!(
                    vm.sp() <= 32,
                    "Invariant violation: vm.sp() > 32 (got {})",
                    vm.sp()
                );
                assert_eq!(
                    vm.sp(),
                    shadow_stack.len(),
                    "vm.sp() diverged from shadow stack size"
                );
                for i in 0..vm.sp() {
                    assert_eq!(
                        vm.stack()[i],
                        shadow_stack[i],
                        "Stack value mismatch at slot {}",
                        i
                    );
                }
                assert_eq!(
                    vm.key(),
                    seq.initial_key,
                    "vm.key() corrupted by stack operation"
                );
                assert_eq!(vm.vip(), 0, "vm.vip() corrupted by stack operation");
                assert_eq!(
                    vm.accumulator(),
                    0,
                    "vm.accumulator() corrupted by stack operation"
                );
            }
        });
}

/// Input model for rolling key round-trip bijectivity property
#[derive(Arbitrary, Debug, Clone)]
pub struct RollingKeyInput {
    pub bytecode: Vec<u8>,
    pub enc_key: u8,
    pub token: u64,
    pub global_key: u8,
    pub bit_flip_pos: u8,
}

/// Feature 12: Bolero TinyVM Mode H Rolling Key Round-Trip (incl. `nl` feedback bit & live encoder)
#[test]
fn prop_rolling_key_roundtrip_bijectivity() {
    check!()
        .with_arbitrary::<RollingKeyInput>()
        .with_iterations(128)
        .for_each(|input| {
            if input.bytecode.is_empty() || input.bytecode.len() > 256 {
                return;
            }
            let _guard = TinyVmStateGuard::acquire();
            _guard.reset_clean();

            let integrity_val = diffuse_token(input.token);

            // 1. Encode stream using authentic Mode H formula (with `nl` bit)
            let mut encoded = vec![0u8; input.bytecode.len()];
            let mut r_key: u8 = 0;

            for (vip, &plain) in input.bytecode.iter().enumerate() {
                let raw = exec_encode_byte(plain, vip, input.enc_key, r_key, integrity_val);
                encoded[vip] = raw;
                r_key = exec_mode_h_next_key(r_key, raw, input.global_key);
            }

            // 2. Decode stream with matching Mode H parameters
            let mut decoded = vec![0u8; input.bytecode.len()];
            let mut r_key_dec: u8 = 0;

            for (vip, &raw) in encoded.iter().enumerate() {
                let plain = exec_decode_byte(raw, vip, input.enc_key, r_key_dec, integrity_val);
                decoded[vip] = plain;
                r_key_dec = exec_mode_h_next_key(r_key_dec, raw, input.global_key);
            }

            assert_eq!(
                decoded, input.bytecode,
                "Mode H rolling key round-trip failed to reconstruct original bytecode"
            );
            assert_eq!(
                r_key, r_key_dec,
                "Encoder and decoder final rolling keys diverged"
            );

            // 3. Cross-check live encode_bytecode / encode_bytecode_array against Verus Mode H model
            INTEGRITY_TOKEN.store(input.token, Ordering::SeqCst);
            GLOBAL_VIRTUAL_MACHINE_KEY.store(input.global_key, Ordering::SeqCst);
            let live_encoded = encode_bytecode(&input.bytecode, input.enc_key);
            assert_eq!(
                live_encoded, encoded,
                "Live encode_bytecode diverged from Verus Mode H model"
            );

            if input.bytecode.len() >= 8 {
                let mut arr = [0u8; 8];
                arr.copy_from_slice(&input.bytecode[..8]);
                let live_arr = encode_bytecode_array(&arr, input.enc_key);
                assert_eq!(&live_arr[..], &live_encoded[..8]);

                // Explicit snapshot *_with_keys must ignore live global atomics
                INTEGRITY_TOKEN.store(input.token ^ 0xFFFF_FFFF_FFFF_FFFF, Ordering::SeqCst);
                GLOBAL_VIRTUAL_MACHINE_KEY.store(input.global_key ^ 0x55, Ordering::SeqCst);
                let snap_vec = encode_bytecode_with_keys(
                    &input.bytecode,
                    input.enc_key,
                    input.token,
                    input.global_key,
                );
                let snap_arr = encode_bytecode_array_with_keys(
                    &arr,
                    input.enc_key,
                    input.token,
                    input.global_key,
                );
                assert_eq!(snap_vec, live_encoded);
                assert_eq!(snap_arr, live_arr);
                INTEGRITY_TOKEN.store(input.token, Ordering::SeqCst);
                GLOBAL_VIRTUAL_MACHINE_KEY.store(input.global_key, Ordering::SeqCst);
            }

            // 4. Metamorphic prefix consistency
            if input.bytecode.len() > 1 {
                let half_len = input.bytecode.len() / 2;
                let prefix_encoded = encode_bytecode(&input.bytecode[..half_len], input.enc_key);
                assert_eq!(
                    prefix_encoded,
                    &encoded[..half_len],
                    "Metamorphic prefix consistency violated"
                );
            }

            // 5. Zero 56-bit blind spot: flipping ANY bit of token alters diffuse_token(token)
            let bit = (input.bit_flip_pos % 64) as usize;
            let corrupted_token = input.token ^ (1u64 << bit);
            let corrupted_integrity_val = diffuse_token(corrupted_token);
            assert_ne!(
                corrupted_integrity_val, integrity_val,
                "64-bit token diffusion blind spot detected at bit {}",
                bit
            );

            // 6. Corrupted token strictly diverges decoded bytecode
            let mut corrupted_decoded = vec![0u8; input.bytecode.len()];
            let mut r_key_corrupt: u8 = 0;
            for (vip, &raw) in encoded.iter().enumerate() {
                corrupted_decoded[vip] = exec_decode_byte(
                    raw,
                    vip,
                    input.enc_key,
                    r_key_corrupt,
                    corrupted_integrity_val,
                );
                r_key_corrupt = exec_mode_h_next_key(r_key_corrupt, raw, input.global_key);
            }
            assert_ne!(
                corrupted_decoded, input.bytecode,
                "Corrupted token must strictly diverge decoded bytecode"
            );
        });
}

/// Helper model for Logic-to-Physical (LTP) map generation matching production tiny_vm.rs
fn create_ltp_map_model(mut seed: u32) -> [u8; 256] {
    let is_suspicious = seed == 0 || seed == 0xDEADBEEF;
    if is_suspicious {
        let tsc: u32;
        unsafe {
            std::arch::asm!("rdtsc", out("eax") tsc, options(nomem, nostack));
        }
        seed ^= tsc;
        let stack_var = 0xBADF00Du32;
        let stack_addr = &stack_var as *const u32 as usize;
        seed ^= stack_addr as u32;
    }

    struct LocalXorshift32(u32);
    impl LocalXorshift32 {
        fn new(seed: u32) -> Self {
            Self(if seed == 0 { 0xDEADBEEF } else { seed })
        }
        fn next(&mut self) -> u32 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            self.0 = x;
            x
        }
    }

    let mut rng = LocalXorshift32::new(seed);
    let mut map = [0u8; 256];
    for (i, slot) in map.iter_mut().enumerate() {
        *slot = i as u8;
    }
    for i in (1..256).rev() {
        let j = (rng.next() as usize) % (i + 1);
        map.swap(i, j);
    }
    map
}

/// Feature 13: Bolero TinyVM LTP Matrix Permutation
#[test]
fn prop_ltp_matrix_permutation_bijection() {
    check!().with_arbitrary::<u32>().for_each(|seed| {
        let map = create_ltp_map_model(*seed);

        let mut seen = [false; 256];
        for &val in &map {
            assert!(
                !seen[val as usize],
                "Duplicate entry {} in LTP map for seed {:#X}",
                val, seed
            );
            seen[val as usize] = true;
        }
        assert!(
            seen.iter().all(|&s| s),
            "LTP map does not cover all 256 elements"
        );

        let mut inv_map = [0u8; 256];
        for i in 0..256 {
            inv_map[map[i] as usize] = i as u8;
        }
        for i in 0..256 {
            assert_eq!(inv_map[map[i] as usize], i as u8);
            assert_eq!(map[inv_map[i] as usize], i as u8);
        }

        if *seed != 0 && *seed != 0xDEADBEEF {
            let map2 = create_ltp_map_model(*seed);
            assert_eq!(
                map, map2,
                "Non-suspicious seed produced non-deterministic LTP map"
            );
        }
    });
}

/// Structured bytecode instruction for opcode execution fuzzing
#[derive(Arbitrary, Debug, Clone)]
pub enum StructuredVmOp {
    LoadImm(u64),
    Add,
    Sub,
    Xor,
    And,
    Or,
    Not,
    Shl,
    Shr,
    Dup,
    Swap,
    Push(u8),
    Pop,
    CmpEq,
    CmpNe,
    CmpGt,
    CmpLt,
}

#[derive(Arbitrary, Debug, Clone)]
pub struct StructuredVmProgram {
    pub ops: Vec<StructuredVmOp>,
    pub enc_key: u8,
    pub ctx_key: u64,
}

/// Helper: Encodes plain bytecode into TinyVM Mode H rolling-key encrypted bytecode
pub fn encode_tinyvm_bytecode(plain_bytes: &[u8], encryption_key: u8) -> Vec<u8> {
    encode_bytecode(plain_bytes, encryption_key)
}

/// Feature 10: Bolero TinyVM Structured Opcode Execution (invariant to suspicion score)
#[test]
fn prop_tiny_vm_structured_opcode_execution() {
    check!()
        .with_arbitrary::<StructuredVmProgram>()
        .with_iterations(64)
        .for_each(|program| {
            if program.ops.is_empty() || program.ops.len() > 32 {
                return;
            }
            let _guard = TinyVmStateGuard::acquire();
            _guard.reset_clean();

            let k = program.enc_key;
            let mut plain_bc = Vec::new();
            plain_bc.push(VmOp::op_load_imm());
            plain_bc.extend_from_slice(&program.ctx_key.to_le_bytes());

            let mut shadow_stack: Vec<u64> = Vec::new();
            shadow_stack.push(program.ctx_key);

            for op in &program.ops {
                match op {
                    StructuredVmOp::LoadImm(val) => {
                        plain_bc.push(VmOp::op_load_imm());
                        plain_bc.extend_from_slice(&val.to_le_bytes());
                        if shadow_stack.len() < 32 {
                            shadow_stack.push(*val);
                        }
                    }
                    StructuredVmOp::Add => {
                        plain_bc.push(VmOp::op_add());
                        if shadow_stack.len() >= 2 {
                            let b = shadow_stack.pop().unwrap_or(0);
                            let a = shadow_stack.pop().unwrap_or(0);
                            shadow_stack.push(a.wrapping_add(b));
                        }
                    }
                    StructuredVmOp::Sub => {
                        plain_bc.push(VmOp::op_sub());
                        if shadow_stack.len() >= 2 {
                            let b = shadow_stack.pop().unwrap_or(0);
                            let a = shadow_stack.pop().unwrap_or(0);
                            shadow_stack.push(a.wrapping_sub(b));
                        }
                    }
                    StructuredVmOp::Xor => {
                        plain_bc.push(VmOp::op_xor());
                        if shadow_stack.len() >= 2 {
                            let b = shadow_stack.pop().unwrap_or(0);
                            let a = shadow_stack.pop().unwrap_or(0);
                            shadow_stack.push(a ^ b);
                        }
                    }
                    StructuredVmOp::And => {
                        plain_bc.push(VmOp::op_and());
                        if shadow_stack.len() >= 2 {
                            let b = shadow_stack.pop().unwrap_or(0);
                            let a = shadow_stack.pop().unwrap_or(0);
                            shadow_stack.push(a & b);
                        }
                    }
                    StructuredVmOp::Or => {
                        plain_bc.push(VmOp::op_or());
                        if shadow_stack.len() >= 2 {
                            let b = shadow_stack.pop().unwrap_or(0);
                            let a = shadow_stack.pop().unwrap_or(0);
                            shadow_stack.push(a | b);
                        }
                    }
                    StructuredVmOp::Not => {
                        plain_bc.push(VmOp::op_not());
                        if !shadow_stack.is_empty() {
                            let a = shadow_stack.pop().unwrap_or(0);
                            shadow_stack.push(!a);
                        }
                    }
                    StructuredVmOp::Shl => {
                        plain_bc.push(VmOp::op_shl());
                        if shadow_stack.len() >= 2 {
                            let shift = shadow_stack.pop().unwrap_or(0) as u32;
                            let a = shadow_stack.pop().unwrap_or(0);
                            shadow_stack.push(a.wrapping_shl(shift));
                        }
                    }
                    StructuredVmOp::Shr => {
                        plain_bc.push(VmOp::op_shr());
                        if shadow_stack.len() >= 2 {
                            let shift = shadow_stack.pop().unwrap_or(0) as u32;
                            let a = shadow_stack.pop().unwrap_or(0);
                            shadow_stack.push(a.wrapping_shr(shift));
                        }
                    }
                    StructuredVmOp::Dup => {
                        plain_bc.push(VmOp::op_dup());
                        if !shadow_stack.is_empty() {
                            let val = shadow_stack.last().copied().unwrap_or(0);
                            if shadow_stack.len() < 32 {
                                shadow_stack.push(val);
                            }
                        }
                    }
                    StructuredVmOp::Swap => {
                        plain_bc.push(VmOp::op_swap());
                        if shadow_stack.len() >= 2 {
                            let len = shadow_stack.len();
                            shadow_stack.swap(len - 1, len - 2);
                        }
                    }
                    StructuredVmOp::Push(val) => {
                        plain_bc.push(VmOp::op_push());
                        plain_bc.push(*val);
                        if shadow_stack.len() < 32 {
                            shadow_stack.push(*val as u64);
                        }
                    }
                    StructuredVmOp::Pop => {
                        plain_bc.push(VmOp::op_pop());
                        shadow_stack.pop();
                    }
                    StructuredVmOp::CmpEq => {
                        plain_bc.push(VmOp::op_cmp_eq());
                        if shadow_stack.len() >= 2 {
                            let b = shadow_stack.pop().unwrap_or(0);
                            let a = shadow_stack.pop().unwrap_or(0);
                            shadow_stack.push(if a == b { 1 } else { 0 });
                        }
                    }
                    StructuredVmOp::CmpNe => {
                        plain_bc.push(VmOp::op_cmp_ne());
                        if shadow_stack.len() >= 2 {
                            let b = shadow_stack.pop().unwrap_or(0);
                            let a = shadow_stack.pop().unwrap_or(0);
                            shadow_stack.push(if a != b { 1 } else { 0 });
                        }
                    }
                    StructuredVmOp::CmpGt => {
                        plain_bc.push(VmOp::op_cmp_gt());
                        if shadow_stack.len() >= 2 {
                            let b = shadow_stack.pop().unwrap_or(0);
                            let a = shadow_stack.pop().unwrap_or(0);
                            shadow_stack.push(if a > b { 1 } else { 0 });
                        }
                    }
                    StructuredVmOp::CmpLt => {
                        plain_bc.push(VmOp::op_cmp_lt());
                        if shadow_stack.len() >= 2 {
                            let b = shadow_stack.pop().unwrap_or(0);
                            let a = shadow_stack.pop().unwrap_or(0);
                            shadow_stack.push(if a < b { 1 } else { 0 });
                        }
                    }
                }
            }
            plain_bc.push(VmOp::op_exit());
            let expected_exit_value = shadow_stack.pop().unwrap_or(0);

            let encoded_bc = encode_bytecode(&plain_bc, k);
            let actual_exit_value = vm_execute(&encoded_bc, k, program.ctx_key);

            assert_eq!(
                actual_exit_value, expected_exit_value,
                "TinyVM execution result diverged from expected shadow stack"
            );

            if k != (k ^ 0xAA) && expected_exit_value != 0 {
                let corrupted_result = vm_execute(&encoded_bc, k ^ 0xAA, program.ctx_key);
                assert_ne!(
                    corrupted_result, expected_exit_value,
                    "Execution under perturbed encryption key must diverge"
                );
            }
        });
}

/// Feature 11: Bolero TinyVM Modular Arithmetic Group Properties in Z_{2^64}
#[test]
fn prop_tiny_vm_wrapping_arithmetic_properties() {
    check!()
        .with_arbitrary::<(u64, u64, u8, u8, u64)>()
        .with_iterations(64)
        .for_each(|(a, b, shift_val, enc_key, ctx_key)| {
            let _guard = TinyVmStateGuard::acquire();
            _guard.reset_clean();

            let k = *enc_key;

            let run2 = |op: u8, x: u64, y: u64| -> u64 {
                let mut bc = Vec::new();
                bc.push(VmOp::op_load_imm());
                bc.extend_from_slice(&x.to_le_bytes());
                bc.push(VmOp::op_load_imm());
                bc.extend_from_slice(&y.to_le_bytes());
                bc.push(op);
                bc.push(VmOp::op_exit());
                let enc = encode_bytecode(&bc, k);
                vm_execute(&enc, k, *ctx_key)
            };

            assert_eq!(run2(VmOp::op_add(), *a, 0), *a);
            assert_eq!(run2(VmOp::op_add(), *a, a.wrapping_neg()), 0);
            assert_eq!(run2(VmOp::op_add(), u64::MAX, 1), 0);
            assert_eq!(run2(VmOp::op_sub(), 0, 1), u64::MAX);

            let shift = (*shift_val % 64) as u32;
            assert_eq!(
                run2(VmOp::op_shl(), *a, shift as u64),
                a.wrapping_shl(shift)
            );

            let mut bc_xor = Vec::new();
            bc_xor.push(VmOp::op_load_imm());
            bc_xor.extend_from_slice(&a.to_le_bytes());
            bc_xor.push(VmOp::op_load_imm());
            bc_xor.extend_from_slice(&b.to_le_bytes());
            bc_xor.push(VmOp::op_xor());
            bc_xor.push(VmOp::op_load_imm());
            bc_xor.extend_from_slice(&b.to_le_bytes());
            bc_xor.push(VmOp::op_xor());
            bc_xor.push(VmOp::op_exit());
            let enc_xor = encode_bytecode(&bc_xor, k);
            assert_eq!(vm_execute(&enc_xor, k, *ctx_key), *a);
        });
}

/// F5: Control flow (`op_jump`, `op_jz`, `op_jnz`, `op_call`, `op_ret`), comparisons,
/// hardware queries (`op_rdtsc`, `op_cpuid`, `op_read_gs_offset`, `op_early_bird`, `op_apply_hardware_key`),
/// junk opcodes (`op_garbage`, `op_poly_junk`), and privileged traps (`op_in_port`, `op_out_port`).
#[test]
fn prop_tiny_vm_all_37_opcodes_control_flow_and_cmp() {
    check!()
        .with_arbitrary::<(u64, u64, u8, bool)>()
        .with_iterations(64)
        .for_each(|&(a, b, enc_key, take_branch)| {
            let _guard = TinyVmStateGuard::acquire();
            _guard.reset_clean();

            // 1. Subroutine op_call / op_ret preserving operand stack across call
            let mut bc_call = Vec::new();
            bc_call.push(VmOp::op_load_imm());
            bc_call.extend_from_slice(&a.to_le_bytes());
            bc_call.push(VmOp::op_call());
            let patch = bc_call.len();
            bc_call.push(0);
            bc_call.push(VmOp::op_load_imm());
            bc_call.extend_from_slice(&b.to_le_bytes());
            bc_call.push(VmOp::op_add());
            bc_call.push(VmOp::op_exit());
            let sub_vip = bc_call.len() as u8;
            bc_call[patch] = sub_vip;
            bc_call.push(VmOp::op_garbage());
            bc_call.push(VmOp::op_poly_junk());
            bc_call.push(VmOp::op_ret());
            let enc_call = encode_bytecode(&bc_call, enc_key);
            assert_eq!(vm_execute(&enc_call, enc_key, 0), a.wrapping_add(b));

            // 2. Conditional branch op_jz / op_jnz + op_jump
            let mut bc_branch = Vec::new();
            bc_branch.push(VmOp::op_load_imm());
            bc_branch.extend_from_slice(&(if take_branch { 1u64 } else { 0u64 }).to_le_bytes());
            bc_branch.push(VmOp::op_jnz());
            let jnz_patch = bc_branch.len();
            bc_branch.push(0);
            bc_branch.push(VmOp::op_load_imm());
            bc_branch.extend_from_slice(&111u64.to_le_bytes());
            bc_branch.push(VmOp::op_jump());
            let jmp_patch = bc_branch.len();
            bc_branch.push(0);
            let target_nz = bc_branch.len() as u8;
            bc_branch[jnz_patch] = target_nz;
            bc_branch.push(VmOp::op_load_imm());
            bc_branch.extend_from_slice(&222u64.to_le_bytes());
            let exit_vip = bc_branch.len() as u8;
            bc_branch[jmp_patch] = exit_vip;
            bc_branch.push(VmOp::op_exit());
            let enc_branch = encode_bytecode(&bc_branch, enc_key);
            assert_eq!(
                vm_execute(&enc_branch, enc_key, 0),
                if take_branch { 222 } else { 111 }
            );

            // 3. op_jz to exit when zero
            let mut bc_jz = Vec::new();
            bc_jz.push(VmOp::op_load_imm());
            bc_jz.extend_from_slice(&0u64.to_le_bytes());
            bc_jz.push(VmOp::op_jz());
            let jz_patch = bc_jz.len();
            bc_jz.push(0);
            bc_jz.push(VmOp::op_load_imm());
            bc_jz.extend_from_slice(&99u64.to_le_bytes());
            bc_jz.push(VmOp::op_exit());
            bc_jz[jz_patch] = bc_jz.len() as u8;
            bc_jz.push(VmOp::op_load_imm());
            bc_jz.extend_from_slice(&77u64.to_le_bytes());
            bc_jz.push(VmOp::op_exit());
            let enc_jz = encode_bytecode(&bc_jz, enc_key);
            assert_eq!(vm_execute(&enc_jz, enc_key, 0), 77);

            // 4. Hardware & privileged trap opcodes
            for trap_op in [VmOp::op_in_port(), VmOp::op_out_port(), VmOp::op_ret()] {
                let trap_bc = [trap_op, VmOp::op_load_imm()];
                let enc_trap = encode_bytecode(&trap_bc, enc_key);
                assert_eq!(vm_execute(&enc_trap, enc_key, 0), 0);
            }

            let mut bc_hw = Vec::new();
            bc_hw.push(VmOp::op_rdtsc());
            bc_hw.push(VmOp::op_pop());
            bc_hw.push(VmOp::op_load_imm());
            bc_hw.extend_from_slice(&0u64.to_le_bytes());
            bc_hw.push(VmOp::op_cpuid());
            bc_hw.push(VmOp::op_pop());
            bc_hw.push(VmOp::op_pop());
            bc_hw.push(VmOp::op_pop());
            bc_hw.push(VmOp::op_pop());
            bc_hw.push(VmOp::op_early_bird());
            bc_hw.push(VmOp::op_pop());
            bc_hw.push(VmOp::op_read_gs_offset());
            bc_hw.push(0x30);
            bc_hw.push(VmOp::op_pop());
            bc_hw.push(VmOp::op_apply_hardware_key());
            bc_hw.push(VmOp::op_exit());
            let enc_hw = encode_bytecode(&bc_hw, enc_key);
            assert_ne!(vm_execute(&enc_hw, enc_key, 0), 0);
        });
}

/// F5: Unaligned memory reads (`u8`/`u32`/`u64`), `op_write_mem_u8`, `op_reconstruct_str`,
/// and `dynamic_str!` across unaligned offsets 0..7 and OOB/null safety.
#[test]
fn prop_tiny_vm_unaligned_memory_read_write_and_reconstruct_str() {
    check!()
        .with_arbitrary::<([u8; 16], u8, u8, u8)>()
        .with_iterations(64)
        .for_each(|&(buf_bytes, offset_raw, enc_key, key_byte)| {
            let _guard = TinyVmStateGuard::acquire();
            _guard.reset_clean();

            #[repr(align(16))]
            struct Aligned16([u8; 16]);
            let buf = Aligned16(buf_bytes);
            let off = (offset_raw % 8) as usize;
            let addr = (buf.0.as_ptr() as usize + off) as u64;

            // 1. Unaligned read_mem_u8 / u32 / u64
            let mut bc8 = Vec::new();
            bc8.push(VmOp::op_load_imm());
            bc8.extend_from_slice(&addr.to_le_bytes());
            bc8.push(VmOp::op_read_mem_u8());
            bc8.push(VmOp::op_exit());
            assert_eq!(
                vm_execute(&encode_bytecode(&bc8, enc_key), enc_key, 0),
                buf.0[off] as u64
            );

            let mut bc32 = Vec::new();
            bc32.push(VmOp::op_load_imm());
            bc32.extend_from_slice(&addr.to_le_bytes());
            bc32.push(VmOp::op_read_mem_u32());
            bc32.push(VmOp::op_exit());
            let exp32 = exec_u32_from_le_bytes([
                buf.0[off],
                buf.0[off + 1],
                buf.0[off + 2],
                buf.0[off + 3],
            ]);
            assert_eq!(
                vm_execute(&encode_bytecode(&bc32, enc_key), enc_key, 0),
                exp32 as u64
            );

            let mut bc64 = Vec::new();
            bc64.push(VmOp::op_load_imm());
            bc64.extend_from_slice(&addr.to_le_bytes());
            bc64.push(VmOp::op_read_mem_u64());
            bc64.push(VmOp::op_exit());
            let exp64 = exec_u64_from_le_bytes([
                buf.0[off],
                buf.0[off + 1],
                buf.0[off + 2],
                buf.0[off + 3],
                buf.0[off + 4],
                buf.0[off + 5],
                buf.0[off + 6],
                buf.0[off + 7],
            ]);
            assert_eq!(
                vm_execute(&encode_bytecode(&bc64, enc_key), enc_key, 0),
                exp64
            );

            // Null address read safety
            let mut bc_null = Vec::new();
            bc_null.push(VmOp::op_load_imm());
            bc_null.extend_from_slice(&0u64.to_le_bytes());
            bc_null.push(VmOp::op_read_mem_u64());
            bc_null.push(VmOp::op_exit());
            assert_eq!(
                vm_execute(&encode_bytecode(&bc_null, enc_key), enc_key, 0),
                0
            );

            // 2. op_write_mem_u8
            let mut target_byte: u8 = 0;
            let mut bc_w = Vec::new();
            bc_w.push(VmOp::op_load_imm());
            bc_w.extend_from_slice(&((&mut target_byte as *mut u8) as u64).to_le_bytes());
            bc_w.push(VmOp::op_load_imm());
            bc_w.extend_from_slice(&(key_byte as u64).to_le_bytes());
            bc_w.push(VmOp::op_write_mem_u8());
            bc_w.push(VmOp::op_load_imm());
            bc_w.extend_from_slice(&1u64.to_le_bytes());
            bc_w.push(VmOp::op_exit());
            assert_eq!(vm_execute(&encode_bytecode(&bc_w, enc_key), enc_key, 0), 1);
            assert_eq!(target_byte, key_byte);

            // 3. op_reconstruct_str across transform types 0..=3
            //
            // Types 0..=2 are the legacy position-independent transforms and use
            // the low 8 bits of the key. Type 3 is the hardened position-dependent
            // keystream and consumes the full 128-bit key (carried as two u64
            // halves, low half pushed last), so it must be encoded with the
            // offset-aware reference model.
            for t in 0..=3u64 {
                let mut str_buf = [0u8; 8];
                let wide_key = if t == 3 {
                    0xA5A5_1234_DEAD_BEEF_F00D_5678_9ABC_1357u128
                } else {
                    key_byte as u128
                };
                for (i, slot) in str_buf.iter_mut().enumerate() {
                    *slot = exec_dynamic_str_encode_at(buf_bytes[i], wide_key, t, i);
                }
                let mut bc_str = Vec::new();
                let key_hi = ((wide_key >> 64) as u64).to_le_bytes();
                let key_lo = (wide_key as u64).to_le_bytes();
                // key_hi, key_lo, len, addr, key_hi, key_lo, transform_type
                for v in [
                    u64::from_le_bytes(key_hi),
                    u64::from_le_bytes(key_lo),
                    8u64,
                    str_buf.as_mut_ptr() as u64,
                    u64::from_le_bytes(key_hi),
                    u64::from_le_bytes(key_lo),
                    t,
                ] {
                    bc_str.push(VmOp::op_load_imm());
                    bc_str.extend_from_slice(&v.to_le_bytes());
                }
                bc_str.push(VmOp::op_reconstruct_str());
                bc_str.push(VmOp::op_load_imm());
                bc_str.extend_from_slice(&1u64.to_le_bytes());
                bc_str.push(VmOp::op_exit());
                assert_eq!(
                    vm_execute(&encode_bytecode(&bc_str, enc_key), enc_key, 0),
                    1,
                    "transform type {t} must exit cleanly"
                );
                assert_eq!(
                    str_buf,
                    buf_bytes[..8],
                    "transform type {t} must roundtrip exactly"
                );
            }

            // 4. dynamic_str! roundtrip
            let s = fuckDebug::dynamic_str!("TinyVM_F5_Clean");
            assert_eq!(&*s, b"TinyVM_F5_Clean");

            // 5. GAP-5: Multi-region VirtualQuery cross-page straddling (PAGE_READONLY -> PAGE_READWRITE,
            //    PAGE_READWRITE -> PAGE_EXECUTE_READWRITE, and PAGE_READONLY -> PAGE_NOACCESS)
            {
                use windows::Win32::System::Memory::{
                    VirtualAlloc, VirtualFree, VirtualProtect, MEM_COMMIT, MEM_RELEASE,
                    MEM_RESERVE, PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, PAGE_PROTECTION_FLAGS,
                    PAGE_READONLY, PAGE_READWRITE,
                };
                struct TwoPageGuard(*mut std::ffi::c_void);
                impl Drop for TwoPageGuard {
                    fn drop(&mut self) {
                        if !self.0.is_null() {
                            unsafe {
                                let _ = VirtualFree(self.0, 0, MEM_RELEASE);
                            }
                        }
                    }
                }
                let ptr =
                    unsafe { VirtualAlloc(None, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
                if !ptr.is_null() {
                    let _page_guard = TwoPageGuard(ptr);
                    let p1 = ptr as *mut u8;
                    let p2 = (ptr as usize + 0x1000) as *mut u8;
                    let straddle_addr = (ptr as usize + 0x1000 - 4) as u64;
                    let expected_u64 = 0x0807_0605_0403_0201u64;
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            expected_u64.to_le_bytes().as_ptr(),
                            (straddle_addr as usize) as *mut u8,
                            8,
                        );
                    }
                    let mut old = PAGE_PROTECTION_FLAGS(0);
                    unsafe {
                        let _ = VirtualProtect(ptr, 0x1000, PAGE_READONLY, &mut old);
                    }

                    // Cross-page readable straddle (PAGE_READONLY -> PAGE_READWRITE) MUST succeed
                    let mut bc_ro_rw = Vec::new();
                    bc_ro_rw.push(VmOp::op_load_imm());
                    bc_ro_rw.extend_from_slice(&straddle_addr.to_le_bytes());
                    bc_ro_rw.push(VmOp::op_read_mem_u64());
                    bc_ro_rw.push(VmOp::op_exit());
                    assert_eq!(
                        vm_execute(&encode_bytecode(&bc_ro_rw, enc_key), enc_key, 0),
                        expected_u64,
                        "Cross-protection PAGE_READONLY -> PAGE_READWRITE straddle read failed"
                    );

                    // Cross-page writable straddle starting in PAGE_READONLY MUST be rejected safely
                    let mut bc_ro_write = Vec::new();
                    // Operand layout: key_hi, key_lo, len, addr, key_hi, key_lo, transform.
                    for v in [
                        0u64,
                        key_byte as u64,
                        8u64,
                        straddle_addr,
                        0u64,
                        key_byte as u64,
                        0u64,
                    ] {
                        bc_ro_write.push(VmOp::op_load_imm());
                        bc_ro_write.extend_from_slice(&v.to_le_bytes());
                    }
                    bc_ro_write.push(VmOp::op_reconstruct_str());
                    bc_ro_write.push(VmOp::op_load_imm());
                    bc_ro_write.extend_from_slice(&1u64.to_le_bytes());
                    bc_ro_write.push(VmOp::op_exit());
                    assert_eq!(
                        vm_execute(&encode_bytecode(&bc_ro_write, enc_key), enc_key, 0),
                        1
                    );
                    assert_eq!(
                        unsafe { std::ptr::read_unaligned(straddle_addr as *const u64) },
                        expected_u64,
                        "Write straddling PAGE_READONLY -> PAGE_READWRITE should not mutate memory"
                    );

                    // Cross-region writable straddle (PAGE_READWRITE -> PAGE_EXECUTE_READWRITE) MUST succeed
                    unsafe {
                        let _ = VirtualProtect(ptr, 0x1000, PAGE_READWRITE, &mut old);
                        let _ = VirtualProtect(
                            p2 as *const _,
                            0x1000,
                            PAGE_EXECUTE_READWRITE,
                            &mut old,
                        );
                    }
                    let mut raw_enc = [0u8; 8];
                    for (i, slot) in raw_enc.iter_mut().enumerate() {
                        *slot = exec_dynamic_str_encode(buf_bytes[i], key_byte, 1);
                    }
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            raw_enc.as_ptr(),
                            (straddle_addr as usize) as *mut u8,
                            8,
                        );
                    }
                    let mut bc_rw_rwx = Vec::new();
                    // Operand layout: key_hi, key_lo, len, addr, key_hi, key_lo, transform.
                    for v in [
                        0u64,
                        key_byte as u64,
                        8u64,
                        straddle_addr,
                        0u64,
                        key_byte as u64,
                        1u64,
                    ] {
                        bc_rw_rwx.push(VmOp::op_load_imm());
                        bc_rw_rwx.extend_from_slice(&v.to_le_bytes());
                    }
                    bc_rw_rwx.push(VmOp::op_reconstruct_str());
                    bc_rw_rwx.push(VmOp::op_load_imm());
                    bc_rw_rwx.extend_from_slice(&1u64.to_le_bytes());
                    bc_rw_rwx.push(VmOp::op_exit());
                    assert_eq!(
                        vm_execute(&encode_bytecode(&bc_rw_rwx, enc_key), enc_key, 0),
                        1
                    );
                    let mut out_bytes = [0u8; 8];
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            (straddle_addr as usize) as *const u8,
                            out_bytes.as_mut_ptr(),
                            8,
                        );
                    }
                    assert_eq!(out_bytes, buf_bytes[..8]);

                    // Cross-page straddle into PAGE_NOACCESS MUST safely return 0 without fault
                    unsafe {
                        let _ = VirtualProtect(p1 as *const _, 0x1000, PAGE_READONLY, &mut old);
                        let _ = VirtualProtect(p2 as *const _, 0x1000, PAGE_NOACCESS, &mut old);
                    }
                    assert_eq!(
                        vm_execute(&encode_bytecode(&bc_ro_rw, enc_key), enc_key, 0),
                        0
                    );
                }
            }
        });
}

/// F5: Concurrent `INTEGRITY_TOKEN` / `GLOBAL_VIRTUAL_MACHINE_KEY` snapshot isolation,
/// Mode H side-effecting trap non-replay in Mode L, and truncated operand bailout.
#[test]
fn prop_tiny_vm_concurrent_snapshot_and_mode_h_side_effect_guard() {
    check!()
        .with_arbitrary::<(u64, u8)>()
        .with_iterations(24)
        .for_each(|&(val, enc_key)| {
            let _guard = TinyVmStateGuard::acquire();
            _guard.reset_clean();

            // 1. Mid-flight snapshot consistency under concurrent token/vm-key mutations
            let mut started_flag: u8 = 0;
            let flag_ptr = (&mut started_flag as *mut u8) as u64;
            let mut bc = Vec::new();
            // Signal via volatile write that vm_execute has entered and snapshotted tokens
            bc.push(VmOp::op_load_imm());
            bc.extend_from_slice(&flag_ptr.to_le_bytes());
            bc.push(VmOp::op_load_imm());
            bc.extend_from_slice(&1u64.to_le_bytes());
            bc.push(VmOp::op_write_mem_u8());
            // Execute multiple rounds plus an unconditional jump to exercise synchronize_jump_key
            for _ in 0..8 {
                bc.push(VmOp::op_load_imm());
                bc.extend_from_slice(&val.to_le_bytes());
                bc.push(VmOp::op_pop());
            }
            bc.push(VmOp::op_jump());
            let jmp_patch = bc.len();
            bc.push(0);
            bc[jmp_patch] = bc.len() as u8;
            bc.push(VmOp::op_load_imm());
            bc.extend_from_slice(&val.to_le_bytes());
            bc.push(VmOp::op_exit());
            let encoded = encode_bytecode(&bc, enc_key);

            let flag_addr = (&started_flag as *const u8) as usize;
            let stop = Arc::new(AtomicBool::new(false));
            let stop_c = Arc::clone(&stop);
            let mut _stop_guard =
                crate::bolero_harnesses::isolation::StopOnDrop::new(Arc::clone(&stop));
            let mutator = thread::spawn(move || {
                // Wait until vm_execute has entered and executed its first write
                while !stop_c.load(Ordering::Relaxed) {
                    let seen = unsafe { std::ptr::read_volatile(flag_addr as *const u8) };
                    if seen != 0 {
                        break;
                    }
                    std::hint::spin_loop();
                }
                let mut i = 1u64;
                while !stop_c.load(Ordering::Relaxed) {
                    INTEGRITY_TOKEN.store(i.wrapping_mul(0x9E37_79B9_7F4A_7C15), Ordering::Relaxed);
                    GLOBAL_VIRTUAL_MACHINE_KEY.store((i as u8) ^ 0xA5, Ordering::Relaxed);
                    i = i.wrapping_add(1);
                }
            });
            _stop_guard.track(mutator);

            let res_concurrent = vm_execute(&encoded, enc_key, 0);
            stop.store(true, Ordering::Relaxed);
            assert_eq!(
                res_concurrent, val,
                "Mid-flight token/vm-key mutation must not desynchronize snapshotted vm_execute"
            );

            // 2. Mode H side-effecting trap must NOT replay in Mode L
            _guard.reset_clean();
            let mut side_byte: u8 = 0;
            let mut bc_trap = Vec::new();
            bc_trap.push(VmOp::op_load_imm());
            bc_trap.extend_from_slice(&((&mut side_byte as *mut u8) as u64).to_le_bytes());
            bc_trap.push(VmOp::op_load_imm());
            bc_trap.extend_from_slice(&0x5Au64.to_le_bytes());
            bc_trap.push(VmOp::op_write_mem_u8());
            bc_trap.push(VmOp::op_in_port());
            bc_trap.push(VmOp::op_exit());
            let enc_trap = encode_bytecode(&bc_trap, enc_key);
            assert_eq!(vm_execute(&enc_trap, enc_key, 0), 0);
            assert_eq!(side_byte, 0x5A);

            // 3. Truncated op_load_imm must return 0 cleanly
            let bc_trunc = [VmOp::op_load_imm(), 0x11, 0x22, 0x33];
            let enc_trunc = encode_bytecode(&bc_trunc, enc_key);
            assert_eq!(vm_execute(&enc_trunc, enc_key, 0), 0);

            // 4. Snapshot encode_bytecode_with_keys + vm_execute_with_keys immune to global churn
            //    and 1-bit mismatched vm_key or integrity_token snapshots cannot yield expected_tag
            let snap_tok = 0x1122_3344_5566_7788u64 ^ val;
            let snap_vmk = enc_key.wrapping_add(0x3D);
            let expected_tag = (val & 0x0000_FFFF_FFFF_FF00) | 0x5A3C_0000_0000_0001;
            let check_const: u64 = 0xCAFE_BABE_DEAD_BEEF;

            let mut bc_snap = Vec::new();
            bc_snap.push(VmOp::op_load_imm());
            bc_snap.extend_from_slice(&check_const.to_le_bytes());
            bc_snap.push(VmOp::op_load_imm());
            bc_snap.extend_from_slice(&check_const.to_le_bytes());
            bc_snap.push(VmOp::op_cmp_eq());
            bc_snap.push(VmOp::op_jz());
            let trap_patch = bc_snap.len();
            bc_snap.push(0);
            bc_snap.push(VmOp::op_load_imm());
            bc_snap.extend_from_slice(&expected_tag.to_le_bytes());
            bc_snap.push(VmOp::op_exit());
            let trap_vip = bc_snap.len() as u8;
            bc_snap[trap_patch] = trap_vip;
            bc_snap.push(VmOp::op_in_port());

            let enc_snap = encode_bytecode_with_keys(&bc_snap, enc_key, snap_tok, snap_vmk);

            INTEGRITY_TOKEN.store(snap_tok ^ 0xCAFE_BABE_1234_5678, Ordering::SeqCst);
            GLOBAL_VIRTUAL_MACHINE_KEY.store(snap_vmk ^ 0xAA, Ordering::SeqCst);
            assert_eq!(
                vm_execute_with_keys(&enc_snap, enc_key, 0, snap_tok, snap_vmk),
                expected_tag
            );
            assert_ne!(
                vm_execute_with_keys(&enc_snap, enc_key, 0, snap_tok ^ 1, snap_vmk),
                expected_tag
            );
            assert_ne!(
                vm_execute_with_keys(&enc_snap, enc_key, 0, snap_tok, snap_vmk ^ 1),
                expected_tag
            );
        });
}

/// F5: Score > 100 arithmetic/comparison semantic stability and base-seed poisoning coherence.
#[test]
fn prop_tiny_vm_high_score_semantic_stability_and_base_seed_poison() {
    check!()
        .with_arbitrary::<(u64, u64, u64, u8)>()
        .with_iterations(48)
        .for_each(|&(a, b, reseed_tok, enc_key)| {
            let _guard = TinyVmStateGuard::acquire();
            _guard.reset_clean();

            // Drive suspicion score > 100
            crate::protector::global_state::initialize_veh_protection();
            for _ in 0..3 {
                add_suspicion(DetectionSeverity::Critical);
            }
            assert!(get_suspicion_score() > 100);

            let run2 = |op: u8| -> u64 {
                let mut bc = Vec::new();
                bc.push(VmOp::op_load_imm());
                bc.extend_from_slice(&a.to_le_bytes());
                bc.push(VmOp::op_load_imm());
                bc.extend_from_slice(&b.to_le_bytes());
                bc.push(op);
                bc.push(VmOp::op_exit());
                vm_execute(&encode_bytecode(&bc, enc_key), enc_key, 0)
            };

            assert_eq!(run2(VmOp::op_add()), a.wrapping_add(b));
            assert_eq!(run2(VmOp::op_sub()), a.wrapping_sub(b));
            assert_eq!(run2(VmOp::op_xor()), a ^ b);
            assert_eq!(run2(VmOp::op_cmp_eq()), u64::from(a == b));
            assert_eq!(run2(VmOp::op_cmp_ne()), u64::from(a != b));
            assert_eq!(run2(VmOp::op_cmp_gt()), u64::from(a > b));
            assert_eq!(run2(VmOp::op_cmp_lt()), u64::from(a < b));

            // Base-seed poisoning coherence across reseed_with_token
            let base = get_base_seed() as u64;
            POISON_SEED.store(0xCAFEBABE1337BEEF_u64 ^ base, Ordering::SeqCst);
            let _ = SeedOrchestrator::reseed_with_token(reseed_tok);
            assert!(
                !is_environment_poisoned(),
                "Clean initialized POISON_SEED anchored to BASE_SEED must remain non-poisoned across reseed_with_token"
            );

            POISON_SEED.store(0xDEADBEEF, Ordering::SeqCst);
            assert!(is_environment_poisoned());
        });
}

/// F5: Cross-check all new `tiny_vm_semantics::exec_*` Verus models against production functions.
#[test]
fn prop_tiny_vm_anti_trace_and_verus_companions() {
    check!()
        .with_arbitrary::<(u8, u8, u64, usize, usize)>()
        .for_each(|&(k, salt, trans_raw, vip, len)| {
            // 1. anti_trace_mutate_key derangement & Verus model equivalence
            let prod = anti_trace_mutate_key(k);
            let model = exec_anti_trace_mutate_key(k);
            assert_eq!(prod, model);
            assert_ne!(prod, k);
            assert_ne!(anti_trace_mutate_key(prod), k);

            // 2. dynamic_str! transform roundtrip
            let t = trans_raw % 4;
            let enc = exec_dynamic_str_encode(k, salt, t);
            assert_eq!(exec_dynamic_str_decode(enc, salt, t), k);

            // 3. Call stack LIFO & capacity bounds
            let mut cs = VmCallStackModel {
                stack: [0usize; 16],
                sp: 0,
            };
            for i in 0..16usize {
                let (next_cs, ok) = exec_call_push(cs, i.wrapping_mul(17));
                assert!(ok);
                cs = next_cs;
            }
            let (clamped, overflow_ok) = exec_call_push(cs, 999);
            assert!(!overflow_ok);
            assert_eq!(clamped.sp, 16);
            let (popped, top_vip, pop_ok) = exec_call_pop(clamped);
            assert!(pop_ok);
            assert_eq!(top_vip, 15 * 17);
            assert_eq!(popped.sp, 15);

            // 4. Short-program heartbeat coverage
            let bounded_len = len % 16;
            assert!(is_anti_trace_heartbeat_active(0, bounded_len));
            assert!(is_anti_trace_heartbeat_active(bounded_len, bounded_len));
            let _ = is_anti_trace_heartbeat_active(vip, bounded_len);
        });
}

/// F5: Anti-trace trip requires BOTH independent clocks to corroborate.
///
/// `QueryThreadCycleTime` counts cycles consumed by this thread and does not
/// advance while the thread is descheduled; the TSC is a wall-clock counter
/// that advances regardless. Ordinary OS preemption / core migration therefore
/// produces `tsc_delta >> threshold` with `cycle_delta` near zero on a perfectly
/// clean run. A single-clock excursion must never perturb the sponge (that
/// condemned clean `verify_drx_integrity` calls sporadically under load);
/// only a traced single-step, which inflates both clocks, may trip.
#[test]
fn prop_tiny_vm_anti_trace_requires_dual_clock_corroboration() {
    check!()
        .with_arbitrary::<(u64, u64)>()
        .for_each(|&(cycle_delta, tsc_delta)| {
            let both_over =
                cycle_delta > ANTI_TRACE_CYCLE_THRESHOLD && tsc_delta > ANTI_TRACE_CYCLE_THRESHOLD;
            assert_eq!(
                anti_trace_should_trip(cycle_delta, tsc_delta),
                both_over,
                "anti-trace must trip iff BOTH cycle_delta={} and tsc_delta={} exceed threshold {}",
                cycle_delta,
                tsc_delta,
                ANTI_TRACE_CYCLE_THRESHOLD
            );

            // Preemption signature: wall clock jumps, thread cycles do not.
            let t = ANTI_TRACE_CYCLE_THRESHOLD;
            assert!(!anti_trace_should_trip(0, t.saturating_mul(64)));
            assert!(!anti_trace_should_trip(t, t.saturating_mul(64)));
            assert!(!anti_trace_should_trip(t.saturating_mul(64), 0));
            assert!(!anti_trace_should_trip(t.saturating_mul(64), t));
            assert!(anti_trace_should_trip(
                t.saturating_add(1),
                t.saturating_add(1)
            ));
        });
}

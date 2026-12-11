//! Example: TinyVM Execution & Coupled Verification Integration
//!
//! Run with: `cargo run --example custom_vm_op`
//!
//! Demonstrates:
//! 1. Executing rolling-key encrypted `TinyVM` bytecode via `vm_execute_with_options`,
//!    with `enforce_anti_trace` controlled by `EnvironmentPolicy::enable_timing_checks`.
//! 2. Why `Protector::verify_secret` couples `TinyVM` digest checks directly into
//!    `VerifiedCapability` key derivation (avoiding naked `vm_out == 1` boolean checks).
//!
//! Extending `TinyVM` in `src/protector/tiny_vm.rs`:
//! - Add an opcode variant to `VmOp` using `auto_op!(...)` so opcodes remain build-polymorphic.
//! - Add a randomized dispatch state constant (`STATE_HANDLE_*`) and handler arm.
//! - Fold opcode results into the VM accumulator/stack output rather than emitting a single-bit flag.

use std::sync::atomic::Ordering;

use fuckDebug::protector::{
    get_dynamic_seed, seal_with_secret, tiny_vm, EnvironmentPolicy, Protector, SecretCommitment,
};

#[cfg(target_os = "windows")]
fn run_tiny_vm_demo(protector: &Protector) {
    let dyn_seed = get_dynamic_seed() as u64;
    let integrity_snap =
        fuckDebug::protector::pe_integrity::INTEGRITY_TOKEN.load(Ordering::Acquire);
    let vm_key_snap =
        fuckDebug::protector::global_state::GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::Acquire);
    let enc_key: u8 = (dyn_seed as u8) ^ 0x5A;

    // Build a small TinyVM program that combines two 64-bit lanes and folds in
    // the hardware-bound VM key (`op_apply_hardware_key`), avoiding bare boolean flags.
    let expected_lane: u64 = 0x1357_9BDF_2468_ACE0;
    let candidate_lane: u64 = 0x1357_9BDF_2468_ACE0;
    let sentinel: u64 = 0x9E37_79B9_7F4A_7C15 ^ dyn_seed;

    let mut plain_bc = Vec::new();
    plain_bc.push(tiny_vm::VmOp::op_load_imm());
    plain_bc.extend_from_slice(&candidate_lane.to_le_bytes());
    plain_bc.push(tiny_vm::VmOp::op_load_imm());
    plain_bc.extend_from_slice(&expected_lane.to_le_bytes());
    plain_bc.push(tiny_vm::VmOp::op_xor());
    plain_bc.push(tiny_vm::VmOp::op_apply_hardware_key());
    plain_bc.push(tiny_vm::VmOp::op_load_imm());
    plain_bc.extend_from_slice(&dyn_seed.to_le_bytes());
    plain_bc.push(tiny_vm::VmOp::op_xor());
    plain_bc.push(tiny_vm::VmOp::op_or());
    plain_bc.push(tiny_vm::VmOp::op_load_imm());
    plain_bc.extend_from_slice(&sentinel.to_le_bytes());
    plain_bc.push(tiny_vm::VmOp::op_xor());
    plain_bc.push(tiny_vm::VmOp::op_exit());

    let encoded =
        tiny_vm::encode_bytecode_with_keys(&plain_bc, enc_key, integrity_snap, vm_key_snap);

    let vm_out = tiny_vm::vm_execute_with_options(
        &encoded,
        enc_key,
        dyn_seed,
        integrity_snap,
        vm_key_snap,
        protector.policy().enable_timing_checks,
    );

    let vm_mask = vm_out ^ sentinel;
    println!(
        "[+] TinyVM execution mask (0 == clean match): 0x{:016X}",
        vm_mask
    );
}

#[cfg(not(target_os = "windows"))]
fn run_tiny_vm_demo(_protector: &Protector) {
    println!("[*] TinyVM hardware-key demo is Windows-only; running portable capability demo.");
}

fn main() {
    let seed = get_dynamic_seed();
    let protector = Protector::new_with_policy(seed, EnvironmentPolicy::default());

    run_tiny_vm_demo(&protector);

    // Full coupled verification: TinyVM evaluates the 256-bit commitment digest and
    // branchlessly folds the mask + `.text` integrity into `VerifiedCapability`.
    let mut ephemeral_secret = [0u8; 32];
    for (i, slot) in ephemeral_secret.iter_mut().enumerate() {
        *slot = (seed.wrapping_add(i as u32) as u8) ^ 0xA3;
    }
    let commitment = SecretCommitment::from_secret(
        &ephemeral_secret,
        *b"vm-op-ex-salt-01",
        *b"vm-op-ex-ctx--01",
        SecretCommitment::MIN_RECOMMENDED_ITERATIONS,
    );
    let sealed = seal_with_secret(
        &ephemeral_secret,
        &commitment,
        *b"vm-op-nonce-16by",
        b"vm-op:aad:v1",
        b"TinyVM-coupled capability payload",
    );

    match protector.verify_secret(&ephemeral_secret, &commitment) {
        Ok(cap) => {
            let msg = cap.unseal_authenticated(&sealed);
            println!(
                "[+] Coupled TinyVM capability unsealed: {:?}",
                msg.map(|b| String::from_utf8_lossy(&b).into_owned())
            );
        }
        Err(err) => println!("[!] Coupled verification failed: {:?}", err),
    }
}

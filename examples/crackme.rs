//! CrackMe Example - A Normal License Check Built With fdebug
//!
//! This example deliberately does nothing clever. It is written the way an
//! ordinary developer would use the crate, and it is meant to be read that way:
//! no custom crypto, no hand-rolled obfuscation, no embedded secret blobs.
//!
//! # What a normal integration looks like
//!
//! 1. `App::run(policy, |app| ...)` -- one call handles `guardian_entry()`,
//!    `Protector` startup, and the guardian session for the whole body.
//! 2. Store a `SecretCommitment` -- a one-way commitment to the license key,
//!    produced offline and embedded as `const` bytes. The key itself is never
//!    in the source or the binary.
//! 3. Call `app.authorize(&key, &COMMITMENT)`. You get either a
//!    `VerifiedCapability` or a typed `VerificationError` -- no booleans.
//! 4. Gate real work on the capability and `app.lease_key()`.
//!
//! Run it:
//!   `cargo run --example crackme -- FDEBUG-DEMO-LICENSE-2026`
//!   `cargo run --example crackme`            (prompts for the key)
//!
//! The demo key above is public on purpose: this is a teaching example, not a
//! real license system.

use std::io::{self, Write};

use fuckDebug::protector::prelude::*;
use fuckDebug::protector::{encode_bytecode, vm_execute, VmOp};

/// Salt for the commitment. Public by design: it only needs to be unique.
const SALT: [u8; 16] = [
    0x3A, 0x71, 0xC5, 0x0E, 0x94, 0x2F, 0x88, 0xD1, 0xB6, 0x43, 0xE7, 0x29, 0x60, 0xA5, 0x12, 0xDF,
];

/// Domain context for this application's license check.
const CONTEXT: [u8; 16] = [
    0x66, 0x64, 0x65, 0x62, 0x75, 0x67, 0x3A, 0x63, 0x72, 0x61, 0x63, 0x6B, 0x6D, 0x65, 0x3A, 0x32,
];

/// Precomputed digest of the demo key. Generated once, offline, with
/// `SecretCommitment::from_secret(...)` and pasted here. It is not invertible,
/// so shipping it leaks nothing usable.
const EXPECTED_DIGEST: [u8; 32] = [
    0xD9, 0xEA, 0x14, 0xA7, 0x3F, 0x3E, 0x2E, 0xB9, 0xAA, 0x30, 0xE8, 0xA4, 0x76, 0x25, 0xE1, 0x42,
    0x69, 0xF3, 0xB3, 0xC7, 0xC9, 0xD2, 0xFB, 0x34, 0xF8, 0xF9, 0x0C, 0x74, 0xE3, 0xA1, 0x25, 0x72,
];

const COMMITMENT: SecretCommitment = SecretCommitment::new(
    SALT,
    CONTEXT,
    EXPECTED_DIGEST,
    SecretCommitment::MIN_RECOMMENDED_ITERATIONS,
);

/// The licensed banner, sealed offline under the same secret.
///
/// This is the point of the capability model: the banner is not guarded by an
/// `if`, it is *encrypted*. Patching the branch does not produce a banner, it
/// produces bytes that fail the HMAC tag check.
const BANNER: StaticSealedPayload<'static> = StaticSealedPayload {
    nonce: &[
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0,
        0x01,
    ],
    aad: b"crackme:banner:v1",
    ciphertext: &[
        0x0C, 0x6B, 0x93, 0x2D, 0x6D, 0x0F, 0x10, 0xBF, 0x87, 0x01, 0x17, 0x94, 0x1E, 0xE0, 0xD6,
        0x36, 0x48, 0x28, 0xB8, 0xB3, 0xE6, 0x5B, 0x0F, 0xE1, 0x6C, 0xED, 0xC5, 0x50, 0x42, 0x83,
        0xAF, 0x57, 0xFF, 0x61, 0xF6, 0x54, 0xDB,
    ],
    tag: &[
        0xF0, 0x3C, 0x41, 0x66, 0x15, 0xF9, 0x32, 0x95, 0x65, 0xD0, 0x32, 0xB6, 0xCD, 0xB3, 0x96,
        0x9A, 0x1C, 0xD4, 0x36, 0x8D, 0x99, 0x7E, 0x93, 0x2C, 0xA1, 0x32, 0x77, 0xC1, 0xB9, 0x7E,
        0x47, 0xCD,
    ],
};

/// Bytecode encryption key for the TinyVM program below.
const VM_KEY: u8 = 0x5A;

fn read_key() -> String {
    if let Some(arg) = std::env::args().nth(1) {
        return arg;
    }

    print!("License key: ");
    let _ = io::stdout().flush();

    let mut input = String::new();
    if io::stdin().read_line(&mut input).is_err() {
        return String::new();
    }
    input.trim().to_string()
}

/// Emits one TinyVM instruction.
fn op(program: &mut Vec<u8>, opcode: u8) {
    program.push(opcode);
}

/// Emits `load_imm` followed by the 8 immediate bytes.
fn imm(program: &mut Vec<u8>, value: u64) {
    program.push(VmOp::op_load_imm());
    program.extend_from_slice(&value.to_le_bytes());
}

/// Runs the license arithmetic inside TinyVM.
///
/// The arithmetic never appears as a `cmp`/`jne` pair in the binary: it is a
/// bytecode program executed by the indirect-threaded VM, so patching it
/// requires understanding the VM rather than flipping one jump.
///
/// What this actually gives you, stated plainly:
///
/// - **Opaque arithmetic**: the session material is computed by the VM, so an
///   attacker who wants the value must emulate the VM, not read a constant.
/// - **Path-commitment trap**: `op_exit` only returns the value if the executed
///   path matches the commitment the program declared. A tracer that skipped,
///   reordered or speculated through the wrong branch gets `0`, which this
///   function treats as failure.
///
/// It is *not* a second license check: the license was already proved by
/// `verify_secret`. Overclaiming here would be exactly the "security theatre"
/// this crate is written to avoid.
fn vm_session_material(witness: u64, context: u64) -> Option<u64> {
    let mut program = Vec::new();

    // rotate_left(witness, 17) == (w << 17) | (w >> 47)
    imm(&mut program, witness);
    imm(&mut program, 17);
    op(&mut program, VmOp::op_shl());
    imm(&mut program, witness);
    imm(&mut program, 47);
    op(&mut program, VmOp::op_shr());
    op(&mut program, VmOp::op_or());

    // ^ context
    imm(&mut program, context);
    op(&mut program, VmOp::op_xor());

    // | 1 so a clean run can never be confused with the trap value of 0.
    imm(&mut program, 1);
    op(&mut program, VmOp::op_or());

    op(&mut program, VmOp::op_exit());

    let bytecode = encode_bytecode(&program, VM_KEY);
    let out = vm_execute(&bytecode, VM_KEY, context);

    // The expected value is computed independently in Rust: if the VM took a
    // different path, the trap makes `out` zero and this rejects.
    let expected = (witness.rotate_left(17) ^ context) | 1;
    if out == expected && out != 0 {
        Some(out)
    } else {
        None
    }
}

fn main() {
    let use_strict_env = std::env::args().any(|a| a == "--strict-env");
    let policy = if use_strict_env {
        EnvironmentPolicy::strict_opt_in()
    } else {
        EnvironmentPolicy::default()
    };

    // One call starts the guardian, initializes the Protector, and keeps the
    // witness alive for as long as `app` is borrowed.
    let exit_code = App::run(policy, |app| {
        let mut key = read_key().into_bytes();

        // A single credential check, already applying `policy`.
        let result = app.authorize(&key, &COMMITMENT);

        // Clear our copy of the input as a matter of habit.
        key.iter_mut().for_each(|b| *b = 0);

        // Gate the real work on the capability.
        match result {
            Ok(capability) => {
                // The licensed banner is sealed, not guarded: a patched branch
                // yields garbage instead of a banner.
                let banner = capability
                    .unseal_static(&BANNER)
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_else(|_| "Access granted (banner unavailable).".to_string());

                let session_key = capability.derive_subkey(b"crackme:session:v1");

                // The session material is computed in the VM, keyed by the
                // capability and the live guardian lease. `None` means the VM
                // did not take the path it declared.
                let lease = app.lease_key().unwrap_or([0u8; 32]);
                let context = u64::from_le_bytes(lease[..8].try_into().unwrap_or([0u8; 8]));
                let witness = u64::from_le_bytes(session_key[..8].try_into().unwrap_or([0u8; 8]));

                match vm_session_material(witness, context) {
                    Some(material) => {
                        println!("{banner}");
                        println!("Protection level: {:?}", app.level());
                        println!("Session key: {:02x?}", &session_key[..8]);
                        println!("Session material: {material:016x}");
                        0
                    }
                    None => {
                        println!("Access denied: VM path commitment mismatch.");
                        1
                    }
                }
            }
            Err(VerificationError::InvalidCredential) => {
                println!("Access denied: wrong license key.");
                1
            }
            Err(VerificationError::IntegrityTampered) => {
                println!("Access denied: the binary was modified.");
                1
            }
            Err(VerificationError::RuntimeStatePoisoned) => {
                println!("Access denied: runtime state looks tampered with.");
                1
            }
            Err(VerificationError::EnvironmentBlocked) => {
                println!("Access denied: environment policy rejected this machine.");
                1
            }
        }
    });

    std::process::exit(exit_code);
}

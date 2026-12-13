//! CrackMe Example - A Normal License Check Built With fdebug
//!
//! This example deliberately does nothing clever. It is written the way an
//! ordinary developer would use the crate, and it is meant to be read that way:
//! no custom crypto, no hand-rolled obfuscation, no embedded secret blobs.
//!
//! What a normal integration actually looks like:
//!
//! 1. Initialize the `Protector` once at startup with a seed.
//! 2. Store a `SecretCommitment` - a one-way commitment to the license key,
//!    produced offline and embedded as `const` bytes. The key itself is never in
//!    the source or the binary.
//! 3. On input, call `verify_secret`. You get either a `VerifiedCapability` or a
//!    typed `VerificationError` - no booleans to misread.
//! 4. Gate real work on the capability actually existing.
//!
//! Run it:
//!   `cargo run --example crackme -- FDEBUG-DEMO-LICENSE-2026`
//!   `cargo run --example crackme`            (prompts for the key)
//!
//! The demo key above is public on purpose: this is a teaching example, not a
//! real license system.

use std::io::{self, Write};

use fuckDebug::protector::{
    get_dynamic_seed, EnvironmentPolicy, Protector, SecretCommitment, VerificationError,
};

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

const ITERATIONS: u32 = 10_000;

const COMMITMENT: SecretCommitment =
    SecretCommitment::new(SALT, CONTEXT, EXPECTED_DIGEST, ITERATIONS);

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

fn main() {
    let use_strict_env = std::env::args().any(|a| a == "--strict-env");

    // 1. Initialize once, at startup.
    let seed = get_dynamic_seed();
    let policy = if use_strict_env {
        EnvironmentPolicy::strict_opt_in()
    } else {
        EnvironmentPolicy::default()
    };
    let protector = Protector::new_with_policy(seed, policy);

    // 2. Ask the user for the key.
    let mut key = read_key().into_bytes();

    // 3. Verify. The result is a capability or a typed error - never a bool.
    let result = if use_strict_env {
        protector.verify_secret_with_env_gate(&key, &COMMITMENT)
    } else {
        protector.verify_secret(&key, &COMMITMENT)
    };

    // Clear our copy of the input as a matter of habit.
    key.iter_mut().for_each(|b| *b = 0);

    // 4. Gate the real work on the capability.
    match result {
        Ok(capability) => {
            // A capability is proof that verification succeeded. Derive an
            // application subkey from it rather than reusing the raw input.
            let session = capability.derive_subkey(b"crackme:session:v1");
            println!("Access granted.");
            println!("Session key: {:02x?}", &session[..8]);
        }
        Err(VerificationError::InvalidCredential) => {
            println!("Access denied: wrong license key.");
            std::process::exit(1);
        }
        Err(VerificationError::IntegrityTampered) => {
            println!("Access denied: the binary was modified.");
            std::process::exit(1);
        }
        Err(VerificationError::RuntimeStatePoisoned) => {
            println!("Access denied: runtime state looks tampered with.");
            std::process::exit(1);
        }
        Err(VerificationError::EnvironmentBlocked) => {
            println!("Access denied: environment policy rejected this machine.");
            std::process::exit(1);
        }
    }
}

//! CrackMe Example — Non-Invertible Capability Verification & Coupled Layers
//!
//! This binary embeds ONLY precomputed `const` `SecretCommitment` and
//! `StaticSealedPayload` byte arrays provisioned offline. No secret string,
//! XOR mask/blob pair, or unsealed banner plaintext appears in source or binary.
//!
//! Build release binary:
//!   `cargo build --release --example crackme`
//!
//! Usage:
//!   `target\release\examples\crackme.exe [--strict-env] <KEY>`
//!   or run without a key argument for interactive input.

use std::io::{self, Write};

use fuckDebug::protector::{
    get_dynamic_seed, get_suspicion_score, recalculate_global_integrity, EnvironmentPolicy,
    Protector, SecretCommitment, StaticSealedPayload, VerificationError,
};

const SALT: [u8; 16] = [
    0x74, 0x91, 0xC3, 0x0E, 0x5A, 0x2F, 0x88, 0x1D, 0xB6, 0x43, 0xE7, 0x29, 0x60, 0xA5, 0x12, 0xDF,
];

const CONTEXT: [u8; 16] = [
    0x66, 0x64, 0x65, 0x62, 0x75, 0x67, 0x3A, 0x63, 0x72, 0x61, 0x63, 0x6B, 0x6D, 0x65, 0x3A, 0x31,
];

const EXPECTED_DIGEST: [u8; 32] = [
    0x86, 0x55, 0x8E, 0xF7, 0x3F, 0xA4, 0x8C, 0xA3, 0x22, 0x89, 0x15, 0x09, 0xC4, 0x7F, 0xE5, 0x03,
    0x40, 0x7F, 0x0F, 0xC9, 0xC4, 0x0C, 0x25, 0x14, 0x63, 0x88, 0x02, 0xD3, 0xEE, 0xD7, 0xC0, 0x80,
];

const ITERATIONS: u32 = 10_000;

const COMMITMENT: SecretCommitment =
    SecretCommitment::new(SALT, CONTEXT, EXPECTED_DIGEST, ITERATIONS);

const SEALED_NONCE: [u8; 16] = [
    0x31, 0x8A, 0xF2, 0x44, 0x09, 0xC7, 0x5E, 0xB3, 0x18, 0x6D, 0xA0, 0x25, 0x9F, 0x72, 0x4B, 0xE1,
];

const SEALED_AAD: [u8; 24] = [
    0x66, 0x64, 0x65, 0x62, 0x75, 0x67, 0x3A, 0x63, 0x72, 0x61, 0x63, 0x6B, 0x6D, 0x65, 0x3A, 0x62,
    0x61, 0x6E, 0x6E, 0x65, 0x72, 0x3A, 0x76, 0x31,
];

const SEALED_CIPHERTEXT: [u8; 84] = [
    0xB9, 0x3E, 0x87, 0x64, 0xB8, 0x01, 0x6E, 0x4F, 0x45, 0x15, 0xEE, 0xEC, 0xD0, 0xD9, 0x1F, 0x8F,
    0xD7, 0x3D, 0x03, 0xEC, 0x1B, 0xD4, 0xF9, 0xE4, 0xFC, 0x74, 0x09, 0x92, 0x7D, 0xEC, 0x19, 0xAD,
    0xC3, 0xDE, 0x55, 0xB3, 0xDD, 0x13, 0x1D, 0xA2, 0x93, 0x20, 0x68, 0x38, 0xB5, 0xA6, 0xD4, 0xAC,
    0xDF, 0x45, 0xB1, 0x56, 0xD6, 0x24, 0xCD, 0x59, 0xD6, 0xD8, 0xDA, 0x49, 0xD9, 0xDC, 0x89, 0x3C,
    0xE0, 0x30, 0x82, 0x9C, 0xFE, 0xDB, 0x41, 0x67, 0x63, 0xA2, 0x5A, 0x77, 0xD3, 0xBC, 0x52, 0x8F,
    0x85, 0x09, 0x16, 0x05,
];

const SEALED_TAG: [u8; 32] = [
    0x66, 0x15, 0xFE, 0x5A, 0xE2, 0xA2, 0x7E, 0x7C, 0x0E, 0xC2, 0x42, 0x39, 0x84, 0xAE, 0x39, 0x24,
    0xD6, 0xA5, 0xAC, 0x9E, 0x48, 0x4F, 0xCF, 0xF1, 0xAB, 0x78, 0xF3, 0x14, 0x1C, 0x11, 0x74, 0xC0,
];

const SEALED_BANNER: StaticSealedPayload<'static> = StaticSealedPayload {
    nonce: &SEALED_NONCE,
    aad: &SEALED_AAD,
    ciphertext: &SEALED_CIPHERTEXT,
    tag: &SEALED_TAG,
};

struct CliArgs {
    strict_env: bool,
    key: Option<String>,
    show_help: bool,
}

fn parse_args() -> CliArgs {
    let mut strict_env = false;
    let mut key: Option<String> = None;
    let mut show_help = false;

    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--strict-env" => strict_env = true,
            "--help" | "-h" => show_help = true,
            _ if key.is_none() => key = Some(arg.trim().to_string()),
            _ => {}
        }
    }

    CliArgs {
        strict_env,
        key,
        show_help,
    }
}

fn read_candidate_key(arg_key: Option<String>) -> String {
    if let Some(k) = arg_key {
        return k;
    }

    print!("Enter license key: ");
    let _ = io::stdout().flush();
    let mut input = String::new();
    let _ = io::stdin().read_line(&mut input);
    input.trim().to_string()
}

fn scrub_bytes(buf: &mut [u8]) {
    for slot in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(slot, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn main() {
    let args = parse_args();
    if args.show_help {
        println!("Usage: crackme [--strict-env] [<KEY>]");
        println!("  --strict-env  Enable opt-in VM/CI/driver/timing environment blocking.");
        return;
    }

    println!("============================================================");
    println!("  fdebug CrackMe (Non-Invertible Coupled Verification)");
    println!("============================================================");

    let seed = get_dynamic_seed();
    let protector = if args.strict_env {
        Protector::new_with_policy(seed, EnvironmentPolicy::strict_opt_in())
    } else {
        Protector::new(seed)
    };

    let mut candidate_bytes = read_candidate_key(args.key).into_bytes();

    let verify_result = if args.strict_env {
        protector.verify_secret_with_env_gate(&candidate_bytes, &COMMITMENT)
    } else {
        protector.verify_secret(&candidate_bytes, &COMMITMENT)
    };
    scrub_bytes(&mut candidate_bytes);

    recalculate_global_integrity();
    let score = get_suspicion_score();
    let env_assessment = protector.assess_environment();

    match verify_result {
        Ok(capability) => match capability.unseal_static(&SEALED_BANNER) {
            Ok(mut plaintext) => {
                println!("\n{}", String::from_utf8_lossy(&plaintext));
                scrub_bytes(&mut plaintext);
                println!(
                    "[telemetry] binding=0x{:016X} suspicion_score={} strict_env={} env_anomaly={}",
                    capability.integrity_binding(),
                    score,
                    args.strict_env,
                    env_assessment.any_anomaly()
                );
            }
            Err(err) => {
                println!(
                    "\n[ACCESS DENIED] Authenticated payload unseal failed ({:?}).",
                    err
                );
                println!(
                    "[telemetry] suspicion_score={} strict_env={} env_anomaly={}",
                    score,
                    args.strict_env,
                    env_assessment.any_anomaly()
                );
                std::process::exit(1);
            }
        },
        Err(VerificationError::EnvironmentBlocked) => {
            println!(
                "\n[ENVIRONMENT BLOCKED] Opt-in strict policy rejected execution environment (is_vm={}, is_ci={}, cloud_hv={}, vm_drivers={}, timing={}).",
                env_assessment.is_vm,
                env_assessment.is_ci,
                env_assessment.is_cloud_hypervisor,
                env_assessment.vm_drivers_detected,
                env_assessment.timing_anomaly
            );
            println!("[telemetry] suspicion_score={} strict_env=true", score);
            std::process::exit(1);
        }
        Err(VerificationError::InvalidCredential) => {
            println!("\n[ACCESS DENIED] Invalid credential.");
            println!(
                "[telemetry] suspicion_score={} strict_env={} env_anomaly={}",
                score,
                args.strict_env,
                env_assessment.any_anomaly()
            );
            std::process::exit(1);
        }
        Err(VerificationError::IntegrityTampered) => {
            println!("\n[ACCESS DENIED] Code integrity verification failed.");
            println!(
                "[telemetry] suspicion_score={} strict_env={} env_anomaly={}",
                score,
                args.strict_env,
                env_assessment.any_anomaly()
            );
            std::process::exit(1);
        }
        Err(VerificationError::RuntimeStatePoisoned) => {
            println!("\n[ACCESS DENIED] Runtime security state poisoned.");
            println!(
                "[telemetry] suspicion_score={} strict_env={} env_anomaly={}",
                score,
                args.strict_env,
                env_assessment.any_anomaly()
            );
            std::process::exit(1);
        }
    }
}

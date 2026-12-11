//! Example: Basic Protection with Opt-In Environment Policy & Capability Sealing
//!
//! Run with: `cargo run --example basic_protection`

use fuckDebug::protector::{
    assess_environment, get_dynamic_seed, seal_with_secret, EnvironmentPolicy, Protector,
    SecretCommitment,
};

fn main() {
    // 1. Initialize Protector with default EnvironmentPolicy (VM/CI blocking OFF by default)
    let seed = get_dynamic_seed();
    let protector = Protector::new(seed);
    println!("[*] Protector initialized with default opt-in-off EnvironmentPolicy.");

    // 2. Inspect read-only environment assessment (does not mutate suspicion score)
    let default_env = protector.assess_environment();
    let advisory_env = assess_environment(EnvironmentPolicy::advisory());
    println!(
        "[*] Environment telemetry: default_anomaly={}, advisory(is_ci={}, is_vm={})",
        default_env.any_anomaly(),
        advisory_env.is_ci,
        advisory_env.is_vm
    );

    // 3. Demonstrate authenticated runtime sealing for session state
    let session_payload = b"session:uid=1042:role=standard";
    let sealed_session = protector.seal_authenticated(b"session:v1", session_payload);
    match protector.unseal_authenticated(&sealed_session) {
        Ok(plain) => println!(
            "[+] Authenticated runtime payload unsealed: {}",
            String::from_utf8_lossy(&plain)
        ),
        Err(err) => println!("[!] Runtime unseal failed: {:?}", err),
    }

    // 4. Demonstrate non-invertible capability verification with an ephemeral secret.
    //    Note: In production binaries, provision `SecretCommitment` and `StaticSealedPayload`
    //    offline and embed ONLY the precomputed `const` byte arrays.
    let mut ephemeral_secret = [0u8; 32];
    let seed_bytes = seed.to_le_bytes();
    for (i, slot) in ephemeral_secret.iter_mut().enumerate() {
        *slot = seed_bytes[i % 4] ^ ((i as u8).wrapping_mul(0x5D).wrapping_add(0x17));
    }

    let commitment = SecretCommitment::from_secret(
        &ephemeral_secret,
        *b"basic-ex-salt-01",
        *b"basic-ex-ctx--01",
        SecretCommitment::MIN_RECOMMENDED_ITERATIONS,
    );
    let protected_work_blob = seal_with_secret(
        &ephemeral_secret,
        &commitment,
        *b"basic-nonce-16by",
        b"basic:work:v1",
        b"Sensitive business capability unlocked",
    );

    match protector.verify_secret(&ephemeral_secret, &commitment) {
        Ok(capability) => {
            let subkey = capability.derive_subkey(b"feature-gate");
            let unsealed = capability.unseal_authenticated(&protected_work_blob);
            println!(
                "[+] Capability verified (binding=0x{:016X}, subkey_prefix={:02X}{:02X}): {:?}",
                capability.integrity_binding(),
                subkey[0],
                subkey[1],
                unsealed.map(|b| String::from_utf8_lossy(&b).into_owned())
            );
        }
        Err(err) => {
            println!("[!] Verification failed: {:?}", err);
        }
    }

    let details = protector.get_detection_details();
    println!(
        "[*] Detection summary: score={} clean_token_ok={}",
        details.score,
        protector.is_clean_token(protector.expected_clean_token())
    );
}

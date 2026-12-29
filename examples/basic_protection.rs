//! Example: Capability-Gated Sealing Demo
//!
//! Run with: `cargo run --example basic_protection`
//!
//! Demonstrates `EnvironmentPolicy`, authenticated runtime sealing, and
//! capability verification without printing derived subkeys or a patchable
//! `Ok`/`Err` verdict label. Every observable success signal is the sealed
//! payload itself; failures fail closed with a non-zero exit code.

use fuckDebug::protector::{
    assess_environment, get_dynamic_seed, seal_with_secret, EnvironmentPolicy, Protector,
    SecretCommitment,
};

fn main() {
    // 1. Initialize Protector with default EnvironmentPolicy (VM/CI blocking OFF by default)
    let seed = get_dynamic_seed();
    let protector = Protector::new(seed);

    // 2. Read-only environment assessment (does not mutate suspicion score)
    let _default_env = protector.assess_environment();
    let _advisory_env = assess_environment(EnvironmentPolicy::advisory());

    // 3. Authenticated runtime sealing for session state. Fail closed on any
    //    unseal failure: no canned error string to relabel into a win signal.
    let session_payload = b"session:uid=1042:role=standard";
    let sealed_session = protector.seal_authenticated(b"session:v1", session_payload);
    let Ok(plain) = protector.unseal_authenticated(&sealed_session) else {
        std::process::exit(1);
    };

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

    // Gate on the authenticated payload, not on a printed Ok/Err label or subkey.
    // Both capability issuance and unsealing must succeed or the process exits
    // non-zero with no licensed output.
    let Ok(capability) = protector.verify_secret(&ephemeral_secret, &commitment) else {
        std::process::exit(1);
    };
    let Ok(licensed) = capability.unseal_authenticated(&protected_work_blob) else {
        std::process::exit(1);
    };

    println!("{}", String::from_utf8_lossy(&plain));
    println!("{}", String::from_utf8_lossy(&licensed));
}

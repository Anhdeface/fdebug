//! Anti-crack Stage 2 proof: capability-derived subkeys must be witness-bound,
//! not reconstructible from public commitment bytes alone.
//!
//! Threat model (cracker, not reverse engineer): patch out the coupled VM / PE /
//! clean-state pipeline and synthesize capability-derived subkeys offline from
//! public `SecretCommitment` fields plus the candidate secret. No understanding
//! of TinyVM is needed.
//!
//! On the v0.4.3 baseline `derive_subkey(label)` is a pure HMAC of the public
//! commitment-derived seal key, so the offline-forged subkey matches: RED.
//! After the fix subkeys are bound to non-public build/runtime witness material,
//! so the forged subkey is rejected: GREEN.

use crate::suite_isolation;
use bolero::check;
use fuckDebug::protector::verification::{derive_domain_key, hmac_sha256};
use fuckDebug::protector::{
    seal_with_secret, EnvironmentPolicy, Protector, SecretCommitment, StaticSealedPayload,
};

/// The key a cracker reconstructs from exclusively public material.
fn public_forge_seal_key(commitment: &SecretCommitment, candidate: &[u8]) -> [u8; 32] {
    let mut seal_domain = [0u8; 32];
    seal_domain[..14].copy_from_slice(b"fdebug:seal:v1");
    seal_domain[16..32].copy_from_slice(&commitment.context);
    derive_domain_key(
        &commitment.salt,
        &seal_domain,
        candidate,
        commitment.iterations,
    )
}

/// Domain separator used by `VerifiedCapability::derive_subkey`.
fn expected_public_subkey(key: &[u8; 32], context: &[u8; 16], label: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(17 + 16 + label.len());
    msg.extend_from_slice(b"fdebug:subkey:v1:");
    msg.extend_from_slice(context);
    msg.extend_from_slice(label);
    hmac_sha256(key, &msg)
}

/// Capability-derived subkeys must never be a pure function of public
/// commitment fields and the candidate secret.
#[test]
fn prop_capability_subkey_is_not_forgeable_from_public_commitment() {
    suite_isolation!();
    check!()
        .with_arbitrary::<(u32, u32)>()
        .with_iterations(4)
        .for_each(|(seed, iter_low)| {
            let protector = Protector::new_with_policy(*seed, EnvironmentPolicy::default());
            let _ = protector.report();
            let iterations = 2 + (*iter_low % 4);
            let mut salt = [0u8; 16];
            salt[..4].copy_from_slice(&seed.to_le_bytes());
            let mut ctx = [0u8; 16];
            ctx[..4].copy_from_slice(&(seed ^ 0x5A5A_5A5A).to_le_bytes());
            let secret = b"correct-horse-battery-staple-32!";
            let commitment = SecretCommitment::from_secret(secret, salt, ctx, iterations);

            let cap = protector
                .verify_secret(secret, &commitment)
                .expect("clean-state valid secret must be authorized");

            // Offline provisioned payload must still unseal (compatibility
            // invariant with sealed constants such as `crackme::BANNER`).
            let legitimate =
                seal_with_secret(secret, &commitment, *b"legit-nonce-16by", b"aad", b"OK");
            assert_eq!(
                cap.unseal_authenticated(&legitimate).as_deref(),
                Ok(b"OK".as_slice()),
                "issued capability must still unseal legitimately sealed payloads"
            );
            let static_legitimate = StaticSealedPayload {
                nonce: &legitimate.nonce,
                aad: &legitimate.aad,
                ciphertext: &legitimate.ciphertext,
                tag: &legitimate.tag,
            };
            assert_eq!(
                cap.unseal_static(&static_legitimate).as_deref(),
                Ok(b"OK".as_slice()),
                "issued capability must still unseal static sealed payloads"
            );

            // A cracker who patches out coupled verification recomputes the
            // seal key and every derived subkey from public data alone.
            let forged_key = public_forge_seal_key(&commitment, secret);
            let label = b"crackme:payload-digest:v1";
            let forged_subkey = expected_public_subkey(&forged_key, &commitment.context, label);
            assert_ne!(
                cap.derive_subkey(label),
                forged_subkey,
                "capability subkey is publicly forgeable: patching out the coupled \
                 pipeline reproduces it from (salt, context, iterations, candidate)"
            );
        });
}

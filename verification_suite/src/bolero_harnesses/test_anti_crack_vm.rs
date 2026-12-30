//! Anti-crack Stage 4 proof: VM path execution must be algebraically coupled
//! into capability-derived subkeys, not merely used as a 0/non-zero boolean gate.
//!
//! Threat model (cracker, not reverse engineer): flip the single conditional
//! jump after `verify_digest_via_vm` (or patch `vm_mask` to 0). On the v0.4.3
//! baseline `derive_subkey(label)` is `HMAC(capability_key, ...)` with no
//! dependency on the VM's executed path, so zeroing `vm_mask` reproduces every
//! derived session subkey from public commitment bytes and the candidate
//! secret: RED.
//!
//! After the fix `subkey_witness` is bound to the VM's rolling path commitment,
//! so bypassing VM execution destroys derived subkeys while preserving
//! compatibility with pre-sealed static payloads: GREEN.

use crate::suite_isolation;
use bolero::check;
use fuckDebug::protector::verification::{derive_domain_key, hmac_sha256};
use fuckDebug::protector::{EnvironmentPolicy, Protector, SecretCommitment};

/// The capability key a cracker reconstructs after short-circuiting
/// `verify_digest_via_vm` to 0 (clean state, intact PE shards, candidate digest
/// == expected digest => no key poisoning).
fn short_circuited_seal_key(commitment: &SecretCommitment, candidate: &[u8]) -> [u8; 32] {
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

/// Baseline subkey derivation: pure HMAC of `capability_key` with no VM witness.
fn short_circuited_subkey(key: &[u8; 32], context: &[u8; 16], label: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(17 + 16 + label.len());
    msg.extend_from_slice(b"fdebug:subkey:v1:");
    msg.extend_from_slice(context);
    msg.extend_from_slice(label);
    hmac_sha256(key, &msg)
}

/// Bypassing VM execution must not reproduce capability-derived subkeys.
#[test]
fn prop_vm_short_circuit_must_not_reproduce_derived_subkey() {
    suite_isolation!();
    check!()
        .with_arbitrary::<(u32, u32)>()
        .with_iterations(4)
        .for_each(|(seed, salt_tail)| {
            let protector = Protector::new_with_policy(*seed, EnvironmentPolicy::default());
            let _ = protector.report();
            let mut salt = [0u8; 16];
            salt[..4].copy_from_slice(&seed.to_le_bytes());
            salt[4..8].copy_from_slice(&salt_tail.to_le_bytes());
            let mut ctx = [0u8; 16];
            ctx[..4].copy_from_slice(&(seed ^ 0x1357_9BDF).to_le_bytes());
            let secret = b"vm-path-coupled-credential-32!";
            let commitment = SecretCommitment::from_secret(secret, salt, ctx, 8);

            let cap = protector
                .verify_secret(secret, &commitment)
                .expect("clean-state valid secret must be authorized");

            // Sanity: static sealed payloads stay decryptable for compatibility.
            let honest = fuckDebug::protector::seal_with_secret(
                secret,
                &commitment,
                *b"vm-nonce-16bytes",
                b"vm-aad",
                b"SECRET",
            );
            let static_payload = fuckDebug::protector::StaticSealedPayload {
                nonce: &honest.nonce,
                aad: &honest.aad,
                ciphertext: &honest.ciphertext,
                tag: &honest.tag,
            };
            assert_eq!(
                cap.unseal_static(&static_payload).as_deref(),
                Ok(b"SECRET".as_slice()),
                "static sealed payload compatibility must be preserved"
            );

            // A cracker who flips the VM result to 0 still has the candidate
            // secret and all public commitment fields. On the baseline, this
            // reproduces the exact derived subkey.
            let forged_key = short_circuited_seal_key(&commitment, secret);
            let label = b"vm-path-coupling:session:v1";
            let honest_subkey = cap.derive_subkey(label);
            let forged_subkey = short_circuited_subkey(&forged_key, &commitment.context, label);

            assert_ne!(
                honest_subkey, forged_subkey,
                "VM short-circuit reproduces the honest derived subkey: the VM \
                 path witness is not algebraically bound into capability state"
            );
        });
}

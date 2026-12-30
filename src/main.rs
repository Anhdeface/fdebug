use fuckDebug::guarded_value;
use fuckDebug::protector::{
    get_dynamic_seed, get_suspicion_score, seal_with_secret, EnvironmentPolicy, Protector,
    SecretCommitment, SecureVault, ShieldedExecution,
};

/// Entry point - demonstrates non-invertible capability verification,
/// authenticated payload sealing, and opt-in environment assessment.
fn main() {
    // Must be first: the guardian is a re-execution of this binary, and it
    // exits here before any application code (or a second guardian) runs.
    #[cfg(target_os = "windows")]
    fuckDebug::protector::guardian_entry();

    #[cfg(debug_assertions)]
    std::panic::set_hook(Box::new(|info| {
        if let Ok(mut file) = std::fs::File::create("crash.log") {
            use std::io::Write;
            writeln!(file, "Panic: {:?}", info).ok();
        }
    }));

    // 1. Initialize the Protector with default opt-in-off EnvironmentPolicy
    #[cfg(debug_assertions)]
    {
        println!("[DEBUG] Starting main...");
        println!("[DEBUG] Calling get_dynamic_seed()...");
    }
    let seed = get_dynamic_seed();
    #[cfg(debug_assertions)]
    println!("[DEBUG] Seed acquired: 0x{:08X}", seed);

    let policy = EnvironmentPolicy::default();
    let protector = Protector::new_with_policy(seed, policy);

    println!("[*] Mandatory Security Enforcement Active");
    println!("[*] Detection Architecture: Non-Invertible Verification + Decentralized Sharding");

    // 2. Read-only environment assessment (decoupled from secret verification)
    let env_report = protector.assess_environment();
    println!(
        "[*] Environment assessment (opt-in policy default=off): any_anomaly={}",
        env_report.any_anomaly()
    );

    // 3. Demonstrate SecretCommitment + VerifiedCapability::unseal_authenticated
    //    using an ephemeral runtime secret derived from process entropy
    let mut ephemeral_secret = [0u8; 32];
    let s_bytes = seed.to_le_bytes();
    for (i, slot) in ephemeral_secret.iter_mut().enumerate() {
        *slot = s_bytes[i % 4] ^ ((i as u8).wrapping_mul(0x3D));
    }
    let salt = *b"fdebug-main-salt";
    let context = *b"fdebug-main-ctx1";
    let commitment = SecretCommitment::from_secret(
        &ephemeral_secret,
        salt,
        context,
        SecretCommitment::MIN_RECOMMENDED_ITERATIONS,
    );
    let sealed = seal_with_secret(
        &ephemeral_secret,
        &commitment,
        *b"demo-nonce-16byt",
        b"main-demo-aad",
        b"Authenticated capability payload verified cleanly",
    );

    #[allow(deprecated)]
    match protector.verify_secret(&ephemeral_secret, &commitment) {
        Ok(capability) => match capability.unseal_authenticated(&sealed) {
            Ok(plaintext) => {
                println!(
                    "[+] Capability verified (binding=0x{:016X}): {}",
                    capability.integrity_binding(),
                    String::from_utf8_lossy(&plaintext)
                );
            }
            Err(err) => {
                println!("[!] Unseal failed: {:?}", err);
            }
        },
        Err(err) => {
            println!("[!] Verification failed: {:?}", err);
        }
    }

    // 4. Wrap sensitive runtime values in a SecureVault
    let base_price = SecureVault::new(299u32);
    let secret_key = SecureVault::new(0xABCD_1234_u32);

    println!("\n[1] Accessing Vaulted Data (Forced Mathematical Dependency):");

    base_price.unlock(&protector, |val, key| {
        let transformed_price = val ^ (key as u32 % 0xFFFF);
        println!("    Vaulted Price Result: ${}", transformed_price);
    });

    secret_key.unlock(&protector, |val, key| {
        let secure_id = (*val as u64)
            .wrapping_add(key)
            .rotate_left((key % 7) as u32);
        println!("    Secure Derived ID: {:x}", secure_id);
    });

    // 5. Using the guarded_value! macro for inline enforcement
    let (data, key) = guarded_value!(1337u64, protector);
    let final_result = data ^ key;
    println!("    Transformed Macro Result: {:x}", final_result);

    // 6. Checking the current atmospheric state (Silent Score)
    let score = get_suspicion_score();
    println!("\n[*] Process environment suspicion: {}", score);

    if score >= 100 {
        // Obfuscated so the verdict text never lands in `.rdata`; a static
        // analyst scanning the binary cannot read the failure message.
        #[cfg(target_os = "windows")]
        {
            let msg = fuckDebug::dynamic_str!(
                "[!] DATA INTEGRITY COMPROMISED - Execution poisoned by debugger"
            );
            println!("{}", String::from_utf8_lossy(&msg));
        }
        #[cfg(not(target_os = "windows"))]
        println!("[!] DATA INTEGRITY COMPROMISED - Execution poisoned by debugger");

        #[cfg(all(debug_assertions, target_os = "windows"))]
        {
            use fuckDebug::protector::global_state::TRIGGERED_CHECKPOINTS;
            use std::sync::atomic::Ordering;
            println!("[DEBUG] Triggered checkpoints:");
            for (i, slot) in TRIGGERED_CHECKPOINTS.iter().enumerate() {
                let val = slot.load(Ordering::Relaxed);
                if val > 0 {
                    println!("  Checkpoint {}: {} points", i, val);
                }
            }
        }
    } else {
        #[cfg(target_os = "windows")]
        {
            let msg = fuckDebug::dynamic_str!("[+] Operational environment safe.");
            println!("{}", String::from_utf8_lossy(&msg));
        }
        #[cfg(not(target_os = "windows"))]
        println!("[+] Operational environment safe.");
    }
}

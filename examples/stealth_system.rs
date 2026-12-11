//! Example: Unified Memory Stealth System
//!
//! Run with: `cargo run --release --example stealth_system`
//!
//! Demonstrates integrated anti-dump protection combined with M1's secure primitives:
//! - PE header erasure / stealth baseline verification
//! - Full `.text` shard integrity verification (`pe_integrity::verify_all_shards_integrity`)
//! - Authenticated sealing (`Protector::seal_authenticated` / `unseal_authenticated`)
//! - Opt-in environment policy (`EnvironmentPolicy::default()` vs `advisory()`)

use fuckDebug::protector::{
    anti_dump, assess_environment, get_dynamic_seed, get_suspicion_score, EnvironmentPolicy,
    Protector, SecureVault,
};

fn main() {
    println!("[*] Initializing Unified Memory Stealth System...");

    // 1. Initialize anti-dump subsystem (indirect syscalls, decoy honeytraps, header erasure)
    let anti_dump_active = anti_dump::init_anti_dump();
    println!("[+] Memory stealth anti-dump active: {}", anti_dump_active);

    // 2. Initialize Protector with opt-in environment blocking OFF by default
    let seed = get_dynamic_seed();
    let protector = Protector::new_with_policy(seed, EnvironmentPolicy::default());
    println!("[+] Protector runtime initialized (policy=default)");

    // 3. Read-only advisory environment probe (never poisons global state)
    let advisory = assess_environment(EnvironmentPolicy::advisory());
    println!(
        "[+] Advisory environment check: is_vm={}, is_ci={}, vm_drivers={}",
        advisory.is_vm, advisory.is_ci, advisory.vm_drivers_detected
    );

    // 4. Protect sensitive runtime payload via authenticated sealing instead of raw XOR
    let sealed_secret = protector.seal_authenticated(
        b"stealth:vault:v1",
        b"stealth-session-key=0xDEADBEEFCAFEBABE",
    );
    let vault = SecureVault::new(sealed_secret);

    vault.unlock(&protector, |sealed, token| {
        let token_clean = protector.is_clean_token(token);
        match protector.unseal_authenticated(sealed) {
            Ok(plain) => println!(
                "[+] Vault payload unsealed (token_clean={}): {}",
                token_clean,
                String::from_utf8_lossy(&plain)
            ),
            Err(err) => println!("[!] Vault unseal blocked: {:?}", err),
        }
    });

    // 5. Verify 100% of `.text` integrity shards
    #[cfg(target_os = "windows")]
    {
        match fuckDebug::protector::pe_integrity::verify_all_shards_integrity() {
            Some(digest) => println!("[+] Full .text shard integrity verified: 0x{:016X}", digest),
            None => println!("[!] .text shard integrity mismatch detected!"),
        }
    }

    // 6. Query overall suspicion score
    let score = get_suspicion_score();
    println!("[+] Current suspicion score: {}", score);
    println!("\n[*] Stealth system verified successfully.");
}

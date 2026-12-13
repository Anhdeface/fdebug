# fdebug

`fdebug` (Cargo package `fuckDebug`) is a hardening and integrity-verification framework for Rust applications on Windows x86_64.

It is built around one idea: instead of gating access on a `bool` that can be patched with a single byte, verification yields a `VerifiedCapability` - a derived key that only exists when the secret is correct, `.text` is intact, and the runtime state is clean. Without that key, sealed payloads cannot be unsealed.

Secrets never live in the binary: it carries only one-way commitments (PBKDF2-HMAC-SHA256) and authenticated ciphertext (HMAC-SHA256).

## Installation

The package is named `fuckDebug`, so alias it on import:

```toml
[dependencies]
fdebug = { package = "fuckDebug", version = "0.3.3" }
```

Requires Rust Edition 2021 and a Windows x86_64 target. The only external dependency is `windows = "0.51"`; all cryptography (SHA-256, HMAC, PBKDF2, CTR) is pure Rust.

## Usage

### Verify and unseal a payload

Provision the commitment and sealed payload ahead of time (offline), then embed only the resulting constants:

```rust
use fdebug::protector::{
    get_dynamic_seed, EnvironmentPolicy, Protector, SecretCommitment, StaticSealedPayload,
    VerificationError,
};

fn authorize(candidate: &[u8], strict_env: bool) {
    let policy = if strict_env {
        EnvironmentPolicy::strict_opt_in()
    } else {
        EnvironmentPolicy::default()
    };
    let protector = Protector::new_with_policy(get_dynamic_seed(), policy);

    match protector.verify_secret_with_env_gate(candidate, &COMMITMENT) {
        Ok(capability) => match capability.unseal_static(&SEALED_BANNER) {
            Ok(plaintext) => println!("[ACCESS GRANTED] {}", String::from_utf8_lossy(&plaintext)),
            Err(err) => println!("[ACCESS DENIED] {:?}", err),
        },
        Err(VerificationError::EnvironmentBlocked) => println!("[ENVIRONMENT BLOCKED]"),
        Err(err) => println!("[ACCESS DENIED] {:?}", err),
    }
}
```

`COMMITMENT` and `SEALED_BANNER` are constants produced by an offline provisioning step - never place a raw secret in the target binary.

### Compile-time string obfuscation

```rust
use fdebug::enc_string;

let greeting = enc_string!("hello from fdebug");
println!("{}", String::from_utf8_lossy(&greeting));
```

Literals are decoded on the stack at runtime under a 128-bit key mixed with per-build CSPRNG entropy. Set `FDEBUG_BUILD_SECRET128` (hex) when a reproducible build is needed.

### Environment assessment

`EnvironmentPolicy::default()` disables all VM/CI/timing checks, so verification never fails spuriously on a VM or CI runner. Use `EnvironmentPolicy::strict_opt_in()` only when that is genuinely what you want.

## Examples

```powershell
cargo run --example crackme -- FDBG-DEMO-CAPA-9X7M-4K2P-8Q5W-3Z6J
```

Also available: `basic_protection`, `custom_vm_op`, `guarded_logic`, `stealth_system`.

## Testing

Tests share process-wide atomics, so they must run single-threaded:

```powershell
cargo test -- --test-threads=1
cargo test --manifest-path verification_suite/Cargo.toml --lib -- --test-threads=1
cargo test --manifest-path verification_suite/Cargo.toml --tests -- --test-threads=1
```

## Documentation

| Document | Contents |
|---|---|
| [Architecture](docs/architecture.md) | Threat model, defense layers, capability model |
| [API Reference](docs/api_reference.md) | Complete API reference |
| [Integration Guide](docs/integration_guide.md) | Provisioning, integration patterns, test rules |
| [Build Guide](docs/build_guide.md) | Release profile, `DIAGNOSTIC_MODE`, build-time entropy |
| [Formal Verification](docs/formal_verification.md) | Verus proofs, Bolero harnesses, defect ledger |

## License

MIT. See [LICENSE](LICENSE).

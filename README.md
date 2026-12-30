# fdebug

`fdebug` (Cargo package `fuckDebug`) is a hardening and integrity-verification framework for Rust applications on Windows x86_64.

It is built around one idea: instead of gating access on a `bool` that can be patched with a single byte, verification yields a `VerifiedCapability` - a derived key that only exists when the secret is correct, `.text` is intact, and the runtime state is clean. Without that key, sealed payloads cannot be unsealed.

Secrets never live in the binary: it carries only one-way `SecretCommitment` digests (PBKDF2-HMAC-SHA256) and authenticated `StaticSealedPayload` / `SealedPayload` ciphertexts (HMAC-SHA256).

## Installation

The package is named `fuckDebug`, so alias it on import:

```toml
[dependencies]
fdebug = { package = "fuckDebug", version = "0.4.5" }
```

Requires Rust Edition 2021 and a Windows x86_64 target. The only external dependency is `windows = "0.51"`; all cryptography (SHA-256, HMAC, PBKDF2, CTR) is pure Rust.

## Usage

### Verify and unseal a payload

Provision the `SecretCommitment` and `StaticSealedPayload` ahead of time (offline), then embed only the resulting constants:

```rust
use fdebug::protector::prelude::*;

fn authorize(candidate: &[u8], strict_env: bool) -> Option<Vec<u8>> {
    let policy = if strict_env {
        EnvironmentPolicy::strict_opt_in()
    } else {
        EnvironmentPolicy::default()
    };

    // One call: guardian_entry, Protector startup, guardian session lifetime.
    // Fail closed: no granted/denied label is ever printed - the only success
    // signal is the authenticated payload itself.
    App::run(policy, |app| {
        let capability = app.authorize(candidate, &COMMITMENT).ok()?;
        capability.unseal_static(&SEALED_BANNER).ok()
    })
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
cargo run --example crackme -- FDEBUG-DEMO-LICENSE-2026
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

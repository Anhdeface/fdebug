# fdebug — Static-Hardened & User-Mode Anti-Analysis Engine

## Overview

`fdebug` (Cargo package `fuckDebug` v0.3.3) is a pure-Rust, Windows x86_64 user-mode security and integrity verification framework. It combines **non-invertible cryptographic secret verification and authenticated payload sealing** (`verification.rs`), **decoupled opt-in environment assessment** (`environment.rs`), and a **five-layer dynamic runtime defense engine** (hardware-anchored entropy, 100%-`.text` sharded PE integrity, Master VEH, indirect syscalls, TinyVM 2.0 indirect-threaded execution, and a 128-shard fail-poison state machine).

Rather than relying on outer anti-debug checks to hide statically embedded secrets or exposing single-byte boolean decision points, `fdebug` enforces a **non-invertible cryptographic capability model**:

1. Verification checks candidate inputs against one-way PBKDF2-HMAC-SHA256 `SecretCommitment` digests (`"fdebug:verify:v1"`).
2. A valid candidate derives a separate `"fdebug:seal:v1"` `capability_key` inside a `VerifiedCapability`—**never stored anywhere in the binary**.
3. Runtime `.text` shard integrity (`verify_all_shards_integrity()`), `TinyVM` digest execution (`verify_digest_via_vm`), and clean-state checks are **branchlessly coupled** into `capability_key` derivation so single-byte control-flow patches fail HMAC-SHA256 verification when unsealing protected payloads.

---

## Crate Identity and Cargo Import

- **Cargo Package Name**: `fuckDebug` (`0.3.3`, Rust Edition 2021)
- **Target Platform**: Windows x86_64 (`x86_64-pc-windows-msvc`, `x86_64-pc-windows-gnu`)
- **External Crate Dependencies**: `windows = "0.51"` only (all cryptographic primitives—SHA-256, HMAC-SHA256, PBKDF2-HMAC-SHA256, CTR stream cipher, constant-time comparisons—are pure Rust `std`)

### Package Aliasing (Recommended)

```toml
# Cargo.toml
[dependencies]
fdebug = { package = "fuckDebug", version = "0.3.3" }
```

```rust
use fdebug::protector::{
    assess_environment, get_dynamic_seed, EnvironmentPolicy, Protector,
    SecretCommitment, StaticSealedPayload, VerificationError,
};
```

*(You may also import directly as `fuckDebug::protector::...`; `rustc` emits a benign `non_snake_case` lint unless aliased to `fdebug`.)*

---

## Static-First Attacker Threat Model

Developers frequently assume reverse engineers start by attaching x64dbg or WinDbg. In practice, **competent analysts perform 100% static reverse engineering before ever running the binary**:

1. **PE Section & String Enumeration**: Dumping `.rdata` and `.data` strings around user-facing banners, error messages, and diagnostic symbols to locate verification call sites via cross-references (`xrefs`).
2. **Immediate Constant & Data Extraction**: Reading fixed masks, lookup tables, and 64-bit immediates directly from `.text` and `.rdata`. If an application checks `candidate ^ MASK == BLOB`, both `MASK` and `BLOB` are present in the binary, allowing instant offline recovery (`candidate = MASK ^ BLOB`).
3. **Disassembly & Decision-Boundary Analysis**: Identifying naked linear comparisons that collapse into a single boolean register (`sete`, `jz`/`jnz`) and patching 1–2 bytes to force the success branch without knowing any secret.
4. **Targeted Dynamic Follow-up**: Only after static mapping fails do analysts attach debuggers, hook APIs, or dump runtime memory.

### The 6-Point Static-Analysis Checklist

Every protected binary built with `fdebug` should pass these six checks (derived from `Phan-tich-fdebug-crackme.pdf`):

1. **No two-sided invertible comparisons**: Never place both operands of `XOR`, `+`, `-`, or linear `ROL`/`ROR` in binary code/data.
2. **No recoverable secrets in `.rdata`/`.data`**: Store only one-way cryptographic commitments (`SecretCommitment`) and authenticated ciphertexts (`StaticSealedPayload` / `SealedPayload`).
3. **Non-linear, protected verification path**: Do not isolate verification in a naked linear function while putting obfuscation only in decoy branches.
4. **No single-byte boolean bypass**: Authorization must yield a cryptographic `VerifiedCapability` needed to derive subkeys or unseal authenticated payloads—not a `bool` gate guarding plaintext logic.
5. **Targeted self-check coverage**: Hash 100% of `.text` shards (`verify_all_shards_integrity()`) and critical verification ranges (`verify_code_range_integrity()`), folding the integrity digest into capability derivation.
6. **Dynamic protections coupled to the core**: Anti-debug, `TinyVM`, and `.text` integrity state participate directly in capability-key math while remaining cleanly separated from optional VM/CI checks.

---

## Defense Priority Order (3-Tier Model)

When designing protected software, apply defenses strictly in this priority order:

### Tier 1 — Non-Invertible Secrets & Authenticated Sealing (First)
- Use `SecretCommitment` with PBKDF2-HMAC-SHA256 (`derive_domain_key`) at **`iterations >= SecretCommitment::MIN_RECOMMENDED_ITERATIONS` (`10_000`)**—or `>= 100_000` for human-memorable passphrases—and **>= 128 bits of secret entropy** (e.g., >= 22 random alphanumeric characters or 32-character CSPRNG keys).
- Enforce strict domain separation: `"fdebug:verify:v1"` computes `expected_digest` (safe to embed in `.rdata`), whereas `"fdebug:seal:v1"` derives the ephemeral `capability_key` inside `VerifiedCapability` (never stored in the binary).
- Unseal protected data or derive operational keys only through `VerifiedCapability::unseal_authenticated`, `VerifiedCapability::unseal_static`, or `VerifiedCapability::derive_subkey`. Never store plaintext secrets or two-sided XOR/linear checks.

### Tier 2 — Lifecycle, Binding & Algebraic Coupling (Second)
- Enable `.text` shard integrity binding (`commitment.integrity_bound = true`, the default in `SecretCommitment::new`) so `verify_all_shards_integrity()` verifies 100% of `.text` shards during `Protector::verify_secret`.
- Execute digest validation inside rolling-key encrypted `TinyVM` (`verify_digest_via_vm`) and fold `vm_mask | integrity_mask | clean_mask` **branchlessly** into `capability_key` derivation. Patching an `Err(...)` jump still leaves `capability_key` cryptographically corrupted, causing HMAC-SHA256 verification to reject tampered payloads.
- Replace hardcoded constants with process-specific `expected_clean_token_for_process()` derived from immutable `BASE_SEED`.

### Tier 3 — Obfuscation & Anti-Analysis (Third)
- Anti-debug probes, Master VEH, decoy functions/guard pages, anti-dump header erasure, and deterministic stream obfuscation (`encrypt_data`/`decrypt_data`) add *dynamic* reverse-engineering friction.
- **CRITICAL WARNING**: Outer anti-debug, anti-VM, and obfuscation layers **NEVER** protect statically recoverable secrets. If a secret can be computed from `.text`/`.rdata` constants, an analyst will recover it offline in minutes without ever triggering your dynamic defenses.

---

## Environment, VM, and CI Operational Trade-Offs (Opt-In Policy)

`fdebug` strictly separates **credential verification** from **environment/VM/CI/timing detection**:

- **`EnvironmentPolicy::default()` disables all VM, CI, driver, timing, and blocking checks (`false`)**. Standard VMs, cloud runners, Windows Hyper-V / VBS / WSL2 hosts, and CI pipelines (`CI`, `GITHUB_ACTIONS`, `GITLAB_CI`, `TF_BUILD`, `JENKINS_URL`, `BUILDKITE`, `CIRCLECI`, `TRAVIS`, `APPVEYOR`, `TEAMCITY_VERSION`) **never** fail credential verification by default.
- **`assess_environment(policy)`** (and `protector.assess_environment()`) is pure read-only telemetry: it never mutates `SUSPICION_SHARDS`, `POISON_SEED`, or encryption/VM keys.
- **`Protector::verify_secret(&candidate, &commitment)`** NEVER blocks on VM/CI/hypervisor indicators.
- **`Protector::verify_secret_with_env_gate(&candidate, &commitment)`** checks `policy.block_on_anomaly && assess_environment().any_anomaly()` deterministically *before* credential verification, returning `Err(VerificationError::EnvironmentBlocked)` without ever conflating it with `Err(VerificationError::InvalidCredential)`.

Enable `EnvironmentPolicy::strict_opt_in()` only for dedicated high-assurance deployments where you explicitly accept false-positive denials on cloud VMs, Hyper-V/WSL2 hosts, or CI runners.

---

## Quickstart: Secure Provisioning & Runtime Verification

### Offline Provisioning (Build / Provisioning Tool — NOT Inside Protected Binary)

Never call `SecretCommitment::from_secret` or `seal_with_secret` with a literal secret inside the protected binary itself. Instead, run an offline provisioning step to generate `const` commitment and ciphertext arrays, and embed only those constants in your protected binary:

```rust
// Offline provisioning helper (run during release/key provisioning, NOT in shipped binary):
use fdebug::protector::{seal_with_secret, SecretCommitment};

fn provision_offline() {
    let secret = b"FDBG-DEMO-CAPA-9X7M-4K2P-8Q5W-3Z6J"; // >=128-bit CSPRNG secret
    let salt = *b"crackme-salt-v04";
    let context = *b"crackme-ctx--v04";
    let nonce = *b"crackme-nonce-04";
    let aad = b"fdebug:crackme:banner:v1";
    let commitment = SecretCommitment::from_secret(
        secret,
        salt,
        context,
        SecretCommitment::MIN_RECOMMENDED_ITERATIONS,
    );
    let sealed = seal_with_secret(secret, &commitment, nonce, aad, b"Unlocked protected payload!");
    println!("expected_digest = {:02X?}", commitment.expected_digest);
    println!("ciphertext      = {:02X?}", sealed.ciphertext);
    println!("tag             = {:02X?}", sealed.tag);
}
```

### Protected Binary Runtime Verification

```rust
use fdebug::protector::{
    get_dynamic_seed, EnvironmentPolicy, Protector, SecretCommitment, StaticSealedPayload,
    VerificationError,
};

// Embedded precomputed constants ONLY (zero raw secret or XOR key in source/.rdata):
const COMMITMENT: SecretCommitment = SecretCommitment::new(
    *b"crackme-salt-v04",
    *b"crackme-ctx--v04",
    [/* 32-byte expected_digest from offline provisioning */ 0; 32],
    SecretCommitment::MIN_RECOMMENDED_ITERATIONS,
);

const SEALED_BANNER: StaticSealedPayload<'static> = StaticSealedPayload {
    nonce: b"crackme-nonce-04",
    aad: b"fdebug:crackme:banner:v1",
    ciphertext: &[/* sealed bytes from offline provisioning */],
    tag: &[/* 32-byte HMAC-SHA256 tag */ 0; 32],
};

fn authorize_user(candidate: &[u8], strict_env: bool) {
    let policy = if strict_env {
        EnvironmentPolicy::strict_opt_in()
    } else {
        EnvironmentPolicy::default()
    };
    let protector = Protector::new_with_policy(get_dynamic_seed(), policy);

    match protector.verify_secret_with_env_gate(candidate, &COMMITMENT) {
        Ok(capability) => match capability.unseal_static(&SEALED_BANNER) {
            Ok(plaintext) => println!("[ACCESS GRANTED] {}", String::from_utf8_lossy(&plaintext)),
            Err(err) => println!("[ACCESS DENIED] MAC verification failed: {:?}", err),
        },
        Err(VerificationError::EnvironmentBlocked) => {
            println!("[ENVIRONMENT BLOCKED] Opt-in policy rejected VM/CI/timing environment.");
        }
        Err(err) => println!("[ACCESS DENIED] {:?}", err),
    }
}
```

### Running the Realigned `crackme` Example

To run `examples/crackme.rs` (which embeds only precomputed `const` `SecretCommitment` and `StaticSealedPayload` bytes—never the raw key), supply the demo key documented here:

```powershell
cargo build --release --example crackme
.\target\release\examples\crackme.exe FDBG-DEMO-CAPA-9X7M-4K2P-8Q5W-3Z6J
# Optional opt-in environment blocking demo:
.\target\release\examples\crackme.exe FDBG-DEMO-CAPA-9X7M-4K2P-8Q5W-3Z6J --strict-env
```

---

## Deterministic Stream Obfuscation vs. Authenticated Sealing

- **`Protector::encrypt_data` / `Protector::decrypt_data`** and **`anti_debug::encrypt_data` / `anti_debug::decrypt_data`** use `sha256_ctr_xor` with a **deterministic nonce** derived from domain constants and runtime integrity keys. Repeated calls under identical runtime state reuse the keystream and do **not** authenticate ciphertext. Use them only for length-preserving runtime obfuscation.
- **`Protector::seal_authenticated` / `Protector::unseal_authenticated`** (per-call nonce + HMAC-SHA256 tag) and **`VerifiedCapability::unseal_authenticated` / `unseal_static`** provide IND-CPA + integrity protection bound to unpoisoned runtime state.

---

## Compile-Time String Obfuscation (`enc_string!`)

`fdebug::enc_string!("...")` (aliases: `enc_str!`, `dynamic_str!`) returns a `SecureBuffer<{len}>` holding the literal decoded on the stack at runtime. Plaintext never appears in the binary: each byte is XORed with a position-dependent keystream, so identical plaintext bytes at different offsets produce unrelated ciphertext.

- **128-bit key schedule**: the per-literal key is `hardened_string_key(BUILD_TIME_SECRET_U128, location_hash, content_fingerprint)` - a `u128` produced by `splitmix128_finalize`. `STR_KEY_REQUIRED_BITS` is `128` and `active_string_key_bits()` reports the same, so the high half of the key is genuinely consumed, not ignored.
- **Per-build CSPRNG secret**: `BUILD_TIME_SECRET_U128` comes from 128 bits of OS entropy at build time (`RtlGenRandom` on Windows, `/dev/urandom` elsewhere), written to `OUT_DIR/dynamic_seed128.rs`. It cannot be derived from the source location or the build clock. Set `FDEBUG_BUILD_SECRET128` (hex, up to 32 digits) to pin it for reproducible builds or fixed test vectors.
- **Runtime decoding goes through TinyVM**: the key is carried as two `u64` halves on the VM stack and `op_reconstruct_str` rebuilds the string, so a poisoned environment yields plausible decoy text instead of the real literal.

```rust
use fdebug::enc_string;

let greeting = enc_string!("hello from fdebug");
println!("{}", String::from_utf8_lossy(&greeting));
```

---

## Concurrency and Test Execution Constraints

All root and `verification_suite` test suites mutate shared process-wide atomics (`SUSPICION_SHARDS`, `POISON_SEED`, `GLOBAL_STATE_INITIALIZED`, `INTEGRITY_LOCK_OWNER`, `DECOY_REGIONS`, `DV_SEQ`). **Always execute tests single-threaded**:

```powershell
cargo test -- --test-threads=1
cargo test --manifest-path verification_suite/Cargo.toml --lib -- --test-threads=1
cargo test --manifest-path verification_suite/Cargo.toml --test e2e_hardening_suite -- --test-threads=1
```

---

## M1–M3 Hardening & Defect Audit Summary

The codebase has undergone end-to-end formal verification, production hardening, and static-analysis security realignment across all `src/protector/` modules using dual-mode Verus SMT proofs (`10` modules under `verification_suite/src/verus_proofs`), live Bolero property-based fuzzing (`13` modules under `verification_suite/src/bolero_harnesses`), and opaque-box `e2e_hardening_suite` checks:
- **M1 (`F1`–`F4`)**: Safe `cpuid_helper` `rbx` preservation and non-zero fallback entropy; atomic CAS `INTEGRITY_TOKEN` evolution and PE header layout validation; universal `forall` ARX non-cancellation and immutable `BASE_SEED` coherence; `IntegrityLockGuard` serialization, pre-init TLS poison retention, and non-involutory MSB-latched poisoning.
- **M2 (`F5`–`F8`)**: Unaligned-safe TinyVM memory reads, entry key snapshots, `op_call`/`op_ret` call stack, and score-decoupled semantics; overflow-free page alignment, seqlocked `DECOY_REGIONS`, unaligned-safe header obfuscation, and skew-safe KUSER liveness; full-`.text` VEH Phase 1, TEB stack bounds, and atomic DRx verification; 5-step x86-64 decoy prologue decoding.
- **M3 (`F9`–`F11` & Challenger Remediation)**: `STEALTH_BASELINE`-reconciled `verify_stealth_state()` + full 264-byte `IMAGE_NT_HEADERS64` `erase_pe_header()` parity (`M3-CHAL-01`); overflow-free `u64` soft-corruption backoff, UTF-8 scalar-safe `String` corruption, `SecureResult::into_inner()` enforcement, and `i64` `ContextualCorruption`/`Corruptible` (`M3-CHAL-03`); full `Dr7 = 0` single-step sanitization (`M3-CHAL-02`), Hull-Dobell `DetectionVector` integrity, unpadded MAD timing, `"Microsoft Hv"` clean-host exemption, and zero clippy/fmt regressions.
- **M4 Phase 2 Tier 5 Hardening (`GAP-1`–`GAP-12`)**: Lock-free `PENDING_VEH_SUSPICION` + `try_add_suspicion()` & `SYSTEM_LOAD_STATE.try_lock()`; thread-ID-owned `INTEGRITY_LOCK_OWNER`, `DECOY_WRITE_LOCK_OWNER`, and `DV_LOCK_OWNER` with odd-seqlock parity repair in `safe_exit_stub()` prior to `ExitThread(0)` (`GAP-8`, `GAP-9`, `GAP-11`); `#[unsafe(naked)]` `safe_exit_stub()` Windows x64 ABI stack realignment (`GAP-10`); downward-diffused bijective `SeedOrchestrator::hardened_recompose` (`GAP-12`); `Dr7.GD` (`0x2000`) & anomalous `Dr7` detection; multi-region `VirtualQuery` validation; prior-window timing evaluation; and `push imm32; ret` / `mov r64, imm64; call r64` detour detection.
- **Security Realignment (R1–R4)**: Removed invertible `validate_license` and compile-time `CANONICAL_CLEAN_TOKEN` cancellation; introduced `verification.rs` (`SecretCommitment`, PBKDF2-HMAC-SHA256, domain-separated `"fdebug:verify:v1"` vs `"fdebug:seal:v1"`, `VerifiedCapability`, `SealedPayload`/`StaticSealedPayload`, branchless algebraic capability-key coupling), `environment.rs` (opt-in-off `EnvironmentPolicy`, read-only `assess_environment`, expanded `is_ci_environment`), `verify_all_shards_integrity()` 100%-`.text` coverage, `sha256_ctr_xor` stream upgrades, `DIAGNOSTIC_MODE` release default `false`, `[profile.release]` panic-abort/symbol-stripping, hashed decoy probes, and static-safe `examples/crackme.rs` offline provisioning.

For full defect tables, remediation options evaluated, and verification outputs, see [Formal Verification & Defect Remediation Ledger](docs/formal_verification.md).

---

## Documentation Index

| Document | Primary Scope |
|---|---|
| [Architecture Specification](docs/architecture.md) | Threat model, 3-tier defense priority, 5-layer runtime engine, non-invertible verification & capability coupling, and opt-in environment policy. |
| [API Reference](docs/api_reference.md) | Authoritative reference for `verification`, `environment`, `Protector`, `SecretCommitment`, `VerifiedCapability`, `SealedPayload`, `SecureVault`, and macros. |
| [Integration Guide](docs/integration_guide.md) | Offline provisioning workflow, secure verification patterns, environment/CI trade-offs, examples walkthrough, and test concurrency rules. |
| [Build Guide](docs/build_guide.md) | Release profile hardening (`panic = "abort"`, `strip = "symbols"`), `DIAGNOSTIC_MODE`, `build.rs` entropy injection, and toolchain setup. |
| [Formal Verification](docs/formal_verification.md) | Verus deductive SMT theorems, Bolero property harnesses, consolidated M1–M3 & R1–R4 defect audit, and verification results. |

---

## Repository Structure

```text
fdebug/
|-- Cargo.toml                    # Crate definition (fuckDebug v0.3.3) + [profile.release] hardening
|-- build.rs                      # Build-time random seed derivation (Shard 1)
|-- src/
|   |-- lib.rs                    # Library root export (pub mod protector)
|   |-- main.rs                   # Entry point demonstrating SecretCommitment + EnvironmentPolicy
|   `-- protector/
|       |-- mod.rs                # Protector, SecureVault, CoupledLogic, expected_clean_token_for_process
|       |-- verification.rs       # SHA-256, HMAC-SHA256, PBKDF2, SecretCommitment, VerifiedCapability
|       |-- environment.rs        # Decoupled opt-in EnvironmentPolicy & read-only EnvironmentAssessment
|       |-- seed_orchestrator.rs  # Layer 2: 3-pipeline ARX & pure bijective KDF
|       |-- hardware_entropy.rs   # Layer 1: CPUID hardware fingerprinting & RDTSC
|       |-- pe_integrity.rs       # Layer 1: Sharded PE .text checksumming (verify_all_shards_integrity)
|       |-- anti_debug.rs         # Layer 1/3: Sensors, TLS callback, CTR stream cipher
|       |-- anti_dump.rs          # Layer 3: Opaque guard pages & indirect syscalls
|       |-- enhanced_veh.rs       # Layer 3: 5-phase master VEH & stack unwinding
|       |-- tiny_vm.rs            # Layer 4: Indirect-threaded virtual machine 2.0
|       |-- global_state.rs       # Layer 5: 128-shard state & release-default DIAGNOSTIC_MODE=false
|       `-- decoy_system.rs       # Layer 3: Hashed honeypot functions & canary prologues
|-- docs/                         # Canonical technical documentation suite (5 files)
|-- examples/                     # Secure integration examples (incl. realigned crackme.rs)
`-- verification_suite/           # Standalone Verus + Bolero verification harnesses & E2E tests
```

---

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

# fuckDebug Integration Guide

Practical security engineering patterns, offline secret provisioning, environment/CI trade-offs, and testing rules for integrating `fuckDebug` (version 0.4.3) into Windows x86_64 applications.

---

## 1. Crate Setup and Platform Prerequisites

```toml
# Cargo.toml
[dependencies]
fdebug = { package = "fuckDebug", version = "0.4.3" }
```

- **Target Operating System**: Windows x86_64 (`x86_64-pc-windows-msvc` or `x86_64-pc-windows-gnu`), with portable compilation parity for `verification`, `environment`, and `Protector` secret verification on non-Windows targets.
- **Rust Edition**: 2021 (Rust 1.70+ recommended).
- **Zero Extra Crypto Crates**: All SHA-256, HMAC-SHA256, PBKDF2-HMAC-SHA256, and CTR stream primitives are pure Rust `std`.

---

## 2. Threat-Model Rules Before Writing Integration Code

Before wiring `fdebug` into authorization, licensing, or sensitive workflows, apply these mandatory engineering rules:

1. **Assume 100% static reverse engineering first**: Analysts inspect `.rdata`/`.data` strings, trace `xrefs` to verification routines, extract constants/immediates from `.text`, and patch 1-byte boolean jumps (`sete`, `jz`, `jnz`) **before** ever launching a debugger.
2. **Never place invertible checks or raw secrets in the binary**:
   - Do **NOT** store `secret ^ MASK` alongside `MASK`.
   - Do **NOT** call `SecretCommitment::from_secret(b"MY_LITERAL_SECRET", ...)` or `seal_with_secret(b"MY_LITERAL_SECRET", ...)` inside the shipped binary—doing so embeds the plaintext secret in `.rdata`.
   - Do **NOT** rely on outer anti-debug, anti-VM, or `TinyVM` wrappers to hide statically recoverable secrets.
3. **Require a `VerifiedCapability` to unlock protected behavior**: Do not guard plaintext functionality with `if is_valid { ... }`. Seal sensitive banners, configuration, session keys, or lookup tables with `StaticSealedPayload` / `SealedPayload`, or derive downstream keys with `capability.derive_subkey(...)`, so bypassing a branch leaves `capability_key` corrupted and fails HMAC-SHA256 unsealing.
4. **Enforce minimum entropy and KDF work factor**:
   - Use **`iterations >= SecretCommitment::MIN_RECOMMENDED_ITERATIONS` (`10_000`)** for high-entropy machine keys, and `>= 100_000` for human-memorable passphrases.
   - Generate secrets with **>= 128 bits of CSPRNG entropy** (e.g., >= 22 random alphanumeric characters or 32-character CSPRNG keys) so offline dictionary/brute-force attacks against `.rdata` commitments are infeasible.

---

## 3. Recommended Integration Patterns

### Pattern A: Offline Provisioning + Coupled Capability Verification (Primary)

#### Step 1: Offline Provisioning Tool (Build/Key-Gen Workstation Only)

Generate the `SecretCommitment` and `StaticSealedPayload` bytes offline and emit Rust `const` arrays for the protected binary:

```rust
use fdebug::protector::{seal_with_secret, SecretCommitment};

fn provision_release_constants() {
    // Generated with a CSPRNG (>= 128-bit entropy); NEVER embedded in shipped binary
    let secret = b"FDBG-DEMO-CAPA-9X7M-4K2P-8Q5W-3Z6J";
    let salt = *b"app-salt-v1-0001";
    let context = *b"app-ctx--v1-0001";
    let nonce = *b"app-nonce-v1-001";
    let aad = b"app:entitlement:v1";

    let commitment = SecretCommitment::from_secret(
        secret,
        salt,
        context,
        SecretCommitment::MIN_RECOMMENDED_ITERATIONS,
    );
    let sealed = seal_with_secret(
        secret,
        &commitment,
        nonce,
        aad,
        b"Licensed Feature Payload / Config Bytes",
    );

    println!("EXPECTED_DIGEST = {:02X?}", commitment.expected_digest);
    println!("CIPHERTEXT      = {:02X?}", sealed.ciphertext);
    println!("TAG             = {:02X?}", sealed.tag);
}
```

#### Step 2: Protected Application Runtime

The shipped binary embeds **only** the precomputed `const` `SecretCommitment` and `StaticSealedPayload` bytes:

```rust
use fdebug::protector::prelude::*;

const APP_COMMITMENT: SecretCommitment = SecretCommitment::new(
    *b"app-salt-v1-0001",
    *b"app-ctx--v1-0001",
    [/* 32-byte expected_digest from Step 1 */ 0; 32],
    SecretCommitment::MIN_RECOMMENDED_ITERATIONS,
);

const APP_PAYLOAD: StaticSealedPayload<'static> = StaticSealedPayload {
    nonce: b"app-nonce-v1-001",
    aad: b"app:entitlement:v1",
    ciphertext: &[/* sealed ciphertext bytes from Step 1 */],
    tag: &[/* 32-byte HMAC-SHA256 tag from Step 1 */ 0; 32],
};

pub fn unlock_feature(candidate_key: &[u8], strict_env: bool) -> Result<Vec<u8>, VerificationError> {
    let policy = if strict_env {
        EnvironmentPolicy::strict_opt_in()
    } else {
        EnvironmentPolicy::default()
    };

    // One call: guardian_entry, Protector startup, guardian session lifetime.
    App::run(policy, |app| {
        let capability = app.authorize(candidate_key, &APP_COMMITMENT)?;
        capability.unseal_static(&APP_PAYLOAD)
    })
}
```

**Why this holds against static & dynamic attacks**:
- `.rdata` contains only `expected_digest` (`"fdebug:verify:v1"`) and `(nonce, aad, ciphertext, tag)` (`"fdebug:seal:v1"`). Neither `secret` nor `capability_key` exists in the binary.
- `verify_secret` hashes 100% of `.text` shards (`verify_all_shards_integrity()`), checks the digest inside encrypted `TinyVM`, and XORs `sha256(combined_mask)` branchlessly into `capability_key` when any tamper/wrong-key/poison condition occurs.
- `capability.unseal_static(&APP_PAYLOAD)` checks the HMAC-SHA256 tag in constant time before decrypting, defeating single-byte branch patches.

---

### Pattern B: Opt-In Environment, VM, and CI Handling

Use `EnvironmentPolicy` explicitly according to your deployment model:

| Policy Constructor | Probes Enabled | Blocks `app.authorize`? | Operational Trade-Off |
|---|---|---|---|
| `EnvironmentPolicy::default()` | None (`false`) | Never | Zero false positives on VMs, cloud runners, Hyper-V/VBS/WSL2, and CI (`CI`, `GITHUB_ACTIONS`, `TF_BUILD`, etc.). |
| `EnvironmentPolicy::advisory()` | VM, CI, Driver, Timing | Never | Pure read-only telemetry via `protector.assess_environment()`; never mutates `SUSPICION_SHARDS` or `POISON_SEED`. |
| `EnvironmentPolicy::strict_opt_in()` | VM, CI, Driver, Timing | Yes (`EnvironmentBlocked`) | High false-positive risk on corporate Hyper-V/VDI, cloud VMs, and CI pipelines. |

**Best practices**:
- Always handle `VerificationError::EnvironmentBlocked` separately from `VerificationError::InvalidCredential` in UI/telemetry—never tell a legitimate VM/CI user their valid key is invalid.
- Use `protector.verify_secret(...)` when you want pure cryptographic + `.text` integrity + anti-debug verification without any VM/CI blocking.

---

### Pattern C: Runtime Authenticated Sealing vs. Deterministic Stream Obfuscation

- **Use `app.protector().seal(aad, plaintext)` / `app.protector().unseal(&sealed)`** for runtime data requiring fresh per-call nonces (IND-CPA) and HMAC-SHA256 tamper detection bound to unpoisoned runtime state. (`seal_authenticated` / `unseal_authenticated` remain as long-name aliases.)
- **Use `protector.obfuscate` / `protector.deobfuscate`** only when length-preserving deterministic obfuscation (`ct.len() == pt.len()`) is required; repeated calls under identical runtime state reuse the same deterministic `sha256_ctr_xor` keystream and do not authenticate the output. The result is the `Obfuscated` newtype, not `Vec<u8>`. (`encrypt_data` / `decrypt_data` are deprecated aliases.)

---

### Pattern D: In-Memory Vaults & Coupled Business Logic (`SecureVault` & `Corruptible`)

For runtime variables already inside memory, use `SecureVault::unlock` and `Protector::run_coupled`. Legitimacy should come from authenticated decryption or the `VerifiedCapability` returned by `verify_secret`, not from comparing a token against the value it was derived from:

```rust
use fdebug::protector::{
    get_dynamic_seed, setup_anti_debug, Corruptible, CoupledLogic, SecretCommitment,
};

#[derive(Debug, Clone)]
pub struct Settlement {
    pub amount_cents: u64,
    pub authorized: bool,
}

impl Corruptible for Settlement {
    fn corrupt_if_needed(mut self, token: u64) -> Self {
        // Couple the token into the result rather than branching on it. A
        // comparison against an expected token is exactly the oracle an
        // attacker wants, and it is trivially satisfiable from public API.
        let witness = fdebug::protector::verification::hmac_sha256(
            &token.to_le_bytes(),
            b"settlement:v1",
        );
        if witness[0] == 0 {
            self.authorized = false;
            self.amount_cents /= 2;
        }
        self
    }
}

pub fn compute_settlement(
    requested: u64,
    candidate: &[u8],
    commitment: &SecretCommitment,
) -> Settlement {
    let protector = setup_anti_debug!(get_dynamic_seed());

    // Authorization comes from a capability, not from a token comparison.
    let authorized = protector.verify_secret(candidate, commitment).is_ok();

    protector.run_coupled(|token| {
        Settlement {
            amount_cents: requested,
            authorized,
        }
        .corrupt_if_needed(token)
    })
}
```

*(Note: Never use `SecureVault` or `Corruptible` as a substitute for `SecretCommitment` when verifying static user credentials.)*

---

### Pattern E: Memory Stealth & Indirect Syscalls (`anti_dump`)

`setup_anti_debug!(seed)` and `Protector::new_with_policy(...)` automatically invoke `init_protector()`, which initializes `.text` `SHARD_TABLE`, Master VEH, hashed decoy baselines, opaque `PAGE_GUARD` decoy traps, indirect `NtProtectVirtualMemory` syscalls, and surgical PE header obfuscation (`STEALTH_BASELINE`). You may also call `anti_dump::init_anti_dump()` explicitly early in startup.

---

### Pattern F: Guardian Witness (Guarded by Default)

The guardian is a second process that debugs the protected process. Because it holds the debug port, no third-party debugger can attach, and because it is created with `DebugSetProcessKillOnExit(TRUE)`, the kernel terminates the protected process if the guardian dies. The protected process also refuses to produce a usable key unless the guardian's authenticated lease is fresh.

One call is required -- `App::run` handles `guardian_entry()`, `Protector` startup, and the guardian session together:

```rust
use fdebug::protector::prelude::*;

fn main() {
    App::run(EnvironmentPolicy::default(), |app| {
        // `app.level()` reports what actually happened:
        //   Guarded     -- debug port observed, third-party attach blocked
        //   Monitored   -- guardian alive, debug port not observed
        //   Unwitnessed -- CI, safe dev environment, or platform refusal
        let key = app.lease_key();
        // Use `key` to derive downstream keys. On lease failure it is
        // `Err(garbage)`, not a previous or clean key: nothing to fall back to.
        drop(key);
    });
}
```

If you use the lower-level primitives directly, `guardian_entry()` **must** be the first statement in `main`. `App::run` does it for you.

Operational rules:

- `app.lease_key()` (or `session.working_key()`) returns `Err(garbage)` when the lease is stale, replayed, rolled back, torn, forged, or hits a cadence or guardian self-audit violation. Never substitute a cached key on error; that reintroduces exactly the bypass the lease exists to close.
- `Unwitnessed` is not a detection. Treat it as "no witness available" and keep the rest of your integrity checks active.
- The lease clock is `QueryUnbiasedInterruptTime`, so sleeping or suspending the machine does not falsely expire the lease, while a frozen guardian does.
- `working_key()` also fails on a cadence violation, not just age: a guardian paused by a debugger and resumed publishes a fresh frame, but the gap between frames exceeds `DEFAULT_MAX_GAP_100NS`. Tune with `LeaseValidator::with_max_gap` if your target machine has heavy scheduling contention.
- Guarded mode sets the PEB `BeingDebugged` flag for the real guardian. `anti_debug` suppresses only the debug-port indicator, and only while `legit_guardian` matches both the guardian PID and its creation timestamp.
- `working_key()` also fails when the guardian reports a problem with *itself*: `STATUS_GUARDIAN_DEBUGGED` (a debugger attached to the witness, or hardware breakpoints armed on it) or `STATUS_GUARDIAN_UNTRUSTED` (its own signature did not verify). These are distinct from `STATUS_DEBUG_PORT`, which describes the protected process and is deliberately not raised in Guarded mode.
- Use `spawn_guarded_with_signer(thumbprint)` when you ship signed binaries. The guardian then verifies its own Authenticode signature each lease round, so a substituted guardian degrades the lease instead of silently witnessing. Leave it unset for unsigned development builds.

---

## 4. Examples Walkthrough

All examples live under `examples/` and compile cleanly with `cargo build --examples`:

1. **`examples/crackme.rs`** (Plain Integration Reference):
   - Written the way an ordinary developer would use the crate: one `App::run(policy, |app| ...)`, an embedded `const` `SecretCommitment` (`iterations = MIN_RECOMMENDED_ITERATIONS`), and work gated on the `VerifiedCapability` returned by `app.authorize`. No custom crypto or hand-rolled obfuscation.
   - Embeds only the one-way commitment digest - the license key itself is never in the source or the binary.
   - The licensed banner is a `const StaticSealedPayload` unsealed through the capability: a patched branch yields garbage, not a banner.
   - Derives a session subkey with `capability.derive_subkey(...)`, then computes session material inside `TinyVM` (`encode_bytecode` + `vm_execute`), so the arithmetic is not a `cmp`/`jne` pair to patch. The VM's path commitment rejects a traced or skipped execution.
   - Prints `app.level()` so the reader sees what protection was *actually* achieved (`Guarded` in a release build, `Unwitnessed` in CI or a safe dev environment).
   - Matches on the typed `VerificationError` variants (`InvalidCredential`, `IntegrityTampered`, `RuntimeStatePoisoned`, `EnvironmentBlocked`) instead of a boolean.
   - Supports optional `--strict-env` flag to demonstrate `EnvironmentPolicy::strict_opt_in()`.
   - Demo key (public on purpose - this is a teaching example): `FDEBUG-DEMO-LICENSE-2026`.
   ```powershell
   cargo run --example crackme -- FDEBUG-DEMO-LICENSE-2026
   ```
2. **`examples/basic_protection.rs`**: Demonstrates `EnvironmentPolicy::default()`, `assess_environment()`, `SecretCommitment`, and runtime `detection_details`.
3. **`examples/guarded_logic.rs`**: Demonstrates `Corruptible` + `CoupledLogic` with authorization derived from authenticated decryption rather than a token comparison.
4. **`examples/stealth_system.rs`**: Demonstrates `anti_dump::init_anti_dump()`, `SecureVault`, `seal_authenticated`/`unseal_authenticated`, and `KUSER_SHARED_DATA` liveness checks.
5. **`examples/custom_vm_op.rs`**: Architectural documentation stub explaining how to extend `VmOp` inside `src/protector/tiny_vm.rs`.

---

## 5. Testing and Concurrency Requirements

Because `fdebug` maintains process-wide atomic singletons (`SUSPICION_SHARDS`, `POISON_SEED`, `GLOBAL_STATE_INITIALIZED`, `INTEGRITY_LOCK_OWNER`, `DECOY_REGIONS`, `DV_SEQ`), **all test suites must run single-threaded**:

```powershell
cargo test -- --test-threads=1
cargo test --manifest-path verification_suite/Cargo.toml --lib -- --test-threads=1
cargo test --manifest-path verification_suite/Cargo.toml --test e2e_hardening_suite -- --test-threads=1
```

---

## 6. Operational Boundaries

- **Ring 3 User Mode**: `fdebug` cannot block Ring 0 kernel debuggers, Ring -1 hypervisor EPT/VM-Exit tracing, physical DMA memory acquisition, or local Administrator/`SYSTEM` manipulation.
- **PE Header Constraints**: `erase_critical_headers()` preserves `MZ` (`0x5A4D`) and `PE\0\0` (`0x00004550`) so `.pdata` SEH unwinding and `.text` shard hashing remain valid.
- **Timing Checks**: `checkpoint_timing_anomaly()` and `check_system_liveness_via_kuser()` are opt-in via `EnvironmentPolicy::enable_timing_checks` (`false` by default) to avoid false positives on throttled CI/VM runners.

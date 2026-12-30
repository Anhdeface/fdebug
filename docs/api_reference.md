# fuckDebug API Reference

Authoritative technical reference for the public application programming interface (API) of crate `fuckDebug` (version 0.4.5).

---

## 1. Crate Identity and Cargo Import

### 1.1 Package Identity
- **Cargo Package Name**: `fuckDebug`
- **Current Version**: `0.4.5`
- **Rust Edition**: `2021`
- **Primary Target Platform**: Windows x86_64 (`target_os = "windows"`, `target_arch = "x86_64"`) with portable non-Windows compilation support for `verification`, `environment`, and `Protector` verification flows.
- **External Dependencies**: `windows = "0.51"` only (zero external cryptographic crates).

### 1.2 Cargo Manifest Import

#### Package Aliasing (Recommended)
```toml
[dependencies]
fdebug = { package = "fuckDebug", version = "0.4.5" }
```

```rust
// Recommended: the curated prelude.
use fdebug::protector::prelude::*;

// Or import individual items from the facade.
use fdebug::protector::{
    assess_environment, get_dynamic_seed, is_ci_environment, seal_with_secret, setup_anti_debug,
    EnvironmentAssessment, EnvironmentPolicy, Protector, SealedPayload, SecretCommitment,
    SecureVault, StaticSealedPayload, VerificationError, VerifiedCapability,
};```

*(Direct import via `fuckDebug = "0.4.5"` is equally supported; `rustc` emits a benign `non_snake_case` lint unless aliased.)*

---

## 2. Module Hierarchy and Visibility

The library root (`src/lib.rs`) exports `pub mod protector;`. Within `fuckDebug::protector`:

- **`protector` (root, `mod.rs`)**: `Protector`, `SecureVault`, `SecureResult`, `Obfuscated`, traits (`ShieldedExecution`, `CoupledLogic`, `Corruptible`, `ContextualCorruption`), `evaluate_stealth_header_state()`, macros (`setup_anti_debug!`, `guarded_value!`), the curated re-exports from `verification` / `environment` / `tiny_vm` / `global_state` / `anti_debug`, and `prelude` (the intended import set for applications).
  **There are no glob re-exports.** `pub use anti_debug::*; pub use tiny_vm::*;` were removed because they made every internal mutator (`erase_pe_header`, `latch_encryption_key_poison`, `reset_global_detection_vector`, ...) reachable from the crate root.
- **`verification` (`pub mod verification`)**: Non-invertible cryptographic primitives (`sha256`, `hmac_sha256`, `derive_domain_key`, `constant_time_eq`, `constant_time_eq_32`), `SecretCommitment`, `VerifiedCapability`, `SealedPayload`, `StaticSealedPayload`, `seal_with_secret`, and `VerificationError`.
- **`environment` (`pub mod environment`)**: Decoupled, opt-in environment/VM/CI/driver/timing policy (`EnvironmentPolicy`, `EnvironmentAssessment`, `assess_environment`, `is_ci_environment`).
- **`seed_orchestrator`**: Asymmetric 3-pipeline ARX shard recomposition (`hardened_recompose`), fixed-point-free bijective KDF (`pure_bijective_kdf` / `inv_pure_bijective_kdf`), non-linear 8-bit projection, and immutable `BASE_SEED` helpers.
- **`pe_integrity`** *(Windows)*: Sharded 1KB `.text` and read-only PE section (`.rdata`, `.pdata`, `.reloc`, ...) checksumming across live memory, init-time disk, and fresh on-disk views (`heartbeat_check`, `verify_code_range_integrity`, `verify_all_shards_integrity`, `get_text_va_bounds`, `is_shard_table_initialized`).
- **`global_state`** *(Windows)*: 128-shard suspicion telemetry (`SUSPICION_SHARDS`), `DIAGNOSTIC_MODE` (`cfg!(debug_assertions)`), `set_diagnostic_mode()`, lock-free `try_add_suspicion()`, and thread-owned `IntegrityLockGuard`.
- **`anti_dump`** *(Windows)*: Opaque PRNG guard-page decoys, indirect `NtProtectVirtualMemory` syscalls, surgical PE header obfuscation, and `KUSER_SHARED_DATA` liveness monitoring.
- **`anti_debug`** *(Windows)*: Hardware/PEB/timing/driver sensors, `.CRT$XLB` TLS callback, `sha256_ctr_xor`-backed `encrypt_data`/`decrypt_data`, and seqlocked `DetectionVector`. *(Note: `validate_license` and `CANONICAL_CLEAN_TOKEN` were intentionally removed as unsafe invertible primitives.)*
- **`tiny_vm`** *(Windows)*: 256-entry indirect-threaded VM (`vm_execute`, `vm_execute_with_keys`, `vm_execute_with_options`, `vm_execute_committed`), 128-bit ARX sponge cipher, `cfg(any(debug_assertions, test))`-gated `get_opcode_name`/`get_error_message` (absent in release builds, not merely `DIAGNOSTIC_MODE`-gated), dual-clock anti-trace predicate `anti_trace_should_trip`, and `SecureBuffer<N>`.
- **`decoy_system`** *(Windows)*: Compile-time FNV-1a hashed decoy probes (`const_fnv1a_bytes`, `detect_decoy_tampering_by_hash`) and x86-64 prologue tamper scanner.
- **`enhanced_veh`** *(Windows)*: 5-phase Master VEH, TEB/unwind validation, and `#[unsafe(naked)]` `safe_exit_stub()`.
- **`watchdog`** *(Windows for the process plumbing; the lease protocol is portable)*: Guardian-process witness. `App::run` is the intended application surface; `GuardianSession` / `Protector::guard()` are the underlying primitives, and `GuardianLink`, `LeaseFrame`, `LeaseValidator`, `SessionIdentity`, `derive_working_key`, and `guarded_key` are the lower-level pieces. `legit_guardian` records the one legitimate debugger so Guarded mode does not trip the `anti_debug` sensors.
- **`authenticode`** *(Windows)*: Signer verification for the running image (`inspect_current_image`, `current_image_is_trusted`, `SignaturePolicy`, `SignatureVerdict`, `Thumbprint`). This answers "built by whom", which `.text` hashing cannot: a hash proves the bytes did not change, not who produced them.
- **`build_identity`** *(all platforms)*: Build-time source digest (`SOURCE_TREE_DIGEST`, `source_tree_digest_hex`, `matches_expected_source_digest`). This answers "built from what".

---

## 3. Cryptographic Verification & Capability Sealing (`verification.rs`)

### 3.1 Cryptographic Functions

#### `pub fn sha256(data: &[u8]) -> [u8; 32]`
FIPS 180-4 SHA-256 digest over an arbitrary byte slice.

#### `pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32]`
RFC 2104 HMAC-SHA256 message authentication code with volatile scrubbing of intermediate key blocks and pads.

#### `pub fn derive_domain_key(salt: &[u8], domain: &[u8], secret: &[u8], iterations: u32) -> [u8; 32]`
RFC 2898 PBKDF2-HMAC-SHA256 with explicit domain separation (`iterations.max(1)` rounds):
- `U_1 = HMAC(secret, salt || domain || 1u32.to_be_bytes())`
- `U_j = HMAC(secret, U_{j-1})`, XOR-accumulated into `T = U_1 ^ ... ^ U_c`.
- **Entropy & Iteration Guidance**: Use `iterations >= SecretCommitment::MIN_RECOMMENDED_ITERATIONS` (`10_000`, or `>= 100_000` for human-memorable passphrases) and `>= 128`-bit random secrets (e.g., `>= 22` random alphanumeric characters or 32-character CSPRNG keys).

#### `pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool`
Branchless full-slice `black_box` XOR-OR equality (returns `false` immediately if `a.len() != b.len()`).

#### `pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool`
Constant-time 32-byte digest equality without short-circuit branching.

### 3.2 `SecretCommitment`

Non-invertible cryptographic commitment to an authorization secret. Verification digests use domain `"fdebug:verify:v1" || context`.

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretCommitment {
    pub salt: [u8; 16],
    pub context: [u8; 16],
    pub expected_digest: [u8; 32],
    pub iterations: u32,
    pub integrity_bound: bool,
}
```

- `pub const MIN_RECOMMENDED_ITERATIONS: u32 = 10_000;`
- `pub const fn new(salt: [u8; 16], context: [u8; 16], expected_digest: [u8; 32], iterations: u32) -> Self` â€” Constructs a commitment from precomputed public bytes with `integrity_bound: true`.
- `pub const fn with_integrity_bound(mut self, bound: bool) -> Self` â€” Retained for source compatibility, but integrity binding is mandatory: passing `false` fails verification with `VerificationError::IntegrityTampered` across all platforms rather than downgrading to an unverified path.
- `pub fn from_secret(secret: &[u8], salt: [u8; 16], context: [u8; 16], iterations: u32) -> Self` â€” **Offline/test provisioning helper only**. Never call `from_secret` with a literal secret in protected release binaries; embed precomputed `const` `SecretCommitment::new(...)` bytes instead.
- `pub fn compute_candidate_digest(&self, candidate: &[u8]) -> [u8; 32]` â€” Computes the `"fdebug:verify:v1"` PBKDF2-HMAC-SHA256 digest for `candidate`.

### 3.3 `SealedPayload`, `StaticSealedPayload`, and `seal_with_secret`

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedPayload {
    pub nonce: [u8; 16],
    pub aad: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 32],
}

#[derive(Debug, Clone, Copy)]
pub struct StaticSealedPayload<'a> {
    pub nonce: &'a [u8; 16],
    pub aad: &'a [u8],
    pub ciphertext: &'a [u8],
    pub tag: &'a [u8; 32],
}
```

- `pub fn seal_with_secret(secret: &[u8], commitment: &SecretCommitment, nonce: [u8; 16], aad: &[u8], plaintext: &[u8]) -> SealedPayload` â€” Offline/test provisioning helper that derives `seal_key` under `"fdebug:seal:v1\0\0" || context`, encrypts via `sha256_ctr_xor`, and authenticates `(nonce || aad.len().to_le_bytes() || aad || ciphertext)` with `hmac_sha256`.

### 3.4 `VerifiedCapability` & `VerificationError`

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationError {
    InvalidCredential,
    IntegrityTampered,
    RuntimeStatePoisoned,
    EnvironmentBlocked,
}
```

`VerifiedCapability` is a linear, non-`Copy`, non-`Clone`, non-`Default` token whose internal `capability_key: [u8; 32]` is zeroized on `Drop` via `write_volatile`, `compiler_fence(SeqCst)`, and an x86_64 memory barrier:
- `pub fn derive_subkey(&self, label: &[u8]) -> [u8; 32]` â€” Derives `HMAC-SHA256(capability_key, "fdebug:subkey:v1:" || context || subkey_witness || label)`, where `subkey_witness` is a non-public 32-byte pad bound at issuance to the executed TinyVM path commitment, integrity/clean/vm masks, build identity, and the 128-bit CSPRNG build secret (zeroized on `Drop`). A patched/short-circuited VM pipeline therefore cannot reproduce derived subkeys offline from public commitment fields; `unseal_static`/`unseal_authenticated` under `capability_key` are unchanged, so pre-sealed payloads keep working.
- `pub fn unseal_authenticated(&self, sealed: &SealedPayload) -> Result<Vec<u8>, VerificationError>` â€” Constant-time HMAC-SHA256 tag check + CTR decryption.
- `pub fn unseal_static(&self, sealed: &StaticSealedPayload<'_>) -> Result<Vec<u8>, VerificationError>` â€” Constant-time HMAC-SHA256 tag check + CTR decryption over `const`-embedded `StaticSealedPayload`.
- `pub fn context_tag(&self) -> [u8; 16]` â€” Returns the 16-byte commitment context.
- `pub fn integrity_binding(&self) -> u64` â€” Returns the folded 64-bit `.text` shard digest (when `integrity_bound == true` on Windows) or deterministic software domain binding.

---

## 4. Decoupled Opt-In Environment Assessment (`environment.rs`)

### 4.1 `EnvironmentPolicy`

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EnvironmentPolicy {
    pub enable_vm_detection: bool,
    pub enable_ci_detection: bool,
    pub enable_driver_blacklist: bool,
    pub enable_timing_checks: bool,
    pub block_on_anomaly: bool,
}
```

- `EnvironmentPolicy::default()`: All 5 flags `false`. Standard VMs, Hyper-V/WSL2 hosts, cloud instances, and CI runners pass cleanly.
- `EnvironmentPolicy::advisory()`: Enables all 4 detection categories (`true`) with `block_on_anomaly: false`.
- `EnvironmentPolicy::strict_opt_in()`: Enables all 4 detection categories and sets `block_on_anomaly: true`.

### 4.2 `EnvironmentAssessment`, `assess_environment`, and `is_ci_environment`

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EnvironmentAssessment {
    pub is_vm: bool,
    pub is_cloud_hypervisor: bool,
    pub is_ci: bool,
    pub vm_drivers_detected: bool,
    pub timing_anomaly: bool,
    pub hypervisor_vendor_detected: bool,
}
```

- `EnvironmentAssessment::any_anomaly(&self) -> bool` â€” Returns `true` if any policy-enabled indicator triggered.
- `pub fn is_ci_environment() -> bool` â€” Checks `CI`, `GITHUB_ACTIONS`, `GITLAB_CI`, `TF_BUILD`, `JENKINS_URL`, `BUILDKITE`, `CIRCLECI`, `TRAVIS`, `APPVEYOR`, and `TEAMCITY_VERSION` (ignoring empty, `"false"`, and `"0"` values).
- `pub fn assess_environment(policy: EnvironmentPolicy) -> EnvironmentAssessment` â€” Pure read-only assessment gated by `policy`. Never mutates `SUSPICION_SHARDS`, `POISON_SEED`, `GLOBAL_ENCRYPTION_KEY`, or `GLOBAL_VIRTUAL_MACHINE_KEY`.

---

## 5. Macros

### 5.1 `setup_anti_debug!`
Calls `init_protector()` on Windows and constructs `Protector::new($seed)` (which uses `EnvironmentPolicy::default()`).

### 5.2 `guarded_value!`
`guarded_value!($val, $protector)` executes `$protector.run_secure(...)`, returning `($val, transformation_key)`.

---

## 6. Core Facade Structs & Traits (`mod.rs`)

### 6.0 `App` â€” the one-call application entry point

Ordinary applications need one object, not a sequence of coordinating calls. `App::run` calls `guardian_entry()` first, builds a `Protector` with the given policy, and keeps the guardian session alive for the entire closure:

```rust
use fdebug::protector::prelude::*;

fn main() {
    App::run(EnvironmentPolicy::default(), |app| {
        let cap = app.authorize(&read_key(), &COMMITMENT)?;
        let lease = app.lease_key()?;
        // use `cap` and `lease` for the licensed work
    });
}
```

| Method | What it replaces |
|---|---|
| `App::run(policy, \|app\| ...)` | `guardian_entry()` + `Protector::new_with_policy` + `guard()` / `protected_main` |
| `app.authorize(candidate, commitment)` | picking between `verify_secret` and `verify_secret_with_env_gate` |
| `app.lease_key() -> GuardedKey` | `session.working_key()` |
| `app.level() -> ProtectionLevel` | `session.level()` |
| `app.report() -> ProtectionReport` | calling `policy()`, `assess_environment()`, `get_detection_details()`, `required_signer()`, `signature_verdict()` separately |
| `app.protector() -> &Protector` | escape hatch for `seal`, `run_coupled`, `require_signer`, ... |

`App::run` has no order to get wrong and no half-initialized state. On non-Windows there is no guardian, so `level()` is always `ProtectionLevel::Unwitnessed` and `lease_key()` returns `Err(DEGRADED_SEED)`.

`ProtectionReport` bundles `policy`, `environment`, `detection`, `signer_required` and `signer_trusted` *(the signer fields exist only on Windows; `detection` is present on all platforms as a zeroed stub off-Windows)*, plus `is_clean() -> bool`. It is read-only telemetry, never a capability.

### 6.1 `Protector`

Lower-level facade retained for advanced integrations and compatibility; most callers should go through `App`.

#### Constructors
- `pub fn new(seed: u32) -> Self` â€” Initializes runtime protections and sets `EnvironmentPolicy::default()` (opt-in VM/CI/timing checks **OFF**).
- `pub fn new_with_policy(seed: u32, policy: EnvironmentPolicy) -> Self` â€” Initializes runtime protections and stores `policy`.

#### Policy & Environment Methods
- `pub fn policy(&self) -> EnvironmentPolicy`
- `pub fn assess_environment(&self) -> EnvironmentAssessment`

#### Signer Verification Methods *(Windows)*
- `pub fn require_signer(self, thumbprint: authenticode::Thumbprint) -> Self` / `pub fn required_signer(&self) -> Option<authenticode::Thumbprint>`
- `pub fn signature_verdict(&self) -> authenticode::SignatureVerdict`

> `expected_clean_token()` and `is_clean_token(token)` were **removed**. Exposing both made
> `is_clean_token(expected_clean_token())` a tautology, which reduced the capability model to a
> no-op. Verification now yields a linear `VerifiedCapability` via `verify_secret()`.

#### Cryptographic Verification & Sealing Methods
- `pub fn authorize(&self, candidate: &[u8], commitment: &SecretCommitment) -> Result<VerifiedCapability, VerificationError>` â€” **the single credential check** (available on both Windows and non-Windows targets): applies `policy.block_on_anomaly` first (returning `EnvironmentBlocked` distinctly), then delegates to `verify_secret`. `App::authorize` calls this.
- `pub fn verify_secret(&self, candidate: &[u8], commitment: &SecretCommitment) -> Result<VerifiedCapability, VerificationError>`
  On Windows, enforces any configured Authenticode `require_signer` policy first (`VerificationError::IntegrityTampered` on mismatch), then executes `verify_commitment_coupled(candidate, commitment, self.policy.enable_timing_checks)` coupling `.text` + read-only section shard integrity, `TinyVM` digest validation, and runtime clean-state checks branchlessly into `capability_key`. Never blocks on VM/CI indicators. Retained as the underlying primitive; prefer `authorize`.
- `pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> SealedPayload` / `pub fn unseal(&self, sealed: &SealedPayload) -> Result<Vec<u8>, VerificationError>` â€” **short names for the authenticated pair**; long names `seal_authenticated` / `unseal_authenticated` remain as aliases.
  `seal` generates a fresh per-call 16-byte nonce from CPU entropy + `KUSER_SHARED_DATA` time + atomic counter and seals with `sha256_ctr_xor` + `hmac_sha256` bound to clean `run_secure` state. `unseal` verifies the HMAC-SHA256 tag in constant time and decrypts; distinguishes `RuntimeStatePoisoned` from `InvalidCredential` if tampering occurred.
- `pub fn verify_secret_with_env_gate(...)` â€” `#[deprecated]` on all platforms, delegates to `authorize`.

#### Length-Preserving Obfuscation (`obfuscate` / `deobfuscate`)
- `pub fn obfuscate(&self, plaintext: &[u8]) -> Obfuscated`
- `pub fn deobfuscate(&self, obfuscated: &Obfuscated) -> Vec<u8>`
  Length-preserving `sha256_ctr_xor` stream keyed by `hmac_sha256` over `(transformation_key, BASE_SEED, encryption_key, vm_key)` with a deterministic domain nonce (`sha256(b"fdebug:protector-stream-nonce:v1")[..16]`).
  **This is not encryption.** Repeated calls under identical state reuse the keystream, so `C1 ^ C2 == P1 ^ P2`, and there is no tag. Use `seal` / `unseal` when confidentiality or integrity matters.
  The result type is the `Obfuscated` newtype (not `Vec<u8>`, no `Deref`) so it cannot be mistaken for ciphertext; `as_bytes()` is the only deliberate escape hatch.
- `encrypt_data` / `decrypt_data` remain as `#[deprecated]` aliases.

#### Execution & Diagnostic Methods
- `run_secure` (via `ShieldedExecution<T>`): Validates stealth state (`STEALTH_BASELINE`), runs `heartbeat()` (timing checks gated on `self.policy.enable_timing_checks`), and supplies `compute_runtime_token_from_state(score, poison)`.
- `run_coupled` (via `CoupledLogic<T>`): Runs `operation(token)` and applies `Corruptible::corrupt_if_needed(token)`.
- `run_guarded<F, T>(&self, operation: F) -> T` *(non-Windows targets only)*: Runs `operation` with the runtime transformation token after the same checks as `run_secure`. The token is for coupling only -- it is **not** a capability, and callers must not branch on its value. On Windows, use `run_secure` via `ShieldedExecution<T>` instead; `run_guarded` is not defined there.
- `pub fn get_detection_details(&self) -> DetectionDetails`

#### Guardian Witness Methods
- `pub fn guard(&self) -> GuardianSession` â€” Underlying primitive used by `App::run`; attaches the strongest protection available (`GuardianSession::attach_with_signer(self.signer)`), propagating any configured `require_signer` thumbprint to the spawned guardian. Never fails.
- `pub fn attach_guardian(&self) -> Option<GuardianLink>` â€” `#[deprecated]`, prefer `App::run`. Spawns the guardian process, forwarding `self.signer` when configured (`spawn_guarded_with_signer` -> `spawn_with_signer`, else `spawn_guarded` -> `spawn`). `None` means "no witness", never "compromised".
- `pub fn protected_main<F, R>(&self, body: F) -> R` â€” `#[deprecated]`, prefer `App::run`. Runs `body` while the guardian lives.

Requires `guardian_entry()` at the top of `main` **only if you call the primitives directly**; `App::run` does it for you.

### 6.2 `SecureVault<T>` & `SecureResult<T>`
- `SecureVault::new(value: T)` / `vault.unlock(&protector, |val, key| ...)`
- `SecureResult::new(value: T)` / `into_inner()` / `into_inner_specialized()` / `into_inner_unsafe()` (requires `T: ContextualCorruption` on `into_inner()`).

### 6.3 Traits (`ShieldedExecution`, `CoupledLogic`, `Corruptible`, `ContextualCorruption`)
- `Corruptible` (`String`, `Vec<u8>`, `bool`, `u32`, `i64`, `f64`): Triggers soft corruption delay (`compute_soft_corruption_delay_ms`) for `score >= 50` and hard corruption when `score > 100 || token != expected_clean_token_for_process()`.
- `ContextualCorruption` (`f64`, `String`, `Vec<u8>`, `bool`, `u32`, `i64`): Triggers when `SecureResult::new` observes `score > 50`.

---

## 7. Process Clean Token & Diagnostic Functions

- `pub fn expected_clean_token_for_process() -> u64` â€” Derives the non-zero, process-specific clean token from immutable `BASE_SEED` via `pure_bijective_kdf`, `arx_fold_token64`, and SplitMix64. Invariant across `reseed_with_token()` and `invalidate_cache()`.
- `pub fn evaluate_stealth_header_state(...) -> bool` â€” Pure verification helper reconciling `STEALTH_BASELINE`, full 264-byte `erase_pe_header()`, and valid pre-init headers.
- `pub static DIAGNOSTIC_MODE: AtomicBool` â€” Defaults to `cfg!(debug_assertions)` (`false` in release builds). Controlled via `pub fn set_diagnostic_mode(enabled: bool)`.

---

## 8. Layer-Specific Public APIs

### 8.1 `pe_integrity`
- `pub unsafe fn init_shard_table() -> bool` / `pub fn is_shard_table_initialized() -> bool`
- `pub fn get_text_va_bounds() -> Option<(usize, usize)>` / `pub fn get_text_section_bounds() -> Option<(u32, u32)>`
- `pub fn heartbeat_check(seed: u32) -> u64` â€” Verifies one `.text` shard per call and updates `INTEGRITY_TOKEN`.
- `pub fn verify_code_range_integrity(start_addr: usize, len: usize) -> Option<u64>` â€” Verifies all `.text` shards overlapping `[start_addr, start_addr + len)`.
- `pub fn verify_all_shards_integrity() -> Option<u64>` â€” *(Windows-only)* Verifies 100% of `.text` shards in `SHARD_TABLE` (cross-checking live memory against both init-time and fresh on-disk views) plus all read-only file-backed sections (`.rdata`, `.pdata`, `.reloc`, ... over `virtual_size.max(size_of_raw_data)` bounded by `SizeOfImage`). On non-Windows targets, `verification` uses deterministic software domain binding instead.

### 8.2 `seed_orchestrator`
- `reconstruct() -> u32`, `hardened_recompose(b, h, p) -> u32`, `pure_bijective_kdf(x) -> u32`, `inv_pure_bijective_kdf(y) -> u32`, `project_u8_hardened(seed) -> u8`, `arx_fold_token64(token, domain_sep) -> u32`, `evaluate_dynamic_seed(threat_score, poison_token) -> u32`, `reseed_with_token(dynamic_token) -> u32`, `invalidate_cache()`, `get_epoch() -> u64`, `get_base_seed() -> u32`.

### 8.3 `global_state` & `anti_debug`
- `DetectionSeverity` (`Low = 10`, `Medium = 30`, `High = 60`, `Critical = 100`), `DetectionDetails`
- `get_suspicion_score() -> u32`, `get_combined_score() -> u64`, `add_suspicion(severity)`, `try_add_suspicion(severity) -> bool`, `add_suspicion_at(severity, id)`, `recalculate_global_integrity()`, `validate_global_integrity() -> bool`, `initialize_veh_protection()` (warm-ups core integrity/VEH only; does not auto-run VM/CI/timing/driver checks).

Curated anti-debug detectors re-exported through `protector` (when triggered, `checkpoint_*` and `check_drivers()` mutate suspicion, key-latch, or timing state; use `environment::assess_environment` for a pure read-only probe):
- `check_drivers()`, `checkpoint_exception_handling()`, `checkpoint_hypervisor_detection()`, `checkpoint_integrity_self_hash() -> bool`, `checkpoint_memory_integrity()`, `checkpoint_timing_anomaly()`
- `is_safe_development_environment() -> bool` -- consulted by `attach_guardian`; the guardian is not spawned in CI or on a known-safe development host.

Curated TinyVM surface re-exported through `protector`: `encode_bytecode`, `encode_bytecode_array`, `encode_bytecode_array_with_keys`, `encode_bytecode_with_keys`, `vm_execute`, `vm_execute_committed`, `vm_execute_with_keys`, `vm_execute_with_options`, `VmOp`, `ANTI_TRACE_CYCLE_THRESHOLD`.

- `anti_debug::encrypt_data(plaintext)` / `anti_debug::decrypt_data(ciphertext)` â€” Reachable via `protector::anti_debug`; `sha256_ctr_xor` with a deterministic domain nonce, keyed by the private process-local `stream_secret()` and unpoisoned runtime state. Same caveat as `Protector::obfuscate`: not a cipher, no integrity.
- `anti_debug::checkpoint_integrity_self_hash() -> bool` â€” Verifies both marker bounds and `verify_code_range_integrity`.

### 8.4 `anti_dump`, `tiny_vm`, and `decoy_system`
- `anti_dump`: `init_anti_dump() -> bool`, `register_decoy_region(base, size) -> bool`, `clear_decoy_regions()`, `read_decoy_regions_snapshot()`, `parse_ssn_from_stub(stub) -> Option<u32>`, `unsafe fn read_kuser_time_lock_free(base_addr) -> u64`, `unsafe fn check_system_liveness_via_kuser()`, `page_align_region(addr, size)`.
- `tiny_vm`: `vm_execute(bc, enc, ctx) -> u64`, `vm_execute_with_keys(...) -> u64`, `vm_execute_with_options(..., enforce_anti_trace: bool) -> u64`, `vm_execute_committed(...) -> u64`, `anti_trace_should_trip(cycle_delta, tsc_delta) -> bool` (trips only when **both** clocks exceed `ANTI_TRACE_CYCLE_THRESHOLD`; reachable via `protector::tiny_vm`), `get_opcode_name(op)` / `get_error_message(err)` (`#[cfg(any(debug_assertions, test))]` â€” absent entirely in release builds, not merely empty).
- `decoy_system`: `const_fnv1a_bytes(bytes) -> u32`, `detect_decoy_tampering_by_hash(fn_hash: u32)`, `detect_decoy_tampering(function_name: &str)`, `is_decoy_payload_tampered(payload: &[u8]) -> bool`.

### 8.5 `watchdog` (guardian process)

Reachable as `protector::watchdog` and re-exported through `protector`. The guardian is a **second process**, not a thread, so its liveness is independent of anything an attacker does inside the protected process.

#### Entry point
- `pub fn guardian_entry()` â€” Runs the guardian loop and exits when this process was launched as a guardian, otherwise returns immediately. **`App::run` calls this for you**; call it first in `main` only when using the primitives directly.
- `pub fn guardian_requested() -> bool` / `pub fn run_guardian_if_requested() -> bool` â€” Lower-level variants of the same check.

#### High-level API
- `App::run(policy, |app| ...)` â€” Recommended entry point: calls `guardian_entry()`, builds `Protector`, and owns the `GuardianSession` for the body. Exposes `app.authorize`, `app.lease_key`, `app.level`, `app.report`.
- `Protector::guard(&self) -> GuardianSession` â€” Underlying primitive used by `App::run`; attaches the strongest protection available (`GuardianSession::attach_with_signer(self.signer)`), forwarding any configured `require_signer` thumbprint, and returns a session that owns the guardian and its lease-bound key together. Never fails.
- `GuardianSession::level(&self) -> ProtectionLevel` â€” `Guarded` (debug port observed), `Monitored` (guardian runs without the port), or `Unwitnessed` (CI, safe development environment, or platform refusal).
- `GuardianSession::working_key(&mut self) -> GuardedKey` â€” `Ok(key)` derived from the live lease, or `Err(garbage)` when the lease is invalid. There is no fallback to a previous key.
- `GuardianSession::check(&mut self) -> Result<GuardianStatus, LeaseError>` and `GuardianSession::link(&mut self) -> Option<&mut GuardianLink>`.

#### Low-level API
- `GuardianLink::spawn() -> Option<GuardianLink>` (MonitorOnly) / `GuardianLink::spawn_guarded() -> Option<GuardianLink>` (Guarded) / `GuardianLink::spawn_guarded_with_signer([u8; 20]) -> Option<GuardianLink>` (Guarded, guardian verifies its own signer; `spawn_with_signer` is used internally when `Protector::require_signer` falls back to MonitorOnly).
- Shared-memory transport uses an 8-byte-aligned `[AtomicU64; 8]` seqlock (`publish_frame_seqlock` / `read_frame_seqlock` over `FRAME_SIZE = 64` bytes with `SeqCst` fences and Acquire/Release word slots) so concurrent readers never observe torn frames.
- `GuardianLink::check(&mut self) -> Result<GuardianStatus, LeaseError>`
- `GuardianLink::working_key(&mut self) -> GuardedKey`
- `GuardianLink::identity(&self) -> SessionIdentity`
- `GuardianLink::register_as_legitimate_debugger(&self)` â€” Records the guardian in `legit_guardian`, keyed on pid **and** creation time.
- `GuardianLink::guardian_alive(&self) -> bool` / `GuardianLink::terminate_guardian(&self)`
- `pub fn self_has_debug_port() -> bool` / `pub fn unbiased_now() -> u64`

#### Lease protocol (pure, platform-independent)
- `encode_frame(&LeaseFrame, &[u8; 32]) -> [u8; 64]` / `decode_frame(&[u8; 64], &[u8; 32]) -> Result<LeaseFrame, LeaseError>`
- `LeaseValidator::new(max_age)` / `LeaseValidator::with_max_gap(gap)` / `LeaseValidator::validate(frame, now) -> Result<(), LeaseError>`
- `derive_working_key(session_key, identity, frame) -> [u8; 32]` / `guarded_key(session_key, identity, outcome) -> GuardedKey`
- `LeaseError`: `Empty`, `Torn`, `Forged`, `Stale`, `Rollback`, `Degraded(status)`
- `SessionIdentity`: `guardian_pid`, `target_pid`, `boot_id`, `target_created`, `generation`
- Constants: `FRAME_SIZE = 64`, `LEASE_PERIOD_MS = 200`, `DEFAULT_MAX_AGE_100NS` (5 s), `DEFAULT_MAX_GAP_100NS` (1 s), `STATUS_DEBUG_PORT`, `STATUS_TARGET_ALIVE`, `STATUS_HW_BREAKPOINT`, `STATUS_GUARDIAN_DEBUGGED`, `STATUS_GUARDIAN_UNTRUSTED`, `STATUS_DEGRADED_MASK`, `DEGRADED_SEED`.

### 8.6 `authenticode` *(Windows)* and `build_identity`

These two modules answer the two questions that integrity hashing alone cannot: *who built this image*, and *from what source*.

`authenticode`:
- `pub type Thumbprint = [u8; 20]` / `pub struct SignaturePolicy { required_signer: Thumbprint }` / `SignaturePolicy::require_signer(thumbprint)`
- `pub enum SignatureVerdict`: `Unsigned`, `SignedBy(Thumbprint)`, `SignedByOther { actual }`, `Invalid`, `Unavailable`
- `SignatureVerdict::is_trusted(policy: Option<&SignaturePolicy>) -> bool` / `is_trusted_default() -> bool`
- `inspect_current_image(policy: Option<&SignaturePolicy>) -> SignatureVerdict` / `current_image_is_trusted(policy: Option<&SignaturePolicy>) -> bool`

Policy semantics worth knowing before relying on this: with `None`, an **unsigned** image is still accepted -- only a *present but broken* signature is rejected. `Invalid` is always rejected regardless of policy. The thumbprint is an identifier, not a security primitive; the signature itself is verified by the OS. On non-Windows targets the implementation reports `Unavailable`.

`build_identity`:
- `pub const SOURCE_TREE_DIGEST: (u64, u64)` -- generated by `build.rs` into `OUT_DIR/source_digest.rs`
- `pub fn source_tree_digest_hex() -> String`
- `pub fn matches_expected_source_digest(expected: (u64, u64)) -> bool`

---

## 9. Thread Safety and Concurrency Contracts

All shared telemetry and lock structures (`SUSPICION_SHARDS`, `INTEGRITY_LOCK_OWNER`, `DECOY_WRITE_LOCK_OWNER`, `DECOY_SEQ`, `DV_LOCK_OWNER`, `DV_SEQ`, `POISON_SEED`) are process-wide statics. Production code is thread-safe (and deadlock-free under VEH `ExitThread(0)`), while test suites mutating global state **must** run with `--test-threads=1`.

# fuckDebug API Reference

Authoritative technical reference for the public application programming interface (API) of crate `fuckDebug` (version 0.3.0).

---

## 1. Crate Identity and Cargo Import

### 1.1 Package Identity
- **Cargo Package Name**: `fuckDebug`
- **Current Version**: `0.3.0`
- **Rust Edition**: `2021`
- **Target Platform**: Windows x86_64 (`target_os = "windows"`, `target_arch = "x86_64"`)
- **Compiler Note**: The Rust compiler issues a standard style warning (`warning: crate fuckDebug should have a snake case name`) during compilation due to the PascalCase/CamelCase package name in `Cargo.toml`.

### 1.2 Cargo Manifest Import

#### Direct Import
```toml
[dependencies]
fuckDebug = "0.3.0"
# Or path-based:
# fuckDebug = { path = "../fuckDebug" }
```

Source code import:
```rust
use fuckDebug::protector::{
    setup_anti_debug,
    get_dynamic_seed,
    get_suspicion_score,
    Protector,
    SecureVault,
    ShieldedExecution,
    CoupledLogic,
    Corruptible,
};
```

#### Package Aliasing (Recommended for Conventional Monikers)
If project naming guidelines favor `fdebug`, Cargo allows package-level renaming:
```toml
[dependencies]
fdebug = { package = "fuckDebug", version = "0.3.0" }
# Or path-based:
# fdebug = { package = "fuckDebug", path = "../fuckDebug" }
```

Source code import with aliasing:
```rust
use fdebug::protector::{
    setup_anti_debug,
    get_dynamic_seed,
    get_suspicion_score,
    Protector,
    SecureVault,
    ShieldedExecution,
    CoupledLogic,
    Corruptible,
};
```

---

## 2. Module Hierarchy and Visibility

The library entry point `src/lib.rs` exports a single top-level public module:
```rust
pub mod protector;
```

Within `fuckDebug::protector`, public items originate from several functional layers:
- **`protector` (root)**: Primary facade structs (`Protector`, `SecureVault`, `SecureResult`), execution traits (`ShieldedExecution`, `CoupledLogic`), corruption traits (`Corruptible`, `ContextualCorruption`), canonical constants (`CANONICAL_CLEAN_TOKEN`), and macros (`setup_anti_debug!`, `guarded_value!`).
- **`seed_orchestrator`**: Entropy reconstruction, ARX recomposition, bijective key derivation, atomic seed caching, and epoch tracking.
- **`global_state`**: Decentralized 128-shard threat score tracking (64 Active / 64 Decoy), SipHash-2-4 integrity validation, poison latch management, and detection checkpoint reporting.
- **`anti_dump`**: Guard-page decoy honeytraps, indirect syscall resolution (`NtProtectVirtualMemory`), PE header obfuscation, and `KUSER_SHARED_DATA` liveness monitoring.
- **`pe_integrity`**: Sharded 1KB PE section checksumming and inert text anchors.

NOTE: Virtual machine internals (`tiny_vm`) and low-level detection heuristics (`anti_debug`) are internal to the protection engine. While `src/protector/mod.rs` contains `pub use tiny_vm::*;` and `pub use anti_debug::*;`, the underlying items in those files are declared without `pub` visibility, rendering them private to the crate.

---

## 3. Macros

### 3.1 `setup_anti_debug!`

Constructs and initializes a `Protector` instance while enforcing the execution of all subsystem initialization routines before returning the handle.

#### Signature
```rust
#[macro_export]
macro_rules! setup_anti_debug {
    ($seed:expr) => { ... };
}
```

#### Parameters
- `$seed:expr`: An expression evaluating to `u32`. Typically derived from `fuckDebug::protector::get_dynamic_seed()`.

#### Return Value
- Returns an initialized instance of `fuckDebug::protector::Protector`.

#### Expansion Sequence
1. On Windows targets, executes `fuckDebug::protector::init_protector()`.
2. Calls `fuckDebug::protector::Protector::new($seed)`.

#### Operational Side-Effects
- Forces computation and caching of the PE `.text` shard table (`pe_integrity::heartbeat_check(0)`).
- Registers the 5-phase Master Vectored Exception Handler (`enhanced_veh::init_master_veh()`).
- Captures baseline function prologue checksums for decoy routines (`decoy_system::init_decoy_system()`).
- Deploys 4 guard-page memory decoy allocations (`anti_dump::init_anti_dump()`).
- Resolves the System Service Number (SSN) and trampoline address for indirect syscall execution of `NtProtectVirtualMemory`.
- Overwrites `AddressOfEntryPoint` and `SizeOfImage` in the PE Optional Header.
- Initializes all 128 global suspicion shards with per-shard masks and sets `GLOBAL_STATE_INITIALIZED` to `true`.
- Sets `POISON_SEED` to `(seed as u64) ^ 0xCAFEBABE1337BEEF`.

#### Thread Safety & Panic Behavior
- Thread-safe: Subsystem initializations are guarded by `std::sync::Once` and `AtomicBool` CAS loops.
- Panic-safe: Does not panic under standard Windows user-mode environments.

---

### 3.2 `guarded_value!`

Wraps an expression in a temporary `SecureVault` and executes a shielded closure to extract both the value and its environment-coupled transformation key.

#### Signature
```rust
#[macro_export]
macro_rules! guarded_value {
    ($val:expr, $protector:expr) => { ... };
}
```

#### Parameters
- `$val:expr`: The value to wrap and protect. Must implement `Copy` or `Clone`.
- `$protector:expr`: Reference to an initialized `Protector` instance (`&Protector`).

#### Return Value
- Returns a tuple `(T, u64)`, where `T` is the copied/cloned value and `u64` is the runtime `transformation_key`.

#### Operational Side-Effects
- Triggers a protector heartbeat pulse.
- Evaluates stealth state: if PE headers are not obfuscated, triggers immediate poison latch activation.
- Mathematically derives `transformation_key` by combining dynamic seed, threat score, and `POISON_SEED`.

#### Thread Safety & Panic Behavior
- Thread-safe: Accesses only atomic state and immutable references.
- Panic-safe: Does not panic.

---

## 4. Structs

### 4.1 `Protector`

Central coordination structure managing runtime security verification, cryptographic operations, and shielded execution.

```rust
pub struct Protector {
    _seed: u32,
}
```

#### Constructors

##### `pub fn new(seed: u32) -> Self`
Instantiates the protector engine directly.
- **Parameters**: `seed: u32` - Master entropy seed.
- **Returns**: Initialized `Protector` struct.
- **Side-Effects**: Executes `init_protector()` and initializes detection globals and VEH vectors via `std::sync::Once`.
- **NOTE**: Prefer using `setup_anti_debug!(seed)` over manual `Protector::new(seed)` to ensure correct initialization order across build profiles.

#### Public Methods

##### `pub fn run_secure<F, R>(&self, vault: &SecureVault<T>, f: F) -> R where F: FnOnce(&T, u64) -> R`
(Provided via implementation of trait `ShieldedExecution<T>`.)
- **Parameters**:
  - `vault: &SecureVault<T>`: Reference to the vaulted data container.
  - `f: F`: Closure receiving `(&T, u64)` and returning `R`.
- **Returns**: Value of type `R` returned by closure `f`.
- **Key Derivation Formula**:
  - Base key: `key_0 = (seed_orchestrator::get_dynamic_seed() as u64) ^ 0x61C8864680B583EB`.
  - Threat perturbation: If `score > 0`:
    `key_1 = key_0.wrapping_add(score as u64).rotate_left((score % 61) as u32).wrapping_mul(0x9E3779B97F4A7C15)`.
  - Poison latch: `transformation_key = key_1 ^ POISON_SEED.load(Ordering::SeqCst)`.
- **Side-Effects**:
  - Increments global invocation counter. Every 10 calls, performs deep checks (timing anomaly detection, decoy watchdog, PE integrity heartbeat, `KUSER_SHARED_DATA` liveness audit).
  - Verifies PE header stealth state via `verify_stealth_state()`: accepts matching `STEALTH_BASELINE` post-`erase_critical_headers()` obfuscation (preserving `0x00004550`), full DOS + 264-byte `IMAGE_NT_HEADERS64` erasure via `erase_pe_header()`, or valid pre-init PE headers, while calling `global_state::poison_encryption_on_dump_attempt()` on header tampering or partial zeroing.
- **Thread Safety**: Fully thread-safe. Multiple threads can invoke `run_secure` concurrently.

##### `pub fn run_coupled<F>(&self, operation: F) -> T where F: FnOnce(u64) -> T, T: Corruptible`
(Provided via implementation of trait `CoupledLogic<T>`.)
- **Parameters**:
  - `operation: F`: Closure receiving dynamic `token: u64` and returning a struct or scalar of type `T`.
- **Returns**: Value of type `T`, mutated via `result.corrupt_if_needed(token)` if the environment is untrusted.
- **Operational Details**: Wraps execution in `run_secure`, executes internal memory integrity checkpoint, and applies soft corruption (delays) and hard corruption (data mutation).

##### `pub fn encrypt_data(&self, plaintext: &[u8]) -> Vec<u8>`
Encrypts arbitrary byte slices using dynamic runtime keying.
- **Parameters**: `plaintext: &[u8]` - Slice of bytes to encrypt.
- **Returns**: `Vec<u8>` containing encrypted ciphertext.
- **Mechanism**: Executes within `run_secure`. Rotates and XORs the first up to 8 bytes using bits derived from `transformation_key`, then delegates to internal multi-vector block cipher.

##### `pub fn decrypt_data(&self, ciphertext: &[u8]) -> Vec<u8>`
Decrypts ciphertext previously produced by `encrypt_data`.
- **Parameters**: `ciphertext: &[u8]` - Slice of encrypted bytes.
- **Returns**: `Vec<u8>` containing decrypted plaintext.
- **Operational Requirement**: If threat score is non-zero or `POISON_SEED` has been contaminated, `transformation_key` diverges from its canonical value, resulting in plausible but corrupted output bytes rather than an explicit error.

##### `pub fn validate_license(&self, license_key: &str) -> bool`
Validates license strings while mathematically binding the result to runtime security integrity.
- **Parameters**: `license_key: &str` - Candidate license key string.
- **Returns**: `bool` - `true` if valid and uncorrupted; `false` if invalid, poisoned, or debugged.
- **Coupling Mechanism**: Computes `base_result && ((token ^ CANONICAL_CLEAN_TOKEN) == 0)`, where `base_result` (`anti_debug::validate_license`) validates the 32-character ASCII alphanumeric format, unmasks `DetectionVector::token` bytes to verify uncorrupted `GLOBAL_ENCRYPTION_KEY`/`GLOBAL_VIRTUAL_MACHINE_KEY` (`0x42`), verifies `DetectionVector` keyed integrity and `POISON_SEED` clean baseline, and requires `get_suspicion_score() <= 50`.

##### `pub fn get_detection_details(&self) -> DetectionDetails`
Queries current diagnostic state across individual detection vectors.
- **Returns**: `DetectionDetails` structure containing current threat score and boolean flags.

---

### 4.2 `SecureVault<T>`

Container for sensitive in-memory data structures. Prevents passive plaintext inspection by requiring verification through `Protector` to access payload contents.

```rust
pub struct SecureVault<T> {
    inner: T,
}
```

#### Constructors

##### `pub fn new(value: T) -> Self`
Wraps an arbitrary value inside the vault container.
- **Parameters**: `value: T` - Data to encapsulate.
- **Returns**: `SecureVault<T>`.

#### Methods

##### `pub fn unlock<F, R>(&self, protector: &Protector, f: F) -> R where F: FnOnce(&T, u64) -> R`
Unlocks the vaulted value by delegating to `protector.run_secure(self, f)`.
- **Parameters**:
  - `protector: &Protector`: Reference to the active protector instance.
  - `f: F`: Closure that consumes a reference to the inner value and the 64-bit `transformation_key`.
- **Returns**: Output `R` produced by closure `f`.

---

### 4.3 `SecureResult<T>`

Wrapper for operation results that applies contextual corruption if threat thresholds are exceeded.

```rust
#[derive(Debug, Clone)]
pub struct SecureResult<T> {
    value: T,
    is_corrupted: bool,
}
```

#### Constructors

##### `pub fn new(value: T) -> Self`
Constructs a new `SecureResult`.
- **Parameters**: `value: T` - Result payload.
- **Behavior**: Queries `get_suspicion_score()`. Sets `is_corrupted = true` if score exceeds 50.

#### Methods

##### `pub fn into_inner(self) -> T where T: ContextualCorruption`
Consumes the wrapper and returns the inner value.
- **Returns**: `T`. If `is_corrupted` is true, returns `self.value.corrupt_if_needed()`; otherwise returns `self.value` unmodified.

##### `pub fn into_inner_specialized(self) -> T where T: ContextualCorruption`
Specialized extraction for types implementing `ContextualCorruption`.
- **Returns**: If corrupted, returns `self.value.corrupt_if_needed()`; otherwise returns `self.value` unmodified.

##### `pub fn into_inner_unsafe(self) -> T`
Bypasses contextual corruption checks and returns `self.value` directly.
- **Returns**: Raw `T` payload regardless of `is_corrupted` state.

---

### 4.4 `DetectionDetails`

Diagnostic structure exposing individual detection vector states.

```rust
#[derive(Debug, Clone, Copy)]
pub struct DetectionDetails {
    pub is_debugged: bool,       // true if suspicion score > 50
    pub score: u32,              // Reconstructed threat score (0..500, or 0xFFFFFFFF)
    pub peb_check: bool,         // true if score > 20
    pub rdtsc_check: bool,       // true if score > 30
    pub heap_check: bool,        // true if score > 40
    pub hypervisor_check: bool,  // true if score > 60
    pub integrity_check: bool,   // true if score > 80
}
```

- **Thread Safety**: Immutable snapshot. Safe to pass across threads (`Send`, `Sync`, `Copy`).

---

### 4.5 `SeedOrchestrator`

Unit struct exposing public mathematical and cryptographic routines for entropy aggregation, key derivation, and cache management.

```rust
pub struct SeedOrchestrator;
```

#### Static Methods

##### `pub fn reconstruct() -> u32`
Retrieves the 32-bit master dynamic seed.
- **Returns**: `u32` (strictly non-zero).
- **Performance**: Cached evaluation completes in ~1-3 nanoseconds via lock-free atomic `Acquire` load. Cold evaluation takes ~50-100 microseconds.

##### `pub fn hardened_recompose(b: u32, h: u32, p: u32) -> u32`
Combines build seed `b`, hardware entropy `h`, and PE section hash `p` via downward-diffused 3-pipeline ARX recomposition (`GAP-12`):
$$s_{1a} = ((b \lll 1) + \text{0x61C88647}) \pmod{2^{32}}, \quad s_1 = ((s_{1a} \oplus ((s_{1a} \gg 15) \ll 1)) \times \text{0xC2B2AE35}) \pmod{2^{32}}$$
$$s_{2a} = ((h \oplus \text{0x85EBCA6B}) \times \text{0x9E3779B9}) \pmod{2^{32}}, \quad s_2 = ((s_{2a} \oplus ((s_{2a} \gg 16) \ll 1)) \times \text{0xC2B2AE35}) \pmod{2^{32}}$$
$$p_0 = p \oplus (p \gg 1), \quad s_{3a} = ((p_0 \lll 14) + \text{0xC2B2AE35}) \pmod{2^{32}}, \quad s_3 = ((s_{3a} \oplus ((s_{3a} >> 15) \ll 1)) \times \text{0x61C88647}) \pmod{2^{32}}$$
$$\text{combined} = ((s_1 \oplus s_2) + s_3) \pmod{2^{32}}, \quad \text{recomposed} = \text{combined} \oplus (\text{combined} \gg 16)$$
- **Properties**: Strictly bijective in each individual shard $(b, h, p)$, breaks linear XOR cancellation ($\text{recompose}(b, h \oplus \text{0x5A5A5A5A}, p \oplus \text{0x5A5A5A5A}) \neq \text{recompose}(b, h, p)$) and algebraic MSB cancellations ($(b \oplus \text{0x80000000}, h \oplus \text{0x80000000}, p)$ and $(b, h \oplus \text{0x80000000}, p \oplus \text{0x00040000})$), and resists zero-sum collapse ($\text{recompose}(0, 0, 0) = \text{0x76C324A8} \neq 0$).

##### `pub fn pure_bijective_kdf(x: u32) -> u32`
Applies fixed-point-free bijective permutation:
$$\text{KDF}(x) = \text{fmix32}(x \oplus \text{0x9E3779B9})$$
- **Properties**: Strictly invertible on $\mathbb{Z}_{2^{32}}$. Eliminates origin fixed point ($f(0) = \text{0x92CA2F0E} \neq 0$).

##### `pub fn inv_pure_bijective_kdf(y: u32) -> u32`
Exact two-sided mathematical inverse of `pure_bijective_kdf`:
$$\text{inv\_KDF}(y) = \text{inv\_fmix32}(y) \oplus \text{0x9E3779B9}$$
- **Invariant**: $\text{inv\_pure\_bijective\_kdf}(\text{pure\_bijective\_kdf}(x)) == x$.

##### `pub fn project_u8_hardened(seed: u32) -> u8`
Projects 32-bit seed onto an 8-bit domain through non-linear folding and multiplication. Destroys the 24-bit linear nullspace present in simple XOR folding.

##### `pub fn arx_fold_token64(token: u64, domain_sep: u32) -> u32`
Asymmetric dual-stream ARX folding from 64-bit token to 32-bit word with domain separation. Prevents cancellation when high and low halves are symmetric (`token = (w << 32) | w`).

##### `pub fn evaluate_dynamic_seed(threat_score: u32, poison_token: u64) -> u32`
Couples threat score and poison token into base seed using ARX mixing without mutex contention.

##### `pub fn reseed_with_token(dynamic_token: u64) -> u32`
Updates cached seed atomically using `dynamic_token` and increments the re-seeding epoch counter.

##### `pub fn invalidate_cache()`
Resets cached dynamic seed to 0, forcing re-evaluation upon subsequent access, and increments the epoch counter.

##### `pub fn get_epoch() -> u64`
Returns the current monotonic re-seeding epoch counter (`AtomicU64`).

---

## 5. Traits

### 5.1 `ShieldedExecution<T>`

Contract for executing security-shielded operations with access to vaulted data and dynamic transformation keys.

```rust
pub trait ShieldedExecution<T> {
    fn run_secure<F, R>(&self, vault: &SecureVault<T>, f: F) -> R
    where
        F: FnOnce(&T, u64) -> R;
}
```

- **Implementors**: `Protector`
- **Postconditions**: Validates stealth state, updates heartbeat count, and supplies dynamic `transformation_key`.

---

### 5.2 `CoupledLogic<T>`

Contract for running operations where business logic output is structurally bound to environmental integrity.

```rust
pub trait CoupledLogic<T> {
    fn run_coupled<F>(&self, operation: F) -> T
    where
        F: FnOnce(u64) -> T;
}
```

- **Implementors**: `Protector` (where `T: Corruptible`)
- **Postconditions**: Passes security token to `operation`, then invokes `corrupt_if_needed(token)` on the result.

---

### 5.3 `Corruptible`

Trait defining silent mutation behaviors when an invalid or poisoned token is supplied.

```rust
pub trait Corruptible {
    fn corrupt_if_needed(self, token: u64) -> Self;
}
```

#### Native Standard Library Implementations

| Type | Soft Corruption (Delay) | Hard Corruption Trigger | Corruption Logic |
|---|---|---|---|
| `String` | $(score - 50)^2$ ms in `u64` (capped at `50ms` on `"main"`, `500ms` on other threads) | $score > 100$ or $(token \oplus \text{CANONICAL}) \neq 0$ | Mutates Unicode scalar at char index $token \pmod{chars.len()}$. Digits shift $+1 \pmod{10}$, lowercase/uppercase $+1 \pmod{26}$, other ASCII XOR `0x20`, non-ASCII scalars flip bit 0 (`cp ^ 1`). |
| `Vec<u8>` | $(score - 50)^2$ ms in `u64` (capped at `50ms` on `"main"`, `500ms` on other threads) | $score > 100$ or $(token \oplus \text{CANONICAL}) \neq 0$ | Increments byte at index $token \pmod{len}$ via `wrapping_add(1)`. |
| `bool` | $(score - 50)^2$ ms in `u64` (capped at `50ms` on `"main"`, `500ms` on other threads) | $score > 100$ or $(token \oplus \text{CANONICAL}) \neq 0$ | Inverts boolean value: `!self`. |
| `u32` | $(score - 50)^2$ ms in `u64` (capped at `50ms` on `"main"`, `500ms` on other threads) | $score > 100$ or $(token \oplus \text{CANONICAL}) \neq 0$ | Adds non-zero lower 32 bits (`if (token as u32) == 0 { 1 } else { token as u32 }`) via `wrapping_add`. |
| `i64` | $(score - 50)^2$ ms in `u64` (capped at `50ms` on `"main"`, `500ms` on other threads) | $score > 100$ or $(token \oplus \text{CANONICAL}) \neq 0$ | Adds non-zero signed 64-bit delta (`if (token as i64) == 0 { 1 } else { token as i64 }`) via `wrapping_add`. |
| `f64` | $(score - 50)^2$ ms in `u64` (capped at `50ms` on `"main"`, `500ms` on other threads) | $score > 100$ or $(token \oplus \text{CANONICAL}) \neq 0$ | Multiplies by drift factor: `self * (1.0 + (token as f64 * 0.0001))`. |

---

### 5.4 `ContextualCorruption`

Simplified corruption trait operating without an explicit token parameter, utilized by `SecureResult`.

```rust
pub trait ContextualCorruption {
    fn corrupt_if_needed(self) -> Self;
}
```

- **Implementations**:
  - `f64`: Multiplies by `0.99`.
  - `String`: Mutates Unicode scalar at `(cpu_entropy % chars.len())` character index (UTF-8 boundary safe; non-ASCII scalars flip bit 0 via `cp ^ 1`).
  - `Vec<u8>`: Flips bit at `(cpu_entropy % len)` index via `wrapping_add(1)`.
  - `bool`: Inverts boolean (`!self`).
  - `u32`: Adds non-zero `get_cpu_entropy()` (`1` fallback if `0`) via `wrapping_add`.
  - `i64`: Adds non-zero `get_cpu_entropy() as i64` (`1` fallback if `0`) via `wrapping_add`.

---

## 6. Enums

### 6.1 `DetectionSeverity`

Represents discrete severity tiers for detection events within the distributed state machine.

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectionSeverity {
    Low = 10,
    Medium = 30,
    High = 60,
    Critical = 100,
}
```

#### Methods
- `pub fn score(&self) -> u32`: Returns underlying integer point weight (`10`, `30`, `60`, or `100`).

---

## 7. Constants

### 7.1 `CANONICAL_CLEAN_TOKEN`
```rust
pub const CANONICAL_CLEAN_TOKEN: u64 = 0xAB363CF893823D04;
```
Expected value of `transformation_key` under unpoisoned conditions ($score = 0$ and uncorrupted `POISON_SEED`). Derived as:
$$\text{Key} = (\text{SEED} \oplus \text{0x61C8864680B583EB}) \oplus (\text{SEED} \oplus \text{0xCAFEBABE1337BEEF})$$
$$\text{Key} = \text{0x61C8864680B583EB} \oplus \text{0xCAFEBABE1337BEEF} = \text{0xAB363CF893823D04}$$

### 7.2 Cryptographic and Recomposition Constants
- `MURMUR3_C1: u32 = 0x85EBCA6B`
- `MURMUR3_C2: u32 = 0xC2B2AE35`
- `MURMUR3_C1_INV: u32 = 0xA5CB9243`
- `MURMUR3_C2_INV: u32 = 0x7ED1B41D`
- `GOLDEN_RATIO_32: u32 = 0x9E3779B9`
- `FIBONACCI_HASH_32: u32 = 0x61C88647`
- `DOMAIN_POISON: u32 = 0xA5CB9243`
- `DOMAIN_INTEGRITY: u32 = 0x7ED1B41D`
- `DOMAIN_THREAT: u32 = 0x61C88647`
- `GOLDEN_INTEGRITY_TOKEN: u64 = 0xDEADBEEFCAFEBABE`
- `EXPECTED_POISON_MASK: u64 = 0xCAFEBABE1337BEEF`

---

## 8. Core Functions

### 8.1 `init_protector()`
```rust
#[cfg(target_os = "windows")]
pub fn init_protector();
```
- **Description**: Consolidates subsystem initialization across PE integrity, Master VEH, Decoy prolog baseline, and Anti-Dump traps.
- **Idempotency**: Guarded by `std::sync::Once`; safe to invoke repeatedly.

### 8.2 `init_anti_dump() -> bool`
```rust
pub fn init_anti_dump() -> bool;
```
- **Description**: Configures indirect syscall stubs, deploys 4 guard-page decoy allocations, and applies surgical PE optional header obfuscation (`AddressOfEntryPoint`, `SizeOfImage`).
- **Returns**: `true` on successful initialization; `false` if module handle resolution fails.

### 8.3 `get_dynamic_seed() -> u32`
```rust
pub fn get_dynamic_seed() -> u32;
```
- **Description**: Retrieves cached 32-bit dynamic master seed. Reconstructs lazily from build entropy, CPUID fingerprint, and PE `.text` section hash.

### 8.4 `get_dynamic_seed_u8() -> u8`
```rust
pub fn get_dynamic_seed_u8() -> u8;
```
- **Description**: Legacy 4-byte XOR fold projection of the 32-bit dynamic seed (`b0 ^ b1 ^ b2 ^ b3`).

### 8.5 `get_hardened_seed_u8() -> u8`
```rust
pub fn get_hardened_seed_u8() -> u8;
```
- **Description**: High-entropy non-linear ARX 8-bit projection of the dynamic seed ($H \approx 7.998$ bits).

### 8.6 `get_suspicion_score() -> u32`
```rust
pub fn get_suspicion_score() -> u32;
```
- **Description**: Applies lazy time-based decay (5 points per 300 seconds elapsed), sums the 64 Active shards (ignoring Decoy shards), and returns total threat score.
- **Honeytrap Behavior**: If reconstructed score exceeds 500, returns `0xFFFFFFFF` to signal deliberate tampering.

### 8.7 `get_combined_score() -> u64`
```rust
pub fn get_combined_score() -> u64;
```
- **Description**: Non-linearly mixes threat score and `POISON_SEED` into a 64-bit composite security score.

### 8.8 `add_suspicion(severity: DetectionSeverity)`
```rust
pub fn add_suspicion(severity: DetectionSeverity);
```
- **Description**: Splits `severity.score()` into 3 pseudo-random integer parts ($p_1 + p_2 + p_3 = \text{score}$) and atomically updates 3 random Active shards. Generates 3 noise values and updates 3 Decoy shards. Recalculates SipHash-2-4 integrity hash.
- **Build Mode Adjustment**: In debug builds (`detect_build_mode() == "debug"`), scores are reduced by 50% (minimum 1) to accommodate debugger tracing during development.

### 8.9 `add_suspicion_at(severity: DetectionSeverity, checkpoint_id: u8)`
```rust
pub fn add_suspicion_at(severity: DetectionSeverity, checkpoint_id: u8);
```
- **Description**: Increments diagnostic counter `TRIGGERED_CHECKPOINTS[checkpoint_id]` by `severity.score()`, then executes `add_suspicion(severity)`.

### 8.10 `recalculate_global_integrity()`
```rust
pub fn recalculate_global_integrity();
```
- **Description**: Computes SipHash-2-4 over all 128 suspicion shards and stores the result into `GLOBAL_INTEGRITY_HASH`.

### 8.11 `initialize_veh_protection()`
```rust
pub fn initialize_veh_protection();
```
- **Description**: Initializes all 128 shards to their masked baseline representations, resets decay timestamp, seeds `POISON_SEED`, and sets `GLOBAL_STATE_INITIALIZED` to `true`.

### 8.12 `check_system_liveness_via_kuser()`
```rust
pub unsafe fn check_system_liveness_via_kuser();
```
- **Description**: Compares current time read from `KUSER_SHARED_DATA` (`0x7FFE0014`) against `LAST_VM_HEARTBEAT`.
- **Safety**: Unsafe function requiring caller validation. Performs volatile memory reads at fixed Windows user-mode address `0x7FFE0014`.
- **Side-Effects**: If delta exceeds threshold (50,000,000 units / 5 seconds, or 10 seconds under system load), triggers silent poisoning via `trigger_silent_poisoning()`. Skips evaluation during the initial 10-second startup warm-up period.

### 8.13 `register_decoy_region(base: usize, size: usize) -> bool`
```rust
pub fn register_decoy_region(base: usize, size: usize) -> bool;
```
- **Description**: Atomically registers a decoy memory region into the 8-slot global tracking table (`DECOY_REGIONS`).
- **Returns**: `true` if registered; `false` if parameters are 0 or table is full.

### 8.14 `clear_decoy_regions()`
```rust
pub fn clear_decoy_regions();
```
- **Description**: Clears all registered slots in `DECOY_REGIONS`. Used for test harness cleanup.

### 8.15 `parse_ssn_from_stub(stub: &[u8]) -> Option<u32>`
```rust
pub fn parse_ssn_from_stub(stub: &[u8]) -> Option<u32>;
```
- **Description**: Scans x64 NTDLL export stub for prefix `[0x4C, 0x8B, 0xD1, 0xB8]` (`mov r10, rcx; mov eax, imm32`). Validates $0 < \text{ssn} < 0x1000$.
- **Returns**: `Some(ssn)` if clean; `None` if hooked or malformed.

### 8.16 `read_kuser_time_lock_free(base_addr: usize) -> u64`
```rust
pub unsafe fn read_kuser_time_lock_free(base_addr: usize) -> u64;
```
- **Description**: Performs lock-free reading of 64-bit timestamp from `KSYSTEM_TIME` structure in `KUSER_SHARED_DATA`. Repeats until `High1Time == High2Time` to prevent torn 32-bit rollovers.

---

## 9. Thread Safety and Concurrency Contracts

1. **Lock-Free Atomic State**: All shared counters, suspicion shards, decoy tracking slots, and poison flags are implemented using standard `std::sync::atomic` primitives (`AtomicU32`, `AtomicU64`, `AtomicBool`, `AtomicPtr`, `AtomicUsize`) with explicit `Ordering::SeqCst`, `Ordering::Acquire`, or `Ordering::Release`.
2. **Process-Wide Singleton Hazard**: Because global state (`SUSPICION_SHARDS`, `POISON_SEED`, `GLOBAL_STATE_INITIALIZED`) is shared across all threads within the process, multi-threaded test runners (such as default `cargo test`) will experience cross-test interference. All integration tests and verification harnesses must be executed with single-thread constraints (`--test-threads=1`).

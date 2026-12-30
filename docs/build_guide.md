# Build Guide

This guide details compilation prerequisites, `[profile.release]` hardening, `DIAGNOSTIC_MODE` metadata minimization, offline secret provisioning builds, `build.rs` entropy generation, and troubleshooting for `fuckDebug` (version 0.4.5).

Related documentation:
- [Architecture Specification](architecture.md)
- [Public API Reference](api_reference.md)
- [Integration Guide](integration_guide.md)
- [Formal Verification & Defect Ledger](formal_verification.md)

---

## 1. System Prerequisites

### 1.1 Target Architecture & Platform
- **Primary Target Triple**: `x86_64-pc-windows-msvc` (also `x86_64-pc-windows-gnu`)
- **Host Operating System**: Windows 10, Windows 11, or Windows Server (x86_64)
- **CPU Requirements**: 64-bit x86 (`rdtsc`, `cpuid`, `lfence`, TEB `gs:[0x08]`/`gs:[0x10]`/`gs:[0x60]`)
- **Non-Windows Targets**: Core cryptographic verification (`verification.rs`), `environment.rs`, and `Protector` verification APIs compile under `#[cfg(not(target_os = "windows"))]` for cross-platform library testing, while Windows-specific anti-debug, VEH, PE `.text` sharding, and anti-dump subsystems are `#[cfg(target_os = "windows")]`.

### 1.2 Toolchain & Dependencies
- **Rust Compiler**: Stable Rust Edition 2021 (1.70+)
- **MSVC Build Tools**: Visual Studio 2019/2022 C++ Build Tools + Windows 10/11 SDK
- **Crate Dependencies (`Cargo.toml`)**:
  ```toml
  [package]
  name = "fuckDebug"
  version = "0.4.5"
  edition = "2021"
  build = "build.rs"

  [dependencies]
  windows = { version = "0.51", features = [
      "Win32_Foundation",
      "Win32_System_Memory",
      "Win32_System_Diagnostics_Debug",
      "Win32_System_ProcessStatus",
      "Win32_Storage_FileSystem",
      "Win32_System_LibraryLoader",
      "Win32_Security",
      "Win32_System_Kernel",
      "Win32_System_Threading",
      "Win32_System_Diagnostics_ToolHelp",
      "Win32_Security_WinTrust",
      "Win32_Security_Cryptography",
      "Win32_Security_Cryptography_Catalog",
      "Win32_Security_Cryptography_Sip",
      "Win32_System_Pipes",
      "Win32_System_IO",
      "Win32_System_SystemInformation",
      "Win32_System_WindowsProgramming",
  ] }
  ```
  `Win32_System_Diagnostics_Debug` provides the guardian's debugging surface (`DebugActiveProcess`, `DebugSetProcessKillOnExit`, `WaitForDebugEvent`, `ContinueDebugEvent`); `Win32_System_Pipes` / `Win32_System_IO` provide the shared-memory mapping and events used for the lease; `Win32_System_SystemInformation` provides `QueryUnbiasedInterruptTime` and boot/creation timestamps.
  All cryptographic primitives (`sha256`, `hmac_sha256`, `derive_domain_key`, `sha256_ctr_xor`, `constant_time_eq`) are implemented in pure Rust `std` with **zero** extra external dependencies, keeping builds deterministic and offline-friendly.

---

## 2. Package Identity & Aliasing

Configure a lowercase alias in downstream `Cargo.toml` manifests to avoid `non_snake_case` warnings:

```toml
[dependencies]
fdebug = { package = "fuckDebug", path = "../fdebug" }
```

The crate also defines a non-default `testing` feature (`[features] testing = []` in `Cargo.toml`) that exposes test-only hooks such as `reset_trip_latch_for_tests()` / `set_trip_latch_for_tests()` in `global_state.rs`. Only `verification_suite` enables it (`fuckDebug = { path = "..", features = ["testing"] }`); **never enable it in a shipped build**, as it would expose a way to clear the one-way poison trip latch.

---

## 3. Release Hardening, `DIAGNOSTIC_MODE`, and Metadata Minimization

### 3.1 `[profile.release]` Hardening (`Cargo.toml`)

`Cargo.toml` configures aggressive release hardening while keeping `[profile.dev]` and `[profile.test]` unwinding intact for `cargo test`:

```toml
[profile.release]
opt-level = 3
lto = "thin"
panic = "abort"
strip = "symbols"
```

- **`panic = "abort"` & `strip = "symbols"`**: Eliminates unwinding tables and debug symbol tables from shipped `.exe` binaries.
- **Panic-Location String Elimination**: Production code in `tiny_vm.rs`, `enhanced_veh.rs`, and `pe_integrity.rs` uses bounds-checked `.get(...)` / `LTP_MAP.get_or_init(...)` instead of `.expect(...)` or unchecked indexing so `rustc` does not embed source-file panic strings (`src\protector\tiny_vm.rs`, `src\protector\enhanced_veh.rs`) in release `.rdata`.

### 3.2 `DIAGNOSTIC_MODE` Default (`false` in Release)

In `src/protector/global_state.rs`:

```rust
pub static DIAGNOSTIC_MODE: AtomicBool = AtomicBool::new(cfg!(debug_assertions));
```

- In **Debug builds**, `DIAGNOSTIC_MODE` starts as `true`, allowing `TRIGGERED_CHECKPOINTS`, `tiny_vm::get_opcode_name`, `tiny_vm::get_error_message`, and `src/main.rs` `[DEBUG]` diagnostics / `crash.log` to assist development.
- In **Release builds**, `DIAGNOSTIC_MODE` defaults to `false`, suppressing checkpoint logging and `crash.log` creation. `get_opcode_name` / `get_error_message` are additionally `#[cfg(any(debug_assertions, test))]`-gated, so the opcode-name oracle is **absent** from release binaries entirely (not merely returning empty strings) and cannot be re-enabled by patching `DIAGNOSTIC_MODE`. You can toggle `DIAGNOSTIC_MODE` at runtime via `global_state::set_diagnostic_mode(enabled)` only in controlled internal test builds.

### 3.3 Decoy & Anti-Dump `.rdata` Hygiene

- `decoy_system.rs` removes `#[no_mangle]` from internal decoy probes and routes internal checks through compile-time FNV-1a hashes (`const_fnv1a_bytes`), keeping plaintext function names (`check_kernel_debugger`, `is_process_being_debugged`, `anti_tamper_validation`) out of `.rdata`.
- `anti_dump.rs` populates `PAGE_GUARD` decoy pages with runtime PRNG-synthesized opaque bytes derived from `get_kuser_shared_entropy()` rather than static plaintext decoy strings.

### 3.4 Offline Provisioning Workflow

Do **not** embed raw secrets or call `SecretCommitment::from_secret` / `seal_with_secret` with literal secrets inside release binaries. Generate `SecretCommitment` (`expected_digest`) and `StaticSealedPayload` (`ciphertext`, `tag`) in a separate offline provisioning tool and embed only the precomputed `const` byte arrays into your protected binary source before running `cargo build --release`.

---

## 4. Build-Time Entropy Engine (`build.rs`)

`build.rs` emits **three** artifacts:

1. `$OUT_DIR/dynamic_seed.rs` - a non-zero `u32` literal (`BUILD_TIME_SEED`) imported into `src/protector/seed_orchestrator.rs` as Shard 1 of `hardened_recompose(b, h, p)`:
   1. Queries nanosecond `SystemTime` since `UNIX_EPOCH`.
   2. Mixes high/low 32-bit slices, `current_dir()`, `PROFILE`, and `CARGO_MANIFEST_DIR`.
   3. Applies fallback `0x9A3F_C5D7` if the resulting seed is `0`.

2. `$OUT_DIR/dynamic_seed128.rs` - the **128-bit build secret** (two `u64` halves) that is the root of the string-obfuscation key schedule (`tiny_vm::BUILD_TIME_SECRET_U128`):
   1. Draws 128 bits from the **OS CSPRNG** - `RtlGenRandom` (`SystemFunction036`, advapi32) on Windows, `/dev/urandom` on unix. A CSPRNG is used deliberately: a timestamp is guessable, so widening the key type while keeping a clock-derived seed would leave the effective key space far below the nominal 128 bits.
   2. Falls back to a time/pid/ASLR mix only if the OS CSPRNG is unavailable (normalized through SplitMix64 so the constant still has the right shape).
   3. Can be pinned for reproducible builds or test vectors via `FDEBUG_BUILD_SECRET128` (hex, up to 32 digits). An invalid value is a hard build error so a typo cannot silently downgrade the entropy.
   4. Is regenerated per build: two consecutive builds of the same tree produce unrelated secrets.

3. `$OUT_DIR/source_digest.rs` - the **128-bit build-time source tree digest** (two `u64` halves imported into `src/protector/build_identity.rs` as `SOURCE_TREE_DIGEST`) computed over `src/` so binaries carry an auditable `"built from what"` identity alongside Authenticode `"built by whom"`.

All three artifacts rerun on changes to `build.rs`, `src/protector/tiny_vm.rs`, or `src` (`cargo:rerun-if-changed=src`), and `FDEBUG_BUILD_SECRET128` updates.

### Customizing `build.rs` for Deterministic CI Seeds

```rust
// Optional build.rs customization for reproducible builds
fn select_seed() -> Option<u32> {
    let seed_str = std::env::var("FDEBUG_BUILD_SEED").ok()?;
    u32::from_str_radix(seed_str.trim_start_matches("0x"), 16).ok()
}
```

---

## 5. Build & Verification Commands

All test suites must execute single-threaded (`--test-threads=1`) due to shared process-wide atomics (`SUSPICION_SHARDS`, `POISON_SEED`, `GLOBAL_STATE_INITIALIZED`):

```powershell
# Formatting & lints
cargo fmt --check
cargo clippy --all-targets
cargo fmt --manifest-path verification_suite/Cargo.toml --check
cargo clippy --manifest-path verification_suite/Cargo.toml --lib

# Build release binaries & examples
cargo build --release
cargo build --examples
cargo build --release --example crackme

# Run root & verification_suite tests (single-threaded)
cargo test -- --test-threads=1
cargo test --manifest-path verification_suite/Cargo.toml --lib -- --test-threads=1
cargo test --manifest-path verification_suite/Cargo.toml --test e2e_hardening_suite -- --test-threads=1

# Guardian proofs (lease, key binding, end-to-end watchdog)
cargo test --manifest-path verification_suite/Cargo.toml --test defect_guardian_lease -- --test-threads=1
cargo test --manifest-path verification_suite/Cargo.toml --test defect_guardian_binding -- --test-threads=1
cargo test --manifest-path verification_suite/Cargo.toml --test defect_guardian_api -- --test-threads=1
cargo test --manifest-path verification_suite/Cargo.toml --test defect_guardian_watchdog_e2e -- --test-threads=1
```

> The end-to-end guardian tests spawn real processes and attach a real debug port. They require a normal interactive Windows session: they are skipped or degrade to `Unwitnessed` under restrictive CI sandboxes, and they must not be run concurrently with any other debugger attached to the test binary.

### Build Artifacts Layout

```text
target/
|-- debug/
|   |-- fuckDebug.exe
|   `-- examples/crackme.exe
`-- release/
    |-- fuckDebug.exe             # Stripped symbols, panic=abort, DIAGNOSTIC_MODE=false
    `-- examples/crackme.exe      # Plain integration reference (license gate)
```

---

## 6. Troubleshooting

- **`non_snake_case` warning**: Alias `fdebug = { package = "fuckDebug", ... }` in `Cargo.toml` or add `#![allow(non_snake_case)]`.
- **`LNK1181: cannot open input file 'kernel32.lib'`**: Run from an x64 Native Tools / Developer Command Prompt with Windows 10/11 SDK installed.
- **Parallel test flakiness**: Always pass `-- --test-threads=1` or set `$env:RUST_TEST_THREADS = "1"`.
- **Stale `OUT_DIR` cache**: Run `cargo clean` if incremental build artifacts retain outdated `$OUT_DIR/dynamic_seed.rs`, `dynamic_seed128.rs`, or `source_digest.rs`.

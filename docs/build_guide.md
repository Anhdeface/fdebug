# Build Guide

This guide details the build process, compilation prerequisites, build-time entropy engine, profile behaviors, and troubleshooting steps for `fuckDebug` (version 0.3.0).

Related documentation:
- [Architecture Specification](architecture.md)
- [Public API Reference](api_reference.md)
- [Integration Guide](integration_guide.md)
- [Formal Verification & Defect Ledger](formal_verification.md)

---

## 1. System Prerequisites

`fuckDebug` is engineered specifically for user-mode execution on 64-bit Windows platforms. Building the crate requires specific hardware architecture, compiler toolchains, and operating system SDK dependencies.

### 1.1 Target Architecture & Platform

- Target Triple: `x86_64-pc-windows-msvc`
- Host Operating System: Windows 10, Windows 11, or Windows Server (x86_64)
- CPU Architecture: 64-bit x86 (AMD64 / Intel 64) with support for:
  - Timestamp counters via `rdtsc` instruction
  - Hardware CPUID instruction via `cpuid`
  - Memory fences via `lfence`
  - 64-bit Thread Environment Block (TEB) addressing via segment register `gs`

NOTE: Non-Windows platforms (Linux, macOS) and 32-bit Windows (`i686`) are unsupported due to direct dependencies on 64-bit Windows TEB structures (`gs:[0x60]` for PEB, `gs:[0x08]` / `gs:[0x10]` for stack limits), Win32 Vectored Exception Handling (`AddVectoredExceptionHandler`), and x86_64 indirect syscall calling conventions.

### 1.2 Toolchain & Compiler

- Rust Compiler: Stable Rust edition 2021 (rustc 1.70.0 or higher; verified on rustc 1.99.0)
- Microsoft Visual C++ (MSVC) Build Tools:
  - Visual Studio 2019 or 2022 Build Tools (or Visual Studio Community/Professional/Enterprise)
  - Workload: "Desktop development with C++"
  - Components:
    - MSVC v142 or v143 x64/x86 build tools (`link.exe`)
    - Windows 10 SDK (10.0.19041.0+) or Windows 11 SDK (10.0.22000.0+)
- Linker: Microsoft Linker (`link.exe`) provided by the MSVC build tools

### 1.3 Crate Dependencies & Linkage

The crate defines its package metadata in `Cargo.toml`:

```toml
[package]
name = "fuckDebug"
version = "0.3.0"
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
] }
lazy_static = "1.4"
```

The `windows` crate (version 0.51.1 resolved via `windows-targets 0.48.5`) dynamically binds required Win32 subsystem imports, linking against system libraries including `kernel32.dll`, `ntdll.dll`, `psapi.dll`, and `advapi32.dll`.

---

## 2. Package Identity and Crate Naming

The official package identifier registered in `Cargo.toml` is `fuckDebug`.

### 2.1 Importing in Downstream Crates

When consuming the crate directly from source or path dependencies:

```toml
[dependencies]
fuckDebug = { path = "../fdebug" }
```

In source code, symbols are imported from the `fuckDebug` namespace:

```rust
use fuckDebug::protector::{setup_anti_debug, get_dynamic_seed, Protector};
```

### 2.2 Cargo Package Aliasing

Downstream projects wishing to use the clean project moniker `fdebug` can configure a package alias in their `Cargo.toml`:

```toml
[dependencies]
fdebug = { package = "fuckDebug", path = "../fdebug" }
```

This configuration permits clean standard imports in consumer code:

```rust
use fdebug::protector::{setup_anti_debug, get_dynamic_seed, Protector};
```

---

## 3. Build-Time Entropy Engine (`build.rs`)

The `build.rs` script executes during the Cargo build process prior to Rust source compilation. It functions as the generator for Shard 1 (`BUILD_TIME_SEED`) of the three-shard entropy architecture.

### 3.1 Execution Flow

```
[cargo build]
      |
      v
[build.rs execution]
      |-- 1. Query nanosecond timestamp (SystemTime)
      |-- 2. Mix high and low 32-bit timestamp slices
      |-- 3. Ingest current directory bytes (rotate_left(7) + wrapping_add)
      |-- 4. Ingest build profile string bytes (wrapping_add)
      |-- 5. Ingest manifest path bytes (rotate_right(5) ^ byte)
      |-- 6. Apply fallback 0x9A3F_C5D7 if seed is zero
      |-- 7. Write "0x{:08X}u32" to $OUT_DIR/dynamic_seed.rs
      v
[rustc compilation]
      |-- Includes $OUT_DIR/dynamic_seed.rs in seed_orchestrator.rs:104
      v
[Target Binary] (Embeds unique Shard 1 seed constant)
```

### 3.2 Build Script Code Breakdown

The default implementation in `build.rs` is structured as follows:

```rust
use std::env;
use std::fs::File;
use std::io::Write;
use std::path::Path;

fn main() {
    let dynamic_seed = generate_random_seed_u32();

    let out_dir = env::var_os("OUT_DIR").expect("OUT_DIR environment variable must be set");
    let dest_path = Path::new(&out_dir).join("dynamic_seed.rs");

    let mut f = File::create(&dest_path).expect("Failed to create dynamic_seed.rs in OUT_DIR");
    writeln!(f, "0x{:08X}u32", dynamic_seed).expect("Failed to write seed literal");

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/protector/tiny_vm.rs");
}
```

Cargo rerun directives ensure that the build script is re-executed whenever `build.rs` itself or `src/protector/tiny_vm.rs` undergoes modification.

### 3.3 Entropy Sources in `generate_random_seed_u32()`

The seed derivation function gathers multiple orthogonal environmental inputs:

```rust
fn generate_random_seed_u32() -> u32 {
    use std::time::{SystemTime, UNIX_EPOCH};

    // 1. Nanosecond timestamp since UNIX epoch
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("System clock drifted before UNIX epoch")
        .as_nanos();

    // Extract low 32 bits
    let mut seed = (now & 0xFFFFFFFF) as u32;

    // 2. Mix high-order bits
    seed ^= (now >> 32) as u32;

    // 3. Current working directory path bytes
    if let Ok(pwd) = env::current_dir() {
        let h = pwd.to_string_lossy().bytes().fold(0u32, |acc, b| {
            acc.rotate_left(7).wrapping_add(b as u32)
        });
        seed ^= h;
    }

    // 4. Cargo build profile ("debug" or "release")
    if let Ok(profile) = env::var("PROFILE") {
        seed ^= profile.bytes().fold(0u32, |acc, b| acc.wrapping_add(b as u32));
    }

    // 5. Cargo manifest directory path bytes
    if let Ok(manifest) = env::var("CARGO_MANIFEST_DIR") {
        let h = manifest.bytes().fold(0u32, |acc, b| {
            acc.rotate_right(5) ^ (b as u32)
        });
        seed ^= h;
    }

    // 6. Non-zero fallback assurance
    if seed == 0 {
        seed = 0x9A3F_C5D7;
    }

    seed
}
```

### 3.4 Integration in Source Code

The generated file `$OUT_DIR/dynamic_seed.rs` contains a single line with a Rust literal:

```rust
0x3E8A1F04u32
```

In `src/protector/seed_orchestrator.rs` (lines 104-105), this file is imported directly as an expression constant:

```rust
const BUILD_TIME_SEED: u32 = include!(concat!(env!("OUT_DIR"), "/dynamic_seed.rs"));
```

This constant serves as variable `b` in the Asymmetric 3-Pipeline ARX Shard Recomposition:

```
s1_a = (b.rotate_left(1)).wrapping_add(0x61C88647)
s1   = (s1_a ^ ((s1_a >> 15) << 1)).wrapping_mul(0xC2B2AE35)
s2_a = (h ^ 0x85EBCA6B).wrapping_mul(0x9E3779B9)
s2   = (s2_a ^ ((s2_a >> 16) << 1)).wrapping_mul(0xC2B2AE35)
p0   = p ^ (p >> 1)
s3_a = (p0.rotate_left(14)).wrapping_add(0xC2B2AE35)
s3   = (s3_a ^ ((s3_a >> 15) << 1)).wrapping_mul(0x61C88647)
combined   = (s1 ^ s2).wrapping_add(s3)
recomposed = combined ^ (combined >> 16)
```

Where:
- `b` = `BUILD_TIME_SEED` (Shard 1 from `build.rs`)
- `h` = Hardware CPUID entropy fingerprint (Shard 2 from `hardware_entropy.rs`)
- `p` = PE `.text` section checksum hash (Shard 3 from `pe_integrity.rs`)

### 3.5 Custom Entropy Injection Patterns

Developers requiring deterministic seeds for regression testing, continuous integration, or proprietary entropy sources can customize `build.rs` using the following patterns.

#### Pattern A: Deterministic Seed via Environment Variable (CI/CD)

For reproducible automated testing or continuous integration builds where binary hashes or dynamic keys must remain deterministic:

```rust
// build.rs
fn main() {
    let dynamic_seed = if let Ok(seed_str) = env::var("FDEBUG_BUILD_SEED") {
        u32::from_str_radix(seed_str.trim_start_matches("0x"), 16)
            .expect("Invalid FDEBUG_BUILD_SEED hex format. Expected 0xXXXXXXXX")
    } else {
        generate_random_seed_u32()
    };

    let out_dir = env::var_os("OUT_DIR").unwrap();
    let dest_path = std::path::Path::new(&out_dir).join("dynamic_seed.rs");
    std::fs::write(&dest_path, format!("0x{:08X}u32\n", dynamic_seed)).unwrap();

    println!("cargo:rerun-if-env-changed=FDEBUG_BUILD_SEED");
    println!("cargo:rerun-if-changed=build.rs");
}
```

Execution example:
```powershell
$env:FDEBUG_BUILD_SEED = "0x12345678"
cargo build --release
```

#### Pattern B: Ingesting External Cryptographic Secret

To mix external keying material or deployment secrets into the binary seed:

```rust
// build.rs
fn generate_seed_with_secret() -> u32 {
    let mut seed = generate_random_seed_u32();

    if let Ok(secret) = env::var("DEPLOYMENT_SECRET") {
        let secret_hash = secret.bytes().fold(0u32, |acc, b| {
            acc.rotate_left(11).wrapping_add(b as u32 ^ 0x9E3779B9)
        });
        seed ^= secret_hash;
    }

    if seed == 0 {
        seed = 0x9A3F_C5D7;
    }
    seed
}
```

#### Pattern C: VCS Git Commit Hash Binding

To ensure that every Git commit produces a unique seed while remaining reproducible for a given commit:

```rust
// build.rs
use std::process::Command;

fn get_git_commit_seed() -> Option<u32> {
    let output = Command::new("git")
        .args(&["rev-parse", "HEAD"])
        .output()
        .ok()?;

    if output.status.success() {
        let hash_str = String::from_utf8_lossy(&output.stdout);
        let fold = hash_str.trim().bytes().fold(0u32, |acc, b| {
            acc.wrapping_mul(31).wrapping_add(b as u32)
        });
        Some(fold)
    } else {
        None
    }
}
```

---

## 4. Compilation and Build Profiles

`fuckDebug` exhibits differing behavioral semantics depending on whether it is compiled under the `debug` or `release` Cargo profile.

### 4.1 Profile Feature Matrix

| Property | Debug Profile (`cargo build`) | Release Profile (`cargo build --release`) |
|---|---|---|
| `cfg!(debug_assertions)` | Evaluates to `true` | Evaluates to `false` |
| `detect_build_mode()` | Returns `"debug"` | Returns `"release"` |
| Suspicion Penalty Scaling | Halved: `amount /= 2` (min 1) | Unmodified (full points added) |
| Checkpoint 0 Escalation | `DetectionSeverity::Low` (10 pts) | `DetectionSeverity::Medium` (30 pts) |
| Checkpoint 3 Escalation | `DetectionSeverity::Low` (10 pts) | `DetectionSeverity::Medium` (30 pts) |
| Inline Assembly Optimization | Unoptimized frame overhead | Inlined, zero-cost register allocation |
| Volatile Scrubbing (`SecureBuffer`) | Inlined memory fence active | Inlined memory fence active |
| Indirect Syscall Stubs | 64-byte frame allocated | 64-byte frame allocated, shadow scrubbed |

### 4.2 Suspicion Penalty Halving in Debug Mode

In `src/protector/global_state.rs` (lines 681-686), the suspicion accumulator evaluates the current build profile during every `add_suspicion` invocation:

```rust
// Reduce suspicion scores by 50% in debug builds
if detect_build_mode() == "debug" {
    amount /= 2;
    if amount == 0 { amount = 1; } // Always add at least 1 if severity was > 0
}
```

Where `detect_build_mode()` is defined as:

```rust
fn detect_build_mode() -> &'static str {
    if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    }
}
```

Additionally, in `src/protector/anti_debug.rs` (lines 776-782 and 975-981), checkpoint detections verify `is_safe_development_environment()`:

```rust
if is_safe_development_environment() {
    add_suspicion_at(DetectionSeverity::Low, 0);   // 10 points (halved to 5)
} else {
    add_suspicion_at(DetectionSeverity::Medium, 0); // 30 points
}
```

This mechanism prevents normal development and testing workflows (such as running under IDE debuggers or cargo test runners) from rapidly exceeding the 100-point silent poisoning threshold.

### 4.3 Cargo Verification Commands

To verify compilation and check for errors across the workspace without generating final binaries:

```powershell
# Check root library and binary targets
cargo check

# Check all example integration binaries
cargo check --examples

# Check verification sub-workspace
cargo check --manifest-path verification_suite/Cargo.toml
```

### 4.4 Build Artifacts Structure

Standard compilation produces artifacts in the `target/` directory:

```
target/
|-- debug/
|   |-- build/
|   |   \-- fuckDebug-<hash>/
|   |       \-- out/
|   |           \-- dynamic_seed.rs    # Generated 32-bit seed literal
|   |-- fuckDebug.exe                  # Main standalone executable
|   \-- libfuckDebug.rlib              # Compiled library archive
\-- release/
    |-- build/
    |   \-- fuckDebug-<hash>/
    |       \-- out/
    |           \-- dynamic_seed.rs
    |-- fuckDebug.exe
    \-- libfuckDebug.rlib
```

---

## 5. Troubleshooting & Diagnostics

This section covers common compilation issues, toolchain warnings, and linker errors encountered during compilation.

### 5.1 Crate Naming Lint (`non_snake_case`)

#### Diagnostic Message

```text
warning: crate `fuckDebug` should have a snake case name
  |
  = help: convert the identifier to snake case: `fuck_debug`
  = note: `#[warn(non_snake_case)]` (part of `#[warn(nonstandard_style)]`) on by default
```

#### Cause

The Rust compiler (`rustc`) enforces standard naming conventions recommending snake_case identifiers for crates and modules. The package name `fuckDebug` uses camelCase.

#### Resolution

This warning does not affect compilation or runtime behavior. To suppress this warning in a consumer application, configure `Cargo.toml` with package aliasing:

```toml
[dependencies]
fdebug = { package = "fuckDebug", path = "..." }
```

Alternatively, allow the naming lint at the crate root of consumer code:

```rust
#![allow(non_snake_case)]
```

### 5.2 Windows API Linkage Failures

#### Diagnostic Message

```text
error: linking with `link.exe` failed: exit code: 1181
  = note: LINK : fatal error LNK1181: cannot open input file 'kernel32.lib'
```

#### Cause

The MSVC linker `link.exe` cannot locate standard Windows SDK import libraries. This occurs when compiling from a shell environment that lacks Visual Studio environment variables or when the Windows 10/11 SDK component is missing.

#### Resolution

1. Open Visual Studio Installer.
2. Select "Modify" on your Visual Studio or Build Tools installation.
3. Ensure "Windows 10 SDK" or "Windows 11 SDK" is checked under "Desktop development with C++".
4. Execute the build from a "Developer Command Prompt for VS" or "x64 Native Tools Command Prompt", or ensure that `rustup default stable-x86_64-pc-windows-msvc` is configured.

### 5.3 Target Platform Incompatibility

#### Diagnostic Message

```text
error[E0425]: cannot find value `gs` in this scope
error: inline assembly is not supported on this target
```

#### Cause

Attempting to compile the project on non-Windows hosts (Linux, macOS) or targeting non-x86_64 architectures (e.g. `aarch64-pc-windows-msvc` or `i686-pc-windows-msvc`).

#### Resolution

Ensure the active Rust target triple is set to `x86_64-pc-windows-msvc`:

```powershell
rustup target add x86_64-pc-windows-msvc
rustup default stable-x86_64-pc-windows-msvc
cargo build --target x86_64-pc-windows-msvc
```

### 5.4 Test Suite Concurrency Hazard

#### Diagnostic Message

Running `cargo test` in `verification_suite` without flags fails with panics in property tests:

```text
test bolero_harnesses::test_seed_orchestrator::prop_seed_orchestrator_caching_and_u8_compression ... FAILED
test bolero_harnesses::test_global_state::prop_additive_scattering_conservation_math ... FAILED
```

#### Cause

`fuckDebug` maintains global static atomics (`POISON_SEED`, `GLOBAL_STATE_INITIALIZED`, `SUSPICION_SHARDS`, `LAST_VM_HEARTBEAT`). Running tests in parallel across multi-core systems causes concurrent thread interference across tests.

#### Resolution

Always run test suites in single-threaded mode:

```powershell
cargo test --manifest-path verification_suite/Cargo.toml --lib -- --test-threads=1
```

Or set the environment variable:

```powershell
$env:RUST_TEST_THREADS = "1"
cargo test --manifest-path verification_suite/Cargo.toml --lib
```

---

## 6. Build Best Practices

### DO:

- DO run `cargo check` after modifying `build.rs` to verify that `$OUT_DIR/dynamic_seed.rs` is generated properly.
- DO specify `--test-threads=1` whenever executing tests that interact with global state or seed orchestration.
- DO verify that release builds use `cargo build --release` so that full compiler optimizations and inlining are applied to ARX mixing functions and indirect syscall routines.
- DO inject deterministic seeds via `FDEBUG_BUILD_SEED` when reproducible builds are required in continuous integration.

### DON'T:

- DON'T commit static seed files or environment secrets containing seeds into public version control.
- DON'T cross-compile to Linux or macOS targets; runtime features rely strictly on Windows x86_64 system internals.
- DON'T hardcode static seeds into source code; always rely on `get_dynamic_seed()` and `build.rs` to maintain binary polymorphism.
- DON'T delete `OUT_DIR` manually during an incremental build without running `cargo clean`, as compiler caches may retain invalid path references.

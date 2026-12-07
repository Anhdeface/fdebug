# fuckDebug Integration Guide

Practical architectural patterns, implementation strategies, and testing requirements for integrating crate `fuckDebug` (version 0.3.0) into Windows x86_64 software.

---

## 1. Crate Setup and Dependency Configuration

### 1.1 Cargo Configuration

The crate is published under the canonical package name `fuckDebug`. Depending on internal codebase conventions, applications can import it directly or establish an alias such as `fdebug`.

#### Direct Dependency
```toml
# Cargo.toml
[dependencies]
fuckDebug = "0.3.0"
```

#### Aliased Dependency (Recommended)
```toml
# Cargo.toml
[dependencies]
fdebug = { package = "fuckDebug", version = "0.3.0" }
```

### 1.2 Platform and Toolchain Prerequisites
- **Target Operating System**: Windows (strictly x86_64).
- **Target Architecture**: `x86_64-pc-windows-msvc` or `x86_64-pc-windows-gnu`.
- **Rust Edition**: 2021 (Rust compiler 1.70+ recommended).
- **Feature Flags**: There are no optional Cargo feature flags; all core components (anti-dump, seed orchestrator, PE integrity, and decentralized state) compile unconditionally.

---

## 2. Architectural Integration Patterns

Traditional software protection relies on active detection followed by immediate termination (`exit(0)` or crash). This pattern creates distinct binary patch points: an analyst identifies the termination instruction, inverts the preceding jump (`JZ` -> `JNZ` or `NOP`), and neutralizes the protection.

`fuckDebug` implements a **Silent Failure and Mathematical Coupling** architecture. When a debugger, memory dumper, or code modification is detected, the engine avoids abrupt termination. Instead, it accumulates suspicion across 128 distributed memory shards, corrupts internal cryptographic tokens, and causes downstream application logic to produce subtly invalid outputs.

---

### Pattern A: In-Memory Payload Decryption and Execution via `SecureVault`

#### Problem
Secrets stored in plain memory (such as decryption keys, API credentials, or internal configuration tables) can be acquired by scanning virtual memory with utilities such as Process Hacker or dumping process address space via `MiniDumpWriteDump`.

#### Solution
Encapsulate sensitive values inside `SecureVault<T>`. Access to the inner payload requires proving runtime environment health via `vault.unlock(&protector, |secret, key| ...)`.

#### Mechanism
Under clean runtime conditions ($score = 0$, uncorrupted `POISON_SEED`), the `Protector` derives the canonical transformation key:
$$\text{transformation\_key} = \text{CANONICAL\_CLEAN\_TOKEN} = \text{0xAB363CF893823D04}$$

If detection sensors identify debugging artifacts or tampering, the threat score increases. The transformation key diverges non-linearly:
$$\text{key} = (\text{base\_key} + score) \lll (score \pmod{61}) \times \text{0x9E3779B97F4A7C15} \oplus \text{POISON\_SEED}$$

Because the caller's decryption logic relies on this key, any divergence causes decrypted data to become pseudorandom noise.

#### Code Implementation
```rust
use fuckDebug::protector::{setup_anti_debug, get_dynamic_seed, SecureVault};

pub struct DatabaseCredentials {
    pub connection_string: String,
    pub encryption_pin: u32,
}

pub fn access_database_credentials() {
    // 1. Reconstruct dynamic seed and initialize protector
    let seed = get_dynamic_seed();
    let protector = setup_anti_debug!(seed);

    // 2. Wrap sensitive data in SecureVault
    let vault = SecureVault::new(DatabaseCredentials {
        connection_string: String::from("Server=10.0.0.1;Database=prod;User=app;"),
        encryption_pin: 0x5A9C_12F0,
    });

    // 3. Unlock using the protector handle
    vault.unlock(&protector, |creds, transformation_key| {
        // Derive operational decryption key mathematically from transformation_key
        let operational_pin = creds.encryption_pin ^ (transformation_key as u32);
        
        // Under analysis or tampering, operational_pin evaluates to garbage,
        // causing downstream network authentication to fail silently.
        println!("Operational PIN derived: 0x{:08X}", operational_pin);
        println!("Accessing host: {}", creds.connection_string);
    });
}
```

---

### Pattern B: Silent Failure and Coupled Business Logic Corruption

#### Problem
If license validation or entitlement checks evaluate to a boolean expression (`if is_valid { ... }`), reverse engineers can patch the return register (`RAX = 1`) to bypass restrictions without understanding internal algorithms.

#### Solution
Bind business logic computations directly to the dynamic security token provided by `protector.run_coupled(|token| ...)`. If the environment is untrusted, the result is processed through the `Corruptible` trait, inducing controlled degradation.

#### Degradation Tiers
1. **Soft Corruption ($50 \le score \le 100$)**:
   - Introduces execution latency proportional to $(score - 50)^2$ milliseconds.
   - Constrained to a maximum delay of 50 milliseconds on the thread named `"main"` to prevent operating system Application Not Responding (ANR) popups.
2. **Hard Corruption ($score > 100$ or $(token \oplus \text{CANONICAL}) \neq 0$)**:
   - `String`: Transposes ASCII characters at index $token \pmod{len}$.
   - `Vec<u8>`: Increments byte at index $token \pmod{len}$.
   - `bool`: Inverts boolean state (`!self`).
   - `u32`: Perturbs value via `wrapping_add(token as u32)`.
   - `f64`: Applies scaling drift: $val \times (1.0 + token \times 0.0001)$.

#### Custom Domain Struct Implementation
```rust
use fuckDebug::protector::{setup_anti_debug, get_dynamic_seed, CoupledLogic, Corruptible};

#[derive(Debug, Clone)]
pub struct TransactionSettlement {
    pub account_id: u64,
    pub amount_cents: u64,
    pub is_approved: bool,
    pub authorization_hash: u32,
}

// Implement Corruptible to govern how business logic degrades under analysis
impl Corruptible for TransactionSettlement {
    fn corrupt_if_needed(mut self, token: u64) -> Self {
        // If token indicates an untrusted environment, mutate transaction details
        if token % 7 == 0 || token != fuckDebug::protector::CANONICAL_CLEAN_TOKEN {
            // Invert approval status
            self.is_approved = false;
            // Halve the settlement amount
            self.amount_cents = self.amount_cents / 2;
            // Corrupt authorization hash to invalidate accounting ledger
            self.authorization_hash ^= (token as u32);
        }
        self
    }
}

pub fn process_settlement(account: u64, requested_amount: u64) -> TransactionSettlement {
    let seed = get_dynamic_seed();
    let protector = setup_anti_debug!(seed);

    protector.run_coupled(|token| {
        // Calculations depend mathematically on the integrity of 'token'
        let clean_hash = ((account ^ requested_amount) as u32).wrapping_mul(0x9E3779B9);
        
        TransactionSettlement {
            account_id: account,
            amount_cents: requested_amount,
            is_approved: true,
            authorization_hash: clean_hash ^ ((token >> 32) as u32 ^ 0xAB363CF8),
        }
    })
}
```

---

### Pattern C: Anti-Dump and Memory Guard Traps

#### Problem
Automated dumping tools (e.g., Scylla, Dumpert, KsDumper) scan process memory ranges, reconstruct Portable Executable (PE) headers, and dump sections to disk to facilitate static disassembling in IDA Pro or Ghidra.

#### Solution
Initialize the memory stealth subsystem via `anti_dump::init_anti_dump()`. This arms passive guard-page decoys, obfuscates the PE header, and enforces indirect system call execution.

#### Subsystem Workflow
1. **Passive Decoy Allocations**:
   - `anti_dump::init_anti_dump()` allocates 4 distinct 4KB memory blocks using `VirtualAlloc`.
   - Each page is populated with synthetic decoy artifacts (such as fake PE signatures `MZ\x90...` or static key strings).
   - Pages are protected with `PAGE_READWRITE | PAGE_GUARD` and registered in the lock-free global table `DECOY_REGIONS`.
2. **Trap Activation**:
   - When a memory scanner or dumper attempts to read the decoy region, the processor triggers a `STATUS_GUARD_PAGE_VIOLATION` (`0x80000001`) exception.
   - The 5-phase Master VEH intercepts the exception before standard debuggers.
   - `anti_dump::handle_guard_page_violation()` detects that the fault address falls within a registered decoy slot.
   - The handler reprotects the page to `PAGE_NOACCESS` (quarantine) and records a high suspicion event (`DetectionSeverity::High`).
3. **Indirect Syscall Invocation**:
   - EDR systems and debuggers place user-mode hooks (inline `JMP` instructions) on `NtProtectVirtualMemory` in `ntdll.dll`.
   - `fuckDebug` dynamically parses the clean System Service Number (SSN) from `ntdll.dll` using `parse_ssn_from_stub()`, verifying that the stub contains no hook prefixes.
   - Calls are routed through an indirect `syscall` gadget (`0F 05`) within `ntdll.dll` using a 64-byte 16-aligned stack frame (`SYSCALL_STACK_RESERVED_BYTES = 0x40`). This avoids passing control through hooked function entries.
4. **Surgical PE Header Obfuscation**:
   - `erase_critical_headers()` alters `AddressOfEntryPoint` and `SizeOfImage` in the PE Optional Header.
   - The DOS header magic (`0x5A4D`) and NT Signature (`0x00004550`) are preserved to maintain compatibility with Windows structured exception handling (`.pdata` unwind tables).
5. **KUSER_SHARED_DATA Liveness Watchdog**:
   - Reads the lock-free 64-bit monotonic system time from `0x7FFE0014` in Windows `KUSER_SHARED_DATA`.
   - Compares the elapsed interval against `LAST_VM_HEARTBEAT`. If execution has been frozen or suspended by a debugger breakpoint for longer than 5 seconds (10 seconds under system load), it calls `trigger_silent_poisoning()`.

#### Code Implementation
```rust
use fuckDebug::protector::{setup_anti_debug, anti_dump, get_dynamic_seed, get_suspicion_score};

fn main() {
    // 1. Explicitly initialize anti-dump protection
    let anti_dump_active = anti_dump::init_anti_dump();
    println!("Anti-dump subsystem initialized: {}", anti_dump_active);

    // 2. Instantiate main protector
    let seed = get_dynamic_seed();
    let protector = setup_anti_debug!(seed);

    // 3. Periodic liveness check in critical loops
    // SAFETY: check_system_liveness_via_kuser reads user-mode KUSER_SHARED_DATA at 0x7FFE0014.
    unsafe {
        anti_dump::check_system_liveness_via_kuser();
    }

    // 4. Query current suspicion score
    let score = get_suspicion_score();
    println!("Current environment suspicion score: {}", score);
}
```

---

## 3. Real-World Examples Walkthrough

The repository includes four reference examples in the `examples/` directory.

### 3.1 `examples/stealth_system.rs`
- **Purpose**: Primary end-to-end integration reference.
- **Workflow**:
  1. Activates indirect syscalls, honeytrap guard pages, and PE header erasure via `anti_dump::init_anti_dump()`.
  2. Constructs the runtime protector using `setup_anti_debug!(seed)`.
  3. Demonstrates secure in-memory data storage and extraction using `SecureVault::new(secret_data)` and `vault.unlock(&protector, ...)`.
  4. Executes the KUSER watchdog liveness check via `anti_dump::check_system_liveness_via_kuser()`.
  5. Inspects aggregate threat scoring via `get_suspicion_score()`.
- **Execution Command**:
  ```powershell
  cargo run --release --example stealth_system
  ```

### 3.2 `examples/basic_protection.rs`
- **Purpose**: Demonstrates basic initialization and non-intrusive diagnostic checking.
- **Workflow**:
  - Initializes the engine using `setup_anti_debug!(seed)`.
  - Queries `protector.get_detection_details()` to inspect `details.score`.
  - NOTE: While `basic_protection.rs` demonstrates checking `details.score > 0`, production applications should avoid immediate branching on this condition. Instead, allow coupled logic to degrade silently.
- **Execution Command**:
  ```powershell
  cargo run --release --example basic_protection
  ```

### 3.3 `examples/guarded_logic.rs`
- **Purpose**: Reference implementation of silent data corruption applied to domain structures.
- **Workflow**:
  - Defines a struct `FinancialReport { revenue: f64, is_valid: bool }`.
  - Implements `Corruptible for FinancialReport`, which reduces `revenue` by 50% and sets `is_valid = false` if `token % 7 == 0`.
  - Executes calculation inside `protector.run_coupled(|token| ...)`.
- **Execution Command**:
  ```powershell
  cargo run --release --example guarded_logic
  ```

### 3.4 `examples/custom_vm_op.rs`
- **Purpose**: Conceptual developer tutorial for modifying TinyVM opcode dispatch.
- **CRITICAL NOTE ON EXTENSIBILITY**:
  - `custom_vm_op.rs` is **not an executable custom opcode demo or dynamic plugin API**.
  - TinyVM uses an internal, compile-time fixed 256-entry indirect threading dispatch table in `src/protector/tiny_vm.rs`.
  - Opcode dispatch cannot be extended dynamically at runtime through external crates. Adding opcodes requires modifying the `VmOp` enum and the `dispatch_table` directly in `src/protector/tiny_vm.rs`.
  - The file serves as an architectural documentation stub containing commented instructions. When executed, it prints informational text explaining this constraint.

---

## 4. Testing and Concurrency Requirements

### 4.1 Global Static Atomic Hazard

A critical architectural consideration when testing applications integrated with `fuckDebug` is that the library maintains **process-wide static state**:
- `POISON_SEED`: Global atomic u64 holding the irreversible poison state.
- `GLOBAL_STATE_INITIALIZED`: Global atomic boolean indicating shard readiness.
- `SUSPICION_SHARDS`: Global array of 128 atomic u32 values tracking Active and Decoy suspicion.
- `GLOBAL_INTEGRITY_HASH`: Global atomic u64 containing the SipHash-2-4 checksum.
- `DECOY_REGIONS`: Global array of 8 atomic pointer/size tuples tracking guard pages.
- `RECONSTRUCTED_SEED`: Global atomic u32 caching the reconstructed master seed.

### 4.2 Multi-Threaded Test Failure Mode

By default, the Cargo test runner (`cargo test`) executes integration tests concurrently across multiple worker threads within the same process:
1. Thread A executes a test that triggers an anti-debug probe or adds suspicion via `add_suspicion(DetectionSeverity::High)`.
2. The threat score is added to the shared `SUSPICION_SHARDS` array, and `POISON_SEED` may be perturbed.
3. Thread B concurrently executes a test asserting that a clean environment yields `get_suspicion_score() == 0` or that `transformation_key == CANONICAL_CLEAN_TOKEN`.
4. Because the shared static state has been modified by Thread A, Thread B observes non-zero suspicion or a poisoned token, causing test assertions to fail spuriously.

### 4.3 Mandatory Single-Thread Execution

To prevent cross-test interference and false-positive failures, **all integration tests, unit test suites, and CI pipelines MUST enforce single-thread execution**.

#### Option 1: Cargo Test Flag (Recommended)
```powershell
cargo test -- --test-threads=1
```

#### Option 2: Environment Variable
```powershell
$env:RUST_TEST_THREADS = "1"
cargo test
```

#### Option 3: Verification Suite Testing
When testing the formal verification sub-workspace:
```powershell
cargo test --manifest-path verification_suite/Cargo.toml --lib -- --test-threads=1
```

NOTE: In `verification_suite/run_verification.ps1`, Step 4 originally omitted `--test-threads=1`, which caused 7 bolero property tests to fail under multi-core environments. Running with `--test-threads=1` allows all 134 verification library tests to pass cleanly.

---

## 5. Operational Limitations and Threat Boundaries

When architecting software with `fuckDebug`, developers must recognize the technical boundaries inherent to user-mode protection:

1. **Ring 3 vs Ring 0 Boundary**:
   - `fuckDebug` operates entirely in Windows user mode (Ring 3).
   - It cannot prevent analysis by kernel-level debuggers (e.g., WinDbg connected via network/KDNET or serial COM), hypervisor-level tracing (e.g., Hyper-V, Intel VT-x EPT hooking), or Direct Memory Access (DMA) hardware probes.
2. **Administrative and SYSTEM Access**:
   - An adversary possessing local Administrator or `NT AUTHORITY\SYSTEM` privileges can inject kernel drivers, suspend processes via kernel interfaces, or strip user-mode memory protections.
3. **PE Header Constraints**:
   - Obfuscation of the PE header is intentionally surgical. The engine preserves the DOS header (`MZ` / `0x5A4D`) and the NT Signature (`0x00004550`) to avoid corrupting Windows Structured Exception Handling (SEH) unwind metadata in `.pdata`. Stripping these signatures completely would destabilize user-mode runtime execution.
4. **Hardware and Virtualization Timing Jitter**:
   - Heuristics relying on `RDTSC` and `QueryThreadCycleTime` can experience elevated cycle counts in cloud virtual machines or under extreme CPU load. To minimize false positives, the engine employs adaptive thresholding and reduces suspicion scores by 50% in debug builds.

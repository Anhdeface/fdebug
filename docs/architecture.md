# Architectural Specification: fdebug Protection Engine

## 1. Architectural Overview, Threat Model, and Defense Priority

The `fdebug` protection engine (Cargo package `fuckDebug` v0.4.5) is a user-mode software protection, cryptographic verification, and anti-analysis framework engineered for 64-bit Windows platforms (`x86_64-pc-windows-msvc` and `x86_64-pc-windows-gnu`, with portable `#[cfg(not(target_os = "windows"))]` compilation parity for core verification and environment modules).

### 1.1 Static-First Attacker Threat Model

Any security architecture for compiled native binaries must assume that an adversary conducts **100% static reverse engineering before executing the binary or attaching a debugger**:

```text
Attacker Workflow:
  [1] Static Inspection (Offline, Zero Execution)
        |-- PE headers, sections (.text, .rdata, .data)
        |-- String extraction near user-facing banners / errors
        |-- Xref tracing from strings to decision logic
        |-- Extraction of constants, masks, & immediates (e.g., key = MASK ^ BLOB)
        `-- Single-byte control-flow patch identification (sete / jz / jnz)
        |
        v  (Only if static recovery fails)
  [2] Dynamic Analysis (Runtime)
        |-- User-mode debuggers (x64dbg, WinDbg, IDA/Ghidra debuggers)
        |-- Memory dumpers (Scylla, ProcDump) & API hooks (Frida, Detours)
        `-- Hardware breakpoints, single-stepping, & instruction tracing
```

Static analysis completely bypasses dynamic defenses (`RDTSC`, `CPUID`, PEB flags, Vectored Exception Handlers, decoy guard pages, and runtime watchdogs) because the binary is never executed during step `[1]`. Consequently, `fdebug` enforces a **three-tier defense priority order**:

1. **Tier 1 â€” Non-Invertible Secrets & Authenticated Sealing (Primary)**:
   - Authorization checks evaluate candidate inputs using one-way RFC 2898 PBKDF2-HMAC-SHA256 (`derive_domain_key`) with `SecretCommitment::MIN_RECOMMENDED_ITERATIONS = 10_000` (recommended `>= 100_000` for human-memorable passphrases) and `>= 128`-bit secret entropy.
   - Strict domain separation ensures `.rdata` stores only the verification digest (`"fdebug:verify:v1" || context`) and authenticated ciphertext (`StaticSealedPayload` / `SealedPayload`), while the sealing/capability key (`"fdebug:seal:v1\0\0" || context`) exists **only** at runtime when derived from a valid candidate.
2. **Tier 2 â€” Lifecycle, Integrity Binding, and Algebraic Coupling (Secondary)**:
   - Verification covers 100% of `.text` shards and read-only file-backed PE sections via `pe_integrity::verify_all_shards_integrity()`, executes digest equality inside sponge-encrypted `TinyVM` (`verify_digest_via_vm`), and folds `combined_mask = vm_mask | integrity_mask | clean_mask` **branchlessly** into `capability_key` derivation.
   - Bypassing an `Err(...)` branch does not recover `capability_key`: downstream `unseal_authenticated`, `unseal_static`, and `derive_subkey` fail HMAC-SHA256 verification or yield corrupted subkeys. `derive_subkey` is additionally bound to a non-public `subkey_witness` pad (executed TinyVM path commitment + integrity/clean/vm masks + build identity + 128-bit CSPRNG build secret), so forcing `vm_mask` to 0 by patching/short-circuiting the VM pipeline destroys every derived subkey even though pre-sealed static payloads under unchanged `capability_key` keep working.
3. **Tier 3 â€” Dynamic Obfuscation & Anti-Analysis (Tertiary)**:
   - Master VEH, indirect syscalls, decoy traps, anti-dump header obfuscation, deterministic stream obfuscation, and 128-shard fail-poison telemetry impede *dynamic* debugging and patching.
   - A separate guardian process (Section 8.1) can hold the single debug port, which both blocks third-party debuggers and gives the kernel a kill-on-exit handle over the protected process. Its lease authenticates the guardian rather than merely observing it.
   - **Invariant**: Outer anti-debug and anti-VM layers **never** protect statically recoverable secrets.

### 1.2 The Five-Layer Concentric Runtime Engine

Supporting the Tier 1 verification core, the runtime defense engine operates across five concentric layers:

```text
+-----------------------------------------------------------------------------------+
| Layer 5: Distributed Global State & Silent Corruption (global_state.rs, mod.rs)   |
|   128 Atomic Shards (64 Active / 64 Decoy), Dynamic Pair Map, SipHash-2-4         |
|   Process-Bound Clean Token (expected_clean_token_for_process), MSB Poison Latch  |
+-----------------------------------------------------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| Layer 4: Virtual Execution Engine (TinyVM 3.0, tiny_vm.rs)                        |
|   256-Entry Indirect Threading V-Table, Logic-to-Physical (LTP) Permutation,      |
|   Dynamic Chaos Trap, 128-bit ARX Sponge Cipher, Configurable Anti-Trace Watchdog |
+-----------------------------------------------------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| Layer 3: Memory Stealth, Master VEH, and Anti-Dump (enhanced_veh.rs, anti_dump.rs)|
|   5-Phase Master VEH Pipeline, 1232-Byte Win32 CONTEXT ABI, TEB Stack Bounds,     |
|   Opaque Decoy Traps, Indirect Syscalls (0x40 Stack), KUSER Liveness Watchdog     |
+-----------------------------------------------------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| Layer 2: Seed Orchestration & Bijective Key Derivation (seed_orchestrator.rs)     |
|   Downward-Diffused 3-Pipeline ARX Shard Recomposition, Pure Bijective KDF,       |
|   Non-Linear 4-Stage u8 Projection, Lock-Free Atomic Caching, Monotonic Epochs    |
+-----------------------------------------------------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| Layer 1: Hardware & PE Anchoring (hardware_entropy.rs, pe_integrity.rs)           |
|   CPUID Fingerprinting, Serialized Monotonic RDTSC Fallback,                      |
|   Full-.text Sharded Checksumming (verify_all_shards_integrity), Early-Bird TLS   |
+-----------------------------------------------------------------------------------+
```

### 1.3 Fail-Poison Paradigm & Process-Specific Clean Tokens

Traditional fail-stop protections call `ExitProcess` or `abort()` upon detection, handing analysts a trivial backward slice to the check branch. `fdebug` uses a **fail-poison** architecture for runtime anomalies:

1. **Silent State Mutation**: Detection sensors scatter suspicion across 128 atomic shards and latch an irreversible MSB poison bit in `POISON_SEED`, `GLOBAL_ENCRYPTION_KEY`, and `GLOBAL_VIRTUAL_MACHINE_KEY`.
2. **Process-Specific Clean Token**: Rather than cancelling dynamic seeds down to a single compile-time constant, `expected_clean_token_for_process()` derives the unpoisoned execution token deterministically from immutable `BASE_SEED` via non-cancelling ARX and SplitMix64 mixing (`compute_runtime_token_from_state(score, poison)`).
3. **Mathematical Coupling**: Any non-zero suspicion or `POISON_SEED` mutation diverges runtime tokens non-linearly and flips `clean_mask != 0` inside `verify_commitment_coupled`, algebraically corrupting `VerifiedCapability::capability_key`.

---

## 2. Cryptographic Verification & Capability Sealing (`verification.rs`)

`src/protector/verification.rs` provides zero-dependency, pure-Rust cryptographic primitives and the coupled verification pipeline.

### 2.1 Primitives & Domain Separation

- **`sha256(data: &[u8]) -> [u8; 32]`**: FIPS 180-4 SHA-256.
- **`hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32]`**: RFC 2104 HMAC-SHA256 with volatile zeroization of key/pad buffers.
- **`derive_domain_key(salt, domain, secret, iterations) -> [u8; 32]`**: RFC 2898 PBKDF2-HMAC-SHA256 (`iterations.max(1)` rounds; `U_1 = HMAC(secret, salt || domain || 1u32.to_be_bytes())`, `U_j = HMAC(secret, U_{j-1})`, `T = U_1 ^ ... ^ U_c`).
- **`constant_time_eq` & `constant_time_eq_32`**: Branchless `black_box` XOR-OR digest comparisons.
- **`sha256_ctr_xor`**: Counter-mode stream cipher computing `SHA256(key || nonce || counter_le_u64)`.

Domain separation strictly isolates verification from capability sealing:

```text
Verification Digest (stored in .rdata inside SecretCommitment):
  expected_digest = PBKDF2-HMAC-SHA256(salt, "fdebug:verify:v1" || context, secret, iterations)

Capability / Sealing Key (NEVER stored in binary; derived at runtime from candidate):
  raw_seal_key    = PBKDF2-HMAC-SHA256(salt, "fdebug:seal:v1\0\0" || context, candidate, iterations)
```

Because `expected_digest` uses `"fdebug:verify:v1"`, reading `SecretCommitment` from `.rdata` reveals neither `secret` nor `raw_seal_key`.

### 2.2 Coupled Verification Pipeline (`verify_commitment_coupled`)

When `Protector::verify_secret(candidate, commitment)` executes (enforcing any configured Authenticode `SignaturePolicy` via `require_signer` first on Windows):

1. **Clean-State Mask (`clean_mask`)**: Evaluates `!is_environment_poisoned()`, `get_suspicion_score() <= 50`, `verify_global_detection_vector_integrity()`, `GLOBAL_ENCRYPTION_KEY == 0x42`, `GLOBAL_VIRTUAL_MACHINE_KEY == 0x42`, and `compute_runtime_token_from_state(score, poison) == expected_clean_token_for_process()`. With default `EnvironmentPolicy`, VM/CI/timing indicators never set `clean_mask`.
2. **100% `.text` & Read-Only Section Integrity (`integrity_mask`)**: Integrity binding is mandatory (`!commitment.integrity_bound` fails closed across all platforms). On Windows, `pe_integrity::verify_all_shards_integrity()` re-hashes **every** 1KB shard in `SHARD_TABLE` (cross-checking live memory against both init-time and fresh on-disk views across `.text` and read-only file-backed sections such as `.rdata`, `.pdata`, and `.reloc` over `virtual_size.max(size_of_raw_data)` bounded by `SizeOfImage`). Any mismatch arms `TRIP_LATCH`, poisons `POISON_SEED`, evolves `INTEGRITY_TOKEN`, and sets `integrity_mask = 1`.
3. **TinyVM Digest Verification (`vm_mask`, `vm_key_pad`)**: Computes `cand_digest = commitment.compute_candidate_digest(candidate)` and executes a sponge-encrypted `TinyVM` program (`verify_digest_via_vm` via `vm_execute_with_path_commitment`, passing `enforce_anti_trace = policy.enable_timing_checks`) that XOR-OR reduces all four `u64` lanes of `cand_digest` against `expected_digest` alongside `op_apply_hardware_key()` and a sentinel bound to `INTEGRITY_TOKEN` and `commitment_hash`. `vm_mask == 0` iff all 256 digest bits match and VM execution completes cleanly. The execution also returns a `vm_key_pad` derived from the rolling path commitment over every dispatched instruction plus `BUILD_TIME_SECRET_U128`, salt, and context, which is folded into the capability's non-public `subkey_witness` â€” forcing `vm_mask` to 0 cannot reproduce it.
4. **Branchless Algebraic Key Coupling**:
   ```text
   combined_mask = vm_mask | integrity_mask | clean_mask
   mask_active   = (((combined_mask | combined_mask.wrapping_neg()) >> 63) as u8).wrapping_neg()
   mask_digest   = sha256(&combined_mask.to_le_bytes())
   raw_seal_key[i] ^= mask_digest[i] & mask_active   // 0x00 if clean, 0xFF if tainted
   ```
   Temporary digests and key buffers are scrubbed via `write_volatile` + `compiler_fence(SeqCst)`.
5. **Typed Error Discrimination & Zeroized Capability**: Returns `Err(IntegrityTampered)`, `Err(RuntimeStatePoisoned)`, or `Err(InvalidCredential)` on non-zero masks, or `Ok(VerifiedCapability)` (non-`Copy`, non-`Clone`, `Drop`-zeroized with an x86_64 compiler/memory barrier; both `capability_key` and `subkey_witness` are scrubbed). Even if an attacker patches out a conditional jump after `verify_commitment_coupled`, the resulting `VerifiedCapability` holds a corrupted `capability_key` and fails `unseal_authenticated` / `unseal_static` HMAC-SHA256 verification, and its `subkey_witness`-bound `derive_subkey` outputs are likewise destroyed.

---

## 3. Decoupled, Opt-In Environment Policy (`environment.rs`)

`src/protector/environment.rs` isolates VM, cloud hypervisor, CI runner, driver blacklist, and timing probes from credential verification:

- **`EnvironmentPolicy::default()`**: Sets `enable_vm_detection`, `enable_ci_detection`, `enable_driver_blacklist`, `enable_timing_checks`, and `block_on_anomaly` all to `false`.
- **Lazy, Read-Only Probing**: `initialize_veh_protection()` no longer runs `checkpoint_hypervisor_detection()`, `checkpoint_timing_anomaly()`, `check_drivers()`, or `initialize_environment_detection()`. Calling `assess_environment(policy)` reads `CI`/`GITHUB_ACTIONS`/`GITLAB_CI`/`TF_BUILD`/`JENKINS_URL`/`BUILDKITE`/`CIRCLECI`/`TRAVIS`/`APPVEYOR`/`TEAMCITY_VERSION` (ignoring `"false"`/`"0"`) and read-only Windows hypervisor/driver/timing probes **without** mutating `SUSPICION_SHARDS` or `POISON_SEED`.
- **Heartbeat Timing Opt-In**: `Protector::heartbeat()` invokes `checkpoint_timing_anomaly()` and `check_system_liveness_via_kuser()` only when `self.policy.enable_timing_checks` is `true`.
- **Strict Error Separation**: `App::authorize` / `Protector::authorize` checks `policy.block_on_anomaly && assess_environment().any_anomaly()` first, returning `VerificationError::EnvironmentBlocked` cleanly distinct from `VerificationError::InvalidCredential`; the underlying `Protector::verify_secret` never blocks on VM/CI.

---

## 4. Layer 1: Hardware and PE Anchoring

Layer 1 (`hardware_entropy.rs`, `pe_integrity.rs`, `anti_debug.rs`, `build.rs`) anchors execution to hardware attributes and validates `.text` integrity.

### 4.1 CPUID Fingerprinting & Serialized Monotonic RDTSC Fallback
- `cpuid_helper` preserves callee-saved `RBX` via temporary register exchange (`mov {tmp}, rbx; cpuid; xchg {tmp}, rbx`) with `inout("ecx") 0u32` so `options(nomem, nostack)` holds strictly.
- Queries CPUID leaves `0x00000000` and `0x80000002..=0x80000004`, hashes via FNV-1a, and falls back on all-zero hypervisor buffers to `sample_serialized_rdtsc()` (pinned to CPU core 1, `lfence; rdtsc; lfence`, monotonic CAS loop against `LAST_TSC`).

### 4.2 Sharded PE `.text` Checksumming & Full-Section Verification
- `pe_integrity.rs` locates `.text` safely via `validate_pe_header_offsets` (bounds-checking `e_lfanew`, `magic == 0x20B`, `opt_size >= 240`, `num_sections in 1..=96`, and `headers_end <= size_of_headers`) and reserves a 1KB `.text$AAA` inert `NOP` anchor (`INERT_TEXT_ANCHOR`).
- `SHARD_TABLE` stores 32-bit FNV-1a hashes for every 1KB `.text` shard:
  - `heartbeat_check(seed)`: Re-hashes one shard per call and atomically evolves `INTEGRITY_TOKEN` via SplitMix64 (`evolve_token_match` / `evolve_token_mismatch`).
  - `verify_code_range_integrity(start_addr, len)`: Deterministically hashes every shard overlapping `[start_addr, start_addr + len)`. Used by `anti_debug::checkpoint_integrity_self_hash()` in addition to `_integrity_marker_start.._integrity_marker_end`.
  - `verify_all_shards_integrity()`: Deterministically hashes **100% of `.text` shards** (live memory vs. init-time disk vs. current disk) plus all read-only file-backed sections (`.rdata`, `.pdata`, `.reloc`, ... over `virtual_size.max(size_of_raw_data)` bounded by `SizeOfImage`) and folds them into a 64-bit integrity binding digest used by `VerifiedCapability` and `verify_commitment_coupled`.

### 4.3 Early-Bird TLS Callback (`.CRT$XLB`)
`tls_callback_entry` executes on `DLL_PROCESS_ATTACH` prior to `main()`, executing an encoded `TinyVM` `op_early_bird()` probe over `PEB.BeingDebugged` (`gs:[0x60] + 0x02`) and latching pre-init poisoning via `trigger_silent_poisoning()` if a debugger spawned the process.

---

## 5. Layer 2: Seed Orchestration and Bijective Key Derivation

`src/protector/seed_orchestrator.rs` combines Build Seed (`b` from `build.rs`), Hardware Entropy (`h`), and PE `.text` Hash (`p`) through **downward-diffused 3-pipeline ARX recomposition (`hardened_recompose`)**:

```text
s1_a = (b <<< 1) + 0x61C88647;       s1 = (s1_a ^ ((s1_a >> 15) << 1)) * 0xC2B2AE35
s2_a = (h ^ 0x85EBCA6B) * 0x9E3779B9; s2 = (s2_a ^ ((s2_a >> 16) << 1)) * 0xC2B2AE35
p0   = p ^ (p >> 1); s3_a = (p0 <<< 14) + 0xC2B2AE35; s3 = (s3_a ^ ((s3_a >> 15) << 1)) * 0x61C88647
S_combined = (s1 ^ s2) + s3 (mod 2^32);  S_recomposed = S_combined ^ (S_combined >> 16)
```

- **Bijective & Cancellation-Resistant**: Strictly bijective in each individual shard, eliminates zero-sum collapse (`hardened_recompose(0, 0, 0) = 0x76C324A8 != 0`), and breaks symmetric and MSB differential cancellations (`GAP-12`).
- **Fixed-Point-Free KDF**: `pure_bijective_kdf(x) = fmix32(x ^ 0x9E3779B9)` with exact algebraic inverse `inv_pure_bijective_kdf` (`f(0) = 0x92CA2F0E != 0`).
- **Non-Linear 8-Bit Projection**: `project_u8_hardened` achieves Shannon entropy $H \approx 7.998$ bits, eliminating the 24-bit linear nullspace of byte XOR folding.
- **Immutable `BASE_SEED`**: `get_base_seed()` anchors shard masks, `expected_clean_token_for_process()`, and `TinyVM` poison checks so `reseed_with_token()` never desynchronizes global state.

---

## 6. Layer 3: Master VEH, Memory Stealth, and Indirect Syscalls

### 6.1 5-Phase Master Vectored Exception Handler (`enhanced_veh.rs`)
Registered via `AddVectoredExceptionHandler(1, Some(master_veh_handler))`:
- **Phase 0 (Liveness)**: Reads `KUSER_SHARED_DATA` interrupt ticks via seqlock (`read_kuser_time_lock_free`).
- **Phase 1 (Entry Filter & Bounded Re-entrancy)**: `VehReentrancyGuard` (`try_with` cell depth `<= 1`) prevents recursive faults; `STATUS_GUARD_PAGE_VIOLATION` (`0x80000001`) routes directly to Phase 3; other exceptions filter against `FULL_TEXT_BOUNDS` (full PE `.text` section resolved via unaligned-safe headers).
- **Phase 2 (TEB Stack & `RtlVirtualUnwind`)**: Validates `gs:[0x10] <= Rsp <= gs:[0x08] - 8`, `Rsp % 8 == 0`, multi-region `VirtualQuery` readability, and `frames_walked >= 2`.
- **Phase 3 (Lock-Free Decoy Quarantine)**: Checks fault address against seqlocked `read_decoy_regions_snapshot()`; matched decoy pages transition to `PAGE_NOACCESS` before calling `poison_thread_context`.
- **Phase 4 & 5 (Anti-Debug & TinyVM Heartbeat)**: Validates `Dr0..Dr3`, rejects `Dr7.GD` (`0x2000`) and anomalous `(Dr7 & !0x400) != 0`, runs `verify_drx_integrity` over a single key snapshot, and sets `EFlags.RF` (`0x10000`) on authorized heartbeats.
- **`safe_exit_stub()` ABI & Lock Recovery (`GAP-8`â€“`GAP-11`)**: `poison_thread_context()` clears `Dr0..Dr3`, `Dr7`, and `EFlags.TF`, synthesizes a Windows x64 frame pointing to `decoy_system::is_process_being_debugged`, and returns to a `#[unsafe(naked)]` `safe_exit_stub()` (`and rsp, -16; sub rsp, 0x20; call safe_exit_inner; ud2`). `safe_exit_inner()` releases thread-owned `INTEGRITY_LOCK_OWNER`, `DECOY_WRITE_LOCK_OWNER` (repairing odd `DECOY_SEQ`), and `DV_LOCK_OWNER` (repairing odd `DV_SEQ`) before `ExitThread(0)`.

### 6.2 Memory Stealth, Opaque Decoys & Release Metadata Minimization
- **Opaque Decoy Traps (`anti_dump.rs`)**: `spawn_decoy_traps()` allocates 4 `PAGE_GUARD` pages populated with **runtime PRNG-synthesized opaque bytes** derived from `get_kuser_shared_entropy()`â€”eliminating static plaintext strings (`XOR_KEY_BUFFER_STATIC_0xAF43`, `API_HASH_CACHE_V2_PROD`) from `.rdata`.
- **Hashed Decoy Probes (`decoy_system.rs`)**: Internal decoy checks (`check_kernel_debugger`, `is_process_being_debugged`, `anti_tamper_validation`) omit `#[no_mangle]` and dispatch via compile-time FNV-1a hashes (`const_fnv1a_bytes`), removing plaintext probe names from `.rdata`. Prologue inspection decodes 5 x86-64 instruction boundaries plus 12/13-byte `mov r64, imm64; jmp/call r64` and `push imm32; ret` detours.
- **Indirect Syscalls (`anti_dump.rs`)**: Validates `ntdll.dll` `NtProtectVirtualMemory` stub (`4C 8B D1 B8`, rejecting entry hooks `E9`/`EB`/`CC`/`C3`/`68`/`FF`/`48 B8..BF`) and invokes `syscall` inside `ntdll.dll` with a zero-scrubbed `0x40`-byte 16-aligned stack frame.
- **Release Diagnostics & Panic-Path Hygiene**: `DIAGNOSTIC_MODE` defaults to `cfg!(debug_assertions)` (`false` in release), `Cargo.toml` sets `[profile.release]` (`panic = "abort"`, `strip = "symbols"`, `lto = "thin"`, `opt-level = 3`), and bounds-checked `.get(...)` accesses eliminate source-file panic path strings (`src\protector\tiny_vm.rs`, `src\protector\enhanced_veh.rs`) from release `.rdata`.

---

## 7. Layer 4: TinyVM 3.0 Execution (`tiny_vm.rs`)

- **256-Entry Indirect Threading Dispatch Table**: Eliminates predictable `match`/`switch` jump tables; logical opcodes map through `LTP_MAP.get_or_init(...)` (Fisher-Yates shuffled) or a per-execution chaotic map when `is_environment_poisoned()` is `true`. Handler pointers are stored XOR-masked per slot (`handler_mask`), so a memory dump of the table does not describe the VM and each dispatch unmasks exactly one entry.
- **128-bit ARX Sponge Decoder (`SpongeState`)**: `plain = raw ^ enc_key ^ keystream ^ (vip * 7)`; the keystream comes from four 64-bit words mixed by ChaCha-style quarter rounds on every absorbed byte, with the full 64-bit `INTEGRITY_TOKEN` and VM key in the initial state. Absorbing only on-disk bytes keeps the state a function of the bytecode prefix, which is what lets `synchronize_jump_key` resynchronise at a jump target. This replaced an 8-bit rolling key whose 256-state walk was invertible by observation alone.
- **Single Decoder Path**: The legacy rolling-key fallback decoder was removed. Two decoders over the same bytes act as a differential oracle and offer an attacker a weaker path; a trap is now a trap.
- **Execution Path Commitment (`commit_step`, `vm_execute_committed`)**: Every dispatched instruction mixes `(vip, next_idx)` (the decoded opcode byte) into a rolling commitment seeded from the sponge via `commit_seed`. `op_exit` accepts the exit only when the commitment equals the value the program was sealed against, so a re-implemented or traced VM must reproduce the exact path, including every branch, or be rejected exactly as a trap would.
- **Position-Polymorphic Opcodes (`auto_op!`)**: `base * mul + add` with an odd (invertible) multiplier derived from the build/dynamic seed. Opcodes stay distinct, but the gap between any two is no longer a build-invariant constant.
- **Superinstructions**: `op_super_dup_add` and `op_super_push_xor` fuse common pairs into one dispatch, reducing dispatch sites without rewriting the byte stream (so immediates can never be mistaken for an instruction pair).
- **Multi-Source Anti-Trace Watchdog (`vm_execute_with_options`)**: Samples on a sponge-derived cadence rather than a fixed `vip & 0xF`, and compares both `QueryThreadCycleTime` and `RDTSC` against `ANTI_TRACE_CYCLE_THRESHOLD` (`2_000_000` cycles) via `anti_trace_should_trip`, which trips **only when both clocks corroborate**. `QueryThreadCycleTime` counts thread-consumed cycles and does not advance while the thread is descheduled, while TSC advances regardless, so ordinary OS preemption/core migration (TSC jumps, thread cycles flat) never perturbs the sponge on a clean run; a traced single-step inflates both. `verify_digest_via_vm` passes `enforce_anti_trace = policy.enable_timing_checks` so CI scheduling preemption never causes false mutations during `verify_secret`.
- **Bounds & Safety**: Guards stack depth (`STACK_CAPACITY = 32`, `call_stack: [usize; 16]`), `MAX_VM_STEPS = 10_000`, multi-region `VirtualQuery` memory validation, and unaligned-safe byte-wise memory reads.
- **No Opcode Oracle in Release**: `get_opcode_name` / `get_error_message` are `cfg`-gated out of release builds rather than hidden behind a runtime `DIAGNOSTIC_MODE` flag, so the opcode-name table is not present to be re-enabled by patching one byte.
- **RAII Scrubbing (`SecureBuffer<N>`)**: Performs a 2-pass scramble + `write_volatile` zero scrub with an unconstrained `asm!` memory barrier.

---

## 8. Layer 5: Distributed Global State & Stealth Verification

- **128-Shard Threat Telemetry (`global_state.rs`)**: 64 Active and 64 Decoy `AtomicU32` shards partitioned by `compute_dynamic_pair_map`, masked with decoupled rotation shifts `(i ^ 1) % 32`, and protected by domain-separated SipHash-2-4 tags. Lock-free `try_add_suspicion()` drains `PENDING_VEH_SUSPICION` and `PRE_INIT_SUSPICION` under `IntegrityLockGuard` without VEH spin-deadlocks.
- **STEALTH_BASELINE & Header Verification (`mod.rs`, `anti_dump.rs`)**: `init_protector()` initializes `pe_integrity`, `enhanced_veh`, `decoy_system`, and `anti_dump` (which surgically obfuscates `AddressOfEntryPoint` and `SizeOfImage` while preserving `0x00004550` so `.pdata` SEH unwinding and `.text` shard hashing remain intact), then captures `STEALTH_BASELINE`. `Protector::verify_stealth_state()` (`evaluate_stealth_header_state`) accepts matching `STEALTH_BASELINE` headers, full DOS + 264-byte `IMAGE_NT_HEADERS64` erasure (`erase_pe_header()`), or valid pre-init headers (`baseline == None`), rejecting tampering without false-poisoning clean runs.

### 8.1 Guardian Watchdog Process (`watchdog.rs`)

The guardian is a **separate process**, not a thread, so its liveness does not depend on anything an attacker does inside the protected process. It is orthogonal to the five layers rather than a sixth layer: it changes *who is allowed to observe the process*, while the layers change *what the process can be made to reveal*.

- **Role inversion**: the binary re-executes itself with a guardian request marker. `guardian_entry()` (called first in `main`) detects that marker, runs the guardian loop, and never returns to application code in that process. Without this check the guardian would recursively spawn its own guardian.
- **Debug port claim**: the guardian calls `DebugActiveProcess(target_pid)`. A process has exactly one debug port (`EPROCESS->DebugPort`), so x64dbg, IDA, WinDbg, and Cheat Engine fail to attach with `STATUS_PORT_ALREADY_SET` / `ERROR_ACCESS_DENIED` / `ERROR_INVALID_PARAMETER`. `DebugActiveProcess(GetCurrentProcessId())` on the process itself is *not* the mechanism: modern Windows returns `0x80070005` (`ACCESS_DENIED`) for self-attach.
- **Kernel-enforced kill-on-exit**: after attaching, the guardian calls `DebugSetProcessKillOnExit(TRUE)`. If the guardian is killed, crashes, or exits, the kernel terminates the protected process. This is enforced by the kernel, not by a cooperative check in user mode.
- **Event pump thread affinity**: `WaitForDebugEvent` / `ContinueDebugEvent` must run on the same thread that called `DebugActiveProcess`. The initial attach breakpoint (`EXCEPTION_BREAKPOINT`) is acknowledged with `DBG_CONTINUE`; later exceptions are forwarded with `DBG_EXCEPTION_NOT_HANDLED` so the target's own vectored handlers still see them.
- **Authenticated lease (64-byte frame, `[AtomicU64; 8]` seqlock)**: the guardian publishes each frame into shared memory through an 8-byte-aligned `[AtomicU64; 8]` seqlock (`publish_frame_seqlock` / `read_frame_seqlock`, bracketing slots `1..8` with an odd/even sequence word at slot `0` and `SeqCst` fences) containing a seqlock sequence counter (odd = write in progress, even = stable), a monotonic `QueryUnbiasedInterruptTime` tick, a generation counter, bitfield status (`STATUS_DEBUG_PORT`, `STATUS_TARGET_ALIVE`, `STATUS_HW_BREAKPOINT`, `STATUS_GUARDIAN_DEBUGGED`, `STATUS_GUARDIAN_UNTRUSTED`), and an HMAC-SHA256 tag. `QueryUnbiasedInterruptTime` does not advance while the machine sleeps or suspends, so suspend/resume does not falsely expire the lease, while a frozen guardian does.
- **Freshness and cadence**: `LeaseValidator` rejects a frame older than `DEFAULT_MAX_AGE_100NS` (5 s), and separately rejects a *gap* between consecutive accepted frames larger than `DEFAULT_MAX_GAP_100NS` (1 s, five publish periods) as `LeaseError::Stale`. The second check is what catches a debugger that suspends the guardian and lets it resume: the resumed frame is perfectly fresh by age, but the guardian cannot advance the clock while stopped, so the gap between frames betrays the pause. `with_max_gap(u64::MAX)` disables it. `seq` must be non-decreasing -- re-reading the same frame is not a rollback -- and `generation` must not move backwards.
- **Why not a hash chain**: chaining tags (`tag_N = HMAC(key, tag_{N-1} || body)`) was considered and rejected for this reader. The reader polls at its own cadence rather than the guardian's 200 ms publish period, so it routinely skips frames; without `tag_{N-1}` it could then verify nothing at all, trading real authenticity for the appearance of it. Cadence checking achieves the intended goal -- a pause becomes a detectable error -- without that cost.
- **Working key binding**: `derive_working_key(session_key, identity, frame) = HMAC(session_key, identity || frame_body)` where `identity` binds `guardian_pid`, `target_pid`, `boot_id`, `target_created`, and `generation`. A single flipped bit yields an unrelated key, and a replayed older frame is rejected by both freshness (`DEFAULT_MAX_AGE_100NS`) and generation rollback checks.
- **Fail-poison, not fail-open**: `LeaseError::{Empty, Torn, Forged, Stale, Rollback, Degraded}` all produce `Err(garbage)` derived from `DEGRADED_SEED`. There is deliberately no fallback to a previously valid or clean key, because such a fallback would restore exactly the bypass the lease exists to close.
- **Legitimate-debugger whitelist (`legit_guardian`)**: in Guarded mode the PEB `BeingDebugged` flag is genuinely set. `anti_debug::check_peb_safety` consults `legit_guardian::is_legitimate_debugger()`, which matches **both** the guardian PID and its process creation timestamp, and suppresses *only* the debug-port indicator. All other sensors stay active, so a spoofed PID or a recycled PID cannot disable them.
- **Guardian self-audit**: the guardian checks *itself* every lease round, because the natural way to trace a supervisor is to leave the supervised process alone and instrument the witness. It queries its own debug port, debug object, `ProcessDebugFlags`, and PEB `BeingDebugged` byte, and reads its own thread's `Dr0..Dr3`/`Dr7` (any armed register, or `Dr7.GD`, counts as hostile). Because this guardian never arms DRx for its own use -- unlike the protected process, which keeps a TinyVM heartbeat in `Dr0` -- a clean guardian must see all-zero debug registers. A failure to read the context is treated as hostile, not clean.
- **Distinct status bits**: `STATUS_DEBUG_PORT` describes the *target*, while `STATUS_GUARDIAN_DEBUGGED` and `STATUS_GUARDIAN_UNTRUSTED` describe the *guardian*. In Guarded mode the target's debug port is populated by design, so it is not reported as an anomaly; only the guardian-specific bits can distinguish "my witness is tracing me" from "my witness is doing its job". `STATUS_DEGRADED_MASK` is the single place that decides which bits invalidate a lease.
- **Guardian image trust**: with `Protector::require_signer(thumbprint)` (`Protector::guard()` / `attach_guardian()` forward `self.signer` via `GuardianSession::attach_with_signer` / `spawn_with_signer`) or `GuardianLink::spawn_guarded_with_signer(thumbprint)`, the guardian verifies its own Authenticode signature each round and reports `STATUS_GUARDIAN_UNTRUSTED` on mismatch. A present-but-broken signature is always rejected; an unsigned image is accepted only when no signer was required, so development builds stay usable.
- **Generation counter**: each spawned guardian incarnation receives a fresh generation from a process-wide counter, so a lease from a previous guardian cannot be replayed into this session (`LeaseValidator` rejects any generation that moves backwards).
- **Reported level**: `ProtectionLevel` is measured, not requested. `Guarded` means the debug port was actually observed; `Monitored` means the guardian runs without it; `Unwitnessed` means CI, a known-safe development environment, or platform refusal. `Unwitnessed` is never reported as a detection.
- **AV/EDR consideration**: the guardian uses documented Win32 debugging APIs (`DebugActiveProcess`, `DebugSetProcessKillOnExit`, `WaitForDebugEvent`) rather than process injection, memory writing, or hooking, which keeps it within the behavior profile of an ordinary debugger. This reduces -- but does not eliminate -- heuristic flagging; it is not a guarantee of invisibility.
- **What the self-audit does not stop**: a debugger that is attached before the guardian's first audit, or one that can suppress the guardian's own queries (kernel driver, `SeDebugPrivilege`), still defeats it. The self-audit raises cost and closes the easy path; it is not immunity. The strongest structural answer remains making the guardian a protected-light process or moving it to another session, which the current implementation does not do.

---

## 9. Operational Boundaries

`fdebug` operates strictly in Windows user mode (Ring 3). Ring 0 kernel debuggers/drivers, Ring -1 hardware hypervisors (EPT/VM-Exit), physical DMA hardware probes, and local `Administrator`/`SYSTEM` kernel manipulation lie outside Ring 3 guarantees. The guardian's kill-on-exit is a kernel guarantee only against the guardian *dying*: a process with `SeDebugPrivilege` can still terminate the protected process or its guardian directly, which is a denial of service rather than a bypass, and the lease then degrades the working key rather than preventing execution. Likewise, static secrets embedded directly inside a binary remain recoverable regardless of Ring 3 anti-analysis; always keep secrets external or verified solely through `SecretCommitment` + `VerifiedCapability` + `StaticSealedPayload`.

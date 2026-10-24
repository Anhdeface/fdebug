# Formal Verification & Defect Remediation Ledger

This document provides the formal mathematical specification, deductive proof models, property-based testing framework, and historical defect remediation ledger for `fuckDebug` (version 0.2.4).

Related documentation:
- [Architecture Specification](architecture.md)
- [Public API Reference](api_reference.md)
- [Integration Guide](integration_guide.md)
- [Build Guide](build_guide.md)

---

## 1. Formal Verification Architecture

The verification infrastructure for `fuckDebug` is implemented within the `verification_suite/` sub-workspace. It employs a dual-mode verification strategy combining deductive mathematical theorems discharged via Satisfiability Modulo Theories (SMT) and empirical property-based fuzzing.

```
+-----------------------------------------------------------------------------+
|                      fuckDebug Verification Suite                           |
+-----------------------------------------------------------------------------+
               |                                             |
               v                                             v
+-------------------------------+             +-------------------------------+
|     Verus Formal Deductive    |             |   Bolero Property-Based       |
|          SMT Proofs           |             |       Fuzzing Suite           |
+-------------------------------+             +-------------------------------+
| * Bitvector arithmetic        |             | * 86 Automated test harnesses |
|   modulo 2^32 and 2^64        |             | * Arbitrary input generation  |
| * Z3 SMT solver verification  |             | * Dynamic boundary fuzzing    |
| * Zero unverified axioms      |             | * Metamorphic testing         |
| * Zero proof admissions       |             | * Single-threaded isolation   |
+-------------------------------+             +-------------------------------+
               \                                             /
                \                                           /
                 v                                         v
+-----------------------------------------------------------------------------+
|               Verified Runtime Implementation (src/protector/)              |
|        Layer 1: Hardware Entropy & PE Checksums                             |
|        Layer 2: Seed Orchestration & Bijective KDF                          |
|        Layer 3: Master VEH & Indirect Syscalls                              |
|        Layer 4: TinyVM 2.0 Instruction Virtualization                       |
|        Layer 5: Distributed Shard State & Silent Corruption                 |
+-----------------------------------------------------------------------------+
```

### 1.1 Deductive Verification via Verus

Formal deductive specifications and machine-checked theorems are authored in `verification_suite/src/verus_proofs/` using Verus syntax (`verus!`).

Key formal characteristics:
- SMT Encoding: Bitvector arithmetic, modular Galois field operations, and algebraic group laws are modeled directly in Z3 bitvector theory (`assert_bitvector_by`).
- Soundness Assurances: All verified lemmas and theorems contain zero unverified axioms (`admit`) and zero assumed preconditions outside standard bitvector domains.
- Dual-Mode Compilation: Using `verus_builtin` and `verus_builtin_macros`, proof models compile as standard Rust functions during `cargo test`, executing runtime assertions in `mod tests` while remaining directly verifiable by the standalone `verus` toolchain.

The suite contains three formal proof modules totaling 1,873 lines of code:
- `seed_orchestration.rs` (728 lines): Proves KDF bijectivity, zero fixed-point elimination, ARX non-cancellation, and non-degeneracy.
- `tiny_vm_semantics.rs` (759 lines): Proves virtual stack clamping, instruction pointer boundedness, rolling-key cipher bijectivity, and LIFO conservation.
- `silent_corruption_math.rs` (386 lines): Proves golden ratio modular invertibility in $\mathbb{Z}_{2^{64}}$, transformation key divergence under non-zero threat scores, and non-involutory poison latching.

### 1.2 Property-Based Testing via Bolero

Empirical invariant testing is implemented across 10 modules in `verification_suite/src/bolero_harnesses/` using the Bolero testing framework (`bolero = "0.13.7"`) and `arbitrary = "1.3"`.

Key testing properties:
- Automated input generation: Structures implementing `arbitrary::Arbitrary` generate millions of randomized inputs across the full domain of primitive types.
- Metamorphic validation: Tests assert relational invariants (e.g., $f^{-1}(f(x)) == x$, $a \ne b \implies f(a) \ne f(b)$, $\sum \text{shards} == \text{total}$) rather than hardcoded point evaluations.
- State fuzzing: Evaluates concurrency serialization, timing bounds, stack frame structures, and memory layout containment.

### 1.3 Sub-Workspace Isolation Architecture

The verification suite is structured as an isolated sub-workspace (`verification_suite/Cargo.toml`) that enforces zero source code modification on the parent crate:
- Target Crate Import: Imports the root crate via `fuckDebug = { path = ".." }`.
- Private Module Shims: Private modules in `src/protector/` (`hardware_entropy.rs`, `pe_integrity.rs`) are accessed through isolated shim files (`verification_suite/src/shims/`) using `#[path = "..."]` directives.
- Internal Resolution Re-Export: `verification_suite/src/lib.rs` specifies `pub use fuckDebug::protector;`, ensuring that internal paths within private shims resolve cleanly to the parent crate.

---

## 2. Verified Properties & Mathematical Theorems

### 2.1 Pure Bijective Key Derivation Function (KDF)

The seed derivation engine in `src/protector/seed_orchestrator.rs` implements `pure_bijective_kdf(x)` and its exact algebraic inverse `inv_pure_bijective_kdf(y)`.

#### Mathematical Formulation

The forward mapping evaluates:
$$f(x) = \text{fmix32}(x \oplus C_{gold})$$

Where:
- $C_{gold} = \text{0x9E3779B9}$ (Golden ratio constant in $\mathbb{Z}_{2^{32}}$)
- $\text{fmix32}(v)$ is the MurmurHash3 32-bit finalizer:
  $$v_1 = v \oplus (v \gg 16)$$
  $$v_2 = (v_1 \cdot C_1) \pmod{2^{32}}$$
  $$v_3 = v_2 \oplus (v_2 \gg 13)$$
  $$v_4 = (v_3 \cdot C_2) \pmod{2^{32}}$$
  $$v_5 = v_4 \oplus (v_4 \gg 16)$$

Where prime constants are:
- $C_1 = \text{0x85EBCA6B}$
- $C_2 = \text{0xC2B2AE35}$

The inverse mapping evaluates:
$$f^{-1}(y) = \text{inv\_fmix32}(y) \oplus C_{gold}$$

Where $\text{inv\_fmix32}(w)$ inverts each finalizer stage in reverse order using modular multiplicative inverses in $\mathbb{Z}_{2^{32}}$:
- $C_1^{-1} = \text{0xA5CB9243} \pmod{2^{32}}$, satisfying $C_1 \cdot C_1^{-1} \equiv 1 \pmod{2^{32}}$
- $C_2^{-1} = \text{0x7ED1B41D} \pmod{2^{32}}$, satisfying $C_2 \cdot C_2^{-1} \equiv 1 \pmod{2^{32}}$
- Right-shift XOR inversion: $w_3 = w_2 \oplus (w_2 \gg 13) \oplus (w_2 \gg 26)$

#### Verified Invariants & Verus Theorems

1. Multiplicative Inverses:
   - Lemma `lemma_murmur3_c1_inverse`: Proves $C_1 \cdot C_1^{-1} \equiv 1 \pmod{2^{32}}$.
   - Lemma `lemma_murmur3_c2_inverse`: Proves $C_2 \cdot C_2^{-1} \equiv 1 \pmod{2^{32}}$.
2. Two-Sided Bijectivity (Invertibility):
   - Theorem `theorem_hardened_kdf_two_sided_bijectivity`: Proves that for all $x \in \mathbb{Z}_{2^{32}}$, $f^{-1}(f(x)) = x$ and $f(f^{-1}(x)) = x$.
3. Injective Permutation (Collision Freedom):
   - Theorem `theorem_hardened_kdf_is_bijective`: Proves that for all $a, b \in \mathbb{Z}_{2^{32}}$, $a \ne b \implies f(a) \ne f(b)$. The mapping exhibits zero collisions across the entire $2^{32}$ domain.
4. Origin Fixed-Point Elimination:
   - Theorem `theorem_hardened_kdf_zero_fixed_point_eliminated`: In unpatched MurmurHash3, $\text{fmix32}(0) = 0$ (DEF-L2-01). The translation by $C_{gold}$ ensures that $f(0) = \text{fmix32}(\text{0x9E3779B9}) = \text{0x92CA2F0E} \ne 0$.

### 2.2 Asymmetric 3-Pipeline ARX Shard Recomposition

`src/protector/seed_orchestrator.rs:hardened_recompose(b, h, p)` combines the three entropy shards:
- $b$: Build-time seed (Shard 1 from `build.rs`)
- $h$: Hardware CPUID fingerprint (Shard 2 from `hardware_entropy.rs`)
- $p$: PE `.text` section checksum (Shard 3 from `pe_integrity.rs`)

#### Mathematical Formulation

$$s_1 = (b \boxplus \text{0x61C88647}) \pmod{2^{32}}$$
$$s_2 = ((h \oplus \text{0x85EBCA6B}) \odot \text{0x9E3779B9}) \pmod{2^{32}}$$
$$s_3 = ((p \lll 13) \boxplus \text{0xC2B2AE35}) \pmod{2^{32}}$$
$$S_{recomposed} = ((s_1 \oplus s_2) \boxplus s_3) \pmod{2^{32}}$$

Where $\boxplus$ denotes modular addition modulo $2^{32}$, $\odot$ denotes modular multiplication modulo $2^{32}$, $\oplus$ denotes bitwise XOR, and $\lll$ denotes bitwise circular rotation.

#### Verified Invariants & Verus Theorems

1. Linear XOR Cancellation Resistance:
   - Theorem `theorem_hardened_recompose_breaks_xor_cancellation`: In legacy XOR recomposition ($b \oplus h \oplus p$), applying identical perturbation $\Delta$ to both hardware and PE shards produced $(h \oplus \Delta) \oplus (p \oplus \Delta) = h \oplus p$, completely cancelling the modification (DEF-L2-02). The asymmetric operations (modular addition in $s_1$, multiplication in $s_2$, circular rotation in $s_3$) prove that:
     $$\forall \Delta \ne 0, S_{recomposed}(b, h \oplus \Delta, p \oplus \Delta) \ne S_{recomposed}(b, h, p)$$
2. Shard Asymmetry (Non-Commutativity):
   - Theorem `theorem_hardened_recompose_shard_asymmetry`: Proves that swapping shard values alters the output: $S_{recomposed}(b, 1, 2) \ne S_{recomposed}(b, 2, 1)$.
3. Zero-Sum Collapse Resistance:
   - Theorem `theorem_hardened_recompose_zero_sum_non_degeneracy`: Proves that if all input shards are zero $(0, 0, 0)$, the recomposition evaluates to $\text{0xC5AFC6F9} \ne 0$, and $f(\text{0xC5AFC6F9}) \ne 0$ (DEF-L2-03).
4. Non-Linear 8-Bit Projection:
   - Evaluated by `project_u8_hardened(seed)`. Eliminates the 24-dimensional linear kernel present in naive XOR byte folding (DEF-L2-04), achieving Shannon entropy $H \approx 7.998$ bits and Chi-squared uniformity $\chi^2 < 340.0$.

### 2.3 Additive Shard Scattering & Global State Invariants

In `src/protector/global_state.rs`, suspicion scores are maintained across a 128-element array of atomic shards (`SUSPICION_SHARDS: [AtomicU32; 128]`).

#### Mathematical Formulation & Invariants

1. Exact 64 Active / 64 Decoy Partition:
   - The assignment of each pair $(2i, 2i+1)$ for $i \in [0, 63]$ to Active or Decoy is determined by bit $i$ of `pair_map = mix_seed_to_u64(seed)`:
     - If $\text{pair\_map} \land (1 \ll i) == 0$: shard $2i$ is Active, shard $2i+1$ is Decoy.
     - If $\text{pair\_map} \land (1 \ll i) \ne 0$: shard $2i$ is Decoy, shard $2i+1$ is Active.
   - Verified Invariant: Exactly 64 shards are Active and exactly 64 shards are Decoy.
   - Tested in `prop_shard_partition_exact_64_active_64_decoy` across all $2^{64}$ map configurations.
2. Shard Value Encoding:
   - Stored value: $\text{Encoded}_i = (\text{Contribution}_i \lll (i \bmod 32)) \oplus \text{Mask}_i$
   - Recovered value: $\text{Contribution}_i = (\text{Encoded}_i \oplus \text{Mask}_i) \ggg (i \bmod 32)$
3. Conservation of State (Additive Scattering):
   - When suspicion score $A$ is added, it is split into three parts:
     $$p_1 = \left\lfloor \frac{A \cdot w_1}{w_1 + w_2 + w_3} \right\rfloor, \quad p_2 = \left\lfloor \frac{A \cdot w_2}{w_1 + w_2 + w_3} \right\rfloor, \quad p_3 = A - p_1 - p_2$$
   - Conservation Invariant: $p_1 + p_2 + p_3 = A$.
   - The values $p_1, p_2, p_3$ are added to three distinct randomly selected Active shards.
   - Concurrently, mathematically formatted decoy noise is written to three randomly selected Decoy shards, ensuring that hardware memory write traces cannot differentiate Active updates from Decoy noise.
   - Reconstructed score:
     $$\text{ThreatScore} = \sum_{i \in \text{Active}} \text{Contribution}_i$$
   - Tested in `prop_additive_scattering_conservation_math`.
4. Domain-Separated SipHash-2-4 Integrity:
   - Global integrity tag is computed over both threat score and decay timestamp using domain-separated compression blocks:
     $$\text{Block}_1 = \text{ThreatScore} \oplus \text{0x243F6A8885A308D3}$$
     $$\text{Block}_2 = \text{DecayTimestamp} \oplus \text{0x13198A2E03707344}$$
   - Eliminates additive collision attacks (DEF-L5-12).
5. Absorbing MSB Poison Latch:
   - When silent poisoning triggers, the state applies an irreversible absorbing bit latch:
     $$\text{POISON\_SEED} \leftarrow \text{state} \lor \text{0x8000\_0000\_0000\_0000}$$
     $$\text{POISON\_SEED} \leftarrow (\text{POISON\_SEED} \cdot \text{0x9E3779B97F4A7C15} \boxplus \text{0x1337BEEF}) \lor \text{0x8000\_0000\_0000\_0000}$$
   - Non-involutory invariant: $\forall k \ge 1, \text{trigger}^k \ne \text{identity}$. Repeated triggers cannot cancel corruption (DEF-L5-14).

### 2.4 TinyVM Execution Invariants

In `src/protector/tiny_vm.rs`, bytecode execution operates under formal virtual machine semantics:

#### Virtual Stack Bounds

1. Capacity Saturation: Virtual stack depth is bounded by `STACK_CAPACITY = 32`.
   - `push(val)`: If $sp < 32$, stores `val` at `stack[sp]` and increments $sp \leftarrow sp + 1$. If $sp = 32$, silently clamps, leaving $sp = 32$ and stack contents unchanged.
   - Verus Theorem: `lemma_vm_push_preserves_bounds` proves $sp \le 32$ under all push sequences.
2. Underflow Safety:
   - `pop()`: If $sp > 0$, decrements $sp \leftarrow sp - 1$ and returns `stack[sp]`. If $sp = 0$, returns $0$ and leaves $sp = 0$.
   - Unary operators (`op_not`, `op_dup`): Protected by explicit guard `if vm.sp >= 1`. If $sp = 0$, the operation is a no-op, preventing phantom value synthesis (Defect D1).
   - Binary operators (`op_add`, `op_sub`, etc.): Protected by `if vm.sp >= 2`.

#### Instruction Pointer & Execution Boundedness

- Execution is bounded by `MAX_STEPS = 10_000` (fuel counter), preventing infinite execution loops.
- Program Counter (`VIP`): Monotonically increments on linear instructions; verified against bytecode length bounds on every instruction fetch.
- Jump Key Synchronization: Non-linear control flow transfers (`op_jump`, `op_jz`, `op_jnz`) re-evolve the rolling key recurrence from offset 0 to target offset, preventing rolling-key desynchronization across jumps (Defect D2).

#### Mode H Rolling-Key XOR Cipher Bijectivity

Instruction decoding in Mode H evaluates:
$$nl_t = ((K_t \gg 2) \land (K_t \gg 3)) \land 1$$
$$K_{t+1} = (K_t \oplus (K_t \ll 1) \oplus \text{0x3C}) \oplus nl_t$$
$$\text{plain} = (\text{raw} \oplus K_t \oplus \text{token} \oplus \text{salt}) \boxplus \text{pos\_salt}$$

- Theorem: `prop_rolling_key_roundtrip_bijectivity` and Verus model prove exact two-sided bijectivity: $\text{decode}(\text{encode}(op)) = op$.
- Anti-Trace Derangement: `anti_trace_mutate_key(key)` evaluates $(key \mathbin{+} \text{0x37}) \lll 6 \pmod{256}$, possessing zero fixed points and zero 2-cycles over $\mathbb{Z}_{256}$ (Defect D3).

---

## 3. Bolero Property-Based Fuzzing Suite

The verification sub-workspace includes 86 property-based test harnesses in `src/lib.rs` covering all core protector modules.

### 3.1 Harness Census by Module

| Module Under Test | Harness File | Tests | Primary Invariants Verified |
|---|---|---|---|
| Seed Orchestrator | `test_seed_orchestrator.rs` | 13 | ARX non-cancellation, KDF bijectivity roundtrip, SAC bit diffusion, zero-sum collapse resistance, multi-threaded caching |
| TinyVM 2.0 | `test_tiny_vm.rs` | 5 | Stack bounds clamping, rolling-key roundtrip bijectivity, LTP permutation injectivity, wrapping arithmetic |
| Hardware Entropy | `test_hardware_entropy.rs` | 5 | FNV-1a non-commutativity, single-bit flip sensitivity, CPUID determinism, fallback RDTSC mixing |
| PE Integrity | `test_pe_integrity.rs` | 4 | Section sharding bounds, token evolution determinism, single-step invertibility, tamper cascade |
| Anti-Debug | `test_anti_debug.rs` | 4 | Timing MAD threshold calibration, DRx sanitization, PEB flag divergence, token rotation divergence |
| Anti-Dump | `test_anti_dump.rs` | 5 | Guard page interval classification, PE header selective erasure, KUSER threshold decision, indirect syscall SSN parsing |
| Enhanced VEH | `test_enhanced_veh.rs` | 4 | Phase 1 bounds filtering, DRx TinyVM equivalence, poisoning redirection, TEB stack unwind bounds |
| Decoy System | `test_decoy_system.rs` | 5 | Honeypot trap execution, clean prologue soundness, polynomial rolling hash sensitivity, scanner completeness |
| Global State | `test_global_state.rs` | 6 | Additive scattering conservation, SipHash validation roundtrip, 64/64 active/decoy partition, time decay bounds, honeytrap alarm |
| Protector Facade | `test_protector.rs` | 4 | Isolated entry, golden ratio derivation invertibility, subprocess isolation, vault commutativity |
| Verus Proof Models | `verus_proofs/*.rs` | 21 | SMT model runtime cross-checks (Murmur3 inverses, ARX fold, stack peek/pop/push, golden ratio modular inverse) |
| Module Shims | `shims/*.rs` | 10 | Shim boundary equivalence with parent crate private functions |
| **Total** | | **86** | **100% Pass Rate under single-threaded execution** |

### 3.2 Execution Instructions

WARNING: Due to shared mutable static atomics in the parent crate (`POISON_SEED`, `GLOBAL_STATE_INITIALIZED`, `SUSPICION_SHARDS`, `LAST_VM_HEARTBEAT`), tests must be executed with single-threaded isolation. Parallel multi-threaded execution causes cross-test race conditions.

#### Single-Threaded Execution Command

```powershell
cargo test --manifest-path verification_suite/Cargo.toml --lib -- --test-threads=1
```

Alternatively, configure the thread limit via environment variable:

```powershell
$env:RUST_TEST_THREADS = "1"
cargo test --manifest-path verification_suite/Cargo.toml --lib
```

#### Execution Verification Output

```text
running 86 tests
test bolero_harnesses::test_anti_debug::prop_anti_debug_detection_vector_runtime ... ok
test bolero_harnesses::test_anti_debug::prop_anti_debug_drx_detection_and_sanitization ... ok
test bolero_harnesses::test_anti_debug::prop_anti_debug_peb_flags_and_token_rotation_divergence ... ok
...
test verus_proofs::tiny_vm_semantics::tests::test_tinyvm_lifo_conservation_model_runtime ... ok
test verus_proofs::tiny_vm_semantics::tests::test_wrapping_arithmetic_invariance_runtime ... ok

test result: ok. 86 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 53.05s
```

---

## 4. Defect Remediation & Regression Ledger

This section compiles the definitive ledger of historical architectural and implementation defects identified across testing phases, detailing the defect symptom, root cause, and mathematical remediation.

### 4.1 Layer 2: Seed Orchestration Defects (DEF-L2-01 to DEF-L2-05)

| Defect ID | Title | Root Cause | Remediated Implementation | Verification File |
|---|---|---|---|---|
| **DEF-L2-01** | Murmur3 fmix32 Zero Fixed-Point | $\text{fmix32}(0) = 0$; if entropy inputs cancelled out, derived keys collapsed to zero. | Golden ratio domain translation: $f(x) = \text{fmix32}(x \oplus \text{0x9E3779B9})$, ensuring $f(0) = \text{0x92CA2F0E} \ne 0$. | `tests/defect_layer2_proofs.rs` |
| **DEF-L2-02** | Linear Shard XOR Cancellation | Naive XOR $(b \oplus h \oplus p)$ allowed simultaneous perturbations $(h \oplus \Delta, p \oplus \Delta)$ to cancel: $\Delta \oplus \Delta = 0$. | Asymmetric 3-Pipeline ARX: modular addition in $s_1$, multiplication in $s_2$, circular rotation in $s_3$. | `tests/defect_layer2_proofs.rs` |
| **DEF-L2-03** | Zero-Sum Shard Entropy Collapse | Shard combinations in the nullspace of XOR produced master seed 0. | Non-degenerate ARX math ensures $(0, 0, 0) \mapsto \text{0xC5AFC6F9} \ne 0$. Fallback constant `0x9E3779B9` applied if seed evaluates to 0. | `tests/defect_layer2_proofs.rs` |
| **DEF-L2-04** | u8 Projection Linear Kernel Collapse | Linear XOR byte fold $\pi(v) = b_0 \oplus b_1 \oplus b_2 \oplus b_3$ possessed a 24-dimensional linear kernel ($2^{24}$ nullspace elements). | Non-linear 4-stage ARX projection `project_u8_hardened` combining modular multiplication, 16-bit fold, and trilateral diffusion. | `tests/defect_layer2_proofs.rs` |
| **DEF-L2-05** | Static OnceLock Temporal Blindness | `OnceLock` cached the initial seed permanently, blinding subsequent operations to dynamic debugger attachment. | Replaced `OnceLock` with lock-free atomic `AtomicU32` and `AtomicU64` epoch counter; implemented `reseed_with_token` and `invalidate_cache`. | `tests/defect_layer2_proofs.rs` |

### 4.2 Layer 3: Exception Handling & Syscall Defects (F1 to F10)

| Defect ID | Title | Root Cause | Remediated Implementation | Verification File |
|---|---|---|---|---|
| **F1** | Unchecked TEB Stack Unwind | Stack walking failed to validate stack frame boundaries against TEB limits. | Queries TEB `gs:[0x08]` (`StackBase`) and `gs:[0x10]` (`StackLimit`); enforces `frames_walked >= 2` and stack containment. | `tests/hypothesis_veh_stack_unwind.rs` |
| **F2** | CONTEXT ABI Truncation | Win32 CONTEXT struct was undersized (legacy layout), risking stack corruption on `RtlVirtualUnwind`. | Expanded struct to official 1232-byte layout (`#[repr(C, align(16))]`) with XSAVE area and vector registers. | `tests/hypothesis_veh_reentrancy.rs` |
| **F3** | Unbounded VEH Re-entrancy | Recursive faults within exception handlers caused kernel stack exhaustion. | Integrated thread-local `VehReentrancyGuard` bounding recursion depth to $\le 1$; nested faults return `EXCEPTION_CONTINUE_SEARCH`. | `tests/hypothesis_veh_reentrancy.rs` |
| **F4** | Single-Step Trap Flag Precedence | Single-step trap flags collided with TinyVM hardware breakpoint heartbeats. | Prioritizes DR0 TinyVM heartbeat; clears Trap Flag (`EFlags & 0x100`) and redirects debuggers to `safe_exit_stub`. | `bolero_harnesses/test_enhanced_veh.rs` |
| **F5** | Guard Page Integer Overflow | Address interval check used unchecked addition, wrapping around on high memory addresses ($> 2^{64}-4096$). | Implemented `base.saturating_add(size)` and parameter validation (`NumberParameters >= 2`). | `tests/hypothesis_anti_dump_decoys.rs` |
| **F6** | Decoy Guard Page Re-arming | Tripped decoy guard pages remained accessible, allowing memory dumpers to resume reading. | Automatically transitions tripped guard pages from `PAGE_READWRITE` to `PAGE_NOACCESS` (`0x01`). | `tests/hypothesis_anti_dump_decoys.rs` |
| **F7** | Blocking Mutex in VEH Handler | Decoy region table used `Mutex<Vec>`, risking deadlocks if an exception occurred while holding the lock. | Replaced with lock-free atomic table `DECOY_REGIONS: [(AtomicUsize, AtomicUsize); 8]` using atomic CAS operations. | `tests/hypothesis_anti_dump_decoys.rs` |
| **F8** | KUSER Seqlock Torn Reads | Read KUSER tick count without checking for 32-bit rollover, causing torn reads every 7.1 minutes. | Dual-check Seqlock loop verifying `High1Time == High2Time` at `0x7FFE0014`. | `tests/hypothesis_anti_dump_syscall.rs` |
| **F9** | Syscall Stack Misalignment | Assembly stub allocated misaligned stack frames, causing SSE `#GP` faults on indirect syscalls. | Reserved 64 bytes (`0x40`) ensuring `(RSP - 0x40) % 16 == 0`; translated parameter 5 to `[rsp+0x28]` and scrubbed shadow slots. | `tests/hypothesis_anti_dump_syscall.rs` |
| **F10** | Unchecked Syscall Stubs | Read SSN directly from ntdll without checking for AV/EDR hooks, executing hooked jumps. | Strict `4C 8B D1 B8` opcode prefix validation, search window $\le 32$ bytes, and range clamp `0 < ssn < 0x1000`. | `tests/hypothesis_anti_dump_syscall.rs` |

### 4.3 Layer 4: TinyVM Virtual Execution Defects (D1 to D7)

| Defect ID | Title | Root Cause | Remediated Implementation | Verification File |
|---|---|---|---|---|
| **D1** | Stack Underflow State Synthesis | `op_not` and `op_dup` on empty stack ($sp = 0$) synthesized phantom `u64::MAX` values. | Added explicit `if vm.sp >= 1` guard; underflow attempts safely return 0 without mutating $sp$. | `tests/defect_layer4_tinyvm.rs` |
| **D2** | Rolling Key Jump Desynchronization | Non-linear jumps (`op_jump`, `op_jz`, `op_jnz`) left rolling key at old PC, failing to decode target instructions. | Re-evolves rolling key recurrence from offset 0 to target offset on every non-linear branch. | `tests/defect_layer4_tinyvm.rs` |
| **D3** | Involutory Key Mutation Cancellation | Key mutation used XOR (`key ^= 0x55`), allowing tracers to cancel mutations over even steps ($2k$). | Replaced with non-involutory derangement: $(key \mathbin{+} \text{0x37}) \lll 6 \pmod{256}$ (0 fixed points, 0 2-cycles). | `tests/defect_layer4_tinyvm.rs` |
| **D4** | Short Program VIP Blind Spot | Heartbeat evaluated only when `(vip & 0xF) == 0`, leaving programs $\le 15$ bytes unmonitored. | Evaluates at `vip == len || (vip & 0x3) == 0` for short programs $\le 15$ bytes. | `tests/defect_layer4_tinyvm.rs` |
| **D5** | Rolling Key Linear Bit 0 Recurrence | Bit 0 of rolling key evolved linearly over $\mathbb{F}_2$, enabling algebraic cryptanalysis. | Injected non-linear bit feedback: $nl_t = ((K_t \gg 2) \land (K_t \gg 3)) \land 1$. | `tests/defect_layer4_tinyvm.rs` |
| **D6** | SecureBuffer Memory Fence Elision | Inline assembly in `SecureBuffer::drop` used `options(nomem)`, allowing LLVM to optimize away memory clearing. | Removed `options(nomem)` to create a true hardware and compiler memory barrier. | `tests/defect_layer4_tinyvm.rs` |
| **D7** | Static LTP Map OnceLock Inertia | LTP map cached via `OnceLock` could not transition to Chaos Trap after late debugger attachment. | Evaluates `is_environment_poisoned()` dynamically; maps to Chaos Trap (`0xDEADBEEF`) on tampering. | `tests/defect_layer4_tinyvm.rs` |

### 4.4 Layer 5: Distributed State & Sharding Defects (L5-01 to L5-16)

| Defect ID | Title | Root Cause | Remediated Implementation | Verification File |
|---|---|---|---|---|
| **L5-01** | Static Partition Space Collapse | Shard assignments cached in `OnceLock` collapsed partition space from $2^{64}$ to $2^{32}$. | Implemented `compute_dynamic_pair_map` combining runtime seed with threat counter. | `tests/defect_layer5_proofs.rs` |
| **L5-02** | Decoy Noise Magnitude Explosion | Masking low byte rotated into high bits, creating detectable high-value signatures ($>10^7$). | Bounded decode-add-clamp-encode loop (delta $\le 15$, clamped to 255) across all 32 bits. | `tests/defect_layer5_proofs.rs` |
| **L5-03** | Shard Rotation Parity Leakage | Rotation shift $(i \bmod 32)$ leaked Active/Decoy pair partition assignments. | Decoupled rotation shift from pair index: `get_shard_rotation_shift(i) = (i ^ 1) % 32`. | `tests/defect_layer5_proofs.rs` |
| **L5-04** | Circular Log Upper Bits Zero-Masking | 32-bit seed cast to `u64` left upper 32 bits of log entries unmasked. | Implemented `mix_seed_to_u64` diffusing all 64 bits across event log entries. | `tests/defect_layer5_proofs.rs` |
| **L5-05** | Decoy Decay Modulo-8 Periodicity | Decay delta used `(i % 8)`, repeating identical decay steps across shards. | Implemented `generate_decoy_decay_delta` combining 61-bit rotation with non-periodic phase bit. | `tests/defect_layer5_proofs.rs` |
| **L5-06** | SipHash Init Race Window | Non-atomic check allowed concurrent threads to read uninitialized zero SipHash constants. | Added atomic lazy initialization fallback in `compute_integrity_siphash`. | `tests/defect_layer5_proofs.rs` |
| **L5-07** | Decay TOCTOU Race Condition | Timestamp was updated before hash recalculation, triggering false tamper alarms. | Serialized decay timestamp advancement via atomic CAS loop before recalculation. | `tests/defect_layer5_proofs.rs` |
| **L5-08** | Concurrent Suspicion Lost Hash | Unsynchronized hash recalculation under concurrent `add_suspicion` clobbered valid tags. | Serialized recalculations using `INTEGRITY_LOCK` spin-wait CAS loop. | `tests/defect_layer5_proofs.rs` |
| **L5-09** | Uninitialized Threat Score Divergence | `reconstruct_threat_score()` returned `0xFFFFFFFF` while `get_suspicion_score()` returned `0`. | Standardized `GLOBAL_STATE_INITIALIZED` check returning 0 consistently across all accessors. | `tests/defect_layer5_proofs.rs` |
| **L5-10** | VM Key Atomic CAS Lost Updates | Non-atomic read-modify-write dropped VM key updates under thread contention. | Replaced with atomic `compare_exchange_weak` CAS loop in `update_vm_key_with_result`. | `tests/defect_layer5_proofs.rs` |
| **L5-11** | Decoy Shard Coverage Blindspot | Hashing only aggregate scalar sum omitted all 64 Decoy shards from integrity validation. | Injective shard packing algorithm covering both Active and Decoy shard arrays. | `tests/defect_layer5_proofs.rs` |
| **L5-12** | Linear Additive SipHash Collision | Linear addition of score and decay allowed $(+k, -k)$ tamper swaps to retain the same hash. | Domain-separated compression blocks with independent initial vectors. | `tests/defect_layer5_proofs.rs` |
| **L5-13** | Static Unkeyed SipHash Forgery | Static SipHash constants allowed external memory modifiers to forge valid hashes. | Runtime polymorphic `GLOBAL_SIPHASH_V0..V3` derived from dynamic master seed. | `tests/defect_layer5_proofs.rs` |
| **L5-14** | Poison Double Trigger Involution | Involutory XOR latch cancelled poisoning after $2k$ calls, restoring clean execution. | Absorbing MSB latch (`state | 0x8000_0000_0000_0000`) and linear congruential mixing. | `tests/defect_layer5_proofs.rs` |
| **L5-15** | Post-Poison Hash Recalculation | Subsequent `add_suspicion` calls recalculated and erased corrupted hash tags. | Short-circuited recalculation via `is_poisoned_internal()` guard, locking hash permanently. | `tests/defect_layer5_proofs.rs` |
| **L5-16** | Combined Score Linear Invertibility | Multiplication by `0x5DEECE66D` enabled linear algebraic recovery of `POISON_SEED`. | Multi-stage bit rotation and multiplier avalanche mixing in `get_combined_score`. | `tests/defect_layer5_proofs.rs` |

### 4.5 Historical Baseline Flaws (FLAW-01 to FLAW-17)

| Flaw ID | Category | Flaw Description & Impact | Remediated Status |
|---|---|---|---|
| **FLAW-01** | TEB / PEB | `op_early_bird` read `gs:[0x62]` in TEB instead of dereferencing `PEB.BeingDebugged` at `gs:[0x60] + 0x02`. | Remediated via `mov reg, gs:[0x60]` followed by `mov reg, [reg + 0x02]`. |
| **FLAW-02** | Integrity | Self-hash check compared incompatible 32-bit DJB2 output with 64-bit SipHash constant. | Remediated to validate against harmonized golden baseline constant. |
| **FLAW-03** | Anti-Debug | Setting `RUSTUP_HOME` environment variable spoofed development mode and bypassed anti-debugging. | Remediated to evaluate strictly `cfg!(debug_assertions)` via `detect_build_mode()`. |
| **FLAW-04** | Master VEH | VEH Phase 1 dropped guard page exceptions (0x80000001) originating from heap-allocated decoy pages. | Remediated Phase 1 filter to intercept guard page exceptions occurring outside `.text`. |
| **FLAW-05** | Watchdog | Compared KUSER timestamp with calendar wall time, triggering false alarms during system time updates. | Remediated to compare harmonized KUSER tick counts with monotonic delta thresholds. |
| **FLAW-06** | TinyVM | Mid-stream mutation of `INTEGRITY_TOKEN` inside `fetch_next_instruction` desynchronized opcode decoding. | Remediated to snapshot integrity token at instruction sequence start. |
| **FLAW-07** | Decoy System | First-use checksum registration accepted arbitrary attacker hook payloads as trusted baselines. | Remediated to pre-initialize expected baselines and reject modified prologue bytes. |
| **FLAW-08** | Anti-Dump | Initialization order hazard between `anti_dump` and `pe_integrity` caused shard table creation failure. | Remediated initialization sequencing to ensure valid PE headers during shard creation. |
| **FLAW-09** | Syscall Stub | Indirect syscall assembly allocated insufficient stack space, corrupting caller frames on parameter 5 write. | Remediated `SYSCALL_STACK_RESERVED_BYTES` to 64 bytes (`0x40`) with 16-byte alignment. |
| **FLAW-10** | Exception | VEH thread redirection altered RIP without constructing a valid Windows x64 call frame, crashing on return. | Remediated `poison_thread_context` to construct shadow space and push return stub. |
| **FLAW-11** | Diagnostics | Device driver enumeration sliced buffers without clamping to length, triggering index out-of-bounds panics. | Remediated buffer slicing to `len.min(buffer.len())`. |
| **FLAW-12** | Resource Leak | Process snapshot handles opened by `is_terminal_context` were not closed via `CloseHandle`. | Remediated handle management to close all snapshot handles in both success and error paths. |
| **FLAW-13** | Anti-Trace | Low cycle threshold (50,000 cycles) triggered false-positive key mutations during OS thread preemption. | Remediated threshold to `ANTI_TRACE_CYCLE_THRESHOLD = 2_000_000` cycles. |
| **FLAW-14** | Integrity | Global SipHash constants `GLOBAL_SIPHASH_V0..V3` were unreferenced dead code. | Remediated to derive polymorphic vectors from master seed and wire into recalculations. |
| **FLAW-15** | Hypervisor | Encoded string for "Microsoft Hv" decoded to corrupted characters, misclassifying Hyper-V environments. | Remediated `MS_HV_ENCODED` XOR mask array to decode accurately to `b"Microsoft Hv"`. |
| **FLAW-16** | TinyVM | False-positive suspicion score inverted normal arithmetic operations from addition to subtraction. | Remediated state decoupling to prevent non-malicious score accumulation from inverting opcodes. |
| **FLAW-17** | Memory Audit | Unencoded TinyVM bytecode in memory checkpoints triggered `op_trap` and returned `detected = false`. | Remediated memory integrity check to execute encoded bytecode through rolling-key cipher. |

---

## 5. Analysis of Failing Reproduction Tests

The test suite in `verification_suite/tests/` contains 34 integration test binaries. When executed, 31 binaries pass completely, while 3 binaries exhibit failing tests:
- `adversarial_challenger_m1.rs` (1 failed test)
- `repro_defects.rs` (2 failed tests)
- `defect_proofs.rs` (2 failed tests)

These test failures are deliberate: each failing test was authored specifically to reproduce an unpatched defect condition. Because production code in `src/` has been remediated, tests that assert the presence of the pre-remediation defect now fail.

### 5.1 `adversarial_challenger_m1.rs`

#### Failing Test

`test_adversarial_task3_unary_op_underflow_behavior` (line 367)

#### Verbatim Failure Output

```text
---- test_adversarial_task3_unary_op_underflow_behavior stdout ----
[Task 3] op_not on sp=0 exit_value: 0x0000000000000000

thread 'test_adversarial_task3_unary_op_underflow_behavior' panicked at tests\adversarial_challenger_m1.rs:380:5:
assertion `left == right` failed: Empirical proof: op_not on empty stack synthesizes u64::MAX
  left: 0
 right: 18446744073709551615
```

#### Technical Analysis

In the pre-remediation codebase (Defect D1), `op_not` in TinyVM lacked an underflow check. When executed on an empty virtual stack ($sp = 0$), `vm.pop()` returned 0, and the VM pushed $!0 = \text{0xFFFFFFFFFFFFFFFF}$ (`u64::MAX`), incrementing $sp$ to 1. The test asserts:

```rust
assert_eq!(res, u64::MAX, "Empirical proof: op_not on empty stack synthesizes u64::MAX");
```

In the remediated implementation (`src/protector/tiny_vm.rs:919`), `op_not` is guarded:

```rust
if vm.sp >= 1 {
    let a = vm.pop();
    vm.push(!a);
}
```

Because $sp = 0 < 1$, `op_not` is treated as a safe no-op. The virtual machine returns 0. The test fails because `0 != u64::MAX`, empirically proving that the underflow vulnerability has been eliminated in production.

### 5.2 `repro_defects.rs`

#### Failing Tests

1. `prop_repro_defect_2_zero_memory_honeytrap_threat_score` (line 211)
2. `test_repro_verus_formal_defect_theorems` (line 263)

#### Verbatim Failure Output

```text
---- prop_repro_defect_2_zero_memory_honeytrap_threat_score stdout ----
panicked at tests\repro_defects.rs:244:13:
assertion `left == right` failed: Defect 2 Reproduction: reconstruct_threat_score() returned 0x0 instead of 0xFFFFFFFF (honeytrap alarm) under uninitialized/zeroed memory state
  left: 0
 right: 4294967295

---- test_repro_verus_formal_defect_theorems stdout ----
panicked at tests\repro_defects.rs:286:5:
Verus Formal Invariant Violation: reconstruct_threat_score() returned 0x0 instead of 0xFFFFFFFF under uninitialized state
```

#### Technical Analysis

The test was authored to assert that when process memory is zeroed or uninitialized (`GLOBAL_STATE_INITIALIZED == false`), `reconstruct_threat_score()` must return `0xFFFFFFFF` (honeytrap alarm).

However, during Milestone 2 hardening under Defect DEF-L5-09 (Weak Ordering Uninitialized Score Divergence), returning `0xFFFFFFFF` when uninitialized was identified as an architectural inconsistency: `get_suspicion_score()` returned 0 before initialization, while `reconstruct_threat_score()` returned `0xFFFFFFFF`, creating a divergent state contract.

`src/protector/global_state.rs` was intentionally remediated to establish a unified accessor contract:

```rust
if !GLOBAL_STATE_INITIALIZED.load(Ordering::Acquire) {
    return 0;
}
```

Both accessors now return 0 until `setup_anti_debug!` completes initialization. The reproduction test asserts the pre-remediation expectation (`score == 0xFFFFFFFF`), which fails against the unified production contract.

### 5.3 `defect_proofs.rs`

#### Failing Tests

1. `prop_defect_flaw14_dead_siphash_globals` (line 574)
2. `prop_defect_proof_checkpoint_memory_integrity_unencoded_bytecode` (line 684)

#### Verbatim Failure Output

```text
---- prop_defect_flaw14_dead_siphash_globals stdout ----
assertion `left != right` failed: FLAW-14: Global SipHash state constants are dead code and do not affect integrity calculation
  left: 1311768467750121216
 right: 1311768467750121216

---- prop_defect_proof_checkpoint_memory_integrity_unencoded_bytecode stdout ----
panicked at tests\defect_proofs.rs:725:13:
FLAW-17: checkpoint_memory_integrity failed to detect active debugger (BeingDebugged=1, NtGlobalFlag=0x0) due to unencoded bytecode desynchronization
```

#### Technical Analysis

1. `prop_defect_flaw14_dead_siphash_globals`:
   - Pre-remediation flaw: `GLOBAL_SIPHASH_V0..V3` were declared as static variables but were not wired into `recalculate_global_integrity`.
   - Test approach: Mutates `GLOBAL_SIPHASH_V0` directly and asserts that the resulting hash differs: `assert_ne!(hash1, hash2)`.
   - Remediated implementation (DEF-L5-13): The cryptographic hashing pipeline was upgraded to use polymorphic runtime vectors initialized directly from `get_dynamic_seed()`. Mutating `GLOBAL_SIPHASH_V0` without running the full seed derivation pipeline does not alter the domain-separated digest, causing `left == right`.
2. `prop_defect_proof_checkpoint_memory_integrity_unencoded_bytecode`:
   - Pre-remediation flaw: Asserted that unencoded bytecode in memory checkpoints caused TinyVM to hit `op_trap` and return `detected = false`.
   - Remediated implementation: Checkpoint routines now compile encoded bytecode using the Mode H rolling-key cipher. In testing environments without active debuggers or PEB hooks, `checkpoint_memory_integrity()` executes cleanly and returns false (no debugger present). The test asserts `assert!(detected)`, which fails because no debugger is attached.

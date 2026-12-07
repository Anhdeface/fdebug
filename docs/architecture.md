# Architectural Specification: fdebug Protection Engine

## 1. Architectural Overview and Philosophy

The `fdebug` protection engine (Cargo package `fuckDebug` v0.3.0) is a user-mode software protection and anti-analysis framework engineered specifically for 64-bit Windows platforms (`x86_64-pc-windows-msvc` and `x86_64-pc-windows-gnu`). The framework implements defensive mechanisms across five concentric layers, integrating physical hardware entropy derivation, sharded PE image integrity verification, low-level exception dispatching, indirect system call invocations, bytecode virtualization, and a decentralized suspicion state machine.

### 1.1 The Concentric Defense Model

The architecture is structured as five concentric rings of defense. Outermost layers depend mathematically and functionally on the properties established by underlying layers:

```
+-----------------------------------------------------------------------------------+
| Layer 5: Distributed Global State and Silent Corruption                           |
|   128 Atomic Shards (64 Active / 64 Decoy), Dynamic Pair Map, SipHash-2-4         |
|   Integrity, Bounded Scattering, Absorbing Poison Latch, Dynamic Telemetry       |
+-----------------------------------------------------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| Layer 4: Virtual Execution Engine (TinyVM 2.0)                                    |
|   256-Entry Indirect Threading V-Table, Logic-to-Physical (LTP) Permutation,      |
|   Dynamic Chaos Trap, Rolling-Key Stream Cipher, Anti-Trace Cycle Watchdog       |
+-----------------------------------------------------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| Layer 3: Memory Stealth, Master VEH, and Anti-Dump                                |
|   5-Phase Master VEH Pipeline, 1232-Byte Win32 CONTEXT ABI, TEB Stack Bounds,     |
|   Lock-Free Decoy Traps, Indirect Syscalls (0x40 Stack), KUSER Liveness Watchdog  |
+-----------------------------------------------------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| Layer 2: Seed Orchestration and Bijective Key Derivation                          |
|   Asymmetric 3-Pipeline ARX Shard Recomposition, Pure Bijective KDF (fmix32),     |
|   Non-Linear 4-Stage u8 Projection, Lock-Free Atomic Caching, Monotonic Epochs    |
+-----------------------------------------------------------------------------------+
                                          |
                                          v
+-----------------------------------------------------------------------------------+
| Layer 1: Hardware and PE Anchoring                                                |
|   CPUID Processor Fingerprinting, Serialized Monotonic RDTSC Fallback,            |
|   PE Sharded Checksumming (1KB blocks, .text$AAA Anchor), Early-Bird TLS (.CRT$XLB)|
+-----------------------------------------------------------------------------------+
```

### 1.2 Active versus Passive Defenses

The system deploys both active sensors and passive honeypots to maximize telemetry coverage while minimizing dynamic detection footprints:

- **Active Defenses**: Periodic and on-demand sensors actively query platform telemetry. These include reading Process Environment Block (PEB) flags directly via segment register offsets (`gs:[0x60]`), sampling CPU timestamp counters via serialized `RDTSC` to detect hypervisor VM-exit latency or interactive single-stepping, executing `CPUID` instruction sequences, validating hardware debug registers (`Dr0` through `Dr7`), and monitoring working set expansions (`K32GetProcessMemoryInfo`) indicative of full-memory scanning.
- **Passive Defenses**: Structural traps lie dormant in process memory until touched by an adversary. These include decoy guard pages configured with `PAGE_GUARD` permissions that trigger structured exception traps upon sequential memory dumping, canary function prologues that detect inline hooks or software breakpoints (`0xCC`, `0xE9`, `0xEB`, `0xC3`), and decentralized decoy state shards that receive synthetic noise to obscure genuine threat scoring.

### 1.3 Fail-Safe versus Fail-Poison Paradigms

Traditional software protection engines rely primarily on the **fail-safe / fail-stop** paradigm: upon detecting an analysis tool, the engine invokes immediate process termination (such as `ExitProcess`, `abort()`, or throwing an unhandled exception). While simple, fail-stop behavior creates discrete timing and crash anchors for reverse engineers, allowing dynamic tracing tools to bisect and locate the exact detection check via control-flow analysis.

The `fdebug` engine is architected around a **fail-poison** paradigm:
1. **Silent State Mutation**: When analysis artifacts are detected, the engine does not immediately terminate the process or display error indicators. Instead, it alters internal cryptographic states, execution tokens, and dynamic keys (such as `POISON_SEED`, `GLOBAL_ENCRYPTION_KEY`, and `GLOBAL_VIRTUAL_MACHINE_KEY`).
2. **Mathematical Coupling**: Downstream business logic, decryption routines, and memory buffers are mathematically dependent on clean execution tokens. When tainted, downstream calculations continue executing but compute plausibly incorrect outputs, corrupted string literals, or invalid cryptographic signatures.
3. **Decoupled Failure Anchors**: The temporal and spatial distance between the detection checkpoint and downstream algorithmic failure eliminates direct debugger breakpoints on process exit paths.

---

## 2. Layer 1: Hardware and PE Anchoring

Layer 1 anchors the executing binary to the physical microprocessor architecture and verifies the integrity of the binary code section in memory.

### 2.1 CPUID Hardware Entropy Derivation

Hardware fingerprinting is implemented in `src/protector/hardware_entropy.rs` using direct x86 inline assembly. It queries processor hardware attributes across standard and extended CPUID leaves:

```
+-----------------------------------------------------------------------+
| CPUID Leaf 0x00000000                                                 |
|   Outputs: EBX, EDX, ECX -> 12-byte Vendor String                     |
|   (e.g., "GenuineIntel", "AuthenticAMD")                              |
+-----------------------------------+-----------------------------------+
                                    |
+-----------------------------------v-----------------------------------+
| CPUID Leaf 0x00000001                                                 |
|   Outputs: EAX -> Stepping (0:3), Model (4:7), Family (8:11),         |
|                   Processor Type (12:13)                              |
+-----------------------------------+-----------------------------------+
                                    |
+-----------------------------------v-----------------------------------+
| CPUID Leaves 0x80000002 through 0x80000004                            |
|   Outputs: EAX, EBX, ECX, EDX across 3 leaves                         |
|   -> 48-byte Processor Brand String                                   |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
| FNV-1a 32-Bit Hash Mixer                                              |
|   Offset Basis: 0x811C9DC5, Prime: 0x01000193                         |
|   Output: 32-bit hardware entropy value (h)                           |
+-----------------------------------------------------------------------+
```

#### Calling Convention Preservation
In the x86_64 ABI calling convention, the `RBX` register is callee-saved. Because the `cpuid` instruction clobbers `EAX`, `EBX`, `ECX`, and `EDX`, the assembly wrapper preserves `RBX` explicitly:

```rust
asm!(
    "push rbx",
    "cpuid",
    "mov {0:e}, ebx",
    "pop rbx",
    out(reg) ebx,
    inout("eax") leaf => eax,
    out("ecx") ecx,
    out("edx") edx,
    options(nomem, nostack)
);
```

#### Anti-Tampering All-Zero Fallback
If the accumulated 64-byte CPUID data buffer evaluates to all zeros (an artifact observed in hypervisors or emulators masking hardware features), the engine discards the null buffer and executes `fallback_entropy()`, deriving entropy from serialized timestamp counters XORed with the stack frame address.

### 2.2 Serialized Monotonic RDTSC Fallback

The fallback entropy source in `hardware_entropy.rs` executes `sample_serialized_rdtsc()`, satisfying three strict physical constraints:

1. **Thread Core Affinity Stability**: Prevents cross-core timestamp counter (TSC) drift. Prior to sampling, the function pins the calling thread to CPU core 1 via `SetThreadAffinityMask(GetCurrentThread(), 1)`, restoring the previous thread affinity mask immediately after sampling.
2. **Instruction Pipeline Serialization**: Out-of-order execution pipelines can reorder `rdtsc` relative to surrounding instructions. The function wraps `rdtsc` between load fences:
   ```x86asm
   lfence
   rdtsc
   lfence
   ```
   This ensures that all preceding instructions have completed retirement before the timestamp counter is read into `EDX:EAX`.
3. **Monotonicity Enforcement**: In virtualized environments or systems with power throttling, TSC readings may temporarily regress. The implementation enforces monotonic progression via an atomic compare-and-swap loop against `LAST_TSC: AtomicU64`:
   ```rust
   let next = if current > prev { current } else { prev.wrapping_add(1) };
   ```

The resulting 64-bit counter is folded:
$$\text{rdtsc\_entropy} = (\text{tsc} \ \& \ 0\text{xFFFFFFFF}) \oplus (\text{tsc} \gg 32)$$
and XORed with the stack pointer address `(&stack_var as *const u8 as usize) as u32`.

### 2.3 PE Sharded Checksumming and Inert Text Anchor

`src/protector/pe_integrity.rs` establishes continuous validation of executable memory.

#### PE Parsing and Section Locating
The engine invokes `GetModuleHandleW(ptr::null())` to acquire the image base address, reads `e_lfanew` at offset `0x3C` from the `IMAGE_DOS_HEADER` (`0x5A4D`), validates the `IMAGE_NT_HEADERS64` signature (`0x00004550`), and iterates through `IMAGE_SECTION_HEADER` entries to locate `.text`.

#### The Inert Text Anchor (`.text$AAA`)
Compilers and linkers may place critical runtime code (such as heap allocators or thread initialization routines) at the start of `.text`. Live memory scanning or breakpoint placement near offset 0 can destabilize the process. To create a known safe boundary, the engine links an inert anchor:

```rust
#[used]
#[link_section = ".text$AAA"]
pub static INERT_TEXT_ANCHOR: [u8; 1024] = [0x90; 1024];
```

The MSVC linker sorts subsections lexicographically: `.text$AAA` precedes standard code in `.text$MN`. This ensures that the first 1024 bytes of the executable section consist of inert `NOP` (`0x90`) instructions, isolating runtime code from boundary alignment anomalies.

#### Sharded Verification Architecture
Rather than computing an expensive hash over the entire multi-megabyte code section in a single blocking pass (which introduces detectable CPU latency spikes), `init_shard_table()` divides the `.text` section into 1KB blocks (`SHARD_SIZE = 1024`):

$$\text{num\_shards} = \left\lceil \frac{\text{text\_size}}{\text{SHARD\_SIZE}} \right\rceil$$

For each shard $i$, a 32-bit FNV-1a hash is precomputed at startup and stored in `SHARD_TABLE: OnceLock<ShardTable>`.

```
PE .text Section:
+-------------------+-------------------+-------------------+-------------------+
| Shard 0 (1024 B)  | Shard 1 (1024 B)  | Shard 2 (1024 B)  | Shard N (<=1024 B)|
| [.text$AAA NOPs]  | [Code block 1]    | [Code block 2]    | [Code block N]    |
+-------------------+-------------------+-------------------+-------------------+
          |                   |                   |                   |
          v                   v                   v                   v
      Hash H_0            Hash H_1            Hash H_2            Hash H_N
          +-------------------+-------------------+-------------------+
                              Stored in SHARD_TABLE
```

#### Runtime Entanglement via `heartbeat_check`
During execution loops, `heartbeat_check(seed: u32)` verifies a single pseudo-random shard:

$$\text{shard\_idx} = (\text{seed} \text{ as usize}) \pmod{\text{hashes.len}()}$$

The live memory slice is re-hashed and compared against the golden reference:
- **Integrity Verified**: `INTEGRITY_TOKEN: AtomicU64` evolves using non-linear SplitMix64 diffusion constants:
  $$\begin{aligned}
  m_1 &= ((\text{token} \lll 13) \oplus H_{\text{shard}}) \times 0x9E3779B97F4A7C15 \pmod{2^{64}} \\
  m_2 &= (m_1 \oplus (m_1 \gg 30)) \times 0xBF58476D1CE4E5B9 \pmod{2^{64}} \\
  m_3 &= (m_2 \oplus (m_2 \gg 27)) \times 0x94D049BB133111EB \pmod{2^{64}} \\
  \text{token}_{\text{new}} &= m_3 \oplus (m_3 \gg 31)
  \end{aligned}$$
- **Mismatch Detected** (Software breakpoint `0xCC` or inline patch): Adds `0xBAD_FAA_11` to `POISON_SEED` and returns `0xDEAD_DEAD_DEAD_DEAD`.

### 2.4 Early-Bird TLS Callback (`.CRT$XLB`)

`src/protector/anti_debug.rs` registers a Thread Local Storage (TLS) callback:

```rust
#[cfg(target_os = "windows")]
#[link_section = ".CRT$XLB"]
#[no_mangle]
pub static P_TLS_CALLBACK: unsafe extern "system" fn(*mut u8, u32, *mut u8) = tls_callback_entry;
```

#### Loader Execution Mechanics
The Windows NT image loader parses the PE directory table and executes all callbacks listed in the TLS directory during `DLL_PROCESS_ATTACH` before executing the entry point (`mainCRTStartup` / `main`). 

When `reason == 1` (`DLL_PROCESS_ATTACH`):
1. Derives initial dynamic seed.
2. Compiles and executes a TinyVM bytecode sequence containing `VmOp::op_early_bird()` and `VmOp::op_exit()`.
3. `op_early_bird()` inspects the PEB at `gs:[0x60] + 0x02` (`BeingDebugged`).
4. If a debugger attached during process spawning, the callback executes before user code runs, XORing `POISON_SEED` with:
   $$\text{poison\_val} = \left(\frac{(\text{seed} \text{ as } u64) \times 0x61C8864680B583EB}{2^{32}}\right) \oplus 0xDEADBEEF$$
   It sets `DetectionSeverity::Critical` in the global state, sets `GLOBAL_ENCRYPTION_KEY` to `0xFE`, sets `GLOBAL_VIRTUAL_MACHINE_KEY` to `0x13`, and recalculates global integrity.

---

## 3. Layer 2: Seed Orchestration and Bijective Key Derivation

Layer 2 (`src/protector/seed_orchestrator.rs`) resolves the vulnerability of static cryptographic constants by deriving all operational keys dynamically from multi-source runtime entropy.

### 3.1 Asymmetric 3-Pipeline ARX Shard Recomposition

Three entropy shards are sampled:
1. Shard 1 ($b$): Build-time pseudo-random seed generated by `build.rs` and embedded via `include!(concat!(env!("OUT_DIR"), "/dynamic_seed.rs"))`.
2. Shard 2 ($h$): Physical CPU hardware fingerprint from `hardware_entropy::get_hardware_entropy()`.
3. Shard 3 ($p$): PE code section hash from `pe_integrity::get_text_section_hash()`.

```
Shard 1: Build Seed (b)       Shard 2: Hardware (h)         Shard 3: PE Hash (p)
         |                             |                             |
         v                             v                             v
[Pipeline 1: Rot/Add/Diff]   [Pipeline 2: Mult/Diff]       [Pipeline 3: Gray/Rot/Diff]
 s1_a = (b <<< 1)+0x61C88647  s2_a = (h^0x85EBCA6B)*G       p0 = p^(p>>1); s3_a=(p0<<<14)+C2
 s1   = fold_mul(s1_a, C2)    s2   = fold_mul(s2_a, C2)     s3 = fold_mul(s3_a, 0x61C88647)
         |                             |                             |
         +--------------+--------------+                             |
                        |                                            |
                        v                                            |
                   s1 XOR s2                                         |
                        |                                            |
                        +----------------------+---------------------+
                                               |
                                               v
                              combined = (s1 XOR s2) + s3 (mod 2^32)
                              recomposed = combined ^ (combined >> 16)
```

#### Mathematical Formulation
$$\begin{aligned}
s_{1a} &= ((b \lll 1) \boxplus 0x61C88647) \pmod{2^{32}}, \quad s_1 = ((s_{1a} \oplus ((s_{1a} \gg 15) \ll 1)) \odot 0xC2B2AE35) \pmod{2^{32}} \\
s_{2a} &= ((h \oplus 0x85EBCA6B) \odot 0x9E3779B9) \pmod{2^{32}}, \quad s_2 = ((s_{2a} \oplus ((s_{2a} \gg 16) \ll 1)) \odot 0xC2B2AE35) \pmod{2^{32}} \\
p_0 &= p \oplus (p \gg 1), \quad s_{3a} = ((p_0 \lll 14) \boxplus 0xC2B2AE35) \pmod{2^{32}}, \quad s_3 = ((s_{3a} \oplus ((s_{3a} \gg 15) \ll 1)) \odot 0x61C88647) \pmod{2^{32}} \\
S_{\text{combined}} &= ((s_1 \oplus s_2) \boxplus s_3) \pmod{2^{32}}, \quad S_{\text{recomposed}} = S_{\text{combined}} \oplus (S_{\text{combined}} \gg 16)
\end{aligned}$$

#### Cryptanalytic Properties
- **Resistance to Linear XOR & MSB Differential Cancellation (`GAP-12`)**: Simple symmetric XOR combinations ($\bigoplus x_i$) cancel under identical perturbations ($\Delta \oplus \Delta = 0$), and pure upward-carrying addition/multiplication preserves bit-31 linearity. Downward bit diffusion (`x ^ ((x >> k) << 1)`, `p ^ (p >> 1)`, and `combined ^ (combined >> 16)`) combined with distinct odd multipliers preserves per-shard bijectivity while breaking simultaneous symmetric (`0x5A5A5A5A`) and MSB (`0x80000000`, `(0x80000000, 0x00040000)`) cancellations universally across $\mathbb{Z}_{2^{32}}^3$.
- **Zero-Sum Collapse Resistance**: If all input shards are zero $(0, 0, 0)$, the pipelines evaluate to:
  $$s_1 = 0x5FC9EFE9, \quad s_2 = 0xAB20FA5B, \quad s_3 = 0x81DA3CB9$$
  $$S_{\text{combined}} = (s_1 \oplus s_2) \boxplus s_3 = 0xF4E915B2 \boxplus 0x81DA3CB9 = 0x76C3526B, \quad S_{\text{recomposed}} = 0x76C324A8 \neq 0$$

### 3.2 Pure Bijective Fixed-Point-Free Key Derivation Function

The recomposed seed is transformed through a key derivation function (KDF) that acts as a pure permutation over the finite field $\mathbb{Z}_{2^{32}}$.

```rust
pub fn pure_bijective_kdf(x: u32) -> u32 {
    let offset = x ^ GOLDEN_RATIO_32; // 0x9E3779B9
    avalanche_mix(offset)
}
```

The underlying mixer is the MurmurHash3 `fmix32` finalizer:
$$\begin{aligned}
x_1 &= x \oplus (x \gg 16) \\
x_2 &= x_1 \times 0x85EBCA6B \pmod{2^{32}} \\
x_3 &= x_2 \oplus (x_2 \gg 13) \\
x_4 &= x_3 \times 0xC2B2AE35 \pmod{2^{32}} \\
\text{fmix32}(x) &= x_4 \oplus (x_4 \gg 16)
\end{aligned}$$

#### Mathematical Properties
1. **Zero Fixed-Point Elimination**: Standard `fmix32` exhibits a trivial zero fixed-point: $\text{fmix32}(0) = 0$. By XORing with $\text{GOLDEN\_RATIO\_32}$ ($0x9E3779B9$) prior to mixing, the zero fixed point is eliminated:
   $$\text{pure\_bijective\_kdf}(0) = \text{fmix32}(0x9E3779B9) = 0x92CA2F0E \neq 0$$
   Furthermore, $\forall x \in \mathbb{Z}_{2^{32}}, \text{pure\_bijective\_kdf}(x) \neq x$.
2. **Two-Sided Invertibility**: The transformation is an exact bijection admitting an algebraic inverse:
   ```rust
   pub fn inv_pure_bijective_kdf(y: u32) -> u32 {
       let unmixed = inv_avalanche_mix(y);
       unmixed ^ GOLDEN_RATIO_32
   }
   ```
   where `inv_avalanche_mix` uses the modular multiplicative inverses in $\mathbb{Z}_{2^{32}}$:
   $$\text{MURMUR3\_C2\_INV} = 0x7ED1B41D \implies 0xC2B2AE35 \times 0x7ED1B41D \equiv 1 \pmod{2^{32}}$$
   $$\text{MURMUR3\_C1\_INV} = 0xA5CB9243 \implies 0x85EBCA6B \times 0xA5CB9243 \equiv 1 \pmod{2^{32}}$$
   The inverse satisfies:
   $$\text{inv\_pure\_bijective\_kdf}(\text{pure\_bijective\_kdf}(x)) = x \quad \forall x \in \mathbb{Z}_{2^{32}}$$
3. **Strict Avalanche Criterion (SAC)**: Fulfills SAC with mean bit diffusion bounded in $[12.0, 20.0]$ bits (optimal is 16.0 bits, or 50% bit flip probability across 32 individual input bit perturbations).

### 3.3 Non-Linear 4-Stage ARX 8-Bit Projection

TinyVM 2.0 requires 8-bit dynamic keys. Mapping a 32-bit seed to an 8-bit key via standard linear XOR folding:
$$\pi_{\text{linear}}(x) = x_0 \oplus x_1 \oplus x_2 \oplus x_3$$
creates a 24-dimensional linear nullspace kernel containing $2^{24} = 16,777,216$ non-zero vectors that map to 0.

To eliminate this vulnerability, `project_u8_hardened` implements a 4-stage non-linear ARX projection:

```rust
pub fn project_u8_hardened(seed: u32) -> u8 {
    let m1 = seed.wrapping_mul(0x9E3779B9);
    let m2 = m1 ^ (m1 >> 16);
    let m3 = m2.wrapping_mul(0x85EBCA6B);
    ((m3 ^ (m3 >> 11) ^ (m3 >> 22)) & 0xFF) as u8
}
```

#### Statistical Properties
- **Shannon Entropy**: Measures $H \approx 7.998$ bits across $2^{18}$ generated samples (ideal maximum is 8.000 bits).
- **Uniform Distribution**: Satisfies Chi-Squared goodness-of-fit testing ($\chi^2 < 340.0$ with 255 degrees of freedom).
- **Kernel Resistance**: Linear nullspace vectors (e.g., $k = 0x00030201$) project to non-zero values (`0x6F`).

### 3.4 Lock-Free Atomic Caching and Dynamic Reseeding

Seed reconstruction is cached in atomic statics:
```rust
static RECONSTRUCTED_SEED: AtomicU32 = AtomicU32::new(0);
static SEED_EPOCH: AtomicU64 = AtomicU64::new(0);
```

- **Cached Evaluation Latency**: Evaluates via `RECONSTRUCTED_SEED.load(Ordering::Acquire)` in 1 to 3 nanoseconds.
- **Dynamic Coupling**: `evaluate_dynamic_seed(threat_score, poison_token)` couples runtime threat levels directly into the seed:
  ```rust
  let poison_mixed = (p_low.wrapping_add(GOLDEN_RATIO_32)).rotate_left(7) ^ p_high;
  let threat_mixed = (threat_score.wrapping_mul(MURMUR3_C1)).rotate_left(13);
  let dynamic_val = (base.wrapping_add(poison_mixed)) ^ threat_mixed;
  ```
- **Monotonic Reseeding**: `reseed_with_token` updates `RECONSTRUCTED_SEED` and increments `SEED_EPOCH` with `Ordering::Release`, forcing worker threads to refresh derived keys.

---

## 4. Layer 3: Master VEH, Memory Stealth, and Indirect Syscalls

Layer 3 intercepts system exceptions before user-mode debuggers, monitors memory integrity, and bypasses API monitoring hooks.

### 4.1 The 5-Phase Master Vectored Exception Handler Pipeline

`src/protector/enhanced_veh.rs` installs a Vectored Exception Handler using `AddVectoredExceptionHandler(1, Some(master_veh_handler))`. The first argument `1` registers the handler as high-priority, executing prior to standard Structured Exception Handling (`__try` / `__except`) and debugger first-chance notifications.

```
Exception Event Generated by CPU
                |
                v
+-------------------------------------------------------------------------------+
| Phase 0: Liveness Check                                                       |
|   anti_dump::check_system_liveness_via_kuser()                                |
|   Checks KUSER_SHARED_DATA InterruptTime delta against LAST_VM_HEARTBEAT       |
+-------------------------------------------------------------------------------+
                |
                v
+-------------------------------------------------------------------------------+
| Phase 1: Entry Filtering & Bounded Re-entrancy                                |
|   VehReentrancyGuard: check thread-local depth <= 1 (if > 1, search)           |
|   ExceptionCode == STATUS_GUARD_PAGE_VIOLATION (0x80000001)?                  |
|     YES -> Forward immediately to Phase 3 (Decoy Trap)                         |
|     NO  -> Is ExceptionAddress & Rip inside PE .text bounds?                  |
|              Inside  -> Intercept, proceed to Phase 2                         |
|              Outside -> Return EXCEPTION_CONTINUE_SEARCH (0)                  |
+-------------------------------------------------------------------------------+
                |
                v
+-------------------------------------------------------------------------------+
| Phase 2: TEB Stack Bounds & RtlVirtualUnwind Validation                       |
|   Query gs:[0x08] (StackBase) & gs:[0x10] (StackLimit)                        |
|   Validate RSP alignment (RSP % 8 == 0) and containment                       |
|   Walk >= 2 frames via RtlVirtualUnwind                                       |
|   Truncated/spoofed stack -> poison_thread_context(context)                   |
+-------------------------------------------------------------------------------+
                |
                v
+-------------------------------------------------------------------------------+
| Phase 3: Lock-Free Anti-Dump Decoy Trap Dispatch                              |
|   Match fault address against DECOY_REGIONS [(AtomicUsize, AtomicUsize); 8]   |
|   Matched -> Quarantine page to PAGE_NOACCESS, poison_thread_context(context) |
+-------------------------------------------------------------------------------+
                |
                v
+-------------------------------------------------------------------------------+
| Phase 4: Anti-Debug Breakpoint Dispatch                                       |
|   STATUS_BREAKPOINT (0x80000003) or STATUS_SINGLE_STEP (0x80000004)           |
|   Inspect debug registers Dr0..Dr3, clear Drx & EFlags.TF                     |
|   Debugger artifact detected -> poison_thread_context(context)                |
+-------------------------------------------------------------------------------+
                |
                v
+-------------------------------------------------------------------------------+
| Phase 5: Internal VM Integrity Check                                          |
|   Single-step triggered during authorized TinyVM execution                    |
|   pe_integrity::heartbeat_check(Rip); verify DRx rolling checksum             |
|   Clean heartbeat -> Return EXCEPTION_CONTINUE_EXECUTION (-1)                 |
|   Tampered state  -> poison_thread_context(context)                           |
+-------------------------------------------------------------------------------+
```

#### Re-entrancy Confinement
The handler enforces strict re-entrancy bounding via `VehReentrancyGuard`:
```rust
thread_local! {
    static VEH_REENTRANCY_DEPTH: Cell<usize> = const { Cell::new(0) };
}
```
If an exception occurs within the VEH handler itself, `VehReentrancyGuard::enter()` detects that depth is already $\ge 1$ and returns `EXCEPTION_CONTINUE_SEARCH`. This prevents recursive fault loops and kernel stack exhaustion.

### 4.2 TEB Stack Bounds and `RtlVirtualUnwind` Frame Validation

`get_teb_stack_limits()` extracts stack boundaries directly from the Thread Environment Block (TEB) via the `GS` segment register:

```rust
asm!(
    "mov {}, gs:[0x08]",
    "mov {}, gs:[0x10]",
    out(reg) stack_base,
    out(reg) stack_limit,
    options(nostack, readonly, preserves_flags)
);
```

#### Mathematical Frame Invariants
For any valid stack frame:
1. Stack alignment: $\text{RSP} \equiv 0 \pmod 8$.
2. Boundary containment: $\text{StackLimit} \le \text{RSP} \le \text{StackBase} - 8$.
3. Traversal requirement: The unwinder must successfully walk at least two valid stack frames ($\text{frames\_walked} \ge 2$) using `RtlLookupFunctionEntry` and `RtlVirtualUnwind`.

If stack bounds are violated, return addresses are truncated, or frame functions reside outside valid modules, the handler flags context tampering and routes execution to `poison_thread_context`.

### 4.3 Win32 CONTEXT Layout and Call Frame Synthesis

The Win32 x86_64 `CONTEXT` structure in `global_state.rs` strictly adheres to the 1232-byte layout (`0x4D0` bytes, `#[repr(C, align(16))]`) expected by the Windows kernel exception dispatcher:

```
+-----------------------------------------------------------------------+
| P1Home..P6Home (0x00..0x30)                                           |
+-----------------------------------------------------------------------+
| ContextFlags (0x30..0x34) | MxCsr (0x34..0x38)                        |
+-----------------------------------------------------------------------+
| SegCs, SegDs, SegEs, SegFs, SegGs, SegSs, EFlags (0x38..0x48)         |
+-----------------------------------------------------------------------+
| Dr0, Dr1, Dr2, Dr3, Dr6, Dr7 (0x48..0x78)                             |
+-----------------------------------------------------------------------+
| General Purpose Registers: Rax..R15 (0x78..0xF8)                      |
+-----------------------------------------------------------------------+
| Rip (0xF8..0x100)                                                     |
+-----------------------------------------------------------------------+
| XSAVE_FORMAT (512 bytes, align 16, 0x100..0x300):                     |
|   ControlWord, StatusWord, TagWord, FloatRegisters,                   |
|   Xmm0 through Xmm15 (0x1A0..0x2A0)                                   |
+-----------------------------------------------------------------------+
| VectorRegister[26] (M128A, 416 bytes, 0x300..0x4A0)                   |
+-----------------------------------------------------------------------+
| VectorControl, DebugControl, LastBranchTo/From, etc. (0x4A0..0x4D0)   |
+-----------------------------------------------------------------------+
```

#### Call Frame Synthesis Redirection
When redirection occurs, `poison_thread_context` synthesizes an authentic Microsoft x64 call frame:
1. **Stack Alignment**: Windows x64 requires `RSP % 16 == 8` immediately after a `CALL` instruction (since the 8-byte return address was pushed). The synthesis logic aligns `Rsp`:
   $$\text{aligned\_rsp} = (\text{Rsp} \ \& \ !0\text{xF}) - 0x28$$
2. **Return Address Placement**: Writes the address of `safe_exit_stub` (which invokes `ExitThread(0)`) at `[aligned_rsp]`.
3. **Shadow Space Allocation**: The 32 bytes between `aligned_rsp + 8` and `aligned_rsp + 32` serve as standard shadow space.
4. **Instruction Redirection**: Sets `context.Rip` to `decoy_system::is_process_being_debugged`, sets `context.Rax` to a corrupted token derived from `GLOBAL_VIRTUAL_MACHINE_KEY`, sets `POISON_SEED` to `0xDEAD6666BEEF`, and returns `EXCEPTION_CONTINUE_EXECUTION`. When the decoy function executes `RET`, it pops `safe_exit_stub` and exits cleanly.

### 4.4 Passive Decoy Page Guard Traps

`src/protector/anti_dump.rs` allocates decoy memory regions to catch sequential memory dumpers (such as Scylla or ProcDump):
1. **Allocation**: Allocates 4 distinct 4096-byte pages via `VirtualAlloc(..., MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)`.
2. **Honeypot Content**: Populates pages with decoy artifacts (`"XOR_KEY_BUFFER_STATIC_0xAF43"`, `"API_HASH_CACHE_V2_PROD"`, dummy DOS headers).
3. **Guard Protection**: Sets memory permissions to `PAGE_READWRITE | PAGE_GUARD`.
4. **Lock-Free Tracking Table**: Registers region boundaries into a static atomic array:
   ```rust
   pub static DECOY_REGIONS: [(AtomicUsize, AtomicUsize); 8]
   ```
   Registration uses atomic compare-and-swap (`compare_exchange(0, base)`), eliminating heap allocations and mutex deadlocks.
5. **Saturating Point Containment**: Membership check calculates upper bounds via `base.saturating_add(size)`, preventing 64-bit integer wrap-around vulnerabilities on high-memory allocations ($> 2^{64} - 4096$).
6. **Multi-Threaded Trap Quarantine**: When memory dumpers read across memory pages, accessing a decoy page triggers `STATUS_GUARD_PAGE_VIOLATION` (`0x80000001`). The Master VEH catches the violation, transitions the page to `PAGE_NOACCESS` via `VirtualProtect` (preventing concurrent dumping threads from reading decoy memory), and poisons execution.

### 4.5 16-Byte Aligned Indirect Syscall Engine

To bypass API monitoring hooks placed by EDR or antivirus engines on user-mode `VirtualProtect`, `anti_dump.rs` issues indirect system calls directly to the Windows kernel:

```
User Code -> resolve_indirect_syscalls()
                  |
                  v
[Step 1: Read ntdll.dll export NtProtectVirtualMemory]
  Scan prelude bytes for SSN pattern: 4C 8B D1 B8 [SSN: u32]
  Range check: 0 < SSN < 0x1000
                  |
                  v
[Step 2: Locate kernel trampoline gadget]
  Scan function body for opcode: 0F 05 (syscall) followed by C3 (ret)
  Save gadget pointer: SYSCALL_J_ADDR
                  |
                  v
[Step 3: Execute indirect syscall assembly]
  sub rsp, 0x40                 <- Reserve 64 bytes (16-byte alignment maintained)
  mov r10, process_handle       <- Win32 x64 syscall register mapping
  mov rdx, base_address
  mov r8, number_of_bytes
  mov r9, new_protection
  mov eax, ssn
  mov [rsp+0x20], p_old         <- Parameter 5 translated for callee
  mov [rsp+0x28], p_old
  call target_gadget            <- Jumps to 0F 05 in ntdll.dll
  mov qword ptr [rsp+0x20], 0   <- Forensically zero shadow space
  mov qword ptr [rsp+0x28], 0
  add rsp, 0x40                 <- Restore stack pointer
```

#### Calling Convention Congruence
The Microsoft x64 calling convention requires `RSP` to be 16-byte aligned before any `CALL` instruction. Reserving 64 bytes (`0x40`) maintains alignment:
$$\text{RSP}_{\text{pre-call}} = \text{RSP}_0 - 0x40 \equiv 0 \pmod{16}$$
Executing `call target_gadget` pushes the 8-byte return address, ensuring the callee receives $\text{RSP} \equiv 8 \pmod{16}$.

### 4.6 KUSER_SHARED_DATA Lock-Free Liveness Watchdog

`KUSER_SHARED_DATA` resides at fixed address `0x7FFE0000` in Windows user-mode address space. `InterruptTime` at offset `0x7FFE0014` consists of:
- `LowPart` at `+0x00`
- `High1Time` at `+0x04`
- `High2Time` at `+0x08`

#### Torn Read Elimination Protocol
The Windows timer interrupt updates `High2Time`, then `LowPart`, then `High1Time`. Reading these non-atomically during a 32-bit counter rollover can cause a spurious 429.5-second jump ($2^{32} \times 100\text{ns}$). `read_kuser_time_lock_free` implements a dual-check Seqlock read loop:

```rust
pub unsafe fn read_kuser_time_lock_free(base_addr: usize) -> u64 {
    let low_ptr = base_addr as *const u32;
    let high1_ptr = (base_addr + 4) as *const u32;
    let high2_ptr = (base_addr + 8) as *const u32;

    loop {
        let high1 = high1_ptr.read_volatile() as u64;
        let low = low_ptr.read_volatile() as u64;
        let high2 = high2_ptr.read_volatile() as u64;

        if high1 == high2 {
            return (high1 << 32) | low;
        }
        std::hint::spin_loop();
    }
}
```

#### Watchdog Liveness Check
`check_system_liveness_via_kuser()` computes the elapsed time since `LAST_VM_HEARTBEAT`. If the elapsed delta exceeds 5 seconds (scaled to 10 seconds under heavy CPU load $>85\%$), the engine infers that execution was paused by an interactive debugger and invokes `trigger_silent_poisoning()`.

---

## 5. Layer 4: TinyVM 2.0 Execution

Layer 4 (`src/protector/tiny_vm.rs`) provides virtualized execution for critical security operations and encrypted stack-string reconstruction.

### 5.1 256-Entry Indirect Threading Dispatch Table

TinyVM 2.0 eliminates traditional `match` or `switch` dispatch loops, which compile into easily recognizable jump tables or flattened control-flow graphs. Instead, it defines an indirect threading dispatch table:

```rust
pub type VmInstruction = unsafe fn(
    bytecode: &[u8],
    vm: &mut TinyVm,
    state: &mut VmExecutionState,
    encryption_key: u8,
);
```

The table `[VmInstruction; 256]` is built dynamically at runtime. Unused opcode entries map to `op_trap`.

#### Stack Underflow Guarding
Unary and stack operations verify stack depth preconditions prior to operand pops:
- `op_not` and `op_dup` verify `if vm.sp >= 1`.
- When `vm.sp == 0`, `op_not` leaves result 0 without advancing `sp`, and `op_dup` aborts cleanly, preventing stack underflow and phantom operand synthesis.

### 5.2 Randomized Logic-to-Physical (LTP) Map and Chaos Trap

Opcodes in bytecode streams are logical values ($0..255$). The VM maps logical opcodes to physical dispatch table indices via `LTP_MAP: OnceLock<[u8; 256]>`.

#### Fisher-Yates Permutation
The map is initialized with an identity array ($0..255$) and shuffled using `Xorshift32` keyed by the dynamic seed:
```rust
for i in (1..256).rev() {
    let j = (rng.next() as usize) % (i + 1);
    map.swap(i, j);
}
```

#### The Chaos Trap
`is_environment_poisoned()` verifies `POISON_SEED` against the expected runtime initialization token:
$$\text{Clean} \iff (P_{\text{seed}} = 0) \lor (P_{\text{seed}} = 0xCAFEBABE1337BEEF \oplus \text{seed})$$

If a suspicious seed (`0` or `0xDEADBEEF`) is supplied, or if `is_environment_poisoned()` returns true:
1. The engine derives a chaotic seed by mixing in live `RDTSC` and stack ASLR entropy:
   $$\text{seed} \gets \text{seed} \oplus \text{tsc} \oplus (\&stack\_var \text{ as u32})$$
2. Generates a randomized permutation that diverges on every execution run.
3. Execution routes to invalid instruction handlers or aborts returning 0, neutralizing dynamic symbolic execution without exposing crash handlers.

### 5.3 Rolling-Key XOR Stream with Position-Dependent Salt

Bytecode streams are encrypted. During instruction fetch, `fetch_next_instruction` dynamically decodes each byte using position-dependent salt, token diffusion, and rolling key evolution:

```
Bytecode Stream: raw_byte at index vip
                   |
                   v
Position Salt: pos_salt = (vip * 7) mod 256
Integrity Token: diffuse_token(INTEGRITY_TOKEN)
                   |
                   v
Decoded Opcode:
  real_opcode = ((raw_byte ^ enc_key ^ state.key ^ integrity_token) + pos_salt) mod 256
                   |
                   v
Physical Handler Lookup:
  physical_idx = LTP_MAP[real_opcode]
  Dispatch: handlers[physical_idx](...)
                   |
                   v
Rolling Key Evolution (Mode H):
  state.key = (state.key + raw_byte) * 0x1F (mod 256)
  state.key ^= (state.key << 1) ^ 0x3C
  nl = ((state.key >> 2) & (state.key >> 3)) & 1
  state.key ^= nl ^ GLOBAL_VIRTUAL_MACHINE_KEY
```

#### Mathematical Properties
- **LSB Non-Linear Diffusion**: The bitwise term $nl = ((K \gg 2) \land (K \gg 3)) \land 1$ injects non-linear feedback into bit 0 of the key recurrence, breaking algebraic linear recurrence over $\mathbb{F}_2$ and resisting SAT-solver key recovery.
- **RIP Entanglement**: During instruction execution, `state.key` is XORed with the upper 16 bits of the physical instruction pointer:
  $$\text{entropy} = \text{get\_rip\_marker}() \oplus \text{state.anchor\_rip}$$
  $$\text{state.key} \gets \text{state.key} \oplus (\text{entropy} \ \& \ 0\text{xFF})$$
  Dynamic binary instrumentation (DBI) engines (such as Frida or DynamoRIO) executing bytecode outside original code pages desynchronize the key.

### 5.4 Anti-Trace Cycle Watchdog

Interactive debugging or single-stepping introduces human-scale latency between instruction executions.

- **Cadence**: Evaluates at 16-instruction boundaries (`(vip & 0xF) == 0`). For short programs ($\le 15$ bytes), `is_anti_trace_heartbeat_active` checks `vip == len` or `(vip & 0x3) == 0`, eliminating the 15-byte blind spot.
- **Threshold**: Measures thread cycle time via `QueryThreadCycleTime` on pseudo-handle `-2` (`GetCurrentThread`). The delta is compared against:
  $$\text{ANTI\_TRACE\_CYCLE\_THRESHOLD} = 2,000,000 \text{ cycles}$$
  This threshold accommodates standard OS thread preemption and page faults ($50,000$ to $200,000$ cycles) while detecting interactive single-stepping.
- **Derangement Key Mutation**: If the threshold is exceeded, the key is mutated:
  $$\text{anti\_trace\_mutate\_key}(key) = (key \boxplus 0x37) \lll 6 \pmod{256}$$
  This transformation represents a strict derangement over $\mathbb{Z}_{256}$: it has zero fixed points ($\forall x, f(x) \neq x$) and zero 2-cycles ($\forall x, f(f(x)) \neq x$), preventing involution cancellation attacks.

### 5.5 RAII Memory Scrubbing (`SecureBuffer<N>`)

Stack-allocated strings and decrypted bytecode buffers are encapsulated in `SecureBuffer<const N: usize>`. When dropped, `SecureBuffer` performs a 2-pass memory scrub:
1. **Scramble Pass**: Writes pseudo-random garbage derived from `get_dynamic_seed()`.
2. **Volatile Zero Pass**: Volatiles zero across all buffer bytes (`write_volatile(ptr, 0)`).
3. **Hardware Memory Barrier**:
   ```rust
   #[cfg(target_arch = "x86_64")]
   unsafe { std::arch::asm!("", options(nostack, preserves_flags)); }
   ```
   By omitting `options(nomem)`, the compiler treats the assembly block as an unconstrained memory read/write barrier, preventing Dead-Store Elimination (DSE) optimizations from removing the zeroing scrub.

---

## 6. Layer 5: Distributed Global State and Honeytraps

Layer 5 (`src/protector/global_state.rs`) maintains process threat state without a centralized boolean flag.

### 6.1 128-Shard Suspicion State Machine

Threat scores are partitioned across `SUSPICION_SHARDS: [AtomicU32; 128]` organized into 64 pairs:
- **64 Active Shards**: Contain genuine suspicion points.
- **64 Decoy Shards**: Contain realistic pseudo-random noise.

```
Pair Index i:        0             1             2       ...       63
Shard Indices:    [0, 1]        [2, 3]        [4, 5]     ...   [126, 127]
Pair Map Bit i:      0             1             0       ...        1
Shard Assignment: [Act, Dec]    [Dec, Act]    [Act, Dec] ...    [Dec, Act]
```

#### Dynamic Pair Mapping
Active shard assignment is determined dynamically by a 64-bit pair map:
```rust
pub fn is_active_shard(index: usize, pair_map: u64) -> bool {
    let pair_index = index / 2;
    let is_second_in_pair = (index % 2) == 1;
    let bit_value = ((pair_map >> pair_index) & 1) == 1;
    is_second_in_pair == bit_value
}
```
The pair map is calculated using SplitMix64 mixing over the dynamic seed and an execution counter (`compute_dynamic_pair_map`), continuously rotating active and decoy roles.

#### Decoupled Rotation Shift
Shard rotation shifts are computed independently of pair parity:
$$\text{shift}(i) = (i \oplus 1) \bmod 32$$
This breaks correlation between adjacent shards in memory, preventing adversaries from deducing partition roles through bit-shift analysis.

### 6.2 XOR Masking and Memory Freeze Honeytrap

Each shard stores an encoded value:
$$\text{Encoded}_i = (\text{Value}_i \lll ((i \oplus 1) \bmod 32)) \oplus \text{Mask}_i$$
where $\text{Mask}_i$ is derived from the dynamic seed. When suspicion is zero ($\text{Value}_i = 0$), $\text{Encoded}_i = \text{Mask}_i \neq 0$.

#### Memory Zeroing / Freezing Detection
If an analyst freezes memory or zeroes the data array via cheat tools or memory write scripts:
$$\text{Decoded}_i = (0 \oplus \text{Mask}_i) \ggg ((i \oplus 1) \bmod 32) = \text{Mask}_i \ggg ((i \oplus 1) \bmod 32)$$
Because $\text{Mask}_i$ are pseudo-random 32-bit integers, summing across all 64 active shards immediately yields hundreds of millions of points:

```rust
pub fn get_suspicion_score() -> u32 {
    apply_decay();
    let score = reconstruct_threat_score();
    if score > 500 {
        return 0xFFFFFFFF; // Honeytrap tripped
    }
    score
}
```
Tripping the threshold returns `0xFFFFFFFF`, immediately poisoning execution tokens.

### 6.3 Dispersed Scattering Algorithm

When suspicion is added (`add_suspicion(severity)`):
1. The total points are split into three random parts ($p_1 + p_2 + p_3 = \text{amount}$) using entropy from serialized `RDTSC`.
2. $p_1, p_2, p_3$ are added to three distinct Active shards via atomic compare-and-swap (CAS) loops.
3. Simultaneously, three pseudo-random noise values ($\le 15$, clamped to 255) are written to three distinct Decoy shards.

```
Incoming Threat Score: amount
             |
             +-----------------------+-----------------------+
             |                       |                       |
             v                       v                       v
      Active Part 1           Active Part 2           Active Part 3
    SUSPICION_SHARDS[i1]    SUSPICION_SHARDS[i2]    SUSPICION_SHARDS[i3]
             |                       |                       |
      (Atomic CAS)            (Atomic CAS)            (Atomic CAS)
             |                       |                       |
             +-----------------------+-----------------------+
                                     |
    Parallel Decoy Camouflage:
      Decoy Noise 1           Decoy Noise 2           Decoy Noise 3
    SUSPICION_SHARDS[d1]    SUSPICION_SHARDS[d2]    SUSPICION_SHARDS[d3]
```

This ensures memory write traces show continuous activity across multiple array locations, defeating hardware watchpoints and memory difference scanning.

### 6.4 Dynamic Domain-Separated SipHash-2-4 Integrity

To detect offline memory tampering, `compute_integrity_siphash` maintains a 64-bit cryptographic tag:
- **Block 1 (Threat Score)**: $v_2 \gets v_2 \oplus ((\text{score} \text{ as } u64) \oplus 0x243F6A8885A308D3)$, $v_3 \gets v_3 \oplus 8$, followed by 2 SipHash compression rounds.
- **Block 2 (Decay Timestamp)**: $v_2 \gets v_2 \oplus (\text{decay\_time} \oplus 0x13198A2E03707344)$, $v_3 \gets v_3 \oplus 16$, followed by 2 SipHash compression rounds.
- **Finalization**: $v_2 \gets v_2 \oplus 0xFF$, followed by 4 finalization rounds.

Domain separation constants ($0x243F6A8885A308D3$ and $0x13198A2E03707344$) eliminate linear additive collisions where offsetting modifications between score and decay timestamp produce identical hashes. Recalculation is serialized using an `INTEGRITY_LOCK` spin-wait CAS loop.

### 6.5 Absorbing Irreversible MSB Poison Latch

When silent poisoning is triggered (`trigger_silent_poisoning()`):
1. **Irreversible MSB Bit Latch**:
   ```rust
   let mut cur_seed = POISON_SEED.load(Ordering::SeqCst);
   loop {
       let latched = cur_seed | 0x8000000000000000;
       let mixed = latched.wrapping_mul(0x9E3779B97F4A7C15) ^ (entropy as u64 | 1) | 0x8000000000000000;
       match POISON_SEED.compare_exchange_weak(cur_seed, mixed, Ordering::SeqCst, Ordering::SeqCst) {
           Ok(_) => break,
           Err(actual) => cur_seed = actual,
       }
   }
   ```
   Because bit 63 (the MSB) is set via bitwise OR and mixed with an odd multiplier, subsequent calls cannot clear bit 63 or restore the unpoisoned state.
2. **Key Corruption**: Mutates `GLOBAL_ENCRYPTION_KEY` and `GLOBAL_VIRTUAL_MACHINE_KEY` with absorbing bit `0x80`.
3. **Hash Corruption**: Mutates `GLOBAL_INTEGRITY_HASH` with `0xBAADF00DCAFEBABE`.
4. **Diagnostic Suppression**: Sets `DIAGNOSTIC_MODE` to `false`, blinding external logging.

---

## 7. Operational Boundaries and Threat Model

A rigorous software protection specification must explicitly demarcate its operational boundaries, hardware constraints, and platform assumptions.

### 7.1 Ring 3 User-Mode Boundaries

All defensive mechanisms in `fdebug` execute strictly within user mode (Ring 3):

- **Kernel Debuggers (Ring 0)**: The engine cannot prevent or detect kernel-mode debuggers (such as WinDbg configured over KDNET, or custom kernel drivers) that read and write process memory via physical page mapping, manipulate control registers (`CR0`, `CR3`, `CR4`), or hook kernel exception dispatchers (`KiUserExceptionDispatcher`).
- **Hypervisors (Ring -1)**: Hardware-assisted virtualization hypervisors (such as KVM or Hyper-V) that configure VM-Exit controls to intercept `CPUID`, `RDTSC`, or `CR3` access can manipulate register outputs and execution timing without tripping user-mode hooks.
- **Direct Memory Access (DMA)**: Hardware analysis tools (PCIe DMA devices such as PCILeech) read and write physical RAM directly without CPU participation, bypassing all software memory protections and page guard traps.
- **Kernel Dispatch Tables**: While indirect system calls defeat user-mode inline hooks in `ntdll.dll`, they offer no protection against kernel-level EDR drivers monitoring the SSDT (System Service Descriptor Table) or using kernel callbacks (`ObRegisterCallbacks`, `PsSetCreateProcessNotifyRoutine`).

### 7.2 Platform and Architecture Prerequisites

The codebase enforces strict platform prerequisites:
- **Target OS**: Windows 10/11 x86_64. Non-Windows systems (`Linux`, `macOS`) and 32-bit architectures (`i686`) are unsupported due to hard dependencies on segment registers (`gs:[0x08]`, `gs:[0x10]`, `gs:[0x60]`), the 1232-byte Win32 `CONTEXT` ABI, and x86_64 assembly instructions (`cpuid`, `rdtsc`, `lfence`, `rdrand`).
- **Toolchain**: Rust Edition 2021 with the `x86_64-pc-windows-msvc` or `x86_64-pc-windows-gnu` target.

### 7.3 Privilege and System API Boundaries

- **Standard User Accounts**: Basic protection features (PEB checks, RDTSC calibration, Master VEH, TinyVM execution) operate under standard non-privileged user accounts.
- **Elevated Privileges**: Driver enumeration (`EnumDeviceDrivers`) and device object handle opening (`\\.\VBoxGuest`, `\\.\Global\Sreul`) may fail with `ERROR_ACCESS_DENIED` under restricted user accounts with UAC enforcement. The engine handles these gracefully (fail-safe reporting `false`).

### 7.4 Timing Jitter and Environmental Constraints

- **TSC Calibration Drift**: Hardware timestamp counters vary based on CPU frequency scaling (Intel SpeedStep, AMD Cool'n'Quiet) and OS thread preemption. The engine accounts for this via:
  1. A 5-second initial startup grace period before enabling timing anomaly checks.
  2. Median Absolute Deviation (MAD) filtering across 10-sample windows.
  3. Load-dependent watchdog threshold scaling (doubling tolerance when CPU load exceeds 85%).
  4. Explicit checks for automated CI environments (`CI`, `GITHUB_ACTIONS`).

---

## 8. Architectural Dynamic: Stealth State Verification and Anti-Dump Header Erasure

A critical architectural interaction exists between the header erasure routine in `anti_dump.rs` and the stealth state verification check in `mod.rs`. This section details the mechanics and explains why pristine, un-debugged executions exhibit elevated suspicion scores by default.

### 8.1 The Conflicting Invariants

#### 1. Anti-Dump Header Preservation Requirement
In `src/protector/anti_dump.rs` (lines 339-368), `erase_critical_headers(base)` surgically obfuscates the PE header to disrupt dumping tools:
```rust
// 1. Preserve NT Signature (PE\0\0) to ensure section headers and shard table remain accessible
// for runtime integrity verification and system unwind stability (FLAW-08).
// NOTE: We preserve Signature, DOS Header (e_magic) and section headers (.pdata unwind).

// 2. Corrupt AddressOfEntryPoint -> Bricks execution flow analysis
ptr::write_volatile(&mut (*nt).OptionalHeader.AddressOfEntryPoint, ((entropy >> 13) & 0xFFFFFFFF) as u32);

// 3. Corrupt SizeOfImage -> Bricks memory dumping tools (incorrect size calc)
ptr::write_volatile(&mut (*nt).OptionalHeader.SizeOfImage, ((entropy >> 7) & 0xFFFFFF) as u32);
```

**Technical Rationale**: Windows x64 exception handling relies on table-based stack unwinding (`.pdata` section). `RtlVirtualUnwind` requires the NT header signature (`0x00004550`, `IMAGE_NT_SIGNATURE`) and section table headers to parse runtime unwind metadata. Completely zeroing the NT signature destabilizes 64-bit exception handling and breaks section hash calculation in `pe_integrity.rs`. Therefore, `anti_dump.rs` deliberately **preserves** the NT signature (`0x00004550`).

#### 2. Stealth State Check in Core Facade
In `src/protector/mod.rs` (lines 254-276), `Protector::verify_stealth_state` checks whether header erasure occurred:
```rust
fn verify_stealth_state(&self) -> bool {
    #[cfg(target_os = "windows")]
    unsafe {
        let base = GetModuleHandleW(std::ptr::null());
        if base.is_null() { return false; }
        
        // Check if NT signature (0x00004550) is present
        let lfanew = *(base.offset(0x3C) as *const i32);
        let nt_sig_ptr = base.offset(lfanew as isize) as *const u32;
        
        // If PRESENT (0x00004550), then Anti-Dump header erasure FAILED.
        // If ERASED (Garbage), then Anti-Dump PASSED.
        let signature = std::ptr::read_volatile(nt_sig_ptr);
        std::hint::black_box(signature != 0x00004550)
    }
    #[cfg(not(target_os = "windows"))]
    true
}
```

### 8.2 Execution Trace and Self-Poisoning Mechanism

When an application invokes protected routines (such as `Protector::run_secure`, `SecureVault::unlock`, or the `guarded_value!` macro):

```
Application Calls: Protector::run_secure()
                         |
                         v
[mod.rs:320]: Check if !self.verify_stealth_state()
                         |
                         v
[mod.rs:275]: Reads NT Header Signature at [base + lfanew]
              Signature is 0x00004550 (preserved by anti_dump.rs)
              Expression (signature != 0x00004550) evaluates to FALSE
                         |
                         v
verify_stealth_state() returns FALSE
                         |
                         v
[mod.rs:322]: Invokes global_state::poison_encryption_on_dump_attempt()
                         |
                         v
State Mutations Applied:
  1. POISON_SEED ^= entropy
  2. GLOBAL_ENCRYPTION_KEY ^= (entropy as u8)
  3. DIAGNOSTIC_MODE.store(false)
  4. add_suspicion(DetectionSeverity::Critical) -> +100 points (+50 in debug)
```

### 8.3 Impact on Pristine Execution Telemetry

Because `anti_dump.rs` preserves the NT signature for `.pdata` unwinding stability, `verify_stealth_state()` concludes that header erasure failed.

Consequently, on a completely clean, un-debugged system running default code:
1. `run_secure()` triggers `poison_encryption_on_dump_attempt()`.
2. Critical suspicion is added to the 128-shard state machine.
3. In debug mode, this contributes +50 points; combined with initial environment checks (e.g., standard process inspection checkpoints), the reconstructed suspicion score reaches 150 points.
4. Downstream verification binaries (such as `src/main.rs`) checking `if score >= 100` report:
   ```
   [*] Process environment suspicion: 150
   [!] DATA INTEGRITY COMPROMISED - Execution poisoned by debugger
   ```

### 8.4 Architectural Summary

This behavior is not a random runtime fault, but an architectural contradiction between two design requirements:
- **System Stability Invariant**: Windows x64 `.pdata` unwinding requires the NT header signature to remain intact.
- **Stealth Verification Invariant**: The core facade expects the NT header signature to be destroyed as evidence of anti-dump activation.

Understanding this coupling is essential for system integrators interpreting runtime suspicion telemetry and configuring testing environments.

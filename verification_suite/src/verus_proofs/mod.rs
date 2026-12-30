//! Verus Formal Deductive Verification Module Root
//!
//! Provides mathematical models, specifications, and Z3 SMT proofs for:
//! 1. TinyVM instruction semantics & rolling-key bijectivity
//! 2. Silent corruption & golden ratio key derivation divergence
//! 3. Seed orchestrator Murmur3 finalizer bijectivity & 128-shard partition

// Dual-mode macro and builtin resolution:
// Under standalone Verus: builtin and builtin_macros are injected into prelude.
// Under standard Cargo: import from verus_builtin and verus_builtin_macros.
#[cfg(not(verus_keep_ghost))]
pub use verus_builtin::*;
#[cfg(not(verus_keep_ghost))]
pub use verus_builtin_macros::verus;

#[cfg(verus_keep_ghost)]
use verus_builtin::*;
#[cfg(verus_keep_ghost)]
use verus_builtin_macros::*;
#[cfg(verus_keep_ghost)]
use vstd::array::ArrayAdditionalSpecFns;

pub mod anti_debug_invariants;
pub mod anti_dump_decoy_invariants;
pub mod audit_defect_invariants;
pub mod global_state_invariants;
pub mod pe_integrity_math;
pub mod public_key_material_proofs;
pub mod seed_orchestration;
pub mod silent_corruption_math;
pub mod stealth_veh_invariants;
pub mod string_obfuscation_proofs;
pub mod tiny_vm_semantics;

pub use anti_debug_invariants::*;
pub use anti_dump_decoy_invariants::*;
pub use global_state_invariants::*;
pub use pe_integrity_math::*;
pub use public_key_material_proofs::*;
pub use seed_orchestration::*;
pub use silent_corruption_math::*;
pub use stealth_veh_invariants::*;
pub use string_obfuscation_proofs::*;
pub use tiny_vm_semantics::*;

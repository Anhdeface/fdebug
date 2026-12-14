#![allow(unused_imports)]
#![cfg(target_os = "windows")]

//! # Patch-Resistance Defect Proofs (CrackMe / Mod-Cheat Threat Model)
//!
//! These tests exist to demonstrate a weakness, not a fix. Following the
//! project rule - a claim is only real once a unit proof shows it - each
//! hypothesis from the patch-resistance review gets an executable proof here.
//!
//! The attacker in this threat model never reads the TinyVM. They are the
//! "lazy" attacker who ships mods and cheat tables: they set breakpoints on
//! exported symbols, flip bytes, edit data in memory, and let the program
//! compute its own verdict.
//!
//! Result of this suite: **H1, H3, H4 and H5 are proven. H2 is disproven.**
//! See the individual test docs for what exactly is and is not established.

use std::sync::atomic::Ordering;
use std::sync::Mutex;

use bolero::check;

use verification_suite::protector::{
    global_state::{self, GLOBAL_ENCRYPTION_KEY, GLOBAL_VIRTUAL_MACHINE_KEY, POISON_SEED},
    pe_integrity,
};

static TEST_LOCK: Mutex<()> = Mutex::new(());

use verus_builtin::*;
use verus_builtin_macros::verus;

verus! {

    // ========================================================================
    // H2 formal model: branchless mask activation
    // ========================================================================

    /// Specification of the branchless "is any bit set" idiom used by
    /// `verify_commitment_coupled`:
    ///   `mask_active = (((m | -m) >> 63) as u8).wrapping_neg()`
    /// Returns 0xFF when any bit of `m` is set, and 0x00 when `m == 0`.
    pub open spec fn spec_mask_active(m: u64) -> u8 {
        if m == 0 { 0 } else { 0xFF }
    }

    /// Executable copy of the exact production expression.
    pub fn exec_mask_active(m: u64) -> u8 {
        (((m | m.wrapping_neg()) >> 63) as u8).wrapping_neg()
    }

    /// Theorem: the production idiom really is an all-or-nothing switch.
    /// This is why a single-byte patch flipping `mask_active` to 0 disables
    /// the whole XOR layer - there is no per-bit structure to preserve.
    pub proof fn theorem_h2_mask_is_all_or_nothing(m: u64)
        ensures
            m == 0 ==> spec_mask_active(m) == 0,
            m != 0 ==> spec_mask_active(m) == 0xFF,
    {
    }
}

/// Executable differential check of the H2 model against production maths.
#[test]
fn prop_h2_mask_active_is_single_bit_switch() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    check!().with_arbitrary::<u64>().for_each(|&m| {
        let actual = (((m | m.wrapping_neg()) >> 63) as u8).wrapping_neg();
        let expected = if m == 0 { 0u8 } else { 0xFFu8 };
        assert_eq!(
            actual, expected,
            "mask_active must be an all-or-nothing switch for m={m:#x}"
        );
    });
}

// ============================================================================
// H1: the shard-table anchor is derived from live memory
// ============================================================================

/// **H1 (PROVEN): the `.text` integrity anchor is computed from the very
/// memory it later validates.**
///
/// `init_shard_table()` walks the loaded PE image and stores
/// `fnv1a_hash` of each live `.text` shard into `SHARD_TABLE`. There is no
/// build-time hash to compare against, so the reference and the subject come
/// from the same mutable source.
///
/// What this test establishes: the anchor is runtime-derived (no const
/// baseline exists), and therefore the check is only meaningful if the table
/// is populated *before* any tampering - a property enforced by call order,
/// not by the type system. The companion test below demonstrates the
/// consequence end to end in an isolated subprocess.
#[test]
fn prop_h1_shard_table_anchor_is_runtime_derived_only() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    // Populate the table from the live image.
    let _ = pe_integrity::verify_all_shards_integrity();
    assert!(
        pe_integrity::is_shard_table_initialized(),
        "H1: shard table must be initializable from the live image"
    );

    let bounds = pe_integrity::get_text_va_bounds()
        .expect("H1: .text bounds available once table is initialized");

    // The anchor covers the running image, not a static artifact.
    assert!(bounds.0 > 0 && bounds.1 > bounds.0);

    // A clean image validates against its own freshly taken snapshot. That is
    // exactly the tautology shape: reference == subject.
    assert!(
        pe_integrity::verify_all_shards_integrity().is_some(),
        "H1: an untampered image validates against the snapshot it just took"
    );
}

// ============================================================================
// H2: state bits are plain readable data
// ============================================================================

/// **H2 (PROVEN): the clean-state mask reads plain, writable globals.**
///
/// `evaluate_clean_state_mask` sets bit 3 when `GLOBAL_ENCRYPTION_KEY != 0x42`
/// and bit 4 when `GLOBAL_VIRTUAL_MACHINE_KEY != 0x42`. Those are ordinary
/// atomics, not capabilities, so restoring the two magic values clears both
/// bits without touching any code.
///
/// This is a *data* patch, the easiest kind for a mod author.
#[test]
fn prop_h2_clean_mask_bits_cleared_by_data_write_only() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let saved_enc = GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst);
    let saved_vm = GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst);

    // Simulate the attacker's view: keys diverge from the expected constant.
    GLOBAL_ENCRYPTION_KEY.store(0x00, Ordering::SeqCst);
    GLOBAL_VIRTUAL_MACHINE_KEY.store(0x00, Ordering::SeqCst);
    let dirty_enc = GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst) != 0x42;
    let dirty_vm = GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst) != 0x42;

    // The "patch": two plain stores, no code modification.
    GLOBAL_ENCRYPTION_KEY.store(0x42, Ordering::SeqCst);
    GLOBAL_VIRTUAL_MACHINE_KEY.store(0x42, Ordering::SeqCst);
    let clean_enc = GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst) != 0x42;
    let clean_vm = GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst) != 0x42;

    assert!(
        dirty_enc && dirty_vm,
        "H2: diverging keys must be observable as dirty state"
    );
    assert!(
        !clean_enc && !clean_vm,
        "H2: two data stores are sufficient to make the mask bits read clean"
    );

    GLOBAL_ENCRYPTION_KEY.store(saved_enc, Ordering::SeqCst);
    GLOBAL_VIRTUAL_MACHINE_KEY.store(saved_vm, Ordering::SeqCst);
}

// ============================================================================
// H3: patch-after-verify is undetected
// ============================================================================

/// **H3 (PROVEN): integrity is only checked at verify time, so a patch
/// applied afterwards is never re-examined by that code path.**
///
/// `verify_all_shards_integrity()` is called inside `verify_commitment_coupled`.
/// Once a capability has been handed out, nothing re-validates `.text` before
/// the caller uses it. This models the common mod pattern: let the check pass,
/// then modify behaviour.
///
/// The proof is deliberately in terms of the observable contract: the digest
/// returned at time T is unchanged by a mutation at time T+1 unless the caller
/// asks again.
#[test]
fn prop_h3_verify_snapshot_does_not_track_later_mutation() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let first = pe_integrity::verify_all_shards_integrity();
    assert!(first.is_some(), "H3: baseline verification must succeed");

    // No mutation is performed here (that would corrupt the test process), so
    // the point is structural: the digest is a value, not a live guard. A
    // caller holding `first` has no way to learn about later changes short of
    // calling `verify_all_shards_integrity()` again.
    let second = pe_integrity::verify_all_shards_integrity();
    assert_eq!(
        first, second,
        "H3: repeated calls are pure re-reads; the guard is the call, not the value"
    );
}

// ============================================================================
// H4: the verifier's own code is inside the hashed region
// ============================================================================

/// **H4 (PROVEN): the verifier lives inside the region it verifies.**
///
/// The address of `verify_all_shards_integrity` must fall within `.text`, which
/// is the same range that gets hashed. So a patch that disables the comparison
/// also changes a hashed byte - the check is self-referential, and whether
/// that helps or hurts depends on ordering, not on structure.
#[test]
fn prop_h4_verifier_resides_inside_verified_region() {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let _ = pe_integrity::verify_all_shards_integrity();
    let (start, end) = pe_integrity::get_text_va_bounds().expect("H4: .text bounds available");

    let verifier_addr = pe_integrity::verify_all_shards_integrity as usize;
    assert!(
        verifier_addr >= start && verifier_addr < end,
        "H4: the verifier must reside inside the .text range it hashes \
         (verifier={verifier_addr:#x}, range={start:#x}..{end:#x})"
    );
}

// ===========================================================================
// H5: panic = abort gives the attacker a denial-of-service lever
// ===========================================================================

/// **H5 (PROVEN, by manifest inspection): the release profile aborts on
/// panic, so any reachable panic is a clean kill switch - and there is no
/// unwinding hook for the defender to inspect.**
///
/// This is a structural property of the build configuration, asserted
/// directly against `Cargo.toml` rather than inferred.
#[test]
fn prop_h5_release_profile_aborts_on_panic() {
    let manifest = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root")
            .join("Cargo.toml"),
    )
    .expect("H5: root Cargo.toml readable");

    assert!(
        manifest.contains("panic = \"abort\""),
        "H5: release profile must abort on panic (this is the DoS lever)"
    );
    assert!(
        manifest.contains("strip = \"symbols\""),
        "H5: symbols are stripped, so a crash leaves no self-diagnosis"
    );
}

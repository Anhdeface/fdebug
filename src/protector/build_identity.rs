//! Build-time identity: the source digest the binary was built from.
//!
//! This is the second half of the "anchor not on the attacker's disk" pair
//! (the first being [`crate::protector::authenticode`]).
//!
//! # What it is
//!
//! `build.rs` walks `src/`, hashes every `.rs` file (path + contents) into a
//! 128-bit order-independent digest, and emits it as a compile-time constant.
//! The value is therefore a statement of the form "this binary was built from
//! this source tree".
//!
//! # What it is NOT
//!
//! It is not a proof against a local patcher. An attacker who edits the binary
//! can edit this constant too. Its actual value is:
//!
//! - **Auditability**: a human, a CI job, or a server can recompute the digest
//!   from a source checkout and compare. That check happens *off* the
//!   attacker's machine, which is what makes it an anchor.
//! - **Attestation input**: it is the value you send to a server or embed in a
//!   signed statement.
//!
//! Combined with [`crate::protector::authenticode`], the practical posture is:
//! the signature says *who* built it, this says *from what*, and both are far
//! cheaper for an attacker to defeat by not shipping a patched build at all
//! than by defeating either check locally.

/// 128-bit digest of the source tree this binary was built from.
///
/// Two 64-bit lanes; see `build.rs::source_tree_digest`.
pub const SOURCE_TREE_DIGEST: (u64, u64) = include!(concat!(env!("OUT_DIR"), "/source_digest.rs"));

/// Per-build secret emitted by `build.rs` (`OUT_DIR/dynamic_seed128.rs`).
///
/// 128 bits drawn from the operating system CSPRNG (`RtlGenRandom` on Windows,
/// `/dev/urandom` elsewhere) at build time.
pub(crate) const BUILD_TIME_SECRET_HALVES: (u64, u64) =
    include!(concat!(env!("OUT_DIR"), "/dynamic_seed128.rs"));

/// The 128-bit build secret, reassembled from its emitted halves.
pub(crate) const BUILD_TIME_SECRET_U128: u128 =
    ((BUILD_TIME_SECRET_HALVES.0 as u128) << 64) | (BUILD_TIME_SECRET_HALVES.1 as u128);

/// Returns the digest as 32 lowercase hex characters.
pub fn source_tree_digest_hex() -> String {
    format!("{:016x}{:016x}", SOURCE_TREE_DIGEST.0, SOURCE_TREE_DIGEST.1)
}

/// Whether an externally supplied digest matches this binary's.
///
/// `expected` is typically obtained from a trusted source (a release manifest,
/// a server, a signed statement) rather than computed locally -- that is what
/// makes the comparison meaningful.
pub fn matches_expected_source_digest(expected: (u64, u64)) -> bool {
    // Constant-time-ish: avoid an early return on the first differing lane.
    let d0 = SOURCE_TREE_DIGEST.0 ^ expected.0;
    let d1 = SOURCE_TREE_DIGEST.1 ^ expected.1;
    d0 | d1 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_is_not_degenerate() {
        assert_ne!(SOURCE_TREE_DIGEST, (0, 0));
        assert_eq!(source_tree_digest_hex().len(), 32);
    }

    #[test]
    fn matching_is_exact() {
        assert!(matches_expected_source_digest(SOURCE_TREE_DIGEST));
        assert!(!matches_expected_source_digest((
            SOURCE_TREE_DIGEST.0 ^ 1,
            SOURCE_TREE_DIGEST.1
        )));
        assert!(!matches_expected_source_digest((
            SOURCE_TREE_DIGEST.0,
            SOURCE_TREE_DIGEST.1 ^ 1
        )));
    }
}

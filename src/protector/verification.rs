#![allow(dead_code)]

//! Non-Invertible Cryptographic Verification & Capability Sealing
//!
//! Pure-Rust, zero-dependency cryptographic primitives (`sha256`, `hmac_sha256`,
//! `derive_domain_key`, `constant_time_eq`, `sha256_ctr_xor`) and the
//! TinyVM + PE-integrity coupled verification core (`SecretCommitment`,
//! `VerifiedCapability`, `SealedPayload`, `StaticSealedPayload`).
//!
//! ## Security Design
//! - Verification digests use domain `"fdebug:verify:v1" || context`.
//! - Capability / sealing keys use domain `"fdebug:seal:v1" || context` and are
//!   NEVER stored in the binary; they are derived exclusively from the caller's
//!   candidate input and branchlessly coupled to TinyVM, PE `.text` shard
//!   integrity, and runtime clean-state masks.

use core::hint::black_box;
use core::ptr::write_volatile;
use std::sync::atomic::Ordering;

use crate::protector::seed_orchestrator;

#[cfg(target_os = "windows")]
use crate::protector::{anti_debug, global_state, pe_integrity, tiny_vm};

/// Verify-domain separator, decoded from its obfuscated form at first use.
///
/// The literal exists in the binary only as position-dependent keystream
/// ciphertext (see `tiny_vm::string_keystream_byte`), so a static analyst cannot
/// recover it with `strings` or a hex scan.
#[inline(never)]
fn verify_domain_prefix() -> [u8; 16] {
    #[cfg(target_os = "windows")]
    {
        let buf = crate::dynamic_str!("fdebug:verify:v1");
        let mut out = [0u8; 16];
        out.copy_from_slice(&buf);
        out
    }
    #[cfg(not(target_os = "windows"))]
    {
        const MASK: u8 = 0x5A;
        const ENC: [u8; 16] = [
            b'f' ^ MASK,
            b'd' ^ MASK,
            b'e' ^ MASK,
            b'b' ^ MASK,
            b'u' ^ MASK,
            b'g' ^ MASK,
            b':' ^ MASK,
            b'v' ^ MASK,
            b'e' ^ MASK,
            b'r' ^ MASK,
            b'i' ^ MASK,
            b'f' ^ MASK,
            b'y' ^ MASK,
            b':' ^ MASK,
            b'v' ^ MASK,
            b'1' ^ MASK,
        ];
        let key = black_box(MASK);
        let mut out = [0u8; 16];
        for (dst, &src) in out.iter_mut().zip(ENC.iter()) {
            *dst = src ^ key;
        }
        out
    }
}

/// Seal-domain separator, decoded from its obfuscated form at first use.
///
/// `SEAL_DOMAIN_PREFIX` was a 16-byte buffer holding the 14-byte tag plus two
/// trailing NULs; the zero padding is reproduced here explicitly.
#[inline(never)]
fn seal_domain_prefix() -> [u8; 16] {
    #[cfg(target_os = "windows")]
    {
        let buf = crate::dynamic_str!("fdebug:seal:v1");
        let mut out = [0u8; 16];
        out[..14].copy_from_slice(&buf);
        out
    }
    #[cfg(not(target_os = "windows"))]
    {
        const MASK: u8 = 0x5A;
        const ENC: [u8; 14] = [
            b'f' ^ MASK,
            b'd' ^ MASK,
            b'e' ^ MASK,
            b'b' ^ MASK,
            b'u' ^ MASK,
            b'g' ^ MASK,
            b':' ^ MASK,
            b's' ^ MASK,
            b'e' ^ MASK,
            b'a' ^ MASK,
            b'l' ^ MASK,
            b':' ^ MASK,
            b'v' ^ MASK,
            b'1' ^ MASK,
        ];
        let key = black_box(MASK);
        let mut out = [0u8; 16];
        for (dst, &src) in out[..14].iter_mut().zip(ENC.iter()) {
            *dst = src ^ key;
        }
        out
    }
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

#[inline(always)]
fn volatile_zero(buf: &mut [u8]) {
    for slot in buf.iter_mut() {
        unsafe {
            write_volatile(slot, 0);
        }
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

#[inline(always)]
fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, word) in w.iter_mut().take(16).enumerate() {
        let base = i * 4;
        let b0 = block.get(base).copied().unwrap_or(0);
        let b1 = block.get(base + 1).copied().unwrap_or(0);
        let b2 = block.get(base + 2).copied().unwrap_or(0);
        let b3 = block.get(base + 3).copied().unwrap_or(0);
        *word = u32::from_be_bytes([b0, b1, b2, b3]);
    }
    for i in 16..64 {
        let w15 = w.get(i - 15).copied().unwrap_or(0);
        let w2 = w.get(i - 2).copied().unwrap_or(0);
        let w16 = w.get(i - 16).copied().unwrap_or(0);
        let w7 = w.get(i - 7).copied().unwrap_or(0);
        let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
        let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
        if let Some(slot) = w.get_mut(i) {
            *slot = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
        }
    }

    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let ki = SHA256_K.get(i).copied().unwrap_or(0);
        let wi = w.get(i).copied().unwrap_or(0);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(ki)
            .wrapping_add(wi);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// FIPS 180-4 SHA-256 hash over an arbitrary byte slice.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = SHA256_H0;
    let mut offset = 0usize;
    while offset + 64 <= data.len() {
        let mut block = [0u8; 64];
        if let Some(chunk) = data.get(offset..offset + 64) {
            block.copy_from_slice(chunk);
        }
        sha256_compress(&mut state, &block);
        offset += 64;
    }

    let rem = data.len().saturating_sub(offset);
    let mut tail = [0u8; 128];
    if let (Some(dst), Some(src)) = (tail.get_mut(..rem), data.get(offset..)) {
        dst.copy_from_slice(src);
    }
    if let Some(slot) = tail.get_mut(rem) {
        *slot = 0x80;
    }

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let total_tail_len = if rem + 1 + 8 <= 64 { 64 } else { 128 };
    let len_off = total_tail_len - 8;
    if let Some(dst) = tail.get_mut(len_off..total_tail_len) {
        dst.copy_from_slice(&bit_len.to_be_bytes());
    }

    let mut blk0 = [0u8; 64];
    if let Some(src) = tail.get(..64) {
        blk0.copy_from_slice(src);
    }
    sha256_compress(&mut state, &blk0);

    if total_tail_len == 128 {
        let mut blk1 = [0u8; 64];
        if let Some(src) = tail.get(64..128) {
            blk1.copy_from_slice(src);
        }
        sha256_compress(&mut state, &blk1);
    }

    let mut digest = [0u8; 32];
    for (i, &word) in state.iter().enumerate() {
        let base = i * 4;
        if let Some(dst) = digest.get_mut(base..base + 4) {
            dst.copy_from_slice(&word.to_be_bytes());
        }
    }
    digest
}

/// RFC 2104 HMAC-SHA256 message authentication code.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let h = sha256(key);
        if let Some(dst) = k_block.get_mut(..32) {
            dst.copy_from_slice(&h);
        }
    } else if let Some(dst) = k_block.get_mut(..key.len()) {
        dst.copy_from_slice(key);
    }

    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        let kb = k_block.get(i).copied().unwrap_or(0);
        if let Some(slot) = ipad.get_mut(i) {
            *slot = kb ^ 0x36;
        }
        if let Some(slot) = opad.get_mut(i) {
            *slot = kb ^ 0x5C;
        }
    }

    let mut inner_buf = Vec::with_capacity(64 + data.len());
    inner_buf.extend_from_slice(&ipad);
    inner_buf.extend_from_slice(data);
    let mut inner_hash = sha256(&inner_buf);
    volatile_zero(&mut inner_buf);

    let mut outer_buf = [0u8; 96];
    outer_buf[..64].copy_from_slice(&opad);
    outer_buf[64..96].copy_from_slice(&inner_hash);
    let out = sha256(&outer_buf);

    volatile_zero(&mut k_block);
    volatile_zero(&mut ipad);
    volatile_zero(&mut opad);
    volatile_zero(&mut inner_hash);
    volatile_zero(&mut outer_buf);

    out
}

/// RFC 2898 PBKDF2-HMAC-SHA256 with domain separation (`iterations.max(1)` rounds).
pub fn derive_domain_key(salt: &[u8], domain: &[u8], secret: &[u8], iterations: u32) -> [u8; 32] {
    let rounds = iterations.max(1);
    let mut init_msg = Vec::with_capacity(salt.len() + domain.len() + 4);
    init_msg.extend_from_slice(salt);
    init_msg.extend_from_slice(domain);
    init_msg.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha256(secret, &init_msg);
    volatile_zero(&mut init_msg);

    let mut t = u;
    for _ in 1..rounds {
        u = hmac_sha256(secret, &u);
        for (dst, &src) in t.iter_mut().zip(u.iter()) {
            *dst ^= src;
        }
    }
    volatile_zero(&mut u);
    t
}

/// Constant-time byte-slice equality without short-circuit branching.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= black_box(x ^ y);
    }
    black_box(diff) == 0
}

/// Constant-time 32-byte digest equality without short-circuit branching.
pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < 32 {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= black_box(x ^ y);
        i += 1;
    }
    black_box(diff) == 0
}

/// SHA-256 counter-mode stream cipher: `SHA256(key || nonce || counter_le_u64)`.
pub(crate) fn sha256_ctr_xor(key: &[u8; 32], nonce: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut block_in = [0u8; 56];
    block_in[..32].copy_from_slice(key);
    block_in[32..48].copy_from_slice(nonce);

    let mut counter = 0u64;
    let mut offset = 0usize;
    while offset < data.len() {
        block_in[48..56].copy_from_slice(&counter.to_le_bytes());
        let mut ks = sha256(&block_in);
        let take = std::cmp::min(32, data.len() - offset);
        for i in 0..take {
            let p = data.get(offset + i).copied().unwrap_or(0);
            let k = ks.get(i).copied().unwrap_or(0);
            out.push(p ^ k);
        }
        volatile_zero(&mut ks);
        offset += take;
        counter = counter.wrapping_add(1);
    }

    volatile_zero(&mut block_in);
    out
}

#[inline]
fn build_domain_tag(prefix: &[u8; 16], context: &[u8; 16]) -> [u8; 32] {
    let mut domain = [0u8; 32];
    domain[..16].copy_from_slice(prefix);
    domain[16..32].copy_from_slice(context);
    domain
}

pub(crate) fn compute_aead_tag(
    key: &[u8; 32],
    nonce: &[u8; 16],
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut mac_input = Vec::with_capacity(16 + 8 + aad.len() + ciphertext.len());
    mac_input.extend_from_slice(nonce);
    mac_input.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_input.extend_from_slice(aad);
    mac_input.extend_from_slice(ciphertext);
    let tag = hmac_sha256(key, &mac_input);
    volatile_zero(&mut mac_input);
    tag
}

/// Non-invertible cryptographic commitment to an authorization secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretCommitment {
    pub salt: [u8; 16],
    pub context: [u8; 16],
    pub expected_digest: [u8; 32],
    pub iterations: u32,
    pub integrity_bound: bool,
}

impl SecretCommitment {
    /// Minimum recommended PBKDF2-HMAC-SHA256 iteration count for key commitments.
    pub const MIN_RECOMMENDED_ITERATIONS: u32 = 10_000;

    /// Constructs a `SecretCommitment` from precomputed public commitment bytes.
    pub const fn new(
        salt: [u8; 16],
        context: [u8; 16],
        expected_digest: [u8; 32],
        iterations: u32,
    ) -> Self {
        Self {
            salt,
            context,
            expected_digest,
            iterations,
            integrity_bound: true,
        }
    }

    /// Configures whether `.text` shard integrity is enforced and folded into verification.
    ///
    /// Retained for source compatibility, but integrity binding is no longer
    /// optional: a caller that could switch it off would silently lose the
    /// entire patch-resistance layer, and the failure mode is invisible
    /// (verification still succeeds). Passing `false` is a hard error at
    /// verification time rather than a quiet downgrade.
    pub const fn with_integrity_bound(mut self, bound: bool) -> Self {
        self.integrity_bound = bound;
        self
    }

    /// Offline/test provisioning helper that derives `expected_digest` from `secret`.
    /// Protected release binaries should embed precomputed `const` `SecretCommitment` bytes
    /// rather than calling `from_secret` with a literal secret at runtime.
    pub fn from_secret(secret: &[u8], salt: [u8; 16], context: [u8; 16], iterations: u32) -> Self {
        let domain = build_domain_tag(&verify_domain_prefix(), &context);
        let expected_digest = derive_domain_key(&salt, &domain, secret, iterations);
        Self::new(salt, context, expected_digest, iterations)
    }

    /// Computes the verification digest for a runtime `candidate` secret.
    pub fn compute_candidate_digest(&self, candidate: &[u8]) -> [u8; 32] {
        let domain = build_domain_tag(&verify_domain_prefix(), &self.context);
        derive_domain_key(&self.salt, &domain, candidate, self.iterations)
    }
}

/// Owned authenticated ciphertext produced by `seal_with_secret` or `Protector::seal_authenticated`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedPayload {
    pub nonce: [u8; 16],
    pub aad: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 32],
}

/// Borrowed static authenticated ciphertext suitable for `const` embedding in `.rdata`.
#[derive(Debug, Clone, Copy)]
pub struct StaticSealedPayload<'a> {
    pub nonce: &'a [u8; 16],
    pub aad: &'a [u8],
    pub ciphertext: &'a [u8],
    pub tag: &'a [u8; 32],
}

/// Offline/test provisioning helper that seals `plaintext` under the `"fdebug:seal:v1"`
/// domain-separated key derived from `secret` and `commitment`.
pub fn seal_with_secret(
    secret: &[u8],
    commitment: &SecretCommitment,
    nonce: [u8; 16],
    aad: &[u8],
    plaintext: &[u8],
) -> SealedPayload {
    let seal_domain = build_domain_tag(&seal_domain_prefix(), &commitment.context);
    let mut seal_key = derive_domain_key(
        &commitment.salt,
        &seal_domain,
        secret,
        commitment.iterations,
    );
    let ciphertext = sha256_ctr_xor(&seal_key, &nonce, plaintext);
    let tag = compute_aead_tag(&seal_key, &nonce, aad, &ciphertext);
    volatile_zero(&mut seal_key);
    SealedPayload {
        nonce,
        aad: aad.to_vec(),
        ciphertext,
        tag,
    }
}

/// Errors produced during coupled secret verification and authenticated unsealing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationError {
    InvalidCredential,
    IntegrityTampered,
    RuntimeStatePoisoned,
    EnvironmentBlocked,
}

/// Linear non-copyable cryptographic capability issued only upon coupled verification.
/// Zeroizes its internal `capability_key` on `Drop`.
pub struct VerifiedCapability {
    capability_key: [u8; 32],
    context: [u8; 16],
    integrity_binding: u64,
    /// Non-public witness pad bound at issuance; never derived from public
    /// commitment fields alone. Used only for subkey derivation so offline
    /// sealed payloads keep their existing key.
    subkey_witness: [u8; 32],
}

/// Witness that couples an issued capability key to the *executed* TinyVM path.
/// It is derived from the VM's rolling path commitment plus build entropy, so
/// zeroing the VM result or short-circuiting its dispatch loop yields a key pad
/// that cannot be reproduced from public commitment data.
#[inline(never)]
fn derive_vm_key_pad(
    commitment: &SecretCommitment,
    vm_path_commitment: u64,
    vm_exit_value: u64,
) -> [u8; 32] {
    let hi = (crate::protector::build_identity::BUILD_TIME_SECRET_U128 >> 64) as u64;
    let lo = crate::protector::build_identity::BUILD_TIME_SECRET_U128 as u64;
    let mut input = [0u8; 16 + 16 + 16 + 8 + 8];
    let mut off = 0usize;
    input[off..off + 8].copy_from_slice(&hi.to_le_bytes());
    off += 8;
    input[off..off + 8].copy_from_slice(&lo.to_le_bytes());
    off += 8;
    input[off..off + 16].copy_from_slice(&commitment.salt);
    off += 16;
    input[off..off + 16].copy_from_slice(&commitment.context);
    off += 16;
    input[off..off + 8].copy_from_slice(&vm_path_commitment.to_le_bytes());
    off += 8;
    input[off..off + 8].copy_from_slice(&vm_exit_value.to_le_bytes());
    sha256(&input)
}

/// Non-public witness pad folded into `VerifiedCapability::derive_subkey`.
///
/// A cracker who patches out the coupled VM / PE / clean-state pipeline can
/// recompute `capability_key` from public commitment fields and the candidate
/// secret. Folding the 128-bit CSPRNG build secret, build identity, and runtime
/// integrity/clean-state witnesses into `subkey_witness` makes offline
/// synthesis of capability-derived subkeys infeasible without extracting
/// build-specific secret material from the binary.
#[inline(never)]
fn derive_subkey_witness(
    commitment: &SecretCommitment,
    integrity_digest: u64,
    clean_mask: u64,
    vm_mask: u64,
    vm_key_pad: &[u8; 32],
) -> [u8; 32] {
    let hi = (crate::protector::build_identity::BUILD_TIME_SECRET_U128 >> 64) as u64;
    let lo = crate::protector::build_identity::BUILD_TIME_SECRET_U128 as u64;
    let (d0, d1) = crate::protector::build_identity::SOURCE_TREE_DIGEST;
    let mut input = [0u8; 32 + 16 + 16 + 8 + 8 + 8 + 8 + 32];
    let mut off = 0usize;
    input[off..off + 8].copy_from_slice(&hi.to_le_bytes());
    off += 8;
    input[off..off + 8].copy_from_slice(&lo.to_le_bytes());
    off += 8;
    input[off..off + 8].copy_from_slice(&d0.to_le_bytes());
    off += 8;
    input[off..off + 8].copy_from_slice(&d1.to_le_bytes());
    off += 8;
    input[off..off + 16].copy_from_slice(&commitment.salt);
    off += 16;
    input[off..off + 16].copy_from_slice(&commitment.context);
    off += 16;
    input[off..off + 8].copy_from_slice(&integrity_digest.to_le_bytes());
    off += 8;
    input[off..off + 8].copy_from_slice(&clean_mask.to_le_bytes());
    off += 8;
    input[off..off + 8].copy_from_slice(&vm_mask.to_le_bytes());
    off += 8;
    input[off..off + 32].copy_from_slice(vm_key_pad);
    sha256(&input)
}

impl VerifiedCapability {
    /// Derives a domain-separated 256-bit subkey from this capability.
    pub fn derive_subkey(&self, label: &[u8]) -> [u8; 32] {
        let mut msg = Vec::with_capacity(17 + 16 + 32 + label.len());
        msg.extend_from_slice(b"fdebug:subkey:v1:");
        msg.extend_from_slice(&self.context);
        msg.extend_from_slice(&self.subkey_witness);
        msg.extend_from_slice(label);
        let subkey = hmac_sha256(&self.capability_key, &msg);
        volatile_zero(&mut msg);
        subkey
    }

    /// Verifies the HMAC-SHA256 tag and decrypts an owned `SealedPayload`.
    pub fn unseal_authenticated(
        &self,
        sealed: &SealedPayload,
    ) -> Result<Vec<u8>, VerificationError> {
        let mut expected_tag = compute_aead_tag(
            &self.capability_key,
            &sealed.nonce,
            &sealed.aad,
            &sealed.ciphertext,
        );
        let ok = constant_time_eq_32(&expected_tag, &sealed.tag);
        volatile_zero(&mut expected_tag);
        if !ok {
            return Err(VerificationError::InvalidCredential);
        }
        Ok(sha256_ctr_xor(
            &self.capability_key,
            &sealed.nonce,
            &sealed.ciphertext,
        ))
    }

    /// Verifies the HMAC-SHA256 tag and decrypts a static `StaticSealedPayload`.
    pub fn unseal_static(
        &self,
        sealed: &StaticSealedPayload<'_>,
    ) -> Result<Vec<u8>, VerificationError> {
        let mut expected_tag = compute_aead_tag(
            &self.capability_key,
            sealed.nonce,
            sealed.aad,
            sealed.ciphertext,
        );
        let ok = constant_time_eq_32(&expected_tag, sealed.tag);
        volatile_zero(&mut expected_tag);
        if !ok {
            return Err(VerificationError::InvalidCredential);
        }
        Ok(sha256_ctr_xor(
            &self.capability_key,
            sealed.nonce,
            sealed.ciphertext,
        ))
    }

    /// Returns the 16-byte commitment context tag bound to this capability.
    pub fn context_tag(&self) -> [u8; 16] {
        self.context
    }

    /// Returns the 64-bit `.text` shard integrity binding (or deterministic software binding).
    pub fn integrity_binding(&self) -> u64 {
        self.integrity_binding
    }
}

impl Drop for VerifiedCapability {
    fn drop(&mut self) {
        for byte in &mut self.capability_key {
            unsafe {
                write_volatile(byte, 0);
            }
        }
        for byte in &mut self.subkey_witness {
            unsafe {
                write_volatile(byte, 0);
            }
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
        #[cfg(target_arch = "x86_64")]
        unsafe {
            std::arch::asm!("", options(nostack, preserves_flags));
        }
    }
}

#[inline]
fn software_binding_for_context(context: &[u8; 16]) -> u64 {
    let base_seed = seed_orchestrator::get_base_seed();
    let mut input = [0u8; 17 + 16 + 4];
    input[..17].copy_from_slice(b"fdebug:sw-bind:v1");
    input[17..33].copy_from_slice(context);
    input[33..37].copy_from_slice(&base_seed.to_le_bytes());
    let digest = sha256(&input);
    let mut b = [0u8; 8];
    b.copy_from_slice(&digest[..8]);
    let val = u64::from_le_bytes(b);
    if val == 0 {
        1
    } else {
        val
    }
}

#[inline]
fn digest_to_u64_lanes(d: &[u8; 32]) -> [u64; 4] {
    let mut lanes = [0u64; 4];
    for i in 0..4 {
        let base = i * 8;
        let mut arr = [0u8; 8];
        if let Some(src) = d.get(base..base + 8) {
            arr.copy_from_slice(src);
        }
        if let Some(dst) = lanes.get_mut(i) {
            *dst = u64::from_le_bytes(arr);
        }
    }
    lanes
}

/// Evaluates candidate digest equality inside a rolling-key encrypted `TinyVM` program.
/// Returns `(mask, path_key_pad)`: `mask == 0` iff all four 64-bit digest lanes
/// match AND VM execution succeeds cleanly; `path_key_pad` is bound to the
/// rolling path commitment over every dispatched instruction, so a cracker
/// cannot reproduce the issued capability key by forcing `mask` to 0.
#[inline(never)]
fn verify_digest_via_vm(
    cand_digest: &[u8; 32],
    expected_digest: &[u8; 32],
    commitment_hash: &[u8; 32],
    enforce_anti_trace: bool,
    commitment: &SecretCommitment,
) -> (u64, [u8; 32]) {
    #[cfg(target_os = "windows")]
    {
        let cand_lanes = digest_to_u64_lanes(cand_digest);
        let exp_lanes = digest_to_u64_lanes(expected_digest);

        let dyn_seed = seed_orchestrator::get_dynamic_seed() as u64;
        let integrity_token_snapshot = pe_integrity::INTEGRITY_TOKEN.load(Ordering::Acquire);
        let vm_key_snapshot = global_state::GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::Acquire);
        let enc_key = commitment_hash.first().copied().unwrap_or(0) ^ 0x5A;

        let mut s_bytes = [0u8; 8];
        s_bytes.copy_from_slice(&commitment_hash[..8]);
        let mut sentinel = u64::from_le_bytes(s_bytes)
            ^ dyn_seed
            ^ integrity_token_snapshot
            ^ 0xA5A5_5A5A_1337_BEEF;
        if sentinel == 0 {
            sentinel = 0x9E37_79B9_7F4A_7C15;
        }

        let mut plain_bc = [0u8; 102];
        let mut cursor = 0usize;
        let push_byte = |bc: &mut [u8; 102], cur: &mut usize, b: u8| {
            if let Some(slot) = bc.get_mut(*cur) {
                *slot = b;
                *cur += 1;
            }
        };
        let push_u64 = |bc: &mut [u8; 102], cur: &mut usize, v: u64| {
            let end = cur.saturating_add(8);
            if let Some(dst) = bc.get_mut(*cur..end) {
                dst.copy_from_slice(&v.to_le_bytes());
                *cur = end;
            }
        };

        for lane in 0..4 {
            push_byte(&mut plain_bc, &mut cursor, tiny_vm::VmOp::op_load_imm());
            push_u64(
                &mut plain_bc,
                &mut cursor,
                cand_lanes.get(lane).copied().unwrap_or(0),
            );
            push_byte(&mut plain_bc, &mut cursor, tiny_vm::VmOp::op_load_imm());
            push_u64(
                &mut plain_bc,
                &mut cursor,
                exp_lanes.get(lane).copied().unwrap_or(0),
            );
            push_byte(&mut plain_bc, &mut cursor, tiny_vm::VmOp::op_xor());
            if lane > 0 {
                push_byte(&mut plain_bc, &mut cursor, tiny_vm::VmOp::op_or());
            }
        }

        push_byte(
            &mut plain_bc,
            &mut cursor,
            tiny_vm::VmOp::op_apply_hardware_key(),
        );
        push_byte(&mut plain_bc, &mut cursor, tiny_vm::VmOp::op_load_imm());
        push_u64(&mut plain_bc, &mut cursor, dyn_seed);
        push_byte(&mut plain_bc, &mut cursor, tiny_vm::VmOp::op_xor());
        push_byte(&mut plain_bc, &mut cursor, tiny_vm::VmOp::op_or());

        push_byte(&mut plain_bc, &mut cursor, tiny_vm::VmOp::op_load_imm());
        push_u64(&mut plain_bc, &mut cursor, sentinel);
        push_byte(&mut plain_bc, &mut cursor, tiny_vm::VmOp::op_xor());
        push_byte(&mut plain_bc, &mut cursor, tiny_vm::VmOp::op_exit());

        let encoded = tiny_vm::encode_bytecode_array_with_keys(
            &plain_bc,
            enc_key,
            integrity_token_snapshot,
            vm_key_snapshot,
        );
        volatile_zero(&mut plain_bc);

        let vm_out = tiny_vm::vm_execute_with_path_commitment(
            &encoded,
            enc_key,
            dyn_seed,
            integrity_token_snapshot,
            vm_key_snapshot,
            enforce_anti_trace,
        );
        let mask = vm_out.0 ^ sentinel;
        let key_pad = derive_vm_key_pad(commitment, vm_out.1, vm_out.0 ^ sentinel);
        (mask, key_pad)
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (commitment_hash, enforce_anti_trace, commitment);
        let cand_lanes = digest_to_u64_lanes(cand_digest);
        let exp_lanes = digest_to_u64_lanes(expected_digest);
        let mask = (cand_lanes[0] ^ exp_lanes[0])
            | (cand_lanes[1] ^ exp_lanes[1])
            | (cand_lanes[2] ^ exp_lanes[2])
            | (cand_lanes[3] ^ exp_lanes[3]);
        (mask, [0u8; 32])
    }
}

#[inline]
fn evaluate_clean_state_mask() -> u64 {
    #[cfg(target_os = "windows")]
    {
        let mut clean_mask = 0u64;
        if tiny_vm::is_environment_poisoned() {
            clean_mask |= 1 << 0;
        }
        let score = global_state::get_suspicion_score();
        if score > 50 {
            clean_mask |= 1 << 1;
        }
        if !anti_debug::verify_global_detection_vector_integrity() {
            clean_mask |= 1 << 2;
        }
        if global_state::GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst) != 0x42 {
            clean_mask |= 1 << 3;
        }
        if global_state::GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst) != 0x42 {
            clean_mask |= 1 << 4;
        }
        let poison = global_state::POISON_SEED.load(Ordering::SeqCst);
        let runtime_token = super::compute_runtime_token_from_state(score, poison);
        if runtime_token != super::expected_clean_token_for_process() {
            clean_mask |= 1 << 5;
        }
        clean_mask
    }

    #[cfg(not(target_os = "windows"))]
    {
        0
    }
}

/// Coupled verification pipeline combining runtime clean-state verification,
/// full `.text` shard integrity checks, TinyVM digest evaluation, and branchless
/// algebraic capability-key coupling.
#[inline(never)]
pub(crate) fn verify_commitment_coupled(
    candidate: &[u8],
    commitment: &SecretCommitment,
    enable_timing_checks: bool,
) -> Result<VerifiedCapability, VerificationError> {
    let clean_mask = evaluate_clean_state_mask();

    let (integrity_digest, integrity_mask): (u64, u64) = {
        #[cfg(target_os = "windows")]
        {
            // Integrity binding is mandatory: `integrity_bound == false` is
            // treated as a failure, not a silent downgrade to a software-only
            // binding. Otherwise a single flag would disable all
            // patch-resistance while verification still reported success.
            if !commitment.integrity_bound {
                (0, 1)
            } else {
                match pe_integrity::verify_all_shards_integrity() {
                    Some(digest) => (digest, 0),
                    None => (0, 1),
                }
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            if !commitment.integrity_bound {
                (0, 1)
            } else {
                (software_binding_for_context(&commitment.context), 0)
            }
        }
    };

    let mut cand_digest = commitment.compute_candidate_digest(candidate);

    let mut commit_buf = [0u8; 69];
    commit_buf[..16].copy_from_slice(&commitment.salt);
    commit_buf[16..32].copy_from_slice(&commitment.context);
    commit_buf[32..64].copy_from_slice(&commitment.expected_digest);
    commit_buf[64..68].copy_from_slice(&commitment.iterations.to_le_bytes());
    commit_buf[68] = u8::from(commitment.integrity_bound);
    let mut commitment_hash = sha256(&commit_buf);
    volatile_zero(&mut commit_buf);

    let (vm_mask, mut vm_key_pad) = verify_digest_via_vm(
        &cand_digest,
        &commitment.expected_digest,
        &commitment_hash,
        enable_timing_checks,
        commitment,
    );

    let seal_domain = build_domain_tag(&seal_domain_prefix(), &commitment.context);
    let mut raw_seal_key = derive_domain_key(
        &commitment.salt,
        &seal_domain,
        candidate,
        commitment.iterations,
    );

    let combined_mask = vm_mask | integrity_mask | clean_mask;
    let mask_active = (((combined_mask | combined_mask.wrapping_neg()) >> 63) as u8).wrapping_neg();
    let mut mask_digest = sha256(&combined_mask.to_le_bytes());
    for i in 0..32 {
        if let (Some(dst), Some(&pad)) = (raw_seal_key.get_mut(i), mask_digest.get(i)) {
            *dst ^= pad & mask_active;
        }
    }

    // The VM path witness is algebraically folded into `subkey_witness`, which
    // governs all capability-derived subkeys (the downstream session keys that
    // drive licensed work). Short-circuiting VM execution (e.g. patching
    // `vm_mask` to 0) leaves `vm_key_pad` at the wrong value and therefore
    // destroys every derived subkey, while preserving compatibility with
    // pre-sealed static payloads under `capability_key`.
    let mut subkey_witness = derive_subkey_witness(
        commitment,
        integrity_digest,
        clean_mask,
        vm_mask,
        &vm_key_pad,
    );
    let cap = VerifiedCapability {
        capability_key: raw_seal_key,
        context: commitment.context,
        integrity_binding: integrity_digest,
        subkey_witness,
    };
    volatile_zero(&mut subkey_witness);
    volatile_zero(&mut raw_seal_key);
    volatile_zero(&mut vm_key_pad);
    volatile_zero(&mut cand_digest);
    volatile_zero(&mut commitment_hash);
    volatile_zero(&mut mask_digest);

    if integrity_mask != 0 {
        drop(cap);
        return Err(VerificationError::IntegrityTampered);
    }
    if clean_mask != 0 {
        drop(cap);
        return Err(VerificationError::RuntimeStatePoisoned);
    }
    if vm_mask != 0 {
        drop(cap);
        return Err(VerificationError::InvalidCredential);
    }

    Ok(cap)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The obfuscated domain accessors must produce byte-identical values to the
    /// plaintext constants they replaced, otherwise every existing sealed payload
    /// and every precomputed `SecretCommitment` would silently break.
    #[test]
    fn test_obfuscated_domain_prefixes_are_byte_identical() {
        assert_eq!(&verify_domain_prefix(), b"fdebug:verify:v1");
        // The seal prefix is a 16-byte zero-padded buffer: 14 chars + 2 zeros.
        let mut expected = [0u8; 16];
        expected[..14].copy_from_slice(b"fdebug:seal:v1");
        assert_eq!(&seal_domain_prefix(), &expected);
    }

    fn hex_decode_32(hex: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        let bytes = hex.as_bytes();
        for i in 0..32 {
            let hi = (bytes[i * 2] as char).to_digit(16).unwrap_or(0) as u8;
            let lo = (bytes[i * 2 + 1] as char).to_digit(16).unwrap_or(0) as u8;
            out[i] = (hi << 4) | lo;
        }
        out
    }

    #[test]
    fn test_sha256_nist_vectors() {
        // SHA-256("")
        assert_eq!(
            sha256(b""),
            hex_decode_32("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        // SHA-256("abc")
        assert_eq!(
            sha256(b"abc"),
            hex_decode_32("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        // Multi-block (>64 bytes)
        let msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(
            sha256(msg),
            hex_decode_32("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
        );
    }

    #[test]
    fn test_hmac_sha256_rfc4231_vector1() {
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        assert_eq!(
            hmac_sha256(&key, data),
            hex_decode_32("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
        );
    }

    #[test]
    fn test_constant_time_eq_semantics() {
        let a = sha256(b"alpha");
        let b = sha256(b"alpha");
        let mut c = b;
        c[31] ^= 1;
        assert!(constant_time_eq_32(&a, &b));
        assert!(!constant_time_eq_32(&a, &c));
        assert!(constant_time_eq(b"hello", b"hello"));
        assert!(!constant_time_eq(b"hello", b"hellp"));
        assert!(!constant_time_eq(b"hello", b"hell"));
    }

    #[test]
    fn test_domain_separation_and_seal_roundtrip() {
        let salt = *b"0123456789ABCDEF";
        let ctx = *b"fdebug-test-ctx1";
        let secret = b"correct-horse-battery-staple-32!";
        let commitment = SecretCommitment::from_secret(secret, salt, ctx, 64);

        let verify_digest = commitment.compute_candidate_digest(secret);
        assert!(constant_time_eq_32(
            &verify_digest,
            &commitment.expected_digest
        ));

        let sealed = seal_with_secret(
            secret,
            &commitment,
            *b"nonce-16-bytes!!",
            b"context-aad",
            b"top-secret-banner",
        );

        let mask = evaluate_clean_state_mask();
        #[cfg(target_os = "windows")]
        assert_eq!(
            mask,
            0,
            "clean state mask should be 0 (poison={}, score={}, dv={}, enc=0x{:02X}, vm=0x{:02X})",
            tiny_vm::is_environment_poisoned(),
            global_state::get_suspicion_score(),
            anti_debug::verify_global_detection_vector_integrity(),
            global_state::GLOBAL_ENCRYPTION_KEY.load(Ordering::SeqCst),
            global_state::GLOBAL_VIRTUAL_MACHINE_KEY.load(Ordering::SeqCst),
        );
        #[cfg(not(target_os = "windows"))]
        assert_eq!(mask, 0, "clean state mask should be 0");
        let cap = verify_commitment_coupled(secret, &commitment, false)
            .expect("valid secret should yield capability");
        assert_eq!(cap.context_tag(), ctx);
        assert_ne!(cap.integrity_binding(), 0);
        let unsealed = cap
            .unseal_authenticated(&sealed)
            .expect("MAC verification should succeed");
        assert_eq!(unsealed, b"top-secret-banner");

        let mut tampered_sealed = sealed.clone();
        tampered_sealed.ciphertext[0] ^= 0x01;
        assert_eq!(
            cap.unseal_authenticated(&tampered_sealed),
            Err(VerificationError::InvalidCredential)
        );
    }

    #[test]
    fn test_wrong_secret_rejected_and_corrupted_cap_cannot_unseal() {
        let salt = *b"salt-16-bytes-01";
        let ctx = *b"ctx--16-bytes-01";
        let real_secret = b"real-secret-value-at-least-24-ch";
        let wrong_secret = b"wrong-secret-value-at-least-24-c";

        let commitment = SecretCommitment::from_secret(real_secret, salt, ctx, 32);
        let sealed = seal_with_secret(
            real_secret,
            &commitment,
            *b"unique-nonce-123",
            b"aad",
            b"protected-payload",
        );

        let err = verify_commitment_coupled(wrong_secret, &commitment, false);
        assert!(matches!(err, Err(VerificationError::InvalidCredential)));

        // Even if an attacker forces construction of a capability from a wrong secret
        // or corrupted commitment, MAC verification must fail.
        let fake_cap = VerifiedCapability {
            capability_key: derive_domain_key(
                &salt,
                &build_domain_tag(&seal_domain_prefix(), &ctx),
                wrong_secret,
                32,
            ),
            context: ctx,
            integrity_binding: 1,
            subkey_witness: [0x5A; 32],
        };
        assert_eq!(
            fake_cap.unseal_authenticated(&sealed),
            Err(VerificationError::InvalidCredential)
        );
    }

    #[test]
    fn test_static_sealed_payload_and_subkey_derivation() {
        let salt = *b"static-salt-16b!";
        let ctx = *b"static-ctx--16b!";
        let secret = b"another-strong-secret-key-32byte";
        let commitment = SecretCommitment::from_secret(secret, salt, ctx, 16);
        let sealed = seal_with_secret(
            secret,
            &commitment,
            *b"static-nonce-16b",
            b"static-aad",
            b"static-secret-banner",
        );
        let static_view = StaticSealedPayload {
            nonce: &sealed.nonce,
            aad: &sealed.aad,
            ciphertext: &sealed.ciphertext,
            tag: &sealed.tag,
        };

        let cap = verify_commitment_coupled(secret, &commitment, false)
            .expect("valid secret should succeed");
        let pt = cap
            .unseal_static(&static_view)
            .expect("static unseal should succeed");
        assert_eq!(pt, b"static-secret-banner");

        let sub1 = cap.derive_subkey(b"db-key");
        let sub2 = cap.derive_subkey(b"api-key");
        assert_ne!(sub1, sub2);
    }
}

// build.rs
#![allow(unused_imports)]

use std::env;
use std::fs::File;
use std::io::Write;
use std::path::Path;

fn main() {
    // ---------------------------------------------------------------------
    // Legacy 32-bit seed (consumed by `seed_orchestrator::BUILD_TIME_SEED`).
    // Kept for backward compatibility; it is NOT the string-obfuscation root.
    // ---------------------------------------------------------------------
    let dynamic_seed = generate_random_seed_u32();

    // ---------------------------------------------------------------------
    // 128-bit build secret: the root of the string-obfuscation key schedule.
    //
    // Sourced from the OS CSPRNG (`RtlGenRandom` on Windows, `/dev/urandom`
    // elsewhere) rather than from a timestamp mix. This matters: a timestamp
    // is *guessable* (the attacker knows roughly when the release was built and
    // can brute-force a window of nanoseconds), so widening the key type to 128
    // bits while keeping a timestamp source would be cosmetic. The key space is
    // only as wide as the entropy actually injected here.
    // ---------------------------------------------------------------------
    let seed128 = generate_build_secret_u128();

    let out_dir = env::var_os("OUT_DIR").unwrap();
    let dest_path = Path::new(&out_dir).join("dynamic_seed.rs");

    let mut f = File::create(&dest_path).unwrap();

    // Just write the literal value so it can be included as an expression
    writeln!(f, "0x{:08X}u32", dynamic_seed).unwrap();

    let dest_path_128 = Path::new(&out_dir).join("dynamic_seed128.rs");
    let mut f128 = File::create(&dest_path_128).unwrap();
    // Written as two u64 halves: `u128` literals are awkward to keep readable
    // and the halves are what the key schedule actually mixes.
    writeln!(
        f128,
        "({:#018X}u64, {:#018X}u64)",
        (seed128 >> 64) as u64,
        seed128 as u64
    )
    .unwrap();

    // Tell cargo to rerun this build script if something changes
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/protector/tiny_vm.rs");

    // Deliberately allow pinning the secret for reproducible builds / tests.
    // Must be a 128-bit hex value; an invalid value is a hard error so a typo
    // can never silently downgrade the entropy.
    println!("cargo:rerun-if-env-changed=FDEBUG_BUILD_SECRET128");
}

/// Source 128 bits of entropy for the build secret.
///
/// Order of preference:
/// 1. `FDEBUG_BUILD_SECRET128` (reproducible builds, pinned test vectors).
/// 2. OS CSPRNG.
/// 3. Degraded fallback (time + pid + address entropy), still hashed to 128 bits.
fn generate_build_secret_u128() -> u128 {
    if let Ok(raw) = env::var("FDEBUG_BUILD_SECRET128") {
        let trimmed = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
        match u128::from_str_radix(trimmed, 16) {
            Ok(v) => return v,
            Err(_) => {
                panic!("FDEBUG_BUILD_SECRET128 must be a hex value of up to 32 digits, got {raw:?}")
            }
        }
    }

    let mut buf = [0u8; 16];
    if os_csprng(&mut buf) {
        // Reject the all-zero draw: it would signal a broken CSPRNG rather
        // than entropy, and it is the one value with a degenerate key.
        let v = u128::from_le_bytes(buf);
        if v != 0 {
            return v;
        }
    }

    fallback_entropy_u128()
}

/// Fill `buf` from the operating system CSPRNG. Returns `false` on failure.
#[cfg(windows)]
fn os_csprng(buf: &mut [u8]) -> bool {
    // `SystemFunction036` is `RtlGenRandom`; it is exported by advapi32 and is
    // the documented way to get OS entropy without pulling in a crates.io
    // dependency from a build script.
    #[link(name = "advapi32")]
    extern "system" {
        #[link_name = "SystemFunction036"]
        fn RtlGenRandom(RandomBuffer: *mut u8, RandomBufferLength: u32) -> u8;
    }

    // SAFETY: `buf` is a valid, exclusively-owned slice of the given length.
    unsafe { RtlGenRandom(buf.as_mut_ptr(), buf.len() as u32) != 0 }
}

/// Fill `buf` from the operating system CSPRNG. Returns `false` on failure.
#[cfg(unix)]
fn os_csprng(buf: &mut [u8]) -> bool {
    use std::io::Read;
    match File::open("/dev/urandom") {
        Ok(mut f) => f.read_exact(buf).is_ok(),
        Err(_) => false,
    }
}

/// Fill `buf` from the operating system CSPRNG. Returns `false` on failure.
#[cfg(not(any(windows, unix)))]
fn os_csprng(_buf: &mut [u8]) -> bool {
    false
}

/// Degraded entropy source used only when the OS CSPRNG is unavailable.
///
/// This is a *fallback*, not the design: it cannot exceed the entropy of the
/// clock and the process layout. It still spreads that entropy over 128 bits so
/// the emitted constant has the right shape.
fn fallback_entropy_u128() -> u128 {
    use std::time::{SystemTime, UNIX_EPOCH};

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("Time went backwards")
        .as_nanos();

    let mut acc: u128 = now;

    if let Ok(pwd) = env::current_dir() {
        for (i, b) in pwd.to_string_lossy().bytes().enumerate() {
            acc = acc.rotate_left(9) ^ ((b as u128).wrapping_mul((i as u128) + 1));
        }
    }
    if let Ok(profile) = env::var("PROFILE") {
        for b in profile.bytes() {
            acc = acc.rotate_left(5) ^ (b as u128);
        }
    }
    if let Ok(manifest) = env::var("CARGO_MANIFEST_DIR") {
        for b in manifest.bytes() {
            acc = acc.rotate_right(7) ^ ((b as u128) << 17);
        }
    }
    // Stack address + pid add a little ASLR entropy.
    let probe = 0u8;
    acc ^= (&probe as *const u8 as u128) << 64;
    acc ^= (std::process::id() as u128).wrapping_mul(0x9E37_79B9_7F4A_7C15);

    // Final avalanche so nearby inputs do not produce nearby secrets.
    let lo = splitmix64_finalize(acc as u64);
    let hi = splitmix64_finalize((acc >> 64) as u64 ^ 0xA076_1D64_78BD_642F);
    let out = ((hi as u128) << 64) | (lo as u128);

    if out == 0 {
        0x9E37_79B9_7F4A_7C15_2545_F491_4F6C_DD1D
    } else {
        out
    }
}

#[inline]
fn splitmix64_finalize(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

// Function to generate a pseudo-random 32-bit seed based on build environment
fn generate_random_seed_u32() -> u32 {
    use std::time::{SystemTime, UNIX_EPOCH};

    // Get current time in nanoseconds as a source of randomness
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("Time went backwards")
        .as_nanos();

    // Use multiple sets of bits from the timestamp mixed with environmental factors
    let mut seed = (now & 0xFFFFFFFF) as u32;

    // Mix with upper bits for more entropy
    seed ^= (now >> 32) as u32;

    // Add some environmental entropy
    if let Ok(pwd) = env::current_dir() {
        let h = pwd
            .to_string_lossy()
            .bytes()
            .fold(0u32, |acc, b| acc.rotate_left(7).wrapping_add(b as u32));
        seed ^= h;
    }

    // Add cargo profile and manifest data to the mix
    if let Ok(profile) = env::var("PROFILE") {
        seed ^= profile
            .bytes()
            .fold(0u32, |acc, b| acc.wrapping_add(b as u32));
    }

    // Mix in manifest directory to ensure different clones have different seeds
    if let Ok(manifest) = env::var("CARGO_MANIFEST_DIR") {
        let h = manifest
            .bytes()
            .fold(0u32, |acc, b| acc.rotate_right(5) ^ (b as u32));
        seed ^= h;
    }

    // Ensure the seed is not zero
    if seed == 0 {
        seed = 0x9A3F_C5D7; // Default fallback
    }

    seed
}

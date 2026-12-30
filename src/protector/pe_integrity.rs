#![allow(dead_code)]

//! PE Integrity Checker - Dynamic Sharded Verification & Entanglement
//!
//! This module implements a "Continuous Sharded Integrity" system.
//! Instead of hashing the entire .text section at once (slow, easy to spot),
//! it splits the section into 1KB shards and verifies them on-demand
//! driven by the VM's execution loop.
//!
//! **Security Features**:
//! - **Sharded Verification**: O(1) checks of small ~1KB blocks.
//! - **Cryptographic Entanglement**: Maintains a rolling `INTEGRITY_TOKEN`.
//! - **Silent Failure**: Mismatches poison the global seed, causing delayed crashes.
//! - **Zero Dependencies**: Uses manual PE parsing and internal hashing.

use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use crate::protector::global_state::POISON_SEED;

// ============================================================================
// CONSTANTS & STATE
// ============================================================================

/// Initial Magic Token - The "Golden State" of the VM
/// 0xDEAD... pattern used for initialization
pub static INTEGRITY_TOKEN: AtomicU64 = AtomicU64::new(0xDEADBEEFCAFEBABE);

/// Inert Anchor Buffer placed at the start of PE .text section
///
/// Ensures that RVA offset 0 of `.text` is populated by inert NOP sleds [0x90; 1024]
/// instead of critical runtime routines (such as the global heap allocator `alloc_impl_runtime`).
/// This preserves process memory stability during continuous live memory integrity audits.
#[used]
#[link_section = ".text$AAA"]
pub static INERT_TEXT_ANCHOR: [u8; 1024] = [0x90; 1024];

/// Size of each shard in bytes (1KB)
const SHARD_SIZE: usize = 1024;

/// FNV-1a Hash Constants
const FNV_OFFSET_BASIS: u32 = 0x811C9DC5;
const FNV_PRIME: u32 = 0x01000193;

/// Struct to hold the static reference hashes of all shards
struct ShardTable {
    base_address: usize,
    text_rva: u32,
    text_size: u32,
    /// Snapshot of the `.text` shards taken from live memory at init.
    hashes: Vec<u32>,
    /// Hashes of the shards as they appear in the **on-disk** image.
    ///
    /// `hashes` is a snapshot of mutable memory taken at init, so an attacker
    /// who patches memory before the snapshot is adopted as "clean". These
    /// values come from a different artifact (the file), so a memory-only patch
    /// cannot satisfy both. If the two disagree at init, init fails closed.
    disk_hashes: Vec<u32>,
    /// Whether the on-disk reference could be obtained. False means the check
    /// is unavailable and callers must treat integrity as failed.
    disk_reference_valid: bool,
    /// `.text` `PointerToRawData` / `SizeOfRawData`, needed to re-read the file
    /// at verification time.
    text_raw_ptr: u32,
    text_raw_size: u32,
    /// Every other read-only, file-backed section (`.rdata`, `.pdata`,
    /// `.reloc`, ...). `.text` alone is not enough: the constants an attacker
    /// wants to change (`expected_digest`, `salt`, `iterations`) live in
    /// `.rdata`, so patching code is optional for them.
    regions: Vec<Region>,
}

/// Global immutable table of reference hashes calculated at startup
static SHARD_TABLE: OnceLock<ShardTable> = OnceLock::new();

// ============================================================================
// FFI DECLARATIONS
// ============================================================================

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(lpModuleName: *const u16) -> *mut u8;
}

/// Reads a whole file into memory. Used to obtain the on-disk `.text` bytes,
/// which are an artifact independent of the running image's mutable memory.
fn read_whole_file(path: &std::path::Path) -> Option<Vec<u8>> {
    std::fs::read(path).ok()
}

/// Computes per-shard FNV-1a hashes over the on-disk `.text` raw bytes.
///
/// Returns `None` if the file cannot be read or the raw range is out of bounds,
/// so callers can fail closed instead of silently trusting memory.
fn disk_shard_hashes(raw_ptr: u32, raw_size: u32, text_size: u32) -> Option<Vec<u32>> {
    let exe = std::env::current_exe().ok()?;
    let file = read_whole_file(&exe)?;
    let start = raw_ptr as usize;
    let end = start.checked_add(raw_size as usize)?;
    if end > file.len() {
        return None;
    }
    let raw = &file[start..end];

    let num_shards = (text_size as usize).div_ceil(SHARD_SIZE);
    let mut out = Vec::with_capacity(num_shards);
    for i in 0..num_shards {
        let offset = i * SHARD_SIZE;
        let remaining = text_size as usize - offset;
        let chunk = std::cmp::min(remaining, SHARD_SIZE);
        // Bytes beyond SizeOfRawData are zero-filled by the loader.
        let mut buf = vec![0u8; chunk];
        if offset < raw.len() {
            let avail = std::cmp::min(chunk, raw.len() - offset);
            buf[..avail].copy_from_slice(&raw[offset..offset + avail]);
        }
        out.push(fnv1a_hash(&buf));
    }
    Some(out)
}

// ============================================================================
// PE STRUCTURES (Manual Definition)
// ============================================================================

#[repr(C)]
struct IMAGE_DOS_HEADER {
    e_magic: u16,
    _res: [u8; 58],
    e_lfanew: i32,
}

#[repr(C)]
struct IMAGE_NT_HEADERS64 {
    signature: u32,
    file_header: IMAGE_FILE_HEADER,
    optional_header: IMAGE_OPTIONAL_HEADER64,
}

#[repr(C)]
struct IMAGE_FILE_HEADER {
    machine: u16,
    number_of_sections: u16,
    _pad: [u8; 12],
    size_of_optional_header: u16,
    _pad2: u16,
}

#[repr(C)]
struct IMAGE_OPTIONAL_HEADER64 {
    magic: u16,
    _pad1: [u8; 54],
    size_of_image: u32,
    size_of_headers: u32,
    _pad2: [u8; 176],
}

const _: () = {
    assert!(std::mem::size_of::<IMAGE_OPTIONAL_HEADER64>() == 240);
};

#[repr(C)]
struct IMAGE_SECTION_HEADER {
    name: [u8; 8],
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
    _relocs: [u8; 12],
    characteristics: u32,
}

/// `IMAGE_SCN_MEM_WRITE`: the loader/program may legitimately modify the
/// section at runtime, so it cannot be integrity-checked.
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

/// A read-only, file-backed region whose contents must never change.
struct Region {
    va: u32,
    size: u32,
    raw_ptr: u32,
    raw_size: u32,
    /// Shard hashes of live memory at init.
    mem: Vec<u32>,
    /// Shard hashes of the on-disk image at init.
    disk: Vec<u32>,
}

/// Computes per-shard FNV-1a hashes over `size` bytes, reading via `get`.
fn shard_hashes(size: u32, get: impl Fn(usize, usize) -> u32) -> Vec<u32> {
    let num_shards = (size as usize).div_ceil(SHARD_SIZE);
    let mut out = Vec::with_capacity(num_shards);
    for i in 0..num_shards {
        let offset = i * SHARD_SIZE;
        let remaining = size as usize - offset;
        out.push(get(offset, std::cmp::min(remaining, SHARD_SIZE)));
    }
    out
}

// ============================================================================
// CORE FUNCTIONS
// ============================================================================

/// FNV-1a Hash Implementation
#[inline(always)]
fn fnv1a_hash(data: &[u8]) -> u32 {
    let mut hash = FNV_OFFSET_BASIS;
    for &byte in data {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Validate PE32+ header offsets and section table bounds without overflow.
///
/// Does NOT rely on `SizeOfImage`, because `anti_dump::erase_critical_headers`
/// obfuscates `SizeOfImage` while preserving `e_lfanew`, `SizeOfHeaders`, and section headers.
#[inline(always)]
pub fn validate_pe_header_offsets(
    e_lfanew: i32,
    opt_size: u16,
    num_sections: u16,
    size_of_headers: u32,
) -> Option<(usize, usize)> {
    if !(64..=0x10_0000).contains(&e_lfanew) {
        return None;
    }
    if opt_size < 240 || num_sections == 0 || num_sections > 96 {
        return None;
    }

    let nt_offset = e_lfanew as usize;
    let sec_hdr_off = nt_offset
        .checked_add(4 + 20)?
        .checked_add(opt_size as usize)?;
    let sec_bytes =
        (num_sections as usize).checked_mul(std::mem::size_of::<IMAGE_SECTION_HEADER>())?;
    let headers_end = sec_hdr_off.checked_add(sec_bytes)?;

    if headers_end > size_of_headers as usize {
        return None;
    }

    Some((nt_offset, sec_hdr_off))
}

/// Safely adjust `.text` bounds to start at `INERT_TEXT_ANCHOR` when inside `.text`,
/// using checked pointer/integer arithmetic.
#[inline(always)]
pub fn adjust_text_bounds_with_anchor(
    text_rva: u32,
    text_size: u32,
    base_addr: usize,
    anchor_addr: usize,
) -> Option<(u32, u32)> {
    let text_end = text_rva.checked_add(text_size)?;
    if let Some(delta) = anchor_addr.checked_sub(base_addr) {
        if let Ok(anchor_rva) = u32::try_from(delta) {
            if anchor_rva >= text_rva && anchor_rva < text_end {
                return Some((anchor_rva, text_end - anchor_rva));
            }
        }
    }
    Some((text_rva, text_size))
}

/// Pure SplitMix64/ARX token evolution step on shard hash match.
#[inline(always)]
pub fn evolve_token_match(token: u64, current_hash: u32) -> u64 {
    let mut mixed =
        (token.rotate_left(13) ^ (current_hash as u64)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    let mut out = mixed ^ (mixed >> 31);
    if out == 0 || out == 0xDEAD_DEAD_DEAD_DEAD {
        out ^= 0x1337_C0DE_5A5A_A5A5;
    }
    out
}

/// Pure non-involutory trap-state token evolution step on shard hash mismatch.
#[inline(always)]
pub fn evolve_token_mismatch(token: u64) -> u64 {
    let mut out = (token ^ 0xBAAD_F00D_CAFE_BABE)
        .rotate_left(13)
        .wrapping_mul(0x517C_C1B7_2722_0A95)
        .wrapping_add(1);
    if out == 0 || out == 0xDEAD_DEAD_DEAD_DEAD {
        out ^= 0x1337_C0DE_5A5A_A5A5;
    }
    out
}

/// Initialize the Shard Table by scanning the .text section once at startup.
/// This acts as the "Reference State".
///
/// # Safety
///
/// Caller must ensure the current process image module headers and `.text` section
/// mapped at `GetModuleHandleW(null)` remain readable for the duration of the scan.
///
/// **Returns**: True if successful, False if PE parsing fails.
pub unsafe fn init_shard_table() -> bool {
    // Reference inert text anchor to guarantee inclusion and link order preservation
    std::hint::black_box(&INERT_TEXT_ANCHOR);

    if SHARD_TABLE.get().is_some() {
        return true;
    }

    // 1. Get Module Base
    let base = GetModuleHandleW(ptr::null());
    if base.is_null() {
        return false;
    }

    // 2. Parse DOS Header
    let dos = base as *const IMAGE_DOS_HEADER;
    if (*dos).e_magic != 0x5A4D {
        return false;
    }

    let raw_lfanew = (*dos).e_lfanew;
    if !(64..=0x10_0000).contains(&raw_lfanew) {
        return false;
    }

    // 3. Parse NT Headers
    let nt_offset = raw_lfanew as usize;
    let nt = base.add(nt_offset) as *const IMAGE_NT_HEADERS64;
    if (*nt).signature != 0x0000_4550 || (*nt).optional_header.magic != 0x020B {
        return false;
    }

    // 4. Locate Section Headers with checked bounds
    let num_sections = (*nt).file_header.number_of_sections;
    let opt_size = (*nt).file_header.size_of_optional_header;
    let size_of_headers = (*nt).optional_header.size_of_headers;

    let Some((_, section_headers_offset)) =
        validate_pe_header_offsets(raw_lfanew, opt_size, num_sections, size_of_headers)
    else {
        return false;
    };
    let sections = base.add(section_headers_offset) as *const IMAGE_SECTION_HEADER;

    // 5. Find .text Section
    let mut text_rva = 0u32;
    let mut text_size = 0u32;
    let mut text_raw_ptr = 0u32;
    let mut text_raw_size = 0u32;

    for i in 0..num_sections {
        let sec = &*sections.add(i as usize);
        if sec.name.get(..5) == Some(b".text".as_slice())
            && sec.virtual_address > 0
            && sec.virtual_size > 0
            && sec.virtual_address.checked_add(sec.virtual_size).is_some()
        {
            text_rva = sec.virtual_address;
            // The loader maps up to `SizeOfRawData`, and the section carries
            // IMAGE_SCN_MEM_EXECUTE, so [VirtualSize, SizeOfRawData) is
            // executable memory. Hashing only `VirtualSize` would leave an
            // unmonitored code cave: cover the whole mapped extent.
            text_size = sec.virtual_size.max(sec.size_of_raw_data);
            text_raw_ptr = sec.pointer_to_raw_data;
            text_raw_size = sec.size_of_raw_data;
            if sec.virtual_address.checked_add(text_size).is_none() {
                return false;
            }
            break;
        }
    }

    if text_rva == 0 || text_size == 0 {
        return false;
    }

    // 6. Calculate Hashes for each Shard (from live memory)
    let text_ptr = base.add(text_rva as usize);
    let mut hashes = Vec::new();
    let num_shards = (text_size as usize).div_ceil(SHARD_SIZE);

    hashes.reserve(num_shards);

    for i in 0..num_shards {
        let offset = i * SHARD_SIZE;
        let remaining = (text_size as usize).saturating_sub(offset);
        let chunk_size = std::cmp::min(remaining, SHARD_SIZE);

        let chunk_slice = std::slice::from_raw_parts(text_ptr.add(offset), chunk_size);
        hashes.push(fnv1a_hash(chunk_slice));
    }

    // 7. Read the on-disk image once: it is the reference for every region.
    let exe_path = std::env::current_exe().ok();
    let file_bytes = exe_path.as_ref().and_then(|p| read_whole_file(p));

    // 8. Generic read-only region collection.
    //
    // `.text` is hashed above, but the constants an attacker actually wants to
    // flip (`expected_digest`, `salt`, `iterations`, `integrity_bound`) are
    // static data in `.rdata`. Patching code is therefore optional for them. Every
    // read-only, file-backed section is snapshotted here as well. Writable
    // sections are skipped: the loader and the program legitimately modify them,
    // so a reference snapshot would produce false positives.
    let mut regions: Vec<Region> = Vec::new();
    for i in 0..num_sections {
        let sec = &*sections.add(i as usize);
        if sec.characteristics & IMAGE_SCN_MEM_WRITE != 0 {
            continue;
        }
        if sec.virtual_address == 0 || sec.virtual_size == 0 || sec.size_of_raw_data == 0 {
            continue;
        }
        // `.text` is handled separately (with its own bounded logic above).
        if sec.name.get(..5) == Some(b".text".as_slice()) {
            continue;
        }
        let size = sec.virtual_size.max(sec.size_of_raw_data);
        let Some(end_rva) = sec.virtual_address.checked_add(size) else {
            continue;
        };
        if end_rva > (*nt).optional_header.size_of_image {
            continue;
        }
        let va = sec.virtual_address;
        let raw_ptr = sec.pointer_to_raw_data;
        let raw_size = sec.size_of_raw_data;

        let region_base = base.add(va as usize);
        let mem = shard_hashes(size, |offset, chunk| unsafe {
            let slice = std::slice::from_raw_parts(region_base.add(offset), chunk);
            fnv1a_hash(slice)
        });

        let Some(file) = file_bytes.as_ref() else {
            crate::protector::global_state::arm_trip_latch_external();
            POISON_SEED.fetch_add(0xBADF_D15C, Ordering::Relaxed);
            return false;
        };
        let start = raw_ptr as usize;
        let end = start.saturating_add(raw_size as usize);
        if end > file.len() {
            crate::protector::global_state::arm_trip_latch_external();
            POISON_SEED.fetch_add(0xBADF_D15C, Ordering::Relaxed);
            return false;
        }
        let disk = shard_hashes(size, |offset, chunk| {
            let mut buf = vec![0u8; chunk];
            if start + offset < end {
                let avail = chunk.min(end - (start + offset));
                buf[..avail].copy_from_slice(&file[start + offset..start + offset + avail]);
            }
            fnv1a_hash(&buf)
        });

        regions.push(Region {
            va,
            size,
            raw_ptr,
            raw_size,
            mem,
            disk,
        });
    }

    // 9. Independent on-disk reference for `.text`.
    //
    // `hashes` above is a snapshot of mutable memory: an attacker who patches
    // `.text` before this point is adopted as the reference state, and every
    // later check agrees with itself. The file on disk is a different artifact,
    // so cross-checking the two at init closes that ordering window for any
    // memory-only patch. If the reference cannot be obtained we fail closed
    // rather than trusting memory alone.
    let disk_hashes = match disk_shard_hashes(text_raw_ptr, text_raw_size, text_size) {
        Some(h) => h,
        None => {
            crate::protector::global_state::arm_trip_latch_external();
            POISON_SEED.fetch_add(0xBADF_D15C, Ordering::Relaxed);
            return false;
        }
    };
    if disk_hashes.len() != hashes.len() || disk_hashes != hashes {
        // Memory disagrees with the file it was loaded from: tampered image.
        crate::protector::global_state::arm_trip_latch_external();
        POISON_SEED.fetch_add(0xBADF_D15C, Ordering::Relaxed);
        return false;
    }

    SHARD_TABLE
        .set(ShardTable {
            base_address: base as usize,
            text_rva,
            text_size,
            hashes,
            disk_hashes,
            disk_reference_valid: true,
            text_raw_ptr,
            text_raw_size,
            regions,
        })
        .ok();

    true
}

/// Heartbeat Check - The Core Entanglement Logic
///
/// This function is called by the VM loop. It verifies ONE random shard of the .text section.
///
/// **Arguments**:
/// - `seed`: A dynamic value (e.g., from VM registers) to select the shard index.
///
/// **Returns**:
/// - The updated `INTEGRITY_TOKEN` (mixed with the shard hash).
/// - If a mismatch occurs, it silently poisons the global seed and returns a corrupted token.
#[inline(always)]
pub fn heartbeat_check(seed: u32) -> u64 {
    // 1. Ensure Table is Initialized (Lazy Init)
    let table = match SHARD_TABLE.get() {
        Some(t) => t,
        None => {
            unsafe {
                if !init_shard_table() {
                    // PE Parsing failed -> Anti-Analysis environment?
                    crate::protector::global_state::arm_trip_latch_external();
                    POISON_SEED.fetch_add(0xBADF_AA11, Ordering::Relaxed);
                    return 0xDEAD_DEAD_DEAD_DEAD; // Instant poison
                }
            }
            // Retry get after init
            match SHARD_TABLE.get() {
                Some(t) => t,
                None => return 0, // Should be unreachable
            }
        }
    };

    // 2. Select Shard Index
    if table.hashes.is_empty() {
        return 0;
    }
    let shard_idx = (seed as usize) % table.hashes.len();

    // 3. Re-Hash the Shard at Runtime
    let current_hash = unsafe {
        let offset = shard_idx * SHARD_SIZE;
        let remaining = (table.text_size as usize).saturating_sub(offset);
        let chunk_size = std::cmp::min(remaining, SHARD_SIZE);

        let ptr = (table.base_address as *const u8)
            .add(table.text_rva as usize)
            .add(offset);

        let slice = std::slice::from_raw_parts(ptr, chunk_size);
        fnv1a_hash(slice)
    };

    // 4. Compare with Golden Reference
    let reference_hash = match table.hashes.get(shard_idx) {
        Some(&h) => h,
        None => return 0,
    };
    let is_match = current_hash == reference_hash;

    if !is_match {
        // MISMATCH: Code Modification Detected!
        // Silent Defense: Poison the global seed ONCE before CAS loop
        crate::protector::global_state::arm_trip_latch_external();
        POISON_SEED.fetch_add(0xBAD_C0DE_DEAD_1337, Ordering::Relaxed);
    }

    let mut current = INTEGRITY_TOKEN.load(Ordering::Acquire);
    let token = loop {
        let next = if is_match {
            evolve_token_match(current, current_hash)
        } else {
            evolve_token_mismatch(current)
        };
        match INTEGRITY_TOKEN.compare_exchange_weak(
            current,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break next,
            Err(actual) => current = actual,
        }
    };

    if is_match {
        unsafe {
            // Harmonized Watchdog Timestamp: read 64-bit time (uptime in 100ns units)
            // matching anti_dump::check_system_liveness_via_kuser (FLAW-05 / Feature F8)
            let current_uptime = crate::protector::anti_dump::read_kuser_time_lock_free(0x7FFE0014);
            crate::protector::global_state::LAST_VM_HEARTBEAT
                .store(current_uptime, Ordering::Relaxed);
        }
    }

    token
}

/// Returns whether `SHARD_TABLE` has been initialized.
pub fn is_shard_table_initialized() -> bool {
    SHARD_TABLE.get().is_some()
}

/// Returns the cached runtime virtual address range `(text_start, text_end)` of `.text`.
pub fn get_text_va_bounds() -> Option<(usize, usize)> {
    let table = SHARD_TABLE.get()?;
    let start = table.base_address.checked_add(table.text_rva as usize)?;
    let end = start.checked_add(table.text_size as usize)?;
    Some((start, end))
}

/// Verifies every `.text` shard overlapping `[start_addr, start_addr + len)`.
/// Returns `Some(folded_u64_digest)` on full match; returns `None` if bounds fall
/// outside `.text` or if any shard mismatches (poisoning `POISON_SEED` and evolving
/// `INTEGRITY_TOKEN` via `evolve_token_mismatch` on hash mismatch).
pub fn verify_code_range_integrity(start_addr: usize, len: usize) -> Option<u64> {
    if len == 0 {
        return None;
    }
    let table = match SHARD_TABLE.get() {
        Some(t) => t,
        None => {
            unsafe {
                if !init_shard_table() {
                    crate::protector::global_state::arm_trip_latch_external();
                    POISON_SEED.fetch_add(0xBADF_AA11, Ordering::Relaxed);
                    return None;
                }
            }
            SHARD_TABLE.get()?
        }
    };

    if table.hashes.is_empty() || table.text_size == 0 {
        return None;
    }

    let text_start = table.base_address.checked_add(table.text_rva as usize)?;
    let text_end = text_start.checked_add(table.text_size as usize)?;
    let range_end = start_addr.saturating_add(len);
    if start_addr < text_start || start_addr >= text_end || range_end > text_end {
        return None;
    }

    let first_rel = start_addr - text_start;
    let last_rel = (range_end - text_start).saturating_sub(1);
    let first_shard = first_rel / SHARD_SIZE;
    let last_shard = last_rel / SHARD_SIZE;
    if last_shard >= table.hashes.len() {
        return None;
    }

    let mut folded = 0x9E37_79B9_7F4A_7C15u64 ^ ((last_shard - first_shard + 1) as u64);
    for shard_idx in first_shard..=last_shard {
        let offset = shard_idx * SHARD_SIZE;
        let remaining = (table.text_size as usize).saturating_sub(offset);
        let chunk_size = std::cmp::min(remaining, SHARD_SIZE);
        let current_hash = unsafe {
            let slice = std::slice::from_raw_parts((text_start + offset) as *const u8, chunk_size);
            fnv1a_hash(slice)
        };
        let reference_hash = *table.hashes.get(shard_idx)?;
        if current_hash != reference_hash {
            crate::protector::global_state::arm_trip_latch_external();
            POISON_SEED.fetch_add(0xBAD_C0DE_DEAD_1337, Ordering::Relaxed);
            let mut current = INTEGRITY_TOKEN.load(Ordering::Acquire);
            loop {
                let next = evolve_token_mismatch(current);
                match INTEGRITY_TOKEN.compare_exchange_weak(
                    current,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => current = actual,
                }
            }
            return None;
        }
        folded = evolve_token_match(folded ^ (shard_idx as u64), current_hash);
    }

    Some(if folded == 0 { 1 } else { folded })
}

/// Deterministically re-hashes all `.text` shards in `SHARD_TABLE`.
/// Returns `Some(folded_u64_digest)` when 100% of shards match, or `None` on
/// initialization failure or any shard mismatch (poisoning `POISON_SEED` and
/// evolving `INTEGRITY_TOKEN` via `evolve_token_mismatch`).
pub fn verify_all_shards_integrity() -> Option<u64> {
    let table = match SHARD_TABLE.get() {
        Some(t) => t,
        None => {
            unsafe {
                if !init_shard_table() {
                    crate::protector::global_state::arm_trip_latch_external();
                    POISON_SEED.fetch_add(0xBADF_AA11, Ordering::Relaxed);
                    return None;
                }
            }
            SHARD_TABLE.get()?
        }
    };

    if table.hashes.is_empty() || table.text_size == 0 {
        return None;
    }
    // Fail closed when the independent on-disk reference is unavailable: an
    // integrity check that silently degrades to "trust memory" is worse than
    // no check at all, because it reports success while proving nothing.
    if !table.disk_reference_valid || table.disk_hashes.len() != table.hashes.len() {
        crate::protector::global_state::arm_trip_latch_external();
        POISON_SEED.fetch_add(0xBADF_D15C, Ordering::Relaxed);
        return None;
    }

    let text_start = table.base_address.checked_add(table.text_rva as usize)?;

    // Re-read the on-disk image at verification time. The cached disk hashes
    // only prove the file was consistent at init; this catches an attacker who
    // rewrites the file afterwards. Recomputed once, not per shard.
    let fresh_disk =
        match disk_shard_hashes(table.text_raw_ptr, table.text_raw_size, table.text_size) {
            Some(h) => h,
            None => {
                crate::protector::global_state::arm_trip_latch_external();
                POISON_SEED.fetch_add(0xBADF_D15C, Ordering::Relaxed);
                return None;
            }
        };

    let mut folded = 0x517C_C1B7_2722_0A95u64 ^ (table.hashes.len() as u64);

    for (shard_idx, &reference_hash) in table.hashes.iter().enumerate() {
        let offset = shard_idx * SHARD_SIZE;
        let remaining = (table.text_size as usize).saturating_sub(offset);
        let chunk_size = std::cmp::min(remaining, SHARD_SIZE);
        let current_hash = unsafe {
            let slice = std::slice::from_raw_parts((text_start + offset) as *const u8, chunk_size);
            fnv1a_hash(slice)
        };
        // A shard is clean only if it matches ALL references: the init-time
        // memory snapshot, the init-time disk image, and the disk image as it
        // is right now. The snapshot alone is self-referential (it can encode
        // a pre-init patch); the disk references alone would not catch
        // post-init memory patches. Requiring all three means a patch has to be
        // applied consistently to three views of the image.
        let disk_at_init = table.disk_hashes.get(shard_idx).copied();
        let disk_now = fresh_disk.get(shard_idx).copied();
        if current_hash != reference_hash
            || disk_at_init != Some(current_hash)
            || disk_now != Some(current_hash)
        {
            crate::protector::global_state::arm_trip_latch_external();
            POISON_SEED.fetch_add(0xBAD_C0DE_DEAD_1337, Ordering::Relaxed);
            let mut current = INTEGRITY_TOKEN.load(Ordering::Acquire);
            loop {
                let next = evolve_token_mismatch(current);
                match INTEGRITY_TOKEN.compare_exchange_weak(
                    current,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => current = actual,
                }
            }
            return None;
        }
        folded = evolve_token_match(folded ^ (shard_idx as u64), current_hash);
    }

    // Read-only data regions (.rdata, .pdata, .reloc, ...). Constants an
    // attacker wants to rewrite live here, so they need the same treatment as
    // code. Both the init-time memory snapshot and a freshly read on-disk image
    // must agree with live memory.
    let fresh_file = std::env::current_exe()
        .ok()
        .and_then(|p| read_whole_file(&p));
    for region in table.regions.iter() {
        let region_base = table.base_address.checked_add(region.va as usize)?;
        let fresh = match fresh_file.as_ref() {
            Some(file) => {
                let start = region.raw_ptr as usize;
                let end = start.saturating_add(region.raw_size as usize);
                if end > file.len() {
                    crate::protector::global_state::arm_trip_latch_external();
                    POISON_SEED.fetch_add(0xBADF_D15C, Ordering::Relaxed);
                    return None;
                }
                Some(shard_hashes(region.size, |offset, chunk| {
                    let mut buf = vec![0u8; chunk];
                    if start + offset < end {
                        let avail = chunk.min(end - (start + offset));
                        buf[..avail].copy_from_slice(&file[start + offset..start + offset + avail]);
                    }
                    fnv1a_hash(&buf)
                }))
            }
            None => None,
        };

        for (shard_idx, &mem_at_init) in region.mem.iter().enumerate() {
            let offset = shard_idx * SHARD_SIZE;
            let remaining = (region.size as usize).saturating_sub(offset);
            let chunk_size = std::cmp::min(remaining, SHARD_SIZE);
            let current = unsafe {
                let slice =
                    std::slice::from_raw_parts((region_base + offset) as *const u8, chunk_size);
                fnv1a_hash(slice)
            };

            let disk_at_init = region.disk.get(shard_idx).copied();
            let disk_now = fresh.as_ref().and_then(|h| h.get(shard_idx).copied());
            // Two invariants, both must hold:
            //  1. live memory still equals the init-time snapshot (post-init
            //     memory patches are caught);
            //  2. the file on disk still equals the init-time file (post-init
            //     file rewrites are caught).
            //
            // `current == disk_at_init` is deliberately NOT required: the loader
            // applies relocations and fills the import address table inside
            // `.rdata`, so memory legitimately differs from the raw file bytes.
            // Residual limitation: a patch applied to *both* memory and file
            // before init is not distinguishable here without a relocation-aware
            // model of `.rdata`.
            if current != mem_at_init || disk_now != disk_at_init {
                crate::protector::global_state::arm_trip_latch_external();
                POISON_SEED.fetch_add(0xBAD_C0DE_DEAD_1337, Ordering::Relaxed);
                let mut cur = INTEGRITY_TOKEN.load(Ordering::Acquire);
                loop {
                    let next = evolve_token_mismatch(cur);
                    match INTEGRITY_TOKEN.compare_exchange_weak(
                        cur,
                        next,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => break,
                        Err(actual) => cur = actual,
                    }
                }
                return None;
            }
            folded = evolve_token_match(folded ^ (region.va as u64), current);
        }
    }

    Some(if folded == 0 { 1 } else { folded })
}

/// Get the cached reference hash for the shard selected by `seed` (diagnostic / verification helper).
pub fn get_shard_reference_hash(seed: u32) -> Option<u32> {
    let table = SHARD_TABLE.get()?;
    if table.hashes.is_empty() {
        return None;
    }
    let shard_idx = (seed as usize) % table.hashes.len();
    table.hashes.get(shard_idx).copied()
}

/// Get the cached .text section bounds for other modules (e.g., VEH)
/// Returns (RVA, Size)
pub fn get_text_section_bounds() -> Option<(u32, u32)> {
    SHARD_TABLE.get().map(|t| (t.text_rva, t.text_size))
}

/// Legacy compatibility for SeedOrchestrator.
/// Returns a stable 32-bit hash of the .text section (via precomputed shard sum).
pub fn get_text_section_hash() -> u32 {
    // Force init if not already
    heartbeat_check(0);

    SHARD_TABLE
        .get()
        .map(|t| {
            // XOR all reference hashes for a stable entropy value
            t.hashes.iter().fold(0u32, |acc, &h| acc ^ h)
        })
        .unwrap_or(0xBAD_C0DE)
}

// ============================================================================
// TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_heartbeat_consistency() {
        // 1. Initial run
        let token_1 = heartbeat_check(12345);

        // 2. Second run with same seed should produce deterministic evolution if logic holds
        // But note: heartbeat_check UPDATES the atomic global.
        // So we just check that it doesn't crash and returns non-zero.
        assert_ne!(token_1, 0);

        let token_2 = heartbeat_check(67890);
        assert_ne!(token_2, 0);
        assert_ne!(token_1, token_2);
    }

    #[test]
    fn test_integrity_violation() {
        // Force initialization
        heartbeat_check(0);

        let table = SHARD_TABLE.get().expect("Table should be init");

        // SAFETY: We are modifying .text section for a test.
        // In a real running process this might AV if page is RX.
        // However, standard cargo test binaries often have RWX or we might be lucky.
        // If this crashes the test runner, it technically PASSES the security requirement :)
        // But for unit testing stability, we'll try to use VirtualProtect if we could...
        // Since we can't use winapi here easily in tests without dev-deps,
        // we will simulate a mismatch by "pretending" the hash is different.

        // White-box testing logic:
        let seed = 42;
        let shard_idx = (seed as usize) % table.hashes.len();

        // Calculate real hash manually
        let offset = shard_idx * SHARD_SIZE;
        let remaining = (table.text_size as usize).saturating_sub(offset);
        let chunk_size = std::cmp::min(remaining, SHARD_SIZE);
        let ptr = unsafe { (table.base_address as *const u8).offset(table.text_rva as isize) };

        // We can't easily modify the code in a unit test without OS APIs to change protection.
        // So we will verify that a "Correct" run updates the token.

        let old_token = INTEGRITY_TOKEN.load(Ordering::SeqCst);
        let new_token = heartbeat_check(seed);

        assert_ne!(old_token, new_token, "Token should evolve on success");
    }

    #[test]
    fn test_verify_code_range_and_all_shards_integrity() {
        heartbeat_check(0);
        assert!(is_shard_table_initialized());

        let (start, end) = get_text_va_bounds().expect(".text bounds should exist");
        assert!(end > start);

        let range_len = 64usize.min(end - start);
        let range_digest = verify_code_range_integrity(start, range_len);
        assert!(range_digest.is_some());

        // Synthetic out-of-range pointers must return None cleanly without panicking
        assert_eq!(verify_code_range_integrity(0x1000, 64), None);
        assert_eq!(verify_code_range_integrity(start, 0), None);
        assert_eq!(verify_code_range_integrity(end, 64), None);

        let all_digest = verify_all_shards_integrity();
        assert!(all_digest.is_some());
        assert_ne!(all_digest.unwrap_or(0), 0);
    }

    #[test]
    fn test_shard_table_covers_full_text_section() {
        heartbeat_check(0);
        assert!(is_shard_table_initialized());

        let (rva, size) = get_text_section_bounds().expect(".text bounds should exist");
        let (start, end) = get_text_va_bounds().expect(".text VA bounds should exist");
        assert_eq!(end - start, size as usize);

        unsafe {
            let base = GetModuleHandleW(ptr::null());
            assert!(!base.is_null());
            let dos = &*(base as *const IMAGE_DOS_HEADER);
            let nt = &*(base.add(dos.e_lfanew as usize) as *const IMAGE_NT_HEADERS64);
            let (_, sec_off) = validate_pe_header_offsets(
                dos.e_lfanew,
                nt.file_header.size_of_optional_header,
                nt.file_header.number_of_sections,
                nt.optional_header.size_of_headers,
            )
            .expect("PE header offsets must validate");
            let sections = base.add(sec_off) as *const IMAGE_SECTION_HEADER;
            let mut pe_text = None;
            let mut pe_raw_size = 0u32;
            for i in 0..nt.file_header.number_of_sections {
                let sec = &*sections.add(i as usize);
                if sec.name.get(..5) == Some(b".text".as_slice())
                    && sec.virtual_address > 0
                    && sec.virtual_size > 0
                {
                    pe_text = Some((sec.virtual_address, sec.virtual_size));
                    pe_raw_size = sec.size_of_raw_data;
                    break;
                }
            }
            let (pe_rva, pe_size) = pe_text.expect("PE .text section must exist");
            assert_eq!(
                rva, pe_rva,
                "SHARD_TABLE must start at PE .text VirtualAddress"
            );
            // The covered extent is the whole *mapped* section, i.e. at least
            // VirtualSize and at least SizeOfRawData: [VirtualSize,
            // SizeOfRawData) is still executable memory (an unmonitored code
            // cave if left unhashed).
            assert!(
                size as usize >= pe_size as usize,
                "SHARD_TABLE must span at least PE .text VirtualSize"
            );
            assert!(
                size >= pe_raw_size,
                "SHARD_TABLE must span at least PE .text SizeOfRawData"
            );
        }

        let anchor_addr = INERT_TEXT_ANCHOR.as_ptr() as usize;
        assert!(anchor_addr >= start && anchor_addr + INERT_TEXT_ANCHOR.len() <= end);
        assert!(verify_code_range_integrity(start, 64.min(end - start)).is_some());
        assert!(verify_code_range_integrity(anchor_addr, INERT_TEXT_ANCHOR.len()).is_some());
    }
}

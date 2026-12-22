use crate::types::ids::NsId;

const CRC32C_POLY: u32 = 0x82F6_3B78;

const fn build_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static CRC32C_TABLE: [u32; 256] = build_crc32c_table();

#[inline]
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_append(0, data)
}

#[inline]
pub fn crc32c_append(init: u32, data: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("sse4.2") {
            // SAFETY: SSE4.2 availability verified by runtime feature check.
            return unsafe { crc32c_sse42(init, data) };
        }
    }
    crc32c_sw(init, data)
}

fn crc32c_sw(init: u32, data: &[u8]) -> u32 {
    let mut crc = !init;
    for &b in data {
        crc = CRC32C_TABLE[((crc as u8) ^ b) as usize] ^ (crc >> 8);
    }
    !crc
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn crc32c_sse42(init: u32, data: &[u8]) -> u32 {
    use std::arch::x86_64::{_mm_crc32_u8, _mm_crc32_u64};
    let mut crc = (!init) as u64;
    let mut i = 0usize;
    let len = data.len();
    while i + 8 <= len {
        let word = u64::from_le_bytes([
            data[i],
            data[i + 1],
            data[i + 2],
            data[i + 3],
            data[i + 4],
            data[i + 5],
            data[i + 6],
            data[i + 7],
        ]);
        crc = _mm_crc32_u64(crc, word);
        i += 8;
    }
    let mut crc32 = crc as u32;
    while i < len {
        crc32 = _mm_crc32_u8(crc32, data[i]);
        i += 1;
    }
    !crc32
}

#[inline]
pub const fn fast_hash_u64(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    x ^= x >> 33;
    x = x.wrapping_mul(0xC4CE_B9FE_1A85_EC53);
    x ^ (x >> 33)
}

#[inline]
pub fn fast_hash_bytes(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0x9E37_79B9_7F4A_7C15 ^ (bytes.len() as u64);
    let mut i = 0usize;
    while i + 8 <= bytes.len() {
        let w = u64::from_le_bytes([
            bytes[i],
            bytes[i + 1],
            bytes[i + 2],
            bytes[i + 3],
            bytes[i + 4],
            bytes[i + 5],
            bytes[i + 6],
            bytes[i + 7],
        ]);
        h = (h ^ w).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        h ^= h >> 27;
        i += 8;
    }
    while i < bytes.len() {
        h = (h ^ (bytes[i] as u64)).wrapping_mul(0x94D0_49BB_1331_11EB);
        h ^= h >> 31;
        i += 1;
    }
    fast_hash_u64(h)
}

#[inline]
pub fn fast_hash_key(ns_id: NsId, key: &[u8]) -> u64 {
    let kh = fast_hash_bytes(key);
    fast_hash_u64(kh ^ ((ns_id.0 as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)))
}

#[inline]
pub const fn fast_range(hash: u64, bound: u32) -> u32 {
    (((hash as u128) * (bound as u128)) >> 64) as u32
}

#[inline]
pub fn route_key_core(ns_id: NsId, key: &[u8], core_count: usize) -> usize {
    if core_count <= 1 {
        return 0;
    }
    fast_range(fast_hash_key(ns_id, key), core_count as u32) as usize
}

#[inline]
pub fn route_queue_core(ns_id: NsId, queue_name: &[u8], core_count: usize) -> usize {
    route_key_core(ns_id, queue_name, core_count)
}

//! PRESENT-80 block cipher with Siemens S7-1200/1500 key-schedule deviations.
//!
//! Adapted from the MIT-licensed `s7commplus-rust` / `bonk-dev/HarpoS7` implementation.

const SBOX: [u8; 16] = [
    0xC, 0x5, 0x6, 0xB, 0x9, 0x0, 0xA, 0xD, 0x3, 0xE, 0xF, 0x8, 0x4, 0x7, 0x1, 0x2,
];
const KEY_OFFSET: u128 = 0x87ca_9952_17ba_3185_3dce;
const FIRST_ROUND_KEY_OFFSET: u64 = 0x0810_0000_0000;
const MASK80: u128 = (1 << 80) - 1;

fn sp_layer(state: u64) -> u64 {
    let mut substituted = 0u64;
    for k in 0..16 {
        substituted |= (SBOX[((state >> (4 * k)) & 0xF) as usize] as u64) << (4 * k);
    }
    let mut out = 0u64;
    for bit in 0..64 {
        let target = if bit == 63 { 63 } else { (16 * bit) % 63 };
        out |= ((substituted >> bit) & 1) << target;
    }
    out
}

fn update(register: u128, counter: u128) -> u128 {
    let rotated = ((register << 61) | (register >> 19)) & MASK80;
    let top = ((SBOX[(rotated >> 76) as usize] as u128) << 76) | (rotated & ((1 << 76) - 1));
    top ^ (counter << 15)
}

fn round_keys(key: u128) -> [u64; 32] {
    let mut keys = [0u64; 32];
    keys[0] = ((key >> 16) as u64) ^ FIRST_ROUND_KEY_OFFSET;
    let mut register = update(key ^ KEY_OFFSET, 1);
    for counter in 1..32u128 {
        keys[counter as usize] = (register >> 16) as u64;
        register = update(register, counter + 1) ^ if counter == 1 { 0x40 } else { 0 };
    }
    keys
}

/// Encrypt a little-endian 64-bit block under an 80-bit key register.
pub fn encrypt(block: u64, key: u128) -> u64 {
    let keys = round_keys(key);
    let mut state = block.swap_bytes();
    for round_key in &keys[..31] {
        state = sp_layer(state ^ round_key);
    }
    (state ^ keys[31]).swap_bytes()
}

/// Read an 80-bit little-endian half as a big-endian key register.
pub fn key_register(half: &[u8]) -> u128 {
    half[..10]
        .iter()
        .fold(0u128, |acc, &b| (acc << 8) | u128::from(b))
}

/// Low and high 80-bit halves of a 20-byte little-endian value.
pub fn key_halves(value: &[u8; 20]) -> (u128, u128) {
    (key_register(&value[..10]), key_register(&value[10..]))
}

/// Encrypt three 64-bit blocks under three keys and truncate to a 20-byte little-endian value.
pub fn encrypt_blocks(blocks: [u64; 3], keys: [u128; 3]) -> [u8; 20] {
    let mut out = [0u8; 24];
    for i in 0..3 {
        out[8 * i..8 * i + 8].copy_from_slice(&encrypt(blocks[i], keys[i]).to_le_bytes());
    }
    let mut value = [0u8; 20];
    value.copy_from_slice(&out[..20]);
    value
}

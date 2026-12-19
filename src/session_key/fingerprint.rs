//! 8-byte Siemens challenge fingerprint (13-round SPN using AES inverse S-box).
//!
//! Adapted from the MIT-licensed `s7commplus-rust` / `bonk-dev/HarpoS7` implementation.

const INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

const INPUT_KEY: [u8; 16] = [
    0x84, 0xbf, 0x37, 0xe0, 0x56, 0xaf, 0x42, 0x11, 0x91, 0x57, 0x9e, 0xbc, 0x64, 0x1c, 0x9f, 0xb3,
];

const ROUND_KEYS: [[u8; 8]; 13] = [
    [0x3b, 0xe4, 0xb2, 0x5d, 0x87, 0xbc, 0xc3, 0xdb],
    [0xad, 0x4c, 0x46, 0x0f, 0x73, 0x24, 0xd5, 0xcf],
    [0x64, 0x3e, 0xe2, 0x5f, 0x38, 0x92, 0xb8, 0x0e],
    [0xd3, 0x52, 0xfe, 0x09, 0xba, 0x33, 0x0d, 0xea],
    [0x25, 0x25, 0xc6, 0xa8, 0x27, 0xce, 0xe5, 0x5b],
    [0x71, 0xf7, 0xc2, 0x62, 0xb6, 0x0c, 0x09, 0x00],
    [0x54, 0xf7, 0x22, 0x9e, 0xba, 0x99, 0xcb, 0xc6],
    [0x40, 0xa2, 0xf2, 0xca, 0xd7, 0xbf, 0xe2, 0x9d],
    [0xbd, 0xa9, 0x45, 0xcd, 0x3d, 0x9b, 0xee, 0xf6],
    [0xd2, 0xa3, 0x71, 0x7b, 0x0e, 0xe1, 0xb5, 0xa4],
    [0xda, 0xa4, 0x65, 0xfa, 0x78, 0xe7, 0x49, 0xe0],
    [0x76, 0x00, 0x32, 0x97, 0x83, 0xca, 0x7c, 0xfe],
    [0xfe, 0x52, 0x40, 0x52, 0x9c, 0x64, 0xdf, 0xd6],
];

type Wire = (u8, u8, u8, u8, u8);
const ROUND_WIRING: [[Wire; 8]; 13] = [
    [
        (1, 7, 6, 5, 4),
        (0, 3, 2, 1, 0),
        (0, 7, 6, 5, 4),
        (1, 3, 2, 1, 0),
        (2, 7, 6, 5, 4),
        (2, 3, 2, 1, 0),
        (3, 7, 6, 5, 4),
        (3, 3, 2, 1, 0),
    ],
    [
        (2, 2, 1, 0, 3),
        (3, 2, 1, 0, 3),
        (1, 2, 1, 0, 3),
        (0, 2, 1, 0, 3),
        (2, 4, 5, 6, 7),
        (3, 4, 5, 6, 7),
        (1, 4, 5, 6, 7),
        (0, 4, 5, 6, 7),
    ],
    [
        (3, 0, 4, 1, 5),
        (2, 0, 4, 1, 5),
        (0, 0, 4, 1, 5),
        (1, 0, 4, 1, 5),
        (3, 3, 7, 2, 6),
        (2, 3, 7, 2, 6),
        (0, 3, 7, 2, 6),
        (1, 3, 7, 2, 6),
    ],
    [
        (2, 5, 1, 4, 0),
        (1, 5, 1, 4, 0),
        (0, 5, 1, 4, 0),
        (3, 5, 1, 4, 0),
        (2, 6, 2, 7, 3),
        (3, 6, 2, 7, 3),
        (1, 6, 2, 7, 3),
        (0, 6, 2, 7, 3),
    ],
    [
        (3, 4, 0, 5, 3),
        (2, 4, 0, 5, 3),
        (1, 4, 0, 5, 3),
        (0, 4, 0, 5, 3),
        (0, 7, 2, 6, 1),
        (1, 7, 2, 6, 1),
        (3, 7, 2, 6, 1),
        (2, 7, 2, 6, 1),
    ],
    [
        (1, 4, 3, 5, 2),
        (3, 4, 3, 5, 2),
        (0, 4, 3, 5, 2),
        (2, 4, 3, 5, 2),
        (2, 7, 1, 6, 0),
        (0, 7, 1, 6, 0),
        (1, 7, 1, 6, 0),
        (3, 7, 1, 6, 0),
    ],
    [
        (0, 3, 4, 1, 7),
        (2, 2, 5, 0, 6),
        (3, 2, 5, 0, 6),
        (2, 3, 4, 1, 7),
        (1, 3, 4, 1, 7),
        (3, 3, 4, 1, 7),
        (1, 2, 5, 0, 6),
        (0, 2, 5, 0, 6),
    ],
    [
        (3, 1, 3, 2, 5),
        (2, 1, 3, 2, 5),
        (0, 1, 3, 2, 5),
        (2, 7, 0, 6, 4),
        (1, 1, 3, 2, 5),
        (0, 7, 0, 6, 4),
        (1, 7, 0, 6, 4),
        (3, 7, 0, 6, 4),
    ],
    [
        (0, 5, 2, 6, 4),
        (1, 3, 1, 7, 0),
        (1, 5, 2, 6, 4),
        (3, 3, 1, 7, 0),
        (2, 5, 2, 6, 4),
        (2, 3, 1, 7, 0),
        (3, 5, 2, 6, 4),
        (0, 3, 1, 7, 0),
    ],
    [
        (2, 0, 7, 2, 1),
        (0, 4, 5, 6, 3),
        (3, 0, 7, 2, 1),
        (1, 4, 5, 6, 3),
        (3, 4, 5, 6, 3),
        (1, 0, 7, 2, 1),
        (2, 4, 5, 6, 3),
        (0, 0, 7, 2, 1),
    ],
    [
        (2, 0, 6, 2, 4),
        (3, 0, 6, 2, 4),
        (0, 0, 6, 2, 4),
        (3, 7, 1, 5, 3),
        (2, 7, 1, 5, 3),
        (1, 7, 1, 5, 3),
        (1, 0, 6, 2, 4),
        (0, 7, 1, 5, 3),
    ],
    [
        (3, 4, 0, 3, 1),
        (0, 4, 0, 3, 1),
        (2, 4, 0, 3, 1),
        (1, 7, 2, 5, 6),
        (2, 7, 2, 5, 6),
        (0, 7, 2, 5, 6),
        (3, 7, 2, 5, 6),
        (1, 4, 0, 3, 1),
    ],
    [
        (3, 4, 2, 6, 0),
        (1, 4, 2, 6, 0),
        (2, 5, 1, 3, 7),
        (2, 4, 2, 6, 0),
        (0, 4, 2, 6, 0),
        (1, 5, 1, 3, 7),
        (3, 5, 1, 3, 7),
        (0, 5, 1, 3, 7),
    ],
];

const OUTPUT_CRUMBS: [(u8, u8, u8); 16] = [
    (3, 0, 6),
    (3, 3, 2),
    (3, 1, 5),
    (3, 4, 7),
    (2, 0, 6),
    (2, 3, 2),
    (2, 1, 5),
    (2, 4, 7),
    (1, 0, 6),
    (1, 3, 2),
    (1, 1, 5),
    (1, 4, 7),
    (0, 0, 6),
    (0, 3, 2),
    (0, 1, 5),
    (0, 4, 7),
];

const OUTPUT_ENCODING: [&[u8; 16]; 16] = [
    b"39fc6a4710bed285",
    b"d3e086192cb475fa",
    b"4813eb0752dfa9c6",
    b"8f5ac7219d406e3b",
    b"16d9f3e4ab25c870",
    b"687c139af052dbe4",
    b"5cb2ad73680e49f1",
    b"d9a42f187b65e03c",
    b"1c3e92d587bfa406",
    b"218bd470a3cfe659",
    b"14af6dbe970c5832",
    b"2085fde91ca376b4",
    b"f2d5a8961be3c704",
    b"814e0635d9cf7ab2",
    b"3ec4715b2680fad9",
    b"e87d946c2a5b03f1",
];

fn crumb(value: u8, j: u8) -> usize {
    (((value >> j) & 1) + 2 * ((value >> (j + 4)) & 1)) as usize
}

fn hex_digit(c: u8) -> u8 {
    if c.is_ascii_digit() {
        c - b'0'
    } else {
        c - b'a' + 10
    }
}

/// Compute the 8-byte challenge fingerprint over bytes `2..18` of a >=18-byte challenge.
pub fn fingerprint_challenge(challenge: &[u8]) -> [u8; 8] {
    let mut y = [0u8; 16];
    for i in 0..16 {
        y[i] = INV_SBOX[(challenge[i + 2] ^ INPUT_KEY[i]) as usize];
    }
    let mut state = [0u8; 8];
    for i in 0..8 {
        state[i] = y[i] ^ y[i + 8];
    }
    for (keys, wiring) in ROUND_KEYS.iter().zip(ROUND_WIRING.iter()) {
        let mut next = [0u8; 8];
        for (index, &(j, s0, s1, s2, s3)) in wiring.iter().enumerate() {
            let w = crumb(state[s0 as usize], j)
                + 4 * crumb(state[s1 as usize], j)
                + 16 * crumb(state[s2 as usize], j)
                + 64 * crumb(state[s3 as usize], j);
            next[index] = INV_SBOX[w ^ keys[index] as usize];
        }
        state = next;
    }
    let nibble = |index: usize| {
        let (j, a, b) = OUTPUT_CRUMBS[index];
        let position = crumb(state[a as usize], j) + 4 * crumb(state[b as usize], j);
        hex_digit(OUTPUT_ENCODING[index][position])
    };
    let mut out = [0u8; 8];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = nibble(2 * i) * 16 + nibble(2 * i + 1);
    }
    out
}

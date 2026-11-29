//! Zero-dependency Rust SDK for verifying Ed25519-signed SlopTrap matched-account lists,
//! resolving canonical 3-tier classifications and 14 channel-type tags, and persisting local exceptions.

use std::{collections::HashMap, fs, io, path::PathBuf};

pub const ATTRIBUTION_TEXT: &str = "Powered by SlopTrap";
pub const ATTRIBUTION_URL: &str = "https://sloptrap.github.io/";
pub const OFFICIAL_LIST_PUBLIC_KEY: &str = "303607bb2fc5bdebbb50021d3480d59da127d5c40122785ff4b6e228be54b3e1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub action: &'static str,
    pub classification: String,
    pub tag: String,
    pub source: &'static str,
}

#[derive(Clone, Debug)]
struct Entry {
    count: u32,
    classification: String,
    tag: String,
}

fn canonical_tag<'a>(cls: &str, candidate: &'a str) -> &'a str {
    let expected_cls = match candidate {
        "creative-content" | "creative-animation" | "ai-assisted-creator" => Some("creative_ai"),
        "slop-documentary" | "slop-info-channel" | "slop-news-chyron" | "slop-hijacked-necro"
        | "slop-clone-farm" | "slop-clip-mill" | "slop-image-mill" | "slop-funnel-spam"
        | "slop-deceptive-fake" | "slop-general" => Some("slop"),
        "human-creator" => Some("clean"),
        _ => None,
    };
    if expected_cls == Some(cls) {
        candidate
    } else if cls == "creative_ai" {
        "creative-content"
    } else {
        "slop-general"
    }
}

/* ---------------- Self-contained SHA-256, SHA-512 & RFC 8032 Ed25519 ---------------- */

const K256: [u32; 64] = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
];

fn sha256_block(s: &mut [u32; 8], b: &[u8]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let (mut a, mut b0, mut c, mut d, mut e, mut f, mut g, mut h) = (s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]);
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[i]).wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b0) ^ (a & c) ^ (b0 & c);
        let t2 = s0.wrapping_add(maj);
        h = g; g = f; f = e; e = d.wrapping_add(t1); d = c; c = b0; b0 = a; a = t1.wrapping_add(t2);
    }
    s[0] = s[0].wrapping_add(a); s[1] = s[1].wrapping_add(b0); s[2] = s[2].wrapping_add(c); s[3] = s[3].wrapping_add(d);
    s[4] = s[4].wrapping_add(e); s[5] = s[5].wrapping_add(f); s[6] = s[6].wrapping_add(g); s[7] = s[7].wrapping_add(h);
}

fn sha256_hex(data: &[u8]) -> String {
    let mut s = [0x6a09e667u32,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    let mut off = 0;
    while data.len() - off >= 64 { sha256_block(&mut s, &data[off..off + 64]); off += 64; }
    let mut pad = [0u8; 128];
    let rem = data.len() - off;
    pad[..rem].copy_from_slice(&data[off..]);
    pad[rem] = 0x80;
    let blocks = if rem < 56 { 1 } else { 2 };
    let bits = (data.len() as u64) * 8;
    pad[blocks * 64 - 8..blocks * 64].copy_from_slice(&bits.to_be_bytes());
    sha256_block(&mut s, &pad[..64]);
    if blocks == 2 { sha256_block(&mut s, &pad[64..128]); }
    let mut out = String::with_capacity(64);
    for word in s {
        for byte in word.to_be_bytes() {
            out.push(char::from_digit((byte >> 4) as u32, 16).unwrap());
            out.push(char::from_digit((byte & 15) as u32, 16).unwrap());
        }
    }
    out
}

const K512: [u64; 80] = [
    0x428a2f98d728ae22,0x7137449123ef65cd,0xb5c0fbcfec4d3b2f,0xe9b5dba58189dbbc,
    0x3956c25bf348b538,0x59f111f1b605d019,0x923f82a4af194f9b,0xab1c5ed5da6d8118,
    0xd807aa98a3030242,0x12835b0145706fbe,0x243185be4ee4b28c,0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,0x80deb1fe3b1696b1,0x9bdc06a725c71235,0xc19bf174cf692694,
    0xe49b69c19ef14ad2,0xefbe4786384f25e3,0x0fc19dc68b8cd5b5,0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,0x4a7484aa6ea6e483,0x5cb0a9dcbd41fbd4,0x76f988da831153b5,
    0x983e5152ee66dfab,0xa831c66d2db43210,0xb00327c898fb213f,0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,0xd5a79147930aa725,0x06ca6351e003826f,0x142929670a0e6e70,
    0x27b70a8546d22ffc,0x2e1b21385c26c926,0x4d2c6dfc5ac42aed,0x53380d139d95b3df,
    0x650a73548baf63de,0x766a0abb3c77b2a8,0x81c2c92e47edaee6,0x92722c851482353b,
    0xa2bfe8a14cf10364,0xa81a664bbc423001,0xc24b8b70d0f89791,0xc76c51a30654be30,
    0xd192e819d6ef5218,0xd69906245565a910,0xf40e35855771202a,0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,0x1e376c085141ab53,0x2748774cdf8eeb99,0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,0x4ed8aa4ae3418acb,0x5b9cca4f7763e373,0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,0x78a5636f43172f60,0x84c87814a1f0ab72,0x8cc702081a6439ec,
    0x90befffa23631e28,0xa4506cebde82bde9,0xbef9a3f7b2c67915,0xc67178f2e372532b,
    0xca273eceea26619c,0xd186b8c721c0c207,0xeada7dd6cde0eb1e,0xf57d4f7fee6ed178,
    0x06f067aa72176fba,0x0a637dc5a2c898a6,0x113f9804bef90dae,0x1b710b35131c471b,
    0x28db77f523047d84,0x32caab7b40c72493,0x3c9ebe0a15c9bebc,0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,0x597f299cfc657e2a,0x5fcb6fab3ad6faec,0x6c44198c4a475817,
];

fn sha512_block(s: &mut [u64; 8], b: &[u8]) {
    let mut w = [0u64; 80];
    for i in 0..16 { w[i] = u64::from_be_bytes(b[i * 8..i * 8 + 8].try_into().unwrap()); }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    let (mut a, mut b0, mut c, mut d, mut e, mut f, mut g, mut h) = (s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]);
    for i in 0..80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K512[i]).wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b0) ^ (a & c) ^ (b0 & c);
        let t2 = s0.wrapping_add(maj);
        h = g; g = f; f = e; e = d.wrapping_add(t1); d = c; c = b0; b0 = a; a = t1.wrapping_add(t2);
    }
    s[0] = s[0].wrapping_add(a); s[1] = s[1].wrapping_add(b0); s[2] = s[2].wrapping_add(c); s[3] = s[3].wrapping_add(d);
    s[4] = s[4].wrapping_add(e); s[5] = s[5].wrapping_add(f); s[6] = s[6].wrapping_add(g); s[7] = s[7].wrapping_add(h);
}

fn sha512_3(p1: &[u8], p2: &[u8], p3: &[u8]) -> [u8; 64] {
    let mut s = [0x6a09e667f3bcc908u64,0xbb67ae8584caa73b,0x3c6ef372fe94f82b,0xa54ff53a5f1d36f1,
                 0x510e527fade682d1,0x9b05688c2b3e6c1f,0x1f83d9abfb41bd6b,0x5be0cd19137e2179];
    let mut buf = [0u8; 128];
    let mut fill = 0usize;
    let mut total = 0u128;
    for part in [p1, p2, p3] {
        total += part.len() as u128;
        for &byte in part {
            buf[fill] = byte;
            fill += 1;
            if fill == 128 { sha512_block(&mut s, &buf); fill = 0; }
        }
    }
    let mut pad = [0u8; 256];
    pad[..fill].copy_from_slice(&buf[..fill]);
    pad[fill] = 0x80;
    let blocks = if fill < 112 { 1 } else { 2 };
    pad[blocks * 128 - 16..blocks * 128].copy_from_slice(&(total * 8).to_be_bytes());
    sha512_block(&mut s, &pad[..128]);
    if blocks == 2 { sha512_block(&mut s, &pad[128..256]); }
    let mut out = [0u8; 64];
    for (i, w) in s.iter().enumerate() { out[i * 8..i * 8 + 8].copy_from_slice(&w.to_be_bytes()); }
    out
}

type Gf = [i64; 16];
const GF0: Gf = [0; 16];
const GF1: Gf = [1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0];
const D_CONST: Gf = [0x78a3,0x1359,0x4dca,0x75eb,0xd8ab,0x4141,0x0a4d,0x0070,0xe898,0x7779,0x4079,0x8cc7,0xfe73,0x2b6f,0x6cee,0x5203];
const X_BASE: Gf = [0xd51a,0x8f25,0x2d60,0xc956,0xa7b2,0x9525,0xc760,0x692c,0xdc5c,0xfdd6,0xe231,0xc0a4,0x53fe,0xcd6e,0x36d3,0x2169];
const Y_BASE: Gf = [0x6658,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666,0x6666];
const I_SQRT: Gf = [0xa0b0,0x4a0e,0x1b27,0xc4ee,0xe478,0xad2f,0x1806,0x2f43,0xd7a7,0x3dfb,0x0099,0x2b4d,0xdf0b,0x4fc1,0x2480,0x2b83];
const L_ORD: [u64; 32] = [0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10];

fn car25519(o: &mut Gf) {
    for i in 0..16 {
        o[i] += 1 << 16;
        let c = o[i] >> 16;
        if i < 15 { o[i + 1] += c - 1; } else { o[0] += 38 * (c - 1); }
        o[i] -= c << 16;
    }
}
fn sel25519(p: &mut Gf, q: &mut Gf, b: i64) {
    let c = !(b - 1);
    for i in 0..16 { let t = c & (p[i] ^ q[i]); p[i] ^= t; q[i] ^= t; }
}
fn pack25519(n: &Gf) -> [u8; 32] {
    let mut t = *n;
    let mut m = GF0;
    car25519(&mut t); car25519(&mut t); car25519(&mut t);
    for _ in 0..2 {
        m[0] = t[0] - 0xffed;
        for i in 1..15 { m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1); m[i - 1] &= 0xffff; }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        let b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        sel25519(&mut t, &mut m, 1 - b);
    }
    let mut o = [0u8; 32];
    for i in 0..16 { o[2 * i] = (t[i] & 0xff) as u8; o[2 * i + 1] = (t[i] >> 8) as u8; }
    o
}
fn unpack25519(n: &[u8; 32]) -> Gf {
    let mut o = GF0;
    for i in 0..16 { o[i] = (n[2 * i] as i64) + ((n[2 * i + 1] as i64) << 8); }
    o[15] &= 0x7fff;
    o
}
fn gf_add(a: &Gf, b: &Gf) -> Gf { let mut o = GF0; for i in 0..16 { o[i] = a[i] + b[i]; } o }
fn gf_sub(a: &Gf, b: &Gf) -> Gf { let mut o = GF0; for i in 0..16 { o[i] = a[i] - b[i]; } o }
fn gf_mul(a: &Gf, b: &Gf) -> Gf {
    let mut t = [0i64; 31];
    for i in 0..16 { for j in 0..16 { t[i + j] += a[i] * b[j]; } }
    for i in 0..15 { t[i] += 38 * t[i + 16]; }
    let mut o = GF0;
    o.copy_from_slice(&t[..16]);
    car25519(&mut o); car25519(&mut o);
    o
}
fn gf_sqr(a: &Gf) -> Gf { gf_mul(a, a) }
fn gf_inv(i: &Gf) -> Gf {
    let mut c = *i;
    for a in (0..=253).rev() { c = gf_sqr(&c); if a != 2 && a != 4 { c = gf_mul(&c, i); } }
    c
}
fn gf_pow2523(i: &Gf) -> Gf {
    let mut c = *i;
    for a in (0..=250).rev() { c = gf_sqr(&c); if a != 1 { c = gf_mul(&c, i); } }
    c
}
fn point_add(p: &mut [Gf; 4], q: &[Gf; 4]) {
    let d2 = gf_add(&D_CONST, &D_CONST);
    let a = gf_mul(&gf_sub(&p[1], &p[0]), &gf_sub(&q[1], &q[0]));
    let b = gf_mul(&gf_add(&p[0], &p[1]), &gf_add(&q[0], &q[1]));
    let c = gf_mul(&gf_mul(&p[3], &q[3]), &d2);
    let d = gf_add(&gf_mul(&p[2], &q[2]), &gf_mul(&p[2], &q[2]));
    let (e, f, g, h) = (gf_sub(&b, &a), gf_sub(&d, &c), gf_add(&d, &c), gf_add(&b, &a));
    p[0] = gf_mul(&e, &f); p[1] = gf_mul(&h, &g); p[2] = gf_mul(&g, &f); p[3] = gf_mul(&e, &h);
}
fn cswap(p: &mut [Gf; 4], q: &mut [Gf; 4], b: i64) {
    for i in 0..4 { sel25519(&mut p[i], &mut q[i], b); }
}
fn scalarmult(mut q: [Gf; 4], s: &[u8; 32]) -> [Gf; 4] {
    let mut p = [GF0, GF1, GF1, GF0];
    for i in (0..256).rev() {
        let b = ((s[i / 8] >> (i & 7)) & 1) as i64;
        cswap(&mut p, &mut q, b);
        let p_copy = p;
        point_add(&mut q, &p_copy);
        point_add(&mut p, &p_copy);
        cswap(&mut p, &mut q, b);
    }
    p
}
fn unpackneg(p: &[u8; 32]) -> Option<[Gf; 4]> {
    let r1 = unpack25519(p);
    let mut num = gf_sqr(&r1);
    let mut den = gf_mul(&num, &D_CONST);
    num = gf_sub(&num, &GF1);
    den = gf_add(&GF1, &den);
    let den2 = gf_sqr(&den);
    let den4 = gf_sqr(&den2);
    let den6 = gf_mul(&den4, &den2);
    let mut t = gf_pow2523(&gf_mul(&gf_mul(&den6, &num), &den));
    t = gf_mul(&gf_mul(&gf_mul(&t, &num), &den), &den);
    let mut r0 = gf_mul(&t, &den);
    if pack25519(&gf_mul(&gf_sqr(&r0), &den)) != pack25519(&num) { r0 = gf_mul(&r0, &I_SQRT); }
    if pack25519(&gf_mul(&gf_sqr(&r0), &den)) != pack25519(&num) { return None; }
    if (pack25519(&r0)[0] & 1) == ((p[31] >> 7) & 1) { r0 = gf_sub(&GF0, &r0); }
    let r3 = gf_mul(&r0, &r1);
    Some([r0, r1, GF1, r3])
}
fn mod_l(mut x: [i64; 64]) -> [u8; 32] {
    for i in (32..64).rev() {
        let mut carry = 0i64;
        for j in (i - 32)..(i - 12) {
            x[j] += carry - 16 * x[i] * (L_ORD[j - (i - 32)] as i64);
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }
    let mut carry = 0i64;
    for j in 0..32 {
        x[j] += carry - (x[31] >> 4) * (L_ORD[j] as i64);
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for j in 0..32 { x[j] -= carry * (L_ORD[j] as i64); }
    let mut r = [0u8; 32];
    for i in 0..32 {
        if i + 1 < 64 { x[i + 1] += x[i] >> 8; }
        r[i] = (x[i] & 255) as u8;
    }
    r
}
fn verify_ed25519(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let mut lt = false;
    for i in (0..32).rev() {
        if (sig[32 + i] as u64) < L_ORD[i] { lt = true; break; }
        if (sig[32 + i] as u64) > L_ORD[i] { return false; }
    }
    if !lt { return false; }
    let Some(q) = unpackneg(pk) else { return false };
    let hf = sha512_3(&sig[..32], pk, msg);
    let mut hx = [0i64; 64];
    for i in 0..64 { hx[i] = hf[i] as i64; }
    let hr = mod_l(hx);
    let mut p = scalarmult(q, &hr);
    let s_scalar: [u8; 32] = sig[32..64].try_into().unwrap();
    let s_b = scalarmult([X_BASE, Y_BASE, GF1, gf_mul(&X_BASE, &Y_BASE)], &s_scalar);
    point_add(&mut p, &s_b);
    let zi = gf_inv(&p[2]);
    let mut check = pack25519(&gf_mul(&p[1], &zi));
    check[31] ^= (pack25519(&gf_mul(&p[0], &zi))[0] & 1) << 7;
    let mut diff = 0u8;
    for i in 0..32 { diff |= check[i] ^ sig[i]; }
    diff == 0
}

fn decode_hex32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) { return None; }
    let mut out = [0u8; 32];
    for i in 0..32 { out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?; }
    Some(out)
}

fn decode_b64_64(b64: &str) -> Option<[u8; 64]> {
    let bytes = b64.as_bytes();
    if bytes.len() != 88 || bytes[86] != b'=' || bytes[87] != b'=' { return None; }
    let val = |c: u8| -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = [0u8; 64];
    let mut o = 0usize;
    for i in (0..88).step_by(4) {
        let a = val(bytes[i])?;
        let b = val(bytes[i + 1])?;
        let c = if i == 84 { 0 } else { val(bytes[i + 2])? };
        let d = if i == 84 { 0 } else { val(bytes[i + 3])? };
        if i == 84 && (b & 15) != 0 { return None; }
        let v = (a << 18) | (b << 12) | (c << 6) | d;
        out[o] = (v >> 16) as u8; o += 1;
        if o < 64 { out[o] = (v >> 8) as u8; o += 1; }
        if o < 64 { out[o] = v as u8; o += 1; }
    }
    Some(out)
}

/* ---------------- Policy Implementation ---------------- */

pub struct Policy {
    entries: HashMap<String, Entry>,
    exceptions: HashMap<String, String>,
    preferences: PathBuf,
}

impl Policy {
    pub fn new(preferences: impl Into<PathBuf>) -> io::Result<Self> {
        let preferences = preferences.into();
        let mut exceptions = HashMap::new();
        if preferences.exists() {
            for line in fs::read_to_string(&preferences)?.lines() {
                if let Some((key, choice)) = line.split_once('\t') {
                    let norm = Self::normalize(key);
                    if matches!(choice, "allow" | "block") && !norm.is_empty() {
                        exceptions.insert(norm, choice.to_owned());
                    }
                }
            }
        }
        Ok(Self { entries: HashMap::new(), exceptions, preferences })
    }

    pub fn normalize(raw: &str) -> String {
        let value = raw.trim();
        if value.is_empty() || value.len() > 101 || value.contains('/') {
            return String::new();
        }
        if value.starts_with("UC") && value.len() >= 20 {
            return value.into();
        }
        let key = if value.starts_with('@') { value.to_lowercase() } else { format!("@{}", value.to_lowercase()) };
        if key.len() > 101 { String::new() } else { key }
    }

    fn parse_rows(body: &str) -> Result<HashMap<String, Entry>, &'static str> {
        if body.len() > 8 * 1024 * 1024 {
            return Err("list too large");
        }
        let mut parsed: HashMap<String, Entry> = HashMap::new();
        for line in body.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('!') || line.starts_with('#') {
                continue;
            }
            let mut fields = line.split_whitespace();
            let key = Self::normalize(fields.next().unwrap_or(""));
            if key.is_empty() {
                continue;
            }
            let count = match fields.next() {
                Some(s) if s.bytes().all(|b| b.is_ascii_digit()) => match s.parse::<u32>() {
                    Ok(v) if (1..=1_000_000_000).contains(&v) => v,
                    _ => continue,
                },
                Some(_) => continue,
                None => 1,
            };
            let cls = if fields.next() == Some("creative_ai") { "creative_ai" } else { "slop" };
            let tag = canonical_tag(cls, fields.next().unwrap_or(""));
            if parsed.get(&key).is_none_or(|old| old.count < count) {
                parsed.insert(key, Entry { count, classification: cls.into(), tag: tag.into() });
            }
            if parsed.len() >= 200_000 {
                break;
            }
        }
        Ok(parsed)
    }

    /// Verifies the Ed25519 `sloptrap-list-item-v2` signature and SHA-256 digest before loading entries.
    pub fn load_verified_list(
        &mut self,
        site: &str,
        rule_id: &str,
        generated_at: &str,
        signature_b64: &str,
        body: &str,
        public_key_hex: Option<&str>,
    ) -> Result<usize, &'static str> {
        if !matches!(site, "youtube" | "tiktok" | "pinterest")
            || !(2..=64).contains(&rule_id.len())
            || !rule_id.bytes().enumerate().all(|(i, b)| b.is_ascii_lowercase() || b.is_ascii_digit() || (i > 0 && (b == b'-' || b == b'_')))
        {
            return Err("invalid site or rule_id");
        }
        let pk = decode_hex32(public_key_hex.unwrap_or(OFFICIAL_LIST_PUBLIC_KEY)).ok_or("invalid public key hex")?;
        let sig = decode_b64_64(signature_b64).ok_or("invalid signature base64")?;
        let parsed = Self::parse_rows(body)?;
        let sha_hex = sha256_hex(body.as_bytes());
        let msg = format!(
            "sloptrap-list-item-v2\n{site}\t{rule_id}\tlists/{site}/{rule_id}.txt\t{}\t{sha_hex}\t{generated_at}",
            parsed.len()
        );
        if !verify_ed25519(&pk, msg.as_bytes(), &sig) {
            return Err("Ed25519 signature or SHA-256 digest verification failed");
        }
        Ok(self.merge_entries(parsed))
    }

    /// Loads a pre-authenticated local list body (prefer `load_verified_list` for network updates).
    pub fn load_list(&mut self, body: &str) -> Result<usize, &'static str> {
        let parsed = Self::parse_rows(body)?;
        Ok(self.merge_entries(parsed))
    }

    fn merge_entries(&mut self, parsed: HashMap<String, Entry>) -> usize {
        let mut added = 0;
        for (key, entry) in parsed {
            if self.entries.get(&key).is_none_or(|old| old.count < entry.count) {
                self.entries.insert(key, entry);
                added += 1;
            }
            if self.entries.len() >= 200_000 {
                break;
            }
        }
        added
    }

    pub fn decide(&self, account: &str) -> Decision {
        let key = Self::normalize(account);
        if let Some(choice) = self.exceptions.get(&key) {
            if choice == "allow" {
                return Decision { action: "allow", classification: "clean".into(), tag: "human-creator".into(), source: "local_exception" };
            }
            if choice == "block" {
                return Decision { action: "block", classification: "slop".into(), tag: "slop-general".into(), source: "local_exception" };
            }
        }
        if let Some(hit) = self.entries.get(&key) {
            return Decision {
                action: if hit.classification == "creative_ai" { "allow" } else { "block" },
                classification: hit.classification.clone(),
                tag: hit.tag.clone(),
                source: "list",
            };
        }
        Decision { action: "allow", classification: "clean".into(), tag: "human-creator".into(), source: "none" }
    }

    pub fn set_exception(&mut self, account: &str, choice: &str) -> io::Result<()> {
        let key = Self::normalize(account);
        if key.is_empty() || !matches!(choice, "allow" | "block" | "inherit") {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid exception"));
        }
        if choice == "inherit" {
            self.exceptions.remove(&key);
        } else {
            self.exceptions.insert(key, choice.into());
        }
        if let Some(parent) = self.preferences.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = self.preferences.with_extension("tmp");
        let data = self.exceptions.iter().map(|(k, v)| format!("{k}\t{v}\n")).collect::<String>();
        fs::write(&tmp, data)?;
        fs::rename(&tmp, &self.preferences)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_lists_canonical_tags_and_exceptions() {
        let official_empty = "! SlopTrap Public Rule Matched Accounts (v2: account_key<TAB>count)\n\
! Rule: creative-ai-storytelling\n! Site: youtube\n! Classification: creative_ai\n! Tag: creative-content\n! Entries: 0\n";
        let official_sig = "dHqTlJASXhxqqs7GdodysbjpgxLqRL545y4snJobkXvw7jl96/tBKbzrbxskYqtHpYoJVmBfQ/xliU7Mt6BmBA==";

        let test_pub = "adc14011f82d1c56d956aa4f9d73d8858361a606048525e0d08c638dc75dd8c7";
        let test_body = "! SlopTrap Public Rule Matched Accounts (v2: account_key<TAB>count)\n\
! Entries: 2\n@spam\t5\tslop\tslop-funnel-spam\n@story\t5\tcreative_ai\tcreative-content\n";
        let test_sig = "nbaC4bATTu7NmnaTjuDCZT7vaqRi49QwmOukfZ4TAK5Ie8qdPKcT8mP1FzHhrGehOPf7vY3gYww8YDEn3EhkDQ==";

        let path = std::env::temp_dir().join(format!("sloptrap-rust-test-{}", std::process::id()));
        let _ = fs::remove_file(&path);
        let mut policy = Policy::new(&path).unwrap();

        assert_eq!(
            policy.load_verified_list("youtube", "creative-ai-storytelling", "2026-11-29T20:36:36Z", official_sig, official_empty, None).unwrap(),
            0
        );
        assert_eq!(
            policy.load_verified_list("youtube", "slop-docu-essay-mill", "2026-11-29T21:00:00Z", test_sig, test_body, Some(test_pub)).unwrap(),
            2
        );
        assert_eq!(policy.decide("spam").action, "block");
        assert_eq!(policy.decide("spam").tag, "slop-funnel-spam");
        assert_eq!(policy.decide("story").classification, "creative_ai");

        assert!(policy.load_verified_list("youtube", "slop-docu-essay-mill", "2026-11-29T21:00:00Z", test_sig, "@forged\t5\n", Some(test_pub)).is_err());

        policy.load_list("@unknown\t5\tslop\tnonexistent-tag\n").unwrap();
        assert_eq!(policy.decide("@unknown").tag, "slop-general");

        policy.set_exception("spam", "allow").unwrap();
        assert_eq!(Policy::new(&path).unwrap().decide("spam").action, "allow");
        fs::remove_file(path).unwrap();
    }
}

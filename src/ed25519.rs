//! ed25519 签名/验签与 SHA-256 / SHA-512：零外部依赖，供包管理器离线验签使用。

use std::cmp::Ordering;

// ---------- 大整数（小端 u64 数组） ----------

fn trim(x: &mut Vec<u64>) {
    while x.last() == Some(&0) {
        x.pop();
    }
}

fn bn_cmp(a: &[u64], b: &[u64]) -> Ordering {
    let n = a.len().max(b.len());
    for i in (0..n).rev() {
        let x = *a.get(i).unwrap_or(&0);
        let y = *b.get(i).unwrap_or(&0);
        if x != y {
            return x.cmp(&y);
        }
    }
    Ordering::Equal
}

fn bn_add(a: &[u64], b: &[u64]) -> Vec<u64> {
    let n = a.len().max(b.len());
    let mut out = Vec::with_capacity(n + 1);
    let mut carry: u128 = 0;
    for i in 0..n {
        let s = *a.get(i).unwrap_or(&0) as u128 + *b.get(i).unwrap_or(&0) as u128 + carry;
        out.push(s as u64);
        carry = s >> 64;
    }
    if carry > 0 {
        out.push(carry as u64);
    }
    trim(&mut out);
    out
}

/// 仅当 a >= b 时有效。
fn bn_sub(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = Vec::with_capacity(a.len());
    let mut borrow: i128 = 0;
    for i in 0..a.len() {
        let x = a[i] as i128 - *b.get(i).unwrap_or(&0) as i128 - borrow;
        if x < 0 {
            out.push((x + (1i128 << 64)) as u64);
            borrow = 1;
        } else {
            out.push(x as u64);
            borrow = 0;
        }
    }
    trim(&mut out);
    out
}

fn bn_mul(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut out = vec![0u64; a.len() + b.len()];
    for i in 0..a.len() {
        let mut carry: u128 = 0;
        for j in 0..b.len() {
            let cur = out[i + j] as u128 + (a[i] as u128) * (b[j] as u128) + carry;
            out[i + j] = cur as u64;
            carry = cur >> 64;
        }
        let mut k = i + b.len();
        while carry > 0 {
            let cur = out[k] as u128 + carry;
            out[k] = cur as u64;
            carry = cur >> 64;
            k += 1;
        }
    }
    trim(&mut out);
    out
}

fn bn_mul_small(a: &[u64], k: u64) -> Vec<u64> {
    let mut out = Vec::with_capacity(a.len() + 1);
    let mut carry: u128 = 0;
    for &limb in a {
        let cur = limb as u128 * k as u128 + carry;
        out.push(cur as u64);
        carry = cur >> 64;
    }
    while carry > 0 {
        out.push(carry as u64);
        carry >>= 64;
    }
    trim(&mut out);
    out
}

fn bn_shr(x: &[u64], bits: usize) -> Vec<u64> {
    let limb = bits / 64;
    let off = bits % 64;
    let mut out = Vec::new();
    for i in limb..x.len() {
        let lo = x[i] >> off;
        let hi = if off > 0 && i + 1 < x.len() { x[i + 1] << (64 - off) } else { 0 };
        out.push(lo | hi);
    }
    trim(&mut out);
    out
}

fn bn_low_bits(x: &[u64], bits: usize) -> Vec<u64> {
    let limb = bits / 64;
    let off = bits % 64;
    let mut out: Vec<u64> = x.iter().take(limb).cloned().collect();
    if off > 0 && x.len() > limb {
        out.push(x[limb] & ((1u64 << off) - 1));
    }
    trim(&mut out);
    out
}

// ---------- 域元素（模 p = 2^255 - 19） ----------

const P: [u64; 4] = [
    0xffffffffffffffed,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0x7fffffffffffffff,
];

type Fe = [u64; 4];

fn reduce_p(mut x: Vec<u64>) -> Fe {
    while x.len() > 4 {
        let hi = bn_shr(&x, 255);
        let lo = bn_low_bits(&x, 255);
        x = bn_add(&bn_mul_small(&hi, 19), &lo);
    }
    let mut v = [0u64; 4];
    for (i, slot) in v.iter_mut().enumerate() {
        *slot = *x.get(i).unwrap_or(&0);
    }
    while bn_cmp(&v, &P) != Ordering::Less {
        let d = bn_sub(&v, &P);
        v = [0u64; 4];
        for (i, slot) in v.iter_mut().enumerate() {
            *slot = *d.get(i).unwrap_or(&0);
        }
    }
    v
}

fn fe_from_small(v: u64) -> Fe {
    [v, 0, 0, 0]
}

fn fe_add(a: Fe, b: Fe) -> Fe {
    reduce_p(bn_add(&a, &b))
}

fn fe_sub(a: Fe, b: Fe) -> Fe {
    let diff = if bn_cmp(&a, &b) != Ordering::Less {
        bn_sub(&a, &b)
    } else {
        bn_add(&a, &bn_sub(&P, &b))
    };
    reduce_p(diff)
}

fn fe_neg(a: Fe) -> Fe {
    fe_sub(fe_from_small(0), a)
}

fn fe_mul(a: Fe, b: Fe) -> Fe {
    reduce_p(bn_mul(&a, &b))
}

fn fe_sq(a: Fe) -> Fe {
    fe_mul(a, a)
}

fn fe_bits(a: &Fe) -> [bool; 256] {
    let mut out = [false; 256];
    for i in 0..256 {
        out[i] = (a[i / 64] >> (i % 64)) & 1 == 1;
    }
    out
}

fn fe_pow(a: Fe, exp: &[u64; 4]) -> Fe {
    let bits = fe_bits(exp);
    let mut acc = fe_from_small(1);
    for i in (0..256).rev() {
        acc = fe_sq(acc);
        if bits[i] {
            acc = fe_mul(acc, a);
        }
    }
    acc
}

fn fe_inv(a: Fe) -> Fe {
    // p - 2 = 2^255 - 21
    fe_pow(a, &[0xffffffffffffffeb, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff])
}

fn fe_pow_p5_8(a: Fe) -> Fe {
    // (p - 5) / 8 = 2^252 - 3
    fe_pow(a, &[0xfffffffffffffffd, 0xffffffffffffffff, 0xffffffffffffffff, 0x0fffffffffffffff])
}

fn sqrt_m1() -> Fe {
    // 2^((p - 1) / 4) = 2^(2^253 - 5)
    fe_pow(fe_from_small(2), &[0xfffffffffffffffb, 0xffffffffffffffff, 0xffffffffffffffff, 0x1fffffffffffffff])
}

fn fe_is_zero(a: Fe) -> bool {
    a[0] == 0 && a[1] == 0 && a[2] == 0 && a[3] == 0
}

fn fe_sqrt_ratio(u: Fe, v: Fe) -> Option<Fe> {
    // x = u * v^3 * (u * v^7)^((p-5)/8) = (u/v)^((p+3)/8)
    let v3 = fe_mul(fe_sq(v), v);
    let v7 = fe_mul(fe_sq(v3), v);
    let mut x = fe_mul(fe_mul(u, v3), fe_pow_p5_8(fe_mul(u, v7)));
    let vx2 = fe_mul(v, fe_sq(x));
    if vx2 == u {
        return Some(x);
    }
    if vx2 == fe_neg(u) {
        x = fe_mul(x, sqrt_m1());
        if fe_mul(v, fe_sq(x)) == u {
            return Some(x);
        }
    }
    None
}

// ---------- 曲线参数与点运算 ----------

fn d_param() -> Fe {
    // d = -121665 / 121666
    fe_mul(fe_neg(fe_from_small(121665)), fe_inv(fe_from_small(121666)))
}

fn d2_param() -> Fe {
    let d = d_param();
    fe_add(d, d)
}

#[derive(Clone, Copy)]
struct Point {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl Point {
    fn identity() -> Point {
        Point { x: fe_from_small(0), y: fe_from_small(1), z: fe_from_small(1), t: fe_from_small(0) }
    }

    fn add(self, q: Point) -> Point {
        let d2 = d2_param();
        let a = fe_mul(fe_sub(self.y, self.x), fe_sub(q.y, q.x));
        let b = fe_mul(fe_add(self.y, self.x), fe_add(q.y, q.x));
        let c = fe_mul(fe_mul(self.t, d2), q.t);
        let d = fe_mul(fe_add(self.z, self.z), q.z);
        let e = fe_sub(b, a);
        let f = fe_sub(d, c);
        let g = fe_add(d, c);
        let h = fe_add(b, a);
        Point { x: fe_mul(e, f), y: fe_mul(g, h), z: fe_mul(f, g), t: fe_mul(e, h) }
    }

    fn double(self) -> Point {
        let a = fe_sq(self.x);
        let b = fe_sq(self.y);
        let c = fe_sq(self.z);
        let c = fe_add(c, c);
        let d = fe_neg(a);
        let e = fe_sub(fe_sub(fe_sq(fe_add(self.x, self.y)), a), b);
        let g = fe_add(d, b);
        let f = fe_sub(g, c);
        let h = fe_sub(d, b);
        Point { x: fe_mul(e, f), y: fe_mul(g, h), z: fe_mul(f, g), t: fe_mul(e, h) }
    }

    fn scalarmult(self, scalar_le: &[u8; 32]) -> Point {
        let mut acc = Point::identity();
        let mut base = self;
        for i in 0..256 {
            if (scalar_le[i / 8] >> (i % 8)) & 1 == 1 {
                acc = acc.add(base);
            }
            base = base.double();
        }
        acc
    }

    fn encode(self) -> [u8; 32] {
        let zinv = fe_inv(self.z);
        let x = fe_mul(self.x, zinv);
        let y = fe_mul(self.y, zinv);
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[8 * i..8 * i + 8].copy_from_slice(&y[i].to_le_bytes());
        }
        if x[0] & 1 == 1 {
            out[31] |= 0x80;
        }
        out
    }

    fn decode(bytes: &[u8; 32]) -> Option<Point> {
        let mut y = *bytes;
        let sign = y[31] >> 7 == 1;
        y[31] &= 0x7f;
        let mut yf = [0u64; 4];
        for i in 0..4 {
            yf[i] = u64::from_le_bytes(y[8 * i..8 * i + 8].try_into().unwrap());
        }
        if bn_cmp(&yf, &P) != Ordering::Less {
            return None;
        }
        let y2 = fe_sq(yf);
        let d = d_param();
        let num = fe_sub(y2, fe_from_small(1));
        let den = fe_add(fe_mul(d, y2), fe_from_small(1));
        let mut x = fe_sqrt_ratio(num, den)?;
        if fe_is_zero(x) && sign {
            return None;
        }
        if (x[0] & 1 == 1) != sign {
            x = fe_neg(x);
        }
        Some(Point { x, y: yf, z: fe_from_small(1), t: fe_mul(x, yf) })
    }
}

fn base_point() -> Point {
    // y = 4/5，x 取偶数根
    let y = fe_mul(fe_from_small(4), fe_inv(fe_from_small(5)));
    let d = d_param();
    let y2 = fe_sq(y);
    let num = fe_sub(y2, fe_from_small(1));
    let den = fe_add(fe_mul(d, y2), fe_from_small(1));
    let mut x = fe_sqrt_ratio(num, den).expect("base point x");
    if x[0] & 1 == 1 {
        x = fe_neg(x);
    }
    Point { x, y, z: fe_from_small(1), t: fe_mul(x, y) }
}

// ---------- 标量模 L ----------

/// L = 2^252 + 27742317777372353535851937790883648493
const L_BYTES: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

fn scalar_lt(a: &[u8; 32], b: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if a[i] != b[i] {
            return a[i] < b[i];
        }
    }
    false
}

fn scalar_sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow: i16 = 0;
    for i in 0..32 {
        let mut x = a[i] as i16 - b[i] as i16 - borrow;
        if x < 0 {
            x += 256;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out[i] = x as u8;
    }
    out
}

fn scalar_add(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry: i16 = 0;
    for i in 0..32 {
        let s = a[i] as i16 + b[i] as i16 + carry;
        out[i] = (s & 0xff) as u8;
        carry = s >> 8;
    }
    out
}

/// 把任意长度的小端字节归约到 [0, L)。
fn scalar_reduce_le(bytes: &[u8]) -> [u8; 32] {
    let mut acc = [0u8; 32];
    for i in (0..bytes.len() * 8).rev() {
        let bit = ((bytes[i / 8] >> (i % 8)) & 1) as i16;
        let mut carry = bit;
        let mut next = [0u8; 32];
        for j in 0..32 {
            let v = (acc[j] as i16) * 2 + carry;
            next[j] = (v & 0xff) as u8;
            carry = v >> 8;
        }
        acc = next;
        if !scalar_lt(&acc, &L_BYTES) {
            acc = scalar_sub(&acc, &L_BYTES);
        }
    }
    acc
}

fn scalar_double(a: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry: i16 = 0;
    for i in 0..32 {
        let v = (a[i] as i16) * 2 + carry;
        out[i] = (v & 0xff) as u8;
        carry = v >> 8;
    }
    if !scalar_lt(&out, &L_BYTES) {
        out = scalar_sub(&out, &L_BYTES);
    }
    out
}

fn scalar_add_mod(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let s = scalar_add(a, b);
    if scalar_lt(&s, &L_BYTES) {
        s
    } else {
        scalar_sub(&s, &L_BYTES)
    }
}

fn scalar_mul(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut acc = [0u8; 32];
    let mut cur = *a;
    for i in 0..256 {
        if (b[i / 8] >> (i % 8)) & 1 == 1 {
            acc = scalar_add_mod(&acc, &cur);
        }
        cur = scalar_double(&cur);
    }
    acc
}

// ---------- SHA-256 / SHA-512 ----------

pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[4 * i..4 * i + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    const K: [u64; 80] = [
        0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
        0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
        0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
        0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
        0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
        0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
        0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
        0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
        0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
        0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
        0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
        0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
        0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
        0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
    ];
    let mut h: [u64; 8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 128 != 112 {
        padded.push(0);
    }
    padded.extend_from_slice(&((data.len() as u128) * 8).to_be_bytes());
    for chunk in padded.chunks_exact(128) {
        let mut w = [0u64; 80];
        for i in 0..16 {
            w[i] = u64::from_be_bytes(chunk[8 * i..8 * i + 8].try_into().unwrap());
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 64];
    for i in 0..8 {
        out[8 * i..8 * i + 8].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

fn clamp(h: &[u8; 64]) -> [u8; 32] {
    let mut a = [0u8; 32];
    a.copy_from_slice(&h[0..32]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    a
}

pub fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    let h = sha512(seed);
    let a = clamp(&h);
    base_point().scalarmult(&a).encode()
}

pub fn sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let h = sha512(seed);
    let a = clamp(&h);
    let prefix = &h[32..64];
    let pub_key = base_point().scalarmult(&a).encode();
    let mut buf = Vec::with_capacity(32 + msg.len());
    buf.extend_from_slice(prefix);
    buf.extend_from_slice(msg);
    let r = scalar_reduce_le(&sha512(&buf));
    let r_point = base_point().scalarmult(&r).encode();
    let mut kbuf = Vec::with_capacity(64 + msg.len());
    kbuf.extend_from_slice(&r_point);
    kbuf.extend_from_slice(&pub_key);
    kbuf.extend_from_slice(msg);
    let k = scalar_reduce_le(&sha512(&kbuf));
    let ka = scalar_mul(&k, &a);
    let s = scalar_add_mod(&r, &ka);
    let mut out = [0u8; 64];
    out[0..32].copy_from_slice(&r_point);
    out[32..64].copy_from_slice(&s);
    out
}

pub fn verify(public_key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&sig[32..64]);
    if !scalar_lt(&s_bytes, &L_BYTES) {
        return false;
    }
    let a_point = match Point::decode(public_key) {
        Some(p) => p,
        None => return false,
    };
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig[0..32]);
    let r_point = match Point::decode(&r_bytes) {
        Some(p) => p,
        None => return false,
    };
    let mut kbuf = Vec::with_capacity(64 + msg.len());
    kbuf.extend_from_slice(&r_bytes);
    kbuf.extend_from_slice(public_key);
    kbuf.extend_from_slice(msg);
    let k = scalar_reduce_le(&sha512(&kbuf));
    let lhs = base_point().scalarmult(&s_bytes);
    let rhs = r_point.add(a_point.scalarmult(&k));
    lhs.encode() == rhs.encode()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from_hex32(s: &str) -> [u8; 32] {
        let v = unhex(s).unwrap();
        let mut out = [0u8; 32];
        out.copy_from_slice(&v);
        out
    }

    #[test]
    fn sha_vectors() {
        assert_eq!(hex(&sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(
            hex(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn ed25519_rfc8032_vector() {
        // RFC 8032 §7.1 TEST 1：空消息
        let seed = from_hex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        let expect_pk = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        let expect_sig = concat!(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        );
        let pk = public_key(&seed);
        assert_eq!(hex(&pk), expect_pk);
        let sig = sign(&seed, b"");
        assert_eq!(hex(&sig), expect_sig);
        assert!(verify(&pk, b"", &sig));
        assert!(!verify(&pk, b"x", &sig));
    }

    #[test]
    fn ed25519_roundtrip_message() {
        let seed = from_hex32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        let pk = public_key(&seed);
        let msg = b"rulang package payload";
        let sig = sign(&seed, msg);
        assert!(verify(&pk, msg, &sig));
    }
}

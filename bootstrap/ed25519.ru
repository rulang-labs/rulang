use std::io;
use std::encoding;

// ═══════════ 16-bit limb 位运算（语言没有位运算，用除法取位模拟） ═══════════
fn bxor16(a: int, b: int) -> int {
    var r = 0;
    var p = 1;
    var x = a;
    var y = b;
    var i = 0;
    while i < 16 {
        if (x % 2) != (y % 2) { r = r + p; }
        x = x / 2;
        y = y / 2;
        p = p * 2;
        i = i + 1;
    }
    return r;
}

fn band16(a: int, b: int) -> int {
    var r = 0;
    var p = 1;
    var x = a;
    var y = b;
    var i = 0;
    while i < 16 {
        if (x % 2) == 1 && (y % 2) == 1 { r = r + p; }
        x = x / 2;
        y = y / 2;
        p = p * 2;
        i = i + 1;
    }
    return r;
}

// ─── u64 = 4 个 16 位 limb（小端）[l0,l1,l2,l3] ───
fn u_zero() -> list { return [0, 0, 0, 0]; }

fn u_xor(a: list, b: list) -> list {
    return [bxor16(get(a,0), get(b,0)), bxor16(get(a,1), get(b,1)), bxor16(get(a,2), get(b,2)), bxor16(get(a,3), get(b,3))];
}

fn u_and(a: list, b: list) -> list {
    return [band16(get(a,0), get(b,0)), band16(get(a,1), get(b,1)), band16(get(a,2), get(b,2)), band16(get(a,3), get(b,3))];
}

fn u_not(a: list) -> list {
    return [65535 - get(a,0), 65535 - get(a,1), 65535 - get(a,2), 65535 - get(a,3)];
}

fn u_add(a: list, b: list) -> list {
    let out = [];
    var carry = 0;
    var i = 0;
    while i < 4 {
        let v = get(a, i) + get(b, i) + carry;
        if v >= 65536 { push(out, v - 65536); carry = 1; } else { push(out, v); carry = 0; }
        i = i + 1;
    }
    return out;
}

fn u_shr1(a: list) -> list {
    let l0 = get(a, 0);
    let l1 = get(a, 1);
    let l2 = get(a, 2);
    let l3 = get(a, 3);
    return [
        (l0 / 2) + (l1 % 2) * 32768,
        (l1 / 2) + (l2 % 2) * 32768,
        (l2 / 2) + (l3 % 2) * 32768,
        l3 / 2
    ];
}

fn u_shr(a: list, n: int) -> list {
    var v = a;
    var i = 0;
    while i < n { v = u_shr1(v); i = i + 1; }
    return v;
}

fn u_rotr1(a: list) -> list {
    let l0 = get(a, 0);
    let l1 = get(a, 1);
    let l2 = get(a, 2);
    let l3 = get(a, 3);
    return [
        (l0 / 2) + (l1 % 2) * 32768,
        (l1 / 2) + (l2 % 2) * 32768,
        (l2 / 2) + (l3 % 2) * 32768,
        (l3 / 2) + (l0 % 2) * 32768
    ];
}

fn u_rotr(a: list, n: int) -> list {
    var v = a;
    var i = 0;
    while i < n { v = u_rotr1(v); i = i + 1; }
    return v;
}

fn hex_of(bs: bytes) -> str {
    let digits = "0123456789abcdef";
    var out = "";
    var i = 0;
    while i < len(bs) {
        let b = get(bs, i);
        out = out + slice(digits, b / 16, b / 16 + 1) + slice(digits, b % 16, b % 16 + 1);
        i = i + 1;
    }
    return out;
}
let SHA512_K = [
    [44578, 55080, 12184, 17034], [26061, 9199, 17553, 28983], [15151, 60493, 64463, 46528], [56252, 33161, 56229, 59829], 
    [46392, 62280, 49755, 14678], [53273, 46597, 4593, 23025], [20379, 44825, 33444, 37439], [33048, 55917, 24277, 43804], 
    [578, 41731, 43672, 55303], [28606, 17776, 23297, 4739], [45708, 20196, 34238, 9265], [46306, 54783, 32195, 21772], 
    [35183, 62075, 23924, 29374], [38577, 15126, 45566, 32990], [4661, 9671, 1703, 39900], [9876, 53097, 61812, 49563], 
    [19154, 40689, 27073, 58523], [9699, 14415, 18310, 61374], [54709, 35724, 40390, 4033], [40037, 30636, 41420, 9228], 
    [629, 22827, 11375, 11753], [58499, 28326, 33962, 19060], [64468, 48449, 43484, 23728], [21429, 33553, 35034, 30457], 
    [57259, 61030, 20818, 38974], [12816, 11700, 50797, 43057], [8511, 39163, 10184, 45059], [3812, 48879, 32711, 48985], 
    [36802, 15784, 3059, 50912], [42789, 37642, 37191, 54695], [33391, 57347, 25425, 1738], [28272, 2574, 10599, 5161], 
    [12284, 18130, 2693, 10167], [51494, 23590, 8504, 11803], [10989, 23236, 28156, 19756], [46047, 40341, 3347, 21304], 
    [25566, 35759, 29524, 25866], [45736, 15479, 2747, 30314], [44774, 18413, 51502, 33218], [13627, 5250, 11397, 37490], 
    [868, 19697, 59553, 41663], [12289, 48194, 26187, 43034], [38801, 53496, 35696, 49739], [48688, 1620, 20899, 51052], 
    [21016, 55023, 59417, 53650], [43280, 21861, 1572, 54937], [8234, 22385, 13701, 62478], [53688, 12987, 41072, 4202], 
    [53448, 47314, 49430, 6564], [43859, 20801, 27656, 7735], [60313, 57230, 30540, 10056], [18600, 57755, 48309, 13488], 
    [23139, 50633, 3251, 14620], [35531, 58177, 43594, 20184], [58227, 30563, 51791, 23452], [47267, 54962, 28659, 26670], 
    [45820, 24047, 33518, 29839], [12128, 17175, 25455, 30885], [43890, 41456, 30740, 33992], [14828, 6756, 520, 36039], 
    [7720, 9059, 65530, 37054], [48617, 56962, 27883, 42064], [30997, 45766, 41975, 48889], [21291, 58226, 30962, 50801], 
    [24988, 59942, 16078, 51751], [49671, 8640, 47303, 53638], [60190, 52704, 32214, 60122], [53624, 61038, 20351, 62845], 
    [28602, 29207, 26538, 1776], [39078, 41672, 32197, 2659], [3502, 48889, 38916, 4415], [18203, 4892, 2869, 7025], 
    [32132, 8964, 30709, 10459], [9363, 16583, 43899, 13002], [48828, 5577, 48650, 15518], [3404, 39952, 26564, 17181], 
    [17078, 52030, 54462, 19653], [32298, 64613, 10652, 22911], [64236, 15062, 28587, 24523], [22551, 19015, 6540, 27716], 
];
let SHA512_IV = [[51464, 62396, 58983, 27145], [42811, 33994, 44677, 47975], [63531, 65172, 62322, 15470], [14065, 24349, 62778, 42319], [33489, 44518, 21119, 20750], [27679, 11070, 26764, 39685], [48491, 64321, 55723, 8067], [8569, 4990, 52505, 23520], ];
fn u_copy(a: list) -> list {
    return [get(a, 0), get(a, 1), get(a, 2), get(a, 3)];
}

fn u_from_be8(bs: bytes, off: int) -> list {
    let b0 = get(bs, off);
    let b1 = get(bs, off + 1);
    let b2 = get(bs, off + 2);
    let b3 = get(bs, off + 3);
    let b4 = get(bs, off + 4);
    let b5 = get(bs, off + 5);
    let b6 = get(bs, off + 6);
    let b7 = get(bs, off + 7);
    return [b6 * 256 + b7, b4 * 256 + b5, b2 * 256 + b3, b0 * 256 + b1];
}

fn u_to_be(out: bytes, a: list) -> unit {
    let l0 = get(a, 0);
    let l1 = get(a, 1);
    let l2 = get(a, 2);
    let l3 = get(a, 3);
    push(out, l3 / 256); push(out, l3 % 256);
    push(out, l2 / 256); push(out, l2 % 256);
    push(out, l1 / 256); push(out, l1 % 256);
    push(out, l0 / 256); push(out, l0 % 256);
}

fn sha512_sigma0(x: list) -> list {
    return u_xor(u_xor(u_rotr(x, 1), u_rotr(x, 8)), u_shr(x, 7));
}

fn sha512_sigma1(x: list) -> list {
    return u_xor(u_xor(u_rotr(x, 19), u_rotr(x, 61)), u_shr(x, 6));
}

fn sha512_big_sigma0(x: list) -> list {
    return u_xor(u_xor(u_rotr(x, 28), u_rotr(x, 34)), u_rotr(x, 39));
}

fn sha512_big_sigma1(x: list) -> list {
    return u_xor(u_xor(u_rotr(x, 14), u_rotr(x, 18)), u_rotr(x, 41));
}

fn sha512_ch(e: list, f: list, g: list) -> list {
    return u_xor(u_and(e, f), u_and(u_not(e), g));
}

fn sha512_maj(a: list, b: list, c: list) -> list {
    return u_xor(u_xor(u_and(a, b), u_and(a, c)), u_and(b, c));
}

fn sha512_bytes(msg: bytes) -> bytes {
    let total = len(msg);
    let padded = bytes_of("");
    var i = 0;
    while i < total { push(padded, get(msg, i)); i = i + 1; }
    push(padded, 128);
    while len(padded) % 128 != 112 { push(padded, 0); }
    // 128 位长度：高 8 字节为 0，低 8 字节大端
    var z = 0;
    while z < 8 { push(padded, 0); z = z + 1; }
    let bitlen = total * 8;
    push(padded, (bitlen / 72057594037927936) % 256);
    push(padded, (bitlen / 281474976710656) % 256);
    push(padded, (bitlen / 1099511627776) % 256);
    push(padded, (bitlen / 4294967296) % 256);
    push(padded, (bitlen / 16777216) % 256);
    push(padded, (bitlen / 65536) % 256);
    push(padded, (bitlen / 256) % 256);
    push(padded, bitlen % 256);

    let h = [];
    i = 0;
    while i < 8 { push(h, u_copy(get(SHA512_IV, i))); i = i + 1; }

    let blocks = len(padded) / 128;
    var bi = 0;
    while bi < blocks {
        let w = [];
        i = 0;
        while i < 16 {
            push(w, u_from_be8(padded, bi * 128 + i * 8));
            i = i + 1;
        }
        i = 16;
        while i < 80 {
            let t = u_add(u_add(u_add(get(w, i - 16), sha512_sigma0(get(w, i - 15))), get(w, i - 7)), sha512_sigma1(get(w, i - 2)));
            push(w, t);
            i = i + 1;
        }
        var a = u_copy(get(h, 0));
        var b = u_copy(get(h, 1));
        var c = u_copy(get(h, 2));
        var d = u_copy(get(h, 3));
        var e = u_copy(get(h, 4));
        var f = u_copy(get(h, 5));
        var g = u_copy(get(h, 6));
        var hh = u_copy(get(h, 7));
        i = 0;
        while i < 80 {
            let t1 = u_add(u_add(u_add(u_add(hh, sha512_big_sigma1(e)), sha512_ch(e, f, g)), get(SHA512_K, i)), get(w, i));
            let t2 = u_add(sha512_big_sigma0(a), sha512_maj(a, b, c));
            hh = u_copy(g);
            g = u_copy(f);
            f = u_copy(e);
            e = u_add(u_copy(d), t1);
            d = u_copy(c);
            c = u_copy(b);
            b = u_copy(a);
            a = u_add(t1, t2);
            i = i + 1;
        }
        set(h, 0, u_add(get(h, 0), a));
        set(h, 1, u_add(get(h, 1), b));
        set(h, 2, u_add(get(h, 2), c));
        set(h, 3, u_add(get(h, 3), d));
        set(h, 4, u_add(get(h, 4), e));
        set(h, 5, u_add(get(h, 5), f));
        set(h, 6, u_add(get(h, 6), g));
        set(h, 7, u_add(get(h, 7), hh));
        bi = bi + 1;
    }
    let out = bytes_of("");
    i = 0;
    while i < 8 { u_to_be(out, get(h, i)); i = i + 1; }
    return out;
}

// ═══════════ 域算术 mod p = 2^255 - 19（16 个 16 位 limb，小端） ═══════════
let ED_P = [65517, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 32767];
let ED_PM2 = [65515, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 32767];
let ED_P38 = [65534, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 4095];
let ED_P14 = [65531, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 8191];
let ED_L = [54253, 23797, 25370, 22546, 40150, 41719, 63966, 5342, 0, 0, 0, 0, 0, 0, 0, 4096];

fn ed_zero16() -> list {
    let a = [];
    var i = 0;
    while i < 16 { push(a, 0); i = i + 1; }
    return a;
}

fn ed_one16() -> list {
    let a = ed_zero16();
    set(a, 0, 1);
    return a;
}

fn ed_copy16(a: list) -> list {
    let out = [];
    var i = 0;
    while i < 16 { push(out, get(a, i)); i = i + 1; }
    return out;
}

fn ed_cmp16(a: list, b: list) -> int {
    var i = 15;
    while i >= 0 {
        if get(a, i) > get(b, i) { return 1; }
        if get(a, i) < get(b, i) { return -1; }
        i = i - 1;
    }
    return 0;
}

fn ed_sub16(a: list, b: list) -> list {
    let out = [];
    var borrow = 0;
    var i = 0;
    while i < 16 {
        var v = get(a, i) - get(b, i) - borrow;
        if v < 0 { v = v + 65536; borrow = 1; } else { borrow = 0; }
        push(out, v);
        i = i + 1;
    }
    return out;
}

fn fp_add(a: list, b: list) -> list {
    let out = [];
    var carry = 0;
    var i = 0;
    while i < 16 {
        let v = get(a, i) + get(b, i) + carry;
        if v >= 65536 { push(out, v - 65536); carry = 1; } else { push(out, v); carry = 0; }
        i = i + 1;
    }
    if carry != 0 { return ed_sub16(out, ED_P); }
    if ed_cmp16(out, ED_P) >= 0 { return ed_sub16(out, ED_P); }
    return out;
}

fn fp_sub(a: list, b: list) -> list {
    if ed_cmp16(a, b) >= 0 { return ed_sub16(a, b); }
    let t = ed_sub16(ED_P, b);
    return fp_add(a, t);
}

fn fp_neg(a: list) -> list {
    if ed_cmp16(a, ed_zero16()) == 0 { return ed_zero16(); }
    return ed_sub16(ED_P, a);
}

fn fp_reduce512(c: list) -> list {
    let t = [];
    var i = 0;
    while i < 16 {
        push(t, get(c, i) + 38 * get(c, i + 16));
        i = i + 1;
    }
    var carry = 0;
    i = 0;
    while i < 16 {
        let v = get(t, i) + carry;
        set(t, i, v % 65536);
        carry = v / 65536;
        i = i + 1;
    }
    while carry > 0 {
        var c2 = 38 * carry;
        var j = 0;
        while c2 > 0 && j < 16 {
            let v = get(t, j) + c2;
            set(t, j, v % 65536);
            c2 = v / 65536;
            j = j + 1;
        }
        carry = c2;
    }
    var out = t;
    if ed_cmp16(out, ED_P) >= 0 { out = ed_sub16(out, ED_P); }
    if ed_cmp16(out, ED_P) >= 0 { out = ed_sub16(out, ED_P); }
    return out;
}

fn fp_mul(a: list, b: list) -> list {
    let c = [];
    var i = 0;
    while i < 32 { push(c, 0); i = i + 1; }
    i = 0;
    while i < 16 {
        let ai = get(a, i);
        var j = 0;
        while j < 16 {
            set(c, i + j, get(c, i + j) + ai * get(b, j));
            j = j + 1;
        }
        i = i + 1;
    }
    var carry = 0;
    i = 0;
    while i < 32 {
        let v = get(c, i) + carry;
        set(c, i, v % 65536);
        carry = v / 65536;
        i = i + 1;
    }
    return fp_reduce512(c);
}

fn ed_pow2(n: int) -> int {
    var p = 1;
    var i = 0;
    while i < n { p = p * 2; i = i + 1; }
    return p;
}

fn ed_bit(a: list, i: int) -> int {
    let limb = get(a, i / 16);
    return (limb / ed_pow2(i % 16)) % 2;
}

fn fp_pow(a: list, e: list) -> list {
    var result = ed_one16();
    var base = ed_copy16(a);
    var i = 0;
    while i < 256 {
        if ed_bit(e, i) == 1 { result = fp_mul(result, base); }
        base = fp_mul(base, base);
        i = i + 1;
    }
    return result;
}

fn fp_inv(a: list) -> list {
    return fp_pow(a, ED_PM2);
}

fn ed_from_bytes(bs: bytes, off: int) -> list {
    let a = [];
    var i = 0;
    while i < 16 {
        push(a, get(bs, off + i * 2) + get(bs, off + i * 2 + 1) * 256);
        i = i + 1;
    }
    return a;
}

fn ed_to_bytes(a: list) -> bytes {
    let out = bytes_of("");
    var i = 0;
    while i < 16 {
        let v = get(a, i);
        push(out, v % 256);
        push(out, v / 256);
        i = i + 1;
    }
    return out;
}

fn ed_from_hex(h: str) -> bytes {
    let out = bytes_of("");
    var i = 0;
    while i < len(h) / 2 {
        let hi = digit_of(slice(h, i * 2, i * 2 + 1));
        let lo = digit_of(slice(h, i * 2 + 1, i * 2 + 2));
        push(out, hi * 16 + lo);
        i = i + 1;
    }
    return out;
}

fn digit_of(c: str) -> int {
    let digits = "0123456789abcdef";
    var i = 0;
    while i < 16 {
        if slice(digits, i, i + 1) == c { return i; }
        i = i + 1;
    }
    return 0;
}

// ═══════════ Edwards 曲线（扩展坐标）与 ed25519 ═══════════
fn ed_from_small(n: int) -> list {
    let a = ed_zero16();
    set(a, 0, n % 65536);
    set(a, 1, n / 65536);
    return a;
}

fn ed_d() -> list {
    return fp_mul(fp_neg(ed_from_small(121665)), fp_inv(ed_from_small(121666)));
}

let ED_D = ed_d();
let ED_D2 = fp_add(ED_D, ED_D);
let ED_B = ed_point_decode(ed_from_hex("5866666666666666666666666666666666666666666666666666666666666666"));

fn ed_point_identity() -> list {
    return [ed_zero16(), ed_one16(), ed_one16(), ed_zero16()];
}

fn ed_point_add(p1: list, p2: list) -> list {
    let x1 = get(p1, 0);
    let y1 = get(p1, 1);
    let z1 = get(p1, 2);
    let t1 = get(p1, 3);
    let x2 = get(p2, 0);
    let y2 = get(p2, 1);
    let z2 = get(p2, 2);
    let t2 = get(p2, 3);
    let a = fp_mul(fp_sub(y1, x1), fp_sub(y2, x2));
    let b = fp_mul(fp_add(y1, x1), fp_add(y2, x2));
    let c = fp_mul(fp_mul(t1, t2), ED_D2);
    let d = fp_mul(fp_mul(z1, z2), ed_from_small(2));
    let e = fp_sub(b, a);
    let f = fp_sub(d, c);
    let g = fp_add(d, c);
    let h = fp_add(b, a);
    return [fp_mul(e, f), fp_mul(g, h), fp_mul(f, g), fp_mul(e, h)];
}

fn ed_point_double(p: list) -> list {
    let x1 = get(p, 0);
    let y1 = get(p, 1);
    let z1 = get(p, 2);
    let a = fp_mul(x1, x1);
    let b = fp_mul(y1, y1);
    let c = fp_mul(fp_mul(z1, z1), ed_from_small(2));
    let d = fp_neg(a);
    let e = fp_sub(fp_sub(fp_mul(fp_add(x1, y1), fp_add(x1, y1)), a), b);
    let g = fp_add(d, b);
    let f = fp_sub(g, c);
    let h = fp_sub(d, b);
    return [fp_mul(e, f), fp_mul(g, h), fp_mul(f, g), fp_mul(e, h)];
}

fn ed_scalar_mult(sc: list, p: list) -> list {
    var acc = ed_point_identity();
    var i = 255;
    while i >= 0 {
        acc = ed_point_double(acc);
        if ed_bit(sc, i) == 1 { acc = ed_point_add(acc, p); }
        i = i - 1;
    }
    return acc;
}

fn ed_point_encode(p: list) -> bytes {
    let x = get(p, 0);
    let y = get(p, 1);
    let z = get(p, 2);
    let zi = fp_inv(z);
    let ax = fp_mul(x, zi);
    let ay = fp_mul(y, zi);
    let bs = ed_to_bytes(ay);
    if get(ax, 0) % 2 == 1 { set(bs, 31, get(bs, 31) + 128); }
    return bs;
}

fn ed_point_decode(bs: bytes) -> list {
    let sign = get(bs, 31) / 128;
    let y = ed_from_bytes(bs, 0);
    set(y, 15, get(y, 15) % 32768);
    let y2 = fp_mul(y, y);
    let u = fp_sub(y2, ed_one16());
    let v = fp_add(fp_mul(ED_D, y2), ed_one16());
    let uv = fp_mul(u, fp_inv(v));
    var x = fp_pow(uv, ED_P38);
    let x2 = fp_mul(x, x);
    if ed_cmp16(x2, uv) != 0 {
        let neg = fp_neg(uv);
        if ed_cmp16(x2, neg) == 0 {
            x = fp_mul(x, fp_pow(ed_from_small(2), ED_P14));
        }
    }
    if get(x, 0) % 2 != sign { x = fp_neg(x); }
    let t = fp_mul(x, y);
    return [x, y, ed_one16(), t];
}

fn ed_mul_full(a: list, b: list) -> list {
    let c = [];
    var i = 0;
    while i < 32 { push(c, 0); i = i + 1; }
    i = 0;
    while i < 16 {
        let ai = get(a, i);
        var j = 0;
        while j < 16 {
            set(c, i + j, get(c, i + j) + ai * get(b, j));
            j = j + 1;
        }
        i = i + 1;
    }
    var carry = 0;
    i = 0;
    while i < 32 {
        let v = get(c, i) + carry;
        set(c, i, v % 65536);
        carry = v / 65536;
        i = i + 1;
    }
    return c;
}

fn ed_mod_l(big: list) -> list {
    var rem = ed_zero16();
    var bit = 511;
    while bit >= 0 {
        var carry = ed_bit(big, bit);
        var i = 0;
        while i < 16 {
            let v = get(rem, i) * 2 + carry;
            if v >= 65536 { set(rem, i, v - 65536); carry = 1; } else { set(rem, i, v); carry = 0; }
            i = i + 1;
        }
        if ed_cmp16(rem, ED_L) >= 0 { rem = ed_sub16(rem, ED_L); }
        bit = bit - 1;
    }
    return rem;
}

fn ed_from_bytes32(bs: bytes, off: int) -> list {
    let a = [];
    var i = 0;
    while i < 32 {
        push(a, get(bs, off + i * 2) + get(bs, off + i * 2 + 1) * 256);
        i = i + 1;
    }
    return a;
}

fn ed_reduce_scalar(bs: bytes) -> list {
    return ed_mod_l(ed_from_bytes32(bs, 0));
}

fn ed_clamp(h: bytes) -> list {
    let a = ed_from_bytes(h, 0);
    set(a, 0, get(a, 0) - get(a, 0) % 8);
    set(a, 15, get(a, 15) % 32768);
    if get(a, 15) / 16384 % 2 == 0 { set(a, 15, get(a, 15) + 16384); }
    return a;
}

fn bytes_slice(bs: bytes, off: int, n: int) -> bytes {
    let out = bytes_of("");
    var i = 0;
    while i < n { push(out, get(bs, off + i)); i = i + 1; }
    return out;
}

fn bytes_concat(a: bytes, b: bytes) -> bytes {
    let out = bytes_of("");
    var i = 0;
    while i < len(a) { push(out, get(a, i)); i = i + 1; }
    i = 0;
    while i < len(b) { push(out, get(b, i)); i = i + 1; }
    return out;
}

fn bytes_eq(a: bytes, b: bytes) -> bool {
    if len(a) != len(b) { return false; }
    var i = 0;
    while i < len(a) {
        if get(a, i) != get(b, i) { return false; }
        i = i + 1;
    }
    return true;
}

fn ed_public_key(seed: bytes) -> bytes {
    let h = sha512_bytes(seed);
    let a = ed_clamp(h);
    return ed_point_encode(ed_scalar_mult(a, ED_B));
}

fn ed_muladd(r: list, k: list, a: list) -> list {
    let p = ed_mul_full(k, a);
    var carry = 0;
    var i = 0;
    while i < 16 {
        let v = get(p, i) + get(r, i) + carry;
        set(p, i, v % 65536);
        carry = v / 65536;
        i = i + 1;
    }
    i = 16;
    while carry > 0 && i < 32 {
        let v = get(p, i) + carry;
        set(p, i, v % 65536);
        carry = v / 65536;
        i = i + 1;
    }
    return ed_mod_l(p);
}

fn ed_sign(seed: bytes, msg: bytes) -> bytes {
    let h = sha512_bytes(seed);
    let a = ed_clamp(h);
    let prefix = bytes_slice(h, 32, 32);
    let r = ed_reduce_scalar(sha512_bytes(bytes_concat(prefix, msg)));
    let r_enc = ed_point_encode(ed_scalar_mult(r, ED_B));
    let pk = ed_public_key(seed);
    let k = ed_reduce_scalar(sha512_bytes(bytes_concat(bytes_concat(r_enc, pk), msg)));
    let s = ed_muladd(r, k, a);
    return bytes_concat(r_enc, ed_to_bytes(s));
}

fn ed_verify(pk: bytes, msg: bytes, sig: bytes) -> bool {
    if len(pk) != 32 || len(sig) != 64 { return false; }
    let r_enc = bytes_slice(sig, 0, 32);
    let s = ed_from_bytes(sig, 32);
    if ed_cmp16(s, ED_L) >= 0 { return false; }
    let k = ed_reduce_scalar(sha512_bytes(bytes_concat(bytes_concat(r_enc, pk), msg)));
    let a_pt = ed_point_decode(pk);
    let r_pt = ed_point_decode(r_enc);
    let lhs = ed_scalar_mult(s, ED_B);
    let rhs = ed_point_add(r_pt, ed_scalar_mult(k, a_pt));
    return bytes_eq(ed_point_encode(lhs), ed_point_encode(rhs));
}
let SHA256_K = [
    [12184, 17034], [17553, 28983], [64463, 46528], [56229, 59829], 
    [49755, 14678], [4593, 23025], [33444, 37439], [24277, 43804], 
    [43672, 55303], [23297, 4739], [34238, 9265], [32195, 21772], 
    [23924, 29374], [45566, 32990], [1703, 39900], [61812, 49563], 
    [27073, 58523], [18310, 61374], [40390, 4033], [41420, 9228], 
    [11375, 11753], [33962, 19060], [43484, 23728], [35034, 30457], 
    [20818, 38974], [50797, 43057], [10184, 45059], [32711, 48985], 
    [3059, 50912], [37191, 54695], [25425, 1738], [10599, 5161], 
    [2693, 10167], [8504, 11803], [28156, 19756], [3347, 21304], 
    [29524, 25866], [2747, 30314], [51502, 33218], [11397, 37490], 
    [59553, 41663], [26187, 43034], [35696, 49739], [20899, 51052], 
    [59417, 53650], [1572, 54937], [13701, 62478], [41072, 4202], 
    [49430, 6564], [27656, 7735], [30540, 10056], [48309, 13488], 
    [3251, 14620], [43594, 20184], [51791, 23452], [28659, 26670], 
    [33518, 29839], [25455, 30885], [30740, 33992], [520, 36039], 
    [65530, 37054], [27883, 42064], [41975, 48889], [30962, 50801], 
];
let SHA256_IV = [[58983, 27145], [44677, 47975], [62322, 15470], [62778, 42319], [21119, 20750], [26764, 39685], [55723, 8067], [52505, 23520], ];

// ─── SHA-256（u32 = 2 个 16 位 limb）───
fn w_xor(a: list, b: list) -> list { return [bxor16(get(a,0), get(b,0)), bxor16(get(a,1), get(b,1))]; }
fn w_and(a: list, b: list) -> list { return [band16(get(a,0), get(b,0)), band16(get(a,1), get(b,1))]; }
fn w_not(a: list) -> list { return [65535 - get(a,0), 65535 - get(a,1)]; }

fn w_add(a: list, b: list) -> list {
    var v = get(a, 0) + get(b, 0);
    var carry = 0;
    if v >= 65536 { v = v - 65536; carry = 1; }
    var hi = get(a, 1) + get(b, 1) + carry;
    if hi >= 65536 { hi = hi - 65536; }
    return [v, hi];
}

fn w_rotr1(a: list) -> list {
    let lo = get(a, 0);
    let hi = get(a, 1);
    return [(lo / 2) + (hi % 2) * 32768, (hi / 2) + (lo % 2) * 32768];
}

fn w_rotr(a: list, n: int) -> list {
    var v = a;
    var i = 0;
    while i < n { v = w_rotr1(v); i = i + 1; }
    return v;
}

fn w_shr(a: list, n: int) -> list {
    var v = a;
    var i = 0;
    while i < n { v = [(get(v, 0) / 2) + (get(v, 1) % 2) * 32768, get(v, 1) / 2]; i = i + 1; }
    return v;
}

fn sha256_bytes(msg: bytes) -> bytes {
    let total = len(msg);
    let padded = bytes_of("");
    var i = 0;
    while i < total { push(padded, get(msg, i)); i = i + 1; }
    push(padded, 128);
    while len(padded) % 64 != 56 { push(padded, 0); }
    var z = 0;
    while z < 4 { push(padded, 0); z = z + 1; }
    let bitlen = total * 8;
    push(padded, (bitlen / 16777216) % 256);
    push(padded, (bitlen / 65536) % 256);
    push(padded, (bitlen / 256) % 256);
    push(padded, bitlen % 256);

    let h = [];
    i = 0;
    while i < 8 { push(h, [get(get(SHA256_IV, i), 0), get(get(SHA256_IV, i), 1)]); i = i + 1; }

    let blocks = len(padded) / 64;
    var bi = 0;
    while bi < blocks {
        let w = [];
        i = 0;
        while i < 16 {
            let off = bi * 64 + i * 4;
            push(w, [get(padded, off + 2) * 256 + get(padded, off + 3), get(padded, off) * 256 + get(padded, off + 1)]);
            i = i + 1;
        }
        i = 16;
        while i < 64 {
            let x = get(w, i - 15);
            let y = get(w, i - 2);
            let s0 = w_xor(w_xor(w_rotr(x, 7), w_rotr(x, 18)), w_shr(x, 3));
            let s1 = w_xor(w_xor(w_rotr(y, 17), w_rotr(y, 19)), w_shr(y, 10));
            push(w, w_add(w_add(w_add(get(w, i - 16), s0), get(w, i - 7)), s1));
            i = i + 1;
        }
        var a = [get(get(h, 0), 0), get(get(h, 0), 1)];
        var b = [get(get(h, 1), 0), get(get(h, 1), 1)];
        var c = [get(get(h, 2), 0), get(get(h, 2), 1)];
        var d = [get(get(h, 3), 0), get(get(h, 3), 1)];
        var e = [get(get(h, 4), 0), get(get(h, 4), 1)];
        var f = [get(get(h, 5), 0), get(get(h, 5), 1)];
        var g = [get(get(h, 6), 0), get(get(h, 6), 1)];
        var hh = [get(get(h, 7), 0), get(get(h, 7), 1)];
        i = 0;
        while i < 64 {
            let s1 = w_xor(w_xor(w_rotr(e, 6), w_rotr(e, 11)), w_rotr(e, 25));
            let ch = w_xor(w_and(e, f), w_and(w_not(e), g));
            let t1 = w_add(w_add(w_add(w_add(hh, s1), ch), get(SHA256_K, i)), get(w, i));
            let s0 = w_xor(w_xor(w_rotr(a, 2), w_rotr(a, 13)), w_rotr(a, 22));
            let maj = w_xor(w_xor(w_and(a, b), w_and(a, c)), w_and(b, c));
            let t2 = w_add(s0, maj);
            hh = [get(g,0), get(g,1)]; g = [get(f,0), get(f,1)]; f = [get(e,0), get(e,1)];
            e = w_add([get(d,0), get(d,1)], t1);
            d = [get(c,0), get(c,1)]; c = [get(b,0), get(b,1)]; b = [get(a,0), get(a,1)];
            a = w_add(t1, t2);
            i = i + 1;
        }
        set(h, 0, w_add(get(h, 0), a));
        set(h, 1, w_add(get(h, 1), b));
        set(h, 2, w_add(get(h, 2), c));
        set(h, 3, w_add(get(h, 3), d));
        set(h, 4, w_add(get(h, 4), e));
        set(h, 5, w_add(get(h, 5), f));
        set(h, 6, w_add(get(h, 6), g));
        set(h, 7, w_add(get(h, 7), hh));
        bi = bi + 1;
    }
    let out = bytes_of("");
    i = 0;
    while i < 8 {
        let v = get(h, i);
        push(out, get(v, 1) / 256); push(out, get(v, 1) % 256);
        push(out, get(v, 0) / 256); push(out, get(v, 0) % 256);
        i = i + 1;
    }
    return out;
}

// ═══════════ CLI：keygen / sign / verify（与 Stage 0 src/signature.rs 对齐） ═══════════
fn base_name_of(path: str) -> str {
    var i = len(path) - 1;
    while i >= 0 && slice(path, i, i + 1) != "/" { i = i - 1; }
    return slice(path, i + 1, len(path));
}

fn str_lt(a: str, b: str) -> bool {
    var i = 0;
    while i < len(a) && i < len(b) {
        let ca = std::str::ord(slice(a, i, i + 1));
        let cb = std::str::ord(slice(b, i, i + 1));
        if ca < cb { return true; }
        if ca > cb { return false; }
        i = i + 1;
    }
    return len(a) < len(b);
}

fn sig_bundle_digest(paths: list) -> bytes {
    let ns = [];
    let ps = [];
    var i = 0;
    while i < len(paths) {
        push(ns, base_name_of(get(paths, i)));
        push(ps, get(paths, i));
        i = i + 1;
    }
    i = 1;
    while i < len(ns) {
        let n = get(ns, i);
        let p = get(ps, i);
        var j = i - 1;
        while j >= 0 && str_lt(n, get(ns, j)) {
            set(ns, j + 1, get(ns, j));
            set(ps, j + 1, get(ps, j));
            j = j - 1;
        }
        set(ns, j + 1, n);
        set(ps, j + 1, p);
        i = i + 1;
    }
    var text = "";
    i = 0;
    while i < len(ns) {
        let content = std::fs::read_bytes(get(ps, i));
        text = text + hex_of(sha256_bytes(content)) + "  " + get(ns, i) + "\n";
        i = i + 1;
    }
    return sha256_bytes(bytes_of(text));
}

fn kv_quoted(line: str, key: str) -> str {
    if !starts_with(line, key) { return ""; }
    var i = 0;
    while i < len(line) && slice(line, i, i + 1) != "\"" { i = i + 1; }
    var j = i + 1;
    var out = "";
    while j < len(line) && slice(line, j, j + 1) != "\"" {
        out = out + slice(line, j, j + 1);
        j = j + 1;
    }
    return out;
}

fn key_seed_from_file(path: str) -> bytes {
    let text = read_file(path);
    let lines = split(text, "\n");
    var i = 0;
    while i < len(lines) {
        let line = trim(get(lines, i));
        let v = kv_quoted(line, "seed");
        if v != "" { return ed_from_hex(v); }
        i = i + 1;
    }
    println("error: key file `" + path + "` has no seed");
    exit(1);
    return bytes_of("");
}

fn sig_field(text: str, key: str) -> str {
    let lines = split(text, "\n");
    var i = 0;
    while i < len(lines) {
        let line = trim(get(lines, i));
        if starts_with(line, key + " ") {
            return trim(slice(line, len(key) + 1, len(line)));
        }
        i = i + 1;
    }
    return "";
}

fn cmd_keygen(argv: list) -> unit {
    needs { std::io, std::fs, std::rand }
    var email = "";
    var out = "";
    var i = 1;
    while i < len(argv) {
        let a = get(argv, i);
        if a == "--email" || a == "-e" {
            i = i + 1;
            email = get(argv, i);
        } else if a == "--out" || a == "-o" {
            i = i + 1;
            out = get(argv, i);
        } else {
            println("error: unknown keygen option `" + a + "`");
            exit(1);
        }
        i = i + 1;
    }
    if email == "" {
        println("error: keygen requires --email <address>");
        exit(1);
    }
    let seed = std::rand::bytes(32);
    let pk = ed_public_key(seed);
    if out == "" { out = "ruc.key"; }
    let text = "email = \"" + email + "\"\nseed = \"" + hex_of(seed) + "\"\n";
    write_file(out, text);
    println("key " + out);
    println("email " + email);
    println("public_key " + hex_of(pk));
}

fn cmd_sign(argv: list) -> unit {
    needs { std::io, std::fs }
    let paths = [];
    var keypath = "";
    var out = "";
    var i = 1;
    while i < len(argv) {
        let a = get(argv, i);
        if a == "--key" || a == "-k" {
            i = i + 1;
            keypath = get(argv, i);
        } else if a == "-o" || a == "--output" {
            i = i + 1;
            out = get(argv, i);
        } else if starts_with(a, "-") {
            println("error: unknown sign option `" + a + "`");
            exit(1);
        } else {
            push(paths, a);
        }
        i = i + 1;
    }
    if len(paths) == 0 {
        println("error: usage: ruc sign <file>... --key <keyfile> [-o out.sig]");
        exit(1);
    }
    if keypath == "" {
        println("error: sign requires --key <keyfile>");
        exit(1);
    }
    let seed = key_seed_from_file(keypath);
    let digest = sig_bundle_digest(paths);
    let pk = ed_public_key(seed);
    let sig = ed_sign(seed, digest);
    let names = [];
    var j = 0;
    while j < len(paths) { push(names, base_name_of(get(paths, j))); j = j + 1; }
    // 名称排序以与摘要顺序一致
    var k = 1;
    while k < len(names) {
        let n = get(names, k);
        var m = k - 1;
        while m >= 0 && str_lt(n, get(names, m)) {
            set(names, m + 1, get(names, m));
            m = m - 1;
        }
        set(names, m + 1, n);
        k = k + 1;
    }
    var joined = "";
    j = 0;
    while j < len(names) {
        if j > 0 { joined = joined + ","; }
        joined = joined + str(get(names, j));
        j = j + 1;
    }
    var text = "rusig1\n";
    text = text + "pubkey " + hex_of(pk) + "\n";
    text = text + "digest " + hex_of(digest) + "\n";
    text = text + "files " + joined + "\n";
    text = text + "sig " + hex_of(sig) + "\n";
    if out == "" {
        let p0: str = get(paths, 0);
        out = p0 + ".sig";
    }
    write_file(out, text);
    println("signed " + str(len(paths)) + " file(s) -> " + out);
}

fn cmd_verify(argv: list) -> unit {
    needs { std::io, std::fs }
    let paths = [];
    var sigpath = "";
    var expected = "";
    var i = 1;
    while i < len(argv) {
        let a = get(argv, i);
        if a == "--sig" || a == "-s" {
            i = i + 1;
            sigpath = get(argv, i);
        } else if a == "--pub" {
            i = i + 1;
            expected = get(argv, i);
        } else if starts_with(a, "-") {
            println("error: unknown verify option `" + a + "`");
            exit(1);
        } else {
            push(paths, a);
        }
        i = i + 1;
    }
    if len(paths) == 0 {
        println("error: usage: ruc verify <file>... --sig <sigfile> [--pub <hex>]");
        exit(1);
    }
    if sigpath == "" {
        println("error: verify requires --sig <sigfile>");
        exit(1);
    }
    let text = read_file(sigpath);
    let pubkey = sig_field(text, "pubkey");
    let digest_hex = sig_field(text, "digest");
    let sig_hex = sig_field(text, "sig");
    if pubkey == "" || digest_hex == "" || sig_hex == "" {
        println("error: malformed signature file `" + sigpath + "`");
        exit(1);
    }
    let digest = sig_bundle_digest(paths);
    if hex_of(digest) != digest_hex {
        println("error: digest mismatch: signature says `" + digest_hex + "` but files hash to `" + hex_of(digest) + "`");
        exit(1);
    }
    let pk = ed_from_hex(pubkey);
    let sig = ed_from_hex(sig_hex);
    if !ed_verify(pk, digest, sig) {
        println("error: ed25519 signature verification failed");
        exit(1);
    }
    if expected != "" && expected != pubkey {
        println("error: signature public key `" + pubkey + "` does not match expected `" + expected + "`");
        exit(1);
    }
    println("ok " + pubkey + " (" + str(len(paths)) + " file(s) verified)");
}

// ── 自测入口：RFC 8032 §7.1 TEST 1 ──
fn ed_selftest() -> bool {
    let seed = ed_from_hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let pk = ed_public_key(seed);
    let sig = ed_sign(seed, bytes_of(""));
    let ok_pk = hex_of(pk) == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    let ok_sig = hex_of(sig) == "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
    let ok_ver = ed_verify(pk, bytes_of(""), sig);
    return ok_pk && ok_sig && ok_ver;
}

fn main() {
    let argv = args();
    if len(argv) > 0 {
        let first = get(argv, 0);
        if first == "keygen" { cmd_keygen(argv); return; }
        if first == "sign" { cmd_sign(argv); return; }
        if first == "verify" { cmd_verify(argv); return; }
        if first == "selftest" {
            if ed_selftest() { println("ed25519 selftest: ok (RFC 8032 vector 1)"); }
            else { println("ed25519 selftest: FAILED"); exit(1); }
            return;
        }
    }
    println("usage: ed25519 <keygen|sign|verify|selftest> ...");
}

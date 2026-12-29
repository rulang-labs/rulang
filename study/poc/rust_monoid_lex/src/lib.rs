//! Proof-of-concept: porting gpucc's 9-state DFA monoid prefix-scan lexer
//! from C99 to Rust lexical states.
//!
//! Key Rust-specific extensions over gpucc:
//!   - bounded nested block-comment depth encoded into DFA states (C has none)
//!   - raw strings `r#*"..."#` with hash-count carried in DFA states
//!   - local-halo preclassification to disambiguate `'a` lifetime vs `'a'`/`'\\n'` char
//!   - all chunk transforms are 2 x u64 (32 states x 4 bits), associative & scan-friendly

pub const CHUNK: usize = 64;
pub const HALO: usize = 16;
pub const N_STATES: usize = 32;
pub const MAX_BCOM_DEPTH: u8 = 9;
pub const MAX_RAW_HASH: u8 = 8;

// State codes (4 bits each, 32 states fit in [u64; 2])
pub const S_CODE: u8 = 0;
pub const S_LINE: u8 = 1;
pub const S_STR: u8 = 2;
pub const S_STR_ESC: u8 = 3;
pub const S_CHAR: u8 = 4;
pub const S_CHAR_ESC: u8 = 5;
pub const S_LIFE: u8 = 6;
pub const S_BCOM_BASE: u8 = 7; // depth 1..=9 => 7..=15
pub const S_RAW_BASE: u8 = 16; // hashes 0..=8 => 16..=24
pub const S_OVERFLOW: u8 = 31;

// Extended alphabet symbols (>= 256 are synthetic tags produced by preclassification)
pub const SYM_SKIP: u16 = 256;
pub const SYM_LINE_COMMENT: u16 = 257;
pub const SYM_BCOM_OPEN: u16 = 258;
pub const SYM_BCOM_CLOSE: u16 = 259;
pub const SYM_CHAR_OPEN: u16 = 260;
pub const SYM_LIFE_OPEN: u16 = 261;
pub const SYM_RAW_OPEN_BASE: u16 = 262; // + h (0..=8)
pub const SYM_RAW_QH_BASE: u16 = 271; // + n (0..=8), a `"` followed by n `#`
pub const SYM_RAW_BIG: u16 = 280; // h > 8 -> CPU fallback
pub const SYM_QH_BIG: u16 = 281; // n > 8
pub const SYM_OVERFLOW: u16 = 282;
pub const SYM_RAW_OPEN_QUOTE: u16 = 283; // the `"` of r#*", conditional identity
pub const SYM_RESET: u16 = 284; // file boundary in a batched VFS slab -> back to S_CODE

pub const SYM_RAW_OPEN_MAX: u16 = SYM_RAW_OPEN_BASE + MAX_RAW_HASH as u16;
pub const SYM_RAW_QH_MAX: u16 = SYM_RAW_QH_BASE + MAX_RAW_HASH as u16;
pub const S_BCOM_MAX: u8 = S_BCOM_BASE + MAX_BCOM_DEPTH as u8 - 1;
pub const S_RAW_MAX: u8 = S_RAW_BASE + MAX_RAW_HASH as u8;

const C_QUOTE: u16 = b'"' as u16;
const C_APOS: u16 = b'\'' as u16;
const C_BSLASH: u16 = b'\\' as u16;
const C_NL: u16 = b'\n' as u16;

#[inline]
pub fn bcom_code(depth: u8) -> u8 {
    S_BCOM_BASE + depth - 1
}

#[inline]
pub fn raw_code(hash: u8) -> u8 {
    S_RAW_BASE + hash
}

#[inline]
fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Conservative lookbehind: Rust identifiers may contain Unicode XID_Continue.
#[inline]
fn is_ident_cont_broad(b: u8) -> bool {
    b >= 0x80 || is_ident_cont(b)
}

#[inline]
fn utf8_len(lead: u8) -> usize {
    if lead >= 0xF0 {
        4
    } else if lead >= 0xE0 {
        3
    } else if lead >= 0xC0 {
        2
    } else {
        1
    }
}

/// Local lookahead decision at `'`: char literal vs lifetime.
/// Mirrors rustc's rule: `'` followed by an escape or one UTF-8 scalar then `'` is a char literal.
pub fn is_char_literal(src: &[u8], i: usize) -> bool {
    let rest = &src[i + 1..];
    if rest.is_empty() {
        return false;
    }
    if rest[0] == b'\\' {
        if rest.len() < 2 {
            return false;
        }
        if rest[1] == b'u' && rest.get(2) == Some(&b'{') {
            let mut k = 3;
            while k < rest.len() && (rest[k].is_ascii_hexdigit() || rest[k] == b'_') {
                k += 1;
            }
            if k < rest.len() && rest[k] == b'}' {
                k += 1;
            }
            return rest.get(k) == Some(&b'\'');
        }
        if rest[1] == b'x' {
            if rest.len() >= 4
                && rest[2].is_ascii_hexdigit()
                && rest[3].is_ascii_hexdigit()
            {
                return rest.get(4) == Some(&b'\'');
            }
            return false;
        }
        return rest.get(2) == Some(&b'\'');
    }
    let cp = utf8_len(rest[0]);
    rest.get(cp) == Some(&b'\'')
}

/// Associative finite transformation monoid over N_STATES states, packed into [u64; 3] (5 bits/state).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Trans([u64; 3]);

impl Trans {
    #[inline]
    pub fn identity() -> Self {
        let mut t = [0u64; 3];
        for s in 0..N_STATES {
            set_state(&mut t, s, s as u8);
        }
        Trans(t)
    }

    #[inline]
    pub fn get(&self, s: usize) -> u8 {
        ((self.0[s / 12] >> ((s % 12) * 5)) & 0x1F) as u8
    }

    #[inline]
    pub fn set(&mut self, s: usize, v: u8) {
        set_state(&mut self.0, s, v);
    }

    /// Compose two transformations: returns `g` after `self` (g o self).
    #[inline]
    pub fn compose(&self, g: &Trans) -> Trans {
        let mut out = [0u64; 3];
        for s in 0..N_STATES {
            let mid = self.get(s) as usize;
            set_state(&mut out, s, g.get(mid));
        }
        Trans(out)
    }

    #[inline]
    pub fn apply(&self, s: u8) -> u8 {
        self.get(s as usize)
    }
}

#[inline]
fn set_state(t: &mut [u64; 3], s: usize, v: u8) {
    let shift = (s % 12) * 5;
    t[s / 12] = (t[s / 12] & !(0x1F_u64 << shift)) | ((v as u64 & 0x1F) << shift);
}

/// Context-free DFA transition on the extended alphabet.
#[inline]
pub fn step(state: u8, sym: u16) -> u8 {
    if sym == SYM_RESET {
        return S_CODE;
    }
    if sym == SYM_SKIP {
        return state;
    }
    if sym == SYM_OVERFLOW || state == S_OVERFLOW {
        return S_OVERFLOW;
    }
    match state {
        S_CODE => match sym {
            SYM_LINE_COMMENT => S_LINE,
            SYM_BCOM_OPEN => bcom_code(1),
            SYM_CHAR_OPEN | C_APOS => S_CHAR,
            SYM_LIFE_OPEN => S_LIFE,
            SYM_RAW_OPEN_BASE..=SYM_RAW_OPEN_MAX => {
                raw_code((sym - SYM_RAW_OPEN_BASE) as u8)
            }
            SYM_RAW_BIG => S_OVERFLOW,
            C_QUOTE | SYM_RAW_OPEN_QUOTE | SYM_RAW_QH_BASE..=SYM_RAW_QH_MAX | SYM_QH_BIG => S_STR,
            _ => S_CODE,
        },
        S_LINE => {
            if sym == C_NL {
                S_CODE
            } else {
                S_LINE
            }
        }
        S_STR => match sym {
            C_BSLASH => S_STR_ESC,
            C_QUOTE | SYM_RAW_OPEN_QUOTE | SYM_RAW_QH_BASE..=SYM_RAW_QH_MAX | SYM_QH_BIG | C_NL => S_CODE,
            _ => S_STR,
        },
        S_STR_ESC => S_STR,
        S_CHAR => match sym {
            C_BSLASH => S_CHAR_ESC,
            C_APOS | SYM_CHAR_OPEN | SYM_LIFE_OPEN | C_NL => S_CODE,
            _ => S_CHAR,
        },
        S_CHAR_ESC => S_CHAR,
        S_LIFE => {
            if sym < 256 && is_ident_cont(sym as u8) {
                S_LIFE
            } else {
                S_CODE
            }
        }
        S_BCOM_BASE..=S_BCOM_MAX => {
            let d = state - S_BCOM_BASE + 1;
            match sym {
                SYM_BCOM_OPEN => {
                    if d < MAX_BCOM_DEPTH {
                        bcom_code(d + 1)
                    } else {
                        S_OVERFLOW
                    }
                }
                SYM_BCOM_CLOSE => {
                    if d > 1 {
                        bcom_code(d - 1)
                    } else {
                        S_CODE
                    }
                }
                _ => state,
            }
        }
        S_RAW_BASE..=S_RAW_MAX => {
            let h = state - S_RAW_BASE;
            match sym {
                SYM_RAW_QH_BASE..=SYM_RAW_QH_MAX => {
                    if (sym - SYM_RAW_QH_BASE) as u8 == h {
                        S_CODE
                    } else {
                        state
                    }
                }
                SYM_QH_BIG | SYM_RAW_OPEN_QUOTE => state,
                _ => state,
            }
        }
        _ => S_OVERFLOW,
    }
}

/// Context-free local-halo preclassification of raw source into extended alphabet.
/// Each input byte maps to exactly one symbol; continuation bytes of multi-byte
/// delimiters become SYM_SKIP (identity in the DFA).
pub fn preclassify(src: &[u8]) -> Vec<u16> {
    let n = src.len();
    let mut syms = vec![0u16; n];
    let mut i = 0;
    while i < n {
        let b = src[i];
        let mut sym = b as u16;
        let mut consumed = 1usize;

        match b {
            b'/' if i + 1 < n && src[i + 1] == b'/' => {
                sym = SYM_LINE_COMMENT;
                consumed = 2;
            }
            b'/' if i + 1 < n && src[i + 1] == b'*' => {
                sym = SYM_BCOM_OPEN;
                consumed = 2;
            }
            b'*' if i + 1 < n && src[i + 1] == b'/' => {
                sym = SYM_BCOM_CLOSE;
                consumed = 2;
            }
            b'\'' => {
                sym = if is_char_literal(src, i) {
                    SYM_CHAR_OPEN
                } else {
                    SYM_LIFE_OPEN
                };
            }
            b'r' => {
                // `r` starts a raw string only when it is not the tail of an identifier,
                // except for the `br#*"..."#` raw-byte-string form.
                let prev_ident = i > 0 && is_ident_cont_broad(src[i - 1]);
                let is_br_prefix = i > 0
                    && src[i - 1] == b'b'
                    && (i < 2 || !is_ident_cont_broad(src[i - 2]));
                if !prev_ident || is_br_prefix {
                    let mut j = i + 1;
                    while j < n && src[j] == b'#' {
                        j += 1;
                    }
                    let h = j - i - 1;
                    if j < n && src[j] == b'"' {
                        sym = if h <= MAX_RAW_HASH as usize {
                            SYM_RAW_OPEN_BASE + h as u16
                        } else {
                            SYM_RAW_BIG
                        };
                        consumed = j - i + 1;
                    }
                }
            }
            b'"' => {
                let mut j = i + 1;
                while j < n && src[j] == b'#' {
                    j += 1;
                }
                let cnt = j - i - 1;
                sym = if cnt <= MAX_RAW_HASH as usize {
                    SYM_RAW_QH_BASE + cnt as u16
                } else {
                    SYM_QH_BIG
                };
                consumed = j - i;
            }
            _ => {}
        }

        syms[i] = sym;
        for k in i + 1..i + consumed {
            syms[k] = SYM_SKIP;
        }
        if matches!(sym, SYM_RAW_OPEN_BASE..=SYM_RAW_OPEN_MAX | SYM_RAW_BIG) {
            syms[i + consumed - 1] = SYM_RAW_OPEN_QUOTE;
        }
        i += consumed;
    }
    syms
}

/// Build the transformation of one chunk by replaying it from every possible entry state.
pub fn chunk_transform(syms: &[u16]) -> Trans {
    let mut t = Trans::identity();
    for s in 0..N_STATES {
        let mut cur = s as u8;
        for &sym in syms {
            cur = step(cur, sym);
            if cur == S_OVERFLOW {
                break;
            }
        }
        t.set(s, cur);
    }
    t
}

/// Sequential reference implementation (exact Rust lexical states, unbounded depth/hash).
/// Used purely as the correctness oracle for the parallel monoid scan.
pub fn reference_states(src: &[u8]) -> Vec<u8> {
    #[derive(Clone, Copy)]
    enum RState {
        Code,
        Line,
        BCom(usize),
        Str,
        StrEsc,
        Char,
        CharEsc,
        Life,
        Raw(usize),
    }

    let n = src.len();
    let mut out = vec![S_CODE; n];
    let mut st = RState::Code;
    let mut i = 0;

    while i < n {
        let b = src[i];
        match st {
            RState::Code => {
                if b == b'/' && src.get(i + 1) == Some(&b'/') {
                    out[i] = S_LINE;
                    out[i + 1] = S_LINE;
                    st = RState::Line;
                    i += 2;
                    continue;
                }
                if b == b'/' && src.get(i + 1) == Some(&b'*') {
                    out[i] = bcom_code(1);
                    out[i + 1] = bcom_code(1);
                    st = RState::BCom(1);
                    i += 2;
                    continue;
                }
                if b == b'\'' {
                    if is_char_literal(src, i) {
                        out[i] = S_CHAR;
                        st = RState::Char;
                    } else {
                        out[i] = S_LIFE;
                        st = RState::Life;
                    }
                    i += 1;
                    continue;
                }
                if b == b'r' {
                    let prev_ident = i > 0 && is_ident_cont_broad(src[i - 1]);
                    let is_br_prefix = i > 0
                        && src[i - 1] == b'b'
                        && (i < 2 || !is_ident_cont_broad(src[i - 2]));
                    if !prev_ident || is_br_prefix {
                        let mut j = i + 1;
                        while src.get(j) == Some(&b'#') {
                            j += 1;
                        }
                        let h = j - i - 1;
                        if src.get(j) == Some(&b'"') {
                            let code = raw_code(h as u8);
                            for k in i..=j {
                                out[k] = code;
                            }
                            st = RState::Raw(h);
                            i = j + 1;
                            continue;
                        }
                    }
                }
                if b == b'"' {
                    out[i] = S_STR;
                    st = RState::Str;
                    i += 1;
                    continue;
                }
                out[i] = S_CODE;
                i += 1;
            }
            RState::Line => {
                out[i] = if b == b'\n' { S_CODE } else { S_LINE };
                if b == b'\n' {
                    st = RState::Code;
                }
                i += 1;
            }
            RState::BCom(d) => {
                out[i] = bcom_code(d as u8);
                if b == b'/' && src.get(i + 1) == Some(&b'*') {
                    let nd = d + 1;
                    out[i] = bcom_code(nd as u8);
                    out[i + 1] = bcom_code(nd as u8);
                    st = RState::BCom(nd);
                    i += 2;
                    continue;
                }
                if b == b'*' && src.get(i + 1) == Some(&b'/') {
                    let nd = d - 1;
                    let code = if nd == 0 { S_CODE } else { bcom_code(nd as u8) };
                    out[i] = code;
                    out[i + 1] = code;
                    st = if nd == 0 { RState::Code } else { RState::BCom(nd) };
                    i += 2;
                    continue;
                }
                i += 1;
            }
            RState::Str => {
                if b == b'\\' {
                    out[i] = S_STR_ESC;
                    st = RState::StrEsc;
                } else {
                    let close = b == b'"' || b == b'\n';
                    out[i] = if close { S_CODE } else { S_STR };
                    if close {
                        st = RState::Code;
                    }
                }
                i += 1;
            }
            RState::StrEsc => {
                out[i] = S_STR;
                st = RState::Str;
                i += 1;
            }
            RState::Char => {
                if b == b'\\' {
                    out[i] = S_CHAR_ESC;
                    st = RState::CharEsc;
                } else {
                    let close = b == b'\'' || b == b'\n';
                    out[i] = if close { S_CODE } else { S_CHAR };
                    if close {
                        st = RState::Code;
                    }
                }
                i += 1;
            }
            RState::CharEsc => {
                out[i] = S_CHAR;
                st = RState::Char;
                i += 1;
            }
            RState::Life => {
                let cont = is_ident_cont(b);
                out[i] = if cont { S_LIFE } else { S_CODE };
                if !cont {
                    st = RState::Code;
                }
                i += 1;
            }
            RState::Raw(h) => {
                if b == b'"' {
                    let mut j = i + 1;
                    while src.get(j) == Some(&b'#') {
                        j += 1;
                    }
                    let cnt = j - i - 1;
                    if cnt == h {
                        for k in i..j {
                            out[k] = S_CODE;
                        }
                        st = RState::Code;
                        i = j;
                        continue;
                    }
                }
                for k in i..=i {
                    out[k] = raw_code(h as u8);
                }
                i += 1;
            }
        }
    }
    out
}

/// Parallel chunk monoid scan (the CPU analogue of gpucc's CUDA kernel pipeline).
/// Returns (state_per_byte, num_chunks, overflow_bytes).
pub fn monoid_states(src: &[u8], threads: usize) -> (Vec<u8>, usize, usize) {
    if src.is_empty() {
        return (Vec::new(), 0, 0);
    }
    let syms = preclassify(src);
    monoid_from_syms(&syms, threads)
}

/// Batched VFS-style scan: preclassify each file separately, then run one
/// parallel monoid scan over the whole concatenated symbol slab.
/// Returns (state_per_byte, num_chunks, overflow_bytes).
pub fn monoid_corpus(files: &[Vec<u8>], threads: usize) -> (Vec<u8>, usize, usize) {
    let mut syms = Vec::new();
    for f in files {
        syms.extend(preclassify(f));
        syms.push(SYM_RESET);
    }
    let (mut out, chunks, ovf) = monoid_from_syms(&syms, threads);
    // Strip the SYM_RESET sentinel states so `out` aligns 1:1 with concatenated source.
    let mut w = 0;
    for (i, &s) in syms.iter().enumerate() {
        if s != SYM_RESET {
            out[w] = out[i];
            w += 1;
        }
    }
    out.truncate(w);
    (out, chunks, ovf)
}

fn monoid_from_syms(syms: &[u16], threads: usize) -> (Vec<u8>, usize, usize) {
    let n = syms.len();
    if n == 0 {
        return (Vec::new(), 0, 0);
    }
    let n_chunks = (n + CHUNK - 1) / CHUNK;

    let nt = threads.max(1);
    let per = (n_chunks + nt - 1) / nt;

    // Phase 1: chunk transforms (parallel map)
    let mut transforms = vec![Trans::identity(); n_chunks];
    let syms_ref = &syms;
    std::thread::scope(|scope| {
        for (trans_slice, tid) in transforms.chunks_mut(per).zip(0..nt) {
            let start = tid * per;
            scope.spawn(move || {
                for (j, slot) in trans_slice.iter_mut().enumerate() {
                    let c = start + j;
                    let s = c * CHUNK;
                    let e = (s + CHUNK).min(n);
                    *slot = chunk_transform(&syms_ref[s..e]);
                }
            });
        }
    });

    // Phase 2: associative prefix scan of transforms -> entry state of each chunk
    let mut acc = Trans::identity();
    let mut entries = vec![S_CODE; n_chunks];
    for c in 0..n_chunks {
        entries[c] = acc.apply(S_CODE);
        acc = acc.compose(&transforms[c]);
    }

    // Phase 3: replay each chunk from its entry state (parallel map)
    let mut out = vec![S_CODE; n];
    let syms_ref = &syms;
    let entries_ref = &entries;
    std::thread::scope(|scope| {
        for (tid, out_slice) in out.chunks_mut(per * CHUNK).enumerate() {
            let start = tid * per;
            let end = (start + per).min(n_chunks);
            scope.spawn(move || {
                for c in start..end {
                    let s = c * CHUNK;
                    let e = (s + CHUNK).min(n);
                    let mut cur = entries_ref[c];
                    for k in s..e {
                        cur = step(cur, syms_ref[k]);
                        out_slice[k - start * CHUNK] = cur;
                    }
                }
            });
        }
    });
    let overflow = out.iter().filter(|&&s| s == S_OVERFLOW).count();
    (out, n_chunks, overflow)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(src: &str) {
        let bytes = src.as_bytes();
        let (got, _, ovf) = monoid_states(bytes, 2);
        let want = reference_states(bytes);
        assert_eq!(ovf, 0, "overflow on: {src}");
        assert_eq!(got, want, "mismatch on: {src}");
    }

    #[test]
    fn basics() {
        check("fn main() { let x = 1; // hi\n let y = 'a'; }\n");
        check("let s = \"hello \\\"world\\\" ###\"; let t = r#\"a\"#b\"##;");
        check("let a: &'static str = r###\"raw \"## still\"###;");
        check("/* outer /* inner */ still outer */ let x = 1;");
        check("let c = '\\n'; let d = '\\u{1F600}'; let e = '中'; let f = '\\x41';");
        check("let r = r#\"no hashes \" # still raw \"#; let s = r##\"a\"#b\"##;");
        check("let b = b\"bytes\"; let br = br#\"raw bytes\"#;");
        check("/// doc comment\n/** nested /* doc */ */\nfn f<'a>(x: &'a str) {}");
        check("let s = \"r#\"; let t = \"für\".as_bytes(); let p = r\"C:\\dest\\Foo.txt\";");
        check("let a = foo_r\"bar\"; let b = br#\"raw bytes \"#;");
    }

    #[test]
    fn associativity() {
        let src = b"/* a /* b */ c */ let s = r#\"hi\"#;";
        let syms = preclassify(src);
        let a = chunk_transform(&syms[0..9]);
        let b = chunk_transform(&syms[9..18]);
        let c = chunk_transform(&syms[18..]);
        let left = a.compose(&b).compose(&c);
        let right = a.compose(&b.compose(&c));
        assert_eq!(left, right);
        let mut cur = S_CODE;
        for &sym in &syms {
            cur = step(cur, sym);
        }
        assert_eq!(left.apply(S_CODE), cur);
    }

    #[test]
    fn overflow_is_flagged() {
        let src = "/*".repeat(12) + &"*/".repeat(12);
        let (out, _, ovf) = monoid_states(src.as_bytes(), 2);
        assert!(ovf > 0);
        assert!(out.contains(&S_OVERFLOW));
    }
}

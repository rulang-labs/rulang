// native_compiler/main.ru —— 用 rulang 编写的单片自编译原生编译器。
// 合并 Stage 1 前端与 Linux x86-64 后端，直接完成 .ru -> .elf：
//   ruc build <file.ru> [-o out.elf]
//   ruc check <file.ru>
// 生成的原生可执行文件可以在没有 Rust、Python 或 C 工具链的环境中编译自身，
// 连续两代产物逐字节一致，构成原生自编译不动点。
//
// stage1/main.ru —— 用 rulang 自己编写的 rulang 编译器（自举 Stage 1）
// 覆盖范围：词法（嵌套块注释、字符字面量、0x/0b/下划线数字、\u{...} 转义、
// #[test] 属性）、语法（use / needs / fn / let / var / if / else / while / for /
// return / break / continue / 区间 .. / 模块路径调用 / 全局量）、语义检查
// （变量定义、类型标注、调用参数、副作用声明、返回值与中文行列诊断）与
// 16B 字节码生成。与 Stage 0 的翻译规则保持逐字节一致：常量池首次出现顺序去重、
// 函数按源码顺序、全局初始化放进隐藏函数 `$init`、副作用名先于函数体入常量池并写入元数据。
//
// 自举流程：
//   ruc build bootstrap/stage1/main.ru -o stage1.rubc
//   ruc run-bc stage1.rubc -- bootstrap/stage1/main.ru stage2.rubc
//   ruc run-bc stage2.rubc -- bootstrap/stage1/main.ru stage3.rubc
//   stage2.rubc 与 stage3.rubc 逐字节相同 ⇒ 自编译不动点成立。
//
// 命令行（与 ruc 工具链兼容，另保留旧式 `<in> [out|--check]`）：
//   stage1 build <file.ru> [-o out.rubc]
//   stage1 check <file.ru>
//   stage1 ir <file.ru> --symbols | --json
// 词法在一次性 O(n) 字符扫描中完成并标定 Token 行列，避免反复切片。
//
// Stage 1 源码自身也使用 use / needs / 全局量 / for..in 区间 / #[test]，
// 由 Stage 1 编译自身时一并自检这些语法。

use std::io;
use std::fs;
use std::assert;
use std::bytes;

// 全局量：编译进隐藏初始化函数 `$init`，由 VM 在 main 之前执行
let version_label = "Stage1";

// ─────────────────────────── 词法分析 ───────────────────────────
// Token 表示为一个 map：{"k": 类别号, "t": 文本, "p": 字符下标}
// k: 1=标识符/关键字 2=整数 3=字符串/字符 4=属性 10..37=标点/运算符 99=EOF

fn tok(k: int, t: str, p: int) -> map {
    return {"k": k, "t": t, "p": p};
}

// ─────────────────────── 诊断与行列定位 ───────────────────────

fn line_col(src: str, pos: int) -> list {
    let cs = chars(src);
    let n = len(cs);
    var line = 1;
    var col = 1;
    var i = 0;
    while i < pos && i < n {
        if get(cs, i) == "\n" {
            line = line + 1;
            col = 1;
        } else {
            col = col + 1;
        }
        i = i + 1;
    }
    return [line, col];
}

fn fail_src(src: str, idx: int, msg: str) -> unit {
    let lc = line_col(src, idx);
    println("line " + str(get(lc, 0)) + ", column " + str(get(lc, 1)) + ": lexer: " + msg);
    exit(1);
}

fn fail_at(st: map, tok_idx: int, msg: str) -> unit {
    let toks = get(st, "toks");
    var qi = tok_idx;
    if qi >= len(toks) { qi = len(toks) - 1; }
    let tk = get(toks, qi);
    println("line " + str(get(tk, "l")) + ", column " + str(get(tk, "c")) + ": parser: " + msg);
    exit(1);
}

fn add_diag(st: map, tok_idx: int, msg: str) -> unit {
    push(get(st, "diags"), {"pos": tok_idx, "msg": msg});
}

fn flush_diags(st: map) -> unit {
    let ds = get(st, "diags");
    if len(ds) == 0 { return; }
    let toks = get(st, "toks");
    var i = 0;
    while i < len(ds) {
        let d = get(ds, i);
        var qi = get(d, "pos");
        if qi >= len(toks) { qi = len(toks) - 1; }
        let tk = get(toks, qi);
        println("line " + str(get(tk, "l")) + ", column " + str(get(tk, "c")) + ": semantic: " + get(d, "msg"));
        i = i + 1;
    }
    exit(1);
}

fn is_digit(c: str) -> bool {
    let n = ord(c);
    return n >= 48 && n <= 57;
}

fn digit_val(c: str) -> int {
    let n = ord(c);
    if n >= 48 && n <= 57 { return n - 48; }
    if n >= 97 && n <= 102 { return n - 87; }
    if n >= 65 && n <= 70 { return n - 55; }
    return -1;
}

fn hex_to_int(s: str) -> int {
    if len(s) == 0 { return -1; }
    var v = 0;
    var i = 0;
    while i < len(s) {
        let d = digit_val(slice(s, i, i + 1));
        if d < 0 || d > 15 { return -1; }
        v = v * 16 + d;
        i = i + 1;
    }
    return v;
}

fn is_ident_start(c: str) -> bool {
    let n = ord(c);
    return (n >= 65 && n <= 90) || (n >= 97 && n <= 122) || n == 95 || n >= 128;
}

fn is_ident_part(c: str) -> bool {
    return is_ident_start(c) || is_digit(c);
}

// 字符列表的 O(1) 取值：越界返回空串，避免反复 slice 造成 O(n^2)
fn at(cs: list, i: int) -> str {
    if i < 0 || i >= len(cs) { return ""; }
    return get(cs, i);
}

fn read_string(src: str, cs: list, i: int) -> map {
    let start = i;
    let n = len(cs);
    i = i + 1;
    var out = "";
    var closed = false;
    while i < n {
        let c = at(cs, i);
        if c == "\"" {
            i = i + 1;
            closed = true;
            break;
        }
        if c == "\n" {
            fail_src(src, start, "string literal cannot span lines; use `\\n` for a newline");
        }
        if c == "\\" {
            let e = at(cs, i + 1);
            if e == "n" { out = out + "\n"; i = i + 2; }
            else if e == "t" { out = out + "\t"; i = i + 2; }
            else if e == "r" { out = out + "\r"; i = i + 2; }
            else if e == "0" { out = out + chr(0); i = i + 2; }
            else if e == "\"" { out = out + "\""; i = i + 2; }
            else if e == "\\" { out = out + "\\"; i = i + 2; }
            else if e == "'" { out = out + "'"; i = i + 2; }
            else if e == "u" {
                if at(cs, i + 2) != "{" { fail_src(src, i, "Unicode escape must use the form `\\u{hex}`"); }
                var j = i + 3;
                var hex = "";
                while j < n && at(cs, j) != "}" {
                    hex = hex + at(cs, j);
                    j = j + 1;
                }
                if j >= n { fail_src(src, i, "Unicode escape is missing closing brace }"); }
                let code = hex_to_int(hex);
                if code < 0 { fail_src(src, i, "invalid Unicode code point `" + hex + "`"); }
                out = out + chr(code);
                i = j + 1;
            }
            else { fail_src(src, i, "unknown escape \\" + e); }
        } else {
            out = out + c;
            i = i + 1;
        }
    }
    if !closed { fail_src(src, start, "unterminated string literal; missing closing quote"); }
    return {"t": out, "next": i};
}

fn read_char(src: str, cs: list, i: int) -> map {
    // 字符字面量 'x' 在词法层等价于长度为 1 的字符串
    let start = i;
    let n = len(cs);
    i = i + 1;
    var out = "";
    var closed = false;
    while i < n {
        let c = at(cs, i);
        if c == "'" {
            i = i + 1;
            closed = true;
            break;
        }
        if c == "\n" { break; }
        if c == "\\" {
            let e = at(cs, i + 1);
            if e == "n" { out = out + "\n"; i = i + 2; }
            else if e == "t" { out = out + "\t"; i = i + 2; }
            else if e == "r" { out = out + "\r"; i = i + 2; }
            else if e == "0" { out = out + chr(0); i = i + 2; }
            else if e == "'" { out = out + "'"; i = i + 2; }
            else if e == "\"" { out = out + "\""; i = i + 2; }
            else if e == "\\" { out = out + "\\"; i = i + 2; }
            else { fail_src(src, i, "unknown character literal escape \\" + e); }
        } else {
            out = out + c;
            i = i + 1;
        }
    }
    if !closed || len(out) != 1 {
        fail_src(src, start, "character literal must contain exactly one character");
    }
    return {"t": out, "next": i};
}

fn skip_line_comment(cs: list, i: int) -> int {
    let n = len(cs);
    while i < n && at(cs, i) != "\n" {
        i = i + 1;
    }
    return i;
}

fn skip_block_comment(src: str, cs: list, i: int) -> int {
    // 与 Stage 0 一致：块注释可嵌套，深度上限 64
    let start = i;
    let n = len(cs);
    i = i + 2;
    var depth = 1;
    while i < n {
        let a = at(cs, i);
        let b = at(cs, i + 1);
        if a == "/" && b == "*" {
            depth = depth + 1;
            if depth > 64 { fail_src(src, i, "block comment nesting exceeds 64 levels"); }
            i = i + 2;
        } else if a == "*" && b == "/" {
            depth = depth - 1;
            i = i + 2;
            if depth == 0 { return i; }
        } else {
            i = i + 1;
        }
    }
    fail_src(src, start, "unterminated block comment; expected */");
    return 0;
}

fn read_number(src: str, cs: list, i: int) -> map {
    let start = i;
    let n = len(cs);
    var radix = 10;
    var j = i;
    if at(cs, i) == "0" {
        let nx = at(cs, i + 1);
        if nx == "x" || nx == "X" { radix = 16; j = i + 2; }
        else if nx == "b" || nx == "B" { radix = 2; j = i + 2; }
    }
    var val = 0;
    var digits = 0;
    while j < n {
        let c = at(cs, j);
        if c == "_" {
            j = j + 1;
        } else {
            let d = digit_val(c);
            if d < 0 || d >= radix { break; }
            val = val * radix + d;
            digits = digits + 1;
            j = j + 1;
        }
    }
    if digits == 0 { fail_src(src, start, "integer literal is missing digits"); }
    if at(cs, j) == "." && at(cs, j + 1) != "." {
        fail_src(src, j, "floating-point literals are not supported; use integers or ratios");
    }
    return {"t": str(val), "next": j};
}

fn kw_canon(s: str) -> str {
    if s == "函数" { return "fn"; }
    if s == "常量" { return "let"; }
    if s == "变量" { return "var"; }
    if s == "如果" { return "if"; }
    if s == "否则" { return "else"; }
    if s == "只要" { return "while"; }
    if s == "遍历" { return "for"; }
    if s == "于" { return "in"; }
    if s == "返回" { return "return"; }
    if s == "跳出" { return "break"; }
    if s == "继续" { return "continue"; }
    if s == "使用" { return "use"; }
    if s == "需要" { return "needs"; }
    if s == "模块" { return "mod"; }
    if s == "公开" { return "pub"; }
    if s == "作为" { return "as"; }
    if s == "外部" { return "extern"; }
    if s == "不安全" { return "unsafe"; }
    return s;
}

fn read_ident(cs: list, i: int) -> map {
    let n = len(cs);
    var j = i;
    var out = "";
    while j < n && is_ident_part(at(cs, j)) {
        out = out + at(cs, j);
        j = j + 1;
    }
    return {"t": kw_canon(out), "next": j};
}

// 按字符顺序一次性给所有 Token 标上行列，复杂度 O(n)
fn assign_positions(cs: list, toks: list) -> unit {
    let n = len(cs);
    var pos = 0;
    var line = 1;
    var col = 1;
    var i = 0;
    while i < len(toks) {
        let t = get(toks, i);
        let target = get(t, "p");
        while pos < target && pos < n {
            if get(cs, pos) == "\n" {
                line = line + 1;
                col = 1;
            } else {
                col = col + 1;
            }
            pos = pos + 1;
        }
        set(t, "l", line);
        set(t, "c", col);
        i = i + 1;
    }
}

fn tokenize(src: str) -> list {
    let out = [];
    let cs = chars(src);
    let n = len(cs);
    var i = 0;
    while i < n {
        let c = at(cs, i);
        let code = ord(c);
        if code == 32 || code == 9 || code == 10 || code == 13 {
            i = i + 1;
        } else if c == "/" && at(cs, i + 1) == "/" {
            i = skip_line_comment(cs, i);
        } else if c == "/" && at(cs, i + 1) == "*" {
            i = skip_block_comment(src, cs, i);
        } else if c == "\"" {
            let r = read_string(src, cs, i);
            push(out, tok(3, get(r, "t"), i));
            i = get(r, "next");
        } else if c == "'" {
            let r = read_char(src, cs, i);
            push(out, tok(3, get(r, "t"), i));
            i = get(r, "next");
        } else if c == "#" && at(cs, i + 1) == "[" {
            let start = i;
            var j = i + 2;
            var body = "";
            var closed = false;
            while j < n {
                let ch = at(cs, j);
                if ch == "]" {
                    j = j + 1;
                    closed = true;
                    break;
                }
                body = body + ch;
                j = j + 1;
            }
            if !closed { fail_src(src, start, "unterminated attribute; expected `#[`"); }
            push(out, tok(4, trim(body), start));
            i = j;
        } else if is_digit(c) {
            let r = read_number(src, cs, i);
            push(out, tok(2, get(r, "t"), i));
            i = get(r, "next");
        } else if is_ident_start(c) {
            let r = read_ident(cs, i);
            push(out, tok(1, get(r, "t"), i));
            i = get(r, "next");
        } else {
            let two = at(cs, i) + at(cs, i + 1);
            if two == "==" { push(out, tok(16, "==", i)); i = i + 2; }
            else if two == "!=" { push(out, tok(17, "!=", i)); i = i + 2; }
            else if two == "<=" { push(out, tok(19, "<=", i)); i = i + 2; }
            else if two == ">=" { push(out, tok(21, ">=", i)); i = i + 2; }
            else if two == "&&" { push(out, tok(22, "&&", i)); i = i + 2; }
            else if two == "||" { push(out, tok(23, "||", i)); i = i + 2; }
            else if two == "::" { push(out, tok(34, "::", i)); i = i + 2; }
            else if two == ".." { push(out, tok(36, "..", i)); i = i + 2; }
            else if two == "->" { push(out, tok(37, "->", i)); i = i + 2; }
            else if c == "+" { push(out, tok(10, "+", i)); i = i + 1; }
            else if c == "-" { push(out, tok(11, "-", i)); i = i + 1; }
            else if c == "*" { push(out, tok(12, "*", i)); i = i + 1; }
            else if c == "/" { push(out, tok(13, "/", i)); i = i + 1; }
            else if c == "%" { push(out, tok(14, "%", i)); i = i + 1; }
            else if c == "=" { push(out, tok(15, "=", i)); i = i + 1; }
            else if c == "<" { push(out, tok(18, "<", i)); i = i + 1; }
            else if c == ">" { push(out, tok(20, ">", i)); i = i + 1; }
            else if c == "!" { push(out, tok(24, "!", i)); i = i + 1; }
            else if c == "(" { push(out, tok(25, "(", i)); i = i + 1; }
            else if c == ")" { push(out, tok(26, ")", i)); i = i + 1; }
            else if c == "{" { push(out, tok(27, "{", i)); i = i + 1; }
            else if c == "}" { push(out, tok(28, "}", i)); i = i + 1; }
            else if c == "[" { push(out, tok(29, "[", i)); i = i + 1; }
            else if c == "]" { push(out, tok(30, "]", i)); i = i + 1; }
            else if c == "," { push(out, tok(31, ",", i)); i = i + 1; }
            else if c == ";" { push(out, tok(32, ";", i)); i = i + 1; }
            else if c == ":" { push(out, tok(33, ":", i)); i = i + 1; }
            else if c == "." { push(out, tok(35, ".", i)); i = i + 1; }
            else if c == "?" { push(out, tok(38, "?", i)); i = i + 1; }
            else { fail_src(src, i, "unrecognized character " + c); }
        }
    }
    push(out, tok(99, "", n));
    assign_positions(cs, out);
    return out;
}

// ─────────────────────── 字节码 16B 缓冲工具 ───────────────────────

fn push_u16(buf: bytes, v: int) -> unit {
    push(buf, v % 256);
    push(buf, (v / 256) % 256);
}

fn push_u32(buf: bytes, v: int) -> unit {
    push(buf, v % 256);
    push(buf, (v / 256) % 256);
    push(buf, (v / 65536) % 256);
    push(buf, (v / 16777216) % 256);
}

fn push_i64(buf: bytes, v: int) -> unit {
    var x = v;
    var i = 0;
    while i < 8 {
        push(buf, x % 256);
        x = x / 256;
        i = i + 1;
    }
}

fn append_bytes(dst: bytes, src: bytes) -> unit {
    for i in 0..len(src) {
        push(dst, get(src, i));
    }
}

fn patch_u32(code: bytes, pc: int, target: int) -> unit {
    let off = pc * 16 + 4;
    set(code, off, target % 256);
    set(code, off + 1, (target / 256) % 256);
    set(code, off + 2, (target / 65536) % 256);
    set(code, off + 3, (target / 16777216) % 256);
}

// 操作码编号（与 src/opcode.rs 严格一致）
// 1=PUSH_CONST 2=LOAD 3=STORE 4=GLOAD 5=GSTORE 6=POP 7=DUP
// 8=ADD 9=SUB 10=MUL 11=DIV 12=MOD 13=NEG
// 14=EQ 15=NE 16=LT 17=LE 18=GT 19=GE 20=NOT
// 21=INDEX 22=INDEX_SET 23=LEN
// 24=JMP 25=JMP_FALSE 26=JMP_TRUE 27=CALL 28=RET
// 29=MAKE_LIST 30=MAKE_MAP 31=PUSH_TRUE 32=PUSH_FALSE 33=PUSH_UNIT
// 34=RANGE

fn emit(st: map, op: int, a: int, b: int, c: int) -> unit {
    let code = get(st, "code");
    push(code, op);
    push(code, 0);
    push_u16(code, a);
    push_u32(code, b);
    push_u32(code, c);
    push_u32(code, 0);
}

fn pc(st: map) -> int {
    return len(get(st, "code")) / 16;
}

// 常量池内部值统一存为文本；tag 决定写入 RUBC 时的真实类型。
fn intern(st: map, tag: int, v: str) -> int {
    let cs = get(st, "consts");
    var i = 0;
    while i < len(cs) {
        let c = get(cs, i);
        if get(c, "tag") == tag && get(c, "v") == v {
            return i;
        }
        i = i + 1;
    }
    let idx = len(cs);
    push(cs, {"tag": tag, "v": v});
    let cb = get(st, "const_bytes");
    push(cb, tag);
    if tag == 0 {
        push_i64(cb, int(v));
    } else if tag == 1 {
        if v == "true" { push(cb, 1); } else { push(cb, 0); }
    } else if tag == 2 {
        let raw = bytes_of(v);
        push_u32(cb, len(raw));
        append_bytes(cb, raw);
    }
    return idx;
}

fn intern_str(st: map, s: str) -> int {
    return intern(st, 2, s);
}

fn intern_int(st: map, n: int) -> int {
    return intern(st, 0, str(n));
}

fn find_const(st: map, s: str) -> int {
    let cs = get(st, "consts");
    var i = 0;
    while i < len(cs) {
        let c = get(cs, i);
        if get(c, "tag") == 2 && get(c, "v") == s {
            return i;
        }
        i = i + 1;
    }
    fail_at(st, 0, "internal error: missing capability constant " + s);
    return -1;
}

// ─────────────────────────── 语义检查工具 ───────────────────────────

fn is_array_type(t: str) -> bool {
    return starts_with(t, "[") && ends_with(t, "]");
}

fn known_type(t: str) -> bool {
    if starts_with(t, "*") { return known_type(slice(t, 1, len(t))); }
    if is_array_type(t) {
        let parts = split(slice(t, 1, len(t) - 1), ";");
        if len(parts) != 2 { return false; }
        return known_type(get(parts, 0)) && get(parts, 1) != "";
    }
    return t == "int" || t == "i8" || t == "i16" || t == "i32" || t == "i64"
        || t == "u8" || t == "u16" || t == "u32" || t == "u64"
        || t == "bool" || t == "str" || t == "bytes"
        || t == "list" || t == "map" || t == "unit" || t == "any"
        || t == "option" || t == "result";
}

fn known_effect(e: str) -> bool {
    if starts_with(e, "ffi:") { return true; }
    return e == "std::io" || e == "std::fs" || e == "std::str" || e == "std::bytes"
        || e == "std::math" || e == "std::rand" || e == "std::testing" || e == "std::hash" || e == "std::encoding"
        || e == "std::json" || e == "std::time" || e == "std::env" || e == "std::net"
        || e == "std::task" || e == "std::assert" || e == "std::mmio"
        || e == "std::option" || e == "std::result" || e == "std::atomic" || e == "std::path" || e == "std::process" || e == "std::regex";
}

fn is_integer_type(t: str) -> bool {
    return t == "int" || t == "i8" || t == "i16" || t == "i32" || t == "i64"
        || t == "u8" || t == "u16" || t == "u32" || t == "u64";
}

fn strict_int_bounds(ty: str) -> list {
    if ty == "i8" { return [-128, 127]; }
    if ty == "i16" { return [-32768, 32767]; }
    if ty == "i32" { return [-2147483648, 2147483647]; }
    if ty == "u8" { return [0, 255]; }
    if ty == "u16" { return [0, 65535]; }
    if ty == "u32" { return [0, 4294967295]; }
    if ty == "u64" { return [0, 9223372036854775807]; }
    return [];
}

fn check_literal_width(st: map, start: int, end: int, ty: str, at: int) -> unit {
    let bounds = strict_int_bounds(ty);
    if len(bounds) == 0 || end != start + 1 { return; }
    let tk = get(get(st, "toks"), start);
    if get(tk, "k") != 2 { return; }
    let text = get(tk, "t");
    if starts_with(text, "0x") || starts_with(text, "0X")
        || starts_with(text, "0b") || starts_with(text, "0B")
        || contains(text, "_") {
        return;
    }
    let v = int(text);
    if v < get(bounds, 0) || v > get(bounds, 1) {
        add_diag(st, start, "integer literal " + text + " does not fit in `" + ty + "` (range " + str(get(bounds, 0)) + "..=" + str(get(bounds, 1)) + ")");
    }
}

fn count_list_items(st: map, start: int, end: int) -> int {
    if start >= end { return -1; }
    let toks = get(st, "toks");
    if get(get(toks, start), "t") != "[" { return -1; }
    if get(get(toks, end - 1), "t") != "]" { return -1; }
    var depth = 0;
    var count = 0;
    var has_item = false;
    var i = start + 1;
    while i < end - 1 {
        let t = get(get(toks, i), "t");
        if t == "[" || t == "(" || t == "{" {
            if depth == 0 { has_item = true; }
            depth = depth + 1;
        } else if t == "]" || t == ")" || t == "}" {
            depth = depth - 1;
        } else if depth == 0 && t == "," {
            count = count + 1;
        } else if depth == 0 {
            has_item = true;
        }
        i = i + 1;
    }
    if has_item { count = count + 1; }
    return count;
}

fn check_literal_array(st: map, start: int, end: int, ty: str, at: int) -> unit {
    if !is_array_type(ty) { return; }
    let parts = split(slice(ty, 1, len(ty) - 1), ";");
    if len(parts) != 2 { return; }
    let expected = int(get(parts, 1));
    let actual = count_list_items(st, start, end);
    if actual >= 0 && actual != expected {
        add_diag(st, start, "array type expects " + str(expected) + " elements, got " + str(actual));
    }
}

fn type_compatible(declared: str, actual: str) -> bool {
    // 空串表示类型未知（None）：跳过兼容性检查，与 Stage 0 一致
    if declared == "" || actual == "" { return true; }
    return declared == "any" || actual == "any" || declared == actual
        || (is_array_type(declared) && actual == "list")
        || (is_integer_type(declared) && is_integer_type(actual))
        || (declared == "int" && actual == "bool");
}

fn copy_map(m: map) -> map {
    let out = {};
    let ks = keys(m);
    var i = 0;
    while i < len(ks) {
        let k = get(ks, i);
        set(out, k, get(m, k));
        i = i + 1;
    }
    return out;
}

fn push_tscope(st: map) -> unit {
    push(get(st, "tscopes"), {});
}

fn pop_tscope(st: map) -> unit {
    pop(get(st, "tscopes"));
}

fn tdeclare(st: map, name: str, ty: str) -> unit {
    let sc = get(st, "tscopes");
    set(get(sc, len(sc) - 1), name, ty);
}

fn tlookup(st: map, name: str) -> str {
    let sc = get(st, "tscopes");
    var i = len(sc) - 1;
    while i >= 0 {
        let m = get(sc, i);
        if has(m, name) { return get(m, name); }
        i = i - 1;
    }
    return "";
}

// 内置函数规格：与 src/stdlib.rs 的 BUILTIN_SPECS + ALIASES 对齐

#[needs(env, fs, mmio, net, rand, task, time)]
fn init_builtins() -> map {
    let m = {};
    let specs = [
        ["std::io::print", 1, 1], ["std::io::println", 0, 999999999],
        ["std::io::input", 0, 1], ["std::io::args", 0, 0], ["std::io::exit", 0, 1],
        ["std::fs::read_file", 1, 1], ["std::fs::write_file", 2, 2],
        ["std::fs::read_bytes", 1, 1],
        ["std::fs::write_bytes", 2, 2], ["std::fs::append_file", 2, 2],
        ["std::fs::exists", 1, 1], ["std::fs::is_dir", 1, 1], ["std::fs::list_dir", 1, 1],
        ["std::fs::mkdir", 1, 1], ["std::fs::remove", 1, 1],
        ["std::str::len", 1, 1], ["std::str::split", 2, 2], ["std::str::join", 2, 2],
        ["std::str::trim", 1, 1], ["std::str::contains", 2, 2], ["std::str::find", 2, 2],
        ["std::str::replace", 3, 3], ["std::str::upper", 1, 1], ["std::str::lower", 1, 1],
        ["std::str::slice", 3, 3], ["std::str::chars", 1, 1],
        ["std::str::starts_with", 2, 2], ["std::str::ends_with", 2, 2],
        ["std::str::ord", 1, 1], ["std::str::chr", 1, 1],
        ["std::bytes::from_str", 1, 1], ["std::bytes::to_str", 1, 1],
        ["std::bytes::push", 2, 2], ["std::bytes::get", 2, 2],
        ["std::bytes::set", 3, 3], ["std::bytes::concat", 2, 2], ["std::bytes::slice", 3, 3],
        ["std::math::abs", 1, 1], ["std::math::min", 2, 2], ["std::math::max", 2, 2],
        ["std::math::pow", 2, 2], ["std::math::sqrt", 1, 1], ["std::math::gcd", 2, 2],
        ["std::math::clamp", 3, 3],
        ["std::rand::int", 2, 2],
        ["std::rand::bytes", 1, 1], ["std::rand::shuffle", 1, 1], ["std::rand::pick", 1, 1],
        ["std::testing::seed", 1, 1],
        ["std::hash::fnv1a", 1, 1], ["std::hash::sha256", 1, 1],
        ["std::encoding::base64_encode", 1, 1], ["std::encoding::base64_decode", 1, 1],
        ["std::encoding::hex_encode", 1, 1], ["std::encoding::hex_decode", 1, 1],
        ["std::json::parse", 1, 1], ["std::json::stringify", 1, 1],
        ["std::time::now_ms", 0, 0], ["std::time::now_sec", 0, 0],
        ["std::time::sleep_ms", 1, 1], ["std::time::format_utc", 1, 1],
        ["std::env::get", 1, 1], ["std::env::set", 2, 2],
        ["std::env::cwd", 0, 0], ["std::env::all", 0, 0],
        ["std::net::http_get", 1, 1], ["std::net::http_post", 2, 2],
        ["std::net::tcp_connect", 3, 3],
        ["std::net::tcp_serve", 3, 3],
        ["std::task::spawn", 2, 2], ["std::task::join", 1, 1], ["std::task::wait_all", 0, 0],
        ["std::task::chan", 0, 0], ["std::task::send", 2, 2], ["std::task::recv", 1, 1],
        ["std::assert::eq", 2, 2], ["std::assert::that", 1, 1], ["std::assert::fail", 1, 1],
        ["std::mmio::read8", 1, 1], ["std::mmio::write8", 2, 2],
        ["std::mmio::read16", 1, 1], ["std::mmio::write16", 2, 2],
        ["std::mmio::read32", 1, 1], ["std::mmio::write32", 2, 2],
        ["std::mmio::read64", 1, 1], ["std::mmio::write64", 2, 2],
        ["std::mmio::barrier", 0, 0],
        ["std::atomic::new", 1, 1], ["std::atomic::load", 1, 1],
        ["std::atomic::store", 2, 2], ["std::atomic::fetch_add", 2, 2],
        ["std::atomic::compare_exchange", 3, 3], ["std::atomic::fence", 0, 0],
        ["std::core::type_of", 1, 1], ["std::core::to_str", 1, 1],
        ["std::core::to_int", 1, 1], ["std::core::to_bool", 1, 1],
        ["std::core::push", 2, 2], ["std::core::pop", 1, 1],
        ["std::core::get", 2, 2], ["std::core::set", 3, 3], ["std::core::slice", 3, 3],
        ["std::core::keys", 1, 1], ["std::core::has", 2, 2], ["std::core::del", 2, 2],
        ["std::core::concat", 2, 2], ["std::core::panic", 1, 1],
        ["std::core::clone", 1, 1],
        ["std::core::to_i8", 1, 1], ["std::core::to_i16", 1, 1], ["std::core::to_i32", 1, 1],
        ["std::core::to_u8", 1, 1], ["std::core::to_u16", 1, 1], ["std::core::to_u32", 1, 1],
        ["std::core::to_i64", 1, 1], ["std::core::to_u64", 1, 1],
        ["std::option::some", 1, 1], ["std::option::none", 0, 0],
        ["std::option::is_some", 1, 1], ["std::option::is_none", 1, 1],
        ["std::option::unwrap", 1, 1], ["std::option::unwrap_or", 2, 2],
        ["std::result::ok", 1, 1], ["std::result::err", 1, 1],
        ["std::result::is_ok", 1, 1], ["std::result::is_err", 1, 1],
        ["std::result::unwrap", 1, 1], ["std::result::unwrap_or", 2, 2],
        ["std::result::unwrap_err", 1, 1],
        ["std::core::null_ptr", 0, 0], ["std::core::cstr", 1, 1],
        ["std::core::malloc", 1, 1], ["std::core::free", 1, 1],
        ["std::core::ptr_read_u8", 1, 1], ["std::core::ptr_read_u16", 1, 1],
        ["std::core::ptr_read_u32", 1, 1], ["std::core::ptr_read_u64", 1, 1],
        ["std::core::ptr_write_u8", 2, 2], ["std::core::ptr_write_u16", 2, 2],
        ["std::core::ptr_write_u32", 2, 2], ["std::core::ptr_write_u64", 2, 2]
    ];
    for sp in specs {
        set(m, get(sp, 0), {"min": get(sp, 1), "max": get(sp, 2)});
    }
    let aliases = [
        ["print", "std::io::print"], ["println", "std::io::println"],
        ["input", "std::io::input"], ["args", "std::io::args"], ["exit", "std::io::exit"],
        ["read_file", "std::fs::read_file"], ["write_file", "std::fs::write_file"],
        ["write_bytes", "std::fs::write_bytes"], ["append_file", "std::fs::append_file"],
        ["file_exists", "std::fs::exists"], ["list_dir", "std::fs::list_dir"],
        ["is_dir", "std::fs::is_dir"],
        ["mkdir", "std::fs::mkdir"], ["remove_file", "std::fs::remove"],
        ["len", "std::str::len"], ["split", "std::str::split"], ["join", "std::str::join"],
        ["trim", "std::str::trim"], ["contains", "std::str::contains"],
        ["find", "std::str::find"], ["replace", "std::str::replace"],
        ["upper", "std::str::upper"], ["lower", "std::str::lower"],
        ["slice", "std::core::slice"], ["chars", "std::str::chars"],
        ["starts_with", "std::str::starts_with"], ["ends_with", "std::str::ends_with"],
        ["ord", "std::str::ord"], ["chr", "std::str::chr"],
        ["bytes_of", "std::bytes::from_str"], ["text_of", "std::bytes::to_str"],
        ["abs", "std::math::abs"], ["min", "std::math::min"], ["max", "std::math::max"],
        ["pow", "std::math::pow"], ["sqrt", "std::math::sqrt"], ["gcd", "std::math::gcd"],
        ["clamp", "std::math::clamp"],
        ["rand_int", "std::rand::int"], ["rand_bytes", "std::rand::bytes"],
        ["shuffle", "std::rand::shuffle"], ["pick", "std::rand::pick"],
        ["fnv1a", "std::hash::fnv1a"], ["sha256", "std::hash::sha256"],
        ["base64_encode", "std::encoding::base64_encode"],
        ["base64_decode", "std::encoding::base64_decode"],
        ["hex_encode", "std::encoding::hex_encode"], ["hex_decode", "std::encoding::hex_decode"],
        ["json_parse", "std::json::parse"], ["json_stringify", "std::json::stringify"],
        ["now_ms", "std::time::now_ms"], ["now_sec", "std::time::now_sec"],
        ["sleep_ms", "std::time::sleep_ms"], ["format_utc", "std::time::format_utc"],
        ["env_get", "std::env::get"], ["env_set", "std::env::set"], ["cwd", "std::env::cwd"],
        ["http_get", "std::net::http_get"], ["http_post", "std::net::http_post"],
        ["task_spawn", "std::task::spawn"], ["task_join", "std::task::join"],
        ["wait_all", "std::task::wait_all"], ["task_chan", "std::task::chan"],
        ["task_send", "std::task::send"], ["task_recv", "std::task::recv"],
        ["assert", "std::assert::that"], ["panic", "std::core::panic"],
        ["type_of", "std::core::type_of"], ["str", "std::core::to_str"],
        ["int", "std::core::to_int"], ["bool", "std::core::to_bool"],
        ["push", "std::core::push"], ["pop", "std::core::pop"],
        ["get", "std::core::get"], ["set", "std::core::set"],
        ["keys", "std::core::keys"], ["has", "std::core::has"], ["del", "std::core::del"],
        ["concat", "std::core::concat"], ["clone", "std::core::clone"],
        ["mmio_read32", "std::mmio::read32"], ["mmio_write32", "std::mmio::write32"],
        ["mmio_read64", "std::mmio::read64"], ["mmio_write64", "std::mmio::write64"],
        ["mmio_barrier", "std::mmio::barrier"],
        ["mmio_read8", "std::mmio::read8"], ["mmio_write8", "std::mmio::write8"],
        ["mmio_read16", "std::mmio::read16"], ["mmio_write16", "std::mmio::write16"],
        ["i8", "std::core::to_i8"], ["i16", "std::core::to_i16"], ["i32", "std::core::to_i32"],
        ["u8", "std::core::to_u8"], ["u16", "std::core::to_u16"], ["u32", "std::core::to_u32"],
        ["i64", "std::core::to_i64"], ["u64", "std::core::to_u64"],
        ["null_ptr", "std::core::null_ptr"], ["cstr", "std::core::cstr"],
        ["malloc", "std::core::malloc"], ["free", "std::core::free"],
        ["ptr_read_u8", "std::core::ptr_read_u8"], ["ptr_read_u16", "std::core::ptr_read_u16"],
        ["ptr_read_u32", "std::core::ptr_read_u32"], ["ptr_read_u64", "std::core::ptr_read_u64"],
        ["ptr_write_u8", "std::core::ptr_write_u8"], ["ptr_write_u16", "std::core::ptr_write_u16"],
        ["ptr_write_u32", "std::core::ptr_write_u32"], ["ptr_write_u64", "std::core::ptr_write_u64"]
    ];
    for al in aliases {
        let full = get(al, 1);
        if has(m, full) {
            let spec = get(m, full);
            set(m, get(al, 0), {"min": get(spec, "min"), "max": get(spec, "max")});
        }
    }
    return m;
}

// 与 Stage 0 sema::infer_type 的返回类型分支严格对齐（仅规范名命中，短别名回落 any）

fn is_ptr_builtin(name: str) -> bool {
    return name == "ptr_read_u8" || name == "std::core::ptr_read_u8"
        || name == "ptr_read_u16" || name == "std::core::ptr_read_u16"
        || name == "ptr_read_u32" || name == "std::core::ptr_read_u32"
        || name == "ptr_read_u64" || name == "std::core::ptr_read_u64"
        || name == "ptr_write_u8" || name == "std::core::ptr_write_u8"
        || name == "ptr_write_u16" || name == "std::core::ptr_write_u16"
        || name == "ptr_write_u32" || name == "std::core::ptr_write_u32"
        || name == "ptr_write_u64" || name == "std::core::ptr_write_u64";
}

#[needs(fs, mmio, task, time)]
fn builtin_ret_type(name: str) -> str {
    if name == "std::fs::read_bytes" { return "bytes"; }
    if name == "std::str::join" || name == "std::encoding::hex_encode"
        || name == "std::core::to_str" || name == "std::encoding::base64_encode"
        || name == "std::hash::sha256" || name == "std::hash::fnv1a"
        || name == "std::json::stringify" || name == "std::time::format_utc"
        || name == "std::str::upper" || name == "std::str::lower"
        || name == "std::str::trim" || name == "std::str::replace" {
        return "str";
    }
    if name == "std::core::to_int" || name == "std::str::len" || name == "std::str::find"
        || name == "std::str::ord" || name == "std::time::now_ms"
        || name == "std::time::now_sec" || name == "std::math::sqrt"
        || name == "std::task::chan" || name == "std::mmio::read8"
        || name == "std::mmio::read16" || name == "std::mmio::read32"
        || name == "std::mmio::read64" {
        return "int";
    }
    if name == "std::core::to_bool" || name == "std::str::contains"
        || name == "std::fs::exists" || name == "std::fs::is_dir" {
        return "bool";
    }
    if name == "std::core::to_i8" { return "i8"; }
    if name == "std::core::to_i16" { return "i16"; }
    if name == "std::core::to_i32" { return "i32"; }
    if name == "std::core::to_u8" { return "u8"; }
    if name == "std::core::to_u16" { return "u16"; }
    if name == "std::core::to_u32" { return "u32"; }
    if name == "std::core::to_i64" { return "i64"; }
    if name == "std::core::to_u64" { return "u64"; }
    if name == "std::mmio::barrier" { return "unit"; }
    if name == "std::core::ptr_read_u8" || name == "std::core::ptr_read_u16"
        || name == "std::core::ptr_read_u32" || name == "std::core::ptr_read_u64" {
        return "int";
    }
    if name == "std::core::ptr_write_u8" || name == "std::core::ptr_write_u16"
        || name == "std::core::ptr_write_u32" || name == "std::core::ptr_write_u64" {
        return "unit";
    }
    if name == "std::option::some" || name == "std::option::none" { return "option"; }
    if name == "std::result::ok" || name == "std::result::err" { return "result"; }
    if name == "std::option::is_some" || name == "std::option::is_none"
        || name == "std::result::is_ok" || name == "std::result::is_err" {
        return "bool";
    }
    return "any";
}

fn peek(st: map) -> map {
    return get(get(st, "toks"), get(st, "pos"));
}

fn bump(st: map) -> map {
    let t = peek(st);
    set(st, "pos", get(st, "pos") + 1);
    return t;
}

fn kind(st: map) -> int {
    return get(peek(st), "k");
}

fn text(st: map) -> str {
    return get(peek(st), "t");
}

fn at_kw(st: map, w: str) -> bool {
    return kind(st) == 1 && text(st) == w;
}

fn at_op(st: map, s: str) -> bool {
    return kind(st) >= 10 && kind(st) < 99 && text(st) == s;
}

fn expect_kw(st: map, w: str) -> unit {
    if !at_kw(st, w) {
        fail_at(st, get(st, "pos"), "expected keyword " + w + ", found " + token_desc(st));
    }
    bump(st);
}

fn expect_op(st: map, s: str) -> unit {
    if !at_op(st, s) {
        fail_at(st, get(st, "pos"), "expected `" + s + "`, found " + token_desc(st));
    }
    bump(st);
}

fn expect_ident(st: map) -> str {
    return expect_ident_as(st, "identifier");
}

fn expect_ident_as(st: map, expected: str) -> str {
    if kind(st) != 1 {
        fail_at(st, get(st, "pos"), "expected " + expected + ", found " + token_desc(st));
        return "";
    }
    return get(bump(st), "t");
}

fn parse_type_name(st: map) -> str {
    var prefix = "";
    while at_op(st, "*") {
        bump(st);
        prefix = prefix + "*";
    }
    if at_op(st, "[") {
        bump(st);
        let elem = expect_ident_as(st, "type name");
        expect_op(st, ";");
        if kind(st) != 2 {
            fail_at(st, get(st, "pos"), "expected array length, found " + token_desc(st));
            return "";
        }
        let len = get(bump(st), "t");
        expect_op(st, "]");
        return prefix + "[" + elem + ";" + len + "]";
    }
    return prefix + expect_ident_as(st, "type name");
}

fn parse_path_name(st: map) -> str {
    var s = expect_ident(st);
    while at_op(st, "::") {
        bump(st);
        s = s + "::" + expect_ident_as(st, "identifier after module path");
    }
    return s;
}

fn last_segment(path: str) -> str {
    let parts = split(path, "::");
    return get(parts, len(parts) - 1);
}

// 与 Stage 0 sema::resolve_callee 一致：短模块别名还原为 std::... 全称
fn resolve_callee(st: map, callee: str) -> str {
    if starts_with(callee, "std::") { return callee; }
    if !contains(callee, "::") { return callee; }
    let first = get(split(callee, "::"), 0);
    if has(get(st, "uses"), first) { return "std::" + callee; }
    return callee;
}

// ─────────────────────────── 作用域与局部槽 ───────────────────────────

fn push_scope(st: map) -> unit {
    push(get(st, "scopes"), {});
}

fn pop_scope(st: map) -> unit {
    pop(get(st, "scopes"));
}

fn declare_local(st: map, name: str) -> int {
    let slot = get(st, "slots");
    set(st, "slots", slot + 1);
    let scopes = get(st, "scopes");
    set(get(scopes, len(scopes) - 1), name, slot);
    return slot;
}

fn find_local(st: map, name: str) -> int {
    let scopes = get(st, "scopes");
    var i = len(scopes) - 1;
    while i >= 0 {
        let sc = get(scopes, i);
        if has(sc, name) {
            let sl = get(sc, name);
            if sl >= 0 { return sl; }
        }
        i = i - 1;
    }
    return -1;
}

// ─────────────────────────── 表达式与语句编译 ───────────────────────────

fn is_assign_stmt(st: map) -> int {
    // 若当前是 ident、ident[...] 或 `*expr`，则返回右侧 '=' 的 token 下标；否则 -1
    let toks = get(st, "toks");
    var q = get(st, "pos");
    if get(get(toks, q), "k") == 12 {
        // G-3：`*p = v` —— 扫描到同层的 '='
        q = q + 1;
        var depth = 0;
        while q < len(toks) {
            let k = get(get(toks, q), "k");
            if k == 25 || k == 29 || k == 27 { depth = depth + 1; }
            else if k == 26 || k == 30 || k == 28 { depth = depth - 1; }
            else if depth == 0 && k == 15 { return q; }
            else if depth == 0 && k == 32 { return -1; }
            q = q + 1;
        }
        return -1;
    }
    if get(get(toks, q), "k") != 1 { return -1; }
    q = q + 1;
    while q < len(toks) && get(get(toks, q), "k") == 29 {
        var depth = 1;
        q = q + 1;
        while q < len(toks) && depth > 0 {
            let k = get(get(toks, q), "k");
            if k == 29 { depth = depth + 1; }
            if k == 30 { depth = depth - 1; }
            q = q + 1;
        }
    }
    if q < len(toks) && get(get(toks, q), "k") == 15 { return q; }
    return -1;
}

fn prec(op: str) -> int {
    if op == "||" { return 1; }
    if op == "&&" { return 2; }
    if op == "==" || op == "!=" { return 3; }
    if op == "<" || op == "<=" || op == ">" || op == ">=" { return 4; }
    if op == "+" || op == "-" { return 5; }
    if op == "*" || op == "/" || op == "%" { return 6; }
    return -1;
}

fn bin_opcode(op: str) -> int {
    if op == "+" { return 8; }
    if op == "-" { return 9; }
    if op == "*" { return 10; }
    if op == "/" { return 11; }
    if op == "%" { return 12; }
    if op == "==" { return 14; }
    if op == "!=" { return 15; }
    if op == "<" { return 16; }
    if op == "<=" { return 17; }
    if op == ">" { return 18; }
    if op == ">=" { return 19; }
    panic("unknown binary operator " + op);
    return 0;
}

// 区间 `a..b` 优先级低于 `||`，与 Stage 0 的 parse_expr 一致
#[needs(fs, mmio, task, time)]
fn compile_range(st: map) -> str {
    let ty = compile_expr(st, 1);
    if at_op(st, "..") {
        bump(st);
        compile_expr(st, 1);
        emit(st, 34, 0, 0, 0);
        return "list";
    }
    return ty;
}

#[needs(fs, mmio, task, time)]
fn compile_expr(st: map, min_prec: int) -> str {
    var ty = compile_prefix(st);
    while prec(text(st)) >= min_prec && kind(st) >= 10 && kind(st) < 99 {
        let p = prec(text(st));
        let op = get(bump(st), "t");
        if op == "&&" {
            emit(st, 7, 0, 0, 0);
            let j = pc(st);
            emit(st, 25, 0, 0, 0);
            emit(st, 6, 0, 0, 0);
            compile_expr(st, p + 1);
            patch_u32(get(st, "code"), j, pc(st));
            ty = "bool";
        } else if op == "||" {
            emit(st, 7, 0, 0, 0);
            let j = pc(st);
            emit(st, 26, 0, 0, 0);
            emit(st, 6, 0, 0, 0);
            compile_expr(st, p + 1);
            patch_u32(get(st, "code"), j, pc(st));
            ty = "bool";
        } else {
            compile_expr(st, p + 1);
            emit(st, bin_opcode(op), 0, 0, 0);
            if op == "+" {
                if ty == "str" { ty = "str"; } else { ty = "int"; }
            } else if op == "-" || op == "*" || op == "/" || op == "%" {
                ty = "int";
            } else {
                ty = "bool";
            }
        }
    }
    return ty;
}

fn compile_var_load(st: map, name: str, at: int) -> str {
    let moved = get(st, "moved");
    if has(moved, name) {
        add_diag(st, at, "use of moved value `" + name + "` (use clone() to make an independent copy)");
    }
    let slot = find_local(st, name);
    if slot >= 0 {
        emit(st, 2, slot, 0, 0);
    } else {
        let ci = intern_str(st, name);
        let g = get(st, "globals");
        if !has(g, name) { set(g, name, ci); }
        emit(st, 4, 0, ci, 0);
    }
    let ty = tlookup(st, name);
    if ty == "" {
        add_diag(st, at, "undefined variable `" + name + "`");
    }
    return ty;
}

// 拥有所有权的类型（赋值即 move）。与 Stage 0 sema::is_owned_type 对齐。
fn is_owned_type(t: str) -> bool {
    if t == "bytes" || t == "list" || t == "map" { return true; }
    return starts_with(t, "[") && ends_with(t, "]");
}

// 表达式区间只有一个标识符时返回该名字，否则返回空串。
fn single_ident(st: map, start: int, end: int) -> str {
    if end - start != 1 { return ""; }
    let tk = get(get(st, "toks"), start);
    if get(tk, "k") != 1 { return ""; }
    return get(tk, "t");
}

#[needs(fs, mmio, task, time)]
fn compile_prefix(st: map) -> str {
    let at = get(st, "pos");
    let k = kind(st);
    let t = text(st);
    var ty = "";
    if k == 2 {
        bump(st);
        emit(st, 1, 0, intern_int(st, int(t)), 0);
        return "int";
    } else if k == 3 {
        bump(st);
        emit(st, 1, 0, intern_str(st, t), 0);
        return "str";
    } else if k == 1 && t == "true" {
        bump(st);
        emit(st, 31, 0, 0, 0);
        return "bool";
    } else if k == 1 && t == "false" {
        bump(st);
        emit(st, 32, 0, 0, 0);
        return "bool";
    } else if k == 11 {
        bump(st);
        let t2 = compile_expr(st, 7);
        emit(st, 13, 0, 0, 0);
        if t2 == "" { return ""; }
        return "int";
    } else if k == 12 {
        // G-3：`*p` → ptr_read_u64(p)
        bump(st);
        compile_expr(st, 7);
        if get(st, "unsafe_depth") == 0 {
            add_diag(st, at, "dereference `*p` must be inside an `unsafe` block");
        }
        let ni = intern_str(st, "std::core::ptr_read_u64");
        emit(st, 27, 0, ni, 1);
        return "int";
    } else if k == 24 {
        bump(st);
        let t2 = compile_expr(st, 7);
        emit(st, 20, 0, 0, 0);
        if t2 == "" { return ""; }
        return "bool";
    } else if k == 25 {
        bump(st);
        ty = compile_range(st);
        expect_op(st, ")");
    } else if k == 29 {
        bump(st);
        var n = 0;
        while !at_op(st, "]") {
            compile_range(st);
            n = n + 1;
            if at_op(st, ",") { bump(st); } else { break; }
        }
        expect_op(st, "]");
        emit(st, 29, 0, 0, n);
        ty = "list";
    } else if k == 27 {
        bump(st);
        var n = 0;
        while !at_op(st, "}") {
            compile_range(st);
            expect_op(st, ":");
            compile_range(st);
            n = n + 1;
            if at_op(st, ",") { bump(st); } else { break; }
        }
        expect_op(st, "}");
        emit(st, 30, 0, 0, n);
        ty = "map";
    } else if k == 1 {
        var name = get(bump(st), "t");
        while at_op(st, "::") {
            bump(st);
            name = name + "::" + expect_ident_as(st, "identifier after module path");
        }
        if at_op(st, "(") {
            bump(st);
            var argc = 0;
            while !at_op(st, ")") {
                compile_range(st);
                argc = argc + 1;
                if at_op(st, ",") { bump(st); } else { break; }
            }
            expect_op(st, ")");
            let resolved = resolve_callee(st, name);
            if has(get(st, "extern_funcs"), resolved) && get(st, "unsafe_depth") == 0 {
                add_diag(st, at, "call to extern function `" + name + "` must be inside an `unsafe` block");
            }
            if is_ptr_builtin(resolved) && get(st, "unsafe_depth") == 0 {
                add_diag(st, at, "call to `" + name + "` must be inside an `unsafe` block");
            }
            let funcs = get(st, "sema_funcs");
            if has(funcs, resolved) {
                let f = get(funcs, resolved);
                let want = get(f, "params");
                if argc != want {
                    add_diag(st, at, "call to `" + name + "` expects " + str(want) + " arguments, got " + str(argc));
                }
                ty = get(f, "ret");
            } else {
                let b = get(st, "builtins");
                if has(b, resolved) {
                    let sp = get(b, resolved);
                    let mn = get(sp, "min");
                    let mx = get(sp, "max");
                    if argc < mn || argc > mx {
                        var expect = "";
                        if mn == mx { expect = "" + str(mn); } else { expect = "" + str(mn) + ".." + str(mx); }
                        add_diag(st, at, "built-in `" + name + "` expects " + expect + " args, got " + str(argc));
                    }
                    ty = builtin_ret_type(resolved);
                } else {
                    add_diag(st, at, "undefined function `" + name + "` (use `ruc ir --symbols` to inspect available functions)");
                    ty = "";
                }
            }
            let ni = intern_str(st, resolved);
            emit(st, 27, 0, ni, argc);
        } else if contains(name, "::") {
            fail_at(st, at, "`" + name + "` is a module path and can only be used for function calls, for example `" + name + "()`");
            return "";
        } else {
            ty = compile_var_load(st, name, at);
        }
    } else {
        fail_at(st, at, "expected an expression, found " + token_desc(st));
        return "";
    }
    while at_op(st, "[") || at_op(st, "?") {
        if at_op(st, "?") {
            bump(st);
            emit(st, 35, 0, 0, 0);
            ty = "any";
        } else {
            bump(st);
            compile_range(st);
            expect_op(st, "]");
            emit(st, 21, 0, 0, 0);
            if ty == "str" { ty = "str"; } else { ty = "any"; }
        }
    }
    return ty;
}

#[needs(fs, mmio, task, time)]
fn compile_lvalue(st: map, no_final_index: bool) -> str {
    let at = get(st, "pos");
    let name = expect_ident_as(st, "variable name");
    var ty = compile_var_load(st, name, at);
    while at_op(st, "[") {
        bump(st);
        compile_range(st);
        expect_op(st, "]");
        if no_final_index && at_op(st, "=") {
            if ty == "str" { return "str"; }
            return "any";
        }
        emit(st, 21, 0, 0, 0);
        if ty == "str" { ty = "str"; } else { ty = "any"; }
    }
    return ty;
}

#[needs(fs, mmio, task, time)]
fn compile_var_decl(st: map, mutable: bool, is_init_global: bool, at: int) -> unit {
    let name = expect_ident_as(st, "variable name");
    var ty = "";
    if at_op(st, ":") {
        bump(st);
        ty = parse_type_name(st);
    }
    var it_ty = "";
    var lit_start = -1;
    if at_op(st, "=") {
        bump(st);
        lit_start = get(st, "pos");
        it_ty = compile_range(st);
        if lit_start >= 0 {
            check_literal_width(st, lit_start, get(st, "pos"), ty, at);
            check_literal_array(st, lit_start, get(st, "pos"), ty, at);
        }
        let src_name = single_ident(st, lit_start, get(st, "pos"));
        if src_name != "" && src_name != name && is_owned_type(tlookup(st, src_name)) {
            set(get(st, "moved"), src_name, true);
        }
    } else {
        if !mutable { fail_at(st, at, "`let " + name + "` requires an initializer"); }
        emit(st, 1, 0, intern_int(st, 0), 0);
        it_ty = "int";
    }
    expect_op(st, ";");
    if is_init_global {
        if ty != "" && it_ty != "" && !type_compatible(ty, it_ty) {
            add_diag(st, at, "global type annotation is `" + ty + "`, but initializer has type `" + it_ty + "`");
        }
    } else {
        if ty != "" && !known_type(ty) {
            add_diag(st, at, "unknown type `" + ty + "`");
        }
        if ty != "" && it_ty != "" && !type_compatible(ty, it_ty) {
            add_diag(st, at, "variable `" + name + "` is annotated as `" + ty + "`, but its initializer has type `" + it_ty + "`");
        }
        var declared = ty;
        if declared == "" {
            if it_ty == "" { declared = "any"; } else { declared = it_ty; }
        }
        tdeclare(st, name, declared);
    }
    let g = get(st, "globals");
    // 局部声明始终创建新槽位，允许遮蔽全局名字。
    let slot = declare_local(st, name);
    emit(st, 3, slot, 0, 0);
    if is_init_global && len(get(st, "scopes")) == 1 {
        // 顶层全局量：名字常量入池，把刚生成的 STORE 改写成 GSTORE
        let ci = intern_str(st, name);
        set(g, name, ci);
        let code = get(st, "code");
        let off = len(code) - 16;
        set(code, off, 5);
        set(code, off + 1, 0);
        set(code, off + 2, 0);
        set(code, off + 3, 0);
        set(code, off + 4, ci % 256);
        set(code, off + 5, (ci / 256) % 256);
        set(code, off + 6, (ci / 65536) % 256);
        set(code, off + 7, (ci / 16777216) % 256);
        del(get(get(st, "scopes"), len(get(st, "scopes")) - 1), name);
        set(get(get(st, "scopes"), len(get(st, "scopes")) - 1), name, -1);
    }
}

// P1-4：与 Stage 0 一致的纯内建白名单（循环体逃逸分析用）。
fn safe_builtin_name(name: str) -> bool {
    return name == "print" || name == "println"
        || name == "str" || name == "int" || name == "bool" || name == "type_of"
        || name == "len" || name == "abs" || name == "min" || name == "max"
        || name == "pow" || name == "sqrt" || name == "gcd" || name == "clamp"
        || name == "upper" || name == "lower" || name == "trim"
        || name == "contains" || name == "find" || name == "starts_with" || name == "ends_with"
        || name == "ord" || name == "chr" || name == "slice" || name == "split"
        || name == "join" || name == "replace" || name == "chars"
        || name == "fnv1a" || name == "sha256"
        || name == "hex_encode" || name == "hex_decode"
        || name == "base64_encode" || name == "base64_decode"
        || name == "json_parse" || name == "json_stringify"
        || name == "bytes_of" || name == "text_of" || name == "concat" || name == "clone"
        || name == "std::io::print" || name == "std::io::println"
        || name == "std::core::to_str" || name == "std::core::to_int" || name == "std::core::to_bool"
        || name == "std::core::type_of" || name == "std::core::clone" || name == "std::core::slice"
        || name == "std::core::concat"
        || name == "std::str::len" || name == "std::str::upper" || name == "std::str::lower"
        || name == "std::str::trim" || name == "std::str::contains" || name == "std::str::find"
        || name == "std::str::starts_with" || name == "std::str::ends_with" || name == "std::str::ord"
        || name == "std::str::chr" || name == "std::str::slice" || name == "std::str::split"
        || name == "std::str::join" || name == "std::str::replace" || name == "std::str::chars"
        || name == "std::math::abs" || name == "std::math::min" || name == "std::math::max"
        || name == "std::math::pow" || name == "std::math::sqrt" || name == "std::math::gcd"
        || name == "std::math::clamp"
        || name == "std::hash::fnv1a" || name == "std::hash::sha256"
        || name == "std::encoding::hex_encode" || name == "std::encoding::hex_decode"
        || name == "std::encoding::base64_encode" || name == "std::encoding::base64_decode"
        || name == "std::json::parse" || name == "std::json::stringify"
        || name == "std::bytes::from_str" || name == "std::bytes::to_str"
        || name == "std::bytes::concat" || name == "std::bytes::slice";
}

fn keyword_name(t: str) -> bool {
    return t == "let" || t == "var" || t == "fn" || t == "if" || t == "else"
        || t == "while" || t == "for" || t == "in" || t == "return"
        || t == "break" || t == "continue" || t == "needs" || t == "use"
        || t == "true" || t == "false";
}

// 判断 `=` 是否来自 let/var 声明（向上扫到语句边界，看到 let/var 即声明）。
fn decl_equals(toks: list, q: int) -> bool {
    var j = q - 1;
    while j >= 0 {
        let k = get(get(toks, j), "k");
        let t = get(get(toks, j), "t");
        if k == 32 || k == 27 || k == 28 { return false; }
        if k == 1 && (t == "let" || t == "var") { return true; }
        j = j - 1;
    }
    return false;
}

// P1-4：保守逃逸分析——循环体自包含时可在每次迭代结束回滚区域内存。
fn in_list(xs: list, v: str) -> bool {
    var i = 0;
    while i < len(xs) {
        if get(xs, i) == v { return true; }
        i = i + 1;
    }
    return false;
}

fn collect_loop_locals(st: map, start: int) -> list {
    let toks = get(st, "toks");
    let out = [];
    var q = start;
    var depth = 1;
    while q < len(toks) {
        let k = get(get(toks, q), "k");
        let t = get(get(toks, q), "t");
        if k == 27 {
            depth = depth + 1;
        } else if k == 28 {
            depth = depth - 1;
            if depth == 0 { return out; }
        } else if k == 1 && (t == "let" || t == "var") {
            if q + 1 < len(toks) && get(get(toks, q + 1), "k") == 1 {
                push(out, get(get(toks, q + 1), "t"));
            }
        }
        q = q + 1;
    }
    return out;
}

fn body_isolated(st: map, start: int) -> bool {
    let toks = get(st, "toks");
    let locals = collect_loop_locals(st, start);
    var q = start;
    var depth = 1;
    while q < len(toks) {
        let k = get(get(toks, q), "k");
        let t = get(get(toks, q), "t");
        if k == 27 {
            depth = depth + 1;
        } else if k == 28 {
            depth = depth - 1;
            if depth == 0 { return true; }
        } else if k == 1 {
            if t == "return" || t == "break" || t == "continue" { return false; }
            if q + 1 < len(toks) && get(get(toks, q + 1), "k") == 25 && !keyword_name(t) {
                if !safe_builtin_name(t) {
                    let is_mut = t == "push" || t == "set" || t == "pop" || t == "del";
                    var ok = false;
                    if is_mut && q + 2 < len(toks) && get(get(toks, q + 2), "k") == 1 {
                        ok = in_list(locals, get(get(toks, q + 2), "t"));
                    }
                    if !ok && t == "push" && q + 5 < len(toks)
                        && get(get(toks, q + 1), "k") == 25
                        && get(get(toks, q + 2), "k") == 1
                        && get(get(toks, q + 3), "k") == 31
                        && get(get(toks, q + 5), "k") == 26 {
                        let vk = get(get(toks, q + 4), "k");
                        if vk == 1 || vk == 2 { ok = true; }
                    }
                    if !ok { return false; }
                }
            }
        } else if k == 15 {
            if !decl_equals(toks, q) { return false; }
        }
        q = q + 1;
    }
    return false;
}

#[needs(fs, mmio, task, time)]
fn compile_stmt(st: map) -> unit {
    let at = get(st, "pos");
    let k = kind(st);
    let t = text(st);
    if k == 1 && t == "let" {
        bump(st);
        compile_var_decl(st, false, false, at);
    } else if k == 1 && t == "var" {
        bump(st);
        compile_var_decl(st, true, false, at);
    } else if k == 1 && t == "needs" {
        fail_at(st, get(st, "pos"), "`needs` is an attribute now: write #[needs(io, fs)] above the function");
    } else if k == 1 && t == "unsafe" {
        bump(st);
        expect_op(st, "{");
        push_scope(st);
        push_tscope(st);
        set(st, "unsafe_depth", get(st, "unsafe_depth") + 1);
        while !at_op(st, "}") && kind(st) != 99 {
            compile_stmt(st);
        }
        set(st, "unsafe_depth", get(st, "unsafe_depth") - 1);
        pop_tscope(st);
        pop_scope(st);
        expect_op(st, "}");
    } else if k == 1 && t == "if" {
        bump(st);
        let cond_at = get(st, "pos");
        let ct = compile_range(st);
        if ct != "" && !type_compatible("bool", ct) {
            add_diag(st, cond_at, "expected type `bool` here, but expression has type `" + ct + "`");
        }
        let jf = pc(st);
        emit(st, 25, 0, 0, 0);
        expect_op(st, "{");
        push_scope(st);
        push_tscope(st);
        while !at_op(st, "}") {
            compile_stmt(st);
        }
        pop_tscope(st);
        pop_scope(st);
        expect_op(st, "}");
        if kind(st) == 1 && text(st) == "else" {
            bump(st);
            let jend = pc(st);
            emit(st, 24, 0, 0, 0);
            patch_u32(get(st, "code"), jf, pc(st));
            if kind(st) == 1 && text(st) == "if" {
                push_scope(st);
                push_tscope(st);
                compile_stmt(st);
                pop_tscope(st);
                pop_scope(st);
            } else {
                expect_op(st, "{");
                push_scope(st);
                push_tscope(st);
                while !at_op(st, "}") {
                    compile_stmt(st);
                }
                pop_tscope(st);
                pop_scope(st);
                expect_op(st, "}");
            }
            patch_u32(get(st, "code"), jend, pc(st));
        } else {
            patch_u32(get(st, "code"), jf, pc(st));
        }
    } else if k == 1 && t == "while" {
        bump(st);
        let head = pc(st);
        let cond_at = get(st, "pos");
        let ct = compile_range(st);
        if ct != "" && !type_compatible("bool", ct) {
            add_diag(st, cond_at, "expected type `bool` here, but expression has type `" + ct + "`");
        }
        let jf = pc(st);
        emit(st, 25, 0, 0, 0);
        push(get(st, "loops"), {"brk": [], "cont": []});
        expect_op(st, "{");
        push_scope(st);
        push_tscope(st);
        let iso = body_isolated(st, get(st, "pos"));
        if iso { emit(st, 37, 0, 0, 0); }
        while !at_op(st, "}") {
            compile_stmt(st);
        }
        if iso { emit(st, 38, 0, 0, 0); }
        pop_tscope(st);
        pop_scope(st);
        expect_op(st, "}");
        emit(st, 24, 0, head, 0);
        let end = pc(st);
        patch_u32(get(st, "code"), jf, end);
        let lp = pop(get(st, "loops"));
        let brks = get(lp, "brk");
        var i = 0;
        while i < len(brks) {
            patch_u32(get(st, "code"), get(brks, i), end);
            i = i + 1;
        }
        let conts = get(lp, "cont");
        i = 0;
        while i < len(conts) {
            patch_u32(get(st, "code"), get(conts, i), head);
            i = i + 1;
        }
    } else if k == 1 && t == "for" {
        // 与 Stage 0 相同的脱糖：iter / idx 隐藏槽 + 下标 while 循环
        bump(st);
        let vname = expect_ident(st);
        expect_kw(st, "in");
        let it_ty = compile_range(st);
        if it_ty != "" && it_ty != "list" && it_ty != "str" && it_ty != "bytes" && it_ty != "map" && it_ty != "any" && !is_array_type(it_ty) {
            add_diag(st, at, "`for` can only iterate over list/str/bytes/map, got `" + it_ty + "`");
        }
        let iter_slot = declare_local(st, "$iter");
        emit(st, 3, iter_slot, 0, 0);
        let zero = intern_int(st, 0);
        let one = intern_int(st, 1);
        emit(st, 1, 0, zero, 0);
        let idx_slot = declare_local(st, "$idx");
        emit(st, 3, idx_slot, 0, 0);
        let head = pc(st);
        emit(st, 2, idx_slot, 0, 0);
        emit(st, 2, iter_slot, 0, 0);
        emit(st, 23, 0, 0, 0);
        emit(st, 16, 0, 0, 0);
        let jf = pc(st);
        emit(st, 25, 0, 0, 0);
        let var_slot = declare_local(st, vname);
        emit(st, 2, iter_slot, 0, 0);
        emit(st, 2, idx_slot, 0, 0);
        emit(st, 21, 0, 0, 0);
        emit(st, 3, var_slot, 0, 0);
        push(get(st, "loops"), {"brk": [], "cont": []});
        expect_op(st, "{");
        push_scope(st);
        push_tscope(st);
        tdeclare(st, vname, "int");
        let iso = body_isolated(st, get(st, "pos"));
        if iso { emit(st, 37, 0, 0, 0); }
        while !at_op(st, "}") {
            compile_stmt(st);
        }
        if iso { emit(st, 38, 0, 0, 0); }
        pop_tscope(st);
        pop_scope(st);
        expect_op(st, "}");
        let inc = pc(st);
        emit(st, 2, idx_slot, 0, 0);
        emit(st, 1, 0, one, 0);
        emit(st, 8, 0, 0, 0);
        emit(st, 3, idx_slot, 0, 0);
        emit(st, 24, 0, head, 0);
        let end = pc(st);
        patch_u32(get(st, "code"), jf, end);
        let lp = pop(get(st, "loops"));
        let brks = get(lp, "brk");
        var i = 0;
        while i < len(brks) {
            patch_u32(get(st, "code"), get(brks, i), end);
            i = i + 1;
        }
        let conts = get(lp, "cont");
        i = 0;
        while i < len(conts) {
            patch_u32(get(st, "code"), get(conts, i), inc);
            i = i + 1;
        }
    } else if k == 1 && t == "return" {
        bump(st);
        if at_op(st, ";") {
            bump(st);
            emit(st, 33, 0, 0, 0);
        } else {
            let lit_start = get(st, "pos");
            let vt = compile_range(st);
            let lit_end = get(st, "pos");
            expect_op(st, ";");
            let cur = get(st, "cur_ret");
            if cur != "" && vt != "" && !type_compatible(cur, vt) {
                add_diag(st, at, "function declares return type `" + cur + "`, but `return` expression has type `" + vt + "`");
            }
            if cur != "" {
                check_literal_width(st, lit_start, lit_end, cur, at);
                check_literal_array(st, lit_start, lit_end, cur, at);
            }
        }
        set(st, "has_return", true);
        emit(st, 28, 0, 0, 0);
    } else if k == 1 && t == "break" {
        bump(st);
        expect_op(st, ";");
        let p = pc(st);
        emit(st, 24, 0, 0, 0);
        let loops = get(st, "loops");
        if len(loops) > 0 {
            push(get(get(loops, len(loops) - 1), "brk"), p);
        }
    } else if k == 1 && t == "continue" {
        bump(st);
        expect_op(st, ";");
        let p = pc(st);
        emit(st, 24, 0, 0, 0);
        let loops = get(st, "loops");
        if len(loops) > 0 {
            push(get(get(loops, len(loops) - 1), "cont"), p);
        }
    } else if is_assign_stmt(st) >= 0 {
        // 区分变量赋值与下标赋值
        let toks = get(st, "toks");
        let q = get(st, "pos");
        let is_plain = get(get(toks, q + 1), "k") == 15;
        if get(get(toks, q), "k") == 12 {
            // G-3：`*p = v` → ptr_write_u64(p, v)
            bump(st);
            compile_expr(st, 7);
            if get(st, "unsafe_depth") == 0 {
                add_diag(st, at, "dereference `*p` must be inside an `unsafe` block");
            }
            expect_op(st, "=");
            compile_range(st);
            expect_op(st, ";");
            let ni = intern_str(st, "std::core::ptr_write_u64");
            emit(st, 27, 0, ni, 2);
            emit(st, 6, 0, 0, 0);
        } else if is_plain {
            let name = expect_ident_as(st, "variable name");
            expect_op(st, "=");
            let tt = tlookup(st, name);
            if tt == "" {
                add_diag(st, at, "undefined variable `" + name + "`");
            }
            let lit_start = get(st, "pos");
            let vt = compile_range(st);
            let lit_end = get(st, "pos");
            expect_op(st, ";");
            if tt != "" && vt != "" && !type_compatible(tt, vt) {
                add_diag(st, at, "cannot assign `" + vt + "` to a target of type `" + tt + "`");
            }
            if tt != "" {
                check_literal_width(st, lit_start, lit_end, tt, at);
                check_literal_array(st, lit_start, lit_end, tt, at);
            }
            let src_name = single_ident(st, lit_start, lit_end);
            if src_name != "" && src_name != name && is_owned_type(tlookup(st, src_name)) {
                set(get(st, "moved"), src_name, true);
            }
            del(get(st, "moved"), name);
            emit(st, 7, 0, 0, 0);
            let g = get(st, "globals");
            let slot = find_local(st, name);
            if slot >= 0 {
                emit(st, 3, slot, 0, 0);
            } else if has(g, name) {
                emit(st, 5, 0, get(g, name), 0);
            } else {
                let ci = intern_str(st, name);
                set(g, name, ci);
                emit(st, 5, 0, ci, 0);
            }
            emit(st, 6, 0, 0, 0);
        } else {
            let tt = compile_lvalue(st, true);
            expect_op(st, "=");
            let lit_start = get(st, "pos");
            let vt = compile_range(st);
            let lit_end = get(st, "pos");
            expect_op(st, ";");
            if tt != "" && vt != "" && !type_compatible(tt, vt) {
                add_diag(st, at, "cannot assign `" + vt + "` to a target of type `" + tt + "`");
            }
            if tt != "" {
                check_literal_width(st, lit_start, lit_end, tt, at);
                check_literal_array(st, lit_start, lit_end, tt, at);
            }
            emit(st, 22, 0, 0, 0);
            emit(st, 6, 0, 0, 0);
        }
    } else {
        let start_pos = get(st, "pos");
        compile_range(st);
        expect_op(st, ";");
        mark_call_moves(st, start_pos);
        emit(st, 6, 0, 0, 0);
    }
}

// free(x) 与 task::send(ch, x) 会消费 x 的所有权：标记 moved，之后再使用报错。
fn mark_call_moves(st: map, start: int) {
    let toks = get(st, "toks");
    var j = start;
    var name = "";
    while j < len(toks) && get(get(toks, j), "k") == 1 {
        name = get(get(toks, j), "t");
        if j + 1 < len(toks) && get(get(toks, j + 1), "k") == 34 {
            j = j + 2;
        } else {
            j = j + 1;
            break;
        }
    }
    if j >= len(toks) || get(get(toks, j), "k") != 25 { return; }
    if name == "free" {
        if j + 2 < len(toks) && get(get(toks, j + 1), "k") == 1 && get(get(toks, j + 2), "k") == 26 {
            set(get(st, "moved"), get(get(toks, j + 1), "t"), true);
        }
        return;
    }
    if name == "send" {
        var depth = 0;
        var k = j + 1;
        while k < len(toks) {
            let kk = get(get(toks, k), "k");
            if kk == 25 { depth = depth + 1; }
            else if kk == 26 { depth = depth - 1; }
            else if kk == 31 && depth == 0 { break; }
            k = k + 1;
        }
        if k + 2 < len(toks) && get(get(toks, k + 1), "k") == 1 && get(get(toks, k + 2), "k") == 26 {
            set(get(st, "moved"), get(get(toks, k + 1), "t"), true);
        }
    }
}

// ─────────────────────────── 函数与顶层 ───────────────────────────

fn parse_fn_name(st: map) -> str {
    var name = expect_ident_as(st, "function name");
    while at_op(st, "::") {
        bump(st);
        name = name + "::" + expect_ident_as(st, "identifier");
    }
    return name;
}

#[needs(fs, mmio, task, time)]
fn compile_fn(st: map, effects: list) -> unit {
    let at = get(st, "pos");
    if at_kw(st, "pub") { bump(st); }
    expect_kw(st, "fn");
    let name = parse_fn_name(st);
    // 与 Stage 0 一致：先 intern 函数名，再 intern 副作用名，再编译函数体
    let name_idx = intern_str(st, name);
    set(st, "code", bytes_of(""));
    set(st, "slots", 0);
    set(st, "scopes", [{}]);
    set(st, "tscopes", [copy_map(get(st, "sema_globals"))]);
    set(st, "loops", []);
    set(st, "has_return", false);
    set(st, "cur_ret", "");
    set(st, "moved", {});
    expect_op(st, "(");
    var params = 0;
    while !at_op(st, ")") {
        let pname = expect_ident_as(st, "parameter name");
        expect_op(st, ":");
        let pty = parse_type_name(st);
        declare_local(st, pname);
        tdeclare(st, pname, pty);
        params = params + 1;
        if at_op(st, ",") { bump(st); } else { break; }
    }
    expect_op(st, ")");
    var ret_ty = "";
    if at_op(st, "->") {
        bump(st);
        ret_ty = parse_type_name(st);
    }
    set(st, "cur_ret", ret_ty);
    expect_op(st, "{");
    var ei = 0;
    while ei < len(effects) {
        intern_str(st, get(effects, ei));
        ei = ei + 1;
    }
    while !at_op(st, "}") && kind(st) != 99 {
        if at_kw(st, "needs") {
            fail_at(st, get(st, "pos"), "`needs` is an attribute now: write #[needs(io, fs)] above the function");
        }
        compile_stmt(st);
    }
    expect_op(st, "}");
    if ret_ty != "" && ret_ty != "unit" && !get(st, "has_return") {
        add_diag(st, at, "function `" + name + "` declares return type `" + ret_ty + "` but its body has no `return` statement");
    }
    emit(st, 33, 0, 0, 0);
    emit(st, 28, 0, 0, 0);
    push(get(st, "funcs"), {
        "name": name,
        "idx": name_idx,
        "params": params,
        "locals": get(st, "slots"),
        "code": get(st, "code"),
        "effects": effects
    });
}

// 顶层预扫描：把源码切分为 use / global / fn 三类顶层项（保持源码顺序）
fn parse_needs_attr(t: str) -> list {
    let out = [];
    let lp = find(t, "(");
    let rp = find(t, ")");
    if lp < 0 || rp < 0 || rp < lp { return out; }
    let inner = slice(t, lp + 1, rp);
    let parts = split(inner, ",");
    var i = 0;
    while i < len(parts) {
        let p = trim(str(get(parts, i)));
        i = i + 1;
        if p == "" { continue; }
        if starts_with(p, "ffi ") {
            let lib = replace(trim(slice(p, 4, len(p))), "\"", "");
            push(out, "ffi:" + lib);
        } else if contains(p, "::") {
            push(out, p);
        } else {
            push(out, "std::" + p);
        }
    }
    return out;
}

fn scan_top_items(st: map) -> list {
    let toks = get(st, "toks");
    let out = [];
    var q = 0;
    var pending_test = false;
    var pending_attr = "";
    var pending_effects = [];
    while q < len(toks) {
        let tk = get(toks, q);
        let k = get(tk, "k");
        let t = get(tk, "t");
        if k == 99 {
            break;
        } else if k == 32 {
            q = q + 1;
        } else if k == 4 {
            if starts_with(t, "needs(") || starts_with(t, "需要(") {
                let ne = parse_needs_attr(t);
                var ni = 0;
                while ni < len(ne) { push(pending_effects, get(ne, ni)); ni = ni + 1; }
                q = q + 1;
            } else {
                if t != "test" && t != "repr(C)" && t != "interrupt" && t != "task" && t != "export" { fail_at(st, q, "attribute `#[" + t + "]` is not supported; only `#[test]`, `#[needs(...)]`, `#[repr(C)]`, `#[interrupt]`, `#[task]` and `#[export]` are supported"); }
                pending_attr = t;
                pending_test = true;
                if t == "repr(C)" || t == "interrupt" || t == "task" || t == "export" { pending_test = false; }
                q = q + 1;
            }
        } else if k == 1 && t == "extern" {
            let start = q;
            q = q + 2; // skip `extern` and the ABI string
            var b = 0;
            while q < len(toks) {
                let kk = get(get(toks, q), "k");
                if kk == 27 { b = b + 1; }
                else if kk == 28 { b = b - 1; }
                q = q + 1;
                if b == 0 && kk == 28 { break; }
            }
            push(out, {"kind": "extern", "pos": start});
            pending_test = false;
        } else if k == 1 && t == "use" {
            let start = q;
            q = q + 1;
            while q < len(toks) && get(get(toks, q), "k") != 32 {
                q = q + 1;
            }
            if q < len(toks) { q = q + 1; }
            push(out, {"kind": "use", "pos": start});
            pending_test = false;
        } else if k == 1 && (t == "let" || t == "var") {
            let start = q;
            q = q + 1;
            var b = 0;
            while q < len(toks) {
                let kk = get(get(toks, q), "k");
                if kk == 27 { b = b + 1; }
                else if kk == 28 { b = b - 1; }
                else if kk == 32 && b == 0 {
                    q = q + 1;
                    break;
                }
                q = q + 1;
            }
            push(out, {"kind": "global", "pos": start});
            pending_test = false;
        } else if k == 1 && t == "pub" {
            q = q + 1;
        } else if k == 1 && t == "fn" {
            let start = q;
            var fname = "";
            if q + 1 < len(toks) { fname = get(get(toks, q + 1), "t"); }
            q = q + 1;
            var seen = false;
            var b = 0;
            while q < len(toks) {
                let kk = get(get(toks, q), "k");
                if kk == 27 {
                    b = b + 1;
                    seen = true;
                    q = q + 1;
                } else if kk == 28 {
                    b = b - 1;
                    q = q + 1;
                    if seen && b == 0 { break; }
                } else {
                    q = q + 1;
                }
            }
            push(out, {"kind": "fn", "pos": start, "is_test": pending_test, "attr": pending_attr, "name": fname, "effects": join(pending_effects, "|")});
            pending_test = false;
            pending_attr = "";
            pending_effects = [];
        } else {
            set(st, "pos", q);
            fail_at(st, q, "only `use`, `fn`, `let`, and `var` are allowed at top level; found " + token_desc(st));
        }
    }
    return out;
}

// 第一遍语义收集：use 之外，收集全局量类型与函数签名（含参数/返回类型、副作用）
fn collect_symbols(st: map, items: list) -> unit {
    let funcs = get(st, "sema_funcs");
    let globs = get(st, "sema_globals");
    var i = 0;
    while i < len(items) {
        let it = get(items, i);
        let kind = get(it, "kind");
        if kind == "global" {
            set(st, "pos", get(it, "pos"));
            let at = get(st, "pos");
            bump(st); // let / var
            let name = expect_ident_as(st, "variable name");
            var ty = "any";
            if at_op(st, ":") {
                bump(st);
                ty = parse_type_name(st);
                if !known_type(ty) {
                    add_diag(st, at, "unknown type `" + ty + "`");
                }
            }
            if has(globs, name) {
                add_diag(st, at, "global variable `" + name + "` is already defined");
            }
            set(globs, name, ty);
        } else if kind == "fn" {
            set(st, "pos", get(it, "pos"));
            let at = get(st, "pos");
            let is_test = get(it, "is_test");
            if at_kw(st, "pub") { bump(st); }
            expect_kw(st, "fn");
            let name = parse_fn_name(st);
            expect_op(st, "(");
            var params = 0;
            let pdesc = [];
            while !at_op(st, ")") {
                let pname = expect_ident_as(st, "parameter name");
                expect_op(st, ":");
                let pty = parse_type_name(st);
                if !known_type(pty) {
                    add_diag(st, at, "function `" + name + "` has parameter `" + pname + "` with unknown type `" + pty + "`");
                }
                push(pdesc, pname + ": " + pty);
                params = params + 1;
                if at_op(st, ",") { bump(st); } else { break; }
            }
            expect_op(st, ")");
            var ret = "";
            if at_op(st, "->") {
                bump(st);
                ret = parse_type_name(st);
                if !known_type(ret) {
                    add_diag(st, at, "function `" + name + "` has unknown return type `" + ret + "`");
                }
            }
            if has(funcs, name) {
                add_diag(st, at, "function `" + name + "` is already defined");
            }
            expect_op(st, "{");
            let effs_s = str(get(it, "effects"));
            var effs = [];
            if effs_s != "" { effs = split(effs_s, "|"); }
            var ei = 0;
            while ei < len(effs) {
                let eff = get(effs, ei);
                if !known_effect(eff) {
                    add_diag(st, at, "function `" + name + "` declares unknown capability `" + eff + "`");
                }
                ei = ei + 1;
            }
            set(funcs, name, {"params": params, "ret": ret, "params_desc": pdesc, "effects": effs, "is_test": is_test});
        } else if kind == "extern" {
            set(st, "pos", get(it, "pos"));
            let at = get(st, "pos");
            bump(st); // extern
            let abi = get(bump(st), "t");
            if abi != "C" {
                add_diag(st, at, "unsupported ABI `" + abi + "`; only \"C\" is supported");
            }
            expect_op(st, "{");
            while !at_op(st, "}") && kind(st) != 99 {
                expect_kw(st, "fn");
                let name = expect_ident_as(st, "function name");
                expect_op(st, "(");
                var params = 0;
                while !at_op(st, ")") {
                    let pname = expect_ident_as(st, "parameter name");
                    expect_op(st, ":");
                    let pty = parse_type_name(st);
                    if !known_type(pty) {
                        add_diag(st, at, "extern function `" + name + "` has parameter `" + pname + "` with unknown type `" + pty + "`");
                    }
                    params = params + 1;
                    if at_op(st, ",") { bump(st); } else { break; }
                }
                expect_op(st, ")");
                var eref = "";
                if at_op(st, "->") {
                    bump(st);
                    eref = parse_type_name(st);
                    if !known_type(eref) {
                        add_diag(st, at, "extern function `" + name + "` has unknown return type `" + eref + "`");
                    }
                }
                expect_op(st, ";");
                set(funcs, name, {"params": params, "ret": eref, "params_desc": [], "effects": [], "is_test": false});
                set(get(st, "extern_funcs"), name, true);
            }
            expect_op(st, "}");
        }
        i = i + 1;
    }
}

#[needs(fs, mmio, task, time)]
fn compile_program(st: map) -> unit {
    let items = scan_top_items(st);
    // 第一遍：收集所有 use 的模块全称与短别名，并检查模块名
    var alias_names = [];
    var alias_paths = [];
    var i = 0;
    while i < len(items) {
        let it = get(items, i);
        if get(it, "kind") == "use" {
            set(st, "pos", get(it, "pos"));
            expect_kw(st, "use");
            let path = parse_path_name(st);
            var alias = "";
            if at_kw(st, "as") {
                bump(st);
                alias = expect_ident_as(st, "alias name");
            }
            expect_op(st, ";");
            let at = get(st, "pos");
            if !known_effect(path) && !starts_with(path, "std::") {
                add_diag(st, at, "unknown standard library module `" + path + "`");
            }
            let uses = get(st, "uses");
            set(uses, path, true);
            if alias != "" {
                push(alias_names, alias);
                push(alias_paths, path);
            } else {
                set(uses, last_segment(path), true);
            }
        }
        i = i + 1;
    }
    // `use X as alias;`：把 `alias::f` 的 alias token 改写成全路径（编译期解析，运行期不用查表）
    if len(alias_names) > 0 {
        let toks = get(st, "toks");
        var ti = 0;
        while ti < len(toks) {
            let tk2 = get(toks, ti);
            if get(tk2, "k") == 1 && ti + 1 < len(toks) && get(get(toks, ti + 1), "t") == "::" {
                var ai = 0;
                while ai < len(alias_names) {
                    if get(tk2, "t") == get(alias_names, ai) {
                        set(tk2, "t", get(alias_paths, ai));
                    }
                    ai = ai + 1;
                }
            }
            ti = ti + 1;
        }
    }
    // 第二遍：收集全局量与函数签名
    collect_symbols(st, items);
    // 检查是否存在全局量
    var has_global = false;
    i = 0;
    while i < len(items) {
        if get(get(items, i), "kind") == "global" { has_global = true; }
        i = i + 1;
    }
    // 全局初始化放进隐藏函数 `$init`，在所有函数之前编译
    if has_global {
        set(st, "code", bytes_of(""));
        set(st, "slots", 0);
        set(st, "scopes", [{}]);
        set(st, "tscopes", [copy_map(get(st, "sema_globals"))]);
        set(st, "loops", []);
        set(st, "has_return", false);
        set(st, "cur_ret", "");
        let idx = intern_str(st, "$init");
        i = 0;
        while i < len(items) {
            let it = get(items, i);
            if get(it, "kind") == "global" {
                set(st, "pos", get(it, "pos"));
                let at = get(st, "pos");
                let kw = get(bump(st), "t");
                compile_var_decl(st, kw == "var", true, at);
            }
            i = i + 1;
        }
        emit(st, 33, 0, 0, 0);
        emit(st, 28, 0, 0, 0);
        push(get(st, "funcs"), {
            "name": "$init",
            "idx": idx,
            "params": 0,
            "locals": get(st, "slots"),
            "code": get(st, "code"),
            "effects": []
        });
    }
    // 函数按源码顺序编译
    i = 0;
    while i < len(items) {
        let it = get(items, i);
        if get(it, "kind") == "fn" {
            set(st, "pos", get(it, "pos"));
            let ce_s = str(get(it, "effects"));
            var ce = [];
            if ce_s != "" { ce = split(ce_s, "|"); }
            compile_fn(st, ce);
        }
        i = i + 1;
    }
    // 有任何语义诊断则统一输出并退出（不写出字节码）
    flush_diags(st);
}

// ─────────────────────── 自托管 IR / 符号导出 ───────────────────────

fn hex_digit(d: int) -> str {
    if d < 10 { return chr(48 + d); }
    return chr(87 + d);
}

fn hex4(n: int) -> str {
    return hex_digit((n / 4096) % 16) + hex_digit((n / 256) % 16)
        + hex_digit((n / 16) % 16) + hex_digit(n % 16);
}

// 与 Stage 0 ir_dump::json_escape 对齐
fn json_escape(s: str) -> str {
    let cs = chars(s);
    var out = "\"";
    var i = 0;
    while i < len(cs) {
        let c = get(cs, i);
        if c == "\"" { out = out + "\\\""; }
        else if c == "\\" { out = out + "\\\\"; }
        else if c == "\n" { out = out + "\\n"; }
        else if c == "\r" { out = out + "\\r"; }
        else if c == "\t" { out = out + "\\t"; }
        else if ord(c) < 32 { out = out + "\\u" + hex4(ord(c)); }
        else { out = out + c; }
        i = i + 1;
    }
    return out + "\"";
}

fn token_kind_name(k: int, t: str) -> str {
    if k == 1 {
        if t == "fn" || t == "let" || t == "var" || t == "if" || t == "else"
            || t == "while" || t == "for" || t == "in" || t == "return"
            || t == "break" || t == "continue" || t == "use" || t == "needs"
            || t == "true" || t == "false" {
            return t;
        }
        return "identifier";
    }
    if k == 2 { return "integer"; }
    if k == 3 { return "string"; }
    if k == 4 { return "attribute"; }
    if k == 10 { return "+"; }
    if k == 11 { return "-"; }
    if k == 12 { return "*"; }
    if k == 13 { return "/"; }
    if k == 14 { return "%"; }
    if k == 15 { return "="; }
    if k == 16 { return "=="; }
    if k == 17 { return "!="; }
    if k == 18 { return "<"; }
    if k == 19 { return "<="; }
    if k == 20 { return ">"; }
    if k == 21 { return ">="; }
    if k == 22 { return "&&"; }
    if k == 23 { return "||"; }
    if k == 24 { return "!"; }
    if k == 25 { return "("; }
    if k == 26 { return ")"; }
    if k == 27 { return "{"; }
    if k == 28 { return "}"; }
    if k == 29 { return "["; }
    if k == 30 { return "]"; }
    if k == 31 { return ","; }
    if k == 32 { return ";"; }
    if k == 33 { return ":"; }
    if k == 34 { return "::"; }
    if k == 35 { return "."; }
    if k == 36 { return ".."; }
    if k == 37 { return "->"; }
    if k == 38 { return "?"; }
    if k == 99 { return "end of file"; }
    return "unknown";
}

fn token_desc(st: map) -> str {
    let k = kind(st);
    let t = text(st);
    let name = token_kind_name(k, t);
    if name == "identifier" || name == "integer" || name == "string" {
        return name + " `" + t + "`";
    }
    return "`" + name + "`";
}

fn opcode_name(op: int) -> str {
    let names = [
        "NOP", "PUSH_CONST", "LOAD", "STORE", "GLOAD", "GSTORE", "POP", "DUP",
        "ADD", "SUB", "MUL", "DIV", "MOD", "NEG",
        "EQ", "NE", "LT", "LE", "GT", "GE", "NOT",
        "INDEX", "INDEX_SET", "LEN",
        "JMP", "JMP_FALSE", "JMP_TRUE", "CALL", "RET",
        "MAKE_LIST", "MAKE_MAP", "PUSH_TRUE", "PUSH_FALSE", "PUSH_UNIT", "RANGE"
    ];
    if op >= 0 && op < len(names) { return get(names, op); }
    return "UNKNOWN";
}

fn find_entry(st: map) -> int {
    let funcs = get(st, "funcs");
    var i = 0;
    while i < len(funcs) {
        if get(get(funcs, i), "name") == "main" { return i; }
        i = i + 1;
    }
    i = 0;
    while i < len(funcs) {
        if get(get(funcs, i), "name") == "$init" { return i; }
        i = i + 1;
    }
    return 0;
}

fn dump_tokens_json(st: map) -> str {
    let toks = get(st, "toks");
    let parts = ["["];
    var i = 0;
    while i < len(toks) {
        if i > 0 { push(parts, ","); }
        let tk = get(toks, i);
        let piece = "{\"kind\":" + json_escape(token_kind_name(get(tk, "k"), get(tk, "t")))
            + ",\"text\":" + json_escape(get(tk, "t"))
            + ",\"line\":" + str(get(tk, "l"))
            + ",\"col\":" + str(get(tk, "c")) + "}";
        push(parts, piece);
        i = i + 1;
    }
    push(parts, "]");
    return join(parts, "");
}

fn read_u32_at(code: bytes, off: int) -> int {
    return get(code, off) + get(code, off + 1) * 256
        + get(code, off + 2) * 65536 + get(code, off + 3) * 16777216;
}

fn dump_bytecode_json(st: map) -> str {
    let parts = ["{\"magic\":\"RUBC0001\",\"entry\":" + str(find_entry(st)) + ",\"consts\":["];
    let cs = get(st, "consts");
    var i = 0;
    while i < len(cs) {
        if i > 0 { push(parts, ","); }
        let c = get(cs, i);
        let tag = get(c, "tag");
        let v = get(c, "v");
        if tag == 0 {
            push(parts, "{\"tag\":\"int\",\"value\":" + str(v) + "}");
        } else if tag == 1 {
            if v == "true" { push(parts, "{\"tag\":\"bool\",\"value\":true}"); }
            else { push(parts, "{\"tag\":\"bool\",\"value\":false}"); }
        } else if tag == 2 {
            push(parts, "{\"tag\":\"str\",\"value\":" + json_escape(v) + "}");
        } else {
            push(parts, "{\"tag\":\"bytes\",\"len\":" + str(len(v)) + "}");
        }
        i = i + 1;
    }
    push(parts, "],\"funcs\":[");
    let funcs = get(st, "funcs");
    var fi = 0;
    while fi < len(funcs) {
        if fi > 0 { push(parts, ","); }
        let f = get(funcs, fi);
        push(parts, "{\"name\":" + json_escape(get(f, "name"))
            + ",\"params\":" + str(get(f, "params"))
            + ",\"locals\":" + str(get(f, "locals")) + ",\"effects\":[");
        let effs = get(f, "effects");
        var ei = 0;
        while ei < len(effs) {
            if ei > 0 { push(parts, ","); }
            push(parts, json_escape(get(effs, ei)));
            ei = ei + 1;
        }
        push(parts, "],\"code\":[");
        let code = get(f, "code");
        let n = len(code) / 16;
        var pc = 0;
        while pc < n {
            if pc > 0 { push(parts, ","); }
            let off = pc * 16;
            let op = get(code, off);
            let a = get(code, off + 2) + get(code, off + 3) * 256;
            let b = read_u32_at(code, off + 4);
            let cc = read_u32_at(code, off + 8);
            let d = read_u32_at(code, off + 12);
            push(parts, "{\"pc\":" + str(pc) + ",\"op\":\"" + opcode_name(op)
                + "\",\"a\":" + str(a) + ",\"b\":" + str(b)
                + ",\"c\":" + str(cc) + ",\"d\":" + str(d) + "}");
            pc = pc + 1;
        }
        push(parts, "]}");
        fi = fi + 1;
    }
    push(parts, "]}");
    return join(parts, "");
}

fn dump_symbols_text(st: map) -> str {
    let items = scan_top_items(st);
    let funcs = get(st, "sema_funcs");
    let parts = ["=== Symbol table ===\n"];
    var i = 0;
    while i < len(items) {
        let it = get(items, i);
        if get(it, "kind") == "fn" {
            let name = get(it, "name");
            let sig = get(funcs, name);
            let ret = get(sig, "ret");
            var r = "unit";
            if ret != "" { r = ret; }
            var ln = "fn " + name + "(" + join(get(sig, "params_desc"), ", ") + ") -> " + r;
            if get(sig, "is_test") { ln = ln + "  #[test]"; }
            let effs = get(sig, "effects");
            if len(effs) > 0 {
                let ep = [];
                var j = 0;
                while j < len(effs) {
                    push(ep, json_escape(get(effs, j)));
                    j = j + 1;
                }
                ln = ln + "  needs=[" + join(ep, ", ") + "]";
            }
            push(parts, ln + "\n");
        }
        i = i + 1;
    }
    return join(parts, "");
}

fn default_out_path(in_path: str) -> str {
    if ends_with(in_path, ".ru") {
        return "" + slice(in_path, 0, len(in_path) - 3) + ".rubc";
    }
    return in_path + ".rubc";
}

// ─────────────────────────── 程序入口 ───────────────────────────

// ─────────────────────────── 自检用例 ───────────────────────────

#[test]
fn test_lexer() {
    let ts = tokenize("0x10 + 1_000 + '中'");
    assert::eq(get(get(ts, 0), "t"), "16");
    assert::eq(get(get(ts, 2), "t"), "1000");
    assert::eq(get(get(ts, 4), "t"), "中");
}

// ─────────────────────── 原生后端（来自 native_x64） ───────────────────────
// 用 rulang 执行 RUBC0001 字节码。宿主提供基础值操作与标准库原语。

fn make_unit_value() -> unit { }

fn nx_read_number(data: bytes, cursor: map, count: int) -> int {
    let start = get(cursor, "pos");
    if count > len(data) - start { panic("unexpected end of bytecode"); }
    var n = 0;
    var i = count;
    while i > 0 {
        i = i - 1;
        n = n * 256 + get(data, start + i);
    }
    set(cursor, "pos", start + count);
    return n;
}

fn read_integer(data: bytes, cursor: map) -> int {
    let start = get(cursor, "pos");
    if 8 > len(data) - start { panic("unexpected end of integer bytecode"); }
    var n = get(data, start + 7);
    if n >= 128 { n = n - 256; }
    var i = 7;
    while i > 0 {
        i = i - 1;
        n = n * 256 + get(data, start + i);
    }
    set(cursor, "pos", start + 8);
    return n;
}

fn read_slice(data: bytes, cursor: map, count: int) -> bytes {
    let start = get(cursor, "pos");
    if count < 0 || count > len(data) - start { panic("invalid bytecode segment length"); }
    set(cursor, "pos", start + count);
    return std::bytes::slice(data, start, start + count);
}

fn decode_program(data: bytes) -> map {
    let cursor = {"pos": 0};
    if text_of(read_slice(data, cursor, 8)) != "RUBC0001" { panic("invalid bytecode header"); }
    let consts = [];
    let count = nx_read_number(data, cursor, 4);
    var i = 0;
    while i < count {
        let tag = nx_read_number(data, cursor, 1);
        if tag == 0 { push(consts, {"tag": 0, "integer": read_integer(data, cursor), "bool": false, "text": "", "bytes": bytes_of("")}); }
        else if tag == 1 { push(consts, {"tag": 1, "integer": 0, "bool": nx_read_number(data, cursor, 1) != 0, "text": "", "bytes": bytes_of("")}); }
        else if tag == 2 || tag == 3 {
            let length = nx_read_number(data, cursor, 4);
            let segment = read_slice(data, cursor, length);
            if tag == 2 { push(consts, {"tag": 2, "integer": 0, "bool": false, "text": text_of(segment), "bytes": bytes_of("")}); }
            else { push(consts, {"tag": 3, "integer": 0, "bool": false, "text": "", "bytes": segment}); }
        } else { panic("unknown constant tag " + str(tag)); }
        i = i + 1;
    }
    let funcs = [];
    let index_table = {};
    let func_count = nx_read_number(data, cursor, 4);
    i = 0;
    while i < func_count {
        let name = get(get(consts, nx_read_number(data, cursor, 4)), "text");
        let params = nx_read_number(data, cursor, 2);
        let locals = nx_read_number(data, cursor, 2);
        let instr_count = nx_read_number(data, cursor, 4);
        let code = read_slice(data, cursor, instr_count * 16);
        set(index_table, name, i);
        push(funcs, {"name": name, "params": params, "locals": locals, "code": code});
        i = i + 1;
    }
    let entry = nx_read_number(data, cursor, 4);
    let effect_count = nx_read_number(data, cursor, 4);
    i = 0;
    while i < effect_count {
        nx_read_number(data, cursor, 4);
        nx_read_number(data, cursor, 4);
        i = i + 1;
    }
    return {"consts": consts, "funcs": funcs, "index": index_table, "entry": entry};
}


// Linux x86-64 静态 PIE 映像封装。输入为已生成的位置无关机器码。
fn write_integer(out: bytes, value: int, byte_count: int) -> unit {
    var v = value;
    var i = 0;
    while i < byte_count {
        var b = v % 256;
        if b < 0 { b = b + 256; }
        push(out, b);
        v = (v - b) / 256;
        i = i + 1;
    }
}

/// 生成单个只读可执行段，入口位于机器码首字节。
// 判断名字是否为 extern 声明（外部 C 函数）。
fn is_extern_func(program: map, name: str) -> bool {
    if !has(program, "extern_funcs") { return false; }
    return has(get(program, "extern_funcs"), name);
}

// extern 函数的返回类型（"unit" 表示无返回值）。
fn extern_return_kind(program: map, name: str) -> str {
    if has(program, "sema_funcs") {
        let sema = get(program, "sema_funcs");
        if has(sema, name) {
            let desc = get(sema, name);
            if has(desc, "ret") {
                let r = get(desc, "ret");
                if r == "int" || r == "str" || r == "bool" || r == "bytes" { return r; }
            }
        }
    }
    return "unit";
}

// extern 符号占用的 GOT 槽序号（同一名字复用同一槽）。
let extern_got_names = [];
let extern_got_index = {};

fn extern_slot(name: str) -> int {
    if has(extern_got_index, name) { return get(extern_got_index, name); }
    let idx = len(extern_got_names);
    push(extern_got_names, name);
    set(extern_got_index, name, idx);
    return idx;
}

// 把 rax 指向的字符串复制为 NUL 结尾的 C 串（堆上分配），结果放回 rax。
fn emit_cstr_convert(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [76, 139, 0]);                    // mov r8, [rax]（长度）
    emit_bytes(code, [77, 137, 235]);                  // mov r11, r13
    emit_bytes(code, [77, 1, 195]);                    // add r11, r8
    emit_bytes(code, [73, 131, 195, 1]);               // add r11, 1
    emit_bytes(code, [77, 57, 243]);                   // cmp r11, r14
    let oom = emit_branch(code, [15, 135]);            // ja fail
    add_relocation(relocations, oom, -106);
    emit_bytes(code, [73, 141, 125, 0]);               // lea rdi, [r13]
    emit_bytes(code, [72, 141, 112, 8]);               // lea rsi, [rax+8]
    emit_bytes(code, [76, 137, 193]);                  // mov rcx, r8
    emit_bytes(code, [243, 164]);                      // rep movsb
    emit_bytes(code, [198, 7, 0]);                     // mov byte [rdi], 0
    emit_bytes(code, [76, 137, 232]);                  // mov rax, r13
    emit_bytes(code, [77, 137, 221]);                  // mov r13, r11
}

// x86-64 SysV 前 6 个整型参数寄存器对应的 pop 指令：rdi, rsi, rdx, rcx, r8, r9。
fn emit_pop_arg(code: bytes, index: int) -> unit {
    if index == 0 { emit_bytes(code, [95]); }
    else if index == 1 { emit_bytes(code, [94]); }
    else if index == 2 { emit_bytes(code, [90]); }
    else if index == 3 { emit_bytes(code, [89]); }
    else if index == 4 { emit_bytes(code, [65, 88]); }
    else if index == 5 { emit_bytes(code, [65, 89]); }
    else { panic("extern call supports at most 6 integer registers"); }
}

// 写一个 56 字节的程序头（p_paddr 与 p_offset 相同）。
fn write_program_header(out: bytes, ptype: int, flags: int, off: int, vaddr: int, filesz: int, memsz: int, align: int) -> unit {
    write_integer(out, ptype, 4);
    write_integer(out, flags, 4);
    write_integer(out, off, 8);
    write_integer(out, vaddr, 8);
    write_integer(out, off, 8);
    write_integer(out, filesz, 8);
    write_integer(out, memsz, 8);
    write_integer(out, align, 8);
}

fn wrap_elf_image(code: bytes) -> bytes {
    let out = bytes_of("");
    for b in [127, 69, 76, 70, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0] {
        push(out, b);
    }
    write_integer(out, 3, 2);  // 静态 PIE
    write_integer(out, 62, 2); // x86-64
    write_integer(out, 1, 4);
    write_integer(out, 120, 8); // ELF 头和一个程序头之后
    write_integer(out, 64, 8);
    write_integer(out, 0, 8);
    write_integer(out, 0, 4);
    write_integer(out, 64, 2);
    write_integer(out, 56, 2);
    write_integer(out, 1, 2);
    write_integer(out, 0, 2);
    write_integer(out, 0, 2);
    write_integer(out, 0, 2);
    // PT_LOAD 覆盖文件头与代码，虚拟地址与文件偏移一致。
    write_integer(out, 1, 4);
    write_integer(out, 5, 4);
    write_integer(out, 0, 8);
    write_integer(out, 0, 8);
    write_integer(out, 0, 8);
    write_integer(out, 120 + len(code), 8);
    write_integer(out, 120 + len(code), 8);
    write_integer(out, 4096, 8);
    var i = 0;
    while i < len(code) {
        push(out, get(code, i));
        i = i + 1;
    }
    return out;
}

// ── 目标描述与分派（平台抽象）──
// arch = CPU 后端（x86_64 / aarch64），format = 映像封装（elf64 / pe64 / macho），
// abi = 系统调用/运行时 ABI（linux 等）。新增平台时在这里加表项并实现对应层。
fn native_target_table() -> map {
    return {
        "linux-x86_64": {"name": "linux-x86_64", "arch": "x86_64", "format": "elf64", "abi": "linux"},
        "linux-aarch64": {"name": "linux-aarch64", "arch": "aarch64", "format": "elf64", "abi": "linux"},
    };
}

fn resolve_native_target(name: str) -> map {
    let table = native_target_table();
    if name == "" { return get(table, "linux-x86_64"); }
    if !has(table, name) {
        println("error: unsupported target `" + name + "` (supported: " + join(keys(table), ", ") + ")");
        exit(1);
    }
    return get(table, name);
}

/// 按目标的 arch/format 分派到对应后端，返回最终映像字节。
#[needs(env, fs, mmio, net, rand, task, time)]
fn compile_for_target(program: map, target: map) -> bytes {
    let arch = get(target, "arch");
    let format = get(target, "format");
    if format != "elf64" {
        println("error: unsupported image format `" + format + "` for target `" + get(target, "name") + "`");
        exit(1);
    }
    if arch == "x86_64" { return nx_compile_program(program); }
    if arch == "aarch64" { return a64_compile_program(program); }
    println("error: unsupported architecture `" + arch + "` for target `" + get(target, "name") + "`");
    exit(1);
    return bytes_of("");
}

// ── AArch64 最小后端（P4-1 起步）：字符串常量的 println/print ──

fn a64_emit(code: bytes, word: int) -> unit {
    push(code, word % 256);
    push(code, (word / 256) % 256);
    push(code, (word / 65536) % 256);
    push(code, (word / 16777216) % 256);
}

/// 原地改写 code 中 off 处的 4 字节指令字。
fn a64_patch_word(code: bytes, off: int, word: int) -> unit {
    set(code, off, word % 256);
    set(code, off + 1, (word / 256) % 256);
    set(code, off + 2, (word / 65536) % 256);
    set(code, off + 3, (word / 16777216) % 256);
}

/// 用 movz/movk 把任意 64 位值装入寄存器（支持负数）。
fn a64_mov_imm64(code: bytes, reg: int, value: int) -> unit {
    var v = value;
    var c0 = v % 65536;
    var r0 = (v - c0) / 65536;
    if c0 < 0 { c0 = c0 + 65536; r0 = r0 - 1; }
    var c1 = r0 % 65536;
    var r1 = (r0 - c1) / 65536;
    if c1 < 0 { c1 = c1 + 65536; r1 = r1 - 1; }
    var c2 = r1 % 65536;
    var r2 = (r1 - c2) / 65536;
    if c2 < 0 { c2 = c2 + 65536; r2 = r2 - 1; }
    var c3 = r2 % 65536;
    a64_emit(code, 0xD2800000 + c0 * 32 + reg);
    if c1 != 0 || c2 != 0 || c3 != 0 {
        a64_emit(code, 0xF2A00000 + c1 * 32 + reg);
    }
    if c2 != 0 || c3 != 0 {
        a64_emit(code, 0xF2C00000 + c2 * 32 + reg);
    }
    if c3 != 0 {
        a64_emit(code, 0xF2E00000 + c3 * 32 + reg);
    }
}

/// 把 x0 压入求值栈（机器栈，16 字节一槽）。
fn a64_push_x0(code: bytes) -> unit {
    a64_emit(code, 0xD10043FF);        // sub sp, sp, #16
    a64_emit(code, 0xF90003E0);        // str x0, [sp]
}

fn a64_pop_x0(code: bytes) -> unit {
    a64_emit(code, 0xF94003E0);        // ldr x0, [sp]
    a64_emit(code, 0x910043FF);        // add sp, sp, #16
}

fn a64_pop_x1(code: bytes) -> unit {
    a64_emit(code, 0xF94003E1);        // ldr x1, [sp]
    a64_emit(code, 0x910043FF);
}

/// ldr x0, [base, #-mag]（LDUR，负偏移）。
fn a64_ldur_x0(code: bytes, base: int, mag: int) -> unit {
    let field = (512 - (mag % 512)) % 512;
    a64_emit(code, 0xF8400000 + field * 4096 + base * 32);
}

/// str x0, [base, #-mag]（STUR，负偏移）。
fn a64_stur_x0(code: bytes, base: int, mag: int) -> unit {
    let field = (512 - (mag % 512)) % 512;
    a64_emit(code, 0xF8000000 + field * 4096 + base * 32);
}

/// ldr x0, [base, #off]（正的无符号偏移）。
fn a64_ldr_pos_x0(code: bytes, base: int, off: int) -> unit {
    a64_emit(code, 0xF9400000 + (off / 8) * 1024 + base * 32);
}

/// 把 AArch64 最小后端生成的代码包装成 Linux ELF64（ET_EXEC，基址 0x400000）。
fn wrap_elf_aarch64(code: bytes) -> bytes {
    let out = bytes_of("");
    for b in [127, 69, 76, 70, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0] {
        push(out, b);
    }
    write_integer(out, 2, 2);          // ET_EXEC
    write_integer(out, 183, 2);        // EM_AARCH64
    write_integer(out, 1, 4);
    write_integer(out, 0x400078, 8);   // 入口 = 0x400000 + 120
    write_integer(out, 64, 8);         // e_phoff
    write_integer(out, 0, 8);
    write_integer(out, 0, 4);
    write_integer(out, 64, 2);
    write_integer(out, 56, 2);
    write_integer(out, 1, 2);          // 1 个程序头
    write_integer(out, 0, 2);
    write_integer(out, 0, 2);
    write_integer(out, 0, 2);
    write_integer(out, 1, 4);          // PT_LOAD
    write_integer(out, 7, 4);          // R|W|X（scratch 区需要可写）
    write_integer(out, 0, 8);
    write_integer(out, 0x400000, 8);
    write_integer(out, 0x400000, 8);
    write_integer(out, 120 + len(code), 8);
    write_integer(out, 120 + len(code), 8);
    write_integer(out, 4096, 8);
    var i = 0;
    while i < len(code) {
        push(out, get(code, i));
        i = i + 1;
    }
    return out;
}

/// 编译最小子集到 AArch64 Linux ELF：`fn main() { println("..."); }`。
/// 字符串常量放在代码之后，按 [8 字节长度][UTF-8 字节] 布局，指令里的地址在收尾时回填。
/// 发射单个函数：帧建立、参数搬运、逐条指令翻译、函数内跳转回填。
fn a64_emit_function(program: map, fid: int, code: bytes,
    call_fixups: list, helper_fixups: list, str_fixups: list, newline_patches: list) -> unit {
    let funcs = get(program, "funcs");
    let consts = get(program, "consts");
    let f = get(funcs, fid);
    let bytecode = get(f, "code");
    let nparams = get(f, "params");
    let nlocals = get(f, "locals");
    a64_emit(code, 0xA9BF7BFD);                    // stp x29, x30, [sp, #-16]!
    a64_emit(code, 0x910003FD);                    // mov x29, sp
    if nlocals > 0 {
        a64_emit(code, 0xD10003FF + nlocals * 16 * 1024);   // sub sp, sp, #nlocals*16
    }
    var pi = 0;
    while pi < nparams {
        let disp = 16 + (nparams - 1 - pi) * 16;
        a64_ldr_pos_x0(code, 29, disp);            // ldr x0, [x29, #disp]
        a64_stur_x0(code, 29, (pi + 1) * 16);      // str x0, [x29, #-(pi+1)*16]
        pi = pi + 1;
    }
    let address = [];
    let branches = [];   // [off, target_pc, kind] 0=b 1=cbz 2=cbnz
    var pc = 0;
    while pc < len(bytecode) / 16 {
        push(address, len(code));
        let off = pc * 16;
        let op = get(bytecode, off);
        let a = read_operand(bytecode, off + 2, 2);
        let b = read_operand(bytecode, off + 4, 4);
        let c = read_operand(bytecode, off + 8, 4);
        if op == 0 {
        } else if op == 1 {                        // PUSH_CONST
            let record = get(consts, b);
            let tag = get(record, "tag");
            if tag == 2 {
                let p1 = len(code);
                a64_emit(code, 0xD2800000);        // movz x0, #0（回填字符串地址|1）
                let p2 = len(code);
                a64_emit(code, 0xF2A00000);        // movk x0, #0, lsl 16
                push(str_fixups, [p1, p2, b]);
                a64_push_x0(code);
            } else {
                var v = 0;
                if tag == 1 {
                    if get(record, "bool") { v = 1; }
                } else {
                    v = get(record, "integer");
                }
                a64_mov_imm64(code, 0, v * 2);
                a64_push_x0(code);
            }
        } else if op == 2 {                        // LOAD
            a64_ldur_x0(code, 29, (a + 1) * 16);
            a64_push_x0(code);
        } else if op == 3 {                        // STORE
            a64_pop_x0(code);
            a64_stur_x0(code, 29, (a + 1) * 16);
        } else if op == 6 {                        // POP
            a64_emit(code, 0x910043FF);
        } else if op == 7 {                        // DUP
            a64_emit(code, 0xF94003E0);            // ldr x0, [sp]
            a64_push_x0(code);
        } else if op == 8 || op == 9 || op == 10 || op == 11 || op == 12 {
            a64_pop_x1(code);
            a64_pop_x0(code);
            if op == 8 {
                // 左操作数是带标签字符串时走拼接助手，否则是整数加法
                a64_emit(code, 0x92400002);        // and x2, x0, #1
                let cbz_at = len(code);
                a64_emit(code, 0xB4000002);        // cbz x2, 整数分支（回填）
                push(helper_fixups, [len(code), 2]);
                a64_emit(code, 0x94000000);        // bl concat
                let b_at = len(code);
                a64_emit(code, 0x14000000);        // b done（回填）
                let int_at = len(code);
                a64_patch_word(code, cbz_at, 0xB4000000 + ((int_at - cbz_at) / 4) * 32 + 2);
                a64_emit(code, 0x8B010000);        // add x0, x0, x1
                let done_at = len(code);
                a64_patch_word(code, b_at, 0x14000000 + (done_at - b_at) / 4);
            } else if op == 9 {
                a64_emit(code, 0xCB010000);        // sub x0, x0, x1
            } else if op == 10 {
                a64_emit(code, 0x9B017C00);        // mul x0, x0, x1
                a64_emit(code, 0x9341FC00);        // asr x0, x0, #1（去掉标签位）
            } else if op == 11 {
                a64_emit(code, 0x9AC10C00);        // sdiv x0, x0, x1
                a64_emit(code, 0xD37FF800);        // lsl x0, x0, #1
            } else {
                a64_emit(code, 0x9AC10C02);        // sdiv x2, x0, x1
                a64_emit(code, 0x9B018040);        // msub x0, x2, x1, x0
            }
            a64_push_x0(code);
        } else if op == 13 {                       // NEG
            a64_pop_x0(code);
            a64_emit(code, 0xCB0003E0);            // neg x0, x0
            a64_push_x0(code);
        } else if op >= 14 && op <= 19 {           // EQ NE LT LE GT GE
            a64_pop_x1(code);
            a64_pop_x0(code);
            a64_emit(code, 0xEB01001F);            // cmp x0, x1
            var cond = 0;
            if op == 14 { cond = 1; }
            else if op == 15 { cond = 0; }
            else if op == 16 { cond = 10; }
            else if op == 17 { cond = 12; }
            else if op == 18 { cond = 11; }
            else { cond = 13; }
            a64_emit(code, 0x9A9F07E0 + cond * 4096);  // cset x0, 反向条件
            a64_emit(code, 0xD37FF800);                // lsl x0, x0, #1
            a64_push_x0(code);
        } else if op == 20 {                       // NOT
            a64_pop_x0(code);
            a64_emit(code, 0xF100001F);            // cmp x0, #0
            a64_emit(code, 0x9A9F17E0);            // cset x0, eq
            a64_emit(code, 0xD37FF800);
            a64_push_x0(code);
        } else if op == 24 {                       // JMP
            push(branches, [len(code), b, 0]);
            a64_emit(code, 0x14000000);
        } else if op == 25 {                       // JMP_FALSE
            a64_pop_x0(code);
            push(branches, [len(code), b, 1]);
            a64_emit(code, 0xB4000000);
        } else if op == 26 {                       // JMP_TRUE
            a64_pop_x0(code);
            push(branches, [len(code), b, 2]);
            a64_emit(code, 0xB5000000);
        } else if op == 27 {                       // CALL
            let name = get(get(consts, b), "text");
            if name == "println" || name == "std::io::println" || name == "print" || name == "std::io::print" {
                a64_pop_x0(code);
                a64_emit(code, 0x92400002);        // and x2, x0, #1
                let cbz_at = len(code);
                a64_emit(code, 0xB4000002);        // cbz x2, 整数分支（回填）
                push(helper_fixups, [len(code), 0]);
                a64_emit(code, 0x94000000);        // bl print_str
                let b_at = len(code);
                a64_emit(code, 0x14000000);        // b done（回填）
                let int_at = len(code);
                a64_patch_word(code, cbz_at, 0xB4000000 + ((int_at - cbz_at) / 4) * 32 + 2);
                push(helper_fixups, [len(code), 1]);
                a64_emit(code, 0x94000000);        // bl print_int
                let done_at = len(code);
                a64_patch_word(code, b_at, 0x14000000 + (done_at - b_at) / 4);
                if name == "println" || name == "std::io::println" {
                    let np1 = len(code);
                    a64_emit(code, 0xD2800021);    // movz x1, #0（回填换行地址）
                    let np2 = len(code);
                    a64_emit(code, 0xF2A00021);    // movk x1, #0, lsl 16
                    push(newline_patches, [np1, np2]);
                    a64_emit(code, 0xD2800020);    // movz x0, #1
                    a64_emit(code, 0xD2800022);    // movz x2, #1
                    a64_emit(code, 0xD2800808);    // movz x8, #64
                    a64_emit(code, 0xD4000001);    // svc
                }
                a64_emit(code, 0xD10043FF);        // 返回 unit
                a64_emit(code, 0xF90003FF);
            } else if name == "str" || name == "std::core::str" {
                a64_pop_x0(code);
                push(helper_fixups, [len(code), 3]);
                a64_emit(code, 0x94000000);        // bl int_to_str
                a64_push_x0(code);
            } else if name == "len" || name == "std::str::len" {
                a64_pop_x0(code);
                a64_emit(code, 0xD1000401);        // sub x1, x0, #1（去标签）
                a64_emit(code, 0xF9400020);        // ldr x0, [x1]（长度）
                a64_emit(code, 0xD37FF800);        // lsl x0, x0, #1（整数标签）
                a64_push_x0(code);
            } else {
                push(call_fixups, [len(code), name]);
                a64_emit(code, 0x94000000);        // bl name（回填）
                if c > 0 {
                    a64_emit(code, 0x910003FF + c * 16 * 1024);  // add sp, sp, #c*16
                }
                a64_push_x0(code);
            }
        } else if op == 28 {                       // RET
            a64_emit(code, 0xF94003E0);            // ldr x0, [sp]（返回值）
            a64_emit(code, 0x910003BF);            // mov sp, x29
            a64_emit(code, 0xA8C17BFD);            // ldp x29, x30, [sp], #16
            a64_emit(code, 0xD65F03C0);            // ret
        } else if op == 31 {                       // PUSH_TRUE
            a64_mov_imm64(code, 0, 2);
            a64_push_x0(code);
        } else if op == 32 {                       // PUSH_FALSE
            a64_emit(code, 0xD2800000);
            a64_push_x0(code);
        } else if op == 33 {                       // PUSH_UNIT
            a64_emit(code, 0xD10043FF);
            a64_emit(code, 0xF90003FF);
        } else {
            panic("aarch64 backend: unsupported opcode " + str(op));
        }
        pc = pc + 1;
    }
    var bi = 0;
    while bi < len(branches) {
        let br = get(branches, bi);
        let boff = get(br, 0);
        let target_off = get(address, get(br, 1));
        let delta = (target_off - boff) / 4;
        let kind = get(br, 2);
        if kind == 0 {
            var d = delta;
            if d < 0 { d = d + 67108864; }
            a64_patch_word(code, boff, 0x14000000 + d);
        } else {
            var d = delta;
            if d < 0 { d = d + 524288; }
            if kind == 1 {
                a64_patch_word(code, boff, 0xB4000000 + d * 32);
            } else {
                a64_patch_word(code, boff, 0xB5000000 + d * 32);
            }
        }
        bi = bi + 1;
    }
}

fn a64_compile_program(program: map) -> bytes {
    let funcs = get(program, "funcs");
    let consts = get(program, "consts");
    let entry = get(program, "entry");
    let code = bytes_of("");
    let func_offsets = {};
    let call_fixups = [];
    let helper_fixups = [];
    let str_fixups = [];
    let newline_patches = [];
    let scratch_patches = [];   // [movz_off, movk_off]：需回填字符串 scratch 区地址
    // 入口：初始化 scratch bump 指针（scratch+8），调用 main 后 exit(0)
    let sp_lo = len(code);
    a64_emit(code, 0xD2800008);            // movz x8, #0（回填 scratch 地址）
    let sp_hi = len(code);
    a64_emit(code, 0xF2A00008);            // movk x8, #0, lsl 16
    push(scratch_patches, [sp_lo, sp_hi]);
    a64_emit(code, 0x91002109);            // add x9, x8, #8
    a64_emit(code, 0xF9000109);            // str x9, [x8]（bump 指针）
    push(call_fixups, [len(code), "main"]);
    a64_emit(code, 0x94000000);
    a64_emit(code, 0xD2800000);            // movz x0, #0
    a64_emit(code, 0xD2800BA8);            // movz x8, #93（exit）
    a64_emit(code, 0xD4000001);            // svc
    // 入口函数先编，其余按源码顺序
    let order = [];
    push(order, entry);
    var fi = 0;
    while fi < len(funcs) {
        if fi != entry { push(order, fi); }
        fi = fi + 1;
    }
    var oi = 0;
    while oi < len(order) {
        let fid = get(order, oi);
        set(func_offsets, get(get(funcs, fid), "name"), len(code));
        a64_emit_function(program, fid, code, call_fixups, helper_fixups, str_fixups, newline_patches);
        oi = oi + 1;
    }
    // 运行时助手：print_str（x0=带标签的字符串）与 print_int（x0=带标签的整数）
    let helper_str = len(code);
    a64_emit(code, 0xD1000401);            // sub x1, x0, #1
    a64_emit(code, 0xF9400022);            // ldr x2, [x1]
    a64_emit(code, 0x91002021);            // add x1, x1, #8
    a64_emit(code, 0xD2800020);            // movz x0, #1
    a64_emit(code, 0xD2800808);            // movz x8, #64
    a64_emit(code, 0xD4000001);            // svc
    a64_emit(code, 0xD65F03C0);            // ret
    let helper_int = len(code);
    a64_emit(code, 0x9341FC03);            // asr x3, x0, #1
    a64_emit(code, 0xD100C3FF);            // sub sp, sp, #48
    a64_emit(code, 0x9100C3E1);            // add x1, sp, #48
    a64_emit(code, 0xD2800005);            // movz x5, #0（负号标志）
    a64_emit(code, 0xF100007F);            // cmp x3, #0
    a64_emit(code, 0x5400006A);            // b.ge .pos
    a64_emit(code, 0xD2800025);            // movz x5, #1
    a64_emit(code, 0xCB0303E3);            // neg x3, x3
    a64_emit(code, 0xD2800144);            // movz x4, #10
    a64_emit(code, 0x9AC40C66);            // sdiv x6, x3, x4
    a64_emit(code, 0x9B048CC7);            // msub x7, x6, x4, x3
    a64_emit(code, 0x9100C0E7);            // add x7, x7, #48
    a64_emit(code, 0xD1000421);            // sub x1, x1, #1
    a64_emit(code, 0x39000027);            // strb w7, [x1]
    a64_emit(code, 0xAA0603E3);            // mov x3, x6
    a64_emit(code, 0xB5FFFF43);            // cbnz x3, .loop
    a64_emit(code, 0xB4000085);            // cbz x5, .nosign
    a64_emit(code, 0xD1000421);            // sub x1, x1, #1
    a64_emit(code, 0x528005A7);            // movz w7, #45（'-'）
    a64_emit(code, 0x39000027);            // strb w7, [x1]
    a64_emit(code, 0x9100C3E2);            // add x2, sp, #48
    a64_emit(code, 0xCB010042);            // sub x2, x2, x1
    a64_emit(code, 0xD2800020);            // movz x0, #1
    a64_emit(code, 0xD2800808);            // movz x8, #64
    a64_emit(code, 0xD4000001);            // svc
    a64_emit(code, 0x9100C3FF);            // add sp, sp, #48
    a64_emit(code, 0xD65F03C0);            // ret
    // 字符串拼接助手：x0、x1 为带标签字符串，返回带标签的新字符串
    let helper_concat = len(code);
    a64_emit(code, 0xD1000402);            // sub x2, x0, #1
    a64_emit(code, 0xF9400043);            // ldr x3, [x2]（len a）
    a64_emit(code, 0xD1000424);            // sub x4, x1, #1
    a64_emit(code, 0xF9400085);            // ldr x5, [x4]（len b）
    a64_emit(code, 0x8B050066);            // add x6, x3, x5
    let cc_lo = len(code);
    a64_emit(code, 0xD2800008);            // movz x8, #0（回填 scratch 地址）
    let cc_hi = len(code);
    a64_emit(code, 0xF2A00008);            // movk x8, #0, lsl 16
    push(scratch_patches, [cc_lo, cc_hi]);
    a64_emit(code, 0xF9400109);            // ldr x9, [x8]（bump）
    a64_emit(code, 0xF9000126);            // str x6, [x9]（总长度）
    a64_emit(code, 0x9100212A);            // add x10, x9, #8（目标）
    a64_emit(code, 0x91002042);            // add x2, x2, #8（a 的字节）
    a64_emit(code, 0xD280000B);            // mov x11, #0
    a64_emit(code, 0xEB03017F);            // cmp x11, x3
    a64_emit(code, 0x540000AA);            // b.ge .copa_done
    a64_emit(code, 0x386B684C);            // ldrb w12, [x2, x11]
    a64_emit(code, 0x382B694C);            // strb w12, [x10, x11]
    a64_emit(code, 0x9100056B);            // add x11, x11, #1
    a64_emit(code, 0x17FFFFFB);            // b .copa
    a64_emit(code, 0x8B03014A);            // add x10, x10, x3
    a64_emit(code, 0x91002084);            // add x4, x4, #8（b 的字节）
    a64_emit(code, 0xD280000B);            // mov x11, #0
    a64_emit(code, 0xEB05017F);            // cmp x11, x5
    a64_emit(code, 0x540000AA);            // b.ge .copb_done
    a64_emit(code, 0x386B688C);            // ldrb w12, [x4, x11]
    a64_emit(code, 0x382B694C);            // strb w12, [x10, x11]
    a64_emit(code, 0x9100056B);            // add x11, x11, #1
    a64_emit(code, 0x17FFFFFB);            // b .copb
    a64_emit(code, 0x8B05014D);            // add x13, x10, x5
    a64_emit(code, 0x91001DAD);            // add x13, x13, #7
    a64_emit(code, 0x927DF1AD);            // and x13, x13, #-8（8 字节对齐）
    a64_emit(code, 0xF900010D);            // str x13, [x8]（推进 bump）
    a64_emit(code, 0xB2400120);            // orr x0, x9, #1（带标签）
    a64_emit(code, 0xD65F03C0);            // ret
    // 整数转字符串助手：x0 为带标签整数，返回带标签字符串
    let helper_i2s = len(code);
    a64_emit(code, 0x9341FC03);            // asr x3, x0, #1
    a64_emit(code, 0xD100C3FF);            // sub sp, sp, #48
    a64_emit(code, 0x9100C3E1);            // add x1, sp, #48
    a64_emit(code, 0xD2800005);            // movz x5, #0
    a64_emit(code, 0xF100007F);            // cmp x3, #0
    a64_emit(code, 0x5400006A);            // b.ge .pos
    a64_emit(code, 0xD2800025);            // movz x5, #1
    a64_emit(code, 0xCB0303E3);            // neg x3, x3
    a64_emit(code, 0xD2800144);            // movz x4, #10
    a64_emit(code, 0x9AC40C66);            // sdiv x6, x3, x4
    a64_emit(code, 0x9B048CC7);            // msub x7, x6, x4, x3
    a64_emit(code, 0x9100C0E7);            // add x7, x7, #48
    a64_emit(code, 0xD1000421);            // sub x1, x1, #1
    a64_emit(code, 0x39000027);            // strb w7, [x1]
    a64_emit(code, 0xAA0603E3);            // mov x3, x6
    a64_emit(code, 0xB5FFFF43);            // cbnz x3, .loop
    a64_emit(code, 0xB4000085);            // cbz x5, .nosign
    a64_emit(code, 0xD1000421);            // sub x1, x1, #1
    a64_emit(code, 0x528005A7);            // movz w7, #45
    a64_emit(code, 0x39000027);            // strb w7, [x1]
    a64_emit(code, 0x9100C3E2);            // add x2, sp, #48
    a64_emit(code, 0xCB010042);            // sub x2, x2, x1（长度）
    let i2s_lo = len(code);
    a64_emit(code, 0xD2800008);            // movz x8, #0（回填 scratch 地址）
    let i2s_hi = len(code);
    a64_emit(code, 0xF2A00008);            // movk x8, #0, lsl 16
    push(scratch_patches, [i2s_lo, i2s_hi]);
    a64_emit(code, 0xF9400109);            // ldr x9, [x8]（bump）
    a64_emit(code, 0xF9000122);            // str x2, [x9]（长度）
    a64_emit(code, 0x9100212A);            // add x10, x9, #8（目标）
    a64_emit(code, 0xD280000B);            // mov x11, #0
    a64_emit(code, 0xEB02017F);            // cmp x11, x2
    a64_emit(code, 0x540000AA);            // b.ge .copied
    a64_emit(code, 0x386B682C);            // ldrb w12, [x1, x11]
    a64_emit(code, 0x382B694C);            // strb w12, [x10, x11]
    a64_emit(code, 0x9100056B);            // add x11, x11, #1
    a64_emit(code, 0x17FFFFFB);            // b .copy
    a64_emit(code, 0x8B02014D);            // add x13, x10, x2
    a64_emit(code, 0x91001DAD);            // add x13, x13, #7
    a64_emit(code, 0x927DF1AD);            // and x13, x13, #-8（8 字节对齐）
    a64_emit(code, 0xF900010D);            // str x13, [x8]（推进 bump）
    a64_emit(code, 0xB2400120);            // orr x0, x9, #1（带标签）
    a64_emit(code, 0x9100C3FF);            // add sp, sp, #48
    a64_emit(code, 0xD65F03C0);            // ret
    // 回填助手调用与函数调用
    var i = 0;
    while i < len(helper_fixups) {
        let hf = get(helper_fixups, i);
        let off = get(hf, 0);
        var target = helper_str;
        if get(hf, 1) == 1 { target = helper_int; }
        else if get(hf, 1) == 2 { target = helper_concat; }
        else if get(hf, 1) == 3 { target = helper_i2s; }
        var hd = (target - off) / 4;
        if hd < 0 { hd = hd + 67108864; }
        a64_patch_word(code, off, 0x94000000 + hd);
        i = i + 1;
    }
    i = 0;
    while i < len(call_fixups) {
        let cf = get(call_fixups, i);
        let off = get(cf, 0);
        let target = get(func_offsets, get(cf, 1));
        var d = (target - off) / 4;
        if d < 0 { d = d + 67108864; }
        a64_patch_word(code, off, 0x94000000 + d);
        i = i + 1;
    }
    // 字符串常量放到代码之后（8 字节对齐），并回填带标签的地址
    let data = bytes_of("");
    let data_start = 120 + len(code);
    i = 0;
    while i < len(str_fixups) {
        let fx = get(str_fixups, i);
        let idx = get(fx, 2);
        let text = get(get(consts, idx), "text");
        let sbytes = bytes_of(text);
        while (data_start + len(data)) % 8 != 0 {
            push(data, 0);
        }
        let addr = 0x400000 + data_start + len(data);
        write_integer(data, len(sbytes), 8);
        var j = 0;
        while j < len(sbytes) {
            push(data, get(sbytes, j));
            j = j + 1;
        }
        let tagged = addr + 1;
        a64_patch_word(code, get(fx, 0), 0xD2800000 + (tagged % 65536) * 32);
        a64_patch_word(code, get(fx, 1), 0xF2A00000 + ((tagged / 65536) % 65536) * 32);
        i = i + 1;
    }
    // 换行字节
    let nl_addr = 0x400000 + data_start + len(data);
    push(data, 10);
    i = 0;
    while i < len(newline_patches) {
        let np = get(newline_patches, i);
        a64_patch_word(code, get(np, 0), 0xD2800000 + (nl_addr % 65536) * 32 + 1);
        a64_patch_word(code, get(np, 1), 0xF2A00000 + ((nl_addr / 65536) % 65536) * 32 + 1);
        i = i + 1;
    }
    // scratch 区：字符串拼接/整数转字符串的 bump 分配区（8 字节对齐，4 KiB）
    while (data_start + len(data)) % 8 != 0 {
        push(data, 0);
    }
    let scratch_addr = 0x400000 + data_start + len(data);
    var si = 0;
    while si < 4096 {
        push(data, 0);
        si = si + 1;
    }
    i = 0;
    while i < len(scratch_patches) {
        let sp = get(scratch_patches, i);
        a64_patch_word(code, get(sp, 0), 0xD2800000 + (scratch_addr % 65536) * 32 + 8);
        a64_patch_word(code, get(sp, 1), 0xF2A00000 + ((scratch_addr / 65536) % 65536) * 32 + 8);
        i = i + 1;
    }
    var k = 0;
    while k < len(data) {
        push(code, get(data, k));
        k = k + 1;
    }
    return wrap_elf_aarch64(code);
}

// 带 extern 符号的动态链接映像：PT_INTERP + 第二段 PT_LOAD（GOT 槽 + .dynstr/.dynsym/.rela/.dynamic）。
fn wrap_elf_image_dynamic(code: bytes, externs: list) -> bytes {
    let code_base = 344;
    let code_len = len(code);
    let interp = "/lib64/ld-linux-x86-64.so.2";
    let interp_len = len(interp) + 1;
    let interp_off = code_base + code_len;
    var data_off = interp_off + interp_len;
    while data_off % 16 != 0 { data_off = data_off + 1; }
    let slot_count = len(externs);

    // 1) GOT 槽（每个 extern 8 字节，动态链接器回填函数地址）
    let data = bytes_of("");
    var i = 0;
    var k = 0;
    while i < slot_count {
        k = 0;
        while k < 8 { push(data, 0); k = k + 1; }
        i = i + 1;
    }

    // 2) 动态字符串表
    let dynstr = bytes_of("");
    push(dynstr, 0);
    let libc_pos = len(dynstr);
    append_bytes(dynstr, bytes_of("libc.so.6"));
    push(dynstr, 0);
    let name_pos = [];
    i = 0;
    while i < slot_count {
        push(name_pos, len(dynstr));
        append_bytes(dynstr, bytes_of(get(externs, i)));
        push(dynstr, 0);
        i = i + 1;
    }
    let dynstr_off = len(data);
    append_bytes(data, dynstr);

    // 3) 动态符号表
    while len(data) % 8 != 0 { push(data, 0); }
    let dynsym_off = len(data);
    k = 0;
    while k < 24 { push(data, 0); k = k + 1; }
    i = 0;
    while i < slot_count {
        write_integer(data, get(name_pos, i), 4);
        push(data, 18);
        k = 0;
        while k < 19 { push(data, 0); k = k + 1; }
        i = i + 1;
    }
    let sym_count = slot_count + 1;

    // 4) 哈希表（占位，仅满足动态链接器结构检查）
    while len(data) % 8 != 0 { push(data, 0); }
    let hash_off = len(data);
    write_integer(data, 1, 4);
    write_integer(data, sym_count, 4);
    write_integer(data, 0, 4);
    i = 0;
    while i < sym_count { write_integer(data, 0, 4); i = i + 1; }

    // 5) 重定位表：每个 GOT 槽一个 R_X86_64_JUMP_SLOT
    while len(data) % 8 != 0 { push(data, 0); }
    let rela_off = len(data);
    i = 0;
    while i < slot_count {
        write_integer(data, data_off + i * 8, 8);
        write_integer(data, ((i + 1) * 4294967296) + 7, 8);
        write_integer(data, 0, 8);
        i = i + 1;
    }
    let rela_len = slot_count * 24;

    // 6) 动态段
    while len(data) % 8 != 0 { push(data, 0); }
    let dyn_off = len(data);
    let entries = [
        [1, libc_pos], [5, data_off + dynstr_off], [6, data_off + dynsym_off],
        [10, len(dynstr)], [11, 24], [4, data_off + hash_off],
        [23, data_off + rela_off], [2, rela_len], [20, 7],
        [7, data_off + rela_off], [8, rela_len], [9, 24],
        [0x6ffffffb, 1], [0, 0]
    ];
    var ei = 0;
    while ei < len(entries) {
        let e = get(entries, ei);
        write_integer(data, get(e, 0), 8);
        write_integer(data, get(e, 1), 8);
        ei = ei + 1;
    }
    let dyn_len = len(entries) * 16;
    let data_len = len(data);

    let out = bytes_of("");
    for b in [127, 69, 76, 70, 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0] { push(out, b); }
    write_integer(out, 3, 2);
    write_integer(out, 62, 2);
    write_integer(out, 1, 4);
    write_integer(out, code_base, 8);
    write_integer(out, 64, 8);
    write_integer(out, 0, 8);
    write_integer(out, 0, 4);
    write_integer(out, 64, 2);
    write_integer(out, 56, 2);
    write_integer(out, 5, 2);
    write_integer(out, 0, 2);
    write_integer(out, 0, 2);
    write_integer(out, 0, 2);

    var text_filesz = interp_off + interp_len;
    var text_memsz = text_filesz;
    while text_memsz % 4096 != 0 { text_memsz = text_memsz + 1; }
    var data_memsz = data_len;
    while data_memsz % 4096 != 0 { data_memsz = data_memsz + 1; }
    write_program_header(out, 6, 4, 64, 64, 280, 280, 8);
    write_program_header(out, 1, 5, 0, 0, text_filesz, text_memsz, 4096);
    write_program_header(out, 1, 6, data_off, data_off, data_len, data_memsz, 4096);
    write_program_header(out, 3, 4, interp_off, interp_off, interp_len, interp_len, 1);
    write_program_header(out, 2, 6, data_off + dyn_off, data_off + dyn_off, dyn_len, dyn_len, 8);

    i = 0;
    while i < code_len { push(out, get(code, i)); i = i + 1; }
    append_bytes(out, bytes_of(interp));
    push(out, 0);
    while len(out) < data_off { push(out, 0); }
    append_bytes(out, data);
    return out;
}

// x86-64 原生后端支持整数、布尔值、字符串和局部量。
fn emit_bytes(code: bytes, sequence: list) -> unit {
    for b in sequence { push(code, b); }
}

fn read_operand(code: bytes, start: int, count: int) -> int {
    var n = 0;
    var i = count;
    while i > 0 { i = i - 1; n = n * 256 + get(code, start + i); }
    return n;
}

fn patch_branch(code: bytes, pos: int, target: int) -> unit {
    var v = target - pos - 4;
    if v < -2147483648 || v > 2147483647 { panic("relative jump out of range"); }
    var i = 0;
    while i < 4 {
        var b = v % 256;
        if b < 0 { b = b + 256; }
        set(code, pos + i, b);
        v = (v - b) / 256;
        i = i + 1;
    }
}

fn emit_branch(code: bytes, prefix: list) -> int {
    emit_bytes(code, prefix);
    let pos = len(code);
    write_integer(code, 0, 4);
    return pos;
}

// 字面量标记仅用于识别映射字段，运行时仍使用普通字符串。
fn base_type(kind: str) -> str {
    if starts_with(kind, "s#") { return "str"; }
    if starts_with(kind, "i#") { return "int"; }
    if starts_with(kind, "@") {
        let settled = get(list_binding, slice(kind, 1, len(kind)));
        if settled != "" { return base_type(settled); }
        return kind;
    }
    if starts_with(kind, "record:") {
        return "record:" + str(root_record(int(slice(kind, 7, len(kind)))));
    }
    if starts_with(kind, "list:") || starts_with(kind, "map:") {
        let length = 4;
        if starts_with(kind, "list:") {
            return "list:" + base_type(slice(kind, 5, len(kind)));
        }
        return "map:" + base_type(slice(kind, length, len(kind)));
    }
    return kind;
}

fn get_original_type(stack: list) -> str {
    if len(stack) == 0 { panic("native compilation operand stack underflow"); }
    return pop(stack);
}

fn take_type(stack: list, expected: str) -> str {
    let actual = base_type(get_original_type(stack));
    if expected != "any" { return merge_types(actual, expected); }
    return actual;
}

fn record_field_types_equal(a: list, b: list) -> bool {
    if len(a) != len(b) { return false; }
    var i = 0;
    while i < len(a) {
        if get(a, i) != get(b, i) { return false; }
        i = i + 1;
    }
    return true;
}

fn map_value_types_equal(a: map, b: map) -> bool {
    if len(a) != len(b) { return false; }
    let field_name_table: list = keys(a);
    for name in field_name_table {
        if !has(b, name) || get(a, name) != get(b, name) { return false; }
    }
    return true;
}

fn normalize_stack(stack: list) -> list {
    let result = [];
    for kind in stack { push(result, base_type(kind)); }
    return result;
}

var merge_context = "normal";

fn merge_type_tables(left: list, right: list) -> list {
    if len(left) != len(right) { panic("type table length mismatch"); }
    let result = [];
    var i = 0;
    let old_context = merge_context;
    merge_context = old_context + " params";
    while i < len(left) {
        push(result, merge_types(get(left, i), get(right, i)));
        i = i + 1;
    }
    merge_context = old_context;
    return result;
}

// 哨兵记录固定元素类型为 map；编号 0 不分配给源码记录。
let record_type = [{"": ""}];
let record_parent = [0];
let open_record = {};
let tuple_type = [];
let analysis_chain = [];

fn root_record(id: int) -> int {
    var i = id;
    while get(record_parent, i) != i { i = get(record_parent, i); }
    return i;
}

// 同一类记录可以在初始化后补充字段。合并后已有别名也指向合并后的字段表。
fn merge_types(left: str, right: str) -> str {
    let a = base_type(left);
    let b = base_type(right);
    if a == "" { return b; }
    if b == "" { return a; }
    if a == "any" { return b; }
    if b == "any" { return a; }
    if a == b { return a; }
    if starts_with(a, "@") {
        set(list_binding, slice(a, 1, len(a)), b);
        return b;
    }
    if starts_with(b, "@") {
        set(list_binding, slice(b, 1, len(b)), a);
        return a;
    }
    if starts_with(a, "record:") && starts_with(b, "record:") {
        let ai = int(slice(a, 7, len(a)));
        let bi = int(slice(b, 7, len(b)));
        if ai < 0 || ai >= len(record_type) || bi < 0 || bi >= len(record_type) {
            panic("record type id out of bounds: " + str(ai) + " and " + str(bi));
        }
        let af: map = get(record_type, ai);
        let bf: map = get(record_type, bi);
        set(record_parent, bi, ai);
        if has(open_record, str(ai)) || has(open_record, str(bi)) { set(open_record, str(ai), true); }
        let field_name_table: list = keys(bf);
        for k in field_name_table {
            if has(af, k) {
                merge_context = "record field " + k + "，record:" + str(ai) + " and record:" + str(bi);
                set(af, k, merge_types(get(af, k), get(bf, k)));
                merge_context = "normal";
            }
            else { set(af, k, get(bf, k)); }
        }
        return a;
    }
    if starts_with(a, "tuple:") && starts_with(b, "tuple:") {
        let ai = int(slice(a, 6, len(a)));
        let bi = int(slice(b, 6, len(b)));
        let af = get(tuple_type, ai);
        let bf = get(tuple_type, bi);
        if len(af) != len(bf) { panic("tuple field count mismatch"); }
        var i = 0;
        while i < len(af) {
            let kind = merge_types(get(af, i), get(bf, i));
            set(af, i, kind);
            set(bf, i, kind);
            i = i + 1;
        }
        return a;
    }
    if starts_with(a, "list:") && starts_with(b, "list:") {
        return "list:" + merge_element_types(slice(a, 5, len(a)), slice(b, 5, len(b)));
    }
    if starts_with(a, "map:") && starts_with(b, "map:") {
        return "map:" + merge_element_types(slice(a, 4, len(a)), slice(b, 4, len(b)));
    }
    panic("type mismatch: " + a + " and " + b + ", at " + merge_context);
    return "";
}

fn is_map_type(kind: str) -> bool {
    return starts_with(kind, "map:") || starts_with(kind, "record:");
}fn is_list_type(kind: str) -> bool {
    return starts_with(kind, "list:") || starts_with(kind, "tuple:");
}

fn tuple_type(field: list) -> str {
    var i = 0;
    while i < len(tuple_type) {
        if record_field_types_equal(get(tuple_type, i), field) { return "tuple:" + str(i); }
        i = i + 1;
    }
    push(tuple_type, field);
    return "tuple:" + str(i);
}

// option/result 用二元组 (tag, payload) 表示，取其中的载荷类型。
fn option_payload(kind: str) -> str {
    if starts_with(kind, "tuple:") {
        let f = get(tuple_type, int(slice(kind, 6, len(kind))));
        if len(f) >= 2 { return get(f, 1); }
    }
    return "any";
}

fn tuple_field_type(kind: str, key: str, consts: list) -> list {
    if !starts_with(key, "i#") { panic("heterogeneous list requires a literal integer index"); }
    let field = get(tuple_type, int(slice(kind, 6, len(kind))));
    let index = get(get(consts, int(slice(key, 2, len(key)))), "integer");
    if index < 0 || index >= len(field) { panic("heterogeneous list index out of bounds"); }
    return [field, index];
}

fn read_list_type(kind: str, key: str, consts: list) -> str {
    if starts_with(kind, "tuple:") {
        let item = tuple_field_type(kind, key, consts);
        return get(get(item, 0), get(item, 1));
    }
    return list_element_type(kind);
}

fn write_list_type(kind: str, key: str, value_kind: str, consts: list) -> unit {
    if starts_with(kind, "tuple:") {
        merge_types(read_list_type(kind, key, consts), value_kind);
    } else { bind_list_element_type(kind, value_kind); }
}

// 相同字段与类型的记录共用类型编号。
fn record_type(field: map) -> str {
    var i = 0;
    while i < len(record_type) {
        if root_record(i) == i && map_value_types_equal(get(record_type, i), field) { return "record:" + str(i); }
        i = i + 1;
    }
    push(record_type, field);
    push(record_parent, i);
    return "record:" + str(i);
}

fn new_open_record_type() -> str {
    let kind = record_type({"__rulang_open_record_type_marker__": "str"});
    set(open_record, slice(kind, 7, len(kind)), true);
    return kind;
}

fn field_table(kind: str) -> map {
    return get(record_type, root_record(int(slice(kind, 7, len(kind)))));
}

fn field_name(key: str, consts: list) -> str {
    if !starts_with(key, "s#") { panic("heterogeneous map requires a literal string field name"); }
    return get(get(consts, int(slice(key, 2, len(key)))), "text");
}

fn read_map_type(kind: str, key: str, consts: list) -> str {
    if starts_with(kind, "record:") {
        let field = field_name(key, consts);
        let table = field_table(kind);
        if !has(table, field) {
            let id = str(root_record(int(slice(kind, 7, len(kind)))));
            if !has(open_record, id) { panic("record is missing field " + field); }
            set(table, field, new_type_variable());
        }
        return get(table, field);
    }
    return map_value_type(kind);
}

fn write_map_type(kind: str, key: str, value_kind: str, consts: list) -> unit {
    if starts_with(kind, "record:") {
        let name = field_name(key, consts);
        let table = field_table(kind);
        if has(table, name) { set(table, name, merge_types(get(table, name), value_kind)); }
        else { set(table, name, value_kind); }
    } else { bind_map_value_type(kind, value_kind); }
}

// 空列表在首次写入时确定元素类型，别名共享同一个类型变量。
let list_binding = {};

fn new_type_variable() -> str {
    let id = str(len(list_binding));
    set(list_binding, id, "");
    return "@" + id;
}

fn new_empty_list_type() -> str {
    return "list:" + new_type_variable();
}

fn list_element_type(kind: str) -> str {
    let actual = base_type(kind);
    if starts_with(actual, "@") {
        let list_kind = new_empty_list_type();
        merge_types(actual, list_kind);
        return list_element_type(list_kind);
    }
    if actual != kind { return list_element_type(actual); }
    if kind == "list" { return "any"; }
    if !starts_with(kind, "list:") { panic("expected list, got " + kind); }
    let element = slice(kind, 5, len(kind));
    if starts_with(element, "@") {
        let settled = get(list_binding, slice(element, 1, len(element)));
        if settled == "" { return element; }
        return base_type(settled);
    }
    return element;
}

fn bind_list_element_type(kind: str, element: str) -> unit {
    if starts_with(kind, "list:") {
        let direct = slice(kind, 5, len(kind));
        if starts_with(direct, "@") {
            let id = slice(direct, 1, len(direct));
            let settled = get(list_binding, id);
            if settled == "" { set(list_binding, id, element); return; }
            set(list_binding, id, merge_element_types(settled, element));
            return;
        }
    }
    let actual = base_type(kind);
    if starts_with(actual, "@") {
        let list_kind = new_empty_list_type();
        merge_types(actual, list_kind);
        bind_list_element_type(list_kind, element);
        return;
    }
    if actual != kind { bind_list_element_type(actual, element); return; }
    if kind == "list" { return; }
    if !starts_with(kind, "list:") { panic("expected list"); }
    let name = slice(kind, 5, len(kind));
    if starts_with(name, "@") {
        let id = slice(name, 1, len(name));
        let settled = get(list_binding, id);
        if settled == "" { set(list_binding, id, element); return; }
        set(list_binding, id, merge_element_types(settled, element));
    } else { merge_element_types(name, element); }
}

// 容器元素类型合并：类型不同的元素统一升为动态 any（装箱存储）。
fn merge_element_types(left: str, right: str) -> str {
    if left == "" { return right; }
    if right == "" { return left; }
    if left == right { return left; }
    if left == "any" || right == "any" { return "any"; }
    if starts_with(left, "list:") && starts_with(right, "list:") { return merge_types(left, right); }
    if starts_with(left, "map:") && starts_with(right, "map:") { return merge_types(left, right); }
    if starts_with(left, "tuple:") && starts_with(right, "tuple:") { return merge_types(left, right); }
    if starts_with(left, "record:") && starts_with(right, "record:") { return merge_types(left, right); }
    if starts_with(left, "@") || starts_with(right, "@") { return merge_types(left, right); }
    return "any";
}

// 容器的元素类型是否为动态 any（装箱存储）。
fn container_elem_is_any(kind: str) -> bool {
    if starts_with(kind, "list:") { return list_element_type(kind) == "any"; }
    if starts_with(kind, "map:") { return map_value_type(kind) == "any"; }
    return false;
}

fn new_empty_map_type() -> str {
    let kind = new_empty_list_type();
    return "map:" + slice(kind, 5, len(kind));
}

fn map_value_type(kind: str) -> str {
    if kind == "map" { return "any"; }
    if !starts_with(kind, "map:") { panic("expected map, got " + kind); }
    return list_element_type("list:" + slice(kind, 4, len(kind)));
}

fn bind_map_value_type(kind: str, value_kind: str) -> unit {
    if kind == "map" { return; }
    if !starts_with(kind, "map:") { panic("expected map, got " + kind); }
    bind_list_element_type("list:" + slice(kind, 4, len(kind)), value_kind);
}

// 识别 `type_of(x) == "kind"` 形式的类型守卫，返回 {slot, kind}；未匹配时 slot 为 -1。
// 只匹配紧邻条件跳转的四条指令：op 2 (变量) / op 27 (type_of) / op 1 (常量) / op 14 (==)。
fn detect_type_guard(code: bytes, consts: list, pc: int) -> map {
    let miss = {"slot": -1, "kind": ""};
    if pc < 4 { return miss; }
    let eq_off = (pc - 1) * 16;
    if get(code, eq_off) != 14 { return miss; }
    let const_off = (pc - 2) * 16;
    if get(code, const_off) != 1 { return miss; }
    let record = get(consts, read_operand(code, const_off + 4, 4));
    if get(record, "tag") != 2 { return miss; }
    let kind_text = get(record, "text");
    let call_off = (pc - 3) * 16;
    if get(code, call_off) != 27 { return miss; }
    if read_operand(code, call_off + 8, 4) != 1 { return miss; }
    let name_text = get(get(consts, read_operand(code, call_off + 4, 4)), "text");
    if name_text != "type_of" && name_text != "std::core::type_of" { return miss; }
    let var_off = (pc - 4) * 16;
    if get(code, var_off) != 2 { return miss; }
    let slot = read_operand(code, var_off + 2, 2);
    if kind_text == "int" || kind_text == "bool" || kind_text == "str" || kind_text == "bytes" {
        return {"slot": slot, "kind": kind_text};
    }
    if kind_text == "list" { return {"slot": slot, "kind": "list:any"}; }
    if kind_text == "map" { return {"slot": slot, "kind": "map:any"}; }
    return miss;
}

// 把 [pc+1, limit) 区间的槽位窄化类型登记到按 pc 索引的窄化表中。
fn record_narrowing(narrowing: map, start: int, limit: int, slot: str, kind: str) -> unit {
    var index = start;
    while index < limit {
        let key = str(index);
        if has(narrowing, key) { set(get(narrowing, key), slot, kind); }
        else {
            let entry = {};
            set(entry, slot, kind);
            set(narrowing, key, entry);
        }
        index = index + 1;
    }
}

// 每个控制流入口必须具有相同的栈类型。局部槽与函数参数限定为整数。

#[needs(env, fs, mmio, net, rand, task, time)]
fn analyze_function(program: map, id: int, global_types: map, signatures: map, param_types: list) -> map {
    let f = get(get(program, "funcs"), id);
    push(analysis_chain, get(f, "name"));
    let code = get(f, "code");
    let consts = get(program, "consts");
    let index_table = get(program, "index");
    let slot_type = {};
    var param_index = 0;
    while param_index < len(param_types) {
        set(slot_type, str(param_index), get(param_types, param_index));
        param_index = param_index + 1;
    }
    let pending = [[0, []]];
    let visited = {};
    let narrowing = {};
    var return_type = "";
    while len(pending) > 0 {
        let state = pop(pending);
        let pc = get(state, 0);
        let stack: list = get(state, 1);
        let key = str(pc);
        if has(visited, key) {
            merge_context = "function " + get(f, "name") + " control flow pc=" + str(pc);
            merge_type_tables(normalize_stack(get(visited, key)), normalize_stack(stack));
            continue;
        }
        if pc < 0 || pc >= len(code) / 16 { panic("bytecode jump out of bounds"); }
        set(visited, key, slice(stack, 0, len(stack)));
        let off = pc * 16;
        let op = get(code, off);
        merge_context = "analyze function " + get(f, "name") + " pc=" + str(pc) + " op=" + str(op);
        let a = read_operand(code, off + 2, 2);
        let b = read_operand(code, off + 4, 4);
        let c = read_operand(code, off + 8, 4);
        if op == 0 { }
        else if op == 1 {
            let tag = get(get(consts, b), "tag");
            var kind = "int";
            if tag == 1 { kind = "bool"; }
            else if tag == 2 { kind = "str"; }
            else if tag == 3 { kind = "bytes"; }
            if kind != "int" && kind != "bool" && kind != "str" { panic("native backend does not support this constant type " + kind); }
            if kind == "str" { push(stack, "s#" + str(b)); }
            else if kind == "int" { push(stack, "i#" + str(b)); }
            else { push(stack, kind); }
        }
        else if op == 2 {
            if a >= get(f, "locals") { panic("local slot out of bounds"); }
            if !has(slot_type, str(a)) { panic("local slot is not initialized"); }
            var loaded_kind = get(slot_type, str(a));
            if has(narrowing, key) && has(get(narrowing, key), str(a)) {
                loaded_kind = get(get(narrowing, key), str(a));
            }
            push(stack, loaded_kind);
        }
        else if op == 3 {
            if a >= get(f, "locals") { panic("local slot out of bounds"); }
            let kind = take_type(stack, "any");
            if kind == "unit" { panic("local slot does not support unit"); }
            if has(slot_type, str(a)) { set(slot_type, str(a), merge_types(get(slot_type, str(a)), kind)); }
            else { set(slot_type, str(a), kind); }
        }
        else if op == 4 {
            let name = get(get(consts, b), "text");
            if !has(global_types, name) { panic("global variable is not initialized " + name); }
            push(stack, get(global_types, name));
        }
        else if op == 5 {
            let name = get(get(consts, b), "text");
            let kind = take_type(stack, "any");
            if kind == "unit" { panic("global variable does not support unit"); }
            if has(global_types, name) { set(global_types, name, merge_types(get(global_types, name), kind)); }
            else { set(global_types, name, kind); }
        }
        else if op == 6 || op == 36 { take_type(stack, "any"); }
        else if op == 37 || op == 38 || op == 39 { }
        else if op == 7 {
            let kind = get_original_type(stack);
            push(stack, kind); push(stack, kind);
        }
        else if op == 8 {
            let right = take_type(stack, "any");
            let left = take_type(stack, "any");
            if left == "any" || right == "any" {
                push(stack, "any");
            } else if left == "str" || right == "str" {
                if (left != "str" && left != "int" && left != "bool" && !starts_with(left, "@"))
                    || (right != "str" && right != "int" && right != "bool" && !starts_with(right, "@")) {
                    panic("string concatenation does not support " + left + " and " + right + ", at " + merge_context);
                }
                push(stack, "str");
            } else {
                merge_types(left, "int");
                merge_types(right, "int");
                push(stack, "int");
            }
        }
        else if op >= 9 && op <= 12 {
            let right = take_type(stack, "any");
            let left = take_type(stack, "any");
            if left == "any" || right == "any" { push(stack, "any"); }
            else {
                merge_types(left, "int");
                merge_types(right, "int");
                push(stack, "int");
            }
        }
        else if op == 13 {
            let operand = take_type(stack, "any");
            if operand == "any" { push(stack, "any"); }
            else { push(stack, "int"); }
        }
        else if op == 14 || op == 15 {
            let right = take_type(stack, "any");
            let left = take_type(stack, "any");
            if left == "any" || right == "any" { push(stack, "bool"); }
            else {
                if right != "int" && right != "bool" && right != "str" && !starts_with(right, "@") { panic("native backend does not support comparison: " + right + ", at " + merge_context); }
                merge_types(left, right);
                push(stack, "bool");
            }
        }
        else if op >= 16 && op <= 19 {
            let right = take_type(stack, "any");
            let left = take_type(stack, "any");
            if left == "any" || right == "any" { push(stack, "bool"); }
            else {
                if right != "int" && right != "str" && !starts_with(right, "@") { panic("ordered comparison requires int or str"); }
                merge_types(left, right);
                push(stack, "bool");
            }
        }
        else if op == 20 { take_type(stack, "bool"); push(stack, "bool"); }
        else if op == 21 {
            let key_original = get_original_type(stack);
            let key_kind = base_type(key_original);
            var container = take_type(stack, "any");
            if starts_with(container, "@") && starts_with(key_original, "s#") {
                merge_types(container, new_open_record_type());
                container = base_type(container);
            }
            if is_map_type(container) {
                merge_types(key_kind, "str");
                push(stack, read_map_type(container, key_original, consts));
            } else if container == "bytes" {
                merge_types(key_kind, "int");
                push(stack, "int");
            } else if container == "any" {
                // 动态 any 容器：运行时按标签分派（列表/字符串/字节用整数下标，映射用字符串键）。
                if key_kind != "int" && key_kind != "str" && key_kind != "any" {
                    panic("dynamic index key must be int or str, got " + key_kind + ", at " + merge_context);
                }
                push(stack, "any");
            } else {
                merge_types(key_kind, "int");
                push(stack, read_list_type(container, key_original, consts));
            }
        }
        else if op == 22 {
            let value_kind = take_type(stack, "any");
            let key_original = get_original_type(stack);
            let key_kind = base_type(key_original);
            let container_raw = get_original_type(stack);
            var container = base_type(container_raw);
            if starts_with(container, "@") && starts_with(key_original, "s#") {
                merge_types(container, new_open_record_type());
                container = base_type(container);
            }
            if is_map_type(container) {
                merge_types(key_kind, "str");
                merge_context = "map field write";
                write_map_type(container_raw, key_original, value_kind, consts);
                merge_context = "normal";
            } else if container == "bytes" {
                merge_types(key_kind, "int"); merge_types(value_kind, "int");
            } else if container == "any" {
                if key_kind != "int" && key_kind != "str" && key_kind != "any" {
                    panic("dynamic index-set key must be int or str, got " + key_kind + ", at " + merge_context);
                }
            } else {
                merge_types(key_kind, "int");
                write_list_type(container_raw, key_original, value_kind, consts);
            }
            push(stack, value_kind);
        }
        else if op == 23 {
            let kind = take_type(stack, "any");
            if !is_list_type(kind) && !is_map_type(kind) && kind != "str" && kind != "bytes" && kind != "any" && !starts_with(kind, "@") { panic("len does not support " + kind + ", at " + merge_context); }
            push(stack, "int");
        }
        else if op == 24 {
            push(pending, [b, stack]);
            continue;
        }
        else if op == 25 || op == 26 {
            take_type(stack, "bool");
            if op == 25 {
                let guard = detect_type_guard(code, consts, pc);
                if get(guard, "slot") >= 0 {
                    let guard_slot = get(guard, "slot");
                    var reassigned = false;
                    var cursor = pc + 1;
                    while cursor < b {
                        if get(code, cursor * 16) == 3 && read_operand(code, cursor * 16 + 2, 2) == guard_slot { reassigned = true; }
                        cursor = cursor + 1;
                    }
                    if !reassigned { record_narrowing(narrowing, pc + 1, b, str(guard_slot), get(guard, "kind")); }
                }
            }
            push(pending, [b, slice(stack, 0, len(stack))]);
        }
        else if op == 27 {
            let name = get(get(consts, b), "text");
            merge_context = "analyze call: " + name + ", function " + get(f, "name") + " pc=" + str(pc);
            if has(index_table, name) {
                let target = get(index_table, name);
                if target == get(program, "entry") { panic("native entry cannot be called as a normal function"); }
                if c != get(get(get(program, "funcs"), target), "params") { panic("function argument count mismatch"); }
                let formal_params = [];
                var i = c;
                while i > 0 { push(formal_params, ""); i = i - 1; }
                i = c;
                while i > 0 { i = i - 1; set(formal_params, i, take_type(stack, "any")); }
                push(stack, infer_types(program, target, global_types, signatures, join(formal_params, "|")));
            } else if name == "abs" || name == "std::math::abs" {
                if c != 1 { panic("abs expects one argument"); }
                take_type(stack, "int");
                push(stack, "int");
            } else if name == "min" || name == "std::math::min" || name == "max" || name == "std::math::max" {
                if c != 2 { panic("min/max expect two arguments"); }
                take_type(stack, "int"); take_type(stack, "int");
                push(stack, "int");
            } else if name == "clamp" || name == "std::math::clamp" {
                if c != 3 { panic("clamp expects three arguments"); }
                take_type(stack, "int"); take_type(stack, "int"); take_type(stack, "int");
                push(stack, "int");
            } else if name == "pow" || name == "std::math::pow" {
                if c != 2 { panic("pow expects two arguments"); }
                take_type(stack, "int"); take_type(stack, "int");
                push(stack, "int");
            } else if name == "gcd" || name == "std::math::gcd" {
                if c != 2 { panic("gcd expects two arguments"); }
                take_type(stack, "int"); take_type(stack, "int");
                push(stack, "int");
            } else if name == "sqrt" || name == "std::math::sqrt" {
                if c != 1 { panic("sqrt expects one argument"); }
                take_type(stack, "int");
                push(stack, "int");
            } else if name == "len" || name == "std::str::len" {
                if c != 1 { panic("len expects one argument"); }
                let kind = take_type(stack, "any");
                if kind != "str" && kind != "bytes" && kind != "any" && !is_list_type(kind) && !is_map_type(kind) && !starts_with(kind, "@") { panic("len does not support " + kind + ", at " + merge_context); }
                push(stack, "int");
            } else if name == "get" || name == "std::core::get" || name == "std::bytes::get" {
                if c != 2 { panic("get expects two arguments"); }
                let key_original = get_original_type(stack);
                let key_kind = base_type(key_original);
                var container = take_type(stack, "any");
                if starts_with(container, "@") && starts_with(key_original, "s#") {
                    merge_types(container, new_open_record_type());
                    container = base_type(container);
                }
                merge_context = "analyze get: container=" + container + ", key=" + key_original + ", key type=" + key_kind + ", fn=" + get(f, "name") + ", pc=" + str(pc);
                if is_map_type(container) {
                    merge_types(key_kind, "str");
                    push(stack, read_map_type(container, key_original, consts));
                    merge_context = "normal";
                } else if container == "bytes" {
                    merge_types(key_kind, "int");
                    push(stack, "int");
                } else if container == "any" {
                    if key_kind != "int" && key_kind != "str" && key_kind != "any" { panic("dynamic get key must be int or str, got " + key_kind + ", at " + merge_context); }
                    push(stack, "any");
                } else {
                    merge_types(key_kind, "int");
                    push(stack, read_list_type(container, key_original, consts));
                }
            } else if name == "set" || name == "std::core::set" || name == "std::bytes::set" {
                if c != 3 { panic("set expects three arguments"); }
                let value_kind = take_type(stack, "any");
                let key_original = get_original_type(stack);
                let key_kind = base_type(key_original);
                let container_raw = get_original_type(stack);
                let container = base_type(container_raw);
                if is_map_type(container) {
                    merge_types(key_kind, "str");
                    merge_context = "map field write";
                    write_map_type(container_raw, key_original, value_kind, consts);
                    merge_context = "normal";
                } else if container == "bytes" {
                    merge_types(key_kind, "int"); merge_types(value_kind, "int");
                } else if container == "any" {
                    if key_kind != "int" && key_kind != "str" && key_kind != "any" { panic("dynamic set key must be int or str, got " + key_kind + ", at " + merge_context); }
                } else {
                    merge_types(key_kind, "int");
                    write_list_type(container_raw, key_original, value_kind, consts);
                }
                push(stack, "unit");
            } else if name == "has" || name == "std::core::has" {
                if c != 2 { panic("has expects two arguments"); }
                take_type(stack, "str");
                let container = take_type(stack, "any");
                if starts_with(container, "@") { merge_types(container, new_empty_map_type()); }
                else if !is_map_type(container) && container != "any" { panic("has expects map, got " + container + ", at " + merge_context); }
                push(stack, "bool");
            } else if name == "del" || name == "std::core::del" {
                if c != 2 { panic("del expects two arguments"); }
                take_type(stack, "str");
                let container = take_type(stack, "any");
                if !is_map_type(container) && container != "any" { panic("del expects map, got " + container + ", at " + merge_context); }
                push(stack, "unit");
            } else if name == "keys" || name == "std::core::keys" {
                if c != 1 { panic("keys expects one argument"); }
                let container = take_type(stack, "any");
                if starts_with(container, "@") { merge_types(container, new_empty_map_type()); }
                else if !is_map_type(container) && container != "any" { panic("keys expects map, got " + container); }
                push(stack, "list:str");
            } else if name == "push" || name == "std::core::push" || name == "std::bytes::push" {
                if c != 2 { panic("push expects two arguments"); }
                let value_kind = take_type(stack, "any");
                let container_raw = get_original_type(stack);
                let container = base_type(container_raw);
                if container == "bytes" {
                    if value_kind != "int" { panic("bytes append requires an integer"); }
                } else if container == "any" { }
                else { bind_list_element_type(container_raw, value_kind); }
                push(stack, "unit");
            } else if name == "bytes_of" || name == "std::bytes::from_str" {
                if c != 1 { panic("bytes_of expects one argument"); }
                take_type(stack, "str");
                push(stack, "bytes");
            } else if name == "text_of" || name == "std::bytes::to_str" {
                if c != 1 { panic("text_of expects one argument"); }
                take_type(stack, "bytes");
                push(stack, "str");
            } else if name == "chars" || name == "std::str::chars" {
                if c != 1 { panic("chars expects one argument"); }
                take_type(stack, "str");
                push(stack, "list:str");
            } else if name == "trim" || name == "std::str::trim" {
                if c != 1 { panic("trim expects one argument"); }
                take_type(stack, "str"); push(stack, "str");
            } else if name == "upper" || name == "std::str::upper" {
                if c != 1 { panic("upper expects one argument"); }
                take_type(stack, "str"); push(stack, "str");
            } else if name == "lower" || name == "std::str::lower" {
                if c != 1 { panic("lower expects one argument"); }
                take_type(stack, "str"); push(stack, "str");
            } else if name == "split" || name == "std::str::split" {
                if c != 2 { panic("split expects two arguments"); }
                take_type(stack, "str"); take_type(stack, "str"); push(stack, "list:str");
            } else if name == "join" || name == "std::str::join" {
                if c != 2 { panic("join expects two arguments"); }
                take_type(stack, "str"); take_type(stack, "list:str"); push(stack, "str");
            } else if name == "ord" || name == "std::str::ord" || name == "chr" || name == "std::str::chr" {
                if c != 1 { panic("code point conversion expects one argument"); }
                if name == "ord" || name == "std::str::ord" {
                    take_type(stack, "str"); push(stack, "int");
                } else { take_type(stack, "int"); push(stack, "str"); }
            } else if name == "args" || name == "std::io::args" {
                if c != 0 { panic("args takes no arguments"); }
                push(stack, "list:str");
            } else if name == "exit" || name == "std::io::exit" {
                if c != 1 { panic("exit expects one argument"); }
                take_type(stack, "int");
                push(stack, "unit");
            } else if name == "panic" || name == "std::core::panic" {
                if c != 1 { panic("panic expects one argument"); }
                take_type(stack, "str");
                push(stack, "unit");
            } else if name == "read_file" || name == "std::fs::read_file" || name == "std::fs::read_bytes" {
                if c != 1 { panic("file read expects one argument"); }
                take_type(stack, "str");
                if name == "std::fs::read_bytes" { push(stack, "bytes"); }
                else { push(stack, "str"); }
            } else if name == "file_exists" || name == "std::fs::exists" {
                if c != 1 { panic("file existence check expects one argument"); }
                take_type(stack, "str");
                push(stack, "bool");
            } else if name == "is_dir" || name == "std::fs::is_dir" {
                if c != 1 { panic("is_dir expects one argument"); }
                take_type(stack, "str");
                push(stack, "bool");
            } else if name == "append_file" || name == "std::fs::append_file" {
                if c != 2 { panic("file append expects two arguments"); }
                take_type(stack, "str");
                take_type(stack, "str");
                push(stack, "unit");
            } else if name == "remove_file" || name == "std::fs::remove" {
                if c != 1 { panic("file removal expects one argument"); }
                take_type(stack, "str");
                push(stack, "unit");
            } else if name == "mkdir" || name == "std::fs::mkdir" {
                if c != 1 { panic("directory creation expects one argument"); }
                take_type(stack, "str");
                push(stack, "unit");
            } else if name == "write_file" || name == "std::fs::write_file" || name == "write_bytes" || name == "std::fs::write_bytes" {
                if c != 2 { panic("file write expects two arguments"); }
                if name == "write_bytes" || name == "std::fs::write_bytes" { take_type(stack, "bytes"); }
                else { take_type(stack, "str"); }
                take_type(stack, "str");
                push(stack, "unit");
            } else if name == "replace" || name == "std::str::replace" {
                if c != 3 { panic("replace expects three arguments"); }
                take_type(stack, "str"); take_type(stack, "str"); take_type(stack, "str");
                push(stack, "str");
            } else if name == "find" || name == "std::str::find" || name == "starts_with" || name == "std::str::starts_with"
                || name == "ends_with" || name == "std::str::ends_with" || name == "contains" || name == "std::str::contains" {
                if c != 2 { panic("string find expects two arguments"); }
                take_type(stack, "str"); take_type(stack, "str");
                if name == "find" || name == "std::str::find" { push(stack, "int"); }
                else { push(stack, "bool"); }
            } else if name == "slice" || name == "std::core::slice" || name == "std::bytes::slice" || name == "std::str::slice" {
                if c != 3 { panic("slice expects three arguments"); }
                take_type(stack, "int"); take_type(stack, "int");
                let kind = take_type(stack, "any");
                if kind != "str" && kind != "bytes" && !starts_with(kind, "list:") { panic("slice expects str, bytes, or a homogeneous list"); }
                push(stack, kind);
            } else if name == "std::bytes::concat" || name == "std::core::concat" {
                if c != 2 { panic("concat expects two arguments"); }
                let kind = take_type(stack, "any");
                take_type(stack, kind);
                if kind != "bytes" && !starts_with(kind, "list:") { panic("concat expects bytes or list"); }
                push(stack, kind);
            } else if name == "pop" || name == "std::core::pop" {
                if c != 1 { panic("pop expects one argument"); }
                let pop_kind = take_type(stack, "any");
                if pop_kind == "any" { push(stack, "any"); }
                else { push(stack, list_element_type(pop_kind)); }
            } else if name == "clone" || name == "std::core::clone" {
                if c != 1 { panic("clone expects one argument"); }
                let clone_kind = take_type(stack, "any");
                push(stack, clone_kind);
            } else if name == "type_of" || name == "std::core::type_of" {
                if c != 1 { panic("type_of expects one argument"); }
                take_type(stack, "any");
                push(stack, "str");
            } else if name == "str" || name == "std::core::to_str" {
                if c != 1 { panic("str expects one argument"); }
                let kind = take_type(stack, "any");
                if kind != "int" && kind != "str" && kind != "bool" && kind != "any" && !is_list_type(kind) && !is_map_type(kind) { panic("native str does not support this type"); }
                push(stack, "str");
            } else if name == "int" || name == "std::core::to_int" {
                if c != 1 { panic("int expects one argument"); }
                let kind = take_type(stack, "any");
                if kind != "int" && kind != "str" && kind != "bool" { panic("native int supports only int, str, and bool"); }
                push(stack, "int");
            } else if name == "i8" || name == "std::core::to_i8"
                || name == "i16" || name == "std::core::to_i16"
                || name == "i32" || name == "std::core::to_i32"
                || name == "i64" || name == "std::core::to_i64"
                || name == "u8" || name == "std::core::to_u8"
                || name == "u16" || name == "std::core::to_u16"
                || name == "u32" || name == "std::core::to_u32"
                || name == "u64" || name == "std::core::to_u64" {
                if c != 1 { panic("width conversion expects one argument"); }
                take_type(stack, "any");
                push(stack, "int");
            } else if name == "print" || name == "std::io::print" || name == "println" || name == "std::io::println" {
                if c < 1 { panic("native print/println expect at least one argument"); }
                var arg_index = 0;
                while arg_index < c {
                    let kind = take_type(stack, "any");
                    if kind != "int" && kind != "str" && kind != "bool" && kind != "any" { panic("print/println does not support this type"); }
                    arg_index = arg_index + 1;
                }
                push(stack, "unit");
            } else if name == "std::assert::that" || name == "assert" {
                if c != 1 { panic("assert::that expects one argument"); }
                take_type(stack, "bool");
                push(stack, "unit");
            } else if name == "std::assert::eq" {
                if c != 2 { panic("assert::eq expects two arguments"); }
                let right = take_type(stack, "any");
                take_type(stack, right);
                if right != "int" && right != "bool" && right != "str" { panic("native assert::eq supports only int, bool, and str"); }
                push(stack, "unit");
            } else if name == "std::assert::fail" || name == "assert::fail" {
                if c != 1 { panic("assert::fail expects one argument"); }
                take_type(stack, "str");
                push(stack, "unit");
            } else if name == "std::time::now_ms" || name == "std::time::now_sec" || name == "now_ms" || name == "now_sec" {
                if c != 0 { panic("now_ms/now_sec take no arguments"); }
                push(stack, "int");
            } else if name == "std::time::sleep_ms" || name == "sleep_ms" {
                if c != 1 { panic("sleep_ms expects one argument"); }
                take_type(stack, "int");
                push(stack, "unit");
            } else if name == "std::time::format_utc" || name == "format_utc" {
                if c != 1 { panic("format_utc expects one argument"); }
                take_type(stack, "int");
                push(stack, "str");
            } else if name == "input" || name == "std::io::input" {
                if c > 1 { panic("input accepts at most one prompt string"); }
                if c == 1 { take_type(stack, "str"); }
                push(stack, "str");
            } else if name == "fnv1a" || name == "std::hash::fnv1a" {
                if c != 1 { panic("fnv1a expects one argument"); }
                take_type(stack, "str");
                push(stack, "str");
            } else if name == "sha256" || name == "std::hash::sha256" {
                if c != 1 { panic("sha256 expects one argument"); }
                take_type(stack, "str");
                push(stack, "str");
            } else if name == "rand_int" || name == "std::rand::int" {
                if c != 2 { panic("rand::int expects two arguments"); }
                take_type(stack, "int"); take_type(stack, "int");
                push(stack, "int");
            } else if name == "rand_bytes" || name == "std::rand::bytes" {
                if c != 1 { panic("rand::bytes expects one argument"); }
                take_type(stack, "int");
                push(stack, "bytes");
            } else if name == "list_dir" || name == "std::fs::list_dir" {
                if c != 1 { panic("list_dir expects one argument"); }
                take_type(stack, "str");
                push(stack, "list:str");
            } else if name == "json_parse" || name == "std::json::parse" {
                if c != 1 { panic("json::parse expects one argument"); }
                take_type(stack, "str");
                push(stack, "any");
            } else if name == "json_stringify" || name == "std::json::stringify" {
                if c != 1 { panic("json::stringify expects one argument"); }
                take_type(stack, "any");
                push(stack, "str");
            } else if name == "tcp_connect" || name == "std::net::tcp_connect" {
                if c != 3 { panic("tcp_connect expects three arguments"); }
                take_type(stack, "str");
                take_type(stack, "int");
                take_type(stack, "str");
                push(stack, "str");
            } else if name == "tcp_serve" || name == "std::net::tcp_serve" {
                if c != 3 { panic("tcp_serve expects three arguments"); }
                take_type(stack, "int");
                take_type(stack, "str");
                take_type(stack, "int");
                push(stack, "int");
            } else if name == "http_get" || name == "std::net::http_get" {
                if c != 1 { panic("http_get expects one argument"); }
                take_type(stack, "str");
                push(stack, "str");
            } else if name == "http_post" || name == "std::net::http_post" {
                if c != 2 { panic("http_post expects two arguments"); }
                take_type(stack, "any");
                take_type(stack, "str");
                push(stack, "str");
            } else if name == "hex_encode" || name == "std::encoding::hex_encode" {
                if c != 1 { panic("hex_encode expects one argument"); }
                let kind = take_type(stack, "any");
                if kind != "str" && kind != "int" && kind != "bool" { panic("native hex_encode supports only int, bool, and str"); }
                push(stack, "str");
            } else if name == "hex_decode" || name == "std::encoding::hex_decode" {
                if c != 1 { panic("hex_decode expects one argument"); }
                take_type(stack, "str");
                push(stack, "bytes");
            } else if name == "base64_encode" || name == "std::encoding::base64_encode" {
                if c != 1 { panic("base64_encode expects one argument"); }
                let kind = take_type(stack, "any");
                if kind != "str" && kind != "int" && kind != "bool" { panic("native base64_encode supports only int, bool, and str"); }
                push(stack, "str");
            } else if name == "base64_decode" || name == "std::encoding::base64_decode" {
                if c != 1 { panic("base64_decode expects one argument"); }
                take_type(stack, "str");
                push(stack, "bytes");
            } else if name == "some" || name == "std::option::some" || name == "ok" || name == "std::result::ok" {
                if c != 1 { panic("some/ok expects one argument"); }
                let v = take_type(stack, "any");
                push(stack, tuple_type(["int", v]));
            } else if name == "none" || name == "std::option::none" {
                if c != 0 { panic("none expects no arguments"); }
                push(stack, tuple_type(["int", "any"]));
            } else if name == "err" || name == "std::result::err" {
                if c != 1 { panic("err expects one argument"); }
                let v = take_type(stack, "any");
                push(stack, tuple_type(["int", v]));
            } else if name == "is_some" || name == "std::option::is_some" || name == "is_ok" || name == "std::result::is_ok"
                || name == "is_none" || name == "std::option::is_none" || name == "is_err" || name == "std::result::is_err" {
                if c != 1 { panic("option/result predicate expects one argument"); }
                take_type(stack, "any");
                push(stack, "bool");
            } else if name == "unwrap" || name == "std::option::unwrap" || name == "std::result::unwrap"
                || name == "unwrap_err" || name == "std::result::unwrap_err" {
                if c != 1 { panic("unwrap expects one argument"); }
                let o = take_type(stack, "any");
                push(stack, option_payload(o));
            } else if name == "unwrap_or" || name == "std::option::unwrap_or" || name == "std::result::unwrap_or" {
                if c != 2 { panic("unwrap_or expects two arguments"); }
                let d = take_type(stack, "any");
                let o = take_type(stack, "any");
                push(stack, merge_types(option_payload(o), d));
            } else if name == "mmio_read8" || name == "std::mmio::read8"
                || name == "mmio_read16" || name == "std::mmio::read16"
                || name == "mmio_read32" || name == "std::mmio::read32"
                || name == "mmio_read64" || name == "std::mmio::read64" {
                if c != 1 { panic("mmio read expects one argument"); }
                take_type(stack, "int");
                push(stack, "int");
            } else if name == "mmio_write8" || name == "std::mmio::write8"
                || name == "mmio_write16" || name == "std::mmio::write16"
                || name == "mmio_write32" || name == "std::mmio::write32"
                || name == "mmio_write64" || name == "std::mmio::write64" {
                if c != 2 { panic("mmio write expects two arguments"); }
                take_type(stack, "int");
                take_type(stack, "int");
                push(stack, "unit");
            } else if is_ptr_builtin(name) && contains(name, "ptr_read_") {
                if c != 1 { panic("ptr read expects one argument"); }
                take_type(stack, "int");
                push(stack, "int");
            } else if is_ptr_builtin(name) {
                if c != 2 { panic("ptr write expects two arguments"); }
                take_type(stack, "int");
                take_type(stack, "int");
                push(stack, "unit");
            } else if name == "mmio_barrier" || name == "std::mmio::barrier" {
                if c != 0 { panic("mmio barrier takes no arguments"); }
                push(stack, "unit");
            } else if name == "std::testing::seed" {
                if c != 1 { panic("testing::seed expects one argument"); }
                take_type(stack, "int");
                push(stack, "unit");
            } else if name == "null_ptr" || name == "std::core::null_ptr" {
                if c != 0 { panic("null_ptr takes no arguments"); }
                push(stack, "int");
            } else if name == "cstr" || name == "std::core::cstr" {
                if c != 1 { panic("cstr expects one argument"); }
                take_type(stack, "str");
                push(stack, "int");
            } else if name == "malloc" || name == "std::core::malloc" {
                if c != 1 { panic("malloc expects one argument"); }
                take_type(stack, "int");
                push(stack, "int");
            } else if name == "free" || name == "std::core::free" {
                if c != 1 { panic("free expects one argument"); }
                take_type(stack, "int");
                push(stack, "unit");
            } else if name == "cwd" || name == "std::env::cwd" {
                if c != 0 { panic("env::cwd takes no arguments"); }
                push(stack, "str");
            } else if name == "env_get" || name == "std::env::get" {
                if c != 1 { panic("env::get expects one argument"); }
                take_type(stack, "str");
                push(stack, "str");
            } else if name == "env_set" || name == "std::env::set" {
                if c != 2 { panic("env::set expects two arguments"); }
                take_type(stack, "any");
                take_type(stack, "str");
                push(stack, "unit");
            } else if name == "env_all" || name == "std::env::all" {
                if c != 0 { panic("env::all takes no arguments"); }
                push(stack, "map:str");
            } else if name == "task_spawn" || name == "std::task::spawn" {
                if c != 2 { panic("task::spawn expects two arguments"); }
                take_type(stack, "any");
                take_type(stack, "str");
                push(stack, "int");
            } else if name == "task_join" || name == "std::task::join" {
                if c != 1 { panic("task::join expects one argument"); }
                take_type(stack, "int");
                push(stack, "any");
            } else if name == "wait_all" || name == "std::task::wait_all" {
                if c != 0 { panic("task::wait_all takes no arguments"); }
                push(stack, "unit");
            } else if name == "task_chan" || name == "std::task::chan" {
                if c != 0 { panic("task::chan takes no arguments"); }
                push(stack, "int");
            } else if name == "task_send" || name == "std::task::send" {
                if c != 2 { panic("task::send expects two arguments"); }
                take_type(stack, "any");
                take_type(stack, "int");
                push(stack, "unit");
            } else if name == "task_recv" || name == "std::task::recv" {
                if c != 1 { panic("task::recv expects one argument"); }
                take_type(stack, "int");
                push(stack, "int");
            } else if is_extern_func(program, name) {
                if c > 6 { panic("extern call supports at most 6 arguments"); }
                var ei = 0;
                while ei < c { take_type(stack, "any"); ei = ei + 1; }
                let rk = extern_return_kind(program, name);
                push(stack, rk);
            } else { panic("integer backend does not support call " + name); }
        }
        else if op == 28 {
            let return_kind = take_type(stack, "any");
            if len(stack) != 0 { panic("operand stack is unbalanced at return"); }
            if return_type != "" { return_type = merge_element_types(return_type, return_kind); }
            else { return_type = return_kind; }
            continue;
        }
        else if op == 31 || op == 32 { push(stack, "bool"); }
        else if op == 33 { push(stack, "unit"); }
        else if op == 29 {
            var i = 0;
            var kind = "int";
            var heterogeneous = false;
            let field = [];
            while i < c { push(field, ""); i = i + 1; }
            i = c;
            while i > 0 {
                i = i - 1;
                let current = take_type(stack, "any");
                set(field, i, current);
                if i == c - 1 { kind = current; }
                else if current != kind { heterogeneous = true; }
            }
            if heterogeneous { push(stack, tuple_type(field)); }
            else if c == 0 { push(stack, new_empty_list_type()); }
            else { push(stack, "list:" + kind); }
        }
        else if op == 30 {
            var i = 0;
            var value_kind = "";
            var heterogeneous = false;
            var literal_field = true;
            let field = {};
            while i < c {
                let current = take_type(stack, "any");
                let key_original = get_original_type(stack);
                if base_type(key_original) != "str" { panic("map key must be str"); }
                if starts_with(key_original, "s#") {
                    let name = field_name(key_original, consts);
                    if !has(field, name) { set(field, name, current); }
                } else { literal_field = false; }
                if i == 0 { value_kind = current; }
                else if current != value_kind { heterogeneous = true; }
                i = i + 1;
            }
            if c == 0 { push(stack, new_empty_map_type()); }
            else if heterogeneous {
                if !literal_field { panic("heterogeneous map requires a literal field"); }
                push(stack, record_type(field));
            }
            else { push(stack, "map:" + value_kind); }
        }
        else if op == 34 {
            take_type(stack, "int"); take_type(stack, "int");
            push(stack, "list:int");
        }
        else if op == 35 {
            let o = take_type(stack, "any");
            push(stack, option_payload(o));
        }
        else { panic("integer backend does not support opcode " + str(op)); }
        push(pending, [pc + 1, stack]);
    }
    if return_type == "" { panic("function has no reachable return"); }
    pop(analysis_chain);
    return {"state": visited, "slot_type": slot_type, "return": return_type, "narrow": narrowing};
}

// 从入口沿调用关系推断单态签名。递归调用的返回类型由函数体返回路径收敛。
// 函数形参合并：不同具体类型统一拓宽为动态 any。
fn merge_dynamic_types(left: str, right: str) -> str {
    let a = base_type(left);
    let b = base_type(right);
    if a == "" { return b; }
    if b == "" { return a; }
    if a == b { return a; }
    return "any";
}

fn any_tag_for(kind: str) -> int {
    if kind == "int" { return 0; }
    if kind == "bool" { return 1; }
    if kind == "str" { return 2; }
    if kind == "bytes" { return 3; }
    if is_list_type(kind) { return 4; }
    if is_map_type(kind) { return 5; }
    return 6;
}

fn signature_param_types(signatures: map, id: int) -> list {
    let sig = get(signatures, str(id));
    let encoding = get(sig, "params");
    let items = split(encoding, "|");
    if encoding == "" { pop(items); }
    return items;
}

fn declared_param_types(program: map, id: int) -> list {
    if !has(program, "sema_funcs") { return []; }
    let fname = get(get(get(program, "funcs"), id), "name");
    let sema = get(program, "sema_funcs");
    if !has(sema, fname) { return []; }
    let desc = get(get(sema, fname), "params_desc");
    let out = [];
    var i = 0;
    while i < len(desc) {
        let parts = split(get(desc, i), ": ");
        push(out, get(parts, 1));
        i = i + 1;
    }
    return out;
}

#[needs(env, fs, mmio, net, rand, task, time)]
fn infer_types(program: map, id: int, global_types: map, signatures: map, param_encoding: str) -> str {
    let param_types = split(param_encoding, "|");
    if param_encoding == "" { pop(param_types); }
    let key = str(id);
    if has(signatures, key) {
        let existing = get(signatures, key);
        let existing_encoding = get(existing, "params");
        let existing_params = split(existing_encoding, "|");
        if existing_encoding == "" { pop(existing_params); }
        if existing_encoding != param_encoding {
            if len(existing_params) != len(param_types) {
                panic("function signature parameter count mismatch");
            }
            let after_merge = [];
            let declared = declared_param_types(program, id);
            var mi = 0;
            while mi < len(existing_params) {
                if mi < len(declared) && get(declared, mi) == "any" {
                    push(after_merge, "any");
                } else {
                    push(after_merge, merge_types(get(existing_params, mi), get(param_types, mi)));
                }
                mi = mi + 1;
            }
            let merged_encoding = join(after_merge, "|");
            set(existing, "params", merged_encoding);
            if get(existing, "state") == 2 && merged_encoding != existing_encoding {
                set(existing, "state", 1);
                let rerun = analyze_function(program, id, global_types, signatures, after_merge);
                set(existing, "analysis", rerun);
                let rerun_return = base_type(get(rerun, "return"));
                if !starts_with(rerun_return, "@") { set(existing, "return", rerun_return); }
                set(existing, "state", 2);
            }
        }
        if get(existing, "state") == 1 {
            set(existing, "recursive", true);
            return "@r" + key;
        }
        return get(existing, "return");
    }
    let return_binding = "r" + key;
    if !has(list_binding, return_binding) { set(list_binding, return_binding, ""); }
    let item = {"params": param_encoding, "state": 1, "recursive": false, "return": "int"};
    set(signatures, key, item);
    let result = analyze_function(program, id, global_types, signatures, param_types);
    let return_value = base_type(get(result, "return"));
    if get(item, "recursive") && starts_with(return_value, "@") { panic("cannot infer return type of recursive function"); }
    set(item, "return", return_value);
    set(item, "analysis", result);
    set(item, "state", 2);
    return return_value;
}

fn slot_address(code: bytes, instruction: list, shift: int) -> unit {
    emit_bytes(code, instruction);
    write_integer(code, shift, 4);
}

fn add_relocation(table: list, pos: int, target: int) -> unit {
    push(table, [pos, target]);
}

fn emit_overflow_check(code: bytes, relocations: list) -> unit {
    add_relocation(relocations, emit_branch(code, [15, 128]), -2); // jo
}

// 解析带可选正负号的十进制 UTF-8 字符串，溢出或非法字符走统一失败出口。
fn emit_integer_parse(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 139, 8, 72, 141, 112, 8, 72, 49, 210, 69, 49, 201, 72, 133, 201]); // 长度、内容、累加器、符号
    add_relocation(relocations, emit_branch(code, [15, 132]), -2);
    emit_bytes(code, [68, 15, 182, 6, 65, 128, 248, 45]); // 首字节是否为 '-'
    let non_negative = emit_branch(code, [15, 133]);
    emit_bytes(code, [65, 185, 1, 0, 0, 0]);
    let skip_sign = emit_branch(code, [233]);
    patch_branch(code, non_negative, len(code));
    emit_bytes(code, [65, 128, 248, 43]); // 可选 '+'
    let unsigned = emit_branch(code, [15, 133]);
    patch_branch(code, skip_sign, len(code));
    emit_bytes(code, [72, 255, 198, 72, 255, 201]); // 消费符号
    patch_branch(code, unsigned, len(code));
    add_relocation(relocations, emit_branch(code, [15, 132]), -2);
    let loop = len(code);
    emit_bytes(code, [68, 15, 182, 6, 65, 131, 232, 48, 65, 131, 248, 9]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [72, 107, 210, 10]); // imul rdx,rdx,10
    add_relocation(relocations, emit_branch(code, [15, 128]), -2);
    emit_bytes(code, [77, 133, 201]);
    let positive = emit_branch(code, [15, 132]);
    emit_bytes(code, [76, 41, 194]); // 负数用负向累加，允许 i64::MIN
    let digit_end = emit_branch(code, [233]);
    patch_branch(code, positive, len(code));
    emit_bytes(code, [76, 1, 194]);
    patch_branch(code, digit_end, len(code));
    add_relocation(relocations, emit_branch(code, [15, 128]), -2);
    emit_bytes(code, [72, 255, 198, 72, 255, 201]);
    let done = emit_branch(code, [15, 132]);
    let loop_back = emit_branch(code, [233]);
    patch_branch(code, loop_back, loop);
    patch_branch(code, done, len(code));
    emit_bytes(code, [72, 137, 208, 195]); // mov rax,rdx; ret
}


#[needs(env, fs, mmio, net, rand, task, time)]
fn emit_function(program: map, id: int, code: bytes, relocations: list, string_relocations: list, global_slots: map, signatures: map, global_types: map) -> unit {
    let f = get(get(program, "funcs"), id);
    let bytecode = get(f, "code");
    let consts = get(program, "consts");
    let index_table = get(program, "index");
    let reachable = get(get(get(signatures, str(id)), "analysis"), "state");
    let narrowing = get(get(get(signatures, str(id)), "analysis"), "narrow");
    let slot_types = get(get(get(signatures, str(id)), "analysis"), "slot_type");
    let locals = get(f, "locals");
    let params = get(f, "params");
    emit_bytes(code, [85, 72, 137, 229, 72, 129, 236]); // push rbp，建立栈帧
    write_integer(code, locals * 8, 4);
    emit_bytes(code, [49, 192]); // xor eax,eax
    var i = 0;
    while i < locals {
        slot_address(code, [72, 137, 133], -8 * (i + 1));
        i = i + 1;
    }
    i = 0;
    while i < params {
        slot_address(code, [72, 139, 133], 16 + 8 * (params - 1 - i));
        slot_address(code, [72, 137, 133], -8 * (i + 1));
        i = i + 1;
    }
    let address = [];
    let jump = [];
    var pc = 0;
    while pc < len(bytecode) / 16 {
        push(address, len(code));
        if has(reachable, str(pc)) {
            let off = pc * 16;
            let op = get(bytecode, off);
            let a = read_operand(bytecode, off + 2, 2);
            let b = read_operand(bytecode, off + 4, 4);
            let c = read_operand(bytecode, off + 8, 4);
            if op == 0 { }
            else if op == 1 {
                let record = get(consts, b);
                let tag = get(record, "tag");
                if tag == 2 {
                    // lea rax,[rip+字符串]
                    push(string_relocations, [emit_branch(code, [72, 141, 5]), b]);
                } else {
                    emit_bytes(code, [72, 184]); // mov rax,imm64
                    if tag == 1 { write_integer(code, int(get(record, "bool")), 8); }
                    else { write_integer(code, get(record, "integer"), 8); }
                }
                push(code, 80);
            }
            else if op == 2 {
                slot_address(code, [72, 139, 133], -8 * (a + 1));
                if has(narrowing, str(pc)) && has(get(narrowing, str(pc)), str(a)) {
                    emit_bytes(code, [72, 139, 64, 8]); // mov rax, [rax+8]（按守卫窄化解箱）
                }
                push(code, 80);
            }
            else if op == 3 {
                let store_stack = normalize_stack(get(reachable, str(pc)));
                let store_kind = get(store_stack, len(store_stack) - 1);
                let slot_kind = get(slot_types, str(a));
                push(code, 88);
                if store_kind == "any" && slot_kind != "any" {
                    // 动态值写入具体类型槽位：按标签拆箱，标签不符走统一失败出口。
                    emit_bytes(code, [72, 129, 56]);
                    write_integer(code, any_tag_for(slot_kind), 4);
                    add_relocation(relocations, emit_branch(code, [15, 133]), -2);
                    emit_bytes(code, [72, 139, 64, 8]);
                }
                slot_address(code, [72, 137, 133], -8 * (a + 1));
            }
            else if op == 4 || op == 5 {
                let global_name = get(get(consts, b), "text");
                let slot = get(global_slots, global_name);
                if op == 4 {
                    slot_address(code, [73, 139, 135], slot * 8); // mov rax,[r15+disp32]
                    push(code, 80);
                } else {
                    let store_stack = normalize_stack(get(reachable, str(pc)));
                    let store_kind = get(store_stack, len(store_stack) - 1);
                    let global_kind = get(global_types, global_name);
                    push(code, 88);
                    if store_kind == "any" && global_kind != "any" {
                        // 动态值写入具体类型全局槽：按标签拆箱，标签不符走统一失败出口。
                        emit_bytes(code, [72, 129, 56]);
                        write_integer(code, any_tag_for(global_kind), 4);
                        add_relocation(relocations, emit_branch(code, [15, 133]), -2);
                        emit_bytes(code, [72, 139, 64, 8]);
                    }
                    slot_address(code, [73, 137, 135], slot * 8);
                }
            }
            else if op == 6 || op == 36 { push(code, 88); }
            else if op == 37 || op == 38 || op == 39 { }
            else if op == 7 { emit_bytes(code, [88, 80, 80]); }
            else if op == 21 {
                let type_stack = normalize_stack(get(reachable, str(pc)));
                let container = get(type_stack, len(type_stack) - 2);
                let key_kind = get(type_stack, len(type_stack) - 1);
                emit_bytes(code, [89, 88]);
                // 动态 any 键在进入具体容器前统一拆箱（int/str 负载），
                // 否则映射键会把盒指针当成字符串存进去。
                if key_kind == "any" { emit_any_key_unbox(code, relocations); }
                if is_map_type(container) { add_relocation(relocations, emit_branch(code, [232]), -15); }
                else if container == "any" {
                    add_relocation(relocations, emit_branch(code, [232]), -99);
                }
                else { add_relocation(relocations, emit_branch(code, [232]), -9); }
                push(code, 80);
            }
            else if op == 22 {
                let type_stack = normalize_stack(get(reachable, str(pc)));
                let container = get(type_stack, len(type_stack) - 3);
                let value_kind = get(type_stack, len(type_stack) - 1);
                emit_bytes(code, [90, 89, 88]);
                if container_elem_is_any(container) && value_kind != "any" {
                    emit_bytes(code, [80, 81]);              // push rax; push rcx
                    emit_bytes(code, [72, 137, 208]);        // mov rax, rdx
                    emit_box_any_value(code, relocations, value_kind, -72);
                    emit_bytes(code, [72, 137, 194]);        // mov rdx, rax
                    emit_bytes(code, [89, 88]);              // pop rcx; pop rax
                }
                // dynamic any 键统一拆箱后再写入具体容器。
                if get(type_stack, len(type_stack) - 2) == "any" { emit_any_key_unbox(code, relocations); }
                if is_map_type(container) {
                    push(code, 82);
                    add_relocation(relocations, emit_branch(code, [232]), -16);
                    push(code, 88);
                } else if container == "bytes" { add_relocation(relocations, emit_branch(code, [232]), -21); }
                else if container == "any" {
                    add_relocation(relocations, emit_branch(code, [232]), -100);
                }
                else { add_relocation(relocations, emit_branch(code, [232]), -10); }
                push(code, 80);
            }
            else if op == 23 {
                let type_stack = normalize_stack(get(reachable, str(pc)));
                let kind = get(type_stack, len(type_stack) - 1);
                push(code, 88);
                if is_map_type(kind) { emit_bytes(code, [72, 139, 0, 72, 209, 232]); }
                else if is_list_type(kind) || kind == "bytes" { emit_bytes(code, [72, 139, 0]); }
                else if kind == "any" { add_relocation(relocations, emit_branch(code, [232]), -75); }
                else { add_relocation(relocations, emit_branch(code, [232]), -6); }
                push(code, 80);
            }
            else if op == 29 {
                emit_bytes(code, [72, 184]); write_integer(code, c, 8);
                add_relocation(relocations, emit_branch(code, [232]), -11);
                emit_bytes(code, [72, 139, 80, 16]); // rdx = 元素区
                var j = c;
                while j > 0 {
                    j = j - 1;
                    push(code, 89);
                    slot_address(code, [72, 137, 138], j * 8);
                }
                push(code, 80);
            }
            else if op == 30 {
                emit_bytes(code, [72, 184]); write_integer(code, 0, 8);
                add_relocation(relocations, emit_branch(code, [232]), -11);
                emit_bytes(code, [72, 137, 195]); // rbx 保存新映射
                var j = 0;
                while j < c {
                    emit_bytes(code, [72, 137, 216, 72, 139, 140, 36]);
                    write_integer(code, 8 * (2 * c - 1 - 2 * j), 4);
                    emit_bytes(code, [72, 139, 148, 36]);
                    write_integer(code, 8 * (2 * c - 2 - 2 * j), 4);
                    add_relocation(relocations, emit_branch(code, [232]), -16);
                    j = j + 1;
                }
                emit_bytes(code, [72, 129, 196]); write_integer(code, 16 * c, 4);
                emit_bytes(code, [72, 137, 216, 80]);
            }
            else if op == 34 {
                emit_bytes(code, [89, 88]);
                add_relocation(relocations, emit_branch(code, [232]), -19);
                push(code, 80);
            }
            else if op == 35 {
                emit_bytes(code, [88, 80]);                        // pop rax; push rax（pair 留给失败提前返回）
                emit_bytes(code, [72, 139, 64, 16, 72, 139, 0]);   // mov rax,[rax+16]; mov rax,[rax]（tag）
                emit_bytes(code, [72, 131, 248, 1]);               // cmp rax, 1
                let fail = emit_branch(code, [15, 133]);           // jne fail
                emit_bytes(code, [88]);                            // pop rax（丢弃重复的 pair）
                emit_bytes(code, [72, 139, 64, 16, 72, 139, 64, 8]); // mov rax,[rax+16]; mov rax,[rax+8]（value）
                let done = emit_branch(code, [233]);               // jmp done
                patch_branch(code, fail, len(code));
                emit_bytes(code, [88, 201, 195]);                  // pop rax; leave; ret（提前返回 pair）
                patch_branch(code, done, len(code));
                push(code, 80);
            }
            else if op == 8 && (get(normalize_stack(get(reachable, str(pc))), len(normalize_stack(get(reachable, str(pc)))) - 1) == "str"
                || get(normalize_stack(get(reachable, str(pc))), len(normalize_stack(get(reachable, str(pc)))) - 2) == "str")
                && get(normalize_stack(get(reachable, str(pc))), len(normalize_stack(get(reachable, str(pc)))) - 1) != "any"
                && get(normalize_stack(get(reachable, str(pc))), len(normalize_stack(get(reachable, str(pc)))) - 2) != "any" {
                let type_stack = normalize_stack(get(reachable, str(pc)));
                let right_kind = base_type(get(type_stack, len(type_stack) - 1));
                let left_kind = base_type(get(type_stack, len(type_stack) - 2));
                if right_kind != "str" {
                    push(code, 88);
                    if right_kind == "int" { add_relocation(relocations, emit_branch(code, [232]), -4); }
                    else { add_relocation(relocations, emit_branch(code, [232]), -8); }
                    push(code, 80);
                }
                if left_kind != "str" {
                    emit_bytes(code, [89, 88, 81]); // 暂存右值
                    if left_kind == "int" { add_relocation(relocations, emit_branch(code, [232]), -4); }
                    else { add_relocation(relocations, emit_branch(code, [232]), -8); }
                    emit_bytes(code, [89, 80, 81]);
                }
                emit_bytes(code, [89, 88]);
                add_relocation(relocations, emit_branch(code, [232]), -5);
                push(code, 80);
            }
            else if op >= 8 && op <= 12 {
                let type_stack = normalize_stack(get(reachable, str(pc)));
                let lhs_kind = get(type_stack, len(type_stack) - 2);
                let rhs_kind = get(type_stack, len(type_stack) - 1);
                emit_bytes(code, [89, 88]); // pop rcx，pop rax
                if lhs_kind == "any" || rhs_kind == "any" {
                    emit_box_any_operands(code, relocations, lhs_kind, rhs_kind, -72);
                    var target = -89;
                    if op == 9 { target = -90; }
                    else if op == 10 { target = -91; }
                    else if op == 11 { target = -92; }
                    else if op == 12 { target = -93; }
                    add_relocation(relocations, emit_branch(code, [232]), target);
                } else if op == 8 { emit_bytes(code, [72, 1, 200]); emit_overflow_check(code, relocations); }
                else if op == 9 { emit_bytes(code, [72, 41, 200]); emit_overflow_check(code, relocations); }
                else if op == 10 { emit_bytes(code, [72, 15, 175, 193]); emit_overflow_check(code, relocations); }
                else {
                    emit_bytes(code, [72, 133, 201]); // test rcx,rcx
                    add_relocation(relocations, emit_branch(code, [15, 132]), -2);
                    // 最小整数除以 -1 也会溢出。
                    emit_bytes(code, [72, 131, 249, 255]);
                    let normal = emit_branch(code, [15, 133]);
                    emit_bytes(code, [72, 186]);
                    write_integer(code, -9223372036854775807 - 1, 8);
                    emit_bytes(code, [72, 57, 208]);
                    add_relocation(relocations, emit_branch(code, [15, 132]), -2);
                    patch_branch(code, normal, len(code));
                    emit_bytes(code, [72, 153, 72, 247, 249]); // cqo，idiv rcx
                    if op == 12 { emit_bytes(code, [72, 137, 208]); }
                }
                push(code, 80);
            }
            else if op == 13 {
                emit_bytes(code, [88, 72, 247, 216]); emit_overflow_check(code, relocations); push(code, 80);
            }
            else if op >= 14 && op <= 19 {
                let type_stack = normalize_stack(get(reachable, str(pc)));
                let lhs_kind = get(type_stack, len(type_stack) - 2);
                let rhs_kind = get(type_stack, len(type_stack) - 1);
                var cc = 148;
                if op == 15 { cc = 149; }
                if op == 16 { cc = 156; }
                if op == 17 { cc = 158; }
                if op == 18 { cc = 159; }
                if op == 19 { cc = 157; }
                if lhs_kind == "any" || rhs_kind == "any" {
                    emit_bytes(code, [89, 88]);
                    emit_box_any_operands(code, relocations, lhs_kind, rhs_kind, -72);
                    add_relocation(relocations, emit_branch(code, [232]), -94);
                    emit_bytes(code, [72, 131, 248, 0]); // cmp rax, 0
                    emit_bytes(code, [15, cc, 192, 15, 182, 192, 80]);
                } else {
                    if get(type_stack, len(type_stack) - 1) == "str" {
                        emit_bytes(code, [89, 88]);
                        add_relocation(relocations, emit_branch(code, [232]), -7);
                        emit_bytes(code, [72, 133, 192]);
                    } else { emit_bytes(code, [89, 88, 72, 57, 200]); }
                    emit_bytes(code, [15, cc, 192, 15, 182, 192, 80]); // setcc al，零扩展
                }
            }
            else if op == 20 { emit_bytes(code, [88, 72, 133, 192, 15, 148, 192, 15, 182, 192, 80]); }
            else if op == 24 { push(jump, [emit_branch(code, [233]), b]); }
            else if op == 25 || op == 26 {
                emit_bytes(code, [88, 72, 133, 192]);
                if op == 25 { push(jump, [emit_branch(code, [15, 132]), b]); }
                else { push(jump, [emit_branch(code, [15, 133]), b]); }
            }
            else if op == 27 {
                let name = get(get(consts, b), "text");
                if has(index_table, name) {
                    let target = get(index_table, name);
                    let call_types = normalize_stack(get(reachable, str(pc)));
                    let formal_types = signature_param_types(signatures, target);
                    var box_index = 0;
                    while box_index < c {
                        let actual_kind = get(call_types, len(call_types) - c + box_index);
                        if get(formal_types, box_index) == "any" && actual_kind != "any" {
                            let offset = (c - 1 - box_index) * 8;
                            emit_bytes(code, [72, 139, 68, 36, offset]);   // mov rax, [rsp+offset]
                            emit_box_any_value(code, relocations, actual_kind, -72);
                            emit_bytes(code, [72, 137, 68, 36, offset]);   // mov [rsp+offset], rax
                        }
                        box_index = box_index + 1;
                    }
                    add_relocation(relocations, emit_branch(code, [232]), target);
                    emit_bytes(code, [72, 129, 196]);
                    write_integer(code, c * 8, 4); // 调用者清理参数
                    push(code, 80);
                } else if name == "abs" || name == "std::math::abs" {
                    emit_bytes(code, [88, 72, 133, 192]);
                    let non_negative_value = emit_branch(code, [15, 137]);
                    emit_bytes(code, [72, 247, 216]);
                    emit_overflow_check(code, relocations);
                    patch_branch(code, non_negative_value, len(code));
                    push(code, 80);
                } else if name == "min" || name == "std::math::min" || name == "max" || name == "std::math::max" {
                    emit_bytes(code, [89, 88, 72, 57, 200]); // rcx = 右，rax = 左
                    if name == "min" || name == "std::math::min" { emit_bytes(code, [72, 15, 79, 193]); }
                    else { emit_bytes(code, [72, 15, 76, 193]); }
                    push(code, 80);
                } else if name == "clamp" || name == "std::math::clamp" {
                    emit_bytes(code, [65, 88, 89, 88]); // r8 = 上界，rcx = 下界，rax = 值
                    emit_bytes(code, [76, 57, 193]);
                    add_relocation(relocations, emit_branch(code, [15, 143]), -2); // 下界大于上界
                    emit_bytes(code, [72, 57, 200, 72, 15, 76, 193]); // 值低于下界时选下界
                    emit_bytes(code, [76, 57, 192, 73, 15, 79, 192]); // 值高于上界时选上界
                    push(code, 80);
                } else if name == "pow" || name == "std::math::pow" {
                    emit_bytes(code, [89, 88, 72, 133, 201]); // rcx = 指数，rax = 底数
                    add_relocation(relocations, emit_branch(code, [15, 136]), -2); // 负指数
                    emit_bytes(code, [72, 49, 210, 72, 255, 194]); // rdx = 1
                    let power_loop = len(code);
                    emit_bytes(code, [72, 133, 201]);
                    let power_complete = emit_branch(code, [15, 132]);
                    emit_bytes(code, [247, 193, 1, 0, 0, 0]);
                    let skip_product = emit_branch(code, [15, 132]);
                    emit_bytes(code, [72, 15, 175, 208]); emit_overflow_check(code, relocations); // result *= base
                    patch_branch(code, skip_product, len(code));
                    emit_bytes(code, [72, 209, 233]); // exponent >>= 1
                    let no_sqrt = emit_branch(code, [15, 132]);
                    emit_bytes(code, [72, 15, 175, 192]); emit_overflow_check(code, relocations); // base *= base
                    let reloop = emit_branch(code, [233]);
                    patch_branch(code, reloop, power_loop);
                    patch_branch(code, no_sqrt, len(code));
                    patch_branch(code, power_complete, len(code));
                    emit_bytes(code, [72, 137, 208]); // rax = result
                    push(code, 80);
                } else if name == "gcd" || name == "std::math::gcd" {
                    emit_bytes(code, [65, 88, 89, 72, 133, 201]); // rcx = 左值，r8 = 右值
                    let left_non_negative = emit_branch(code, [15, 137]);
                    emit_bytes(code, [72, 137, 200, 72, 247, 216]); emit_overflow_check(code, relocations);
                    emit_bytes(code, [72, 137, 193]);
                    patch_branch(code, left_non_negative, len(code));
                    emit_bytes(code, [77, 133, 192]);
                    let right_non_negative = emit_branch(code, [15, 137]);
                    emit_bytes(code, [76, 137, 192, 72, 247, 216]); emit_overflow_check(code, relocations);
                    emit_bytes(code, [73, 137, 192]);
                    patch_branch(code, right_non_negative, len(code));
                    let gcd_loop = len(code);
                    emit_bytes(code, [77, 133, 192]);
                    let gcd_done = emit_branch(code, [15, 132]);
                    emit_bytes(code, [72, 137, 200, 72, 153, 73, 247, 248]); // rdx = 左值 % 右值
                    emit_bytes(code, [76, 137, 193, 73, 137, 208]); // 左值 = 右值，右值 = 余数
                    let gcd_reloop = emit_branch(code, [233]);
                    patch_branch(code, gcd_reloop, gcd_loop);
                    patch_branch(code, gcd_done, len(code));
                    emit_bytes(code, [72, 137, 200]); // rax = gcd
                    push(code, 80);
                } else if name == "sqrt" || name == "std::math::sqrt" {
                    emit_bytes(code, [88, 72, 133, 192]); // rax = 输入
                    add_relocation(relocations, emit_branch(code, [15, 136]), -2); // 负数
                    let sqrt_zero = emit_branch(code, [15, 132]);
                    emit_bytes(code, [73, 137, 192, 72, 137, 193]); // r8 = n，rcx = 当前估计
                    let sqrt_loop = len(code);
                    emit_bytes(code, [76, 137, 192, 72, 49, 210, 72, 247, 241]); // rax = n / x
                    emit_bytes(code, [72, 41, 200, 72, 209, 248, 72, 1, 200, 72, 57, 200]); // x + (q - x) / 2
                    let sqrt_done = emit_branch(code, [15, 141]); // 新估计不再下降
                    emit_bytes(code, [72, 137, 193]); // x = 新估计
                    let sqrt_reloop = emit_branch(code, [233]);
                    patch_branch(code, sqrt_reloop, sqrt_loop);
                    patch_branch(code, sqrt_done, len(code));
                    emit_bytes(code, [72, 137, 200]); // rax = x
                    let sqrt_skip_zero = emit_branch(code, [233]);
                    patch_branch(code, sqrt_zero, len(code));
                    patch_branch(code, sqrt_skip_zero, len(code));
                    push(code, 80);
                } else if name == "get" || name == "std::core::get" || name == "std::bytes::get" {
                    let type_stack = normalize_stack(get(reachable, str(pc)));
                    emit_bytes(code, [89, 88]);
                    let get_container = get(type_stack, len(type_stack) - 2);
                    if is_map_type(get_container) {
                        add_relocation(relocations, emit_branch(code, [232]), -15);
                    } else if get_container == "any" {
                        if get(type_stack, len(type_stack) - 1) == "any" { emit_any_key_unbox(code, relocations); }
                        add_relocation(relocations, emit_branch(code, [232]), -99);
                    } else { add_relocation(relocations, emit_branch(code, [232]), -9); }
                    push(code, 80);
                } else if name == "set" || name == "std::core::set" || name == "std::bytes::set" {
                    let type_stack = normalize_stack(get(reachable, str(pc)));
                    let container_kind = get(type_stack, len(type_stack) - 3);
                    let value_kind = get(type_stack, len(type_stack) - 1);
                    emit_bytes(code, [90, 89, 88]);
                    if (is_map_type(container_kind) || starts_with(container_kind, "list:"))
                        && container_elem_is_any(container_kind) && value_kind != "any" {
                        emit_bytes(code, [80, 81]);              // push rax; push rcx
                        emit_bytes(code, [72, 137, 208]);        // mov rax, rdx
                        emit_box_any_value(code, relocations, value_kind, -72);
                        emit_bytes(code, [72, 137, 194]);        // mov rdx, rax
                        emit_bytes(code, [89, 88]);              // pop rcx; pop rax
                    }
                    if is_map_type(container_kind) {
                        add_relocation(relocations, emit_branch(code, [232]), -16);
                    } else if container_kind == "bytes" {
                        add_relocation(relocations, emit_branch(code, [232]), -21);
                    } else if container_kind == "any" {
                        if get(type_stack, len(type_stack) - 2) == "any" { emit_any_key_unbox(code, relocations); }
                        add_relocation(relocations, emit_branch(code, [232]), -100);
                    } else { add_relocation(relocations, emit_branch(code, [232]), -10); }
                    emit_bytes(code, [49, 192, 80]);
                } else if name == "has" || name == "std::core::has" {
                    let has_stack = normalize_stack(get(reachable, str(pc)));
                    emit_bytes(code, [89, 88]);
                    if get(has_stack, len(has_stack) - 2) == "any" {
                        if get(has_stack, len(has_stack) - 1) == "any" { emit_any_key_unbox(code, relocations); }
                        emit_bytes(code, [72, 139, 16]);             // mov rdx, [rax]（标签）
                        emit_bytes(code, [72, 131, 250, 5]);         // cmp rdx, 5（map）
                        add_relocation(relocations, emit_branch(code, [15, 133]), -2);
                        emit_bytes(code, [72, 139, 64, 8]);          // mov rax, [rax+8]（映射）
                    }
                    add_relocation(relocations, emit_branch(code, [232]), -17);
                    push(code, 80);
                } else if name == "del" || name == "std::core::del" {
                    let del_stack = normalize_stack(get(reachable, str(pc)));
                    emit_bytes(code, [89, 88]);
                    if get(del_stack, len(del_stack) - 2) == "any" {
                        if get(del_stack, len(del_stack) - 1) == "any" { emit_any_key_unbox(code, relocations); }
                        emit_bytes(code, [72, 139, 16]);
                        emit_bytes(code, [72, 131, 250, 5]);
                        add_relocation(relocations, emit_branch(code, [15, 133]), -2);
                        emit_bytes(code, [72, 139, 64, 8]);
                    }
                    add_relocation(relocations, emit_branch(code, [232]), -53);
                    emit_bytes(code, [49, 192, 80]);
                } else if name == "keys" || name == "std::core::keys" {
                    let keys_stack = normalize_stack(get(reachable, str(pc)));
                    push(code, 88);
                    if get(keys_stack, len(keys_stack) - 1) == "any" {
                        emit_bytes(code, [72, 139, 16]);             // mov rdx, [rax]（标签）
                        emit_bytes(code, [72, 131, 250, 5]);         // cmp rdx, 5（map）
                        add_relocation(relocations, emit_branch(code, [15, 133]), -2);
                        emit_bytes(code, [72, 139, 64, 8]);
                    }
                    add_relocation(relocations, emit_branch(code, [232]), -18);
                    push(code, 80);
                } else if name == "push" || name == "std::core::push" || name == "std::bytes::push" {
                    let type_stack = normalize_stack(get(reachable, str(pc)));
                    let container_kind = get(type_stack, len(type_stack) - 2);
                    let value_kind = get(type_stack, len(type_stack) - 1);
                    emit_bytes(code, [89, 88]);
                    if container_kind == "bytes" {
                        add_relocation(relocations, emit_branch(code, [232]), -22);
                        emit_bytes(code, [49, 192]);
                    } else if container_kind == "any" {
                        emit_bytes(code, [72, 139, 16]);             // mov rdx, [rax]（标签）
                        emit_bytes(code, [72, 131, 250, 4]);         // cmp rdx, 4（list）
                        add_relocation(relocations, emit_branch(code, [15, 133]), -2);
                        emit_bytes(code, [72, 139, 64, 8]);          // mov rax, [rax+8]（列表）
                        add_relocation(relocations, emit_branch(code, [232]), -12);
                    } else {
                        if container_elem_is_any(container_kind) && value_kind != "any" {
                            emit_bytes(code, [80]);              // push rax（列表）
                            emit_bytes(code, [72, 137, 200]);    // mov rax, rcx（值）
                            emit_box_any_value(code, relocations, value_kind, -72);
                            emit_bytes(code, [72, 137, 193]);    // mov rcx, rax（盒）
                            emit_bytes(code, [88]);              // pop rax（列表）
                        }
                        add_relocation(relocations, emit_branch(code, [232]), -12);
                    }
                    push(code, 80);
                } else if name == "bytes_of" || name == "std::bytes::from_str" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -20);
                    push(code, 80);
                } else if name == "text_of" || name == "std::bytes::to_str" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -26);
                    push(code, 80);
                } else if name == "int" || name == "std::core::to_int" {
                    let type_stack = normalize_stack(get(reachable, str(pc)));
                    let kind = get(type_stack, len(type_stack) - 1);
                    push(code, 88);
                    if kind == "str" { add_relocation(relocations, emit_branch(code, [232]), -52); }
                    push(code, 80);
                } else if name == "i8" || name == "std::core::to_i8" {
                    push(code, 88);
                    emit_int_width_check(code, relocations, -128, 127);
                    push(code, 80);
                } else if name == "i16" || name == "std::core::to_i16" {
                    push(code, 88);
                    emit_int_width_check(code, relocations, -32768, 32767);
                    push(code, 80);
                } else if name == "i32" || name == "std::core::to_i32" {
                    push(code, 88);
                    emit_int_width_check(code, relocations, -2147483648, 2147483647);
                    push(code, 80);
                } else if name == "i64" || name == "std::core::to_i64" {
                    push(code, 88);
                    push(code, 80);
                } else if name == "u8" || name == "std::core::to_u8" {
                    push(code, 88);
                    emit_int_width_check(code, relocations, 0, 255);
                    push(code, 80);
                } else if name == "u16" || name == "std::core::to_u16" {
                    push(code, 88);
                    emit_int_width_check(code, relocations, 0, 65535);
                    push(code, 80);
                } else if name == "u32" || name == "std::core::to_u32" {
                    push(code, 88);
                    emit_int_width_check(code, relocations, 0, 4294967295);
                    push(code, 80);
                } else if name == "u64" || name == "std::core::to_u64" {
                    push(code, 88);
                    emit_int_width_check(code, relocations, 0, 9223372036854775807);
                    push(code, 80);
                } else if name == "chars" || name == "std::str::chars" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -40);
                    push(code, 80);
                } else if name == "trim" || name == "std::str::trim" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -43);
                    push(code, 80);
                } else if name == "upper" || name == "std::str::upper" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -103);
                    push(code, 80);
                } else if name == "lower" || name == "std::str::lower" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -104);
                    push(code, 80);
                } else if name == "split" || name == "std::str::split" || name == "join" || name == "std::str::join" {
                    emit_bytes(code, [89, 88]);
                    if name == "split" || name == "std::str::split" { add_relocation(relocations, emit_branch(code, [232]), -46); }
                    else { add_relocation(relocations, emit_branch(code, [232]), -47); }
                    push(code, 80);
                } else if name == "ord" || name == "std::str::ord" || name == "chr" || name == "std::str::chr" {
                    push(code, 88);
                    if name == "ord" || name == "std::str::ord" { add_relocation(relocations, emit_branch(code, [232]), -41); }
                    else { add_relocation(relocations, emit_branch(code, [232]), -42); }
                    push(code, 80);
                } else if name == "args" || name == "std::io::args" {
                    add_relocation(relocations, emit_branch(code, [232]), -32);
                    push(code, 80);
                } else if name == "exit" || name == "std::io::exit" {
                    emit_bytes(code, [95, 184, 231, 0, 0, 0, 15, 5]);
                    emit_bytes(code, [106, 0]);
                } else if name == "panic" || name == "std::core::panic" {
                    emit_bytes(code, [88, 191, 1, 0, 0, 0, 184, 231, 0, 0, 0, 15, 5]);
                } else if name == "read_file" || name == "std::fs::read_file" || name == "std::fs::read_bytes" {
                    push(code, 88);
                    if name == "std::fs::read_bytes" { add_relocation(relocations, emit_branch(code, [232]), -36); }
                    else { add_relocation(relocations, emit_branch(code, [232]), -39); }
                    push(code, 80);
                } else if name == "write_file" || name == "std::fs::write_file" || name == "write_bytes" || name == "std::fs::write_bytes" {
                    emit_bytes(code, [89, 88]);
                    if name == "write_bytes" || name == "std::fs::write_bytes" { add_relocation(relocations, emit_branch(code, [232]), -38); }
                    else { add_relocation(relocations, emit_branch(code, [232]), -37); }
                    emit_bytes(code, [49, 192, 80]);
                } else if name == "file_exists" || name == "std::fs::exists" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -48);
                    push(code, 80);
                } else if name == "is_dir" || name == "std::fs::is_dir" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -105);
                    push(code, 80);
                } else if name == "append_file" || name == "std::fs::append_file" {
                    emit_bytes(code, [89, 88]);
                    add_relocation(relocations, emit_branch(code, [232]), -49);
                    emit_bytes(code, [49, 192, 80]);
                } else if name == "remove_file" || name == "std::fs::remove" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -50);
                    emit_bytes(code, [49, 192, 80]);
                } else if name == "mkdir" || name == "std::fs::mkdir" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -51);
                    emit_bytes(code, [49, 192, 80]);
                } else if name == "find" || name == "std::str::find" || name == "starts_with" || name == "std::str::starts_with"
                    || name == "ends_with" || name == "std::str::ends_with" || name == "contains" || name == "std::str::contains" {
                    emit_bytes(code, [89, 88]);
                    var target = -28;
                    if name == "starts_with" || name == "std::str::starts_with" { target = -29; }
                    else if name == "ends_with" || name == "std::str::ends_with" { target = -30; }
                    else if name == "contains" || name == "std::str::contains" { target = -31; }
                    add_relocation(relocations, emit_branch(code, [232]), target);
                    push(code, 80);
                } else if name == "replace" || name == "std::str::replace" {
                    emit_bytes(code, [90, 89, 88]);
                    add_relocation(relocations, emit_branch(code, [232]), -56);
                    push(code, 80);
                } else if name == "slice" || name == "std::core::slice" || name == "std::bytes::slice" || name == "std::str::slice" {
                    let type_stack = normalize_stack(get(reachable, str(pc)));
                    emit_bytes(code, [90, 89, 88]);
                    if get(type_stack, len(type_stack) - 3) == "str" {
                        add_relocation(relocations, emit_branch(code, [232]), -27);
                    } else { add_relocation(relocations, emit_branch(code, [232]), -23); }
                    push(code, 80);
                } else if name == "std::bytes::concat" || name == "std::core::concat" {
                    emit_bytes(code, [89, 88]);
                    add_relocation(relocations, emit_branch(code, [232]), -24);
                    push(code, 80);
                } else if name == "pop" || name == "std::core::pop" {
                    let pop_stack = normalize_stack(get(reachable, str(pc)));
                    push(code, 88);
                    if get(pop_stack, len(pop_stack) - 1) == "any" {
                        emit_bytes(code, [72, 139, 16]);             // mov rdx, [rax]（标签）
                        emit_bytes(code, [72, 131, 250, 4]);         // cmp rdx, 4（list）
                        add_relocation(relocations, emit_branch(code, [15, 133]), -2);
                        emit_bytes(code, [72, 139, 64, 8]);          // mov rax, [rax+8]（列表）
                    }
                    add_relocation(relocations, emit_branch(code, [232]), -13);
                    push(code, 80);
                } else if name == "clone" || name == "std::core::clone" {
                    // 简单后端里值按 id 共享，clone 为恒等操作
                } else if name == "type_of" || name == "std::core::type_of" {
                    let type_stack = normalize_stack(get(reachable, str(pc)));
                    let original_kind = get(type_stack, len(type_stack) - 1);
                    if original_kind == "any" {
                        push(code, 88);
                        add_relocation(relocations, emit_branch(code, [232]), -74);
                        push(code, 80);
                    } else {
                        if starts_with(original_kind, "@") { panic("native argument type for type_of is not determined: " + original_kind); }
                        var text = original_kind;
                        if is_map_type(original_kind) { text = "map"; }
                        else if is_list_type(original_kind) { text = "list"; }
                        let consts = get(program, "consts");
                        var index_table = -1;
                        var i = 0;
                        while i < len(consts) {
                            let item = get(consts, i);
                            if get(item, "tag") == 2 && get(item, "text") == text { index_table = i; break; }
                            i = i + 1;
                        }
                        if index_table < 0 { panic("type_of result constant does not exist: " + text); }
                        push(string_relocations, [emit_branch(code, [72, 141, 5]), index_table]);
                        push(code, 80);
                    }
                } else if name == "print" || name == "std::io::print" || name == "println" || name == "std::io::println" {
                    let type_stack = normalize_stack(get(reachable, str(pc)));
                    let is_newline = name == "println" || name == "std::io::println";
                    var arg_index = 0;
                    while arg_index < c {
                        let kind = get(type_stack, len(type_stack) - c + arg_index);
                        emit_bytes(code, [72, 139, 132, 36]);                // mov rax, [rsp+disp32]
                        write_integer(code, (c - 1 - arg_index) * 8, 4);
                        if kind == "any" {
                            add_relocation(relocations, emit_branch(code, [232]), -73);
                            add_relocation(relocations, emit_branch(code, [232]), -55);
                        } else if kind == "str" { add_relocation(relocations, emit_branch(code, [232]), -55); }
                        else if kind == "bool" {
                            add_relocation(relocations, emit_branch(code, [232]), -8);
                            add_relocation(relocations, emit_branch(code, [232]), -55);
                        } else { add_relocation(relocations, emit_branch(code, [232]), -54); }
                        if arg_index + 1 < c {
                            emit_json_literal_bytes(code, relocations, " ");
                            add_relocation(relocations, emit_branch(code, [232]), -55);
                        }
                        arg_index = arg_index + 1;
                    }
                    if is_newline {
                        emit_json_literal_bytes(code, relocations, "\n");
                        add_relocation(relocations, emit_branch(code, [232]), -55);
                    }
                    emit_bytes(code, [72, 129, 196]);                        // add rsp, c*8（丢弃实参）
                    write_integer(code, c * 8, 4);
                    emit_bytes(code, [49, 192, 80]);                         // xor eax,eax; push rax（unit）
                } else if name == "std::assert::that" || name == "assert" {
                    emit_bytes(code, [88, 72, 133, 192]);
                    add_relocation(relocations, emit_branch(code, [15, 132]), -2);
                    emit_bytes(code, [49, 192, 80]);
                } else if name == "std::assert::eq" {
                    let type_stack = normalize_stack(get(reachable, str(pc)));
                    let left_kind = get(type_stack, len(type_stack) - 2);
                    emit_bytes(code, [89, 88]);
                    if left_kind == "str" {
                        add_relocation(relocations, emit_branch(code, [232]), -7);
                        emit_bytes(code, [72, 133, 192]);
                        add_relocation(relocations, emit_branch(code, [15, 133]), -2);
                    } else {
                        emit_bytes(code, [72, 57, 200]);
                        add_relocation(relocations, emit_branch(code, [15, 133]), -2);
                    }
                    emit_bytes(code, [49, 192, 80]);
                } else if name == "std::assert::fail" || name == "assert::fail" {
                    emit_bytes(code, [88]);
                    add_relocation(relocations, emit_branch(code, [233]), -2);
                    emit_bytes(code, [49, 192, 80]);
                } else if name == "std::time::now_ms" || name == "now_ms" {
                    add_relocation(relocations, emit_branch(code, [232]), -57);
                    push(code, 80);
                } else if name == "std::time::now_sec" || name == "now_sec" {
                    add_relocation(relocations, emit_branch(code, [232]), -58);
                    push(code, 80);
                } else if name == "std::time::sleep_ms" || name == "sleep_ms" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -59);
                    emit_bytes(code, [49, 192, 80]);
                } else if name == "std::time::format_utc" || name == "format_utc" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -71);
                    push(code, 80);
                } else if name == "input" || name == "std::io::input" {
                    if c == 1 {
                        push(code, 88);
                        add_relocation(relocations, emit_branch(code, [232]), -55);
                    }
                    add_relocation(relocations, emit_branch(code, [232]), -60);
                    push(code, 80);
                } else if name == "fnv1a" || name == "std::hash::fnv1a" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -61);
                    push(code, 80);
                } else if name == "sha256" || name == "std::hash::sha256" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -83);
                    push(code, 80);
                } else if name == "rand_int" || name == "std::rand::int" {
                    emit_bytes(code, [89, 88]);
                    add_relocation(relocations, emit_branch(code, [232]), -84);
                    push(code, 80);
                } else if name == "rand_bytes" || name == "std::rand::bytes" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -85);
                    push(code, 80);
                } else if name == "list_dir" || name == "std::fs::list_dir" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -86);
                    push(code, 80);
                } else if name == "json_parse" || name == "std::json::parse" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -87);
                    push(code, 80);
                } else if name == "json_stringify" || name == "std::json::stringify" {
                    let type_stack = normalize_stack(get(reachable, str(pc)));
                    let kind = get(type_stack, len(type_stack) - 1);
                    push(code, 88);
                    if kind != "any" { emit_box_any_value(code, relocations, kind, -72); }
                    add_relocation(relocations, emit_branch(code, [232]), -88);
                    push(code, 80);
                } else if name == "tcp_connect" || name == "std::net::tcp_connect" {
                    emit_bytes(code, [90, 89, 88]);
                    add_relocation(relocations, emit_branch(code, [232]), -95);
                    push(code, 80);
                } else if name == "tcp_serve" || name == "std::net::tcp_serve" {
                    emit_bytes(code, [90, 89, 88]);
                    add_relocation(relocations, emit_branch(code, [232]), -98);
                    push(code, 80);
                } else if name == "http_get" || name == "std::net::http_get" {
                    push(code, 88);
                    emit_bytes(code, [49, 201]);
                    add_relocation(relocations, emit_branch(code, [232]), -96);
                    push(code, 80);
                } else if name == "http_post" || name == "std::net::http_post" {
                    emit_bytes(code, [89, 88]);
                    add_relocation(relocations, emit_branch(code, [232]), -97);
                    push(code, 80);
                } else if name == "hex_encode" || name == "std::encoding::hex_encode" {
                    let type_stack = normalize_stack(get(reachable, str(pc)));
                    let kind = get(type_stack, len(type_stack) - 1);
                    push(code, 88);
                    if kind == "int" { add_relocation(relocations, emit_branch(code, [232]), -4); }
                    else if kind == "bool" { add_relocation(relocations, emit_branch(code, [232]), -8); }
                    add_relocation(relocations, emit_branch(code, [232]), -62);
                    push(code, 80);
                } else if name == "hex_decode" || name == "std::encoding::hex_decode" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -63);
                    push(code, 80);
                } else if name == "base64_encode" || name == "std::encoding::base64_encode" {
                    let type_stack = normalize_stack(get(reachable, str(pc)));
                    let kind = get(type_stack, len(type_stack) - 1);
                    push(code, 88);
                    if kind == "int" { add_relocation(relocations, emit_branch(code, [232]), -4); }
                    else if kind == "bool" { add_relocation(relocations, emit_branch(code, [232]), -8); }
                    add_relocation(relocations, emit_branch(code, [232]), -64);
                    push(code, 80);
                } else if name == "base64_decode" || name == "std::encoding::base64_decode" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -66);
                    push(code, 80);
                } else if name == "len" || name == "std::str::len" {
                    push(code, 88);
                    let type_stack = normalize_stack(get(reachable, str(pc)));
                    let kind = get(type_stack, len(type_stack) - 1);
                    if kind == "any" { add_relocation(relocations, emit_branch(code, [232]), -75); }
                    else if is_list_type(kind) || kind == "bytes" { emit_bytes(code, [72, 139, 0]); }
                    else if is_map_type(kind) { emit_bytes(code, [72, 139, 0, 72, 209, 232]); }
                    else { add_relocation(relocations, emit_branch(code, [232]), -6); }
                    push(code, 80);
                } else if name == "str" || name == "std::core::to_str" {
                    let type_stack = normalize_stack(get(reachable, str(pc)));
                    let kind = get(type_stack, len(type_stack) - 1);
                    if kind == "any" {
                        push(code, 88);
                        add_relocation(relocations, emit_branch(code, [232]), -73);
                        push(code, 80);
                    } else if is_list_type(kind) {
                        push(code, 88);
                        if starts_with(kind, "tuple:") {
                            emit_tuple_to_any_list(code, relocations, kind, -72);
                            emit_bytes(code, [72, 139, 64, 8]);          // 拆箱取盒元素列表
                            emit_list_to_str_value(code, relocations, "any", -73);
                        } else {
                            let element = base_type(slice(kind, 5, len(kind)));
                            if element != "int" && element != "str" && element != "bool" && element != "any" {
                                panic("native str(list) supports only int, str, bool, or any elements");
                            }
                            emit_list_to_str_value(code, relocations, element, -73);
                        }
                        push(code, 80);
                    } else if is_map_type(kind) {
                        push(code, 88);
                        if starts_with(kind, "record:") {
                            emit_record_to_any_map(code, relocations, kind, -72);
                            emit_bytes(code, [72, 139, 64, 8]);          // 拆箱取盒值映射
                        } else {
                            let element = base_type(slice(kind, 4, len(kind)));
                            if element != "any" {
                                emit_map_to_any_map(code, relocations, element, -72);
                                emit_bytes(code, [72, 139, 64, 8]);
                            }
                        }
                        emit_map_to_str_value(code, relocations, -73);
                        push(code, 80);
                    } else if kind != "str" {
                        push(code, 88);
                        if kind == "int" { add_relocation(relocations, emit_branch(code, [232]), -4); }
                        else { add_relocation(relocations, emit_branch(code, [232]), -8); }
                        push(code, 80);
                    }
                } else if name == "some" || name == "std::option::some" || name == "ok" || name == "std::result::ok" {
                    emit_bytes(code, [88, 106, 1, 80]);   // pop rax; push 1; push rax
                    emit_pair_make(code, relocations);
                } else if name == "none" || name == "std::option::none" {
                    emit_bytes(code, [106, 0, 106, 0]);   // push 0; push 0
                    emit_pair_make(code, relocations);
                } else if name == "err" || name == "std::result::err" {
                    emit_bytes(code, [88, 106, 0, 80]);   // pop rax; push 0; push rax
                    emit_pair_make(code, relocations);
                } else if name == "is_some" || name == "std::option::is_some" || name == "is_ok" || name == "std::result::is_ok" {
                    emit_bytes(code, [88, 72, 139, 64, 16, 72, 139, 0]);         // rax = tag
                    emit_bytes(code, [72, 131, 248, 1, 15, 148, 192, 15, 182, 192, 80]); // cmp 1; sete; movzx; push
                } else if name == "is_none" || name == "std::option::is_none" || name == "is_err" || name == "std::result::is_err" {
                    emit_bytes(code, [88, 72, 139, 64, 16, 72, 139, 0]);         // rax = tag
                    emit_bytes(code, [72, 131, 248, 0, 15, 148, 192, 15, 182, 192, 80]); // cmp 0; sete; movzx; push
                } else if name == "unwrap" || name == "std::option::unwrap" || name == "std::result::unwrap" {
                    emit_bytes(code, [88, 72, 139, 72, 16, 72, 139, 9, 72, 131, 249, 1]); // rcx = tag; cmp 1
                    let bad = emit_branch(code, [15, 133]);      // jne fail
                    add_relocation(relocations, bad, -2);
                    emit_bytes(code, [72, 139, 64, 16, 72, 139, 64, 8, 80]); // rax = value; push
                } else if name == "unwrap_err" || name == "std::result::unwrap_err" {
                    emit_bytes(code, [88, 72, 139, 72, 16, 72, 139, 9, 72, 131, 249, 0]); // rcx = tag; cmp 0
                    let bad = emit_branch(code, [15, 133]);      // jne fail
                    add_relocation(relocations, bad, -2);
                    emit_bytes(code, [72, 139, 64, 16, 72, 139, 64, 8, 80]); // rax = value; push
                } else if name == "unwrap_or" || name == "std::option::unwrap_or" || name == "std::result::unwrap_or" {
                    emit_bytes(code, [89, 88]);                  // pop rcx (default); pop rax (option)
                    emit_bytes(code, [72, 139, 80, 16, 72, 139, 18]); // rdx = tag
                    emit_bytes(code, [72, 131, 250, 1]);         // cmp rdx, 1
                    let use_default = emit_branch(code, [15, 133]);
                    emit_bytes(code, [72, 139, 64, 16, 72, 139, 64, 8]); // rax = value
                    let done = emit_branch(code, [233]);
                    patch_branch(code, use_default, len(code));
                    emit_bytes(code, [72, 137, 200]);            // mov rax, rcx
                    patch_branch(code, done, len(code));
                    push(code, 80);
                } else if name == "mmio_read8" || name == "std::mmio::read8" {
                    emit_bytes(code, [88, 15, 182, 0, 80]);      // pop rax; movzx eax, byte [rax]; push
                } else if name == "mmio_read16" || name == "std::mmio::read16" {
                    emit_bytes(code, [88, 15, 183, 0, 80]);      // pop rax; movzx eax, word [rax]; push
                } else if name == "mmio_read32" || name == "std::mmio::read32" {
                    emit_bytes(code, [88, 139, 0, 80]);          // pop rax; mov eax, [rax]; push
                } else if name == "mmio_read64" || name == "std::mmio::read64" {
                    emit_bytes(code, [88, 72, 139, 0, 80]);      // pop rax; mov rax, [rax]; push
                } else if name == "mmio_write8" || name == "std::mmio::write8" {
                    emit_bytes(code, [89, 88, 136, 8, 49, 192, 80]); // pop rcx; pop rax; mov [rax], cl; push 0
                } else if name == "mmio_write16" || name == "std::mmio::write16" {
                    emit_bytes(code, [89, 88, 102, 137, 8, 49, 192, 80]); // mov [rax], cx
                } else if name == "mmio_write32" || name == "std::mmio::write32" {
                    emit_bytes(code, [89, 88, 137, 8, 49, 192, 80]); // mov [rax], ecx
                } else if name == "mmio_write64" || name == "std::mmio::write64" {
                    emit_bytes(code, [89, 88, 72, 137, 8, 49, 192, 80]); // mov [rax], rcx
                } else if name == "mmio_barrier" || name == "std::mmio::barrier" {
                    emit_bytes(code, [15, 174, 240, 49, 192, 80]); // mfence; push 0
                } else if name == "ptr_read_u8" || name == "std::core::ptr_read_u8" {
                    emit_bytes(code, [88, 15, 182, 0, 80]);      // pop rax; movzx eax, byte [rax]; push
                } else if name == "ptr_read_u16" || name == "std::core::ptr_read_u16" {
                    emit_bytes(code, [88, 15, 183, 0, 80]);      // pop rax; movzx eax, word [rax]; push
                } else if name == "ptr_read_u32" || name == "std::core::ptr_read_u32" {
                    emit_bytes(code, [88, 139, 0, 80]);          // pop rax; mov eax, [rax]; push
                } else if name == "ptr_read_u64" || name == "std::core::ptr_read_u64" {
                    emit_bytes(code, [88, 72, 139, 0, 80]);      // pop rax; mov rax, [rax]; push
                } else if name == "ptr_write_u8" || name == "std::core::ptr_write_u8" {
                    emit_bytes(code, [89, 88, 136, 8, 49, 192, 80]); // pop rcx; pop rax; mov [rax], cl; push 0
                } else if name == "ptr_write_u16" || name == "std::core::ptr_write_u16" {
                    emit_bytes(code, [89, 88, 102, 137, 8, 49, 192, 80]); // mov [rax], cx
                } else if name == "ptr_write_u32" || name == "std::core::ptr_write_u32" {
                    emit_bytes(code, [89, 88, 137, 8, 49, 192, 80]); // mov [rax], ecx
                } else if name == "ptr_write_u64" || name == "std::core::ptr_write_u64" {
                    emit_bytes(code, [89, 88, 72, 137, 8, 49, 192, 80]); // mov [rax], rcx
                } else if name == "std::testing::seed" {
                    push(code, 88);                    // pop rax（no-op 种子）
                    emit_bytes(code, [49, 192, 80]);   // xor eax,eax; push 0
                } else if name == "null_ptr" || name == "std::core::null_ptr" {
                    emit_bytes(code, [49, 192, 80]);
                } else if name == "cstr" || name == "std::core::cstr" {
                    emit_bytes(code, [88]);
                    emit_bytes(code, [76, 139, 0]);
                    emit_bytes(code, [77, 137, 235]);
                    emit_bytes(code, [77, 1, 195]);
                    emit_bytes(code, [73, 131, 195, 1]);
                    emit_bytes(code, [77, 57, 243]);
                    let oom = emit_branch(code, [15, 135]);
                    add_relocation(relocations, oom, -106);
                    emit_bytes(code, [73, 141, 125, 0]);
                    emit_bytes(code, [72, 141, 112, 8]);
                    emit_bytes(code, [76, 137, 193]);
                    emit_bytes(code, [243, 164]);
                    emit_bytes(code, [198, 7, 0]);
                    emit_bytes(code, [76, 137, 232]);
                    emit_bytes(code, [77, 137, 221]);
                    emit_bytes(code, [80]);
                } else if name == "malloc" || name == "std::core::malloc" {
                    emit_bytes(code, [88]);
                    emit_bytes(code, [72, 131, 192, 15]);
                    emit_bytes(code, [72, 131, 224, 240]);
                    emit_bytes(code, [77, 141, 92, 5, 0]);
                    emit_bytes(code, [77, 57, 243]);
                    let oom = emit_branch(code, [15, 135]);
                    add_relocation(relocations, oom, -106);
                    emit_bytes(code, [76, 137, 232]);
                    emit_bytes(code, [77, 137, 221]);
                    emit_bytes(code, [80]);
                } else if name == "free" || name == "std::core::free" {
                    emit_bytes(code, [88, 49, 192, 80]);
                } else if name == "cwd" || name == "std::env::cwd" {
                    emit_bytes(code, [72, 129, 236, 0, 16, 0, 0]);        // sub rsp, 4096
                    emit_bytes(code, [72, 137, 231, 190, 0, 16, 0, 0, 184, 79, 0, 0, 0, 15, 5]); // getcwd(rsp, 4096)
                    emit_bytes(code, [72, 133, 192]);                     // test rax, rax
                    let bad = emit_branch(code, [15, 136]);               // js fail
                    add_relocation(relocations, bad, -2);
                    emit_bytes(code, [72, 255, 200]);                     // dec rax（getcwd 返回长度含 NUL）
                    emit_bytes(code, [72, 141, 72, 8, 76, 137, 234, 72, 1, 202]); // rcx=len+8; rdx=r13+size
                    emit_bytes(code, [76, 57, 242]);                      // cmp rdx, r14
                    let oom = emit_branch(code, [15, 135]);               // ja fail
                    add_relocation(relocations, oom, -106);
                    emit_bytes(code, [73, 137, 69, 0]);                   // [r13] = len
                    emit_bytes(code, [73, 141, 125, 8, 72, 137, 230, 72, 137, 193, 243, 164]); // copy bytes
                    emit_bytes(code, [76, 137, 233, 73, 137, 213, 72, 137, 200]); // rcx=r13; r13=rdx; rax=rcx
                    emit_bytes(code, [72, 129, 196, 0, 16, 0, 0]);        // add rsp, 4096
                    push(code, 80);
                } else if name == "env_get" || name == "std::env::get" {
                    push(code, 88);                                   // pop rax（name）
                    add_relocation(relocations, emit_branch(code, [232]), -68);
                    push(code, 80);                                   // push 结果
                } else if name == "env_set" || name == "std::env::set" {
                    let type_stack = normalize_stack(get(reachable, str(pc)));
                    let value_kind = get(type_stack, len(type_stack) - 1);
                    emit_bytes(code, [89, 88]);                       // pop rcx（value）；pop rax（name）
                    if value_kind != "str" {
                        push(code, 80);                               // 保存 name
                        emit_bytes(code, [72, 137, 200]);             // mov rax, rcx（value）
                        if value_kind == "int" { add_relocation(relocations, emit_branch(code, [232]), -4); }
                        else { add_relocation(relocations, emit_branch(code, [232]), -8); }
                        emit_bytes(code, [72, 137, 193]);             // mov rcx, rax
                        push(code, 88);                               // 恢复 name -> rax
                    }
                    add_relocation(relocations, emit_branch(code, [232]), -69);
                    emit_bytes(code, [49, 192, 80]);                  // push unit
                } else if name == "env_all" || name == "std::env::all" {
                    add_relocation(relocations, emit_branch(code, [232]), -70);
                    push(code, 80);
                } else if name == "task_spawn" || name == "std::task::spawn" {
                    emit_bytes(code, [89, 88]);                       // pop args; pop name
                    add_relocation(relocations, emit_branch(code, [232]), -77);
                    push(code, 80);
                } else if name == "task_join" || name == "std::task::join" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -76);
                    push(code, 80);
                } else if name == "wait_all" || name == "std::task::wait_all" {
                    add_relocation(relocations, emit_branch(code, [232]), -81);
                    emit_bytes(code, [49, 192, 80]);
                } else if name == "task_chan" || name == "std::task::chan" {
                    add_relocation(relocations, emit_branch(code, [232]), -78);
                    push(code, 80);
                } else if name == "task_send" || name == "std::task::send" {
                    emit_bytes(code, [89, 88]);                       // pop value; pop channel
                    add_relocation(relocations, emit_branch(code, [232]), -79);
                    emit_bytes(code, [49, 192, 80]);
                } else if name == "task_recv" || name == "std::task::recv" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -80);
                    push(code, 80);
                } else if is_extern_func(program, name) {
                    // extern "C" 调用：str 实参先转 C 串，再按 SysV 寄存器传参，经 GOT 槽间接调用。
                    let ext_stack = normalize_stack(get(reachable, str(pc)));
                    var xi = 0;
                    while xi < c {
                        let arg_kind = get(ext_stack, len(ext_stack) - c + xi);
                        if arg_kind == "str" {
                            let off = (c - 1 - xi) * 8;
                            if off < 128 {
                                emit_bytes(code, [72, 139, 68, 36, off]);
                                emit_cstr_convert(code, relocations);
                                emit_bytes(code, [72, 137, 68, 36, off]);
                            } else {
                                emit_bytes(code, [72, 139, 132, 36]);
                                write_integer(code, off, 4);
                                emit_cstr_convert(code, relocations);
                                emit_bytes(code, [72, 137, 132, 36]);
                                write_integer(code, off, 4);
                            }
                        }
                        xi = xi + 1;
                    }
                    var ri = c;
                    while ri > 0 {
                        ri = ri - 1;
                        emit_pop_arg(code, ri);
                    }
                    let slot = extern_slot(name);
                    add_relocation(relocations, emit_branch(code, [255, 21]), -1000 - slot);
                    push(code, 80);
                } else {
                    let type_stack = normalize_stack(get(reachable, str(pc)));
                    let kind = get(type_stack, len(type_stack) - 1);
                    push(code, 88);
                    if kind == "any" {
                        add_relocation(relocations, emit_branch(code, [232]), -73);
                        add_relocation(relocations, emit_branch(code, [232]), -3);
                    } else if kind == "bool" {
                        add_relocation(relocations, emit_branch(code, [232]), -8);
                        add_relocation(relocations, emit_branch(code, [232]), -3);
                    } else if kind == "str" { add_relocation(relocations, emit_branch(code, [232]), -3); }
                    else { add_relocation(relocations, emit_branch(code, [232]), -1); }
                    emit_bytes(code, [49, 192, 80]);
                }
            }
            else if op == 28 {
                let type_stack = normalize_stack(get(reachable, str(pc)));
                let return_kind = get(type_stack, len(type_stack) - 1);
                let sig_return = get(get(signatures, str(id)), "return");
                emit_bytes(code, [88]);                                   // pop rax
                if sig_return == "any" && return_kind != "any" {
                    emit_box_any_value(code, relocations, return_kind, -72);
                }
                emit_bytes(code, [201, 195]);                              // leave; ret
            }
            else if op == 31 { emit_bytes(code, [106, 1]); }
            else if op == 32 || op == 33 { emit_bytes(code, [106, 0]); }
            else { panic("unemitted opcode"); }
        }
        pc = pc + 1;
    }
    i = 0;
    while i < len(jump) {
        let item = get(jump, i);
        patch_branch(code, get(item, 0), get(address, get(item, 1)));
        i = i + 1;
    }
}

// 把 rax 中的有符号整数转换为十进制并输出，包含换行。
fn emit_print(code: bytes, newline: bool) -> unit {
    emit_bytes(code, [72, 131, 236, 40]); // sub rsp,40
    if newline { emit_bytes(code, [72, 141, 116, 36, 39, 198, 6, 10]); }
    else { emit_bytes(code, [72, 141, 116, 36, 40]); }
    emit_bytes(code, [73, 137, 192, 72, 133, 192]); // 保存符号
    let positive = emit_branch(code, [15, 137]); // jns
    emit_bytes(code, [72, 247, 216]); // neg，按无符号数处理最小整数
    patch_branch(code, positive, len(code));
    emit_bytes(code, [72, 185]); write_integer(code, 10, 8); // rcx = 10
    let loop = len(code);
    emit_bytes(code, [49, 210, 72, 247, 241, 128, 194, 48]); // div rcx，余数转字符
    emit_bytes(code, [72, 255, 206, 136, 22, 72, 133, 192]); // 写入数字
    let continue_branch = emit_branch(code, [15, 133]);
    patch_branch(code, continue_branch, loop);
    emit_bytes(code, [77, 133, 192]); // test r8,r8
    let no_negative = emit_branch(code, [15, 137]);
    emit_bytes(code, [72, 255, 206, 198, 6, 45]);
    patch_branch(code, no_negative, len(code));
    emit_bytes(code, [72, 141, 84, 36, 40, 72, 41, 242]); // rdx = 结束地址 - rsi
    emit_bytes(code, [184, 1, 0, 0, 0, 191, 1, 0, 0, 0, 15, 5]); // write
    emit_bytes(code, [72, 131, 196, 40, 195]);
}

// 字符串地址指向八字节长度，后接 UTF-8 内容。
fn emit_string_print(code: bytes, newline: bool) -> unit {
    emit_bytes(code, [72, 139, 16, 72, 141, 112, 8]); // rdx = 长度，rsi = 内容
    emit_bytes(code, [184, 1, 0, 0, 0, 191, 1, 0, 0, 0, 15, 5]);
    if newline {
        emit_bytes(code, [106, 10, 72, 137, 230, 186, 1, 0, 0, 0]); // 栈上newline
        emit_bytes(code, [184, 1, 0, 0, 0, 191, 1, 0, 0, 0, 15, 5, 72, 131, 196, 8]);
    }
    emit_bytes(code, [195]);
}

// r13 为堆游标，r14 为堆末地址。字符串布局为长度与 UTF-8 字节。
fn initialize_heap(code: bytes, relocations: list, global_count: int) -> unit {
    emit_bytes(code, [73, 137, 228]); // 保存进程初始栈
    emit_bytes(code, [184, 9, 0, 0, 0, 49, 255, 190, 0, 0, 0, 32]);
    emit_bytes(code, [186, 3, 0, 0, 0, 65, 186, 34, 0, 0, 0]);
    emit_bytes(code, [73, 199, 192, 255, 255, 255, 255, 69, 49, 201, 15, 5]);
    emit_bytes(code, [72, 61, 1, 240, 255, 255]); // mmap 错误范围
    add_relocation(relocations, emit_branch(code, [15, 131]), -2);
    emit_bytes(code, [73, 137, 197, 77, 141, 181, 0, 0, 0, 32]);
    emit_bytes(code, [73, 137, 199, 73, 129, 197]); // r15 保存全局槽起点
    write_integer(code, (global_count + 3) * 8, 4);
    emit_bytes(code, [77, 137, 167]); // mov [r15+disp32],r12
    write_integer(code, global_count * 8, 4);
    emit_bytes(code, [49, 192, 73, 137, 135]); // 环境覆盖表槽清零
    write_integer(code, (global_count + 1) * 8, 4);
    emit_bytes(code, [49, 192, 73, 137, 135]); // 任务列表槽清零
    write_integer(code, (global_count + 2) * 8, 4);
}

fn emit_integer_to_string(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 131, 236, 48, 72, 141, 116, 36, 48]); // 栈上暂存数字
    emit_bytes(code, [73, 137, 192, 72, 133, 192]);
    let positive = emit_branch(code, [15, 137]);
    emit_bytes(code, [72, 247, 216]);
    patch_branch(code, positive, len(code));
    emit_bytes(code, [72, 185]); write_integer(code, 10, 8);
    let loop = len(code);
    emit_bytes(code, [49, 210, 72, 247, 241, 128, 194, 48, 72, 255, 206, 136, 22, 72, 133, 192]);
    let continue_branch = emit_branch(code, [15, 133]);
    patch_branch(code, continue_branch, loop);
    emit_bytes(code, [77, 133, 192]);
    let no_negative = emit_branch(code, [15, 137]);
    emit_bytes(code, [72, 255, 206, 198, 6, 45]);
    patch_branch(code, no_negative, len(code));
    emit_bytes(code, [72, 141, 84, 36, 48, 72, 41, 242]); // rdx = 长度
    emit_bytes(code, [77, 141, 85, 32, 77, 57, 242]); // r10 = 新游标
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [76, 137, 232, 73, 137, 85, 0, 73, 141, 125, 8, 77, 137, 213]);
    emit_bytes(code, [72, 137, 209, 243, 164, 72, 131, 196, 48, 195]);
}

fn emit_concat(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 139, 16, 76, 139, 1, 73, 137, 203, 73, 137, 209, 77, 1, 193]);
    emit_bytes(code, [77, 137, 234, 77, 1, 202, 73, 131, 194, 8, 77, 57, 242]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [76, 137, 239, 76, 137, 15, 72, 141, 112, 8, 76, 137, 232]);
    emit_bytes(code, [72, 131, 199, 8, 72, 137, 209, 243, 164]);
    emit_bytes(code, [73, 141, 115, 8, 76, 137, 193, 243, 164, 77, 137, 213, 195]);
}

fn emit_bool_to_string(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [77, 141, 85, 16, 77, 57, 242]); // 预留十六字节
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [72, 133, 192]);
    let false_value = emit_branch(code, [15, 132]);
    emit_bytes(code, [73, 199, 69, 0, 4, 0, 0, 0, 65, 199, 69, 8, 116, 114, 117, 101]);
    let done = emit_branch(code, [233]);
    patch_branch(code, false_value, len(code));
    emit_bytes(code, [73, 199, 69, 0, 5, 0, 0, 0, 65, 199, 69, 8, 102, 97, 108, 115, 65, 198, 69, 12, 101]);
    patch_branch(code, done, len(code));
    emit_bytes(code, [76, 137, 232, 77, 137, 213, 195]);
}

// UTF-8 字符数等于非续字节数。
fn emit_char_length(code: bytes) -> unit {
    emit_bytes(code, [72, 139, 16, 72, 141, 112, 8, 49, 201, 69, 49, 192]);
    let loop = len(code);
    emit_bytes(code, [73, 57, 208]);
    let end = emit_branch(code, [15, 131]);
    emit_bytes(code, [66, 15, 182, 4, 6, 37, 192, 0, 0, 0, 61, 128, 0, 0, 0]);
    let cont_byte = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 255, 193]);
    patch_branch(code, cont_byte, len(code));
    emit_bytes(code, [73, 255, 192]);
    let next_time = emit_branch(code, [233]);
    patch_branch(code, next_time, loop);
    patch_branch(code, end, len(code));
    emit_bytes(code, [72, 137, 200, 195]);
}

// UTF-8 字节顺序与 Unicode 码点字典序一致。
fn emit_string_compare(code: bytes) -> unit {
    emit_bytes(code, [72, 139, 16, 76, 139, 1, 72, 141, 112, 8, 72, 141, 121, 8]);
    let loop = len(code);
    emit_bytes(code, [72, 133, 210]);
    let left_end = emit_branch(code, [15, 132]);
    emit_bytes(code, [77, 133, 192]);
    let right_end = emit_branch(code, [15, 132]);
    emit_bytes(code, [15, 182, 6, 15, 182, 15, 57, 200]);
    let small = emit_branch(code, [15, 130]);
    let large = emit_branch(code, [15, 135]);
    emit_bytes(code, [72, 255, 198, 72, 255, 199, 72, 255, 202, 73, 255, 200]);
    let duplicate = emit_branch(code, [233]);
    patch_branch(code, duplicate, loop);
    patch_branch(code, left_end, len(code));
    emit_bytes(code, [77, 133, 192]);
    let equal = emit_branch(code, [15, 132]);
    let smaller = len(code);
    emit_bytes(code, [72, 199, 192, 255, 255, 255, 255, 195]);
    let larger = len(code);
    emit_bytes(code, [184, 1, 0, 0, 0, 195]);
    patch_branch(code, small, smaller);
    patch_branch(code, large, larger);
    patch_branch(code, right_end, larger);
    patch_branch(code, equal, len(code));
    emit_bytes(code, [49, 192, 195]);
}

// 整数列表头依次保存长度、容量和元素区指针。
fn emit_new_list(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [73, 137, 192, 76, 141, 12, 197, 56, 0, 0, 0]);
    emit_bytes(code, [77, 137, 234, 77, 1, 202, 77, 57, 242]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [76, 137, 232, 77, 137, 69, 0, 77, 141, 72, 4, 77, 137, 77, 8]);
    emit_bytes(code, [77, 141, 77, 24, 77, 137, 77, 16, 77, 137, 213, 195]);
}

// 构造 option/result 的二元组 (tag, payload)：栈上已压好两个元素（元素 0 在下）。
fn emit_pair_make(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 184]); write_integer(code, 2, 8);       // mov rax, 2
    add_relocation(relocations, emit_branch(code, [232]), -11);   // call new_list
    emit_bytes(code, [72, 139, 80, 16]);                          // mov rdx, [rax+16]
    push(code, 89);
    slot_address(code, [72, 137, 138], 8);                        // [rdx+8] = rcx
    push(code, 89);
    slot_address(code, [72, 137, 138], 0);                        // [rdx] = rcx
    push(code, 80);
}

fn emit_list_operations(code: bytes, relocations: list) -> list {
    let entry = [];
    push(entry, len(code)); // get
    emit_bytes(code, [72, 59, 8]);
    add_relocation(relocations, emit_branch(code, [15, 131]), -2);
    emit_bytes(code, [72, 139, 80, 16, 72, 139, 4, 202, 195]);
    push(entry, len(code)); // set
    emit_bytes(code, [72, 59, 8]);
    add_relocation(relocations, emit_branch(code, [15, 131]), -2);
    emit_bytes(code, [76, 139, 64, 16, 73, 137, 20, 200, 72, 137, 208, 195]);
    push(entry, len(code)); // new
    emit_new_list(code, relocations);
    push(entry, len(code)); // push
    emit_bytes(code, [73, 137, 195, 73, 137, 204, 72, 139, 16, 72, 59, 80, 8]);
    let has_space = emit_branch(code, [15, 130]);
    emit_bytes(code, [72, 137, 208, 72, 1, 192]);
    add_relocation(relocations, emit_branch(code, [232]), -11);
    emit_bytes(code, [73, 139, 11, 73, 139, 115, 16, 72, 139, 120, 16, 243, 72, 165]);
    emit_bytes(code, [72, 139, 80, 8, 73, 137, 83, 8, 72, 139, 80, 16, 73, 137, 83, 16]);
    patch_branch(code, has_space, len(code));
    emit_bytes(code, [73, 139, 11, 73, 139, 83, 16, 76, 137, 36, 202, 73, 255, 3, 49, 192, 195]);
    push(entry, len(code)); // pop
    emit_bytes(code, [72, 131, 56, 0]);
    add_relocation(relocations, emit_branch(code, [15, 132]), -2);
    emit_bytes(code, [72, 255, 8, 72, 139, 8, 72, 139, 80, 16, 72, 139, 4, 202, 195]);
    return entry;
}

// 映射以交替的字符串键和值保存，复用列表的分配与扩容。
fn emit_map_operations(code: bytes, relocations: list) -> list {
    let entry = [];
    push(entry, len(code)); // 查找键，返回槽位或 -1，保留映射和键
    emit_bytes(code, [73, 137, 195, 73, 137, 204, 69, 49, 210]);
    let loop = len(code);
    emit_bytes(code, [77, 59, 19]);
    let not_found = emit_branch(code, [15, 131]);
    emit_bytes(code, [73, 139, 83, 16, 74, 139, 4, 210, 76, 137, 225]);
    add_relocation(relocations, emit_branch(code, [232]), -7);
    emit_bytes(code, [72, 133, 192]);
    let found = emit_branch(code, [15, 132]);
    emit_bytes(code, [73, 131, 194, 2]);
    let continue_search = emit_branch(code, [233]);
    patch_branch(code, continue_search, loop);
    patch_branch(code, found, len(code));
    emit_bytes(code, [76, 137, 208, 195]);
    patch_branch(code, not_found, len(code));
    emit_bytes(code, [72, 199, 192, 255, 255, 255, 255, 195]);

    push(entry, len(code)); // get
    add_relocation(relocations, emit_branch(code, [232]), -14);
    emit_bytes(code, [72, 131, 248, 255]);
    add_relocation(relocations, emit_branch(code, [15, 132]), -2);
    emit_bytes(code, [73, 139, 83, 16, 72, 139, 68, 194, 8, 195]);

    push(entry, len(code)); // set
    emit_bytes(code, [82]);
    add_relocation(relocations, emit_branch(code, [232]), -14);
    emit_bytes(code, [90, 72, 131, 248, 255]);
    let new_key = emit_branch(code, [15, 132]);
    emit_bytes(code, [77, 139, 67, 16, 73, 137, 84, 192, 8, 49, 192, 195]);
    patch_branch(code, new_key, len(code));
    emit_bytes(code, [82, 76, 137, 216, 76, 137, 225]);
    add_relocation(relocations, emit_branch(code, [232]), -12);
    emit_bytes(code, [89, 76, 137, 216]);
    add_relocation(relocations, emit_branch(code, [232]), -12);
    emit_bytes(code, [49, 192, 195]);

    push(entry, len(code)); // has
    add_relocation(relocations, emit_branch(code, [232]), -14);
    emit_bytes(code, [72, 131, 248, 255, 15, 149, 192, 15, 182, 192, 195]);

    push(entry, len(code)); // keys，复制键并按字典序排序
    emit_bytes(code, [72, 137, 195, 49, 192]);
    add_relocation(relocations, emit_branch(code, [232]), -11);
    emit_bytes(code, [73, 137, 196, 69, 49, 210]); // rbx 为映射，r12 为结果列表
    let copy = len(code);
    emit_bytes(code, [76, 59, 19]);
    let copy_complete = emit_branch(code, [15, 131]);
    emit_bytes(code, [72, 139, 83, 16, 74, 139, 12, 210, 76, 137, 224, 65, 82, 65, 84]);
    add_relocation(relocations, emit_branch(code, [232]), -12);
    emit_bytes(code, [65, 92, 65, 90, 73, 131, 194, 2]);
    let recopy = emit_branch(code, [233]);
    patch_branch(code, recopy, copy);
    patch_branch(code, copy_complete, len(code));

    emit_bytes(code, [65, 186, 1, 0, 0, 0]);
    let sort = len(code);
    emit_bytes(code, [77, 59, 20, 36]);
    let sort_complete = emit_branch(code, [15, 131]);
    emit_bytes(code, [73, 139, 84, 36, 16, 78, 139, 12, 210, 77, 137, 211]);
    let insert = len(code);
    emit_bytes(code, [77, 133, 219]);
    let place = emit_branch(code, [15, 132]);
    emit_bytes(code, [73, 139, 84, 36, 16, 74, 139, 68, 218, 248, 76, 137, 201]);
    add_relocation(relocations, emit_branch(code, [232]), -7);
    emit_bytes(code, [72, 133, 192]);
    let in_place = emit_branch(code, [15, 142]);
    emit_bytes(code, [73, 139, 84, 36, 16, 74, 139, 68, 218, 248, 74, 137, 4, 218, 73, 255, 203]);
    let continue_insert = emit_branch(code, [233]);
    patch_branch(code, continue_insert, insert);
    patch_branch(code, place, len(code));
    patch_branch(code, in_place, len(code));
    emit_bytes(code, [73, 139, 84, 36, 16, 78, 137, 12, 218, 73, 255, 194]);
    let continue_sort = emit_branch(code, [233]);
    patch_branch(code, continue_sort, sort);
    patch_branch(code, sort_complete, len(code));
    emit_bytes(code, [76, 137, 224, 195]);

    push(entry, len(code)); // del，删除键并向前紧凑移动后续键值对
    add_relocation(relocations, emit_branch(code, [232]), -14);
    emit_bytes(code, [72, 131, 248, 255]);
    let missing_delete_key = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 139, 19, 72, 139, 75, 16]); // rbx=映射，rdx=长度，rcx=元素区，rax=键值槽
    let delete_loop = len(code);
    emit_bytes(code, [76, 141, 64, 2, 73, 57, 208]);
    let delete_complete = emit_branch(code, [15, 141]);
    emit_bytes(code, [78, 139, 12, 193, 76, 137, 12, 193]);
    emit_bytes(code, [78, 139, 76, 193, 8, 76, 137, 76, 193, 8]);
    emit_bytes(code, [72, 131, 192, 2]);
    let continue_delete = emit_branch(code, [233]);
    patch_branch(code, continue_delete, delete_loop);
    patch_branch(code, delete_complete, len(code));
    emit_bytes(code, [72, 131, 43, 2]);
    patch_branch(code, missing_delete_key, len(code));
    emit_bytes(code, [49, 192, 195]);
    return entry;
}

// 区间展开与参考解释器使用相同的长度上限。
fn emit_range(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 137, 202, 72, 41, 194]);
    emit_overflow_check(code, relocations);
    emit_bytes(code, [72, 129, 250]); write_integer(code, 1000000, 4);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [80, 81, 49, 192]);
    add_relocation(relocations, emit_branch(code, [232]), -11);
    emit_bytes(code, [72, 137, 195, 65, 92, 65, 90]);
    let loop = len(code);
    emit_bytes(code, [77, 57, 226]);
    let done = emit_branch(code, [15, 141]);
    emit_bytes(code, [72, 137, 216, 76, 137, 209, 65, 82, 65, 84]);
    add_relocation(relocations, emit_branch(code, [232]), -12);
    emit_bytes(code, [65, 92, 65, 90, 73, 255, 194]);
    let duplicate = emit_branch(code, [233]);
    patch_branch(code, duplicate, loop);
    patch_branch(code, done, len(code));
    emit_bytes(code, [72, 137, 216, 195]);
}

// 字节容器复用整数列表布局，写入时检查字节范围。
fn emit_byte_operations(code: bytes, relocations: list) -> list {
    let entry = [];
    push(entry, len(code)); // 从 UTF-8 字符串复制原始字节
    emit_bytes(code, [80, 49, 192]);
    add_relocation(relocations, emit_branch(code, [232]), -11);
    emit_bytes(code, [73, 137, 196, 91, 69, 49, 210]);
    let copy = len(code);
    emit_bytes(code, [76, 59, 19]);
    let done = emit_branch(code, [15, 131]);
    emit_bytes(code, [66, 15, 182, 76, 19, 8, 76, 137, 224, 65, 82, 65, 84]);
    add_relocation(relocations, emit_branch(code, [232]), -12);
    emit_bytes(code, [65, 92, 65, 90, 73, 255, 194]);
    let duplicate = emit_branch(code, [233]);
    patch_branch(code, duplicate, copy);
    patch_branch(code, done, len(code));
    emit_bytes(code, [76, 137, 224, 195]);

    push(entry, len(code)); // set
    emit_bytes(code, [72, 129, 250]); write_integer(code, 255, 4);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    add_relocation(relocations, emit_branch(code, [233]), -10);
    push(entry, len(code)); // push
    emit_bytes(code, [72, 129, 249]); write_integer(code, 255, 4);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    add_relocation(relocations, emit_branch(code, [233]), -12);

    push(entry, len(code)); // slice，按长度截断起止位置
    emit_bytes(code, [72, 137, 195, 81, 82, 49, 192]);
    add_relocation(relocations, emit_branch(code, [232]), -11);
    emit_bytes(code, [73, 137, 196, 65, 91, 65, 90, 77, 133, 219]);
    let end_non_negative = emit_branch(code, [15, 137]);
    emit_bytes(code, [69, 49, 219]);
    patch_branch(code, end_non_negative, len(code));
    emit_bytes(code, [76, 59, 27]);
    let end_bounded = emit_branch(code, [15, 142]);
    emit_bytes(code, [76, 139, 27]);
    patch_branch(code, end_bounded, len(code));
    emit_bytes(code, [77, 133, 210]);
    let start_non_negative = emit_branch(code, [15, 137]);
    emit_bytes(code, [69, 49, 210]);
    patch_branch(code, start_non_negative, len(code));
    emit_bytes(code, [77, 57, 218]);
    let start_bounded = emit_branch(code, [15, 142]);
    emit_bytes(code, [77, 137, 218]);
    patch_branch(code, start_bounded, len(code));
    let copy_segment = len(code);
    emit_bytes(code, [77, 57, 218]);
    let segment_complete = emit_branch(code, [15, 141]);
    emit_bytes(code, [72, 139, 83, 16, 74, 139, 12, 210, 76, 137, 224, 65, 82, 65, 83, 65, 84]);
    add_relocation(relocations, emit_branch(code, [232]), -12);
    emit_bytes(code, [65, 92, 65, 91, 65, 90, 73, 255, 194]);
    let recopy_segment = emit_branch(code, [233]);
    patch_branch(code, recopy_segment, copy_segment);
    patch_branch(code, segment_complete, len(code));
    emit_bytes(code, [76, 137, 224, 195]);

    push(entry, len(code)); // concat
    emit_bytes(code, [81, 80, 49, 192]);
    add_relocation(relocations, emit_branch(code, [232]), -11);
    emit_bytes(code, [89]);
    add_relocation(relocations, emit_branch(code, [232]), -25);
    emit_bytes(code, [89]);
    add_relocation(relocations, emit_branch(code, [232]), -25);
    emit_bytes(code, [195]);

    push(entry, len(code)); // 向列表追加另一个列表的元素
    emit_bytes(code, [73, 137, 196, 72, 137, 203, 69, 49, 210]);
    let append = len(code);
    emit_bytes(code, [76, 59, 19]);
    let append_complete = emit_branch(code, [15, 131]);
    emit_bytes(code, [72, 139, 83, 16, 74, 139, 12, 210, 76, 137, 224, 65, 82, 65, 84]);
    add_relocation(relocations, emit_branch(code, [232]), -12);
    emit_bytes(code, [65, 92, 65, 90, 73, 255, 194]);
    let reappend = emit_branch(code, [233]);
    patch_branch(code, reappend, append);
    patch_branch(code, append_complete, len(code));
    emit_bytes(code, [76, 137, 224, 195]);
    return entry;
}

fn compare_and_branch(code: bytes, compare: list, value: int, condition: list) -> int {
    emit_bytes(code, compare);
    write_integer(code, value, 4);
    return emit_branch(code, condition);
}

// 将字节转换为 UTF-8 字符串，非法序列按参考运行时替换为 U+FFFD。
fn emit_bytes_to_string(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [76, 139, 8, 72, 139, 80, 16]); // r9 为长度，rdx 为元素区
    emit_bytes(code, [77, 137, 202, 79, 141, 20, 82, 73, 131, 194, 15, 73, 131, 226, 248]);
    emit_bytes(code, [77, 1, 234, 77, 57, 242]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [77, 137, 235, 77, 141, 101, 8, 77, 137, 213, 69, 49, 210]);
    let loop = len(code);
    emit_bytes(code, [77, 57, 202]);
    let done = emit_branch(code, [15, 131]);
    emit_bytes(code, [74, 139, 12, 210]); // rcx 为首字节
    let single_byte = compare_and_branch(code, [129, 249], 127, [15, 134]);
    let invalid_first_byte = compare_and_branch(code, [129, 249], 194, [15, 130]);
    let two_bytes = compare_and_branch(code, [129, 249], 223, [15, 134]);
    let three_bytes = compare_and_branch(code, [129, 249], 239, [15, 134]);
    let invalid_last_first = compare_and_branch(code, [129, 249], 244, [15, 135]);
    emit_bytes(code, [65, 184, 4, 0, 0, 0]);
    let four_byte_check = emit_branch(code, [233]);
    patch_branch(code, two_bytes, len(code));
    emit_bytes(code, [65, 184, 2, 0, 0, 0]);
    let two_byte_check = emit_branch(code, [233]);
    patch_branch(code, three_bytes, len(code));
    emit_bytes(code, [65, 184, 3, 0, 0, 0]);
    patch_branch(code, four_byte_check, len(code));
    patch_branch(code, two_byte_check, len(code));
    emit_bytes(code, [184, 1, 0, 0, 0]);
    let check = len(code);
    emit_bytes(code, [76, 57, 192]);
    let valid = emit_branch(code, [15, 131]);
    emit_bytes(code, [76, 137, 214, 72, 1, 198, 76, 57, 206]);
    let truncate = emit_branch(code, [15, 131]);
    emit_bytes(code, [72, 139, 52, 242]); // rsi 为续字节
    let invalid_cont_one = compare_and_branch(code, [129, 254], 128, [15, 130]);
    let invalid_cont_two = compare_and_branch(code, [129, 254], 191, [15, 135]);
    emit_bytes(code, [72, 131, 248, 1]);
    let post_check = emit_branch(code, [15, 133]);
    let error = [truncate, invalid_cont_one, invalid_cont_two];
    let limit = [[224, 160, [15, 130]], [237, 159, [15, 135]], [240, 144, [15, 130]], [244, 143, [15, 135]]];
    var i = 0;
    while i < len(limit) {
        let item = get(limit, i);
        let next_item = compare_and_branch(code, [129, 249], get(item, 0), [15, 133]);
        push(error, compare_and_branch(code, [129, 254], get(item, 1), get(item, 2)));
        patch_branch(code, next_item, len(code));
        i = i + 1;
    }
    patch_branch(code, post_check, len(code));
    emit_bytes(code, [72, 255, 192]);
    let recheck = emit_branch(code, [233]);
    patch_branch(code, recheck, check);
    patch_branch(code, single_byte, len(code));
    emit_bytes(code, [65, 184, 1, 0, 0, 0]);
    patch_branch(code, valid, len(code));
    let copy = len(code);
    emit_bytes(code, [74, 139, 52, 210, 65, 136, 52, 36, 73, 255, 196, 73, 255, 194, 73, 255, 200]);
    let recopy = emit_branch(code, [15, 133]);
    patch_branch(code, recopy, copy);
    let continue_branch = emit_branch(code, [233]);
    patch_branch(code, continue_branch, loop);
    patch_branch(code, invalid_first_byte, len(code));
    patch_branch(code, invalid_last_first, len(code));
    emit_bytes(code, [184, 1, 0, 0, 0]);
    i = 0;
    while i < len(error) { patch_branch(code, get(error, i), len(code)); i = i + 1; }
    emit_bytes(code, [73, 1, 194, 65, 198, 4, 36, 239, 65, 198, 68, 36, 1, 191, 65, 198, 68, 36, 2, 189]);
    emit_bytes(code, [73, 131, 196, 3]);
    let replace_complete = emit_branch(code, [233]);
    patch_branch(code, replace_complete, loop);
    patch_branch(code, done, len(code));
    emit_bytes(code, [76, 137, 224, 76, 41, 216, 72, 131, 232, 8, 73, 137, 3, 76, 137, 216, 195]);
}

// 字符串截取按 Unicode 码点计数，输出独立的 UTF-8 字符串。
fn emit_string_slice(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 137, 195, 73, 137, 200, 73, 137, 209, 49, 192]);
    emit_bytes(code, [77, 133, 192, 76, 15, 72, 192, 77, 133, 201, 76, 15, 72, 200]);
    emit_bytes(code, [77, 57, 200, 77, 15, 79, 193, 69, 49, 210, 69, 49, 219, 69, 49, 228]);
    let loop = len(code);
    emit_bytes(code, [77, 57, 195]);
    let past_start = emit_branch(code, [15, 143]);
    emit_bytes(code, [77, 137, 212]);
    patch_branch(code, past_start, len(code));
    emit_bytes(code, [77, 57, 203]);
    let to_endpoint = emit_branch(code, [15, 141]);
    emit_bytes(code, [76, 59, 19]);
    let to_end = emit_branch(code, [15, 131]);
    emit_bytes(code, [73, 255, 194, 73, 255, 195]);
    let jump_cont_byte = len(code);
    emit_bytes(code, [76, 59, 19]);
    let next_char = emit_branch(code, [15, 131]);
    emit_bytes(code, [66, 15, 182, 68, 19, 8, 37, 192, 0, 0, 0, 61, 128, 0, 0, 0]);
    let continue_byte = emit_branch(code, [15, 133]);
    emit_bytes(code, [73, 255, 194]);
    let recont_byte = emit_branch(code, [233]);
    patch_branch(code, recont_byte, jump_cont_byte);
    patch_branch(code, continue_byte, loop);
    patch_branch(code, next_char, loop);
    patch_branch(code, to_endpoint, len(code));
    patch_branch(code, to_end, len(code));
    emit_bytes(code, [76, 137, 210, 76, 41, 226, 77, 141, 84, 21, 8, 77, 57, 242]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [76, 137, 232, 73, 137, 85, 0, 73, 141, 125, 8, 74, 141, 116, 35, 8]);
    emit_bytes(code, [72, 137, 209, 243, 164, 77, 137, 213, 195]);
}

// 查找返回 UTF-8 字节偏移，前缀、后缀与包含判断复用同一比较过程。
fn emit_string_search(code: bytes) -> list {
    let entry = [];
    let call = [];
    let pattern = [0, 1, 2, 0];
    var i = 0;
    while i < len(pattern) {
        push(entry, len(code));
        emit_bytes(code, [65, 188]); write_integer(code, get(pattern, i), 4);
        push(call, emit_branch(code, [232]));
        if i != 0 { emit_bytes(code, [72, 131, 248, 255, 15, 149, 192, 15, 182, 192]); }
        emit_bytes(code, [195]);
        i = i + 1;
    }
    let find = len(code);
    i = 0;
    while i < len(call) { patch_branch(code, get(call, i), find); i = i + 1; }
    emit_bytes(code, [76, 139, 0, 76, 139, 9, 72, 141, 80, 8, 72, 141, 113, 8, 77, 57, 193]);
    let fail = [emit_branch(code, [15, 135])];
    emit_bytes(code, [77, 41, 200, 69, 49, 210, 65, 131, 252, 2]);
    let from_start = emit_branch(code, [15, 133]);
    emit_bytes(code, [77, 137, 194]);
    patch_branch(code, from_start, len(code));
    let outer_loop = len(code);
    emit_bytes(code, [69, 49, 219]);
    let inner_loop = len(code);
    emit_bytes(code, [77, 57, 203]);
    let found = emit_branch(code, [15, 132]);
    emit_bytes(code, [76, 137, 208, 76, 1, 216, 15, 182, 12, 2, 66, 58, 12, 30]);
    let mismatch = emit_branch(code, [15, 133]);
    emit_bytes(code, [73, 255, 195]);
    let recompare = emit_branch(code, [233]);
    patch_branch(code, recompare, inner_loop);
    patch_branch(code, mismatch, len(code));
    emit_bytes(code, [69, 133, 228]);
    push(fail, emit_branch(code, [15, 133]));
    emit_bytes(code, [73, 255, 194, 77, 57, 194]);
    let continue_search = emit_branch(code, [15, 134]);
    patch_branch(code, continue_search, outer_loop);
    i = 0;
    while i < len(fail) { patch_branch(code, get(fail, i), len(code)); i = i + 1; }
    emit_bytes(code, [72, 199, 192, 255, 255, 255, 255, 195]);
    patch_branch(code, found, len(code));
    emit_bytes(code, [76, 137, 208, 195]);
    return entry;
}

// 从 Linux 初始栈读取命令行参数，跳过程序路径。
fn emit_args(code: bytes, relocations: list, global_count: int) -> unit {
    emit_bytes(code, [73, 139, 159]); write_integer(code, global_count * 8, 4);
    emit_bytes(code, [72, 139, 3, 72, 255, 200]);
    add_relocation(relocations, emit_branch(code, [232]), -11);
    emit_bytes(code, [73, 137, 196, 69, 49, 210]);
    let param_loop = len(code);
    emit_bytes(code, [77, 59, 20, 36]);
    let done = emit_branch(code, [15, 131]);
    emit_bytes(code, [74, 139, 116, 211, 16, 49, 201]);
    let length_loop = len(code);
    emit_bytes(code, [128, 60, 14, 0]);
    let end_length = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 255, 193]);
    let recount = emit_branch(code, [233]);
    patch_branch(code, recount, length_loop);
    patch_branch(code, end_length, len(code));
    emit_bytes(code, [77, 141, 92, 13, 8, 77, 57, 243]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [76, 137, 232, 73, 137, 77, 0, 73, 141, 125, 8, 243, 164, 77, 137, 221]);
    emit_bytes(code, [73, 139, 84, 36, 16, 74, 137, 4, 210, 73, 255, 194]);
    let reparam = emit_branch(code, [233]);
    patch_branch(code, reparam, param_loop);
    patch_branch(code, done, len(code));
    emit_bytes(code, [76, 137, 224, 195]);
}

// env::get(name)：先查覆盖表，再扫描初始栈 envp；未找到返回空串。

fn emit_env_get(code: bytes, relocations: list, global_count: int) -> unit {
    emit_bytes(code, [73, 137, 193]);                                // mov r9, rax       name 对象
    emit_bytes(code, [73, 139, 151]); write_integer(code, (global_count + 1) * 8, 4); // rdx = 覆盖表头
    let override_loop = len(code);
    emit_bytes(code, [72, 133, 210]);                                // test rdx, rdx
    let envp_fallback = emit_branch(code, [15, 132]);                // jz envp
    emit_bytes(code, [73, 137, 211]);                                // mov r11, rdx
    emit_bytes(code, [73, 139, 67, 8]);                              // mov rax, [r11+8]
    emit_bytes(code, [76, 137, 201]);                                // mov rcx, r9
    add_relocation(relocations, emit_branch(code, [232]), -7);
    emit_bytes(code, [133, 192]);                                    // test eax, eax
    let override_found = emit_branch(code, [15, 132]);
    emit_bytes(code, [73, 139, 19]);                                 // mov rdx, [r11]
    let override_next = emit_branch(code, [233]);
    patch_branch(code, override_next, override_loop);
    let override_hit = len(code);
    patch_branch(code, override_found, override_hit);
    emit_bytes(code, [73, 139, 67, 16]);                             // mov rax, [r11+16]
    emit_bytes(code, [195]);
    let envp_start = len(code);
    patch_branch(code, envp_fallback, envp_start);
    emit_bytes(code, [76, 137, 200]);                                // mov rax, r9
    emit_bytes(code, [72, 139, 8]);                                  // mov rcx, [rax]      name_len
    emit_bytes(code, [76, 141, 80, 8]);                              // lea r10, [rax+8]    name bytes
    emit_bytes(code, [73, 139, 159]); write_integer(code, global_count * 8, 4); // mov rbx, [r15+off]
    emit_bytes(code, [72, 139, 19]);                                 // mov rdx, [rbx]      argc
    emit_bytes(code, [72, 141, 92, 211, 16]);                        // lea rbx, [rbx+rdx*8+16]  envp
    let entry_loop = len(code);
    emit_bytes(code, [72, 139, 51, 72, 133, 246]);                   // mov rsi,[rbx]; test rsi,rsi
    let not_found_jump = emit_branch(code, [15, 132]);               // jz not_found
    emit_bytes(code, [69, 49, 192]);                                 // xor r8d, r8d
    let cmp_loop = len(code);
    emit_bytes(code, [76, 57, 193]);                                 // cmp r8, rcx
    let prefix_jump = emit_branch(code, [15, 132]);                  // je prefix_end
    emit_bytes(code, [66, 138, 4, 6]);                               // mov al, [rsi+r8]
    emit_bytes(code, [67, 138, 20, 2]);                              // mov dl, [r10+r8]
    emit_bytes(code, [56, 208]);                                     // cmp al, dl
    let mismatch_jump = emit_branch(code, [15, 133]);                // jne next_entry
    emit_bytes(code, [73, 255, 192]);                                // inc r8
    let back_cmp = emit_branch(code, [233]);
    patch_branch(code, back_cmp, cmp_loop);
    let next_entry = len(code);
    patch_branch(code, mismatch_jump, next_entry);
    emit_bytes(code, [72, 131, 195, 8]);                             // add rbx, 8
    let back_entry = emit_branch(code, [233]);
    patch_branch(code, back_entry, entry_loop);
    let prefix_end = len(code);
    patch_branch(code, prefix_jump, prefix_end);
    emit_bytes(code, [138, 4, 14, 60, 61]);                          // mov al,[rsi+rcx]; cmp al,'='
    let not_eq_jump = emit_branch(code, [15, 133]);                  // jne next_entry
    patch_branch(code, not_eq_jump, next_entry);
    emit_bytes(code, [72, 141, 116, 14, 1]);                         // lea rsi, [rsi+rcx+1]
    emit_bytes(code, [49, 210]);                                     // xor edx, edx
    let len_loop = len(code);
    emit_bytes(code, [138, 4, 22, 132, 192]);                        // mov al,[rsi+rdx]; test al,al
    let len_done = emit_branch(code, [15, 132]);                     // jz len_done
    emit_bytes(code, [72, 255, 194]);                                // inc rdx
    let len_back = emit_branch(code, [233]);
    patch_branch(code, len_back, len_loop);
    let after_len = len(code);
    patch_branch(code, len_done, after_len);
    emit_bytes(code, [72, 141, 74, 8]);                              // lea rcx, [rdx+8]
    emit_bytes(code, [77, 141, 93, 0, 73, 1, 203]);                  // lea r11,[r13]; add r11,rcx
    emit_bytes(code, [77, 57, 243]);                                 // cmp r11, r14
    let oom = emit_branch(code, [15, 135]);                          // ja fail
    add_relocation(relocations, oom, -106);
    emit_bytes(code, [73, 137, 85, 0]);                              // mov [r13], rdx
    emit_bytes(code, [49, 255]);                                     // xor edi, edi
    let copy_loop = len(code);
    emit_bytes(code, [72, 57, 215]);                                 // cmp rdi, rdx
    let copy_done = emit_branch(code, [15, 131]);                    // jae copy_done
    emit_bytes(code, [138, 4, 62]);                               // mov al, [rsi+rdi]
    emit_bytes(code, [65, 136, 68, 61, 8]);                          // mov [r13+rdi+8], al
    emit_bytes(code, [72, 255, 199]);                                // inc rdi
    let copy_back = emit_branch(code, [233]);
    patch_branch(code, copy_back, copy_loop);
    let after_copy = len(code);
    patch_branch(code, copy_done, after_copy);
    emit_bytes(code, [76, 137, 232, 77, 137, 221, 195]);             // mov rax,r13; mov r13,r11; ret
    let empty_entry = len(code);
    patch_branch(code, not_found_jump, empty_entry);
    emit_bytes(code, [73, 141, 77, 8]);                              // lea rcx, [r13+8]
    emit_bytes(code, [76, 137, 232]);                                // mov rax, r13
    emit_bytes(code, [76, 57, 241]);                                 // cmp rcx, r14
    let oom2 = emit_branch(code, [15, 135]);
    add_relocation(relocations, oom2, -106);
    emit_bytes(code, [73, 199, 69, 0, 0, 0, 0, 0]);                  // mov qword [r13], 0
    emit_bytes(code, [73, 137, 205]);                                // mov r13, rcx
    emit_bytes(code, [195]);                                         // ret
}

// env::set(name, value)：覆盖已有变量，或在覆盖表头部新增记录。
fn emit_env_set(code: bytes, relocations: list, global_count: int) -> unit {
    emit_bytes(code, [73, 137, 194]);                                // mov r10, rax      name
    emit_bytes(code, [73, 137, 203]);                                // mov r11, rcx      value
    emit_bytes(code, [73, 139, 151]); write_integer(code, (global_count + 1) * 8, 4); // rdx = 表头
    let scan = len(code);
    emit_bytes(code, [72, 133, 210]);                                // test rdx, rdx
    let create = emit_branch(code, [15, 132]);
    emit_bytes(code, [73, 137, 209]);                                // mov r9, rdx
    emit_bytes(code, [72, 139, 66, 8]);                              // mov rax, [rdx+8]
    emit_bytes(code, [76, 137, 209]);                                // mov rcx, r10
    add_relocation(relocations, emit_branch(code, [232]), -7);
    emit_bytes(code, [133, 192]);                                    // test eax, eax
    let found = emit_branch(code, [15, 132]);
    emit_bytes(code, [73, 139, 17]);                                 // mov rdx, [r9]
    let next = emit_branch(code, [233]);
    patch_branch(code, next, scan);
    let found_at = len(code);
    patch_branch(code, found, found_at);
    emit_bytes(code, [77, 137, 89, 16]);                             // mov [r9+16], r11
    emit_bytes(code, [195]);
    let create_at = len(code);
    patch_branch(code, create, create_at);
    emit_bytes(code, [76, 137, 234]);                                // mov rdx, r13
    emit_bytes(code, [77, 141, 69, 24]);                             // lea r8, [r13+24]
    emit_bytes(code, [77, 57, 240]);                                 // cmp r8, r14
    add_relocation(relocations, emit_branch(code, [15, 135]), -106);
    emit_bytes(code, [77, 139, 143]); write_integer(code, (global_count + 1) * 8, 4); // r9 = 旧表头
    emit_bytes(code, [77, 137, 77, 0]);                              // [r13] = r9
    emit_bytes(code, [77, 137, 85, 8]);                              // [r13+8] = r10
    emit_bytes(code, [77, 137, 93, 16]);                             // [r13+16] = r11
    emit_bytes(code, [77, 137, 175]); write_integer(code, (global_count + 1) * 8, 4); // 表头 = r13
    emit_bytes(code, [77, 137, 197]);                                // mov r13, r8
    emit_bytes(code, [195]);
}

// env::all()：从 envp 构造映射，再叠加覆盖表中的最新值。
fn emit_env_all(code: bytes, relocations: list, global_count: int) -> unit {
    emit_bytes(code, [49, 192]);                                     // xor eax, eax
    add_relocation(relocations, emit_branch(code, [232]), -11);      // new_list(0)
    push(code, 80);                                                  // 保存映射
    emit_bytes(code, [73, 139, 159]); write_integer(code, global_count * 8, 4); // rbx = 初始栈
    emit_bytes(code, [72, 139, 19]);                                 // rdx = argc
    emit_bytes(code, [72, 141, 92, 211, 16]);                        // rbx = envp
    push(code, 83);                                                  // 保存 envp 游标
    let envp_loop = len(code);
    emit_bytes(code, [72, 139, 28, 36, 72, 139, 51, 72, 133, 246]); // rbx=[rsp]; rsi=*rbx; test
    let overrides = emit_branch(code, [15, 132]);
    emit_bytes(code, [49, 201]);                                     // xor ecx, ecx
    let scan = len(code);
    emit_bytes(code, [138, 4, 14]);                                  // mov al, [rsi+rcx]
    emit_bytes(code, [132, 192]);                                    // test al, al
    let no_eq = emit_branch(code, [15, 132]);
    emit_bytes(code, [60, 61]);                                      // cmp al, '='
    let has_eq = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 255, 193]);                                // inc rcx
    let scan_back = emit_branch(code, [233]);
    patch_branch(code, scan_back, scan);
    let has_eq_at = len(code);
    patch_branch(code, has_eq, has_eq_at);
    emit_bytes(code, [72, 141, 124, 14, 1]);                         // lea rdi, [rsi+rcx+1]
    let value_scan = emit_branch(code, [233]);
    let no_eq_at = len(code);
    patch_branch(code, no_eq, no_eq_at);
    emit_bytes(code, [72, 141, 60, 14]);                             // lea rdi, [rsi+rcx]
    let value_scan_at = len(code);
    patch_branch(code, value_scan, value_scan_at);
    emit_bytes(code, [69, 49, 201]);                                 // xor r9d, r9d
    let vlen = len(code);
    emit_bytes(code, [66, 138, 4, 15]);                              // mov al, [rdi+r9]
    emit_bytes(code, [132, 192]);                                    // test al, al
    let vlen_done = emit_branch(code, [15, 132]);
    emit_bytes(code, [73, 255, 193]);                                // inc r9
    let vlen_back = emit_branch(code, [233]);
    patch_branch(code, vlen_back, vlen);
    patch_branch(code, vlen_done, len(code));
    emit_bytes(code, [72, 137, 250]);                                // mov rdx, rdi（保存 value 指针）
    emit_bytes(code, [77, 137, 234]);                                // mov r10, r13
    emit_bytes(code, [73, 1, 202]);                                  // add r10, rcx（key 长度）
    emit_bytes(code, [73, 131, 194, 8]);                             // add r10, 8
    emit_bytes(code, [77, 57, 242]);                                 // cmp r10, r14
    add_relocation(relocations, emit_branch(code, [15, 135]), -106);
    emit_bytes(code, [73, 137, 77, 0]);                              // [r13] = key_len
    emit_bytes(code, [49, 255]);                                     // xor edi, edi
    let key_copy = len(code);
    emit_bytes(code, [72, 57, 207]);                                 // cmp rdi, rcx
    let key_done = emit_branch(code, [15, 131]);
    emit_bytes(code, [138, 4, 62]);                                  // mov al, [rsi+rdi]
    emit_bytes(code, [65, 136, 68, 61, 8]);                          // [r13+rdi+8] = al
    emit_bytes(code, [72, 255, 199]);                                // inc rdi
    let key_back = emit_branch(code, [233]);
    patch_branch(code, key_back, key_copy);
    patch_branch(code, key_done, len(code));
    emit_bytes(code, [77, 137, 232]);                                // mov r8, r13
    emit_bytes(code, [77, 137, 213]);                                // mov r13, r10
    emit_bytes(code, [77, 137, 234]);                                // mov r10, r13
    emit_bytes(code, [77, 1, 202]);                                  // add r10, r9
    emit_bytes(code, [73, 131, 194, 8]);                             // add r10, 8
    emit_bytes(code, [77, 57, 242]);                                 // cmp r10, r14
    add_relocation(relocations, emit_branch(code, [15, 135]), -106);
    emit_bytes(code, [77, 137, 77, 0]);                              // [r13] = value_len
    emit_bytes(code, [72, 137, 214]);                                // mov rsi, rdx（value 字节源）
    emit_bytes(code, [49, 201]);                                     // xor ecx, ecx
    let value_copy = len(code);
    emit_bytes(code, [76, 57, 201]);                                 // cmp rcx, r9
    let value_done = emit_branch(code, [15, 131]);
    emit_bytes(code, [138, 4, 14]);                                  // mov al, [rsi+rcx]
    emit_bytes(code, [65, 136, 68, 13, 8]);                          // [r13+rcx+8] = al
    emit_bytes(code, [72, 255, 193]);                                // inc rcx
    let value_back = emit_branch(code, [233]);
    patch_branch(code, value_back, value_copy);
    patch_branch(code, value_done, len(code));
    emit_bytes(code, [76, 137, 234]);                                // mov rdx, r13
    emit_bytes(code, [77, 137, 213]);                                // mov r13, r10
    emit_bytes(code, [72, 139, 68, 36, 8]);                          // mov rax, [rsp+8]（映射）
    emit_bytes(code, [76, 137, 193]);                                // mov rcx, r8
    add_relocation(relocations, emit_branch(code, [232]), -16);
    emit_bytes(code, [72, 131, 4, 36, 8]);                           // add qword [rsp], 8（envp 前进）
    let envp_back = emit_branch(code, [233]);
    patch_branch(code, envp_back, envp_loop);
    let override_at = len(code);
    patch_branch(code, overrides, override_at);
    emit_bytes(code, [91]);                                          // pop rbx（envp 游标）
    emit_bytes(code, [73, 139, 159]); write_integer(code, (global_count + 1) * 8, 4);
    let override_loop = len(code);
    emit_bytes(code, [72, 133, 219]);                                // test rbx, rbx
    let done = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 139, 4, 36]);                              // mov rax, [rsp]（映射）
    emit_bytes(code, [72, 139, 75, 8]);                              // mov rcx, [rbx+8]
    emit_bytes(code, [72, 139, 83, 16]);                             // mov rdx, [rbx+16]
    add_relocation(relocations, emit_branch(code, [232]), -16);
    emit_bytes(code, [72, 139, 27]);                                 // mov rbx, [rbx]
    let override_back = emit_branch(code, [233]);
    patch_branch(code, override_back, override_loop);
    patch_branch(code, done, len(code));
    emit_bytes(code, [88, 195]);                                     // pop rax; ret
}


fn emit_file_operations(code: bytes, relocations: list) -> list {
    let entry = [];
    push(entry, len(code)); // 将字节列表复制到连续区域
    emit_bytes(code, [76, 139, 8, 72, 139, 80, 16, 77, 137, 235, 77, 137, 234]);
    emit_bytes(code, [77, 1, 202, 73, 131, 194, 15, 73, 131, 226, 248, 77, 57, 242]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [77, 137, 213, 77, 137, 11, 69, 49, 210]);
    let copy = len(code);
    emit_bytes(code, [77, 57, 202]);
    let copy_finished = emit_branch(code, [15, 131]);
    emit_bytes(code, [74, 139, 12, 210, 67, 136, 76, 19, 8, 73, 255, 194]);
    let recopy = emit_branch(code, [233]);
    patch_branch(code, recopy, copy);
    patch_branch(code, copy_finished, len(code));
    emit_bytes(code, [76, 137, 216, 195]);

    push(entry, len(code)); // 将路径转换为以零结尾的字节串
    emit_bytes(code, [72, 139, 16, 77, 141, 84, 21, 1, 77, 57, 242]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [77, 137, 235, 72, 137, 198, 72, 131, 198, 8, 76, 137, 239, 72, 137, 209]);
    emit_bytes(code, [243, 164, 198, 7, 0, 77, 137, 213, 76, 137, 222, 195]);

    push(entry, len(code)); // 读取原始文件内容
    add_relocation(relocations, emit_branch(code, [232]), -34);
    emit_bytes(code, [184, 1, 1, 0, 0, 191, 156, 255, 255, 255, 49, 210, 69, 49, 210, 15, 5]);
    emit_bytes(code, [72, 133, 192]);
    add_relocation(relocations, emit_branch(code, [15, 136]), -2);
    emit_bytes(code, [73, 137, 196, 77, 137, 235, 76, 137, 235, 73, 131, 197, 8]);
    let read = len(code);
    emit_bytes(code, [76, 137, 231, 76, 137, 238, 76, 137, 242, 76, 41, 234, 72, 133, 210]);
    add_relocation(relocations, emit_branch(code, [15, 132]), -2);
    emit_bytes(code, [49, 192, 15, 5, 72, 133, 192]);
    add_relocation(relocations, emit_branch(code, [15, 136]), -2);
    let file_end = emit_branch(code, [15, 132]);
    emit_bytes(code, [73, 1, 197]);
    let reread = emit_branch(code, [233]);
    patch_branch(code, reread, read);
    patch_branch(code, file_end, len(code));
    emit_bytes(code, [76, 137, 231, 184, 3, 0, 0, 0, 15, 5]);
    emit_bytes(code, [76, 137, 232, 72, 41, 216, 72, 131, 232, 8, 72, 137, 3]);
    emit_bytes(code, [73, 131, 197, 7, 73, 131, 229, 248, 77, 57, 245]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [72, 137, 216, 195]);

    push(entry, len(code)); // read_bytes
    add_relocation(relocations, emit_branch(code, [232]), -35);
    add_relocation(relocations, emit_branch(code, [233]), -20);

    push(entry, len(code)); // 写入字符串内容
    emit_bytes(code, [81]);
    add_relocation(relocations, emit_branch(code, [232]), -34);
    emit_bytes(code, [184, 1, 1, 0, 0, 191, 156, 255, 255, 255, 186, 65, 2, 0, 0, 65, 186, 182, 1, 0, 0, 15, 5]);
    emit_bytes(code, [72, 133, 192]);
    add_relocation(relocations, emit_branch(code, [15, 136]), -2);
    emit_bytes(code, [73, 137, 196, 91, 72, 139, 19, 72, 141, 115, 8]);
    let write = len(code);
    emit_bytes(code, [72, 133, 210]);
    let write_complete = emit_branch(code, [15, 132]);
    emit_bytes(code, [76, 137, 231, 184, 1, 0, 0, 0, 15, 5, 72, 133, 192]);
    add_relocation(relocations, emit_branch(code, [15, 142]), -2);
    emit_bytes(code, [72, 1, 198, 72, 41, 194]);
    let rewrite = emit_branch(code, [233]);
    patch_branch(code, rewrite, write);
    patch_branch(code, write_complete, len(code));
    emit_bytes(code, [76, 137, 231, 184, 3, 0, 0, 0, 15, 5, 49, 192, 195]);

    push(entry, len(code)); // write_bytes
    emit_bytes(code, [80, 72, 137, 200]);
    add_relocation(relocations, emit_branch(code, [232]), -33);
    emit_bytes(code, [72, 137, 193, 88]);
    add_relocation(relocations, emit_branch(code, [233]), -37);

    push(entry, len(code)); // read_file 校验 UTF-8
    add_relocation(relocations, emit_branch(code, [232]), -35);
    emit_bytes(code, [80]);
    add_relocation(relocations, emit_branch(code, [232]), -20);
    add_relocation(relocations, emit_branch(code, [232]), -26);
    emit_bytes(code, [80, 72, 139, 76, 36, 8]);
    add_relocation(relocations, emit_branch(code, [232]), -7);
    emit_bytes(code, [72, 133, 192]);
    add_relocation(relocations, emit_branch(code, [15, 133]), -2);
    emit_bytes(code, [88, 72, 131, 196, 8, 195]);

    push(entry, len(code)); // 检查路径是否存在
    add_relocation(relocations, emit_branch(code, [232]), -34);
    emit_bytes(code, [184, 1, 1, 0, 0, 191, 156, 255, 255, 255, 49, 210, 15, 5, 72, 133, 192]);
    let absent = emit_branch(code, [15, 136]);
    emit_bytes(code, [72, 137, 199, 184, 3, 0, 0, 0, 15, 5, 184, 1, 0, 0, 0, 195]);
    patch_branch(code, absent, len(code));
    emit_bytes(code, [49, 192, 195]);

    push(entry, len(code)); // 追加 UTF-8 文本文件
    emit_bytes(code, [81]);
    add_relocation(relocations, emit_branch(code, [232]), -34);
    emit_bytes(code, [184, 1, 1, 0, 0, 191, 156, 255, 255, 255, 186, 65, 4, 0, 0, 65, 186, 182, 1, 0, 0, 15, 5]);
    emit_bytes(code, [72, 133, 192]);
    add_relocation(relocations, emit_branch(code, [15, 136]), -2);
    emit_bytes(code, [73, 137, 196, 91, 72, 139, 19, 72, 141, 115, 8]);
    let append = len(code);
    emit_bytes(code, [72, 133, 210]);
    let append_finished = emit_branch(code, [15, 132]);
    emit_bytes(code, [76, 137, 231, 184, 1, 0, 0, 0, 15, 5, 72, 133, 192]);
    add_relocation(relocations, emit_branch(code, [15, 142]), -2);
    emit_bytes(code, [72, 1, 198, 72, 41, 194]);
    let reappend = emit_branch(code, [233]);
    patch_branch(code, reappend, append);
    patch_branch(code, append_finished, len(code));
    emit_bytes(code, [76, 137, 231, 184, 3, 0, 0, 0, 15, 5, 49, 192, 195]);

    push(entry, len(code)); // 删除普通文件或空目录
    add_relocation(relocations, emit_branch(code, [232]), -34);
    emit_bytes(code, [72, 137, 247, 184, 87, 0, 0, 0, 15, 5, 72, 133, 192]);
    let delete_ok = emit_branch(code, [15, 137]);
    emit_bytes(code, [72, 137, 247, 184, 84, 0, 0, 0, 15, 5, 72, 133, 192]);
    add_relocation(relocations, emit_branch(code, [15, 136]), -2);
    patch_branch(code, delete_ok, len(code));
    emit_bytes(code, [49, 192, 195]);

    push(entry, len(code)); // 创建单层目录
    add_relocation(relocations, emit_branch(code, [232]), -34);
    emit_bytes(code, [184, 2, 1, 0, 0, 191, 156, 255, 255, 255, 186, 237, 1, 0, 0, 15, 5, 72, 133, 192]);
    add_relocation(relocations, emit_branch(code, [15, 136]), -2);
    emit_bytes(code, [49, 192, 195]);
    return entry;
}

// 将字符串拆分为 Unicode 字符串列表。
fn emit_char_list(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 137, 195, 49, 192]);
    add_relocation(relocations, emit_branch(code, [232]), -11);
    emit_bytes(code, [73, 137, 196, 69, 49, 210]);
    let char_loop = len(code);
    emit_bytes(code, [76, 59, 19]);
    let done = emit_branch(code, [15, 131]);
    emit_bytes(code, [77, 137, 209, 73, 255, 194]);
    let cont_byte_loop = len(code);
    emit_bytes(code, [76, 59, 19]);
    let to_end = emit_branch(code, [15, 131]);
    emit_bytes(code, [66, 15, 182, 68, 19, 8, 37, 192, 0, 0, 0, 61, 128, 0, 0, 0]);
    let char_end = emit_branch(code, [15, 133]);
    emit_bytes(code, [73, 255, 194]);
    let recont_byte = emit_branch(code, [233]);
    patch_branch(code, recont_byte, cont_byte_loop);
    patch_branch(code, to_end, len(code));
    patch_branch(code, char_end, len(code));
    emit_bytes(code, [76, 137, 210, 76, 41, 202, 77, 141, 92, 21, 8, 77, 57, 243]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [76, 137, 232, 73, 137, 85, 0, 73, 141, 125, 8, 74, 141, 116, 11, 8]);
    emit_bytes(code, [72, 137, 209, 243, 164, 77, 137, 221, 72, 137, 193, 76, 137, 224, 65, 82, 65, 84]);
    add_relocation(relocations, emit_branch(code, [232]), -12);
    emit_bytes(code, [65, 92, 65, 90]);
    let rechar = emit_branch(code, [233]);
    patch_branch(code, rechar, char_loop);
    patch_branch(code, done, len(code));
    emit_bytes(code, [76, 137, 224, 195]);
}

fn emit_codepoint_conversion(code: bytes, relocations: list) -> list {
    let entry = [];
    push(entry, len(code)); // ord 读取首个码点
    emit_bytes(code, [72, 131, 56, 0]);
    add_relocation(relocations, emit_branch(code, [15, 132]), -2);
    emit_bytes(code, [15, 182, 72, 8]);
    let single_byte = compare_and_branch(code, [129, 249], 127, [15, 134]);
    let two_bytes = compare_and_branch(code, [129, 249], 223, [15, 134]);
    let three_bytes = compare_and_branch(code, [129, 249], 239, [15, 134]);
    emit_bytes(code, [131, 225, 7, 186, 3, 0, 0, 0]);
    let four_byte_complete = emit_branch(code, [233]);
    patch_branch(code, two_bytes, len(code));
    emit_bytes(code, [131, 225, 31, 186, 1, 0, 0, 0]);
    let two_byte_complete = emit_branch(code, [233]);
    patch_branch(code, three_bytes, len(code));
    emit_bytes(code, [131, 225, 15, 186, 2, 0, 0, 0]);
    patch_branch(code, four_byte_complete, len(code));
    patch_branch(code, two_byte_complete, len(code));
    emit_bytes(code, [72, 141, 112, 9]);
    let decode_program = len(code);
    emit_bytes(code, [193, 225, 6, 15, 182, 6, 131, 224, 63, 9, 193, 72, 255, 198, 255, 202]);
    let redecode = emit_branch(code, [15, 133]);
    patch_branch(code, redecode, decode_program);
    patch_branch(code, single_byte, len(code));
    emit_bytes(code, [72, 137, 200, 195]);

    push(entry, len(code)); // chr 编码为 UTF-8
    emit_bytes(code, [72, 133, 192]);
    add_relocation(relocations, emit_branch(code, [15, 136]), -2);
    emit_bytes(code, [72, 61]); write_integer(code, 1114111, 4);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [72, 61]); write_integer(code, 55296, 4);
    let valid = emit_branch(code, [15, 130]);
    emit_bytes(code, [72, 61]); write_integer(code, 57343, 4);
    add_relocation(relocations, emit_branch(code, [15, 134]), -2);
    patch_branch(code, valid, len(code));
    emit_bytes(code, [73, 137, 192, 72, 61]); write_integer(code, 127, 4);
    let single_byte = emit_branch(code, [15, 134]);
    emit_bytes(code, [72, 61]); write_integer(code, 2047, 4);
    let two_byte_code = emit_branch(code, [15, 134]);
    emit_bytes(code, [72, 61]); write_integer(code, 65535, 4);
    let three_byte_code = emit_branch(code, [15, 134]);
    emit_bytes(code, [65, 185, 4, 0, 0, 0, 65, 186, 240, 0, 0, 0]);
    let four_byte_end = emit_branch(code, [233]);
    patch_branch(code, single_byte, len(code));
    emit_bytes(code, [65, 185, 1, 0, 0, 0, 69, 49, 210]);
    let single_byte_end = emit_branch(code, [233]);
    patch_branch(code, two_byte_code, len(code));
    emit_bytes(code, [65, 185, 2, 0, 0, 0, 65, 186, 192, 0, 0, 0]);
    let two_byte_end = emit_branch(code, [233]);
    patch_branch(code, three_byte_code, len(code));
    emit_bytes(code, [65, 185, 3, 0, 0, 0, 65, 186, 224, 0, 0, 0]);
    patch_branch(code, four_byte_end, len(code));
    patch_branch(code, single_byte_end, len(code));
    patch_branch(code, two_byte_end, len(code));
    emit_bytes(code, [77, 141, 93, 16, 77, 57, 243]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [77, 137, 235, 73, 131, 197, 16, 77, 137, 11, 73, 255, 201]);
    let encode = len(code);
    emit_bytes(code, [77, 133, 201]);
    let first_byte = emit_branch(code, [15, 132]);
    emit_bytes(code, [68, 137, 192, 131, 224, 63, 12, 128, 67, 136, 68, 11, 8]);
    emit_bytes(code, [73, 193, 232, 6, 73, 255, 201]);
    let reencode = emit_branch(code, [233]);
    patch_branch(code, reencode, encode);
    patch_branch(code, first_byte, len(code));
    emit_bytes(code, [76, 137, 192, 76, 9, 208, 65, 136, 67, 8, 76, 137, 216, 195]);
    return entry;
}

// ASCII 大小写转换：入参 rax=字符串指针，返回新字符串指针（复制后逐字节转换）。
fn emit_ascii_case(code: bytes, relocations: list, make_upper: bool) -> unit {
    emit_bytes(code, [83, 72, 137, 195, 72, 139, 8]);
    // 检查堆空间：rax = r13 + len + 8 <= r14
    emit_bytes(code, [73, 141, 69, 8, 72, 1, 200, 76, 57, 240]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -106);
    emit_bytes(code, [73, 137, 77, 0, 73, 141, 125, 8, 72, 141, 115, 8, 72, 137, 202]);
    let copy = len(code);
    emit_bytes(code, [72, 133, 210]);
    let copy_done = emit_branch(code, [15, 132]);
    emit_bytes(code, [138, 6, 136, 7, 72, 255, 198, 72, 255, 199, 72, 255, 202]);
    let copy_back = emit_branch(code, [233]);
    patch_branch(code, copy_back, copy);
    patch_branch(code, copy_done, len(code));
    emit_bytes(code, [73, 141, 125, 8, 72, 137, 202]);
    let conv = len(code);
    emit_bytes(code, [72, 133, 210]);
    let conv_done = emit_branch(code, [15, 132]);
    emit_bytes(code, [138, 7]);
    if make_upper {
        emit_bytes(code, [60, 97]);
        let below = emit_branch(code, [15, 130]);
        emit_bytes(code, [60, 122]);
        let above = emit_branch(code, [15, 135]);
        emit_bytes(code, [4, 224, 136, 7]);
        patch_branch(code, below, len(code));
        patch_branch(code, above, len(code));
    } else {
        emit_bytes(code, [60, 65]);
        let below = emit_branch(code, [15, 130]);
        emit_bytes(code, [60, 90]);
        let above = emit_branch(code, [15, 135]);
        emit_bytes(code, [4, 32, 136, 7]);
        patch_branch(code, below, len(code));
        patch_branch(code, above, len(code));
    }
    emit_bytes(code, [72, 255, 199, 72, 255, 202]);
    let conv_back = emit_branch(code, [233]);
    patch_branch(code, conv_back, conv);
    patch_branch(code, conv_done, len(code));
    emit_bytes(code, [76, 137, 232, 73, 1, 205, 73, 131, 197, 8, 91, 195]);
}

// 返回当前位置空白码点的 UTF-8 字节数，非空白返回零。
fn emit_is_whitespace(code: bytes) -> unit {
    let whitespace = [9, 10, 11, 12, 13, 32, 133, 160, 5760, 8192, 8193, 8194, 8195,
        8196, 8197, 8198, 8199, 8200, 8201, 8202, 8232, 8233, 8239, 8287, 12288];
    for dot in whitespace {
        let sequence = bytes_of(chr(dot));
        emit_bytes(code, [72, 131, 250, len(sequence)]);
        let insufficient = emit_branch(code, [15, 130]);
        let different = [];
        var i = 0;
        while i < len(sequence) {
            emit_bytes(code, [128, 126, i, get(sequence, i)]);
            push(different, emit_branch(code, [15, 133]));
            i = i + 1;
        }
        emit_bytes(code, [184]); write_integer(code, len(sequence), 4); emit_bytes(code, [195]);
        patch_branch(code, insufficient, len(code));
        for pos in different { patch_branch(code, pos, len(code)); }
    }
    emit_bytes(code, [49, 192, 195]);
}

fn emit_trim(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 137, 195, 76, 139, 0, 77, 137, 194, 69, 49, 201, 69, 49, 219]);
    let scan = len(code);
    emit_bytes(code, [77, 57, 193]);
    let done = emit_branch(code, [15, 131]);
    emit_bytes(code, [74, 141, 116, 11, 8, 76, 137, 194, 76, 41, 202]);
    add_relocation(relocations, emit_branch(code, [232]), -44);
    emit_bytes(code, [72, 133, 192]);
    let non_whitespace = emit_branch(code, [15, 132]);
    emit_bytes(code, [73, 1, 193]);
    let rescan = emit_branch(code, [233]);
    patch_branch(code, rescan, scan);
    patch_branch(code, non_whitespace, len(code));
    emit_bytes(code, [77, 57, 194]);
    let existing_start = emit_branch(code, [15, 133]);
    emit_bytes(code, [77, 137, 202]);
    patch_branch(code, existing_start, len(code));
    emit_bytes(code, [73, 255, 193, 77, 137, 203]);
    let rescan_two = emit_branch(code, [233]);
    patch_branch(code, rescan_two, scan);
    patch_branch(code, done, len(code));
    emit_bytes(code, [77, 57, 194]);
    let non_empty_result = emit_branch(code, [15, 133]);
    emit_bytes(code, [77, 137, 211]);
    patch_branch(code, non_empty_result, len(code));
    emit_bytes(code, [77, 137, 208, 76, 137, 218, 76, 41, 210, 77, 141, 84, 21, 8, 77, 57, 242]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [76, 137, 232, 73, 137, 85, 0, 73, 141, 125, 8, 74, 141, 116, 3, 8]);
    emit_bytes(code, [72, 137, 209, 243, 164, 77, 137, 213, 195]);
}

// 按 UTF-8 字节范围复制字符串，供 split 与 join 使用。
fn emit_bytes_slice(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 41, 202, 77, 141, 84, 21, 8, 77, 57, 242]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [72, 141, 116, 8, 8, 76, 137, 232, 73, 137, 85, 0, 73, 141, 125, 8]);
    emit_bytes(code, [72, 137, 209, 243, 164, 77, 137, 213, 195]);
}

fn emit_split_join(code: bytes, relocations: list) -> list {
    let entry = [];
    push(entry, len(code)); // split
    emit_bytes(code, [72, 131, 57, 0]);
    add_relocation(relocations, emit_branch(code, [15, 132]), -40);
    emit_bytes(code, [72, 131, 236, 48, 72, 137, 4, 36, 72, 137, 76, 36, 8]);
    emit_bytes(code, [72, 139, 16, 72, 137, 84, 36, 32, 49, 192, 72, 137, 68, 36, 24]);
    add_relocation(relocations, emit_branch(code, [232]), -11);
    emit_bytes(code, [72, 137, 68, 36, 16]);
    let split = len(code);
    emit_bytes(code, [72, 139, 4, 36, 72, 139, 76, 36, 24, 72, 139, 84, 36, 32]);
    add_relocation(relocations, emit_branch(code, [232]), -45);
    emit_bytes(code, [72, 137, 68, 36, 40, 72, 139, 76, 36, 8]);
    add_relocation(relocations, emit_branch(code, [232]), -28);
    emit_bytes(code, [72, 131, 248, 255]);
    let last = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 139, 76, 36, 24, 72, 137, 194, 72, 1, 202]);
    emit_bytes(code, [76, 139, 68, 36, 8, 77, 139, 0, 73, 1, 208, 76, 137, 68, 36, 24]);
    emit_bytes(code, [72, 139, 4, 36]);
    add_relocation(relocations, emit_branch(code, [232]), -45);
    emit_bytes(code, [72, 137, 193, 72, 139, 68, 36, 16]);
    add_relocation(relocations, emit_branch(code, [232]), -12);
    let resplit = emit_branch(code, [233]);
    patch_branch(code, resplit, split);
    patch_branch(code, last, len(code));
    emit_bytes(code, [72, 139, 76, 36, 40, 72, 139, 68, 36, 16]);
    add_relocation(relocations, emit_branch(code, [232]), -12);
    emit_bytes(code, [72, 139, 68, 36, 16, 72, 131, 196, 48, 195]);

    push(entry, len(code)); // join
    emit_bytes(code, [72, 131, 236, 32, 72, 137, 4, 36, 72, 137, 76, 36, 8]);
    emit_bytes(code, [49, 192, 72, 137, 68, 36, 16, 72, 49, 201, 72, 49, 210, 72, 139, 68, 36, 8]);
    add_relocation(relocations, emit_branch(code, [232]), -45);
    emit_bytes(code, [72, 137, 68, 36, 24]);
    let concat = len(code);
    emit_bytes(code, [72, 139, 4, 36, 72, 139, 76, 36, 16, 72, 59, 8]);
    let concat_complete = emit_branch(code, [15, 131]);
    emit_bytes(code, [72, 133, 201]);
    let first_item = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 139, 68, 36, 24, 72, 139, 76, 36, 8]);
    add_relocation(relocations, emit_branch(code, [232]), -5);
    emit_bytes(code, [72, 137, 68, 36, 24]);
    patch_branch(code, first_item, len(code));
    emit_bytes(code, [72, 139, 4, 36, 72, 139, 80, 16, 72, 139, 76, 36, 16, 72, 139, 12, 202]);
    emit_bytes(code, [72, 139, 68, 36, 24]);
    add_relocation(relocations, emit_branch(code, [232]), -5);
    emit_bytes(code, [72, 137, 68, 36, 24, 72, 255, 68, 36, 16]);
    let reconnect = emit_branch(code, [233]);
    patch_branch(code, reconnect, concat);
    patch_branch(code, concat_complete, len(code));
    emit_bytes(code, [72, 139, 68, 36, 24, 72, 131, 196, 32, 195]);
    return entry;
}

// 按 Unicode 字符串的 UTF-8 边界执行全局非重叠替换。
fn emit_replace(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [83, 65, 84, 65, 87]); // 保存 rbx、r12、r15
    emit_bytes(code, [72, 137, 195, 73, 137, 201, 73, 137, 210]); // rbx=源，r9=模式，r10=替换值
    emit_bytes(code, [72, 139, 3, 76, 141, 91, 8, 73, 1, 195]); // r11=源数据末尾
    emit_bytes(code, [73, 139, 1, 73, 137, 199, 73, 139, 2, 73, 137, 196, 77, 141, 82, 8]);
    emit_bytes(code, [72, 141, 115, 8, 49, 255, 77, 133, 255]); // rsi=源游标，rdi=输出长度
    let empty_pattern = emit_branch(code, [15, 132]);

    let count_loop = len(code);
    emit_bytes(code, [76, 137, 216, 72, 41, 240, 76, 57, 248]);
    let count_end = emit_branch(code, [15, 130]);
    emit_bytes(code, [72, 137, 240, 73, 141, 73, 8, 76, 137, 250]);
    let count_compare = len(code);
    emit_bytes(code, [68, 138, 0, 68, 58, 1]);
    let count_mismatch = emit_branch(code, [15, 133]);
    emit_bytes(code, [72, 255, 192, 72, 255, 193, 72, 255, 202]);
    let count_recompare = emit_branch(code, [15, 133]);
    patch_branch(code, count_recompare, count_compare);
    emit_bytes(code, [76, 1, 231, 76, 1, 254]);
    let count_rescan = emit_branch(code, [233]);
    patch_branch(code, count_rescan, count_loop);
    patch_branch(code, count_mismatch, len(code));
    emit_bytes(code, [72, 255, 199, 72, 255, 198]);
    let count_rescan_two = emit_branch(code, [233]);
    patch_branch(code, count_rescan_two, count_loop);
    patch_branch(code, count_end, len(code));
    emit_bytes(code, [76, 137, 216, 72, 41, 240, 72, 1, 199]);
    let alloc_heap = emit_branch(code, [233]);

    patch_branch(code, empty_pattern, len(code));
    emit_bytes(code, [72, 139, 59, 77, 49, 255]); // rdi=源字节数，r15=字符数
    let empty_count = len(code);
    emit_bytes(code, [76, 57, 222]);
    let empty_count_complete = emit_branch(code, [15, 131]);
    emit_bytes(code, [138, 6, 36, 192, 60, 128]);
    let cont_byte = emit_branch(code, [15, 132]);
    emit_bytes(code, [73, 255, 199]);
    patch_branch(code, cont_byte, len(code));
    emit_bytes(code, [72, 255, 198]);
    let empty_count_rescan = emit_branch(code, [233]);
    patch_branch(code, empty_count_rescan, empty_count);
    patch_branch(code, empty_count_complete, len(code));
    emit_bytes(code, [73, 255, 199, 77, 15, 175, 252, 76, 1, 255, 77, 49, 255]);

    patch_branch(code, alloc_heap, len(code));
    emit_bytes(code, [73, 141, 69, 8, 72, 1, 248, 76, 57, 240]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [65, 85, 73, 137, 125, 0, 73, 141, 125, 8, 73, 137, 197, 77, 133, 255]);
    let copy_empty_pattern = emit_branch(code, [15, 132]);

    emit_bytes(code, [72, 141, 115, 8]);
    let copy_loop = len(code);
    emit_bytes(code, [76, 137, 216, 72, 41, 240, 76, 57, 248]);
    let copy_end = emit_branch(code, [15, 130]);
    emit_bytes(code, [72, 137, 240, 73, 141, 73, 8, 76, 137, 250]);
    let copy_compare = len(code);
    emit_bytes(code, [68, 138, 0, 68, 58, 1]);
    let copy_mismatch = emit_branch(code, [15, 133]);
    // 与 count 阶段一致：逐字节比较整个模式，全部相等才算匹配（只有首字节相同不能算匹配）
    emit_bytes(code, [72, 255, 192, 72, 255, 193, 72, 255, 202]);
    let copy_recompare = emit_branch(code, [15, 133]);
    patch_branch(code, copy_recompare, copy_compare);
    emit_bytes(code, [86, 76, 137, 214, 76, 137, 225, 243, 164, 94, 76, 1, 254, 77, 133, 255]);
    let copy_rescan = emit_branch(code, [233]);
    patch_branch(code, copy_rescan, copy_loop);
    patch_branch(code, copy_mismatch, len(code));
    emit_bytes(code, [138, 6, 136, 7, 72, 255, 198, 72, 255, 199]);
    let copy_rescan_two = emit_branch(code, [233]);
    patch_branch(code, copy_rescan_two, copy_loop);
    patch_branch(code, copy_end, len(code));
    emit_bytes(code, [76, 137, 217, 72, 41, 241, 243, 164]);
    let finalize = emit_branch(code, [233]);

    patch_branch(code, copy_empty_pattern, len(code));
    emit_bytes(code, [72, 141, 115, 8, 86, 76, 137, 214, 76, 137, 225, 243, 164, 94]);
    let empty_copy_loop = len(code);
    emit_bytes(code, [76, 57, 222]);
    let empty_copy_complete = emit_branch(code, [15, 131]);
    emit_bytes(code, [138, 6, 60, 128]);
    let width_one = emit_branch(code, [15, 130]);
    emit_bytes(code, [60, 224]);
    let width_two = emit_branch(code, [15, 130]);
    emit_bytes(code, [60, 240]);
    let width_three = emit_branch(code, [15, 130]);
    emit_bytes(code, [185, 4, 0, 0, 0]);
    let copy_char = emit_branch(code, [233]);
    patch_branch(code, width_three, len(code));
    emit_bytes(code, [185, 3, 0, 0, 0]);
    let copy_char_three = emit_branch(code, [233]);
    patch_branch(code, width_two, len(code));
    emit_bytes(code, [185, 2, 0, 0, 0]);
    let copy_char_two = emit_branch(code, [233]);
    patch_branch(code, width_one, len(code));
    emit_bytes(code, [185, 1, 0, 0, 0]);
    patch_branch(code, copy_char, len(code));
    patch_branch(code, copy_char_three, len(code));
    patch_branch(code, copy_char_two, len(code));
    emit_bytes(code, [243, 164, 86, 76, 137, 214, 76, 137, 225, 243, 164, 94]);
    let empty_copy_rescan = emit_branch(code, [233]);
    patch_branch(code, empty_copy_rescan, empty_copy_loop);
    patch_branch(code, empty_copy_complete, len(code));
    patch_branch(code, finalize, len(code));
    emit_bytes(code, [88, 65, 95, 65, 92, 91, 195]);
}

// 使用 clock_gettime(CLOCK_REALTIME) 返回 Unix epoch 毫秒。

fn emit_now_ms(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 131, 236, 16, 49, 255, 72, 137, 230, 184, 228, 0, 0, 0, 15, 5, 72, 133, 192]);
    add_relocation(relocations, emit_branch(code, [15, 136]), -2);
    emit_bytes(code, [76, 139, 4, 36, 77, 105, 192, 232, 3, 0, 0]);
    emit_bytes(code, [72, 139, 68, 36, 8, 49, 210, 185, 64, 66, 15, 0, 72, 247, 241, 76, 1, 192]);
    emit_bytes(code, [72, 131, 196, 16, 195]);
}

// 使用同一系统时钟返回完整 Unix 秒。

fn emit_now_sec(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 131, 236, 16, 49, 255, 72, 137, 230, 184, 228, 0, 0, 0, 15, 5, 72, 133, 192]);
    add_relocation(relocations, emit_branch(code, [15, 136]), -2);
    emit_bytes(code, [72, 139, 4, 36, 72, 131, 196, 16, 195]);
}

// 将栈槽中的两位数（0..99）格式化到输出缓冲区。
fn emit_utc_two_digits(code: bytes, src_disp: int, dst_disp: int) -> unit {
    emit_bytes(code, [72, 139, 68, 36, src_disp]);                   // mov rax, [rsp+src]
    emit_bytes(code, [72, 199, 193, 10, 0, 0, 0]);                   // mov rcx, 10
    emit_bytes(code, [49, 210, 72, 247, 241]);                       // xor edx,edx; div rcx
    emit_bytes(code, [4, 48]);                                       // add al, '0'
    emit_bytes(code, [136, 132, 36, dst_disp, 0, 0, 0]);             // mov [rsp+dst], al
    emit_bytes(code, [128, 194, 48]);                                // add dl, '0'
    emit_bytes(code, [136, 148, 36, dst_disp + 1, 0, 0, 0]);         // mov [rsp+dst+1], dl
}

// UTC 时间格式化，输出 YYYY-MM-DDTHH:MM:SSZ。
fn emit_format_utc(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 129, 236, 192, 0, 0, 0]);                  // sub rsp, 192
    emit_bytes(code, [72, 199, 193, 0, 92, 38, 5]);                  // mov rcx, 86400000
    emit_bytes(code, [72, 153, 72, 247, 249]);                       // cqo; idiv rcx
    emit_bytes(code, [72, 133, 210]);                                // test rdx,rdx
    let rem_fixed = emit_branch(code, [15, 137]);                    // jns
    emit_bytes(code, [72, 1, 202, 72, 255, 200]);                    // add rdx,rcx; dec rax
    patch_branch(code, rem_fixed, len(code));
    emit_bytes(code, [72, 137, 4, 36]);                              // [rsp] = days
    emit_bytes(code, [72, 137, 84, 36, 8]);                          // [rsp+8] = sod
    emit_bytes(code, [72, 139, 68, 36, 8]);                          // rax = sod
    emit_bytes(code, [49, 210]);                                     // xor edx,edx
    emit_bytes(code, [72, 199, 193, 128, 238, 54, 0]);               // rcx = 3600000
    emit_bytes(code, [72, 247, 241, 72, 137, 68, 36, 16]);           // div; hour
    emit_bytes(code, [72, 137, 208]);                                // rax = remainder
    emit_bytes(code, [49, 210, 72, 199, 193, 96, 234, 0, 0]);        // xor; rcx=60000
    emit_bytes(code, [72, 247, 241, 72, 137, 68, 36, 24]);           // div; minute
    emit_bytes(code, [72, 137, 208]);                                // rax = remainder
    emit_bytes(code, [49, 210, 72, 199, 193, 232, 3, 0, 0]);         // xor; rcx=1000
    emit_bytes(code, [72, 247, 241, 72, 137, 68, 36, 32]);           // div; second

    emit_bytes(code, [76, 139, 4, 36]);                              // r8 = days
    emit_bytes(code, [73, 129, 192, 108, 250, 10, 0]);               // add r8, 719468
    emit_bytes(code, [77, 133, 192]);                                // test r8,r8
    let z_non_negative = emit_branch(code, [15, 137]);
    emit_bytes(code, [73, 129, 232, 176, 58, 2, 0]);                 // sub r8, 146096
    patch_branch(code, z_non_negative, len(code));
    emit_bytes(code, [76, 137, 192]);                                // rax = z
    emit_bytes(code, [72, 153]);                                     // cqo
    emit_bytes(code, [72, 199, 193, 177, 58, 2, 0]);                 // rcx=146097
    emit_bytes(code, [72, 247, 249]);                                // idiv rcx
    emit_bytes(code, [72, 137, 68, 36, 48]);                         // era
    emit_bytes(code, [72, 15, 175, 193]);                            // imul rax,rcx
    emit_bytes(code, [77, 137, 193]);                                // r9 = z
    emit_bytes(code, [73, 41, 193]);                                 // sub r9, rax
    emit_bytes(code, [76, 137, 76, 36, 56]);                         // [rsp+56] = doe

    emit_bytes(code, [76, 137, 200]);                                // rax = doe
    emit_bytes(code, [49, 210, 72, 199, 193, 180, 5, 0, 0]);         // rcx=1460
    emit_bytes(code, [72, 247, 241, 72, 137, 68, 36, 112]);          // [112] = doe/1460
    emit_bytes(code, [76, 137, 200]);                                // rax = doe
    emit_bytes(code, [49, 210, 72, 199, 193, 172, 142, 0, 0]);       // rcx=36524
    emit_bytes(code, [72, 247, 241, 72, 1, 68, 36, 112]);            // [112] += doe/36524
    emit_bytes(code, [76, 137, 200]);                                // rax = doe
    emit_bytes(code, [49, 210, 72, 199, 193, 176, 58, 2, 0]);        // rcx=146096
    emit_bytes(code, [72, 247, 241, 72, 41, 68, 36, 112]);           // [112] -= doe/146096
    emit_bytes(code, [76, 137, 200]);                                // rax = doe
    emit_bytes(code, [72, 43, 68, 36, 112]);                         // rax -= [112]
    emit_bytes(code, [72, 199, 193, 109, 1, 0, 0]);                  // rcx=365
    emit_bytes(code, [49, 210, 72, 247, 241]);                       // div rcx
    emit_bytes(code, [72, 137, 68, 36, 64]);                         // [64] = yoe

    emit_bytes(code, [72, 139, 68, 36, 48]);                         // rax = era
    emit_bytes(code, [72, 199, 193, 144, 1, 0, 0]);                  // rcx=400
    emit_bytes(code, [72, 15, 175, 193]);                            // imul rax,rcx
    emit_bytes(code, [72, 3, 68, 36, 64]);                           // add rax,[64]
    emit_bytes(code, [72, 137, 68, 36, 72]);                         // [72] = y

    emit_bytes(code, [72, 139, 68, 36, 64]);                         // rax = yoe
    emit_bytes(code, [72, 199, 193, 109, 1, 0, 0]);                  // rcx=365
    emit_bytes(code, [72, 15, 175, 193, 72, 137, 68, 36, 112]);      // [112] = 365*yoe
    emit_bytes(code, [72, 139, 68, 36, 64]);                         // yoe
    emit_bytes(code, [49, 210, 72, 199, 193, 4, 0, 0, 0]);           // rcx=4
    emit_bytes(code, [72, 247, 241, 72, 1, 68, 36, 112]);            // [112] += yoe/4
    emit_bytes(code, [72, 139, 68, 36, 64]);                         // yoe
    emit_bytes(code, [49, 210, 72, 199, 193, 100, 0, 0, 0]);         // rcx=100
    emit_bytes(code, [72, 247, 241, 72, 41, 68, 36, 112]);           // [112] -= yoe/100
    emit_bytes(code, [72, 139, 68, 36, 56]);                         // rax = doe
    emit_bytes(code, [72, 43, 68, 36, 112]);                         // rax -= [112]
    emit_bytes(code, [72, 137, 68, 36, 80]);                         // [80] = doy

    emit_bytes(code, [72, 139, 68, 36, 80]);                         // doy
    emit_bytes(code, [72, 199, 193, 5, 0, 0, 0]);                    // rcx=5
    emit_bytes(code, [72, 15, 175, 193, 72, 131, 192, 2]);           // imul; add 2
    emit_bytes(code, [72, 199, 193, 153, 0, 0, 0]);                  // rcx=153
    emit_bytes(code, [49, 210, 72, 247, 241]);                       // div
    emit_bytes(code, [72, 137, 68, 36, 88]);                         // [88] = mp

    emit_bytes(code, [72, 139, 68, 36, 88]);                         // mp
    emit_bytes(code, [72, 199, 193, 153, 0, 0, 0]);                  // rcx=153
    emit_bytes(code, [72, 15, 175, 193, 72, 131, 192, 2]);           // imul; add 2
    emit_bytes(code, [72, 199, 193, 5, 0, 0, 0]);                    // rcx=5
    emit_bytes(code, [49, 210, 72, 247, 241]);                       // div
    emit_bytes(code, [72, 139, 76, 36, 80]);                         // rcx = doy
    emit_bytes(code, [72, 41, 193, 72, 255, 193]);                   // sub rcx,rax; inc rcx
    emit_bytes(code, [72, 137, 76, 36, 96]);                         // [96] = d

    emit_bytes(code, [72, 139, 68, 36, 88]);                         // mp
    emit_bytes(code, [72, 131, 248, 10]);                            // cmp rax,10
    let mp_small = emit_branch(code, [15, 140]);                     // jl
    emit_bytes(code, [72, 131, 232, 9]);                             // sub rax,9
    let m_ready = emit_branch(code, [233]);
    patch_branch(code, mp_small, len(code));
    emit_bytes(code, [72, 131, 192, 3]);                             // add rax,3
    patch_branch(code, m_ready, len(code));
    emit_bytes(code, [72, 137, 68, 36, 104]);                        // [104] = m
    emit_bytes(code, [72, 131, 248, 2]);                             // cmp rax,2
    let no_year_add = emit_branch(code, [15, 143]);                  // jg
    emit_bytes(code, [72, 131, 68, 36, 72, 1]);                      // add qword [rsp+72],1
    patch_branch(code, no_year_add, len(code));

    emit_bytes(code, [72, 139, 68, 36, 72]);                         // year
    emit_bytes(code, [72, 199, 193, 232, 3, 0, 0]);                  // rcx=1000
    emit_bytes(code, [49, 210, 72, 247, 241]);                       // div
    emit_bytes(code, [4, 48, 136, 132, 36, 128, 0, 0, 0]);           // digit 0
    emit_bytes(code, [72, 137, 208]);                                // rax = rem
    emit_bytes(code, [72, 199, 193, 100, 0, 0, 0]);                  // rcx=100
    emit_bytes(code, [49, 210, 72, 247, 241]);                       // div
    emit_bytes(code, [4, 48, 136, 132, 36, 129, 0, 0, 0]);           // digit 1
    emit_bytes(code, [72, 137, 208]);                                // rax = rem
    emit_bytes(code, [72, 199, 193, 10, 0, 0, 0]);                   // rcx=10
    emit_bytes(code, [49, 210, 72, 247, 241]);                       // div
    emit_bytes(code, [4, 48, 136, 132, 36, 130, 0, 0, 0]);           // digit 2
    emit_bytes(code, [128, 194, 48, 136, 148, 36, 131, 0, 0, 0]);    // digit 3
    emit_bytes(code, [198, 132, 36, 132, 0, 0, 0, 45]);              // '-'
    emit_utc_two_digits(code, 104, 133);
    emit_bytes(code, [198, 132, 36, 135, 0, 0, 0, 45]);              // '-'
    emit_utc_two_digits(code, 96, 136);
    emit_bytes(code, [198, 132, 36, 138, 0, 0, 0, 84]);              // 'T'
    emit_utc_two_digits(code, 16, 139);
    emit_bytes(code, [198, 132, 36, 141, 0, 0, 0, 58]);              // ':'
    emit_utc_two_digits(code, 24, 142);
    emit_bytes(code, [198, 132, 36, 144, 0, 0, 0, 58]);              // ':'
    emit_utc_two_digits(code, 32, 145);
    emit_bytes(code, [198, 132, 36, 147, 0, 0, 0, 90]);              // 'Z'

    emit_bytes(code, [77, 141, 93, 28]);                             // lea r11,[r13+28]
    emit_bytes(code, [77, 57, 243]);                                 // cmp r11,r14
    add_relocation(relocations, emit_branch(code, [15, 135]), -106);
    emit_bytes(code, [77, 137, 234]);                                // mov r10,r13
    emit_bytes(code, [73, 199, 66, 0, 20, 0, 0, 0]);                 // mov qword [r10],20
    emit_bytes(code, [73, 141, 125, 8]);                             // lea rdi,[r13+8]
    emit_bytes(code, [72, 141, 180, 36, 128, 0, 0, 0]);              // lea rsi,[rsp+128]
    emit_bytes(code, [72, 199, 193, 20, 0, 0, 0]);                   // mov rcx,20
    emit_bytes(code, [243, 164]);                                    // rep movsb
    emit_bytes(code, [77, 137, 221]);                                // mov r13,r11
    emit_bytes(code, [76, 137, 208]);                                // mov rax,r10
    emit_bytes(code, [72, 129, 196, 192, 0, 0, 0]);                  // add rsp,192
    emit_bytes(code, [195]);
}

// 为动态 any 类型生成字符串对象并作为返回值。
fn emit_any_literal(code: bytes, relocations: list, text: str) -> unit {
    let body = bytes_of(text);
    let total = 8 + len(body);
    emit_bytes(code, [77, 141, 93, total]);                          // lea r11,[r13+8+len]
    emit_bytes(code, [77, 57, 243]);                                 // cmp r11,r14
    add_relocation(relocations, emit_branch(code, [15, 135]), -106);   // ja fail
    emit_bytes(code, [73, 199, 69, 0]);                              // mov qword [r13],len
    write_integer(code, len(body), 4);
    var i = 0;
    while i < len(body) {
        emit_bytes(code, [65, 198, 69, 8 + i, get(body, i)]);        // [r13+8+i]=byte
        i = i + 1;
    }
    emit_bytes(code, [76, 137, 232, 77, 137, 221, 195]);             // mov rax,r13; mov r13,r11; ret
}

// 动态 any：标签 0=int，1=bool，2=str，3=bytes，4=list，5=map，6=unit。
fn emit_any_box(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [77, 141, 93, 16]);                             // lea r11,[r13+16]
    emit_bytes(code, [77, 57, 243]);                                 // cmp r11,r14
    add_relocation(relocations, emit_branch(code, [15, 135]), -106);
    emit_bytes(code, [73, 137, 77, 0, 73, 137, 69, 8]);              // [r13]=tag; [r13+8]=payload
    emit_bytes(code, [76, 137, 232, 77, 137, 221, 195]);             // mov rax,r13; mov r13,r11; ret
}

// dynamic any 转字符串。
fn emit_any_to_str(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 139, 8, 72, 139, 80, 8]);                  // rcx=tag; rdx=payload
    emit_bytes(code, [72, 131, 249, 0]);
    let is_int = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 131, 249, 1]);
    let is_bool = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 131, 249, 2]);
    let is_str = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 131, 249, 3]);
    let is_bytes = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 131, 249, 4]);
    let is_list = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 131, 249, 5]);
    let is_map = emit_branch(code, [15, 132]);
    add_relocation(relocations, emit_branch(code, [233]), -2);

    patch_branch(code, is_int, len(code));
    emit_bytes(code, [72, 137, 208]);
    add_relocation(relocations, emit_branch(code, [233]), -4);
    patch_branch(code, is_bool, len(code));
    emit_bytes(code, [72, 137, 208]);
    add_relocation(relocations, emit_branch(code, [233]), -8);
    patch_branch(code, is_str, len(code));
    emit_bytes(code, [72, 137, 208, 195]);
    patch_branch(code, is_bytes, len(code));
    emit_bytes(code, [72, 137, 208]);
    add_relocation(relocations, emit_branch(code, [233]), -26);
    patch_branch(code, is_list, len(code));
    emit_bytes(code, [72, 137, 208]);                                 // mov rax, rdx（列表指针）
    add_relocation(relocations, emit_branch(code, [233]), -101);     // 跳转列表转字符串助手
    patch_branch(code, is_map, len(code));
    emit_bytes(code, [72, 137, 208]);                                 // mov rax, rdx（映射指针）
    add_relocation(relocations, emit_branch(code, [233]), -102);     // 跳转映射转字符串助手
}

// dynamic any 的 type_of。
fn emit_any_type_of(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 139, 8]);                                  // rcx = tag
    emit_bytes(code, [72, 131, 249, 0]);
    let is_int = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 131, 249, 1]);
    let is_bool = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 131, 249, 2]);
    let is_str = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 131, 249, 3]);
    let is_bytes = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 131, 249, 4]);
    let is_list = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 131, 249, 5]);
    let is_map = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 131, 249, 6]);
    let is_unit = emit_branch(code, [15, 132]);
    add_relocation(relocations, emit_branch(code, [233]), -2);
    patch_branch(code, is_int, len(code));
    emit_any_literal(code, relocations, "int");
    patch_branch(code, is_bool, len(code));
    emit_any_literal(code, relocations, "bool");
    patch_branch(code, is_str, len(code));
    emit_any_literal(code, relocations, "str");
    patch_branch(code, is_bytes, len(code));
    emit_any_literal(code, relocations, "bytes");
    patch_branch(code, is_list, len(code));
    emit_any_literal(code, relocations, "list");
    patch_branch(code, is_map, len(code));
    emit_any_literal(code, relocations, "map");
    patch_branch(code, is_unit, len(code));
    emit_any_literal(code, relocations, "unit");
}

// dynamic any 的 len。
fn emit_any_len(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 139, 8, 72, 139, 80, 8]);                  // rcx=tag; rdx=payload
    emit_bytes(code, [72, 131, 249, 2]);
    let is_str = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 131, 249, 3]);
    let is_bytes = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 131, 249, 4]);
    let is_list = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 131, 249, 5]);
    let is_map = emit_branch(code, [15, 132]);
    add_relocation(relocations, emit_branch(code, [233]), -2);
    patch_branch(code, is_str, len(code));
    emit_bytes(code, [72, 137, 208]);                                // mov rax, rdx（字符串指针）
    add_relocation(relocations, emit_branch(code, [233]), -6);       // 码点长度（与静态 str 一致）
    patch_branch(code, is_bytes, len(code));
    patch_branch(code, is_list, len(code));
    emit_bytes(code, [72, 139, 2, 195]);                             // mov rax,[rdx]; ret
    patch_branch(code, is_map, len(code));
    emit_bytes(code, [72, 139, 2, 72, 209, 232, 195]);               // mov rax,[rdx]; shr rax,1; ret
}

// 动态 any 下标写入：入参 rax=容器盒，rcx=键（int 或 str），rdx=值（盒）。
fn emit_any_set(code: bytes, relocations: list) -> unit {
    push(code, 82);                                                  // push rdx（值为 map_set 预留）
    emit_bytes(code, [76, 139, 0]);                                  // mov r8, [rax]（标签）
    emit_bytes(code, [72, 139, 64, 8]);                              // mov rax, [rax+8]（负载）
    emit_bytes(code, [73, 131, 248, 5]);                             // cmp r8, 5（map）
    let is_map = emit_branch(code, [15, 132]);
    emit_bytes(code, [73, 131, 248, 4]);                             // cmp r8, 4（list）
    let is_list = emit_branch(code, [15, 132]);
    emit_bytes(code, [73, 131, 248, 3]);                             // cmp r8, 3（bytes）
    let is_bytes = emit_branch(code, [15, 132]);
    add_relocation(relocations, emit_branch(code, [233]), -2);       // jmp fail
    patch_branch(code, is_list, len(code));
    patch_branch(code, is_bytes, len(code));
    emit_bytes(code, [72, 131, 196, 8]);                             // add rsp, 8（丢弃预压值）
    add_relocation(relocations, emit_branch(code, [232]), -10);      // list_set
    emit_bytes(code, [195]);
    patch_branch(code, is_map, len(code));
    add_relocation(relocations, emit_branch(code, [232]), -16);      // map_set（栈上已有值）
    emit_bytes(code, [88]);                                          // pop rax（丢弃返回值）
    emit_bytes(code, [195]);
}

// 动态下标键为 any 盒时先按标签拆箱（int/str 负载），入参 rcx=键盒，结果仍在 rcx。
fn emit_any_key_unbox(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [76, 139, 1]);                                  // mov r8, [rcx]（键标签）
    emit_bytes(code, [73, 131, 248, 0]);                             // cmp r8, 0（int）
    let ok_int = emit_branch(code, [15, 132]);                       // je ok
    emit_bytes(code, [73, 131, 248, 2]);                             // cmp r8, 2（str）
    let ok_str = emit_branch(code, [15, 132]);                       // je ok
    add_relocation(relocations, emit_branch(code, [233]), -2);       // jmp fail
    patch_branch(code, ok_int, len(code));
    patch_branch(code, ok_str, len(code));
    emit_bytes(code, [72, 139, 73, 8]);                              // mov rcx, [rcx+8]（负载）
}

// dynamic any 的下标读取：入参 rax=容器盒，rcx=下标（列表/字符串/字节为整数，映射为字符串键）；返回 rax=盒元素。
fn emit_any_index(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 139, 16]);                                 // rdx = 标签
    emit_bytes(code, [72, 131, 250, 4]);                             // cmp rdx, 4（list）
    let not_list = emit_branch(code, [15, 133]);                     // jne not_list
    emit_bytes(code, [72, 139, 64, 8]);                              // rax = 列表指针
    add_relocation(relocations, emit_branch(code, [232]), -9);       // list_get(rax, rcx)
    emit_bytes(code, [195]);                                         // ret
    patch_branch(code, not_list, len(code));
    emit_bytes(code, [72, 131, 250, 3]);                             // cmp rdx, 3（bytes）
    let not_bytes = emit_branch(code, [15, 133]);
    emit_bytes(code, [72, 139, 64, 8]);                              // rax = 字节列表指针
    add_relocation(relocations, emit_branch(code, [232]), -9);       // list_get → 字节整数
    emit_bytes(code, [185]);                                         // mov ecx, 0（int 标签）
    write_integer(code, 0, 4);
    add_relocation(relocations, emit_branch(code, [232]), -72);      // any_box
    emit_bytes(code, [195]);
    patch_branch(code, not_bytes, len(code));
    emit_bytes(code, [72, 131, 250, 2]);                             // cmp rdx, 2（str）
    let not_str = emit_branch(code, [15, 133]);
    emit_bytes(code, [72, 139, 64, 8]);                              // rax = 字符串指针
    emit_bytes(code, [72, 141, 81, 1]);                              // lea rdx, [rcx+1]（结束位置）
    add_relocation(relocations, emit_branch(code, [232]), -27);      // char_slice(rax, rcx, rdx)
    emit_bytes(code, [185]);                                         // mov ecx, 2（str 标签）
    write_integer(code, 2, 4);
    add_relocation(relocations, emit_branch(code, [232]), -72);      // any_box
    emit_bytes(code, [195]);
    patch_branch(code, not_str, len(code));
    emit_bytes(code, [72, 131, 250, 5]);                             // cmp rdx, 5（map）
    let not_map = emit_branch(code, [15, 133]);
    emit_bytes(code, [72, 139, 64, 8]);                              // rax = 映射指针
    add_relocation(relocations, emit_branch(code, [232]), -15);      // map_get(rax, rcx=字符串键)
    emit_bytes(code, [195]);
    patch_branch(code, not_map, len(code));
    add_relocation(relocations, emit_branch(code, [233]), -2);       // jmp fail
}

// 把值为 rax 的具体类型数据装箱为 any 盒；容器类类型先转成盒元素/盒值表示再装箱。
fn emit_box_any_value(code: bytes, relocations: list, kind: str, box_target: int) -> unit {
    if starts_with(kind, "tuple:") {
        emit_tuple_to_any_list(code, relocations, kind, box_target);
        return;
    }
    if starts_with(kind, "record:") {
        emit_record_to_any_map(code, relocations, kind, box_target);
        return;
    }
    if starts_with(kind, "list:") {
        let element = base_type(slice(kind, 5, len(kind)));
        if element != "any" {
            emit_list_to_any_list(code, relocations, element, box_target);
            return;
        }
    }
    if starts_with(kind, "map:") {
        let element = base_type(slice(kind, 4, len(kind)));
        if element != "any" {
            emit_map_to_any_map(code, relocations, element, box_target);
            return;
        }
    }
    emit_bytes(code, [185]);                                         // mov ecx, 标签
    write_integer(code, any_tag_for(kind), 4);
    add_relocation(relocations, emit_branch(code, [232]), box_target);
}

// 把同构列表（裸元素）复制成盒元素列表并装箱。入参 rax=列表指针，返回 rax=any 盒。
fn emit_list_to_any_list(code: bytes, relocations: list, element: str, box_target: int) -> unit {
    push(code, 80);                                                  // push rax（旧列表）
    emit_bytes(code, [72, 139, 0]);                                  // mov rax, [rax]（长度）
    add_relocation(relocations, emit_branch(code, [232]), -11);      // new_list(len)
    push(code, 80);                                                  // push rax（新列表）
    emit_bytes(code, [49, 192]);                                     // xor eax, eax
    push(code, 80);                                                  // push rax（下标）
    let loop = len(code);
    emit_bytes(code, [72, 139, 68, 36, 16]);                         // mov rax, [rsp+16]（旧列表）
    emit_bytes(code, [72, 139, 12, 36]);                             // mov rcx, [rsp]（下标）
    emit_bytes(code, [72, 59, 8]);                                   // cmp rcx, [rax]（长度）
    let done = emit_branch(code, [15, 131]);                         // jae done
    emit_bytes(code, [72, 139, 80, 16]);                             // mov rdx, [rax+16]（数据区）
    emit_bytes(code, [72, 139, 12, 202]);                            // mov rcx, [rdx+rcx*8]（原始元素）
    emit_bytes(code, [72, 137, 200]);                                // mov rax, rcx
    emit_box_any_value(code, relocations, element, box_target);      // rax = 盒
    emit_bytes(code, [76, 139, 68, 36, 8]);                          // mov r8, [rsp+8]（新列表）
    emit_bytes(code, [77, 139, 64, 16]);                             // mov r8, [r8+16]（新数据区）
    emit_bytes(code, [72, 139, 12, 36]);                             // mov rcx, [rsp]（下标）
    emit_bytes(code, [73, 137, 4, 200]);                             // mov [r8+rcx*8], rax
    emit_bytes(code, [72, 255, 193]);                                // inc rcx
    emit_bytes(code, [72, 137, 12, 36]);                             // mov [rsp], rcx
    let back = emit_branch(code, [233]);                             // jmp loop
    patch_branch(code, back, loop);
    patch_branch(code, done, len(code));
    emit_bytes(code, [72, 131, 196, 8]);                             // add rsp, 8（丢弃下标）
    emit_bytes(code, [88]);                                          // pop rax（新列表）
    emit_bytes(code, [72, 131, 196, 8]);                             // add rsp, 8（丢弃旧列表）
    emit_bytes(code, [185]);                                         // mov ecx, 4（list 标签）
    write_integer(code, 4, 4);
    add_relocation(relocations, emit_branch(code, [232]), box_target);
}

// 把同构映射（裸值）复制成盒值映射并装箱。入参 rax=映射指针，返回 rax=any 盒。
fn emit_map_to_any_map(code: bytes, relocations: list, element: str, box_target: int) -> unit {
    push(code, 80);                                                  // push rax（旧映射）
    emit_bytes(code, [49, 192]);                                     // xor eax, eax
    add_relocation(relocations, emit_branch(code, [232]), -11);      // new_list(0)（新映射）
    push(code, 80);                                                  // push rax（新映射）
    emit_bytes(code, [49, 192]);                                     // xor eax, eax
    push(code, 80);                                                  // push rax（下标 j）
    let loop = len(code);
    emit_bytes(code, [72, 139, 68, 36, 16]);                         // mov rax, [rsp+16]（旧映射）
    emit_bytes(code, [72, 139, 12, 36]);                             // mov rcx, [rsp]（j）
    emit_bytes(code, [72, 1, 201]);                                  // add rcx, rcx（2j）
    emit_bytes(code, [72, 59, 8]);                                   // cmp rcx, [rax]（槽位数）
    let done = emit_branch(code, [15, 131]);                         // jae done
    emit_bytes(code, [72, 139, 80, 16]);                             // mov rdx, [rax+16]（数据区）
    emit_bytes(code, [76, 139, 12, 202]);                            // mov r9, [rdx+rcx*8]（键）
    emit_bytes(code, [65, 81]);                                      // push r9（键）
    emit_bytes(code, [76, 139, 76, 202, 8]);                         // mov r9, [rdx+rcx*8+8]（原始值）
    emit_bytes(code, [76, 137, 200]);                                // mov rax, r9
    emit_box_any_value(code, relocations, element, box_target);      // rax = 盒值
    emit_bytes(code, [72, 137, 194]);                                // mov rdx, rax（盒值）
    emit_bytes(code, [89]);                                          // pop rcx（键）
    emit_bytes(code, [72, 139, 68, 36, 8]);                          // mov rax, [rsp+8]（新映射）
    emit_bytes(code, [82]);                                          // push rdx（值）
    add_relocation(relocations, emit_branch(code, [232]), -16);      // map_set
    emit_bytes(code, [88]);                                          // pop rax（丢弃返回值）
    emit_bytes(code, [72, 139, 12, 36]);                             // mov rcx, [rsp]（j）
    emit_bytes(code, [72, 255, 193]);                                // inc rcx
    emit_bytes(code, [72, 137, 12, 36]);                             // mov [rsp], rcx
    let back = emit_branch(code, [233]);                             // jmp loop
    patch_branch(code, back, loop);
    patch_branch(code, done, len(code));
    emit_bytes(code, [72, 131, 196, 8]);                             // add rsp, 8（丢弃 j）
    emit_bytes(code, [88]);                                          // pop rax（新映射）
    emit_bytes(code, [72, 131, 196, 8]);                             // add rsp, 8（丢弃旧映射）
    emit_bytes(code, [185]);                                         // mov ecx, 5（map 标签）
    write_integer(code, 5, 4);
    add_relocation(relocations, emit_branch(code, [232]), box_target);
}

// 把异构映射（record）复制成盒值映射并装箱。入参 rax=record 映射指针，返回 rax=any 盒。
fn emit_record_to_any_map(code: bytes, relocations: list, kind: str, box_target: int) -> unit {
    let table = get(record_type, root_record(int(slice(kind, 7, len(kind)))));
    let names = keys(table);
    push(code, 80);                                                  // push rax（旧映射）
    emit_bytes(code, [49, 192]);                                     // xor eax, eax
    add_relocation(relocations, emit_branch(code, [232]), -11);      // new_list(0)
    push(code, 80);                                                  // push rax（新映射）
    var i = 0;
    while i < len(names) {
        let name = get(names, i);
        if name != "__rulang_open_record_type_marker__" {
            emit_json_literal_bytes(code, relocations, name);            // rax = 键字符串
            push(code, 80);                                              // push rax（键）
            emit_bytes(code, [72, 137, 193]);                            // mov rcx, rax（键）
            emit_bytes(code, [72, 139, 68, 36, 16]);                     // mov rax, [rsp+16]（旧映射）
            add_relocation(relocations, emit_branch(code, [232]), -15);  // map_get → 原始值
            emit_box_any_value(code, relocations, base_type(get(table, name)), box_target);
            emit_bytes(code, [72, 137, 194]);                            // mov rdx, rax（盒值）
            emit_bytes(code, [89]);                                      // pop rcx（键）
            emit_bytes(code, [72, 139, 4, 36]);                          // mov rax, [rsp]（新映射）
            emit_bytes(code, [82]);                                      // push rdx（值）
            add_relocation(relocations, emit_branch(code, [232]), -16);  // map_set
            emit_bytes(code, [88]);                                      // pop rax（丢弃返回值）
        }
        i = i + 1;
    }
    emit_bytes(code, [88]);                                          // pop rax（新映射）
    emit_bytes(code, [72, 131, 196, 8]);                             // add rsp, 8（丢弃旧映射）
    emit_bytes(code, [185]);                                         // mov ecx, 5（map 标签）
    write_integer(code, 5, 4);
    add_relocation(relocations, emit_branch(code, [232]), box_target);
}

// 把 tuple 列表（裸元素）复制成盒元素列表并装箱。入参 rax=tuple 列表指针，返回 rax=any 盒。
fn emit_tuple_to_any_list(code: bytes, relocations: list, kind: str, box_target: int) -> unit {
    let field = get(tuple_type, int(slice(kind, 6, len(kind))));
    let count = len(field);
    push(code, 80);                                                  // push rax（tuple）
    emit_bytes(code, [72, 199, 192]);                                // mov rax, count
    write_integer(code, count, 4);
    add_relocation(relocations, emit_branch(code, [232]), -11);      // new_list(count)
    push(code, 80);                                                  // push rax（新列表）
    var i = 0;
    while i < count {
        emit_bytes(code, [72, 139, 84, 36, 8]);                      // mov rdx, [rsp+8]（tuple）
        emit_bytes(code, [72, 139, 82, 16]);                         // mov rdx, [rdx+16]（数据区）
        emit_bytes(code, [72, 139, 138]);                            // mov rcx, [rdx+disp32]
        write_integer(code, i * 8, 4);
        emit_bytes(code, [72, 137, 200]);                            // mov rax, rcx（原始元素）
        emit_box_any_value(code, relocations, base_type(get(field, i)), box_target);
        emit_bytes(code, [76, 139, 4, 36]);                          // mov r8, [rsp]（新列表）
        emit_bytes(code, [77, 139, 64, 16]);                         // mov r8, [r8+16]（数据区）
        emit_bytes(code, [73, 137, 128]);                            // mov [r8+disp32], rax
        write_integer(code, i * 8, 4);
        i = i + 1;
    }
    emit_bytes(code, [88]);                                          // pop rax（新列表）
    emit_bytes(code, [72, 131, 196, 8]);                             // add rsp, 8（丢弃 tuple）
    emit_bytes(code, [185]);                                         // mov ecx, 4（list 标签）
    write_integer(code, 4, 4);
    add_relocation(relocations, emit_branch(code, [232]), box_target);
}

// 把列表转成 "[a, b]" 形式的字符串：入参 rax=列表指针，返回 rax=字符串。
fn emit_list_to_str_value(code: bytes, relocations: list, element: str, any_str_target: int) -> unit {
    push(code, 80);                                                  // push rax（列表）
    emit_json_literal_bytes(code, relocations, "[");                 // rax = "["
    push(code, 80);                                                  // push rax（结果）
    emit_bytes(code, [49, 192]);
    push(code, 80);                                                  // push rax（下标）
    let loop = len(code);
    emit_bytes(code, [72, 139, 68, 36, 16]);                         // mov rax, [rsp+16]（列表）
    emit_bytes(code, [72, 139, 12, 36]);                             // mov rcx, [rsp]（下标）
    emit_bytes(code, [72, 59, 8]);                                   // cmp rcx, [rax]（长度）
    let done = emit_branch(code, [15, 131]);                         // jae done
    emit_bytes(code, [72, 139, 12, 36]);                             // mov rcx, [rsp]（下标）
    emit_bytes(code, [72, 133, 201]);                                // test rcx, rcx
    let no_sep = emit_branch(code, [15, 132]);                       // jz no_sep
    emit_json_literal_bytes(code, relocations, ", ");                // rax = ", "
    emit_bytes(code, [72, 137, 193]);                                // mov rcx, rax
    emit_bytes(code, [72, 139, 68, 36, 8]);                          // mov rax, [rsp+8]（结果）
    add_relocation(relocations, emit_branch(code, [232]), -5);       // concat
    emit_bytes(code, [72, 137, 68, 36, 8]);                          // mov [rsp+8], rax
    patch_branch(code, no_sep, len(code));
    emit_bytes(code, [72, 139, 68, 36, 16]);                         // mov rax, [rsp+16]（列表）
    emit_bytes(code, [72, 139, 80, 16]);                             // mov rdx, [rax+16]（数据区）
    emit_bytes(code, [72, 139, 12, 36]);                             // mov rcx, [rsp]（下标）
    emit_bytes(code, [72, 139, 12, 202]);                            // mov rcx, [rdx+rcx*8]（元素）
    emit_bytes(code, [72, 137, 200]);                                // mov rax, rcx
    if element == "any" { add_relocation(relocations, emit_branch(code, [232]), any_str_target); }
    else if element == "int" { add_relocation(relocations, emit_branch(code, [232]), -4); }
    else if element == "bool" { add_relocation(relocations, emit_branch(code, [232]), -8); }
    emit_bytes(code, [72, 137, 193]);                                // mov rcx, rax（元素串）
    emit_bytes(code, [72, 139, 68, 36, 8]);                          // mov rax, [rsp+8]（结果）
    add_relocation(relocations, emit_branch(code, [232]), -5);       // concat
    emit_bytes(code, [72, 137, 68, 36, 8]);                          // mov [rsp+8], rax
    emit_bytes(code, [72, 139, 12, 36]);                             // mov rcx, [rsp]（下标）
    emit_bytes(code, [72, 255, 193]);                                // inc rcx
    emit_bytes(code, [72, 137, 12, 36]);                             // mov [rsp], rcx
    let back = emit_branch(code, [233]);                             // jmp loop
    patch_branch(code, back, loop);
    patch_branch(code, done, len(code));
    emit_json_literal_bytes(code, relocations, "]");                 // rax = "]"
    emit_bytes(code, [72, 137, 193]);                                // mov rcx, rax
    emit_bytes(code, [72, 139, 68, 36, 8]);                          // mov rax, [rsp+8]（结果）
    add_relocation(relocations, emit_branch(code, [232]), -5);       // concat
    emit_bytes(code, [72, 137, 68, 36, 8]);                          // mov [rsp+8], rax
    emit_bytes(code, [72, 131, 196, 8]);                             // add rsp, 8（丢弃下标）
    emit_bytes(code, [88]);                                          // pop rax（结果）
    emit_bytes(code, [72, 131, 196, 8]);                             // add rsp, 8（丢弃列表）
}

// 把盒值映射转成 "{k: v}" 形式的字符串（键按字典序）：入参 rax=映射指针（值为盒），返回 rax=字符串。
fn emit_map_to_str_value(code: bytes, relocations: list, any_str_target: int) -> unit {
    push(code, 80);                                                  // push rax（映射）
    add_relocation(relocations, emit_branch(code, [232]), -18);      // keys(rax=映射) → 排序后的键列表
    push(code, 80);                                                  // push rax（键列表）
    emit_json_literal_bytes(code, relocations, "{");                 // rax = "{"
    push(code, 80);                                                  // push rax（结果）
    emit_bytes(code, [49, 192]);
    push(code, 80);                                                  // push rax（下标）
    let loop = len(code);
    emit_bytes(code, [72, 139, 68, 36, 16]);                         // mov rax, [rsp+16]（键列表）
    emit_bytes(code, [72, 139, 12, 36]);                             // mov rcx, [rsp]（下标）
    emit_bytes(code, [72, 59, 8]);                                   // cmp rcx, [rax]（键数）
    let done = emit_branch(code, [15, 131]);                         // jae done
    emit_bytes(code, [72, 139, 12, 36]);                             // mov rcx, [rsp]（下标）
    emit_bytes(code, [72, 133, 201]);                                // test rcx, rcx
    let no_sep = emit_branch(code, [15, 132]);                       // jz no_sep
    emit_json_literal_bytes(code, relocations, ", ");
    emit_bytes(code, [72, 137, 193]);                                // mov rcx, rax
    emit_bytes(code, [72, 139, 68, 36, 8]);                          // mov rax, [rsp+8]（结果）
    add_relocation(relocations, emit_branch(code, [232]), -5);       // concat
    emit_bytes(code, [72, 137, 68, 36, 8]);
    patch_branch(code, no_sep, len(code));
    emit_bytes(code, [72, 139, 68, 36, 16]);                         // mov rax, [rsp+16]（键列表）
    emit_bytes(code, [72, 139, 80, 16]);                             // mov rdx, [rax+16]（数据区）
    emit_bytes(code, [72, 139, 12, 36]);                             // mov rcx, [rsp]（下标）
    emit_bytes(code, [72, 139, 12, 202]);                            // mov rcx, [rdx+rcx*8]（键）
    emit_bytes(code, [72, 139, 68, 36, 8]);                          // mov rax, [rsp+8]（结果）
    add_relocation(relocations, emit_branch(code, [232]), -5);       // concat(result, key)
    emit_bytes(code, [72, 137, 68, 36, 8]);
    emit_json_literal_bytes(code, relocations, ": ");
    emit_bytes(code, [72, 137, 193]);                                // mov rcx, rax
    emit_bytes(code, [72, 139, 68, 36, 8]);
    add_relocation(relocations, emit_branch(code, [232]), -5);
    emit_bytes(code, [72, 137, 68, 36, 8]);
    emit_bytes(code, [72, 139, 68, 36, 16]);                         // mov rax, [rsp+16]（键列表）
    emit_bytes(code, [72, 139, 80, 16]);                             // mov rdx, [rax+16]（数据区）
    emit_bytes(code, [72, 139, 12, 36]);                             // mov rcx, [rsp]（下标）
    emit_bytes(code, [72, 139, 12, 202]);                            // mov rcx, [rdx+rcx*8]（键）
    emit_bytes(code, [72, 139, 68, 36, 24]);                         // mov rax, [rsp+24]（映射）
    add_relocation(relocations, emit_branch(code, [232]), -15);      // map_get → 盒值
    add_relocation(relocations, emit_branch(code, [232]), any_str_target);
    emit_bytes(code, [72, 137, 193]);                                // mov rcx, rax
    emit_bytes(code, [72, 139, 68, 36, 8]);
    add_relocation(relocations, emit_branch(code, [232]), -5);
    emit_bytes(code, [72, 137, 68, 36, 8]);
    emit_bytes(code, [72, 139, 12, 36]);                             // mov rcx, [rsp]（下标）
    emit_bytes(code, [72, 255, 193]);                                // inc rcx
    emit_bytes(code, [72, 137, 12, 36]);                             // mov [rsp], rcx
    let back = emit_branch(code, [233]);                             // jmp loop
    patch_branch(code, back, loop);
    patch_branch(code, done, len(code));
    emit_json_literal_bytes(code, relocations, "}");
    emit_bytes(code, [72, 137, 193]);                                // mov rcx, rax
    emit_bytes(code, [72, 139, 68, 36, 8]);
    add_relocation(relocations, emit_branch(code, [232]), -5);
    emit_bytes(code, [72, 137, 68, 36, 8]);
    emit_bytes(code, [72, 131, 196, 8]);                             // add rsp, 8（丢弃下标）
    emit_bytes(code, [88]);                                          // pop rax（结果）
    emit_bytes(code, [72, 131, 196, 16]);                            // add rsp, 16（丢弃键列表与映射）
}

// 动态 any 算术：入参 rax=左盒，rcx=右盒，返回 rax=结果盒。
// 把动态运算里的具体类型操作数装箱成 any 盒：入参 rax=左值，rcx=右值。
fn emit_box_any_operands(code: bytes, relocations: list, lhs_kind: str, rhs_kind: str, box_target: int) -> unit {
    if lhs_kind != "any" {
        emit_bytes(code, [81]);                                      // push rcx（右值）
        emit_bytes(code, [185]);                                     // mov ecx, 标签
        write_integer(code, any_tag_for(lhs_kind), 4);
        add_relocation(relocations, emit_branch(code, [232]), box_target);
        emit_bytes(code, [89]);                                      // pop rcx
    }
    if rhs_kind != "any" {
        emit_bytes(code, [80]);                                      // push rax（左盒）
        emit_bytes(code, [72, 137, 200]);                            // mov rax, rcx
        emit_bytes(code, [185]);
        write_integer(code, any_tag_for(rhs_kind), 4);
        add_relocation(relocations, emit_branch(code, [232]), box_target);
        emit_bytes(code, [72, 137, 193]);                            // mov rcx, rax
        emit_bytes(code, [88]);                                      // pop rax
    }
}

// op: 8=加 9=减 10=乘 11=除 12=取模；加号支持字符串拼接。
fn emit_any_arith(code: bytes, relocations: list, op: int) -> unit {
    emit_bytes(code, [72, 131, 56, 0]);              // cmp qword [rax], 0
    let not_int = emit_branch(code, [15, 133]);      // jne
    emit_bytes(code, [72, 131, 57, 0]);              // cmp qword [rcx], 0
    let not_int2 = emit_branch(code, [15, 133]);
    emit_bytes(code, [72, 139, 64, 8]);              // mov rax, [rax+8]
    emit_bytes(code, [72, 139, 73, 8]);              // mov rcx, [rcx+8]
    if op == 8 {
        emit_bytes(code, [72, 1, 200]);
        emit_overflow_check(code, relocations);
    } else if op == 9 {
        emit_bytes(code, [72, 41, 200]);
        emit_overflow_check(code, relocations);
    } else if op == 10 {
        emit_bytes(code, [72, 15, 175, 193]);
        emit_overflow_check(code, relocations);
    } else {
        emit_bytes(code, [72, 133, 201]);            // test rcx, rcx
        add_relocation(relocations, emit_branch(code, [15, 132]), -2);
        emit_bytes(code, [72, 131, 249, 255]);       // cmp rcx, -1
        let normal = emit_branch(code, [15, 133]);
        emit_bytes(code, [72, 186]);
        write_integer(code, -9223372036854775807 - 1, 8);
        emit_bytes(code, [72, 57, 208]);
        add_relocation(relocations, emit_branch(code, [15, 132]), -2);
        patch_branch(code, normal, len(code));
        emit_bytes(code, [72, 153, 72, 247, 249]);   // cqo; idiv rcx
        if op == 12 { emit_bytes(code, [72, 137, 208]); }
    }
    emit_bytes(code, [49, 201]);                     // xor ecx, ecx (int 标签)
    add_relocation(relocations, emit_branch(code, [232]), -72);   // any_box
    emit_bytes(code, [195]);                         // ret
    patch_branch(code, not_int, len(code));
    patch_branch(code, not_int2, len(code));
    if op == 8 {
        emit_bytes(code, [81]);                      // push rcx（右盒）
        add_relocation(relocations, emit_branch(code, [232]), -73);   // any_to_str(左)
        emit_bytes(code, [80]);                      // push rax（左串）
        emit_bytes(code, [72, 139, 68, 36, 8]);      // mov rax, [rsp+8]（右盒）
        add_relocation(relocations, emit_branch(code, [232]), -73);   // any_to_str(右)
        emit_bytes(code, [72, 137, 193]);            // mov rcx, rax（右串）
        emit_bytes(code, [88]);                      // pop rax（左串）
        emit_bytes(code, [72, 131, 196, 8]);         // add rsp, 8
        add_relocation(relocations, emit_branch(code, [232]), -5);    // concat
        emit_bytes(code, [185, 2, 0, 0, 0]);         // mov ecx, 2 (str 标签)
        add_relocation(relocations, emit_branch(code, [232]), -72);   // any_box
        emit_bytes(code, [195]);
    } else {
        add_relocation(relocations, emit_branch(code, [233]), -2);    // jmp fail
    }
}

// 动态 any 比较：入参 rax=左盒，rcx=右盒；返回 rax ∈ {-1,0,1}。
fn emit_any_cmp_ord(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 139, 16]);                 // mov rdx, [rax]（标签）
    emit_bytes(code, [76, 139, 1]);                  // mov r8, [rcx]
    emit_bytes(code, [72, 131, 250, 1]);             // cmp rdx, 1
    let not_num1 = emit_branch(code, [15, 135]);     // ja str 路径
    emit_bytes(code, [73, 131, 248, 1]);             // cmp r8, 1
    let not_num2 = emit_branch(code, [15, 135]);
    emit_bytes(code, [72, 139, 64, 8]);              // mov rax, [rax+8]
    emit_bytes(code, [72, 139, 73, 8]);              // mov rcx, [rcx+8]
    emit_bytes(code, [72, 57, 200]);                 // cmp rax, rcx
    emit_bytes(code, [186, 0, 0, 0, 0]);             // mov edx, 0（不改标志位）
    emit_bytes(code, [15, 159, 194]);                // setg dl
    emit_bytes(code, [65, 185, 0, 0, 0, 0]);         // mov r9d, 0
    emit_bytes(code, [65, 15, 156, 193]);            // setl r9b
    emit_bytes(code, [72, 137, 208]);                // mov rax, rdx
    emit_bytes(code, [76, 41, 200]);                 // sub rax, r9
    emit_bytes(code, [195]);                         // ret
    patch_branch(code, not_num1, len(code));
    patch_branch(code, not_num2, len(code));
    emit_bytes(code, [72, 131, 250, 2]);             // cmp rdx, 2 (str)
    add_relocation(relocations, emit_branch(code, [15, 133]), -2);
    emit_bytes(code, [73, 131, 248, 2]);
    add_relocation(relocations, emit_branch(code, [15, 133]), -2);
    emit_bytes(code, [72, 139, 64, 8]);
    emit_bytes(code, [72, 139, 73, 8]);
    add_relocation(relocations, emit_branch(code, [232]), -7);     // str_cmp
    emit_bytes(code, [195]);
}

// 从 [rsi, rsi+rcx) 复制出新的字符串对象，返回 rax。
fn emit_str_slice_new(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [77, 137, 232]);                 // mov r8, r13
    emit_bytes(code, [72, 137, 202]);                 // mov rdx, rcx
    emit_bytes(code, [72, 131, 194, 8]);              // add rdx, 8
    emit_bytes(code, [76, 1, 234]);                   // add rdx, r13
    emit_bytes(code, [76, 57, 242]);                  // cmp rdx, r14
    add_relocation(relocations, emit_branch(code, [15, 135]), -106);
    emit_bytes(code, [73, 137, 77, 0]);               // mov [r13], rcx
    emit_bytes(code, [73, 141, 125, 8]);              // lea rdi, [r13+8]
    emit_bytes(code, [243, 164]);                     // rep movsb
    emit_bytes(code, [73, 137, 213]);                 // mov r13, rdx
    emit_bytes(code, [76, 137, 192]);                 // mov rax, r8
}

// std::net::http_get/http_post：解析 http://host[:port]/path，发出 HTTP/1.1 请求并返回响应体。
fn emit_http_request(code: bytes, relocations: list, is_post: bool) -> unit {
    emit_bytes(code, [83, 65, 84, 65, 87]);                   // push rbx; push r12; push r15
    emit_bytes(code, [72, 131, 236, 32]);             // sub rsp, 32
    emit_bytes(code, [72, 137, 68, 36, 8]);           // mov [rsp+8], rax (url)
    emit_bytes(code, [72, 137, 203]);                 // mov rbx, rcx (body)
    emit_bytes(code, [72, 139, 8]);                   // mov rcx, [rax] (url len)
    emit_bytes(code, [76, 137, 225]);                 // mov r12, rcx
    emit_bytes(code, [72, 141, 112, 8]);              // lea rsi, [rax+8]
    emit_bytes(code, [72, 131, 249, 7]);              // cmp rcx, 7
    add_relocation(relocations, emit_branch(code, [15, 140]), -2);
    emit_bytes(code, [129, 62, 104, 116, 116, 112]);  // cmp dword [rsi], "http"
    add_relocation(relocations, emit_branch(code, [15, 133]), -2);
    emit_bytes(code, [102, 129, 126, 4, 58, 47]);     // cmp word [rsi+4], ":/"
    add_relocation(relocations, emit_branch(code, [15, 133]), -2);
    emit_bytes(code, [128, 126, 6, 47]);              // cmp byte [rsi+6], '/'
    add_relocation(relocations, emit_branch(code, [15, 133]), -2);
    // 找 host 结束位置（第一个 '/' 或字符串结束）
    emit_bytes(code, [77, 137, 225]);                 // mov r9, r12
    emit_bytes(code, [185, 7, 0, 0, 0]);              // mov ecx, 7
    let s1 = len(code);
    emit_bytes(code, [76, 57, 225]);                  // cmp rcx, r12
    let s1_done = emit_branch(code, [15, 131]);       // jae done
    emit_bytes(code, [128, 60, 14, 47]);              // cmp byte [rsi+rcx], '/'
    let s1_hit = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 255, 193]);                 // inc rcx
    let s1_back = emit_branch(code, [233]);
    patch_branch(code, s1_back, s1);
    patch_branch(code, s1_hit, len(code));
    emit_bytes(code, [73, 137, 201]);                 // mov r9, rcx
    patch_branch(code, s1_done, len(code));
    // 找 ':' 决定 host 与 port
    emit_bytes(code, [77, 137, 202]);                 // mov r10, r9
    emit_bytes(code, [65, 187, 80, 0, 0, 0]);         // mov r11d, 80
    emit_bytes(code, [185, 7, 0, 0, 0]);              // mov ecx, 7
    let s2 = len(code);
    emit_bytes(code, [76, 57, 201]);                  // cmp rcx, r9
    let s2_done = emit_branch(code, [15, 131]);
    emit_bytes(code, [128, 60, 14, 58]);              // cmp byte [rsi+rcx], ':'
    let s2_hit = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 255, 193]);
    let s2_back = emit_branch(code, [233]);
    patch_branch(code, s2_back, s2);
    patch_branch(code, s2_hit, len(code));
    emit_bytes(code, [73, 137, 202]);                 // mov r10, rcx
    emit_bytes(code, [49, 210]);                      // xor edx, edx
    emit_bytes(code, [72, 255, 193]);                 // inc rcx
    let s3 = len(code);
    emit_bytes(code, [76, 57, 201]);                  // cmp rcx, r9
    let s3_done = emit_branch(code, [15, 131]);
    emit_bytes(code, [15, 182, 4, 14]);               // movzx eax, byte [rsi+rcx]
    emit_bytes(code, [131, 232, 48]);                 // sub eax, 48
    emit_bytes(code, [107, 210, 10]);                 // imul edx, edx, 10
    emit_bytes(code, [1, 194]);                       // add edx, eax
    emit_bytes(code, [72, 255, 193]);                 // inc rcx
    let s3_back = emit_branch(code, [233]);
    patch_branch(code, s3_back, s3);
    patch_branch(code, s3_done, len(code));
    emit_bytes(code, [65, 137, 211]);                 // mov r11d, edx
    patch_branch(code, s2_done, len(code));
    emit_bytes(code, [76, 137, 92, 36, 16]);          // mov [rsp+16], r11 (port)
    // host 子串 [7, r10)
    emit_bytes(code, [76, 137, 209]);                 // mov rcx, r10
    emit_bytes(code, [72, 131, 233, 7]);              // sub rcx, 7
    emit_bytes(code, [72, 141, 118, 7]);              // lea rsi, [rsi+7]
    emit_str_slice_new(code, relocations);            // rax = host 字符串
    emit_bytes(code, [73, 137, 199]);                 // mov r15, rax (host)
    // 请求行 + Host 头
    if is_post { emit_json_literal_bytes(code, relocations, "POST / HTTP/1.1\r\nHost: "); }
    else { emit_json_literal_bytes(code, relocations, "GET / HTTP/1.1\r\nHost: "); }
    emit_bytes(code, [72, 137, 4, 36]);               // mov [rsp], rax
    emit_bytes(code, [76, 137, 249]);                 // mov rcx, r15
    emit_bytes(code, [72, 139, 4, 36]);               // mov rax, [rsp]
    add_relocation(relocations, emit_branch(code, [232]), -5);    // concat
    emit_bytes(code, [72, 137, 4, 36]);
    emit_json_literal_bytes(code, relocations, "\r\nConnection: close\r\n\r\n");
    emit_bytes(code, [72, 137, 193]);                 // mov rcx, rax
    emit_bytes(code, [72, 139, 4, 36]);
    add_relocation(relocations, emit_branch(code, [232]), -5);
    emit_bytes(code, [72, 137, 4, 36]);
    if is_post {
        emit_json_literal_bytes(code, relocations, "\r\n");
        emit_bytes(code, [72, 137, 193]);
        emit_bytes(code, [72, 139, 4, 36]);
        add_relocation(relocations, emit_branch(code, [232]), -5);
        emit_bytes(code, [72, 137, 4, 36]);
        emit_bytes(code, [72, 137, 217]);             // mov rcx, rbx (body)
        emit_bytes(code, [72, 139, 4, 36]);
        add_relocation(relocations, emit_branch(code, [232]), -5);
        emit_bytes(code, [72, 137, 4, 36]);
    }
    emit_bytes(code, [76, 137, 248]);                 // mov rax, r15 (host)
    emit_bytes(code, [76, 139, 92, 36, 16]);          // mov r11, [rsp+16] (port)
    emit_bytes(code, [76, 137, 217]);                 // mov rcx, r11
    emit_bytes(code, [72, 139, 20, 36]);              // mov rdx, [rsp] (request)
    add_relocation(relocations, emit_branch(code, [232]), -95);   // net_connect
    // 去掉响应头：找 "\r\n\r\n"
    emit_bytes(code, [72, 137, 195]);                 // mov rbx, rax (response)
    emit_bytes(code, [76, 139, 35]);                  // mov r12, [rbx]
    emit_bytes(code, [72, 141, 115, 8]);              // lea rsi, [rbx+8]
    emit_bytes(code, [49, 201]);                      // xor ecx, ecx
    let sh = len(code);
    emit_bytes(code, [72, 141, 65, 4]);               // lea rax, [rcx+4]
    emit_bytes(code, [76, 57, 224]);                  // cmp rax, r12
    let no_hdr = emit_branch(code, [15, 135]);        // ja no_hdr
    emit_bytes(code, [128, 60, 14, 13]);              // cmp byte [rsi+rcx], '\r'
    let sh_next = emit_branch(code, [15, 133]);
    emit_bytes(code, [128, 124, 14, 1, 10]);          // cmp byte [rsi+rcx+1], '\n'
    let sh_next2 = emit_branch(code, [15, 133]);
    emit_bytes(code, [128, 124, 14, 2, 13]);
    let sh_next3 = emit_branch(code, [15, 133]);
    emit_bytes(code, [128, 124, 14, 3, 10]);
    let sh_next4 = emit_branch(code, [15, 133]);
    emit_bytes(code, [72, 131, 193, 4]);              // add rcx, 4
    let body_at = emit_branch(code, [233]);
    let sh_next_at = len(code);
    patch_branch(code, sh_next, sh_next_at);
    patch_branch(code, sh_next2, sh_next_at);
    patch_branch(code, sh_next3, sh_next_at);
    patch_branch(code, sh_next4, sh_next_at);
    emit_bytes(code, [72, 255, 193]);                 // inc rcx
    let sh_back = emit_branch(code, [233]);
    patch_branch(code, sh_back, sh);
    patch_branch(code, no_hdr, len(code));
    emit_bytes(code, [49, 201]);                      // xor ecx, ecx
    patch_branch(code, body_at, len(code));
    emit_bytes(code, [76, 137, 226]);                 // mov rdx, r12
    emit_bytes(code, [72, 41, 202]);                  // sub rdx, rcx
    emit_bytes(code, [72, 1, 206]);                   // add rsi, rcx
    emit_bytes(code, [72, 137, 209]);                 // mov rcx, rdx
    emit_str_slice_new(code, relocations);            // rax = body
    emit_bytes(code, [72, 131, 196, 32]);             // add rsp, 32
    emit_bytes(code, [65, 95, 65, 92, 91, 195]);      // pop r15; pop r12; pop rbx; ret
}
fn emit_net_connect(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [83, 65, 84, 65, 87]);           // push rbx; push r12; push r15
    emit_bytes(code, [72, 131, 236, 64]);             // sub rsp, 64
    emit_bytes(code, [72, 137, 76, 36, 16]);          // mov [rsp+16], rcx (port)
    emit_bytes(code, [72, 137, 84, 36, 24]);          // mov [rsp+24], rdx (payload)
    emit_bytes(code, [72, 139, 8]);                   // mov rcx, [rax] (host len)
    emit_bytes(code, [72, 141, 112, 8]);              // lea rsi, [rax+8]
    emit_bytes(code, [69, 49, 192]);                  // xor r8d, r8d
    emit_bytes(code, [69, 49, 210]);                  // xor r10d, r10d
    let p_loop = len(code);
    emit_bytes(code, [72, 133, 201]);                 // test rcx, rcx
    let p_done = emit_branch(code, [15, 132]);
    emit_bytes(code, [15, 182, 6]);                   // movzx eax, byte [rsi]
    emit_bytes(code, [72, 255, 198]);
    emit_bytes(code, [72, 255, 201]);
    emit_bytes(code, [131, 248, 46]);                 // cmp eax, '.'
    let p_dot = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 232, 48]);                 // sub eax, 48
    emit_bytes(code, [69, 107, 210, 10]);             // imul r10d, r10d, 10
    emit_bytes(code, [65, 1, 194]);                   // add r10d, eax
    let p_back = emit_branch(code, [233]);
    patch_branch(code, p_back, p_loop);
    patch_branch(code, p_dot, len(code));
    emit_bytes(code, [65, 193, 224, 8]);              // shl r8d, 8
    emit_bytes(code, [69, 9, 208]);                   // or r8d, r10d
    emit_bytes(code, [69, 49, 210]);                  // xor r10d, r10d
    let p_back2 = emit_branch(code, [233]);
    patch_branch(code, p_back2, p_loop);
    patch_branch(code, p_done, len(code));
    emit_bytes(code, [65, 193, 224, 8]);              // shl r8d, 8
    emit_bytes(code, [69, 9, 208]);
    emit_bytes(code, [65, 15, 200]);                  // bswap r8d
    emit_bytes(code, [102, 199, 4, 36, 2, 0]);        // mov word [rsp], 2 (AF_INET)
    emit_bytes(code, [139, 68, 36, 16]);              // mov eax, [rsp+16] (port)
    emit_bytes(code, [134, 196]);                     // xchg al, ah (htons)
    emit_bytes(code, [102, 137, 68, 36, 2]);          // mov [rsp+2], ax
    emit_bytes(code, [68, 137, 68, 36, 4]);           // mov [rsp+4], r8d
    emit_bytes(code, [49, 192]);                      // xor eax, eax
    emit_bytes(code, [137, 68, 36, 8]);               // mov [rsp+8], eax
    emit_bytes(code, [137, 68, 36, 12]);              // mov [rsp+12], eax
    emit_bytes(code, [184, 41, 0, 0, 0]);            // mov eax, 41 (socket)
    emit_bytes(code, [191, 2, 0, 0, 0]);             // mov edi, 2
    emit_bytes(code, [190, 1, 0, 0, 0]);             // mov esi, 1
    emit_bytes(code, [49, 210]);                     // xor edx, edx
    emit_bytes(code, [15, 5]);                        // syscall
    emit_bytes(code, [72, 133, 192]);                 // test rax, rax
    add_relocation(relocations, emit_branch(code, [15, 136]), -2);
    emit_bytes(code, [72, 137, 68, 36, 16]);          // mov [rsp+16], rax (fd)
    emit_bytes(code, [184, 42, 0, 0, 0]);            // mov eax, 42 (connect)
    emit_bytes(code, [72, 139, 124, 36, 16]);        // mov rdi, [rsp+16]
    emit_bytes(code, [72, 137, 230]);                 // mov rsi, rsp
    emit_bytes(code, [186, 16, 0, 0, 0]);            // mov edx, 16
    emit_bytes(code, [15, 5]);
    emit_bytes(code, [72, 133, 192]);                 // test rax, rax
    add_relocation(relocations, emit_branch(code, [15, 133]), -2);  // jnz fail
    emit_bytes(code, [72, 139, 116, 36, 24]);        // mov rsi, [rsp+24] (payload)
    emit_bytes(code, [76, 139, 38]);                  // mov r12, [rsi]
    emit_bytes(code, [72, 131, 198, 8]);              // add rsi, 8
    let w_loop = len(code);
    emit_bytes(code, [77, 133, 228]);                 // test r12, r12
    let read_phase = emit_branch(code, [15, 132]);
    emit_bytes(code, [184, 1, 0, 0, 0]);             // mov eax, 1 (write)
    emit_bytes(code, [72, 139, 124, 36, 16]);        // mov rdi, [rsp+16]
    emit_bytes(code, [76, 137, 226]);                 // mov rdx, r12
    emit_bytes(code, [15, 5]);
    emit_bytes(code, [72, 133, 192]);
    add_relocation(relocations, emit_branch(code, [15, 142]), -2);  // jle fail
    emit_bytes(code, [72, 1, 198]);                   // add rsi, rax
    emit_bytes(code, [73, 41, 196]);                  // sub r12, rax
    let w_back = emit_branch(code, [233]);
    patch_branch(code, w_back, w_loop);
    patch_branch(code, read_phase, len(code));
    emit_bytes(code, [77, 137, 239]);                 // mov r15, r13
    emit_bytes(code, [73, 131, 197, 8]);              // add r13, 8
    let r_loop = len(code);
    emit_bytes(code, [49, 192]);                      // xor eax, eax (read)
    emit_bytes(code, [72, 139, 124, 36, 16]);        // mov rdi, [rsp+16]
    emit_bytes(code, [76, 137, 238]);                 // mov rsi, r13
    emit_bytes(code, [76, 137, 242]);                 // mov rdx, r14
    emit_bytes(code, [76, 41, 234]);                  // sub rdx, r13
    emit_bytes(code, [72, 129, 250, 0, 0, 1, 0]);    // cmp rdx, 65536
    let no_cap = emit_branch(code, [15, 134]);        // jbe
    emit_bytes(code, [186, 0, 0, 1, 0]);             // mov edx, 65536
    patch_branch(code, no_cap, len(code));
    emit_bytes(code, [72, 133, 210]);                 // test rdx, rdx
    add_relocation(relocations, emit_branch(code, [15, 142]), -2);
    emit_bytes(code, [15, 5]);
    emit_bytes(code, [72, 133, 192]);                 // test rax, rax
    let r_done = emit_branch(code, [15, 142]);        // jle done
    emit_bytes(code, [73, 1, 197]);                   // add r13, rax
    let r_back = emit_branch(code, [233]);
    patch_branch(code, r_back, r_loop);
    patch_branch(code, r_done, len(code));
    emit_bytes(code, [184, 3, 0, 0, 0]);             // mov eax, 3 (close)
    emit_bytes(code, [72, 139, 124, 36, 16]);        // mov rdi, [rsp+16]
    emit_bytes(code, [15, 5]);
    emit_bytes(code, [76, 137, 232]);                 // mov rax, r13
    emit_bytes(code, [76, 41, 248]);                  // sub rax, r15
    emit_bytes(code, [72, 131, 232, 8]);              // sub rax, 8
    emit_bytes(code, [73, 137, 7]);                   // mov [r15], rax
    emit_bytes(code, [76, 137, 248]);                 // mov rax, r15
    emit_bytes(code, [72, 131, 196, 64]);             // add rsp, 64
    emit_bytes(code, [65, 95, 65, 92, 91, 195]);      // pop r15; pop r12; pop rbx; ret
}

// std::net::tcp_serve(port, handler, max_requests)：监听 127.0.0.1:port，按行调用 handler 并写回响应。
fn emit_net_serve(code: bytes, relocations: list, program: map) -> unit {
    let funcs = get(program, "funcs");
    let entry = get(program, "entry");
    let dones = [];
    emit_bytes(code, [83, 65, 84, 65, 87]);
    emit_bytes(code, [72, 129, 236, 128, 0, 0, 0]);
    emit_bytes(code, [72, 137, 76, 36, 24]);
    emit_bytes(code, [72, 137, 84, 36, 32]);
    emit_bytes(code, [72, 199, 68, 36, 40, 0, 0, 0, 0]);
    emit_bytes(code, [102, 199, 4, 36, 2, 0]);
    emit_bytes(code, [134, 196]);
    emit_bytes(code, [102, 137, 68, 36, 2]);
    emit_bytes(code, [199, 68, 36, 4]);
    write_integer(code, 0x0100007F, 4);
    emit_bytes(code, [72, 199, 68, 36, 8, 0, 0, 0, 0]);
    emit_bytes(code, [184, 41, 0, 0, 0, 191, 2, 0, 0, 0, 190, 1, 0, 0, 0, 49, 210, 15, 5]);
    emit_bytes(code, [72, 133, 192]);
    add_relocation(relocations, emit_branch(code, [15, 136]), -2);
    emit_bytes(code, [72, 137, 68, 36, 16]);
    emit_bytes(code, [199, 68, 36, 56, 1, 0, 0, 0, 184, 54, 0, 0, 0, 72, 139, 124, 36, 16, 190, 1, 0, 0, 0, 186, 2, 0, 0, 0, 76, 141, 84, 36, 56, 65, 184, 4, 0, 0, 0, 15, 5]);
    emit_bytes(code, [184, 49, 0, 0, 0, 72, 139, 124, 36, 16, 72, 137, 230, 186, 16, 0, 0, 0, 15, 5]);
    emit_bytes(code, [72, 133, 192]);
    add_relocation(relocations, emit_branch(code, [15, 133]), -2);
    emit_bytes(code, [184, 50, 0, 0, 0, 72, 139, 124, 36, 16, 190, 8, 0, 0, 0, 15, 5]);
    emit_bytes(code, [72, 133, 192]);
    add_relocation(relocations, emit_branch(code, [15, 133]), -2);
    let accept_loop = len(code);
    emit_bytes(code, [72, 139, 68, 36, 32]);
    emit_bytes(code, [72, 133, 192]);
    let do_accept = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 59, 68, 36, 40]);
    let done = emit_branch(code, [15, 142]);
    patch_branch(code, do_accept, len(code));
    emit_bytes(code, [184, 43, 0, 0, 0, 72, 139, 124, 36, 16, 49, 246, 49, 210, 15, 5]);
    emit_bytes(code, [72, 133, 192]);
    let done2 = emit_branch(code, [15, 136]);
    emit_bytes(code, [72, 137, 68, 36, 48]);
    emit_bytes(code, [76, 137, 235]);
    emit_bytes(code, [73, 131, 197, 8]);
    let read_loop = len(code);
    emit_bytes(code, [76, 137, 242]);
    emit_bytes(code, [76, 41, 234]);
    emit_bytes(code, [72, 133, 210]);
    add_relocation(relocations, emit_branch(code, [15, 142]), -2);
    emit_bytes(code, [72, 129, 250, 0, 16, 0, 0]);
    let no_cap = emit_branch(code, [15, 134]);
    emit_bytes(code, [186, 0, 16, 0, 0]);
    patch_branch(code, no_cap, len(code));
    emit_bytes(code, [49, 192, 72, 139, 124, 36, 48, 76, 137, 238, 15, 5]);
    emit_bytes(code, [72, 133, 192]);
    let read_done = emit_branch(code, [15, 142]);
    emit_bytes(code, [72, 137, 193]);                                // mov rcx, rax（本次 recv 字节数）
    emit_bytes(code, [76, 137, 232]);
    let scan_nl = len(code);
    emit_bytes(code, [72, 133, 201]);
    let nl_more = emit_branch(code, [15, 132]);
    emit_bytes(code, [128, 56, 10]);
    let nl_found = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 255, 192]);
    emit_bytes(code, [72, 255, 201]);
    let scan_back = emit_branch(code, [233]);
    patch_branch(code, scan_back, scan_nl);
    patch_branch(code, nl_found, len(code));
    emit_bytes(code, [73, 137, 197]);
    let rd_finish = emit_branch(code, [233]);
    patch_branch(code, nl_more, len(code));
    emit_bytes(code, [73, 137, 197]);
    let rd_again = emit_branch(code, [233]);
    patch_branch(code, rd_again, read_loop);
    patch_branch(code, read_done, len(code));
    let finish_line = len(code);
    patch_branch(code, rd_finish, finish_line);
    let trim = len(code);
    emit_bytes(code, [73, 141, 69, 255]);
    emit_bytes(code, [72, 57, 216]);
    let trim_done = emit_branch(code, [15, 142]);
    emit_bytes(code, [15, 182, 0]);
    emit_bytes(code, [131, 248, 10]);
    let t1 = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 13]);
    let t2 = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 32]);
    let t3 = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 9]);
    let t4 = emit_branch(code, [15, 132]);
    let trim_end = emit_branch(code, [233]);
    let trim_again = len(code);
    patch_branch(code, t1, trim_again);
    patch_branch(code, t2, trim_again);
    patch_branch(code, t3, trim_again);
    patch_branch(code, t4, trim_again);
    emit_bytes(code, [73, 255, 205]);
    let trim_back = emit_branch(code, [233]);
    patch_branch(code, trim_back, trim);
    let trim_finish = len(code);
    patch_branch(code, trim_done, trim_finish);
    patch_branch(code, trim_end, trim_finish);
    emit_bytes(code, [76, 137, 232]);
    emit_bytes(code, [72, 41, 216]);
    emit_bytes(code, [72, 131, 232, 8]);
    emit_bytes(code, [72, 137, 3]);
    var fi = 0;
    while fi < len(funcs) {
        if fi != entry {
            let fname = get(get(funcs, fi), "name");
            let body = bytes_of(fname);
            let skips = [];
            emit_bytes(code, [72, 139, 68, 36, 24]);
            emit_bytes(code, [72, 139, 8]);
            emit_bytes(code, [72, 129, 249]);
            write_integer(code, len(body), 4);
            push(skips, emit_branch(code, [15, 133]));
            var bi = 0;
            while bi < len(body) {
                emit_bytes(code, [128, 184]);
                write_integer(code, 8 + bi, 4);
                push(code, get(body, bi));
                push(skips, emit_branch(code, [15, 133]));
                bi = bi + 1;
            }
            emit_bytes(code, [83]);
            add_relocation(relocations, emit_branch(code, [232]), fi);
            emit_bytes(code, [72, 131, 196, 8]);
            let after = emit_branch(code, [233]);
            push(dones, after);
            while len(skips) > 0 {
                patch_branch(code, pop(skips), len(code));
            }
        }
        fi = fi + 1;
    }
    add_relocation(relocations, emit_branch(code, [233]), -2);
    while len(dones) > 0 {
        patch_branch(code, pop(dones), len(code));
    }
    emit_bytes(code, [72, 139, 8]);
    emit_bytes(code, [72, 141, 112, 8]);
    emit_bytes(code, [184, 1, 0, 0, 0]);
    emit_bytes(code, [72, 139, 124, 36, 48]);
    emit_bytes(code, [72, 137, 202]);
    emit_bytes(code, [15, 5]);
    emit_bytes(code, [184, 3, 0, 0, 0]);
    emit_bytes(code, [72, 139, 124, 36, 48]);
    emit_bytes(code, [15, 5]);
    emit_bytes(code, [72, 131, 68, 36, 40, 1]);
    let loop_back = emit_branch(code, [233]);
    patch_branch(code, loop_back, accept_loop);
    let done_at = len(code);
    patch_branch(code, done, done_at);
    patch_branch(code, done2, done_at);
    emit_bytes(code, [184, 3, 0, 0, 0]);
    emit_bytes(code, [72, 139, 124, 36, 16]);
    emit_bytes(code, [15, 5]);
    emit_bytes(code, [72, 139, 68, 36, 40]);
    emit_bytes(code, [72, 129, 196, 128, 0, 0, 0]);
    emit_bytes(code, [65, 95, 65, 92, 91, 195]);
}

// 真 OS 线程任务：spawn 用 clone 起线程，join 自旋等待结果，通道用自旋锁保护列表。
// 自旋锁：入参 rbx=锁地址（4 字节），输出无破坏（r9 可被覆盖）。
fn emit_spin_lock(code: bytes, relocations: list) -> unit {
    let spin = len(code);
    emit_bytes(code, [65, 185, 1, 0, 0, 0]);          // mov r9d, 1
    emit_bytes(code, [68, 135, 11]);                  // xchg dword [rbx], r9d
    emit_bytes(code, [69, 133, 201]);                 // test r9d, r9d
    let again = emit_branch(code, [15, 133]);         // jne spin
    patch_branch(code, again, spin);
}

fn emit_spin_unlock(code: bytes) -> unit {
    emit_bytes(code, [199, 3, 0, 0, 0, 0]);           // mov dword [rbx], 0
}

// 任务运行时错误：写 stderr 后 exit_group(1)，保证其他线程一并退出。
fn emit_task_error(code: bytes, relocations: list, message: str) -> unit {
    let text = bytes_of(message);
    emit_bytes(code, [184, 1, 0, 0, 0]);                      // mov eax,1（write）
    emit_bytes(code, [191, 2, 0, 0, 0]);                      // mov edi,2（stderr）
    let lea = emit_branch(code, [72, 141, 53]);               // lea rsi,[rip+disp]
    emit_bytes(code, [186]);                                  // mov edx,长度
    write_integer(code, len(text), 4);
    emit_bytes(code, [15, 5]);                                // syscall
    emit_bytes(code, [184, 231, 0, 0, 0]);                    // mov eax,231（exit_group）
    emit_bytes(code, [191, 1, 0, 0, 0]);                      // mov edi,1
    emit_bytes(code, [15, 5]);                                // syscall
    patch_branch(code, lea, len(code));
    var i = 0;
    while i < len(text) {
        push(code, get(text, i));
        i = i + 1;
    }
}

fn emit_task_chan(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [185, 2, 0, 0, 0]);              // mov ecx, 2
    emit_bytes(code, [72, 137, 200]);                 // mov rax, rcx
    add_relocation(relocations, emit_branch(code, [232]), -11);   // new_list(2)
    emit_bytes(code, [80]);                           // push rax（通道）
    emit_bytes(code, [49, 192]);                      // xor eax, eax
    add_relocation(relocations, emit_branch(code, [232]), -11);   // new_list(0)（消息列表）
    emit_bytes(code, [89]);                           // pop rcx（通道）
    emit_bytes(code, [72, 139, 81, 16]);              // mov rdx, [rcx+16]（数据区）
    emit_bytes(code, [72, 199, 2, 0, 0, 0, 0]);       // mov qword [rdx], 0（锁）
    emit_bytes(code, [72, 137, 66, 8]);               // mov [rdx+8], rax（消息列表）
    emit_bytes(code, [72, 137, 200, 195]);            // mov rax, rcx; ret
}

fn emit_task_send(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [83]);                           // push rbx
    emit_bytes(code, [72, 139, 88, 16]);              // mov rbx, [rax+16]（通道数据区）
    emit_spin_lock(code, relocations);
    emit_bytes(code, [72, 139, 67, 8]);               // mov rax, [rbx+8]（消息列表）
    add_relocation(relocations, emit_branch(code, [232]), -12);   // list_push(rax=list, rcx=value)
    emit_spin_unlock(code);
    emit_bytes(code, [49, 192, 91, 195]);             // xor eax,eax; pop rbx; ret
}


fn emit_task_spawn(code: bytes, relocations: list, global_count: int) -> unit {
    // 入口 rax=name(str), rcx=args(list)；返回任务 id。用 clone 起真线程执行。
    emit_bytes(code, [83, 65, 84, 65, 87]);                          // push rbx; push r12; push r15
    emit_bytes(code, [72, 137, 195, 73, 137, 204]);                  // mov rbx, rax; mov r12, rcx
    emit_bytes(code, [73, 139, 135]); write_integer(code, (global_count + 2) * 8, 4);
    emit_bytes(code, [72, 133, 192]);
    let have_list = emit_branch(code, [15, 133]);
    emit_bytes(code, [49, 192]);
    add_relocation(relocations, emit_branch(code, [232]), -11);      // new_list(0)
    emit_bytes(code, [73, 137, 135]); write_integer(code, (global_count + 2) * 8, 4);
    patch_branch(code, have_list, len(code));
    emit_bytes(code, [72, 199, 192, 5, 0, 0, 0]);                    // rax=5
    add_relocation(relocations, emit_branch(code, [232]), -11);      // new_list(5)=record
    emit_bytes(code, [73, 137, 192]);                                // r8=record
    emit_bytes(code, [72, 139, 80, 16]);                             // rdx=record data
    emit_bytes(code, [72, 137, 26]);                                 // data[0]=name
    emit_bytes(code, [76, 137, 98, 8]);                              // data[1]=args
    emit_bytes(code, [72, 199, 66, 16, 0, 0, 0, 0]);                 // status=0
    emit_bytes(code, [72, 199, 66, 24, 0, 0, 0, 0]);                 // result=0
    emit_bytes(code, [72, 199, 66, 32, 0, 0, 0, 0]);                 // tid=0
    emit_bytes(code, [73, 139, 135]); write_integer(code, (global_count + 2) * 8, 4);
    emit_bytes(code, [76, 137, 193]);                                // rcx=record
    add_relocation(relocations, emit_branch(code, [232]), -12);      // list_push(tasks, record)
    emit_bytes(code, [73, 139, 135]); write_integer(code, (global_count + 2) * 8, 4);
    emit_bytes(code, [72, 139, 0, 72, 255, 200, 80]);                // rax=len-1; push id
    // 为子线程 mmap 私有区（64KB 栈 + 1MB 堆），与父线程堆隔离
    emit_bytes(code, [184, 9, 0, 0, 0]);                             // mov eax,9（mmap）
    emit_bytes(code, [49, 255]);                                     // xor edi,edi
    emit_bytes(code, [190, 0, 0, 17, 0]);                            // mov esi,0x110000
    emit_bytes(code, [186, 3, 0, 0, 0]);                             // mov edx,3（可读写）
    emit_bytes(code, [65, 186, 34, 0, 0, 0]);                        // mov r10d,0x22（私有匿名）
    emit_bytes(code, [65, 184, 255, 255, 255, 255]);                 // mov r8d,-1
    emit_bytes(code, [69, 49, 201]);                                 // xor r9d,r9d
    emit_bytes(code, [15, 5]);                                       // syscall
    emit_bytes(code, [72, 133, 192]);                                // test rax,rax
    let oom = emit_branch(code, [15, 136]);                          // js fail
    add_relocation(relocations, oom, -106);
    emit_bytes(code, [72, 141, 176, 224, 255, 0, 0]);                // lea rsi,[rax+0xFFE0]
    emit_bytes(code, [72, 131, 230, 240]);                           // and rsi,-16
    emit_bytes(code, [72, 137, 70, 24]);                             // mov [rsi+24],rax（私有区基址）
    emit_bytes(code, [72, 137, 30]);                                 // mov [rsi],rbx（name）
    emit_bytes(code, [76, 137, 102, 8]);                             // mov [rsi+8],r12（args）
    emit_bytes(code, [76, 137, 70, 16]);                             // mov [rsi+16],r8（record）
    emit_bytes(code, [72, 139, 12, 36]);                             // mov rcx,[rsp]（id）
    emit_bytes(code, [73, 139, 135]); write_integer(code, (global_count + 2) * 8, 4);
    emit_bytes(code, [72, 139, 64, 16]);                             // mov rax,[rax+16]（tasks 数据）
    emit_bytes(code, [72, 139, 20, 200]);                            // mov rdx,[rax+rcx*8]（record）
    emit_bytes(code, [72, 137, 86, 16]);                             // mov [rsi+16],rdx
    emit_bytes(code, [72, 139, 66, 16]);                             // mov rax,[rdx+16]（record 数据）
    emit_bytes(code, [72, 139, 8]);                                  // mov rcx,[rax]（name）
    emit_bytes(code, [72, 137, 14]);                                 // mov [rsi],rcx
    emit_bytes(code, [72, 139, 72, 8]);                              // mov rcx,[rax+8]（args）
    emit_bytes(code, [72, 137, 78, 8]);                              // mov [rsi+8],rcx
    emit_bytes(code, [191, 0, 15, 5, 0]);                            // mov edi,0x50F00
    emit_bytes(code, [49, 210]);                                     // xor edx,edx
    emit_bytes(code, [69, 49, 210]);                                 // xor r10d,r10d
    emit_bytes(code, [69, 49, 192]);                                 // xor r8d,r8d
    emit_bytes(code, [184, 56, 0, 0, 0, 15, 5]);                     // mov eax,56; syscall（clone）
    emit_bytes(code, [72, 133, 192]);                                // test rax,rax
    let child = emit_branch(code, [15, 132]);                        // jz child
    emit_bytes(code, [89]);                                          // pop rcx（id）
    emit_bytes(code, [73, 139, 151]); write_integer(code, (global_count + 2) * 8, 4);
    emit_bytes(code, [72, 139, 82, 16]);                             // mov rdx,[rdx+16]
    emit_bytes(code, [72, 139, 20, 202]);                            // mov rdx,[rdx+rcx*8]
    emit_bytes(code, [72, 139, 82, 16]);                             // mov rdx,[rdx+16]
    emit_bytes(code, [72, 137, 66, 32]);                             // mov [rdx+32],rax（tid）
    emit_bytes(code, [72, 137, 200]);                                // mov rax,rcx（id）
    emit_bytes(code, [65, 95, 65, 92, 91, 195]);                     // pop r15; pop r12; pop rbx; ret
    patch_branch(code, child, len(code));
    emit_bytes(code, [76, 139, 108, 36, 24]);                        // mov r13,[rsp+24]（私有区基址）
    emit_bytes(code, [77, 141, 173, 0, 0, 1, 0]);                    // lea r13,[r13+0x10000]（堆起点）
    emit_bytes(code, [77, 141, 181, 0, 0, 16, 0]);                   // lea r14,[r13+0x100000]（堆终点）
    emit_bytes(code, [72, 139, 4, 36]);                              // mov rax,[rsp]（name）
    emit_bytes(code, [72, 139, 76, 36, 8]);                          // mov rcx,[rsp+8]（args）
    add_relocation(relocations, emit_branch(code, [232]), -82);      // task_dispatch
    emit_bytes(code, [72, 139, 84, 36, 16]);                         // mov rdx,[rsp+16]（record）
    emit_bytes(code, [72, 139, 82, 16]);                             // mov rdx,[rdx+16]
    emit_bytes(code, [72, 137, 66, 24]);                             // mov [rdx+24],rax（result）
    emit_bytes(code, [72, 199, 66, 16, 1, 0, 0, 0]);                 // mov qword [rdx+16],1（status）
    emit_bytes(code, [184, 60, 0, 0, 0, 191, 0, 0, 0, 0, 15, 5]);     // mov edi,0; exit(thread)
}

fn emit_task_dispatch(code: bytes, relocations: list, program: map, signatures: map, address: list) -> unit {
    let funcs = get(program, "funcs");
    let entry = get(program, "entry");
    emit_bytes(code, [73, 137, 201]);                                // r9=args list
    var fi = 0;
    while fi < len(funcs) {
        if fi != entry && has(signatures, str(fi)) {
            let fname = get(get(funcs, fi), "name");
            let body = bytes_of(fname);
            let skips = [];
            emit_bytes(code, [72, 139, 8, 72, 131, 249, len(body)]);  // len 比较
            push(skips, emit_branch(code, [15, 133]));
            var bi = 0;
            while bi < len(body) {
                emit_bytes(code, [128, 120, 8 + bi, get(body, bi)]);
                push(skips, emit_branch(code, [15, 133]));
                bi = bi + 1;
            }
            emit_bytes(code, [77, 139, 81, 16]);                     // r10=args data
            let pcount = get(get(funcs, fi), "params");
            var pi = 0;
            while pi < pcount {
                if pi * 8 < 128 {
                    emit_bytes(code, [73, 255, 114, pi * 8]);        // push [r10+disp8]
                } else {
                    emit_bytes(code, [73, 255, 178]);
                    write_integer(code, pi * 8, 4);
                }
                pi = pi + 1;
            }
            add_relocation(relocations, emit_branch(code, [232]), fi);
            if pcount > 0 {
                emit_bytes(code, [72, 129, 196]);
                write_integer(code, pcount * 8, 4);
            }
            // 任务结果统一装箱为 any，供 join 动态分发。
            let ret_kind = get(get(signatures, str(fi)), "return");
            if ret_kind != "any" {
                emit_box_any_value(code, relocations, ret_kind, -72);
            }
            emit_bytes(code, [195]);
            while len(skips) > 0 {
                patch_branch(code, pop(skips), len(code));
            }
        }
        fi = fi + 1;
    }
    emit_task_error(code, relocations, "runtime error: task function not found\n");
}

fn emit_task_run(code: bytes, relocations: list, global_count: int) -> unit {
    emit_bytes(code, [83]);                                          // push rbx
    emit_bytes(code, [72, 137, 195]);                                // mov rbx, rax（id）
    emit_bytes(code, [73, 139, 135]); write_integer(code, (global_count + 2) * 8, 4);
    emit_bytes(code, [72, 133, 192]);                                // test rax, rax
    let none = emit_branch(code, [15, 132]);                         // jz none
    emit_bytes(code, [72, 139, 8, 72, 57, 203]);                     // mov rcx,[rax]; cmp rbx,rcx
    let out = emit_branch(code, [15, 131]);                          // jae none
    emit_bytes(code, [72, 139, 64, 16]);                             // mov rax,[rax+16]（tasks 数据）
    emit_bytes(code, [72, 139, 4, 216]);                             // mov rax,[rax+rbx*8]（record）
    emit_bytes(code, [72, 139, 88, 16]);                             // mov rbx,[rax+16]（record 数据）
    let spin = len(code);
    emit_bytes(code, [72, 139, 67, 16]);                             // mov rax,[rbx+16]（status）
    emit_bytes(code, [72, 133, 192]);                                // test rax, rax
    let wait = emit_branch(code, [15, 132]);                         // jz wait
    emit_bytes(code, [72, 131, 248, 2]);                             // cmp rax, 2
    let joined = emit_branch(code, [15, 132]);                       // je joined
    emit_bytes(code, [72, 199, 67, 16, 2, 0, 0, 0]);                 // mov qword [rbx+16], 2（已 join）
    emit_bytes(code, [72, 139, 67, 24]);                             // mov rax,[rbx+24]（result）
    emit_bytes(code, [91, 195]);                                     // pop rbx; ret
    patch_branch(code, wait, len(code));
    emit_bytes(code, [243, 144]);                                    // pause
    let back = emit_branch(code, [233]);                             // jmp spin
    patch_branch(code, back, spin);
    patch_branch(code, joined, len(code));
    emit_task_error(code, relocations, "runtime error: task already joined\n");
    patch_branch(code, none, len(code));
    patch_branch(code, out, len(code));
    emit_bytes(code, [49, 192, 91, 195]);                            // xor eax,eax; pop rbx; ret
}

fn emit_task_wait_all(code: bytes, relocations: list, global_count: int) -> unit {
    emit_bytes(code, [83, 65, 84]);                          // push rbx; push r12
    emit_bytes(code, [73, 139, 135]); write_integer(code, (global_count + 2) * 8, 4);
    emit_bytes(code, [72, 133, 192]);                        // test rax, rax
    let none = emit_branch(code, [15, 132]);                 // jz none
    emit_bytes(code, [77, 49, 228]);                         // xor r12, r12
    let loop = len(code);
    emit_bytes(code, [73, 139, 135]); write_integer(code, (global_count + 2) * 8, 4);
    emit_bytes(code, [72, 139, 0]);                          // mov rax,[rax]（len）
    emit_bytes(code, [76, 57, 224]);                         // cmp rax, r12
    let done = emit_branch(code, [15, 134]);                 // jbe done
    emit_bytes(code, [73, 139, 135]); write_integer(code, (global_count + 2) * 8, 4);
    emit_bytes(code, [72, 139, 64, 16]);                     // mov rax,[rax+16]（数据）
    emit_bytes(code, [74, 139, 4, 224]);                     // mov rax,[rax+r12*8]（record）
    emit_bytes(code, [72, 139, 64, 16]);                     // mov rax,[rax+16]（record 数据）
    let spin = len(code);
    emit_bytes(code, [72, 139, 80, 16]);                     // mov rdx,[rax+16]（status）
    emit_bytes(code, [72, 133, 210]);                        // test rdx, rdx
    let ready = emit_branch(code, [15, 133]);                // jnz ready
    emit_bytes(code, [243, 144]);                            // pause
    let back = emit_branch(code, [233]);                     // jmp spin
    patch_branch(code, back, spin);
    patch_branch(code, ready, len(code));
    emit_bytes(code, [73, 255, 196]);                        // inc r12
    let again = emit_branch(code, [233]);                    // jmp loop
    patch_branch(code, again, loop);
    patch_branch(code, done, len(code));
    patch_branch(code, none, len(code));
    emit_bytes(code, [65, 92, 91, 195]);                     // pop r12; pop rbx; ret
}

fn emit_task_recv(code: bytes, relocations: list, global_count: int) -> unit {
    emit_bytes(code, [83]);
    emit_bytes(code, [72, 139, 88, 16]);
    let loop = len(code);
    emit_spin_lock(code, relocations);
    emit_bytes(code, [72, 139, 67, 8]);
    emit_bytes(code, [72, 139, 8, 72, 133, 201]);
    let empty = emit_branch(code, [15, 132]);
    add_relocation(relocations, emit_branch(code, [232]), -13);
    emit_spin_unlock(code);
    emit_bytes(code, [91, 195]);
    patch_branch(code, empty, len(code));
    emit_spin_unlock(code);
    emit_bytes(code, [243, 144]);
    let again = emit_branch(code, [233]);
    patch_branch(code, again, loop);
}

fn emit_sleep(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 133, 192]);
    let return_immediately = emit_branch(code, [15, 142]);
    emit_bytes(code, [72, 131, 236, 32, 185, 232, 3, 0, 0, 49, 210, 72, 247, 241]);
    emit_bytes(code, [72, 137, 4, 36, 72, 105, 210, 64, 66, 15, 0, 72, 137, 84, 36, 8]);
    let resleep = len(code);
    emit_bytes(code, [184, 35, 0, 0, 0, 72, 137, 231, 72, 141, 116, 36, 16, 15, 5, 72, 133, 192]);
    let sleep_done = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 131, 248, 252]);
    add_relocation(relocations, emit_branch(code, [15, 133]), -2);
    emit_bytes(code, [72, 139, 68, 36, 16, 72, 137, 4, 36, 72, 139, 68, 36, 24, 72, 137, 68, 36, 8]);
    let continue_sleep = emit_branch(code, [233]);
    patch_branch(code, continue_sleep, resleep);
    patch_branch(code, sleep_done, len(code));
    emit_bytes(code, [72, 131, 196, 32, 195]);
    patch_branch(code, return_immediately, len(code));
    emit_bytes(code, [195]);
}

// Read one input line, trim CR/LF suffixes, and return the bytes read at EOF.
fn emit_input(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [83, 65, 84, 65, 87, 76, 137, 235, 77, 137, 239]);
    emit_bytes(code, [73, 141, 119, 8, 77, 49, 228]); // rsi=r13+8，r12=长度
    let read_loop = len(code);
    emit_bytes(code, [76, 57, 246]);
    add_relocation(relocations, emit_branch(code, [15, 131]), -2);
    emit_bytes(code, [49, 255, 184, 0, 0, 0, 0, 72, 137, 242, 186, 1, 0, 0, 0, 15, 5]);
    emit_bytes(code, [72, 131, 248, 252]);
    let read_again = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 133, 192]);
    let end_read = emit_branch(code, [15, 142]);
    emit_bytes(code, [128, 62, 10]);
    let hit_newline = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 255, 198, 73, 255, 196]);
    let continue_read = emit_branch(code, [233]);
    patch_branch(code, continue_read, read_loop);
    patch_branch(code, read_again, read_loop);
    patch_branch(code, hit_newline, len(code));
    patch_branch(code, end_read, len(code));

    let strip_eol = len(code);
    emit_bytes(code, [77, 133, 228]);
    let line_end_complete = emit_branch(code, [15, 132]);
    emit_bytes(code, [128, 126, 255, 13]);
    let non_cr = emit_branch(code, [15, 133]);
    emit_bytes(code, [73, 255, 204, 72, 255, 206]);
    let restrip_eol = emit_branch(code, [233]);
    patch_branch(code, restrip_eol, strip_eol);
    patch_branch(code, non_cr, len(code));
    patch_branch(code, line_end_complete, len(code));
    emit_bytes(code, [77, 137, 101, 0, 76, 141, 110, 7, 73, 131, 229, 248]);
    emit_bytes(code, [72, 137, 216, 65, 95, 65, 92, 91, 195]);
}

// FNV-1a 64 位哈希，输出固定 16 位小写十六进制字符串。
// 宽度转换边界检查：rax 必须在 [lo, hi] 内，否则走统一失败出口。
fn emit_int_width_check(code: bytes, relocations: list, lo: int, hi: int) -> unit {
    emit_bytes(code, [72, 185]);
    write_integer(code, lo, 8);
    emit_bytes(code, [72, 57, 200]);
    add_relocation(relocations, emit_branch(code, [15, 140]), -2);
    emit_bytes(code, [72, 185]);
    write_integer(code, hi, 8);
    emit_bytes(code, [72, 57, 200]);
    add_relocation(relocations, emit_branch(code, [15, 143]), -2);
}

fn emit_fnv1a(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [83, 65, 84, 65, 87, 72, 187]);
    write_integer(code, -3750763034362895579, 8);
    emit_bytes(code, [72, 141, 112, 8, 72, 139, 8]);
    let scan = len(code);
    emit_bytes(code, [72, 133, 201]);
    let hash_complete = emit_branch(code, [15, 132]);
    emit_bytes(code, [138, 6, 48, 195, 72, 186]);
    write_integer(code, 1099511628211, 8);
    emit_bytes(code, [72, 15, 175, 218, 72, 255, 198, 72, 255, 201]);
    let rescan = emit_branch(code, [233]);
    patch_branch(code, rescan, scan);
    patch_branch(code, hash_complete, len(code));
    emit_bytes(code, [73, 141, 69, 24, 76, 57, 240]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [77, 137, 236, 73, 199, 4, 36, 16, 0, 0, 0]);
    emit_bytes(code, [73, 141, 124, 36, 24, 185, 16, 0, 0, 0]);
    let convert = len(code);
    emit_bytes(code, [72, 137, 216, 131, 224, 15, 131, 248, 9]);
    let alphanumeric = emit_branch(code, [15, 135]);
    emit_bytes(code, [4, 48]);
    let converted = emit_branch(code, [233]);
    patch_branch(code, alphanumeric, len(code));
    emit_bytes(code, [4, 87]);
    patch_branch(code, converted, len(code));
    emit_bytes(code, [72, 255, 207, 136, 7, 72, 193, 235, 4, 255, 201]);
    let continue_convert = emit_branch(code, [15, 133]);
    patch_branch(code, continue_convert, convert);
    emit_bytes(code, [77, 141, 108, 36, 24, 76, 137, 224, 65, 95, 65, 92, 91, 195]);
}
// 32 位寄存器算术编码辅助：dst = dst OP src。
fn emit_alu_rr32(code: bytes, opcode: int, dst: int, src: int) -> unit {
    push(code, 64 + (src / 8) * 4 + dst / 8);
    push(code, opcode);
    push(code, 192 + (src % 8) * 8 + dst % 8);
}

// 32 位移位立即数：kind 1=ror 4=shl 5=shr。
fn emit_shift_imm32(code: bytes, kind: int, reg: int, amount: int) -> unit {
    if reg >= 8 { push(code, 65); }
    push(code, 193);
    push(code, 192 + kind * 8 + reg % 8);
    push(code, amount);
}

// 32 位移位用 cl 计数。
fn emit_shift_cl32(code: bytes, kind: int, reg: int) -> unit {
    if reg >= 8 { push(code, 65); }
    push(code, 211);
    push(code, 192 + kind * 8 + reg % 8);
}

fn emit_load_rsp32(code: bytes, dst: int, disp: int) -> unit {
    push(code, 64 + (dst / 8) * 4);
    push(code, 139);
    push(code, 132 + (dst % 8) * 8);
    push(code, 36);
    write_integer(code, disp, 4);
}

fn emit_store_rsp32(code: bytes, src: int, disp: int) -> unit {
    push(code, 64 + (src / 8) * 4);
    push(code, 137);
    push(code, 132 + (src % 8) * 8);
    push(code, 36);
    write_integer(code, disp, 4);
}

fn emit_store_imm_rsp32(code: bytes, disp: int, value: int) -> unit {
    push(code, 199);
    push(code, 132);
    push(code, 36);
    write_integer(code, disp, 4);
    write_integer(code, value, 4);
}

fn emit_load_rsp64(code: bytes, dst: int, disp: int) -> unit {
    push(code, 72 + (dst / 8) * 4);
    push(code, 139);
    push(code, 132 + (dst % 8) * 8);
    push(code, 36);
    write_integer(code, disp, 4);
}

fn emit_store_rsp64(code: bytes, src: int, disp: int) -> unit {
    push(code, 72 + (src / 8) * 4);
    push(code, 137);
    push(code, 132 + (src % 8) * 8);
    push(code, 36);
    write_integer(code, disp, 4);
}

fn emit_cmp_rsp64(code: bytes, reg: int, disp: int) -> unit {
    push(code, 72 + (reg / 8) * 4);
    push(code, 59);
    push(code, 132 + (reg % 8) * 8);
    push(code, 36);
    write_integer(code, disp, 4);
}

fn emit_lea_rsp64(code: bytes, dst: int, disp: int) -> unit {
    push(code, 72 + (dst / 8) * 4);
    push(code, 141);
    push(code, 132 + (dst % 8) * 8);
    push(code, 36);
    write_integer(code, disp, 4);
}

fn emit_signed_byte(value: int) -> int {
    if value < 0 { return value + 256; }
    return value;
}

fn emit_load_r15_32(code: bytes, dst: int, disp: int) -> unit {
    push(code, 65 + (dst / 8) * 4);
    push(code, 139);
    push(code, 64 + (dst % 8) * 8 + 7);
    push(code, emit_signed_byte(disp));
}

fn emit_store_r15_32(code: bytes, src: int, disp: int) -> unit {
    push(code, 65 + (src / 8) * 4);
    push(code, 137);
    push(code, 64 + (src % 8) * 8 + 7);
    push(code, emit_signed_byte(disp));
}

fn emit_add_imm64(code: bytes, reg: int, value: int) -> unit {
    push(code, 72 + reg / 8);
    push(code, 131);
    push(code, 192 + reg % 8);
    push(code, emit_signed_byte(value));
}

// SHA-256：入参 rax 指向 [len][data] 字符串，返回 rax 指向 64 位小写十六进制字符串。
// 使用栈上的工作变量与 64 个常量，逐块处理 512 位分组。
fn emit_sha256(code: bytes, relocations: list) -> unit {
    let state = 256;
    let iv = 288;
    let len_off = 320;
    let data_off = 328;
    let nblocks_off = 336;
    let last8_off = 352;
    let bitlen_off = 360;
    let t1_off = 368;

    emit_bytes(code, [83, 85, 65, 84, 65, 87]);
    emit_bytes(code, [72, 129, 236, 32, 2, 0, 0]);

    emit_store_rsp64(code, 0, data_off);
    emit_bytes(code, [72, 139, 8]);
    emit_store_rsp64(code, 1, len_off);
    emit_bytes(code, [72, 141, 81, 72]);
    emit_bytes(code, [72, 193, 234, 6]);
    emit_store_rsp64(code, 2, nblocks_off);
    emit_bytes(code, [72, 137, 208]);
    emit_bytes(code, [72, 193, 224, 6]);
    emit_bytes(code, [72, 131, 232, 8]);
    emit_store_rsp64(code, 0, last8_off);
    emit_load_rsp64(code, 0, len_off);
    emit_bytes(code, [72, 193, 224, 3]);
    emit_store_rsp64(code, 0, bitlen_off);

    let ivs = [1779033703, 3144134277, 1013904242, 2773480762,
               1359893119, 2600822924, 528734635, 1541459225];
    var i = 0;
    while i < 8 {
        emit_store_imm_rsp32(code, iv + i * 4, get(ivs, i));
        i = i + 1;
    }

    emit_bytes(code, [49, 219]);
    let block_loop = len(code);
    emit_cmp_rsp64(code, 3, nblocks_off);
    let block_done = emit_branch(code, [15, 131]);

    emit_lea_rsp64(code, 15, 0);
    emit_lea_rsp64(code, 12, 64);
    let load_loop = len(code);
    emit_bytes(code, [77, 57, 231]);
    let load_done = emit_branch(code, [15, 131]);
    emit_bytes(code, [69, 49, 201]);
    emit_bytes(code, [69, 49, 210]);
    let load_inner = len(code);
    emit_bytes(code, [73, 131, 250, 4]);
    let load_inner_done = emit_branch(code, [15, 131]);

    emit_bytes(code, [77, 137, 251]);
    emit_bytes(code, [73, 41, 227]);
    emit_bytes(code, [72, 137, 216]);
    emit_bytes(code, [72, 193, 224, 6]);
    emit_bytes(code, [73, 1, 195]);
    emit_bytes(code, [77, 1, 211]);

    emit_cmp_rsp64(code, 11, len_off);
    let have_byte = emit_branch(code, [15, 130]);
    let pad_byte = emit_branch(code, [15, 132]);
    emit_cmp_rsp64(code, 11, last8_off);
    let zero_byte = emit_branch(code, [15, 130]);
    emit_bytes(code, [76, 137, 217]);
    emit_load_rsp64(code, 0, last8_off);
    emit_bytes(code, [72, 41, 193]);
    emit_bytes(code, [184, 7, 0, 0, 0]);
    emit_bytes(code, [72, 41, 200]);
    emit_bytes(code, [72, 193, 224, 3]);
    emit_bytes(code, [72, 137, 193]);
    emit_load_rsp64(code, 2, bitlen_off);
    emit_bytes(code, [72, 211, 234]);
    emit_bytes(code, [137, 208]);
    emit_bytes(code, [37, 255, 0, 0, 0]);
    let byte_join = emit_branch(code, [233]);
    patch_branch(code, have_byte, len(code));
    emit_load_rsp64(code, 2, data_off);
    emit_bytes(code, [72, 131, 194, 8]);
    emit_bytes(code, [66, 15, 182, 4, 26]);
    let byte_store = emit_branch(code, [233]);
    patch_branch(code, pad_byte, len(code));
    emit_bytes(code, [184, 128, 0, 0, 0]);
    let pad_join = emit_branch(code, [233]);
    patch_branch(code, zero_byte, len(code));
    emit_bytes(code, [49, 192]);
    patch_branch(code, byte_join, len(code));
    patch_branch(code, byte_store, len(code));
    patch_branch(code, pad_join, len(code));

    emit_shift_imm32(code, 4, 9, 8);
    emit_alu_rr32(code, 9, 9, 0);
    emit_add_imm64(code, 10, 1);
    let inner_again = emit_branch(code, [233]);
    patch_branch(code, inner_again, load_inner);
    patch_branch(code, load_inner_done, len(code));
    emit_store_r15_32(code, 9, 0);
    emit_add_imm64(code, 15, 4);
    let load_again = emit_branch(code, [233]);
    patch_branch(code, load_again, load_loop);
    patch_branch(code, load_done, len(code));

    emit_lea_rsp64(code, 15, 64);
    emit_lea_rsp64(code, 12, 256);
    let sched_loop = len(code);
    emit_bytes(code, [77, 57, 231]);
    let sched_done = emit_branch(code, [15, 131]);

    emit_load_r15_32(code, 0, -60);
    emit_bytes(code, [137, 193]);
    emit_shift_imm32(code, 1, 1, 7);
    emit_bytes(code, [137, 194]);
    emit_shift_imm32(code, 1, 2, 18);
    emit_bytes(code, [49, 209]);
    emit_bytes(code, [137, 194]);
    emit_shift_imm32(code, 5, 2, 3);
    emit_bytes(code, [49, 209]);
    emit_bytes(code, [65, 137, 201]);
    emit_load_r15_32(code, 0, -8);
    emit_bytes(code, [137, 193]);
    emit_shift_imm32(code, 1, 1, 17);
    emit_bytes(code, [137, 194]);
    emit_shift_imm32(code, 1, 2, 19);
    emit_bytes(code, [49, 209]);
    emit_bytes(code, [137, 194]);
    emit_shift_imm32(code, 5, 2, 10);
    emit_bytes(code, [49, 209]);
    emit_bytes(code, [69, 3, 79, 192]);
    emit_bytes(code, [69, 3, 79, 228]);
    emit_bytes(code, [65, 1, 201]);
    emit_store_r15_32(code, 9, 0);
    emit_add_imm64(code, 15, 4);
    let sched_again = emit_branch(code, [233]);
    patch_branch(code, sched_again, sched_loop);
    patch_branch(code, sched_done, len(code));

    i = 0;
    while i < 8 {
        emit_load_rsp32(code, 0, iv + i * 4);
        emit_store_rsp32(code, 0, state + i * 4);
        i = i + 1;
    }
    emit_lea_rsp64(code, 15, 0);
    emit_lea_rsp64(code, 5, 256);
    emit_bytes(code, [76, 141, 37]);
    let k_disp = len(code);
    write_integer(code, 0, 4);

    let comp_loop = len(code);
    emit_bytes(code, [73, 57, 239]);
    let comp_done = emit_branch(code, [15, 131]);
    emit_load_rsp32(code, 0, state + 16);
    emit_bytes(code, [137, 193]);
    emit_shift_imm32(code, 1, 1, 6);
    emit_bytes(code, [137, 194]);
    emit_shift_imm32(code, 1, 2, 11);
    emit_bytes(code, [49, 209]);
    emit_bytes(code, [137, 194]);
    emit_shift_imm32(code, 1, 2, 25);
    emit_bytes(code, [49, 209]);
    emit_bytes(code, [65, 137, 201]);
    emit_load_rsp32(code, 0, state + 16);
    emit_load_rsp32(code, 2, state + 20);
    emit_bytes(code, [33, 208]);
    emit_load_rsp32(code, 2, state + 16);
    emit_bytes(code, [247, 210]);
    emit_load_rsp32(code, 1, state + 24);
    emit_bytes(code, [33, 209]);
    emit_bytes(code, [49, 200]);
    emit_bytes(code, [68, 1, 200]);
    emit_load_rsp32(code, 1, state + 28);
    emit_bytes(code, [1, 200]);
    emit_bytes(code, [65, 3, 4, 36]);
    emit_bytes(code, [65, 3, 7]);
    emit_store_rsp32(code, 0, t1_off);
    emit_load_rsp32(code, 0, state);
    emit_bytes(code, [137, 193]);
    emit_shift_imm32(code, 1, 1, 2);
    emit_bytes(code, [137, 194]);
    emit_shift_imm32(code, 1, 2, 13);
    emit_bytes(code, [49, 209]);
    emit_bytes(code, [137, 194]);
    emit_shift_imm32(code, 1, 2, 22);
    emit_bytes(code, [49, 209]);
    emit_load_rsp32(code, 0, state);
    emit_load_rsp32(code, 2, state + 4);
    emit_bytes(code, [33, 208]);
    emit_load_rsp32(code, 2, state);
    emit_load_rsp32(code, 11, state + 8);
    emit_bytes(code, [68, 33, 218]);
    emit_bytes(code, [49, 208]);
    emit_load_rsp32(code, 2, state + 4);
    emit_bytes(code, [68, 33, 218]);
    emit_bytes(code, [49, 208]);
    emit_bytes(code, [1, 200]);
    emit_bytes(code, [65, 137, 194]);
    emit_load_rsp32(code, 0, state + 24);
    emit_store_rsp32(code, 0, state + 28);
    emit_load_rsp32(code, 0, state + 20);
    emit_store_rsp32(code, 0, state + 24);
    emit_load_rsp32(code, 0, state + 16);
    emit_store_rsp32(code, 0, state + 20);
    emit_load_rsp32(code, 0, state + 12);
    emit_load_rsp32(code, 1, t1_off);
    emit_bytes(code, [1, 200]);
    emit_store_rsp32(code, 0, state + 16);
    emit_load_rsp32(code, 0, state + 8);
    emit_store_rsp32(code, 0, state + 12);
    emit_load_rsp32(code, 0, state + 4);
    emit_store_rsp32(code, 0, state + 8);
    emit_load_rsp32(code, 0, state);
    emit_store_rsp32(code, 0, state + 4);
    emit_load_rsp32(code, 0, t1_off);
    emit_bytes(code, [68, 1, 208]);
    emit_store_rsp32(code, 0, state);
    emit_add_imm64(code, 15, 4);
    emit_add_imm64(code, 12, 4);
    let comp_again = emit_branch(code, [233]);
    patch_branch(code, comp_again, comp_loop);
    patch_branch(code, comp_done, len(code));

    i = 0;
    while i < 8 {
        emit_load_rsp32(code, 0, state + i * 4);
        emit_load_rsp32(code, 1, iv + i * 4);
        emit_bytes(code, [1, 200]);
        emit_store_rsp32(code, 0, iv + i * 4);
        i = i + 1;
    }
    emit_add_imm64(code, 3, 1);
    let block_again = emit_branch(code, [233]);
    patch_branch(code, block_again, block_loop);
    patch_branch(code, block_done, len(code));

    emit_bytes(code, [77, 141, 93, 72]);
    emit_bytes(code, [77, 57, 243]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [73, 199, 69, 0, 64, 0, 0, 0]);
    emit_lea_rsp64(code, 15, iv);
    emit_lea_rsp64(code, 12, iv + 32);
    emit_bytes(code, [73, 141, 125, 8]);
    let hex_loop = len(code);
    emit_bytes(code, [77, 57, 231]);
    let hex_done = emit_branch(code, [15, 131]);
    emit_bytes(code, [65, 139, 7]);
    emit_bytes(code, [65, 186, 28, 0, 0, 0]);
    let digit_loop = len(code);
    emit_bytes(code, [68, 137, 209]);
    emit_bytes(code, [137, 194]);
    emit_shift_cl32(code, 5, 2);
    emit_bytes(code, [131, 226, 15]);
    emit_bytes(code, [131, 250, 10]);
    let digit_small = emit_branch(code, [15, 130]);
    emit_bytes(code, [131, 194, 87]);
    let digit_store = emit_branch(code, [233]);
    patch_branch(code, digit_small, len(code));
    emit_bytes(code, [131, 194, 48]);
    patch_branch(code, digit_store, len(code));
    emit_bytes(code, [136, 23]);
    emit_bytes(code, [72, 255, 199]);
    emit_bytes(code, [65, 131, 234, 4]);
    let digit_again = emit_branch(code, [15, 137]);
    patch_branch(code, digit_again, digit_loop);
    emit_add_imm64(code, 15, 4);
    let hex_again = emit_branch(code, [233]);
    patch_branch(code, hex_again, hex_loop);
    patch_branch(code, hex_done, len(code));
    emit_bytes(code, [76, 137, 232]);
    emit_bytes(code, [77, 137, 221]);
    emit_bytes(code, [72, 129, 196, 32, 2, 0, 0]);
    emit_bytes(code, [65, 95, 65, 92, 93, 91]);
    emit_bytes(code, [195]);

    patch_branch(code, k_disp, len(code));
    let ks = [1116352408, 1899447441, 3049323471, 3921009573,
              961987163, 1508970993, 2453635748, 2870763221,
              3624381080, 310598401, 607225278, 1426881987,
              1925078388, 2162078206, 2614888103, 3248222580,
              3835390401, 4022224774, 264347078, 604807628,
              770255983, 1249150122, 1555081692, 1996064986,
              2554220882, 2821834349, 2952996808, 3210313671,
              3336571891, 3584528711, 113926993, 338241895,
              666307205, 773529912, 1294757372, 1396182291,
              1695183700, 1986661051, 2177026350, 2456956037,
              2730485921, 2820302411, 3259730800, 3345764771,
              3516065817, 3600352804, 4094571909, 275423344,
              430227734, 506948616, 659060556, 883997877,
              958139571, 1322822218, 1537002063, 1747873779,
              1955562222, 2024104815, 2227730452, 2361852424,
              2428436474, 2756734187, 3204031479, 3329325298];
    i = 0;
    while i < 64 {
        write_integer(code, get(ks, i), 4);
        i = i + 1;
    }
}



// std::rand::int(lo, hi)：使用 Linux getrandom 系统调用生成 [lo, hi) 内的均匀随机整数。
fn emit_rand_int(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 57, 193]);                 // cmp rcx, rax (hi vs lo)
    add_relocation(relocations, emit_branch(code, [15, 142]), -2); // jle fail
    emit_bytes(code, [73, 137, 192]);                // mov r8, rax (lo)
    emit_bytes(code, [73, 137, 201]);                // mov r9, rcx (hi)
    emit_bytes(code, [73, 41, 193]);                 // sub r9, rax (span)
    emit_bytes(code, [49, 192]);                     // xor eax, eax
    emit_bytes(code, [76, 41, 200]);                 // sub rax, r9
    emit_bytes(code, [49, 210]);                     // xor edx, edx
    emit_bytes(code, [73, 247, 241]);                // div r9
    emit_bytes(code, [73, 137, 210]);                // mov r10, rdx (threshold)
    emit_bytes(code, [72, 131, 236, 16]);            // sub rsp, 16
    let loop = len(code);
    emit_bytes(code, [184, 62, 1, 0, 0]);            // mov eax, 318 (getrandom)
    emit_bytes(code, [72, 137, 231]);                // mov rdi, rsp
    emit_bytes(code, [190, 8, 0, 0, 0]);             // mov esi, 8
    emit_bytes(code, [49, 210]);                     // xor edx, edx
    emit_bytes(code, [15, 5]);                       // syscall
    emit_bytes(code, [72, 131, 248, 8]);             // cmp rax, 8
    add_relocation(relocations, emit_branch(code, [15, 133]), -2); // jne fail
    emit_bytes(code, [76, 139, 28, 36]);             // mov r11, [rsp]
    emit_bytes(code, [77, 57, 211]);                 // cmp r11, r10
    let below = emit_branch(code, [15, 130]);        // jb loop
    patch_branch(code, below, loop);
    emit_bytes(code, [76, 137, 216]);                // mov rax, r11
    emit_bytes(code, [49, 210]);                     // xor edx, edx
    emit_bytes(code, [73, 247, 241]);                // div r9
    emit_bytes(code, [72, 137, 208]);                // mov rax, rdx
    emit_bytes(code, [76, 1, 192]);                  // add rax, r8
    emit_bytes(code, [72, 131, 196, 16]);            // add rsp, 16
    emit_bytes(code, [195]);                         // ret
}

// std::rand::bytes(n)：返回 n 个由 getrandom 填充的随机字节列表。
fn emit_rand_bytes(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 133, 192]);                // test rax, rax
    add_relocation(relocations, emit_branch(code, [15, 136]), -2); // js fail
    emit_bytes(code, [72, 61, 64, 66, 15, 0]);       // cmp rax, 1000000
    add_relocation(relocations, emit_branch(code, [15, 143]), -2); // jg fail
    emit_bytes(code, [72, 131, 236, 32]);            // sub rsp, 32
    emit_bytes(code, [72, 137, 4, 36]);              // mov [rsp], rax (counter)
    emit_bytes(code, [49, 192]);                     // xor eax, eax
    add_relocation(relocations, emit_branch(code, [232]), -11);    // call new_list
    emit_bytes(code, [72, 137, 68, 36, 8]);          // mov [rsp+8], rax (list)
    let loop = len(code);
    emit_bytes(code, [72, 139, 4, 36]);              // mov rax, [rsp]
    emit_bytes(code, [72, 133, 192]);                // test rax, rax
    let done = emit_branch(code, [15, 132]);         // jz done
    emit_bytes(code, [184, 62, 1, 0, 0]);            // mov eax, 318
    emit_bytes(code, [72, 141, 124, 36, 16]);        // lea rdi, [rsp+16]
    emit_bytes(code, [190, 1, 0, 0, 0]);             // mov esi, 1
    emit_bytes(code, [49, 210]);                     // xor edx, edx
    emit_bytes(code, [15, 5]);                       // syscall
    emit_bytes(code, [72, 131, 248, 1]);             // cmp rax, 1
    add_relocation(relocations, emit_branch(code, [15, 133]), -2); // jne fail
    emit_bytes(code, [15, 182, 76, 36, 16]);         // movzx ecx, byte [rsp+16]
    emit_bytes(code, [72, 139, 68, 36, 8]);          // mov rax, [rsp+8]
    add_relocation(relocations, emit_branch(code, [232]), -12);    // call list_push
    emit_bytes(code, [72, 131, 44, 36, 1]);          // sub qword [rsp], 1
    let back = emit_branch(code, [233]);
    patch_branch(code, back, loop);
    patch_branch(code, done, len(code));
    emit_bytes(code, [72, 139, 68, 36, 8]);          // mov rax, [rsp+8]
    emit_bytes(code, [72, 131, 196, 32]);            // add rsp, 32
    emit_bytes(code, [195]);                         // ret
}

// std::fs::list_dir(path)：使用 getdents64 列举目录名，过滤 . 与 ..，并按字节序排序。

fn emit_list_dir(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [83, 65, 84, 65, 87]);                  // push rbx; push r12; push r15
    emit_bytes(code, [72, 129, 236, 64, 32, 0, 0]);          // sub rsp, 0x2040
    emit_bytes(code, [72, 139, 8]);                          // mov rcx, [rax] (len)
    emit_bytes(code, [72, 129, 249, 0, 16, 0, 0]);           // cmp rcx, 4096
    add_relocation(relocations, emit_branch(code, [15, 141]), -2); // jge fail
    emit_bytes(code, [72, 141, 176, 8, 0, 0, 0]);            // lea rsi, [rax+8]
    emit_bytes(code, [72, 141, 188, 36, 0, 16, 0, 0]);       // lea rdi, [rsp+4096]
    emit_bytes(code, [72, 137, 200]);                        // mov rax, rcx
    emit_bytes(code, [243, 164]);                            // rep movsb
    emit_bytes(code, [198, 7, 0]);                           // mov byte [rdi], 0
    emit_bytes(code, [184, 1, 1, 0, 0]);                     // mov eax, 257 (openat)
    emit_bytes(code, [191, 156, 255, 255, 255]);             // mov edi, -100 (AT_FDCWD)
    emit_bytes(code, [72, 141, 180, 36, 0, 16, 0, 0]);       // lea rsi, [rsp+4096]
    emit_bytes(code, [186, 0, 0, 9, 0]);                     // mov edx, 0x90000 (O_RDONLY|O_DIRECTORY|O_CLOEXEC)
    emit_bytes(code, [69, 49, 210]);                         // xor r10d, r10d
    emit_bytes(code, [15, 5]);                               // syscall
    emit_bytes(code, [133, 192]);                            // test eax, eax
    add_relocation(relocations, emit_branch(code, [15, 136]), -2); // js fail
    emit_bytes(code, [72, 137, 132, 36, 0, 32, 0, 0]);       // mov [rsp+8192], rax (fd)
    emit_bytes(code, [49, 192]);                             // xor eax, eax
    add_relocation(relocations, emit_branch(code, [232]), -11);    // call new_list
    emit_bytes(code, [72, 137, 132, 36, 8, 32, 0, 0]);       // mov [rsp+8200], rax (list)
    let getdents = len(code);
    emit_bytes(code, [184, 217, 0, 0, 0]);                   // mov eax, 217 (getdents64)
    emit_bytes(code, [72, 139, 188, 36, 0, 32, 0, 0]);       // mov rdi, [rsp+8192]
    emit_bytes(code, [72, 137, 230]);                        // mov rsi, rsp
    emit_bytes(code, [186, 0, 16, 0, 0]);                    // mov edx, 4096
    emit_bytes(code, [15, 5]);                               // syscall
    emit_bytes(code, [72, 133, 192]);                        // test rax, rax
    let finished = emit_branch(code, [15, 142]);             // jle done
    emit_bytes(code, [72, 141, 28, 4]);                      // lea rbx, [rsp+rax]
    emit_bytes(code, [72, 137, 156, 36, 32, 32, 0, 0]);      // mov [rsp+8224], rbx (end)
    emit_bytes(code, [72, 137, 164, 36, 24, 32, 0, 0]);      // mov [rsp+8216], rsp (cursor)
    let entry = len(code);
    emit_bytes(code, [72, 139, 156, 36, 24, 32, 0, 0]);      // mov rbx, [rsp+8216]
    emit_bytes(code, [72, 59, 156, 36, 32, 32, 0, 0]);       // cmp rbx, [rsp+8224]
    let back_getdents = emit_branch(code, [15, 131]);        // jae getdents
    patch_branch(code, back_getdents, getdents);
    emit_bytes(code, [15, 183, 67, 16]);                     // movzx eax, word [rbx+16]
    emit_bytes(code, [72, 141, 20, 3]);                      // lea rdx, [rbx+rax]
    emit_bytes(code, [72, 137, 148, 36, 24, 32, 0, 0]);      // mov [rsp+8216], rdx
    emit_bytes(code, [72, 141, 115, 19]);                    // lea rsi, [rbx+19]
    emit_bytes(code, [138, 6]);                              // mov al, [rsi]
    emit_bytes(code, [60, 46]);                              // cmp al, '.'
    let not_dot = emit_branch(code, [15, 133]);              // jne keep
    emit_bytes(code, [138, 70, 1]);                          // mov al, [rsi+1]
    emit_bytes(code, [132, 192]);                            // test al, al
    let skip_one = emit_branch(code, [15, 132]);             // jz entry
    emit_bytes(code, [60, 46]);                              // cmp al, '.'
    let not_dot2 = emit_branch(code, [15, 133]);             // jne keep
    emit_bytes(code, [138, 70, 2]);                          // mov al, [rsi+2]
    emit_bytes(code, [132, 192]);                            // test al, al
    let skip_two = emit_branch(code, [15, 132]);             // jz entry
    let keep = len(code);
    patch_branch(code, not_dot, keep);
    patch_branch(code, not_dot2, keep);
    emit_bytes(code, [49, 201]);                             // xor ecx, ecx
    let name_len = len(code);
    emit_bytes(code, [128, 60, 14, 0]);                      // cmp byte [rsi+rcx], 0
    let name_done = emit_branch(code, [15, 132]);            // je
    emit_bytes(code, [72, 255, 193]);                        // inc rcx
    let name_back = emit_branch(code, [233]);
    patch_branch(code, name_back, name_len);
    patch_branch(code, name_done, len(code));
    emit_bytes(code, [76, 137, 232]);                        // mov rax, r13
    emit_bytes(code, [72, 131, 192, 8]);                     // add rax, 8
    emit_bytes(code, [72, 1, 200]);                          // add rax, rcx
    emit_bytes(code, [76, 57, 240]);                         // cmp rax, r14
    add_relocation(relocations, emit_branch(code, [15, 135]), -106); // ja fail
    emit_bytes(code, [73, 137, 77, 0]);                      // mov [r13], rcx
    emit_bytes(code, [73, 141, 125, 8]);                     // lea rdi, [r13+8]
    emit_bytes(code, [243, 164]);                            // rep movsb
    emit_bytes(code, [77, 137, 239]);                        // mov r15, r13
    emit_bytes(code, [73, 137, 197]);                        // mov r13, rax
    emit_bytes(code, [72, 139, 132, 36, 8, 32, 0, 0]);       // mov rax, [rsp+8200]
    emit_bytes(code, [76, 137, 249]);                        // mov rcx, r15
    add_relocation(relocations, emit_branch(code, [232]), -12);    // call list_push
    let keep_back = emit_branch(code, [233]);
    patch_branch(code, keep_back, entry);
    let skip_one_at = len(code);
    patch_branch(code, skip_one, skip_one_at);
    patch_branch(code, skip_two, skip_one_at);
    let kept_skip_to = emit_branch(code, [233]);
    patch_branch(code, kept_skip_to, entry);
    let done = len(code);
    patch_branch(code, finished, done);
    emit_bytes(code, [72, 139, 188, 36, 0, 32, 0, 0]);       // mov rdi, [rsp+8192]
    emit_bytes(code, [184, 3, 0, 0, 0]);                     // mov eax, 3 (close)
    emit_bytes(code, [15, 5]);                               // syscall
    emit_bytes(code, [72, 139, 156, 36, 8, 32, 0, 0]);       // mov rbx, [rsp+8200] (list)
    emit_bytes(code, [76, 139, 99, 16]);                     // mov r12, [rbx+16]
    emit_bytes(code, [76, 139, 59]);                         // mov r15, [rbx]
    emit_bytes(code, [73, 131, 255, 2]);                     // cmp r15, 2
    let sorted0 = emit_branch(code, [15, 130]);              // jb sorted
    emit_bytes(code, [65, 187, 1, 0, 0, 0]);                 // mov r11d, 1
    let outer = len(code);
    emit_bytes(code, [77, 57, 251]);                         // cmp r11, r15
    let sorted1 = emit_branch(code, [15, 131]);              // jae sorted
    emit_bytes(code, [79, 139, 12, 220]);                    // mov r9, [r12+r11*8]
    emit_bytes(code, [77, 137, 218]);                        // mov r10, r11
    let inner = len(code);
    emit_bytes(code, [77, 133, 210]);                        // test r10, r10
    let to_place = emit_branch(code, [15, 132]);             // jz place
    emit_bytes(code, [75, 139, 68, 212, 248]);               // mov rax, [r12+r10*8-8]
    emit_bytes(code, [76, 137, 201]);                        // mov rcx, r9
    add_relocation(relocations, emit_branch(code, [232]), -7);     // call str_cmp
    emit_bytes(code, [72, 131, 248, 0]);                     // cmp rax, 0
    let to_place2 = emit_branch(code, [15, 142]);            // jle place
    emit_bytes(code, [75, 139, 68, 212, 248]);               // mov rax, [r12+r10*8-8]
    emit_bytes(code, [75, 137, 4, 212]);                     // mov [r12+r10*8], rax
    emit_bytes(code, [73, 255, 202]);                        // dec r10
    let inner_back = emit_branch(code, [233]);
    patch_branch(code, inner_back, inner);
    let place = len(code);
    patch_branch(code, to_place, place);
    patch_branch(code, to_place2, place);
    emit_bytes(code, [79, 137, 12, 212]);                    // mov [r12+r10*8], r9（插入位置为 j）
    emit_bytes(code, [73, 255, 195]);                        // inc r11
    let outer_back = emit_branch(code, [233]);
    patch_branch(code, outer_back, outer);
    let sorted2 = len(code);
    patch_branch(code, sorted0, sorted2);
    patch_branch(code, sorted1, sorted2);
    emit_bytes(code, [72, 139, 132, 36, 8, 32, 0, 0]);       // mov rax, [rsp+8200]
    emit_bytes(code, [72, 129, 196, 64, 32, 0, 0]);          // add rsp, 0x2040
    emit_bytes(code, [65, 95, 65, 92, 91]);                  // pop r15; pop r12; pop rbx
    emit_bytes(code, [195]);                                 // ret
}

// std::fs::is_dir(path)：用 openat(O_DIRECTORY) 判断路径是否为目录（成功返回 1）。
fn emit_is_dir(code: bytes, relocations: list) -> unit {
    add_relocation(relocations, emit_branch(code, [232]), -34); // path -> 以零结尾字节串
    emit_bytes(code, [184, 1, 1, 0, 0]);                        // mov eax, 257 (openat)
    emit_bytes(code, [191, 156, 255, 255, 255]);                // mov edi, -100 (AT_FDCWD)
    emit_bytes(code, [186, 0, 0, 9, 0]);                        // mov edx, 0x90000 (O_RDONLY|O_DIRECTORY|O_CLOEXEC)
    emit_bytes(code, [69, 49, 210]);                            // xor r10d, r10d
    emit_bytes(code, [15, 5]);                                  // syscall
    emit_bytes(code, [72, 133, 192]);                           // test rax, rax
    let not_dir = emit_branch(code, [15, 136]);                 // js not_dir
    emit_bytes(code, [72, 137, 199]);                           // mov rdi, rax (fd)
    emit_bytes(code, [184, 3, 0, 0, 0]);                        // mov eax, 3 (close)
    emit_bytes(code, [15, 5]);                                  // syscall
    emit_bytes(code, [184, 1, 0, 0, 0]);                        // mov eax, 1
    emit_bytes(code, [195]);                                    // ret
    patch_branch(code, not_dir, len(code));
    emit_bytes(code, [49, 192, 195]);                           // xor eax, eax; ret
}

// 在堆上构造一个常量字符串对象，结果放入 rax。
fn emit_json_literal_bytes(code: bytes, relocations: list, text: str) -> unit {
    let n = len(text);
    let body = bytes_of(text);
    emit_bytes(code, [77, 141, 93, 8 + n]);                  // lea r11, [r13+8+n]
    emit_bytes(code, [77, 57, 243]);                         // cmp r11, r14
    add_relocation(relocations, emit_branch(code, [15, 135]), -106);
    emit_bytes(code, [73, 199, 69, 0]);                      // mov qword [r13], n
    write_integer(code, n, 4);
    var i = 0;
    while i < n {
        emit_bytes(code, [65, 198, 69, 8 + i, get(body, i)]); // [r13+8+i] = byte
        i = i + 1;
    }
    emit_bytes(code, [76, 137, 232]);                        // mov rax, r13
    emit_bytes(code, [77, 137, 221]);                        // mov r13, r11
}

// JSON stringify：入参 rax 指向 16 字节 any 盒 [tag][payload]，返回 rax=JSON 文本。
fn emit_json_stringify(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [83, 65, 84, 65, 87]);                  // push rbx; push r12; push r15
    let entry_call = emit_branch(code, [232]);               // call json_str
    emit_bytes(code, [65, 95, 65, 92, 91, 195]);             // pop r15; pop r12; pop rbx; ret

    let json_str = len(code);
    emit_bytes(code, [72, 139, 8, 72, 139, 80, 8]);          // mov rcx,[rax]; mov rdx,[rax+8]
    emit_bytes(code, [72, 131, 249, 0]);                     // cmp rcx, 0
    let j_int = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 131, 249, 1]);
    let j_bool = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 131, 249, 2]);
    let j_str = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 131, 249, 4]);
    let j_list = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 131, 249, 5]);
    let j_map = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 131, 249, 6]);
    let j_null = emit_branch(code, [15, 132]);
    add_relocation(relocations, emit_branch(code, [233]), -2);

    patch_branch(code, j_int, len(code));
    emit_bytes(code, [72, 137, 208]);                        // mov rax, rdx
    add_relocation(relocations, emit_branch(code, [232]), -4);   // int_to_str
    emit_bytes(code, [195]);

    patch_branch(code, j_bool, len(code));
    emit_bytes(code, [72, 137, 208]);
    add_relocation(relocations, emit_branch(code, [232]), -8);   // bool_to_str
    emit_bytes(code, [195]);

    patch_branch(code, j_str, len(code));
    emit_bytes(code, [72, 137, 208]);
    let c_quote = emit_branch(code, [232]);
    emit_bytes(code, [195]);

    patch_branch(code, j_list, len(code));
    emit_bytes(code, [72, 137, 208]);
    let c_list = emit_branch(code, [232]);
    emit_bytes(code, [195]);

    patch_branch(code, j_map, len(code));
    emit_bytes(code, [72, 137, 208]);
    let c_map = emit_branch(code, [232]);
    emit_bytes(code, [195]);

    patch_branch(code, j_null, len(code));
    emit_json_literal_bytes(code, relocations, "null");
    emit_bytes(code, [195]);

    // quote_str：入参 rax=字符串对象，返回带引号并转义的字符串对象
    let quote_str = len(code);
    emit_bytes(code, [83, 65, 84, 65, 87]);
    emit_bytes(code, [72, 137, 195]);                        // mov rbx, rax
    emit_bytes(code, [76, 139, 35]);                         // mov r12, [rbx]
    emit_bytes(code, [76, 137, 224]);                        // mov rax, r12
    emit_bytes(code, [72, 107, 192, 6]);                     // imul rax, rax, 6
    emit_bytes(code, [72, 131, 192, 16]);                    // add rax, 16
    emit_bytes(code, [77, 137, 235]);                        // mov r11, r13
    emit_bytes(code, [73, 1, 195]);                          // add r11, rax
    emit_bytes(code, [77, 57, 243]);                         // cmp r11, r14
    add_relocation(relocations, emit_branch(code, [15, 135]), -106);
    emit_bytes(code, [77, 137, 239]);                        // mov r15, r13
    emit_bytes(code, [73, 141, 125, 8]);                     // lea rdi, [r13+8]
    emit_bytes(code, [198, 7, 34]);                          // mov byte [rdi], '"'
    emit_bytes(code, [72, 255, 199]);                        // inc rdi
    emit_bytes(code, [72, 141, 115, 8]);                     // lea rsi, [rbx+8]
    emit_bytes(code, [76, 137, 225]);                        // mov rcx, r12

    let q_loop = len(code);
    emit_bytes(code, [72, 133, 201]);                        // test rcx, rcx
    let q_done = emit_branch(code, [15, 132]);
    emit_bytes(code, [15, 182, 6]);                          // movzx eax, byte [rsi]
    emit_bytes(code, [72, 255, 198]);                        // inc rsi
    emit_bytes(code, [72, 255, 201]);                        // dec rcx
    emit_bytes(code, [131, 248, 34]);                        // cmp eax, '"'
    let e_quot = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 92]);                        // cmp eax, '\\'
    let e_bs = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 10]);                        // cmp eax, '\n'
    let e_n = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 13]);
    let e_r = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 9]);
    let e_t = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 32]);
    let e_ctrl = emit_branch(code, [15, 130]);               // jb ctrl
    emit_bytes(code, [136, 7]);                              // mov [rdi], al
    emit_bytes(code, [72, 255, 199]);                        // inc rdi
    let q_back = emit_branch(code, [233]);
    patch_branch(code, q_back, q_loop);

    patch_branch(code, e_quot, len(code));
    emit_bytes(code, [176, 34]);                             // mov al, '"'
    let e1 = emit_branch(code, [233]);
    patch_branch(code, e_bs, len(code));
    emit_bytes(code, [176, 92]);
    let e2 = emit_branch(code, [233]);
    patch_branch(code, e_n, len(code));
    emit_bytes(code, [176, 110]);
    let e3 = emit_branch(code, [233]);
    patch_branch(code, e_r, len(code));
    emit_bytes(code, [176, 114]);
    let e4 = emit_branch(code, [233]);
    patch_branch(code, e_t, len(code));
    emit_bytes(code, [176, 116]);
    let e5 = emit_branch(code, [233]);
    let q_esc = len(code);
    patch_branch(code, e1, q_esc);
    patch_branch(code, e2, q_esc);
    patch_branch(code, e3, q_esc);
    patch_branch(code, e4, q_esc);
    patch_branch(code, e5, q_esc);
    emit_bytes(code, [198, 7, 92]);                          // mov byte [rdi], '\\'
    emit_bytes(code, [72, 255, 199]);                        // inc rdi
    emit_bytes(code, [136, 7]);                              // mov [rdi], al
    emit_bytes(code, [72, 255, 199]);                        // inc rdi
    let q_back2 = emit_branch(code, [233]);
    patch_branch(code, q_back2, q_loop);

    patch_branch(code, e_ctrl, len(code));
    emit_bytes(code, [199, 7, 92, 117, 48, 48]);             // mov dword [rdi], "\u00"
    emit_bytes(code, [72, 131, 199, 4]);                     // add rdi, 4
    emit_bytes(code, [137, 194]);                            // mov edx, eax
    emit_bytes(code, [193, 234, 4]);                         // shr edx, 4
    emit_bytes(code, [131, 250, 10]);                        // cmp edx, 10
    let hi_small = emit_branch(code, [15, 130]);
    emit_bytes(code, [131, 194, 87]);                        // add edx, 87
    let hi_put = emit_branch(code, [233]);
    patch_branch(code, hi_small, len(code));
    emit_bytes(code, [131, 194, 48]);                        // add edx, 48
    patch_branch(code, hi_put, len(code));
    emit_bytes(code, [136, 23]);                             // mov [rdi], dl
    emit_bytes(code, [72, 255, 199]);
    emit_bytes(code, [131, 224, 15]);                        // and eax, 15
    emit_bytes(code, [137, 194]);                            // mov edx, eax
    emit_bytes(code, [131, 250, 10]);
    let lo_small = emit_branch(code, [15, 130]);
    emit_bytes(code, [131, 194, 87]);
    let lo_put = emit_branch(code, [233]);
    patch_branch(code, lo_small, len(code));
    emit_bytes(code, [131, 194, 48]);
    patch_branch(code, lo_put, len(code));
    emit_bytes(code, [136, 23]);
    emit_bytes(code, [72, 255, 199]);
    let q_back3 = emit_branch(code, [233]);
    patch_branch(code, q_back3, q_loop);

    patch_branch(code, q_done, len(code));
    emit_bytes(code, [198, 7, 34]);                          // mov byte [rdi], '"'
    emit_bytes(code, [72, 255, 199]);                        // inc rdi
    emit_bytes(code, [72, 137, 248]);                        // mov rax, rdi
    emit_bytes(code, [76, 41, 248]);                         // sub rax, r15
    emit_bytes(code, [72, 131, 232, 8]);                     // sub rax, 8
    emit_bytes(code, [73, 137, 7]);                          // mov [r15], rax
    emit_bytes(code, [76, 137, 248]);                        // mov rax, r15
    emit_bytes(code, [73, 137, 253]);                        // mov r13, rdi
    emit_bytes(code, [65, 95, 65, 92, 91, 195]);

    // str_list：入参 rax=列表指针
    let str_list = len(code);
    emit_bytes(code, [83]);                                  // push rbx
    emit_bytes(code, [72, 131, 236, 32]);                    // sub rsp, 32
    emit_bytes(code, [72, 137, 195]);                        // mov rbx, rax
    emit_json_literal_bytes(code, relocations, "[");
    emit_bytes(code, [72, 137, 4, 36]);                      // mov [rsp], rax
    emit_bytes(code, [72, 199, 68, 36, 8, 0, 0, 0, 0]);      // mov qword [rsp+8], 0
    let sl_loop = len(code);
    emit_bytes(code, [72, 139, 68, 36, 8]);                  // mov rax, [rsp+8]
    emit_bytes(code, [72, 59, 3]);                           // cmp rax, [rbx]
    let sl_done = emit_branch(code, [15, 131]);
    emit_bytes(code, [72, 133, 192]);                        // test rax, rax
    let sl_nocomma = emit_branch(code, [15, 132]);
    emit_json_literal_bytes(code, relocations, ",");
    emit_bytes(code, [72, 137, 193]);                        // mov rcx, rax
    emit_bytes(code, [72, 139, 4, 36]);                      // mov rax, [rsp]
    add_relocation(relocations, emit_branch(code, [232]), -5);   // concat
    emit_bytes(code, [72, 137, 4, 36]);
    patch_branch(code, sl_nocomma, len(code));
    emit_bytes(code, [72, 139, 68, 36, 8]);                  // mov rax, [rsp+8]
    emit_bytes(code, [72, 139, 83, 16]);                     // mov rdx, [rbx+16]
    emit_bytes(code, [72, 139, 4, 194]);                     // mov rax, [rdx+rax*8]
    let c_str = emit_branch(code, [232]);                    // call json_str
    emit_bytes(code, [72, 137, 193]);                        // mov rcx, rax
    emit_bytes(code, [72, 139, 4, 36]);
    add_relocation(relocations, emit_branch(code, [232]), -5);
    emit_bytes(code, [72, 137, 4, 36]);
    emit_bytes(code, [72, 131, 68, 36, 8, 1]);               // add qword [rsp+8], 1
    let sl_back = emit_branch(code, [233]);
    patch_branch(code, sl_back, sl_loop);
    patch_branch(code, sl_done, len(code));
    emit_json_literal_bytes(code, relocations, "]");
    emit_bytes(code, [72, 137, 193]);
    emit_bytes(code, [72, 139, 4, 36]);
    add_relocation(relocations, emit_branch(code, [232]), -5);
    emit_bytes(code, [72, 131, 196, 32]);
    emit_bytes(code, [91, 195]);

    // str_map：入参 rax=映射指针（键与值交替存储）
    let str_map = len(code);
    emit_bytes(code, [83]);
    emit_bytes(code, [72, 131, 236, 32]);
    emit_bytes(code, [72, 137, 195]);
    // 按键排序：插入排序，保证与 VM 的确定性键序输出一致
    emit_bytes(code, [76, 139, 75, 16]);                     // mov r9, [rbx+16] (arr)
    emit_bytes(code, [76, 139, 19]);                         // mov r10, [rbx]
    emit_bytes(code, [73, 209, 234]);                        // shr r10, 1
    emit_bytes(code, [65, 187, 1, 0, 0, 0]);                 // mov r11d, 1
    let sm_sort_outer = len(code);
    emit_bytes(code, [77, 57, 211]);                         // cmp r11, r10
    let sm_sort_done = emit_branch(code, [15, 131]);
    emit_bytes(code, [77, 137, 220]);                        // mov r12, r11
    let sm_sort_inner = len(code);
    emit_bytes(code, [77, 133, 228]);                        // test r12, r12
    let sm_sort_next = emit_branch(code, [15, 132]);
    emit_bytes(code, [76, 137, 226]);                        // mov rdx, r12
    emit_bytes(code, [72, 209, 226]);                        // shl rdx, 1
    emit_bytes(code, [73, 139, 68, 209, 240]);               // mov rax, [r9+rdx*8-16]
    emit_bytes(code, [73, 139, 12, 209]);                    // mov rcx, [r9+rdx*8]
    add_relocation(relocations, emit_branch(code, [232]), -7);   // call str_cmp
    emit_bytes(code, [72, 131, 248, 0]);                     // cmp rax, 0
    let sm_no_swap = emit_branch(code, [15, 142]);           // jle next
    emit_bytes(code, [76, 137, 226]);
    emit_bytes(code, [72, 209, 226]);
    emit_bytes(code, [73, 139, 68, 209, 240]);
    emit_bytes(code, [73, 139, 12, 209]);
    emit_bytes(code, [73, 137, 76, 209, 240]);               // mov [r9+rdx*8-16], rcx
    emit_bytes(code, [73, 137, 4, 209]);                     // mov [r9+rdx*8], rax
    emit_bytes(code, [73, 139, 68, 209, 248]);               // mov rax, [r9+rdx*8-8]
    emit_bytes(code, [73, 139, 76, 209, 8]);                 // mov rcx, [r9+rdx*8+8]
    emit_bytes(code, [73, 137, 76, 209, 248]);               // mov [r9+rdx*8-8], rcx
    emit_bytes(code, [73, 137, 68, 209, 8]);                 // mov [r9+rdx*8+8], rax
    emit_bytes(code, [73, 255, 204]);                        // dec r12
    let sm_sort_back = emit_branch(code, [233]);
    patch_branch(code, sm_sort_back, sm_sort_inner);
    let sm_sort_next_at = len(code);
    patch_branch(code, sm_sort_next, sm_sort_next_at);
    patch_branch(code, sm_no_swap, sm_sort_next_at);
    emit_bytes(code, [73, 255, 195]);                        // inc r11
    let sm_sort_back2 = emit_branch(code, [233]);
    patch_branch(code, sm_sort_back2, sm_sort_outer);
    patch_branch(code, sm_sort_done, len(code));
    emit_json_literal_bytes(code, relocations, "{");
    emit_bytes(code, [72, 137, 4, 36]);
    emit_bytes(code, [72, 199, 68, 36, 8, 0, 0, 0, 0]);
    let sm_loop = len(code);
    emit_bytes(code, [72, 139, 68, 36, 8]);                  // mov rax, [rsp+8]
    emit_bytes(code, [72, 139, 11]);                         // mov rcx, [rbx]
    emit_bytes(code, [72, 209, 233]);                        // shr rcx, 1
    emit_bytes(code, [72, 57, 200]);                         // cmp rax, rcx
    let sm_done = emit_branch(code, [15, 131]);
    emit_bytes(code, [72, 133, 192]);
    let sm_nocomma = emit_branch(code, [15, 132]);
    emit_json_literal_bytes(code, relocations, ",");
    emit_bytes(code, [72, 137, 193]);
    emit_bytes(code, [72, 139, 4, 36]);
    add_relocation(relocations, emit_branch(code, [232]), -5);
    emit_bytes(code, [72, 137, 4, 36]);
    patch_branch(code, sm_nocomma, len(code));
    emit_bytes(code, [72, 139, 68, 36, 8]);
    emit_bytes(code, [72, 1, 192]);                          // add rax, rax
    emit_bytes(code, [72, 139, 83, 16]);
    emit_bytes(code, [72, 139, 4, 194]);                     // arr[2i] = key
    let c_q = emit_branch(code, [232]);                      // call quote_str
    emit_bytes(code, [72, 137, 193]);
    emit_bytes(code, [72, 139, 4, 36]);
    add_relocation(relocations, emit_branch(code, [232]), -5);
    emit_bytes(code, [72, 137, 4, 36]);
    emit_json_literal_bytes(code, relocations, ":");
    emit_bytes(code, [72, 137, 193]);
    emit_bytes(code, [72, 139, 4, 36]);
    add_relocation(relocations, emit_branch(code, [232]), -5);
    emit_bytes(code, [72, 137, 4, 36]);
    emit_bytes(code, [72, 139, 68, 36, 8]);
    emit_bytes(code, [72, 1, 192]);
    emit_bytes(code, [72, 255, 192]);                        // inc rax
    emit_bytes(code, [72, 139, 83, 16]);
    emit_bytes(code, [72, 139, 4, 194]);                     // arr[2i+1] = value box
    let c_val = emit_branch(code, [232]);                    // call json_str
    emit_bytes(code, [72, 137, 193]);
    emit_bytes(code, [72, 139, 4, 36]);
    add_relocation(relocations, emit_branch(code, [232]), -5);
    emit_bytes(code, [72, 137, 4, 36]);
    emit_bytes(code, [72, 131, 68, 36, 8, 1]);
    let sm_back = emit_branch(code, [233]);
    patch_branch(code, sm_back, sm_loop);
    patch_branch(code, sm_done, len(code));
    emit_json_literal_bytes(code, relocations, "}");
    emit_bytes(code, [72, 137, 193]);
    emit_bytes(code, [72, 139, 4, 36]);
    add_relocation(relocations, emit_branch(code, [232]), -5);
    emit_bytes(code, [72, 131, 196, 32]);
    emit_bytes(code, [91, 195]);

    patch_branch(code, entry_call, json_str);
    patch_branch(code, c_quote, quote_str);
    patch_branch(code, c_list, str_list);
    patch_branch(code, c_map, str_map);
    patch_branch(code, c_str, json_str);
    patch_branch(code, c_q, quote_str);
    patch_branch(code, c_val, json_str);
}

// JSON parse：入参 rax=字符串对象，返回 rax=16 字节 any 盒。
fn emit_json_parse(code: bytes, relocations: list) -> unit {
    let pending = [];
    emit_bytes(code, [83, 65, 84, 65, 87]);                  // push rbx; push r12; push r15
    emit_bytes(code, [72, 137, 195]);                        // mov rbx, rax
    emit_bytes(code, [72, 131, 195, 8]);                     // add rbx, 8
    emit_bytes(code, [76, 139, 32]);                         // mov r12, [rax]
    emit_bytes(code, [73, 1, 220]);                          // add r12, rbx
    push(pending, [emit_branch(code, [232]), 2]);            // call parse_value
    push(pending, [emit_branch(code, [232]), 1]);            // call skip_ws
    emit_bytes(code, [76, 57, 227]);                         // cmp rbx, r12
    add_relocation(relocations, emit_branch(code, [15, 133]), -2);
    emit_bytes(code, [65, 95, 65, 92, 91, 195]);             // pop r15; pop r12; pop rbx; ret

    // skip_ws
    let skip_ws = len(code);
    emit_bytes(code, [76, 57, 227]);
    let sw_done = emit_branch(code, [15, 131]);
    emit_bytes(code, [15, 182, 3]);                          // movzx eax, byte [rbx]
    emit_bytes(code, [131, 248, 32]);                        // cmp eax, 32
    let sw_adv = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 9]);
    let sw_done2 = emit_branch(code, [15, 130]);
    emit_bytes(code, [131, 248, 13]);
    let sw_done3 = emit_branch(code, [15, 135]);
    patch_branch(code, sw_adv, len(code));
    emit_bytes(code, [72, 255, 195]);                        // inc rbx
    let sw_back = emit_branch(code, [233]);
    patch_branch(code, sw_back, skip_ws);
    let sw_end = len(code);
    patch_branch(code, sw_done, sw_end);
    patch_branch(code, sw_done2, sw_end);
    patch_branch(code, sw_done3, sw_end);
    emit_bytes(code, [195]);                                 // ret

    // parse_value
    let parse_value = len(code);
    push(pending, [emit_branch(code, [232]), 1]);
    emit_bytes(code, [76, 57, 227]);
    add_relocation(relocations, emit_branch(code, [15, 131]), -2);
    emit_bytes(code, [15, 182, 3]);
    emit_bytes(code, [131, 248, 123]);                       // '{'
    let pv_obj = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 91]);                        // '['
    let pv_arr = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 34]);                        // '"'
    let pv_str = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 116]);                       // 't'
    let pv_true = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 102]);                       // 'f'
    let pv_false = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 110]);                       // 'n'
    let pv_null = emit_branch(code, [15, 132]);
    push(pending, [emit_branch(code, [233]), 4]);            // jmp parse_number
    patch_branch(code, pv_obj, len(code));
    push(pending, [emit_branch(code, [233]), 6]);
    patch_branch(code, pv_arr, len(code));
    push(pending, [emit_branch(code, [233]), 5]);
    patch_branch(code, pv_str, len(code));
    push(pending, [emit_branch(code, [233]), 3]);
    patch_branch(code, pv_true, len(code));
    push(pending, [emit_branch(code, [233]), 7]);
    patch_branch(code, pv_false, len(code));
    push(pending, [emit_branch(code, [233]), 8]);
    patch_branch(code, pv_null, len(code));
    push(pending, [emit_branch(code, [233]), 9]);

    // parse_true
    let parse_true = len(code);
    emit_bytes(code, [72, 141, 67, 4]);                      // lea rax, [rbx+4]
    emit_bytes(code, [76, 57, 224]);                         // cmp rax, r12
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [129, 59, 116, 114, 117, 101]);         // cmp dword [rbx], "true"
    add_relocation(relocations, emit_branch(code, [15, 133]), -2);
    emit_bytes(code, [72, 131, 195, 4]);                     // add rbx, 4
    emit_bytes(code, [184, 1, 0, 0, 0]);                     // mov eax, 1
    emit_bytes(code, [185, 1, 0, 0, 0]);                     // mov ecx, 1
    add_relocation(relocations, emit_branch(code, [232]), -72);
    emit_bytes(code, [195]);

    // parse_false
    let parse_false = len(code);
    emit_bytes(code, [72, 141, 67, 5]);
    emit_bytes(code, [76, 57, 224]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [129, 59, 102, 97, 108, 115]);          // "fals"
    add_relocation(relocations, emit_branch(code, [15, 133]), -2);
    emit_bytes(code, [128, 123, 4, 101]);                    // cmp byte [rbx+4], 'e'
    add_relocation(relocations, emit_branch(code, [15, 133]), -2);
    emit_bytes(code, [72, 131, 195, 5]);
    emit_bytes(code, [49, 192]);                             // xor eax, eax
    emit_bytes(code, [185, 1, 0, 0, 0]);
    add_relocation(relocations, emit_branch(code, [232]), -72);
    emit_bytes(code, [195]);

    // parse_null
    let parse_null = len(code);
    emit_bytes(code, [72, 141, 67, 4]);
    emit_bytes(code, [76, 57, 224]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [129, 59, 110, 117, 108, 108]);         // "null"
    add_relocation(relocations, emit_branch(code, [15, 133]), -2);
    emit_bytes(code, [72, 131, 195, 4]);
    emit_bytes(code, [49, 192]);
    emit_bytes(code, [185, 6, 0, 0, 0]);
    add_relocation(relocations, emit_branch(code, [232]), -72);
    emit_bytes(code, [195]);

    // parse_string_value
    let parse_string_value = len(code);
    push(pending, [emit_branch(code, [232]), 10]);
    emit_bytes(code, [185, 2, 0, 0, 0]);                     // mov ecx, 2
    add_relocation(relocations, emit_branch(code, [232]), -72);
    emit_bytes(code, [195]);

    // parse_string_core
    let parse_string_core = len(code);
    emit_bytes(code, [72, 255, 195]);                        // inc rbx
    emit_bytes(code, [65, 87]);                              // push r15
    emit_bytes(code, [77, 137, 239]);                        // mov r15, r13
    emit_bytes(code, [73, 131, 197, 8]);                     // add r13, 8
    let ps_loop = len(code);
    emit_bytes(code, [76, 57, 227]);
    add_relocation(relocations, emit_branch(code, [15, 131]), -2);
    emit_bytes(code, [15, 182, 3]);
    emit_bytes(code, [72, 255, 195]);                        // inc rbx
    emit_bytes(code, [131, 248, 34]);
    let ps_done = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 92]);
    let ps_esc = emit_branch(code, [15, 132]);
    let ps_write = len(code);
    emit_bytes(code, [77, 57, 245]);                         // cmp r13, r14
    add_relocation(relocations, emit_branch(code, [15, 131]), -106);
    emit_bytes(code, [65, 136, 69, 0]);                      // mov [r13], al
    emit_bytes(code, [73, 255, 197]);                        // inc r13
    let ps_back = emit_branch(code, [233]);
    patch_branch(code, ps_back, ps_loop);

    patch_branch(code, ps_esc, len(code));
    emit_bytes(code, [76, 57, 227]);
    add_relocation(relocations, emit_branch(code, [15, 131]), -2);
    emit_bytes(code, [15, 182, 3]);
    emit_bytes(code, [72, 255, 195]);
    emit_bytes(code, [131, 248, 110]);                       // 'n'
    let esc_n = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 116]);
    let esc_t = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 114]);
    let esc_r = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 98]);
    let esc_b = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 102]);
    let esc_f = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 34]);
    let esc_quot = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 92]);
    let esc_bs = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 47]);
    let esc_slash = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 117]);
    let esc_u = emit_branch(code, [15, 132]);
    add_relocation(relocations, emit_branch(code, [233]), -2);

    patch_branch(code, esc_n, len(code));
    emit_bytes(code, [176, 10]);
    let ee1 = emit_branch(code, [233]);
    patch_branch(code, esc_t, len(code));
    emit_bytes(code, [176, 9]);
    let ee2 = emit_branch(code, [233]);
    patch_branch(code, esc_r, len(code));
    emit_bytes(code, [176, 13]);
    let ee3 = emit_branch(code, [233]);
    patch_branch(code, esc_b, len(code));
    emit_bytes(code, [176, 8]);
    let ee4 = emit_branch(code, [233]);
    patch_branch(code, esc_f, len(code));
    emit_bytes(code, [176, 12]);
    let ee5 = emit_branch(code, [233]);
    patch_branch(code, esc_quot, len(code));
    emit_bytes(code, [176, 34]);
    let ee6 = emit_branch(code, [233]);
    patch_branch(code, esc_bs, len(code));
    emit_bytes(code, [176, 92]);
    let ee7 = emit_branch(code, [233]);
    patch_branch(code, esc_slash, len(code));
    emit_bytes(code, [176, 47]);
    let ee8 = emit_branch(code, [233]);
    patch_branch(code, ee1, ps_write);
    patch_branch(code, ee2, ps_write);
    patch_branch(code, ee3, ps_write);
    patch_branch(code, ee4, ps_write);
    patch_branch(code, ee5, ps_write);
    patch_branch(code, ee6, ps_write);
    patch_branch(code, ee7, ps_write);
    patch_branch(code, ee8, ps_write);

    patch_branch(code, esc_u, len(code));
    emit_bytes(code, [72, 141, 67, 4]);                      // lea rax, [rbx+4]
    emit_bytes(code, [76, 57, 224]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [69, 49, 192]);                         // xor r8d, r8d
    emit_bytes(code, [65, 185, 4, 0, 0, 0]);                 // mov r9d, 4
    let hexl = len(code);
    emit_bytes(code, [15, 182, 3]);
    emit_bytes(code, [72, 255, 195]);
    emit_bytes(code, [131, 248, 57]);
    let hd_digit = emit_branch(code, [15, 134]);             // jbe
    emit_bytes(code, [131, 224, 223]);                       // and eax, ~32
    emit_bytes(code, [131, 232, 55]);                        // sub eax, 87
    let hd_done = emit_branch(code, [233]);
    patch_branch(code, hd_digit, len(code));
    emit_bytes(code, [131, 232, 48]);
    patch_branch(code, hd_done, len(code));
    emit_bytes(code, [65, 193, 224, 4]);                     // shl r8d, 4
    emit_bytes(code, [65, 1, 192]);                          // add r8d, eax
    emit_bytes(code, [65, 255, 201]);                        // dec r9d
    let hexb = emit_branch(code, [15, 133]);
    patch_branch(code, hexb, hexl);
    emit_bytes(code, [65, 129, 248, 128, 0, 0, 0]);                   // cmp r8d, 128
    let u2 = emit_branch(code, [15, 131]);
    emit_bytes(code, [77, 57, 245]);
    add_relocation(relocations, emit_branch(code, [15, 131]), -2);
    emit_bytes(code, [69, 136, 69, 0]);                      // mov [r13], r8b
    emit_bytes(code, [73, 255, 197]);
    let u_done1 = emit_branch(code, [233]);

    patch_branch(code, u2, len(code));
    emit_bytes(code, [65, 129, 248, 0, 8, 0, 0]);            // cmp r8d, 2048
    let u3 = emit_branch(code, [15, 131]);
    emit_bytes(code, [77, 57, 245]);
    add_relocation(relocations, emit_branch(code, [15, 131]), -2);
    emit_bytes(code, [68, 137, 194]);                        // mov edx, r8d
    emit_bytes(code, [193, 234, 6]);
    emit_bytes(code, [131, 202, 192]);                       // or edx, 192
    emit_bytes(code, [65, 136, 85, 0]);
    emit_bytes(code, [68, 137, 194]);
    emit_bytes(code, [131, 226, 63]);
    emit_bytes(code, [131, 202, 128]);
    emit_bytes(code, [65, 136, 85, 1]);
    emit_bytes(code, [73, 131, 197, 2]);
    let u_done2 = emit_branch(code, [233]);

    patch_branch(code, u3, len(code));
    emit_bytes(code, [65, 129, 248, 0, 0, 1, 0]);            // cmp r8d, 0x10000
    let u4 = emit_branch(code, [15, 131]);
    emit_bytes(code, [77, 57, 245]);
    add_relocation(relocations, emit_branch(code, [15, 131]), -2);
    emit_bytes(code, [68, 137, 194]);
    emit_bytes(code, [193, 234, 12]);
    emit_bytes(code, [131, 202, 224]);
    emit_bytes(code, [65, 136, 85, 0]);
    emit_bytes(code, [68, 137, 194]);
    emit_bytes(code, [193, 234, 6]);
    emit_bytes(code, [131, 226, 63]);
    emit_bytes(code, [131, 202, 128]);
    emit_bytes(code, [65, 136, 85, 1]);
    emit_bytes(code, [68, 137, 194]);
    emit_bytes(code, [131, 226, 63]);
    emit_bytes(code, [131, 202, 128]);
    emit_bytes(code, [65, 136, 85, 2]);
    emit_bytes(code, [73, 131, 197, 3]);
    let u_done3 = emit_branch(code, [233]);

    patch_branch(code, u4, len(code));
    add_relocation(relocations, emit_branch(code, [233]), -2);

    patch_branch(code, u_done1, ps_loop);
    patch_branch(code, u_done2, ps_loop);
    patch_branch(code, u_done3, ps_loop);

    patch_branch(code, ps_done, len(code));
    emit_bytes(code, [76, 137, 232]);                        // mov rax, r13
    emit_bytes(code, [76, 41, 248]);                         // sub rax, r15
    emit_bytes(code, [72, 131, 232, 8]);                     // sub rax, 8
    emit_bytes(code, [73, 137, 7]);                          // mov [r15], rax
    emit_bytes(code, [76, 137, 248]);                        // mov rax, r15
    emit_bytes(code, [65, 95]);                              // pop r15
    emit_bytes(code, [195]);

    // parse_number
    let parse_number = len(code);
    emit_bytes(code, [69, 49, 192]);                         // xor r8d, r8d
    emit_bytes(code, [15, 182, 3]);
    emit_bytes(code, [131, 248, 45]);                        // '-'
    let pn_digits = emit_branch(code, [15, 133]);
    emit_bytes(code, [72, 255, 195]);
    emit_bytes(code, [65, 184, 1, 0, 0, 0]);                 // mov r8d, 1
    patch_branch(code, pn_digits, len(code));
    emit_bytes(code, [69, 49, 201]);                         // xor r9d, r9d
    emit_bytes(code, [69, 49, 210]);                         // xor r10d, r10d
    let pn_loop = len(code);
    emit_bytes(code, [76, 57, 227]);
    let pn_after = emit_branch(code, [15, 131]);
    emit_bytes(code, [15, 182, 3]);
    emit_bytes(code, [131, 248, 48]);
    let pn_after2 = emit_branch(code, [15, 130]);
    emit_bytes(code, [131, 248, 57]);
    let pn_after3 = emit_branch(code, [15, 135]);
    emit_bytes(code, [131, 232, 48]);
    emit_bytes(code, [77, 107, 201, 10]);                    // imul r9, r9, 10
    emit_bytes(code, [73, 1, 193]);                          // add r9, rax
    emit_bytes(code, [72, 255, 195]);
    emit_bytes(code, [73, 255, 194]);                        // inc r10
    let pn_back = emit_branch(code, [233]);
    patch_branch(code, pn_back, pn_loop);
    let pn_after_at = len(code);
    patch_branch(code, pn_after, pn_after_at);
    patch_branch(code, pn_after2, pn_after_at);
    patch_branch(code, pn_after3, pn_after_at);
    emit_bytes(code, [77, 133, 210]);                        // test r10, r10
    add_relocation(relocations, emit_branch(code, [15, 132]), -2);
    emit_bytes(code, [76, 57, 227]);
    let pn_sign = emit_branch(code, [15, 131]);
    emit_bytes(code, [15, 182, 3]);
    emit_bytes(code, [131, 248, 46]);                        // '.'
    let pn_sign2 = emit_branch(code, [15, 133]);
    emit_bytes(code, [72, 255, 195]);
    let pn_frac = len(code);
    emit_bytes(code, [76, 57, 227]);
    let pn_sign3 = emit_branch(code, [15, 131]);
    emit_bytes(code, [15, 182, 3]);
    emit_bytes(code, [131, 248, 48]);
    let pn_sign4 = emit_branch(code, [15, 130]);
    emit_bytes(code, [131, 248, 57]);
    let pn_sign5 = emit_branch(code, [15, 135]);
    emit_bytes(code, [72, 255, 195]);
    let pn_frac_back = emit_branch(code, [233]);
    patch_branch(code, pn_frac_back, pn_frac);
    let pn_sign_at = len(code);
    patch_branch(code, pn_sign, pn_sign_at);
    patch_branch(code, pn_sign2, pn_sign_at);
    patch_branch(code, pn_sign3, pn_sign_at);
    patch_branch(code, pn_sign4, pn_sign_at);
    patch_branch(code, pn_sign5, pn_sign_at);
    emit_bytes(code, [77, 133, 192]);                        // test r8, r8
    let pn_pos = emit_branch(code, [15, 132]);
    emit_bytes(code, [73, 247, 217]);                        // neg r9
    patch_branch(code, pn_pos, len(code));
    emit_bytes(code, [76, 137, 200]);                        // mov rax, r9
    emit_bytes(code, [49, 201]);                             // xor ecx, ecx
    add_relocation(relocations, emit_branch(code, [232]), -72);
    emit_bytes(code, [195]);

    // parse_array
    let parse_array = len(code);
    emit_bytes(code, [65, 87]);                              // push r15
    emit_bytes(code, [72, 255, 195]);                        // inc rbx
    emit_bytes(code, [49, 192]);
    add_relocation(relocations, emit_branch(code, [232]), -11);
    emit_bytes(code, [73, 137, 199]);                        // mov r15, rax
    push(pending, [emit_branch(code, [232]), 1]);
    emit_bytes(code, [76, 57, 227]);
    add_relocation(relocations, emit_branch(code, [15, 131]), -2);
    emit_bytes(code, [15, 182, 3]);
    emit_bytes(code, [131, 248, 93]);                        // ']'
    let pa_empty = emit_branch(code, [15, 132]);
    let pa_loop = len(code);
    push(pending, [emit_branch(code, [232]), 2]);
    emit_bytes(code, [65, 84]);                              // push r12
    emit_bytes(code, [72, 137, 193]);                        // mov rcx, rax
    emit_bytes(code, [76, 137, 248]);                        // mov rax, r15
    add_relocation(relocations, emit_branch(code, [232]), -12);
    emit_bytes(code, [65, 92]);                              // pop r12
    push(pending, [emit_branch(code, [232]), 1]);
    emit_bytes(code, [76, 57, 227]);
    add_relocation(relocations, emit_branch(code, [15, 131]), -2);
    emit_bytes(code, [15, 182, 3]);
    emit_bytes(code, [131, 248, 44]);                        // ','
    let pa_comma = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 93]);
    add_relocation(relocations, emit_branch(code, [15, 133]), -2);
    patch_branch(code, pa_empty, len(code));
    emit_bytes(code, [72, 255, 195]);
    emit_bytes(code, [76, 137, 248]);                        // mov rax, r15
    emit_bytes(code, [185, 4, 0, 0, 0]);
    add_relocation(relocations, emit_branch(code, [232]), -72);
    emit_bytes(code, [65, 95]);
    emit_bytes(code, [195]);
    patch_branch(code, pa_comma, len(code));
    emit_bytes(code, [72, 255, 195]);
    let pa_comma_back = emit_branch(code, [233]);
    patch_branch(code, pa_comma_back, pa_loop);

    // parse_object
    let parse_object = len(code);
    emit_bytes(code, [65, 87]);                              // push r15
    emit_bytes(code, [72, 255, 195]);
    emit_bytes(code, [49, 192]);
    add_relocation(relocations, emit_branch(code, [232]), -11);
    emit_bytes(code, [73, 137, 199]);
    push(pending, [emit_branch(code, [232]), 1]);
    emit_bytes(code, [76, 57, 227]);
    add_relocation(relocations, emit_branch(code, [15, 131]), -2);
    emit_bytes(code, [15, 182, 3]);
    emit_bytes(code, [131, 248, 125]);                       // '}'
    let po_empty = emit_branch(code, [15, 132]);
    let po_loop = len(code);
    push(pending, [emit_branch(code, [232]), 1]);
    emit_bytes(code, [76, 57, 227]);
    add_relocation(relocations, emit_branch(code, [15, 131]), -2);
    emit_bytes(code, [15, 182, 3]);
    emit_bytes(code, [131, 248, 34]);
    add_relocation(relocations, emit_branch(code, [15, 133]), -2);
    push(pending, [emit_branch(code, [232]), 10]);           // parse_string_core (key)
    emit_bytes(code, [80]);                                  // push rax
    push(pending, [emit_branch(code, [232]), 1]);
    emit_bytes(code, [76, 57, 227]);
    add_relocation(relocations, emit_branch(code, [15, 131]), -2);
    emit_bytes(code, [15, 182, 3]);
    emit_bytes(code, [131, 248, 58]);                        // ':'
    add_relocation(relocations, emit_branch(code, [15, 133]), -2);
    emit_bytes(code, [72, 255, 195]);                        // inc rbx
    push(pending, [emit_branch(code, [232]), 2]);            // parse_value
    emit_bytes(code, [89]);                                  // pop rcx (key)
    emit_bytes(code, [72, 137, 194]);                        // mov rdx, rax (value)
    emit_bytes(code, [76, 137, 248]);                        // mov rax, r15 (map)
    emit_bytes(code, [65, 84]);                              // push r12
    add_relocation(relocations, emit_branch(code, [232]), -16);
    emit_bytes(code, [65, 92]);                              // pop r12
    push(pending, [emit_branch(code, [232]), 1]);
    emit_bytes(code, [76, 57, 227]);
    add_relocation(relocations, emit_branch(code, [15, 131]), -2);
    emit_bytes(code, [15, 182, 3]);
    emit_bytes(code, [131, 248, 44]);                        // ','
    let po_comma = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 125]);
    add_relocation(relocations, emit_branch(code, [15, 133]), -2);
    let po_close = len(code);
    emit_bytes(code, [72, 255, 195]);
    emit_bytes(code, [76, 137, 248]);
    emit_bytes(code, [185, 5, 0, 0, 0]);
    add_relocation(relocations, emit_branch(code, [232]), -72);
    emit_bytes(code, [65, 95]);
    emit_bytes(code, [195]);
    patch_branch(code, po_empty, po_close);
    patch_branch(code, po_comma, len(code));
    emit_bytes(code, [72, 255, 195]);
    let po_comma_back = emit_branch(code, [233]);
    patch_branch(code, po_comma_back, po_loop);

    // 回填内部跳转
    var pi = 0;
    while pi < len(pending) {
        let it = get(pending, pi);
        let id = get(it, 1);
        var target = 0;
        if id == 1 { target = skip_ws; }
        else if id == 2 { target = parse_value; }
        else if id == 3 { target = parse_string_value; }
        else if id == 4 { target = parse_number; }
        else if id == 5 { target = parse_array; }
        else if id == 6 { target = parse_object; }
        else if id == 7 { target = parse_true; }
        else if id == 8 { target = parse_false; }
        else if id == 9 { target = parse_null; }
        else if id == 10 { target = parse_string_core; }
        patch_branch(code, get(it, 0), target);
        pi = pi + 1;
    }
}

// 把 UTF-8 字节编码为固定小写十六进制文本。
fn generate_hex_encode(code: bytes, links: list) -> unit {
    emit_bytes(code, [83, 65, 84, 65, 87, 72, 137, 195, 72, 139, 11, 72, 141, 115, 8]);
    emit_bytes(code, [72, 137, 200, 72, 1, 192, 73, 141, 85, 8, 72, 1, 194, 76, 57, 242]);
    add_relocation(links, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [77, 137, 236, 73, 137, 4, 36, 73, 141, 124, 36, 8]);
    let encode_loop = len(code);
    emit_bytes(code, [72, 133, 201]);
    let encode_done = emit_branch(code, [15, 132]);
    emit_bytes(code, [15, 182, 6, 73, 137, 199, 72, 137, 194, 193, 234, 4, 137, 208, 131, 224, 15]);
    emit_bytes(code, [131, 248, 9]);
    let high_alpha = emit_branch(code, [15, 135]);
    emit_bytes(code, [4, 48]);
    let high_done = emit_branch(code, [233]);
    patch_branch(code, high_alpha, len(code));
    emit_bytes(code, [4, 87]);
    patch_branch(code, high_done, len(code));
    emit_bytes(code, [136, 7, 72, 255, 199, 76, 137, 248, 131, 224, 15, 131, 248, 9]);
    let low_alpha = emit_branch(code, [15, 135]);
    emit_bytes(code, [4, 48]);
    let low_done = emit_branch(code, [233]);
    patch_branch(code, low_alpha, len(code));
    emit_bytes(code, [4, 87]);
    patch_branch(code, low_done, len(code));
    emit_bytes(code, [136, 7, 72, 255, 199, 72, 255, 198, 72, 255, 201]);
    let encode_again = emit_branch(code, [233]);
    patch_branch(code, encode_again, encode_loop);
    patch_branch(code, encode_done, len(code));
    emit_bytes(code, [73, 137, 253, 77, 141, 109, 7, 73, 131, 229, 248]);
    emit_bytes(code, [76, 137, 224, 65, 95, 65, 92, 91, 195]);
}

// 解析大小写十六进制文本，结果使用 bytes 的整数列表布局。
fn generate_hex_decode(code: bytes, links: list) -> unit {
    emit_bytes(code, [83, 65, 84, 65, 85, 65, 86, 65, 87]);
    emit_bytes(code, [72, 137, 195, 72, 139, 11, 246, 193, 1]);
    add_relocation(links, emit_branch(code, [15, 133]), -2);
    emit_bytes(code, [72, 193, 233, 1, 73, 137, 207, 76, 137, 248]);
    add_relocation(links, emit_branch(code, [232]), -11);
    emit_bytes(code, [73, 137, 196, 76, 137, 56, 72, 141, 91, 8, 73, 139, 116, 36, 16]);
    let decode_loop = len(code);
    emit_bytes(code, [77, 133, 255]);
    let decode_done = emit_branch(code, [15, 132]);
    emit_bytes(code, [15, 182, 3, 131, 232, 48, 131, 248, 9]);
    let high_digit = emit_branch(code, [15, 134]);
    emit_bytes(code, [15, 182, 3, 131, 200, 32, 131, 232, 97, 131, 248, 5]);
    add_relocation(links, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [131, 192, 10]);
    let high_done = emit_branch(code, [233]);
    patch_branch(code, high_digit, len(code));
    patch_branch(code, high_done, len(code));
    emit_bytes(code, [137, 194, 72, 255, 195, 15, 182, 3, 131, 232, 48, 131, 248, 9]);
    let low_digit = emit_branch(code, [15, 134]);
    emit_bytes(code, [15, 182, 3, 131, 200, 32, 131, 232, 97, 131, 248, 5]);
    add_relocation(links, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [131, 192, 10]);
    let low_done = emit_branch(code, [233]);
    patch_branch(code, low_digit, len(code));
    patch_branch(code, low_done, len(code));
    emit_bytes(code, [193, 226, 4, 9, 208, 72, 137, 6, 72, 131, 198, 8, 72, 255, 195, 73, 255, 207]);
    let decode_again = emit_branch(code, [233]);
    patch_branch(code, decode_again, decode_loop);
    patch_branch(code, decode_done, len(code));
    emit_bytes(code, [76, 137, 224, 65, 95, 65, 94, 65, 93, 65, 92, 91, 195]);
}

// 按 UTF-8 字节生成带标准填充符的 Base64 文本。
fn generate_base64_encode(code: bytes, links: list) -> unit {
    emit_bytes(code, [83, 65, 84, 65, 87, 72, 137, 195, 72, 139, 11, 72, 141, 115, 8]);
    emit_bytes(code, [72, 137, 200, 72, 131, 192, 2, 72, 49, 210, 73, 199, 192, 3, 0, 0, 0, 73, 247, 240, 72, 193, 224, 2, 73, 137, 199]);
    emit_bytes(code, [73, 141, 85, 8, 72, 1, 194, 76, 57, 242]);
    add_relocation(links, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [77, 137, 236, 77, 137, 60, 36, 73, 141, 124, 36, 8]);
    let encode_loop = len(code);
    emit_bytes(code, [72, 133, 201]);
    let encode_done = emit_branch(code, [15, 132]);
    emit_bytes(code, [68, 15, 182, 6, 69, 49, 201, 69, 49, 210]);
    emit_bytes(code, [72, 131, 249, 1]);
    let no_second_byte = emit_branch(code, [15, 134]);
    emit_bytes(code, [68, 15, 182, 78, 1]);
    patch_branch(code, no_second_byte, len(code));
    emit_bytes(code, [72, 131, 249, 2]);
    let no_third_byte = emit_branch(code, [15, 134]);
    emit_bytes(code, [68, 15, 182, 86, 2]);
    patch_branch(code, no_third_byte, len(code));
    emit_bytes(code, [68, 137, 192, 193, 232, 2]);
    add_relocation(links, emit_branch(code, [232]), -65);
    emit_bytes(code, [136, 7, 72, 255, 199]);
    emit_bytes(code, [68, 137, 192, 131, 224, 3, 193, 224, 4, 68, 137, 202, 193, 234, 4, 9, 208]);
    add_relocation(links, emit_branch(code, [232]), -65);
    emit_bytes(code, [136, 7, 72, 255, 199, 72, 131, 249, 1]);
    let third_padding = emit_branch(code, [15, 134]);
    emit_bytes(code, [68, 137, 200, 131, 224, 15, 193, 224, 2, 68, 137, 210, 193, 234, 6, 9, 208]);
    add_relocation(links, emit_branch(code, [232]), -65);
    emit_bytes(code, [136, 7, 72, 255, 199]);
    let third_done = emit_branch(code, [233]);
    patch_branch(code, third_padding, len(code));
    emit_bytes(code, [198, 7, 61, 72, 255, 199]);
    patch_branch(code, third_done, len(code));
    emit_bytes(code, [72, 131, 249, 3]);
    let fourth_padding = emit_branch(code, [15, 130]);
    emit_bytes(code, [68, 137, 208, 131, 224, 63]);
    add_relocation(links, emit_branch(code, [232]), -65);
    emit_bytes(code, [136, 7, 72, 255, 199]);
    let fourth_done = emit_branch(code, [233]);
    patch_branch(code, fourth_padding, len(code));
    emit_bytes(code, [198, 7, 61, 72, 255, 199]);
    patch_branch(code, fourth_done, len(code));
    emit_bytes(code, [72, 131, 198, 3, 72, 131, 249, 3]);
    let at_least_three_bytes = emit_branch(code, [15, 131]);
    emit_bytes(code, [49, 201]);
    let next_group = emit_branch(code, [233]);
    patch_branch(code, at_least_three_bytes, len(code));
    emit_bytes(code, [72, 131, 233, 3]);
    patch_branch(code, next_group, encode_loop);
    let encode_again = emit_branch(code, [233]);
    patch_branch(code, encode_again, encode_loop);
    patch_branch(code, encode_done, len(code));
    emit_bytes(code, [73, 137, 253, 77, 141, 109, 7, 73, 131, 229, 248, 76, 137, 224, 65, 95, 65, 92, 91, 195]);
}

// Base64 字符表由独立只读数据区索引，避免分支映射中的隐式字符转换。
fn generate_base64_table(code: bytes) -> unit {
    emit_bytes(code, [76, 141, 29]);
    let table_displacement = len(code);
    write_integer(code, 0, 4);
    emit_bytes(code, [65, 15, 182, 4, 3, 195]);
    let table_bytes = bytes_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");
    patch_branch(code, table_displacement, len(code));
    var i = 0;
    while i < len(table_bytes) { push(code, get(table_bytes, i)); i = i + 1; }
}

// 按 VM 规则忽略 ASCII 空白和等号，返回下一个 Base64 六位值。
fn generate_base64_value(code: bytes, links: list) -> unit {
    let scan_loop = len(code);
    emit_bytes(code, [72, 133, 201]);
    let end_of_input = emit_branch(code, [15, 132]);
    emit_bytes(code, [15, 182, 6, 72, 255, 198, 72, 255, 201, 131, 248, 61]);
    let skip_equals = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 32]);
    let skip_space = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 9]);
    let skip_tab = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 10]);
    let skip_newline = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 11]);
    let skip_vertical_tab = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 12]);
    let skip_form_feed = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 13]);
    let skip_carriage_return = emit_branch(code, [15, 132]);
    emit_bytes(code, [131, 248, 65]);
    let not_upper_start = emit_branch(code, [15, 130]);
    emit_bytes(code, [131, 248, 90]);
    let not_upper = emit_branch(code, [15, 135]);
    emit_bytes(code, [131, 232, 65, 195]);
    patch_branch(code, not_upper, len(code));
    patch_branch(code, not_upper_start, len(code));
    emit_bytes(code, [131, 248, 97]);
    let not_lower = emit_branch(code, [15, 130]);
    emit_bytes(code, [131, 248, 122]);
    let not_lower_end = emit_branch(code, [15, 135]);
    emit_bytes(code, [131, 232, 71, 195]);
    patch_branch(code, not_lower, len(code));
    patch_branch(code, not_lower_end, len(code));
    emit_bytes(code, [131, 248, 48]);
    let not_digit = emit_branch(code, [15, 130]);
    emit_bytes(code, [131, 248, 57]);
    let after_digit = emit_branch(code, [15, 135]);
    emit_bytes(code, [131, 192, 4, 195]);
    patch_branch(code, not_digit, len(code));
    patch_branch(code, after_digit, len(code));
    emit_bytes(code, [131, 248, 43]);
    let not_plus = emit_branch(code, [15, 133]);
    emit_bytes(code, [184, 62, 0, 0, 0, 195]);
    patch_branch(code, not_plus, len(code));
    emit_bytes(code, [131, 248, 47]);
    add_relocation(links, emit_branch(code, [15, 133]), -2);
    emit_bytes(code, [184, 63, 0, 0, 0, 195]);
    patch_branch(code, skip_equals, len(code));
    patch_branch(code, skip_space, len(code));
    patch_branch(code, skip_tab, len(code));
    patch_branch(code, skip_newline, len(code));
    patch_branch(code, skip_vertical_tab, len(code));
    patch_branch(code, skip_form_feed, len(code));
    patch_branch(code, skip_carriage_return, len(code));
    let scan_again = emit_branch(code, [233]);
    patch_branch(code, scan_again, scan_loop);
    patch_branch(code, end_of_input, len(code));
    emit_bytes(code, [72, 199, 192, 255, 255, 255, 255, 195]);
}

// 读取 Base64 分组；一个剩余字符属于非法长度。
fn generate_base64_decode(code: bytes, links: list) -> unit {
    emit_bytes(code, [83, 65, 84, 65, 87, 72, 137, 195, 72, 139, 11, 72, 141, 115, 8]);
    emit_bytes(code, [72, 137, 200, 72, 107, 192, 3, 72, 49, 210, 73, 199, 192, 4, 0, 0, 0, 73, 247, 240]);
    add_relocation(links, emit_branch(code, [232]), -11);
    emit_bytes(code, [73, 137, 196, 73, 199, 4, 36, 0, 0, 0, 0, 73, 139, 124, 36, 16, 69, 49, 255]);
    let decode_loop = len(code);
    add_relocation(links, emit_branch(code, [232]), -67);
    emit_bytes(code, [72, 131, 248, 255]);
    let decode_done = emit_branch(code, [15, 132]);
    emit_bytes(code, [65, 137, 192]);
    add_relocation(links, emit_branch(code, [232]), -67);
    emit_bytes(code, [72, 131, 248, 255]);
    add_relocation(links, emit_branch(code, [15, 132]), -2);
    emit_bytes(code, [65, 137, 193]);
    add_relocation(links, emit_branch(code, [232]), -67);
    emit_bytes(code, [72, 131, 248, 255]);
    let two_values_only = emit_branch(code, [15, 132]);
    emit_bytes(code, [65, 137, 194]);
    add_relocation(links, emit_branch(code, [232]), -67);
    emit_bytes(code, [72, 131, 248, 255]);
    let three_values_only = emit_branch(code, [15, 132]);
    emit_bytes(code, [65, 137, 195]);
    emit_bytes(code, [68, 137, 192, 193, 224, 2, 68, 137, 202, 193, 234, 4, 9, 208, 72, 137, 7, 72, 131, 199, 8, 73, 255, 199]);
    emit_bytes(code, [68, 137, 200, 193, 224, 4, 68, 137, 210, 193, 234, 2, 9, 208, 37, 255, 0, 0, 0, 72, 137, 7, 72, 131, 199, 8, 73, 255, 199]);
    emit_bytes(code, [68, 137, 208, 193, 224, 6, 68, 9, 216, 37, 255, 0, 0, 0, 72, 137, 7, 72, 131, 199, 8, 73, 255, 199]);
    let decode_again = emit_branch(code, [233]);
    patch_branch(code, decode_again, decode_loop);
    patch_branch(code, three_values_only, len(code));
    emit_bytes(code, [68, 137, 192, 193, 224, 2, 68, 137, 202, 193, 234, 4, 9, 208, 72, 137, 7, 72, 131, 199, 8, 73, 255, 199]);
    emit_bytes(code, [68, 137, 200, 193, 224, 4, 68, 137, 210, 193, 234, 2, 9, 208, 37, 255, 0, 0, 0, 72, 137, 7, 72, 131, 199, 8, 73, 255, 199]);
    let end_after_three = emit_branch(code, [233]);
    patch_branch(code, two_values_only, len(code));
    emit_bytes(code, [68, 137, 192, 193, 224, 2, 68, 137, 202, 193, 234, 4, 9, 208, 72, 137, 7, 72, 131, 199, 8, 73, 255, 199]);
    let end_after_two = emit_branch(code, [233]);
    patch_branch(code, end_after_two, len(code));
    patch_branch(code, end_after_three, len(code));
    patch_branch(code, decode_done, len(code));
    emit_bytes(code, [77, 137, 60, 36, 76, 137, 224, 65, 95, 65, 92, 91, 195]);
}


#[needs(env, fs, mmio, net, rand, task, time)]
fn nx_compile_program(program: map) -> bytes {
    let funcs = get(program, "funcs");
    let entry = get(program, "entry");
    if get(get(funcs, entry), "name") != "main" || get(get(funcs, entry), "params") != 0 {
        panic("integer backend requires a parameterless main entry");
    }
    let code = bytes_of("");
    let relocations = [];
    let string_relocations = [];
    let address = [];
    let global_slots = {};
    let global_types = {};
    // 哨兵项固定签名映射值记录的字段类型；真实函数编号不会使用空键。
    let signatures = {"": {"params": "", "state": 0, "recursive": false, "return": "int"}};
    let consts = get(program, "consts");
    let index_table = get(program, "index");
    var fi = 0;
    while fi < len(funcs) {
        let bytecode = get(get(funcs, fi), "code");
        var pc = 0;
        while pc < len(bytecode) / 16 {
            let off = pc * 16;
            let op = get(bytecode, off);
            if op == 4 || op == 5 {
                let name = get(get(consts, read_operand(bytecode, off + 4, 4)), "text");
                if !has(global_slots, name) { set(global_slots, name, len(global_slots)); }
            }
            pc = pc + 1;
        }
        fi = fi + 1;
    }
    initialize_heap(code, relocations, len(global_slots));
    if has(index_table, "$init") {
        let init = get(index_table, "$init");
        infer_types(program, init, global_types, signatures, "");
        add_relocation(relocations, emit_branch(code, [232]), init);
    }
    infer_types(program, entry, global_types, signatures, "");
    // 任务按函数名动态调用，所有函数都需要分析并被发射。
    var pre = 0;
    while pre < len(funcs) {
        if !has(signatures, str(pre)) {
            let declared = declared_param_types(program, pre);
            infer_types(program, pre, global_types, signatures, join(declared, "|"));
        }
        pre = pre + 1;
    }
    add_relocation(relocations, emit_branch(code, [232]), entry);
    emit_bytes(code, [184, 231, 0, 0, 0, 49, 255, 15, 5]); // exit_group(0)
    var i = 0;
    while i < len(funcs) {
        push(address, len(code));
        if has(signatures, str(i)) {
            emit_function(program, i, code, relocations, string_relocations, global_slots, signatures, global_types);
        }
        i = i + 1;
    }
    let task_dispatch_entry = len(code);
    emit_task_dispatch(code, relocations, program, signatures, address);
    let print = len(code);
    emit_print(code, true);
    let int_print_no_newline = len(code);
    emit_print(code, false);
    let print_string = len(code);
    emit_string_print(code, true);
    let str_print_no_newline = len(code);
    emit_string_print(code, false);
    let int_to_str = len(code);
    emit_integer_to_string(code, relocations);
    let join_pieces = len(code);
    emit_concat(code, relocations);
    let char_length = len(code);
    emit_char_length(code);
    let char_compare = len(code);
    emit_string_compare(code);
    let bool_to_str = len(code);
    emit_bool_to_string(code, relocations);
    let list_entry = emit_list_operations(code, relocations);
    let map_entry = emit_map_operations(code, relocations);
    let range_entry = len(code);
    emit_range(code, relocations);
    let byte_entry = emit_byte_operations(code, relocations);
    let bytes_to_str = len(code);
    emit_bytes_to_string(code, relocations);
    let char_slice = len(code);
    emit_string_slice(code, relocations);
    let find_entry = emit_string_search(code);
    let param_entry = len(code);
    emit_args(code, relocations, len(global_slots));
    let file_entry = emit_file_operations(code, relocations);
    let char_list = len(code);
    emit_char_list(code, relocations);
    let codepoint_entry = emit_codepoint_conversion(code, relocations);
    let strip_whitespace = len(code);
    emit_trim(code, relocations);
    let upper_entry = len(code);
    emit_ascii_case(code, relocations, true);
    let lower_entry = len(code);
    emit_ascii_case(code, relocations, false);
    let whitespace_check = len(code);
    emit_is_whitespace(code);
    let bytes_slice_str = len(code);
    emit_bytes_slice(code, relocations);
    let split_entry = emit_split_join(code, relocations);
    let replace_entry = len(code);
    emit_replace(code, relocations);
    let millisecond_clock = len(code);
    emit_now_ms(code, relocations);
    let second_clock = len(code);
    emit_now_sec(code, relocations);
    let sleep_entry = len(code);
    emit_sleep(code, relocations);
    let input_entry = len(code);
    emit_input(code, relocations);
    let fnv_entry = len(code);
    emit_fnv1a(code, relocations);
    let sha_entry = len(code);
    emit_sha256(code, relocations);
    let rand_int_entry = len(code);
    emit_rand_int(code, relocations);
    let rand_bytes_entry = len(code);
    emit_rand_bytes(code, relocations);
    let list_dir_entry = len(code);
    emit_list_dir(code, relocations);
    let is_dir_entry = len(code);
    emit_is_dir(code, relocations);
    let json_parse_entry = len(code);
    emit_json_parse(code, relocations);
    let json_stringify_entry = len(code);
    emit_json_stringify(code, relocations);
    let hex_encode_entry = len(code);
    generate_hex_encode(code, relocations);
    let hex_decode_entry = len(code);
    generate_hex_decode(code, relocations);
    let base64_encode_entry = len(code);
    generate_base64_encode(code, relocations);
    let base64_table_entry = len(code);
    generate_base64_table(code);
    let base64_decode_entry = len(code);
    generate_base64_decode(code, relocations);
    let base64_value_entry = len(code);
    generate_base64_value(code, relocations);
    let env_get_entry = len(code);
    emit_env_get(code, relocations, len(global_slots));
    let env_set_entry = len(code);
    emit_env_set(code, relocations, len(global_slots));
    let env_all_entry = len(code);
    emit_env_all(code, relocations, len(global_slots));
    let format_utc_entry = len(code);
    emit_format_utc(code, relocations);
    let any_box_entry = len(code);
    emit_any_box(code, relocations);
    let any_to_str_entry = len(code);
    emit_any_to_str(code, relocations);
    let any_type_of_entry = len(code);
    emit_any_type_of(code, relocations);
    let any_len_entry = len(code);
    emit_any_len(code, relocations);
    let any_index_entry = len(code);
    emit_any_index(code, relocations);
    let any_set_entry = len(code);
    emit_any_set(code, relocations);
    let any_list_str_entry = len(code);
    emit_list_to_str_value(code, relocations, "any", -73);
    emit_bytes(code, [195]);
    let any_map_str_entry = len(code);
    emit_map_to_str_value(code, relocations, -73);
    emit_bytes(code, [195]);
    let any_add_entry = len(code);
    emit_any_arith(code, relocations, 8);
    let any_sub_entry = len(code);
    emit_any_arith(code, relocations, 9);
    let any_mul_entry = len(code);
    emit_any_arith(code, relocations, 10);
    let any_div_entry = len(code);
    emit_any_arith(code, relocations, 11);
    let any_mod_entry = len(code);
    emit_any_arith(code, relocations, 12);
    let any_cmp_entry = len(code);
    emit_any_cmp_ord(code, relocations);
    let net_connect_entry = len(code);
    emit_net_connect(code, relocations);
    let http_get_entry = len(code);
    emit_http_request(code, relocations, false);
    let http_post_entry = len(code);
    emit_http_request(code, relocations, true);
    let tcp_serve_entry = len(code);
    emit_net_serve(code, relocations, program);
    let task_run_entry = len(code);
    emit_task_run(code, relocations, len(global_slots));
    let task_wait_entry = len(code);
    emit_task_wait_all(code, relocations, len(global_slots));
    let task_spawn_entry = len(code);
    emit_task_spawn(code, relocations, len(global_slots));
    let task_chan_entry = len(code);
    emit_task_chan(code, relocations);
    let task_send_entry = len(code);
    emit_task_send(code, relocations);
    let task_recv_entry = len(code);
    emit_task_recv(code, relocations, len(global_slots));
    let integer_parse = len(code);
    emit_integer_parse(code, relocations);
    // 堆分配失败（堆耗尽）专用出口：与普通 "invalid argument" 区分
    let oom_fail = len(code);
    let oom_bytes = bytes_of("runtime error: out of memory (heap exhausted)\n");
    emit_bytes(code, [184, 1, 0, 0, 0]);
    emit_bytes(code, [191, 2, 0, 0, 0]);
    let oom_lea = emit_branch(code, [72, 141, 53]);
    emit_bytes(code, [186]);
    write_integer(code, len(oom_bytes), 4);
    emit_bytes(code, [15, 5]);
    emit_bytes(code, [184, 231, 0, 0, 0, 191, 1, 0, 0, 0, 15, 5]);
    patch_branch(code, oom_lea, len(code));
    var oom_index = 0;
    while oom_index < len(oom_bytes) { push(code, get(oom_bytes, oom_index)); oom_index = oom_index + 1; }
    let fail = len(code);
    let fail_bytes = bytes_of("runtime error: invalid argument\n");
    emit_bytes(code, [184, 1, 0, 0, 0]);                      // mov eax, 1（write）
    emit_bytes(code, [191, 2, 0, 0, 0]);                      // mov edi, 2（stderr）
    let fail_lea = emit_branch(code, [72, 141, 53]);          // lea rsi, [rip+disp]
    emit_bytes(code, [186]);                                  // mov edx, 长度
    write_integer(code, len(fail_bytes), 4);
    emit_bytes(code, [15, 5]);                                // syscall
    emit_bytes(code, [184, 231, 0, 0, 0, 191, 1, 0, 0, 0, 15, 5]); // exit_group(1)
    patch_branch(code, fail_lea, len(code));
    var fail_index = 0;
    while fail_index < len(fail_bytes) { push(code, get(fail_bytes, fail_index)); fail_index = fail_index + 1; }
    let elf_code_base = 344;
    var elf_data_vaddr = elf_code_base + len(code) + 28;
    while elf_data_vaddr % 16 != 0 { elf_data_vaddr = elf_data_vaddr + 1; }
    let extern_data_rel = elf_data_vaddr - elf_code_base;
    i = 0;
    while i < len(relocations) {
        let item = get(relocations, i);
        let target = get(item, 1);
        var offset = fail;
        if target == -1 { offset = print; }
        else if target == -3 { offset = print_string; }
        else if target == -4 { offset = int_to_str; }
        else if target == -5 { offset = join_pieces; }
        else if target == -6 { offset = char_length; }
        else if target == -7 { offset = char_compare; }
        else if target == -8 { offset = bool_to_str; }
        else if target <= -9 && target >= -13 { offset = get(list_entry, -9 - target); }
        else if target <= -14 && target >= -18 { offset = get(map_entry, -14 - target); }
        else if target == -19 { offset = range_entry; }
        else if target <= -20 && target >= -25 { offset = get(byte_entry, -20 - target); }
        else if target == -26 { offset = bytes_to_str; }
        else if target == -27 { offset = char_slice; }
        else if target <= -28 && target >= -31 { offset = get(find_entry, -28 - target); }
        else if target == -32 { offset = param_entry; }
        else if target <= -33 && target >= -39 { offset = get(file_entry, -33 - target); }
        else if target == -40 { offset = char_list; }
        else if target <= -41 && target >= -42 { offset = get(codepoint_entry, -41 - target); }
        else if target == -43 { offset = strip_whitespace; }
        else if target == -44 { offset = whitespace_check; }
        else if target == -45 { offset = bytes_slice_str; }
        else if target <= -46 && target >= -47 { offset = get(split_entry, -46 - target); }
        else if target == -48 { offset = get(file_entry, 7); }
        else if target == -49 { offset = get(file_entry, 8); }
        else if target == -50 { offset = get(file_entry, 9); }
        else if target == -51 { offset = get(file_entry, 10); }
        else if target == -52 { offset = integer_parse; }
        else if target == -53 { offset = get(map_entry, 5); }
        else if target == -54 { offset = int_print_no_newline; }
        else if target == -55 { offset = str_print_no_newline; }
        else if target == -56 { offset = replace_entry; }
        else if target == -57 { offset = millisecond_clock; }
        else if target == -58 { offset = second_clock; }
        else if target == -59 { offset = sleep_entry; }
        else if target == -60 { offset = input_entry; }
        else if target == -61 { offset = fnv_entry; }
        else if target == -62 { offset = hex_encode_entry; }
        else if target == -63 { offset = hex_decode_entry; }
        else if target == -64 { offset = base64_encode_entry; }
        else if target == -65 { offset = base64_table_entry; }
        else if target == -66 { offset = base64_decode_entry; }
        else if target == -67 { offset = base64_value_entry; }
        else if target == -68 { offset = env_get_entry; }
        else if target == -69 { offset = env_set_entry; }
        else if target == -70 { offset = env_all_entry; }
        else if target == -71 { offset = format_utc_entry; }
        else if target == -72 { offset = any_box_entry; }
        else if target == -73 { offset = any_to_str_entry; }
        else if target == -74 { offset = any_type_of_entry; }
        else if target == -75 { offset = any_len_entry; }
        else if target == -76 { offset = task_run_entry; }
        else if target == -77 { offset = task_spawn_entry; }
        else if target == -78 { offset = task_chan_entry; }
        else if target == -79 { offset = task_send_entry; }
        else if target == -80 { offset = task_recv_entry; }
        else if target == -81 { offset = task_wait_entry; }
        else if target == -82 { offset = task_dispatch_entry; }
        else if target == -83 { offset = sha_entry; }
        else if target == -84 { offset = rand_int_entry; }
        else if target == -85 { offset = rand_bytes_entry; }
        else if target == -86 { offset = list_dir_entry; }
        else if target == -87 { offset = json_parse_entry; }
        else if target == -88 { offset = json_stringify_entry; }
        else if target == -89 { offset = any_add_entry; }
        else if target == -90 { offset = any_sub_entry; }
        else if target == -91 { offset = any_mul_entry; }
        else if target == -92 { offset = any_div_entry; }
        else if target == -93 { offset = any_mod_entry; }
        else if target == -94 { offset = any_cmp_entry; }
        else if target == -95 { offset = net_connect_entry; }
        else if target == -96 { offset = http_get_entry; }
        else if target == -97 { offset = http_post_entry; }
        else if target == -98 { offset = tcp_serve_entry; }
        else if target == -99 { offset = any_index_entry; }
        else if target == -100 { offset = any_set_entry; }
        else if target == -101 { offset = any_list_str_entry; }
        else if target == -102 { offset = any_map_str_entry; }
        else if target == -103 { offset = upper_entry; }
        else if target == -104 { offset = lower_entry; }
        else if target == -105 { offset = is_dir_entry; }
        else if target == -106 { offset = oom_fail; }
        else if target <= -1000 { offset = extern_data_rel + (0 - target - 1000) * 8; }
        else if target >= 0 { offset = get(address, target); }
        patch_branch(code, get(item, 0), offset);
        i = i + 1;
    }
    i = 0;
    while i < len(string_relocations) {
        let item = get(string_relocations, i);
        let content = bytes_of(get(get(get(program, "consts"), get(item, 1)), "text"));
        patch_branch(code, get(item, 0), len(code));
        write_integer(code, len(content), 8);
        var j = 0;
        while j < len(content) { push(code, get(content, j)); j = j + 1; }
        i = i + 1;
    }
    if len(extern_got_names) > 0 {
        // 字符串常量追加后代码长度才最终确定：此处按最终长度重算 GOT 槽相对地址。
        var final_data_vaddr = elf_code_base + len(code) + 28;
        while final_data_vaddr % 16 != 0 { final_data_vaddr = final_data_vaddr + 1; }
        let final_data_rel = final_data_vaddr - elf_code_base;
        i = 0;
        while i < len(relocations) {
            let item = get(relocations, i);
            let target = get(item, 1);
            if target <= -1000 {
                patch_branch(code, get(item, 0), final_data_rel + (0 - target - 1000) * 8);
            }
            i = i + 1;
        }
        return wrap_elf_image_dynamic(code, extern_got_names);
    }
    let img_static = wrap_elf_image(code);
    return img_static;
}


// ─────────────────────── 原生编译器 CLI 与集成 ───────────────────────

fn serialize_bytecode(st: map) -> bytes {
    let out = bytes_of("RUBC0001");
    push_u32(out, len(get(st, "consts")));
    append_bytes(out, get(st, "const_bytes"));
    let funcs = get(st, "funcs");
    push_u32(out, len(funcs));
    var fi = 0;
    var entry = find_entry(st);
    while fi < len(funcs) {
        let f = get(funcs, fi);
        push_u32(out, get(f, "idx"));
        push_u16(out, get(f, "params"));
        push_u16(out, get(f, "locals"));
        let code = get(f, "code");
        push_u32(out, len(code) / 16);
        append_bytes(out, code);
        fi = fi + 1;
    }
    push_u32(out, entry);
    var neff = 0;
    fi = 0;
    while fi < len(funcs) {
        neff = neff + len(get(get(funcs, fi), "effects"));
        fi = fi + 1;
    }
    push_u32(out, neff);
    fi = 0;
    while fi < len(funcs) {
        let effs = get(get(funcs, fi), "effects");
        var ei = 0;
        while ei < len(effs) {
            push_u32(out, fi);
            push_u32(out, find_const(st, get(effs, ei)));
            ei = ei + 1;
        }
        fi = fi + 1;
    }
    return out;
}

#[needs(env, fs, mmio, net, rand, task, time)]
fn make_stage_state(src: str, toks: list) -> map {
    return {
        "src": src,
        "toks": toks,
        "pos": 0,
        "consts": [],
        "const_bytes": bytes_of(""),
        "funcs": [],
        "code": bytes_of(""),
        "slots": 0,
        "scopes": [],
        "globals": {},
        "uses": {},
        "loops": [],
        "diags": [],
        "sema_funcs": {},
        "sema_globals": {},
        "builtins": init_builtins(),
        "tscopes": [],
        "cur_ret": "",
        "has_return": false,
        "moved": {},
        "extern_funcs": {},
        "unsafe_depth": 0
    };
}

// ──────────────── build --lib：C ABI 静态库（ELF64 ET_REL + ar 归档） ────────────────
// 与 Stage 0 的 src/library.rs 对齐：导出函数按 SysV x86-64 ABI（rdi/rsi/rdx/rcx/r8/r9 传参，
// rax 返回），机器栈做表达式求值，局部变量走标准帧；只支持 int/bool 子集。

fn lib_align8(n: int) -> int {
    var v = n;
    while v % 8 != 0 { v = v + 1; }
    return v;
}

fn lib_align16(n: int) -> int {
    var v = n;
    while v % 16 != 0 { v = v + 1; }
    return v;
}

fn lib_out_path(in_path: str) -> str {
    if ends_with(in_path, ".ru") {
        return "" + slice(in_path, 0, len(in_path) - 3) + ".a";
    }
    return in_path + ".a";
}

fn lib_index_of(xs: list, name: str) -> int {
    var i = 0;
    while i < len(xs) {
        if get(xs, i) == name { return i; }
        i = i + 1;
    }
    return -1;
}

fn lib_name_index(emitted: list, name: str) -> int {
    var i = 0;
    while i < len(emitted) {
        if get(get(emitted, i), "name") == name { return i; }
        i = i + 1;
    }
    return -1;
}

fn lib_emit_function(program: map, fid: int, is_export: bool) -> map {
    let f = get(get(program, "funcs"), fid);
    let bytecode = get(f, "code");
    let consts = get(program, "consts");
    let locals = get(f, "locals");
    let params = get(f, "params");
    let name = get(f, "name");
    let code = bytes_of("");
    let frame = lib_align16(locals * 8);
    emit_bytes(code, [85, 72, 137, 229]);            // push rbp; mov rbp,rsp
    if frame > 0 { emit_bytes(code, [72, 129, 236]); write_integer(code, frame, 4); }
    let arg_store = [[72, 137, 189], [72, 137, 181], [72, 137, 149], [72, 137, 141], [76, 137, 133], [76, 137, 141]];
    var i = 0;
    while i < params && i < 6 {
        emit_bytes(code, get(arg_store, i));
        write_integer(code, -8 * (i + 1), 4);
        i = i + 1;
    }
    let address = [];
    let jumps = [];
    let calls = [];
    var pc = 0;
    while pc < len(bytecode) / 16 {
        push(address, len(code));
        let off = pc * 16;
        let op = get(bytecode, off);
        let a = read_operand(bytecode, off + 2, 2);
        let b = read_operand(bytecode, off + 4, 4);
        let c = read_operand(bytecode, off + 8, 4);
        if op == 0 || op == 37 || op == 38 || op == 39 { }
        else if op == 1 {
            let record = get(consts, b);
            let tag = get(record, "tag");
            if tag == 1 {
                emit_bytes(code, [72, 184]);
                write_integer(code, int(get(record, "bool")), 8);
            } else if tag == 0 {
                emit_bytes(code, [72, 184]);
                write_integer(code, get(record, "integer"), 8);
            } else {
                println("error: `build --lib` only supports int/bool constants in function `" + name + "`");
                exit(1);
            }
            push(code, 80);
        }
        else if op == 2 {
            emit_bytes(code, [72, 139, 133]);
            write_integer(code, -8 * (a + 1), 4);
            push(code, 80);
        }
        else if op == 3 {
            push(code, 88);
            emit_bytes(code, [72, 137, 133]);
            write_integer(code, -8 * (a + 1), 4);
        }
        else if op == 6 || op == 36 { push(code, 88); }
        else if op == 7 { push(code, 88); push(code, 80); push(code, 80); }
        else if op == 31 { emit_bytes(code, [72, 184]); write_integer(code, 1, 8); push(code, 80); }
        else if op == 32 || op == 33 { emit_bytes(code, [72, 184]); write_integer(code, 0, 8); push(code, 80); }
        else if op == 8 {
            emit_bytes(code, [65, 91, 65, 90, 77, 1, 218, 65, 82]);              // pop r11; pop r10; add r10,r11; push r10
        }
        else if op == 9 {
            emit_bytes(code, [65, 91, 65, 90, 77, 41, 218, 65, 82]);             // sub r10,r11
        }
        else if op == 10 {
            emit_bytes(code, [65, 91, 65, 90, 77, 15, 175, 211, 65, 82]);        // imul r10,r11
        }
        else if op == 11 {
            emit_bytes(code, [65, 91, 65, 90, 76, 137, 208, 72, 153, 73, 247, 251, 73, 137, 194, 65, 82]);
        }
        else if op == 12 {
            emit_bytes(code, [65, 91, 65, 90, 76, 137, 208, 72, 153, 73, 247, 251, 72, 137, 208, 80]);
        }
        else if op == 13 {
            emit_bytes(code, [65, 90, 73, 247, 218, 65, 82]);                    // pop r10; neg r10; push r10
        }
        else if op == 14 || op == 15 || op == 16 || op == 17 || op == 18 || op == 19 {
            emit_bytes(code, [65, 91, 65, 90, 77, 57, 218]);                      // pop r11; pop r10; cmp r10,r11
            if op == 14 { emit_bytes(code, [15, 148, 192]); }                     // sete al
            else if op == 15 { emit_bytes(code, [15, 149, 192]); }                // setne
            else if op == 16 { emit_bytes(code, [15, 156, 192]); }                // setl
            else if op == 17 { emit_bytes(code, [15, 158, 192]); }                // setle
            else if op == 18 { emit_bytes(code, [15, 159, 192]); }                // setg
            else { emit_bytes(code, [15, 157, 192]); }                            // setge
            emit_bytes(code, [15, 182, 192]);                                     // movzx eax, al
            push(code, 80);
        }
        else if op == 20 {
            emit_bytes(code, [65, 90, 77, 133, 210, 15, 148, 192, 15, 182, 192, 80]); // !x
        }
        else if op == 24 {
            emit_bytes(code, [233]);
            let pos = len(code);
            write_integer(code, 0, 4);
            push(jumps, [pos, b]);
        }
        else if op == 25 {
            emit_bytes(code, [65, 90, 77, 133, 210, 15, 132]);                    // pop r10; test r10,r10; je
            let pos = len(code);
            write_integer(code, 0, 4);
            push(jumps, [pos, b]);
        }
        else if op == 26 {
            emit_bytes(code, [65, 90, 77, 133, 210, 15, 133]);                    // jne
            let pos = len(code);
            write_integer(code, 0, 4);
            push(jumps, [pos, b]);
        }
        else if op == 27 {
            let cname = get(get(consts, b), "text");
            var ai = c - 1;
            while ai >= 0 {
                if ai == 0 { push(code, 95); }          // pop rdi
                else if ai == 1 { push(code, 94); }     // pop rsi
                else if ai == 2 { push(code, 90); }     // pop rdx
                else if ai == 3 { push(code, 89); }     // pop rcx
                else if ai == 4 { emit_bytes(code, [65, 88]); }
                else if ai == 5 { emit_bytes(code, [65, 89]); }
                else {
                    println("error: `build --lib` call to `" + cname + "` has too many arguments");
                    exit(1);
                }
                ai = ai - 1;
            }
            emit_bytes(code, [232]);
            let patch = len(code);
            write_integer(code, 0, 4);
            push(calls, [patch, cname]);
            push(code, 80);
        }
        else if op == 28 {
            push(code, 88);                         // pop rax
            if frame > 0 { emit_bytes(code, [72, 129, 196]); write_integer(code, frame, 4); }
            emit_bytes(code, [93, 195]);            // pop rbp; ret
        }
        else {
            println("error: `build --lib` does not support opcode " + str(op) + " in function `" + name + "` (only int/bool subset)");
            exit(1);
        }
        pc = pc + 1;
    }
    var ji = 0;
    while ji < len(jumps) {
        let pair = get(jumps, ji);
        let target_pc = get(pair, 1);
        if target_pc >= len(address) {
            println("error: jump target " + str(target_pc) + " out of range in `" + name + "`");
            exit(1);
        }
        patch_branch(code, get(pair, 0), get(address, target_pc));
        ji = ji + 1;
    }
    return {"name": name, "code": code, "calls": calls, "export": is_export};
}

fn lib_pad_to(buf: bytes, target: int) -> unit {
    while len(buf) < target { push(buf, 0); }
}

fn lib_section(out: bytes, name: int, ty: int, flags: int, off: int, size: int, link: int, info: int, align: int, entsize: int) -> unit {
    push_u32(out, name);
    push_u32(out, ty);
    push_u32(out, flags);
    push_u32(out, 0);
    push_u32(out, 0); push_u32(out, 0);
    push_i64(out, off);
    push_i64(out, size);
    push_u32(out, link);
    push_u32(out, info);
    push_i64(out, align);
    push_i64(out, entsize);
}

fn lib_elf64_object(text: bytes, syms: list) -> bytes {
    let strtab = bytes_of("");
    push(strtab, 0);
    let name_offsets = [];
    var i = 0;
    while i < len(syms) {
        push(name_offsets, len(strtab));
        append_bytes(strtab, bytes_of(get(get(syms, i), "name")));
        push(strtab, 0);
        i = i + 1;
    }
    let symtab = bytes_of("");
    i = 0;
    while i < 24 { push(symtab, 0); i = i + 1; }
    var first_global = 0;
    i = 0;
    while i < len(syms) {
        let s = get(syms, i);
        if get(s, "glob") && first_global == 0 { first_global = i + 1; }
        push_u32(symtab, get(name_offsets, i));
        if get(s, "glob") { push(symtab, 18); } else { push(symtab, 2); }
        push(symtab, 0);
        push_u16(symtab, 1);
        push_i64(symtab, get(s, "value"));
        push_i64(symtab, get(s, "size"));
        i = i + 1;
    }
    let shstr = bytes_of("");
    push(shstr, 0);
    let n_text = len(shstr); append_bytes(shstr, bytes_of(".text")); push(shstr, 0);
    let n_symtab = len(shstr); append_bytes(shstr, bytes_of(".symtab")); push(shstr, 0);
    let n_strtab = len(shstr); append_bytes(shstr, bytes_of(".strtab")); push(shstr, 0);
    let n_shstrtab = len(shstr); append_bytes(shstr, bytes_of(".shstrtab")); push(shstr, 0);

    let text_off = 64;
    let symtab_off = lib_align8(text_off + len(text));
    let strtab_off = symtab_off + len(symtab);
    let shstrtab_off = strtab_off + len(strtab);
    let shoff = lib_align8(shstrtab_off + len(shstr));

    let out = bytes_of("");
    emit_bytes(out, [127, 69, 76, 70, 2, 1, 1, 0]);
    i = 0;
    while i < 8 { push(out, 0); i = i + 1; }
    push_u16(out, 1);        // e_type = ET_REL
    push_u16(out, 62);       // e_machine = x86-64
    push_u32(out, 1);        // e_version
    push_i64(out, 0);        // e_entry
    push_i64(out, 0);        // e_phoff
    push_i64(out, shoff);    // e_shoff
    push_u32(out, 0);        // e_flags
    push_u16(out, 64);       // e_ehsize
    push_u16(out, 0);        // e_phentsize
    push_u16(out, 0);        // e_phnum
    push_u16(out, 64);       // e_shentsize
    push_u16(out, 5);        // e_shnum
    push_u16(out, 4);        // e_shstrndx
    lib_pad_to(out, text_off);
    append_bytes(out, text);
    lib_pad_to(out, symtab_off);
    append_bytes(out, symtab);
    append_bytes(out, strtab);
    append_bytes(out, shstr);
    lib_pad_to(out, shoff);
    i = 0;
    while i < 64 { push(out, 0); i = i + 1; }
    lib_section(out, n_text, 1, 6, text_off, len(text), 0, 0, 16, 0);
    lib_section(out, n_symtab, 2, 0, symtab_off, len(symtab), 3, first_global, 8, 24);
    lib_section(out, n_strtab, 3, 0, strtab_off, len(strtab), 0, 0, 1, 0);
    lib_section(out, n_shstrtab, 3, 0, shstrtab_off, len(shstr), 0, 0, 1, 0);
    return out;
}

fn lib_ar_field(out: bytes, text: str, width: int) -> unit {
    append_bytes(out, bytes_of(text));
    var i = len(text);
    while i < width { push(out, 32); i = i + 1; }
}

fn lib_ar_archive(member: str, data: bytes) -> bytes {
    let out = bytes_of("!<arch>\n");
    lib_ar_field(out, member + "/", 16);
    lib_ar_field(out, "0", 12);
    lib_ar_field(out, "0", 6);
    lib_ar_field(out, "0", 6);
    lib_ar_field(out, "100644", 8);
    lib_ar_field(out, str(len(data)), 10);
    push(out, 96);
    push(out, 10);
    append_bytes(out, data);
    if len(data) % 2 == 1 { push(out, 10); }
    return out;
}

#[needs(fs)]
fn build_static_lib(st: map, out_path: str) -> unit {
    let items = scan_top_items(st);
    let exports = [];
    var i = 0;
    while i < len(items) {
        let it = get(items, i);
        if get(it, "kind") == "fn" && get(it, "attr") == "export" { push(exports, get(it, "name")); }
        i = i + 1;
    }
    if len(exports) == 0 {
        println("error: no functions marked with `#[export]` (add `#[export]` above the functions you want to export)");
        exit(1);
    }
    let program = decode_program(serialize_bytecode(st));
    let funcs = get(program, "funcs");
    let emitted = [];
    i = 0;
    while i < len(funcs) {
        let fname = get(get(funcs, i), "name");
        if fname != "main" {
            push(emitted, lib_emit_function(program, i, lib_index_of(exports, fname) >= 0));
        }
        i = i + 1;
    }
    let text = bytes_of("");
    let offsets = [];
    i = 0;
    while i < len(emitted) {
        let e = get(emitted, i);
        let off = lib_align16(len(text));
        lib_pad_to(text, off);
        push(offsets, off);
        append_bytes(text, get(e, "code"));
        i = i + 1;
    }
    i = 0;
    while i < len(emitted) {
        let e = get(emitted, i);
        let cs = get(e, "calls");
        var ci = 0;
        while ci < len(cs) {
            let pair = get(cs, ci);
            let cname = get(pair, 1);
            let ti = lib_name_index(emitted, cname);
            if ti < 0 {
                println("error: function `" + get(e, "name") + "` calls unknown function `" + cname + "`");
                exit(1);
            }
            patch_branch(text, get(offsets, i) + get(pair, 0), get(offsets, ti));
            ci = ci + 1;
        }
        i = i + 1;
    }
    let syms = [];
    i = 0;
    while i < len(emitted) {
        let e = get(emitted, i);
        if !get(e, "export") {
            push(syms, {"name": get(e, "name"), "glob": false, "value": get(offsets, i), "size": len(get(e, "code"))});
        }
        i = i + 1;
    }
    i = 0;
    while i < len(emitted) {
        let e = get(emitted, i);
        if get(e, "export") {
            push(syms, {"name": get(e, "name"), "glob": true, "value": get(offsets, i), "size": len(get(e, "code"))});
        }
        i = i + 1;
    }
    let obj = lib_elf64_object(text, syms);
    let archive = lib_ar_archive("lib.o", obj);
    write_bytes(out_path, archive);
    println("built " + out_path + " (" + str(len(exports)) + " exported functions, " + str(len(archive)) + " bytes, C ABI static library)");
}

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

#[needs(fs)]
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

#[needs(fs)]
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

#[needs(fs, rand)]
fn cmd_keygen(argv: list) -> unit {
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

#[needs(fs)]
fn cmd_sign(argv: list) -> unit {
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

#[needs(fs)]
fn cmd_verify(argv: list) -> unit {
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
/// `ruc doc`：从 `///` 文档注释生成文档（Markdown / JSON），与 Stage 0 对齐。
fn doc_basename(path: str) -> str {
    var i = len(path) - 1;
    while i >= 0 {
        let c = slice(path, i, i + 1);
        if c == "/" || c == "\\" { return slice(path, i + 1, len(path)); }
        i = i - 1;
    }
    return path;
}

fn doc_signature_of(line: str, stop: str) -> str {
    let idx = find(line, stop);
    if idx < 0 { return trim(line); }
    return trim(slice(line, 0, idx));
}

fn doc_decl_name(sig: str, kind: str) -> str {
    var rest = sig;
    if kind == "fn" { rest = slice(sig, 3, len(sig)); }
    else if kind == "let" { rest = slice(sig, 4, len(sig)); }
    else if kind == "var" { rest = slice(sig, 4, len(sig)); }
    rest = trim(rest);
    let cs = chars(rest);
    var end = len(cs);
    var i = 0;
    while i < len(cs) {
        let c = str(get(cs, i));
        if c == "(" || c == ":" || c == " " || c == "=" { end = i; break; }
        i = i + 1;
    }
    return trim(slice(rest, 0, end));
}

#[needs(fs)]
fn cmd_doc(argv: list) -> unit {
    var want_json = false;
    var path = "";
    var i = 1;
    while i < len(argv) {
        let a = str(get(argv, i));
        if a == "--json" { want_json = true; }
        else if path == "" { path = a; }
        i = i + 1;
    }
    if path == "" {
        println("usage: ruc doc [--json] <file.ru>");
        exit(1);
    }
    let src = read_file(path);
    let lines = split(src, "\n");
    let kinds = [];
    let names = [];
    let sigs = [];
    let doc_lines = [];
    let line_nos = [];
    var pending = [];
    var is_test = false;
    var li = 0;
    while li < len(lines) {
        let trimmed = trim(str(get(lines, li)));
        if starts_with(trimmed, "///") {
            var rest = slice(trimmed, 3, len(trimmed));
            if starts_with(rest, " ") { rest = slice(rest, 1, len(rest)); }
            push(pending, rest);
            li = li + 1;
            continue;
        }
        if trimmed == "" {
            pending = [];
            is_test = false;
            li = li + 1;
            continue;
        }
        if starts_with(trimmed, "#[") {
            if starts_with(trimmed, "#[test]") { is_test = true; }
            li = li + 1;
            continue;
        }
        if len(pending) == 0 {
            is_test = false;
            li = li + 1;
            continue;
        }
        var kind = "";
        var sig = "";
        if starts_with(trimmed, "fn ") {
            kind = "fn";
            sig = doc_signature_of(trimmed, "{");
        } else if starts_with(trimmed, "let ") {
            kind = "let";
            sig = doc_signature_of(trimmed, "=");
        } else if starts_with(trimmed, "var ") {
            kind = "var";
            sig = doc_signature_of(trimmed, "=");
        } else {
            pending = [];
            is_test = false;
            li = li + 1;
            continue;
        }
        if is_test { push(kinds, "test"); } else { push(kinds, kind); }
        push(names, doc_decl_name(sig, kind));
        push(sigs, sig);
        push(doc_lines, pending);
        push(line_nos, li + 1);
        pending = [];
        is_test = false;
        li = li + 1;
    }
    if want_json {
        var js = "[\n";
        var ii = 0;
        while ii < len(sigs) {
            let ds = get(doc_lines, ii);
            var djson = "";
            var di = 0;
            while di < len(ds) {
                if di > 0 { djson = djson + ", "; }
                djson = djson + json_escape(str(get(ds, di)));
                di = di + 1;
            }
            js = js + "  {\"line\": " + str(get(line_nos, ii)) + ", \"kind\": " + json_escape(str(get(kinds, ii))) + ", \"name\": " + json_escape(str(get(names, ii))) + ", \"signature\": " + json_escape(str(get(sigs, ii))) + ", \"doc\": [" + djson + "]}";
            if ii + 1 < len(sigs) { js = js + ","; }
            js = js + "\n";
            ii = ii + 1;
        }
        js = js + "]\n";
        print(js);
        return;
    }
    let title = doc_basename(path);
    var out = "# " + title + "\n";
    var mi = 0;
    while mi < len(sigs) {
        out = out + "\n## " + str(get(sigs, mi)) + "\n\n";
        let md = get(doc_lines, mi);
        var mj = 0;
        while mj < len(md) {
            out = out + str(get(md, mj)) + "\n";
            mj = mj + 1;
        }
        mi = mi + 1;
    }
    print(out);
}

/// 诊断错误码解释表（与 Stage 0 `src/diag.rs` 的 DIAGNOSTICS 同步）。
fn diag_table() -> list {
    return [
        {"code": "L001", "cat": "lexer", "help": "block comments can nest at most 64 levels", "fix": "reduce nesting depth"},
        {"code": "L002", "cat": "lexer", "help": "every `/*` needs a matching `*/`", "fix": "close the block comment with `*/`"},
        {"code": "L003", "cat": "lexer", "help": "string literals are single-line", "fix": "use `\\n` for a newline"},
        {"code": "L004", "cat": "lexer", "help": "an escape sequence is `\\` followed by a character", "fix": "complete or remove the trailing backslash"},
        {"code": "L005", "cat": "lexer", "help": "Unicode escapes use `\\u{hex}`", "fix": "write `\\u{1F600}` style escapes"},
        {"code": "L006", "cat": "lexer", "help": "Unicode escapes use `\\u{hex}`", "fix": "add the closing `}`"},
        {"code": "L007", "cat": "lexer", "help": "the hex digits are not a valid code point", "fix": "use hex digits only"},
        {"code": "L008", "cat": "lexer", "help": "the value is not a valid Unicode scalar value", "fix": "use a legal code point"},
        {"code": "L009", "cat": "lexer", "help": "supported escapes: \\n \\t \\r \\0 \\\" \\\\ \\u{...}", "fix": "use a supported escape"},
        {"code": "L010", "cat": "lexer", "help": "every string literal needs a closing quote", "fix": "add the closing `\"`"},
        {"code": "L011", "cat": "lexer", "help": "character literals only support simple escapes", "fix": "use `'a'` or a supported escape"},
        {"code": "L012", "cat": "lexer", "help": "character literals hold a single character", "fix": "use `'a'` or a string literal"},
        {"code": "L013", "cat": "lexer", "help": "attributes use `#[name]`", "fix": "close the attribute with `]`"},
        {"code": "L014", "cat": "lexer", "help": "integer literals need at least one digit", "fix": "add digits after the prefix"},
        {"code": "L015", "cat": "lexer", "help": "integers are signed 64-bit", "fix": "use a value within the i64 range"},
        {"code": "L016", "cat": "lexer", "help": "rulang has `int` only", "fix": "use integers or ratios"},
        {"code": "L017", "cat": "lexer", "help": "the character is not part of the language", "fix": "remove or replace the character"},
        {"code": "P007", "cat": "parser", "help": "an expression was expected here", "fix": "supply a valid expression"},
        {"code": "P002", "cat": "parser", "help": "only `#[test]` is supported", "fix": "use `#[test]` or remove the attribute"},
        {"code": "P003", "cat": "parser", "help": "`let` bindings always need an initializer", "fix": "write `let x = initial_value;`"},
        {"code": "P004", "cat": "parser", "help": "assignment targets must be a variable or an index", "fix": "assign to `x` or `a[i]`"},
        {"code": "P005", "cat": "parser", "help": "the integer literal does not fit in i64", "fix": "use a smaller value"},
        {"code": "P006", "cat": "parser", "help": "module paths are only valid as call callees", "fix": "call it as `module::function(...)`"},
        {"code": "P001", "cat": "parser", "help": "the parser expected a specific token here", "fix": "check the missing punctuation or keyword"},
        {"code": "S001", "cat": "semantic", "help": "the `use` path is not a known std module", "fix": "see `ruc spec` for the module list"},
        {"code": "S002", "cat": "semantic", "help": "top-level globals must be unique", "fix": "rename one of the globals"},
        {"code": "S005", "cat": "semantic", "help": "parameter types must be known types", "fix": "use a valid type name"},
        {"code": "S006", "cat": "semantic", "help": "return types must be known types", "fix": "use a valid type name"},
        {"code": "S008", "cat": "semantic", "help": "capabilities must be declared in `needs`", "fix": "use one of the listed capability names"},
        {"code": "S009", "cat": "semantic", "help": "a function with a return type must return a value", "fix": "add a `return` statement"},
        {"code": "S004", "cat": "semantic", "help": "functions are identified by name", "fix": "rename the duplicate function"},
        {"code": "S007", "cat": "semantic", "help": "the initializer type does not match the annotation", "fix": "fix the annotation or the initializer"},
        {"code": "S003", "cat": "semantic", "help": "the type name is not part of the language", "fix": "use `ruc spec` to list valid types"},
        {"code": "S010", "cat": "semantic", "help": "the annotated type and the initializer disagree", "fix": "fix the annotation or the initializer"},
        {"code": "S011", "cat": "semantic", "help": "the assigned value has the wrong type", "fix": "assign a value of the target type"},
        {"code": "S012", "cat": "semantic", "help": "`for` works on list/str/bytes/map", "fix": "iterate over a supported container"},
        {"code": "S013", "cat": "semantic", "help": "the returned expression has the wrong type", "fix": "return a value of the declared type"},
        {"code": "S014", "cat": "semantic", "help": "the expression has a different type", "fix": "coerce explicitly (str()/int()/bool())"},
        {"code": "S015", "cat": "semantic", "help": "`?` only works on option/result values", "fix": "use `?` on an option or result"},
        {"code": "S016", "cat": "semantic", "help": "owned values (list/map/bytes) move on assignment", "fix": "call `clone()` to make an independent copy"},
        {"code": "S017", "cat": "semantic", "help": "the variable is not in scope", "fix": "declare it with `let`/`var` or fix the name"},
        {"code": "S018", "cat": "semantic", "help": "the call has the wrong number of arguments", "fix": "match the function signature"},
        {"code": "S019", "cat": "semantic", "help": "the built-in has a fixed arity", "fix": "pass the expected number of arguments"},
        {"code": "S020", "cat": "semantic", "help": "the callee is not defined", "fix": "define the function or check the name"},
        {"code": "S021", "cat": "semantic", "help": "the literal does not fit in the target integer type", "fix": "use a value in range"},
        {"code": "S022", "cat": "semantic", "help": "fixed-size array literal has the wrong element count", "fix": "match the declared length"},
        {"code": "S023", "cat": "semantic", "help": "extern functions are the raw FFI layer and may only be called inside `unsafe { ... }`", "fix": "wrap the call in an `unsafe { ... }` block"},
        {"code": "L999", "cat": "lexer", "help": "unclassified lexer diagnostic", "fix": ""},
        {"code": "P999", "cat": "parser", "help": "unclassified parser diagnostic", "fix": ""},
        {"code": "S999", "cat": "semantic", "help": "unclassified semantic diagnostic", "fix": ""},
    ];
}


fn cmd_explain(argv: list) -> unit {
    if len(argv) < 2 {
        println("usage: ruc explain <code>");
        exit(1);
    }
    let given = str(get(argv, 1));
    let code = upper(given);
    let table = diag_table();
    var i = 0;
    while i < len(table) {
        let it = get(table, i);
        if get(it, "code") == code {
            println(get(it, "code") + " (" + get(it, "cat") + ")");
            println("  help: " + get(it, "help"));
            let fx = get(it, "fix");
            if fx != "" { println("  fix:  " + fx); }
            return;
        }
        i = i + 1;
    }
    println("error: unknown diagnostic code `" + given + "`; run `ruc spec --json` to list codes");
    exit(1);
}

fn pad_to(s: str, width: int) -> str {
    var out = s;
    while len(out) < width { out = out + " "; }
    return out;
}

/// 运行本编译器的宿主机目标名（`targets` 展示用；目前只产出 linux 种子）。
#[needs(env)]
fn host_target_name() -> str {
    let c = std::env::cwd();
    if len(c) > 1 && slice(c, 1, 2) == ":" { return "windows-x86_64"; }
    return "linux-x86_64";
}

/// `ruc targets [--json]`：本编译器当前可产出的原生目标（linux-x86_64 / linux-aarch64）。

#[needs(env)]
fn cmd_targets(argv: list) -> unit {
    var want_json = false;
    var i = 1;
    while i < len(argv) {
        if str(get(argv, i)) == "--json" { want_json = true; }
        i = i + 1;
    }
    let host = host_target_name();
    if want_json {
        print("{\"host\":\"" + host + "\",\"targets\":[{\"name\":\"linux-x86_64\",\"arch\":\"x86_64\",\"format\":\"ELF64\",\"os\":\"linux\"},{\"name\":\"linux-aarch64\",\"arch\":\"aarch64\",\"format\":\"ELF64\",\"os\":\"linux\"}],\"cpu_levels\":[{\"name\":\"x86-64\",\"arch\":\"x86_64\",\"features\":[\"sse2\"]},{\"name\":\"x86-64-v2\",\"arch\":\"x86_64\",\"features\":[\"sse2\",\"sse4_2\",\"popcnt\"]},{\"name\":\"x86-64-v3\",\"arch\":\"x86_64\",\"features\":[\"sse2\",\"sse4_2\",\"popcnt\",\"avx\",\"avx2\",\"bmi2\"]},{\"name\":\"armv8-a\",\"arch\":\"aarch64\",\"features\":[\"neon\"]},{\"name\":\"armv8.2-a\",\"arch\":\"aarch64\",\"features\":[\"neon\",\"lse\"]}]}\n");
        return;
    }
    println("native targets (host: " + host + ")");
    println("");
    println("  " + pad_to("target", 22) + " " + pad_to("arch", 8) + " " + pad_to("format", 8) + " os");
    println("  " + pad_to("linux-x86_64", 22) + " " + pad_to("x86_64", 8) + " " + pad_to("ELF64", 8) + " linux");
    println("  " + pad_to("linux-aarch64", 22) + " " + pad_to("aarch64", 8) + " " + pad_to("ELF64", 8) + " linux");
    println("");
    println("build with: ruc build --native --target <target> <file.ru> [-o out]");
}

fn ar_le16(b: bytes, p: int) -> int {
    return get(b, p) + get(b, p + 1) * 256;
}

fn ar_le32(b: bytes, p: int) -> int {
    return ar_le16(b, p) + ar_le16(b, p + 2) * 65536;
}

fn ar_le64(b: bytes, p: int) -> int {
    return ar_le32(b, p) + ar_le32(b, p + 4) * 4294967296;
}

fn ar_str_trim(b: bytes, lo: int, hi: int) -> str {
    return trim(text_of(bytes_slice(b, lo, hi - lo)));
}

fn ar_int_trim(s: str) -> int {
    return int(trim(s));
}

/// 解析 ar 归档成员（跳过符号索引 `//` 与 `/`），返回 [{name, size, data}]。
fn ar_parse_members(bytes: bytes) -> list {
    let members = [];
    if len(bytes) < 8 {
        println("error: not an ar archive (missing `!<arch>` magic)");
        exit(1);
    }
    if text_of(bytes_slice(bytes, 0, 8)) != "!<arch>\n" {
        println("error: not an ar archive (missing `!<arch>` magic)");
        exit(1);
    }
    var long_names = bytes_of("");
    var pos = 8;
    while pos + 60 <= len(bytes) {
        if get(bytes, pos + 58) != 96 || get(bytes, pos + 59) != 10 {
            println("error: malformed ar header at offset " + str(pos));
            exit(1);
        }
        let raw_name = ar_str_trim(bytes, pos, pos + 16);
        let size = ar_int_trim(text_of(bytes_slice(bytes, pos + 48, 10)));
        let data_start = pos + 60;
        if data_start + size > len(bytes) {
            println("error: truncated ar member");
            exit(1);
        }
        if raw_name == "//" {
            long_names = bytes_slice(bytes, data_start, size);
        } else if raw_name == "/" || raw_name == "/SYM64/" {
            // 归档符号索引：跳过
        } else if starts_with(raw_name, "/") {
            let off = int(slice(raw_name, 1, len(raw_name)));
            var end = off;
            while end < len(long_names) && get(long_names, end) != 10 && get(long_names, end) != 47 { end = end + 1; }
            let name = text_of(bytes_slice(long_names, off, end - off));
            push(members, {"name": name, "size": size, "data": bytes_slice(bytes, data_start, size)});
        } else {
            var name = raw_name;
            if ends_with(name, "/") { name = slice(name, 0, len(name) - 1); }
            if name != "" {
                push(members, {"name": name, "size": size, "data": bytes_slice(bytes, data_start, size)});
            }
        }
        pos = data_start + size;
        if size % 2 == 1 { pos = pos + 1; }
    }
    return members;
}

/// 读取 ELF64 可重定位对象（ET_REL）的全局符号；非 ELF 返回空表。
fn ar_elf_symbols(data: bytes) -> list {
    let syms = [];
    if len(data) < 64 { return syms; }
    if get(data, 0) != 127 || get(data, 1) != 69 || get(data, 2) != 76 || get(data, 3) != 70 { return syms; }
    if get(data, 4) != 2 { return syms; }
    let e_shoff = ar_le64(data, 0x28);
    let e_shentsize = ar_le16(data, 0x3A);
    let e_shnum = ar_le16(data, 0x3C);
    var sym_off = -1;
    var sym_size = 0;
    var str_idx = 0;
    var entsize = 0;
    var i = 0;
    while i < e_shnum {
        let sh = e_shoff + i * e_shentsize;
        if sh + 64 > len(data) { break; }
        if ar_le32(data, sh + 4) == 2 {
            sym_off = ar_le64(data, sh + 24);
            sym_size = ar_le64(data, sh + 32);
            str_idx = ar_le32(data, sh + 40);
            entsize = ar_le64(data, sh + 56);
            break;
        }
        i = i + 1;
    }
    if sym_off < 0 || entsize < 24 || str_idx >= e_shnum { return syms; }
    let str_sh = e_shoff + str_idx * e_shentsize;
    let str_off = ar_le64(data, str_sh + 24);
    let str_size = ar_le64(data, str_sh + 32);
    var p = sym_off;
    while p + 24 <= sym_off + sym_size && p + 24 <= len(data) {
        let st_name = ar_le32(data, p);
        let st_info = get(data, p + 4);
        let st_shndx = ar_le16(data, p + 6);
        let bind = st_info / 16;
        let kind = st_info % 16;
        if bind != 0 && st_name < str_size {
            var end = st_name;
            while end < str_size && get(data, str_off + end) != 0 { end = end + 1; }
            let name = text_of(bytes_slice(data, str_off + st_name, end - st_name));
            if name != "" {
                var ks = "other";
                if kind == 2 { ks = "func"; }
                else if kind == 1 { ks = "object"; }
                push(syms, {"name": name, "kind": ks, "defined": st_shndx != 0});
            }
        }
        p = p + entsize;
    }
    return syms;
}

fn ar_json_esc(s: str) -> str {
    return replace(replace(s, "\\", "\\\\"), "\"", "\\\"");
}

/// `ruc ar <file.a> [--json]`：列出静态归档的成员与符号（与 Stage 0 对齐）。
#[needs(fs)]
fn cmd_ar(argv: list) -> unit {
    var want_json = false;
    var file = "";
    var i = 1;
    while i < len(argv) {
        let a = str(get(argv, i));
        if a == "--json" { want_json = true; }
        else if starts_with(a, "-") {
            println("error: unknown ar option `" + a + "`");
            exit(1);
        } else { file = a; }
        i = i + 1;
    }
    if file == "" {
        println("usage: ruc ar <file.a> [--json]");
        exit(1);
    }
    let bytes = std::fs::read_bytes(file);
    let members = ar_parse_members(bytes);
    if want_json {
        var js = "{\"archive\":\"" + ar_json_esc(file) + "\",\"members\":[";
        var mi = 0;
        while mi < len(members) {
            if mi > 0 { js = js + ","; }
            let m = get(members, mi);
            let syms = ar_elf_symbols(get(m, "data"));
            js = js + "{\"member\":\"" + ar_json_esc(get(m, "name")) + "\",\"size\":" + str(get(m, "size")) + ",\"symbols\":[";
            var si = 0;
            while si < len(syms) {
                if si > 0 { js = js + ","; }
                let s = get(syms, si);
                var defined = "false";
                if get(s, "defined") { defined = "true"; }
                js = js + "{\"name\":\"" + ar_json_esc(get(s, "name")) + "\",\"kind\":\"" + get(s, "kind") + "\",\"defined\":" + defined + "}";
                si = si + 1;
            }
            js = js + "]}";
            mi = mi + 1;
        }
        js = js + "]}";
        println(js);
        return;
    }
    var defined_count = 0;
    var undefined_count = 0;
    var mi2 = 0;
    while mi2 < len(members) {
        let m = get(members, mi2);
        let syms = ar_elf_symbols(get(m, "data"));
        println("member " + get(m, "name") + " (" + str(get(m, "size")) + " bytes, " + str(len(syms)) + " symbols)");
        var si = 0;
        while si < len(syms) {
            let s = get(syms, si);
            var mark = "U";
            if get(s, "defined") { mark = "T"; defined_count = defined_count + 1; }
            else { undefined_count = undefined_count + 1; }
            println("  " + mark + " " + get(s, "kind") + " " + get(s, "name"));
            si = si + 1;
        }
        mi2 = mi2 + 1;
    }
    println("symbols: " + str(defined_count) + " defined / " + str(undefined_count) + " undefined");
}
/// `ruc spec [--json]`：语言规范（与 Stage 0 `src/spec.rs` 逐字节一致）。

#[needs(env, fs, mmio, net, process, rand, task, time)]
fn spec_chunks() -> list {
    return [
        "{\n  \"language\": \"rulang\",\n  \"edition\": \"ru0.1\",\n  \"file_extension\": \".ru\",\n  \"bytecode_magic\": \"RUBC0001\",\n  \"entry\": \"main\",\n  \"keywords\": [\"fn\", \"let\", \"var\", \"if\", \"else\", \"while\", \"for\", \"in\", \"return\", \"break\", \"continue\", \"use\", \"needs\", \"true\", \"false\"],\n  \"types\": [\"int\", \"i8\", \"i16\", \"i32\", \"i64\", \"u8\", \"u16\", \"u32\", \"u64\", \"bool\", \"str\", \"bytes\", \"list\", \"map\", \"unit\", \"any\", \"option\", \"result\", \"fn\"],\n  \"effects\": [\"std::io\", \"std::fs\", \"std::str\", \"std::bytes\", \"std::math\", \"std::rand\", \"std::testing\", \"std::hash\", \"std::encoding\", \"std::json\", \"std::time\", \"std::env\", \"std::net\", \"std::task\", \"std::assert\", \"std::mmio\", \"std::option\", \"std::result\", \"std::atomic\", \"std::path\", \"std::process\", \"std::regex\"],\n  \"operators\": [\"::\", \"..\", \"==\", \"!=\", \"<=\", \">=\", \"&&\", \"||\", \"+\", \"-\", \"*\", \"/\", \"%\", \"<\", \">\", \"=\", \"!\", \"(\", \")\", \"{\", \"}\", \"[\", \"]\", \",\", \":\", \".\"],\n  \"diagnostic_categories\": [\"lexer\", \"parser\", \"semantic\", \"runtime\"],\n  \"builtins\": [\n",
        "    {\"name\": \"abs\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"append_file\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"args\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"assert\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"base64_decode\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"base64_encode\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"bool\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"bytes_of\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"chars\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"chr\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"clamp\", \"min_args\": 3, \"max_args\": 3},\n    {\"name\": \"clone\", \"min_args\": 1, \"max_args\": 1},\n",
        "    {\"name\": \"concat\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"contains\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"count\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"cstr\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"cwd\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"del\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"ends_with\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"env_get\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"env_set\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"eprint\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"eprintln\", \"min_args\": 0, \"max_args\": null},\n    {\"name\": \"err\", \"min_args\": 1, \"max_args\": 1},\n",
        "    {\"name\": \"exit\", \"min_args\": 0, \"max_args\": 1},\n    {\"name\": \"file_exists\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"find\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"flush\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"fnv1a\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"format\", \"min_args\": 1, \"max_args\": null},\n    {\"name\": \"format_local\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"format_utc\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"free\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"gcd\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"get\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"has\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"hex_decode\", \"min_args\": 1, \"max_args\": 1},\n",
        "    {\"name\": \"hex_encode\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"http_get\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"http_post\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"i16\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"i32\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"i64\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"i8\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"index_of\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"input\", \"min_args\": 0, \"max_args\": 1},\n    {\"name\": \"insert\", \"min_args\": 3, \"max_args\": 3},\n    {\"name\": \"int\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"is_dir\", \"min_args\": 1, \"max_args\": 1},\n",
        "    {\"name\": \"is_err\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"is_none\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"is_ok\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"is_some\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"items\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"join\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"json_parse\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"json_stringify\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"keys\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"len\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"lines\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"list_dir\", \"min_args\": 1, \"max_args\": 1},\n",
        "    {\"name\": \"list_max\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"list_min\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"lower\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"malloc\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"max\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"merge\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"min\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"mkdir\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"mmio_barrier\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"mmio_read16\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"mmio_read32\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"mmio_read64\", \"min_args\": 1, \"max_args\": 1},\n",
        "    {\"name\": \"mmio_read8\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"mmio_write16\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"mmio_write32\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"mmio_write64\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"mmio_write8\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"none\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"now_ms\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"now_sec\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"null_ptr\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"ok\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"ord\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"pad_left\", \"min_args\": 2, \"max_args\": 3},\n",
        "    {\"name\": \"pad_right\", \"min_args\": 2, \"max_args\": 3},\n    {\"name\": \"panic\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"parse_utc\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"pick\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"pop\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"pow\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"print\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"println\", \"min_args\": 0, \"max_args\": null},\n    {\"name\": \"ptr_read_u16\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"ptr_read_u32\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"ptr_read_u64\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"ptr_read_u8\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"ptr_write_u16\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"ptr_write_u32\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"ptr_write_u64\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"ptr_write_u8\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"push\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"rand_bytes\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"rand_int\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"read_exact\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"read_file\", \"min_args\": 1, \"max_args\": 1},\n",
        "    {\"name\": \"read_line\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"remove_at\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"remove_file\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"repeat\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"replace\", \"min_args\": 3, \"max_args\": 3},\n    {\"name\": \"reverse\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"set\", \"min_args\": 3, \"max_args\": 3},\n    {\"name\": \"sha256\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"shuffle\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"sleep_ms\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"slice\", \"min_args\": 3, \"max_args\": 3},\n    {\"name\": \"some\", \"min_args\": 1, \"max_args\": 1},\n",
        "    {\"name\": \"sort\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"split\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"split_whitespace\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"sqrt\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"starts_with\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::assert::eq\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::assert::fail\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::assert::that\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::atomic::compare_exchange\", \"min_args\": 3, \"max_args\": 3},\n    {\"name\": \"std::atomic::fence\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"std::atomic::fetch_add\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::atomic::load\", \"min_args\": 1, \"max_args\": 1},\n",
        "    {\"name\": \"std::atomic::new\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::atomic::store\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::bytes::concat\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::bytes::from_str\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::bytes::get\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::bytes::push\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::bytes::set\", \"min_args\": 3, \"max_args\": 3},\n    {\"name\": \"std::bytes::slice\", \"min_args\": 3, \"max_args\": 3},\n    {\"name\": \"std::bytes::to_str\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::clone\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::concat\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::core::cstr\", \"min_args\": 1, \"max_args\": 1},\n",
        "    {\"name\": \"std::core::del\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::core::format\", \"min_args\": 1, \"max_args\": null},\n    {\"name\": \"std::core::free\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::get\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::core::has\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::core::index_of\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::core::insert\", \"min_args\": 3, \"max_args\": 3},\n    {\"name\": \"std::core::items\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::keys\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::list_max\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::list_min\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::malloc\", \"min_args\": 1, \"max_args\": 1},\n",
        "    {\"name\": \"std::core::merge\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::core::null_ptr\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"std::core::panic\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::pop\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::ptr_read_u16\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::ptr_read_u32\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::ptr_read_u64\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::ptr_read_u8\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::ptr_write_u16\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::core::ptr_write_u32\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::core::ptr_write_u64\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::core::ptr_write_u8\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::core::push\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::core::remove_at\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::core::reverse\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::set\", \"min_args\": 3, \"max_args\": 3},\n    {\"name\": \"std::core::slice\", \"min_args\": 3, \"max_args\": 3},\n    {\"name\": \"std::core::sort\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::sum\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::to_bool\", \"min_args\": 1, \"max_args\": 1},\n",
        "    {\"name\": \"std::core::to_i16\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::to_i32\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::to_i64\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::to_i8\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::to_int\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::to_str\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::to_u16\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::to_u32\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::to_u64\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::to_u8\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::type_of\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::core::values\", \"min_args\": 1, \"max_args\": 1},\n",
        "    {\"name\": \"std::encoding::base64_decode\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::encoding::base64_encode\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::encoding::hex_decode\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::encoding::hex_encode\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::encoding::url_decode\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::encoding::url_encode\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::encoding::utf16_decode\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::encoding::utf16_encode\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::env::all\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"std::env::cwd\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"std::env::get\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::env::set\", \"min_args\": 2, \"max_args\": 2},\n",
        "    {\"name\": \"std::fs::append_file\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::fs::close\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::fs::copy\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::fs::exists\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::fs::is_dir\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::fs::list_dir\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::fs::metadata\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::fs::mkdir\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::fs::open\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::fs::read_all\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::fs::read_bytes\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::fs::read_file\", \"min_args\": 1, \"max_args\": 1},\n",
        "    {\"name\": \"std::fs::read_line\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::fs::remove\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::fs::rename\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::fs::write\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::fs::write_bytes\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::fs::write_file\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::hash::fnv1a\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::hash::sha256\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::io::args\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"std::io::eprint\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::io::eprintln\", \"min_args\": 0, \"max_args\": null},\n    {\"name\": \"std::io::exit\", \"min_args\": 0, \"max_args\": 1},\n",
        "    {\"name\": \"std::io::flush\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"std::io::input\", \"min_args\": 0, \"max_args\": 1},\n    {\"name\": \"std::io::print\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::io::println\", \"min_args\": 0, \"max_args\": null},\n    {\"name\": \"std::io::read_exact\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::io::read_line\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"std::json::parse\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::json::stringify\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::math::abs\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::math::clamp\", \"min_args\": 3, \"max_args\": 3},\n    {\"name\": \"std::math::gcd\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::math::max\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::math::min\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::math::pow\", \"min_args\": 2, \"max_args\": 2},\n",
        "    {\"name\": \"std::math::sqrt\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::mmio::barrier\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"std::mmio::read16\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::mmio::read32\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::mmio::read64\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::mmio::read8\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::mmio::write16\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::mmio::write32\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::mmio::write64\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::mmio::write8\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::net::close\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::net::http_get\", \"min_args\": 1, \"max_args\": 1},\n",
        "    {\"name\": \"std::net::http_post\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::net::local_port\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::net::parse_http_header\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::net::set_timeout\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::net::tcp_accept\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::net::tcp_connect\", \"min_args\": 3, \"max_args\": 3},\n    {\"name\": \"std::net::tcp_listen\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::net::tcp_open\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::net::tcp_read\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::net::tcp_serve\", \"min_args\": 3, \"max_args\": 4},\n    {\"name\": \"std::net::tcp_write\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::net::udp_bind\", \"min_args\": 2, \"max_args\": 2},\n",
        "    {\"name\": \"std::net::udp_recv\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::net::udp_send\", \"min_args\": 4, \"max_args\": 4},\n    {\"name\": \"std::option::is_none\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::option::is_some\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::option::none\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"std::option::some\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::option::unwrap\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::option::unwrap_or\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::path::basename\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::path::dirname\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::path::extension\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::path::is_absolute\", \"min_args\": 1, \"max_args\": 1},\n",
        "    {\"name\": \"std::path::join\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::path::normalize\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::process::read_line\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::process::run\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::process::start\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::process::wait\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::rand::bytes\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::rand::int\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::rand::pick\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::rand::shuffle\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::regex::find\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::regex::find_all\", \"min_args\": 2, \"max_args\": 2},\n",
        "    {\"name\": \"std::regex::is_match\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::regex::replace\", \"min_args\": 3, \"max_args\": 3},\n    {\"name\": \"std::result::err\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::result::is_err\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::result::is_ok\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::result::ok\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::result::unwrap\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::result::unwrap_err\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::result::unwrap_or\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::str::chars\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::str::chr\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::str::contains\", \"min_args\": 2, \"max_args\": 2},\n",
        "    {\"name\": \"std::str::count\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::str::ends_with\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::str::find\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::str::join\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::str::len\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::str::lines\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::str::lower\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::str::ord\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::str::pad_left\", \"min_args\": 2, \"max_args\": 3},\n    {\"name\": \"std::str::pad_right\", \"min_args\": 2, \"max_args\": 3},\n    {\"name\": \"std::str::repeat\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::str::replace\", \"min_args\": 3, \"max_args\": 3},\n",
        "    {\"name\": \"std::str::slice\", \"min_args\": 3, \"max_args\": 3},\n    {\"name\": \"std::str::split\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::str::split_whitespace\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::str::starts_with\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::str::trim\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::str::trim_end\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::str::trim_start\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::str::upper\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::task::chan\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"std::task::join\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::task::recv\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::task::send\", \"min_args\": 2, \"max_args\": 2},\n",
        "    {\"name\": \"std::task::spawn\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"std::task::wait_all\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"std::testing::arena_used\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"std::testing::seed\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::time::format_local\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::time::format_utc\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::time::now_ms\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"std::time::now_sec\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"std::time::parse_utc\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"std::time::sleep_ms\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"str\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"sum\", \"min_args\": 1, \"max_args\": 1},\n",
        "    {\"name\": \"task_chan\", \"min_args\": 0, \"max_args\": 0},\n    {\"name\": \"task_join\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"task_recv\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"task_send\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"task_spawn\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"text_of\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"trim\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"trim_end\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"trim_start\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"type_of\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"u16\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"u32\", \"min_args\": 1, \"max_args\": 1},\n",
        "    {\"name\": \"u64\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"u8\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"unwrap\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"unwrap_err\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"unwrap_or\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"upper\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"url_decode\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"url_encode\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"utf16_decode\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"utf16_encode\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"values\", \"min_args\": 1, \"max_args\": 1},\n    {\"name\": \"wait_all\", \"min_args\": 0, \"max_args\": 0},\n",
        "    {\"name\": \"write_bytes\", \"min_args\": 2, \"max_args\": 2},\n    {\"name\": \"write_file\", \"min_args\": 2, \"max_args\": 2}\n  ],\n",
        "  \"host_target\": \"@HOST@\",\n",
        "  \"targets\": [\n    {\"name\": \"windows-x86_64\", \"arch\": \"x86_64\", \"format\": \"PE64\", \"os\": \"windows\", \"ext\": \"exe\", \"aliases\": [\"windows\", \"win\", \"pe\", \"pe64\"], \"rejected\": [\"std::net\", \"std::mmio\"]},\n    {\"name\": \"linux-x86_64\", \"arch\": \"x86_64\", \"format\": \"ELF64\", \"os\": \"linux\", \"ext\": \"out\", \"aliases\": [\"linux\", \"elf\", \"elf64\"], \"rejected\": [\"std::net\", \"std::mmio\"]},\n    {\"name\": \"linux-aarch64\", \"arch\": \"aarch64\", \"format\": \"ELF64\", \"os\": \"linux\", \"ext\": \"out\", \"aliases\": [\"linux-arm64\", \"aarch64-linux\", \"arm64-linux\"], \"rejected\": [\"std::net\", \"std::mmio\"]},\n    {\"name\": \"windows-aarch64\", \"arch\": \"aarch64\", \"format\": \"PE64\", \"os\": \"windows\", \"ext\": \"exe\", \"aliases\": [\"windows-arm64\", \"aarch64-windows\", \"arm64-windows\"], \"rejected\": [\"std::net\", \"std::mmio\"]},\n    {\"name\": \"macos-x86_64\", \"arch\": \"x86_64\", \"format\": \"Mach-O\", \"os\": \"macos\", \"ext\": \"out\", \"aliases\": [\"macos-x64\", \"darwin-x86_64\"], \"rejected\": [\"std::net\", \"std::mmio\"]},\n    {\"name\": \"macos-aarch64\", \"arch\": \"aarch64\", \"format\": \"Mach-O\", \"os\": \"macos\", \"ext\": \"out\", \"aliases\": [\"macos-arm64\", \"darwin-aarch64\", \"darwin-arm64\"], \"rejected\": [\"std::net\", \"std::mmio\"]},\n    {\"name\": \"aarch64-unknown-none\", \"arch\": \"aarch64\", \"format\": \"ELF64\", \"os\": \"none (bare metal)\", \"ext\": \"elf\", \"aliases\": [\"aarch64-none\", \"arm64-none\"], \"rejected\": [\"std::task\", \"std::rand\", \"std::testing\", \"std::fs\", \"std::net\", \"std::env\", \"std::time\"]},\n    {\"name\": \"wasm32-wasi\", \"arch\": \"wasm32\", \"format\": \"wasm\", \"os\": \"wasi\", \"ext\": \"wasm\", \"aliases\": [\"wasm\", \"wasi\", \"wasm32\"], \"rejected\": [\"std::net\", \"std::task\", \"std::mmio\"]}\n  ],\n  \"cpu_levels\": [\n    {\"name\": \"x86-64\", \"arch\": \"x86_64\", \"features\": [\"sse2\"]},\n",
        "    {\"name\": \"x86-64-v2\", \"arch\": \"x86_64\", \"features\": [\"sse2\", \"sse4_2\", \"popcnt\"]},\n    {\"name\": \"x86-64-v3\", \"arch\": \"x86_64\", \"features\": [\"sse2\", \"sse4_2\", \"popcnt\", \"avx\", \"avx2\", \"bmi2\"]},\n    {\"name\": \"armv8-a\", \"arch\": \"aarch64\", \"features\": [\"neon\"]},\n    {\"name\": \"armv8.2-a\", \"arch\": \"aarch64\", \"features\": [\"neon\", \"lse\"]}\n  ],\n  \"diagnostics\": [\n    {\"code\": \"L001\", \"category\": \"lexer\", \"help\": \"block comments can nest at most 64 levels\", \"fix\": \"reduce nesting depth\"},\n    {\"code\": \"L002\", \"category\": \"lexer\", \"help\": \"every `/*` needs a matching `*/`\", \"fix\": \"close the block comment with `*/`\"},\n    {\"code\": \"L003\", \"category\": \"lexer\", \"help\": \"string literals are single-line\", \"fix\": \"use `\\\\n` for a newline\"},\n    {\"code\": \"L004\", \"category\": \"lexer\", \"help\": \"an escape sequence is `\\\\` followed by a character\", \"fix\": \"complete or remove the trailing backslash\"},\n    {\"code\": \"L005\", \"category\": \"lexer\", \"help\": \"Unicode escapes use `\\\\u{hex}`\", \"fix\": \"write `\\\\u{1F600}` style escapes\"},\n    {\"code\": \"L006\", \"category\": \"lexer\", \"help\": \"Unicode escapes use `\\\\u{hex}`\", \"fix\": \"add the closing `}`\"},\n",
        "    {\"code\": \"L007\", \"category\": \"lexer\", \"help\": \"the hex digits are not a valid code point\", \"fix\": \"use hex digits only\"},\n    {\"code\": \"L008\", \"category\": \"lexer\", \"help\": \"the value is not a valid Unicode scalar value\", \"fix\": \"use a legal code point\"},\n    {\"code\": \"L009\", \"category\": \"lexer\", \"help\": \"supported escapes: \\\\n \\\\t \\\\r \\\\0 \\\\\\\" \\\\\\\\ \\\\u{...}\", \"fix\": \"use a supported escape\"},\n    {\"code\": \"L010\", \"category\": \"lexer\", \"help\": \"every string literal needs a closing quote\", \"fix\": \"add the closing `\\\"`\"},\n    {\"code\": \"L011\", \"category\": \"lexer\", \"help\": \"character literals only support simple escapes\", \"fix\": \"use `'a'` or a supported escape\"},\n    {\"code\": \"L012\", \"category\": \"lexer\", \"help\": \"character literals hold a single character\", \"fix\": \"use `'a'` or a string literal\"},\n    {\"code\": \"L013\", \"category\": \"lexer\", \"help\": \"attributes use `#[name]`\", \"fix\": \"close the attribute with `]`\"},\n    {\"code\": \"L014\", \"category\": \"lexer\", \"help\": \"integer literals need at least one digit\", \"fix\": \"add digits after the prefix\"},\n    {\"code\": \"L015\", \"category\": \"lexer\", \"help\": \"integers are signed 64-bit\", \"fix\": \"use a value within the i64 range\"},\n    {\"code\": \"L016\", \"category\": \"lexer\", \"help\": \"rulang has `int` only\", \"fix\": \"use integers or ratios\"},\n    {\"code\": \"L017\", \"category\": \"lexer\", \"help\": \"the character is not part of the language\", \"fix\": \"remove or replace the character\"},\n    {\"code\": \"P007\", \"category\": \"parser\", \"help\": \"an expression was expected here\", \"fix\": \"supply a valid expression\"},\n",
        "    {\"code\": \"P002\", \"category\": \"parser\", \"help\": \"only `#[test]` is supported\", \"fix\": \"use `#[test]` or remove the attribute\"},\n    {\"code\": \"P003\", \"category\": \"parser\", \"help\": \"`let` bindings always need an initializer\", \"fix\": \"write `let x = initial_value;`\"},\n    {\"code\": \"P004\", \"category\": \"parser\", \"help\": \"assignment targets must be a variable or an index\", \"fix\": \"assign to `x` or `a[i]`\"},\n    {\"code\": \"P005\", \"category\": \"parser\", \"help\": \"the integer literal does not fit in i64\", \"fix\": \"use a smaller value\"},\n    {\"code\": \"P006\", \"category\": \"parser\", \"help\": \"module paths are only valid as call callees\", \"fix\": \"call it as `module::function(...)`\"},\n    {\"code\": \"P001\", \"category\": \"parser\", \"help\": \"the parser expected a specific token here\", \"fix\": \"check the missing punctuation or keyword\"},\n    {\"code\": \"S001\", \"category\": \"semantic\", \"help\": \"the `use` path is not a known std module\", \"fix\": \"see `ruc spec` for the module list\"},\n    {\"code\": \"S002\", \"category\": \"semantic\", \"help\": \"top-level globals must be unique\", \"fix\": \"rename one of the globals\"},\n    {\"code\": \"S005\", \"category\": \"semantic\", \"help\": \"parameter types must be known types\", \"fix\": \"use a valid type name\"},\n    {\"code\": \"S006\", \"category\": \"semantic\", \"help\": \"return types must be known types\", \"fix\": \"use a valid type name\"},\n    {\"code\": \"S008\", \"category\": \"semantic\", \"help\": \"capabilities must be declared in `needs`\", \"fix\": \"use one of the listed capability names\"},\n    {\"code\": \"S009\", \"category\": \"semantic\", \"help\": \"a function with a return type must return a value\", \"fix\": \"add a `return` statement\"},\n",
        "    {\"code\": \"S004\", \"category\": \"semantic\", \"help\": \"functions are identified by name\", \"fix\": \"rename the duplicate function\"},\n    {\"code\": \"S007\", \"category\": \"semantic\", \"help\": \"the initializer type does not match the annotation\", \"fix\": \"fix the annotation or the initializer\"},\n    {\"code\": \"S003\", \"category\": \"semantic\", \"help\": \"the type name is not part of the language\", \"fix\": \"use `ruc spec` to list valid types\"},\n    {\"code\": \"S010\", \"category\": \"semantic\", \"help\": \"the annotated type and the initializer disagree\", \"fix\": \"fix the annotation or the initializer\"},\n    {\"code\": \"S011\", \"category\": \"semantic\", \"help\": \"the assigned value has the wrong type\", \"fix\": \"assign a value of the target type\"},\n    {\"code\": \"S012\", \"category\": \"semantic\", \"help\": \"`for` works on list/str/bytes/map\", \"fix\": \"iterate over a supported container\"},\n    {\"code\": \"S013\", \"category\": \"semantic\", \"help\": \"the returned expression has the wrong type\", \"fix\": \"return a value of the declared type\"},\n    {\"code\": \"S014\", \"category\": \"semantic\", \"help\": \"the expression has a different type\", \"fix\": \"coerce explicitly (str()/int()/bool())\"},\n    {\"code\": \"S015\", \"category\": \"semantic\", \"help\": \"`?` only works on option/result values\", \"fix\": \"use `?` on an option or result\"},\n    {\"code\": \"S016\", \"category\": \"semantic\", \"help\": \"owned values (list/map/bytes) move on assignment\", \"fix\": \"call `clone()` to make an independent copy\"},\n    {\"code\": \"S017\", \"category\": \"semantic\", \"help\": \"the variable is not in scope\", \"fix\": \"declare it with `let`/`var` or fix the name\"},\n    {\"code\": \"S018\", \"category\": \"semantic\", \"help\": \"the call has the wrong number of arguments\", \"fix\": \"match the function signature\"},\n",
        "    {\"code\": \"S019\", \"category\": \"semantic\", \"help\": \"the built-in has a fixed arity\", \"fix\": \"pass the expected number of arguments\"},\n    {\"code\": \"S020\", \"category\": \"semantic\", \"help\": \"the callee is not defined\", \"fix\": \"define the function or check the name\"},\n    {\"code\": \"S021\", \"category\": \"semantic\", \"help\": \"the literal does not fit in the target integer type\", \"fix\": \"use a value in range\"},\n    {\"code\": \"S022\", \"category\": \"semantic\", \"help\": \"fixed-size array literal has the wrong element count\", \"fix\": \"match the declared length\"},\n    {\"code\": \"S023\", \"category\": \"semantic\", \"help\": \"extern functions are the raw FFI layer and may only be called inside `unsafe { ... }`\", \"fix\": \"wrap the call in an `unsafe { ... }` block\"}\n]\n}\n",
    ];
}

#[needs(env, fs, mmio, net, process, rand, task, time)]
fn spec_json_text() -> str {
    let chunks = spec_chunks();
    var out = "";
    var i = 0;
    while i < len(chunks) {
        let c = str(get(chunks, i));
        out = out + replace(c, "@HOST@", host_target_name());
        i = i + 1;
    }
    return out;
}

fn count_sub(text: str, sub: str) -> int {
    var n = 0;
    var i = 0;
    while i + len(sub) <= len(text) {
        if slice(text, i, i + len(sub)) == sub { n = n + 1; i = i + len(sub); }
        else { i = i + 1; }
    }
    return n;
}


#[needs(env, fs, mmio, net, process, rand, task, time)]
fn cmd_spec(argv: list) -> unit {
    var want_json = false;
    var i = 1;
    while i < len(argv) {
        if str(get(argv, i)) == "--json" { want_json = true; }
        i = i + 1;
    }
    let text = spec_json_text();
    if want_json { print(text); return; }
    println("rulang spec (edition ru0.1)");
    println("  keywords: fn let var if else while for in return break continue use needs true false");
    println("  types: int i8 i16 i32 i64 u8 u16 u32 u64 bool str bytes list map unit any option result fn");
    println("  effects: std::io std::fs std::str std::bytes std::math std::rand std::testing std::hash std::encoding std::json std::time std::env std::net std::task std::assert std::mmio std::option std::result std::atomic std::path std::process std::regex");
    println("  builtins: " + str(count_sub(text, "\"min_args\"")));
    println("  targets: " + str(count_sub(text, "\"ext\"")) + " (host " + host_target_name() + ")");
    println("  cpu_levels: " + str(count_sub(text, "\"features\"")));
}

// ── `ruc bindgen`：C 头文件 → extern "C" 绑定（与 Stage 0 `src/bindgen.rs` 一致）──

fn bg_is_sep(c: str) -> bool {
    return c == " " || c == "\t" || c == "\n" || c == "\r" || c == "*";
}

fn bg_strip_comments(src: str) -> str {
    let cs = chars(src);
    var out = "";
    var i = 0;
    let n = len(cs);
    while i < n {
        let c = str(get(cs, i));
        if c == "/" && i + 1 < n && str(get(cs, i + 1)) == "/" {
            while i < n && str(get(cs, i)) != "\n" { i = i + 1; }
        } else if c == "/" && i + 1 < n && str(get(cs, i + 1)) == "*" {
            i = i + 2;
            while i + 1 < n && !(str(get(cs, i)) == "*" && str(get(cs, i + 1)) == "/") { i = i + 1; }
            i = i + 2;
            if i > n { i = n; }
        } else {
            out = out + c;
            i = i + 1;
        }
    }
    return out;
}

fn bg_valid_ident(s: str) -> bool {
    if len(s) == 0 { return false; }
    let cs = chars(s);
    let first = str(get(cs, 0));
    if !is_ident_start(first) || ord(first) >= 128 { return false; }
    var i = 1;
    while i < len(cs) {
        let c = str(get(cs, i));
        if !is_ident_part(c) || ord(c) >= 128 { return false; }
        i = i + 1;
    }
    return true;
}

fn bg_is_type_word(s: str) -> bool {
    if s == "int" || s == "char" || s == "long" || s == "short" || s == "void" || s == "bool" || s == "_Bool" { return true; }
    if s == "unsigned" || s == "signed" || s == "const" || s == "volatile" || s == "size_t" || s == "ssize_t" { return true; }
    return false;
}

fn bg_map_type(t: str) -> str {
    let low = lower(t);
    var norm = replace(replace(replace(low, "const", ""), "volatile", ""), "restrict", "");
    norm = trim(replace(norm, "struct", ""));
    if contains(norm, "*") || contains(norm, "[") {
        if contains(norm, "char") { return "str"; }
        return "*unit";
    }
    if norm == "void" { return "unit"; }
    if norm == "bool" || norm == "_bool" { return "bool"; }
    if contains(norm, "int") || contains(norm, "long") || contains(norm, "short") || contains(norm, "size_t") || contains(norm, "ssize_t") || contains(norm, "char") {
        return "int";
    }
    return "";
}

fn bg_sanitize_ident(s: str, idx: int) -> str {
    let cs = chars(s);
    var out = "";
    var i = 0;
    while i < len(cs) {
        let c = str(get(cs, i));
        let o = ord(c);
        if (o >= 48 && o <= 57) || (o >= 65 && o <= 90) || (o >= 97 && o <= 122) || c == "_" { out = out + c; }
        i = i + 1;
    }
    if out == "" { return "arg" + str(idx); }
    let first = slice(out, 0, 1);
    let fo = ord(first);
    if fo >= 48 && fo <= 57 { return "arg" + str(idx); }
    return out;
}

/// 找最后一个出现位置，找不到返回 -1。
fn bg_rfind(s: str, sub: str) -> int {
    let n = len(sub);
    var i = len(s) - n;
    while i >= 0 {
        if slice(s, i, i + n) == sub { return i; }
        i = i - 1;
    }
    return -1;
}

fn bg_last_word(head: str) -> str {
    let cs = chars(head);
    var end = len(cs);
    while end > 0 && bg_is_sep(str(get(cs, end - 1))) { end = end - 1; }
    var start = end;
    while start > 0 && !bg_is_sep(str(get(cs, start - 1))) { start = start - 1; }
    return slice(head, start, end);
}

fn bg_split_words(s: str) -> list {
    let cs = chars(s);
    let out = [];
    var cur = "";
    var i = 0;
    while i < len(cs) {
        let c = str(get(cs, i));
        if c == " " || c == "\t" || c == "\n" || c == "\r" {
            if cur != "" { push(out, cur); cur = ""; }
        } else { cur = cur + c; }
        i = i + 1;
    }
    if cur != "" { push(out, cur); }
    return out;
}

/// 解析单个 C 参数；失败返回 ""，成功返回 "name|type"。
fn bg_parse_param(p: str, idx: int) -> str {
    if contains(p, "(") { return ""; }
    let trimmed = trim(p);
    var head = trimmed;
    let eq = find(trimmed, "=");
    if eq >= 0 { head = trim(slice(trimmed, 0, eq)); }
    let tokens = bg_split_words(head);
    if len(tokens) == 0 { return ""; }
    let last = str(get(tokens, len(tokens) - 1));
    let last_clean = trim(replace(last, "*", ""));
    // 末尾是类型词（没有参数名）：用 argN 占位
    if bg_is_type_word(last_clean) {
        return "arg" + str(idx) + "|" + head;
    }
    var type_part = "";
    var ti = 0;
    while ti < len(tokens) - 1 {
        if ti > 0 { type_part = type_part + " "; }
        type_part = type_part + str(get(tokens, ti));
        ti = ti + 1;
    }
    let ptr_prefix = replace(last, last_clean, "");
    if ptr_prefix != "" {
        if type_part == "" { type_part = ptr_prefix; }
        else { type_part = type_part + ptr_prefix; }
    }
    if type_part == "" {
        return "arg" + str(idx) + "|" + head;
    }
    return bg_sanitize_ident(last_clean, idx) + "|" + type_part;
}

/// 解析一条函数原型；失败返回 {}。
fn bg_parse_proto(s: str) -> map {
    let open = find(s, "(");
    if open < 0 { return {}; }
    let close = bg_rfind(s, ")");
    if close < 0 || close < open { return {}; }
    if trim(slice(s, close + 1, len(s))) != "" { return {}; }
    let head = trim(slice(s, 0, open));
    if starts_with(head, "typedef") || starts_with(head, "struct") || starts_with(head, "enum") || starts_with(head, "union") { return {}; }
    let name = bg_last_word(head);
    if name == "" || !bg_valid_ident(name) { return {}; }
    let name_pos = bg_rfind(head, name);
    if name_pos < 0 { return {}; }
    let ret_raw = trim(slice(head, 0, name_pos));
    var ret = "int";
    if ret_raw != "" {
        ret = bg_map_type(ret_raw);
        if ret == "" { return {}; }
    }
    let params = [];
    let inner = trim(slice(s, open + 1, close));
    if inner != "" && inner != "void" {
        let parts = split(inner, ",");
        var pi = 0;
        while pi < len(parts) {
            let part = trim(str(get(parts, pi)));
            if part != "" {
                let parsed = bg_parse_param(part, pi);
                if parsed == "" { return {}; }
                let bar = find(parsed, "|");
                let pname = slice(parsed, 0, bar);
                let ptype = bg_map_type(slice(parsed, bar + 1, len(parsed)));
                if ptype == "" { return {}; }
                push(params, {"name": pname, "type": ptype});
            }
            pi = pi + 1;
        }
    }
    return {"name": name, "params": params, "ret": ret};
}

/// 收集头文件里的所有函数原型（与 `generate` / `--json` 共用）。
fn bg_collect(header: str) -> list {
    let clean = bg_strip_comments(header);
    let lines = split(clean, "\n");
    var no_pp = "";
    var li = 0;
    while li < len(lines) {
        let line = str(get(lines, li));
        if !starts_with(trim(line), "#") {
            no_pp = no_pp + line + "\n";
        }
        li = li + 1;
    }
    let out = [];
    let stmts = split(no_pp, ";");
    var si = 0;
    while si < len(stmts) {
        var s = trim(str(get(stmts, si)));
        if s != "" && !starts_with(s, "#") && !contains(s, "{") && !contains(s, "}") {
            if starts_with(s, "extern \"C\"") { s = trim(slice(s, 10, len(s))); }
            let proto = bg_parse_proto(s);
            if len(keys(proto)) > 0 { push(out, proto); }
        }
        si = si + 1;
    }
    return out;
}

fn bg_text(header: str) -> str {
    let bindings = bg_collect(header);
    var out = "// Generated by `ruc bindgen`.\nextern \"C\" {\n";
    var i = 0;
    while i < len(bindings) {
        let b = get(bindings, i);
        let params = get(b, "params");
        var ptext = "";
        var pi = 0;
        while pi < len(params) {
            if pi > 0 { ptext = ptext + ", "; }
            let p = get(params, pi);
            ptext = ptext + get(p, "name") + ": " + get(p, "type");
            pi = pi + 1;
        }
        out = out + "    fn " + get(b, "name") + "(" + ptext + ") -> " + get(b, "ret") + ";\n";
        i = i + 1;
    }
    out = out + "}\n";
    return out;
}

fn bg_json(header: str) -> str {
    let bindings = bg_collect(header);
    var out = "{\n  \"functions\": [\n";
    var i = 0;
    while i < len(bindings) {
        let b = get(bindings, i);
        let params = get(b, "params");
        var pjson = "";
        var pi = 0;
        while pi < len(params) {
            if pi > 0 { pjson = pjson + ", "; }
            let p = get(params, pi);
            pjson = pjson + "{\"name\": " + json_escape(str(get(p, "name"))) + ", \"type\": " + json_escape(str(get(p, "type"))) + "}";
            pi = pi + 1;
        }
        out = out + "    {\"name\": " + json_escape(str(get(b, "name"))) + ", \"params\": [" + pjson + "], \"ret\": " + json_escape(str(get(b, "ret"))) + "}";
        if i + 1 < len(bindings) { out = out + ","; }
        out = out + "\n";
        i = i + 1;
    }
    out = out + "  ]\n}\n";
    return out;
}

#[needs(fs)]
fn cmd_bindgen(argv: list) -> unit {
    var header = "";
    var out_path = "";
    var want_json = false;
    var i = 1;
    while i < len(argv) {
        let a = str(get(argv, i));
        if a == "-o" || a == "--output" {
            i = i + 1;
            if i >= len(argv) {
                println("error: -o requires a path");
                exit(1);
            }
            out_path = str(get(argv, i));
        } else if a == "--json" {
            want_json = true;
        } else if starts_with(a, "-") {
            println("error: unknown bindgen option `" + a + "`");
            exit(1);
        } else {
            if header != "" {
                println("error: bindgen accepts one header file");
                exit(1);
            }
            header = a;
        }
        i = i + 1;
    }
    if header == "" {
        println("usage: ruc bindgen <header.h> [-o out.ru] [--json]");
        exit(1);
    }
    let text = read_file(header);
    var generated = "";
    if want_json { generated = bg_json(text); } else { generated = bg_text(text); }
    if out_path != "" {
        write_file(out_path, generated);
        println("generated " + out_path);
    } else {
        print(generated);
    }
}

// ── `ruc manifest` / `tree` / `why`：ru.toml 解析与 path 依赖解析（对齐 Stage 0 manifest.rs）──

fn mf_unquote(s: str) -> str {
    let t = trim(s);
    if len(t) >= 2 && starts_with(t, "\"") && ends_with(t, "\"") {
        return slice(t, 1, len(t) - 1);
    }
    return t;
}

fn mf_parse_dep(name: str, val: str) -> map {
    let dep = {"name": name, "kind": "registry", "version": "*", "path": "", "url": "", "rev": "main", "registry": ""};
    let v = trim(val);
    if starts_with(v, "{") {
        let inner = slice(v, 1, len(v) - 1);
        let fields = split(inner, ",");
        var fi = 0;
        while fi < len(fields) {
            let f = trim(str(get(fields, fi)));
            fi = fi + 1;
            if f == "" { continue; }
            let eq = find(f, "=");
            if eq < 0 { continue; }
            let k = trim(slice(f, 0, eq));
            let vv = mf_unquote(slice(f, eq + 1, len(f)));
            if k == "path" { set(dep, "kind", "path"); set(dep, "path", vv); }
            else if k == "git" { set(dep, "kind", "git"); set(dep, "url", vv); }
            else if k == "rev" { set(dep, "rev", vv); }
            else if k == "version" { set(dep, "version", vv); }
            else if k == "registry" { set(dep, "registry", vv); }
        }
    } else {
        set(dep, "version", mf_unquote(v));
    }
    return dep;
}

#[needs(fs)]
fn mf_load(path: str) -> map {
    let text = read_file(path);
    let lines = split(text, "\n");
    var section = "";
    let pkg = {"name": "", "version": "", "edition": "", "entry": ""};
    let deps = [];
    var i = 0;
    while i < len(lines) {
        let t = trim(str(get(lines, i)));
        i = i + 1;
        if t == "" || starts_with(t, "#") { continue; }
        if starts_with(t, "[") && ends_with(t, "]") {
            section = trim(slice(t, 1, len(t) - 1));
            continue;
        }
        let eq = find(t, "=");
        if eq < 0 { continue; }
        let key = trim(slice(t, 0, eq));
        let val = trim(slice(t, eq + 1, len(t)));
        if section == "package" {
            set(pkg, key, mf_unquote(val));
        } else if section == "dependencies" {
            push(deps, mf_parse_dep(key, val));
        }
    }
    return {"name": get(pkg, "name"), "version": get(pkg, "version"),
        "edition": get(pkg, "edition"), "entry": get(pkg, "entry"), "deps": deps};
}

fn mf_contains(xs: list, s: str) -> bool {
    var i = 0;
    while i < len(xs) {
        if get(xs, i) == s { return true; }
        i = i + 1;
    }
    return false;
}

/// 字符串列表按字节序插入排序。
fn mf_sort_strs(xs: list) -> list {
    let out = [];
    var i = 0;
    while i < len(xs) {
        let v = str(get(xs, i));
        i = i + 1;
        var j = len(out);
        push(out, v);
        while j > 0 && str_lt(v, str(get(out, j - 1))) {
            set(out, j, get(out, j - 1));
            j = j - 1;
        }
        set(out, j, v);
    }
    return out;
}

fn mf_dep_names(deps: list) -> list {
    let names = [];
    var i = 0;
    while i < len(deps) {
        push(names, str(get(get(deps, i), "name")));
        i = i + 1;
    }
    return mf_sort_strs(names);
}

#[needs(fs)]
fn mf_collect_files(dir: str, out: list) -> unit {
    let entries = std::fs::list_dir(dir);
    var i = 0;
    while i < len(entries) {
        let name = str(get(entries, i));
        i = i + 1;
        if name == ".git" || name == "target" || name == ".ruc" || name == "ru.lock" { continue; }
        let full = dir + "/" + name;
        if std::fs::is_dir(full) {
            mf_collect_files(full, out);
        } else {
            push(out, full);
        }
    }
}

/// 包内容哈希：按相对路径排序后依次哈希 `路径\0<len:u64 LE><内容>`。
#[needs(fs)]
fn mf_checksum(dir: str) -> str {
    return hex_of(mf_checksum_bytes(dir));
}

fn mf_dirname(path: str) -> str {
    let idx = bg_rfind(path, "/");
    if idx < 0 { return "."; }
    if idx == 0 { return "/"; }
    return slice(path, 0, idx);
}

#[needs(fs)]
fn mf_manifest_path(target: str) -> str {
    if std::fs::is_dir(target) { return target + "/ru.toml"; }
    return target;
}

fn mf_relpath(root: str, dir: str) -> str {
    var r = root;
    while len(r) > 1 && ends_with(r, "/") { r = slice(r, 0, len(r) - 1); }
    var d = dir;
    while len(d) > 1 && ends_with(d, "/") { d = slice(d, 0, len(d) - 1); }
    if d == r { return "."; }
    if starts_with(d, r + "/") { return slice(d, len(r) + 1, len(d)); }
    if r == "." { return d; }
    return d;
}

#[needs(fs)]
fn mf_resolve_deps(root_dir: str, parent_dir: str, deps: list, out: list, seen: list, depth: int) -> unit {
    if depth > 16 {
        println("error: dependency graph too deep");
        exit(1);
    }
    var i = 0;
    while i < len(deps) {
        let d = get(deps, i);
        i = i + 1;
        let kind = str(get(d, "kind"));
        if kind != "path" {
            println("error: native compiler only supports path dependencies (`" + str(get(d, "name")) + "` is " + kind + ")");
            exit(1);
        }
        let child_dir = parent_dir + "/" + str(get(d, "path"));
        let child = mf_load(child_dir + "/ru.toml");
        let source = "path:" + mf_relpath(root_dir, child_dir);
        if mf_contains(seen, source) { continue; }
        push(seen, source);
        push(out, {"name": get(child, "name"), "version": get(child, "version"),
            "source": source, "checksum": "sha256:" + mf_checksum(child_dir),
            "deps": mf_dep_names(get(child, "deps"))});
        mf_resolve_deps(root_dir, child_dir, get(child, "deps"), out, seen, depth + 1);
    }
}

fn mf_sort_pkgs(pkgs: list) -> list {
    let out = [];
    var i = 0;
    while i < len(pkgs) {
        let p = get(pkgs, i);
        i = i + 1;
        var j = len(out);
        push(out, p);
        while j > 0 {
            let prev = get(out, j - 1);
            let an = str(get(p, "name"));
            let bn = str(get(prev, "name"));
            var swap = false;
            if str_lt(an, bn) { swap = true; }
            else if an == bn && str_lt(str(get(p, "source")), str(get(prev, "source"))) { swap = true; }
            if !swap { break; }
            set(out, j, prev);
            j = j - 1;
        }
        set(out, j, p);
    }
    return out;
}

#[needs(fs)]
fn mf_resolve(root_dir: str, root: map) -> list {
    let out = [];
    let seen = [];
    push(seen, "path:.");
    push(out, {"name": get(root, "name"), "version": get(root, "version"),
        "source": "path:.", "checksum": "sha256:" + mf_checksum(root_dir),
        "deps": mf_dep_names(get(root, "deps"))});
    mf_resolve_deps(root_dir, root_dir, get(root, "deps"), out, seen, 1);
    return mf_sort_pkgs(out);
}


#[needs(fs)]
fn cmd_manifest(argv: list) -> unit {
    var want_json = false;
    var target = ".";
    var i = 1;
    while i < len(argv) {
        let a = str(get(argv, i));
        if a == "--json" { want_json = true; }
        else if starts_with(a, "-") {
            println("error: unknown manifest option `" + a + "`");
            exit(1);
        } else { target = a; }
        i = i + 1;
    }
    let mpath = mf_manifest_path(target);
    let root = mf_load(mpath);
    let dir = mf_dirname(mpath);
    let pkgs = mf_resolve(dir, root);
    if want_json {
        var js = "{\"name\":\"" + ar_json_esc(str(get(root, "name"))) + "\",\"version\":\"" + ar_json_esc(str(get(root, "version"))) + "\",\"edition\":\"" + ar_json_esc(str(get(root, "edition"))) + "\",\"entry\":\"" + ar_json_esc(str(get(root, "entry"))) + "\",\"dependencies\":{";
        let deps = mf_sort_deps(get(root, "deps"));
        var di = 0;
        while di < len(deps) {
            let d = get(deps, di);
            if di > 0 { js = js + ","; }
            let kind = str(get(d, "kind"));
            js = js + "\"" + ar_json_esc(str(get(d, "name"))) + "\":";
            if kind == "path" {
                js = js + "{\"path\":\"" + ar_json_esc(str(get(d, "path"))) + "\"}";
            } else if kind == "git" {
                js = js + "{\"git\":\"" + ar_json_esc(str(get(d, "url"))) + "\",\"rev\":\"" + ar_json_esc(str(get(d, "rev"))) + "\"}";
            } else {
                let reg = str(get(d, "registry"));
                js = js + "{\"version\":\"" + ar_json_esc(str(get(d, "version"))) + "\"";
                if reg != "" { js = js + ",\"registry\":\"" + ar_json_esc(reg) + "\""; }
                js = js + "}";
            }
            di = di + 1;
        }
        js = js + "},\"packages\":[";
        var pi = 0;
        while pi < len(pkgs) {
            if pi > 0 { js = js + ","; }
            let p = get(pkgs, pi);
            js = js + "{\"name\":\"" + ar_json_esc(str(get(p, "name"))) + "\",\"version\":\"" + ar_json_esc(str(get(p, "version"))) + "\",\"source\":\"" + ar_json_esc(str(get(p, "source"))) + "\",\"checksum\":\"" + ar_json_esc(str(get(p, "checksum"))) + "\"}";
            pi = pi + 1;
        }
        js = js + "]}";
        println(js);
        return;
    }
    println("name = " + str(get(root, "name")));
    println("version = " + str(get(root, "version")));
    if str(get(root, "edition")) != "" { println("edition = " + str(get(root, "edition"))); }
    if str(get(root, "entry")) != "" { println("entry = " + str(get(root, "entry"))); }
    let deps2 = mf_sort_deps(get(root, "deps"));
    var di2 = 0;
    while di2 < len(deps2) {
        let d = get(deps2, di2);
        di2 = di2 + 1;
        let dm = str(get(d, "name"));
        let kind = str(get(d, "kind"));
        if kind == "path" {
            println("dependency " + dm + " = path " + str(get(d, "path")));
        } else if kind == "git" {
            println("dependency " + dm + " = git " + str(get(d, "url")) + " rev " + str(get(d, "rev")));
        } else {
            var reg = str(get(d, "registry"));
            if reg == "" { reg = "default"; }
            println("dependency " + dm + " = version " + str(get(d, "version")) + " (registry " + reg + ")");
        }
    }
    var pi2 = 0;
    while pi2 < len(pkgs) {
        let p = get(pkgs, pi2);
        println("package " + str(get(p, "name")) + " " + str(get(p, "version")) + " [" + str(get(p, "source")) + "]");
        pi2 = pi2 + 1;
    }
}

fn mf_sort_deps(deps: list) -> list {
    let out = [];
    var i = 0;
    while i < len(deps) {
        let d = get(deps, i);
        i = i + 1;
        var j = len(out);
        push(out, d);
        while j > 0 && str_lt(str(get(d, "name")), str(get(get(out, j - 1), "name"))) {
            set(out, j, get(out, j - 1));
            j = j - 1;
        }
        set(out, j, d);
    }
    return out;
}


#[needs(fs)]
fn cmd_tree(argv: list) -> unit {
    var dir = ".";
    if len(argv) > 1 { dir = str(get(argv, 1)); }
    let root = mf_load(dir + "/ru.toml");
    let pkgs = mf_resolve(dir, root);
    println(str(get(root, "name")) + " " + str(get(root, "version")) + " [root]");
    var i = 0;
    while i < len(pkgs) {
        let p = get(pkgs, i);
        i = i + 1;
        if str(get(p, "source")) == "path:." && str(get(p, "name")) == str(get(root, "name")) { continue; }
        println("  " + str(get(p, "name")) + " " + str(get(p, "version")) + " [" + str(get(p, "source")) + "]");
        let deps = get(p, "deps");
        if len(deps) > 0 { println("    deps: " + std::str::join(deps, ", ")); }
    }
}


#[needs(fs)]
fn cmd_why(argv: list) -> unit {
    if len(argv) < 2 {
        println("usage: ruc why <package> [dir]");
        exit(1);
    }
    let want = str(get(argv, 1));
    var dir = ".";
    if len(argv) > 2 { dir = str(get(argv, 2)); }
    let root = mf_load(dir + "/ru.toml");
    let pkgs = mf_resolve(dir, root);
    let edges = {};
    set(edges, str(get(root, "name")), mf_dep_names(get(root, "deps")));
    var i = 0;
    while i < len(pkgs) {
        let p = get(pkgs, i);
        i = i + 1;
        set(edges, str(get(p, "name")), get(p, "deps"));
    }
    let queue = [];
    push(queue, {"cur": str(get(root, "name")), "path": str(get(root, "name"))});
    let visited = [];
    var qi = 0;
    while qi < len(queue) {
        let item = get(queue, qi);
        qi = qi + 1;
        let cur = str(get(item, "cur"));
        if cur == want {
            println(str(get(item, "path")));
            return;
        }
        if mf_contains(visited, cur) { continue; }
        push(visited, cur);
        if has(edges, cur) {
            let nexts = get(edges, cur);
            var ni = 0;
            while ni < len(nexts) {
                push(queue, {"cur": str(get(nexts, ni)), "path": str(get(item, "path")) + " -> " + str(get(nexts, ni))});
                ni = ni + 1;
            }
        }
    }
    println("error: package `" + want + "` is not in the dependency graph");
    exit(1);
}

// ── `ruc add` / `ruc remove`：改 ru.toml 的依赖行并重写 ru.lock ──

fn mf_set_dep_line(text: str, name: str, entry: str) -> str {
    let raw = split(text, "\n");
    var lines = [];
    var i = 0;
    while i < len(raw) {
        push(lines, str(get(raw, i)));
        i = i + 1;
    }
    if len(lines) > 0 && str(get(lines, len(lines) - 1)) == "" { pop(lines); }
    var in_deps = false;
    var deps_idx = -1;
    var insert_at = -1;
    i = 0;
    while i < len(lines) {
        let t = trim(str(get(lines, i)));
        if starts_with(t, "[") && ends_with(t, "]") {
            in_deps = t == "[dependencies]";
            if in_deps { deps_idx = i; }
            i = i + 1;
            continue;
        }
        if in_deps && starts_with(t, name) {
            let rest = trim(slice(t, len(name), len(t)));
            if starts_with(rest, "=") { insert_at = i; }
        }
        i = i + 1;
    }
    if entry != "" {
        if insert_at >= 0 {
            set(lines, insert_at, entry);
        } else if deps_idx >= 0 {
            let out = [];
            var k = 0;
            while k < len(lines) {
                push(out, str(get(lines, k)));
                if k == deps_idx { push(out, entry); }
                k = k + 1;
            }
            lines = out;
        } else {
            push(lines, "");
            push(lines, "[dependencies]");
            push(lines, entry);
        }
    } else {
        if insert_at >= 0 {
            let out2 = [];
            var k = 0;
            while k < len(lines) {
                if k != insert_at { push(out2, str(get(lines, k))); }
                k = k + 1;
            }
            lines = out2;
        }
    }
    return std::str::join(lines, "\n") + "\n";
}

#[needs(fs)]
fn mf_lock_text(root_dir: str, root: map) -> str {
    let pkgs = mf_resolve(root_dir, root);
    var out = "# Generated by ruc manifest --lock. Do not edit.\nlock_version = 1\n";
    var i = 0;
    while i < len(pkgs) {
        let p = get(pkgs, i);
        out = out + "\n[[package]]\n";
        out = out + "name = \"" + str(get(p, "name")) + "\"\n";
        out = out + "version = \"" + str(get(p, "version")) + "\"\n";
        out = out + "source = \"" + str(get(p, "source")) + "\"\n";
        let ck = str(get(p, "checksum"));
        if ck != "" { out = out + "checksum = \"" + ck + "\"\n"; }
        let deps = get(p, "deps");
        var dp = "";
        var di = 0;
        while di < len(deps) {
            if di > 0 { dp = dp + ", "; }
            dp = dp + "\"" + str(get(deps, di)) + "\"";
            di = di + 1;
        }
        out = out + "deps = [" + dp + "]\n";
        i = i + 1;
    }
    return out;
}

#[needs(fs)]
fn cmd_add(argv: list) -> unit {
    var name = "";
    var version = "";
    var path = "";
    var git = "";
    var rev = "";
    var registry = "";
    var dir = "";
    var want_json = false;
    var i = 1;
    while i < len(argv) {
        let a = str(get(argv, i));
        if a == "--json" { want_json = true; }
        else if a == "--version" || a == "-v" { i = i + 1; version = str(get(argv, i)); }
        else if a == "--path" { i = i + 1; path = str(get(argv, i)); }
        else if a == "--git" { i = i + 1; git = str(get(argv, i)); }
        else if a == "--rev" { i = i + 1; rev = str(get(argv, i)); }
        else if a == "--registry" { i = i + 1; registry = str(get(argv, i)); }
        else if starts_with(a, "-") {
            println("error: unknown add option `" + a + "`");
            exit(1);
        } else if name == "" { name = a; }
        else { dir = a; }
        i = i + 1;
    }
    if name == "" {
        println("error: add requires <name>");
        exit(1);
    }
    if dir == "" { dir = "."; }
    let mpath = dir + "/ru.toml";
    let text = read_file(mpath);
    var entry = "";
    if path != "" {
        entry = name + " = { path = \"" + path + "\" }";
    } else if git != "" {
        var r = rev;
        if r == "" { r = "main"; }
        entry = name + " = { git = \"" + git + "\", rev = \"" + r + "\" }";
    } else {
        var v = version;
        if v == "" { v = "*"; }
        if registry != "" {
            entry = name + " = { version = \"" + v + "\", registry = \"" + registry + "\" }";
        } else {
            entry = name + " = \"" + v + "\"";
        }
    }
    let new_text = mf_set_dep_line(text, name, entry);
    write_file(mpath, new_text);
    if want_json {
        println("{\"name\":" + json_escape(name) + ", \"entry\":" + json_escape(entry) + "}");
    } else {
        println("added " + entry);
    }
    let root = mf_load(mpath);
    write_file(dir + "/ru.lock", mf_lock_text(dir, root));
}

#[needs(fs)]
fn cmd_remove(argv: list) -> unit {
    var want_json = false;
    var name = "";
    var dir = "";
    var i = 1;
    while i < len(argv) {
        let a = str(get(argv, i));
        if a == "--json" { want_json = true; }
        else if name == "" { name = a; }
        else { dir = a; }
        i = i + 1;
    }
    if name == "" {
        println("error: remove requires <name>");
        exit(1);
    }
    if dir == "" { dir = "."; }
    let mpath = dir + "/ru.toml";
    let text = read_file(mpath);
    let new_text = mf_set_dep_line(text, name, "");
    write_file(mpath, new_text);
    if want_json {
        println("{\"name\":" + json_escape(name) + "}");
    } else {
        println("removed " + name);
    }
    let root = mf_load(mpath);
    write_file(dir + "/ru.lock", mf_lock_text(dir, root));
}

// ── `ruc fetch` / `update` / `vendor` ──

#[needs(env)]
fn mf_home_dir() -> str {
    let home: str = std::env::get("RUC_HOME");
    if home != "" { return home; }
    let h: str = std::env::get("HOME");
    if h != "" { return h + "/.ruc"; }
    let up: str = std::env::get("USERPROFILE");
    if up != "" { return up + "/.ruc"; }
    return "./.ruc";
}

#[needs(fs)]
fn mf_dir_size(dir: str) -> int {
    var total = 0;
    let entries = std::fs::list_dir(dir);
    var i = 0;
    while i < len(entries) {
        let name = str(get(entries, i));
        i = i + 1;
        let full = dir + "/" + name;
        if std::fs::is_dir(full) {
            total = total + mf_dir_size(full);
        } else {
            total = total + len(std::fs::read_bytes(full));
        }
    }
    return total;
}

#[needs(fs)]
fn mf_copy_dir(src: str, dst: str) -> unit {
    if !std::fs::exists(dst) { std::fs::mkdir(dst); }
    let entries = std::fs::list_dir(src);
    var i = 0;
    while i < len(entries) {
        let name = str(get(entries, i));
        i = i + 1;
        let from = src + "/" + name;
        let to = dst + "/" + name;
        if std::fs::is_dir(from) {
            mf_copy_dir(from, to);
        } else {
            std::fs::write_bytes(to, std::fs::read_bytes(from));
        }
    }
}

#[needs(env, fs)]
fn cmd_fetch(argv: list) -> unit {
    var want_json = false;
    var dir = ".";
    var i = 1;
    while i < len(argv) {
        let a = str(get(argv, i));
        if a == "--json" { want_json = true; }
        else { dir = a; }
        i = i + 1;
    }
    let root = mf_load(dir + "/ru.toml");
    let pkgs = mf_resolve(dir, root);
    var cs = 0;
    let cache_dir = mf_home_dir() + "/cache";
    if std::fs::exists(cache_dir) { cs = mf_dir_size(cache_dir); }
    if want_json {
        println("{\"fetched\":" + str(len(pkgs)) + ",\"cache_bytes\":" + str(cs) + "}");
    } else {
        println("fetched " + str(len(pkgs)) + " packages (cache " + str(cs) + " bytes)");
    }
}

#[needs(fs)]
fn cmd_update(argv: list) -> unit {
    var want_json = false;
    var dir = ".";
    var i = 1;
    while i < len(argv) {
        let a = str(get(argv, i));
        if a == "--json" { want_json = true; }
        else { dir = a; }
        i = i + 1;
    }
    let root = mf_load(dir + "/ru.toml");
    let lock = mf_lock_text(dir, root);
    let lpath = dir + "/ru.lock";
    write_file(lpath, lock);
    if want_json {
        println("{\"updated\":" + json_escape(lpath) + "}");
    } else {
        println("updated " + lpath);
    }
}

#[needs(fs)]
fn cmd_vendor(argv: list) -> unit {
    var want_json = false;
    var dir = ".";
    var i = 1;
    while i < len(argv) {
        let a = str(get(argv, i));
        if a == "--json" { want_json = true; }
        else { dir = a; }
        i = i + 1;
    }
    let root = mf_load(dir + "/ru.toml");
    let pkgs = mf_resolve(dir, root);
    let vdir = dir + "/vendor";
    if !std::fs::exists(vdir) { std::fs::mkdir(vdir); }
    var count = 0;
    var pi = 0;
    while pi < len(pkgs) {
        let p = get(pkgs, pi);
        pi = pi + 1;
        let source = str(get(p, "source"));
        if source == "path:." { continue; }
        if starts_with(source, "path:") {
            let rel = slice(source, 5, len(source));
            let src = dir + "/" + rel;
            if std::fs::is_dir(src) {
                mf_copy_dir(src, vdir + "/" + str(get(p, "name")));
                count = count + 1;
            }
        }
    }
    if want_json {
        println("{\"vendored\":" + str(count) + ",\"dir\":" + json_escape(vdir) + "}");
    } else {
        println("vendored " + str(count) + " packages into " + vdir);
    }
}

// ── `ruc publish` / `ruc yank`：本地注册表 index 读写与签名 ──

#[needs(fs)]
fn mf_checksum_bytes(dir: str) -> bytes {
    let files = [];
    mf_collect_files(dir, files);
    let buf = bytes_of("");
    var i = 0;
    while i < len(files) {
        let full = str(get(files, i));
        let rel = slice(full, len(dir) + 1, len(full));
        let data = std::fs::read_bytes(full);
        append_bytes(buf, bytes_of(rel));
        push(buf, 0);
        var n = len(data);
        var k = 0;
        while k < 8 { push(buf, n % 256); n = n / 256; k = k + 1; }
        append_bytes(buf, data);
        i = i + 1;
    }
    return sha256_bytes(buf);
}

fn mf_index_path(reg: str, name: str) -> str {
    return reg + "/index/" + name + ".idx";
}

#[needs(fs)]
fn mf_read_index(reg: str, name: str) -> list {
    let path = mf_index_path(reg, name);
    let out = [];
    if !std::fs::exists(path) { return out; }
    let text = read_file(path);
    let lines = split(text, "\n");
    var i = 0;
    while i < len(lines) {
        let line = str(get(lines, i));
        i = i + 1;
        if trim(line) == "" { continue; }
        let f = split(line, "\t");
        if len(f) < 6 { continue; }
        var deps = "";
        if len(f) >= 7 { deps = str(get(f, 6)); }
        push(out, {"version": str(get(f, 0)), "sha256": str(get(f, 1)),
            "yanked": str(get(f, 2)) == "1", "email": str(get(f, 3)),
            "pubkey": str(get(f, 4)), "sig": str(get(f, 5)), "deps": deps});
    }
    return out;
}

fn mf_ver_cmp(a: str, b: str) -> int {
    let pa = split(a, ".");
    let pb = split(b, ".");
    var i = 0;
    while i < 3 {
        var x = 0;
        var y = 0;
        if i < len(pa) { x = int(str(get(pa, i))); }
        if i < len(pb) { y = int(str(get(pb, i))); }
        if x < y { return -1; }
        if x > y { return 1; }
        i = i + 1;
    }
    return 0;
}

#[needs(fs)]
fn mf_write_index(reg: str, name: str, entries: list) -> unit {
    // 按版本号排序（主/次/修订）
    let out = [];
    var i = 0;
    while i < len(entries) {
        let e = get(entries, i);
        i = i + 1;
        var j = len(out);
        push(out, e);
        while j > 0 && mf_ver_cmp(str(get(e, "version")), str(get(get(out, j - 1), "version"))) < 0 {
            set(out, j, get(out, j - 1));
            j = j - 1;
        }
        set(out, j, e);
    }
    var text = "";
    var k = 0;
    while k < len(out) {
        let e = get(out, k);
        k = k + 1;
        var yanked = "0";
        if get(e, "yanked") { yanked = "1"; }
        text = text + str(get(e, "version")) + "\t" + str(get(e, "sha256")) + "\t" + yanked
            + "\t" + str(get(e, "email")) + "\t" + str(get(e, "pubkey")) + "\t" + str(get(e, "sig"))
            + "\t" + str(get(e, "deps")) + "\n";
    }
    if !std::fs::exists(reg + "/index") { std::fs::mkdir(reg + "/index"); }
    write_file(mf_index_path(reg, name), text);
}

#[needs(fs)]
fn mf_copy_pkg(src: str, dst: str) -> unit {
    let entries = std::fs::list_dir(src);
    var i = 0;
    while i < len(entries) {
        let name = str(get(entries, i));
        i = i + 1;
        if name == ".git" || name == "target" || name == ".ruc" || name == "ru.lock" { continue; }
        let from = src + "/" + name;
        let to = dst + "/" + name;
        if std::fs::is_dir(from) {
            if !std::fs::exists(to) { std::fs::mkdir(to); }
            mf_copy_pkg(from, to);
        } else {
            std::fs::write_bytes(to, std::fs::read_bytes(from));
        }
    }
}

#[needs(fs)]
fn mf_key_email(path: str) -> str {
    let text = read_file(path);
    let lines = split(text, "\n");
    var i = 0;
    while i < len(lines) {
        let line = trim(str(get(lines, i)));
        i = i + 1;
        let v = kv_quoted(line, "email");
        if v != "" { return v; }
    }
    return "";
}

#[needs(fs)]
fn cmd_publish(argv: list) -> unit {
    var dir = ".";
    var registry = "";
    var key = "";
    var i = 1;
    while i < len(argv) {
        let a = str(get(argv, i));
        if a == "--registry" { i = i + 1; registry = str(get(argv, i)); }
        else if a == "--key" { i = i + 1; key = str(get(argv, i)); }
        else if starts_with(a, "-") {
            println("error: unknown publish option `" + a + "`");
            exit(1);
        } else { dir = a; }
        i = i + 1;
    }
    if registry == "" {
        println("error: publish requires --registry <directory>");
        exit(1);
    }
    if key == "" {
        println("error: publish requires --key <keyfile>");
        exit(1);
    }
    let root = mf_load(dir + "/ru.toml");
    let name = str(get(root, "name"));
    let version = str(get(root, "version"));
    let ck = mf_checksum_bytes(dir);
    let ck_hex = hex_of(ck);
    let seed = key_seed_from_file(key);
    let pk = ed_public_key(seed);
    let sig = ed_sign(seed, ck);
    let store_dest = registry + "/store/" + ck_hex;
    if !std::fs::exists(store_dest) {
        if !std::fs::exists(registry + "/store") { std::fs::mkdir(registry + "/store"); }
        std::fs::mkdir(store_dest);
        mf_copy_pkg(dir, store_dest);
    }
    let entries = mf_read_index(registry, name);
    let kept = [];
    var k = 0;
    while k < len(entries) {
        let e = get(entries, k);
        k = k + 1;
        if str(get(e, "version")) != version { push(kept, e); }
    }
    var deps = "";
    let dd = mf_sort_deps(get(root, "deps"));
    var di = 0;
    while di < len(dd) {
        let d = get(dd, di);
        di = di + 1;
        if str(get(d, "kind")) == "registry" {
            if deps != "" { deps = deps + ","; }
            deps = deps + str(get(d, "name")) + "=" + str(get(d, "version"));
        }
    }
    push(kept, {"version": version, "sha256": ck_hex, "yanked": false,
        "email": mf_key_email(key), "pubkey": hex_of(pk), "sig": hex_of(sig), "deps": deps});
    mf_write_index(registry, name, kept);
    println("published " + name + " " + version + " sha256:" + ck_hex);
}


#[needs(fs)]
fn cmd_yank(argv: list) -> unit {
    var spec = "";
    var registry = "";
    var i = 1;
    while i < len(argv) {
        let a = str(get(argv, i));
        if a == "--registry" { i = i + 1; registry = str(get(argv, i)); }
        else if starts_with(a, "-") {
            println("error: unknown yank option `" + a + "`");
            exit(1);
        } else { spec = a; }
        i = i + 1;
    }
    if spec == "" {
        println("error: yank requires <name>@<version>");
        exit(1);
    }
    if registry == "" {
        println("error: yank requires --registry <directory>");
        exit(1);
    }
    let at = find(spec, "@");
    if at < 0 {
        println("error: expected <name>@<version>");
        exit(1);
    }
    let name = slice(spec, 0, at);
    let version = slice(spec, at + 1, len(spec));
    let entries = mf_read_index(registry, name);
    var found = false;
    var i2 = 0;
    while i2 < len(entries) {
        let e = get(entries, i2);
        if str(get(e, "version")) == version {
            set(e, "yanked", true);
            found = true;
        }
        i2 = i2 + 1;
    }
    if !found {
        println("error: `" + name + "` version `" + version + "` not found in registry");
        exit(1);
    }
    mf_write_index(registry, name, entries);
    println("yanked " + name + "@" + version);
}

// ── `mod` 展开（与 Stage 0 `src/main.rs` 的 expand_modules 对齐）──

fn em_rfind(s: str, sub: str) -> int {
    let n = len(sub);
    var i = len(s) - n;
    while i >= 0 {
        if slice(s, i, i + n) == sub { return i; }
        i = i - 1;
    }
    return -1;
}

fn em_is_ident(s: str) -> bool {
    if s == "" { return false; }
    let cs = chars(s);
    var i = 0;
    while i < len(cs) {
        let c = str(get(cs, i));
        let o = ord(c);
        let ok = (o >= 48 && o <= 57) || (o >= 65 && o <= 90) || (o >= 97 && o <= 122) || c == "_" || o >= 128;
        if !ok { return false; }
        i = i + 1;
    }
    return true;
}

fn em_is_std_short(name: str) -> bool {
    if name == "io" || name == "fs" || name == "str" || name == "bytes" || name == "math" { return true; }
    if name == "rand" || name == "testing" || name == "hash" || name == "encoding" || name == "json" { return true; }
    if name == "time" || name == "env" || name == "net" || name == "task" || name == "assert" { return true; }
    if name == "mmio" || name == "option" || name == "result" || name == "atomic" { return true; }
    if name == "path" || name == "process" || name == "regex" || name == "collections" { return true; }
    return false;
}

fn em_parse_mod_head(line: str) -> list {
    let t = trim(line);
    if !starts_with(t, "mod ") { return []; }
    let rest = trim(slice(t, 4, len(t)));
    if ends_with(rest, ";") {
        let name = trim(slice(rest, 0, len(rest) - 1));
        if em_is_ident(name) { return [name, 0]; }
        return [];
    }
    let i = find(rest, "{");
    if i >= 0 {
        let name = trim(slice(rest, 0, i));
        if em_is_ident(name) { return [name, 1]; }
    }
    return [];
}

fn em_is_word_char(c: str) -> bool {
    let o = ord(c);
    return (o >= 48 && o <= 57) || (o >= 65 && o <= 90) || (o >= 97 && o <= 122) || c == "_" || c == ":";
}

fn em_replace_ident_call(line: str, name: str, repl: str) -> str {
    let cs = chars(line);
    let ns = chars(name);
    let n = len(ns);
    var out = "";
    var i = 0;
    while i < len(cs) {
        var boundary = true;
        if i > 0 && em_is_word_char(str(get(cs, i - 1))) { boundary = false; }
        var hit = false;
        if boundary && i + n < len(cs) {
            hit = true;
            var k = 0;
            while k < n {
                if str(get(cs, i + k)) != str(get(ns, k)) { hit = false; break; }
                k = k + 1;
            }
            if hit && str(get(cs, i + n)) != "(" { hit = false; }
        }
        if hit {
            out = out + repl;
            i = i + n;
            continue;
        }
        out = out + str(get(cs, i));
        i = i + 1;
    }
    return out;
}

fn em_replace_module_ref(line: str, name: str, repl: str) -> str {
    let cs = chars(line);
    let pat = chars(name + "::");
    let n = len(pat);
    var out = "";
    var i = 0;
    while i < len(cs) {
        var boundary = true;
        if i > 0 && em_is_word_char(str(get(cs, i - 1))) { boundary = false; }
        var hit = false;
        if boundary && i + n <= len(cs) {
            hit = true;
            var k = 0;
            while k < n {
                if str(get(cs, i + k)) != str(get(pat, k)) { hit = false; break; }
                k = k + 1;
            }
        }
        if hit {
            out = out + repl;
            i = i + n;
            continue;
        }
        out = out + str(get(cs, i));
        i = i + 1;
    }
    return out;
}

fn em_contains(xs: list, s: str) -> bool {
    var i = 0;
    while i < len(xs) {
        if get(xs, i) == s { return true; }
        i = i + 1;
    }
    return false;
}

fn em_fn_names(text: str) -> list {
    let names = [];
    let pubs = [];
    let lines = split(text, "\n");
    var i = 0;
    while i < len(lines) {
        let t = trim(str(get(lines, i)));
        i = i + 1;
        var is_pub = false;
        var rest = t;
        if starts_with(t, "pub ") {
            is_pub = true;
            rest = trim(slice(t, 4, len(t)));
        }
        if starts_with(rest, "fn ") {
            let after = slice(rest, 3, len(rest));
            let lp = find(after, "(");
            var nm = after;
            if lp >= 0 { nm = slice(after, 0, lp); }
            nm = trim(nm);
            if nm != "" && !contains(nm, "::") && !em_contains(names, nm) {
                push(names, nm);
                if is_pub { push(pubs, nm); }
            }
        }
    }
    return [names, pubs];
}

fn em_parent_prefix(prefix: str) -> str {
    var t = prefix;
    while ends_with(t, "::") { t = slice(t, 0, len(t) - 2); }
    let i = em_rfind(t, "::");
    if i < 0 { return ""; }
    return slice(t, 0, i + 2);
}

fn em_trim_start(s: str) -> str {
    let cs = chars(s);
    var i = 0;
    while i < len(cs) {
        let c = str(get(cs, i));
        if c == " " || c == "\t" { i = i + 1; } else { break; }
    }
    return slice(s, i, len(s));
}

fn em_mangle(text: str, prefix: str, force_pub: bool) -> map {
    let info = em_fn_names(text);
    let names = get(info, 0);
    var pubs = get(info, 1);
    if force_pub { pubs = names; }
    let parent = em_parent_prefix(prefix);
    var super_target = parent;
    if parent == "std::" { super_target = ""; }
    var out = "";
    let lines = split(text, "\n");
    var i = 0;
    while i < len(lines) {
        let line = str(get(lines, i));
        i = i + 1;
        let t = em_trim_start(line);
        if starts_with(t, "//") || starts_with(t, "use ") {
            out = out + line + "\n";
            continue;
        }
        var l = line;
        if starts_with(t, "pub ") {
            var indent = "";
            if len(line) > len(t) { indent = slice(line, 0, len(line) - len(t)); }
            l = indent + trim(slice(t, 4, len(t)));
        }
        l = replace(l, "super::", super_target);
        l = replace(l, "self::", "");
        var ni = 0;
        while ni < len(names) {
            let nm = str(get(names, ni));
            ni = ni + 1;
            var mangled = prefix + "__p__" + nm;
            if em_contains(pubs, nm) { mangled = prefix + nm; }
            l = em_replace_ident_call(l, nm, mangled);
        }
        out = out + l + "\n";
    }
    return {"text": out, "pubs": pubs};
}

fn em_dirname(path: str) -> str {
    var idx = em_rfind(path, "/");
    let bidx = em_rfind(path, "\\");
    if bidx > idx { idx = bidx; }
    if idx < 0 { return "."; }
    if idx == 0 { return "/"; }
    return slice(path, 0, idx);
}

fn em_take_inline_block(lines: list, start_idx: int) -> list {
    let first = str(get(lines, start_idx));
    var depth = 0;
    var content = "";
    var idx = start_idx;
    var start_col = 0;
    let lp = find(first, "{");
    if lp >= 0 { start_col = lp + 1; }
    while true {
        let s = str(get(lines, idx));
        var from = 0;
        if idx == start_idx { from = start_col; }
        var k = from;
        while k < len(s) {
            let ch = slice(s, k, k + 1);
            if ch == "{" {
                depth = depth + 1;
                content = content + ch;
            } else if ch == "}" {
                if depth == 0 { return [content, idx]; }
                depth = depth - 1;
                content = content + ch;
            } else {
                content = content + ch;
            }
            k = k + 1;
        }
        content = content + "\n";
        idx = idx + 1;
        if idx >= len(lines) { break; }
        start_col = 0;
    }
    var e = idx;
    if e > len(lines) - 1 { e = len(lines) - 1; }
    return [content, e];
}

#[needs(fs)]
fn em_std_source_dir(entry: str) -> str {
    var dir = em_dirname(entry);
    while true {
        if std::fs::exists(dir + "/std/collections.ru") { return dir + "/std"; }
        if dir == "." || dir == "/" { break; }
        let i = em_rfind(dir, "/");
        if i < 0 { dir = "."; }
        else if i == 0 { dir = "/"; }
        else { dir = slice(dir, 0, i); }
    }
    if std::fs::exists("std/collections.ru") { return "std"; }
    return "";
}

#[needs(fs)]
fn em_expand_prefixed(entry: str, src: str, prefix: str) -> str {
    let base = em_dirname(entry);
    var prefix_text = "";
    let body = [];
    let seen = [];
    let exports = [];
    let aliases = [];
    var has_std_collections = false;
    let lines = split(src, "\n");
    let declared = [];
    var i = 0;
    while i < len(lines) {
        let head = em_parse_mod_head(str(get(lines, i)));
        if len(head) > 0 {
            let nm = str(get(head, 0));
            if !em_contains(declared, nm) { push(declared, nm); }
        }
        i = i + 1;
    }
    let pending_uses = [];
    i = 0;
    while i < len(lines) {
        let line = str(get(lines, i));
        let head = em_parse_mod_head(line);
        if len(head) > 0 {
            let name = str(get(head, 0));
            let is_block = get(head, 1) == 1;
            if em_is_std_short(name) {
                println("error: module name `" + name + "` conflicts with the standard library module `std::" + name + "`; rename the module");
                exit(1);
            }
            if !is_block && em_contains(seen, name) {
                i = i + 1;
                continue;
            }
            let module_prefix = prefix + name + "::";
            var text = "";
            var child_entry = entry;
            if is_block {
                let blk = em_take_inline_block(lines, i);
                text = str(get(blk, 0));
                i = int(get(blk, 1));
            } else {
                let path = base + "/" + name + ".ru";
                if !std::fs::exists(path) {
                    println("error: failed to load module `" + name + "` from `" + path + "`");
                    exit(1);
                }
                text = read_file(path);
                child_entry = path;
            }
            let inner = em_expand_prefixed(child_entry, text, module_prefix);
            let mangled = em_mangle(inner, module_prefix, false);
            prefix_text = prefix_text + str(get(mangled, "text")) + "\n";
            push(seen, name);
            push(exports, {"name": name, "pubs": get(mangled, "pubs")});
            i = i + 1;
            continue;
        }
        let trimmed = trim(line);
        if trimmed == "use std::collections;" { has_std_collections = true; }
        if starts_with(trimmed, "use ") && ends_with(trimmed, ";") {
            let path0 = trim(slice(trimmed, 4, len(trimmed) - 1));
            var path = path0;
            var alias = "";
            let as_idx = find(path0, " as ");
            if as_idx >= 0 {
                path = trim(slice(path0, 0, as_idx));
                alias = trim(slice(path0, as_idx + 4, len(path0)));
            }
            let segs = split(path, "::");
            if len(segs) == 2 && em_contains(declared, str(get(segs, 0))) {
                let module = str(get(segs, 0));
                let sym = str(get(segs, 1));
                var alias_name = alias;
                if alias_name == "" { alias_name = sym; }
                if em_contains(seen, module) {
                    var known = false;
                    var ei = 0;
                    while ei < len(exports) {
                        let ex = get(exports, ei);
                        ei = ei + 1;
                        if str(get(ex, "name")) == module && em_contains(get(ex, "pubs"), sym) { known = true; }
                    }
                    if known {
                        push(aliases, [alias_name, module + "::" + sym]);
                        i = i + 1;
                        continue;
                    }
                    println("error: `use " + module + "::" + sym + "` refers to a missing or private symbol (only `pub fn` are exported)");
                    exit(1);
                }
                push(pending_uses, [module, sym, alias_name]);
                i = i + 1;
                continue;
            }
        }
        push(body, line);
        i = i + 1;
    }
    var pi = 0;
    while pi < len(pending_uses) {
        let pu = get(pending_uses, pi);
        pi = pi + 1;
        let module = str(get(pu, 0));
        let sym = str(get(pu, 1));
        let alias_name = str(get(pu, 2));
        var known = false;
        var ei = 0;
        while ei < len(exports) {
            let ex = get(exports, ei);
            ei = ei + 1;
            if str(get(ex, "name")) == module && em_contains(get(ex, "pubs"), sym) { known = true; }
        }
        if known {
            push(aliases, [alias_name, module + "::" + sym]);
        } else {
            println("error: `use " + module + "::" + sym + "` refers to a missing or private symbol (only `pub fn` are exported)");
            exit(1);
        }
    }
    if has_std_collections && !em_contains(seen, "collections") && prefix == "" {
        let std_dir = em_std_source_dir(entry);
        if std_dir != "" {
            let ctext = read_file(std_dir + "/collections.ru");
            let mangled = em_mangle(ctext, "std::collections::", false);
            prefix_text = prefix_text + str(get(mangled, "text")) + "\n";
        }
    }
    // 单符号 import 与本地同名函数冲突时的明确诊断
    let local_fns = [];
    var bi = 0;
    while bi < len(body) {
        var t = trim(str(get(body, bi)));
        bi = bi + 1;
        if starts_with(t, "pub ") { t = trim(slice(t, 4, len(t))); }
        if starts_with(t, "fn ") {
            let after = slice(t, 3, len(t));
            let lp = find(after, "(");
            var nm = after;
            if lp >= 0 { nm = slice(after, 0, lp); }
            nm = trim(nm);
            if nm != "" { push(local_fns, nm); }
        }
    }
    var ai = 0;
    while ai < len(aliases) {
        let al = get(aliases, ai);
        ai = ai + 1;
        let sym = str(get(al, 0));
        let target = str(get(al, 1));
        if em_contains(local_fns, sym) {
            println("error: `use " + target + "` imports `" + sym + "`, which conflicts with the local function `" + sym + "`; rename one of them or use `use " + target + " as <alias>;`");
            exit(1);
        }
    }
    var body_text = "";
    var li = 0;
    while li < len(body) {
        var l = str(get(body, li));
        li = li + 1;
        var si = 0;
        while si < len(seen) {
            let n = str(get(seen, si));
            si = si + 1;
            l = em_replace_module_ref(l, n, prefix + n + "::");
        }
        var aj = 0;
        while aj < len(aliases) {
            let al = get(aliases, aj);
            aj = aj + 1;
            l = em_replace_ident_call(l, str(get(al, 0)), str(get(al, 1)));
        }
        body_text = body_text + l + "\n";
    }
    if prefix_text == "" && len(aliases) == 0 { return src; }
    return prefix_text + "\n" + body_text;
}

#[needs(fs)]
fn em_expand(entry: str, src: str) -> str {
    // 快速路径：没有 mod 声明与 std::collections 导入时原样返回（避免对超大源码做逐行切分）
    if find(src, "\nmod ") < 0 && !starts_with(src, "mod ") && find(src, "\nuse std::collections;") < 0 && !starts_with(src, "use std::collections;") {
        return src;
    }
    return em_expand_prefixed(entry, src, "");
}

fn default_native_out_path(in_path: str) -> str {
    var i = len(in_path);
    while i > 0 {
        i = i - 1;
        if slice(in_path, i, i + 1) == "." {
            let base: str = slice(in_path, 0, i);
            return base + ".elf";
        }
    }
    return in_path + ".elf";
}

// `ruc build --interface`：把带 `#[export]` 的函数生成 `.rui` 接口契约（P10-1）。
fn interface_out_path(in_path: str) -> str {
    if ends_with(in_path, ".ru") {
        return "" + slice(in_path, 0, len(in_path) - 3) + ".rui";
    }
    return in_path + ".rui";
}

fn file_stem_of(path: str) -> str {
    var i = len(path) - 1;
    while i >= 0 && slice(path, i, i + 1) != "/" { i = i - 1; }
    var base = slice(path, i + 1, len(path));
    if ends_with(base, ".ru") { return slice(base, 0, len(base) - 3); }
    return base;
}

#[needs(fs)]
fn build_interface(st: map, in_path: str, out_path: str) -> unit {
    let items = scan_top_items(st);
    let funcs = get(st, "sema_funcs");
    var sig_text = "";
    var body = "";
    var count = 0;
    var i = 0;
    while i < len(items) {
        let it = get(items, i);
        if get(it, "kind") == "fn" && get(it, "attr") == "export" {
            let name = get(it, "name");
            let info = get(funcs, name);
            let params_desc = get(info, "params_desc");
            var sig = "fn " + name + "(";
            var j = 0;
            while j < len(params_desc) {
                if j > 0 { sig = sig + ", "; }
                sig = sig + get(params_desc, j);
                j = j + 1;
            }
            sig = sig + ")";
            let ret = get(info, "ret");
            if ret != "" { sig = sig + " -> " + ret; }
            let effs = get(info, "effects");
            if len(effs) > 0 {
                sig = sig + " needs { ";
                var k = 0;
                while k < len(effs) {
                    if k > 0 { sig = sig + ", "; }
                    sig = sig + get(effs, k);
                    k = k + 1;
                }
                sig = sig + " }";
            }
            sig_text = sig_text + sig + "\n";
            if count > 0 { body = body + "\n"; }
            body = body + sig + "\n";
            count = count + 1;
        }
        i = i + 1;
    }
    if count == 0 {
        println("error: no functions marked with `#[export]` (add `#[export]` above the functions you want to publish)");
        exit(1);
    }
    let digest = std::hash::sha256(sig_text);
    let abi = slice(digest, 0, 16);
    var text = "// generated by `ruc build --interface`; do not edit\n";
    text = text + "package " + file_stem_of(in_path) + " 0.1.0\n";
    text = text + "abi " + abi + "\n\n";
    text = text + body;
    std::fs::write_file(out_path, text);
    println("built " + out_path + " (" + str(count) + " exported functions)");
}

fn usage() -> unit {
    println("usage: ruc build <file.ru> [-o out.elf]");
    println("       ruc check <file.ru>");
    println("       ruc ir <file.ru> --symbols | --json");
    println("       ruc new <project-name>");
    println("       ruc bench <directory>");
    println("       ruc test <file.ru | directory>");
    println("       ruc serve [--port 7878]");
    println("       ruc remote <file.ru> [--port 7878]");
    println("       ruc self-host [source.ru] [-o out.elf]");
    println("       ruc build <file.ru> --interface [-o out.rui]  |  --lib [-o lib.a]");
    println("       ruc keygen --email <addr> [-o file]");
    println("       ruc sign <file>... --key <keyfile> [-o out.sig]");
    println("       ruc verify <file>... --sig <sigfile> [--pub <hex>]");
    println("       ruc doc [--json] <file.ru>");
    println("       ruc explain <diagnostic-code>");
    println("       ruc targets [--json]");
    println("       ruc ar <file.a> [--json]");
    println("       ruc spec [--json]");
    println("       ruc bindgen <header.h> [-o out.ru] [--json]");
    println("       ruc manifest [--json] <dir|ru.toml>");
    println("       ruc tree [dir]");
    println("       ruc why <package> [dir]");
    println("       ruc add <name> [--path P | --git U [--rev R] | --version V] [--json] [dir]");
    println("       ruc remove <name> [--json] [dir]");
    println("       ruc fetch [--json] [dir]");
    println("       ruc update [--json] [dir]");
    println("       ruc vendor [--json] [dir]");
    println("       ruc publish [dir] --registry <dir> --key <keyfile>");
    println("       ruc yank <name>@<version> --registry <dir>");
    println("       ruc self-update [--check] [--base <url>] [--install-to <path>]");
}

#[needs(env, fs, mmio, net, process, rand, task, time)]
fn create_project(name: str) -> unit {
    if std::fs::exists(name) {
        println("error: project directory already exists: " + name);
        exit(1);
    }
    std::fs::mkdir(name);
    let main_src = "// " + name + " —— rulang 工程入口\nuse std::io;\n\n#[needs(io)]\nfn main() {\n    println(\"Hello, rulang!\");\n    println(\"1 + 2 = \" + str(1 + 2));\n}\n";
    write_file(name + "/main.ru", main_src);
    let toml = "# " + name + " 的 rulang 工程清单\n[package]\nname = \"" + name + "\"\nversion = \"0.1.0\"\nedition = \"ru0.1\"\nentry = \"main.ru\"\n";
    write_file(name + "/ru.toml", toml);
    println("Created " + name + "; run: ruc build " + name + "/main.ru -o " + name + "/main.elf");
}

fn parse_native_args(argv: list) -> map {
    if len(argv) == 0 {
        usage();
        exit(1);
    }
    let first = get(argv, 0);
    if first == "-h" || first == "--help" || first == "help" {
        return {"mode": "help", "in_path": "", "out_path": "", "port": 0,
            "ir_json": false, "ir_symbols": false};
    }
    if first == "serve" {
        var port = 7878;
        var si = 1;
        while si < len(argv) {
            let a = get(argv, si);
            if a == "--port" {
                si = si + 1;
                if si >= len(argv) {
                    println("error: --port requires a number");
                    exit(1);
                }
                port = int(get(argv, si));
            } else {
                println("error: unknown serve option `" + a + "`");
                exit(1);
            }
            si = si + 1;
        }
        return {"mode": "serve", "in_path": "", "out_path": "", "port": port,
            "ir_json": false, "ir_symbols": false};
    }
    if first == "remote" {
        if len(argv) < 2 {
            println("usage: ruc remote <file.ru> [--port 7878]");
            exit(1);
        }
        let rpath = get(argv, 1);
        var rport = 7878;
        var ri = 2;
        while ri < len(argv) {
            let a = get(argv, ri);
            if a == "--port" {
                ri = ri + 1;
                if ri >= len(argv) {
                    println("error: --port requires a number");
                    exit(1);
                }
                rport = int(get(argv, ri));
            } else {
                println("error: unknown remote option `" + a + "`");
                exit(1);
            }
            ri = ri + 1;
        }
        return {"mode": "remote", "in_path": rpath, "out_path": "", "port": rport,
            "ir_json": false, "ir_symbols": false};
    }
    if first == "self-host" {
        var src = "bootstrap/native_compiler/main.ru";
        var out = "ruc_self";
        var j = 1;
        while j < len(argv) {
            let a = get(argv, j);
            if a == "-o" || a == "--output" {
                j = j + 1;
                if j >= len(argv) {
                    println("error: -o requires a path");
                    exit(1);
                }
                out = get(argv, j);
            } else {
                src = a;
            }
            j = j + 1;
        }
        return {"mode": "build", "in_path": src, "out_path": out, "port": 0,
            "ir_json": false, "ir_symbols": false};
    }
    var mode = "build";
    var in_path = first;
    var out_path = "";
    var ir_json = false;
    var ir_symbols = false;
    var target_name = "";
    var iface_only = false;
    var lib_only = false;
    var ai = 1;
    if first == "build" || first == "check" || first == "ir" || first == "new" || first == "bench" || first == "test" || first == "run" || first == "run-bc" {
        mode = first;
        if len(argv) < 2 {
            println("error: missing input file");
            exit(1);
        }
        in_path = get(argv, 1);
        ai = 2;
    }
    if mode == "ir" {
        while ai < len(argv) {
            let a = get(argv, ai);
            if a == "--json" { ir_json = true; }
            else if a == "--symbols" { ir_symbols = true; }
            else {
                println("error: unknown ir option `" + a + "`");
                exit(1);
            }
            ai = ai + 1;
        }
    }
    if mode == "build" {
        out_path = default_native_out_path(in_path);
        while ai < len(argv) {
            let a = get(argv, ai);
            if a == "-o" || a == "--output" {
                ai = ai + 1;
                if ai >= len(argv) {
                    println("error: -o requires a path");
                    exit(1);
                }
                out_path = get(argv, ai);
            } else if a == "--target" {
                ai = ai + 1;
                if ai >= len(argv) {
                    println("error: --target requires a name");
                    exit(1);
                }
                target_name = get(argv, ai);
            } else if a == "--interface" {
                iface_only = true;
            } else if a == "--lib" {
                lib_only = true;
            } else {
                println("error: unknown option `" + a + "`");
                exit(1);
            }
            ai = ai + 1;
        }
        if iface_only && out_path == default_native_out_path(in_path) {
            out_path = interface_out_path(in_path);
        }
        if lib_only && out_path == default_native_out_path(in_path) {
            out_path = lib_out_path(in_path);
        }
    }
    return {"mode": mode, "in_path": in_path, "out_path": out_path, "port": 0,
        "ir_json": ir_json, "ir_symbols": ir_symbols, "target": target_name,
        "iface_only": iface_only, "lib_only": lib_only};
}

// 编译目录下所有 .ru 文件并统计字节码大小与耗时（不递归子目录）。
// 只做前端与字节码生成，不进入原生映像阶段，避免个别样例的后端限制中断整批基准。
#[needs(env, fs, mmio, net, rand, task, time)]
fn bench_directory(dir: str) -> unit {
    let entries = std::fs::list_dir(dir);
    let files = [];
    var i = 0;
    while i < len(entries) {
        let name = get(entries, i);
        if ends_with(name, ".ru") { push(files, dir + "/" + name); }
        i = i + 1;
    }
    if len(files) == 0 {
        println("error: no .ru files found in directory `" + dir + "`");
        exit(1);
    }
    let start = std::time::now_ms();
    var total = 0;
    i = 0;
    while i < len(files) {
        let path = get(files, i);
        let src = em_expand(path, read_file(path));
        let toks = tokenize(src);
        let st = make_stage_state(src, toks);
        compile_program(st);
        let bc = serialize_bytecode(st);
        total = total + len(bc);
        i = i + 1;
    }
    let elapsed = std::time::now_ms() - start;
    println("bench: " + str(len(files)) + " files, " + str(total) + " bytecode bytes, " + str(elapsed) + " ms");
}

// ─────────────────────── 常驻编译服务（serve 子命令） ───────────────────────
// 文本协议（与 Stage 0 ruc serve 的 PING / STATS / COMPILEHEX / QUIT 对齐）：
// 因为 tcp_serve 只能回写字符串，二进制 COMPILE 用 COMPILEHEX 的十六进制文本代替。

let serve_cache = {};
let serve_state = {"hits": 0, "misses": 0, "vfs_files": 0};
// 内嵌解释器的运行时状态：当前程序（供 task::spawn 查函数）与任务结果表。
let vm_runtime_state = {};
let vm_tasks = [];
let vm_task_results = {};
let vm_atomics = [];

// 字节串转小写十六进制。
fn serve_hex(data: bytes) -> str {
    let digits = "0123456789abcdef";
    var out = "";
    var i = 0;
    while i < len(data) {
        let b = get(data, i);
        let hi = b / 16;
        let lo = b % 16;
        out = out + slice(digits, hi, hi + 1) + slice(digits, lo, lo + 1);
        i = i + 1;
    }
    return out;
}

// 编译单个文件，按 "OK HIT|MISS <len> <hex>" 返回。
#[needs(env, fs, mmio, net, rand, task, time)]
fn serve_compile_text(path: str) -> str {
    if !std::fs::exists(path) {
        return "ERR cannot read `" + path + "`";
    }
    let src = em_expand(path, read_file(path));
    let fp = fnv1a(src);
    if has(serve_cache, fp) {
        set(serve_state, "hits", get(serve_state, "hits") + 1);
        let cached = get(serve_cache, fp);
        return "OK HIT " + str(len(cached) / 2) + " " + cached;
    }
    let toks = tokenize(src);
    let st = make_stage_state(src, toks);
    compile_program(st);
    let bc = serialize_bytecode(st);
    let hex = serve_hex(bc);
    set(serve_cache, fp, hex);
    set(serve_state, "misses", get(serve_state, "misses") + 1);
    set(serve_state, "vfs_files", len(serve_cache));
    return "OK MISS " + str(len(bc)) + " " + hex;
}

// 单行请求处理入口（供 tcp_serve 按函数名调用）。

#[needs(env, fs, mmio, net, rand, task, time)]
fn serve_handler(req: str) -> str {
    if req == "PING" { return "OK PONG\n"; }
    if req == "QUIT" { return "OK BYE\n"; }
    if req == "STATS" {
        return "OK hits=" + str(get(serve_state, "hits")) + " misses=" + str(get(serve_state, "misses")) + " vfs_files=" + str(get(serve_state, "vfs_files")) + "\n";
    }
    if starts_with(req, "COMPILEHEX ") {
        return serve_compile_text(slice(req, 11, len(req))) + "\n";
    }
    if starts_with(req, "COMPILE ") {
        return "ERR binary COMPILE is not supported by the native serve; use COMPILEHEX <path>\n";
    }
    return "ERR unknown command; supported: PING / STATS / COMPILE <path> / COMPILEHEX <path> / QUIT\n";
}

// serve [--port N]：启动常驻编译服务（仅监听 127.0.0.1，max_requests=0 表示常驻）。
#[needs(net)]
fn serve_forever(port: int) -> unit {
    println("ruc serve started on 127.0.0.1:" + str(port) + " (in-memory VFS + content-addressed cache)");
    std::net::tcp_serve(port, "serve_handler", 0);
}

// remote <file.ru> [--port 7878]：向常驻编译服务请求编译（COMPILEHEX 文本协议）。
#[needs(net)]
fn remote_compile(path: str, port: int) -> unit {
    let resp = std::net::tcp_connect("127.0.0.1", port, "COMPILEHEX " + path + "\n");
    let line = trim(resp);
    if !starts_with(line, "OK ") {
        println(line);
        exit(1);
    }
    let parts = split(line, " ");
    if len(parts) < 4 {
        println("error: malformed serve response: " + line);
        exit(1);
    }
    let state = get(parts, 1);
    let size = int(get(parts, 2));
    let hex = get(parts, 3);
    if len(hex) / 2 != size {
        println("error: serve response byte count mismatch: " + line);
        exit(1);
    }
    if state == "HIT" {
        println("server returned " + path + " (" + str(size) + " bytes, cache hit)");
    } else {
        println("server returned " + path + " (" + str(size) + " bytes, compiled and cached)");
    }
}

// ─────────────────────── 内嵌字节码解释器（run / run-bc） ───────────────────────

fn vm_const_tag(consts: list, index: int) -> int {
    return get(get(consts, index), "tag");
}

fn vm_const_int(consts: list, index: int) -> int {
    return get(get(consts, index), "integer");
}

fn vm_const_bool(consts: list, index: int) -> bool {
    return get(get(consts, index), "bool");
}

fn vm_const_str(consts: list, index: int) -> str {
    return get(get(consts, index), "text");
}

fn vm_const_bytes(consts: list, index: int) -> bytes {
    return get(get(consts, index), "bytes");
}

fn vm_func_name(funcs: list, index: int, consts: list) -> str {
    return get(get(funcs, index), "name");
}

fn vm_any(v: any) -> any {
    return v;
}

fn vm_new_map() -> any {
    let m = {};
    return m;
}

fn vm_truthy(v: any) -> bool {
    let t = type_of(v);
    if t == "bool" { return v == true; }
    if t == "int" { return v != 0; }
    if t == "str" { return len(v) > 0; }
    if t == "list" { return len(v) > 0; }
    if t == "map" { return len(v) > 0; }
    return false;
}

// 把解释器操作数栈上的 any 盒值转成整数（供内建参数使用）。
fn vm_as_int(v: any) -> int {
    let kind = type_of(v);
    if kind == "int" || kind == "str" { return int(str(v)); }
    if kind == "bool" {
        if vm_truthy(v) { return 1; }
        return 0;
    }
    return 0;
}

// 定宽整数转换的范围检查（与 Stage 0 的诊断文本一致）。
fn vm_width_check(v: int, lo: int, hi: int) -> int {
    if v < lo || v > hi {
        println("integer " + str(v) + " is outside range " + str(lo) + "..=" + str(hi));
        exit(1);
    }
    return v;
}


// 按容器类型分派 slice（str / bytes / list），不依赖类型窄化。
fn vm_slice(container: any, lo: int, hi: int) -> any {
    let kind = type_of(container);
    if kind == "str" { return slice(str(container), lo, hi); }
    if kind == "bytes" {
        let out = bytes_of("");
        var bi = lo;
        while bi < hi {
            push(out, vm_as_int(get(container, bi)));
            bi = bi + 1;
        }
        return out;
    }
    if kind == "list" {
        let out = [];
        var li = lo;
        while li < hi {
            push(out, get(container, li));
            li = li + 1;
        }
        return out;
    }
    return container;
}

#[needs(env, fs, mmio, net, task, time)]
fn vm_builtin(name: str, argc: int, stack: list, script_args: list) -> unit {
    if name == "print" || name == "std::io::print" || name == "println" || name == "std::io::println" {
        var i = 0;
        var text = "";
        while i < argc {
            let v = get(stack, len(stack) - argc + i);
            if i > 0 { text = text + " "; }
            text = text + str(v);
            i = i + 1;
        }
        i = 0;
        while i < argc { pop(stack); i = i + 1; }
        if name == "println" || name == "std::io::println" { println(text); }
        else { print(text); }
        push(stack, 0);
    } else if name == "str" || name == "std::core::to_str" {
        let v = pop(stack);
        push(stack, str(v));
    } else if name == "len" || name == "std::str::len" {
        let v = pop(stack);
        push(stack, len(v));
    } else if name == "type_of" || name == "std::core::type_of" {
        let v = pop(stack);
        push(stack, type_of(v));
    } else if name == "assert" || name == "assert::that" || name == "std::assert::that" {
        let v = pop(stack);
        if vm_truthy(v) == false { println("assertion failed"); exit(1); }
        push(stack, 0);
    } else if name == "assert::eq" || name == "std::assert::eq" {
        let right = pop(stack);
        let left = pop(stack);
        if left != right { println("assertion failed"); exit(1); }
        push(stack, 0);
    } else if name == "abs" || name == "std::math::abs" {
        let v = pop(stack);
        if v < 0 { push(stack, 0 - v); } else { push(stack, v); }
    } else if name == "min" || name == "std::math::min" {
        let y = pop(stack);
        let x = pop(stack);
        if x < y { push(stack, x); } else { push(stack, y); }
    } else if name == "max" || name == "std::math::max" {
        let y = pop(stack);
        let x = pop(stack);
        if x > y { push(stack, x); } else { push(stack, y); }
    } else if name == "panic" || name == "std::core::panic" {
        let v = pop(stack);
        println(str(v));
        exit(1);
    } else if name == "exit" || name == "std::io::exit" {
        exit(1);
    } else if name == "args" || name == "std::io::args" {
        push(stack, script_args);
    } else if name == "push" || name == "std::core::push" {
        let v = pop(stack);
        let c = pop(stack);
        push(c, v);
        push(stack, 0);
    } else if name == "pop" || name == "std::core::pop" {
        let c = pop(stack);
        push(stack, pop(c));
    } else if name == "get" || name == "std::core::get" {
        let k = pop(stack);
        let c = pop(stack);
        push(stack, get(c, k));
    } else if name == "set" || name == "std::core::set" {
        let v = pop(stack);
        let k = pop(stack);
        let c = pop(stack);
        c[k] = v;
        push(stack, 0);
    } else if name == "has" || name == "std::core::has" {
        let k = pop(stack);
        let c = pop(stack);
        push(stack, has(c, k));
    } else if name == "del" || name == "std::core::del" {
        let k = pop(stack);
        let c = pop(stack);
        del(c, k);
        push(stack, 0);
    } else if name == "keys" || name == "std::core::keys" {
        let c = pop(stack);
        let ks = keys(c);
        // keys() 的结果必须显式按 any 装箱：先压入一个 any 值再弹出，
        // 让 out 在首次绑定时就成为 list:any，避免被推断成 list:str 后按裸元素解引用。
        let out = [];
        push(out, c);
        pop(out);
        var ki = 0;
        while ki < len(ks) {
            push(out, vm_any(ks[ki]));
            ki = ki + 1;
        }
        push(stack, out);
    } else if name == "split" || name == "std::str::split" {
        let sep = str(pop(stack));
        let text = str(pop(stack));
        push(stack, split(text, sep));
    } else if name == "join" || name == "std::str::join" {
        let sep = str(pop(stack));
        let items = pop(stack);
        var joined = "";
        var ji = 0;
        while ji < len(items) {
            if ji > 0 { joined = joined + sep; }
            joined = joined + str(get(items, ji));
            ji = ji + 1;
        }
        push(stack, joined);
    } else if name == "contains" || name == "std::str::contains" {
        let needle = str(pop(stack));
        let text = str(pop(stack));
        push(stack, contains(text, needle));
    } else if name == "fnv1a" || name == "std::hash::fnv1a" {
        let v = str(pop(stack));
        push(stack, fnv1a(v));
    } else if name == "sha256" || name == "std::hash::sha256" {
        let v = str(pop(stack));
        push(stack, sha256(v));
    } else if name == "trim" || name == "std::str::trim" {
        push(stack, trim(str(pop(stack))));
    } else if name == "upper" || name == "std::str::upper" {
        push(stack, upper(str(pop(stack))));
    } else if name == "lower" || name == "std::str::lower" {
        push(stack, lower(str(pop(stack))));
    } else if name == "find" || name == "std::str::find" {
        let needle = str(pop(stack));
        let text = str(pop(stack));
        push(stack, find(text, needle));
    } else if name == "replace" || name == "std::str::replace" {
        let replacement = str(pop(stack));
        let old_text = str(pop(stack));
        let text = str(pop(stack));
        push(stack, replace(text, old_text, replacement));
    } else if name == "starts_with" || name == "std::str::starts_with" {
        let prefix = str(pop(stack));
        let text = str(pop(stack));
        push(stack, starts_with(text, prefix));
    } else if name == "ends_with" || name == "std::str::ends_with" {
        let suffix = str(pop(stack));
        let text = str(pop(stack));
        push(stack, ends_with(text, suffix));
    } else if name == "slice" || name == "std::core::slice" || name == "std::str::slice" || name == "std::bytes::slice" {
        let hi = vm_as_int(pop(stack));
        let lo = vm_as_int(pop(stack));
        push(stack, vm_slice(pop(stack), lo, hi));
    } else if name == "chars" || name == "std::str::chars" {
        push(stack, chars(str(pop(stack))));
    } else if name == "ord" || name == "std::str::ord" {
        push(stack, ord(str(pop(stack))));
    } else if name == "chr" || name == "std::str::chr" {
        push(stack, chr(vm_as_int(pop(stack))));
    } else if name == "pow" || name == "std::math::pow" {
        let exponent = vm_as_int(pop(stack));
        let base = vm_as_int(pop(stack));
        push(stack, pow(base, exponent));
    } else if name == "sqrt" || name == "std::math::sqrt" {
        push(stack, sqrt(vm_as_int(pop(stack))));
    } else if name == "gcd" || name == "std::math::gcd" {
        let right = vm_as_int(pop(stack));
        let left = vm_as_int(pop(stack));
        push(stack, gcd(left, right));
    } else if name == "clamp" || name == "std::math::clamp" {
        let upper_bound = vm_as_int(pop(stack));
        let lower_bound = vm_as_int(pop(stack));
        push(stack, clamp(vm_as_int(pop(stack)), lower_bound, upper_bound));
    } else if name == "int" || name == "std::core::to_int" {
        push(stack, vm_as_int(pop(stack)));
    } else if name == "bool" || name == "std::core::to_bool" {
        push(stack, vm_truthy(pop(stack)));
    } else if name == "bytes_of" || name == "std::bytes::from_str" {
        push(stack, bytes_of(str(pop(stack))));
    } else if name == "text_of" || name == "std::bytes::to_str" {
        push(stack, str(pop(stack)));
    } else if name == "assert::fail" || name == "std::assert::fail" {
        println(str(pop(stack)));
        exit(1);
    } else if name == "is_some" || name == "std::option::is_some" || name == "is_ok" || name == "std::result::is_ok" {
        let pair = pop(stack);
        push(stack, pair[0] == 1);
    } else if name == "is_none" || name == "std::option::is_none" || name == "is_err" || name == "std::result::is_err" {
        let pair = pop(stack);
        push(stack, pair[0] == 0);
    } else if name == "unwrap_or" || name == "std::option::unwrap_or" || name == "std::result::unwrap_or" {
        let fallback = pop(stack);
        let pair = pop(stack);
        if pair[0] == 1 { push(stack, pair[1]); } else { push(stack, fallback); }
    } else if name == "unwrap_err" || name == "std::result::unwrap_err" {
        let pair = pop(stack);
        if pair[0] == 0 { push(stack, pair[1]); } else { println("unwrap_err failed"); exit(1); }
    } else if name == "json_parse" || name == "std::json::parse" {
        push(stack, std::json::parse(str(pop(stack))));
    } else if name == "json_stringify" || name == "std::json::stringify" {
        push(stack, std::json::stringify(pop(stack)));
    } else if name == "hex_encode" || name == "std::encoding::hex_encode" {
        push(stack, hex_encode(str(pop(stack))));
    } else if name == "hex_decode" || name == "std::encoding::hex_decode" {
        // 逐字节构造 bytes（与 bytes_of 相同布局），避免直接使用 hex_decode 助手时 any 盒化异常。
        let text = lower(str(pop(stack)));
        let digits = "0123456789abcdef";
        let decoded = bytes_of("");
        var hi = 0;
        while hi + 1 < len(text) {
            let high = find(digits, slice(text, hi, hi + 1));
            let low = find(digits, slice(text, hi + 1, hi + 2));
            if high < 0 || low < 0 {
                println("hex_decode: invalid hex input");
                exit(1);
            }
            push(decoded, high * 16 + low);
            hi = hi + 2;
        }
        push(stack, decoded);
    } else if name == "now_ms" || name == "std::time::now_ms" {
        push(stack, std::time::now_ms());
    } else if name == "now_sec" || name == "std::time::now_sec" {
        push(stack, std::time::now_sec());
    } else if name == "sleep_ms" || name == "std::time::sleep_ms" {
        std::time::sleep_ms(vm_as_int(pop(stack)));
        push(stack, 0);
    } else if name == "env_get" || name == "std::env::get" {
        push(stack, std::env::get(str(pop(stack))));
    } else if name == "cwd" || name == "std::env::cwd" {
        push(stack, std::env::cwd());
    } else if name == "read_file" || name == "std::fs::read_file" {
        push(stack, read_file(str(pop(stack))));
    } else if name == "std::fs::read_bytes" {
        push(stack, std::fs::read_bytes(str(pop(stack))));
    } else if name == "write_file" || name == "std::fs::write_file" {
        let content = str(pop(stack));
        let path = str(pop(stack));
        write_file(path, content);
        push(stack, 0);
    } else if name == "append_file" || name == "std::fs::append_file" {
        let content = str(pop(stack));
        let path = str(pop(stack));
        append_file(path, content);
        push(stack, 0);
    } else if name == "file_exists" || name == "std::fs::exists" {
        push(stack, std::fs::exists(str(pop(stack))));
    } else if name == "is_dir" || name == "std::fs::is_dir" {
        push(stack, std::fs::is_dir(str(pop(stack))));
    } else if name == "list_dir" || name == "std::fs::list_dir" {
        push(stack, std::fs::list_dir(str(pop(stack))));
    } else if name == "mkdir" || name == "std::fs::mkdir" {
        std::fs::mkdir(str(pop(stack)));
        push(stack, 0);
    } else if name == "remove_file" || name == "std::fs::remove" {
        remove_file(str(pop(stack)));
        push(stack, 0);
    } else if name == "tcp_connect" || name == "std::net::tcp_connect" {
        let payload = str(pop(stack));
        let port = vm_as_int(pop(stack));
        let host = str(pop(stack));
        push(stack, std::net::tcp_connect(host, port, payload));
    } else if name == "http_get" || name == "std::net::http_get" {
        push(stack, std::net::http_get(str(pop(stack))));
    } else if name == "http_post" || name == "std::net::http_post" {
        let body = str(pop(stack));
        let url = str(pop(stack));
        push(stack, std::net::http_post(url, body));
    } else if name == "task_chan" || name == "std::task::chan" {
        push(stack, []);
    } else if name == "task_send" || name == "std::task::send" {
        let value = pop(stack);
        let channel = pop(stack);
        push(channel, value);
        push(stack, 0);
    } else if name == "task_recv" || name == "std::task::recv" {
        let channel = pop(stack);
        push(stack, pop(channel));
    } else if name == "task_join" || name == "std::task::join" {
        let id = vm_as_int(pop(stack));
        if id >= 0 && id < len(vm_tasks) {
            push(stack, get(vm_tasks, id));
        } else {
            push(stack, 0);
        }
    } else if name == "wait_all" || name == "std::task::wait_all" {
        push(stack, 0);
    } else if name == "task_spawn" || name == "std::task::spawn" {
        let argv = pop(stack);
        let fname = str(pop(stack));
        let program = get(vm_runtime_state, "program");
        let funcs = get(program, "funcs");
        let consts = get(program, "consts");
        var target = -1;
        var fi = 0;
        while fi < len(funcs) {
            if vm_func_name(funcs, fi, consts) == fname { target = fi; }
            fi = fi + 1;
        }
        if target < 0 {
            println("task::spawn: undefined function `" + fname + "`");
            exit(1);
        }
        let call_args = [];
        if type_of(argv) == "list" {
            var ai = 0;
            while ai < len(argv) {
                push(call_args, get(argv, ai));
                ai = ai + 1;
            }
        }
        vm_run_from_args(program, [], target, call_args);
        let result = get(vm_task_results, "last");
        push(vm_tasks, result);
        push(stack, len(vm_tasks) - 1);
    } else if name == "mmio_read8" || name == "std::mmio::read8"
        || name == "mmio_read16" || name == "std::mmio::read16"
        || name == "mmio_read32" || name == "std::mmio::read32"
        || name == "mmio_read64" || name == "std::mmio::read64"
        || name == "mmio_write8" || name == "std::mmio::write8"
        || name == "mmio_write16" || name == "std::mmio::write16"
        || name == "mmio_write32" || name == "std::mmio::write32"
        || name == "mmio_write64" || name == "std::mmio::write64"
        || name == "mmio_barrier" || name == "std::mmio::barrier" {
        println("std::mmio is only available on bare-metal targets");
        exit(1);
    } else if name == "atomic_new" || name == "std::atomic::new" {
        let v = pop(stack);
        push(vm_atomics, v);
        push(stack, len(vm_atomics) - 1);
    } else if name == "atomic_load" || name == "std::atomic::load" {
        let id = vm_as_int(pop(stack));
        push(stack, get(vm_atomics, id));
    } else if name == "atomic_store" || name == "std::atomic::store" {
        let v = pop(stack);
        let id = vm_as_int(pop(stack));
        set(vm_atomics, id, v);
        push(stack, 0);
    } else if name == "atomic_fetch_add" || name == "std::atomic::fetch_add" {
        let delta = vm_as_int(pop(stack));
        let id = vm_as_int(pop(stack));
        let old = get(vm_atomics, id);
        set(vm_atomics, id, old + delta);
        push(stack, old);
    } else if name == "atomic_compare_exchange" || name == "std::atomic::compare_exchange" {
        let replacement = pop(stack);
        let expected = pop(stack);
        let id = vm_as_int(pop(stack));
        let current = get(vm_atomics, id);
        if current == expected {
            set(vm_atomics, id, replacement);
            push(stack, true);
        } else {
            push(stack, false);
        }
    } else if name == "atomic_fence" || name == "std::atomic::fence" {
        push(stack, 0);
    } else if name == "i8" || name == "std::core::to_i8" {
        push(stack, vm_width_check(vm_as_int(pop(stack)), -128, 127));
    } else if name == "i16" || name == "std::core::to_i16" {
        push(stack, vm_width_check(vm_as_int(pop(stack)), -32768, 32767));
    } else if name == "i32" || name == "std::core::to_i32" {
        push(stack, vm_width_check(vm_as_int(pop(stack)), -2147483648, 2147483647));
    } else if name == "i64" || name == "std::core::to_i64" {
        push(stack, vm_as_int(pop(stack)));
    } else if name == "u8" || name == "std::core::to_u8" {
        push(stack, vm_width_check(vm_as_int(pop(stack)), 0, 255));
    } else if name == "u16" || name == "std::core::to_u16" {
        push(stack, vm_width_check(vm_as_int(pop(stack)), 0, 65535));
    } else if name == "u32" || name == "std::core::to_u32" {
        push(stack, vm_width_check(vm_as_int(pop(stack)), 0, 4294967295));
    } else if name == "u64" || name == "std::core::to_u64" {
        push(stack, vm_width_check(vm_as_int(pop(stack)), 0, 9223372036854775807));
    } else if name == "some" || name == "option::some" || name == "std::option::some" || name == "ok" || name == "result::ok" || name == "std::result::ok" {

        let v = pop(stack);
        push(stack, [1, v]);
    } else if name == "none" || name == "option::none" || name == "std::option::none" || name == "err" || name == "result::err" || name == "std::result::err" {
        if argc > 0 { pop(stack); }
        push(stack, [0, 0]);
    } else if name == "unwrap" || name == "option::unwrap" || name == "std::option::unwrap" || name == "result::unwrap" || name == "std::result::unwrap" {
        let pair = pop(stack);
        if pair[0] == 1 { push(stack, pair[1]); }
        else { println("unwrap failed"); exit(1); }
    } else {
        println("run: unsupported builtin `" + name + "`");
        exit(1);
    }
}

#[needs(env, fs, mmio, net, task, time)]
fn vm_run(program: map, script_args: list) -> any {
    return vm_run_from(program, script_args, get(program, "entry"));
}

// 从指定函数入口启动解释器（test 子命令用它在同一份程序上逐个调用测试函数）。
#[needs(env, fs, mmio, net, task, time)]
fn vm_run_from(program: map, script_args: list, entry: int) -> any {
    return vm_run_from_args(program, script_args, entry, []);
}

// 带实参入口（task::spawn 用）。
#[needs(env, fs, mmio, net, task, time)]
fn vm_run_from_args(program: map, script_args: list, entry: int, call_args: list) -> any {
    set(vm_runtime_state, "program", program);
    let consts = get(program, "consts");
    let funcs = get(program, "funcs");
    let stack = [];
    let slots = [];
    push(stack, vm_any(0));
    let frames = [];
    let globals = {};
    let names = {};
    var fi = 0;
    while fi < len(funcs) {
        set(names, vm_func_name(funcs, fi, consts), fi);
        fi = fi + 1;
    }
    var fid = entry;
    var pc = 0;
    var base = 0;
    let initial_locals = get(get(funcs, entry), "locals");
    var li = 0;
    while li < initial_locals {
        if li < len(call_args) { push(slots, get(call_args, li)); }
        else { push(slots, vm_any(0)); }
        li = li + 1;
    }
    while true {
        let code = get(get(funcs, fid), "code");
        let off = pc * 16;
        let op = get(code, off);
        let op_a = read_operand(code, off + 2, 2);
        let op_b = read_operand(code, off + 4, 4);
        let op_c = read_operand(code, off + 8, 4);
        if op == 0 { pc = pc + 1; }
        else if op == 1 {
            let tag = vm_const_tag(consts, op_b);
            if tag == 0 { push(stack, vm_const_int(consts, op_b)); }
            else if tag == 1 { push(stack, vm_const_bool(consts, op_b)); }
            else if tag == 2 { push(stack, vm_const_str(consts, op_b)); }
            else { push(stack, vm_const_bytes(consts, op_b)); }
            pc = pc + 1;
        }
        else if op == 2 { push(stack, get(slots, base + op_a)); pc = pc + 1; }
        else if op == 3 { set(slots, base + op_a, pop(stack)); pc = pc + 1; }
        else if op == 4 {
            let name = vm_const_str(consts, op_b);
            if has(globals, name) { push(stack, get(globals, name)); } else { push(stack, 0); }
            pc = pc + 1;
        }
        else if op == 5 {
            let name = vm_const_str(consts, op_b);
            set(globals, name, pop(stack));
            pc = pc + 1;
        }
        else if op == 6 { pop(stack); pc = pc + 1; }
        else if op == 7 { push(stack, get(stack, len(stack) - 1)); pc = pc + 1; }
        else if op == 8 {
            let right = pop(stack);
            let left = pop(stack);
            push(stack, left + right);
            pc = pc + 1;
        }
        else if op == 9 {
            let right = pop(stack);
            let left = pop(stack);
            push(stack, left - right);
            pc = pc + 1;
        }
        else if op == 10 {
            let right = pop(stack);
            let left = pop(stack);
            push(stack, left * right);
            pc = pc + 1;
        }
        else if op == 11 {
            let right = pop(stack);
            let left = pop(stack);
            push(stack, left / right);
            pc = pc + 1;
        }
        else if op == 12 {
            let right = pop(stack);
            let left = pop(stack);
            push(stack, left % right);
            pc = pc + 1;
        }
        else if op == 13 {
            let value = pop(stack);
            push(stack, 0 - value);
            pc = pc + 1;
        }
        else if op == 14 {
            let right = pop(stack);
            let left = pop(stack);
            push(stack, left == right);
            pc = pc + 1;
        }
        else if op == 15 {
            let right = pop(stack);
            let left = pop(stack);
            push(stack, left != right);
            pc = pc + 1;
        }
        else if op == 16 {
            let right = pop(stack);
            let left = pop(stack);
            push(stack, left < right);
            pc = pc + 1;
        }
        else if op == 17 {
            let right = pop(stack);
            let left = pop(stack);
            push(stack, left <= right);
            pc = pc + 1;
        }
        else if op == 18 {
            let right = pop(stack);
            let left = pop(stack);
            push(stack, left > right);
            pc = pc + 1;
        }
        else if op == 19 {
            let right = pop(stack);
            let left = pop(stack);
            push(stack, left >= right);
            pc = pc + 1;
        }
        else if op == 20 {
            let value = pop(stack);
            push(stack, vm_truthy(value) == false);
            pc = pc + 1;
        }
        else if op == 21 {
            let key = pop(stack);
            let container = pop(stack);
            push(stack, container[key]);
            pc = pc + 1;
        }
        else if op == 22 {
            let val = pop(stack);
            let key = pop(stack);
            let container = pop(stack);
            container[key] = val;
            push(stack, val);
            pc = pc + 1;
        }
        else if op == 23 {
            let value = pop(stack);
            push(stack, len(value));
            pc = pc + 1;
        }
        else if op == 24 { pc = op_b; }
        else if op == 25 {
            let cond = vm_truthy(pop(stack));
            if cond { pc = pc + 1; } else { pc = op_b; }
        }
        else if op == 26 {
            let cond = vm_truthy(pop(stack));
            if cond { pc = op_b; } else { pc = pc + 1; }
        }
        else if op == 27 {
            let name = vm_const_str(consts, op_b);
            if has(names, name) {
                let target = get(names, name);
                let new_base = len(slots);
                let target_locals = get(get(funcs, target), "locals");
                var k = 0;
                while k < target_locals { push(slots, 0); k = k + 1; }
                k = 0;
                while k < op_c {
                    set(slots, new_base + k, get(stack, len(stack) - op_c + k));
                    k = k + 1;
                }
                k = 0;
                while k < op_c { pop(stack); k = k + 1; }
                push(frames, vm_any([fid, pc + 1, base]));
                fid = target;
                base = new_base;
                pc = 0;
            } else {
                vm_builtin(name, op_c, stack, script_args);
                pc = pc + 1;
            }
        }
        else if op == 28 {
            let result = pop(stack);
            if len(frames) == 0 { set(vm_task_results, "last", result); return result; }
            while len(slots) > base { pop(slots); }
            let frame = pop(frames);
            fid = frame[0];
            pc = frame[1];
            base = frame[2];
            push(stack, result);
        }
        else if op == 29 {
            let items = [];
            var k = op_c;
            var temp = [];
            while k > 0 { k = k - 1; push(temp, pop(stack)); }
            while len(temp) > 0 { push(items, pop(temp)); }
            push(stack, items);
            pc = pc + 1;
        }
        else if op == 30 {
            let m = vm_new_map();
            var j = op_c;
            while j > 0 {
                j = j - 1;
                let val = pop(stack);
                let key = pop(stack);
                m[key] = val;
            }
            push(stack, m);
            pc = pc + 1;
        }
        else if op == 31 { push(stack, true); pc = pc + 1; }
        else if op == 32 { push(stack, false); pc = pc + 1; }
        else if op == 33 { push(stack, 0); pc = pc + 1; }
        else if op == 34 {
            let end = pop(stack);
            let start = pop(stack);
            var range = [];
            var x = start;
            while x < end { push(range, x); x = x + 1; }
            push(stack, range);
            pc = pc + 1;
        }
        else if op == 35 {
            let pair = pop(stack);
            if pair[0] == 1 {
                push(stack, pair[1]);
                pc = pc + 1;
            } else {
                while len(slots) > base { pop(slots); }
                if len(frames) == 0 { return pair; }
                let frame = pop(frames);
                fid = frame[0];
                pc = frame[1];
                base = frame[2];
                push(stack, pair);
            }
        }
        else if op == 36 { pop(stack); pc = pc + 1; }
        else if op == 37 || op == 38 || op == 39 { pc = pc + 1; }
        else {
            println("run: unsupported opcode " + str(op));
            exit(1);
        }
    }
    return 0;
}

// 运行单个 .ru 文件或目录内所有 #[test] 函数（内嵌字节码解释器）。
#[needs(env, fs, mmio, net, rand, task, time)]
fn run_tests(path: str) -> unit {
    let files = [];
    if ends_with(path, ".ru") {
        push(files, path);
    } else {
        let entries = std::fs::list_dir(path);
        var i = 0;
        while i < len(entries) {
            let name = get(entries, i);
            if ends_with(name, ".ru") { push(files, path + "/" + name); }
            i = i + 1;
        }
    }
    if len(files) == 0 {
        println("error: no .ru files found in `" + path + "`");
        exit(1);
    }
    var total = 0;
    var passed = 0;
    var fi = 0;
    while fi < len(files) {
        let file = get(files, fi);
        let src = em_expand(file, read_file(file));
        let toks = tokenize(src);
        let st = make_stage_state(src, toks);
        compile_program(st);
        let sema = get(st, "sema_funcs");
        let program = decode_program(serialize_bytecode(st));
        let funcs = get(program, "funcs");
        let consts = get(program, "consts");
        var k = 0;
        while k < len(funcs) {
            let fname = vm_func_name(funcs, k, consts);
            if has(sema, fname) {
                let sig = get(sema, fname);
                if has(sig, "is_test") {
                    if get(sig, "is_test") {
                        total = total + 1;
                        vm_run_from(program, [], k);
                        passed = passed + 1;
                        println("  PASS " + file + "::" + fname);
                    }
                }
            }
            k = k + 1;
        }
        fi = fi + 1;
    }
    println("");
    println("Tests finished: " + str(passed) + " passed / " + str(total) + " total");
}

// ── `ruc self-update`（P10-1 收尾）：与 Stage 0 对齐的下载/校验/替换流程 ──
// native 种子是原生二进制，不能用 `std::net`（原生后端未实现），这里用 libc 的 `system()`
// 调 curl / tar / sha256sum（Windows 用 curl.exe / tar.exe 也应可用，校验仍走 sha256sum）。

extern "C" {
    fn system(cmd: str) -> int;
}

fn su_version() -> str {
    return "0.0.1";
}

fn su_quote(s: str) -> str {
    return "\"" + s + "\"";
}

#[needs(ffi "libc")]
fn su_run(cmd: str) -> int {
    var rc = 0;
    unsafe { rc = system(cmd); }
    return rc;
}

#[needs(env, fs)]
fn su_temp(name: str) -> str {
    let t = std::env::get("TMPDIR");
    if t != "" { return "" + t + "/" + name; }
    let t2 = std::env::get("TEMP");
    if t2 != "" { return "" + t2 + "/" + name; }
    if std::fs::exists("/tmp") { return "/tmp/" + name; }
    return name;
}

fn su_json_field(text: str, key: str) -> str {
    let needle = "\"" + key + "\"";
    let idx = find(text, needle);
    if idx < 0 { return ""; }
    var i = idx + len(needle);
    while i < len(text) {
        let c = slice(text, i, i + 1);
        if c == " " || c == "\t" || c == "\n" || c == "\r" || c == ":" {
            i = i + 1;
        } else {
            break;
        }
    }
    if slice(text, i, i + 1) != "\"" { return ""; }
    i = i + 1;
    var out = "";
    while i < len(text) {
        let c = slice(text, i, i + 1);
        if c == "\\" {
            i = i + 1;
            let e = slice(text, i, i + 1);
            if e == "n" { out = out + "\n"; }
            else { out = out + e; }
            i = i + 1;
            continue;
        }
        if c == "\"" { break; }
        out = out + c;
        i = i + 1;
    }
    return out;
}

fn su_asset_url(text: str, asset: str) -> str {
    let idx = find(text, asset);
    if idx < 0 { return ""; }
    return su_json_field(slice(text, idx, len(text)), "browser_download_url");
}

#[needs(env)]
fn su_asset_name() -> str {
    if host_target_name() == "windows-x86_64" { return "ruc-windows-x86_64.zip"; }
    return "ruc-linux-x86_64.tar.gz";
}

fn su_first_hex(text: str) -> str {
    var out = "";
    var i = 0;
    while i < len(text) {
        let c = slice(text, i, i + 1);
        if c == " " || c == "\t" || c == "\n" || c == "\r" { break; }
        out = out + c;
        i = i + 1;
    }
    if len(out) != 64 { return ""; }
    return lower(out);
}

#[needs(env, fs, io, ffi "libc")]
fn cmd_self_update(argv: list) -> unit {
    var check = false;
    var base = "";
    var install_to = "";
    var i = 1;
    while i < len(argv) {
        let a = str(get(argv, i));
        if a == "--check" { check = true; }
        else if a == "--base" { i = i + 1; base = str(get(argv, i)); }
        else if a == "--install-to" { i = i + 1; install_to = str(get(argv, i)); }
        else {
            println("error: unknown self-update option `" + a + "`");
            exit(1);
        }
        i = i + 1;
    }
    var latest_url = "https://api.github.com/repos/rulang-labs/rulang/releases/latest";
    if base != "" {
        var b = base;
        while ends_with(b, "/") { b = slice(b, 0, len(b) - 1); }
        latest_url = b + "/latest.json";
    }
    let meta_file = su_temp("ruc-self-update-latest.json");
    if su_run("curl -fsSL -o " + su_quote(meta_file) + " " + su_quote(latest_url)) != 0 {
        println("error: download failed for `" + latest_url + "`");
        exit(1);
    }
    let meta = read_file(meta_file);
    let tag = su_json_field(meta, "tag_name");
    if tag == "" {
        println("error: release metadata has no `tag_name`");
        exit(1);
    }
    var version = tag;
    if starts_with(version, "v") { version = slice(version, 1, len(version)); }
    if check {
        println("current " + su_version());
        println("latest " + version);
        return;
    }
    if version == su_version() {
        println("already up to date (" + version + ")");
        return;
    }
    let asset = su_asset_name();
    let url = su_asset_url(meta, asset);
    if url == "" {
        println("error: release " + tag + " has no asset `" + asset + "` for this platform");
        exit(1);
    }
    let archive = su_temp(asset);
    if su_run("curl -fsSL -o " + su_quote(archive) + " " + su_quote(url)) != 0 {
        println("error: download failed for `" + url + "`");
        exit(1);
    }
    let sha_file = su_temp(asset + ".sha256");
    if su_run("curl -fsSL -o " + su_quote(sha_file) + " " + su_quote(url + ".sha256")) != 0 {
        println("error: download failed for `" + url + ".sha256`");
        exit(1);
    }
    let expected = su_first_hex(read_file(sha_file));
    if expected == "" {
        println("error: release checksum file has no sha256 digest");
        exit(1);
    }
    let sum_file = su_temp("ruc-self-update-sha.txt");
    su_run("sha256sum " + su_quote(archive) + " > " + su_quote(sum_file));
    let actual = su_first_hex(read_file(sum_file));
    if actual != expected {
        println("error: checksum mismatch for `" + asset + "`: expected " + expected + " but got " + actual + " (binary left untouched)");
        exit(1);
    }
    let dir = su_temp("ruc-self-update-extract");
    su_run("rm -rf " + su_quote(dir));
    if su_run("mkdir -p " + su_quote(dir)) != 0 {
        println("error: failed to create `" + dir + "`");
        exit(1);
    }
    if su_run("tar -xf " + su_quote(archive) + " -C " + su_quote(dir)) != 0 {
        println("error: failed to extract `" + asset + "`");
        exit(1);
    }
    var inner = asset;
    if ends_with(inner, ".tar.gz") { inner = slice(inner, 0, len(inner) - 7); }
    if ends_with(inner, ".zip") { inner = slice(inner, 0, len(inner) - 4); }
    if host_target_name() == "windows-x86_64" { inner = inner + ".exe"; }
    let inner_path = dir + "/" + inner;
    if !std::fs::exists(inner_path) {
        println("error: archive `" + asset + "` does not contain `" + inner + "`");
        exit(1);
    }
    var target = install_to;
    if target == "" { target = "ruc"; }
    let staged = target + ".new";
    if su_run("cp " + su_quote(inner_path) + " " + su_quote(staged)) != 0 {
        println("error: failed to write `" + staged + "`");
        exit(1);
    }
    su_run("chmod +x " + su_quote(staged));
    if su_run("mv " + su_quote(staged) + " " + su_quote(target)) != 0 {
        println("error: failed to replace `" + target + "`");
        exit(1);
    }
    println("updated to " + version + " -> " + target);
}

#[needs(env, fs, mmio, net, process, rand, task, time, ffi "libc")]
fn main() {
    let argv = args();
    if len(argv) > 0 {
        let cmd0 = get(argv, 0);
        if cmd0 == "keygen" { cmd_keygen(argv); return; }
        if cmd0 == "sign" { cmd_sign(argv); return; }
        if cmd0 == "verify" { cmd_verify(argv); return; }
        if cmd0 == "doc" { cmd_doc(argv); return; }
        if cmd0 == "explain" { cmd_explain(argv); return; }
        if cmd0 == "targets" { cmd_targets(argv); return; }
        if cmd0 == "ar" { cmd_ar(argv); return; }
        if cmd0 == "spec" { cmd_spec(argv); return; }
        if cmd0 == "bindgen" { cmd_bindgen(argv); return; }
        if cmd0 == "manifest" { cmd_manifest(argv); return; }
        if cmd0 == "tree" { cmd_tree(argv); return; }
        if cmd0 == "why" { cmd_why(argv); return; }
        if cmd0 == "add" { cmd_add(argv); return; }
        if cmd0 == "remove" { cmd_remove(argv); return; }
        if cmd0 == "fetch" { cmd_fetch(argv); return; }
        if cmd0 == "update" { cmd_update(argv); return; }
        if cmd0 == "vendor" { cmd_vendor(argv); return; }
        if cmd0 == "publish" { cmd_publish(argv); return; }
        if cmd0 == "yank" { cmd_yank(argv); return; }
        if cmd0 == "self-update" { cmd_self_update(argv); return; }
    }
    let opts = parse_native_args(argv);
    let mode: str = get(opts, "mode");
    if mode == "help" {
        usage();
        return;
    }
    let in_path: str = get(opts, "in_path");
    if mode == "new" {
        create_project(in_path);
        return;
    }
    if mode == "bench" {
        bench_directory(in_path);
        return;
    }
    if mode == "test" {
        run_tests(in_path);
        return;
    }
    if mode == "serve" {
        serve_forever(get(opts, "port"));
        return;
    }
    if mode == "remote" {
        remote_compile(in_path, get(opts, "port"));
        return;
    }
    if mode == "run-bc" {
        let program = decode_program(std::fs::read_bytes(in_path));
        vm_run(program, []);
        return;
    }
    let src = em_expand(in_path, read_file(in_path));
    let toks = tokenize(src);
    let st = make_stage_state(src, toks);
    compile_program(st);
    if mode == "build" && has(opts, "iface_only") && get(opts, "iface_only") {
        build_interface(st, in_path, get(opts, "out_path"));
        return;
    }
    if mode == "build" && has(opts, "lib_only") && get(opts, "lib_only") {
        build_static_lib(st, get(opts, "out_path"));
        return;
    }
    if mode == "run" {
        let program = decode_program(serialize_bytecode(st));
        vm_run(program, []);
        return;
    }
    if mode == "ir" {
        let symbols: bool = get(opts, "ir_symbols");
        let json: bool = get(opts, "ir_json");
        if symbols {
            print(dump_symbols_text(st));
            return;
        }
        if json {
            print(dump_tokens_json(st));
            print(dump_bytecode_json(st));
            return;
        }
        println("error: native compiler ir supports only --json and --symbols");
        exit(1);
    }
    if mode == "check" {
        println("check passed: " + in_path + " (" + str(len(toks)) + " tokens)");
        return;
    }
    let bc = serialize_bytecode(st);
    let program = decode_program(bc);
    set(program, "sema_funcs", get(st, "sema_funcs"));
    set(program, "extern_funcs", get(st, "extern_funcs"));
    var target_name = "";
    if has(opts, "target") { target_name = get(opts, "target"); }
    let target = resolve_native_target(target_name);
    let image = compile_for_target(program, target);
    let out_path: str = get(opts, "out_path");
    write_bytes(out_path, image);
    println("built native executable " + out_path + " (" + str(len(image)) + " bytes)");
}

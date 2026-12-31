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

fn read_ident(cs: list, i: int) -> map {
    let n = len(cs);
    var j = i;
    var out = "";
    while j < n && is_ident_part(at(cs, j)) {
        out = out + at(cs, j);
        j = j + 1;
    }
    return {"t": out, "next": j};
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
    return e == "std::io" || e == "std::fs" || e == "std::str" || e == "std::bytes"
        || e == "std::math" || e == "std::rand" || e == "std::testing" || e == "std::hash" || e == "std::encoding"
        || e == "std::json" || e == "std::time" || e == "std::env" || e == "std::net"
        || e == "std::task" || e == "std::assert" || e == "std::mmio"
        || e == "std::option" || e == "std::result";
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
        add_diag(st, at, "integer literal " + text + " does not fit in `" + ty + "`");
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
        add_diag(st, at, "array type expects " + str(expected) + " elements, got " + str(actual));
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
fn init_builtins() -> map {
    let m = {};
    let specs = [
        ["std::io::print", 1, 1], ["std::io::println", 0, 999999999],
        ["std::io::input", 0, 1], ["std::io::args", 0, 0], ["std::io::exit", 0, 1],
        ["std::fs::read_file", 1, 1], ["std::fs::write_file", 2, 2],
        ["std::fs::read_bytes", 1, 1],
        ["std::fs::write_bytes", 2, 2], ["std::fs::append_file", 2, 2],
        ["std::fs::exists", 1, 1], ["std::fs::list_dir", 1, 1],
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
        ["std::core::type_of", 1, 1], ["std::core::to_str", 1, 1],
        ["std::core::to_int", 1, 1], ["std::core::to_bool", 1, 1],
        ["std::core::push", 2, 2], ["std::core::pop", 1, 1],
        ["std::core::get", 2, 2], ["std::core::set", 3, 3], ["std::core::slice", 3, 3],
        ["std::core::keys", 1, 1], ["std::core::has", 2, 2], ["std::core::del", 2, 2],
        ["std::core::concat", 2, 2], ["std::core::panic", 1, 1],
        ["std::core::clone", 1, 1],
        ["std::core::null_ptr", 0, 0], ["std::core::cstr", 1, 1],
        ["std::core::malloc", 1, 1], ["std::core::free", 1, 1],
        ["std::core::to_i8", 1, 1], ["std::core::to_i16", 1, 1], ["std::core::to_i32", 1, 1],
        ["std::core::to_u8", 1, 1], ["std::core::to_u16", 1, 1], ["std::core::to_u32", 1, 1],
        ["std::core::to_i64", 1, 1], ["std::core::to_u64", 1, 1],
        ["std::option::some", 1, 1], ["std::option::none", 0, 0],
        ["std::option::is_some", 1, 1], ["std::option::is_none", 1, 1],
        ["std::option::unwrap", 1, 1], ["std::option::unwrap_or", 2, 2],
        ["std::result::ok", 1, 1], ["std::result::err", 1, 1],
        ["std::result::is_ok", 1, 1], ["std::result::is_err", 1, 1],
        ["std::result::unwrap", 1, 1], ["std::result::unwrap_or", 2, 2],
        ["std::result::unwrap_err", 1, 1]
    ];
    for sp in specs {
        set(m, get(sp, 0), {"min": get(sp, 1), "max": get(sp, 2), "canon": get(sp, 0)});
    }
    let aliases = [
        ["print", "std::io::print"], ["println", "std::io::println"],
        ["input", "std::io::input"], ["args", "std::io::args"], ["exit", "std::io::exit"],
        ["read_file", "std::fs::read_file"], ["write_file", "std::fs::write_file"],
        ["write_bytes", "std::fs::write_bytes"], ["append_file", "std::fs::append_file"],
        ["file_exists", "std::fs::exists"], ["list_dir", "std::fs::list_dir"],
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
        ["null_ptr", "std::core::null_ptr"], ["cstr", "std::core::cstr"],
        ["malloc", "std::core::malloc"], ["free", "std::core::free"],
        ["seed", "std::testing::seed"],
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
        ["i64", "std::core::to_i64"], ["u64", "std::core::to_u64"]
    ];
    for al in aliases {
        let full = get(al, 1);
        if has(m, full) {
            let spec = get(m, full);
            set(m, get(al, 0), {"min": get(spec, "min"), "max": get(spec, "max"), "canon": full});
        }
    }
    return m;
}

// 与 Stage 0 sema::infer_type 的返回类型分支严格对齐（调用方传 canon 规范名）
fn builtin_ret_type(name: str) -> str {
    if name == "std::fs::read_bytes" { return "bytes"; }
    if name == "std::str::split" || name == "std::str::chars" || name == "std::core::keys" {
        return "list";
    }
    if name == "std::str::join" || name == "std::encoding::hex_encode"
        || name == "std::core::to_str" || name == "std::encoding::base64_encode"
        || name == "std::hash::sha256" || name == "std::hash::fnv1a"
        || name == "std::json::stringify" || name == "std::time::format_utc" {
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
        || name == "std::fs::exists" {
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
        return "[" + elem + ";" + len + "]";
    }
    return expect_ident_as(st, "type name");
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
    push(get(st, "drops"), []);
}

fn pop_scope(st: map) -> unit {
    pop(get(st, "scopes"));
    pop(get(st, "drops"));
}

// P1-5c：作用域结束时对容器局部量发射 LOAD + DROP（与 Stage 0 规则一致）。
fn drop_owned_type(t: str) -> bool {
    return t == "bytes" || t == "list" || t == "map" || is_array_type(t);
}

fn init_starts_container(toks: list, at: int) -> bool {
    if at < 0 || at >= len(toks) { return false; }
    let k = get(get(toks, at), "k");
    return k == 27 || k == 29;
}

fn emit_scope_drops(st: map) -> unit {
    let drops = get(st, "drops");
    if len(drops) == 0 { return; }
    let cur = get(drops, len(drops) - 1);
    var i = 0;
    while i < len(cur) {
        emit(st, 2, get(cur, i), 0, 0);
        emit(st, 36, 0, 0, 0);
        i = i + 1;
    }
}

fn emit_all_drops(st: map) -> unit {
    let drops = get(st, "drops");
    var i = 0;
    while i < len(drops) {
        let cur = get(drops, i);
        var j = 0;
        while j < len(cur) {
            emit(st, 2, get(cur, j), 0, 0);
            emit(st, 36, 0, 0, 0);
            j = j + 1;
        }
        i = i + 1;
    }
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
        if has(sc, name) { return get(sc, name); }
        i = i - 1;
    }
    return -1;
}

// ─────────────────────────── 表达式与语句编译 ───────────────────────────

fn is_assign_stmt(st: map) -> int {
    // 若当前是 ident 或 ident[...]，则返回右侧 '=' 的 token 下标；否则 -1
    let toks = get(st, "toks");
    var q = get(st, "pos");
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
            let args_start = get(st, "pos");
            var argc = 0;
            while !at_op(st, ")") {
                compile_range(st);
                argc = argc + 1;
                if at_op(st, ",") { bump(st); } else { break; }
            }
            expect_op(st, ")");
            let args_end = get(st, "pos");
            let resolved = resolve_callee(st, name);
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
                    ty = builtin_ret_type(get(sp, "canon"));
                } else {
                    add_diag(st, at, "undefined function `" + name + "` (use `ruc ir --symbols` to inspect available functions)");
                    ty = "";
                }
            }
            let ni = intern_str(st, resolved);
            if call_needs_promote(st, args_start, args_end, resolved, argc) {
                emit(st, 39, 0, 0, 0);
            }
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
    let droppable = (ty != "" && drop_owned_type(ty)) || init_starts_container(get(st, "toks"), lit_start);
    if !(is_init_global && len(get(st, "scopes")) == 1) && droppable {
        let drops = get(st, "drops");
        push(get(drops, len(drops) - 1), slot);
    }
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

fn call_needs_promote(st: map, start: int, end: int, resolved: str, argc: int) -> bool {
    if (resolved != "std::core::push" && resolved != "push") || argc != 2 { return false; }
    let toks = get(st, "toks");
    var depth = 0;
    var comma = -1;
    var i = start;
    while i < end {
        let k = get(get(toks, i), "k");
        if k == 25 || k == 29 || k == 27 { depth = depth + 1; }
        else if k == 26 || k == 30 || k == 28 { depth = depth - 1; }
        else if depth == 0 && k == 31 { comma = i; break; }
        i = i + 1;
    }
    if comma < 0 { return false; }
    if comma != start + 1 || get(get(toks, start), "k") != 1 { return false; }
    let j = comma + 1;
    if j >= end { return false; }
    let vk = get(get(toks, j), "k");
    if vk == 3 { return j + 1 == end - 1; }
    if vk == 29 || vk == 27 {
        var dd = 0;
        var p = j;
        while p < end {
            let kp = get(get(toks, p), "k");
            if kp == 29 || kp == 27 || kp == 25 { dd = dd + 1; }
            else if kp == 30 || kp == 28 || kp == 26 { dd = dd - 1; }
            p = p + 1;
            if dd == 0 { return p == end - 1; }
        }
    }
    return false;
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
                    if !ok && t == "push" && q + 4 < len(toks)
                        && get(get(toks, q + 1), "k") == 25
                        && get(get(toks, q + 2), "k") == 1
                        && get(get(toks, q + 3), "k") == 31 {
                        let vk = get(get(toks, q + 4), "k");
                        var after = q + 5;
                        if vk == 29 || vk == 27 {
                            var dd = 0;
                            var j = q + 4;
                            while j < len(toks) {
                                let kj = get(get(toks, j), "k");
                                if kj == 29 || kj == 27 || kj == 25 { dd = dd + 1; }
                                else if kj == 30 || kj == 28 || kj == 26 { dd = dd - 1; }
                                j = j + 1;
                                if dd == 0 { after = j; break; }
                                if j >= len(toks) { break; }
                            }
                        }
                        if after < len(toks) && get(get(toks, after), "k") == 26 {
                            if vk == 1 || vk == 2 || vk == 3 || vk == 29 || vk == 27 { ok = true; }
                        }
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
        skip_needs(st);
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
        emit_scope_drops(st);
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
                emit_scope_drops(st);
                pop_tscope(st);
                pop_scope(st);
            } else {
                expect_op(st, "{");
                push_scope(st);
                push_tscope(st);
                while !at_op(st, "}") {
                    compile_stmt(st);
                }
                emit_scope_drops(st);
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
        emit_scope_drops(st);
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
        if it_ty != "" && it_ty != "list" && it_ty != "str" && it_ty != "bytes" && it_ty != "map" && !is_array_type(it_ty) {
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
        emit_scope_drops(st);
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
        emit_all_drops(st);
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
        if is_plain {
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
        compile_range(st);
        expect_op(st, ";");
        emit(st, 6, 0, 0, 0);
    }
}

// ─────────────────────────── 函数与顶层 ───────────────────────────

// 预扫描函数体内的 needs 声明：副作用名必须在函数体常量之前入池
fn scan_needs(st: map) -> list {
    let toks = get(st, "toks");
    let out = [];
    var q = get(st, "pos");
    var depth = 1;
    while q < len(toks) && depth > 0 {
        let tk = get(toks, q);
        let k = get(tk, "k");
        let t = get(tk, "t");
        if k == 27 {
            depth = depth + 1;
            q = q + 1;
        } else if k == 28 {
            depth = depth - 1;
            q = q + 1;
        } else if depth == 1 && k == 1 && t == "needs" {
            q = q + 1;
            if q < len(toks) && get(get(toks, q), "k") == 27 { q = q + 1; }
            while q < len(toks) && get(get(toks, q), "k") != 28 {
                let kk = get(get(toks, q), "k");
                let tt = get(get(toks, q), "t");
                if kk == 1 && tt == "ffi" && q + 1 < len(toks) && get(get(toks, q + 1), "k") == 3 {
                    let lib = get(get(toks, q + 1), "t");
                    push(out, "ffi:" + str(lib));
                    q = q + 2;
                } else {
                    var full = tt;
                    q = q + 1;
                    while q < len(toks) && get(get(toks, q), "k") == 34 {
                        q = q + 1;
                        full = full + "::" + get(get(toks, q), "t");
                        q = q + 1;
                    }
                    push(out, str(full));
                }
                if q < len(toks) && get(get(toks, q), "k") == 31 {
                    q = q + 1;
                } else {
                    break;
                }
            }
            if q < len(toks) && get(get(toks, q), "k") == 28 { q = q + 1; }
            if q < len(toks) && get(get(toks, q), "k") == 32 { q = q + 1; }
        } else {
            q = q + 1;
        }
    }
    return out;
}

fn skip_needs(st: map) -> unit {
    expect_kw(st, "needs");
    expect_op(st, "{");
    while !at_op(st, "}") {
        if at_kw(st, "ffi") {
            let toks = get(st, "toks");
            if get(st, "pos") + 1 < len(toks) && get(get(toks, get(st, "pos") + 1), "k") == 3 {
                bump(st);
                bump(st);
            } else {
                parse_path_name(st);
            }
        } else {
            parse_path_name(st);
        }
        if at_op(st, ",") { bump(st); } else { break; }
    }
    expect_op(st, "}");
    if at_op(st, ";") { bump(st); }
}

fn compile_fn(st: map) -> unit {
    let at = get(st, "pos");
    expect_kw(st, "fn");
    let name = expect_ident_as(st, "function name");
    // 与 Stage 0 一致：先 intern 函数名，再 intern 副作用名，再编译函数体
    let name_idx = intern_str(st, name);
    set(st, "code", bytes_of(""));
    set(st, "slots", 0);
    set(st, "scopes", [{}]);
    set(st, "drops", [[]]);
    set(st, "tscopes", [copy_map(get(st, "sema_globals"))]);
    set(st, "loops", []);
    set(st, "has_return", false);
    set(st, "cur_ret", "");
    expect_op(st, "(");
    var params = 0;
    while !at_op(st, ")") {
        let pname = expect_ident_as(st, "parameter name");
        expect_op(st, ":");
        let pty = expect_ident_as(st, "parameter type");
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
    let effects = scan_needs(st);
    var ei = 0;
    while ei < len(effects) {
        intern_str(st, get(effects, ei));
        ei = ei + 1;
    }
    while !at_op(st, "}") && kind(st) != 99 {
        if at_kw(st, "needs") {
            skip_needs(st);
        } else {
            compile_stmt(st);
        }
    }
    expect_op(st, "}");
    if ret_ty != "" && ret_ty != "unit" && !get(st, "has_return") {
        add_diag(st, at, "function `" + name + "` declares return type `" + ret_ty + "` but its body has no `return` statement");
    }
    emit_scope_drops(st);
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
fn scan_top_items(st: map) -> list {
    let toks = get(st, "toks");
    let out = [];
    var q = 0;
    var pending_test = false;
    while q < len(toks) {
        let tk = get(toks, q);
        let k = get(tk, "k");
        let t = get(tk, "t");
        if k == 99 {
            break;
        } else if k == 32 {
            q = q + 1;
        } else if k == 4 {
            if t != "test" { fail_at(st, q, "attribute `#[" + t + "]` is not supported; only `#[test]` is supported"); }
            pending_test = true;
            q = q + 1;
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
            push(out, {"kind": "fn", "pos": start, "is_test": pending_test, "name": fname});
            pending_test = false;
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
            expect_kw(st, "fn");
            let name = expect_ident_as(st, "function name");
            expect_op(st, "(");
            var params = 0;
            let pdesc = [];
            while !at_op(st, ")") {
                let pname = expect_ident_as(st, "parameter name");
                expect_op(st, ":");
                let pty = expect_ident_as(st, "parameter type");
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
            let effs = scan_needs(st);
            var ei = 0;
            while ei < len(effs) {
                let eff = get(effs, ei);
                if !known_effect(eff) {
                    add_diag(st, at, "function `" + name + "` declares unknown capability `" + eff + "`");
                }
                ei = ei + 1;
            }
            set(funcs, name, {"params": params, "ret": ret, "params_desc": pdesc, "effects": effs, "is_test": is_test});
        }
        i = i + 1;
    }
}

fn compile_program(st: map) -> unit {
    let items = scan_top_items(st);
    set(st, "items", items);
    // 第一遍：收集所有 use 的模块全称与短别名，并检查模块名
    var i = 0;
    while i < len(items) {
        let it = get(items, i);
        if get(it, "kind") == "use" {
            set(st, "pos", get(it, "pos"));
            expect_kw(st, "use");
            let path = parse_path_name(st);
            expect_op(st, ";");
            let at = get(st, "pos");
            if !known_effect(path) && !starts_with(path, "std::") {
                add_diag(st, at, "unknown standard library module `" + path + "`");
            }
            let uses = get(st, "uses");
            set(uses, path, true);
            set(uses, last_segment(path), true);
        }
        i = i + 1;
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
            compile_fn(st);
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
        "MAKE_LIST", "MAKE_MAP", "PUSH_TRUE", "PUSH_FALSE", "PUSH_UNIT", "RANGE",
        "TRY", "DROP", "REGION_ENTER", "REGION_EXIT", "PROMOTE"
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
    set(st, "items", items);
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

fn new_state(src: str, toks: list) -> map {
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
        "has_return": false
    };
}

fn encode_bytecode(st: map) -> bytes {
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
    // 副作用元数据：按函数顺序、函数内声明顺序写入 (func_idx, name_const_idx)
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

fn hex_of_bytes(b: bytes) -> str {
    let digits = "0123456789abcdef";
    var out = "";
    var i = 0;
    while i < len(b) {
        let v = std::bytes::get(b, i);
        out = out + slice(digits, v / 16, v / 16 + 1) + slice(digits, v % 16, v % 16 + 1);
        i = i + 1;
    }
    return out;
}

/// 常驻服务的请求处理函数：PING / COMPILEHEX <path>
fn serve_handler(req: str) -> str {
    needs { std::io, std::fs }
    if req == "PING" { return "OK PONG\n"; }
    if starts_with(req, "COMPILEHEX ") {
        let path = slice(req, 11, len(req));
        let src = read_file(path);
        let toks = tokenize(src);
        let st = new_state(src, toks);
        compile_program(st);
        let ds = get(st, "diags");
        if len(ds) > 0 {
            return "ERR " + get(get(ds, 0), "msg") + "\n";
        }
        let out = encode_bytecode(st);
        return "OK MISS " + str(len(out)) + " " + hex_of_bytes(out) + "\n";
    }
    return "ERR unknown command; supported: PING / COMPILEHEX <path>\n";
}

fn create_project(name: str) -> unit {
    needs { std::io, std::fs }
    if std::fs::exists(name) {
        println("error: project directory already exists: " + name);
        exit(1);
    }
    std::fs::mkdir(name);
    let main_src = "use std::io;\n\nfn main() {\n    needs { std::io }\n    println(\"Hello, rulang!\");\n    println(\"1 + 2 = \" + str(1 + 2));\n}\n";
    write_file(name + "/main.ru", main_src);
    let toml = "[package]\nname = \"" + name + "\"\nversion = \"0.1.0\"\nedition = \"ru0.1\"\nentry = \"main.ru\"\n";
    write_file(name + "/ru.toml", toml);
    println("created " + name + " (" + name + "/ru.toml, " + name + "/main.ru)");
}

fn bench_dir(dir: str) -> unit {
    needs { std::io, std::fs }
    let entries = std::fs::list_dir(dir);
    var count = 0;
    var i = 0;
    while i < len(entries) {
        if ends_with(get(entries, i), ".ru") {
            count = count + 1;
        }
        i = i + 1;
    }
    println("bench: " + str(count) + " source files in " + dir);
}

fn main() {
    needs { std::io, std::fs }
    let argv = args();
    if len(argv) == 0 {
        println("usage: stage1 <build|check|ir|new|bench|self-host> <file.ru> ...");
        exit(1);
    }
    let first = get(argv, 0);
    if first == "run-bc" {
        if len(argv) < 2 {
            println("error: usage: stage1 run-bc <file.rubc> [args...]");
            exit(1);
        }
        run_bytecode_file(get(argv, 1), slice(argv, 2, len(argv)));
        return;
    }
    if first == "serve" {
        var port = 7878;
        var pi = 1;
        while pi < len(argv) {
            if get(argv, pi) == "--port" {
                pi = pi + 1;
                port = int(get(argv, pi));
            }
            pi = pi + 1;
        }
        println("ruc serve started on 127.0.0.1:" + str(port));
        std::net::tcp_serve(port, "serve_handler", 0);
        return;
    }
    if first == "remote" {
        if len(argv) < 2 {
            println("error: usage: stage1 remote <file.ru> [--port 7878]");
            exit(1);
        }
        let rpath = get(argv, 1);
        var rport = 7878;
        var ri = 2;
        while ri < len(argv) {
            if get(argv, ri) == "--port" {
                ri = ri + 1;
                rport = int(get(argv, ri));
            }
            ri = ri + 1;
        }
        let resp = std::net::tcp_connect("127.0.0.1", rport, "COMPILEHEX " + rpath + "\n");
        if starts_with(resp, "OK ") {
            let sp = split(trim(resp), " ");
            let hexs = get(sp, 3);
            let out_bytes = std::encoding::hex_decode(hexs);
            let out_path = default_out_path(rpath);
            write_bytes(out_path, out_bytes);
            println("server returned " + rpath + " (" + str(len(out_bytes)) + " bytes, " + get(sp, 1) + ")");
        } else {
            println(trim(resp));
            exit(1);
        }
        return;
    }
    if first == "new" {
        if len(argv) < 2 {
            println("error: usage: stage1 new <project-name>");
            exit(1);
        }
        create_project(get(argv, 1));
        return;
    }
    if first == "bench" {
        if len(argv) < 2 {
            println("error: usage: stage1 bench <directory>");
            exit(1);
        }
        bench_dir(get(argv, 1));
        return;
    }
    var mode = "build";
    var in_path = "";
    var out_path = "";
    var check_only = false;
    var ir_json = false;
    var ir_symbols = false;
    var run_after = false;
    var test_after = false;
    var run_args = [];
    if first == "run" {
        if len(argv) < 2 {
            println("error: usage: stage1 run <file.ru> [args...]");
            exit(1);
        }
        in_path = get(argv, 1);
        out_path = "stage1_run_tmp.rubc";
        run_after = true;
        run_args = slice(argv, 2, len(argv));
    } else if first == "test" {
        if len(argv) < 2 {
            println("error: usage: stage1 test <file.ru>");
            exit(1);
        }
        in_path = get(argv, 1);
        out_path = "stage1_test_tmp.rubc";
        test_after = true;
    } else if first == "self-host" {
        in_path = "bootstrap/stage1/main.ru";
        out_path = "stage1.rubc";
        var si = 1;
        while si < len(argv) {
            let a = get(argv, si);
            if a == "-o" || a == "--output" {
                si = si + 1;
                if si >= len(argv) {
                    println("error: -o requires a path");
                    exit(1);
                }
                out_path = get(argv, si);
            } else {
                in_path = a;
            }
            si = si + 1;
        }
    } else if first == "build" || first == "check" || first == "ir" {
        mode = first;
        if len(argv) < 2 {
            println("error: usage: stage1 <build|check|ir> <file.ru> ...");
            exit(1);
        }
        in_path = get(argv, 1);
        if mode == "check" { check_only = true; }
        if mode == "build" {
            out_path = default_out_path(in_path);
            var ai = 2;
            while ai < len(argv) {
                let a = get(argv, ai);
                if a == "-o" || a == "--output" {
                    ai = ai + 1;
                    if ai >= len(argv) {
                        println("error: -o requires a path");
                        exit(1);
                    }
                    out_path = get(argv, ai);
                }
                ai = ai + 1;
            }
        } else if mode == "ir" {
            var ai = 2;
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
    } else {
        // 兼容旧式调用：<file.ru> [--check | <out.rubc>]
        in_path = first;
        if len(argv) < 2 { check_only = true; }
        else if get(argv, 1) == "--check" { check_only = true; }
        else { out_path = get(argv, 1); }
    }
    let src = read_file(in_path);
    let toks = tokenize(src);
    let st = new_state(src, toks);
    compile_program(st);
    if mode == "ir" {
        if ir_symbols {
            print(dump_symbols_text(st));
            return;
        }
        if ir_json {
            print(dump_tokens_json(st));
            print(dump_bytecode_json(st));
            return;
        }
        println("error: Stage1 ir supports only --json and --symbols (AST text export is not self-hosted yet)");
        exit(1);
    }
    if check_only {
        println("check passed: " + in_path + " (" + str(len(toks)) + " tokens)");
        return;
    }

    let out = encode_bytecode(st);
    write_bytes(out_path, out);
    if run_after {
        run_bytecode_file(out_path, run_args);
        return;
    }
    if test_after {
        run_tests(st, out_path);
        return;
    }
    println(version_label + " built " + out_path + " (" + str(len(out)) + " bytes)");
}

fn run_bytecode_file(path: str, program_args: list) -> unit {
    needs { std::io, std::fs }
    let program = decode_bytecode(std::fs::read_bytes(path));
    let globals = {};
    let index_table = get(program, "index");
    if has(index_table, "$init") {
        run_function(program, get(index_table, "$init"), globals, program_args);
    }
    run_function(program, get(program, "entry"), globals, program_args);
}

fn run_tests(st: map, bc_path: str) -> unit {
    needs { std::io, std::fs }
    let items = get(st, "items");
    let program = decode_bytecode(std::fs::read_bytes(bc_path));
    let index_table = get(program, "index");
    var count = 0;
    var i = 0;
    while i < len(items) {
        let it = get(items, i);
        if get(it, "kind") == "fn" && get(it, "is_test") {
            let name = get(it, "name");
            let idx = get(index_table, name);
            let globals = {};
            run_function(program, idx, globals, []);
            count = count + 1;
            println("test " + name + " ... ok");
        }
        i = i + 1;
    }
    println("test result: " + str(count) + " passed");
}


// ────────────────── 内嵌 rulang 版 VM（来自 bootstrap/vm/main.ru） ──────────────────
fn unit_value() -> unit { }

fn vm_read_number(data: bytes, cursor: map, count: int) -> int {
    let start_pos = get(cursor, "pos");
    if count > len(data) - start_pos { panic("unexpected end of bytecode"); }
    var n = 0;
    var i = count;
    while i > 0 {
        i = i - 1;
        n = n * 256 + get(data, start_pos + i);
    }
    set(cursor, "pos", start_pos + count);
    return n;
}

fn read_integer(data: bytes, cursor: map) -> int {
    let start_pos = get(cursor, "pos");
    if 8 > len(data) - start_pos { panic("unexpected end of integer bytecode"); }
    var n = get(data, start_pos + 7);
    if n >= 128 { n = n - 256; }
    var i = 7;
    while i > 0 {
        i = i - 1;
        n = n * 256 + get(data, start_pos + i);
    }
    set(cursor, "pos", start_pos + 8);
    return n;
}

fn read_slice(data: bytes, cursor: map, count: int) -> bytes {
    let start_pos = get(cursor, "pos");
    if count < 0 || count > len(data) - start_pos { panic("invalid bytecode segment length"); }
    set(cursor, "pos", start_pos + count);
    return std::bytes::slice(data, start_pos, start_pos + count);
}

fn decode_bytecode(data: bytes) -> map {
    let cursor = {"pos": 0};
    if text_of(read_slice(data, cursor, 8)) != "RUBC0001" { panic("invalid bytecode header"); }
    let consts = [];
    let count = vm_read_number(data, cursor, 4);
    var i = 0;
    while i < count {
        let tag = vm_read_number(data, cursor, 1);
        if tag == 0 { push(consts, read_integer(data, cursor)); }
        else if tag == 1 { push(consts, vm_read_number(data, cursor, 1) != 0); }
        else if tag == 2 || tag == 3 {
            let length = vm_read_number(data, cursor, 4);
            let segment = read_slice(data, cursor, length);
            if tag == 2 { push(consts, text_of(segment)); }
            else { push(consts, segment); }
        } else { panic("unknown constant tag " + str(tag)); }
        i = i + 1;
    }
    let funcs = [];
    let index_table = {};
    let func_count = vm_read_number(data, cursor, 4);
    i = 0;
    while i < func_count {
        let name = get(consts, vm_read_number(data, cursor, 4));
        let args = vm_read_number(data, cursor, 2);
        let locals = vm_read_number(data, cursor, 2);
        let instr_count = vm_read_number(data, cursor, 4);
        let code = read_slice(data, cursor, instr_count * 16);
        set(index_table, name, i);
        push(funcs, {"name": name, "params": args, "locals": locals, "code": code});
        i = i + 1;
    }
    let entry = vm_read_number(data, cursor, 4);
    let effect_count = vm_read_number(data, cursor, 4);
    i = 0;
    while i < effect_count {
        vm_read_number(data, cursor, 4);
        vm_read_number(data, cursor, 4);
        i = i + 1;
    }
    return {"consts": consts, "funcs": funcs, "index": index_table, "entry": entry};
}

fn instruction_value(code: bytes, start_pos: int, count: int) -> int {
    var n = 0;
    var i = count;
    while i > 0 {
        i = i - 1;
        n = n * 256 + get(code, start_pos + i);
    }
    return n;
}

fn make_frame(program: map, id: int, args: list, stack_base: int) -> map {
    let f = get(get(program, "funcs"), id);
    let slot = [];
    var i = 0;
    while i < get(f, "locals") { push(slot, unit_value()); i = i + 1; }
    i = 0;
    while i < len(args) { set(slot, i, get(args, i)); i = i + 1; }
    return {"funcs": id, "pos": 0, "slots": slot, "stack_base": stack_base};
}

fn binary_op(op: int, a: any, b: any) -> any {
    if op == 8 { return a + b; }
    if op == 9 { return a - b; }
    if op == 10 { return a * b; }
    if op == 11 { return a / b; }
    if op == 12 { return a % b; }
    if op == 14 { return a == b; }
    if op == 15 { return a != b; }
    if op == 16 { return a < b; }
    if op == 17 { return a <= b; }
    if op == 18 { return a > b; }
    if op == 19 { return a >= b; }
    panic("unknown binary operation " + str(op));
    return unit_value();
}

// 从栈尾取出参数，保留源码中的顺序。
fn get_argument(stack: list, count: int) -> list {
    let args = slice(stack, len(stack) - count, len(stack));
    var i = 0;
    while i < count { pop(stack); i = i + 1; }
    return args;
}

// 将规范名字分派到宿主标准库原语。
// 字节码保留短别名，调用前转换为标准库规范名。
fn normalize_name(name: str) -> str {
    if name == "print" { return "std::io::print"; }
    if name == "println" { return "std::io::println"; }
    if name == "input" { return "std::io::input"; }
    if name == "args" { return "std::io::args"; }
    if name == "exit" { return "std::io::exit"; }
    if name == "read_file" { return "std::fs::read_file"; }
    if name == "write_file" { return "std::fs::write_file"; }
    if name == "write_bytes" { return "std::fs::write_bytes"; }
    if name == "append_file" { return "std::fs::append_file"; }
    if name == "file_exists" { return "std::fs::exists"; }
    if name == "list_dir" { return "std::fs::list_dir"; }
    if name == "mkdir" { return "std::fs::mkdir"; }
    if name == "remove_file" { return "std::fs::remove"; }
    if name == "len" { return "std::str::len"; }
    if name == "split" { return "std::str::split"; }
    if name == "join" { return "std::str::join"; }
    if name == "trim" { return "std::str::trim"; }
    if name == "contains" { return "std::str::contains"; }
    if name == "find" { return "std::str::find"; }
    if name == "replace" { return "std::str::replace"; }
    if name == "upper" { return "std::str::upper"; }
    if name == "lower" { return "std::str::lower"; }
    if name == "slice" { return "std::core::slice"; }
    if name == "chars" { return "std::str::chars"; }
    if name == "starts_with" { return "std::str::starts_with"; }
    if name == "ends_with" { return "std::str::ends_with"; }
    if name == "ord" { return "std::str::ord"; }
    if name == "chr" { return "std::str::chr"; }
    if name == "bytes_of" { return "std::bytes::from_str"; }
    if name == "text_of" { return "std::bytes::to_str"; }
    if name == "abs" { return "std::math::abs"; }
    if name == "min" { return "std::math::min"; }
    if name == "max" { return "std::math::max"; }
    if name == "pow" { return "std::math::pow"; }
    if name == "sqrt" { return "std::math::sqrt"; }
    if name == "gcd" { return "std::math::gcd"; }
    if name == "clamp" { return "std::math::clamp"; }
    if name == "rand_int" { return "std::rand::int"; }
    if name == "rand_bytes" { return "std::rand::bytes"; }
    if name == "shuffle" { return "std::rand::shuffle"; }
    if name == "pick" { return "std::rand::pick"; }
    if name == "fnv1a" { return "std::hash::fnv1a"; }
    if name == "sha256" { return "std::hash::sha256"; }
    if name == "base64_encode" { return "std::encoding::base64_encode"; }
    if name == "base64_decode" { return "std::encoding::base64_decode"; }
    if name == "hex_encode" { return "std::encoding::hex_encode"; }
    if name == "hex_decode" { return "std::encoding::hex_decode"; }
    if name == "json_parse" { return "std::json::parse"; }
    if name == "json_stringify" { return "std::json::stringify"; }
    if name == "now_ms" { return "std::time::now_ms"; }
    if name == "now_sec" { return "std::time::now_sec"; }
    if name == "sleep_ms" { return "std::time::sleep_ms"; }
    if name == "format_utc" { return "std::time::format_utc"; }
    if name == "env_get" { return "std::env::get"; }
    if name == "env_set" { return "std::env::set"; }
    if name == "cwd" { return "std::env::cwd"; }
    if name == "http_get" { return "std::net::http_get"; }
    if name == "http_post" { return "std::net::http_post"; }
    if name == "task_spawn" { return "std::task::spawn"; }
    if name == "task_join" { return "std::task::join"; }
    if name == "wait_all" { return "std::task::wait_all"; }
    if name == "task_chan" { return "std::task::chan"; }
    if name == "task_send" { return "std::task::send"; }
    if name == "task_recv" { return "std::task::recv"; }
    if name == "assert" { return "std::assert::that"; }
    if name == "panic" { return "std::core::panic"; }
    if name == "type_of" { return "std::core::type_of"; }
    if name == "str" { return "std::core::to_str"; }
    if name == "int" { return "std::core::to_int"; }
    if name == "bool" { return "std::core::to_bool"; }
    if name == "push" { return "std::core::push"; }
    if name == "pop" { return "std::core::pop"; }
    if name == "get" { return "std::core::get"; }
    if name == "set" { return "std::core::set"; }
    if name == "keys" { return "std::core::keys"; }
    if name == "has" { return "std::core::has"; }
    if name == "del" { return "std::core::del"; }
    if name == "concat" { return "std::core::concat"; }
    if name == "clone" { return "std::core::clone"; }
    return name;
}

fn call_builtin(original_name: str, args: list, program_args: list) -> any {
    let name = normalize_name(original_name);
    needs { std::io, std::fs, std::rand, std::testing, std::time, std::env, std::net, std::json, std::encoding, std::hash, std::bytes, std::math, std::str, std::assert }
    if name == "std::io::args" { return program_args; }
    if name == "std::io::println" { println(join(args, " ")); return unit_value(); }
    if name == "std::io::print" && len(args) == 1 { return std::io::print(get(args, 0)); }
    if name == "std::io::input" && len(args) == 0 { return std::io::input(); }
    if name == "std::io::input" && len(args) == 1 { return std::io::input(get(args, 0)); }
    if name == "std::io::exit" && len(args) == 0 { return std::io::exit(); }
    if name == "std::io::exit" && len(args) == 1 { return std::io::exit(get(args, 0)); }
    if name == "std::fs::read_file" && len(args) == 1 { return std::fs::read_file(get(args, 0)); }
    if name == "std::fs::write_file" && len(args) == 2 { return std::fs::write_file(get(args, 0), get(args, 1)); }
    if name == "std::fs::read_bytes" && len(args) == 1 { return std::fs::read_bytes(get(args, 0)); }
    if name == "std::fs::write_bytes" && len(args) == 2 { return std::fs::write_bytes(get(args, 0), get(args, 1)); }
    if name == "std::fs::append_file" && len(args) == 2 { return std::fs::append_file(get(args, 0), get(args, 1)); }
    if name == "std::fs::exists" && len(args) == 1 { return std::fs::exists(get(args, 0)); }
    if name == "std::fs::list_dir" && len(args) == 1 { return std::fs::list_dir(get(args, 0)); }
    if name == "std::fs::mkdir" && len(args) == 1 { return std::fs::mkdir(get(args, 0)); }
    if name == "std::fs::remove" && len(args) == 1 { return std::fs::remove(get(args, 0)); }
    if name == "std::str::len" && len(args) == 1 { return std::str::len(get(args, 0)); }
    if name == "std::str::split" && len(args) == 2 { return std::str::split(get(args, 0), get(args, 1)); }
    if name == "std::str::join" && len(args) == 2 { return std::str::join(get(args, 0), get(args, 1)); }
    if name == "std::str::trim" && len(args) == 1 { return std::str::trim(get(args, 0)); }
    if name == "std::str::contains" && len(args) == 2 { return std::str::contains(get(args, 0), get(args, 1)); }
    if name == "std::str::find" && len(args) == 2 { return std::str::find(get(args, 0), get(args, 1)); }
    if name == "std::str::replace" && len(args) == 3 { return std::str::replace(get(args, 0), get(args, 1), get(args, 2)); }
    if name == "std::str::upper" && len(args) == 1 { return std::str::upper(get(args, 0)); }
    if name == "std::str::lower" && len(args) == 1 { return std::str::lower(get(args, 0)); }
    if name == "std::str::slice" && len(args) == 3 { return std::str::slice(get(args, 0), get(args, 1), get(args, 2)); }
    if name == "std::str::chars" && len(args) == 1 { return std::str::chars(get(args, 0)); }
    if name == "std::str::starts_with" && len(args) == 2 { return std::str::starts_with(get(args, 0), get(args, 1)); }
    if name == "std::str::ends_with" && len(args) == 2 { return std::str::ends_with(get(args, 0), get(args, 1)); }
    if name == "std::str::ord" && len(args) == 1 { return std::str::ord(get(args, 0)); }
    if name == "std::str::chr" && len(args) == 1 { return std::str::chr(get(args, 0)); }
    if name == "std::bytes::from_str" && len(args) == 1 { return std::bytes::from_str(get(args, 0)); }
    if name == "std::bytes::to_str" && len(args) == 1 { return std::bytes::to_str(get(args, 0)); }
    if name == "std::bytes::push" && len(args) == 2 { return std::bytes::push(get(args, 0), get(args, 1)); }
    if name == "std::bytes::get" && len(args) == 2 { return std::bytes::get(get(args, 0), get(args, 1)); }
    if name == "std::bytes::set" && len(args) == 3 { return std::bytes::set(get(args, 0), get(args, 1), get(args, 2)); }
    if name == "std::bytes::concat" && len(args) == 2 { return std::bytes::concat(get(args, 0), get(args, 1)); }
    if name == "std::bytes::slice" && len(args) == 3 { return std::bytes::slice(get(args, 0), get(args, 1), get(args, 2)); }
    if name == "std::math::abs" && len(args) == 1 { return std::math::abs(get(args, 0)); }
    if name == "std::math::min" && len(args) == 2 { return std::math::min(get(args, 0), get(args, 1)); }
    if name == "std::math::max" && len(args) == 2 { return std::math::max(get(args, 0), get(args, 1)); }
    if name == "std::math::pow" && len(args) == 2 { return std::math::pow(get(args, 0), get(args, 1)); }
    if name == "std::math::sqrt" && len(args) == 1 { return std::math::sqrt(get(args, 0)); }
    if name == "std::math::gcd" && len(args) == 2 { return std::math::gcd(get(args, 0), get(args, 1)); }
    if name == "std::math::clamp" && len(args) == 3 { return std::math::clamp(get(args, 0), get(args, 1), get(args, 2)); }
    if name == "std::testing::seed" && len(args) == 1 { return std::testing::seed(get(args, 0)); }
    if name == "std::rand::int" && len(args) == 2 { return std::rand::int(get(args, 0), get(args, 1)); }
    if name == "std::rand::bytes" && len(args) == 1 { return std::rand::bytes(get(args, 0)); }
    if name == "std::rand::shuffle" && len(args) == 1 { return std::rand::shuffle(get(args, 0)); }
    if name == "std::rand::pick" && len(args) == 1 { return std::rand::pick(get(args, 0)); }
    if name == "std::hash::fnv1a" && len(args) == 1 { return std::hash::fnv1a(get(args, 0)); }
    if name == "std::hash::sha256" && len(args) == 1 { return std::hash::sha256(get(args, 0)); }
    if name == "std::encoding::base64_encode" && len(args) == 1 { return std::encoding::base64_encode(get(args, 0)); }
    if name == "std::encoding::base64_decode" && len(args) == 1 { return std::encoding::base64_decode(get(args, 0)); }
    if name == "std::encoding::hex_encode" && len(args) == 1 { return std::encoding::hex_encode(get(args, 0)); }
    if name == "std::encoding::hex_decode" && len(args) == 1 { return std::encoding::hex_decode(get(args, 0)); }
    if name == "std::json::parse" && len(args) == 1 { return std::json::parse(get(args, 0)); }
    if name == "std::json::stringify" && len(args) == 1 { return std::json::stringify(get(args, 0)); }
    if name == "std::time::now_ms" && len(args) == 0 { return std::time::now_ms(); }
    if name == "std::time::now_sec" && len(args) == 0 { return std::time::now_sec(); }
    if name == "std::time::sleep_ms" && len(args) == 1 { return std::time::sleep_ms(get(args, 0)); }
    if name == "std::time::format_utc" && len(args) == 1 { return std::time::format_utc(get(args, 0)); }
    if name == "std::env::get" && len(args) == 1 { return std::env::get(get(args, 0)); }
    if name == "std::env::set" && len(args) == 2 { return std::env::set(get(args, 0), get(args, 1)); }
    if name == "std::env::cwd" && len(args) == 0 { return std::env::cwd(); }
    if name == "std::env::all" && len(args) == 0 { return std::env::all(); }
    if name == "std::net::http_get" && len(args) == 1 { return std::net::http_get(get(args, 0)); }
    if name == "std::net::http_post" && len(args) == 2 { return std::net::http_post(get(args, 0), get(args, 1)); }
    if name == "std::net::tcp_connect" && len(args) == 3 { return std::net::tcp_connect(get(args, 0), get(args, 1), get(args, 2)); }
    if name == "std::net::tcp_serve" && len(args) == 3 { return std::net::tcp_serve(get(args, 0), get(args, 1), get(args, 2)); }
    if name == "std::assert::eq" && len(args) == 2 { return std::assert::eq(get(args, 0), get(args, 1)); }
    if name == "std::assert::that" && len(args) == 1 { return std::assert::that(get(args, 0)); }
    if name == "std::assert::fail" && len(args) == 1 { return std::assert::fail(get(args, 0)); }
    if name == "std::core::type_of" && len(args) == 1 { return std::core::type_of(get(args, 0)); }
    if name == "std::core::to_str" && len(args) == 1 { return std::core::to_str(get(args, 0)); }
    if name == "std::core::to_int" && len(args) == 1 { return std::core::to_int(get(args, 0)); }
    if name == "std::core::to_bool" && len(args) == 1 { return std::core::to_bool(get(args, 0)); }
    if name == "std::core::push" && len(args) == 2 { return std::core::push(get(args, 0), get(args, 1)); }
    if name == "std::core::pop" && len(args) == 1 { return std::core::pop(get(args, 0)); }
    if name == "std::core::get" && len(args) == 2 { return std::core::get(get(args, 0), get(args, 1)); }
    if name == "std::core::set" && len(args) == 3 { return std::core::set(get(args, 0), get(args, 1), get(args, 2)); }
    if name == "std::core::slice" && len(args) == 3 { return std::core::slice(get(args, 0), get(args, 1), get(args, 2)); }
    if name == "std::core::keys" && len(args) == 1 { return std::core::keys(get(args, 0)); }
    if name == "std::core::has" && len(args) == 2 { return std::core::has(get(args, 0), get(args, 1)); }
    if name == "std::core::del" && len(args) == 2 { return std::core::del(get(args, 0), get(args, 1)); }
    if name == "std::core::concat" && len(args) == 2 { return std::core::concat(get(args, 0), get(args, 1)); }
    if name == "std::core::clone" && len(args) == 1 { return copy_value(get(args, 0)); }
    if name == "std::core::panic" && len(args) == 1 { return std::core::panic(get(args, 0)); }
    panic("unimplemented builtin call `" + name + "`");
    return unit_value();
}

// 跨任务传递容器时复制值，任务内的普通赋值仍共享容器。
fn copy_value(v: any) -> any {
    let kind = type_of(v);
    if kind == "bytes" { return std::bytes::slice(v, 0, len(v)); }
    if kind == "list" {
        let out = [];
        let items: list = v;
        for x in items { push(out, copy_value(x)); }
        return out;
    }
    if kind == "map" {
        let out = {};
        let key_list: list = keys(v);
        for k in key_list { set(out, k, copy_value(get(v, k))); }
        return out;
    }
    return v;
}

fn create_task(program: map, id: int, args: list, globals: map, program_args: list, parent: int) -> map {
    return {"frames": [make_frame(program, id, args, 0)], "stack": [], "globals": globals,
        "params": program_args, "parent": parent, "state": 0, "joined": false,
        "output": "", "result": unit_value(), "wake_at": 0};
}

fn write_output(tasks: map, id: int, text: str) -> unit {
    if id == 0 { print(text); }
    else { set(tasks, "output", get(tasks, "output") + text); }
}

fn wait_result(scheduler: map, current: int, child: int) -> any {
    let tasks = get(scheduler, "tasks");
    let target = get(tasks, child);
    if get(target, "parent") != current || get(target, "joined") { panic("task does not exist or was already joined"); }
    write_output(get(tasks, current), current, get(target, "output"));
    set(target, "joined", true);
    return copy_value(get(target, "result"));
}

// 返回 false 表示等待消息或子任务，调用方会恢复本条指令。
fn call_task(program: map, scheduler: map, current: int, name: str, args: list) -> bool {
    let tasks = get(scheduler, "tasks");
    let self_task = get(tasks, current);
    let stack = get(self_task, "stack");
    let channels = get(scheduler, "channels");
    if name == "std::task::spawn" {
        let index_table = get(program, "index");
        let func_name = get(args, 0);
        if !has(index_table, func_name) { panic("undefined task function " + func_name); }
        let id = len(tasks);
        push(tasks, create_task(program, get(index_table, func_name), copy_value(get(args, 1)), {}, [], current));
        push(stack, id);
        return true;
    }
    if name == "std::task::chan" {
        push(channels, {"messages": [], "head": 0});
        push(stack, len(channels));
        return true;
    }
    if name == "std::task::send" || name == "std::task::recv" {
        let ch = get(args, 0);
        if ch <= 0 || ch > len(channels) { panic("invalid channel id"); }
        let queue = get(channels, ch - 1);
        let messages = get(queue, "messages");
        if name == "std::task::send" {
            push(messages, copy_value(get(args, 1)));
            push(stack, unit_value());
            return true;
        }
        let head = get(queue, "head");
        if head == len(messages) { return false; }
        push(stack, get(messages, head));
        set(queue, "head", head + 1);
        return true;
    }
    if name == "std::task::join" {
        let child = get(args, 0);
        if child <= 0 || child >= len(tasks) { panic("invalid task id"); }
        let target = get(tasks, child);
        if get(target, "parent") != current || get(target, "joined") { panic("task does not exist or was already joined"); }
        if get(target, "state") != 2 { return false; }
        push(stack, wait_result(scheduler, current, child));
        return true;
    }
    if name == "std::task::wait_all" {
        if !can_finish(scheduler, current) { return false; }
        collect_child_task(scheduler, current);
        push(stack, unit_value());
        return true;
    }
    panic("unknown task call " + name);
    return false;
}

fn can_finish(scheduler: map, current: int) -> bool {
    let tasks = get(scheduler, "tasks");
    var i = 1;
    while i < len(tasks) {
        let t = get(tasks, i);
        if get(t, "parent") == current && !get(t, "joined") && get(t, "state") != 2 { return false; }
        i = i + 1;
    }
    return true;
}

fn collect_child_task(scheduler: map, current: int) -> unit {
    let tasks = get(scheduler, "tasks");
    var i = 1;
    while i < len(tasks) {
        let t = get(tasks, i);
        if get(t, "parent") == current && !get(t, "joined") { wait_result(scheduler, current, i); }
        i = i + 1;
    }
}

fn step_instruction(program: map, scheduler: map, id: int) -> bool {
    needs { std::time }
    let tasks = get(get(scheduler, "tasks"), id);
    let stack = get(tasks, "stack");
    let frames = get(tasks, "frames");
    let globals = get(tasks, "globals");
    let program_args = get(tasks, "params");
    let funcs = get(program, "funcs");
    let consts = get(program, "consts");
    let index_table = get(program, "index");
    if get(tasks, "state") == 1 {
        if !can_finish(scheduler, id) { return false; }
        collect_child_task(scheduler, id);
        set(tasks, "state", 2);
        return true;
    }
        let frame = get(frames, len(frames) - 1);
        let f = get(funcs, get(frame, "funcs"));
        let code = get(f, "code");
        let pc = get(frame, "pos");
        if pc >= len(code) / 16 { panic("function is missing a return instruction"); }
        let off = pc * 16;
        let op = get(code, off);
        let a = instruction_value(code, off + 2, 2);
        let b = instruction_value(code, off + 4, 4);
        let c = instruction_value(code, off + 8, 4);
        set(frame, "pos", pc + 1);
        let slot = get(frame, "slots");
        if op == 0 { }
        else if op == 1 { push(stack, get(consts, b)); }
        else if op == 2 { push(stack, get(slot, a)); }
        else if op == 3 { set(slot, a, pop(stack)); }
        else if op == 4 { push(stack, get(globals, get(consts, b))); }
        else if op == 5 { set(globals, get(consts, b), pop(stack)); }
        else if op == 6 { pop(stack); }
        else if op == 7 { push(stack, get(stack, len(stack) - 1)); }
        else if (op >= 8 && op <= 12) || (op >= 14 && op <= 19) {
            let right = pop(stack);
            let left = pop(stack);
            push(stack, binary_op(op, left, right));
        }
        else if op == 13 { let v = pop(stack); push(stack, -v); }
        else if op == 20 { let v = pop(stack); push(stack, !bool(v)); }
        else if op == 21 {
            let i = pop(stack);
            let container = pop(stack);
            push(stack, get(container, i));
        }
        else if op == 22 {
            let v = pop(stack);
            let i = pop(stack);
            let container = pop(stack);
            set(container, i, v);
            push(stack, v);
        }
        else if op == 23 { let v = pop(stack); push(stack, len(v)); }
        else if op == 24 { set(frame, "pos", b); }
        else if op == 25 || op == 26 {
            let cond = bool(pop(stack));
            if (op == 25 && !cond) || (op == 26 && cond) { set(frame, "pos", b); }
        }
        else if op == 27 {
            let name = get(consts, b);
            let args = get_argument(stack, c);
            if has(index_table, name) {
                if len(frames) >= 2048 { panic("call stack too deep"); }
                push(frames, make_frame(program, get(index_table, name), args, len(stack)));
            } else {
                let normalized = normalize_name(name);
                if starts_with(normalized, "std::task::") {
                    if !call_task(program, scheduler, id, normalized, args) {
                        set(frame, "pos", pc);
                        for x in args { push(stack, x); }
                        return false;
                    }
                } else if normalized == "std::io::print" {
                    write_output(tasks, id, str(get(args, 0)));
                    push(stack, unit_value());
                } else if normalized == "std::io::println" {
                    write_output(tasks, id, join(args, " ") + "\n");
                    push(stack, unit_value());
                } else if normalized == "std::time::sleep_ms" {
                    let duration = get(args, 0);
                    if duration > 0 {
                        set(tasks, "wake_at", std::time::now_ms() + duration);
                        set(tasks, "state", 3);
                    }
                    push(stack, unit_value());
                } else { push(stack, call_builtin(name, args, program_args)); }
            }
        }
        else if op == 28 {
            let return_value = pop(stack);
            let stack_base = get(frame, "stack_base");
            if len(stack) != stack_base { panic("operand stack imbalance in function"); }
            pop(frames);
            if len(frames) == 0 {
                set(tasks, "result", return_value);
                set(tasks, "state", 1);
                return true;
            }
            push(stack, return_value);
        }
        else if op == 29 { let elem = get_argument(stack, c); push(stack, elem); }
        else if op == 30 {
            let flat = get_argument(stack, c * 2);
            let table = {};
            var i = 0;
            while i < c * 2 {
                set(table, get(flat, i), get(flat, i + 1));
                i = i + 2;
            }
            push(stack, table);
        }
        else if op == 31 { push(stack, true); }
        else if op == 32 { push(stack, false); }
        else if op == 33 { push(stack, unit_value()); }
        else if op == 34 {
            let end = pop(stack);
            let start = pop(stack);
            if end < start || end - start > 1000000 { panic("invalid range length"); }
            let elem = [];
            var i = start;
            while i < end { push(elem, i); i = i + 1; }
            push(stack, elem);
        }
        else if op == 36 {
            pop(stack);
        }
        else { panic("unknown opcode " + str(op)); }
    return true;
}

// 每轮给可运行任务一段执行时间，阻塞时立即切换。
fn run_function(program: map, id: int, globals: map, program_args: list) -> any {
    needs { std::time }
    let tasks = [create_task(program, id, [], globals, program_args, -1)];
    let scheduler = {"tasks": tasks, "channels": []};
    while get(get(tasks, 0), "state") != 2 {
        var progressed = false;
        var i = 0;
        while i < len(tasks) {
            let t = get(tasks, i);
            if get(t, "state") == 3 && std::time::now_ms() >= get(t, "wake_at") {
                set(t, "state", 0);
            }
            var steps = 0;
            while (get(t, "state") == 0 || get(t, "state") == 1) && steps < 1000 {
                if !step_instruction(program, scheduler, i) { break; }
                progressed = true;
                steps = steps + 1;
            }
            i = i + 1;
        }
        if !progressed {
            var wake_at = 0;
            i = 0;
            while i < len(tasks) {
                let t = get(tasks, i);
                if get(t, "state") == 3 {
                    let value = get(t, "wake_at");
                    if wake_at == 0 || value < wake_at { wake_at = value; }
                }
                i = i + 1;
            }
            if wake_at == 0 { panic("all tasks are waiting; cannot continue"); }
            let remaining = wake_at - std::time::now_ms();
            if remaining > 0 { std::time::sleep_ms(remaining); }
        }
    }
    return get(get(tasks, 0), "result");
}


// ─────────────────────────── 自检用例 ───────────────────────────

#[test]
fn test_lexer() {
    let ts = tokenize("0x10 + 1_000 + '中'");
    assert::eq(get(get(ts, 0), "t"), "16");
    assert::eq(get(get(ts, 2), "t"), "1000");
    assert::eq(get(get(ts, 4), "t"), "中");
}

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
// 内嵌解释器的运行时状态：当前程序（供 task::spawn 查函数）与任务结果表。
let vm_runtime_state = {};
let vm_tasks = [];
let vm_task_results = {};
let vm_atomics = [];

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
        ["std::net::tcp_connect", 3, 3], ["std::net::tcp_serve", 3, 3],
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
        ["std::core::null_ptr", 0, 0], ["std::core::cstr", 1, 1],
        ["std::core::malloc", 1, 1], ["std::core::free", 1, 1],
        ["std::core::ptr_read_u8", 1, 1], ["std::core::ptr_read_u16", 1, 1],
        ["std::core::ptr_read_u32", 1, 1], ["std::core::ptr_read_u64", 1, 1],
        ["std::core::ptr_write_u8", 2, 2], ["std::core::ptr_write_u16", 2, 2],
        ["std::core::ptr_write_u32", 2, 2], ["std::core::ptr_write_u64", 2, 2],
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
        ["file_exists", "std::fs::exists"], ["list_dir", "std::fs::list_dir"], ["is_dir", "std::fs::is_dir"],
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
        ["ptr_read_u8", "std::core::ptr_read_u8"], ["ptr_read_u16", "std::core::ptr_read_u16"],
        ["ptr_read_u32", "std::core::ptr_read_u32"], ["ptr_read_u64", "std::core::ptr_read_u64"],
        ["ptr_write_u8", "std::core::ptr_write_u8"], ["ptr_write_u16", "std::core::ptr_write_u16"],
        ["ptr_write_u32", "std::core::ptr_write_u32"], ["ptr_write_u64", "std::core::ptr_write_u64"],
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

#[needs(fs, mmio, task, time)]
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

fn builtin_ret_type(name: str) -> str {
    if name == "std::fs::read_bytes" { return "bytes"; }
    if name == "std::str::split" || name == "std::str::chars" || name == "std::core::keys" {
        return "list";
    }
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
        || name == "std::mmio::read64"
        || name == "std::core::ptr_read_u8" || name == "std::core::ptr_read_u16"
        || name == "std::core::ptr_read_u32" || name == "std::core::ptr_read_u64" {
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
        } else if k == 1 && t == "use" {
            let start = q;
            q = q + 1;
            while q < len(toks) && get(get(toks, q), "k") != 32 {
                q = q + 1;
            }
            if q < len(toks) { q = q + 1; }
            push(out, {"kind": "use", "pos": start});
            pending_test = false;
            pending_attr = "";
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
            pending_attr = "";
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
            // 与 Stage 0 一致：`#[interrupt]` / `#[task]` 函数编译后追加标记常量
            let attr = get(it, "attr");
            if attr == "interrupt" {
                intern_str(st, "$interrupt:" + get(it, "name"));
            } else if attr == "task" {
                intern_str(st, "$task:" + get(it, "name"));
            }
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

// `ruc build --interface`：把带 `#[export]` 的函数生成 `.rui` 接口契约（P10-1）。
// 与 Stage 0 的 `src/interface.rs` 对齐：签名行拼成文本后取 SHA-256 前 16 位作为 abi。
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

// 构造一次编译使用的初始状态。
#[needs(env, fs, mmio, net, rand, task, time)]
fn fresh_stage1_state(src: str, toks: list) -> map {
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
        "drops": [],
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
        "unsafe_depth": 0
    };
}

// 把编译后的状态序列化为 .rubc 字节流（RUBC0001 格式）。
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

// 编译目录下所有 .ru 文件并统计产物字节数与耗时（不递归子目录）。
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
        let st = fresh_stage1_state(src, toks);
        compile_program(st);
        let out = serialize_bytecode(st);
        total = total + len(out);
        i = i + 1;
    }
    let elapsed = std::time::now_ms() - start;
    println("bench: " + str(len(files)) + " files, " + str(total) + " bytecode bytes, " + str(elapsed) + " ms");
}

// ─────────────────────── 内嵌字节码解释器（run / run-bc） ───────────────────────

fn read_operand(code: bytes, start: int, count: int) -> int {
    var value = 0;
    var scale = 1;
    var i = 0;
    while i < count {
        value = value + get(code, start + i) * scale;
        scale = scale * 256;
        i = i + 1;
    }
    return value;
}

fn vm_const_tag(consts: list, index: int) -> int {
    return get(get(consts, index), "tag");
}

fn vm_const_int(consts: list, index: int) -> int {
    return int(get(get(consts, index), "v"));
}

fn vm_const_bool(consts: list, index: int) -> bool {
    return get(get(consts, index), "v") == "true";
}

fn vm_const_str(consts: list, index: int) -> str {
    return get(get(consts, index), "v");
}

fn vm_const_bytes(consts: list, index: int) -> bytes {
    return bytes_of("");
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

// 读取 .rubc 字节流为 {consts, funcs, entry}（RUBC0001）。
fn bc_u32(data: bytes, pos: int) -> int {
    return get(data, pos) + get(data, pos + 1) * 256 + get(data, pos + 2) * 65536 + get(data, pos + 3) * 16777216;
}

fn bc_i64(data: bytes, pos: int) -> int {
    var value = 0;
    var scale = 1;
    var i = 0;
    while i < 8 {
        let byte = get(data, pos + i);
        if i == 7 && byte >= 128 { value = value + (byte - 256) * scale; }
        else { value = value + byte * scale; }
        if i < 7 { scale = scale * 256; }
        i = i + 1;
    }
    return value;
}

fn decode_bytecode(data: bytes) -> map {
    if len(data) < 8 { println("error: invalid bytecode file"); exit(1); }
    let consts = [];
    var pos = 8;
    let const_count = bc_u32(data, pos);
    pos = pos + 4;
    var i = 0;
    while i < const_count {
        let tag = get(data, pos);
        pos = pos + 1;
        if tag == 0 {
            push(consts, {"tag": 0, "v": str(bc_i64(data, pos))});
            pos = pos + 8;
        } else if tag == 1 {
            if get(data, pos) == 1 { push(consts, {"tag": 1, "v": "true"}); }
            else { push(consts, {"tag": 1, "v": "false"}); }
            pos = pos + 1;
        } else {
            let length = bc_u32(data, pos);
            pos = pos + 4;
            var text = "";
            if tag == 2 { text = text_of(slice(data, pos, pos + length)); }
            push(consts, {"tag": 2, "v": text});
            pos = pos + length;
        }
        i = i + 1;
    }
    let funcs = [];
    let func_count = bc_u32(data, pos);
    pos = pos + 4;
    i = 0;
    while i < func_count {
        let name_index = bc_u32(data, pos);
        pos = pos + 4;
        let params = get(data, pos) + get(data, pos + 1) * 256;
        pos = pos + 2;
        let locals = get(data, pos) + get(data, pos + 1) * 256;
        pos = pos + 2;
        let instr_count = bc_u32(data, pos);
        pos = pos + 4;
        let code = slice(data, pos, pos + instr_count * 16);
        pos = pos + instr_count * 16;
        push(funcs, {"name": get(get(consts, name_index), "v"), "params": params, "locals": locals, "code": code});
        i = i + 1;
    }
    let entry = bc_u32(data, pos);
    pos = pos + 4;
    let effect_count = bc_u32(data, pos);
    return {"consts": consts, "funcs": funcs, "entry": entry, "effects": effect_count};
}

// ─────────────────────────── 程序入口 ───────────────────────────

#[needs(env, fs, mmio, net, rand, task, time)]
fn create_project(name: str) -> unit {
    if std::fs::exists(name) {
        println("error: project directory already exists: " + name);
        exit(1);
    }
    std::fs::mkdir(name);
    let main_src = "use std::io;\n\n#[needs(io)]\nfn main() {\n    println(\"Hello, rulang!\");\n    println(\"1 + 2 = \" + str(1 + 2));\n}\n";
    write_file(name + "/main.ru", main_src);
    let toml = "[package]\nname = \"" + name + "\"\nversion = \"0.1.0\"\nedition = \"ru0.1\"\nentry = \"main.ru\"\n";
    write_file(name + "/ru.toml", toml);
    println("created " + name + " (" + name + "/ru.toml, " + name + "/main.ru)");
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
        let st = fresh_stage1_state(src, toks);
        compile_program(st);
        let sema = get(st, "sema_funcs");
        let program = {"consts": get(st, "consts"), "funcs": get(st, "funcs"), "entry": find_entry(st)};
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

#[needs(env, fs, mmio, net, rand, task, time)]
fn main() {
    let argv = args();
    if len(argv) == 0 {
        println("usage: stage1 <build|check|ir|new|self-host|bench|run|run-bc|test> <file.ru> ...");
        exit(1);
    }
    let first = get(argv, 0);
    if first == "test" {
        if len(argv) < 2 {
            println("error: usage: stage1 test <file.ru | directory>");
            exit(1);
        }
        run_tests(get(argv, 1));
        return;
    }
    if first == "run" || first == "run-bc" {
        if len(argv) < 2 {
            println("error: usage: stage1 " + first + " <file>");
            exit(1);
        }
        if first == "run-bc" {
            let program = decode_bytecode(std::fs::read_bytes(get(argv, 1)));
            vm_run(program, []);
            return;
        }
        let run_src = em_expand(get(argv, 1), read_file(get(argv, 1)));
        let run_toks = tokenize(run_src);
        let run_st = fresh_stage1_state(run_src, run_toks);
        compile_program(run_st);
        let program = {"consts": get(run_st, "consts"), "funcs": get(run_st, "funcs"), "entry": find_entry(run_st)};
        vm_run(program, []);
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
    var mode = "build";
    var in_path = "";
    var out_path = "";
    var check_only = false;
    var iface_only = false;
    var ir_json = false;
    var ir_symbols = false;
    if first == "self-host" {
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
    } else if first == "bench" {
        if len(argv) < 2 {
            println("error: usage: stage1 bench <directory>");
            exit(1);
        }
        bench_directory(get(argv, 1));
        return;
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
                } else if a == "--interface" {
                    iface_only = true;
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
    let src = em_expand(in_path, read_file(in_path));
    let toks = tokenize(src);
    let st = fresh_stage1_state(src, toks);
    compile_program(st);
    if iface_only {
        var iface_out = out_path;
        if out_path == default_out_path(in_path) {
            iface_out = interface_out_path(in_path);
        }
        build_interface(st, in_path, iface_out);
        return;
    }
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

    let out = serialize_bytecode(st);
    write_bytes(out_path, out);
    println(version_label + " built " + out_path + " (" + str(len(out)) + " bytes)");
}

// ─────────────────────────── 自检用例 ───────────────────────────

#[test]
fn test_lexer() {
    let ts = tokenize("0x10 + 1_000 + '中'");
    assert::eq(get(get(ts, 0), "t"), "16");
    assert::eq(get(get(ts, 2), "t"), "1000");
    assert::eq(get(get(ts, 4), "t"), "中");
}

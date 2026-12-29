// stage1/main.ru —— 用 rulang 自己编写的 rulang 编译器（自举 Stage 1）
// 覆盖范围：词法（嵌套块注释、字符字面量、0x/0b/下划线数字、\u{...} 转义、
// #[test] 属性）、语法（use / needs / fn / let / var / if / else / while / for /
// return / break / continue / 区间 .. / 模块路径调用 / 全局量）与 16B 字节码生成。
// 与 Stage 0 的翻译规则保持逐字节一致：常量池首次出现顺序去重、函数按源码顺序、
// 全局初始化放进隐藏函数 `$init`、副作用名先于函数体入常量池并写入元数据。
//
// 自举流程：
//   ruc build bootstrap/stage1/main.ru -o stage1.rubc
//   ruc run-bc stage1.rubc -- bootstrap/stage1/main.ru stage2.rubc
//   ruc run-bc stage2.rubc -- bootstrap/stage1/main.ru stage3.rubc
//   stage2.rubc 与 stage3.rubc 逐字节相同 ⇒ 自编译不动点成立。
//
// Stage 1 源码自身也使用 use / needs / 全局量 / for..in 区间 / #[test]，
// 由 Stage 1 编译自身时一并自检这些语法。

use std::io;
use std::fs;
use std::assert;

// 全局量：编译进隐藏初始化函数 `$init`，由 VM 在 main 之前执行
let 版本标签 = "Stage1";

// ─────────────────────────── 词法分析 ───────────────────────────
// Token 表示为一个 map：{"k": 类别号, "t": 文本}
// k: 1=标识符/关键字 2=整数 3=字符串/字符 4=属性 10..37=标点/运算符 99=EOF

fn tok(k: int, t: str) -> map {
    return {"k": k, "t": t};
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
    var v = 0;
    var i = 0;
    while i < len(s) {
        let d = digit_val(slice(s, i, i + 1));
        if d < 0 || d > 15 { panic("非法的十六进制数字：" + s); }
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

fn skip_line_comment(src: str, i: int) -> int {
    let n = len(src);
    while i < n && slice(src, i, i + 1) != "\n" {
        i = i + 1;
    }
    return i;
}

fn skip_block_comment(src: str, i: int) -> int {
    // 与 Stage 0 一致：块注释可嵌套，深度上限 64
    let n = len(src);
    i = i + 2;
    var depth = 1;
    while i < n {
        let two = slice(src, i, i + 2);
        if two == "/*" {
            depth = depth + 1;
            if depth > 64 { panic("块注释嵌套超过 64 层，请拆开书写"); }
            i = i + 2;
        } else if two == "*/" {
            depth = depth - 1;
            i = i + 2;
            if depth == 0 { return i; }
        } else {
            i = i + 1;
        }
    }
    panic("块注释未闭合，缺少 */");
    return 0;
}

fn read_string(src: str, i: int) -> map {
    let n = len(src);
    i = i + 1;
    var out = "";
    var closed = false;
    while i < n {
        let c = slice(src, i, i + 1);
        if c == "\"" {
            i = i + 1;
            closed = true;
            break;
        }
        if c == "\n" {
            panic("字符串字面量不能跨行，使用 \\n 表示换行");
        }
        if c == "\\" {
            let e = slice(src, i + 1, i + 2);
            if e == "n" { out = out + "\n"; i = i + 2; }
            else if e == "t" { out = out + "\t"; i = i + 2; }
            else if e == "r" { out = out + "\r"; i = i + 2; }
            else if e == "0" { out = out + chr(0); i = i + 2; }
            else if e == "\"" { out = out + "\""; i = i + 2; }
            else if e == "\\" { out = out + "\\"; i = i + 2; }
            else if e == "'" { out = out + "'"; i = i + 2; }
            else if e == "u" {
                if slice(src, i + 2, i + 3) != "{" { panic("Unicode 转义格式为 \\u{十六进制}"); }
                var j = i + 3;
                var hex = "";
                while j < n && slice(src, j, j + 1) != "}" {
                    hex = hex + slice(src, j, j + 1);
                    j = j + 1;
                }
                if j >= n { panic("Unicode 转义缺少右花括号"); }
                out = out + chr(hex_to_int(hex));
                i = j + 1;
            }
            else { panic("未知字符串转义 \\" + e); }
        } else {
            out = out + c;
            i = i + 1;
        }
    }
    if !closed { panic("字符串未闭合，缺少引号"); }
    return {"t": out, "next": i};
}

fn read_char(src: str, i: int) -> map {
    // 字符字面量 'x' 在词法层等价于长度为 1 的字符串
    let n = len(src);
    i = i + 1;
    var out = "";
    var closed = false;
    while i < n {
        let c = slice(src, i, i + 1);
        if c == "'" {
            i = i + 1;
            closed = true;
            break;
        }
        if c == "\n" { break; }
        if c == "\\" {
            let e = slice(src, i + 1, i + 2);
            if e == "n" { out = out + "\n"; i = i + 2; }
            else if e == "t" { out = out + "\t"; i = i + 2; }
            else if e == "r" { out = out + "\r"; i = i + 2; }
            else if e == "0" { out = out + chr(0); i = i + 2; }
            else if e == "'" { out = out + "'"; i = i + 2; }
            else if e == "\"" { out = out + "\""; i = i + 2; }
            else if e == "\\" { out = out + "\\"; i = i + 2; }
            else { panic("字符字面量中未知转义 \\" + e); }
        } else {
            out = out + c;
            i = i + 1;
        }
    }
    if !closed || len(out) != 1 {
        panic("字符字面量必须恰好包含一个字符");
    }
    return {"t": out, "next": i};
}

fn read_number(src: str, i: int) -> map {
    let n = len(src);
    var radix = 10;
    var j = i;
    if slice(src, i, i + 1) == "0" {
        let nx = slice(src, i + 1, i + 2);
        if nx == "x" || nx == "X" { radix = 16; j = i + 2; }
        else if nx == "b" || nx == "B" { radix = 2; j = i + 2; }
    }
    var val = 0;
    var digits = 0;
    while j < n {
        let c = slice(src, j, j + 1);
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
    if digits == 0 { panic("数字字面量缺少有效数字"); }
    if slice(src, j, j + 1) == "." && slice(src, j, j + 2) != ".." {
        panic("暂不支持浮点数，请使用整数或比值表达");
    }
    return {"t": str(val), "next": j};
}

fn read_ident(src: str, i: int) -> map {
    let n = len(src);
    var j = i;
    while j < n && is_ident_part(slice(src, j, j + 1)) {
        j = j + 1;
    }
    return tok(1, slice(src, i, j));
}

fn tokenize(src: str) -> list {
    let out = [];
    let n = len(src);
    var i = 0;
    while i < n {
        let c = slice(src, i, i + 1);
        let code = ord(c);
        if code == 32 || code == 9 || code == 10 || code == 13 {
            i = i + 1;
        } else if c == "/" && slice(src, i, i + 2) == "//" {
            i = skip_line_comment(src, i);
        } else if c == "/" && slice(src, i, i + 2) == "/*" {
            i = skip_block_comment(src, i);
        } else if c == "\"" {
            let r = read_string(src, i);
            push(out, tok(3, get(r, "t")));
            i = get(r, "next");
        } else if c == "'" {
            let r = read_char(src, i);
            push(out, tok(3, get(r, "t")));
            i = get(r, "next");
        } else if c == "#" && slice(src, i, i + 2) == "#[" {
            var j = i + 2;
            var body = "";
            var closed = false;
            while j < n {
                let ch = slice(src, j, j + 1);
                if ch == "]" {
                    j = j + 1;
                    closed = true;
                    break;
                }
                body = body + ch;
                j = j + 1;
            }
            if !closed { panic("属性 #[ 未闭合"); }
            push(out, tok(4, trim(body)));
            i = j;
        } else if is_digit(c) {
            let r = read_number(src, i);
            push(out, tok(2, get(r, "t")));
            i = get(r, "next");
        } else if is_ident_start(c) {
            let t = read_ident(src, i);
            push(out, t);
            i = i + len(get(t, "t"));
        } else {
            let two = slice(src, i, i + 2);
            if two == "==" { push(out, tok(16, "==")); i = i + 2; }
            else if two == "!=" { push(out, tok(17, "!=")); i = i + 2; }
            else if two == "<=" { push(out, tok(19, "<=")); i = i + 2; }
            else if two == ">=" { push(out, tok(21, ">=")); i = i + 2; }
            else if two == "&&" { push(out, tok(22, "&&")); i = i + 2; }
            else if two == "||" { push(out, tok(23, "||")); i = i + 2; }
            else if two == "::" { push(out, tok(34, "::")); i = i + 2; }
            else if two == ".." { push(out, tok(36, "..")); i = i + 2; }
            else if two == "->" { push(out, tok(37, "->")); i = i + 2; }
            else if c == "+" { push(out, tok(10, "+")); i = i + 1; }
            else if c == "-" { push(out, tok(11, "-")); i = i + 1; }
            else if c == "*" { push(out, tok(12, "*")); i = i + 1; }
            else if c == "/" { push(out, tok(13, "/")); i = i + 1; }
            else if c == "%" { push(out, tok(14, "%")); i = i + 1; }
            else if c == "=" { push(out, tok(15, "=")); i = i + 1; }
            else if c == "<" { push(out, tok(18, "<")); i = i + 1; }
            else if c == ">" { push(out, tok(20, ">")); i = i + 1; }
            else if c == "!" { push(out, tok(24, "!")); i = i + 1; }
            else if c == "(" { push(out, tok(25, "(")); i = i + 1; }
            else if c == ")" { push(out, tok(26, ")")); i = i + 1; }
            else if c == "{" { push(out, tok(27, "{")); i = i + 1; }
            else if c == "}" { push(out, tok(28, "}")); i = i + 1; }
            else if c == "[" { push(out, tok(29, "[")); i = i + 1; }
            else if c == "]" { push(out, tok(30, "]")); i = i + 1; }
            else if c == "," { push(out, tok(31, ",")); i = i + 1; }
            else if c == ";" { push(out, tok(32, ";")); i = i + 1; }
            else if c == ":" { push(out, tok(33, ":")); i = i + 1; }
            else if c == "." { push(out, tok(35, ".")); i = i + 1; }
            else { panic("无法识别的字符 " + c); }
        }
    }
    push(out, tok(99, ""));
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

// 常量池：首次出现顺序去重，tag 与值同时比较（与 Rust Const 枚举一致）
fn intern(st: map, tag: int, v: any) -> int {
    let cs = get(st, "consts");
    var i = 0;
    while i < len(cs) {
        let c = get(cs, i);
        if get(c, "tag") == tag && type_of(get(c, "v")) == type_of(v) && get(c, "v") == v {
            return i;
        }
        i = i + 1;
    }
    let idx = len(cs);
    push(cs, {"tag": tag, "v": v});
    let cb = get(st, "const_bytes");
    push(cb, tag);
    if tag == 0 {
        push_i64(cb, v);
    } else if tag == 1 {
        if v { push(cb, 1); } else { push(cb, 0); }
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
    return intern(st, 0, n);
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
    panic("找不到副作用常量 " + s);
    return -1;
}

// ─────────────────────────── 语法分析器 ───────────────────────────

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
    if !at_kw(st, w) { panic("语法错误：期望关键字 " + w + "，实际 " + text(st)); }
    bump(st);
}

fn expect_op(st: map, s: str) -> unit {
    if !at_op(st, s) { panic("语法错误：期望 " + s + "，实际 " + text(st)); }
    bump(st);
}

fn expect_ident(st: map) -> str {
    if kind(st) != 1 { panic("语法错误：期望标识符，实际 " + text(st)); }
    return get(bump(st), "t");
}

fn parse_path_name(st: map) -> str {
    var s = expect_ident(st);
    while at_op(st, "::") {
        bump(st);
        s = s + "::" + expect_ident(st);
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
    panic("未知二元运算符 " + op);
    return 0;
}

// 区间 `a..b` 优先级低于 `||`，与 Stage 0 的 parse_expr 一致
fn compile_range(st: map) -> unit {
    compile_expr(st, 1);
    if at_op(st, "..") {
        bump(st);
        compile_expr(st, 1);
        emit(st, 34, 0, 0, 0);
    }
}

fn compile_expr(st: map, min_prec: int) -> unit {
    compile_prefix(st);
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
        } else if op == "||" {
            emit(st, 7, 0, 0, 0);
            let j = pc(st);
            emit(st, 26, 0, 0, 0);
            emit(st, 6, 0, 0, 0);
            compile_expr(st, p + 1);
            patch_u32(get(st, "code"), j, pc(st));
        } else {
            compile_expr(st, p + 1);
            emit(st, bin_opcode(op), 0, 0, 0);
        }
    }
}

fn compile_var_load(st: map, name: str) -> unit {
    let slot = find_local(st, name);
    if slot >= 0 {
        emit(st, 2, slot, 0, 0);
    } else {
        let ci = intern_str(st, name);
        let g = get(st, "globals");
        if !has(g, name) { set(g, name, ci); }
        emit(st, 4, 0, ci, 0);
    }
}

fn compile_prefix(st: map) -> unit {
    let k = kind(st);
    let t = text(st);
    if k == 2 {
        bump(st);
        emit(st, 1, 0, intern_int(st, int(t)), 0);
    } else if k == 3 {
        bump(st);
        emit(st, 1, 0, intern_str(st, t), 0);
    } else if k == 1 && t == "true" {
        bump(st);
        emit(st, 31, 0, 0, 0);
    } else if k == 1 && t == "false" {
        bump(st);
        emit(st, 32, 0, 0, 0);
    } else if k == 11 {
        bump(st);
        compile_expr(st, 7);
        emit(st, 13, 0, 0, 0);
        return;
    } else if k == 24 {
        bump(st);
        compile_expr(st, 7);
        emit(st, 20, 0, 0, 0);
        return;
    } else if k == 25 {
        bump(st);
        compile_range(st);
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
    } else if k == 1 {
        var name = get(bump(st), "t");
        while at_op(st, "::") {
            bump(st);
            name = name + "::" + expect_ident(st);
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
            let ni = intern_str(st, resolved);
            emit(st, 27, 0, ni, argc);
        } else if contains(name, "::") {
            panic("模块路径只能用于函数调用：" + name);
        } else {
            compile_var_load(st, name);
        }
    } else {
        panic("无法解析的表达式：" + t);
    }
    while at_op(st, "[") {
        bump(st);
        compile_range(st);
        expect_op(st, "]");
        emit(st, 21, 0, 0, 0);
    }
}

fn compile_lvalue(st: map, no_final_index: bool) -> unit {
    let name = expect_ident(st);
    compile_var_load(st, name);
    while at_op(st, "[") {
        bump(st);
        compile_range(st);
        expect_op(st, "]");
        if no_final_index && at_op(st, "=") {
            return;
        }
        emit(st, 21, 0, 0, 0);
    }
}

fn compile_var_decl(st: map, mutable: bool, is_init_global: bool) -> unit {
    let name = expect_ident(st);
    if at_op(st, ":") {
        bump(st);
        expect_ident(st);
    }
    var has_init = false;
    if at_op(st, "=") {
        bump(st);
        compile_range(st);
        has_init = true;
    }
    if !has_init {
        if !mutable { panic("`let " + name + "` 必须给出初始值"); }
        emit(st, 1, 0, intern_int(st, 0), 0);
    }
    expect_op(st, ";");
    let g = get(st, "globals");
    if has(g, name) {
        emit(st, 5, 0, get(g, name), 0);
    } else {
        let slot = declare_local(st, name);
        emit(st, 3, slot, 0, 0);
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
    }
}

fn compile_stmt(st: map) -> unit {
    let k = kind(st);
    let t = text(st);
    if k == 1 && t == "let" {
        bump(st);
        compile_var_decl(st, false, false);
    } else if k == 1 && t == "var" {
        bump(st);
        compile_var_decl(st, true, false);
    } else if k == 1 && t == "needs" {
        skip_needs(st);
    } else if k == 1 && t == "if" {
        bump(st);
        compile_range(st);
        let jf = pc(st);
        emit(st, 25, 0, 0, 0);
        expect_op(st, "{");
        push_scope(st);
        while !at_op(st, "}") {
            compile_stmt(st);
        }
        pop_scope(st);
        expect_op(st, "}");
        if kind(st) == 1 && text(st) == "else" {
            bump(st);
            let jend = pc(st);
            emit(st, 24, 0, 0, 0);
            patch_u32(get(st, "code"), jf, pc(st));
            if kind(st) == 1 && text(st) == "if" {
                push_scope(st);
                compile_stmt(st);
                pop_scope(st);
            } else {
                expect_op(st, "{");
                push_scope(st);
                while !at_op(st, "}") {
                    compile_stmt(st);
                }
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
        compile_range(st);
        let jf = pc(st);
        emit(st, 25, 0, 0, 0);
        push(get(st, "loops"), {"brk": [], "cont": []});
        expect_op(st, "{");
        push_scope(st);
        while !at_op(st, "}") {
            compile_stmt(st);
        }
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
        compile_range(st);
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
        while !at_op(st, "}") {
            compile_stmt(st);
        }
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
            compile_range(st);
            expect_op(st, ";");
        }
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
            let name = expect_ident(st);
            expect_op(st, "=");
            compile_range(st);
            expect_op(st, ";");
            emit(st, 7, 0, 0, 0);
            let g = get(st, "globals");
            if has(g, name) {
                emit(st, 5, 0, get(g, name), 0);
            } else {
                let slot = find_local(st, name);
                if slot >= 0 {
                    emit(st, 3, slot, 0, 0);
                } else {
                    let ci = intern_str(st, name);
                    set(g, name, ci);
                    emit(st, 5, 0, ci, 0);
                }
            }
            emit(st, 6, 0, 0, 0);
        } else {
            compile_lvalue(st, true);
            expect_op(st, "=");
            compile_range(st);
            expect_op(st, ";");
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
                var full = get(get(toks, q), "t");
                q = q + 1;
                while q < len(toks) && get(get(toks, q), "k") == 34 {
                    q = q + 1;
                    full = full + "::" + get(get(toks, q), "t");
                    q = q + 1;
                }
                push(out, full);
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
        parse_path_name(st);
        if at_op(st, ",") { bump(st); } else { break; }
    }
    expect_op(st, "}");
    if at_op(st, ";") { bump(st); }
}

fn compile_fn(st: map) -> unit {
    expect_kw(st, "fn");
    let name = expect_ident(st);
    // 与 Stage 0 一致：先 intern 函数名，再 intern 副作用名，再编译函数体
    let name_idx = intern_str(st, name);
    set(st, "code", []);
    set(st, "slots", 0);
    set(st, "scopes", [{}]);
    set(st, "loops", []);
    expect_op(st, "(");
    var params = 0;
    while !at_op(st, ")") {
        let pname = expect_ident(st);
        expect_op(st, ":");
        expect_ident(st);
        declare_local(st, pname);
        params = params + 1;
        if at_op(st, ",") { bump(st); } else { break; }
    }
    expect_op(st, ")");
    if at_op(st, "->") {
        bump(st);
        expect_ident(st);
    }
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
    while q < len(toks) {
        let tk = get(toks, q);
        let k = get(tk, "k");
        let t = get(tk, "t");
        if k == 99 {
            break;
        } else if k == 32 {
            q = q + 1;
        } else if k == 4 {
            if t != "test" { panic("暂不支持属性 #[" + t + "]，仅支持 #[test]"); }
            q = q + 1;
        } else if k == 1 && t == "use" {
            let start = q;
            q = q + 1;
            while q < len(toks) && get(get(toks, q), "k") != 32 {
                q = q + 1;
            }
            if q < len(toks) { q = q + 1; }
            push(out, {"kind": "use", "pos": start});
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
        } else if k == 1 && t == "fn" {
            let start = q;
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
            push(out, {"kind": "fn", "pos": start});
        } else {
            panic("顶层只允许 use、fn、let、var，遇到 " + t);
        }
    }
    return out;
}

fn compile_program(st: map) -> unit {
    let items = scan_top_items(st);
    // 第一遍：收集所有 use 的模块全称与短别名
    var i = 0;
    while i < len(items) {
        let it = get(items, i);
        if get(it, "kind") == "use" {
            set(st, "pos", get(it, "pos"));
            expect_kw(st, "use");
            let path = parse_path_name(st);
            expect_op(st, ";");
            let uses = get(st, "uses");
            set(uses, path, true);
            set(uses, last_segment(path), true);
        }
        i = i + 1;
    }
    // 检查是否存在全局量
    var has_global = false;
    i = 0;
    while i < len(items) {
        if get(get(items, i), "kind") == "global" { has_global = true; }
        i = i + 1;
    }
    // 全局初始化放进隐藏函数 `$init`，在所有函数之前编译
    if has_global {
        set(st, "code", []);
        set(st, "slots", 0);
        set(st, "scopes", [{}]);
        set(st, "loops", []);
        let idx = intern_str(st, "$init");
        i = 0;
        while i < len(items) {
            let it = get(items, i);
            if get(it, "kind") == "global" {
                set(st, "pos", get(it, "pos"));
                let kw = get(bump(st), "t");
                compile_var_decl(st, kw == "var", true);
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
}

// ─────────────────────────── 程序入口 ───────────────────────────

fn main() {
    needs { std::io, std::fs }
    let argv = args();
    let in_path = get(argv, 0);
    let out_path = get(argv, 1);
    let src = read_file(in_path);
    let toks = tokenize(src);
    let st = {
        "toks": toks,
        "pos": 0,
        "consts": [],
        "const_bytes": [],
        "funcs": [],
        "code": [],
        "slots": 0,
        "scopes": [],
        "globals": {},
        "uses": {},
        "loops": []
    };
    compile_program(st);

    let out = bytes_of("RUBC0001");
    push_u32(out, len(get(st, "consts")));
    append_bytes(out, get(st, "const_bytes"));
    let funcs = get(st, "funcs");
    push_u32(out, len(funcs));
    var fi = 0;
    var entry = -1;
    var init_idx = -1;
    while fi < len(funcs) {
        let f = get(funcs, fi);
        if get(f, "name") == "main" { entry = fi; }
        if get(f, "name") == "$init" { init_idx = fi; }
        push_u32(out, get(f, "idx"));
        push_u16(out, get(f, "params"));
        push_u16(out, get(f, "locals"));
        let code = get(f, "code");
        push_u32(out, len(code) / 16);
        append_bytes(out, code);
        fi = fi + 1;
    }
    if entry < 0 {
        if init_idx >= 0 { entry = init_idx; } else { entry = 0; }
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
    write_bytes(out_path, out);
    println(版本标签 + " 已生成 " + out_path + "（" + str(len(out)) + " 字节）");
}

// ─────────────────────────── 自检用例 ───────────────────────────

#[test]
fn 自检词法() {
    let ts = tokenize("0x10 + 1_000 + '中'");
    assert::eq(get(get(ts, 0), "t"), "16");
    assert::eq(get(get(ts, 2), "t"), "1000");
    assert::eq(get(get(ts, 4), "t"), "中");
}

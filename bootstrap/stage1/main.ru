// stage1/main.ru —— 用 rulang 自己编写的 rulang 编译器（自举 Stage 1）
// 本文件刻意只使用 rulang 的最小核心子集：fn / let / var / if / while / return /
// 整数、字符串、布尔、list、map、bytes、下标、运算符与函数调用。
// 不使用 use、needs、for、属性、全局变量、模块路径、区间，以便 Stage 0 与 Stage 1
// 对同一份源码产出逐字节一致的 RUBC0001 字节码。
//
// 自举流程：
//   ruc run bootstrap/stage1/main.ru --emit stage1.rubc bootstrap/stage1/main.ru stage2.rubc
//   ruc run-bc stage2.rubc --emit stage3.rubc bootstrap/stage1/main.ru
//   stage2.rubc 与 stage3.rubc 逐字节相同 ⇒ 自编译不动点成立。

// ─────────────────────────── 词法分析 ───────────────────────────
// Token 表示为一个 map：{"k": 类别号, "t": 文本}
// k: 1=标识符/关键字 2=整数 3=字符串 10..37=标点/运算符 99=EOF

fn tok(k: int, t: str) -> map {
    return {"k": k, "t": t};
}

fn is_digit(c: str) -> bool {
    let n = ord(c);
    return n >= 48 && n <= 57;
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
    let n = len(src);
    i = i + 2;
    while i < n {
        if slice(src, i, i + 2) == "*/" {
            return i + 2;
        }
        i = i + 1;
    }
    panic("块注释未闭合");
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
        if c == "\\" {
            let e = slice(src, i + 1, i + 2);
            if e == "n" { out = out + "\n"; }
            else if e == "t" { out = out + "\t"; }
            else if e == "r" { out = out + "\r"; }
            else if e == "0" { out = out + chr(0); }
            else if e == "\"" { out = out + "\""; }
            else if e == "\\" { out = out + "\\"; }
            else { panic("未知字符串转义"); }
            i = i + 2;
        } else {
            out = out + c;
            i = i + 1;
        }
    }
    if !closed { panic("字符串未闭合"); }
    return {"t": out, "next": i};
}

fn read_number(src: str, i: int) -> map {
    let n = len(src);
    var j = i;
    while j < n && is_digit(slice(src, j, j + 1)) {
        j = j + 1;
    }
    let raw = slice(src, i, j);
    return tok(2, str(int(raw)));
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
        } else if is_digit(c) {
            let t = read_number(src, i);
            push(out, t);
            i = i + len(get(t, "t"));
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
    var i = 0;
    let n = len(src);
    while i < n {
        push(dst, get(src, i));
        i = i + 1;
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
// 1=PUSH_CONST 2=LOAD 3=STORE 6=POP 7=DUP
// 8=ADD 9=SUB 10=MUL 11=DIV 12=MOD 13=NEG
// 14=EQ 15=NE 16=LT 17=LE 18=GT 19=GE 20=NOT
// 21=INDEX 22=INDEX_SET 23=LEN
// 24=JMP 25=JMP_FALSE 26=JMP_TRUE 27=CALL 28=RET
// 29=MAKE_LIST 30=MAKE_MAP 31=PUSH_TRUE 32=PUSH_FALSE 33=PUSH_UNIT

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
    } else if k == 1 && t == "-" {
        // 一元负号在词法里按标识符处理时不会出现；此处保留防御
        panic("负号应为标点 11");
    } else if k == 11 {
        bump(st);
        compile_expr(st, 7);
        emit(st, 13, 0, 0, 0);
    } else if k == 24 {
        bump(st);
        compile_expr(st, 7);
        emit(st, 20, 0, 0, 0);
    } else if k == 25 {
        bump(st);
        compile_expr(st, 0);
        expect_op(st, ")");
    } else if k == 29 {
        bump(st);
        var n = 0;
        while !at_op(st, "]") {
            compile_expr(st, 0);
            n = n + 1;
            if at_op(st, ",") { bump(st); } else { break; }
        }
        expect_op(st, "]");
        emit(st, 29, 0, 0, n);
    } else if k == 27 {
        bump(st);
        var n = 0;
        while !at_op(st, "}") {
            compile_expr(st, 0);
            expect_op(st, ":");
            compile_expr(st, 0);
            n = n + 1;
            if at_op(st, ",") { bump(st); } else { break; }
        }
        expect_op(st, "}");
        emit(st, 30, 0, 0, n);
    } else if k == 1 {
        let name = get(bump(st), "t");
        if at_op(st, "(") {
            bump(st);
            var argc = 0;
            while !at_op(st, ")") {
                compile_expr(st, 0);
                argc = argc + 1;
                if at_op(st, ",") { bump(st); } else { break; }
            }
            expect_op(st, ")");
            let ni = intern_str(st, name);
            emit(st, 27, 0, ni, argc);
        } else {
            let slot = get(get(st, "locals"), name);
            emit(st, 2, slot, 0, 0);
            while at_op(st, "[") {
                bump(st);
                compile_expr(st, 0);
                expect_op(st, "]");
                emit(st, 21, 0, 0, 0);
            }
        }
    } else {
        panic("无法解析的表达式：" + t);
    }
}

fn compile_lvalue(st: map, no_final_index: bool) -> unit {
    let name = expect_ident(st);
    let slot = get(get(st, "locals"), name);
    emit(st, 2, slot, 0, 0);
    while at_op(st, "[") {
        bump(st);
        compile_expr(st, 0);
        expect_op(st, "]");
        if no_final_index && at_op(st, "=") {
            return;
        }
        emit(st, 21, 0, 0, 0);
    }
}

fn compile_stmt(st: map) -> unit {
    let k = kind(st);
    let t = text(st);
    if k == 1 && t == "let" {
        bump(st);
        let name = expect_ident(st);
        if at_op(st, ":") { bump(st); expect_ident(st); }
        expect_op(st, "=");
        compile_expr(st, 0);
        expect_op(st, ";");
        let slot = get(st, "slots");
        set(st, "slots", slot + 1);
        set(get(st, "locals"), name, slot);
        emit(st, 3, slot, 0, 0);
    } else if k == 1 && t == "var" {
        bump(st);
        let name = expect_ident(st);
        if at_op(st, ":") { bump(st); expect_ident(st); }
        expect_op(st, "=");
        compile_expr(st, 0);
        expect_op(st, ";");
        let slot = get(st, "slots");
        set(st, "slots", slot + 1);
        set(get(st, "locals"), name, slot);
        emit(st, 3, slot, 0, 0);
    } else if k == 1 && t == "if" {
        bump(st);
        compile_expr(st, 0);
        let jf = pc(st);
        emit(st, 25, 0, 0, 0);
        expect_op(st, "{");
        while !at_op(st, "}") {
            compile_stmt(st);
        }
        expect_op(st, "}");
        if kind(st) == 1 && text(st) == "else" {
            bump(st);
            let jend = pc(st);
            emit(st, 24, 0, 0, 0);
            patch_u32(get(st, "code"), jf, pc(st));
            if kind(st) == 1 && text(st) == "if" {
                compile_stmt(st);
            } else {
                expect_op(st, "{");
                while !at_op(st, "}") {
                    compile_stmt(st);
                }
                expect_op(st, "}");
            }
            patch_u32(get(st, "code"), jend, pc(st));
        } else {
            patch_u32(get(st, "code"), jf, pc(st));
        }
    } else if k == 1 && t == "while" {
        bump(st);
        let head = pc(st);
        compile_expr(st, 0);
        let jf = pc(st);
        emit(st, 25, 0, 0, 0);
        push(get(st, "loops"), {"brk": [], "cont": []});
        expect_op(st, "{");
        while !at_op(st, "}") {
            compile_stmt(st);
        }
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
    } else if k == 1 && t == "return" {
        bump(st);
        if at_op(st, ";") {
            bump(st);
            emit(st, 33, 0, 0, 0);
        } else {
            compile_expr(st, 0);
            expect_op(st, ";");
        }
        emit(st, 28, 0, 0, 0);
    } else if k == 1 && t == "break" {
        bump(st);
        expect_op(st, ";");
        let p = pc(st);
        emit(st, 24, 0, 0, 0);
        push(get(get(get(st, "loops"), len(get(st, "loops")) - 1), "brk"), p);
    } else if k == 1 && t == "continue" {
        bump(st);
        expect_op(st, ";");
        let p = pc(st);
        emit(st, 24, 0, 0, 0);
        push(get(get(get(st, "loops"), len(get(st, "loops")) - 1), "cont"), p);
    } else if is_assign_stmt(st) >= 0 {
        // 区分变量赋值与下标赋值
        let toks = get(st, "toks");
        let q = get(st, "pos");
        let is_plain = get(get(toks, q + 1), "k") == 15;
        if is_plain {
            let name = expect_ident(st);
            expect_op(st, "=");
            compile_expr(st, 0);
            expect_op(st, ";");
            emit(st, 7, 0, 0, 0);
            emit(st, 3, get(get(st, "locals"), name), 0, 0);
            emit(st, 6, 0, 0, 0);
        } else {
            compile_lvalue(st, true);
            expect_op(st, "=");
            compile_expr(st, 0);
            expect_op(st, ";");
            emit(st, 22, 0, 0, 0);
            emit(st, 6, 0, 0, 0);
        }
    } else {
        compile_expr(st, 0);
        expect_op(st, ";");
        emit(st, 6, 0, 0, 0);
    }
}

fn compile_fn(st: map) -> unit {
    expect_kw(st, "fn");
    let name = expect_ident(st);
    // 与 Stage 0 一致：先 intern 函数名，再编译函数体
    let name_idx = intern_str(st, name);
    set(st, "code", []);
    set(st, "slots", 0);
    set(st, "locals", {});
    expect_op(st, "(");
    var params = 0;
    while !at_op(st, ")") {
        let pname = expect_ident(st);
        expect_op(st, ":");
        expect_ident(st);
        set(get(st, "locals"), pname, get(st, "slots"));
        set(st, "slots", get(st, "slots") + 1);
        params = params + 1;
        if at_op(st, ",") { bump(st); } else { break; }
    }
    expect_op(st, ")");
    if at_op(st, "->") {
        bump(st);
        expect_ident(st);
    }
    expect_op(st, "{");
    while !at_op(st, "}") && kind(st) != 99 {
        compile_stmt(st);
    }
    expect_op(st, "}");
    emit(st, 33, 0, 0, 0);
    emit(st, 28, 0, 0, 0);
    push(get(st, "funcs"), {
        "name": name,
        "idx": name_idx,
        "params": params,
        "locals": get(st, "slots"),
        "code": get(st, "code")
    });
}

fn compile_program(st: map) -> unit {
    while kind(st) != 99 {
        if at_kw(st, "fn") {
            compile_fn(st);
        } else if at_op(st, ";") {
            bump(st);
        } else {
            panic("顶层只支持 fn，遇到 " + text(st));
        }
    }
}

// ─────────────────────────── 程序入口 ───────────────────────────

fn main() {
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
        "locals": {},
        "loops": []
    };
    compile_program(st);

    let out = bytes_of("RUBC0001");
    push_u32(out, len(get(st, "consts")));
    append_bytes(out, get(st, "const_bytes"));
    let funcs = get(st, "funcs");
    push_u32(out, len(funcs));
    var fi = 0;
    var entry = 0;
    while fi < len(funcs) {
        let f = get(funcs, fi);
        if get(f, "name") == "main" { entry = fi; }
        push_u32(out, get(f, "idx"));
        push_u16(out, get(f, "params"));
        push_u16(out, get(f, "locals"));
        let code = get(f, "code");
        push_u32(out, len(code) / 16);
        append_bytes(out, code);
        fi = fi + 1;
    }
    push_u32(out, entry);
    push_u32(out, 0);
    write_bytes(out_path, out);
    println("Stage1 已生成 " + out_path + "（" + str(len(out)) + " 字节）");
}

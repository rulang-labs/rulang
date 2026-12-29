// 将 RUBC0001 编译为使用动态值运行时的可移植 C 源码。
use std::fs;

fn unit_value() -> unit { }

fn read_number(data: bytes, cursor: map, count: int) -> int {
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
    let count = read_number(data, cursor, 4);
    var i = 0;
    while i < count {
        let tag = read_number(data, cursor, 1);
        if tag == 0 { push(consts, read_integer(data, cursor)); }
        else if tag == 1 { push(consts, read_number(data, cursor, 1) != 0); }
        else if tag == 2 || tag == 3 {
            let length = read_number(data, cursor, 4);
            let segment = read_slice(data, cursor, length);
            if tag == 2 { push(consts, text_of(segment)); }
            else { push(consts, segment); }
        } else { panic("unknown constant tag " + str(tag)); }
        i = i + 1;
    }
    let funcs = [];
    let index_table = {};
    let func_count = read_number(data, cursor, 4);
    i = 0;
    while i < func_count {
        let name = get(consts, read_number(data, cursor, 4));
        let args = read_number(data, cursor, 2);
        let locals = read_number(data, cursor, 2);
        let instr_count = read_number(data, cursor, 4);
        let code = read_slice(data, cursor, instr_count * 16);
        set(index_table, name, i);
        push(funcs, {"name": name, "params": args, "locals": locals, "code": code});
        i = i + 1;
    }
    let entry = read_number(data, cursor, 4);
    let effect_count = read_number(data, cursor, 4);
    i = 0;
    while i < effect_count {
        read_number(data, cursor, 4);
        read_number(data, cursor, 4);
        i = i + 1;
    }
    return {"consts": consts, "funcs": funcs, "index": index_table, "entry": entry};
}

fn write_text(out: bytes, text: str) -> unit {
    let raw = bytes_of(text);
    var i = 0;
    while i < len(raw) { push(out, get(raw, i)); i = i + 1; }
}

fn write_constant(out: bytes, v: any) -> unit {
    let kind = type_of(v);
    if kind == "int" {
        if v == -9223372036854775807 - 1 { write_text(out, "vi((-INT64_C(9223372036854775807)-1))"); }
        else if v < 0 { write_text(out, "vi(-INT64_C(" + str(0 - v) + "))"); }
        else { write_text(out, "vi(INT64_C(" + str(v) + "))"); }
    } else if kind == "bool" {
        if v { write_text(out, "vb(1)"); } else { write_text(out, "vb(0)"); }
    } else if kind == "str" || kind == "bytes" {
        var raw = bytes_of("");
        if kind == "str" { raw = bytes_of(v); } else { raw = v; }
        if kind == "str" { write_text(out, "S((const unsigned char*)\""); }
        else { write_text(out, "buffer(BYTES,(const unsigned char*)\""); }
        let digits = "0123456789abcdef";
        var i = 0;
        while i < len(raw) {
            let b = get(raw, i);
            write_text(out, "\\x" + slice(digits, b / 16, b / 16 + 1) + slice(digits, b % 16, b % 16 + 1));
            i = i + 1;
        }
        write_text(out, "\"," + str(len(raw)) + ")");
    } else { panic("unsupported constant type " + kind); }
}

fn emit_function(out: bytes, program: map, id: int) -> unit {
    let f = get(get(program, "funcs"), id);
    let code = get(f, "code");
    let index_table = get(program, "index");
    let consts = get(program, "consts");
    let locals = get(f, "locals");
    let args = get(f, "params");
    var slot_count = locals;
    if slot_count == 0 { slot_count = 1; }
    write_text(out, "static V f" + str(id) + "(V *args){ V l[" + str(slot_count) + "]={{0}};\n");
    if args > 0 { write_text(out, "memcpy(l,args," + str(args) + "*sizeof(V));\n"); }
    write_text(out, "Frame fr;enter_frame(&fr,l," + str(slot_count) + ");\n");
    var pc = 0;
    while pc < len(code) / 16 {
        let off = pc * 16;
        let op = read_number(code, {"pos": off}, 1);
        let cursor = {"pos": off + 2};
        let a = read_number(code, cursor, 2);
        let b = read_number(code, cursor, 4);
        let c = read_number(code, cursor, 4);
        write_text(out, "L" + str(pc) + ":;\n");
        if op == 24 { write_text(out, "goto L" + str(b) + ";\n"); }
        else if op == 25 { write_text(out, "if(!truth(Q())) goto L" + str(b) + ";\n"); }
        else if op == 26 { write_text(out, "if(truth(Q())) goto L" + str(b) + ";\n"); }
        else if op == 28 { write_text(out, "{V r=Q();leave_frame(&fr);return r;}\n"); }
        else if op == 27 {
            let name = get(consts, b);
            write_text(out, "{V *a0=" + str(c) + "?&stackv[sp-" + str(c) + "]:NULL; V r=");
            if has(index_table, name) { write_text(out, "f" + str(get(index_table, name)) + "(a0);"); }
            else { write_text(out, "builtin((const char*)B(K[" + str(b) + "])->p," + str(c) + ",a0);"); }
            write_text(out, "sp-=" + str(c) + ";P(r);}\n");
        } else {
            write_text(out, "I(" + str(op) + "," + str(a) + "," + str(b) + "," + str(c) + ",l);\n");
        }
        pc = pc + 1;
    }
    write_text(out, "L" + str(pc) + ":;fail(\"function is missing a return\");return unit();}\n");
}

fn compile_program(program: map, runtime: str) -> bytes {
    let out = bytes_of("");
    write_text(out, runtime);
    write_text(out, "\n/* generated by rulang. */\n");
    let consts = get(program, "consts");
    let funcs = get(program, "funcs");
    var i = 0;
    while i < len(funcs) {
        write_text(out, "static V f" + str(i) + "(V*);\n");
        i = i + 1;
    }
    i = 0;
    while i < len(funcs) {
        emit_function(out, program, i);
        i = i + 1;
    }
    var count = len(consts);
    if count == 0 { count = 1; }
    write_text(out, "int main(int argc,char **argv){argc_v=argc;argv_v=argv;\n");
    write_text(out, "kcount=" + str(count) + ";K=allocn(kcount*sizeof(V));G=allocn(kcount*sizeof(V));\n");
    i = 0;
    while i < len(consts) {
        write_text(out, "K[" + str(i) + "]=");
        write_constant(out, get(consts, i));
        write_text(out, ";\n");
        i = i + 1;
    }
    let index_table = get(program, "index");
    if has(index_table, "$init") { write_text(out, "(void)f" + str(get(index_table, "$init")) + "(NULL);\n"); }
    write_text(out, "(void)f" + str(get(program, "entry")) + "(NULL);shutdown_runtime();return 0;}\n");
    return out;
}

fn main() {
    needs { std::io, std::fs }
    let args = args();
    if len(args) != 3 {
        println("usage: native C backend <input.rubc> <output.c> <runtime.h>");
        exit(1);
    }
    let program = decode_bytecode(std::fs::read_bytes(get(args, 0)));
    write_bytes(get(args, 1), compile_program(program, read_file(get(args, 2))));
}



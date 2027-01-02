// 用 rulang 执行 RUBC0001 字节码。宿主提供基础值操作与标准库原语。
use std::fs;
use std::io;
use std::bytes;

fn make_unit_value() -> unit { }

fn read_number(data: bytes, cursor: map, count: int) -> int {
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
    let count = read_number(data, cursor, 4);
    var i = 0;
    while i < count {
        let tag = read_number(data, cursor, 1);
        if tag == 0 { push(consts, {"tag": 0, "integer": read_integer(data, cursor), "bool": false, "text": "", "bytes": bytes_of("")}); }
        else if tag == 1 { push(consts, {"tag": 1, "integer": 0, "bool": read_number(data, cursor, 1) != 0, "text": "", "bytes": bytes_of("")}); }
        else if tag == 2 || tag == 3 {
            let length = read_number(data, cursor, 4);
            let segment = read_slice(data, cursor, length);
            if tag == 2 { push(consts, {"tag": 2, "integer": 0, "bool": false, "text": text_of(segment), "bytes": bytes_of("")}); }
            else { push(consts, {"tag": 3, "integer": 0, "bool": false, "text": "", "bytes": segment}); }
        } else { panic("unknown constant tag " + str(tag)); }
        i = i + 1;
    }
    let funcs = [];
    let index_table = {};
    let func_count = read_number(data, cursor, 4);
    i = 0;
    while i < func_count {
        let name = get(get(consts, read_number(data, cursor, 4)), "text");
        let params = read_number(data, cursor, 2);
        let locals = read_number(data, cursor, 2);
        let instr_count = read_number(data, cursor, 4);
        let code = read_slice(data, cursor, instr_count * 16);
        set(index_table, name, i);
        push(funcs, {"name": name, "params": params, "locals": locals, "code": code});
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
    while i < len(code) { push(out, get(code, i)); i = i + 1; }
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
let task_param_hints = {};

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
}

fn is_list_type(kind: str) -> bool {
    return starts_with(kind, "list:") || starts_with(kind, "tuple:");
}

// 动态 any 值的标签：0=int，1=bool，2=str，3=bytes，4=list，5=map，6=unit。
fn any_tag_for(kind: str) -> int {
    if kind == "int" { return 0; }
    if kind == "bool" { return 1; }
    if kind == "str" { return 2; }
    if kind == "bytes" { return 3; }
    if is_list_type(kind) { return 4; }
    if is_map_type(kind) { return 5; }
    return 6;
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
    if !starts_with(kind, "map:") { panic("expected map, got " + kind); }
    return list_element_type("list:" + slice(kind, 4, len(kind)));
}

fn bind_map_value_type(kind: str, value_kind: str) -> unit {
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
        else if op == 13 { take_type(stack, "int"); push(stack, "int"); }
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
                merge_context = "analyze get: container=" + container + ", key=" + key_original + ", key type=" + key_kind;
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
            } else if name == "i64" || name == "std::core::to_i64" {
                if c != 1 { panic("i64 expects one argument"); }
                take_type(stack, "int");
                push(stack, "int");
            } else if name == "i8" || name == "std::core::to_i8"
                || name == "i16" || name == "std::core::to_i16"
                || name == "i32" || name == "std::core::to_i32"
                || name == "u8" || name == "std::core::to_u8"
                || name == "u16" || name == "std::core::to_u16"
                || name == "u32" || name == "std::core::to_u32"
                || name == "u64" || name == "std::core::to_u64" {
                if c != 1 { panic("width conversion expects one argument"); }
                take_type(stack, "int");
                push(stack, "int");
            } else if name == "bool" || name == "std::core::to_bool" {
                if c != 1 { panic("bool expects one argument"); }
                let kind = take_type(stack, "any");
                if kind != "int" && kind != "bool" && kind != "str" { panic("native bool supports int, bool and str"); }
                push(stack, "bool");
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
            } else if name == "mmio_barrier" || name == "std::mmio::barrier" {
                if c != 0 { panic("mmio barrier takes no arguments"); }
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
            } else if name == "std::testing::seed" || name == "seed" {
                if c != 1 { panic("testing::seed expects one argument"); }
                take_type(stack, "int");
                push(stack, "unit");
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
            } else if name == "task_spawn" || name == "std::task::spawn" {
                if c != 2 { panic("task::spawn expects two arguments"); }
                let args_kind = take_type(stack, "any");
                let name_original = get_original_type(stack);
                if starts_with(name_original, "s#") {
                    set(task_param_hints, field_name(name_original, consts), args_kind);
                }
                push(stack, "int");
            } else if name == "task_join" || name == "std::task::join" {
                if c != 1 { panic("task::join expects one argument"); }
                take_type(stack, "int");
                push(stack, "int");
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
        else { panic("integer backend does not support opcode " + str(op)); }
        push(pending, [pc + 1, stack]);
    }
    if return_type == "" { panic("function has no reachable return"); }
    pop(analysis_chain);
    return {"state": visited, "slot_type": slot_type, "return": return_type, "narrow": narrowing};
}

// 从入口沿调用关系推断单态签名。递归调用的返回类型由函数体返回路径收敛。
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
            merge_context = "function signature " + key;
            let after_merge = merge_type_tables(existing_params, param_types);
            merge_context = "normal";
            set(existing, "params", join(after_merge, "|"));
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
                    add_relocation(relocations, emit_branch(code, [232]), -94);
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
                    emit_box_any_value(code, relocations, value_kind, -80);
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
                    add_relocation(relocations, emit_branch(code, [232]), -95);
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
                else if kind == "any" { add_relocation(relocations, emit_branch(code, [232]), -83); }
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
                    emit_box_any_operands(code, relocations, lhs_kind, rhs_kind, -80);
                    var target = -84;
                    if op == 9 { target = -85; }
                    else if op == 10 { target = -86; }
                    else if op == 11 { target = -87; }
                    else if op == 12 { target = -88; }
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
                    emit_box_any_operands(code, relocations, lhs_kind, rhs_kind, -80);
                    add_relocation(relocations, emit_branch(code, [232]), -89);
                    emit_bytes(code, [72, 131, 248, 0]);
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
                    add_relocation(relocations, emit_branch(code, [232]), get(index_table, name));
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
                        add_relocation(relocations, emit_branch(code, [232]), -94);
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
                        emit_box_any_value(code, relocations, value_kind, -80);
                        emit_bytes(code, [72, 137, 194]);        // mov rdx, rax
                        emit_bytes(code, [89, 88]);              // pop rcx; pop rax
                    }
                    if is_map_type(container_kind) {
                        add_relocation(relocations, emit_branch(code, [232]), -16);
                    } else if container_kind == "bytes" {
                        add_relocation(relocations, emit_branch(code, [232]), -21);
                    } else if container_kind == "any" {
                        if get(type_stack, len(type_stack) - 2) == "any" { emit_any_key_unbox(code, relocations); }
                        add_relocation(relocations, emit_branch(code, [232]), -95);
                    } else { add_relocation(relocations, emit_branch(code, [232]), -10); }
                    emit_bytes(code, [49, 192, 80]);
                } else if name == "has" || name == "std::core::has" {
                    let has_stack = normalize_stack(get(reachable, str(pc)));
                    emit_bytes(code, [89, 88]);
                    if get(has_stack, len(has_stack) - 2) == "any" {
                        if get(has_stack, len(has_stack) - 1) == "any" { emit_any_key_unbox(code, relocations); }
                        emit_bytes(code, [72, 139, 16]);
                        emit_bytes(code, [72, 131, 250, 5]);
                        add_relocation(relocations, emit_branch(code, [15, 133]), -2);
                        emit_bytes(code, [72, 139, 64, 8]);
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
                        emit_bytes(code, [72, 139, 16]);
                        emit_bytes(code, [72, 131, 250, 5]);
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
                        emit_bytes(code, [72, 139, 16]);
                        emit_bytes(code, [72, 131, 250, 4]);
                        add_relocation(relocations, emit_branch(code, [15, 133]), -2);
                        emit_bytes(code, [72, 139, 64, 8]);
                        add_relocation(relocations, emit_branch(code, [232]), -12);
                    } else {
                        if container_elem_is_any(container_kind) && value_kind != "any" {
                            emit_bytes(code, [80]);              // push rax（列表）
                            emit_bytes(code, [72, 137, 200]);    // mov rax, rcx（值）
                            emit_box_any_value(code, relocations, value_kind, -80);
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
                } else if name == "i64" || name == "std::core::to_i64" {
                    // 恒等：int 就是 i64，无需生成指令（值已在栈上）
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
                } else if name == "bool" || name == "std::core::to_bool" {
                    let type_stack = normalize_stack(get(reachable, str(pc)));
                    let kind = get(type_stack, len(type_stack) - 1);
                    if kind == "str" {
                        // 字符串非空为真：pop rax; mov rax,[rax]（len）; test; setne al; movzx; push
                        emit_bytes(code, [88, 72, 139, 0, 72, 133, 192, 15, 149, 192, 15, 182, 192, 80]);
                    } else {
                        // 非零即真：pop rax; test eax,eax; setne al; movzx eax,al; push rax
                        emit_bytes(code, [88, 72, 133, 192, 15, 149, 192, 15, 182, 192, 80]);
                    }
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
                    add_relocation(relocations, emit_branch(code, [232]), -72);
                    push(code, 80);
                } else if name == "lower" || name == "std::str::lower" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -73);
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
                    emit_bytes(code, [95, 184, 60, 0, 0, 0, 15, 5]);
                    emit_bytes(code, [106, 0]);
                } else if name == "panic" || name == "std::core::panic" {
                    emit_bytes(code, [88, 191, 1, 0, 0, 0, 184, 60, 0, 0, 0, 15, 5]);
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
                        emit_bytes(code, [72, 139, 16]);
                        emit_bytes(code, [72, 131, 250, 4]);
                        add_relocation(relocations, emit_branch(code, [15, 133]), -2);
                        emit_bytes(code, [72, 139, 64, 8]);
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
                        add_relocation(relocations, emit_branch(code, [232]), -82);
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
                            add_relocation(relocations, emit_branch(code, [232]), -81);
                            add_relocation(relocations, emit_branch(code, [232]), -55);
                        }
                        else if kind == "str" { add_relocation(relocations, emit_branch(code, [232]), -55); }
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
                    add_relocation(relocations, emit_branch(code, [232]), -68);
                    push(code, 80);
                } else if name == "cwd" || name == "std::env::cwd" {
                    emit_bytes(code, [72, 129, 236, 0, 16, 0, 0]);
                    emit_bytes(code, [72, 137, 231, 190, 0, 16, 0, 0, 184, 79, 0, 0, 0, 15, 5]);
                    emit_bytes(code, [72, 133, 192]);
                    let bad = emit_branch(code, [15, 136]);
                    add_relocation(relocations, bad, -2);
                    emit_bytes(code, [72, 255, 200]);
                    emit_bytes(code, [72, 141, 72, 8, 76, 137, 234, 72, 1, 202]);
                    emit_bytes(code, [76, 57, 242]);
                    let oom = emit_branch(code, [15, 135]);
                    add_relocation(relocations, oom, -2);
                    emit_bytes(code, [73, 137, 69, 0]);
                    emit_bytes(code, [73, 141, 125, 8, 72, 137, 230, 72, 137, 193, 243, 164]);
                    emit_bytes(code, [76, 137, 233, 73, 137, 213, 72, 137, 200]);
                    emit_bytes(code, [72, 129, 196, 0, 16, 0, 0]);
                    push(code, 80);
                } else if name == "env_get" || name == "std::env::get" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -69);
                    push(code, 80);
                } else if name == "env_set" || name == "std::env::set" {
                    let type_stack = normalize_stack(get(reachable, str(pc)));
                    let value_kind = get(type_stack, len(type_stack) - 1);
                    emit_bytes(code, [89, 88]);
                    if value_kind != "str" {
                        push(code, 80);
                        emit_bytes(code, [72, 137, 200]);
                        if value_kind == "int" { add_relocation(relocations, emit_branch(code, [232]), -4); }
                        else { add_relocation(relocations, emit_branch(code, [232]), -8); }
                        emit_bytes(code, [72, 137, 193]);
                        push(code, 88);
                    }
                    add_relocation(relocations, emit_branch(code, [232]), -70);
                    emit_bytes(code, [49, 192, 80]);
                } else if name == "env_all" || name == "std::env::all" {
                    add_relocation(relocations, emit_branch(code, [232]), -71);
                    push(code, 80);
                } else if name == "mmio_read8" || name == "std::mmio::read8" {
                    emit_bytes(code, [88, 15, 182, 0, 80]);
                } else if name == "mmio_read16" || name == "std::mmio::read16" {
                    emit_bytes(code, [88, 15, 183, 0, 80]);
                } else if name == "mmio_read32" || name == "std::mmio::read32" {
                    emit_bytes(code, [88, 139, 0, 80]);
                } else if name == "mmio_read64" || name == "std::mmio::read64" {
                    emit_bytes(code, [88, 72, 139, 0, 80]);
                } else if name == "mmio_write8" || name == "std::mmio::write8" {
                    emit_bytes(code, [89, 88, 136, 8, 49, 192, 80]);
                } else if name == "mmio_write16" || name == "std::mmio::write16" {
                    emit_bytes(code, [89, 88, 102, 137, 8, 49, 192, 80]);
                } else if name == "mmio_write32" || name == "std::mmio::write32" {
                    emit_bytes(code, [89, 88, 137, 8, 49, 192, 80]);
                } else if name == "mmio_write64" || name == "std::mmio::write64" {
                    emit_bytes(code, [89, 88, 72, 137, 8, 49, 192, 80]);
                } else if name == "mmio_barrier" || name == "std::mmio::barrier" {
                    emit_bytes(code, [15, 174, 240, 49, 192, 80]);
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
                    add_relocation(relocations, oom, -2);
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
                    add_relocation(relocations, oom, -2);
                    emit_bytes(code, [76, 137, 232]);
                    emit_bytes(code, [77, 137, 221]);
                    emit_bytes(code, [80]);
                } else if name == "free" || name == "std::core::free" {
                    emit_bytes(code, [88, 49, 192, 80]);
                } else if name == "std::testing::seed" || name == "seed" {
                    emit_bytes(code, [88, 49, 192, 80]);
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
                    add_relocation(relocations, emit_branch(code, [232]), -74);
                    push(code, 80);
                } else if name == "rand_int" || name == "std::rand::int" {
                    emit_bytes(code, [89, 88]);
                    add_relocation(relocations, emit_branch(code, [232]), -75);
                    push(code, 80);
                } else if name == "rand_bytes" || name == "std::rand::bytes" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -76);
                    push(code, 80);
                } else if name == "list_dir" || name == "std::fs::list_dir" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -77);
                    push(code, 80);
                } else if name == "json_parse" || name == "std::json::parse" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -78);
                    push(code, 80);
                } else if name == "json_stringify" || name == "std::json::stringify" {
                    let type_stack = normalize_stack(get(reachable, str(pc)));
                    let kind = get(type_stack, len(type_stack) - 1);
                    push(code, 88);
                    if kind != "any" { emit_box_any_value(code, relocations, kind, -80); }
                    add_relocation(relocations, emit_branch(code, [232]), -79);
                    push(code, 80);
                } else if name == "tcp_connect" || name == "std::net::tcp_connect" {
                    emit_bytes(code, [90, 89, 88]);
                    add_relocation(relocations, emit_branch(code, [232]), -90);
                    push(code, 80);
                } else if name == "tcp_serve" || name == "std::net::tcp_serve" {
                    emit_bytes(code, [90, 89, 88]);
                    add_relocation(relocations, emit_branch(code, [232]), -93);
                    push(code, 80);
                } else if name == "http_get" || name == "std::net::http_get" {
                    push(code, 88);
                    emit_bytes(code, [49, 201]);
                    add_relocation(relocations, emit_branch(code, [232]), -91);
                    push(code, 80);
                } else if name == "http_post" || name == "std::net::http_post" {
                    emit_bytes(code, [89, 88]);
                    add_relocation(relocations, emit_branch(code, [232]), -92);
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
                } else if name == "task_spawn" || name == "std::task::spawn" {
                    emit_bytes(code, [89, 88]);                       // pop args; pop name
                    add_relocation(relocations, emit_branch(code, [232]), -99);
                    push(code, 80);
                } else if name == "task_join" || name == "std::task::join" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -98);
                    push(code, 80);
                } else if name == "wait_all" || name == "std::task::wait_all" {
                    add_relocation(relocations, emit_branch(code, [232]), -103);
                    emit_bytes(code, [49, 192, 80]);
                } else if name == "task_chan" || name == "std::task::chan" {
                    add_relocation(relocations, emit_branch(code, [232]), -100);
                    push(code, 80);
                } else if name == "task_send" || name == "std::task::send" {
                    emit_bytes(code, [89, 88]);                       // pop value; pop channel
                    add_relocation(relocations, emit_branch(code, [232]), -101);
                    emit_bytes(code, [49, 192, 80]);
                } else if name == "task_recv" || name == "std::task::recv" {
                    push(code, 88);
                    add_relocation(relocations, emit_branch(code, [232]), -102);
                    push(code, 80);
                } else if name == "len" || name == "std::str::len" {
                    push(code, 88);
                    let type_stack = normalize_stack(get(reachable, str(pc)));
                    let kind = get(type_stack, len(type_stack) - 1);
                    if kind == "any" { add_relocation(relocations, emit_branch(code, [232]), -83); }
                    else if is_list_type(kind) || kind == "bytes" { emit_bytes(code, [72, 139, 0]); }
                    else if is_map_type(kind) { emit_bytes(code, [72, 139, 0, 72, 209, 232]); }
                    else { add_relocation(relocations, emit_branch(code, [232]), -6); }
                    push(code, 80);
                } else if name == "str" || name == "std::core::to_str" {
                    let type_stack = normalize_stack(get(reachable, str(pc)));
                    let kind = get(type_stack, len(type_stack) - 1);
                    if kind == "any" {
                        push(code, 88);
                        add_relocation(relocations, emit_branch(code, [232]), -81);
                        push(code, 80);
                    } else if is_list_type(kind) {
                        push(code, 88);
                        if starts_with(kind, "tuple:") {
                            emit_tuple_to_any_list(code, relocations, kind, -80);
                            emit_bytes(code, [72, 139, 64, 8]);          // 拆箱取盒元素列表
                            emit_list_to_str_value(code, relocations, "any", -81);
                        } else {
                            let element = base_type(slice(kind, 5, len(kind)));
                            if element != "int" && element != "str" && element != "bool" && element != "any" {
                                panic("native str(list) supports only int, str, bool, or any elements");
                            }
                            emit_list_to_str_value(code, relocations, element, -81);
                        }
                        push(code, 80);
                    } else if is_map_type(kind) {
                        push(code, 88);
                        if starts_with(kind, "record:") {
                            emit_record_to_any_map(code, relocations, kind, -80);
                            emit_bytes(code, [72, 139, 64, 8]);          // 拆箱取盒值映射
                        } else {
                            let element = base_type(slice(kind, 4, len(kind)));
                            if element != "any" {
                                emit_map_to_any_map(code, relocations, element, -80);
                                emit_bytes(code, [72, 139, 64, 8]);
                            }
                        }
                        emit_map_to_str_value(code, relocations, -81);
                        push(code, 80);
                    } else if kind != "str" {
                        push(code, 88);
                        if kind == "int" { add_relocation(relocations, emit_branch(code, [232]), -4); }
                        else { add_relocation(relocations, emit_branch(code, [232]), -8); }
                        push(code, 80);
                    }
                } else {
                    let type_stack = normalize_stack(get(reachable, str(pc)));
                    let kind = get(type_stack, len(type_stack) - 1);
                    push(code, 88);
                    if kind == "bool" {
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
                    emit_box_any_value(code, relocations, return_kind, -80);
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

// 构造 (tag, payload) 二元组：入参 rcx=tag, rax=payload，返回 rax=新列表。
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

#[needs(env)]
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
    add_relocation(relocations, oom, -2);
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
    add_relocation(relocations, oom2, -2);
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
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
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
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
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
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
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

#[needs(fs)]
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
#[needs(time)]
fn emit_now_ms(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 131, 236, 16, 49, 255, 72, 137, 230, 184, 228, 0, 0, 0, 15, 5, 72, 133, 192]);
    add_relocation(relocations, emit_branch(code, [15, 136]), -2);
    emit_bytes(code, [76, 139, 4, 36, 77, 105, 192, 232, 3, 0, 0]);
    emit_bytes(code, [72, 139, 68, 36, 8, 49, 210, 185, 64, 66, 15, 0, 72, 247, 241, 76, 1, 192]);
    emit_bytes(code, [72, 131, 196, 16, 195]);
}

// 使用同一系统时钟返回完整 Unix 秒。
#[needs(time)]
fn emit_now_sec(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 131, 236, 16, 49, 255, 72, 137, 230, 184, 228, 0, 0, 0, 15, 5, 72, 133, 192]);
    add_relocation(relocations, emit_branch(code, [15, 136]), -2);
    emit_bytes(code, [72, 139, 4, 36, 72, 131, 196, 16, 195]);
}

// 把 [rsp+src_disp] 的整数写成两位十进制到 [rsp+dst_disp]。
fn emit_utc_two_digits(code: bytes, src_disp: int, dst_disp: int) -> unit {
    emit_bytes(code, [72, 139, 68, 36, src_disp]);
    emit_bytes(code, [72, 199, 193, 10, 0, 0, 0]);
    emit_bytes(code, [49, 210, 72, 247, 241]);
    emit_bytes(code, [4, 48]);
    emit_bytes(code, [136, 132, 36, dst_disp, 0, 0, 0]);
    emit_bytes(code, [128, 194, 48]);
    emit_bytes(code, [136, 148, 36, dst_disp + 1, 0, 0, 0]);
}

// UTC 时间格式化，输出 YYYY-MM-DDTHH:MM:SSZ。
fn emit_format_utc(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 129, 236, 192, 0, 0, 0]);
    emit_bytes(code, [72, 199, 193, 0, 92, 38, 5]);
    emit_bytes(code, [72, 153, 72, 247, 249]);
    emit_bytes(code, [72, 133, 210]);
    let rem_fixed = emit_branch(code, [15, 137]);
    emit_bytes(code, [72, 1, 202, 72, 255, 200]);
    patch_branch(code, rem_fixed, len(code));
    emit_bytes(code, [72, 137, 4, 36]);
    emit_bytes(code, [72, 137, 84, 36, 8]);
    emit_bytes(code, [72, 139, 68, 36, 8]);
    emit_bytes(code, [49, 210]);
    emit_bytes(code, [72, 199, 193, 128, 238, 54, 0]);
    emit_bytes(code, [72, 247, 241, 72, 137, 68, 36, 16]);
    emit_bytes(code, [72, 137, 208]);
    emit_bytes(code, [49, 210, 72, 199, 193, 96, 234, 0, 0]);
    emit_bytes(code, [72, 247, 241, 72, 137, 68, 36, 24]);
    emit_bytes(code, [72, 137, 208]);
    emit_bytes(code, [49, 210, 72, 199, 193, 232, 3, 0, 0]);
    emit_bytes(code, [72, 247, 241, 72, 137, 68, 36, 32]);
    emit_bytes(code, [76, 139, 4, 36]);
    emit_bytes(code, [73, 129, 192, 108, 250, 10, 0]);
    emit_bytes(code, [77, 133, 192]);
    let z_non_negative = emit_branch(code, [15, 137]);
    emit_bytes(code, [73, 129, 232, 176, 58, 2, 0]);
    patch_branch(code, z_non_negative, len(code));
    emit_bytes(code, [76, 137, 192]);
    emit_bytes(code, [72, 153]);
    emit_bytes(code, [72, 199, 193, 177, 58, 2, 0]);
    emit_bytes(code, [72, 247, 249]);
    emit_bytes(code, [72, 137, 68, 36, 48]);
    emit_bytes(code, [72, 15, 175, 193]);
    emit_bytes(code, [77, 137, 193]);
    emit_bytes(code, [73, 41, 193]);
    emit_bytes(code, [76, 137, 76, 36, 56]);
    emit_bytes(code, [76, 137, 200]);
    emit_bytes(code, [49, 210, 72, 199, 193, 180, 5, 0, 0]);
    emit_bytes(code, [72, 247, 241, 72, 137, 68, 36, 112]);
    emit_bytes(code, [76, 137, 200]);
    emit_bytes(code, [49, 210, 72, 199, 193, 172, 142, 0, 0]);
    emit_bytes(code, [72, 247, 241, 72, 1, 68, 36, 112]);
    emit_bytes(code, [76, 137, 200]);
    emit_bytes(code, [49, 210, 72, 199, 193, 176, 58, 2, 0]);
    emit_bytes(code, [72, 247, 241, 72, 41, 68, 36, 112]);
    emit_bytes(code, [76, 137, 200]);
    emit_bytes(code, [72, 43, 68, 36, 112]);
    emit_bytes(code, [72, 199, 193, 109, 1, 0, 0]);
    emit_bytes(code, [49, 210, 72, 247, 241]);
    emit_bytes(code, [72, 137, 68, 36, 64]);
    emit_bytes(code, [72, 139, 68, 36, 48]);
    emit_bytes(code, [72, 199, 193, 144, 1, 0, 0]);
    emit_bytes(code, [72, 15, 175, 193]);
    emit_bytes(code, [72, 3, 68, 36, 64]);
    emit_bytes(code, [72, 137, 68, 36, 72]);
    emit_bytes(code, [72, 139, 68, 36, 64]);
    emit_bytes(code, [72, 199, 193, 109, 1, 0, 0]);
    emit_bytes(code, [72, 15, 175, 193, 72, 137, 68, 36, 112]);
    emit_bytes(code, [72, 139, 68, 36, 64]);
    emit_bytes(code, [49, 210, 72, 199, 193, 4, 0, 0, 0]);
    emit_bytes(code, [72, 247, 241, 72, 1, 68, 36, 112]);
    emit_bytes(code, [72, 139, 68, 36, 64]);
    emit_bytes(code, [49, 210, 72, 199, 193, 100, 0, 0, 0]);
    emit_bytes(code, [72, 247, 241, 72, 41, 68, 36, 112]);
    emit_bytes(code, [72, 139, 68, 36, 56]);
    emit_bytes(code, [72, 43, 68, 36, 112]);
    emit_bytes(code, [72, 137, 68, 36, 80]);
    emit_bytes(code, [72, 139, 68, 36, 80]);
    emit_bytes(code, [72, 199, 193, 5, 0, 0, 0]);
    emit_bytes(code, [72, 15, 175, 193, 72, 131, 192, 2]);
    emit_bytes(code, [72, 199, 193, 153, 0, 0, 0]);
    emit_bytes(code, [49, 210, 72, 247, 241]);
    emit_bytes(code, [72, 137, 68, 36, 88]);
    emit_bytes(code, [72, 139, 68, 36, 88]);
    emit_bytes(code, [72, 199, 193, 153, 0, 0, 0]);
    emit_bytes(code, [72, 15, 175, 193, 72, 131, 192, 2]);
    emit_bytes(code, [72, 199, 193, 5, 0, 0, 0]);
    emit_bytes(code, [49, 210, 72, 247, 241]);
    emit_bytes(code, [72, 139, 76, 36, 80]);
    emit_bytes(code, [72, 41, 193, 72, 255, 193]);
    emit_bytes(code, [72, 137, 76, 36, 96]);
    emit_bytes(code, [72, 139, 68, 36, 88]);
    emit_bytes(code, [72, 131, 248, 10]);
    let mp_small = emit_branch(code, [15, 140]);
    emit_bytes(code, [72, 131, 232, 9]);
    let m_ready = emit_branch(code, [233]);
    patch_branch(code, mp_small, len(code));
    emit_bytes(code, [72, 131, 192, 3]);
    patch_branch(code, m_ready, len(code));
    emit_bytes(code, [72, 137, 68, 36, 104]);
    emit_bytes(code, [72, 131, 248, 2]);
    let no_year_add = emit_branch(code, [15, 143]);
    emit_bytes(code, [72, 131, 68, 36, 72, 1]);
    patch_branch(code, no_year_add, len(code));
    emit_bytes(code, [72, 139, 68, 36, 72]);
    emit_bytes(code, [72, 199, 193, 232, 3, 0, 0]);
    emit_bytes(code, [49, 210, 72, 247, 241]);
    emit_bytes(code, [4, 48, 136, 132, 36, 128, 0, 0, 0]);
    emit_bytes(code, [72, 137, 208]);
    emit_bytes(code, [72, 199, 193, 100, 0, 0, 0]);
    emit_bytes(code, [49, 210, 72, 247, 241]);
    emit_bytes(code, [4, 48, 136, 132, 36, 129, 0, 0, 0]);
    emit_bytes(code, [72, 137, 208]);
    emit_bytes(code, [72, 199, 193, 10, 0, 0, 0]);
    emit_bytes(code, [49, 210, 72, 247, 241]);
    emit_bytes(code, [4, 48, 136, 132, 36, 130, 0, 0, 0]);
    emit_bytes(code, [128, 194, 48, 136, 148, 36, 131, 0, 0, 0]);
    emit_bytes(code, [198, 132, 36, 132, 0, 0, 0, 45]);
    emit_utc_two_digits(code, 104, 133);
    emit_bytes(code, [198, 132, 36, 135, 0, 0, 0, 45]);
    emit_utc_two_digits(code, 96, 136);
    emit_bytes(code, [198, 132, 36, 138, 0, 0, 0, 84]);
    emit_utc_two_digits(code, 16, 139);
    emit_bytes(code, [198, 132, 36, 141, 0, 0, 0, 58]);
    emit_utc_two_digits(code, 24, 142);
    emit_bytes(code, [198, 132, 36, 144, 0, 0, 0, 58]);
    emit_utc_two_digits(code, 32, 145);
    emit_bytes(code, [198, 132, 36, 147, 0, 0, 0, 90]);
    emit_bytes(code, [77, 141, 93, 28]);
    emit_bytes(code, [77, 57, 243]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [77, 137, 234]);
    emit_bytes(code, [73, 199, 66, 0, 20, 0, 0, 0]);
    emit_bytes(code, [73, 141, 125, 8]);
    emit_bytes(code, [72, 141, 180, 36, 128, 0, 0, 0]);
    emit_bytes(code, [72, 199, 193, 20, 0, 0, 0]);
    emit_bytes(code, [243, 164]);
    emit_bytes(code, [77, 137, 221]);
    emit_bytes(code, [76, 137, 208]);
    emit_bytes(code, [72, 129, 196, 192, 0, 0, 0]);
    emit_bytes(code, [195]);
}

// 使用 nanosleep 并在 EINTR 后续睡剩余时间。
fn emit_task_chan(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [49, 192]);                                     // xor eax,eax
    add_relocation(relocations, emit_branch(code, [232]), -11);      // new_list(0)
    emit_bytes(code, [195]);
}

fn emit_task_send(code: bytes, relocations: list) -> unit {
    add_relocation(relocations, emit_branch(code, [232]), -12);      // list_push
    emit_bytes(code, [195]);
}

fn emit_task_spawn(code: bytes, relocations: list, global_count: int) -> unit {
    emit_bytes(code, [72, 131, 236, 32]);                            // sub rsp,32
    emit_bytes(code, [72, 137, 4, 36, 72, 137, 76, 36, 8]);          // 保存 name/args
    emit_bytes(code, [73, 139, 151]); write_integer(code, (global_count + 2) * 8, 4); // rdx=tasks
    emit_bytes(code, [72, 133, 210]);
    let have_list = emit_branch(code, [15, 133]);                    // jnz
    emit_bytes(code, [49, 192]);
    add_relocation(relocations, emit_branch(code, [232]), -11);
    emit_bytes(code, [73, 137, 135]); write_integer(code, (global_count + 2) * 8, 4);
    emit_bytes(code, [72, 137, 194]);                                // mov rdx,rax
    patch_branch(code, have_list, len(code));
    emit_bytes(code, [72, 137, 84, 36, 16]);                         // [rsp+16]=tasks
    emit_bytes(code, [72, 139, 2, 72, 137, 68, 36, 24]);             // id=[tasks] -> [rsp+24]
    emit_bytes(code, [72, 199, 192, 4, 0, 0, 0]);                    // rax=4
    add_relocation(relocations, emit_branch(code, [232]), -11);      // new_list(4)
    emit_bytes(code, [73, 137, 192]);                                // r8=record
    emit_bytes(code, [73, 139, 80, 16]);                             // rdx=record data
    emit_bytes(code, [72, 139, 4, 36, 72, 137, 2]);                  // data[0]=name
    emit_bytes(code, [72, 139, 68, 36, 8, 72, 137, 66, 8]);          // data[1]=args
    emit_bytes(code, [72, 199, 66, 16, 0, 0, 0, 0]);                 // status=0
    emit_bytes(code, [72, 199, 66, 24, 0, 0, 0, 0]);                 // result=0
    emit_bytes(code, [72, 139, 68, 36, 16]);                         // rax=tasks
    emit_bytes(code, [76, 137, 193]);                                // rcx=record
    add_relocation(relocations, emit_branch(code, [232]), -12);      // list_push
    emit_bytes(code, [72, 139, 68, 36, 24]);                         // rax=id
    emit_bytes(code, [72, 131, 196, 32, 195]);                       // add rsp,32; ret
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
            emit_bytes(code, [195]);
            while len(skips) > 0 {
                patch_branch(code, pop(skips), len(code));
            }
        }
        fi = fi + 1;
    }
    add_relocation(relocations, emit_branch(code, [233]), -2);
}

fn emit_task_run(code: bytes, relocations: list, global_count: int) -> unit {
    emit_bytes(code, [72, 131, 236, 64, 72, 137, 4, 36]);            // sub rsp,64; id
    emit_bytes(code, [73, 139, 135]); write_integer(code, (global_count + 2) * 8, 4);
    emit_bytes(code, [72, 133, 192]);
    let none = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 137, 68, 36, 8]);                          // tasks
    emit_bytes(code, [72, 139, 80, 16, 72, 139, 12, 36, 72, 139, 20, 202]);
    emit_bytes(code, [72, 137, 84, 36, 16]);                         // record
    emit_bytes(code, [76, 139, 66, 16, 76, 137, 68, 36, 24]);        // record data
    emit_bytes(code, [73, 139, 64, 16, 72, 133, 192]);
    let done = emit_branch(code, [15, 133]);
    emit_bytes(code, [73, 199, 64, 16, 1, 0, 0, 0]);                 // status=1
    emit_bytes(code, [73, 139, 0, 73, 139, 72, 8]);                  // rax=name; rcx=args
    add_relocation(relocations, emit_branch(code, [232]), -104);
    emit_bytes(code, [76, 139, 68, 36, 24, 73, 137, 64, 24]);        // result
    let finish = emit_branch(code, [233]);
    patch_branch(code, done, len(code));
    emit_bytes(code, [76, 139, 68, 36, 24, 73, 139, 64, 24]);
    patch_branch(code, finish, len(code));
    emit_bytes(code, [72, 131, 196, 64, 195]);
    patch_branch(code, none, len(code));
    emit_bytes(code, [49, 192, 72, 131, 196, 64, 195]);
}

fn emit_task_wait_all(code: bytes, relocations: list, global_count: int) -> unit {
    emit_bytes(code, [72, 131, 236, 32]);
    emit_bytes(code, [73, 139, 135]); write_integer(code, (global_count + 2) * 8, 4);
    emit_bytes(code, [72, 133, 192]);
    let done = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 137, 4, 36, 72, 199, 68, 36, 8, 0, 0, 0, 0]);
    let loop = len(code);
    emit_bytes(code, [72, 139, 4, 36, 72, 139, 8, 72, 139, 84, 36, 8, 72, 57, 202]);
    let loop_done = emit_branch(code, [15, 131]);
    emit_bytes(code, [72, 137, 208]);
    add_relocation(relocations, emit_branch(code, [232]), -98);
    emit_bytes(code, [72, 255, 68, 36, 8]);
    let back = emit_branch(code, [233]);
    patch_branch(code, back, loop);
    patch_branch(code, loop_done, len(code));
    patch_branch(code, done, len(code));
    emit_bytes(code, [72, 131, 196, 32, 195]);
}

fn emit_task_recv(code: bytes, relocations: list, global_count: int) -> unit {
    emit_bytes(code, [72, 131, 236, 32, 72, 137, 4, 36]);            // sub rsp,32; ch
    let loop = len(code);
    emit_bytes(code, [72, 139, 4, 36, 72, 139, 8, 72, 133, 201]);
    let pop = emit_branch(code, [15, 133]);
    emit_bytes(code, [73, 139, 135]); write_integer(code, (global_count + 2) * 8, 4);
    emit_bytes(code, [72, 133, 192]);
    let empty = emit_branch(code, [15, 132]);
    emit_bytes(code, [72, 137, 68, 36, 8]);
    emit_bytes(code, [72, 199, 68, 36, 16, 0, 0, 0, 0]);
    let scan = len(code);
    emit_bytes(code, [72, 139, 68, 36, 8, 72, 139, 8, 72, 139, 84, 36, 16]);
    emit_bytes(code, [72, 57, 202]);
    let scan_done = emit_branch(code, [15, 131]);
    emit_bytes(code, [72, 139, 64, 16, 76, 139, 4, 208, 77, 139, 64, 16]);
    emit_bytes(code, [73, 131, 120, 16, 0]);
    let next = emit_branch(code, [15, 133]);
    emit_bytes(code, [72, 139, 68, 36, 16]);
    add_relocation(relocations, emit_branch(code, [232]), -98);
    let rescan = emit_branch(code, [233]);
    patch_branch(code, rescan, loop);
    patch_branch(code, next, len(code));
    emit_bytes(code, [72, 255, 68, 36, 16]);
    let again = emit_branch(code, [233]);
    patch_branch(code, again, scan);
    patch_branch(code, scan_done, len(code));
    patch_branch(code, empty, len(code));
    emit_bytes(code, [49, 192, 72, 131, 196, 32, 195]);

    patch_branch(code, pop, len(code));
    emit_bytes(code, [72, 139, 4, 36, 72, 139, 8, 72, 139, 80, 16, 76, 139, 2]);
    emit_bytes(code, [73, 199, 193, 1, 0, 0, 0]);
    let shift = len(code);
    emit_bytes(code, [73, 57, 201]);
    let shift_done = emit_branch(code, [15, 131]);
    emit_bytes(code, [78, 139, 20, 202, 78, 137, 84, 202, 248, 73, 255, 193]);
    let shift_back = emit_branch(code, [233]);
    patch_branch(code, shift_back, shift);
    patch_branch(code, shift_done, len(code));
    emit_bytes(code, [72, 255, 8, 76, 137, 192, 72, 131, 196, 32, 195]);
}

// 使用 nanosleep 并在 EINTR 后续睡剩余时间。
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
// 从 [rsi, rsi+rcx) 复制出新的字符串对象，返回 rax。
fn emit_str_slice_new(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [77, 137, 232]);                 // mov r8, r13
    emit_bytes(code, [72, 137, 202]);                 // mov rdx, rcx
    emit_bytes(code, [72, 131, 194, 8]);              // add rdx, 8
    emit_bytes(code, [76, 1, 234]);                   // add rdx, r13
    emit_bytes(code, [76, 57, 242]);                  // cmp rdx, r14
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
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
    add_relocation(relocations, emit_branch(code, [232]), -90);   // net_connect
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
#[needs(fs)]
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
    add_relocation(relocations, emit_branch(code, [15, 135]), -2); // ja fail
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

// 动态 any 装箱：入参 rax=负载，rcx=标签；返回 rax=16 字节盒 [tag][payload]。
fn emit_any_box(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [77, 141, 93, 16]);                     // lea r11, [r13+16]
    emit_bytes(code, [77, 57, 243]);                         // cmp r11, r14
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [73, 137, 77, 0, 73, 137, 69, 8]);      // [r13]=rcx; [r13+8]=rax
    emit_bytes(code, [76, 137, 232, 77, 137, 221, 195]);     // rax=r13; r13=r11; ret
}

// 动态 any 转字符串。
fn emit_any_to_str(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 139, 8, 72, 139, 80, 8]);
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
    emit_bytes(code, [72, 137, 208]);
    add_relocation(relocations, emit_branch(code, [233]), -96);
    patch_branch(code, is_map, len(code));
    emit_bytes(code, [72, 137, 208]);
    add_relocation(relocations, emit_branch(code, [233]), -97);
}

// 动态 any 的 type_of。
fn emit_any_type_of(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 139, 8]);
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
    emit_json_literal_bytes(code, relocations, "int");
    emit_bytes(code, [195]);
    patch_branch(code, is_bool, len(code));
    emit_json_literal_bytes(code, relocations, "bool");
    emit_bytes(code, [195]);
    patch_branch(code, is_str, len(code));
    emit_json_literal_bytes(code, relocations, "str");
    emit_bytes(code, [195]);
    patch_branch(code, is_bytes, len(code));
    emit_json_literal_bytes(code, relocations, "bytes");
    emit_bytes(code, [195]);
    patch_branch(code, is_list, len(code));
    emit_json_literal_bytes(code, relocations, "list");
    emit_bytes(code, [195]);
    patch_branch(code, is_map, len(code));
    emit_json_literal_bytes(code, relocations, "map");
    emit_bytes(code, [195]);
    patch_branch(code, is_unit, len(code));
    emit_json_literal_bytes(code, relocations, "unit");
    emit_bytes(code, [195]);
}

// 动态 any 的 len。
fn emit_any_len(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 139, 8, 72, 139, 80, 8]);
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
    emit_bytes(code, [72, 139, 2, 195]);
    patch_branch(code, is_map, len(code));
    emit_bytes(code, [72, 139, 2, 72, 209, 232, 195]);
}

// 动态 any 下标写入：入参 rax=容器盒，rcx=键（int 或 str），rdx=值（盒）。
fn emit_any_set(code: bytes, relocations: list) -> unit {
    push(code, 82);
    emit_bytes(code, [76, 139, 0]);
    emit_bytes(code, [72, 139, 64, 8]);
    emit_bytes(code, [73, 131, 248, 5]);
    let is_map = emit_branch(code, [15, 132]);
    emit_bytes(code, [73, 131, 248, 4]);
    let is_list = emit_branch(code, [15, 132]);
    emit_bytes(code, [73, 131, 248, 3]);
    let is_bytes = emit_branch(code, [15, 132]);
    add_relocation(relocations, emit_branch(code, [233]), -2);
    patch_branch(code, is_list, len(code));
    patch_branch(code, is_bytes, len(code));
    emit_bytes(code, [72, 131, 196, 8]);
    add_relocation(relocations, emit_branch(code, [232]), -10);
    emit_bytes(code, [195]);
    patch_branch(code, is_map, len(code));
    add_relocation(relocations, emit_branch(code, [232]), -16);
    emit_bytes(code, [88]);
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
    add_relocation(relocations, emit_branch(code, [232]), -80);      // any_box
    emit_bytes(code, [195]);
    patch_branch(code, not_bytes, len(code));
    emit_bytes(code, [72, 131, 250, 2]);                             // cmp rdx, 2（str）
    let not_str = emit_branch(code, [15, 133]);
    emit_bytes(code, [72, 139, 64, 8]);                              // rax = 字符串指针
    emit_bytes(code, [72, 141, 81, 1]);                              // lea rdx, [rcx+1]（结束位置）
    add_relocation(relocations, emit_branch(code, [232]), -27);      // char_slice(rax, rcx, rdx)
    emit_bytes(code, [185]);                                         // mov ecx, 2（str 标签）
    write_integer(code, 2, 4);
    add_relocation(relocations, emit_branch(code, [232]), -80);      // any_box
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

// 把值为 rax 的具体类型数据装箱为 any 盒；异构列表（tuple）与异构映射（record）先转成盒元素容器再装箱。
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
fn emit_any_arith(code: bytes, relocations: list, op: int) -> unit {
    emit_bytes(code, [72, 131, 56, 0]);              // cmp qword [rax], 0
    let not_int = emit_branch(code, [15, 133]);
    emit_bytes(code, [72, 131, 57, 0]);
    let not_int2 = emit_branch(code, [15, 133]);
    emit_bytes(code, [72, 139, 64, 8]);
    emit_bytes(code, [72, 139, 73, 8]);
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
        emit_bytes(code, [72, 133, 201]);
        add_relocation(relocations, emit_branch(code, [15, 132]), -2);
        emit_bytes(code, [72, 131, 249, 255]);
        let normal = emit_branch(code, [15, 133]);
        emit_bytes(code, [72, 186]);
        write_integer(code, -9223372036854775807 - 1, 8);
        emit_bytes(code, [72, 57, 208]);
        add_relocation(relocations, emit_branch(code, [15, 132]), -2);
        patch_branch(code, normal, len(code));
        emit_bytes(code, [72, 153, 72, 247, 249]);
        if op == 12 { emit_bytes(code, [72, 137, 208]); }
    }
    emit_bytes(code, [49, 201]);
    add_relocation(relocations, emit_branch(code, [232]), -80);   // any_box
    emit_bytes(code, [195]);
    patch_branch(code, not_int, len(code));
    patch_branch(code, not_int2, len(code));
    if op == 8 {
        emit_bytes(code, [81]);
        add_relocation(relocations, emit_branch(code, [232]), -81);   // any_to_str(左)
        emit_bytes(code, [80]);
        emit_bytes(code, [72, 139, 68, 36, 8]);
        add_relocation(relocations, emit_branch(code, [232]), -81);   // any_to_str(右)
        emit_bytes(code, [72, 137, 193]);
        emit_bytes(code, [88]);
        emit_bytes(code, [72, 131, 196, 8]);
        add_relocation(relocations, emit_branch(code, [232]), -5);    // concat
        emit_bytes(code, [185, 2, 0, 0, 0]);
        add_relocation(relocations, emit_branch(code, [232]), -80);   // any_box
        emit_bytes(code, [195]);
    } else {
        add_relocation(relocations, emit_branch(code, [233]), -2);
    }
}

// 动态 any 比较：入参 rax=左盒，rcx=右盒；返回 rax ∈ {-1,0,1}。
fn emit_any_cmp_ord(code: bytes, relocations: list) -> unit {
    emit_bytes(code, [72, 139, 16]);
    emit_bytes(code, [76, 139, 1]);
    emit_bytes(code, [72, 131, 250, 1]);
    let not_num1 = emit_branch(code, [15, 135]);
    emit_bytes(code, [73, 131, 248, 1]);
    let not_num2 = emit_branch(code, [15, 135]);
    emit_bytes(code, [72, 139, 64, 8]);
    emit_bytes(code, [72, 139, 73, 8]);
    emit_bytes(code, [72, 57, 200]);
    emit_bytes(code, [186, 0, 0, 0, 0]);
    emit_bytes(code, [15, 159, 194]);
    emit_bytes(code, [65, 185, 0, 0, 0, 0]);
    emit_bytes(code, [65, 15, 156, 193]);
    emit_bytes(code, [72, 137, 208]);
    emit_bytes(code, [76, 41, 200]);
    emit_bytes(code, [195]);
    patch_branch(code, not_num1, len(code));
    patch_branch(code, not_num2, len(code));
    emit_bytes(code, [72, 131, 250, 2]);
    add_relocation(relocations, emit_branch(code, [15, 133]), -2);
    emit_bytes(code, [73, 131, 248, 2]);
    add_relocation(relocations, emit_branch(code, [15, 133]), -2);
    emit_bytes(code, [72, 139, 64, 8]);
    emit_bytes(code, [72, 139, 73, 8]);
    add_relocation(relocations, emit_branch(code, [232]), -7);     // str_cmp
    emit_bytes(code, [195]);
}

// 在堆上构造一个常量字符串对象，结果放入 rax。
fn emit_json_literal_bytes(code: bytes, relocations: list, text: str) -> unit {
    let n = len(text);
    let body = bytes_of(text);
    emit_bytes(code, [77, 141, 93, 8 + n]);                  // lea r11, [r13+8+n]
    emit_bytes(code, [77, 57, 243]);                         // cmp r11, r14
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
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
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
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
    add_relocation(relocations, emit_branch(code, [232]), -80);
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
    add_relocation(relocations, emit_branch(code, [232]), -80);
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
    add_relocation(relocations, emit_branch(code, [232]), -80);
    emit_bytes(code, [195]);

    // parse_string_value
    let parse_string_value = len(code);
    push(pending, [emit_branch(code, [232]), 10]);
    emit_bytes(code, [185, 2, 0, 0, 0]);                     // mov ecx, 2
    add_relocation(relocations, emit_branch(code, [232]), -80);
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
    add_relocation(relocations, emit_branch(code, [15, 131]), -2);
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
    add_relocation(relocations, emit_branch(code, [232]), -80);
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
    add_relocation(relocations, emit_branch(code, [232]), -80);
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
    add_relocation(relocations, emit_branch(code, [232]), -80);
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

// ASCII 大小写转换：入参 rax=源字符串指针（[len][data]），返回 rax=新字符串指针。
fn emit_ascii_case(code: bytes, relocations: list, upper: bool) -> unit {
    emit_bytes(code, [83, 72, 137, 195, 72, 139, 8]);
    // 检查堆空间：rax = r13 + len + 8 <= r14
    emit_bytes(code, [73, 141, 69, 8, 72, 1, 200, 76, 57, 240]);
    add_relocation(relocations, emit_branch(code, [15, 135]), -2);
    emit_bytes(code, [73, 137, 77, 0, 73, 141, 125, 8, 72, 141, 115, 8, 72, 137, 202]);
    let copy = len(code);
    emit_bytes(code, [72, 133, 210]);
    let copy_done = emit_branch(code, [15, 132]);
    emit_bytes(code, [138, 6, 136, 7, 72, 255, 198, 72, 255, 199, 72, 255, 202]);
    let copy_back = emit_branch(code, [233]);
    patch_branch(code, copy_back, copy);
    patch_branch(code, copy_done, len(code));
    // 变换循环：rdx 为剩余长度（复用）
    emit_bytes(code, [73, 141, 125, 8, 72, 137, 202]);
    let conv = len(code);
    emit_bytes(code, [72, 133, 210]);
    let conv_done = emit_branch(code, [15, 132]);
    emit_bytes(code, [138, 7]);
    if upper {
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
    // 返回新字符串指针并推进 bump
    emit_bytes(code, [76, 137, 232, 73, 1, 205, 73, 131, 197, 8, 91, 195]);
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
fn compile_program(program: map) -> bytes {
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
    var pre = 0;
    while pre < len(funcs) {
        if !has(signatures, str(pre)) {
            let pf = get(funcs, pre);
            let pc_count = get(pf, "params");
            let pfname = get(pf, "name");
            var hint = "";
            if has(task_param_hints, pfname) { hint = get(task_param_hints, pfname); }
            var enc = "";
            if starts_with(hint, "tuple:") {
                let fields = get(tuple_type, int(slice(hint, 6, len(hint))));
                var pk = 0;
                while pk < pc_count {
                    if pk > 0 { enc = enc + "|"; }
                    if pk < len(fields) { enc = enc + get(fields, pk); } else { enc = enc + "any"; }
                    pk = pk + 1;
                }
            } else if starts_with(hint, "list:") {
                let elem = slice(hint, 5, len(hint));
                var pk = 0;
                while pk < pc_count {
                    if pk > 0 { enc = enc + "|"; }
                    enc = enc + elem;
                    pk = pk + 1;
                }
            } else {
                var pk = 0;
                while pk < pc_count {
                    if pk > 0 { enc = enc + "|"; }
                    enc = enc + "str";
                    pk = pk + 1;
                }
            }
            infer_types(program, pre, global_types, signatures, enc);
        }
        pre = pre + 1;
    }
    add_relocation(relocations, emit_branch(code, [232]), entry);
    emit_bytes(code, [184, 60, 0, 0, 0, 49, 255, 15, 5]); // exit(0)
    var i = 0;
    while i < len(funcs) {
        push(address, len(code));
        if has(signatures, str(i)) {
            emit_function(program, i, code, relocations, string_relocations, global_slots, signatures, global_types);
        }
        i = i + 1;
    }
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
    let format_utc_entry = len(code);
    emit_format_utc(code, relocations);
    let env_get_entry = len(code);
    emit_env_get(code, relocations, len(global_slots));
    let env_set_entry = len(code);
    emit_env_set(code, relocations, len(global_slots));
    let env_all_entry = len(code);
    emit_env_all(code, relocations, len(global_slots));
    let input_entry = len(code);
    emit_input(code, relocations);
    let upper_entry = len(code);
    emit_ascii_case(code, relocations, true);
    let lower_entry = len(code);
    emit_ascii_case(code, relocations, false);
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
    let json_parse_entry = len(code);
    emit_json_parse(code, relocations);
    let json_stringify_entry = len(code);
    emit_json_stringify(code, relocations);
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
    emit_list_to_str_value(code, relocations, "any", -81);
    emit_bytes(code, [195]);
    let any_map_str_entry = len(code);
    emit_map_to_str_value(code, relocations, -81);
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
    let task_spawn_entry = len(code);
    emit_task_spawn(code, relocations, len(global_slots));
    let task_chan_entry = len(code);
    emit_task_chan(code, relocations);
    let task_send_entry = len(code);
    emit_task_send(code, relocations);
    let task_recv_entry = len(code);
    emit_task_recv(code, relocations, len(global_slots));
    let task_wait_entry = len(code);
    emit_task_wait_all(code, relocations, len(global_slots));
    let task_dispatch_entry = len(code);
    emit_task_dispatch(code, relocations, program, signatures, address);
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
    let integer_parse = len(code);
    emit_integer_parse(code, relocations);
    let fail = len(code);
    let fail_bytes = bytes_of("runtime error: invalid argument\n");
    emit_bytes(code, [184, 1, 0, 0, 0]);                      // mov eax, 1（write）
    emit_bytes(code, [191, 2, 0, 0, 0]);                      // mov edi, 2（stderr）
    let fail_lea = emit_branch(code, [72, 141, 53]);          // lea rsi, [rip+disp]
    emit_bytes(code, [186]);                                  // mov edx, 长度
    write_integer(code, len(fail_bytes), 4);
    emit_bytes(code, [15, 5]);                                // syscall
    emit_bytes(code, [184, 60, 0, 0, 0, 191, 1, 0, 0, 0, 15, 5]); // exit(1)
    patch_branch(code, fail_lea, len(code));
    var fail_index = 0;
    while fail_index < len(fail_bytes) { push(code, get(fail_bytes, fail_index)); fail_index = fail_index + 1; }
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
        else if target == -68 { offset = format_utc_entry; }
        else if target == -69 { offset = env_get_entry; }
        else if target == -70 { offset = env_set_entry; }
        else if target == -71 { offset = env_all_entry; }
        else if target == -72 { offset = upper_entry; }
        else if target == -73 { offset = lower_entry; }
        else if target == -74 { offset = sha_entry; }
        else if target == -75 { offset = rand_int_entry; }
        else if target == -76 { offset = rand_bytes_entry; }
        else if target == -77 { offset = list_dir_entry; }
        else if target == -78 { offset = json_parse_entry; }
        else if target == -79 { offset = json_stringify_entry; }
        else if target == -80 { offset = any_box_entry; }
        else if target == -81 { offset = any_to_str_entry; }
        else if target == -82 { offset = any_type_of_entry; }
        else if target == -83 { offset = any_len_entry; }
        else if target == -84 { offset = any_add_entry; }
        else if target == -85 { offset = any_sub_entry; }
        else if target == -86 { offset = any_mul_entry; }
        else if target == -87 { offset = any_div_entry; }
        else if target == -88 { offset = any_mod_entry; }
        else if target == -89 { offset = any_cmp_entry; }
        else if target == -90 { offset = net_connect_entry; }
        else if target == -91 { offset = http_get_entry; }
        else if target == -92 { offset = http_post_entry; }
        else if target == -93 { offset = tcp_serve_entry; }
        else if target == -94 { offset = any_index_entry; }
        else if target == -95 { offset = any_set_entry; }
        else if target == -96 { offset = any_list_str_entry; }
        else if target == -97 { offset = any_map_str_entry; }
        else if target == -98 { offset = task_run_entry; }
        else if target == -99 { offset = task_spawn_entry; }
        else if target == -100 { offset = task_chan_entry; }
        else if target == -101 { offset = task_send_entry; }
        else if target == -102 { offset = task_recv_entry; }
        else if target == -103 { offset = task_wait_entry; }
        else if target == -104 { offset = task_dispatch_entry; }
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
    return wrap_elf_image(code);
}

#[needs(env, fs, mmio, net, rand, task, time)]
fn main() {
    let params = args();
    if len(params) != 2 {
        println("usage: native compiler <input.rubc> <output.elf>");
        exit(1);
    }
    let program = decode_program(std::fs::read_bytes(get(params, 0)));
    write_bytes(get(params, 1), compile_program(program));
}

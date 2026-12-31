// 用 rulang 执行 RUBC0001 字节码。宿主提供基础值操作与标准库原语。
use std::fs;
use std::io;
use std::bytes;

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
        else if op == 39 { }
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

fn main() {
    needs { std::io, std::fs }
    let args = args();
    if len(args) == 0 { println("usage: VM <file.rubc> [program args...]"); exit(1); }
    let program = decode_bytecode(std::fs::read_bytes(get(args, 0)));
    let program_args = slice(args, 1, len(args));
    let globals = {};
    let index_table = get(program, "index");
    if has(index_table, "$init") { run_function(program, get(index_table, "$init"), globals, program_args); }
    run_function(program, get(program, "entry"), globals, program_args);
}

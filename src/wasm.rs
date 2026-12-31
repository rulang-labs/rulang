//! wasm32-wasi 模块生成器（WASM-1 骨架 + WASM-2 直接字节码后端）。
//!
//! `compile` 把支持子集的 16B IR 直接翻译为 wasm32-wasi 模块，并通过 WASI import
//! 提供文件描述符输出、退出、时钟与随机数。WASM-2 先覆盖基础值、控制流、
//! 函数调用与常见内建；容器与文件系统留给 WASM-3。

use crate::bc::{Bytecode, Const};
use crate::opcode::*;
use std::collections::HashMap;

const V_I32: u8 = 0x7F;
const V_I64: u8 = 0x7E;

const FD_WRITE: u32 = 0;
const PROC_EXIT: u32 = 1;
const ARGS_SIZES_GET: u32 = 2;
const ARGS_GET: u32 = 3;
const ENVIRON_SIZES_GET: u32 = 4;
const ENVIRON_GET: u32 = 5;
const CLOCK_TIME_GET: u32 = 6;
const RANDOM_GET: u32 = 7;
const PATH_OPEN: u32 = 8;
const FD_READ: u32 = 9;
const FD_CLOSE: u32 = 10;
const PATH_CREATE_DIRECTORY: u32 = 11;
const PATH_UNLINK_FILE: u32 = 12;
const PATH_REMOVE_DIRECTORY: u32 = 13;
const FD_READDIR: u32 = 14;
const POLL_ONEOFF: u32 = 15;
const F_PUT_STR: u32 = 16;
const F_PUT_INT: u32 = 17;
const F_PUT_BOOL: u32 = 18;
const F_NEWLINE: u32 = 19;
const F_PRINT_TAGGED: u32 = 20;
const F_NOW_MS: u32 = 21;
const F_NOW_SEC: u32 = 22;
const F_RAND_INT: u32 = 23;
const F_ALLOC: u32 = 24;
const F_INT_TO_STR: u32 = 25;
const F_TO_STR_PTR: u32 = 26;
const F_TO_STR: u32 = 27;
const F_CONCAT: u32 = 28;
const F_ADD: u32 = 29;
const F_LIST_NEW: u32 = 30;
const F_LIST_PUSH: u32 = 31;
const F_LIST_GET: u32 = 32;
const F_LIST_SET: u32 = 33;
const F_LIST_POP: u32 = 34;
const F_MAP_NEW: u32 = 35;
const F_MAP_SET: u32 = 36;
const F_MAP_GET: u32 = 37;
const F_INDEX_ANY: u32 = 38;
const F_INDEX_SET_ANY: u32 = 39;
const F_LEN_ANY: u32 = 40;
const F_STR_EQ: u32 = 41;
const F_FNV1A: u32 = 42;
const F_HEX_ENCODE: u32 = 43;
const F_HEX_DECODE: u32 = 44;
const F_JSON_QUOTE: u32 = 45;
const F_JSON_STRINGIFY: u32 = 46;
const F_JSON_SKIP_WS: u32 = 47;
const F_JSON_PARSE_STRING: u32 = 48;
const F_JSON_PARSE_NUMBER: u32 = 49;
const F_JSON_PARSE_VALUE: u32 = 50;
const F_JSON_PARSE_ARRAY: u32 = 51;
const F_JSON_PARSE_OBJECT: u32 = 52;
const F_JSON_PARSE: u32 = 53;
const F_FS_EXISTS: u32 = 54;
const F_FS_READ_FILE: u32 = 55;
const F_FS_WRITE_FILE: u32 = 56;
const F_B64_CHAR: u32 = 57;
const F_B64_INV: u32 = 58;
const F_BASE64_ENCODE: u32 = 59;
const F_BASE64_DECODE: u32 = 60;
const F_SHA256: u32 = 61;
const F_BYTES_FROM_STR: u32 = 62;
const F_BYTES_TO_STR: u32 = 63;
const F_BYTES_GET: u32 = 64;
const F_BYTES_SET: u32 = 65;
const F_BYTES_PUSH: u32 = 66;
const F_BYTES_SLICE: u32 = 67;
const F_BYTES_CONCAT: u32 = 68;
const F_PUSH_ANY: u32 = 69;
const F_STR_ALLOC: u32 = 70;
const F_STR_FIND: u32 = 71;
const F_STR_CONTAINS: u32 = 72;
const F_STR_STARTS: u32 = 73;
const F_STR_ENDS: u32 = 74;
const F_STR_SLICE: u32 = 75;
const F_STR_SPLIT: u32 = 76;
const F_STR_JOIN: u32 = 77;
const F_STR_REPLACE: u32 = 78;
const F_STR_UPPER: u32 = 79;
const F_STR_LOWER: u32 = 80;
const F_STR_TRIM: u32 = 81;
const F_STR_CHARS: u32 = 82;
const F_STR_ORD: u32 = 83;
const F_STR_CHR: u32 = 84;
const F_MATH_ABS: u32 = 85;
const F_MATH_MIN: u32 = 86;
const F_MATH_MAX: u32 = 87;
const F_MATH_POW: u32 = 88;
const F_MATH_SQRT: u32 = 89;
const F_MATH_GCD: u32 = 90;
const F_MATH_CLAMP: u32 = 91;
const F_FS_APPEND: u32 = 92;
const F_FS_MKDIR: u32 = 93;
const F_FS_REMOVE: u32 = 94;
const F_FS_LIST_DIR: u32 = 95;
const F_STR_GT: u32 = 96;
const F_SLEEP_MS: u32 = 97;
const F_FORMAT_UTC: u32 = 98;
const F_ENV_INIT: u32 = 99;
const F_ENV_GET: u32 = 100;
const F_ENV_SET: u32 = 101;
const F_ENV_ALL: u32 = 102;
const F_ENV_CWD: u32 = 103;
const F_UTF8_SEQ_LEN: u32 = 104;
const F_STR_CHAR_LEN: u32 = 105;
const F_STR_SLICE_BYTES: u32 = 106;
const USER_BASE: u32 = 107;

const SHA_K: i32 = 0x5000;
const SHA_SCHED: i32 = 0x6800;
const SHA_STATE: i32 = 0x6900;

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const IOVEC: i32 = 0x4000;
const NWRITTEN: i32 = 0x4020;
const SCRATCH: i32 = 0x4100;
const DIGIT_BUF: i32 = 0x4200;
const GLOBAL_BASE: i32 = 0x4300;
const PSTATE: i32 = 0x6000;
const PEND: i32 = 0x6004;
const FD_SLOT: i32 = 0x5f00;
const POLL_SUB: i32 = 0x5e00;
const POLL_EVENT: i32 = 0x5e40;
const READ_BUF: i32 = 0x10000;
const READ_CAP: i32 = 60000;
const HEAP_START: i32 = 0x8000;
const STACK_TOP: i32 = 0x1f000;
const STACK_PER_FUNC: i32 = 1024;

const TAG_INT: i64 = 0;
const TAG_BOOL: i64 = 1;
const TAG_STR: i64 = 2;
const TAG_UNIT: i64 = 3;

fn section(out: &mut Vec<u8>, id: u8, body: &[u8]) {
    out.push(id);
    leb_u32(out, body.len() as u32);
    out.extend_from_slice(body);
}

fn leb_u32(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn leb_i32(out: &mut Vec<u8>, mut v: i32) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && byte & 0x40 == 0) || (v == -1 && byte & 0x40 != 0);
        if done {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn name(out: &mut Vec<u8>, s: &str) {
    leb_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

/// 生成最小 wasm32-wasi hello world 模块。
pub fn hello_world() -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(b"\0asm");
    m.extend_from_slice(&[1, 0, 0, 0]);

    // type section: 0 = (i32 i32 i32 i32) -> i32 (fd_write), 1 = () -> ()
    let mut types = Vec::new();
    types.push(2);
    types.push(0x60);
    types.push(4);
    types.extend_from_slice(&[0x7f, 0x7f, 0x7f, 0x7f]);
    types.push(1);
    types.push(0x7f);
    types.push(0x60);
    types.push(0);
    types.push(0);
    section(&mut m, 1, &types);

    // import section: wasi_snapshot_preview1.fd_write -> func 0
    let mut imports = Vec::new();
    imports.push(1);
    name(&mut imports, "wasi_snapshot_preview1");
    name(&mut imports, "fd_write");
    imports.push(0x00); // func
    imports.push(0);    // type 0
    section(&mut m, 2, &imports);

    // function section: one function of type 1 (_start)
    section(&mut m, 3, &[1, 1]);

    // memory section: 1 page
    section(&mut m, 5, &[1, 0x00, 1]);

    // export section: memory + _start
    let mut exports = Vec::new();
    exports.push(2);
    name(&mut exports, "memory");
    exports.push(0x02);
    exports.push(0);
    name(&mut exports, "_start");
    exports.push(0x00);
    exports.push(1);
    section(&mut m, 7, &exports);

    // code section
    let mut code = Vec::new();
    code.push(0x00); // locals
    // iovec at 16: (ptr=0, len=12)
    code.extend_from_slice(&[0x41, 0x10, 0x41, 0x00, 0x36, 0x02, 0x00]);
    code.extend_from_slice(&[0x41, 0x14, 0x41, 12, 0x36, 0x02, 0x00]);
    // fd_write(1, iovec=16, iovs_len=1, nwritten=24)
    code.extend_from_slice(&[0x41, 0x01]);
    code.extend_from_slice(&[0x41, 0x10]);
    code.extend_from_slice(&[0x41, 0x01]);
    code.extend_from_slice(&[0x41, 0x18]);
    code.extend_from_slice(&[0x10, 0x00]);
    code.push(0x1a); // drop
    code.push(0x0b); // end
    let mut codes = Vec::new();
    codes.push(1);
    leb_u32(&mut codes, code.len() as u32);
    codes.extend_from_slice(&code);
    section(&mut m, 10, &codes);

    // data section: "hello world\n" at 0
    let mut data = Vec::new();
    data.push(1);
    data.push(0);
    data.extend_from_slice(&[0x41, 0x00, 0x0b]);
    let msg = b"hello world\n";
    leb_u32(&mut data, msg.len() as u32);
    data.extend_from_slice(msg);
    section(&mut m, 11, &data);

    m
}

// 供 i32.const 的 signed LEB 编码在别处复用（避免 dead_code 警告）。
#[allow(dead_code)]
pub fn i32_const(out: &mut Vec<u8>, v: i32) {
    out.push(0x41);
    leb_i32(out, v);
}

// ───────────────────────────── WASM-2 后端 ─────────────────────────────

fn w_leb_i64(out: &mut Vec<u8>, mut v: i64) {
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && byte & 0x40 == 0) || (v == -1 && byte & 0x40 != 0);
        if done { out.push(byte); break; }
        out.push(byte | 0x80);
    }
}

fn w_align_data(data: &mut Vec<u8>, align: usize) {
    while data.len() % align != 0 { data.push(0); }
}

fn w_add_object(data: &mut Vec<u8>, bytes: &[u8]) -> i64 {
    w_align_data(data, 8);
    let off = data.len() as i64;
    data.extend_from_slice(&(bytes.len() as i64).to_le_bytes());
    data.extend_from_slice(bytes);
    off
}

fn w_op(o: &mut Vec<u8>, op: u8) { o.push(op); }
fn w_i32c(o: &mut Vec<u8>, v: i32) { o.push(0x41); leb_i32(o, v); }
fn w_i64c(o: &mut Vec<u8>, v: i64) { o.push(0x42); w_leb_i64(o, v); }
fn w_get(o: &mut Vec<u8>, idx: u32) { o.push(0x20); leb_u32(o, idx); }
fn w_set(o: &mut Vec<u8>, idx: u32) { o.push(0x21); leb_u32(o, idx); }
fn w_call(o: &mut Vec<u8>, idx: u32) { o.push(0x10); leb_u32(o, idx); }
fn w_load_i64(o: &mut Vec<u8>) { o.extend_from_slice(&[0x29, 0x03, 0x00]); }
fn w_store_i64(o: &mut Vec<u8>) { o.extend_from_slice(&[0x37, 0x03, 0x00]); }
fn w_load_i32(o: &mut Vec<u8>) { o.extend_from_slice(&[0x28, 0x02, 0x00]); }
fn w_store_i32(o: &mut Vec<u8>) { o.extend_from_slice(&[0x36, 0x02, 0x00]); }
fn w_store_i32_8(o: &mut Vec<u8>) { o.extend_from_slice(&[0x3a, 0x00, 0x00]); }
fn w_load8_u(o: &mut Vec<u8>) { o.extend_from_slice(&[0x2d, 0x00, 0x00]); }
fn w_block(o: &mut Vec<u8>) { o.push(0x02); o.push(0x40); }
fn w_loop(o: &mut Vec<u8>) { o.push(0x03); o.push(0x40); }
fn w_if(o: &mut Vec<u8>) { o.push(0x04); o.push(0x40); }
fn w_else(o: &mut Vec<u8>) { o.push(0x05); }
fn w_end(o: &mut Vec<u8>) { o.push(0x0b); }
fn w_br(o: &mut Vec<u8>, depth: u32) { o.push(0x0c); leb_u32(o, depth); }
fn w_br_if(o: &mut Vec<u8>, depth: u32) { o.push(0x0d); leb_u32(o, depth); }
fn w_global_get_i64(o: &mut Vec<u8>, idx: u32) { o.push(0x23); leb_u32(o, idx); }
fn w_global_set_i64(o: &mut Vec<u8>, idx: u32) { o.push(0x24); leb_u32(o, idx); }

fn w_put_digit(o: &mut Vec<u8>, p: u32, off: i32, num: u32, div: i64) {
    w_get(o, p); w_i32c(o, off); o.push(0x6a);
    w_get(o, num); w_i64c(o, div); o.push(0x7f); w_i64c(o, 10); o.push(0x81);
    w_i64c(o, 48); o.push(0x7c); o.push(0xa7);
    w_store_i32_8(o);
}

fn w_put_byte(o: &mut Vec<u8>, p: u32, off: i32, ch: i32) {
    w_get(o, p); w_i32c(o, off); o.push(0x6a); w_i32c(o, ch); w_store_i32_8(o);
}

fn w_untag_i64(o: &mut Vec<u8>) { w_i64c(o, 3); o.push(0x87); }
fn w_tag_int(o: &mut Vec<u8>) { w_i64c(o, 3); o.push(0x86); }
fn w_tag_bool(o: &mut Vec<u8>) { o.push(0xad); w_i64c(o, 3); o.push(0x86); w_i64c(o, 1); o.push(0x84); }

fn w_pop_to(o: &mut Vec<u8>, sp: u32, dst: u32) {
    w_get(o, sp); w_load_i64(o);
    w_get(o, sp); w_i32c(o, 8); o.push(0x6a); w_set(o, sp);
    w_set(o, dst);
}

fn w_push_from(o: &mut Vec<u8>, sp: u32, src: u32) {
    w_get(o, sp); w_i32c(o, 8); o.push(0x6b); w_set(o, sp);
    w_get(o, sp); w_get(o, src); w_store_i64(o);
}

fn w_push_stack(o: &mut Vec<u8>, sp: u32, tmp: u32) {
    w_set(o, tmp);
    w_push_from(o, sp, tmp);
}

fn w_body(locals: &[(u32, u8)], code: Vec<u8>) -> Vec<u8> {
    let mut b = Vec::new();
    leb_u32(&mut b, locals.len() as u32);
    for (count, ty) in locals {
        leb_u32(&mut b, *count);
        b.push(*ty);
    }
    b.extend_from_slice(&code);
    b.push(0x0b);
    b
}

fn w_intern_type(types: &mut Vec<(Vec<u8>, Vec<u8>)>, p: Vec<u8>, r: Vec<u8>) -> u32 {
    for (i, (ep, er)) in types.iter().enumerate() {
        if *ep == p && *er == r { return i as u32; }
    }
    types.push((p, r));
    (types.len() - 1) as u32
}

fn w_put_str_body() -> Vec<u8> {
    let mut o = Vec::new();
    w_i32c(&mut o, IOVEC); w_get(&mut o, 0); o.push(0xa7); w_i32c(&mut o, 8); o.push(0x6a); w_store_i32(&mut o);
    w_i32c(&mut o, IOVEC + 4); w_get(&mut o, 0); o.push(0xa7); w_load_i64(&mut o); o.push(0xa7); w_store_i32(&mut o);
    w_i32c(&mut o, 1); w_i32c(&mut o, IOVEC); w_i32c(&mut o, 1); w_i32c(&mut o, NWRITTEN);
    w_call(&mut o, FD_WRITE); o.push(0x1a);
    o
}

fn w_newline_body(newline_off: i64) -> Vec<u8> {
    let mut o = Vec::new();
    w_i64c(&mut o, newline_off);
    w_call(&mut o, F_PUT_STR);
    o
}

fn w_put_bool_body(true_off: i64, false_off: i64) -> Vec<u8> {
    let mut o = Vec::new();
    w_get(&mut o, 0);
    w_i64c(&mut o, 0); o.push(0x52);
    o.push(0x04); o.push(V_I64);
    w_i64c(&mut o, true_off);
    o.push(0x05);
    w_i64c(&mut o, false_off);
    o.push(0x0b);
    w_call(&mut o, F_PUT_STR);
    o
}

fn w_put_int_body() -> Vec<u8> {
    let mut o = Vec::new();
    // 参数 0 = i64；额外 local：1=neg i32, 2=pos i32, 3=digit i32
    w_i32c(&mut o, 0); w_set(&mut o, 1);
    w_get(&mut o, 0); w_i64c(&mut o, 0); o.push(0x53);
    o.push(0x04); o.push(0x40);
    w_i32c(&mut o, 1); w_set(&mut o, 1);
    w_i64c(&mut o, 0); w_get(&mut o, 0); o.push(0x7d); w_set(&mut o, 0);
    o.push(0x0b);
    w_i32c(&mut o, DIGIT_BUF + 32); w_set(&mut o, 2);
    o.push(0x02); o.push(0x40);
    o.push(0x03); o.push(0x40);
    w_get(&mut o, 2); w_i32c(&mut o, 1); o.push(0x6b); w_set(&mut o, 2);
    w_get(&mut o, 0); w_i64c(&mut o, 10); o.push(0x81); o.push(0xa7);
    w_i32c(&mut o, 48); o.push(0x6a); w_set(&mut o, 3);
    w_get(&mut o, 2); w_get(&mut o, 3); w_store_i32_8(&mut o);
    w_get(&mut o, 0); w_i64c(&mut o, 10); o.push(0x7f); w_set(&mut o, 0);
    w_get(&mut o, 0); w_i64c(&mut o, 0); o.push(0x52);
    o.push(0x0d); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 1);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 2); w_i32c(&mut o, 1); o.push(0x6b); w_set(&mut o, 2);
    w_get(&mut o, 2); w_i32c(&mut o, 45); w_store_i32_8(&mut o);
    o.push(0x0b);
    w_i32c(&mut o, IOVEC); w_get(&mut o, 2); w_store_i32(&mut o);
    w_i32c(&mut o, IOVEC + 4); w_i32c(&mut o, DIGIT_BUF + 32); w_get(&mut o, 2); o.push(0x6b); w_store_i32(&mut o);
    w_i32c(&mut o, 1); w_i32c(&mut o, IOVEC); w_i32c(&mut o, 1); w_i32c(&mut o, NWRITTEN);
    w_call(&mut o, FD_WRITE); o.push(0x1a);
    o
}

fn w_print_tagged_body() -> Vec<u8> {
    let mut o = Vec::new();
    let tag = |o: &mut Vec<u8>, expected: i64| {
        w_get(o, 0); w_i64c(o, 7); o.push(0x83);
        w_i64c(o, expected); o.push(0x51);
    };
    tag(&mut o, TAG_INT);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_untag_i64(&mut o); w_call(&mut o, F_PUT_INT);
    o.push(0x05);
    tag(&mut o, TAG_BOOL);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_untag_i64(&mut o); w_call(&mut o, F_PUT_BOOL);
    o.push(0x05);
    tag(&mut o, TAG_STR);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_untag_i64(&mut o); w_call(&mut o, F_PUT_STR);
    o.push(0x0b);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 1); w_i32c(&mut o, 0); o.push(0x47);
    o.push(0x04); o.push(0x40);
    w_call(&mut o, F_NEWLINE);
    o.push(0x0b);
    o
}

fn w_now_body(divisor: i64) -> Vec<u8> {
    let mut o = Vec::new();
    w_i32c(&mut o, 0);
    w_i64c(&mut o, 0);
    w_i32c(&mut o, SCRATCH);
    w_call(&mut o, CLOCK_TIME_GET); o.push(0x1a);
    w_i32c(&mut o, SCRATCH); w_load_i64(&mut o);
    w_i64c(&mut o, divisor); o.push(0x7f);
    w_tag_int(&mut o);
    o
}

fn w_rand_int_body() -> Vec<u8> {
    let mut o = Vec::new();
    w_get(&mut o, 0); w_get(&mut o, 1); o.push(0x59);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); o.push(0x0f);
    o.push(0x0b);
    w_i32c(&mut o, SCRATCH); w_i32c(&mut o, 8);
    w_call(&mut o, RANDOM_GET); o.push(0x1a);
    w_i32c(&mut o, SCRATCH); w_load_i64(&mut o);
    w_get(&mut o, 1); w_get(&mut o, 0); o.push(0x7d);
    o.push(0x82);
    w_get(&mut o, 0); o.push(0x7c);
    o
}

fn w_alloc_body() -> Vec<u8> {
    let mut o = Vec::new();
    o.extend_from_slice(&[0x23, 0x00]); w_set(&mut o, 1);
    o.extend_from_slice(&[0x23, 0x00]); w_get(&mut o, 0); o.push(0x6a); o.extend_from_slice(&[0x24, 0x00]);
    w_get(&mut o, 1);
    o
}

fn w_i64_to_str_body() -> Vec<u8> {
    let mut o = Vec::new();
    // 参数 0 = i64；locals: 1 neg i32, 2 pos i32, 3 digit i32, 4 obj i32, 5 len i32, 6 i i32
    w_i32c(&mut o, 0); w_set(&mut o, 1);
    w_get(&mut o, 0); w_i64c(&mut o, 0); o.push(0x53);
    o.push(0x04); o.push(0x40);
    w_i32c(&mut o, 1); w_set(&mut o, 1);
    w_i64c(&mut o, 0); w_get(&mut o, 0); o.push(0x7d); w_set(&mut o, 0);
    o.push(0x0b);
    w_i32c(&mut o, DIGIT_BUF + 32); w_set(&mut o, 2);
    o.push(0x02); o.push(0x40);
    o.push(0x03); o.push(0x40);
    w_get(&mut o, 2); w_i32c(&mut o, 1); o.push(0x6b); w_set(&mut o, 2);
    w_get(&mut o, 0); w_i64c(&mut o, 10); o.push(0x81); o.push(0xa7);
    w_i32c(&mut o, 48); o.push(0x6a); w_set(&mut o, 3);
    w_get(&mut o, 2); w_get(&mut o, 3); w_store_i32_8(&mut o);
    w_get(&mut o, 0); w_i64c(&mut o, 10); o.push(0x7f); w_set(&mut o, 0);
    w_get(&mut o, 0); w_i64c(&mut o, 0); o.push(0x52);
    o.push(0x0d); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 1);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 2); w_i32c(&mut o, 1); o.push(0x6b); w_set(&mut o, 2);
    w_get(&mut o, 2); w_i32c(&mut o, 45); w_store_i32_8(&mut o);
    o.push(0x0b);
    w_i32c(&mut o, DIGIT_BUF + 32); w_get(&mut o, 2); o.push(0x6b); w_set(&mut o, 5);
    w_get(&mut o, 5); w_i32c(&mut o, 8); o.push(0x6a);
    w_call(&mut o, F_ALLOC); w_set(&mut o, 4);
    w_get(&mut o, 4); w_get(&mut o, 5); o.push(0xad); w_store_i64(&mut o);
    w_i32c(&mut o, 0); w_set(&mut o, 6);
    o.push(0x02); o.push(0x40);
    o.push(0x03); o.push(0x40);
    w_get(&mut o, 6); w_get(&mut o, 5); o.push(0x4e);
    o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 4); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 6); o.push(0x6a);
    w_get(&mut o, 2); w_get(&mut o, 6); o.push(0x6a);
    o.extend_from_slice(&[0x2d, 0x00, 0x00]);
    w_store_i32_8(&mut o);
    w_get(&mut o, 6); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 6);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 4); o.push(0xad);
    o
}

fn w_to_str_ptr_body(true_off: i64, false_off: i64) -> Vec<u8> {
    let mut o = Vec::new();
    w_get(&mut o, 0); w_i64c(&mut o, 7); o.push(0x83); w_i64c(&mut o, 2); o.push(0x51);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_untag_i64(&mut o); o.push(0xa7); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 0); w_i64c(&mut o, 7); o.push(0x83); w_i64c(&mut o, 1); o.push(0x51);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_untag_i64(&mut o); w_i64c(&mut o, 0); o.push(0x52);
    o.push(0x04); o.push(V_I32);
    w_i32c(&mut o, true_off as i32);
    o.push(0x05);
    w_i32c(&mut o, false_off as i32);
    o.push(0x0b); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 0); w_untag_i64(&mut o);
    w_call(&mut o, F_INT_TO_STR); o.push(0xa7);
    o
}

fn w_to_str_body() -> Vec<u8> {
    let mut o = Vec::new();
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); o.push(0xad);
    w_i64c(&mut o, 3); o.push(0x86); w_i64c(&mut o, 2); o.push(0x84);
    o
}

fn w_concat_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=a,1=b；locals: 2 p1,3 p2,4 l1,5 l2,6 obj,7 i,8 total (i32)
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 2);
    w_get(&mut o, 1); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 3);
    w_get(&mut o, 2); w_load_i32(&mut o); w_set(&mut o, 4);
    w_get(&mut o, 3); w_load_i32(&mut o); w_set(&mut o, 5);
    w_get(&mut o, 4); w_get(&mut o, 5); o.push(0x6a); w_set(&mut o, 8);
    w_get(&mut o, 8); w_i32c(&mut o, 8); o.push(0x6a); w_call(&mut o, F_ALLOC); w_set(&mut o, 6);
    w_get(&mut o, 6); w_get(&mut o, 8); o.push(0xad); w_store_i64(&mut o);
    // copy p1
    w_i32c(&mut o, 0); w_set(&mut o, 7);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 7); w_get(&mut o, 4); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 6); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 7); o.push(0x6a);
    w_get(&mut o, 2); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 7); o.push(0x6a);
    o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_store_i32_8(&mut o);
    w_get(&mut o, 7); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 7);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    // copy p2
    w_i32c(&mut o, 0); w_set(&mut o, 7);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 7); w_get(&mut o, 5); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 6); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 4); o.push(0x6a); w_get(&mut o, 7); o.push(0x6a);
    w_get(&mut o, 3); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 7); o.push(0x6a);
    o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_store_i32_8(&mut o);
    w_get(&mut o, 7); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 7);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 6); o.push(0xad); w_i64c(&mut o, 3); o.push(0x86); w_i64c(&mut o, 2); o.push(0x84);
    o
}

fn w_add_body() -> Vec<u8> {
    let mut o = Vec::new();
    w_get(&mut o, 0); w_i64c(&mut o, 7); o.push(0x83); w_i64c(&mut o, 2); o.push(0x51);
    w_get(&mut o, 1); w_i64c(&mut o, 7); o.push(0x83); w_i64c(&mut o, 2); o.push(0x51);
    o.push(0x72);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_get(&mut o, 1); w_call(&mut o, F_CONCAT); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 0); w_untag_i64(&mut o);
    w_get(&mut o, 1); w_untag_i64(&mut o);
    o.push(0x7c); w_tag_int(&mut o);
    o
}

fn w_list_new_body() -> Vec<u8> {
    let mut o = Vec::new();
    // 参数 0=cap i64；locals: 1=data i32, 2=obj i32
    w_get(&mut o, 0); w_i64c(&mut o, 4); o.push(0x53);
    o.push(0x04); o.push(0x40);
    w_i64c(&mut o, 4); w_set(&mut o, 0);
    o.push(0x0b);
    w_get(&mut o, 0); w_i64c(&mut o, 8); o.push(0x7e); o.push(0xa7);
    w_call(&mut o, F_ALLOC); w_set(&mut o, 1);
    w_i32c(&mut o, 24); w_call(&mut o, F_ALLOC); w_set(&mut o, 2);
    w_get(&mut o, 2); w_i64c(&mut o, 0); w_store_i64(&mut o);
    w_get(&mut o, 2); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 0); w_store_i64(&mut o);
    w_get(&mut o, 2); w_i32c(&mut o, 16); o.push(0x6a); w_get(&mut o, 1); o.push(0xad); w_store_i64(&mut o);
    w_get(&mut o, 2); o.push(0xad); w_i64c(&mut o, 3); o.push(0x86); w_i64c(&mut o, 4); o.push(0x84);
    o
}

fn w_list_push_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=list,1=value；locals: 2 obj,3 len i64,4 cap i64,5 data i32,6 newcap i64,7 newdata i32,8 i i32
    w_get(&mut o, 0); w_untag_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_get(&mut o, 2); w_load_i64(&mut o); w_set(&mut o, 3);
    w_get(&mut o, 2); w_i32c(&mut o, 8); o.push(0x6a); w_load_i64(&mut o); w_set(&mut o, 4);
    w_get(&mut o, 3); w_get(&mut o, 4); o.push(0x59);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 4); w_i64c(&mut o, 2); o.push(0x7e); w_i64c(&mut o, 4); o.push(0x7c); w_set(&mut o, 6);
    w_get(&mut o, 6); w_i64c(&mut o, 8); o.push(0x7e); o.push(0xa7);
    w_call(&mut o, F_ALLOC); w_set(&mut o, 7);
    w_get(&mut o, 2); w_i32c(&mut o, 16); o.push(0x6a); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 5);
    w_i32c(&mut o, 0); w_set(&mut o, 8);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 8); o.push(0xad); w_get(&mut o, 3); o.push(0x59); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 7); w_get(&mut o, 8); w_i32c(&mut o, 3); o.push(0x74); o.push(0x6a);
    w_get(&mut o, 5); w_get(&mut o, 8); w_i32c(&mut o, 3); o.push(0x74); o.push(0x6a); w_load_i64(&mut o);
    w_store_i64(&mut o);
    w_get(&mut o, 8); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 8);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 2); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 6); w_store_i64(&mut o);
    w_get(&mut o, 2); w_i32c(&mut o, 16); o.push(0x6a); w_get(&mut o, 7); o.push(0xad); w_store_i64(&mut o);
    w_get(&mut o, 7); w_set(&mut o, 5);
    o.push(0x05);
    w_get(&mut o, 2); w_i32c(&mut o, 16); o.push(0x6a); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 5);
    o.push(0x0b);
    w_get(&mut o, 5); w_get(&mut o, 3); w_i64c(&mut o, 3); o.push(0x86); o.push(0xa7); o.push(0x6a);
    w_get(&mut o, 1); w_store_i64(&mut o);
    w_get(&mut o, 2); w_get(&mut o, 3); w_i64c(&mut o, 1); o.push(0x7c); w_store_i64(&mut o);
    w_i64c(&mut o, TAG_UNIT);
    o
}

fn w_list_get_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=list,1=idx；locals: 2 obj,3 idx i64,4 len i64,5 data i32
    w_get(&mut o, 0); w_untag_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_get(&mut o, 1); w_untag_i64(&mut o); w_set(&mut o, 3);
    w_get(&mut o, 2); w_load_i64(&mut o); w_set(&mut o, 4);
    w_get(&mut o, 3); w_i64c(&mut o, 0); o.push(0x53);
    w_get(&mut o, 3); w_get(&mut o, 4); o.push(0x59);
    o.push(0x72);
    o.push(0x04); o.push(0x40);
    w_i64c(&mut o, TAG_UNIT); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 2); w_i32c(&mut o, 16); o.push(0x6a); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 5);
    w_get(&mut o, 5); w_get(&mut o, 3); w_i64c(&mut o, 3); o.push(0x86); o.push(0xa7); o.push(0x6a);
    w_load_i64(&mut o);
    o
}

fn w_list_set_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=list,1=idx,2=val；locals: 3 obj,4 idx i64,5 len i64,6 data i32
    w_get(&mut o, 0); w_untag_i64(&mut o); o.push(0xa7); w_set(&mut o, 3);
    w_get(&mut o, 1); w_untag_i64(&mut o); w_set(&mut o, 4);
    w_get(&mut o, 3); w_load_i64(&mut o); w_set(&mut o, 5);
    w_get(&mut o, 4); w_i64c(&mut o, 0); o.push(0x53);
    w_get(&mut o, 4); w_get(&mut o, 5); o.push(0x59);
    o.push(0x72);
    o.push(0x04); o.push(0x40);
    w_i64c(&mut o, TAG_UNIT); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 3); w_i32c(&mut o, 16); o.push(0x6a); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 6);
    w_get(&mut o, 6); w_get(&mut o, 4); w_i64c(&mut o, 3); o.push(0x86); o.push(0xa7); o.push(0x6a);
    w_get(&mut o, 2); w_store_i64(&mut o);
    w_get(&mut o, 2);
    o
}

fn w_list_pop_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=list；locals: 1 obj,2 len i64
    w_get(&mut o, 0); w_untag_i64(&mut o); o.push(0xa7); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); w_set(&mut o, 2);
    w_get(&mut o, 2); w_i64c(&mut o, 0); o.push(0x57);
    o.push(0x04); o.push(0x40);
    w_i64c(&mut o, TAG_UNIT); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 2); w_i64c(&mut o, 1); o.push(0x7d); w_set(&mut o, 2);
    w_get(&mut o, 1); w_get(&mut o, 2); w_store_i64(&mut o);
    w_get(&mut o, 1); w_i32c(&mut o, 16); o.push(0x6a); w_load_i64(&mut o); o.push(0xa7);
    w_get(&mut o, 2); w_i64c(&mut o, 3); o.push(0x86); o.push(0xa7); o.push(0x6a);
    w_load_i64(&mut o);
    o
}

fn w_map_new_body() -> Vec<u8> {
    let mut o = Vec::new();
    // 参数 0=cap；locals 1=data,2=obj
    w_get(&mut o, 0); w_i64c(&mut o, 4); o.push(0x53);
    o.push(0x04); o.push(0x40);
    w_i64c(&mut o, 4); w_set(&mut o, 0);
    o.push(0x0b);
    w_get(&mut o, 0); w_i64c(&mut o, 16); o.push(0x7e); o.push(0xa7);
    w_call(&mut o, F_ALLOC); w_set(&mut o, 1);
    w_i32c(&mut o, 24); w_call(&mut o, F_ALLOC); w_set(&mut o, 2);
    w_get(&mut o, 2); w_i64c(&mut o, 0); w_store_i64(&mut o);
    w_get(&mut o, 2); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 0); w_store_i64(&mut o);
    w_get(&mut o, 2); w_i32c(&mut o, 16); o.push(0x6a); w_get(&mut o, 1); o.push(0xad); w_store_i64(&mut o);
    w_get(&mut o, 2); o.push(0xad); w_i64c(&mut o, 3); o.push(0x86); w_i64c(&mut o, 5); o.push(0x84);
    o
}

fn w_str_eq_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0,1=str；locals: 2 p1 i32,3 p2 i32,4 len i64,5 i i32
    w_get(&mut o, 0); w_untag_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_get(&mut o, 1); w_untag_i64(&mut o); o.push(0xa7); w_set(&mut o, 3);
    w_get(&mut o, 2); w_load_i64(&mut o); w_set(&mut o, 4);
    w_get(&mut o, 3); w_load_i64(&mut o); w_get(&mut o, 4); o.push(0x52);
    o.push(0x04); o.push(0x40); w_i32c(&mut o, 0); o.push(0x0f); o.push(0x0b);
    w_i32c(&mut o, 0); w_set(&mut o, 5);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 5); o.push(0xad); w_get(&mut o, 4); o.push(0x59); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 2); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 5); o.push(0x6a);
    o.extend_from_slice(&[0x2d, 0x00, 0x00]);
    w_get(&mut o, 3); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 5); o.push(0x6a);
    o.extend_from_slice(&[0x2d, 0x00, 0x00]);
    o.push(0x47);
    o.push(0x04); o.push(0x40); w_i32c(&mut o, 0); o.push(0x0f); o.push(0x0b);
    w_get(&mut o, 5); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 5);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_i32c(&mut o, 1);
    o
}

fn w_map_get_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=map,1=key；locals: 2 obj,3 len i64,4 data i32,5 i i32,6 curkey i64
    w_get(&mut o, 0); w_untag_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_get(&mut o, 2); w_load_i64(&mut o); w_set(&mut o, 3);
    w_get(&mut o, 2); w_i32c(&mut o, 16); o.push(0x6a); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 4);
    w_i32c(&mut o, 0); w_set(&mut o, 5);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 5); o.push(0xad); w_get(&mut o, 3); o.push(0x59); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 4); w_get(&mut o, 5); w_i32c(&mut o, 4); o.push(0x74); o.push(0x6a); w_load_i64(&mut o); w_set(&mut o, 6);
    w_get(&mut o, 1); w_get(&mut o, 6); w_call(&mut o, F_STR_EQ);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 4); w_get(&mut o, 5); w_i32c(&mut o, 4); o.push(0x74); o.push(0x6a);
    w_i32c(&mut o, 8); o.push(0x6a); w_load_i64(&mut o); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 5); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 5);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_i64c(&mut o, TAG_UNIT);
    o
}

fn w_map_set_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=map,1=key,2=val；locals: 3 obj,4 len i64,5 cap i64,6 data i32,7 i i32,8 newcap i64,9 newdata i32
    w_get(&mut o, 0); w_untag_i64(&mut o); o.push(0xa7); w_set(&mut o, 3);
    w_get(&mut o, 3); w_load_i64(&mut o); w_set(&mut o, 4);
    w_get(&mut o, 3); w_i32c(&mut o, 8); o.push(0x6a); w_load_i64(&mut o); w_set(&mut o, 5);
    w_get(&mut o, 3); w_i32c(&mut o, 16); o.push(0x6a); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 6);
    // 查找已有键
    w_i32c(&mut o, 0); w_set(&mut o, 7);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 7); o.push(0xad); w_get(&mut o, 4); o.push(0x59); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 6); w_get(&mut o, 7); w_i32c(&mut o, 4); o.push(0x74); o.push(0x6a);
    w_load_i64(&mut o); w_get(&mut o, 1); w_call(&mut o, F_STR_EQ);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 6); w_get(&mut o, 7); w_i32c(&mut o, 4); o.push(0x74); o.push(0x6a);
    w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 2); w_store_i64(&mut o);
    w_i64c(&mut o, TAG_UNIT); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 7); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 7);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    // 扩容
    w_get(&mut o, 4); w_get(&mut o, 5); o.push(0x59);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 5); w_i64c(&mut o, 2); o.push(0x7e); w_i64c(&mut o, 4); o.push(0x7c); w_set(&mut o, 8);
    w_get(&mut o, 8); w_i64c(&mut o, 16); o.push(0x7e); o.push(0xa7);
    w_call(&mut o, F_ALLOC); w_set(&mut o, 9);
    w_i32c(&mut o, 0); w_set(&mut o, 7);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 7); o.push(0xad); w_get(&mut o, 4); w_i64c(&mut o, 2); o.push(0x7e); o.push(0x59);
    o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 9); w_get(&mut o, 7); w_i32c(&mut o, 3); o.push(0x74); o.push(0x6a);
    w_get(&mut o, 6); w_get(&mut o, 7); w_i32c(&mut o, 3); o.push(0x74); o.push(0x6a); w_load_i64(&mut o);
    w_store_i64(&mut o);
    w_get(&mut o, 7); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 7);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 3); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 8); w_store_i64(&mut o);
    w_get(&mut o, 3); w_i32c(&mut o, 16); o.push(0x6a); w_get(&mut o, 9); o.push(0xad); w_store_i64(&mut o);
    w_get(&mut o, 9); w_set(&mut o, 6);
    o.push(0x0b);
    // 追加键值
    w_get(&mut o, 6); w_get(&mut o, 4); w_i64c(&mut o, 4); o.push(0x86); o.push(0xa7); o.push(0x6a);
    w_get(&mut o, 1); w_store_i64(&mut o);
    w_get(&mut o, 6); w_get(&mut o, 4); w_i64c(&mut o, 4); o.push(0x86); o.push(0xa7); o.push(0x6a);
    w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 2); w_store_i64(&mut o);
    w_get(&mut o, 3); w_get(&mut o, 4); w_i64c(&mut o, 1); o.push(0x7c); w_store_i64(&mut o);
    w_i64c(&mut o, TAG_UNIT);
    o
}

fn w_index_any_body() -> Vec<u8> {
    let mut o = Vec::new();
    w_get(&mut o, 0); w_i64c(&mut o, 7); o.push(0x83); w_i64c(&mut o, 4); o.push(0x51);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_get(&mut o, 1); w_call(&mut o, F_LIST_GET); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 0); w_i64c(&mut o, 7); o.push(0x83); w_i64c(&mut o, 5); o.push(0x51);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_get(&mut o, 1); w_call(&mut o, F_MAP_GET); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 0); w_i64c(&mut o, 7); o.push(0x83); w_i64c(&mut o, 3); o.push(0x51);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_get(&mut o, 1); w_call(&mut o, F_BYTES_GET); o.push(0x0f);
    o.push(0x0b);
    w_i64c(&mut o, TAG_UNIT);
    o
}

fn w_index_set_any_body() -> Vec<u8> {
    let mut o = Vec::new();
    w_get(&mut o, 0); w_i64c(&mut o, 7); o.push(0x83); w_i64c(&mut o, 4); o.push(0x51);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_get(&mut o, 1); w_get(&mut o, 2); w_call(&mut o, F_LIST_SET); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 0); w_i64c(&mut o, 7); o.push(0x83); w_i64c(&mut o, 5); o.push(0x51);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_get(&mut o, 1); w_get(&mut o, 2); w_call(&mut o, F_MAP_SET); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 0); w_i64c(&mut o, 7); o.push(0x83); w_i64c(&mut o, 3); o.push(0x51);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_get(&mut o, 1); w_get(&mut o, 2); w_call(&mut o, F_BYTES_SET); o.push(0x0f);
    o.push(0x0b);
    w_i64c(&mut o, TAG_UNIT);
    o
}

fn w_len_any_body() -> Vec<u8> {
    let mut o = Vec::new();
    // 字符串（按 Unicode 字符计数）
    w_get(&mut o, 0); w_i64c(&mut o, 7); o.push(0x83); w_i64c(&mut o, 2); o.push(0x51);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_call(&mut o, F_STR_CHAR_LEN); o.push(0x0f);
    o.push(0x0b);
    // bytes（三元组头）
    w_get(&mut o, 0); w_i64c(&mut o, 7); o.push(0x83); w_i64c(&mut o, 3); o.push(0x51);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_untag_i64(&mut o); o.push(0xa7); w_load_i64(&mut o); w_tag_int(&mut o); o.push(0x0f);
    o.push(0x0b);
    // 列表或映射
    w_get(&mut o, 0); w_i64c(&mut o, 7); o.push(0x83); w_i64c(&mut o, 4); o.push(0x51);
    w_get(&mut o, 0); w_i64c(&mut o, 7); o.push(0x83); w_i64c(&mut o, 5); o.push(0x51);
    o.push(0x72);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_untag_i64(&mut o); o.push(0xa7); w_load_i64(&mut o); w_tag_int(&mut o); o.push(0x0f);
    o.push(0x0b);
    w_i64c(&mut o, TAG_UNIT);
    o
}

fn w_fnv1a_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param 0=value；locals: 1 p,2 len,3 i,4 hash i64,5 obj,6 j,7 tmp i64,8 nibble,9 ch
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_i64c(&mut o, -3750763034362895579); w_set(&mut o, 4);
    w_i32c(&mut o, 0); w_set(&mut o, 3);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 3); w_get(&mut o, 2); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 4);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 3); o.push(0x6a);
    o.extend_from_slice(&[0x2d, 0x00, 0x00]); o.push(0xad);
    o.push(0x85); w_set(&mut o, 4);
    w_get(&mut o, 4); w_i64c(&mut o, 1099511628211); o.push(0x7e); w_set(&mut o, 4);
    w_get(&mut o, 3); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 3);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_i32c(&mut o, 24); w_call(&mut o, F_ALLOC); w_set(&mut o, 5);
    w_get(&mut o, 5); w_i64c(&mut o, 16); w_store_i64(&mut o);
    w_get(&mut o, 4); w_set(&mut o, 7);
    w_i32c(&mut o, 15); w_set(&mut o, 6);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 6); w_i32c(&mut o, 0); o.push(0x48); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 7); w_i64c(&mut o, 15); o.push(0x83); o.push(0xa7); w_set(&mut o, 8);
    w_get(&mut o, 8); w_i32c(&mut o, 10); o.push(0x48);
    o.push(0x04); o.push(V_I32);
    w_get(&mut o, 8); w_i32c(&mut o, 48); o.push(0x6a);
    o.push(0x05);
    w_get(&mut o, 8); w_i32c(&mut o, 87); o.push(0x6a);
    o.push(0x0b); w_set(&mut o, 9);
    w_get(&mut o, 5); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 6); o.push(0x6a);
    w_get(&mut o, 9); w_store_i32_8(&mut o);
    w_get(&mut o, 7); w_i64c(&mut o, 4); o.push(0x88); w_set(&mut o, 7);
    w_get(&mut o, 6); w_i32c(&mut o, 1); o.push(0x6b); w_set(&mut o, 6);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 5); o.push(0xad); w_i64c(&mut o, 3); o.push(0x86); w_i64c(&mut o, 2); o.push(0x84);
    o
}

fn w_hex_encode_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param 0；locals 1 p,2 len,3 i,4 obj,5 byte,6 hi,7 lo,8 ch
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_get(&mut o, 2); w_i32c(&mut o, 1); o.push(0x74); w_i32c(&mut o, 8); o.push(0x6a);
    w_call(&mut o, F_ALLOC); w_set(&mut o, 4);
    w_get(&mut o, 4); w_get(&mut o, 2); o.push(0xad); w_i64c(&mut o, 1); o.push(0x86); w_store_i64(&mut o);
    w_i32c(&mut o, 0); w_set(&mut o, 3);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 3); w_get(&mut o, 2); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 3); o.push(0x6a);
    o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 5);
    w_get(&mut o, 5); w_i32c(&mut o, 4); o.push(0x76); w_set(&mut o, 6);
    w_get(&mut o, 5); w_i32c(&mut o, 15); o.push(0x71); w_set(&mut o, 7);
    // 高半字节
    w_get(&mut o, 6); w_i32c(&mut o, 10); o.push(0x48);
    o.push(0x04); o.push(V_I32);
    w_get(&mut o, 6); w_i32c(&mut o, 48); o.push(0x6a);
    o.push(0x05);
    w_get(&mut o, 6); w_i32c(&mut o, 87); o.push(0x6a);
    o.push(0x0b); w_set(&mut o, 8);
    w_get(&mut o, 4); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 3); w_i32c(&mut o, 1); o.push(0x74); o.push(0x6a);
    w_get(&mut o, 8); w_store_i32_8(&mut o);
    // 低半字节
    w_get(&mut o, 7); w_i32c(&mut o, 10); o.push(0x48);
    o.push(0x04); o.push(V_I32);
    w_get(&mut o, 7); w_i32c(&mut o, 48); o.push(0x6a);
    o.push(0x05);
    w_get(&mut o, 7); w_i32c(&mut o, 87); o.push(0x6a);
    o.push(0x0b); w_set(&mut o, 8);
    w_get(&mut o, 4); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 3); w_i32c(&mut o, 1); o.push(0x74); o.push(0x6a);
    w_i32c(&mut o, 1); o.push(0x6a); w_get(&mut o, 8); w_store_i32_8(&mut o);
    w_get(&mut o, 3); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 3);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 4); o.push(0xad); w_i64c(&mut o, 3); o.push(0x86); w_i64c(&mut o, 2); o.push(0x84);
    o
}

fn w_hex_decode_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param 0；locals 1 p,2 len,3 out_len,4 obj,5 i,6 c,7 v
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_get(&mut o, 2); w_i32c(&mut o, 1); o.push(0x76); w_set(&mut o, 3);
    w_get(&mut o, 3); w_i32c(&mut o, 8); o.push(0x6a); w_call(&mut o, F_ALLOC); w_set(&mut o, 4);
    w_get(&mut o, 4); w_get(&mut o, 3); o.push(0xad); w_store_i64(&mut o);
    w_i32c(&mut o, 0); w_set(&mut o, 5);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 5); w_get(&mut o, 3); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 5); w_i32c(&mut o, 1); o.push(0x74); o.push(0x6a);
    o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 6);
    // 高半字节
    w_get(&mut o, 6); w_i32c(&mut o, 97); o.push(0x4e);
    o.push(0x04); o.push(V_I32);
    w_get(&mut o, 6); w_i32c(&mut o, 87); o.push(0x6b);
    o.push(0x05);
    w_get(&mut o, 6); w_i32c(&mut o, 65); o.push(0x4e);
    o.push(0x04); o.push(V_I32);
    w_get(&mut o, 6); w_i32c(&mut o, 55); o.push(0x6b);
    o.push(0x05);
    w_get(&mut o, 6); w_i32c(&mut o, 48); o.push(0x6b);
    o.push(0x0b); o.push(0x0b); w_set(&mut o, 7);
    w_get(&mut o, 7); w_i32c(&mut o, 4); o.push(0x74); w_set(&mut o, 7);
    // 低半字节
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 5); w_i32c(&mut o, 1); o.push(0x74); o.push(0x6a);
    w_i32c(&mut o, 1); o.push(0x6a); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 6);
    w_get(&mut o, 6); w_i32c(&mut o, 97); o.push(0x4e);
    o.push(0x04); o.push(V_I32);
    w_get(&mut o, 6); w_i32c(&mut o, 87); o.push(0x6b);
    o.push(0x05);
    w_get(&mut o, 6); w_i32c(&mut o, 65); o.push(0x4e);
    o.push(0x04); o.push(V_I32);
    w_get(&mut o, 6); w_i32c(&mut o, 55); o.push(0x6b);
    o.push(0x05);
    w_get(&mut o, 6); w_i32c(&mut o, 48); o.push(0x6b);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 7); o.push(0x72); w_set(&mut o, 7);
    w_get(&mut o, 4); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 5); o.push(0x6a);
    w_get(&mut o, 7); w_store_i32_8(&mut o);
    w_get(&mut o, 5); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 5);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 4); o.push(0xad); w_i64c(&mut o, 3); o.push(0x86); w_i64c(&mut o, 2); o.push(0x84);
    o
}

pub fn compile(bc: &Bytecode) -> Result<Vec<u8>, String> {
    for f in &bc.funcs {
        for ins in &f.code {
            match ins.op {
                OP_RANGE | OP_TRY =>
                    return Err(format!("wasm backend does not support opcode `{}` in `{}`", Instr::mnemonic(ins.op), f.name)),
                _ => {}
            }
        }
    }

    let mut globals: HashMap<String, i32> = HashMap::new();
    for f in &bc.funcs {
        for ins in &f.code {
            if ins.op == OP_GLOAD || ins.op == OP_GSTORE {
                let name = match bc.consts.get(ins.b as usize) {
                    Some(Const::Str(s)) => s.clone(),
                    _ => return Err("global name must be a string constant".to_string()),
                };
                if !globals.contains_key(&name) {
                    let addr = GLOBAL_BASE + 8 * globals.len() as i32;
                    globals.insert(name, addr);
                }
            }
        }
    }

    let mut data = vec![0u8; 16];
    let newline_off = w_add_object(&mut data, b"\n");
    let true_off = w_add_object(&mut data, b"true");
    let false_off = w_add_object(&mut data, b"false");
    let lbrack_off = w_add_object(&mut data, b"[");
    let rbrack_off = w_add_object(&mut data, b"]");
    let lbrace_off = w_add_object(&mut data, b"{");
    let rbrace_off = w_add_object(&mut data, b"}");
    let comma_off = w_add_object(&mut data, b",");
    let colon_off = w_add_object(&mut data, b":");
    let null_off = w_add_object(&mut data, b"null");
    let mut const_off = vec![None; bc.consts.len()];
    for (i, c) in bc.consts.iter().enumerate() {
        match c {
            Const::Str(s) => const_off[i] = Some(w_add_object(&mut data, s.as_bytes())),
            Const::Bytes(b) => const_off[i] = Some(w_add_object(&mut data, b)),
            _ => {}
        }
    }
    if data.len() > IOVEC as usize { return Err("wasm data segment exceeds scratch area".to_string()); }

    let mut func_map: HashMap<String, usize> = HashMap::new();
    for (i, f) in bc.funcs.iter().enumerate() { func_map.insert(f.name.clone(), i); }
    let init_idx = func_map.get("$init").copied();

    let mut types: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let t_fd_write = w_intern_type(&mut types, vec![V_I32; 4], vec![V_I32]);
    let t_proc_exit = w_intern_type(&mut types, vec![V_I32], vec![]);
    let t_2i32_i32 = w_intern_type(&mut types, vec![V_I32, V_I32], vec![V_I32]);
    let t_clock = w_intern_type(&mut types, vec![V_I32, V_I64, V_I32], vec![V_I32]);
    let t_path_open = w_intern_type(&mut types,
        vec![V_I32, V_I32, V_I32, V_I32, V_I32, V_I64, V_I64, V_I32, V_I32], vec![V_I32]);
    let t_i32_i32 = w_intern_type(&mut types, vec![V_I32], vec![V_I32]);
    let t_i64_void = w_intern_type(&mut types, vec![V_I64], vec![]);
    let t_void = w_intern_type(&mut types, vec![], vec![]);
    let t_print_tagged = w_intern_type(&mut types, vec![V_I64, V_I32], vec![]);
    let t_now = w_intern_type(&mut types, vec![], vec![V_I64]);
    let t_rand = w_intern_type(&mut types, vec![V_I64, V_I64], vec![V_I64]);
    let t_alloc = w_intern_type(&mut types, vec![V_I32], vec![V_I32]);
    let t_i64_i64 = w_intern_type(&mut types, vec![V_I64], vec![V_I64]);
    let t_to_str_ptr = w_intern_type(&mut types, vec![V_I64], vec![V_I32]);
    let t_concat = w_intern_type(&mut types, vec![V_I64, V_I64], vec![V_I64]);
    let t_3i64_i64 = w_intern_type(&mut types, vec![V_I64, V_I64, V_I64], vec![V_I64]);
    let t_2i64_i32 = w_intern_type(&mut types, vec![V_I64, V_I64], vec![V_I32]);
    let t_path3 = w_intern_type(&mut types, vec![V_I32, V_I32, V_I32], vec![V_I32]);
    let t_readdir = w_intern_type(&mut types, vec![V_I32, V_I32, V_I32, V_I64, V_I32], vec![V_I32]);
    let t_str_alloc = w_intern_type(&mut types, vec![V_I32, V_I64], vec![V_I64]);

    let mut import_types = Vec::new();
    import_types.push(("fd_write", t_fd_write));
    import_types.push(("proc_exit", t_proc_exit));
    import_types.push(("args_sizes_get", t_2i32_i32));
    import_types.push(("args_get", t_2i32_i32));
    import_types.push(("environ_sizes_get", t_2i32_i32));
    import_types.push(("environ_get", t_2i32_i32));
    import_types.push(("clock_time_get", t_clock));
    import_types.push(("random_get", t_2i32_i32));
    import_types.push(("path_open", t_path_open));
    import_types.push(("fd_read", t_fd_write));
    import_types.push(("fd_close", t_i32_i32));
    import_types.push(("path_create_directory", t_path3));
    import_types.push(("path_unlink_file", t_path3));
    import_types.push(("path_remove_directory", t_path3));
    import_types.push(("fd_readdir", t_readdir));
    import_types.push(("poll_oneoff", t_fd_write));

    let mut func_types = Vec::new();
    func_types.extend_from_slice(&[
        t_i64_void, t_i64_void, t_i64_void, t_void,
        t_print_tagged, t_now, t_now, t_rand,
        t_alloc, t_i64_i64, t_to_str_ptr, t_i64_i64, t_concat, t_concat,
        t_i64_i64, t_concat, t_concat, t_3i64_i64, t_i64_i64,
        t_i64_i64, t_3i64_i64, t_concat, t_concat, t_3i64_i64, t_i64_i64, t_2i64_i32,
        t_i64_i64, t_i64_i64, t_i64_i64,
        t_i64_i64, t_i64_i64, t_void, t_now, t_now, t_now, t_now, t_now, t_i64_i64,
        t_i64_i64, t_i64_i64, t_concat,
        t_i32_i32, t_i32_i32, t_i64_i64, t_i64_i64,
        t_i64_i64,
        t_i64_i64, t_i64_i64, t_concat, t_3i64_i64, t_concat, t_3i64_i64, t_concat, t_concat,
        t_str_alloc, t_concat, t_concat, t_concat, t_concat, t_3i64_i64,
        t_concat, t_concat, t_3i64_i64, t_i64_i64, t_i64_i64, t_i64_i64,
        t_i64_i64, t_i64_i64, t_i64_i64,
        t_i64_i64, t_concat, t_concat, t_concat, t_i64_i64, t_concat, t_3i64_i64,
        t_concat, t_i64_i64, t_i64_i64, t_i64_i64, t_concat,
        t_i64_i64, t_i64_i64, t_void, t_i64_i64, t_concat, t_now, t_now,
        t_i32_i32, t_i64_i64,
        t_3i64_i64,
    ]);
    let mut user_types = Vec::new();
    for f in &bc.funcs {
        let p = vec![V_I64; f.param_count as usize];
        user_types.push(w_intern_type(&mut types, p, vec![V_I64]));
    }
    func_types.extend_from_slice(&user_types);
    func_types.push(t_void); // _start

    let mut bodies = Vec::new();
    bodies.push(w_body(&[], w_put_str_body()));
    bodies.push(w_body(&[(3, V_I32)], w_put_int_body()));
    bodies.push(w_body(&[], w_put_bool_body(true_off, false_off)));
    bodies.push(w_body(&[], w_newline_body(newline_off)));
    bodies.push(w_body(&[], w_print_tagged_body()));
    bodies.push(w_body(&[], w_now_body(1_000_000)));
    bodies.push(w_body(&[], w_now_body(1_000_000_000)));
    bodies.push(w_body(&[], w_rand_int_body()));
    bodies.push(w_body(&[(1, V_I32)], w_alloc_body()));
    bodies.push(w_body(&[(6, V_I32)], w_i64_to_str_body()));
    bodies.push(w_body(&[], w_to_str_ptr_body(true_off, false_off)));
    bodies.push(w_body(&[], w_to_str_body()));
    bodies.push(w_body(&[(7, V_I32)], w_concat_body()));
    bodies.push(w_body(&[], w_add_body()));
    bodies.push(w_body(&[(2, V_I32)], w_list_new_body()));
    bodies.push(w_body(&[(1, V_I32), (2, V_I64), (1, V_I32), (1, V_I64), (2, V_I32)], w_list_push_body()));
    bodies.push(w_body(&[(1, V_I32), (2, V_I64), (1, V_I32)], w_list_get_body()));
    bodies.push(w_body(&[(1, V_I32), (2, V_I64), (1, V_I32)], w_list_set_body()));
    bodies.push(w_body(&[(1, V_I32), (1, V_I64)], w_list_pop_body()));
    bodies.push(w_body(&[(2, V_I32)], w_map_new_body()));
    bodies.push(w_body(&[(1, V_I32), (2, V_I64), (2, V_I32), (1, V_I64), (1, V_I32)], w_map_set_body()));
    bodies.push(w_body(&[(1, V_I32), (1, V_I64), (2, V_I32), (1, V_I64)], w_map_get_body()));
    bodies.push(w_body(&[], w_index_any_body()));
    bodies.push(w_body(&[], w_index_set_any_body()));
    bodies.push(w_body(&[], w_len_any_body()));
    bodies.push(w_body(&[(2, V_I32), (1, V_I64), (1, V_I32)], w_str_eq_body()));
    bodies.push(w_body(&[(3, V_I32), (1, V_I64), (2, V_I32), (1, V_I64), (2, V_I32)], w_fnv1a_body()));
    bodies.push(w_body(&[(8, V_I32)], w_hex_encode_body()));
    bodies.push(w_body(&[(7, V_I32)], w_hex_decode_body()));
    bodies.push(w_body(&[(6, V_I32)], w_json_quote_body()));
    bodies.push(w_body(&[(3, V_I32), (4, V_I64), (1, V_I32)],
        w_json_stringify_body(lbrack_off, rbrack_off, lbrace_off, rbrace_off,
                              comma_off, colon_off, null_off)));
    bodies.push(w_body(&[(4, V_I32)], w_json_skip_ws_body()));
    bodies.push(w_body(&[(6, V_I32)], w_json_parse_string_body()));
    bodies.push(w_body(&[(5, V_I32), (1, V_I64)], w_json_parse_number_body()));
    bodies.push(w_body(&[(5, V_I32), (1, V_I64)], w_json_parse_value_body()));
    bodies.push(w_body(&[(2, V_I64), (3, V_I32), (1, V_I64)], w_json_parse_array_body()));
    bodies.push(w_body(&[(4, V_I64), (3, V_I32)], w_json_parse_object_body()));
    bodies.push(w_body(&[(4, V_I32)], w_json_parse_body()));
    bodies.push(w_body(&[(3, V_I32)], w_fs_exists_body()));
    bodies.push(w_body(&[(6, V_I32)], w_fs_read_body()));
    bodies.push(w_body(&[(7, V_I32)], w_fs_write_body()));
    bodies.push(w_body(&[], w_b64_char_body()));
    bodies.push(w_body(&[], w_b64_inv_body()));
    bodies.push(w_body(&[(14, V_I32)], w_base64_encode_body()));
    bodies.push(w_body(&[(10, V_I32)], w_base64_decode_body()));
    bodies.push(w_body(&[(30, V_I32)], w_sha256_body()));
    bodies.push(w_body(&[(6, V_I32)], w_bytes_from_str_body()));
    bodies.push(w_body(&[(5, V_I32)], w_bytes_to_str_body()));
    bodies.push(w_body(&[(1, V_I32), (2, V_I64), (1, V_I32)], w_bytes_get_body()));
    bodies.push(w_body(&[(1, V_I32), (2, V_I64), (1, V_I32)], w_bytes_set_body()));
    bodies.push(w_body(&[(1, V_I32), (2, V_I64), (1, V_I32), (1, V_I64), (2, V_I32)], w_bytes_push_body()));
    bodies.push(w_body(&[(1, V_I32), (3, V_I64), (1, V_I32), (4, V_I32)], w_bytes_slice_body()));
    bodies.push(w_body(&[(4, V_I32), (3, V_I64), (3, V_I32)], w_bytes_concat_body()));
    bodies.push(w_body(&[], w_push_any_body()));
    bodies.push(w_body(&[(2, V_I32)], w_str_alloc_body()));
    bodies.push(w_body(&[(1, V_I32), (1, V_I64), (1, V_I32), (1, V_I64), (2, V_I64), (1, V_I32), (1, V_I64)], w_str_find_body()));
    bodies.push(w_body(&[], w_str_contains_body()));
    bodies.push(w_body(&[], w_str_starts_body()));
    bodies.push(w_body(&[(1, V_I32), (1, V_I64), (1, V_I32), (1, V_I64), (2, V_I64)], w_str_ends_body()));
    bodies.push(w_body(&[(1, V_I32), (6, V_I64), (1, V_I32)], w_str_slice_body()));
    bodies.push(w_body(&[(1, V_I32), (1, V_I64), (1, V_I32), (1, V_I64), (6, V_I64), (1, V_I32)], w_str_split_body()));
    bodies.push(w_body(&[(1, V_I32), (1, V_I64), (1, V_I32), (4, V_I64)], w_str_join_body()));
    bodies.push(w_body(&[(1, V_I32), (1, V_I64), (1, V_I32), (7, V_I64), (1, V_I32)], w_str_replace_body()));
    bodies.push(w_body(&[(1, V_I32), (1, V_I64), (1, V_I32), (2, V_I32)], w_str_upper_body()));
    bodies.push(w_body(&[(1, V_I32), (1, V_I64), (1, V_I32), (2, V_I32)], w_str_lower_body()));
    bodies.push(w_body(&[(1, V_I32), (3, V_I64)], w_str_trim_body()));
    bodies.push(w_body(&[(1, V_I32), (4, V_I64), (1, V_I32)], w_str_chars_body()));
    bodies.push(w_body(&[(1, V_I32), (1, V_I64), (4, V_I32), (1, V_I64)], w_str_ord_body()));
    bodies.push(w_body(&[(1, V_I32), (2, V_I64), (1, V_I32)], w_str_chr_body()));
    bodies.push(w_body(&[(1, V_I64)], w_math_abs_body()));
    bodies.push(w_body(&[(3, V_I64)], w_math_min_body()));
    bodies.push(w_body(&[(3, V_I64)], w_math_max_body()));
    bodies.push(w_body(&[(3, V_I64)], w_math_pow_body()));
    bodies.push(w_body(&[], w_math_sqrt_body()));
    bodies.push(w_body(&[(3, V_I64)], w_math_gcd_body()));
    bodies.push(w_body(&[(3, V_I64)], w_math_clamp_body()));
    bodies.push(w_body(&[(7, V_I32)], w_fs_append_body()));
    bodies.push(w_body(&[(2, V_I32)], w_fs_mkdir_body()));
    bodies.push(w_body(&[(3, V_I32)], w_fs_remove_body()));
    bodies.push(w_body(&[(4, V_I32), (1, V_I64), (3, V_I32), (1, V_I64), (1, V_I32), (6, V_I64), (1, V_I32)], w_fs_list_dir_body()));
    bodies.push(w_body(&[(1, V_I32), (1, V_I64), (1, V_I32), (1, V_I64), (2, V_I64), (2, V_I32)], w_str_gt_body()));
    bodies.push(w_body(&[(1, V_I64)], w_sleep_ms_body()));
    bodies.push(w_body(&[(16, V_I64), (2, V_I32)], w_format_utc_body()));
    bodies.push(w_body(&[(2, V_I64), (10, V_I32), (2, V_I64)], w_env_init_body()));
    bodies.push(w_body(&[(1, V_I64)], w_env_get_body()));
    bodies.push(w_body(&[(2, V_I64)], w_env_set_body()));
    bodies.push(w_body(&[], w_env_all_body()));
    bodies.push(w_body(&[], w_env_cwd_body()));
    bodies.push(w_body(&[], w_utf8_seq_len_body()));
    bodies.push(w_body(&[(1, V_I32), (2, V_I64), (1, V_I32)], w_str_char_len_body()));
    bodies.push(w_body(&[(1, V_I32), (4, V_I64), (1, V_I32)], w_str_slice_bytes_body()));

    let ctx = WCtx { bc, const_off: &const_off, globals: &globals, func_map: &func_map };
    for (i, f) in bc.funcs.iter().enumerate() {
        bodies.push(w_compile_function(&ctx, f, i)?);
    }

    let mut start = Vec::new();
    if let Some(ii) = init_idx {
        w_call(&mut start, USER_BASE + ii as u32);
        start.push(0x1a);
    }
    w_call(&mut start, USER_BASE + bc.entry);
    start.push(0x1a);
    w_i32c(&mut start, 0);
    w_call(&mut start, PROC_EXIT);
    bodies.push(w_body(&[], start));

    let start_index = USER_BASE + bc.funcs.len() as u32;
    let mut m = Vec::new();
    m.extend_from_slice(b"\0asm");
    m.extend_from_slice(&[1, 0, 0, 0]);

    let mut ts = Vec::new();
    leb_u32(&mut ts, types.len() as u32);
    for (p, r) in &types {
        ts.push(0x60);
        leb_u32(&mut ts, p.len() as u32);
        ts.extend_from_slice(p);
        leb_u32(&mut ts, r.len() as u32);
        ts.extend_from_slice(r);
    }
    section(&mut m, 1, &ts);

    let mut imports = Vec::new();
    leb_u32(&mut imports, import_types.len() as u32);
    for (fname, ty) in &import_types {
        name(&mut imports, "wasi_snapshot_preview1");
        name(&mut imports, fname);
        imports.push(0x00);
        leb_u32(&mut imports, *ty);
    }
    section(&mut m, 2, &imports);

    let mut fs = Vec::new();
    leb_u32(&mut fs, func_types.len() as u32);
    for t in &func_types { leb_u32(&mut fs, *t); }
    section(&mut m, 3, &fs);

    section(&mut m, 5, &[1, 0x00, 2]);
    let mut gs = vec![2, V_I32, 0x01, 0x41];
    leb_i32(&mut gs, HEAP_START);
    gs.push(0x0b);
    gs.extend_from_slice(&[V_I64, 0x01, 0x42, 0x00, 0x0b]);
    section(&mut m, 6, &gs);

    let mut exports = Vec::new();
    leb_u32(&mut exports, 2);
    name(&mut exports, "memory"); exports.push(0x02); leb_u32(&mut exports, 0);
    name(&mut exports, "_start"); exports.push(0x00); leb_u32(&mut exports, start_index);
    section(&mut m, 7, &exports);

    let mut cs = Vec::new();
    leb_u32(&mut cs, bodies.len() as u32);
    for b in &bodies { leb_u32(&mut cs, b.len() as u32); cs.extend_from_slice(b); }
    section(&mut m, 10, &cs);

    let mut ds = Vec::new();
    leb_u32(&mut ds, 2);
    ds.push(0x00);
    ds.push(0x41); leb_i32(&mut ds, 0); ds.push(0x0b);
    leb_u32(&mut ds, data.len() as u32);
    ds.extend_from_slice(&data);
    ds.push(0x00);
    ds.push(0x41); leb_i32(&mut ds, SHA_K); ds.push(0x0b);
    leb_u32(&mut ds, 256);
    for k in SHA256_K { ds.extend_from_slice(&k.to_le_bytes()); }
    section(&mut m, 11, &ds);

    Ok(m)
}

struct WCtx<'a> {
    bc: &'a Bytecode,
    const_off: &'a [Option<i64>],
    globals: &'a HashMap<String, i32>,
    func_map: &'a HashMap<String, usize>,
}

fn w_name<'a>(ctx: &WCtx<'a>, idx: u32) -> Result<&'a str, String> {
    match ctx.bc.consts.get(idx as usize) {
        Some(Const::Str(s)) => Ok(s.as_str()),
        _ => Err("call target must be a string constant".to_string()),
    }
}

fn w_compile_function(ctx: &WCtx, f: &crate::bc::Func, fi: usize) -> Result<Vec<u8>, String> {
    let p = f.param_count as usize;
    let lc = f.local_count as usize;
    let slot = |i: usize| (p + i) as u32;
    let scratch_a = (p + lc) as u32;
    let scratch_b = scratch_a + 1;
    let scratch_c = scratch_b + 1;
    let tmp32 = scratch_c + 1;
    let pc = tmp32 + 1;
    let sp = pc + 1;
    let mut locals = Vec::new();
    if lc > 0 { locals.push((lc as u32, V_I64)); }
    locals.push((3, V_I64));
    locals.push((3, V_I32));

    let mut o = Vec::new();
    for i in 0..p { w_get(&mut o, i as u32); w_set(&mut o, slot(i)); }
    w_i32c(&mut o, 0); w_set(&mut o, pc);
    w_i32c(&mut o, STACK_TOP - (fi as i32) * STACK_PER_FUNC); w_set(&mut o, sp);
    o.push(0x02); o.push(0x40);
    o.push(0x03); o.push(0x40);

    let len = f.code.len();
    for (pi, ins) in f.code.iter().enumerate() {
        w_get(&mut o, pc); w_i32c(&mut o, pi as i32); o.push(0x46);
        o.push(0x04); o.push(0x40);
        let mut next_pc = true;
        match ins.op {
            OP_NOP | OP_REGION_ENTER | OP_REGION_EXIT | OP_PROMOTE => {}
            OP_PUSH_CONST => {
                let c = ctx.bc.consts.get(ins.b as usize).ok_or("constant index out of bounds")?;
                match c {
                    Const::Int(v) => { w_i64c(&mut o, v.wrapping_shl(3)); w_push_stack(&mut o, sp, scratch_a); }
                    Const::Bool(b) => { w_i64c(&mut o, ((*b as i64) << 3) | TAG_BOOL); w_push_stack(&mut o, sp, scratch_a); }
                    Const::Str(_) | Const::Bytes(_) => {
                        let off = ctx.const_off.get(ins.b as usize).and_then(|x| *x)
                            .ok_or("string constant offset missing")?;
                        w_i64c(&mut o, (off << 3) | TAG_STR); w_push_stack(&mut o, sp, scratch_a);
                    }
                }
            }
            OP_LOAD => {
                if ins.a as usize >= lc { return Err("local slot out of bounds".to_string()); }
                w_push_from(&mut o, sp, slot(ins.a as usize));
            }
            OP_STORE => {
                if ins.a as usize >= lc { return Err("local slot out of bounds".to_string()); }
                w_pop_to(&mut o, sp, slot(ins.a as usize));
            }
            OP_GLOAD => {
                let name_s = w_name(ctx, ins.b)?;
                let addr = *ctx.globals.get(name_s).ok_or("unknown global")?;
                w_i32c(&mut o, addr); w_load_i64(&mut o); w_push_stack(&mut o, sp, scratch_a);
            }
            OP_GSTORE => {
                let name_s = w_name(ctx, ins.b)?;
                let addr = *ctx.globals.get(name_s).ok_or("unknown global")?;
                w_pop_to(&mut o, sp, scratch_a);
                w_i32c(&mut o, addr); w_get(&mut o, scratch_a); w_store_i64(&mut o);
            }
            OP_POP => { w_get(&mut o, sp); w_i32c(&mut o, 8); o.push(0x6a); w_set(&mut o, sp); }
            OP_DUP => {
                w_pop_to(&mut o, sp, scratch_a);
                w_push_from(&mut o, sp, scratch_a);
                w_push_from(&mut o, sp, scratch_a);
            }
            OP_ADD => {
                w_pop_to(&mut o, sp, scratch_b);
                w_pop_to(&mut o, sp, scratch_a);
                w_get(&mut o, scratch_a); w_get(&mut o, scratch_b);
                w_call(&mut o, F_ADD);
                w_push_stack(&mut o, sp, scratch_a);
            }
            OP_SUB | OP_MUL | OP_DIV | OP_MOD => {
                w_pop_to(&mut o, sp, scratch_b);
                w_pop_to(&mut o, sp, scratch_a);
                w_get(&mut o, scratch_a); w_untag_i64(&mut o);
                w_get(&mut o, scratch_b); w_untag_i64(&mut o);
                let op = match ins.op { OP_SUB => 0x7d, OP_MUL => 0x7e, OP_DIV => 0x7f, _ => 0x81 };
                o.push(op); w_tag_int(&mut o); w_push_stack(&mut o, sp, scratch_a);
            }
            OP_NEG => {
                w_pop_to(&mut o, sp, scratch_a);
                w_i64c(&mut o, 0); w_get(&mut o, scratch_a); w_untag_i64(&mut o); o.push(0x7d);
                w_tag_int(&mut o); w_push_stack(&mut o, sp, scratch_a);
            }
            OP_EQ | OP_NE | OP_LT | OP_LE | OP_GT | OP_GE => {
                w_pop_to(&mut o, sp, scratch_b);
                w_pop_to(&mut o, sp, scratch_a);
                w_get(&mut o, scratch_a); w_untag_i64(&mut o);
                w_get(&mut o, scratch_b); w_untag_i64(&mut o);
                let op = match ins.op { OP_EQ => 0x51, OP_NE => 0x52, OP_LT => 0x53, OP_LE => 0x57, OP_GT => 0x55, _ => 0x59 };
                o.push(op); w_tag_bool(&mut o); w_push_stack(&mut o, sp, scratch_a);
            }
            OP_NOT => {
                w_pop_to(&mut o, sp, scratch_a);
                w_get(&mut o, scratch_a); w_untag_i64(&mut o); o.push(0x50);
                w_tag_bool(&mut o); w_push_stack(&mut o, sp, scratch_a);
            }
            OP_JMP => {
                next_pc = false;
                w_i32c(&mut o, ins.b as i32); w_set(&mut o, pc);
            }
            OP_JMP_FALSE | OP_JMP_TRUE => {
                next_pc = false;
                w_pop_to(&mut o, sp, scratch_a);
                w_get(&mut o, scratch_a); w_untag_i64(&mut o);
                if ins.op == OP_JMP_FALSE { o.push(0x50); }
                else { w_i64c(&mut o, 0); o.push(0x52); }
                o.push(0x04); o.push(0x40);
                w_i32c(&mut o, ins.b as i32); w_set(&mut o, pc);
                o.push(0x05);
                w_i32c(&mut o, (pi + 1) as i32); w_set(&mut o, pc);
                o.push(0x0b);
            }
            OP_CALL => {
                let name_s = w_name(ctx, ins.b)?.to_string();
                if let Some(target) = ctx.func_map.get(&name_s) {
                    let argc = ins.c as usize;
                    for i in 0..argc {
                        w_get(&mut o, sp);
                        w_i32c(&mut o, 8 * (argc - 1 - i) as i32);
                        o.push(0x6a);
                        w_load_i64(&mut o);
                    }
                    w_call(&mut o, USER_BASE + *target as u32);
                    w_set(&mut o, scratch_a);
                    w_get(&mut o, sp); w_i32c(&mut o, 8 * argc as i32); o.push(0x6a); w_set(&mut o, sp);
                    w_push_from(&mut o, sp, scratch_a);
                } else if name_s == "print" || name_s == "std::io::print"
                    || name_s == "println" || name_s == "std::io::println" {
                    let nl = if name_s.contains("println") { 1 } else { 0 };
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_i32c(&mut o, nl);
                    w_call(&mut o, F_PRINT_TAGGED);
                    w_i64c(&mut o, TAG_UNIT); w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "str" || name_s == "std::core::to_str" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a);
                    w_call(&mut o, F_TO_STR);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "bytes_of" || name_s == "std::bytes::from_str" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_BYTES_FROM_STR);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "text_of" || name_s == "std::bytes::to_str" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_BYTES_TO_STR);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::bytes::concat" {
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b);
                    w_call(&mut o, F_BYTES_CONCAT);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::bytes::slice" {
                    w_pop_to(&mut o, sp, scratch_c);
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b); w_get(&mut o, scratch_c);
                    w_call(&mut o, F_BYTES_SLICE);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "len" || name_s == "std::str::len" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_LEN_ANY);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "push" || name_s == "std::core::push" || name_s == "std::bytes::push" {
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b);
                    w_call(&mut o, F_PUSH_ANY); o.push(0x1a);
                    w_i64c(&mut o, TAG_UNIT); w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "pop" || name_s == "std::core::pop" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_LIST_POP);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "get" || name_s == "std::core::get" || name_s == "std::bytes::get" {
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b);
                    w_call(&mut o, F_INDEX_ANY);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "set" || name_s == "std::core::set" || name_s == "std::bytes::set" {
                    w_pop_to(&mut o, sp, scratch_c);
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b); w_get(&mut o, scratch_c);
                    w_call(&mut o, F_INDEX_SET_ANY); o.push(0x1a);
                    w_i64c(&mut o, TAG_UNIT); w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "fnv1a" || name_s == "std::hash::fnv1a" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_FNV1A);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "hex_encode" || name_s == "std::encoding::hex_encode" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_HEX_ENCODE);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "hex_decode" || name_s == "std::encoding::hex_decode" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_HEX_DECODE);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "base64_encode" || name_s == "std::encoding::base64_encode" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_BASE64_ENCODE);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "base64_decode" || name_s == "std::encoding::base64_decode" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_BASE64_DECODE);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "sha256" || name_s == "std::hash::sha256" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_SHA256);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "json_parse" || name_s == "std::json::parse" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_JSON_PARSE);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "json_stringify" || name_s == "std::json::stringify" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_JSON_STRINGIFY);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "file_exists" || name_s == "std::fs::exists" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_FS_EXISTS);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "read_file" || name_s == "std::fs::read_file" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_FS_READ_FILE);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "write_file" || name_s == "std::fs::write_file" {
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b);
                    w_call(&mut o, F_FS_WRITE_FILE); o.push(0x1a);
                    w_i64c(&mut o, TAG_UNIT); w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "read_bytes" || name_s == "std::fs::read_bytes" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_FS_READ_FILE);
                    w_call(&mut o, F_BYTES_FROM_STR);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "write_bytes" || name_s == "std::fs::write_bytes" {
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b);
                    w_call(&mut o, F_BYTES_TO_STR);
                    w_call(&mut o, F_FS_WRITE_FILE); o.push(0x1a);
                    w_i64c(&mut o, TAG_UNIT); w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "append_file" || name_s == "std::fs::append_file" {
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b);
                    w_call(&mut o, F_FS_APPEND);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "list_dir" || name_s == "std::fs::list_dir" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_FS_LIST_DIR);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "mkdir" || name_s == "std::fs::mkdir" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_FS_MKDIR);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "remove_file" || name_s == "std::fs::remove" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_FS_REMOVE);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "now_ms" || name_s == "std::time::now_ms" {
                    w_call(&mut o, F_NOW_MS); w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "now_sec" || name_s == "std::time::now_sec" {
                    w_call(&mut o, F_NOW_SEC); w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "sleep_ms" || name_s == "std::time::sleep_ms" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_SLEEP_MS);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "format_utc" || name_s == "std::time::format_utc" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_FORMAT_UTC);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "env_get" || name_s == "std::env::get" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_ENV_GET);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "env_set" || name_s == "std::env::set" {
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b);
                    w_call(&mut o, F_ENV_SET);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::env::all" {
                    w_call(&mut o, F_ENV_ALL); w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "cwd" || name_s == "std::env::cwd" {
                    w_call(&mut o, F_ENV_CWD); w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "rand_int" || name_s == "std::rand::int" {
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_untag_i64(&mut o);
                    w_get(&mut o, scratch_b); w_untag_i64(&mut o);
                    w_call(&mut o, F_RAND_INT);
                    w_tag_int(&mut o); w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "exit" || name_s == "std::io::exit" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_untag_i64(&mut o); o.push(0xa7);
                    w_call(&mut o, PROC_EXIT);
                    w_i64c(&mut o, TAG_UNIT); w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "panic" || name_s == "std::core::panic" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_i32c(&mut o, 1);
                    w_call(&mut o, F_PRINT_TAGGED);
                    w_i32c(&mut o, 1); w_call(&mut o, PROC_EXIT);
                    w_i64c(&mut o, TAG_UNIT); w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::assert::that" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_untag_i64(&mut o); o.push(0x50);
                    o.push(0x04); o.push(0x40);
                    w_i32c(&mut o, 1); w_call(&mut o, PROC_EXIT);
                    o.push(0x0b);
                    w_i64c(&mut o, TAG_UNIT); w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::assert::eq" {
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_untag_i64(&mut o);
                    w_get(&mut o, scratch_b); w_untag_i64(&mut o);
                    o.push(0x52);
                    o.push(0x04); o.push(0x40);
                    w_i32c(&mut o, 1); w_call(&mut o, PROC_EXIT);
                    o.push(0x0b);
                    w_i64c(&mut o, TAG_UNIT); w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::str::find" || name_s == "find" {
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b);
                    w_call(&mut o, F_STR_FIND);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::str::contains" || name_s == "contains" {
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b);
                    w_call(&mut o, F_STR_CONTAINS);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::str::starts_with" || name_s == "starts_with" {
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b);
                    w_call(&mut o, F_STR_STARTS);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::str::ends_with" || name_s == "ends_with" {
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b);
                    w_call(&mut o, F_STR_ENDS);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::str::slice" || name_s == "slice" || name_s == "std::core::slice" {
                    w_pop_to(&mut o, sp, scratch_c);
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b); w_get(&mut o, scratch_c);
                    w_call(&mut o, F_STR_SLICE);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::str::split" || name_s == "split" {
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b);
                    w_call(&mut o, F_STR_SPLIT);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::str::join" || name_s == "join" {
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b);
                    w_call(&mut o, F_STR_JOIN);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::str::replace" || name_s == "replace" {
                    w_pop_to(&mut o, sp, scratch_c);
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b); w_get(&mut o, scratch_c);
                    w_call(&mut o, F_STR_REPLACE);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::str::upper" || name_s == "upper" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_STR_UPPER);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::str::lower" || name_s == "lower" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_STR_LOWER);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::str::trim" || name_s == "trim" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_STR_TRIM);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::str::chars" || name_s == "chars" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_STR_CHARS);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::str::ord" || name_s == "ord" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_STR_ORD);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::str::chr" || name_s == "chr" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_STR_CHR);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::math::abs" || name_s == "abs" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_MATH_ABS);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::math::min" || name_s == "min" {
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b);
                    w_call(&mut o, F_MATH_MIN);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::math::max" || name_s == "max" {
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b);
                    w_call(&mut o, F_MATH_MAX);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::math::pow" || name_s == "pow" {
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b);
                    w_call(&mut o, F_MATH_POW);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::math::sqrt" || name_s == "sqrt" {
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_call(&mut o, F_MATH_SQRT);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::math::gcd" || name_s == "gcd" {
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b);
                    w_call(&mut o, F_MATH_GCD);
                    w_push_stack(&mut o, sp, scratch_a);
                } else if name_s == "std::math::clamp" || name_s == "clamp" {
                    w_pop_to(&mut o, sp, scratch_c);
                    w_pop_to(&mut o, sp, scratch_b);
                    w_pop_to(&mut o, sp, scratch_a);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b); w_get(&mut o, scratch_c);
                    w_call(&mut o, F_MATH_CLAMP);
                    w_push_stack(&mut o, sp, scratch_a);
                } else {
                    return Err(format!("wasm backend does not support builtin `{}`", name_s));
                }
            }
            OP_RET => {
                next_pc = false;
                w_pop_to(&mut o, sp, scratch_a);
                w_get(&mut o, scratch_a);
                o.push(0x0f);
            }
            OP_PUSH_TRUE => { w_i64c(&mut o, (1 << 3) | TAG_BOOL); w_push_stack(&mut o, sp, scratch_a); }
            OP_PUSH_FALSE => { w_i64c(&mut o, TAG_BOOL); w_push_stack(&mut o, sp, scratch_a); }
            OP_PUSH_UNIT => { w_i64c(&mut o, TAG_UNIT); w_push_stack(&mut o, sp, scratch_a); }
            OP_DROP => { w_pop_to(&mut o, sp, scratch_a); }
            OP_MAKE_LIST => {
                let c = ins.c as usize;
                w_i64c(&mut o, 0); w_call(&mut o, F_LIST_NEW); w_set(&mut o, scratch_a);
                for i in 0..c {
                    w_get(&mut o, sp); w_i32c(&mut o, 8 * (c - 1 - i) as i32); o.push(0x6a);
                    w_load_i64(&mut o); w_set(&mut o, scratch_b);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b);
                    w_call(&mut o, F_LIST_PUSH); o.push(0x1a);
                }
                w_get(&mut o, sp); w_i32c(&mut o, 8 * c as i32); o.push(0x6a); w_set(&mut o, sp);
                w_push_from(&mut o, sp, scratch_a);
            }
            OP_MAKE_MAP => {
                let c = ins.c as usize;
                w_i64c(&mut o, 0); w_call(&mut o, F_MAP_NEW); w_set(&mut o, scratch_a);
                for i in 0..c {
                    w_get(&mut o, sp); w_i32c(&mut o, 8 * (2 * c - 1 - 2 * i) as i32); o.push(0x6a);
                    w_load_i64(&mut o); w_set(&mut o, scratch_b);
                    w_get(&mut o, scratch_a); w_get(&mut o, scratch_b);
                    w_get(&mut o, sp); w_i32c(&mut o, 8 * (2 * c - 2 - 2 * i) as i32); o.push(0x6a);
                    w_load_i64(&mut o);
                    w_call(&mut o, F_MAP_SET); o.push(0x1a);
                }
                w_get(&mut o, sp); w_i32c(&mut o, 16 * c as i32); o.push(0x6a); w_set(&mut o, sp);
                w_push_from(&mut o, sp, scratch_a);
            }
            OP_INDEX => {
                w_pop_to(&mut o, sp, scratch_b);
                w_pop_to(&mut o, sp, scratch_a);
                w_get(&mut o, scratch_a); w_get(&mut o, scratch_b);
                w_call(&mut o, F_INDEX_ANY); w_set(&mut o, scratch_a);
                w_push_from(&mut o, sp, scratch_a);
            }
            OP_INDEX_SET => {
                w_get(&mut o, sp); w_i32c(&mut o, 16); o.push(0x6a); w_load_i64(&mut o);
                w_get(&mut o, sp); w_i32c(&mut o, 8); o.push(0x6a); w_load_i64(&mut o);
                w_get(&mut o, sp); w_load_i64(&mut o);
                w_call(&mut o, F_INDEX_SET_ANY); w_set(&mut o, scratch_a);
                w_get(&mut o, sp); w_i32c(&mut o, 24); o.push(0x6a); w_set(&mut o, sp);
                w_push_from(&mut o, sp, scratch_a);
            }
            OP_LEN => {
                w_pop_to(&mut o, sp, scratch_a);
                w_get(&mut o, scratch_a); w_call(&mut o, F_LEN_ANY); w_set(&mut o, scratch_a);
                w_push_from(&mut o, sp, scratch_a);
            }
            _ => return Err(format!("wasm backend does not support opcode `{}`", Instr::mnemonic(ins.op))),
        }
        if next_pc { w_i32c(&mut o, (pi + 1) as i32); w_set(&mut o, pc); }
        o.push(0x0b);
    }

    w_get(&mut o, pc); w_i32c(&mut o, len as i32); o.push(0x4e);
    o.push(0x04); o.push(0x40); o.push(0x0c); leb_u32(&mut o, 1); o.push(0x0b);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b);
    o.push(0x0b);
    w_i64c(&mut o, TAG_UNIT);
    o.push(0x0f);

    Ok(w_body(&locals, o))
}

fn w_json_quote_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param 0；locals: 1 p,2 len,3 obj,4 i,5 out,6 b
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_get(&mut o, 2); w_i32c(&mut o, 1); o.push(0x74); w_i32c(&mut o, 10); o.push(0x6a);
    w_call(&mut o, F_ALLOC); w_set(&mut o, 3);
    w_get(&mut o, 3); w_i32c(&mut o, 8); o.push(0x6a); w_i32c(&mut o, 34); w_store_i32_8(&mut o);
    w_i32c(&mut o, 1); w_set(&mut o, 5);
    w_i32c(&mut o, 0); w_set(&mut o, 4);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 4); w_get(&mut o, 2); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 4); o.push(0x6a);
    o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 6);
    w_get(&mut o, 6); w_i32c(&mut o, 34); o.push(0x46);
    w_get(&mut o, 6); w_i32c(&mut o, 92); o.push(0x46); o.push(0x72);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 3); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 5); o.push(0x6a);
    w_i32c(&mut o, 92); w_store_i32_8(&mut o);
    w_get(&mut o, 5); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 5);
    w_get(&mut o, 3); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 5); o.push(0x6a);
    w_get(&mut o, 6); w_store_i32_8(&mut o);
    w_get(&mut o, 5); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 5);
    o.push(0x05);
    w_get(&mut o, 3); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 5); o.push(0x6a);
    w_get(&mut o, 6); w_store_i32_8(&mut o);
    w_get(&mut o, 5); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 5);
    o.push(0x0b);
    w_get(&mut o, 4); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 4);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 3); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 5); o.push(0x6a);
    w_i32c(&mut o, 34); w_store_i32_8(&mut o);
    w_get(&mut o, 5); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 5);
    w_get(&mut o, 3); w_get(&mut o, 5); o.push(0xad); w_store_i64(&mut o);
    w_get(&mut o, 3); o.push(0xad); w_i64c(&mut o, 3); o.push(0x86); w_i64c(&mut o, 2); o.push(0x84);
    o
}

fn w_json_stringify_body(lbrack_off: i64, rbrack_off: i64, lbrace_off: i64, rbrace_off: i64,
                         comma_off: i64, colon_off: i64, null_off: i64) -> Vec<u8> {
    let mut o = Vec::new();
    // param 0；locals: 1 obj,2 data,3 i,4 len i64,5 result i64,6 elem i64,7 tmp i64,8 tag i32
    w_get(&mut o, 0); w_i64c(&mut o, 7); o.push(0x83); o.push(0xa7); w_set(&mut o, 8);
    w_get(&mut o, 8); w_i32c(&mut o, 1); o.push(0x4c);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 8); w_i32c(&mut o, 3); o.push(0x46);
    o.push(0x04); o.push(0x40);
    w_i64c(&mut o, (null_off << 3) | TAG_STR); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 8); w_i32c(&mut o, 2); o.push(0x46);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_call(&mut o, F_JSON_QUOTE); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 8); w_i32c(&mut o, 4); o.push(0x46);
    o.push(0x04); o.push(0x40);
    w_i64c(&mut o, (lbrack_off << 3) | TAG_STR); w_set(&mut o, 5);
    w_get(&mut o, 0); w_untag_i64(&mut o); o.push(0xa7); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); w_set(&mut o, 4);
    w_get(&mut o, 1); w_i32c(&mut o, 16); o.push(0x6a); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_i32c(&mut o, 0); w_set(&mut o, 3);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 3); o.push(0xad); w_get(&mut o, 4); o.push(0x59); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 2); w_get(&mut o, 3); w_i32c(&mut o, 3); o.push(0x74); o.push(0x6a); w_load_i64(&mut o); w_set(&mut o, 6);
    w_get(&mut o, 6); w_call(&mut o, F_JSON_STRINGIFY); w_set(&mut o, 7);
    w_get(&mut o, 3);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 5); w_i64c(&mut o, (comma_off << 3) | TAG_STR); w_call(&mut o, F_CONCAT); w_set(&mut o, 5);
    o.push(0x0b);
    w_get(&mut o, 5); w_get(&mut o, 7); w_call(&mut o, F_CONCAT); w_set(&mut o, 5);
    w_get(&mut o, 3); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 3);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 5); w_i64c(&mut o, (rbrack_off << 3) | TAG_STR); w_call(&mut o, F_CONCAT); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 8); w_i32c(&mut o, 5); o.push(0x46);
    o.push(0x04); o.push(0x40);
    w_i64c(&mut o, (lbrace_off << 3) | TAG_STR); w_set(&mut o, 5);
    w_get(&mut o, 0); w_untag_i64(&mut o); o.push(0xa7); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); w_set(&mut o, 4);
    w_get(&mut o, 1); w_i32c(&mut o, 16); o.push(0x6a); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_i32c(&mut o, 0); w_set(&mut o, 3);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 3); o.push(0xad); w_get(&mut o, 4); o.push(0x59); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 2); w_get(&mut o, 3); w_i32c(&mut o, 4); o.push(0x74); o.push(0x6a); w_load_i64(&mut o);
    w_call(&mut o, F_JSON_QUOTE); w_set(&mut o, 6);
    w_get(&mut o, 2); w_get(&mut o, 3); w_i32c(&mut o, 4); o.push(0x74); o.push(0x6a);
    w_i32c(&mut o, 8); o.push(0x6a); w_load_i64(&mut o);
    w_call(&mut o, F_JSON_STRINGIFY); w_set(&mut o, 7);
    w_get(&mut o, 6); w_i64c(&mut o, (colon_off << 3) | TAG_STR); w_call(&mut o, F_CONCAT);
    w_get(&mut o, 7); w_call(&mut o, F_CONCAT); w_set(&mut o, 6);
    w_get(&mut o, 3);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 5); w_i64c(&mut o, (comma_off << 3) | TAG_STR); w_call(&mut o, F_CONCAT); w_set(&mut o, 5);
    o.push(0x0b);
    w_get(&mut o, 5); w_get(&mut o, 6); w_call(&mut o, F_CONCAT); w_set(&mut o, 5);
    w_get(&mut o, 3); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 3);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 5); w_i64c(&mut o, (rbrace_off << 3) | TAG_STR); w_call(&mut o, F_CONCAT); o.push(0x0f);
    o.push(0x0b);
    w_i64c(&mut o, (null_off << 3) | TAG_STR);
    o
}

fn w_json_skip_ws_body() -> Vec<u8> {
    let mut o = Vec::new();
    w_i32c(&mut o, PSTATE); w_load_i32(&mut o); w_set(&mut o, 1);
    w_i32c(&mut o, PEND); w_load_i32(&mut o); w_set(&mut o, 2);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 1); w_get(&mut o, 2); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 1); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 3);
    w_get(&mut o, 3); w_i32c(&mut o, 32); o.push(0x4a); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 1); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 1);
    w_i32c(&mut o, PSTATE); w_get(&mut o, 1); w_store_i32(&mut o);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    o
}

fn w_json_parse_string_body() -> Vec<u8> {
    let mut o = Vec::new();
    w_i32c(&mut o, PSTATE); w_load_i32(&mut o); w_set(&mut o, 1);
    w_i32c(&mut o, PEND); w_load_i32(&mut o); w_set(&mut o, 2);
    w_get(&mut o, 1); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 1);
    w_get(&mut o, 2); w_get(&mut o, 1); o.push(0x6b); w_i32c(&mut o, 8); o.push(0x6a);
    w_call(&mut o, F_ALLOC); w_set(&mut o, 3);
    w_i32c(&mut o, 0); w_set(&mut o, 4);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 1); w_get(&mut o, 2); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 1); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 5);
    w_get(&mut o, 5); w_i32c(&mut o, 34); o.push(0x46);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 1); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 1);
    o.push(0x0c); leb_u32(&mut o, 2);
    o.push(0x0b);
    w_get(&mut o, 5); w_i32c(&mut o, 92); o.push(0x46);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 1); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 1);
    w_get(&mut o, 1); w_get(&mut o, 2); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 2);
    w_get(&mut o, 1); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 5);
    w_get(&mut o, 5); w_i32c(&mut o, 110); o.push(0x46);
    o.push(0x04); o.push(0x40); w_i32c(&mut o, 10); w_set(&mut o, 5); o.push(0x0b);
    w_get(&mut o, 5); w_i32c(&mut o, 116); o.push(0x46);
    o.push(0x04); o.push(0x40); w_i32c(&mut o, 9); w_set(&mut o, 5); o.push(0x0b);
    o.push(0x0b);
    w_get(&mut o, 3); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 4); o.push(0x6a);
    w_get(&mut o, 5); w_store_i32_8(&mut o);
    w_get(&mut o, 4); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 4);
    w_get(&mut o, 1); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 1);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 3); w_get(&mut o, 4); o.push(0xad); w_store_i64(&mut o);
    w_i32c(&mut o, PSTATE); w_get(&mut o, 1); w_store_i32(&mut o);
    w_get(&mut o, 3); o.push(0xad); w_i64c(&mut o, 3); o.push(0x86); w_i64c(&mut o, 2); o.push(0x84);
    o
}

fn w_json_parse_number_body() -> Vec<u8> {
    let mut o = Vec::new();
    w_i32c(&mut o, PSTATE); w_load_i32(&mut o); w_set(&mut o, 1);
    w_i32c(&mut o, PEND); w_load_i32(&mut o); w_set(&mut o, 2);
    w_i32c(&mut o, 0); w_set(&mut o, 4);
    w_get(&mut o, 1); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_i32c(&mut o, 45); o.push(0x46);
    o.push(0x04); o.push(0x40);
    w_i32c(&mut o, 1); w_set(&mut o, 4);
    w_get(&mut o, 1); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 1);
    o.push(0x0b);
    w_i64c(&mut o, 0); w_set(&mut o, 5);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 1); w_get(&mut o, 2); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 1); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 3);
    w_get(&mut o, 3); w_i32c(&mut o, 48); o.push(0x48); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 3); w_i32c(&mut o, 57); o.push(0x4a); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 5); w_i64c(&mut o, 10); o.push(0x7e);
    w_get(&mut o, 3); w_i32c(&mut o, 48); o.push(0x6b); o.push(0xad); o.push(0x7c); w_set(&mut o, 5);
    w_get(&mut o, 1); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 1);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 4);
    o.push(0x04); o.push(0x40);
    w_i64c(&mut o, 0); w_get(&mut o, 5); o.push(0x7d); w_set(&mut o, 5);
    o.push(0x0b);
    w_i32c(&mut o, PSTATE); w_get(&mut o, 1); w_store_i32(&mut o);
    w_get(&mut o, 5); w_tag_int(&mut o);
    o
}

fn w_json_parse_value_body() -> Vec<u8> {
    let mut o = Vec::new();
    w_call(&mut o, F_JSON_SKIP_WS);
    w_i32c(&mut o, PSTATE); w_load_i32(&mut o); w_set(&mut o, 1);
    w_i32c(&mut o, PEND); w_load_i32(&mut o); w_set(&mut o, 2);
    w_get(&mut o, 1); w_get(&mut o, 2); o.push(0x4e);
    o.push(0x04); o.push(0x40);
    w_i64c(&mut o, TAG_UNIT); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 1); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 3);
    w_get(&mut o, 3); w_i32c(&mut o, 34); o.push(0x46);
    o.push(0x04); o.push(0x40); w_call(&mut o, F_JSON_PARSE_STRING); o.push(0x0f); o.push(0x0b);
    w_get(&mut o, 3); w_i32c(&mut o, 91); o.push(0x46);
    o.push(0x04); o.push(0x40); w_call(&mut o, F_JSON_PARSE_ARRAY); o.push(0x0f); o.push(0x0b);
    w_get(&mut o, 3); w_i32c(&mut o, 123); o.push(0x46);
    o.push(0x04); o.push(0x40); w_call(&mut o, F_JSON_PARSE_OBJECT); o.push(0x0f); o.push(0x0b);
    w_get(&mut o, 3); w_i32c(&mut o, 116); o.push(0x46);
    o.push(0x04); o.push(0x40);
    w_i32c(&mut o, PSTATE); w_get(&mut o, 1); w_i32c(&mut o, 4); o.push(0x6a); w_store_i32(&mut o);
    w_i64c(&mut o, (1 << 3) | TAG_BOOL); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 3); w_i32c(&mut o, 102); o.push(0x46);
    o.push(0x04); o.push(0x40);
    w_i32c(&mut o, PSTATE); w_get(&mut o, 1); w_i32c(&mut o, 5); o.push(0x6a); w_store_i32(&mut o);
    w_i64c(&mut o, TAG_BOOL); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 3); w_i32c(&mut o, 110); o.push(0x46);
    o.push(0x04); o.push(0x40);
    w_i32c(&mut o, PSTATE); w_get(&mut o, 1); w_i32c(&mut o, 4); o.push(0x6a); w_store_i32(&mut o);
    w_i64c(&mut o, TAG_UNIT); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 3); w_i32c(&mut o, 45); o.push(0x46);
    w_get(&mut o, 3); w_i32c(&mut o, 48); o.push(0x4e);
    w_get(&mut o, 3); w_i32c(&mut o, 57); o.push(0x4c); o.push(0x71);
    o.push(0x72);
    o.push(0x04); o.push(0x40); w_call(&mut o, F_JSON_PARSE_NUMBER); o.push(0x0f); o.push(0x0b);
    w_i64c(&mut o, TAG_UNIT);
    o
}

fn w_json_parse_array_body() -> Vec<u8> {
    let mut o = Vec::new();
    w_i32c(&mut o, PSTATE); w_load_i32(&mut o); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 2);
    w_i32c(&mut o, PSTATE); w_get(&mut o, 2); w_store_i32(&mut o);
    w_i64c(&mut o, 0); w_call(&mut o, F_LIST_NEW); w_set(&mut o, 1);
    w_call(&mut o, F_JSON_SKIP_WS);
    w_i32c(&mut o, PSTATE); w_load_i32(&mut o); w_set(&mut o, 2);
    w_i32c(&mut o, PEND); w_load_i32(&mut o); w_set(&mut o, 3);
    w_get(&mut o, 2); w_get(&mut o, 3); o.push(0x4e);
    o.push(0x04); o.push(0x40); w_i64c(&mut o, 0); w_call(&mut o, F_LIST_NEW); w_set(&mut o, 1); o.push(0x0b);
    w_get(&mut o, 2); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_i32c(&mut o, 93); o.push(0x46);
    o.push(0x04); o.push(0x40);
    w_i32c(&mut o, PSTATE); w_get(&mut o, 2); w_i32c(&mut o, 1); o.push(0x6a); w_store_i32(&mut o);
    w_get(&mut o, 1); o.push(0x0f);
    o.push(0x0b);
    o.push(0x03); o.push(0x40);
    w_call(&mut o, F_JSON_PARSE_VALUE); w_set(&mut o, 5);
    w_get(&mut o, 1); w_get(&mut o, 5); w_call(&mut o, F_LIST_PUSH); o.push(0x1a);
    w_call(&mut o, F_JSON_SKIP_WS);
    w_i32c(&mut o, PSTATE); w_load_i32(&mut o); w_set(&mut o, 2);
    w_i32c(&mut o, PEND); w_load_i32(&mut o); w_set(&mut o, 3);
    w_get(&mut o, 2); w_get(&mut o, 3); o.push(0x4e);
    o.push(0x04); o.push(0x40); w_get(&mut o, 1); o.push(0x0f); o.push(0x0b);
    w_get(&mut o, 2); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 4);
    w_get(&mut o, 4); w_i32c(&mut o, 44); o.push(0x46);
    o.push(0x04); o.push(0x40);
    w_i32c(&mut o, PSTATE); w_get(&mut o, 2); w_i32c(&mut o, 1); o.push(0x6a); w_store_i32(&mut o);
    o.push(0x0c); leb_u32(&mut o, 1);
    o.push(0x0b);
    w_get(&mut o, 4); w_i32c(&mut o, 93); o.push(0x46);
    o.push(0x04); o.push(0x40);
    w_i32c(&mut o, PSTATE); w_get(&mut o, 2); w_i32c(&mut o, 1); o.push(0x6a); w_store_i32(&mut o);
    w_get(&mut o, 1); o.push(0x0f);
    o.push(0x0b);
    o.push(0x0b);
    w_get(&mut o, 1);
    o
}

fn w_json_parse_object_body() -> Vec<u8> {
    let mut o = Vec::new();
    w_i32c(&mut o, PSTATE); w_load_i32(&mut o); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 4);
    w_i32c(&mut o, PSTATE); w_get(&mut o, 4); w_store_i32(&mut o);
    w_i64c(&mut o, 0); w_call(&mut o, F_MAP_NEW); w_set(&mut o, 1);
    w_call(&mut o, F_JSON_SKIP_WS);
    w_i32c(&mut o, PSTATE); w_load_i32(&mut o); w_set(&mut o, 4);
    w_i32c(&mut o, PEND); w_load_i32(&mut o); w_set(&mut o, 5);
    w_get(&mut o, 4); w_get(&mut o, 5); o.push(0x4e);
    o.push(0x04); o.push(0x40); w_get(&mut o, 1); o.push(0x0f); o.push(0x0b);
    w_get(&mut o, 4); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_i32c(&mut o, 125); o.push(0x46);
    o.push(0x04); o.push(0x40);
    w_i32c(&mut o, PSTATE); w_get(&mut o, 4); w_i32c(&mut o, 1); o.push(0x6a); w_store_i32(&mut o);
    w_get(&mut o, 1); o.push(0x0f);
    o.push(0x0b);
    o.push(0x03); o.push(0x40);
    w_call(&mut o, F_JSON_SKIP_WS);
    w_i32c(&mut o, PSTATE); w_load_i32(&mut o); w_set(&mut o, 4);
    w_i32c(&mut o, PEND); w_load_i32(&mut o); w_set(&mut o, 5);
    w_get(&mut o, 4); w_get(&mut o, 5); o.push(0x4e);
    o.push(0x04); o.push(0x40); w_get(&mut o, 1); o.push(0x0f); o.push(0x0b);
    w_get(&mut o, 4); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_i32c(&mut o, 34); o.push(0x46);
    o.push(0x04); o.push(0x40);
    w_call(&mut o, F_JSON_PARSE_STRING); w_set(&mut o, 2);
    o.push(0x05);
    w_get(&mut o, 1); o.push(0x0f);
    o.push(0x0b);
    w_call(&mut o, F_JSON_SKIP_WS);
    w_i32c(&mut o, PSTATE); w_load_i32(&mut o); w_set(&mut o, 4);
    w_i32c(&mut o, PEND); w_load_i32(&mut o); w_set(&mut o, 5);
    w_get(&mut o, 4); w_get(&mut o, 5); o.push(0x4e);
    o.push(0x04); o.push(0x40); w_get(&mut o, 1); o.push(0x0f); o.push(0x0b);
    w_get(&mut o, 4); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_i32c(&mut o, 58); o.push(0x46);
    o.push(0x04); o.push(0x40);
    w_i32c(&mut o, PSTATE); w_get(&mut o, 4); w_i32c(&mut o, 1); o.push(0x6a); w_store_i32(&mut o);
    o.push(0x0b);
    w_call(&mut o, F_JSON_PARSE_VALUE); w_set(&mut o, 3);
    w_get(&mut o, 1); w_get(&mut o, 2); w_get(&mut o, 3); w_call(&mut o, F_MAP_SET); o.push(0x1a);
    w_call(&mut o, F_JSON_SKIP_WS);
    w_i32c(&mut o, PSTATE); w_load_i32(&mut o); w_set(&mut o, 4);
    w_i32c(&mut o, PEND); w_load_i32(&mut o); w_set(&mut o, 5);
    w_get(&mut o, 4); w_get(&mut o, 5); o.push(0x4e);
    o.push(0x04); o.push(0x40); w_get(&mut o, 1); o.push(0x0f); o.push(0x0b);
    w_get(&mut o, 4); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 6);
    w_get(&mut o, 6); w_i32c(&mut o, 44); o.push(0x46);
    o.push(0x04); o.push(0x40);
    w_i32c(&mut o, PSTATE); w_get(&mut o, 4); w_i32c(&mut o, 1); o.push(0x6a); w_store_i32(&mut o);
    o.push(0x0c); leb_u32(&mut o, 1);
    o.push(0x0b);
    w_get(&mut o, 6); w_i32c(&mut o, 125); o.push(0x46);
    o.push(0x04); o.push(0x40);
    w_i32c(&mut o, PSTATE); w_get(&mut o, 4); w_i32c(&mut o, 1); o.push(0x6a); w_store_i32(&mut o);
    w_get(&mut o, 1); o.push(0x0f);
    o.push(0x0b);
    o.push(0x0b);
    w_get(&mut o, 1);
    o
}

fn w_json_parse_body() -> Vec<u8> {
    let mut o = Vec::new();
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_set(&mut o, 3);
    w_i32c(&mut o, PSTATE); w_get(&mut o, 3); w_store_i32(&mut o);
    w_i32c(&mut o, PEND); w_get(&mut o, 3); w_get(&mut o, 2); o.push(0x6a); w_store_i32(&mut o);
    w_call(&mut o, F_JSON_PARSE_VALUE);
    o
}

fn w_fs_exists_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param0 path；locals 1 p,2 len,3 fd
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_i32c(&mut o, 3); w_set(&mut o, 3);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 3); w_i32c(&mut o, 0);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 2);
    w_i32c(&mut o, 0); w_i64c(&mut o, 511); w_i64c(&mut o, 0); w_i32c(&mut o, 0); w_i32c(&mut o, FD_SLOT);
    w_call(&mut o, PATH_OPEN);
    o.push(0x45);
    o.push(0x04); o.push(0x40);
    w_i32c(&mut o, FD_SLOT); w_load_i32(&mut o); w_call(&mut o, FD_CLOSE); o.push(0x1a);
    w_i64c(&mut o, (1 << 3) | TAG_BOOL); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 3); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 3);
    w_get(&mut o, 3); w_i32c(&mut o, 10); o.push(0x4c); o.push(0x0d); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_i64c(&mut o, TAG_BOOL);
    o
}

fn w_fs_write_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=path,1=content；locals: 2 p1,3 l1,4 p1bytes,5 p2,6 l2,7 p2bytes,8 fd
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 2);
    w_get(&mut o, 2); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 3);
    w_get(&mut o, 2); w_i32c(&mut o, 8); o.push(0x6a); w_set(&mut o, 4);
    w_get(&mut o, 1); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 5);
    w_get(&mut o, 5); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 6);
    w_get(&mut o, 5); w_i32c(&mut o, 8); o.push(0x6a); w_set(&mut o, 7);
    w_i32c(&mut o, FD_SLOT); w_i32c(&mut o, -1); w_store_i32(&mut o);
    w_i32c(&mut o, 3); w_set(&mut o, 8);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 8); w_i32c(&mut o, 0);
    w_get(&mut o, 4); w_get(&mut o, 3);
    w_i32c(&mut o, 9); w_i64c(&mut o, 511); w_i64c(&mut o, 0); w_i32c(&mut o, 0); w_i32c(&mut o, FD_SLOT);
    w_call(&mut o, PATH_OPEN);
    o.push(0x45);
    o.push(0x04); o.push(0x40); o.push(0x0c); leb_u32(&mut o, 2); o.push(0x0b);
    w_get(&mut o, 8); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 8);
    w_get(&mut o, 8); w_i32c(&mut o, 10); o.push(0x4c); o.push(0x0d); leb_u32(&mut o, 0);
    o.push(0x0c); leb_u32(&mut o, 1);
    o.push(0x0b); o.push(0x0b);
    w_i32c(&mut o, FD_SLOT); w_load_i32(&mut o); w_i32c(&mut o, 0); o.push(0x48);
    o.push(0x04); o.push(0x40); w_i64c(&mut o, TAG_UNIT); o.push(0x0f); o.push(0x0b);
    w_i32c(&mut o, IOVEC); w_get(&mut o, 7); w_store_i32(&mut o);
    w_i32c(&mut o, IOVEC + 4); w_get(&mut o, 6); w_store_i32(&mut o);
    w_i32c(&mut o, FD_SLOT); w_load_i32(&mut o);
    w_i32c(&mut o, IOVEC); w_i32c(&mut o, 1); w_i32c(&mut o, NWRITTEN);
    w_call(&mut o, FD_WRITE); o.push(0x1a);
    w_i32c(&mut o, FD_SLOT); w_load_i32(&mut o); w_call(&mut o, FD_CLOSE); o.push(0x1a);
    w_i64c(&mut o, TAG_UNIT);
    o
}

fn w_fs_read_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param0 path；locals: 1 p,2 len,3 nread,4 obj,5 i,6 fd
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_i32c(&mut o, FD_SLOT); w_i32c(&mut o, -1); w_store_i32(&mut o);
    w_i32c(&mut o, 3); w_set(&mut o, 6);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 6); w_i32c(&mut o, 0);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 2);
    w_i32c(&mut o, 0); w_i64c(&mut o, 511); w_i64c(&mut o, 0); w_i32c(&mut o, 0); w_i32c(&mut o, FD_SLOT);
    w_call(&mut o, PATH_OPEN);
    o.push(0x45);
    o.push(0x04); o.push(0x40); o.push(0x0c); leb_u32(&mut o, 2); o.push(0x0b);
    w_get(&mut o, 6); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 6);
    w_get(&mut o, 6); w_i32c(&mut o, 10); o.push(0x4c); o.push(0x0d); leb_u32(&mut o, 0);
    o.push(0x0c); leb_u32(&mut o, 1);
    o.push(0x0b); o.push(0x0b);
    w_i32c(&mut o, FD_SLOT); w_load_i32(&mut o); w_i32c(&mut o, 0); o.push(0x48);
    o.push(0x04); o.push(0x40); w_i64c(&mut o, TAG_UNIT); o.push(0x0f); o.push(0x0b);
    w_i32c(&mut o, IOVEC); w_i32c(&mut o, READ_BUF); w_store_i32(&mut o);
    w_i32c(&mut o, IOVEC + 4); w_i32c(&mut o, READ_CAP); w_store_i32(&mut o);
    w_i32c(&mut o, FD_SLOT); w_load_i32(&mut o);
    w_i32c(&mut o, IOVEC); w_i32c(&mut o, 1); w_i32c(&mut o, NWRITTEN);
    w_call(&mut o, FD_READ); o.push(0x1a);
    w_i32c(&mut o, FD_SLOT); w_load_i32(&mut o); w_call(&mut o, FD_CLOSE); o.push(0x1a);
    w_i32c(&mut o, NWRITTEN); w_load_i32(&mut o); w_set(&mut o, 3);
    w_get(&mut o, 3); w_i32c(&mut o, 8); o.push(0x6a); w_call(&mut o, F_ALLOC); w_set(&mut o, 4);
    w_get(&mut o, 4); w_get(&mut o, 3); o.push(0xad); w_store_i64(&mut o);
    w_i32c(&mut o, 0); w_set(&mut o, 5);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 5); w_get(&mut o, 3); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 4); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 5); o.push(0x6a);
    w_i32c(&mut o, READ_BUF); w_get(&mut o, 5); o.push(0x6a); o.extend_from_slice(&[0x2d, 0x00, 0x00]);
    w_store_i32_8(&mut o);
    w_get(&mut o, 5); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 5);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 4); o.push(0xad); w_i64c(&mut o, 3); o.push(0x86); w_i64c(&mut o, 2); o.push(0x84);
    o.push(0x0f);
    w_i64c(&mut o, TAG_UNIT);
    o
}

fn w_b64_char_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param 0=v；返回 0..63 对应的 base64 ASCII
    w_get(&mut o, 0); w_i32c(&mut o, 26); o.push(0x48);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_i32c(&mut o, 65); o.push(0x6a); o.push(0x0f); o.push(0x0b);
    w_get(&mut o, 0); w_i32c(&mut o, 52); o.push(0x48);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_i32c(&mut o, 71); o.push(0x6a); o.push(0x0f); o.push(0x0b);
    w_get(&mut o, 0); w_i32c(&mut o, 62); o.push(0x48);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_i32c(&mut o, 4); o.push(0x6b); o.push(0x0f); o.push(0x0b);
    w_get(&mut o, 0); w_i32c(&mut o, 62); o.push(0x46);
    o.push(0x04); o.push(0x40); w_i32c(&mut o, 43); o.push(0x0f); o.push(0x0b);
    w_i32c(&mut o, 47);
    o
}

fn w_b64_inv_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param 0=ASCII；返回 0..63，非法返回 -1
    w_get(&mut o, 0); w_i32c(&mut o, 65); o.push(0x4e);
    w_get(&mut o, 0); w_i32c(&mut o, 90); o.push(0x4c); o.push(0x71);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_i32c(&mut o, 65); o.push(0x6b); o.push(0x0f); o.push(0x0b);
    w_get(&mut o, 0); w_i32c(&mut o, 97); o.push(0x4e);
    w_get(&mut o, 0); w_i32c(&mut o, 122); o.push(0x4c); o.push(0x71);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_i32c(&mut o, 71); o.push(0x6b); o.push(0x0f); o.push(0x0b);
    w_get(&mut o, 0); w_i32c(&mut o, 48); o.push(0x4e);
    w_get(&mut o, 0); w_i32c(&mut o, 57); o.push(0x4c); o.push(0x71);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_i32c(&mut o, 4); o.push(0x6b); o.push(0x0f); o.push(0x0b);
    w_get(&mut o, 0); w_i32c(&mut o, 43); o.push(0x46);
    o.push(0x04); o.push(0x40); w_i32c(&mut o, 62); o.push(0x0f); o.push(0x0b);
    w_get(&mut o, 0); w_i32c(&mut o, 47); o.push(0x46);
    o.push(0x04); o.push(0x40); w_i32c(&mut o, 63); o.push(0x0f); o.push(0x0b);
    w_i32c(&mut o, -1);
    o
}

fn w_base64_encode_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param 0；locals: 1 p,2 len,3 outlen,4 obj,5 i,6 out,7 b0,8 b1,9 b2,10 v0,11 v1,12 v2,13 v3,14 tmp
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_get(&mut o, 2); w_i32c(&mut o, 2); o.push(0x6a); w_i32c(&mut o, 3); o.push(0x6d);
    w_i32c(&mut o, 2); o.push(0x74); w_set(&mut o, 3);
    w_get(&mut o, 3); w_i32c(&mut o, 8); o.push(0x6a); w_call(&mut o, F_ALLOC); w_set(&mut o, 4);
    w_get(&mut o, 4); w_get(&mut o, 3); o.push(0xad); w_store_i64(&mut o);
    w_i32c(&mut o, 0); w_set(&mut o, 5);
    w_i32c(&mut o, 0); w_set(&mut o, 6);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 5); w_get(&mut o, 2); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 5); o.push(0x6a);
    o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 7);
    w_i32c(&mut o, 0); w_set(&mut o, 8);
    w_i32c(&mut o, 0); w_set(&mut o, 9);
    w_get(&mut o, 5); w_i32c(&mut o, 1); o.push(0x6a); w_get(&mut o, 2); o.push(0x48);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 5); o.push(0x6a);
    w_i32c(&mut o, 1); o.push(0x6a); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 8);
    w_get(&mut o, 5); w_i32c(&mut o, 2); o.push(0x6a); w_get(&mut o, 2); o.push(0x48);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 5); o.push(0x6a);
    w_i32c(&mut o, 2); o.push(0x6a); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 9);
    o.push(0x0b);
    o.push(0x0b);
    w_get(&mut o, 7); w_i32c(&mut o, 2); o.push(0x76); w_set(&mut o, 10);
    w_get(&mut o, 7); w_i32c(&mut o, 3); o.push(0x71); w_i32c(&mut o, 4); o.push(0x74);
    w_get(&mut o, 8); w_i32c(&mut o, 4); o.push(0x76); o.push(0x72); w_set(&mut o, 11);
    w_get(&mut o, 8); w_i32c(&mut o, 15); o.push(0x71); w_i32c(&mut o, 2); o.push(0x74);
    w_get(&mut o, 9); w_i32c(&mut o, 6); o.push(0x76); o.push(0x72); w_set(&mut o, 12);
    w_get(&mut o, 9); w_i32c(&mut o, 63); o.push(0x71); w_set(&mut o, 13);
    // v0
    w_get(&mut o, 4); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 6); o.push(0x6a);
    w_get(&mut o, 10); w_call(&mut o, F_B64_CHAR); w_store_i32_8(&mut o);
    w_get(&mut o, 6); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 6);
    // v1
    w_get(&mut o, 4); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 6); o.push(0x6a);
    w_get(&mut o, 11); w_call(&mut o, F_B64_CHAR); w_store_i32_8(&mut o);
    w_get(&mut o, 6); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 6);
    // v2 / padding
    w_get(&mut o, 5); w_i32c(&mut o, 1); o.push(0x6a); w_get(&mut o, 2); o.push(0x48);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 4); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 6); o.push(0x6a);
    w_get(&mut o, 12); w_call(&mut o, F_B64_CHAR); w_store_i32_8(&mut o);
    o.push(0x05);
    w_get(&mut o, 4); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 6); o.push(0x6a);
    w_i32c(&mut o, 61); w_store_i32_8(&mut o);
    o.push(0x0b);
    w_get(&mut o, 6); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 6);
    // v3 / padding
    w_get(&mut o, 5); w_i32c(&mut o, 2); o.push(0x6a); w_get(&mut o, 2); o.push(0x48);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 4); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 6); o.push(0x6a);
    w_get(&mut o, 13); w_call(&mut o, F_B64_CHAR); w_store_i32_8(&mut o);
    o.push(0x05);
    w_get(&mut o, 4); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 6); o.push(0x6a);
    w_i32c(&mut o, 61); w_store_i32_8(&mut o);
    o.push(0x0b);
    w_get(&mut o, 6); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 6);
    w_get(&mut o, 5); w_i32c(&mut o, 3); o.push(0x6a); w_set(&mut o, 5);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 4); o.push(0xad); w_i64c(&mut o, 3); o.push(0x86); w_i64c(&mut o, 2); o.push(0x84);
    o
}

fn w_base64_decode_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param 0；locals: 1 p,2 len,3 maxout,4 obj,5 i,6 out,7 v0,8 v1,9 v2,10 v3
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_get(&mut o, 2); w_i32c(&mut o, 4); o.push(0x6d); w_i32c(&mut o, 3); o.push(0x6c); w_set(&mut o, 3);
    w_get(&mut o, 3); w_i32c(&mut o, 8); o.push(0x6a); w_call(&mut o, F_ALLOC); w_set(&mut o, 4);
    w_i32c(&mut o, 0); w_set(&mut o, 5);
    w_i32c(&mut o, 0); w_set(&mut o, 6);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 5); w_get(&mut o, 2); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    // 读取四个字符
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 5); o.push(0x6a);
    o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 7);
    w_get(&mut o, 5); w_i32c(&mut o, 1); o.push(0x6a); w_get(&mut o, 2); o.push(0x48);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 5); o.push(0x6a);
    w_i32c(&mut o, 1); o.push(0x6a); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 8);
    o.push(0x05); w_i32c(&mut o, 61); w_set(&mut o, 8); o.push(0x0b);
    w_get(&mut o, 5); w_i32c(&mut o, 2); o.push(0x6a); w_get(&mut o, 2); o.push(0x48);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 5); o.push(0x6a);
    w_i32c(&mut o, 2); o.push(0x6a); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 9);
    o.push(0x05); w_i32c(&mut o, 61); w_set(&mut o, 9); o.push(0x0b);
    w_get(&mut o, 5); w_i32c(&mut o, 3); o.push(0x6a); w_get(&mut o, 2); o.push(0x48);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 5); o.push(0x6a);
    w_i32c(&mut o, 3); o.push(0x6a); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 10);
    o.push(0x05); w_i32c(&mut o, 61); w_set(&mut o, 10); o.push(0x0b);
    // 转换
    w_get(&mut o, 7); w_call(&mut o, F_B64_INV); w_set(&mut o, 7);
    w_get(&mut o, 8); w_call(&mut o, F_B64_INV); w_set(&mut o, 8);
    w_get(&mut o, 9); w_call(&mut o, F_B64_INV); w_set(&mut o, 9);
    w_get(&mut o, 10); w_call(&mut o, F_B64_INV); w_set(&mut o, 10);
    w_get(&mut o, 7); w_i32c(&mut o, 0); o.push(0x48);
    w_get(&mut o, 8); w_i32c(&mut o, 0); o.push(0x48); o.push(0x72);
    o.push(0x04); o.push(0x40); o.push(0x0c); leb_u32(&mut o, 1); o.push(0x0b);
    // b0
    w_get(&mut o, 4); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 6); o.push(0x6a);
    w_get(&mut o, 7); w_i32c(&mut o, 2); o.push(0x74); w_get(&mut o, 8); w_i32c(&mut o, 4); o.push(0x76);
    o.push(0x72); w_store_i32_8(&mut o);
    w_get(&mut o, 6); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 6);
    // if v2 >= 0 -> b1
    w_get(&mut o, 9); w_i32c(&mut o, 0); o.push(0x4e);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 4); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 6); o.push(0x6a);
    w_get(&mut o, 8); w_i32c(&mut o, 15); o.push(0x71); w_i32c(&mut o, 4); o.push(0x74);
    w_get(&mut o, 9); w_i32c(&mut o, 2); o.push(0x76); o.push(0x72); w_store_i32_8(&mut o);
    w_get(&mut o, 6); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 6);
    w_get(&mut o, 10); w_i32c(&mut o, 0); o.push(0x4e);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 4); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 6); o.push(0x6a);
    w_get(&mut o, 9); w_i32c(&mut o, 3); o.push(0x71); w_i32c(&mut o, 6); o.push(0x74);
    w_get(&mut o, 10); o.push(0x72); w_store_i32_8(&mut o);
    w_get(&mut o, 6); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 6);
    o.push(0x0b);
    o.push(0x0b);
    w_get(&mut o, 5); w_i32c(&mut o, 4); o.push(0x6a); w_set(&mut o, 5);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 4); w_get(&mut o, 6); o.push(0xad); w_store_i64(&mut o);
    w_get(&mut o, 4); o.push(0xad); w_i64c(&mut o, 3); o.push(0x86); w_i64c(&mut o, 2); o.push(0x84);
    o
}

fn w_sha256_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param0；locals: 1 p,2 len,3 pad,4 padded_len,5 blocks,6 bi
    // 7..14 h0..h7, 15..22 a..h, 23 j, 24..30 临时
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 1);    w_get(&mut o, 1); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_get(&mut o, 2); w_i32c(&mut o, 72); o.push(0x6a); w_i32c(&mut o, 6); o.push(0x76);
    w_i32c(&mut o, 6); o.push(0x74); w_set(&mut o, 4);
    w_get(&mut o, 4); w_call(&mut o, F_ALLOC); w_set(&mut o, 3);
    // 清零
    w_i32c(&mut o, 0); w_set(&mut o, 23);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 23); w_get(&mut o, 4); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 3); w_get(&mut o, 23); o.push(0x6a); w_i32c(&mut o, 0); w_store_i32_8(&mut o);
    w_get(&mut o, 23); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 23);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    // 复制消息
    w_i32c(&mut o, 0); w_set(&mut o, 23);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 23); w_get(&mut o, 2); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 3); w_get(&mut o, 23); o.push(0x6a);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 23); o.push(0x6a);
    o.extend_from_slice(&[0x2d, 0x00, 0x00]);
    w_store_i32_8(&mut o);
    w_get(&mut o, 23); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 23);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    // 0x80 与位长度（大端）
    w_get(&mut o, 3); w_get(&mut o, 2); o.push(0x6a); w_i32c(&mut o, 128); w_store_i32_8(&mut o);
    w_get(&mut o, 2); w_i32c(&mut o, 3); o.push(0x74); w_set(&mut o, 24);
    w_get(&mut o, 3); w_get(&mut o, 4); o.push(0x6a); w_set(&mut o, 26);
    w_get(&mut o, 26); w_i32c(&mut o, 4); o.push(0x6b); w_get(&mut o, 24); w_i32c(&mut o, 24); o.push(0x76); w_store_i32_8(&mut o);
    w_get(&mut o, 26); w_i32c(&mut o, 3); o.push(0x6b); w_get(&mut o, 24); w_i32c(&mut o, 16); o.push(0x76); w_store_i32_8(&mut o);
    w_get(&mut o, 26); w_i32c(&mut o, 2); o.push(0x6b); w_get(&mut o, 24); w_i32c(&mut o, 8); o.push(0x76); w_store_i32_8(&mut o);
    w_get(&mut o, 26); w_i32c(&mut o, 1); o.push(0x6b); w_get(&mut o, 24); w_store_i32_8(&mut o);
    // 初始 h0..h7
    w_i32c(&mut o, 0x6a09e667u32 as i32); w_set(&mut o, 7);
    w_i32c(&mut o, 0xbb67ae85u32 as i32); w_set(&mut o, 8);
    w_i32c(&mut o, 0x3c6ef372u32 as i32); w_set(&mut o, 9);
    w_i32c(&mut o, 0xa54ff53au32 as i32); w_set(&mut o, 10);
    w_i32c(&mut o, 0x510e527fu32 as i32); w_set(&mut o, 11);
    w_i32c(&mut o, 0x9b05688cu32 as i32); w_set(&mut o, 12);
    w_i32c(&mut o, 0x1f83d9abu32 as i32); w_set(&mut o, 13);
    w_i32c(&mut o, 0x5be0cd19u32 as i32); w_set(&mut o, 14);
    w_get(&mut o, 4); w_i32c(&mut o, 6); o.push(0x76); w_set(&mut o, 5);
    w_i32c(&mut o, 0); w_set(&mut o, 6);
    // 外层块循环
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 6); w_get(&mut o, 5); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    // 16 个初始消息字
    w_i32c(&mut o, 0); w_set(&mut o, 23);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 23); w_i32c(&mut o, 16); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 3); w_get(&mut o, 6); w_i32c(&mut o, 6); o.push(0x74); o.push(0x6a);
    w_get(&mut o, 23); w_i32c(&mut o, 2); o.push(0x74); o.push(0x6a); w_set(&mut o, 26);
    w_get(&mut o, 26); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 24);
    w_get(&mut o, 26); w_i32c(&mut o, 1); o.push(0x6a); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 25);
    w_get(&mut o, 26); w_i32c(&mut o, 2); o.push(0x6a); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 28);
    w_get(&mut o, 26); w_i32c(&mut o, 3); o.push(0x6a); o.extend_from_slice(&[0x2d, 0x00, 0x00]); w_set(&mut o, 29);
    w_get(&mut o, 24); w_i32c(&mut o, 24); o.push(0x74);
    w_get(&mut o, 25); w_i32c(&mut o, 16); o.push(0x74); o.push(0x72);
    w_get(&mut o, 28); w_i32c(&mut o, 8); o.push(0x74); o.push(0x72);
    w_get(&mut o, 29); o.push(0x72); w_set(&mut o, 30);
    w_i32c(&mut o, SHA_SCHED); w_get(&mut o, 23); w_i32c(&mut o, 2); o.push(0x74); o.push(0x6a);
    w_get(&mut o, 30); w_store_i32(&mut o);
    w_get(&mut o, 23); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 23);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    // 消息扩展 16..63
    w_i32c(&mut o, 16); w_set(&mut o, 23);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 23); w_i32c(&mut o, 64); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    w_i32c(&mut o, SHA_SCHED); w_get(&mut o, 23); w_i32c(&mut o, 15); o.push(0x6b); w_i32c(&mut o, 2); o.push(0x74); o.push(0x6a);
    w_load_i32(&mut o); w_set(&mut o, 24);
    w_i32c(&mut o, SHA_SCHED); w_get(&mut o, 23); w_i32c(&mut o, 2); o.push(0x6b); w_i32c(&mut o, 2); o.push(0x74); o.push(0x6a);
    w_load_i32(&mut o); w_set(&mut o, 25);
    w_i32c(&mut o, SHA_SCHED); w_get(&mut o, 23); w_i32c(&mut o, 16); o.push(0x6b); w_i32c(&mut o, 2); o.push(0x74); o.push(0x6a);
    w_load_i32(&mut o); w_set(&mut o, 26);
    w_i32c(&mut o, SHA_SCHED); w_get(&mut o, 23); w_i32c(&mut o, 7); o.push(0x6b); w_i32c(&mut o, 2); o.push(0x74); o.push(0x6a);
    w_load_i32(&mut o); w_set(&mut o, 28);
    // sigma0(w15) -> 29
    w_get(&mut o, 24); w_i32c(&mut o, 7); o.push(0x78);
    w_get(&mut o, 24); w_i32c(&mut o, 18); o.push(0x78); o.push(0x73);
    w_get(&mut o, 24); w_i32c(&mut o, 3); o.push(0x76); o.push(0x73); w_set(&mut o, 29);
    // sigma1(w2) -> 30
    w_get(&mut o, 25); w_i32c(&mut o, 17); o.push(0x78);
    w_get(&mut o, 25); w_i32c(&mut o, 19); o.push(0x78); o.push(0x73);
    w_get(&mut o, 25); w_i32c(&mut o, 10); o.push(0x76); o.push(0x73); w_set(&mut o, 30);
    w_get(&mut o, 30); w_get(&mut o, 28); o.push(0x6a); w_get(&mut o, 29); o.push(0x6a);
    w_get(&mut o, 26); o.push(0x6a); w_set(&mut o, 30);
    w_i32c(&mut o, SHA_SCHED); w_get(&mut o, 23); w_i32c(&mut o, 2); o.push(0x74); o.push(0x6a);
    w_get(&mut o, 30); w_store_i32(&mut o);
    w_get(&mut o, 23); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 23);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    // 工作变量
    w_get(&mut o, 7); w_set(&mut o, 15);
    w_get(&mut o, 8); w_set(&mut o, 16);
    w_get(&mut o, 9); w_set(&mut o, 17);
    w_get(&mut o, 10); w_set(&mut o, 18);
    w_get(&mut o, 11); w_set(&mut o, 19);
    w_get(&mut o, 12); w_set(&mut o, 20);
    w_get(&mut o, 13); w_set(&mut o, 21);
    w_get(&mut o, 14); w_set(&mut o, 22);
    // 压缩循环
    w_i32c(&mut o, 0); w_set(&mut o, 23);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 23); w_i32c(&mut o, 64); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 19); w_i32c(&mut o, 6); o.push(0x78);
    w_get(&mut o, 19); w_i32c(&mut o, 11); o.push(0x78); o.push(0x73);
    w_get(&mut o, 19); w_i32c(&mut o, 25); o.push(0x78); o.push(0x73); w_set(&mut o, 24);
    w_get(&mut o, 19); w_get(&mut o, 20); o.push(0x71);
    w_get(&mut o, 19); w_i32c(&mut o, -1); o.push(0x73); w_get(&mut o, 21); o.push(0x71);
    o.push(0x73); w_set(&mut o, 25);
    w_get(&mut o, 22); w_get(&mut o, 24); o.push(0x6a); w_get(&mut o, 25); o.push(0x6a);
    w_i32c(&mut o, SHA_K); w_get(&mut o, 23); w_i32c(&mut o, 2); o.push(0x74); o.push(0x6a);
    w_load_i32(&mut o); o.push(0x6a);
    w_i32c(&mut o, SHA_SCHED); w_get(&mut o, 23); w_i32c(&mut o, 2); o.push(0x74); o.push(0x6a);
    w_load_i32(&mut o); o.push(0x6a); w_set(&mut o, 26);
    w_get(&mut o, 15); w_i32c(&mut o, 2); o.push(0x78);
    w_get(&mut o, 15); w_i32c(&mut o, 13); o.push(0x78); o.push(0x73);
    w_get(&mut o, 15); w_i32c(&mut o, 22); o.push(0x78); o.push(0x73); w_set(&mut o, 24);
    w_get(&mut o, 15); w_get(&mut o, 16); o.push(0x71);
    w_get(&mut o, 15); w_get(&mut o, 17); o.push(0x71); o.push(0x73);
    w_get(&mut o, 16); w_get(&mut o, 17); o.push(0x71); o.push(0x73); w_set(&mut o, 25);
    w_get(&mut o, 24); w_get(&mut o, 25); o.push(0x6a); w_set(&mut o, 24);
    w_get(&mut o, 21); w_set(&mut o, 22);
    w_get(&mut o, 20); w_set(&mut o, 21);
    w_get(&mut o, 19); w_set(&mut o, 20);
    w_get(&mut o, 18); w_get(&mut o, 26); o.push(0x6a); w_set(&mut o, 19);
    w_get(&mut o, 17); w_set(&mut o, 18);
    w_get(&mut o, 16); w_set(&mut o, 17);
    w_get(&mut o, 15); w_set(&mut o, 16);
    w_get(&mut o, 26); w_get(&mut o, 24); o.push(0x6a); w_set(&mut o, 15);
    w_get(&mut o, 23); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 23);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 7); w_get(&mut o, 15); o.push(0x6a); w_set(&mut o, 7);
    w_get(&mut o, 8); w_get(&mut o, 16); o.push(0x6a); w_set(&mut o, 8);
    w_get(&mut o, 9); w_get(&mut o, 17); o.push(0x6a); w_set(&mut o, 9);
    w_get(&mut o, 10); w_get(&mut o, 18); o.push(0x6a); w_set(&mut o, 10);
    w_get(&mut o, 11); w_get(&mut o, 19); o.push(0x6a); w_set(&mut o, 11);
    w_get(&mut o, 12); w_get(&mut o, 20); o.push(0x6a); w_set(&mut o, 12);
    w_get(&mut o, 13); w_get(&mut o, 21); o.push(0x6a); w_set(&mut o, 13);
    w_get(&mut o, 14); w_get(&mut o, 22); o.push(0x6a); w_set(&mut o, 14);
    w_get(&mut o, 6); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 6);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    // 摘要字节与十六进制输出
    w_i32c(&mut o, SHA_STATE); w_get(&mut o, 7); w_store_i32(&mut o);
    w_i32c(&mut o, SHA_STATE + 4); w_get(&mut o, 8); w_store_i32(&mut o);
    w_i32c(&mut o, SHA_STATE + 8); w_get(&mut o, 9); w_store_i32(&mut o);
    w_i32c(&mut o, SHA_STATE + 12); w_get(&mut o, 10); w_store_i32(&mut o);
    w_i32c(&mut o, SHA_STATE + 16); w_get(&mut o, 11); w_store_i32(&mut o);
    w_i32c(&mut o, SHA_STATE + 20); w_get(&mut o, 12); w_store_i32(&mut o);
    w_i32c(&mut o, SHA_STATE + 24); w_get(&mut o, 13); w_store_i32(&mut o);
    w_i32c(&mut o, SHA_STATE + 28); w_get(&mut o, 14); w_store_i32(&mut o);
    w_i32c(&mut o, 40); w_call(&mut o, F_ALLOC); w_set(&mut o, 27);
    w_get(&mut o, 27); w_i64c(&mut o, 32); w_store_i64(&mut o);
    w_i32c(&mut o, 0); w_set(&mut o, 23);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 23); w_i32c(&mut o, 8); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    w_i32c(&mut o, SHA_STATE); w_get(&mut o, 23); w_i32c(&mut o, 2); o.push(0x74); o.push(0x6a);
    w_load_i32(&mut o); w_set(&mut o, 24);
    w_get(&mut o, 27); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 23); w_i32c(&mut o, 2); o.push(0x74); o.push(0x6a);
    w_set(&mut o, 28);
    w_get(&mut o, 28); w_get(&mut o, 24); w_i32c(&mut o, 24); o.push(0x76); w_store_i32_8(&mut o);
    w_get(&mut o, 28); w_i32c(&mut o, 1); o.push(0x6a); w_get(&mut o, 24); w_i32c(&mut o, 16); o.push(0x76); w_store_i32_8(&mut o);
    w_get(&mut o, 28); w_i32c(&mut o, 2); o.push(0x6a); w_get(&mut o, 24); w_i32c(&mut o, 8); o.push(0x76); w_store_i32_8(&mut o);
    w_get(&mut o, 28); w_i32c(&mut o, 3); o.push(0x6a); w_get(&mut o, 24); w_store_i32_8(&mut o);
    w_get(&mut o, 23); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 23);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 27); o.push(0xad); w_i64c(&mut o, 3); o.push(0x86); w_i64c(&mut o, 2); o.push(0x84);
    w_call(&mut o, F_HEX_ENCODE);
    o
}

fn w_bytes_from_str_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param0；locals 1 p,2 len,3 cap,4 data,5 obj,6 i
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_get(&mut o, 2); w_i32c(&mut o, 8); o.push(0x6a); w_set(&mut o, 3);
    w_get(&mut o, 3); w_call(&mut o, F_ALLOC); w_set(&mut o, 4);
    w_i32c(&mut o, 0); w_set(&mut o, 6);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 6); w_get(&mut o, 2); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 4); w_get(&mut o, 6); o.push(0x6a);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 6); o.push(0x6a);
    o.extend_from_slice(&[0x2d, 0x00, 0x00]);
    w_store_i32_8(&mut o);
    w_get(&mut o, 6); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 6);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_i32c(&mut o, 24); w_call(&mut o, F_ALLOC); w_set(&mut o, 5);
    w_get(&mut o, 5); w_get(&mut o, 2); o.push(0xad); w_store_i64(&mut o);
    w_get(&mut o, 5); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 3); o.push(0xad); w_store_i64(&mut o);
    w_get(&mut o, 5); w_i32c(&mut o, 16); o.push(0x6a); w_get(&mut o, 4); o.push(0xad); w_store_i64(&mut o);
    w_get(&mut o, 5); o.push(0xad); w_i64c(&mut o, 3); o.push(0x86); w_i64c(&mut o, 3); o.push(0x84);
    o
}

fn w_bytes_to_str_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param0；locals 1 obj,2 len,3 data,4 obj2,5 i
    w_get(&mut o, 0); w_untag_i64(&mut o); o.push(0xa7); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_get(&mut o, 1); w_i32c(&mut o, 16); o.push(0x6a); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 3);
    w_get(&mut o, 2); w_i32c(&mut o, 8); o.push(0x6a); w_call(&mut o, F_ALLOC); w_set(&mut o, 4);
    w_get(&mut o, 4); w_get(&mut o, 2); o.push(0xad); w_store_i64(&mut o);
    w_i32c(&mut o, 0); w_set(&mut o, 5);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 5); w_get(&mut o, 2); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 4); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 5); o.push(0x6a);
    w_get(&mut o, 3); w_get(&mut o, 5); o.push(0x6a);
    o.extend_from_slice(&[0x2d, 0x00, 0x00]);
    w_store_i32_8(&mut o);
    w_get(&mut o, 5); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 5);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 4); o.push(0xad); w_i64c(&mut o, 3); o.push(0x86); w_i64c(&mut o, 2); o.push(0x84);
    o
}

fn w_bytes_get_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=bytes,1=idx；locals 2 obj,3 idx i64,4 len i64,5 data
    w_get(&mut o, 0); w_untag_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_get(&mut o, 1); w_untag_i64(&mut o); w_set(&mut o, 3);
    w_get(&mut o, 2); w_load_i64(&mut o); w_set(&mut o, 4);
    w_get(&mut o, 3); w_i64c(&mut o, 0); o.push(0x53);
    w_get(&mut o, 3); w_get(&mut o, 4); o.push(0x59); o.push(0x72);
    o.push(0x04); o.push(0x40); w_i64c(&mut o, TAG_UNIT); o.push(0x0f); o.push(0x0b);
    w_get(&mut o, 2); w_i32c(&mut o, 16); o.push(0x6a); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 5);
    w_get(&mut o, 5); w_get(&mut o, 3); o.push(0xa7); o.push(0x6a);
    o.extend_from_slice(&[0x2d, 0x00, 0x00]);
    o.push(0xad); w_tag_int(&mut o);
    o
}

fn w_bytes_set_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=bytes,1=idx,2=val；locals 3 obj,4 idx i64,5 len i64,6 data
    w_get(&mut o, 0); w_untag_i64(&mut o); o.push(0xa7); w_set(&mut o, 3);
    w_get(&mut o, 1); w_untag_i64(&mut o); w_set(&mut o, 4);
    w_get(&mut o, 3); w_load_i64(&mut o); w_set(&mut o, 5);
    w_get(&mut o, 4); w_i64c(&mut o, 0); o.push(0x53);
    w_get(&mut o, 4); w_get(&mut o, 5); o.push(0x59); o.push(0x72);
    o.push(0x04); o.push(0x40); w_i64c(&mut o, TAG_UNIT); o.push(0x0f); o.push(0x0b);
    w_get(&mut o, 3); w_i32c(&mut o, 16); o.push(0x6a); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 6);
    w_get(&mut o, 6); w_get(&mut o, 4); o.push(0xa7); o.push(0x6a);
    w_get(&mut o, 2); w_untag_i64(&mut o); o.push(0xa7); w_store_i32_8(&mut o);
    w_i64c(&mut o, TAG_UNIT);
    o
}

fn w_bytes_push_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=bytes,1=val；locals 2 obj,3 len i64,4 cap i64,5 data,6 newcap i64,7 newdata,8 i
    w_get(&mut o, 0); w_untag_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_get(&mut o, 2); w_load_i64(&mut o); w_set(&mut o, 3);
    w_get(&mut o, 2); w_i32c(&mut o, 8); o.push(0x6a); w_load_i64(&mut o); w_set(&mut o, 4);
    w_get(&mut o, 3); w_get(&mut o, 4); o.push(0x59);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 4); w_i64c(&mut o, 2); o.push(0x7e); w_i64c(&mut o, 8); o.push(0x7c); w_set(&mut o, 6);
    w_get(&mut o, 6); o.push(0xa7); w_call(&mut o, F_ALLOC); w_set(&mut o, 7);
    w_get(&mut o, 2); w_i32c(&mut o, 16); o.push(0x6a); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 5);
    w_i32c(&mut o, 0); w_set(&mut o, 8);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 8); o.push(0xad); w_get(&mut o, 3); o.push(0x59); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 7); w_get(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 5); w_get(&mut o, 8); o.push(0x6a); o.extend_from_slice(&[0x2d, 0x00, 0x00]);
    w_store_i32_8(&mut o);
    w_get(&mut o, 8); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 8);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_get(&mut o, 2); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 6); w_store_i64(&mut o);
    w_get(&mut o, 2); w_i32c(&mut o, 16); o.push(0x6a); w_get(&mut o, 7); o.push(0xad); w_store_i64(&mut o);
    w_get(&mut o, 7); w_set(&mut o, 5);
    o.push(0x05);
    w_get(&mut o, 2); w_i32c(&mut o, 16); o.push(0x6a); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 5);
    o.push(0x0b);
    w_get(&mut o, 5); w_get(&mut o, 3); o.push(0xa7); o.push(0x6a);
    w_get(&mut o, 1); w_untag_i64(&mut o); o.push(0xa7); w_store_i32_8(&mut o);
    w_get(&mut o, 2); w_get(&mut o, 3); w_i64c(&mut o, 1); o.push(0x7c); w_store_i64(&mut o);
    w_i64c(&mut o, TAG_UNIT);
    o
}

fn w_bytes_slice_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=bytes,1=start,2=end；locals 3 obj,4 start i64,5 end i64,6 len i64,7 data,8 newlen,9 obj2,10 data2,11 i
    w_get(&mut o, 0); w_untag_i64(&mut o); o.push(0xa7); w_set(&mut o, 3);
    w_get(&mut o, 1); w_untag_i64(&mut o); w_set(&mut o, 4);
    w_get(&mut o, 2); w_untag_i64(&mut o); w_set(&mut o, 5);
    w_get(&mut o, 3); w_load_i64(&mut o); w_set(&mut o, 6);
    w_get(&mut o, 4); w_i64c(&mut o, 0); o.push(0x53);
    o.push(0x04); o.push(0x40); w_i64c(&mut o, 0); w_set(&mut o, 4); o.push(0x0b);
    w_get(&mut o, 5); w_get(&mut o, 6); o.push(0x55);
    o.push(0x04); o.push(0x40); w_get(&mut o, 6); w_set(&mut o, 5); o.push(0x0b);
    w_get(&mut o, 5); w_get(&mut o, 4); o.push(0x53);
    o.push(0x04); o.push(0x40); w_get(&mut o, 4); w_set(&mut o, 5); o.push(0x0b);
    w_get(&mut o, 5); w_get(&mut o, 4); o.push(0x7d); o.push(0xa7); w_set(&mut o, 8);
    w_get(&mut o, 3); w_i32c(&mut o, 16); o.push(0x6a); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 7);
    w_get(&mut o, 8); w_i32c(&mut o, 8); o.push(0x6a); w_call(&mut o, F_ALLOC); w_set(&mut o, 10);
    w_i32c(&mut o, 0); w_set(&mut o, 11);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 11); w_get(&mut o, 8); o.push(0x4e); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 10); w_get(&mut o, 11); o.push(0x6a);
    w_get(&mut o, 7); w_get(&mut o, 4); o.push(0xa7); o.push(0x6a); w_get(&mut o, 11); o.push(0x6a);
    o.extend_from_slice(&[0x2d, 0x00, 0x00]);
    w_store_i32_8(&mut o);
    w_get(&mut o, 11); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 11);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_i32c(&mut o, 24); w_call(&mut o, F_ALLOC); w_set(&mut o, 9);
    w_get(&mut o, 9); w_get(&mut o, 8); o.push(0xad); w_store_i64(&mut o);
    w_get(&mut o, 9); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 8); w_i32c(&mut o, 8); o.push(0x6a); o.push(0xad); w_store_i64(&mut o);
    w_get(&mut o, 9); w_i32c(&mut o, 16); o.push(0x6a); w_get(&mut o, 10); o.push(0xad); w_store_i64(&mut o);
    w_get(&mut o, 9); o.push(0xad); w_i64c(&mut o, 3); o.push(0x86); w_i64c(&mut o, 3); o.push(0x84);
    o
}

fn w_bytes_concat_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0,1；locals 2 obj1,3 obj2,4 data1,5 data2,6 len1 i64,7 len2 i64,8 newlen i64,9 obj,10 data,11 i
    w_get(&mut o, 0); w_untag_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_get(&mut o, 1); w_untag_i64(&mut o); o.push(0xa7); w_set(&mut o, 3);
    w_get(&mut o, 2); w_load_i64(&mut o); w_set(&mut o, 6);
    w_get(&mut o, 3); w_load_i64(&mut o); w_set(&mut o, 7);
    w_get(&mut o, 2); w_i32c(&mut o, 16); o.push(0x6a); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 4);
    w_get(&mut o, 3); w_i32c(&mut o, 16); o.push(0x6a); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 5);
    w_get(&mut o, 6); w_get(&mut o, 7); o.push(0x7c); w_set(&mut o, 8);
    w_get(&mut o, 8); o.push(0xa7); w_i32c(&mut o, 8); o.push(0x6a); w_call(&mut o, F_ALLOC); w_set(&mut o, 10);
    w_i32c(&mut o, 0); w_set(&mut o, 11);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 11); o.push(0xad); w_get(&mut o, 6); o.push(0x59); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 10); w_get(&mut o, 11); o.push(0x6a);
    w_get(&mut o, 4); w_get(&mut o, 11); o.push(0x6a); o.extend_from_slice(&[0x2d, 0x00, 0x00]);
    w_store_i32_8(&mut o);
    w_get(&mut o, 11); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 11);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_i32c(&mut o, 0); w_set(&mut o, 11);
    o.push(0x02); o.push(0x40); o.push(0x03); o.push(0x40);
    w_get(&mut o, 11); o.push(0xad); w_get(&mut o, 7); o.push(0x59); o.push(0x0d); leb_u32(&mut o, 1);
    w_get(&mut o, 10); w_get(&mut o, 6); o.push(0xa7); o.push(0x6a); w_get(&mut o, 11); o.push(0x6a);
    w_get(&mut o, 5); w_get(&mut o, 11); o.push(0x6a); o.extend_from_slice(&[0x2d, 0x00, 0x00]);
    w_store_i32_8(&mut o);
    w_get(&mut o, 11); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 11);
    o.push(0x0c); leb_u32(&mut o, 0);
    o.push(0x0b); o.push(0x0b);
    w_i32c(&mut o, 24); w_call(&mut o, F_ALLOC); w_set(&mut o, 9);
    w_get(&mut o, 9); w_get(&mut o, 8); w_store_i64(&mut o);
    w_get(&mut o, 9); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 8); w_i64c(&mut o, 8); o.push(0x7c); w_store_i64(&mut o);
    w_get(&mut o, 9); w_i32c(&mut o, 16); o.push(0x6a); w_get(&mut o, 10); o.push(0xad); w_store_i64(&mut o);
    w_get(&mut o, 9); o.push(0xad); w_i64c(&mut o, 3); o.push(0x86); w_i64c(&mut o, 3); o.push(0x84);
    o
}

fn w_push_any_body() -> Vec<u8> {
    let mut o = Vec::new();
    w_get(&mut o, 0); w_i64c(&mut o, 7); o.push(0x83); w_i64c(&mut o, 3); o.push(0x51);
    o.push(0x04); o.push(0x40);
    w_get(&mut o, 0); w_get(&mut o, 1); w_call(&mut o, F_BYTES_PUSH); o.push(0x0f);
    o.push(0x0b);
    w_get(&mut o, 0); w_get(&mut o, 1); w_call(&mut o, F_LIST_PUSH);
    o
}

// ───────────────────────────── WASM-3 字符串与数学运行时 ─────────────────────────────

fn w_str_alloc_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=src ptr i32, 1=len i64；locals 2=obj i32, 3=i i32
    w_get(&mut o, 1); o.push(0xa7); w_i32c(&mut o, 8); o.push(0x6a);
    w_call(&mut o, F_ALLOC); w_set(&mut o, 2);
    w_get(&mut o, 2); w_get(&mut o, 1); w_store_i64(&mut o);
    w_i32c(&mut o, 0); w_set(&mut o, 3);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 3); o.push(0xad); w_get(&mut o, 1); o.push(0x59); w_br_if(&mut o, 1);
    w_get(&mut o, 2); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 3); o.push(0x6a);
    w_get(&mut o, 0); w_get(&mut o, 3); o.push(0x6a); w_load8_u(&mut o);
    w_store_i32_8(&mut o);
    w_get(&mut o, 3); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 3);
    w_br(&mut o, 0);
    w_end(&mut o); w_end(&mut o);
    w_get(&mut o, 2); o.push(0xad); w_i64c(&mut o, 3); o.push(0x86); w_i64c(&mut o, 2); o.push(0x84);
    o
}

fn w_str_find_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=s, 1=sub；locals 2=p_s,3=len_s,4=p_sub,5=len_sub,6=i,7=j,8=found,9=max
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 2);
    w_get(&mut o, 2); w_load_i64(&mut o); w_set(&mut o, 3);
    w_get(&mut o, 1); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 4);
    w_get(&mut o, 4); w_load_i64(&mut o); w_set(&mut o, 5);
    w_get(&mut o, 5); w_get(&mut o, 3); o.push(0x55);
    w_if(&mut o);
    w_i64c(&mut o, -1); w_tag_int(&mut o); o.push(0x0f);
    w_end(&mut o);
    w_get(&mut o, 5); w_i64c(&mut o, 0); o.push(0x51);
    w_if(&mut o);
    w_i64c(&mut o, 0); w_tag_int(&mut o); o.push(0x0f);
    w_end(&mut o);
    w_get(&mut o, 3); w_get(&mut o, 5); o.push(0x7d); w_set(&mut o, 9);
    w_i64c(&mut o, 0); w_set(&mut o, 6);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 6); w_get(&mut o, 9); o.push(0x55); w_br_if(&mut o, 1);
    w_i32c(&mut o, 1); w_set(&mut o, 8);
    w_i64c(&mut o, 0); w_set(&mut o, 7);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 7); w_get(&mut o, 5); o.push(0x59); w_br_if(&mut o, 1);
    w_get(&mut o, 2); w_i32c(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 6); o.push(0xa7); o.push(0x6a);
    w_get(&mut o, 7); o.push(0xa7); o.push(0x6a);
    w_load8_u(&mut o);
    w_get(&mut o, 4); w_i32c(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 7); o.push(0xa7); o.push(0x6a);
    w_load8_u(&mut o);
    o.push(0x47);
    w_if(&mut o);
    w_i32c(&mut o, 0); w_set(&mut o, 8);
    w_end(&mut o);
    w_get(&mut o, 8); o.push(0x45); w_br_if(&mut o, 1);
    w_get(&mut o, 7); w_i64c(&mut o, 1); o.push(0x7c); w_set(&mut o, 7);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 8);
    w_if(&mut o);
    w_get(&mut o, 6); w_tag_int(&mut o); o.push(0x0f);
    w_end(&mut o);
    w_get(&mut o, 6); w_i64c(&mut o, 1); o.push(0x7c); w_set(&mut o, 6);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_i64c(&mut o, -1); w_tag_int(&mut o);
    o
}

fn w_str_contains_body() -> Vec<u8> {
    let mut o = Vec::new();
    w_get(&mut o, 0); w_get(&mut o, 1); w_call(&mut o, F_STR_FIND);
    w_untag_i64(&mut o); w_i64c(&mut o, 0); o.push(0x59);
    w_tag_bool(&mut o);
    o
}

fn w_str_starts_body() -> Vec<u8> {
    let mut o = Vec::new();
    w_get(&mut o, 0); w_get(&mut o, 1); w_call(&mut o, F_STR_FIND);
    w_i64c(&mut o, 0); o.push(0x51);
    w_tag_bool(&mut o);
    o
}

fn w_str_ends_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0,1；locals 2=p_s,3=len_s,4=p_sub,5=len_sub,6=start,7=j
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 2);
    w_get(&mut o, 2); w_load_i64(&mut o); w_set(&mut o, 3);
    w_get(&mut o, 1); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 4);
    w_get(&mut o, 4); w_load_i64(&mut o); w_set(&mut o, 5);
    w_get(&mut o, 5); w_get(&mut o, 3); o.push(0x55);
    w_if(&mut o);
    w_i64c(&mut o, TAG_BOOL); o.push(0x0f);
    w_end(&mut o);
    w_get(&mut o, 3); w_get(&mut o, 5); o.push(0x7d); w_set(&mut o, 6);
    w_i64c(&mut o, 0); w_set(&mut o, 7);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 7); w_get(&mut o, 5); o.push(0x59); w_br_if(&mut o, 1);
    w_get(&mut o, 2); w_i32c(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 6); o.push(0xa7); o.push(0x6a);
    w_get(&mut o, 7); o.push(0xa7); o.push(0x6a);
    w_load8_u(&mut o);
    w_get(&mut o, 4); w_i32c(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 7); o.push(0xa7); o.push(0x6a);
    w_load8_u(&mut o);
    o.push(0x47);
    w_if(&mut o);
    w_i64c(&mut o, TAG_BOOL); o.push(0x0f);
    w_end(&mut o);
    w_get(&mut o, 7); w_i64c(&mut o, 1); o.push(0x7c); w_set(&mut o, 7);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_i64c(&mut o, (1 << 3) | TAG_BOOL);
    o
}

fn w_str_slice_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=s,1=start,2=end；locals 3=p i32,4=charlen,5=start,6=end,7=byte_end,8=byte_start,9=count,10=src i32
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 3);
    w_get(&mut o, 0); w_call(&mut o, F_STR_CHAR_LEN); w_untag_i64(&mut o); w_set(&mut o, 4);
    w_get(&mut o, 1); w_untag_i64(&mut o); w_set(&mut o, 5);
    w_get(&mut o, 2); w_untag_i64(&mut o); w_set(&mut o, 6);
    w_get(&mut o, 5); w_i64c(&mut o, 0); o.push(0x53);
    w_if(&mut o); w_i64c(&mut o, 0); w_set(&mut o, 5); w_end(&mut o);
    w_get(&mut o, 6); w_get(&mut o, 4); o.push(0x55);
    w_if(&mut o); w_get(&mut o, 4); w_set(&mut o, 6); w_end(&mut o);
    w_get(&mut o, 6); w_get(&mut o, 5); o.push(0x53);
    w_if(&mut o); w_get(&mut o, 5); w_set(&mut o, 6); w_end(&mut o);
    w_i64c(&mut o, 0); w_set(&mut o, 7);
    w_i64c(&mut o, 0); w_set(&mut o, 9);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 9); w_get(&mut o, 5); o.push(0x59); w_br_if(&mut o, 1);
    w_get(&mut o, 3); w_i32c(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 7); o.push(0xa7); o.push(0x6a); w_load8_u(&mut o);
    w_call(&mut o, F_UTF8_SEQ_LEN); o.push(0xad);
    w_get(&mut o, 7); o.push(0x7c); w_set(&mut o, 7);
    w_get(&mut o, 9); w_i64c(&mut o, 1); o.push(0x7c); w_set(&mut o, 9);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 7); w_set(&mut o, 8);
    w_get(&mut o, 5); w_set(&mut o, 9);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 9); w_get(&mut o, 6); o.push(0x59); w_br_if(&mut o, 1);
    w_get(&mut o, 3); w_i32c(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 7); o.push(0xa7); o.push(0x6a); w_load8_u(&mut o);
    w_call(&mut o, F_UTF8_SEQ_LEN); o.push(0xad);
    w_get(&mut o, 7); o.push(0x7c); w_set(&mut o, 7);
    w_get(&mut o, 9); w_i64c(&mut o, 1); o.push(0x7c); w_set(&mut o, 9);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 3); w_i32c(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 8); o.push(0xa7); o.push(0x6a); w_set(&mut o, 10);
    w_get(&mut o, 10);
    w_get(&mut o, 7); w_get(&mut o, 8); o.push(0x7d);
    w_call(&mut o, F_STR_ALLOC);
    o
}

fn w_str_upper_body() -> Vec<u8> {
    w_str_case_body(true)
}

fn w_str_lower_body() -> Vec<u8> {
    w_str_case_body(false)
}

fn w_str_case_body(upper: bool) -> Vec<u8> {
    let mut o = Vec::new();
    // param 0；locals 1=p,2=len,3=obj,4=i,5=b
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); w_set(&mut o, 2);
    w_get(&mut o, 2); o.push(0xa7); w_i32c(&mut o, 8); o.push(0x6a);
    w_call(&mut o, F_ALLOC); w_set(&mut o, 3);
    w_get(&mut o, 3); w_get(&mut o, 2); w_store_i64(&mut o);
    w_i32c(&mut o, 0); w_set(&mut o, 4);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 4); o.push(0xad); w_get(&mut o, 2); o.push(0x59); w_br_if(&mut o, 1);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 4); o.push(0x6a); w_load8_u(&mut o); w_set(&mut o, 5);
    let (lo, hi, delta) = if upper { (97, 122, -32) } else { (65, 90, 32) };
    w_get(&mut o, 5); w_i32c(&mut o, lo); o.push(0x4e);
    w_get(&mut o, 5); w_i32c(&mut o, hi); o.push(0x4c);
    o.push(0x71);
    w_if(&mut o);
    w_get(&mut o, 5); w_i32c(&mut o, delta); o.push(0x6a); w_set(&mut o, 5);
    w_end(&mut o);
    w_get(&mut o, 3); w_i32c(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 4); o.push(0x6a); w_get(&mut o, 5); w_store_i32_8(&mut o);
    w_get(&mut o, 4); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 4);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 3); o.push(0xad); w_i64c(&mut o, 3); o.push(0x86); w_i64c(&mut o, 2); o.push(0x84);
    o
}

fn w_str_trim_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param 0；locals 1=p,2=len,3=start,4=end
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); w_set(&mut o, 2);
    w_i64c(&mut o, 0); w_set(&mut o, 3);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 3); w_get(&mut o, 2); o.push(0x59); w_br_if(&mut o, 1);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 3); o.push(0xa7); o.push(0x6a); w_load8_u(&mut o);
    w_i32c(&mut o, 32); o.push(0x4a); w_br_if(&mut o, 1);
    w_get(&mut o, 3); w_i64c(&mut o, 1); o.push(0x7c); w_set(&mut o, 3);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 2); w_set(&mut o, 4);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 4); w_get(&mut o, 3); o.push(0x57); w_br_if(&mut o, 1);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 4); w_i64c(&mut o, 1); o.push(0x7d); o.push(0xa7); o.push(0x6a);
    w_load8_u(&mut o); w_i32c(&mut o, 32); o.push(0x4a); w_br_if(&mut o, 1);
    w_get(&mut o, 4); w_i64c(&mut o, 1); o.push(0x7d); w_set(&mut o, 4);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 0); w_get(&mut o, 3); w_tag_int(&mut o);
    w_get(&mut o, 4); w_tag_int(&mut o); w_call(&mut o, F_STR_SLICE_BYTES);
    o
}

fn w_str_chars_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param 0；locals 1=p,2=len,3=list,4=i,5=one,6=seq
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); w_set(&mut o, 2);
    w_i64c(&mut o, 0); w_call(&mut o, F_LIST_NEW); w_set(&mut o, 3);
    w_i64c(&mut o, 0); w_set(&mut o, 4);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 4); w_get(&mut o, 2); o.push(0x59); w_br_if(&mut o, 1);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 4); o.push(0xa7); o.push(0x6a); w_load8_u(&mut o);
    w_call(&mut o, F_UTF8_SEQ_LEN); w_set(&mut o, 6);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 4); o.push(0xa7); o.push(0x6a);
    w_get(&mut o, 6); o.push(0xad); w_call(&mut o, F_STR_ALLOC); w_set(&mut o, 5);
    w_get(&mut o, 3); w_get(&mut o, 5); w_call(&mut o, F_LIST_PUSH); o.push(0x1a);
    w_get(&mut o, 4); w_get(&mut o, 6); o.push(0xad); o.push(0x7c); w_set(&mut o, 4);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 3);
    o
}

fn w_str_ord_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param 0；locals 1=p,2=len,3=b0,4=b1,5=b2,6=b3,7=scalar
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); w_set(&mut o, 2);
    w_get(&mut o, 2); w_i64c(&mut o, 0); o.push(0x51);
    w_if(&mut o); w_i64c(&mut o, 0); o.push(0x0f); w_end(&mut o);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_load8_u(&mut o); w_set(&mut o, 3);
    w_get(&mut o, 3); w_i32c(&mut o, 0x80); o.push(0x48);
    w_if(&mut o);
    w_get(&mut o, 3); o.push(0xad); w_set(&mut o, 7);
    w_else(&mut o);
    w_get(&mut o, 3); w_i32c(&mut o, 0xE0); o.push(0x48);
    w_if(&mut o);
    w_get(&mut o, 1); w_i32c(&mut o, 9); o.push(0x6a); w_load8_u(&mut o); w_set(&mut o, 4);
    w_get(&mut o, 3); w_i32c(&mut o, 0x1F); o.push(0x71); w_i32c(&mut o, 6); o.push(0x74);
    w_get(&mut o, 4); w_i32c(&mut o, 0x3F); o.push(0x71); o.push(0x72);
    o.push(0xad); w_set(&mut o, 7);
    w_else(&mut o);
    w_get(&mut o, 1); w_i32c(&mut o, 9); o.push(0x6a); w_load8_u(&mut o); w_set(&mut o, 4);
    w_get(&mut o, 1); w_i32c(&mut o, 10); o.push(0x6a); w_load8_u(&mut o); w_set(&mut o, 5);
    w_get(&mut o, 3); w_i32c(&mut o, 0xF0); o.push(0x48);
    w_if(&mut o);
    w_get(&mut o, 3); w_i32c(&mut o, 0x0F); o.push(0x71); w_i32c(&mut o, 12); o.push(0x74);
    w_get(&mut o, 4); w_i32c(&mut o, 0x3F); o.push(0x71); w_i32c(&mut o, 6); o.push(0x74); o.push(0x72);
    w_get(&mut o, 5); w_i32c(&mut o, 0x3F); o.push(0x71); o.push(0x72);
    o.push(0xad); w_set(&mut o, 7);
    w_else(&mut o);
    w_get(&mut o, 1); w_i32c(&mut o, 11); o.push(0x6a); w_load8_u(&mut o); w_set(&mut o, 6);
    w_get(&mut o, 3); w_i32c(&mut o, 0x07); o.push(0x71); w_i32c(&mut o, 18); o.push(0x74);
    w_get(&mut o, 4); w_i32c(&mut o, 0x3F); o.push(0x71); w_i32c(&mut o, 12); o.push(0x74); o.push(0x72);
    w_get(&mut o, 5); w_i32c(&mut o, 0x3F); o.push(0x71); w_i32c(&mut o, 6); o.push(0x74); o.push(0x72);
    w_get(&mut o, 6); w_i32c(&mut o, 0x3F); o.push(0x71); o.push(0x72);
    o.push(0xad); w_set(&mut o, 7);
    w_end(&mut o);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 7); w_tag_int(&mut o);
    o
}

fn w_str_chr_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param 0=scalar；locals 1=obj i32,2=scalar i64,3=len i64,4=p i32
    w_get(&mut o, 0); w_untag_i64(&mut o); w_set(&mut o, 2);
    w_get(&mut o, 2); w_i64c(&mut o, 0x7F); o.push(0x57);
    w_if(&mut o);
    w_i64c(&mut o, 1); w_set(&mut o, 3);
    w_else(&mut o);
    w_get(&mut o, 2); w_i64c(&mut o, 0x7FF); o.push(0x57);
    w_if(&mut o);
    w_i64c(&mut o, 2); w_set(&mut o, 3);
    w_else(&mut o);
    w_get(&mut o, 2); w_i64c(&mut o, 0xFFFF); o.push(0x57);
    w_if(&mut o);
    w_i64c(&mut o, 3); w_set(&mut o, 3);
    w_else(&mut o);
    w_i64c(&mut o, 4); w_set(&mut o, 3);
    w_end(&mut o);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 3); o.push(0xa7); w_i32c(&mut o, 8); o.push(0x6a);
    w_call(&mut o, F_ALLOC); w_set(&mut o, 1);
    w_get(&mut o, 1); w_get(&mut o, 3); w_store_i64(&mut o);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_set(&mut o, 4);
    w_get(&mut o, 3); w_i64c(&mut o, 1); o.push(0x51);
    w_if(&mut o);
    w_get(&mut o, 4); w_get(&mut o, 2); o.push(0xa7); w_store_i32_8(&mut o);
    w_else(&mut o);
    w_get(&mut o, 3); w_i64c(&mut o, 2); o.push(0x51);
    w_if(&mut o);
    w_get(&mut o, 4); w_get(&mut o, 2); w_i64c(&mut o, 6); o.push(0x88);
    w_i64c(&mut o, 0xC0); o.push(0x84); o.push(0xa7); w_store_i32_8(&mut o);
    w_get(&mut o, 4); w_i32c(&mut o, 1); o.push(0x6a);
    w_get(&mut o, 2); w_i64c(&mut o, 0x3F); o.push(0x83); w_i64c(&mut o, 0x80); o.push(0x84);
    o.push(0xa7); w_store_i32_8(&mut o);
    w_else(&mut o);
    w_get(&mut o, 3); w_i64c(&mut o, 3); o.push(0x51);
    w_if(&mut o);
    w_get(&mut o, 4); w_get(&mut o, 2); w_i64c(&mut o, 12); o.push(0x88);
    w_i64c(&mut o, 0xE0); o.push(0x84); o.push(0xa7); w_store_i32_8(&mut o);
    w_get(&mut o, 4); w_i32c(&mut o, 1); o.push(0x6a);
    w_get(&mut o, 2); w_i64c(&mut o, 6); o.push(0x88); w_i64c(&mut o, 0x3F); o.push(0x83);
    w_i64c(&mut o, 0x80); o.push(0x84); o.push(0xa7); w_store_i32_8(&mut o);
    w_get(&mut o, 4); w_i32c(&mut o, 2); o.push(0x6a);
    w_get(&mut o, 2); w_i64c(&mut o, 0x3F); o.push(0x83); w_i64c(&mut o, 0x80); o.push(0x84);
    o.push(0xa7); w_store_i32_8(&mut o);
    w_else(&mut o);
    w_get(&mut o, 4); w_get(&mut o, 2); w_i64c(&mut o, 18); o.push(0x88);
    w_i64c(&mut o, 0xF0); o.push(0x84); o.push(0xa7); w_store_i32_8(&mut o);
    w_get(&mut o, 4); w_i32c(&mut o, 1); o.push(0x6a);
    w_get(&mut o, 2); w_i64c(&mut o, 12); o.push(0x88); w_i64c(&mut o, 0x3F); o.push(0x83);
    w_i64c(&mut o, 0x80); o.push(0x84); o.push(0xa7); w_store_i32_8(&mut o);
    w_get(&mut o, 4); w_i32c(&mut o, 2); o.push(0x6a);
    w_get(&mut o, 2); w_i64c(&mut o, 6); o.push(0x88); w_i64c(&mut o, 0x3F); o.push(0x83);
    w_i64c(&mut o, 0x80); o.push(0x84); o.push(0xa7); w_store_i32_8(&mut o);
    w_get(&mut o, 4); w_i32c(&mut o, 3); o.push(0x6a);
    w_get(&mut o, 2); w_i64c(&mut o, 0x3F); o.push(0x83); w_i64c(&mut o, 0x80); o.push(0x84);
    o.push(0xa7); w_store_i32_8(&mut o);
    w_end(&mut o);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 1); o.push(0xad); w_i64c(&mut o, 3); o.push(0x86); w_i64c(&mut o, 2); o.push(0x84);
    o
}

fn w_str_split_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=s,1=sep；locals 2=p_s,3=len_s,4=p_sep,5=len_sep,6=list,7=start,8=rem,9=idx,10=piece,11=i
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 2);
    w_get(&mut o, 2); w_load_i64(&mut o); w_set(&mut o, 3);
    w_get(&mut o, 1); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 4);
    w_get(&mut o, 4); w_load_i64(&mut o); w_set(&mut o, 5);
    w_i64c(&mut o, 0); w_call(&mut o, F_LIST_NEW); w_set(&mut o, 6);
    w_get(&mut o, 5); w_i64c(&mut o, 0); o.push(0x51);
    w_if(&mut o);
    w_i64c(&mut o, 0); w_set(&mut o, 11);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 11); w_get(&mut o, 3); o.push(0x59); w_br_if(&mut o, 1);
    w_get(&mut o, 2); w_i32c(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 11); o.push(0xa7); o.push(0x6a); w_load8_u(&mut o);
    w_call(&mut o, F_UTF8_SEQ_LEN); w_set(&mut o, 12);
    w_get(&mut o, 2); w_i32c(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 11); o.push(0xa7); o.push(0x6a);
    w_get(&mut o, 12); o.push(0xad);
    w_call(&mut o, F_STR_ALLOC); w_set(&mut o, 10);
    w_get(&mut o, 6); w_get(&mut o, 10); w_call(&mut o, F_LIST_PUSH); o.push(0x1a);
    w_get(&mut o, 11); w_get(&mut o, 12); o.push(0xad); o.push(0x7c); w_set(&mut o, 11);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 6); o.push(0x0f);
    w_end(&mut o);
    w_i64c(&mut o, 0); w_set(&mut o, 7);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 0); w_get(&mut o, 7); w_tag_int(&mut o);
    w_get(&mut o, 3); w_tag_int(&mut o); w_call(&mut o, F_STR_SLICE_BYTES); w_set(&mut o, 8);
    w_get(&mut o, 8); w_get(&mut o, 1); w_call(&mut o, F_STR_FIND);
    w_untag_i64(&mut o); w_set(&mut o, 9);
    w_get(&mut o, 9); w_i64c(&mut o, 0); o.push(0x53);
    w_if(&mut o);
    w_get(&mut o, 6); w_get(&mut o, 8); w_call(&mut o, F_LIST_PUSH); o.push(0x1a);
    w_br(&mut o, 2);
    w_end(&mut o);
    w_get(&mut o, 0); w_get(&mut o, 7); w_tag_int(&mut o);
    w_get(&mut o, 7); w_get(&mut o, 9); o.push(0x7c); w_tag_int(&mut o);
    w_call(&mut o, F_STR_SLICE_BYTES); w_set(&mut o, 10);
    w_get(&mut o, 6); w_get(&mut o, 10); w_call(&mut o, F_LIST_PUSH); o.push(0x1a);
    w_get(&mut o, 7); w_get(&mut o, 9); o.push(0x7c);
    w_get(&mut o, 5); o.push(0x7c); w_set(&mut o, 7);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 6);
    o
}

fn w_str_join_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=list,1=sep；locals 2=obj,3=len,4=data,5=i,6=elem,7=res,8=sep_str
    w_get(&mut o, 1); w_call(&mut o, F_TO_STR); w_set(&mut o, 8);
    w_i32c(&mut o, 0); w_i64c(&mut o, 0); w_call(&mut o, F_STR_ALLOC); w_set(&mut o, 7);
    w_get(&mut o, 0); w_untag_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_get(&mut o, 2); w_load_i64(&mut o); w_set(&mut o, 3);
    w_get(&mut o, 2); w_i32c(&mut o, 16); o.push(0x6a); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 4);
    w_i64c(&mut o, 0); w_set(&mut o, 5);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 5); w_get(&mut o, 3); o.push(0x59); w_br_if(&mut o, 1);
    w_get(&mut o, 4); w_get(&mut o, 5); o.push(0xa7); w_i32c(&mut o, 3); o.push(0x74); o.push(0x6a);
    w_load_i64(&mut o); w_set(&mut o, 6);
    w_get(&mut o, 5); w_i64c(&mut o, 0); o.push(0x55);
    w_if(&mut o);
    w_get(&mut o, 7); w_get(&mut o, 8); w_call(&mut o, F_CONCAT); w_set(&mut o, 7);
    w_end(&mut o);
    w_get(&mut o, 6); w_call(&mut o, F_TO_STR);
    w_set(&mut o, 6);
    w_get(&mut o, 7); w_get(&mut o, 6); w_call(&mut o, F_CONCAT); w_set(&mut o, 7);
    w_get(&mut o, 5); w_i64c(&mut o, 1); o.push(0x7c); w_set(&mut o, 5);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 7);
    o
}

fn w_str_replace_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=s,1=old,2=new；locals 3=p_old,4=len_old,5=p_s,6=len_s,7=res,8=i,9=rem,10=idx,11=piece,12=new_str
    w_get(&mut o, 1); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 3);
    w_get(&mut o, 3); w_load_i64(&mut o); w_set(&mut o, 4);
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 5);
    w_get(&mut o, 5); w_load_i64(&mut o); w_set(&mut o, 6);
    w_get(&mut o, 2); w_call(&mut o, F_TO_STR); w_set(&mut o, 12);
    w_i32c(&mut o, 0); w_i64c(&mut o, 0); w_call(&mut o, F_STR_ALLOC); w_set(&mut o, 7);
    w_get(&mut o, 4); w_i64c(&mut o, 0); o.push(0x51);
    w_if(&mut o);
    w_i64c(&mut o, 0); w_set(&mut o, 8);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 8); w_get(&mut o, 6); o.push(0x59); w_br_if(&mut o, 1);
    w_get(&mut o, 7); w_get(&mut o, 12); w_call(&mut o, F_CONCAT); w_set(&mut o, 7);
    w_get(&mut o, 5); w_i32c(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 8); o.push(0xa7); o.push(0x6a); w_load8_u(&mut o);
    w_call(&mut o, F_UTF8_SEQ_LEN); w_set(&mut o, 13);
    w_get(&mut o, 5); w_i32c(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 8); o.push(0xa7); o.push(0x6a);
    w_get(&mut o, 13); o.push(0xad); w_call(&mut o, F_STR_ALLOC); w_set(&mut o, 11);
    w_get(&mut o, 7); w_get(&mut o, 11); w_call(&mut o, F_CONCAT); w_set(&mut o, 7);
    w_get(&mut o, 8); w_get(&mut o, 13); o.push(0xad); o.push(0x7c); w_set(&mut o, 8);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 7); w_get(&mut o, 12); w_call(&mut o, F_CONCAT); o.push(0x0f);
    w_end(&mut o);
    w_i64c(&mut o, 0); w_set(&mut o, 8);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 0); w_get(&mut o, 8); w_tag_int(&mut o);
    w_get(&mut o, 6); w_tag_int(&mut o); w_call(&mut o, F_STR_SLICE_BYTES); w_set(&mut o, 9);
    w_get(&mut o, 9); w_get(&mut o, 1); w_call(&mut o, F_STR_FIND);
    w_untag_i64(&mut o); w_set(&mut o, 10);
    w_get(&mut o, 10); w_i64c(&mut o, 0); o.push(0x53);
    w_if(&mut o);
    w_get(&mut o, 7); w_get(&mut o, 9); w_call(&mut o, F_CONCAT); w_set(&mut o, 7);
    w_br(&mut o, 2);
    w_end(&mut o);
    w_get(&mut o, 0); w_get(&mut o, 8); w_tag_int(&mut o);
    w_get(&mut o, 8); w_get(&mut o, 10); o.push(0x7c); w_tag_int(&mut o);
    w_call(&mut o, F_STR_SLICE_BYTES); w_set(&mut o, 11);
    w_get(&mut o, 7); w_get(&mut o, 11); w_call(&mut o, F_CONCAT); w_set(&mut o, 7);
    w_get(&mut o, 7); w_get(&mut o, 12); w_call(&mut o, F_CONCAT); w_set(&mut o, 7);
    w_get(&mut o, 8); w_get(&mut o, 10); o.push(0x7c);
    w_get(&mut o, 4); o.push(0x7c); w_set(&mut o, 8);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 7);
    o
}

fn w_math_abs_body() -> Vec<u8> {
    let mut o = Vec::new();
    w_get(&mut o, 0); w_untag_i64(&mut o); w_set(&mut o, 1);
    w_get(&mut o, 1); w_i64c(&mut o, 0); o.push(0x53);
    w_if(&mut o);
    w_i64c(&mut o, 0); w_get(&mut o, 1); o.push(0x7d); w_set(&mut o, 1);
    w_end(&mut o);
    w_get(&mut o, 1); w_tag_int(&mut o);
    o
}

fn w_math_min_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0,1；locals 2,3,4
    w_get(&mut o, 0); w_untag_i64(&mut o); w_set(&mut o, 2);
    w_get(&mut o, 1); w_untag_i64(&mut o); w_set(&mut o, 3);
    w_get(&mut o, 2); w_get(&mut o, 3); o.push(0x53);
    w_if(&mut o);
    w_get(&mut o, 2); w_set(&mut o, 4);
    w_else(&mut o);
    w_get(&mut o, 3); w_set(&mut o, 4);
    w_end(&mut o);
    w_get(&mut o, 4); w_tag_int(&mut o);
    o
}

fn w_math_max_body() -> Vec<u8> {
    let mut o = Vec::new();
    w_get(&mut o, 0); w_untag_i64(&mut o); w_set(&mut o, 2);
    w_get(&mut o, 1); w_untag_i64(&mut o); w_set(&mut o, 3);
    w_get(&mut o, 2); w_get(&mut o, 3); o.push(0x55);
    w_if(&mut o);
    w_get(&mut o, 2); w_set(&mut o, 4);
    w_else(&mut o);
    w_get(&mut o, 3); w_set(&mut o, 4);
    w_end(&mut o);
    w_get(&mut o, 4); w_tag_int(&mut o);
    o
}

fn w_math_pow_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=base,1=exp；locals 2=base,3=exp,4=res
    w_get(&mut o, 0); w_untag_i64(&mut o); w_set(&mut o, 2);
    w_get(&mut o, 1); w_untag_i64(&mut o); w_set(&mut o, 3);
    w_get(&mut o, 3); w_i64c(&mut o, 0); o.push(0x53);
    w_if(&mut o); w_i64c(&mut o, 0); o.push(0x0f); w_end(&mut o);
    w_i64c(&mut o, 1); w_set(&mut o, 4);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 3); w_i64c(&mut o, 0); o.push(0x57); w_br_if(&mut o, 1);
    w_get(&mut o, 3); w_i64c(&mut o, 1); o.push(0x83); w_i64c(&mut o, 0); o.push(0x52);
    w_if(&mut o);
    w_get(&mut o, 4); w_get(&mut o, 2); o.push(0x7e); w_set(&mut o, 4);
    w_end(&mut o);
    w_get(&mut o, 3); w_i64c(&mut o, 1); o.push(0x88); w_set(&mut o, 3);
    w_get(&mut o, 3); w_i64c(&mut o, 0); o.push(0x55);
    w_if(&mut o);
    w_get(&mut o, 2); w_get(&mut o, 2); o.push(0x7e); w_set(&mut o, 2);
    w_end(&mut o);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 4); w_tag_int(&mut o);
    o
}

fn w_math_sqrt_body() -> Vec<u8> {
    let mut o = Vec::new();
    w_get(&mut o, 0); w_untag_i64(&mut o);
    o.push(0xb9);
    o.push(0x9f);
    o.push(0xb0);
    w_tag_int(&mut o);
    o
}

fn w_math_gcd_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0,1；locals 2=x,3=y,4=t
    w_get(&mut o, 0); w_untag_i64(&mut o); w_set(&mut o, 2);
    w_get(&mut o, 2); w_i64c(&mut o, 0); o.push(0x53);
    w_if(&mut o);
    w_i64c(&mut o, 0); w_get(&mut o, 2); o.push(0x7d); w_set(&mut o, 2);
    w_end(&mut o);
    w_get(&mut o, 1); w_untag_i64(&mut o); w_set(&mut o, 3);
    w_get(&mut o, 3); w_i64c(&mut o, 0); o.push(0x53);
    w_if(&mut o);
    w_i64c(&mut o, 0); w_get(&mut o, 3); o.push(0x7d); w_set(&mut o, 3);
    w_end(&mut o);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 3); w_i64c(&mut o, 0); o.push(0x51); w_br_if(&mut o, 1);
    w_get(&mut o, 2); w_get(&mut o, 3); o.push(0x81); w_set(&mut o, 4);
    w_get(&mut o, 3); w_set(&mut o, 2);
    w_get(&mut o, 4); w_set(&mut o, 3);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 2); w_tag_int(&mut o);
    o
}

fn w_math_clamp_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=v,1=lo,2=hi；locals 3=res,4=lo,5=hi
    w_get(&mut o, 0); w_untag_i64(&mut o); w_set(&mut o, 3);
    w_get(&mut o, 1); w_untag_i64(&mut o); w_set(&mut o, 4);
    w_get(&mut o, 2); w_untag_i64(&mut o); w_set(&mut o, 5);
    w_get(&mut o, 3); w_get(&mut o, 4); o.push(0x53);
    w_if(&mut o);
    w_get(&mut o, 4); w_set(&mut o, 3);
    w_end(&mut o);
    w_get(&mut o, 3); w_get(&mut o, 5); o.push(0x55);
    w_if(&mut o);
    w_get(&mut o, 5); w_set(&mut o, 3);
    w_end(&mut o);
    w_get(&mut o, 3); w_tag_int(&mut o);
    o
}

fn w_str_gt_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=a,1=b；locals 2=p1,3=len1,4=p2,5=len2,6=min,7=i,8=b1,9=b2
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 2);
    w_get(&mut o, 2); w_load_i64(&mut o); w_set(&mut o, 3);
    w_get(&mut o, 1); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 4);
    w_get(&mut o, 4); w_load_i64(&mut o); w_set(&mut o, 5);
    w_get(&mut o, 3); w_get(&mut o, 5); o.push(0x53);
    w_if(&mut o); w_get(&mut o, 3); w_set(&mut o, 6); w_else(&mut o); w_get(&mut o, 5); w_set(&mut o, 6); w_end(&mut o);
    w_i64c(&mut o, 0); w_set(&mut o, 7);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 7); w_get(&mut o, 6); o.push(0x59); w_br_if(&mut o, 1);
    w_get(&mut o, 2); w_i32c(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 7); o.push(0xa7); o.push(0x6a); w_load8_u(&mut o); w_set(&mut o, 8);
    w_get(&mut o, 4); w_i32c(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 7); o.push(0xa7); o.push(0x6a); w_load8_u(&mut o); w_set(&mut o, 9);
    w_get(&mut o, 8); w_get(&mut o, 9); o.push(0x47);
    w_if(&mut o);
    w_get(&mut o, 8); w_get(&mut o, 9); o.push(0x4a);
    w_tag_bool(&mut o); o.push(0x0f);
    w_end(&mut o);
    w_get(&mut o, 7); w_i64c(&mut o, 1); o.push(0x7c); w_set(&mut o, 7);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 3); w_get(&mut o, 5); o.push(0x55);
    w_tag_bool(&mut o);
    o
}

fn w_fs_append_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=path,1=content；locals 2=p1,3=l1,4=p1bytes,5=p2,6=l2,7=p2bytes,8=fd
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 2);
    w_get(&mut o, 2); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 3);
    w_get(&mut o, 2); w_i32c(&mut o, 8); o.push(0x6a); w_set(&mut o, 4);
    w_get(&mut o, 1); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 5);
    w_get(&mut o, 5); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 6);
    w_get(&mut o, 5); w_i32c(&mut o, 8); o.push(0x6a); w_set(&mut o, 7);
    w_i32c(&mut o, FD_SLOT); w_i32c(&mut o, -1); w_store_i32(&mut o);
    w_i32c(&mut o, 3); w_i32c(&mut o, 0);
    w_get(&mut o, 4); w_get(&mut o, 3);
    w_i32c(&mut o, 1); w_i64c(&mut o, 0x1fffffff); w_i64c(&mut o, 0x1fffffff);
    w_i32c(&mut o, 1); w_i32c(&mut o, FD_SLOT);
    w_call(&mut o, PATH_OPEN); o.push(0x1a);
    w_i32c(&mut o, FD_SLOT); w_load_i32(&mut o); w_i32c(&mut o, 0); o.push(0x48);
    w_if(&mut o); w_i64c(&mut o, TAG_UNIT); o.push(0x0f); w_end(&mut o);
    w_i32c(&mut o, IOVEC); w_get(&mut o, 7); w_store_i32(&mut o);
    w_i32c(&mut o, IOVEC + 4); w_get(&mut o, 6); w_store_i32(&mut o);
    w_i32c(&mut o, FD_SLOT); w_load_i32(&mut o);
    w_i32c(&mut o, IOVEC); w_i32c(&mut o, 1); w_i32c(&mut o, NWRITTEN);
    w_call(&mut o, FD_WRITE); o.push(0x1a);
    w_i32c(&mut o, FD_SLOT); w_load_i32(&mut o); w_call(&mut o, FD_CLOSE); o.push(0x1a);
    w_i64c(&mut o, TAG_UNIT);
    o
}

fn w_fs_mkdir_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param 0=path；locals 1=p,2=len
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_i32c(&mut o, 3); w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 2);
    w_call(&mut o, PATH_CREATE_DIRECTORY); o.push(0x1a);
    w_i64c(&mut o, TAG_UNIT);
    o
}

fn w_fs_remove_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param 0=path；locals 1=p,2=len,3=err
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_i32c(&mut o, 3); w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 2);
    w_call(&mut o, PATH_UNLINK_FILE); w_set(&mut o, 3);
    w_get(&mut o, 3); w_i32c(&mut o, 0); o.push(0x47);
    w_if(&mut o);
    w_i32c(&mut o, 3); w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 2);
    w_call(&mut o, PATH_REMOVE_DIRECTORY); o.push(0x1a);
    w_end(&mut o);
    w_i64c(&mut o, TAG_UNIT);
    o
}

fn w_fs_list_dir_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param 0=path；locals 1=p,2=len,3=fd,4=bufused,5=cookie,6=pos,7=namelen,8=namep,
    // 9=list,10=obj/data,11=n,12=i,13=j,14=a,15=b,16=next,17=err
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 2);
    w_i32c(&mut o, FD_SLOT); w_i32c(&mut o, -1); w_store_i32(&mut o);
    w_i32c(&mut o, 3); w_i32c(&mut o, 0);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a); w_get(&mut o, 2);
    w_i32c(&mut o, 2); w_i64c(&mut o, 0x4000); w_i64c(&mut o, 0);
    w_i32c(&mut o, 0); w_i32c(&mut o, FD_SLOT);
    w_call(&mut o, PATH_OPEN); w_set(&mut o, 17);
    w_get(&mut o, 17); w_i32c(&mut o, 0); o.push(0x47);
    w_if(&mut o);
    w_i64c(&mut o, 0); w_call(&mut o, F_LIST_NEW); o.push(0x0f);
    w_end(&mut o);
    w_i32c(&mut o, FD_SLOT); w_load_i32(&mut o); w_set(&mut o, 3);
    w_i64c(&mut o, 0); w_call(&mut o, F_LIST_NEW); w_set(&mut o, 9);
    w_i64c(&mut o, 0); w_set(&mut o, 5);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 3); w_i32c(&mut o, READ_BUF); w_i32c(&mut o, READ_CAP);
    w_get(&mut o, 5); w_i32c(&mut o, NWRITTEN);
    w_call(&mut o, FD_READDIR); w_set(&mut o, 17);
    w_get(&mut o, 17); w_i32c(&mut o, 0); o.push(0x47);
    w_if(&mut o); w_br(&mut o, 2); w_end(&mut o);
    w_i32c(&mut o, NWRITTEN); w_load_i32(&mut o); w_set(&mut o, 4);
    w_get(&mut o, 4); w_i32c(&mut o, 0); o.push(0x46); w_br_if(&mut o, 1);
    w_i32c(&mut o, 0); w_set(&mut o, 6);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 6); w_i32c(&mut o, 24); o.push(0x6a);
    w_get(&mut o, 4); o.push(0x4a); w_br_if(&mut o, 1);
    w_i32c(&mut o, READ_BUF); w_get(&mut o, 6); o.push(0x6a);
    w_load_i64(&mut o); w_set(&mut o, 16);
    w_i32c(&mut o, READ_BUF); w_get(&mut o, 6); o.push(0x6a);
    w_i32c(&mut o, 16); o.push(0x6a); w_load_i32(&mut o); w_set(&mut o, 7);
    w_get(&mut o, 6); w_i32c(&mut o, 24); o.push(0x6a);
    w_get(&mut o, 7); o.push(0x6a); w_get(&mut o, 4); o.push(0x4a); w_br_if(&mut o, 1);
    w_i32c(&mut o, READ_BUF); w_get(&mut o, 6); o.push(0x6a);
    w_i32c(&mut o, 24); o.push(0x6a); w_set(&mut o, 8);
    w_i32c(&mut o, 0); w_set(&mut o, 17);
    w_get(&mut o, 7); w_i32c(&mut o, 1); o.push(0x46);
    w_if(&mut o);
    w_get(&mut o, 8); w_load8_u(&mut o); w_i32c(&mut o, 46); o.push(0x46);
    w_if(&mut o); w_i32c(&mut o, 1); w_set(&mut o, 17); w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 7); w_i32c(&mut o, 2); o.push(0x46);
    w_if(&mut o);
    w_get(&mut o, 8); w_load8_u(&mut o); w_i32c(&mut o, 46); o.push(0x46);
    w_get(&mut o, 8); w_i32c(&mut o, 1); o.push(0x6a); w_load8_u(&mut o);
    w_i32c(&mut o, 46); o.push(0x46); o.push(0x71);
    w_if(&mut o); w_i32c(&mut o, 1); w_set(&mut o, 17); w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 17); w_i32c(&mut o, 0); o.push(0x46);
    w_if(&mut o);
    w_get(&mut o, 9); w_get(&mut o, 8); w_get(&mut o, 7); o.push(0xad);
    w_call(&mut o, F_STR_ALLOC); w_call(&mut o, F_LIST_PUSH); o.push(0x1a);
    w_end(&mut o);
    w_get(&mut o, 6); w_i32c(&mut o, 24); o.push(0x6a); w_get(&mut o, 7); o.push(0x6a); w_set(&mut o, 6);
    w_get(&mut o, 16); w_set(&mut o, 5);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 6); w_i32c(&mut o, 0); o.push(0x46); w_br_if(&mut o, 1);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 3); w_call(&mut o, FD_CLOSE); o.push(0x1a);
    // 排序（冒泡，升序）
    w_get(&mut o, 9); w_untag_i64(&mut o); o.push(0xa7); w_set(&mut o, 10);
    w_get(&mut o, 10); w_load_i64(&mut o); w_set(&mut o, 11);
    w_get(&mut o, 10); w_i32c(&mut o, 16); o.push(0x6a); w_load_i64(&mut o); o.push(0xa7); w_set(&mut o, 10);
    w_i64c(&mut o, 0); w_set(&mut o, 12);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 12); w_get(&mut o, 11); o.push(0x59); w_br_if(&mut o, 1);
    w_i64c(&mut o, 0); w_set(&mut o, 13);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 13); w_i64c(&mut o, 1); o.push(0x7c);
    w_get(&mut o, 11); w_get(&mut o, 12); o.push(0x7d); o.push(0x59); w_br_if(&mut o, 1);
    w_get(&mut o, 10); w_get(&mut o, 13); o.push(0xa7); w_i32c(&mut o, 3); o.push(0x74); o.push(0x6a);
    w_load_i64(&mut o); w_set(&mut o, 14);
    w_get(&mut o, 10); w_get(&mut o, 13); w_i64c(&mut o, 1); o.push(0x7c); o.push(0xa7);
    w_i32c(&mut o, 3); o.push(0x74); o.push(0x6a); w_load_i64(&mut o); w_set(&mut o, 15);
    w_get(&mut o, 14); w_get(&mut o, 15); w_call(&mut o, F_STR_GT);
    w_untag_i64(&mut o); o.push(0xa7);
    w_if(&mut o);
    w_get(&mut o, 10); w_get(&mut o, 13); o.push(0xa7); w_i32c(&mut o, 3); o.push(0x74); o.push(0x6a);
    w_get(&mut o, 15); w_store_i64(&mut o);
    w_get(&mut o, 10); w_get(&mut o, 13); w_i64c(&mut o, 1); o.push(0x7c); o.push(0xa7);
    w_i32c(&mut o, 3); o.push(0x74); o.push(0x6a);
    w_get(&mut o, 14); w_store_i64(&mut o);
    w_end(&mut o);
    w_get(&mut o, 13); w_i64c(&mut o, 1); o.push(0x7c); w_set(&mut o, 13);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 12); w_i64c(&mut o, 1); o.push(0x7c); w_set(&mut o, 12);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 9);
    o
}

// ───────────────────────────── WASM-3 时间与环境运行时 ─────────────────────────────

fn w_sleep_ms_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param 0=ms；local 1=ms i64
    w_get(&mut o, 0); w_untag_i64(&mut o); w_set(&mut o, 1);
    w_get(&mut o, 1); w_i64c(&mut o, 0); o.push(0x57);
    w_if(&mut o); w_i64c(&mut o, TAG_UNIT); o.push(0x0f); w_end(&mut o);
    for off in [0, 8, 16, 24, 32] {
        w_i32c(&mut o, POLL_SUB + off); w_i64c(&mut o, 0); w_store_i64(&mut o);
    }
    w_i32c(&mut o, POLL_SUB + 8); w_i32c(&mut o, 1); w_store_i32(&mut o);
    w_i32c(&mut o, POLL_SUB + 16); w_get(&mut o, 1); w_i64c(&mut o, 1_000_000); o.push(0x7e);
    w_store_i64(&mut o);
    w_i32c(&mut o, POLL_SUB); w_i32c(&mut o, POLL_EVENT); w_i32c(&mut o, 1); w_i32c(&mut o, SCRATCH);
    w_call(&mut o, POLL_ONEOFF); o.push(0x1a);
    w_i64c(&mut o, TAG_UNIT);
    o
}

fn w_format_utc_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param 0=ms；locals 1=ms,2=days,3=sod,4=hour,5=minute,6=second,7=z,8=era,
    // 9=doe,10=yoe,11=y,12=doy,13=mp,14=d,15=m,16=tmp i64,17=obj i32,18=p i32
    w_get(&mut o, 0); w_untag_i64(&mut o); w_set(&mut o, 1);
    w_get(&mut o, 1); w_i64c(&mut o, 86_400_000); o.push(0x7f); w_set(&mut o, 2);
    w_get(&mut o, 1); w_i64c(&mut o, 86_400_000); o.push(0x81); w_set(&mut o, 3);
    w_get(&mut o, 3); w_i64c(&mut o, 0); o.push(0x53);
    w_if(&mut o);
    w_get(&mut o, 3); w_i64c(&mut o, 86_400_000); o.push(0x7c); w_set(&mut o, 3);
    w_get(&mut o, 2); w_i64c(&mut o, 1); o.push(0x7d); w_set(&mut o, 2);
    w_end(&mut o);
    w_get(&mut o, 3); w_i64c(&mut o, 3_600_000); o.push(0x7f); w_set(&mut o, 4);
    w_get(&mut o, 3); w_i64c(&mut o, 3_600_000); o.push(0x81); w_i64c(&mut o, 60_000); o.push(0x7f);
    w_set(&mut o, 5);
    w_get(&mut o, 3); w_i64c(&mut o, 60_000); o.push(0x81); w_i64c(&mut o, 1_000); o.push(0x7f);
    w_set(&mut o, 6);
    w_get(&mut o, 2); w_i64c(&mut o, 719_468); o.push(0x7c); w_set(&mut o, 7);
    w_get(&mut o, 7); w_i64c(&mut o, 0); o.push(0x53);
    w_if(&mut o);
    w_get(&mut o, 7); w_i64c(&mut o, 146_096); o.push(0x7d); w_set(&mut o, 16);
    w_else(&mut o);
    w_get(&mut o, 7); w_set(&mut o, 16);
    w_end(&mut o);
    w_get(&mut o, 16); w_i64c(&mut o, 146_097); o.push(0x7f); w_set(&mut o, 8);
    w_get(&mut o, 7); w_get(&mut o, 8); w_i64c(&mut o, 146_097); o.push(0x7e); o.push(0x7d);
    w_set(&mut o, 9);
    w_get(&mut o, 9);
    w_get(&mut o, 9); w_i64c(&mut o, 1_460); o.push(0x7f); o.push(0x7d);
    w_get(&mut o, 9); w_i64c(&mut o, 36_524); o.push(0x7f); o.push(0x7c);
    w_get(&mut o, 9); w_i64c(&mut o, 146_096); o.push(0x7f); o.push(0x7d);
    w_i64c(&mut o, 365); o.push(0x7f); w_set(&mut o, 10);
    w_get(&mut o, 10); w_get(&mut o, 8); w_i64c(&mut o, 400); o.push(0x7e); o.push(0x7c);
    w_set(&mut o, 11);
    w_get(&mut o, 9);
    w_get(&mut o, 10); w_i64c(&mut o, 365); o.push(0x7e);
    w_get(&mut o, 10); w_i64c(&mut o, 4); o.push(0x7f); o.push(0x7c);
    w_get(&mut o, 10); w_i64c(&mut o, 100); o.push(0x7f); o.push(0x7d);
    o.push(0x7d); w_set(&mut o, 12);
    w_get(&mut o, 12); w_i64c(&mut o, 5); o.push(0x7e); w_i64c(&mut o, 2); o.push(0x7c);
    w_i64c(&mut o, 153); o.push(0x7f); w_set(&mut o, 13);
    w_get(&mut o, 12);
    w_get(&mut o, 13); w_i64c(&mut o, 153); o.push(0x7e); w_i64c(&mut o, 2); o.push(0x7c);
    w_i64c(&mut o, 5); o.push(0x7f); o.push(0x7d);
    w_i64c(&mut o, 1); o.push(0x7c); w_set(&mut o, 14);
    w_get(&mut o, 13); w_i64c(&mut o, 10); o.push(0x53);
    w_if(&mut o);
    w_get(&mut o, 13); w_i64c(&mut o, 3); o.push(0x7c); w_set(&mut o, 15);
    w_else(&mut o);
    w_get(&mut o, 13); w_i64c(&mut o, 9); o.push(0x7d); w_set(&mut o, 15);
    w_end(&mut o);
    w_get(&mut o, 15); w_i64c(&mut o, 2); o.push(0x57);
    w_if(&mut o);
    w_get(&mut o, 11); w_i64c(&mut o, 1); o.push(0x7c); w_set(&mut o, 11);
    w_end(&mut o);
    w_i32c(&mut o, 28); w_call(&mut o, F_ALLOC); w_set(&mut o, 17);
    w_get(&mut o, 17); w_i64c(&mut o, 20); w_store_i64(&mut o);
    w_get(&mut o, 17); w_i32c(&mut o, 8); o.push(0x6a); w_set(&mut o, 18);
    w_put_digit(&mut o, 18, 0, 11, 1_000);
    w_put_digit(&mut o, 18, 1, 11, 100);
    w_put_digit(&mut o, 18, 2, 11, 10);
    w_put_digit(&mut o, 18, 3, 11, 1);
    w_put_byte(&mut o, 18, 4, 45);
    w_put_digit(&mut o, 18, 5, 15, 10);
    w_put_digit(&mut o, 18, 6, 15, 1);
    w_put_byte(&mut o, 18, 7, 45);
    w_put_digit(&mut o, 18, 8, 14, 10);
    w_put_digit(&mut o, 18, 9, 14, 1);
    w_put_byte(&mut o, 18, 10, 84);
    w_put_digit(&mut o, 18, 11, 4, 10);
    w_put_digit(&mut o, 18, 12, 4, 1);
    w_put_byte(&mut o, 18, 13, 58);
    w_put_digit(&mut o, 18, 14, 5, 10);
    w_put_digit(&mut o, 18, 15, 5, 1);
    w_put_byte(&mut o, 18, 16, 58);
    w_put_digit(&mut o, 18, 17, 6, 10);
    w_put_digit(&mut o, 18, 18, 6, 1);
    w_put_byte(&mut o, 18, 19, 90);
    w_get(&mut o, 17); o.push(0xad); w_i64c(&mut o, 3); o.push(0x86); w_i64c(&mut o, 2); o.push(0x84);
    o
}

fn w_env_init_body() -> Vec<u8> {
    let mut o = Vec::new();
    // locals 1=map i64,2=count,3=size,4=ptrs,5=buf,6=i,7=ptr,8=j,9=k,10=valptr,11=byte i32,
    // 12=key i64,13=val i64
    w_global_get_i64(&mut o, 1); w_i64c(&mut o, 0); o.push(0x52);
    w_if(&mut o); o.push(0x0f); w_end(&mut o);
    w_i64c(&mut o, 0); w_call(&mut o, F_MAP_NEW); w_set(&mut o, 1);
    w_i32c(&mut o, SCRATCH); w_i32c(&mut o, SCRATCH + 4);
    w_call(&mut o, ENVIRON_SIZES_GET); o.push(0x1a);
    w_i32c(&mut o, SCRATCH); w_load_i32(&mut o); w_set(&mut o, 2);
    w_i32c(&mut o, SCRATCH + 4); w_load_i32(&mut o); w_set(&mut o, 3);
    w_get(&mut o, 2); w_i32c(&mut o, 0); o.push(0x4a);
    w_if(&mut o);
    w_get(&mut o, 2); w_i32c(&mut o, 4); o.push(0x74); w_call(&mut o, F_ALLOC); w_set(&mut o, 4);
    w_get(&mut o, 3); w_i32c(&mut o, 1); o.push(0x6a); w_call(&mut o, F_ALLOC); w_set(&mut o, 5);
    w_get(&mut o, 4); w_get(&mut o, 5); w_call(&mut o, ENVIRON_GET); o.push(0x1a);
    w_i32c(&mut o, 0); w_set(&mut o, 6);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 6); w_get(&mut o, 2); o.push(0x4e); w_br_if(&mut o, 1);
    w_get(&mut o, 4); w_get(&mut o, 6); w_i32c(&mut o, 2); o.push(0x74); o.push(0x6a);
    w_load_i32(&mut o); w_set(&mut o, 7);
    w_i32c(&mut o, 0); w_set(&mut o, 8);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 7); w_get(&mut o, 8); o.push(0x6a); w_load8_u(&mut o); w_set(&mut o, 11);
    w_get(&mut o, 11); w_i32c(&mut o, 0); o.push(0x46); w_br_if(&mut o, 1);
    w_get(&mut o, 11); w_i32c(&mut o, 61); o.push(0x46); w_br_if(&mut o, 1);
    w_get(&mut o, 8); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 8);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_block(&mut o);
    w_get(&mut o, 11); w_i32c(&mut o, 61); o.push(0x47); w_br_if(&mut o, 0);
    w_get(&mut o, 7); w_get(&mut o, 8); o.push(0x6a); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 10);
    w_i32c(&mut o, 0); w_set(&mut o, 9);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 10); w_get(&mut o, 9); o.push(0x6a); w_load8_u(&mut o);
    w_i32c(&mut o, 0); o.push(0x46); w_br_if(&mut o, 1);
    w_get(&mut o, 9); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 9);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 7); w_get(&mut o, 8); o.push(0xad); w_call(&mut o, F_STR_ALLOC); w_set(&mut o, 12);
    w_get(&mut o, 10); w_get(&mut o, 9); o.push(0xad); w_call(&mut o, F_STR_ALLOC); w_set(&mut o, 13);
    w_get(&mut o, 1); w_get(&mut o, 12); w_get(&mut o, 13); w_call(&mut o, F_MAP_SET); o.push(0x1a);
    w_end(&mut o);
    w_get(&mut o, 6); w_i32c(&mut o, 1); o.push(0x6a); w_set(&mut o, 6);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 1); w_global_set_i64(&mut o, 1);
    o
}

fn w_env_get_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param 0=name；local 1=value i64
    w_call(&mut o, F_ENV_INIT);
    w_global_get_i64(&mut o, 1); w_get(&mut o, 0); w_call(&mut o, F_MAP_GET); w_set(&mut o, 1);
    w_get(&mut o, 1); w_i64c(&mut o, 7); o.push(0x83); w_i64c(&mut o, 3); o.push(0x51);
    w_if(&mut o);
    w_i32c(&mut o, 0); w_i64c(&mut o, 0); w_call(&mut o, F_STR_ALLOC); o.push(0x0f);
    w_end(&mut o);
    w_get(&mut o, 1); w_call(&mut o, F_TO_STR);
    o
}

fn w_env_set_body() -> Vec<u8> {
    let mut o = Vec::new();
    // params 0=name,1=value；locals 2=map i64,3=str i64
    w_call(&mut o, F_ENV_INIT);
    w_global_get_i64(&mut o, 1); w_set(&mut o, 2);
    w_get(&mut o, 1); w_call(&mut o, F_TO_STR); w_set(&mut o, 3);
    w_get(&mut o, 2); w_get(&mut o, 0); w_get(&mut o, 3); w_call(&mut o, F_MAP_SET); o.push(0x1a);
    w_i64c(&mut o, TAG_UNIT);
    o
}

fn w_env_all_body() -> Vec<u8> {
    let mut o = Vec::new();
    w_call(&mut o, F_ENV_INIT);
    w_global_get_i64(&mut o, 1);
    o
}

fn w_env_cwd_body() -> Vec<u8> {
    let mut o = Vec::new();
    w_i64c(&mut o, 46 << 3); w_call(&mut o, F_STR_CHR);
    o
}

fn w_utf8_seq_len_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param 0=lead byte i32；返回 UTF-8 序列字节数 1..4
    w_get(&mut o, 0); w_i32c(&mut o, 0x80); o.push(0x48);
    w_if(&mut o); w_i32c(&mut o, 1); o.push(0x0f); w_end(&mut o);
    w_get(&mut o, 0); w_i32c(&mut o, 0xE0); o.push(0x71); w_i32c(&mut o, 0xC0); o.push(0x46);
    w_if(&mut o); w_i32c(&mut o, 2); o.push(0x0f); w_end(&mut o);
    w_get(&mut o, 0); w_i32c(&mut o, 0xF0); o.push(0x71); w_i32c(&mut o, 0xE0); o.push(0x46);
    w_if(&mut o); w_i32c(&mut o, 3); o.push(0x0f); w_end(&mut o);
    w_get(&mut o, 0); w_i32c(&mut o, 0xF8); o.push(0x71); w_i32c(&mut o, 0xF0); o.push(0x46);
    w_if(&mut o); w_i32c(&mut o, 4); o.push(0x0f); w_end(&mut o);
    w_i32c(&mut o, 1);
    o
}

fn w_str_char_len_body() -> Vec<u8> {
    let mut o = Vec::new();
    // param 0=str；locals 1=p i32,2=len i64,3=count i64,4=i i32
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 1);
    w_get(&mut o, 1); w_load_i64(&mut o); w_set(&mut o, 2);
    w_i64c(&mut o, 0); w_set(&mut o, 3);
    w_i32c(&mut o, 0); w_set(&mut o, 4);
    w_block(&mut o);
    w_loop(&mut o);
    w_get(&mut o, 4); o.push(0xad); w_get(&mut o, 2); o.push(0x59); w_br_if(&mut o, 1);
    w_get(&mut o, 1); w_i32c(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 4); o.push(0x6a); w_load8_u(&mut o);
    w_call(&mut o, F_UTF8_SEQ_LEN);
    w_get(&mut o, 4); o.push(0x6a); w_set(&mut o, 4);
    w_get(&mut o, 3); w_i64c(&mut o, 1); o.push(0x7c); w_set(&mut o, 3);
    w_br(&mut o, 0);
    w_end(&mut o);
    w_end(&mut o);
    w_get(&mut o, 3); w_tag_int(&mut o);
    o
}

fn w_str_slice_bytes_body() -> Vec<u8> {
    let mut o = Vec::new();
    // 内部字节切片；params 0=s,1=start,2=end（tagged）；locals 3=p,4=len,5=start,6=end,7=newlen,8=src
    w_get(&mut o, 0); w_call(&mut o, F_TO_STR_PTR); w_set(&mut o, 3);
    w_get(&mut o, 3); w_load_i64(&mut o); w_set(&mut o, 4);
    w_get(&mut o, 1); w_untag_i64(&mut o); w_set(&mut o, 5);
    w_get(&mut o, 2); w_untag_i64(&mut o); w_set(&mut o, 6);
    w_get(&mut o, 5); w_i64c(&mut o, 0); o.push(0x53);
    w_if(&mut o); w_i64c(&mut o, 0); w_set(&mut o, 5); w_end(&mut o);
    w_get(&mut o, 6); w_get(&mut o, 4); o.push(0x55);
    w_if(&mut o); w_get(&mut o, 4); w_set(&mut o, 6); w_end(&mut o);
    w_get(&mut o, 6); w_get(&mut o, 5); o.push(0x53);
    w_if(&mut o); w_get(&mut o, 5); w_set(&mut o, 6); w_end(&mut o);
    w_get(&mut o, 6); w_get(&mut o, 5); o.push(0x7d); w_set(&mut o, 7);
    w_get(&mut o, 3); w_i32c(&mut o, 8); o.push(0x6a);
    w_get(&mut o, 5); o.push(0xa7); o.push(0x6a); w_set(&mut o, 8);
    w_get(&mut o, 8); w_get(&mut o, 7); w_call(&mut o, F_STR_ALLOC);
    o
}

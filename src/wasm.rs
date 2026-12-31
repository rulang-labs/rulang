//! 最小 wasm32-wasi 模块生成器（WASM-1 骨架）。
//!
//! 目前生成一个固定模块：导出 `_start`，通过 `wasi_snapshot_preview1.fd_write`
//! 向 stdout 输出 `hello world`。后续 WASM-2 会把 `native_rt` 接到 WASI 上。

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

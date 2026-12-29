// Linux x86-64 静态 PIE 映像封装。输入为已生成的位置无关机器码。
use std::fs;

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
fn wrap_image(code: bytes) -> bytes {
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

fn main() {
    needs { std::io, std::fs }
    let args = args();
    if len(args) != 2 {
        println("usage: ELF packager <machine-code-file> <output-file>");
        exit(1);
    }
    let code = std::fs::read_bytes(get(args, 0));
    if len(code) == 0 { panic("machine code must not be empty"); }
    write_bytes(get(args, 1), wrap_image(code));
}

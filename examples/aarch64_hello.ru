// AArch64 Linux 最小后端示例（native_compiler --target linux-aarch64）：
// 当前子集支持字符串字面量的 println/print。
use std::io;

fn main() {
    needs { std::io }
    println("Hello from rulang aarch64 backend!");
}

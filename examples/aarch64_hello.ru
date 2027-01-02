// AArch64 Linux 最小后端示例（native_compiler --target linux-aarch64）：
// 当前子集支持字符串字面量的 println/print。
use std::io;

#[needs(io)]
fn main() {
    println("Hello from rulang aarch64 backend!");
}

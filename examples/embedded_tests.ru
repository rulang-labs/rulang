// AArch64 QEMU virt 裸机测试框架示例。
// 用 `ruc build --tests --native --target aarch64-unknown-none` 生成测试镜像：
// 生成的入口会依次调用本文件所有 #[test] 函数，结果通过 UART 打印。
use std::io;

#[test]
#[needs(io)]
fn arithmetic() {
    assert(1 + 1 == 2);
    assert(6 * 7 == 42);
}

#[test]
#[needs(io)]
fn strings() {
    assert(len("rulang") == 6);
    assert("a" + "b" == "ab");
}

#[test]
#[needs(io)]
fn recursion() {
    assert(fib(10) == 55);
}

fn fib(n: int) -> int {
    if n < 2 { return n; }
    return fib(n - 1) + fib(n - 2);
}

#[needs(io)]
fn main() {
    println("rulang bare-metal tests: main is only a placeholder");
}

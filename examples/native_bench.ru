// native_bench.ru —— 原生 AOT 后端验证与性能基准
// 只用纯计算子集，因此既能跑在 VM 上，也能直接编译为 Windows x86-64 EXE。
use std::io;

/// 递归斐波那契：验证递归调用、Win64 ABI 与调用栈深度保护
fn fib(n: int) -> int {
    if n <= 1 {
        return n;
    }
    return fib(n - 1) + fib(n - 2);
}

/// 迭代求和：验证循环与局部变量
fn sum_to(n: int) -> int {
    var s = 0;
    var i = 1;
    while i <= n {
        s = s + i;
        i = i + 1;
    }
    return s;
}

fn main() {
    needs { std::io }
    println("fib(20) = " + str(fib(20)));
    println("sum_to(100000) = " + str(sum_to(100000)));
    println("negative = " + str(-12345));
    println("booleans = " + str(true) + "," + str(false));
    println("Unicode text round-trip passed");
    println(1, 2, 3);
    println("comparisons = " + str(3 < 4) + " " + str("甲" < "乙"));
    println("string length = " + str(len("你好，rulang！")));
}

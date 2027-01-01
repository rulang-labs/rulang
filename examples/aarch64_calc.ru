// AArch64 后端子集示例：整数运算、局部变量、分支/循环、函数调用、
// 字符串拼接、str() 与 len()。
use std::io;

fn add(a: int, b: int) -> int {
    return a + b;
}

fn mul(a: int, b: int) -> int {
    return a * b;
}

fn sum_to(n: int) -> int {
    var total = 0;
    var i = 1;
    while i <= n {
        total = total + i;
        i = i + 1;
    }
    return total;
}

fn main() {
    needs { std::io }
    println(add(3, 4));
    println(mul(6, 7));
    println(sum_to(10));
    var x = 37;
    if x % 2 == 1 {
        println("x is odd");
    } else {
        println("x is even");
    }
    let label = "sum = " + str(sum_to(10));
    println(label);
    println("chars = " + str(len("rulang")));
    println("done");
}

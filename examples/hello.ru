// hello.ru —— rulang 的第一个程序
// 全程中文注释：代码主要写给 AI 与人类一起阅读
use std::io;
use std::rand;

/// 计算斐波那契数列第 n 项（迭代版，无递归爆栈风险）
fn fib(n: int) -> int {
    if n <= 1 {
        return n;
    }
    var a = 0;
    var b = 1;
    var i = 2;
    while i <= n {
        let c = a + b;
        a = b;
        b = c;
        i = i + 1;
    }
    return b;
}

fn main() {
    needs { std::io, std::rand }
    let lucky_number = rand::int(1, 100);
    println("Hello, rulang!");
    println("Fibonacci(20) = " + str(fib(20)) + ", lucky number = " + str(lucky_number));

    // for 循环与区间
    var sum = 0;
    for i in 0..10 {
        sum = sum + i;
    }
    println("sum of 0 through 9 = " + str(sum));
}

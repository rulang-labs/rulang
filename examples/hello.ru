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
    let 幸运数 = rand::int(1, 100);
    println("你好，rulang！");
    println("斐波那契(20) = " + str(fib(20)) + "，幸运数 = " + str(幸运数));

    // for 循环与区间
    var 总和 = 0;
    for i in 0..10 {
        总和 = 总和 + i;
    }
    println("0 到 9 之和 = " + str(总和));
}

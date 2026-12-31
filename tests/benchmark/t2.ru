// 基准 t2：迭代斐波那契 fib(10)
use std::io;

fn fib(n: int) -> int {
    var a = 0;
    var b = 1;
    var i = 0;
    while i < n {
        let c = a + b;
        a = b;
        b = c;
        i = i + 1;
    }
    return a;
}

fn main() {
    needs { std::io }
    println(str(fib(10)));
}

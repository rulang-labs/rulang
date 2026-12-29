// minimal.ru —— rulang 最小核心子集示例
// 不含 use / needs / for，可由 Stage1 自编译器直接编译

fn accumulate_to(n: int) -> int {
    var sum = 0;
    var i = 1;
    while i <= n {
        sum = sum + i;
        i = i + 1;
    }
    return sum;
}

fn main() {
    let result = accumulate_to(10);
    println("minimal subset self-compile check: 1+...+10 = " + str(result));
}

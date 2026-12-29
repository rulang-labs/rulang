// minimal.ru —— rulang 最小核心子集示例
// 不含 use / needs / for，可由 Stage1 自编译器直接编译

fn 累加到(n: int) -> int {
    var 总和 = 0;
    var i = 1;
    while i <= n {
        总和 = 总和 + i;
        i = i + 1;
    }
    return 总和;
}

fn main() {
    let 结果 = 累加到(10);
    println("最小子集自编译验证：1+...+10 = " + str(结果));
}

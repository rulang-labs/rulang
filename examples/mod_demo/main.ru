// mod_demo —— 多文件模块示例：mod / use / pub / as 别名
use std::io;
mod calc;
mod words;
use calc::add;
use calc::factorial as fact;
use words::shout;

/// 跨模块调用的示例函数
fn describe(n: int) -> str {
    let a: str = str(add(1, 2));
    let f: str = str(fact(n));
    let w: str = shout(words::wrap("rulang"));
    return "add=" + a + " fact=" + f + " " + w;
}

#[test]
fn module_calls_work() {
    assert(calc::add(1, 1) == 2);
    assert(calc::doubled_add(2, 3) == 10);
    assert(fact(5) == 120);
}

fn main() {
    needs { std::io }
    println(describe(5));
    println(str(calc::factorial(4)));
}

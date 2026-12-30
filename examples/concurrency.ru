// concurrency.ru —— 结构化并发：作用域退出前等待全部子任务
use std::io;
use std::task;
use std::time;

fn square(x: int) -> int {
    sleep_ms(10);
    return x * x;
}

fn main() {
    needs { std::io, std::task, std::time }
    let start = time::now_ms();
    let t1 = task::spawn("square", [11]);
    let t2 = task::spawn("square", [22]);
    let r1 = task::join(t1);
    let r2 = task::join(t2);
    println("task results = " + str(r1) + ", " + str(r2));
    println("parallel time = " + str(time::now_ms() - start) + " ms");
}

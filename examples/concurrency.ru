// concurrency.ru —— 结构化并发：作用域退出前等待全部子任务
use std::io;
use std::task;
use std::time;

fn 计算平方(x: int) -> int {
    sleep_ms(10);
    return x * x;
}

fn main() {
    needs { std::io, std::task, std::time }
    let 起 = time::now_ms();
    let t1 = task::spawn("计算平方", [11]);
    let t2 = task::spawn("计算平方", [22]);
    let r1 = task::join(t1);
    let r2 = task::join(t2);
    println("子任务结果 = " + str(r1) + ", " + str(r2));
    println("并行耗时 = " + str(time::now_ms() - 起) + " ms");
}

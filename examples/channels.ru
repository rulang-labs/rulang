// channels.ru —— 消息通道：结构化并发下的值快照传递
// 父任务创建通道，子任务向通道发送值；发送的是值快照，不共享可变内存。
use std::io;
use std::task;

/// 生产者：把 1..=n 的平方逐个发送到通道，返回发送个数
fn producer(ch: int, n: int) -> int {
    needs { std::task }
    var i = 1;
    while i <= n {
        task::send(ch, i * i);
        i = i + 1;
    }
    return n;
}

fn main() {
    needs { std::io, std::task }
    let ch = task::chan();
    let t = task::spawn("producer", [ch, 5]);
    var total_count = 0;
    var received = 0;
    while received < 5 {
        let value = task::recv(ch);
        println("received = " + str(value));
        total_count = total_count + int(value);
        received = received + 1;
    }
    let produce = task::join(t);
    println("sum of squares = " + str(total_count) + ", producer returned = " + str(produce));
}

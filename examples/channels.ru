// channels.ru —— 消息通道：结构化并发下的值快照传递
// 父任务创建通道，子任务向通道发送值；发送的是值快照，不共享可变内存。
use std::io;
use std::task;

/// 生产者：把 1..=n 的平方逐个发送到通道，返回发送个数
fn 生产者(ch: int, n: int) -> int {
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
    let t = task::spawn("生产者", [ch, 5]);
    var 总数 = 0;
    var 已收 = 0;
    while 已收 < 5 {
        let 值 = task::recv(ch);
        println("收到 = " + str(值));
        总数 = 总数 + int(值);
        已收 = 已收 + 1;
    }
    let 产出 = task::join(t);
    println("平方和 = " + str(总数) + "，生产者返回 = " + str(产出));
}

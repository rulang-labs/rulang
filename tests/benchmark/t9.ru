// 基准 t9：task::spawn / join
use std::io;
use std::task;

fn worker(n: int) -> int {
    needs { std::task }
    return n * 2;
}

fn main() {
    needs { std::io, std::task }
    let t = task::spawn("worker", [21]);
    println(str(task::join(t)));
}

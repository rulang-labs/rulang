// 基准 t9：task::spawn / join
use std::io;
use std::task;

#[needs(task)]
fn worker(n: int) -> int {
    return n * 2;
}

#[needs(io, task)]
fn main() {
    let t = task::spawn("worker", [21]);
    println(str(task::join(t)));
}

// AArch64 QEMU virt 裸机抢占式任务示例：
// 两个 #[task] 函数由定时器中断驱动的调度器轮转执行：每次定时器中断保存当前上下文
// （x0..x30、SP、ELR、SPSR）并切换到下一个上下文，每个任务有独立栈。
use std::io;
use std::mmio;

var done_a: int = 0;
var done_b: int = 0;

#[task]
fn task_a() {
    needs { std::io, std::mmio }
    var i = 0;
    while i < 2000000 {
        i = i + 1;
    }
    done_a = 1;
    while true {
        i = i + 1;
    }
}

#[task]
fn task_b() {
    needs { std::io, std::mmio }
    var i = 0;
    while i < 2000000 {
        i = i + 1;
    }
    done_b = 1;
    while true {
        i = i + 1;
    }
}

fn main() {
    needs { std::io, std::mmio }
    println("rulang bare-metal preemptive tasks: starting");
    var guard = 0;
    while (done_a == 0 || done_b == 0) && guard < 2000000000 {
        guard = guard + 1;
    }
    println("done_a = " + str(done_a) + ", done_b = " + str(done_b));
    if done_a == 1 && done_b == 1 {
        println("PREEMPTIVE TASKS OK");
    }
}

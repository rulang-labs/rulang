// AArch64 QEMU virt 裸机定时器中断示例：
// 带 `#[interrupt]` 的程序由启动代码初始化 GICv2 与 EL1 物理定时器（约 10ms 一次），
// 中断处理函数累加计数，主循环等待后通过 UART 打印中断次数。
use std::io;
use std::mmio;

var ticks: int = 0;

#[interrupt]
#[needs(io, mmio)]
fn timer_tick() {
    ticks = ticks + 1;
}

#[needs(io, mmio)]
fn main() {
    println("rulang bare-metal IRQ: waiting for timer interrupts");
    var guard = 0;
    while ticks < 3 && guard < 100000000 {
        guard = guard + 1;
    }
    println("timer tick count = " + str(ticks));
    if ticks >= 3 {
        println("IRQ COUNT OK");
    }
}

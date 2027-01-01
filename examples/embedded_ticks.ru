// AArch64 QEMU virt 裸机时钟节拍示例：
// IRQ 存根每次定时器中断递增 0x43F0F000 处的节拍计数，rulang 侧用 mmio 读取。
use std::io;
use std::mmio;

let TICKS: int = 0x43F0F000;

#[interrupt]
fn tick_isr() {
    needs { std::io, std::mmio }
}

fn main() {
    needs { std::io, std::mmio }
    println("rulang bare-metal ticks: waiting for 5 ticks");
    var guard = 0;
    while mmio::read32(TICKS) < 5 && guard < 100000000 {
        guard = guard + 1;
    }
    let t = mmio::read32(TICKS);
    println("ticks = " + str(t));
    if t >= 5 {
        println("TICK COUNTER OK");
    }
}

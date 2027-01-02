// AArch64 QEMU virt 裸机 MMIO 示例：直接读写 PL011 UART 寄存器。
use std::mmio;

// QEMU virt 的 PL011 UART0 数据寄存器 0x09000000、标志寄存器 0x09000018
#[needs(mmio)]
fn uart_put(byte: int) -> unit {
    let flags = mmio::read32(0x09000018);
    if flags >= 0 {
        mmio::write8(0x09000000, byte);
    }
}

#[needs(io, mmio)]
fn main() {
    uart_put(79);
    uart_put(75);
    uart_put(10);
    mmio::barrier();
    println("rulang bare-metal aarch64: MMIO UART ok");
}

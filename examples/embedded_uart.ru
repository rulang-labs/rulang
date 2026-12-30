// AArch64 QEMU virt 裸机示例：通过 PL011 UART 输出。
use std::mmio;

fn main() {
    needs { std::io, std::mmio }
    mmio::write8(0x09000000, 82);
    mmio::write8(0x09000000, 80);
    mmio::write8(0x09000000, 10);
    mmio::barrier();
    println("rulang bare-metal aarch64: hello from UART");
    println("1 + 2 = " + str(1 + 2));
}

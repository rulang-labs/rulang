// AArch64 QEMU virt 裸机 MMU 示例：
// 启动序言建立三级页表（恒等映射 RAM/设备区，并把 VA 0x80000000 的 4 KiB 页
// 映射到 PA 0x40000000），打开 MMU 后通过两个地址读取同一物理内存验证翻译。
use std::io;
use std::mmio;

fn main() {
    needs { std::io, std::mmio }
    let identity0 = mmio::read32(0x40000000);
    let alias0 = mmio::read32(0x80000000);
    let identity1 = mmio::read32(0x40000004);
    let alias1 = mmio::read32(0x80000004);
    println("identity = " + str(identity0) + ", " + str(identity1));
    println("alias = " + str(alias0) + ", " + str(alias1));
    if identity0 == alias0 && identity1 == alias1 && identity0 != 0 {
        println("MMU TRANSLATION OK");
    } else {
        println("MMU TRANSLATION FAILED");
    }
}

// AArch64 QEMU virt 裸机示例：通过 PL011 UART 输出。
fn main() {
    needs { std::io }
    println("rulang bare-metal aarch64: hello from UART");
    println("1 + 2 = " + str(1 + 2));
}

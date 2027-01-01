// QEMU virt 裸机固件示例：调用 std/bsp 的 PL011 UART 驱动（P9-2 后依赖按包名命名空间化）。
//
// 构建：ruc build --native --target aarch64-unknown-none embedded/bsp_qemu/main.ru -o out.elf
use bsp;

fn main() {
    needs { std::mmio, std::io }
    bsp::uart_init();
    bsp::uart_puts("rulang bare-metal BSP: PL011 UART driver ok\n");
    bsp::uart_println("1 + 2 = " + str(1 + 2));
    bsp::uart_puts("answer = ");
    bsp::uart_print_int(42);
    bsp::uart_putc(10);
    bsp::uart_puts("negative = ");
    bsp::uart_print_int(0 - 7);
    bsp::uart_putc(10);
}

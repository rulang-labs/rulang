// QEMU virt 裸机固件示例：调用 std/bsp 的 PL011 UART 驱动。
//
// 构建：ruc build --native --target aarch64-unknown-none embedded/bsp_qemu/main.ru -o out.elf
fn main() {
    needs { std::mmio, std::io }
    uart_init();
    uart_puts("rulang bare-metal BSP: PL011 UART driver ok\n");
    uart_println("1 + 2 = " + str(1 + 2));
    uart_puts("answer = ");
    uart_print_int(42);
    uart_putc(10);
    uart_puts("negative = ");
    uart_print_int(0 - 7);
    uart_putc(10);
}

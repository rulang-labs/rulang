// std/bsp/pl011.ru —— QEMU virt 的 PL011 UART 驱动（纯 rulang BSP 源码层）
//
// 用法：在工程的 ru.toml 里以 path 依赖引入 std/bsp，然后调用 uart_* 函数。
// 不依赖 C、Rust 或外部启动文件：启动代码与中断向量表都由编译器生成。
use std::mmio;

// QEMU virt 的 PL011 UART0 寄存器（基址 0x09000000）
let UART0_DR: int = 0x09000000;   // 数据寄存器
let UART0_FR: int = 0x09000018;   // 标志寄存器（TXFF 为 bit 5）
let UART0_CR: int = 0x09000030;   // 控制寄存器

/// 初始化 PL011：使能 UART、FIFO 与 8N1。
pub fn uart_init() -> unit {
    needs { std::mmio }
    mmio::write32(UART0_CR, 0x301);
    mmio::barrier();
}

/// 发送 FIFO 是否有空位（标志寄存器 bit 5 为 TXFF：满）。
pub fn uart_tx_ready() -> bool {
    needs { std::mmio }
    let flags = mmio::read32(UART0_FR);
    return ((flags / 32) % 2) == 0;
}

/// 向串口写入一个字节（先等待发送就绪）。
pub fn uart_putc(byte: int) -> unit {
    needs { std::mmio }
    var spins = 0;
    while !uart_tx_ready() && spins < 1000000 {
        spins = spins + 1;
    }
    mmio::write8(UART0_DR, byte);
}

/// 输出 ASCII 字符串（非 ASCII 字符以 `?` 代替）。
pub fn uart_puts(s: str) -> unit {
    needs { std::mmio }
    let cs = chars(s);
    var i = 0;
    while i < len(cs) {
        let code = int(ord(get(cs, i)));
        if code < 128 {
            uart_putc(code);
        } else {
            uart_putc(63);
        }
        i = i + 1;
    }
}

/// 输出字符串并追加换行。
pub fn uart_println(s: str) -> unit {
    needs { std::mmio }
    uart_puts(s);
    uart_putc(10);
}

/// 输出十进制整数（含负数）。
pub fn uart_print_int(value: int) -> unit {
    needs { std::mmio }
    if value == 0 {
        uart_putc(48);
        return;
    }
    var v = value;
    if v < 0 {
        uart_putc(45);
        v = 0 - v;
    }
    var digits: list = [];
    while v > 0 {
        push(digits, 48 + v % 10);
        v = v / 10;
    }
    var i = len(digits) - 1;
    while i >= 0 {
        let byte = int(get(digits, i));
        uart_putc(byte);
        i = i - 1;
    }
}

#![allow(dead_code)]
//! 平台无关的机器码语义接口（`MachineCode`）。
//!
//! 上层代码生成器（`native.rs` / `native_rt.rs` / `target.rs`）只依赖本模块定义的
//! 抽象寄存器、条件码与指令方法；`x64.rs` 与 `arm64.rs` 分别给出各自架构的实现。
//! 这样新增 CPU 架构时无需复制运行时机器码，也避免 x86 特有编码细节泄漏到上层。
//!
//! 内部 helper 统一使用 `A0..A3` 传参、`RET` 返回，与宿主 ABI 解耦：
//! - x86-64：A0=RCX, A1=RDX, A2=R8, A3=R9, RET=RAX
//! - AArch64：A0=X0, A1=X1, A2=X2, A3=X3, RET=X7

/// 内部调用约定参数寄存器 0（x64: RCX，arm64: X0）
pub const A0: u8 = 0;
pub const A1: u8 = 1;
pub const A2: u8 = 2;
pub const A3: u8 = 3;
/// 内部返回值寄存器（x64: RAX，arm64: X7）
pub const RET: u8 = 4;
/// 运行时 helper 使用的临时寄存器
pub const T0: u8 = 5;
pub const T1: u8 = 6;
pub const T2: u8 = 7;
pub const T3: u8 = 8;
pub const T4: u8 = 9;
pub const T5: u8 = 10;
pub const T6: u8 = 11;
pub const T7: u8 = 12;
pub const T8: u8 = 13;
/// 帧指针与栈指针
pub const FP: u8 = 14;
pub const SP: u8 = 15;
/// 目标 ABI 的寄存器参数（Win64: x64 RCX/RDX/R8/R9，arm64: X0..X5）
pub const ARG0: u8 = 16;
pub const ARG1: u8 = 17;
pub const ARG2: u8 = 18;
pub const ARG3: u8 = 19;
pub const ARG4: u8 = 20;
pub const ARG5: u8 = 21;
/// SysV Linux 用户函数与 syscall 参数（x64: RDI/RSI/RDX/RCX/R8/R9，arm64: X0..X5）
pub const SYSV_ARG0: u8 = 22;
pub const SYSV_ARG1: u8 = 23;
pub const SYSV_ARG2: u8 = 24;
pub const SYSV_ARG3: u8 = 25;
pub const SYSV_ARG4: u8 = 26;
pub const SYSV_ARG5: u8 = 27;
/// Linux syscall 号寄存器（x64: RAX，arm64: X8）
pub const SYSCALL_NUM: u8 = 28;
/// Darwin syscall 号寄存器（x64: RAX，arm64: X16）
pub const DARWIN_SYSCALL_NUM: u8 = 29;
/// Linux 系统调用第四参数寄存器（x64: R10，arm64: X3）
pub const SYSCALL_ARG3: u8 = 30;
pub const NREG: usize = 31;

/// 抽象条件码，屏蔽 x86 `cc` 与 AArch64 `NZCV` 条件差异。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cond {
    Eq,
    Ne,
    /// 有符号小于
    Lt,
    /// 有符号大于等于
    Ge,
    /// 有符号小于等于
    Le,
    /// 有符号大于
    Gt,
    /// 无符号小于
    Ult,
    /// 无符号大于等于
    Uge,
    /// 无符号大于
    Ugt,
    /// 无符号小于等于
    Ule,
    /// 有符号溢出（x64: O，arm64: V）
    Vs,
    /// 无溢出（x64: NO，arm64: VC）
    Vc,
}

/// 架构无关的机器码生成接口。
///
/// 分支与数据地址的回填使用「相对本段起点的偏移」约定：
/// - `call` / `jmp` / `jcc` 返回 4 字节占位字段相对段起点的偏移；
/// - `patch_branch(patch, target_off)` 由具体架构换算并写入相对位移；
/// - `lea_data` / `call_indirect_data` 返回可回填的位置，由 `patch_data` 完成回填。
pub trait MachineCode {
    /// Linux syscall 号：write / exit（随 CPU 架构变化，交叉编译时也必须正确）
    const LINUX_SYS_WRITE: i32;
    const LINUX_SYS_EXIT: i32;
    const LINUX_SYS_READ: i32;
    const LINUX_SYS_CLONE: i32;
    const LINUX_SYS_ACCESS: i32;
    const LINUX_SYS_MKDIR: i32;
    const LINUX_SYS_UNLINK: i32;
    const LINUX_SYS_RMDIR: i32;
    const LINUX_SYS_OPENAT: i32;
    const LINUX_SYS_CLOSE: i32;
    const LINUX_SYS_GETDENTS64: i32;
    /// Linux / Darwin gettimeofday syscall 号
    const LINUX_SYS_GETTIMEOFDAY: i32;
    const LINUX_SYS_GETRANDOM: i32;
    const LINUX_SYS_MMAP: i32;
    const DARWIN_SYS_GETTIMEOFDAY: i32;
    /// Linux nanosleep syscall 号
    const LINUX_SYS_NANOSLEEP: i32;
    /// Linux / Darwin getcwd syscall 号
    const LINUX_SYS_GETCWD: i32;
    const DARWIN_SYS_GETCWD: i32;
    /// Darwin BSD syscall 号：write / exit（x86-64 与 ARM64 同号）
    const DARWIN_SYS_WRITE: i32 = 4;
    const DARWIN_SYS_EXIT: i32 = 1;
    /// `push`/`pop` 单个寄存器占用的栈槽字节数（x64: 8，arm64: 16）
    const SLOT_SIZE: i32;
    fn new() -> Self;
    fn pos(&self) -> usize;
    fn buf(&self) -> &[u8];

    fn nop(&mut self);
    fn ret(&mut self);
    fn push(&mut self, r: u8);
    fn pop(&mut self, r: u8);
    /// 函数序言：保存帧指针（及返回地址寄存器），建立帧指针并分配 `frame_size` 字节栈空间
    fn enter_frame(&mut self, frame_size: i32);
    /// 函数尾声：释放栈空间并恢复帧指针（及返回地址寄存器）
    fn leave_frame(&mut self, frame_size: i32);

    fn mov_rr(&mut self, dst: u8, src: u8);
    /// 寄存器清零（x64 用 xor r32,r32；arm64 用 movz）
    fn clear_r(&mut self, dst: u8) { self.mov_imm32(dst, 0); }
    /// 写入 32 位有符号立即数并符号扩展到 64 位
    fn mov_imm32(&mut self, dst: u8, imm: i32);
    /// 写入任意 64 位立即数
    fn mov_imm64(&mut self, dst: u8, imm: u64);

    /// `[base + disp]` 读写（base 为抽象寄存器，disp 通常为较小的 8 位偏移）
    fn load_base(&mut self, dst: u8, base: u8, disp: i32);
    fn store_base(&mut self, base: u8, disp: i32, src: u8);
    /// 32 位读写（MMIO 寄存器常用宽度）。
    fn load_u32(&mut self, dst: u8, base: u8, disp: i32);
    fn store_u32(&mut self, base: u8, disp: i32, src: u8);
    /// 8/16 位读写，用于字节或半字寄存器。
    fn load_u8(&mut self, dst: u8, base: u8, disp: i32);
    fn store_u8(&mut self, base: u8, disp: i32, src: u8);
    fn load_u16(&mut self, dst: u8, base: u8, disp: i32);
    fn store_u16(&mut self, base: u8, disp: i32, src: u8);
    /// 内存屏障（MMIO 顺序保证）。
    fn memory_barrier(&mut self);
    /// `[FP + disp]` 与 `[SP + disp]` 读写
    fn load_fp(&mut self, dst: u8, disp: i32) { self.load_base(dst, FP, disp); }
    fn store_fp(&mut self, disp: i32, src: u8) { self.store_base(FP, disp, src); }
    fn load_sp(&mut self, dst: u8, disp: i32) { self.load_base(dst, SP, disp); }
    fn store_sp(&mut self, disp: i32, src: u8) { self.store_base(SP, disp, src); }

    /// `[base + index << scale]` 读写（scale 为 0..3，即 ×1/×2/×4/×8）
    fn load_indexed(&mut self, dst: u8, base: u8, index: u8, scale: u8);
    fn store_indexed(&mut self, base: u8, index: u8, scale: u8, src: u8);
    /// 零扩展读取单字节 `byte [base + index]`
    fn loadzx_byte_indexed(&mut self, dst: u8, base: u8, index: u8);
    /// 写单字节 `[base + disp]`
    fn store_byte(&mut self, base: u8, disp: i32, src: u8);
    /// 写单字节立即数 `[base]`
    fn store_byte_imm(&mut self, base: u8, imm: u8);

    fn add_rr(&mut self, dst: u8, src: u8);
    fn sub_rr(&mut self, dst: u8, src: u8);
    fn imul_rr(&mut self, dst: u8, src: u8);
    /// 带溢出检测的算术运算：返回条件跳转占位位置，由调用方 patch_branch 到错误标签
    fn add_checked(&mut self, dst: u8, src: u8) -> usize;
    fn sub_checked(&mut self, dst: u8, src: u8) -> usize;
    fn imul_checked(&mut self, dst: u8, src: u8) -> usize;
    fn neg_checked(&mut self, dst: u8) -> usize;
    fn and_rr(&mut self, dst: u8, src: u8);
    fn xor_rr(&mut self, dst: u8, src: u8);
    fn test_rr(&mut self, a: u8, b: u8);
    fn cmp_rr(&mut self, a: u8, b: u8);
    fn cmp_imm(&mut self, r: u8, imm: i32);
    fn cmp_mem_disp8_imm32(&mut self, base: u8, disp8: i8, imm: i32);
    fn inc_mem_disp8(&mut self, base: u8, disp8: i8);
    fn dec_mem_disp8(&mut self, base: u8, disp8: i8);
    fn inc_r(&mut self, r: u8);
    fn dec_r(&mut self, r: u8);
    fn neg_r(&mut self, r: u8);
    fn add_mem_indexed_r(&mut self, base: u8, index: u8, scale: u8, src: u8);
    fn add_u8_imm8(&mut self, r: u8, imm: u8);
    fn and_u8_imm8(&mut self, r: u8, imm: u8);

    /// 将条件结果以 0/1 写入 `dst`
    fn setcc(&mut self, cc: Cond, dst: u8);
    /// 无符号除法：`quotient = dividend / divisor`, `remainder = dividend % divisor`
    fn div_u(&mut self, dividend: u8, divisor: u8, quotient: u8, remainder: u8);
    /// 有符号除法（向零取整）：`quotient = dividend / divisor`, `remainder = dividend % divisor`
    fn div_s(&mut self, dividend: u8, divisor: u8, quotient: u8, remainder: u8);
    /// 按 `len` 字节从 `src` 复制到 `dst`，允许 clobber 三个寄存器
    fn copy_bytes(&mut self, dst: u8, src: u8, len: u8);

    fn and_sp_16(&mut self);
    fn sub_sp(&mut self, imm: i32);
    fn add_sp(&mut self, imm: i32);
    /// 发起系统调用（参数与破坏寄存器由目标 ABI 约定）
    fn syscall(&mut self);
    /// 将系统调用返回值统一搬运到 RET（x64 原生在 RET，ARM64 在 A0）
    fn syscall_return(&mut self);

    /// 取 `.data[off]` 的运行时地址（从 `from_rva` 处发出指令），返回回填位置
    fn lea_data(&mut self, dst: u8, target_rva: usize, from_rva: usize) -> usize;
    fn patch_data(&mut self, patch: usize, target_rva: usize, from_rva: usize);
    /// 通过 `.data[off]` 中的函数指针间接调用（Windows IAT / extern "C"），返回回填位置
    fn call_indirect_data(&mut self, target_rva: usize, from_rva: usize) -> usize;
    fn patch_indirect_data(&mut self, patch: usize, target_rva: usize, from_rva: usize);
    /// extern "C" 调用返回后，把 C 返回值寄存器搬到内部 RET（x64 的 rax 就是 RET；AArch64 是 x0）
    fn extern_return(&mut self) {}

    /// 以原子交换方式写入内存：`dst` 返回旧值
    fn atomic_xchg_mem(&mut self, dst: u8, base: u8, disp: i32);
    /// 相对调用 / 跳转 / 条件跳转，返回回填位置
    fn call(&mut self) -> usize;
    /// 通过寄存器中的绝对地址调用函数
    fn call_reg(&mut self, reg: u8);
    fn jmp(&mut self) -> usize;
    fn jcc(&mut self, cc: Cond) -> usize;
    /// `target_off` 是目标相对本段起点的有符号偏移
    fn patch_branch(&mut self, patch: usize, target_off: i64);
    /// 对已拼接进映像的机器码回填分支（与 `patch_branch` 语义相同）
    fn patch_code(buf: &mut [u8], patch: usize, target_off: i64);
    /// AArch64：把寄存器中的地址写入 VBAR_EL1（中断向量表基址）。其它架构为空操作。
    fn set_vbar(&mut self, _reg: u8) {}
    /// AArch64：`mrs dst, mpidr_el1`（读取当前核心 ID）。其它架构为空操作。
    fn read_mpidr(&mut self, _dst: u8) {}
    /// AArch64：`mrs dst, cntfrq_el0`（读取系统计数器频率）。其它架构为空操作。
    fn read_cntfrq(&mut self, _dst: u8) {}
    /// AArch64：`msr cntp_tval_el0, reg`（EL1 物理定时器初值）。其它架构为空操作。
    fn write_cntp_tval(&mut self, _reg: u8) {}
    /// AArch64：`msr cntp_ctl_el0, reg`（EL1 物理定时器控制，1 = 使能）。其它架构为空操作。
    fn write_cntp_ctl(&mut self, _reg: u8) {}
    /// AArch64：`msr daifclr, #2`（解除 IRQ 屏蔽）。其它架构为空操作。
    fn irq_unmask(&mut self) {}
    /// AArch64：`eret`（异常返回）。其它架构为空操作。
    fn exception_return(&mut self) {}
    /// AArch64：`mrs dst, sctlr_el1`（读系统控制寄存器）。其它架构为空操作。
    fn read_sctlr(&mut self, _dst: u8) {}
    /// AArch64：`msr sctlr_el1, reg`（写系统控制寄存器，bit0 = M 打开 MMU）。其它架构为空操作。
    fn write_sctlr(&mut self, _reg: u8) {}
    /// AArch64：`msr mair_el1, reg`（内存属性间接寄存器）。其它架构为空操作。
    fn write_mair(&mut self, _reg: u8) {}
    /// AArch64：`msr tcr_el1, reg`（转换控制寄存器）。其它架构为空操作。
    fn write_tcr(&mut self, _reg: u8) {}
    /// AArch64：`msr ttbr0_el1, reg`（EL1 用户/内核低地址页表基址）。其它架构为空操作。
    fn write_ttbr0(&mut self, _reg: u8) {}
    /// AArch64：`isb`（指令同步屏障）。其它架构为空操作。
    fn instruction_barrier(&mut self) {}
    /// AArch64：`dsb ish`（数据同步屏障）。其它架构为空操作。
    fn data_sync_barrier(&mut self) {}
}

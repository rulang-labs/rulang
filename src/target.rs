//! 跨平台 AOT 目标抽象：可执行映像布局（`Image`）+ 操作系统/ABI 原语（`TargetAbi`）。
//!
//! 设计要点：16B IR 的栈类型抽象解释、指令降级，以及内嵌运行时的绝大部分
//! （字符串表、整数转字符串、拼接、UTF-8 长度、字典序比较、栈深与容量检查）
//! 与操作系统和 CPU 架构无关。新增平台只需实现：
//! - `Image`：把 `.text` / `.data` 封装为 PE64 / ELF64 / Mach-O；
//! - `TargetAbi`：用户函数调用约定 + `stdout` / `stderr` / `exit` 三个原语；
//! - `MachineCode`（在 `mc.rs`）：CPU 指令编码。
//!
//! 内嵌 helper 之间统一使用内部调用约定 `A0..A3` 传参、`RET` 返回，与宿主 ABI 解耦；
//! 只有用户函数调用与 `rt_start` 入口按目标 ABI 传参，因此新增平台无需重写运行时。

use crate::mc::{MachineCode, Cond, A0, A1, A2, A3, RET, SP, T0, T1, T2, ARG0, ARG1, ARG2, ARG3, ARG4,
    SYSV_ARG0, SYSV_ARG1, SYSV_ARG2, SYSV_ARG3, SYSV_ARG4, SYSV_ARG5, SYSCALL_NUM,
    DARWIN_SYSCALL_NUM};
use crate::native_rt::RuntimeLayout;

/// 可执行映像的统一写入接口。
pub trait Image {
    fn text(&self) -> &[u8];
    fn text_mut(&mut self) -> &mut Vec<u8>;
    #[allow(dead_code)]
    fn data(&self) -> &[u8];
    fn data_mut(&mut self) -> &mut Vec<u8>;
    /// `.text` 相对映像基址的虚拟地址
    fn text_base(&self) -> usize;
    /// `.data` 相对映像基址的虚拟地址
    fn data_base(&self) -> usize;
    fn text_rva(&self, off: usize) -> usize { self.text_base() + off }
    fn data_rva(&self, off: usize) -> usize { self.data_base() + off }
    /// 导入函数槽在 `.data` 中的偏移（ELF/Mach-O 无导入表，返回 0）
    fn iat_offset(&self, _index: usize) -> usize { 0 }
    fn align_data(&mut self, align: usize) -> usize;
    fn add_data(&mut self, bytes: &[u8]) -> usize;
    fn add_u64_slot(&mut self) -> usize {
        let off = self.align_data(8);
        self.add_data(&0u64.to_le_bytes());
        off
    }
    fn build(&self) -> Result<Vec<u8>, String>;
}

/// `lea dst, [.data[off]]`（x64: RIP 相对；arm64: ADRP+ADD），立即回填位移。
pub fn lea_data<M: MachineCode, I: Image>(a: &mut M, base: usize, img: &I, dst: u8, off: usize) {
    let from = img.text_rva(base);
    let target = img.data_rva(off);
    let patch = a.lea_data(dst, target, from);
    a.patch_data(patch, target, from);
}

/// 通过 `.data[off]` 中的函数指针间接调用（Windows IAT）。
pub fn call_indirect<M: MachineCode, I: Image>(a: &mut M, base: usize, img: &I, off: usize) {
    let from = img.text_rva(base);
    let target = img.data_rva(off);
    let patch = a.call_indirect_data(target, from);
    a.patch_indirect_data(patch, target, from);
}

/// 计算实际映像基址并批量重定位静态字符串指针表。
///
/// PE (`DYNAMIC_BASE`)、静态 PIE ELF (`ET_DYN`) 与 Mach-O 都可能被加载到任意地址；
/// `.data` 中预存的静态字符串指针是相对映像基址的虚拟地址，启动时统一加上 `image_base`。
pub fn emit_relocate_static_strings<I: Image, M: MachineCode>(
    a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
) {
    lea_data(a, base, img, T0, rt.globals_off);
    a.mov_imm64(RET, (img.data_base() + rt.globals_off) as u64);
    a.sub_rr(T0, RET); // T0 = image_base
    if rt.static_str_count == 0 { return; }
    lea_data(a, base, img, T1, rt.str_ptrs_off);
    a.clear_r(T2);
    let loop_pos = a.pos();
    a.mov_imm32(RET, rt.static_str_count as i32);
    a.cmp_rr(T2, RET);
    let j_done = a.jcc(Cond::Uge);
    a.add_mem_indexed_r(T1, T2, 3, T0); // str_ptrs[i] += image_base
    a.inc_r(T2);
    let p = a.jmp();
    a.patch_branch(p, loop_pos as i64);
    let here = a.pos();
    a.patch_branch(j_done, here as i64);
}

/// 操作系统 / 调用约定抽象。
pub trait TargetAbi {
    /// 用户函数参数寄存器（前 `reg_arg_count()` 个），其余走栈
    fn arg_regs(&self) -> [u8; 6];
    fn reg_arg_count(&self) -> usize;
    /// 调用用户函数前调用方预留的 shadow space 字节数
    fn shadow_space<M: MachineCode>(&self) -> usize;
    /// `rt_start` 序言：栈对齐、静态字符串重定位、stdout/stderr 初始化
    fn emit_start_prologue<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    );
    /// `call main` 之前的额外准备（部分 ABI 需要在此处预留 shadow space）
    fn emit_before_main_call<I: Image, M: MachineCode>(
        &self, _a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout,
    ) {}
    /// `main` 返回后的进程退出
    fn emit_start_epilogue<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    );
    /// `rt_write`：内部约定 `A0=handle/fd, A1=ptr, A2=len`
    fn emit_write<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    );
    /// `rt_panic` 末尾以状态码 1 退出
    fn emit_exit_panic<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    );
}

// ---- Windows x64 / ARM64（PE64 + kernel32.dll） ----

pub struct Win64Abi;

impl TargetAbi for Win64Abi {
    fn arg_regs(&self) -> [u8; 6] { [ARG0, ARG1, ARG2, ARG3, 0, 0] }
    fn reg_arg_count(&self) -> usize { 4 }
    fn shadow_space<M: MachineCode>(&self) -> usize {
        if M::SLOT_SIZE == 8 { 32 } else { 0 } // x64 需要 32B shadow，ARM64 不需要
    }

    fn emit_start_prologue<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout) {
        use crate::pe::IAT_GET_STD_HANDLE;
        a.and_sp_16();
        emit_relocate_static_strings(a, base, img, rt);
        a.sub_sp(32); // Win64 shadow space：供后续全部调用复用
        a.mov_imm32(A0, -11); // STD_OUTPUT_HANDLE
        call_indirect(a, base, img, img.iat_offset(IAT_GET_STD_HANDLE));
        lea_data(a, base, img, T0, rt.globals_off);
        a.store_base(T0, crate::native_rt::OFF_STDOUT as i32, RET);
        a.mov_imm32(A0, -12); // STD_ERROR_HANDLE
        call_indirect(a, base, img, img.iat_offset(IAT_GET_STD_HANDLE));
        a.store_base(T0, crate::native_rt::OFF_STDERR as i32, RET);
    }

    fn emit_start_epilogue<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, _rt: &RuntimeLayout) {
        use crate::pe::IAT_EXIT_PROCESS;
        a.clear_r(A0);
        call_indirect(a, base, img, img.iat_offset(IAT_EXIT_PROCESS));
    }

    fn emit_write<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout) {
        use crate::pe::IAT_WRITE_FILE;
        let shadow = self.shadow_space::<M>();
        a.sub_sp((shadow + 8) as i32);
        a.clear_r(A3);
        lea_data(a, base, img, RET, rt.written_off);
        a.mov_rr(A3, RET);          // 参数4: lpNumberOfBytesWritten
        if M::SLOT_SIZE == 8 {
            a.clear_r(T0);
            a.store_sp(shadow as i32, T0); // x64 第 5 参走栈：lpOverlapped = NULL
        } else {
            a.clear_r(ARG4);               // ARM64 第 5 参用 X4
        }
        call_indirect(a, base, img, img.iat_offset(IAT_WRITE_FILE));
        a.add_sp((shadow + 8) as i32);
        a.ret();
    }

    fn emit_exit_panic<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, _rt: &RuntimeLayout) {
        use crate::pe::IAT_EXIT_PROCESS;
        a.mov_imm32(A0, 1);
        call_indirect(a, base, img, img.iat_offset(IAT_EXIT_PROCESS));
    }
}

// ---- Linux x86-64 / AArch64（静态 PIE ELF64 + 直接 syscall） ----

pub struct SysVLinuxAbi;

impl TargetAbi for SysVLinuxAbi {
    fn arg_regs(&self) -> [u8; 6] { [SYSV_ARG0, SYSV_ARG1, SYSV_ARG2, SYSV_ARG3, SYSV_ARG4, SYSV_ARG5] }
    fn reg_arg_count(&self) -> usize { 6 }
    fn shadow_space<M: MachineCode>(&self) -> usize { 0 }

    fn emit_start_prologue<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout) {
        a.and_sp_16();
        emit_relocate_static_strings(a, base, img, rt);
        // 直接 syscall，不需要动态链接器或 libc；stdout=1, stderr=2
        lea_data(a, base, img, T1, rt.globals_off);
        a.mov_imm32(RET, 1);
        a.store_base(T1, crate::native_rt::OFF_STDOUT as i32, RET);
        a.mov_imm32(RET, 2);
        a.store_base(T1, crate::native_rt::OFF_STDERR as i32, RET);
    }

    fn emit_start_epilogue<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.clear_r(SYSV_ARG0);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_EXIT);
        a.syscall();
    }

    fn emit_write<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        // A0=fd, A1=ptr, A2=len → syscall(write, fd, ptr, len)
        a.mov_rr(SYSV_ARG0, A0);
        a.mov_rr(SYSV_ARG1, A1);
        a.mov_rr(SYSV_ARG2, A2);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_WRITE);
        a.syscall();
        a.ret();
    }

    fn emit_exit_panic<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_imm32(SYSV_ARG0, 1);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_EXIT);
        a.syscall();
    }
}

// ---- AArch64 裸机（无 OS、无 libc；QEMU virt 串口与固定栈） ----

pub struct BareMetalAarch64Abi;

impl TargetAbi for BareMetalAarch64Abi {
    fn arg_regs(&self) -> [u8; 6] { [SYSV_ARG0, SYSV_ARG1, SYSV_ARG2, SYSV_ARG3, SYSV_ARG4, SYSV_ARG5] }
    fn reg_arg_count(&self) -> usize { 6 }
    fn shadow_space<M: MachineCode>(&self) -> usize { 0 }

    fn emit_start_prologue<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout) {
        // QEMU virt 的 RAM 从 0x40000000 开始；栈放在 0x44000000 向下生长。
        a.mov_imm64(T0, 0x4400_0000);
        a.mov_rr(SP, T0);
        a.and_sp_16();
        emit_relocate_static_strings(a, base, img, rt);
    }

    fn emit_start_epilogue<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        // 裸机没有进程退出；main 返回后停在当前指令。
        let here = a.pos();
        let p = a.jmp();
        a.patch_branch(p, here as i64);
    }

    fn emit_write<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        // 直接轮询 PL011 UART 数据寄存器：QEMU virt 的 UART0 位于 0x09000000。
        a.mov_imm64(T1, 0x0900_0000);
        a.clear_r(T0);
        let loop_pos = a.pos();
        a.cmp_rr(T0, A2);
        let j_done = a.jcc(Cond::Uge);
        a.loadzx_byte_indexed(T2, A1, T0);
        a.store_byte(T1, 0, T2);
        a.inc_r(T0);
        let p = a.jmp();
        a.patch_branch(p, loop_pos as i64);
        let here = a.pos();
        a.patch_branch(j_done, here as i64);
        a.ret();
    }

    fn emit_exit_panic<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        let here = a.pos();
        let p = a.jmp();
        a.patch_branch(p, here as i64);
    }
}

// ---- macOS x86-64 / ARM64（Mach-O + /usr/lib/dyld + Darwin 直接 syscall） ----

pub struct DarwinAbi;

impl TargetAbi for DarwinAbi {
    fn arg_regs(&self) -> [u8; 6] { [SYSV_ARG0, SYSV_ARG1, SYSV_ARG2, SYSV_ARG3, SYSV_ARG4, SYSV_ARG5] }
    fn reg_arg_count(&self) -> usize { 6 }
    fn shadow_space<M: MachineCode>(&self) -> usize { 0 }

    fn emit_start_prologue<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout) {
        a.and_sp_16();
        emit_relocate_static_strings(a, base, img, rt);
        // 无 libc：stdout=1, stderr=2；Darwin BSD syscall write=4, exit=1
        lea_data(a, base, img, T1, rt.globals_off);
        a.mov_imm32(RET, 1);
        a.store_base(T1, crate::native_rt::OFF_STDOUT as i32, RET);
        a.mov_imm32(RET, 2);
        a.store_base(T1, crate::native_rt::OFF_STDERR as i32, RET);
    }

    fn emit_start_epilogue<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.clear_r(SYSV_ARG0);
        a.mov_imm32(DARWIN_SYSCALL_NUM, M::DARWIN_SYS_EXIT);
        a.syscall();
    }

    fn emit_write<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        // A0=fd, A1=ptr, A2=len → syscall(write, fd, ptr, len)
        a.mov_rr(SYSV_ARG0, A0);
        a.mov_rr(SYSV_ARG1, A1);
        a.mov_rr(SYSV_ARG2, A2);
        a.mov_imm32(DARWIN_SYSCALL_NUM, M::DARWIN_SYS_WRITE);
        a.syscall();
        a.ret();
    }

    fn emit_exit_panic<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_imm32(SYSV_ARG0, 1);
        a.mov_imm32(DARWIN_SYSCALL_NUM, M::DARWIN_SYS_EXIT);
        a.syscall();
    }
}

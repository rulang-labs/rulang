//! 跨平台 AOT 目标抽象：可执行映像布局（`Image`）+ 操作系统/ABI 原语（`TargetAbi`）。
//!
//! 设计要点：16B IR 的栈类型抽象解释、指令降级，以及内嵌运行时的绝大部分
//! （字符串表、整数转字符串、拼接、UTF-8 长度、字典序比较、栈深与容量检查）
//! 与操作系统无关，在 Windows / Linux 之间 100% 共享。
//! 每个平台只需实现：
//! - `Image`：把 `.text` / `.data` 封装为 PE64 或 ELF64；
//! - `TargetAbi`：用户函数调用约定 + `stdout` / `stderr` / `exit` 三个原语。
//!
//! 内嵌 helper 之间统一使用内部调用约定 `RCX/RDX/R8/R9`，与宿主 ABI 解耦；
//! 只有用户函数调用与 `rt_start` 入口按目标 ABI 传参，因此新增平台无需重写运行时。

use crate::native_rt::RuntimeLayout;
use crate::x64::*;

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
    /// 导入函数槽在 `.data` 中的偏移（ELF 无导入表，返回 0）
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

/// 回填 RIP 相对指令末尾的 32 位位移。
pub fn write_rip_disp<I: Image>(a: &mut Asm, img: &I, abs_patch: usize, target_rva: usize) {
    let from_rva = img.text_rva(abs_patch + 4);
    let rel = (target_rva as i64 - from_rva as i64) as i32;
    let local = a.buf.len() - 4;
    a.buf[local..local + 4].copy_from_slice(&rel.to_le_bytes());
}

/// `lea dst, [rip + .data[off]]`
pub fn lea_data<I: Image>(a: &mut Asm, base: usize, img: &I, dst: u8, off: usize) {
    let p = a.lea_r_rip(dst);
    write_rip_disp(a, img, base + p, img.data_rva(off));
}

/// `call [rip + .data[off]]`（Windows 通过 IAT 间接调用 kernel32）
pub fn call_indirect<I: Image>(a: &mut Asm, base: usize, img: &I, off: usize) {
    let p = a.call_rip();
    write_rip_disp(a, img, base + p, img.data_rva(off));
}

/// 计算实际映像基址并批量重定位静态字符串指针表。
///
/// PE (`DYNAMIC_BASE`) 与静态 PIE ELF (`ET_DYN`) 都可能被加载到任意地址；
/// 代码全部 RIP 相对、无需重定位节，但 `.data` 中预存的静态字符串指针是相对
/// 映像基址的虚拟地址，启动时在这里统一加上 `image_base`。
pub fn emit_relocate_static_strings<I: Image>(
    a: &mut Asm, base: usize, img: &I, rt: &RuntimeLayout,
) {
    lea_data(a, base, img, R10, rt.globals_off);
    a.mov_r_imm64(RAX, (img.data_base() + rt.globals_off) as u64);
    a.sub_rr(R10, RAX); // r10 = image_base
    if rt.static_str_count == 0 { return; }
    lea_data(a, base, img, R11, rt.str_ptrs_off);
    a.xor_r32_r32(R12, R12);
    let loop_pos = a.pos();
    a.mov_r_imm64(RAX, rt.static_str_count as u64);
    a.cmp_rr(R12, RAX);
    let j_done = a.jcc_rel32(CC_AE);
    a.add_mem_indexed_r(R11, R12, 3, R10); // str_ptrs[i] += image_base
    a.inc_r(R12);
    let p = a.jmp_rel32();
    a.patch_rel32(p, loop_pos as i64 - base as i64);
    let here = a.pos();
    a.patch_rel32(j_done, here as i64 - base as i64);
}

/// 操作系统 / 调用约定抽象。
pub trait TargetAbi {
    /// 用户函数参数寄存器（前 `reg_arg_count()` 个），其余走栈
    fn arg_regs(&self) -> [u8; 6];
    fn reg_arg_count(&self) -> usize;
    /// 调用用户函数前调用方预留的 shadow space 字节数
    fn shadow_space(&self) -> usize;
    /// `rt_start` 序言：栈对齐、静态字符串重定位、stdout/stderr 初始化
    fn emit_start_prologue<I: Image>(&self, a: &mut Asm, base: usize, img: &I, rt: &RuntimeLayout);
    /// `call main` 之前的额外准备（部分 ABI 需要在此处预留 shadow space）
    fn emit_before_main_call<I: Image>(&self, _a: &mut Asm, _base: usize, _img: &I, _rt: &RuntimeLayout) {}
    /// `main` 返回后的进程退出
    fn emit_start_epilogue<I: Image>(&self, a: &mut Asm, base: usize, img: &I, rt: &RuntimeLayout);
    /// `rt_write`：内部约定 `RCX=handle/fd, RDX=ptr, R8=len`
    fn emit_write<I: Image>(&self, a: &mut Asm, base: usize, img: &I, rt: &RuntimeLayout);
    /// `rt_panic` 末尾以状态码 1 退出
    fn emit_exit_panic<I: Image>(&self, a: &mut Asm, base: usize, img: &I, rt: &RuntimeLayout);
}

// ---- Windows x64（PE64 + kernel32.dll） ----

pub struct Win64Abi;

impl TargetAbi for Win64Abi {
    fn arg_regs(&self) -> [u8; 6] { [RCX, RDX, R8, R9, 0, 0] }
    fn reg_arg_count(&self) -> usize { 4 }
    fn shadow_space(&self) -> usize { 32 }

    fn emit_start_prologue<I: Image>(&self, a: &mut Asm, base: usize, img: &I, rt: &RuntimeLayout) {
        use crate::pe::IAT_GET_STD_HANDLE;
        a.and_rsp_16();
        emit_relocate_static_strings(a, base, img, rt);
        a.sub_rsp(32); // Win64 shadow space：供后续全部调用复用
        a.mov_r_imm32(RCX, -11); // STD_OUTPUT_HANDLE
        call_indirect(a, base, img, img.iat_offset(IAT_GET_STD_HANDLE));
        lea_data(a, base, img, R10, rt.globals_off);
        a.mov_mem_r(R10, crate::native_rt::OFF_STDOUT as i32, RAX);
        a.mov_r_imm32(RCX, -12); // STD_ERROR_HANDLE
        call_indirect(a, base, img, img.iat_offset(IAT_GET_STD_HANDLE));
        a.mov_mem_r(R10, crate::native_rt::OFF_STDERR as i32, RAX);
    }

    fn emit_start_epilogue<I: Image>(&self, a: &mut Asm, base: usize, img: &I, _rt: &RuntimeLayout) {
        use crate::pe::IAT_EXIT_PROCESS;
        a.xor_r32_r32(RCX, RCX);
        call_indirect(a, base, img, img.iat_offset(IAT_EXIT_PROCESS));
    }

    fn emit_write<I: Image>(&self, a: &mut Asm, base: usize, img: &I, rt: &RuntimeLayout) {
        use crate::pe::IAT_WRITE_FILE;
        a.sub_rsp(40); // 32B shadow + 第 5 个参数 lpOverlapped
        a.xor_r32_r32(R9, R9);
        lea_data(a, base, img, RAX, rt.written_off);
        a.mov_rr(R9, RAX);          // 参数4: lpNumberOfBytesWritten
        a.xor_r32_r32(R10, R10);
        a.store_rsp(R10, 32);       // 参数5: lpOverlapped = NULL
        call_indirect(a, base, img, img.iat_offset(IAT_WRITE_FILE));
        a.add_rsp(40);
        a.ret();
    }

    fn emit_exit_panic<I: Image>(&self, a: &mut Asm, base: usize, img: &I, _rt: &RuntimeLayout) {
        use crate::pe::IAT_EXIT_PROCESS;
        a.mov_r_imm32(RCX, 1);
        call_indirect(a, base, img, img.iat_offset(IAT_EXIT_PROCESS));
    }
}

// ---- Linux x86-64（静态 PIE ELF64 + SysV ABI + 直接 syscall） ----

pub struct SysVLinuxAbi;

const SYS_WRITE: i32 = 1;
const SYS_EXIT: i32 = 60;

impl TargetAbi for SysVLinuxAbi {
    fn arg_regs(&self) -> [u8; 6] { [RDI, RSI, RDX, RCX, R8, R9] }
    fn reg_arg_count(&self) -> usize { 6 }
    fn shadow_space(&self) -> usize { 0 }

    fn emit_start_prologue<I: Image>(&self, a: &mut Asm, base: usize, img: &I, rt: &RuntimeLayout) {
        a.and_rsp_16();
        emit_relocate_static_strings(a, base, img, rt);
        // 直接 syscall，不需要动态链接器或 libc；stdout=1, stderr=2
        lea_data(a, base, img, R11, rt.globals_off);
        a.mov_r_imm64(RAX, 1);
        a.mov_mem_r(R11, crate::native_rt::OFF_STDOUT as i32, RAX);
        a.mov_r_imm64(RAX, 2);
        a.mov_mem_r(R11, crate::native_rt::OFF_STDERR as i32, RAX);
    }

    fn emit_start_epilogue<I: Image>(&self, a: &mut Asm, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.xor_r32_r32(RDI, RDI);
        a.mov_r_imm32(RAX, SYS_EXIT);
        a.syscall();
    }

    fn emit_write<I: Image>(&self, a: &mut Asm, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        // RCX=fd, RDX=ptr, R8=len → Linux syscall(write, fd, ptr, len)
        // Linux syscall 参数依次为 RDI/RSI/RDX/R10/R8/R9，fd 必须在 RDI
        a.mov_rr(RDI, RCX);
        a.mov_rr(RSI, RDX);
        a.mov_rr(RDX, R8);
        a.mov_r_imm32(RAX, SYS_WRITE);
        a.syscall();
        a.ret();
    }

    fn emit_exit_panic<I: Image>(&self, a: &mut Asm, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_r_imm32(RDI, 1);
        a.mov_r_imm32(RAX, SYS_EXIT);
        a.syscall();
    }
}

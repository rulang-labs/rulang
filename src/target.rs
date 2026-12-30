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

use crate::mc::{MachineCode, Cond, A0, A1, A2, A3, RET, SP, T0, T1, T2, T3, T4, T5, T7, ARG0, ARG1, ARG2, ARG3, ARG4,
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

/// 从进程启动栈保存 `envp` 指针：栈布局为 `[argc][argv...][NULL][envp...]`。
fn emit_capture_envp<I: Image, M: MachineCode>(
    a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
) {
    a.load_sp(T0, 0);
    a.mov_rr(T1, SP);
    a.mov_imm32(T2, 2);
    a.add_rr(T0, T2);
    a.mov_imm32(T2, 8);
    a.imul_rr(T0, T2);
    a.add_rr(T1, T0);
    lea_data(a, base, img, T0, rt.globals_off);
    a.store_base(T0, crate::native_rt::OFF_ENVP as i32, T1);
}

/// 在保存的 `envp` 中查找 `NAME=VALUE`。
fn emit_envp_lookup<I: Image, M: MachineCode>(
    a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
) {
    lea_data(a, base, img, T0, rt.globals_off);
    a.load_base(T7, T0, crate::native_rt::OFF_ENVP as i32);
    let env_loop = a.pos();
    a.load_base(T0, T7, 0);
    a.test_rr(T0, T0);
    let not_found = a.jcc(Cond::Eq);
    a.clear_r(T1);
    let cmp_loop = a.pos();
    a.cmp_rr(T1, A1);
    let cmp_match = a.jcc(Cond::Ge);
    a.mov_rr(T2, A0);
    a.add_rr(T2, T1);
    a.load_u8(T3, T2, 0);
    a.mov_rr(T2, T0);
    a.add_rr(T2, T1);
    a.load_u8(T4, T2, 0);
    a.cmp_rr(T3, T4);
    let mismatch = a.jcc(Cond::Ne);
    a.inc_r(T1);
    let cmp_back = a.jmp();
    a.patch_branch(cmp_back, cmp_loop as i64);
    let cmp_match_pos = a.pos();
    a.patch_branch(cmp_match, cmp_match_pos as i64);
    a.mov_rr(T2, T0);
    a.add_rr(T2, A1);
    a.load_u8(T3, T2, 0);
    a.cmp_imm(T3, b'=' as i32);
    let not_equal = a.jcc(Cond::Ne);
    a.mov_imm32(T4, 1);
    a.add_rr(T2, T4);
    a.clear_r(T3);
    let copy_loop = a.pos();
    a.mov_imm32(T4, 1);
    a.mov_rr(T5, A3);
    a.sub_rr(T5, T4);
    a.cmp_rr(T3, T5);
    let copy_full = a.jcc(Cond::Uge);
    a.load_u8(T4, T2, 0);
    a.test_rr(T4, T4);
    let copy_done = a.jcc(Cond::Eq);
    a.mov_rr(T5, A2);
    a.add_rr(T5, T3);
    a.store_byte(T5, 0, T4);
    a.inc_r(T2);
    a.inc_r(T3);
    let copy_back = a.jmp();
    a.patch_branch(copy_back, copy_loop as i64);
    let copy_after = a.pos();
    a.patch_branch(copy_full, copy_after as i64);
    a.patch_branch(copy_done, copy_after as i64);
    a.mov_rr(RET, T3);
    let found_done = a.jmp();
    let next_pos = a.pos();
    a.patch_branch(not_equal, next_pos as i64);
    a.patch_branch(mismatch, next_pos as i64);
    a.mov_imm32(T4, 8);
    a.add_rr(T7, T4);
    let env_back = a.jmp();
    a.patch_branch(env_back, env_loop as i64);
    let not_found_pos = a.pos();
    a.patch_branch(not_found, not_found_pos as i64);
    a.clear_r(RET);
    let end_pos = a.pos();
    a.patch_branch(found_done, end_pos as i64);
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
    /// `rt_read_stdin`：`A0=buffer, A1=capacity`，返回读取字节数，失败返回 <= 0
    fn emit_read_stdin<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    );
    /// `rt_panic` 末尾以状态码 1 退出
    fn emit_exit_panic<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    );
    /// `rt_now_ms`：无参数，返回 Unix epoch 毫秒
    fn emit_now_ms<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    );
    /// `rt_os_random`：`A0=缓冲区, A1=长度`，返回 0 表示成功，非 0 表示熵源不可用
    fn emit_random_bytes<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    );
    /// `std::io::exit`：`A0=退出码`，不返回
    fn emit_exit<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    );
    /// `rt_sleep_ms`：`A0=毫秒`，休眠后返回
    fn emit_sleep_ms<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    );
    /// 读取当前工作目录到缓冲区：`A0=ptr, A1=capacity`，返回字节长度或错误码
    fn emit_cwd<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    );
    /// 读取环境变量：`A0=name_cstr, A1=name_len, A2=buf, A3=capacity`，返回字节长度
    fn emit_env_get<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    );
    /// 获取完整环境块：返回 `A0=块指针`，`A1=格式`（0=char∗ 数组，1=连续 NUL 分隔块）
    fn emit_env_all_open<I: Image, M: MachineCode>(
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

    fn emit_read_stdin<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout) {
        use crate::pe::{IAT_GET_STD_HANDLE, IAT_READ_FILE};
        let shadow = self.shadow_space::<M>();
        let frame = shadow as i32 + 40;
        a.sub_sp(frame);
        a.store_sp((shadow + 8) as i32, A0);
        a.store_sp((shadow + 16) as i32, A1);
        a.mov_imm32(ARG0, -10);
        call_indirect(a, base, img, img.iat_offset(IAT_GET_STD_HANDLE));
        a.store_sp((shadow + 32) as i32, RET);
        a.load_sp(ARG1, (shadow + 8) as i32);
        a.load_sp(ARG2, (shadow + 16) as i32);
        lea_data(a, base, img, T1, rt.written_off);
        a.mov_rr(ARG3, T1);
        if M::SLOT_SIZE == 8 {
            a.clear_r(T0);
            a.store_sp(shadow as i32, T0);
        } else {
            a.clear_r(ARG4);
        }
        a.load_sp(ARG0, (shadow + 32) as i32);
        call_indirect(a, base, img, img.iat_offset(IAT_READ_FILE));
        lea_data(a, base, img, T0, rt.written_off);
        a.load_base(RET, T0, 0);
        a.add_sp(frame);
        a.ret();
    }

    fn emit_exit_panic<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, _rt: &RuntimeLayout) {
        use crate::pe::IAT_EXIT_PROCESS;
        a.mov_imm32(A0, 1);
        call_indirect(a, base, img, img.iat_offset(IAT_EXIT_PROCESS));
    }

    fn emit_exit<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, _rt: &RuntimeLayout) {
        use crate::pe::IAT_EXIT_PROCESS;
        let shadow = self.shadow_space::<M>();
        a.sub_sp(shadow as i32);
        a.mov_rr(ARG0, A0);
        call_indirect(a, base, img, img.iat_offset(IAT_EXIT_PROCESS));
    }

    fn emit_now_ms<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, _rt: &RuntimeLayout) {
        use crate::pe::IAT_GET_SYSTEM_TIME_AS_FILE_TIME;
        let shadow = self.shadow_space::<M>();
        a.sub_sp((shadow + 16) as i32);
        a.mov_rr(ARG0, SP);
        call_indirect(a, base, img, img.iat_offset(IAT_GET_SYSTEM_TIME_AS_FILE_TIME));
        a.load_sp(T0, 0);
        a.mov_imm32(T1, 10000);
        a.div_s(T0, T1, T3, T4);
        a.mov_imm64(T1, 11644473600000);
        a.sub_rr(T3, T1);
        a.mov_rr(RET, T3);
        a.add_sp((shadow + 16) as i32);
        a.ret();
    }

    fn emit_random_bytes<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, _rt: &RuntimeLayout) {
        use crate::pe::IAT_BCRYPT_GEN_RANDOM;
        let shadow = self.shadow_space::<M>();
        a.test_rr(A1, A1);
        let zero = a.jcc(Cond::Eq);
        a.sub_sp(shadow as i32);
        a.clear_r(ARG0);
        a.mov_rr(ARG1, A0);
        a.mov_rr(ARG2, A1);
        a.mov_imm32(ARG3, 2);
        call_indirect(a, base, img, img.iat_offset(IAT_BCRYPT_GEN_RANDOM));
        a.add_sp(shadow as i32);
        a.test_rr(RET, RET);
        let fail = a.jcc(Cond::Ne);
        a.clear_r(RET);
        let done = a.jmp();
        let fail_pos = a.pos();
        a.patch_branch(fail, fail_pos as i64);
        a.mov_imm32(RET, 1);
        let zpos = a.pos();
        a.patch_branch(zero, zpos as i64);
        a.clear_r(RET);
        let done_pos = a.pos();
        a.patch_branch(done, done_pos as i64);
        a.ret();
    }

    fn emit_sleep_ms<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, _rt: &RuntimeLayout) {
        use crate::pe::IAT_SLEEP;
        let shadow = self.shadow_space::<M>();
        a.test_rr(A0, A0);
        let skip = a.jcc(Cond::Le);
        a.sub_sp(shadow as i32);
        a.mov_rr(ARG0, A0);
        call_indirect(a, base, img, img.iat_offset(IAT_SLEEP));
        a.add_sp(shadow as i32);
        let done = a.pos();
        a.patch_branch(skip, done as i64);
        a.clear_r(RET);
        a.ret();
    }

    fn emit_cwd<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, _rt: &RuntimeLayout) {
        use crate::pe::IAT_GET_CURRENT_DIRECTORY_A;
        let shadow = self.shadow_space::<M>();
        a.sub_sp(shadow as i32);
        a.mov_rr(ARG0, A1);
        a.mov_rr(ARG1, A0);
        call_indirect(a, base, img, img.iat_offset(IAT_GET_CURRENT_DIRECTORY_A));
        a.add_sp(shadow as i32);
    }

    fn emit_env_get<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, _rt: &RuntimeLayout) {
        use crate::pe::IAT_GET_ENVIRONMENT_VARIABLE_A;
        let shadow = self.shadow_space::<M>();
        a.sub_sp(shadow as i32);
        a.mov_rr(ARG0, A0);
        a.mov_rr(ARG1, A2);
        a.mov_rr(ARG2, A3);
        call_indirect(a, base, img, img.iat_offset(IAT_GET_ENVIRONMENT_VARIABLE_A));
        a.add_sp(shadow as i32);
    }

    fn emit_env_all_open<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, _rt: &RuntimeLayout) {
        use crate::pe::IAT_GET_ENVIRONMENT_STRINGS_A;
        let shadow = self.shadow_space::<M>();
        a.sub_sp(shadow as i32);
        call_indirect(a, base, img, img.iat_offset(IAT_GET_ENVIRONMENT_STRINGS_A));
        a.add_sp(shadow as i32);
        a.mov_rr(A0, RET);
        a.mov_imm32(A1, 1);
    }
}

// ---- Linux x86-64 / AArch64（静态 PIE ELF64 + 直接 syscall） ----

pub struct SysVLinuxAbi;

impl TargetAbi for SysVLinuxAbi {
    fn arg_regs(&self) -> [u8; 6] { [SYSV_ARG0, SYSV_ARG1, SYSV_ARG2, SYSV_ARG3, SYSV_ARG4, SYSV_ARG5] }
    fn reg_arg_count(&self) -> usize { 6 }
    fn shadow_space<M: MachineCode>(&self) -> usize { 0 }

    fn emit_start_prologue<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout) {
        emit_capture_envp(a, base, img, rt);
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

    fn emit_read_stdin<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.clear_r(SYSV_ARG0);
        a.mov_rr(SYSV_ARG1, A0);
        a.mov_rr(SYSV_ARG2, A1);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_READ);
        a.syscall();
        a.syscall_return();
        a.ret();
    }

    fn emit_exit_panic<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_imm32(SYSV_ARG0, 1);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_EXIT);
        a.syscall();
    }

    fn emit_exit<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_rr(SYSV_ARG0, A0);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_EXIT);
        a.syscall();
    }

    fn emit_now_ms<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.sub_sp(32);
        a.mov_rr(SYSV_ARG0, SP);
        a.clear_r(SYSV_ARG1);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_GETTIMEOFDAY);
        a.syscall();
        a.load_u32(T2, SP, 8);
        a.mov_imm32(T1, 1000);
        a.div_s(T2, T1, T3, T4);
        a.load_sp(T0, 0);
        a.mov_imm32(T1, 1000);
        a.imul_rr(T0, T1);
        a.add_rr(T0, T3);
        a.mov_rr(RET, T0);
        a.add_sp(32);
        a.ret();
    }

    fn emit_random_bytes<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_rr(T3, A0);
        a.mov_rr(T4, A1);
        let loop_pos = a.pos();
        a.test_rr(T4, T4);
        let done = a.jcc(Cond::Eq);
        a.mov_rr(SYSV_ARG0, T3);
        a.mov_rr(SYSV_ARG1, T4);
        a.clear_r(SYSV_ARG2);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_GETRANDOM);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let negative = a.jcc(Cond::Lt);
        let zero = a.jcc(Cond::Eq);
        a.add_rr(T3, RET);
        a.sub_rr(T4, RET);
        let back = a.jmp();
        a.patch_branch(back, loop_pos as i64);
        let negative_pos = a.pos();
        a.patch_branch(negative, negative_pos as i64);
        a.cmp_imm(RET, -4);
        let interrupted = a.jcc(Cond::Eq);
        let bad = a.jmp();
        let interrupted_pos = a.pos();
        a.patch_branch(interrupted, interrupted_pos as i64);
        let retry = a.jmp();
        a.patch_branch(retry, loop_pos as i64);
        let zero_pos = a.pos();
        a.patch_branch(zero, zero_pos as i64);
        let bad_after_zero = a.jmp();
        let bad_pos = a.pos();
        a.patch_branch(bad, bad_pos as i64);
        a.patch_branch(bad_after_zero, bad_pos as i64);
        a.mov_imm32(RET, 1);
        a.ret();
        let done_pos = a.pos();
        a.patch_branch(done, done_pos as i64);
        a.clear_r(RET);
        a.ret();
    }

    fn emit_sleep_ms<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.test_rr(A0, A0);
        let skip = a.jcc(Cond::Le);
        a.sub_sp(32);
        a.mov_rr(T0, A0);
        a.mov_imm32(T1, 1000);
        a.div_s(T0, T1, T3, T4);
        a.store_sp(0, T3);
        a.mov_imm32(T1, 1_000_000);
        a.imul_rr(T4, T1);
        a.store_sp(8, T4);
        a.mov_rr(SYSV_ARG0, SP);
        a.clear_r(SYSV_ARG1);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_NANOSLEEP);
        a.syscall();
        a.add_sp(32);
        let done = a.pos();
        a.patch_branch(skip, done as i64);
        a.clear_r(RET);
        a.ret();
    }

    fn emit_cwd<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_rr(SYSV_ARG0, A0);
        a.mov_rr(SYSV_ARG1, A1);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_GETCWD);
        a.syscall();
    }

    fn emit_env_get<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout) {
        emit_envp_lookup(a, base, img, rt);
    }

    fn emit_env_all_open<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout) {
        lea_data(a, base, img, T0, rt.globals_off);
        a.load_base(A0, T0, crate::native_rt::OFF_ENVP as i32);
        a.clear_r(A1);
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

    fn emit_read_stdin<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.clear_r(RET);
        a.ret();
    }

    fn emit_exit_panic<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        let here = a.pos();
        let p = a.jmp();
        a.patch_branch(p, here as i64);
    }

    fn emit_exit<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        let here = a.pos();
        let p = a.jmp();
        a.patch_branch(p, here as i64);
    }

    fn emit_now_ms<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.clear_r(RET);
        a.ret();
    }

    fn emit_random_bytes<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_imm32(RET, 1);
        a.ret();
    }

    fn emit_sleep_ms<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.clear_r(RET);
        a.ret();
    }

    fn emit_cwd<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_imm32(T0, b'.' as i32);
        a.store_byte(A0, 0, T0);
        a.mov_imm32(RET, 1);
    }

    fn emit_env_get<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.clear_r(RET);
    }

    fn emit_env_all_open<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.clear_r(A0);
        a.clear_r(A1);
    }
}

// ---- macOS x86-64 / ARM64（Mach-O + /usr/lib/dyld + Darwin 直接 syscall） ----

pub struct DarwinAbi;

impl TargetAbi for DarwinAbi {
    fn arg_regs(&self) -> [u8; 6] { [SYSV_ARG0, SYSV_ARG1, SYSV_ARG2, SYSV_ARG3, SYSV_ARG4, SYSV_ARG5] }
    fn reg_arg_count(&self) -> usize { 6 }
    fn shadow_space<M: MachineCode>(&self) -> usize { 0 }

    fn emit_start_prologue<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout) {
        emit_capture_envp(a, base, img, rt);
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

    fn emit_read_stdin<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.clear_r(SYSV_ARG0);
        a.mov_rr(SYSV_ARG1, A0);
        a.mov_rr(SYSV_ARG2, A1);
        a.mov_imm32(DARWIN_SYSCALL_NUM, 3);
        a.syscall();
        a.syscall_return();
        a.ret();
    }

    fn emit_exit_panic<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_imm32(SYSV_ARG0, 1);
        a.mov_imm32(DARWIN_SYSCALL_NUM, M::DARWIN_SYS_EXIT);
        a.syscall();
    }

    fn emit_exit<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_rr(SYSV_ARG0, A0);
        a.mov_imm32(DARWIN_SYSCALL_NUM, M::DARWIN_SYS_EXIT);
        a.syscall();
    }

    fn emit_now_ms<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.sub_sp(32);
        a.mov_rr(SYSV_ARG0, SP);
        a.clear_r(SYSV_ARG1);
        a.mov_imm32(DARWIN_SYSCALL_NUM, M::DARWIN_SYS_GETTIMEOFDAY);
        a.syscall();
        a.load_u32(T2, SP, 8);
        a.mov_imm32(T1, 1000);
        a.div_s(T2, T1, T3, T4);
        a.load_sp(T0, 0);
        a.mov_imm32(T1, 1000);
        a.imul_rr(T0, T1);
        a.add_rr(T0, T3);
        a.mov_rr(RET, T0);
        a.add_sp(32);
        a.ret();
    }

    fn emit_random_bytes<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_rr(T3, A0);
        a.mov_rr(T4, A1);
        let loop_pos = a.pos();
        a.test_rr(T4, T4);
        let done = a.jcc(Cond::Eq);
        a.mov_rr(T5, T4);
        a.cmp_imm(T5, 256);
        let chunk_ok = a.jcc(Cond::Le);
        a.mov_imm32(T5, 256);
        let chunk_ready = a.pos();
        a.patch_branch(chunk_ok, chunk_ready as i64);
        a.mov_rr(SYSV_ARG0, T3);
        a.mov_rr(SYSV_ARG1, T5);
        a.mov_imm32(DARWIN_SYSCALL_NUM, 500);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let fail = a.jcc(Cond::Ne);
        a.add_rr(T3, T5);
        a.sub_rr(T4, T5);
        let back = a.jmp();
        a.patch_branch(back, loop_pos as i64);
        let fail_pos = a.pos();
        a.patch_branch(fail, fail_pos as i64);
        a.mov_imm32(RET, 1);
        a.ret();
        let done_pos = a.pos();
        a.patch_branch(done, done_pos as i64);
        a.clear_r(RET);
        a.ret();
    }

    fn emit_sleep_ms<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.test_rr(A0, A0);
        let skip = a.jcc(Cond::Le);
        a.sub_sp(48);
        a.store_sp(16, A0);
        a.mov_rr(SYSV_ARG0, SP);
        a.clear_r(SYSV_ARG1);
        a.mov_imm32(DARWIN_SYSCALL_NUM, M::DARWIN_SYS_GETTIMEOFDAY);
        a.syscall();
        a.load_u32(T2, SP, 8);
        a.mov_imm32(T1, 1000);
        a.div_s(T2, T1, T3, T4);
        a.load_sp(T0, 0);
        a.mov_imm32(T1, 1000);
        a.imul_rr(T0, T1);
        a.add_rr(T0, T3);
        a.load_sp(T1, 16);
        a.add_rr(T0, T1);
        a.store_sp(24, T0);
        let loop_pos = a.pos();
        a.mov_rr(SYSV_ARG0, SP);
        a.clear_r(SYSV_ARG1);
        a.mov_imm32(DARWIN_SYSCALL_NUM, M::DARWIN_SYS_GETTIMEOFDAY);
        a.syscall();
        a.load_u32(T2, SP, 8);
        a.mov_imm32(T1, 1000);
        a.div_s(T2, T1, T3, T4);
        a.load_sp(T0, 0);
        a.mov_imm32(T1, 1000);
        a.imul_rr(T0, T1);
        a.add_rr(T0, T3);
        a.load_sp(T1, 24);
        a.cmp_rr(T0, T1);
        let back = a.jcc(Cond::Lt);
        a.patch_branch(back, loop_pos as i64);
        a.add_sp(48);
        let done = a.pos();
        a.patch_branch(skip, done as i64);
        a.clear_r(RET);
        a.ret();
    }

    fn emit_cwd<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_rr(T7, A0);
        a.mov_rr(SYSV_ARG0, A0);
        a.mov_rr(SYSV_ARG1, A1);
        a.mov_imm32(DARWIN_SYSCALL_NUM, M::DARWIN_SYS_GETCWD);
        a.syscall();
        a.clear_r(RET);
        let loop_pos = a.pos();
        a.mov_rr(T0, T7);
        a.add_rr(T0, RET);
        a.load_u8(T1, T0, 0);
        a.test_rr(T1, T1);
        let done = a.jcc(Cond::Eq);
        a.inc_r(RET);
        let back = a.jmp();
        a.patch_branch(back, loop_pos as i64);
        let done_pos = a.pos();
        a.patch_branch(done, done_pos as i64);
    }

    fn emit_env_get<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout) {
        emit_envp_lookup(a, base, img, rt);
    }

    fn emit_env_all_open<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout) {
        lea_data(a, base, img, T0, rt.globals_off);
        a.load_base(A0, T0, crate::native_rt::OFF_ENVP as i32);
        a.clear_r(A1);
    }
}

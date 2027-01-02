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

use crate::mc::{MachineCode, Cond, A0, A1, A2, A3, RET, FP, SP, T0, T1, T2, T3, T4, T5, T6, T7, T8, ARG0, ARG1, ARG2, ARG3, ARG4, ARG5,
    SYSV_ARG0, SYSV_ARG1, SYSV_ARG2, SYSV_ARG3, SYSV_ARG4, SYSV_ARG5, SYSCALL_ARG3, SYSCALL_NUM,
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
    /// 在数据段末尾预留 `size` 字节的 `.bss`（零初始化，不写入映像文件）。
    /// 默认实现回退为零填充 `.data`（不支持 `.bss` 的映像格式仍可工作）。
    fn add_bss(&mut self, size: usize) -> usize {
        self.add_data(&vec![0u8; size])
    }
    fn add_u64_slot(&mut self) -> usize {
        let off = self.align_data(8);
        self.add_data(&0u64.to_le_bytes());
        off
    }
    /// 为 extern 符号分配一个 GOT 槽（数据段偏移）；不支持的平台返回错误。
    fn add_extern_slot(&mut self, _name: &str) -> Result<usize, String> {
        Err("FFI extern calls are not supported on this target".to_string())
    }
    /// 同 `add_extern_slot`，但带上 extern 声明所属的库名（PE 导入表按库分组用）。
    fn add_extern_slot_in(&mut self, name: &str, _lib: Option<&str>) -> Result<usize, String> {
        self.add_extern_slot(name)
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
    a.extern_return();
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
    lea_data(a, base, img, T1, rt.globals_off);
    a.store_base(T1, crate::native_rt::OFF_IMAGE_BASE as i32, T0);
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
    lea_data(a, base, img, T2, rt.globals_off);
    a.store_base(T2, crate::native_rt::OFF_ARGC as i32, T0);
    a.mov_rr(T1, SP);
    a.mov_imm32(T2, 8);
    a.add_rr(T1, T2);
    lea_data(a, base, img, T2, rt.globals_off);
    a.store_base(T2, crate::native_rt::OFF_ARGV as i32, T1);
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
    /// 初始化 arena：将可用地址写入 `rt.arena_off` 指向的槽位。
    fn emit_arena_init<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    ) {
        // 默认（裸机）：使用静态 arena 缓冲区。
        lea_data(a, base, img, T0, rt.arena_static_off);
        lea_data(a, base, img, T1, rt.arena_off);
        a.store_base(T1, 0, T0);
        lea_data(a, base, img, T0, rt.globals_off);
        a.mov_imm64(T1, crate::native_rt::ARENA_STATIC_SIZE);
        a.store_base(T0, crate::native_rt::OFF_ARENA_CAP as i32, T1);
    }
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
    /// `std::fs::exists`：`A0=NUL 结尾路径`，返回 1 表示存在
    fn emit_fs_exists<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    );
    /// `std::fs::mkdir`：`A0=NUL 结尾路径`，返回 0 成功
    fn emit_fs_mkdir<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    );
    /// `std::fs::remove`：`A0=NUL 结尾路径`，返回 0 成功
    fn emit_fs_remove<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    );
    /// 读取整个文件：`A0=路径, A1=缓冲区, A2=容量`，返回字节数或负数
    fn emit_fs_read_file<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    );
    /// 写入整个文件：`A0=路径, A1=数据, A2=长度, A3=append`，返回 0 成功
    fn emit_fs_write_file<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    );
    /// 枚举目录：`A0=路径, A1=输出缓冲区, A2=容量`，返回 NUL 分隔名称的字节数或负数
    fn emit_fs_list_dir<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    );
    /// `rt_sleep_ms`：`A0=毫秒`，休眠后返回
    fn emit_sleep_ms<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    );
    /// 启动任务线程：`A0=任务槽位`，成功返回 0，失败返回负数
    fn emit_thread_launch<I: Image, M: MachineCode>(
        &self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout, _entry_off: usize,
    ) {
        a.mov_imm32(RET, -1);
        a.ret();
    }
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
        use crate::pe::{IAT_GET_COMMAND_LINE_A, IAT_GET_STD_HANDLE};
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
        call_indirect(a, base, img, img.iat_offset(IAT_GET_COMMAND_LINE_A));
        lea_data(a, base, img, T0, rt.globals_off);
        a.mov_imm32(T1, -1);
        a.store_base(T0, crate::native_rt::OFF_ARGC as i32, T1);
        a.store_base(T0, crate::native_rt::OFF_ARGV as i32, RET);
    }

    fn emit_arena_init<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    ) {
        use crate::pe::IAT_VIRTUAL_ALLOC;
        let shadow = self.shadow_space::<M>();
        a.sub_sp(shadow as i32);
        a.clear_r(ARG0);
        a.mov_imm64(ARG1, crate::native_rt::ARENA_WIN_SIZE);
        a.mov_imm32(ARG2, 0x3000); // MEM_COMMIT | MEM_RESERVE
        a.mov_imm32(ARG3, 0x04);   // PAGE_READWRITE
        call_indirect(a, base, img, img.iat_offset(IAT_VIRTUAL_ALLOC));
        a.add_sp(shadow as i32);
        lea_data(a, base, img, T0, rt.arena_off);
        a.store_base(T0, 0, RET);
        lea_data(a, base, img, T0, rt.globals_off);
        a.mov_imm64(T1, crate::native_rt::ARENA_WIN_SIZE);
        a.store_base(T0, crate::native_rt::OFF_ARENA_CAP as i32, T1);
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

    fn emit_fs_exists<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, _rt: &RuntimeLayout) {
        use crate::pe::IAT_GET_FILE_ATTRIBUTES_A;
        let shadow = self.shadow_space::<M>();
        a.sub_sp(shadow as i32);
        a.mov_rr(ARG0, A0);
        call_indirect(a, base, img, img.iat_offset(IAT_GET_FILE_ATTRIBUTES_A));
        a.add_sp(shadow as i32);
        // GetFileAttributesA 返回 DWORD：失败是 0xFFFFFFFF（x64 零扩展为 4294967295，aarch64 为 -1）。
        a.cmp_imm(RET, -1);
        let invalid1 = a.jcc(Cond::Eq);
        a.cmp_imm(RET, 0x7fff_ffff);
        let invalid2 = a.jcc(Cond::Gt);
        a.mov_imm32(RET, 1);
        let done = a.jmp();
        let invalid_pos = a.pos();
        a.patch_branch(invalid1, invalid_pos as i64);
        a.patch_branch(invalid2, invalid_pos as i64);
        a.clear_r(RET);
        let done_pos = a.pos();
        a.patch_branch(done, done_pos as i64);
        a.ret();
    }

    fn emit_fs_mkdir<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, _rt: &RuntimeLayout) {
        use crate::pe::IAT_CREATE_DIRECTORY_A;
        let shadow = self.shadow_space::<M>();
        a.sub_sp(shadow as i32);
        a.mov_rr(ARG0, A0);
        a.clear_r(ARG1);
        call_indirect(a, base, img, img.iat_offset(IAT_CREATE_DIRECTORY_A));
        a.add_sp(shadow as i32);
        a.test_rr(RET, RET);
        a.setcc(Cond::Eq, RET);
        a.ret();
    }

    fn emit_fs_remove<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, _rt: &RuntimeLayout) {
        use crate::pe::{IAT_DELETE_FILE_A, IAT_REMOVE_DIRECTORY_A};
        let shadow = self.shadow_space::<M>();
        let frame = shadow as i32 + 8;
        a.sub_sp(frame);
        a.store_sp(shadow as i32, A0);
        a.mov_rr(ARG0, A0);
        call_indirect(a, base, img, img.iat_offset(IAT_DELETE_FILE_A));
        a.test_rr(RET, RET);
        let delete_failed = a.jcc(Cond::Eq);
        a.add_sp(frame);
        a.clear_r(RET);
        a.ret();
        let retry_pos = a.pos();
        a.patch_branch(delete_failed, retry_pos as i64);
        a.load_sp(ARG0, shadow as i32);
        call_indirect(a, base, img, img.iat_offset(IAT_REMOVE_DIRECTORY_A));
        a.add_sp(frame);
        a.test_rr(RET, RET);
        a.setcc(Cond::Eq, RET);
        a.ret();
    }

    fn emit_fs_read_file<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout) {
        use crate::pe::{IAT_CLOSE_HANDLE, IAT_CREATE_FILE_A, IAT_READ_FILE};
        let shadow = self.shadow_space::<M>();
        let frame = shadow as i32 + 96;
        a.sub_sp(frame);
        a.store_sp((shadow + 56) as i32, A0);
        a.store_sp((shadow + 64) as i32, A1);
        a.store_sp((shadow + 72) as i32, A2);
        a.load_sp(ARG0, (shadow + 56) as i32);
        a.mov_imm64(ARG1, 0x8000_0000);
        a.mov_imm32(ARG2, 3);
        a.clear_r(ARG3);
        if M::SLOT_SIZE == 8 {
            a.mov_imm32(T0, 3);
            a.store_sp(shadow as i32, T0);
            a.mov_imm32(T0, 0x80);
            a.store_sp((shadow + 8) as i32, T0);
            a.clear_r(T0);
            a.store_sp((shadow + 16) as i32, T0);
        } else {
            a.mov_imm32(ARG4, 3);
            a.mov_imm32(ARG5, 0x80);
            a.clear_r(T7);
        }
        call_indirect(a, base, img, img.iat_offset(IAT_CREATE_FILE_A));
        a.cmp_imm(RET, -1);
        let open_fail = a.jcc(Cond::Eq);
        a.store_sp((shadow + 80) as i32, RET);
        a.load_sp(ARG0, (shadow + 80) as i32);
        a.load_sp(ARG1, (shadow + 64) as i32);
        a.load_sp(ARG2, (shadow + 72) as i32);
        lea_data(a, base, img, T0, rt.written_off);
        a.mov_rr(ARG3, T0);
        if M::SLOT_SIZE == 8 {
            a.clear_r(T0);
            a.store_sp(shadow as i32, T0);
        } else {
            a.clear_r(ARG4);
        }
        call_indirect(a, base, img, img.iat_offset(IAT_READ_FILE));
        lea_data(a, base, img, T0, rt.written_off);
        a.load_base(T1, T0, 0);
        a.store_sp((shadow + 88) as i32, T1);
        a.load_sp(ARG0, (shadow + 80) as i32);
        call_indirect(a, base, img, img.iat_offset(IAT_CLOSE_HANDLE));
        a.load_sp(RET, (shadow + 88) as i32);
        a.add_sp(frame);
        a.ret();
        let open_fail_pos = a.pos();
        a.patch_branch(open_fail, open_fail_pos as i64);
        a.mov_imm32(RET, -1);
        a.add_sp(frame);
        a.ret();
    }

    fn emit_fs_write_file<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout) {
        use crate::pe::{IAT_CLOSE_HANDLE, IAT_CREATE_FILE_A, IAT_WRITE_FILE};
        let shadow = self.shadow_space::<M>();
        let frame = shadow as i32 + 96;
        a.sub_sp(frame);
        a.store_sp((shadow + 56) as i32, A0);
        a.store_sp((shadow + 64) as i32, A1);
        a.store_sp((shadow + 72) as i32, A2);
        a.store_sp((shadow + 80) as i32, A3);
        a.load_sp(ARG0, (shadow + 56) as i32);
        a.mov_imm64(ARG1, 0x4000_0000);
        a.mov_imm32(ARG2, 3);
        a.clear_r(ARG3);
        a.mov_imm32(T1, 2);
        a.load_sp(T0, (shadow + 80) as i32);
        a.test_rr(T0, T0);
        let not_append = a.jcc(Cond::Eq);
        a.mov_imm64(ARG1, 4);
        a.mov_imm32(T1, 4);
        let flags_ready = a.pos();
        a.patch_branch(not_append, flags_ready as i64);
        if M::SLOT_SIZE == 8 {
            a.store_sp(shadow as i32, T1);
            a.mov_imm32(T0, 0x80);
            a.store_sp((shadow + 8) as i32, T0);
            a.clear_r(T0);
            a.store_sp((shadow + 16) as i32, T0);
        } else {
            a.mov_rr(ARG4, T1);
            a.mov_imm32(ARG5, 0x80);
            a.clear_r(T7);
        }
        call_indirect(a, base, img, img.iat_offset(IAT_CREATE_FILE_A));
        a.cmp_imm(RET, -1);
        let open_fail = a.jcc(Cond::Eq);
        a.store_sp((shadow + 88) as i32, RET);
        a.load_sp(ARG0, (shadow + 88) as i32);
        a.load_sp(ARG1, (shadow + 64) as i32);
        a.load_sp(ARG2, (shadow + 72) as i32);
        lea_data(a, base, img, T0, rt.written_off);
        a.mov_rr(ARG3, T0);
        if M::SLOT_SIZE == 8 {
            a.clear_r(T0);
            a.store_sp(shadow as i32, T0);
        } else {
            a.clear_r(ARG4);
        }
        call_indirect(a, base, img, img.iat_offset(IAT_WRITE_FILE));
        lea_data(a, base, img, T0, rt.written_off);
        a.load_base(T1, T0, 0);
        a.store_sp((shadow + 80) as i32, T1);
        a.load_sp(ARG0, (shadow + 88) as i32);
        call_indirect(a, base, img, img.iat_offset(IAT_CLOSE_HANDLE));
        a.clear_r(RET);
        a.add_sp(frame);
        a.ret();
        let open_fail_pos = a.pos();
        a.patch_branch(open_fail, open_fail_pos as i64);
        a.mov_imm32(RET, -1);
        a.add_sp(frame);
        a.ret();
    }

    fn emit_fs_list_dir<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout) {
        use crate::pe::{IAT_FIND_CLOSE, IAT_FIND_FIRST_FILE_A, IAT_FIND_NEXT_FILE_A};
        let shadow = self.shadow_space::<M>() as i32;
        let frame = shadow + 400;
        a.sub_sp(frame);
        let out_cur = shadow + 32;
        let out_start = shadow + 40;
        let out_cap = shadow + 48;
        let handle = shadow + 56;
        let overflow = shadow + 64;
        let find_data = shadow + 72;
        a.store_sp(out_cur, A1);
        a.store_sp(out_start, A1);
        a.store_sp(out_cap, A2);
        a.clear_r(T0);
        a.store_sp(overflow, T0);

        // 把目录路径复制到可写缓冲区，并追加 `\\*` 通配符。
        a.mov_rr(T3, A0);
        lea_data(a, base, img, T4, rt.dir_buf_off);
        a.mov_rr(T6, T4);
        let copy_path = a.pos();
        a.load_u8(T5, T3, 0);
        a.test_rr(T5, T5);
        let path_end = a.jcc(Cond::Eq);
        a.store_byte(T4, 0, T5);
        a.inc_r(T3);
        a.inc_r(T4);
        let copy_path_back = a.jmp();
        a.patch_branch(copy_path_back, copy_path as i64);
        let path_end_pos = a.pos();
        a.patch_branch(path_end, path_end_pos as i64);
        a.mov_rr(T7, T4);
        a.sub_rr(T7, T6);
        a.cmp_imm(T7, 4093);
        let path_too_long = a.jcc(Cond::Gt);
        a.mov_imm32(T5, b'\\' as i32);
        a.store_byte(T4, 0, T5);
        a.inc_r(T4);
        a.mov_imm32(T5, b'*' as i32);
        a.store_byte(T4, 0, T5);
        a.inc_r(T4);
        a.clear_r(T5);
        a.store_byte(T4, 0, T5);

        lea_data(a, base, img, ARG0, rt.dir_buf_off);
        a.mov_rr(ARG1, SP);
        a.mov_imm32(T0, find_data);
        a.add_rr(ARG1, T0);
        call_indirect(a, base, img, img.iat_offset(IAT_FIND_FIRST_FILE_A));
        a.mov_imm64(T0, u64::MAX);
        a.cmp_rr(RET, T0);
        let open_fail = a.jcc(Cond::Eq);
        a.store_sp(handle, RET);

        let entry_loop = a.pos();
        a.mov_rr(T5, SP);
        a.mov_imm32(T0, find_data + 44);
        a.add_rr(T5, T0);
        a.load_u8(T7, T5, 0);
        a.cmp_imm(T7, b'.' as i32);
        let not_dot = a.jcc(Cond::Ne);
        a.load_u8(T7, T5, 1);
        a.test_rr(T7, T7);
        let skip_dot = a.jcc(Cond::Eq);
        a.cmp_imm(T7, b'.' as i32);
        let not_dotdot = a.jcc(Cond::Ne);
        a.load_u8(T7, T5, 2);
        a.test_rr(T7, T7);
        let skip_dotdot = a.jcc(Cond::Eq);
        let copy_start = a.pos();
        a.patch_branch(not_dot, copy_start as i64);
        a.patch_branch(not_dotdot, copy_start as i64);
        a.load_sp(T8, out_cur);
        a.load_sp(T2, out_cap);
        let copy_loop = a.pos();
        a.load_u8(T7, T5, 0);
        a.test_rr(T7, T7);
        let name_end = a.jcc(Cond::Eq);
        a.test_rr(T2, T2);
        let capacity_full = a.jcc(Cond::Le);
        a.store_byte(T8, 0, T7);
        a.inc_r(T8);
        a.dec_r(T2);
        a.inc_r(T5);
        let copy_back = a.jmp();
        a.patch_branch(copy_back, copy_loop as i64);
        let name_end_pos = a.pos();
        a.patch_branch(name_end, name_end_pos as i64);
        a.clear_r(T7);
        a.store_byte(T8, 0, T7);
        a.inc_r(T8);
        a.dec_r(T2);
        a.store_sp(out_cur, T8);
        a.store_sp(out_cap, T2);
        let next_entry = a.pos();
        a.patch_branch(skip_dot, next_entry as i64);
        a.patch_branch(skip_dotdot, next_entry as i64);
        a.load_sp(ARG0, handle);
        a.mov_rr(ARG1, SP);
        a.mov_imm32(T0, find_data);
        a.add_rr(ARG1, T0);
        call_indirect(a, base, img, img.iat_offset(IAT_FIND_NEXT_FILE_A));
        a.test_rr(RET, RET);
        let entry_more = a.jcc(Cond::Ne);
        a.patch_branch(entry_more, entry_loop as i64);

        a.load_sp(ARG0, handle);
        call_indirect(a, base, img, img.iat_offset(IAT_FIND_CLOSE));
        a.load_sp(T4, overflow);
        a.test_rr(T4, T4);
        let overflow_return = a.jcc(Cond::Ne);
        a.load_sp(T4, out_cur);
        a.load_sp(T0, out_start);
        a.sub_rr(T4, T0);
        a.mov_rr(RET, T4);
        a.add_sp(frame);
        a.ret();
        let overflow_pos = a.pos();
        a.patch_branch(capacity_full, overflow_pos as i64);
        a.mov_imm32(T0, 1);
        a.store_sp(overflow, T0);
        a.load_sp(ARG0, handle);
        call_indirect(a, base, img, img.iat_offset(IAT_FIND_CLOSE));
        let overflow_ret_pos = a.pos();
        a.patch_branch(overflow_return, overflow_ret_pos as i64);
        a.mov_imm32(RET, -1);
        a.add_sp(frame);
        a.ret();
        let open_fail_pos = a.pos();
        a.patch_branch(open_fail, open_fail_pos as i64);
        a.patch_branch(path_too_long, open_fail_pos as i64);
        a.mov_imm32(RET, -1);
        a.add_sp(frame);
        a.ret();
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

    fn emit_thread_launch<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout, entry_off: usize,
    ) {
        use crate::pe::IAT_CREATE_THREAD;
        let shadow = self.shadow_space::<M>() as i32;
        let frame = if M::SLOT_SIZE == 8 { shadow + 24 } else { 32 };
        a.sub_sp(frame);
        let saved = if shadow != 0 { shadow + 16 } else { 16 };
        a.store_sp(saved, A0);
        lea_data(a, base, img, T0, rt.globals_off);
        a.load_base(T1, T0, crate::native_rt::OFF_IMAGE_BASE as i32);
        a.mov_imm64(T2, entry_off as u64);
        a.add_rr(T1, T2);
        a.clear_r(ARG0);
        a.clear_r(ARG1);
        a.mov_rr(ARG2, T1);
        a.load_sp(ARG3, saved);
        if M::SLOT_SIZE == 8 {
            a.clear_r(T2);
            a.store_sp(shadow, T2);
            a.store_sp(shadow + 8, T2);
        }
        call_indirect(a, base, img, img.iat_offset(IAT_CREATE_THREAD));
        a.test_rr(RET, RET);
        let fail = a.jcc(Cond::Eq);
        a.clear_r(RET);
        a.add_sp(frame);
        a.ret();
        let fail_pos = a.pos();
        a.patch_branch(fail, fail_pos as i64);
        a.mov_imm32(RET, -1);
        a.add_sp(frame);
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

    fn emit_arena_init<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    ) {
        a.clear_r(SYSV_ARG0);
        a.mov_imm64(SYSV_ARG1, crate::native_rt::ARENA_RESERVE);
        a.mov_imm32(SYSV_ARG2, 3);         // PROT_READ | PROT_WRITE
        a.mov_imm32(SYSCALL_ARG3, 0x22);   // MAP_PRIVATE | MAP_ANONYMOUS
        a.mov_imm32(SYSV_ARG4, -1);
        a.mov_imm32(SYSV_ARG5, 0);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_MMAP);
        a.syscall();
        a.syscall_return();
        lea_data(a, base, img, T0, rt.arena_off);
        a.store_base(T0, 0, RET);
        lea_data(a, base, img, T0, rt.globals_off);
        a.mov_imm64(T1, crate::native_rt::ARENA_RESERVE);
        a.store_base(T0, crate::native_rt::OFF_ARENA_CAP as i32, T1);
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
        // 注意：AArch64 上 A0/A1 与 SYSV_ARG0/1 是同一组物理寄存器（x0/x1），
        // 先 clear(SYSV_ARG0) 会把 `ptr`（A0）清掉；用 T0 暂存 len 后再倒腾。
        a.mov_rr(T0, A1);
        a.mov_rr(SYSV_ARG1, A0);
        a.mov_rr(SYSV_ARG2, T0);
        a.clear_r(SYSV_ARG0);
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

    fn emit_fs_exists<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        if M::SLOT_SIZE == 16 {
            // aarch64 没有 access 系统调用，改用 faccessat(AT_FDCWD, path, F_OK, 0)。
            a.mov_rr(T3, A0);
            a.mov_imm32(SYSV_ARG0, -100);
            a.mov_rr(SYSV_ARG1, T3);
            a.clear_r(SYSV_ARG2);
            a.clear_r(SYSCALL_ARG3);
        } else {
            a.mov_rr(SYSV_ARG0, A0);
            a.clear_r(SYSV_ARG1);
        }
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_ACCESS);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let miss = a.jcc(Cond::Ne);
        a.mov_imm32(RET, 1);
        let done = a.jmp();
        let miss_pos = a.pos();
        a.patch_branch(miss, miss_pos as i64);
        a.clear_r(RET);
        let done_pos = a.pos();
        a.patch_branch(done, done_pos as i64);
        a.ret();
    }

    fn emit_fs_mkdir<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        if M::SLOT_SIZE == 16 {
            // aarch64 没有 mkdir 系统调用，改用 mkdirat(AT_FDCWD, path, 0o777)。
            a.mov_rr(T3, A0);
            a.mov_imm32(SYSV_ARG0, -100);
            a.mov_rr(SYSV_ARG1, T3);
            a.mov_imm32(SYSV_ARG2, 511);
        } else {
            a.mov_rr(SYSV_ARG0, A0);
            a.mov_imm32(SYSV_ARG1, 511);
        }
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_MKDIR);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let ok = a.jcc(Cond::Eq);
        a.mov_imm32(RET, 1);
        let done = a.jmp();
        let ok_pos = a.pos();
        a.patch_branch(ok, ok_pos as i64);
        a.clear_r(RET);
        let done_pos = a.pos();
        a.patch_branch(done, done_pos as i64);
        a.ret();
    }

    fn emit_fs_remove<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_rr(T3, A0);
        if M::SLOT_SIZE == 16 {
            // aarch64 用 unlinkat(AT_FDCWD, path, 0) / unlinkat(..., AT_REMOVEDIR)。
            a.mov_imm32(SYSV_ARG0, -100);
            a.mov_rr(SYSV_ARG1, T3);
            a.clear_r(SYSV_ARG2);
        } else {
            a.mov_rr(SYSV_ARG0, T3);
        }
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_UNLINK);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let removed = a.jcc(Cond::Eq);
        if M::SLOT_SIZE == 16 {
            a.mov_imm32(SYSV_ARG0, -100);
            a.mov_rr(SYSV_ARG1, T3);
            a.mov_imm32(SYSV_ARG2, 0x200);
        } else {
            a.mov_rr(SYSV_ARG0, T3);
        }
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_RMDIR);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let rmdir_removed = a.jcc(Cond::Eq);
        a.mov_imm32(RET, 1);
        let fail_done = a.jmp();
        let rmdir_pos = a.pos();
        a.patch_branch(rmdir_removed, rmdir_pos as i64);
        a.clear_r(RET);
        let ok_done = a.jmp();
        let removed_pos = a.pos();
        a.patch_branch(removed, removed_pos as i64);
        a.clear_r(RET);
        let done_pos = a.pos();
        a.patch_branch(fail_done, done_pos as i64);
        a.patch_branch(ok_done, done_pos as i64);
        a.ret();
    }

    fn emit_fs_read_file<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_rr(T3, A0);
        a.mov_rr(T4, A1);
        a.mov_rr(T2, A2);
        a.mov_imm32(SYSV_ARG0, -100);
        a.mov_rr(SYSV_ARG1, T3);
        a.clear_r(SYSV_ARG2);
        a.clear_r(SYSCALL_ARG3);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_OPENAT);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let open_fail = a.jcc(Cond::Lt);
        a.mov_rr(T7, RET);
        a.clear_r(T8);
        let read_loop = a.pos();
        a.test_rr(T2, T2);
        let read_done = a.jcc(Cond::Le);
        a.mov_rr(SYSV_ARG0, T7);
        a.mov_rr(SYSV_ARG1, T4);
        a.mov_rr(SYSV_ARG2, T2);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_READ);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let read_error = a.jcc(Cond::Lt);
        let read_eof = a.jcc(Cond::Eq);
        a.add_rr(T4, RET);
        a.sub_rr(T2, RET);
        a.add_rr(T8, RET);
        let read_back = a.jmp();
        a.patch_branch(read_back, read_loop as i64);
        let read_close = a.pos();
        a.patch_branch(read_done, read_close as i64);
        a.patch_branch(read_eof, read_close as i64);
        a.mov_rr(SYSV_ARG0, T7);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_CLOSE);
        a.syscall();
        a.syscall_return();
        a.mov_rr(RET, T8);
        a.ret();
        let read_error_pos = a.pos();
        a.patch_branch(read_error, read_error_pos as i64);
        a.mov_rr(SYSV_ARG0, T7);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_CLOSE);
        a.syscall();
        a.syscall_return();
        a.mov_imm32(RET, -1);
        a.ret();
        let open_fail_pos = a.pos();
        a.patch_branch(open_fail, open_fail_pos as i64);
        a.mov_imm32(RET, -1);
        a.ret();
    }

    fn emit_fs_write_file<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_rr(T3, A0);
        a.mov_rr(T4, A1);
        a.mov_rr(T2, A2);
        a.mov_rr(T8, A3);
        a.mov_imm32(T7, 577);
        a.test_rr(T8, T8);
        let not_append = a.jcc(Cond::Eq);
        a.mov_imm32(T7, 1089);
        let flags_ready = a.pos();
        a.patch_branch(not_append, flags_ready as i64);
        a.mov_imm32(SYSV_ARG0, -100);
        a.mov_rr(SYSV_ARG1, T3);
        a.mov_rr(SYSV_ARG2, T7);
        a.mov_imm32(SYSCALL_ARG3, 420);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_OPENAT);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let open_fail = a.jcc(Cond::Lt);
        a.mov_rr(T7, RET);
        let write_loop = a.pos();
        a.test_rr(T2, T2);
        let write_done = a.jcc(Cond::Le);
        a.mov_rr(SYSV_ARG0, T7);
        a.mov_rr(SYSV_ARG1, T4);
        a.mov_rr(SYSV_ARG2, T2);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_WRITE);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let write_error = a.jcc(Cond::Le);
        a.add_rr(T4, RET);
        a.sub_rr(T2, RET);
        let write_back = a.jmp();
        a.patch_branch(write_back, write_loop as i64);
        let write_close = a.pos();
        a.patch_branch(write_done, write_close as i64);
        a.mov_rr(SYSV_ARG0, T7);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_CLOSE);
        a.syscall();
        a.syscall_return();
        a.clear_r(RET);
        a.ret();
        let write_error_pos = a.pos();
        a.patch_branch(write_error, write_error_pos as i64);
        a.mov_rr(SYSV_ARG0, T7);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_CLOSE);
        a.syscall();
        a.syscall_return();
        a.mov_imm32(RET, 1);
        a.ret();
        let open_fail_pos = a.pos();
        a.patch_branch(open_fail, open_fail_pos as i64);
        a.mov_imm32(RET, 1);
        a.ret();
    }

    fn emit_fs_list_dir<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout) {
        a.sub_sp(4160);
        a.store_sp(4104, A1);
        a.store_sp(4112, A2);
        a.store_sp(4120, A1);
        a.mov_rr(T3, A0);
        a.mov_imm32(SYSV_ARG0, -100);
        a.mov_rr(SYSV_ARG1, T3);
        a.clear_r(SYSV_ARG2);
        a.clear_r(SYSCALL_ARG3);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_OPENAT);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let open_fail = a.jcc(Cond::Lt);
        a.store_sp(4096, RET);
        let dir_loop = a.pos();
        a.load_sp(SYSV_ARG0, 4096);
        lea_data(a, base, img, SYSV_ARG1, rt.dir_buf_off);
        a.mov_imm32(SYSV_ARG2, 4096);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_GETDENTS64);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let read_err = a.jcc(Cond::Lt);
        let read_done = a.jcc(Cond::Eq);
        a.store_sp(4136, RET);
        a.clear_r(T0);
        a.store_sp(4128, T0);
        let entry_loop = a.pos();
        a.load_sp(T4, 4128);
        a.load_sp(T2, 4136);
        a.cmp_rr(T4, T2);
        let entries_done = a.jcc(Cond::Uge);
        lea_data(a, base, img, T5, rt.dir_buf_off);
        a.add_rr(T5, T4);
        a.load_u8(T6, T5, 16);
        a.load_u8(T7, T5, 17);
        a.mov_imm32(T0, 256);
        a.imul_rr(T7, T0);
        a.add_rr(T6, T7);
        a.store_sp(4144, T6);
        a.test_rr(T6, T6);
        let empty_entry = a.jcc(Cond::Eq);
        a.mov_imm32(T0, 19);
        a.add_rr(T5, T0);
        a.load_u8(T7, T5, 0);
        a.cmp_imm(T7, b'.' as i32);
        let not_dot = a.jcc(Cond::Ne);
        a.load_u8(T7, T5, 1);
        a.test_rr(T7, T7);
        let skip_dot = a.jcc(Cond::Eq);
        a.cmp_imm(T7, b'.' as i32);
        let not_dotdot = a.jcc(Cond::Ne);
        a.load_u8(T7, T5, 2);
        a.test_rr(T7, T7);
        let skip_dotdot = a.jcc(Cond::Eq);
        let copy_start = a.pos();
        a.patch_branch(not_dot, copy_start as i64);
        a.patch_branch(not_dotdot, copy_start as i64);
        a.load_sp(T8, 4104);
        a.load_sp(T2, 4112);
        let copy_loop = a.pos();
        a.load_u8(T7, T5, 0);
        a.test_rr(T7, T7);
        let name_end = a.jcc(Cond::Eq);
        a.store_byte(T8, 0, T7);
        a.inc_r(T8);
        a.dec_r(T2);
        a.inc_r(T5);
        let copy_back = a.jmp();
        a.patch_branch(copy_back, copy_loop as i64);
        let name_end_pos = a.pos();
        a.patch_branch(name_end, name_end_pos as i64);
        a.clear_r(T7);
        a.store_byte(T8, 0, T7);
        a.inc_r(T8);
        a.dec_r(T2);
        a.store_sp(4104, T8);
        a.store_sp(4112, T2);
        let advance_pos = a.pos();
        a.patch_branch(skip_dot, advance_pos as i64);
        a.patch_branch(skip_dotdot, advance_pos as i64);
        a.patch_branch(empty_entry, advance_pos as i64);
        a.load_sp(T4, 4128);
        a.load_sp(T6, 4144);
        a.add_rr(T4, T6);
        a.store_sp(4128, T4);
        let entry_back = a.jmp();
        a.patch_branch(entry_back, entry_loop as i64);
        let entries_end = a.pos();
        a.patch_branch(entries_done, entries_end as i64);
        let dir_back = a.jmp();
        a.patch_branch(dir_back, dir_loop as i64);
        let close_pos = a.pos();
        a.patch_branch(read_done, close_pos as i64);
        a.load_sp(T4, 4104);
        a.load_sp(T0, 4120);
        a.sub_rr(T4, T0);
        a.load_sp(SYSV_ARG0, 4096);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_CLOSE);
        a.syscall();
        a.syscall_return();
        a.mov_rr(RET, T4);
        a.add_sp(4160);
        a.ret();
        let read_err_pos = a.pos();
        a.patch_branch(read_err, read_err_pos as i64);
        a.load_sp(SYSV_ARG0, 4096);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_CLOSE);
        a.syscall();
        a.syscall_return();
        a.mov_imm32(RET, -1);
        a.add_sp(4160);
        a.ret();
        let open_fail_pos = a.pos();
        a.patch_branch(open_fail, open_fail_pos as i64);
        a.mov_imm32(RET, -1);
        a.add_sp(4160);
        a.ret();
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

    fn emit_thread_launch<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout, entry_off: usize,
    ) {
        a.mov_rr(T3, A0);
        a.mov_rr(T0, T3);
        a.mov_imm32(T1, 1);
        a.add_rr(T0, T1);
        a.mov_imm32(T1, 65536);
        a.imul_rr(T0, T1);
        lea_data(a, base, img, T1, rt.thread_stacks_off);
        a.add_rr(T1, T0);
        a.mov_imm32(SYSV_ARG0, 0x50F00);
        a.mov_rr(SYSV_ARG1, T1);
        a.clear_r(SYSV_ARG2);
        a.clear_r(SYSCALL_ARG3);
        a.clear_r(SYSV_ARG4);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_CLONE);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let child = a.jcc(Cond::Eq);
        a.test_rr(RET, RET);
        let failed = a.jcc(Cond::Lt);
        a.clear_r(RET);
        a.ret();
        let fail_pos = a.pos();
        a.patch_branch(failed, fail_pos as i64);
        a.mov_imm32(RET, -1);
        a.ret();
        let child_pos = a.pos();
        a.patch_branch(child, child_pos as i64);
        a.clear_r(FP);
        a.mov_rr(A0, T3);
        let p = a.call();
        a.patch_branch(p, entry_off as i64);
        a.clear_r(SYSV_ARG0);
        a.mov_imm32(SYSCALL_NUM, M::LINUX_SYS_EXIT);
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

/// 裸机中断向量表在映像中的固定虚拟地址（2 KB 对齐，位于 .text 映射范围内）。
pub const BARE_ARM64_VBAR: u64 = 0x4007_F000;
/// 裸机页表固定放在 RAM 靠上位置（QEMU virt 256M RAM = 0x40000000..0x50000000）。
/// L1 表占 4 KiB，紧接着是 L2、L3 表。
pub const BARE_ARM64_PT_L1: u64 = 0x43F0_0000;
/// 定时器节拍计数（32 位）：IRQ 存根每次中断递增，rulang 侧可用 `mmio::read32` 读取。
pub const BARE_ARM64_TICKS: u64 = 0x43F0_F000;
/// 抢占式调度器状态：+0 = 当前上下文号，+4 = 上下文总数；其后 0x1000 起为每上下文 512B 的现场块。
pub const BARE_ARM64_SCHED: u64 = 0x43F1_0000;
/// 任务初始化例程的固定虚拟地址（位于向量表页内，启动序言调用）。
pub const BARE_ARM64_TASK_INIT: u64 = 0x4007_FC00;
/// 任务返回时的停机桩（`b .`）。
pub const BARE_ARM64_TASK_EXIT: u64 = 0x4007_FE00;

pub struct BareMetalAarch64Abi {
    /// 程序带 `#[interrupt]` 函数时，启动序言负责打开 GICv2 与 EL1 物理定时器并解除 IRQ 屏蔽。
    pub interrupts: bool,
    /// 程序带 `#[task]` 函数时的任务个数（含 main 上下文共 tasks+1 个）。
    pub tasks: usize,
}

impl TargetAbi for BareMetalAarch64Abi {
    fn arg_regs(&self) -> [u8; 6] { [SYSV_ARG0, SYSV_ARG1, SYSV_ARG2, SYSV_ARG3, SYSV_ARG4, SYSV_ARG5] }
    fn reg_arg_count(&self) -> usize { 6 }
    fn shadow_space<M: MachineCode>(&self) -> usize { 0 }

    fn emit_start_prologue<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout) {
        // QEMU virt 的 RAM 从 0x40000000 开始；每核栈：栈顶 = 0x44000000 - core * 64KB
        // （core 取自 MPIDR_EL1.Aff0）。单核时栈顶仍是 0x44000000。
        a.read_mpidr(T0);
        a.mov_imm32(T1, 0xff);
        a.and_rr(T0, T1);
        a.mov_imm32(T2, 65536);
        a.imul_rr(T0, T2);
        a.mov_imm64(T1, 0x4400_0000);
        a.sub_rr(T1, T0);
        a.mov_rr(SP, T1);
        a.and_sp_16();
        // 中断向量表基址：VBAR_EL1 指向映像内的固定 2 KB 对齐地址。
        a.mov_imm64(T0, BARE_ARM64_VBAR);
        a.set_vbar(T0);
        // 页表：L1 表恒等映射设备区（1 GiB 块）与 RAM（1 GiB 块），
        // 并用 L1→L2→L3 三级页表把 VA 0x80000000 映射到 PA 0x40000000，便于验证地址翻译。
        let l2 = BARE_ARM64_PT_L1 + 0x1000;
        let l3 = BARE_ARM64_PT_L1 + 0x2000;
        a.mov_imm64(T0, BARE_ARM64_PT_L1);
        a.mov_imm64(T1, 0x0000_0401);              // 设备 1 GiB 块（AttrIndx=0、AF）
        a.store_base(T0, 0, T1);
        a.mov_imm64(T1, 0x4000_0705);              // 普通内存 1 GiB 块（AttrIndx=1、AF、inner shareable）
        a.store_base(T0, 8, T1);
        a.mov_imm64(T1, l2 + 3);                   // L1[2] → L2 表描述符
        a.store_base(T0, 16, T1);
        a.mov_imm64(T0, l2);
        a.mov_imm64(T1, l3 + 3);                   // L2[0] → L3 表描述符
        a.store_base(T0, 0, T1);
        a.mov_imm64(T0, l3);
        a.mov_imm64(T1, 0x4000_0703);              // L3[0] = 4 KiB 页 → PA 0x40000000
        a.store_base(T0, 0, T1);
        // MAIR_EL1：Attr0 = 0x00（Device-nGnRnE），Attr1 = 0xFF（Normal WB）
        a.mov_imm64(T0, 0xFF00);
        a.write_mair(T0);
        // TCR_EL1：4 KiB 粒度、T0SZ=25（39 位 VA，起始 L1）、inner shareable、IPS=40 位、禁用 TTBR1
        a.mov_imm64(T0, 0x0000_0002_0080_3519);
        a.write_tcr(T0);
        a.mov_imm64(T0, BARE_ARM64_PT_L1);
        a.write_ttbr0(T0);
        a.data_sync_barrier();
        a.instruction_barrier();
        // SCTLR_EL1.M = 1：打开 MMU
        a.read_sctlr(T0);
        a.add_u8_imm8(T0, 1);
        a.write_sctlr(T0);
        a.instruction_barrier();
        if self.interrupts {
            // GICv2（QEMU virt：GICD 0x08000000，GICC 0x08010000）使能 PPI 14（EL1 物理定时器）。
            a.mov_imm64(T0, 0x0800_0000);
            a.mov_imm32(T1, 1);
            a.store_u32(T0, 0x000, T1);      // GICD_CTLR：使能分发器
            a.mov_imm32(T1, 1 << 30);
            a.store_u32(T0, 0x100, T1);      // GICD_ISENABLER0：使能 INTID 30（PPI 14 = EL1 物理定时器）
            a.mov_imm64(T0, 0x0801_0000);
            a.mov_imm32(T1, 0xff);
            a.store_u32(T0, 0x004, T1);      // GICC_PMR：允许全部优先级
            a.mov_imm32(T1, 1);
            a.store_u32(T0, 0x000, T1);      // GICC_CTLR：使能 CPU 接口
            a.memory_barrier();
            // EL1 物理定时器：freq/100 个计数（QEMU virt 约 10ms）触发一次中断。
            a.read_cntfrq(T0);
            a.mov_imm32(T1, 100);
            a.div_u(T0, T1, T2, T3);
            a.write_cntp_tval(T2);
            a.mov_imm32(T1, 1);
            a.write_cntp_ctl(T1);            // ENABLE=1, IMASK=0
            // 时钟节拍计数器清零（IRQ 存根本次中断递增）
            a.mov_imm64(T0, BARE_ARM64_TICKS);
            a.mov_imm32(T1, 0);
            a.store_u32(T0, 0, T1);
        }
        if self.tasks > 0 {
            // 初始化任务上下文并建立任务表（代码位于向量表页内的固定地址）。
            a.mov_imm64(T0, BARE_ARM64_TASK_INIT);
            a.call_reg(T0);
        }
        if self.interrupts {
            a.irq_unmask();
        }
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

    fn emit_fs_exists<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.clear_r(RET);
        a.ret();
    }

    fn emit_fs_mkdir<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_imm32(RET, 1);
        a.ret();
    }

    fn emit_fs_remove<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_imm32(RET, 1);
        a.ret();
    }

    fn emit_fs_read_file<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_imm32(RET, -1);
        a.ret();
    }

    fn emit_fs_write_file<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_imm32(RET, 1);
        a.ret();
    }

    fn emit_fs_list_dir<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_imm32(RET, -1);
        a.ret();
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

    fn emit_arena_init<I: Image, M: MachineCode>(
        &self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout,
    ) {
        a.clear_r(SYSV_ARG0);
        a.mov_imm64(SYSV_ARG1, crate::native_rt::ARENA_RESERVE);
        a.mov_imm32(SYSV_ARG2, 3);         // PROT_READ | PROT_WRITE
        a.mov_imm32(SYSCALL_ARG3, 0x1002); // MAP_PRIVATE | MAP_ANONYMOUS
        a.mov_imm32(SYSV_ARG4, -1);
        a.mov_imm32(SYSV_ARG5, 0);
        a.mov_imm32(DARWIN_SYSCALL_NUM, 197); // __mmap
        a.syscall();
        a.syscall_return();
        lea_data(a, base, img, T0, rt.arena_off);
        a.store_base(T0, 0, RET);
        lea_data(a, base, img, T0, rt.globals_off);
        a.mov_imm64(T1, crate::native_rt::ARENA_RESERVE);
        a.store_base(T0, crate::native_rt::OFF_ARENA_CAP as i32, T1);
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
        // 同 SysV Linux：AArch64 的 A0/A1 与 SYSV_ARG0/1 重合，先暂存再搬。
        a.mov_rr(T0, A1);
        a.mov_rr(SYSV_ARG1, A0);
        a.mov_rr(SYSV_ARG2, T0);
        a.clear_r(SYSV_ARG0);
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

    fn emit_fs_exists<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_rr(SYSV_ARG0, A0);
        a.clear_r(SYSV_ARG1);
        a.mov_imm32(DARWIN_SYSCALL_NUM, 33);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let miss = a.jcc(Cond::Ne);
        a.mov_imm32(RET, 1);
        let done = a.jmp();
        let miss_pos = a.pos();
        a.patch_branch(miss, miss_pos as i64);
        a.clear_r(RET);
        let done_pos = a.pos();
        a.patch_branch(done, done_pos as i64);
        a.ret();
    }

    fn emit_fs_mkdir<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_rr(SYSV_ARG0, A0);
        a.mov_imm32(SYSV_ARG1, 511);
        a.mov_imm32(DARWIN_SYSCALL_NUM, 136);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let ok = a.jcc(Cond::Eq);
        a.mov_imm32(RET, 1);
        let done = a.jmp();
        let ok_pos = a.pos();
        a.patch_branch(ok, ok_pos as i64);
        a.clear_r(RET);
        let done_pos = a.pos();
        a.patch_branch(done, done_pos as i64);
        a.ret();
    }

    fn emit_fs_remove<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_rr(T3, A0);
        a.mov_rr(SYSV_ARG0, T3);
        a.mov_imm32(DARWIN_SYSCALL_NUM, 10);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let removed = a.jcc(Cond::Eq);
        a.mov_rr(SYSV_ARG0, T3);
        a.mov_imm32(DARWIN_SYSCALL_NUM, 137);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let rmdir_removed = a.jcc(Cond::Eq);
        a.mov_imm32(RET, 1);
        let fail_done = a.jmp();
        let rmdir_pos = a.pos();
        a.patch_branch(rmdir_removed, rmdir_pos as i64);
        a.clear_r(RET);
        let ok_done = a.jmp();
        let removed_pos = a.pos();
        a.patch_branch(removed, removed_pos as i64);
        a.clear_r(RET);
        let done_pos = a.pos();
        a.patch_branch(fail_done, done_pos as i64);
        a.patch_branch(ok_done, done_pos as i64);
        a.ret();
    }

    fn emit_fs_read_file<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_rr(T3, A0);
        a.mov_rr(T4, A1);
        a.mov_rr(T2, A2);
        a.mov_rr(SYSV_ARG0, T3);
        a.clear_r(SYSV_ARG1);
        a.clear_r(SYSV_ARG2);
        a.mov_imm32(DARWIN_SYSCALL_NUM, 5);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let open_fail = a.jcc(Cond::Lt);
        a.mov_rr(T7, RET);
        a.clear_r(T8);
        let read_loop = a.pos();
        a.test_rr(T2, T2);
        let read_done = a.jcc(Cond::Le);
        a.mov_rr(SYSV_ARG0, T7);
        a.mov_rr(SYSV_ARG1, T4);
        a.mov_rr(SYSV_ARG2, T2);
        a.mov_imm32(DARWIN_SYSCALL_NUM, 3);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let read_error = a.jcc(Cond::Lt);
        let read_eof = a.jcc(Cond::Eq);
        a.add_rr(T4, RET);
        a.sub_rr(T2, RET);
        a.add_rr(T8, RET);
        let read_back = a.jmp();
        a.patch_branch(read_back, read_loop as i64);
        let read_close = a.pos();
        a.patch_branch(read_done, read_close as i64);
        a.patch_branch(read_eof, read_close as i64);
        a.mov_rr(SYSV_ARG0, T7);
        a.mov_imm32(DARWIN_SYSCALL_NUM, 6);
        a.syscall();
        a.syscall_return();
        a.mov_rr(RET, T8);
        a.ret();
        let read_error_pos = a.pos();
        a.patch_branch(read_error, read_error_pos as i64);
        a.mov_rr(SYSV_ARG0, T7);
        a.mov_imm32(DARWIN_SYSCALL_NUM, 6);
        a.syscall();
        a.syscall_return();
        a.mov_imm32(RET, -1);
        a.ret();
        let open_fail_pos = a.pos();
        a.patch_branch(open_fail, open_fail_pos as i64);
        a.mov_imm32(RET, -1);
        a.ret();
    }

    fn emit_fs_write_file<I: Image, M: MachineCode>(&self, a: &mut M, _base: usize, _img: &I, _rt: &RuntimeLayout) {
        a.mov_rr(T3, A0);
        a.mov_rr(T4, A1);
        a.mov_rr(T2, A2);
        a.mov_rr(T8, A3);
        a.mov_imm32(T7, 1537);
        a.test_rr(T8, T8);
        let not_append = a.jcc(Cond::Eq);
        a.mov_imm32(T7, 521);
        let flags_ready = a.pos();
        a.patch_branch(not_append, flags_ready as i64);
        a.mov_rr(SYSV_ARG0, T3);
        a.mov_rr(SYSV_ARG1, T7);
        a.mov_imm32(SYSV_ARG2, 420);
        a.mov_imm32(DARWIN_SYSCALL_NUM, 5);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let open_fail = a.jcc(Cond::Lt);
        a.mov_rr(T7, RET);
        let write_loop = a.pos();
        a.test_rr(T2, T2);
        let write_done = a.jcc(Cond::Le);
        a.mov_rr(SYSV_ARG0, T7);
        a.mov_rr(SYSV_ARG1, T4);
        a.mov_rr(SYSV_ARG2, T2);
        a.mov_imm32(DARWIN_SYSCALL_NUM, 4);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let write_error = a.jcc(Cond::Le);
        a.add_rr(T4, RET);
        a.sub_rr(T2, RET);
        let write_back = a.jmp();
        a.patch_branch(write_back, write_loop as i64);
        let write_close = a.pos();
        a.patch_branch(write_done, write_close as i64);
        a.mov_rr(SYSV_ARG0, T7);
        a.mov_imm32(DARWIN_SYSCALL_NUM, 6);
        a.syscall();
        a.syscall_return();
        a.clear_r(RET);
        a.ret();
        let write_error_pos = a.pos();
        a.patch_branch(write_error, write_error_pos as i64);
        a.mov_rr(SYSV_ARG0, T7);
        a.mov_imm32(DARWIN_SYSCALL_NUM, 6);
        a.syscall();
        a.syscall_return();
        a.mov_imm32(RET, 1);
        a.ret();
        let open_fail_pos = a.pos();
        a.patch_branch(open_fail, open_fail_pos as i64);
        a.mov_imm32(RET, 1);
        a.ret();
    }

    fn emit_fs_list_dir<I: Image, M: MachineCode>(&self, a: &mut M, base: usize, img: &I, rt: &RuntimeLayout) {
        // Darwin 下使用 getdirentries64 读取目录，避免依赖 libc 的 DIR 指针状态。
        a.sub_sp(4160);
        a.store_sp(4104, A1);
        a.store_sp(4112, A2);
        a.store_sp(4120, A1);
        a.mov_rr(T3, A0);
        a.mov_rr(SYSV_ARG0, T3);
        a.clear_r(SYSV_ARG1);
        a.clear_r(SYSV_ARG2);
        a.mov_imm32(DARWIN_SYSCALL_NUM, 5);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let open_fail = a.jcc(Cond::Lt);
        a.store_sp(4096, RET);
        let dir_loop = a.pos();
        a.load_sp(SYSV_ARG0, 4096);
        lea_data(a, base, img, SYSV_ARG1, rt.dir_buf_off);
        a.mov_imm32(SYSV_ARG2, 4096);
        a.clear_r(T0);
        a.store_sp(4152, T0);
        a.mov_rr(T0, SP);
        a.mov_imm32(T1, 4152);
        a.add_rr(T0, T1);
        a.mov_rr(SYSV_ARG3, T0);
        a.mov_imm32(DARWIN_SYSCALL_NUM, 344);
        a.syscall();
        a.syscall_return();
        a.test_rr(RET, RET);
        let read_err = a.jcc(Cond::Lt);
        let read_done = a.jcc(Cond::Eq);
        a.store_sp(4136, RET);
        a.clear_r(T0);
        a.store_sp(4128, T0);
        let entry_loop = a.pos();
        a.load_sp(T4, 4128);
        a.load_sp(T2, 4136);
        a.cmp_rr(T4, T2);
        let entries_done = a.jcc(Cond::Uge);
        lea_data(a, base, img, T5, rt.dir_buf_off);
        a.add_rr(T5, T4);
        a.load_u8(T6, T5, 16);
        a.load_u8(T7, T5, 17);
        a.mov_imm32(T0, 256);
        a.imul_rr(T7, T0);
        a.add_rr(T6, T7);
        a.store_sp(4144, T6);
        a.test_rr(T6, T6);
        let empty_entry = a.jcc(Cond::Eq);
        a.mov_imm32(T0, 21);
        a.add_rr(T5, T0);
        a.load_u8(T7, T5, 0);
        a.cmp_imm(T7, b'.' as i32);
        let not_dot = a.jcc(Cond::Ne);
        a.load_u8(T7, T5, 1);
        a.test_rr(T7, T7);
        let skip_dot = a.jcc(Cond::Eq);
        a.cmp_imm(T7, b'.' as i32);
        let not_dotdot = a.jcc(Cond::Ne);
        a.load_u8(T7, T5, 2);
        a.test_rr(T7, T7);
        let skip_dotdot = a.jcc(Cond::Eq);
        let copy_start = a.pos();
        a.patch_branch(not_dot, copy_start as i64);
        a.patch_branch(not_dotdot, copy_start as i64);
        a.load_sp(T8, 4104);
        a.load_sp(T2, 4112);
        let copy_loop = a.pos();
        a.load_u8(T7, T5, 0);
        a.test_rr(T7, T7);
        let name_end = a.jcc(Cond::Eq);
        a.store_byte(T8, 0, T7);
        a.inc_r(T8);
        a.dec_r(T2);
        a.inc_r(T5);
        let copy_back = a.jmp();
        a.patch_branch(copy_back, copy_loop as i64);
        let name_end_pos = a.pos();
        a.patch_branch(name_end, name_end_pos as i64);
        a.clear_r(T7);
        a.store_byte(T8, 0, T7);
        a.inc_r(T8);
        a.dec_r(T2);
        a.store_sp(4104, T8);
        a.store_sp(4112, T2);
        let advance_pos = a.pos();
        a.patch_branch(skip_dot, advance_pos as i64);
        a.patch_branch(skip_dotdot, advance_pos as i64);
        a.patch_branch(empty_entry, advance_pos as i64);
        a.load_sp(T4, 4128);
        a.load_sp(T6, 4144);
        a.add_rr(T4, T6);
        a.store_sp(4128, T4);
        let entry_back = a.jmp();
        a.patch_branch(entry_back, entry_loop as i64);
        let entries_end = a.pos();
        a.patch_branch(entries_done, entries_end as i64);
        let dir_back = a.jmp();
        a.patch_branch(dir_back, dir_loop as i64);
        let close_pos = a.pos();
        a.patch_branch(read_done, close_pos as i64);
        a.load_sp(T4, 4104);
        a.load_sp(T0, 4120);
        a.sub_rr(T4, T0);
        a.load_sp(SYSV_ARG0, 4096);
        a.mov_imm32(DARWIN_SYSCALL_NUM, 6);
        a.syscall();
        a.syscall_return();
        a.mov_rr(RET, T4);
        a.add_sp(4160);
        a.ret();
        let read_err_pos = a.pos();
        a.patch_branch(read_err, read_err_pos as i64);
        a.load_sp(SYSV_ARG0, 4096);
        a.mov_imm32(DARWIN_SYSCALL_NUM, 6);
        a.syscall();
        a.syscall_return();
        a.mov_imm32(RET, -1);
        a.add_sp(4160);
        a.ret();
        let open_fail_pos = a.pos();
        a.patch_branch(open_fail, open_fail_pos as i64);
        a.mov_imm32(RET, -1);
        a.add_sp(4160);
        a.ret();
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

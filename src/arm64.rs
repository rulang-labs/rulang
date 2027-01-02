//! AArch64（ARM64）定长 32 位机器码编码器（纯 Rust，零外部汇编器）。
//!
//! 与 `x64.rs` 实现同一套 `MachineCode` 语义接口。AArch64 的优势：
//! - 所有指令定长 4 字节，无变长解码与 REX 前缀；
//! - 31 个 64 位通用寄存器，AAPCS64 在 Linux / macOS / Windows 之间高度一致；
//! - 原生单指令 `UDIV` / `SDIV` / `MSUB` / `CSET`，运行时 helper 更短。

use crate::mc::{MachineCode, Cond, NREG, A0, RET};

const X0: u8 = 0;
const X8: u8 = 8;
const X9: u8 = 9;
const X16: u8 = 16;
const X17: u8 = 17;
const X18: u8 = 18;
const X19: u8 = 19;
const X29: u8 = 29;
const SP: u8 = 31;
const XZR: u8 = 31;

/// 抽象寄存器 → AArch64 物理寄存器（X9/X17/X18/X19 保留给编码器内部临时使用）。
const ARM_REGS: [u8; NREG] = [
    X0, 1, 2, 3,         // A0..A3 = X0..X3
    7,                   // RET = X7（独立返回值寄存器，避免与 A0 同为 X0 造成操作数覆盖）
    10, 11, 12, 13, 14,  // T0..T4
    15, X8, 6, 4,        // T5..T8：全部 caller-saved（X8 与 Linux syscall 号别名，helper 内不跨 syscall）
    X29, SP,             // FP, SP
    X0, 1, 2, 3, 4, 5,   // ARG0..ARG5（Win64 ARM64 / AAPCS64）
    X0, 1, 2, 3, 4, 5,   // SYSV_ARG0..SYSV_ARG5（Linux / Darwin arm64）
    X8,                  // SYSCALL_NUM（Linux arm64）
    X16,                 // DARWIN_SYSCALL_NUM（Darwin arm64）
    3,                   // SYSCALL_ARG3（Linux arm64）
];

#[inline]
fn phys(r: u8) -> u8 { ARM_REGS[r as usize] }

fn a64_cond(cc: Cond) -> u8 {
    match cc {
        Cond::Eq => 0x0,
        Cond::Ne => 0x1,
        Cond::Uge => 0x2,
        Cond::Ult => 0x3,
        Cond::Vs => 0x6,
        Cond::Vc => 0x7,
        Cond::Ugt => 0x8,
        Cond::Ule => 0x9,
        Cond::Ge => 0xA,
        Cond::Lt => 0xB,
        Cond::Gt => 0xC,
        Cond::Le => 0xD,
    }
}

#[derive(Clone, Default)]
pub struct Arm64Asm {
    pub buf: Vec<u8>,
}

impl Arm64Asm {
    pub fn new() -> Self { Self { buf: Vec::new() } }

    fn emit(&mut self, word: u32) {
        self.buf.extend_from_slice(&word.to_le_bytes());
    }

    /// `MOVZ Xd, #(imm16 << hw*16)`
    fn movz(&mut self, rd: u8, imm16: u16, hw: u8) {
        self.emit(0xD2800000 | ((hw as u32) << 21) | ((imm16 as u32) << 5) | rd as u32);
    }

    /// `MOVK Xd, #(imm16 << hw*16)`
    fn movk(&mut self, rd: u8, imm16: u16, hw: u8) {
        self.emit(0xF2800000 | ((hw as u32) << 21) | ((imm16 as u32) << 5) | rd as u32);
    }

    /// `MOVN Xd, #(imm16 << hw*16)`
    fn movn(&mut self, rd: u8, imm16: u16, hw: u8) {
        self.emit(0x92800000 | ((hw as u32) << 21) | ((imm16 as u32) << 5) | rd as u32);
    }

    /// `MOV Xd, Xm`（ORR Xd, XZR, Xm；对 SP 使用 ADD）
    fn mov_reg(&mut self, rd: u8, rm: u8) {
        if rd == SP || rm == SP {
            self.add_imm(rd, rm, 0);
        } else {
            self.emit(0xAA0003E0 | ((rm as u32) << 16) | rd as u32);
        }
    }

    /// `ADD Xd, Xn, #imm`（imm 可超过 12 位时自动拆分）
    fn add_imm(&mut self, rd: u8, rn: u8, imm: i32) {
        if imm < 0 {
            self.sub_imm(rd, rn, (-imm) as u32);
            return;
        }
        let mut left = imm as u32;
        let mut src = rn;
        loop {
            let (chunk, sh) = if left >= 0x1000 && left % 0x1000 == 0 && left <= 0xFFF000 {
                (left >> 12, 1u32)
            } else if left >= 0x1000 {
                (0xFFF, 0u32)
            } else {
                (left, 0u32)
            };
            self.emit(0x91000000 | (sh << 22) | (chunk << 10) | ((src as u32) << 5) | rd as u32);
            left -= chunk << (12 * sh);
            if left == 0 { break; }
            src = rd;
        }
    }

    /// `SUB Xd, Xn, #imm`（imm 可超过 12 位时自动拆分）
    fn sub_imm(&mut self, rd: u8, rn: u8, imm: u32) {
        let mut left = imm;
        let mut src = rn;
        loop {
            let (chunk, sh) = if left >= 0x1000 && left % 0x1000 == 0 && left <= 0xFFF000 {
                (left >> 12, 1u32)
            } else if left >= 0x1000 {
                (0xFFF, 0u32)
            } else {
                (left, 0u32)
            };
            self.emit(0xD1000000 | (sh << 22) | (chunk << 10) | ((src as u32) << 5) | rd as u32);
            left -= chunk << (12 * sh);
            if left == 0 { break; }
            src = rd;
        }
    }

    /// `ADD Xd, Xn, #imm12` 或 `SUBS XZR, Xn, #imm12`（用于 CMP 立即数）
    fn cmp_imm32(&mut self, rn: u8, imm: i32) {
        if imm >= 0 {
            let v = imm as u32;
            if v <= 0xFFF {
                self.emit(0xF100001F | (v << 10) | ((rn as u32) << 5));
                return;
            }
            if v <= 0xFFF000 && v % 0x1000 == 0 {
                self.emit(0xF100001F | (1u32 << 22) | ((v >> 12) << 10) | ((rn as u32) << 5));
                return;
            }
            self.mov_imm64_phys(X18, v as u64);
            self.emit(0xEB00001F | ((X18 as u32) << 16) | ((rn as u32) << 5));
        } else {
            let v = (-imm) as u32;
            if v <= 0xFFF {
                self.emit(0xB100001F | (v << 10) | ((rn as u32) << 5));
                return;
            }
            self.mov_imm64_phys(X18, v as u64);
            self.emit(0x8B00001F | ((X18 as u32) << 16) | ((rn as u32) << 5));
        }
    }

    /// `STR X30, [SP, #-16]!`
    fn save_lr(&mut self) {
        self.sub_imm(SP, SP, 16);
        self.emit(0xF9000000 | ((SP as u32) << 5) | 30);
    }

    /// `LDR X30, [SP], #16`
    fn restore_lr(&mut self) {
        self.emit(0xF9400000 | ((SP as u32) << 5) | 30);
        self.add_imm(SP, SP, 16);
    }

    /// `LSL Xd, Xn, #shift`（UBFM 编码），shift ∈ 0..63
    #[allow(dead_code)]
    fn lsl_imm(&mut self, rd: u8, rn: u8, shift: u8) {
        let immr = (64 - shift) & 63;
        let imms = 63 - shift;
        self.emit(0xD3400000 | ((immr as u32) << 16) | ((imms as u32) << 10)
            | ((rn as u32) << 5) | rd as u32);
    }

    /// 穷举 A64 bitmask immediate 编码（logical 指令的 13 位 N:immr:imms）。
    fn bitmask_imm(imm: u64) -> Option<(u8, u8, u8)> {
        for n in 0..2u8 {
            let size = if n == 0 { 32 } else { 64 };
            let full = (1u128 << size) - 1;
            let target = (imm as u128) & full;
            // 32 位元素模式要求高低两半完全相同
            if size == 32 && (target != (((imm >> 32) as u128) & full)) { continue; }
            for s in 0..size {
                let welem = (1u128 << (s + 1)) - 1;
                for r in 0..size {
                    let rot = ((welem >> r) | (welem << (size - r))) & full;
                    if rot == target { return Some((n, r as u8, s as u8)); }
                }
            }
        }
        None
    }

    fn and_imm(&mut self, rd: u8, rn: u8, imm: u64) {
        if let Some((n, r, s)) = Self::bitmask_imm(imm) {
            self.emit(0x92000000 | ((n as u32) << 22) | ((r as u32) << 16)
                | ((s as u32) << 10) | ((rn as u32) << 5) | rd as u32);
        } else {
            self.mov_imm64_phys(X17, imm);
            self.emit(0x8A000000 | ((X17 as u32) << 16) | ((rn as u32) << 5) | rd as u32);
        }
    }

    fn mov_imm64_phys(&mut self, p: u8, imm: u64) {
        if imm == 0 { self.movz(p, 0, 0); return; }
        // 负数若高 16 位全 1，可用 MOVN 精简
        if (imm >> 48) == 0xFFFF {
            let inv = !imm;
            let mut done = false;
            for hw in 0..4 {
                let v = ((inv >> (16 * hw)) & 0xFFFF) as u16;
                if v == 0 { continue; }
                if !done {
                    self.movn(p, v, hw);
                    done = true;
                } else {
                    // MOVN 只写入低 16 位并翻转其余位，后续非 0 块用 MOVK 显式写回反转后的值
                    self.movk(p, (!v) & 0xFFFF, hw);
                }
            }
            // 例如 imm = -1 时 inv 全 0，仍需一条 MOVN 才能产出全 1
            if !done { self.movn(p, 0, 0); }
            return;
        }
        let mut first = true;
        for hw in 0..4 {
            let v = ((imm >> (16 * hw)) & 0xFFFF) as u16;
            if v == 0 { continue; }
            if first { self.movz(p, v, hw); first = false; }
            else { self.movk(p, v, hw); }
        }
    }


    fn emit_adrp(&mut self, rd: u8, target_rva: usize, from_rva: usize) {
        let pc_page = (from_rva & !0xFFF) as i64;
        let tgt_page = (target_rva & !0xFFF) as i64;
        let delta = (tgt_page - pc_page) >> 12;
        let imm21 = (delta as u32) & 0x1F_FFFF;
        self.emit(0x90000000 | ((imm21 & 3) << 29) | ((imm21 >> 2) << 5) | rd as u32);
    }
}

impl MachineCode for Arm64Asm {
    const LINUX_SYS_WRITE: i32 = 64;
    const LINUX_SYS_EXIT: i32 = 93;
    const LINUX_SYS_READ: i32 = 63;
    const LINUX_SYS_CLONE: i32 = 220;
    const LINUX_SYS_ACCESS: i32 = 48;
    const LINUX_SYS_MKDIR: i32 = 34;
    const LINUX_SYS_UNLINK: i32 = 35;
    const LINUX_SYS_RMDIR: i32 = 35;
    const LINUX_SYS_OPENAT: i32 = 56;
    const LINUX_SYS_CLOSE: i32 = 57;
    const LINUX_SYS_GETDENTS64: i32 = 61;
    const LINUX_SYS_GETTIMEOFDAY: i32 = 169;
    const LINUX_SYS_GETRANDOM: i32 = 278;
    const LINUX_SYS_MMAP: i32 = 222;
    const DARWIN_SYS_GETTIMEOFDAY: i32 = 116;
    const LINUX_SYS_NANOSLEEP: i32 = 101;
    const LINUX_SYS_GETCWD: i32 = 17;
    const DARWIN_SYS_GETCWD: i32 = 326;
    const SLOT_SIZE: i32 = 16;
    fn new() -> Self { Arm64Asm::new() }
    fn pos(&self) -> usize { self.buf.len() }
    fn buf(&self) -> &[u8] { &self.buf }

    fn nop(&mut self) { self.emit(0xD503201F); }
    fn set_vbar(&mut self, reg: u8) { self.emit(0xD518_C000 | phys(reg) as u32); }
    fn read_mpidr(&mut self, dst: u8) { self.emit(0xD538_00A0 | phys(dst) as u32); }
    fn read_cntfrq(&mut self, dst: u8) { self.emit(0xD53B_E000 | phys(dst) as u32); }
    fn write_cntp_tval(&mut self, reg: u8) { self.emit(0xD51B_E200 | phys(reg) as u32); }
    fn write_cntp_ctl(&mut self, reg: u8) { self.emit(0xD51B_E220 | phys(reg) as u32); }
    fn irq_unmask(&mut self) { self.emit(0xD503_42FF); }
    fn exception_return(&mut self) { self.emit(0xD69F_03E0); }
    fn read_sctlr(&mut self, dst: u8) { self.emit(0xD538_1000 | phys(dst) as u32); }
    fn write_sctlr(&mut self, reg: u8) { self.emit(0xD518_1000 | phys(reg) as u32); }
    fn write_mair(&mut self, reg: u8) { self.emit(0xD518_A200 | phys(reg) as u32); }
    fn write_tcr(&mut self, reg: u8) { self.emit(0xD518_2040 | phys(reg) as u32); }
    fn write_ttbr0(&mut self, reg: u8) { self.emit(0xD518_2000 | phys(reg) as u32); }
    fn instruction_barrier(&mut self) { self.emit(0xD503_3FDF); }
    fn data_sync_barrier(&mut self) { self.emit(0xD503_3B9F); }
    fn ret(&mut self) { self.emit(0xD65F03C0); }

    fn push(&mut self, r: u8) {
        self.sub_imm(SP, SP, 16);
        let p = phys(r);
        // STR Xt, [SP]：Rt 在低位，Rn=31 表示 SP
        self.emit(0xF9000000 | ((SP as u32) << 5) | p as u32);
    }
    fn pop(&mut self, r: u8) {
        let p = phys(r);
        // LDR Xt, [SP]
        self.emit(0xF9400000 | ((SP as u32) << 5) | p as u32);
        self.add_imm(SP, SP, 16);
    }
    fn enter_frame(&mut self, frame_size: i32) {
        // STP X29, X30, [SP, #-16]! = 0xA9BF7BFD
        self.emit(0xA9BF7BFD);
        self.mov_reg(X29, SP);
        if frame_size > 0 { self.sub_imm(SP, SP, frame_size as u32); }
    }
    fn leave_frame(&mut self, frame_size: i32) {
        if frame_size > 0 { self.add_imm(SP, SP, frame_size); }
        // LDP X29, X30, [SP], #16 = 0xA8C17BFD
        self.emit(0xA8C17BFD);
    }

    fn mov_rr(&mut self, dst: u8, src: u8) { self.mov_reg(phys(dst), phys(src)); }
    fn clear_r(&mut self, dst: u8) { self.movz(phys(dst), 0, 0); }

    fn mov_imm64(&mut self, dst: u8, imm: u64) {
        self.mov_imm64_phys(phys(dst), imm);
    }

    fn mov_imm32(&mut self, dst: u8, imm: i32) {
        let p = phys(dst);
        if imm >= 0 && imm <= 0xFFFF {
            self.movz(p, imm as u16, 0);
        } else if imm < 0 && imm >= -0x10000 {
            self.movn(p, (-imm - 1) as u16, 0);
        } else {
            self.mov_imm64_phys(p, (imm as i64) as u64);
        }
    }


    fn load_base(&mut self, dst: u8, base: u8, disp: i32) { self.load_base_phys(phys(dst), phys(base), disp); }
    fn store_base(&mut self, base: u8, disp: i32, src: u8) { self.store_base_phys(phys(base), disp, phys(src)); }
    fn load_u32(&mut self, dst: u8, base: u8, disp: i32) {
        let imm = ((disp >> 2) & 0xFFF) as u32;
        self.emit(0xB9400000 | (imm << 10) | ((phys(base) as u32) << 5) | phys(dst) as u32);
    }
    fn store_u32(&mut self, base: u8, disp: i32, src: u8) {
        let imm = ((disp >> 2) & 0xFFF) as u32;
        self.emit(0xB9000000 | (imm << 10) | ((phys(base) as u32) << 5) | phys(src) as u32);
    }
    fn load_u8(&mut self, dst: u8, base: u8, disp: i32) {
        let imm = (disp & 0xFFF) as u32;
        self.emit(0x39400000 | (imm << 10) | ((phys(base) as u32) << 5) | phys(dst) as u32);
    }
    fn store_u8(&mut self, base: u8, disp: i32, src: u8) {
        let imm = (disp & 0xFFF) as u32;
        self.emit(0x39000000 | (imm << 10) | ((phys(base) as u32) << 5) | phys(src) as u32);
    }
    fn load_u16(&mut self, dst: u8, base: u8, disp: i32) {
        let imm = ((disp >> 1) & 0xFFF) as u32;
        self.emit(0x79400000 | (imm << 10) | ((phys(base) as u32) << 5) | phys(dst) as u32);
    }
    fn store_u16(&mut self, base: u8, disp: i32, src: u8) {
        let imm = ((disp >> 1) & 0xFFF) as u32;
        self.emit(0x79000000 | (imm << 10) | ((phys(base) as u32) << 5) | phys(src) as u32);
    }
    fn memory_barrier(&mut self) {
        self.emit(0xD5033BBF); // DMB ISH
    }

    fn load_indexed(&mut self, dst: u8, base: u8, index: u8, _scale: u8) {
        // `index` 是元素序号，LDR (register) 的 S=1 已按 8 字节缩放，无需再次左移
        self.mov_reg(X17, phys(index));
        self.emit(0xF8607800 | ((X17 as u32) << 16) | ((phys(base) as u32) << 5) | phys(dst) as u32);
    }
    fn store_indexed(&mut self, base: u8, index: u8, _scale: u8, src: u8) {
        self.mov_reg(X17, phys(index));
        self.emit(0xF8207800 | ((X17 as u32) << 16) | ((phys(base) as u32) << 5) | phys(src) as u32);
    }
    fn loadzx_byte_indexed(&mut self, dst: u8, base: u8, index: u8) {
        self.emit(0x38606800 | ((phys(index) as u32) << 16)
            | ((phys(base) as u32) << 5) | phys(dst) as u32);
    }
    fn store_byte(&mut self, base: u8, disp: i32, src: u8) {
        if disp >= 0 && disp <= 0xFFF {
            self.emit(0x39000000 | ((disp as u32) << 10)
                | ((phys(base) as u32) << 5) | phys(src) as u32);
        } else {
            self.mov_imm64_phys(X17, disp as i64 as u64);
            self.emit(0x38206800 | ((X17 as u32) << 16)
                | ((phys(base) as u32) << 5) | phys(src) as u32);
        }
    }
    fn store_byte_imm(&mut self, base: u8, imm: u8) {
        self.movz(X17, imm as u16, 0);
        self.emit(0x39000000 | ((phys(base) as u32) << 5) | X17 as u32);
    }

    fn add_rr(&mut self, dst: u8, src: u8) {
        self.emit(0x8B000000 | ((phys(src) as u32) << 16)
            | ((phys(dst) as u32) << 5) | phys(dst) as u32);
    }
    fn sub_rr(&mut self, dst: u8, src: u8) {
        self.emit(0xCB000000 | ((phys(src) as u32) << 16)
            | ((phys(dst) as u32) << 5) | phys(dst) as u32);
    }
    fn imul_rr(&mut self, dst: u8, src: u8) {
        self.emit(0x9B007C00 | ((phys(src) as u32) << 16)
            | ((phys(dst) as u32) << 5) | phys(dst) as u32);
    }
    fn add_checked(&mut self, dst: u8, src: u8) -> usize {
        let d = phys(dst);
        self.emit(0xAB000000 | ((phys(src) as u32) << 16) | ((d as u32) << 5) | d as u32); // ADDS
        self.jcc(Cond::Vs)
    }
    fn sub_checked(&mut self, dst: u8, src: u8) -> usize {
        let d = phys(dst);
        self.emit(0xEB000000 | ((phys(src) as u32) << 16) | ((d as u32) << 5) | d as u32); // SUBS
        self.jcc(Cond::Vs)
    }
    fn imul_checked(&mut self, dst: u8, src: u8) -> usize {
        let d = phys(dst);
        let s = phys(src);
        // SMULH X17, Xd, Xs；ASR X18, Xd, #63；若高 64 位不是低 64 位的符号扩展则溢出
        self.emit(0x9B407C00 | ((s as u32) << 16) | ((d as u32) << 5) | X17 as u32);
        self.emit(0x937FFC00 | ((d as u32) << 5) | X18 as u32); // ASR X18, Xd, #63
        self.emit(0xEB00001F | ((X18 as u32) << 16) | ((X17 as u32) << 5));
        let p = self.jcc(Cond::Ne);
        self.emit(0x9B007C00 | ((s as u32) << 16) | ((d as u32) << 5) | d as u32); // MUL
        p
    }
    fn neg_checked(&mut self, dst: u8) -> usize {
        let d = phys(dst);
        self.emit(0xEB0003E0 | ((d as u32) << 16) | d as u32); // NEGS Xd, Xd
        self.jcc(Cond::Vs)
    }
    fn and_rr(&mut self, dst: u8, src: u8) {
        self.emit(0x8A000000 | ((phys(src) as u32) << 16)
            | ((phys(dst) as u32) << 5) | phys(dst) as u32);
    }
    fn xor_rr(&mut self, dst: u8, src: u8) {
        self.emit(0xCA000000 | ((phys(src) as u32) << 16)
            | ((phys(dst) as u32) << 5) | phys(dst) as u32);
    }
    fn test_rr(&mut self, a: u8, b: u8) {
        self.emit(0xEA00001F | ((phys(b) as u32) << 16) | ((phys(a) as u32) << 5));
    }
    fn cmp_rr(&mut self, a: u8, b: u8) {
        self.emit(0xEB00001F | ((phys(b) as u32) << 16) | ((phys(a) as u32) << 5));
    }
    fn cmp_imm(&mut self, r: u8, imm: i32) { self.cmp_imm32(phys(r), imm); }
    fn cmp_mem_disp8_imm32(&mut self, base: u8, disp8: i8, imm: i32) {
        self.load_base_phys(X17, phys(base), disp8 as i32);
        self.cmp_imm32(X17, imm);
    }
    fn inc_mem_disp8(&mut self, base: u8, disp8: i8) {
        self.load_base_phys(X17, phys(base), disp8 as i32);
        self.add_imm(X17, X17, 1);
        self.store_base_phys(phys(base), disp8 as i32, X17);
    }
    fn dec_mem_disp8(&mut self, base: u8, disp8: i8) {
        self.load_base_phys(X17, phys(base), disp8 as i32);
        self.sub_imm(X17, X17, 1);
        self.store_base_phys(phys(base), disp8 as i32, X17);
    }
    fn inc_r(&mut self, r: u8) { self.add_imm(phys(r), phys(r), 1); }
    fn dec_r(&mut self, r: u8) { self.sub_imm(phys(r), phys(r), 1); }
    fn neg_r(&mut self, r: u8) {
        let p = phys(r);
        self.emit(0xCB0003E0 | ((p as u32) << 16) | p as u32); // SUB Xd, XZR, Xm
    }
    fn add_mem_indexed_r(&mut self, base: u8, index: u8, _scale: u8, src: u8) {
        self.mov_reg(X17, phys(index));
        self.emit(0xF8607800 | ((X17 as u32) << 16) | ((phys(base) as u32) << 5) | X18 as u32);
        self.emit(0x8B000000 | ((phys(src) as u32) << 16) | ((X18 as u32) << 5) | X18 as u32);
        self.emit(0xF8207800 | ((X17 as u32) << 16) | ((phys(base) as u32) << 5) | X18 as u32);
    }
    fn add_u8_imm8(&mut self, r: u8, imm: u8) { self.add_imm(phys(r), phys(r), imm as i32); }
    fn and_u8_imm8(&mut self, r: u8, imm: u8) { self.and_imm(phys(r), phys(r), imm as u64); }

    fn setcc(&mut self, cc: Cond, dst: u8) {
        // CSET Xd, cond = CSINC Xd, XZR, XZR, invert(cond)
        let inv = a64_cond(cc) ^ 1;
        self.emit(0x9A9F07E0 | ((inv as u32) << 12) | phys(dst) as u32);
    }

    fn div_u(&mut self, dividend: u8, divisor: u8, quotient: u8, remainder: u8) {
        self.mov_reg(X17, phys(dividend));
        self.mov_reg(X18, phys(divisor));
        self.emit(0x9AC00800 | ((X18 as u32) << 16) | ((X17 as u32) << 5) | phys(quotient) as u32);
        self.emit(0x9B008000 | ((X18 as u32) << 16) | ((X17 as u32) << 10)
            | ((phys(quotient) as u32) << 5) | phys(remainder) as u32);
    }
    fn div_s(&mut self, dividend: u8, divisor: u8, quotient: u8, remainder: u8) {
        self.mov_reg(X17, phys(dividend));
        self.mov_reg(X18, phys(divisor));
        self.emit(0x9AC00C00 | ((X18 as u32) << 16) | ((X17 as u32) << 5) | phys(quotient) as u32);
        self.emit(0x9B008000 | ((X18 as u32) << 16) | ((X17 as u32) << 10)
            | ((phys(quotient) as u32) << 5) | phys(remainder) as u32);
    }

    fn copy_bytes(&mut self, dst: u8, src: u8, len: u8) {
        self.mov_reg(X17, phys(dst));
        self.mov_reg(X18, phys(src));
        self.mov_reg(X9, phys(len));
        let loop_off = self.pos() as i64;
        let p_done = self.emit_cond_branch(Cond::Eq, X9, true);
        self.emit(0x39400000 | ((X18 as u32) << 5) | X19 as u32); // LDRB W19, [X18]
        self.emit(0x39000000 | ((X17 as u32) << 5) | X19 as u32);    // STRB W19, [X17]
        self.add_imm(X17, X17, 1);
        self.add_imm(X18, X18, 1);
        self.sub_imm(X9, X9, 1);
        let p_back = self.pos();
        self.emit(0x14000000);
        Self::patch_inner_branch(&mut self.buf, p_back, loop_off);
        let done = self.pos() as i64;
        Self::patch_inner_branch(&mut self.buf, p_done, done);
    }

    fn and_sp_16(&mut self) {
        self.mov_reg(X17, SP);
        self.and_imm(X17, X17, 0xFFFF_FFFF_FFFF_FFF0);
        self.mov_reg(SP, X17);
    }
    // AAPCS64 要求 SP 始终 16 字节对齐；sub_sp / add_sp 使用相同取整，保证配对平衡。
    fn sub_sp(&mut self, imm: i32) { self.sub_imm(SP, SP, ((imm + 15) & !15) as u32); }
    fn add_sp(&mut self, imm: i32) { self.add_imm(SP, SP, (imm + 15) & !15); }
    /// `SVC #0`，Linux/macOS 的 syscall 号由 ABI 放入 X8
    fn syscall(&mut self) { self.emit(0xD4000001); }
    fn syscall_return(&mut self) { self.mov_rr(RET, A0); }
    fn extern_return(&mut self) { self.mov_rr(RET, A0); }

    fn lea_data(&mut self, dst: u8, target_rva: usize, from_rva: usize) -> usize {
        let p = phys(dst);
        let patch = self.pos();
        self.emit_adrp(p, target_rva, from_rva + patch);
        let off = target_rva & 0xFFF;
        self.emit(0x91000000 | ((off as u32) << 10) | ((p as u32) << 5) | p as u32);
        patch
    }
    fn patch_data(&mut self, patch: usize, target_rva: usize, from_rva: usize) {
        let pc_page = (from_rva + patch) & !0xFFF;
        let tgt_page = target_rva & !0xFFF;
        let delta = (tgt_page as i64 - pc_page as i64) >> 12;
        let imm21 = (delta as u32) & 0x1F_FFFF;
        // 保留原有目标寄存器
        let orig = u32::from_le_bytes(self.buf[patch..patch + 4].try_into().unwrap()) & 0x1F;
        let adrp = 0x90000000 | ((imm21 & 3) << 29) | ((imm21 >> 2) << 5) | orig;
        self.buf[patch..patch + 4].copy_from_slice(&adrp.to_le_bytes());
        let add = 0x91000000 | (((target_rva & 0xFFF) as u32) << 10) | (orig << 5) | orig;
        self.buf[patch + 4..patch + 8].copy_from_slice(&add.to_le_bytes());
    }
    fn call_indirect_data(&mut self, target_rva: usize, from_rva: usize) -> usize {
        self.save_lr();
        let patch = self.emit_adrp_and_add(target_rva, from_rva);
        self.emit(0xF9400000 | ((X17 as u32) << 5) | X17 as u32); // LDR X17, [X17]
        self.emit(0xD63F0000 | ((X17 as u32) << 5));              // BLR X17
        self.restore_lr();
        patch
    }
    fn patch_indirect_data(&mut self, patch: usize, target_rva: usize, from_rva: usize) {
        self.patch_data(patch, target_rva, from_rva);
    }

    fn call(&mut self) -> usize {
        // AAPCS64：X30(LR) 由调用方保存。BL 会覆盖它，故每次调用前后自动保存/恢复。
        self.save_lr();
        let p = self.pos();
        self.emit(0x94000000);
        self.restore_lr();
        p
    }
    fn call_reg(&mut self, reg: u8) {
        self.save_lr();
        self.emit(0xD63F0000 | ((phys(reg) as u32) << 5));
        self.restore_lr();
    }
    fn atomic_xchg_mem(&mut self, dst: u8, base: u8, disp: i32) {
        self.load_base(crate::mc::T8, base, disp);
        self.store_base(base, disp, dst);
        self.mov_rr(dst, crate::mc::T8);
    }
    fn jmp(&mut self) -> usize { let p = self.pos(); self.emit(0x14000000); p }
    fn jcc(&mut self, cc: Cond) -> usize { self.emit_cond_branch(cc, XZR, false) }
    fn patch_branch(&mut self, patch: usize, target_off: i64) {
        Self::patch_code(&mut self.buf, patch, target_off);
    }
    fn patch_code(buf: &mut [u8], patch: usize, target_off: i64) {
        Self::patch_inner_branch(buf, patch, target_off);
    }
}

impl Arm64Asm {
    fn load_base_phys(&mut self, rt: u8, rn: u8, disp: i32) {
        if disp >= 0 && disp <= 0x7FF8 && disp % 8 == 0 {
            self.emit(0xF9400000 | (((disp as u32) >> 3) << 10)
                | ((rn as u32) << 5) | rt as u32);
        } else {
            self.mov_imm64_phys(X17, disp as i64 as u64);
            // 字节偏移使用 S=0（无缩放）：LDR Xt, [Xn, Xm]
            self.emit(0xF8606800 | ((X17 as u32) << 16) | ((rn as u32) << 5) | rt as u32);
        }
    }
    fn store_base_phys(&mut self, rn: u8, disp: i32, rt: u8) {
        if disp >= 0 && disp <= 0x7FF8 && disp % 8 == 0 {
            self.emit(0xF9000000 | (((disp as u32) >> 3) << 10)
                | ((rn as u32) << 5) | rt as u32);
        } else {
            self.mov_imm64_phys(X17, disp as i64 as u64);
            // STR Xt, [Xn, Xm]
            self.emit(0xF8206800 | ((X17 as u32) << 16) | ((rn as u32) << 5) | rt as u32);
        }
    }
    fn emit_cond_branch(&mut self, cc: Cond, rt: u8, zero: bool) -> usize {
        let p = self.pos();
        if zero {
            self.emit(0xB4000000 | (rt as u32));
        } else {
            self.emit(0x54000000 | a64_cond(cc) as u32);
        }
        p
    }
    fn emit_adrp_and_add(&mut self, target_rva: usize, from_rva: usize) -> usize {
        let patch = self.pos();
        self.emit_adrp(X17, target_rva, from_rva + patch);
        let off = target_rva & 0xFFF;
        self.emit(0x91000000 | ((off as u32) << 10) | ((X17 as u32) << 5) | X17 as u32);
        patch
    }
    fn patch_inner_branch(buf: &mut [u8], patch: usize, target_off: i64) {
        let word = u32::from_le_bytes(buf[patch..patch + 4].try_into().unwrap());
        let delta = (target_off - patch as i64) / 4;
        if (word & 0x7C000000) == 0x14000000 {
            // B / BL：26 位有符号字偏移
            assert!((-0x0200_0000..0x0200_0000).contains(&delta), "ARM64 branch out of range");
            let imm = (delta as u32) & 0x03FF_FFFF;
            let new = (word & 0xFC00_0000) | imm;
            buf[patch..patch + 4].copy_from_slice(&new.to_le_bytes());
        } else {
            // B.cond / CBZ：19 位有符号字偏移
            assert!((-0x0004_0000..0x0004_0000).contains(&delta), "ARM64 conditional branch out of range");
            let imm = (delta as u32) & 0x7FFFF;
            let new = (word & 0xFF00001F) | (imm << 5);
            buf[patch..patch + 4].copy_from_slice(&new.to_le_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(a: &Arm64Asm) -> Vec<u32> {
        a.buf.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect()
    }

    #[test]
    fn fixed_width_encoding_and_basic_instructions() {
        let mut a = Arm64Asm::new();
        a.mov_imm32(crate::mc::RET, 1);
        a.ret();
        assert_eq!(a.buf.len(), 8);
        assert_eq!(words(&a), vec![0xD2800027, 0xD65F03C0]);
    }

    #[test]
    fn condition_codes_and_branch_backpatch() {
        let mut a = Arm64Asm::new();
        let p = a.jcc(Cond::Eq);
        a.nop();
        a.patch_branch(p, a.pos() as i64);
        let w = words(&a);
        // B.EQ +2 指令（跳过 1 条 NOP，目标偏移 8 字节）
        assert_eq!(w[0], 0x54000040);
        assert_eq!(w[1], 0xD503201F);
    }

    #[test]
    fn mov_imm64_negative_all_ones_emits_movn() {
        // -1 不能静默不发射指令，否则寄存器保留旧值（曾导致 rt_str_cmp 符号翻转）
        let mut a = Arm64Asm::new();
        a.mov_imm64(crate::mc::RET, u64::MAX);
        assert_eq!(words(&a), vec![0x92800007]);
        // 多块负数：首个非 0 块用 MOVN，其余块用 MOVK 写回
        let mut b = Arm64Asm::new();
        b.mov_imm64(crate::mc::RET, 0xFFFF_FFFF_0000_1234);
        assert_eq!(words(&b), vec![0x929DB967, 0xF2A00007]);
    }

    #[test]
    fn bitmask_immediate_encoding() {
        assert_eq!(Arm64Asm::bitmask_imm(0xFFFF_FFFF_FFFF_FFF0), Some((1, 60, 59)));
        assert_eq!(Arm64Asm::bitmask_imm(0xC0), Some((1, 58, 1)));
        assert_eq!(Arm64Asm::bitmask_imm(0x5555_5555_5555_5555), None);
        // 穷举编码的正确性：由 N:immr:imms 还原出的掩码必须与输入一致
        for v in [0u64, 1, 0xC0, 0xFF00, 0xFFFF_FFFF, 0xFFFF_0000_FFFF_0000] {
            if let Some((n, r, s)) = Arm64Asm::bitmask_imm(v) {
                let size = if n == 0 { 32 } else { 64 };
                let full = (1u128 << size) - 1;
                let welem = (1u128 << (s + 1)) - 1;
                let rot = ((welem >> r) | (welem << (size - r))) & full;
                assert_eq!(rot as u64, v & (full as u64));
            }
        }
    }

    #[test]
    fn frame_and_fixed_width_alignment() {
        let mut a = Arm64Asm::new();
        a.enter_frame(64);
        a.load_fp(crate::mc::RET, -8);
        a.store_fp(-16, crate::mc::RET);
        a.leave_frame(64);
        a.ret();
        assert_eq!(a.buf.len() % 4, 0, "AArch64 instructions must be 4 bytes");
    }

    #[test]
    fn stack_save_restore_matches_reference_assembly() {
        let mut a = Arm64Asm::new();
        a.push(crate::mc::T4); // X14
        a.pop(crate::mc::T4);
        assert_eq!(words(&a), vec![
            0xD10043FF, // sub sp, sp, #0x10
            0xF90003EE, // str x14, [sp]
            0xF94003EE, // ldr x14, [sp]
            0x910043FF, // add sp, sp, #0x10
        ]);
    }

    #[test]
    fn indexed_access_and_link_save_match_reference_assembly() {
        let mut a = Arm64Asm::new();
        a.load_indexed(crate::mc::T0, crate::mc::T1, crate::mc::T2, 3);
        a.store_indexed(crate::mc::T1, crate::mc::T2, 3, crate::mc::T0);
        a.call();
        assert_eq!(words(&a), vec![
            0xAA0C03F1, // mov x17, x12（索引已是元素序号，不再左移）
            0xF871796A, // ldr x10, [x11, x17, lsl #3]
            0xAA0C03F1,
            0xF831796A, // str x10, [x11, x17, lsl #3]
            0xD10043FF, // sub sp, sp, #0x10
            0xF90003FE, // str x30, [sp]
            0x94000000, // bl
            0xF94003FE, // ldr x30, [sp]
            0x910043FF, // add sp, sp, #0x10
        ]);
    }

    #[test]
    fn conditional_set_encoding_matches_reference_assembly() {
        let mut a = Arm64Asm::new();
        let d = crate::mc::RET; // X7
        a.setcc(Cond::Eq, d);
        a.setcc(Cond::Ne, d);
        a.setcc(Cond::Gt, d);
        a.setcc(Cond::Ge, d);
        assert_eq!(words(&a), vec![
            0x9A9F17E7, // cset x7, eq
            0x9A9F07E7, // cset x7, ne
            0x9A9FD7E7, // cset x7, gt
            0x9A9FB7E7, // cset x7, ge
        ]);
    }

    #[test]
    fn data_address_and_indirect_call_backpatch() {
        let mut a = Arm64Asm::new();
        let p = a.lea_data(crate::mc::T0, 0x10020, 0x1000);
        a.patch_data(p, 0x10020, 0x1000);
        let w = words(&a);
        // ADRP X10, 0x10000 相对 PC 0x1000 → page delta = 0xF
        assert_eq!(w[0] & 0x1F, 10);
        assert_eq!((w[0] >> 29) & 3, 3);
        assert_eq!((w[0] >> 5) & 0x7FFFF, 3); // 0xF >> 2 = 3
        assert_eq!(w[1], 0x91000000 | (0x20 << 10) | (10 << 5) | 10); // ADD X10, X10, #0x20
    }
}

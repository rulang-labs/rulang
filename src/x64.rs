//! x86-64 机器码编码器（纯 Rust，零外部汇编器）。
//!
//! 设计约束：
//! - 只生成 Win64 ABI 需要的子集；不依赖 nasm / gas / llvm-mc。
//! - 所有对全局数据的访问使用 RIP 相对寻址，产出位置无关代码，
//!   因此 PE64 无需重定位表，加载基址变化也不影响正确性。
//! - 跳转/调用先发出 4 字节占位，再由 `patch_rel32` 回填相对偏移。

use crate::mc::{MachineCode, Cond, NREG};

/// 64 位通用寄存器编号（x86-64 ModRM 编码）。
pub const RAX: u8 = 0;
pub const RCX: u8 = 1;
pub const RDX: u8 = 2;
pub const RBX: u8 = 3;
pub const RSP: u8 = 4;
pub const RBP: u8 = 5;
pub const RSI: u8 = 6;
pub const RDI: u8 = 7;
pub const R8: u8 = 8;
pub const R9: u8 = 9;
pub const R10: u8 = 10;
pub const R11: u8 = 11;
pub const R12: u8 = 12;
pub const R13: u8 = 13;
pub const R14: u8 = 14;
pub const R15: u8 = 15;

/// 条件跳转码（与 x86 `cc` 字段一致）。
pub const CC_O: u8 = 0x0;
pub const CC_NO: u8 = 0x1;
pub const CC_B: u8 = 0x2;   // 无符号小于 / 负号位（jb / js）
pub const CC_AE: u8 = 0x3;
pub const CC_E: u8 = 0x4;
pub const CC_NE: u8 = 0x5;
#[allow(dead_code)]
pub const CC_BE: u8 = 0x6;
pub const CC_A: u8 = 0x7;
pub const CC_L: u8 = 0xC;   // 有符号小于
pub const CC_GE: u8 = 0xD;
pub const CC_LE: u8 = 0xE;
pub const CC_G: u8 = 0xF;

#[derive(Clone, Default)]
pub struct Asm {
    pub buf: Vec<u8>,
}

impl Asm {
    pub fn new() -> Self { Self { buf: Vec::new() } }

    pub fn pos(&self) -> usize { self.buf.len() }

    /// REX.W 前缀：W=1，R 来自 reg 高位，B 来自 rm 高位。
    fn rex_w(reg: u8, rm: u8) -> u8 {
        0x48 | (((reg >> 3) & 1) << 2) | ((rm >> 3) & 1)
    }

    fn rex(reg: u8, rm: u8) -> u8 {
        let rex = 0x40 | (((reg >> 3) & 1) << 2) | ((rm >> 3) & 1);
        if rex == 0x40 { 0 } else { rex }
    }

    /// ModRM：mod=11（寄存器-寄存器）。
    fn modrm_rr(reg: u8, rm: u8) -> u8 {
        0xC0 | ((reg & 7) << 3) | (rm & 7)
    }

    /// ModRM：mod=10（disp32 基址），必要时追加 SIB。
    fn emit_mem(&mut self, opcode: u8, reg: u8, base: u8, disp32: i32) {
        self.buf.push(Self::rex_w(reg, base));
        self.buf.push(opcode);
        let modrm = 0x80 | ((reg & 7) << 3) | (base & 7);
        self.buf.push(modrm);
        // rsp / r12 的 modrm.rm=100 表示需要 SIB 字节
        if (base & 7) == 4 {
            self.buf.push(0x24); // scale=1, index=none, base=rsp/r12
        }
        self.buf.extend_from_slice(&disp32.to_le_bytes());
    }

    fn emit_mem32(&mut self, opcode: u8, reg: u8, base: u8, disp32: i32) {
        let rex = Self::rex(reg, base);
        if rex != 0 { self.buf.push(rex); }
        self.buf.push(opcode);
        self.emit_modrm_mem(reg, base, disp32);
    }

    fn emit_modrm_mem(&mut self, reg: u8, base: u8, disp32: i32) {
        let modrm = 0x80 | ((reg & 7) << 3) | (base & 7);
        self.buf.push(modrm);
        if (base & 7) == 4 {
            self.buf.push(0x24);
        }
        self.buf.extend_from_slice(&disp32.to_le_bytes());
    }

    fn emit_mem16(&mut self, opcode: u8, reg: u8, base: u8, disp32: i32) {
        self.buf.push(0x66);
        let rex = Self::rex(reg, base);
        if rex != 0 { self.buf.push(rex); }
        self.buf.push(opcode);
        self.emit_modrm_mem(reg, base, disp32);
    }

    fn emit_mem_0f(&mut self, second: u8, reg: u8, base: u8, disp32: i32) {
        let rex = Self::rex(reg, base);
        if rex != 0 { self.buf.push(rex); }
        self.buf.push(0x0F);
        self.buf.push(second);
        self.emit_modrm_mem(reg, base, disp32);
    }

    pub fn push(&mut self, r: u8) {
        if r >= 8 { self.buf.push(0x41); }
        self.buf.push(0x50 | (r & 7));
    }

    pub fn pop(&mut self, r: u8) {
        if r >= 8 { self.buf.push(0x41); }
        self.buf.push(0x58 | (r & 7));
    }

    pub fn ret(&mut self) { self.buf.push(0xC3); }

    pub fn nop(&mut self) { self.buf.push(0x90); }

    /// x86-64 系统调用（clobbers rcx / r11 / rax，其余寄存器由内核保留）。
    pub fn syscall(&mut self) { self.buf.extend_from_slice(&[0x0F, 0x05]); }

    /// mov r64, r64：`48 89 /r`（reg=src, rm=dst）。
    pub fn mov_rr(&mut self, dst: u8, src: u8) {
        self.buf.push(Self::rex_w(src, dst));
        self.buf.push(0x89);
        self.buf.push(Self::modrm_rr(src, dst));
    }

    /// mov r64, imm32（符号扩展到 64 位）：`48 C7 C0 imm32`。
    pub fn mov_r_imm32(&mut self, dst: u8, imm: i32) {
        self.buf.push(Self::rex_w(0, dst));
        self.buf.push(0xC7);
        self.buf.push(0xC0 | (dst & 7));
        self.buf.extend_from_slice(&imm.to_le_bytes());
    }

    /// mov r64, imm64：`48 B8+rd imm64`。
    pub fn mov_r_imm64(&mut self, dst: u8, imm: u64) {
        let signed = imm as i64;
        if signed >= i32::MIN as i64 && signed <= i32::MAX as i64 {
            // peephole：小立即数用 7 字节 `mov r64, imm32`（符号扩展）代替 10 字节 movabs。
            self.buf.push(Self::rex_w(0, dst));
            self.buf.push(0xC7);
            self.buf.push(0xC0 | (dst & 7));
            self.buf.extend_from_slice(&(imm as u32).to_le_bytes());
            return;
        }
        self.buf.push(Self::rex_w(0, dst));
        self.buf.push(0xB8 | (dst & 7));
        self.buf.extend_from_slice(&imm.to_le_bytes());
    }

    /// mov [base + disp32], r64（操作码 89）。
    pub fn mov_mem_r(&mut self, base: u8, disp32: i32, src: u8) {
        self.emit_mem(0x89, src, base, disp32);
    }

    /// mov r64, [base + disp32]（操作码 8B）。
    pub fn load(&mut self, dst: u8, base: u8, disp32: i32) {
        self.emit_mem(0x8B, dst, base, disp32);
    }

    /// mov r64, [rip + disp32]；返回 disp32 的回填位置。
    #[allow(dead_code)]
    pub fn mov_r_rip(&mut self, dst: u8) -> usize {
        self.buf.push(Self::rex_w(dst, 0));
        self.buf.push(0x8B);
        self.buf.push(0x05 | ((dst & 7) << 3));
        let patch = self.buf.len();
        self.buf.extend_from_slice(&0i32.to_le_bytes());
        patch
    }

    /// lea r64, [rip + disp32]；返回 disp32 的回填位置。
    pub fn lea_r_rip(&mut self, dst: u8) -> usize {
        self.buf.push(Self::rex_w(dst, 0));
        self.buf.push(0x8D);
        self.buf.push(0x05 | ((dst & 7) << 3));
        let patch = self.buf.len();
        self.buf.extend_from_slice(&0i32.to_le_bytes());
        patch
    }

    /// 算术/逻辑二元指令（reg 为源，rm 为目标）：0x01 add, 0x29 sub, 0x31 xor, 0x39 cmp, 0x21 and, 0x09 or。
    fn alu_rr(&mut self, opcode: u8, dst: u8, src: u8) {
        self.buf.push(Self::rex_w(src, dst));
        self.buf.push(opcode);
        self.buf.push(Self::modrm_rr(src, dst));
    }

    pub fn add_rr(&mut self, dst: u8, src: u8) { self.alu_rr(0x01, dst, src); }
    pub fn sub_rr(&mut self, dst: u8, src: u8) { self.alu_rr(0x29, dst, src); }
    #[allow(dead_code)]
    pub fn and_rr(&mut self, dst: u8, src: u8) { self.alu_rr(0x21, dst, src); }
    #[allow(dead_code)]
    pub fn or_rr(&mut self, dst: u8, src: u8) { self.alu_rr(0x09, dst, src); }
    pub fn xor_rr(&mut self, dst: u8, src: u8) { self.alu_rr(0x31, dst, src); }
    pub fn cmp_rr(&mut self, dst: u8, src: u8) { self.alu_rr(0x39, dst, src); }

    /// 32 位 xor（不带 REX.W，自动零扩展高 32 位）。
    pub fn xor_r32_r32(&mut self, dst: u8, src: u8) {
        let rex = 0x40 | (((src >> 3) & 1) << 2) | ((dst >> 3) & 1);
        if rex != 0x40 { self.buf.push(rex); }
        self.buf.push(0x31);
        self.buf.push(Self::modrm_rr(src, dst));
    }

    /// 32 位 test（不带 REX.W）。
    #[allow(dead_code)]
    pub fn test_r32_r32(&mut self, a: u8, b: u8) {
        let rex = 0x40 | (((b >> 3) & 1) << 2) | ((a >> 3) & 1);
        if rex != 0x40 { self.buf.push(rex); }
        self.buf.push(0x85);
        self.buf.push(Self::modrm_rr(b, a));
    }

    /// mov r32, imm32（无符号/有符号原样写入，高 32 位清零）。
    #[allow(dead_code)]
    pub fn mov_r32_imm32(&mut self, dst: u8, imm: u32) {
        if dst >= 8 { self.buf.push(0x41); }
        self.buf.push(0xB8 | (dst & 7));
        self.buf.extend_from_slice(&imm.to_le_bytes());
    }

    /// inc r64 / dec r64（FF /0、FF /1）。
    pub fn inc_r(&mut self, r: u8) { self.unary_r(0xFF, 0, r); }
    pub fn dec_r(&mut self, r: u8) { self.unary_r(0xFF, 1, r); }
    fn unary_r(&mut self, opcode: u8, ext: u8, r: u8) {
        self.buf.push(Self::rex_w(0, r));
        self.buf.push(opcode);
        self.buf.push(0xC0 | ((ext & 7) << 3) | (r & 7));
    }

    /// div r64（无符号除法，rdx:rax / r，商 rax、余数 rdx）。
    pub fn div_r(&mut self, r: u8) {
        self.buf.push(Self::rex_w(0, r));
        self.buf.push(0xF7);
        self.buf.push(0xF0 | (r & 7));
    }

    /// add r8, imm8（自动处理 r8~r15 的 REX.B）。
    pub fn add_r8_imm8(&mut self, r: u8, imm: u8) {
        if r >= 8 { self.buf.push(0x41); }
        self.buf.push(0x80);
        self.buf.push(0xC0 | (r & 7));
        self.buf.push(imm);
    }

    /// and r8, imm8（自动处理 r8~r15 的 REX.B）。
    pub fn and_r8_imm8(&mut self, r: u8, imm: u8) {
        if r >= 8 { self.buf.push(0x41); }
        self.buf.push(0x80);
        self.buf.push(0xE0 | (r & 7));
        self.buf.push(imm);
    }

    /// mov byte ptr [base + disp8], r8（源取目标寄存器的低 8 位）。
    pub fn store_m8_r(&mut self, base: u8, disp8: i8, src: u8) {
        self.buf.push(0x40 | (((src >> 3) & 1) << 2) | ((base >> 3) & 1));
        self.buf.push(0x88);
        self.buf.push(0x40 | ((src & 7) << 3) | (base & 7));
        if (base & 7) == 4 { self.buf.push(0x24); }
        self.buf.push(disp8 as u8);
    }

    /// cmp qword [base + disp8], imm32（81 /7）。
    pub fn cmp_mem_disp8_imm32(&mut self, base: u8, disp8: i8, imm: i32) {
        self.op_group_mem_disp8(0x81, 7, base, disp8, None);
        self.buf.extend_from_slice(&imm.to_le_bytes());
    }

    /// add [base + index * (1<<scale)], r64（用于启动时批量重定位静态指针表）。
    pub fn add_mem_indexed_r(&mut self, base: u8, index: u8, scale: u8, src: u8) {
        let rex = 0x48 | (((src >> 3) & 1) << 2) | (((index >> 3) & 1) << 1) | ((base >> 3) & 1);
        self.buf.push(rex);
        self.buf.push(0x01);
        self.buf.push(0x04 | ((src & 7) << 3));
        self.buf.push((scale << 6) | ((index & 7) << 3) | (base & 7));
    }

    /// cmp r64, imm32（48 81 /7 imm32）。
    pub fn cmp_r_imm32(&mut self, dst: u8, imm: i32) {
        self.buf.push(Self::rex_w(0, dst));
        self.buf.push(0x81);
        self.buf.push(0xF8 | (dst & 7));
        self.buf.extend_from_slice(&imm.to_le_bytes());
    }

    /// imul r64, r64：`48 0F AF /r`。
    pub fn imul_rr(&mut self, dst: u8, src: u8) {
        self.buf.push(Self::rex_w(dst, src));
        self.buf.push(0x0F);
        self.buf.push(0xAF);
        self.buf.push(Self::modrm_rr(dst, src));
    }

    /// test r64, r64：`48 85 /r`。
    pub fn test_rr(&mut self, a: u8, b: u8) {
        self.buf.push(Self::rex_w(b, a));
        self.buf.push(0x85);
        self.buf.push(Self::modrm_rr(b, a));
    }

    /// neg r64：`48 F7 /3`。
    pub fn neg_r(&mut self, r: u8) {
        self.buf.push(Self::rex_w(0, r));
        self.buf.push(0xF7);
        self.buf.push(0xD8 | (r & 7));
    }

    /// cqo：把 rax 符号扩展到 rdx:rax，为 idiv 做准备。
    pub fn cqo(&mut self) {
        self.buf.push(0x48);
        self.buf.push(0x99);
    }

    /// idiv r64（有符号除法，商在 rax，余数在 rdx）。
    pub fn idiv_r(&mut self, r: u8) {
        self.buf.push(Self::rex_w(0, r));
        self.buf.push(0xF7);
        self.buf.push(0xF8 | (r & 7));
    }

    /// setcc r8（0F 9x /0），配合 movzx 得到 0/1。
    pub fn setcc_r8(&mut self, cc: u8, dst: u8) {
        if dst >= 4 { self.buf.push(0x40 | ((dst >> 3) & 1)); }
        self.buf.push(0x0F);
        self.buf.push(0x90 | cc);
        self.buf.push(0xC0 | (dst & 7));
    }

    /// movzx r32, r8（0F B6 /r），并零扩展到 64 位。
    pub fn movzx_r_r8(&mut self, dst: u8, src: u8) {
        let rex = 0x40 | (((dst >> 3) & 1) << 2) | ((src >> 3) & 1);
        self.buf.push(rex);
        self.buf.push(0x0F);
        self.buf.push(0xB6);
        self.buf.push(Self::modrm_rr(dst, src));
    }

    /// sub rsp, imm32：`48 81 EC imm32`。
    pub fn sub_rsp(&mut self, imm: i32) {
        self.buf.push(0x48);
        self.buf.push(0x81);
        self.buf.push(0xEC);
        self.buf.extend_from_slice(&imm.to_le_bytes());
    }

    /// add rsp, imm32：`48 81 C4 imm32`。
    pub fn add_rsp(&mut self, imm: i32) {
        self.buf.push(0x48);
        self.buf.push(0x81);
        self.buf.push(0xC4);
        self.buf.extend_from_slice(&imm.to_le_bytes());
    }

    /// call rel32，返回回填位置。
    pub fn call_rel32(&mut self) -> usize {
        self.buf.push(0xE8);
        let patch = self.buf.len();
        self.buf.extend_from_slice(&0i32.to_le_bytes());
        patch
    }

    /// jmp rel32，返回回填位置。
    pub fn jmp_rel32(&mut self) -> usize {
        self.buf.push(0xE9);
        let patch = self.buf.len();
        self.buf.extend_from_slice(&0i32.to_le_bytes());
        patch
    }

    /// jcc rel32，返回回填位置。
    pub fn jcc_rel32(&mut self, cc: u8) -> usize {
        self.buf.push(0x0F);
        self.buf.push(0x80 | cc);
        let patch = self.buf.len();
        self.buf.extend_from_slice(&0i32.to_le_bytes());
        patch
    }

    /// call [rip + disp32]（通过 IAT 调用 Win32 API），返回回填位置。
    pub fn call_rip(&mut self) -> usize {
        self.buf.push(0xFF);
        self.buf.push(0x15);
        let patch = self.buf.len();
        self.buf.extend_from_slice(&0i32.to_le_bytes());
        patch
    }

    /// jmp [rip + disp32]（尾调用/跳转 IAT），返回回填位置。
    #[allow(dead_code)]
    pub fn jmp_rip(&mut self) -> usize {
        self.buf.push(0xFF);
        self.buf.push(0x25);
        let patch = self.buf.len();
        self.buf.extend_from_slice(&0i32.to_le_bytes());
        patch
    }

    /// mov [rip + disp32], rax；返回 disp32 的回填位置。
    #[allow(dead_code)]
    pub fn store_rax_rip(&mut self) -> usize {
        self.buf.push(0x48);
        self.buf.push(0x89);
        self.buf.push(0x05);
        let patch = self.buf.len();
        self.buf.extend_from_slice(&0i32.to_le_bytes());
        patch
    }

    /// 通用 `[base + disp8]` 内存指令（REX.W），如 8B / 89 / 8D。
    pub fn op_mem_disp8(&mut self, opcode: u8, reg: u8, base: u8, disp8: i8) {
        self.buf.push(Self::rex_w(reg, base));
        self.buf.push(opcode);
        self.buf.push(0x40 | ((reg & 7) << 3) | (base & 7));
        if (base & 7) == 4 { self.buf.push(0x24); }
        self.buf.push(disp8 as u8);
    }

    /// 通用组操作 `[base + disp8]`，如 FF /0 (inc)、FF /1 (dec)、83 /7 (cmp imm8)。
    pub fn op_group_mem_disp8(&mut self, opcode: u8, ext: u8, base: u8, disp8: i8, imm8: Option<i8>) {
        self.buf.push(Self::rex_w(0, base));
        self.buf.push(opcode);
        self.buf.push(0x40 | ((ext & 7) << 3) | (base & 7));
        if (base & 7) == 4 { self.buf.push(0x24); }
        self.buf.push(disp8 as u8);
        if let Some(v) = imm8 { self.buf.push(v as u8); }
    }

    /// mov byte ptr [base], imm8（C6 /0）。
    pub fn mov_m8_imm(&mut self, base: u8, imm: u8) {
        if base >= 8 { self.buf.push(0x41); }
        self.buf.push(0xC6);
        self.buf.push(0x00 | (base & 7));
        self.buf.push(imm);
    }

    /// rep movsb：按 rcx 字节从 rsi 复制到 rdi。
    pub fn rep_movsb(&mut self) {
        self.buf.push(0xF3);
        self.buf.push(0xA4);
    }

    /// mov r64, [base + index * (1<<scale)]（SIB 寻址，scale=3 表示 ×8）。
    pub fn load_indexed(&mut self, dst: u8, base: u8, index: u8, scale: u8) {
        let rex = 0x48 | (((dst >> 3) & 1) << 2) | (((index >> 3) & 1) << 1) | ((base >> 3) & 1);
        self.buf.push(rex);
        self.buf.push(0x8B);
        self.buf.push(0x04 | ((dst & 7) << 3));
        self.buf.push((scale << 6) | ((index & 7) << 3) | (base & 7));
    }

    /// mov [base + index * (1<<scale)], r64。
    pub fn store_indexed(&mut self, base: u8, index: u8, scale: u8, src: u8) {
        let rex = 0x48 | (((src >> 3) & 1) << 2) | (((index >> 3) & 1) << 1) | ((base >> 3) & 1);
        self.buf.push(rex);
        self.buf.push(0x89);
        self.buf.push(0x04 | ((src & 7) << 3));
        self.buf.push((scale << 6) | ((index & 7) << 3) | (base & 7));
    }

    /// movzx r32, byte ptr [base + index]（零扩展，用于 UTF-8 逐字节处理）。
    pub fn loadzx_byte_indexed(&mut self, dst: u8, base: u8, index: u8) {
        let rex = 0x40 | (((dst >> 3) & 1) << 2) | (((index >> 3) & 1) << 1) | ((base >> 3) & 1);
        self.buf.push(rex);
        self.buf.push(0x0F);
        self.buf.push(0xB6);
        self.buf.push(0x04 | ((dst & 7) << 3));
        self.buf.push(((index & 7) << 3) | (base & 7));
    }

    /// shl r64, imm8。
    #[allow(dead_code)]
    pub fn shl_r_imm8(&mut self, r: u8, imm: u8) {
        self.buf.push(Self::rex_w(0, r));
        self.buf.push(0xC1);
        self.buf.push(0xE0 | (r & 7));
        self.buf.push(imm);
    }

    /// mov r64, [rsp + disp8]。
    pub fn load_rsp(&mut self, dst: u8, disp8: i8) {
        self.op_mem_disp8(0x8B, dst, RSP, disp8);
    }

    /// mov [rsp + disp8], r64。
    pub fn store_rsp(&mut self, src: u8, disp8: i8) {
        self.op_mem_disp8(0x89, src, RSP, disp8);
    }

    /// cmp qword [rsp + disp8], imm32。
    #[allow(dead_code)]
    pub fn cmp_rsp_imm32(&mut self, disp8: i8, imm: i32) {
        self.op_group_mem_disp8(0x81, 7, RSP, disp8, None);
        self.buf.extend_from_slice(&imm.to_le_bytes());
    }

    /// 追加原始机器码字节（用于少量特殊指令，附注释说明）。
    pub fn raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// and rsp, -16：强制 16 字节栈对齐（PE 入口使用）。
    pub fn and_rsp_16(&mut self) {
        self.raw(&[0x48, 0x83, 0xE4, 0xF0]);
    }

    /// 回填 rel32：`target_rel - (patch + 4)`，其中 target_rel 是目标相对本段起点的
    /// 有符号偏移，patch 是 4 字节偏移字段相对本段起点的位置。
    /// 由编译器内部生成的固定偏移，越界属于内部错误，直接断言。
    #[allow(dead_code)]
    pub fn patch_rel32(&mut self, patch: usize, target_rel: i64) {
        let delta = target_rel - (patch as i64 + 4);
        let rel = i32::try_from(delta).expect("native jump distance exceeds +/-2GB");
        assert!(patch + 4 <= self.buf.len(), "native backpatch position out of bounds");
        self.buf[patch..patch + 4].copy_from_slice(&rel.to_le_bytes());
    }
}

// ---- 平台无关 MachineCode 接口实现 ----

const X64_REGS: [u8; NREG] = [
    RCX, RDX, R8, R9, RAX,      // A0..A3, RET
    R10, R11, R12, R13, RBX,    // T0..T4
    RSI, RDI, R14, R15,         // T5..T8
    RBP, RSP,                   // FP, SP
    RCX, RDX, R8, R9, R10, R11, // ARG0..ARG5（Win64 前 4 个有效）
    RDI, RSI, RDX, RCX, R8, R9, // SYSV_ARG0..ARG5（SysV Linux / syscall 参数）
    RAX,                        // SYSCALL_NUM
    RAX,                        // DARWIN_SYSCALL_NUM
    R10,                        // SYSCALL_ARG3
];

#[inline]
fn phys(r: u8) -> u8 { X64_REGS[r as usize] }

fn x64_cc(cc: Cond) -> u8 {
    match cc {
        Cond::Eq => CC_E,
        Cond::Ne => CC_NE,
        Cond::Lt => CC_L,
        Cond::Ge => CC_GE,
        Cond::Le => CC_LE,
        Cond::Gt => CC_G,
        Cond::Ult => CC_B,
        Cond::Uge => CC_AE,
        Cond::Ugt => CC_A,
        Cond::Ule => CC_BE,
        Cond::Vs => CC_O,
        Cond::Vc => CC_NO,
    }
}

#[allow(dead_code)]
impl MachineCode for Asm {
    const LINUX_SYS_WRITE: i32 = 1;
    const LINUX_SYS_EXIT: i32 = 60;
    const LINUX_SYS_READ: i32 = 0;
    const LINUX_SYS_CLONE: i32 = 56;
    const LINUX_SYS_ACCESS: i32 = 21;
    const LINUX_SYS_MKDIR: i32 = 83;
    const LINUX_SYS_UNLINK: i32 = 87;
    const LINUX_SYS_RMDIR: i32 = 84;
    const LINUX_SYS_OPENAT: i32 = 257;
    const LINUX_SYS_CLOSE: i32 = 3;
    const LINUX_SYS_GETDENTS64: i32 = 217;
    const LINUX_SYS_GETTIMEOFDAY: i32 = 96;
    const LINUX_SYS_GETRANDOM: i32 = 318;
    const LINUX_SYS_MMAP: i32 = 9;
    const DARWIN_SYS_GETTIMEOFDAY: i32 = 116;
    const LINUX_SYS_NANOSLEEP: i32 = 35;
    const LINUX_SYS_GETCWD: i32 = 79;
    const DARWIN_SYS_GETCWD: i32 = 326;
    const SLOT_SIZE: i32 = 8;
    fn new() -> Self { Asm::new() }
    fn pos(&self) -> usize { Asm::pos(self) }
    fn buf(&self) -> &[u8] { &self.buf }

    fn nop(&mut self) { Asm::nop(self); }
    fn ret(&mut self) { Asm::ret(self); }
    fn push(&mut self, r: u8) { Asm::push(self, phys(r)); }
    fn pop(&mut self, r: u8) { Asm::pop(self, phys(r)); }
    fn enter_frame(&mut self, frame_size: i32) {
        Asm::push(self, RBP);
        Asm::mov_rr(self, RBP, RSP);
        if frame_size != 0 { Asm::sub_rsp(self, frame_size); }
    }
    fn leave_frame(&mut self, frame_size: i32) {
        if frame_size != 0 { Asm::add_rsp(self, frame_size); }
        Asm::pop(self, RBP);
    }

    fn mov_rr(&mut self, dst: u8, src: u8) { Asm::mov_rr(self, phys(dst), phys(src)); }
    fn clear_r(&mut self, dst: u8) { Asm::xor_r32_r32(self, phys(dst), phys(dst)); }
    fn mov_imm32(&mut self, dst: u8, imm: i32) { Asm::mov_r_imm32(self, phys(dst), imm); }
    fn mov_imm64(&mut self, dst: u8, imm: u64) { Asm::mov_r_imm64(self, phys(dst), imm); }

    fn load_base(&mut self, dst: u8, base: u8, disp: i32) {
        Asm::load(self, phys(dst), phys(base), disp);
    }
    fn store_base(&mut self, base: u8, disp: i32, src: u8) {
        Asm::mov_mem_r(self, phys(base), disp, phys(src));
    }
    fn load_u32(&mut self, dst: u8, base: u8, disp: i32) {
        self.emit_mem32(0x8B, phys(dst), phys(base), disp);
    }
    fn store_u32(&mut self, base: u8, disp: i32, src: u8) {
        self.emit_mem32(0x89, phys(src), phys(base), disp);
    }
    fn load_u8(&mut self, dst: u8, base: u8, disp: i32) {
        self.emit_mem_0f(0xB6, phys(dst), phys(base), disp);
    }
    fn store_u8(&mut self, base: u8, disp: i32, src: u8) {
        self.emit_mem32(0x88, phys(src), phys(base), disp);
    }
    fn load_u16(&mut self, dst: u8, base: u8, disp: i32) {
        self.emit_mem_0f(0xB7, phys(dst), phys(base), disp);
    }
    fn store_u16(&mut self, base: u8, disp: i32, src: u8) {
        self.emit_mem16(0x89, phys(src), phys(base), disp);
    }
    fn memory_barrier(&mut self) {
        self.buf.extend_from_slice(&[0x0F, 0xAE, 0xF0]); // MFENCE
    }
    fn load_sp(&mut self, dst: u8, disp: i32) { Asm::load_rsp(self, phys(dst), disp as i8); }
    fn store_sp(&mut self, disp: i32, src: u8) { Asm::store_rsp(self, phys(src), disp as i8); }

    fn load_indexed(&mut self, dst: u8, base: u8, index: u8, scale: u8) {
        Asm::load_indexed(self, phys(dst), phys(base), phys(index), scale);
    }
    fn store_indexed(&mut self, base: u8, index: u8, scale: u8, src: u8) {
        Asm::store_indexed(self, phys(base), phys(index), scale, phys(src));
    }
    fn loadzx_byte_indexed(&mut self, dst: u8, base: u8, index: u8) {
        Asm::loadzx_byte_indexed(self, phys(dst), phys(base), phys(index));
    }
    fn store_byte(&mut self, base: u8, disp: i32, src: u8) {
        Asm::store_m8_r(self, phys(base), disp as i8, phys(src));
    }
    fn store_byte_imm(&mut self, base: u8, imm: u8) {
        Asm::mov_m8_imm(self, phys(base), imm);
    }

    fn add_rr(&mut self, dst: u8, src: u8) { Asm::add_rr(self, phys(dst), phys(src)); }
    fn sub_rr(&mut self, dst: u8, src: u8) { Asm::sub_rr(self, phys(dst), phys(src)); }
    fn imul_rr(&mut self, dst: u8, src: u8) { Asm::imul_rr(self, phys(dst), phys(src)); }
    fn add_checked(&mut self, dst: u8, src: u8) -> usize {
        Asm::add_rr(self, phys(dst), phys(src));
        Asm::jcc_rel32(self, CC_O)
    }
    fn sub_checked(&mut self, dst: u8, src: u8) -> usize {
        Asm::sub_rr(self, phys(dst), phys(src));
        Asm::jcc_rel32(self, CC_O)
    }
    fn imul_checked(&mut self, dst: u8, src: u8) -> usize {
        Asm::imul_rr(self, phys(dst), phys(src));
        Asm::jcc_rel32(self, CC_O)
    }
    fn neg_checked(&mut self, dst: u8) -> usize {
        Asm::neg_r(self, phys(dst));
        Asm::jcc_rel32(self, CC_O)
    }
    fn and_rr(&mut self, dst: u8, src: u8) { Asm::and_rr(self, phys(dst), phys(src)); }
    fn xor_rr(&mut self, dst: u8, src: u8) { Asm::xor_rr(self, phys(dst), phys(src)); }
    fn test_rr(&mut self, a: u8, b: u8) { Asm::test_rr(self, phys(a), phys(b)); }
    fn cmp_rr(&mut self, a: u8, b: u8) { Asm::cmp_rr(self, phys(a), phys(b)); }
    fn cmp_imm(&mut self, r: u8, imm: i32) { Asm::cmp_r_imm32(self, phys(r), imm); }
    fn cmp_mem_disp8_imm32(&mut self, base: u8, disp8: i8, imm: i32) {
        Asm::cmp_mem_disp8_imm32(self, phys(base), disp8, imm);
    }
    fn inc_mem_disp8(&mut self, base: u8, disp8: i8) {
        Asm::op_group_mem_disp8(self, 0xFF, 0, phys(base), disp8, None);
    }
    fn dec_mem_disp8(&mut self, base: u8, disp8: i8) {
        Asm::op_group_mem_disp8(self, 0xFF, 1, phys(base), disp8, None);
    }
    fn inc_r(&mut self, r: u8) { Asm::inc_r(self, phys(r)); }
    fn dec_r(&mut self, r: u8) { Asm::dec_r(self, phys(r)); }
    fn neg_r(&mut self, r: u8) { Asm::neg_r(self, phys(r)); }
    fn add_mem_indexed_r(&mut self, base: u8, index: u8, scale: u8, src: u8) {
        Asm::add_mem_indexed_r(self, phys(base), phys(index), scale, phys(src));
    }
    fn add_u8_imm8(&mut self, r: u8, imm: u8) { Asm::add_r8_imm8(self, phys(r), imm); }
    fn and_u8_imm8(&mut self, r: u8, imm: u8) { Asm::and_r8_imm8(self, phys(r), imm); }

    fn setcc(&mut self, cc: Cond, dst: u8) {
        let p = phys(dst);
        Asm::setcc_r8(self, x64_cc(cc), p);
        Asm::movzx_r_r8(self, p, p);
    }

    fn div_u(&mut self, dividend: u8, divisor: u8, quotient: u8, remainder: u8) {
        // rax/rdx 会被 div 覆盖；用 r11 作除数、r10/r12 暂存商与余数，
        // 这样当 divisor 本身是 r11（如 i64_to_str 的常量 10）时循环内不会被破坏。
        Asm::push(self, RAX);
        Asm::push(self, RDX);
        Asm::mov_rr(self, R11, phys(divisor));
        Asm::mov_rr(self, RAX, phys(dividend));
        Asm::xor_r32_r32(self, RDX, RDX);
        Asm::div_r(self, R11);
        Asm::mov_rr(self, R10, RAX);
        Asm::mov_rr(self, R12, RDX);
        Asm::pop(self, RDX);
        Asm::pop(self, RAX);
        Asm::mov_rr(self, phys(quotient), R10);
        Asm::mov_rr(self, phys(remainder), R12);
    }

    fn div_s(&mut self, dividend: u8, divisor: u8, quotient: u8, remainder: u8) {
        Asm::push(self, RAX);
        Asm::push(self, RDX);
        Asm::mov_rr(self, R11, phys(divisor));
        Asm::mov_rr(self, RAX, phys(dividend));
        Asm::cqo(self);
        Asm::idiv_r(self, R11);
        Asm::mov_rr(self, R10, RAX);
        Asm::mov_rr(self, R12, RDX);
        Asm::pop(self, RDX);
        Asm::pop(self, RAX);
        Asm::mov_rr(self, phys(quotient), R10);
        Asm::mov_rr(self, phys(remainder), R12);
    }

    fn copy_bytes(&mut self, dst: u8, src: u8, len: u8) {
        Asm::push(self, RCX);
        Asm::push(self, RSI);
        Asm::push(self, RDI);
        Asm::push(self, R10);
        Asm::push(self, R11);
        Asm::push(self, R12);
        Asm::mov_rr(self, R10, phys(dst));
        Asm::mov_rr(self, R11, phys(src));
        Asm::mov_rr(self, R12, phys(len));
        Asm::mov_rr(self, RDI, R10);
        Asm::mov_rr(self, RSI, R11);
        Asm::mov_rr(self, RCX, R12);
        Asm::rep_movsb(self);
        Asm::pop(self, R12);
        Asm::pop(self, R11);
        Asm::pop(self, R10);
        Asm::pop(self, RDI);
        Asm::pop(self, RSI);
        Asm::pop(self, RCX);
    }

    fn and_sp_16(&mut self) { Asm::and_rsp_16(self); }
    fn sub_sp(&mut self, imm: i32) { Asm::sub_rsp(self, imm); }
    fn add_sp(&mut self, imm: i32) { Asm::add_rsp(self, imm); }
    fn syscall(&mut self) { Asm::syscall(self); }
    fn syscall_return(&mut self) {}

    fn lea_data(&mut self, dst: u8, _target_rva: usize, _from_rva: usize) -> usize {
        Asm::lea_r_rip(self, phys(dst))
    }
    fn patch_data(&mut self, patch: usize, target_rva: usize, from_rva: usize) {
        let rel = (target_rva as i64 - (from_rva + patch + 4) as i64) as i32;
        self.buf[patch..patch + 4].copy_from_slice(&rel.to_le_bytes());
    }
    fn call_indirect_data(&mut self, _target_rva: usize, _from_rva: usize) -> usize {
        Asm::call_rip(self)
    }
    fn patch_indirect_data(&mut self, patch: usize, target_rva: usize, from_rva: usize) {
        self.patch_data(patch, target_rva, from_rva);
    }

    fn call(&mut self) -> usize { Asm::call_rel32(self) }
    fn atomic_xchg_mem(&mut self, dst: u8, base: u8, disp: i32) {
        Asm::emit_mem(self, 0x87, phys(dst), phys(base), disp);
    }
    fn call_reg(&mut self, reg: u8) {
        let r = phys(reg);
        if r >= 8 { self.buf.push(0x41); }
        self.buf.push(0xFF);
        self.buf.push(0xD0 | (r & 7));
    }
    fn jmp(&mut self) -> usize { Asm::jmp_rel32(self) }
    fn jcc(&mut self, cc: Cond) -> usize { Asm::jcc_rel32(self, x64_cc(cc)) }
    fn patch_branch(&mut self, patch: usize, target_off: i64) {
        Self::patch_code(&mut self.buf, patch, target_off);
    }
    fn patch_code(buf: &mut [u8], patch: usize, target_off: i64) {
        let delta = target_off - (patch as i64 + 4);
        let rel = i32::try_from(delta).expect("native jump distance exceeds +/-2GB");
        assert!(patch + 4 <= buf.len(), "native backpatch position out of bounds");
        buf[patch..patch + 4].copy_from_slice(&rel.to_le_bytes());
    }
}

#[cfg(test)]
mod peephole_tests {
    use super::*;

    #[test]
    fn small_immediate_uses_imm32_form() {
        let mut a = Asm::new();
        a.mov_r_imm64(0, 5);
        assert_eq!(a.buf.len(), 7, "small immediate should use 7-byte mov r64, imm32");
        assert_eq!(a.buf[1], 0xC7);
        let mut b = Asm::new();
        b.mov_r_imm64(0, 0x1234_5678_9ABC);
        assert_eq!(b.buf.len(), 10, "large immediate should stay movabs");
        assert_eq!(b.buf[1], 0xB8);
    }
}

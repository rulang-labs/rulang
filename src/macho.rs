//! 零依赖 macOS Mach-O 64 位映像生成器（x86-64 / ARM64）+ ad-hoc 代码签名。
//!
//! - 仅使用系统自带的 `/usr/lib/dyld` 作为动态链接器，不链接 libc 或任何第三方库；
//!   `rt_start` 通过 Darwin 系统调用直接写 stdout/stderr 并退出；
//! - `__TEXT`（R+X）、`__DATA`（R+W）、`__LINKEDIT`（R）三个段，16 KB 页对齐，
//!   同时满足 Apple Silicon 与 Intel macOS 的加载要求；
//! - 末尾附加符合 Apple 规范的 ad-hoc 代码签名（SuperBlob + SHA-256 CodeDirectory），
//!   使 Apple Silicon 上无需开发者证书即可执行；
//! - 所有地址、哈希与长度均确定性计算，逐字节可复现。

use crate::target::Image;

const MH_MAGIC_64: u32 = 0xFEED_FACF;
const MH_EXECUTE: u32 = 2;
/// 动态链接可执行文件标志：arm64 内核拒绝缺少该标志的 MH_EXECUTE（exec 直接 SIGKILL）。
const MH_DYLDLINK: u32 = 0x0000_0004;
const MH_PIE: u32 = 0x0020_0000;

const LC_SEGMENT_64: u32 = 0x19;
const LC_LOAD_DYLINKER: u32 = 0x0E;
const LC_BUILD_VERSION: u32 = 0x32;
const LC_MAIN: u32 = 0x8000_0028;
const LC_CODE_SIGNATURE: u32 = 0x1D;

const CPU_TYPE_X86_64: i32 = 0x0100_0007;
const CPU_SUBTYPE_X86_64_ALL: i32 = 3;
const CPU_TYPE_ARM64: i32 = 0x0100_000C;
const CPU_SUBTYPE_ARM64_ALL: i32 = 0;

const VM_PROT_READ: i32 = 1;
const VM_PROT_WRITE: i32 = 2;
const VM_PROT_EXECUTE: i32 = 4;

const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;

/// 16 KB 页：Apple Silicon 的最小页大小，同时也兼容 Intel 4 KB 页。
const PAGE: usize = 0x4000;
const PAGE_SHIFT: u8 = 14;
const TEXT_VMADDR: usize = 0x1_0000_0000;
/// `__TEXT` 固定虚拟容量：`data_base()` 必须在代码生成前就确定（与 ELF/PE 同构），
/// 否则 RuntimeLayout 里预填的静态字符串指针会按"当时"的 text 长度偏移，运行时写只读页 SIGBUS。
const TEXT_VSIZE: usize = 0x4_0000;
/// 头部 + load commands 之后的代码起始文件偏移（页对齐）。
const CODE_OFF: usize = 0x4000;

const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xFADE_0CC0;
const CSMAGIC_CODEDIRECTORY: u32 = 0xFADE_0C02;
const CSMAGIC_REQUIREMENTS: u32 = 0xFADE_0C01;
const CSMAGIC_BLOBWRAPPER: u32 = 0xFADE_0B01;
const CSSLOT_CODEDIRECTORY: u32 = 0;
const CSSLOT_REQUIREMENTS: u32 = 2;
const CSSLOT_SIGNATURESLOT: u32 = 0x0001_0000;
const CS_ADHOC: u32 = 0x0000_0002;
const CS_HASHTYPE_SHA256: u8 = 2;
const CD_VERSION: u32 = 0x0002_0400;
/// version 0x20400 的 CS_CodeDirectory 固定头部：
/// 52 字节基础字段（含 spare2/scatterOffset/teamOffset）+ spare3(4)
/// + codeLimit64(8) + execSegBase/execSegLimit/execSegFlags(24) = 88 字节。
const CD_HEADER_SIZE: usize = 88;
/// execSegFlags：主可执行映像（CS_EXECSEG_MAIN_BINARY）。
const CS_EXECSEG_MAIN_BINARY: u64 = 0x1;
const REQ_BLOB_SIZE: usize = 12;
const SIG_BLOB_SIZE: usize = 8;
/// 特殊槽数量：-1（Info.plist，空）与 -2（Requirements）
const N_SPECIAL_SLOTS: usize = 2;

pub struct MachOBuilder {
    pub text: Vec<u8>,
    pub data: Vec<u8>,
    pub entry_offset: usize,
    cputype: i32,
    cpusubtype: i32,
    /// 代码签名标识符（NUL 结尾写入 CodeDirectory）
    identifier: &'static [u8],
    /// extern "C" 符号：(符号名, GOT 槽在 .data 中的偏移)
    pub externs: Vec<(String, usize)>,
    /// 零初始化区（__bss）长度：只占虚拟内存，不写入文件。
    pub bss_len: usize,
}

const LC_LOAD_DYLIB: u32 = 0x0C;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
const DYLIB_NAME: &[u8] = b"/usr/lib/libSystem.B.dylib\0";

impl MachOBuilder {
    pub fn new_x86_64() -> Self {
        Self::with_cpu(CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL)
    }
    pub fn new_arm64() -> Self {
        Self::with_cpu(CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL)
    }
    pub fn with_cpu(cputype: i32, cpusubtype: i32) -> Self {
        Self {
            text: Vec::new(), data: Vec::new(), entry_offset: 0,
            cputype, cpusubtype, identifier: b"ruc\0", externs: Vec::new(), bss_len: 0,
        }
    }

    pub fn add_extern_slot(&mut self, name: &str) -> Result<usize, String> {
        if let Some((_, off)) = self.externs.iter().find(|(n, _)| n == name) {
            return Ok(*off);
        }
        let off = self.add_u64_slot();
        self.externs.push((name.to_string(), off));
        Ok(off)
    }

    pub fn align_data(&mut self, align: usize) -> usize {
        let off = align_up(self.data.len(), align);
        self.data.resize(off, 0);
        off
    }
    pub fn add_data(&mut self, bytes: &[u8]) -> usize {
        let off = self.data.len();
        self.data.extend_from_slice(bytes);
        off
    }
    pub fn add_u64_slot(&mut self) -> usize {
        let off = self.align_data(8);
        self.add_data(&0u64.to_le_bytes());
        off
    }

    /// 零初始化区（__bss / S_ZEROFILL）：只占虚拟内存，不写入文件。
    pub fn add_bss(&mut self, size: usize) -> usize {
        let base = align_up(self.data.len(), 8);
        let off = base + align_up(self.bss_len, 8);
        self.bss_len = align_up(off - base, 8) + size;
        off
    }

    pub fn build(&self) -> Result<Vec<u8>, String> {
        if CODE_OFF + self.text.len() > TEXT_VSIZE {
            return Err("Mach-O __TEXT segment exceeds virtual capacity".to_string());
        }
        let text_vsize = TEXT_VSIZE;
        // 文件布局保持紧凑：__TEXT 文件长度只到实际代码末尾（页对齐），
        // 虚拟地址仍占满固定容量，__DATA 紧随其后。
        let text_filesize = align_up(CODE_OFF + self.text.len(), PAGE);
        let data_off = text_filesize;
        let data_filesize = align_up(self.data.len(), PAGE);
        let data_vsize = align_up(self.data.len() + self.bss_len, PAGE);
        let data_vmaddr = TEXT_VMADDR + text_vsize;
        let sig_off = data_off + data_filesize;
        let linkedit_vmaddr = data_vmaddr + data_vsize;
        let has_bss = self.bss_len > 0;

        // load commands 布局：4 个 segment + main + dylinker + build_version + code_signature
        let seg_pagezero_size = 72;
        let seg_text_size = 72 + 80;
        let seg_data_size = 72 + 80 * (if has_bss { 2 } else { 1 });
        let seg_linkedit_size = 72;
        let dylinker_size = align_up(12 + b"/usr/lib/dyld".len() + 1, 4);
        let dylib_size = align_up(24 + DYLIB_NAME.len(), 8);
        let has_externs = !self.externs.is_empty();
        let extra_cmds = if has_externs { dylib_size + 48 } else { 0 };
        let sizeofcmds = seg_pagezero_size + seg_text_size + seg_data_size + seg_linkedit_size
            + 24 + dylinker_size + 24 + 16 + extra_cmds;
        if 32 + sizeofcmds > CODE_OFF {
            return Err("Mach-O load commands exceed reserved code space".to_string());
        }

        // 先填好除签名外的全部字节，再计算覆盖 [0, sig_off) 的 ad-hoc 签名。
        let mut out = vec![0u8; sig_off];
        let mut p = 0;
        put_u32(&mut out, p, MH_MAGIC_64);
        put_u32(&mut out, p + 4, self.cputype as u32);
        put_u32(&mut out, p + 8, self.cpusubtype as u32);
        put_u32(&mut out, p + 12, MH_EXECUTE);
        put_u32(&mut out, p + 16, if has_externs { 10 } else { 8 }); // ncmds
        put_u32(&mut out, p + 20, sizeofcmds as u32);
        put_u32(&mut out, p + 24, MH_PIE | MH_DYLDLINK);
        put_u32(&mut out, p + 28, 0);
        p += 32;

        // __PAGEZERO：4 GB 空指针保护页，dyld 期望的标准首段
        write_segment(&mut out, p, b"__PAGEZERO", 0, TEXT_VMADDR, 0, 0, 0, 0, 0, 0);
        p += seg_pagezero_size;

        // __TEXT：ELF 头与 load commands 也在该段的文件映射范围内
        write_segment(&mut out, p, b"__TEXT", TEXT_VMADDR, text_vsize, 0, text_filesize,
            VM_PROT_READ | VM_PROT_EXECUTE, VM_PROT_READ | VM_PROT_EXECUTE, 1, 0);
        write_section(&mut out, p + 72, b"__text", b"__TEXT",
            TEXT_VMADDR + CODE_OFF, self.text.len(), CODE_OFF, 2,
            S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS);
        p += seg_text_size;

        write_segment(&mut out, p, b"__DATA", data_vmaddr, data_vsize, data_off, data_filesize,
            VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE, if has_bss { 2 } else { 1 }, 0);
        write_section(&mut out, p + 72, b"__data", b"__DATA",
            data_vmaddr, self.data.len(), data_off, 3, 0);
        if has_bss {
            let bss_vmaddr = data_vmaddr + align_up(self.data.len(), 8);
            write_section(&mut out, p + 72 + 80, b"__bss", b"__DATA",
                bss_vmaddr, self.bss_len, 0, 3, 0x1);
        }
        p += seg_data_size;

        // 先填 __LINKEDIT 占位（filesize 在签名生成后回填）
        write_segment(&mut out, p, b"__LINKEDIT", linkedit_vmaddr, PAGE, sig_off, 0,
            VM_PROT_READ, VM_PROT_READ, 0, 0);
        let linkedit_cmd = p;
        p += seg_linkedit_size;
        let codesig_cmd = 32 + sizeofcmds - 16;

        // LC_MAIN：entryoff 为入口相对文件起始的偏移
        put_u32(&mut out, p, LC_MAIN);
        put_u32(&mut out, p + 4, 24);
        put_u64(&mut out, p + 8, (CODE_OFF + self.entry_offset) as u64);
        put_u64(&mut out, p + 16, 0);
        p += 24;

        put_u32(&mut out, p, LC_LOAD_DYLINKER);
        put_u32(&mut out, p + 4, dylinker_size as u32);
        put_u32(&mut out, p + 8, 12); // name offset
        out[p + 12..p + 12 + b"/usr/lib/dyld".len()].copy_from_slice(b"/usr/lib/dyld");
        p += dylinker_size;

        // LC_BUILD_VERSION：platform=MACOS(1), minos/sdk=11.0
        put_u32(&mut out, p, LC_BUILD_VERSION);
        put_u32(&mut out, p + 4, 24);
        put_u32(&mut out, p + 8, 1);
        put_u32(&mut out, p + 12, 0x000B_0000);
        put_u32(&mut out, p + 16, 0x000B_0000);
        put_u32(&mut out, p + 20, 0);

        // extern "C"：LC_LOAD_DYLIB（libSystem）+ LC_DYLD_INFO_ONLY（bind opcodes）
        let dylib_cmd = p + 24;
        let dyld_info_cmd = dylib_cmd + dylib_size;
        if has_externs {
            put_u32(&mut out, dylib_cmd, LC_LOAD_DYLIB);
            put_u32(&mut out, dylib_cmd + 4, dylib_size as u32);
            put_u32(&mut out, dylib_cmd + 8, 24); // name offset
            put_u32(&mut out, dylib_cmd + 12, 2); // timestamp
            put_u32(&mut out, dylib_cmd + 16, 0x1_0000); // current_version 1.0.0
            put_u32(&mut out, dylib_cmd + 20, 0x1_0000); // compatibility_version
            out[dylib_cmd + 24..dylib_cmd + 24 + DYLIB_NAME.len()].copy_from_slice(DYLIB_NAME);
            put_u32(&mut out, dyld_info_cmd, LC_DYLD_INFO_ONLY);
            put_u32(&mut out, dyld_info_cmd + 4, 48);
        }
        let _ = p;

        // 签名长度只依赖代码区大小，先回填 load commands 与数据，保证页哈希覆盖最终字节。
        let sig_len = self.signature_len(sig_off);
        let mut bind: Vec<u8> = Vec::new();
        if has_externs {
            for (name, slot) in &self.externs {
                bind.push(0x10 | 1); // SET_DYLIB_ORDINAL_IMM, ordinal 1 = libSystem
                bind.push(0x40); // SET_SYMBOL_TRAILING_FLAGS_IMM
                // macOS 的 C 符号带前导下划线（`_malloc`），dyld 绑定必须按此拼写。
                if !name.starts_with('_') { bind.push(b'_'); }
                bind.extend_from_slice(name.as_bytes());
                bind.push(0);
                bind.push(0x50 | 1); // SET_TYPE_IMM = BIND_TYPE_POINTER
                bind.push(0x70 | 2); // SET_SEGMENT_AND_OFFSET_ULEB, segment 2 = __DATA
                let mut v = *slot as u64;
                loop {
                    let mut byte = (v & 0x7f) as u8;
                    v >>= 7;
                    if v != 0 {
                        byte |= 0x80;
                    }
                    bind.push(byte);
                    if v == 0 {
                        break;
                    }
                }
                bind.push(0x90); // DO_BIND
            }
            bind.push(0x00); // DONE
        }
        let bind_off = sig_off + sig_len;
        let linkedit_total = sig_len + bind.len();
        put_u32(&mut out, codesig_cmd, LC_CODE_SIGNATURE);
        put_u32(&mut out, codesig_cmd + 4, 16);
        put_u32(&mut out, codesig_cmd + 8, sig_off as u32);
        put_u32(&mut out, codesig_cmd + 12, sig_len as u32);
        put_u64(&mut out, linkedit_cmd + 32, align_up(linkedit_total, PAGE) as u64); // __LINKEDIT vmsize
        put_u64(&mut out, linkedit_cmd + 48, linkedit_total as u64);                 // __LINKEDIT filesize
        if has_externs {
            put_u32(&mut out, dyld_info_cmd + 8, 0);
            put_u32(&mut out, dyld_info_cmd + 12, 0);
            put_u32(&mut out, dyld_info_cmd + 16, bind_off as u32);
            put_u32(&mut out, dyld_info_cmd + 20, bind.len() as u32);
        }

        out[CODE_OFF..CODE_OFF + self.text.len()].copy_from_slice(&self.text);
        out[data_off..data_off + self.data.len()].copy_from_slice(&self.data);

        let sig = self.adhoc_signature(&out[..sig_off], text_filesize);
        debug_assert_eq!(sig.len(), sig_len);
        out.extend_from_slice(&sig);
        out.extend_from_slice(&bind);
        Ok(out)
    }

    fn signature_len(&self, code_len: usize) -> usize {
        let cd_len = self.cd_len(code_len);
        align_up(12 + 3 * 8 + cd_len + REQ_BLOB_SIZE + SIG_BLOB_SIZE, 16)
    }

    fn cd_len(&self, code_len: usize) -> usize {
        CD_HEADER_SIZE + self.identifier.len() + N_SPECIAL_SLOTS * 32 + (code_len / PAGE) * 32
    }

    /// 生成与 `codesign -s -` 同构的 ad-hoc SuperBlob：
    /// CodeDirectory(0) + 空 Requirements(2) + 空 CMS Signature wrapper(0x10000)。
    ///
    /// Apple 代码签名 Blob 的全部整数字段为**大端序**（与 Mach-O 头相反）。
    fn adhoc_signature(&self, code: &[u8], exec_seg_limit: usize) -> Vec<u8> {
        let n_slots = code.len() / PAGE;
        let cd_off = 12 + 3 * 8; // SuperBlob 头 12 字节 + 3 个 BlobIndex
        let cd_len = self.cd_len(code.len());
        let ident_off = CD_HEADER_SIZE;
        let special_off = ident_off + self.identifier.len();
        let hash_off = special_off + N_SPECIAL_SLOTS * 32;
        let req_off = cd_off + cd_len;
        let sig_blob_off = req_off + REQ_BLOB_SIZE;
        let total = self.signature_len(code.len());
        let mut sig = vec![0u8; total];

        put_be32(&mut sig, 0, CSMAGIC_EMBEDDED_SIGNATURE);
        put_be32(&mut sig, 4, total as u32);
        put_be32(&mut sig, 8, 3);
        put_be32(&mut sig, 12, CSSLOT_CODEDIRECTORY);
        put_be32(&mut sig, 16, cd_off as u32);
        put_be32(&mut sig, 20, CSSLOT_REQUIREMENTS);
        put_be32(&mut sig, 24, req_off as u32);
        put_be32(&mut sig, 28, CSSLOT_SIGNATURESLOT);
        put_be32(&mut sig, 32, sig_blob_off as u32);

        let cd = cd_off;
        put_be32(&mut sig, cd, CSMAGIC_CODEDIRECTORY);
        put_be32(&mut sig, cd + 4, cd_len as u32);
        put_be32(&mut sig, cd + 8, CD_VERSION);
        put_be32(&mut sig, cd + 12, CS_ADHOC);
        put_be32(&mut sig, cd + 16, hash_off as u32);         // hashOffset（相对 CodeDirectory）
        put_be32(&mut sig, cd + 20, ident_off as u32);        // identOffset
        put_be32(&mut sig, cd + 24, N_SPECIAL_SLOTS as u32);  // nSpecialSlots
        put_be32(&mut sig, cd + 28, n_slots as u32);          // nCodeSlots
        put_be32(&mut sig, cd + 32, code.len() as u32);       // codeLimit
        sig[cd + 36] = 32;                                   // hashSize
        sig[cd + 37] = CS_HASHTYPE_SHA256;
        sig[cd + 38] = 0;                                    // platform = 0（非平台二进制，与 codesign 一致）
        sig[cd + 39] = PAGE_SHIFT;
        // spare2/scatterOffset/teamOffset/spare3 为 0；codeLimit64=0 表示沿用 32 位 codeLimit。
        put_be64(&mut sig, cd + 56, 0);
        // execSeg：__TEXT 段（文件偏移 0 起、长度 text_vsize），标记为主可执行映像。
        put_be64(&mut sig, cd + 64, 0);
        put_be64(&mut sig, cd + 72, exec_seg_limit as u64);
        put_be64(&mut sig, cd + 80, CS_EXECSEG_MAIN_BINARY);
        sig[cd + ident_off..cd + special_off].copy_from_slice(self.identifier);

        // 空 Requirements vector（count = 0）与空 CMS Signature wrapper
        put_be32(&mut sig, req_off, CSMAGIC_REQUIREMENTS);
        put_be32(&mut sig, req_off + 4, REQ_BLOB_SIZE as u32);
        put_be32(&mut sig, req_off + 8, 0);
        put_be32(&mut sig, sig_blob_off, CSMAGIC_BLOBWRAPPER);
        put_be32(&mut sig, sig_blob_off + 4, SIG_BLOB_SIZE as u32);

        // 特殊槽 -2（Requirements）= Requirements blob 哈希；-1（Info.plist，空）全零
        let special = cd + special_off;
        let req_hash = sha256(&sig[req_off..req_off + REQ_BLOB_SIZE]);
        sig[special..special + 32].copy_from_slice(&req_hash);
        for i in 0..n_slots {
            let page = &code[i * PAGE..(i + 1) * PAGE];
            let h = cd + hash_off + i * 32;
            sig[h..h + 32].copy_from_slice(&sha256(page));
        }
        sig
    }
}

impl Image for MachOBuilder {
    fn text(&self) -> &[u8] { &self.text }
    fn text_mut(&mut self) -> &mut Vec<u8> { &mut self.text }
    fn data(&self) -> &[u8] { &self.data }
    fn data_mut(&mut self) -> &mut Vec<u8> { &mut self.data }
    fn text_base(&self) -> usize { TEXT_VMADDR + CODE_OFF }
    fn data_base(&self) -> usize { TEXT_VMADDR + TEXT_VSIZE }
    fn align_data(&mut self, align: usize) -> usize { Self::align_data(self, align) }
    fn add_data(&mut self, bytes: &[u8]) -> usize { Self::add_data(self, bytes) }
    fn add_u64_slot(&mut self) -> usize { Self::add_u64_slot(self) }
    fn add_bss(&mut self, size: usize) -> usize { Self::add_bss(self, size) }
    fn add_extern_slot(&mut self, name: &str) -> Result<usize, String> { Self::add_extern_slot(self, name) }
    fn build(&self) -> Result<Vec<u8>, String> { Self::build(self) }
}

pub fn align_up(v: usize, a: usize) -> usize { (v + a - 1) / a * a }

fn put_u32(b: &mut [u8], p: usize, v: u32) { b[p..p + 4].copy_from_slice(&v.to_le_bytes()); }
fn put_u64(b: &mut [u8], p: usize, v: u64) { b[p..p + 8].copy_from_slice(&v.to_le_bytes()); }
fn put_be32(b: &mut [u8], p: usize, v: u32) { b[p..p + 4].copy_from_slice(&v.to_be_bytes()); }
fn put_be64(b: &mut [u8], p: usize, v: u64) { b[p..p + 8].copy_from_slice(&v.to_be_bytes()); }

fn put_name(out: &mut [u8], p: usize, name: &[u8]) {
    let mut buf = [0u8; 16];
    let n = name.len().min(16);
    buf[..n].copy_from_slice(&name[..n]);
    out[p..p + 16].copy_from_slice(&buf);
}

fn write_segment(
    out: &mut [u8], p: usize, name: &[u8],
    vmaddr: usize, vmsize: usize, fileoff: usize, filesize: usize,
    maxprot: i32, initprot: i32, nsects: u32, flags: u32,
) {
    put_u32(out, p, LC_SEGMENT_64);
    put_u32(out, p + 4, (72 + 80 * nsects as usize) as u32);
    put_name(out, p + 8, name);
    put_u64(out, p + 24, vmaddr as u64);
    put_u64(out, p + 32, vmsize as u64);
    put_u64(out, p + 40, fileoff as u64);
    put_u64(out, p + 48, filesize as u64);
    put_u32(out, p + 56, maxprot as u32);
    put_u32(out, p + 60, initprot as u32);
    put_u32(out, p + 64, nsects);
    put_u32(out, p + 68, flags);
}

#[allow(clippy::too_many_arguments)]
fn write_section(
    out: &mut [u8], p: usize, sectname: &[u8], segname: &[u8],
    addr: usize, size: usize, offset: usize, align: u32, flags: u32,
) {
    put_name(out, p, sectname);
    put_name(out, p + 16, segname);
    put_u64(out, p + 32, addr as u64);
    put_u64(out, p + 40, size as u64);
    put_u32(out, p + 48, offset as u32);
    put_u32(out, p + 52, align);
    put_u32(out, p + 56, 0); // reloff
    put_u32(out, p + 60, 0); // nreloc
    put_u32(out, p + 64, flags);
    put_u32(out, p + 68, 0); // reserved1
    put_u32(out, p + 72, 0); // reserved2
    put_u32(out, p + 76, 0); // reserved3
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// FIPS 180-4 SHA-256（零依赖，用于 ad-hoc 代码签名页哈希）。
fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 { padded.push(0); }
    padded.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[4 * i..4 * i + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA256_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for i in 0..8 { out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes()); }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_standard_vector() {
        assert_eq!(hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn data_base_independent_of_code_length() {
        // RuntimeLayout 在 text 为空时就会预填静态字符串指针，data_base 必须已是最终值
        let mut img = MachOBuilder::new_arm64();
        let base = img.data_base();
        img.text = vec![0u8; 123];
        assert_eq!(img.data_base(), base);
        assert_eq!(base, TEXT_VMADDR + TEXT_VSIZE);
    }

    #[test]
    fn macho_header_and_signature_structure() {
        let mut img = MachOBuilder::new_arm64();
        img.entry_offset = 0;
        img.text = vec![0x1F, 0x20, 0x03, 0xD5]; // NOP
        img.data = vec![1, 2, 3, 4];
        let out = img.build().unwrap();
        assert_eq!(u32::from_le_bytes(out[0..4].try_into().unwrap()), MH_MAGIC_64);
        assert_eq!(u32::from_le_bytes(out[4..8].try_into().unwrap()), CPU_TYPE_ARM64 as u32);
        assert_eq!(u32::from_le_bytes(out[12..16].try_into().unwrap()), MH_EXECUTE);
        assert_eq!(u32::from_le_bytes(out[16..20].try_into().unwrap()), 8);
        assert_eq!(u32::from_le_bytes(out[24..28].try_into().unwrap()), MH_PIE | MH_DYLDLINK,
            "arm64 kernel requires MH_DYLDLINK; otherwise exec is killed with SIGKILL");
        // 首段必须是 4GB __PAGEZERO
        assert_eq!(&out[32 + 8..32 + 24], b"__PAGEZERO\0\0\0\0\0\0");
        let sizeofcmds = u32::from_le_bytes(out[20..24].try_into().unwrap()) as usize;
        let cs_cmd = 32 + sizeofcmds - 16; // LC_CODE_SIGNATURE 是最后一个 load command
        assert_eq!(u32::from_le_bytes(out[cs_cmd..cs_cmd + 4].try_into().unwrap()), LC_CODE_SIGNATURE);
        let sig_off = u32::from_le_bytes(out[cs_cmd + 8..cs_cmd + 12].try_into().unwrap()) as usize;
        let sig_len = u32::from_le_bytes(out[cs_cmd + 12..cs_cmd + 16].try_into().unwrap()) as usize;
        assert_eq!(sig_off + sig_len, out.len());
        assert_eq!(u32::from_be_bytes(out[sig_off..sig_off + 4].try_into().unwrap()), CSMAGIC_EMBEDDED_SIGNATURE);
        assert_eq!(u32::from_be_bytes(out[sig_off + 8..sig_off + 12].try_into().unwrap()), 3);
        let cd = sig_off + 36;
        assert_eq!(u32::from_be_bytes(out[cd..cd + 4].try_into().unwrap()), CSMAGIC_CODEDIRECTORY);
        assert_eq!(u32::from_be_bytes(out[cd + 8..cd + 12].try_into().unwrap()), CD_VERSION);
        assert_eq!(u32::from_be_bytes(out[cd + 24..cd + 28].try_into().unwrap()), 2);
        // v0x20400 固定头 88 字节：identOffset 紧接头部，execSeg 描述 __TEXT
        assert_eq!(u32::from_be_bytes(out[cd + 20..cd + 24].try_into().unwrap()) as usize, 88);
        assert_eq!(u64::from_be_bytes(out[cd + 72..cd + 80].try_into().unwrap()) as usize,
            align_up(CODE_OFF + img.text.len(), PAGE));
        assert_eq!(u64::from_be_bytes(out[cd + 80..cd + 88].try_into().unwrap()), CS_EXECSEG_MAIN_BINARY);
        let n_slots = u32::from_be_bytes(out[cd + 28..cd + 32].try_into().unwrap()) as usize;
        assert_eq!(n_slots, sig_off / PAGE);
        let hash_off = cd + u32::from_be_bytes(out[cd + 16..cd + 20].try_into().unwrap()) as usize;
        assert_eq!(hash_off - cd, 88 + 4 + 2 * 32);
        assert_eq!(&out[hash_off..hash_off + 32], &sha256(&out[0..PAGE]));
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }
}

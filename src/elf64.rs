//! 零依赖 Linux ELF64 静态 PIE 映像生成器（x86-64 / AArch64）。
//!
//! - `ET_DYN` 无解释器、无 `.dynamic`、无 libc，内核直接加载并启用 ASLR；
//! - 两个 `PT_LOAD` 段：`.text`（R+X）与 `.data`（R+W）；
//! - `e_machine` 与段对齐随 CPU 变化：x86-64 用 4 KB 页，AArch64 用 64 KB
//!   以兼容 4 KB / 16 KB / 64 KB 页的常见 ARM64 Linux 内核；
//! - `.text` 与 `.data` 的 RVA 在构造期固定，所有 PC 相对引用当下即可回填；
//! - 时间戳与绝对路径均不写入，逐字节可复现。

use crate::target::Image;

const EHDR_SIZE: usize = 64;
const PHDR_SIZE: usize = 56;
const PHNUM: usize = 2;

#[allow(dead_code)]
pub const TEXT_RVA: usize = 0x1000;
#[allow(dead_code)]
pub const DATA_RVA: usize = 0x10000;

#[derive(Clone, Copy, Debug)]
pub struct ElfLayout {
    pub machine: u16,
    pub align: usize,
    pub text_rva: usize,
    pub data_rva: usize,
    pub text_vsize: usize,
    /// 裸机映像使用固定地址的 ET_EXEC，而不是带 ASLR 的 ET_DYN。
    pub et_exec: bool,
    /// ET_EXEC 的加载基址；ET_DYN 为 0。
    pub image_base: usize,
}

pub const LAYOUT_X86_64: ElfLayout = ElfLayout {
    machine: 62,       // EM_X86_64
    align: 0x1000,
    text_rva: 0x1000,
    data_rva: 0x200000,
    text_vsize: 0x1F0000,
    et_exec: false,
    image_base: 0,
};

/// 静态链接（`.a`）用固定基址 ET_EXEC：GOT 槽里写的是绝对地址，不能配合 PIE 的随机基址。
pub const LAYOUT_X86_64_STATIC: ElfLayout = ElfLayout {
    machine: 62,
    align: 0x1000,
    text_rva: 0x401000,
    data_rva: 0x600000,
    text_vsize: 0x1F0000,
    et_exec: true,
    image_base: 0x400000,
};

pub const LAYOUT_AARCH64: ElfLayout = ElfLayout {
    machine: 183,      // EM_AARCH64
    align: 0x10000,    // 兼容 64 KB 页内核
    text_rva: 0x10000,
    data_rva: 0x30000,
    text_vsize: 0x1E000,
    et_exec: false,
    image_base: 0,
};

/// QEMU virt / AArch64 裸机布局：RAM 从 0x40000000 开始，栈顶在 0x44000000。
pub const LAYOUT_AARCH64_NONE: ElfLayout = ElfLayout {
    machine: 183,      // EM_AARCH64
    align: 0x1000,
    text_rva: 0x4000_1000,
    data_rva: 0x4008_0000,
    text_vsize: 0x7F000,
    et_exec: true,
    image_base: 0x4000_0000,
};

pub struct Elf64Builder {
    pub text: Vec<u8>,
    pub data: Vec<u8>,
    pub entry_offset: usize,
    pub layout: ElfLayout,
    /// extern 符号名与其 GOT 槽在 `.data` 中的偏移
    pub externs: Vec<(String, usize)>,
    /// 额外 `DT_NEEDED` 共享库（如 `libsqlite3.so.0`）
    pub needed: Vec<String>,
    /// 静态链接（`.a` 归档已解析并回填 GOT 槽）：跳过动态链接表生成
    pub statically_linked: bool,
    /// `.bss` 大小（零初始化，不占文件体积；位于 `.data` 之后）
    pub bss_len: usize,
}

impl Elf64Builder {
    pub fn new() -> Self { Self::with_layout(LAYOUT_X86_64) }
    pub fn for_aarch64() -> Self { Self::with_layout(LAYOUT_AARCH64) }
    pub fn for_aarch64_none() -> Self { Self::with_layout(LAYOUT_AARCH64_NONE) }

    pub fn with_layout(layout: ElfLayout) -> Self {
        Self { text: Vec::new(), data: Vec::new(), entry_offset: 0, layout, externs: Vec::new(), needed: Vec::new(), statically_linked: false, bss_len: 0 }
    }

    pub fn add_extern_slot(&mut self, name: &str) -> Result<usize, String> {
        if self.layout.machine != 62 && self.layout.machine != 183 {
            return Err("FFI extern calls currently support only linux-x86_64".to_string());
        }
        if let Some((_, off)) = self.externs.iter().find(|(n, _)| n == name) {
            return Ok(*off);
        }
        let off = self.add_bss(8);
        self.externs.push((name.to_string(), off));
        Ok(off)
    }

    /// 把 `.bss` 实体化进 `.data`（静态链接需要直接写 GOT 槽时使用）。
    pub fn materialize_bss(&mut self) {
        if self.bss_len > 0 {
            let end = align_up(self.data.len(), 8) + self.bss_len;
            self.data.resize(end, 0);
            self.bss_len = 0;
        }
    }

    /// 在 `.data` 之后追加 `size` 字节的 `.bss`；必须在所有 `add_data` 之后调用。
    pub fn add_bss(&mut self, size: usize) -> usize {
        let base = align_up(self.data.len(), 8);
        let off = base + align_up(self.bss_len, 8);
        self.bss_len = align_up(off - base, 8) + size;
        off
    }

    pub fn align_data(&mut self, align: usize) -> usize {
        let off = align_up(self.data.len(), align);
        self.data.resize(off, 0);
        off
    }

    pub fn add_needed(&mut self, name: &str) {
        if !self.needed.iter().any(|n| n == name) {
            self.needed.push(name.to_string());
        }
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

    pub fn build(&self) -> Result<Vec<u8>, String> {
        let l = self.layout;
        if self.text.len() > l.text_vsize {
            return Err("native code exceeds .text virtual capacity".to_string());
        }
        let file_text_off = l.text_rva - l.image_base;
        let mut text = self.text.clone();

        // 动态链接表：仅当存在 extern 符号时追加；无 extern 时保持原静态 PIE 布局逐字节不变。
        let mut data = self.data.clone();
        let bss_off = align_up(self.data.len(), 8);
        let mut eff_bss = self.bss_len;
        let mut phnum = PHNUM;
        let mut interp_off = 0usize;
        let mut interp_len = 0usize;
        let mut dynamic_off = 0usize;
        let mut dynamic_len = 0usize;
        if !self.externs.is_empty() && !self.statically_linked {
            if l.machine != 62 && l.machine != 183 {
                return Err("FFI extern calls currently support only linux-x86_64".to_string());
            }
            // 动态链接表追加在 .bss 之后：先把 .bss 区域在文件里占位，避免与其重叠。
            if eff_bss > 0 {
                let end = bss_off + eff_bss;
                if data.len() < end { data.resize(end, 0); }
                eff_bss = 0;
            }
            interp_off = text.len();
            let interp: &[u8] = if l.machine == 183 { b"/lib/ld-linux-aarch64.so.1\0" } else { b"/lib64/ld-linux-x86-64.so.2\0" };
            text.extend_from_slice(interp);
            interp_len = interp.len();
            let data_off = file_text_off + align_up(text.len(), l.align);

            let mut dynstr: Vec<u8> = vec![0];
            let libc_pos = dynstr.len();
            dynstr.extend_from_slice(b"libc.so.6\0");
            let mut needed_pos: Vec<usize> = Vec::new();
            for lib in &self.needed {
                needed_pos.push(dynstr.len());
                dynstr.extend_from_slice(lib.as_bytes());
                dynstr.push(0);
            }
            let mut name_pos = Vec::new();
            for (name, _) in &self.externs {
                name_pos.push(dynstr.len());
                dynstr.extend_from_slice(name.as_bytes());
                dynstr.push(0);
            }

            align_vec(&mut data, 8);
            let dynstr_off = data.len();
            data.extend_from_slice(&dynstr);

            align_vec(&mut data, 8);
            let dynsym_off = data.len();
            data.extend_from_slice(&[0u8; 24]); // 空符号
            for pos in &name_pos {
                let mut sym = [0u8; 24];
                sym[0..4].copy_from_slice(&(*pos as u32).to_le_bytes());
                sym[4] = 0x12; // STB_GLOBAL | STT_FUNC
                data.extend_from_slice(&sym);
            }
            let sym_count = self.externs.len() + 1;

            align_vec(&mut data, 8);
            let hash_off = data.len();
            data.extend_from_slice(&1u32.to_le_bytes()); // nbucket
            data.extend_from_slice(&(sym_count as u32).to_le_bytes()); // nchain
            data.extend_from_slice(&0u32.to_le_bytes()); // bucket[0]
            for _ in 0..sym_count {
                data.extend_from_slice(&0u32.to_le_bytes()); // chains
            }

            align_vec(&mut data, 8);
            let rela_off = data.len();
            for (i, (_, got_off)) in self.externs.iter().enumerate() {
                let r_offset = (l.data_rva + got_off) as u64;
                let rtype: u64 = if l.machine == 183 { 1026 } else { 7 }; // R_AARCH64_JUMP_SLOT / R_X86_64_JUMP_SLOT
                let r_info: u64 = (((i as u64) + 1) << 32) | rtype;
                data.extend_from_slice(&r_offset.to_le_bytes());
                data.extend_from_slice(&r_info.to_le_bytes());
                data.extend_from_slice(&0u64.to_le_bytes());
            }
            let rela_len = self.externs.len() * 24;

            align_vec(&mut data, 8);
            let dyn_off = data.len();
            let mut entries: Vec<(i64, u64)> = Vec::new();
            entries.push((1, libc_pos as u64));
            for pos in &needed_pos {
                entries.push((1, *pos as u64));
            }
            entries.extend_from_slice(&[
                (5, (l.data_rva + dynstr_off) as u64),
                (6, (l.data_rva + dynsym_off) as u64),
                (10, dynstr.len() as u64),
                (11, 24),
                (4, (l.data_rva + hash_off) as u64),
                (23, (l.data_rva + rela_off) as u64),
                (2, rela_len as u64),
                (20, 7), // DT_RELA
                (7, (l.data_rva + rela_off) as u64),
                (8, rela_len as u64),
                (9, 24),
                (0x6fff_fffb, 1), // DT_FLAGS_1 = DF_1_NOW
                (0, 0),
            ]);
            for (tag, val) in &entries {
                data.extend_from_slice(&tag.to_le_bytes());
                data.extend_from_slice(&val.to_le_bytes());
            }
            dynamic_off = dyn_off;
            dynamic_len = entries.len() * 16;
            phnum = 4;
        }

        let data_off = file_text_off + align_up(text.len(), l.align);
        let data_vsize = align_up(data.len(), l.align);
        let data_memsz = if eff_bss > 0 { align_up(bss_off + eff_bss, l.align) } else { data_vsize };
        let text_filesz = file_text_off + text.len();
        let text_memsz = align_up(text_filesz, l.align);
        let mut out = vec![0u8; data_off + data_vsize];

        // ELF64 header
        out[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        out[4] = 2; // EI_CLASS = ELFCLASS64
        out[5] = 1; // EI_DATA = ELFDATA2LSB
        out[6] = 1; // EI_VERSION
        put_u16(&mut out, 16, if l.et_exec { 2 } else { 3 }); // ET_EXEC / ET_DYN
        put_u16(&mut out, 18, l.machine);
        put_u32(&mut out, 20, 1);
        put_u64(&mut out, 24, (l.text_rva + self.entry_offset) as u64);
        put_u64(&mut out, 32, EHDR_SIZE as u64); // e_phoff
        put_u16(&mut out, 52, EHDR_SIZE as u16);
        put_u16(&mut out, 54, PHDR_SIZE as u16);
        let mut ph_i = 0usize;
        let total_ph = if phnum == 4 { 5 } else { PHNUM };
        put_u16(&mut out, 56, total_ph as u16);
        if total_ph == 5 {
            // PT_PHDR
            write_phdr(&mut out, EHDR_SIZE + ph_i * PHDR_SIZE, 6, 4, EHDR_SIZE, EHDR_SIZE,
                total_ph * PHDR_SIZE, total_ph * PHDR_SIZE, 8);
            ph_i += 1;
        }
        // PT_LOAD #1：R+X，覆盖 ELF 头与 .text
        write_phdr(&mut out, EHDR_SIZE + ph_i * PHDR_SIZE, 1, 5, 0, l.image_base, text_filesz, text_memsz, l.align);
        ph_i += 1;
        // PT_LOAD #2：R+W，覆盖 .data（memsz 含 .bss，文件里不写 bss 字节）
        write_phdr(&mut out, EHDR_SIZE + ph_i * PHDR_SIZE, 1, 6, data_off, l.data_rva,
            data.len(), data_memsz, l.align);
        ph_i += 1;
        if total_ph == 5 {
            // PT_INTERP
            write_phdr(&mut out, EHDR_SIZE + ph_i * PHDR_SIZE, 3, 4,
                file_text_off + interp_off, l.text_rva + interp_off, interp_len, interp_len, 1);
            ph_i += 1;
            // PT_DYNAMIC
            write_phdr(&mut out, EHDR_SIZE + ph_i * PHDR_SIZE, 2, 6, data_off + dynamic_off,
                l.data_rva + dynamic_off, dynamic_len, dynamic_len, 8);
        }

        out[file_text_off..file_text_off + text.len()].copy_from_slice(&text);
        out[data_off..data_off + data.len()].copy_from_slice(&data);

        // 节头表（K1 链接段布局）：.text / .rodata / .data / .bss / .shstrtab
        let shstr: &[u8] = b"\0.text\0.rodata\0.data\0.bss\0.shstrtab\0";
        let shstr_off = out.len();
        out.extend_from_slice(shstr);
        while out.len() % 8 != 0 {
            out.push(0);
        }
        let shoff = out.len();
        out.resize(shoff + 64 * 6, 0);
        let write_sh = |out: &mut Vec<u8>, idx: usize, name: u32, ty: u32, flags: u64,
                        addr: u64, off: u64, size: u64, align: u64| {
            let p = shoff + idx * 64;
            out[p..p + 4].copy_from_slice(&name.to_le_bytes());
            out[p + 4..p + 8].copy_from_slice(&ty.to_le_bytes());
            out[p + 8..p + 16].copy_from_slice(&flags.to_le_bytes());
            out[p + 16..p + 24].copy_from_slice(&addr.to_le_bytes());
            out[p + 24..p + 32].copy_from_slice(&off.to_le_bytes());
            out[p + 32..p + 40].copy_from_slice(&size.to_le_bytes());
            out[p + 48..p + 56].copy_from_slice(&align.to_le_bytes());
        };
        write_sh(&mut out, 1, 1, 1, 0x6, l.text_rva as u64, file_text_off as u64, text.len() as u64, 4);
        write_sh(&mut out, 2, 7, 1, 0x2, (l.text_rva + text.len()) as u64,
                 (file_text_off + text.len()) as u64, 0, 1);
        write_sh(&mut out, 3, 15, 1, 0x3, l.data_rva as u64, data_off as u64, data.len() as u64, 8);
        write_sh(&mut out, 4, 21, 8, 0x3, (l.data_rva + bss_off) as u64, 0, eff_bss as u64, 8);
        write_sh(&mut out, 5, 26, 3, 0, 0, shstr_off as u64, shstr.len() as u64, 1);
        out[0x28..0x30].copy_from_slice(&(shoff as u64).to_le_bytes());
        out[0x3A..0x3C].copy_from_slice(&64u16.to_le_bytes());
        out[0x3C..0x3E].copy_from_slice(&6u16.to_le_bytes());
        out[0x3E..0x40].copy_from_slice(&5u16.to_le_bytes());
        Ok(out)
    }
}

impl Image for Elf64Builder {
    fn text(&self) -> &[u8] { &self.text }
    fn text_mut(&mut self) -> &mut Vec<u8> { &mut self.text }
    fn data(&self) -> &[u8] { &self.data }
    fn data_mut(&mut self) -> &mut Vec<u8> { &mut self.data }
    fn text_base(&self) -> usize { self.layout.text_rva }
    fn data_base(&self) -> usize { self.layout.data_rva }
    fn align_data(&mut self, align: usize) -> usize { Self::align_data(self, align) }
    fn add_data(&mut self, bytes: &[u8]) -> usize { Self::add_data(self, bytes) }
    fn add_bss(&mut self, size: usize) -> usize { Self::add_bss(self, size) }
    fn add_u64_slot(&mut self) -> usize { Self::add_u64_slot(self) }
    fn add_extern_slot(&mut self, name: &str) -> Result<usize, String> { Self::add_extern_slot(self, name) }
    fn build(&self) -> Result<Vec<u8>, String> { Self::build(self) }
}

pub fn align_up(v: usize, a: usize) -> usize { (v + a - 1) / a * a }

fn align_vec(v: &mut Vec<u8>, a: usize) {
    let n = align_up(v.len(), a);
    v.resize(n, 0);
}

fn put_u16(b: &mut [u8], p: usize, v: u16) { b[p..p + 2].copy_from_slice(&v.to_le_bytes()); }
fn put_u32(b: &mut [u8], p: usize, v: u32) { b[p..p + 4].copy_from_slice(&v.to_le_bytes()); }
fn put_u64(b: &mut [u8], p: usize, v: u64) { b[p..p + 8].copy_from_slice(&v.to_le_bytes()); }

fn write_phdr(
    out: &mut [u8], p: usize,
    p_type: u32, p_flags: u32, p_offset: usize, p_vaddr: usize,
    p_filesz: usize, p_memsz: usize, align: usize,
) {
    put_u32(out, p, p_type);
    put_u32(out, p + 4, p_flags);
    put_u64(out, p + 8, p_offset as u64);
    put_u64(out, p + 16, p_vaddr as u64);
    put_u64(out, p + 24, p_vaddr as u64);
    put_u64(out, p + 32, p_filesz as u64);
    put_u64(out, p + 40, p_memsz as u64);
    put_u64(out, p + 48, align as u64);
}

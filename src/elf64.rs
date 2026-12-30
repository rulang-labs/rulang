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
}

impl Elf64Builder {
    pub fn new() -> Self { Self::with_layout(LAYOUT_X86_64) }
    pub fn for_aarch64() -> Self { Self::with_layout(LAYOUT_AARCH64) }
    pub fn for_aarch64_none() -> Self { Self::with_layout(LAYOUT_AARCH64_NONE) }

    pub fn with_layout(layout: ElfLayout) -> Self {
        Self { text: Vec::new(), data: Vec::new(), entry_offset: 0, layout }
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

    pub fn build(&self) -> Result<Vec<u8>, String> {
        let l = self.layout;
        if self.text.len() > l.text_vsize {
            return Err("native code exceeds .text virtual capacity".to_string());
        }
        let file_text_off = l.text_rva - l.image_base;
        let data_off = file_text_off + align_up(self.text.len(), l.align);
        let data_vsize = align_up(self.data.len(), l.align);
        let text_filesz = file_text_off + self.text.len();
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
        put_u16(&mut out, 56, PHNUM as u16);

        // PT_LOAD #1：R+X，覆盖 ELF 头与 .text
        write_phdr(&mut out, EHDR_SIZE, 1, 5, 0, l.image_base, text_filesz, text_memsz, l.align);
        // PT_LOAD #2：R+W，覆盖 .data
        write_phdr(&mut out, EHDR_SIZE + PHDR_SIZE, 1, 6, data_off, l.data_rva,
            self.data.len(), data_vsize, l.align);

        out[file_text_off..file_text_off + self.text.len()].copy_from_slice(&self.text);
        out[data_off..data_off + self.data.len()].copy_from_slice(&self.data);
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
    fn add_u64_slot(&mut self) -> usize { Self::add_u64_slot(self) }
    fn build(&self) -> Result<Vec<u8>, String> { Self::build(self) }
}

pub fn align_up(v: usize, a: usize) -> usize { (v + a - 1) / a * a }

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

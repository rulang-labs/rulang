//! 零依赖 Windows PE64 映像生成器。
//!
//! 目标：不需要 link.exe / lld-link，直接把 x86-64 机器码与数据封装为可执行的 .exe。
//! - 固定时间戳 0，不含绝对路径，保证逐字节可复现；
//! - 两节：.text（RVA 0x1000，只读可执行，虚拟容量 60 KB）、
//!   .data（RVA 0x10000，可读写）；
//!   由于 .data 的 RVA 固定，所有 RIP 相对引用可在代码生成当下直接回填；
//! - 代码全部使用 RIP 相对寻址，无需 .reloc 重定位节；
//! - 导入表固定在 .data 开头，仅依赖 kernel32.dll 的三个函数。

use crate::target::Image;

const HEADER_SIZE: usize = 0x400;
const SECTION_ALIGN: usize = 0x1000;
const FILE_ALIGN: usize = 0x200;
pub const TEXT_RVA: usize = 0x1000;
pub const DATA_RVA: usize = 0x10000;
const TEXT_VSIZE: usize = 0xF000; // 60 KB 虚拟代码空间
const TEXT_RAW: usize = HEADER_SIZE;

/// kernel32.dll 导出函数（顺序固定，IAT 偏移在构造期即可确定）。
pub const IMPORTS: [&str; 21] = ["GetStdHandle", "WriteFile", "ExitProcess", "GetSystemTimeAsFileTime", "Sleep", "GetCurrentDirectoryA", "GetEnvironmentVariableA", "GetEnvironmentStringsA", "ReadFile", "GetCommandLineA", "GetFileAttributesA", "CreateDirectoryA", "DeleteFileA", "RemoveDirectoryA", "CreateFileA", "CloseHandle", "FindFirstFileA", "FindNextFileA", "FindClose", "CreateThread", "VirtualAlloc"];
pub const BCRYPT_IMPORTS: [&str; 1] = ["BCryptGenRandom"];
pub const IAT_GET_STD_HANDLE: usize = 0;
pub const IAT_WRITE_FILE: usize = 1;
pub const IAT_EXIT_PROCESS: usize = 2;
pub const IAT_GET_SYSTEM_TIME_AS_FILE_TIME: usize = 3;
pub const IAT_SLEEP: usize = 4;
pub const IAT_GET_CURRENT_DIRECTORY_A: usize = 5;
pub const IAT_GET_ENVIRONMENT_VARIABLE_A: usize = 6;
pub const IAT_GET_ENVIRONMENT_STRINGS_A: usize = 7;
pub const IAT_READ_FILE: usize = 8;
pub const IAT_GET_COMMAND_LINE_A: usize = 9;
pub const IAT_GET_FILE_ATTRIBUTES_A: usize = 10;
pub const IAT_CREATE_DIRECTORY_A: usize = 11;
pub const IAT_DELETE_FILE_A: usize = 12;
pub const IAT_REMOVE_DIRECTORY_A: usize = 13;
pub const IAT_CREATE_FILE_A: usize = 14;
pub const IAT_CLOSE_HANDLE: usize = 15;
pub const IAT_FIND_FIRST_FILE_A: usize = 16;
pub const IAT_FIND_NEXT_FILE_A: usize = 17;
pub const IAT_FIND_CLOSE: usize = 18;
pub const IAT_CREATE_THREAD: usize = 19;
pub const IAT_VIRTUAL_ALLOC: usize = 20;
pub const IAT_BCRYPT_GEN_RANDOM: usize = IMPORTS.len();

const DESC_OFF: usize = 0;
const DESC_SIZE: usize = 20 * (2 + 1);
const KERNEL_ILT_OFF: usize = DESC_SIZE;
const KERNEL_THUNK_SIZE: usize = 8 * (IMPORTS.len() + 1);
const BCRYPT_ILT_OFF: usize = KERNEL_ILT_OFF + KERNEL_THUNK_SIZE;
const BCRYPT_THUNK_SIZE: usize = 8 * (BCRYPT_IMPORTS.len() + 1);
const KERNEL_IAT_OFF: usize = BCRYPT_ILT_OFF + BCRYPT_THUNK_SIZE;
const BCRYPT_IAT_OFF: usize = KERNEL_IAT_OFF + KERNEL_THUNK_SIZE;
const IAT_OFF: usize = KERNEL_IAT_OFF;
const IAT_SIZE: usize = KERNEL_THUNK_SIZE + BCRYPT_THUNK_SIZE;
const HINT_OFF: usize = BCRYPT_IAT_OFF + BCRYPT_THUNK_SIZE;

pub struct PeBuilder {
    pub text: Vec<u8>,
    pub data: Vec<u8>,
    pub entry_offset: usize,
    /// COFF Machine：0x8664 = AMD64，0xAA64 = ARM64
    pub machine: u16,
    /// extern "C" 符号：(符号名, IAT 槽在 .data 中的偏移, 所在 DLL)
    pub externs: Vec<(String, usize, Option<String>)>,
    /// 零初始化区（.bss）长度：只占虚拟内存，不写入文件（PE 加载器自动清零）。
    pub bss_len: usize,
}

impl PeBuilder {
    pub fn new() -> Self { Self::for_machine(0x8664) }

    pub fn for_aarch64() -> Self { Self::for_machine(0xAA64) }

    pub fn for_machine(machine: u16) -> Self {
        let mut b = Self { text: Vec::new(), data: Vec::new(), entry_offset: 0, machine, externs: Vec::new(), bss_len: 0 };
        let mut cur = HINT_OFF;
        let mut kernel_hints = Vec::new();
        for name in IMPORTS {
            let mut e = vec![0u8, 0]; // Hint = 0
            e.extend_from_slice(name.as_bytes());
            e.push(0);
            if e.len() % 2 != 0 { e.push(0); }
            kernel_hints.push((cur, e.len()));
            cur += e.len();
        }
        let kernel_dll_off = cur;
        let kernel_dll_name = b"KERNEL32.dll\0";
        cur += kernel_dll_name.len();
        let mut bcrypt_hints = Vec::new();
        for name in BCRYPT_IMPORTS {
            let mut e = vec![0u8, 0];
            e.extend_from_slice(name.as_bytes());
            e.push(0);
            if e.len() % 2 != 0 { e.push(0); }
            bcrypt_hints.push((cur, e.len()));
            cur += e.len();
        }
        let bcrypt_dll_off = cur;
        let bcrypt_dll_name = b"bcrypt.dll\0";
        cur += bcrypt_dll_name.len();
        b.data.resize(align_up(cur, 8), 0);

        put_u32_at(&mut b.data, DESC_OFF, (DATA_RVA + KERNEL_ILT_OFF) as u32);
        put_u32_at(&mut b.data, DESC_OFF + 12, (DATA_RVA + kernel_dll_off) as u32);
        put_u32_at(&mut b.data, DESC_OFF + 16, (DATA_RVA + KERNEL_IAT_OFF) as u32);
        put_u32_at(&mut b.data, DESC_OFF + 20, (DATA_RVA + BCRYPT_ILT_OFF) as u32);
        put_u32_at(&mut b.data, DESC_OFF + 32, (DATA_RVA + bcrypt_dll_off) as u32);
        put_u32_at(&mut b.data, DESC_OFF + 36, (DATA_RVA + BCRYPT_IAT_OFF) as u32);
        for (i, (hint_pos, _)) in kernel_hints.iter().enumerate() {
            let hint_rva = (DATA_RVA + *hint_pos) as u64;
            b.data[KERNEL_ILT_OFF + i * 8..KERNEL_ILT_OFF + i * 8 + 8].copy_from_slice(&hint_rva.to_le_bytes());
            b.data[KERNEL_IAT_OFF + i * 8..KERNEL_IAT_OFF + i * 8 + 8].copy_from_slice(&hint_rva.to_le_bytes());
        }
        for (i, (hint_pos, _)) in bcrypt_hints.iter().enumerate() {
            let hint_rva = (DATA_RVA + *hint_pos) as u64;
            b.data[BCRYPT_ILT_OFF + i * 8..BCRYPT_ILT_OFF + i * 8 + 8].copy_from_slice(&hint_rva.to_le_bytes());
            b.data[BCRYPT_IAT_OFF + i * 8..BCRYPT_IAT_OFF + i * 8 + 8].copy_from_slice(&hint_rva.to_le_bytes());
        }
        for (i, name) in IMPORTS.iter().enumerate() {
            let start = kernel_hints[i].0 + 2;
            b.data[start..start + name.len()].copy_from_slice(name.as_bytes());
        }
        for (i, name) in BCRYPT_IMPORTS.iter().enumerate() {
            let start = bcrypt_hints[i].0 + 2;
            b.data[start..start + name.len()].copy_from_slice(name.as_bytes());
        }
        b.data[kernel_dll_off..kernel_dll_off + kernel_dll_name.len()].copy_from_slice(kernel_dll_name);
        b.data[bcrypt_dll_off..bcrypt_dll_off + bcrypt_dll_name.len()].copy_from_slice(bcrypt_dll_name);
        b
    }

    /// IAT 槽在 .data 中的偏移。
    pub fn iat_offset(&self, index: usize) -> usize {
        if index < IMPORTS.len() {
            KERNEL_IAT_OFF + index * 8
        } else {
            BCRYPT_IAT_OFF + (index - IMPORTS.len()) * 8
        }
    }

    pub fn align_data(&mut self, align: usize) -> usize {
        let off = align_up(self.data.len(), align);
        self.data.resize(off, 0);
        off
    }

    /// 追加数据，返回其在 .data 中的偏移。
    pub fn add_data(&mut self, bytes: &[u8]) -> usize {
        let off = self.data.len();
        self.data.extend_from_slice(bytes);
        off
    }

    pub fn add_u64_slot(&mut self) -> usize {
        self.align_data(8);
        self.add_data(&0u64.to_le_bytes())
    }

    /// 零初始化区（.bss）：只在虚拟内存中占位，不写入文件（加载器负责清零）。
    pub fn add_bss(&mut self, size: usize) -> usize {
        let base = align_up(self.data.len(), 8);
        let off = base + align_up(self.bss_len, 8);
        self.bss_len = align_up(off - base, 8) + size;
        off
    }

    /// extern "C" 的 IAT 槽：槽 + 一个 8 字节空终止项，导入表在 `build()` 时追加。
    pub fn add_extern_slot(&mut self, name: &str) -> Result<usize, String> {
        self.add_extern_slot_in(name, None)
    }

    /// G-1：带上库名的 extern 槽（`#[link("user32")]` → `user32.dll`；None 用 msvcrt.dll）。
    pub fn add_extern_slot_in(&mut self, name: &str, lib: Option<&str>) -> Result<usize, String> {
        if let Some((_, off, _)) = self.externs.iter().find(|(n, _, _)| n == name) {
            return Ok(*off);
        }
        let off = self.align_data(8);
        self.add_data(&[0u8; 16]);
        self.externs.push((name.to_string(), off, lib.map(|s| s.to_string())));
        Ok(off)
    }

    /// 生成完整 PE64 字节流。
    pub fn build(&self) -> Result<Vec<u8>, String> {
        if self.text.len() > TEXT_VSIZE {
            return Err("native code exceeds 60 KB .text virtual capacity".to_string());
        }
        // 追加 extern "C" 导入：按 extern 的 DLL 名分组（同一 DLL 共用一份名字串）。
        let mut data = self.data.clone();
        let mut import_dir = (DATA_RVA + DESC_OFF, DESC_SIZE);
        if !self.externs.is_empty() {
            let mut dll_offs: Vec<(String, usize)> = Vec::new();
            let mut entries: Vec<(usize, usize, usize)> = Vec::new(); // (int_off, dll_off, slot)
            for (name, slot, lib) in &self.externs {
                let dll = match lib {
                    Some(l) => {
                        if l.ends_with(".dll") || l.ends_with(".DLL") { l.clone() } else { format!("{}.dll", l) }
                    }
                    None => "msvcrt.dll".to_string(),
                };
                let dll_off = match dll_offs.iter().find(|(d, _)| *d == dll) {
                    Some((_, off)) => *off,
                    None => {
                        let off = data.len();
                        data.extend_from_slice(dll.as_bytes());
                        data.push(0);
                        dll_offs.push((dll, off));
                        off
                    }
                };
                if data.len() % 2 != 0 {
                    data.push(0);
                }
                let hint_off = data.len();
                data.extend_from_slice(&[0u8, 0u8]);
                data.extend_from_slice(name.as_bytes());
                data.push(0);
                if data.len() % 2 != 0 {
                    data.push(0);
                }
                let int_off = data.len();
                data.extend_from_slice(&((DATA_RVA + hint_off) as u64).to_le_bytes());
                data.extend_from_slice(&0u64.to_le_bytes());
                entries.push((int_off, dll_off, *slot));
            }
            while data.len() % 4 != 0 {
                data.push(0);
            }
            let desc_off = data.len();
            let orig = self.data[DESC_OFF..DESC_OFF + 2 * 20].to_vec();
            data.extend_from_slice(&orig);
            for (int_off, dll_off, slot) in &entries {
                data.extend_from_slice(&((DATA_RVA + *int_off) as u32).to_le_bytes());
                data.extend_from_slice(&0u32.to_le_bytes());
                data.extend_from_slice(&0u32.to_le_bytes());
                data.extend_from_slice(&((DATA_RVA + *dll_off) as u32).to_le_bytes());
                data.extend_from_slice(&((DATA_RVA + *slot) as u32).to_le_bytes());
            }
            data.extend_from_slice(&[0u8; 20]);
            import_dir = (DATA_RVA + desc_off, (2 + entries.len() + 1) * 20);
        }
        let text_rawsize = align_up(self.text.len(), FILE_ALIGN);
        let data_vsize = align_up(data.len() + self.bss_len, SECTION_ALIGN);
        let data_rawsize = align_up(data.len(), FILE_ALIGN);

        let mut out = Vec::new();
        out.resize(HEADER_SIZE, 0);
        out[0] = b'M'; out[1] = b'Z';
        out[0x3C..0x40].copy_from_slice(&(0x80u32).to_le_bytes());
        out[0x80..0x84].copy_from_slice(b"PE\0\0");

        let p = 0x84usize;
        put_u16(&mut out, p, self.machine);
        put_u16(&mut out, p + 2, 2);
        put_u16(&mut out, p + 16, 0xF0);
        put_u16(&mut out, p + 18, 0x0022);

        let o = p + 20;
        put_u16(&mut out, o, 0x20B);
        put_u32(&mut out, o + 4, text_rawsize as u32);
        put_u32(&mut out, o + 8, data_rawsize as u32);
        put_u32(&mut out, o + 16, (TEXT_RVA + self.entry_offset) as u32);
        put_u32(&mut out, o + 20, TEXT_RVA as u32);
        put_u64(&mut out, o + 24, 0x140000000);
        put_u32(&mut out, o + 32, SECTION_ALIGN as u32);
        put_u32(&mut out, o + 36, FILE_ALIGN as u32);
        put_u16(&mut out, o + 40, 6);
        put_u16(&mut out, o + 48, 6);
        // HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE
        // 代码全部 RIP 相对，允许加载器任意重定位基址。
        put_u16(&mut out, o + 70, 0xC160);
        put_u32(&mut out, o + 56, align_up(DATA_RVA + data_vsize, SECTION_ALIGN) as u32);
        put_u32(&mut out, o + 60, HEADER_SIZE as u32);
        put_u16(&mut out, o + 68, 3); // CUI
        put_u64(&mut out, o + 72, 0x100000);
        put_u64(&mut out, o + 80, 0x1000);
        put_u64(&mut out, o + 88, 0x100000);
        put_u64(&mut out, o + 96, 0x1000);
        put_u32(&mut out, o + 108, 16);
        put_u32(&mut out, o + 112 + 8, import_dir.0 as u32);
        put_u32(&mut out, o + 112 + 12, import_dir.1 as u32);
        // DataDirectory[12] = IAT
        put_u32(&mut out, o + 112 + 96, (DATA_RVA + IAT_OFF) as u32);
        put_u32(&mut out, o + 112 + 100, IAT_SIZE as u32);

        let s = o + 240;
        write_section(&mut out, s, b".text\0\0\0", TEXT_VSIZE, TEXT_RVA, text_rawsize, TEXT_RAW, 0x60000020);
        let data_raw = TEXT_RAW + text_rawsize;
        write_section(&mut out, s + 40, b".data\0\0\0", data_vsize, DATA_RVA, data_rawsize, data_raw, 0xC0000040);

        out.resize(TEXT_RAW + text_rawsize, 0);
        out[TEXT_RAW..TEXT_RAW + self.text.len()].copy_from_slice(&self.text);
        out.resize(data_raw + data_rawsize, 0);
        out[data_raw..data_raw + data.len()].copy_from_slice(&data);
        Ok(out)
    }
}

impl Image for PeBuilder {
    fn text(&self) -> &[u8] { &self.text }
    fn text_mut(&mut self) -> &mut Vec<u8> { &mut self.text }
    fn data(&self) -> &[u8] { &self.data }
    fn data_mut(&mut self) -> &mut Vec<u8> { &mut self.data }
    fn text_base(&self) -> usize { TEXT_RVA }
    fn data_base(&self) -> usize { DATA_RVA }
    fn iat_offset(&self, index: usize) -> usize { PeBuilder::iat_offset(self, index) }
    fn align_data(&mut self, align: usize) -> usize { PeBuilder::align_data(self, align) }
    fn add_data(&mut self, bytes: &[u8]) -> usize { PeBuilder::add_data(self, bytes) }
    fn add_u64_slot(&mut self) -> usize { PeBuilder::add_u64_slot(self) }
    fn add_bss(&mut self, size: usize) -> usize { PeBuilder::add_bss(self, size) }
    fn add_extern_slot(&mut self, name: &str) -> Result<usize, String> { PeBuilder::add_extern_slot(self, name) }
    fn add_extern_slot_in(&mut self, name: &str, lib: Option<&str>) -> Result<usize, String> {
        PeBuilder::add_extern_slot_in(self, name, lib)
    }
    fn build(&self) -> Result<Vec<u8>, String> { PeBuilder::build(self) }
}

pub fn align_up(v: usize, a: usize) -> usize { (v + a - 1) / a * a }

fn put_u16(b: &mut [u8], p: usize, v: u16) { b[p..p + 2].copy_from_slice(&v.to_le_bytes()); }
fn put_u32(b: &mut [u8], p: usize, v: u32) { b[p..p + 4].copy_from_slice(&v.to_le_bytes()); }
fn put_u64(b: &mut [u8], p: usize, v: u64) { b[p..p + 8].copy_from_slice(&v.to_le_bytes()); }
fn put_u32_at(b: &mut [u8], p: usize, v: u32) { b[p..p + 4].copy_from_slice(&v.to_le_bytes()); }

fn write_section(
    out: &mut [u8], p: usize, name: &[u8; 8],
    vsize: usize, rva: usize, rawsize: usize, raw: usize, flags: u32,
) {
    out[p..p + 8].copy_from_slice(name);
    put_u32(out, p + 8, vsize as u32);
    put_u32(out, p + 12, rva as u32);
    put_u32(out, p + 16, rawsize as u32);
    put_u32(out, p + 20, raw as u32);
    put_u32(out, p + 36, flags);
}

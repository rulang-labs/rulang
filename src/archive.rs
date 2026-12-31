//! `ar` 静态归档（`.a`）解析与 ELF64 可重定位目标文件符号表读取。
//!
//! 这里只做“归档解析 + 符号索引”这一步（`ruc ar <file.a>`）；把目标文件里的
//! 段与重定位合并进可执行映像仍属于后续的静态链接工作。

pub struct Member {
    pub name: String,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Symbol {
    pub name: String,
    /// func / object / other
    pub kind: &'static str,
    /// false 表示未定义引用（st_shndx == 0）
    pub defined: bool,
}

fn be_u16(b: &[u8], p: usize) -> u16 {
    u16::from_le_bytes([b[p], b[p + 1]])
}
fn be_u32(b: &[u8], p: usize) -> u32 {
    u32::from_le_bytes([b[p], b[p + 1], b[p + 2], b[p + 3]])
}
fn be_u64(b: &[u8], p: usize) -> u64 {
    u64::from_le_bytes([b[p], b[p + 1], b[p + 2], b[p + 3], b[p + 4], b[p + 5], b[p + 6], b[p + 7]])
}

/// 解析 `!<arch>\n` 归档，返回普通成员（跳过符号索引与长文件名表）。
pub fn parse_ar(bytes: &[u8]) -> Result<Vec<Member>, String> {
    if bytes.len() < 8 || &bytes[0..8] != b"!<arch>\n" {
        return Err("not an ar archive (missing `!<arch>` magic)".to_string());
    }
    let mut out: Vec<Member> = Vec::new();
    let mut long_names: Vec<u8> = Vec::new();
    let mut pos = 8usize;
    while pos + 60 <= bytes.len() {
        let hdr = &bytes[pos..pos + 60];
        if &hdr[58..60] != b"`\n" {
            return Err(format!("malformed ar header at offset {}", pos));
        }
        let raw_name = String::from_utf8_lossy(&hdr[0..16]).trim().to_string();
        let size: usize = String::from_utf8_lossy(&hdr[48..58]).trim().parse()
            .map_err(|_| format!("invalid member size at offset {}", pos))?;
        let data_start = pos + 60;
        if data_start + size > bytes.len() {
            return Err("truncated ar member".to_string());
        }
        let data = &bytes[data_start..data_start + size];
        if raw_name == "//" {
            long_names = data.to_vec();
        } else if raw_name == "/" || raw_name == "/SYM64/" {
            // 归档符号索引，跳过
        } else if let Some(off) = raw_name.strip_prefix('/').and_then(|s| s.trim().parse::<usize>().ok()) {
            let mut end = off;
            while end < long_names.len() && long_names[end] != b'\n' && long_names[end] != b'/' {
                end += 1;
            }
            let name = String::from_utf8_lossy(&long_names[off..end]).to_string();
            out.push(Member { name, data: data.to_vec() });
        } else {
            let name = raw_name.trim_end_matches('/').to_string();
            if !name.is_empty() {
                out.push(Member { name, data: data.to_vec() });
            }
        }
        pos = data_start + size;
        if size % 2 == 1 {
            pos += 1;
        }
    }
    Ok(out)
}

/// 读取 ELF64 可重定位对象（ET_REL）中的全局符号。
pub fn elf_symbols(data: &[u8]) -> Result<Vec<Symbol>, String> {
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        return Err("not an ELF object".to_string());
    }
    if data[4] != 2 {
        return Err("only ELF64 objects are supported".to_string());
    }
    let e_shoff = be_u64(data, 0x28) as usize;
    let e_shentsize = be_u16(data, 0x3A) as usize;
    let e_shnum = be_u16(data, 0x3C) as usize;
    let mut symtab: Option<(usize, usize, usize, usize)> = None;
    for i in 0..e_shnum {
        let sh = e_shoff + i * e_shentsize;
        if sh + 64 > data.len() {
            break;
        }
        let sh_type = be_u32(data, sh + 4);
        if sh_type == 2 {
            // SHT_SYMTAB
            let sh_offset = be_u64(data, sh + 24) as usize;
            let sh_size = be_u64(data, sh + 32) as usize;
            let sh_link = be_u32(data, sh + 40) as usize;
            let sh_entsize = be_u64(data, sh + 56) as usize;
            symtab = Some((sh_offset, sh_size, sh_link, sh_entsize));
            break;
        }
    }
    let (sym_off, sym_size, str_idx, entsize) = match symtab {
        Some(s) => s,
        None => return Err("no .symtab in object".to_string()),
    };
    if entsize < 24 || str_idx >= e_shnum {
        return Err("invalid .symtab layout".to_string());
    }
    let str_sh = e_shoff + str_idx * e_shentsize;
    let str_off = be_u64(data, str_sh + 24) as usize;
    let str_size = be_u64(data, str_sh + 32) as usize;
    let strtab = &data[str_off..str_off + str_size];
    let mut out = Vec::new();
    let mut p = sym_off;
    while p + 24 <= sym_off + sym_size && p + 24 <= data.len() {
        let st_name = be_u32(data, p) as usize;
        let st_info = data[p + 4];
        let st_shndx = be_u16(data, p + 6);
        let bind = st_info >> 4;
        let kind = st_info & 0x0f;
        if bind == 0 && st_shndx != 0 {
            p += entsize;
            continue;
        }
        if bind == 0 {
            p += entsize;
            continue;
        }
        if st_name < strtab.len() {
            let mut end = st_name;
            while end < strtab.len() && strtab[end] != 0 {
                end += 1;
            }
            let name = String::from_utf8_lossy(&strtab[st_name..end]).to_string();
            if !name.is_empty() {
                let kind_str = match kind {
                    2 => "func",
                    1 => "object",
                    _ => "other",
                };
                out.push(Symbol { name, kind: kind_str, defined: st_shndx != 0 });
            }
        }
        p += entsize;
    }
    Ok(out)
}

/// 归档 → 每个成员的名字、大小与符号（非 ELF 成员返回空符号列表）。
pub fn archive_symbols(bytes: &[u8]) -> Result<Vec<(String, usize, Vec<Symbol>)>, String> {
    let members = parse_ar(bytes)?;
    let mut out = Vec::new();
    for m in members {
        let syms = elf_symbols(&m.data).unwrap_or_default();
        out.push((m.name, m.data.len(), syms));
    }
    Ok(out)
}

/// 在归档中查找某个符号是否被某个成员定义，返回成员名。
pub fn find_defined(bytes: &[u8], symbol: &str) -> Result<Option<String>, String> {
    for (name, _size, syms) in archive_symbols(bytes)? {
        if syms.iter().any(|s| s.name == symbol && s.defined) {
            return Ok(Some(name));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn long_name_archive() -> Vec<u8> {
        // 最小 ar：一个名叫 very_long_member_name.o 的成员（通过 `//` 长文件名表）
        let mut out = b"!<arch>\n".to_vec();
        let long = b"very_long_member_name.o/\n";
        out.extend_from_slice(format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", "//", 0, 0, 0, 0, long.len()).as_bytes());
        out.extend_from_slice(long);
        if long.len() % 2 == 1 {
            out.push(b'\n');
        }
        let data = b"hello";
        out.extend_from_slice(format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", "/0", 0, 0, 0, 0, data.len()).as_bytes());
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
        out
    }

    #[test]
    fn parse_long_name_member() {
        let members = parse_ar(&long_name_archive()).unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].name, "very_long_member_name.o");
        assert_eq!(members[0].data, b"hello");
    }

    #[test]
    fn reject_non_archive() {
        assert!(parse_ar(b"not an archive").is_err());
    }
}

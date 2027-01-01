//! 静态归档（`.a`）链接：把 ELF64 可重定位对象（ET_REL）的段并入原生映像，
//! 解析符号并应用 `R_X86_64_*` 重定位，再把外部函数地址直接写进 GOT 槽。

use std::collections::{HashMap, HashSet};

use crate::archive::parse_ar;
use crate::elf64::Elf64Builder;
use crate::target::Image;

const SHF_ALLOC: u64 = 2;
const SHF_EXECINSTR: u64 = 4;
const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const SHT_NOBITS: u32 = 8;
const SHN_ABS: usize = 0xfff1;

fn u16le(b: &[u8], p: usize) -> u16 {
    u16::from_le_bytes([b[p], b[p + 1]])
}
fn u32le(b: &[u8], p: usize) -> u32 {
    u32::from_le_bytes([b[p], b[p + 1], b[p + 2], b[p + 3]])
}
fn u64le(b: &[u8], p: usize) -> u64 {
    u64::from_le_bytes([
        b[p], b[p + 1], b[p + 2], b[p + 3], b[p + 4], b[p + 5], b[p + 6], b[p + 7],
    ])
}

struct Sec {
    data: Vec<u8>,
    alloc: bool,
    exec: bool,
    align: usize,
    addr: u64,
    placed: bool,
}

struct Sym {
    name: String,
    sec: usize,
    value: u64,
}

struct Reloc {
    sec: usize,
    offset: u64,
    sym: usize,
    rtype: u32,
    addend: i64,
}

struct Obj {
    name: String,
    secs: Vec<Sec>,
    syms: Vec<Sym>,
    rels: Vec<Reloc>,
}

fn cstr(tab: &[u8], off: usize) -> String {
    if off >= tab.len() {
        return String::new();
    }
    let mut end = off;
    while end < tab.len() && tab[end] != 0 {
        end += 1;
    }
    String::from_utf8_lossy(&tab[off..end]).to_string()
}

fn parse_object(name: &str, data: &[u8]) -> Result<Obj, String> {
    if data.len() < 64 || &data[0..4] != b"\x7fELF" || data[4] != 2 {
        return Err("not an ELF64 object".to_string());
    }
    let shoff = u64le(data, 0x28) as usize;
    let shentsize = u16le(data, 0x3A) as usize;
    let shnum = u16le(data, 0x3C) as usize;
    let shstrndx = u16le(data, 0x3E) as usize;
    if shoff + shnum * shentsize > data.len() {
        return Err("section headers out of range".to_string());
    }
    let shstr_off = u64le(data, shoff + shstrndx * shentsize + 24) as usize;
    let shstr_size = u64le(data, shoff + shstrndx * shentsize + 32) as usize;
    let shstr = &data[shstr_off..shstr_off + shstr_size];

    let mut secs = Vec::with_capacity(shnum);
    let mut symtab: Option<(usize, usize, usize, usize)> = None;
    let mut rela_sections: Vec<usize> = Vec::new();
    for i in 0..shnum {
        let sh = shoff + i * shentsize;
        let sh_type = u32le(data, sh + 4);
        let sh_flags = u64le(data, sh + 8);
        let sh_offset = u64le(data, sh + 24) as usize;
        let sh_size = u64le(data, sh + 32) as usize;
        let sh_link = u32le(data, sh + 40) as usize;
        let sh_info = u32le(data, sh + 44) as usize;
        let sh_align = u64le(data, sh + 48) as usize;
        let sh_entsize = u64le(data, sh + 56) as usize;
        let alloc = sh_flags & SHF_ALLOC != 0;
        let exec = sh_flags & SHF_EXECINSTR != 0;
        let mut bytes = Vec::new();
        if alloc && sh_type != SHT_NOBITS && sh_size > 0 && sh_offset + sh_size <= data.len() {
            bytes = data[sh_offset..sh_offset + sh_size].to_vec();
        } else if alloc && sh_type == SHT_NOBITS {
            bytes = vec![0u8; sh_size];
        }
        let _ = cstr(shstr, 0);
        secs.push(Sec {
            data: bytes,
            alloc,
            exec,
            align: sh_align.max(1),
            addr: 0,
            placed: false,
        });
        if sh_type == SHT_SYMTAB {
            symtab = Some((sh_offset, sh_size, sh_link, sh_entsize));
        }
        if sh_type == SHT_RELA {
            rela_sections.push(i);
            let _ = (sh_link, sh_info);
        }
    }
    let _ = SHT_PROGBITS;

    let (sym_off, sym_size, str_idx, entsize) = symtab.ok_or("object has no .symtab")?;
    let str_sh = shoff + str_idx * shentsize;
    let str_off = u64le(data, str_sh + 24) as usize;
    let str_size = u64le(data, str_sh + 32) as usize;
    let strtab = &data[str_off..str_off + str_size];
    let mut syms = Vec::new();
    let mut p = sym_off;
    while p + 24 <= sym_off + sym_size && p + 24 <= data.len() {
        let st_name = u32le(data, p) as usize;
        let st_shndx = u16le(data, p + 6) as usize;
        let st_value = u64le(data, p + 8);
        let sname = if st_name != 0 { cstr(strtab, st_name) } else { String::new() };
        syms.push(Sym { name: sname, sec: st_shndx, value: st_value });
        p += entsize.max(24);
    }

    let mut rels = Vec::new();
    for &si in &rela_sections {
        let sh = shoff + si * shentsize;
        let sh_offset = u64le(data, sh + 24) as usize;
        let sh_size = u64le(data, sh + 32) as usize;
        let sh_info = u32le(data, sh + 44) as usize;
        let sh_entsize = u64le(data, sh + 56) as usize;
        let mut rp = sh_offset;
        while rp + 24 <= sh_offset + sh_size && rp + 24 <= data.len() {
            let r_offset = u64le(data, rp);
            let r_info = u64le(data, rp + 8);
            let r_addend = i64::from_le_bytes(data[rp + 16..rp + 24].try_into().unwrap());
            rels.push(Reloc {
                sec: sh_info,
                offset: r_offset,
                sym: (r_info >> 32) as usize,
                rtype: (r_info & 0xffff_ffff) as u32,
                addend: r_addend,
            });
            rp += sh_entsize.max(24);
        }
    }

    Ok(Obj { name: name.to_string(), secs, syms, rels })
}

/// 把归档里定义外部符号的对象并入映像并回填 GOT 槽。
pub fn link_static(img: &mut Elf64Builder, archives: &[Vec<u8>]) -> Result<(), String> {
    img.materialize_bss();
    let mut objs: Vec<Obj> = Vec::new();
    for arc in archives {
        for member in parse_ar(arc)? {
            if let Ok(o) = parse_object(&member.name, &member.data) {
                objs.push(o);
            }
        }
    }
    if objs.is_empty() {
        return Err("no ELF64 relocatable objects found in static archive".to_string());
    }

    // 选对象：从外部符号出发，闭包收集提供它们的成员。
    let mut needed: HashSet<String> = img.externs.iter().map(|(n, _)| n.clone()).collect();
    let mut chosen = vec![false; objs.len()];
    let mut defined: HashSet<String> = HashSet::new();
    let mut changed = true;
    while changed {
        changed = false;
        let mut new_needed: Vec<String> = Vec::new();
        for (oi, obj) in objs.iter().enumerate() {
            if chosen[oi] {
                continue;
            }
            let provides = obj.syms.iter().any(|s| s.sec != 0 && !s.name.is_empty() && needed.contains(&s.name));
            if !provides {
                continue;
            }
            chosen[oi] = true;
            changed = true;
            for s in &obj.syms {
                if s.sec == 0 && !s.name.is_empty() && !defined.contains(&s.name) {
                    new_needed.push(s.name.clone());
                }
                if s.sec != 0 && !s.name.is_empty() {
                    defined.insert(s.name.clone());
                }
            }
        }
        for n in new_needed {
            needed.insert(n);
        }
    }
    for n in &needed {
        if !defined.contains(n) {
            return Err(format!("unresolved static symbol `{}`", n));
        }
    }

    // 布局：可执行段进 .text，其余可分配段进 .data。
    for (oi, obj) in objs.iter_mut().enumerate() {
        if !chosen[oi] {
            continue;
        }
        for sec in obj.secs.iter_mut() {
            if !sec.alloc {
                continue;
            }
            if sec.exec {
                let off = {
                    let t = img.text.len();
                    let a = sec.align.max(1);
                    (t + a - 1) / a * a
                };
                img.text.resize(off, 0);
                sec.addr = img.text_base() as u64 + off as u64;
                img.text.extend_from_slice(&sec.data);
            } else {
                let off = {
                    let d = img.data.len();
                    let a = sec.align.max(1);
                    (d + a - 1) / a * a
                };
                img.data.resize(off, 0);
                sec.addr = img.data_base() as u64 + off as u64;
                img.data.extend_from_slice(&sec.data);
            }
            sec.placed = true;
        }
    }

    // 全局符号地址表。
    let mut global: HashMap<String, u64> = HashMap::new();
    for (oi, obj) in objs.iter().enumerate() {
        if !chosen[oi] {
            continue;
        }
        for s in &obj.syms {
            if s.sec == 0 || s.name.is_empty() {
                continue;
            }
            let addr = if s.sec == SHN_ABS {
                s.value
            } else if s.sec < obj.secs.len() && obj.secs[s.sec].placed {
                obj.secs[s.sec].addr + s.value
            } else {
                continue;
            };
            global.entry(s.name.clone()).or_insert(addr);
        }
    }

    // 应用重定位。
    for (oi, obj) in objs.iter().enumerate() {
        if !chosen[oi] {
            continue;
        }
        for rel in &obj.rels {
            if rel.sec >= obj.secs.len() || !obj.secs[rel.sec].placed {
                continue;
            }
            let saddr = if rel.sym < obj.syms.len() {
                let s = &obj.syms[rel.sym];
                if s.sec == SHN_ABS {
                    s.value
                } else if s.sec == 0 {
                    match global.get(&s.name) {
                        Some(a) => *a,
                        None => return Err(format!("unresolved relocation symbol `{}` in `{}`", s.name, obj.name)),
                    }
                } else if s.sec < obj.secs.len() && obj.secs[s.sec].placed {
                    obj.secs[s.sec].addr + s.value
                } else {
                    return Err(format!("invalid symbol section in `{}`", obj.name));
                }
            } else {
                return Err(format!("relocation references unknown symbol index in `{}`", obj.name));
            };
            let paddr = obj.secs[rel.sec].addr + rel.offset;
            apply_reloc(img, paddr, saddr, rel.rtype, rel.addend)?;
        }
    }

    // 回填 GOT 槽：直接写入解析后的绝对地址。
    let externs: Vec<(String, usize)> = img.externs.clone();
    for (name, slot) in &externs {
        let addr = *global.get(name)
            .ok_or_else(|| format!("extern symbol `{}` not found in static archive", name))?;
        img.data[*slot..*slot + 8].copy_from_slice(&addr.to_le_bytes());
    }
    img.statically_linked = true;
    Ok(())
}

fn patch_at(img: &mut Elf64Builder, addr: u64, bytes: &[u8]) -> Result<(), String> {
    let dbase = img.data_base() as u64;
    let tbase = img.text_base() as u64;
    if addr >= dbase {
        let off = (addr - dbase) as usize;
        if off + bytes.len() > img.data.len() {
            return Err("relocation target outside .data".to_string());
        }
        img.data[off..off + bytes.len()].copy_from_slice(bytes);
    } else if addr >= tbase {
        let off = (addr - tbase) as usize;
        if off + bytes.len() > img.text.len() {
            return Err("relocation target outside .text".to_string());
        }
        img.text[off..off + bytes.len()].copy_from_slice(bytes);
    } else {
        return Err("relocation target outside image".to_string());
    }
    Ok(())
}

fn apply_reloc(img: &mut Elf64Builder, p: u64, s: u64, rtype: u32, addend: i64) -> Result<(), String> {
    let a = addend;
    match rtype {
        0 => Ok(()),
        1 => patch_at(img, p, &(s.wrapping_add(a as u64)).to_le_bytes()),
        2 | 4 => {
            let val = (s as i128) + (a as i128) - (p as i128);
            let v = i32::try_from(val).map_err(|_| "relocation out of range".to_string())?;
            patch_at(img, p, &v.to_le_bytes())
        }
        10 | 11 => {
            let val = (s as i128) + (a as i128);
            let v = u32::try_from(val).map_err(|_| "relocation out of range".to_string())?;
            patch_at(img, p, &v.to_le_bytes())
        }
        24 => {
            let val = (s as i128) + (a as i128) - (p as i128);
            patch_at(img, p, &(val as i64).to_le_bytes())
        }
        other => Err(format!("unsupported relocation type {}", other)),
    }
}

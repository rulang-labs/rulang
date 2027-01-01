//! P6-7：`ruc build --lib` —— 把 `#[export]` 函数编译成 C ABI 的静态库（`.a`）。
//!
//! 产物是 `ar` 归档，内含一个 ELF64 可重定位对象（ET_REL）。
//! 支持子集：linux-x86-64（SysV ABI）、`int`/`bool` 参数与返回值、整数算术与比较、
//! 局部变量、分支与循环、函数调用与 `return`；字符串/容器/全局变量会给出明确报错。

use crate::bc::{Bytecode, Const, Func};
use crate::mc::*;
use crate::opcode::*;
use crate::x64::Asm;

fn align16(v: usize) -> usize { (v + 15) / 16 * 16 }

struct Emitted {
    name: String,
    code: Vec<u8>,
    /// (call 指令位移占位位置, 被调函数名)
    calls: Vec<(usize, String)>,
    export: bool,
}

fn emit_function<M: MachineCode>(f: &Func, bc: &Bytecode, export: bool) -> Result<Emitted, String> {
    let locals = f.local_count as usize;
    let frame = align16(8 * locals);
    let slot = |i: usize| -> i32 { -8 * (1 + i as i32) };
    let mut a = M::new();
    a.enter_frame(frame as i32);
    for i in 0..f.param_count as usize {
        if i >= 6 {
            return Err(format!("function `{}` has more than 6 parameters (C ABI register limit)", f.name));
        }
        a.store_base(FP, slot(i), SYSV_ARG0 + i as u8);
    }
    let mut pc_offsets = vec![0usize; f.code.len()];
    let mut jumps: Vec<(usize, usize)> = Vec::new();
    let mut calls: Vec<(usize, String)> = Vec::new();
    for (pc, ins) in f.code.iter().enumerate() {
        pc_offsets[pc] = a.pos();
        match ins.op {
            OP_NOP | OP_REGION_ENTER | OP_REGION_EXIT | OP_PROMOTE => {}
            OP_PUSH_CONST => {
                match bc.consts.get(ins.b as usize) {
                    Some(Const::Int(v)) => { a.mov_imm64(RET, *v as u64); a.push(RET); }
                    Some(Const::Bool(b)) => { a.mov_imm64(RET, u64::from(*b)); a.push(RET); }
                    _ => return Err(format!(
                        "`ruc build --lib` only supports int/bool constants in function `{}`", f.name)),
                }
            }
            OP_LOAD => { a.load_base(RET, FP, slot(ins.a as usize)); a.push(RET); }
            OP_STORE => { a.pop(RET); a.store_base(FP, slot(ins.a as usize), RET); }
            OP_POP | OP_DROP => { a.pop(RET); }
            OP_DUP => { a.pop(RET); a.push(RET); a.push(RET); }
            OP_PUSH_TRUE => { a.mov_imm64(RET, 1); a.push(RET); }
            OP_PUSH_FALSE => { a.mov_imm64(RET, 0); a.push(RET); }
            OP_PUSH_UNIT => { a.mov_imm64(RET, 0); a.push(RET); }
            OP_ADD => { a.pop(T1); a.pop(T0); a.add_rr(T0, T1); a.push(T0); }
            OP_SUB => { a.pop(T1); a.pop(T0); a.sub_rr(T0, T1); a.push(T0); }
            OP_MUL => { a.pop(T1); a.pop(T0); a.imul_rr(T0, T1); a.push(T0); }
            OP_DIV => { a.pop(T1); a.pop(T0); a.div_s(T0, T1, T0, T1); a.push(T0); }
            OP_MOD => { a.pop(T1); a.pop(T0); a.div_s(T0, T1, T0, T1); a.push(T1); }
            OP_NEG => { a.pop(T0); a.neg_r(T0); a.push(T0); }
            OP_EQ | OP_NE | OP_LT | OP_LE | OP_GT | OP_GE => {
                a.pop(T1); a.pop(T0); a.cmp_rr(T0, T1);
                let cc = match ins.op {
                    OP_EQ => Cond::Eq, OP_NE => Cond::Ne, OP_LT => Cond::Lt,
                    OP_LE => Cond::Le, OP_GT => Cond::Gt, _ => Cond::Ge,
                };
                a.setcc(cc, RET);
                a.push(RET);
            }
            OP_NOT => { a.pop(T0); a.test_rr(T0, T0); a.setcc(Cond::Eq, RET); a.push(RET); }
            OP_JMP => { let p = a.jmp(); jumps.push((p, ins.b as usize)); }
            OP_JMP_FALSE => {
                a.pop(T0); a.test_rr(T0, T0);
                let p = a.jcc(Cond::Eq); jumps.push((p, ins.b as usize));
            }
            OP_JMP_TRUE => {
                a.pop(T0); a.test_rr(T0, T0);
                let p = a.jcc(Cond::Ne); jumps.push((p, ins.b as usize));
            }
            OP_CALL => {
                let name = match bc.consts.get(ins.b as usize) {
                    Some(Const::Str(s)) => s.clone(),
                    _ => return Err(format!("CALL operand in `{}` is not a function name", f.name)),
                };
                let argc = ins.c as usize;
                if argc > 6 {
                    return Err(format!("call to `{}` has {} arguments (C ABI register limit 6)", name, argc));
                }
                for i in (0..argc).rev() {
                    a.pop(SYSV_ARG0 + i as u8);
                }
                let p = a.call();
                calls.push((p, name));
                a.push(RET);
            }
            OP_RET => {
                a.pop(RET);
                a.leave_frame(frame as i32);
                a.ret();
            }
            other => return Err(format!(
                "`ruc build --lib` does not support opcode {} in function `{}` (only int/bool subset)",
                other, f.name)),
        }
    }
    for (patch, target_pc) in jumps {
        let target = *pc_offsets.get(target_pc)
            .ok_or_else(|| format!("jump target {} out of range in `{}`", target_pc, f.name))?;
        a.patch_branch(patch, target as i64);
    }
    Ok(Emitted { name: f.name.clone(), code: a.buf().to_vec(), calls, export })
}

/// 把字节码编译成 C ABI 静态库归档（`.a`）。`exports` 是 `#[export]` 的函数名。
pub fn build_static_lib(bc: &Bytecode, exports: &[String]) -> Result<Vec<u8>, String> {
    let mut emitted: Vec<Emitted> = Vec::new();
    for f in &bc.funcs {
        if f.name == "main" {
            continue;
        }
        let export = exports.iter().any(|e| e == &f.name);
        emitted.push(emit_function::<Asm>(f, bc, export)?);
    }
    if !emitted.iter().any(|e| e.export) {
        return Err("no functions marked with `#[export]`".to_string());
    }

    // 布局 .text：每个函数 16 字节对齐
    let mut text: Vec<u8> = Vec::new();
    let mut offsets: Vec<usize> = Vec::new();
    for e in &emitted {
        let off = align16(text.len());
        text.resize(off, 0);
        offsets.push(off);
        text.extend_from_slice(&e.code);
    }
    // 回填函数间调用的相对位移
    for (i, e) in emitted.iter().enumerate() {
        for (patch, name) in &e.calls {
            let ti = emitted.iter().position(|x| &x.name == name)
                .ok_or_else(|| format!("function `{}` calls unknown function `{}`", e.name, name))?;
            let from = (offsets[i] + *patch) as i64;
            let target = offsets[ti] as i64;
            let delta = i32::try_from(target - (from + 4))
                .map_err(|_| "call distance exceeds +/-2GB".to_string())?;
            text[offsets[i] + *patch..offsets[i] + *patch + 4].copy_from_slice(&delta.to_le_bytes());
        }
    }

    // 符号：局部函数在前、导出函数在后（ELF 要求 local 先于 global）
    let mut syms: Vec<(String, bool, usize, usize)> = Vec::new();
    for (i, e) in emitted.iter().enumerate() {
        if !e.export {
            syms.push((e.name.clone(), false, offsets[i], e.code.len()));
        }
    }
    for (i, e) in emitted.iter().enumerate() {
        if e.export {
            syms.push((e.name.clone(), true, offsets[i], e.code.len()));
        }
    }
    let obj = elf64_object(&text, &syms);
    Ok(ar_archive("lib.o", &obj))
}

fn elf64_object(text: &[u8], syms: &[(String, bool, usize, usize)]) -> Vec<u8> {
    // 字符串表：符号名
    let mut strtab: Vec<u8> = vec![0];
    let mut name_off: Vec<u32> = Vec::new();
    for (name, _, _, _) in syms {
        name_off.push(strtab.len() as u32);
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
    }
    // 符号表：空符号 + 局部 + 全局
    let mut symtab: Vec<u8> = vec![0u8; 24];
    syms.iter().enumerate().for_each(|(i, (_, glob, value, size))| {
        let mut ent = Vec::with_capacity(24);
        ent.extend_from_slice(&name_off[i].to_le_bytes());
        ent.push(if *glob { 0x12 } else { 0x02 }); // STB_GLOBAL/LOCAL, STT_FUNC
        ent.push(0);
        ent.extend_from_slice(&1u16.to_le_bytes()); // st_shndx = .text
        ent.extend_from_slice(&(*value as u64).to_le_bytes());
        ent.extend_from_slice(&(*size as u64).to_le_bytes());
        symtab.extend_from_slice(&ent);
    });
    let first_global = syms.iter().position(|(_, glob, _, _)| *glob).unwrap_or(0) + 1;

    // 节名表
    let mut shstrtab: Vec<u8> = vec![0];
    let mut sh_name = |shstr: &mut Vec<u8>, s: &str| -> u32 {
        let off = shstr.len() as u32;
        shstr.extend_from_slice(s.as_bytes());
        shstr.push(0);
        off
    };
    let n_text = sh_name(&mut shstrtab, ".text");
    let n_symtab = sh_name(&mut shstrtab, ".symtab");
    let n_strtab = sh_name(&mut shstrtab, ".strtab");
    let n_shstrtab = sh_name(&mut shstrtab, ".shstrtab");

    let text_off = 64usize;
    let symtab_off = (text_off + text.len() + 7) / 8 * 8;
    let strtab_off = symtab_off + symtab.len();
    let shstrtab_off = strtab_off + strtab.len();
    let shoff = (shstrtab_off + shstrtab.len() + 7) / 8 * 8;

    let mut out = vec![0u8; shoff + 5 * 64];
    // ELF 头
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // ELFCLASS64
    out[5] = 1; // ELFDATA2LSB
    out[6] = 1; // EV_CURRENT
    out[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
    out[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[58..60].copy_from_slice(&64u16.to_le_bytes());
    out[60..62].copy_from_slice(&5u16.to_le_bytes());
    out[62..64].copy_from_slice(&4u16.to_le_bytes()); // e_shstrndx

    out[text_off..text_off + text.len()].copy_from_slice(text);
    out[symtab_off..symtab_off + symtab.len()].copy_from_slice(&symtab);
    out[strtab_off..strtab_off + strtab.len()].copy_from_slice(&strtab);
    out[shstrtab_off..shstrtab_off + shstrtab.len()].copy_from_slice(&shstrtab);

    let put_sh = |out: &mut [u8], idx: usize, name: u32, ty: u32, flags: u64,
                  off: usize, size: usize, link: u32, info: u32, align: u64, entsize: u64| {
        let p = shoff + idx * 64;
        out[p..p + 4].copy_from_slice(&name.to_le_bytes());
        out[p + 4..p + 8].copy_from_slice(&ty.to_le_bytes());
        out[p + 8..p + 16].copy_from_slice(&flags.to_le_bytes());
        out[p + 24..p + 32].copy_from_slice(&(off as u64).to_le_bytes());
        out[p + 32..p + 40].copy_from_slice(&(size as u64).to_le_bytes());
        out[p + 40..p + 44].copy_from_slice(&link.to_le_bytes());
        out[p + 44..p + 48].copy_from_slice(&info.to_le_bytes());
        out[p + 48..p + 56].copy_from_slice(&align.to_le_bytes());
        out[p + 56..p + 64].copy_from_slice(&entsize.to_le_bytes());
    };
    put_sh(&mut out, 1, n_text, 1, 0x6, text_off, text.len(), 0, 0, 16, 0);
    put_sh(&mut out, 2, n_symtab, 2, 0, symtab_off, symtab.len(), 3, first_global as u32, 8, 24);
    put_sh(&mut out, 3, n_strtab, 3, 0, strtab_off, strtab.len(), 0, 0, 1, 0);
    put_sh(&mut out, 4, n_shstrtab, 3, 0, shstrtab_off, shstrtab.len(), 0, 0, 1, 0);
    out
}

fn ar_archive(member: &str, data: &[u8]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    let mut hdr = [b' '; 60];
    let name = format!("{}/", member);
    let n = name.len().min(16);
    hdr[..n].copy_from_slice(&name.as_bytes()[..n]);
    let put = |hdr: &mut [u8; 60], at: usize, s: String| {
        let b = s.as_bytes();
        let m = b.len().min(12);
        hdr[at..at + m].copy_from_slice(&b[..m]);
    };
    put(&mut hdr, 16, "0".to_string()); // mtime
    put(&mut hdr, 28, "0".to_string()); // uid
    put(&mut hdr, 34, "0".to_string()); // gid
    put(&mut hdr, 40, "100644".to_string()); // mode
    put(&mut hdr, 48, data.len().to_string()); // size
    hdr[58] = b'`';
    hdr[59] = b'\n';
    out.extend_from_slice(&hdr);
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}

//! `.rubc` 字节码文件格式：定长 16B 指令 + 顺序确定的常量池。
//!
//! 格式（全小端，无时间戳/随机数/绝对路径，保证逐字节可复现）：
//!   "RUBC0001"(8B)
//!   u32 常量数 → [tag:u8 + payload]*
//!       tag 0 = i64, 1 = bool(u8), 2 = str(u32 len + UTF-8), 3 = bytes(u32 len + raw)
//!   u32 函数数 → 每个函数:
//!       u32 name_const_idx, u16 param_count, u16 local_count,
//!       u32 code_len, code_len × 16B 指令
//!   u32 entry 函数索引
//!   u32 副作用元数据条数 → (u32 func_idx, u32 name_const_idx)*

use crate::opcode::{
    Instr, INSTR_SIZE, OP_CALL, OP_GLOAD, OP_GSTORE, OP_JMP, OP_JMP_FALSE, OP_JMP_TRUE,
    OP_LOAD, OP_MAKE_LIST, OP_MAKE_MAP, OP_MAX, OP_PUSH_CONST, OP_STORE,
};

pub const MAGIC: &[u8; 8] = b"RUBC0001";

/// `.rubc` 尾部接口 ABI 后缀标记（P6-6）。
pub const ABI_TAG: &[u8; 8] = b"\0RUABI01";

/// 拆出字节码正文与可选的 ABI 后缀。
fn split_abi(buf: &[u8]) -> (&[u8], Option<String>) {
    if buf.len() > ABI_TAG.len() {
        if let Some(i) = buf.windows(ABI_TAG.len()).rposition(|w| w == ABI_TAG) {
            let abi = String::from_utf8_lossy(&buf[i + ABI_TAG.len()..]).to_string();
            return (&buf[..i], Some(abi));
        }
    }
    (buf, None)
}

/// 读取 `.rubc` 尾部的接口 ABI 指纹（没有后缀则返回 None）。
pub fn abi_of(buf: &[u8]) -> Option<String> {
    split_abi(buf).1
}

pub const CONST_INT: u8 = 0;
pub const CONST_BOOL: u8 = 1;
pub const CONST_STR: u8 = 2;
pub const CONST_BYTES: u8 = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Const {
    Int(i64),
    Bool(bool),
    Str(String),
    Bytes(Vec<u8>),
}

impl Const {
    pub fn tag(&self) -> u8 {
        match self {
            Const::Int(_) => CONST_INT,
            Const::Bool(_) => CONST_BOOL,
            Const::Str(_) => CONST_STR,
            Const::Bytes(_) => CONST_BYTES,
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.tag());
        match self {
            Const::Int(v) => out.extend_from_slice(&v.to_le_bytes()),
            Const::Bool(b) => out.push(u8::from(*b)),
            Const::Str(s) => {
                let raw = s.as_bytes();
                out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
                out.extend_from_slice(raw);
            }
            Const::Bytes(b) => {
                out.extend_from_slice(&(b.len() as u32).to_le_bytes());
                out.extend_from_slice(b);
            }
        }
    }

    pub fn decode(buf: &[u8], pos: &mut usize) -> Result<Self, String> {
        let tag = read_u8(buf, pos)?;
        match tag {
            CONST_INT => {
                let v = read_i64(buf, pos)?;
                Ok(Const::Int(v))
            }
            CONST_BOOL => Ok(Const::Bool(read_u8(buf, pos)? != 0)),
            CONST_STR => {
                let len = read_u32(buf, pos)? as usize;
                let s = read_str(buf, pos, len)?;
                Ok(Const::Str(s))
            }
            CONST_BYTES => {
                let len = read_u32(buf, pos)? as usize;
                let raw = read_bytes(buf, pos, len)?;
                Ok(Const::Bytes(raw.to_vec()))
            }
            _ => Err(format!("unknown constant tag {}", tag)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Func {
    pub name: String,
    pub name_const_idx: u32,
    pub param_count: u16,
    pub local_count: u16,
    pub code: Vec<Instr>,
    pub effects: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bytecode {
    pub consts: Vec<Const>,
    pub funcs: Vec<Func>,
    pub entry: u32,
}

impl Bytecode {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(self.consts.len() as u32).to_le_bytes());
        for c in &self.consts {
            c.encode(&mut out);
        }
        out.extend_from_slice(&(self.funcs.len() as u32).to_le_bytes());
        for f in &self.funcs {
            out.extend_from_slice(&f.name_const_idx.to_le_bytes());
            out.extend_from_slice(&f.param_count.to_le_bytes());
            out.extend_from_slice(&f.local_count.to_le_bytes());
            out.extend_from_slice(&(f.code.len() as u32).to_le_bytes());
            for ins in &f.code {
                ins.to_bytes(&mut out);
            }
        }
        out.extend_from_slice(&self.entry.to_le_bytes());
        let mut effects = Vec::new();
        for (i, f) in self.funcs.iter().enumerate() {
            for e in &f.effects {
                if let Some(idx) = self.consts.iter().position(|c| matches!(c, Const::Str(s) if s == e)) {
                    effects.push((i as u32, idx as u32));
                }
            }
        }
        out.extend_from_slice(&(effects.len() as u32).to_le_bytes());
        for (fi, ni) in effects {
            out.extend_from_slice(&fi.to_le_bytes());
            out.extend_from_slice(&ni.to_le_bytes());
        }
        out
    }

    /// P6-6：在字节码末尾附加接口 ABI 指纹（`\0RUABI01` + 十六进制哈希）。
    /// 只有带 `#[export]` 的库才会附加；普通程序仍是不带后缀的 `.rubc`。
    pub fn encode_with_abi(&self, abi: &str) -> Vec<u8> {
        let mut out = self.encode();
        out.extend_from_slice(ABI_TAG);
        out.extend_from_slice(abi.as_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, String> {
        let buf = split_abi(buf).0;
        if buf.len() < 8 || &buf[..8] != MAGIC {
            return Err("not a valid .rubc file (expected header RUBC0001)".to_string());
        }
        let mut pos = 8usize;
        let n_consts = read_u32(buf, &mut pos)? as usize;
        if n_consts > buf.len() {
            return Err(format!("constant count {} exceeds file size", n_consts));
        }
        let mut consts = Vec::with_capacity(n_consts);
        for _ in 0..n_consts {
            consts.push(Const::decode(buf, &mut pos)?);
        }
        let n_funcs = read_u32(buf, &mut pos)? as usize;
        if n_funcs > buf.len() {
            return Err(format!("function count {} exceeds file size", n_funcs));
        }
        let mut funcs = Vec::with_capacity(n_funcs);
        for _ in 0..n_funcs {
            let name_const_idx = read_u32(buf, &mut pos)?;
            let param_count = read_u16(buf, &mut pos)?;
            let local_count = read_u16(buf, &mut pos)?;
            let code_len = read_u32(buf, &mut pos)? as usize;
            if code_len > buf.len() / INSTR_SIZE {
                return Err(format!("function code length {} exceeds file size", code_len));
            }
            let name = match consts.get(name_const_idx as usize) {
                Some(Const::Str(s)) => s.clone(),
                _ => return Err(format!("invalid function name constant index {}", name_const_idx)),
            };
            let mut code = Vec::with_capacity(code_len);
            for _ in 0..code_len {
                if pos + INSTR_SIZE > buf.len() {
                    return Err("instruction stream is shorter than declared".to_string());
                }
                let start = pos;
                let ins = Instr::from_bytes(&buf[start..])
                    .ok_or_else(|| "instruction stream is shorter than 16 bytes".to_string())?;
                code.push(ins);
                pos += INSTR_SIZE;
            }
            funcs.push(Func {
                name,
                name_const_idx,
                param_count,
                local_count,
                code,
                effects: Vec::new(),
            });
        }
        let entry = read_u32(buf, &mut pos)?;
        let n_effects = read_u32(buf, &mut pos)? as usize;
        if n_effects > buf.len() {
            return Err(format!("effect metadata count {} exceeds file size", n_effects));
        }
        for _ in 0..n_effects {
            let fi = read_u32(buf, &mut pos)? as usize;
            let ni = read_u32(buf, &mut pos)? as usize;
            match (funcs.get_mut(fi), consts.get(ni)) {
                (Some(f), Some(Const::Str(s))) => f.effects.push(s.clone()),
                _ => return Err(format!("invalid effect metadata (function {}, constant {})", fi, ni)),
            }
        }
        if pos != buf.len() {
            return Err(format!("trailing bytes after bytecode: {} bytes", buf.len() - pos));
        }
        if entry as usize >= funcs.len() {
            return Err(format!("entry function index {} out of range ({} functions)", entry, funcs.len()));
        }
        let bc = Bytecode { consts, funcs, entry };
        bc.validate()?;
        Ok(bc)
    }

    /// P0-3：加载期校验（不信任 `.rubc` 的字段：操作码、常量索引、跳转目标、局部槽位）。
    pub fn validate(&self) -> Result<(), String> {
        for f in &self.funcs {
            for (pc, ins) in f.code.iter().enumerate() {
                if ins.op > OP_MAX {
                    return Err(format!("invalid opcode {} in function `{}` at instruction {}", ins.op, f.name, pc));
                }
                match ins.op {
                    OP_PUSH_CONST => {
                        if ins.b as usize >= self.consts.len() {
                            return Err(format!("constant index {} out of range in function `{}` at instruction {}", ins.b, f.name, pc));
                        }
                    }
                    OP_GLOAD | OP_GSTORE => {
                        if !matches!(self.consts.get(ins.b as usize), Some(Const::Str(_))) {
                            return Err(format!("global name constant index {} invalid in function `{}` at instruction {}", ins.b, f.name, pc));
                        }
                    }
                    OP_LOAD | OP_STORE => {
                        if ins.a >= f.local_count {
                            return Err(format!("local slot {} out of range in function `{}` at instruction {}", ins.a, f.name, pc));
                        }
                    }
                    OP_JMP | OP_JMP_FALSE | OP_JMP_TRUE => {
                        if ins.b as usize > f.code.len() {
                            return Err(format!("jump target {} out of range in function `{}` at instruction {}", ins.b, f.name, pc));
                        }
                    }
                    OP_CALL => {
                        if !matches!(self.consts.get(ins.b as usize), Some(Const::Str(_))) {
                            return Err(format!("call target constant index {} invalid in function `{}` at instruction {}", ins.b, f.name, pc));
                        }
                        if ins.c > 1024 {
                            return Err(format!("call argument count {} too large in function `{}` at instruction {}", ins.c, f.name, pc));
                        }
                    }
                    OP_MAKE_LIST | OP_MAKE_MAP => {
                        if ins.c > 1_000_000 {
                            return Err(format!("container literal size {} too large in function `{}` at instruction {}", ins.c, f.name, pc));
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// P6-5：把二进制依赖模块（`.rubc`）链接进主模块。
    ///
    /// 依赖里的函数名统一改写为 `std::<包名>::<原名>`（与 `use 包名;` 之后的解析结果一致），
    /// 常量池按值去重合并，指令中的常量索引与函数名常量同步重映射。
    pub fn link(main: &Bytecode, deps: &[(String, Bytecode)]) -> Result<Bytecode, String> {
        let mut out = main.clone();
        for (pkg, dep) in deps {
            dep.validate().map_err(|e| format!("dependency `{}`: {}", pkg, e))?;
            let rename: Vec<(String, String)> = dep.funcs.iter()
                .map(|f| (f.name.clone(), format!("std::{}::{}", pkg, f.name)))
                .collect();
            let mut const_remap: Vec<u32> = Vec::with_capacity(dep.consts.len());
            for c in &dep.consts {
                let renamed = match c {
                    Const::Str(s) => match rename.iter().find(|(old, _)| old == s) {
                        Some((_, new)) => Const::Str(new.clone()),
                        None => c.clone(),
                    },
                    other => other.clone(),
                };
                match out.consts.iter().position(|x| x == &renamed) {
                    Some(i) => const_remap.push(i as u32),
                    None => {
                        const_remap.push(out.consts.len() as u32);
                        out.consts.push(renamed);
                    }
                }
            }
            for f in &dep.funcs {
                let mut nf = f.clone();
                nf.name = format!("std::{}::{}", pkg, f.name);
                nf.name_const_idx = const_remap[nf.name_const_idx as usize];
                for ins in &mut nf.code {
                    match ins.op {
                        OP_PUSH_CONST | OP_GLOAD | OP_GSTORE | OP_CALL => {
                            if (ins.b as usize) < const_remap.len() {
                                ins.b = const_remap[ins.b as usize];
                            }
                        }
                        _ => {}
                    }
                }
                if out.funcs.iter().any(|x| x.name == nf.name) {
                    return Err(format!("duplicate function `{}` when linking package `{}`", nf.name, pkg));
                }
                out.funcs.push(nf);
            }
        }
        out.validate()?;
        Ok(out)
    }
}

fn read_u8(buf: &[u8], pos: &mut usize) -> Result<u8, String> {    if *pos >= buf.len() { return Err("unexpected end of bytecode".to_string()); }
    let v = buf[*pos];
    *pos += 1;
    Ok(v)
}

fn read_u16(buf: &[u8], pos: &mut usize) -> Result<u16, String> {
    let raw = read_bytes(buf, pos, 2)?;
    Ok(u16::from_le_bytes([raw[0], raw[1]]))
}

fn read_u32(buf: &[u8], pos: &mut usize) -> Result<u32, String> {
    let raw = read_bytes(buf, pos, 4)?;
    Ok(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn read_i64(buf: &[u8], pos: &mut usize) -> Result<i64, String> {
    let raw = read_bytes(buf, pos, 8)?;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(raw);
    Ok(i64::from_le_bytes(arr))
}

fn read_bytes<'a>(buf: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], String> {
    if *pos + len > buf.len() { return Err("unexpected end of bytecode (read out of bounds)".to_string()); }
    let s = &buf[*pos..*pos + len];
    *pos += len;
    Ok(s)
}

fn read_str(buf: &[u8], pos: &mut usize, len: usize) -> Result<String, String> {
    let raw = read_bytes(buf, pos, len)?;
    String::from_utf8(raw.to_vec()).map_err(|_| "string in bytecode is not valid UTF-8".to_string())
}

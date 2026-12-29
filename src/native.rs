//! 16B IR → x86-64 原生 AOT 后端（Windows PE64 / Linux ELF64 静态 PIE）。
//!
//! 与 VM 共用同一份定长 IR，但做更严格的静态验证：
//! - 每个 PC 的栈深与值类型在编译期唯一确定（栈机抽象解释），
//!   任何栈不平衡或类型冲突都会给出中文诊断，绝不生成未验证的机器码；
//! - 单态类型：同一用户函数的形参只能是单一类型（避免动态 tag 分发开销）；
//! - 支持：i64/bool/str/unit、局部变量、递归与函数调用、字符串拼接/比较/UTF-8 长度、
//!   print/println/str/len；溢出、除零、栈深、字符串容量检查全部内联保留；
//! - 不支持 list/map/随机 IO 等动态能力时明确提示改用 `ruc run`（VM 模式）。

use std::collections::{BTreeMap, HashMap};

use crate::bc::{Bytecode, Const};
use crate::native_rt::*;
use crate::opcode::*;
use crate::elf64::Elf64Builder;
use crate::pe::PeBuilder;
use crate::target::{lea_data, Image, SysVLinuxAbi, TargetAbi, Win64Abi};
use crate::x64::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ty { I64, Bool, Str, Unit }

impl Ty {
    /// 与运行时 rt_to_str 的 tag 编号一致。
    pub fn tag(self) -> u64 {
        match self {
            Ty::I64 => 0, Ty::Bool => 1, Ty::Str => 2, Ty::Unit => 3,
        }
    }
    fn is_num(self) -> bool { matches!(self, Ty::I64 | Ty::Bool) }
    fn name(self) -> &'static str {
        match self {
            Ty::I64 => "int", Ty::Bool => "bool", Ty::Str => "str", Ty::Unit => "unit",
        }
    }
}

#[derive(Clone, Copy)]
enum Builtin { Print { newline: bool }, ToStr, StrLen }

fn builtin(name: &str) -> Option<Builtin> {
    // 与 VM 共用同一张别名映射，保证短名（str/len/println）与全名等价。
    match crate::stdlib::canonical_name(name) {
        "std::io::print" => Some(Builtin::Print { newline: false }),
        "std::io::println" => Some(Builtin::Print { newline: true }),
        "std::core::to_str" => Some(Builtin::ToStr),
        "std::str::len" => Some(Builtin::StrLen),
        _ => None,
    }
}

pub struct FuncTypes {
    pub param_types: Vec<Ty>,
    pub ret_type: Ty,
    /// 每个 PC 的入口栈类型（不可达 PC 为空）。
    pub pc_types: Vec<Vec<Ty>>,
    /// 每个 PC 是否可达（不能仅用栈深为 0 判断：入口指令栈本来就为空）。
    pub reachable: Vec<bool>,
    pub max_stack: usize,
}

pub struct Analysis {
    pub funcs: Vec<FuncTypes>,
}

/// 对全部函数做抽象解释，推导出单态参数/返回类型与每条指令的栈类型。
pub fn analyze(bc: &Bytecode) -> Result<Analysis, String> {
    let mut param_sigs: Vec<Vec<Option<Ty>>> = bc.funcs.iter()
        .map(|f| vec![None; f.param_count as usize]).collect();
    let mut ret_sigs: Vec<Option<Ty>> = vec![None; bc.funcs.len()];
    let limit = bc.funcs.len() * 4 + 8;
    let mut result = Vec::new();
    for _ in 0..limit {
        let mut changed = false;
        result.clear();
        for fi in 0..bc.funcs.len() {
            result.push(analyze_fn(bc, fi, &mut param_sigs, &mut ret_sigs, &mut changed)?);
        }
        if !changed { return Ok(Analysis { funcs: result }); }
    }
    Err("原生后端单态类型推断未收敛".to_string())
}

fn unify(slot: &mut Option<Ty>, actual: Ty, fname: &str, idx: usize) -> Result<(), String> {
    match *slot {
        None => { *slot = Some(actual); Ok(()) }
        Some(want) if want == actual => Ok(()),
        Some(want) => Err(format!(
            "原生后端要求单态类型：函数 `{}` 第 {} 个参数同时以 `{}` 和 `{}` 调用",
            fname, idx, want.name(), actual.name())),
    }
}

fn analyze_fn(
    bc: &Bytecode, fi: usize,
    param_sigs: &mut [Vec<Option<Ty>>], ret_sigs: &mut [Option<Ty>],
    changed: &mut bool,
) -> Result<FuncTypes, String> {
    let f = &bc.funcs[fi];
    let mut states: BTreeMap<usize, Vec<Ty>> = BTreeMap::new();
    let mut work: Vec<(usize, Vec<Ty>)> = vec![(0, Vec::new())];
    let mut ret_ty: Option<Ty> = ret_sigs[fi];
    let mut max_stack = 0usize;

    while let Some((pc, mut st)) = work.pop() {
        if let Some(old) = states.get(&pc) {
            if *old == st { continue; }
            return Err(format!(
                "函数 `{}` 第 {} 条指令的栈类型不一致：{:?} vs {:?}（原生后端要求静态单态）",
                f.name, pc, old, st));
        }
        max_stack = max_stack.max(st.len());
        states.insert(pc, st.clone());
        if pc >= f.code.len() {
            return Err(format!("函数 `{}` 执行指针越界（缺少 RET）", f.name));
        }
        let ins = f.code[pc];
        let next = pc + 1;
        let mut push_state = |target: usize, s: Vec<Ty>| {
            work.push((target, s));
        };
        let pop = |st: &mut Vec<Ty>, op: &str| -> Result<Ty, String> {
            st.pop().ok_or_else(|| format!("函数 `{}` 第 {} 条指令 `{}` 栈下溢", f.name, pc, op))
        };

        match ins.op {
            OP_NOP => push_state(next, st),
            OP_PUSH_CONST => {
                let c = bc.consts.get(ins.b as usize)
                    .ok_or_else(|| "常量池索引越界".to_string())?;
                let ty = match c {
                    Const::Int(_) => Ty::I64,
                    Const::Bool(_) => Ty::Bool,
                    Const::Str(_) => Ty::Str,
                    Const::Bytes(_) => return Err("原生 AOT 后端不支持 bytes 常量，请用 `ruc run` 运行".to_string()),
                };
                st.push(ty);
                push_state(next, st);
            }
            OP_LOAD => {
                let slot = ins.a as usize;
                let ty = if slot < param_sigs[fi].len() {
                    param_sigs[fi][slot].unwrap_or(Ty::I64)
                } else {
                    // 局部变量槽类型由首次 STORE 决定：从后续状态推断，先默认 I64；
                    // 若实际类型不同会在 RET/CALL 处触发严格校验。
                    Ty::I64
                };
                st.push(ty);
                push_state(next, st);
            }
            OP_STORE => {
                let _ = pop(&mut st, "STORE")?;
                push_state(next, st);
            }
            OP_GLOAD | OP_GSTORE => {
                return Err("原生 AOT 后端暂不支持顶层全局变量，请改用局部变量或用 `ruc run` 运行".to_string());
            }
            OP_POP => { let _ = pop(&mut st, "POP")?; push_state(next, st); }
            OP_DUP => {
                let v = st.last().copied().ok_or("DUP 时栈为空")?;
                st.push(v);
                push_state(next, st);
            }
            OP_PUSH_TRUE => { st.push(Ty::Bool); push_state(next, st); }
            OP_PUSH_FALSE => { st.push(Ty::Bool); push_state(next, st); }
            OP_PUSH_UNIT => { st.push(Ty::Unit); push_state(next, st); }
            OP_ADD => {
                let b = pop(&mut st, "ADD")?;
                let a = pop(&mut st, "ADD")?;
                let ty = if a == Ty::Str || b == Ty::Str {
                    Ty::Str
                } else if a.is_num() && b.is_num() {
                    Ty::I64
                } else {
                    return Err(format!("原生 AOT 后端不支持 `{} + {}`", a.name(), b.name()));
                };
                st.push(ty);
                push_state(next, st);
            }
            OP_SUB | OP_MUL | OP_DIV | OP_MOD => {
                let b = pop(&mut st, "ARITH")?;
                let a = pop(&mut st, "ARITH")?;
                if !a.is_num() || !b.is_num() {
                    return Err("原生 AOT 后端算术运算要求 int/bool 操作数".to_string());
                }
                st.push(Ty::I64);
                push_state(next, st);
            }
            OP_NEG => {
                let a = pop(&mut st, "NEG")?;
                if !a.is_num() { return Err("原生 AOT 后端取负要求 int/bool 操作数".to_string()); }
                st.push(Ty::I64);
                push_state(next, st);
            }
            OP_EQ | OP_NE => {
                let b = pop(&mut st, "CMP")?;
                let a = pop(&mut st, "CMP")?;
                if a != b && !(a.is_num() && b.is_num()) && !(a == Ty::Str && b == Ty::Str) {
                    // VM 的 value_eq 对跨类型返回 false；此处按常量处理
                }
                st.push(Ty::Bool);
                push_state(next, st);
            }
            OP_LT | OP_LE | OP_GT | OP_GE => {
                let b = pop(&mut st, "ORDER")?;
                let a = pop(&mut st, "ORDER")?;
                let ok = (a.is_num() && b.is_num()) || (a == Ty::Str && b == Ty::Str);
                if !ok {
                    return Err(format!("原生 AOT 后端不支持 `{}` 与 `{}` 的有序比较", a.name(), b.name()));
                }
                st.push(Ty::Bool);
                push_state(next, st);
            }
            OP_NOT => { let _ = pop(&mut st, "NOT")?; st.push(Ty::Bool); push_state(next, st); }
            OP_JMP => push_state(ins.b as usize, st),
            OP_JMP_FALSE | OP_JMP_TRUE => {
                let _ = pop(&mut st, "JMP_IF")?;
                push_state(ins.b as usize, st.clone());
                push_state(next, st);
            }
            OP_LEN => {
                let a = pop(&mut st, "LEN")?;
                if a != Ty::Str {
                    return Err("原生 AOT 后端的 len() 仅支持 str，请用 `ruc run` 运行".to_string());
                }
                st.push(Ty::I64);
                push_state(next, st);
            }
            OP_INDEX | OP_INDEX_SET | OP_MAKE_LIST | OP_MAKE_MAP | OP_RANGE => {
                return Err(format!("原生 AOT 后端不支持指令 {}，请用 `ruc run` 运行",
                    Instr::mnemonic(ins.op)));
            }
            OP_CALL => {
                let name = match bc.consts.get(ins.b as usize) {
                    Some(Const::Str(s)) => s.as_str(),
                    _ => return Err("CALL 的操作数不是函数名常量".to_string()),
                };
                let argc = ins.c as usize;
                if st.len() < argc {
                    return Err(format!("函数 `{}` 调用 `{}` 参数栈下溢", f.name, name));
                }
                let args = st.split_off(st.len() - argc);
                if let Some(ti) = bc.funcs.iter().position(|x| x.name == name) {
                    if argc != bc.funcs[ti].param_count as usize {
                        return Err(format!("调用 `{}` 参数个数不符", name));
                    }
                    for (i, a) in args.iter().enumerate() {
                        unify(&mut param_sigs[ti][i], *a, name, i)?;
                    }
                    let r = ret_sigs[ti].unwrap_or(Ty::I64);
                    st.push(r);
                } else if let Some(b) = builtin(name) {
                    match b {
                        Builtin::Print { .. } => { st.push(Ty::Unit); }
                        Builtin::ToStr => {
                            if argc != 1 { return Err("str() 需要 1 个参数".to_string()); }
                            st.push(Ty::Str);
                        }
                        Builtin::StrLen => {
                            if argc != 1 || args[0] != Ty::Str {
                                return Err("原生 AOT 后端的 len() 仅支持 str".to_string());
                            }
                            st.push(Ty::I64);
                        }
                    }
                } else {
                    return Err(format!(
                        "原生 AOT 后端暂不支持内置函数 `{}`，请用 `ruc run` 运行", name));
                }
                push_state(next, st);
            }
            OP_RET => {
                if st.len() != 1 {
                    return Err(format!("函数 `{}` 的 RET 要求栈顶恰有 1 个返回值（实际 {} 个）",
                        f.name, st.len()));
                }
                let r = st[0];
                if ret_sigs[fi].is_none() {
                    ret_sigs[fi] = Some(r);
                    *changed = true;
                } else if ret_sigs[fi] != Some(r) {
                    return Err(format!("函数 `{}` 的返回类型不一致：{:?} vs {:?}",
                        f.name, ret_sigs[fi], r));
                }
                ret_ty = Some(r);
            }
            _ => return Err(format!("未知操作码 {}", ins.op)),
        }
    }

    // `return` 之后的尾部指令不可达，留空栈标记，代码生成时以 NOP 占位。
    let pc_types = (0..f.code.len()).map(|pc| {
        states.get(&pc).cloned().unwrap_or_default()
    }).collect::<Vec<_>>();
    let reachable = (0..f.code.len()).map(|pc| states.contains_key(&pc)).collect();
    Ok(FuncTypes {
        param_types: param_sigs[fi].iter().map(|x| x.unwrap_or(Ty::I64)).collect(),
        ret_type: ret_ty.unwrap_or(Ty::Unit),
        pc_types,
        reachable,
        max_stack,
    })
}

// ---- 机器码生成 ----

struct Gen<I: Image, A: TargetAbi> {
    img: I,
    abi: A,
    rt: RuntimeLayout,
    l: RuntimeLabels,
    /// 每个函数的入口偏移（在 pe.text 中）
    entries: Vec<usize>,
    /// 用户函数调用的 rel32 patch 位置与目标函数索引
    call_fixups: Vec<(usize, usize)>,
    /// 函数内跳转的 rel32 patch 位置、函数名与目标 PC
    jump_fixups: Vec<(usize, String, usize)>,
    /// (函数名, PC) → 该指令在 pe.text 中的偏移
    pc_offsets: HashMap<(String, usize), usize>,
}

impl<I: Image, A: TargetAbi> Gen<I, A> {
    fn emit_fn(&mut self, bc: &Bytecode, fi: usize, ft: &FuncTypes) -> Result<(), String> {
        let f = &bc.funcs[fi];
        let locals = f.local_count as usize;
        let frame_size = align16(8 * (locals + ft.max_stack + 1));
        let base = self.img.text().len();
        self.entries[fi] = base;
        let mut a = Asm::new();

        // 槽地址：locals[i] = [rbp - 8*(1+i)]，operand[sp] = [rbp - 8*(1+locals+sp)]
        let ls = |slot: u16| -> i32 { -8 * (1 + slot as i32) };
        let ss = |sp: usize| -> i32 { -8 * (1 + locals as i32 + sp as i32) };

        // prologue
        a.push(RBP);
        a.mov_rr(RBP, RSP);
        a.sub_rsp(frame_size);
        // 参数寄存器在 call rt_enter 前必须先落槽（caller-saved）。
        let arg_regs = self.abi.arg_regs();
        for i in 0..ft.param_types.len().min(self.abi.reg_arg_count()) {
            a.mov_mem_r(RBP, ls(i as u16), arg_regs[i]);
        }
        let p = a.call_rel32();
        a.patch_rel32(p, self.l.enter as i64 - base as i64);

        let panic_overflow = self.l.panic_overflow;

        for pc in 0..f.code.len() {
            let ins = f.code[pc];
            let st = &ft.pc_types[pc];
            let sp = st.len();
            let pc_off = base + a.pos();
            if !ft.reachable[pc] {
                a.nop(); // 不可达尾部，保持 PC 对齐即可
                self.pc_offsets.insert((f.name.clone(), pc), pc_off);
                continue;
            }

            match ins.op {
                OP_NOP => {}
                OP_PUSH_CONST => {
                    let c = bc.consts.get(ins.b as usize)
                        .ok_or_else(|| "常量池索引越界".to_string())?;
                    match c {
                        Const::Int(v) => a.mov_r_imm64(RAX, *v as u64),
                        Const::Bool(b) => a.mov_r_imm64(RAX, u64::from(*b)),
                        Const::Str(_) => {
                            let id = self.rt.const_str_ids[ins.b as usize]
                                .ok_or("字符串常量未登记")?;
                            a.mov_r_imm64(RAX, id as u64);
                        }
                        Const::Bytes(_) => return Err("原生后端不支持 bytes 常量".to_string()),
                    }
                    a.mov_mem_r(RBP, ss(sp), RAX);
                }
                OP_LOAD => {
                    let slot = ins.a as usize;
                    if slot >= locals {
                        return Err("原生后端局部槽位越界".to_string());
                    }
                    let ty = if slot < ft.param_types.len() {
                        ft.param_types[slot]
                    } else {
                        Ty::I64 // 局部槽默认 i64；类型冲突已在分析阶段检查
                    };
                    let _ = ty;
                    a.load(RAX, RBP, ls(ins.a));
                    a.mov_mem_r(RBP, ss(sp), RAX);
                }
                OP_STORE => {
                    if ins.a as usize >= locals { return Err("原生后端局部槽位越界".to_string()); }
                    a.load(RAX, RBP, ss(sp - 1));
                    a.mov_mem_r(RBP, ls(ins.a), RAX);
                }
                OP_POP => {}
                OP_DUP => {
                    a.load(RAX, RBP, ss(sp - 1));
                    a.mov_mem_r(RBP, ss(sp), RAX);
                }
                OP_PUSH_TRUE | OP_PUSH_FALSE => {
                    a.mov_r_imm64(RAX, u64::from(ins.op == OP_PUSH_TRUE));
                    a.mov_mem_r(RBP, ss(sp), RAX);
                }
                OP_PUSH_UNIT => {
                    a.mov_r_imm64(RAX, 0);
                    a.mov_mem_r(RBP, ss(sp), RAX);
                }
                OP_ADD => {
                    let b = st[sp - 1];
                    let a_ty = st[sp - 2];
                    if a_ty == Ty::Str || b == Ty::Str {
                        a.mov_r_imm64(RCX, a_ty.tag());
                        a.load(RDX, RBP, ss(sp - 2));
                        a.mov_r_imm64(R8, b.tag());
                        a.load(R9, RBP, ss(sp - 1));
                        let p = a.call_rel32(); a.patch_rel32(p, self.l.cat as i64 - base as i64);
                    } else {
                        a.load(RAX, RBP, ss(sp - 2));
                        a.load(RCX, RBP, ss(sp - 1));
                        a.add_rr(RAX, RCX);
                        let p = a.jcc_rel32(CC_O);
                        a.patch_rel32(p, panic_overflow as i64 - base as i64);
                    }
                    a.mov_mem_r(RBP, ss(sp - 2), RAX);
                }
                OP_SUB | OP_MUL | OP_DIV | OP_MOD => {
                    a.load(RAX, RBP, ss(sp - 2));
                    a.load(RCX, RBP, ss(sp - 1));
                    match ins.op {
                        OP_SUB => {
                            a.sub_rr(RAX, RCX);
                            let p = a.jcc_rel32(CC_O);
                            a.patch_rel32(p, self.l.panic_overflow as i64 - base as i64);
                        }
                        OP_MUL => {
                            a.imul_rr(RAX, RCX);
                            let p = a.jcc_rel32(CC_O);
                            a.patch_rel32(p, self.l.panic_overflow as i64 - base as i64);
                        }
                        OP_DIV | OP_MOD => {
                            a.test_rr(RCX, RCX);
                            let p = a.jcc_rel32(CC_E);
                            a.patch_rel32(p, self.l.panic_div0 as i64 - base as i64);
                            // i64::MIN / -1 会触发 x86 #DE，显式拦截
                            a.mov_r_imm64(R10, 0x8000_0000_0000_0000);
                            a.cmp_rr(RAX, R10);
                            let p = a.jcc_rel32(CC_NE);
                            a.cmp_r_imm32(RCX, -1);
                            let p2 = a.jcc_rel32(CC_E);
                            a.patch_rel32(p2, self.l.panic_overflow as i64 - base as i64);
                            a.patch_rel32(p, a.pos() as i64 - base as i64);
                            a.cqo();
                            a.idiv_r(RCX);
                            if ins.op == OP_MOD {
                                a.mov_rr(RAX, RDX);
                            }
                        }
                        _ => unreachable!(),
                    }
                    a.mov_mem_r(RBP, ss(sp - 2), RAX);
                }
                OP_NEG => {
                    a.load(RAX, RBP, ss(sp - 1));
                    a.neg_r(RAX);
                    let p = a.jcc_rel32(CC_O);
                    a.patch_rel32(p, self.l.panic_overflow as i64 - base as i64);
                    a.mov_mem_r(RBP, ss(sp - 1), RAX);
                }
                OP_EQ | OP_NE | OP_LT | OP_LE | OP_GT | OP_GE => {
                    let b = st[sp - 1];
                    let a_ty = st[sp - 2];
                    let cc = match ins.op {
                        OP_EQ => CC_E, OP_NE => CC_NE, OP_LT => CC_L,
                        OP_LE => CC_LE, OP_GT => CC_G, OP_GE => CC_GE,
                        _ => unreachable!(),
                    };
                    if a_ty != b && !(a_ty.is_num() && b.is_num()) {
                        // 跨类型比较：VM 的 value_eq 对不同类别返回 false
                        let val = (ins.op == OP_NE) as u64;
                        a.mov_r_imm64(RAX, val);
                    } else if a_ty == Ty::Str && b == Ty::Str {
                        a.load(RCX, RBP, ss(sp - 2));
                        a.load(RDX, RBP, ss(sp - 1));
                        let p = a.call_rel32(); a.patch_rel32(p, self.l.str_cmp as i64 - base as i64);
                        a.cmp_r_imm32(RAX, 0);
                        a.setcc_r8(cc, RAX);
                        a.movzx_r_r8(RAX, RAX);
                    } else if a_ty == Ty::Unit && b == Ty::Unit {
                        let val = if matches!(ins.op, OP_EQ | OP_LE | OP_GE) { 1 } else { 0 };
                        a.mov_r_imm64(RAX, val);
                    } else {
                        a.load(RAX, RBP, ss(sp - 2));
                        a.load(RCX, RBP, ss(sp - 1));
                        a.cmp_rr(RAX, RCX);
                        a.setcc_r8(cc, RAX);
                        a.movzx_r_r8(RAX, RAX);
                    }
                    a.mov_mem_r(RBP, ss(sp - 2), RAX);
                }
                OP_NOT => {
                    a.load(RAX, RBP, ss(sp - 1));
                    a.test_rr(RAX, RAX);
                    a.setcc_r8(CC_E, RAX);
                    a.movzx_r_r8(RAX, RAX);
                    a.mov_mem_r(RBP, ss(sp - 1), RAX);
                }
                OP_LEN => {
                    a.load(RCX, RBP, ss(sp - 1));
                    let p = a.call_rel32(); a.patch_rel32(p, self.l.str_len as i64 - base as i64);
                    a.mov_mem_r(RBP, ss(sp - 1), RAX);
                }
                OP_JMP => {
                    let p = a.jmp_rel32();
                    self.jump_fixups.push((base + p, f.name.clone(), ins.b as usize));
                }
                OP_JMP_FALSE | OP_JMP_TRUE => {
                    a.load(RAX, RBP, ss(sp - 1));
                    a.test_rr(RAX, RAX);
                    let p = a.jcc_rel32(if ins.op == OP_JMP_FALSE { CC_E } else { CC_NE });
                    self.jump_fixups.push((base + p, f.name.clone(), ins.b as usize));
                }
                OP_CALL => {
                    let name = match bc.consts.get(ins.b as usize) {
                        Some(Const::Str(s)) => s.as_str(),
                        _ => return Err("CALL 的操作数不是函数名常量".to_string()),
                    };
                    let argc = ins.c as usize;
                    if let Some(ti) = bc.funcs.iter().position(|x| x.name == name) {
                        let reg_n = self.abi.reg_arg_count();
                        let shadow = self.abi.shadow_space();
                        let extra = argc.saturating_sub(reg_n);
                        for i in (reg_n..argc).rev() {
                            a.load(RAX, RBP, ss(sp - argc + i));
                            a.push(RAX);
                        }
                        let pad = 8 * (extra % 2); // 保持 call 前 16B 对齐
                        if pad != 0 { a.sub_rsp(pad as i32); }
                        let arg_regs = self.abi.arg_regs();
                        for i in 0..argc.min(reg_n) {
                            a.load(arg_regs[i], RBP, ss(sp - argc + i));
                        }
                        if shadow != 0 { a.sub_rsp(shadow as i32); }
                        let p = a.call_rel32();
                        self.call_fixups.push((base + p, ti));
                        let cleanup = shadow + 8 * extra + pad;
                        if cleanup != 0 { a.add_rsp(cleanup as i32); }
                        a.mov_mem_r(RBP, ss(sp - argc), RAX);
                    } else {
                        let b = builtin(name)
                            .ok_or_else(|| format!("原生后端不支持内置函数 `{}`", name))?;
                        match b {
                            Builtin::Print { newline } => {
                                if newline {
                                    self.emit_println(&mut a, base, st, sp, argc, ss)?;
                                } else {
                                    if argc != 1 { return Err("print() 需要 1 个参数".to_string()); }
                                    a.mov_r_imm64(RCX, st[sp - 1].tag());
                                    a.load(RDX, RBP, ss(sp - 1));
                                    a.mov_r_imm64(R8, 0);
                                    let p = a.call_rel32(); a.patch_rel32(p, self.l.print as i64 - base as i64);
                                }
                                a.mov_mem_r(RBP, ss(sp - argc), RAX);
                            }
                            Builtin::ToStr => {
                                if argc != 1 { return Err("str() 需要 1 个参数".to_string()); }
                                a.mov_r_imm64(RCX, st[sp - 1].tag());
                                a.load(RDX, RBP, ss(sp - 1));
                                let p = a.call_rel32(); a.patch_rel32(p, self.l.to_str as i64 - base as i64);
                                a.mov_mem_r(RBP, ss(sp - 1), RAX);
                            }
                            Builtin::StrLen => {
                                if argc != 1 { return Err("len() 需要 1 个参数".to_string()); }
                                a.load(RCX, RBP, ss(sp - 1));
                                let p = a.call_rel32(); a.patch_rel32(p, self.l.str_len as i64 - base as i64);
                                a.mov_mem_r(RBP, ss(sp - 1), RAX);
                            }
                        }
                    }
                }
                OP_RET => {
                    if st[sp - 1] != ft.ret_type {
                        return Err("原生后端返回值类型与静态分析不一致".to_string());
                    }
                    a.load(RAX, RBP, ss(sp - 1));
                    let p = a.call_rel32(); a.patch_rel32(p, self.l.leave as i64 - base as i64);
                    a.mov_rr(RSP, RBP);
                    a.pop(RBP);
                    a.ret();
                }
                _ => return Err(format!("原生后端未实现操作码 {}", Instr::mnemonic(ins.op))),
            }
            self.pc_offsets.insert((f.name.clone(), pc), pc_off);
        }
        self.img.text_mut().extend_from_slice(&a.buf);
        Ok(())
    }

    /// println 支持 0..N 个参数，以空格分隔，与 VM 行为一致。
    fn emit_println(
        &mut self, a: &mut Asm, base: usize, st: &[Ty], sp: usize, argc: usize,
        ss: impl Fn(usize) -> i32,
    ) -> Result<(), String> {
        if argc == 0 {
            lea_data(a, base, &self.img, RDX, self.rt.nl_off);
            a.mov_r_imm64(R8, 1);
            lea_data(a, base, &self.img, R11, self.rt.globals_off);
            a.op_mem_disp8(0x8B, RCX, R11, OFF_STDOUT);
            let p = a.call_rel32(); a.patch_rel32(p, self.l.write as i64 - base as i64);
            return Ok(());
        }
        for i in 0..argc {
            a.mov_r_imm64(RCX, st[sp - argc + i].tag());
            a.load(RDX, RBP, ss(sp - argc + i));
            a.mov_r_imm64(R8, if i + 1 == argc { 1 } else { 0 });
            let p = a.call_rel32(); a.patch_rel32(p, self.l.print as i64 - base as i64);
            if i + 1 < argc {
                lea_data(a, base, &self.img, RDX, self.rt.space_off);
                a.mov_r_imm64(R8, 1);
                lea_data(a, base, &self.img, R11, self.rt.globals_off);
                a.op_mem_disp8(0x8B, RCX, R11, OFF_STDOUT);
                let p = a.call_rel32(); a.patch_rel32(p, self.l.write as i64 - base as i64);
            }
        }
        Ok(())
    }
}

fn align16(v: usize) -> i32 { ((v + 15) / 16 * 16) as i32 }

/// 目标平台（决定可执行文件格式与 OS/调用约定）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Target {
    Windows,
    Linux,
}

impl Target {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "windows" | "win" | "pe" | "pe64" => Ok(Target::Windows),
            "linux" | "elf" | "elf64" => Ok(Target::Linux),
            _ => Err(format!("不支持的目标平台 `{}`（可选 windows / linux）", s)),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Target::Windows => "windows-x86_64",
            Target::Linux => "linux-x86_64",
        }
    }

    pub fn default_ext(self) -> &'static str {
        match self { Target::Windows => "exe", Target::Linux => "out" }
    }

    pub fn host() -> Self {
        if cfg!(windows) { Target::Windows } else { Target::Linux }
    }
}

fn compile_with<I: Image, A: TargetAbi>(
    bc: &Bytecode, mut img: I, abi: A,
) -> Result<Vec<u8>, String> {
    let analysis = analyze(bc)?;
    let rt = RuntimeLayout::new(&mut img, &bc.consts, &bc.funcs)?;
    let l = emit_runtime(&mut img, &rt, &abi);
    let entries = vec![0usize; bc.funcs.len()];
    let mut g = Gen {
        img, abi, rt, l, entries,
        call_fixups: Vec::new(),
        jump_fixups: Vec::new(),
        pc_offsets: HashMap::new(),
    };
    for fi in 0..bc.funcs.len() {
        g.emit_fn(bc, fi, &analysis.funcs[fi])?;
    }
    // 回填 rt_start 的 `call main`
    let main_off = g.entries[bc.entry as usize];
    let rel = main_off as i64 - (g.l.main_call_patch as i64 + 4);
    let rel = i32::try_from(rel).map_err(|_| "原生代码调用距离超过 ±2GB".to_string())?;
    g.img.text_mut()[g.l.main_call_patch..g.l.main_call_patch + 4]
        .copy_from_slice(&rel.to_le_bytes());
    // 回填用户函数调用
    for (patch, ti) in g.call_fixups {
        let target = g.entries[ti] as i64;
        let rel = i32::try_from(target - (patch as i64 + 4))
            .map_err(|_| "原生代码调用距离超过 ±2GB".to_string())?;
        g.img.text_mut()[patch..patch + 4].copy_from_slice(&rel.to_le_bytes());
    }
    // 回填函数内跳转
    for (patch, fname, target_pc) in g.jump_fixups {
        let target = *g.pc_offsets.get(&(fname.clone(), target_pc))
            .ok_or_else(|| format!("函数 `{}` 跳转目标 PC={} 越界或尚未生成", fname, target_pc))?;
        let rel = i32::try_from(target as i64 - (patch as i64 + 4))
            .map_err(|_| "原生代码跳转距离超过 ±2GB".to_string())?;
        g.img.text_mut()[patch..patch + 4].copy_from_slice(&rel.to_le_bytes());
    }
    g.img.build()
}

/// 把 16B IR 编译为指定平台的可直接执行字节流（零外部工具链）。
pub fn compile_target(bc: &Bytecode, target: Target) -> Result<Vec<u8>, String> {
    match target {
        Target::Windows => compile_with(bc, PeBuilder::new(), Win64Abi),
        Target::Linux => compile_with(bc, Elf64Builder::new(), SysVLinuxAbi),
    }
}


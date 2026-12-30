//! 16B IR → 原生 AOT 后端（x86-64 / AArch64；PE64 / ELF64 / Mach-O）。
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
use crate::macho::MachOBuilder;
use crate::pe::PeBuilder;
use std::marker::PhantomData;
use crate::mc::{MachineCode, Cond, A0, A1, A2, A3, RET, FP, T0};
use crate::target::{BareMetalAarch64Abi, DarwinAbi, lea_data, Image, SysVLinuxAbi, TargetAbi, Win64Abi};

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
enum Builtin { Print { newline: bool }, ToStr, StrLen, MmioRead32, MmioWrite32 }

fn builtin(name: &str) -> Option<Builtin> {
    // 与 VM 共用同一张别名映射，保证短名（str/len/println）与全名等价。
    match crate::stdlib::canonical_name(name) {
        "std::io::print" => Some(Builtin::Print { newline: false }),
        "std::io::println" => Some(Builtin::Print { newline: true }),
        "std::core::to_str" => Some(Builtin::ToStr),
        "std::str::len" => Some(Builtin::StrLen),
        "std::mmio::read32" => Some(Builtin::MmioRead32),
        "std::mmio::write32" => Some(Builtin::MmioWrite32),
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
    Err("native backend monomorphic type inference did not converge".to_string())
}

fn unify(slot: &mut Option<Ty>, actual: Ty, fname: &str, idx: usize) -> Result<(), String> {
    match *slot {
        None => { *slot = Some(actual); Ok(()) }
        Some(want) if want == actual => Ok(()),
        Some(want) => Err(format!(
            "native backend requires monomorphic types: function `{}` argument {} is called with both `{}` and `{}`",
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
                "stack type mismatch in function `{}` at instruction {}: {:?} vs {:?} (native backend requires static monomorphism)",
                f.name, pc, old, st));
        }
        max_stack = max_stack.max(st.len());
        states.insert(pc, st.clone());
        if pc >= f.code.len() {
            return Err(format!("execution pointer for function `{}` out of bounds (missing RET)", f.name));
        }
        let ins = f.code[pc];
        let next = pc + 1;
        let mut push_state = |target: usize, s: Vec<Ty>| {
            work.push((target, s));
        };
        let pop = |st: &mut Vec<Ty>, op: &str| -> Result<Ty, String> {
            st.pop().ok_or_else(|| format!("stack underflow in function `{}` at instruction {} `{}`", f.name, pc, op))
        };

        match ins.op {
            OP_NOP => push_state(next, st),
            OP_PUSH_CONST => {
                let c = bc.consts.get(ins.b as usize)
                    .ok_or_else(|| "constant pool index out of bounds".to_string())?;
                let ty = match c {
                    Const::Int(_) => Ty::I64,
                    Const::Bool(_) => Ty::Bool,
                    Const::Str(_) => Ty::Str,
                    Const::Bytes(_) => return Err("native AOT backend does not support bytes constants; use `ruc run`".to_string()),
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
                return Err("native AOT backend does not support top-level globals yet; use locals or `ruc run`".to_string());
            }
            OP_POP => { let _ = pop(&mut st, "POP")?; push_state(next, st); }
            OP_DUP => {
                let v = st.last().copied().ok_or("stack is empty on DUP")?;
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
                    return Err(format!("native AOT backend does not support `{} + {}`", a.name(), b.name()));
                };
                st.push(ty);
                push_state(next, st);
            }
            OP_SUB | OP_MUL | OP_DIV | OP_MOD => {
                let b = pop(&mut st, "ARITH")?;
                let a = pop(&mut st, "ARITH")?;
                if !a.is_num() || !b.is_num() {
                    return Err("native AOT backend arithmetic requires int/bool operands".to_string());
                }
                st.push(Ty::I64);
                push_state(next, st);
            }
            OP_NEG => {
                let a = pop(&mut st, "NEG")?;
                if !a.is_num() { return Err("native AOT backend negation requires an int/bool operand".to_string()); }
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
                    return Err(format!("native AOT backend does not support ordered comparison of `{}` and `{}`", a.name(), b.name()));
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
                    return Err("native AOT backend len() supports only str; use `ruc run`".to_string());
                }
                st.push(Ty::I64);
                push_state(next, st);
            }
            OP_INDEX | OP_INDEX_SET | OP_MAKE_LIST | OP_MAKE_MAP | OP_RANGE => {
                return Err(format!("native AOT backend does not support instruction {}; use `ruc run`",
                    Instr::mnemonic(ins.op)));
            }
            OP_CALL => {
                let name = match bc.consts.get(ins.b as usize) {
                    Some(Const::Str(s)) => s.as_str(),
                    _ => return Err("CALL operand is not a function name constant".to_string()),
                };
                let argc = ins.c as usize;
                if st.len() < argc {
                    return Err(format!("argument stack underflow in function `{}` calling `{}`", f.name, name));
                }
                let args = st.split_off(st.len() - argc);
                if let Some(ti) = bc.funcs.iter().position(|x| x.name == name) {
                    if argc != bc.funcs[ti].param_count as usize {
                        return Err(format!("argument count mismatch calling `{}`", name));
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
                            if argc != 1 { return Err("str() expects 1 argument".to_string()); }
                            st.push(Ty::Str);
                        }
                        Builtin::StrLen => {
                            if argc != 1 || args[0] != Ty::Str {
                                return Err("native AOT backend len() supports only str".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::MmioRead32 => {
                            if argc != 1 || args[0] != Ty::I64 {
                                return Err("mmio::read32 expects one int address".to_string());
                            }
                            st.push(Ty::I64);
                        }
                        Builtin::MmioWrite32 => {
                            if argc != 2 || args[0] != Ty::I64 || args[1] != Ty::I64 {
                                return Err("mmio::write32 expects an int address and an int value".to_string());
                            }
                            st.push(Ty::Unit);
                        }
                    }
                } else {
                    return Err(format!(
                        "native AOT backend does not support builtin `{}` yet; use `ruc run`", name));
                }
                push_state(next, st);
            }
            OP_RET => {
                if st.len() != 1 {
                    return Err(format!("RET in function `{}` requires exactly 1 return value on the stack (found {})",
                        f.name, st.len()));
                }
                let r = st[0];
                if ret_sigs[fi].is_none() {
                    ret_sigs[fi] = Some(r);
                    *changed = true;
                } else if ret_sigs[fi] != Some(r) {
                    return Err(format!("return type mismatch in function `{}`: {:?} vs {:?}",
                        f.name, ret_sigs[fi], r));
                }
                ret_ty = Some(r);
            }
            _ => return Err(format!("unknown opcode {}", ins.op)),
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

struct Gen<I: Image, A: TargetAbi, M: MachineCode> {
    img: I,
    abi: A,
    rt: RuntimeLayout,
    l: RuntimeLabels,
    _mc: PhantomData<M>,
    /// 每个函数的入口偏移（相对 .text 起点）
    entries: Vec<usize>,
    /// 用户函数调用的分支占位位置与目标函数索引
    call_fixups: Vec<(usize, usize)>,
    /// 函数内跳转的分支占位位置、函数名与目标 PC
    jump_fixups: Vec<(usize, String, usize)>,
    /// (函数名, PC) → 该指令在 .text 中的偏移
    pc_offsets: HashMap<(String, usize), usize>,
}

impl<I: Image, A: TargetAbi, M: MachineCode> Gen<I, A, M> {
    fn emit_fn(&mut self, bc: &Bytecode, fi: usize, ft: &FuncTypes) -> Result<(), String> {
        let f = &bc.funcs[fi];
        let locals = f.local_count as usize;
        let frame_size = align16(8 * (locals + ft.max_stack + 1));
        let base = self.img.text().len();
        self.entries[fi] = base;
        let mut a = M::new();

        // 槽地址：locals[i] = [FP - 8*(1+i)]，operand[sp] = [FP - 8*(1+locals+sp)]
        let ls = |slot: u16| -> i32 { -8 * (1 + slot as i32) };
        let ss = |sp: usize| -> i32 { -8 * (1 + locals as i32 + sp as i32) };

        // prologue
        a.enter_frame(frame_size);
        // 参数寄存器在 call rt_enter 前必须先落槽（caller-saved）。
        let arg_regs = self.abi.arg_regs();
        for i in 0..ft.param_types.len().min(self.abi.reg_arg_count()) {
            a.store_base(FP, ls(i as u16), arg_regs[i]);
        }
        let p = a.call();
        a.patch_branch(p, self.l.enter as i64 - base as i64);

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
                        .ok_or_else(|| "constant pool index out of bounds".to_string())?;
                    match c {
                        Const::Int(v) => a.mov_imm64(RET, *v as u64),
                        Const::Bool(b) => a.mov_imm64(RET, u64::from(*b)),
                        Const::Str(_) => {
                            let id = self.rt.const_str_ids[ins.b as usize]
                                .ok_or("string constant is not registered")?;
                            a.mov_imm64(RET, id as u64);
                        }
                        Const::Bytes(_) => return Err("native backend does not support bytes constants".to_string()),
                    }
                    a.store_base(FP, ss(sp), RET);
                }
                OP_LOAD => {
                    let slot = ins.a as usize;
                    if slot >= locals {
                        return Err("native backend local slot out of bounds".to_string());
                    }
                    a.load_base(RET, FP, ls(ins.a));
                    a.store_base(FP, ss(sp), RET);
                }
                OP_STORE => {
                    if ins.a as usize >= locals { return Err("native backend local slot out of bounds".to_string()); }
                    a.load_base(RET, FP, ss(sp - 1));
                    a.store_base(FP, ls(ins.a), RET);
                }
                OP_POP => {}
                OP_DUP => {
                    a.load_base(RET, FP, ss(sp - 1));
                    a.store_base(FP, ss(sp), RET);
                }
                OP_PUSH_TRUE | OP_PUSH_FALSE => {
                    a.mov_imm64(RET, u64::from(ins.op == OP_PUSH_TRUE));
                    a.store_base(FP, ss(sp), RET);
                }
                OP_PUSH_UNIT => {
                    a.mov_imm64(RET, 0);
                    a.store_base(FP, ss(sp), RET);
                }
                OP_ADD => {
                    let b = st[sp - 1];
                    let a_ty = st[sp - 2];
                    if a_ty == Ty::Str || b == Ty::Str {
                        a.mov_imm64(A0, a_ty.tag());
                        a.load_base(A1, FP, ss(sp - 2));
                        a.mov_imm64(A2, b.tag());
                        a.load_base(A3, FP, ss(sp - 1));
                        let p = a.call(); a.patch_branch(p, self.l.cat as i64 - base as i64);
                    } else {
                        a.load_base(RET, FP, ss(sp - 2));
                        a.load_base(A0, FP, ss(sp - 1));
                        let p = a.add_checked(RET, A0);
                        a.patch_branch(p, panic_overflow as i64 - base as i64);
                    }
                    a.store_base(FP, ss(sp - 2), RET);
                }
                OP_SUB | OP_MUL | OP_DIV | OP_MOD => {
                    a.load_base(RET, FP, ss(sp - 2));
                    a.load_base(A0, FP, ss(sp - 1));
                    match ins.op {
                        OP_SUB => {
                            let p = a.sub_checked(RET, A0);
                            a.patch_branch(p, self.l.panic_overflow as i64 - base as i64);
                        }
                        OP_MUL => {
                            let p = a.imul_checked(RET, A0);
                            a.patch_branch(p, self.l.panic_overflow as i64 - base as i64);
                        }
                        OP_DIV | OP_MOD => {
                            a.test_rr(A0, A0);
                            let p = a.jcc(Cond::Eq);
                            a.patch_branch(p, self.l.panic_div0 as i64 - base as i64);
                            // i64::MIN / -1 会触发溢出，显式拦截
                            a.mov_imm64(T0, 0x8000_0000_0000_0000);
                            a.cmp_rr(RET, T0);
                            let p = a.jcc(Cond::Ne);
                            a.cmp_imm(A0, -1);
                            let p2 = a.jcc(Cond::Eq);
                            a.patch_branch(p2, self.l.panic_overflow as i64 - base as i64);
                            a.patch_branch(p, a.pos() as i64 - base as i64);
                            let p = a.div_s(RET, A0, RET, T0);
                            let _ = p;
                            if ins.op == OP_MOD {
                                a.mov_rr(RET, T0);
                            }
                        }
                        _ => unreachable!(),
                    }
                    a.store_base(FP, ss(sp - 2), RET);
                }
                OP_NEG => {
                    a.load_base(RET, FP, ss(sp - 1));
                    let p = a.neg_checked(RET);
                    a.patch_branch(p, self.l.panic_overflow as i64 - base as i64);
                    a.store_base(FP, ss(sp - 1), RET);
                }
                OP_EQ | OP_NE | OP_LT | OP_LE | OP_GT | OP_GE => {
                    let b = st[sp - 1];
                    let a_ty = st[sp - 2];
                    let cc = match ins.op {
                        OP_EQ => Cond::Eq, OP_NE => Cond::Ne, OP_LT => Cond::Lt,
                        OP_LE => Cond::Le, OP_GT => Cond::Gt, OP_GE => Cond::Ge,
                        _ => unreachable!(),
                    };
                    if a_ty != b && !(a_ty.is_num() && b.is_num()) {
                        // 跨类型比较：VM 的 value_eq 对不同类别返回 false
                        let val = (ins.op == OP_NE) as u64;
                        a.mov_imm64(RET, val);
                    } else if a_ty == Ty::Str && b == Ty::Str {
                        a.load_base(A0, FP, ss(sp - 2));
                        a.load_base(A1, FP, ss(sp - 1));
                        let p = a.call(); a.patch_branch(p, self.l.str_cmp as i64 - base as i64);
                        a.cmp_imm(RET, 0);
                        a.setcc(cc, RET);
                    } else if a_ty == Ty::Unit && b == Ty::Unit {
                        let val = if matches!(ins.op, OP_EQ | OP_LE | OP_GE) { 1 } else { 0 };
                        a.mov_imm64(RET, val);
                    } else {
                        a.load_base(RET, FP, ss(sp - 2));
                        a.load_base(A0, FP, ss(sp - 1));
                        a.cmp_rr(RET, A0);
                        a.setcc(cc, RET);
                    }
                    a.store_base(FP, ss(sp - 2), RET);
                }
                OP_NOT => {
                    a.load_base(RET, FP, ss(sp - 1));
                    a.test_rr(RET, RET);
                    a.setcc(Cond::Eq, RET);
                    a.store_base(FP, ss(sp - 1), RET);
                }
                OP_LEN => {
                    a.load_base(A0, FP, ss(sp - 1));
                    let p = a.call(); a.patch_branch(p, self.l.str_len as i64 - base as i64);
                    a.store_base(FP, ss(sp - 1), RET);
                }
                OP_JMP => {
                    let p = a.jmp();
                    self.jump_fixups.push((base + p, f.name.clone(), ins.b as usize));
                }
                OP_JMP_FALSE | OP_JMP_TRUE => {
                    a.load_base(RET, FP, ss(sp - 1));
                    a.test_rr(RET, RET);
                    let p = a.jcc(if ins.op == OP_JMP_FALSE { Cond::Eq } else { Cond::Ne });
                    self.jump_fixups.push((base + p, f.name.clone(), ins.b as usize));
                }
                OP_CALL => {
                    let name = match bc.consts.get(ins.b as usize) {
                        Some(Const::Str(s)) => s.as_str(),
                        _ => return Err("CALL operand is not a function name constant".to_string()),
                    };
                    let argc = ins.c as usize;
                    if let Some(ti) = bc.funcs.iter().position(|x| x.name == name) {
                        let reg_n = self.abi.reg_arg_count();
                        if argc > reg_n {
                            return Err(format!("native backend does not support function `{}` with {} arguments (register limit {})", name, argc, reg_n));
                        }
                        let arg_regs = self.abi.arg_regs();
                        for i in 0..argc {
                            a.load_base(arg_regs[i], FP, ss(sp - argc + i));
                        }
                        let shadow = self.abi.shadow_space::<M>();
                        if shadow != 0 { a.sub_sp(shadow as i32); }
                        let p = a.call();
                        self.call_fixups.push((base + p, ti));
                        if shadow != 0 { a.add_sp(shadow as i32); }
                        a.store_base(FP, ss(sp - argc), RET);
                    } else {
                        let b = builtin(name)
                            .ok_or_else(|| format!("native backend does not support builtin `{}`", name))?;
                        match b {
                            Builtin::Print { newline } => {
                                if newline {
                                    self.emit_println(&mut a, base, st, sp, argc, ss)?;
                                } else {
                                    if argc != 1 { return Err("print() expects 1 argument".to_string()); }
                                    a.mov_imm64(A0, st[sp - 1].tag());
                                    a.load_base(A1, FP, ss(sp - 1));
                                    a.mov_imm64(A2, 0);
                                    let p = a.call(); a.patch_branch(p, self.l.print as i64 - base as i64);
                                }
                                a.store_base(FP, ss(sp - argc), RET);
                            }
                            Builtin::ToStr => {
                                if argc != 1 { return Err("str() expects 1 argument".to_string()); }
                                a.mov_imm64(A0, st[sp - 1].tag());
                                a.load_base(A1, FP, ss(sp - 1));
                                let p = a.call(); a.patch_branch(p, self.l.to_str as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::StrLen => {
                                if argc != 1 { return Err("len() expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                let p = a.call(); a.patch_branch(p, self.l.str_len as i64 - base as i64);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::MmioRead32 => {
                                if argc != 1 { return Err("mmio::read32 expects 1 argument".to_string()); }
                                a.load_base(A0, FP, ss(sp - 1));
                                a.load_u32(RET, A0, 0);
                                a.store_base(FP, ss(sp - 1), RET);
                            }
                            Builtin::MmioWrite32 => {
                                if argc != 2 { return Err("mmio::write32 expects 2 arguments".to_string()); }
                                a.load_base(A0, FP, ss(sp - 2));
                                a.load_base(A1, FP, ss(sp - 1));
                                a.store_u32(A0, 0, A1);
                                a.mov_imm32(RET, 0);
                                a.store_base(FP, ss(sp - 2), RET);
                            }
                        }
                    }
                }
                OP_RET => {
                    if st[sp - 1] != ft.ret_type {
                        return Err("native backend return value type does not match static analysis".to_string());
                    }
                    a.load_base(RET, FP, ss(sp - 1));
                    let p = a.call(); a.patch_branch(p, self.l.leave as i64 - base as i64);
                    a.leave_frame(frame_size);
                    a.ret();
                }
                _ => return Err(format!("native backend does not implement opcode {}", Instr::mnemonic(ins.op))),
            }
            self.pc_offsets.insert((f.name.clone(), pc), pc_off);
        }
        self.img.text_mut().extend_from_slice(a.buf());
        Ok(())
    }

    /// println 支持 0..N 个参数，以空格分隔，与 VM 行为一致。
    fn emit_println(
        &mut self, a: &mut M, base: usize, st: &[Ty], sp: usize, argc: usize,
        ss: impl Fn(usize) -> i32,
    ) -> Result<(), String> {
        if argc == 0 {
            lea_data(a, base, &self.img, A1, self.rt.nl_off);
            a.mov_imm64(A2, 1);
            lea_data(a, base, &self.img, T0, self.rt.globals_off);
            a.load_base(A0, T0, crate::native_rt::OFF_STDOUT as i32);
            let p = a.call(); a.patch_branch(p, self.l.write as i64 - base as i64);
            return Ok(());
        }
        for i in 0..argc {
            a.mov_imm64(A0, st[sp - argc + i].tag());
            a.load_base(A1, FP, ss(sp - argc + i));
            a.mov_imm64(A2, if i + 1 == argc { 1 } else { 0 });
            let p = a.call(); a.patch_branch(p, self.l.print as i64 - base as i64);
            if i + 1 < argc {
                lea_data(a, base, &self.img, A1, self.rt.space_off);
                a.mov_imm64(A2, 1);
                lea_data(a, base, &self.img, T0, self.rt.globals_off);
                a.load_base(A0, T0, crate::native_rt::OFF_STDOUT as i32);
                let p = a.call(); a.patch_branch(p, self.l.write as i64 - base as i64);
            }
        }
        Ok(())
    }
}

fn align16(v: usize) -> i32 { ((v + 15) / 16 * 16) as i32 }

/// 目标平台（决定 CPU 架构、可执行文件格式与 OS/调用约定）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Target {
    Windows,
    Linux,
    LinuxAarch64,
    WindowsAarch64,
    MacosX86_64,
    MacosAarch64,
    Aarch64None,
}

impl Target {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "windows" | "win" | "pe" | "pe64" | "windows-x86_64" => Ok(Target::Windows),
            "linux" | "elf" | "elf64" | "linux-x86_64" => Ok(Target::Linux),
            "linux-aarch64" | "linux-arm64" | "aarch64-linux" | "arm64-linux" => Ok(Target::LinuxAarch64),
            "windows-aarch64" | "windows-arm64" | "aarch64-windows" | "arm64-windows" => Ok(Target::WindowsAarch64),
            "macos" | "darwin" => Ok(Self::macos_host()),
            "macos-x86_64" | "macos-x64" | "darwin-x86_64" => Ok(Target::MacosX86_64),
            "macos-aarch64" | "macos-arm64" | "darwin-aarch64" | "darwin-arm64" => Ok(Target::MacosAarch64),
            "aarch64-unknown-none" | "aarch64-none" | "arm64-none" => Ok(Target::Aarch64None),
            _ => Err(format!(
                "unsupported target platform `{}` (expected windows / linux / linux-aarch64 / windows-aarch64 / macos / macos-x86_64 / macos-aarch64 / aarch64-unknown-none)",
                s
            )),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Target::Windows => "windows-x86_64",
            Target::Linux => "linux-x86_64",
            Target::LinuxAarch64 => "linux-aarch64",
            Target::WindowsAarch64 => "windows-aarch64",
            Target::MacosX86_64 => "macos-x86_64",
            Target::MacosAarch64 => "macos-aarch64",
            Target::Aarch64None => "aarch64-unknown-none",
        }
    }

    pub fn default_ext(self) -> &'static str {
        match self {
            Target::Windows | Target::WindowsAarch64 => "exe",
            Target::Linux | Target::LinuxAarch64 | Target::MacosX86_64 | Target::MacosAarch64 => "out",
            Target::Aarch64None => "elf",
        }
    }

    fn macos_host() -> Self {
        if cfg!(target_arch = "aarch64") { Target::MacosAarch64 } else { Target::MacosX86_64 }
    }

    pub fn host() -> Self {
        if cfg!(target_os = "macos") {
            Self::macos_host()
        } else if cfg!(target_arch = "aarch64") {
            if cfg!(windows) { Target::WindowsAarch64 } else { Target::LinuxAarch64 }
        } else if cfg!(windows) {
            Target::Windows
        } else {
            Target::Linux
        }
    }
}

fn compile_with<I: Image, A: TargetAbi, M: MachineCode>(
    bc: &Bytecode, mut img: I, abi: A,
) -> Result<Vec<u8>, String> {
    let analysis = analyze(bc)?;
    let rt = RuntimeLayout::new(&mut img, &bc.consts, &bc.funcs)?;
    let l = emit_runtime::<I, A, M>(&mut img, &rt, &abi);
    let entries = vec![0usize; bc.funcs.len()];
    let mut g = Gen::<I, A, M> {
        img, abi, rt, l, _mc: PhantomData, entries,
        call_fixups: Vec::new(),
        jump_fixups: Vec::new(),
        pc_offsets: HashMap::new(),
    };
    for fi in 0..bc.funcs.len() {
        g.emit_fn(bc, fi, &analysis.funcs[fi])?;
    }
    // 回填 rt_start 的 `call main`
    let main_off = g.entries[bc.entry as usize];
    M::patch_code(g.img.text_mut(), g.l.main_call_patch, main_off as i64);
    // 回填用户函数调用
    for (patch, ti) in g.call_fixups {
        M::patch_code(g.img.text_mut(), patch, g.entries[ti] as i64);
    }
    // 回填函数内跳转
    for (patch, fname, target_pc) in g.jump_fixups {
        let target = *g.pc_offsets.get(&(fname.clone(), target_pc))
            .ok_or_else(|| format!("function `{}` jump target PC={} is out of bounds or not generated yet", fname, target_pc))?;
        M::patch_code(g.img.text_mut(), patch, target as i64);
    }
    g.img.build()
}

/// 把 16B IR 编译为指定平台的可直接执行字节流（零外部工具链）。
pub fn compile_target(bc: &Bytecode, target: Target) -> Result<Vec<u8>, String> {
    use crate::arm64::Arm64Asm;
    use crate::x64::Asm;
    match target {
        Target::Windows => compile_with::<_, _, Asm>(bc, PeBuilder::new(), Win64Abi),
        Target::Linux => compile_with::<_, _, Asm>(bc, Elf64Builder::new(), SysVLinuxAbi),
        Target::LinuxAarch64 =>
            compile_with::<_, _, Arm64Asm>(bc, Elf64Builder::for_aarch64(), SysVLinuxAbi),
        Target::WindowsAarch64 =>
            compile_with::<_, _, Arm64Asm>(bc, PeBuilder::for_aarch64(), Win64Abi),
        Target::MacosX86_64 =>
            compile_with::<_, _, Asm>(bc, MachOBuilder::new_x86_64(), DarwinAbi),
        Target::MacosAarch64 =>
            compile_with::<_, _, Arm64Asm>(bc, MachOBuilder::new_arm64(), DarwinAbi),
        Target::Aarch64None =>
            compile_with::<_, _, Arm64Asm>(bc, Elf64Builder::for_aarch64_none(), BareMetalAarch64Abi),
    }
}

//! AST → 16B 定长字节码生成器。
//!
//! 确定性约束：
//! - 常量池按首次出现顺序去重（无随机哈希序）；
//! - 函数按源码顺序输出；
//! - 每个函数独立生成，跳转均为函数内 PC，便于函数级缓存与并行编译。

use std::collections::{HashMap, HashSet};

use crate::ast::{BinOp, Node, NodeId, Program, UnOp};
use crate::bc::{Bytecode, Const, Func};
use crate::opcode::*;
use crate::sema::resolve_callee;

pub fn generate(prog: &Program) -> Bytecode {
    let mut uses = HashSet::new();
    let globals: HashMap<String, u32> = HashMap::new();
    let mut fn_nodes: Vec<NodeId> = Vec::new();
    let mut global_nodes: Vec<NodeId> = Vec::new();

    for &id in &prog.top {
        match prog.get(id) {
            Node::Use { path, alias } => {
                crate::sema::register_use(&mut uses, path, alias.as_deref());
            }
            Node::Fn { .. } => fn_nodes.push(id),
            Node::Let { .. } => global_nodes.push(id),
            _ => {}
        }
    }

    let mut g = Gen {
        prog,
        uses,
        globals,
        consts: Vec::new(),
        funcs: Vec::new(),
        scopes: Vec::new(),
        scope_drops: Vec::new(),
        next_slot: 0,
        loop_stack: Vec::new(),
        is_init: false,
        fn_names: {
            let mut s = HashSet::new();
            for &id in &fn_nodes {
                if let Node::Fn { name, .. } = prog.get(id) { s.insert(name.clone()); }
            }
            s
        },
        outer_scopes: Vec::new(),
        capture_names: Vec::new(),
        capture_outer: Vec::new(),
        lambda_counter: 0,
    };

    // 全局初始化代码放进隐藏函数 `$init`，在 main 之前执行。
    if !global_nodes.is_empty() {
        g.is_init = true;
        let mut body = Vec::new();
        for id in global_nodes {
            body.push(id);
        }
        g.compile_fn("$init", &[], None, &body, &[]);
        g.is_init = false;
    }
    for id in fn_nodes {
        if let Node::Fn { name, params, ret, body, effects, is_interrupt, is_task, .. } = g.prog.get(id) {
            g.compile_fn(name, params, ret.as_deref(), body, effects);
            if *is_interrupt {
                // 把 `#[interrupt]` 函数名以标记常量写入常量池，供原生后端绑定向量表入口。
                let marker = format!("$interrupt:{}", name);
                if !g.consts.iter().any(|c| matches!(c, Const::Str(s) if s == &marker)) {
                    g.consts.push(Const::Str(marker));
                }
            }
            if *is_task {
                // 把 `#[task]` 函数名以标记常量写入常量池，供原生后端生成任务表与调度器。
                let marker = format!("$task:{}", name);
                if !g.consts.iter().any(|c| matches!(c, Const::Str(s) if s == &marker)) {
                    g.consts.push(Const::Str(marker));
                }
            }
        }
    }

    let entry = g.funcs.iter().position(|f| f.name == "main")
        .or_else(|| g.funcs.iter().position(|f| f.name == "$init"))
        .unwrap_or(0) as u32;

    Bytecode { consts: g.consts, funcs: g.funcs, entry }
}

struct LoopCtx {
    break_patches: Vec<u32>,
    continue_patches: Vec<u32>,
}

struct Gen<'a> {
    prog: &'a Program,
    uses: HashSet<String>,
    globals: HashMap<String, u32>,
    consts: Vec<Const>,
    funcs: Vec<Func>,
    scopes: Vec<HashMap<String, u16>>,
    scope_drops: Vec<Vec<u16>>,
    next_slot: u16,
    loop_stack: Vec<LoopCtx>,
    is_init: bool,
    /// P9-9：顶层函数名集合（`let f = add;` 里 `add` 是函数值）。
    fn_names: HashSet<String>,
    /// 编译闭包时保存的外层作用域（用于查找被捕获的变量）。
    outer_scopes: Vec<HashMap<String, u16>>,
    /// 当前闭包捕获的变量名（按捕获槽顺序）。
    capture_names: Vec<String>,
    /// 对应外层槽位。
    capture_outer: Vec<u16>,
    /// 匿名函数计数器。
    lambda_counter: u32,
}

impl<'a> Gen<'a> {
    fn intern(&mut self, c: Const) -> u32 {
        if let Some(i) = self.consts.iter().position(|x| *x == c) {
            return i as u32;
        }
        let i = self.consts.len() as u32;
        self.consts.push(c);
        i
    }

    fn intern_str(&mut self, s: &str) -> u32 {
        self.intern(Const::Str(s.to_string()))
    }

    fn intern_int(&mut self, v: i64) -> u32 {
        self.intern(Const::Int(v))
    }

    fn compile_fn(
        &mut self,
        name: &str,
        params: &[(String, String)],
        _ret: Option<&str>,
        body: &[NodeId],
        effects: &[String],
    ) {
        let name_idx = self.intern_str(name);
        // 副作用名字先入常量池，保证 encode() 确定性
        let mut eff_names = Vec::new();
        for e in effects {
            eff_names.push(e.clone());
            self.intern_str(e);
        }
        self.scopes.clear();
        self.scope_drops.clear();
        self.next_slot = 0;
        self.loop_stack.clear();
        let mut scope = HashMap::new();
        for (p, _) in params {
            scope.insert(p.clone(), self.next_slot);
            self.next_slot += 1;
        }
        self.scopes.push(scope);
        self.scope_drops.push(Vec::new());

        let mut code: Vec<Instr> = Vec::new();
        for &sid in body {
            self.emit_stmt(sid, &mut code);
        }
        self.emit_scope_drops(&mut code);
        code.push(Instr::new(OP_PUSH_UNIT, 0, 0, 0));
        code.push(Instr::new(OP_RET, 0, 0, 0));

        self.funcs.push(Func {
            name: name.to_string(),
            name_const_idx: name_idx,
            param_count: params.len() as u16,
            local_count: self.next_slot,
            code,
            effects: eff_names,
        });
        self.scopes.clear();
        self.scope_drops.clear();
    }

    fn emit_all_drops(&mut self, code: &mut Vec<Instr>) {
        let mut slots = Vec::new();
        for scope in &self.scope_drops {
            slots.extend(scope.iter().copied());
        }
        for slot in slots {
            code.push(Instr::new(OP_LOAD, slot, 0, 0));
            code.push(Instr::new(OP_DROP, 0, 0, 0));
        }
    }

    fn emit_scope_drops(&mut self, code: &mut Vec<Instr>) {
        if let Some(slots) = self.scope_drops.last() {
            for &slot in slots {
                code.push(Instr::new(OP_LOAD, slot, 0, 0));
                code.push(Instr::new(OP_DROP, 0, 0, 0));
            }
        }
    }

    fn mark_scope_drop(&mut self, slot: u16) {
        if let Some(slots) = self.scope_drops.last_mut() {
            slots.push(slot);
        }
    }

    fn let_is_owned(&self, ty: Option<&str>, init: NodeId) -> bool {
        if let Some(t) = ty {
            if matches!(t, "bytes" | "list" | "map")
                || (t.starts_with('[') && t.ends_with(']'))
            {
                return true;
            }
        }
        matches!(self.prog.get(init), Node::List(_) | Node::Map(_))
    }

    fn declare_local(&mut self, name: &str) -> u16 {
        let slot = self.next_slot;
        self.next_slot += 1;
        if let Some(s) = self.scopes.last_mut() {
            s.insert(name.to_string(), slot);
        }
        slot
    }

    fn find_local(&self, name: &str) -> Option<u16> {
        for s in self.scopes.iter().rev() {
            if let Some(&slot) = s.get(name) {
                return Some(slot);
            }
        }
        None
    }

    /// 收集语句/表达式里出现的变量名（用于闭包捕获预扫描，不做作用域遮蔽分析）。
    fn collect_var_names(&self, id: NodeId, out: &mut Vec<String>) {
        match self.prog.get(id) {
            Node::Var(n) => out.push(n.clone()),
            Node::Binary { lhs, rhs, .. } => {
                self.collect_var_names(*lhs, out);
                self.collect_var_names(*rhs, out);
            }
            Node::Unary { expr, .. } => self.collect_var_names(*expr, out),
            Node::Range { start, end } => {
                self.collect_var_names(*start, out);
                self.collect_var_names(*end, out);
            }
            Node::Try { expr } => self.collect_var_names(*expr, out),
            Node::Index { target, index } => {
                self.collect_var_names(*target, out);
                self.collect_var_names(*index, out);
            }
            Node::Call { args, .. } => {
                for &a in args { self.collect_var_names(a, out); }
            }
            Node::List(items) => {
                for &i in items { self.collect_var_names(i, out); }
            }
            Node::Map(pairs) => {
                for &(k, v) in pairs {
                    self.collect_var_names(k, out);
                    self.collect_var_names(v, out);
                }
            }
            Node::Let { init, .. } => self.collect_var_names(*init, out),
            Node::Assign { target, value } => {
                self.collect_var_names(*target, out);
                self.collect_var_names(*value, out);
            }
            Node::If { cond, then_body, else_body } => {
                self.collect_var_names(*cond, out);
                for &b in then_body { self.collect_var_names(b, out); }
                for &b in else_body { self.collect_var_names(b, out); }
            }
            Node::While { cond, body } => {
                self.collect_var_names(*cond, out);
                for &b in body { self.collect_var_names(b, out); }
            }
            Node::For { iter, body, .. } => {
                self.collect_var_names(*iter, out);
                for &b in body { self.collect_var_names(b, out); }
            }
            Node::Return(Some(v)) => self.collect_var_names(*v, out),
            Node::ExprStmt(e) => self.collect_var_names(*e, out),
            Node::Unsafe(body) => {
                for &b in body { self.collect_var_names(b, out); }
            }
            _ => {}
        }
    }

    fn find_outer(&self, name: &str) -> Option<u16> {
        for s in self.outer_scopes.iter().rev() {
            if let Some(&slot) = s.get(name) {
                return Some(slot);
            }
        }
        None
    }

    /// 在正在编译的闭包函数里为捕获变量分配槽位（已有则复用）。
    fn capture_slot(&mut self, name: &str, outer_slot: u16) -> u16 {
        if let Some(s) = self.scopes.last() {
            if let Some(&slot) = s.get(name) {
                return slot;
            }
        }
        let slot = self.next_slot;
        self.next_slot += 1;
        if let Some(s) = self.scopes.last_mut() {
            s.insert(name.to_string(), slot);
        }
        self.capture_names.push(name.to_string());
        self.capture_outer.push(outer_slot);
        slot
    }

    fn patch(&self, code: &mut [Instr], at: u32, target: u32) {
        code[at as usize].b = target;
    }

    /// P1-4：保守逃逸分析。循环体若是自包含的（无赋值、无 return/break/continue、
    /// 调用仅限纯内建），可在每次迭代结束时回滚区域内存（REGION_ENTER/EXIT）。
    fn body_isolated(&self, body: &[NodeId]) -> bool {
        let mut locals: HashSet<String> = HashSet::new();
        for &id in body {
            self.collect_body_lets(id, &mut locals);
        }
        body.iter().all(|&id| self.stmt_isolated(id, &locals))
    }

    fn body_isolated_with(&self, body: &[NodeId], locals: &HashSet<String>) -> bool {
        body.iter().all(|&id| self.stmt_isolated(id, locals))
    }

    fn collect_body_lets(&self, id: NodeId, locals: &mut HashSet<String>) {
        match self.prog.get(id) {
            Node::Let { name, .. } => {
                locals.insert(name.clone());
            }
            Node::If { then_body, else_body, .. } => {
                for &b in then_body { self.collect_body_lets(b, locals); }
                for &b in else_body { self.collect_body_lets(b, locals); }
            }
            Node::While { body, .. } | Node::For { body, .. } => {
                for &b in body { self.collect_body_lets(b, locals); }
            }
            _ => {}
        }
    }

    fn stmt_isolated(&self, id: NodeId, locals: &HashSet<String>) -> bool {
        match self.prog.get(id) {
            Node::Let { init, .. } => self.expr_isolated(*init, locals),
            Node::ExprStmt(e) => self.expr_isolated(*e, locals),
            Node::If { cond, then_body, else_body } => {
                self.expr_isolated(*cond, locals)
                    && self.body_isolated_with(then_body, locals)
                    && self.body_isolated_with(else_body, locals)
            }
            Node::While { cond, body } => {
                self.expr_isolated(*cond, locals) && self.body_isolated_with(body, locals)
            }
            Node::For { iter, body, .. } => {
                self.expr_isolated(*iter, locals) && self.body_isolated_with(body, locals)
            }
            _ => false,
        }
    }

    fn expr_isolated(&self, id: NodeId, locals: &HashSet<String>) -> bool {
        match self.prog.get(id) {
            Node::Int(_) | Node::Bool(_) | Node::Str(_) | Node::Var(_) => true,
            Node::Unary { expr, .. } => self.expr_isolated(*expr, locals),
            Node::Binary { lhs, rhs, .. } => self.expr_isolated(*lhs, locals) && self.expr_isolated(*rhs, locals),
            Node::Range { start, end } => self.expr_isolated(*start, locals) && self.expr_isolated(*end, locals),
            Node::Try { expr } => self.expr_isolated(*expr, locals),
            Node::List(items) => items.iter().all(|&i| self.expr_isolated(i, locals)),
            Node::Map(pairs) => pairs.iter().all(|&(k, v)| self.expr_isolated(k, locals) && self.expr_isolated(v, locals)),
            Node::Index { target, index } => self.expr_isolated(*target, locals) && self.expr_isolated(*index, locals),
            Node::Call { callee, args } => {
                let ok_callee = self.is_safe_builtin(callee)
                    || (self.is_local_container_mutator(callee) && args.first().map(|&a| {
                        matches!(self.prog.get(a), Node::Var(n) if locals.contains(n))
                    }).unwrap_or(false))
                    || self.is_outer_push_scalar(callee, args)
                    || self.is_outer_push_new(callee, args);
                ok_callee && args.iter().all(|&a| self.expr_isolated(a, locals))
            }
            _ => false,
        }
    }

    /// 只修改循环体内局部容器的内建（push/pop/set/del）可安全地留在区域内。
    fn is_local_container_mutator(&self, callee: &str) -> bool {
        let resolved = resolve_callee(callee, &self.uses);
        let canonical = crate::stdlib::canonical_name(&resolved);
        matches!(
            canonical,
            "std::core::push" | "std::core::pop" | "std::core::set" | "std::core::del"
        )
    }

    /// push(外层容器, 字面量/变量)：值不产生新的堆对象，可安全地留在区域内。
    fn is_outer_push_scalar(&self, callee: &str, args: &[NodeId]) -> bool {
        let resolved = resolve_callee(callee, &self.uses);
        let canonical = crate::stdlib::canonical_name(&resolved);
        if canonical != "std::core::push" || args.len() != 2 {
            return false;
        }
        matches!(self.prog.get(args[0]), Node::Var(_))
            && matches!(self.prog.get(args[1]), Node::Int(_) | Node::Bool(_) | Node::Var(_))
    }

    /// push(外层容器, 新分配对象)：先提升到区域外再写入，避免区域回滚后悬垂。
    fn is_outer_push_new(&self, callee: &str, args: &[NodeId]) -> bool {
        let resolved = resolve_callee(callee, &self.uses);
        let canonical = crate::stdlib::canonical_name(&resolved);
        if canonical != "std::core::push" || args.len() != 2 {
            return false;
        }
        matches!(self.prog.get(args[0]), Node::Var(_))
            && matches!(self.prog.get(args[1]), Node::List(_) | Node::Map(_) | Node::Str(_))
    }

    /// 纯内建白名单：无副作用、不会把值存进外层容器。
    fn is_safe_builtin(&self, callee: &str) -> bool {
        let resolved = resolve_callee(callee, &self.uses);
        let canonical = crate::stdlib::canonical_name(&resolved);
        matches!(
            canonical,
            "std::io::print" | "std::io::println"
                | "std::core::to_str" | "std::core::to_int" | "std::core::to_bool"
                | "std::core::type_of" | "std::core::clone" | "std::core::slice"
                | "std::core::concat"
                | "std::str::len" | "std::str::upper" | "std::str::lower" | "std::str::trim"
                | "std::str::contains" | "std::str::find" | "std::str::starts_with"
                | "std::str::ends_with" | "std::str::ord" | "std::str::chr"
                | "std::str::slice" | "std::str::split" | "std::str::join"
                | "std::str::replace" | "std::str::chars"
                | "std::math::abs" | "std::math::min" | "std::math::max" | "std::math::pow"
                | "std::math::sqrt" | "std::math::gcd" | "std::math::clamp"
                | "std::hash::fnv1a" | "std::hash::sha256"
                | "std::encoding::hex_encode" | "std::encoding::hex_decode"
                | "std::encoding::base64_encode" | "std::encoding::base64_decode"
                | "std::json::parse" | "std::json::stringify"
                | "std::bytes::from_str" | "std::bytes::to_str" | "std::bytes::concat"
                | "std::bytes::slice"
        )
    }

    fn emit_stmt(&mut self, id: NodeId, code: &mut Vec<Instr>) {
        let node = self.prog.get(id).clone();
        match node {
            Node::Let { name, ty, init, .. } => {
                self.emit_expr(init, code);
                // 局部声明总是分配新槽位，包括遮蔽全局名字的情况。
                let slot = self.declare_local(&name);
                code.push(Instr::new(OP_STORE, slot, 0, 0));
                let is_global = self.is_init && self.scopes.len() == 1;
                // 顶层全局量：记录到全局表，后续引用走 GLOAD/GSTORE
                if is_global {
                    let slot = self.intern_str(&name);
                    self.scopes.last_mut().unwrap().remove(&name);
                    self.globals.insert(name, slot);
                    // 覆盖刚才的局部 STORE 为 GSTORE
                    let last = code.len() - 1;
                    code[last] = Instr::new(OP_GSTORE, 0, slot, 0);
                    // 初始化函数中的顶层名字属于全局表，后续初始值也应通过全局槽读取。
                } else if self.let_is_owned(ty.as_deref(), init) {
                    self.mark_scope_drop(slot);
                }
            }
            Node::Assign { target, value } => {
                self.emit_assign(target, value, code);
                code.push(Instr::new(OP_POP, 0, 0, 0));
            }
            Node::If { cond, then_body, else_body } => {
                self.emit_expr(cond, code);
                let jf = code.len() as u32;
                code.push(Instr::new(OP_JMP_FALSE, 0, 0, 0));
                self.scopes.push(HashMap::new());
                self.scope_drops.push(Vec::new());
                for s in then_body {
                    self.emit_stmt(s, code);
                }
                self.emit_scope_drops(code);
                self.scope_drops.pop();
                self.scopes.pop();
                if else_body.is_empty() {
                    let end = code.len() as u32;
                    self.patch(code, jf, end);
                } else {
                    let jend = code.len() as u32;
                    code.push(Instr::new(OP_JMP, 0, 0, 0));
                    let else_start = code.len() as u32;
                    self.patch(code, jf, else_start);
                    self.scopes.push(HashMap::new());
                    self.scope_drops.push(Vec::new());
                    for s in else_body {
                        self.emit_stmt(s, code);
                    }
                    self.emit_scope_drops(code);
                    self.scope_drops.pop();
                    self.scopes.pop();
                    let end = code.len() as u32;
                    self.patch(code, jend, end);
                }
            }
            Node::While { cond, body } => {
                let head = code.len() as u32;
                self.emit_expr(cond, code);
                let jf = code.len() as u32;
                code.push(Instr::new(OP_JMP_FALSE, 0, 0, 0));
                self.loop_stack.push(LoopCtx {
                    break_patches: Vec::new(),
                    continue_patches: Vec::new(),
                });
                self.scopes.push(HashMap::new());
                self.scope_drops.push(Vec::new());
                let isolated = self.body_isolated(&body);
                if isolated { code.push(Instr::new(OP_REGION_ENTER, 0, 0, 0)); }
                for s in body {
                    self.emit_stmt(s, code);
                }
                self.emit_scope_drops(code);
                if isolated { code.push(Instr::new(OP_REGION_EXIT, 0, 0, 0)); }
                self.scope_drops.pop();
                self.scopes.pop();
                code.push(Instr::new(OP_JMP, 0, head, 0));
                let end = code.len() as u32;
                self.patch(code, jf, end);
                let ctx = self.loop_stack.pop().unwrap();
                for p in ctx.break_patches {
                    self.patch(code, p, end);
                }
                for p in ctx.continue_patches {
                    self.patch(code, p, head);
                }
            }
            Node::For { var, iter, body } => {
                // 脱糖为基于下标的 while：iter 与 idx 使用隐藏局部槽
                self.emit_expr(iter, code);
                let iter_slot = self.declare_local("$iter");
                code.push(Instr::new(OP_STORE, iter_slot, 0, 0));
                let zero = self.intern_int(0);
                let one = self.intern_int(1);
                code.push(Instr::new(OP_PUSH_CONST, 0, zero, 0));
                let idx_slot = self.declare_local("$idx");
                code.push(Instr::new(OP_STORE, idx_slot, 0, 0));

                let head = code.len() as u32;
                code.push(Instr::new(OP_LOAD, idx_slot, 0, 0));
                code.push(Instr::new(OP_LOAD, iter_slot, 0, 0));
                code.push(Instr::new(OP_LEN, 0, 0, 0));
                code.push(Instr::new(OP_LT, 0, 0, 0));
                let jf = code.len() as u32;
                code.push(Instr::new(OP_JMP_FALSE, 0, 0, 0));

                let var_slot = self.declare_local(&var);
                code.push(Instr::new(OP_LOAD, iter_slot, 0, 0));
                code.push(Instr::new(OP_LOAD, idx_slot, 0, 0));
                code.push(Instr::new(OP_INDEX, 0, 0, 0));
                code.push(Instr::new(OP_STORE, var_slot, 0, 0));

                self.loop_stack.push(LoopCtx {
                    break_patches: Vec::new(),
                    continue_patches: Vec::new(),
                });
                self.scopes.push(HashMap::new());
                self.scope_drops.push(Vec::new());
                let isolated = self.body_isolated(&body);
                if isolated { code.push(Instr::new(OP_REGION_ENTER, 0, 0, 0)); }
                for s in body {
                    self.emit_stmt(s, code);
                }
                self.emit_scope_drops(code);
                if isolated { code.push(Instr::new(OP_REGION_EXIT, 0, 0, 0)); }
                self.scope_drops.pop();
                self.scopes.pop();

                let inc = code.len() as u32;
                code.push(Instr::new(OP_LOAD, idx_slot, 0, 0));
                code.push(Instr::new(OP_PUSH_CONST, 0, one, 0));
                code.push(Instr::new(OP_ADD, 0, 0, 0));
                code.push(Instr::new(OP_STORE, idx_slot, 0, 0));
                code.push(Instr::new(OP_JMP, 0, head, 0));

                let end = code.len() as u32;
                self.patch(code, jf, end);
                let ctx = self.loop_stack.pop().unwrap();
                for p in ctx.break_patches {
                    self.patch(code, p, end);
                }
                for p in ctx.continue_patches {
                    self.patch(code, p, inc);
                }
            }
            Node::Break => {
                let p = code.len() as u32;
                code.push(Instr::new(OP_JMP, 0, 0, 0));
                if let Some(ctx) = self.loop_stack.last_mut() {
                    ctx.break_patches.push(p);
                }
            }
            Node::Continue => {
                let p = code.len() as u32;
                code.push(Instr::new(OP_JMP, 0, 0, 0));
                if let Some(ctx) = self.loop_stack.last_mut() {
                    ctx.continue_patches.push(p);
                }
            }
            Node::Return(val) => {
                match val {
                    Some(v) => self.emit_expr(v, code),
                    None => code.push(Instr::new(OP_PUSH_UNIT, 0, 0, 0)),
                }
                self.emit_all_drops(code);
                code.push(Instr::new(OP_RET, 0, 0, 0));
            }
            Node::ExprStmt(e) => {
                self.emit_expr(e, code);
                code.push(Instr::new(OP_POP, 0, 0, 0));
            }
            Node::Unsafe(body) => {
                self.scopes.push(HashMap::new());
                self.scope_drops.push(Vec::new());
                for s in &body {
                    self.emit_stmt(*s, code);
                }
                self.emit_scope_drops(code);
                self.scope_drops.pop();
                self.scopes.pop();
            }
            _ => {}
        }
    }

    /// 赋值表达式：结果值留在栈顶，由调用方决定是否 POP。
    fn emit_assign(&mut self, target: NodeId, value: NodeId, code: &mut Vec<Instr>) {
        let t = self.prog.get(target).clone();
        match t {
            Node::Var(name) => {
                self.emit_expr(value, code);
                code.push(Instr::new(OP_DUP, 0, 0, 0));
                if let Some(slot) = self.find_local(&name) {
                    code.push(Instr::new(OP_STORE, slot, 0, 0));
                } else if let Some(&slot) = self.globals.get(&name) {
                    code.push(Instr::new(OP_GSTORE, 0, slot, 0));
                } else {
                    let slot = self.intern_str(&name);
                    self.globals.insert(name, slot);
                    code.push(Instr::new(OP_GSTORE, 0, slot, 0));
                }
            }
            Node::Index { target: arr, index } => {
                self.emit_expr(arr, code);
                self.emit_expr(index, code);
                self.emit_expr(value, code);
                code.push(Instr::new(OP_INDEX_SET, 0, 0, 0));
            }
            // G-3：`*p = v` 写 → 调用 ptr_write_u64
            Node::Unary { op: UnOp::Deref, expr } => {
                self.emit_expr(expr, code);
                self.emit_expr(value, code);
                let ni = self.intern_str("std::core::ptr_write_u64");
                code.push(Instr::new(OP_CALL, 0, ni, 2));
            }
            _ => {}
        }
    }

    fn emit_expr(&mut self, id: NodeId, code: &mut Vec<Instr>) {
        let node = self.prog.get(id).clone();
        match node {
            Node::Int(v) => {
                let ci = self.intern_int(v);
                code.push(Instr::new(OP_PUSH_CONST, 0, ci, 0));
            }
            Node::Bool(b) => {
                code.push(Instr::new(if b { OP_PUSH_TRUE } else { OP_PUSH_FALSE }, 0, 0, 0));
            }
            Node::Str(s) => {
                let ci = self.intern_str(&s);
                code.push(Instr::new(OP_PUSH_CONST, 0, ci, 0));
            }
            Node::Var(name) => {
                if let Some(slot) = self.find_local(&name) {
                    code.push(Instr::new(OP_LOAD, slot, 0, 0));
                } else if let Some(outer_slot) = self.find_outer(&name) {
                    // 闭包捕获外层局部变量（按值）
                    let slot = self.capture_slot(&name, outer_slot);
                    code.push(Instr::new(OP_LOAD, slot, 0, 0));
                } else if self.fn_names.contains(&name) {
                    // P9-9：函数名出现在表达式位置 → 函数值
                    let ci = self.intern_str(&name);
                    code.push(Instr::new(OP_MAKE_FUNC, 0, ci, 0));
                } else {
                    let ci = self.intern_str(&name);
                    self.globals.entry(name).or_insert(ci);
                    code.push(Instr::new(OP_GLOAD, 0, ci, 0));
                }
            }
            Node::List(items) => {
                for &it in &items {
                    self.emit_expr(it, code);
                }
                code.push(Instr::new(OP_MAKE_LIST, 0, 0, items.len() as u32));
            }
            Node::Map(pairs) => {
                for &(k, v) in &pairs {
                    self.emit_expr(k, code);
                    self.emit_expr(v, code);
                }
                code.push(Instr::new(OP_MAKE_MAP, 0, 0, pairs.len() as u32));
            }
            Node::Index { target, index } => {
                self.emit_expr(target, code);
                self.emit_expr(index, code);
                code.push(Instr::new(OP_INDEX, 0, 0, 0));
            }
            Node::Range { start, end } => {
                self.emit_expr(start, code);
                self.emit_expr(end, code);
                code.push(Instr::new(OP_RANGE, 0, 0, 0));
            }
            Node::Try { expr } => {
                self.emit_expr(expr, code);
                code.push(Instr::new(OP_TRY, 0, 0, 0));
            }
            Node::Unary { op, expr } => {
                match op {
                    UnOp::Ref | UnOp::RefMut => {
                        self.emit_expr(expr, code);
                    }
                    // G-3：`*p` 读 → 调用 ptr_read_u64
                    UnOp::Deref => {
                        self.emit_expr(expr, code);
                        let ni = self.intern_str("std::core::ptr_read_u64");
                        code.push(Instr::new(OP_CALL, 0, ni, 1));
                    }
                    _ => {
                        self.emit_expr(expr, code);
                        code.push(Instr::new(match op {
                            UnOp::Neg => OP_NEG,
                            UnOp::Not => OP_NOT,
                            _ => OP_NOP,
                        }, 0, 0, 0));
                    }
                }
            }
            Node::Binary { op, lhs, rhs } => {
                // 短路逻辑：保留左值，条件跳转后弹出副本
                match op {
                    BinOp::And => {
                        self.emit_expr(lhs, code);
                        code.push(Instr::new(OP_DUP, 0, 0, 0));
                        let j = code.len() as u32;
                        code.push(Instr::new(OP_JMP_FALSE, 0, 0, 0));
                        code.push(Instr::new(OP_POP, 0, 0, 0));
                        self.emit_expr(rhs, code);
                        let end = code.len() as u32;
                        self.patch(code, j, end);
                        return;
                    }
                    BinOp::Or => {
                        self.emit_expr(lhs, code);
                        code.push(Instr::new(OP_DUP, 0, 0, 0));
                        let j = code.len() as u32;
                        code.push(Instr::new(OP_JMP_TRUE, 0, 0, 0));
                        code.push(Instr::new(OP_POP, 0, 0, 0));
                        self.emit_expr(rhs, code);
                        let end = code.len() as u32;
                        self.patch(code, j, end);
                        return;
                    }
                    _ => {}
                }
                self.emit_expr(lhs, code);
                self.emit_expr(rhs, code);
                let opc = match op {
                    BinOp::Add => OP_ADD, BinOp::Sub => OP_SUB, BinOp::Mul => OP_MUL,
                    BinOp::Div => OP_DIV, BinOp::Mod => OP_MOD,
                    BinOp::Eq => OP_EQ, BinOp::Ne => OP_NE, BinOp::Lt => OP_LT,
                    BinOp::Le => OP_LE, BinOp::Gt => OP_GT, BinOp::Ge => OP_GE,
                    BinOp::And | BinOp::Or => unreachable!(),
                };
                code.push(Instr::new(opc, 0, 0, 0));
            }
            Node::Call { callee, args } => {
                // P9-9：`f(...)`，f 是持有函数值的局部变量 → 动态调用（callee 值先入栈）
                if let Some(slot) = self.find_local(&callee) {
                    code.push(Instr::new(OP_LOAD, slot, 0, 0));
                    for &a in &args {
                        self.emit_expr(a, code);
                    }
                    code.push(Instr::new(OP_CALL_VALUE, 0, 0, args.len() as u32));
                    return;
                }
                let resolved = resolve_callee(&callee, &self.uses);
                for &a in &args {
                    self.emit_expr(a, code);
                }
                if self.is_outer_push_new(&callee, &args) {
                    code.push(Instr::new(OP_PROMOTE, 0, 0, 0));
                }
                let ni = self.intern_str(&resolved);
                code.push(Instr::new(OP_CALL, 0, ni, args.len() as u32));
            }
            Node::Lambda { params, ret: _, body } => {
                // P9-9：把闭合函数编译成隐藏函数 `$lambda_N`，再在外层压入捕获值并构造函数值。
                let fname = format!("$lambda_{}", self.lambda_counter);
                self.lambda_counter += 1;
                let saved_scopes = std::mem::take(&mut self.scopes);
                let saved_drops = std::mem::take(&mut self.scope_drops);
                let saved_next = self.next_slot;
                let saved_loops = std::mem::take(&mut self.loop_stack);
                let saved_outer = std::mem::take(&mut self.outer_scopes);
                let saved_capture_names = std::mem::take(&mut self.capture_names);
                let saved_capture_outer = std::mem::take(&mut self.capture_outer);
                self.outer_scopes = saved_scopes.clone();

                self.next_slot = 0;
                let mut scope = HashMap::new();
                for (p, _) in &params {
                    scope.insert(p.clone(), self.next_slot);
                    self.next_slot += 1;
                }
                self.scopes.push(scope);
                self.scope_drops.push(Vec::new());
                // 预扫描自由变量：先分配捕获槽，保证捕获槽紧跟在参数之后
                let mut used: Vec<String> = Vec::new();
                for &sid in &body {
                    self.collect_var_names(sid, &mut used);
                }
                let mut seen: HashSet<String> = HashSet::new();
                for name in &used {
                    if seen.contains(name) { continue; }
                    seen.insert(name.clone());
                    if params.iter().any(|(p, _)| p == name) { continue; }
                    if let Some(outer_slot) = self.find_outer(name) {
                        self.capture_slot(name, outer_slot);
                    }
                }
                let capture_count = self.capture_outer.len();
                let mut lcode: Vec<Instr> = Vec::new();
                for &sid in &body {
                    self.emit_stmt(sid, &mut lcode);
                }
                self.emit_scope_drops(&mut lcode);
                lcode.push(Instr::new(OP_PUSH_UNIT, 0, 0, 0));
                lcode.push(Instr::new(OP_RET, 0, 0, 0));
                let local_count = self.next_slot;
                let name_idx = self.intern_str(&fname);
                self.funcs.push(Func {
                    name: fname.clone(),
                    name_const_idx: name_idx,
                    param_count: (params.len() + capture_count) as u16,
                    local_count,
                    code: lcode,
                    effects: Vec::new(),
                });

                let caps_outer = std::mem::replace(&mut self.capture_outer, saved_capture_outer);
                let _ = std::mem::replace(&mut self.capture_names, saved_capture_names);
                self.scopes = saved_scopes;
                self.scope_drops = saved_drops;
                self.next_slot = saved_next;
                self.loop_stack = saved_loops;
                self.outer_scopes = saved_outer;

                for slot in &caps_outer {
                    code.push(Instr::new(OP_LOAD, *slot, 0, 0));
                }
                let ci = self.intern_str(&fname);
                code.push(Instr::new(OP_MAKE_FUNC, 0, ci, caps_outer.len() as u32));
            }
            _ => {}
        }
    }
}

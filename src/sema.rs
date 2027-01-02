//! 轻量静态检查：函数签名、类型标注、调用目标与参数个数、显式副作用。
//!
//! 设计取舍（见 docs/设计目标.md §3）：
//! 不引入全局 trait 求解与不动点借用检查（GPU 不友好）；保留「函数签名 + 局部类型标注 +
//! 调用图」这组确定性检查，足以在编译期拦截 AI 生成代码中最常见的低级错误。

use std::collections::{HashMap, HashSet};

use crate::ast::{Node, Program};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diag {
    pub line: u32,
    pub col: u32,
    pub message: String,
}

pub const KNOWN_TYPES: &[&str] = &[
    "int", "i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64",
    "bool", "str", "bytes", "list", "map", "unit", "any", "option", "result", "fn",
];

fn known_type_name(t: &str) -> bool {
    if let Some(inner) = t.strip_prefix('*') {
        return known_type_name(inner);
    }
    if KNOWN_TYPES.contains(&t) {
        return true;
    }
    let inner = match t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        Some(v) => v,
        None => return false,
    };
    let mut parts = inner.split(';');
    let elem = match parts.next() { Some(v) => v.trim(), None => return false };
    let len = match parts.next() { Some(v) => v.trim(), None => return false };
    if parts.next().is_some() { return false; }
    known_type_name(elem) && len.parse::<usize>().map(|n| n > 0).unwrap_or(false)
}

fn is_array_type(t: &str) -> bool {
    t.starts_with('[') && t.ends_with(']')
}

/// 拥有所有权的可变容器类型（赋值即 move）。
/// 标量（int/bool/unit）复制；`str` 不可变、共享成本低，按值语义复用，不做 move 限制。
fn is_owned_type(t: &str) -> bool {
    matches!(t, "bytes" | "list" | "map") || is_array_type(t)
}
pub const KNOWN_EFFECTS: &[&str] = &[
    "std::io", "std::fs", "std::str", "std::bytes", "std::math", "std::rand",
    "std::testing", "std::hash", "std::encoding", "std::json", "std::time", "std::env",
    "std::net", "std::task", "std::assert", "std::mmio", "std::option", "std::result",
    "std::atomic", "std::path", "std::process", "std::regex",
];

/// 外部接口函数（来自 `.rui` 契约，P6-5）。`name` 形如 `foo::add`。
#[derive(Clone, Debug)]
pub struct ExtFn {
    pub name: String,
    pub params: Vec<(String, String)>,
    pub ret: Option<String>,
    pub effects: Vec<String>,
}

/// Validate a program and return English diagnostics (empty means success).
pub fn check(prog: &Program, builtins: &HashMap<String, (usize, usize)>) -> Vec<Diag> {
    check_with_externs(prog, builtins, &[])
}

/// 与 `check` 相同，但额外登记来自 `.rui` 接口契约的外部函数（闭源库依赖）。
pub fn check_with_externs(
    prog: &Program,
    builtins: &HashMap<String, (usize, usize)>,
    externs: &[ExtFn],
) -> Vec<Diag> {
    let mut diags = Vec::new();
    let mut funcs: HashMap<String, (usize, Vec<(String, String)>, Option<String>)> = HashMap::new();
    let mut uses: HashSet<String> = HashSet::new();
    let mut globals: HashMap<String, (String, bool)> = HashMap::new();
    let mut extern_names: HashSet<String> = HashSet::new();
    let mut ext_modules: HashSet<String> = HashSet::new();
    for f in externs {
        let key = if f.name.starts_with("std::") { f.name.clone() } else { format!("std::{}", f.name) };
        if let Some(pkg) = f.name.split("::").next() {
            if !pkg.is_empty() && !pkg.starts_with("std") {
                ext_modules.insert(pkg.to_string());
            }
        }
        funcs.insert(key.clone(), (0, f.params.clone(), f.ret.clone()));
        // P9-2：用户闭源包名不是 std 模块，resolve_callee 不再加 std:: 前缀，故同时登记未加前缀的名字。
        if key != f.name {
            funcs.insert(f.name.clone(), (0, f.params.clone(), f.ret.clone()));
        }
    }

    // 第一遍：收集 use、全局量、函数签名
    for &id in &prog.top {
        let (line, col) = prog.span(id);
        match prog.get(id) {
            Node::Use { path, alias } => {
                // P9-2：用户模块（`mod foo;` 展开后函数名为 `std::foo::*`）也允许 `use foo;`。
                let user_module = funcs.keys().any(|k| {
                    k.starts_with(&format!("{}::", path)) || k.starts_with(&format!("std::{}::", path))
                });
                if !KNOWN_EFFECTS.contains(&path.as_str()) && !path.starts_with("std::") && !ext_modules.contains(path) && !user_module {
                    diags.push(Diag { line, col, message: format!("unknown standard library module `{}`", path) });
                }
                register_use(&mut uses, path, alias.as_deref());
            }
            Node::Let { name, ty, mutable, .. } => {
                if globals.contains_key(name) {
                    diags.push(Diag { line, col, message: format!("global variable `{}` is already defined", name) });
                }
                if let Some(t) = ty {
                    if !known_type_name(t) {
                    diags.push(Diag { line, col, message: format!("unknown type `{}`; available types: {}", t, KNOWN_TYPES.join(", ")) });
                    }
                }
                globals.insert(name.clone(), (ty.clone().unwrap_or_else(|| "any".to_string()), *mutable));
            }
            Node::Fn { name, params, ret, .. } => {
                if funcs.contains_key(name) {
                    diags.push(Diag { line, col, message: format!("function `{}` is already defined", name) });
                }
                for (p, t) in params {
                    if !known_type_name(t) {
                        diags.push(Diag {
                            line, col,
                            message: format!("function `{}` has parameter `{}` with unknown type `{}`", name, p, t),
                        });
                    }
                }
                if let Some(t) = ret {
                    if !known_type_name(t) {
                        diags.push(Diag {
                            line, col,
                            message: format!("function `{}` has unknown return type `{}`", name, t),
                        });
                    }
                }
                funcs.insert(name.clone(), (id as usize, params.clone(), ret.clone()));
            }
            Node::Extern { fns, .. } => {
                for (name, params, ret) in fns {
                    for (p, t) in params {
                        if !known_type_name(t) {
                            diags.push(Diag {
                                line, col,
                                message: format!("extern function `{}` has parameter `{}` with unknown type `{}`", name, p, t),
                            });
                        }
                    }
                    if let Some(t) = ret {
                        if !known_type_name(t) {
                            diags.push(Diag {
                                line, col,
                                message: format!("extern function `{}` has unknown return type `{}`", name, t),
                            });
                        }
                    }
                    funcs.insert(name.clone(), (id as usize, params.clone(), ret.clone()));
                    extern_names.insert(name.clone());
                }
            }
            _ => {}
        }
    }

    // 第二遍：函数体与全局初始化
    for &id in &prog.top {
        let (line, col) = prog.span(id);
        match prog.get(id) {
            Node::Let { name, ty, init, mutable, .. } => {
                let scope: HashMap<String, (String, bool)> = globals.clone();
                let mut flow = Flow::default();
                let inferred = infer_type(prog, *init, &scope, builtins, &funcs, &uses, &mut flow, &mut diags);
                if ty.is_none() {
                    // 未标注类型的全局量：用初始化表达式推断，避免默认落成 any（issue #5）。
                    if let Some(it) = &inferred {
                        if it != "any" {
                            globals.insert(name.clone(), (it.clone(), *mutable));
                        }
                    }
                }
                if let (Some(t), Some(it)) = (ty, inferred) {
                    check_int_literal_width(prog, *init, t, &mut diags);
                    check_array_literal(prog, *init, t, &mut diags);
                    if !type_compatible(t, &it) {
                        diags.push(Diag {
                            line, col,
                            message: format!("global type annotation is `{}`, but initializer has type `{}`", t, it),
                        });
                    }
                }
            }
            Node::Fn { name, params, ret, body, effects, .. } => {
                for eff in effects {
                    if !KNOWN_EFFECTS.contains(&eff.as_str()) && !eff.starts_with("ffi:") {
                        diags.push(Diag {
                            line, col,
                            message: format!("function `{}` declares unknown capability `{}`", name, eff),
                        });
                    }
                }
                let mut scope: HashMap<String, (String, bool)> = globals.clone();
                for (p, t) in params {
                    scope.insert(p.clone(), (t.clone(), true));
                }
                let mut has_return = false;
                let mut flow = Flow::default();
                for &sid in body {
                    check_stmt(prog, sid as usize, &mut scope, ret.as_deref(), &mut has_return,
                        builtins, &funcs, &uses, &mut flow, &mut diags);
                }
                if let Some(r) = ret {
                    if r != "unit" && !has_return {
                        diags.push(Diag {
                            line, col,
                            message: format!("function `{}` declares return type `{}` but its body has no `return` statement", name, r),
                        });
                    }
                }
            }
            _ => {}
        }
    }
    // raw/safe 双层：裸 extern 函数只能在 `unsafe { ... }` 里调用。
    check_extern_calls(prog, &extern_names, &uses, &mut diags);
    diags
}

/// G-3：原始指针读写内建（必须在 `unsafe` 内使用）。
fn is_pointer_builtin(name: &str) -> bool {
    name.starts_with("std::core::ptr_read_") || name.starts_with("std::core::ptr_write_")
}

/// 遍历 AST 检查：调用 extern 函数必须位于 `unsafe` 块内（raw 层隔离）。
fn check_extern_calls(prog: &Program, externs: &HashSet<String>, uses: &HashSet<String>, diags: &mut Vec<Diag>) {
    let mut user_fns: HashMap<String, Vec<String>> = HashMap::new();
    for &id in &prog.top {
        if let Node::Fn { name, effects, .. } = prog.get(id) {
            user_fns.insert(name.clone(), effects.clone());
        }
    }
    for &id in &prog.top {
        match prog.get(id) {
            Node::Fn { body, effects, .. } => walk_stmts(prog, body, externs, uses, &user_fns, 0, effects, diags),
            Node::Let { init, .. } => walk_expr(prog, *init, externs, uses, &user_fns, 0, &[], diags),
            _ => {}
        }
    }
}

fn walk_stmts(prog: &Program, body: &[u32], externs: &HashSet<String>, uses: &HashSet<String>, user_fns: &HashMap<String, Vec<String>>, depth: u32, effects: &[String], diags: &mut Vec<Diag>) {
    for &sid in body {
        walk_stmt(prog, sid, externs, uses, user_fns, depth, effects, diags);
    }
}

fn walk_stmt(prog: &Program, id: u32, externs: &HashSet<String>, uses: &HashSet<String>, user_fns: &HashMap<String, Vec<String>>, depth: u32, effects: &[String], diags: &mut Vec<Diag>) {
    match prog.get(id) {
        Node::Unsafe(body) => walk_stmts(prog, body, externs, uses, user_fns, depth + 1, effects, diags),
        Node::Let { init, .. } => walk_expr(prog, *init, externs, uses, user_fns, depth, effects, diags),
        Node::Assign { target, value } => {
            walk_expr(prog, *target, externs, uses, user_fns, depth, effects, diags);
            walk_expr(prog, *value, externs, uses, user_fns, depth, effects, diags);
        }
        Node::If { cond, then_body, else_body } => {
            walk_expr(prog, *cond, externs, uses, user_fns, depth, effects, diags);
            walk_stmts(prog, then_body, externs, uses, user_fns, depth, effects, diags);
            walk_stmts(prog, else_body, externs, uses, user_fns, depth, effects, diags);
        }
        Node::While { cond, body } => {
            walk_expr(prog, *cond, externs, uses, user_fns, depth, effects, diags);
            walk_stmts(prog, body, externs, uses, user_fns, depth, effects, diags);
        }
        Node::For { iter, body, .. } => {
            walk_expr(prog, *iter, externs, uses, user_fns, depth, effects, diags);
            walk_stmts(prog, body, externs, uses, user_fns, depth, effects, diags);
        }
        Node::Return(Some(v)) => walk_expr(prog, *v, externs, uses, user_fns, depth, effects, diags),
        Node::ExprStmt(e) => walk_expr(prog, *e, externs, uses, user_fns, depth, effects, diags),
        _ => {}
    }
}

fn walk_expr(prog: &Program, id: u32, externs: &HashSet<String>, uses: &HashSet<String>, user_fns: &HashMap<String, Vec<String>>, depth: u32, effects: &[String], diags: &mut Vec<Diag>) {
    match prog.get(id) {
        Node::Call { callee, args } => {
            let resolved = resolve_callee(callee, uses);
            // 静态能力检查：调用了需要能力的标准库函数必须在 #[needs(...)] 中声明。
            let canon = crate::stdlib::canonical_name(&resolved);
            if canon.starts_with("std::") && !user_fns.contains_key(&resolved) {
                let cap = canon.split("::").take(2).collect::<Vec<_>>().join("::");
                let needs_decl = matches!(cap.as_str(),
                    "std::fs" | "std::net" | "std::rand" | "std::time" | "std::env"
                    | "std::task" | "std::process" | "std::mmio");
                if needs_decl && !effects.iter().any(|e| e == &cap) {
                    let (line, col) = prog.span(id);
                    diags.push(Diag {
                        line, col,
                        message: format!("call to `{}` requires capability `{}` to be declared in `#[needs(...)]`", callee, cap),
                    });
                }
            }
            if let Some(callee_effects) = user_fns.get(&resolved) {
                for ce in callee_effects {
                    let needed = matches!(ce.as_str(),
                        "std::fs" | "std::net" | "std::rand" | "std::time" | "std::env"
                        | "std::task" | "std::process" | "std::mmio");
                    if needed && !effects.iter().any(|e| e == ce) {
                        let (line, col) = prog.span(id);
                        diags.push(Diag {
                            line, col,
                            message: format!("call to `{}` requires capability `{}` to be declared in `#[needs(...)]`", callee, ce),
                        });
                    }
                }
            }
            if externs.contains(&resolved) {
                let (line, col) = prog.span(id);
                if depth == 0 {
                    diags.push(Diag {
                        line, col,
                        message: format!("call to extern function `{}` must be inside an `unsafe` block", callee),
                    });
                } else if !effects.iter().any(|e| e.starts_with("ffi:")) {
                    diags.push(Diag {
                        line, col,
                        message: format!("FFI call `{}` requires a `#[needs(ffi \"lib\")]` capability", callee),
                    });
                }
            }
            // G-3：原始指针读写属于 raw 层，同样只能在 `unsafe { ... }` 内调用。
            if is_pointer_builtin(canon) && depth == 0 {
                let (line, col) = prog.span(id);
                diags.push(Diag {
                    line, col,
                    message: format!("call to `{}` must be inside an `unsafe` block", callee),
                });
            }
            for &a in args {
                walk_expr(prog, a, externs, uses, user_fns, depth, effects, diags);
            }
        }
        Node::Unary { op, expr } => {
            // G-3：`*p` 解引用属于 raw 层，只能在 `unsafe { ... }` 内使用。
            if matches!(op, crate::ast::UnOp::Deref) && depth == 0 {
                let (line, col) = prog.span(id);
                diags.push(Diag {
                    line, col,
                    message: "dereference `*p` must be inside an `unsafe` block".to_string(),
                });
            }
            walk_expr(prog, *expr, externs, uses, user_fns, depth, effects, diags);
        }
        Node::Try { expr } => walk_expr(prog, *expr, externs, uses, user_fns, depth, effects, diags),
        Node::Binary { lhs, rhs, .. } => {
            walk_expr(prog, *lhs, externs, uses, user_fns, depth, effects, diags);
            walk_expr(prog, *rhs, externs, uses, user_fns, depth, effects, diags);
        }
        Node::Range { start, end } => {
            walk_expr(prog, *start, externs, uses, user_fns, depth, effects, diags);
            walk_expr(prog, *end, externs, uses, user_fns, depth, effects, diags);
        }
        Node::Index { target, index } => {
            walk_expr(prog, *target, externs, uses, user_fns, depth, effects, diags);
            walk_expr(prog, *index, externs, uses, user_fns, depth, effects, diags);
        }
        Node::List(items) => {
            for &i in items { walk_expr(prog, i, externs, uses, user_fns, depth, effects, diags); }
        }
        Node::Map(pairs) => {
            for &(k, v) in pairs {
                walk_expr(prog, k, externs, uses, user_fns, depth, effects, diags);
                walk_expr(prog, v, externs, uses, user_fns, depth, effects, diags);
            }
        }
        _ => {}
    }
}

type FuncTable = HashMap<String, (usize, Vec<(String, String)>, Option<String>)>;

/// P1-5b：局部所有权/借用流状态。借用只在当前作用域内保守生效。
#[derive(Default)]
struct Flow {
    moved: HashSet<String>,
    shared: HashMap<String, usize>,
    mutable: HashSet<String>,
    borrow_vars: HashSet<String>,
}

impl Flow {
    fn is_borrowed(&self, name: &str) -> bool {
        self.shared.get(name).copied().unwrap_or(0) > 0 || self.mutable.contains(name)
    }

    fn borrow(&mut self, name: &str, mutable: bool, line: u32, col: u32, diags: &mut Vec<Diag>) {
        if mutable {
            if self.mutable.contains(name) || self.shared.get(name).copied().unwrap_or(0) > 0 {
                diags.push(Diag {
                    line, col,
                    message: format!("cannot mutably borrow `{}` while it is already borrowed", name),
                });
            } else {
                self.mutable.insert(name.to_string());
            }
        } else if self.mutable.contains(name) {
            diags.push(Diag {
                line, col,
                message: format!("cannot borrow `{}` as immutable while it is mutably borrowed", name),
            });
        } else {
            *self.shared.entry(name.to_string()).or_insert(0) += 1;
        }
    }

    fn borrow_snapshot(&self) -> (HashMap<String, usize>, HashSet<String>) {
        (self.shared.clone(), self.mutable.clone())
    }

    fn restore_borrows(&mut self, snap: (HashMap<String, usize>, HashSet<String>)) {
        self.shared = snap.0;
        self.mutable = snap.1;
    }
}

fn check_stmt(
    prog: &Program,
    id: usize,
    scope: &mut HashMap<String, (String, bool)>,
    ret_ty: Option<&str>,
    has_return: &mut bool,
    builtins: &HashMap<String, (usize, usize)>,
    funcs: &FuncTable,
    uses: &HashSet<String>,
    flow: &mut Flow,
    diags: &mut Vec<Diag>,
) {
    let sid = id as u32;
    let (line, col) = prog.span(sid);
    match prog.get(sid) {
        Node::Let { name, ty, init, mutable, .. } => {
            let it = infer_type(prog, *init, scope, builtins, funcs, uses, flow, diags);
            let init_owned = it.as_deref().map(is_owned_type).unwrap_or(false);
            let declared = match ty {
                Some(t) => {
                    if !known_type_name(t) {
                        diags.push(Diag { line, col, message: format!("unknown type `{}`", t) });
                    }
                    if let Some(ref actual) = it {
                        check_int_literal_width(prog, *init, t, diags);
                        check_array_literal(prog, *init, t, diags);
                        if !type_compatible(t, actual) {
                            diags.push(Diag {
                                line, col,
                                message: format!("variable `{}` is annotated as `{}`, but its initializer has type `{}`", name, t, actual),
                            });
                        }
                    }
                    t.clone()
                }
                None => it.unwrap_or_else(|| "any".to_string()),
            };
            scope.insert(name.clone(), (declared, *mutable));
            if matches!(prog.get(*init),
                Node::Unary { op: crate::ast::UnOp::Ref | crate::ast::UnOp::RefMut, .. })
            {
                flow.borrow_vars.insert(name.clone());
            }
            if let Node::Var(src) = prog.get(*init) {
                if src != name && init_owned {
                    if flow.is_borrowed(src) {
                        diags.push(Diag {
                            line, col,
                            message: format!("cannot move `{}` while it is borrowed", src),
                        });
                    }
                    flow.moved.insert(src.clone());
                }
            }
            if let Node::Try { expr } = prog.get(*init) {
                if let Node::Var(src) = prog.get(*expr) {
                    flow.moved.insert(src.clone());
                }
            }
        }
        Node::Assign { target, value } => {
            infer_type(prog, *target, scope, builtins, funcs, uses, flow, diags);
            let vt = infer_type(prog, *value, scope, builtins, funcs, uses, flow, diags);
            let value_owned = vt.as_deref().map(is_owned_type).unwrap_or(false);
            let tt = infer_type(prog, *target, scope, builtins, funcs, uses, flow, diags);
            if let Node::Var(tgt) = prog.get(*target) {
                if let Some((_, false)) = scope.get(tgt) {
                    diags.push(Diag {
                        line, col,
                        message: format!("cannot assign to immutable variable `{}` (declare it with `var`)", tgt),
                    });
                }
            }
            if let (Some(t), Some(v)) = (tt, vt) {
                check_int_literal_width(prog, *value, &t, diags);
                check_array_literal(prog, *value, &t, diags);
                if !type_compatible(&t, &v) {
                    diags.push(Diag { line, col, message: format!("cannot assign `{}` to a target of type `{}`", v, t) });
                }
            }
            if let Node::Var(src) = prog.get(*value) {
                let reassign_same = matches!(prog.get(*target), Node::Var(tgt) if tgt == src);
                if !reassign_same && value_owned {
                    if flow.is_borrowed(src) {
                        diags.push(Diag {
                            line, col,
                            message: format!("cannot move `{}` while it is borrowed", src),
                        });
                    }
                    flow.moved.insert(src.clone());
                }
            }
            if let Node::Var(tgt) = prog.get(*target) {
                flow.moved.remove(tgt);
            }
        }
        Node::If { cond, then_body, else_body } => {
            check_expr_type(prog, *cond, scope, "bool", builtins, funcs, uses, flow, diags);
            let mut s1 = scope.clone();
            let snap = flow.borrow_snapshot();
            for &b in then_body {
                check_stmt(prog, b as usize, &mut s1, ret_ty, has_return, builtins, funcs, uses, flow, diags);
            }
            flow.restore_borrows(snap);
            let mut s2 = scope.clone();
            let snap = flow.borrow_snapshot();
            for &b in else_body {
                check_stmt(prog, b as usize, &mut s2, ret_ty, has_return, builtins, funcs, uses, flow, diags);
            }
            flow.restore_borrows(snap);
        }
        Node::While { cond, body } => {
            check_expr_type(prog, *cond, scope, "bool", builtins, funcs, uses, flow, diags);
            let mut s = scope.clone();
            let snap = flow.borrow_snapshot();
            for &b in body {
                check_stmt(prog, b as usize, &mut s, ret_ty, has_return, builtins, funcs, uses, flow, diags);
            }
            flow.restore_borrows(snap);
        }
        Node::For { var, iter, body } => {
            let it = infer_type(prog, *iter, scope, builtins, funcs, uses, flow, diags);
            let iter_owned = it.as_deref().map(is_owned_type).unwrap_or(false);
            if let Some(t) = &it {
                if !matches!(t.as_str(), "list" | "str" | "bytes" | "map" | "any") && !is_array_type(t) {
                    diags.push(Diag { line, col, message: format!("`for` can only iterate over list/str/bytes/map, got `{}`", t) });
                }
            }
            // 循环变量类型跟随被迭代的容器：map 迭代得到键（str），list 元素为 any。
            let elem_ty = match it.as_deref() {
                Some("list") => "any".to_string(),
                Some("str") => "str".to_string(),
                Some("bytes") => "int".to_string(),
                Some("map") => "str".to_string(),
                Some(t) if is_array_type(t) => {
                    let inner = t.trim_start_matches('[').trim_end_matches(']');
                    inner.split(';').next().unwrap_or("any").trim().to_string()
                }
                _ => "any".to_string(),
            };
            let mut s = scope.clone();
            s.insert(var.clone(), (elem_ty, false));
            let snap = flow.borrow_snapshot();
            if iter_owned {
                if let Node::Var(name) = prog.get(*iter) {
                    flow.borrow(name, false, line, col, diags);
                }
            }
            for &b in body {
                check_stmt(prog, b as usize, &mut s, ret_ty, has_return, builtins, funcs, uses, flow, diags);
            }
            flow.restore_borrows(snap);
        }
        Node::Return(val) => {
            *has_return = true;
            if let Some(v) = val {
                if matches!(prog.get(*v),
                    Node::Unary { op: crate::ast::UnOp::Ref | crate::ast::UnOp::RefMut, .. })
                {
                    diags.push(Diag {
                        line, col,
                        message: "borrow cannot escape the function".to_string(),
                    });
                }
                if let Node::Var(src) = prog.get(*v) {
                    if flow.borrow_vars.contains(src) {
                        diags.push(Diag {
                            line, col,
                            message: format!("borrow of `{}` cannot escape the function", src),
                        });
                    }
                    if flow.is_borrowed(src) {
                        diags.push(Diag {
                            line, col,
                            message: format!("cannot move `{}` while it is borrowed", src),
                        });
                    }
                }
                let vt = infer_type(prog, *v, scope, builtins, funcs, uses, flow, diags);
                if let (Some(expected), Some(actual)) = (ret_ty, vt) {
                    check_int_literal_width(prog, *v, expected, diags);
                    check_array_literal(prog, *v, expected, diags);
                    if !type_compatible(expected, &actual) {
                        diags.push(Diag {
                            line, col,
                            message: format!("function declares return type `{}`, but `return` expression has type `{}`", expected, actual),
                        });
                    }
                }
            }
        }
        Node::ExprStmt(e) => {
            infer_type(prog, *e, scope, builtins, funcs, uses, flow, diags);
            if let Node::Call { callee, args } = prog.get(*e) {
                if resolve_callee(callee, uses) == "std::task::send" && args.len() == 2 {
                    if let Node::Var(src) = prog.get(args[1]) {
                        // 只有拥有所有权的类型才按值移动；int/bool/str 等 Copy 语义不动。
                        let owned = scope.get(src).map(|(t, _)| is_owned_type(t)).unwrap_or(true);
                        if owned {
                            if flow.is_borrowed(src) {
                                diags.push(Diag { line, col, message: format!("cannot move `{}` while it is borrowed", src) });
                            }
                            flow.moved.insert(src.clone());
                        }
                    }
                }
                // C 内存所有权：free(p) 消费 p，之后再使用 p 会被 move 检查拦下。
                if crate::stdlib::canonical_name(&resolve_callee(callee, uses)) == "std::core::free" && args.len() == 1 {
                    if let Node::Var(src) = prog.get(args[0]) {
                        if flow.is_borrowed(src) {
                            diags.push(Diag { line, col, message: format!("cannot move `{}` while it is borrowed", src) });
                        }
                        flow.moved.insert(src.clone());
                    }
                }
            }
        }
        Node::Unsafe(body) => {
            let mut s = scope.clone();
            for &b in body {
                check_stmt(prog, b as usize, &mut s, ret_ty, has_return, builtins, funcs, uses, flow, diags);
            }
        }
        _ => {}
    }
}

fn check_expr_type(
    prog: &Program,
    id: u32,
    scope: &HashMap<String, (String, bool)>,
    expected: &str,
    builtins: &HashMap<String, (usize, usize)>,
    funcs: &FuncTable,
    uses: &HashSet<String>,
    flow: &mut Flow,
    diags: &mut Vec<Diag>,
) {
    let (line, col) = prog.span(id);
    if let Some(actual) = infer_type(prog, id, scope, builtins, funcs, uses, flow, diags) {
        if !type_compatible(expected, &actual) {
            diags.push(Diag {
                line, col,
                message: format!("expected type `{}` here, but expression has type `{}`", expected, actual),
            });
        }
    }
}

fn infer_type(
    prog: &Program,
    id: u32,
    scope: &HashMap<String, (String, bool)>,
    builtins: &HashMap<String, (usize, usize)>,
    funcs: &FuncTable,
    uses: &HashSet<String>,
    flow: &mut Flow,
    diags: &mut Vec<Diag>,
) -> Option<String> {
    let (line, col) = prog.span(id);
    match prog.get(id) {
        Node::Int(_) => Some("int".to_string()),
        Node::Range { .. } => Some("list".to_string()), // 区间展开为整数列表
        Node::Try { expr } => {
            let inner = infer_type(prog, *expr, scope, builtins, funcs, uses, flow, diags);
            if let Some(t) = inner {
                if t != "option" && t != "result" && t != "any" {
                    diags.push(Diag {
                        line, col,
                        message: format!("`?` requires an option or result, got `{}`", t),
                    });
                }
            }
            Some("any".to_string())
        }
        Node::Lambda { params, ret, .. } => {
            let ps: Vec<String> = params.iter().map(|(_, t)| t.clone()).collect();
            Some(fn_sig_type(&ps, ret.as_deref().unwrap_or("any")))
        }
        Node::Bool(_) => Some("bool".to_string()),
        Node::Str(_) => Some("str".to_string()),
        Node::List(_) => Some("list".to_string()),
        Node::Map(_) => Some("map".to_string()),
        Node::Var(name) => {
            if flow.moved.contains(name) {
                diags.push(Diag {
                    line, col,
                    message: format!("use of moved value `{}` (use clone() to make an independent copy)", name),
                });
            }
            match scope.get(name) {
                Some((t, _)) => Some(t.clone()),
                None => {
                    // P9-9：函数名在表达式位置出现时是函数值（带签名）。
                    if let Some((_, params, ret)) = funcs.get(name) {
                        let ps: Vec<String> = params.iter().map(|(_, t)| t.clone()).collect();
                        return Some(fn_sig_type(&ps, ret.as_deref().unwrap_or("any")));
                    }
                    diags.push(Diag { line, col, message: format!("undefined variable `{}`", name) });
                    None
                }
            }
        }
        Node::Index { target, .. } => {
            let t = infer_type(prog, *target, scope, builtins, funcs, uses, flow, diags);
            if t.as_deref() == Some("str") {
                Some("str".to_string()) // 字符索引得到单字符字符串
            } else {
                Some("any".to_string())
            }
        }
        Node::Unary { op, expr } => {
            if matches!(op, crate::ast::UnOp::Ref | crate::ast::UnOp::RefMut) {
                if let Node::Var(name) = prog.get(*expr) {
                    flow.borrow(name, matches!(op, crate::ast::UnOp::RefMut), line, col, diags);
                }
            }
            let t = infer_type(prog, *expr, scope, builtins, funcs, uses, flow, diags);
            match op {
                crate::ast::UnOp::Neg => Some("int".to_string()),
                crate::ast::UnOp::Not => Some("bool".to_string()),
                crate::ast::UnOp::Ref | crate::ast::UnOp::RefMut => t,
                // G-3：`*p` 读出指针指向的 8 字节机器字
                crate::ast::UnOp::Deref => Some("int".to_string()),
            }
        }
        Node::Binary { op, lhs, rhs } => {
            let lt = infer_type(prog, *lhs, scope, builtins, funcs, uses, flow, diags);
            infer_type(prog, *rhs, scope, builtins, funcs, uses, flow, diags);
            match op {
                crate::ast::BinOp::Add => {
                    if lt.as_deref() == Some("str") { Some("str".to_string()) } else { Some("int".to_string()) }
                }
                crate::ast::BinOp::Sub | crate::ast::BinOp::Mul
                | crate::ast::BinOp::Div | crate::ast::BinOp::Mod => Some("int".to_string()),
                _ => Some("bool".to_string()),
            }
        }
        Node::Call { callee, args } => {
            let mut arg_types: Vec<Option<String>> = Vec::new();
            for a in args {
                arg_types.push(infer_type(prog, *a, scope, builtins, funcs, uses, flow, diags));
            }
            // P9-9：通过变量调用函数值（`f(1, 2)`，f 的类型是 fn / fn(int,int)->int）。
            if let Some((t, _)) = scope.get(callee) {
                if let Some((params, ret)) = fn_sig_parts(t) {
                    if args.len() != params.len() {
                        diags.push(Diag {
                            line, col,
                            message: format!(
                                "call to `{}` expects {} arguments, got {} (function value has type `{}`)",
                                callee, params.len(), args.len(), t),
                        });
                    } else {
                        for (i, (want, at)) in params.iter().zip(arg_types.iter()).enumerate() {
                            if let Some(at) = at {
                                if !type_compatible(want, at) {
                                    diags.push(Diag {
                                        line, col,
                                        message: format!(
                                            "argument {} of call to `{}` has type `{}`, but the function value expects `{}`",
                                            i + 1, callee, at, want),
                                    });
                                }
                            }
                        }
                    }
                    return Some(ret.to_string());
                }
                if t == "fn" {
                    return Some("any".to_string());
                }
            }
            let resolved = resolve_callee(callee, uses);
            if let Some((_, params, ret)) = funcs.get(&resolved) {
                if args.len() != params.len() {
                    diags.push(Diag {
                        line, col,
                        message: format!("call to `{}` expects {} arguments, got {}", callee, params.len(), args.len()),
                    });
                }
                for (arg, (_, ty)) in args.iter().zip(params.iter()) {
                    check_int_literal_width(prog, *arg, ty, diags);
                    check_array_literal(prog, *arg, ty, diags);
                }
                return ret.clone();
            }
            if let Some((min, max)) = builtins.get(&resolved) {
                if args.len() < *min || args.len() > *max {
                    let expect = if *min == *max { format!("{}", min) } else { format!("{}..{}", min, max) };
                    diags.push(Diag {
                        line, col,
                        message: format!("built-in `{}` expects {} arguments, got {}", callee, expect, args.len()),
                    });
                }
                return match crate::stdlib::canonical_name(&resolved) {
                    "std::fs::read_bytes" => Some("bytes".to_string()),
                    "std::str::split" | "std::str::chars" | "std::core::keys" => Some("list".to_string()),
                    "std::str::join" | "std::encoding::hex_encode" | "std::core::to_str"
                    | "std::encoding::base64_encode" | "std::hash::sha256" | "std::hash::fnv1a"
                    | "std::json::stringify" | "std::time::format_utc"
                    | "std::core::format"
                    | "std::str::trim_start" | "std::str::trim_end" | "std::str::repeat"
                    | "std::str::pad_left" | "std::str::pad_right"
                    | "std::str::upper" | "std::str::lower" | "std::str::trim"
                    | "std::str::replace"
                    | "std::path::join" | "std::path::basename" | "std::path::dirname"
                    | "std::path::extension" | "std::path::normalize"
                    | "std::encoding::utf16_decode" | "std::encoding::url_encode"
                    | "std::encoding::url_decode" | "std::process::read_line"
                    | "std::time::format_local" => Some("str".to_string()),
                    "std::core::sort" | "std::core::reverse" | "std::str::lines"
                    | "std::str::split_whitespace" | "std::core::values" | "std::core::items"
                    => Some("list".to_string()),
                    "std::str::count" | "std::fs::copy" | "std::core::index_of"
                    | "std::core::insert" | "std::fs::write"
                    | "std::process::start" | "std::process::wait" => Some("int".to_string()),
                    "std::fs::metadata" | "std::process::run" | "std::core::merge" => Some("map".to_string()),
                    "std::path::is_absolute" => Some("bool".to_string()),
                    "std::io::read_line" | "std::fs::read_line" | "std::io::read_exact" => Some("str".to_string()),
                    "std::io::flush" => Some("unit".to_string()),
                    "std::fs::read_all" | "std::encoding::utf16_encode" => Some("bytes".to_string()),
                    "std::fs::open" | "std::time::parse_utc" | "std::core::sum"
                    | "std::net::tcp_listen" | "std::net::tcp_accept" | "std::net::tcp_open"
                    | "std::net::tcp_write" | "std::net::udp_bind" | "std::net::udp_send"
                    => Some("int".to_string()),
                    "std::net::tcp_read" | "std::regex::find" | "std::regex::replace" => Some("str".to_string()),
                    "std::regex::is_match" => Some("bool".to_string()),
                    "std::regex::find_all" => Some("list".to_string()),
                    "std::net::local_port" => Some("int".to_string()),
                    "std::net::udp_recv" | "std::net::parse_http_header" => Some("map".to_string()),
                    "std::net::close" | "std::net::set_timeout" => Some("unit".to_string()),
                    "std::core::to_int" | "std::str::len" | "std::str::find" | "std::str::ord"
                    | "std::time::now_ms" | "std::time::now_sec" | "std::math::sqrt"
                    | "std::testing::arena_used"
                    | "std::task::chan" | "std::mmio::read8"
                    | "std::mmio::read16" | "std::mmio::read32"
                    | "std::mmio::read64" => Some("int".to_string()),
                    "std::core::to_bool" | "std::str::contains" | "std::fs::exists"
                    | "std::fs::is_dir" => Some("bool".to_string()),
                    "std::core::to_i8" => Some("i8".to_string()),
                    "std::core::to_i16" => Some("i16".to_string()),
                    "std::core::to_i32" => Some("i32".to_string()),
                    "std::core::to_u8" => Some("u8".to_string()),
                    "std::core::to_u16" => Some("u16".to_string()),
                    "std::core::to_u32" => Some("u32".to_string()),
                    "std::core::to_i64" => Some("i64".to_string()),
                    "std::core::to_u64" => Some("u64".to_string()),
                    "std::option::some" | "std::option::none" => Some("option".to_string()),
                    "std::result::ok" | "std::result::err" => Some("result".to_string()),
                    "std::option::is_some" | "std::option::is_none"
                    | "std::result::is_ok" | "std::result::is_err" => Some("bool".to_string()),
                    "std::option::unwrap" | "std::option::unwrap_or"
                    | "std::result::unwrap" | "std::result::unwrap_or"
                    | "std::result::unwrap_err" => Some("any".to_string()),
                    "std::mmio::barrier" => Some("unit".to_string()),
                    _ => Some("any".to_string()),
                };
            }
            diags.push(Diag {
                line, col,
                message: format!("undefined function `{}` (use `ruc ir --symbols` to inspect available functions)", callee),
            });
            None
        }
        _ => None,
    }
}

fn is_integer_type(t: &str) -> bool {
    matches!(t, "int" | "i8" | "i16" | "i32" | "i64" | "u8" | "u16" | "u32" | "u64")
}

fn strict_int_bounds(t: &str) -> Option<(i64, i64)> {
    match t {
        "i8" => Some((-128, 127)),
        "i16" => Some((-32768, 32767)),
        "i32" => Some((-2_147_483_648, 2_147_483_647)),
        "u8" => Some((0, 255)),
        "u16" => Some((0, 65_535)),
        "u32" => Some((0, 4_294_967_295)),
        "u64" => Some((0, i64::MAX)),
        _ => None,
    }
}

fn const_int(prog: &Program, id: u32) -> Option<i64> {
    match prog.get(id) {
        Node::Int(v) => Some(*v),
        Node::Unary { op: crate::ast::UnOp::Neg, expr } => const_int(prog, *expr).map(|v| v.wrapping_neg()),
        Node::Binary { op, lhs, rhs } => {
            let a = const_int(prog, *lhs)?;
            let b = const_int(prog, *rhs)?;
            match op {
                crate::ast::BinOp::Add => a.checked_add(b),
                crate::ast::BinOp::Sub => a.checked_sub(b),
                crate::ast::BinOp::Mul => a.checked_mul(b),
                crate::ast::BinOp::Div if b != 0 => a.checked_div(b),
                crate::ast::BinOp::Mod if b != 0 => a.checked_rem(b),
                _ => None,
            }
        }
        _ => None,
    }
}

fn check_int_literal_width(
    prog: &Program,
    id: u32,
    ty: &str,
    diags: &mut Vec<Diag>,
) {
    if let Some((lo, hi)) = strict_int_bounds(ty) {
        if let Some(v) = const_int(prog, id) {
            if v < lo || v > hi {
                let (line, col) = prog.span(id);
                diags.push(Diag {
                    line, col,
                    message: format!("integer literal {} does not fit in `{}` (range {}..={})", v, ty, lo, hi),
                });
            }
        }
    }
}

fn array_type_parts(ty: &str) -> Option<(&str, usize)> {
    let inner = ty.strip_prefix('[')?.strip_suffix(']')?;
    let (elem, len) = inner.split_once(';')?;
    Some((elem.trim(), len.trim().parse::<usize>().ok()?))
}

fn check_array_literal(
    prog: &Program,
    id: u32,
    ty: &str,
    diags: &mut Vec<Diag>,
) {
    let (elem_ty, expected) = match array_type_parts(ty) {
        Some(v) => v,
        None => return,
    };
    if let Node::List(items) = prog.get(id) {
        if items.len() != expected {
            let (line, col) = prog.span(id);
            diags.push(Diag {
                line, col,
                message: format!("array type expects {} elements, got {}", expected, items.len()),
            });
        }
        for &item in items {
            check_int_literal_width(prog, item, elem_ty, diags);
        }
    }
}

/// 函数值类型编码：`fn(p1,p2)->ret`；裸 `fn` 表示未知签名。
fn fn_sig_type(params: &[String], ret: &str) -> String {
    format!("fn({})->{}", params.join(","), ret)
}

/// 解析 `fn(p1,p2)->ret`，裸 `fn` 返回 None。
fn fn_sig_parts(t: &str) -> Option<(Vec<String>, String)> {
    let rest = t.strip_prefix("fn(")?;
    let close = rest.find(')')?;
    let inner = &rest[..close];
    let params: Vec<String> = if inner.trim().is_empty() {
        Vec::new()
    } else {
        inner.split(',').map(|s| s.trim().to_string()).collect()
    };
    let ret = rest[close + 1..].strip_prefix("->")?.to_string();
    Some((params, ret))
}

fn type_compatible(declared: &str, actual: &str) -> bool {
    if declared == "fn" && actual.starts_with("fn(") { return true; }
    if actual == "fn" && declared.starts_with("fn(") { return true; }
    declared == "any" || actual == "any" || declared == actual
        || (is_array_type(declared) && actual == "list")
        || (is_integer_type(declared) && is_integer_type(actual))
        || (declared == "int" && actual == "bool") // bool 与 int 在当前实现可互转
}

/// 将短模块别名还原为 `std::...` 全称。
fn is_std_module_name(name: &str) -> bool {
    matches!(name, "io" | "fs" | "str" | "bytes" | "math" | "rand" | "testing" | "hash"
        | "encoding" | "json" | "time" | "env" | "net" | "task" | "assert" | "mmio"
        | "option" | "result" | "atomic" | "path" | "process" | "regex" | "collections" | "iter")
}

/// 登记 `use path [as alias]`：有别名时只登记别名，并保存别名到全路径的映射标记，
/// 供 `resolve_callee` 把 `alias::f` 还原成 `path::f`。
pub fn register_use(uses: &mut HashSet<String>, path: &str, alias: Option<&str>) {
    uses.insert(path.to_string());
    match alias {
        Some(a) => {
            uses.insert(a.to_string());
            uses.insert(format!("@alias:{}={}", a, path));
        }
        None => {
            if let Some(short) = path.rsplit("::").next() {
                uses.insert(short.to_string());
            }
        }
    }
}

pub fn resolve_callee(callee: &str, uses: &HashSet<String>) -> String {
    if callee.starts_with("std::") || !callee.contains("::") {
        return callee.to_string();
    }
    let (first, rest) = match callee.split_once("::") {
        Some(parts) => parts,
        None => return callee.to_string(),
    };
    let marker = format!("@alias:{}=", first);
    if let Some(found) = uses.iter().find(|u| u.starts_with(&marker)) {
        let target = &found[marker.len()..];
        return format!("{}::{}", target, rest);
    }
    if uses.contains(first) && is_std_module_name(first) {
        format!("std::{}", callee)
    } else {
        callee.to_string()
    }
}

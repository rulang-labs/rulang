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

const KNOWN_TYPES: &[&str] = &["int", "bool", "str", "bytes", "list", "map", "unit", "any"];
const KNOWN_EFFECTS: &[&str] = &[
    "std::io", "std::fs", "std::str", "std::bytes", "std::math", "std::rand",
    "std::hash", "std::encoding", "std::json", "std::time", "std::env",
    "std::net", "std::task", "std::assert", "std::mmio",
];

/// Validate a program and return English diagnostics (empty means success).
pub fn check(prog: &Program, builtins: &HashMap<String, (usize, usize)>) -> Vec<Diag> {
    let mut diags = Vec::new();
    let mut funcs: HashMap<String, (usize, Vec<(String, String)>, Option<String>)> = HashMap::new();
    let mut uses: HashSet<String> = HashSet::new();
    let mut globals: HashMap<String, String> = HashMap::new();

    // 第一遍：收集 use、全局量、函数签名
    for &id in &prog.top {
        let (line, col) = prog.span(id);
        match prog.get(id) {
            Node::Use { path } => {
                if !KNOWN_EFFECTS.contains(&path.as_str()) && !path.starts_with("std::") {
                    diags.push(Diag { line, col, message: format!("unknown standard library module `{}`", path) });
                }
                uses.insert(path.clone());
                if let Some(short) = path.rsplit("::").next() {
                    uses.insert(short.to_string());
                }
            }
            Node::Let { name, ty, .. } => {
                if globals.contains_key(name) {
                    diags.push(Diag { line, col, message: format!("global variable `{}` is already defined", name) });
                }
                if let Some(t) = ty {
                    if !KNOWN_TYPES.contains(&t.as_str()) {
                    diags.push(Diag { line, col, message: format!("unknown type `{}`; available types: {}", t, KNOWN_TYPES.join(", ")) });
                    }
                }
                globals.insert(name.clone(), ty.clone().unwrap_or_else(|| "any".to_string()));
            }
            Node::Fn { name, params, ret, .. } => {
                if funcs.contains_key(name) {
                    diags.push(Diag { line, col, message: format!("function `{}` is already defined", name) });
                }
                for (p, t) in params {
                    if !KNOWN_TYPES.contains(&t.as_str()) {
                        diags.push(Diag {
                            line, col,
                            message: format!("function `{}` has parameter `{}` with unknown type `{}`", name, p, t),
                        });
                    }
                }
                if let Some(t) = ret {
                    if !KNOWN_TYPES.contains(&t.as_str()) {
                        diags.push(Diag {
                            line, col,
                            message: format!("function `{}` has unknown return type `{}`", name, t),
                        });
                    }
                }
                funcs.insert(name.clone(), (id as usize, params.clone(), ret.clone()));
            }
            _ => {}
        }
    }

    // 第二遍：函数体与全局初始化
    for &id in &prog.top {
        let (line, col) = prog.span(id);
        match prog.get(id) {
            Node::Let { ty, init, .. } => {
                let scope: HashMap<String, String> = globals.clone();
                let inferred = infer_type(prog, *init, &scope, builtins, &funcs, &uses, &mut diags);
                if let (Some(t), Some(it)) = (ty, inferred) {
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
                    if !KNOWN_EFFECTS.contains(&eff.as_str()) {
                        diags.push(Diag {
                            line, col,
                            message: format!("function `{}` declares unknown capability `{}`", name, eff),
                        });
                    }
                }
                let mut scope: HashMap<String, String> = globals.clone();
                for (p, t) in params {
                    scope.insert(p.clone(), t.clone());
                }
                let mut has_return = false;
                for &sid in body {
                    check_stmt(prog, sid as usize, &mut scope, ret.as_deref(), &mut has_return,
                        builtins, &funcs, &uses, &mut diags);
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
    diags
}

type FuncTable = HashMap<String, (usize, Vec<(String, String)>, Option<String>)>;

fn check_stmt(
    prog: &Program,
    id: usize,
    scope: &mut HashMap<String, String>,
    ret_ty: Option<&str>,
    has_return: &mut bool,
    builtins: &HashMap<String, (usize, usize)>,
    funcs: &FuncTable,
    uses: &HashSet<String>,
    diags: &mut Vec<Diag>,
) {
    let sid = id as u32;
    let (line, col) = prog.span(sid);
    match prog.get(sid) {
        Node::Let { name, ty, init, .. } => {
            let it = infer_type(prog, *init, scope, builtins, funcs, uses, diags);
            let declared = match ty {
                Some(t) => {
                    if !KNOWN_TYPES.contains(&t.as_str()) {
                        diags.push(Diag { line, col, message: format!("unknown type `{}`", t) });
                    }
                    if let Some(ref actual) = it {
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
            scope.insert(name.clone(), declared);
        }
        Node::Assign { target, value } => {
            infer_type(prog, *target, scope, builtins, funcs, uses, diags);
            let vt = infer_type(prog, *value, scope, builtins, funcs, uses, diags);
            let tt = infer_type(prog, *target, scope, builtins, funcs, uses, diags);
            if let (Some(t), Some(v)) = (tt, vt) {
                if !type_compatible(&t, &v) {
                    diags.push(Diag { line, col, message: format!("cannot assign `{}` to a target of type `{}`", v, t) });
                }
            }
        }
        Node::If { cond, then_body, else_body } => {
            check_expr_type(prog, *cond, scope, "bool", builtins, funcs, uses, diags);
            let mut s1 = scope.clone();
            for &b in then_body {
                check_stmt(prog, b as usize, &mut s1, ret_ty, has_return, builtins, funcs, uses, diags);
            }
            let mut s2 = scope.clone();
            for &b in else_body {
                check_stmt(prog, b as usize, &mut s2, ret_ty, has_return, builtins, funcs, uses, diags);
            }
        }
        Node::While { cond, body } => {
            check_expr_type(prog, *cond, scope, "bool", builtins, funcs, uses, diags);
            let mut s = scope.clone();
            for &b in body {
                check_stmt(prog, b as usize, &mut s, ret_ty, has_return, builtins, funcs, uses, diags);
            }
        }
        Node::For { var, iter, body } => {
            let it = infer_type(prog, *iter, scope, builtins, funcs, uses, diags);
            if let Some(t) = it {
                if !matches!(t.as_str(), "list" | "str" | "bytes" | "map") {
                    diags.push(Diag { line, col, message: format!("`for` can only iterate over list/str/bytes/map, got `{}`", t) });
                }
            }
            let mut s = scope.clone();
            s.insert(var.clone(), "int".to_string());
            for &b in body {
                check_stmt(prog, b as usize, &mut s, ret_ty, has_return, builtins, funcs, uses, diags);
            }
        }
        Node::Return(val) => {
            *has_return = true;
            if let Some(v) = val {
                let vt = infer_type(prog, *v, scope, builtins, funcs, uses, diags);
                if let (Some(expected), Some(actual)) = (ret_ty, vt) {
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
            infer_type(prog, *e, scope, builtins, funcs, uses, diags);
        }
        _ => {}
    }
}

fn check_expr_type(
    prog: &Program,
    id: u32,
    scope: &HashMap<String, String>,
    expected: &str,
    builtins: &HashMap<String, (usize, usize)>,
    funcs: &FuncTable,
    uses: &HashSet<String>,
    diags: &mut Vec<Diag>,
) {
    let (line, col) = prog.span(id);
    if let Some(actual) = infer_type(prog, id, scope, builtins, funcs, uses, diags) {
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
    scope: &HashMap<String, String>,
    builtins: &HashMap<String, (usize, usize)>,
    funcs: &FuncTable,
    uses: &HashSet<String>,
    diags: &mut Vec<Diag>,
) -> Option<String> {
    let (line, col) = prog.span(id);
    match prog.get(id) {
        Node::Int(_) => Some("int".to_string()),
        Node::Range { .. } => Some("list".to_string()), // 区间展开为整数列表
        Node::Bool(_) => Some("bool".to_string()),
        Node::Str(_) => Some("str".to_string()),
        Node::List(_) => Some("list".to_string()),
        Node::Map(_) => Some("map".to_string()),
        Node::Var(name) => match scope.get(name) {
            Some(t) => Some(t.clone()),
            None => {
                diags.push(Diag { line, col, message: format!("undefined variable `{}`", name) });
                None
            }
        },
        Node::Index { target, .. } => {
            let t = infer_type(prog, *target, scope, builtins, funcs, uses, diags);
            if t.as_deref() == Some("str") {
                Some("str".to_string()) // 字符索引得到单字符字符串
            } else {
                Some("any".to_string())
            }
        }
        Node::Unary { op, expr } => {
            let t = infer_type(prog, *expr, scope, builtins, funcs, uses, diags);
            match op {
                crate::ast::UnOp::Neg => Some("int".to_string()),
                crate::ast::UnOp::Not => Some("bool".to_string()),
            }
            .filter(|_| t.is_some())
        }
        Node::Binary { op, lhs, rhs } => {
            let lt = infer_type(prog, *lhs, scope, builtins, funcs, uses, diags);
            infer_type(prog, *rhs, scope, builtins, funcs, uses, diags);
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
            for a in args {
                infer_type(prog, *a, scope, builtins, funcs, uses, diags);
            }
            let resolved = resolve_callee(callee, uses);
            if let Some((_, params, ret)) = funcs.get(&resolved) {
                if args.len() != params.len() {
                    diags.push(Diag {
                        line, col,
                        message: format!("call to `{}` expects {} arguments, got {}", callee, params.len(), args.len()),
                    });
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
                return match resolved.as_str() {
                    "std::fs::read_bytes" => Some("bytes".to_string()),
                    "std::str::join" | "std::encoding::hex_encode" | "std::core::to_str"
                    | "std::encoding::base64_encode" | "std::hash::sha256" | "std::hash::fnv1a"
                    | "std::json::stringify" | "std::time::format_utc" => Some("str".to_string()),
                    "std::core::to_int" | "std::str::len" | "std::str::find" | "std::str::ord"
                    | "std::time::now_ms" | "std::time::now_sec" | "std::math::sqrt"
                    | "std::task::chan" | "std::mmio::read32" => Some("int".to_string()),
                    "std::core::to_bool" | "std::str::contains" | "std::fs::exists" => Some("bool".to_string()),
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

fn type_compatible(declared: &str, actual: &str) -> bool {
    declared == "any" || actual == "any" || declared == actual
        || (declared == "int" && actual == "bool") // bool 与 int 在当前实现可互转
}

/// 将短模块别名还原为 `std::...` 全称。
pub fn resolve_callee(callee: &str, uses: &HashSet<String>) -> String {
    if callee.starts_with("std::") || !callee.contains("::") {
        return callee.to_string();
    }
    let first = callee.split("::").next().unwrap_or("");
    if uses.contains(first) {
        format!("std::{}", callee)
    } else {
        callee.to_string()
    }
}

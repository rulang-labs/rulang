//! Token / AST / 16B IR 的人类可读与 JSON 导出，供 AI 自省与调试。

use crate::ast::{Node, Program};
use crate::bc::{Bytecode, Const};
use crate::lexer::Token;
use crate::opcode::Instr;

pub(crate) fn json_escape(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn dump_tokens(tokens: &[Token], json: bool) -> String {
    if json {
        let items: Vec<String> = tokens.iter().map(|t| {
            format!("{{\"kind\":\"{}\",\"text\":{},\"line\":{},\"col\":{}}}",
                t.kind.name(), json_escape(&t.lexeme), t.line, t.col)
        }).collect();
        format!("[{}]", items.join(","))
    } else {
        let mut s = String::from("=== Token stream ===\n");
        for t in tokens {
            s.push_str(&format!("{:>3}:{:<3}  {:<10} {}\n", t.line, t.col, t.kind.name(), t.lexeme));
        }
        s
    }
}

pub fn dump_ast(prog: &Program, json: bool) -> String {
    if json {
        let items: Vec<String> = prog.top.iter().map(|&id| {
            let (line, col) = prog.span(id);
            format!("{{\"line\":{},\"col\":{},\"node\":{}}}", line, col, json_escape(&format!("{:?}", prog.get(id))))
        }).collect();
        format!("[{}]", items.join(","))
    } else {
        let mut s = String::from("=== AST (flat Arena, u32 indices) ===\n");
        for (i, node) in prog.arena.iter().enumerate() {
            let (l, c) = prog.spans[i];
            s.push_str(&format!("#{:>4} {:>3}:{:<3} {:?}\n", i, l, c, node));
        }
        s
    }
}

pub fn dump_bytecode(bc: &Bytecode, json: bool) -> String {
    if json {
        let consts: Vec<String> = bc.consts.iter().map(|c| match c {
            Const::Int(i) => format!("{{\"tag\":\"int\",\"value\":{}}}", i),
            Const::Bool(b) => format!("{{\"tag\":\"bool\",\"value\":{}}}", b),
            Const::Str(s) => format!("{{\"tag\":\"str\",\"value\":{}}}", json_escape(s)),
            Const::Bytes(b) => format!("{{\"tag\":\"bytes\",\"len\":{}}}", b.len()),
        }).collect();
        let funcs: Vec<String> = bc.funcs.iter().map(|f| {
            let code: Vec<String> = f.code.iter().enumerate().map(|(pc, ins)| {
                format!("{{\"pc\":{},\"op\":\"{}\",\"a\":{},\"b\":{},\"c\":{},\"d\":{}}}",
                    pc, Instr::mnemonic(ins.op), ins.a, ins.b, ins.c, ins.d)
            }).collect();
            format!("{{\"name\":{},\"params\":{},\"locals\":{},\"effects\":[{}],\"code\":[{}]}}",
                json_escape(&f.name), f.param_count, f.local_count,
                f.effects.iter().map(|e| json_escape(e)).collect::<Vec<_>>().join(","),
                code.join(","))
        }).collect();
        format!("{{\"magic\":\"RUBC0001\",\"entry\":{},\"consts\":[{}],\"funcs\":[{}]}}",
            bc.entry, consts.join(","), funcs.join(","))
    } else {
        let mut s = String::from("=== Constant pool ===\n");
        for (i, c) in bc.consts.iter().enumerate() {
            let t = match c {
                Const::Int(v) => format!("int {}", v),
                Const::Bool(b) => format!("bool {}", b),
                Const::Str(v) => format!("str {}", json_escape(v)),
                Const::Bytes(v) => format!("bytes({})", v.len()),
            };
            s.push_str(&format!("#{:>3}  {}\n", i, t));
        }
        s.push_str("\n=== Functions (fixed 16-byte IR) ===\n");
        for (fi, f) in bc.funcs.iter().enumerate() {
            s.push_str(&format!("fn {}  [fi={}, params={}, locals={}, effects={:?}]\n",
                f.name, fi, f.param_count, f.local_count, f.effects));
            for (pc, ins) in f.code.iter().enumerate() {
                s.push_str(&format!("  {:>4}: {:<12} a={:<4} b={:<4} c={:<4} d={}\n",
                    pc, Instr::mnemonic(ins.op), ins.a, ins.b, ins.c, ins.d));
            }
        }
        s.push_str(&format!("\nEntry function index: {}\n", bc.entry));
        s
    }
}

/// 简要符号表，方便 AI 快速了解可用函数与声明的能力。
pub fn dump_symbols(prog: &Program) -> String {
    let mut s = String::from("=== Symbol table ===\n");
    for &id in &prog.top {
        if let Node::Fn { name, params, ret, effects, is_test, .. } = prog.get(id) {
            let ps: Vec<String> = params.iter().map(|(n, t)| format!("{}: {}", n, t)).collect();
            let r = ret.as_deref().unwrap_or("unit");
            s.push_str(&format!("fn {}({}) -> {}{}{}\n",
                name, ps.join(", "), r,
                if *is_test { "  #[test]" } else { "" },
                if effects.is_empty() { String::new() } else { format!("  needs={:?}", effects) }));
        }
    }
    s
}

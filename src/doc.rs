//! `ruc doc`：从 `///` 文档注释生成模块文档（Markdown / JSON）。
//!
//! 实现为逐行扫描，不改动 lexer 的 token 流（避免影响自举不变点）。

use crate::ir_dump::json_escape;

pub struct DocItem {
    pub line: u32,
    pub kind: &'static str,
    pub name: String,
    pub signature: String,
    pub doc: Vec<String>,
}

/// 从源码抽取带 `///` 文档注释的声明。
pub fn collect(src: &str) -> Vec<DocItem> {
    let mut items: Vec<DocItem> = Vec::new();
    let mut pending: Vec<String> = Vec::new();
    let mut is_test = false;

    for (idx, raw) in src.lines().enumerate() {
        let line_no = idx as u32 + 1;
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix("///") {
            pending.push(rest.strip_prefix(' ').unwrap_or(rest).to_string());
            continue;
        }
        if trimmed.is_empty() {
            pending.clear();
            is_test = false;
            continue;
        }
        if trimmed.starts_with("#[") {
            if trimmed.starts_with("#[test]") { is_test = true; }
            continue;
        }
        if pending.is_empty() {
            is_test = false;
            continue;
        }
        let (kind, sig) = match trimmed {
            t if t.starts_with("fn ") => ("fn", signature_of(t, '{')),
            t if t.starts_with("let ") => ("let", signature_of(t, '=')),
            t if t.starts_with("var ") => ("var", signature_of(t, '=')),
            _ => { pending.clear(); is_test = false; continue; }
        };
        let name = declaration_name(&sig, kind);
        items.push(DocItem {
            line: line_no,
            kind: if is_test { "test" } else { kind },
            name,
            signature: sig,
            doc: std::mem::take(&mut pending),
        });
        is_test = false;
    }
    items
}

fn signature_of(line: &str, stop: char) -> String {
    match line.find(stop) {
        Some(i) => line[..i].trim().to_string(),
        None => line.trim().to_string(),
    }
}

fn declaration_name(sig: &str, kind: &str) -> String {
    let rest = match kind {
        "fn" => sig.strip_prefix("fn ").unwrap_or(sig),
        "let" => sig.strip_prefix("let ").unwrap_or(sig),
        "var" => sig.strip_prefix("var ").unwrap_or(sig),
        _ => sig,
    };
    let end = rest.find(|c: char| c == '(' || c == ':' || c == ' ' || c == '=').unwrap_or(rest.len());
    rest[..end].trim().to_string()
}

pub fn to_markdown(title: &str, items: &[DocItem]) -> String {
    let mut out = format!("# {}\n", title);
    for it in items {
        out.push_str(&format!("\n## {}\n\n", it.signature));
        for d in &it.doc {
            out.push_str(&format!("{}\n", d));
        }
    }
    out
}

pub fn to_json(items: &[DocItem]) -> String {
    let mut out = String::from("[\n");
    for (i, it) in items.iter().enumerate() {
        let doc: Vec<String> = it.doc.iter().map(|d| json_escape(d)).collect();
        out.push_str(&format!(
            "  {{\"line\": {}, \"kind\": {}, \"name\": {}, \"signature\": {}, \"doc\": [{}]}}{}\n",
            it.line, json_escape(it.kind), json_escape(&it.name), json_escape(&it.signature),
            doc.join(", "),
            if i + 1 == items.len() { "" } else { "," }));
    }
    out.push_str("]\n");
    out
}

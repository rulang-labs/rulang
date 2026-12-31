//! 机器可读的语言规范（`ruc spec --json`），供 AI / 工具链自省。
//!
//! 事实来源：`sema` 的类型与能力列表、`stdlib` 的内建签名、`native` 的目标表；
//! 关键字与运算符表与 `lexer.rs` 保持同步。

use crate::ir_dump::json_escape;

pub const EDITION: &str = "ru0.1";

/// 关键字（与 `lexer.rs` 的关键字映射保持同步）。
pub const KEYWORDS: &[&str] = &[
    "fn", "let", "var", "if", "else", "while", "for", "in",
    "return", "break", "continue", "use", "needs", "true", "false",
];

/// 运算符（按 lexer 的最长匹配顺序）。
pub const OPERATORS: &[&str] = &[
    "::", "..", "==", "!=", "<=", ">=", "&&", "||",
    "+", "-", "*", "/", "%", "<", ">", "=", "!", "(", ")", "{", "}",
    "[", "]", ",", ":", ".",
];

const DIAGNOSTIC_CATEGORIES: &[&str] = &["lexer", "parser", "semantic", "runtime"];

fn json_str_list(items: &[&str]) -> String {
    let parts: Vec<String> = items.iter().map(|s| json_escape(s)).collect();
    format!("[{}]", parts.join(", "))
}

pub fn json() -> String {
    let mut s = String::new();
    s.push_str("{\n");
    s.push_str("  \"language\": \"rulang\",\n");
    s.push_str(&format!("  \"edition\": {},\n", json_escape(EDITION)));
    s.push_str("  \"file_extension\": \".ru\",\n");
    s.push_str(&format!("  \"bytecode_magic\": {},\n",
        json_escape(&String::from_utf8_lossy(crate::bc::MAGIC))));
    s.push_str("  \"entry\": \"main\",\n");
    s.push_str(&format!("  \"keywords\": {},\n", json_str_list(KEYWORDS)));
    s.push_str(&format!("  \"types\": {},\n", json_str_list(crate::sema::KNOWN_TYPES)));
    s.push_str(&format!("  \"effects\": {},\n", json_str_list(crate::sema::KNOWN_EFFECTS)));
    s.push_str(&format!("  \"operators\": {},\n", json_str_list(OPERATORS)));
    s.push_str(&format!("  \"diagnostic_categories\": {},\n", json_str_list(DIAGNOSTIC_CATEGORIES)));

    let mut arities: Vec<(String, usize, usize)> = crate::stdlib::builtin_arities()
        .into_iter().map(|(k, (lo, hi))| (k, lo, hi)).collect();
    arities.sort();
    s.push_str("  \"builtins\": [\n");
    for (i, (name, lo, hi)) in arities.iter().enumerate() {
        let max = if *hi >= usize::MAX / 2 { "null".to_string() } else { hi.to_string() };
        s.push_str(&format!(
            "    {{\"name\": {}, \"min_args\": {}, \"max_args\": {}}}{}\n",
            json_escape(name), lo, max, if i + 1 == arities.len() { "" } else { "," }));
    }
    s.push_str("  ],\n");

    let host = crate::native::Target::host();
    s.push_str(&format!("  \"host_target\": {},\n", json_escape(host.name())));
    s.push_str("  \"targets\": [\n");
    for (i, info) in crate::native::TARGETS.iter().enumerate() {
        let rejected: Vec<&str> = info.rejected.iter().map(|(m, _)| *m).collect();
        s.push_str(&format!(
            "    {{\"name\": {}, \"arch\": {}, \"format\": {}, \"os\": {}, \"ext\": {}, \"aliases\": {}, \"rejected\": {}}}{}\n",
            json_escape(info.name), json_escape(info.arch), json_escape(info.format),
            json_escape(info.os), json_escape(info.ext),
            json_str_list(info.aliases), json_str_list(&rejected),
            if i + 1 == crate::native::TARGETS.len() { "" } else { "," }));
    }
    s.push_str("  ],\n");
    s.push_str("  \"cpu_levels\": [\n");
    for (i, l) in crate::cpu::LEVELS.iter().enumerate() {
        s.push_str(&format!(
            "    {{\"name\": {}, \"arch\": {}, \"features\": {}}}{}\n",
            json_escape(l.name), json_escape(l.arch), json_str_list(l.features),
            if i + 1 == crate::cpu::LEVELS.len() { "" } else { "," }));
    }
    s.push_str("  ],\n");
    s.push_str("  \"diagnostics\": [\n");
    for (i, info) in crate::diag::DIAGNOSTICS.iter().enumerate() {
        s.push_str(&format!(
            "    {{\"code\": {}, \"category\": {}, \"help\": {}, \"fix\": {}}}{}\n",
            json_escape(info.code), json_escape(info.category),
            json_escape(info.help), json_escape(info.fix),
            if i + 1 == crate::diag::DIAGNOSTICS.len() { "" } else { "," }));
    }
    s.push_str("]\n");
    s.push_str("}\n");
    s
}

/// 人类可读的规范摘要（`ruc spec` 不带 `--json`）。
pub fn summary() -> String {
    let host = crate::native::Target::host();
    format!(
        "rulang spec (edition {})\n  keywords: {}\n  types: {}\n  effects: {}\n  builtins: {}\n  targets: {} (host {})\n  cpu_levels: {}\n",
        EDITION,
        KEYWORDS.join(" "),
        crate::sema::KNOWN_TYPES.join(" "),
        crate::sema::KNOWN_EFFECTS.join(" "),
        crate::stdlib::builtin_arities().len(),
        crate::native::TARGETS.len(),
        host.name(),
        crate::cpu::LEVELS.len(),
    )
}

//! 稳定诊断错误码与解释表（P7-2）。
//!
//! 错误码格式：`L###`（词法）、`P###`（语法）、`S###`（语义）。
//! 归类按「分类 + 消息前缀」匹配；消息模板即契约，改消息时要同步本表，
//! 未登记的诊断落到分类默认码（`L999` / `P999` / `S999`）。

pub struct DiagInfo {
    pub code: &'static str,
    pub category: &'static str,
    /// 诊断消息模板的静态前缀（用于归类，不在 JSON 里输出）
    pub prefix: &'static str,
    pub help: &'static str,
    pub fix: &'static str,
}

pub const DIAGNOSTICS: &[DiagInfo] = &[
    // ── 词法 ──
    DiagInfo { code: "L001", category: "lexer", prefix: "block comment nesting exceeds",
        help: "block comments can nest at most 64 levels", fix: "reduce nesting depth" },
    DiagInfo { code: "L002", category: "lexer", prefix: "unterminated block comment",
        help: "every `/*` needs a matching `*/`", fix: "close the block comment with `*/`" },
    DiagInfo { code: "L003", category: "lexer", prefix: "string literal cannot span lines",
        help: "string literals are single-line", fix: "use `\\n` for a newline" },
    DiagInfo { code: "L004", category: "lexer", prefix: "incomplete string escape sequence",
        help: "an escape sequence is `\\` followed by a character", fix: "complete or remove the trailing backslash" },
    DiagInfo { code: "L005", category: "lexer", prefix: "Unicode escape must use the form",
        help: "Unicode escapes use `\\u{hex}`", fix: "write `\\u{1F600}` style escapes" },
    DiagInfo { code: "L006", category: "lexer", prefix: "Unicode escape is missing closing brace",
        help: "Unicode escapes use `\\u{hex}`", fix: "add the closing `}`" },
    DiagInfo { code: "L007", category: "lexer", prefix: "invalid Unicode code point",
        help: "the hex digits are not a valid code point", fix: "use hex digits only" },
    DiagInfo { code: "L008", category: "lexer", prefix: "Unicode code point",
        help: "the value is not a valid Unicode scalar value", fix: "use a legal code point" },
    DiagInfo { code: "L009", category: "lexer", prefix: "unknown escape",
        help: "supported escapes: \\n \\t \\r \\0 \\\" \\\\ \\u{...}", fix: "use a supported escape" },
    DiagInfo { code: "L010", category: "lexer", prefix: "unterminated string literal",
        help: "every string literal needs a closing quote", fix: "add the closing `\"`" },
    DiagInfo { code: "L011", category: "lexer", prefix: "unknown character literal escape",
        help: "character literals only support simple escapes", fix: "use `'a'` or a supported escape" },
    DiagInfo { code: "L012", category: "lexer", prefix: "character literal must contain exactly one character",
        help: "character literals hold a single character", fix: "use `'a'` or a string literal" },
    DiagInfo { code: "L013", category: "lexer", prefix: "unterminated attribute",
        help: "attributes use `#[name]`", fix: "close the attribute with `]`" },
    DiagInfo { code: "L014", category: "lexer", prefix: "integer literal is missing digits",
        help: "integer literals need at least one digit", fix: "add digits after the prefix" },
    DiagInfo { code: "L015", category: "lexer", prefix: "is outside the 64-bit range",
        help: "integers are signed 64-bit", fix: "use a value within the i64 range" },
    DiagInfo { code: "L016", category: "lexer", prefix: "floating-point literals are not supported",
        help: "rulang has `int` only", fix: "use integers or ratios" },
    DiagInfo { code: "L017", category: "lexer", prefix: "unrecognized character",
        help: "the character is not part of the language", fix: "remove or replace the character" },

    // ── 语法 ──
    DiagInfo { code: "P007", category: "parser", prefix: "expected an expression",
        help: "an expression was expected here", fix: "supply a valid expression" },
    DiagInfo { code: "P002", category: "parser", prefix: "attribute `#[",
        help: "only `#[test]` is supported", fix: "use `#[test]` or remove the attribute" },
    DiagInfo { code: "P003", category: "parser", prefix: "`let ",
        help: "`let` bindings always need an initializer", fix: "write `let x = initial_value;`" },
    DiagInfo { code: "P004", category: "parser", prefix: "left side of assignment must be",
        help: "assignment targets must be a variable or an index", fix: "assign to `x` or `a[i]`" },
    DiagInfo { code: "P005", category: "parser", prefix: "integer `",
        help: "the integer literal does not fit in i64", fix: "use a smaller value" },
    DiagInfo { code: "P006", category: "parser", prefix: "is a module path and can only be used",
        help: "module paths are only valid as call callees", fix: "call it as `module::function(...)`" },
    DiagInfo { code: "P001", category: "parser", prefix: "expected ",
        help: "the parser expected a specific token here", fix: "check the missing punctuation or keyword" },

    // ── 语义 ──
    DiagInfo { code: "S001", category: "semantic", prefix: "unknown standard library module",
        help: "the `use` path is not a known std module", fix: "see `ruc spec` for the module list" },
    DiagInfo { code: "S002", category: "semantic", prefix: "global variable",
        help: "top-level globals must be unique", fix: "rename one of the globals" },
    DiagInfo { code: "S005", category: "semantic", prefix: "has parameter",
        help: "parameter types must be known types", fix: "use a valid type name" },
    DiagInfo { code: "S006", category: "semantic", prefix: "has unknown return type",
        help: "return types must be known types", fix: "use a valid type name" },
    DiagInfo { code: "S008", category: "semantic", prefix: "declares unknown capability",
        help: "capabilities must be declared in `needs`", fix: "use one of the listed capability names" },
    DiagInfo { code: "S009", category: "semantic", prefix: "has no `return` statement",
        help: "a function with a return type must return a value", fix: "add a `return` statement" },
    DiagInfo { code: "S004", category: "semantic", prefix: "is already defined",
        help: "functions are identified by name", fix: "rename the duplicate function" },
    DiagInfo { code: "S007", category: "semantic", prefix: "global type annotation is",
        help: "the initializer type does not match the annotation", fix: "fix the annotation or the initializer" },
    DiagInfo { code: "S003", category: "semantic", prefix: "unknown type",
        help: "the type name is not part of the language", fix: "use `ruc spec` to list valid types" },
    DiagInfo { code: "S010", category: "semantic", prefix: "is annotated as",
        help: "the annotated type and the initializer disagree", fix: "fix the annotation or the initializer" },
    DiagInfo { code: "S011", category: "semantic", prefix: "cannot assign",
        help: "the assigned value has the wrong type", fix: "assign a value of the target type" },
    DiagInfo { code: "S012", category: "semantic", prefix: "can only iterate over",
        help: "`for` works on list/str/bytes/map", fix: "iterate over a supported container" },
    DiagInfo { code: "S013", category: "semantic", prefix: "function declares return type",
        help: "the returned expression has the wrong type", fix: "return a value of the declared type" },
    DiagInfo { code: "S014", category: "semantic", prefix: "expected type `",
        help: "the expression has a different type", fix: "coerce explicitly (str()/int()/bool())" },
    DiagInfo { code: "S015", category: "semantic", prefix: "requires an option or result",
        help: "`?` only works on option/result values", fix: "use `?` on an option or result" },
    DiagInfo { code: "S016", category: "semantic", prefix: "use of moved value",
        help: "owned values (list/map/bytes) move on assignment", fix: "call `clone()` to make an independent copy" },
    DiagInfo { code: "S017", category: "semantic", prefix: "undefined variable",
        help: "the variable is not in scope", fix: "declare it with `let`/`var` or fix the name" },
    DiagInfo { code: "S018", category: "semantic", prefix: "call to `",
        help: "the call has the wrong number of arguments", fix: "match the function signature" },
    DiagInfo { code: "S019", category: "semantic", prefix: "built-in `",
        help: "the built-in has a fixed arity", fix: "pass the expected number of arguments" },
    DiagInfo { code: "S020", category: "semantic", prefix: "undefined function",
        help: "the callee is not defined", fix: "define the function or check the name" },
    DiagInfo { code: "S021", category: "semantic", prefix: "does not fit in",
        help: "the literal does not fit in the target integer type", fix: "use a value in range" },
    DiagInfo { code: "S022", category: "semantic", prefix: "array type expects",
        help: "fixed-size array literal has the wrong element count", fix: "match the declared length" },
    DiagInfo { code: "S023", category: "semantic", prefix: "call to extern function",
        help: "extern functions are the raw FFI layer and may only be called inside `unsafe { ... }`", fix: "wrap the call in an `unsafe { ... }` block" },
];

fn default_code(category: &str) -> &'static str {
    match category {
        "lexer" => "L999",
        "parser" => "P999",
        _ => "S999",
    }
}

/// 按分类 + 消息前缀归类诊断；未登记的诊断返回分类默认码。
pub fn classify(category: &str, message: &str) -> &'static DiagInfo {
    for info in DIAGNOSTICS {
        if info.category == category && message.contains(info.prefix) {
            return info;
        }
    }
    // 未登记：返回一个静态默认条目
    match category {
        "lexer" => &FALLBACK[0],
        "parser" => &FALLBACK[1],
        _ => &FALLBACK[2],
    }
}

static FALLBACK: &[DiagInfo] = &[
    DiagInfo { code: "L999", category: "lexer", prefix: "", help: "unclassified lexer diagnostic", fix: "" },
    DiagInfo { code: "P999", category: "parser", prefix: "", help: "unclassified parser diagnostic", fix: "" },
    DiagInfo { code: "S999", category: "semantic", prefix: "", help: "unclassified semantic diagnostic", fix: "" },
];

/// 按错误码查解释（`ruc explain <code>`）。
pub fn explain(code: &str) -> Option<&'static DiagInfo> {
    let up = code.trim().to_ascii_uppercase();
    DIAGNOSTICS.iter().find(|d| d.code == up)
        .or_else(|| FALLBACK.iter().find(|d| d.code == up))
}

/// `ruc spec --json` 用的一行 JSON 摘要（code + category + help）。
pub fn spec_entries() -> Vec<(&'static str, &'static str, &'static str, &'static str)> {
    DIAGNOSTICS.iter().map(|d| (d.code, d.category, d.help, d.fix)).collect()
}

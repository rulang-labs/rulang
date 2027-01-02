//! rulang 词法分析器。
//!
//! 设计要点：
//! - 完整 UTF-8 支持：中文行注释、可嵌套块注释、中文标识符、中文字符串；
//! - 状态机保持“有限状态 + 有界嵌套 + 显式溢出回退”的形态，未来可直接映射到
//!   monoid 前缀扫描（参见 study/poc/rust_monoid_lex 与 docs/设计目标.md §3）；
//! - 所有错误用中文报告，并带精确行列。

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokKind {
    Ident,
    Int,
    Str,
    // 关键字
    Fn,
    Let,
    Var,
    If,
    Else,
    While,
    For,
    In,
    Return,
    Break,
    Continue,
    Use,
    Needs,
    True,
    False,
    Attr,
    // 运算符与标点
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Assign,
    EqEq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    AndAnd,
    Amp,
    OrOr,
    Bang,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Semi,
    Colon,
    ColonColon,
    Dot,
    DotDot,
    Arrow,
    Question,
    Eof,
}

impl TokKind {
    pub fn name(self) -> &'static str {
        match self {
            TokKind::Ident => "identifier",
            TokKind::Int => "integer",
            TokKind::Str => "string",
            TokKind::Fn => "fn",
            TokKind::Let => "let",
            TokKind::Var => "var",
            TokKind::If => "if",
            TokKind::Else => "else",
            TokKind::While => "while",
            TokKind::For => "for",
            TokKind::In => "in",
            TokKind::Return => "return",
            TokKind::Break => "break",
            TokKind::Continue => "continue",
            TokKind::Use => "use",
            TokKind::Needs => "needs",
            TokKind::True => "true",
            TokKind::False => "false",
            TokKind::Attr => "attribute",
            TokKind::Plus => "+",
            TokKind::Minus => "-",
            TokKind::Star => "*",
            TokKind::Slash => "/",
            TokKind::Percent => "%",
            TokKind::Assign => "=",
            TokKind::EqEq => "==",
            TokKind::Ne => "!=",
            TokKind::Lt => "<",
            TokKind::Le => "<=",
            TokKind::Gt => ">",
            TokKind::Ge => ">=",
            TokKind::AndAnd => "&&",
            TokKind::Amp => "&",
            TokKind::OrOr => "||",
            TokKind::Bang => "!",
            TokKind::LParen => "(",
            TokKind::RParen => ")",
            TokKind::LBrace => "{",
            TokKind::RBrace => "}",
            TokKind::LBracket => "[",
            TokKind::RBracket => "]",
            TokKind::Comma => ",",
            TokKind::Semi => ";",
            TokKind::Colon => ":",
            TokKind::ColonColon => "::",
            TokKind::Dot => ".",
            TokKind::DotDot => "..",
            TokKind::Arrow => "->",
            TokKind::Question => "?",
            TokKind::Eof => "end of file",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    pub kind: TokKind,
    pub lexeme: String,
    pub line: u32,
    pub col: u32,
}

impl Token {
    pub fn desc(&self) -> String {
        if self.kind == TokKind::Ident || self.kind == TokKind::Int || self.kind == TokKind::Str {
            format!("{} `{}`", self.kind.name(), self.lexeme)
        } else {
            format!("`{}`", self.kind.name())
        }
    }
}

/// Lexer error with source line, column, and an English ASCII message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LexError {
    pub line: u32,
    pub col: u32,
    pub message: String,
}

/// 最大块注释嵌套深度（有界状态，超出时显式报错而不是静默错误）。
const MAX_BLOCK_COMMENT_DEPTH: usize = 64;

pub fn lex(src: &str) -> Result<Vec<Token>, LexError> {
    let chars: Vec<(usize, char)> = src.char_indices().collect();
    let n = chars.len();
    let mut i = 0usize;
    let mut line = 1u32;
    let mut col = 1u32;
    let mut out = Vec::new();

    while i < n {
        let (_, ch) = chars[i];
        // 行注释：// 到行尾
        if ch == '/' && i + 1 < n && chars[i + 1].1 == '/' {
            while i < n && chars[i].1 != '\n' {
                i += 1;
            }
            continue;
        }
        // 块注释：支持嵌套，深度有界
        if ch == '/' && i + 1 < n && chars[i + 1].1 == '*' {
            let start_line = line;
            let start_col = col;
            i += 2;
            col += 2;
            let mut depth = 1usize;
            let mut closed = false;
            while i < n {
                let (_, c) = chars[i];
                if c == '/' && i + 1 < n && chars[i + 1].1 == '*' {
                    depth += 1;
                    if depth > MAX_BLOCK_COMMENT_DEPTH {
                        return Err(LexError {
                            line,
                            col,
                            message: format!("block comment nesting exceeds {} levels", MAX_BLOCK_COMMENT_DEPTH),
                        });
                    }
                    i += 2;
                    col += 2;
                } else if c == '*' && i + 1 < n && chars[i + 1].1 == '/' {
                    depth -= 1;
                    i += 2;
                    col += 2;
                    if depth == 0 {
                        closed = true;
                        break;
                    }
                } else {
                    if c == '\n' {
                        line += 1;
                        col = 1;
                    } else {
                        col += 1;
                    }
                    i += 1;
                }
            }
            if !closed {
                return Err(LexError {
                    line: start_line,
                    col: start_col,
                    message: "unterminated block comment; expected `*/`".to_string(),
                });
            }
            continue;
        }
        // 空白与换行
        if ch.is_whitespace() {
            if ch == '\n' {
                line += 1;
                col = 1;
            } else {
                col += 1;
            }
            i += 1;
            continue;
        }
        let tok_line = line;
        let tok_col = col;
        // 字符串字面量："..."
        if ch == '"' {
            i += 1;
            col += 1;
            let mut value = String::new();
            let mut closed = false;
            while i < n {
                let (_, c) = chars[i];
                if c == '"' {
                    i += 1;
                    col += 1;
                    closed = true;
                    break;
                }
                if c == '\n' {
                    return Err(LexError {
                        line: tok_line,
                        col: tok_col,
                        message: "string literal cannot span lines; use `\\n` for a newline".to_string(),
                    });
                }
                if c == '\\' {
                    i += 1;
                    col += 1;
                    if i >= n {
                        return Err(LexError {
                            line: line,
                            col: col,
                            message: "incomplete string escape sequence".to_string(),
                        });
                    }
                    let (_, esc) = chars[i];
                    match esc {
                        'n' => value.push('\n'),
                        't' => value.push('\t'),
                        'r' => value.push('\r'),
                        '0' => value.push('\0'),
                        '"' => value.push('"'),
                        '\\' => value.push('\\'),
                        '\'' => value.push('\''),
                        'u' => {
                            // \u{4e2d} 形式
                            if i + 1 >= n || chars[i + 1].1 != '{' {
                                return Err(LexError {
                                    line,
                                    col,
                                    message: "Unicode escape must use the form `\\u{hex}`".to_string(),
                                });
                            }
                            i += 2;
                            col += 2;
                            let mut hex = String::new();
                            while i < n && chars[i].1 != '}' {
                                hex.push(chars[i].1);
                                i += 1;
                                col += 1;
                            }
                            if i >= n || chars[i].1 != '}' {
                                return Err(LexError {
                                    line,
                                    col,
                                    message: "Unicode escape is missing closing brace `}`".to_string(),
                                });
                            }
                            i += 1;
                            col += 1;
                            let code = u32::from_str_radix(&hex, 16).map_err(|_| LexError {
                                line,
                                col,
                                message: format!("invalid Unicode code point `{}`", hex),
                            })?;
                            let c = char::from_u32(code).ok_or_else(|| LexError {
                                line,
                                col,
                                message: format!("Unicode code point `{}` is not a valid character", hex),
                            })?;
                            value.push(c);
                            continue;
                        }
                        other => {
                            return Err(LexError {
                                line,
                                col,
                                message: format!("unknown escape `\\{}`; supported:  \\n \\t \\r \\0 \\\" \\\\ \\u{{...}}", other),
                            });
                        }
                    }
                    i += 1;
                    col += 1;
                } else {
                    value.push(c);
                    i += 1;
                    col += 1;
                }
            }
            if !closed {
                return Err(LexError {
                    line: tok_line,
                    col: tok_col,
                    message: "unterminated string literal; expected `\"`".to_string(),
                });
            }
            out.push(Token { kind: TokKind::Str, lexeme: value, line: tok_line, col: tok_col });
            continue;
        }
        // 字符字面量：'中'（视为长度为 1 的字符串）
        if ch == '\'' {
            i += 1;
            col += 1;
            let mut value = String::new();
            let mut closed = false;
            while i < n {
                let (_, c) = chars[i];
                if c == '\'' {
                    i += 1;
                    col += 1;
                    closed = true;
                    break;
                }
                if c == '\n' {
                    break;
                }
                if c == '\\' && i + 1 < n {
                    let (_, esc) = chars[i + 1];
                    let mapped = match esc {
                        'n' => '\n', 't' => '\t', 'r' => '\r', '0' => '\0',
                        '\'' => '\'', '"' => '"', '\\' => '\\',
                        _ => return Err(LexError {
                            line, col,
                            message: format!("unknown character literal escape `\\{}`", esc),
                        }),
                    };
                    value.push(mapped);
                    i += 2;
                    col += 2;
                } else {
                    value.push(c);
                    i += 1;
                    col += 1;
                }
            }
            if !closed || value.chars().count() != 1 {
                return Err(LexError {
                    line: tok_line,
                    col: tok_col,
                    message: "character literal must contain exactly one character, for example `'a'`".to_string(),
                });
            }
            out.push(Token { kind: TokKind::Str, lexeme: value, line: tok_line, col: tok_col });
            continue;
        }
        // 属性：#[test]
        if ch == '#' && i + 1 < n && chars[i + 1].1 == '[' {
            i += 2;
            col += 2;
            let mut body = String::new();
            let mut closed = false;
            while i < n {
                let (_, c) = chars[i];
                if c == ']' {
                    i += 1;
                    col += 1;
                    closed = true;
                    break;
                }
                if c == '\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 1;
                }
                body.push(c);
                i += 1;
            }
            if !closed {
                return Err(LexError { line: tok_line, col: tok_col, message: "unterminated attribute; expected `#[`".to_string() });
            }
            out.push(Token { kind: TokKind::Attr, lexeme: body.trim().to_string(), line: tok_line, col: tok_col });
            continue;
        }
        // 数字字面量：十进制 / 0x / 0b，下划线分隔；遇到 `..` 停止
        if ch.is_ascii_digit() {
            let start = i;
            let mut radix = 10u32;
            if ch == '0' && i + 1 < n {
                let next = chars[i + 1].1;
                if next == 'x' || next == 'X' {
                    radix = 16;
                    i += 2;
                    col += 2;
                } else if next == 'b' || next == 'B' {
                    radix = 2;
                    i += 2;
                    col += 2;
                }
            }
            let digits_start = i;
            while i < n {
                let (_, c) = chars[i];
                if c == '_' {
                    i += 1;
                    col += 1;
                } else if c.is_digit(radix) {
                    i += 1;
                    col += 1;
                } else {
                    break;
                }
            }
            if i == digits_start {
                return Err(LexError {
                    line: tok_line,
                    col: tok_col,
                    message: "integer literal is missing digits".to_string(),
                });
            }
            let raw: String = chars[start..i].iter().map(|(_, c)| *c).filter(|c| *c != '_').collect();
            let digits = if radix == 10 { raw.as_str() } else { &raw[2..] };
            let val = i64::from_str_radix(digits, radix).map_err(|_| LexError {
                line: tok_line,
                col: tok_col,
                message: format!("integer `{}` is outside the 64-bit range or malformed", raw),
            })?;
            // `..` 留给区间运算符
            if i < n && chars[i].1 == '.' && i + 1 < n && chars[i + 1].1 == '.' {
                out.push(Token { kind: TokKind::Int, lexeme: val.to_string(), line: tok_line, col: tok_col });
                continue;
            }
            if i < n && chars[i].1 == '.' {
                return Err(LexError {
                    line,
                    col,
                    message: "floating-point literals are not supported; use integers or ratios".to_string(),
                });
            }
            out.push(Token { kind: TokKind::Int, lexeme: val.to_string(), line: tok_line, col: tok_col });
            continue;
        }
        // 标识符 / 关键字（Unicode 字母、数字、下划线）
        if ch.is_alphabetic() || ch == '_' {
            let start = i;
            while i < n && (chars[i].1.is_alphanumeric() || chars[i].1 == '_') {
                i += 1;
                col += 1;
            }
            let word: String = chars[start..i].iter().map(|(_, c)| *c).collect();
            let (kind, canon) = match word.as_str() {
                "fn" | "函数" => (TokKind::Fn, "fn"),
                "let" | "常量" => (TokKind::Let, "let"),
                "var" | "变量" => (TokKind::Var, "var"),
                "if" | "如果" => (TokKind::If, "if"),
                "else" | "否则" => (TokKind::Else, "else"),
                "while" | "只要" => (TokKind::While, "while"),
                "for" | "遍历" => (TokKind::For, "for"),
                "in" | "于" => (TokKind::In, "in"),
                "return" | "返回" => (TokKind::Return, "return"),
                "break" | "跳出" => (TokKind::Break, "break"),
                "continue" | "继续" => (TokKind::Continue, "continue"),
                "use" | "使用" => (TokKind::Use, "use"),
                "needs" | "需要" => (TokKind::Needs, "needs"),
                "true" => (TokKind::True, "true"),
                "false" => (TokKind::False, "false"),
                "mod" | "模块" => (TokKind::Ident, "mod"),
                "pub" | "公开" => (TokKind::Ident, "pub"),
                "as" | "作为" => (TokKind::Ident, "as"),
                "extern" | "外部" => (TokKind::Ident, "extern"),
                "unsafe" | "不安全" => (TokKind::Ident, "unsafe"),
                _ => (TokKind::Ident, word.as_str()),
            };
            out.push(Token { kind, lexeme: canon.to_string(), line: tok_line, col: tok_col });
            continue;
        }
        // 双字符运算符（最长匹配）
        let two = if i + 1 < n { Some((chars[i].1, chars[i + 1].1)) } else { None };
        let (kind, width) = match two {
            Some((':', ':')) => (TokKind::ColonColon, 2),
            Some(('.', '.')) => (TokKind::DotDot, 2),
            Some(('=', '=')) => (TokKind::EqEq, 2),
            Some(('!', '=')) => (TokKind::Ne, 2),
            Some(('<', '=')) => (TokKind::Le, 2),
            Some(('>', '=')) => (TokKind::Ge, 2),
            Some(('&', '&')) => (TokKind::AndAnd, 2),
            Some(('&', _)) => (TokKind::Amp, 1),
            Some(('|', '|')) => (TokKind::OrOr, 2),
            Some(('-', '>')) => (TokKind::Arrow, 2),
            _ => match ch {
                '+' => (TokKind::Plus, 1),
                '-' => (TokKind::Minus, 1),
                '*' => (TokKind::Star, 1),
                '/' => (TokKind::Slash, 1),
                '%' => (TokKind::Percent, 1),
                '=' => (TokKind::Assign, 1),
                '<' => (TokKind::Lt, 1),
                '>' => (TokKind::Gt, 1),
                '!' => (TokKind::Bang, 1),
                '(' => (TokKind::LParen, 1),
                ')' => (TokKind::RParen, 1),
                '{' => (TokKind::LBrace, 1),
                '}' => (TokKind::RBrace, 1),
                '[' => (TokKind::LBracket, 1),
                ']' => (TokKind::RBracket, 1),
                ',' => (TokKind::Comma, 1),
                ';' => (TokKind::Semi, 1),
                ':' => (TokKind::Colon, 1),
                '.' => (TokKind::Dot, 1),
                '?' => (TokKind::Question, 1),
                _ => {
                    return Err(LexError {
                        line: tok_line,
                        col: tok_col,
                        message: format!("unrecognized character `{}` (U+{:04X})", ch, ch as u32),
                    });
                }
            },
        };
        let lexeme: String = chars[i..i + width].iter().map(|(_, c)| *c).collect();
        out.push(Token { kind, lexeme, line: tok_line, col: tok_col });
        i += width;
        col += width as u32;
    }
    out.push(Token { kind: TokKind::Eof, lexeme: String::new(), line, col });
    Ok(out)
}

#[cfg(test)]
mod monoid_oracle_tests {
    use super::*;

    fn sig(tokens: &[Token]) -> Vec<(TokKind, String)> {
        tokens.iter()
            .filter(|t| t.kind != TokKind::Eof)
            .map(|t| (t.kind, t.lexeme.clone()))
            .collect()
    }

    /// 词法 oracle：在 token 边界的空白处切分后逐块词法，拼接结果应与整段词法一致。
    #[test]
    fn 分块词法与整体词法一致() {
        let sources = [
            "fn main() { let x = 1 + 2; println(str(x)); }\n",
            "use std::io;\nfn add(a: int, b: int) -> int { return a + b; }\n",
            "var out = [];\nfor i in 0..10 { push(out, i * 2); }\n",
            "let m = {\"k\": 1, \"j\": true};\n",
        ];
        for src in sources {
            let whole = sig(&lex(src).unwrap());
            for (i, ch) in src.char_indices() {
                if !ch.is_whitespace() {
                    continue;
                }
                let split = i + ch.len_utf8();
                let mut combined = sig(&lex(&src[..split]).unwrap());
                combined.extend(sig(&lex(&src[split..]).unwrap()));
                assert_eq!(combined, whole, "split at byte {}", split);
            }
        }
    }
}

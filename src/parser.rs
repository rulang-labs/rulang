//! 递归下降解析器：生成 AST Arena。
//!
//! 语法刻意保持正交、无歧义、无宏，方便 AI 生成代码与工具静态分析。

use crate::ast::{BinOp, Node, NodeId, Program, UnOp};
use crate::lexer::{TokKind, Token};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub line: u32,
    pub col: u32,
    pub message: String,
}

pub fn parse(tokens: &[Token]) -> Result<Program, ParseError> {
    let mut p = Parser { tokens, pos: 0, prog: Program::default() };
    p.parse_program()?;
    Ok(std::mem::take(&mut p.prog))
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    prog: Program,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> &'a Token {
        &self.tokens[self.pos.min(self.tokens.len() - 1)]
    }

    fn kind(&self) -> TokKind {
        self.peek().kind
    }

    fn at(&self, k: TokKind) -> bool {
        self.kind() == k
    }

    fn bump(&mut self) -> &'a Token {
        let t = self.peek();
        if self.pos < self.tokens.len() - 1 {
            self.pos += 1;
        }
        t
    }

    fn err(&self, msg: impl Into<String>) -> ParseError {
        ParseError { line: self.peek().line, col: self.peek().col, message: msg.into() }
    }

    fn expect(&mut self, k: TokKind, what: &str) -> Result<&'a Token, ParseError> {
        if self.at(k) {
            Ok(self.bump())
        } else {
            Err(self.err(format!("expected {}, found {}", what, self.peek().desc())))
        }
    }

    fn node(&mut self, node: Node, line: u32, col: u32) -> NodeId {
        self.prog.push(node, line, col)
    }

    fn parse_program(&mut self) -> Result<(), ParseError> {
        while !self.at(TokKind::Eof) {
            while self.at(TokKind::Semi) {
                self.bump();
            }
            if self.at(TokKind::Eof) {
                break;
            }
            let mut is_test = false;
            let mut is_interrupt = false;
            let mut is_task = false;
            let mut is_export = false;
            let mut effects: Vec<String> = Vec::new();
            let mut link_lib: Option<String> = None;
            while self.at(TokKind::Attr) {
                let attr = self.bump().lexeme.clone();
                if let Some(rest) = attr.strip_prefix("link") {
                    let rest = rest.trim();
                    if !rest.starts_with('(') || !rest.ends_with(')') {
                        return Err(self.err(format!(
                            "`link` attribute needs a library name: `#[link(\"user32\")]`; got `#[{}]`", attr)));
                    }
                    let name = rest[1..rest.len() - 1].trim().trim_matches('"').to_string();
                    if name.is_empty() {
                        return Err(self.err("`link` attribute needs a non-empty library name".to_string()));
                    }
                    link_lib = Some(name);
                    continue;
                }
                let needs_rest = attr.strip_prefix("needs").or_else(|| attr.strip_prefix("需要"));
                if let Some(rest) = needs_rest {
                    let rest = rest.trim();
                    if !rest.starts_with('(') || !rest.ends_with(')') {
                        return Err(self.err(format!(
                            "`needs` attribute needs a capability list: `#[needs(io, fs)]`; got `#[{}]`", attr)));
                    }
                    let body = &rest[1..rest.len() - 1];
                    for part in body.split(',') {
                        let p = part.trim();
                        if p.is_empty() { continue; }
                        if let Some(f) = p.strip_prefix("ffi ") {
                            let lib = f.trim().trim_matches('"');
                            effects.push(format!("ffi:{}", lib));
                        } else if p.contains("::") {
                            effects.push(p.to_string());
                        } else {
                            effects.push(format!("std::{}", p));
                        }
                    }
                    continue;
                }
                if attr == "repr(C)" {
                    // FFI 布局属性：语法接受，当前没有 struct 类型故无需附加语义
                } else if attr == "interrupt" {
                    // 裸机中断处理函数属性（P4-4）：记录标记，向量表由原生后端绑定
                    is_interrupt = true;
                } else if attr == "task" {
                    // 裸机可抢占任务属性（K3）：函数由定时器中断驱动的调度器轮转执行
                    is_task = true;
                } else if attr == "export" {
                    // 闭源库导出属性（P6-4）：该函数进入 .rui 接口契约
                    is_export = true;
                } else if attr != "test" {
                    return Err(self.err(format!("attribute `#[{}]` is not supported; only `#[test]`, `#[needs(...)]`, `#[repr(C)]`, `#[interrupt]`, `#[task]` and `#[export]` are supported", attr)));
                } else {
                    is_test = true;
                }
            }
            if self.at(TokKind::Ident) && self.peek().lexeme == "extern" {
                let id = self.parse_extern_block(link_lib)?;
                self.prog.top.push(id);
                continue;
            }
            // P9-2：模块导出可见性 `pub`，目前只允许修饰顶层 `fn`（语法接受，语义由模块展开处理）。
            if self.at(TokKind::Ident) && self.peek().lexeme == "pub" {
                self.bump();
            }
            match self.kind() {
                TokKind::Use => {
                    self.bump();
                    let path = self.parse_path_name()?;
                    let mut alias: Option<String> = None;
                    if self.at(TokKind::Ident) && self.peek().lexeme == "as" {
                        self.bump();
                        alias = Some(self.expect(TokKind::Ident, "alias name")?.lexeme.clone());
                    }
                    self.expect(TokKind::Semi, "`;`")?;
                    let (line, col) = (self.peek().line, self.peek().col);
                    let id = self.node(Node::Use { path, alias }, line, col);
                    self.prog.top.push(id);
                }
                TokKind::Fn => {
                    let id = self.parse_fn(is_test, is_interrupt, is_task, is_export, effects)?;
                    self.prog.top.push(id);
                }
                TokKind::Let | TokKind::Var => {
                    let id = self.parse_var_decl()?;
                    self.prog.top.push(id);
                }
                _ => {
                    return Err(self.err(format!(
                        "only `use`, `fn`, `let`, and `var` are allowed at top level; found {}",
                        self.peek().desc()
                    )));
                }
            }
        }
        Ok(())
    }

    fn parse_path_name(&mut self) -> Result<String, ParseError> {
        let mut s = self.expect(TokKind::Ident, "identifier")?.lexeme.clone();
        while self.at(TokKind::ColonColon) {
            self.bump();
            s.push_str("::");
            s.push_str(&self.expect(TokKind::Ident, "identifier")?.lexeme);
        }
        Ok(s)
    }

    fn parse_extern_block(&mut self, lib: Option<String>) -> Result<NodeId, ParseError> {
        let tok = self.bump(); // `extern`
        let (line, col) = (tok.line, tok.col);
        let abi = self.expect(TokKind::Str, "ABI string literal")?.lexeme.clone();
        if abi != "C" {
            return Err(self.err(format!("unsupported ABI `{}`; only \"C\" is supported", abi)));
        }
        let mut fns = Vec::new();
        self.expect(TokKind::LBrace, "`{`")?;
        while !self.at(TokKind::RBrace) && !self.at(TokKind::Eof) {
            self.expect(TokKind::Fn, "`fn`")?;
            let name = self.expect(TokKind::Ident, "function name")?.lexeme.clone();
            self.expect(TokKind::LParen, "`(`")?;
            let mut params = Vec::new();
            while !self.at(TokKind::RParen) {
                let pname = self.expect(TokKind::Ident, "parameter name")?.lexeme.clone();
                self.expect(TokKind::Colon, "`:`")?;
                let pty = self.parse_type_name()?;
                params.push((pname, pty));
                if self.at(TokKind::Comma) {
                    self.bump();
                } else {
                    break;
                }
            }
            self.expect(TokKind::RParen, "`)`")?;
            let ret = if self.at(TokKind::Arrow) {
                self.bump();
                Some(self.parse_type_name()?)
            } else {
                None
            };
            self.expect(TokKind::Semi, "`;`")?;
            fns.push((name, params, ret));
        }
        self.expect(TokKind::RBrace, "`}`")?;
        Ok(self.node(Node::Extern { abi, fns, lib }, line, col))
    }

    fn parse_type_name(&mut self) -> Result<String, ParseError> {
        if self.at(TokKind::Star) {
            self.bump();
            let inner = self.parse_type_name()?;
            return Ok(format!("*{}", inner));
        }
        if self.at(TokKind::LBracket) {
            self.bump();
            let elem = self.parse_type_name()?;
            self.expect(TokKind::Semi, "`;`")?;
            let len = self.expect(TokKind::Int, "array length")?.lexeme.clone();
            self.expect(TokKind::RBracket, "`]`")?;
            return Ok(format!("[{};{}]", elem, len));
        }
        if self.at(TokKind::Fn) {
            self.bump();
            return Ok("fn".to_string());
        }
        Ok(self.expect(TokKind::Ident, "type name")?.lexeme.clone())
    }

    fn parse_var_decl(&mut self) -> Result<NodeId, ParseError> {
        let tok = self.bump();
        let mutable = tok.kind == TokKind::Var;
        let (line, col) = (tok.line, tok.col);
        let name = self.expect(TokKind::Ident, "variable name")?.lexeme.clone();
        let ty = if self.at(TokKind::Colon) {
            self.bump();
            Some(self.parse_type_name()?)
        } else {
            None
        };
        let init = if self.at(TokKind::Assign) {
            self.bump();
            self.parse_expr()?
        } else {
            if !mutable {
                return Err(self.err(format!("`let {}` requires an initializer", name)));
            }
            self.node(Node::Int(0), line, col)
        };
        self.expect(TokKind::Semi, "`;`")?;
        Ok(self.node(Node::Let { name, ty, init, mutable }, line, col))
    }

    fn parse_fn(&mut self, is_test: bool, is_interrupt: bool, is_task: bool, is_export: bool, effects: Vec<String>) -> Result<NodeId, ParseError> {
        let tok = self.expect(TokKind::Fn, "`fn`")?;
        let (line, col) = (tok.line, tok.col);
        // P9-2：模块函数在展开后会带命名空间前缀（如 `std::collections::sort`），所以函数名允许 `::`。
        let mut name = self.expect(TokKind::Ident, "function name")?.lexeme.clone();
        while self.at(TokKind::ColonColon) {
            self.bump();
            name.push_str("::");
            name.push_str(&self.expect(TokKind::Ident, "identifier")?.lexeme);
        }
        self.expect(TokKind::LParen, "`(`")?;
        let mut params = Vec::new();
        while !self.at(TokKind::RParen) {
            let pname = self.expect(TokKind::Ident, "parameter name")?.lexeme.clone();
            self.expect(TokKind::Colon, "`:`")?;
            let pty = self.parse_type_name()?;
            params.push((pname, pty));
            if self.at(TokKind::Comma) {
                self.bump();
            } else {
                break;
            }
        }
        self.expect(TokKind::RParen, "`)`")?;
        let ret = if self.at(TokKind::Arrow) {
            self.bump();
            Some(self.parse_type_name()?)
        } else {
            None
        };
        self.expect(TokKind::LBrace, "`{`")?;
        let mut body = Vec::new();
        while !self.at(TokKind::RBrace) && !self.at(TokKind::Eof) {
            if self.at(TokKind::Needs) {
                return Err(self.err("`needs` is an attribute now: write `#[needs(io, fs)]` above the function".to_string()));
            }
            body.push(self.parse_stmt()?);
        }
        self.expect(TokKind::RBrace, "`}`")?;
        Ok(self.node(
            Node::Fn { name, params, ret, body, effects, is_test, is_interrupt, is_task, is_export },
            line, col,
        ))
    }

    fn parse_block(&mut self) -> Result<Vec<NodeId>, ParseError> {
        self.expect(TokKind::LBrace, "`{`")?;
        let mut body = Vec::new();
        while !self.at(TokKind::RBrace) && !self.at(TokKind::Eof) {
            body.push(self.parse_stmt()?);
        }
        self.expect(TokKind::RBrace, "`}`")?;
        Ok(body)
    }

    fn parse_stmt(&mut self) -> Result<NodeId, ParseError> {
        let t = self.peek();
        let (line, col) = (t.line, t.col);
        if self.kind() == TokKind::Ident
            && self.peek().lexeme == "unsafe"
            && self.tokens.get(self.pos + 1).map(|x| x.kind == TokKind::LBrace).unwrap_or(false)
        {
            self.bump();
            let body = self.parse_block()?;
            return Ok(self.node(Node::Unsafe(body), line, col));
        }
        match self.kind() {
            TokKind::Let | TokKind::Var => self.parse_var_decl(),
            TokKind::If => {
                self.bump();
                let cond = self.parse_expr()?;
                let then_body = self.parse_block()?;
                let mut else_body = Vec::new();
                if self.at(TokKind::Else) {
                    self.bump();
                    if self.at(TokKind::If) {
                        let nested = self.parse_stmt()?;
                        else_body.push(nested);
                    } else {
                        else_body = self.parse_block()?;
                    }
                }
                Ok(self.node(Node::If { cond, then_body, else_body }, line, col))
            }
            TokKind::While => {
                self.bump();
                let cond = self.parse_expr()?;
                let body = self.parse_block()?;
                Ok(self.node(Node::While { cond, body }, line, col))
            }
            TokKind::For => {
                self.bump();
                let var = self.expect(TokKind::Ident, "loop variable")?.lexeme.clone();
                self.expect(TokKind::In, "`in`")?;
                let iter = self.parse_expr()?;
                let body = self.parse_block()?;
                Ok(self.node(Node::For { var, iter, body }, line, col))
            }
            TokKind::Return => {
                self.bump();
                let val = if self.at(TokKind::Semi) {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                self.expect(TokKind::Semi, "`;`")?;
                Ok(self.node(Node::Return(val), line, col))
            }
            TokKind::Break => {
                self.bump();
                self.expect(TokKind::Semi, "`;`")?;
                Ok(self.node(Node::Break, line, col))
            }
            TokKind::Continue => {
                self.bump();
                self.expect(TokKind::Semi, "`;`")?;
                Ok(self.node(Node::Continue, line, col))
            }
            _ => {
                let lhs = self.parse_expr()?;
                if self.at(TokKind::Assign) {
                    self.bump();
                    match self.prog.get(lhs) {
                        Node::Var(_) | Node::Index { .. } => {}
                        Node::Unary { op: UnOp::Deref, .. } => {}
                        _ => {
                            return Err(ParseError {
                                line, col,
                                message: "left side of assignment must be a variable, index or dereference expression, such as `x = 1`, `a[i] = 2` or `*p = 3`".to_string(),
                            });
                        }
                    }
                    let value = self.parse_expr()?;
                    self.expect(TokKind::Semi, "`;`")?;
                    Ok(self.node(Node::Assign { target: lhs, value }, line, col))
                } else {
                    self.expect(TokKind::Semi, "`;`")?;
                    Ok(self.node(Node::ExprStmt(lhs), line, col))
                }
            }
        }
    }

    fn parse_expr(&mut self) -> Result<NodeId, ParseError> {
        let lhs = self.parse_or()?;
        if self.at(TokKind::DotDot) {
            let (line, col) = (self.peek().line, self.peek().col);
            self.bump();
            let rhs = self.parse_or()?;
            Ok(self.node(Node::Range { start: lhs, end: rhs }, line, col))
        } else {
            Ok(lhs)
        }
    }

    fn parse_or(&mut self) -> Result<NodeId, ParseError> {
        let mut lhs = self.parse_and()?;
        while self.at(TokKind::OrOr) {
            let t = self.bump();
            let rhs = self.parse_and()?;
            lhs = self.node(Node::Binary { op: BinOp::Or, lhs, rhs }, t.line, t.col);
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<NodeId, ParseError> {
        let mut lhs = self.parse_equality()?;
        while self.at(TokKind::AndAnd) {
            let t = self.bump();
            let rhs = self.parse_equality()?;
            lhs = self.node(Node::Binary { op: BinOp::And, lhs, rhs }, t.line, t.col);
        }
        Ok(lhs)
    }

    fn parse_equality(&mut self) -> Result<NodeId, ParseError> {
        let mut lhs = self.parse_comparison()?;
        loop {
            let op = match self.kind() {
                TokKind::EqEq => BinOp::Eq,
                TokKind::Ne => BinOp::Ne,
                _ => break,
            };
            let t = self.bump();
            let rhs = self.parse_comparison()?;
            lhs = self.node(Node::Binary { op, lhs, rhs }, t.line, t.col);
        }
        Ok(lhs)
    }

    fn parse_comparison(&mut self) -> Result<NodeId, ParseError> {
        let mut lhs = self.parse_additive()?;
        loop {
            let op = match self.kind() {
                TokKind::Lt => BinOp::Lt,
                TokKind::Le => BinOp::Le,
                TokKind::Gt => BinOp::Gt,
                TokKind::Ge => BinOp::Ge,
                _ => break,
            };
            let t = self.bump();
            let rhs = self.parse_additive()?;
            lhs = self.node(Node::Binary { op, lhs, rhs }, t.line, t.col);
        }
        Ok(lhs)
    }

    fn parse_additive(&mut self) -> Result<NodeId, ParseError> {
        let mut lhs = self.parse_multiplicative()?;
        loop {
            let op = match self.kind() {
                TokKind::Plus => BinOp::Add,
                TokKind::Minus => BinOp::Sub,
                _ => break,
            };
            let t = self.bump();
            let rhs = self.parse_multiplicative()?;
            lhs = self.node(Node::Binary { op, lhs, rhs }, t.line, t.col);
        }
        Ok(lhs)
    }

    fn parse_multiplicative(&mut self) -> Result<NodeId, ParseError> {
        let mut lhs = self.parse_unary()?;
        loop {
            let op = match self.kind() {
                TokKind::Star => BinOp::Mul,
                TokKind::Slash => BinOp::Div,
                TokKind::Percent => BinOp::Mod,
                _ => break,
            };
            let t = self.bump();
            let rhs = self.parse_unary()?;
            lhs = self.node(Node::Binary { op, lhs, rhs }, t.line, t.col);
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<NodeId, ParseError> {
        if self.at(TokKind::Amp) {
            let t = self.bump();
            let mutable = self.at(TokKind::Ident) && self.peek().lexeme == "mut";
            if mutable { self.bump(); }
            let expr = self.parse_unary()?;
            let op = if mutable { UnOp::RefMut } else { UnOp::Ref };
            return Ok(self.node(Node::Unary { op, expr }, t.line, t.col));
        }
        if self.at(TokKind::Star) {
            let t = self.bump();
            let expr = self.parse_unary()?;
            return Ok(self.node(Node::Unary { op: UnOp::Deref, expr }, t.line, t.col));
        }
        if self.at(TokKind::Minus) || self.at(TokKind::Bang) {
            let t = self.bump();
            let op = if t.kind == TokKind::Minus { UnOp::Neg } else { UnOp::Not };
            let expr = self.parse_unary()?;
            return Ok(self.node(Node::Unary { op, expr }, t.line, t.col));
        }
        self.parse_postfix()
    }

    fn parse_postfix(&mut self) -> Result<NodeId, ParseError> {
        let mut node = self.parse_primary()?;
        loop {
            if self.at(TokKind::LBracket) {
                let t = self.bump();
                let index = self.parse_expr()?;
                self.expect(TokKind::RBracket, "`]`")?;
                node = self.node(Node::Index { target: node, index }, t.line, t.col);
            } else if self.at(TokKind::Question) {
                let t = self.bump();
                node = self.node(Node::Try { expr: node }, t.line, t.col);
            } else {
                break;
            }
        }
        Ok(node)
    }

    fn parse_primary(&mut self) -> Result<NodeId, ParseError> {
        let t = self.peek();
        let (line, col) = (t.line, t.col);
        match self.kind() {
            TokKind::Fn => {
                // P9-9：闭包 / 匿名函数表达式 `fn(a: int, b: int) -> int { ... }`
                self.bump();
                self.expect(TokKind::LParen, "`(`")?;
                let mut params = Vec::new();
                while !self.at(TokKind::RParen) {
                    let pname = self.expect(TokKind::Ident, "parameter name")?.lexeme.clone();
                    self.expect(TokKind::Colon, "`:`")?;
                    let pty = self.parse_type_name()?;
                    params.push((pname, pty));
                    if self.at(TokKind::Comma) { self.bump(); } else { break; }
                }
                self.expect(TokKind::RParen, "`)`")?;
                let ret = if self.at(TokKind::Arrow) {
                    self.bump();
                    Some(self.parse_type_name()?)
                } else {
                    None
                };
                let body = self.parse_block()?;
                Ok(self.node(Node::Lambda { params, ret, body }, line, col))
            }
            TokKind::Int => {
                let s = self.bump().lexeme.clone();
                let v = s.parse::<i64>().map_err(|_| ParseError {
                    line, col, message: format!("integer `{}` is out of range", s),
                })?;
                Ok(self.node(Node::Int(v), line, col))
            }
            TokKind::Str => {
                let s = self.bump().lexeme.clone();
                Ok(self.node(Node::Str(s), line, col))
            }
            TokKind::True => {
                self.bump();
                Ok(self.node(Node::Bool(true), line, col))
            }
            TokKind::False => {
                self.bump();
                Ok(self.node(Node::Bool(false), line, col))
            }
            TokKind::Ident => {
                let mut path = self.bump().lexeme.clone();
                while self.at(TokKind::ColonColon) {
                    self.bump();
                    path.push_str("::");
                    path.push_str(&self.expect(TokKind::Ident, "identifier after module path")?.lexeme);
                }
                if self.at(TokKind::LParen) {
                    let args = self.parse_arg_list()?;
                    Ok(self.node(Node::Call { callee: path, args }, line, col))
                } else if path.contains("::") {
                    Err(ParseError {
                        line, col,
                        message: format!("`{}` is a module path and can only be used for function calls, for example `{}()`", path, path),
                    })
                } else {
                    Ok(self.node(Node::Var(path), line, col))
                }
            }
            TokKind::LParen => {
                self.bump();
                let e = self.parse_expr()?;
                self.expect(TokKind::RParen, "`)`")?;
                Ok(e)
            }
            TokKind::LBracket => {
                self.bump();
                let mut items = Vec::new();
                while !self.at(TokKind::RBracket) {
                    items.push(self.parse_expr()?);
                    if self.at(TokKind::Comma) {
                        self.bump();
                    } else {
                        break;
                    }
                }
                self.expect(TokKind::RBracket, "`]`")?;
                Ok(self.node(Node::List(items), line, col))
            }
            TokKind::LBrace => {
                self.bump();
                let mut pairs = Vec::new();
                while !self.at(TokKind::RBrace) {
                    let k = self.parse_expr()?;
                    self.expect(TokKind::Colon, "`:` in map entry")?;
                    let v = self.parse_expr()?;
                    pairs.push((k, v));
                    if self.at(TokKind::Comma) {
                        self.bump();
                    } else {
                        break;
                    }
                }
                self.expect(TokKind::RBrace, "`}`")?;
                Ok(self.node(Node::Map(pairs), line, col))
            }
            _ => Err(ParseError {
                line, col,
                message: format!("expected an expression, found {}", t.desc()),
            }),
        }
    }

    fn parse_arg_list(&mut self) -> Result<Vec<NodeId>, ParseError> {
        self.expect(TokKind::LParen, "`(`")?;
        let mut args = Vec::new();
        while !self.at(TokKind::RParen) {
            args.push(self.parse_expr()?);
            if self.at(TokKind::Comma) {
                self.bump();
            } else {
                break;
            }
        }
        self.expect(TokKind::RParen, "`)`")?;
        Ok(args)
    }
}

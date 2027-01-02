//! AST Colosseum：所有节点间引用都是 u32 索引，不使用 Box/Rc 指针。
//!
//! 节点数据紧凑存放在 Vec<Node> 中，行列信息单独放在并行数组 spans 中（SoA 形态），
//! 便于未来把整棵树一次性搬运到 GPU 设备内存，或在 CPU 上按区间并行遍历函数体。

pub type NodeId = u32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnOp {
    Neg,
    Not,
    Ref,
    RefMut,
    /// G-3：`*p` 解引用（读 `p` 指向的 8 字节机器字；作为赋值目标时写回）。
    Deref,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinOp {
    Add, Sub, Mul, Div, Mod,
    Eq, Ne, Lt, Le, Gt, Ge,
    And, Or,
}

#[derive(Clone, Debug)]
pub enum Node {
    // ── 表达式 ──
    Int(i64),
    Bool(bool),
    Str(String),
    List(Vec<NodeId>),
    Map(Vec<(NodeId, NodeId)>),
    Var(String),
    Index { target: NodeId, index: NodeId },
    Call { callee: String, args: Vec<NodeId> },
    Unary { op: UnOp, expr: NodeId },
    Binary { op: BinOp, lhs: NodeId, rhs: NodeId },
    Range { start: NodeId, end: NodeId },
    Try { expr: NodeId },
    /// P9-9：匿名函数 / 闭包表达式 `fn(x: int) -> int { ... }`。
    Lambda { params: Vec<(String, String)>, ret: Option<String>, body: Vec<NodeId> },
    // ── 语句 ──
    Let {
        name: String,
        ty: Option<String>,
        init: NodeId,
        /// 保留声明种类供 AST 导出使用。
        #[allow(dead_code)]
        mutable: bool,
    },
    Assign { target: NodeId, value: NodeId },
    If { cond: NodeId, then_body: Vec<NodeId>, else_body: Vec<NodeId> },
    While { cond: NodeId, body: Vec<NodeId> },
    For { var: String, iter: NodeId, body: Vec<NodeId> },
    Break,
    Continue,
    Return(Option<NodeId>),
    ExprStmt(NodeId),
    /// `unsafe { ... }`：FFI 调用点块（语法层接受，执行与普通块一致）。
    Unsafe(Vec<NodeId>),
    // ── 顶层声明 ──
    Fn {
        name: String,
        params: Vec<(String, String)>,
        ret: Option<String>,
        body: Vec<NodeId>,
        effects: Vec<String>,
        is_test: bool,
        is_interrupt: bool,
        is_task: bool,
        /// `#[export]`：该函数进入闭源库的 `.rui` 接口契约（P6-4）。
        is_export: bool,
    },
    /// `extern "C" { fn name(params) -> ret; ... }`：外部函数声明（FFI 语法层）。
    Extern {        abi: String,
        fns: Vec<(String, Vec<(String, String)>, Option<String>)>,
        /// G-1：`#[link("user32")]` 声明的库名（None 时由后端用默认库）。
        lib: Option<String>,
    },
    Use { path: String, alias: Option<String> },
}

#[derive(Clone, Debug, Default)]
pub struct Program {
    /// 节点主存储（扁平数组，节点间只用 u32 索引）
    pub arena: Vec<Node>,
    /// 与 arena 等长的并行行列数组（SoA）
    pub spans: Vec<(u32, u32)>,
    /// 顶层声明（函数、use、全局 let/var）
    pub top: Vec<NodeId>,
}

impl Program {
    pub fn push(&mut self, node: Node, line: u32, col: u32) -> NodeId {
        let id = self.arena.len() as NodeId;
        self.arena.push(node);
        self.spans.push((line, col));
        id
    }

    pub fn get(&self, id: NodeId) -> &Node {
        &self.arena[id as usize]
    }

    pub fn span(&self, id: NodeId) -> (u32, u32) {
        self.spans[id as usize]
    }
}

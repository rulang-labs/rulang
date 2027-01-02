//! 16 字节定长 IR 指令。
//!
//! 设计约束（见 docs/设计目标.md §3）：
//! - 每条指令严格 16 字节，无变长解码、无指针，磁盘形态可直接切片转置为 SoA arena；
//! - 跳转目标是函数内局部 PC，每个函数是独立编译单元，可并行生成、缓存与重定位；
//! - 操作码与编码字节序在 Rust 自举编译器和 .ru 自编译器之间必须完全一致。

/// 指令总字节数。
pub const INSTR_SIZE: usize = 16;

/// 操作码常量（u8，稳定编号，不要重排）。
pub const OP_NOP: u8 = 0;
pub const OP_PUSH_CONST: u8 = 1;   // b = 常量池索引
pub const OP_LOAD: u8 = 2;         // a = 局部槽位
pub const OP_STORE: u8 = 3;        // a = 局部槽位
pub const OP_GLOAD: u8 = 4;        // b = 名字常量索引
pub const OP_GSTORE: u8 = 5;       // b = 名字常量索引
pub const OP_POP: u8 = 6;
pub const OP_DUP: u8 = 7;
pub const OP_ADD: u8 = 8;
pub const OP_SUB: u8 = 9;
pub const OP_MUL: u8 = 10;
pub const OP_DIV: u8 = 11;
pub const OP_MOD: u8 = 12;
pub const OP_NEG: u8 = 13;
pub const OP_EQ: u8 = 14;
pub const OP_NE: u8 = 15;
pub const OP_LT: u8 = 16;
pub const OP_LE: u8 = 17;
pub const OP_GT: u8 = 18;
pub const OP_GE: u8 = 19;
pub const OP_NOT: u8 = 20;
pub const OP_INDEX: u8 = 21;       // 弹出索引、目标，压入元素
pub const OP_INDEX_SET: u8 = 22;   // 弹出值、索引、目标，写回并压回值
pub const OP_LEN: u8 = 23;
pub const OP_JMP: u8 = 24;         // b = 目标 PC
pub const OP_JMP_FALSE: u8 = 25;   // 弹出条件，为假则跳
pub const OP_JMP_TRUE: u8 = 26;    // 弹出条件，为真则跳
pub const OP_CALL: u8 = 27;        // b = 函数名常量索引，c = 参数个数
pub const OP_RET: u8 = 28;
pub const OP_MAKE_LIST: u8 = 29;   // c = 元素个数
pub const OP_MAKE_MAP: u8 = 30;    // c = 键值对个数（栈上 k1,v1,...）
pub const OP_PUSH_TRUE: u8 = 31;
pub const OP_PUSH_FALSE: u8 = 32;
pub const OP_PUSH_UNIT: u8 = 33;
pub const OP_RANGE: u8 = 34;       // 弹出 end、start，压入生成区间的 list
pub const OP_TRY: u8 = 35;         // 弹出 option/result，成功时压入载荷，失败时提前返回原值
/// P1：弹出栈顶值并执行析构（容器递归释放；arena 后端由区域回滚回收）。
pub const OP_DROP: u8 = 36;
/// P1：进入一个区域（压入 used/count mark）。
pub const OP_REGION_ENTER: u8 = 37;
/// P1：退出当前区域（恢复到 mark，批量释放该作用域分配的值）。
pub const OP_REGION_EXIT: u8 = 38;
/// P1：把栈顶的新分配对象提升到当前区域之外（区域退出时不被回收）。
pub const OP_PROMOTE: u8 = 39;
/// P9-9：函数值（闭包）：`b` = 函数名常量索引，`c` = 捕获值个数（栈上按捕获顺序）。
pub const OP_MAKE_FUNC: u8 = 40;
/// P9-9：通过函数值调用：`c` = 参数个数；栈上是 callee 值 + 参数。
pub const OP_CALL_VALUE: u8 = 41;

/// 最大操作码编号，用于校验。
pub const OP_MAX: u8 = 41;

/// 一条 16 字节定长指令。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Instr {
    pub op: u8,
    pub flags: u8,
    pub a: u16,
    pub b: u32,
    pub c: u32,
    pub d: u32,
}

impl Instr {
    pub fn new(op: u8, a: u16, b: u32, c: u32) -> Self {
        Self { op, flags: 0, a, b, c, d: 0 }
    }

    /// 编码为固定 16 字节（小端），与 .ru 自编译器按字节对齐。
    pub fn to_bytes(self, out: &mut Vec<u8>) {
        out.push(self.op);
        out.push(self.flags);
        out.extend_from_slice(&self.a.to_le_bytes());
        out.extend_from_slice(&self.b.to_le_bytes());
        out.extend_from_slice(&self.c.to_le_bytes());
        out.extend_from_slice(&self.d.to_le_bytes());
    }

    /// 从 16 字节切片解码。
    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < INSTR_SIZE {
            return None;
        }
        let a = u16::from_le_bytes([buf[2], buf[3]]);
        let b = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let c = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let d = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
        Some(Self { op: buf[0], flags: buf[1], a, b, c, d })
    }

    /// 操作码的中文助记符，用于 `ruc ir` 导出。
    pub fn mnemonic(op: u8) -> &'static str {
        match op {
            OP_NOP => "NOP",
            OP_PUSH_CONST => "PUSH_CONST",
            OP_LOAD => "LOAD",
            OP_STORE => "STORE",
            OP_GLOAD => "GLOAD",
            OP_GSTORE => "GSTORE",
            OP_POP => "POP",
            OP_DUP => "DUP",
            OP_ADD => "ADD",
            OP_SUB => "SUB",
            OP_MUL => "MUL",
            OP_DIV => "DIV",
            OP_MOD => "MOD",
            OP_NEG => "NEG",
            OP_EQ => "EQ",
            OP_NE => "NE",
            OP_LT => "LT",
            OP_LE => "LE",
            OP_GT => "GT",
            OP_GE => "GE",
            OP_NOT => "NOT",
            OP_INDEX => "INDEX",
            OP_INDEX_SET => "INDEX_SET",
            OP_LEN => "LEN",
            OP_JMP => "JMP",
            OP_JMP_FALSE => "JMP_FALSE",
            OP_JMP_TRUE => "JMP_TRUE",
            OP_CALL => "CALL",
            OP_RET => "RET",
            OP_MAKE_LIST => "MAKE_LIST",
            OP_MAKE_MAP => "MAKE_MAP",
            OP_PUSH_TRUE => "PUSH_TRUE",
            OP_PUSH_FALSE => "PUSH_FALSE",
            OP_PUSH_UNIT => "PUSH_UNIT",
            OP_RANGE => "RANGE",
            OP_TRY => "TRY",
            OP_DROP => "DROP",
            OP_REGION_ENTER => "REGION_ENTER",
            OP_REGION_EXIT => "REGION_EXIT",
            OP_PROMOTE => "PROMOTE",
            _ => "UNKNOWN",
        }
    }
}

//! 栈式虚拟机：执行 16B 定长 IR，调用内置标准库宿主函数。

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;

use crate::bc::{Bytecode, Const};
use crate::opcode::*;
use crate::stdlib;
use crate::value::{SendValue, Value};

/// 消息通道：多生产者（`Sender` 可克隆）单/多消费者（`Receiver` 串行化）。
/// 跨线程传递的永远是 `SendValue` 快照，不共享可变内存。
pub struct Channel {
    tx: mpsc::Sender<SendValue>,
    rx: Mutex<mpsc::Receiver<SendValue>>,
}

/// 通道注册表：由父 VM 与全部子任务共享，通道号在进程内唯一。
pub struct ChannelTable {
    next_id: u64,
    map: BTreeMap<u64, Arc<Channel>>,
}

const MAX_FRAMES: usize = 2048;
const MAX_STACK: usize = 1 << 20;

struct Frame {
    func_idx: usize,
    pc: usize,
    locals: Vec<Value>,
    /// 调用后（参数已弹出）的操作数栈深度，用于检测栈平衡错误
    stack_depth: usize,
}

pub struct Vm {
    pub stack: Vec<Value>,
    pub globals: BTreeMap<String, Value>,
    frames: Vec<Frame>,
    /// 程序参数（`std::io::args` 可读取）
    pub args: Vec<String>,
    /// 当前字节码快照，供结构化并发子任务克隆使用
    pub bc_snapshot: Option<Bytecode>,
    /// 能力沙箱：None 表示完全信任；Some 时仅允许列出的 std 模块
    pub allowed_caps: Option<HashSet<String>>,
    /// 捕获标准输出，便于测试与 daemon 复用；CLI 会同时回显
    pub stdout: String,
    pub echo_stdout: bool,
    /// 结构化并发任务表（返回值 + 任务捕获的输出）
    pub tasks: BTreeMap<u64, JoinHandle<Result<(SendValue, String), String>>>,
    /// `wait_all()` 收集的返回值：之后 `join(id)` 仍可取回（与原生后端语义一致）。
    pub joined_results: BTreeMap<u64, Value>,
    next_task_id: u64,
    /// 执行步数预算（fuel）：Some(n) 表示还能执行 n 条指令，None 表示不限
    pub fuel: Option<u64>,
    /// 预算上限，仅用于诊断信息（与 fuel 同步设置）
    pub fuel_limit: u64,
    /// 消息通道注册表：与子任务共享（结构化并发下的值快照传递）
    pub channels: Arc<Mutex<ChannelTable>>,
    /// P1：区域栈（记录每个作用域进入时的操作数栈深度 mark）。
    pub region_stack: Vec<usize>,
    /// P1：区域进入时的 arena mark，退出时回滚回收容器负载。
    pub arena_marks: Vec<crate::arena::Mark>,
    /// 函数名 → 函数表下标缓存，避免每次 CALL 线性扫描函数表。
    func_index: HashMap<String, usize>,
    /// G-3：C 风格原始内存（VM 模拟），地址 = RAW_BASE + 下标。
    pub raw_mem: Vec<u8>,
    /// 原始内存 bump 分配游标（字节）。
    pub raw_bump: usize,
}

/// VM 模拟的原始内存基址；0 表示 null。
pub const RAW_BASE: u64 = 0x1000_0000;

impl Vm {
    pub fn new(args: Vec<String>) -> Self {
        Self {
            stack: Vec::new(),
            globals: BTreeMap::new(),
            frames: Vec::new(),
            args,
            bc_snapshot: None,
            allowed_caps: None,
            stdout: String::new(),
            echo_stdout: true,
            tasks: BTreeMap::new(),
            joined_results: BTreeMap::new(),
            next_task_id: 1,
            fuel: None,
            fuel_limit: 0,
            channels: Arc::new(Mutex::new(ChannelTable { next_id: 1, map: BTreeMap::new() })),
            region_stack: Vec::new(),
            arena_marks: Vec::new(),
            func_index: HashMap::new(),
            raw_mem: Vec::new(),
            raw_bump: 0,
        }
    }

    /// 创建一条新的消息通道，返回通道号（整数句柄）。
    pub fn new_channel(&self) -> Result<u64, String> {
        let mut table = self.channels.lock().map_err(|_| "channel table lock is poisoned".to_string())?;
        let id = table.next_id;
        table.next_id += 1;
        let (tx, rx) = mpsc::channel();
        table.map.insert(id, Arc::new(Channel { tx, rx: Mutex::new(rx) }));
        Ok(id)
    }

    fn channel_of(&self, id: u64) -> Result<Arc<Channel>, String> {
        if id == 0 { return Err("invalid channel id 0".to_string()); }
        let table = self.channels.lock().map_err(|_| "channel table lock is poisoned".to_string())?;
        table.map.get(&id).cloned().ok_or_else(|| format!("channel #{} does not exist", id))
    }

    /// 向通道发送一个值快照（立即拷贝，不共享可变内存）。
    pub fn send_channel(&self, id: u64, v: SendValue) -> Result<(), String> {
        let ch = self.channel_of(id)?;
        ch.tx.send(v).map_err(|_| format!("channel #{} is closed", id))
    }

    /// 阻塞接收一条消息；无消息时挂起当前任务，直到有生产者发送。
    pub fn recv_channel(&self, id: u64) -> Result<SendValue, String> {
        let ch = self.channel_of(id)?;
        let rx = ch.rx.lock().map_err(|_| format!("channel #{} receiver lock is poisoned", id))?;
        rx.recv().map_err(|_| format!("channel #{} is closed", id))
    }

    /// 设置执行步数预算：最多执行 `limit` 条指令，耗尽后报中文错误。
    pub fn set_fuel(&mut self, limit: u64) {
        self.fuel = Some(limit);
        self.fuel_limit = limit;
    }

    pub fn emit_line(&mut self, s: &str) {
        self.stdout.push_str(s);
        self.stdout.push('\n');
        if self.echo_stdout {
            println!("{}", s);
        }
    }

    pub fn emit(&mut self, s: &str) {
        self.stdout.push_str(s);
        if self.echo_stdout {
            print!("{}", s);
        }
    }

    pub fn alloc_task(&mut self, handle: JoinHandle<Result<(SendValue, String), String>>) -> u64 {
        let id = self.next_task_id;
        self.next_task_id += 1;
        self.tasks.insert(id, handle);
        id
    }

    /// 执行字节码：先运行全局初始化 `$init`，再运行入口函数。
    pub fn run(&mut self, bc: &Bytecode) -> Result<Value, String> {
        self.bc_snapshot = Some(bc.clone());
        self.func_index = bc.funcs.iter().enumerate()
            .map(|(i, f)| (f.name.clone(), i)).collect();
        if let Some(idx) = self.func_index.get("$init").copied() {
            self.enter_func_with(bc, idx, Vec::new())?;
            self.run_loop(bc)?;
        }
        self.enter_func_with(bc, bc.entry as usize, Vec::new())?;
        let result = self.run_loop(bc)?;
        // 结构化并发：作用域退出前等待所有子任务结束
        self.wait_all()?;
        Ok(result)
    }

    pub fn wait_all(&mut self) -> Result<(), String> {
        let ids: Vec<u64> = self.tasks.keys().copied().collect();
        for id in ids {
            let v = self.join_task(id)?;
            self.joined_results.insert(id, v);
        }
        Ok(())
    }

    pub fn join_task(&mut self, id: u64) -> Result<Value, String> {
        if let Some(v) = self.joined_results.remove(&id) {
            return Ok(v);
        }
        let handle = self.tasks.remove(&id)
            .ok_or_else(|| format!("task #{} does not exist or was already joined", id))?;
        match handle.join() {
            Ok(Ok((v, out))) => {
                if !out.is_empty() {
                    self.emit(&out);
                }
                Ok(v.into_value())
            }
            Ok(Err(e)) => Err(format!("task #{} failed: {}", id, e)),
            Err(_) => Err(format!("task #{} panicked", id)),
        }
    }

    /// 能力授权检查：沙箱模式下，副作用既要在调用函数的 `needs` 中声明，
    /// 也必须由运行者通过 `--allow` 显式授予（AI 生成代码的最小权限原则）。
    pub fn authorize(&self, cap: &str, declared: &[String]) -> Result<(), String> {
        if cap == "std::core" || cap == "std::io" {
            return Ok(()); // 纯计算与标准输出默认可用
        }
        if let Some(allowed) = &self.allowed_caps {
            if !allowed.contains(cap) {
                return Err(format!("capability denied: sandbox did not grant `{}` (enable with --allow {})", cap, cap));
            }
            if !declared.iter().any(|d| d == cap) {
                return Err(format!("capability denied: function does not declare `{}` in needs; declare the effect explicitly", cap));
            }
        }
        Ok(())
    }

    /// 在指定函数中启动执行（供子任务使用）。
    pub fn call_function(&mut self, bc: &Bytecode, name: &str, args: Vec<Value>) -> Result<Value, String> {
        self.func_index = bc.funcs.iter().enumerate()
            .map(|(i, f)| (f.name.clone(), i)).collect();
        let idx = self.func_index.get(name).copied()
            .ok_or_else(|| format!("undefined function `{}`", name))?;
        self.enter_func_with(bc, idx, args)?;
        self.run_loop(bc)
    }

    fn run_loop(&mut self, bc: &Bytecode) -> Result<Value, String> {
        loop {
            let (fi, pc) = match self.frames.last() {
                Some(f) => (f.func_idx, f.pc),
                None => return Ok(Value::Unit),
            };
            // 执行步数预算：沙箱限流，防止死循环与计算放大
            if let Some(left) = self.fuel {
                if left == 0 {
                    return Err(format!("sandbox limit: execution fuel exhausted (limit {} steps)", self.fuel_limit));
                }
                self.fuel = Some(left - 1);
            }
            let code = &bc.funcs[fi].code;
            if pc >= code.len() {
                return Err(format!("execution pointer for function `{}` out of bounds (missing RET)", bc.funcs[fi].name));
            }
            let ins = code[pc];
            if ins.op > OP_MAX {
                return Err(format!("unknown opcode {}", ins.op));
            }

            // CALL：需要同时访问 vm 与 builtin，单独处理
            if ins.op == OP_CALL {
                self.frames.last_mut().unwrap().pc += 1;
                let name = match bc.consts.get(ins.b as usize) {
                    Some(Const::Str(s)) => s.as_str(),
                    _ => return Err("CALL operand is not a function name constant".to_string()),
                };
                let argc = ins.c as usize;
                if self.stack.len() < argc {
                    return Err("CALL argument stack underflow".to_string());
                }
                let args = self.stack.split_off(self.stack.len() - argc);
                if let Some(&idx) = self.func_index.get(name) {
                    let depth = self.stack.len();
                    self.enter_func_with(bc, idx, args)?;
                    self.frames.last_mut().unwrap().stack_depth = depth;
                } else {
                    if self.allowed_caps.is_some() {
                        let cap = stdlib::canonical_name(name)
                            .split("::").take(2).collect::<Vec<_>>().join("::");
                        self.authorize(&cap, &bc.funcs[fi].effects)?;
                    }
                    let v = stdlib::call_builtin(self, name, args).map_err(|e| {
                        let chain: Vec<String> = self.frames.iter()
                            .map(|f| bc.funcs[f.func_idx].name.clone()).collect();
                        format!("call chain `{}` (calling `{}`): {}", chain.join(" -> "), name, e)
                    })?;
                    self.stack.push(v);
                }
                continue;
            }
            // RET：弹出当前帧，把返回值交给调用者
            if ins.op == OP_RET {
                let ret = self.stack.pop().unwrap_or(Value::Unit);
                let fd = self.frames.last().unwrap().stack_depth;
                if self.stack.len() != fd && self.frames.len() < 200 {
                    eprintln!("[debug] stack imbalance: function `{}` depth={} before call, depth={} after return",
                        bc.funcs[fi].name, fd, self.stack.len());
                    return Err(format!("internal error: operand stack imbalance in function `{}`", bc.funcs[fi].name));
                }
                self.frames.pop();
                if self.frames.is_empty() {
                    return Ok(ret);
                }
                self.stack.push(ret);
                continue;
            }

            // `?`：成功取载荷，失败提前把 none/err 返回给调用者。
            if ins.op == OP_TRY {
                self.frames.last_mut().unwrap().pc += 1;
                let v = self.stack.pop().ok_or("OP_TRY stack underflow")?;
                if crate::stdlib::option_tag(&v) == 1 {
                    self.stack.push(crate::stdlib::option_payload(&v));
                    continue;
                }
                let fd = self.frames.last().unwrap().stack_depth;
                if self.stack.len() != fd {
                    return Err(format!("internal error: operand stack imbalance in function `{}`", bc.funcs[fi].name));
                }
                self.frames.pop();
                if self.frames.is_empty() {
                    return Ok(v);
                }
                self.stack.push(v);
                continue;
            }

            // 区域栈与 drop（P1 基础）：VM 值由 Rc 托管，回滚只需截断操作数栈。
            if ins.op == OP_REGION_ENTER {
                self.frames.last_mut().unwrap().pc += 1;
                self.region_stack.push(self.stack.len());
                self.arena_marks.push(crate::arena::mark());
                continue;
            }
            if ins.op == OP_REGION_EXIT {
                self.frames.last_mut().unwrap().pc += 1;
                let mark = self.region_stack.pop()
                    .ok_or_else(|| "region stack underflow".to_string())?;
                if self.stack.len() < mark {
                    return Err("region exit stack underflow".to_string());
                }
                self.stack.truncate(mark);
                if let Some(am) = self.arena_marks.pop() {
                    crate::arena::rollback(am);
                }
                continue;
            }
            if ins.op == OP_PROMOTE {
                // 提升：把当前区域的 arena mark 推进到当前末尾，使该对象不被区域回滚回收。
                self.frames.last_mut().unwrap().pc += 1;
                if let Some(last) = self.arena_marks.last_mut() {
                    *last = crate::arena::mark();
                }
                continue;
            }
            if ins.op == OP_DROP {
                self.frames.last_mut().unwrap().pc += 1;
                if self.stack.pop().is_none() {
                    return Err("VM operand stack underflow on DROP".to_string());
                }
                continue;
            }
            // P9-9：函数值是一张 list：`[函数名, 捕获值...]`
            if ins.op == OP_MAKE_FUNC {
                self.frames.last_mut().unwrap().pc += 1;
                let name = match bc.consts.get(ins.b as usize) {
                    Some(Const::Str(s)) => s.clone(),
                    _ => return Err("MAKE_FUNC operand is not a function name constant".to_string()),
                };
                let ncaps = ins.c as usize;
                if self.stack.len() < ncaps { return Err("MAKE_FUNC stack underflow".to_string()); }
                let caps = self.stack.split_off(self.stack.len() - ncaps);
                let mut items = vec![Value::str(name)];
                items.extend(caps);
                self.stack.push(Value::list(items));
                continue;
            }
            if ins.op == OP_CALL_VALUE {
                self.frames.last_mut().unwrap().pc += 1;
                let argc = ins.c as usize;
                if self.stack.len() < argc + 1 { return Err("CALL_VALUE stack underflow".to_string()); }
                let args = self.stack.split_off(self.stack.len() - argc);
                let callee = self.stack.pop().unwrap();
                let items = match &callee {
                    Value::List(id) => crate::arena::with_list(*id, |v| v.clone()),
                    _ => return Err(format!("CALL_VALUE on non-function value of type `{}`", callee.type_name())),
                };
                if items.is_empty() { return Err("CALL_VALUE on malformed function value".to_string()); }
                let name = match &items[0] {
                    Value::Str(s) => s.clone(),
                    _ => return Err("CALL_VALUE: function value has no name".to_string()),
                };
                let idx = match self.func_index.get(&name) {
                    Some(&i) => i,
                    None => return Err(format!("CALL_VALUE: unknown function `{}`", name)),
                };
                let mut full = args;
                full.extend(items[1..].iter().cloned());
                let depth = self.stack.len();
                self.enter_func_with(bc, idx, full)?;
                self.frames.last_mut().unwrap().stack_depth = depth;
                continue;
            }

            let frames = &mut self.frames;
            let stack = &mut self.stack;
            let globals = &mut self.globals;
            let frame = frames.last_mut().unwrap();
            frame.pc += 1;

            macro_rules! pop {
                () => {{
                    if stack.is_empty() { return Err("VM operand stack underflow".to_string()); }
                    stack.pop().unwrap()
                }};
            }
            macro_rules! push {
                ($v:expr) => {{
                    if stack.len() >= MAX_STACK { return Err("VM operand stack overflow".to_string()); }
                    stack.push($v);
                }};
            }

            let __op_result: Result<(), String> = (|| {
            match ins.op {
                OP_NOP => {}
                OP_PUSH_CONST => {
                    let c = bc.consts.get(ins.b as usize)
                        .ok_or_else(|| "constant pool index out of bounds".to_string())?;
                    let v = match c {
                        Const::Int(i) => Value::Int(*i),
                        Const::Bool(b) => Value::Bool(*b),
                        Const::Str(s) => Value::str(s.clone()),
                        Const::Bytes(b) => Value::bytes(b.clone()),
                    };
                    push!(v);
                }
                OP_LOAD => {
                    let v = frame.locals.get(ins.a as usize)
                        .cloned().ok_or_else(|| "local slot out of bounds".to_string())?;
                    push!(v);
                }
                OP_STORE => {
                    let v = pop!();
                    if ins.a as usize >= frame.locals.len() {
                        return Err("local slot out of bounds".to_string());
                    }
                    frame.locals[ins.a as usize] = v;
                }
                OP_GLOAD => {
                    let name = match bc.consts.get(ins.b as usize) {
                        Some(Const::Str(s)) => s.as_str(),
                        _ => return Err("invalid name constant for GLOAD".to_string()),
                    };
                    let v = globals.get(name).cloned().unwrap_or(Value::Unit);
                    push!(v);
                }
                OP_GSTORE => {
                    let name = match bc.consts.get(ins.b as usize) {
                        Some(Const::Str(s)) => s.clone(),
                        _ => return Err("invalid name constant for GSTORE".to_string()),
                    };
                    let v = pop!();
                    globals.insert(name, v);
                }
                OP_POP => { pop!(); }
                OP_DUP => {
                    let v = stack.last().cloned().ok_or("stack is empty on DUP")?;
                    push!(v);
                }
                OP_ADD => {
                    let b = pop!(); let a = pop!();
                    let v = match (&a, &b) {
                        (Value::Str(x), Value::Str(y)) => Value::str(format!("{}{}", x, y)),
                        (Value::Str(x), _) => Value::str(format!("{}{}", x, b.to_display())),
                        (_, Value::Str(y)) => Value::str(format!("{}{}", a.to_display(), y)),
                        (Value::Bytes(x), Value::Bytes(y)) => {
                            let mut out = crate::arena::with_bytes(*x, |v| v.clone());
                            out.extend_from_slice(&crate::arena::with_bytes(*y, |v| v.clone()));
                            Value::bytes(out)
                        }
                        _ => Value::Int(a.as_int()?.checked_add(b.as_int()?)
                            .ok_or("integer addition overflow")?),
                    };
                    push!(v);
                }
                OP_SUB => {
                    let b = pop!(); let a = pop!();
                    push!(Value::Int(a.as_int()?.checked_sub(b.as_int()?)
                        .ok_or("integer subtraction overflow")?));
                }
                OP_MUL => {
                    let b = pop!(); let a = pop!();
                    push!(Value::Int(a.as_int()?.checked_mul(b.as_int()?)
                        .ok_or("integer multiplication overflow")?));
                }
                OP_DIV => {
                    let b = pop!(); let a = pop!();
                    let d = b.as_int()?;
                    if d == 0 { return Err("division by zero".to_string()); }
                    push!(Value::Int(a.as_int()? / d));
                }
                OP_MOD => {
                    let b = pop!(); let a = pop!();
                    let d = b.as_int()?;
                    if d == 0 { return Err("modulo by zero".to_string()); }
                    push!(Value::Int(a.as_int()? % d));
                }
                OP_NEG => {
                    let a = pop!();
                    push!(Value::Int(-a.as_int()?));
                }
                OP_EQ => { let b = pop!(); let a = pop!(); push!(Value::Bool(a.value_eq(&b))); }
                OP_NE => { let b = pop!(); let a = pop!(); push!(Value::Bool(!a.value_eq(&b))); }
                OP_LT => { let b = pop!(); let a = pop!(); push!(Value::Bool(cmp_order(&a, &b)? == std::cmp::Ordering::Less)); }
                OP_LE => { let b = pop!(); let a = pop!(); push!(Value::Bool(cmp_order(&a, &b)? != std::cmp::Ordering::Greater)); }
                OP_GT => { let b = pop!(); let a = pop!(); push!(Value::Bool(cmp_order(&a, &b)? == std::cmp::Ordering::Greater)); }
                OP_GE => { let b = pop!(); let a = pop!(); push!(Value::Bool(cmp_order(&a, &b)? != std::cmp::Ordering::Less)); }
                OP_NOT => { let a = pop!(); push!(Value::Bool(!a.truthy())); }
                OP_INDEX => {
                    let idx = pop!(); let target = pop!();
                    push!(index_get(&target, &idx)?);
                }
                OP_INDEX_SET => {
                    let val = pop!(); let idx = pop!(); let target = pop!();
                    index_set(&target, &idx, &val)?;
                    push!(val);
                }
                OP_LEN => {
                    let a = pop!();
                    let n = match &a {
                        Value::Str(s) => s.chars().count() as i64,
                        Value::Bytes(b) => crate::arena::with_bytes(*b, |v| v.len() as i64),
                        Value::List(l) => crate::arena::with_list(*l, |v| v.len() as i64),
                        Value::Map(m) => crate::arena::with_map(*m, |v| v.len() as i64),
                        _ => return Err(format!("`{}` does not support len()", a.type_name())),
                    };
                    push!(Value::Int(n));
                }
                OP_JMP => { frame.pc = ins.b as usize; }
                OP_JMP_FALSE => {
                    let c = pop!();
                    if !c.truthy() { frame.pc = ins.b as usize; }
                }
                OP_JMP_TRUE => {
                    let c = pop!();
                    if c.truthy() { frame.pc = ins.b as usize; }
                }
                OP_MAKE_LIST => {
                    let n = ins.c as usize;
                    if stack.len() < n { return Err("MAKE_LIST stack underflow".to_string()); }
                    let items = stack.split_off(stack.len() - n);
                    push!(Value::list(items));
                }
                OP_MAKE_MAP => {
                    let n = ins.c as usize;
                    if stack.len() < n * 2 { return Err("MAKE_MAP stack underflow".to_string()); }
                    let flat = stack.split_off(stack.len() - n * 2);
                    let mut pairs = Vec::with_capacity(n);
                    for pair in flat.chunks_exact(2) {
                        pairs.push((pair[0].as_key(), pair[1].clone()));
                    }
                    push!(Value::map(pairs));
                }
                OP_RANGE => {
                    let end = pop!().as_int()?;
                    let start = pop!().as_int()?;
                    // 有界展开，避免误写 0..1000000000 直接 OOM
                    let count = end - start;
                    if count < 0 || count > 1_000_000 {
                        return Err(format!("range {}..{} has an invalid length or exceeds 1000000", start, end));
                    }
                    let items = (start..end).map(Value::Int).collect();
                    push!(Value::list(items));
                }
                OP_TRY => {
                    return Err("`?` requires option/result support; use `ruc build --native`".to_string());
                }
                OP_PUSH_TRUE => push!(Value::Bool(true)),
                OP_PUSH_FALSE => push!(Value::Bool(false)),
                OP_PUSH_UNIT => push!(Value::Unit),
                _ => return Err(format!("unimplemented opcode {}", ins.op)),
            }
            Ok(())
            })();
            if let Err(e) = __op_result {
                return Err(format!("function `{}` instruction {}: {}", bc.funcs[fi].name, pc, e));
            }
        }
    }

    fn enter_func_with(&mut self, bc: &Bytecode, idx: usize, args: Vec<Value>) -> Result<(), String> {
        if self.frames.len() >= MAX_FRAMES {
            return Err("call stack too deep (possible infinite recursion, limit 2048)".to_string());
        }
        if let Some(allowed) = &self.allowed_caps {
            if let Some(f) = bc.funcs.get(idx) {
                for eff in &f.effects {
                    if eff.starts_with("ffi:") && !allowed.contains(eff) {
                        return Err(format!(
                            "capability denied: sandbox did not grant `{}` (enable with --allow {})",
                            eff, eff
                        ));
                    }
                }
            }
        }
        let local_count = bc.funcs.get(idx)
            .ok_or_else(|| "invalid entry function index".to_string())?.local_count as usize;
        let mut locals = vec![Value::Unit; local_count];
        for (i, a) in args.into_iter().enumerate() {
            if i < locals.len() {
                locals[i] = a;
            }
        }
        self.frames.push(Frame { func_idx: idx, pc: 0, locals, stack_depth: 0 });
        Ok(())
    }
}

fn cmp_order(a: &Value, b: &Value) -> Result<std::cmp::Ordering, String> {
    match (a, b) {
        (Value::Int(x), Value::Int(y)) => Ok(x.cmp(y)),
        (Value::Str(x), Value::Str(y)) => Ok(x.cmp(y)),
        (Value::Bool(x), Value::Bool(y)) => Ok(x.cmp(y)),
        (Value::Int(x), Value::Bool(y)) => Ok(x.cmp(&i64::from(*y))),
        (Value::Bool(x), Value::Int(y)) => Ok(i64::from(*x).cmp(y)),
        _ => Err(format!("cannot compare `{}` and `{}`", a.type_name(), b.type_name())),
    }
}

pub fn index_get(target: &Value, idx: &Value) -> Result<Value, String> {
    match target {
        Value::List(l) => {
            let i = idx.as_int()?;
            crate::arena::with_list(*l, |b| {
                if i < 0 || i as usize >= b.len() {
                    return Err(format!("list index {} out of bounds (length {})", i, b.len()));
                }
                Ok(b[i as usize].clone())
            })
        }
        Value::Str(s) => {
            let i = idx.as_int()?;
            let chars: Vec<char> = s.chars().collect();
            if i < 0 || i as usize >= chars.len() {
                return Err(format!("string character index {} out of bounds (length {})", i, chars.len()));
            }
            Ok(Value::str(chars[i as usize].to_string()))
        }
        Value::Bytes(b) => {
            let i = idx.as_int()?;
            crate::arena::with_bytes(*b, |b| {
                if i < 0 || i as usize >= b.len() {
                    return Err(format!("bytes index {} out of bounds (length {})", i, b.len()));
                }
                Ok(Value::Int(b[i as usize] as i64))
            })
        }
        Value::Map(m) => {
            // 整数下标用于 `for k in map` 的脱糖遍历：按键的字典序返回第 i 个键。
            if let Value::Int(i) = idx {
                return crate::arena::with_map(*m, |v| {
                    if *i < 0 || *i as usize >= v.len() {
                        return Err(format!("map key index {} out of bounds (length {})", i, v.len()));
                    }
                    Ok(Value::str(v.keys().nth(*i as usize).cloned().unwrap_or_default()))
                });
            }
            Ok(idx.with_key(|k| crate::arena::with_map(*m, |v| v.get(k).cloned().unwrap_or(Value::Unit))))
        }
        _ => Err(format!("`{}` does not support indexing", target.type_name())),
    }
}

pub fn index_set(target: &Value, idx: &Value, val: &Value) -> Result<(), String> {
    match target {
        Value::List(l) => {
            let i = idx.as_int()?;
            crate::arena::with_list_mut(*l, |b| {
                if i < 0 || i as usize >= b.len() {
                    return Err(format!("list index {} out of bounds (length {})", i, b.len()));
                }
                b[i as usize] = val.clone();
                Ok(())
            })
        }
        Value::Bytes(b) => {
            let i = idx.as_int()?;
            let v = val.as_int()?;
            crate::arena::with_bytes_mut(*b, |b| {
                if i < 0 || i as usize >= b.len() || v < 0 || v > 255 {
                    return Err("bytes write out of bounds or value not in 0..=255".to_string());
                }
                b[i as usize] = v as u8;
                Ok(())
            })
        }
        Value::Map(m) => {
            if let Value::Str(s) = idx {
                crate::arena::with_map_mut(*m, |b| {
                    if let Some(old) = b.get_mut(s.as_str()) {
                        *old = val.clone();
                    } else {
                        b.insert(s.clone(), val.clone());
                    }
                });
            } else {
                crate::arena::with_map_mut(*m, |b| { b.insert(idx.as_key(), val.clone()); });
            }
            Ok(())
        }
        Value::Str(_) => Err("strings are immutable and cannot be assigned by index (use bytes)".to_string()),
        _ => Err(format!("`{}` does not support indexed assignment", target.type_name())),
    }
}

#[cfg(test)]
mod p1_region_tests {
    use super::*;
    use crate::bc::{Const, Func};
    use crate::opcode::*;

    fn simple_bc(code: Vec<Instr>) -> Bytecode {
        Bytecode {
            consts: vec![Const::Int(1), Const::Str("main".to_string())],
            funcs: vec![Func {
                name: "main".to_string(),
                name_const_idx: 1,
                param_count: 0,
                local_count: 0,
                code,
                effects: Vec::new(),
            }],
            entry: 0,
        }
    }

    #[test]
    fn region_stack_balanced_program_ok() {
        let bc = simple_bc(vec![
            Instr::new(OP_REGION_ENTER, 0, 0, 0),
            Instr::new(OP_PUSH_CONST, 0, 0, 0),
            Instr::new(OP_DROP, 0, 0, 0),
            Instr::new(OP_REGION_EXIT, 0, 0, 0),
            Instr::new(OP_PUSH_UNIT, 0, 0, 0),
            Instr::new(OP_RET, 0, 0, 0),
        ]);
        let mut vm = Vm::new(vec![]);
        assert!(vm.run(&bc).is_ok());
        assert!(vm.region_stack.is_empty());
    }

    #[test]
    fn region_exit_without_enter_errors() {
        let bc = simple_bc(vec![
            Instr::new(OP_REGION_EXIT, 0, 0, 0),
            Instr::new(OP_PUSH_UNIT, 0, 0, 0),
            Instr::new(OP_RET, 0, 0, 0),
        ]);
        let mut vm = Vm::new(vec![]);
        let err = vm.run(&bc).unwrap_err();
        assert!(err.contains("region stack underflow"), "{}", err);
    }

    #[test]
    fn region_exit_truncates_operand_stack() {
        let bc = simple_bc(vec![
            Instr::new(OP_REGION_ENTER, 0, 0, 0),
            Instr::new(OP_PUSH_CONST, 0, 0, 0),
            Instr::new(OP_PUSH_CONST, 0, 0, 0),
            Instr::new(OP_REGION_EXIT, 0, 0, 0),
            Instr::new(OP_PUSH_UNIT, 0, 0, 0),
            Instr::new(OP_RET, 0, 0, 0),
        ]);
        let mut vm = Vm::new(vec![]);
        assert!(vm.run(&bc).is_ok());
    }

    #[test]
    fn drop_releases_nested_containers_recursively() {
        // arena 化的容器：区域回滚（rollback）后嵌套容器占用的槽位全部回收。
        let m = crate::arena::mark();
        let inner = Value::list(vec![Value::Int(1)]);
        let outer = Value::list(vec![inner]);
        let deep = Value::list(vec![Value::Int(2)]);
        let map = Value::map(vec![("k".to_string(), deep)]);
        let outer2 = Value::list(vec![map]);
        crate::arena::rollback(m);
        let _ = (outer, outer2);
        let reused = Value::list(vec![Value::Int(9)]);
        match reused {
            Value::List(h) => assert_eq!(h as usize, m.lists, "rollback should free list slots for reuse"),
            _ => unreachable!(),
        }
    }
}

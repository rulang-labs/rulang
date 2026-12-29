//! 栈式虚拟机：执行 16B 定长 IR，调用内置标准库宿主函数。

use std::collections::{BTreeMap, HashSet};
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
    next_task_id: u64,
    /// 执行步数预算（fuel）：Some(n) 表示还能执行 n 条指令，None 表示不限
    pub fuel: Option<u64>,
    /// 预算上限，仅用于诊断信息（与 fuel 同步设置）
    pub fuel_limit: u64,
    /// 消息通道注册表：与子任务共享（结构化并发下的值快照传递）
    pub channels: Arc<Mutex<ChannelTable>>,
}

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
            next_task_id: 1,
            fuel: None,
            fuel_limit: 0,
            channels: Arc::new(Mutex::new(ChannelTable { next_id: 1, map: BTreeMap::new() })),
        }
    }

    /// 创建一条新的消息通道，返回通道号（整数句柄）。
    pub fn new_channel(&self) -> Result<u64, String> {
        let mut table = self.channels.lock().map_err(|_| "通道表锁损坏".to_string())?;
        let id = table.next_id;
        table.next_id += 1;
        let (tx, rx) = mpsc::channel();
        table.map.insert(id, Arc::new(Channel { tx, rx: Mutex::new(rx) }));
        Ok(id)
    }

    fn channel_of(&self, id: u64) -> Result<Arc<Channel>, String> {
        if id == 0 { return Err("无效的通道号 0".to_string()); }
        let table = self.channels.lock().map_err(|_| "通道表锁损坏".to_string())?;
        table.map.get(&id).cloned().ok_or_else(|| format!("通道 #{} 不存在", id))
    }

    /// 向通道发送一个值快照（立即拷贝，不共享可变内存）。
    pub fn send_channel(&self, id: u64, v: SendValue) -> Result<(), String> {
        let ch = self.channel_of(id)?;
        ch.tx.send(v).map_err(|_| format!("通道 #{} 已关闭", id))
    }

    /// 阻塞接收一条消息；无消息时挂起当前任务，直到有生产者发送。
    pub fn recv_channel(&self, id: u64) -> Result<SendValue, String> {
        let ch = self.channel_of(id)?;
        let rx = ch.rx.lock().map_err(|_| format!("通道 #{} 接收端锁损坏", id))?;
        rx.recv().map_err(|_| format!("通道 #{} 已关闭", id))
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
        if let Some(idx) = bc.funcs.iter().position(|f| f.name == "$init") {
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
            self.join_task(id)?;
        }
        Ok(())
    }

    pub fn join_task(&mut self, id: u64) -> Result<Value, String> {
        let handle = self.tasks.remove(&id)
            .ok_or_else(|| format!("任务 #{} 不存在或已等待", id))?;
        match handle.join() {
            Ok(Ok((v, out))) => {
                if !out.is_empty() {
                    self.emit(&out);
                }
                Ok(v.into_value())
            }
            Ok(Err(e)) => Err(format!("任务 #{} 执行失败：{}", id, e)),
            Err(_) => Err(format!("任务 #{} 发生 panic", id)),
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
                return Err(format!("能力受限：沙箱未授予 `{}`（可用 --allow {} 开启）", cap, cap));
            }
            if !declared.iter().any(|d| d == cap) {
                return Err(format!("能力受限：函数未在 needs 中声明 `{}`，请显式声明副作用", cap));
            }
        }
        Ok(())
    }

    /// 在指定函数中启动执行（供子任务使用）。
    pub fn call_function(&mut self, bc: &Bytecode, name: &str, args: Vec<Value>) -> Result<Value, String> {
        let idx = bc.funcs.iter().position(|f| f.name == name)
            .ok_or_else(|| format!("未定义的函数 `{}`", name))?;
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
                    return Err(format!("沙箱限流：执行步数预算耗尽（上限 {} 步）", self.fuel_limit));
                }
                self.fuel = Some(left - 1);
            }
            let code = &bc.funcs[fi].code;
            if pc >= code.len() {
                return Err(format!("函数 `{}` 的执行指针越界（缺少 RET）", bc.funcs[fi].name));
            }
            let ins = code[pc];
            if ins.op > OP_MAX {
                return Err(format!("未知操作码 {}", ins.op));
            }

            // CALL：需要同时访问 vm 与 builtin，单独处理
            if ins.op == OP_CALL {
                self.frames.last_mut().unwrap().pc += 1;
                let name = match bc.consts.get(ins.b as usize) {
                    Some(Const::Str(s)) => s.clone(),
                    _ => return Err("CALL 的操作数不是函数名常量".to_string()),
                };
                let argc = ins.c as usize;
                if self.stack.len() < argc {
                    return Err("CALL 参数栈下溢".to_string());
                }
                let args = self.stack.split_off(self.stack.len() - argc);
                if let Some(idx) = bc.funcs.iter().position(|f| f.name == name) {
                    let depth = self.stack.len();
                    self.enter_func_with(bc, idx, args)?;
                    self.frames.last_mut().unwrap().stack_depth = depth;
                } else {
                    let cap = stdlib::canonical_name(&name)
                        .split("::").take(2).collect::<Vec<_>>().join("::");
                    self.authorize(&cap, &bc.funcs[fi].effects)?;
                    let v = stdlib::call_builtin(self, &name, args).map_err(|e| {
                        let chain: Vec<String> = self.frames.iter()
                            .map(|f| bc.funcs[f.func_idx].name.clone()).collect();
                        format!("调用链 `{}`（调用 `{}`）：{}", chain.join(" -> "), name, e)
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
                    eprintln!("[调试] 栈不平衡：函数 `{}` 调用前深度={}，返回后深度={}",
                        bc.funcs[fi].name, fd, self.stack.len());
                    return Err(format!("内部错误：函数 `{}` 操作数栈不平衡", bc.funcs[fi].name));
                }
                self.frames.pop();
                if self.frames.is_empty() {
                    return Ok(ret);
                }
                self.stack.push(ret);
                continue;
            }

            let frames = &mut self.frames;
            let stack = &mut self.stack;
            let globals = &mut self.globals;
            let frame = frames.last_mut().unwrap();
            frame.pc += 1;

            macro_rules! pop {
                () => {{
                    if stack.is_empty() { return Err("虚拟机操作数栈下溢".to_string()); }
                    stack.pop().unwrap()
                }};
            }
            macro_rules! push {
                ($v:expr) => {{
                    if stack.len() >= MAX_STACK { return Err("虚拟机操作数栈溢出".to_string()); }
                    stack.push($v);
                }};
            }

            let __op_result: Result<(), String> = (|| {
            match ins.op {
                OP_NOP => {}
                OP_PUSH_CONST => {
                    let c = bc.consts.get(ins.b as usize)
                        .ok_or_else(|| "常量池索引越界".to_string())?;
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
                        .cloned().ok_or_else(|| "局部槽位越界".to_string())?;
                    push!(v);
                }
                OP_STORE => {
                    let v = pop!();
                    if ins.a as usize >= frame.locals.len() {
                        return Err("局部槽位越界".to_string());
                    }
                    frame.locals[ins.a as usize] = v;
                }
                OP_GLOAD => {
                    let name = match bc.consts.get(ins.b as usize) {
                        Some(Const::Str(s)) => s.as_str(),
                        _ => return Err("GLOAD 的名字常量无效".to_string()),
                    };
                    let v = globals.get(name).cloned().unwrap_or(Value::Unit);
                    push!(v);
                }
                OP_GSTORE => {
                    let name = match bc.consts.get(ins.b as usize) {
                        Some(Const::Str(s)) => s.clone(),
                        _ => return Err("GSTORE 的名字常量无效".to_string()),
                    };
                    let v = pop!();
                    globals.insert(name, v);
                }
                OP_POP => { pop!(); }
                OP_DUP => {
                    let v = stack.last().cloned().ok_or("DUP 时栈为空")?;
                    push!(v);
                }
                OP_ADD => {
                    let b = pop!(); let a = pop!();
                    let v = match (&a, &b) {
                        (Value::Str(x), Value::Str(y)) => Value::str(format!("{}{}", x, y)),
                        (Value::Str(x), _) => Value::str(format!("{}{}", x, b.to_display())),
                        (_, Value::Str(y)) => Value::str(format!("{}{}", a.to_display(), y)),
                        (Value::Bytes(x), Value::Bytes(y)) => {
                            let mut out = x.borrow().clone();
                            out.extend_from_slice(&y.borrow());
                            Value::bytes(out)
                        }
                        _ => Value::Int(a.as_int()?.checked_add(b.as_int()?)
                            .ok_or("整数加法溢出")?),
                    };
                    push!(v);
                }
                OP_SUB => {
                    let b = pop!(); let a = pop!();
                    push!(Value::Int(a.as_int()?.checked_sub(b.as_int()?)
                        .ok_or("整数减法溢出")?));
                }
                OP_MUL => {
                    let b = pop!(); let a = pop!();
                    push!(Value::Int(a.as_int()?.checked_mul(b.as_int()?)
                        .ok_or("整数乘法溢出")?));
                }
                OP_DIV => {
                    let b = pop!(); let a = pop!();
                    let d = b.as_int()?;
                    if d == 0 { return Err("除数为零".to_string()); }
                    push!(Value::Int(a.as_int()? / d));
                }
                OP_MOD => {
                    let b = pop!(); let a = pop!();
                    let d = b.as_int()?;
                    if d == 0 { return Err("取模除数为零".to_string()); }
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
                        Value::Bytes(b) => b.borrow().len() as i64,
                        Value::List(l) => l.borrow().len() as i64,
                        Value::Map(m) => m.borrow().len() as i64,
                        _ => return Err(format!("`{}` 类型不支持 len()", a.type_name())),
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
                    if stack.len() < n { return Err("MAKE_LIST 栈下溢".to_string()); }
                    let items = stack.split_off(stack.len() - n);
                    push!(Value::list(items));
                }
                OP_MAKE_MAP => {
                    let n = ins.c as usize;
                    if stack.len() < n * 2 { return Err("MAKE_MAP 栈下溢".to_string()); }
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
                        return Err(format!("区间 {}..{} 长度非法或超过 1000000", start, end));
                    }
                    let items = (start..end).map(Value::Int).collect();
                    push!(Value::list(items));
                }
                OP_PUSH_TRUE => push!(Value::Bool(true)),
                OP_PUSH_FALSE => push!(Value::Bool(false)),
                OP_PUSH_UNIT => push!(Value::Unit),
                _ => return Err(format!("未实现的操作码 {}", ins.op)),
            }
            Ok(())
            })();
            if let Err(e) = __op_result {
                return Err(format!("函数 `{}` 第 {} 条指令：{}", bc.funcs[fi].name, pc, e));
            }
        }
    }

    fn enter_func_with(&mut self, bc: &Bytecode, idx: usize, args: Vec<Value>) -> Result<(), String> {
        if self.frames.len() >= MAX_FRAMES {
            return Err("调用栈过深（可能无限递归，上限 2048 层）".to_string());
        }
        let local_count = bc.funcs.get(idx)
            .ok_or_else(|| "入口函数索引无效".to_string())?.local_count as usize;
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
        _ => Err(format!("无法比较 `{}` 与 `{}`", a.type_name(), b.type_name())),
    }
}

pub fn index_get(target: &Value, idx: &Value) -> Result<Value, String> {
    match target {
        Value::List(l) => {
            let i = idx.as_int()?;
            let b = l.borrow();
            if i < 0 || i as usize >= b.len() {
                return Err(format!("列表下标 {} 越界（长度 {}）", i, b.len()));
            }
            Ok(b[i as usize].clone())
        }
        Value::Str(s) => {
            let i = idx.as_int()?;
            let chars: Vec<char> = s.chars().collect();
            if i < 0 || i as usize >= chars.len() {
                return Err(format!("字符串字符下标 {} 越界（长度 {}）", i, chars.len()));
            }
            Ok(Value::str(chars[i as usize].to_string()))
        }
        Value::Bytes(b) => {
            let i = idx.as_int()?;
            let b = b.borrow();
            if i < 0 || i as usize >= b.len() {
                return Err(format!("字节下标 {} 越界（长度 {}）", i, b.len()));
            }
            Ok(Value::Int(b[i as usize] as i64))
        }
        Value::Map(m) => {
            let k = idx.as_key();
            Ok(m.borrow().get(&k).cloned().unwrap_or(Value::Unit))
        }
        _ => Err(format!("`{}` 类型不支持下标访问", target.type_name())),
    }
}

pub fn index_set(target: &Value, idx: &Value, val: &Value) -> Result<(), String> {
    match target {
        Value::List(l) => {
            let i = idx.as_int()?;
            let mut b = l.borrow_mut();
            if i < 0 || i as usize >= b.len() {
                return Err(format!("列表下标 {} 越界（长度 {}）", i, b.len()));
            }
            b[i as usize] = val.clone();
            Ok(())
        }
        Value::Bytes(b) => {
            let i = idx.as_int()?;
            let mut b = b.borrow_mut();
            if i < 0 || i as usize >= b.len() || val.as_int()? < 0 || val.as_int()? > 255 {
                return Err("字节写入越界或值不在 0..255".to_string());
            }
            b[i as usize] = val.as_int()? as u8;
            Ok(())
        }
        Value::Map(m) => {
            m.borrow_mut().insert(idx.as_key(), val.clone());
            Ok(())
        }
        Value::Str(_) => Err("字符串不可变，不能按下标写入（请使用 bytes）".to_string()),
        _ => Err(format!("`{}` 类型不支持下标写入", target.type_name())),
    }
}

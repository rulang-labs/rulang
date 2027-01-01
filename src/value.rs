//! VM 运行时值表示。
//!
//! 容器（bytes/list/map）负载放在线程本地 arena（`src/arena.rs`），值本身是指号句柄；
//! 后续将引入区域所有权（无生命周期参数，参考 Blood）以降低间接开销。


use std::collections::BTreeMap;


#[derive(Clone)]
pub enum Value {
    Unit,
    Int(i64),
    Bool(bool),
    Str(String),
    Bytes(u32),
    List(u32),
    Map(u32),
}

impl Value {
    pub fn str(s: impl Into<String>) -> Self {
        Value::Str(s.into())
    }

    pub fn list(items: Vec<Value>) -> Self {
        Value::List(crate::arena::alloc_list(items))
    }

    pub fn map(pairs: Vec<(String, Value)>) -> Self {
        Value::Map(crate::arena::alloc_map(pairs.into_iter().collect()))
    }

    pub fn bytes(b: Vec<u8>) -> Self {
        Value::Bytes(crate::arena::alloc_bytes(b))
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Unit => "unit",
            Value::Int(_) => "int",
            Value::Bool(_) => "bool",
            Value::Str(_) => "str",
            Value::Bytes(_) => "bytes",
            Value::List(_) => "list",
            Value::Map(_) => "map",
        }
    }

    /// 显式 `clone()`：深拷贝可变容器，得到互不影响的新值。
    pub fn deep_clone(&self) -> Value {
        self.deep_clone_depth(0)
    }

    fn deep_clone_depth(&self, depth: usize) -> Value {
        if depth > 64 { return self.shallow_copy(); }
        match self {
            Value::Str(s) => Value::Str(s.clone()),
            Value::Bytes(b) => Value::bytes(crate::arena::with_bytes(*b, |v| v.clone())),
            Value::List(l) => Value::list(crate::arena::with_list(*l, |v| v.iter().map(|x| x.deep_clone_depth(depth + 1)).collect())),
            Value::Map(m) => Value::map(crate::arena::with_map(*m, |v| v.iter().map(|(k, x)| (k.clone(), x.deep_clone_depth(depth + 1))).collect())),
            other => other.clone(),
        }
    }

    fn shallow_copy(&self) -> Value {
        match self {
            Value::Bytes(b) => Value::bytes(crate::arena::with_bytes(*b, |v| v.clone())),
            Value::List(_) | Value::Map(_) => self.clone(),
            other => other.clone(),
        }
    }

    pub fn truthy(&self) -> bool {
        match self {
            Value::Unit => false,
            Value::Bool(b) => *b,
            Value::Int(i) => *i != 0,
            Value::Str(s) => !s.is_empty(),
            Value::Bytes(b) => crate::arena::with_bytes(*b, |v| !v.is_empty()),
            Value::List(l) => crate::arena::with_list(*l, |v| !v.is_empty()),
            Value::Map(m) => crate::arena::with_map(*m, |v| !v.is_empty()),
        }
    }

    pub fn as_int(&self) -> Result<i64, String> {
        match self {
            Value::Int(i) => Ok(*i),
            Value::Bool(b) => Ok(i64::from(*b)),
            _ => Err(format!("expected int, got `{}`", self.type_name())),
        }
    }

    pub fn as_str(&self) -> Result<String, String> {
        match self {
            Value::Str(s) => Ok(s.clone()),
            _ => Err(format!("expected str, got `{}`", self.type_name())),
        }
    }

    pub fn as_key(&self) -> String {
        match self {
            Value::Str(s) => s.clone(),
            Value::Int(i) => i.to_string(),
            Value::Bool(b) => b.to_string(),
            other => other.to_display(),
        }
    }

    /// 以 map 键形式访问值：字符串键直接借用，避免每次查找都分配 String。
    pub fn with_key<R>(&self, f: impl FnOnce(&str) -> R) -> R {
        match self {
            Value::Str(s) => f(s.as_str()),
            other => f(&other.as_key()),
        }
    }

    /// 用于 println / str() 的人类可读表示（带嵌套深度限制，避免自引用容器爆栈）。
    pub fn to_display(&self) -> String {
        self.to_display_depth(0)
    }

    fn to_display_depth(&self, depth: usize) -> String {
        if depth > 64 { return "...".to_string(); }
        match self {
            Value::Unit => "unit".to_string(),
            Value::Int(i) => i.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Str(s) => s.clone(),
            Value::Bytes(b) => format!("<bytes:{}>", crate::arena::with_bytes(*b, |v| v.len())),
            Value::List(l) => {
                let items: Vec<String> = crate::arena::with_list(*l, |v| {
                    v.iter().map(|x| x.to_display_depth(depth + 1)).collect()
                });
                format!("[{}]", items.join(", "))
            }
            Value::Map(m) => {
                let items: Vec<String> = crate::arena::with_map(*m, |v| v.iter()
                    .map(|(k, x)| format!("{}: {}", k, x.to_display_depth(depth + 1)))
                    .collect());
                format!("{{{}}}", items.join(", "))
            }
        }
    }

    /// 结构化相等（用于 == / != / assert::eq），带嵌套深度限制防自引用容器爆栈。
    pub fn value_eq(&self, other: &Value) -> bool {
        self.value_eq_depth(other, 0)
    }

    fn value_eq_depth(&self, other: &Value, depth: usize) -> bool {
        if depth > 64 { return false; }
        match (self, other) {
            (Value::Unit, Value::Unit) => true,
            (Value::Int(a), Value::Int(b)) => a == b,
            (Value::Bool(a), Value::Bool(b)) => a == b,
            (Value::Str(a), Value::Str(b)) => a == b,
            (Value::Bytes(a), Value::Bytes(b)) => crate::arena::with_bytes(*a, |x| crate::arena::with_bytes(*b, |y| x == y)),
            (Value::List(a), Value::List(b)) => {
                crate::arena::with_list(*a, |aa| crate::arena::with_list(*b, |bb| {
                    aa.len() == bb.len() && aa.iter().zip(bb.iter()).all(|(x, y)| x.value_eq_depth(y, depth + 1))
                }))
            }
            (Value::Map(a), Value::Map(b)) => {
                crate::arena::with_map(*a, |aa| crate::arena::with_map(*b, |bb| {
                    aa.len() == bb.len()
                        && aa.iter().all(|(k, v)| bb.get(k).map(|o| v.value_eq_depth(o, depth + 1)).unwrap_or(false))
                }))
            }
            (Value::Int(a), Value::Bool(b)) => *a == i64::from(*b),
            (Value::Bool(a), Value::Int(b)) => i64::from(*a) == *b,
            _ => false,
        }
    }

}

impl std::fmt::Debug for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_display())
    }
}

/// 可跨线程传递的拥有型值快照。
#[derive(Clone, Debug)]
pub enum SendValue {
    Unit,
    Int(i64),
    Bool(bool),
    Str(String),
    Bytes(Vec<u8>),
    List(Vec<SendValue>),
    Map(BTreeMap<String, SendValue>),
}

impl Value {
    pub fn to_send(&self) -> SendValue {
        match self {
            Value::Unit => SendValue::Unit,
            Value::Int(i) => SendValue::Int(*i),
            Value::Bool(b) => SendValue::Bool(*b),
            Value::Str(s) => SendValue::Str(s.clone()),
            Value::Bytes(b) => SendValue::Bytes(crate::arena::with_bytes(*b, |v| v.clone())),
            Value::List(l) => SendValue::List(crate::arena::with_list(*l, |v| v.iter().map(|x| x.to_send()).collect())),
            Value::Map(m) => SendValue::Map(
                crate::arena::with_map(*m, |v| v.iter().map(|(k, x)| (k.clone(), x.to_send())).collect()),
            ),
        }
    }
}

impl SendValue {
    pub fn into_value(self) -> Value {
        match self {
            SendValue::Unit => Value::Unit,
            SendValue::Int(i) => Value::Int(i),
            SendValue::Bool(b) => Value::Bool(b),
            SendValue::Str(s) => Value::str(s),
            SendValue::Bytes(b) => Value::bytes(b),
            SendValue::List(l) => Value::list(l.into_iter().map(|v| v.into_value()).collect()),
            SendValue::Map(m) => Value::map(
                m.into_iter().map(|(k, v)| (k, v.into_value())).collect(),
            ),
        }
    }
}

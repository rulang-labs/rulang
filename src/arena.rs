//! 容器 arena（P1-2）：把容器负载从 `Rc<RefCell<...>>` 迁到句柄索引。
//!
//! 目前 `bytes` 已接入（`Value::Bytes(u32)`）；`list` / `map` 仍暂用 Rc，
//! 后续按同样方式迁移。arena 以线程本地方式存放，提供 `mark` / `rollback`
//! 供区域栈在循环结束时批量回收。

use std::cell::RefCell;
use std::collections::BTreeMap;

use crate::value::Value;

#[derive(Default)]
pub struct Arena {
    pub bytes: Vec<Vec<u8>>,
    pub lists: Vec<Vec<Value>>,
    pub maps: Vec<BTreeMap<String, Value>>,
}

thread_local! {
    static ARENA: RefCell<Arena> = RefCell::new(Arena::default());
}

pub fn alloc_bytes(b: Vec<u8>) -> u32 {
    ARENA.with(|a| {
        let mut a = a.borrow_mut();
        a.bytes.push(b);
        (a.bytes.len() - 1) as u32
    })
}

pub fn with_bytes<R>(h: u32, f: impl FnOnce(&Vec<u8>) -> R) -> R {
    ARENA.with(|a| {
        let a = a.borrow();
        f(&a.bytes[h as usize])
    })
}

pub fn with_bytes_mut<R>(h: u32, f: impl FnOnce(&mut Vec<u8>) -> R) -> R {
    ARENA.with(|a| {
        let mut a = a.borrow_mut();
        f(&mut a.bytes[h as usize])
    })
}

/// 区域标记：记录当前各类 arena 的长度，用于 `rollback` 回收。
#[derive(Clone, Copy)]
pub struct Mark {
    pub bytes: usize,
    pub lists: usize,
    pub maps: usize,
}

pub fn mark() -> Mark {
    ARENA.with(|a| {
        let a = a.borrow();
        Mark { bytes: a.bytes.len(), lists: a.lists.len(), maps: a.maps.len() }
    })
}

pub fn rollback(m: Mark) {
    ARENA.with(|a| {
        let mut a = a.borrow_mut();
        a.bytes.truncate(m.bytes);
        a.lists.truncate(m.lists);
        a.maps.truncate(m.maps);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_alloc_and_rollback() {
        let m = mark();
        let h = alloc_bytes(b"abc".to_vec());
        assert_eq!(with_bytes(h, |v| v.len()), 3);
        with_bytes_mut(h, |v| v.push(b'd'));
        assert_eq!(with_bytes(h, |v| v.len()), 4);
        rollback(m);
        let h2 = alloc_bytes(b"xy".to_vec());
        assert_eq!(h2, h, "rollback should free slots for reuse");
        assert_eq!(with_bytes(h2, |v| v.clone()), b"xy".to_vec());
    }
}

pub fn alloc_list(items: Vec<Value>) -> u32 {
    ARENA.with(|a| {
        let mut a = a.borrow_mut();
        a.lists.push(items);
        (a.lists.len() - 1) as u32
    })
}

pub fn with_list<R>(h: u32, f: impl FnOnce(&Vec<Value>) -> R) -> R {
    ARENA.with(|a| {
        let a = a.borrow();
        f(&a.lists[h as usize])
    })
}

pub fn with_list_mut<R>(h: u32, f: impl FnOnce(&mut Vec<Value>) -> R) -> R {
    ARENA.with(|a| {
        let mut a = a.borrow_mut();
        f(&mut a.lists[h as usize])
    })
}

pub fn alloc_map(m: BTreeMap<String, Value>) -> u32 {
    ARENA.with(|a| {
        let mut a = a.borrow_mut();
        a.maps.push(m);
        (a.maps.len() - 1) as u32
    })
}

pub fn with_map<R>(h: u32, f: impl FnOnce(&BTreeMap<String, Value>) -> R) -> R {
    ARENA.with(|a| {
        let a = a.borrow();
        f(&a.maps[h as usize])
    })
}

pub fn with_map_mut<R>(h: u32, f: impl FnOnce(&mut BTreeMap<String, Value>) -> R) -> R {
    ARENA.with(|a| {
        let mut a = a.borrow_mut();
        f(&mut a.maps[h as usize])
    })
}

#[cfg(test)]
mod list_map_tests {
    use super::*;

    #[test]
    fn list_map_alloc_and_rollback() {
        let m = mark();
        let l = alloc_list(vec![Value::Int(1)]);
        let mp = alloc_map(BTreeMap::new());
        assert_eq!(with_list(l, |v| v.len()), 1);
        assert_eq!(with_map(mp, |v| v.len()), 0);
        rollback(m);
        let l2 = alloc_list(vec![]);
        assert_eq!(l2, l, "list slots are reused after rollback");
        let mp2 = alloc_map(BTreeMap::new());
        assert_eq!(mp2, mp, "map slots are reused after rollback");
    }
}

/// 当前 arena 的近似占用字节数（bytes 数据 + 容器槽位）。
pub fn used_bytes() -> usize {
    ARENA.with(|a| {
        let a = a.borrow();
        let mut total = 0usize;
        for b in &a.bytes {
            total += b.len();
        }
        for l in &a.lists {
            total += l.len() * 16;
        }
        total += a.maps.len() * 16;
        total
    })
}

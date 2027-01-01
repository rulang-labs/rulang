// std/kernel/sched.ru —— 协作式轮转调度器（纯 rulang，可在 VM 中单测）
//
// 状态布局：[cursor, tasks]；tasks 中每项是任务状态：0 就绪 / 1 完成。
// 调度只维护任务表与轮转指针，真正切换上下文由内核的上下文切换汇编完成。
use std::io;

/// 建立空的任务表。
fn sched_init() -> list {
    let state = [];
    push(state, 0);
    let tasks = [];
    push(state, tasks);
    return state;
}

/// 新建一个就绪任务，返回任务号。
fn sched_spawn(state: list) -> int {
    let tasks = get(state, 1);
    push(tasks, 0);
    return len(tasks) - 1;
}

/// 就绪任务数。
fn sched_ready(state: list) -> int {
    let tasks = get(state, 1);
    var count = 0;
    var i = 0;
    while i < len(tasks) {
        if int(get(tasks, i)) == 0 {
            count = count + 1;
        }
        i = i + 1;
    }
    return count;
}

/// 轮转选择下一个就绪任务并推进指针；没有就绪任务时返回 -1。
fn sched_pick(state: list) -> int {
    let tasks = get(state, 1);
    let n = len(tasks);
    if n == 0 {
        return -1;
    }
    var cursor = int(get(state, 0));
    var tries = 0;
    while tries < n {
        let id = cursor % n;
        if int(get(tasks, id)) == 0 {
            set(state, 0, (id + 1) % n);
            return id;
        }
        cursor = cursor + 1;
        tries = tries + 1;
    }
    return -1;
}

/// 标记任务完成；任务号非法或已经完成返回 false。
fn sched_finish(state: list, id: int) -> bool {
    let tasks = get(state, 1);
    if id < 0 || id >= len(tasks) {
        return false;
    }
    if int(get(tasks, id)) != 0 {
        return false;
    }
    set(tasks, id, 1);
    return true;
}

// ---- 测试 ----

#[test]
fn sched_round_robin_and_finish() {
    needs { std::io }
    let s = sched_init();
    let a = sched_spawn(s);
    let b = sched_spawn(s);
    let c = sched_spawn(s);
    assert(a == 0);
    assert(b == 1);
    assert(c == 2);
    assert(sched_ready(s) == 3);
    assert(sched_pick(s) == a);
    assert(sched_pick(s) == b);
    assert(sched_pick(s) == c);
    assert(sched_pick(s) == a);
    // 完成 b 后轮转跳过它：指针此时在 1，先看 b（已完成）再看 c。
    assert(sched_finish(s, b));
    assert(!sched_finish(s, b));
    assert(!sched_finish(s, 9));
    assert(sched_ready(s) == 2);
    assert(sched_pick(s) == c);
    assert(sched_pick(s) == a);
    // 全部完成后返回 -1。
    assert(sched_finish(s, a));
    assert(sched_finish(s, c));
    assert(sched_ready(s) == 0);
    assert(sched_pick(s) == -1);
}

#[test]
fn sched_empty_and_single() {
    needs { std::io }
    let s = sched_init();
    assert(sched_ready(s) == 0);
    assert(sched_pick(s) == -1);
    let only = sched_spawn(s);
    assert(sched_pick(s) == only);
    assert(sched_pick(s) == only);
    assert(sched_finish(s, only));
    assert(sched_pick(s) == -1);
}

fn main() {
    needs { std::io }
    println("std::kernel::sched: run `ruc test std/kernel/sched.ru`");
}

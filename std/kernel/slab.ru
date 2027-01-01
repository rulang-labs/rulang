// std/kernel/slab.ru —— 内核 slab（定长块）分配器
// 在物理帧/bump 堆之上管理同一大小的块：空闲块用列表当空闲表，分配/释放均为 O(1)。
// 纯 rulang 实现，可在 VM 中单测，也可直接编进裸机内核。
use std::io;

// ---- 定长块 slab ----

/// 初始化一个块大小为 block_size、共 block_count 块的 slab 分配器。
/// 状态布局：[block_size, block_count, 空闲块号列表]。
fn slab_init(block_size: int, block_count: int) -> list {
    let free = [];
    var i = 0;
    while i < block_count {
        push(free, i);
        i = i + 1;
    }
    let state = [];
    push(state, block_size);
    push(state, block_count);
    push(state, free);
    return state;
}

/// 分配一块，返回相对 slab 起点的偏移（块号 * block_size）；无空闲块返回 -1。
fn slab_alloc(state: list) -> int {
    let free = get(state, 2);
    if len(free) == 0 {
        return -1;
    }
    let block = int(pop(free));
    return block * int(get(state, 0));
}

/// 释放偏移 offset 处的块；非法偏移、越界或重复释放返回 false。
fn slab_free(state: list, offset: int) -> bool {
    let block_size = int(get(state, 0));
    if offset < 0 || offset % block_size != 0 {
        return false;
    }
    let block = offset / block_size;
    if block >= int(get(state, 1)) {
        return false;
    }
    let free = get(state, 2);
    var i = 0;
    while i < len(free) {
        if int(get(free, i)) == block {
            return false;
        }
        i = i + 1;
    }
    push(free, block);
    return true;
}

/// 已分配的块数。
fn slab_used(state: list) -> int {
    return int(get(state, 1)) - len(get(state, 2));
}

/// 把申请字节数归入空闲块档位（16/32/64/128/256），超过上限返回 -1。
fn slab_class_for(n: int) -> int {
    if n <= 16 { return 16; }
    if n <= 32 { return 32; }
    if n <= 64 { return 64; }
    if n <= 128 { return 128; }
    if n <= 256 { return 256; }
    return -1;
}

// ---- 测试 ----

#[test]
fn slab_alloc_free_cycle() {
    needs { std::io }
    let s = slab_init(32, 4);
    assert(slab_used(s) == 0);
    // 空闲表按栈弹出：先拿到 3 号块。
    assert(slab_alloc(s) == 96);
    assert(slab_alloc(s) == 64);
    assert(slab_used(s) == 2);
    assert(slab_free(s, 96));
    assert(!slab_free(s, 96));
    assert(slab_used(s) == 1);
    assert(slab_alloc(s) == 96);
    // 非对齐偏移与越界偏移都被拒绝。
    assert(!slab_free(s, 33));
    assert(!slab_free(s, 4096));
    // 用尽后返回 -1。
    assert(slab_alloc(s) == 32);
    assert(slab_alloc(s) == 0);
    assert(slab_used(s) == 4);
    assert(slab_alloc(s) == -1);
    assert(slab_free(s, 0));
    assert(slab_alloc(s) == 0);
}

#[test]
fn slab_size_classes() {
    needs { std::io }
    assert(slab_class_for(1) == 16);
    assert(slab_class_for(16) == 16);
    assert(slab_class_for(17) == 32);
    assert(slab_class_for(64) == 64);
    assert(slab_class_for(200) == 256);
    assert(slab_class_for(257) == -1);
    let small = slab_init(slab_class_for(12), 2);
    // 16 字节档的空闲表为 [0, 1]，先弹出 1 号块 => 偏移 16。
    assert(slab_alloc(small) == 16);
    assert(slab_alloc(small) == 0);
    assert(slab_alloc(small) == -1);
}

fn main() {
    needs { std::io }
    println("std::kernel::slab: run `ruc test std/kernel/slab.ru`");
}

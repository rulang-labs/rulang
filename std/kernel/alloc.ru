// std/kernel/alloc.ru —— 内核内存分配原语（物理帧位图 + bump 内核堆）
// 纯 rulang 实现，可在 VM 中单测，也可直接编进裸机内核。
//
// 约定：每个位图字表示 32 个物理帧，物理帧固定 4 KiB，内核堆按 8 字节对齐。
use std::io;

// ---- 物理帧分配器 ----

/// 建立 total_frames 个物理帧的位图（初始全空闲）。
fn frame_init(total_frames: int) -> list {
    let words = (total_frames + 32 - 1) / 32;
    let bitmap = [];
    var i = 0;
    while i < words {
        push(bitmap, 0);
        i = i + 1;
    }
    return bitmap;
}

/// 读取第 index 帧的占用位（0 空闲 / 1 已占用）。
fn frame_bit_get(bitmap: list, index: int) -> int {
    let word = int(get(bitmap, index / 32));
    let bit = index % 32;
    var unit = 1;
    var i = 0;
    while i < bit {
        unit = unit * 2;
        i = i + 1;
    }
    return (word / unit) % 2;
}

/// 改写第 index 帧的占用位。
fn frame_bit_set(bitmap: list, index: int, value: int) -> unit {
    let slot = index / 32;
    let word = int(get(bitmap, slot));
    let bit = index % 32;
    var unit = 1;
    var i = 0;
    while i < bit {
        unit = unit * 2;
        i = i + 1;
    }
    if value == 1 {
        if (word / unit) % 2 == 0 {
            set(bitmap, slot, word + unit);
        }
    } else {
        if (word / unit) % 2 == 1 {
            set(bitmap, slot, word - unit);
        }
    }
}

/// 分配一个物理帧，返回帧号；没有空闲帧时返回 -1。
fn frame_alloc(bitmap: list, total_frames: int) -> int {
    var i = 0;
    while i < total_frames {
        if frame_bit_get(bitmap, i) == 0 {
            frame_bit_set(bitmap, i, 1);
            return i;
        }
        i = i + 1;
    }
    return -1;
}

/// 释放一个物理帧；原本就空闲时返回 false。
fn frame_free(bitmap: list, index: int) -> bool {
    if frame_bit_get(bitmap, index) == 0 {
        return false;
    }
    frame_bit_set(bitmap, index, 0);
    return true;
}

/// 已占用的物理帧数量。
fn frame_used(bitmap: list, total_frames: int) -> int {
    var count = 0;
    var i = 0;
    while i < total_frames {
        if frame_bit_get(bitmap, i) == 1 {
            count = count + 1;
        }
        i = i + 1;
    }
    return count;
}

// ---- bump 内核堆 ----

/// 初始化容量为 size 字节的 bump 堆，返回 [cursor, capacity] 状态。
fn heap_init(size: int) -> list {
    let state = [];
    push(state, 0);
    push(state, size);
    return state;
}

/// 分配 n 字节（按 8 字节对齐），返回相对堆起点的偏移；空间不足返回 -1。
fn heap_alloc(state: list, n: int) -> int {
    let cursor = int(get(state, 0));
    let size = int(get(state, 1));
    let padded = ((n + 8 - 1) / 8) * 8;
    if cursor + padded > size {
        return -1;
    }
    set(state, 0, cursor + padded);
    return cursor;
}

/// 当前已使用的堆字节数。
fn heap_used(state: list) -> int {
    return int(get(state, 0));
}

/// 重置堆：一次性释放全部（bump 分配器不回收单个块）。
fn heap_reset(state: list) -> bool {
    set(state, 0, 0);
    return true;
}

// ---- 测试 ----

#[test]
fn frame_allocator_bitmap() {
    needs { std::io }
    let bm = frame_init(130);
    assert(len(bm) == 5);
    var i = 0;
    while i < 130 {
        assert(frame_alloc(bm, 130) == i);
        i = i + 1;
    }
    assert(frame_alloc(bm, 130) == -1);
    assert(frame_used(bm, 130) == 130);
    assert(frame_free(bm, 129));
    assert(frame_used(bm, 130) == 129);
    assert(!frame_free(bm, 129));
    assert(frame_alloc(bm, 130) == 129);
    // 跨位图字边界：第 32 帧落在第二个位图字。
    assert(frame_bit_get(bm, 32) == 1);
    assert(frame_bit_get(bm, 128) == 1);
}

#[test]
fn bump_heap_aligned_alloc() {
    needs { std::io }
    let state = heap_init(1024);
    assert(heap_used(state) == 0);
    assert(heap_alloc(state, 3) == 0);
    assert(heap_used(state) == 8);
    assert(heap_alloc(state, 8) == 8);
    assert(heap_used(state) == 16);
    assert(heap_alloc(state, 2000) == -1);
    assert(heap_used(state) == 16);
    assert(heap_reset(state));
    assert(heap_used(state) == 0);
    assert(heap_alloc(state, 1024) == 0);
    assert(heap_alloc(state, 1) == -1);
}

fn main() {
    needs { std::io }
    println("std::kernel::alloc: run `ruc test std/kernel/alloc.ru`");
}

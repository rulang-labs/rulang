// std/kernel/mmu.ru —— AArch64 风格页表与地址空间映射（纯 rulang）
//
// 4 KiB 粒度、三级结构：L1 覆盖 1 GiB 块、L2 覆盖 2 MiB 块、L3 覆盖 4 KiB 页。
// 页表项取值：
//   * int 描述符（低两位 01 表示块、11 表示页，bit 10 为 AF 访问标志）
//   * list 子表（真实内核里对应下一级页表的物理帧地址）
//   * 0 未映射
// 该模块只维护页表树与地址翻译，可在 VM 中单测；真正写 TTBR/开启 MMU 由内核启动代码完成。
use std::io;

/// 新建一张 512 项的空页表。
fn mmu_table_new() -> list {
    let table = [];
    var i = 0;
    while i < 512 {
        push(table, 0);
        i = i + 1;
    }
    return table;
}

/// 1 GiB 块所在 L1 索引。
fn mmu_l1_index(addr: int) -> int {
    return (addr / 1073741824) % 512;
}

/// 2 MiB 块/下一级页表所在 L2 索引。
fn mmu_l2_index(addr: int) -> int {
    return (addr / 2097152) % 512;
}

/// 4 KiB 页所在 L3 索引。
fn mmu_l3_index(addr: int) -> int {
    return (addr / 4096) % 512;
}

/// 块描述符标志：有效块（低两位 01）+ AF（bit 10）。
fn mmu_block_flags() -> int {
    return 1 + 1024;
}

/// 页描述符标志：有效页（低两位 11）+ AF（bit 10）。
fn mmu_page_flags() -> int {
    return 3 + 1024;
}

/// 取（必要时创建）指定索引处的下一级页表。
fn mmu_child(table: list, index: int) -> list {
    let entry = get(table, index);
    if type_of(entry) == "list" {
        return entry;
    }
    let child = mmu_table_new();
    set(table, index, child);
    return child;
}

/// 建立映射：size 只接受 4096 / 2097152 / 1073741824；地址未对齐或档位不支持返回 false。
fn mmu_map(root: list, addr: int, phys: int, size: int) -> bool {
    if size != 4096 && size != 2097152 && size != 1073741824 {
        return false;
    }
    if addr < 0 || phys < 0 {
        return false;
    }
    if addr % size != 0 || phys % size != 0 {
        return false;
    }
    if size == 1073741824 {
        set(root, mmu_l1_index(addr), phys + mmu_block_flags());
        return true;
    }
    let l2 = mmu_child(root, mmu_l1_index(addr));
    if size == 2097152 {
        set(l2, mmu_l2_index(addr), phys + mmu_block_flags());
        return true;
    }
    let l3 = mmu_child(l2, mmu_l2_index(addr));
    set(l3, mmu_l3_index(addr), phys + mmu_page_flags());
    return true;
}

/// 查找 addr 对应的最末级描述符；未映射（或只有更粗粒度的块）返回 0/-1 语义的原始描述符。
fn mmu_lookup(root: list, addr: int) -> int {
    let l1 = get(root, mmu_l1_index(addr));
    if type_of(l1) != "list" {
        return int(l1);
    }
    let l2 = get(l1, mmu_l2_index(addr));
    if type_of(l2) != "list" {
        return int(l2);
    }
    return int(get(l2, mmu_l3_index(addr)));
}

/// 解除 addr 所在映射；原本未映射返回 false。
fn mmu_unmap(root: list, addr: int) -> bool {
    let l1_index = mmu_l1_index(addr);
    let l1 = get(root, l1_index);
    if type_of(l1) != "list" {
        if int(l1) == 0 {
            return false;
        }
        set(root, l1_index, 0);
        return true;
    }
    let l2_index = mmu_l2_index(addr);
    let l2 = get(l1, l2_index);
    if type_of(l2) != "list" {
        if int(l2) == 0 {
            return false;
        }
        set(l1, l2_index, 0);
        return true;
    }
    let l3_index = mmu_l3_index(addr);
    if int(get(l2, l3_index)) == 0 {
        return false;
    }
    set(l2, l3_index, 0);
    return true;
}

/// 地址翻译：返回物理地址；未映射返回 -1。
fn mmu_translate(root: list, addr: int) -> int {
    let l1 = get(root, mmu_l1_index(addr));
    if type_of(l1) != "list" {
        if int(l1) == 0 {
            return -1;
        }
        let desc = int(l1);
        return desc - desc % 1073741824 + addr % 1073741824;
    }
    let l2 = get(l1, mmu_l2_index(addr));
    if type_of(l2) != "list" {
        if int(l2) == 0 {
            return -1;
        }
        let desc = int(l2);
        return desc - desc % 2097152 + addr % 2097152;
    }
    let l3 = int(get(l2, mmu_l3_index(addr)));
    if l3 == 0 {
        return -1;
    }
    return l3 - l3 % 4096 + addr % 4096;
}

// ---- 测试 ----

#[test]
fn mmu_maps_4k_pages() {
    needs { std::io }
    let root = mmu_table_new();
    assert(len(root) == 512);
    assert(mmu_lookup(root, 0x40000000) == 0);
    assert(mmu_translate(root, 0x40000000) == -1);

    assert(mmu_map(root, 0x40000000, 0x41000000, 4096));
    assert(mmu_lookup(root, 0x40000000) == 0x41000000 + 1027);
    assert(mmu_translate(root, 0x40000000) == 0x41000000);
    assert(mmu_translate(root, 0x40000123) == 0x41000123);
    // 同一 L3 内的相邻页互不影响。
    assert(mmu_translate(root, 0x40001000) == -1);
    assert(mmu_map(root, 0x40001000, 0x41001000, 4096));
    assert(mmu_translate(root, 0x40001fff) == 0x41001fff);

    // 非对齐地址与不支持的档位被拒绝。
    assert(!mmu_map(root, 0x40000300, 0x41000300, 4096));
    assert(!mmu_map(root, 0x40000000, 0x41000000, 8192));

    // 解除映射后翻译失败，重复解除返回 false。
    assert(mmu_unmap(root, 0x40000000));
    assert(mmu_translate(root, 0x40000000) == -1);
    assert(mmu_translate(root, 0x40000123) == -1);
    assert(!mmu_unmap(root, 0x40000000));
    assert(mmu_translate(root, 0x40001000) == 0x41001000);
}

#[test]
fn mmu_maps_blocks_and_giant_pages() {
    needs { std::io }
    let root = mmu_table_new();
    // 2 MiB 块：块内任意地址都可翻译，且只需一次查找。
    assert(mmu_map(root, 0x00000000, 0x40000000, 2097152));
    assert(mmu_lookup(root, 0x00123456) == 0x40000000 + 1025);
    assert(mmu_translate(root, 0x00123456) == 0x40123456);
    assert(mmu_translate(root, 0x00200000) == -1);

    // 1 GiB 块：覆盖另一个 L1 槽位。
    assert(mmu_map(root, 0x80000000, 0x80000000, 1073741824));
    assert(mmu_lookup(root, 0x80000000) == 0x80000000 + 1025);
    assert(mmu_translate(root, 0x9fffffff) == 0x9fffffff);
    // 1 GiB 块与先前的 2 MiB 块互不干扰。
    assert(mmu_translate(root, 0x00100000) == 0x40100000);

    // 解除 2 MiB 块后同 L1 槽位下的翻译失败。
    assert(mmu_unmap(root, 0x00000000));
    assert(mmu_translate(root, 0x00100000) == -1);
    assert(mmu_translate(root, 0x80000000) == 0x80000000);
    // 1 GiB 块要求 1 GiB 对齐。
    assert(!mmu_map(root, 0x50000000, 0x50000000, 1073741824));
}

fn main() {
    needs { std::io }
    println("std::kernel::mmu: run `ruc test std/kernel/mmu.ru`");
}

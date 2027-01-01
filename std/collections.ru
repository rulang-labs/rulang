// std/collections.ru —— 用 rulang 自身编写的高层集合工具
// 这些函数不依赖任何第三方库，可直接被 AI 作为写法范本学习。
use std::assert;

/// 线性查找：返回下标，未找到返回 -1
pub fn find(xs: list, target: any) -> int {
    var i = 0;
    while i < len(xs) {
        if get(xs, i) == target { return i; }
        i = i + 1;
    }
    return -1;
}

/// 归并排序（返回新列表，不修改入参）
pub fn merge(left: list, right: list) -> list {
    let out = [];
    var i = 0;
    var j = 0;
    while i < len(left) && j < len(right) {
        if get(left, i) <= get(right, j) {
            push(out, get(left, i));
            i = i + 1;
        } else {
            push(out, get(right, j));
            j = j + 1;
        }
    }
    while i < len(left) {
        push(out, get(left, i));
        i = i + 1;
    }
    while j < len(right) {
        push(out, get(right, j));
        j = j + 1;
    }
    return out;
}

/// 分治排序（稳定、确定性）
pub fn sort(xs: list) -> list {
    let n = len(xs);
    if n <= 1 { return xs; }
    let mid = n / 2;
    return merge(sort(slice(xs, 0, mid)), sort(slice(xs, mid, n)));
}

/// 去重并保持首次出现顺序
pub fn unique(xs: list) -> list {
    let out = [];
    var i = 0;
    while i < len(xs) {
        let v = get(xs, i);
        if find(out, v) < 0 { push(out, v); }
        i = i + 1;
    }
    return out;
}

/// 在升序列表中查找第一个大于或等于目标的位置，未找到时返回列表长度
pub fn lower_bound(xs: list, target: any) -> int {
    var left = 0;
    var right = len(xs);
    while left < right {
        let mid = left + (right - left) / 2;
        if get(xs, mid) < target {
            left = mid + 1;
        } else {
            right = mid;
        }
    }
    return left;
}

/// 在升序列表中查找第一个大于目标的位置，未找到时返回列表长度
pub fn upper_bound(xs: list, target: any) -> int {
    var left = 0;
    var right = len(xs);
    while left < right {
        let mid = left + (right - left) / 2;
        if get(xs, mid) <= target {
            left = mid + 1;
        } else {
            right = mid;
        }
    }
    return left;
}

/// 在升序列表中返回目标出现的次数
pub fn count_sorted(xs: list, target: any) -> int {
    return upper_bound(xs, target) - lower_bound(xs, target);
}

/// 合并相邻的相同元素，返回新列表，适用于已排序的列表
pub fn unique_sorted(xs: list) -> list {
    let out = [];
    for v in xs {
        if len(out) == 0 || get(out, len(out) - 1) != v {
            push(out, v);
        }
    }
    return out;
}

/// 返回元素顺序颠倒的新列表
pub fn reverse(xs: list) -> list {
    let out = [];
    var i = len(xs);
    while i > 0 {
        i = i - 1;
        push(out, get(xs, i));
    }
    return out;
}

/// 按指定大小分组，最后一组可以较短，大小必须为正数
pub fn chunk(xs: list, size: int) -> list {
    assert::that(size > 0);
    let out = [];
    var i = 0;
    while i < len(xs) {
        var end = len(xs);
        if size < end - i { end = i + size; }
        push(out, slice(xs, i, end));
        i = end;
    }
    return out;
}

#[test]
fn test_sort_and_unique() {
    let input = [5, 2, 9, 2, 1, 5];
    assert::eq(sort(input), [1, 2, 2, 5, 5, 9]);
    assert::eq(unique(sort(input)), [1, 2, 5, 9]);
    assert::eq(find(input, 9), 2);
    assert::eq(find(input, 42), -1);
}

#[test]
fn test_sorted_search() {
    let xs = [1, 2, 2, 2, 5];
    assert::eq(lower_bound(xs, 2), 1);
    assert::eq(upper_bound(xs, 2), 4);
    assert::eq(count_sorted(xs, 2), 3);
    assert::eq(count_sorted(xs, 3), 0);
    assert::eq(lower_bound(xs, 0), 0);
    assert::eq(upper_bound(xs, 9), 5);
    assert::eq(lower_bound([], 1), 0);
    assert::eq(upper_bound([], 1), 0);
    assert::eq(unique_sorted(xs), [1, 2, 5]);
    assert::eq(unique_sorted([]), []);
    assert::eq(xs, [1, 2, 2, 2, 5]);
}

#[test]
fn test_reverse_and_chunk() {
    let xs = [1, 2, 3, 4, 5];
    assert::eq(reverse(xs), [5, 4, 3, 2, 1]);
    assert::eq(reverse([]), []);
    assert::eq(chunk(xs, 2), [[1, 2], [3, 4], [5]]);
    assert::eq(chunk(xs, 9), [[1, 2, 3, 4, 5]]);
    assert::eq(chunk([], 2), []);
    assert::eq(xs, [1, 2, 3, 4, 5]);
}

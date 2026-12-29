// algo.ru —— 容器、循环、递归与内置断言
use std::io;
use std::assert;

/// 快速排序（函数级独立编译单元示例）
fn quicksort(arr: list, lo: int, hi: int) -> unit {
    if lo >= hi { return; }
    let 基准 = get(arr, hi);
    var i = lo;
    var j = lo;
    while j < hi {
        if get(arr, j) < 基准 {
            let 临时 = get(arr, i);
            set(arr, i, get(arr, j));
            set(arr, j, 临时);
            i = i + 1;
        }
        j = j + 1;
    }
    let 临时 = get(arr, i);
    set(arr, i, get(arr, hi));
    set(arr, hi, 临时);
    quicksort(arr, lo, i - 1);
    quicksort(arr, i + 1, hi);
}

fn main() {
    needs { std::io }
    var 数组 = [9, 3, 7, 1, 8, 2, 5, 4, 6];
    quicksort(数组, 0, len(数组) - 1);
    println("排序结果 = " + str(数组));

    // 映射与键的确定性顺序
    let 表 = {"乙": 2, "甲": 1, "丙": 3};
    println("映射 = " + str(表));
    println("键 = " + str(keys(表)));

    // 短路逻辑
    if 1 < 2 && 3 < 4 {
        println("短路与成立");
    }
    if false || true {
        println("短路或成立");
    }
}

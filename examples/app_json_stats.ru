// app_json_stats.ru —— JSON 解析与统计示例应用
use std::io;
use std::json;

fn total(nums: list) -> int {
    var sum = 0;
    for n in nums { sum = sum + n; }
    return sum;
}

#[test]
fn json_total() {
    let xs = json::parse("[1, 2, 3, 4]");
    assert(total(xs) == 10);
}

fn main() {
    needs { std::io, std::json }
    let xs = json::parse("[1, 2, 3, 4]");
    println("sum = " + str(total(xs)));
}

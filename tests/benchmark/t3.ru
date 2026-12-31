// 基准 t3：列表求和
use std::io;

fn main() {
    needs { std::io }
    let xs = [1, 2, 3, 4];
    var sum = 0;
    for x in xs {
        sum = sum + x;
    }
    println(str(sum));
}

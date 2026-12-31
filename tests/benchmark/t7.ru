// 基准 t7：result 除零
use std::io;
use std::result;

fn div(a: int, b: int) -> result {
    if b == 0 {
        return result::err(-1);
    }
    return result::ok(a / b);
}

fn main() {
    needs { std::io }
    println(str(result::unwrap(div(9, 3))));
}

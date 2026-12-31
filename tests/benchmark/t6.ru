// 基准 t6：option 与 ?
use std::io;
use std::option;

fn pick(xs: list) -> option {
    var o = option::none();
    if len(xs) > 0 {
        o = option::some(xs[0]);
    }
    let v = o?;
    return option::some(v);
}

fn main() {
    needs { std::io }
    println(str(option::unwrap(pick([7]))));
}

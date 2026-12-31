// 基准 t4：字符串 split / join
use std::io;

fn main() {
    needs { std::io }
    let parts = split("a,b,c", ",");
    println(join(parts, "|"));
}

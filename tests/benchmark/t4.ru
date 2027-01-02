// 基准 t4：字符串 split / join
use std::io;

#[needs(io)]
fn main() {
    let parts = split("a,b,c", ",");
    println(join(parts, "|"));
}

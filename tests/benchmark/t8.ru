// 基准 t8：json parse / stringify
use std::io;
use std::json;

fn main() {
    needs { std::io, std::json }
    let v = json::parse("[1, 2, 3]");
    println(str(len(v)) + " " + json::stringify(v));
}

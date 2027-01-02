// 基准 t8：json parse / stringify
use std::io;
use std::json;

#[needs(io, json)]
fn main() {
    let v = json::parse("[1, 2, 3]");
    println(str(len(v)) + " " + json::stringify(v));
}

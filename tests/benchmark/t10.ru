// 基准 t10：文件写入再读回（needs std::fs）
use std::io;
use std::fs;

#[needs(io, fs)]
fn main() {
    let p = ".ruc/test/bench_t10.txt";
    fs::write_file(p, "ok");
    println(fs::read_file(p));
}

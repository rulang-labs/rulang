// 基准 t10：文件写入再读回（needs std::fs）
use std::io;
use std::fs;

fn main() {
    needs { std::io, std::fs }
    let p = ".ruc/test/bench_t10.txt";
    fs::write_file(p, "ok");
    println(fs::read_file(p));
}

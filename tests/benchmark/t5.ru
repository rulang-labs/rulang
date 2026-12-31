// 基准 t5：map 统计词频（按键有序输出）
use std::io;

fn main() {
    needs { std::io }
    let m = {};
    for w in split("a b a", " ") {
        if has(m, w) {
            set(m, w, int(get(m, w)) + 1);
        } else {
            set(m, w, 1);
        }
    }
    var out = "";
    for k in keys(m) {
        if len(out) > 0 {
            out = out + " ";
        }
        out = out + k + "=" + str(get(m, k));
    }
    println(out);
}

// Linux 原生环境变量与 UTC 时间示例。
fn main() {
    needs { std::env, std::time }
    env_set("RULANG_NATIVE_TEST_KEY", "值😀");
    println(env_get("RULANG_NATIVE_TEST_KEY"));
    println(get(std::env::all(), "RULANG_NATIVE_TEST_KEY"));
    println(format_utc(0));
    println(format_utc(-1));
    println(len(cwd()) > 0);
    let start = now_ms();
    sleep_ms(2);
    println(now_ms() >= start);
    println(now_sec() >= 0);
}


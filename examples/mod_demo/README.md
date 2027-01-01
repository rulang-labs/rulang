# mod_demo —— 多文件模块示例

演示 rulang 的 `mod` / `use` / `pub` / `as` 别名：

- `math.ru`：`pub fn add(...)`、`factorial(...)`；私有函数 `double` 只在模块内可见。
- `strings.ru`：`pub fn shout(...)`、`wrap(...)`。
- `main.ru`：`mod math; mod strings;` 之后可用 `math::add(...)`，也可 `use math::add;` 单符号导入，
  或 `use math::factorial as fact;` 起别名。

运行：

```bash
ruc run examples/mod_demo/main.ru
ruc test examples/mod_demo/main.ru
```

注意：`mod` 展开目前只在 Stage 0（Rust 版 `ruc`）实现；rulang 版编译器（Stage 1 / native_compiler）
尚未实现 `expand_modules`（见 `docs/模块系统设计.md`）。

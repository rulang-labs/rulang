// strings.ru —— 第二个模块：演示 use 单符号导入与 as 别名。

pub fn shout(s: str) -> str {
    return std::str::upper(s) + "!";
}

pub fn wrap(s: str) -> str {
    return "[" + s + "]";
}

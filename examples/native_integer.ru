// Linux x86-64 自托管原生后端的整数示例。
var call_count = 0;
let prefix = "调用次数 = ";

fn factorial(n: int) -> int {
    call_count = call_count + 1;
    if n <= 1 { return 1; }
    return n * factorial(n - 1);
}

fn sum_values(n: int) -> int {
    var sum = 0;
    var i = 0;
    while i <= n {
        sum = sum + i;
        i = i + 1;
    }
    return sum;
}

fn concat(left: str, right: str) -> str {
    return left + right;
}

fn append_and_count(xs: list, n: int) -> int {
    push(xs, n);
    return len(xs);
}

fn condition(n: int) -> bool {
    return n > 0;
}

fn main() {
    println("Linux native integer example");
    let label = "阶乘 = ";
    println(label + str(factorial(6)));
    println(42 + " 后缀");
    println("prefix " + 42);
    println(true);
    println("boolean " + false);
    println(len("你好，rulang！"));
    if "甲" < "乙" { println("string comparison works"); }
    if "相同" == "相同" { println("string equality works"); }
    let sequence = [1, 2];
    let alias = sequence;
    var i = 3;
    while i < 15 {
        push(sequence, i);
        i = i + 1;
    }
    set(alias, 0, 99);
    sequence[1] = 77;
    println(len(sequence));
    println(get(alias, 0));
    println(sequence[1]);
    println(pop(sequence));
    println(concat("函数", "字符串"));
    println(append_and_count(sequence, 100));
    println(condition(1));
    let name_list = ["甲", "乙"];
    push(name_list, "丙");
    println(name_list[1]);
    println(pop(name_list));
    let empty_name_list = [];
    let name_list_alias = empty_name_list;
    push(name_list_alias, "丁");
    println(empty_name_list[0]);
    let nested = [[1, 2], [3, 4]];
    println(get(nested, 1)[0]);
    let table = {"乙": 2, "甲": 1};
    let table_alias = table;
    set(table, "丙", 3);
    table_alias["甲"] = 9;
    println(get(table, "甲"));
    println(len(table));
    println(has(table, "无"));
    println(table["丙"]);
    let table_key = keys(table);
    println(table_key[0]);
    println(table_key[1]);
    println(table_key[2]);
    println(len(keys({})));
    let empty_table = {};
    set(empty_table, "键", "值");
    println(empty_table["键"]);
    let range = -2..4;
    var range_sum = 0;
    for value in range { range_sum = range_sum + value; }
    println(range_sum);
    println(len(5..5));
    let original_bytes = bytes_of("你好");
    let byte_alias = original_bytes;
    println(len(original_bytes));
    println(original_bytes[0]);
    original_bytes[0] = 65;
    push(byte_alias, 255);
    println(get(original_bytes, 0));
    println(get(original_bytes, 6));
    set(original_bytes, 1, 42);
    println(byte_alias[1]);
    let segment = slice(original_bytes, 1, 4);
    println(len(segment));
    println(segment[0]);
    println(len(slice(original_bytes, -2, 99)));
    println(len(slice(original_bytes, 5, 2)));
    let merge = std::bytes::concat(segment, bytes_of("A"));
    println(len(merge));
    println(merge[3]);
    let merge_lists = std::core::concat([1, 2], [3]);
    println(merge_lists[2]);
    println(text_of(bytes_of("你好，世界")));
    let invalid_bytes = bytes_of("");
    push(invalid_bytes, 225);
    push(invalid_bytes, 128);
    push(invalid_bytes, 65);
    push(invalid_bytes, 237);
    push(invalid_bytes, 160);
    push(invalid_bytes, 128);
    push(invalid_bytes, 240);
    push(invalid_bytes, 144);
    println(text_of(invalid_bytes));
    println(slice("甲a😀乙", 1, 3));
    println(slice("甲a😀乙", -1, 99));
    println(slice("甲a😀乙", 8, 10));
    println(slice("甲a😀乙", 3, 1));
    println(slice("甲a😀乙", 2, -1));
    println(find("甲a😀乙", "😀"));
    println(find("甲a😀乙", "无"));
    println(find("abc", ""));
    println(starts_with("甲乙甲", "甲"));
    println(ends_with("甲乙甲", "甲"));
    println(ends_with("甲乙甲", "乙"));
    println(contains("甲乙甲", "乙"));
    println(contains("", ""));
    let character = chars("甲a😀乙");
    println(len(character));
    println(character[2]);
    println(len(chars("")));
    println(ord("甲乙"));
    println(ord("😀"));
    println(chr(65) + chr(233) + chr(30002) + chr(128512));
    println(ord(chr(1114111)));
    println("[" + trim("　\t甲 😀乙 \n") + "]");
    println("[" + trim(" 　\r\n") + "]");
    println("[" + trim("") + "]");
    println(join(split("甲::乙::::丙::", "::"), "|"));
    println(join(split("甲😀乙", ""), "-"));
    println(join(split("", ","), "|"));
    let record = {"名": "甲", "数": 7, "启用": true};
    println(get(record, "名"));
    println(record["数"]);
    set(record, "数", 8);
    println(record["数"]);
    let tuple = ["乙", 12, false];
    println(tuple[0]);
    println(tuple[1]);
    println(tuple[2]);
    let argument = args();
    println(len(argument));
    if len(argument) > 0 { println(argument[0]); }
    println(factorial(6));
    println(sum_values(10));
    println(-12345);
    println(17 / 3);
    println(17 % 3);
    println(prefix + call_count);
}

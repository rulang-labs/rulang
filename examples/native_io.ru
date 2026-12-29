// Linux 原生文件操作示例，参数依次为输入文件和输出文件。
fn main() {
    needs { std::io, std::fs }
    let argument = args();
    if len(argument) != 2 {
        println("provide an input file and an output file");
        return;
    }
    let content = std::fs::read_bytes(argument[0]);
    write_bytes(argument[1], content);
    println(len(std::fs::read_bytes(argument[1])));
    let text = read_file(argument[0]);
    write_file(argument[1], text + "追加");
    println(read_file(argument[1]));
    let directory = argument[1] + ".目录/子目录";
    mkdir(directory);
    let item = directory + "/甲.txt";
    write_file(item, "A");
    append_file(item, "B");
    println(join(list_dir(directory), ","));
    println(read_file(item));
    remove_file(directory);
    remove_file(argument[1] + ".目录");
}

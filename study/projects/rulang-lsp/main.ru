// rulang LSP 原型：stdio + JSON-RPC 2.0，用标准 Content-Length 分帧。
// 用法：ruc run study/projects/rulang-lsp/main.ru
//
// 之前用 read_line 读整个消息（靠客户端在消息后补换行），现在改成：
//   - 头部按行读（read_line），读空行为止；
//   - 正文按 Content-Length 用 read_exact(n) 精确读 n 字节；
//   - 回写用 flush() 立即刷出（print 不带换行时不会自动 flush）。
use std::io;
use std::json;
use std::process;

fn byte_len(s: str) -> int {
    return len(bytes_of(s));
}

fn send_message(payload: str) -> unit {
    print("Content-Length: " + str(byte_len(payload)) + "\r\n\r\n" + payload);
    flush();
    return;
}

fn read_message() -> str {
    var n = 0;
    while true {
        let line = read_line();
        if line == "" { break; }
        if starts_with(line, "Content-Length:") {
            n = int(trim(slice(line, 15, len(line))));
        }
    }
    if n <= 0 { return ""; }
    return read_exact(n);
}

fn uri_to_path(uri: str) -> str {
    if starts_with(uri, "file://") { return slice(uri, 7, len(uri)); }
    return uri;
}

fn lsp_diag(d: any) -> map {
    let ln = int(get(d, "line"));
    let col = int(get(d, "column"));
    return {
        "range": {
            "start": {"line": ln - 1, "character": col - 1},
            "end": {"line": ln - 1, "character": col}
        },
        "severity": 1,
        "code": get(d, "code"),
        "source": "rulang",
        "message": get(d, "message")
    };
}

#[needs(io, process)]
fn publish_diagnostics(uri: str) -> unit {
    let path = uri_to_path(uri);
    let out = process::run("ruc", ["check", "--json", path]);
    let diag_list: list = json::parse(get(out, "stdout"));
    let diags = [];
    for d in diag_list {
        push(diags, lsp_diag(d));
    }
    send_message(json::stringify({
        "jsonrpc": "2.0",
        "method": "textDocument/publishDiagnostics",
        "params": {"uri": uri, "diagnostics": diags}
    }));
    return;
}

fn handle_initialize(m: any) -> unit {
    send_message(json::stringify({
        "jsonrpc": "2.0",
        "id": get(m, "id"),
        "result": {"capabilities": {"textDocumentSync": 1}}
    }));
    return;
}

#[needs(io, process)]
fn main() {
    while true {
        let msg = read_message();
        if msg == "" { break; }
        let m = json::parse(msg);
        let method = str(get(m, "method"));
        if method == "initialize" {
            handle_initialize(m);
        } else if method == "textDocument/didOpen" || method == "textDocument/didChange" {
            let params = get(m, "params");
            let doc = get(params, "textDocument");
            publish_diagnostics(str(get(doc, "uri")));
        } else if method == "shutdown" {
            send_message("{\"jsonrpc\":\"2.0\",\"id\":" + str(get(m, "id")) + ",\"result\":null}");
        } else if method == "exit" {
            break;
        }
    }
    return;
}

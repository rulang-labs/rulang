//! 常驻编译服务原型：内存 VFS + 内容寻址指纹缓存 + 函数级 LPT 并行调度。
//!
//! 这是 docs/设计目标.md §3 中「立刻可用的系统层收益」的落地：
//! 不依赖 GPU，仅靠绕开重复磁盘 I/O 与重复解析，把编辑-编译循环压到毫秒级。

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::bc::Bytecode;
use crate::codegen;
use crate::lexer;
use crate::parser;
use crate::sema;
use crate::stdlib;

/// 前端全流水线：源码 → 字节码（含英文诊断）。
pub fn compile_source(src: &str) -> Result<Bytecode, String> {
    compile_source_with_externs(src, &[])
}

/// 与 `compile_source` 相同，但额外登记 `.rui` 契约给出的外部函数（闭源库依赖，P6-5）。
pub fn compile_source_with_externs(src: &str, externs: &[sema::ExtFn]) -> Result<Bytecode, String> {
    let tokens = lexer::lex(src).map_err(|e| format!("line {}, column {}: lexer: {}", e.line, e.col, e.message))?;
    let prog = parser::parse(&tokens).map_err(|e| format!("line {}, column {}: parser: {}", e.line, e.col, e.message))?;
    let diags = sema::check_with_externs(&prog, &stdlib::builtin_arities(), externs);
    if !diags.is_empty() {
        let msg: Vec<String> = diags.iter()
            .map(|d| format!("line {}, column {}: semantic: {}", d.line, d.col, d.message))
            .collect();
        return Err(msg.join("\n"));
    }
    Ok(codegen::generate(&prog))
}

/// FNV-1a 64 位内容指纹（确定性，无随机种子）。
pub fn fingerprint(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// 内存 VFS 上限：常驻服务长跑时不能无限增长（磁盘缓存另有 32MB 修剪）。
const VFS_MAX_ENTRIES: usize = 64;
const VFS_MAX_BYTES: usize = 4 * 1024 * 1024;

struct VfsEntry {
    stamp: u64,
    src: String,
    last_used: u64,
}

/// 带上限的内存 VFS：超出条目数或总字节数时按最久未使用淘汰。
struct Vfs {
    entries: HashMap<String, VfsEntry>,
    total_bytes: usize,
    clock: u64,
}

impl Vfs {
    fn new() -> Self {
        Self { entries: HashMap::new(), total_bytes: 0, clock: 0 }
    }

    fn len(&self) -> usize { self.entries.len() }

    /// 指纹未变则命中（并刷新 LRU 时钟）；指纹变化则丢弃旧条目。
    fn touch(&mut self, key: &str, stamp: u64) -> Option<String> {
        if let Some(e) = self.entries.get_mut(key) {
            if e.stamp == stamp {
                self.clock += 1;
                e.last_used = self.clock;
                return Some(e.src.clone());
            }
            self.total_bytes -= e.src.len();
            self.entries.remove(key);
        }
        None
    }

    fn insert(&mut self, key: String, stamp: u64, src: String) {
        self.clock += 1;
        self.total_bytes += src.len();
        self.entries.insert(key, VfsEntry { stamp, src, last_used: self.clock });
        self.evict();
    }

    fn evict(&mut self) {
        while self.entries.len() > VFS_MAX_ENTRIES || self.total_bytes > VFS_MAX_BYTES {
            let oldest = self.entries.iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    if let Some(e) = self.entries.remove(&k) {
                        self.total_bytes -= e.src.len();
                    }
                }
                None => break,
            }
        }
    }
}

pub struct Daemon {
    /// 内存 VFS：路径 → (指纹, 源码)，带上限的 LRU。
    vfs: Mutex<Vfs>,
    cache_dir: PathBuf,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Daemon {
    pub fn new() -> Self {
        let cache_dir = PathBuf::from(".ruc").join("cache");
        fs::create_dir_all(&cache_dir).ok();
        Self {
            vfs: Mutex::new(Vfs::new()),
            cache_dir,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    pub fn stats(&self) -> (u64, u64, usize) {
        (self.hits.load(Ordering::Relaxed), self.misses.load(Ordering::Relaxed),
         self.vfs.lock().unwrap().len())
    }

    /// VFS 读文件：内容指纹未变则直接复用内存源码，零磁盘读取。
    pub fn load(&self, path: &Path) -> Result<String, String> {
        let key = path.to_string_lossy().to_string();
        let meta = fs::metadata(path).map_err(|e| format!("cannot read `{}`: {}", key, e))?;
        let stamp = meta.len() ^ meta.modified().ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as u64).unwrap_or(0);
        let mut vfs = self.vfs.lock().unwrap();
        if let Some(src) = vfs.touch(&key, stamp) {
            return Ok(src);
        }
        let src = fs::read_to_string(path).map_err(|e| format!("failed to read `{}`: {}", key, e))?;
        vfs.insert(key, stamp, src.clone());
        Ok(src)
    }

    /// 内容寻址编译缓存：同一源码直接返回已序列化的 .rubc。
    pub fn compile(&self, src: &str) -> Result<(Vec<u8>, bool), String> {
        let hash = fingerprint(src.as_bytes());
        let cache_file = self.cache_dir.join(format!("{:016x}.rubc", hash));
        if let Ok(bytes) = fs::read(&cache_file) {
            if Bytecode::decode(&bytes).is_ok() {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Ok((bytes, true));
            }
        }
        let bc = compile_source(src)?;
        let bytes = bc.encode();
        fs::write(&cache_file, &bytes).ok();
        self.misses.fetch_add(1, Ordering::Relaxed);
        self.maybe_trim_cache(32 * 1024 * 1024);
        Ok((bytes, false))
    }

    /// 限制缓存目录体积，避免像 Rust target/ 那样无限膨胀。
    fn maybe_trim_cache(&self, max_bytes: u64) {
        let mut entries: Vec<(std::time::SystemTime, PathBuf, u64)> = Vec::new();
        let mut total = 0u64;
        if let Ok(rd) = fs::read_dir(&self.cache_dir) {
            for e in rd.flatten() {
                if let (Ok(m), p) = (e.metadata(), e.path()) {
                    if m.is_file() {
                        total += m.len();
                        entries.push((m.modified().unwrap_or(std::time::UNIX_EPOCH), p, m.len()));
                    }
                }
            }
        }
        if total <= max_bytes { return; }
        entries.sort_by_key(|x| x.0); // 最旧先删
        for (_, p, len) in entries {
            if total <= max_bytes { break; }
            fs::remove_file(&p).ok();
            total = total.saturating_sub(len);
        }
    }

    /// LPT（最长任务优先）并行编译一批文件，返回统计。
    pub fn compile_batch(&self, paths: &[PathBuf], threads: usize) -> Result<BatchReport, String> {
        let start = Instant::now();
        let mut items: Vec<(PathBuf, usize, String)> = Vec::new();
        for p in paths {
            let src = crate::expand_modules(&p.to_string_lossy(), &self.load(p)?)?;
            items.push((p.clone(), src.len(), src));
        }
        // 大文件先调度，消除长尾
        items.sort_by(|a, b| b.1.cmp(&a.1));
        let count = items.len();
        let queue = Arc::new(Mutex::new(items));
        let hits = Arc::new(AtomicU64::new(0));
        let errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let n_workers = threads.max(1).min(16).min(count.max(1));
        std::thread::scope(|s| {
            for _ in 0..n_workers {
                let q = Arc::clone(&queue);
                let h = Arc::clone(&hits);
                let errs = Arc::clone(&errors);
                s.spawn(move || loop {
                    let item = { q.lock().unwrap().pop() };
                    let Some((p, _, src)) = item else { break };
                    match self.compile(&src) {
                        Ok((_, hit)) => { if hit { h.fetch_add(1, Ordering::Relaxed); } }
                        Err(e) => errs.lock().unwrap().push(format!("{}: {}", p.display(), e)),
                    }
                });
            }
        });
        let errs = errors.lock().unwrap();
        if !errs.is_empty() {
            return Err(errs.join("\n"));
        }
        Ok(BatchReport {
            files: count,
            cache_hits: hits.load(Ordering::Relaxed),
            elapsed_ms: start.elapsed().as_millis() as u64,
            threads: n_workers,
        })
    }

    /// 启动常驻编译服务（仅监听 127.0.0.1）。
    pub fn serve(&self, port: u16) -> Result<(), String> {
        let listener = TcpListener::bind(("127.0.0.1", port))
            .map_err(|e| format!("cannot listen on 127.0.0.1:{}: {}", port, e))?;
        println!("ruc serve started on 127.0.0.1:{} (in-memory VFS + content-addressed cache)", port);
        for stream in listener.incoming().flatten() {
            if let Err(e) = self.handle_client(stream) {
                eprintln!("server client error: {}", e);
            }
        }
        Ok(())
    }

    fn handle_client(&self, mut stream: TcpStream) -> Result<(), String> {
        let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
        let mut line = String::new();
        reader.read_line(&mut line).map_err(|e| e.to_string())?;
        let parts: Vec<&str> = line.trim().splitn(2, ' ').collect();
        match parts.get(0).copied().unwrap_or("") {
            "PING" => { stream.write_all(b"OK PONG\n").ok(); }
            "STATS" => {
                let (h, m, v) = self.stats();
                stream.write_all(format!("OK hits={} misses={} vfs_files={}\n", h, m, v).as_bytes()).ok();
            }
            "COMPILE" => {
                let path = PathBuf::from(parts.get(1).copied().unwrap_or(""));
                match self.load(&path).and_then(|src| self.compile(&src)) {
                    Ok((bytes, hit)) => {
                        let head = format!("OK {} {}\n", if hit { "HIT" } else { "MISS" }, bytes.len());
                        stream.write_all(head.as_bytes()).ok();
                        stream.write_all(&bytes).ok();
                    }
                    Err(e) => { stream.write_all(format!("ERR {}\n", e.replace('\n', " | ")).as_bytes()).ok(); }
                }
            }
            "COMPILEHEX" => {
                // 文本友好协议：返回十六进制字节码，供只能读字符串的客户端（Stage 1）使用。
                let path = PathBuf::from(parts.get(1).copied().unwrap_or(""));
                match self.load(&path).and_then(|src| self.compile(&src)) {
                    Ok((bytes, hit)) => {
                        let out = format!("OK {} {} {}\n",
                            if hit { "HIT" } else { "MISS" }, bytes.len(), crate::ed25519::hex(&bytes));
                        stream.write_all(out.as_bytes()).ok();
                    }
                    Err(e) => { stream.write_all(format!("ERR {}\n", e.replace('\n', " | ")).as_bytes()).ok(); }
                }
            }
            "QUIT" => { stream.write_all(b"OK BYE\n").ok(); }
            _ => { stream.write_all("ERR unknown command; supported: PING / STATS / COMPILE <path> / QUIT\n".as_bytes()).ok(); }
        }
        Ok(())
    }
}

/// 向常驻服务请求编译，返回 (字节码, 是否命中缓存)。
pub fn client_compile(port: u16, path: &Path) -> Result<(Vec<u8>, bool), String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .map_err(|e| format!("failed to connect to ruc serve (port {}): {}", port, e))?;
    writeln!(stream, "COMPILE {}", path.display()).map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).map_err(|e| e.to_string())?;
    let parts: Vec<&str> = line.trim().split(' ').collect();
    if parts.get(0) != Some(&"OK") {
        return Err(line.trim().to_string());
    }
    let hit = parts.get(1) == Some(&"HIT");
    let len: usize = parts.get(2).ok_or("server response is missing length")?.parse()
        .map_err(|_| "server response length is invalid".to_string())?;
    let mut bytes = vec![0u8; len];
    reader.read_exact(&mut bytes).map_err(|e| e.to_string())?;
    Ok((bytes, hit))
}

#[derive(Clone, Debug)]
pub struct BatchReport {
    pub files: usize,
    pub cache_hits: u64,
    pub elapsed_ms: u64,
    pub threads: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ruc_daemon_{}_{}", name, std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn vfs_entries_are_bounded() {
        let daemon = Daemon::new();
        let dir = temp_dir("entries");
        for i in 0..(VFS_MAX_ENTRIES * 3) {
            let p = dir.join(format!("f{}.ru", i));
            fs::write(&p, "fn main() {}\n").unwrap();
            daemon.load(&p).unwrap();
        }
        let (_, _, vfs_len) = daemon.stats();
        assert!(vfs_len <= VFS_MAX_ENTRIES, "vfs entries must stay bounded, got {}", vfs_len);
        assert!(vfs_len > 0, "vfs should still hold recent entries");
        for i in 0..(VFS_MAX_ENTRIES * 3) {
            let _ = fs::remove_file(dir.join(format!("f{}.ru", i)));
        }
        let _ = fs::remove_dir(&dir);
    }

    #[test]
    fn vfs_bytes_are_bounded() {
        let daemon = Daemon::new();
        let dir = temp_dir("bytes");
        let payload = "x".repeat(200 * 1024);
        for i in 0..40 {
            let p = dir.join(format!("big{}.ru", i));
            fs::write(&p, &payload).unwrap();
            daemon.load(&p).unwrap();
        }
        let total = daemon.vfs.lock().unwrap().total_bytes;
        assert!(total <= VFS_MAX_BYTES, "vfs bytes must stay bounded, got {}", total);
        for i in 0..40 {
            let _ = fs::remove_file(dir.join(format!("big{}.ru", i)));
        }
        let _ = fs::remove_dir(&dir);
    }

    #[test]
    fn vfs_reload_same_file_is_a_hit() {
        let daemon = Daemon::new();
        let dir = temp_dir("hit");
        let p = dir.join("same.ru");
        fs::write(&p, "fn main() {}\n").unwrap();
        daemon.load(&p).unwrap();
        daemon.load(&p).unwrap();
        let (_, _, vfs_len) = daemon.stats();
        assert_eq!(vfs_len, 1, "reloading the same file must not create duplicate entries");
        let _ = fs::remove_file(&p);
        let _ = fs::remove_dir(&dir);
    }
}

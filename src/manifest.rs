//! `ru.toml` / `ru.lock` 与本地注册表协议：清单解析、来源解析、依赖图与确定性锁文件。
//!
//! 解析的 TOML 是很小的子集：`[section]` 头、`key = "value"`、行内表 `{ k = "v", ... }`、
//! 以及引号外的 `#` 行注释。注册表是纯静态目录：`index/<name>.idx` 每版一行，
//! `store/<sha256>/` 存放内容寻址的包文件，发布条目用 ed25519 签名。

use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::ed25519;

/// 官方注册表入口（P9-7）：`~/.ruc/config.toml` 未配置 default 时使用。
pub const DEFAULT_REGISTRY: &str = "https://rulanglabs.com/registry";

#[derive(Clone, Debug)]
pub enum DepSource {
    Registry { version: String, registry: Option<String> },
    Git { url: String, rev: String },
    Path(String),
}

#[derive(Clone, Debug, Default)]
pub struct Manifest {
    pub name: String,    pub version: String,
    pub edition: String,
    pub entry: String,
    /// 闭源库的接口契约文件名（如 `foo.rui`）；有该字段时依赖按二进制包处理（P6-5）。
    pub interface: Option<String>,
    /// 契约与产物的签名文件名（如 `foo.sig`，P6-8）。
    pub signature: Option<String>,
    /// 期望的签名公钥（十六进制）；设置了就要求签名公钥与之一致。
    pub pubkey: Option<String>,
    pub dependencies: BTreeMap<String, DepSource>,
}

#[derive(Clone, Debug, Default)]
pub struct Config {
    pub registries: BTreeMap<String, String>,
    pub mirrors: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct Package {
    pub name: String,
    pub version: String,
    pub source: String,
    pub checksum: String,
    pub deps: Vec<String>,
}

fn unquote(s: &str) -> Result<String, String> {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        Ok(t[1..t.len() - 1].to_string())
    } else {
        Err(format!("expected quoted string, got `{}`", t))
    }
}

fn strip_comment(line: &str) -> &str {
    let mut in_quote = false;
    for (i, c) in line.char_indices() {
        if c == '"' {
            in_quote = !in_quote;
        }
        if c == '#' && !in_quote {
            return &line[..i];
        }
    }
    line
}

fn parse_inline_table(v: &str) -> Result<Vec<(String, String)>, String> {
    let inner = v.trim().trim_start_matches('{').trim_end_matches('}');
    let mut out = Vec::new();
    for part in inner.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let mut kv = part.splitn(2, '=');
        let k = kv.next().unwrap_or("").trim().to_string();
        let val = kv.next().ok_or("invalid inline dependency table")?.trim().to_string();
        out.push((k, val));
    }
    Ok(out)
}

fn dep_from_value(v: &str) -> Result<DepSource, String> {
    let v = v.trim();
    if v.starts_with('{') {
        let mut version = String::new();
        let mut path = String::new();
        let mut git = String::new();
        let mut rev = String::new();
        let mut registry = String::new();
        for (k, val) in parse_inline_table(v)? {
            match k.as_str() {
                "path" => path = unquote(&val)?,
                "version" => version = unquote(&val)?,
                "git" => git = unquote(&val)?,
                "rev" | "branch" | "tag" => rev = unquote(&val)?,
                "registry" => registry = unquote(&val)?,
                _ => {}
            }
        }
        if !path.is_empty() {
            return Ok(DepSource::Path(path));
        }
        if !git.is_empty() {
            if rev.is_empty() {
                rev = "main".to_string();
            }
            return Ok(DepSource::Git { url: git, rev });
        }
        if version.is_empty() {
            return Err("inline dependency table needs `path`, `git` or `version`".to_string());
        }
        return Ok(DepSource::Registry {
            version,
            registry: if registry.is_empty() { None } else { Some(registry) },
        });
    }
    Ok(DepSource::Registry { version: unquote(v)?, registry: None })
}

pub fn parse(text: &str) -> Result<Manifest, String> {
    let mut m = Manifest::default();
    let mut section = String::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        let mut kv = line.splitn(2, '=');
        let key = kv.next().unwrap_or("").trim();
        let val = kv.next().ok_or_else(|| format!("line {}: expected key = value", idx + 1))?.trim();
        match section.as_str() {
            "package" => match key {
                "name" => m.name = unquote(val)?,
                "version" => m.version = unquote(val)?,
                "edition" => m.edition = unquote(val)?,
                "entry" => m.entry = unquote(val)?,
                "interface" => m.interface = Some(unquote(val)?),
                "signature" => m.signature = Some(unquote(val)?),
                "pubkey" => m.pubkey = Some(unquote(val)?),
                _ => {}
            },
            "dependencies" => {
                m.dependencies.insert(key.to_string(), dep_from_value(val)?);
            }
            _ => {}
        }
    }
    if m.name.is_empty() {
        return Err("ru.toml is missing [package] name".to_string());
    }
    if m.version.is_empty() {
        m.version = "0.0.0".to_string();
    }
    Ok(m)
}

pub fn load(path: &Path) -> Result<Manifest, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("failed to read `{}`: {}", path.display(), e))?;
    parse(&text).map_err(|e| format!("{}: {}", path.display(), e))
}

pub fn manifest_path(path: &Path) -> PathBuf {
    if path.is_dir() {
        path.join("ru.toml")
    } else {
        path.to_path_buf()
    }
}

// ---------- 配置（~/.ruc/config.toml） ----------

pub fn ruc_home() -> PathBuf {
    if let Ok(h) = env::var("RUC_HOME") {
        if !h.is_empty() {
            return PathBuf::from(h);
        }
    }
    let base = env::var("HOME")
        .or_else(|_| env::var("USERPROFILE"))
        .unwrap_or_else(|_| ".".to_string());
    Path::new(&base).join(".ruc")
}

pub fn parse_config(text: &str) -> Config {
    let mut cfg = Config::default();
    let mut source_name = String::new();
    for raw in text.lines() {
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let sec = line[1..line.len() - 1].trim().to_string();
            if let Some(rest) = sec.strip_prefix("source.") {
                source_name = rest.trim().to_string();
            } else {
                source_name.clear();
            }
            continue;
        }
        let mut kv = line.splitn(2, '=');
        let key = kv.next().unwrap_or("").trim();
        let val = kv.next().unwrap_or("").trim();
        if !source_name.is_empty() {
            if key == "replace-with" {
                if let Ok(v) = unquote(val) {
                    cfg.mirrors.insert(source_name.clone(), v);
                }
            } else if key == "registry" {
                if let Ok(v) = unquote(val) {
                    cfg.registries.insert(source_name.clone(), v);
                }
            }
            continue;
        }
        if val.starts_with('{') {
            if let Ok(kv) = parse_inline_table(val) {
                for (k, v) in kv {
                    if k == "url" || k == "registry" {
                        if let Ok(u) = unquote(&v) {
                            cfg.registries.insert(key.to_string(), u);
                        }
                    }
                }
            }
        }
    }
    cfg
}

pub fn load_config() -> Config {
    let path = ruc_home().join("config.toml");
    fs::read_to_string(path).map(|t| parse_config(&t)).unwrap_or_default()
}

/// 把 `registry` 引用（默认 / 命名 / URL 或本地目录）解析为实际注册表位置，并跟随镜像替换。
pub fn registry_location(cfg: &Config, name: Option<&str>) -> Result<String, String> {
    let mut key = name.unwrap_or("default").to_string();
    let mut visited: HashSet<String> = HashSet::new();
    loop {
        if !visited.insert(key.clone()) {
            return Err(format!("registry mirror cycle at `{}`", key));
        }
        if let Some(next) = cfg.mirrors.get(&key) {
            key = next.clone();
            continue;
        }
        if let Some(url) = cfg.registries.get(&key) {
            return Ok(url.clone());
        }
        if name.is_none() {
            // 未配置默认注册表时回落到官方入口（P9-7）。
            return Ok(DEFAULT_REGISTRY.to_string());
        }
        if key.starts_with("http://") || key.starts_with("https://") || key.contains('/') || key.contains('\\') {
            return Ok(key);
        }
        return Err(format!("unknown registry `{}`", key));
    }
}

// ---------- 版本与内容哈希 ----------

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u32, pub u32, pub u32);

pub fn parse_version(s: &str) -> Version {
    let mut it = s.split('.');
    let a = it.next().and_then(|x| x.parse().ok()).unwrap_or(0);
    let b = it.next().and_then(|x| x.parse().ok()).unwrap_or(0);
    let c = it.next().and_then(|x| x.parse().ok()).unwrap_or(0);
    Version(a, b, c)
}

pub fn version_matches(version: &str, req: &str) -> bool {
    let req = req.trim();
    if req.is_empty() || req == "*" {
        return true;
    }
    let req = req.trim_start_matches('^');
    let v = parse_version(version);
    let r = parse_version(req);
    let parts = req.split('.').count();
    if let Some(exact) = req.strip_prefix('=') {
        return v == parse_version(exact);
    }
    v >= r && v.0 == r.0 && (parts >= 2 || r.0 > 0)
}

fn collect_files(dir: &Path, base: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("failed to read `{}`: {}", dir.display(), e))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    entries.sort();
    for p in entries {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == ".git" || name == "target" || name == ".ruc" || name == "ru.lock" {
            continue;
        }
        if p.is_dir() {
            collect_files(&p, base, out)?;
        } else {
            out.push(p.strip_prefix(base).unwrap_or(&p).to_path_buf());
        }
    }
    Ok(())
}

/// 包内容哈希：按相对路径排序后依次哈希 `路径\0<len:u64 LE><内容>`。
pub fn content_checksum(dir: &Path) -> Result<String, String> {
    let mut rels = Vec::new();
    collect_files(dir, dir, &mut rels)?;
    let mut buf: Vec<u8> = Vec::new();
    for rel in &rels {
        let full = dir.join(rel);
        let data = fs::read(&full).map_err(|e| format!("failed to read `{}`: {}", full.display(), e))?;
        buf.extend_from_slice(rel.to_string_lossy().as_bytes());
        buf.push(0);
        buf.extend_from_slice(&(data.len() as u64).to_le_bytes());
        buf.extend_from_slice(&data);
    }
    Ok(ed25519::hex(&ed25519::sha256(&buf)))
}

// ---------- 本地注册表协议 ----------

#[derive(Clone, Debug)]
pub struct IndexEntry {
    pub version: String,
    pub sha256: String,
    pub yanked: bool,
    pub email: String,
    pub pubkey: String,
    pub sig: String,
    pub deps: Vec<(String, String)>,
}

pub fn index_path(registry: &Path, name: &str) -> PathBuf {
    registry.join("index").join(format!("{}.idx", name))
}

pub fn parse_index_text(text: &str, label: &str) -> Result<Vec<IndexEntry>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 6 {
            return Err(format!("malformed index line in `{}`", label));
        }
        let mut deps = Vec::new();
        if f.len() >= 7 && !f[6].is_empty() {
            for d in f[6].split(',') {
                let mut it = d.splitn(2, '=');
                let n = it.next().unwrap_or("").to_string();
                let v = it.next().unwrap_or("").to_string();
                if !n.is_empty() {
                    deps.push((n, v));
                }
            }
        }
        out.push(IndexEntry {
            version: f[0].to_string(),
            sha256: f[1].to_string(),
            yanked: f[2] == "1",
            email: f[3].to_string(),
            pubkey: f[4].to_string(),
            sig: f[5].to_string(),
            deps,
        });
    }
    Ok(out)
}

pub fn read_index(registry: &Path, name: &str) -> Result<Vec<IndexEntry>, String> {
    let path = index_path(registry, name);
    let text = fs::read_to_string(&path)
        .map_err(|e| format!("registry index `{}`: {}", path.display(), e))?;
    parse_index_text(&text, &path.display().to_string())
}

/// 最简 HTTP/1.0 GET（只支持 `http://`，无 TLS）。
/// `https://` 走系统 `curl`（P9-7：官方注册表入口是 https）。
pub fn http_get_text(url: &str) -> Result<String, String> {
    use std::io::{Read, Write};
    if url.starts_with("https://") {
        let out = std::process::Command::new("curl")
            .args(["-fsSL", url])
            .output()
            .map_err(|e| format!("https request needs `curl`: {}", e))?;
        if !out.status.success() {
            return Err(format!("https request failed for `{}`: {}", url, String::from_utf8_lossy(&out.stderr).trim()));
        }
        return Ok(String::from_utf8_lossy(&out.stdout).to_string());
    }
    let rest = url.strip_prefix("http://")
        .ok_or_else(|| format!("unsupported URL (expected http:// or https://): {}", url))?;
    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{}:80", host_port)
    };
    let mut stream = std::net::TcpStream::connect(&addr)
        .map_err(|e| format!("failed to connect to {}: {}", addr, e))?;
    let req = format!("GET {} HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n", path, host_port);
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&resp).to_string();
    match text.find("\r\n\r\n") {
        Some(i) => {
            let head = &text[..i];
            let ok = head.starts_with("HTTP/1.0 200") || head.starts_with("HTTP/1.1 200");
            if !ok {
                return Err(format!("registry http error: {}", head.lines().next().unwrap_or("")));
            }
            Ok(text[i + 4..].to_string())
        }
        None => Err("malformed HTTP response".to_string()),
    }
}

pub fn write_index(registry: &Path, name: &str, entries: &[IndexEntry]) -> Result<(), String> {
    let path = index_path(registry, name);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut sorted: Vec<&IndexEntry> = entries.iter().collect();
    sorted.sort_by(|a, b| parse_version(&a.version).0.cmp(&parse_version(&b.version).0)
        .then(parse_version(&a.version).1.cmp(&parse_version(&b.version).1))
        .then(parse_version(&a.version).2.cmp(&parse_version(&b.version).2)));
    let mut text = String::new();
    for e in sorted {
        let deps: Vec<String> = e.deps.iter().map(|(n, v)| format!("{}={}", n, v)).collect();
        text.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            e.version, e.sha256, if e.yanked { 1 } else { 0 }, e.email, e.pubkey, e.sig, deps.join(",")
        ));
    }
    fs::write(&path, text).map_err(|e| format!("failed to write `{}`: {}", path.display(), e))
}

/// 选中满足版本要求且未被 yank 的最高版本。
pub fn select_version(entries: &[IndexEntry], req: &str) -> Option<IndexEntry> {
    let mut best: Option<IndexEntry> = None;
    for e in entries {
        if e.yanked || !version_matches(&e.version, req) {
            continue;
        }
        let better = match &best {
            None => true,
            Some(b) => parse_version(&e.version) > parse_version(&b.version),
        };
        if better {
            best = Some(e.clone());
        }
    }
    best
}

// ---------- 依赖解析与锁文件 ----------

fn registry_dir_for(cfg: &Config, registry: Option<&str>) -> Result<PathBuf, String> {
    let loc = registry_location(cfg, registry)?;
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return Err(format!("registry `{}` requires network access; only local directory registries are supported", loc));
    }
    Ok(PathBuf::from(loc))
}

fn add_registry_package(
    cfg: &Config,
    packages: &mut Vec<Package>,
    seen: &mut HashSet<(String, String)>,
    name: &str,
    req: &str,
    registry: Option<&str>,
    depth: usize,
    fetch: bool,
) -> Result<(), String> {
    if depth > 16 {
        return Err("dependency graph too deep".to_string());
    }
    let loc = registry_location(cfg, registry)?;
    let (entries, label, dir_opt) = if loc.starts_with("http://") || loc.starts_with("https://") {
        let url = format!("{}/index/{}.idx", loc.trim_end_matches('/'), name);
        let text = http_get_text(&url)?;
        (parse_index_text(&text, &url)?, url, None)
    } else {
        let dir = PathBuf::from(&loc);
        let entries = read_index(&dir, name)?;
        (entries, dir.display().to_string(), Some(dir))
    };
    let entry = select_version(&entries, req)
        .ok_or_else(|| format!("no version of `{}` matches `{}` in registry {}", name, req, label))?;
    let source = format!("registry+{}#{}@{}", label, name, entry.version);
    let key = (name.to_string(), source.clone());
    if !seen.insert(key) {
        return Ok(());
    }
    if fetch {
        match &dir_opt {
            Some(dir) => { verify_and_cache(dir, &entry)?; }
            None => return Err("fetching package content over http is not supported yet".to_string()),
        }
    }
    let deps: Vec<String> = entry.deps.iter().map(|(n, _)| n.clone()).collect();
    packages.push(Package {
        name: name.to_string(),
        version: entry.version.clone(),
        source,
        checksum: format!("sha256:{}", entry.sha256),
        deps: deps.clone(),
    });
    for (dep_name, dep_req) in &entry.deps {
        add_registry_package(cfg, packages, seen, dep_name, dep_req, registry, depth + 1, fetch)?;
    }
    Ok(())
}

fn add_path_package(
    cfg: &Config,
    packages: &mut Vec<Package>,
    seen: &mut HashSet<(String, String)>,
    dir: &Path,
    root: &Path,
    depth: usize,
) -> Result<(), String> {
    if depth > 16 {
        return Err("dependency graph too deep".to_string());
    }
    let manifest = load(&dir.join("ru.toml"))?;
    let rel = dir.strip_prefix(root).ok();
    let source = match rel {
        Some(r) if !r.as_os_str().is_empty() => format!("path:{}", r.display()),
        _ => "path:.".to_string(),
    };
    let key = (manifest.name.clone(), source.clone());
    if !seen.insert(key) {
        return Ok(());
    }
    let checksum = content_checksum(dir).unwrap_or_default();
    let deps: Vec<String> = manifest.dependencies.keys().cloned().collect();
    packages.push(Package {
        name: manifest.name.clone(),
        version: manifest.version.clone(),
        source,
        checksum: format!("sha256:{}", checksum),
        deps: deps.clone(),
    });
    for (name, src) in &manifest.dependencies {
        resolve_dep(cfg, packages, seen, name, src, Some(dir), root, depth + 1, false)?;
    }
    Ok(())
}

fn git_binary() -> String {
    env::var("RUC_GIT").unwrap_or_else(|_| "git".to_string())
}

pub fn git_cache_dir(url: &str, rev: &str) -> PathBuf {
    let key = ed25519::hex(&ed25519::sha256(format!("{}\n{}", url, rev).as_bytes()));
    cache_dir().join("git").join(key)
}

/// 用 `git` 拉取 git 源并检出指定 rev，缓存到 `~/.ruc/cache/git/<hash>`。
pub fn git_fetch(url: &str, rev: &str) -> Result<PathBuf, String> {
    let dir = git_cache_dir(url, rev);
    if dir.join("ru.toml").is_file() {
        return Ok(dir);
    }
    if dir.exists() {
        let _ = fs::remove_dir_all(&dir);
    }
    fs::create_dir_all(&dir).map_err(|e| format!("failed to create `{}`: {}", dir.display(), e))?;
    let status = std::process::Command::new(git_binary())
        .args(["clone", "--quiet", url])
        .arg(&dir)
        .status()
        .map_err(|e| format!("failed to run git: {}", e))?;
    if !status.success() {
        return Err(format!("git clone failed for `{}`", url));
    }
    let status = std::process::Command::new(git_binary())
        .current_dir(&dir)
        .args(["checkout", "--quiet", rev])
        .status()
        .map_err(|e| format!("failed to run git: {}", e))?;
    if !status.success() {
        return Err(format!("git checkout `{}` failed for `{}`", rev, url));
    }
    Ok(dir)
}

fn resolve_dep(
    cfg: &Config,
    packages: &mut Vec<Package>,
    seen: &mut HashSet<(String, String)>,
    name: &str,
    src: &DepSource,
    owner_dir: Option<&Path>,
    root: &Path,
    depth: usize,
    fetch: bool,
) -> Result<(), String> {
    match src {
        DepSource::Path(rel) => {
            let base = owner_dir.unwrap_or(root);
            let dep_dir = base.join(rel);
            add_path_package(cfg, packages, seen, &dep_dir, root, depth)
        }
        DepSource::Registry { version, registry } => {
            add_registry_package(cfg, packages, seen, name, version, registry.as_deref(), depth, fetch)
        }
        DepSource::Git { url, rev } => {
            let source = format!("git+{}?rev={}", url, rev);
            if seen.insert((name.to_string(), source.clone())) {
                let mut version = "0.0.0".to_string();
                let mut checksum = String::new();
                let mut deps: Vec<String> = Vec::new();
                if fetch {
                    let dir = git_fetch(url, rev)?;
                    if let Ok(m) = load(&dir.join("ru.toml")) {
                        version = m.version.clone();
                        deps = m.dependencies.keys().cloned().collect();
                    }
                    checksum = format!("sha256:{}", content_checksum(&dir).unwrap_or_default());
                }
                packages.push(Package {
                    name: name.to_string(),
                    version,
                    source,
                    checksum,
                    deps,
                });
            }
            Ok(())
        }
    }
}

/// 解析整个依赖图。`fetch=true` 时会校验并缓存 registry 包。
pub fn resolve_packages(
    cfg: &Config,
    root_manifest: &Manifest,
    root_dir: &Path,
    fetch: bool,
) -> Result<Vec<Package>, String> {
    let mut packages = Vec::new();
    let mut seen = HashSet::new();
    let checksum = content_checksum(root_dir).unwrap_or_default();
    packages.push(Package {
        name: root_manifest.name.clone(),
        version: root_manifest.version.clone(),
        source: "path:.".to_string(),
        checksum: format!("sha256:{}", checksum),
        deps: root_manifest.dependencies.keys().cloned().collect(),
    });
    for (name, src) in &root_manifest.dependencies {
        resolve_dep(cfg, &mut packages, &mut seen, name, src, None, root_dir, 1, fetch)?;
    }
    packages.sort_by(|a, b| a.name.cmp(&b.name).then(a.source.cmp(&b.source)));
    Ok(packages)
}

pub fn lock_text(cfg: &Config, root_manifest: &Manifest, root_dir: &Path) -> Result<String, String> {
    let packages = resolve_packages(cfg, root_manifest, root_dir, false)?;
    let mut out = String::from("# Generated by ruc manifest --lock. Do not edit.\nlock_version = 1\n");
    for p in packages {
        out.push_str("\n[[package]]\n");
        out.push_str(&format!("name = \"{}\"\n", p.name));
        out.push_str(&format!("version = \"{}\"\n", p.version));
        out.push_str(&format!("source = \"{}\"\n", p.source));
        if !p.checksum.is_empty() {
            out.push_str(&format!("checksum = \"{}\"\n", p.checksum));
        }
        let deps: Vec<String> = p.deps.iter().map(|d| format!("\"{}\"", d)).collect();
        out.push_str(&format!("deps = [{}]\n", deps.join(", ")));
    }
    Ok(out)
}

// ---------- 缓存与校验 ----------

pub fn cache_dir() -> PathBuf {
    ruc_home().join("cache")
}

pub fn cache_size_bytes() -> u64 {
    fn walk(dir: &Path) -> u64 {
        let mut total = 0;
        if let Ok(rd) = fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    total += walk(&p);
                } else if let Ok(m) = e.metadata() {
                    total += m.len();
                }
            }
        }
        total
    }
    walk(&cache_dir())
}

/// 缓存上限 64 MiB，超出时按最近修改时间淘汰最旧的条目。
pub fn trim_cache(limit_bytes: u64) {
    let dir = cache_dir();
    let Ok(rd) = fs::read_dir(&dir) else { return };
    let mut entries: Vec<(PathBuf, u64, std::time::SystemTime)> = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        let meta = match e.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        let size = if p.is_dir() {
            let mut n = 0;
            if let Ok(inner) = fs::read_dir(&p) {
                for f in inner.flatten() {
                    n += f.metadata().map(|m| m.len()).unwrap_or(0);
                }
            }
            n
        } else {
            meta.len()
        };
        let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
        entries.push((p, size, mtime));
    }
    let mut total: u64 = entries.iter().map(|e| e.1).sum();
    if total <= limit_bytes {
        return;
    }
    entries.sort_by_key(|e| e.2);
    for (p, size, _) in entries {
        if total <= limit_bytes {
            break;
        }
        if p.is_dir() {
            let _ = fs::remove_dir_all(&p);
        } else {
            let _ = fs::remove_file(&p);
        }
        total = total.saturating_sub(size);
    }
}

fn copy_tree(from: &Path, to: &Path) -> Result<(), String> {
    fs::create_dir_all(to).map_err(|e| e.to_string())?;
    let rd = fs::read_dir(from).map_err(|e| format!("failed to read `{}`: {}", from.display(), e))?;
    for e in rd.flatten() {
        let p = e.path();
        let name = e.file_name();
        let dst = to.join(&name);
        if p.is_dir() {
            copy_tree(&p, &dst)?;
        } else {
            fs::copy(&p, &dst).map_err(|e| format!("failed to copy `{}`: {}", p.display(), e))?;
        }
    }
    Ok(())
}

/// 校验注册表条目的内容哈希与 ed25519 签名，并把内容放入全局缓存。
pub fn verify_and_cache(registry: &Path, entry: &IndexEntry) -> Result<PathBuf, String> {
    let store = registry.join("store").join(&entry.sha256);
    if !store.is_dir() {
        return Err(format!("registry store is missing `{}`", store.display()));
    }
    let actual = content_checksum(&store)?;
    if actual != entry.sha256 {
        return Err(format!("checksum mismatch for registry content `{}`", entry.sha256));
    }
    if !entry.pubkey.is_empty() {
        let pk = ed25519::unhex(&entry.pubkey)
            .filter(|v| v.len() == 32)
            .ok_or("invalid registry public key")?;
        let sig = ed25519::unhex(&entry.sig)
            .filter(|v| v.len() == 64)
            .ok_or("invalid registry signature")?;
        let mut pk32 = [0u8; 32];
        pk32.copy_from_slice(&pk);
        let mut sig64 = [0u8; 64];
        sig64.copy_from_slice(&sig);
        let digest = ed25519::unhex(&entry.sha256).unwrap_or_default();
        if !ed25519::verify(&pk32, &digest, &sig64) {
            return Err(format!("signature verification failed for `{}`", entry.sha256));
        }
    }
    let dest = cache_dir().join(&entry.sha256);
    if !dest.is_dir() {
        copy_tree(&store, &dest)?;
    }
    trim_cache(64 * 1024 * 1024);
    Ok(dest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_registry_is_rulanglabs() {
        let cfg = Config::default();
        assert_eq!(registry_location(&cfg, None).unwrap(), DEFAULT_REGISTRY);
        assert!(DEFAULT_REGISTRY.ends_with("/registry"));
    }

    #[test]
    fn parse_manifest_and_sources() {
        let text = r#"
# 注释
[package]
name = "demo"
version = "0.2.0"
entry = "src/main.ru"

[dependencies]
json = "1.2"
util = { path = "../util" }
mylib = { git = "https://example.com/mylib", rev = "abc123" }
http = { version = "0.4", registry = "corp" }
"#;
        let m = parse(text).unwrap();
        assert_eq!(m.name, "demo");
        assert_eq!(m.version, "0.2.0");
        assert!(matches!(m.dependencies.get("json"), Some(DepSource::Registry { .. })));
        assert!(matches!(m.dependencies.get("util"), Some(DepSource::Path(_))));
        assert!(matches!(m.dependencies.get("mylib"), Some(DepSource::Git { .. })));
    }

    #[test]
    fn config_mirror_and_registry_resolution() {
        let cfg = parse_config(
            r#"
[registries]
corp = { url = "https://packages.example.com/index" }

[source.default]
replace-with = "mirror"

[source.mirror]
registry = "/tmp/ru-mirror"
"#,
        );
        assert_eq!(registry_location(&cfg, Some("corp")).unwrap(), "https://packages.example.com/index");
        assert_eq!(registry_location(&cfg, None).unwrap(), "/tmp/ru-mirror");
    }

    #[test]
    fn version_requirements() {
        assert!(version_matches("1.2.3", "1.2"));
        assert!(version_matches("1.9.0", "1"));
        assert!(!version_matches("2.0.0", "1.2"));
        assert!(version_matches("0.4.1", "^0.4"));
        assert!(version_matches("1.2.3", "=1.2.3"));
        assert!(!version_matches("1.2.4", "=1.2.3"));
    }
}

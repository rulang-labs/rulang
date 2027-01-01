//! P9-6：`ruc self-update` —— 读取 GitHub Release，按平台挑产物、下载、校验 SHA-256，再原子替换自身。
//!
//! 流程：`latest.json` / GitHub API → `tag_name` 与资产列表 → 下载归档与其 `.sha256` →
//! 校验通过后才解包并替换，任何一步失败都不会改动现有二进制。
//! `https://` 走系统 `curl`（零外部依赖的折中）；`http://` 用内置最简 HTTP GET（便于离线镜像与测试）。

use std::fs;
use std::path::Path;
use std::process::Command;

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
const RELEASES_LATEST: &str = "https://api.github.com/repos/rulang-labs/rulang/releases/latest";

/// 当前平台的归档产物名，与 `.github/workflows/release.yml` 的 artifact 命名一致。
pub fn asset_name() -> String {
    let os = match std::env::consts::OS {
        "macos" => "macos",
        "windows" => "windows",
        _ => "linux",
    };
    let arch = if std::env::consts::ARCH == "aarch64" { "aarch64" } else { "x86_64" };
    let ext = if std::env::consts::OS == "windows" { "zip" } else { "tar.gz" };
    format!("ruc-{}-{}.{}", os, arch, ext)
}

/// 归档里可执行文件的名字。
fn inner_binary_name(asset: &str) -> String {
    let stem = asset.strip_suffix(".tar.gz").or_else(|| asset.strip_suffix(".zip")).unwrap_or(asset);
    if std::env::consts::OS == "windows" {
        format!("{}.exe", stem)
    } else {
        stem.to_string()
    }
}

/// 在 JSON 文本中读取 `"key": "value"` 的字符串值。
pub fn json_string_field(text: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let mut at = 0;
    while let Some(i) = text[at..].find(&pat) {
        let start = at + i + pat.len();
        let rest = text[start..].trim_start();
        if let Some(r) = rest.strip_prefix(':') {
            let r = r.trim_start();
            if let Some(r) = r.strip_prefix('"') {
                let end = r.find('"')?;
                return Some(r[..end].to_string());
            }
        }
        at = start;
    }
    None
}

/// 在 Release JSON 的 assets 列表里找到指定名字的 `browser_download_url`。
pub fn asset_url(json: &str, name: &str) -> Option<String> {
    let needle = format!("\"name\": \"{}\"", name);
    let needle2 = format!("\"name\":\"{}\"", name);
    let idx = json.find(&needle).or_else(|| json.find(&needle2))?;
    let rest = &json[idx..];
    let k = rest.find("\"browser_download_url\"")?;
    json_string_field(&rest[k..], "browser_download_url")
}

fn http_get_plain(url: &str) -> Result<Vec<u8>, String> {
    use std::io::{Read, Write};
    let rest = url.strip_prefix("http://").ok_or("expected http:// url")?;
    let (host_port, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let addr = if host_port.contains(':') { host_port.to_string() } else { format!("{}:80", host_port) };
    let mut stream = std::net::TcpStream::connect(&addr)
        .map_err(|e| format!("failed to connect to {}: {}", addr, e))?;
    let req = format!("GET {} HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n", path, host_port);
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).map_err(|e| e.to_string())?;
    let sep = resp.windows(4).position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let head = String::from_utf8_lossy(&resp[..sep]).to_string();
    if !(head.starts_with("HTTP/1.0 200") || head.starts_with("HTTP/1.1 200")) {
        return Err(format!("http error: {}", head.lines().next().unwrap_or("")));
    }
    Ok(resp[sep + 4..].to_vec())
}

fn http_get(url: &str) -> Result<Vec<u8>, String> {
    if url.starts_with("http://") {
        return http_get_plain(url);
    }
    if url.starts_with("https://") {
        let out = Command::new("curl")
            .args(["-fsSL", url])
            .output()
            .map_err(|e| format!("https download needs `curl`: {}", e))?;
        if !out.status.success() {
            return Err(format!("download failed for `{}`: {}", url, String::from_utf8_lossy(&out.stderr).trim()));
        }
        return Ok(out.stdout);
    }
    Err(format!("unsupported URL `{}`", url))
}

/// 解析 `<sha256>  <name>` 形式的校验文件，返回第一个十六进制摘要。
fn parse_sha256_file(text: &str) -> Option<String> {
    text.lines()
        .filter_map(|l| l.split_whitespace().next())
        .find(|t| t.len() == 64 && t.chars().all(|c| c.is_ascii_hexdigit()))
        .map(|s| s.to_ascii_lowercase())
}

fn sha256_hex(data: &[u8]) -> String {
    crate::ed25519::hex(&crate::ed25519::sha256(data))
}

pub fn run(args: &[String]) -> Result<(), String> {
    let mut check = false;
    let mut base: Option<String> = None;
    let mut install_to: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--check" => check = true,
            "--base" => {
                i += 1;
                base = Some(args.get(i).cloned().ok_or("--base needs a url")?);
            }
            "--install-to" => {
                i += 1;
                install_to = Some(args.get(i).cloned().ok_or("--install-to needs a path")?);
            }
            x => return Err(format!("unknown self-update option `{}`", x)),
        }
        i += 1;
    }
    let latest_url = match &base {
        Some(b) => format!("{}/latest.json", b.trim_end_matches('/')),
        None => RELEASES_LATEST.to_string(),
    };
    let json = String::from_utf8_lossy(&http_get(&latest_url)?).to_string();
    let tag = json_string_field(&json, "tag_name").ok_or("release metadata has no `tag_name`")?;
    let version = tag.trim_start_matches('v').to_string();
    if check {
        println!("current {}", CURRENT_VERSION);
        println!("latest {}", version);
        return Ok(());
    }
    if version == CURRENT_VERSION {
        println!("already up to date ({})", version);
        return Ok(());
    }
    let asset = asset_name();
    let url = asset_url(&json, &asset)
        .ok_or_else(|| format!("release {} has no asset `{}` for this platform", tag, asset))?;
    let archive = http_get(&url)?;
    let sha_text = String::from_utf8_lossy(&http_get(&format!("{}.sha256", url))?).to_string();
    let expected = parse_sha256_file(&sha_text)
        .ok_or_else(|| "release checksum file has no sha256 digest".to_string())?;
    let actual = sha256_hex(&archive);
    if actual != expected {
        return Err(format!("checksum mismatch for `{}`: expected {} but got {} (binary left untouched)", asset, expected, actual));
    }

    // 校验通过：解包到临时目录，取其中的可执行文件
    let tmp = std::env::temp_dir().join(format!("ruc-self-update-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).map_err(|e| format!("failed to create `{}`: {}", tmp.display(), e))?;
    let archive_path = tmp.join(&asset);
    fs::write(&archive_path, &archive).map_err(|e| e.to_string())?;
    let status = Command::new("tar")
        .arg("-xf").arg(&archive_path).arg("-C").arg(&tmp)
        .status()
        .map_err(|e| format!("failed to run `tar`: {}", e))?;
    if !status.success() {
        return Err(format!("failed to extract `{}` (tar exited with {})", asset, status.code().unwrap_or(-1)));
    }
    let inner = tmp.join(inner_binary_name(&asset));
    if !inner.is_file() {
        return Err(format!("archive `{}` does not contain `{}`", asset, inner_binary_name(&asset)));
    }
    let target = match install_to {
        Some(p) => p,
        None => std::env::current_exe().map_err(|e| e.to_string())?.display().to_string(),
    };
    let staged = format!("{}.new", target);
    fs::copy(&inner, &staged).map_err(|e| format!("failed to write `{}`: {}", staged, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&staged, fs::Permissions::from_mode(0o755));
    }
    fs::rename(&staged, &target).map_err(|e| format!("failed to replace `{}`: {}", target, e))?;
    println!("updated to {} -> {}", version, target);
    Ok(())
}

/// 测试用：从命令行拿不到平台时也能检查资产名格式。
pub fn platform_asset_matches_shape(name: &str) -> bool {
    Path::new(name).extension().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asset_name_has_platform_shape() {
        let name = asset_name();
        assert!(name.starts_with("ruc-"), "{}", name);
        assert!(name.ends_with(".tar.gz") || name.ends_with(".zip"), "{}", name);
        assert!(platform_asset_matches_shape(&name));
    }

    #[test]
    fn json_fields_are_parsed() {
        let json = r#"{"tag_name": "v1.2.3", "assets": [{"name": "ruc-linux-x86_64.tar.gz", "browser_download_url": "http://x/y"}]}"#;
        assert_eq!(json_string_field(json, "tag_name").as_deref(), Some("v1.2.3"));
        assert_eq!(asset_url(json, "ruc-linux-x86_64.tar.gz").as_deref(), Some("http://x/y"));
        assert!(asset_url(json, "nope").is_none());
    }

    #[test]
    fn sha256_file_parses() {
        let t = format!("{}  ruc-linux-x86_64.tar.gz\n", "a".repeat(64));
        assert_eq!(parse_sha256_file(&t).unwrap(), "a".repeat(64));
        assert!(parse_sha256_file("garbage\n").is_none());
    }
}

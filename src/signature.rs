//! P6-8：`.rui` 契约与实现产物（`.rubc` / `.a`）的离线 ed25519 签名与验签。
//!
//! 签名文本格式（纯文本，可随包分发）：
//! ```text
//! rucsig1
//! pubkey <64 位十六进制公钥>
//! digest <64 位十六进制包摘要>
//! files <文件名1>,<文件名2>
//! sig <128 位十六进制签名>
//! ```
//! 包摘要 = 按文件名排序后，对每个文件 `sha256  文件名\n` 拼接再做一次 SHA-256，
//! 这样「契约 + 产物」被同一个签名绑定：替换任意一个文件都会让摘要失效。

use crate::ed25519;

/// 由一组 `(文件名, 内容)` 计算包摘要。
pub fn bundle_digest(files: &[(String, Vec<u8>)]) -> [u8; 32] {
    let mut sorted: Vec<&(String, Vec<u8>)> = files.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut text = String::new();
    for (name, data) in sorted {
        let h = ed25519::sha256(data);
        text.push_str(&ed25519::hex(&h));
        text.push_str("  ");
        text.push_str(name);
        text.push('\n');
    }
    ed25519::sha256(text.as_bytes())
}

/// 用私钥种子对文件集合签名，返回签名文本。
pub fn sign_files(seed: &[u8; 32], files: &[(String, Vec<u8>)]) -> String {
    let digest = bundle_digest(files);
    let pk = ed25519::public_key(seed);
    let sig = ed25519::sign(seed, &digest);
    let mut names: Vec<String> = files.iter().map(|(n, _)| n.clone()).collect();
    names.sort();
    format!(
        "rusig1\npubkey {}\ndigest {}\nfiles {}\nsig {}\n",
        ed25519::hex(&pk),
        ed25519::hex(&digest),
        names.join(","),
        ed25519::hex(&sig),
    )
}

/// 校验签名文本与文件集合是否匹配。成功返回公钥十六进制。
pub fn verify_files(text: &str, files: &[(String, Vec<u8>)]) -> Result<String, String> {
    let mut pubkey: Option<String> = None;
    let mut digest_field: Option<String> = None;
    let mut sig_field: Option<String> = None;
    let mut header = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line == "rusig1" {
            header = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix("pubkey ") {
            pubkey = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("digest ") {
            digest_field = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("sig ") {
            sig_field = Some(rest.trim().to_string());
        } else if line.starts_with("files ") {
            // 文件清单由校验方传入，这里只做存在性检查
        } else {
            return Err(format!("unknown signature line `{}`", line));
        }
    }
    if !header {
        return Err("not a rucsig1 signature (missing header)".to_string());
    }
    let pubkey = pubkey.ok_or("signature is missing `pubkey`")?;
    let digest_field = digest_field.ok_or("signature is missing `digest`")?;
    let sig_field = sig_field.ok_or("signature is missing `sig`")?;
    let pk_bytes: Vec<u8> = ed25519::unhex(&pubkey).ok_or("invalid public key hex")?;
    if pk_bytes.len() != 32 {
        return Err("public key must be 32 bytes".to_string());
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&pk_bytes);
    let sig_bytes: Vec<u8> = ed25519::unhex(&sig_field).ok_or("invalid signature hex")?;
    if sig_bytes.len() != 64 {
        return Err("signature must be 64 bytes".to_string());
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sig_bytes);

    let digest = bundle_digest(files);
    let digest_hex = ed25519::hex(&digest);
    if digest_hex != digest_field.to_lowercase() {
        return Err(format!("digest mismatch: signature says `{}` but files hash to `{}`", digest_field, digest_hex));
    }
    if !ed25519::verify(&pk, &digest, &sig) {
        return Err("ed25519 signature verification failed".to_string());
    }
    Ok(pubkey)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed() -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        s
    }

    fn files() -> Vec<(String, Vec<u8>)> {
        vec![
            ("lib.rui".to_string(), b"package lib 0.1.0\n".to_vec()),
            ("lib.rubc".to_string(), vec![1, 2, 3, 4]),
        ]
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let text = sign_files(&seed(), &files());
        let pk = verify_files(&text, &files()).expect("verify failed");
        assert_eq!(pk, ed25519::hex(&ed25519::public_key(&seed())));
    }

    #[test]
    fn tampered_artifact_is_rejected() {
        let text = sign_files(&seed(), &files());
        let mut bad = files();
        bad[1].1.push(9);
        let err = verify_files(&text, &bad).unwrap_err();
        assert!(err.contains("digest mismatch"), "{}", err);
    }

    #[test]
    fn wrong_key_is_rejected() {
        let text = sign_files(&seed(), &files());
        let mut other = [0u8; 32];
        other[0] = 42;
        let pk = ed25519::public_key(&other);
        let mut tampered = text.clone();
        let pk_hex = ed25519::hex(&pk);
        tampered = tampered.replace(
            &ed25519::hex(&ed25519::public_key(&seed())),
            &pk_hex,
        );
        assert!(verify_files(&tampered, &files()).is_err());
    }

    #[test]
    fn order_of_files_does_not_matter() {
        let text = sign_files(&seed(), &files());
        let mut rev = files();
        rev.reverse();
        assert!(verify_files(&text, &rev).is_ok());
    }
}

//! CPU 特性级别（`--cpu`）：为目标后端按 CPU 选择指令预留的特性矩阵。
//!
//! 当前后端默认输出基线代码（x86-64 以 SSE2 为基线、AArch64 以 ARMv8-A 为基线），
//! 这里先把可选的特性级别固定下来并做校验，供后续按级别做指令选择。

#[derive(Clone, Copy, Debug)]
pub struct CpuLevel {
    pub name: &'static str,
    /// 目标架构：`x86_64` / `aarch64`
    pub arch: &'static str,
    pub features: &'static [&'static str],
}

pub const LEVELS: &[CpuLevel] = &[
    CpuLevel { name: "x86-64", arch: "x86_64", features: &["sse2"] },
    CpuLevel { name: "x86-64-v2", arch: "x86_64", features: &["sse2", "sse4_2", "popcnt"] },
    CpuLevel {
        name: "x86-64-v3", arch: "x86_64",
        features: &["sse2", "sse4_2", "popcnt", "avx", "avx2", "bmi2"],
    },
    CpuLevel { name: "armv8-a", arch: "aarch64", features: &["neon"] },
    CpuLevel { name: "armv8.2-a", arch: "aarch64", features: &["neon", "lse"] },
];

pub fn level_for_arch(arch: &str) -> &'static CpuLevel {
    for l in LEVELS {
        if l.arch == arch {
            return l;
        }
    }
    &LEVELS[0]
}

/// 解析 `--cpu`；给定目标架构时校验级别属于该架构。
pub fn parse(name: &str, arch: &str) -> Result<&'static CpuLevel, String> {
    for l in LEVELS {
        if l.name == name {
            if l.arch != arch {
                return Err(format!("cpu level `{}` is for {}, but the target is {}", name, l.arch, arch));
            }
            return Ok(l);
        }
    }
    Err(format!("unknown cpu level `{}`; supported: {}", name, names()))
}

pub fn names() -> String {
    LEVELS.iter().map(|l| l.name).collect::<Vec<_>>().join(", ")
}

pub fn describe() -> String {
    let mut out = String::new();
    for l in LEVELS {
        out.push_str(&format!("  {:<12} {:<8} {}\n", l.name, l.arch, l.features.join(" ")));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_checks_arch() {
        assert!(parse("x86-64-v3", "x86_64").is_ok());
        assert!(parse("armv8-a", "aarch64").is_ok());
        assert!(parse("x86-64", "aarch64").is_err());
        assert!(parse("no-such", "x86_64").is_err());
    }
}

#[cfg(test)]
mod describe_tests {
    use super::*;

    #[test]
    fn describe_lists_levels() {
        let text = describe();
        assert!(text.contains("x86-64-v3"));
        assert!(text.contains("armv8.2-a"));
        assert!(names().contains("armv8-a"));
    }
}

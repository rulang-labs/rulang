use rust_monoid_lex::{monoid_corpus, monoid_states, reference_states, CHUNK};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

fn collect_rs_files(root: &Path, limit: usize, max_bytes: u64) -> Vec<PathBuf> {
    let mut stack = vec![root.to_path_buf()];
    let mut files = Vec::new();
    let mut total = 0u64;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        let mut children: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
        children.sort();
        for p in children {
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|s| s.to_str()) == Some("rs") {
                if let Ok(md) = fs::metadata(&p) {
                    if total + md.len() > max_bytes {
                        continue;
                    }
                    total += md.len();
                }
                files.push(p);
                if files.len() >= limit {
                    return files;
                }
            }
        }
    }
    files
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut corpus = None;
    let mut limit_files = 2000usize;
    let mut max_bytes = 80u64 * 1024 * 1024;
    let mut threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
    let mut per_file = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--corpus" if i + 1 < args.len() => {
                corpus = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--limit-files" if i + 1 < args.len() => {
                limit_files = args[i + 1].parse().unwrap();
                i += 2;
            }
            "--max-bytes" if i + 1 < args.len() => {
                max_bytes = args[i + 1].parse::<u64>().unwrap() * 1024 * 1024;
                i += 2;
            }
            "--threads" if i + 1 < args.len() => {
                threads = args[i + 1].parse().unwrap();
                i += 2;
            }
            "--per-file" => {
                per_file = true;
                i += 1;
            }
            _ => {
                eprintln!("usage: rust_monoid_lex [--corpus DIR] [--limit-files N] [--max-bytes MB] [--threads N] [--per-file]");
                return;
            }
        }
    }

    let home = env::var("USERPROFILE").or_else(|_| env::var("HOME")).unwrap_or_default();
    let corpus = corpus.unwrap_or_else(|| PathBuf::from(home).join(".cargo/registry/src"));
    let files = collect_rs_files(&corpus, limit_files, max_bytes);
    if files.is_empty() {
        eprintln!("no .rs files found under {}", corpus.display());
        return;
    }

    let sources: Vec<Vec<u8>> = files.iter().filter_map(|p| fs::read(p).ok()).collect();
    let total_bytes: u64 = sources.iter().map(|s| s.len() as u64).sum();
    let n_chunks = sources.iter().map(|s| (s.len() + CHUNK - 1) / CHUNK).sum::<usize>();
    println!("corpus: {}", corpus.display());
    println!("files: {}   bytes: {:.2} MB   chunks: {}   threads: {}   chunk: {} B",
        sources.len(), total_bytes as f64 / (1024.0 * 1024.0), n_chunks, threads, CHUNK);

    // Oracle: sequential exact Rust lexical state scan, concatenated
    let t0 = Instant::now();
    let mut ref_all = Vec::with_capacity(total_bytes as usize);
    let mut sink = 0u64;
    for src in &sources {
        let out = reference_states(src);
        sink = sink.wrapping_add(out.len() as u64);
        ref_all.extend(out);
    }
    let ref_dur = t0.elapsed();

    // Candidate: batched VFS-style parallel monoid prefix scan (one launch over whole corpus)
    let t1 = Instant::now();
    let (got, chunks, ovf) = monoid_corpus(&sources, threads);
    let monoid_dur = t1.elapsed();

    let mb = total_bytes as f64 / (1024.0 * 1024.0);
    let mismatch = got.iter().zip(ref_all.iter()).filter(|(a, b)| a != b).count();
    println!("------------------------------------------------------------");
    println!("sequential reference : {:>8.3} s  ({:.1} MB/s)", ref_dur.as_secs_f64(), mb / ref_dur.as_secs_f64().max(1e-9));
    println!("monoid (batched VFS) : {:>8.3} s  ({:.1} MB/s)", monoid_dur.as_secs_f64(), mb / monoid_dur.as_secs_f64().max(1e-9));
    println!("speedup (CPU proxy)  : {:.2}x", ref_dur.as_secs_f64() / monoid_dur.as_secs_f64().max(1e-9));
    println!("chunks: {}   state mismatches: {}   overflow bytes: {} ({:.6}%)",
        chunks, mismatch, ovf, 100.0 * ovf as f64 / total_bytes.max(1) as f64);
    println!("oracle checksum: {}", sink);

    if per_file {
        let t2 = Instant::now();
        let mut pf_mismatch = 0usize;
        for (p, src) in files.iter().zip(sources.iter()) {
            let (got, _, _) = monoid_states(src, threads);
            let want = reference_states(src);
            if got != want {
                pf_mismatch += 1;
                eprintln!("per-file mismatch: {}", p.display());
            }
        }
        let pf_dur = t2.elapsed();
        println!("monoid (per-file)    : {:>8.3} s  ({:.1} MB/s), mismatched files: {}",
            pf_dur.as_secs_f64(), mb / pf_dur.as_secs_f64().max(1e-9), pf_mismatch);
    }
}

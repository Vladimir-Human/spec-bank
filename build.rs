// START_MODULE_CONTRACT
// Module: M-BUILD-SCRIPT
// Purpose: Cargo build script computing the canonical 64-hex normalized-LF `BUILT_SOURCE_SHA256`
//   over the exact normative SpecBank source tree (matching `src/main.rs` and `verify.mjs` byte-for-byte)
//   and embedding toolchain/profile/target provenance into `OUT_DIR/built_provenance.rs` (A-S-06).
// Scope: Pure-std FIPS 180-4 SHA-256, normative tree walk, `cargo:rerun-if-changed` emission for
//   every normative file and directory, zero env overrides for source hash.
// Depends: std only (zero build-dependencies so Cargo.lock stays frozen under `--locked`).
// Links: M-CLI, M-VERIFY, R-EVIDENCE.code-hash-bound
// END_MODULE_CONTRACT

use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

// START_BLOCK_PURE_SHA256
struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (word, &chunk) in w.iter_mut().zip(block.as_chunks::<4>().0.iter()) {
            *word = u32::from_be_bytes(chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (&k, &wi) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self
            .total_len
            .checked_add(data.len() as u64)
            .expect("sha256 len overflow");
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let blk = self.buf;
                Self::compress(&mut self.state, &blk);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let blk: [u8; 64] = data[..64].try_into().expect("64-byte block");
            Self::compress(&mut self.state, &blk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize_hex(mut self) -> String {
        let bit_len = self
            .total_len
            .checked_mul(8)
            .expect("sha256 bit_len overflow");
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let blk = self.buf;
            Self::compress(&mut self.state, &blk);
            self.buf = [0u8; 64];
            self.buf_len = 0;
        } else {
            for b in &mut self.buf[self.buf_len..56] {
                *b = 0;
            }
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.buf;
        Self::compress(&mut self.state, &blk);

        let mut hex = String::with_capacity(64);
        for word in self.state {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{word:08x}");
        }
        hex
    }
}

fn self_test_sha256() {
    let h_empty = Sha256::new().finalize_hex();
    assert_eq!(
        h_empty,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    let mut h = Sha256::new();
    h.update(b"abc");
    assert_eq!(
        h.finalize_hex(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
// END_BLOCK_PURE_SHA256

// START_BLOCK_NORMATIVE_TREE
fn normalize_lf_bytes(raw: &[u8]) -> Vec<u8> {
    if raw.contains(&0) {
        return raw.to_vec();
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\r' && i + 1 < raw.len() && raw[i + 1] == b'\n' {
            i += 1;
            continue;
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

fn rel_to_norm_key(rel_native: &Path) -> String {
    let mut parts = Vec::new();
    for comp in rel_native.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().unwrap_or_else(|| {
                    panic!("non-UTF-8 normative path: {}", rel_native.display())
                });
                assert!(
                    !s.contains('/') && !s.contains('\\'),
                    "ambiguous path separator in normative entry: {s}"
                );
                parts.push(s.to_string());
            }
            _ => panic!(
                "unexpected path component in normative tree: {}",
                rel_native.display()
            ),
        }
    }
    parts.join("/")
}

fn walk_normative(
    dir: &Path,
    root: &Path,
    out: &mut Vec<(String, PathBuf)>,
    rerun_dirs: &mut Vec<String>,
) {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
        Ok(_) => panic!(
            "normative code directory is not a regular directory: {}",
            dir.display()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => panic!("failed inspecting normative dir {}: {e}", dir.display()),
    }
    if let Ok(rel_dir) = dir.strip_prefix(root) {
        let norm_dir = rel_to_norm_key(rel_dir);
        if !norm_dir.is_empty() {
            rerun_dirs.push(norm_dir);
        }
    }
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed reading normative dir {}: {e}", dir.display()))
        .collect::<std::io::Result<Vec<_>>>()
        .unwrap_or_else(|e| panic!("failed iterating normative dir {}: {e}", dir.display()));
    entries.sort_by_key(|a| a.file_name());
    for ent in entries {
        let name = ent.file_name();
        let name_s = name.to_string_lossy();
        if matches!(
            name_s.as_ref(),
            ".git" | "target" | "state" | "__pycache__" | "node_modules" | ".tmp"
        ) {
            continue;
        }
        let path = ent.path();
        let meta = fs::symlink_metadata(&path)
            .unwrap_or_else(|e| panic!("symlink_metadata failed on {}: {e}", path.display()));
        assert!(
            !meta.file_type().is_symlink(),
            "symlink forbidden in normative code tree: {}",
            path.display()
        );
        if meta.is_dir() {
            walk_normative(&path, root, out, rerun_dirs);
        } else if meta.is_file() {
            let rel_native = path
                .strip_prefix(root)
                .unwrap_or_else(|e| panic!("strip_prefix failed on {}: {e}", path.display()))
                .to_path_buf();
            let norm_key = rel_to_norm_key(&rel_native);
            out.push((norm_key, rel_native));
        } else {
            panic!(
                "unexpected non-regular entry in normative code tree: {}",
                path.display()
            );
        }
    }
}

fn probe_rustc_version() -> String {
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    match Command::new(rustc).arg("--version").output() {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()
            .unwrap_or("unknown")
            .trim()
            .to_string(),
        _ => "unknown".to_string(),
    }
}
// END_BLOCK_NORMATIVE_TREE

fn main() {
    self_test_sha256();

    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));

    let mut rels: Vec<(String, PathBuf)> = Vec::new();
    let mut rerun_dirs: Vec<String> = Vec::new();

    for d in [".grace/context", ".grace/graph", ".grace/verification"] {
        if root.join(d).is_dir() {
            rerun_dirs.push(d.to_string());
        }
    }

    for single in [
        "Cargo.toml",
        "Cargo.lock",
        "build.rs",
        "verify.mjs",
        ".grace/context/requirements.xml",
        ".grace/graph/index.xml",
        ".grace/verification/index.xml",
    ] {
        println!("cargo:rerun-if-changed={single}");
        let p = root.join(single);
        match fs::symlink_metadata(&p) {
            Ok(m) if m.is_file() && !m.file_type().is_symlink() => {
                rels.push((single.to_string(), PathBuf::from(single)));
            }
            Ok(m) if m.file_type().is_symlink() => {
                panic!("symlink forbidden for normative file: {single}");
            }
            Ok(_) => {
                panic!("mandatory normative path is not a regular file: {single}");
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if matches!(single, "Cargo.toml" | "build.rs") {
                    panic!("mandatory normative file missing: {single}");
                }
            }
            Err(e) => panic!("failed reading metadata for {single}: {e}"),
        }
    }

    for dir in [
        "src",
        "include",
        "tests",
        "pilots",
        "web",
        "templates",
        "fixtures",
        "crates",
        "sdk",
        "integrations",
        "custom-pilots",
    ] {
        println!("cargo:rerun-if-changed={dir}");
        walk_normative(&root.join(dir), &root, &mut rels, &mut rerun_dirs);
    }

    rels.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    rels.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
    for pair in rels.windows(2) {
        assert!(
            pair[0].0 != pair[1].0,
            "duplicate normalized normative key: {}",
            pair[0].0
        );
    }

    rerun_dirs.sort();
    rerun_dirs.dedup();
    for d in &rerun_dirs {
        println!("cargo:rerun-if-changed={d}");
    }

    let mut hasher = Sha256::new();
    for (norm_key, native_rel) in &rels {
        println!("cargo:rerun-if-changed={norm_key}");
        let raw = fs::read(root.join(native_rel))
            .unwrap_or_else(|e| panic!("failed reading normative file {norm_key}: {e}"));
        let norm = normalize_lf_bytes(&raw);
        hasher.update(norm_key.as_bytes());
        hasher.update(b"\n");
        hasher.update(&norm);
    }
    let full_sha256 = hasher.finalize_hex();
    let file_count = rels.len();
    let rustc_ver = probe_rustc_version();
    let profile = env::var("PROFILE").unwrap_or_else(|_| "unknown".to_string());
    let target = env::var("TARGET").unwrap_or_else(|_| "unknown".to_string());

    let generated = format!(
        "// Auto-generated by build.rs (A-S-06). Do not edit.\n\
         pub const BUILT_SOURCE_SHA256: &str = {full_sha256:?};\n\
         pub const BUILT_SOURCE_FILE_COUNT: usize = {file_count};\n\
         pub const BUILT_RUSTC_VERSION: &str = {rustc_ver:?};\n\
         pub const BUILT_PROFILE: &str = {profile:?};\n\
         pub const BUILT_TARGET: &str = {target:?};\n"
    );

    let dest = out_dir.join("built_provenance.rs");
    let unchanged = fs::read_to_string(&dest).ok().as_deref() == Some(generated.as_str());
    if !unchanged {
        fs::write(&dest, generated).expect("write built_provenance.rs");
    }
}

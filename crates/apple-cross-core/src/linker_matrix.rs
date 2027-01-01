// SPDX-License-Identifier: Apache-2.0
//! Multi-Linker Discovery, Capability Probing & Darwin `dyld` Format Matrix
//! (`apple-cross-core linker-probe`).
//!
//! Probes all 6 Mach-O linker backends usable across Linux, Windows, Android Termux,
//! HarmonyOS 7, and iOS/iPadOS `a-Shell` WASI, alongside target Darwin dynamic linker
//! (`dyld4` Chained Fixups vs `dyld2/dyld3` `LC_DYLD_INFO_ONLY` opcodes) support:
//!   1. `direct` (`apple-cross-core gpu-direct-link`): Built-in pure-Rust zero-`lld` in-memory linker
//!      supporting `MH_EXECUTE` (`0x2`), `MH_DYLIB` (`0x6`), `.framework`, and `MH_BUNDLE` (`0x8`)
//!      across `arm64`, `x86_64`, and `Universal2`, plus `dyld4` (`LC_DYLD_CHAINED_FIXUPS`),
//!      `dyld2/dyld3` (`LC_DYLD_INFO_ONLY`), `LC_ID_DYLIB`, `LC_RPATH`, `LC_LOAD_WEAK_DYLIB`,
//!      `LC_REEXPORT_DYLIB`, and custom `LC_LOAD_DYLINKER`.
//!   2. `ld64.lld`: Host LLVM Mach-O linker (`ld64.lld-23` .. `ld64.lld-18` / `ld64.lld`).
//!   3. `ld64-lld.wasm`: WASI WebAssembly Mach-O linker (`llvm-apple-wasi`) for unjailbroken `a-Shell`.
//!   4. `zig-macho`: Self-contained Zig Mach-O linker (`zig cc -target arm64-macos` / `zld`).
//!   5. `sold`: Mach-O-capable `sold` / `ld64.mold` high-concurrency linker (distinguished from ELF-only `mold`).
//!   6. `cctools-ld64`: Classic `*-apple-darwin*-ld` / `ld64` / `ld_prime`.

use serde::{Deserialize, Serialize};
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkerBackendEntry {
    pub id: String,
    pub display_name: String,
    pub available: bool,
    pub binary_path: Option<String>,
    pub version_hint: Option<String>,
    pub macho_filetypes: Vec<String>,
    pub architectures: Vec<String>,
    pub dyld_formats: Vec<String>,
    pub supports_cpp_eh_unwind: bool,
    pub zero_subprocess_in_memory: bool,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkerProbeReport {
    pub ok: bool,
    pub recommended_fast_path: String,
    pub recommended_full_fallback: String,
    pub available_count: usize,
    pub target_dyld_formats_supported: Vec<String>,
    pub target_dyld_load_commands: Vec<String>,
    pub backends: Vec<LinkerBackendEntry>,
    pub elapsed_ms: f64,
}

fn find_exec_in_path(candidates: &[&str]) -> Option<PathBuf> {
    let path_var = env::var("PATH").ok()?;
    let sep = if cfg!(windows) { ';' } else { ':' };
    for dir in path_var.split(sep) {
        let d = dir.trim().trim_matches('"');
        if d.is_empty() {
            continue;
        }
        for name in candidates {
            for ext in if cfg!(windows) {
                &["", ".exe"][..]
            } else {
                &[""][..]
            } {
                let p = Path::new(d).join(format!("{name}{ext}"));
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn first_version_line(bin: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new(bin).args(args).output().ok()?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    combined
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|s| s.chars().take(120).collect())
}

pub fn run_linker_probe(repo_or_wasi_root: Option<&Path>) -> LinkerProbeReport {
    let t0 = Instant::now();
    let mut backends = Vec::with_capacity(6);

    // 1. Built-in Pure-Rust Stage 3 Zero-lld Direct Linker
    backends.push(LinkerBackendEntry {
        id: "direct".to_string(),
        display_name: "apple-cross-core Stage-3 In-Memory Direct Linker".to_string(),
        available: true,
        binary_path: env::current_exe()
            .ok()
            .map(|p| p.to_string_lossy().into_owned()),
        version_hint: Some(format!(
            "apple-cross-core {} (in-memory zero-lld)",
            core_macho::constants::ENGINE_VERSION
        )),
        macho_filetypes: vec![
            "MH_EXECUTE".to_string(),
            "MH_DYLIB (.dylib / .framework)".to_string(),
            "MH_BUNDLE (.clap / .vst3 / plugin)".to_string(),
            "MH_OBJECT (gpu-prelink ld -r)".to_string(),
        ],
        architectures: vec![
            "arm64".to_string(),
            "x86_64".to_string(),
            "Universal2 (parallel arm64+x86_64)".to_string(),
        ],
        dyld_formats: vec![
            "dyld4 (LC_DYLD_CHAINED_FIXUPS + LC_DYLD_EXPORTS_TRIE)".to_string(),
            "dyld2/dyld3 (LC_DYLD_INFO_ONLY rebase/bind bytecode + export trie)".to_string(),
            "dual (chained + legacy info)".to_string(),
        ],
        supports_cpp_eh_unwind: false,
        zero_subprocess_in_memory: true,
        notes: "Sub-millisecond in-memory linker for C, Rust (panic=abort), Lean 4, and simple ObjC; automatically fails open to ld64.lld on C++ EH unwinding.".to_string(),
    });

    // 2. Host LLVM ld64.lld
    let lld_hit = env::var("LD64_LLD_BIN")
        .ok()
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .or_else(|| {
            find_exec_in_path(&[
                "ld64.lld-23",
                "ld64.lld-22",
                "ld64.lld-21",
                "ld64.lld-20",
                "ld64.lld-19",
                "ld64.lld-18",
                "ld64.lld",
            ])
        });
    let lld_ver = lld_hit
        .as_deref()
        .and_then(|p| first_version_line(p, &["--version"]));
    backends.push(LinkerBackendEntry {
        id: "lld".to_string(),
        display_name: "LLVM ld64.lld (Multi-Threaded Mach-O Linker)".to_string(),
        available: lld_hit.is_some(),
        binary_path: lld_hit.as_ref().map(|p| p.to_string_lossy().into_owned()),
        version_hint: lld_ver,
        macho_filetypes: vec![
            "MH_EXECUTE".to_string(),
            "MH_DYLIB".to_string(),
            "MH_BUNDLE".to_string(),
            "MH_OBJECT (-r)".to_string(),
        ],
        architectures: vec![
            "arm64".to_string(),
            "arm64e".to_string(),
            "arm64_32".to_string(),
            "x86_64".to_string(),
        ],
        dyld_formats: vec![
            "dyld4 (LC_DYLD_CHAINED_FIXUPS)".to_string(),
            "dyld2/dyld3 (LC_DYLD_INFO_ONLY)".to_string(),
        ],
        supports_cpp_eh_unwind: true,
        zero_subprocess_in_memory: false,
        notes: "Primary full-featured fallback supporting Swift metadata, ObjC categories, ThinLTO, and C++ __unwind_info.".to_string(),
    });

    // 3. WASI ld64-lld.wasm
    let mut wasm_lld: Option<PathBuf> = env::var("APPLE_CROSS_LLD_WASM")
        .ok()
        .map(PathBuf::from)
        .filter(|p| p.is_file());
    if wasm_lld.is_none() {
        if let Some(root) = repo_or_wasi_root {
            for rel in ["dist-wasm/ld64-lld.wasm", "wasm/ld64-lld.wasm", "ld64-lld.wasm"] {
                let c = root.join(rel);
                if c.is_file() {
                    wasm_lld = Some(c);
                    break;
                }
            }
        }
    }
    backends.push(LinkerBackendEntry {
        id: "lld-wasm".to_string(),
        display_name: "LLVM ld64-lld.wasm (WASI Sandbox Linker)".to_string(),
        available: wasm_lld.is_some(),
        binary_path: wasm_lld.as_ref().map(|p| p.to_string_lossy().into_owned()),
        version_hint: wasm_lld.as_ref().map(|_| "llvm-apple-wasi wasm32-wasip1".to_string()),
        macho_filetypes: vec![
            "MH_EXECUTE".to_string(),
            "MH_DYLIB".to_string(),
            "MH_BUNDLE".to_string(),
        ],
        architectures: vec!["arm64".to_string(), "x86_64".to_string()],
        dyld_formats: vec![
            "dyld4 (LC_DYLD_CHAINED_FIXUPS)".to_string(),
            "dyld2/dyld3 (LC_DYLD_INFO_ONLY)".to_string(),
        ],
        supports_cpp_eh_unwind: true,
        zero_subprocess_in_memory: false,
        notes: "Runs inside iOS/iPadOS a-Shell WebKit Wasm JIT, wasmtime (.cwasm AOT), or Node node:wasi.".to_string(),
    });

    // 4. Zig built-in Mach-O linker (`zig cc -target *-macos` / `zld`)
    let zig_hit = find_exec_in_path(&["zig", "zld"]);
    let zig_ver = zig_hit
        .as_deref()
        .and_then(|p| first_version_line(p, &["version"]));
    backends.push(LinkerBackendEntry {
        id: "zig".to_string(),
        display_name: "Zig Self-Contained Mach-O Linker (zig ld64 / zld)".to_string(),
        available: zig_hit.is_some(),
        binary_path: zig_hit.as_ref().map(|p| p.to_string_lossy().into_owned()),
        version_hint: zig_ver,
        macho_filetypes: vec![
            "MH_EXECUTE".to_string(),
            "MH_DYLIB".to_string(),
        ],
        architectures: vec!["arm64".to_string(), "x86_64".to_string()],
        dyld_formats: vec![
            "dyld4 (LC_DYLD_CHAINED_FIXUPS)".to_string(),
            "dyld3 (LC_DYLD_INFO_ONLY)".to_string(),
        ],
        supports_cpp_eh_unwind: true,
        zero_subprocess_in_memory: false,
        notes: "Zero-LLVM-package single-binary Mach-O linker available whenever Zig 0.13+ is installed.".to_string(),
    });

    // 5. sold / mold Mach-O variant
    let sold_hit = find_exec_in_path(&["sold", "ld64.sold", "ld64.mold"]);
    let elf_only_mold = if sold_hit.is_none() {
        find_exec_in_path(&["mold"])
    } else {
        None
    };
    let sold_ver = sold_hit
        .as_deref()
        .and_then(|p| first_version_line(p, &["--version"]));
    backends.push(LinkerBackendEntry {
        id: "sold".to_string(),
        display_name: "sold (mold Mach-O Darwin Linker)".to_string(),
        available: sold_hit.is_some(),
        binary_path: sold_hit.as_ref().map(|p| p.to_string_lossy().into_owned()),
        version_hint: sold_ver,
        macho_filetypes: vec![
            "MH_EXECUTE".to_string(),
            "MH_DYLIB".to_string(),
            "MH_BUNDLE".to_string(),
        ],
        architectures: vec!["arm64".to_string(), "x86_64".to_string()],
        dyld_formats: vec!["dyld4 (LC_DYLD_CHAINED_FIXUPS)".to_string()],
        supports_cpp_eh_unwind: true,
        zero_subprocess_in_memory: false,
        notes: if elf_only_mold.is_some() {
            "Detected host `mold` (ELF-only upstream); install Mach-O `sold` / `ld64.mold` to unlock Darwin linking.".to_string()
        } else {
            "Optional high-parallelism Darwin linker backend (`APPLE_CROSS_LINKER_BACKEND=sold`).".to_string()
        },
    });

    // 6. cctools-port classic ld64 / ld_prime
    let cctools_hit = find_exec_in_path(&[
        "arm64-apple-darwin-ld",
        "aarch64-apple-darwin-ld",
        "x86_64-apple-darwin-ld",
        "ld_prime",
    ]);
    let cctools_ver = cctools_hit
        .as_deref()
        .and_then(|p| first_version_line(p, &["-v"]));
    backends.push(LinkerBackendEntry {
        id: "cctools-ld64".to_string(),
        display_name: "cctools-port Classic ld64 / ld_prime".to_string(),
        available: cctools_hit.is_some(),
        binary_path: cctools_hit.as_ref().map(|p| p.to_string_lossy().into_owned()),
        version_hint: cctools_ver,
        macho_filetypes: vec![
            "MH_EXECUTE".to_string(),
            "MH_DYLIB".to_string(),
            "MH_BUNDLE".to_string(),
            "MH_OBJECT (-r)".to_string(),
        ],
        architectures: vec!["arm64".to_string(), "x86_64".to_string()],
        dyld_formats: vec![
            "dyld2/dyld3 (LC_DYLD_INFO_ONLY)".to_string(),
            "dyld4 (LC_DYLD_CHAINED_FIXUPS)".to_string(),
        ],
        supports_cpp_eh_unwind: true,
        zero_subprocess_in_memory: false,
        notes: "Legacy Apple ld64 compatibility backend for older Objective-C / bitcode projects.".to_string(),
    });

    let available_count = backends.iter().filter(|b| b.available).count();
    let full_fb = if backends[1].available {
        "lld"
    } else if backends[3].available {
        "zig"
    } else if backends[4].available {
        "sold"
    } else if backends[5].available {
        "cctools-ld64"
    } else if backends[2].available {
        "lld-wasm"
    } else {
        "direct"
    };

    LinkerProbeReport {
        ok: true,
        recommended_fast_path: "direct".to_string(),
        recommended_full_fallback: full_fb.to_string(),
        available_count,
        target_dyld_formats_supported: vec![
            "dyld4: LC_DYLD_CHAINED_FIXUPS (0x80000034) + LC_DYLD_EXPORTS_TRIE (0x80000033)".to_string(),
            "dyld2/dyld3: LC_DYLD_INFO_ONLY (0x80000022) compressed rebase/bind opcodes + export trie".to_string(),
            "dual: Simultaneous LC_DYLD_CHAINED_FIXUPS + LC_DYLD_EXPORTS_TRIE + custom LC_LOAD_DYLINKER".to_string(),
        ],
        target_dyld_load_commands: vec![
            "LC_LOAD_DYLINKER (0x0E — /usr/lib/dyld or custom dynamic loader)".to_string(),
            "LC_ID_DYLIB (0x0D — @rpath/*.dylib & @rpath/*.framework/*)".to_string(),
            "LC_LOAD_DYLIB (0x0C)".to_string(),
            "LC_LOAD_WEAK_DYLIB (0x80000018 — weak: / -weak_framework)".to_string(),
            "LC_REEXPORT_DYLIB (0x8000001F — reexport: / -reexport_library)".to_string(),
            "LC_RPATH (0x8000001C — @executable_path / @loader_path search paths)".to_string(),
        ],
        backends,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    }
}

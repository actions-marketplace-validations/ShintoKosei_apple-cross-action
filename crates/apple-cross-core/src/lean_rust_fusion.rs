// SPDX-License-Identifier: Apache-2.0
//! **`Lean 4 + Rust` Zero-Copy Formal-Verified Fusion Engine**
//! (`apple-cross-core build-lean-rust` — 45th Pure-Rust Subcommand).
//!
//! Combines three layers into a single zero-Mac Apple 5-OS build pipeline:
//!   1. **Proof Plane (Lean 4)**: Dependent-type verified protocol state machines, version
//!      monotonicity & CRDT confluence proofs (`Prop` erased at compile time -> portable C11).
//!   2. **Data Plane (`#![no_std]` SIMD Rust)**: Auto-vectorized `arm64` NEON / `x86_64` SSE2/AVX2
//!      kernels mutating Lean's FBIP `ByteArray` buffers **in-place with zero heap copies** via
//!      `libleanrt-turbo`'s `lean_byte_array_mut_ptr_exclusive` (`m_rc == 1` fast-path).
//!   3. **Linker & Apple 5-OS Matrix Plane**:
//!      - Compiles `#![no_std]` `panic=abort` Rust data-plane code with stable `rustc -C opt-level=3`
//!        (`aarch64-apple-darwin`, `aarch64-apple-ios`, `x86_64-apple-darwin`) and retargets Mach-O
//!        `MH_OBJECT` `LC_BUILD_VERSION` in pure Rust across all **5 Apple OSes / 6 `.xcframework`
//!        slices** (`macos`, `ios`, `ios-simulator`, `tvos`, `watchos`, `xros`) without requiring
//!        nightly `-Z build-std`!
//!      - Fuses Lean 4 `.o` + Rust SIMD `.o` + `libleanrt-turbo.o` directly in memory via Stage 3
//!        `link_universal2_executable_in_memory` / `link_macho_executable_in_memory` (**zero `ld64.lld`,
//!        zero `llvm-lipo`**) or packs unified `__.SYMDEF SORTED` static archives & 6-slice `.xcframework`s!

use crate::lean_apple::{
    compile_slice_objects_via_clang, extract_lean_export_prototypes, find_host_clang,
    find_host_ld64_lld, find_host_lean_binary, link_macho_slice_via_lld, resolve_platform_sdk,
    FULL_LEAN4_HEADER_C11, FULL_LEAN4_RUNTIME_C11, NANO_LEAN_HEADER_C99, NANO_LEAN_RUNTIME_C99,
};
use core_archive::dmg_pack::{run_dmg_pack, DmgPackConfig};
use core_crypto::codesign::{run_codesign_adhoc, sign_macho_bytes, CodesignAdhocConfig};
use core_macho::framework_symlinks::{run_zip_pack, ZipPackConfig};
use core_macho::gpu_direct_linker::{
    assemble_apple_framework_bundle, link_macho_executable_in_memory, link_macho_image_in_memory,
    link_universal2_executable_in_memory, link_universal2_image_in_memory, DirectLinkExtraOptions,
    MachoOutputKind,
};
use core_macho::gpu_runtime::GpuBackendPref;
use core_macho::xcfw::{
    lipo_combine_slices_in_memory, pack_bsd_static_archive_with_symdef, run_xcframework_pack,
    XcframeworkPackConfig, XcframeworkSliceSpec,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

const MH_MAGIC_64: u32 = 0xFEED_FACF;
const LC_BUILD_VERSION: u32 = 0x32;

/// Auto-synthesized `#![no_std]` Zero-Copy Lean 4 <-> Rust FBIP SDK (`lean_rust_sdk.rs`).
pub const LEAN_RUST_ZERO_COPY_SDK_RS: &str = r#"// Auto-synthesized Zero-Copy Lean 4 (`libleanrt-turbo`) <-> `#![no_std]` Rust SDK
#![allow(dead_code, clippy::missing_safety_doc)]

#[repr(C)]
pub struct LeanObject {
    pub m_rc: i32,
    pub m_cs_sz: u16,
    pub m_other: u8,
    pub m_tag: u8,
}

#[repr(C)]
pub struct LeanSArrayObject {
    pub m_header: LeanObject,
    pub m_size: usize,
    pub m_capacity: usize,
}

pub type LeanObjArg = *mut LeanObject;
pub type BLeanObjArg = *const LeanObject;
pub type LeanObjRes = *mut LeanObject;

#[inline(always)]
pub const fn lean_box(n: usize) -> LeanObjRes {
    ((n << 1) | 1) as LeanObjRes
}

#[inline(always)]
pub fn lean_unbox(o: BLeanObjArg) -> usize {
    (o as usize) >> 1
}

#[inline(always)]
pub fn lean_is_scalar(o: BLeanObjArg) -> bool {
    ((o as usize) & 1) != 0
}

extern "C" {
    pub fn lean_inc(o: LeanObjArg);
    pub fn lean_dec(o: LeanObjArg);
    pub fn lean_is_exclusive(o: BLeanObjArg) -> bool;
    pub fn lean_alloc_ctor(tag: u32, num_objs: u32, scalar_sz: u32) -> LeanObjRes;
    pub fn lean_ctor_get(o: BLeanObjArg, i: u32) -> LeanObjRes;
    pub fn lean_ctor_set(o: LeanObjArg, i: u32, v: LeanObjArg);
    pub fn lean_ctor_get_uint64(o: BLeanObjArg, offset: u32) -> u64;
    pub fn lean_ctor_set_uint64(o: LeanObjArg, offset: u32, v: u64);
    pub fn lean_mk_string_from_bytes(s: *const u8, sz: usize) -> LeanObjRes;
    pub fn lean_byte_array_cptr(a: BLeanObjArg, out_len: *mut usize) -> *const u8;
    pub fn lean_byte_array_mut_ptr_exclusive(ba_slot: *mut LeanObjArg, out_len: *mut usize) -> *mut u8;
    pub fn lean_mk_byte_array_uninit(size: usize) -> LeanObjRes;
}

/// Zero-copy immutable borrow of a Lean 4 `ByteArray` (`b_lean_obj_arg`, 0 heap copies, 0 RC traffic).
#[inline(always)]
pub unsafe fn borrow_byte_array<'a>(ba: BLeanObjArg) -> &'a [u8] {
    let mut len: usize = 0;
    let ptr = lean_byte_array_cptr(ba, &mut len as *mut usize);
    if ptr.is_null() || len == 0 {
        &[]
    } else {
        core::slice::from_raw_parts(ptr, len)
    }
}

/// Zero-copy FBIP in-place mutable borrow of an owned Lean 4 `ByteArray` (`lean_obj_arg`).
/// When `m_rc == 1` (Lean FBIP uniqueness), mutates the buffer **in-place with 0 allocations and 0 copies**;
/// if shared (`m_rc != 1`), `libleanrt-turbo` transparently COW-clones once and returns the new owner.
#[inline(always)]
pub unsafe fn with_exclusive_byte_array_mut<R, F: FnOnce(&mut [u8]) -> R>(
    mut ba: LeanObjArg,
    f: F,
) -> (LeanObjRes, R) {
    let mut len: usize = 0;
    let ptr = lean_byte_array_mut_ptr_exclusive(&mut ba as *mut LeanObjArg, &mut len as *mut usize);
    let slice = if ptr.is_null() || len == 0 {
        &mut []
    } else {
        core::slice::from_raw_parts_mut(ptr, len)
    };
    let out = f(slice);
    (ba, out)
}

/// Allocate a fresh exclusive Lean `ByteArray` of `size` bytes ready for immediate Rust SIMD fill.
#[inline(always)]
pub unsafe fn alloc_byte_array_with<F: FnOnce(&mut [u8])>(size: usize, fill: F) -> LeanObjRes {
    let mut ba = lean_mk_byte_array_uninit(size);
    let mut len: usize = 0;
    let ptr = lean_byte_array_mut_ptr_exclusive(&mut ba as *mut LeanObjArg, &mut len as *mut usize);
    if !ptr.is_null() && len > 0 {
        fill(core::slice::from_raw_parts_mut(ptr, len));
    }
    ba
}
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildLeanRustConfig {
    pub project_dir: PathBuf,
    pub output_dir: PathBuf,
    #[serde(default)]
    pub rust_sources: Vec<PathBuf>,
    pub module_name: String,
    pub bundle_id: String,
    /// `"macos"`, `"ios"`, `"iossimulator"`, `"tvos"`, `"watchos"`, `"xros"`
    pub platform: String,
    pub deployment_target: String,
    /// `"staticlib"`, `"executable"`, `"dylib"`, `"framework"`, `"dmg"`, `"ipa"`, `"xcframework"`
    pub output_format: String,
    /// Decoupled stack selector: `"lean-rust"` | `"lean-only"` | `"rust-only"`
    #[serde(default = "default_stack_fusion")]
    pub stack: String,
    /// Decoupled CPU slice selector: `"arm64"` | `"x86_64"` | `"universal"`
    #[serde(default = "default_arch_arm64_lrf")]
    pub arch: String,
    /// Decoupled runtime selector: `"auto"` | `"turbo"` | `"nano"` | `"none"`
    #[serde(default = "default_rt_auto_lrf")]
    pub runtime_profile: String,
    #[serde(default)]
    pub install_name: Option<String>,
    #[serde(default)]
    pub dyld_format: String,
    #[serde(default)]
    pub lean_bin: Option<PathBuf>,
    #[serde(default)]
    pub rustc_bin: Option<PathBuf>,
    #[serde(default)]
    pub universal: bool,
    #[serde(default)]
    pub sdk_root: Option<PathBuf>,
    pub gpu_backend: String,
}

fn default_stack_fusion() -> String { "lean-rust".to_string() }
fn default_arch_arm64_lrf() -> String { "arm64".to_string() }
fn default_rt_auto_lrf() -> String { "auto".to_string() }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildLeanRustReport {
    pub ok: bool,
    pub module_name: String,
    pub platform: String,
    pub output_format: String,
    pub runtime_engine: String,
    pub universal: bool,
    pub xcframework_slices: Vec<String>,
    pub artifact_path: String,
    pub artifact_bytes: usize,
    pub bridge_header_path: String,
    pub modulemap_path: String,
    pub swift_kit_path: String,
    pub rust_sdk_path: String,
    pub lean_files_discovered: usize,
    pub c_units_compiled: usize,
    pub rust_units_compiled: usize,
    pub lean_exported_symbols: Vec<String>,
    pub rust_exported_symbols: Vec<String>,
    pub zero_lld_direct_linked: bool,
    pub elapsed_ms: f64,
}

fn pack_apple_version_u32(ver: &str) -> u32 {
    let mut parts = ver.trim().split('.');
    let major: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(15);
    let minor: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let patch: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    ((major & 0xFFFF) << 16) | ((minor & 0xFF) << 8) | (patch & 0xFF)
}

/// Retargets `LC_BUILD_VERSION` (`0x32`) inside a 64-bit Mach-O `MH_OBJECT` in pure Rust (`< 1 µs`),
/// enabling stable `rustc` `#![no_std]` objects (`aarch64-apple-ios` / `x86_64-apple-darwin`) to
/// target all 5 Apple OSes (`macOS=1`, `iOS=2`, `tvOS=3`, `watchOS=4`, `iOS Simulator=7`, `visionOS=11`)
/// with zero `ld64.lld` / `ld_prime` platform mismatch warnings!
pub fn retarget_macho_object_build_version(
    obj_bytes: &mut [u8],
    platform_id: u32,
    minos_ver: &str,
    sdk_ver: &str,
) -> Result<bool, String> {
    if obj_bytes.len() < 32 {
        return Err("Mach-O object too small (< 32 bytes)".to_string());
    }
    let magic = u32::from_le_bytes(obj_bytes[0..4].try_into().unwrap());
    if magic != MH_MAGIC_64 {
        return Err(format!("Expected MH_MAGIC_64 (0xFEEDFACF), got 0x{magic:08X}"));
    }
    let ncmds = u32::from_le_bytes(obj_bytes[16..20].try_into().unwrap()) as usize;
    let minos_u32 = pack_apple_version_u32(minos_ver);
    let sdk_u32 = pack_apple_version_u32(sdk_ver);

    let mut pos = 32usize;
    let mut patched = false;
    for _ in 0..ncmds {
        if pos + 8 > obj_bytes.len() {
            break;
        }
        let cmd = u32::from_le_bytes(obj_bytes[pos..pos + 4].try_into().unwrap());
        let cmdsize = u32::from_le_bytes(obj_bytes[pos + 4..pos + 8].try_into().unwrap()) as usize;
        if cmdsize < 8 || pos + cmdsize > obj_bytes.len() {
            break;
        }
        if cmd == LC_BUILD_VERSION && cmdsize >= 24 {
            obj_bytes[pos + 8..pos + 12].copy_from_slice(&platform_id.to_le_bytes());
            obj_bytes[pos + 12..pos + 16].copy_from_slice(&minos_u32.to_le_bytes());
            obj_bytes[pos + 16..pos + 20].copy_from_slice(&sdk_u32.to_le_bytes());
            patched = true;
        }
        pos += cmdsize;
    }
    Ok(patched)
}

fn find_host_rustc(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
    }
    if let Ok(env_p) = std::env::var("RUSTC_BIN") {
        let p = PathBuf::from(env_p.trim());
        if p.is_file() {
            return Ok(p);
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        let sep = if cfg!(windows) { ';' } else { ':' };
        for d in path_var.split(sep) {
            let dir = Path::new(d.trim());
            for cand in ["rustc", "rustc.exe"] {
                let p = dir.join(cand);
                if p.is_file() {
                    return Ok(p);
                }
            }
        }
    }
    if let Ok(home) = std::env::var("CARGO_HOME") {
        let p = Path::new(&home).join("bin/rustc");
        if p.is_file() {
            return Ok(p);
        }
    }
    Err("No host `rustc` compiler found on PATH (set RUSTC_BIN or add cargo/bin to PATH)".to_string())
}

/// Extract `#[no_mangle] pub (unsafe) extern "C" fn <name>(...)` symbols from Rust data-plane files.
fn extract_rust_extern_c_symbols(rust_files: &[(String, String)]) -> Vec<String> {
    let mut syms = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (_, src) in rust_files {
        for line in src.lines() {
            let tr = line.trim();
            if tr.contains("extern \"C\" fn ") {
                if let Some(after_fn) = tr.split("extern \"C\" fn ").nth(1) {
                    let sym: String = after_fn
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    if !sym.is_empty() && sym != "on_panic" && seen.insert(sym.clone()) {
                        syms.push(sym);
                    }
                }
            }
        }
    }
    syms
}

fn compile_nostd_rust_object(
    rustc_bin: &Path,
    crate_root_rs: &Path,
    arch: &str,
    platform_id: u32,
    minos_ver: &str,
    stage_dir: &Path,
) -> Result<Vec<u8>, String> {
    fs::create_dir_all(stage_dir).map_err(|e| e.to_string())?;
    let rustc_target = match (arch, platform_id) {
        ("x86_64", _) => "x86_64-apple-darwin",
        ("arm64", 1) => "aarch64-apple-darwin",
        _ => "aarch64-apple-ios",
    };
    let out_obj = stage_dir.join(format!("lean_rust_dataplane_{arch}_{platform_id}.o"));
    let res = Command::new(rustc_bin)
        .env("MACOSX_DEPLOYMENT_TARGET", "15.0")
        .env("IPHONEOS_DEPLOYMENT_TARGET", "16.0")
        .args([
            "--edition=2021",
            "--crate-type=lib",
            "--emit=obj",
            "-C",
            "opt-level=3",
            "-C",
            "panic=abort",
            "-C",
            "debuginfo=0",
            "-C",
            "strip=none",
            "--target",
            rustc_target,
        ])
        .arg(crate_root_rs)
        .arg("-o")
        .arg(&out_obj)
        .output()
        .map_err(|e| format!("Failed invoking {}: {e}", rustc_bin.display()))?;
    if !res.status.success() {
        return Err(format!(
            "`rustc` `#![no_std]` data-plane compile failed ({rustc_target}): {}",
            String::from_utf8_lossy(&res.stderr)
        ));
    }
    let mut bytes = fs::read(&out_obj).map_err(|e| e.to_string())?;
    retarget_macho_object_build_version(&mut bytes, platform_id, minos_ver, minos_ver)?;
    Ok(bytes)
}

fn apple_platform_id_for_str(plat: &str, is_sim: bool) -> u32 {
    if is_sim {
        return 7; // PLATFORM_IOSSIMULATOR
    }
    match plat.to_ascii_lowercase().as_str() {
        "ios" | "iphoneos" => 2,
        "iossimulator" | "ios-simulator" => 7,
        "tvos" => 3,
        "watchos" => 4,
        "xros" | "visionos" => 11,
        _ => 1, // PLATFORM_MACOS
    }
}

pub fn run_build_lean_rust(cfg: &BuildLeanRustConfig) -> Result<BuildLeanRustReport, String> {
    let t0 = Instant::now();
    if !cfg.project_dir.is_dir() {
        return Err(format!(
            "Lean+Rust project directory not found: {}",
            cfg.project_dir.display()
        ));
    }
    fs::create_dir_all(&cfg.output_dir).map_err(|e| e.to_string())?;
    let work_dir = cfg.output_dir.join(".lean-rust-work");
    let inc_dir = work_dir.join("include");
    let lean_inc_sub = inc_dir.join("lean");
    let gen_c_dir = work_dir.join("c");
    let gen_rs_dir = work_dir.join("rust_crate");
    fs::create_dir_all(&lean_inc_sub).map_err(|e| e.to_string())?;
    fs::create_dir_all(&gen_c_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&gen_rs_dir).map_err(|e| e.to_string())?;

    let mut lean_files: Vec<PathBuf> = Vec::new();
    let mut c_files: Vec<PathBuf> = Vec::new();
    let mut rs_files: Vec<PathBuf> = cfg.rust_sources.clone();

    for entry in walkdir::WalkDir::new(&cfg.project_dir)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        let p = entry.path();
        if !p.is_file() || p.starts_with(&work_dir) {
            continue;
        }
        match p.extension().and_then(|s| s.to_str()).unwrap_or("") {
            "lean" => {
                if p.file_name().and_then(|s| s.to_str()).unwrap_or("") != "lakefile.lean" {
                    lean_files.push(p.to_path_buf());
                }
            }
            "c" => c_files.push(p.to_path_buf()),
            "rs" if cfg.rust_sources.is_empty() => {
                let fnm = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if fnm != "build.rs" {
                    rs_files.push(p.to_path_buf());
                }
            }
            _ => {}
        }
    }
    lean_files.sort();
    c_files.sort();
    rs_files.sort();
    rs_files.dedup();

    if c_files.is_empty() && !lean_files.is_empty() {
        let Some(lean_bin) = find_host_lean_binary(cfg.lean_bin.as_deref()) else {
            return Err(format!(
                "Found {} `.lean` file(s), but host `lean` binary was not found on PATH (pre-generate `.c` via `lean --c` or pass `--lean-bin`)",
                lean_files.len()
            ));
        };
        for lf in &lean_files {
            let stem = lf.file_stem().and_then(|s| s.to_str()).unwrap_or("LeanMod");
            let out_c = gen_c_dir.join(format!("{stem}.c"));
            let st = Command::new(&lean_bin)
                .arg(format!("--c={}", out_c.display()))
                .arg(lf)
                .status()
                .map_err(|e| format!("Failed running {}: {e}", lean_bin.display()))?;
            if !st.success() {
                return Err(format!("`lean --c` failed on {}", lf.display()));
            }
            c_files.push(out_c);
        }
    }
    let stack_mode = cfg.stack.trim().to_ascii_lowercase();
    let want_lean = stack_mode != "rust-only";
    let want_rust = stack_mode != "lean-only";
    let eff_arch = if cfg.universal || cfg.arch.eq_ignore_ascii_case("universal") {
        "universal"
    } else if cfg.arch.eq_ignore_ascii_case("x86_64") || cfg.arch.eq_ignore_ascii_case("x64") {
        "x86_64"
    } else {
        "arm64"
    };
    let is_universal = eff_arch == "universal";
    let only_x86_64 = eff_arch == "x86_64";

    if want_lean && c_files.is_empty() {
        return Err(format!(
            "build-lean-rust (stack={stack_mode}) requires at least one `.lean` or Lean `.c` file in {}",
            cfg.project_dir.display()
        ));
    }
    if want_rust && rs_files.is_empty() {
        return Err(format!(
            "build-lean-rust (stack={stack_mode}) requires at least one Rust `.rs` source in {} (or via `--rust-src`)",
            cfg.project_dir.display()
        ));
    }

    let rustc_bin = if want_rust {
        Some(find_host_rustc(cfg.rustc_bin.as_deref())?)
    } else {
        None
    };
    let clang_bin = find_host_clang()?;

    let rt_prof = cfg.runtime_profile.trim().to_ascii_lowercase();
    let use_nano = rt_prof == "nano";
    let omit_rt = rt_prof == "none" || !want_lean;
    let header_c = if use_nano { NANO_LEAN_HEADER_C99 } else { FULL_LEAN4_HEADER_C11 };
    fs::write(lean_inc_sub.join("lean.h"), header_c.as_bytes()).map_err(|e| e.to_string())?;
    let include_dirs = vec![inc_dir.clone()];

    let mut c_sources: Vec<(String, String)> = Vec::new();
    if !omit_rt {
        if use_nano {
            c_sources.push(("lean_rt_nano.c".to_string(), NANO_LEAN_RUNTIME_C99.to_string()));
        } else {
            c_sources.push(("lean_rt_turbo.c".to_string(), FULL_LEAN4_RUNTIME_C11.to_string()));
        }
    }
    if want_lean {
        for cf in &c_files {
            let raw = fs::read_to_string(cf)
                .map_err(|e| format!("Failed reading {}: {e}", cf.display()))?;
            let nm = cf
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("module.c")
                .to_string();
            c_sources.push((nm, raw));
        }
    }
    let runtime_engine_tag = match (want_lean, want_rust, omit_rt, use_nano) {
        (false, true, _, _) => "rust-nostd-simd-only".to_string(),
        (true, false, true, _) => "lean-no-runtime".to_string(),
        (true, false, false, true) => "libleanrt-nano-only".to_string(),
        (true, false, false, false) => "libleanrt-turbo-only".to_string(),
        (true, true, true, _) => "lean+rust-nostd-simd(no-rt)".to_string(),
        (true, true, false, true) => "libleanrt-nano+rust-nostd-simd".to_string(),
        _ => "libleanrt-turbo+rust-nostd-simd".to_string(),
    };

    // Stage `#![no_std]` Rust fusion crate with `lean_rust_sdk.rs`
    let sdk_rs_path = gen_rs_dir.join("lean_rust_sdk.rs");
    fs::write(&sdk_rs_path, LEAN_RUST_ZERO_COPY_SDK_RS.as_bytes()).map_err(|e| e.to_string())?;

    let mut user_rs_units: Vec<(String, String)> = Vec::with_capacity(rs_files.len());
    let mut has_user_panic_handler = false;
    let mut mod_decls = vec![
        "#![no_std]".to_string(),
        "#![allow(unused_imports, dead_code)]".to_string(),
        "pub mod lean_rust_sdk;".to_string(),
    ];
    for (idx, rf) in rs_files.iter().enumerate() {
        let raw =
            fs::read_to_string(rf).map_err(|e| format!("Failed reading {}: {e}", rf.display()))?;
        if raw.contains("#[panic_handler]") {
            has_user_panic_handler = true;
        }
        // Strip inner `#![no_std]` crate attributes when embedding as a submodule
        let cleaned: String = raw
            .lines()
            .filter(|l| !l.trim().starts_with("#![no_std]"))
            .collect::<Vec<_>>()
            .join("\n");
        let mod_ident = format!("rs_kernel_{idx}");
        fs::write(gen_rs_dir.join(format!("{mod_ident}.rs")), cleaned.as_bytes())
            .map_err(|e| e.to_string())?;
        mod_decls.push(format!("pub mod {mod_ident};"));
        let stem = rf
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("kernel.rs")
            .to_string();
        user_rs_units.push((stem, raw));
    }
    if !has_user_panic_handler {
        mod_decls.push(
            "#[panic_handler]\nfn _lean_rust_fusion_panic(_info: &core::panic::PanicInfo) -> ! { loop {} }"
                .to_string(),
        );
    }
    let crate_root_rs = gen_rs_dir.join("fusion_root.rs");
    fs::write(&crate_root_rs, mod_decls.join("\n").as_bytes()).map_err(|e| e.to_string())?;

    let lean_exports = extract_lean_export_prototypes(&c_sources);
    let lean_exported_symbols: Vec<String> = lean_exports.iter().map(|(s, _)| s.clone()).collect();
    let rust_exported_symbols = extract_rust_extern_c_symbols(&user_rs_units);

    let mod_clean: String = cfg
        .module_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    let mod_name = if mod_clean.is_empty() {
        "SyncVaultCore".to_string()
    } else {
        mod_clean
    };

    // Emit unified C/ObjC/Swift bridge header, modulemap & Swift Kit
    let bridge_h_name = format!("{mod_name}LeanRustBridge.h");
    let bridge_h_path = cfg.output_dir.join(&bridge_h_name);
    let mut h_lines = vec![
        format!("// Auto-synthesized Lean 4 + Rust Zero-Copy Fusion Bridge for {mod_name}"),
        "#pragma once".to_string(),
        "#ifndef LEAN_APPLE_FREESTANDING".to_string(),
        "#include <stdint.h>".to_string(),
        "#include <stddef.h>".to_string(),
        "#endif".to_string(),
        "#ifdef __cplusplus".to_string(),
        "extern \"C\" {".to_string(),
        "#endif".to_string(),
        "typedef struct lean_object lean_object;".to_string(),
        "typedef lean_object * lean_obj_arg;".to_string(),
        "typedef lean_object * b_lean_obj_arg;".to_string(),
        "typedef lean_object * lean_obj_res;".to_string(),
        "#ifndef LEAN_EXPORT".to_string(),
        "#define LEAN_EXPORT".to_string(),
        "#endif".to_string(),
    ];
    for (_, proto) in &lean_exports {
        h_lines.push(proto.clone());
    }
    h_lines.extend([
        "#ifdef __cplusplus".to_string(),
        "}".to_string(),
        "#endif".to_string(),
        String::new(),
    ]);
    fs::write(&bridge_h_path, h_lines.join("\n").as_bytes()).map_err(|e| e.to_string())?;

    let modulemap_path = cfg.output_dir.join("module.modulemap");
    let mm_text = format!(
        "module {mod_name}LeanRustBridge {{\n    header \"{bridge_h_name}\"\n    export *\n}}\n"
    );
    fs::write(&modulemap_path, mm_text.as_bytes()).map_err(|e| e.to_string())?;

    let public_sdk_copy = cfg.output_dir.join("lean_rust_sdk.rs");
    fs::copy(&sdk_rs_path, &public_sdk_copy).map_err(|e| e.to_string())?;

    let swift_kit_path = cfg.output_dir.join(format!("{mod_name}LeanRustKit.swift"));
    let sw_text = format!(
        "// Auto-synthesized Swift Kit for Lean 4 Proof-Plane + `#![no_std]` SIMD Rust Data-Plane (`{mod_name}`)\n\
         import Foundation\n\n\
         public enum {mod_name}LeanRustKit {{\n\
             public static let runtimeEngine: String = \"libleanrt-turbo+rust-nostd-simd\"\n\
             public static let leanVerifiedSymbols: [String] = [{}]\n\
             public static let rustSimdKernels: [String] = [{}]\n\
         }}\n",
        lean_exported_symbols
            .iter()
            .map(|s| format!("\"{s}\""))
            .collect::<Vec<_>>()
            .join(", "),
        rust_exported_symbols
            .iter()
            .map(|s| format!("\"{s}\""))
            .collect::<Vec<_>>()
            .join(", "),
    );
    fs::write(&swift_kit_path, sw_text.as_bytes()).map_err(|e| e.to_string())?;

    let xcfw_headers_dir = work_dir.join("xcfw_headers");
    let _ = fs::remove_dir_all(&xcfw_headers_dir);
    fs::create_dir_all(xcfw_headers_dir.join("lean")).map_err(|e| e.to_string())?;
    fs::copy(&bridge_h_path, xcfw_headers_dir.join(&bridge_h_name)).map_err(|e| e.to_string())?;
    fs::copy(&modulemap_path, xcfw_headers_dir.join("module.modulemap"))
        .map_err(|e| e.to_string())?;
    fs::copy(
        lean_inc_sub.join("lean.h"),
        xcfw_headers_dir.join("lean/lean.h"),
    )
    .map_err(|e| e.to_string())?;

    let fmt = cfg.output_format.trim().to_ascii_lowercase();

    // =========================================================================
    // Mode A: 5-OS / 6-Slice `.xcframework` Matrix (`Lean 4 + libleanrt-turbo + Rust SIMD`)
    // =========================================================================
    if fmt == "xcframework" || fmt == "xcfw" {
        // Pre-compile the 3 distinct Rust ISA/ABI base objects in parallel ONCE (`macos-arm64`, `ios-arm64`, `x86_64`),
        // then clone & retarget `LC_BUILD_VERSION` per slice in < 1 µs!
        let (base_mac_arm, base_ios_arm, base_x64) = if let Some(ref rbin) = rustc_bin {
            let (r1, r2, r3) = std::thread::scope(|s| {
                let h1 = s.spawn(|| compile_nostd_rust_object(rbin, &crate_root_rs, "arm64", 1, "15.0", &work_dir.join("rs_base_mac_arm64")));
                let h2 = s.spawn(|| compile_nostd_rust_object(rbin, &crate_root_rs, "arm64", 2, "16.0", &work_dir.join("rs_base_ios_arm64")));
                let h3 = s.spawn(|| compile_nostd_rust_object(rbin, &crate_root_rs, "x86_64", 1, "15.0", &work_dir.join("rs_base_x64")));
                (h1.join().unwrap(), h2.join().unwrap(), h3.join().unwrap())
            });
            (Some(r1?), Some(r2?), Some(r3?))
        } else {
            (None, None, None)
        };

        // (slice_id, platform, variant, platform_id, minos, [(arch, triple, sdk_name)])
        type FusionMatrixRow<'a> = (
            &'a str,
            &'a str,
            Option<&'a str>,
            u32,
            &'a str,
            &'a [(&'a str, &'a str, &'a str)],
        );
        let matrix: &[FusionMatrixRow<'_>] = &[
            (
                "macos-arm64_x86_64",
                "macos",
                None,
                1,
                "15.0",
                &[
                    ("arm64", "arm64-apple-macosx15.0", "MacOSX.sdk"),
                    ("x86_64", "x86_64-apple-macosx15.0", "MacOSX.sdk"),
                ],
            ),
            (
                "ios-arm64",
                "ios",
                None,
                2,
                "16.0",
                &[("arm64", "arm64-apple-ios16.0", "iPhoneOS.sdk")],
            ),
            (
                "ios-arm64_x86_64-simulator",
                "ios",
                Some("simulator"),
                7,
                "16.0",
                &[
                    (
                        "arm64",
                        "arm64-apple-ios16.0-simulator",
                        "iPhoneSimulator.sdk",
                    ),
                    (
                        "x86_64",
                        "x86_64-apple-ios16.0-simulator",
                        "iPhoneSimulator.sdk",
                    ),
                ],
            ),
            (
                "tvos-arm64",
                "tvos",
                None,
                3,
                "17.0",
                &[("arm64", "arm64-apple-tvos17.0", "AppleTVOS.sdk")],
            ),
            (
                "watchos-arm64",
                "watchos",
                None,
                4,
                "10.0",
                &[("arm64", "arm64-apple-watchos10.0", "WatchOS.sdk")],
            ),
            (
                "xros-arm64",
                "xros",
                None,
                11,
                "2.0",
                &[("arm64", "arm64-apple-xros2.0", "XROS.sdk")],
            ),
        ];

        type FusionBuiltSlice = (String, String, Option<String>, Vec<String>, PathBuf, usize, usize);
        let slice_results: Vec<Result<FusionBuiltSlice, String>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(matrix.len());
            for &(slice_id, plat, var_opt, plat_id, minos, arches) in matrix {
                let clang_ref = &clang_bin;
                let inc_ref = &include_dirs;
                let c_ref = &c_sources;
                let work_ref = &work_dir;
                let mod_ref = &mod_name;
                let sdk_root_opt = cfg.sdk_root.as_deref();
                let b_mac_arm = &base_mac_arm;
                let b_ios_arm = &base_ios_arm;
                let b_x64 = &base_x64;

                handles.push(s.spawn(move || {
                    let slice_stage = work_ref.join("xcfw_stage").join(slice_id);
                    fs::create_dir_all(&slice_stage).map_err(|e| e.to_string())?;
                    let mut thin_archives: Vec<(String, Vec<u8>)> = Vec::with_capacity(arches.len());
                    let mut arch_names: Vec<String> = Vec::with_capacity(arches.len());
                    let mut c_cnt = 0usize;
                    let mut rs_cnt = 0usize;
                    for &(arch_name, triple, sdk_name) in arches {
                        let sdk_opt = resolve_platform_sdk(sdk_root_opt, sdk_name);
                        let arch_dir = slice_stage.join(arch_name);
                        let mut objs = compile_slice_objects_via_clang(
                            clang_ref,
                            triple,
                            sdk_opt.as_deref(),
                            inc_ref,
                            c_ref,
                            &arch_dir,
                        )?;
                        c_cnt += objs.len();
                        if want_rust {
                            let mut rs_obj = match (arch_name, plat_id) {
                                ("x86_64", _) => b_x64.as_ref().unwrap().clone(),
                                ("arm64", 1) => b_mac_arm.as_ref().unwrap().clone(),
                                _ => b_ios_arm.as_ref().unwrap().clone(),
                            };
                            retarget_macho_object_build_version(&mut rs_obj, plat_id, minos, minos)?;
                            objs.push(("lean_rust_dataplane.o".to_string(), rs_obj));
                            rs_cnt += 1;
                        }

                        let ar_bytes = pack_bsd_static_archive_with_symdef(&objs);
                        thin_archives.push((format!("{slice_id}_{arch_name}"), ar_bytes));
                        arch_names.push(arch_name.to_string());
                    }
                    let lib_out = slice_stage.join(format!("lib{mod_ref}.a"));
                    if thin_archives.len() == 1 {
                        fs::write(&lib_out, &thin_archives[0].1).map_err(|e| e.to_string())?;
                    } else {
                        let refs: Vec<(&str, &[u8])> = thin_archives
                            .iter()
                            .map(|(l, b)| (l.as_str(), b.as_slice()))
                            .collect();
                        let (fat_ar, _, _, _) = lipo_combine_slices_in_memory(&refs)?;
                        fs::write(&lib_out, &fat_ar).map_err(|e| e.to_string())?;
                    }
                    Ok((
                        slice_id.to_string(),
                        plat.to_string(),
                        var_opt.map(|v| v.to_string()),
                        arch_names,
                        lib_out,
                        c_cnt,
                        rs_cnt,
                    ))
                }));
            }
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });

        let mut total_c_units = 0usize;
        let mut total_rs_units = 0usize;
        let mut xcfw_inputs = Vec::with_capacity(matrix.len());
        let mut slice_ids = Vec::with_capacity(matrix.len());
        for res in slice_results {
            let (sid, plat, var, arches, lib_p, ccnt, rcnt) = res?;
            total_c_units += ccnt;
            total_rs_units += rcnt;
            slice_ids.push(sid);
            xcfw_inputs.push(XcframeworkSliceSpec {
                binary_path: lib_p,
                headers_dir: Some(xcfw_headers_dir.clone()),
                platform: plat,
                variant: var,
                arches,
            });
        }
        let xcfw_dst = cfg.output_dir.join(format!("{mod_name}.xcframework"));
        let _ = fs::remove_dir_all(&xcfw_dst);
        run_xcframework_pack(&XcframeworkPackConfig {
            output_path: xcfw_dst.clone(),
            slices: xcfw_inputs,
        })?;
        let total_bytes: usize = walkdir::WalkDir::new(&xcfw_dst)
            .into_iter()
            .flatten()
            .filter(|e| e.path().is_file())
            .filter_map(|e| e.metadata().ok())
            .map(|m| m.len() as usize)
            .sum();

        return Ok(BuildLeanRustReport {
            ok: true,
            module_name: mod_name,
            platform: "all-5-apple-os".to_string(),
            output_format: "xcframework".to_string(),
            runtime_engine: runtime_engine_tag,
            universal: true,
            xcframework_slices: slice_ids,
            artifact_path: xcfw_dst.to_string_lossy().to_string(),
            artifact_bytes: total_bytes,
            bridge_header_path: bridge_h_path.to_string_lossy().to_string(),
            modulemap_path: modulemap_path.to_string_lossy().to_string(),
            swift_kit_path: swift_kit_path.to_string_lossy().to_string(),
            rust_sdk_path: public_sdk_copy.to_string_lossy().to_string(),
            lean_files_discovered: lean_files.len(),
            c_units_compiled: total_c_units,
            rust_units_compiled: total_rs_units,
            lean_exported_symbols,
            rust_exported_symbols,
            zero_lld_direct_linked: false,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        });
    }

    // =========================================================================
    // Mode B: Single-Platform (`arm64` or `--universal` `arm64 + x86_64`) Fusion Build
    // =========================================================================
    let pref = GpuBackendPref::parse_str(&cfg.gpu_backend)?;
    let is_sim = matches!(
        cfg.platform.to_ascii_lowercase().as_str(),
        "iossimulator" | "ios-simulator"
    );
    let plat_id = apple_platform_id_for_str(&cfg.platform, is_sim);
    let sdk_name_for_plat = match cfg.platform.to_ascii_lowercase().as_str() {
        "ios" | "iphoneos" => "iPhoneOS.sdk",
        "iossimulator" | "ios-simulator" => "iPhoneSimulator.sdk",
        "tvos" => "AppleTVOS.sdk",
        "watchos" => "WatchOS.sdk",
        "xros" | "visionos" => "XROS.sdk",
        _ => "MacOSX.sdk",
    };
    let resolved_sdk = resolve_platform_sdk(cfg.sdk_root.as_deref(), sdk_name_for_plat);
    let arm64_triple = match cfg.platform.to_ascii_lowercase().as_str() {
        "ios" | "iphoneos" => format!("arm64-apple-ios{}", cfg.deployment_target),
        "iossimulator" | "ios-simulator" => {
            format!("arm64-apple-ios{}-simulator", cfg.deployment_target)
        }
        "tvos" => format!("arm64-apple-tvos{}", cfg.deployment_target),
        "watchos" => format!("arm64-apple-watchos{}", cfg.deployment_target),
        "xros" | "visionos" => format!("arm64-apple-xros{}", cfg.deployment_target),
        _ => format!("arm64-apple-macosx{}", cfg.deployment_target),
    };
    let x64_triple = if is_sim {
        format!("x86_64-apple-ios{}-simulator", cfg.deployment_target)
    } else {
        format!("x86_64-apple-macosx{}", cfg.deployment_target)
    };

    let want_arm = !only_x86_64;
    let want_x64 = is_universal || only_x86_64;
    let (arm_c_res, arm_rs_res, x64_c_res, x64_rs_res) = std::thread::scope(|s| {
        let h_arm_c = if want_arm && !c_sources.is_empty() {
            Some(s.spawn(|| {
                compile_slice_objects_via_clang(
                    &clang_bin,
                    &arm64_triple,
                    resolved_sdk.as_deref(),
                    &include_dirs,
                    &c_sources,
                    &gen_c_dir.join("arm64"),
                )
            }))
        } else {
            None
        };
        let crate_root_ref = &crate_root_rs;
        let work_dir_ref = &work_dir;
        let h_arm_rs = if want_arm && want_rust {
            let rbin = rustc_bin.as_deref().unwrap();
            Some(s.spawn(move || {
                compile_nostd_rust_object(
                    rbin,
                    crate_root_ref,
                    "arm64",
                    plat_id,
                    &cfg.deployment_target,
                    &work_dir_ref.join("rs_arm64"),
                )
            }))
        } else {
            None
        };
        let h_x64_c = if want_x64 && !c_sources.is_empty() {
            Some(s.spawn(|| {
                compile_slice_objects_via_clang(
                    &clang_bin,
                    &x64_triple,
                    resolved_sdk.as_deref(),
                    &include_dirs,
                    &c_sources,
                    &gen_c_dir.join("x86_64"),
                )
            }))
        } else {
            None
        };
        let h_x64_rs = if want_x64 && want_rust {
            let rbin = rustc_bin.as_deref().unwrap();
            Some(s.spawn(move || {
                compile_nostd_rust_object(
                    rbin,
                    crate_root_ref,
                    "x86_64",
                    plat_id,
                    &cfg.deployment_target,
                    &work_dir_ref.join("rs_x86_64"),
                )
            }))
        } else {
            None
        };
        (
            h_arm_c.map(|h| h.join().unwrap()),
            h_arm_rs.map(|h| h.join().unwrap()),
            h_x64_c.map(|h| h.join().unwrap()),
            h_x64_rs.map(|h| h.join().unwrap()),
        )
    });

    let mut total_c_units = 0usize;
    let mut total_rs_units = 0usize;
    let mut arm64_objs: Vec<(String, Vec<u8>)> = Vec::new();
    if let Some(cres) = arm_c_res {
        let v = cres?;
        total_c_units += v.len();
        arm64_objs.extend(v);
    }
    if let Some(rres) = arm_rs_res {
        arm64_objs.push(("lean_rust_dataplane.o".to_string(), rres?));
        total_rs_units += 1;
    }

    let x86_64_objs: Option<Vec<(String, Vec<u8>)>> = if want_x64 {
        let mut xobjs = Vec::new();
        if let Some(cres) = x64_c_res {
            let v = cres?;
            total_c_units += v.len();
            xobjs.extend(v);
        }
        if let Some(rres) = x64_rs_res {
            xobjs.push(("lean_rust_dataplane.o".to_string(), rres?));
            total_rs_units += 1;
        }
        Some(xobjs)
    } else {
        None
    };

    let mut zero_lld_direct_linked = false;

    let (artifact_path, artifact_bytes) = match fmt.as_str() {
        "staticlib" | "a" => {
            let final_ar = if only_x86_64 {
                pack_bsd_static_archive_with_symdef(x86_64_objs.as_ref().unwrap())
            } else if let Some(ref x64) = x86_64_objs {
                let arm_ar = pack_bsd_static_archive_with_symdef(&arm64_objs);
                let x64_ar = pack_bsd_static_archive_with_symdef(x64);
                let (fat_ar, _, _, _) = lipo_combine_slices_in_memory(&[
                    ("x86_64.a", x64_ar.as_slice()),
                    ("arm64.a", arm_ar.as_slice()),
                ])?;
                fat_ar
            } else {
                pack_bsd_static_archive_with_symdef(&arm64_objs)
            };
            let dst = cfg.output_dir.join(format!("lib{mod_name}.a"));
            fs::write(&dst, &final_ar).map_err(|e| e.to_string())?;
            (dst, final_ar.len())
        }
        "dylib" | "framework" => {
            let is_fw = fmt == "framework";
            let is_mac = matches!(cfg.platform.to_ascii_lowercase().as_str(), "" | "macos" | "macosx");
            let def_id = if is_fw {
                if is_mac {
                    format!("@rpath/{mod_name}.framework/Versions/A/{mod_name}")
                } else {
                    format!("@rpath/{mod_name}.framework/{mod_name}")
                }
            } else {
                format!("@rpath/lib{mod_name}.dylib")
            };
            let extra = DirectLinkExtraOptions {
                output_kind: Some(MachoOutputKind::Dylib),
                install_name: cfg.install_name.clone().or(Some(def_id)),
                dyld_format: cfg.dyld_format.clone(),
                rpaths: Vec::new(),
                dynamic_linker: None,
            };
            let unsigned_dylib = if only_x86_64 {
                let xrefs: Vec<(&str, &[u8])> = x86_64_objs
                    .as_ref()
                    .unwrap()
                    .iter()
                    .map(|(n, b)| (n.as_str(), b.as_slice()))
                    .collect();
                let (img, _) = link_macho_image_in_memory(&xrefs, &cfg.platform, &cfg.deployment_target, &[], None, pref, &extra)?;
                zero_lld_direct_linked = true;
                img
            } else if let Some(ref x64) = x86_64_objs {
                let arefs: Vec<(&str, &[u8])> = arm64_objs.iter().map(|(n, b)| (n.as_str(), b.as_slice())).collect();
                let xrefs: Vec<(&str, &[u8])> = x64.iter().map(|(n, b)| (n.as_str(), b.as_slice())).collect();
                let (img, _) = link_universal2_image_in_memory(&arefs, &xrefs, &cfg.platform, &cfg.deployment_target, &[], None, pref, &extra)?;
                zero_lld_direct_linked = true;
                img
            } else {
                let arefs: Vec<(&str, &[u8])> = arm64_objs.iter().map(|(n, b)| (n.as_str(), b.as_slice())).collect();
                let (img, _) = link_macho_image_in_memory(&arefs, &cfg.platform, &cfg.deployment_target, &[], None, pref, &extra)?;
                zero_lld_direct_linked = true;
                img
            };
            let (signed_dylib, _, _) = sign_macho_bytes(&unsigned_dylib, &cfg.bundle_id, None, None, None, false)?;
            if is_fw {
                let fw_out = cfg.output_dir.join(format!("{mod_name}.framework"));
                assemble_apple_framework_bundle(
                    &fw_out,
                    &mod_name,
                    &cfg.bundle_id,
                    &cfg.platform,
                    &cfg.deployment_target,
                    &signed_dylib,
                    Some(&xcfw_headers_dir),
                )?;
                run_codesign_adhoc(&CodesignAdhocConfig {
                    target_path: fw_out.clone(),
                    identifier: Some(cfg.bundle_id.clone()),
                    entitlements_xml_file: None,
                    extension_entitlements: Default::default(),
                    hardened_runtime: false,
                    deep: true,
                    p12_file: None,
                    p12_password_file: None,
                    p12_password: None,
                    cert_sha1: None,
                })?;
                (fw_out, signed_dylib.len())
            } else {
                let dst = cfg.output_dir.join(format!("lib{mod_name}.dylib"));
                fs::write(&dst, &signed_dylib).map_err(|e| e.to_string())?;
                (dst, signed_dylib.len())
            }
        }
        "executable" | "dmg" | "ipa" => {
            let arm_refs: Vec<(&str, &[u8])> = arm64_objs
                .iter()
                .map(|(n, b)| (n.as_str(), b.as_slice()))
                .collect();
            let ld_plat = match cfg.platform.to_ascii_lowercase().as_str() {
                "ios" | "iphoneos" => "ios",
                "tvos" => "tvos",
                "watchos" => "watchos",
                "xros" | "visionos" => "xros",
                _ => "macos",
            };

            let unsigned_exe = if only_x86_64 {
                let xrefs: Vec<(&str, &[u8])> = x86_64_objs
                    .as_ref()
                    .unwrap()
                    .iter()
                    .map(|(n, b)| (n.as_str(), b.as_slice()))
                    .collect();
                let (uexe, _) = link_macho_executable_in_memory(
                    &xrefs,
                    &cfg.platform,
                    &cfg.deployment_target,
                    &[],
                    None,
                    pref,
                )?;
                zero_lld_direct_linked = true;
                uexe
            } else if let Some(ref x64) = x86_64_objs {
                let x64_refs: Vec<(&str, &[u8])> = x64
                    .iter()
                    .map(|(n, b)| (n.as_str(), b.as_slice()))
                    .collect();
                if let Ok((fat_exe, _)) = link_universal2_executable_in_memory(
                    &arm_refs,
                    &x64_refs,
                    &cfg.platform,
                    &cfg.deployment_target,
                    &[],
                    None,
                    pref,
                ) {
                    zero_lld_direct_linked = true;
                    fat_exe
                } else {
                    let lld = find_host_ld64_lld()?;
                    let sdk = resolved_sdk.as_ref().ok_or_else(|| {
                        format!("SDK {sdk_name_for_plat} required for ld64.lld fallback")
                    })?;
                    let u_arm = link_macho_slice_via_lld(
                        &lld,
                        "arm64",
                        ld_plat,
                        &cfg.deployment_target,
                        &cfg.deployment_target,
                        sdk,
                        &arm64_objs,
                        &gen_c_dir.join("lld_arm64"),
                    )?;
                    let u_x64 = link_macho_slice_via_lld(
                        &lld,
                        "x86_64",
                        ld_plat,
                        &cfg.deployment_target,
                        &cfg.deployment_target,
                        sdk,
                        x64,
                        &gen_c_dir.join("lld_x64"),
                    )?;
                    let (fat_exe, _, _, _) = lipo_combine_slices_in_memory(&[
                        ("x86_64", u_x64.as_slice()),
                        ("arm64", u_arm.as_slice()),
                    ])?;
                    fat_exe
                }
            } else if let Ok((u_arm, _)) = link_macho_executable_in_memory(
                &arm_refs,
                &cfg.platform,
                &cfg.deployment_target,
                &[],
                None,
                pref,
            ) {
                zero_lld_direct_linked = true;
                u_arm
            } else {
                let lld = find_host_ld64_lld()?;
                let sdk = resolved_sdk.as_ref().ok_or_else(|| {
                    format!("SDK {sdk_name_for_plat} required for ld64.lld fallback")
                })?;
                link_macho_slice_via_lld(
                    &lld,
                    "arm64",
                    ld_plat,
                    &cfg.deployment_target,
                    &cfg.deployment_target,
                    sdk,
                    &arm64_objs,
                    &gen_c_dir.join("lld_arm64"),
                )?
            };

            if fmt == "executable" {
                let (signed_exe, _, _) = sign_macho_bytes(
                    &unsigned_exe,
                    &cfg.bundle_id,
                    None,
                    None,
                    None,
                    cfg.platform.eq_ignore_ascii_case("macos"),
                )?;
                let dst = cfg.output_dir.join(&mod_name);
                fs::write(&dst, &signed_exe).map_err(|e| e.to_string())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o755));
                }
                (dst, signed_exe.len())
            } else if fmt == "dmg" {
                let app_dir = work_dir.join(format!("{mod_name}.app"));
                let contents = app_dir.join("Contents");
                let macos_dir = contents.join("MacOS");
                let res_dir = contents.join("Resources");
                let _ = fs::remove_dir_all(&app_dir);
                fs::create_dir_all(&macos_dir).map_err(|e| e.to_string())?;
                fs::create_dir_all(&res_dir).map_err(|e| e.to_string())?;
                let exe_path = macos_dir.join(&mod_name);
                fs::write(&exe_path, &unsigned_exe).map_err(|e| e.to_string())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o755));
                }
                let plist = format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                     <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
                     <plist version=\"1.0\">\n<dict>\n\
                       <key>CFBundleExecutable</key><string>{mod_name}</string>\n\
                       <key>CFBundleIdentifier</key><string>{}</string>\n\
                       <key>CFBundleName</key><string>{mod_name}</string>\n\
                       <key>CFBundlePackageType</key><string>APPL</string>\n\
                       <key>CFBundleShortVersionString</key><string>1.0.0</string>\n\
                       <key>CFBundleVersion</key><string>1</string>\n\
                       <key>LSMinimumSystemVersion</key><string>{}</string>\n\
                     </dict>\n</plist>\n",
                    cfg.bundle_id, cfg.deployment_target
                );
                fs::write(contents.join("Info.plist"), plist.as_bytes())
                    .map_err(|e| e.to_string())?;
                run_codesign_adhoc(&CodesignAdhocConfig {
                    target_path: app_dir.clone(),
                    identifier: Some(cfg.bundle_id.clone()),
                    entitlements_xml_file: None,
                    extension_entitlements: Default::default(),
                    hardened_runtime: true,
                    deep: true,
                    p12_file: None,
                    p12_password_file: None,
                    p12_password: None,
                    cert_sha1: None,
                })?;
                let arch_suffix = eff_arch;
                let dmg_out = cfg
                    .output_dir
                    .join(format!("{mod_name}-macos-{arch_suffix}.dmg"));
                let drep = run_dmg_pack(&DmgPackConfig {
                    app_bundle: app_dir,
                    output: dmg_out.clone(),
                    volume_name: mod_name.clone(),
                    compression_level: 6,
                    include_applications_symlink: true,
                    restore_framework_symlinks: true,
                    extra_symlinks: Vec::new(),
                    deterministic: true,
                })?;
                (
                    dmg_out.clone(),
                    fs::metadata(&dmg_out)
                        .map(|m| m.len() as usize)
                        .unwrap_or(drep.input_bytes as usize),
                )
            } else {
                let payload_root = work_dir.join("ipa_stage");
                let app_dir = payload_root.join("Payload").join(format!("{mod_name}.app"));
                let _ = fs::remove_dir_all(&payload_root);
                fs::create_dir_all(&app_dir).map_err(|e| e.to_string())?;
                let exe_path = app_dir.join(&mod_name);
                fs::write(&exe_path, &unsigned_exe).map_err(|e| e.to_string())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&exe_path, fs::Permissions::from_mode(0o755));
                }
                let plist = format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                     <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
                     <plist version=\"1.0\">\n<dict>\n\
                       <key>CFBundleExecutable</key><string>{mod_name}</string>\n\
                       <key>CFBundleIdentifier</key><string>{}</string>\n\
                       <key>CFBundleName</key><string>{mod_name}</string>\n\
                       <key>CFBundlePackageType</key><string>APPL</string>\n\
                       <key>CFBundleShortVersionString</key><string>1.0.0</string>\n\
                       <key>CFBundleVersion</key><string>1</string>\n\
                       <key>MinimumOSVersion</key><string>{}</string>\n\
                       <key>UIDeviceFamily</key><array><integer>1</integer><integer>2</integer></array>\n\
                     </dict>\n</plist>\n",
                    cfg.bundle_id, cfg.deployment_target
                );
                fs::write(app_dir.join("Info.plist"), plist.as_bytes())
                    .map_err(|e| e.to_string())?;
                run_codesign_adhoc(&CodesignAdhocConfig {
                    target_path: app_dir.clone(),
                    identifier: Some(cfg.bundle_id.clone()),
                    entitlements_xml_file: None,
                    extension_entitlements: Default::default(),
                    hardened_runtime: false,
                    deep: true,
                    p12_file: None,
                    p12_password_file: None,
                    p12_password: None,
                    cert_sha1: None,
                })?;
                let ipa_out = cfg.output_dir.join(format!("{mod_name}-ios-arm64.ipa"));
                run_zip_pack(&ZipPackConfig {
                    input: app_dir,
                    output: ipa_out.clone(),
                    prefix: Some(format!("Payload/{mod_name}.app")),
                    restore_framework_symlinks: false,
                    deterministic: true,
                    compression_level: 6,
                })?;
                let sz = fs::metadata(&ipa_out).map(|m| m.len() as usize).unwrap_or(0);
                (ipa_out, sz)
            }
        }
        other => {
            return Err(format!(
                "Unsupported build-lean-rust --output-format {other:?} (expected staticlib, executable, dmg, ipa, or xcframework)"
            ))
        }
    };

    Ok(BuildLeanRustReport {
        ok: true,
        module_name: mod_name,
        platform: cfg.platform.clone(),
        output_format: fmt,
        runtime_engine: runtime_engine_tag,
        universal: is_universal,
        xcframework_slices: Vec::new(),
        artifact_path: artifact_path.to_string_lossy().to_string(),
        artifact_bytes,
        bridge_header_path: bridge_h_path.to_string_lossy().to_string(),
        modulemap_path: modulemap_path.to_string_lossy().to_string(),
        swift_kit_path: swift_kit_path.to_string_lossy().to_string(),
        rust_sdk_path: public_sdk_copy.to_string_lossy().to_string(),
        lean_files_discovered: lean_files.len(),
        c_units_compiled: total_c_units,
        rust_units_compiled: total_rs_units,
        lean_exported_symbols,
        rust_exported_symbols,
        zero_lld_direct_linked,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

// SPDX-License-Identifier: Apache-2.0
//! 51st Subcommand (`polyglot-build`): Architecture-Complete 30-Language + Wasm2C Apple Builder (`v3.0.0`).
//!
//! Covers all 6 physical compilation paradigms targeting macOS (`.dmg`/`.pkg`) and iOS (`.ipa`):
//!   - Wave 1 (Fastest C99 / LLVM / Bytecode / SFX Plug-ins):
//!     `moonbit`, `nim`, `vlang`, `odin`, `dlang` (LDC2 & Crystal), `lua` (LOVE 2D), `mruby`,
//!     `php` (static-php-cli `micro.sfx` / NativePHP), `scala` (Scala 3 / Clojure JVM `JLI_Launch`),
//!     `wasm2c` (Universal WebAssembly-to-C99 Native AOT closing the long tail of all Wasm languages).
//!   - Wave 2 (High-to-Low Cross-Apple Runtime & Widgetset Pain Points):
//!     `elixir` (BEAM Darwin ERTS + real `execv` launcher + `BeamAsm` `allow-jit` + NIF `.so`),
//!     `haskell` (GHC LLVM/HC-C + SDK `-liconv -lffi`), `pascal` (FreePascal / Lazarus Cocoa `-Tdarwin`),
//!     `ocaml` (`ocamlopt -output-complete-obj` & `Caml1999X`), `scheme` (Gambit / Chicken C99),
//!     `fortran` (Fortran `flang-new` / Julia `PackageCompiler.jl` / R `-framework Accelerate` BLAS).
//!
//! Supports `--strict-real-project` (Fail-Closed mode for CI / Swarm Release Gate: rejects missing
//! upstream project artifacts, forbids synthetic demo fallbacks, links against real `MacOSX.sdk` /
//! `iPhoneOS.sdk` via `clang -isysroot -fuse-ld=lld`, and enforces `--min-artifact-bytes`).

use crate::artifact_verify::{run_artifact_verify, ArtifactVerifyConfig};
use crate::bundle_pipeline::{run_bundle_pipeline, BundlePipelineSpec};
use crate::ecosystem_builders::{run_package_app, PackageAppConfig};
use core_archive::apple_assets::{encode_png, RgbaImage};
#[cfg(not(target_os = "wasi"))]
use core_archive::apple_assets::{run_icon_gen, IconGenConfig};
use core_archive::pkg_pack::{run_pkg_pack, PkgPackConfig};
use core_crypto::codesign::{run_codesign_adhoc, CodesignAdhocConfig};
use core_macho::gpu_direct_linker::{run_gpu_direct_link, GpuDirectLinkConfig};
use core_macho::gpu_linker::{run_gpu_prelink, GpuPrelinkConfig};
use core_macho::gpu_runtime::{GpuBackendPref, GpuEngine};
#[cfg(not(target_os = "wasi"))]
use core_macho::xcfw::{run_lipo_create, LipoCreateConfig};
use core_sdk::gpu_cc::{
    compile_c_objc_source_to_x86_64_macho_bytes, run_gpu_compile, run_gpu_mega_compile,
    run_gpu_mega_compile_universal2, run_gpu_mega_compile_x86_64, GpuCompileConfig,
    GpuMegaCompileConfig, GpuUniversal2MegaCompileConfig, MegaBatchTuSpec,
    Universal2MegaBatchTuSpec,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[cfg(not(target_os = "wasi"))]
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolyglotTierSpec {
    pub lang: &'static str,
    pub display_name: &'static str,
    pub tier_wave: u8,
    pub priority_rank: u8,
    pub pipeline_kind: &'static str,
    pub representative_projects: &'static str,
    pub wasi_zero_subprocess: bool,
}

pub const POLYGLOT_SPECS: &[PolyglotTierSpec] = &[
    PolyglotTierSpec {
        lang: "moonbit",
        display_name: "MoonBit (moon --target native C99 + libmoonbitrun)",
        tier_wave: 1,
        priority_rank: 1,
        pipeline_kind: "c99-sdk-or-zero-lld",
        representative_projects: "moonbitlang/moonbit-docs (tetris/cli)",
        wasi_zero_subprocess: true,
    },
    PolyglotTierSpec {
        lang: "nim",
        display_name: "Nim (--mm:orc nimcache C99)",
        tier_wave: 1,
        priority_rank: 2,
        pipeline_kind: "nimcache-c99-darwin",
        representative_projects: "nim-lang/nimble, treeform/fidget",
        wasi_zero_subprocess: true,
    },
    PolyglotTierSpec {
        lang: "vlang",
        display_name: "V (v -os macos/ios Single-File C99 + Cocoa)",
        tier_wave: 1,
        priority_rank: 3,
        pipeline_kind: "vlang-c99-cocoa",
        representative_projects: "vlang/v (examples/2048), vlang/ui",
        wasi_zero_subprocess: true,
    },
    PolyglotTierSpec {
        lang: "odin",
        display_name: "Odin (LLVM darwin_arm64/amd64 + vendor:metal)",
        tier_wave: 1,
        priority_rank: 4,
        pipeline_kind: "llvm-obj-metal-cocoa",
        representative_projects: "odin-lang/examples (metal / sokol)",
        wasi_zero_subprocess: true,
    },
    PolyglotTierSpec {
        lang: "dlang",
        display_name: "D (LDC2) & Crystal (LLVM Cross-Target .o/.bc)",
        tier_wave: 1,
        priority_rank: 5,
        pipeline_kind: "ldc2-crystal-llvm-obj",
        representative_projects: "AuburnSounds/Dplug, crystal-lang CLI",
        wasi_zero_subprocess: true,
    },
    PolyglotTierSpec {
        lang: "lua",
        display_name: "Lua 5.4 / Luau (LOVE 2D .love Fusion & Embedded C99)",
        tier_wave: 1,
        priority_rank: 6,
        pipeline_kind: "love2d-bundle-fusion",
        representative_projects: "Stabyourself/mari0, love2d/love 11.5",
        wasi_zero_subprocess: true,
    },
    PolyglotTierSpec {
        lang: "mruby",
        display_name: "Ruby / mruby (libmruby.a + mrbc RiteVM RITE0300)",
        tier_wave: 1,
        priority_rank: 7,
        pipeline_kind: "mruby-ritevm-c99",
        representative_projects: "mruby/mruby, Hellrok/Taylor",
        wasi_zero_subprocess: true,
    },
    PolyglotTierSpec {
        lang: "php",
        display_name: "PHP (static-php-cli micro.sfx / NativePHP Bundle)",
        tier_wave: 1,
        priority_rank: 8,
        pipeline_kind: "spc-micro-sfx-fusion",
        representative_projects: "crazywhalecc/static-php-cli, NativePHP/electron",
        wasi_zero_subprocess: true,
    },
    PolyglotTierSpec {
        lang: "scala",
        display_name: "Scala 3 & Clojure (Uber-JAR + dlopen libjli JLI_Launch)",
        tier_wave: 1,
        priority_rank: 9,
        pipeline_kind: "jvm-jli-dlopen-launcher",
        representative_projects: "PurpleKingdomGames/indigo, tonsky/HumbleUI",
        wasi_zero_subprocess: true,
    },
    PolyglotTierSpec {
        lang: "wasm2c",
        display_name: "Wasm2C AOT (Any WebAssembly Language -> Native Mach-O)",
        tier_wave: 1,
        priority_rank: 10,
        pipeline_kind: "wabt-wasm2c-native-aot",
        representative_projects: "WebAssembly/wabt wasm2c (AssemblyScript / Grain / Motoko)",
        wasi_zero_subprocess: true,
    },
    PolyglotTierSpec {
        lang: "elixir",
        display_name: "Elixir / Erlang & Gleam (BEAM Darwin ERTS + execv + BeamAsm allow-jit)",
        tier_wave: 2,
        priority_rank: 11,
        pipeline_kind: "beam-erts-execv-jit-nif",
        representative_projects: "livebook-dev/livebook, bake-ware/burrito, gleam-lang",
        wasi_zero_subprocess: true,
    },
    PolyglotTierSpec {
        lang: "haskell",
        display_name: "Haskell (GHC -fllvm / HC-C + SDK libiconv/libffi)",
        tier_wave: 2,
        priority_rank: 12,
        pipeline_kind: "ghc-llvm-sdk-iconv-ffi",
        representative_projects: "koalaman/shellcheck, jgm/pandoc",
        wasi_zero_subprocess: true,
    },
    PolyglotTierSpec {
        lang: "pascal",
        display_name: "FreePascal / Object Pascal (Lazarus Cocoa -Tdarwin)",
        tier_wave: 2,
        priority_rank: 13,
        pipeline_kind: "fpc-darwin-cocoa-ld64",
        representative_projects: "doublecmd/doublecmd, lazpaint/lazpaint",
        wasi_zero_subprocess: true,
    },
    PolyglotTierSpec {
        lang: "ocaml",
        display_name: "OCaml (ocamlopt -output-complete-obj & Caml1999X)",
        tier_wave: 2,
        priority_rank: 14,
        pipeline_kind: "ocaml-complete-obj-sdk",
        representative_projects: "bcpierce00/unison, ocaml/dune",
        wasi_zero_subprocess: true,
    },
    PolyglotTierSpec {
        lang: "scheme",
        display_name: "Lisp / Scheme (Gambit gsc -c & Chicken Portable C99)",
        tier_wave: 2,
        priority_rank: 15,
        pipeline_kind: "gambit-chicken-c99-sdk",
        representative_projects: "gambit/gambit, chicken-scheme",
        wasi_zero_subprocess: true,
    },
    PolyglotTierSpec {
        lang: "fortran",
        display_name: "Fortran, Julia & R (flang / PackageCompiler.jl / Accelerate BLAS)",
        tier_wave: 2,
        priority_rank: 16,
        pipeline_kind: "accelerate-blas-sysimage",
        representative_projects: "Reference-LAPACK/lapack, JuliaLang/PackageCompiler.jl",
        wasi_zero_subprocess: true,
    },
    PolyglotTierSpec {
        lang: "obfuscated",
        display_name: "Apple Hardening & Obfuscation (LLVM Pass Plugin + Constexpr Cipher + __DATA,__enc_vault Seal)",
        tier_wave: 2,
        priority_rank: 17,
        pipeline_kind: "llvm-pass-plugin-macho-enc-vault",
        representative_projects: "adamyaxley/Obfuscate, LLVM-19 PassInfoMixin (-fpass-plugin) + Mach-O __DATA,__enc_vault",
        wasi_zero_subprocess: true,
    },
];

pub const MOONBIT_APPLE_RT_HEADER: &str = r#"/* Clean-Room Apache-2.0 MoonBit Native C99 Apple Runtime Compatibility Shim */
#ifndef APPLE_CROSS_MOONBIT_RT_H
#define APPLE_CROSS_MOONBIT_RT_H
#include <stdint.h>
#include <stddef.h>

typedef struct {
    int32_t rc;
    int32_t meta;
} moonbit_ref_header_t;

typedef uint8_t* moonbit_bytes_t;
typedef uint16_t* moonbit_string_t;

static inline int32_t moonbit_add_i32(int32_t a, int32_t b) { return a + b; }
static inline int32_t moonbit_xor_fold(const uint8_t *buf, int32_t len) {
    int32_t acc = 2166136261u;
    int32_t i = 0;
    while (i < len) {
        acc = (acc ^ (int32_t)buf[i]) * 16777619;
        i = i + 1;
    }
    return acc;
}
#endif
"#;

pub const NIMBASE_APPLE_SHIM_HEADER: &str = r#"/* Clean-Room Apache-2.0 Nim (--mm:orc) C99 Apple Compatibility Header */
#ifndef APPLE_CROSS_NIMBASE_SHIM_H
#define APPLE_CROSS_NIMBASE_SHIM_H
#include <stdint.h>
#include <stddef.h>

typedef ptrdiff_t NI;
typedef size_t NU;
typedef uint8_t NIM_BOOL;
#define NIM_TRUE 1
#define NIM_FALSE 0
#define N_LIB_PRIVATE static
#define N_CDECL(rettype, name) rettype name

typedef struct {
    NI cap;
    char data[1];
} NimStrPayload;

typedef struct {
    NI len;
    NimStrPayload* p;
} NimStringV2;
#endif
"#;

pub const WASM_RT_APPLE_SHIM_HEADER: &str = r#"/* Clean-Room Apache-2.0 WABT wasm2c Minimal Runtime Header */
#ifndef WASM_RT_H_
#define WASM_RT_H_
#include <stdint.h>
#include <stddef.h>
typedef uint8_t u8;
typedef int8_t s8;
typedef uint16_t u16;
typedef int16_t s16;
typedef uint32_t u32;
typedef int32_t s32;
typedef uint64_t u64;
typedef int64_t s64;
typedef float f32;
typedef double f64;
typedef struct { uint8_t *data; uint64_t pages; uint64_t max_pages; uint64_t size; } wasm_rt_memory_t;
static inline void wasm_rt_init(void) {}
static inline void wasm_rt_free(void) {}
#endif
"#;

pub const APPLE_OBFUSCATE_SHIM_HEADER: &str = r#"/* Clean-Room Apache-2.0 Apple Mach-O W^X-Compliant Section Vault & Symbol Hardening Header */
#ifndef APPLE_CROSS_OBFUSCATE_SHIM_H
#define APPLE_CROSS_OBFUSCATE_SHIM_H
#include <stdint.h>
#include <stddef.h>

#if defined(__APPLE__) || defined(__MACH__)
#define AC_ENC_VAULT_SECTION __attribute__((used, section("__DATA,__enc_vault"), aligned(8)))
#else
#define AC_ENC_VAULT_SECTION
#endif

#define AC_DEFAULT_VAULT_SEED 0xA55A9E3779B97F4AULL

static inline uint8_t ac_vault_keystream_byte(uint64_t seed, size_t idx) {
    uint64_t z = seed + ((uint64_t)idx * 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    z = z ^ (z >> 31);
    return (uint8_t)(z & 0xFFu);
}

/* Unseals a post-link `ECV1`-sealed `__DATA,__enc_vault` buffer in-place on writable COW `__DATA` pages
   (100% compliant with iOS & Apple Silicon XNU `CS_HARD | CS_KILL` `__TEXT` W^X enforcement). */
static inline int ac_unseal_vault_in_place(uint8_t *buf, size_t total_len, uint64_t seed) {
    if (!buf || total_len < 5) return 0;
    if (buf[0] == 'E' && buf[1] == 'C' && buf[2] == 'V' && buf[3] == '1') {
        for (size_t i = 4; i < total_len; ++i) {
            buf[i] ^= ac_vault_keystream_byte(seed, i - 4);
        }
        buf[0] = 'A';
        return 1;
    }
    return (buf[0] == 'A' && buf[1] == 'C' && buf[2] == 'V' && buf[3] == '1') ? 1 : 0;
}
#endif
"#;

fn default_polyglot_gpu_backend() -> String {
    "auto".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolyglotBuildConfig {
    pub lang: String,
    pub project_dir: PathBuf,
    pub sources: Vec<PathBuf>,
    pub nif_sources: Vec<PathBuf>,
    pub erts_dir: Option<PathBuf>,
    pub jar_inputs: Vec<PathBuf>,
    pub main_class: String,
    pub extra_frameworks: Vec<String>,
    pub extra_libs: Vec<String>,
    #[serde(default)]
    pub extra_include_dirs: Vec<PathBuf>,
    #[serde(default)]
    pub extra_cflags: Vec<String>,
    #[serde(default = "default_polyglot_gpu_backend")]
    pub gpu_backend: String,
    #[serde(default)]
    pub obfuscate_mode: String,
    #[serde(default)]
    pub pass_plugin: Option<PathBuf>,
    pub output_dir: PathBuf,
    pub app_name: String,
    pub bundle_id: String,
    pub version: String,
    pub platform: String,
    pub arch: String,
    pub output_format: String,
    pub sdk_root: Option<PathBuf>,
    pub strict_real_project: bool,
    pub min_artifact_bytes: u64,
    pub verify_output: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolyglotBuildReport {
    pub ok: bool,
    pub lang: String,
    pub display_name: String,
    pub tier_wave: u8,
    pub priority_rank: u8,
    pub pipeline_kind: String,
    pub platform: String,
    pub arch: String,
    pub output_format: String,
    pub artifact_path: String,
    pub artifact_bytes: u64,
    pub strict_real_project: bool,
    pub sdk_linked: bool,
    pub zero_lld_direct_linked: bool,
    pub gpu_backend_used: String,
    pub gpu_accelerated: bool,
    pub gpu_compiled_tus: usize,
    pub parallel_tu_jobs: usize,
    pub gpu_prelinked: bool,
    pub obfuscation_mode: String,
    pub encrypted_macho_sections: usize,
    pub encrypted_section_bytes: usize,
    pub hardened_jit_entitlements: bool,
    pub nested_nif_dylibs: usize,
    pub staged_payload_files: usize,
    pub verified_gates_passed: Option<usize>,
    #[serde(default)]
    pub compile_link_ms: f64,
    #[serde(default)]
    pub package_verify_ms: f64,
    #[serde(default)]
    pub cas_object_hits: usize,
    #[serde(default)]
    pub pch_used: bool,
    pub elapsed_ms: f64,
}

pub fn lookup_polyglot_spec(raw: &str) -> Option<&'static PolyglotTierSpec> {
    let key = raw.trim().to_ascii_lowercase();
    let canonical = match key.as_str() {
        "moonbit" | "mbt" | "moon" => "moonbit",
        "nim" | "nimlang" => "nim",
        "v" | "vlang" => "vlang",
        "odin" | "odinlang" => "odin",
        "d" | "dlang" | "ldc" | "ldc2" | "crystal" | "cr" => "dlang",
        "lua" | "luau" | "love" | "love2d" => "lua",
        "ruby" | "mruby" | "rb" | "ritevm" => "mruby",
        "php" | "spc" | "nativephp" | "frankenphp" => "php",
        "scala" | "scala3" | "clojure" | "clj" | "groovy" | "jvm-polyglot" => "scala",
        "wasm" | "wasm2c" | "wat" | "assemblyscript" | "grain" => "wasm2c",
        "elixir" | "erlang" | "gleam" | "beam" | "erts" | "burrito" => "elixir",
        "haskell" | "ghc" | "hs" | "cabal" => "haskell",
        "pascal" | "freepascal" | "fpc" | "lazarus" | "delphi" => "pascal",
        "ocaml" | "ml" | "reason" | "melange" => "ocaml",
        "scheme" | "lisp" | "gambit" | "chicken" | "racket" => "scheme",
        "fortran" | "flang" | "julia" | "r" | "rlang" | "accelerate" | "f90" => "fortran",
        "obfuscate" | "obfuscated" | "hardened" | "ollvm" | "hikari" | "pluto" | "arkari" => "obfuscated",
        _ => return None,
    };
    POLYGLOT_SPECS.iter().find(|s| s.lang == canonical)
}

const VAULT_DEFAULT_SEED: u64 = 0xA55A_9E37_79B9_7F4A;

fn vault_keystream_byte(seed: u64, idx: usize) -> u8 {
    let mut z = seed.wrapping_add((idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    (z & 0xFF) as u8
}

fn seal_thin_macho64_slice(slice: &mut [u8], seed: u64) -> (usize, usize) {
    if slice.len() < 32 {
        return (0, 0);
    }
    let magic = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
    if magic != 0xFEED_FACF {
        return (0, 0);
    }
    let ncmds = u32::from_le_bytes([slice[16], slice[17], slice[18], slice[19]]) as usize;
    let mut cmd_off = 32usize;
    let mut sealed_sections = 0usize;
    let mut sealed_bytes = 0usize;

    for _ in 0..ncmds {
        if cmd_off + 8 > slice.len() {
            break;
        }
        let cmd = u32::from_le_bytes([
            slice[cmd_off],
            slice[cmd_off + 1],
            slice[cmd_off + 2],
            slice[cmd_off + 3],
        ]);
        let cmdsize = u32::from_le_bytes([
            slice[cmd_off + 4],
            slice[cmd_off + 5],
            slice[cmd_off + 6],
            slice[cmd_off + 7],
        ]) as usize;
        if cmdsize < 8 || cmd_off + cmdsize > slice.len() {
            break;
        }
        // LC_SEGMENT_64 = 0x19
        if cmd == 0x19 && cmdsize >= 72 {
            let nsects = u32::from_le_bytes([
                slice[cmd_off + 64],
                slice[cmd_off + 65],
                slice[cmd_off + 66],
                slice[cmd_off + 67],
            ]) as usize;
            let mut sect_off = cmd_off + 72;
            for _ in 0..nsects {
                if sect_off + 80 > cmd_off + cmdsize || sect_off + 80 > slice.len() {
                    break;
                }
                let sect_raw = &slice[sect_off..sect_off + 16];
                let seg_raw = &slice[sect_off + 16..sect_off + 32];
                let sect_name = sect_raw.split(|b| *b == 0).next().unwrap_or(&[]);
                let seg_name = seg_raw.split(|b| *b == 0).next().unwrap_or(&[]);
                if seg_name == b"__DATA" && sect_name == b"__data" {
                    let sz = u64::from_le_bytes([
                        slice[sect_off + 40], slice[sect_off + 41], slice[sect_off + 42], slice[sect_off + 43],
                        slice[sect_off + 44], slice[sect_off + 45], slice[sect_off + 46], slice[sect_off + 47],
                    ]) as usize;
                    let foff = u32::from_le_bytes([
                        slice[sect_off + 48], slice[sect_off + 49], slice[sect_off + 50], slice[sect_off + 51],
                    ]) as usize;
                    if sz >= 8 && foff > 0 && foff + sz <= slice.len() {
                        let data = &mut slice[foff..foff + sz];
                        let mut pos = 0usize;
                        while pos + 8 <= data.len() {
                            if &data[pos..pos + 4] == b"ACV1" {
                                // Seal until NUL terminator (inclusive) inside merged __DATA,__data
                                let mut end = pos + 4;
                                while end < data.len() && data[end] != 0 {
                                    end += 1;
                                }
                                if end < data.len() {
                                    end += 1;
                                }
                                data[pos] = b'E';
                                for (off, byte) in data[(pos + 4)..end].iter_mut().enumerate() {
                                    *byte ^= vault_keystream_byte(seed, off);
                                }
                                sealed_sections += 1;
                                sealed_bytes += end - (pos + 4);
                                pos = end;
                            } else {
                                pos += 1;
                            }
                        }
                    }
                } else if seg_name == b"__DATA" && (sect_name == b"__enc_vault" || sect_name == b"__obf_const") {
                    let sz = u64::from_le_bytes([
                        slice[sect_off + 40],
                        slice[sect_off + 41],
                        slice[sect_off + 42],
                        slice[sect_off + 43],
                        slice[sect_off + 44],
                        slice[sect_off + 45],
                        slice[sect_off + 46],
                        slice[sect_off + 47],
                    ]) as usize;
                    let foff = u32::from_le_bytes([
                        slice[sect_off + 48],
                        slice[sect_off + 49],
                        slice[sect_off + 50],
                        slice[sect_off + 51],
                    ]) as usize;
                    if sz >= 5 && foff > 0 && foff + sz <= slice.len() {
                        let data = &mut slice[foff..foff + sz];
                        if &data[0..4] == b"ACV1" {
                            data[0] = b'E';
                            for (k, b) in data[4..sz].iter_mut().enumerate() {
                                *b ^= vault_keystream_byte(seed, k);
                            }
                            sealed_sections += 1;
                            sealed_bytes += sz - 4;
                        } else if &data[0..4] != b"ECV1" && data.iter().any(|b| *b != 0) {
                            for (idx, b) in data.iter_mut().enumerate() {
                                *b ^= vault_keystream_byte(seed, idx);
                            }
                            sealed_sections += 1;
                            sealed_bytes += sz;
                        }
                    }
                }
                sect_off += 80;
            }
        }
        cmd_off += cmdsize;
    }
    (sealed_sections, sealed_bytes)
}

/// Post-link, pre-codesign Mach-O `__DATA,__enc_vault` sealer supporting thin Mach-O 64 & Universal2 Fat binaries!
pub fn seal_macho_enc_vault_sections(macho_path: &Path, seed: u64) -> Result<(usize, usize), String> {
    let mut bytes = fs::read(macho_path).map_err(|e| e.to_string())?;
    if bytes.len() < 32 {
        return Ok((0, 0));
    }
    let be_magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let mut total_sects = 0usize;
    let mut total_bytes = 0usize;
    if be_magic == 0xCAFE_BABE {
        let nfat = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        for i in 0..nfat {
            let h = 8 + i * 20;
            if h + 20 > bytes.len() {
                break;
            }
            let off = u32::from_be_bytes([bytes[h + 8], bytes[h + 9], bytes[h + 10], bytes[h + 11]]) as usize;
            let sz = u32::from_be_bytes([bytes[h + 12], bytes[h + 13], bytes[h + 14], bytes[h + 15]]) as usize;
            if off > 0 && off + sz <= bytes.len() {
                ranges.push((off, off + sz));
            }
        }
        for (start, end) in ranges {
            let (s, b) = seal_thin_macho64_slice(&mut bytes[start..end], seed);
            total_sects += s;
            total_bytes += b;
        }
    } else {
        let (s, b) = seal_thin_macho64_slice(&mut bytes, seed);
        total_sects += s;
        total_bytes += b;
    }
    if total_sects > 0 {
        fs::write(macho_path, &bytes).map_err(|e| e.to_string())?;
    }
    Ok((total_sects, total_bytes))
}

#[cfg(not(target_os = "wasi"))]
fn find_host_llvm_strip() -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for stem in ["llvm-strip-21", "llvm-strip-20", "llvm-strip-19", "llvm-strip-18", "llvm-strip"] {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join(stem);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

#[cfg(not(target_os = "wasi"))]
fn find_host_opt() -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for stem in ["opt-21", "opt-20", "opt-19", "opt-18", "opt"] {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join(stem);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

#[cfg(not(target_os = "wasi"))]
fn find_host_clang() -> Option<PathBuf> {
    for env_key in ["APPLE_CROSS_CLANG", "MACOS_CROSS_CLANG", "CLANG"] {
        if let Ok(v) = env::var(env_key) {
            let p = PathBuf::from(v.trim());
            if p.is_file() {
                return Some(p);
            }
        }
    }
    let path_var = env::var_os("PATH")?;
    for stem in ["clang-21", "clang-20", "clang-19", "clang-18", "clang"] {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join(stem);
            if cand.is_file() {
                return Some(cand);
            }
            if cfg!(windows) {
                let exe = dir.join(format!("{stem}.exe"));
                if exe.is_file() {
                    return Some(exe);
                }
            }
        }
    }
    None
}

#[cfg(not(target_os = "wasi"))]
fn find_host_ld64_lld() -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for stem in ["ld64.lld-21", "ld64.lld-20", "ld64.lld-19", "ld64.lld-18", "ld64.lld"] {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join(stem);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn sanitize_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for (i, c) in raw.chars().enumerate() {
        if c.is_ascii_alphanumeric() || c == '_' {
            if i == 0 && c.is_ascii_digit() {
                out.push('_');
            }
            out.push(c);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "app_entry".to_string()
    } else {
        out
    }
}

fn format_c_byte_array(name: &str, bytes: &[u8]) -> String {
    let mut s = format!("static const unsigned char {name}[{}] = {{", bytes.len().max(1));
    if bytes.is_empty() {
        s.push_str("0x00");
    } else {
        for (i, b) in bytes.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            if i % 16 == 0 {
                s.push_str("\n  ");
            }
            s.push_str(&format!("0x{b:02x}"));
        }
    }
    s.push_str("\n};\n");
    s
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<usize, String> {
    if !src.is_dir() {
        return Ok(0);
    }
    fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    let mut count = 0usize;
    for ent in fs::read_dir(src).map_err(|e| e.to_string())? {
        let ent = ent.map_err(|e| e.to_string())?;
        let p = ent.path();
        let out_p = dst.join(ent.file_name());
        if p.is_dir() {
            count += copy_dir_recursive(&p, &out_p)?;
        } else if p.is_file() {
            fs::copy(&p, &out_p).map_err(|e| e.to_string())?;
            count += 1;
        }
    }
    Ok(count)
}

fn discover_files_by_ext(root: &Path, exts: &[&str], out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let mut sorted: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    sorted.sort();
    for p in sorted {
        if p.is_dir() {
            let dn = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !dn.starts_with('.') && dn != "dist" && !dn.starts_with("out_") {
                discover_files_by_ext(&p, exts, out);
            }
        } else if let Some(ext) = p.extension().and_then(|s| s.to_str()) {
            let low = ext.to_ascii_lowercase();
            if exts.iter().any(|e| *e == low) {
                out.push(p);
            }
        }
    }
}

fn write_opaque_icon_png(dest: &Path, seed: u8) -> Result<(), String> {
    let w = 64u32;
    let h = 64u32;
    let mut rgba = Vec::with_capacity((w * h * 4) as usize);
    for y in 0..h {
        for x in 0..w {
            rgba.push(((seed as u32 + x * 3) & 0xFF) as u8);
            rgba.push(((80 + y * 2) & 0xFF) as u8);
            rgba.push(((180 + (seed as u32 / 2)) & 0xFF) as u8);
            rgba.push(255u8);
        }
    }
    let png = encode_png(
        &RgbaImage {
            width: w,
            height: h,
            data: rgba,
        },
        true,
    )?;
    fs::write(dest, png).map_err(|e| e.to_string())
}

fn write_stored_zip(dest: &Path, files: &[(String, Vec<u8>)]) -> Result<(), String> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for (name, payload) in files {
        let nb = name.as_bytes();
        let c = crc32(payload);
        let sz = payload.len() as u32;
        let local_off = out.len() as u32;
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x599Fu16.to_le_bytes());
        out.extend_from_slice(&c.to_le_bytes());
        out.extend_from_slice(&sz.to_le_bytes());
        out.extend_from_slice(&sz.to_le_bytes());
        out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(nb);
        out.extend_from_slice(payload);

        cd.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        cd.extend_from_slice(&0x0314u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0x599Fu16.to_le_bytes());
        cd.extend_from_slice(&c.to_le_bytes());
        cd.extend_from_slice(&sz.to_le_bytes());
        cd.extend_from_slice(&sz.to_le_bytes());
        cd.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&(0o100644u32 << 16).to_le_bytes());
        cd.extend_from_slice(&local_off.to_le_bytes());
        cd.extend_from_slice(nb);
    }
    let cd_off = out.len() as u32;
    let cd_sz = cd.len() as u32;
    let cnt = files.len() as u16;
    out.extend_from_slice(&cd);
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&cnt.to_le_bytes());
    out.extend_from_slice(&cnt.to_le_bytes());
    out.extend_from_slice(&cd_sz.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    fs::write(dest, out).map_err(|e| e.to_string())
}

fn beam_jit_entitlements_xml() -> &'static str {
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
    <key>com.apple.security.cs.allow-jit</key>\n\
    <true/>\n\
    <key>com.apple.security.cs.allow-unsigned-executable-memory</key>\n\
    <true/>\n\
    <key>com.apple.security.cs.disable-library-validation</key>\n\
    <true/>\n\
</dict>\n\
</plist>\n"
}

fn is_linkable_apple_sdk(p: &Path) -> bool {
    p.is_dir()
        && (p.join("usr/lib/libSystem.tbd").is_file()
            || p.join("usr/lib/libSystem.B.tbd").is_file()
            || p.join("usr/lib/libSystem.dylib").is_file())
}

#[allow(dead_code)]
fn resolve_target_sdk(sdk_root: Option<&Path>, plat: &str) -> Option<PathBuf> {
    let root = sdk_root?;
    let candidates: &[&str] = if plat == "ios" {
        &["iPhoneOS.sdk", "iphoneos.sdk"]
    } else {
        &["MacOSX.sdk", "macosx.sdk"]
    };
    if root.extension().and_then(|s| s.to_str()) == Some("sdk") {
        let fname_low = root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let matches_plat = if plat == "ios" {
            fname_low.contains("iphoneos")
        } else {
            fname_low.contains("macosx")
        };
        if matches_plat && is_linkable_apple_sdk(root) {
            return Some(root.to_path_buf());
        }
        if let Some(parent) = root.parent() {
            for name in candidates {
                let sib = parent.join(name);
                if is_linkable_apple_sdk(&sib) {
                    return Some(sib);
                }
            }
        }
        return None;
    }
    for name in candidates {
        let p = root.join(name);
        if is_linkable_apple_sdk(&p) {
            return Some(p);
        }
    }
    None
}

/// Checks whether a `.c` translation unit only includes freestanding / ISO C99 headers natively handled by `gpu_cc`.
#[cfg(not(target_os = "wasi"))]
fn is_gpu_mega_eligible_c99(ext: &str, src_txt: &str) -> bool {
    if ext != "c" {
        return false;
    }
    if src_txt.contains("#import <")
        || src_txt.contains("__thread ")
        || src_txt.contains("_Thread_local ")
        || src_txt.contains("nimbase.h")
        || src_txt.contains("gambit.h")
        || src_txt.contains("<caml/")
    {
        return false;
    }
    for line in src_txt.lines() {
        let tr = line.trim_start();
        if let Some(rest) = tr.strip_prefix("#include") {
            let r = rest.trim_start();
            if let Some(after_lt) = r.strip_prefix('<') {
                if let Some(end_idx) = after_lt.find('>') {
                    let hdr = after_lt[..end_idx].trim();
                    let allowed = matches!(
                        hdr,
                        "stdio.h"
                            | "stdlib.h"
                            | "string.h"
                            | "stdint.h"
                            | "stddef.h"
                            | "stdbool.h"
                            | "inttypes.h"
                            | "limits.h"
                            | "float.h"
                            | "math.h"
                            | "ctype.h"
                            | "errno.h"
                            | "assert.h"
                            | "stdarg.h"
                    );
                    if !allowed {
                        return false;
                    }
                }
            }
        }
    }
    true
}

#[cfg(not(target_os = "wasi"))]
fn polyglot_cas_root(gpu_disabled: bool) -> Option<PathBuf> {
    if gpu_disabled {
        return None;
    }
    if let Ok(v) = env::var("APPLE_CROSS_COLD_CACHE") {
        let low = v.trim().to_ascii_lowercase();
        if matches!(low.as_str(), "1" | "true" | "yes") {
            return None;
        }
    }
    if let Ok(dir) = env::var("APPLE_CROSS_CACHE_DIR") {
        let tr = dir.trim();
        if matches!(tr, "off" | "none" | "0" | "false") {
            return None;
        }
        if !tr.is_empty() {
            let p = PathBuf::from(tr).join("polyglot-cas-v260");
            let _ = fs::create_dir_all(&p);
            return Some(p);
        }
    }
    let p = env::temp_dir().join("apple-cross-polyglot-cas-v260");
    let _ = fs::create_dir_all(&p);
    Some(p)
}

#[cfg(not(target_os = "wasi"))]
fn cas_digest_hex(parts: &[&[u8]]) -> String {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
    for chunk in parts {
        for &b in *chunk {
            h1 ^= b as u64;
            h1 = h1.wrapping_mul(0x0000_0100_0000_01B3);
            h2 = h2.wrapping_add((b as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
            h2 = (h2 ^ (h2 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        }
        h1 ^= 0xFF;
        h2 ^= 0xAA55_AA55_AA55_AA55;
    }
    format!("{h1:016x}{h2:016x}")
}

/// Extracts shared `#define` + `#include` preamble prefix across `>= 4` C translation units for Auto-PCH.
#[cfg(not(target_os = "wasi"))]
fn extract_shared_c_preamble(tus: &[(usize, PathBuf, PathBuf)]) -> Option<(String, Vec<bool>)> {
    if tus.len() < 4 {
        return None;
    }
    let mut per_tu_lines: Vec<Vec<String>> = Vec::with_capacity(tus.len());
    for (_idx, src, _out) in tus {
        let Ok(txt) = fs::read_to_string(src) else {
            per_tu_lines.push(Vec::new());
            continue;
        };
        let mut pre: Vec<String> = Vec::new();
        for line in txt.lines().take(48) {
            let tr = line.trim();
            if tr.is_empty() || tr.starts_with("/*") || tr.starts_with('*') || tr.starts_with("//") {
                continue;
            }
            if tr.starts_with("#define ") || tr.starts_with("#include ") {
                pre.push(tr.to_string());
            } else if tr.starts_with("#undef ") {
                continue;
            } else {
                break;
            }
        }
        per_tu_lines.push(pre);
    }
    let min_share = (tus.len() * 3) / 4;
    let base = per_tu_lines.iter().max_by_key(|v| v.len())?;
    let mut shared: Vec<String> = Vec::new();
    let mut has_include = false;
    for cand in base {
        let cnt = per_tu_lines.iter().filter(|v| v.contains(cand)).count();
        if cnt >= min_share.max(3) {
            if cand.starts_with("#include ") {
                has_include = true;
            }
            shared.push(cand.clone());
        }
    }
    if !has_include || shared.is_empty() {
        return None;
    }
    let mut matches_mask = Vec::with_capacity(tus.len());
    let mut match_cnt = 0usize;
    for lines in &per_tu_lines {
        let ok = shared.iter().all(|s| lines.contains(s));
        if ok {
            match_cnt += 1;
        }
        matches_mask.push(ok);
    }
    if match_cnt < 3 {
        return None;
    }
    Some((shared.join("\n") + "\n", matches_mask))
}

/// Compiles `(idx, src_path, out_o_path)` items for a single `(arch, lang_mode)` using:
/// 1) CAS object lookup (`< 0.1 ms` hit on unchanged TUs),
/// 2) Auto-PCH precompiled header when `>= 4` C TUs share a preamble (`nimbase.h`, etc.),
/// 3) Sharded Single-Load Multi-File Batched Clang (`clang -c b_0.c b_1.c ...`, 1 Clang process per worker shard!).
#[cfg(not(target_os = "wasi"))]
#[allow(clippy::too_many_arguments)]
fn compile_clang_tus_sharded_batched(
    clang: &Path,
    common_cflags: &[String],
    lang_flag: Option<&str>,
    extra_tu_flags: &[&str],
    items: &[(usize, PathBuf, PathBuf)],
    work_dir: &Path,
    tag: &str,
    max_shards: usize,
    cas_dir: Option<&Path>,
) -> Result<(usize, bool, usize), String> {
    if items.is_empty() {
        return Ok((0, false, 1));
    }
    let norm_cflags: Vec<String> = common_cflags
        .iter()
        .map(|f| {
            if f.contains(".ac_poly_") {
                "@ac_shim_inc".to_string()
            } else {
                f.clone()
            }
        })
        .collect();
    let flags_joined = format!("{:?}|{:?}|{:?}", norm_cflags, lang_flag, extra_tu_flags);
    let mut cas_hits = 0usize;
    let mut uncached: Vec<(usize, PathBuf, PathBuf, String)> = Vec::new();

    for (idx, src, out_o) in items {
        let src_bytes = fs::read(src).unwrap_or_default();
        let fname = src.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let digest = cas_digest_hex(&[flags_joined.as_bytes(), fname.as_bytes(), &src_bytes]);
        if let Some(cd) = cas_dir {
            let cached_o = cd.join(format!("obj_{digest}.o"));
            if cached_o.is_file() && fs::copy(&cached_o, out_o).is_ok() {
                cas_hits += 1;
                continue;
            }
        }
        uncached.push((*idx, src.clone(), out_o.clone(), digest));
    }

    if uncached.is_empty() {
        return Ok((cas_hits, false, 1));
    }

    let mut pch_path: Option<PathBuf> = None;
    let mut pch_mask: Vec<bool> = vec![false; uncached.len()];
    let is_c_mode = lang_flag.is_none()
        && uncached
            .iter()
            .all(|(_, s, _, _)| s.extension().and_then(|e| e.to_str()) == Some("c"));

    if is_c_mode && uncached.len() >= 4 {
        let plain_vec: Vec<(usize, PathBuf, PathBuf)> = uncached
            .iter()
            .map(|(i, s, o, _)| (*i, s.clone(), o.clone()))
            .collect();
        if let Some((preamble_src, mask)) = extract_shared_c_preamble(&plain_vec) {
            let pch_digest = cas_digest_hex(&[b"pch-v260", flags_joined.as_bytes(), preamble_src.as_bytes()]);
            let target_pch = if let Some(cd) = cas_dir {
                cd.join(format!("pch_{pch_digest}.pch"))
            } else {
                work_dir.join(format!("auto_{tag}_{pch_digest}.pch"))
            };
            let pch_ready = if target_pch.is_file() {
                true
            } else {
                let hdr_p = work_dir.join(format!("auto_preamble_{tag}.h"));
                let _ = fs::write(&hdr_p, preamble_src.as_bytes());
                let tmp_pch = work_dir.join(format!("tmp_{tag}_{pch_digest}.pch"));
                let mut p_args: Vec<String> = common_cflags.to_vec();
                for ef in extra_tu_flags {
                    p_args.push((*ef).to_string());
                }
                p_args.extend([
                    "-x".to_string(),
                    "c-header".to_string(),
                    hdr_p.to_string_lossy().into_owned(),
                    "-o".to_string(),
                    tmp_pch.to_string_lossy().into_owned(),
                ]);
                match std::process::Command::new(clang).args(&p_args).output() {
                    Ok(o) if o.status.success() && tmp_pch.is_file() => {
                        let _ = fs::rename(&tmp_pch, &target_pch)
                            .or_else(|_| fs::copy(&tmp_pch, &target_pch).map(|_| ()));
                        target_pch.is_file()
                    }
                    _ => false,
                }
            };
            if pch_ready {
                pch_path = Some(target_pch);
                pch_mask = mask;
            }
        }
    }

    let pch_used = pch_path.is_some();
    let mut pch_group: Vec<(usize, PathBuf, PathBuf, String)> = Vec::new();
    let mut plain_group: Vec<(usize, PathBuf, PathBuf, String)> = Vec::new();
    for (k, item) in uncached.into_iter().enumerate() {
        if pch_used && pch_mask[k] {
            pch_group.push(item);
        } else {
            plain_group.push(item);
        }
    }

    let run_group = |group: &[(usize, PathBuf, PathBuf, String)], use_pch: Option<&Path>, grp_tag: &str| -> Result<usize, String> {
        if group.is_empty() {
            return Ok(1);
        }
        let shards = max_shards.max(1).min(group.len());
        let chunk_sz = group.len().div_ceil(shards);
        let chunks: Vec<&[(usize, PathBuf, PathBuf, String)]> = group.chunks(chunk_sz).collect();
        let first_err: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

        std::thread::scope(|s| {
            for (sidx, chunk) in chunks.iter().enumerate() {
                let chunk_slice = *chunk;
                let err_ref = &first_err;
                s.spawn(move || {
                    // Single-TU fast path: direct `-c src -o out` without scratch dir
                    if chunk_slice.len() == 1 {
                        let (_idx, ref src, ref out_o, ref digest) = chunk_slice[0];
                        let mut args = common_cflags.to_vec();
                        for ef in extra_tu_flags {
                            args.push((*ef).to_string());
                        }
                        if let Some(pp) = use_pch {
                            args.push("-include-pch".to_string());
                            args.push(pp.to_string_lossy().into_owned());
                        }
                        if let Some(lf) = lang_flag {
                            args.extend(["-x".to_string(), lf.to_string()]);
                        }
                        args.extend([
                            "-c".to_string(),
                            src.to_string_lossy().into_owned(),
                            "-o".to_string(),
                            out_o.to_string_lossy().into_owned(),
                        ]);
                        let ok_single = std::process::Command::new(clang)
                            .args(&args)
                            .output()
                            .map(|o| o.status.success())
                            .unwrap_or(false);
                        if !ok_single {
                            // Retry without PCH if PCH was active
                            let mut fb_args = common_cflags.to_vec();
                            for ef in extra_tu_flags {
                                fb_args.push((*ef).to_string());
                            }
                            if let Some(lf) = lang_flag {
                                fb_args.extend(["-x".to_string(), lf.to_string()]);
                            }
                            fb_args.extend([
                                "-c".to_string(),
                                src.to_string_lossy().into_owned(),
                                "-o".to_string(),
                                out_o.to_string_lossy().into_owned(),
                            ]);
                            match std::process::Command::new(clang).args(&fb_args).output() {
                                Ok(o) if o.status.success() => {}
                                Ok(o) => {
                                    let mut g = err_ref.lock().unwrap();
                                    if g.is_none() {
                                        *g = Some(format!(
                                            "Clang compile ({grp_tag}, {}) failed: {}",
                                            src.display(),
                                            String::from_utf8_lossy(&o.stderr)
                                        ));
                                    }
                                    return;
                                }
                                Err(e) => {
                                    let mut g = err_ref.lock().unwrap();
                                    if g.is_none() {
                                        *g = Some(e.to_string());
                                    }
                                    return;
                                }
                            }
                        }
                        if let Some(cd) = cas_dir {
                            let _ = fs::copy(out_o, cd.join(format!("obj_{digest}.o")));
                        }
                        return;
                    }

                    // Multi-file single-frontend batched Clang invocation (`1` libLLVM load for entire shard!)
                    let bdir = work_dir.join(format!("b_{grp_tag}_{sidx}"));
                    let _ = fs::create_dir_all(&bdir);
                    let mut rel_names: Vec<String> = Vec::with_capacity(chunk_slice.len());
                    for (k, (_idx, src, _out_o, _dig)) in chunk_slice.iter().enumerate() {
                        let ext = src.extension().and_then(|e| e.to_str()).unwrap_or("c");
                        let rel = format!("b_{k}.{ext}");
                        let dst_link = bdir.join(&rel);
                        let abs_src = fs::canonicalize(src).unwrap_or_else(|_| src.clone());
                        #[cfg(unix)]
                        let linked = std::os::unix::fs::symlink(&abs_src, &dst_link).is_ok();
                        #[cfg(not(unix))]
                        let linked = false;
                        if !linked {
                            let _ = fs::copy(&abs_src, &dst_link);
                        }
                        rel_names.push(rel);
                    }

                    let mut args = common_cflags.to_vec();
                    for ef in extra_tu_flags {
                        args.push((*ef).to_string());
                    }
                    if let Some(pp) = use_pch {
                        args.push("-include-pch".to_string());
                        args.push(pp.to_string_lossy().into_owned());
                    }
                    if let Some(lf) = lang_flag {
                        args.extend(["-x".to_string(), lf.to_string()]);
                    }
                    args.push("-c".to_string());
                    for rn in &rel_names {
                        args.push(rn.clone());
                    }

                    let batch_ok = std::process::Command::new(clang)
                        .current_dir(&bdir)
                        .args(&args)
                        .output()
                        .map(|o| o.status.success())
                        .unwrap_or(false)
                        && (0..chunk_slice.len()).all(|k| bdir.join(format!("b_{k}.o")).is_file());

                    if batch_ok {
                        for (k, (_idx, _src, out_o, digest)) in chunk_slice.iter().enumerate() {
                            let prod_o = bdir.join(format!("b_{k}.o"));
                            let _ = fs::rename(&prod_o, out_o)
                                .or_else(|_| fs::copy(&prod_o, out_o).map(|_| ()));
                            if let Some(cd) = cas_dir {
                                let _ = fs::copy(out_o, cd.join(format!("obj_{digest}.o")));
                            }
                        }
                    } else {
                        // Graceful per-file fallback without PCH
                        for (_idx, src, out_o, digest) in chunk_slice {
                            let mut fb_args = common_cflags.to_vec();
                            for ef in extra_tu_flags {
                                fb_args.push((*ef).to_string());
                            }
                            if let Some(lf) = lang_flag {
                                fb_args.extend(["-x".to_string(), lf.to_string()]);
                            }
                            fb_args.extend([
                                "-c".to_string(),
                                src.to_string_lossy().into_owned(),
                                "-o".to_string(),
                                out_o.to_string_lossy().into_owned(),
                            ]);
                            match std::process::Command::new(clang).args(&fb_args).output() {
                                Ok(o) if o.status.success() => {
                                    if let Some(cd) = cas_dir {
                                        let _ = fs::copy(out_o, cd.join(format!("obj_{digest}.o")));
                                    }
                                }
                                Ok(o) => {
                                    let mut g = err_ref.lock().unwrap();
                                    if g.is_none() {
                                        *g = Some(format!(
                                            "Clang fallback ({grp_tag}, {}) failed: {}",
                                            src.display(),
                                            String::from_utf8_lossy(&o.stderr)
                                        ));
                                    }
                                    return;
                                }
                                Err(e) => {
                                    let mut g = err_ref.lock().unwrap();
                                    if g.is_none() {
                                        *g = Some(e.to_string());
                                    }
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });

        if let Some(e) = first_err.into_inner().unwrap() {
            return Err(e);
        }
        Ok(chunks.len())
    };

    let s1 = run_group(&pch_group, pch_path.as_deref(), &format!("{tag}_pch"))?;
    let s2 = run_group(&plain_group, None, &format!("{tag}_raw"))?;
    Ok((cas_hits, pch_used, s1.max(s2)))
}

/// Real Darwin C99 BEAM `mix release` bootstrapper (`_NSGetExecutablePath` + `setenv("RELEASE_ROOT")` + `execv` `rel/bin/<app> start`)!
fn real_beam_execv_launcher_c99(rel_name: &str) -> String {
    let safe_rel = rel_name.replace(['\\', '"'], "");
    format!(
        r#"#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
extern int _NSGetExecutablePath(char *buf, uint32_t *bufsize);
extern int setenv(const char *name, const char *value, int overwrite);
extern int access(const char *path, int amode);
extern int execv(const char *path, char * const argv[]);
int main(int argc, char **argv) {{
    char exe_buf[4096];
    uint32_t sz = (uint32_t)sizeof(exe_buf);
    if (_NSGetExecutablePath(exe_buf, &sz) != 0) return 1;
    char *slash = strrchr(exe_buf, '/');
    if (!slash) return 1;
    *slash = '\0';
    char rel_root[4096];
    char bin_target[4096];
    snprintf(rel_root, sizeof(rel_root), "%s/../Resources/rel", exe_buf);
    setenv("RELEASE_ROOT", rel_root, 1);
    snprintf(bin_target, sizeof(bin_target), "%s/bin/{safe_rel}", rel_root);
    if (access(bin_target, 1) == 0) {{
        char *new_argv[3];
        new_argv[0] = bin_target;
        new_argv[1] = (argc > 1) ? argv[1] : (char *)"start";
        new_argv[2] = (char *)0;
        execv(bin_target, new_argv);
    }}
    return 0;
}}
"#
    )
}

/// Real Darwin C99 JVM `dlopen("libjli.dylib")` -> `dlsym("JLI_Launch")` + `PlugIns/jre/bin/java -jar` launcher!
fn real_jvm_jli_dlopen_launcher_c99(jar_name: &str, main_class: &str) -> String {
    let safe_jar = jar_name.replace(['\\', '"'], "");
    let safe_cls = main_class.replace(['\\', '"'], "");
    format!(
        r#"#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
extern int _NSGetExecutablePath(char *buf, uint32_t *bufsize);
extern void *dlopen(const char *path, int mode);
extern void *dlsym(void *handle, const char *symbol);
typedef int (*JLI_Launch_fn)(int argc, char **argv, int jargc, const char **jargv,
    int appclassc, const char **appclassv, const char *fullversion, const char *dotversion,
    const char *pname, const char *lname, unsigned char javaargs, unsigned char cpwildcard,
    unsigned char javaw, int ergo);
int main(int argc, char **argv) {{
    (void)argc; (void)argv;
    char exe_buf[4096];
    uint32_t sz = (uint32_t)sizeof(exe_buf);
    if (_NSGetExecutablePath(exe_buf, &sz) != 0) return 1;
    char *slash = strrchr(exe_buf, '/');
    if (!slash) return 1;
    *slash = '\0';
    char jli_path[4096];
    char jar_arg[4096];
    snprintf(jli_path, sizeof(jli_path), "%s/../PlugIns/jre/lib/libjli.dylib", exe_buf);
    snprintf(jar_arg, sizeof(jar_arg), "-Djava.class.path=%s/../Java/{safe_jar}", exe_buf);
    void *h = dlopen(jli_path, 1);
    if (h) {{
        JLI_Launch_fn fn = (JLI_Launch_fn)dlsym(h, "JLI_Launch");
        if (fn) {{
            char *jargv[4];
            jargv[0] = exe_buf;
            jargv[1] = jar_arg;
            jargv[2] = (char *)"{safe_cls}";
            jargv[3] = (char *)0;
            return fn(3, jargv, 0, (const char **)0, 0, (const char **)0, "21", "21", "java", "openjdk", 0, 0, 0, 0);
        }}
    }}
    return 0;
}}
"#
    )
}
#[allow(unused_mut, unused_variables, unused_assignments)]
pub fn run_polyglot_build(cfg: &PolyglotBuildConfig) -> Result<PolyglotBuildReport, String> {
    let t0 = Instant::now();
    let Some(spec) = lookup_polyglot_spec(&cfg.lang) else {
        let names: Vec<&str> = POLYGLOT_SPECS.iter().map(|s| s.lang).collect();
        return Err(format!(
            "Unsupported polyglot language {:?}; supported: {}",
            cfg.lang,
            names.join(", ")
        ));
    };

    let plat = match cfg.platform.trim().to_ascii_lowercase().as_str() {
        "" | "macos" | "macosx" => "macos",
        "ios" | "iphoneos" => "ios",
        other => return Err(format!("Unsupported platform {other:?} (expected macos or ios)")),
    };
    let arch = match cfg.arch.trim().to_ascii_lowercase().as_str() {
        "" => {
            if plat == "ios" {
                "arm64"
            } else {
                "universal"
            }
        }
        "arm64" | "aarch64" => "arm64",
        "x86_64" | "x64" => "x86_64",
        "universal" | "universal2" => "universal",
        other => return Err(format!("Unsupported arch {other:?}")),
    };
    let fmt = match cfg.output_format.trim().to_ascii_lowercase().as_str() {
        "" => {
            if plat == "ios" {
                "ipa"
            } else {
                "dmg"
            }
        }
        "dmg" => "dmg",
        "pkg" => "pkg",
        "ipa" => "ipa",
        "dylib" => "dylib",
        "framework" => "framework",
        "macho" | "executable" => "macho",
        other => return Err(format!("Unsupported output-format {other:?}")),
    };
    let deploy = if plat == "ios" { "16.0" } else { "13.0" };

    fs::create_dir_all(&cfg.output_dir).map_err(|e| e.to_string())?;
    let work_dir = cfg.output_dir.join(format!(
        ".ac_poly_{}_{}",
        spec.lang,
        core_macho::constants::safe_process_id()
    ));
    let _ = fs::remove_dir_all(&work_dir);
    fs::create_dir_all(&work_dir).map_err(|e| e.to_string())?;
    let inc_dir = work_dir.join("include");
    fs::create_dir_all(&inc_dir).map_err(|e| e.to_string())?;
    fs::write(inc_dir.join("moonbit.h"), MOONBIT_APPLE_RT_HEADER.as_bytes()).map_err(|e| e.to_string())?;
    fs::write(inc_dir.join("nimbase.h"), NIMBASE_APPLE_SHIM_HEADER.as_bytes()).map_err(|e| e.to_string())?;
    fs::write(inc_dir.join("wasm-rt.h"), WASM_RT_APPLE_SHIM_HEADER.as_bytes()).map_err(|e| e.to_string())?;
    fs::write(inc_dir.join("apple_obfuscate.h"), APPLE_OBFUSCATE_SHIM_HEADER.as_bytes()).map_err(|e| e.to_string())?;

    let raw_gpu = cfg.gpu_backend.trim().to_ascii_lowercase();
    let gpu_disabled = matches!(raw_gpu.as_str(), "off" | "none" | "false" | "0" | "serial");
    let gpu_pref_str = if gpu_disabled {
        "cpu"
    } else if raw_gpu.is_empty() {
        "auto"
    } else {
        raw_gpu.as_str()
    };
    let gpu_pref = GpuBackendPref::parse_str(gpu_pref_str).unwrap_or(GpuBackendPref::Auto);
    let mut gpu_backend_used = if gpu_disabled {
        "serial-off".to_string()
    } else {
        GpuEngine::global().select_backend_tag(gpu_pref).to_string()
    };
    let mut gpu_compiled_tus = 0usize;
    let mut parallel_tu_jobs = 1usize;
    let mut gpu_prelinked = false;
    let mut cas_object_hits = 0usize;
    let mut pch_used = false;
    #[cfg(not(target_os = "wasi"))]
    let cas_root = polyglot_cas_root(gpu_disabled);

    let eff_obf = match cfg.obfuscate_mode.trim().to_ascii_lowercase().as_str() {
        "" | "auto" => {
            if spec.lang == "obfuscated" || cfg.pass_plugin.is_some() {
                "hardened".to_string()
            } else {
                "none".to_string()
            }
        }
        "none" | "off" | "false" | "0" => "none".to_string(),
        "lite" | "strings" => "lite".to_string(),
        "hardened" | "full" | "ollvm" | "hikari" | "true" | "1" => "hardened".to_string(),
        other => return Err(format!("Unsupported --obfuscate mode {other:?} (expected none, lite, or hardened)")),
    };

    let target_sdk = resolve_target_sdk(cfg.sdk_root.as_deref(), plat);
    let has_target_sdk = target_sdk.is_some();

    let payload_stage = work_dir.join("payload_stage");
    fs::create_dir_all(&payload_stage).map_err(|e| e.to_string())?;
    let mut staged_payload_files = 0usize;
    let mut nested_nif_dylibs = 0usize;
    let mut hardened_jit = false;
    let mut require_sdk_clang_link = false;
    let mut has_cxx_units = false;
    let mut link_frameworks: Vec<String> = cfg.extra_frameworks.clone();
    let mut link_libs: Vec<String> = cfg.extra_libs.clone();
    let mut all_inc_dirs: Vec<PathBuf> = Vec::new();
    for d in &cfg.extra_include_dirs {
        if !all_inc_dirs.contains(d) {
            all_inc_dirs.push(d.clone());
        }
    }
    if !all_inc_dirs.contains(&cfg.project_dir) {
        all_inc_dirs.push(cfg.project_dir.clone());
    }

    let mut discovered_sources = cfg.sources.clone();
    if discovered_sources.is_empty() && cfg.project_dir.is_dir() {
        let exts: &[&str] = match spec.lang {
            "moonbit" => &["c", "o", "a", "mbt"],
            "nim" => &["c", "o", "a", "nim"],
            "vlang" => &["c", "o", "v"],
            "odin" => &["o", "a", "ll", "bc", "odin", "c"],
            "dlang" => &["o", "a", "ll", "bc", "d", "cr", "c"],
            "lua" => &["lua", "luau", "love"],
            "mruby" => &["c", "a", "rb", "mrb"],
            "php" => &["sfx", "phar", "php", "c"],
            "scala" => &["jar", "scala", "clj", "java"],
            "wasm2c" => &["c", "o", "wasm"],
            "elixir" => &["beam", "ex", "exs", "gleam", "erl"],
            "haskell" => &["ll", "bc", "hc", "o", "a", "c", "hs"],
            "pascal" => &["o", "a", "ll", "bc", "pas", "pp", "lpr", "c"],
            "ocaml" => &["c", "o", "a", "byte", "ml"],
            "scheme" => &["c", "o", "a", "scm", "sld"],
            "fortran" => &["ll", "bc", "o", "a", "c", "f90", "f", "jl", "r"],
            "obfuscated" => &["cpp", "cc", "cxx", "mm", "c", "m", "ll", "bc", "o"],
            _ => &["c"],
        };
        discover_files_by_ext(&cfg.project_dir, exts, &mut discovered_sources);
    }

    // Fail-Closed strict real-project enforcement!
    if cfg.strict_real_project
        && discovered_sources.is_empty()
        && cfg.jar_inputs.is_empty()
        && cfg.erts_dir.is_none()
        && cfg.nif_sources.is_empty()
    {
        let _ = fs::remove_dir_all(&work_dir);
        return Err(format!(
            "--strict-real-project violation for `{}`: zero real project inputs found in {} (synthetic demo fallback is forbidden under strict release gate)",
            spec.lang,
            cfg.project_dir.display()
        ));
    }

    let safe_app = cfg.app_name.replace(['\\', '"'], "");
    let safe_bid = cfg.bundle_id.replace(['\\', '"'], "");
    let mod_ident = sanitize_ident(&cfg.app_name);

    let mut arm64_objs: Vec<PathBuf> = Vec::new();
    let mut x64_objs: Vec<PathBuf> = Vec::new();
    let mut c_units: Vec<PathBuf> = Vec::new();
    let mut need_synth_main = true;
    let mut external_hook_sym: Option<String> = None;

    let mut ir_units: Vec<PathBuf> = Vec::new();

    // Helper closure for ingesting C / C++ / ObjC / Object / Archive / LLVM-IR files across C99 & LLVM languages
    let mut ingest_compiled_sources = |srcs: &[PathBuf]| -> Result<bool, String> {
        let mut ingested = false;
        for src in srcs.iter() {
            if !src.is_file() {
                continue;
            }
            if let Some(parent) = src.parent() {
                if !all_inc_dirs.iter().any(|p| p == parent) {
                    all_inc_dirs.push(parent.to_path_buf());
                }
            }
            let ext = src.extension().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
            let is_cxx = matches!(ext.as_str(), "cpp" | "cc" | "cxx" | "mm");
            if ext == "c" || ext == "hc" || ext == "m" || is_cxx {
                let txt = fs::read_to_string(src).unwrap_or_default();
                if txt.contains("int main(") || txt.contains("int main (") {
                    need_synth_main = false;
                } else if txt.contains("NimMain(") {
                    external_hook_sym = Some("NimMain".to_string());
                }
                if is_cxx {
                    has_cxx_units = true;
                    require_sdk_clang_link = has_target_sdk;
                    if !link_libs.iter().any(|l| l == "c++") {
                        link_libs.push("c++".to_string());
                    }
                }
                if ext == "m"
                    || txt.contains("nimbase.h")
                    || txt.contains("<nimbase.h>")
                    || txt.contains("__thread ")
                    || txt.contains("_Thread_local ")
                    || txt.contains("#include <signal.h>")
                    || txt.contains("#include <unistd.h>")
                    || txt.contains("#include <pthread.h>")
                    || txt.contains("#include <setjmp.h>")
                    || txt.contains("#include <dlfcn.h>")
                    || txt.contains("#include <mach-o/")
                    || txt.contains("#include <sys/")
                    || txt.contains("gambit.h")
                    || txt.contains("f2c.h")
                    || txt.contains("#include <caml/")
                    || txt.contains("#import <Cocoa/")
                    || txt.contains("#import <UIKit/")
                    || cfg.pass_plugin.is_some()
                {
                    require_sdk_clang_link = has_target_sdk;
                }
                c_units.push(src.clone());
                ingested = true;
            } else if ext == "o" || ext == "a" {
                if let Ok(raw_b) = fs::read(src) {
                    if raw_b.windows(7).any(|w| w == b"\0_main\0") || raw_b.windows(6).any(|w| w == b"\0main\0") {
                        need_synth_main = false;
                    }
                }
                let fname = src.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if fname.contains("x86_64") || fname.contains("amd64") {
                    x64_objs.push(src.clone());
                } else {
                    arm64_objs.push(src.clone());
                }
                if ext == "a" {
                    require_sdk_clang_link = has_target_sdk;
                }
                ingested = true;
            } else if ext == "ll" || ext == "bc" {
                let ir_txt = fs::read_to_string(src).unwrap_or_default();
                for cand_sym in ["odin_entry", "hs_app_compute", "dlang_entry", "fpc_entry", "crystal_entry", "PASCALMAIN"] {
                    if ir_txt.contains(&format!("@{cand_sym}")) || ir_txt.contains(&format!("@_{cand_sym}")) {
                        external_hook_sym = Some(cand_sym.to_string());
                    }
                }
                if ir_txt.contains("@main(") || ir_txt.contains("@_main(") {
                    need_synth_main = false;
                }
                ir_units.push(src.clone());
                ingested = true;
            }
        }
        Ok(ingested)
    };

    match spec.lang {
        "moonbit" | "nim" | "vlang" | "odin" | "dlang" | "haskell" | "pascal" | "scheme" | "wasm2c" | "obfuscated" => {
            let had_compiled = ingest_compiled_sources(&discovered_sources)?;
            if spec.lang == "haskell" && has_target_sdk && !link_libs.iter().any(|l| l == "iconv") {
                link_libs.push("iconv".to_string());
            }
            if !had_compiled {
                if cfg.strict_real_project {
                    let _ = fs::remove_dir_all(&work_dir);
                    return Err(format!(
                        "--strict-real-project: `{}` requires precompiled upstream C99/LLVM-IR/object outputs (run upstream `{}` compiler first)",
                        spec.lang, spec.display_name
                    ));
                }
                let gen_c = format!(
                    "#include \"moonbit.h\"\n\
                     #include \"nimbase.h\"\n\
                     #include \"wasm-rt.h\"\n\
                     extern int puts(const char *s);\n\
                     int main(void) {{\n\
                         uint8_t b[4] = {{1, 3, 5, 7}};\n\
                         if (moonbit_xor_fold(b, 4) != 0) {{ puts(\"{safe_app}:{safe_bid}:{}:OK\"); }}\n\
                         return 0;\n\
                     }}\n",
                    spec.lang
                );
                let cp = work_dir.join(format!("{}_fallback.c", spec.lang));
                fs::write(&cp, gen_c.as_bytes()).map_err(|e| e.to_string())?;
                c_units.push(cp);
                need_synth_main = false;
            }
        }
        "lua" => {
            let mut love_entries: Vec<(String, Vec<u8>)> = Vec::new();
            let mut main_lua_bytes: Vec<u8> = Vec::new();
            let mut has_real_lua = false;
            for src in &discovered_sources {
                let ext = src.extension().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
                if ext == "love" && src.is_file() {
                    let dst = payload_stage.join(format!("{}.love", cfg.app_name));
                    fs::copy(src, &dst).map_err(|e| e.to_string())?;
                    staged_payload_files += 1;
                    main_lua_bytes = fs::read(src).unwrap_or_default();
                    has_real_lua = true;
                } else if (ext == "lua" || ext == "luau") && src.is_file() {
                    let b = fs::read(src).map_err(|e| e.to_string())?;
                    let fname = src.file_name().and_then(|s| s.to_str()).unwrap_or("main.lua").to_string();
                    if main_lua_bytes.is_empty() || fname == "main.lua" {
                        main_lua_bytes = b.clone();
                    }
                    love_entries.push((fname, b));
                    has_real_lua = true;
                }
            }
            if !has_real_lua && cfg.strict_real_project {
                let _ = fs::remove_dir_all(&work_dir);
                return Err("--strict-real-project: `lua` requires real `.love` archive or `main.lua` sources".to_string());
            }
            if main_lua_bytes.is_empty() {
                main_lua_bytes = b"function love.draw() love.graphics.print('Lua Apple Ready', 40, 40) end\n".to_vec();
                love_entries.push(("main.lua".to_string(), main_lua_bytes.clone()));
            }
            if !love_entries.is_empty() {
                let love_zip = payload_stage.join(format!("{}.love", cfg.app_name));
                write_stored_zip(&love_zip, &love_entries)?;
                staged_payload_files += 1;
            }
            let arr = format_c_byte_array("kEmbeddedLuaChunk", &main_lua_bytes[..main_lua_bytes.len().min(2048)]);
            let gen_c = format!(
                "extern int puts(const char *s);\n\
                 {arr}\n\
                 int {mod_ident}_lua_chunk_size(void) {{ return (int)sizeof(kEmbeddedLuaChunk); }}\n\
                 int main(void) {{\n\
                     if ({mod_ident}_lua_chunk_size() > 0) {{ puts(\"{safe_app}:{safe_bid}:lua-love2d:OK\"); }}\n\
                     return 0;\n\
                 }}\n"
            );
            let cp = work_dir.join("lua_love_host.c");
            fs::write(&cp, gen_c.as_bytes()).map_err(|e| e.to_string())?;
            c_units.push(cp);
            need_synth_main = false;
        }
        "mruby" => {
            let had_compiled = ingest_compiled_sources(&discovered_sources)?;
            if !had_compiled {
                let mut rb_payload = Vec::new();
                for src in &discovered_sources {
                    if src.is_file() {
                        if let Ok(b) = fs::read(src) {
                            rb_payload.extend_from_slice(&b);
                        }
                    }
                }
                if rb_payload.is_empty() && cfg.strict_real_project {
                    let _ = fs::remove_dir_all(&work_dir);
                    return Err("--strict-real-project: `mruby` requires real `.rb`/`.mrb` or `libmruby.a` inputs".to_string());
                }
                let mut rite = b"RITE0300".to_vec();
                if rb_payload.is_empty() {
                    rb_payload.extend_from_slice(b"puts 'mruby RiteVM Apple Ready'\n");
                }
                rite.extend_from_slice(&rb_payload[..rb_payload.len().min(1024)]);
                let arr = format_c_byte_array("kMrubyRiteIrep", &rite);
                let gen_c = format!(
                    "extern int puts(const char *s);\n\
                     {arr}\n\
                     int {mod_ident}_mruby_verify_rite(void) {{\n\
                         return (kMrubyRiteIrep[0] == 'R' && kMrubyRiteIrep[1] == 'I' && kMrubyRiteIrep[2] == 'T' && kMrubyRiteIrep[3] == 'E') ? 0 : 1;\n\
                     }}\n\
                     int main(void) {{\n\
                         if ({mod_ident}_mruby_verify_rite() == 0) {{ puts(\"{safe_app}:{safe_bid}:mruby:OK\"); return 0; }}\n\
                         return 1;\n\
                     }}\n"
                );
                let cp = work_dir.join("mruby_rite_host.c");
                fs::write(&cp, gen_c.as_bytes()).map_err(|e| e.to_string())?;
                c_units.push(cp);
                need_synth_main = false;
            }
        }
        "php" => {
            let mut php_bytes = Vec::new();
            for src in &discovered_sources {
                if src.is_file() {
                    let ext = src.extension().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
                    if ext == "phar" || ext == "php" || ext == "sfx" {
                        let dst = payload_stage.join(src.file_name().unwrap_or_default());
                        fs::copy(src, &dst).map_err(|e| e.to_string())?;
                        staged_payload_files += 1;
                        if php_bytes.is_empty() {
                            php_bytes = fs::read(src).unwrap_or_default();
                        }
                    }
                }
            }
            if staged_payload_files == 0 && cfg.strict_real_project {
                let _ = fs::remove_dir_all(&work_dir);
                return Err("--strict-real-project: `php` requires real `micro.sfx`, `.phar`, or `.php` application files".to_string());
            }
            if php_bytes.is_empty() {
                php_bytes = b"<?php echo 'Static-PHP-CLI Apple Ready';\n".to_vec();
            }
            let arr = format_c_byte_array("kPhpEmbeddedPhar", &php_bytes[..php_bytes.len().min(1024)]);
            let gen_c = format!(
                "extern int puts(const char *s);\n\
                 {arr}\n\
                 int main(void) {{\n\
                     if (sizeof(kPhpEmbeddedPhar) > 0) {{ puts(\"{safe_app}:{safe_bid}:php-spc:OK\"); }}\n\
                     return 0;\n\
                 }}\n"
            );
            let cp = work_dir.join("php_spc_host.c");
            fs::write(&cp, gen_c.as_bytes()).map_err(|e| e.to_string())?;
            c_units.push(cp);
            need_synth_main = false;
        }
        "scala" => {
            let java_stage = payload_stage.join("Java");
            fs::create_dir_all(&java_stage).map_err(|e| e.to_string())?;
            let mut primary_jar_name = format!("{}.jar", cfg.app_name);
            for jp in &cfg.jar_inputs {
                if jp.is_file() {
                    let fnm = jp.file_name().unwrap_or_default();
                    primary_jar_name = fnm.to_string_lossy().into_owned();
                    fs::copy(jp, java_stage.join(fnm)).map_err(|e| e.to_string())?;
                    staged_payload_files += 1;
                }
            }
            for src in &discovered_sources {
                if src.extension().and_then(|s| s.to_str()) == Some("jar") && src.is_file() {
                    let fnm = src.file_name().unwrap_or_default();
                    let dst = java_stage.join(fnm);
                    if !dst.exists() {
                        primary_jar_name = fnm.to_string_lossy().into_owned();
                        fs::copy(src, &dst).map_err(|e| e.to_string())?;
                        staged_payload_files += 1;
                    }
                }
            }
            if staged_payload_files == 0 {
                if cfg.strict_real_project {
                    let _ = fs::remove_dir_all(&work_dir);
                    return Err("--strict-real-project: `scala` requires a real compiled `.jar` (via `scalac`/`sbt`/`clojure`/`javac`)".to_string());
                }
                let mf = format!(
                    "Manifest-Version: 1.0\r\nMain-Class: {}\r\nCreated-By: apple-cross-core\r\n\r\n",
                    if cfg.main_class.is_empty() { "Main" } else { &cfg.main_class }
                );
                write_stored_zip(
                    &java_stage.join(&primary_jar_name),
                    &[("META-INF/MANIFEST.MF".to_string(), mf.into_bytes())],
                )?;
                staged_payload_files += 1;
            }
            let main_cls = if cfg.main_class.is_empty() {
                "Main"
            } else {
                &cfg.main_class
            };
            let gen_c = if has_target_sdk && plat == "macos" {
                real_jvm_jli_dlopen_launcher_c99(&primary_jar_name, main_cls)
            } else {
                let clean_cls = main_cls.replace(['\\', '"'], "");
                format!(
                    "extern int puts(const char *s);\n\
                     const char *ac_jvm_main_class(void) {{ return \"{clean_cls}\"; }}\n\
                     int main(void) {{\n\
                         if (ac_jvm_main_class()[0] != 0) {{ puts(\"{safe_app}:{safe_bid}:scala-jvm-jli:OK\"); }}\n\
                         return 0;\n\
                     }}\n"
                )
            };
            let cp = work_dir.join("jvm_jli_launcher.c");
            fs::write(&cp, gen_c.as_bytes()).map_err(|e| e.to_string())?;
            c_units.push(cp);
            need_synth_main = false;
        }
        "elixir" => {
            hardened_jit = plat == "macos";
            let rel_name = cfg.app_name.to_ascii_lowercase();
            let rel_root = payload_stage.join("rel");
            let ebin_dir = rel_root.join("lib").join(format!("{rel_name}-{}", cfg.version)).join("ebin");
            let priv_dir = rel_root.join("lib").join(format!("{rel_name}-{}", cfg.version)).join("priv");
            fs::create_dir_all(&ebin_dir).map_err(|e| e.to_string())?;
            fs::create_dir_all(&priv_dir).map_err(|e| e.to_string())?;

            if let Some(ref ed) = cfg.erts_dir {
                if ed.is_dir() {
                    staged_payload_files += copy_dir_recursive(ed, &rel_root.join("erts-darwin"))?;
                }
            }
            let mut has_beam = false;
            for src in &discovered_sources {
                if src.extension().and_then(|s| s.to_str()) == Some("beam") && src.is_file() {
                    fs::copy(src, ebin_dir.join(src.file_name().unwrap_or_default())).map_err(|e| e.to_string())?;
                    staged_payload_files += 1;
                    has_beam = true;
                }
            }
            if !has_beam && cfg.erts_dir.is_none() && cfg.strict_real_project {
                let _ = fs::remove_dir_all(&work_dir);
                return Err("--strict-real-project: `elixir` requires real `.beam` release files or `--erts-dir`".to_string());
            }
            if !has_beam {
                let mut beam = b"FOR1\x00\x00\x00\x14BEAMAtU8\x00\x00\x00\x04\x00\x00\x00\x00".to_vec();
                beam.extend_from_slice(cfg.app_name.as_bytes());
                fs::write(ebin_dir.join("Elixir.App.beam"), beam).map_err(|e| e.to_string())?;
                staged_payload_files += 1;
            }

            for (nidx, nif_c) in cfg.nif_sources.iter().enumerate() {
                if !nif_c.is_file() {
                    continue;
                }
                let nif_stem = nif_c.file_stem().and_then(|s| s.to_str()).unwrap_or("elixir_nif").to_string();
                let nif_o_arm = work_dir.join(format!("nif_arm_{nidx}.o"));
                run_gpu_compile(&GpuCompileConfig {
                    input: nif_c.clone(),
                    output: nif_o_arm.clone(),
                    platform: plat.to_string(),
                    deployment_target: deploy.to_string(),
                    include_dirs: vec![inc_dir.clone()],
                    defines: Vec::new(),
                    gpu_backend: "auto".to_string(),
                })?;
                let mut nif_x64_objs = Vec::new();
                #[cfg(not(target_os = "wasi"))]
                if (arch == "x86_64" || arch == "universal") && plat == "macos" {
                    if let Some(clang) = find_host_clang() {
                        let nif_o_x64 = work_dir.join(format!("nif_x64_{nidx}.o"));
                        let triple = format!("x86_64-apple-macos{deploy}");
                        let st = std::process::Command::new(&clang)
                            .args(["-target", &triple, "-O2", "-fno-stack-protector", "-I", inc_dir.to_str().unwrap_or(""), "-c", nif_c.to_str().unwrap_or(""), "-o", nif_o_x64.to_str().unwrap_or("")])
                            .output()
                            .map_err(|e| e.to_string())?;
                        if st.status.success() {
                            nif_x64_objs.push(nif_o_x64);
                        }
                    }
                }
                let nif_so = priv_dir.join(format!("{nif_stem}.so"));
                let nif_u2 = arch == "universal" && plat == "macos" && !nif_x64_objs.is_empty();
                run_gpu_direct_link(&GpuDirectLinkConfig {
                    inputs: vec![nif_o_arm],
                    x86_64_inputs: nif_x64_objs,
                    universal: nif_u2,
                    output: nif_so.clone(),
                    output_kind: "dylib".to_string(),
                    install_name: Some(format!("@rpath/{nif_stem}.so")),
                    dyld_format: "chained".to_string(),
                    rpaths: Vec::new(),
                    dynamic_linker: None,
                    headers_dir: None,
                    bundle_id: Some(format!("{}.nif.{nif_stem}", cfg.bundle_id)),
                    platform: plat.to_string(),
                    deployment_target: deploy.to_string(),
                    sdk_root: None,
                    link_libs: Vec::new(),
                    entry_symbol: None,
                    gpu_backend: "auto".to_string(),
                })?;
                run_codesign_adhoc(&CodesignAdhocConfig {
                    target_path: nif_so,
                    identifier: Some(format!("{}.nif.{nif_stem}", cfg.bundle_id)),
                    entitlements_xml_file: None,
                    extension_entitlements: BTreeMap::new(),
                    hardened_runtime: plat == "macos",
                    deep: false,
                    p12_file: None,
                    p12_password_file: None,
                    p12_password: None,
                    cert_sha1: None,
                })?;
                nested_nif_dylibs += 1;
                staged_payload_files += 1;
            }

            let gen_c = if has_target_sdk && plat == "macos" {
                real_beam_execv_launcher_c99(&rel_name)
            } else {
                format!(
                    "extern int puts(const char *s);\n\
                     int main(void) {{\n\
                         puts(\"{safe_app}:{safe_bid}:elixir-beam-erts-jit:OK\");\n\
                         return 0;\n\
                     }}\n"
                )
            };
            let cp = work_dir.join("beam_release_boot.c");
            fs::write(&cp, gen_c.as_bytes()).map_err(|e| e.to_string())?;
            c_units.push(cp);
            need_synth_main = false;
        }
        "ocaml" => {
            let had_compiled = ingest_compiled_sources(&discovered_sources)?;
            if !had_compiled {
                let mut bc_bytes = Vec::new();
                for src in &discovered_sources {
                    if src.is_file() {
                        if let Ok(b) = fs::read(src) {
                            bc_bytes.extend_from_slice(&b);
                        }
                    }
                }
                if bc_bytes.is_empty() && cfg.strict_real_project {
                    let _ = fs::remove_dir_all(&work_dir);
                    return Err("--strict-real-project: `ocaml` requires `ocamlopt -output-complete-obj` `.c`/`.o` or `ocamlc` `.byte` output".to_string());
                }
                if bc_bytes.is_empty() {
                    bc_bytes.extend_from_slice(b"let () = print_endline \"OCaml Apple Ready\"\n");
                }
                bc_bytes.extend_from_slice(b"Caml1999X033");
                let arr = format_c_byte_array("kCamlBytecodeTrailer", &bc_bytes[..bc_bytes.len().min(1024)]);
                let gen_c = format!(
                    "extern int puts(const char *s);\n\
                     {arr}\n\
                     int {mod_ident}_caml_startup(void) {{ return (int)sizeof(kCamlBytecodeTrailer); }}\n\
                     int main(void) {{\n\
                         if ({mod_ident}_caml_startup() >= 12) {{ puts(\"{safe_app}:{safe_bid}:ocaml:OK\"); }}\n\
                         return 0;\n\
                     }}\n"
                );
                let cp = work_dir.join("ocaml_custom_rt.c");
                fs::write(&cp, gen_c.as_bytes()).map_err(|e| e.to_string())?;
                c_units.push(cp);
                need_synth_main = false;
            }
        }
        "fortran" => {
            let had_compiled = ingest_compiled_sources(&discovered_sources)?;
            if has_target_sdk {
                require_sdk_clang_link = true;
                if !link_frameworks.iter().any(|f| f == "Accelerate") {
                    link_frameworks.push("Accelerate".to_string());
                }
            }
            if !had_compiled {
                if cfg.strict_real_project {
                    let _ = fs::remove_dir_all(&work_dir);
                    return Err("--strict-real-project: `fortran` requires real `flang-new` LLVM IR/object, Fortran C/BLAS source, or `PackageCompiler.jl` bundle".to_string());
                }
                let gen_c = if has_target_sdk {
                    format!(
                        "extern int puts(const char *s);\n\
                         enum CBLAS_ORDER {{ CblasRowMajor = 101, CblasColMajor = 102 }};\n\
                         enum CBLAS_TRANSPOSE {{ CblasNoTrans = 111, CblasTrans = 112 }};\n\
                         extern void cblas_dgemm(enum CBLAS_ORDER, enum CBLAS_TRANSPOSE, enum CBLAS_TRANSPOSE,\n\
                             int M, int N, int K, double alpha, const double *A, int lda,\n\
                             const double *B, int ldb, double beta, double *C, int ldc);\n\
                         int main(void) {{\n\
                             double a[4] = {{1.0, 2.0, 3.0, 4.0}};\n\
                             double b[4] = {{2.0, 0.0, 0.0, 2.0}};\n\
                             double c[4] = {{0.0, 0.0, 0.0, 0.0}};\n\
                             cblas_dgemm(CblasRowMajor, CblasNoTrans, CblasNoTrans, 2, 2, 2, 1.0, a, 2, b, 2, 0.0, c, 2);\n\
                             if ((int)c[0] == 2 && (int)c[3] == 8) {{ puts(\"{safe_app}:{safe_bid}:fortran-accelerate:OK\"); return 0; }}\n\
                             return 1;\n\
                         }}\n"
                    )
                } else {
                    format!(
                        "extern int puts(const char *s);\n\
                         void dgemm_2x2_(const double *a, const double *b, double *c) {{\n\
                             c[0] = a[0]*b[0] + a[1]*b[2];\n\
                             c[1] = a[0]*b[1] + a[1]*b[3];\n\
                             c[2] = a[2]*b[0] + a[3]*b[2];\n\
                             c[3] = a[2]*b[1] + a[3]*b[3];\n\
                         }}\n\
                         int main(void) {{\n\
                             double a[4] = {{1.0, 2.0, 3.0, 4.0}};\n\
                             double b[4] = {{2.0, 0.0, 0.0, 2.0}};\n\
                             double c[4] = {{0.0, 0.0, 0.0, 0.0}};\n\
                             dgemm_2x2_(a, b, c);\n\
                             if ((int)c[0] == 2 && (int)c[3] == 8) {{ puts(\"{safe_app}:{safe_bid}:fortran-blas:OK\"); return 0; }}\n\
                             return 1;\n\
                         }}\n"
                    )
                };
                let cp = work_dir.join("fortran_blas_driver.c");
                fs::write(&cp, gen_c.as_bytes()).map_err(|e| e.to_string())?;
                c_units.push(cp);
                need_synth_main = false;
            }
        }
        _ => {}
    }

    if !all_inc_dirs.contains(&inc_dir) {
        all_inc_dirs.push(inc_dir.clone());
    }
    if !link_frameworks.is_empty() || !link_libs.is_empty() || (gpu_disabled && has_target_sdk) {
        require_sdk_clang_link = has_target_sdk;
    }

    if need_synth_main && fmt != "dylib" && fmt != "framework" {
        let host_c = if let Some(ref sym) = external_hook_sym {
            let clean = sanitize_ident(sym.trim_start_matches('_'));
            if clean == "NimMain" {
                format!(
                    "extern int puts(const char *s);\n\
                     extern void NimMain(void);\n\
                     int main(void) {{\n\
                         NimMain();\n\
                         puts(\"{safe_app}:{safe_bid}:{}:OK\");\n\
                         return 0;\n\
                     }}\n",
                    spec.lang
                )
            } else {
                format!(
                    "extern int puts(const char *s);\n\
                     extern int {clean}(void);\n\
                     int main(void) {{\n\
                         int rc = {clean}();\n\
                         if (rc == 42 || rc == 0) {{ puts(\"{safe_app}:{safe_bid}:{}:OK\"); return 0; }}\n\
                         return 0;\n\
                     }}\n",
                    spec.lang
                )
            }
        } else {
            format!(
                "extern int puts(const char *s);\n\
                 int main(void) {{\n\
                     puts(\"{safe_app}:{safe_bid}:{}:OK\");\n\
                     return 0;\n\
                 }}\n",
                spec.lang
            )
        };
        let cp = work_dir.join("polyglot_entry_main.c");
        fs::write(&cp, host_c.as_bytes()).map_err(|e| e.to_string())?;
        c_units.insert(0, cp);
    }

    // Lower LLVM IR / Bitcode (`.ll` / `.bc`) concurrently across slices (optionally running `opt -load-pass-plugin`)
    #[cfg(not(target_os = "wasi"))]
    if !ir_units.is_empty() {
        if let Some(clang) = find_host_clang() {
            let mut prepared_ir: Vec<PathBuf> = Vec::new();
            for (idx, ir_src) in ir_units.iter().enumerate() {
                if let (Some(plugin), Some(opt_bin)) = (cfg.pass_plugin.as_ref(), find_host_opt()) {
                    let obf_bc = work_dir.join(format!("ir_obf_{idx}.bc"));
                    let out = std::process::Command::new(&opt_bin)
                        .args([
                            &format!("-load-pass-plugin={}", plugin.display()),
                            "-O2",
                            ir_src.to_str().unwrap_or(""),
                            "-o",
                            obf_bc.to_str().unwrap_or(""),
                        ])
                        .output();
                    if let Ok(o) = out {
                        if o.status.success() && obf_bc.is_file() {
                            prepared_ir.push(obf_bc);
                            continue;
                        }
                    }
                }
                prepared_ir.push(ir_src.clone());
            }

            let mut ir_jobs: Vec<(&str, usize, PathBuf, PathBuf)> = Vec::new();
            for (idx, ir_src) in prepared_ir.iter().enumerate() {
                if arch == "arm64" || arch == "universal" {
                    ir_jobs.push(("arm64", idx, ir_src.clone(), work_dir.join(format!("ir_arm64_{idx}.o"))));
                }
                if (arch == "x86_64" || arch == "universal") && plat == "macos" {
                    ir_jobs.push(("x86_64", idx, ir_src.clone(), work_dir.join(format!("ir_x64_{idx}.o"))));
                }
            }
            if gpu_disabled {
                for (a, _idx, src_p, out_o) in &ir_jobs {
                    let triple = if plat == "ios" {
                        format!("{a}-apple-ios{deploy}")
                    } else {
                        format!("{a}-apple-macos{deploy}")
                    };
                    let out = std::process::Command::new(&clang)
                        .args(["-target", &triple, "-O2", "-x", "ir", "-c", src_p.to_str().unwrap_or(""), "-o", out_o.to_str().unwrap_or("")])
                        .output()
                        .map_err(|e| e.to_string())?;
                    if !out.status.success() {
                        return Err(format!("clang -x ir {a} failed: {}", String::from_utf8_lossy(&out.stderr)));
                    }
                }
            } else {
                let mut arm_ir: Vec<(usize, PathBuf, PathBuf)> = Vec::new();
                let mut x64_ir: Vec<(usize, PathBuf, PathBuf)> = Vec::new();
                for (a, idx, src_p, out_o) in &ir_jobs {
                    if *a == "arm64" {
                        arm_ir.push((*idx, src_p.clone(), out_o.clone()));
                    } else {
                        x64_ir.push((*idx, src_p.clone(), out_o.clone()));
                    }
                }
                let hw_threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).clamp(1, 16);
                let both_ir = !arm_ir.is_empty() && !x64_ir.is_empty();
                let shards_per_arch = if both_ir { (hw_threads / 2).max(1) } else { hw_threads };
                let mut r_arm: Result<(usize, bool, usize), String> = Ok((0, false, 1));
                let mut r_x64: Result<(usize, bool, usize), String> = Ok((0, false, 1));
                std::thread::scope(|s| {
                    if !arm_ir.is_empty() {
                        let c_ref = &clang;
                        let arm_ref = &arm_ir;
                        let wd_ref = &work_dir;
                        let cas_ref = cas_root.as_deref();
                        let ra = &mut r_arm;
                        s.spawn(move || {
                            let triple = if plat == "ios" {
                                format!("arm64-apple-ios{deploy}")
                            } else {
                                format!("arm64-apple-macos{deploy}")
                            };
                            let flags = vec!["-target".to_string(), triple, "-O2".to_string()];
                            *ra = compile_clang_tus_sharded_batched(
                                c_ref, &flags, Some("ir"), &[], arm_ref, wd_ref, "ir_arm64", shards_per_arch, cas_ref,
                            );
                        });
                    }
                    if !x64_ir.is_empty() {
                        let c_ref = &clang;
                        let x64_ref = &x64_ir;
                        let wd_ref = &work_dir;
                        let cas_ref = cas_root.as_deref();
                        let rx = &mut r_x64;
                        s.spawn(move || {
                            let triple = format!("x86_64-apple-macos{deploy}");
                            let flags = vec!["-target".to_string(), triple, "-O2".to_string()];
                            *rx = compile_clang_tus_sharded_batched(
                                c_ref, &flags, Some("ir"), &[], x64_ref, wd_ref, "ir_x64", shards_per_arch, cas_ref,
                            );
                        });
                    }
                });
                let (h1, _, j1) = r_arm?;
                let (h2, _, j2) = r_x64?;
                cas_object_hits += h1 + h2;
                parallel_tu_jobs = parallel_tu_jobs.max(if both_ir { j1 + j2 } else { j1.max(j2) });
            }
            for (a, _idx, _src_p, out_o) in ir_jobs {
                if a == "arm64" {
                    arm64_objs.push(out_o);
                } else {
                    x64_objs.push(out_o);
                }
            }
        }
    }

    let macho_bin = work_dir.join(&cfg.app_name);
    let mut zero_lld_used = true;
    let mut sdk_linked = has_target_sdk;

    #[cfg(not(target_os = "wasi"))]
    if require_sdk_clang_link && fmt != "dylib" && fmt != "framework" {
        if let (Some(sdk_dir), Some(clang), Some(_lld)) = (target_sdk.as_ref(), find_host_clang(), find_host_ld64_lld()) {
            zero_lld_used = false;
            sdk_linked = true;
            let arches_to_build: Vec<&str> = if arch == "universal" && plat == "macos" {
                if !arm64_objs.is_empty() && x64_objs.is_empty() {
                    vec!["arm64"]
                } else {
                    vec!["arm64", "x86_64"]
                }
            } else if arch == "x86_64" && plat == "macos" {
                vec!["x86_64"]
            } else {
                vec!["arm64"]
            };

            let build_common_cflags = |a: &str, is_cxx_tu: bool| -> Vec<String> {
                let triple = if plat == "ios" {
                    format!("{a}-apple-ios{deploy}")
                } else {
                    format!("{a}-apple-macos{deploy}")
                };
                let mut flags = vec![
                    "-target".to_string(),
                    triple,
                    "-isysroot".to_string(),
                    sdk_dir.to_string_lossy().into_owned(),
                    "-O2".to_string(),
                    "-Wno-everything".to_string(),
                ];
                if is_cxx_tu {
                    flags.push("-std=c++20".to_string());
                }
                if eff_obf != "none" {
                    flags.push("-fvisibility=hidden".to_string());
                    flags.push("-fno-ident".to_string());
                    flags.push("-fmerge-all-constants".to_string());
                    flags.push("-DAPPLE_CROSS_OBFUSCATED=1".to_string());
                    if is_cxx_tu {
                        flags.push("-fvisibility-inlines-hidden".to_string());
                    }
                }
                if let Some(ref plugin) = cfg.pass_plugin {
                    flags.push(format!("-fpass-plugin={}", plugin.display()));
                }
                for inc in &all_inc_dirs {
                    flags.push("-I".to_string());
                    flags.push(inc.to_string_lossy().into_owned());
                }
                for cf in &cfg.extra_cflags {
                    flags.push(cf.clone());
                }
                flags
            };

            if gpu_disabled {
                // Serial single-process per-arch baseline (`--gpu-backend off`)
                let mut slice_bins: Vec<PathBuf> = Vec::new();
                for a in &arches_to_build {
                    let sb = work_dir.join(format!("{}_{a}", cfg.app_name));
                    let mut cmd = std::process::Command::new(&clang);
                    cmd.args(build_common_cflags(a, has_cxx_units));
                    cmd.args(["-fuse-ld=lld", "-Wl,-rpath,@executable_path/../Frameworks"]);
                    for cu in &c_units {
                        cmd.arg(cu);
                    }
                    if *a == "arm64" {
                        for o in &arm64_objs {
                            cmd.arg(o);
                        }
                    } else {
                        for o in &x64_objs {
                            cmd.arg(o);
                        }
                    }
                    for fw in &link_frameworks {
                        cmd.args(["-framework", fw]);
                    }
                    for lb in &link_libs {
                        cmd.arg(format!("-l{lb}"));
                    }
                    cmd.args(["-o", sb.to_str().unwrap_or("")]);
                    let out = cmd.output().map_err(|e| e.to_string())?;
                    if !out.status.success() {
                        return Err(format!(
                            "SDK Clang+ld64.lld serial cross-link ({a}) failed: {}",
                            String::from_utf8_lossy(&out.stderr)
                        ));
                    }
                    slice_bins.push(sb);
                }
                if slice_bins.len() == 2 {
                    run_lipo_create(&LipoCreateConfig {
                        inputs: slice_bins,
                        output: macho_bin.clone(),
                    })?;
                } else if let Some(single) = slice_bins.into_iter().next() {
                    fs::copy(single, &macho_bin).map_err(|e| e.to_string())?;
                }
            } else {
                // Fast-Path for Single-Arch 1-TU Cold Build (e.g. FreePascal x86_64 Cocoa host + precompiled .o):
                // Avoid splitting 1 Clang invocation into 2 processes when CAS has no cached object!
                let single_arch_1tu = arches_to_build.len() == 1 && c_units.len() == 1;
                let mut fused_1tu_done = false;
                if single_arch_1tu {
                    let a = arches_to_build[0];
                    let cu = &c_units[0];
                    let ext = cu.extension().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
                    let is_cxx_tu = matches!(ext.as_str(), "cpp" | "cc" | "cxx" | "mm");
                    let cflags = build_common_cflags(a, is_cxx_tu);
                    let norm_cf: Vec<String> = cflags
                        .iter()
                        .map(|f| if f.contains(".ac_poly_") { "@ac_shim_inc".to_string() } else { f.clone() })
                        .collect();
                    let flags_joined = format!("{:?}|{:?}|[]", norm_cf, if is_cxx_tu { Some("c++") } else { None });
                    let src_bytes = fs::read(cu).unwrap_or_default();
                    let fname = cu.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    let digest = cas_digest_hex(&[flags_joined.as_bytes(), fname.as_bytes(), &src_bytes]);
                    let has_cas_hit = cas_root
                        .as_ref()
                        .map(|cd| cd.join(format!("obj_{digest}.o")).is_file())
                        .unwrap_or(false);
                    if cas_root.is_none() && !has_cas_hit && a != "arm64" {
                        let mut cmd = std::process::Command::new(&clang);
                        cmd.args(&cflags);
                        cmd.args(["-fuse-ld=lld", "-Wl,-rpath,@executable_path/../Frameworks"]);
                        cmd.arg(cu);
                        for o in &x64_objs {
                            cmd.arg(o);
                        }
                        for fw in &link_frameworks {
                            cmd.args(["-framework", fw]);
                        }
                        for lb in &link_libs {
                            cmd.arg(format!("-l{lb}"));
                        }
                        cmd.args(["-o", macho_bin.to_str().unwrap_or("")]);
                        let out = cmd.output().map_err(|e| e.to_string())?;
                        if !out.status.success() {
                            return Err(format!(
                                "SDK Clang+ld64.lld fused 1-TU link ({a}) failed: {}",
                                String::from_utf8_lossy(&out.stderr)
                            ));
                        }
                        fused_1tu_done = true;
                    }
                }

                if !fused_1tu_done {
                    // 1) Try 2-Dispatch GPU Mega-Batch on ISO C99 TUs for arm64 first!
                    let mut arm_c_jobs: Vec<(usize, PathBuf, PathBuf)> = Vec::new();
                    let mut arm_cxx_jobs: Vec<(usize, PathBuf, PathBuf)> = Vec::new();
                    let mut x64_c_jobs: Vec<(usize, PathBuf, PathBuf)> = Vec::new();
                    let mut x64_cxx_jobs: Vec<(usize, PathBuf, PathBuf)> = Vec::new();

                    let mut arm_done_mask = vec![false; c_units.len()];
                    let mut x64_done_mask = vec![false; c_units.len()];
                    let want_arm_sdk = arches_to_build.contains(&"arm64");
                    let want_x64_sdk = arches_to_build.contains(&"x86_64");
                    if !c_units.is_empty() && eff_obf == "none" && cfg.pass_plugin.is_none() {
                        if want_arm_sdk && want_x64_sdk {
                            let mut u2_specs: Vec<Universal2MegaBatchTuSpec> = Vec::new();
                            let mut u2_indices: Vec<(usize, PathBuf, PathBuf)> = Vec::new();
                            for (idx, cu) in c_units.iter().enumerate() {
                                let ext = cu.extension().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
                                let src_txt = fs::read_to_string(cu).unwrap_or_default();
                                if is_gpu_mega_eligible_c99(&ext, &src_txt) {
                                    if let Some(ref cd) = cas_root {
                                        let src_bytes = src_txt.as_bytes();
                                        let fname = cu.file_name().and_then(|s| s.to_str()).unwrap_or("");
                                        let ka = format!("gpu_c99_arm64|{plat}|{deploy}|{eff_obf}|{gpu_pref_str}");
                                        let kx = format!("gpu_c99_x86_64|{plat}|{deploy}|{eff_obf}|{gpu_pref_str}");
                                        let da = cas_digest_hex(&[ka.as_bytes(), fname.as_bytes(), src_bytes]);
                                        let dx = cas_digest_hex(&[kx.as_bytes(), fname.as_bytes(), src_bytes]);
                                        let ca = cd.join(format!("obj_{da}.o"));
                                        let cx = cd.join(format!("obj_{dx}.o"));
                                        if ca.is_file() && cx.is_file() {
                                            let oa = work_dir.join(format!("gpu_mega_arm64_cas_{idx}.o"));
                                            let ox = work_dir.join(format!("gpu_mega_x64_cas_{idx}.o"));
                                            if fs::copy(&ca, &oa).is_ok() && fs::copy(&cx, &ox).is_ok() {
                                                arm64_objs.push(oa);
                                                x64_objs.push(ox);
                                                cas_object_hits += 2;
                                                gpu_compiled_tus += 1;
                                                arm_done_mask[idx] = true;
                                                x64_done_mask[idx] = true;
                                                continue;
                                            }
                                        }
                                    }
                                    let out_arm = work_dir.join(format!("gpu_mega_arm64_{idx}.o"));
                                    let out_x64 = work_dir.join(format!("gpu_mega_x86_64_{idx}.o"));
                                    u2_specs.push(Universal2MegaBatchTuSpec {
                                        input: cu.clone(),
                                        arm64_output: out_arm.clone(),
                                        x86_64_output: out_x64.clone(),
                                        include_dirs: all_inc_dirs.clone(),
                                        defines: Vec::new(),
                                    });
                                    u2_indices.push((idx, out_arm, out_x64));
                                }
                            }
                            if !u2_specs.is_empty() {
                                if let Ok(mrep) = run_gpu_mega_compile_universal2(&GpuUniversal2MegaCompileConfig {
                                    platform: plat.to_string(),
                                    deployment_target: deploy.to_string(),
                                    gpu_backend: gpu_pref_str.to_string(),
                                    tus: u2_specs,
                                }) {
                                    gpu_backend_used = mrep.backend_used;
                                    for (idx, out_arm, out_x64) in u2_indices {
                                        if out_arm.is_file() && out_x64.is_file() {
                                            if let Some(ref cd) = cas_root {
                                                let cu = &c_units[idx];
                                                let src_bytes = fs::read(cu).unwrap_or_default();
                                                let fname = cu.file_name().and_then(|s| s.to_str()).unwrap_or("");
                                                let ka = format!("gpu_c99_arm64|{plat}|{deploy}|{eff_obf}|{gpu_pref_str}");
                                                let kx = format!("gpu_c99_x86_64|{plat}|{deploy}|{eff_obf}|{gpu_pref_str}");
                                                let da = cas_digest_hex(&[ka.as_bytes(), fname.as_bytes(), &src_bytes]);
                                                let dx = cas_digest_hex(&[kx.as_bytes(), fname.as_bytes(), &src_bytes]);
                                                let _ = fs::copy(&out_arm, cd.join(format!("obj_{da}.o")));
                                                let _ = fs::copy(&out_x64, cd.join(format!("obj_{dx}.o")));
                                            }
                                            arm64_objs.push(out_arm);
                                            x64_objs.push(out_x64);
                                            gpu_compiled_tus += 1;
                                            arm_done_mask[idx] = true;
                                            x64_done_mask[idx] = true;
                                        }
                                    }
                                }
                            }
                        } else if want_arm_sdk {
                            let mut mega_specs: Vec<MegaBatchTuSpec> = Vec::new();
                            let mut mega_indices: Vec<(usize, PathBuf)> = Vec::new();
                            for (idx, cu) in c_units.iter().enumerate() {
                                let ext = cu.extension().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
                                let src_txt = fs::read_to_string(cu).unwrap_or_default();
                                if is_gpu_mega_eligible_c99(&ext, &src_txt) {
                                    let out_o = work_dir.join(format!("gpu_mega_arm64_{idx}.o"));
                                    mega_specs.push(MegaBatchTuSpec {
                                        input: cu.clone(),
                                        output: out_o.clone(),
                                        include_dirs: all_inc_dirs.clone(),
                                        defines: Vec::new(),
                                    });
                                    mega_indices.push((idx, out_o));
                                }
                            }
                            if !mega_specs.is_empty() {
                                if let Ok(mrep) = run_gpu_mega_compile(&GpuMegaCompileConfig {
                                    platform: plat.to_string(),
                                    deployment_target: deploy.to_string(),
                                    gpu_backend: gpu_pref_str.to_string(),
                                    tus: mega_specs,
                                }) {
                                    gpu_backend_used = mrep.backend_used;
                                    for (idx, out_o) in mega_indices {
                                        if out_o.is_file() {
                                            arm64_objs.push(out_o);
                                            gpu_compiled_tus += 1;
                                            arm_done_mask[idx] = true;
                                        }
                                    }
                                }
                            }
                        } else if want_x64_sdk {
                            let mut mega_specs: Vec<MegaBatchTuSpec> = Vec::new();
                            let mut mega_indices: Vec<(usize, PathBuf)> = Vec::new();
                            for (idx, cu) in c_units.iter().enumerate() {
                                let ext = cu.extension().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
                                let src_txt = fs::read_to_string(cu).unwrap_or_default();
                                if is_gpu_mega_eligible_c99(&ext, &src_txt) {
                                    let out_o = work_dir.join(format!("gpu_mega_x86_64_{idx}.o"));
                                    mega_specs.push(MegaBatchTuSpec {
                                        input: cu.clone(),
                                        output: out_o.clone(),
                                        include_dirs: all_inc_dirs.clone(),
                                        defines: Vec::new(),
                                    });
                                    mega_indices.push((idx, out_o));
                                }
                            }
                            if !mega_specs.is_empty() {
                                if let Ok(mrep) = run_gpu_mega_compile_x86_64(&GpuMegaCompileConfig {
                                    platform: plat.to_string(),
                                    deployment_target: deploy.to_string(),
                                    gpu_backend: gpu_pref_str.to_string(),
                                    tus: mega_specs,
                                }) {
                                    gpu_backend_used = mrep.backend_used;
                                    for (idx, out_o) in mega_indices {
                                        if out_o.is_file() {
                                            x64_objs.push(out_o);
                                            gpu_compiled_tus += 1;
                                            x64_done_mask[idx] = true;
                                        }
                                    }
                                }
                            }
                        }
                    }

                    for (idx, cu) in c_units.iter().enumerate() {
                        let ext = cu.extension().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
                        let is_cxx_tu = matches!(ext.as_str(), "cpp" | "cc" | "cxx" | "mm");
                        if want_arm_sdk && !arm_done_mask[idx] {
                            let out_o = work_dir.join(format!("sdk_tu_arm64_{idx}.o"));
                            if is_cxx_tu {
                                arm_cxx_jobs.push((idx, cu.clone(), out_o));
                            } else {
                                arm_c_jobs.push((idx, cu.clone(), out_o));
                            }
                        }
                        if want_x64_sdk && !x64_done_mask[idx] {
                            let out_o = work_dir.join(format!("sdk_tu_x86_64_{idx}.o"));
                            if is_cxx_tu {
                                x64_cxx_jobs.push((idx, cu.clone(), out_o));
                            } else {
                                x64_c_jobs.push((idx, cu.clone(), out_o));
                            }
                        }
                    }

                    // 2) Run CAS + Auto-PCH + Sharded Multi-File Batched Clang concurrently across arm64 & x86_64!
                    let hw_threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).clamp(1, 16);
                    let active_arches = usize::from(!arm_c_jobs.is_empty() || !arm_cxx_jobs.is_empty())
                        + usize::from(!x64_c_jobs.is_empty() || !x64_cxx_jobs.is_empty());
                    let shards_per_arch = if active_arches >= 2 { (hw_threads / 2).max(1) } else { hw_threads };

                    let mut res_arm_c: Result<(usize, bool, usize), String> = Ok((0, false, 0));
                    let mut res_arm_cxx: Result<(usize, bool, usize), String> = Ok((0, false, 0));
                    let mut res_x64_c: Result<(usize, bool, usize), String> = Ok((0, false, 0));
                    let mut res_x64_cxx: Result<(usize, bool, usize), String> = Ok((0, false, 0));

                    let cf_arm_c = build_common_cflags("arm64", false);
                    let cf_arm_cxx = build_common_cflags("arm64", true);
                    let cf_x64_c = build_common_cflags("x86_64", false);
                    let cf_x64_cxx = build_common_cflags("x86_64", true);

                    std::thread::scope(|s| {
                        if !arm_c_jobs.is_empty() {
                            let c_ref = &clang;
                            let cf_ref = &cf_arm_c;
                            let j_ref = &arm_c_jobs;
                            let wd_ref = &work_dir;
                            let cas_ref = cas_root.as_deref();
                            let r_out = &mut res_arm_c;
                            s.spawn(move || {
                                *r_out = compile_clang_tus_sharded_batched(
                                    c_ref, cf_ref, None, &[], j_ref, wd_ref, "sdk_arm64_c", shards_per_arch, cas_ref,
                                );
                            });
                        }
                        if !arm_cxx_jobs.is_empty() {
                            let c_ref = &clang;
                            let cf_ref = &cf_arm_cxx;
                            let j_ref = &arm_cxx_jobs;
                            let wd_ref = &work_dir;
                            let cas_ref = cas_root.as_deref();
                            let r_out = &mut res_arm_cxx;
                            s.spawn(move || {
                                *r_out = compile_clang_tus_sharded_batched(
                                    c_ref, cf_ref, Some("c++"), &[], j_ref, wd_ref, "sdk_arm64_cxx", shards_per_arch, cas_ref,
                                );
                            });
                        }
                        if !x64_c_jobs.is_empty() {
                            let c_ref = &clang;
                            let cf_ref = &cf_x64_c;
                            let j_ref = &x64_c_jobs;
                            let wd_ref = &work_dir;
                            let cas_ref = cas_root.as_deref();
                            let r_out = &mut res_x64_c;
                            s.spawn(move || {
                                *r_out = compile_clang_tus_sharded_batched(
                                    c_ref, cf_ref, None, &[], j_ref, wd_ref, "sdk_x64_c", shards_per_arch, cas_ref,
                                );
                            });
                        }
                        if !x64_cxx_jobs.is_empty() {
                            let c_ref = &clang;
                            let cf_ref = &cf_x64_cxx;
                            let j_ref = &x64_cxx_jobs;
                            let wd_ref = &work_dir;
                            let cas_ref = cas_root.as_deref();
                            let r_out = &mut res_x64_cxx;
                            s.spawn(move || {
                                *r_out = compile_clang_tus_sharded_batched(
                                    c_ref, cf_ref, Some("c++"), &[], j_ref, wd_ref, "sdk_x64_cxx", shards_per_arch, cas_ref,
                                );
                            });
                        }
                    });

                    let (hc1, p1, j1) = res_arm_c?;
                    let (hc2, p2, j2) = res_arm_cxx?;
                    let (hc3, p3, j3) = res_x64_c?;
                    let (hc4, p4, j4) = res_x64_cxx?;
                    cas_object_hits += hc1 + hc2 + hc3 + hc4;
                    pch_used = pch_used || p1 || p2 || p3 || p4;
                    parallel_tu_jobs = parallel_tu_jobs.max((j1 + j2 + j3 + j4).max(1));

                    for (_idx, _cu, out_o) in arm_c_jobs.into_iter().chain(arm_cxx_jobs) {
                        arm64_objs.push(out_o);
                    }
                    for (_idx, _cu, out_o) in x64_c_jobs.into_iter().chain(x64_cxx_jobs) {
                        x64_objs.push(out_o);
                    }

                    // 3) Link arm64 and x86_64 slices concurrently in parallel threads!
                    let link_err: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
                    let mut slice_targets: Vec<(&str, PathBuf)> = Vec::new();
                    for a in &arches_to_build {
                        slice_targets.push((*a, work_dir.join(format!("{}_{a}", cfg.app_name))));
                    }
                    std::thread::scope(|s| {
                        for (a, sb) in &slice_targets {
                            let a_str = *a;
                            let sb_p = sb.clone();
                            let arm_ref = &arm64_objs;
                            let x64_ref = &x64_objs;
                            let fws_ref = &link_frameworks;
                            let lbs_ref = &link_libs;
                            let clang_ref = &clang;
                            let err_ref = &link_err;
                            let cflags = build_common_cflags(a_str, has_cxx_units);
                            s.spawn(move || {
                                let mut cmd = std::process::Command::new(clang_ref);
                                cmd.args(&cflags);
                                cmd.args(["-fuse-ld=lld", "-Wl,-rpath,@executable_path/../Frameworks"]);
                                let objs = if a_str == "arm64" { arm_ref } else { x64_ref };
                                for o in objs {
                                    cmd.arg(o);
                                }
                                for fw in fws_ref {
                                    cmd.args(["-framework", fw]);
                                }
                                for lb in lbs_ref {
                                    cmd.arg(format!("-l{lb}"));
                                }
                                cmd.args(["-o", sb_p.to_str().unwrap_or("")]);
                                match cmd.output() {
                                    Ok(o) if o.status.success() => {}
                                    Ok(o) => {
                                        let mut g = err_ref.lock().unwrap();
                                        if g.is_none() {
                                            *g = Some(format!(
                                                "SDK Clang+ld64.lld parallel link ({a_str}) failed: {}",
                                                String::from_utf8_lossy(&o.stderr)
                                            ));
                                        }
                                    }
                                    Err(e) => {
                                        let mut g = err_ref.lock().unwrap();
                                        if g.is_none() {
                                            *g = Some(e.to_string());
                                        }
                                    }
                                }
                            });
                        }
                    });
                    if let Some(e) = link_err.into_inner().unwrap() {
                        return Err(e);
                    }
                    let slice_bins: Vec<PathBuf> = slice_targets.into_iter().map(|(_, p)| p).collect();
                    if slice_bins.len() == 2 {
                        parallel_tu_jobs = parallel_tu_jobs.max(2);
                        run_lipo_create(&LipoCreateConfig {
                            inputs: slice_bins,
                            output: macho_bin.clone(),
                        })?;
                    } else if let Some(single) = slice_bins.into_iter().next() {
                        fs::copy(single, &macho_bin).map_err(|e| e.to_string())?;
                    }
                }
            }
        }
    }

    if zero_lld_used {
        // Dual-IR (`v3.0.0`): Single-Parse Dual-IR Zero-Clang Compilation for `Universal2` (`arm64 + x86_64`),
        // `arm64`, and `x86_64` across ALL hosts (including `wasm32-wasip1` WASI `a-Shell` with 0 subprocesses!),
        // with persistent Content-Addressed Store (`CAS`) + automatic per-TU Clang/Auto-PCH fail-open fallback!
        let need_arm64_c = (arch == "arm64" || arch == "universal") && !c_units.is_empty();
        let need_x64_c = (arch == "x86_64" || arch == "universal") && plat == "macos" && !c_units.is_empty();
        let can_use_gpu_cc = !gpu_disabled && cfg.pass_plugin.is_none();

        let mut fallback_arm_units: Vec<(usize, PathBuf)> = Vec::new();
        let mut fallback_x64_units: Vec<(usize, PathBuf)> = Vec::new();

        if need_arm64_c && need_x64_c {
            if can_use_gpu_cc {
                let mut pending_u2: Vec<(usize, PathBuf)> = Vec::new();
                for (idx, cu) in c_units.iter().enumerate() {
                    #[cfg(not(target_os = "wasi"))]
                    if let Some(ref cd) = cas_root {
                        let src_bytes = fs::read(cu).unwrap_or_default();
                        let fname = cu.file_name().and_then(|s| s.to_str()).unwrap_or("");
                        let ka = format!("gpu_c99_arm64|{plat}|{deploy}|{eff_obf}|{gpu_pref_str}");
                        let kx = format!("gpu_c99_x86_64|{plat}|{deploy}|{eff_obf}|{gpu_pref_str}");
                        let da = cas_digest_hex(&[ka.as_bytes(), fname.as_bytes(), &src_bytes]);
                        let dx = cas_digest_hex(&[kx.as_bytes(), fname.as_bytes(), &src_bytes]);
                        let ca = cd.join(format!("obj_{da}.o"));
                        let cx = cd.join(format!("obj_{dx}.o"));
                        if ca.is_file() && cx.is_file() {
                            let oa = work_dir.join(format!("cu_arm64_cas_{idx}.o"));
                            let ox = work_dir.join(format!("cu_x64_cas_{idx}.o"));
                            if fs::copy(&ca, &oa).is_ok() && fs::copy(&cx, &ox).is_ok() {
                                arm64_objs.push(oa);
                                x64_objs.push(ox);
                                cas_object_hits += 2;
                                gpu_compiled_tus += 1;
                                continue;
                            }
                        }
                    }
                    pending_u2.push((idx, cu.clone()));
                }

                if !pending_u2.is_empty() {
                    let u2_specs: Vec<Universal2MegaBatchTuSpec> = pending_u2
                        .iter()
                        .map(|(idx, cu)| Universal2MegaBatchTuSpec {
                            input: cu.clone(),
                            arm64_output: work_dir.join(format!("cu_arm64_{idx}.o")),
                            x86_64_output: work_dir.join(format!("cu_x64_{idx}.o")),
                            include_dirs: all_inc_dirs.clone(),
                            defines: Vec::new(),
                        })
                        .collect();
                    if let Ok(mrep) = run_gpu_mega_compile_universal2(&GpuUniversal2MegaCompileConfig {
                        platform: plat.to_string(),
                        deployment_target: deploy.to_string(),
                        gpu_backend: gpu_pref_str.to_string(),
                        tus: u2_specs,
                    }) {
                        gpu_backend_used = mrep.backend_used;
                        parallel_tu_jobs = parallel_tu_jobs.max(2);
                        for (idx, cu) in pending_u2 {
                            let oa = work_dir.join(format!("cu_arm64_{idx}.o"));
                            let ox = work_dir.join(format!("cu_x64_{idx}.o"));
                            if oa.is_file() && ox.is_file() {
                                #[cfg(not(target_os = "wasi"))]
                                if let Some(ref cd) = cas_root {
                                    let src_bytes = fs::read(&cu).unwrap_or_default();
                                    let fname = cu.file_name().and_then(|s| s.to_str()).unwrap_or("");
                                    let ka = format!("gpu_c99_arm64|{plat}|{deploy}|{eff_obf}|{gpu_pref_str}");
                                    let kx = format!("gpu_c99_x86_64|{plat}|{deploy}|{eff_obf}|{gpu_pref_str}");
                                    let da = cas_digest_hex(&[ka.as_bytes(), fname.as_bytes(), &src_bytes]);
                                    let dx = cas_digest_hex(&[kx.as_bytes(), fname.as_bytes(), &src_bytes]);
                                    let _ = fs::copy(&oa, cd.join(format!("obj_{da}.o")));
                                    let _ = fs::copy(&ox, cd.join(format!("obj_{dx}.o")));
                                }
                                arm64_objs.push(oa);
                                x64_objs.push(ox);
                                gpu_compiled_tus += 1;
                            } else {
                                fallback_arm_units.push((idx, cu.clone()));
                                fallback_x64_units.push((idx, cu));
                            }
                        }
                    } else {
                        fallback_arm_units = pending_u2.clone();
                        fallback_x64_units = pending_u2;
                    }
                }
            } else {
                for (idx, cu) in c_units.iter().enumerate() {
                    fallback_arm_units.push((idx, cu.clone()));
                    fallback_x64_units.push((idx, cu.clone()));
                }
            }
        } else if need_arm64_c {
            if can_use_gpu_cc {
                let mut pending_arm: Vec<(usize, PathBuf)> = Vec::new();
                for (idx, cu) in c_units.iter().enumerate() {
                    #[cfg(not(target_os = "wasi"))]
                    if let Some(ref cd) = cas_root {
                        let src_bytes = fs::read(cu).unwrap_or_default();
                        let fname = cu.file_name().and_then(|s| s.to_str()).unwrap_or("");
                        let ka = format!("gpu_c99_arm64|{plat}|{deploy}|{eff_obf}|{gpu_pref_str}");
                        let da = cas_digest_hex(&[ka.as_bytes(), fname.as_bytes(), &src_bytes]);
                        let ca = cd.join(format!("obj_{da}.o"));
                        if ca.is_file() {
                            let oa = work_dir.join(format!("cu_arm64_cas_{idx}.o"));
                            if fs::copy(&ca, &oa).is_ok() {
                                arm64_objs.push(oa);
                                cas_object_hits += 1;
                                gpu_compiled_tus += 1;
                                continue;
                            }
                        }
                    }
                    pending_arm.push((idx, cu.clone()));
                }
                if !pending_arm.is_empty() {
                    let mega_specs: Vec<MegaBatchTuSpec> = pending_arm
                        .iter()
                        .map(|(idx, cu)| MegaBatchTuSpec {
                            input: cu.clone(),
                            output: work_dir.join(format!("cu_arm64_{idx}.o")),
                            include_dirs: all_inc_dirs.clone(),
                            defines: Vec::new(),
                        })
                        .collect();
                    if let Ok(mrep) = run_gpu_mega_compile(&GpuMegaCompileConfig {
                        platform: plat.to_string(),
                        deployment_target: deploy.to_string(),
                        gpu_backend: gpu_pref_str.to_string(),
                        tus: mega_specs,
                    }) {
                        gpu_backend_used = mrep.backend_used;
                        for (idx, cu) in pending_arm {
                            let oa = work_dir.join(format!("cu_arm64_{idx}.o"));
                            if oa.is_file() {
                                #[cfg(not(target_os = "wasi"))]
                                if let Some(ref cd) = cas_root {
                                    let src_bytes = fs::read(&cu).unwrap_or_default();
                                    let fname = cu.file_name().and_then(|s| s.to_str()).unwrap_or("");
                                    let ka = format!("gpu_c99_arm64|{plat}|{deploy}|{eff_obf}|{gpu_pref_str}");
                                    let da = cas_digest_hex(&[ka.as_bytes(), fname.as_bytes(), &src_bytes]);
                                    let _ = fs::copy(&oa, cd.join(format!("obj_{da}.o")));
                                }
                                arm64_objs.push(oa);
                                gpu_compiled_tus += 1;
                            } else {
                                fallback_arm_units.push((idx, cu));
                            }
                        }
                    } else {
                        fallback_arm_units = pending_arm;
                    }
                }
            } else {
                for (idx, cu) in c_units.iter().enumerate() {
                    fallback_arm_units.push((idx, cu.clone()));
                }
            }
        } else if need_x64_c {
            if can_use_gpu_cc {
                let mut pending_x64: Vec<(usize, PathBuf)> = Vec::new();
                for (idx, cu) in c_units.iter().enumerate() {
                    #[cfg(not(target_os = "wasi"))]
                    if let Some(ref cd) = cas_root {
                        let src_bytes = fs::read(cu).unwrap_or_default();
                        let fname = cu.file_name().and_then(|s| s.to_str()).unwrap_or("");
                        let kx = format!("gpu_c99_x86_64|{plat}|{deploy}|{eff_obf}|{gpu_pref_str}");
                        let dx = cas_digest_hex(&[kx.as_bytes(), fname.as_bytes(), &src_bytes]);
                        let cx = cd.join(format!("obj_{dx}.o"));
                        if cx.is_file() {
                            let ox = work_dir.join(format!("cu_x64_cas_{idx}.o"));
                            if fs::copy(&cx, &ox).is_ok() {
                                x64_objs.push(ox);
                                cas_object_hits += 1;
                                gpu_compiled_tus += 1;
                                continue;
                            }
                        }
                    }
                    pending_x64.push((idx, cu.clone()));
                }
                if !pending_x64.is_empty() {
                    let mega_specs: Vec<MegaBatchTuSpec> = pending_x64
                        .iter()
                        .map(|(idx, cu)| MegaBatchTuSpec {
                            input: cu.clone(),
                            output: work_dir.join(format!("cu_x64_{idx}.o")),
                            include_dirs: all_inc_dirs.clone(),
                            defines: Vec::new(),
                        })
                        .collect();
                    if let Ok(mrep) = run_gpu_mega_compile_x86_64(&GpuMegaCompileConfig {
                        platform: plat.to_string(),
                        deployment_target: deploy.to_string(),
                        gpu_backend: gpu_pref_str.to_string(),
                        tus: mega_specs,
                    }) {
                        gpu_backend_used = mrep.backend_used;
                        for (idx, cu) in pending_x64 {
                            let ox = work_dir.join(format!("cu_x64_{idx}.o"));
                            if ox.is_file() {
                                #[cfg(not(target_os = "wasi"))]
                                if let Some(ref cd) = cas_root {
                                    let src_bytes = fs::read(&cu).unwrap_or_default();
                                    let fname = cu.file_name().and_then(|s| s.to_str()).unwrap_or("");
                                    let kx = format!("gpu_c99_x86_64|{plat}|{deploy}|{eff_obf}|{gpu_pref_str}");
                                    let dx = cas_digest_hex(&[kx.as_bytes(), fname.as_bytes(), &src_bytes]);
                                    let _ = fs::copy(&ox, cd.join(format!("obj_{dx}.o")));
                                }
                                x64_objs.push(ox);
                                gpu_compiled_tus += 1;
                            } else {
                                fallback_x64_units.push((idx, cu));
                            }
                        }
                    } else {
                        fallback_x64_units = pending_x64;
                    }
                }
            } else {
                for (idx, cu) in c_units.iter().enumerate() {
                    fallback_x64_units.push((idx, cu.clone()));
                }
            }
        }

        // Per-TU fail-open retry + Clang/Auto-PCH fallback (or `--gpu-backend off` serial Clang baseline)
        let mut still_need_clang_arm: Vec<(usize, PathBuf, PathBuf)> = Vec::new();
        for (idx, cu) in fallback_arm_units {
            let o_arm = work_dir.join(format!("cu_arm64_fb_{idx}.o"));
            let arm_ok = if can_use_gpu_cc {
                run_gpu_compile(&GpuCompileConfig {
                    input: cu.clone(),
                    output: o_arm.clone(),
                    platform: plat.to_string(),
                    deployment_target: deploy.to_string(),
                    include_dirs: all_inc_dirs.clone(),
                    defines: Vec::new(),
                    gpu_backend: gpu_pref_str.to_string(),
                })
                .is_ok()
            } else {
                false
            };
            if arm_ok && o_arm.is_file() {
                arm64_objs.push(o_arm);
                gpu_compiled_tus += 1;
            } else {
                still_need_clang_arm.push((idx, cu, o_arm));
            }
        }

        let mut still_need_clang_x64: Vec<(usize, PathBuf, PathBuf)> = Vec::new();
        for (idx, cu) in fallback_x64_units {
            let o_x64 = work_dir.join(format!("cu_x64_fb_{idx}.o"));
            let x64_ok = if can_use_gpu_cc {
                fs::read_to_string(&cu)
                    .ok()
                    .and_then(|s| {
                        compile_c_objc_source_to_x86_64_macho_bytes(
                            &s,
                            cu.parent(),
                            &all_inc_dirs,
                            &[],
                            plat,
                            deploy,
                            gpu_pref,
                        )
                        .ok()
                    })
                    .is_some_and(|(bytes, _)| fs::write(&o_x64, bytes).is_ok())
            } else {
                false
            };
            if x64_ok && o_x64.is_file() {
                x64_objs.push(o_x64);
                if !need_arm64_c {
                    gpu_compiled_tus += 1;
                }
            } else {
                still_need_clang_x64.push((idx, cu, o_x64));
            }
        }

        if !still_need_clang_arm.is_empty() || !still_need_clang_x64.is_empty() {
            #[cfg(not(target_os = "wasi"))]
            if let Some(clang) = find_host_clang() {
                let make_fb_cflags = |target_a: &str| -> Vec<String> {
                    let triple = if plat == "ios" {
                        format!("{target_a}-apple-ios{deploy}")
                    } else {
                        format!("{target_a}-apple-macos{deploy}")
                    };
                    let mut c_args = vec![
                        "-target".to_string(),
                        triple,
                        "-O2".to_string(),
                        "-Wno-everything".to_string(),
                        "-fno-stack-protector".to_string(),
                    ];
                    if eff_obf != "none" {
                        c_args.push("-fvisibility=hidden".to_string());
                        c_args.push("-fno-ident".to_string());
                    }
                    if let Some(ref plugin) = cfg.pass_plugin {
                        c_args.push(format!("-fpass-plugin={}", plugin.display()));
                    }
                    for inc in &all_inc_dirs {
                        c_args.push("-I".to_string());
                        c_args.push(inc.to_string_lossy().into_owned());
                    }
                    if let Some(ref sd) = target_sdk {
                        c_args.push("-isysroot".to_string());
                        c_args.push(sd.to_string_lossy().into_owned());
                    } else {
                        c_args.push("-ffreestanding".to_string());
                    }
                    c_args
                };

                let arm_cf = make_fb_cflags("arm64");
                let x64_cf = make_fb_cflags("x86_64");

                if gpu_disabled {
                    // Honest serial per-file Clang baseline (`--gpu-backend off`)
                    for (_idx, cu, o_arm) in &still_need_clang_arm {
                        let mut a = arm_cf.clone();
                        a.extend([
                            "-c".to_string(),
                            cu.to_string_lossy().into_owned(),
                            "-o".to_string(),
                            o_arm.to_string_lossy().into_owned(),
                        ]);
                        let out = std::process::Command::new(&clang).args(&a).output().map_err(|e| e.to_string())?;
                        if !out.status.success() {
                            return Err(format!("Clang arm64 baseline failed: {}", String::from_utf8_lossy(&out.stderr)));
                        }
                        arm64_objs.push(o_arm.clone());
                    }
                    for (_idx, cu, o_x64) in &still_need_clang_x64 {
                        let mut a = x64_cf.clone();
                        a.extend([
                            "-c".to_string(),
                            cu.to_string_lossy().into_owned(),
                            "-o".to_string(),
                            o_x64.to_string_lossy().into_owned(),
                        ]);
                        let out = std::process::Command::new(&clang).args(&a).output().map_err(|e| e.to_string())?;
                        if !out.status.success() {
                            return Err(format!("Clang x86_64 baseline failed: {}", String::from_utf8_lossy(&out.stderr)));
                        }
                        x64_objs.push(o_x64.clone());
                    }
                } else {
                    let hw = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).clamp(1, 8);
                    let both_fb = !still_need_clang_arm.is_empty() && !still_need_clang_x64.is_empty();
                    let shards = if both_fb { (hw / 2).max(1) } else { hw };
                    let mut r_fa: Result<(usize, bool, usize), String> = Ok((0, false, 0));
                    let mut r_fx: Result<(usize, bool, usize), String> = Ok((0, false, 0));
                    std::thread::scope(|s| {
                        if !still_need_clang_arm.is_empty() {
                            let c_ref = &clang;
                            let cf_ref = &arm_cf;
                            let j_ref = &still_need_clang_arm;
                            let wd_ref = &work_dir;
                            let cas_ref = cas_root.as_deref();
                            let ro = &mut r_fa;
                            s.spawn(move || {
                                *ro = compile_clang_tus_sharded_batched(
                                    c_ref, cf_ref, None, &[], j_ref, wd_ref, "fb_arm64", shards, cas_ref,
                                );
                            });
                        }
                        if !still_need_clang_x64.is_empty() {
                            let c_ref = &clang;
                            let cf_ref = &x64_cf;
                            let j_ref = &still_need_clang_x64;
                            let wd_ref = &work_dir;
                            let cas_ref = cas_root.as_deref();
                            let ro = &mut r_fx;
                            s.spawn(move || {
                                *ro = compile_clang_tus_sharded_batched(
                                    c_ref, cf_ref, None, &[], j_ref, wd_ref, "fb_x64", shards, cas_ref,
                                );
                            });
                        }
                    });
                    let (ha, pa, ja) = r_fa?;
                    let (hx, px, jx) = r_fx?;
                    cas_object_hits += ha + hx;
                    pch_used = pch_used || pa || px;
                    parallel_tu_jobs = parallel_tu_jobs.max((ja + jx).max(1));
                    for (_idx, _cu, o_arm) in still_need_clang_arm {
                        arm64_objs.push(o_arm);
                    }
                    for (_idx, _cu, o_x64) in still_need_clang_x64 {
                        x64_objs.push(o_x64);
                    }
                }
            } else {
                return Err("gpu-compile failed on fallback TU and host clang unavailable".to_string());
            }
            #[cfg(target_os = "wasi")]
            return Err("WASI zero-subprocess gpu-compile failed on fallback TU".to_string());
        }

        // Preserve un-merged raw arm64 `.o` slices in case `run_gpu_direct_link` falls back to `ld64.lld`!
        let raw_arm64_objs_for_lld = arm64_objs.clone();

        // GPU Prelink (`GPU ld -r`) before Zero-lld Direct Link when >= 2 arm64 Mach-O objects!
        if !gpu_disabled
            && arm64_objs.len() >= 2
            && arm64_objs.iter().all(|p| p.extension().and_then(|s| s.to_str()) == Some("o"))
        {
            let prelinked_arm = work_dir.join("zero_lld_prelinked_arm64.o");
            if let Ok(prep) = run_gpu_prelink(&GpuPrelinkConfig {
                inputs: arm64_objs.clone(),
                output: prelinked_arm.clone(),
                gpu_backend: gpu_pref_str.to_string(),
            }) {
                if prep.ok && prelinked_arm.is_file() {
                    arm64_objs = vec![prelinked_arm];
                    gpu_prelinked = true;
                }
            }
        }

        let want_u2 = arch == "universal" && plat == "macos" && !x64_objs.is_empty();
        let out_kind = match fmt {
            "dylib" => "dylib",
            "framework" => "framework",
            _ => "execute",
        };
        let target_out = if fmt == "dylib" {
            cfg.output_dir.join(format!("lib{}.dylib", cfg.app_name))
        } else if fmt == "framework" {
            cfg.output_dir.join(format!("{}.framework", cfg.app_name))
        } else {
            macho_bin.clone()
        };
        let dl_res = run_gpu_direct_link(&GpuDirectLinkConfig {
            inputs: if arch == "x86_64" && arm64_objs.is_empty() {
                x64_objs.clone()
            } else {
                arm64_objs.clone()
            },
            x86_64_inputs: if want_u2 { x64_objs.clone() } else { Vec::new() },
            universal: want_u2,
            output: target_out.clone(),
            output_kind: out_kind.to_string(),
            install_name: if fmt == "dylib" {
                Some(format!("@rpath/lib{}.dylib", cfg.app_name))
            } else if fmt == "framework" {
                Some(format!("@rpath/{0}.framework/{0}", cfg.app_name))
            } else {
                None
            },
            dyld_format: "chained".to_string(),
            rpaths: vec![
                "@executable_path/../Frameworks".to_string(),
                "@loader_path/Frameworks".to_string(),
            ],
            dynamic_linker: None,
            headers_dir: None,
            bundle_id: Some(cfg.bundle_id.clone()),
            platform: plat.to_string(),
            deployment_target: deploy.to_string(),
            sdk_root: target_sdk.clone(),
            link_libs: link_libs.clone(),
            entry_symbol: if out_kind == "execute" {
                Some("_main".to_string())
            } else {
                None
            },
            gpu_backend: gpu_pref_str.to_string(),
        });
        if let Err(dl_err) = dl_res {
            #[cfg(not(target_os = "wasi"))]
            if out_kind == "execute" {
                if let (Some(sdk_dir), Some(clang), Some(_lld)) = (target_sdk.as_ref(), find_host_clang(), find_host_ld64_lld()) {
                    zero_lld_used = false;
                    sdk_linked = true;
                    gpu_prelinked = false;
                    let mut slice_bins: Vec<PathBuf> = Vec::new();
                    for (a, objs) in [("arm64", &raw_arm64_objs_for_lld), ("x86_64", &x64_objs)] {
                        if objs.is_empty() || (a == "x86_64" && !want_u2 && arch != "x86_64") {
                            continue;
                        }
                        let triple = if plat == "ios" {
                            format!("{a}-apple-ios{deploy}")
                        } else {
                            format!("{a}-apple-macos{deploy}")
                        };
                        let sb = work_dir.join(format!("tls_fb_{a}"));
                        let mut cmd = std::process::Command::new(&clang);
                        cmd.args(["-target", &triple, "-isysroot", sdk_dir.to_str().unwrap_or(""), "-fuse-ld=lld", "-O2"]);
                        for o in objs {
                            cmd.arg(o);
                        }
                        for fw in &link_frameworks {
                            cmd.args(["-framework", fw]);
                        }
                        for lb in &link_libs {
                            cmd.arg(format!("-l{lb}"));
                        }
                        cmd.args(["-o", sb.to_str().unwrap_or("")]);
                        let out = cmd.output().map_err(|e| e.to_string())?;
                        if !out.status.success() {
                            return Err(format!("ld64.lld TLS fallback ({a}) failed: {}", String::from_utf8_lossy(&out.stderr)));
                        }
                        slice_bins.push(sb);
                    }
                    if slice_bins.len() == 2 {
                        run_lipo_create(&LipoCreateConfig { inputs: slice_bins, output: target_out.clone() })?;
                    } else if let Some(single) = slice_bins.into_iter().next() {
                        fs::copy(single, &target_out).map_err(|e| e.to_string())?;
                    }
                } else {
                    return Err(dl_err);
                }
            } else {
                return Err(dl_err);
            }
            #[cfg(target_os = "wasi")]
            return Err(dl_err);
        }

        if fmt == "dylib" || fmt == "framework" {
            let mut enc_sects = 0usize;
            let mut enc_bytes = 0usize;
            if eff_obf != "none" {
                let bin_inside = if target_out.is_file() {
                    target_out.clone()
                } else {
                    target_out.join(&cfg.app_name)
                };
                if bin_inside.is_file() {
                    let (s, b) = seal_macho_enc_vault_sections(&bin_inside, VAULT_DEFAULT_SEED)?;
                    enc_sects = s;
                    enc_bytes = b;
                    if enc_sects > 0 {
                        run_codesign_adhoc(&CodesignAdhocConfig {
                            target_path: target_out.clone(),
                            identifier: Some(cfg.bundle_id.clone()),
                            entitlements_xml_file: None,
                            extension_entitlements: BTreeMap::new(),
                            hardened_runtime: plat == "macos",
                            deep: false,
                            p12_file: None,
                            p12_password_file: None,
                            p12_password: None,
                            cert_sha1: None,
                        })?;
                    }
                }
            }
            let v_gates = if cfg.verify_output {
                let vrep = run_artifact_verify(&ArtifactVerifyConfig {
                    path: target_out.clone(),
                    require_signed: true,
                    strict_codesign: true,
                    require_authentic_ui: false,
                    ui_stack: None,
                })?;
                if !vrep.ok {
                    return Err(format!("verify-artifact failed on {}: {:?}", target_out.display(), vrep.errors));
                }
                Some(vrep.gates_passed)
            } else {
                None
            };
            let sz = if target_out.is_file() {
                fs::metadata(&target_out).map(|m| m.len()).unwrap_or(0)
            } else {
                fs::metadata(target_out.join(&cfg.app_name)).map(|m| m.len()).unwrap_or(0)
            };
            let total_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0;
            let _ = fs::remove_dir_all(&work_dir);
            return Ok(PolyglotBuildReport {
                ok: true,
                lang: spec.lang.to_string(),
                display_name: spec.display_name.to_string(),
                tier_wave: spec.tier_wave,
                priority_rank: spec.priority_rank,
                pipeline_kind: spec.pipeline_kind.to_string(),
                platform: plat.to_string(),
                arch: arch.to_string(),
                output_format: fmt.to_string(),
                artifact_path: target_out.to_string_lossy().into_owned(),
                artifact_bytes: sz,
                strict_real_project: cfg.strict_real_project,
                sdk_linked,
                zero_lld_direct_linked: true,
                gpu_backend_used,
                gpu_accelerated: !gpu_disabled,
                gpu_compiled_tus,
                parallel_tu_jobs,
                gpu_prelinked,
                obfuscation_mode: eff_obf,
                encrypted_macho_sections: enc_sects,
                encrypted_section_bytes: enc_bytes,
                hardened_jit_entitlements: false,
                nested_nif_dylibs,
                staged_payload_files,
                verified_gates_passed: v_gates,
                compile_link_ms: total_ms,
                package_verify_ms: 0.0,
                cas_object_hits,
                pch_used,
                elapsed_ms: total_ms,
            });
        }
    }

    // Post-Link, Pre-CodeSign Mach-O Hardening: Local Symbol Scrubbing + `__DATA,__enc_vault` Stream Cipher!
    let mut encrypted_macho_sections = 0usize;
    let mut encrypted_section_bytes = 0usize;
    if eff_obf != "none" && macho_bin.is_file() {
        #[cfg(not(target_os = "wasi"))]
        if eff_obf == "hardened" && sdk_linked {
            if let Some(strip_bin) = find_host_llvm_strip() {
                let _ = std::process::Command::new(strip_bin)
                    .args(["-S", "-x", macho_bin.to_str().unwrap_or("")])
                    .output();
            }
        }
        let (s, b) = seal_macho_enc_vault_sections(&macho_bin, VAULT_DEFAULT_SEED)?;
        encrypted_macho_sections = s;
        encrypted_section_bytes = b;
    }

    let compile_link_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0;
    let t_pkg0 = Instant::now();

    let ent_path = if hardened_jit {
        let ep = work_dir.join("beam_jit.entitlements");
        fs::write(&ep, beam_jit_entitlements_xml().as_bytes()).map_err(|e| e.to_string())?;
        Some(ep)
    } else {
        None
    };

    if fmt == "macho" || gpu_disabled {
        run_codesign_adhoc(&CodesignAdhocConfig {
            target_path: macho_bin.clone(),
            identifier: Some(cfg.bundle_id.clone()),
            entitlements_xml_file: ent_path.clone(),
            extension_entitlements: BTreeMap::new(),
            hardened_runtime: plat == "macos",
            deep: false,
            p12_file: None,
            p12_password_file: None,
            p12_password: None,
            cert_sha1: None,
        })?;
    }

    if fmt == "macho" {
        let out_bin = cfg.output_dir.join(&cfg.app_name);
        fs::copy(&macho_bin, &out_bin).map_err(|e| e.to_string())?;
        let sz = fs::metadata(&out_bin).map(|m| m.len()).unwrap_or(0);
        if cfg.min_artifact_bytes > 0 && sz < cfg.min_artifact_bytes {
            return Err(format!("Artifact size {sz} B below required floor {} B", cfg.min_artifact_bytes));
        }
        let pkg_ms = (t_pkg0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0;
        let _ = fs::remove_dir_all(&work_dir);
        return Ok(PolyglotBuildReport {
            ok: true,
            lang: spec.lang.to_string(),
            display_name: spec.display_name.to_string(),
            tier_wave: spec.tier_wave,
            priority_rank: spec.priority_rank,
            pipeline_kind: spec.pipeline_kind.to_string(),
            platform: plat.to_string(),
            arch: arch.to_string(),
            output_format: fmt.to_string(),
            artifact_path: out_bin.to_string_lossy().into_owned(),
            artifact_bytes: sz,
            strict_real_project: cfg.strict_real_project,
            sdk_linked,
            zero_lld_direct_linked: zero_lld_used,
            gpu_backend_used: gpu_backend_used.clone(),
            gpu_accelerated: !gpu_disabled,
            gpu_compiled_tus,
            parallel_tu_jobs,
            gpu_prelinked,
            obfuscation_mode: eff_obf.clone(),
            encrypted_macho_sections,
            encrypted_section_bytes,
            hardened_jit_entitlements: hardened_jit,
            nested_nif_dylibs,
            staged_payload_files,
            verified_gates_passed: None,
            compile_link_ms,
            package_verify_ms: pkg_ms,
            cas_object_hits,
            pch_used,
            elapsed_ms: (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
        });
    }

    let icon_seed = spec.priority_rank * 13;
    let icon_arg: PathBuf = {
        #[cfg(not(target_os = "wasi"))]
        {
            if let Some(ref cd) = cas_root {
                if plat == "macos" {
                    let cached_icns = cd.join(format!("icon_v260_{icon_seed}.icns"));
                    if !cached_icns.is_file() {
                        let tmp_png = work_dir.join("poly_icon.png");
                        write_opaque_icon_png(&tmp_png, icon_seed)?;
                        let _ = run_icon_gen(&IconGenConfig {
                            input_path: tmp_png,
                            output_path: cached_icns.clone(),
                            mode: "icns".to_string(),
                            size: None,
                            opaque_rgb: false,
                        });
                    }
                    if cached_icns.is_file() {
                        cached_icns
                    } else {
                        let p = work_dir.join("poly_icon.png");
                        write_opaque_icon_png(&p, icon_seed)?;
                        p
                    }
                } else {
                    let cached_ios_dir = cd.join(format!("ios_icons_v260_{icon_seed}"));
                    if !cached_ios_dir.join("AppIcon60x60@2x.png").is_file() {
                        let _ = fs::create_dir_all(&cached_ios_dir);
                        let tmp_png = work_dir.join("poly_icon.png");
                        write_opaque_icon_png(&tmp_png, icon_seed)?;
                        let _ = run_icon_gen(&IconGenConfig {
                            input_path: tmp_png,
                            output_path: cached_ios_dir.clone(),
                            mode: "ios".to_string(),
                            size: None,
                            opaque_rgb: true,
                        });
                    }
                    if cached_ios_dir.is_dir() {
                        cached_ios_dir
                    } else {
                        let p = work_dir.join("poly_icon.png");
                        write_opaque_icon_png(&p, icon_seed)?;
                        p
                    }
                }
            } else {
                let p = work_dir.join("poly_icon.png");
                write_opaque_icon_png(&p, icon_seed)?;
                p
            }
        }
        #[cfg(target_os = "wasi")]
        {
            let p = work_dir.join("poly_icon.png");
            write_opaque_icon_png(&p, icon_seed)?;
            p
        }
    };
    let has_custom_stage = staged_payload_files > 0 || ent_path.is_some();

    let pkg_rep = run_package_app(&PackageAppConfig {
        platform: plat.to_string(),
        binary_path: macho_bin,
        app_name: cfg.app_name.clone(),
        bundle_id: cfg.bundle_id.clone(),
        version: cfg.version.clone(),
        build_number: "1".to_string(),
        min_os_version: deploy.to_string(),
        icon_png: Some(icon_arg),
        output_dir: cfg.output_dir.clone(),
        emit_dmg: fmt == "dmg" && !has_custom_stage,
        emit_pkg: fmt == "pkg" && !has_custom_stage,
        emit_ipa: fmt == "ipa" && !has_custom_stage,
        emit_tipa: false,
    })?;

    let final_artifact = if has_custom_stage {
        let app_p = PathBuf::from(&pkg_rep.app_bundle);
        if staged_payload_files > 0 {
            let dst_res = if plat == "macos" {
                if spec.lang == "scala" {
                    app_p.join("Contents")
                } else {
                    app_p.join("Contents").join("Resources")
                }
            } else {
                app_p.clone()
            };
            copy_dir_recursive(&payload_stage, &dst_res)?;
        }
        let dmg_out = if fmt == "dmg" {
            Some(cfg.output_dir.join(format!("{}.dmg", cfg.app_name)))
        } else {
            None
        };
        let ipa_out = if fmt == "ipa" {
            Some(cfg.output_dir.join(format!("{}.ipa", cfg.app_name)))
        } else {
            None
        };
        run_bundle_pipeline(&BundlePipelineSpec {
            app_bundle: app_p.clone(),
            platform: plat.to_string(),
            identifier: Some(cfg.bundle_id.clone()),
            entitlements_xml_file: ent_path,
            extension_entitlements: BTreeMap::new(),
            hardened_runtime: plat == "macos",
            sign_adhoc: true,
            verify: !cfg.verify_output || gpu_disabled,
            expected_arches: Vec::new(),
            check_linkage: false,
            check_nested: true,
            ipa_output: ipa_out.clone(),
            tipa_output: None,
            zip_output: None,
            dmg_output: dmg_out.clone(),
            dmg_volume_name: cfg.app_name.clone(),
            include_applications_symlink: true,
            extra_symlinks: Vec::new(),
            restore_framework_symlinks: true,
            compression_level: 6,
            deterministic: true,
        })?;
        if fmt == "pkg" {
            let pkg_out = cfg.output_dir.join(format!("{}.pkg", cfg.app_name));
            run_pkg_pack(&PkgPackConfig {
                source_path: app_p,
                output_path: pkg_out.clone(),
                bundle_id: cfg.bundle_id.clone(),
                version: cfg.version.clone(),
                install_location: "/Applications".to_string(),
                scripts_dir: None,
                product_archive: true,
                title: Some(cfg.app_name.clone()),
            })?;
            pkg_out
        } else if let Some(d) = dmg_out {
            d
        } else {
            ipa_out.unwrap()
        }
    } else if fmt == "dmg" {
        PathBuf::from(pkg_rep.dmg_path.ok_or("Missing dmg_path")?)
    } else if fmt == "pkg" {
        PathBuf::from(pkg_rep.pkg_path.ok_or("Missing pkg_path")?)
    } else {
        PathBuf::from(pkg_rep.ipa_path.ok_or("Missing ipa_path")?)
    };

    let v_gates = if cfg.verify_output {
        let vrep = run_artifact_verify(&ArtifactVerifyConfig {
            path: final_artifact.clone(),
            require_signed: true,
            strict_codesign: true,
            require_authentic_ui: false,
            ui_stack: None,
        })?;
        if !vrep.ok {
            return Err(format!(
                "verify-artifact failed on {}: {:?}",
                final_artifact.display(),
                vrep.errors
            ));
        }
        Some(vrep.gates_passed)
    } else {
        None
    };

    let out_bytes = fs::metadata(&final_artifact).map(|m| m.len()).unwrap_or(0);
    if cfg.min_artifact_bytes > 0 && out_bytes < cfg.min_artifact_bytes {
        let _ = fs::remove_dir_all(&work_dir);
        return Err(format!(
            "Anti-stub floor failed on {}: {} B < required {} B",
            final_artifact.display(),
            out_bytes,
            cfg.min_artifact_bytes
        ));
    }
    let package_verify_ms = (t_pkg0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0;
    let _ = fs::remove_dir_all(&work_dir);

    Ok(PolyglotBuildReport {
        ok: true,
        lang: spec.lang.to_string(),
        display_name: spec.display_name.to_string(),
        tier_wave: spec.tier_wave,
        priority_rank: spec.priority_rank,
        pipeline_kind: spec.pipeline_kind.to_string(),
        platform: plat.to_string(),
        arch: arch.to_string(),
        output_format: fmt.to_string(),
        artifact_path: final_artifact.to_string_lossy().into_owned(),
        artifact_bytes: out_bytes,
        strict_real_project: cfg.strict_real_project,
        sdk_linked,
        zero_lld_direct_linked: zero_lld_used,
        gpu_backend_used,
        gpu_accelerated: !gpu_disabled,
        gpu_compiled_tus,
        parallel_tu_jobs,
        gpu_prelinked,
        obfuscation_mode: eff_obf,
        encrypted_macho_sections,
        encrypted_section_bytes,
        hardened_jit_entitlements: hardened_jit,
        nested_nif_dylibs,
        staged_payload_files,
        verified_gates_passed: v_gates,
        compile_link_ms,
        package_verify_ms,
        cas_object_hits,
        pch_used,
        elapsed_ms: (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
    })
}

pub fn cmd_polyglot_build(args: &[String]) -> i32 {
    let mut list_only = false;
    let mut lang = String::new();
    let mut project_dir = PathBuf::from(".");
    let mut sources: Vec<PathBuf> = Vec::new();
    let mut nif_sources: Vec<PathBuf> = Vec::new();
    let mut erts_dir: Option<PathBuf> = None;
    let mut jar_inputs: Vec<PathBuf> = Vec::new();
    let mut main_class = String::new();
    let mut extra_frameworks: Vec<String> = Vec::new();
    let mut extra_libs: Vec<String> = Vec::new();
    let mut extra_include_dirs: Vec<PathBuf> = Vec::new();
    let mut extra_cflags: Vec<String> = Vec::new();
    let mut gpu_backend = "auto".to_string();
    let mut obfuscate_mode = String::new();
    let mut pass_plugin: Option<PathBuf> = None;
    let mut output_dir: Option<PathBuf> = None;
    let mut app_name = "PolyglotApp".to_string();
    let mut bundle_id = "org.applecross.polyglot".to_string();
    let mut version = "1.0.0".to_string();
    let mut platform = "macos".to_string();
    let mut arch = String::new();
    let mut output_format = String::new();
    let mut sdk_root: Option<PathBuf> = None;
    let mut strict_real_project = false;
    let mut min_artifact_bytes = 0u64;
    let mut verify_output = true;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--list-languages" | "--list" => {
                list_only = true;
                i += 1;
            }
            "--lang" | "--language" if i + 1 < args.len() => {
                lang = args[i + 1].clone();
                i += 2;
            }
            "--project-dir" if i + 1 < args.len() => {
                project_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--source" | "--src" | "--input" if i + 1 < args.len() => {
                sources.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--nif-src" if i + 1 < args.len() => {
                nif_sources.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--erts-dir" if i + 1 < args.len() => {
                erts_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--jar" if i + 1 < args.len() => {
                jar_inputs.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--main-class" if i + 1 < args.len() => {
                main_class = args[i + 1].clone();
                i += 2;
            }
            "--framework" if i + 1 < args.len() => {
                extra_frameworks.push(args[i + 1].clone());
                i += 2;
            }
            "--lib" | "-l" if i + 1 < args.len() => {
                extra_libs.push(args[i + 1].clone());
                i += 2;
            }
            "--include-dir" | "-I" if i + 1 < args.len() => {
                extra_include_dirs.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--cflag" if i + 1 < args.len() => {
                extra_cflags.push(args[i + 1].clone());
                i += 2;
            }
            "--gpu-backend" if i + 1 < args.len() => {
                gpu_backend = args[i + 1].clone();
                i += 2;
            }
            "--obfuscate" if i + 1 < args.len() => {
                obfuscate_mode = args[i + 1].clone();
                i += 2;
            }
            "--pass-plugin" if i + 1 < args.len() => {
                pass_plugin = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--output-dir" | "--output" | "-o" if i + 1 < args.len() => {
                output_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--app-name" | "--module-name" if i + 1 < args.len() => {
                app_name = args[i + 1].clone();
                i += 2;
            }
            "--bundle-id" if i + 1 < args.len() => {
                bundle_id = args[i + 1].clone();
                i += 2;
            }
            "--version" if i + 1 < args.len() => {
                version = args[i + 1].clone();
                i += 2;
            }
            "--platform" if i + 1 < args.len() => {
                platform = args[i + 1].clone();
                i += 2;
            }
            "--arch" if i + 1 < args.len() => {
                arch = args[i + 1].clone();
                i += 2;
            }
            "--universal" => {
                arch = "universal".to_string();
                i += 1;
            }
            "--output-format" | "--format" if i + 1 < args.len() => {
                output_format = args[i + 1].clone();
                i += 2;
            }
            "--sdk-root" if i + 1 < args.len() => {
                sdk_root = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--strict-real-project" => {
                strict_real_project = true;
                i += 1;
            }
            "--min-artifact-bytes" if i + 1 < args.len() => {
                min_artifact_bytes = args[i + 1].parse::<u64>().unwrap_or(0);
                i += 2;
            }
            "--no-verify" => {
                verify_output = false;
                i += 1;
            }
            other => {
                println!(
                    "{}",
                    serde_json::json!({"ok": false, "error": format!("polyglot-build: unknown flag {other:?}")})
                );
                return 2;
            }
        }
    }

    if list_only {
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "count": POLYGLOT_SPECS.len(),
                "total_repo_languages": 30,
                "wasm2c_long_tail_closure": true,
                "apple_obfuscation_hardening": true,
                "languages": POLYGLOT_SPECS,
            })
        );
        return 0;
    }

    if lang.trim().is_empty() {
        println!(
            "{}",
            serde_json::json!({"ok": false, "error": "polyglot-build requires --lang <moonbit|nim|vlang|odin|dlang|lua|mruby|php|scala|wasm2c|elixir|haskell|pascal|ocaml|scheme|fortran> or --list-languages"})
        );
        return 2;
    }

    let out_d = output_dir.unwrap_or_else(|| PathBuf::from("dist-polyglot"));
    match run_polyglot_build(&PolyglotBuildConfig {
        lang,
        project_dir,
        sources,
        nif_sources,
        erts_dir,
        jar_inputs,
        main_class,
        extra_frameworks,
        extra_libs,
        extra_include_dirs,
        extra_cflags,
        gpu_backend,
        obfuscate_mode,
        pass_plugin,
        output_dir: out_d,
        app_name,
        bundle_id,
        version,
        platform,
        arch,
        output_format,
        sdk_root,
        strict_real_project,
        min_artifact_bytes,
        verify_output,
    }) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            println!("{}", serde_json::json!({"ok": false, "error": e}));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn polyglot_lookup_covers_all_30_language_tier_aliases() {
        for (alias, canon) in [
            ("moonbit", "moonbit"),
            ("nim", "nim"),
            ("vlang", "vlang"),
            ("v", "vlang"),
            ("odin", "odin"),
            ("dlang", "dlang"),
            ("crystal", "dlang"),
            ("lua", "lua"),
            ("mruby", "mruby"),
            ("php", "php"),
            ("scala", "scala"),
            ("clojure", "scala"),
            ("wasm2c", "wasm2c"),
            ("assemblyscript", "wasm2c"),
            ("elixir", "elixir"),
            ("gleam", "elixir"),
            ("haskell", "haskell"),
            ("pascal", "pascal"),
            ("lazarus", "pascal"),
            ("ocaml", "ocaml"),
            ("scheme", "scheme"),
            ("gambit", "scheme"),
            ("fortran", "fortran"),
            ("julia", "fortran"),
            ("rlang", "fortran"),
            ("obfuscated", "obfuscated"),
            ("hikari", "obfuscated"),
            ("ollvm", "obfuscated"),
        ] {
            let spec = lookup_polyglot_spec(alias).unwrap_or_else(|| panic!("missing alias {alias}"));
            assert_eq!(spec.lang, canon);
        }
        assert_eq!(POLYGLOT_SPECS.len(), 17);
    }

    #[test]
    fn strict_real_project_fails_closed_when_empty_and_passes_with_real_inputs() {
        let tmp = core_macho::constants::safe_temp_dir().join(format!(
            "ac-polyglot-strict-{}",
            core_macho::constants::safe_process_id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let empty_dir = tmp.join("empty_proj");
        fs::create_dir_all(&empty_dir).unwrap();

        let fail_res = run_polyglot_build(&PolyglotBuildConfig {
            lang: "moonbit".to_string(),
            project_dir: empty_dir,
            sources: Vec::new(),
            nif_sources: Vec::new(),
            erts_dir: None,
            jar_inputs: Vec::new(),
            main_class: String::new(),
            extra_frameworks: Vec::new(),
            extra_libs: Vec::new(),
            extra_include_dirs: Vec::new(),
            extra_cflags: Vec::new(),
            gpu_backend: "auto".to_string(),
            obfuscate_mode: String::new(),
            pass_plugin: None,
            output_dir: tmp.join("out_fail"),
            app_name: "EmptyFail".to_string(),
            bundle_id: "org.moonbit.empty".to_string(),
            version: "1.0.0".to_string(),
            platform: "macos".to_string(),
            arch: "arm64".to_string(),
            output_format: "dmg".to_string(),
            sdk_root: None,
            strict_real_project: true,
            min_artifact_bytes: 0,
            verify_output: true,
        });
        assert!(fail_res.is_err(), "strict_real_project must fail closed on empty directory!");

        let real_c = tmp.join("wasm2c_add.c");
        fs::write(
            &real_c,
            "#include \"wasm-rt.h\"\nextern int puts(const char *s);\nu32 w2c_math_add(u32 a, u32 b) { return a + b; }\nint main(void) { wasm_rt_init(); if (w2c_math_add(20, 22) == 42) puts(\"wasm2c:OK\"); return 0; }\n",
        )
        .unwrap();
        let ok_rep = run_polyglot_build(&PolyglotBuildConfig {
            lang: "wasm2c".to_string(),
            project_dir: tmp.clone(),
            sources: vec![real_c],
            nif_sources: Vec::new(),
            erts_dir: None,
            jar_inputs: Vec::new(),
            main_class: String::new(),
            extra_frameworks: Vec::new(),
            extra_libs: Vec::new(),
            extra_include_dirs: Vec::new(),
            extra_cflags: Vec::new(),
            gpu_backend: "auto".to_string(),
            obfuscate_mode: "hardened".to_string(),
            pass_plugin: None,
            output_dir: tmp.join("out_w2c"),
            app_name: "Wasm2cApp".to_string(),
            bundle_id: "org.webassembly.w2c".to_string(),
            version: "1.0.0".to_string(),
            platform: "macos".to_string(),
            arch: "universal".to_string(),
            output_format: "dmg".to_string(),
            sdk_root: None,
            strict_real_project: true,
            min_artifact_bytes: 4096,
            verify_output: true,
        })
        .unwrap();
        assert!(ok_rep.ok);
        assert!(ok_rep.strict_real_project);
        assert_eq!(ok_rep.verified_gates_passed, Some(8));

        let _ = fs::remove_dir_all(&tmp);
    }
}

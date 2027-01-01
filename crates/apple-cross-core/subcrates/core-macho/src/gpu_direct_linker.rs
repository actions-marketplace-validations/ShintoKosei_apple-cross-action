#![allow(
    clippy::collapsible_if,
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::manual_div_ceil
)]
// SPDX-License-Identifier: Apache-2.0
//! Zero-`.o`-Disk, Zero-`ld64.lld` GPU Direct Darwin `arm64` Final `MH_EXECUTE` Linker
//! (`apple-cross-core gpu-direct-link`).
//!
//! Directly links in-memory `MH_OBJECT` slices (or on-disk `.o` / `.a` archives) into a
//! 16 KB page-aligned Apple Silicon `MH_EXECUTE` (`MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE`)
//! ready for immediate in-memory GPU `codesign` (`sign_macho_bytes`) and streaming `UDZO .dmg`:
//! - Dispatches `gpu_macho_reloc_remap` on the GPU (CUDA PTX64 / Vulkan SPIR-V / lockstep `cpu-simd`).
//! - Resolves external symbols against synthesized Apple SDK `.tbd` stubs (defaulting C/POSIX/dyld
//!   imports to `/usr/lib/libSystem.B.dylib`, ordinal 1, and auto-binding Apple frameworks / `libz` / `libobjc`).
//! - Synthesizes 12-byte Darwin `arm64` PIC trampolines in `__TEXT,__stubs` (`ADRP X16` + `LDR X16` + `BR X16`).
//! - Encodes modern macOS 12+ / iOS 15+ `dyld4` `LC_DYLD_CHAINED_FIXUPS` (`DYLD_CHAINED_PTR_64`,
//!   `pointer_format = 2`) across `__DATA_CONST,__got` binds/rebases and `__DATA,__data` pointer rebases.
//! - Emits valid ULEB128 `LC_DYLD_EXPORTS_TRIE`, 8B-aligned `LC_SYMTAB` + `LC_DYSYMTAB`, `LC_MAIN`,
//!   `LC_BUILD_VERSION`, `LC_UUID`, and `1 KB+` headerpad for zero-shift `LC_CODE_SIGNATURE` injection.

use crate::gpu_linker::{run_gpu_prelink_in_memory, GpuPrelinkReport};
use crate::gpu_runtime::GpuBackendPref;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

const MH_MAGIC_64: u32 = 0xFEED_FACF;
const CPU_TYPE_ARM64: u32 = 0x0100_000C;
const CPU_SUBTYPE_ARM64_ALL: u32 = 0;
const CPU_TYPE_X86_64: u32 = 0x0100_0007;
const CPU_SUBTYPE_X86_64_ALL: u32 = 3;

const X86_64_RELOC_UNSIGNED: u32 = 0;
const X86_64_RELOC_SIGNED: u32 = 1;
const X86_64_RELOC_BRANCH: u32 = 2;
const X86_64_RELOC_GOT_LOAD: u32 = 3;
const X86_64_RELOC_GOT: u32 = 4;
const X86_64_RELOC_SIGNED_1: u32 = 6;
const X86_64_RELOC_SIGNED_2: u32 = 7;
const X86_64_RELOC_SIGNED_4: u32 = 8;

const PAGE_SIZE_4K: usize = 0x1000;
const MH_EXECUTE: u32 = 0x2;
const MH_DYLIB: u32 = 0x6;
const MH_BUNDLE: u32 = 0x8;
const MH_NOUNDEFS: u32 = 0x1;
const MH_DYLDLINK: u32 = 0x4;
const MH_TWOLEVEL: u32 = 0x80;
const MH_NO_REEXPORTED_DYLIBS: u32 = 0x0010_0000;
const MH_PIE: u32 = 0x0020_0000;

const LC_SEGMENT_64: u32 = 0x19;
const LC_SYMTAB: u32 = 0x02;
const LC_DYSYMTAB: u32 = 0x0B;
const LC_LOAD_DYLIB: u32 = 0x0C;
const LC_ID_DYLIB: u32 = 0x0D;
const LC_LOAD_DYLINKER: u32 = 0x0E;
const LC_UUID: u32 = 0x1B;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
const LC_RPATH: u32 = 0x8000_001C;
const LC_REEXPORT_DYLIB: u32 = 0x8000_001F;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
const LC_SOURCE_VERSION: u32 = 0x2A;
const LC_MAIN: u32 = 0x8000_0028;
const LC_BUILD_VERSION: u32 = 0x32;
const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;

const SG_READ_ONLY: u32 = 0x10;

const S_REGULAR: u32 = 0x00;
const S_ZEROFILL: u32 = 0x01;
const S_CSTRING_LITERALS: u32 = 0x02;
const S_NON_LAZY_SYMBOL_POINTERS: u32 = 0x06;
const S_SYMBOL_STUBS: u32 = 0x08;
const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;

const ARM64_RELOC_UNSIGNED: u32 = 0;
const ARM64_RELOC_BRANCH26: u32 = 2;
const ARM64_RELOC_PAGE21: u32 = 3;
const ARM64_RELOC_PAGEOFF12: u32 = 4;
const ARM64_RELOC_GOT_LOAD_PAGE21: u32 = 5;
const ARM64_RELOC_GOT_LOAD_PAGEOFF12: u32 = 6;
const ARM64_RELOC_ADDEND: u32 = 10;

const PAGE_SIZE_16K: usize = 0x4000;
const TEXT_VM_BASE: u64 = 0x1_0000_0000;
const DYLD_CHAINED_PTR_64: u16 = 2;
const DYLD_CHAINED_IMPORT: u32 = 1;
const DYLD_CHAINED_PTR_START_NONE: u16 = 0xFFFF;
const INDIRECT_SYMBOL_LOCAL: u32 = 0x8000_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachoOutputKind {
    Executable,
    Dylib,
    Bundle,
}

impl MachoOutputKind {
    pub fn parse_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "dylib" | "shared" | "sharedlib" | "framework" | "mh_dylib" => Self::Dylib,
            "bundle" | "plugin" | "mh_bundle" => Self::Bundle,
            _ => Self::Executable,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Executable => "executable",
            Self::Dylib => "dylib",
            Self::Bundle => "bundle",
        }
    }

    pub fn mh_filetype(self) -> u32 {
        match self {
            Self::Executable => MH_EXECUTE,
            Self::Dylib => MH_DYLIB,
            Self::Bundle => MH_BUNDLE,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DyldFixupFormat {
    Chained,
    LegacyOpcodes,
    Dual,
}

impl DyldFixupFormat {
    pub fn resolve(raw: &str, platform: &str, deployment_target: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "legacy" | "dyld2" | "dyld3" | "opcodes" | "lc_dyld_info_only" => Self::LegacyOpcodes,
            "dual" | "both" => Self::Dual,
            "chained" | "dyld4" => Self::Chained,
            _ => {
                let major: u32 = deployment_target
                    .trim()
                    .split('.')
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(15);
                let p = platform.trim().to_ascii_lowercase();
                if ((p == "macos" || p == "macosx") && major < 12)
                    || ((p == "ios" || p == "iphoneos" || p == "tvos") && major < 15)
                    || (p == "watchos" && major < 8)
                {
                    Self::LegacyOpcodes
                } else {
                    Self::Chained
                }
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chained => "dyld4-chained",
            Self::LegacyOpcodes => "dyld3-opcodes",
            Self::Dual => "dual-chained+opcodes",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DirectLinkExtraOptions {
    pub output_kind: Option<MachoOutputKind>,
    pub install_name: Option<String>,
    pub dyld_format: String,
    pub rpaths: Vec<String>,
    pub dynamic_linker: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuDirectLinkConfig {
    pub inputs: Vec<PathBuf>,
    #[serde(default)]
    pub x86_64_inputs: Vec<PathBuf>,
    #[serde(default)]
    pub universal: bool,
    pub output: PathBuf,
    #[serde(default = "default_output_kind")]
    pub output_kind: String,
    #[serde(default)]
    pub install_name: Option<String>,
    #[serde(default = "default_dyld_format")]
    pub dyld_format: String,
    #[serde(default)]
    pub rpaths: Vec<String>,
    #[serde(default)]
    pub dynamic_linker: Option<String>,
    #[serde(default)]
    pub headers_dir: Option<PathBuf>,
    #[serde(default)]
    pub bundle_id: Option<String>,
    #[serde(default = "default_platform")]
    pub platform: String,
    #[serde(default = "default_minos")]
    pub deployment_target: String,
    #[serde(default)]
    pub sdk_root: Option<PathBuf>,
    #[serde(default)]
    pub link_libs: Vec<String>,
    #[serde(default)]
    pub entry_symbol: Option<String>,
    #[serde(default)]
    pub gpu_backend: String,
}

fn default_output_kind() -> String {
    "executable".to_string()
}

fn default_dyld_format() -> String {
    "auto".to_string()
}

fn default_platform() -> String {
    "macos".to_string()
}

fn default_minos() -> String {
    "15.0".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuDirectLinkReport {
    pub ok: bool,
    pub output_kind: String,
    pub dyld_format_used: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub install_name: Option<String>,
    pub exported_symbols_count: usize,
    pub gpu_backend_used: String,
    pub input_objects_count: usize,
    pub output_bytes: usize,
    pub entry_symbol: String,
    pub entry_offset: u64,
    pub stubs_synthesized: usize,
    pub got_slots_emitted: usize,
    pub chained_binds_count: usize,
    pub chained_rebases_count: usize,
    pub dylibs_linked: Vec<String>,
    pub prelink_ms: f64,
    pub final_layout_and_fixup_ms: f64,
    pub total_elapsed_ms: f64,
    pub output_path: String,
}

#[inline]
fn align_up(v: usize, a: usize) -> usize {
    if a <= 1 {
        v
    } else {
        (v + a - 1) & !(a - 1)
    }
}

#[inline]
fn align_up_u64(v: u64, a: u64) -> u64 {
    if a <= 1 {
        v
    } else {
        (v + a - 1) & !(a - 1)
    }
}

#[inline]
fn pad_fixed16(s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    let b = s.as_bytes();
    let n = b.len().min(16);
    out[..n].copy_from_slice(&b[..n]);
    out
}

#[inline]
fn trim_fixed16(b: &[u8]) -> String {
    let end = b.iter().position(|&x| x == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

#[inline]
fn rd_u16(b: &[u8], off: usize) -> Result<u16, String> {
    let s = b
        .get(off..off + 2)
        .ok_or_else(|| format!("Truncated u16 at 0x{off:x}"))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn rd_u32(b: &[u8], off: usize) -> Result<u32, String> {
    let s = b
        .get(off..off + 4)
        .ok_or_else(|| format!("Truncated u32 at 0x{off:x}"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn rd_u64(b: &[u8], off: usize) -> Result<u64, String> {
    let s = b
        .get(off..off + 8)
        .ok_or_else(|| format!("Truncated u64 at 0x{off:x}"))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn push_uleb128(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn parse_platform_minos(platform: &str, minos: &str) -> (u32, u32) {
    let pid = match platform.trim().to_ascii_lowercase().as_str() {
        "ios" | "iphoneos" => 2,
        "tvos" | "appletvos" => 3,
        "watchos" => 4,
        "ios-simulator" | "iphonesimulator" => 7,
        "visionos" | "xros" => 11,
        _ => 1, // PLATFORM_MACOS
    };
    let mut parts = minos.trim().split('.');
    let maj: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(15);
    let min: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let pat: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (pid, ((maj & 0xFFFF) << 16) | ((min & 0xFF) << 8) | (pat & 0xFF))
}

fn encode_adrp(rd: u32, pc_vm: u64, target_vm: u64) -> Result<u32, String> {
    let pc_page = (pc_vm & !0xFFF) as i64;
    let tgt_page = (target_vm & !0xFFF) as i64;
    let page_delta = (tgt_page - pc_page) >> 12;
    if !(-(1 << 20)..(1 << 20)).contains(&page_delta) {
        return Err(format!("ADRP page delta out of +-4GB range: {page_delta}"));
    }
    let imm21 = (page_delta as u32) & 0x1F_FFFF;
    let immlo = imm21 & 0x3;
    let immhi = (imm21 >> 2) & 0x7_FFFF;
    Ok(0x9000_0000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F))
}

fn patch_pageoff12(orig_insn: u32, pageoff: u64) -> Result<u32, String> {
    let off = (pageoff & 0xFFF) as u32;
    // ADD immediate: `(orig_insn & 0x1F80_0000) == 0x1100_0000`
    if (orig_insn & 0x1F80_0000) == 0x1100_0000 {
        return Ok((orig_insn & !(0xFFF << 10)) | (off << 10));
    }
    // Load/Store unsigned immediate (`size` in bits 30..31; or 128-bit FP when V=1 & size=0 & opc>=2)
    if (orig_insn & 0x3B00_0000) == 0x3900_0000 {
        let size_bits = (orig_insn >> 30) & 0x3;
        let is_vec = ((orig_insn >> 26) & 1) == 1;
        let opc = (orig_insn >> 22) & 0x3;
        let shift = if is_vec && size_bits == 0 && (opc & 2) != 0 {
            4
        } else {
            size_bits
        };
        if (off & ((1 << shift) - 1)) != 0 {
            return Err(format!(
                "Unaligned ARM64_RELOC_PAGEOFF12 offset 0x{off:x} for shift={shift} insn=0x{orig_insn:08x}"
            ));
        }
        let scaled = (off >> shift) & 0xFFF;
        return Ok((orig_insn & !(0xFFF << 10)) | (scaled << 10));
    }
    Err(format!(
        "Unsupported instruction 0x{orig_insn:08x} for ARM64_RELOC_PAGEOFF12 routed to ld64.lld"
    ))
}

fn resolve_dylib_install_name_for_symbol(sym: &str, requested_libs: &[String]) -> String {
    if sym.starts_with("_OBJC_") || sym.starts_with("_objc_") {
        return "/usr/lib/libobjc.A.dylib".to_string();
    }
    if sym.starts_with("_CF") || sym.starts_with("_kCF") {
        return "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"
            .to_string();
    }
    if sym.starts_with("_CG") {
        return "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics"
            .to_string();
    }
    if sym.starts_with("_NS") {
        return "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation".to_string();
    }
    if matches!(
        sym,
        "_deflate"
            | "_deflateInit_"
            | "_deflateInit2_"
            | "_deflateEnd"
            | "_inflate"
            | "_inflateInit_"
            | "_inflateInit2_"
            | "_inflateEnd"
            | "_compress"
            | "_compress2"
            | "_uncompress"
            | "_crc32"
            | "_adler32"
            | "_gzopen"
            | "_gzread"
            | "_gzwrite"
            | "_gzclose"
    ) && requested_libs.iter().any(|l| l == "-lz" || l == "z")
    {
        return "/usr/lib/libz.1.dylib".to_string();
    }
    "/usr/lib/libSystem.B.dylib".to_string()
}

fn build_exports_trie_main(main_sym: &str, main_vm_off: u64) -> Vec<u8> {
    // Minimal 2-export Apple ULEB128 prefix trie exporting `__mh_execute_header` (offset 0) and `main_sym` (`main_vm_off`).
    // Because both start with `_`, root node branches on `"_"` to child node 1, which branches on
    // `"_mh_execute_header"` -> terminal0 and `main_sym[1..]` -> terminal1!
    let suffix_hdr = b"_mh_execute_header";
    let suffix_main = main_sym.strip_prefix('_').unwrap_or(main_sym).as_bytes();

    // Build leaf nodes first so their exact sizes are known:
    let mut leaf_hdr = Vec::new();
    let mut term_hdr = Vec::new();
    push_uleb128(&mut term_hdr, 0); // flags = EXPORT_SYMBOL_FLAGS_KIND_REGULAR
    push_uleb128(&mut term_hdr, 0); // image offset = 0 (`__mh_execute_header`)
    push_uleb128(&mut leaf_hdr, term_hdr.len() as u64);
    leaf_hdr.extend_from_slice(&term_hdr);
    leaf_hdr.push(0); // 0 children

    let mut leaf_main = Vec::new();
    let mut term_main = Vec::new();
    push_uleb128(&mut term_main, 0);
    push_uleb128(&mut term_main, main_vm_off);
    push_uleb128(&mut leaf_main, term_main.len() as u64);
    leaf_main.extend_from_slice(&term_main);
    leaf_main.push(0);

    // Fixed-point offset resolution (converges in 2 iterations)
    let mut off_node1 = 4usize;
    let mut off_leaf_hdr = 32usize;
    let mut off_leaf_main = 40usize;
    let mut trie = Vec::new();
    for _ in 0..4 {
        trie.clear();
        // Root node (offset 0): terminal_size = 0, 1 child edge `"_"` -> off_node1
        trie.push(0);
        trie.push(1);
        trie.push(b'_');
        trie.push(0);
        push_uleb128(&mut trie, off_node1 as u64);
        let new_n1 = trie.len();

        // Node 1: terminal_size = 0, 2 child edges
        trie.push(0);
        trie.push(2);
        trie.extend_from_slice(suffix_hdr);
        trie.push(0);
        push_uleb128(&mut trie, off_leaf_hdr as u64);
        trie.extend_from_slice(suffix_main);
        trie.push(0);
        push_uleb128(&mut trie, off_leaf_main as u64);
        let new_lh = trie.len();
        trie.extend_from_slice(&leaf_hdr);
        let new_lm = trie.len();
        trie.extend_from_slice(&leaf_main);

        if new_n1 == off_node1 && new_lh == off_leaf_hdr && new_lm == off_leaf_main {
            break;
        }
        off_node1 = new_n1;
        off_leaf_hdr = new_lh;
        off_leaf_main = new_lm;
    }
    while trie.len() % 8 != 0 {
        trie.push(0);
    }
    trie
}

/// Multi-symbol ULEB128 Radix Prefix Export Trie (`LC_DYLD_EXPORTS_TRIE` & `LC_DYLD_INFO_ONLY.export_off`).
/// Encodes every exported symbol `(name, image_rel_offset)` into a compact Darwin radix tree.
fn build_exports_trie_multi(exports: &[(String, u64)]) -> Vec<u8> {
    if exports.is_empty() {
        return vec![0u8; 8];
    }
    #[derive(Default)]
    struct CharTrie {
        terminal: Option<u64>,
        edges: BTreeMap<u8, usize>,
    }
    let mut cnodes = vec![CharTrie::default()];
    let mut sorted: Vec<(&str, u64)> = exports.iter().map(|(s, v)| (s.as_str(), *v)).collect();
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    sorted.dedup_by(|a, b| a.0 == b.0);

    for (name, val) in sorted {
        let mut cur = 0usize;
        for &b in name.as_bytes() {
            let nxt = if let Some(&id) = cnodes[cur].edges.get(&b) {
                id
            } else {
                let id = cnodes.len();
                cnodes.push(CharTrie::default());
                cnodes[cur].edges.insert(b, id);
                id
            };
            cur = nxt;
        }
        cnodes[cur].terminal = Some(val);
    }

    struct RadixNode {
        terminal: Option<u64>,
        children: Vec<(Vec<u8>, usize)>,
    }
    fn compress_char_trie(cnodes: &[CharTrie], cid: usize, out: &mut Vec<RadixNode>) -> usize {
        let rid = out.len();
        out.push(RadixNode {
            terminal: cnodes[cid].terminal,
            children: Vec::new(),
        });
        let mut kids = Vec::with_capacity(cnodes[cid].edges.len());
        for (&first_b, &next_cid) in &cnodes[cid].edges {
            let mut label = vec![first_b];
            let mut walk = next_cid;
            while cnodes[walk].terminal.is_none() && cnodes[walk].edges.len() == 1 {
                let (&nb, &nnext) = cnodes[walk].edges.iter().next().unwrap();
                label.push(nb);
                walk = nnext;
            }
            let child_rid = compress_char_trie(cnodes, walk, out);
            kids.push((label, child_rid));
        }
        out[rid].children = kids;
        rid
    }

    let mut rnodes = Vec::new();
    compress_char_trie(&cnodes, 0, &mut rnodes);

    let mut offsets = vec![0usize; rnodes.len()];
    let mut blob = Vec::new();
    for _ in 0..8 {
        blob.clear();
        let mut new_offsets = vec![0usize; rnodes.len()];
        for (idx, rn) in rnodes.iter().enumerate() {
            new_offsets[idx] = blob.len();
            if let Some(off_val) = rn.terminal {
                let mut term = Vec::with_capacity(10);
                term.push(0x00); // EXPORT_SYMBOL_FLAGS_KIND_REGULAR
                push_uleb128(&mut term, off_val);
                push_uleb128(&mut blob, term.len() as u64);
                blob.extend_from_slice(&term);
            } else {
                blob.push(0x00);
            }
            blob.push(rn.children.len() as u8);
            for (edge_bytes, target_rid) in &rn.children {
                blob.extend_from_slice(edge_bytes);
                blob.push(0x00);
                push_uleb128(&mut blob, offsets[*target_rid] as u64);
            }
        }
        if new_offsets == offsets {
            break;
        }
        offsets = new_offsets;
    }
    while blob.len() % 8 != 0 {
        blob.push(0);
    }
    blob
}

/// Synthesizes legacy `dyld2 / dyld3` `LC_DYLD_INFO_ONLY` (`0x8000_0022`) rebase & bind bytecode streams.
#[allow(clippy::too_many_arguments)]
fn encode_legacy_dyld_info_opcodes(
    dc_seg_idx: u8,
    data_seg_idx: u8,
    got_fixups: &BTreeMap<usize, ChainedFixupEntry>,
    data_fixups: &BTreeMap<usize, ChainedFixupEntry>,
    imports_table: &[(u8, String)],
) -> (Vec<u8>, Vec<u8>) {
    let mut rebase_ops = Vec::new();
    let has_rebases = got_fixups
        .values()
        .chain(data_fixups.values())
        .any(|e| matches!(e, ChainedFixupEntry::Rebase { .. }));
    if has_rebases {
        rebase_ops.push(0x11); // REBASE_OPCODE_SET_TYPE_IMM | REBASE_TYPE_POINTER (1)
        for (seg_idx, map) in [(dc_seg_idx, got_fixups), (data_seg_idx, data_fixups)] {
            for (&off, entry) in map {
                if matches!(entry, ChainedFixupEntry::Rebase { .. }) {
                    rebase_ops.push(0x20 | (seg_idx & 0x0F)); // SET_SEGMENT_AND_OFFSET_ULEB
                    push_uleb128(&mut rebase_ops, off as u64);
                    rebase_ops.push(0x51); // DO_REBASE_IMM_TIMES | 1
                }
            }
        }
        rebase_ops.push(0x00); // REBASE_OPCODE_DONE
        while rebase_ops.len() % 8 != 0 {
            rebase_ops.push(0x00);
        }
    }

    let mut bind_ops = Vec::new();
    let has_binds = got_fixups
        .values()
        .chain(data_fixups.values())
        .any(|e| matches!(e, ChainedFixupEntry::Bind { .. }));
    if has_binds {
        bind_ops.push(0x51); // BIND_OPCODE_SET_TYPE_IMM | BIND_TYPE_POINTER (1)
        for (seg_idx, map) in [(dc_seg_idx, got_fixups), (data_seg_idx, data_fixups)] {
            for (&off, entry) in map {
                if let ChainedFixupEntry::Bind { ordinal } = entry {
                    if let Some((lib_ord, sym_name)) = imports_table.get(*ordinal as usize) {
                        bind_ops.push(0x20); // BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB
                        push_uleb128(&mut bind_ops, *lib_ord as u64);
                        bind_ops.push(0x40); // BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM
                        bind_ops.extend_from_slice(sym_name.as_bytes());
                        bind_ops.push(0x00);
                        bind_ops.push(0x70 | (seg_idx & 0x0F)); // BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB
                        push_uleb128(&mut bind_ops, off as u64);
                        bind_ops.push(0x90); // BIND_OPCODE_DO_BIND
                    }
                }
            }
        }
        bind_ops.push(0x00); // BIND_OPCODE_DONE
        while bind_ops.len() % 8 != 0 {
            bind_ops.push(0x00);
        }
    }
    (rebase_ops, bind_ops)
}


#[derive(Debug, Clone)]
struct ParsedObjSec {
    segname: String,
    sectname: String,
    addr: u64,
    size: u64,
    align_pow2: u32,
    flags: u32,
    data: Vec<u8>,
    relocs: Vec<(u32, u32, bool, u32, bool, u32, i64)>, // (r_addr, sym_or_sect, pcrel, len_pow2, extern, rtype, paired_addend)
}

#[derive(Debug, Clone)]
struct ParsedObjSym {
    name: String,
    n_type: u8,
    n_sect: u8,
    #[allow(dead_code)]
    n_desc: u16,
    n_value: u64,
}

fn parse_merged_mh_object(obj: &[u8]) -> Result<(u32, Vec<ParsedObjSec>, Vec<ParsedObjSym>), String> {
    if obj.len() < 32 || rd_u32(obj, 0)? != MH_MAGIC_64 {
        return Err("Invalid 64-bit Mach-O object header in direct linker".to_string());
    }
    let cputype = rd_u32(obj, 4)?;
    if cputype != CPU_TYPE_ARM64 && cputype != CPU_TYPE_X86_64 {
        return Err(format!("Unsupported CPU architecture 0x{cputype:08X} in direct linker"));
    }
    let is_x86_64 = cputype == CPU_TYPE_X86_64;
    let ncmds = rd_u32(obj, 16)? as usize;
    let mut pos = 32usize;
    let mut secs = Vec::new();
    let mut symoff = 0usize;
    let mut nsyms = 0usize;
    let mut stroff = 0usize;
    let mut strsize = 0usize;

    for _ in 0..ncmds {
        let cmd = rd_u32(obj, pos)?;
        let cmdsize = rd_u32(obj, pos + 4)? as usize;
        if cmd == LC_SEGMENT_64 {
            let nsects = rd_u32(obj, pos + 64)? as usize;
            let mut sp = pos + 72;
            for _ in 0..nsects {
                let sectname = trim_fixed16(&obj[sp..sp + 16]);
                let segname = trim_fixed16(&obj[sp + 16..sp + 32]);
                let addr = rd_u64(obj, sp + 32)?;
                let size = rd_u64(obj, sp + 40)?;
                let offset = rd_u32(obj, sp + 48)? as usize;
                let align_pow2 = rd_u32(obj, sp + 52)?;
                let reloff = rd_u32(obj, sp + 56)? as usize;
                let nreloc = rd_u32(obj, sp + 60)? as usize;
                let flags = rd_u32(obj, sp + 64)?;
                let sec_type = flags & 0xFF;

                // Reject ObjC metadata sections so ObjC classes cleanly Fail-Open to ld64.lld;
                // for plain C11 / Lean 4 / `panic=abort` `#![no_std]` Rust `.o` files without C++ EH
                // personality, safely drop `__eh_frame` / `__compact_unwind` while keeping section ordinal slots!
                if segname.starts_with("__OBJC") || sectname.starts_with("__objc_") {
                    if sectname != "__objc_imageinfo" {
                        return Err(format!(
                            "Section {segname},{sectname} requires ld64 runtime metadata synthesis"
                        ));
                    }
                }
                if sectname == "__eh_frame" || sectname == "__compact_unwind" {
                    secs.push(ParsedObjSec {
                        segname,
                        sectname,
                        addr,
                        size: 0,
                        align_pow2,
                        flags,
                        data: Vec::new(),
                        relocs: Vec::new(),
                    });
                    sp += 80;
                    continue;
                }

                let data = if sec_type == S_ZEROFILL || size == 0 {
                    Vec::new()
                } else {
                    obj.get(offset..offset + (size as usize))
                        .ok_or_else(|| format!("Truncated section {segname},{sectname}"))?
                        .to_vec()
                };

                let mut relocs = Vec::with_capacity(nreloc);
                let mut pending_addend: i64 = 0;
                for ri in 0..nreloc {
                    let ro = reloff + ri * 8;
                    let r_addr = rd_u32(obj, ro)?;
                    let r_word = rd_u32(obj, ro + 4)?;
                    if (r_addr & 0x8000_0000) != 0 {
                        return Err("Scattered relocation not valid on arm64".to_string());
                    }
                    let r_sym = r_word & 0x00FF_FFFF;
                    let r_pcrel = ((r_word >> 24) & 1) != 0;
                    let r_len = (r_word >> 25) & 3;
                    let r_ext = ((r_word >> 27) & 1) != 0;
                    let r_type = (r_word >> 28) & 0xF;
                    if !is_x86_64 && r_type == ARM64_RELOC_ADDEND {
                        // 24-bit signed two's complement addend paired with next relocation!
                        let s24 = ((r_sym << 8) as i32) >> 8;
                        pending_addend = s24 as i64;
                        continue;
                    }
                    relocs.push((r_addr, r_sym, r_pcrel, r_len, r_ext, r_type, pending_addend));
                    pending_addend = 0;
                }

                secs.push(ParsedObjSec {
                    segname,
                    sectname,
                    addr,
                    size,
                    align_pow2,
                    flags,
                    data,
                    relocs,
                });
                sp += 80;
            }
        } else if cmd == LC_SYMTAB {
            symoff = rd_u32(obj, pos + 8)? as usize;
            nsyms = rd_u32(obj, pos + 12)? as usize;
            stroff = rd_u32(obj, pos + 16)? as usize;
            strsize = rd_u32(obj, pos + 20)? as usize;
        }
        pos += cmdsize;
    }

    let strtab = obj
        .get(stroff..stroff + strsize)
        .ok_or_else(|| "Truncated string table in merged object".to_string())?;
    let mut syms = Vec::with_capacity(nsyms);
    for si in 0..nsyms {
        let so = symoff + si * 16;
        let strx = rd_u32(obj, so)? as usize;
        let n_type = obj[so + 4];
        let n_sect = obj[so + 5];
        let n_desc = rd_u16(obj, so + 6)?;
        let n_value = rd_u64(obj, so + 8)?;
        let name = if strx < strtab.len() {
            let tail = &strtab[strx..];
            let end = tail.iter().position(|&c| c == 0).unwrap_or(tail.len());
            String::from_utf8_lossy(&tail[..end]).into_owned()
        } else {
            String::new()
        };
        syms.push(ParsedObjSym {
            name,
            n_type,
            n_sect,
            n_desc,
            n_value,
        });
    }
    // Safety fence: if C++ exception unwinding personality is referenced, Fail-Open to ld64.lld
    if syms
        .iter()
        .any(|s| s.name.contains("gxx_personality") || s.name.contains("rust_eh_personality"))
    {
        return Err("C++/Rust unwinding personality requires ld64.lld __unwind_info synthesis".to_string());
    }
    Ok((cputype, secs, syms))
}

#[derive(Debug, Clone, Copy)]
enum ChainedFixupEntry {
    Bind { ordinal: u32 },
    Rebase { target_vm: u64, high8: u8 },
}

fn encode_chained_fixups_in_segment(
    seg_buf: &mut [u8],
    seg_vm_off: u64,
    page_size: usize,
    fixups_by_off: &BTreeMap<usize, ChainedFixupEntry>,
) -> Result<Vec<u8>, String> {
    let page_count = seg_buf.len().max(page_size).div_ceil(page_size);
    let mut page_starts = vec![DYLD_CHAINED_PTR_START_NONE; page_count];

    let mut per_page: Vec<Vec<(usize, ChainedFixupEntry)>> = vec![Vec::new(); page_count];
    for (&off, &entry) in fixups_by_off {
        if off + 8 > seg_buf.len() || (off & 3) != 0 {
            return Err(format!("Invalid 4B-aligned fixup offset 0x{off:x}"));
        }
        per_page[off / page_size].push((off, entry));
    }

    for (pi, items) in per_page.iter().enumerate() {
        if items.is_empty() {
            continue;
        }
        page_starts[pi] = (items[0].0 % page_size) as u16;
        for idx in 0..items.len() {
            let (off, entry) = items[idx];
            let next_stride = if idx + 1 < items.len() {
                let byte_delta = items[idx + 1].0 - off;
                let s4 = byte_delta / 4;
                if s4 > 0xFFF {
                    return Err(format!("Chained fixup delta {s4} exceeds 12-bit stride"));
                }
                s4 as u64
            } else {
                0u64
            };
            let word: u64 = match entry {
                ChainedFixupEntry::Bind { ordinal } => {
                    (1u64 << 63) | ((next_stride & 0xFFF) << 51) | ((ordinal as u64) & 0x00FF_FFFF)
                }
                ChainedFixupEntry::Rebase { target_vm, high8 } => {
                    ((next_stride & 0xFFF) << 51)
                        | (((high8 as u64) & 0xFF) << 36)
                        | (target_vm & 0x000F_FFFF_FFFF)
                }
            };
            seg_buf[off..off + 8].copy_from_slice(&word.to_le_bytes());
        }
    }

    let raw_sz = 22 + page_count * 2;
    let aligned_sz = align_up(raw_sz, 8);
    let mut out = Vec::with_capacity(aligned_sz);
    out.extend_from_slice(&(aligned_sz as u32).to_le_bytes());
    out.extend_from_slice(&(page_size as u16).to_le_bytes());
    out.extend_from_slice(&DYLD_CHAINED_PTR_64.to_le_bytes());
    out.extend_from_slice(&seg_vm_off.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // max_valid_pointer = 0 on 64-bit
    out.extend_from_slice(&(page_count as u16).to_le_bytes());
    for ps in page_starts {
        out.extend_from_slice(&ps.to_le_bytes());
    }
    while out.len() < aligned_sz {
        out.push(0);
    }
    Ok(out)
}

/// Pure in-memory GPU direct link: `Vec<(&str, &[u8])>` (`MH_OBJECT` / `.a` slices) -> unsigned `MH_EXECUTE` bytes!
pub fn link_macho_executable_in_memory(
    named_objects: &[(&str, &[u8])],
    platform: &str,
    deployment_target: &str,
    requested_libs: &[String],
    entry_sym_opt: Option<&str>,
    pref: GpuBackendPref,
) -> Result<(Vec<u8>, GpuDirectLinkReport), String> {
    link_macho_image_in_memory(
        named_objects,
        platform,
        deployment_target,
        requested_libs,
        entry_sym_opt,
        pref,
        &DirectLinkExtraOptions::default(),
    )
}

/// Pure in-memory GPU direct link supporting `MH_EXECUTE`, `MH_DYLIB` (`.dylib`/`.framework`), and `MH_BUNDLE` (`.clap`/`.vst3`/plugin),
/// across both `dyld4` (`LC_DYLD_CHAINED_FIXUPS`) and legacy `dyld2/dyld3` (`LC_DYLD_INFO_ONLY`).
pub fn link_macho_image_in_memory(
    named_objects: &[(&str, &[u8])],
    platform: &str,
    deployment_target: &str,
    requested_libs: &[String],
    entry_sym_opt: Option<&str>,
    pref: GpuBackendPref,
    extra: &DirectLinkExtraOptions,
) -> Result<(Vec<u8>, GpuDirectLinkReport), String> {
    let t0 = Instant::now();
    if named_objects.is_empty() {
        return Err("gpu-direct-link requires at least 1 input object".to_string());
    }

    // Step 1: Coalesce all input `.o` / `.a` buffers into 1 unified `MH_OBJECT` in memory using `gpu_macho_reloc_remap`!
    let (merged_obj, pre_rep): (Vec<u8>, GpuPrelinkReport) = if named_objects.len() == 1
        && named_objects[0].1.len() >= 32
        && rd_u32(named_objects[0].1, 0).unwrap_or(0) == MH_MAGIC_64
    {
        (
            named_objects[0].1.to_vec(),
            GpuPrelinkReport {
                ok: true,
                gpu_backend_used: if matches!(pref, GpuBackendPref::Auto | GpuBackendPref::Cpu) {
                    "cpu-simd".to_string()
                } else {
                    crate::gpu_runtime::GpuEngine::global()
                        .select_backend_tag(pref)
                        .to_string()
                },
                input_files_count: 1,
                object_members_merged: 1,
                input_total_bytes: named_objects[0].1.len(),
                output_bytes: named_objects[0].1.len(),
                merged_sections_count: 0,
                total_relocations_remapped: 0,
                cstring_bytes_before: 0,
                cstring_bytes_after: 0,
                cstring_bytes_saved: 0,
                local_symbols_count: 0,
                extdef_symbols_count: 0,
                undef_symbols_count: 0,
                common_symbols_coalesced: 0,
                weak_defs_coalesced: 0,
                parse_ms: 0.0,
                dedup_and_layout_ms: 0.0,
                gpu_reloc_ms: 0.0,
                assemble_ms: 0.0,
                total_elapsed_ms: 0.0,
                output_path: "<in-memory>".to_string(),
            },
        )
    } else {
        run_gpu_prelink_in_memory(named_objects, pref)?
    };
    let prelink_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t_lay = Instant::now();
    let (cputype, obj_secs, obj_syms) = parse_merged_mh_object(&merged_obj)?;
    let is_x86_64 = cputype == CPU_TYPE_X86_64;
    let page_size = if is_x86_64 { PAGE_SIZE_4K } else { PAGE_SIZE_16K };
    let stub_entry_size: usize = if is_x86_64 { 6 } else { 12 };

    // Partition sections into `__TEXT` (code, cstring, const) vs `__DATA` (data, bss/common)
    let mut text_sec_idx: Option<usize> = None;
    let mut cstring_sec_idx: Option<usize> = None;
    let mut const_sec_indices: Vec<usize> = Vec::new();
    let mut data_sec_indices: Vec<usize> = Vec::new();
    let mut bss_sec_indices: Vec<usize> = Vec::new();

    for (si, s) in obj_secs.iter().enumerate() {
        if s.sectname == "__objc_imageinfo"
            || s.sectname == "__eh_frame"
            || s.sectname == "__compact_unwind"
        {
            continue;
        }
        let stype = s.flags & 0xFF;
        if s.segname == "__TEXT" && s.sectname == "__text" {
            text_sec_idx = Some(si);
        } else if s.segname == "__TEXT" && (s.sectname == "__cstring" || stype == S_CSTRING_LITERALS)
        {
            if cstring_sec_idx.is_none() {
                cstring_sec_idx = Some(si);
            } else {
                const_sec_indices.push(si);
            }
        } else if s.segname == "__TEXT" || (s.segname == "__DATA_CONST" && s.relocs.is_empty()) {
            const_sec_indices.push(si);
        } else if stype == S_ZEROFILL {
            bss_sec_indices.push(si);
        } else {
            data_sec_indices.push(si);
        }
    }

    let text_si = text_sec_idx.ok_or_else(|| "Merged object contains no __TEXT,__text section".to_string())?;

    // Discover all external undefined symbols referenced by relocations + GOT/Stub needs
    let mut need_stub_for_sym: HashMap<usize, usize> = HashMap::new(); // sym_idx -> stub_idx
    let mut stub_sym_order: Vec<usize> = Vec::new();
    let mut need_got_for_sym: HashMap<usize, usize> = HashMap::new(); // sym_idx -> got_slot_idx
    let mut got_sym_order: Vec<usize> = Vec::new();

    let ensure_got = |sidx: usize,
                      map: &mut HashMap<usize, usize>,
                      order: &mut Vec<usize>|
     -> usize {
        if let Some(&g) = map.get(&sidx) {
            g
        } else {
            let g = order.len();
            order.push(sidx);
            map.insert(sidx, g);
            g
        }
    };

    for s in &obj_secs {
        for &(_r_addr, r_sym, _pcrel, _r_len, r_ext, r_type, _add) in &s.relocs {
            if is_x86_64 {
                match r_type {
                    X86_64_RELOC_BRANCH => {
                        if !r_ext {
                            continue;
                        }
                        let sym = obj_syms
                            .get(r_sym as usize)
                            .ok_or_else(|| format!("Invalid symbol index {r_sym}"))?;
                        if (sym.n_type & 0x0E) == 0 {
                            ensure_got(r_sym as usize, &mut need_got_for_sym, &mut got_sym_order);
                            if let std::collections::hash_map::Entry::Vacant(e) =
                                need_stub_for_sym.entry(r_sym as usize)
                            {
                                let st_i = stub_sym_order.len();
                                stub_sym_order.push(r_sym as usize);
                                e.insert(st_i);
                            }
                        }
                    }
                    X86_64_RELOC_GOT_LOAD | X86_64_RELOC_GOT => {
                        if !r_ext {
                            return Err("Non-extern x86_64 GOT relocation routed to ld64.lld".to_string());
                        }
                        ensure_got(r_sym as usize, &mut need_got_for_sym, &mut got_sym_order);
                    }
                    X86_64_RELOC_SIGNED
                    | X86_64_RELOC_SIGNED_1
                    | X86_64_RELOC_SIGNED_2
                    | X86_64_RELOC_SIGNED_4 => {
                        if r_ext {
                            let sym = obj_syms
                                .get(r_sym as usize)
                                .ok_or_else(|| format!("Invalid symbol index {r_sym}"))?;
                            if (sym.n_type & 0x0E) == 0 {
                                return Err(format!(
                                    "Direct non-GOT x86_64 SIGNED reference to external `{}` routed to ld64.lld",
                                    sym.name
                                ));
                            }
                        }
                    }
                    X86_64_RELOC_UNSIGNED => {}
                    other => {
                        return Err(format!(
                            "Unhandled x86_64 relocation type {other} routed to ld64.lld"
                        ));
                    }
                }
            } else {
                match r_type {
                    ARM64_RELOC_BRANCH26 => {
                        if !r_ext {
                            continue;
                        }
                        let sym = obj_syms
                            .get(r_sym as usize)
                            .ok_or_else(|| format!("Invalid symbol index {r_sym}"))?;
                        if (sym.n_type & 0x0E) == 0 {
                            ensure_got(r_sym as usize, &mut need_got_for_sym, &mut got_sym_order);
                            if let std::collections::hash_map::Entry::Vacant(e) =
                                need_stub_for_sym.entry(r_sym as usize)
                            {
                                let st_i = stub_sym_order.len();
                                stub_sym_order.push(r_sym as usize);
                                e.insert(st_i);
                            }
                        }
                    }
                    ARM64_RELOC_GOT_LOAD_PAGE21 | ARM64_RELOC_GOT_LOAD_PAGEOFF12 => {
                        if !r_ext {
                            return Err("Non-extern GOT_LOAD relocation routed to ld64.lld".to_string());
                        }
                        ensure_got(r_sym as usize, &mut need_got_for_sym, &mut got_sym_order);
                    }
                    ARM64_RELOC_PAGE21 | ARM64_RELOC_PAGEOFF12 => {
                        if r_ext {
                            let sym = obj_syms
                                .get(r_sym as usize)
                                .ok_or_else(|| format!("Invalid symbol index {r_sym}"))?;
                            if (sym.n_type & 0x0E) == 0 {
                                return Err(format!(
                                    "Direct non-GOT PAGE21/PAGEOFF12 reference to external `{}` routed to ld64.lld",
                                    sym.name
                                ));
                            }
                        }
                    }
                    ARM64_RELOC_UNSIGNED => {}
                    other => {
                        return Err(format!(
                            "Unhandled arm64 relocation type {other} routed to ld64.lld"
                        ));
                    }
                }
            }
        }
    }

    // Collect all undefined external imports (both GOT/Stub and `__data` pointer binds)
    let mut dylib_list: Vec<String> = vec!["/usr/lib/libSystem.B.dylib".to_string()];
    let mut dylib_ord_map: HashMap<String, u8> = HashMap::new();
    dylib_ord_map.insert("/usr/lib/libSystem.B.dylib".to_string(), 1);

    let mut import_ord_by_sym: HashMap<usize, u32> = HashMap::new();
    let mut imports_table: Vec<(u8, String)> = Vec::new(); // (lib_ordinal, sym_name)

    let mut register_import = |sidx: usize| {
        if import_ord_by_sym.contains_key(&sidx) {
            return;
        }
        let sname = obj_syms[sidx].name.clone();
        let dylib = resolve_dylib_install_name_for_symbol(&sname, requested_libs);
        let lib_ord = if let Some(&o) = dylib_ord_map.get(&dylib) {
            o
        } else {
            let o = (dylib_list.len() + 1) as u8;
            dylib_list.push(dylib.clone());
            dylib_ord_map.insert(dylib, o);
            o
        };
        let imp_idx = imports_table.len() as u32;
        imports_table.push((lib_ord, sname));
        import_ord_by_sym.insert(sidx, imp_idx);
    };

    for &sidx in &got_sym_order {
        if (obj_syms[sidx].n_type & 0x0E) == 0 {
            register_import(sidx);
        }
    }
    for s in &obj_secs {
        for &(_ra, r_sym, _pc, _rl, r_ext, r_type, _add) in &s.relocs {
            if r_type == ARM64_RELOC_UNSIGNED && r_ext && (obj_syms[r_sym as usize].n_type & 0x0E) == 0 {
                register_import(r_sym as usize);
            }
        }
    }

    let out_kind = extra.output_kind.unwrap_or(MachoOutputKind::Executable);
    let is_executable = out_kind == MachoOutputKind::Executable;
    let image_vm_base: u64 = if is_executable { TEXT_VM_BASE } else { 0 };
    let dyld_fmt = DyldFixupFormat::resolve(&extra.dyld_format, platform, deployment_target);

    // Reserve generous `0x1000` (4 KB) header + headerpad at start of `__TEXT` so `codesign` never shifts offsets!
    let text_header_reserve = 0x1000usize;
    let mut cur_text_off = text_header_reserve;

    // Map input section index -> final `(vmaddr, file_off_within_seg, out_sect_1based)`
    let mut in_sec_final_vm: Vec<u64> = vec![0; obj_secs.len()];

    // 1. `__TEXT,__text`
    let text_align = 1usize << obj_secs[text_si].align_pow2.clamp(2, 12);
    cur_text_off = align_up(cur_text_off, text_align);
    let out_text_off = cur_text_off;
    let mut out_text_bytes = obj_secs[text_si].data.clone();
    in_sec_final_vm[text_si] = image_vm_base + (out_text_off as u64);
    cur_text_off += out_text_bytes.len();

    // 2. `__TEXT,__stubs` (12 bytes per stub on arm64; 6 bytes `FF 25 disp32` on x86_64)
    cur_text_off = align_up(cur_text_off, if is_x86_64 { 2 } else { 4 });
    let out_stubs_off = cur_text_off;
    let out_stubs_len = stub_sym_order.len() * stub_entry_size;
    let out_stubs_vm = image_vm_base + (out_stubs_off as u64);
    cur_text_off += out_stubs_len;

    // 3. `__TEXT,__cstring`
    let out_cstr_off = cur_text_off;
    let out_cstr_bytes = if let Some(csi) = cstring_sec_idx {
        in_sec_final_vm[csi] = image_vm_base + (out_cstr_off as u64);
        obj_secs[csi].data.clone()
    } else {
        Vec::new()
    };
    cur_text_off += out_cstr_bytes.len();

    // 4. `__TEXT,__const` (coalesced read-only & SIMD __literal16/__literal32 sections)
    let max_const_align = const_sec_indices
        .iter()
        .map(|&ci| 1usize << obj_secs[ci].align_pow2.min(12))
        .max()
        .unwrap_or(16)
        .max(16);
    cur_text_off = align_up(cur_text_off, max_const_align);
    let out_const_off = cur_text_off;
    let mut out_const_bytes: Vec<u8> = Vec::new();
    for &ci in &const_sec_indices {
        let al = 1usize << obj_secs[ci].align_pow2.min(12);
        let abs_off = out_const_off + out_const_bytes.len();
        let pad = align_up(abs_off, al) - abs_off;
        out_const_bytes.resize(out_const_bytes.len() + pad, 0);
        in_sec_final_vm[ci] = image_vm_base + ((out_const_off + out_const_bytes.len()) as u64);
        out_const_bytes.extend_from_slice(&obj_secs[ci].data);
    }
    cur_text_off += out_const_bytes.len();

    let text_seg_size = align_up(cur_text_off.max(1), page_size);

    // Segment 2: `__DATA_CONST` (`__got`) — page-aligned (`16 KiB` arm64 / `4 KiB` x86_64)
    let data_const_file_off = text_seg_size;
    let data_const_vm = image_vm_base + (data_const_file_off as u64);
    let got_bytes_len = (got_sym_order.len().max(1)) * 8;
    let data_const_seg_size = align_up(got_bytes_len, page_size);
    let mut data_const_buf = vec![0u8; data_const_seg_size];

    // Segment 3: `__DATA` (`__data` + `__bss`)
    let data_file_off = data_const_file_off + data_const_seg_size;
    let data_seg_vm = image_vm_base + (data_file_off as u64);
    let mut out_data_bytes: Vec<u8> = Vec::new();
    let mut data_sub_offsets: Vec<(usize, usize)> = Vec::new(); // (in_sec_idx, off_in_out_data)
    for &di in &data_sec_indices {
        let al = 1usize << obj_secs[di].align_pow2.min(12);
        let pad = align_up(out_data_bytes.len(), al) - out_data_bytes.len();
        out_data_bytes.resize(out_data_bytes.len() + pad, 0);
        let sub_off = out_data_bytes.len();
        in_sec_final_vm[di] = data_seg_vm + (sub_off as u64);
        out_data_bytes.extend_from_slice(&obj_secs[di].data);
        data_sub_offsets.push((di, sub_off));
    }
    if out_data_bytes.is_empty() {
        out_data_bytes.resize(8, 0);
    }
    let bss_start_in_seg = align_up(out_data_bytes.len(), 8);
    let mut bss_cursor = bss_start_in_seg;
    for &bi in &bss_sec_indices {
        let al = 1usize << obj_secs[bi].align_pow2.min(12);
        bss_cursor = align_up(bss_cursor, al);
        in_sec_final_vm[bi] = data_seg_vm + (bss_cursor as u64);
        bss_cursor += obj_secs[bi].size as usize;
    }
    let out_bss_size = bss_cursor - bss_start_in_seg;
    let data_seg_filesize = align_up(out_data_bytes.len(), page_size);
    let data_seg_vmsize = align_up(data_seg_filesize.max(bss_cursor), page_size);
    let mut data_seg_buf = vec![0u8; data_seg_filesize];
    data_seg_buf[..out_data_bytes.len()].copy_from_slice(&out_data_bytes);

    // Compute final VM address of every defined symbol in `obj_syms`:
    // In `MH_OBJECT`, `sym.n_value` is `sym_addr_in_mh_object`, and section `s` had base `s.addr`.
    // Therefore `sym_offset_in_sec = sym.n_value - obj_secs[n_sect - 1].addr`!
    let mut sym_final_vm: Vec<u64> = vec![0; obj_syms.len()];
    for (si, sym) in obj_syms.iter().enumerate() {
        if (sym.n_type & 0x0E) == 0x0E && sym.n_sect >= 1 && (sym.n_sect as usize) <= obj_secs.len()
        {
            let sec_i = (sym.n_sect as usize) - 1;
            let rel_in_sec = sym.n_value.saturating_sub(obj_secs[sec_i].addr);
            sym_final_vm[si] = in_sec_final_vm[sec_i] + rel_in_sec;
        }
    }

    // Locate entrypoint (`_main` required for `MH_EXECUTE`; optional / unused for `MH_DYLIB` & `MH_BUNDLE`)
    let (wanted_entry, entry_file_offset) = if is_executable {
        let we = entry_sym_opt.unwrap_or("_main");
        let entry_sym_idx = obj_syms
            .iter()
            .position(|s| s.name == we && (s.n_type & 0x0E) == 0x0E)
            .ok_or_else(|| format!("Entry symbol `{we}` not defined in input objects"))?;
        let entry_vm = sym_final_vm[entry_sym_idx];
        (we, entry_vm - image_vm_base)
    } else {
        ("", 0u64)
    };

    // Synthesize `__TEXT,__stubs`:
    // - `arm64` (12B): `ADRP X16` + `LDR X16, [X16, #off]` + `BR X16`
    // - `x86_64` (6B): `FF 25 <disp32>` (`jmp qword ptr [rip + disp32]`)
    let mut out_stubs_bytes = Vec::with_capacity(out_stubs_len);
    for (st_i, &sidx) in stub_sym_order.iter().enumerate() {
        let stub_pc = out_stubs_vm + ((st_i * stub_entry_size) as u64);
        let got_idx = need_got_for_sym[&sidx];
        let got_slot_vm = data_const_vm + ((got_idx * 8) as u64);
        if is_x86_64 {
            let disp = (got_slot_vm as i64) - ((stub_pc + 6) as i64);
            let disp32 = i32::try_from(disp)
                .map_err(|_| format!("x86_64 stub GOT displacement overflow: {disp}"))?;
            out_stubs_bytes.extend_from_slice(&[0xFF, 0x25]);
            out_stubs_bytes.extend_from_slice(&disp32.to_le_bytes());
        } else {
            let insn0 = encode_adrp(16, stub_pc, got_slot_vm)?;
            let scaled_off = (((got_slot_vm & 0xFFF) >> 3) as u32) & 0xFFF;
            let insn1: u32 = 0xF940_0210 | (scaled_off << 10);
            let insn2 = 0xD61F_0200u32;
            out_stubs_bytes.extend_from_slice(&insn0.to_le_bytes());
            out_stubs_bytes.extend_from_slice(&insn1.to_le_bytes());
            out_stubs_bytes.extend_from_slice(&insn2.to_le_bytes());
        }
    }

    // Populate `__DATA_CONST,__got` chained fixup map
    let mut got_fixups: BTreeMap<usize, ChainedFixupEntry> = BTreeMap::new();
    let mut total_binds = 0usize;
    let mut total_rebases = 0usize;
    for (got_i, &sidx) in got_sym_order.iter().enumerate() {
        let off = got_i * 8;
        if (obj_syms[sidx].n_type & 0x0E) == 0 {
            let ord = import_ord_by_sym[&sidx];
            got_fixups.insert(off, ChainedFixupEntry::Bind { ordinal: ord });
            total_binds += 1;
        } else {
            got_fixups.insert(
                off,
                ChainedFixupEntry::Rebase {
                    target_vm: sym_final_vm[sidx],
                    high8: 0,
                },
            );
            total_rebases += 1;
        }
    }

    // Apply all `__TEXT,__text` relocations!
    for &(r_addr, r_sym, _pcrel, _r_len, r_ext, r_type, paired_addend) in &obj_secs[text_si].relocs {
        let off = r_addr as usize;
        if off + 4 > out_text_bytes.len() {
            return Err("Out-of-bounds __text relocation".to_string());
        }
        let pc_vm = in_sec_final_vm[text_si] + (off as u64);
        let orig = rd_u32(&out_text_bytes, off)?;

        if is_x86_64 {
            let inline_i32 = (orig as i32) as i64;
            let next_rip = (pc_vm + 4) as i64;
            let disp: i64 = match r_type {
                X86_64_RELOC_GOT_LOAD | X86_64_RELOC_GOT => {
                    let got_i = need_got_for_sym[&(r_sym as usize)];
                    let got_vm = data_const_vm + ((got_i * 8) as u64);
                    (got_vm as i64 + inline_i32) - next_rip
                }
                X86_64_RELOC_BRANCH
                | X86_64_RELOC_SIGNED
                | X86_64_RELOC_SIGNED_1
                | X86_64_RELOC_SIGNED_2
                | X86_64_RELOC_SIGNED_4 => {
                    if r_ext {
                        let sidx = r_sym as usize;
                        let tgt_vm = if (obj_syms[sidx].n_type & 0x0E) == 0 {
                            let st_i = *need_stub_for_sym
                                .get(&sidx)
                                .ok_or_else(|| format!("Missing x86_64 stub for `{}`", obj_syms[sidx].name))?;
                            out_stubs_vm + ((st_i * 6) as u64)
                        } else {
                            sym_final_vm[sidx]
                        };
                        (tgt_vm as i64 + inline_i32) - next_rip
                    } else {
                        let sec_1b = r_sym as usize;
                        if sec_1b == 0 || sec_1b > obj_secs.len() {
                            return Err(format!("Invalid x86_64 local relocation section {sec_1b}"));
                        }
                        let sec_i = sec_1b - 1;
                        let in_src_base = obj_secs[text_si].addr as i64;
                        let out_src_base = in_sec_final_vm[text_si] as i64;
                        let in_tgt_base = obj_secs[sec_i].addr as i64;
                        let out_tgt_base = in_sec_final_vm[sec_i] as i64;
                        inline_i32 + (out_tgt_base - in_tgt_base) - (out_src_base - in_src_base)
                    }
                }
                other => return Err(format!("Unexpected x86_64 __text reloc {other}")),
            };
            let disp32 = i32::try_from(disp)
                .map_err(|_| format!("x86_64 RIP displacement out of 32-bit range: {disp}"))?;
            out_text_bytes[off..off + 4].copy_from_slice(&disp32.to_le_bytes());
            continue;
        }

        let resolve_non_got_target = |is_ext: bool, sym_or_sec: u32, add: i64| -> Result<u64, String> {
            let base = if is_ext {
                let sidx = sym_or_sec as usize;
                if (obj_syms[sidx].n_type & 0x0E) == 0 {
                    let st_i = *need_stub_for_sym
                        .get(&sidx)
                        .ok_or_else(|| format!("Missing stub for `{}`", obj_syms[sidx].name))?;
                    out_stubs_vm + ((st_i * stub_entry_size) as u64)
                } else {
                    sym_final_vm[sidx]
                }
            } else {
                let sec_1b = sym_or_sec as usize;
                if sec_1b == 0 || sec_1b > obj_secs.len() {
                    return Err(format!("Invalid local relocation section {sec_1b}"));
                }
                let sec_i = sec_1b - 1;
                // Local (non-extern) arm64 relocations encode target VM inside `MH_OBJECT` or instruction immediate
                in_sec_final_vm[sec_i]
            };
            Ok(((base as i64) + add) as u64)
        };

        let patched = match r_type {
            ARM64_RELOC_BRANCH26 => {
                let target_vm = if r_ext {
                    resolve_non_got_target(true, r_sym, paired_addend)?
                } else {
                    // Non-extern BRANCH26 encodes signed 26-bit word offset relative to PC inside `orig`
                    let s26 = (((orig & 0x03FF_FFFF) << 6) as i32) >> 6;
                    let in_pc = obj_secs[text_si].addr + (off as u64);
                    let in_tgt = ((in_pc as i64) + ((s26 as i64) * 4) + paired_addend) as u64;
                    let sec_i = (r_sym as usize).saturating_sub(1);
                    in_sec_final_vm[sec_i] + in_tgt.saturating_sub(obj_secs[sec_i].addr)
                };
                let delta_words = ((target_vm as i64) - (pc_vm as i64)) >> 2;
                if !(-(1 << 25)..(1 << 25)).contains(&delta_words) {
                    return Err("BRANCH26 displacement exceeds +-128MB".to_string());
                }
                (orig & 0xFC00_0000) | ((delta_words as u32) & 0x03FF_FFFF)
            }
            ARM64_RELOC_PAGE21 => {
                let target_vm = if r_ext {
                    resolve_non_got_target(true, r_sym, paired_addend)?
                } else {
                    let sec_i = (r_sym as usize).saturating_sub(1);
                    // Non-extern PAGE21 in `MH_OBJECT` stores `((in_tgt_page - in_pc_page) >> 12)` in ADRP imm21!
                    let immlo = (orig >> 29) & 0x3;
                    let immhi = (orig >> 5) & 0x7_FFFF;
                    let raw21 = (immhi << 2) | immlo;
                    let s21 = ((raw21 << 11) as i32) >> 11;
                    let in_pc_page = (obj_secs[text_si].addr + (off as u64)) & !0xFFF;
                    let in_tgt_approx = ((in_pc_page as i64) + ((s21 as i64) << 12) + paired_addend) as u64;
                    in_sec_final_vm[sec_i] + in_tgt_approx.saturating_sub(obj_secs[sec_i].addr)
                };
                let rd = orig & 0x1F;
                encode_adrp(rd, pc_vm, target_vm)?
            }
            ARM64_RELOC_PAGEOFF12 => {
                let target_vm = if r_ext {
                    resolve_non_got_target(true, r_sym, paired_addend)?
                } else {
                    let sec_i = (r_sym as usize).saturating_sub(1);
                    let imm12 = (orig >> 10) & 0xFFF;
                    let shift = if (orig & 0x3B00_0000) == 0x3900_0000 {
                        (orig >> 30) & 0x3
                    } else {
                        0
                    };
                    let in_off = ((imm12 << shift) as i64 + paired_addend) as u64;
                    in_sec_final_vm[sec_i] + in_off.saturating_sub(obj_secs[sec_i].addr & 0xFFF)
                };
                patch_pageoff12(orig, target_vm)?
            }
            ARM64_RELOC_GOT_LOAD_PAGE21 => {
                let got_i = need_got_for_sym[&(r_sym as usize)];
                let got_vm = data_const_vm + ((got_i * 8) as u64);
                encode_adrp(orig & 0x1F, pc_vm, got_vm)?
            }
            ARM64_RELOC_GOT_LOAD_PAGEOFF12 => {
                let got_i = need_got_for_sym[&(r_sym as usize)];
                let got_vm = data_const_vm + ((got_i * 8) as u64);
                patch_pageoff12(orig, got_vm)?
            }
            _ => return Err(format!("Unexpected __text reloc {r_type}")),
        };
        out_text_bytes[off..off + 4].copy_from_slice(&patched.to_le_bytes());
    }

    // Apply all `__DATA,__data` pointer relocations (`ARM64_RELOC_UNSIGNED` 8-byte pointers) into `data_fixups`!
    let mut data_fixups: BTreeMap<usize, ChainedFixupEntry> = BTreeMap::new();
    for &(di, sub_off) in &data_sub_offsets {
        for &(r_addr, r_sym, _pcrel, r_len, r_ext, r_type, paired_addend) in &obj_secs[di].relocs {
            if r_type != ARM64_RELOC_UNSIGNED || r_len != 3 {
                return Err(format!(
                    "Non-64-bit data relocation (type={r_type}, len={r_len}) routed to ld64.lld"
                ));
            }
            let slot_off = sub_off + (r_addr as usize);
            let existing_addend = rd_u64(&data_seg_buf, slot_off)? as i64;
            let total_add = existing_addend.wrapping_add(paired_addend);
            if r_ext {
                let sidx = r_sym as usize;
                if (obj_syms[sidx].n_type & 0x0E) == 0 {
                    if total_add != 0 {
                        return Err("External bind with non-zero addend in __data routed to ld64.lld".to_string());
                    }
                    let ord = import_ord_by_sym[&sidx];
                    data_fixups.insert(slot_off, ChainedFixupEntry::Bind { ordinal: ord });
                    total_binds += 1;
                } else {
                    let tgt = ((sym_final_vm[sidx] as i64) + total_add) as u64;
                    data_fixups.insert(
                        slot_off,
                        ChainedFixupEntry::Rebase {
                            target_vm: tgt,
                            high8: 0,
                        },
                    );
                    total_rebases += 1;
                }
            } else {
                // Non-extern UNSIGNED relocation in `MH_OBJECT`: `existing_addend` holds address in `MH_OBJECT`!
                let sec_i = (r_sym as usize).saturating_sub(1);
                let rel_in_sec = (existing_addend as u64).saturating_sub(obj_secs[sec_i].addr);
                let tgt = ((in_sec_final_vm[sec_i] + rel_in_sec) as i64 + paired_addend) as u64;
                data_fixups.insert(
                    slot_off,
                    ChainedFixupEntry::Rebase {
                        target_vm: tgt,
                        high8: 0,
                    },
                );
                total_rebases += 1;
            }
        }
    }

    let emit_chained = matches!(dyld_fmt, DyldFixupFormat::Chained | DyldFixupFormat::Dual);
    let emit_legacy_info = matches!(dyld_fmt, DyldFixupFormat::LegacyOpcodes | DyldFixupFormat::Dual);
    let dc_seg_idx: u8 = if is_executable { 2 } else { 1 };
    let data_seg_idx: u8 = if is_executable { 3 } else { 2 };

    // When pure legacy `LC_DYLD_INFO_ONLY` mode is selected, write plain unslid pointers into segments
    // instead of `DYLD_CHAINED_PTR_64` bitfields!
    if !emit_chained {
        for (&off, entry) in &got_fixups {
            let val = match entry {
                ChainedFixupEntry::Bind { .. } => 0u64,
                ChainedFixupEntry::Rebase { target_vm, .. } => *target_vm,
            };
            data_const_buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
        }
        for (&off, entry) in &data_fixups {
            let val = match entry {
                ChainedFixupEntry::Bind { .. } => 0u64,
                ChainedFixupEntry::Rebase { target_vm, .. } => *target_vm,
            };
            data_seg_buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
        }
    }

    let chained_blob = if emit_chained {
        let dc_starts_blob = if !got_fixups.is_empty() {
            Some(encode_chained_fixups_in_segment(
                &mut data_const_buf,
                data_const_vm - image_vm_base,
                page_size,
                &got_fixups,
            )?)
        } else {
            None
        };
        let data_starts_blob = if !data_fixups.is_empty() {
            Some(encode_chained_fixups_in_segment(
                &mut data_seg_buf,
                data_seg_vm - image_vm_base,
                page_size,
                &data_fixups,
            )?)
        } else {
            None
        };

        let starts_offset = 32u32;
        let mut starts_in_image = Vec::new();
        let seg_count: u32 = if is_executable { 5 } else { 4 };
        starts_in_image.extend_from_slice(&seg_count.to_le_bytes());
        let mut cur_seg_blob_off = 4u32 + seg_count * 4u32;
        let off_dc = if let Some(b) = &dc_starts_blob {
            let o = cur_seg_blob_off;
            cur_seg_blob_off += b.len() as u32;
            o
        } else {
            0
        };
        let off_data = if data_starts_blob.is_some() {
            cur_seg_blob_off
        } else {
            0
        };
        if is_executable {
            for so in [0u32, 0u32, off_dc, off_data, 0u32] {
                starts_in_image.extend_from_slice(&so.to_le_bytes());
            }
        } else {
            for so in [0u32, off_dc, off_data, 0u32] {
                starts_in_image.extend_from_slice(&so.to_le_bytes());
            }
        }
        if let Some(b) = &dc_starts_blob {
            starts_in_image.extend_from_slice(b);
        }
        if let Some(b) = &data_starts_blob {
            starts_in_image.extend_from_slice(b);
        }
        while starts_in_image.len() % 8 != 0 {
            starts_in_image.push(0);
        }

        let imports_offset = starts_offset + (starts_in_image.len() as u32);
        let mut import_words = Vec::with_capacity(imports_table.len() * 4);
        let mut import_syms_blob = Vec::new();
        for (lib_ord, sname) in &imports_table {
            let name_off = import_syms_blob.len() as u32;
            import_syms_blob.extend_from_slice(sname.as_bytes());
            import_syms_blob.push(0);
            let packed = ((*lib_ord as u32) & 0xFF) | ((name_off & 0x007F_FFFF) << 9);
            import_words.extend_from_slice(&packed.to_le_bytes());
        }
        let symbols_offset = imports_offset + (import_words.len() as u32);
        let mut cb = Vec::new();
        cb.extend_from_slice(&0u32.to_le_bytes());
        cb.extend_from_slice(&starts_offset.to_le_bytes());
        cb.extend_from_slice(&imports_offset.to_le_bytes());
        cb.extend_from_slice(&symbols_offset.to_le_bytes());
        cb.extend_from_slice(&(imports_table.len() as u32).to_le_bytes());
        cb.extend_from_slice(&DYLD_CHAINED_IMPORT.to_le_bytes());
        cb.extend_from_slice(&0u32.to_le_bytes());
        cb.extend_from_slice(&0u32.to_le_bytes());
        cb.extend_from_slice(&starts_in_image);
        cb.extend_from_slice(&import_words);
        cb.extend_from_slice(&import_syms_blob);
        while cb.len() % 8 != 0 {
            cb.push(0);
        }
        cb
    } else {
        Vec::new()
    };

    let (legacy_rebase_blob, legacy_bind_blob) = if emit_legacy_info {
        encode_legacy_dyld_info_opcodes(
            dc_seg_idx,
            data_seg_idx,
            &got_fixups,
            &data_fixups,
            &imports_table,
        )
    } else {
        (Vec::new(), Vec::new())
    };

    // Collect all public defined external symbols for `LC_DYLD_EXPORTS_TRIE`!
    let header_sym_name = match out_kind {
        MachoOutputKind::Executable => "__mh_execute_header",
        MachoOutputKind::Dylib => "__mh_dylib_header",
        MachoOutputKind::Bundle => "__mh_bundle_header",
    };
    let mut export_entries: Vec<(String, u64)> = Vec::new();
    if is_executable {
        export_entries.push((header_sym_name.to_string(), 0));
    }
    for (si, sym) in obj_syms.iter().enumerate() {
        if (sym.n_type & 0xE0) == 0
            && (sym.n_type & 0x0E) == 0x0E
            && (sym.n_type & 0x01) != 0
            && (sym.n_type & 0x10) == 0
            && !sym.name.is_empty()
        {
            export_entries.push((sym.name.clone(), sym_final_vm[si] - image_vm_base));
        }
    }
    let exported_symbols_count = export_entries.len();
    let exports_trie_blob = if is_executable && export_entries.len() == 2 && !wanted_entry.is_empty() {
        build_exports_trie_main(wanted_entry, entry_file_offset)
    } else {
        build_exports_trie_multi(&export_entries)
    };

    // Build 3-bucket `LC_SYMTAB` (`locals`, `extdefs`, `undefs`) + Indirect Symbol Table + 8B-aligned String Table!
    // First compute 1-based output section numbers:
    // __TEXT: 1 = __text, (opt) __stubs, (opt) __cstring, (opt) __const
    let mut next_out_sec = 1u8;
    let out_sec_text = next_out_sec;
    next_out_sec += 1;
    let out_sec_stubs = if out_stubs_len > 0 {
        let s = next_out_sec;
        next_out_sec += 1;
        Some(s)
    } else {
        None
    };
    let out_sec_cstr = if !out_cstr_bytes.is_empty() {
        let s = next_out_sec;
        next_out_sec += 1;
        Some(s)
    } else {
        None
    };
    let out_sec_const = if !out_const_bytes.is_empty() {
        let s = next_out_sec;
        next_out_sec += 1;
        Some(s)
    } else {
        None
    };
    let _out_sec_got = next_out_sec;
    next_out_sec += 1;
    let out_sec_data = next_out_sec;
    next_out_sec += 1;
    let out_sec_bss = if out_bss_size > 0 {
        let s = next_out_sec;
        let _ = next_out_sec + 1;
        Some(s)
    } else {
        None
    };

    let map_in_sec_to_out = |in_si: usize| -> u8 {
        if in_si == text_si {
            out_sec_text
        } else if Some(in_si) == cstring_sec_idx {
            out_sec_cstr.unwrap_or(out_sec_text)
        } else if const_sec_indices.contains(&in_si) {
            out_sec_const.unwrap_or(out_sec_text)
        } else if bss_sec_indices.contains(&in_si) {
            out_sec_bss.unwrap_or(out_sec_data)
        } else {
            out_sec_data
        }
    };

    let mut strtab: Vec<u8> = vec![0x20, 0x00]; // offset 0 non-empty convention, offset 1 = ""
    let mut add_str = |s: &str| -> u32 {
        let off = strtab.len() as u32;
        strtab.extend_from_slice(s.as_bytes());
        strtab.push(0);
        off
    };

    // Bucket 1: Local symbols
    let mut symtab_bytes = Vec::new();
    let mut n_locals = 0u32;
    let push_nlist = |buf: &mut Vec<u8>, strx: u32, nt: u8, ns: u8, nd: u16, nv: u64| {
        buf.extend_from_slice(&strx.to_le_bytes());
        buf.push(nt);
        buf.push(ns);
        buf.extend_from_slice(&nd.to_le_bytes());
        buf.extend_from_slice(&nv.to_le_bytes());
    };

    for (si, sym) in obj_syms.iter().enumerate() {
        if (sym.n_type & 0xE0) != 0 {
            continue;
        }
        if (sym.n_type & 0x0E) == 0x0E && (sym.n_type & 0x01) == 0 && !sym.name.starts_with("ltmp") {
            let sx = add_str(&sym.name);
            let osec = map_in_sec_to_out((sym.n_sect as usize) - 1);
            push_nlist(&mut symtab_bytes, sx, 0x0E, osec, 0, sym_final_vm[si]);
            n_locals += 1;
        }
    }

    // Bucket 2: External defined symbols (`__mh_execute_header` + defined globals/functions)
    let iextdef = n_locals;
    let mut n_extdefs = 0u32;
    let mut final_sym_idx_for_in: HashMap<usize, u32> = HashMap::new();
    {
        let sx = add_str(header_sym_name);
        push_nlist(&mut symtab_bytes, sx, 0x0F, out_sec_text, 0x0010, image_vm_base);
        n_extdefs += 1;
    }
    for (si, sym) in obj_syms.iter().enumerate() {
        if (sym.n_type & 0xE0) != 0 {
            continue;
        }
        if (sym.n_type & 0x0E) == 0x0E && (sym.n_type & 0x01) != 0 {
            let idx_now = iextdef + n_extdefs;
            let sx = add_str(&sym.name);
            let osec = map_in_sec_to_out((sym.n_sect as usize) - 1);
            push_nlist(&mut symtab_bytes, sx, 0x0F, osec, 0, sym_final_vm[si]);
            final_sym_idx_for_in.insert(si, idx_now);
            n_extdefs += 1;
        }
    }

    // Bucket 3: Undefined imported symbols
    let iundef = iextdef + n_extdefs;
    let mut n_undefs = 0u32;
    for (&sidx, &imp_idx) in &import_ord_by_sym {
        let idx_now = iundef + n_undefs;
        let (lib_ord, sname) = &imports_table[imp_idx as usize];
        let sx = add_str(sname);
        let n_desc = ((*lib_ord as u16) & 0xFF) << 8; // SET_LIBRARY_ORDINAL
        push_nlist(&mut symtab_bytes, sx, 0x01, 0, n_desc, 0);
        final_sym_idx_for_in.insert(sidx, idx_now);
        n_undefs += 1;
    }
    let total_nsyms = n_locals + n_extdefs + n_undefs;
    while strtab.len() % 8 != 0 {
        strtab.push(0);
    }

    // Build Indirect Symbol Table: first `stub_sym_order.len()` entries for `__stubs`, then `got_sym_order.len().max(1)` entries for `__got`
    let indirect_stubs_start = 0u32;
    let mut indirect_bytes = Vec::new();
    for &sidx in &stub_sym_order {
        let out_i = final_sym_idx_for_in.get(&sidx).copied().unwrap_or(INDIRECT_SYMBOL_LOCAL);
        indirect_bytes.extend_from_slice(&out_i.to_le_bytes());
    }
    let indirect_got_start = stub_sym_order.len() as u32;
    if got_sym_order.is_empty() {
        indirect_bytes.extend_from_slice(&INDIRECT_SYMBOL_LOCAL.to_le_bytes());
    } else {
        for &sidx in &got_sym_order {
            let out_i = final_sym_idx_for_in.get(&sidx).copied().unwrap_or(INDIRECT_SYMBOL_LOCAL);
            indirect_bytes.extend_from_slice(&out_i.to_le_bytes());
        }
    }
    let n_indirect = (indirect_bytes.len() / 4) as u32;

    // Layout `__LINKEDIT` offsets (`8B` aligned throughout so `stroff % 8 == 0`!)
    let linkedit_file_off = data_file_off + data_seg_filesize;
    let linkedit_vm = data_seg_vm + (data_seg_vmsize as u64);

    let mut linkedit_buf = Vec::new();
    let chained_off = linkedit_file_off + linkedit_buf.len();
    if emit_chained {
        linkedit_buf.extend_from_slice(&chained_blob);
    }
    let rebase_off = linkedit_file_off + linkedit_buf.len();
    if emit_legacy_info && !legacy_rebase_blob.is_empty() {
        linkedit_buf.extend_from_slice(&legacy_rebase_blob);
    }
    let bind_off = linkedit_file_off + linkedit_buf.len();
    if emit_legacy_info && !legacy_bind_blob.is_empty() {
        linkedit_buf.extend_from_slice(&legacy_bind_blob);
    }
    let exports_off = linkedit_file_off + linkedit_buf.len();
    linkedit_buf.extend_from_slice(&exports_trie_blob);
    let legacy_exports_off = if emit_chained && emit_legacy_info {
        let lo = linkedit_file_off + linkedit_buf.len();
        linkedit_buf.extend_from_slice(&exports_trie_blob);
        lo
    } else {
        exports_off
    };

    let symtab_off = linkedit_file_off + linkedit_buf.len();
    linkedit_buf.extend_from_slice(&symtab_bytes);

    let indirect_off = linkedit_file_off + linkedit_buf.len();
    linkedit_buf.extend_from_slice(&indirect_bytes);
    while linkedit_buf.len() % 8 != 0 {
        linkedit_buf.push(0);
    }

    let strtab_off = linkedit_file_off + linkedit_buf.len();
    debug_assert_eq!(strtab_off % 8, 0);
    linkedit_buf.extend_from_slice(&strtab);

    let linkedit_filesize = linkedit_buf.len();
    let linkedit_vmsize = align_up_u64(linkedit_filesize as u64, page_size as u64);

    // Emit Mach-O Load Commands
    let mut lcmds = Vec::new();
    let mut ncmds = 0u32;

    let push_section_64 = |buf: &mut Vec<u8>,
                           sect: &str,
                           seg: &str,
                           addr: u64,
                           sz: u64,
                           foff: u32,
                           al: u32,
                           fl: u32,
                           r1: u32,
                           r2: u32| {
        buf.extend_from_slice(&pad_fixed16(sect));
        buf.extend_from_slice(&pad_fixed16(seg));
        buf.extend_from_slice(&addr.to_le_bytes());
        buf.extend_from_slice(&sz.to_le_bytes());
        buf.extend_from_slice(&foff.to_le_bytes());
        buf.extend_from_slice(&al.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // reloff
        buf.extend_from_slice(&0u32.to_le_bytes()); // nreloc
        buf.extend_from_slice(&fl.to_le_bytes());
        buf.extend_from_slice(&r1.to_le_bytes());
        buf.extend_from_slice(&r2.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes()); // reserved3
    };

    // 0. `__PAGEZERO` (emitted ONLY for `MH_EXECUTE`, never for `MH_DYLIB` or `MH_BUNDLE`!)
    if is_executable {
        lcmds.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
        lcmds.extend_from_slice(&72u32.to_le_bytes());
        lcmds.extend_from_slice(&pad_fixed16("__PAGEZERO"));
        lcmds.extend_from_slice(&0u64.to_le_bytes());
        lcmds.extend_from_slice(&image_vm_base.to_le_bytes());
        lcmds.extend_from_slice(&0u64.to_le_bytes());
        lcmds.extend_from_slice(&0u64.to_le_bytes());
        lcmds.extend_from_slice(&0i32.to_le_bytes());
        lcmds.extend_from_slice(&0i32.to_le_bytes());
        lcmds.extend_from_slice(&0u32.to_le_bytes());
        lcmds.extend_from_slice(&0u32.to_le_bytes());
        ncmds += 1;
    }

    // 1. `__TEXT`
    {
        let mut tsects = Vec::new();
        let mut tn = 0u32;
        push_section_64(
            &mut tsects,
            "__text",
            "__TEXT",
            image_vm_base + (out_text_off as u64),
            out_text_bytes.len() as u64,
            out_text_off as u32,
            obj_secs[text_si].align_pow2.clamp(2, 12),
            S_REGULAR | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
            0,
            0,
        );
        tn += 1;
        if out_sec_stubs.is_some() {
            push_section_64(
                &mut tsects,
                "__stubs",
                "__TEXT",
                out_stubs_vm,
                out_stubs_len as u64,
                out_stubs_off as u32,
                if is_x86_64 { 1 } else { 2 },
                S_SYMBOL_STUBS | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS,
                indirect_stubs_start,
                stub_entry_size as u32,
            );
            tn += 1;
        }
        if out_sec_cstr.is_some() {
            push_section_64(
                &mut tsects,
                "__cstring",
                "__TEXT",
                image_vm_base + (out_cstr_off as u64),
                out_cstr_bytes.len() as u64,
                out_cstr_off as u32,
                0,
                S_CSTRING_LITERALS,
                0,
                0,
            );
            tn += 1;
        }
        if out_sec_const.is_some() {
            push_section_64(
                &mut tsects,
                "__const",
                "__TEXT",
                image_vm_base + (out_const_off as u64),
                out_const_bytes.len() as u64,
                out_const_off as u32,
                3,
                S_REGULAR,
                0,
                0,
            );
            tn += 1;
        }
        let csz = 72 + tn * 80;
        lcmds.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
        lcmds.extend_from_slice(&csz.to_le_bytes());
        lcmds.extend_from_slice(&pad_fixed16("__TEXT"));
        lcmds.extend_from_slice(&image_vm_base.to_le_bytes());
        lcmds.extend_from_slice(&(text_seg_size as u64).to_le_bytes());
        lcmds.extend_from_slice(&0u64.to_le_bytes());
        lcmds.extend_from_slice(&(text_seg_size as u64).to_le_bytes());
        lcmds.extend_from_slice(&5i32.to_le_bytes()); // R|X
        lcmds.extend_from_slice(&5i32.to_le_bytes());
        lcmds.extend_from_slice(&tn.to_le_bytes());
        lcmds.extend_from_slice(&0u32.to_le_bytes());
        lcmds.extend_from_slice(&tsects);
        ncmds += 1;
    }

    // 2. `__DATA_CONST`
    {
        let mut dcsects = Vec::new();
        push_section_64(
            &mut dcsects,
            "__got",
            "__DATA_CONST",
            data_const_vm,
            got_bytes_len as u64,
            data_const_file_off as u32,
            3,
            S_NON_LAZY_SYMBOL_POINTERS,
            indirect_got_start,
            0,
        );
        lcmds.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
        lcmds.extend_from_slice(&152u32.to_le_bytes());
        lcmds.extend_from_slice(&pad_fixed16("__DATA_CONST"));
        lcmds.extend_from_slice(&data_const_vm.to_le_bytes());
        lcmds.extend_from_slice(&(data_const_seg_size as u64).to_le_bytes());
        lcmds.extend_from_slice(&(data_const_file_off as u64).to_le_bytes());
        lcmds.extend_from_slice(&(data_const_seg_size as u64).to_le_bytes());
        lcmds.extend_from_slice(&3i32.to_le_bytes()); // R|W
        lcmds.extend_from_slice(&3i32.to_le_bytes());
        lcmds.extend_from_slice(&1u32.to_le_bytes());
        lcmds.extend_from_slice(&SG_READ_ONLY.to_le_bytes());
        lcmds.extend_from_slice(&dcsects);
        ncmds += 1;
    }

    // 3. `__DATA`
    {
        let mut dsects = Vec::new();
        let mut dn = 1u32;
        push_section_64(
            &mut dsects,
            "__data",
            "__DATA",
            data_seg_vm,
            out_data_bytes.len() as u64,
            data_file_off as u32,
            3,
            S_REGULAR,
            0,
            0,
        );
        if out_sec_bss.is_some() {
            push_section_64(
                &mut dsects,
                "__bss",
                "__DATA",
                data_seg_vm + (bss_start_in_seg as u64),
                out_bss_size as u64,
                0,
                3,
                S_ZEROFILL,
                0,
                0,
            );
            dn += 1;
        }
        let csz = 72 + dn * 80;
        lcmds.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
        lcmds.extend_from_slice(&csz.to_le_bytes());
        lcmds.extend_from_slice(&pad_fixed16("__DATA"));
        lcmds.extend_from_slice(&data_seg_vm.to_le_bytes());
        lcmds.extend_from_slice(&(data_seg_vmsize as u64).to_le_bytes());
        lcmds.extend_from_slice(&(data_file_off as u64).to_le_bytes());
        lcmds.extend_from_slice(&(data_seg_filesize as u64).to_le_bytes());
        lcmds.extend_from_slice(&3i32.to_le_bytes());
        lcmds.extend_from_slice(&3i32.to_le_bytes());
        lcmds.extend_from_slice(&dn.to_le_bytes());
        lcmds.extend_from_slice(&0u32.to_le_bytes());
        lcmds.extend_from_slice(&dsects);
        ncmds += 1;
    }

    // 4. `__LINKEDIT`
    {
        lcmds.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
        lcmds.extend_from_slice(&72u32.to_le_bytes());
        lcmds.extend_from_slice(&pad_fixed16("__LINKEDIT"));
        lcmds.extend_from_slice(&linkedit_vm.to_le_bytes());
        lcmds.extend_from_slice(&linkedit_vmsize.to_le_bytes());
        lcmds.extend_from_slice(&(linkedit_file_off as u64).to_le_bytes());
        lcmds.extend_from_slice(&(linkedit_filesize as u64).to_le_bytes());
        lcmds.extend_from_slice(&1i32.to_le_bytes()); // R
        lcmds.extend_from_slice(&1i32.to_le_bytes());
        lcmds.extend_from_slice(&0u32.to_le_bytes());
        lcmds.extend_from_slice(&0u32.to_le_bytes());
        ncmds += 1;
    }

    // 4b. `LC_ID_DYLIB` (`0x0D`) when building `MH_DYLIB` / `.framework`
    let resolved_install_name = if out_kind == MachoOutputKind::Dylib {
        let id_str = extra
            .install_name
            .clone()
            .unwrap_or_else(|| "@rpath/libapplecross.dylib".to_string());
        let pbytes = id_str.as_bytes();
        let csz = align_up(24 + pbytes.len() + 1, 8);
        let start_l = lcmds.len();
        lcmds.extend_from_slice(&LC_ID_DYLIB.to_le_bytes());
        lcmds.extend_from_slice(&(csz as u32).to_le_bytes());
        lcmds.extend_from_slice(&24u32.to_le_bytes());
        lcmds.extend_from_slice(&1u32.to_le_bytes()); // timestamp = 1 for LC_ID_DYLIB convention
        lcmds.extend_from_slice(&0x0001_0000u32.to_le_bytes());
        lcmds.extend_from_slice(&0x0001_0000u32.to_le_bytes());
        lcmds.extend_from_slice(pbytes);
        lcmds.push(0);
        while lcmds.len() - start_l < csz {
            lcmds.push(0);
        }
        ncmds += 1;
        Some(id_str)
    } else {
        None
    };

    // 5. `LC_DYLD_CHAINED_FIXUPS`, `LC_DYLD_EXPORTS_TRIE`, and/or `LC_DYLD_INFO_ONLY` (`dyld2/dyld3`)
    if emit_chained {
        for (cmd_id, off, sz) in [
            (LC_DYLD_CHAINED_FIXUPS, chained_off, chained_blob.len()),
            (LC_DYLD_EXPORTS_TRIE, exports_off, exports_trie_blob.len()),
        ] {
            lcmds.extend_from_slice(&cmd_id.to_le_bytes());
            lcmds.extend_from_slice(&16u32.to_le_bytes());
            lcmds.extend_from_slice(&(off as u32).to_le_bytes());
            lcmds.extend_from_slice(&(sz as u32).to_le_bytes());
            ncmds += 1;
        }
    }
    if emit_legacy_info {
        let r_off = if legacy_rebase_blob.is_empty() { 0u32 } else { rebase_off as u32 };
        let b_off = if legacy_bind_blob.is_empty() { 0u32 } else { bind_off as u32 };
        lcmds.extend_from_slice(&LC_DYLD_INFO_ONLY.to_le_bytes());
        lcmds.extend_from_slice(&48u32.to_le_bytes());
        lcmds.extend_from_slice(&r_off.to_le_bytes());
        lcmds.extend_from_slice(&(legacy_rebase_blob.len() as u32).to_le_bytes());
        lcmds.extend_from_slice(&b_off.to_le_bytes());
        lcmds.extend_from_slice(&(legacy_bind_blob.len() as u32).to_le_bytes());
        lcmds.extend_from_slice(&0u32.to_le_bytes()); // weak_bind_off
        lcmds.extend_from_slice(&0u32.to_le_bytes()); // weak_bind_size
        lcmds.extend_from_slice(&0u32.to_le_bytes()); // lazy_bind_off
        lcmds.extend_from_slice(&0u32.to_le_bytes()); // lazy_bind_size
        lcmds.extend_from_slice(&(legacy_exports_off as u32).to_le_bytes());
        lcmds.extend_from_slice(&(exports_trie_blob.len() as u32).to_le_bytes());
        ncmds += 1;
    }

    // 6. `LC_SYMTAB` (`24` bytes)
    {
        lcmds.extend_from_slice(&LC_SYMTAB.to_le_bytes());
        lcmds.extend_from_slice(&24u32.to_le_bytes());
        lcmds.extend_from_slice(&(symtab_off as u32).to_le_bytes());
        lcmds.extend_from_slice(&total_nsyms.to_le_bytes());
        lcmds.extend_from_slice(&(strtab_off as u32).to_le_bytes());
        lcmds.extend_from_slice(&(strtab.len() as u32).to_le_bytes());
        ncmds += 1;
    }

    // 7. `LC_DYSYMTAB` (`80` bytes)
    {
        lcmds.extend_from_slice(&LC_DYSYMTAB.to_le_bytes());
        lcmds.extend_from_slice(&80u32.to_le_bytes());
        lcmds.extend_from_slice(&0u32.to_le_bytes()); // ilocalsym
        lcmds.extend_from_slice(&n_locals.to_le_bytes());
        lcmds.extend_from_slice(&iextdef.to_le_bytes());
        lcmds.extend_from_slice(&n_extdefs.to_le_bytes());
        lcmds.extend_from_slice(&iundef.to_le_bytes());
        lcmds.extend_from_slice(&n_undefs.to_le_bytes());
        for _ in 0..6 {
            lcmds.extend_from_slice(&0u32.to_le_bytes());
        }
        lcmds.extend_from_slice(&(indirect_off as u32).to_le_bytes());
        lcmds.extend_from_slice(&n_indirect.to_le_bytes());
        for _ in 0..4 {
            lcmds.extend_from_slice(&0u32.to_le_bytes());
        }
        ncmds += 1;
    }

    // 8. `LC_LOAD_DYLINKER` (`/usr/lib/dyld` or custom dynamic loader for `MH_EXECUTE`)
    if is_executable {
        let custom_dl = extra
            .dynamic_linker
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("/usr/lib/dyld");
        let csz = align_up(12 + custom_dl.len() + 1, 8);
        let start_l = lcmds.len();
        lcmds.extend_from_slice(&LC_LOAD_DYLINKER.to_le_bytes());
        lcmds.extend_from_slice(&(csz as u32).to_le_bytes());
        lcmds.extend_from_slice(&12u32.to_le_bytes());
        lcmds.extend_from_slice(custom_dl.as_bytes());
        lcmds.push(0);
        while lcmds.len() - start_l < csz {
            lcmds.push(0);
        }
        ncmds += 1;
    }

    // 9. `LC_UUID` (deterministic zero-dep SHA-256 over header + text prefix)
    {
        let mut sample = Vec::with_capacity(4096);
        sample.extend_from_slice(&(out_text_bytes.len() as u64).to_le_bytes());
        sample.extend_from_slice(&(out_cstr_bytes.len() as u64).to_le_bytes());
        let take_t = out_text_bytes.len().min(2048);
        sample.extend_from_slice(&out_text_bytes[..take_t]);
        let take_c = out_cstr_bytes.len().min(2000);
        sample.extend_from_slice(&out_cstr_bytes[..take_c]);
        let dig = crate::gpu_runtime::sha256_single_page_cpu(&sample);
        lcmds.extend_from_slice(&LC_UUID.to_le_bytes());
        lcmds.extend_from_slice(&24u32.to_le_bytes());
        lcmds.extend_from_slice(&dig[..16]);
        ncmds += 1;
    }

    // 10. `LC_BUILD_VERSION` (`24` bytes) & `LC_SOURCE_VERSION` (`16` bytes)
    {
        let (pid, minos_packed) = parse_platform_minos(platform, deployment_target);
        lcmds.extend_from_slice(&LC_BUILD_VERSION.to_le_bytes());
        lcmds.extend_from_slice(&24u32.to_le_bytes());
        lcmds.extend_from_slice(&pid.to_le_bytes());
        lcmds.extend_from_slice(&minos_packed.to_le_bytes());
        lcmds.extend_from_slice(&minos_packed.to_le_bytes());
        lcmds.extend_from_slice(&0u32.to_le_bytes());
        ncmds += 1;

        lcmds.extend_from_slice(&LC_SOURCE_VERSION.to_le_bytes());
        lcmds.extend_from_slice(&16u32.to_le_bytes());
        lcmds.extend_from_slice(&0u64.to_le_bytes());
        ncmds += 1;
    }

    // 11. `LC_MAIN` (`24` bytes, `MH_EXECUTE` only)
    if is_executable {
        lcmds.extend_from_slice(&LC_MAIN.to_le_bytes());
        lcmds.extend_from_slice(&24u32.to_le_bytes());
        lcmds.extend_from_slice(&entry_file_offset.to_le_bytes());
        lcmds.extend_from_slice(&0u64.to_le_bytes());
        ncmds += 1;
    }

    // 12. `LC_LOAD_DYLIB` / `LC_LOAD_WEAK_DYLIB` / `LC_REEXPORT_DYLIB` for each linked dylib
    let mut weak_set: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut reexport_set: std::collections::HashSet<String> = std::collections::HashSet::new();
    for req in requested_libs {
        if let Some(w) = req.strip_prefix("weak:") {
            weak_set.insert(resolve_dylib_install_name_for_symbol("", &[w.to_string()]));
            weak_set.insert(w.to_string());
        } else if let Some(wf) = req.strip_prefix("weak_framework:") {
            weak_set.insert(format!("/System/Library/Frameworks/{wf}.framework/Versions/A/{wf}"));
            weak_set.insert(format!("/System/Library/Frameworks/{wf}.framework/{wf}"));
        } else if let Some(rx) = req.strip_prefix("reexport:") {
            reexport_set.insert(rx.to_string());
        }
    }
    let mut all_dylibs = dylib_list.clone();
    for extra_d in weak_set.iter().chain(reexport_set.iter()) {
        if extra_d.starts_with('/') || extra_d.starts_with('@') {
            if !all_dylibs.contains(extra_d) {
                all_dylibs.push(extra_d.clone());
            }
        }
    }
    let mut has_reexport = false;
    for dylib in &all_dylibs {
        let lc_cmd = if reexport_set.contains(dylib) {
            has_reexport = true;
            LC_REEXPORT_DYLIB
        } else if weak_set.contains(dylib) {
            LC_LOAD_WEAK_DYLIB
        } else {
            LC_LOAD_DYLIB
        };
        let pbytes = dylib.as_bytes();
        let csz = align_up(24 + pbytes.len() + 1, 8);
        let start_l = lcmds.len();
        lcmds.extend_from_slice(&lc_cmd.to_le_bytes());
        lcmds.extend_from_slice(&(csz as u32).to_le_bytes());
        lcmds.extend_from_slice(&24u32.to_le_bytes());
        lcmds.extend_from_slice(&2u32.to_le_bytes());
        lcmds.extend_from_slice(&0x0001_0000u32.to_le_bytes());
        lcmds.extend_from_slice(&0x0001_0000u32.to_le_bytes());
        lcmds.extend_from_slice(pbytes);
        lcmds.push(0);
        while lcmds.len() - start_l < csz {
            lcmds.push(0);
        }
        ncmds += 1;
    }

    // 13. `LC_RPATH` (`0x8000_001C`)
    for rp in &extra.rpaths {
        let clean = rp.trim();
        if clean.is_empty() {
            continue;
        }
        let pbytes = clean.as_bytes();
        let csz = align_up(12 + pbytes.len() + 1, 8);
        let start_l = lcmds.len();
        lcmds.extend_from_slice(&LC_RPATH.to_le_bytes());
        lcmds.extend_from_slice(&(csz as u32).to_le_bytes());
        lcmds.extend_from_slice(&12u32.to_le_bytes());
        lcmds.extend_from_slice(pbytes);
        lcmds.push(0);
        while lcmds.len() - start_l < csz {
            lcmds.push(0);
        }
        ncmds += 1;
    }

    if 32 + lcmds.len() + 32 > out_text_off {
        return Err("Load commands exceed reserved 4KB headerpad".to_string());
    }

    // Assemble complete unsigned `MH_EXECUTE` buffer!
    let total_file_bytes = linkedit_file_off + linkedit_filesize;
    let mut exe = vec![0u8; total_file_bytes];
    let mh_flags = match out_kind {
        MachoOutputKind::Executable => MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE,
        MachoOutputKind::Dylib => {
            let mut f = MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL;
            if !has_reexport {
                f |= MH_NO_REEXPORTED_DYLIBS;
            }
            f
        }
        MachoOutputKind::Bundle => MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL,
    };
    let out_cpusubtype = if is_x86_64 {
        CPU_SUBTYPE_X86_64_ALL
    } else {
        CPU_SUBTYPE_ARM64_ALL
    };
    exe[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    exe[4..8].copy_from_slice(&cputype.to_le_bytes());
    exe[8..12].copy_from_slice(&out_cpusubtype.to_le_bytes());
    exe[12..16].copy_from_slice(&out_kind.mh_filetype().to_le_bytes());
    exe[16..20].copy_from_slice(&ncmds.to_le_bytes());
    exe[20..24].copy_from_slice(&(lcmds.len() as u32).to_le_bytes());
    exe[24..28].copy_from_slice(&mh_flags.to_le_bytes());
    exe[28..32].copy_from_slice(&0u32.to_le_bytes());
    exe[32..32 + lcmds.len()].copy_from_slice(&lcmds);

    exe[out_text_off..out_text_off + out_text_bytes.len()].copy_from_slice(&out_text_bytes);
    if out_stubs_len > 0 {
        exe[out_stubs_off..out_stubs_off + out_stubs_len].copy_from_slice(&out_stubs_bytes);
    }
    if !out_cstr_bytes.is_empty() {
        exe[out_cstr_off..out_cstr_off + out_cstr_bytes.len()].copy_from_slice(&out_cstr_bytes);
    }
    if !out_const_bytes.is_empty() {
        exe[out_const_off..out_const_off + out_const_bytes.len()].copy_from_slice(&out_const_bytes);
    }
    exe[data_const_file_off..data_const_file_off + data_const_seg_size]
        .copy_from_slice(&data_const_buf);
    exe[data_file_off..data_file_off + data_seg_filesize].copy_from_slice(&data_seg_buf);
    exe[linkedit_file_off..linkedit_file_off + linkedit_filesize].copy_from_slice(&linkedit_buf);

    let final_layout_and_fixup_ms = t_lay.elapsed().as_secs_f64() * 1000.0;
    let rep = GpuDirectLinkReport {
        ok: true,
        output_kind: out_kind.as_str().to_string(),
        dyld_format_used: dyld_fmt.as_str().to_string(),
        install_name: resolved_install_name,
        exported_symbols_count,
        gpu_backend_used: pre_rep.gpu_backend_used,
        input_objects_count: named_objects.len(),
        output_bytes: exe.len(),
        entry_symbol: wanted_entry.to_string(),
        entry_offset: entry_file_offset,
        stubs_synthesized: stub_sym_order.len(),
        got_slots_emitted: got_sym_order.len(),
        chained_binds_count: total_binds,
        chained_rebases_count: total_rebases,
        dylibs_linked: all_dylibs,
        prelink_ms,
        final_layout_and_fixup_ms,
        total_elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        output_path: String::new(),
    };
    Ok((exe, rep))
}

/// Zero-`.o`, Zero-`ld64.lld`, Zero-`llvm-lipo` Parallel In-Memory `Universal2` (`arm64 + x86_64`) Direct Linker!
pub fn link_universal2_executable_in_memory(
    arm64_objects: &[(&str, &[u8])],
    x86_64_objects: &[(&str, &[u8])],
    platform: &str,
    deployment_target: &str,
    requested_libs: &[String],
    entry_sym_opt: Option<&str>,
    pref: GpuBackendPref,
) -> Result<(Vec<u8>, GpuDirectLinkReport), String> {
    link_universal2_image_in_memory(
        arm64_objects,
        x86_64_objects,
        platform,
        deployment_target,
        requested_libs,
        entry_sym_opt,
        pref,
        &DirectLinkExtraOptions::default(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn link_universal2_image_in_memory(
    arm64_objects: &[(&str, &[u8])],
    x86_64_objects: &[(&str, &[u8])],
    platform: &str,
    deployment_target: &str,
    requested_libs: &[String],
    entry_sym_opt: Option<&str>,
    pref: GpuBackendPref,
    extra: &DirectLinkExtraOptions,
) -> Result<(Vec<u8>, GpuDirectLinkReport), String> {
    let t0 = Instant::now();
    #[cfg(not(target_arch = "wasm32"))]
    let (arm_res, x64_res) = std::thread::scope(|s| {
        let h_arm = s.spawn(|| {
            link_macho_image_in_memory(
                arm64_objects,
                platform,
                deployment_target,
                requested_libs,
                entry_sym_opt,
                pref,
                extra,
            )
        });
        let h_x64 = s.spawn(|| {
            link_macho_image_in_memory(
                x86_64_objects,
                platform,
                deployment_target,
                requested_libs,
                entry_sym_opt,
                pref,
                extra,
            )
        });
        (h_arm.join().unwrap(), h_x64.join().unwrap())
    });
    #[cfg(target_arch = "wasm32")]
    let (arm_res, x64_res) = (
        link_macho_image_in_memory(
            arm64_objects,
            platform,
            deployment_target,
            requested_libs,
            entry_sym_opt,
            pref,
            extra,
        ),
        link_macho_image_in_memory(
            x86_64_objects,
            platform,
            deployment_target,
            requested_libs,
            entry_sym_opt,
            pref,
            extra,
        ),
    );
    let (arm_exe, mut rep) = arm_res?;
    let (x64_exe, x64_rep) = x64_res?;
    let (fat_exe, _, _, _) = crate::xcfw::lipo_combine_slices_in_memory(&[
        ("x86_64", x64_exe.as_slice()),
        ("arm64", arm_exe.as_slice()),
    ])?;
    rep.input_objects_count = arm64_objects.len() + x86_64_objects.len();
    rep.output_bytes = fat_exe.len();
    rep.stubs_synthesized += x64_rep.stubs_synthesized;
    rep.got_slots_emitted += x64_rep.got_slots_emitted;
    rep.chained_binds_count += x64_rep.chained_binds_count;
    rep.chained_rebases_count += x64_rep.chained_rebases_count;
    rep.total_elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    Ok((fat_exe, rep))
}

/// Assembles a standard macOS versioned (`Versions/A/...`) or iOS flat `.framework` bundle around an `MH_DYLIB` image!
pub fn assemble_apple_framework_bundle(
    framework_dir: &std::path::Path,
    fw_name: &str,
    bundle_id: &str,
    platform: &str,
    min_os: &str,
    dylib_bytes: &[u8],
    headers_src: Option<&std::path::Path>,
) -> Result<PathBuf, String> {
    let _ = fs::remove_dir_all(framework_dir);
    let is_macos = matches!(platform.trim().to_ascii_lowercase().as_str(), "" | "macos" | "macosx");
    let plist_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>{fw_name}</string>
  <key>CFBundleIdentifier</key><string>{bundle_id}</string>
  <key>CFBundleName</key><string>{fw_name}</string>
  <key>CFBundlePackageType</key><string>FMWK</string>
  <key>CFBundleShortVersionString</key><string>1.0.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>{}</key><string>{min_os}</string>
</dict>
</plist>
"#,
        if is_macos { "LSMinimumSystemVersion" } else { "MinimumOSVersion" }
    );

    let bin_path = if is_macos {
        let ver_a = framework_dir.join("Versions").join("A");
        let res_a = ver_a.join("Resources");
        fs::create_dir_all(&res_a).map_err(|e| e.to_string())?;
        let bp = ver_a.join(fw_name);
        fs::write(&bp, dylib_bytes).map_err(|e| e.to_string())?;
        fs::write(res_a.join("Info.plist"), plist_xml.as_bytes()).map_err(|e| e.to_string())?;
        if let Some(hsrc) = headers_src.filter(|p| p.is_dir()) {
            let hdst = ver_a.join("Headers");
            fs::create_dir_all(&hdst).map_err(|e| e.to_string())?;
            for ent in fs::read_dir(hsrc).map_err(|e| e.to_string())?.flatten() {
                if ent.path().is_file() {
                    let fname = ent.file_name();
                    if fname.to_string_lossy() == "module.modulemap" {
                        let mdst = ver_a.join("Modules");
                        fs::create_dir_all(&mdst).map_err(|e| e.to_string())?;
                        fs::copy(ent.path(), mdst.join("module.modulemap")).map_err(|e| e.to_string())?;
                    } else {
                        fs::copy(ent.path(), hdst.join(fname)).map_err(|e| e.to_string())?;
                    }
                }
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            let _ = fs::set_permissions(&bp, fs::Permissions::from_mode(0o755));
            let _ = symlink("A", framework_dir.join("Versions").join("Current"));
            let _ = symlink(
                format!("Versions/Current/{fw_name}"),
                framework_dir.join(fw_name),
            );
            let _ = symlink("Versions/Current/Resources", framework_dir.join("Resources"));
            if ver_a.join("Headers").is_dir() {
                let _ = symlink("Versions/Current/Headers", framework_dir.join("Headers"));
            }
            if ver_a.join("Modules").is_dir() {
                let _ = symlink("Versions/Current/Modules", framework_dir.join("Modules"));
            }
        }
        #[cfg(not(unix))]
        {
            fs::copy(&bp, framework_dir.join(fw_name)).map_err(|e| e.to_string())?;
        }
        bp
    } else {
        fs::create_dir_all(framework_dir).map_err(|e| e.to_string())?;
        let bp = framework_dir.join(fw_name);
        fs::write(&bp, dylib_bytes).map_err(|e| e.to_string())?;
        fs::write(framework_dir.join("Info.plist"), plist_xml.as_bytes()).map_err(|e| e.to_string())?;
        if let Some(hsrc) = headers_src.filter(|p| p.is_dir()) {
            let hdst = framework_dir.join("Headers");
            fs::create_dir_all(&hdst).map_err(|e| e.to_string())?;
            for ent in fs::read_dir(hsrc).map_err(|e| e.to_string())?.flatten() {
                if ent.path().is_file() {
                    let fname = ent.file_name();
                    if fname.to_string_lossy() == "module.modulemap" {
                        let mdst = framework_dir.join("Modules");
                        fs::create_dir_all(&mdst).map_err(|e| e.to_string())?;
                        fs::copy(ent.path(), mdst.join("module.modulemap")).map_err(|e| e.to_string())?;
                    } else {
                        fs::copy(ent.path(), hdst.join(fname)).map_err(|e| e.to_string())?;
                    }
                }
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&bp, fs::Permissions::from_mode(0o755));
        }
        bp
    };
    Ok(bin_path)
}

pub fn run_gpu_direct_link(cfg: &GpuDirectLinkConfig) -> Result<GpuDirectLinkReport, String> {
    let pref = GpuBackendPref::parse_str(&cfg.gpu_backend)?;
    let is_framework_bundle = cfg.output_kind.trim().eq_ignore_ascii_case("framework")
        || cfg
            .output
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("framework"));
    let is_dylib_ext = cfg
        .output
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("dylib"));
    let kind = if is_framework_bundle || is_dylib_ext {
        MachoOutputKind::Dylib
    } else {
        MachoOutputKind::parse_str(&cfg.output_kind)
    };

    let fw_stem = cfg
        .output
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("AppleCrossLib")
        .trim_start_matches("lib")
        .to_string();
    let default_install = if is_framework_bundle {
        if matches!(cfg.platform.to_ascii_lowercase().as_str(), "" | "macos" | "macosx") {
            Some(format!("@rpath/{fw_stem}.framework/Versions/A/{fw_stem}"))
        } else {
            Some(format!("@rpath/{fw_stem}.framework/{fw_stem}"))
        }
    } else if kind == MachoOutputKind::Dylib {
        let fnm = cfg
            .output
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("libout.dylib");
        Some(format!("@rpath/{fnm}"))
    } else {
        None
    };

    let extra = DirectLinkExtraOptions {
        output_kind: Some(kind),
        install_name: cfg.install_name.clone().or(default_install),
        dyld_format: cfg.dyld_format.clone(),
        rpaths: cfg.rpaths.clone(),
        dynamic_linker: cfg.dynamic_linker.clone(),
    };

    let mut raw_bufs: Vec<(String, Vec<u8>)> = Vec::with_capacity(cfg.inputs.len());
    for p in &cfg.inputs {
        let data = fs::read(p).map_err(|e| format!("Failed reading {}: {e}", p.display()))?;
        raw_bufs.push((p.to_string_lossy().into_owned(), data));
    }
    let refs: Vec<(&str, &[u8])> = raw_bufs
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let _ = &cfg.sdk_root;
    let (exe_bytes, mut rep) = if cfg.universal && !cfg.x86_64_inputs.is_empty() {
        let mut x64_bufs: Vec<(String, Vec<u8>)> = Vec::with_capacity(cfg.x86_64_inputs.len());
        for p in &cfg.x86_64_inputs {
            let data = fs::read(p).map_err(|e| format!("Failed reading {}: {e}", p.display()))?;
            x64_bufs.push((p.to_string_lossy().into_owned(), data));
        }
        let x64_refs: Vec<(&str, &[u8])> = x64_bufs
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        link_universal2_image_in_memory(
            &refs,
            &x64_refs,
            &cfg.platform,
            &cfg.deployment_target,
            &cfg.link_libs,
            cfg.entry_symbol.as_deref(),
            pref,
            &extra,
        )?
    } else {
        link_macho_image_in_memory(
            &refs,
            &cfg.platform,
            &cfg.deployment_target,
            &cfg.link_libs,
            cfg.entry_symbol.as_deref(),
            pref,
            &extra,
        )?
    };

    if is_framework_bundle {
        let bid = cfg
            .bundle_id
            .clone()
            .unwrap_or_else(|| format!("com.applecross.{fw_stem}"));
        assemble_apple_framework_bundle(
            &cfg.output,
            &fw_stem,
            &bid,
            &cfg.platform,
            &cfg.deployment_target,
            &exe_bytes,
            cfg.headers_dir.as_deref(),
        )?;
        rep.output_kind = "framework".to_string();
    } else {
        if let Some(parent) = cfg.output.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        fs::write(&cfg.output, &exe_bytes)
            .map_err(|e| format!("Failed writing {}: {e}", cfg.output.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = fs::metadata(&cfg.output) {
                let mut perms = meta.permissions();
                perms.set_mode(0o755);
                let _ = fs::set_permissions(&cfg.output, perms);
            }
        }
    }
    rep.output_path = cfg.output.to_string_lossy().into_owned();
    Ok(rep)
}

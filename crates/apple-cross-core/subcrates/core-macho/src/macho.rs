// SPDX-License-Identifier: Apache-2.0
//! Hot Path 3: `apple-cross-core macho-align` & `apple-cross-core macho-verify`
//!
//! `memmap2`-backed 64-bit & Universal2 Mach-O engine implementing:
//! - F24 `__LINKEDIT` `LC_SYMTAB.stroff` 8-byte alignment repair (with zero-growth
//!   fast path, `LC_CODE_SIGNATURE` 16-byte alignment & `cs_off >= stroff` guard,
//!   and fat-binary `1 << align_bits` repacking)
//! - Structural Mach-O & bundle verification: CPU slices, `LC_BUILD_VERSION`,
//!   `__LINKEDIT` trailing segment check, F24 `stroff % 8 == 0`, `@rpath` closure
//!   (including JRE `server/libjvm.dylib` & `client/libjvm.dylib`), F25 non-macOS
//!   `_MACOS_ONLY_FRAMEWORKS` blocking, and `CSMAGIC_EMBEDDED_SIGNATURE` (`0xFADE0CC0`)
//!   + `CodeDirectory` (`0xFADE0C02`) + optional `CSSLOT_ENTITLEMENTS` (`0xFADE7171`).

use crate::constants::{
    is_macos_only_framework, lex_normalize_path, resolve_path_with_fallback, safe_process_id,
    strip_verbatim_prefix,
};
use memchr::memchr;
#[cfg(not(target_arch = "wasm32"))]
use memmap2::Mmap;
#[cfg(not(target_arch = "wasm32"))]
use rayon::prelude::*;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
#[cfg(not(target_arch = "wasm32"))]
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

pub const MH_MAGIC_64: u32 = 0xFEED_FACF;
pub const FAT_MAGIC: u32 = 0xCAFE_BABE;
pub const FAT_MAGIC_64: u32 = 0xCAFE_BABF;
pub const AR_MAGIC: &[u8; 8] = b"!<arch>\n";

pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
pub const CPU_TYPE_ARM64: u32 = 0x0100_000C;
pub const CPU_TYPE_ARM64_32: u32 = 0x0200_000C;

pub const MH_OBJECT: u32 = 0x1;
pub const MH_EXECUTE: u32 = 0x2;
pub const MH_DYLIB: u32 = 0x6;
pub const MH_BUNDLE: u32 = 0x8;

const LC_REQ_DYLD: u32 = 0x8000_0000;
const LC_SYMTAB: u32 = 0x02;
const LC_DYSYMTAB: u32 = 0x0B;
const LC_LOAD_DYLIB: u32 = 0x0C;
const LC_TWOLEVEL_HINTS: u32 = 0x16;
const LC_LOAD_WEAK_DYLIB: u32 = 0x18 | LC_REQ_DYLD;
const LC_SEGMENT_64: u32 = 0x19;
const LC_RPATH: u32 = 0x1C | LC_REQ_DYLD;
const LC_CODE_SIGNATURE: u32 = 0x1D;
const LC_SEGMENT_SPLIT_INFO: u32 = 0x1E;
const LC_REEXPORT_DYLIB: u32 = 0x1F | LC_REQ_DYLD;
const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
const LC_DYLD_INFO: u32 = 0x22;
const LC_DYLD_INFO_ONLY: u32 = 0x22 | LC_REQ_DYLD;
const LC_LOAD_UPWARD_DYLIB: u32 = 0x23 | LC_REQ_DYLD;
const LC_FUNCTION_STARTS: u32 = 0x26;
const LC_DATA_IN_CODE: u32 = 0x29;
const LC_DYLIB_CODE_SIGN_DRS: u32 = 0x2B;
const LC_LINKER_OPTIMIZATION_HINT: u32 = 0x2E;
const LC_NOTE: u32 = 0x31;
const LC_BUILD_VERSION: u32 = 0x32;
const LC_DYLD_EXPORTS_TRIE: u32 = 0x33 | LC_REQ_DYLD;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x34 | LC_REQ_DYLD;
const LC_ATOM_INFO: u32 = 0x36;

pub const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xFADE_0CC0;
pub const CSMAGIC_CODEDIRECTORY: u32 = 0xFADE_0C02;
pub const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xFADE_7171;
pub const CSSLOT_CODEDIRECTORY: u32 = 0;
pub const CSSLOT_ENTITLEMENTS: u32 = 5;

pub const PLATFORM_MACOS: u32 = 1;
pub const PLATFORM_IOS: u32 = 2;
pub const PLATFORM_TVOS: u32 = 3;
pub const PLATFORM_WATCHOS: u32 = 4;
pub const PLATFORM_BRIDGEOS: u32 = 5;
pub const PLATFORM_MACCATALYST: u32 = 6;
pub const PLATFORM_IOSSIMULATOR: u32 = 7;
pub const PLATFORM_TVOSSIMULATOR: u32 = 8;
pub const PLATFORM_WATCHOSSIMULATOR: u32 = 9;
pub const PLATFORM_DRIVERKIT: u32 = 10;
pub const PLATFORM_XROS: u32 = 11;
pub const PLATFORM_XROSSIMULATOR: u32 = 12;

pub const EMBEDDED_APPLE_PLATFORMS: &[u32] = &[
    PLATFORM_IOS,
    PLATFORM_IOSSIMULATOR,
    PLATFORM_TVOS,
    PLATFORM_TVOSSIMULATOR,
    PLATFORM_WATCHOS,
    PLATFORM_WATCHOSSIMULATOR,
    PLATFORM_XROS,
    PLATFORM_XROSSIMULATOR,
];

fn is_linkedit_data_cmd(cmd: u32) -> bool {
    matches!(
        cmd,
        LC_CODE_SIGNATURE
            | LC_SEGMENT_SPLIT_INFO
            | LC_FUNCTION_STARTS
            | LC_DATA_IN_CODE
            | LC_DYLIB_CODE_SIGN_DRS
            | LC_LINKER_OPTIMIZATION_HINT
            | LC_DYLD_EXPORTS_TRIE
            | 0x33
            | LC_DYLD_CHAINED_FIXUPS
            | 0x34
            | LC_ATOM_INFO
    )
}

fn is_dylib_load_cmd(cmd: u32) -> bool {
    matches!(
        cmd,
        LC_LOAD_DYLIB
            | LC_LOAD_WEAK_DYLIB
            | 0x18
            | LC_REEXPORT_DYLIB
            | 0x1F
            | LC_LAZY_LOAD_DYLIB
            | LC_LOAD_UPWARD_DYLIB
            | 0x23
    )
}

fn is_weak_dylib_cmd(cmd: u32) -> bool {
    matches!(cmd, LC_LOAD_WEAK_DYLIB | 0x18)
}

fn is_rpath_cmd(cmd: u32) -> bool {
    matches!(cmd, LC_RPATH | 0x1C)
}

fn cpu_type_name(cputype: u32) -> String {
    match cputype {
        CPU_TYPE_ARM64 => "arm64".to_string(),
        CPU_TYPE_X86_64 => "x86_64".to_string(),
        other => format!("0x{other:08x}"),
    }
}

fn filetype_name(ft: u32) -> String {
    match ft {
        MH_OBJECT => "object".to_string(),
        MH_EXECUTE => "execute".to_string(),
        MH_DYLIB => "dylib".to_string(),
        MH_BUNDLE => "bundle".to_string(),
        other => format!("0x{other:x}"),
    }
}

fn platform_name(p: u32) -> String {
    match p {
        PLATFORM_MACOS => "macOS".to_string(),
        PLATFORM_IOS => "iOS".to_string(),
        PLATFORM_TVOS => "tvOS".to_string(),
        PLATFORM_WATCHOS => "watchOS".to_string(),
        PLATFORM_BRIDGEOS => "bridgeOS".to_string(),
        PLATFORM_MACCATALYST => "MacCatalyst".to_string(),
        PLATFORM_IOSSIMULATOR => "iOSSimulator".to_string(),
        PLATFORM_TVOSSIMULATOR => "tvOSSimulator".to_string(),
        PLATFORM_WATCHOSSIMULATOR => "watchOSSimulator".to_string(),
        PLATFORM_DRIVERKIT => "DriverKit".to_string(),
        PLATFORM_XROS => "visionOS".to_string(),
        PLATFORM_XROSSIMULATOR => "visionOSSimulator".to_string(),
        other => other.to_string(),
    }
}

fn read_u32(data: &[u8], off: usize, be: bool) -> u32 {
    let b: [u8; 4] = data[off..off + 4].try_into().unwrap();
    if be {
        u32::from_be_bytes(b)
    } else {
        u32::from_le_bytes(b)
    }
}

fn read_u64(data: &[u8], off: usize, be: bool) -> u64 {
    let b: [u8; 8] = data[off..off + 8].try_into().unwrap();
    if be {
        u64::from_be_bytes(b)
    } else {
        u64::from_le_bytes(b)
    }
}

fn write_u32(buf: &mut [u8], off: usize, val: u32, be: bool) {
    let bytes = if be {
        val.to_be_bytes()
    } else {
        val.to_le_bytes()
    };
    buf[off..off + 4].copy_from_slice(&bytes);
}

fn write_u64(buf: &mut [u8], off: usize, val: u64, be: bool) {
    let bytes = if be {
        val.to_be_bytes()
    } else {
        val.to_le_bytes()
    };
    buf[off..off + 8].copy_from_slice(&bytes);
}

fn page_size_for_cputype(cputype: u32) -> u64 {
    if cputype == CPU_TYPE_ARM64 || cputype == CPU_TYPE_ARM64_32 {
        0x4000
    } else {
        0x1000
    }
}

fn align_up(val: u64, align: u64) -> u64 {
    if align <= 1 {
        return val;
    }
    val.div_ceil(align) * align
}

// ---------------------------------------------------------------------------
// F24 Mach-O LC_SYMTAB.stroff 8-byte Alignment Repair
// ---------------------------------------------------------------------------

struct TableRef {
    field_pos: usize,
    is_u64: bool,
    offset: u64,
    size: u64,
    kind: String,
}

const DYSYMTAB_SPECS: &[(usize, usize, u64, &str)] = &[
    (32, 36, 8, "dysymtab.toc"),
    (40, 44, 56, "dysymtab.modtab"),
    (48, 52, 4, "dysymtab.extrefsym"),
    (56, 60, 4, "dysymtab.indirectsym"),
    (64, 68, 8, "dysymtab.extrel"),
    (72, 76, 8, "dysymtab.locrel"),
];

const DYLD_INFO_SPECS: &[(usize, usize, &str)] = &[
    (8, 12, "dyld_info.rebase"),
    (16, 20, "dyld_info.bind"),
    (24, 28, "dyld_info.weak_bind"),
    (32, 36, "dyld_info.lazy_bind"),
    (40, 44, "dyld_info.export"),
];

/// Ensure a thin 64-bit Mach-O's `LC_SYMTAB.stroff` is 8-byte aligned.
/// Returns `Ok(Some(updated_bytes))` if modified, `Ok(None)` if already aligned or skipped.
pub fn align_thin_macho64_linkedit_stroff(data: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let nbytes = data.len();
    if nbytes < 32 {
        return Ok(None);
    }
    let raw_le = u32::from_le_bytes(data[0..4].try_into().unwrap());
    let raw_be = u32::from_be_bytes(data[0..4].try_into().unwrap());
    let be = if raw_le == MH_MAGIC_64 {
        false
    } else if raw_be == MH_MAGIC_64 {
        true
    } else {
        return Ok(None);
    };

    let cputype = read_u32(data, 4, be);
    let filetype = read_u32(data, 12, be);
    let ncmds = read_u32(data, 16, be) as usize;
    let sizeofcmds = read_u32(data, 20, be) as usize;

    if !matches!(filetype, MH_EXECUTE | MH_DYLIB | MH_BUNDLE) {
        return Ok(None);
    }

    let cmds_start = 32usize;
    let cmds_end = cmds_start.saturating_add(sizeofcmds);
    if cmds_end > nbytes {
        return Err(format!(
            "Truncated Mach-O load commands (sizeofcmds={sizeofcmds}, size={nbytes})"
        ));
    }

    let mut linkedit_pos: Option<usize> = None;
    let mut linkedit_vmsize = 0u64;
    let mut linkedit_fileoff = 0u64;
    let mut linkedit_filesize = 0u64;
    let mut other_segments: Vec<(String, u64, u64)> = Vec::new();

    let mut symtab_pos: Option<usize> = None;
    let mut stroff = 0u64;
    let mut strsize = 0u64;

    let mut codesig_pos: Option<usize> = None;
    let mut cs_off = 0u64;
    let mut cs_size = 0u64;
    let mut build_platform: Option<u32> = None;

    let mut table_refs: Vec<TableRef> = Vec::new();

    let mut pos = cmds_start;
    for idx in 0..ncmds {
        if pos + 8 > cmds_end {
            return Err(format!("Load command #{idx} header exceeds sizeofcmds"));
        }
        let cmd = read_u32(data, pos, be);
        let cmdsize = read_u32(data, pos + 4, be) as usize;
        if cmdsize < 8 || pos + cmdsize > cmds_end {
            return Err(format!("Invalid load command #{idx} size={cmdsize} at {pos}"));
        }

        if cmd == LC_SEGMENT_64 {
            if cmdsize < 72 {
                return Err(format!("LC_SEGMENT_64 too small ({cmdsize} bytes)"));
            }
            let seg_raw = &data[pos + 8..pos + 24];
            let nul = seg_raw.iter().position(|&b| b == 0).unwrap_or(16);
            let segname = String::from_utf8_lossy(&seg_raw[..nul]).into_owned();
            let vmsize = read_u64(data, pos + 32, be);
            let fileoff = read_u64(data, pos + 40, be);
            let filesize = read_u64(data, pos + 48, be);
            if segname == "__LINKEDIT" {
                linkedit_pos = Some(pos);
                linkedit_vmsize = vmsize;
                linkedit_fileoff = fileoff;
                linkedit_filesize = filesize;
            } else if filesize > 0 {
                other_segments.push((segname, fileoff, filesize));
            }
        } else if cmd == LC_SYMTAB {
            if cmdsize < 24 {
                return Err(format!("LC_SYMTAB too small ({cmdsize} bytes)"));
            }
            symtab_pos = Some(pos);
            let symoff = read_u32(data, pos + 8, be) as u64;
            let nsyms = read_u32(data, pos + 12, be) as u64;
            stroff = read_u32(data, pos + 16, be) as u64;
            strsize = read_u32(data, pos + 20, be) as u64;
            table_refs.push(TableRef {
                field_pos: pos + 8,
                is_u64: false,
                offset: symoff,
                size: nsyms * 16,
                kind: "symtab.sym".to_string(),
            });
            table_refs.push(TableRef {
                field_pos: pos + 16,
                is_u64: false,
                offset: stroff,
                size: strsize,
                kind: "symtab.str".to_string(),
            });
        } else if cmd == LC_DYSYMTAB {
            if cmdsize < 80 {
                return Err(format!("LC_DYSYMTAB too small ({cmdsize} bytes)"));
            }
            for &(off_rel, cnt_rel, elem_sz, label) in DYSYMTAB_SPECS {
                let t_off = read_u32(data, pos + off_rel, be) as u64;
                let t_cnt = read_u32(data, pos + cnt_rel, be) as u64;
                table_refs.push(TableRef {
                    field_pos: pos + off_rel,
                    is_u64: false,
                    offset: t_off,
                    size: t_cnt * elem_sz,
                    kind: label.to_string(),
                });
            }
        } else if cmd == LC_DYLD_INFO || cmd == LC_DYLD_INFO_ONLY {
            if cmdsize < 48 {
                return Err(format!("LC_DYLD_INFO too small ({cmdsize} bytes)"));
            }
            for &(off_rel, sz_rel, label) in DYLD_INFO_SPECS {
                let t_off = read_u32(data, pos + off_rel, be) as u64;
                let t_sz = read_u32(data, pos + sz_rel, be) as u64;
                table_refs.push(TableRef {
                    field_pos: pos + off_rel,
                    is_u64: false,
                    offset: t_off,
                    size: t_sz,
                    kind: label.to_string(),
                });
            }
        } else if is_linkedit_data_cmd(cmd) {
            if cmdsize < 16 {
                return Err(format!(
                    "linkedit_data_command 0x{cmd:x} too small ({cmdsize} bytes)"
                ));
            }
            let d_off = read_u32(data, pos + 8, be) as u64;
            let d_sz = read_u32(data, pos + 12, be) as u64;
            let kind = if cmd == LC_CODE_SIGNATURE {
                codesig_pos = Some(pos);
                cs_off = d_off;
                cs_size = d_sz;
                "code_signature".to_string()
            } else {
                format!("linkedit_data_0x{cmd:x}")
            };
            table_refs.push(TableRef {
                field_pos: pos + 8,
                is_u64: false,
                offset: d_off,
                size: d_sz,
                kind,
            });
        } else if cmd == LC_TWOLEVEL_HINTS {
            if cmdsize < 16 {
                return Err(format!("LC_TWOLEVEL_HINTS too small ({cmdsize} bytes)"));
            }
            let h_off = read_u32(data, pos + 8, be) as u64;
            let h_cnt = read_u32(data, pos + 12, be) as u64;
            table_refs.push(TableRef {
                field_pos: pos + 8,
                is_u64: false,
                offset: h_off,
                size: h_cnt * 4,
                kind: "twolevel_hints".to_string(),
            });
        } else if cmd == LC_NOTE {
            if cmdsize < 40 {
                return Err(format!("LC_NOTE too small ({cmdsize} bytes)"));
            }
            let n_off = read_u64(data, pos + 24, be);
            let n_sz = read_u64(data, pos + 32, be);
            table_refs.push(TableRef {
                field_pos: pos + 24,
                is_u64: true,
                offset: n_off,
                size: n_sz,
                kind: "note".to_string(),
            });
        } else if cmd == LC_BUILD_VERSION && cmdsize >= 24 {
            build_platform = Some(read_u32(data, pos + 8, be));
        } else if build_platform.is_none()
            && matches!(cmd, 0x24 | 0x25 | 0x2F | 0x30)
            && cmdsize >= 16
        {
            build_platform = Some(match cmd {
                0x24 => PLATFORM_MACOS,
                0x25 => PLATFORM_IOS,
                0x2F => PLATFORM_TVOS,
                0x30 => PLATFORM_WATCHOS,
                _ => 0,
            });
        }

        pos += cmdsize;
    }

    let Some(symtab_p) = symtab_pos else {
        return Ok(None);
    };
    // Apple macOS dyld & codesign accept 4-byte-aligned LC_SYMTAB.stroff (e.g. Go CGO_ENABLED=0),
    // whereas iOS/tvOS/watchOS/visionOS dyld4 enforces 8-byte alignment.
    let required_stroff_align: u64 = if build_platform == Some(PLATFORM_MACOS) {
        4
    } else {
        8
    };
    if strsize == 0 || stroff == 0 || (stroff % required_stroff_align) == 0 {
        return Ok(None);
    }

    let Some(le_pos) = linkedit_pos else {
        return Err("Cannot align LC_SYMTAB.stroff: missing LC_SEGMENT_64(__LINKEDIT)".to_string());
    };

    let linkedit_end = linkedit_fileoff.saturating_add(linkedit_filesize);
    if linkedit_end > nbytes as u64 {
        return Err(format!(
            "__LINKEDIT out of bounds: {linkedit_fileoff}+{linkedit_filesize} > {nbytes}"
        ));
    }
    if stroff < linkedit_fileoff || stroff.saturating_add(strsize) > linkedit_end {
        return Err(format!(
            "LC_SYMTAB string pool [{stroff}..{}) outside __LINKEDIT [{linkedit_fileoff}..{linkedit_end})",
            stroff + strsize
        ));
    }

    for (segname, seg_off, seg_sz) in &other_segments {
        let seg_end = seg_off.saturating_add(*seg_sz);
        if *seg_off >= stroff || seg_end > stroff {
            return Err(format!(
                "Non-__LINKEDIT segment {segname:?} [{seg_off}..{seg_end}) overlaps or follows LC_SYMTAB.stroff=0x{stroff:08x}"
            ));
        }
    }

    for tr in &table_refs {
        if tr.size == 0 {
            continue;
        }
        if tr.offset.saturating_add(tr.size) > nbytes as u64 {
            return Err(format!(
                "Mach-O table {} [{}..{}) exceeds file size {nbytes}",
                tr.kind,
                tr.offset,
                tr.offset + tr.size
            ));
        }
        if tr.kind == "symtab.str" {
            continue;
        }
        if tr.offset < stroff && tr.offset.saturating_add(tr.size) > stroff {
            return Err(format!(
                "Mach-O table {} [{}..{}) crosses LC_SYMTAB.stroff=0x{stroff:08x}",
                tr.kind,
                tr.offset,
                tr.offset + tr.size
            ));
        }
    }

    let pad = (8 - (stroff % 8)) % 8;
    let stroff_u = stroff as usize;
    let strsize_u = strsize as usize;
    let pad_u = pad as usize;

    // Zero-growth fast path: if LC_CODE_SIGNATURE follows strtab with >= pad zero gap
    if codesig_pos.is_some() && cs_size > 0 && cs_off >= stroff + strsize {
        let gap = cs_off - (stroff + strsize);
        let gap_slice = &data[stroff_u + strsize_u..cs_off as usize];
        if gap >= pad && gap_slice.iter().all(|&b| b == 0) {
            let intervening = table_refs.iter().any(|tr| {
                tr.size > 0 && tr.kind != "symtab.str" && tr.offset >= stroff && tr.offset < cs_off
            });
            if !intervening {
                let mut buf = data.to_vec();
                buf.copy_within(stroff_u..stroff_u + strsize_u, stroff_u + pad_u);
                buf[stroff_u..stroff_u + pad_u].fill(0);
                write_u32(&mut buf, symtab_p + 16, (stroff + pad) as u32, be);
                return Ok(Some(buf));
            }
        }
    }

    // General insertion path
    let mut buf = Vec::with_capacity(nbytes + pad_u + 16);
    buf.extend_from_slice(&data[..stroff_u]);
    buf.resize(stroff_u + pad_u, 0);
    buf.extend_from_slice(&data[stroff_u..]);
    let mut total_added = pad;

    for tr in &mut table_refs {
        if tr.kind == "symtab.str" || (tr.offset > 0 && tr.offset >= stroff) {
            let new_off = tr.offset + pad;
            tr.offset = new_off;
            if tr.is_u64 {
                write_u64(&mut buf, tr.field_pos, new_off, be);
            } else {
                write_u32(&mut buf, tr.field_pos, new_off as u32, be);
            }
        }
    }

    // Re-align LC_CODE_SIGNATURE to 16 bytes with `cs_off >= stroff` guard
    if let Some(cs_pos) = codesig_pos {
        if cs_size > 0 && cs_off >= stroff {
            let cur_cs_off = read_u32(&buf, cs_pos + 8, be) as u64;
            if cur_cs_off % 16 != 0 {
                let cs_pad = (16 - (cur_cs_off % 16)) % 16;
                let cs_pad_u = cs_pad as usize;
                let cur_cs_u = cur_cs_off as usize;
                let mut new_buf = Vec::with_capacity(buf.len() + cs_pad_u);
                new_buf.extend_from_slice(&buf[..cur_cs_u]);
                new_buf.resize(cur_cs_u + cs_pad_u, 0);
                new_buf.extend_from_slice(&buf[cur_cs_u..]);
                buf = new_buf;
                total_added += cs_pad;

                for tr in &mut table_refs {
                    if tr.offset > 0 && tr.offset >= cur_cs_off {
                        let new_off = tr.offset + cs_pad;
                        tr.offset = new_off;
                        if tr.is_u64 {
                            write_u64(&mut buf, tr.field_pos, new_off, be);
                        } else {
                            write_u32(&mut buf, tr.field_pos, new_off as u32, be);
                        }
                    }
                }
            }
        
        }
    }

    let new_filesize = linkedit_filesize + total_added;
    let page_sz = page_size_for_cputype(cputype);
    let min_vmsize = align_up(new_filesize, page_sz);
    let new_vmsize = align_up(linkedit_vmsize.max(min_vmsize), page_sz);
    write_u64(&mut buf, le_pos + 32, new_vmsize, be);
    write_u64(&mut buf, le_pos + 48, new_filesize, be);

    Ok(Some(buf))
}

/// Align thin 64-bit or Universal/Fat Mach-O bytes; skips static `.a` archives and non-Mach-O.
pub fn align_macho64_linkedit_stroff_bytes(data: &[u8]) -> Result<Option<Vec<u8>>, String> {
    if data.len() < 8 || &data[..8] == AR_MAGIC {
        return Ok(None);
    }
    let be_magic = u32::from_be_bytes(data[0..4].try_into().unwrap());
    let le_magic = u32::from_le_bytes(data[0..4].try_into().unwrap());

    if matches!(be_magic, FAT_MAGIC | FAT_MAGIC_64) || matches!(le_magic, FAT_MAGIC | FAT_MAGIC_64)
    {
        let (fat_be, is_fat64) = if matches!(be_magic, FAT_MAGIC | FAT_MAGIC_64) {
            (true, be_magic == FAT_MAGIC_64)
        } else {
            (false, le_magic == FAT_MAGIC_64)
        };
        let fat_magic_val = read_u32(data, 0, fat_be);
        let nfat = read_u32(data, 4, fat_be) as usize;
        if nfat == 0 || nfat > 64 {
            return Ok(None);
        }
        let entry_sz = if is_fat64 { 32 } else { 20 };
        let header_end = 8 + nfat * entry_sz;
        if header_end > data.len() {
            return Ok(None);
        }

        let mut slices_meta: Vec<(u32, u32, u64, u64, u32, u32)> = Vec::with_capacity(nfat);
        for idx in 0..nfat {
            let eoff = 8 + idx * entry_sz;
            let cpu = read_u32(data, eoff, fat_be);
            let sub = read_u32(data, eoff + 4, fat_be);
            let (sl_off, sl_sz, align_bits, resv) = if is_fat64 {
                (
                    read_u64(data, eoff + 8, fat_be),
                    read_u64(data, eoff + 16, fat_be),
                    read_u32(data, eoff + 24, fat_be),
                    read_u32(data, eoff + 28, fat_be),
                )
            } else {
                (
                    read_u32(data, eoff + 8, fat_be) as u64,
                    read_u32(data, eoff + 12, fat_be) as u64,
                    read_u32(data, eoff + 16, fat_be),
                    0,
                )
            };
            if sl_off < header_end as u64 || sl_off.saturating_add(sl_sz) > data.len() as u64 {
                return Ok(None);
            }
            if sl_sz >= 8 && &data[sl_off as usize..sl_off as usize + 8] == AR_MAGIC {
                return Ok(None);
            }
            slices_meta.push((cpu, sub, sl_off, sl_sz, align_bits, resv));
        }

        let mut any_changed = false;
        let mut updated_slices: Vec<(u32, u32, u32, u32, Vec<u8>)> = Vec::with_capacity(nfat);
        for (cpu, sub, sl_off, sl_sz, align_bits, resv) in slices_meta {
            let raw_slice = &data[sl_off as usize..(sl_off + sl_sz) as usize];
            if let Some(new_sl) = align_thin_macho64_linkedit_stroff(raw_slice)? {
                any_changed = true;
                updated_slices.push((cpu, sub, align_bits, resv, new_sl));
            } else {
                updated_slices.push((cpu, sub, align_bits, resv, raw_slice.to_vec()));
            }
        }

        if !any_changed {
            return Ok(None);
        }

        let mut out = vec![0u8; header_end];
        write_u32(&mut out, 0, fat_magic_val, fat_be);
        write_u32(&mut out, 4, nfat as u32, fat_be);
        let mut cursor = header_end as u64;
        let mut new_entries: Vec<(u32, u32, u64, u64, u32, u32)> = Vec::with_capacity(nfat);

        for (cpu, sub, align_bits, resv, sl_bytes) in updated_slices {
            let safe_bits = if align_bits <= 20 { align_bits } else { 14 };
            let step = 1u64 << safe_bits;
            let aligned_off = align_up(cursor, step);
            if aligned_off as usize > out.len() {
                out.resize(aligned_off as usize, 0);
            }
            let sz = sl_bytes.len() as u64;
            out.extend_from_slice(&sl_bytes);
            new_entries.push((cpu, sub, aligned_off, sz, align_bits, resv));
            cursor = aligned_off + sz;
        }

        for (idx, (cpu, sub, sl_off, sl_sz, align_bits, resv)) in new_entries.into_iter().enumerate()
        {
            let eoff = 8 + idx * entry_sz;
            write_u32(&mut out, eoff, cpu, fat_be);
            write_u32(&mut out, eoff + 4, sub, fat_be);
            if is_fat64 {
                write_u64(&mut out, eoff + 8, sl_off, fat_be);
                write_u64(&mut out, eoff + 16, sl_sz, fat_be);
                write_u32(&mut out, eoff + 24, align_bits, fat_be);
                write_u32(&mut out, eoff + 28, resv, fat_be);
            } else {
                if sl_off > u32::MAX as u64 || sl_sz > u32::MAX as u64 {
                    return Err(format!(
                        "Fat32 slice overflow after alignment (offset={sl_off}, size={sl_sz})"
                    ));
                }
                write_u32(&mut out, eoff + 8, sl_off as u32, fat_be);
                write_u32(&mut out, eoff + 12, sl_sz as u32, fat_be);
                write_u32(&mut out, eoff + 16, align_bits, fat_be);
            }
        }
        return Ok(Some(out));
    }

    if le_magic == MH_MAGIC_64 || be_magic == MH_MAGIC_64 {
        return align_thin_macho64_linkedit_stroff(data);
    }

    Ok(None)
}

pub fn is_linked_macho_file(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() < 16 {
        return false;
    }
    if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
        if matches!(
            ext.to_ascii_lowercase().as_str(),
            "o" | "a" | "bc" | "class"
        ) {
            return false;
        
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    let raw_map = {
        let Ok(fh) = File::open(path) else {
            return false;
        };
        let Ok(mmap) = (unsafe { Mmap::map(&fh) }) else {
            return false;
        };
        mmap
    };
    #[cfg(not(target_arch = "wasm32"))]
    let mmap: &[u8] = &raw_map;
    #[cfg(target_arch = "wasm32")]
    let Ok(raw_vec) = fs::read(path) else {
        return false;
    };
    #[cfg(target_arch = "wasm32")]
    let mmap: &[u8] = &raw_vec;
    let magic_le = u32::from_le_bytes(mmap[0..4].try_into().unwrap());
    let magic_be = u32::from_be_bytes(mmap[0..4].try_into().unwrap());
    if magic_le == MH_MAGIC_64 {
        let ft = u32::from_le_bytes(mmap[12..16].try_into().unwrap());
        return ft != MH_OBJECT;
    }
    if magic_be == MH_MAGIC_64 {
        let ft = u32::from_be_bytes(mmap[12..16].try_into().unwrap());
        return ft != MH_OBJECT;
    }
    if matches!(magic_be, FAT_MAGIC | FAT_MAGIC_64) || matches!(magic_le, FAT_MAGIC | FAT_MAGIC_64)
    {
        let fat_be = matches!(magic_be, FAT_MAGIC | FAT_MAGIC_64);
        let is_fat64 = magic_be == FAT_MAGIC_64 || magic_le == FAT_MAGIC_64;
        let nfat = read_u32(mmap, 4, fat_be) as usize;
        if nfat == 0 || nfat > 16 {
            return false;
        }
        let sl_off = if is_fat64 && mmap.len() >= 24 {
            read_u64(mmap, 16, fat_be) as usize
        } else if !is_fat64 && mmap.len() >= 20 {
            read_u32(mmap, 16, fat_be) as usize
        } else {
            return false;
        };
        if sl_off == 0 || sl_off + 16 > mmap.len() {
            return false;
        }
        let s_le = u32::from_le_bytes(mmap[sl_off..sl_off + 4].try_into().unwrap());
        let s_be = u32::from_be_bytes(mmap[sl_off..sl_off + 4].try_into().unwrap());
        if s_le == MH_MAGIC_64 {
            return u32::from_le_bytes(mmap[sl_off + 12..sl_off + 16].try_into().unwrap())
                != MH_OBJECT;
        }
        if s_be == MH_MAGIC_64 {
            return u32::from_be_bytes(mmap[sl_off + 12..sl_off + 16].try_into().unwrap())
                != MH_OBJECT;
        }
        return false;
    }
    false
}

pub fn align_macho_file_in_place(path: &Path, check_only: bool) -> Result<bool, String> {
    if !is_linked_macho_file(path) {
        return Ok(false);
    }
    // Map, inspect/align, and drop Mmap BEFORE replacing on Windows!
    #[cfg(not(target_arch = "wasm32"))]
    let updated_opt = {
        let fh = File::open(path)
            .map_err(|e| format!("Failed opening {}: {e}", path.display()))?;
        let mmap = unsafe { Mmap::map(&fh) }
            .map_err(|e| format!("Failed mmap on {}: {e}", path.display()))?;
        align_macho64_linkedit_stroff_bytes(&mmap)?
    };
    #[cfg(target_arch = "wasm32")]
    let updated_opt = {
        let data = fs::read(path)
            .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
        align_macho64_linkedit_stroff_bytes(&data)?
    };

    let Some(updated) = updated_opt else {
        return Ok(false);
    };
    if check_only {
        return Ok(true);
    }

    let orig_perms = fs::metadata(path).ok().map(|m| m.permissions());
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("macho");
    let tmp = parent.join(format!(
        ".{fname}.align.{}.{}",
        safe_process_id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    fs::write(&tmp, &updated)
        .map_err(|e| format!("Failed writing aligned temp file {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    if let Some(perms) = orig_perms {
        let _ = fs::set_permissions(&tmp, perms);
    }
    #[cfg(not(unix))]
    let _ = orig_perms;

    if let Err(e) = fs::rename(&tmp, path) {
        // Windows fallback if destination is read-only or needs explicit remove
        let _ = fs::remove_file(path);
        if let Err(e2) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(format!(
                "Failed replacing {} with aligned Mach-O: {e} / {e2}",
                path.display()
            ));
        }
    }
    Ok(true)
}

#[derive(Debug, Serialize)]
pub struct MachoAlignReport {
    pub ok: bool,
    pub scanned: u64,
    pub aligned_count: u64,
    pub aligned_paths: Vec<String>,
    pub elapsed_ms: f64,
}

pub fn run_macho_align(paths: &[PathBuf], check_only: bool) -> Result<MachoAlignReport, String> {
    let t0 = Instant::now();
    let mut candidates: Vec<PathBuf> = Vec::new();
    for root in paths {
        let Ok(meta) = fs::symlink_metadata(root) else {
            return Err(format!("Path does not exist: {}", root.display()));
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            if is_linked_macho_file(root) {
                candidates.push(root.clone());
            }
        } else if meta.is_dir() {
            for ent in crate::constants::safe_walk_dir_filtered(root, false, |e| {
                !(e.is_dir()
                    && e.file_name_str()
                        .is_some_and(|n| n.to_ascii_lowercase().ends_with(".dsym")))
            }) {
                if !ent.is_symlink && ent.is_file() && is_linked_macho_file(&ent.path) {
                    candidates.push(ent.path);
                }
            }
        }
    }
    candidates.sort();
    let scanned = candidates.len() as u64;

    #[cfg(not(target_arch = "wasm32"))]
    let cand_iter = candidates.par_iter();
    #[cfg(target_arch = "wasm32")]
    let cand_iter = candidates.iter();
    let results: Vec<Result<Option<String>, String>> = cand_iter
        .map(|p| {
            let changed = align_macho_file_in_place(p, check_only)?;
            Ok(if changed {
                Some(p.to_string_lossy().into_owned())
            } else {
                None
            })
        })
        .collect();

    let mut aligned_paths = Vec::new();
    for r in results {
        if let Some(p) = r? {
            aligned_paths.push(p);
        }
    }
    aligned_paths.sort();

    Ok(MachoAlignReport {
        ok: true,
        scanned,
        aligned_count: aligned_paths.len() as u64,
        aligned_paths,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

// ---------------------------------------------------------------------------
// Mach-O Verification & Linkage / F25 / SuperBlob Audit
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct SegmentInfo {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DylibDep {
    pub cmd: u32,
    pub path: String,
    pub is_weak: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MachoSliceReport {
    pub arch: String,
    pub cputype: u32,
    pub cpusubtype: u32,
    pub filetype: u32,
    pub filetype_name: String,
    pub build_platform: Option<u32>,
    pub build_platform_name: Option<String>,
    pub minos: Option<String>,
    pub sdk: Option<String>,
    pub symtab_stroff: Option<u32>,
    pub symtab_strsize: u32,
    pub stroff_aligned: bool,
    pub has_code_signature: bool,
    pub has_code_directory: bool,
    pub has_entitlements_slot: bool,
    pub rpaths: Vec<String>,
    pub dylibs: Vec<DylibDep>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MachoFileReport {
    pub path: String,
    pub is_universal: bool,
    pub archs: Vec<String>,
    pub signed: bool,
    pub slices: Vec<MachoSliceReport>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthenticUiReport {
    pub detected_stack: String,
    pub requested_stack: String,
    pub main_binary_bytes: u64,
    pub engine_payload_bytes: u64,
    pub has_flutter_framework: bool,
    pub has_app_framework_or_kernel_blob: bool,
    pub has_react_linkage: bool,
    pub passed: bool,
}

#[derive(Debug, Serialize)]
pub struct MachoVerifyReport {
    pub ok: bool,
    pub elapsed_ms: f64,
    pub verified_count: u64,
    pub files: Vec<MachoFileReport>,
    pub errors: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authentic_ui: Option<AuthenticUiReport>,
}

#[derive(Debug, Clone)]
pub struct MachoVerifyOptions {
    pub paths: Vec<PathBuf>,
    pub expected_archs: Option<Vec<String>>,
    pub expected_platforms: Option<Vec<u32>>,
    pub allowed_filetypes: Option<Vec<u32>>,
    pub require_codesign: bool,
    pub strict_codesign: bool,
    pub check_linkage: bool,
    pub check_nested: bool,
    pub bundle_root: Option<PathBuf>,
    pub executable_dir: Option<PathBuf>,
    pub entitlements_path: Option<PathBuf>,
    pub require_authentic_ui: bool,
    pub ui_stack: String,
    pub min_bytes: Option<u64>,
}

fn decode_packed_version(raw: u32) -> String {
    format!("{}.{}.{}", (raw >> 16) & 0xFFFF, (raw >> 8) & 0xFF, raw & 0xFF)
}

fn read_lc_str(data: &[u8], cmd_pos: usize, cmdsize: usize, str_off: usize, label: &str) -> Result<String, String> {
    if str_off < 8 || str_off >= cmdsize {
        return Err(format!(
            "{label}: load command string offset {str_off} out of bounds (cmdsize={cmdsize})"
        ));
    }
    let slice = &data[cmd_pos + str_off..cmd_pos + cmdsize];
    let end = memchr(0, slice).unwrap_or(slice.len());
    Ok(String::from_utf8_lossy(&slice[..end]).into_owned())
}

fn inspect_superblob(
    data: &[u8],
    cs_abs_off: usize,
    cs_size: usize,
    label: &str,
    strict: bool,
) -> Result<(bool, Option<Vec<u8>>), String> {
    if cs_size < 12 || cs_abs_off.saturating_add(cs_size) > data.len() {
        return Err(format!(
            "{label}: LC_CODE_SIGNATURE SuperBlob truncated (size={cs_size})"
        ));
    }
    let sb_magic = read_u32(data, cs_abs_off, true);
    let sb_length = read_u32(data, cs_abs_off + 4, true) as usize;
    let sb_count = read_u32(data, cs_abs_off + 8, true) as usize;

    if sb_magic != CSMAGIC_EMBEDDED_SIGNATURE {
        return Err(format!(
            "{label}: invalid CS_SuperBlob magic 0x{sb_magic:08x} (expected 0x{CSMAGIC_EMBEDDED_SIGNATURE:08x})"
        ));
    }
    if sb_length == 0 && sb_count == 0 && !strict {
        return Ok((false, None));
    }
    if sb_length < 12 || sb_length > cs_size {
        return Err(format!(
            "{label}: CS_SuperBlob length {sb_length} out of bounds (datasize={cs_size})"
        ));
    }
    let table_end = 12usize.saturating_add(sb_count.saturating_mul(8));
    if table_end > sb_length {
        return Err(format!(
            "{label}: CS_SuperBlob blob index table ({sb_count} entries) exceeds length {sb_length}"
        ));
    }

    let mut has_code_dir = false;
    let mut entitlements_xml: Option<Vec<u8>> = None;

    for idx in 0..sb_count {
        let idx_off = cs_abs_off + 12 + idx * 8;
        let blob_type = read_u32(data, idx_off, true);
        let blob_offset = read_u32(data, idx_off + 4, true) as usize;
        if blob_offset < table_end || blob_offset + 8 > sb_length {
            return Err(format!(
                "{label}: CS_BlobIndex #{idx} (slot={blob_type}) offset {blob_offset} out of bounds"
            ));
        }
        let sub_magic = read_u32(data, cs_abs_off + blob_offset, true);
        let sub_length = read_u32(data, cs_abs_off + blob_offset + 4, true) as usize;
        if sub_length < 8 || blob_offset + sub_length > sb_length {
            return Err(format!(
                "{label}: CS_BlobIndex #{idx} (slot={blob_type}) length {sub_length} out of bounds"
            ));
        }
        if blob_type == CSSLOT_CODEDIRECTORY || sub_magic == CSMAGIC_CODEDIRECTORY {
            if blob_type == CSSLOT_CODEDIRECTORY && sub_magic != CSMAGIC_CODEDIRECTORY {
                return Err(format!(
                    "{label}: CSSLOT_CODEDIRECTORY (slot 0) has invalid magic 0x{sub_magic:08x} (expected 0x{CSMAGIC_CODEDIRECTORY:08x})"
                ));
            }
            has_code_dir = true;
        } else if blob_type == CSSLOT_ENTITLEMENTS && sub_magic == CSMAGIC_EMBEDDED_ENTITLEMENTS {
            entitlements_xml =
                Some(data[cs_abs_off + blob_offset + 8..cs_abs_off + blob_offset + sub_length].to_vec());
        }
    }

    if !has_code_dir {
        return Err(format!(
            "{label}: CS_SuperBlob missing valid CodeDirectory (slot={CSSLOT_CODEDIRECTORY}, magic=0x{CSMAGIC_CODEDIRECTORY:08x})"
        ));
    }

    Ok((has_code_dir, entitlements_xml))
}

fn validate_linkedit_trailing(
    segments: &[SegmentInfo],
    slice_size: u64,
    cs_off: u64,
    cs_size: u64,
    label: &str,
) -> Result<(), String> {
    if segments.is_empty() {
        return Ok(());
    }
    let Some(linkedit) = segments.iter().rev().find(|s| s.name == "__LINKEDIT") else {
        return Err(format!(
            "{label}: signed Mach-O slice is missing __LINKEDIT segment"
        ));
    };
    let le_end = linkedit.fileoff.saturating_add(linkedit.filesize);
    if le_end > slice_size {
        return Err(format!(
            "{label}: __LINKEDIT segment end ({le_end}) exceeds slice size ({slice_size})"
        ));
    }
    for seg in segments {
        if std::ptr::eq(seg, linkedit) || seg.filesize == 0 {
            continue;
        }
        let seg_end = seg.fileoff.saturating_add(seg.filesize);
        if seg_end > le_end || seg.fileoff > linkedit.fileoff {
            return Err(format!(
                "{label}: __LINKEDIT (fileoff={}, end={le_end}) is not the final segment (segment {:?} has fileoff={}, end={seg_end})",
                linkedit.fileoff, seg.name, seg.fileoff
            ));
        }
    }
    if cs_off < linkedit.fileoff || cs_off.saturating_add(cs_size) > le_end {
        return Err(format!(
            "{label}: LC_CODE_SIGNATURE ({cs_off}..{}) is outside __LINKEDIT ({}..{le_end})",
            cs_off + cs_size,
            linkedit.fileoff
        ));
    }
    if slice_size.saturating_sub(le_end) > 16 {
        return Err(format!(
            "{label}: __LINKEDIT ends at {le_end}, leaving {} unclaimed trailing bytes before slice end {slice_size}",
            slice_size - le_end
        ));
    }
    Ok(())
}

fn parse_thin_macho64(
    data: &[u8],
    slice_offset: usize,
    slice_size: usize,
    label: &str,
    strict_cs: bool,
) -> Result<(MachoSliceReport, Option<Vec<u8>>), String> {
    if slice_size < 32 || slice_offset.saturating_add(slice_size) > data.len() {
        return Err(format!(
            "{label}: truncated Mach-O 64-bit slice (offset={slice_offset}, size={slice_size})"
        ));
    }
    let raw_le = u32::from_le_bytes(data[slice_offset..slice_offset + 4].try_into().unwrap());
    let raw_be = u32::from_be_bytes(data[slice_offset..slice_offset + 4].try_into().unwrap());
    let be = if raw_le == MH_MAGIC_64 {
        false
    } else if raw_be == MH_MAGIC_64 {
        true
    } else {
        return Err(format!(
            "{label}: expected MH_MAGIC_64 (0x{MH_MAGIC_64:08x}), got 0x{raw_le:08x}"
        ));
    };

    let cputype = read_u32(data, slice_offset + 4, be);
    let cpusubtype = read_u32(data, slice_offset + 8, be);
    let filetype = read_u32(data, slice_offset + 12, be);
    let ncmds = read_u32(data, slice_offset + 16, be) as usize;
    let sizeofcmds = read_u32(data, slice_offset + 20, be) as usize;

    let cmds_start = slice_offset + 32;
    let cmds_end = cmds_start.saturating_add(sizeofcmds);
    let slice_end = slice_offset + slice_size;
    if cmds_end > slice_end {
        return Err(format!(
            "{label}: sizeofcmds ({sizeofcmds}) exceeds slice size ({slice_size})"
        ));
    }

    let mut build_platform: Option<u32> = None;
    let mut minos: Option<String> = None;
    let mut sdk: Option<String> = None;
    let mut has_cs = false;
    let mut cs_off: Option<u32> = None;
    let mut cs_size: Option<u32> = None;
    let mut symtab_stroff: Option<u32> = None;
    let mut symtab_strsize = 0u32;
    let mut segments: Vec<SegmentInfo> = Vec::new();
    let mut rpaths: Vec<String> = Vec::new();
    let mut dylibs: Vec<DylibDep> = Vec::new();

    let mut pos = cmds_start;
    for idx in 0..ncmds {
        if pos + 8 > cmds_end {
            return Err(format!("{label}: load command #{idx} header exceeds sizeofcmds"));
        }
        let cmd = read_u32(data, pos, be);
        let cmdsize = read_u32(data, pos + 4, be) as usize;
        if cmdsize < 8 || pos + cmdsize > cmds_end {
            return Err(format!(
                "{label}: invalid load command #{idx} size {cmdsize} at offset {pos}"
            ));
        }

        if cmd == LC_SEGMENT_64 {
            if cmdsize < 72 {
                return Err(format!("{label}: LC_SEGMENT_64 too small ({cmdsize} bytes)"));
            }
            let raw = &data[pos + 8..pos + 24];
            let nul = memchr(0, raw).unwrap_or(16);
            segments.push(SegmentInfo {
                name: String::from_utf8_lossy(&raw[..nul]).into_owned(),
                vmaddr: read_u64(data, pos + 24, be),
                vmsize: read_u64(data, pos + 32, be),
                fileoff: read_u64(data, pos + 40, be),
                filesize: read_u64(data, pos + 48, be),
            });
        } else if cmd == LC_BUILD_VERSION {
            if cmdsize < 24 {
                return Err(format!(
                    "{label}: LC_BUILD_VERSION too small ({cmdsize} bytes)"
                ));
            }
            build_platform = Some(read_u32(data, pos + 8, be));
            minos = Some(decode_packed_version(read_u32(data, pos + 12, be)));
            sdk = Some(decode_packed_version(read_u32(data, pos + 16, be)));
        } else if matches!(cmd, 0x24 | 0x25 | 0x2F | 0x30) && build_platform.is_none() {
            if cmdsize >= 16 {
                build_platform = Some(match cmd {
                    0x24 => PLATFORM_MACOS,
                    0x25 => PLATFORM_IOS,
                    0x2F => PLATFORM_TVOS,
                    _ => PLATFORM_WATCHOS,
                });
                minos = Some(decode_packed_version(read_u32(data, pos + 8, be)));
                sdk = Some(decode_packed_version(read_u32(data, pos + 12, be)));
            }
        } else if cmd == LC_SYMTAB {
            if cmdsize < 24 {
                return Err(format!("{label}: LC_SYMTAB too small ({cmdsize} bytes)"));
            }
            symtab_stroff = Some(read_u32(data, pos + 16, be));
            symtab_strsize = read_u32(data, pos + 20, be);
        } else if cmd == LC_CODE_SIGNATURE {
            if cmdsize < 16 {
                return Err(format!(
                    "{label}: LC_CODE_SIGNATURE too small ({cmdsize} bytes)"
                ));
            }
            let dataoff = read_u32(data, pos + 8, be);
            let datasize = read_u32(data, pos + 12, be);
            if datasize == 0 || (dataoff as u64 + datasize as u64) > slice_size as u64 {
                return Err(format!(
                    "{label}: LC_CODE_SIGNATURE range invalid (dataoff={dataoff}, datasize={datasize}, slice_size={slice_size})"
                ));
            }
            has_cs = true;
            cs_off = Some(dataoff);
            cs_size = Some(datasize);
        } else if is_rpath_cmd(cmd) {
            if cmdsize < 12 {
                return Err(format!("{label}: LC_RPATH too small ({cmdsize} bytes)"));
            }
            let poff = read_u32(data, pos + 8, be) as usize;
            rpaths.push(read_lc_str(data, pos, cmdsize, poff, label)?);
        } else if is_dylib_load_cmd(cmd) {
            if cmdsize < 24 {
                return Err(format!(
                    "{label}: dylib load command 0x{cmd:x} too small ({cmdsize} bytes)"
                ));
            }
            let noff = read_u32(data, pos + 8, be) as usize;
            let dep_path = read_lc_str(data, pos, cmdsize, noff, label)?;
            dylibs.push(DylibDep {
                cmd,
                path: dep_path,
                is_weak: is_weak_dylib_cmd(cmd),
            });
        }
        pos += cmdsize;
    }

    let required_stroff_align: u32 = if build_platform == Some(PLATFORM_MACOS) {
        4
    } else {
        8
    };
    let stroff_aligned = !(matches!(filetype, MH_EXECUTE | MH_DYLIB | MH_BUNDLE)
        && symtab_strsize > 0
        && symtab_stroff.is_some_and(|o| o != 0 && (o % required_stroff_align) != 0));
    if !stroff_aligned {
        return Err(format!(
            "{label}: mis-aligned LINKEDIT string pool, fileOffset=0x{:08X}",
            symtab_stroff.unwrap_or(0)
        ));
    }

    let mut has_code_dir = false;
    let mut entitlements_xml: Option<Vec<u8>> = None;
    if has_cs {
        let co = cs_off.unwrap();
        let cs = cs_size.unwrap();
        validate_linkedit_trailing(&segments, slice_size as u64, co as u64, cs as u64, label)?;
        let (cd, ent) =
            inspect_superblob(data, slice_offset + co as usize, cs as usize, label, strict_cs)?;
        has_code_dir = cd;
        entitlements_xml = ent;
    }

    let slice_rep = MachoSliceReport {
        arch: cpu_type_name(cputype),
        cputype,
        cpusubtype,
        filetype,
        filetype_name: filetype_name(filetype),
        build_platform,
        build_platform_name: build_platform.map(platform_name),
        minos,
        sdk,
        symtab_stroff,
        symtab_strsize,
        stroff_aligned,
        has_code_signature: has_cs,
        has_code_directory: has_code_dir,
        has_entitlements_slot: entitlements_xml.is_some(),
        rpaths,
        dylibs,
    };
    Ok((slice_rep, entitlements_xml))
}

type ParsedMachoSlice = (MachoSliceReport, Option<Vec<u8>>);

pub fn parse_macho_bytes_raw(
    display_label: &str,
    data: &[u8],
    strict_cs: bool,
) -> Result<(bool, Vec<ParsedMachoSlice>), String> {
    if data.len() < 8 {
        return Err(format!(
            "{display_label}: buffer too small to be Mach-O ({} bytes)",
            data.len()
        ));
    }
    let be_magic = u32::from_be_bytes(data[0..4].try_into().unwrap());
    let le_magic = u32::from_le_bytes(data[0..4].try_into().unwrap());

    if matches!(be_magic, FAT_MAGIC | FAT_MAGIC_64) || matches!(le_magic, FAT_MAGIC | FAT_MAGIC_64)
    {
        let (fat_be, is_fat64) = if matches!(be_magic, FAT_MAGIC | FAT_MAGIC_64) {
            (true, be_magic == FAT_MAGIC_64)
        } else {
            (false, le_magic == FAT_MAGIC_64)
        };
        let nfat = read_u32(data, 4, fat_be) as usize;
        if nfat == 0 || nfat > 64 {
            return Err(format!(
                "{display_label}: invalid fat binary slice count ({nfat})"
            ));
        }
        let entry_sz = if is_fat64 { 32 } else { 20 };
        if 8 + nfat * entry_sz > data.len() {
            return Err(format!(
                "{display_label}: truncated fat arch table ({nfat} slices)"
            ));
        }
        let mut parsed = Vec::with_capacity(nfat);
        for idx in 0..nfat {
            let eoff = 8 + idx * entry_sz;
            let fat_cpu = read_u32(data, eoff, fat_be);
            let (sl_off, sl_sz) = if is_fat64 {
                (
                    read_u64(data, eoff + 8, fat_be) as usize,
                    read_u64(data, eoff + 16, fat_be) as usize,
                )
            } else {
                (
                    read_u32(data, eoff + 8, fat_be) as usize,
                    read_u32(data, eoff + 12, fat_be) as usize,
                )
            };
            let label = format!("{display_label}[slice {idx}]");
            let (slice_info, ent) = parse_thin_macho64(data, sl_off, sl_sz, &label, strict_cs)?;
            if slice_info.cputype != fat_cpu {
                return Err(format!(
                    "{label}: fat header cputype 0x{fat_cpu:08x} does not match Mach-O header cputype 0x{:08x}",
                    slice_info.cputype
                ));
            }
            parsed.push((slice_info, ent));
        }
        Ok((true, parsed))
    } else if le_magic == MH_MAGIC_64 || be_magic == MH_MAGIC_64 {
        let one = parse_thin_macho64(data, 0, data.len(), display_label, strict_cs)?;
        Ok((false, vec![one]))
    } else {
        Err(format!(
            "{display_label}: unrecognized Mach-O magic 0x{le_magic:08x} (BE 0x{be_magic:08x})"
        ))
    }
}

/// Zero-temp-file, 100% in-RAM thin64 / Fat32 / Fat64 Mach-O verifier (thread-safe & WASI-safe).
pub fn verify_macho_bytes_in_memory(
    label: &str,
    data: &[u8],
    require_codesign: bool,
    strict_codesign: bool,
) -> Result<MachoFileReport, String> {
    let (is_universal, parsed) = parse_macho_bytes_raw(label, data, strict_codesign)?;
    let opts = MachoVerifyOptions {
        paths: Vec::new(),
        expected_archs: None,
        expected_platforms: None,
        allowed_filetypes: None,
        require_codesign,
        strict_codesign,
        check_linkage: false,
        check_nested: false,
        bundle_root: None,
        executable_dir: None,
        entitlements_path: None,
        require_authentic_ui: false,
        ui_stack: String::new(),
        min_bytes: None,
    };
    verify_one_macho_constraints(Path::new(label), is_universal, &parsed, &opts, None, None)
}

fn parse_macho_file(
    file_path: &Path,
    strict_cs: bool,
) -> Result<(bool, Vec<ParsedMachoSlice>), String> {
    if !file_path.is_file() {
        return Err(format!("Mach-O file does not exist: {}", file_path.display()));
    }
    #[cfg(not(target_arch = "wasm32"))]
    let mmap = {
        let fh = File::open(file_path)
            .map_err(|e| format!("Failed opening {}: {e}", file_path.display()))?;
        let meta = fh
            .metadata()
            .map_err(|e| format!("Failed stat {}: {e}", file_path.display()))?;
        if meta.len() < 8 {
            return Err(format!(
                "{}: file too small to be Mach-O ({} bytes)",
                file_path.display(),
                meta.len()
            ));
        }
        unsafe { Mmap::map(&fh) }
            .map_err(|e| format!("Failed mmap {}: {e}", file_path.display()))?
    };
    #[cfg(not(target_arch = "wasm32"))]
    let data: &[u8] = &mmap;
    #[cfg(target_arch = "wasm32")]
    let raw_vec = {
        let raw = fs::read(file_path)
            .map_err(|e| format!("Failed reading {}: {e}", file_path.display()))?;
        if raw.len() < 8 {
            return Err(format!(
                "{}: file too small to be Mach-O ({} bytes)",
                file_path.display(),
                raw.len()
            ));
        }
        raw
    };
    #[cfg(target_arch = "wasm32")]
    let data: &[u8] = &raw_vec;

    let label = file_path.to_string_lossy();
    parse_macho_bytes_raw(&label, data, strict_cs)
}

fn lex_normalize(p: &Path) -> PathBuf {
    let stripped = strip_verbatim_prefix(p.to_path_buf());
    let abs = if stripped.is_absolute() {
        stripped
    } else if let Ok(cwd) = std::env::current_dir() {
        strip_verbatim_prefix(cwd).join(stripped)
    } else {
        stripped
    };

    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    let mut has_root = false;
    let mut prefix: Option<std::ffi::OsString> = None;
    for c in abs.components() {
        match c {
            std::path::Component::Prefix(pr) => prefix = Some(pr.as_os_str().to_os_string()),
            std::path::Component::RootDir => has_root = true,
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                stack.pop();
            }
            std::path::Component::Normal(n) => stack.push(n.to_os_string()),
        }
    }
    let mut out = PathBuf::new();
    if let Some(pr) = prefix {
        out.push(pr);
    }
    if has_root {
        out.push(std::path::MAIN_SEPARATOR.to_string());
    }
    for s in stack {
        out.push(s);
    }
    out
}

fn canonicalize_lex(p: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(p) {
        return strip_verbatim_prefix(c);
    }
    let norm = lex_normalize(p);
    if let Ok(c) = fs::canonicalize(&norm) {
        return strip_verbatim_prefix(c);
    }
    // Walk up to the deepest existing ancestor so symlinks / Windows 8.3 short names
    // match `fs::canonicalize(bundle_root)` identically even for non-existent children.
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = norm.as_path();
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            let mut rebuilt = strip_verbatim_prefix(canon_parent);
            for part in tail.into_iter().rev() {
                rebuilt.push(part);
            }
            return lex_normalize(&rebuilt);
        }
        if parent == cur {
            break;
        }
        cur = parent;
    }
    norm
}

fn is_within_root(cand: &Path, bundle_root: &Path) -> bool {
    let rc = canonicalize_lex(cand);
    let rr = canonicalize_lex(bundle_root);
    #[cfg(windows)]
    {
        let mut rc_iter = rc.components();
        for r_comp in rr.components() {
            let Some(c_comp) = rc_iter.next() else {
                return false;
            };
            let rs = r_comp.as_os_str().to_string_lossy().to_ascii_lowercase();
            let cs = c_comp.as_os_str().to_string_lossy().to_ascii_lowercase();
            if rs != cs {
                return false;
            }
        }
        true
    }
    #[cfg(not(windows))]
    {
        rc.starts_with(&rr)
    }
}

fn resolve_at_path(
    raw: &str,
    exec_dir: &Path,
    loader_dir: &Path,
    bundle_root: Option<&Path>,
    label: &str,
    kind: &str,
) -> Result<PathBuf, String> {
    let resolved = if raw == "@executable_path" || raw.starts_with("@executable_path/") {
        let rel = raw["@executable_path".len()..].trim_start_matches('/');
        if rel.is_empty() {
            canonicalize_lex(exec_dir)
        } else {
            canonicalize_lex(&exec_dir.join(rel))
        }
    } else if raw == "@loader_path" || raw.starts_with("@loader_path/") {
        let rel = raw["@loader_path".len()..].trim_start_matches('/');
        if rel.is_empty() {
            canonicalize_lex(loader_dir)
        } else {
            canonicalize_lex(&loader_dir.join(rel))
        }
    } else {
        return Err(format!(
            "{label}: invalid {kind} {raw:?} (must start with @executable_path or @loader_path)"
        ));
    };

    if let Some(root) = bundle_root {
        if !is_within_root(&resolved, root) {
            return Err(format!(
                "{label}: {kind} {raw:?} resolves to {}, escaping bundle root {}",
                resolved.display(),
                root.display()
            ));
        
        }
    }
    Ok(resolved)
}

fn read_macho_cputypes(
    path: &Path,
    cache: &Mutex<HashMap<PathBuf, HashSet<u32>>>,
) -> Result<HashSet<u32>, String> {
    let resolved = resolve_path_with_fallback(path, None)
        .unwrap_or_else(|_| lex_normalize_path(path));
    if let Some(hit) = cache.lock().unwrap().get(&resolved) {
        return Ok(hit.clone());
    }
    let (_, parsed) = parse_macho_file(&resolved, false)?;
    let cpus: HashSet<u32> = parsed.iter().map(|(s, _)| s.cputype).collect();
    cache.lock().unwrap().insert(resolved, cpus.clone());
    Ok(cpus)
}

fn check_f25_macos_only_framework_dep(
    dep: &DylibDep,
    build_platform: Option<u32>,
    label: &str,
) -> Result<(), String> {
    let Some(plat) = build_platform else {
        return Ok(());
    };
    if !EMBEDDED_APPLE_PLATFORMS.contains(&plat) {
        return Ok(());
    }
    if dep.is_weak {
        return Ok(());
    }
    let prefix = "/System/Library/Frameworks/";
    if let Some(rest) = dep.path.strip_prefix(prefix) {
        if let Some(fw_end) = rest.find(".framework/") {
            let fw_name = &rest[..fw_end];
            if is_macos_only_framework(fw_name) {
                return Err(format!(
                    "{label}: forbidden macOS-only framework dependency on {} (F25): {:?}",
                    platform_name(plat),
                    dep.path
                ));
            }
        
        }
    }
    Ok(())
}

fn verify_linkage_for_slices(
    binary: &Path,
    slices: &[MachoSliceReport],
    exec_dir: &Path,
    bundle_root: Option<&Path>,
    extra_rpath_dirs: &[PathBuf],
    arch_cache: &Mutex<HashMap<PathBuf, HashSet<u32>>>,
) -> Result<Vec<PathBuf>, String> {
    let loader_dir = binary.parent().unwrap_or_else(|| Path::new("."));
    let bname = binary
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("binary");
    let mut all_resolved_rpaths: Vec<PathBuf> = Vec::new();

    for sl in slices {
        let label = format!("{bname} ({})", sl.arch);
        let mut slice_rpaths: Vec<PathBuf> = Vec::new();

        for rp in &sl.rpaths {
            if rp.trim_end_matches('/') == "/usr/lib/swift" {
                continue;
            }
            if !(rp == "@executable_path"
                || rp.starts_with("@executable_path/")
                || rp == "@loader_path"
                || rp.starts_with("@loader_path/"))
            {
                return Err(format!(
                    "{label}: forbidden LC_RPATH entry {rp:?} (must start with @executable_path or @loader_path)"
                ));
            }
            let resolved_rp =
                resolve_at_path(rp, exec_dir, loader_dir, bundle_root, &label, "LC_RPATH")?;
            if !slice_rpaths.contains(&resolved_rp) {
                slice_rpaths.push(resolved_rp.clone());
            }
            if !all_resolved_rpaths.contains(&resolved_rp) {
                all_resolved_rpaths.push(resolved_rp);
            }
        }

        let mut search_rpaths = slice_rpaths;
        for erp in extra_rpath_dirs {
            if !search_rpaths.contains(erp) {
                search_rpaths.push(erp.clone());
            }
        }

        for dep in &sl.dylibs {
            let dep_path = dep.path.trim();
            if dep_path.is_empty() {
                return Err(format!("{label}: empty dylib dependency path"));
            }

            // F25 check on system frameworks for non-macOS slices
            check_f25_macos_only_framework_dep(dep, sl.build_platform, &label)?;

            if dep_path.starts_with("/System/Library/") || dep_path.starts_with("/usr/lib/") {
                continue;
            }
            if dep_path.starts_with('/') {
                return Err(format!(
                    "{label}: forbidden non-system absolute dylib dependency {dep_path:?}"
                ));
            }

            let mut resolved_target: Option<PathBuf> = None;
            if dep_path.starts_with("@executable_path/") || dep_path.starts_with("@loader_path/") {
                let cand = resolve_at_path(
                    dep_path,
                    exec_dir,
                    loader_dir,
                    bundle_root,
                    &label,
                    "dylib dependency",
                )?;
                if cand.is_file() {
                    resolved_target = Some(cand);
                }
            } else if let Some(rel_lib) = dep_path.strip_prefix("@rpath/") {
                'rp_loop: for rp_dir in &search_rpaths {
                    let mut sub_cands = vec![rp_dir.join(rel_lib)];
                    if rel_lib == "libjvm.dylib" {
                        sub_cands.push(rp_dir.join("server").join(rel_lib));
                        sub_cands.push(rp_dir.join("client").join(rel_lib));
                    }
                    for raw_cand in sub_cands {
                        let cand = canonicalize_lex(&raw_cand);
                        if let Some(root) = bundle_root {
                            if !is_within_root(&cand, root) {
                                return Err(format!(
                                    "{label}: @rpath dependency {dep_path:?} resolves to {}, escaping bundle root {}",
                                    cand.display(),
                                    root.display()
                                ));
                            
                            }
                        }
                        if cand.is_file() {
                            resolved_target = Some(cand);
                            break 'rp_loop;
                        }
                    }
                }
            } else {
                return Err(format!(
                    "{label}: unsupported relative dylib dependency {dep_path:?}"
                ));
            }

            let Some(target_p) = resolved_target else {
                if dep.is_weak {
                    continue;
                }
                return Err(format!(
                    "{label}: unresolved dylib dependency {dep_path:?} (searched rpaths={search_rpaths:?})"
                ));
            };

            let target_cpus = read_macho_cputypes(&target_p, arch_cache)?;
            if !target_cpus.contains(&sl.cputype) {
                let got: Vec<String> = target_cpus.iter().map(|&c| cpu_type_name(c)).collect();
                return Err(format!(
                    "{label}: dylib dependency {dep_path:?} ({}) does not contain required slice {:?} (found {got:?})",
                    target_p.display(),
                    sl.arch
                ));
            }
        }
    }

    Ok(all_resolved_rpaths)
}

fn parse_simple_plist_kv(xml: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut cursor = 0;
    while let Some(rel) = xml[cursor..].find("<key>") {
        let kstart = cursor + rel + 5;
        let Some(kend_rel) = xml[kstart..].find("</key>") else {
            break;
        };
        let key = xml[kstart..kstart + kend_rel].trim().to_string();
        let after_key = xml[kstart + kend_rel + 6..].trim_start();
        let val = if after_key.starts_with("<true/>") {
            "true".to_string()
        } else if after_key.starts_with("<false/>") {
            "false".to_string()
        } else if let Some(rest) = after_key.strip_prefix("<string>") {
            if let Some(end) = rest.find("</string>") {
                rest[..end].trim().to_string()
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        if !val.is_empty() {
            map.insert(key, val);
        }
        cursor = kstart + kend_rel + 6;
    }
    map
}

fn locate_bundle_main_executable(bundle: &Path, machos: &[PathBuf]) -> Option<PathBuf> {
    let info_cands = [
        bundle.join("Contents/Info.plist"),
        bundle.join("Resources/Info.plist"),
        bundle.join("Versions/Current/Resources/Info.plist"),
        bundle.join("Info.plist"),
    ];
    let mut exec_name = String::new();
    for ip in info_cands {
        if ip.is_file() {
            if let Ok(raw) = fs::read_to_string(&ip) {
                let kv = parse_simple_plist_kv(&raw);
                if let Some(exe) = kv.get("CFBundleExecutable") {
                    if !exe.is_empty() {
                        exec_name = exe.clone();
                        break;
                    
                    }
                }
            
            }
        }
    }
    if !exec_name.is_empty() {
        for cand in [
            bundle.join("Contents/MacOS").join(&exec_name),
            bundle.join("Versions/Current").join(&exec_name),
            bundle.join(&exec_name),
        ] {
            if cand.exists() {
                let res = resolve_path_with_fallback(&cand, None).unwrap_or(cand);
                if is_linked_macho_file(&res) {
                    return Some(res);
                }
            }
        }
    }
    let macos_dir = bundle.join("Contents/MacOS");
    if macos_dir.is_dir() {
        let mc = canonicalize_lex(&macos_dir);
        for m in machos {
            if m.parent().map(canonicalize_lex) == Some(mc.clone()) {
                return Some(m.clone());
            }
        }
    }
    machos.first().cloned()
}

fn normalize_expected_archs(expected: &[String]) -> Result<HashSet<u32>, String> {
    let mut set = HashSet::new();
    for name in expected {
        match name.trim().to_ascii_lowercase().as_str() {
            "universal" => {
                set.insert(CPU_TYPE_ARM64);
                set.insert(CPU_TYPE_X86_64);
            }
            "arm64" | "aarch64" => {
                set.insert(CPU_TYPE_ARM64);
            }
            "x86_64" | "x64" | "amd64" => {
                set.insert(CPU_TYPE_X86_64);
            }
            other => return Err(format!("Unknown expected architecture: {other:?}")),
        }
    }
    Ok(set)
}

fn verify_one_macho_constraints(
    path: &Path,
    is_universal: bool,
    parsed: &[(MachoSliceReport, Option<Vec<u8>>)],
    opts: &MachoVerifyOptions,
    expected_cpus: Option<&HashSet<u32>>,
    expected_ent: Option<&HashMap<String, String>>,
) -> Result<MachoFileReport, String> {
    let slices: Vec<MachoSliceReport> = parsed.iter().map(|(s, _)| s.clone()).collect();
    for (sl, ent_xml) in parsed {
        if sl.cputype != CPU_TYPE_ARM64 && sl.cputype != CPU_TYPE_X86_64 {
            return Err(format!(
                "{}: unexpected CPU type 0x{:08x}",
                path.display(),
                sl.cputype
            ));
        }
        if let Some(ref exp_plats) = opts.expected_platforms {
            let Some(got_p) = sl.build_platform else {
                return Err(format!(
                    "{} ({}): missing LC_BUILD_VERSION load command",
                    path.display(),
                    sl.arch
                ));
            };
            if !exp_plats.contains(&got_p) {
                return Err(format!(
                    "{} ({}): LC_BUILD_VERSION platform mismatch: got {got_p} ({}), expected {exp_plats:?}",
                    path.display(),
                    sl.arch,
                    platform_name(got_p)
                ));
            }
        }
        if opts.require_codesign && !sl.has_code_signature {
            return Err(format!(
                "{} ({}): missing LC_CODE_SIGNATURE load command",
                path.display(),
                sl.arch
            ));
        }
        if let Some(ref allowed_fts) = opts.allowed_filetypes {
            if !allowed_fts.contains(&sl.filetype) {
                return Err(format!(
                    "{} ({}): Mach-O filetype mismatch: got {} (0x{:x})",
                    path.display(),
                    sl.arch,
                    sl.filetype_name,
                    sl.filetype
                ));
            
            }
        }
        if let Some(exp_map) = expected_ent {
            let Some(raw_ent) = ent_xml else {
                return Err(format!(
                    "{} ({}): missing embedded entitlements slot (CSSLOT_ENTITLEMENTS=5, 0xFADE7171)",
                    path.display(),
                    sl.arch
                ));
            };
            let embedded = parse_simple_plist_kv(&String::from_utf8_lossy(raw_ent));
            for (k, v) in exp_map {
                match embedded.get(k) {
                    None => {
                        return Err(format!(
                            "{} ({}): missing required entitlement key {k:?}",
                            path.display(),
                            sl.arch
                        ));
                    }
                    Some(got) if got != v => {
                        return Err(format!(
                            "{} ({}): entitlement mismatch for {k:?}: got {got:?}, expected {v:?}",
                            path.display(),
                            sl.arch
                        ));
                    }
                    _ => {}
                }
            }
        }
    }

    if let Some(exp_cpus) = expected_cpus {
        let actual: HashSet<u32> = slices.iter().map(|s| s.cputype).collect();
        if &actual != exp_cpus {
            let mut got_names: Vec<String> = actual.iter().map(|&c| cpu_type_name(c)).collect();
            let mut exp_names: Vec<String> = exp_cpus.iter().map(|&c| cpu_type_name(c)).collect();
            got_names.sort();
            exp_names.sort();
            return Err(format!(
                "{}: CPU slice mismatch: got {got_names:?}, expected {exp_names:?}",
                path.display()
            ));
        }
    }

    let archs: Vec<String> = slices.iter().map(|s| s.arch.clone()).collect();
    let signed = !slices.is_empty() && slices.iter().all(|s| s.has_code_signature);
    Ok(MachoFileReport {
        path: path.to_string_lossy().into_owned(),
        is_universal,
        archs,
        signed,
        slices,
    })
}

pub fn run_macho_verify(opts: &MachoVerifyOptions) -> MachoVerifyReport {
    let t0 = Instant::now();
    let mut errors: Vec<String> = Vec::new();
    let mut files: Vec<MachoFileReport> = Vec::new();

    let expected_cpus = match &opts.expected_archs {
        Some(a) => match normalize_expected_archs(a) {
            Ok(s) => Some(s),
            Err(e) => {
                return MachoVerifyReport {
                    ok: false,
                    elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                    verified_count: 0,
                    files,
                    errors: vec![e],
                    authentic_ui: None,
                };
            }
        },
        None => None,
    };

    let expected_ent = match &opts.entitlements_path {
        Some(p) => match fs::read_to_string(p) {
            Ok(raw) => Some(parse_simple_plist_kv(&raw)),
            Err(e) => {
                return MachoVerifyReport {
                    ok: false,
                    elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                    verified_count: 0,
                    files,
                    errors: vec![format!("Failed reading entitlements {}: {e}", p.display())],
                    authentic_ui: None,
                };
            }
        },
        None => None,
    };

    let arch_cache: Mutex<HashMap<PathBuf, HashSet<u32>>> = Mutex::new(HashMap::new());

    for target in &opts.paths {
        if !target.exists() {
            errors.push(format!("Artifact path does not exist: {}", target.display()));
            continue;
        }
        if target.is_dir() {
            let mut machos: Vec<PathBuf> =
                crate::constants::safe_walk_dir_filtered(target, false, |e| {
                    !(e.is_dir()
                        && e.file_name_str()
                            .is_some_and(|n| n.to_ascii_lowercase().ends_with(".dsym")))
                })
                .into_iter()
                .filter(|e| !e.is_symlink && e.is_file() && is_linked_macho_file(&e.path))
                .map(|e| e.path)
                .collect();
            machos.sort();
            if machos.is_empty() {
                errors.push(format!("No Mach-O binaries found inside {}", target.display()));
                continue;
            }
            let main_exe = locate_bundle_main_executable(target, &machos);
            let exec_dir = main_exe
                .as_ref()
                .and_then(|m| m.parent().map(PathBuf::from))
                .unwrap_or_else(|| target.join("Contents/MacOS"));
            let bundle_root = canonicalize_lex(target);

            let mut main_rpaths: Vec<PathBuf> = Vec::new();
            if opts.check_linkage {
                if let Some(ref me) = main_exe {
                    match parse_macho_file(me, opts.strict_codesign) {
                        Ok((_, parsed)) => {
                            let sls: Vec<MachoSliceReport> =
                                parsed.iter().map(|(s, _)| s.clone()).collect();
                            match verify_linkage_for_slices(
                                me,
                                &sls,
                                &exec_dir,
                                Some(&bundle_root),
                                &[],
                                &arch_cache,
                            ) {
                                Ok(rps) => main_rpaths = rps,
                                Err(e) => errors.push(e),
                            }
                        }
                        Err(e) => errors.push(e),
                    }
                
                }
            }

            let scan_list: Vec<PathBuf> = if opts.check_nested {
                machos
            } else {
                main_exe.iter().cloned().collect()
            };

            let main_canon = main_exe.as_ref().map(|p| canonicalize_lex(p));

            #[cfg(not(target_arch = "wasm32"))]
            let scan_iter = scan_list.par_iter();
            #[cfg(target_arch = "wasm32")]
            let scan_iter = scan_list.iter();
            let per_file: Vec<Result<MachoFileReport, String>> = scan_iter
                .map(|bin| {
                    let is_main = main_canon
                        .as_ref()
                        .is_some_and(|mc| canonicalize_lex(bin) == *mc);
                    let (is_uni, parsed) = parse_macho_file(bin, opts.strict_codesign)?;
                    let ent_for_bin = if is_main {
                        expected_ent.as_ref()
                    } else {
                        None
                    };
                    let rep = verify_one_macho_constraints(
                        bin,
                        is_uni,
                        &parsed,
                        opts,
                        expected_cpus.as_ref(),
                        ent_for_bin,
                    )?;
                    if opts.check_linkage && !is_main {
                        let is_own_exec = rep.slices.iter().any(|s| s.filetype == MH_EXECUTE);
                        let bin_exec_dir = if is_own_exec {
                            bin.parent().unwrap_or(&exec_dir)
                        } else {
                            &exec_dir
                        };
                        let extra_rp: &[PathBuf] = if is_own_exec { &[] } else { &main_rpaths };
                        verify_linkage_for_slices(
                            bin,
                            &rep.slices,
                            bin_exec_dir,
                            Some(&bundle_root),
                            extra_rp,
                            &arch_cache,
                        )?;
                    }
                    Ok(rep)
                })
                .collect();

            for res in per_file {
                match res {
                    Ok(r) => files.push(r),
                    Err(e) => errors.push(e),
                }
            }
        } else {
            let strict = opts.strict_codesign || expected_ent.is_some();
            match parse_macho_file(target, strict) {
                Ok((is_uni, parsed)) => {
                    match verify_one_macho_constraints(
                        target,
                        is_uni,
                        &parsed,
                        opts,
                        expected_cpus.as_ref(),
                        expected_ent.as_ref(),
                    ) {
                        Ok(rep) => {
                            if opts.check_linkage {
                                let bin_canon = canonicalize_lex(target);
                                let exec_dir = opts
                                    .executable_dir
                                    .clone()
                                    .or_else(|| bin_canon.parent().map(PathBuf::from))
                                    .unwrap_or_else(|| PathBuf::from("."));
                                if let Err(e) = verify_linkage_for_slices(
                                    &bin_canon,
                                    &rep.slices,
                                    &exec_dir,
                                    opts.bundle_root.as_deref(),
                                    &[],
                                    &arch_cache,
                                ) {
                                    errors.push(e);
                                }
                            }
                            files.push(rep);
                        }
                        Err(e) => errors.push(e),
                    }
                }
                Err(e) => errors.push(e),
            }
        }
    }

    let authentic_ui = if opts.require_authentic_ui {
        Some(evaluate_authentic_ui(opts, &files, &mut errors))
    } else {
        None
    };

    // Dedup errors while preserving order
    let mut seen_err = BTreeSet::new();
    errors.retain(|e| seen_err.insert(e.clone()));

    MachoVerifyReport {
        ok: errors.is_empty(),
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        verified_count: files.len() as u64,
        files,
        errors,
        authentic_ui,
    }
}

fn evaluate_authentic_ui(
    opts: &MachoVerifyOptions,
    files: &[MachoFileReport],
    errors: &mut Vec<String>,
) -> AuthenticUiReport {
    const RN_MIN_BYTES: u64 = 6 * 1024 * 1024;
    const KMP_MIN_BYTES: u64 = 4 * 1024 * 1024;

    let req_stack = {
        let s = opts.ui_stack.trim().to_ascii_lowercase();
        if s.is_empty() {
            "auto".to_string()
        } else {
            s
        }
    };

    let mut all_dylibs: Vec<String> = Vec::new();
    let mut main_binary_bytes = 0u64;
    let mut engine_payload_bytes = 0u64;
    let mut stub_marker_hit = false;

    for f in files {
        let p = Path::new(&f.path);
        let fsize = fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        engine_payload_bytes = engine_payload_bytes.saturating_add(fsize);
        let is_exec = f.slices.iter().any(|s| s.filetype == MH_EXECUTE);
        if is_exec && fsize > main_binary_bytes {
            main_binary_bytes = fsize;
        }
        for sl in &f.slices {
            for dep in &sl.dylibs {
                all_dylibs.push(dep.path.clone());
            }
        }
        // Scan small binaries (< 2 MiB) for explicit synthetic stub markers
        if fsize > 0 && fsize <= 2 * 1024 * 1024 {
            if let Ok(bytes) = fs::read(p) {
                if memchr::memmem::find(&bytes, b"__APPLE_CROSS_SYNTHETIC_STUB__").is_some()
                    || memchr::memmem::find(&bytes, b"SYNTHETIC_STUB_APP").is_some()
                {
                    stub_marker_hit = true;
                }
            }
        }
    }
    if main_binary_bytes == 0 {
        main_binary_bytes = engine_payload_bytes;
    }

    let bundle_dir = opts
        .paths
        .iter()
        .find(|p| p.is_dir())
        .cloned()
        .or_else(|| opts.bundle_root.clone());

    let mut has_flutter_fw = false;
    let mut has_app_fw_or_blob = false;
    let mut has_main_jsbundle = false;
    let mut has_react_fw = false;
    let mut has_expo_fw = false;

    if let Some(ref bdir) = bundle_dir {
        let fl_bin = bdir.join("Frameworks/Flutter.framework/Flutter");
        if fl_bin.is_file() && is_linked_macho_file(&fl_bin) {
            has_flutter_fw = true;
        }
        let app_bin = bdir.join("Frameworks/App.framework/App");
        let blob1 = bdir.join("Frameworks/App.framework/flutter_assets/kernel_blob.bin");
        let blob2 = bdir.join("flutter_assets/kernel_blob.bin");
        if (app_bin.is_file() && is_linked_macho_file(&app_bin))
            || blob1.is_file()
            || blob2.is_file()
        {
            has_app_fw_or_blob = true;
        }
        if bdir.join("main.jsbundle").is_file() {
            has_main_jsbundle = true;
        }
        for cand in [
            "Frameworks/React.framework/React",
            "Frameworks/ReactCore.framework/ReactCore",
            "Frameworks/hermes.framework/hermes",
        ] {
            if bdir.join(cand).is_file() {
                has_react_fw = true;
            }
        }
        if bdir.join("Frameworks/ExpoModulesCore.framework/ExpoModulesCore").is_file() {
            has_expo_fw = true;
        }
    }

    let links_flutter = all_dylibs
        .iter()
        .any(|d| d.contains("Flutter.framework/Flutter") || d.ends_with("/Flutter"));
    let links_react = has_react_fw
        || all_dylibs
            .iter()
            .any(|d| d.contains("React.framework") || d.contains("ReactCore") || d.contains("hermes.framework"));
    let links_swiftui = all_dylibs.iter().any(|d| d.contains("SwiftUI.framework/"));
    let links_uikit = all_dylibs.iter().any(|d| d.contains("UIKit.framework/"));

    if links_flutter {
        has_flutter_fw = has_flutter_fw || bundle_dir.is_none();
    }

    let detected_stack = if req_stack != "auto" {
        req_stack.clone()
    } else if has_flutter_fw || links_flutter {
        "flutter".to_string()
    } else if has_expo_fw {
        "expo".to_string()
    } else if links_react || has_main_jsbundle {
        "rn".to_string()
    } else if links_swiftui {
        "swiftui".to_string()
    } else if links_uikit {
        "uikit".to_string()
    } else {
        "unknown".to_string()
    };

    let err_before = errors.len();
    if stub_marker_hit {
        errors.push("Authentic UI gate failed: synthetic stub marker detected in binary".to_string());
    }
    if files.is_empty() {
        errors.push("Authentic UI gate failed: no Mach-O binaries verified".to_string());
    }

    if let Some(min_b) = opts.min_bytes {
        if engine_payload_bytes < min_b {
            errors.push(format!(
                "Authentic UI gate failed: payload size {engine_payload_bytes} bytes is below --min-bytes {min_b}"
            ));
        }
    }

    match detected_stack.as_str() {
        "flutter" => {
            if !has_flutter_fw {
                errors.push(
                    "Authentic UI gate (flutter) failed: missing valid Frameworks/Flutter.framework/Flutter"
                        .to_string(),
                );
            }
            if bundle_dir.is_some() && !has_app_fw_or_blob {
                errors.push(
                    "Authentic UI gate (flutter) failed: missing Frameworks/App.framework/App or Debug kernel_blob.bin"
                        .to_string(),
                );
            }
        }
        "rn" | "expo" => {
            let floor = opts.min_bytes.unwrap_or(RN_MIN_BYTES).max(RN_MIN_BYTES);
            if !links_react {
                errors.push(format!(
                    "Authentic UI gate ({detected_stack}) failed: missing React/ReactCore/hermes linkage or embedded framework"
                ));
            }
            if engine_payload_bytes < floor {
                errors.push(format!(
                    "Authentic UI gate ({detected_stack}) failed: payload size {engine_payload_bytes} bytes < required {floor} bytes (6 MiB floor)"
                ));
            }
        }
        "kmp" => {
            let floor = opts.min_bytes.unwrap_or(KMP_MIN_BYTES).max(KMP_MIN_BYTES);
            if engine_payload_bytes < floor {
                errors.push(format!(
                    "Authentic UI gate (kmp) failed: payload size {engine_payload_bytes} bytes < required {floor} bytes (4 MiB floor)"
                ));
            }
        }
        "swiftui" if !links_swiftui => {
            errors.push(
                "Authentic UI gate (swiftui) failed: binary does not link SwiftUI.framework"
                    .to_string(),
            );
        }
        "uikit" | "dioxus" if !links_uikit => {
            errors.push(format!(
                "Authentic UI gate ({detected_stack}) failed: binary does not link UIKit.framework"
            ));
        }
        _ => {}
    }

    AuthenticUiReport {
        detected_stack,
        requested_stack: req_stack,
        main_binary_bytes,
        engine_payload_bytes,
        has_flutter_framework: has_flutter_fw,
        has_app_framework_or_kernel_blob: has_app_fw_or_blob,
        has_react_linkage: links_react,
        passed: errors.len() == err_before,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_macho64(
        cputype: u32,
        platform: u32,
        stroff_misalign: usize,
        include_cs: bool,
        zero_gap_before_cs: usize,
        dylibs: &[&str],
        rpaths: &[&str],
    ) -> Vec<u8> {
        let page_sz = page_size_for_cputype(cputype);
        let linkedit_off = 0x2000usize;
        let mut cur = linkedit_off;
        let mut blobs: Vec<(usize, Vec<u8>)> = Vec::new();

        let sym_off = cur;
        blobs.push((cur, vec![0u8; 16]));
        cur += 16;

        while (cur % 8) != (stroff_misalign % 8) {
            cur += 1;
        }
        let str_blob = b"\x00_main\x00_foo\x00".to_vec();
        let str_off = cur;
        let str_sz = str_blob.len();
        blobs.push((cur, str_blob));
        cur += str_sz;

        let mut cs_off = 0usize;
        let mut cs_sz = 0usize;
        if include_cs {
            cur += zero_gap_before_cs;
            if zero_gap_before_cs == 0 && cur % 16 != 0 {
                cur += 16 - (cur % 16);
            }
            let mut cd = Vec::new();
            cd.extend_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
            cd.extend_from_slice(&44u32.to_be_bytes());
            cd.resize(44, 0);
            let sb_len = (12 + 8 + cd.len()) as u32;
            let mut sb = Vec::new();
            sb.extend_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
            sb.extend_from_slice(&sb_len.to_be_bytes());
            sb.extend_from_slice(&1u32.to_be_bytes());
            sb.extend_from_slice(&0u32.to_be_bytes());
            sb.extend_from_slice(&20u32.to_be_bytes());
            sb.extend_from_slice(&cd);
            cs_off = cur;
            cs_sz = sb.len();
            blobs.push((cur, sb));
            cur += cs_sz;
        }

        let le_filesz = (cur - linkedit_off) as u64;
        let le_vmsz = align_up(le_filesz, page_sz);

        let mut cmds: Vec<Vec<u8>> = Vec::new();
        // __TEXT
        let mut c_text = vec![0u8; 72];
        write_u32(&mut c_text, 0, LC_SEGMENT_64, false);
        write_u32(&mut c_text, 4, 72, false);
        c_text[8..14].copy_from_slice(b"__TEXT");
        write_u64(&mut c_text, 24, 0x1_0000_0000, false);
        write_u64(&mut c_text, 32, page_sz, false);
        write_u64(&mut c_text, 40, 0, false);
        write_u64(&mut c_text, 48, linkedit_off as u64, false);
        cmds.push(c_text);

        // __LINKEDIT
        let mut c_le = vec![0u8; 72];
        write_u32(&mut c_le, 0, LC_SEGMENT_64, false);
        write_u32(&mut c_le, 4, 72, false);
        c_le[8..18].copy_from_slice(b"__LINKEDIT");
        write_u64(&mut c_le, 24, 0x1_0000_0000 + page_sz, false);
        write_u64(&mut c_le, 32, le_vmsz, false);
        write_u64(&mut c_le, 40, linkedit_off as u64, false);
        write_u64(&mut c_le, 48, le_filesz, false);
        cmds.push(c_le);

        // LC_BUILD_VERSION
        let mut c_bv = vec![0u8; 24];
        write_u32(&mut c_bv, 0, LC_BUILD_VERSION, false);
        write_u32(&mut c_bv, 4, 24, false);
        write_u32(&mut c_bv, 8, platform, false);
        write_u32(&mut c_bv, 12, 0x0010_0000, false);
        write_u32(&mut c_bv, 16, 0x001B_0300, false);
        cmds.push(c_bv);

        // LC_SYMTAB
        let mut c_sym = vec![0u8; 24];
        write_u32(&mut c_sym, 0, LC_SYMTAB, false);
        write_u32(&mut c_sym, 4, 24, false);
        write_u32(&mut c_sym, 8, sym_off as u32, false);
        write_u32(&mut c_sym, 12, 1, false);
        write_u32(&mut c_sym, 16, str_off as u32, false);
        write_u32(&mut c_sym, 20, str_sz as u32, false);
        cmds.push(c_sym);

        if include_cs {
            let mut c_cs = vec![0u8; 16];
            write_u32(&mut c_cs, 0, LC_CODE_SIGNATURE, false);
            write_u32(&mut c_cs, 4, 16, false);
            write_u32(&mut c_cs, 8, cs_off as u32, false);
            write_u32(&mut c_cs, 12, cs_sz as u32, false);
            cmds.push(c_cs);
        }

        for rp in rpaths {
            let nb = rp.as_bytes();
            let csz = align_up((12 + nb.len() + 1) as u64, 8) as usize;
            let mut c_rp = vec![0u8; csz];
            write_u32(&mut c_rp, 0, LC_RPATH, false);
            write_u32(&mut c_rp, 4, csz as u32, false);
            write_u32(&mut c_rp, 8, 12, false);
            c_rp[12..12 + nb.len()].copy_from_slice(nb);
            cmds.push(c_rp);
        }

        for dl in dylibs {
            let nb = dl.as_bytes();
            let csz = align_up((24 + nb.len() + 1) as u64, 8) as usize;
            let mut c_dl = vec![0u8; csz];
            write_u32(&mut c_dl, 0, LC_LOAD_DYLIB, false);
            write_u32(&mut c_dl, 4, csz as u32, false);
            write_u32(&mut c_dl, 8, 24, false);
            cmds.push({
                c_dl[24..24 + nb.len()].copy_from_slice(nb);
                c_dl
            });
        }

        let mut all_cmds = Vec::new();
        for c in &cmds {
            all_cmds.extend_from_slice(c);
        }

        let mut buf = vec![0u8; cur];
        write_u32(&mut buf, 0, MH_MAGIC_64, false);
        write_u32(&mut buf, 4, cputype, false);
        write_u32(&mut buf, 12, MH_EXECUTE, false);
        write_u32(&mut buf, 16, cmds.len() as u32, false);
        write_u32(&mut buf, 20, all_cmds.len() as u32, false);
        buf[32..32 + all_cmds.len()].copy_from_slice(&all_cmds);
        for (off, blob) in blobs {
            buf[off..off + blob.len()].copy_from_slice(&blob);
        }
        buf
    }

    #[test]
    fn f24_align_repairs_thin_and_universal_and_verify_blocks_f25_and_resolves_libjvm() {
        let tmp = std::env::temp_dir().join(format!("apple-cross-macho-test-{}", safe_process_id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        // 1. Misaligned iOS Mach-O -> verify fails -> align repairs -> verify passes
        let bad = build_synthetic_macho64(
            CPU_TYPE_ARM64,
            PLATFORM_IOS,
            4,
            true,
            0,
            &["/System/Library/Frameworks/UIKit.framework/UIKit"],
            &[],
        );
        let p_ios = tmp.join("AppBin");
        fs::write(&p_ios, &bad).unwrap();

        let opts = MachoVerifyOptions {
            paths: vec![p_ios.clone()],
            expected_archs: Some(vec!["arm64".to_string()]),
            expected_platforms: Some(vec![PLATFORM_IOS]),
            allowed_filetypes: Some(vec![MH_EXECUTE]),
            require_codesign: true,
            strict_codesign: true,
            check_linkage: true,
            check_nested: true,
            bundle_root: None,
            executable_dir: None,
            entitlements_path: None,
            require_authentic_ui: false,
            ui_stack: "auto".to_string(),
            min_bytes: None,
        };
        let fail_rep = run_macho_verify(&opts);
        assert!(!fail_rep.ok);
        assert!(fail_rep.errors[0].contains("mis-aligned LINKEDIT string pool"));

        let align_rep = run_macho_align(std::slice::from_ref(&p_ios), false).unwrap();
        assert_eq!(align_rep.aligned_count, 1);
        let ok_rep = run_macho_verify(&opts);
        assert!(ok_rep.ok, "unexpected errors: {:?}", ok_rep.errors);
        assert!(ok_rep.files[0].slices[0].stroff_aligned);

        // Idempotent second align
        let align_rep2 = run_macho_align(std::slice::from_ref(&p_ios), false).unwrap();
        assert_eq!(align_rep2.aligned_count, 0);

        // 2. F25 blocks ApplicationServices.framework on iOS
        let bad_f25 = build_synthetic_macho64(
            CPU_TYPE_ARM64,
            PLATFORM_IOS,
            0,
            true,
            0,
            &["/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices"],
            &[],
        );
        let p_f25 = tmp.join("BadF25");
        fs::write(&p_f25, &bad_f25).unwrap();
        let mut f25_opts = opts.clone();
        f25_opts.paths = vec![p_f25];
        let f25_rep = run_macho_verify(&f25_opts);
        assert!(!f25_rep.ok);
        assert!(f25_rep.errors[0].contains("F25"));

        // 3. JRE @rpath/libjvm.dylib resolves via server/libjvm.dylib
        let jre_bundle = tmp.join("JavaApp.app");
        fs::create_dir_all(jre_bundle.join("Contents/MacOS")).unwrap();
        fs::create_dir_all(jre_bundle.join("Contents/runtime/lib/server")).unwrap();
        let jvm_bytes = build_synthetic_macho64(CPU_TYPE_ARM64, PLATFORM_MACOS, 0, true, 0, &[], &[]);
        fs::write(
            jre_bundle.join("Contents/runtime/lib/server/libjvm.dylib"),
            &jvm_bytes,
        )
        .unwrap();
        let launcher_bytes = build_synthetic_macho64(
            CPU_TYPE_ARM64,
            PLATFORM_MACOS,
            0,
            true,
            0,
            &["@rpath/libjvm.dylib"],
            &["@executable_path/../runtime/lib"],
        );
        let launcher_p = jre_bundle.join("Contents/MacOS/JavaApp");
        fs::write(&launcher_p, &launcher_bytes).unwrap();
        let jre_opts = MachoVerifyOptions {
            paths: vec![launcher_p],
            expected_archs: Some(vec!["arm64".to_string()]),
            expected_platforms: Some(vec![PLATFORM_MACOS]),
            allowed_filetypes: None,
            require_codesign: true,
            strict_codesign: true,
            check_linkage: true,
            check_nested: false,
            bundle_root: Some(jre_bundle.clone()),
            executable_dir: Some(jre_bundle.join("Contents/MacOS")),
            entitlements_path: None,
            require_authentic_ui: false,
            ui_stack: "auto".to_string(),
            min_bytes: None,
        };
        let jre_rep = run_macho_verify(&jre_opts);
        assert!(jre_rep.ok, "jre errors: {:?}", jre_rep.errors);

        // 4. Zero-growth fast path + Universal2 fat Mach-O align + fat static .a skip
        let raw_zg = build_synthetic_macho64(CPU_TYPE_ARM64, PLATFORM_IOS, 4, true, 8, &[], &[]);
        let out_zg = align_thin_macho64_linkedit_stroff(&raw_zg).unwrap().unwrap();
        assert_eq!(out_zg.len(), raw_zg.len());

        let sl_arm = build_synthetic_macho64(CPU_TYPE_ARM64, PLATFORM_IOS, 4, true, 0, &[], &[]);
        let sl_x64 = build_synthetic_macho64(CPU_TYPE_X86_64, PLATFORM_IOS, 4, true, 0, &[], &[]);
        let align_bits = 14u32;
        let page = 1usize << align_bits;
        let off1 = page;
        let off2 = align_up((off1 + sl_arm.len()) as u64, page as u64) as usize;
        let mut fat = vec![0u8; off2 + sl_x64.len()];
        write_u32(&mut fat, 0, FAT_MAGIC, true);
        write_u32(&mut fat, 4, 2, true);
        write_u32(&mut fat, 8, CPU_TYPE_ARM64, true);
        write_u32(&mut fat, 16, off1 as u32, true);
        write_u32(&mut fat, 20, sl_arm.len() as u32, true);
        write_u32(&mut fat, 24, align_bits, true);
        write_u32(&mut fat, 28, CPU_TYPE_X86_64, true);
        write_u32(&mut fat, 36, off2 as u32, true);
        write_u32(&mut fat, 40, sl_x64.len() as u32, true);
        write_u32(&mut fat, 44, align_bits, true);
        fat[off1..off1 + sl_arm.len()].copy_from_slice(&sl_arm);
        fat[off2..off2 + sl_x64.len()].copy_from_slice(&sl_x64);
        let fat_p = tmp.join("UniversalApp");
        fs::write(&fat_p, &fat).unwrap();
        let fat_align = run_macho_align(std::slice::from_ref(&fat_p), false).unwrap();
        assert_eq!(fat_align.aligned_count, 1);
        let uni_verify = run_macho_verify(&MachoVerifyOptions {
            paths: vec![fat_p],
            expected_archs: Some(vec!["universal".to_string()]),
            expected_platforms: Some(vec![PLATFORM_IOS]),
            allowed_filetypes: None,
            require_codesign: true,
            strict_codesign: true,
            check_linkage: true,
            check_nested: false,
            bundle_root: None,
            executable_dir: None,
            entitlements_path: None,
            require_authentic_ui: false,
            ui_stack: "auto".to_string(),
            min_bytes: None,
        });
        assert!(uni_verify.ok, "uni errors: {:?}", uni_verify.errors);
        assert!(uni_verify.files[0].is_universal);

        // 5. Non-existent @loader_path/Frameworks inside nested framework (Windows \\?\ prefix safe)
        let nested_app = tmp.join("NestedRpath.app");
        let nested_fw_dir = nested_app.join("Frameworks/Nested.framework");
        fs::create_dir_all(&nested_fw_dir).unwrap();
        let app_exe = build_synthetic_macho64(
            CPU_TYPE_ARM64,
            PLATFORM_IOS,
            0,
            true,
            0,
            &["@rpath/Nested.framework/Nested"],
            &["@executable_path/Frameworks"],
        );
        let fw_bin = build_synthetic_macho64(
            CPU_TYPE_ARM64,
            PLATFORM_IOS,
            0,
            true,
            0,
            &[],
            &["@loader_path/Frameworks"],
        );
        fs::write(nested_app.join("NestedRpath"), &app_exe).unwrap();
        fs::write(nested_fw_dir.join("Nested"), &fw_bin).unwrap();
        fs::write(
            nested_app.join("Info.plist"),
            "<plist><dict><key>CFBundleExecutable</key><string>NestedRpath</string></dict></plist>",
        )
        .unwrap();

        // Direct path containment checks including non-existent child, sibling trap, and parent escape
        assert!(is_within_root(
            &nested_fw_dir.join("Frameworks"),
            &nested_app
        ));
        assert!(!is_within_root(
            &tmp.join("NestedRpath.app.extra/Frameworks"),
            &nested_app
        ));
        assert!(!is_within_root(
            &nested_fw_dir.join("../../../outside"),
            &nested_app
        ));
        #[cfg(windows)]
        {
            let verb_root = PathBuf::from(format!(
                r"\\?\{}",
                canonicalize_lex(&nested_app).display()
            ));
            let lower_child = PathBuf::from(
                nested_fw_dir
                    .join("Frameworks")
                    .to_string_lossy()
                    .to_ascii_lowercase(),
            );
            assert!(is_within_root(&lower_child, &verb_root));
        }

        let nested_rep = run_macho_verify(&MachoVerifyOptions {
            paths: vec![nested_app],
            expected_archs: Some(vec!["arm64".to_string()]),
            expected_platforms: Some(vec![PLATFORM_IOS]),
            allowed_filetypes: None,
            require_codesign: true,
            strict_codesign: true,
            check_linkage: true,
            check_nested: true,
            bundle_root: None,
            executable_dir: None,
            entitlements_path: None,
            require_authentic_ui: false,
            ui_stack: "auto".to_string(),
            min_bytes: None,
        });
        assert!(nested_rep.ok, "nested rpath errors: {:?}", nested_rep.errors);
        assert_eq!(nested_rep.verified_count, 2);

        // 6. Authentic UI Gate: Flutter pass + RN size/linkage rejection
        let fl_app = tmp.join("FlutterDemo.app");
        fs::create_dir_all(fl_app.join("Frameworks/Flutter.framework")).unwrap();
        fs::create_dir_all(fl_app.join("Frameworks/App.framework/flutter_assets")).unwrap();
        let fl_exe = build_synthetic_macho64(
            CPU_TYPE_ARM64,
            PLATFORM_IOS,
            0,
            true,
            0,
            &["@rpath/Flutter.framework/Flutter"],
            &["@executable_path/Frameworks"],
        );
        let fl_fw = build_synthetic_macho64(CPU_TYPE_ARM64, PLATFORM_IOS, 0, true, 0, &[], &[]);
        fs::write(fl_app.join("FlutterDemo"), &fl_exe).unwrap();
        fs::write(fl_app.join("Frameworks/Flutter.framework/Flutter"), &fl_fw).unwrap();
        fs::write(
            fl_app.join("Frameworks/App.framework/flutter_assets/kernel_blob.bin"),
            b"KERNELBLOB",
        )
        .unwrap();
        fs::write(
            fl_app.join("Info.plist"),
            "<plist><dict><key>CFBundleExecutable</key><string>FlutterDemo</string></dict></plist>",
        )
        .unwrap();

        let fl_ok = run_macho_verify(&MachoVerifyOptions {
            paths: vec![fl_app.clone()],
            expected_archs: Some(vec!["arm64".to_string()]),
            expected_platforms: Some(vec![PLATFORM_IOS]),
            allowed_filetypes: None,
            require_codesign: true,
            strict_codesign: true,
            check_linkage: true,
            check_nested: true,
            bundle_root: None,
            executable_dir: None,
            entitlements_path: None,
            require_authentic_ui: true,
            ui_stack: "flutter".to_string(),
            min_bytes: None,
        });
        assert!(fl_ok.ok, "flutter authentic UI errors: {:?}", fl_ok.errors);
        assert!(fl_ok.authentic_ui.as_ref().unwrap().passed);

        // Requesting RN stack on tiny Flutter app must fail both React linkage & 6 MiB floor
        let rn_fail = run_macho_verify(&MachoVerifyOptions {
            paths: vec![fl_app],
            expected_archs: Some(vec!["arm64".to_string()]),
            expected_platforms: Some(vec![PLATFORM_IOS]),
            allowed_filetypes: None,
            require_codesign: true,
            strict_codesign: true,
            check_linkage: false,
            check_nested: true,
            bundle_root: None,
            executable_dir: None,
            entitlements_path: None,
            require_authentic_ui: true,
            ui_stack: "rn".to_string(),
            min_bytes: None,
        });
        assert!(!rn_fail.ok);
        assert!(rn_fail
            .errors
            .iter()
            .any(|e| e.contains("Authentic UI gate (rn)")));

        let _ = fs::remove_dir_all(&tmp);
    }
}

// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust Apple Flat `.pkg` Installer Builder (`pkg-pack`).
//!
//! Replaces Python `src/pkg_builder.py` with native Rust XAR v1 (`xar!`) + pure-Rust RFC 3174 SHA-1 TOC +
//! `zlib-rs` SIMD gzip CPIO ODC (`070707`) `Payload` + big-endian Apple `BOMStore` v1 `Bom` + `PackageInfo`
//! + optional `Distribution` product archive wrapper.

use crc32fast::Hasher as Crc32Hasher;
use flate2::write::{GzEncoder, ZlibEncoder};
use flate2::Compression;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const BOM_MAGIC: &[u8; 8] = b"BOMStore";
const BOM_HEADER_SIZE: usize = 512;
const BOM_TYPE_FILE: u8 = 1;
const BOM_TYPE_DIR: u8 = 2;
const BOM_TYPE_SYMLINK: u8 = 3;
const CPIO_TRAILER: &str = "TRAILER!!!";

/// Pure-Rust RFC 3174 SHA-1 digest required by Apple XAR v1 TOC & file heap checksums.
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64) * 8;
    let total_blocks = (data.len() + 72) >> 6;

    for blk in 0..total_blocks {
        let mut w = [0u32; 80];
        let base = blk * 64;
        for (i, wi) in w.iter_mut().take(16).enumerate() {
            let mut word = 0u32;
            for b in 0..4 {
                let pos = base + i * 4 + b;
                let byte_val = if pos < data.len() {
                    data[pos]
                } else if pos == data.len() {
                    0x80
                } else if blk + 1 == total_blocks && pos >= base + 56 {
                    let shift = (base + 63 - pos) * 8;
                    ((bit_len >> shift) & 0xFF) as u8
                } else {
                    0
                };
                word = (word << 8) | (byte_val as u32);
            }
            *wi = word;
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = if i < 20 {
                ((b & c) | ((!b) & d), 0x5A82_7999)
            } else if i < 40 {
                (b ^ c ^ d, 0x6ED9_EBA1)
            } else if i < 60 {
                ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC)
            } else {
                (b ^ c ^ d, 0xCA62_C1D6)
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn hex_sha1(data: &[u8]) -> String {
    let d = sha1_digest(data);
    let mut s = String::with_capacity(40);
    for b in d {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}

fn looks_like_macho_bytes(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    matches!(
        &data[..4],
        [0xfe, 0xed, 0xfa, 0xce]
            | [0xce, 0xfa, 0xed, 0xfe]
            | [0xfe, 0xed, 0xfa, 0xcf]
            | [0xcf, 0xfa, 0xed, 0xfe]
            | [0xca, 0xfe, 0xba, 0xbe]
            | [0xbe, 0xba, 0xfe, 0xca]
            | [0xca, 0xfe, 0xba, 0xbf]
            | [0xbf, 0xba, 0xfe, 0xca]
    )
}

#[derive(Debug, Clone)]
struct PayloadNode {
    rel_path: String,
    parent_path: String,
    basename: String,
    mode: u32,
    mtime: u32,
    size: u32,
    data: Vec<u8>,
}

impl PayloadNode {
    fn is_dir(&self) -> bool {
        (self.mode & 0o170000) == 0o040000
    }
    fn is_symlink(&self) -> bool {
        (self.mode & 0o170000) == 0o120000
    }
}

fn collect_payload_nodes(
    source_path: &Path,
    include_root_name: bool,
    force_scripts_exec: bool,
) -> Result<Vec<PayloadNode>, String> {
    if fs::symlink_metadata(source_path).is_err() {
        return Err(format!(
            "Package payload source not found: {}",
            source_path.display()
        ));
    }
    let mut nodes = vec![PayloadNode {
        rel_path: ".".to_string(),
        parent_path: String::new(),
        basename: ".".to_string(),
        mode: 0o040755,
        mtime: 1_700_000_000,
        size: 0,
        data: Vec::new(),
    }];

    let add_one = |p: &Path, rel_posix: String, out: &mut Vec<PayloadNode>| -> Result<bool, String> {
        let md = fs::symlink_metadata(p)
            .map_err(|e| format!("Failed reading metadata for {}: {e}", p.display()))?;
        let mtime = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as u32)
            .unwrap_or(1_700_000_000);
        let (parent_path, basename) = match rel_posix.rfind('/') {
            Some(idx) => (rel_posix[..idx].to_string(), rel_posix[idx + 1..].to_string()),
            None => (".".to_string(), rel_posix.clone()),
        };

        if md.file_type().is_symlink() {
            let target = fs::read_link(p)
                .map_err(|e| format!("Failed reading symlink {}: {e}", p.display()))?;
            let target_bytes = target.to_string_lossy().as_bytes().to_vec();
            out.push(PayloadNode {
                rel_path: rel_posix,
                parent_path,
                basename,
                mode: 0o120777,
                mtime,
                size: target_bytes.len() as u32,
                data: target_bytes,
            });
            Ok(true)
        } else if md.is_dir() {
            out.push(PayloadNode {
                rel_path: rel_posix,
                parent_path,
                basename,
                mode: 0o040755,
                mtime,
                size: 0,
                data: Vec::new(),
            });
            Ok(false)
        } else {
            let raw =
                fs::read(p).map_err(|e| format!("Failed reading {}: {e}", p.display()))?;
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let in_macos =
                rel_posix.contains("/Contents/MacOS/") || rel_posix.starts_with("./Contents/MacOS/");
            let is_exec = force_scripts_exec
                || in_macos
                || matches!(ext.as_str(), "dylib" | "so" | "sh" | "command")
                || looks_like_macho_bytes(&raw);
            let mode = if is_exec { 0o100755 } else { 0o100644 };
            out.push(PayloadNode {
                rel_path: rel_posix,
                parent_path,
                basename,
                mode,
                mtime,
                size: raw.len() as u32,
                data: raw,
            });
            Ok(false)
        }
    };

    let root_md = fs::symlink_metadata(source_path).map_err(|e| e.to_string())?;
    let root_name = source_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("PayloadItem");
    if !root_md.is_dir() || root_md.file_type().is_symlink() {
        add_one(source_path, format!("./{root_name}"), &mut nodes)?;
        return Ok(nodes);
    }

    let prefix = if include_root_name {
        let r = format!("./{root_name}");
        add_one(source_path, r.clone(), &mut nodes)?;
        r
    } else {
        ".".to_string()
    };

    #[allow(clippy::type_complexity)]
    fn walk_dir_sorted(
        base: &Path,
        cur: &Path,
        prefix: &str,
        out: &mut Vec<PayloadNode>,
        add_one: &dyn Fn(&Path, String, &mut Vec<PayloadNode>) -> Result<bool, String>,
    ) -> Result<(), String> {
        let mut dirs = Vec::new();
        let mut files = Vec::new();
        for ent in fs::read_dir(cur).map_err(|e| e.to_string())? {
            let ent = ent.map_err(|e| e.to_string())?;
            let p = ent.path();
            let ft = ent.file_type().map_err(|e| e.to_string())?;
            if ft.is_dir() {
                dirs.push(p);
            } else {
                files.push(p);
            }
        }
        dirs.sort();
        files.sort();

        for d in &dirs {
            let rel_sub = d
                .strip_prefix(base)
                .unwrap_or(d)
                .to_string_lossy()
                .replace('\\', "/");
            let rel_posix = if prefix == "." {
                format!("./{rel_sub}")
            } else {
                format!("{prefix}/{rel_sub}")
            };
            let is_link = add_one(d, rel_posix, out)?;
            if !is_link {
                walk_dir_sorted(base, d, prefix, out, add_one)?;
            }
        }
        for f in &files {
            let rel_sub = f
                .strip_prefix(base)
                .unwrap_or(f)
                .to_string_lossy()
                .replace('\\', "/");
            let rel_posix = if prefix == "." {
                format!("./{rel_sub}")
            } else {
                format!("{prefix}/{rel_sub}")
            };
            add_one(f, rel_posix, out)?;
        }
        Ok(())
    }

    walk_dir_sorted(source_path, source_path, &prefix, &mut nodes, &add_one)?;
    Ok(nodes)
}

fn build_cpio_odc_gz(nodes: &[PayloadNode]) -> Result<Vec<u8>, String> {
    let mut cpio = Vec::new();
    for (idx, node) in nodes.iter().enumerate() {
        let ino = (idx + 1) & 0o777777;
        let mut name_bytes = node.rel_path.as_bytes().to_vec();
        name_bytes.push(0);
        let nlink = if node.is_dir() { 2 } else { 1 };
        let data = if node.is_dir() { &[][..] } else { &node.data[..] };
        let hdr = format!(
            "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
            0,
            ino,
            node.mode & 0o777777,
            0,
            0,
            nlink,
            0,
            (node.mtime as u64) & 0o77_777_777_777,
            name_bytes.len(),
            data.len()
        );
        cpio.extend_from_slice(hdr.as_bytes());
        cpio.extend_from_slice(&name_bytes);
        cpio.extend_from_slice(data);
    }

    let mut trailer_name = CPIO_TRAILER.as_bytes().to_vec();
    trailer_name.push(0);
    let thdr = format!(
        "070707{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:06o}{:011o}{:06o}{:011o}",
        0,
        0,
        0,
        0,
        0,
        1,
        0,
        0,
        trailer_name.len(),
        0
    );
    cpio.extend_from_slice(thdr.as_bytes());
    cpio.extend_from_slice(&trailer_name);

    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&cpio)
        .map_err(|e| format!("CPIO gzip compress failed: {e}"))?;
    gz.finish()
        .map_err(|e| format!("CPIO gzip finish failed: {e}"))
}

fn generate_pkg_bom_bytes(nodes: &[PayloadNode]) -> Vec<u8> {
    let mut blocks: Vec<Vec<u8>> = vec![Vec::new()];
    fn alloc_blk(blocks: &mut Vec<Vec<u8>>, payload: Vec<u8>) -> u32 {
        let idx = blocks.len() as u32;
        blocks.push(payload);
        idx
    }

    let mut id_by_path: HashMap<String, u32> = HashMap::new();
    let mut path_pairs: Vec<(u32, u32)> = Vec::with_capacity(nodes.len());
    let mut regular_count = 0u32;

    for (idx, node) in nodes.iter().enumerate() {
        let entry_id = (idx + 1) as u32;
        id_by_path.insert(node.rel_path.clone(), entry_id);
        let parent_id = if node.rel_path == "." {
            0
        } else {
            id_by_path.get(&node.parent_path).copied().unwrap_or(1)
        };

        let mut info2 = Vec::with_capacity(48);
        if node.is_dir() {
            info2.push(BOM_TYPE_DIR);
            info2.push(1);
            info2.extend_from_slice(&3u16.to_be_bytes());
            info2.extend_from_slice(&((node.mode & 0xFFFF) as u16).to_be_bytes());
            info2.extend_from_slice(&0u32.to_be_bytes());
            info2.extend_from_slice(&0u32.to_be_bytes());
            info2.extend_from_slice(&node.mtime.to_be_bytes());
            info2.extend_from_slice(&0u32.to_be_bytes());
            info2.push(1);
        } else if node.is_symlink() {
            let mut crc = Crc32Hasher::new();
            crc.update(&node.data);
            let mut link_nul = node.data.clone();
            link_nul.push(0);
            info2.push(BOM_TYPE_SYMLINK);
            info2.push(1);
            info2.extend_from_slice(&3u16.to_be_bytes());
            info2.extend_from_slice(&((node.mode & 0xFFFF) as u16).to_be_bytes());
            info2.extend_from_slice(&0u32.to_be_bytes());
            info2.extend_from_slice(&0u32.to_be_bytes());
            info2.extend_from_slice(&node.mtime.to_be_bytes());
            info2.extend_from_slice(&node.size.to_be_bytes());
            info2.push(1);
            info2.extend_from_slice(&crc.finalize().to_be_bytes());
            info2.extend_from_slice(&(link_nul.len() as u32).to_be_bytes());
            info2.extend_from_slice(&link_nul);
        } else {
            regular_count += 1;
            let mut crc = Crc32Hasher::new();
            crc.update(&node.data);
            info2.push(BOM_TYPE_FILE);
            info2.push(1);
            info2.extend_from_slice(&3u16.to_be_bytes());
            info2.extend_from_slice(&((node.mode & 0xFFFF) as u16).to_be_bytes());
            info2.extend_from_slice(&0u32.to_be_bytes());
            info2.extend_from_slice(&0u32.to_be_bytes());
            info2.extend_from_slice(&node.mtime.to_be_bytes());
            info2.extend_from_slice(&node.size.to_be_bytes());
            info2.push(1);
            info2.extend_from_slice(&crc.finalize().to_be_bytes());
        }

        let info2_idx = alloc_blk(&mut blocks, info2);
        let mut info1 = Vec::with_capacity(8);
        info1.extend_from_slice(&entry_id.to_be_bytes());
        info1.extend_from_slice(&info2_idx.to_be_bytes());
        let info1_idx = alloc_blk(&mut blocks, info1);

        let mut fblk = Vec::with_capacity(5 + node.basename.len());
        fblk.extend_from_slice(&parent_id.to_be_bytes());
        fblk.extend_from_slice(node.basename.as_bytes());
        fblk.push(0);
        let file_idx = alloc_blk(&mut blocks, fblk);
        path_pairs.push((info1_idx, file_idx));
    }

    let chunks: Vec<&[(u32, u32)]> = if path_pairs.is_empty() {
        vec![&[]]
    } else {
        path_pairs.chunks(256).collect()
    };
    let leaf_indices: Vec<u32> = (0..chunks.len()).map(|_| alloc_blk(&mut blocks, Vec::new())).collect();
    for (pos, (&leaf_idx, chunk)) in leaf_indices.iter().zip(chunks.iter()).enumerate() {
        let prev_idx = if pos > 0 { leaf_indices[pos - 1] } else { 0 };
        let next_idx = if pos + 1 < leaf_indices.len() {
            leaf_indices[pos + 1]
        } else {
            0
        };
        let mut leaf = Vec::with_capacity(12 + chunk.len() * 8);
        leaf.extend_from_slice(&1u16.to_be_bytes());
        leaf.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        leaf.extend_from_slice(&next_idx.to_be_bytes());
        leaf.extend_from_slice(&prev_idx.to_be_bytes());
        for &(i1, fi) in *chunk {
            leaf.extend_from_slice(&i1.to_be_bytes());
            leaf.extend_from_slice(&fi.to_be_bytes());
        }
        blocks[leaf_idx as usize] = leaf;
    }

    let root_paths_idx = if leaf_indices.len() == 1 {
        leaf_indices[0]
    } else {
        let mut internal = Vec::with_capacity(12 + leaf_indices.len() * 8);
        internal.extend_from_slice(&0u16.to_be_bytes());
        internal.extend_from_slice(&(leaf_indices.len() as u16).to_be_bytes());
        internal.extend_from_slice(&0u32.to_be_bytes());
        internal.extend_from_slice(&0u32.to_be_bytes());
        for (pos, &lidx) in leaf_indices.iter().enumerate() {
            let kfi = chunks[pos].first().map(|p| p.1).unwrap_or(0);
            internal.extend_from_slice(&lidx.to_be_bytes());
            internal.extend_from_slice(&kfi.to_be_bytes());
        }
        alloc_blk(&mut blocks, internal)
    };

    let make_tree = |root: u32, count: u32| -> Vec<u8> {
        let mut t = Vec::with_capacity(21);
        t.extend_from_slice(b"tree");
        t.extend_from_slice(&1u32.to_be_bytes());
        t.extend_from_slice(&root.to_be_bytes());
        t.extend_from_slice(&4096u32.to_be_bytes());
        t.extend_from_slice(&count.to_be_bytes());
        t.push(0);
        t
    };

    let paths_tree_idx = alloc_blk(&mut blocks, make_tree(root_paths_idx, nodes.len() as u32));
    let mut bom_info = Vec::with_capacity(28);
    for v in [1u32, nodes.len() as u32, 1, 0, 0, regular_count, 0] {
        bom_info.extend_from_slice(&v.to_be_bytes());
    }
    let bom_info_idx = alloc_blk(&mut blocks, bom_info);

    let make_empty_tree = |blks: &mut Vec<Vec<u8>>| -> u32 {
        let mut el = Vec::with_capacity(12);
        el.extend_from_slice(&1u16.to_be_bytes());
        el.extend_from_slice(&0u16.to_be_bytes());
        el.extend_from_slice(&0u32.to_be_bytes());
        el.extend_from_slice(&0u32.to_be_bytes());
        let leaf = alloc_blk(blks, el);
        alloc_blk(blks, make_tree(leaf, 0))
    };

    let hlindex_idx = make_empty_tree(&mut blocks);
    let size64_idx = make_empty_tree(&mut blocks);
    let vindex_idx = make_empty_tree(&mut blocks);

    let mut data_region = Vec::new();
    let mut block_entries: Vec<(u32, u32)> = vec![(0, 0)];
    let mut cursor = BOM_HEADER_SIZE as u32;
    for payload in &blocks[1..] {
        block_entries.push((cursor, payload.len() as u32));
        data_region.extend_from_slice(payload);
        cursor += payload.len() as u32;
    }

    let index_offset = cursor;
    let mut block_table = Vec::with_capacity(4 + block_entries.len() * 8 + 20);
    block_table.extend_from_slice(&(block_entries.len() as u32).to_be_bytes());
    for &(addr, len) in &block_entries {
        block_table.extend_from_slice(&addr.to_be_bytes());
        block_table.extend_from_slice(&len.to_be_bytes());
    }
    for _ in 0..5 {
        block_table.extend_from_slice(&0u32.to_be_bytes());
    }
    let index_length = block_table.len() as u32;

    let vars_list: [(&[u8], u32); 5] = [
        (b"Paths", paths_tree_idx),
        (b"HLIndex", hlindex_idx),
        (b"Size64", size64_idx),
        (b"BomInfo", bom_info_idx),
        (b"VIndex", vindex_idx),
    ];
    let vars_offset = index_offset + index_length;
    let mut vars_buf = Vec::new();
    vars_buf.extend_from_slice(&(vars_list.len() as u32).to_be_bytes());
    for (vname, bidx) in vars_list {
        vars_buf.extend_from_slice(&bidx.to_be_bytes());
        vars_buf.push(vname.len() as u8);
        vars_buf.extend_from_slice(vname);
    }
    let vars_length = vars_buf.len() as u32;

    let mut out = vec![0u8; BOM_HEADER_SIZE];
    let num_alloc = (block_entries.len() - 1) as u32;
    out[0..8].copy_from_slice(BOM_MAGIC);
    out[8..12].copy_from_slice(&1u32.to_be_bytes());
    out[12..16].copy_from_slice(&num_alloc.to_be_bytes());
    out[16..20].copy_from_slice(&index_offset.to_be_bytes());
    out[20..24].copy_from_slice(&index_length.to_be_bytes());
    out[24..28].copy_from_slice(&vars_offset.to_be_bytes());
    out[28..32].copy_from_slice(&vars_length.to_be_bytes());
    out.extend_from_slice(&data_region);
    out.extend_from_slice(&block_table);
    out.extend_from_slice(&vars_buf);
    out
}

#[derive(Debug, Clone)]
enum XarEntry {
    File {
        name: String,
        mode: &'static str,
        data: Vec<u8>,
    },
    Dir {
        name: String,
        children: Vec<XarEntry>,
    },
}

fn build_xar_archive(entries: &[XarEntry]) -> Result<Vec<u8>, String> {
    let now_iso = "2026-12-31T00:00:00Z";
    // Reserve bytes 0..20 of heap for SHA-1 checksum of compressed TOC
    let mut heap = vec![0u8; 20];
    let mut next_id = 1u32;

    fn emit_entry(
        ent: &XarEntry,
        indent: &str,
        now_iso: &str,
        next_id: &mut u32,
        heap: &mut Vec<u8>,
    ) -> String {
        let fid = *next_id;
        *next_id += 1;
        match ent {
            XarEntry::Dir { name, children } => {
                let esc = xml_escape(name);
                let mut lines = vec![
                    format!("{indent}<file id=\"{fid}\">"),
                    format!("{indent}  <name>{esc}</name>"),
                    format!("{indent}  <type>directory</type>"),
                    format!("{indent}  <mode>0755</mode>"),
                    format!("{indent}  <uid>0</uid>"),
                    format!("{indent}  <gid>0</gid>"),
                    format!("{indent}  <user>root</user>"),
                    format!("{indent}  <group>wheel</group>"),
                    format!("{indent}  <ctime>{now_iso}</ctime>"),
                    format!("{indent}  <mtime>{now_iso}</mtime>"),
                    format!("{indent}  <atime>{now_iso}</atime>"),
                ];
                let child_ind = format!("{indent}  ");
                for ch in children {
                    lines.push(emit_entry(ch, &child_ind, now_iso, next_id, heap));
                }
                lines.push(format!("{indent}</file>"));
                lines.join("\n")
            }
            XarEntry::File { name, mode, data } => {
                let esc = xml_escape(name);
                let offset = heap.len();
                heap.extend_from_slice(data);
                let sha1_hex = hex_sha1(data);
                [
                    format!("{indent}<file id=\"{fid}\">"),
                    format!("{indent}  <name>{esc}</name>"),
                    format!("{indent}  <type>file</type>"),
                    format!("{indent}  <mode>{mode}</mode>"),
                    format!("{indent}  <uid>0</uid>"),
                    format!("{indent}  <gid>0</gid>"),
                    format!("{indent}  <user>root</user>"),
                    format!("{indent}  <group>wheel</group>"),
                    format!("{indent}  <ctime>{now_iso}</ctime>"),
                    format!("{indent}  <mtime>{now_iso}</mtime>"),
                    format!("{indent}  <atime>{now_iso}</atime>"),
                    format!("{indent}  <data>"),
                    format!("{indent}    <length>{}</length>", data.len()),
                    format!("{indent}    <offset>{offset}</offset>"),
                    format!("{indent}    <size>{}</size>", data.len()),
                    format!("{indent}    <encoding style=\"application/octet-stream\"/>"),
                    format!("{indent}    <extracted-checksum style=\"sha1\">{sha1_hex}</extracted-checksum>"),
                    format!("{indent}    <archived-checksum style=\"sha1\">{sha1_hex}</archived-checksum>"),
                    format!("{indent}  </data>"),
                    format!("{indent}</file>"),
                ]
                .join("\n")
            }
        }
    }

    let mut xml_files = Vec::with_capacity(entries.len());
    for e in entries {
        xml_files.push(emit_entry(e, "    ", now_iso, &mut next_id, &mut heap));
    }

    let toc_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <xar>\n\
           <toc>\n\
             <creation-time>{now_iso}</creation-time>\n\
             <checksum style=\"sha1\">\n\
               <offset>0</offset>\n\
               <size>20</size>\n\
             </checksum>\n\
         {}\n\
           </toc>\n\
         </xar>\n",
        xml_files.join("\n")
    );
    let toc_uncompressed = toc_xml.as_bytes();
    let mut zenc = ZlibEncoder::new(Vec::new(), Compression::default());
    zenc.write_all(toc_uncompressed)
        .map_err(|e| format!("XAR TOC zlib failed: {e}"))?;
    let toc_compressed = zenc
        .finish()
        .map_err(|e| format!("XAR TOC zlib finish failed: {e}"))?;

    let toc_sha1 = sha1_digest(&toc_compressed);
    heap[0..20].copy_from_slice(&toc_sha1);

    // 28-byte big-endian XAR v1 header: magic="xar!", size=28, version=1,
    // toc_length_compressed (u64), toc_length_uncompressed (u64), checksum_alg=1 (SHA-1)
    let mut out = Vec::with_capacity(28 + toc_compressed.len() + heap.len());
    out.extend_from_slice(b"xar!");
    out.extend_from_slice(&28u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(toc_compressed.len() as u64).to_be_bytes());
    out.extend_from_slice(&(toc_uncompressed.len() as u64).to_be_bytes());
    out.extend_from_slice(&1u32.to_be_bytes());
    out.extend_from_slice(&toc_compressed);
    out.extend_from_slice(&heap);
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PkgPackConfig {
    pub source_path: PathBuf,
    pub output_path: PathBuf,
    pub bundle_id: String,
    pub version: String,
    pub install_location: String,
    pub scripts_dir: Option<PathBuf>,
    pub product_archive: bool,
    pub title: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PkgPackReport {
    pub ok: bool,
    pub pkg_path: String,
    pub pkg_bytes: usize,
    pub payload_files: usize,
    pub install_kbytes: u64,
    pub product_archive: bool,
    pub elapsed_ms: f64,
}

pub fn run_pkg_pack(cfg: &PkgPackConfig) -> Result<PkgPackReport, String> {
    let t0 = std::time::Instant::now();
    let nodes = collect_payload_nodes(&cfg.source_path, true, false)?;
    let num_files = nodes.len();
    let total_raw_bytes: u64 = nodes.iter().map(|n| n.size as u64).sum();
    let install_kbytes = total_raw_bytes.div_ceil(1024).max(1);

    let payload_gz = build_cpio_odc_gz(&nodes)?;
    let bom_bytes = generate_pkg_bom_bytes(&nodes);

    let mut script_names = Vec::new();
    let mut scripts_gz = None;
    if let Some(sdir) = &cfg.scripts_dir {
        if sdir.is_dir() {
            for sname in ["preinstall", "postinstall"] {
                if sdir.join(sname).is_file() {
                    script_names.push(sname);
                }
            }
            let snodes = collect_payload_nodes(sdir, false, true)?;
            scripts_gz = Some(build_cpio_odc_gz(&snodes)?);
        }
    }

    let mut pkg_info_lines = vec![
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>".to_string(),
        format!(
            "<pkg-info format-version=\"2\" identifier=\"{}\" version=\"{}\" install-location=\"{}\" auth=\"root\">",
            xml_escape(&cfg.bundle_id),
            xml_escape(&cfg.version),
            xml_escape(&cfg.install_location)
        ),
        format!("  <payload numberOfFiles=\"{num_files}\" installKBytes=\"{install_kbytes}\"/>"),
    ];
    if cfg.source_path.is_dir()
        && cfg
            .source_path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| matches!(e, "app" | "component" | "vst3" | "clap"))
    {
        let b_id = xml_escape(&cfg.bundle_id);
        let b_ver = xml_escape(&cfg.version);
        let b_name = cfg
            .source_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("App.app");
        let b_path = xml_escape(&format!("./{b_name}"));
        pkg_info_lines.push(format!(
            "  <bundle id=\"{b_id}\" CFBundleIdentifier=\"{b_id}\" path=\"{b_path}\" CFBundleVersion=\"{b_ver}\" CFBundleShortVersionString=\"{b_ver}\"/>"
        ));
        pkg_info_lines.push("  <bundle-version>".to_string());
        pkg_info_lines.push(format!("    <bundle id=\"{b_id}\"/>"));
        pkg_info_lines.push("  </bundle-version>".to_string());
    }
    if !script_names.is_empty() {
        pkg_info_lines.push("  <scripts>".to_string());
        for sn in &script_names {
            pkg_info_lines.push(format!("    <{sn} file=\"./{sn}\"/>"));
        }
        pkg_info_lines.push("  </scripts>".to_string());
    }
    pkg_info_lines.push("</pkg-info>\n".to_string());
    let pkg_info_bytes = pkg_info_lines.join("\n").into_bytes();

    let mut comp_entries = vec![
        XarEntry::File {
            name: "Bom".to_string(),
            mode: "0644",
            data: bom_bytes,
        },
        XarEntry::File {
            name: "PackageInfo".to_string(),
            mode: "0644",
            data: pkg_info_bytes,
        },
        XarEntry::File {
            name: "Payload".to_string(),
            mode: "0644",
            data: payload_gz,
        },
    ];
    if let Some(sgz) = scripts_gz {
        comp_entries.push(XarEntry::File {
            name: "Scripts".to_string(),
            mode: "0644",
            data: sgz,
        });
    }

    let xar_bytes = if cfg.product_archive {
        let comp_name = format!("{}.pkg", cfg.bundle_id);
        let title_str = cfg.title.as_deref().unwrap_or(&cfg.bundle_id);
        let esc_t = xml_escape(title_str);
        let esc_id = xml_escape(&cfg.bundle_id);
        let esc_v = xml_escape(&cfg.version);
        let esc_c = xml_escape(&comp_name);
        let dist_xml = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
             <installer-gui-script minSpecVersion=\"1\">\n\
               <title>{esc_t}</title>\n\
               <options customize=\"never\" require-scripts=\"false\" hostArchitectures=\"arm64,x86_64\"/>\n\
               <choices-outline>\n\
                 <line choice=\"default\">\n\
                   <line choice=\"{esc_id}\"/>\n\
                 </line>\n\
               </choices-outline>\n\
               <choice id=\"default\"/>\n\
               <choice id=\"{esc_id}\" visible=\"false\">\n\
                 <pkg-ref id=\"{esc_id}\"/>\n\
               </choice>\n\
               <pkg-ref id=\"{esc_id}\" version=\"{esc_v}\" installKBytes=\"{install_kbytes}\" auth=\"root\">#{esc_c}</pkg-ref>\n\
             </installer-gui-script>\n"
        );
        build_xar_archive(&[
            XarEntry::File {
                name: "Distribution".to_string(),
                mode: "0644",
                data: dist_xml.into_bytes(),
            },
            XarEntry::Dir {
                name: comp_name,
                children: comp_entries,
            },
        ])?
    } else {
        build_xar_archive(&comp_entries)?
    };

    if let Some(p) = cfg.output_path.parent() {
        if !p.as_os_str().is_empty() {
            fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
    }
    fs::write(&cfg.output_path, &xar_bytes)
        .map_err(|e| format!("Failed writing {}: {e}", cfg.output_path.display()))?;

    Ok(PkgPackReport {
        ok: true,
        pkg_path: cfg.output_path.to_string_lossy().to_string(),
        pkg_bytes: xar_bytes.len(),
        payload_files: num_files,
        install_kbytes,
        product_archive: cfg.product_archive,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

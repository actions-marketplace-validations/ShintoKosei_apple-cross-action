// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust Apple `.icns` Multi-Resolution Icon Packager, iOS SpringBoard Opaque-RGB Resizer (`icon-gen`),
//! and `.xcassets` -> `BOMStore` CoreUI `Assets.car` + `GeneratedAssetSymbols.swift` Compiler (`car-compile`).
//!
//! Replaces Python `src/icns_gen.py`, `src/package_ios.py` pixel-loop PNG resizer, `src/bom_car_writer.py`,
//! and `src/xcassets_compiler.py` with zero external image crates and SIMD `zlib-rs` compression.

use crc32fast::Hasher as Crc32Hasher;
use flate2::read::{DeflateDecoder, ZlibDecoder};
use flate2::write::ZlibEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;

const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
const ICNS_MAGIC: [u8; 4] = *b"icns";

const ICNS_SLOTS: [([u8; 4], u32); 8] = [
    (*b"ic11", 32),
    (*b"ic12", 64),
    (*b"ic07", 128),
    (*b"ic13", 256),
    (*b"ic08", 256),
    (*b"ic14", 512),
    (*b"ic09", 512),
    (*b"ic10", 1024),
];

const IOS_ICON_SPECS: [(&str, u32); 6] = [
    ("AppIcon60x60@2x.png", 120),
    ("AppIcon60x60@3x.png", 180),
    ("AppIcon76x76@2x~ipad.png", 152),
    ("AppIcon83.5x83.5@2x~ipad.png", 167),
    ("AppIcon40x40@2x.png", 80),
    ("AppIcon1024x1024.png", 1024),
];

#[derive(Debug, Clone)]
pub struct RgbaImage {
    pub width: u32,
    pub height: u32,
    pub data: Vec<u8>, // width * height * 4 (RGBA8)
}

#[inline]
fn paeth_predictor(a: i32, b: i32, c: i32) -> u8 {
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

/// Decode an 8-bit PNG (Grayscale, RGB, Palette, Gray+Alpha, or RGBA) into `RgbaImage`.
pub fn decode_png_rgba(raw: &[u8]) -> Result<RgbaImage, String> {
    if raw.len() < 33 || raw[..8] != PNG_SIG {
        return Err("Invalid PNG signature".to_string());
    }
    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut interlace = 0u8;
    let mut palette: Vec<[u8; 3]> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();
    let mut idat = Vec::new();

    while pos + 8 <= raw.len() {
        let len = u32::from_be_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
        let ctype: [u8; 4] = raw[pos + 4..pos + 8].try_into().unwrap();
        pos += 8;
        if pos + len + 4 > raw.len() {
            return Err("Truncated PNG chunk".to_string());
        }
        let cdata = &raw[pos..pos + len];
        pos += len + 4;

        match &ctype {
            b"IHDR" => {
                if cdata.len() < 13 {
                    return Err("Invalid PNG IHDR length".to_string());
                }
                width = u32::from_be_bytes(cdata[0..4].try_into().unwrap());
                height = u32::from_be_bytes(cdata[4..8].try_into().unwrap());
                bit_depth = cdata[8];
                color_type = cdata[9];
                interlace = cdata[12];
            }
            b"PLTE" => {
                palette.clear();
                for rgb in cdata.chunks_exact(3) {
                    palette.push([rgb[0], rgb[1], rgb[2]]);
                }
            }
            b"tRNS" => {
                trns = cdata.to_vec();
            }
            b"IDAT" => {
                idat.extend_from_slice(cdata);
            }
            b"IEND" => break,
            _ => {}
        }
    }

    if width == 0 || height == 0 || width > 16384 || height > 16384 {
        return Err(format!("Unsupported PNG dimensions {width}x{height}"));
    }
    if interlace != 0 {
        return Err("Interlaced Adam7 PNG icon requires non-interlaced PNG source".to_string());
    }
    if bit_depth != 8 && bit_depth != 16 {
        return Err(format!("Unsupported PNG bit depth {bit_depth} (expected 8 or 16)"));
    }

    let channels: usize = match color_type {
        0 => 1,
        2 => 3,
        3 => 1,
        4 => 2,
        6 => 4,
        other => return Err(format!("Unsupported PNG color_type {other}")),
    };
    let bpp = channels * (bit_depth as usize / 8);
    let stride = (width as usize) * bpp;
    let expected = (height as usize) * (1 + stride);

    let mut inflated = Vec::with_capacity(expected);
    ZlibDecoder::new(&idat[..])
        .read_to_end(&mut inflated)
        .map_err(|e| format!("PNG IDAT zlib inflate failed: {e}"))?;
    if inflated.len() < expected {
        return Err(format!(
            "PNG IDAT decompressed size {} smaller than expected {}",
            inflated.len(),
            expected
        ));
    }

    let mut prev_row = vec![0u8; stride];
    let mut cur_row = vec![0u8; stride];
    let mut rgba = Vec::with_capacity((width as usize) * (height as usize) * 4);

    for y in 0..(height as usize) {
        let row_off = y * (1 + stride);
        let filter = inflated[row_off];
        let src = &inflated[row_off + 1..row_off + 1 + stride];
        match filter {
            0 => cur_row.copy_from_slice(src),
            1 => {
                for i in 0..stride {
                    let left = if i >= bpp { cur_row[i - bpp] } else { 0 };
                    cur_row[i] = src[i].wrapping_add(left);
                }
            }
            2 => {
                for ((dst, &s), &up) in cur_row.iter_mut().zip(src.iter()).zip(prev_row.iter()) {
                    *dst = s.wrapping_add(up);
                }
            }
            3 => {
                for i in 0..stride {
                    let left = if i >= bpp { cur_row[i - bpp] as u16 } else { 0 };
                    let up = prev_row[i] as u16;
                    cur_row[i] = src[i].wrapping_add(((left + up) >> 1) as u8);
                }
            }
            4 => {
                for i in 0..stride {
                    let a = if i >= bpp { cur_row[i - bpp] as i32 } else { 0 };
                    let b = prev_row[i] as i32;
                    let c = if i >= bpp { prev_row[i - bpp] as i32 } else { 0 };
                    cur_row[i] = src[i].wrapping_add(paeth_predictor(a, b, c));
                }
            }
            other => return Err(format!("Unknown PNG scanline filter {other}")),
        }

        let step = bit_depth as usize / 8;
        for x in 0..(width as usize) {
            let p = x * bpp;
            match color_type {
                6 => {
                    rgba.extend_from_slice(&[
                        cur_row[p],
                        cur_row[p + step],
                        cur_row[p + 2 * step],
                        cur_row[p + 3 * step],
                    ]);
                }
                2 => {
                    rgba.extend_from_slice(&[
                        cur_row[p],
                        cur_row[p + step],
                        cur_row[p + 2 * step],
                        255,
                    ]);
                }
                0 => {
                    let g = cur_row[p];
                    rgba.extend_from_slice(&[g, g, g, 255]);
                }
                4 => {
                    let g = cur_row[p];
                    let a = cur_row[p + step];
                    rgba.extend_from_slice(&[g, g, g, a]);
                }
                3 => {
                    let idx = cur_row[p] as usize;
                    let rgb = palette.get(idx).copied().unwrap_or([0, 0, 0]);
                    let a = trns.get(idx).copied().unwrap_or(255);
                    rgba.extend_from_slice(&[rgb[0], rgb[1], rgb[2], a]);
                }
                _ => unreachable!(),
            }
        }
        std::mem::swap(&mut prev_row, &mut cur_row);
    }

    Ok(RgbaImage {
        width,
        height,
        data: rgba,
    })
}

pub fn peek_png_dimensions(raw: &[u8]) -> Option<(u32, u32)> {
    if raw.len() >= 24 && raw[..8] == PNG_SIG && &raw[12..16] == b"IHDR" {
        let w = u32::from_be_bytes(raw[16..20].try_into().ok()?);
        let h = u32::from_be_bytes(raw[20..24].try_into().ok()?);
        Some((w, h))
    } else {
        None
    }
}

pub fn square_rgba_canvas(img: &RgbaImage) -> RgbaImage {
    if img.width == img.height {
        return img.clone();
    }
    let side = img.width.max(img.height);
    let mut canvas = vec![0u8; (side as usize) * (side as usize) * 4];
    let ox = ((side - img.width) / 2) as usize;
    let oy = ((side - img.height) / 2) as usize;
    for y in 0..(img.height as usize) {
        let src_off = y * (img.width as usize) * 4;
        let dst_off = ((oy + y) * (side as usize) + ox) * 4;
        let row_len = (img.width as usize) * 4;
        canvas[dst_off..dst_off + row_len].copy_from_slice(&img.data[src_off..src_off + row_len]);
    }
    RgbaImage {
        width: side,
        height: side,
        data: canvas,
    }
}

/// High-speed area-integrated bilinear RGBA resizer (anti-aliased for downscaling & smooth for upscaling).
pub fn resize_rgba_square(src: &RgbaImage, dst_side: u32) -> RgbaImage {
    if src.width == dst_side && src.height == dst_side {
        return src.clone();
    }
    let sw = src.width as usize;
    let sh = src.height as usize;
    let dw = dst_side as usize;
    let dh = dst_side as usize;
    let mut out = vec![0u8; dw * dh * 4];

    if sw >= dw && sh >= dh && sw % dw == 0 && sh % dh == 0 {
        // Exact integer box filter fast-path (e.g. 1024 -> 512, 256, 128, 64, 32)
        let kx = sw / dw;
        let ky = sh / dh;
        let area = (kx * ky) as u32;
        for dy in 0..dh {
            for dx in 0..dw {
                let mut acc = [0u32; 4];
                let sy0 = dy * ky;
                let sx0 = dx * kx;
                for yy in sy0..sy0 + ky {
                    let row_base = (yy * sw + sx0) * 4;
                    for xx in 0..kx {
                        let p = row_base + xx * 4;
                        acc[0] += src.data[p] as u32;
                        acc[1] += src.data[p + 1] as u32;
                        acc[2] += src.data[p + 2] as u32;
                        acc[3] += src.data[p + 3] as u32;
                    }
                }
                let o = (dy * dw + dx) * 4;
                out[o] = ((acc[0] + area / 2) / area) as u8;
                out[o + 1] = ((acc[1] + area / 2) / area) as u8;
                out[o + 2] = ((acc[2] + area / 2) / area) as u8;
                out[o + 3] = ((acc[3] + area / 2) / area) as u8;
            }
        }
        return RgbaImage {
            width: dst_side,
            height: dst_side,
            data: out,
        };
    }

    // Fixed-point 16.16 bilinear / super-sampled filter
    let scale_x = ((sw as u64) << 16) / (dw.max(1) as u64);
    let scale_y = ((sh as u64) << 16) / (dh.max(1) as u64);
    for dy in 0..dh {
        let fy = (((dy as u64) * 2 + 1) * scale_y / 2).saturating_sub(32768);
        let y0 = ((fy >> 16) as usize).min(sh - 1);
        let y1 = (y0 + 1).min(sh - 1);
        let wy = (fy & 0xFFFF) as u32;
        let iwy = 65536 - wy;

        for dx in 0..dw {
            let fx = (((dx as u64) * 2 + 1) * scale_x / 2).saturating_sub(32768);
            let x0 = ((fx >> 16) as usize).min(sw - 1);
            let x1 = (x0 + 1).min(sw - 1);
            let wx = (fx & 0xFFFF) as u32;
            let iwx = 65536 - wx;

            let p00 = (y0 * sw + x0) * 4;
            let p10 = (y0 * sw + x1) * 4;
            let p01 = (y1 * sw + x0) * 4;
            let p11 = (y1 * sw + x1) * 4;

            let o = (dy * dw + dx) * 4;
            for c in 0..4 {
                let top = (src.data[p00 + c] as u32 * iwx + src.data[p10 + c] as u32 * wx) >> 16;
                let bot = (src.data[p01 + c] as u32 * iwx + src.data[p11 + c] as u32 * wx) >> 16;
                out[o + c] = ((top * iwy + bot * wy + 32768) >> 16) as u8;
            }
        }
    }

    RgbaImage {
        width: dst_side,
        height: dst_side,
        data: out,
    }
}

fn write_png_chunk(out: &mut Vec<u8>, ctype: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(ctype);
    out.extend_from_slice(data);
    let mut crc = Crc32Hasher::new();
    crc.update(ctype);
    crc.update(data);
    out.extend_from_slice(&crc.finalize().to_be_bytes());
}

/// Encode `RgbaImage` as PNG (`opaque_rgb = true` writes `color_type = 2` 24-bit RGB composited
/// over `#1C1C1E` dark neutral background for iOS 27 SpringBoard `F43` compliance).
pub fn encode_png(img: &RgbaImage, opaque_rgb: bool) -> Result<Vec<u8>, String> {
    let channels = if opaque_rgb { 3usize } else { 4usize };
    let stride = (img.width as usize) * channels;
    let mut raw_scanlines = Vec::with_capacity((img.height as usize) * (1 + stride));

    for y in 0..(img.height as usize) {
        // Use Sub filter (1) for high compression speed and ratio with SIMD zlib-rs
        raw_scanlines.push(1u8);
        let row_off = y * (img.width as usize) * 4;
        let mut prev = [0u8; 4];
        for x in 0..(img.width as usize) {
            let p = row_off + x * 4;
            let (r, g, b, a) = (
                img.data[p],
                img.data[p + 1],
                img.data[p + 2],
                img.data[p + 3],
            );
            if opaque_rgb {
                let (or, og, ob) = if a == 255 {
                    (r, g, b)
                } else {
                    let al = a as u32;
                    let inv = 255 - al;
                    (
                        ((r as u32 * al + 28 * inv + 127) / 255) as u8,
                        ((g as u32 * al + 28 * inv + 127) / 255) as u8,
                        ((b as u32 * al + 30 * inv + 127) / 255) as u8,
                    )
                };
                raw_scanlines.push(or.wrapping_sub(prev[0]));
                raw_scanlines.push(og.wrapping_sub(prev[1]));
                raw_scanlines.push(ob.wrapping_sub(prev[2]));
                prev[0] = or;
                prev[1] = og;
                prev[2] = ob;
            } else {
                raw_scanlines.push(r.wrapping_sub(prev[0]));
                raw_scanlines.push(g.wrapping_sub(prev[1]));
                raw_scanlines.push(b.wrapping_sub(prev[2]));
                raw_scanlines.push(a.wrapping_sub(prev[3]));
                prev = [r, g, b, a];
            }
        }
    }

    let mut zenc = ZlibEncoder::new(Vec::new(), Compression::default());
    zenc.write_all(&raw_scanlines)
        .map_err(|e| format!("PNG zlib compress failed: {e}"))?;
    let idat = zenc
        .finish()
        .map_err(|e| format!("PNG zlib finish failed: {e}"))?;

    let mut out = Vec::with_capacity(64 + idat.len());
    out.extend_from_slice(&PNG_SIG);
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&img.width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&img.height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = if opaque_rgb { 2 } else { 6 };
    write_png_chunk(&mut out, b"IHDR", &ihdr);
    write_png_chunk(&mut out, b"IDAT", &idat);
    write_png_chunk(&mut out, b"IEND", &[]);
    Ok(out)
}

pub fn generate_icns_bytes(src_png_or_icns: &[u8]) -> Result<Vec<u8>, String> {
    if src_png_or_icns.len() >= 8 && src_png_or_icns[..4] == ICNS_MAGIC {
        return Ok(src_png_or_icns.to_vec());
    }
    let decoded = decode_png_rgba(src_png_or_icns)?;
    let base = square_rgba_canvas(&decoded);

    let mut size_cache: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    for &(_, sz) in &ICNS_SLOTS {
        if let std::collections::btree_map::Entry::Vacant(e) = size_cache.entry(sz) {
            let resized = resize_rgba_square(&base, sz);
            let png = encode_png(&resized, false)?;
            e.insert(png);
        }
    }

    let mut body = Vec::new();
    for &(ostype, sz) in &ICNS_SLOTS {
        let png = &size_cache[&sz];
        let chunk_len = (8 + png.len()) as u32;
        body.extend_from_slice(&ostype);
        body.extend_from_slice(&chunk_len.to_be_bytes());
        body.extend_from_slice(png);
    }

    let total_len = (8 + body.len()) as u32;
    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&ICNS_MAGIC);
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IconGenConfig {
    pub input_path: PathBuf,
    pub output_path: PathBuf,
    /// `"icns"` (macOS `.icns` file), `"ios"` (directory receiving 6 opaque RGB SpringBoard PNGs), or `"png"` (single resized PNG).
    pub mode: String,
    pub size: Option<u32>,
    pub opaque_rgb: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IconGenReport {
    pub ok: bool,
    pub mode: String,
    pub output_path: String,
    pub files_written: Vec<String>,
    pub total_bytes: u64,
    pub elapsed_ms: f64,
}

pub fn run_icon_gen(cfg: &IconGenConfig) -> Result<IconGenReport, String> {
    let t0 = std::time::Instant::now();
    let raw = fs::read(&cfg.input_path)
        .map_err(|e| format!("Failed reading icon source {}: {e}", cfg.input_path.display()))?;

    let mode = cfg.mode.trim().to_ascii_lowercase();
    let mut files_written = Vec::new();
    let mut total_bytes = 0u64;

    match mode.as_str() {
        "icns" => {
            if let Some(p) = cfg.output_path.parent() {
                if !p.as_os_str().is_empty() {
                    fs::create_dir_all(p).map_err(|e| e.to_string())?;
                }
            }
            let icns = generate_icns_bytes(&raw)?;
            total_bytes = icns.len() as u64;
            fs::write(&cfg.output_path, &icns)
                .map_err(|e| format!("Failed writing {}: {e}", cfg.output_path.display()))?;
            files_written.push(cfg.output_path.to_string_lossy().to_string());
        }
        "ios" => {
            fs::create_dir_all(&cfg.output_path).map_err(|e| e.to_string())?;
            let decoded = decode_png_rgba(&raw)?;
            let base = square_rgba_canvas(&decoded);
            for &(fname, side) in &IOS_ICON_SPECS {
                let resized = resize_rgba_square(&base, side);
                let png = encode_png(&resized, true)?;
                let dst = cfg.output_path.join(fname);
                fs::write(&dst, &png).map_err(|e| e.to_string())?;
                total_bytes += png.len() as u64;
                files_written.push(fname.to_string());
            }
        }
        "png" => {
            if let Some(p) = cfg.output_path.parent() {
                if !p.as_os_str().is_empty() {
                    fs::create_dir_all(p).map_err(|e| e.to_string())?;
                }
            }
            let decoded = decode_png_rgba(&raw)?;
            let base = square_rgba_canvas(&decoded);
            let target_sz = cfg.size.unwrap_or(base.width);
            let resized = resize_rgba_square(&base, target_sz);
            let png = encode_png(&resized, cfg.opaque_rgb)?;
            total_bytes = png.len() as u64;
            fs::write(&cfg.output_path, &png).map_err(|e| e.to_string())?;
            files_written.push(cfg.output_path.to_string_lossy().to_string());
        }
        other => {
            return Err(format!(
                "Unsupported icon-gen --mode {other:?} (expected icns, ios, or png)"
            ))
        }
    }

    Ok(IconGenReport {
        ok: true,
        mode,
        output_path: cfg.output_path.to_string_lossy().to_string(),
        files_written,
        total_bytes,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

// ============================================================================
// Pure-Rust Apple `BOMStore` + CoreUI `Assets.car` & `GeneratedAssetSymbols.swift`
// ============================================================================

const ATTR_APPEARANCE: u16 = 7;
const ATTR_DIMENSION1: u16 = 8;
const ATTR_SCALE: u16 = 12;
const ATTR_IDIOM: u16 = 15;
const ATTR_SUBTYPE: u16 = 16;
const ATTR_IDENTIFIER: u16 = 17;
const ATTR_GAMUT: u16 = 24;
const ATTR_ELEMENT: u16 = 1;
const ATTR_PART: u16 = 2;

const KEYFORMAT_TOKENS: [u32; 9] = [
    ATTR_APPEARANCE as u32,
    ATTR_GAMUT as u32,
    ATTR_IDIOM as u32,
    ATTR_SUBTYPE as u32,
    ATTR_SCALE as u32,
    ATTR_IDENTIFIER as u32,
    ATTR_ELEMENT as u32,
    ATTR_PART as u32,
    ATTR_DIMENSION1 as u32,
];

const ELEMENT_UNIVERSAL_ASSET: u16 = 85;
const PART_REGULAR: u16 = 181;
const PART_RAW_DATA: u16 = 182;
const PART_NAMED_COLOR: u16 = 183;

const LAYOUT_ONE_PART_SCALE: u16 = 12;
const LAYOUT_RAW_DATA: u16 = 1000;
const LAYOUT_COLOR: u16 = 1009;
const LAYOUT_VECTOR_GLYPH: u16 = 1013;

fn idiom_to_id(raw: &str) -> u16 {
    match raw.trim().to_ascii_lowercase().as_str() {
        "iphone" => 1,
        "ipad" => 2,
        "tv" => 3,
        "car" => 4,
        "watch" => 5,
        "marketing" => 6,
        "mac" => 7,
        "vision" => 8,
        _ => 0,
    }
}

pub struct CarBomWriter {
    blocks: Vec<Vec<u8>>,
    named_vars: Vec<(String, u32)>,
}

impl Default for CarBomWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl CarBomWriter {
    pub fn new() -> Self {
        Self {
            blocks: vec![Vec::new()], // slot 0 reserved null
            named_vars: Vec::new(),
        }
    }

    pub fn add_block(&mut self, payload: Vec<u8>) -> u32 {
        let idx = self.blocks.len() as u32;
        self.blocks.push(payload);
        idx
    }

    pub fn set_named_var(&mut self, name: &str, block_index: u32) {
        self.named_vars.retain(|(k, _)| k != name);
        self.named_vars.push((name.to_string(), block_index));
    }

    pub fn add_btree(&mut self, tree_name: &str, mut entries: Vec<(Vec<u8>, Vec<u8>)>) -> u32 {
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut leaf_pairs = Vec::with_capacity(entries.len());
        for (k, v) in entries {
            let v_idx = self.add_block(v);
            let k_idx = self.add_block(k);
            leaf_pairs.push((v_idx, k_idx));
        }

        let mut paths_buf = Vec::with_capacity(12 + leaf_pairs.len() * 8);
        paths_buf.extend_from_slice(&1u16.to_be_bytes());
        paths_buf.extend_from_slice(&(leaf_pairs.len() as u16).to_be_bytes());
        paths_buf.extend_from_slice(&0u32.to_be_bytes());
        paths_buf.extend_from_slice(&0u32.to_be_bytes());
        for (v_idx, k_idx) in &leaf_pairs {
            paths_buf.extend_from_slice(&v_idx.to_be_bytes());
            paths_buf.extend_from_slice(&k_idx.to_be_bytes());
        }
        let root_paths_idx = self.add_block(paths_buf);

        let mut tree_hdr = Vec::with_capacity(21);
        tree_hdr.extend_from_slice(b"tree");
        tree_hdr.extend_from_slice(&1u32.to_be_bytes());
        tree_hdr.extend_from_slice(&root_paths_idx.to_be_bytes());
        tree_hdr.extend_from_slice(&4096u32.to_be_bytes());
        tree_hdr.extend_from_slice(&(leaf_pairs.len() as u32).to_be_bytes());
        tree_hdr.push(0u8);
        let tree_idx = self.add_block(tree_hdr);
        self.set_named_var(tree_name, tree_idx);
        tree_idx
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = vec![0u8; 512];
        let align16 = |buf: &mut Vec<u8>| {
            let rem = buf.len() % 16;
            if rem != 0 {
                buf.resize(buf.len() + (16 - rem), 0);
            }
        };

        let mut coords: Vec<(u32, u32)> = Vec::with_capacity(self.blocks.len());
        coords.push((0, 0));
        for blk in &self.blocks[1..] {
            align16(&mut out);
            let addr = out.len() as u32;
            out.extend_from_slice(blk);
            coords.push((addr, blk.len() as u32));
        }

        align16(&mut out);
        let vars_offset = out.len() as u32;
        let mut vars_buf = Vec::new();
        vars_buf.extend_from_slice(&(self.named_vars.len() as u32).to_be_bytes());
        for (vname, bidx) in &self.named_vars {
            let nb = vname.as_bytes();
            vars_buf.extend_from_slice(&bidx.to_be_bytes());
            vars_buf.push(nb.len() as u8);
            vars_buf.extend_from_slice(nb);
        }
        let vars_length = vars_buf.len() as u32;
        out.extend_from_slice(&vars_buf);

        align16(&mut out);
        let index_offset = out.len() as u32;
        let mut idx_buf = Vec::with_capacity(4 + coords.len() * 8 + 12);
        idx_buf.extend_from_slice(&(coords.len() as u32).to_be_bytes());
        for &(addr, len) in &coords {
            idx_buf.extend_from_slice(&addr.to_be_bytes());
            idx_buf.extend_from_slice(&len.to_be_bytes());
        }
        idx_buf.extend_from_slice(&0u32.to_be_bytes());
        idx_buf.extend_from_slice(&0u32.to_be_bytes());
        idx_buf.extend_from_slice(&0u32.to_be_bytes());
        let index_length = idx_buf.len() as u32;
        out.extend_from_slice(&idx_buf);

        let non_null_blocks = (coords.len() - 1) as u32;
        out[0..8].copy_from_slice(b"BOMStore");
        out[8..12].copy_from_slice(&1u32.to_be_bytes());
        out[12..16].copy_from_slice(&non_null_blocks.to_be_bytes());
        out[16..20].copy_from_slice(&index_offset.to_be_bytes());
        out[20..24].copy_from_slice(&index_length.to_be_bytes());
        out[24..28].copy_from_slice(&vars_offset.to_be_bytes());
        out[28..32].copy_from_slice(&vars_length.to_be_bytes());
        out
    }
}

#[derive(Debug, Clone)]
pub struct CarColorVariant {
    pub rgba: [f64; 4],
    pub color_space: String,
    pub appearance: String,
    pub idiom: String,
    pub high_contrast: bool,
}

#[derive(Debug, Clone)]
pub struct CarDataVariant {
    pub payload: Vec<u8>,
    pub idiom: String,
}

#[derive(Debug, Clone)]
pub struct CarImageVariant {
    pub bytes: Vec<u8>,
    pub scale: u16,
    pub width: u32,
    pub height: u32,
    pub idiom: String,
    pub appearance: String,
    pub is_svg: bool,
}

#[allow(clippy::too_many_arguments)]
fn pack_rendition_key(
    appearance: u16,
    gamut: u16,
    idiom: u16,
    subtype: u16,
    scale: u16,
    identifier: u16,
    element: u16,
    part: u16,
    dim1: u16,
) -> Vec<u8> {
    let vals = [
        appearance, gamut, idiom, subtype, scale, identifier, element, part, dim1,
    ];
    let mut out = Vec::with_capacity(18);
    for v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

fn pack_facet_key(asset_name: &str, identifier: u16, part: u16) -> (Vec<u8>, Vec<u8>) {
    let mut v = Vec::with_capacity(18);
    v.extend_from_slice(&0i16.to_le_bytes());
    v.extend_from_slice(&0i16.to_le_bytes());
    v.extend_from_slice(&3u16.to_le_bytes());
    for (tok, val) in [
        (ATTR_ELEMENT, ELEMENT_UNIVERSAL_ASSET),
        (ATTR_PART, part),
        (ATTR_IDENTIFIER, identifier),
    ] {
        v.extend_from_slice(&tok.to_le_bytes());
        v.extend_from_slice(&val.to_le_bytes());
    }
    (asset_name.as_bytes().to_vec(), v)
}

#[allow(clippy::too_many_arguments)]
fn build_csui_rendition(
    name: &str,
    layout: u16,
    width: u32,
    height: u32,
    scale_factor: u32,
    pixel_format: &[u8; 4],
    color_space_id: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut hdr = Vec::with_capacity(180 + payload.len());
    hdr.extend_from_slice(b"IUCS");
    hdr.extend_from_slice(&1u32.to_le_bytes());
    hdr.extend_from_slice(&0u32.to_le_bytes());
    hdr.extend_from_slice(&width.to_le_bytes());
    hdr.extend_from_slice(&height.to_le_bytes());
    hdr.extend_from_slice(&scale_factor.to_le_bytes());
    hdr.extend_from_slice(pixel_format);
    hdr.extend_from_slice(&(color_space_id & 0xF).to_le_bytes());
    hdr.extend_from_slice(&0u32.to_le_bytes());
    hdr.extend_from_slice(&layout.to_le_bytes());
    hdr.extend_from_slice(&0u16.to_le_bytes());
    let mut name_fixed = [0u8; 128];
    let nb = name.as_bytes();
    let copy_len = nb.len().min(127);
    name_fixed[..copy_len].copy_from_slice(&nb[..copy_len]);
    hdr.extend_from_slice(&name_fixed);
    hdr.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    // TLV terminator (8 zero bytes)
    hdr.extend_from_slice(&[0u8; 8]);
    hdr.extend_from_slice(payload);
    hdr
}

fn parse_color_component(raw: &serde_json::Value) -> f64 {
    if let Some(f) = raw.as_f64() {
        return f.clamp(0.0, 1.0);
    }
    if let Some(s) = raw.as_str() {
        let tr = s.trim();
        if let Some(hex) = tr.strip_prefix("0x").or_else(|| tr.strip_prefix("0X")) {
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                return (v as f64) / 255.0;
            }
        }
        if tr.contains('.') {
            if let Ok(f) = tr.parse::<f64>() {
                return f.clamp(0.0, 1.0);
            }
        }
        if let Ok(iv) = tr.parse::<u32>() {
            if iv > 1 {
                return ((iv.min(255)) as f64) / 255.0;
            }
            return iv as f64;
        }
    }
    0.0
}

pub fn sanitize_swift_asset_identifier(name: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            cur.push(ch);
        } else if !cur.is_empty() {
            parts.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    if parts.is_empty() {
        return "_asset".to_string();
    }
    let mut out = String::new();
    for (i, part) in parts.iter().enumerate() {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            if i == 0 {
                out.push(first.to_ascii_lowercase());
                out.push_str(chars.as_str());
            } else {
                out.push(first.to_ascii_uppercase());
                out.push_str(chars.as_str());
            }
        }
    }
    if out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        out.insert(0, '_');
    }
    const SWIFT_KW: &[&str] = &[
        "class", "default", "enum", "extension", "false", "func", "import", "init", "internal",
        "let", "nil", "open", "operator", "private", "protocol", "public", "return", "self",
        "Self", "static", "struct", "super", "switch", "true", "try", "Type", "typealias", "var",
    ];
    if SWIFT_KW.contains(&out.as_str()) {
        format!("`{out}`")
    } else {
        out
    }
}

pub fn render_generated_asset_symbols_swift(
    colors: &BTreeMap<String, Vec<CarColorVariant>>,
    image_names: &BTreeSet<String>,
    visibility: &str,
) -> String {
    let vis = if visibility.trim().is_empty() {
        "internal"
    } else {
        visibility.trim()
    };
    let mut lines = vec![
        "// Auto-synthesized asset symbol extensions (Xcode 15+ compatible)".to_string(),
        "import Foundation".to_string(),
        "#if canImport(DeveloperToolsSupport)".to_string(),
        "import DeveloperToolsSupport".to_string(),
        "#endif".to_string(),
        "#if canImport(SwiftUI)".to_string(),
        "import SwiftUI".to_string(),
        "#endif".to_string(),
        "#if !os(macOS) && canImport(UIKit)".to_string(),
        "import UIKit".to_string(),
        "#elseif os(macOS) && canImport(AppKit)".to_string(),
        "import AppKit".to_string(),
        "#endif".to_string(),
        String::new(),
        "private nonisolated final class _AppleCrossAssetBundleToken {}".to_string(),
        "private nonisolated let _appleCrossAssetBundle: Bundle = {".to_string(),
        "    #if SWIFT_PACKAGE".to_string(),
        "    return Bundle.module".to_string(),
        "    #else".to_string(),
        "    return Bundle(for: _AppleCrossAssetBundleToken.self)".to_string(),
        "    #endif".to_string(),
        "}()".to_string(),
        String::new(),
    ];

    if !colors.is_empty() || !image_names.is_empty() {
        lines.push("#if canImport(DeveloperToolsSupport)".to_string());
        if !colors.is_empty() {
            lines.push(
                "@available(iOS 17.0, macOS 14.0, tvOS 17.0, watchOS 10.0, visionOS 1.0, *)"
                    .to_string(),
            );
            lines.push("extension DeveloperToolsSupport.ColorResource {".to_string());
            let mut seen = BTreeSet::new();
            for cname in colors.keys() {
                let sym = sanitize_swift_asset_identifier(cname);
                if seen.insert(sym.clone()) {
                    let esc = cname.replace('\\', "\\\\").replace('"', "\\\"");
                    lines.push(format!(
                        "    {vis} nonisolated static let {sym} = DeveloperToolsSupport.ColorResource(name: \"{esc}\", bundle: _appleCrossAssetBundle)"
                    ));
                }
            }
            lines.push("}".to_string());
            lines.push(String::new());
        }
        if !image_names.is_empty() {
            lines.push(
                "@available(iOS 17.0, macOS 14.0, tvOS 17.0, watchOS 10.0, visionOS 1.0, *)"
                    .to_string(),
            );
            lines.push("extension DeveloperToolsSupport.ImageResource {".to_string());
            let mut seen = BTreeSet::new();
            for iname in image_names {
                let sym = sanitize_swift_asset_identifier(iname);
                if seen.insert(sym.clone()) {
                    let esc = iname.replace('\\', "\\\\").replace('"', "\\\"");
                    lines.push(format!(
                        "    {vis} nonisolated static let {sym} = DeveloperToolsSupport.ImageResource(name: \"{esc}\", bundle: _appleCrossAssetBundle)"
                    ));
                }
            }
            lines.push("}".to_string());
            lines.push(String::new());
        }
        lines.push("#endif".to_string());
        lines.push(String::new());
    }

    if !colors.is_empty() {
        lines.push("#if canImport(SwiftUI)".to_string());
        lines.push(
            "@available(iOS 17.0, macOS 14.0, tvOS 17.0, watchOS 10.0, visionOS 1.0, *)"
                .to_string(),
        );
        lines.push("extension SwiftUI.Color {".to_string());
        let mut seen: BTreeSet<String> = [
            "accentColor",
            "primary",
            "secondary",
            "clear",
            "black",
            "white",
            "gray",
            "red",
            "green",
            "blue",
            "orange",
            "yellow",
            "pink",
            "purple",
            "indigo",
            "mint",
            "teal",
            "cyan",
            "brown",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        for (cname, vars) in colors {
            let sym = sanitize_swift_asset_identifier(cname);
            if !seen.insert(sym.clone()) || vars.is_empty() {
                continue;
            }
            let light = vars
                .iter()
                .find(|v| v.appearance != "dark")
                .unwrap_or(&vars[0]);
            let cs = if light.color_space.contains("p3") {
                ".displayP3"
            } else {
                ".sRGB"
            };
            lines.push(format!(
                "    {vis} static var {sym}: SwiftUI.Color {{ SwiftUI.Color({cs}, red: {:.6}, green: {:.6}, blue: {:.6}, opacity: {:.6}) }}",
                light.rgba[0], light.rgba[1], light.rgba[2], light.rgba[3]
            ));
        }
        lines.push("}".to_string());
        lines.push("#endif".to_string());
        lines.push(String::new());
    }
    lines.join("\n")
}

pub fn build_assets_car_bytes(
    colors: &BTreeMap<String, Vec<CarColorVariant>>,
    datasets: &BTreeMap<String, Vec<CarDataVariant>>,
    images: &BTreeMap<String, Vec<CarImageVariant>>,
    symbols: &BTreeMap<String, Vec<u8>>,
    platform: &str,
) -> (Vec<u8>, usize) {
    let mut bom = CarBomWriter::new();
    let mut facet_entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut rendition_entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut next_ident: u16 = 1;

    for (cname, variants) in colors {
        let ident = next_ident;
        next_ident = next_ident.saturating_add(1);
        facet_entries.push(pack_facet_key(cname, ident, PART_NAMED_COLOR));
        for (idx, cv) in variants.iter().enumerate() {
            let app_id = if cv.appearance == "dark" { 1 } else { 0 };
            let gamut_id = if cv.color_space.contains("p3") { 1 } else { 0 };
            let cs_id: u32 = if cv.color_space.contains("p3") {
                3
            } else if cv.color_space.contains("extended") {
                4
            } else {
                1
            };
            let rk = pack_rendition_key(
                app_id,
                gamut_id,
                idiom_to_id(&cv.idiom),
                u16::from(cv.high_contrast),
                1,
                ident,
                ELEMENT_UNIVERSAL_ASSET,
                PART_NAMED_COLOR,
                idx as u16,
            );
            let mut colr = Vec::with_capacity(44);
            colr.extend_from_slice(b"RLOC");
            colr.extend_from_slice(&1u32.to_le_bytes());
            colr.extend_from_slice(&((cs_id & 0xFF) | (1 << 8)).to_le_bytes());
            for comp in cv.rgba {
                colr.extend_from_slice(&comp.to_le_bytes());
            }
            let csui = build_csui_rendition(
                cname,
                LAYOUT_COLOR,
                0,
                0,
                100,
                &[0, 0, 0, 0],
                cs_id,
                &colr,
            );
            rendition_entries.push((rk, csui));
        }
    }

    for (dname, variants) in datasets {
        let ident = next_ident;
        next_ident = next_ident.saturating_add(1);
        facet_entries.push(pack_facet_key(dname, ident, PART_RAW_DATA));
        for (idx, dv) in variants.iter().enumerate() {
            let rk = pack_rendition_key(
                0,
                0,
                idiom_to_id(&dv.idiom),
                0,
                1,
                ident,
                ELEMENT_UNIVERSAL_ASSET,
                PART_RAW_DATA,
                idx as u16,
            );
            let mut atad = Vec::with_capacity(12 + dv.payload.len());
            atad.extend_from_slice(b"ATAD");
            atad.extend_from_slice(&0u32.to_le_bytes());
            atad.extend_from_slice(&(dv.payload.len() as u32).to_le_bytes());
            atad.extend_from_slice(&dv.payload);
            let csui = build_csui_rendition(
                dname,
                LAYOUT_RAW_DATA,
                0,
                0,
                100,
                b"DATA",
                1,
                &atad,
            );
            rendition_entries.push((rk, csui));
        }
    }

    for (iname, variants) in images {
        let ident = next_ident;
        next_ident = next_ident.saturating_add(1);
        facet_entries.push(pack_facet_key(iname, ident, PART_REGULAR));
        for (idx, iv) in variants.iter().enumerate() {
            let app_id = if iv.appearance == "dark" { 1 } else { 0 };
            let scale = iv.scale.max(1);
            let rk = pack_rendition_key(
                app_id,
                0,
                idiom_to_id(&iv.idiom),
                0,
                scale,
                ident,
                ELEMENT_UNIVERSAL_ASSET,
                PART_REGULAR,
                idx as u16,
            );
            let mut atad = Vec::with_capacity(12 + iv.bytes.len());
            atad.extend_from_slice(b"ATAD");
            atad.extend_from_slice(&0u32.to_le_bytes());
            atad.extend_from_slice(&(iv.bytes.len() as u32).to_le_bytes());
            atad.extend_from_slice(&iv.bytes);
            let pfmt = if iv.is_svg { b"SVG " } else { b"PNG " };
            let lay = if iv.is_svg {
                LAYOUT_VECTOR_GLYPH
            } else {
                LAYOUT_ONE_PART_SCALE
            };
            let csui = build_csui_rendition(
                iname,
                lay,
                iv.width,
                iv.height,
                (scale as u32) * 100,
                pfmt,
                1,
                &atad,
            );
            rendition_entries.push((rk, csui));
        }
    }

    for (sname, svg_bytes) in symbols {
        let ident = next_ident;
        next_ident = next_ident.saturating_add(1);
        facet_entries.push(pack_facet_key(sname, ident, PART_REGULAR));
        let rk = pack_rendition_key(
            0,
            0,
            0,
            0,
            1,
            ident,
            ELEMENT_UNIVERSAL_ASSET,
            PART_REGULAR,
            0,
        );
        let mut atad = Vec::with_capacity(12 + svg_bytes.len());
        atad.extend_from_slice(b"ATAD");
        atad.extend_from_slice(&0u32.to_le_bytes());
        atad.extend_from_slice(&(svg_bytes.len() as u32).to_le_bytes());
        atad.extend_from_slice(svg_bytes);
        let csui = build_csui_rendition(
            sname,
            LAYOUT_VECTOR_GLYPH,
            0,
            0,
            100,
            b"SVG ",
            1,
            &atad,
        );
        rendition_entries.push((rk, csui));
    }

    let mut car_hdr = Vec::with_capacity(436);
    car_hdr.extend_from_slice(b"CTAR");
    car_hdr.extend_from_slice(&650u32.to_le_bytes());
    car_hdr.extend_from_slice(&17u32.to_le_bytes());
    car_hdr.extend_from_slice(&0u32.to_le_bytes());
    car_hdr.extend_from_slice(&(rendition_entries.len() as u32).to_le_bytes());
    let mut main_ver = [0u8; 128];
    let mv = b"@(#)PROGRAM:CoreUI  PROJECT:CoreUI-918\n";
    main_ver[..mv.len()].copy_from_slice(mv);
    car_hdr.extend_from_slice(&main_ver);
    let mut sub_ver = [0u8; 256];
    let sv = format!("apple-cross-car-compiler ({platform})");
    let svb = sv.as_bytes();
    sub_ver[..svb.len().min(255)].copy_from_slice(&svb[..svb.len().min(255)]);
    car_hdr.extend_from_slice(&sub_ver);

    let mut sha = Sha256::new();
    sha.update(format!("apple-cross:{platform}:{}", rendition_entries.len()).as_bytes());
    let digest = sha.finalize();
    car_hdr.extend_from_slice(&digest[..16]);

    let mut crc = Crc32Hasher::new();
    for (k, _) in &facet_entries {
        crc.update(k);
    }
    car_hdr.extend_from_slice(&crc.finalize().to_le_bytes());
    car_hdr.extend_from_slice(&4u32.to_le_bytes());
    car_hdr.extend_from_slice(&1u32.to_le_bytes());
    car_hdr.extend_from_slice(&2u32.to_le_bytes());

    let car_idx = bom.add_block(car_hdr);
    bom.set_named_var("CARHEADER", car_idx);

    let mut keyfmt = Vec::with_capacity(12 + KEYFORMAT_TOKENS.len() * 4);
    keyfmt.extend_from_slice(b"tmfk");
    keyfmt.extend_from_slice(&0u32.to_le_bytes());
    keyfmt.extend_from_slice(&(KEYFORMAT_TOKENS.len() as u32).to_le_bytes());
    for tok in KEYFORMAT_TOKENS {
        keyfmt.extend_from_slice(&tok.to_le_bytes());
    }
    let kf_idx = bom.add_block(keyfmt);
    bom.set_named_var("KEYFORMAT", kf_idx);

    let mut ext_meta = Vec::with_capacity(264);
    ext_meta.extend_from_slice(b"META");
    ext_meta.extend_from_slice(&1u32.to_le_bytes());
    let mut meta_str = [0u8; 256];
    let ms = format!("DeploymentPlatform={platform}");
    let msb = ms.as_bytes();
    meta_str[..msb.len().min(255)].copy_from_slice(&msb[..msb.len().min(255)]);
    ext_meta.extend_from_slice(&meta_str);
    let em_idx = bom.add_block(ext_meta);
    bom.set_named_var("EXTENDED_METADATA", em_idx);

    bom.add_btree(
        "APPEARANCEKEYS",
        vec![
            (b"UIAppearanceAny".to_vec(), 0u16.to_le_bytes().to_vec()),
            (b"UIAppearanceDark".to_vec(), 1u16.to_le_bytes().to_vec()),
        ],
    );
    bom.add_btree("FACETKEYS", facet_entries);
    bom.add_btree("RENDITIONS", rendition_entries.clone());

    (bom.serialize(), rendition_entries.len())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarCompileConfig {
    pub xcassets_dirs: Vec<PathBuf>,
    pub output_dir: PathBuf,
    pub platform: String,
    pub swift_symbols_out: Option<PathBuf>,
    pub module_visibility: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarCompileReport {
    pub ok: bool,
    pub assets_car_path: String,
    pub assets_car_bytes: usize,
    pub rendition_count: usize,
    pub color_sets: usize,
    pub image_sets: usize,
    pub data_sets: usize,
    pub app_icon_staged: Option<String>,
    pub swift_symbols_path: Option<String>,
    pub elapsed_ms: f64,
}

pub fn run_car_compile(cfg: &CarCompileConfig) -> Result<CarCompileReport, String> {
    let t0 = std::time::Instant::now();
    fs::create_dir_all(&cfg.output_dir).map_err(|e| e.to_string())?;

    let mut colors: BTreeMap<String, Vec<CarColorVariant>> = BTreeMap::new();
    let mut datasets: BTreeMap<String, Vec<CarDataVariant>> = BTreeMap::new();
    let mut images: BTreeMap<String, Vec<CarImageVariant>> = BTreeMap::new();
    let mut symbols: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut best_icon_png: Option<(u64, PathBuf)> = None;

    for root in &cfg.xcassets_dirs {
        if !root.is_dir() {
            continue;
        }
        for entry in core_macho::constants::safe_walk_dir(root, false) {
            let p = entry.path.as_path();
            if !p.is_dir() {
                continue;
            }
            let Some(ext) = p.extension().and_then(|s| s.to_str()) else {
                continue;
            };
            let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let contents_json = p.join("Contents.json");
            let parsed: serde_json::Value = if contents_json.is_file() {
                fs::read_to_string(&contents_json)
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok())
                    .unwrap_or_else(|| serde_json::json!({}))
            } else {
                serde_json::json!({})
            };

            match ext {
                "colorset" => {
                    let mut list = Vec::new();
                    if let Some(arr) = parsed.get("colors").and_then(|v| v.as_array()) {
                        for item in arr {
                            let cobj = item.get("color").unwrap_or(&serde_json::Value::Null);
                            let cs = cobj
                                .get("color-space")
                                .and_then(|v| v.as_str())
                                .unwrap_or("srgb")
                                .to_string();
                            let comps = cobj.get("components").unwrap_or(&serde_json::Value::Null);
                            let r = parse_color_component(comps.get("red").unwrap_or(&serde_json::Value::Null));
                            let g = parse_color_component(comps.get("green").unwrap_or(&serde_json::Value::Null));
                            let b = parse_color_component(comps.get("blue").unwrap_or(&serde_json::Value::Null));
                            let a = comps
                                .get("alpha")
                                .map(parse_color_component)
                                .unwrap_or(1.0);
                            let mut appearance = "any".to_string();
                            let mut high_contrast = false;
                            if let Some(apps) = item.get("appearances").and_then(|v| v.as_array()) {
                                for ap in apps {
                                    let kind = ap.get("appearance").and_then(|v| v.as_str()).unwrap_or("");
                                    let val = ap.get("value").and_then(|v| v.as_str()).unwrap_or("");
                                    if kind == "luminosity" && val == "dark" {
                                        appearance = "dark".to_string();
                                    }
                                    if kind == "contrast" && val == "high" {
                                        high_contrast = true;
                                    }
                                }
                            }
                            let idiom = item
                                .get("idiom")
                                .and_then(|v| v.as_str())
                                .unwrap_or("universal")
                                .to_string();
                            list.push(CarColorVariant {
                                rgba: [r, g, b, a],
                                color_space: cs,
                                appearance,
                                idiom,
                                high_contrast,
                            });
                        }
                    }
                    if !list.is_empty() {
                        colors.insert(stem.to_string(), list);
                    }
                }
                "dataset" => {
                    let mut list = Vec::new();
                    if let Some(arr) = parsed.get("data").and_then(|v| v.as_array()) {
                        for item in arr {
                            if let Some(fn_str) = item.get("filename").and_then(|v| v.as_str()) {
                                let fp = p.join(fn_str);
                                if let Ok(bytes) = fs::read(&fp) {
                                    let idiom = item
                                        .get("idiom")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("universal")
                                        .to_string();
                                    list.push(CarDataVariant {
                                        payload: bytes,
                                        idiom,
                                    });
                                }
                            }
                        }
                    }
                    if !list.is_empty() {
                        datasets.insert(stem.to_string(), list);
                    }
                }
                "imageset" => {
                    let mut list = Vec::new();
                    if let Some(arr) = parsed.get("images").and_then(|v| v.as_array()) {
                        for item in arr {
                            if let Some(fn_str) = item.get("filename").and_then(|v| v.as_str()) {
                                let fp = p.join(fn_str);
                                if let Ok(bytes) = fs::read(&fp) {
                                    let scale_str = item
                                        .get("scale")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("1x");
                                    let scale = scale_str
                                        .trim_end_matches('x')
                                        .parse::<u16>()
                                        .unwrap_or(1)
                                        .max(1);
                                    let is_svg = fn_str.to_ascii_lowercase().ends_with(".svg");
                                    let (w, h) = peek_png_dimensions(&bytes).unwrap_or((0, 0));
                                    let mut appearance = "any".to_string();
                                    if let Some(apps) =
                                        item.get("appearances").and_then(|v| v.as_array())
                                    {
                                        for ap in apps {
                                            if ap.get("value").and_then(|v| v.as_str())
                                                == Some("dark")
                                            {
                                                appearance = "dark".to_string();
                                            }
                                        }
                                    }
                                    let idiom = item
                                        .get("idiom")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("universal")
                                        .to_string();
                                    list.push(CarImageVariant {
                                        bytes,
                                        scale,
                                        width: w,
                                        height: h,
                                        idiom,
                                        appearance,
                                        is_svg,
                                    });
                                }
                            }
                        }
                    }
                    if !list.is_empty() {
                        images.insert(stem.to_string(), list);
                    }
                }
                "symbolset" => {
                    if let Some(arr) = parsed.get("symbols").and_then(|v| v.as_array()) {
                        for item in arr {
                            if let Some(fn_str) = item.get("filename").and_then(|v| v.as_str()) {
                                if let Ok(bytes) = fs::read(p.join(fn_str)) {
                                    symbols.insert(stem.to_string(), bytes);
                                    break;
                                }
                            }
                        }
                    }
                }
                "appiconset" => {
                    if let Ok(rd) = fs::read_dir(p) {
                        for f in rd.flatten() {
                            let fp = f.path();
                            if fp
                                .extension()
                                .and_then(|s| s.to_str())
                                .is_some_and(|e| e.eq_ignore_ascii_case("png"))
                            {
                                if let Ok(md) = fp.metadata() {
                                    let sz = md.len();
                                    if best_icon_png.as_ref().is_none_or(|(b, _)| sz > *b) {
                                        best_icon_png = Some((sz, fp));
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let mut app_icon_staged = None;
    if let Some((_, icon_src)) = best_icon_png {
        let plat_low = cfg.platform.to_ascii_lowercase();
        if plat_low.contains("mac") {
            let dst_icns = cfg.output_dir.join("AppIcon.icns");
            if run_icon_gen(&IconGenConfig {
                input_path: icon_src,
                output_path: dst_icns.clone(),
                mode: "icns".to_string(),
                size: None,
                opaque_rgb: false,
            })
            .is_ok()
            {
                app_icon_staged = Some(dst_icns.to_string_lossy().to_string());
            }
        } else if run_icon_gen(&IconGenConfig {
            input_path: icon_src,
            output_path: cfg.output_dir.clone(),
            mode: "ios".to_string(),
            size: None,
            opaque_rgb: true,
        })
        .is_ok()
        {
            app_icon_staged = Some(cfg.output_dir.to_string_lossy().to_string());
        }
    }

    let (car_bytes, rendition_count) =
        build_assets_car_bytes(&colors, &datasets, &images, &symbols, &cfg.platform);
    let car_path = cfg.output_dir.join("Assets.car");
    fs::write(&car_path, &car_bytes).map_err(|e| e.to_string())?;

    let mut swift_symbols_path = None;
    if let Some(sym_out) = &cfg.swift_symbols_out {
        if let Some(parent) = sym_out.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        let img_names: BTreeSet<String> = images.keys().cloned().chain(symbols.keys().cloned()).collect();
        let swift_code =
            render_generated_asset_symbols_swift(&colors, &img_names, &cfg.module_visibility);
        fs::write(sym_out, swift_code.as_bytes()).map_err(|e| e.to_string())?;
        swift_symbols_path = Some(sym_out.to_string_lossy().to_string());
    }

    Ok(CarCompileReport {
        ok: true,
        assets_car_path: car_path.to_string_lossy().to_string(),
        assets_car_bytes: car_bytes.len(),
        rendition_count,
        color_sets: colors.len(),
        image_sets: images.len(),
        data_sets: datasets.len(),
        app_icon_staged,
        swift_symbols_path,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

pub fn zlib_inflate_bytes(src: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    ZlibDecoder::new(src)
        .read_to_end(&mut out)
        .map_err(|e| format!("zlib inflate error: {e}"))?;
    Ok(out)
}

pub fn deflate_inflate_bytes(src: &[u8], hint_cap: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(hint_cap);
    DeflateDecoder::new(src)
        .read_to_end(&mut out)
        .map_err(|e| format!("DEFLATE inflate error: {e}"))?;
    Ok(out)
}

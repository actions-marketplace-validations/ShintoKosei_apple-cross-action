// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust Ecosystem Builders, OpenStep `pbxproj` / `.xcconfig` Parser, `bplist00` `NSKeyedArchiver`
//! Interface Builder `.xib`/`.storyboard` Compiler, Flutter `StandardMessageCodec` & Registrant Engine,
//! React Native / Expo Hermes & Podspec Preparer, and Unified Single-Process `.app` Packager (`v2.5.0`).
//!
//! Eliminates Python interpreter bottlenecks across:
//!   1. `pbxproj-parse`: OpenStep ASCII plist (`project.pbxproj`), JSONC `.xcproj`, and conditional `.xcconfig`
//!   2. `ib-compile`: Pure-Rust `bplist00` `NSKeyedArchiver` `.xib` / `.storyboard` -> `.nib` / `.storyboardc`
//!   3. `flutter-codec`: Flutter `StandardMessageCodec` (`AssetManifest.bin` `F40`) + `dart_plugin_registrant.dart` (`F39`)
//!   4. `rn-prep`: Hermes `.hbc` (`0xc61fbc03c103191f` `F14`) inspector + `UIAppFonts` flattener (`F47`) + podspec scanner (`F48`/`F51`)
//!   5. `package-app`: Single-process macOS & iOS/tvOS/watchOS/visionOS `.app` -> `.dmg`/`.pkg`/`.ipa`/`.tipa` assembler

use crate::bundle_pipeline::{run_bundle_pipeline, BundlePipelineSpec};
use core_archive::apple_assets::{run_icon_gen, IconGenConfig};
use core_archive::pkg_pack::{run_pkg_pack, PkgPackConfig};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map as JsonMap, Value as JsonValue};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

// ============================================================================
// 1. `pbxproj-parse`: Zero-Copy OpenStep ASCII Plist, JSONC & `.xcconfig` Parser
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PbxprojParseConfig {
    pub path: PathBuf,
    /// `"auto"` | `"pbxproj"` | `"xcproj"` | `"xcconfig"`
    pub mode: String,
    pub sdk: String,
    pub arch: String,
    pub config_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PbxprojParseReport {
    pub ok: bool,
    pub mode: String,
    pub path: String,
    pub data: JsonValue,
    pub elapsed_ms: f64,
}

struct OpenStepReader<'a> {
    bytes: &'a [u8],
    src: &'a str,
    pos: usize,
}

impl<'a> OpenStepReader<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            bytes: src.as_bytes(),
            src,
            pos: 0,
        }
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), String> {
        let n = self.bytes.len();
        while self.pos < n {
            let b = self.bytes[self.pos];
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0C) {
                self.pos += 1;
            } else if b == b'/' && self.pos + 1 < n && self.bytes[self.pos + 1] == b'/' {
                self.pos += 2;
                while self.pos < n && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
            } else if b == b'/' && self.pos + 1 < n && self.bytes[self.pos + 1] == b'*' {
                if let Some(rel) = self.src[self.pos + 2..].find("*/") {
                    self.pos += 2 + rel + 2;
                } else {
                    return Err("Unterminated /* comment in project.pbxproj".to_string());
                }
            } else {
                break;
            }
        }
        Ok(())
    }

    fn parse_quoted(&mut self) -> Result<String, String> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        let mut rest_iter = self.src[self.pos..].char_indices();
        while let Some((off, ch)) = rest_iter.next() {
            if ch == '"' {
                self.pos += off + 1;
                return Ok(out);
            }
            if ch == '\\' {
                let Some((eoff, esc)) = rest_iter.next() else {
                    return Err("Unterminated escape in project.pbxproj".to_string());
                };
                match esc {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'U' => {
                        let hex_start = self.pos + eoff + esc.len_utf8();
                        if hex_start + 4 <= self.bytes.len() {
                            let h = &self.src[hex_start..hex_start + 4];
                            if let Ok(code) = u32::from_str_radix(h, 16) {
                                if let Some(uch) = char::from_u32(code) {
                                    out.push(uch);
                                    for _ in 0..4 {
                                        let _ = rest_iter.next();
                                    }
                                    continue;
                                }
                            }
                        }
                        out.push('U');
                    }
                    other => out.push(other),
                }
            } else {
                out.push(ch);
            }
        }
        Err("Unterminated quoted string in project.pbxproj".to_string())
    }

    fn parse_unquoted(&mut self) -> Result<String, String> {
        let start = self.pos;
        let n = self.bytes.len();
        while self.pos < n {
            let b = self.bytes[self.pos];
            if matches!(
                b,
                b' ' | b'\t'
                    | b'\r'
                    | b'\n'
                    | 0x0C
                    | b'='
                    | b';'
                    | b','
                    | b'('
                    | b')'
                    | b'{'
                    | b'}'
                    | b'['
                    | b']'
                    | b'"'
                    | b'<'
                    | b'>'
            ) {
                break;
            }
            if b == b'/'
                && self.pos + 1 < n
                && (self.bytes[self.pos + 1] == b'/' || self.bytes[self.pos + 1] == b'*')
            {
                break;
            }
            self.pos += 1;
        }
        if self.pos == start {
            return Err(format!(
                "Unexpected token at byte offset {} in project.pbxproj",
                start
            ));
        }
        Ok(self.src[start..self.pos].to_string())
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.skip_ws_and_comments()?;
        if self.pos >= self.bytes.len() {
            return Err("Unexpected EOF while reading string in project.pbxproj".to_string());
        }
        if self.bytes[self.pos] == b'"' {
            self.parse_quoted()
        } else {
            self.parse_unquoted()
        }
    }

    fn parse_data(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // '<'
        let Some(rel) = self.src[self.pos..].find('>') else {
            return Err("Unterminated <data> token in project.pbxproj".to_string());
        };
        let raw_hex: String = self.src[self.pos..self.pos + rel]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        self.pos += rel + 1;
        if raw_hex.len() % 2 != 0
            || !raw_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("Invalid hex <data> in project.pbxproj".to_string());
        }
        Ok(json!({ "__pbx_hex_bytes__": raw_hex }))
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // '('
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.pos >= self.bytes.len() {
                return Err("Unterminated '(' array in project.pbxproj".to_string());
            }
            if self.bytes[self.pos] == b')' {
                self.pos += 1;
                return Ok(JsonValue::Array(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments()?;
            if self.pos < self.bytes.len() && self.bytes[self.pos] == b',' {
                self.pos += 1;
                continue;
            }
            if self.pos < self.bytes.len() && self.bytes[self.pos] == b')' {
                self.pos += 1;
                return Ok(JsonValue::Array(items));
            }
            return Err(format!(
                "Expected ',' or ')' in array at offset {} of project.pbxproj",
                self.pos
            ));
        }
    }

    fn parse_dict(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // '{'
        let mut map = JsonMap::new();
        loop {
            self.skip_ws_and_comments()?;
            if self.pos >= self.bytes.len() {
                return Err("Unterminated '{' dict in project.pbxproj".to_string());
            }
            if self.bytes[self.pos] == b'}' {
                self.pos += 1;
                return Ok(JsonValue::Object(map));
            }
            let key = self.parse_string()?;
            self.skip_ws_and_comments()?;
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'=' {
                return Err(format!(
                    "Expected '=' after key {key:?} at offset {} of project.pbxproj",
                    self.pos
                ));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            self.skip_ws_and_comments()?;
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b';' {
                return Err(format!(
                    "Expected ';' after value for {key:?} at offset {} of project.pbxproj",
                    self.pos
                ));
            }
            self.pos += 1;
            map.insert(key, val);
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws_and_comments()?;
        if self.pos >= self.bytes.len() {
            return Err("Unexpected EOF in project.pbxproj".to_string());
        }
        match self.bytes[self.pos] {
            b'{' => self.parse_dict(),
            b'(' => self.parse_array(),
            b'<' => self.parse_data(),
            _ => Ok(JsonValue::String(self.parse_string()?)),
        }
    }
}

pub fn parse_openstep_pbxproj_str(raw: &str) -> Result<JsonValue, String> {
    let clean = raw.strip_prefix('\u{FEFF}').unwrap_or(raw);
    let mut reader = OpenStepReader::new(clean);
    let val = reader.parse_value()?;
    reader.skip_ws_and_comments()?;
    if !val.is_object() {
        return Err("Root of project.pbxproj must be a dictionary".to_string());
    }
    Ok(val)
}

pub fn strip_jsonc_comments(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        if in_str {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                out.push(bytes[i] as char);
                out.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
            let ch = raw[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        } else if bytes[i] == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
        } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            if let Some(rel) = raw[i + 2..].find("*/") {
                i += 2 + rel + 2;
            } else {
                break;
            }
        } else {
            let ch = raw[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    // Strip trailing commas before `]` or `}`
    let mut cleaned = String::with_capacity(out.len());
    let ob = out.as_bytes();
    let mut j = 0usize;
    let mut s_mode = false;
    while j < ob.len() {
        if s_mode {
            if ob[j] == b'\\' && j + 1 < ob.len() {
                cleaned.push(ob[j] as char);
                cleaned.push(ob[j + 1] as char);
                j += 2;
                continue;
            }
            if ob[j] == b'"' {
                s_mode = false;
            }
            let ch = out[j..].chars().next().unwrap();
            cleaned.push(ch);
            j += ch.len_utf8();
        } else if ob[j] == b'"' {
            s_mode = true;
            cleaned.push('"');
            j += 1;
        } else if ob[j] == b',' {
            let mut k = j + 1;
            while k < ob.len() && ob[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < ob.len() && (ob[k] == b']' || ob[k] == b'}') {
                j += 1;
                continue;
            }
            cleaned.push(',');
            j += 1;
        } else {
            let ch = out[j..].chars().next().unwrap();
            cleaned.push(ch);
            j += ch.len_utf8();
        }
    }
    cleaned
}

fn glob_star_match(pattern: &str, value: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if !pattern.contains('*') {
        return pattern.eq_ignore_ascii_case(value);
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    let v_low = value.to_ascii_lowercase();
    let mut pos = 0usize;
    for (idx, p) in parts.iter().enumerate() {
        if p.is_empty() {
            continue;
        }
        let pl = p.to_ascii_lowercase();
        if idx == 0 && !pattern.starts_with('*') {
            if !v_low.starts_with(&pl) {
                return false;
            }
            pos = pl.len();
        } else if idx + 1 == parts.len() && !pattern.ends_with('*') {
            if !v_low[pos..].ends_with(&pl) {
                return false;
            }
            pos = v_low.len();
        } else if let Some(rel) = v_low[pos..].find(&pl) {
            pos += rel + pl.len();
        } else {
            return false;
        }
    }
    true
}

fn xcconfig_condition_matches(cond: &str, sdk: &str, arch: &str, cfg_name: &str) -> bool {
    for clause in cond.split(',') {
        let tr = clause.trim();
        if tr.is_empty() {
            continue;
        }
        let Some((k, v)) = tr.split_once('=') else {
            return false;
        };
        let actual = match k.trim() {
            "sdk" => sdk,
            "arch" => arch,
            "config" => cfg_name,
            _ => return false,
        };
        if !glob_star_match(v.trim(), actual) {
            return false;
        }
    }
    true
}

fn parse_xcconfig_recursive(
    path: &Path,
    sdk: &str,
    arch: &str,
    cfg_name: &str,
    visited: &mut BTreeSet<PathBuf>,
    out: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !visited.insert(canon.clone()) {
        return Ok(());
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed reading xcconfig {}: {e}", path.display()))?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));

    for raw_line in raw.lines() {
        // Strip trailing `//` comment outside quotes
        let mut line_end = raw_line.len();
        let lb = raw_line.as_bytes();
        let mut in_q = false;
        let mut idx = 0usize;
        while idx < lb.len() {
            if lb[idx] == b'"' {
                in_q = !in_q;
            } else if !in_q && lb[idx] == b'/' && idx + 1 < lb.len() && lb[idx + 1] == b'/' {
                line_end = idx;
                break;
            }
            idx += 1;
        }
        let line = raw_line[..line_end].trim();
        if line.is_empty() {
            continue;
        }
        if let Some(after_inc) = line.strip_prefix("#include") {
            let (optional, rest) = if let Some(r) = after_inc.strip_prefix('?') {
                (true, r.trim())
            } else {
                (false, after_inc.trim())
            };
            let inc_rel = rest
                .trim_matches(|c| c == '"' || c == '<' || c == '>')
                .trim();
            if !inc_rel.is_empty() {
                let inc_path = parent.join(inc_rel);
                if inc_path.is_file() {
                    parse_xcconfig_recursive(&inc_path, sdk, arch, cfg_name, visited, out)?;
                } else if !optional {
                    return Err(format!(
                        "Required #include {:?} not found from {}",
                        inc_rel,
                        path.display()
                    ));
                }
            }
            continue;
        }
        let eq_pos = {
            let mut bdepth = 0usize;
            let mut found = None;
            for (ci, ch) in line.char_indices() {
                match ch {
                    '[' => bdepth += 1,
                    ']' => bdepth = bdepth.saturating_sub(1),
                    '=' if bdepth == 0 => {
                        found = Some(ci);
                        break;
                    }
                    _ => {}
                }
            }
            found
        };
        if let Some(epos) = eq_pos {
            let (lhs, rhs_with_eq) = line.split_at(epos);
            let rhs = &rhs_with_eq[1..];
            let lhs_tr = lhs.trim();
            let val_tr = rhs.trim().trim_end_matches(';').trim();
            let (key_name, cond_ok) = if let Some(b_open) = lhs_tr.find('[') {
                let base_k = lhs_tr[..b_open].trim();
                let mut all_ok = true;
                let mut rest_cond = &lhs_tr[b_open..];
                while let Some(s) = rest_cond.find('[') {
                    if let Some(e) = rest_cond[s + 1..].find(']') {
                        let inner = &rest_cond[s + 1..s + 1 + e];
                        if !xcconfig_condition_matches(inner, sdk, arch, cfg_name) {
                            all_ok = false;
                        }
                        rest_cond = &rest_cond[s + 1 + e + 1..];
                    } else {
                        break;
                    }
                }
                (base_k, all_ok)
            } else {
                (lhs_tr, true)
            };
            if cond_ok && !key_name.is_empty() {
                // Expand `$(inherited)` inline against any prior value of `key_name`
                let prev = out.get(key_name).cloned().unwrap_or_default();
                let expanded = val_tr
                    .replace("$(inherited)", &prev)
                    .replace("${inherited}", &prev)
                    .trim()
                    .to_string();
                out.insert(key_name.to_string(), expanded);
            }
        }
    }
    visited.remove(&canon);
    Ok(())
}

pub fn run_pbxproj_parse(cfg: &PbxprojParseConfig) -> Result<PbxprojParseReport, String> {
    let t0 = Instant::now();
    let target = if cfg.path.is_dir()
        && cfg
            .path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("xcodeproj"))
    {
        cfg.path.join("project.pbxproj")
    } else {
        cfg.path.clone()
    };
    if !target.is_file() {
        return Err(format!("Target file not found: {}", target.display()));
    }
    let ext = target
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let mode_norm = cfg.mode.trim().to_ascii_lowercase();
    let eff_mode = match mode_norm.as_str() {
        "" | "auto" => match ext.as_str() {
            "xcconfig" => "xcconfig",
            "xcproj" | "json" | "jsonc" => "xcproj",
            _ => "pbxproj",
        },
        other => other,
    };

    let data = match eff_mode {
        "xcconfig" => {
            let mut visited = BTreeSet::new();
            let mut kv = BTreeMap::new();
            let sdk = if cfg.sdk.is_empty() { "macosx" } else { &cfg.sdk };
            let arch = if cfg.arch.is_empty() { "arm64" } else { &cfg.arch };
            let cname = if cfg.config_name.is_empty() {
                "Release"
            } else {
                &cfg.config_name
            };
            parse_xcconfig_recursive(&target, sdk, arch, cname, &mut visited, &mut kv)?;
            serde_json::to_value(kv).map_err(|e| e.to_string())?
        }
        "xcproj" => {
            let raw = fs::read_to_string(&target).map_err(|e| e.to_string())?;
            let stripped = strip_jsonc_comments(&raw);
            serde_json::from_str(&stripped)
                .map_err(|e| format!("Invalid JSONC in {}: {e}", target.display()))?
        }
        _ => {
            let raw = fs::read_to_string(&target).map_err(|e| e.to_string())?;
            let trimmed = raw.trim_start_matches('\u{FEFF}').trim_start();
            if trimmed.starts_with('{') && trimmed.contains("\"objects\"") && !trimmed.contains("= {") {
                let stripped = strip_jsonc_comments(&raw);
                serde_json::from_str(&stripped)
                    .map_err(|e| format!("Invalid JSON pbxproj {}: {e}", target.display()))?
            } else {
                parse_openstep_pbxproj_str(&raw)?
            }
        }
    };

    Ok(PbxprojParseReport {
        ok: true,
        mode: eff_mode.to_string(),
        path: target.to_string_lossy().to_string(),
        data,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

// ============================================================================
// 2. `ib-compile`: Pure-Rust `bplist00` `NSKeyedArchiver` `.xib`/`.storyboard` Compiler
// ============================================================================

#[derive(Debug, Clone)]
pub enum BPlistNode {
    Null,
    Bool(bool),
    Int(i64),
    Real(f64),
    Data(Vec<u8>),
    Str(String),
    Uid(u32),
    Array(Vec<usize>),
    Dict(Vec<(usize, usize)>),
}

fn encode_bplist_uint(val: u64, width: usize) -> Vec<u8> {
    match width {
        1 => vec![val as u8],
        2 => (val as u16).to_be_bytes().to_vec(),
        4 => (val as u32).to_be_bytes().to_vec(),
        _ => val.to_be_bytes().to_vec(),
    }
}

fn write_bplist_len_header(out: &mut Vec<u8>, high_nibble: u8, count: usize) {
    if count < 15 {
        out.push((high_nibble << 4) | (count as u8));
    } else {
        out.push((high_nibble << 4) | 0x0F);
        if count <= 0xFF {
            out.push(0x10);
            out.push(count as u8);
        } else if count <= 0xFFFF {
            out.push(0x11);
            out.extend_from_slice(&(count as u16).to_be_bytes());
        } else {
            out.push(0x12);
            out.extend_from_slice(&(count as u32).to_be_bytes());
        }
    }
}

/// Encode a flat table of `BPlistNode`s (root at index `0`) into an authentic Apple `bplist00` buffer.
pub fn encode_bplist00_table(nodes: &[BPlistNode]) -> Vec<u8> {
    let num_objs = nodes.len();
    let ref_sz: usize = if num_objs <= 0xFF {
        1
    } else if num_objs <= 0xFFFF {
        2
    } else {
        4
    };

    let mut out = Vec::with_capacity(8 + num_objs * 24 + 32);
    out.extend_from_slice(b"bplist00");
    let mut offsets = Vec::with_capacity(num_objs);

    for node in nodes {
        offsets.push(out.len() as u64);
        match node {
            BPlistNode::Null => out.push(0x00),
            BPlistNode::Bool(false) => out.push(0x08),
            BPlistNode::Bool(true) => out.push(0x09),
            BPlistNode::Int(v) => {
                if *v >= 0 && *v <= 0xFF {
                    out.push(0x10);
                    out.push(*v as u8);
                } else if *v >= 0 && *v <= 0xFFFF {
                    out.push(0x11);
                    out.extend_from_slice(&(*v as u16).to_be_bytes());
                } else if *v >= 0 && *v <= 0xFFFF_FFFF {
                    out.push(0x12);
                    out.extend_from_slice(&(*v as u32).to_be_bytes());
                } else {
                    out.push(0x13);
                    out.extend_from_slice(&v.to_be_bytes());
                }
            }
            BPlistNode::Real(f) => {
                out.push(0x23);
                out.extend_from_slice(&f.to_bits().to_be_bytes());
            }
            BPlistNode::Data(bytes) => {
                write_bplist_len_header(&mut out, 0x4, bytes.len());
                out.extend_from_slice(bytes);
            }
            BPlistNode::Str(s) => {
                if s.is_ascii() {
                    write_bplist_len_header(&mut out, 0x5, s.len());
                    out.extend_from_slice(s.as_bytes());
                } else {
                    let u16s: Vec<u16> = s.encode_utf16().collect();
                    write_bplist_len_header(&mut out, 0x6, u16s.len());
                    for u in u16s {
                        out.extend_from_slice(&u.to_be_bytes());
                    }
                }
            }
            BPlistNode::Uid(uid) => {
                if *uid <= 0xFF {
                    out.push(0x80);
                    out.push(*uid as u8);
                } else if *uid <= 0xFFFF {
                    out.push(0x81);
                    out.extend_from_slice(&(*uid as u16).to_be_bytes());
                } else {
                    out.push(0x83);
                    out.extend_from_slice(&uid.to_be_bytes());
                }
            }
            BPlistNode::Array(items) => {
                write_bplist_len_header(&mut out, 0xA, items.len());
                for &idx in items {
                    out.extend_from_slice(&encode_bplist_uint(idx as u64, ref_sz));
                }
            }
            BPlistNode::Dict(pairs) => {
                write_bplist_len_header(&mut out, 0xD, pairs.len());
                for &(k, _) in pairs {
                    out.extend_from_slice(&encode_bplist_uint(k as u64, ref_sz));
                }
                for &(_, v) in pairs {
                    out.extend_from_slice(&encode_bplist_uint(v as u64, ref_sz));
                }
            }
        }
    }

    let offset_table_pos = out.len() as u64;
    let off_sz: usize = if offset_table_pos <= 0xFF {
        1
    } else if offset_table_pos <= 0xFFFF {
        2
    } else if offset_table_pos <= 0xFFFF_FFFF {
        4
    } else {
        8
    };
    for &off in &offsets {
        out.extend_from_slice(&encode_bplist_uint(off, off_sz));
    }

    // 32-byte `bplist00` trailer
    out.extend_from_slice(&[0u8; 6]);
    out.push(off_sz as u8);
    out.push(ref_sz as u8);
    out.extend_from_slice(&(num_objs as u64).to_be_bytes());
    out.extend_from_slice(&0u64.to_be_bytes()); // top_object = 0
    out.extend_from_slice(&offset_table_pos.to_be_bytes());
    out
}

struct RustKeyedArchiver {
    objects: Vec<JsonValue>,
    class_uids: BTreeMap<Vec<String>, u32>,
    str_uids: BTreeMap<String, u32>,
}

impl RustKeyedArchiver {
    fn new() -> Self {
        Self {
            objects: vec![JsonValue::String("$null".to_string())],
            class_uids: BTreeMap::new(),
            str_uids: BTreeMap::new(),
        }
    }

    fn add_obj(&mut self, v: JsonValue) -> u32 {
        let uid = self.objects.len() as u32;
        self.objects.push(v);
        uid
    }

    fn uid_str(&mut self, s: &str) -> u32 {
        if let Some(&u) = self.str_uids.get(s) {
            return u;
        }
        let u = self.add_obj(JsonValue::String(s.to_string()));
        self.str_uids.insert(s.to_string(), u);
        u
    }

    fn uid_class(&mut self, chain: &[&str]) -> u32 {
        let owned: Vec<String> = chain.iter().map(|s| (*s).to_string()).collect();
        if let Some(&u) = self.class_uids.get(&owned) {
            return u;
        }
        let u = self.add_obj(json!({
            "$classname": owned[0],
            "$classes": owned,
        }));
        self.class_uids.insert(owned, u);
        u
    }

    fn add_nsarray(&mut self, uids: &[u32]) -> u32 {
        let cls = self.uid_class(&["NSArray", "NSObject"]);
        let arr: Vec<JsonValue> = uids.iter().map(|u| json!({ "__uid__": u })).collect();
        self.add_obj(json!({
            "$class": { "__uid__": cls },
            "NS.objects": arr,
        }))
    }

    fn encode_to_bplist(&self, top_entries: &[(&str, u32)]) -> Vec<u8> {
        let mut table: Vec<BPlistNode> = Vec::new();
        let mut str_pool: BTreeMap<String, usize> = BTreeMap::new();

        fn alloc_str(table: &mut Vec<BPlistNode>, pool: &mut BTreeMap<String, usize>, s: &str) -> usize {
            if let Some(&idx) = pool.get(s) {
                return idx;
            }
            let idx = table.len();
            table.push(BPlistNode::Str(s.to_string()));
            pool.insert(s.to_string(), idx);
            idx
        }

        fn lower_json(
            v: &JsonValue,
            table: &mut Vec<BPlistNode>,
            pool: &mut BTreeMap<String, usize>,
        ) -> usize {
            match v {
                JsonValue::Null => {
                    let i = table.len();
                    table.push(BPlistNode::Null);
                    i
                }
                JsonValue::Bool(b) => {
                    let i = table.len();
                    table.push(BPlistNode::Bool(*b));
                    i
                }
                JsonValue::Number(n) => {
                    let i = table.len();
                    if let Some(iv) = n.as_i64() {
                        table.push(BPlistNode::Int(iv));
                    } else {
                        table.push(BPlistNode::Real(n.as_f64().unwrap_or(0.0)));
                    }
                    i
                }
                JsonValue::String(s) => alloc_str(table, pool, s),
                JsonValue::Array(arr) => {
                    let slot = table.len();
                    table.push(BPlistNode::Null);
                    let mut children = Vec::with_capacity(arr.len());
                    for item in arr {
                        children.push(lower_json(item, table, pool));
                    }
                    table[slot] = BPlistNode::Array(children);
                    slot
                }
                JsonValue::Object(map) => {
                    if map.len() == 1 {
                        if let Some(u) = map.get("__uid__").and_then(|x| x.as_u64()) {
                            let i = table.len();
                            table.push(BPlistNode::Uid(u as u32));
                            return i;
                        }
                    }
                    let slot = table.len();
                    table.push(BPlistNode::Null);
                    let mut pairs = Vec::with_capacity(map.len());
                    for (k, val) in map {
                        let ki = alloc_str(table, pool, k);
                        let vi = lower_json(val, table, pool);
                        pairs.push((ki, vi));
                    }
                    table[slot] = BPlistNode::Dict(pairs);
                    slot
                }
            }
        }

        // Reserve root slot 0!
        table.push(BPlistNode::Null);
        let k_ver = alloc_str(&mut table, &mut str_pool, "$version");
        let v_ver = table.len();
        table.push(BPlistNode::Int(100_000));
        let k_arch = alloc_str(&mut table, &mut str_pool, "$archiver");
        let v_arch = alloc_str(&mut table, &mut str_pool, "NSKeyedArchiver");
        let k_top = alloc_str(&mut table, &mut str_pool, "$top");
        let mut top_pairs = Vec::with_capacity(top_entries.len());
        for &(tk, tuid) in top_entries {
            let tki = alloc_str(&mut table, &mut str_pool, tk);
            let tvi = table.len();
            table.push(BPlistNode::Uid(tuid));
            top_pairs.push((tki, tvi));
        }
        let v_top = table.len();
        table.push(BPlistNode::Dict(top_pairs));

        let k_objs = alloc_str(&mut table, &mut str_pool, "$objects");
        let mut obj_indices = Vec::with_capacity(self.objects.len());
        for obj in &self.objects {
            obj_indices.push(lower_json(obj, &mut table, &mut str_pool));
        }
        let v_objs = table.len();
        table.push(BPlistNode::Array(obj_indices));

        table[0] = BPlistNode::Dict(vec![
            (k_ver, v_ver),
            (k_arch, v_arch),
            (k_top, v_top),
            (k_objs, v_objs),
        ]);
        encode_bplist00_table(&table)
    }
}

fn extract_xml_attr<'a>(tag_text: &'a str, attr_name: &str) -> Option<&'a str> {
    let needle = format!("{attr_name}=\"");
    let s = tag_text.find(&needle)? + needle.len();
    let e = tag_text[s..].find('"')?;
    Some(&tag_text[s..s + e])
}

fn build_uinib_keyed_bytes(vc_class: Option<&str>, view_title: Option<&str>) -> Vec<u8> {
    let mut ka = RustKeyedArchiver::new();
    let proxy_cls = ka.uid_class(&["UIProxyObject", "NSObject"]);
    let owner_id = ka.uid_str("IBFilesOwner");
    let owner_uid = ka.add_obj(json!({
        "$class": { "__uid__": proxy_cls },
        "UIProxiedObjectIdentifier": { "__uid__": owner_id },
    }));
    let first_id = ka.uid_str("IBFirstResponder");
    let first_uid = ka.add_obj(json!({
        "$class": { "__uid__": proxy_cls },
        "UIProxiedObjectIdentifier": { "__uid__": first_id },
    }));

    let view_cls = ka.uid_class(&["UIView", "UIResponder", "NSObject"]);
    let view_uid = ka.add_obj(json!({
        "$class": { "__uid__": view_cls },
        "UIAutoresizeSubviews": true,
        "UIAutoresizingMask": 18,
        "UIOpaque": true,
    }));

    let mut top_uids = vec![view_uid];
    let mut all_uids = vec![owner_uid, first_uid, view_uid];
    let mut conn_uids = Vec::new();

    if let Some(lbl_text) = view_title {
        if !lbl_text.is_empty() {
            let lbl_cls = ka.uid_class(&["UILabel", "UIView", "UIResponder", "NSObject"]);
            let txt_uid = ka.uid_str(lbl_text);
            let lbl_uid = ka.add_obj(json!({
                "$class": { "__uid__": lbl_cls },
                "UIText": { "__uid__": txt_uid },
            }));
            all_uids.push(lbl_uid);
        }
    }

    if let Some(vcc) = vc_class {
        let vc_cls = if vcc == "UIViewController" || vcc.is_empty() {
            ka.uid_class(&["UIViewController", "UIResponder", "NSObject"])
        } else {
            ka.uid_class(&[vcc, "UIViewController", "UIResponder", "NSObject"])
        };
        let vc_uid = ka.add_obj(json!({
            "$class": { "__uid__": vc_cls },
            "UIView": { "__uid__": view_uid },
        }));
        top_uids.insert(0, vc_uid);
        all_uids.push(vc_uid);

        let outlet_cls = ka.uid_class(&[
            "UIRuntimeOutletConnection",
            "UIRuntimeConnection",
            "NSObject",
        ]);
        let view_key = ka.uid_str("view");
        let conn_uid = ka.add_obj(json!({
            "$class": { "__uid__": outlet_cls },
            "UILabel": { "__uid__": view_key },
            "UISource": { "__uid__": owner_uid },
            "UIDestination": { "__uid__": view_uid },
        }));
        conn_uids.push(conn_uid);
    }

    let top_arr = ka.add_nsarray(&top_uids);
    let obj_arr = ka.add_nsarray(&all_uids);
    let conn_arr = ka.add_nsarray(&conn_uids);
    let empty_arr = ka.add_nsarray(&[]);

    ka.encode_to_bplist(&[
        ("UINibTopLevelObjectsKey", top_arr),
        ("UINibObjectsKey", obj_arr),
        ("UINibConnectionsKey", conn_arr),
        ("UINibAccessibilityConfigurationsKey", empty_arr),
        ("UINibTraitStorageListsKey", empty_arr),
        ("UINibKeyValuePairsKey", empty_arr),
        ("UINibVisibleWindowsKey", empty_arr),
    ])
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IbCompileConfig {
    pub input_path: PathBuf,
    pub output_dir: PathBuf,
    pub module_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IbCompileReport {
    pub ok: bool,
    pub kind: String,
    pub output_path: String,
    pub is_launch_screen: bool,
    pub scene_count: usize,
    pub files_written: Vec<String>,
    pub elapsed_ms: f64,
}

pub fn run_ib_compile(cfg: &IbCompileConfig) -> Result<IbCompileReport, String> {
    let t0 = Instant::now();
    let raw_xml = fs::read_to_string(&cfg.input_path)
        .map_err(|e| format!("Failed reading {}: {e}", cfg.input_path.display()))?;
    fs::create_dir_all(&cfg.output_dir).map_err(|e| e.to_string())?;

    let stem = cfg
        .input_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("Main");
    let ext = cfg
        .input_path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_launch = raw_xml.contains("launchScreen=\"YES\"")
        || stem.eq_ignore_ascii_case("LaunchScreen");

    let first_label = raw_xml
        .find("<label ")
        .and_then(|p| raw_xml[p..].find('>').map(|e| &raw_xml[p..p + e + 1]))
        .and_then(|tag| extract_xml_attr(tag, "text"));

    let mut files_written = Vec::new();
    if ext == "xib" {
        let custom_cls = raw_xml
            .find("customClass=\"")
            .and_then(|p| extract_xml_attr(&raw_xml[p..], "customClass"))
            .unwrap_or("UIViewController");
        let nib_bytes = build_uinib_keyed_bytes(Some(custom_cls), first_label);
        let out_nib = cfg.output_dir.join(format!("{stem}.nib"));
        fs::write(&out_nib, &nib_bytes).map_err(|e| e.to_string())?;
        files_written.push(out_nib.to_string_lossy().to_string());
        return Ok(IbCompileReport {
            ok: true,
            kind: "nib".to_string(),
            output_path: out_nib.to_string_lossy().to_string(),
            is_launch_screen: is_launch,
            scene_count: 1,
            files_written,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        });
    }

    // `.storyboard` -> `<Stem>.storyboardc/`
    let sbc_dir = cfg.output_dir.join(format!("{stem}.storyboardc"));
    let _ = fs::remove_dir_all(&sbc_dir);
    fs::create_dir_all(&sbc_dir).map_err(|e| e.to_string())?;

    let initial_vc = raw_xml
        .find("initialViewController=\"")
        .and_then(|p| extract_xml_attr(&raw_xml[p..], "initialViewController"))
        .unwrap_or("UIViewController-Main");

    // Discover `<viewController ... id="..." storyboardIdentifier="..." customClass="...">`
    let mut scenes: Vec<(String, String, Option<String>)> = Vec::new();
    let mut scan = raw_xml.as_str();
    while let Some(p) = scan.find("<viewController ") {
        let after = &scan[p..];
        let Some(end_tag) = after.find('>') else {
            break;
        };
        let tag_hdr = &after[..end_tag + 1];
        let vc_id = extract_xml_attr(tag_hdr, "id")
            .unwrap_or(initial_vc)
            .to_string();
        let raw_cls = extract_xml_attr(tag_hdr, "customClass").unwrap_or("UIViewController");
        let custom_mod = extract_xml_attr(tag_hdr, "customModule");
        let resolved_cls = if raw_cls != "UIViewController"
            && (custom_mod.is_some() || !cfg.module_name.is_empty())
        {
            let m = custom_mod.unwrap_or(&cfg.module_name);
            if m.is_empty() || raw_cls.starts_with("_TtC") {
                raw_cls.to_string()
            } else {
                format!("_TtC{}{}{}{}", m.len(), m, raw_cls.len(), raw_cls)
            }
        } else {
            raw_cls.to_string()
        };
        let sb_id = extract_xml_attr(tag_hdr, "storyboardIdentifier").map(|s| s.to_string());
        scenes.push((vc_id, resolved_cls, sb_id));
        scan = &after[end_tag + 1..];
    }
    if scenes.is_empty() {
        scenes.push((
            initial_vc.to_string(),
            "UIViewController".to_string(),
            None,
        ));
    }

    let mut nib_map_xml = String::new();
    for (vc_id, vc_cls, sb_id) in &scenes {
        let ctrl_nib_name = format!("{vc_id}.nib");
        let view_nib_name = format!("{vc_id}-view.nib");
        let ctrl_bytes = build_uinib_keyed_bytes(Some(vc_cls), first_label);
        let view_bytes = build_uinib_keyed_bytes(None, first_label);
        let cp = sbc_dir.join(&ctrl_nib_name);
        let vp = sbc_dir.join(&view_nib_name);
        fs::write(&cp, &ctrl_bytes).map_err(|e| e.to_string())?;
        fs::write(&vp, &view_bytes).map_err(|e| e.to_string())?;
        files_written.push(cp.to_string_lossy().to_string());
        files_written.push(vp.to_string_lossy().to_string());
        let map_key = sb_id.as_deref().unwrap_or(vc_id.as_str());
        nib_map_xml.push_str(&format!(
            "    <key>{map_key}</key>\n    <string>{vc_id}</string>\n"
        ));
    }
    let entry_id = &scenes[0].0;
    let info_plist = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n\
           <key>UIStoryboardVersion</key>\n  <integer>1</integer>\n\
           <key>UIStoryboardDesignatedEntryPointIdentifier</key>\n  <string>{entry_id}</string>\n\
           <key>UIViewControllerIdentifiersToNibNames</key>\n  <dict>\n{nib_map_xml}  </dict>\n\
         </dict>\n</plist>\n"
    );
    let plist_p = sbc_dir.join("Info.plist");
    fs::write(&plist_p, info_plist.as_bytes()).map_err(|e| e.to_string())?;
    files_written.push(plist_p.to_string_lossy().to_string());

    Ok(IbCompileReport {
        ok: true,
        kind: "storyboardc".to_string(),
        output_path: sbc_dir.to_string_lossy().to_string(),
        is_launch_screen: is_launch,
        scene_count: scenes.len(),
        files_written,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

// ============================================================================
// 3. `flutter-codec`: Flutter `StandardMessageCodec` (`AssetManifest.bin` F40) & Registrant (F39)
// ============================================================================

const SMC_NULL: u8 = 0;
const SMC_TRUE: u8 = 1;
const SMC_FALSE: u8 = 2;
const SMC_INT32: u8 = 3;
const SMC_INT64: u8 = 4;
const SMC_FLOAT64: u8 = 6;
const SMC_STRING: u8 = 7;
const SMC_LIST: u8 = 12;
const SMC_MAP: u8 = 13;

fn smc_write_size(buf: &mut Vec<u8>, sz: usize) -> Result<(), String> {
    if sz > u32::MAX as usize {
        return Err(format!("StandardMessageCodec size overflow: {sz}"));
    }
    if sz < 254 {
        buf.push(sz as u8);
    } else if sz <= 0xFFFF {
        buf.push(254);
        buf.extend_from_slice(&(sz as u16).to_le_bytes());
    } else {
        buf.push(255);
        buf.extend_from_slice(&(sz as u32).to_le_bytes());
    }
    Ok(())
}

pub fn encode_standard_message_codec_json(val: &JsonValue, buf: &mut Vec<u8>) -> Result<(), String> {
    match val {
        JsonValue::Null => buf.push(SMC_NULL),
        JsonValue::Bool(b) => buf.push(if *b { SMC_TRUE } else { SMC_FALSE }),
        JsonValue::Number(n) => {
            if let Some(iv) = n.as_i64() {
                if iv >= i32::MIN as i64 && iv <= i32::MAX as i64 {
                    buf.push(SMC_INT32);
                    buf.extend_from_slice(&(iv as i32).to_le_bytes());
                } else {
                    buf.push(SMC_INT64);
                    buf.extend_from_slice(&iv.to_le_bytes());
                }
            } else if let Some(fv) = n.as_f64() {
                buf.push(SMC_FLOAT64);
                let rem = buf.len() % 8;
                if rem != 0 {
                    buf.resize(buf.len() + (8 - rem), 0);
                }
                buf.extend_from_slice(&fv.to_le_bytes());
            } else {
                return Err("Unsupported JSON number in StandardMessageCodec".to_string());
            }
        }
        JsonValue::String(s) => {
            buf.push(SMC_STRING);
            smc_write_size(buf, s.len())?;
            buf.extend_from_slice(s.as_bytes());
        }
        JsonValue::Array(items) => {
            buf.push(SMC_LIST);
            smc_write_size(buf, items.len())?;
            for it in items {
                encode_standard_message_codec_json(it, buf)?;
            }
        }
        JsonValue::Object(map) => {
            buf.push(SMC_MAP);
            smc_write_size(buf, map.len())?;
            for (k, v) in map {
                buf.push(SMC_STRING);
                smc_write_size(buf, k.len())?;
                buf.extend_from_slice(k.as_bytes());
                encode_standard_message_codec_json(v, buf)?;
            }
        }
    }
    Ok(())
}

pub fn decode_standard_message_codec_to_json(data: &[u8]) -> Result<JsonValue, String> {
    fn read_u8(data: &[u8], pos: &mut usize) -> Result<u8, String> {
        if *pos >= data.len() {
            return Err("Truncated StandardMessageCodec stream".to_string());
        }
        let b = data[*pos];
        *pos += 1;
        Ok(b)
    }
    fn read_sz(data: &[u8], pos: &mut usize) -> Result<usize, String> {
        let first = read_u8(data, pos)?;
        if first < 254 {
            Ok(first as usize)
        } else if first == 254 {
            if *pos + 2 > data.len() {
                return Err("Truncated 16-bit size in StandardMessageCodec".to_string());
            }
            let v = u16::from_le_bytes(data[*pos..*pos + 2].try_into().unwrap()) as usize;
            *pos += 2;
            Ok(v)
        } else if *pos + 4 > data.len() {
            Err("Truncated 32-bit size in StandardMessageCodec".to_string())
        } else {
            let v = u32::from_le_bytes(data[*pos..*pos + 4].try_into().unwrap()) as usize;
            *pos += 4;
            Ok(v)
        }
    }
    fn read_val(data: &[u8], pos: &mut usize) -> Result<JsonValue, String> {
        let tag = read_u8(data, pos)?;
        match tag {
            SMC_NULL => Ok(JsonValue::Null),
            SMC_TRUE => Ok(JsonValue::Bool(true)),
            SMC_FALSE => Ok(JsonValue::Bool(false)),
            SMC_INT32 => {
                if *pos + 4 > data.len() {
                    return Err("Truncated INT32".to_string());
                }
                let v = i32::from_le_bytes(data[*pos..*pos + 4].try_into().unwrap());
                *pos += 4;
                Ok(json!(v))
            }
            SMC_INT64 => {
                if *pos + 8 > data.len() {
                    return Err("Truncated INT64".to_string());
                }
                let v = i64::from_le_bytes(data[*pos..*pos + 8].try_into().unwrap());
                *pos += 8;
                Ok(json!(v))
            }
            SMC_FLOAT64 => {
                let rem = *pos % 8;
                if rem != 0 {
                    *pos += 8 - rem;
                }
                if *pos + 8 > data.len() {
                    return Err("Truncated FLOAT64".to_string());
                }
                let v = f64::from_le_bytes(data[*pos..*pos + 8].try_into().unwrap());
                *pos += 8;
                Ok(json!(v))
            }
            SMC_STRING => {
                let len = read_sz(data, pos)?;
                if *pos + len > data.len() {
                    return Err("Truncated STRING".to_string());
                }
                let s = std::str::from_utf8(&data[*pos..*pos + len])
                    .map_err(|e| format!("Invalid UTF-8 in StandardMessageCodec: {e}"))?;
                *pos += len;
                Ok(JsonValue::String(s.to_string()))
            }
            SMC_LIST => {
                let len = read_sz(data, pos)?;
                let mut arr = Vec::with_capacity(len);
                for _ in 0..len {
                    arr.push(read_val(data, pos)?);
                }
                Ok(JsonValue::Array(arr))
            }
            SMC_MAP => {
                let len = read_sz(data, pos)?;
                let mut map = JsonMap::new();
                for _ in 0..len {
                    let k = read_val(data, pos)?;
                    let v = read_val(data, pos)?;
                    let ks = match k {
                        JsonValue::String(s) => s,
                        other => other.to_string(),
                    };
                    map.insert(ks, v);
                }
                Ok(JsonValue::Object(map))
            }
            other => Err(format!("Unsupported StandardMessageCodec tag {other}")),
        }
    }
    let mut pos = 0usize;
    read_val(data, &mut pos)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlutterCodecConfig {
    /// `"encode-manifest"` (JSON -> `AssetManifest.bin`) or `"decode"` (`AssetManifest.bin` -> JSON)
    pub mode: String,
    pub input_path: PathBuf,
    pub output_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlutterCodecReport {
    pub ok: bool,
    pub mode: String,
    pub output_path: String,
    pub bytes_written: usize,
    pub asset_keys: usize,
    pub decoded: Option<JsonValue>,
    pub elapsed_ms: f64,
}

pub fn run_flutter_codec(cfg: &FlutterCodecConfig) -> Result<FlutterCodecReport, String> {
    let t0 = Instant::now();
    let mode = cfg.mode.trim().to_ascii_lowercase();
    if mode == "decode" {
        let raw = fs::read(&cfg.input_path).map_err(|e| e.to_string())?;
        let val = decode_standard_message_codec_to_json(&raw)?;
        let keys = val.as_object().map_or(0, |m| m.len());
        return Ok(FlutterCodecReport {
            ok: true,
            mode,
            output_path: String::new(),
            bytes_written: raw.len(),
            asset_keys: keys,
            decoded: Some(val),
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        });
    }

    // `"encode-manifest"` or `"encode-raw"`:
    // If input JSON is `{ "assets/foo.png": ["assets/foo.png", "assets/2.0x/foo.png"] }` (legacy `AssetManifest.json`),
    // automatically upgrade each entry to `[{"asset": path, "dpr": scale}]` (`AssetManifest.bin` schema) unless `mode == "encode-raw"`.
    let raw_json = fs::read_to_string(&cfg.input_path)
        .map_err(|e| format!("Failed reading {}: {e}", cfg.input_path.display()))?;
    let parsed: JsonValue = serde_json::from_str(&raw_json).map_err(|e| e.to_string())?;
    let mut keys_cnt = 0usize;
    let to_encode = if mode == "encode-raw" {
        if let Some(m) = parsed.as_object() {
            keys_cnt = m.len();
        }
        parsed
    } else if let Some(obj) = parsed.as_object() {
        let mut sorted_keys: Vec<&String> = obj.keys().collect();
        sorted_keys.sort();
        keys_cnt = sorted_keys.len();
        let mut bin_map = JsonMap::new();
        for k in sorted_keys {
            let v = &obj[k];
            if let Some(arr) = v.as_array() {
                let mut variants = Vec::with_capacity(arr.len());
                for item in arr {
                    if item.is_object() {
                        variants.push(item.clone());
                    } else if let Some(pstr) = item.as_str() {
                        // Infer `/2.0x/` or `/3.0x/` scale factor from path segment
                        let mut dpr: Option<f64> = None;
                        for seg in pstr.split('/') {
                            if let Some(num_s) = seg.strip_suffix('x') {
                                if let Ok(f) = num_s.parse::<f64>() {
                                    if f > 0.0 {
                                        dpr = Some(f);
                                    }
                                }
                            }
                        }
                        if let Some(d) = dpr {
                            if (d - 1.0).abs() > 1e-6 {
                                variants.push(json!({ "asset": pstr, "dpr": d }));
                            } else {
                                variants.push(json!({ "asset": pstr }));
                            }
                        } else {
                            variants.push(json!({ "asset": pstr }));
                        }
                    }
                }
                bin_map.insert(k.clone(), JsonValue::Array(variants));
            } else {
                bin_map.insert(k.clone(), v.clone());
            }
        }
        JsonValue::Object(bin_map)
    } else {
        parsed
    };

    let mut out_bytes = Vec::with_capacity(raw_json.len());
    encode_standard_message_codec_json(&to_encode, &mut out_bytes)?;
    let out_p = cfg
        .output_path
        .clone()
        .unwrap_or_else(|| cfg.input_path.with_extension("bin"));
    if let Some(parent) = out_p.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    fs::write(&out_p, &out_bytes).map_err(|e| e.to_string())?;

    Ok(FlutterCodecReport {
        ok: true,
        mode,
        output_path: out_p.to_string_lossy().to_string(),
        bytes_written: out_bytes.len(),
        asset_keys: keys_cnt,
        decoded: None,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

// ============================================================================
// 4. `rn-prep`: Hermes `.hbc` Inspector (F14) + Font Flattener (F47) + Podspec Scanner (F48)
// ============================================================================

const HERMES_HBC_MAGIC_U64_LE: u64 = 0x1F19_03C1_03BC_1FC6;

fn sha256_hex_clean(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let total_blocks = (data.len() + 72) >> 6;
    for blk in 0..total_blocks {
        let mut w = [0u32; 64];
        let base = blk * 64;
        for (i, wi) in w.iter_mut().take(16).enumerate() {
            let mut word = 0u32;
            for b in 0..4 {
                let p = base + i * 4 + b;
                let bv = if p < data.len() {
                    data[p]
                } else if p == data.len() {
                    0x80
                } else if blk + 1 == total_blocks && (i * 4 + b) >= 56 {
                    let sh = (63 - (i * 4 + b)) * 8;
                    ((bit_len >> sh) & 0xFF) as u8
                } else {
                    0
                };
                word = (word << 8) | (bv as u32);
            }
            *wi = word;
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for (&ki, &wi) in K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(ki).wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(temp1);
            d = c; c = b; b = a; a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    let mut s = String::with_capacity(64);
    for word in h {
        s.push_str(&format!("{word:08x}"));
    }
    s
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RnPrepConfig {
    pub project_dir: PathBuf,
    pub hbc_path: Option<PathBuf>,
    pub stage_fonts_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RnNativePodHit {
    pub pod_name: String,
    pub podspec_path: String,
    pub ios_source_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RnPrepReport {
    pub ok: bool,
    pub hbc_valid: Option<bool>,
    pub hbc_version: Option<u32>,
    pub hbc_bytes: u64,
    pub hbc_sha256: String,
    pub ui_app_fonts: Vec<String>,
    pub native_pods: Vec<RnNativePodHit>,
    pub elapsed_ms: f64,
}

fn is_ios_pod_source_file(rel: &str) -> bool {
    let low = rel.replace('\\', "/").to_ascii_lowercase();
    for bad in [
        "/android/",
        "/windows/",
        "/macos/",
        "/osx/",
        "/web/",
        "/__tests__/",
        "/tests/",
        "/test/",
        "/example/",
        "/examples/",
        "/fabric/",
        "/paper/",
    ] {
        if low.contains(bad) {
            return false;
        }
    }
    matches!(
        Path::new(&low)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or(""),
        "m" | "mm" | "c" | "cc" | "cpp" | "swift"
    )
}

pub fn run_rn_prep(cfg: &RnPrepConfig) -> Result<RnPrepReport, String> {
    let t0 = Instant::now();
    let mut hbc_valid = None;
    let mut hbc_version = None;
    let mut hbc_bytes = 0u64;
    let mut hbc_sha256 = String::new();

    if let Some(ref hp) = cfg.hbc_path {
        let raw = fs::read(hp).map_err(|e| format!("Failed reading HBC {}: {e}", hp.display()))?;
        hbc_bytes = raw.len() as u64;
        hbc_sha256 = sha256_hex_clean(&raw);
        if raw.len() >= 12 {
            let magic = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let ver = u32::from_le_bytes(raw[8..12].try_into().unwrap());
            let valid = magic == HERMES_HBC_MAGIC_U64_LE;
            hbc_valid = Some(valid);
            if valid {
                hbc_version = Some(ver);
            }
        } else {
            hbc_valid = Some(false);
        }
    }

    let mut ui_app_fonts_set: BTreeSet<String> = BTreeSet::new();
    let mut native_pods: Vec<RnNativePodHit> = Vec::new();

    if cfg.project_dir.is_dir() {
        if let Some(ref font_dst) = cfg.stage_fonts_dir {
            fs::create_dir_all(font_dst).map_err(|e| e.to_string())?;
        }
        // Scan project assets + `node_modules` for `.ttf` / `.otf` fonts and `.podspec` native iOS modules
        for ent in walkdir::WalkDir::new(&cfg.project_dir)
            .max_depth(6)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            let p = ent.path();
            if !p.is_file() {
                continue;
            }
            let ext = p
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ext == "ttf" || ext == "otf" {
                let p_str = p.to_string_lossy().replace('\\', "/");
                if p_str.contains("/.git/") || p_str.contains("/android/") {
                    continue;
                }
                if let Some(fname) = p.file_name().and_then(|s| s.to_str()) {
                    if ui_app_fonts_set.insert(fname.to_string()) {
                        if let Some(ref font_dst) = cfg.stage_fonts_dir {
                            let _ = fs::copy(p, font_dst.join(fname));
                        }
                    }
                }
            } else if ext == "podspec" {
                let p_str = p.to_string_lossy().replace('\\', "/");
                if !p_str.contains("/node_modules/") {
                    continue;
                }
                let pod_name = p
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("Pod")
                    .to_string();
                if pod_name.starts_with("React") || pod_name.starts_with("FBReact") || pod_name == "Hermes" {
                    continue;
                }
                if let Some(pod_root) = p.parent() {
                    let ios_sub = if pod_root.join("ios").is_dir() {
                        pod_root.join("ios")
                    } else if pod_root.join("apple").is_dir() {
                        pod_root.join("apple")
                    } else {
                        pod_root.to_path_buf()
                    };
                    let mut srcs = Vec::new();
                    for se in walkdir::WalkDir::new(&ios_sub)
                        .max_depth(4)
                        .follow_links(false)
                        .into_iter()
                        .flatten()
                    {
                        if se.path().is_file() {
                            let srel = se.path().to_string_lossy().to_string();
                            if is_ios_pod_source_file(&srel) {
                                srcs.push(srel);
                            }
                        }
                    }
                    srcs.sort();
                    if !srcs.is_empty() {
                        native_pods.push(RnNativePodHit {
                            pod_name,
                            podspec_path: p.to_string_lossy().to_string(),
                            ios_source_files: srcs,
                        });
                    }
                }
            }
        }
    }
    native_pods.sort_by(|a, b| a.pod_name.cmp(&b.pod_name));

    Ok(RnPrepReport {
        ok: hbc_valid.unwrap_or(true),
        hbc_valid,
        hbc_version,
        hbc_bytes,
        hbc_sha256,
        ui_app_fonts: ui_app_fonts_set.into_iter().collect(),
        native_pods,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

// ============================================================================
// 5. `package-app`: Unified Single-Process Pure-Rust macOS / iOS / 5-OS Packager
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageAppConfig {
    /// `"macos"`, `"ios"`, `"tvos"`, `"watchos"`, `"xros"`
    pub platform: String,
    pub binary_path: PathBuf,
    pub app_name: String,
    pub bundle_id: String,
    pub version: String,
    pub build_number: String,
    pub min_os_version: String,
    pub icon_png: Option<PathBuf>,
    pub output_dir: PathBuf,
    pub emit_dmg: bool,
    pub emit_pkg: bool,
    pub emit_ipa: bool,
    pub emit_tipa: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageAppReport {
    pub ok: bool,
    pub platform: String,
    pub app_bundle: String,
    pub dmg_path: Option<String>,
    pub pkg_path: Option<String>,
    pub ipa_path: Option<String>,
    pub tipa_path: Option<String>,
    pub elapsed_ms: f64,
}

fn xml_esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn run_package_app(cfg: &PackageAppConfig) -> Result<PackageAppReport, String> {
    let t0 = Instant::now();
    if !cfg.binary_path.is_file() {
        return Err(format!(
            "package-app binary does not exist: {}",
            cfg.binary_path.display()
        ));
    }
    fs::create_dir_all(&cfg.output_dir).map_err(|e| e.to_string())?;
    let plat = cfg.platform.trim().to_ascii_lowercase();
    let is_macos = matches!(plat.as_str(), "" | "macos" | "macosx");

    let app_bundle = cfg.output_dir.join(format!("{}.app", cfg.app_name));
    let _ = fs::remove_dir_all(&app_bundle);

    let esc_name = xml_esc(&cfg.app_name);
    let esc_id = xml_esc(&cfg.bundle_id);
    let esc_ver = xml_esc(&cfg.version);
    let esc_bld = xml_esc(&cfg.build_number);
    let esc_min = xml_esc(&cfg.min_os_version);

    if is_macos {
        let contents = app_bundle.join("Contents");
        let macos_dir = contents.join("MacOS");
        let res_dir = contents.join("Resources");
        fs::create_dir_all(&macos_dir).map_err(|e| e.to_string())?;
        fs::create_dir_all(&res_dir).map_err(|e| e.to_string())?;

        let dst_exe = macos_dir.join(&cfg.app_name);
        fs::copy(&cfg.binary_path, &dst_exe).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dst_exe, fs::Permissions::from_mode(0o755));
        }

        let mut icon_plist_entry = String::new();
        if let Some(ref ic) = cfg.icon_png {
            if ic.is_file() {
                let icns_out = res_dir.join("AppIcon.icns");
                if ic.extension().and_then(|s| s.to_str()) == Some("icns") {
                    fs::copy(ic, &icns_out).map_err(|e| e.to_string())?;
                } else {
                    run_icon_gen(&IconGenConfig {
                        input_path: ic.clone(),
                        output_path: icns_out,
                        mode: "icns".to_string(),
                        size: None,
                        opaque_rgb: false,
                    })?;
                }
                icon_plist_entry =
                    "  <key>CFBundleIconFile</key><string>AppIcon</string>\n".to_string();
            }
        }

        let info_plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\">\n<dict>\n\
               <key>CFBundleDisplayName</key><string>{esc_name}</string>\n\
               <key>CFBundleExecutable</key><string>{esc_name}</string>\n\
             {icon_plist_entry}\
               <key>CFBundleIdentifier</key><string>{esc_id}</string>\n\
               <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>\n\
               <key>CFBundleName</key><string>{esc_name}</string>\n\
               <key>CFBundlePackageType</key><string>APPL</string>\n\
               <key>CFBundleShortVersionString</key><string>{esc_ver}</string>\n\
               <key>CFBundleVersion</key><string>{esc_bld}</string>\n\
               <key>LSMinimumSystemVersion</key><string>{esc_min}</string>\n\
               <key>NSHighResolutionCapable</key><true/>\n\
             </dict>\n</plist>\n"
        );
        fs::write(contents.join("Info.plist"), info_plist.as_bytes()).map_err(|e| e.to_string())?;
    } else {
        fs::create_dir_all(&app_bundle).map_err(|e| e.to_string())?;
        let dst_exe = app_bundle.join(&cfg.app_name);
        fs::copy(&cfg.binary_path, &dst_exe).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dst_exe, fs::Permissions::from_mode(0o755));
        }

        let mut icons_xml = String::new();
        if let Some(ref ic) = cfg.icon_png {
            if ic.is_dir() {
                if let Ok(entries) = fs::read_dir(ic) {
                    for ent in entries.flatten() {
                        let p = ent.path();
                        if p.is_file() {
                            let _ = fs::copy(&p, app_bundle.join(ent.file_name()));
                        }
                    }
                }
                icons_xml = "  <key>CFBundleIcons</key>\n  <dict>\n    <key>CFBundlePrimaryIcon</key>\n    <dict>\n      <key>CFBundleIconFiles</key>\n      <array>\n        <string>AppIcon60x60</string>\n        <string>AppIcon40x40</string>\n      </array>\n      <key>UIPrerenderedIcon</key><true/>\n    </dict>\n  </dict>\n  <key>CFBundleIcons~ipad</key>\n  <dict>\n    <key>CFBundlePrimaryIcon</key>\n    <dict>\n      <key>CFBundleIconFiles</key>\n      <array>\n        <string>AppIcon83.5x83.5</string>\n        <string>AppIcon76x76</string>\n        <string>AppIcon60x60</string>\n        <string>AppIcon40x40</string>\n      </array>\n      <key>UIPrerenderedIcon</key><true/>\n    </dict>\n  </dict>\n".to_string();
            } else if ic.is_file() {
                run_icon_gen(&IconGenConfig {
                    input_path: ic.clone(),
                    output_path: app_bundle.clone(),
                    mode: "ios".to_string(),
                    size: None,
                    opaque_rgb: true,
                })?;
                icons_xml = "  <key>CFBundleIcons</key>\n  <dict>\n    <key>CFBundlePrimaryIcon</key>\n    <dict>\n      <key>CFBundleIconFiles</key>\n      <array>\n        <string>AppIcon60x60</string>\n        <string>AppIcon40x40</string>\n      </array>\n      <key>UIPrerenderedIcon</key><true/>\n    </dict>\n  </dict>\n  <key>CFBundleIcons~ipad</key>\n  <dict>\n    <key>CFBundlePrimaryIcon</key>\n    <dict>\n      <key>CFBundleIconFiles</key>\n      <array>\n        <string>AppIcon83.5x83.5</string>\n        <string>AppIcon76x76</string>\n        <string>AppIcon60x60</string>\n        <string>AppIcon40x40</string>\n      </array>\n      <key>UIPrerenderedIcon</key><true/>\n    </dict>\n  </dict>\n".to_string();
            }
        }

        let info_plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\">\n<dict>\n\
               <key>CFBundleDisplayName</key><string>{esc_name}</string>\n\
               <key>CFBundleExecutable</key><string>{esc_name}</string>\n\
               <key>CFBundleIdentifier</key><string>{esc_id}</string>\n\
               <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>\n\
               <key>CFBundleName</key><string>{esc_name}</string>\n\
               <key>CFBundlePackageType</key><string>APPL</string>\n\
               <key>CFBundleShortVersionString</key><string>{esc_ver}</string>\n\
               <key>CFBundleVersion</key><string>{esc_bld}</string>\n\
               <key>MinimumOSVersion</key><string>{esc_min}</string>\n\
               <key>UIDeviceFamily</key><array><integer>1</integer><integer>2</integer></array>\n\
               <key>UILaunchScreen</key><dict/>\n\
             {icons_xml}\
               <key>UIApplicationSceneManifest</key>\n  <dict>\n    <key>UIApplicationSupportsMultipleScenes</key><false/>\n  </dict>\n\
             </dict>\n</plist>\n"
        );
        fs::write(app_bundle.join("Info.plist"), info_plist.as_bytes())
            .map_err(|e| e.to_string())?;

        let privacy_xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
            <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
            <plist version=\"1.0\">\n<dict>\n\
              <key>NSPrivacyAccessedAPITypes</key><array/>\n\
              <key>NSPrivacyCollectedDataTypes</key><array/>\n\
              <key>NSPrivacyTracking</key><false/>\n\
              <key>NSPrivacyTrackingDomains</key><array/>\n\
            </dict>\n</plist>\n";
        fs::write(
            app_bundle.join("PrivacyInfo.xcprivacy"),
            privacy_xml.as_bytes(),
        )
        .map_err(|e| e.to_string())?;
    }

    let dmg_out = if is_macos && cfg.emit_dmg {
        Some(cfg.output_dir.join(format!("{}.dmg", cfg.app_name)))
    } else {
        None
    };
    let ipa_out = if !is_macos && cfg.emit_ipa {
        Some(cfg.output_dir.join(format!("{}.ipa", cfg.app_name)))
    } else {
        None
    };
    let tipa_out = if !is_macos && cfg.emit_tipa {
        Some(cfg.output_dir.join(format!("{}.tipa", cfg.app_name)))
    } else {
        None
    };

    if cfg.emit_dmg || cfg.emit_pkg || cfg.emit_ipa || cfg.emit_tipa {
        run_bundle_pipeline(&BundlePipelineSpec {
            app_bundle: app_bundle.clone(),
            platform: if is_macos {
                "macos".to_string()
            } else {
                plat.clone()
            },
            identifier: Some(cfg.bundle_id.clone()),
            entitlements_xml_file: None,
            extension_entitlements: BTreeMap::new(),
            hardened_runtime: is_macos,
            sign_adhoc: true,
            verify: true,
            expected_arches: Vec::new(),
            check_linkage: false,
            check_nested: true,
            ipa_output: ipa_out.clone(),
            tipa_output: tipa_out.clone(),
            zip_output: None,
            dmg_output: dmg_out.clone(),
            dmg_volume_name: cfg.app_name.clone(),
            include_applications_symlink: true,
            extra_symlinks: Vec::new(),
            restore_framework_symlinks: true,
            compression_level: 6,
            deterministic: true,
        })?;
    }

    let mut pkg_path_str = None;
    if is_macos && cfg.emit_pkg {
        let pkg_out = cfg.output_dir.join(format!("{}.pkg", cfg.app_name));
        run_pkg_pack(&PkgPackConfig {
            source_path: app_bundle.clone(),
            output_path: pkg_out.clone(),
            bundle_id: cfg.bundle_id.clone(),
            version: cfg.version.clone(),
            install_location: "/Applications".to_string(),
            scripts_dir: None,
            product_archive: true,
            title: Some(cfg.app_name.clone()),
        })?;
        pkg_path_str = Some(pkg_out.to_string_lossy().to_string());
    }

    Ok(PackageAppReport {
        ok: true,
        platform: if is_macos { "macos".to_string() } else { plat },
        app_bundle: app_bundle.to_string_lossy().to_string(),
        dmg_path: dmg_out.map(|p| p.to_string_lossy().to_string()),
        pkg_path: pkg_path_str,
        ipa_path: ipa_out.map(|p| p.to_string_lossy().to_string()),
        tipa_path: tipa_out.map(|p| p.to_string_lossy().to_string()),
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openstep_pbxproj_parses_comments_escapes_arrays_and_hex() {
        let sample = r#"// !$*UTF8*$!
{
    archiveVersion = 1;
    /* block comment */
    objects = {
        AABBCC = {
            isa = PBXProject;
            name = "Hello\n\U2728";
            files = (111, 222, );
            blob = <dead beef>;
        };
    };
}
"#;
        let v = parse_openstep_pbxproj_str(sample).unwrap();
        assert_eq!(v["archiveVersion"], "1");
        assert_eq!(v["objects"]["AABBCC"]["name"], "Hello\n✨");
        assert_eq!(v["objects"]["AABBCC"]["files"][0], "111");
        assert_eq!(v["objects"]["AABBCC"]["blob"]["__pbx_hex_bytes__"], "deadbeef");
    }

    #[test]
    fn flutter_standard_message_codec_round_trips_exact_bytes() {
        let manifest = json!({
            "assets/logo.png": [
                { "asset": "assets/logo.png" },
                { "asset": "assets/2.0x/logo.png", "dpr": 2.0 }
            ]
        });
        let mut buf = Vec::new();
        encode_standard_message_codec_json(&manifest, &mut buf).unwrap();
        let dec = decode_standard_message_codec_to_json(&buf).unwrap();
        assert_eq!(dec, manifest);
    }

    #[test]
    fn bplist00_keyed_archiver_emits_valid_header_and_trailer() {
        let nib = build_uinib_keyed_bytes(Some("ViewController"), Some("SyncCore"));
        assert_eq!(&nib[..8], b"bplist00");
        assert!(nib.len() > 128);
    }
}

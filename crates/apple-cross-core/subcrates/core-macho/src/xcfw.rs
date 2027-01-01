// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust Apple binary classifier, Universal/Fat static archive thinner,
//! and `.xcframework` `Info.plist` slice resolver.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const AR_MAGIC: &[u8; 8] = b"!<arch>\n";
const MH_MAGIC_64_LE: [u8; 4] = [0xcf, 0xfa, 0xed, 0xfe];
const MH_MAGIC_64_BE: [u8; 4] = [0xfe, 0xed, 0xfa, 0xcf];
const MH_MAGIC_32_LE: [u8; 4] = [0xce, 0xfa, 0xed, 0xfe];
const MH_MAGIC_32_BE: [u8; 4] = [0xfe, 0xed, 0xfa, 0xce];
const FAT_MAGIC_32_BE: u32 = 0xCAFE_BABE;
const FAT_MAGIC_64_BE: u32 = 0xCAFE_BABF;

pub const CPU_TYPE_ARM64: u32 = 0x0100_000C;
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;

#[derive(Debug, Clone)]
pub struct ResolvedXcframeworkSlice {
    pub library_id: String,
    pub slice_dir: PathBuf,
    pub library_path: PathBuf,
    pub binary_path: PathBuf,
    pub headers_dir: Option<PathBuf>,
    pub binary_kind: String,
    pub supported_platform: String,
    pub supported_variant: String,
    pub supported_arches: Vec<String>,
}

fn arch_to_cputype(arch: &str) -> Option<u32> {
    match arch.trim().to_ascii_lowercase().as_str() {
        "arm64" | "arm64e" | "aarch64" => Some(CPU_TYPE_ARM64),
        "x86_64" | "x64" | "amd64" => Some(CPU_TYPE_X86_64),
        _ => None,
    }
}

fn parse_fat_slices(fh: &mut File) -> Vec<(u32, u32, u64, u64)> {
    if fh.seek(SeekFrom::Start(0)).is_err() {
        return Vec::new();
    }
    let mut header = [0u8; 8];
    if fh.read_exact(&mut header).is_err() {
        return Vec::new();
    }
    let magic_be = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    if magic_be != FAT_MAGIC_32_BE && magic_be != FAT_MAGIC_64_BE {
        return Vec::new();
    }
    let is_64 = magic_be == FAT_MAGIC_64_BE;
    let nfat = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as usize;
    if nfat == 0 || nfat > 64 {
        return Vec::new();
    }
    let entry_size = if is_64 { 32 } else { 20 };
    let mut raw = vec![0u8; entry_size * nfat];
    if fh.read_exact(&mut raw).is_err() {
        return Vec::new();
    }
    let mut slices = Vec::with_capacity(nfat);
    for idx in 0..nfat {
        let b = idx * entry_size;
        let cputype = u32::from_be_bytes(raw[b..b + 4].try_into().unwrap());
        let cpusubtype = u32::from_be_bytes(raw[b + 4..b + 8].try_into().unwrap());
        let (offset, size) = if is_64 {
            (
                u64::from_be_bytes(raw[b + 8..b + 16].try_into().unwrap()),
                u64::from_be_bytes(raw[b + 16..b + 24].try_into().unwrap()),
            )
        } else {
            (
                u32::from_be_bytes(raw[b + 8..b + 12].try_into().unwrap()) as u64,
                u32::from_be_bytes(raw[b + 12..b + 16].try_into().unwrap()) as u64,
            )
        };
        slices.push((cputype, cpusubtype, offset, size));
    }
    slices
}

fn classify_header_bytes(header: &[u8]) -> &'static str {
    if header.len() >= 8 && &header[..8] == AR_MAGIC {
        return "static";
    }
    if header.len() >= 16 {
        let m: [u8; 4] = header[..4].try_into().unwrap();
        let filetype = if m == MH_MAGIC_64_LE || m == MH_MAGIC_32_LE {
            Some(u32::from_le_bytes(header[12..16].try_into().unwrap()))
        } else if m == MH_MAGIC_64_BE || m == MH_MAGIC_32_BE {
            Some(u32::from_be_bytes(header[12..16].try_into().unwrap()))
        } else {
            None
        };
        if let Some(ft) = filetype {
            return match ft {
                1 => "static",
                2 => "executable",
                6 => "dylib",
                8 => "bundle",
                _ => "unknown",
            };
        }
    }
    "unknown"
}

pub fn is_fat_apple_binary(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let Ok(mut fh) = File::open(path) else {
        return false;
    };
    !parse_fat_slices(&mut fh).is_empty()
}

pub fn classify_apple_binary(path: &Path) -> &'static str {
    if !path.is_file() {
        return "unknown";
    }
    let Ok(mut fh) = File::open(path) else {
        return "unknown";
    };
    let mut head = [0u8; 32];
    let n = fh.read(&mut head).unwrap_or(0);
    let direct = classify_header_bytes(&head[..n]);
    if direct != "unknown" {
        return direct;
    }
    let slices = parse_fat_slices(&mut fh);
    for (_, _, offset, _) in slices {
        if fh.seek(SeekFrom::Start(offset)).is_ok() {
            let mut inner = [0u8; 32];
            let m = fh.read(&mut inner).unwrap_or(0);
            let k = classify_header_bytes(&inner[..m]);
            if k != "unknown" {
                return k;
            }
        }
    }
    "unknown"
}

pub fn extract_thin_archive_slice(
    fat_path: &Path,
    target_arch: &str,
    dest_path: &Path,
) -> Result<PathBuf, String> {
    let arch_key = target_arch.trim().to_ascii_lowercase();
    let want_cpu = arch_to_cputype(&arch_key).ok_or_else(|| {
        format!("Unsupported target architecture for fat slice extraction: {target_arch:?}")
    })?;

    let mut fh = File::open(fat_path)
        .map_err(|e| format!("Failed to open fat binary {}: {e}", fat_path.display()))?;
    let slices = parse_fat_slices(&mut fh);
    if slices.is_empty() {
        return Err(format!(
            "Not a fat universal Apple binary/archive: {}",
            fat_path.display()
        ));
    }

    let mut chosen: Option<(u64, u64)> = None;
    for (cputype, cpusubtype, offset, size) in slices {
        if cputype == want_cpu {
            if arch_key == "arm64" && (cpusubtype & 0xFF) != 0 && chosen.is_some() {
                continue;
            }
            chosen = Some((offset, size));
            if arch_key != "arm64" || (cpusubtype & 0xFF) == 0 {
                break;
            }
        }
    }

    let (offset, size) = chosen.ok_or_else(|| {
        format!(
            "Fat binary {} does not contain slice for arch {target_arch:?}",
            fat_path.display()
        )
    })?;

    fh.seek(SeekFrom::Start(offset))
        .map_err(|e| format!("Seek failed on {}: {e}", fat_path.display()))?;
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating {}: {e}", parent.display()))?;
    }
    let mut out = File::create(dest_path)
        .map_err(|e| format!("Failed creating {}: {e}", dest_path.display()))?;
    let mut remaining = size;
    let mut buf = vec![0u8; 256 * 1024];
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let read_n = fh
            .read(&mut buf[..want])
            .map_err(|e| format!("Read error on {}: {e}", fat_path.display()))?;
        if read_n == 0 {
            return Err(format!(
                "Truncated fat slice in {} at offset {offset}",
                fat_path.display()
            ));
        }
        out.write_all(&buf[..read_n])
            .map_err(|e| format!("Write error on {}: {e}", dest_path.display()))?;
        remaining -= read_n as u64;
    }
    Ok(dest_path.to_path_buf())
}

fn xml_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

#[derive(Debug, Clone)]
enum PlistVal {
    Str(String),
    Array(Vec<PlistVal>),
    Dict(HashMap<String, PlistVal>),
}

/// Minimal pure-Rust XML `<plist>` parser supporting `<dict>`, `<array>`, `<key>`, `<string>`, `<true/>`, `<false/>`.
fn parse_xml_plist(xml: &str) -> Result<PlistVal, String> {
    let bytes = xml.as_bytes();
    let mut pos = 0usize;

    fn skip_ws_and_decl(s: &str, pos: &mut usize) {
        let b = s.as_bytes();
        loop {
            while *pos < b.len() && b[*pos].is_ascii_whitespace() {
                *pos += 1;
            }
            if s[*pos..].starts_with("<!--") {
                if let Some(end) = s[*pos + 4..].find("-->") {
                    *pos += 4 + end + 3;
                    continue;
                
                }
            }
            if s[*pos..].starts_with("<?") || s[*pos..].starts_with("<!") {
                if let Some(end) = s[*pos..].find('>') {
                    *pos += end + 1;
                    continue;
                
                }
            }
            break;
        }
    }

    fn read_tag<'a>(s: &'a str, pos: &mut usize) -> Option<&'a str> {
        skip_ws_and_decl(s, pos);
        if !s[*pos..].starts_with('<') {
            return None;
        }
        let end = s[*pos..].find('>')?;
        let tag = &s[*pos + 1..*pos + end];
        *pos += end + 1;
        Some(tag.trim())
    }

    fn read_text_until_close(s: &str, pos: &mut usize, close_tag: &str) -> Result<String, String> {
        let needle = format!("</{close_tag}>");
        let rel = s[*pos..]
            .find(&needle)
            .ok_or_else(|| format!("Missing closing tag {needle}"))?;
        let raw = &s[*pos..*pos + rel];
        *pos += rel + needle.len();
        Ok(xml_unescape(raw))
    }

    fn parse_val(s: &str, pos: &mut usize) -> Result<PlistVal, String> {
        let tag = read_tag(s, pos).ok_or_else(|| "Unexpected EOF in XML plist".to_string())?;
        let tag_name = tag.split_whitespace().next().unwrap_or("");
        match tag_name {
            "string" => {
                if tag.ends_with('/') {
                    Ok(PlistVal::Str(String::new()))
                } else {
                    Ok(PlistVal::Str(read_text_until_close(s, pos, "string")?))
                }
            }
            "integer" | "real" | "data" | "date" => {
                if tag.ends_with('/') {
                    Ok(PlistVal::Str(String::new()))
                } else {
                    Ok(PlistVal::Str(read_text_until_close(s, pos, tag_name)?))
                }
            }
            "true/" | "true" => Ok(PlistVal::Str("true".to_string())),
            "false/" | "false" => Ok(PlistVal::Str("false".to_string())),
            "array/" => Ok(PlistVal::Array(Vec::new())),
            "array" => {
                let mut items = Vec::new();
                loop {
                    skip_ws_and_decl(s, pos);
                    if s[*pos..].starts_with("</array>") {
                        *pos += "</array>".len();
                        break;
                    }
                    items.push(parse_val(s, pos)?);
                }
                Ok(PlistVal::Array(items))
            }
            "dict/" => Ok(PlistVal::Dict(HashMap::new())),
            "dict" => {
                let mut map = HashMap::new();
                loop {
                    skip_ws_and_decl(s, pos);
                    if s[*pos..].starts_with("</dict>") {
                        *pos += "</dict>".len();
                        break;
                    }
                    let ktag = read_tag(s, pos)
                        .ok_or_else(|| "Expected <key> inside <dict>".to_string())?;
                    if ktag != "key" {
                        return Err(format!("Expected <key>, got <{ktag}>"));
                    }
                    let key = read_text_until_close(s, pos, "key")?;
                    let val = parse_val(s, pos)?;
                    map.insert(key, val);
                }
                Ok(PlistVal::Dict(map))
            }
            other => Err(format!("Unsupported XML plist tag <{other}>")),
        }
    }

    // Advance past <plist ...>
    while pos < bytes.len() {
        let Some(tag) = read_tag(xml, &mut pos) else {
            break;
        };
        if tag.starts_with("plist") {
            return parse_val(xml, &mut pos);
        }
    }
    Err("Missing <plist> root element".to_string())
}

pub fn resolve_xcframework_slice(
    xcfw_path: &Path,
    platform: &str,
    arch: &str,
    mut simulator: bool,
) -> Result<ResolvedXcframeworkSlice, String> {
    let info_plist = xcfw_path.join("Info.plist");
    if !info_plist.is_file() {
        return Err(format!(
            "Invalid .xcframework (missing Info.plist): {}",
            xcfw_path.display()
        ));
    }
    let raw = fs::read_to_string(&info_plist)
        .map_err(|e| format!("Failed reading {}: {e}", info_plist.display()))?;
    let root = parse_xml_plist(&raw)?;
    let PlistVal::Dict(root_map) = root else {
        return Err(format!(
            "Invalid .xcframework Info.plist root: {}",
            xcfw_path.display()
        ));
    };
    let Some(PlistVal::Array(libs)) = root_map.get("AvailableLibraries") else {
        return Err(format!(
            "Invalid .xcframework (empty AvailableLibraries): {}",
            xcfw_path.display()
        ));
    };

    let mut want_plat = platform.trim().to_ascii_lowercase();
    let mut want_catalyst = false;
    match want_plat.as_str() {
        "maccatalyst" | "ios-maccatalyst" | "catalyst" => {
            want_plat = "ios".to_string();
            want_catalyst = true;
        }
        "iphoneos" | "iphonesimulator" | "ios-simulator" => {
            if want_plat.contains("sim") {
                simulator = true;
            }
            want_plat = "ios".to_string();
        }
        "appletvos" | "appletvsimulator" | "tvos-simulator" => {
            if want_plat.contains("sim") {
                simulator = true;
            }
            want_plat = "tvos".to_string();
        }
        "watchsimulator" | "watchos-simulator" => {
            simulator = true;
            want_plat = "watchos".to_string();
        }
        "visionos" | "xros" | "xrsimulator" | "visionos-simulator" => {
            if want_plat.contains("sim") {
                simulator = true;
            }
            want_plat = "xros".to_string();
        }
        _ => {}
    }

    let want_arch = match arch.trim().to_ascii_lowercase().as_str() {
        "aarch64" => "arm64".to_string(),
        "x64" | "amd64" => "x86_64".to_string(),
        other => other.to_string(),
    };
    let want_var = if want_catalyst {
        "maccatalyst"
    } else if simulator {
        "simulator"
    } else {
        ""
    };

    let get_str = |m: &HashMap<String, PlistVal>, k: &str| -> String {
        match m.get(k) {
            Some(PlistVal::Str(s)) => s.trim().to_string(),
            _ => String::new(),
        }
    };

    for entry in libs {
        let PlistVal::Dict(m) = entry else { continue };
        let sup_plat = get_str(m, "SupportedPlatform").to_ascii_lowercase();
        let sup_var = get_str(m, "SupportedPlatformVariant").to_ascii_lowercase();
        let sup_arches: Vec<String> = match m.get("SupportedArchitectures") {
            Some(PlistVal::Array(arr)) => arr
                .iter()
                .filter_map(|v| match v {
                    PlistVal::Str(s) => Some(s.trim().to_ascii_lowercase()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        };

        if sup_plat != want_plat || sup_var != want_var || !sup_arches.iter().any(|a| a == &want_arch)
        {
            continue;
        }

        let lib_id = get_str(m, "LibraryIdentifier");
        let lib_path_str = get_str(m, "LibraryPath");
        if lib_id.is_empty() || lib_path_str.is_empty() {
            continue;
        }
        let slice_dir = xcfw_path.join(&lib_id);
        let library_path = slice_dir.join(&lib_path_str);
        let bin_rel = get_str(m, "BinaryPath");
        let binary_path = if !bin_rel.is_empty() {
            slice_dir.join(bin_rel)
        } else if library_path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("framework"))
        {
            let stem = library_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            library_path.join(stem)
        } else {
            library_path.clone()
        };

        let hdr_rel = get_str(m, "HeadersPath");
        let mut headers_dir = if !hdr_rel.is_empty() {
            Some(slice_dir.join(hdr_rel))
        } else {
            None
        };
        if headers_dir.is_none()
            && library_path
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("framework"))
        {
            let cand = library_path.join("Headers");
            if cand.is_dir() {
                headers_dir = Some(cand);
            }
        }

        let binary_kind = classify_apple_binary(&binary_path).to_string();
        return Ok(ResolvedXcframeworkSlice {
            library_id: lib_id,
            slice_dir,
            library_path,
            binary_path,
            headers_dir,
            binary_kind,
            supported_platform: sup_plat,
            supported_variant: sup_var,
            supported_arches: sup_arches,
        });
    }

    Err(format!(
        "No matching slice in {} for platform={want_plat:?}, simulator={simulator}, arch={want_arch:?}",
        xcfw_path.display()
    ))
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct XcframeworkSliceSpec {
    pub binary_path: PathBuf,
    pub headers_dir: Option<PathBuf>,
    pub platform: String,
    pub variant: Option<String>,
    pub arches: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct XcframeworkPackConfig {
    pub output_path: PathBuf,
    pub slices: Vec<XcframeworkSliceSpec>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct XcframeworkPackReport {
    pub ok: bool,
    pub output_path: String,
    pub slice_count: usize,
    pub library_ids: Vec<String>,
    pub elapsed_ms: f64,
}

fn detect_binary_arches(path: &Path) -> Vec<String> {
    let Ok(mut fh) = File::open(path) else {
        return vec!["arm64".to_string()];
    };
    let fat = parse_fat_slices(&mut fh);
    if !fat.is_empty() {
        let mut out = Vec::new();
        for (cpu, _, _, _) in fat {
            let name = match cpu {
                CPU_TYPE_ARM64 => "arm64",
                CPU_TYPE_X86_64 => "x86_64",
                _ => continue,
            };
            if !out.iter().any(|s| s == name) {
                out.push(name.to_string());
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    let _ = fh.seek(SeekFrom::Start(0));
    let mut hdr = [0u8; 16];
    if fh.read_exact(&mut hdr).is_ok() {
        let m: [u8; 4] = hdr[0..4].try_into().unwrap();
        if m == MH_MAGIC_64_LE {
            let cpu = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
            if cpu == CPU_TYPE_X86_64 {
                return vec!["x86_64".to_string()];
            }
        }
    }
    vec!["arm64".to_string()]
}

pub fn run_xcframework_pack(cfg: &XcframeworkPackConfig) -> Result<XcframeworkPackReport, String> {
    let t0 = std::time::Instant::now();
    if cfg.slices.is_empty() {
        return Err("xcframework-pack requires at least one --slice".to_string());
    }
    if cfg.output_path.exists() {
        fs::remove_dir_all(&cfg.output_path).map_err(|e| e.to_string())?;
    }
    fs::create_dir_all(&cfg.output_path).map_err(|e| e.to_string())?;

    let mut plist_dicts = Vec::with_capacity(cfg.slices.len());
    let mut library_ids = Vec::with_capacity(cfg.slices.len());

    for spec in &cfg.slices {
        if !spec.binary_path.exists() {
            return Err(format!(
                "XCFramework slice binary not found: {}",
                spec.binary_path.display()
            ));
        }
        let arches = if spec.arches.is_empty() {
            detect_binary_arches(&spec.binary_path)
        } else {
            spec.arches.clone()
        };
        let plat = spec.platform.trim().to_ascii_lowercase();
        let arch_join = arches.join("_");
        let lib_id = match spec.variant.as_deref() {
            Some(v) if !v.trim().is_empty() => format!("{plat}-{arch_join}-{}", v.trim()),
            _ => format!("{plat}-{arch_join}"),
        };
        let slice_dir = cfg.output_path.join(&lib_id);
        fs::create_dir_all(&slice_dir).map_err(|e| e.to_string())?;

        let bin_name = spec
            .binary_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("libSlice.a");
        let dst_bin = slice_dir.join(bin_name);
        if spec.binary_path.is_dir() {
            for ent in crate::constants::safe_walk_dir(&spec.binary_path, false) {
                let rel = ent.path.strip_prefix(&spec.binary_path).unwrap_or(&ent.path);
                let target = dst_bin.join(rel);
                if !ent.is_symlink && ent.is_dir() {
                    fs::create_dir_all(&target).map_err(|e| e.to_string())?;
                } else if !ent.is_symlink && ent.is_file() {
                    if let Some(p) = target.parent() {
                        fs::create_dir_all(p).map_err(|e| e.to_string())?;
                    }
                    fs::copy(&ent.path, &target).map_err(|e| e.to_string())?;
                }
            }
        } else {
            fs::copy(&spec.binary_path, &dst_bin).map_err(|e| e.to_string())?;
        }

        let mut has_headers = false;
        if let Some(hdir) = &spec.headers_dir {
            if hdir.is_dir() {
                let dst_hdr = slice_dir.join("Headers");
                fs::create_dir_all(&dst_hdr).map_err(|e| e.to_string())?;
                for ent in crate::constants::safe_walk_dir(hdir, false) {
                    if !ent.is_symlink && ent.is_file() {
                        let rel = ent.path.strip_prefix(hdir).unwrap_or(&ent.path);
                        let target = dst_hdr.join(rel);
                        if let Some(p) = target.parent() {
                            fs::create_dir_all(p).map_err(|e| e.to_string())?;
                        }
                        fs::copy(&ent.path, &target).map_err(|e| e.to_string())?;
                        has_headers = true;
                    }
                }
            }
        }

        let arch_xml: String = arches
            .iter()
            .map(|a| format!("        <string>{a}</string>"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut dict_lines = vec![
            "    <dict>".to_string(),
        ];
        if has_headers {
            dict_lines.push("      <key>HeadersPath</key><string>Headers</string>".to_string());
        }
        dict_lines.push(format!("      <key>LibraryIdentifier</key><string>{lib_id}</string>"));
        dict_lines.push(format!("      <key>LibraryPath</key><string>{bin_name}</string>"));
        dict_lines.push("      <key>SupportedArchitectures</key>\n      <array>".to_string());
        dict_lines.push(arch_xml);
        dict_lines.push("      </array>".to_string());
        dict_lines.push(format!("      <key>SupportedPlatform</key><string>{plat}</string>"));
        if let Some(v) = &spec.variant {
            if !v.trim().is_empty() {
                dict_lines.push(format!(
                    "      <key>SupportedPlatformVariant</key><string>{}</string>",
                    v.trim()
                ));
            }
        }
        dict_lines.push("    </dict>".to_string());
        plist_dicts.push(dict_lines.join("\n"));
        library_ids.push(lib_id);
    }

    let info_plist = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n\
         <dict>\n\
           <key>AvailableLibraries</key>\n\
           <array>\n\
         {}\n\
           </array>\n\
           <key>CFBundlePackageType</key><string>XFWK</string>\n\
           <key>XCFrameworkFormatVersion</key><string>1.0</string>\n\
         </dict>\n\
         </plist>\n",
        plist_dicts.join("\n")
    );
    fs::write(cfg.output_path.join("Info.plist"), info_plist.as_bytes())
        .map_err(|e| e.to_string())?;

    Ok(XcframeworkPackReport {
        ok: true,
        output_path: cfg.output_path.to_string_lossy().to_string(),
        slice_count: library_ids.len(),
        library_ids,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}


// ============================================================================
// Pure-Rust BSD `.a` Ranlib Indexer (`__.SYMDEF SORTED`) & Universal2 `lipo-create`
// ============================================================================

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LipoCreateConfig {
    pub inputs: Vec<PathBuf>,
    pub output: PathBuf,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LipoSliceMeta {
    pub arch: String,
    pub cputype: u32,
    pub cpusubtype: u32,
    pub offset: u64,
    pub size: u64,
    pub align_bits: u32,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct LipoCreateReport {
    pub ok: bool,
    pub output_path: String,
    pub is_fat64: bool,
    pub is_static_archive: bool,
    pub slice_count: usize,
    pub total_bytes: u64,
    pub slices: Vec<LipoSliceMeta>,
    pub elapsed_ms: f64,
}

fn cputype_to_arch_name(cputype: u32, cpusubtype: u32) -> String {
    match cputype {
        CPU_TYPE_ARM64 => {
            if (cpusubtype & 0xFF) == 2 {
                "arm64e".to_string()
            } else {
                "arm64".to_string()
            }
        }
        0x0200_000C => "arm64_32".to_string(),
        CPU_TYPE_X86_64 => "x86_64".to_string(),
        other => format!("cpu_0x{other:08x}"),
    }
}

fn extract_defined_ext_symbols_from_macho64_obj(obj: &[u8]) -> Vec<String> {
    if obj.len() < 32 || obj[..4] != MH_MAGIC_64_LE {
        return Vec::new();
    }
    let ncmds = u32::from_le_bytes(obj[16..20].try_into().unwrap()) as usize;
    let sizeofcmds = u32::from_le_bytes(obj[20..24].try_into().unwrap()) as usize;
    if 32 + sizeofcmds > obj.len() {
        return Vec::new();
    }
    let mut pos = 32usize;
    let mut syms = Vec::new();
    for _ in 0..ncmds {
        if pos + 8 > 32 + sizeofcmds {
            break;
        }
        let cmd = u32::from_le_bytes(obj[pos..pos + 4].try_into().unwrap());
        let csz = u32::from_le_bytes(obj[pos + 4..pos + 8].try_into().unwrap()) as usize;
        if csz < 8 || pos + csz > 32 + sizeofcmds {
            break;
        }
        if cmd == 0x02 && csz >= 24 {
            let symoff = u32::from_le_bytes(obj[pos + 8..pos + 12].try_into().unwrap()) as usize;
            let nsyms = u32::from_le_bytes(obj[pos + 12..pos + 16].try_into().unwrap()) as usize;
            let stroff = u32::from_le_bytes(obj[pos + 16..pos + 20].try_into().unwrap()) as usize;
            let strsize = u32::from_le_bytes(obj[pos + 20..pos + 24].try_into().unwrap()) as usize;
            if symoff.saturating_add(nsyms * 16) <= obj.len()
                && stroff.saturating_add(strsize) <= obj.len()
            {
                let strtab = &obj[stroff..stroff + strsize];
                for i in 0..nsyms {
                    let e = symoff + i * 16;
                    let strx = u32::from_le_bytes(obj[e..e + 4].try_into().unwrap()) as usize;
                    let n_type = obj[e + 4];
                    // N_EXT = 0x01, N_TYPE = 0x0E, N_UNDF = 0x00, N_STAB = 0xE0
                    if (n_type & 0xE0) == 0
                        && (n_type & 0x01) != 0
                        && (n_type & 0x0E) != 0
                        && strx < strtab.len()
                    {
                        let tail = &strtab[strx..];
                        let nul = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
                        if nul > 0 {
                            if let Ok(s) = std::str::from_utf8(&tail[..nul]) {
                                syms.push(s.to_string());
                            }
                        }
                    }
                }
            }
            break;
        }
        pos += csz;
    }
    syms
}

fn format_bsd_ar_member(name: &str, payload: &[u8]) -> Vec<u8> {
    let (hdr_name, extra_name) = if name.len() > 15 || name.contains(' ') {
        let mut ext = name.as_bytes().to_vec();
        // Pad extended name so payload begins on an 8-byte boundary (!<arch>\n = 8, ar_hdr = 60 -> 68; +4 mod 8 == 0!)
        while (68 + ext.len()) % 8 != 0 {
            ext.push(0);
        }
        (format!("#1/{}", ext.len()), ext)
    } else {
        (name.to_string(), Vec::new())
    };
    let total_payload = extra_name.len() + payload.len();
    let hdr = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        hdr_name, "1700000000", "0", "0", "100644", total_payload
    );
    let mut out = Vec::with_capacity(60 + total_payload + 1);
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(&extra_name);
    out.extend_from_slice(payload);
    if total_payload % 2 != 0 {
        out.push(b'\n');
    }
    out
}

/// Pack in-memory Mach-O `.o` objects into a Darwin-compliant BSD static library (`!<arch>\n`)
/// complete with a sorted `__.SYMDEF SORTED` ranlib table of contents (`0` `llvm-ranlib` calls!).
pub fn pack_bsd_static_archive_with_symdef(objects: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut member_chunks: Vec<(Vec<u8>, Vec<String>)> = Vec::with_capacity(objects.len());
    for (idx, (name, bytes)) in objects.iter().enumerate() {
        let short = Path::new(name)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unit.o");
        let clean = if short.ends_with(".o") {
            format!("{idx}_{short}")
        } else {
            format!("{idx}_{short}.o")
        };
        let syms = extract_defined_ext_symbols_from_macho64_obj(bytes);
        let chunk = format_bsd_ar_member(&clean, bytes);
        member_chunks.push((chunk, syms));
    }

    // Two-pass offset computation so `ranlib` `ran_off` values point to exact member header offsets!
    let build_symdef_payload = |symdef_member_len: usize| -> Vec<u8> {
        let mut entries: Vec<(String, u32)> = Vec::new();
        let mut cur_off = 8usize + symdef_member_len;
        for (chunk, syms) in &member_chunks {
            for s in syms {
                entries.push((s.clone(), cur_off as u32));
            }
            cur_off += chunk.len();
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        entries.dedup_by(|a, b| a.0 == b.0);

        let ranlib_bytes_len = (entries.len() * 8) as u32;
        let mut strtab = Vec::new();
        let mut ranlibs: Vec<(u32, u32)> = Vec::with_capacity(entries.len());
        for (sym, moff) in &entries {
            let strx = strtab.len() as u32;
            strtab.extend_from_slice(sym.as_bytes());
            strtab.push(0);
            ranlibs.push((strx, *moff));
        }
        while strtab.len() % 4 != 0 {
            strtab.push(0);
        }
        let mut payload = Vec::with_capacity(8 + entries.len() * 8 + strtab.len());
        payload.extend_from_slice(&ranlib_bytes_len.to_le_bytes());
        for (strx, moff) in ranlibs {
            payload.extend_from_slice(&strx.to_le_bytes());
            payload.extend_from_slice(&moff.to_le_bytes());
        }
        payload.extend_from_slice(&(strtab.len() as u32).to_le_bytes());
        payload.extend_from_slice(&strtab);
        payload
    };

    let draft_payload = build_symdef_payload(0);
    let draft_member = format_bsd_ar_member("__.SYMDEF SORTED", &draft_payload);
    let final_payload = build_symdef_payload(draft_member.len());
    let final_symdef = format_bsd_ar_member("__.SYMDEF SORTED", &final_payload);
    debug_assert_eq!(draft_member.len(), final_symdef.len());

    let total_sz: usize = 8 + final_symdef.len() + member_chunks.iter().map(|(c, _)| c.len()).sum::<usize>();
    let mut ar = Vec::with_capacity(total_sz);
    ar.extend_from_slice(AR_MAGIC);
    ar.extend_from_slice(&final_symdef);
    for (chunk, _) in member_chunks {
        ar.extend_from_slice(&chunk);
    }
    ar
}

fn detect_bsd_archive_cpu(ar: &[u8]) -> Result<(u32, u32), String> {
    if ar.len() < 68 || &ar[..8] != AR_MAGIC {
        return Err("Invalid BSD static archive header".to_string());
    }
    let mut pos = 8usize;
    while pos + 60 <= ar.len() {
        let name_field = std::str::from_utf8(&ar[pos..pos + 16]).unwrap_or("").trim();
        let size_field = std::str::from_utf8(&ar[pos + 48..pos + 58]).unwrap_or("").trim();
        let sz: usize = size_field.parse().unwrap_or(0);
        let body_start = pos + 60;
        if body_start + sz > ar.len() {
            break;
        }
        let mut payload_off = body_start;
        if let Some(ext_len_str) = name_field.strip_prefix("#1/") {
            if let Ok(ext_n) = ext_len_str.trim().parse::<usize>() {
                if payload_off + ext_n <= body_start + sz {
                    payload_off += ext_n;
                }
            }
        }
        let member = &ar[payload_off..body_start + sz];
        if member.len() >= 16 && member[..4] == MH_MAGIC_64_LE {
            let cpu = u32::from_le_bytes(member[4..8].try_into().unwrap());
            let sub = u32::from_le_bytes(member[8..12].try_into().unwrap());
            return Ok((cpu, sub));
        }
        pos = body_start + sz + (sz % 2);
    }
    Err("BSD `.a` archive contains zero 64-bit Mach-O `.o` members to infer CPU architecture".to_string())
}

type ThinArchSlice = (u32, u32, Vec<u8>);

fn extract_thin_slices_from_bytes(label: &str, raw: &[u8]) -> Result<(bool, Vec<ThinArchSlice>), String> {
    if raw.len() < 8 {
        return Err(format!("{label}: input too small ({} bytes)", raw.len()));
    }
    if &raw[..8] == AR_MAGIC {
        let (cpu, sub) = detect_bsd_archive_cpu(raw)?;
        return Ok((true, vec![(cpu, sub, raw.to_vec())]));
    }
    let be_magic = u32::from_be_bytes(raw[..4].try_into().unwrap());
    if be_magic == FAT_MAGIC_32_BE || be_magic == FAT_MAGIC_64_BE {
        let is_64 = be_magic == FAT_MAGIC_64_BE;
        let esz = if is_64 { 32 } else { 20 };
        let nfat = u32::from_be_bytes(raw[4..8].try_into().unwrap()) as usize;
        if nfat == 0 || nfat > 32 || raw.len() < 8 + nfat * esz {
            return Err(format!("{label}: invalid fat header ({nfat} slices)"));
        }
        let mut out = Vec::with_capacity(nfat);
        let mut is_ar = false;
        for i in 0..nfat {
            let b = 8 + i * esz;
            let cpu = u32::from_be_bytes(raw[b..b + 4].try_into().unwrap());
            let sub = u32::from_be_bytes(raw[b + 4..b + 8].try_into().unwrap());
            let (off, sz) = if is_64 {
                (
                    u64::from_be_bytes(raw[b + 8..b + 16].try_into().unwrap()) as usize,
                    u64::from_be_bytes(raw[b + 16..b + 24].try_into().unwrap()) as usize,
                )
            } else {
                (
                    u32::from_be_bytes(raw[b + 8..b + 12].try_into().unwrap()) as usize,
                    u32::from_be_bytes(raw[b + 12..b + 16].try_into().unwrap()) as usize,
                )
            };
            if off.saturating_add(sz) > raw.len() {
                return Err(format!("{label}: fat slice #{i} out of bounds"));
            }
            let sl = raw[off..off + sz].to_vec();
            if sl.len() >= 8 && &sl[..8] == AR_MAGIC {
                is_ar = true;
            }
            out.push((cpu, sub, sl));
        }
        return Ok((is_ar, out));
    }
    if raw.len() >= 16 && (raw[..4] == MH_MAGIC_64_LE || raw[..4] == MH_MAGIC_32_LE) {
        let cpu = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        let sub = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        return Ok((false, vec![(cpu, sub, raw.to_vec())]));
    }
    if raw.len() >= 16 && (raw[..4] == MH_MAGIC_64_BE || raw[..4] == MH_MAGIC_32_BE) {
        let cpu = u32::from_be_bytes(raw[4..8].try_into().unwrap());
        let sub = u32::from_be_bytes(raw[8..12].try_into().unwrap());
        return Ok((false, vec![(cpu, sub, raw.to_vec())]));
    }
    Err(format!("{label}: unrecognized Mach-O or BSD archive magic"))
}

/// Pure-Rust in-memory Universal2 (`0xCAFEBABE` / `0xCAFEBABF`) combiner enforcing Apple Silicon
/// `16 KiB` (`align_bits = 14`) alignment for `arm64` Mach-O slices and `4 KiB` (`align_bits = 12`)
/// for `x86_64` Mach-O slices (`8`-byte `align_bits = 3` for fat static `.a` archives).
pub fn lipo_combine_slices_in_memory(
    raw_inputs: &[(&str, &[u8])],
) -> Result<(Vec<u8>, bool, bool, Vec<LipoSliceMeta>), String> {
    if raw_inputs.is_empty() {
        return Err("lipo-create requires at least 1 input slice".to_string());
    }
    let mut slices: Vec<(u32, u32, Vec<u8>)> = Vec::new();
    let mut saw_ar: Option<bool> = None;

    for (label, bytes) in raw_inputs {
        let (is_ar, extracted) = extract_thin_slices_from_bytes(label, bytes)?;
        if let Some(prev_ar) = saw_ar {
            if prev_ar != is_ar {
                return Err("lipo-create cannot mix static `.a` archives and linked Mach-O binaries".to_string());
            }
        } else {
            saw_ar = Some(is_ar);
        }
        for (cpu, sub, sl) in extracted {
            if slices.iter().any(|&(c, s, _)| c == cpu && (s & 0xFF) == (sub & 0xFF)) {
                return Err(format!(
                    "lipo-create duplicate architecture slice: {}",
                    cputype_to_arch_name(cpu, sub)
                ));
            }
            slices.push((cpu, sub, sl));
        }
    }

    let is_static_ar = saw_ar.unwrap_or(false);
    // Canonical Apple `lipo` ordering: `x86_64` before `arm64`
    slices.sort_by_key(|&(cpu, sub, _)| {
        let rank = match cpu {
            CPU_TYPE_X86_64 => 0u8,
            CPU_TYPE_ARM64 => 1u8,
            _ => 2u8,
        };
        (rank, cpu, sub & 0xFF)
    });

    let align_bits_for = |cpu: u32| -> u32 {
        if is_static_ar {
            3 // 8-byte alignment for static `.a` archive slices (matching Apple `libtool -static` / `lipo`)
        } else if cpu == CPU_TYPE_ARM64 || cpu == 0x0200_000C {
            14 // 16,384-byte page alignment mandatory on Apple Silicon / iOS / visionOS
        } else {
            12 // 4,096-byte page alignment for x86_64
        }
    };

    let layout_for = |is_fat64: bool| -> (usize, Vec<(u64, u64, u32)>) {
        let esz = if is_fat64 { 32 } else { 20 };
        let hdr_end = 8 + slices.len() * esz;
        let mut cur = hdr_end as u64;
        let mut meta = Vec::with_capacity(slices.len());
        for &(cpu, _, ref sl) in &slices {
            let abits = align_bits_for(cpu);
            let align = 1u64 << abits;
            cur = (cur + align - 1) & !(align - 1);
            let sz = sl.len() as u64;
            meta.push((cur, sz, abits));
            cur += sz;
        }
        (cur as usize, meta)
    };

    let (tot32, meta32) = layout_for(false);
    let needs_64 = meta32
        .iter()
        .any(|&(off, sz, _)| off > u32::MAX as u64 || sz > u32::MAX as u64 || off.saturating_add(sz) > u32::MAX as u64);
    let (total_len, meta, is_fat64) = if needs_64 {
        let (t64, m64) = layout_for(true);
        (t64, m64, true)
    } else {
        (tot32, meta32, false)
    };

    let mut out = vec![0u8; total_len];
    let magic = if is_fat64 { FAT_MAGIC_64_BE } else { FAT_MAGIC_32_BE };
    out[0..4].copy_from_slice(&magic.to_be_bytes());
    out[4..8].copy_from_slice(&(slices.len() as u32).to_be_bytes());

    let esz = if is_fat64 { 32 } else { 20 };
    let mut report_slices = Vec::with_capacity(slices.len());
    for (idx, ((cpu, sub, sl), (off, sz, abits))) in slices.into_iter().zip(meta).enumerate() {
        let b = 8 + idx * esz;
        out[b..b + 4].copy_from_slice(&cpu.to_be_bytes());
        out[b + 4..b + 8].copy_from_slice(&sub.to_be_bytes());
        if is_fat64 {
            out[b + 8..b + 16].copy_from_slice(&off.to_be_bytes());
            out[b + 16..b + 24].copy_from_slice(&sz.to_be_bytes());
            out[b + 24..b + 28].copy_from_slice(&abits.to_be_bytes());
            out[b + 28..b + 32].copy_from_slice(&0u32.to_be_bytes());
        } else {
            out[b + 8..b + 12].copy_from_slice(&(off as u32).to_be_bytes());
            out[b + 12..b + 16].copy_from_slice(&(sz as u32).to_be_bytes());
            out[b + 16..b + 20].copy_from_slice(&abits.to_be_bytes());
        }
        out[off as usize..(off + sz) as usize].copy_from_slice(&sl);
        report_slices.push(LipoSliceMeta {
            arch: cputype_to_arch_name(cpu, sub),
            cputype: cpu,
            cpusubtype: sub,
            offset: off,
            size: sz,
            align_bits: abits,
        });
    }

    Ok((out, is_fat64, is_static_ar, report_slices))
}

pub fn run_lipo_create(cfg: &LipoCreateConfig) -> Result<LipoCreateReport, String> {
    let t0 = std::time::Instant::now();
    if cfg.inputs.is_empty() {
        return Err("lipo-create requires at least one --input <path>".to_string());
    }
    let mut loaded: Vec<(String, Vec<u8>)> = Vec::with_capacity(cfg.inputs.len());
    for p in &cfg.inputs {
        let raw = fs::read(p).map_err(|e| format!("Failed reading {}: {e}", p.display()))?;
        loaded.push((p.to_string_lossy().to_string(), raw));
    }
    let refs: Vec<(&str, &[u8])> = loaded.iter().map(|(l, b)| (l.as_str(), b.as_slice())).collect();
    let (fat_bytes, is_fat64, is_static_archive, slices) = lipo_combine_slices_in_memory(&refs)?;
    if let Some(parent) = cfg.output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    fs::write(&cfg.output, &fat_bytes)
        .map_err(|e| format!("Failed writing {}: {e}", cfg.output.display()))?;
    #[cfg(unix)]
    if !is_static_archive {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&cfg.output, fs::Permissions::from_mode(0o755));
    }
    Ok(LipoCreateReport {
        ok: true,
        output_path: cfg.output.to_string_lossy().to_string(),
        is_fat64,
        is_static_archive,
        slice_count: slices.len(),
        total_bytes: fat_bytes.len() as u64,
        slices,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_xcframework_slice_and_thins_fat_archive() {
        let tmp = std::env::temp_dir().join(format!(
            "apple-cross-xcfw-test-{}",
            crate::constants::safe_process_id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let xcfw = tmp.join("Demo.xcframework");
        let slice = xcfw.join("ios-arm64");
        fs::create_dir_all(&slice).unwrap();

        // Build a 2-slice fat archive (x86_64 + arm64)
        let x64_ar = b"!<arch>\nx64slice".to_vec();
        let arm_ar = b"!<arch>\narm64slice".to_vec();
        let mut fat = Vec::new();
        fat.extend_from_slice(&FAT_MAGIC_32_BE.to_be_bytes());
        fat.extend_from_slice(&2u32.to_be_bytes());
        let off1 = 48u32;
        let off2 = 48 + x64_ar.len() as u32;
        fat.extend_from_slice(&CPU_TYPE_X86_64.to_be_bytes());
        fat.extend_from_slice(&3u32.to_be_bytes());
        fat.extend_from_slice(&off1.to_be_bytes());
        fat.extend_from_slice(&(x64_ar.len() as u32).to_be_bytes());
        fat.extend_from_slice(&3u32.to_be_bytes());
        fat.extend_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        fat.extend_from_slice(&0u32.to_be_bytes());
        fat.extend_from_slice(&off2.to_be_bytes());
        fat.extend_from_slice(&(arm_ar.len() as u32).to_be_bytes());
        fat.extend_from_slice(&3u32.to_be_bytes());
        fat.extend_from_slice(&x64_ar);
        fat.extend_from_slice(&arm_ar);

        let fat_path = slice.join("libDemo.a");
        fs::write(&fat_path, &fat).unwrap();

        let plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
  <key>AvailableLibraries</key>
  <array>
    <dict>
      <key>LibraryIdentifier</key><string>ios-arm64</string>
      <key>LibraryPath</key><string>libDemo.a</string>
      <key>SupportedArchitectures</key><array><string>arm64</string></array>
      <key>SupportedPlatform</key><string>ios</string>
    </dict>
  </array>
  <key>CFBundlePackageType</key><string>XFWK</string>
</dict>
</plist>
"#;
        fs::write(xcfw.join("Info.plist"), plist).unwrap();

        let resolved = resolve_xcframework_slice(&xcfw, "ios", "arm64", false).unwrap();
        assert_eq!(resolved.binary_kind, "static");
        assert!(is_fat_apple_binary(&resolved.binary_path));

        let thin_dst = tmp.join("thin_arm64.a");
        extract_thin_archive_slice(&resolved.binary_path, "arm64", &thin_dst).unwrap();
        assert_eq!(fs::read(&thin_dst).unwrap(), arm_ar);

        let _ = fs::remove_dir_all(&tmp);
    }
}

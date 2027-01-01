// SPDX-License-Identifier: Apache-2.0
//! Host Toolchain, SDK & Project Diagnostics (`apple-cross-core doctor`).
//!
//! Audits host cross-compilation tools, staged Apple SDKs (`schema=40`), and
//! project configuration (`Info.plist`, `*.xcconfig`, `*.entitlements`,
//! `Package.swift`, `*.xcodeproj`, `Cargo.toml`, Flutter/RN/Expo/KMP/.NET),
//! emitting structured JSON plus optional GitHub Actions PR annotations
//! (`::error file=...,line=...::` / `::warning file=...,line=...::`).

use crate::constants::{
    discover_harmonybrew_paths_with, find_harmonybrew_tool, is_harmonyos_environment_with,
    is_ohos_sdk_legacy_llvm_path, SYNTHESIS_SCHEMA_VERSION, SYNTH_MARKER_NAME,
};
use crate::entitlements::is_portal_only_entitlement;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub struct DoctorConfig {
    pub project_dir: PathBuf,
    pub github_annotations: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorDiagnostic {
    pub severity: String, // "error" | "warning"
    pub code: String,
    pub file: String,
    pub line: usize,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SdkStatus {
    pub path: String,
    pub exists: bool,
    pub has_settings: bool,
    pub schema_version: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub host_os: String,
    pub host_arch: String,
    pub is_harmonyos: bool,
    pub harmonybrew_lib_dirs: Vec<String>,
    pub project_dir: String,
    pub detected_stacks: Vec<String>,
    pub tools: BTreeMap<String, Option<String>>,
    pub sdks: BTreeMap<String, SdkStatus>,
    pub diagnostics: Vec<DoctorDiagnostic>,
    pub annotations: Vec<String>,
    pub error_count: usize,
    pub warning_count: usize,
    pub elapsed_ms: f64,
}

fn find_in_path_with(names: &[&str], env_map: &HashMap<String, String>) -> Option<String> {
    if is_harmonyos_environment_with(env_map)
        || !discover_harmonybrew_paths_with(env_map).bin_dirs.is_empty()
    {
        if let Some(hit) = find_harmonybrew_tool(names, env_map) {
            return Some(hit.to_string_lossy().into_owned());
        }
    }
    let raw_path = env_map.get("PATH")?;
    let sep = if cfg!(windows) { ';' } else { ':' };
    let mut legacy_ohos_fallback: Option<String> = None;
    for dir in raw_path.split(sep) {
        let d = dir.trim().trim_matches('"');
        if d.is_empty() {
            continue;
        }
        for name in names {
            let cand = Path::new(d).join(name);
            if cand.is_file() {
                if is_ohos_sdk_legacy_llvm_path(&cand) {
                    if legacy_ohos_fallback.is_none() {
                        legacy_ohos_fallback = Some(cand.to_string_lossy().into_owned());
                    }
                } else {
                    return Some(cand.to_string_lossy().into_owned());
                }
            }
            if cfg!(windows) && !name.to_ascii_lowercase().ends_with(".exe") {
                let exe = Path::new(d).join(format!("{name}.exe"));
                if exe.is_file() {
                    if is_ohos_sdk_legacy_llvm_path(&exe) {
                        if legacy_ohos_fallback.is_none() {
                            legacy_ohos_fallback = Some(exe.to_string_lossy().into_owned());
                        }
                    } else {
                        return Some(exe.to_string_lossy().into_owned());
                    }
                }
            }
        }
    }
    legacy_ohos_fallback
}

fn inspect_sdk_env(var_name: &str) -> Option<(String, SdkStatus)> {
    let val = env::var(var_name).ok()?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return None;
    }
    let p = Path::new(trimmed);
    let exists = p.is_dir();
    let has_settings = p.join("SDKSettings.json").is_file();
    let mut schema_version = None;
    let marker = p.join(SYNTH_MARKER_NAME);
    if let Ok(raw) = fs::read_to_string(&marker) {
        for ln in raw.lines() {
            if let Some(rest) = ln.trim().strip_prefix("schema=") {
                if let Ok(v) = rest.trim().parse::<u32>() {
                    schema_version = Some(v);
                }
            }
        }
    }
    Some((
        var_name.to_string(),
        SdkStatus {
            path: trimmed.to_string(),
            exists,
            has_settings,
            schema_version,
        },
    ))
}

fn rel_posix(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.to_string_lossy().replace('\\', "/")
}

fn is_ignored_dir_name(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "target"
            | "node_modules"
            | ".build"
            | "build"
            | "Pods"
            | "DerivedData"
            | ".gradle"
            | "__pycache__"
            | ".venv"
            | "venv"
    )
}

fn format_github_annotation(d: &DoctorDiagnostic) -> String {
    let level = if d.severity == "error" {
        "error"
    } else {
        "warning"
    };
    let clean_msg = d.message.replace('\r', "").replace('\n', " ");
    if d.file.is_empty() {
        format!("::{level}::[{}] {clean_msg}", d.code)
    } else {
        format!(
            "::{level} file={},line={}::[{}] {clean_msg}",
            d.file,
            d.line.max(1),
            d.code
        )
    }
}

fn audit_info_plist(root: &Path, path: &Path, diagnostics: &mut Vec<DoctorDiagnostic>) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    let rel = rel_posix(root, path);
    for (idx, line) in raw.lines().enumerate() {
        let ln_num = idx + 1;
        if line.contains("$(") || line.contains("${") {
            diagnostics.push(DoctorDiagnostic {
                severity: "warning".to_string(),
                code: "PLIST_PLACEHOLDER".to_string(),
                file: rel.clone(),
                line: ln_num,
                message: format!(
                    "Unresolved Xcode build placeholder in Info.plist: {}",
                    line.trim()
                ),
            });
        }
    }
}

fn audit_xcconfig(root: &Path, path: &Path, diagnostics: &mut Vec<DoctorDiagnostic>) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    let rel = rel_posix(root, path);
    let parent = path.parent().unwrap_or(root);
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        let (is_optional, rest) = if let Some(r) = trimmed.strip_prefix("#include?") {
            (true, r.trim())
        } else if let Some(r) = trimmed.strip_prefix("#include") {
            (false, r.trim())
        } else {
            continue;
        };
        let target = rest
            .trim_matches(|c| c == '"' || c == '<' || c == '>')
            .trim();
        if target.is_empty() {
            continue;
        }
        let resolved = parent.join(target);
        if !resolved.is_file() && !root.join(target).is_file() && !is_optional {
            diagnostics.push(DoctorDiagnostic {
                severity: "error".to_string(),
                code: "XCCONFIG_MISSING_INCLUDE".to_string(),
                file: rel.clone(),
                line: idx + 1,
                message: format!(
                    "Missing required #include target {target:?} referenced by xcconfig"
                ),
            });
        }
    }
}

fn audit_entitlements(root: &Path, path: &Path, diagnostics: &mut Vec<DoctorDiagnostic>) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    let rel = rel_posix(root, path);
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if let Some(after) = trimmed.strip_prefix("<key>") {
            if let Some(end) = after.find("</key>") {
                let key = after[..end].trim();
                if is_portal_only_entitlement(key) {
                    diagnostics.push(DoctorDiagnostic {
                        severity: "warning".to_string(),
                        code: "F27_PORTAL_ENTITLEMENT".to_string(),
                        file: rel.clone(),
                        line: idx + 1,
                        message: format!(
                            "Portal-only entitlement {key:?} will be stripped in ad-hoc mode (use --profile or preserve-raw-entitlements if intentional)"
                        ),
                    });
                }
            }
        }
    }
}

pub fn run_doctor(cfg: &DoctorConfig) -> Result<DoctorReport, String> {
    let t0 = Instant::now();
    if !cfg.project_dir.exists() {
        return Err(format!(
            "Project directory does not exist: {}",
            cfg.project_dir.display()
        ));
    }

    let tool_specs: &[(&str, &[&str])] = &[
        ("clang", &["clang-21", "clang-20", "clang-19", "clang-18", "clang"]),
        ("ld64.lld", &["ld64.lld-21", "ld64.lld-20", "ld64.lld-19", "ld64.lld-18", "ld64.lld"]),
        ("llvm-lipo", &["llvm-lipo-21", "llvm-lipo-20", "llvm-lipo-19", "llvm-lipo-18", "llvm-lipo"]),
        ("llvm-ar", &["llvm-ar-21", "llvm-ar-20", "llvm-ar-19", "llvm-ar-18", "llvm-ar"]),
        ("rcodesign", &["rcodesign"]),
        ("swiftc", &["swiftc"]),
        ("rustc", &["rustc"]),
        ("cargo", &["cargo"]),
        ("node", &["node"]),
        ("python", &["python3", "python"]),
        ("flutter", &["flutter"]),
        ("cmake", &["cmake"]),
        ("ninja", &["ninja"]),
        ("curl", &["curl"]),
        ("openssl", &["openssl"]),
    ];

    let env_map: HashMap<String, String> = env::vars().collect();
    let is_harmonyos = is_harmonyos_environment_with(&env_map);
    let hb_paths = discover_harmonybrew_paths_with(&env_map);
    let harmonybrew_lib_dirs: Vec<String> = hb_paths
        .lib_dirs
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();

    let mut tools = BTreeMap::new();
    for (label, cands) in tool_specs {
        tools.insert((*label).to_string(), find_in_path_with(cands, &env_map));
    }
    tools.insert(
        "usbmuxd".to_string(),
        find_in_path_with(&["usbmuxd"], &env_map),
    );

    let mut sdks = BTreeMap::new();
    let mut diagnostics: Vec<DoctorDiagnostic> = Vec::new();
    for env_key in [
        "SDKROOT",
        "MACOSX_SDKROOT",
        "IPHONEOS_SDKROOT",
        "IPHONESIMULATOR_SDKROOT",
    ] {
        if let Some((k, st)) = inspect_sdk_env(env_key) {
            if !st.exists {
                diagnostics.push(DoctorDiagnostic {
                    severity: "error".to_string(),
                    code: "SDK_MISSING".to_string(),
                    file: String::new(),
                    line: 1,
                    message: format!("{k} points to missing directory {}", st.path),
                });
            } else if let Some(sv) = st.schema_version {
                if sv < SYNTHESIS_SCHEMA_VERSION {
                    diagnostics.push(DoctorDiagnostic {
                        severity: "warning".to_string(),
                        code: "SDK_SCHEMA_OUTDATED".to_string(),
                        file: String::new(),
                        line: 1,
                        message: format!(
                            "{k} uses schema={sv}; re-synthesize to upgrade to schema={SYNTHESIS_SCHEMA_VERSION}"
                        ),
                    });
                }
            }
            // Check SDK libc++ `_LIBCPP_VERSION` vs resolved host `clang` major version
            if st.exists {
                let cfg_hdr = Path::new(&st.path).join("usr/include/c++/v1/__config");
                if let (Ok(cfg_txt), Some(Some(clang_bin))) =
                    (fs::read_to_string(&cfg_hdr), tools.get("clang"))
                {
                    if let Some(libcpp_ver) = cfg_txt.lines().find_map(|ln| {
                        let tr = ln.trim();
                        tr.strip_prefix("#define _LIBCPP_VERSION ")
                            .and_then(|v| v.split_whitespace().next())
                            .and_then(|v| v.parse::<u32>().ok())
                    }) {
                        let libcpp_major = if libcpp_ver >= 100_000 {
                            libcpp_ver / 10_000
                        } else {
                            libcpp_ver / 1_000
                        };
                        if let Ok(out) = std::process::Command::new(clang_bin)
                            .arg("--version")
                            .output()
                        {
                            let vstr = String::from_utf8_lossy(&out.stdout);
                            if let Some(clang_major) = vstr
                                .split_whitespace()
                                .collect::<Vec<_>>()
                                .windows(2)
                                .find(|w| w[0] == "version")
                                .and_then(|w| w[1].split('.').next())
                                .and_then(|m| m.parse::<u32>().ok())
                            {
                                if libcpp_major > clang_major + 2 {
                                    diagnostics.push(DoctorDiagnostic {
                                        severity: "warning".to_string(),
                                        code: "LIBCPP_CLANG_VERSION_SKEW".to_string(),
                                        file: String::new(),
                                        line: 1,
                                        message: format!(
                                            "{k} bundles libc++ {libcpp_major} (_LIBCPP_VERSION={libcpp_ver}), which exceeds host clang {clang_major} compatibility window (upgrade to clang >= {})",
                                            libcpp_major.saturating_sub(2)
                                        ),
                                    });
                                }
                            }
                        }
                    }
                }
            }
            sdks.insert(k, st);
        }
    }

    // Linux `usbmuxd` 64 KB USB packet bug advisory when `usbmuxd` is installed without `APPLE_CROSS_USBMUXD_PATCHED=1`
    if cfg!(target_os = "linux")
        && !is_harmonyos
        && tools.get("usbmuxd").and_then(|x| x.as_ref()).is_some()
        && env_map.get("APPLE_CROSS_USBMUXD_PATCHED").map(|s| s.as_str()) != Some("1")
    {
        if let Some(Some(mux_bin)) = tools.get("usbmuxd") {
            if let Ok(meta) = fs::metadata(mux_bin) {
                if meta.len() > 0 && mux_bin.starts_with("/usr/sbin/") {
                    diagnostics.push(DoctorDiagnostic {
                        severity: "info".to_string(),
                        code: "LINUX_USBMUXD_64KB_ADVISORY".to_string(),
                        file: String::new(),
                        line: 1,
                        message: format!(
                            "Distro usbmuxd ({mux_bin}) may hit the 64 KB USB packet ceiling (`65536 > 65535`) during large .ipa installs; prefer patched usbmuxd >= 1.1.1+git2025 or pymobiledevice3 RSD tunnel"
                        ),
                    });
                }
            }
        }
    }

    let mut stacks: BTreeSet<String> = BTreeSet::new();
    for ent in WalkDir::new(&cfg.project_dir)
        .max_depth(6)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() > 0 && e.file_type().is_dir() {
                if let Some(name) = e.file_name().to_str() {
                    if is_ignored_dir_name(name) {
                        return false;
                    }
                }
            }
            true
        })
    {
        let Ok(e) = ent else { continue };
        let p = e.path();
        let fname = e.file_name().to_string_lossy();

        if e.file_type().is_dir() && fname.ends_with(".xcodeproj") {
            stacks.insert("xcodeproj".to_string());
            continue;
        }
        if !e.file_type().is_file() {
            continue;
        }

        if fname == "Package.swift" {
            stacks.insert("swiftpm".to_string());
        } else if fname == "pubspec.yaml" {
            stacks.insert("flutter".to_string());
        } else if fname == "Cargo.toml" {
            stacks.insert("rust".to_string());
        } else if fname == "go.mod" {
            stacks.insert("go".to_string());
        } else if fname.ends_with(".csproj") {
            stacks.insert("dotnet".to_string());
        } else if fname == "build.gradle" || fname == "build.gradle.kts" {
            stacks.insert("kmp".to_string());
        } else if fname == "package.json" {
            if let Ok(raw) = fs::read_to_string(p) {
                if raw.contains("\"expo\"") {
                    stacks.insert("expo".to_string());
                } else if raw.contains("\"react-native\"") {
                    stacks.insert("react-native".to_string());
                }
            }
        } else if fname == "Info.plist" {
            audit_info_plist(&cfg.project_dir, p, &mut diagnostics);
        } else if fname.ends_with(".xcconfig") {
            audit_xcconfig(&cfg.project_dir, p, &mut diagnostics);
        } else if fname.ends_with(".entitlements") {
            audit_entitlements(&cfg.project_dir, p, &mut diagnostics);
        }
    }

    let error_count = diagnostics
        .iter()
        .filter(|d| d.severity == "error")
        .count();
    let warning_count = diagnostics
        .iter()
        .filter(|d| d.severity == "warning")
        .count();
    let annotations: Vec<String> = diagnostics.iter().map(format_github_annotation).collect();

    Ok(DoctorReport {
        ok: error_count == 0,
        host_os: if is_harmonyos {
            "harmonyos".to_string()
        } else {
            env::consts::OS.to_string()
        },
        host_arch: env::consts::ARCH.to_string(),
        is_harmonyos,
        harmonybrew_lib_dirs,
        project_dir: cfg.project_dir.to_string_lossy().into_owned(),
        detected_stacks: stacks.into_iter().collect(),
        tools,
        sdks,
        diagnostics,
        annotations,
        error_count,
        warning_count,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_detects_stacks_placeholders_missing_xcconfig_and_emits_annotations() {
        let tmp = std::env::temp_dir().join(format!(
            "apple-cross-doctor-test-{}-{}",
            crate::constants::safe_process_id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(tmp.join("ios/Runner")).unwrap();
        fs::write(tmp.join("pubspec.yaml"), "name: demo_app\n").unwrap();
        fs::write(tmp.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
        fs::write(
            tmp.join("ios/Runner/Info.plist"),
            "<plist><dict>\n<key>CFBundleIdentifier</key>\n<string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>\n</dict></plist>\n",
        )
        .unwrap();
        fs::write(
            tmp.join("ios/Runner/Release.xcconfig"),
            "#include \"NonExistent.xcconfig\"\n#include? \"Optional.xcconfig\"\n",
        )
        .unwrap();
        fs::write(
            tmp.join("ios/Runner/Runner.entitlements"),
            "<plist><dict>\n<key>aps-environment</key>\n<string>development</string>\n</dict></plist>\n",
        )
        .unwrap();

        let rep = run_doctor(&DoctorConfig {
            project_dir: tmp.clone(),
            github_annotations: true,
        })
        .unwrap();

        assert!(!rep.ok);
        assert!(rep.detected_stacks.contains(&"flutter".to_string()));
        assert!(rep.detected_stacks.contains(&"rust".to_string()));
        assert_eq!(rep.error_count, 1);
        assert!(rep.warning_count >= 2);
        assert!(rep
            .annotations
            .iter()
            .any(|a| a.starts_with("::error file=ios/Runner/Release.xcconfig,line=1::")));
        assert!(rep
            .annotations
            .iter()
            .any(|a| a.starts_with("::warning file=ios/Runner/Info.plist,line=3::")));
        assert!(rep
            .annotations
            .iter()
            .any(|a| a.contains("F27_PORTAL_ENTITLEMENT")));

        let _ = fs::remove_dir_all(&tmp);
    }
}

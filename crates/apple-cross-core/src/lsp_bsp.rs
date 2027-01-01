// SPDX-License-Identifier: Apache-2.0
//! Zero-Mac Build Server Protocol (`.bsp/apple-cross.json`), `.sourcekit-lsp/config.json`,
//! and `compile_commands.json` generator (`apple-cross-core lsp-bsp`).
//!
//! Enables out-of-the-box iOS / macOS / visionOS code completion, hover, diagnostics, and
//! go-to-definition in VS Code (`swiftlang.swift-vscode`), Neovim (`sourcekit-lsp` / `clangd`),
//! and Zed on Linux, WSL2, Windows, and Android Termux without Xcode.

use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LspBspConfig {
    pub project_dir: PathBuf,
    pub sdk_root: PathBuf,
    pub platform: String,
    pub deployment_target: String,
    pub clang_bin: Option<String>,
    pub swiftc_bin: Option<String>,
    pub emit_compile_commands: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LspBspReport {
    pub ok: bool,
    pub project_dir: String,
    pub target_triple: String,
    pub sdk_root: String,
    pub bsp_config_path: String,
    pub sourcekit_config_path: String,
    pub compile_commands_path: Option<String>,
    pub indexed_c_objc_files: usize,
    pub elapsed_ms: f64,
}

fn build_target_triple(platform: &str, minos: &str) -> String {
    match platform.trim().to_ascii_lowercase().as_str() {
        "ios" | "iphoneos" => format!("arm64-apple-ios{minos}"),
        "iossimulator" | "iphonesimulator" | "ios-sim" => {
            format!("arm64-apple-ios{minos}-simulator")
        }
        "tvos" | "appletvos" => format!("arm64-apple-tvos{minos}"),
        "watchos" => format!("arm64-apple-watchos{minos}"),
        "xros" | "visionos" => format!("arm64-apple-xros{minos}"),
        "maccatalyst" => format!("arm64-apple-ios{minos}-macabi"),
        _ => format!("arm64-apple-macosx{minos}"),
    }
}

fn collect_c_family_sources(root: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if depth > 5 || out.len() >= 2048 {
        return;
    }
    let Ok(rd) = fs::read_dir(root) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|x| x.path())).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            let dn = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if matches!(
                dn,
                ".git" | ".build" | "build" | "target" | "node_modules" | ".bsp" | ".sourcekit-lsp"
            ) {
                continue;
            }
            collect_c_family_sources(&p, out, depth + 1);
        } else if let Some(ext) = p.extension().and_then(|s| s.to_str()) {
            if matches!(ext, "c" | "m" | "mm" | "cc" | "cpp" | "cxx") {
                out.push(p);
            }
        }
    }
}

pub fn run_lsp_bsp(cfg: &LspBspConfig) -> Result<LspBspReport, String> {
    let t0 = Instant::now();
    if !cfg.project_dir.exists() {
        fs::create_dir_all(&cfg.project_dir)
            .map_err(|e| format!("Failed creating {}: {e}", cfg.project_dir.display()))?;
    }
    let triple = build_target_triple(&cfg.platform, &cfg.deployment_target);
    let sdk_str = cfg.sdk_root.to_string_lossy().into_owned();
    let exe_str = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "apple-cross-core".to_string());

    // 1. `.bsp/apple-cross.json` (Build Server Protocol 2.1.0 descriptor for SourceKit-LSP / Metals / VS Code)
    let bsp_dir = cfg.project_dir.join(".bsp");
    fs::create_dir_all(&bsp_dir).map_err(|e| format!("Failed creating .bsp dir: {e}"))?;
    let bsp_path = bsp_dir.join("apple-cross.json");
    let bsp_doc = json!({
        "name": "apple-cross-core",
        "version": crate::constants::ENGINE_VERSION,
        "bspVersion": "2.1.0",
        "languages": ["swift", "c", "cpp", "objective-c", "objective-cpp"],
        "argv": [
            exe_str,
            "driver",
            "--platform",
            cfg.platform,
            "--sdk-root",
            sdk_str
        ],
        "appleCrossTarget": {
            "triple": triple,
            "sdkRoot": sdk_str,
            "platform": cfg.platform,
            "deploymentTarget": cfg.deployment_target
        }
    });
    fs::write(
        &bsp_path,
        serde_json::to_vec_pretty(&bsp_doc).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("Failed writing {}: {e}", bsp_path.display()))?;

    // 2. `.sourcekit-lsp/config.json` (Swift 6+ native cross-SDK flags for `sourcekit-lsp`)
    let sk_dir = cfg.project_dir.join(".sourcekit-lsp");
    fs::create_dir_all(&sk_dir).map_err(|e| format!("Failed creating .sourcekit-lsp dir: {e}"))?;
    let sk_path = sk_dir.join("config.json");
    let sk_doc = json!({
        "swiftPM": {
            "triple": triple,
            "swiftSDKsDirectory": sdk_str,
            "cCompilerFlags": ["-isysroot", sdk_str, "-target", triple],
            "cxxCompilerFlags": ["-isysroot", sdk_str, "-target", triple],
            "swiftCompilerFlags": ["-sdk", sdk_str, "-target", triple]
        },
        "compilationDatabase": {
            "searchPaths": ["."]
        }
    });
    fs::write(
        &sk_path,
        serde_json::to_vec_pretty(&sk_doc).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("Failed writing {}: {e}", sk_path.display()))?;

    // 3. Optional `compile_commands.json` for `clangd` & `gpu-hybrid-compile`
    let mut cc_path_str = None;
    let mut c_files = Vec::new();
    if cfg.emit_compile_commands {
        collect_c_family_sources(&cfg.project_dir, &mut c_files, 0);
        let clang_cmd = cfg.clang_bin.clone().unwrap_or_else(|| "clang".to_string());
        let proj_str = cfg.project_dir.to_string_lossy().into_owned();
        let entries: Vec<serde_json::Value> = c_files
            .iter()
            .map(|fp| {
                let f_str = fp.to_string_lossy().into_owned();
                let mut args = vec![
                    clang_cmd.clone(),
                    "-target".to_string(),
                    triple.clone(),
                    "-isysroot".to_string(),
                    sdk_str.clone(),
                    "-I".to_string(),
                    proj_str.clone(),
                ];
                if matches!(
                    fp.extension().and_then(|s| s.to_str()),
                    Some("m" | "mm")
                ) {
                    args.push("-fobjc-arc".to_string());
                }
                args.push("-c".to_string());
                args.push(f_str.clone());
                json!({
                    "directory": proj_str,
                    "file": f_str,
                    "arguments": args
                })
            })
            .collect();
        let cc_p = cfg.project_dir.join("compile_commands.json");
        fs::write(
            &cc_p,
            serde_json::to_vec_pretty(&entries).map_err(|e| e.to_string())?,
        )
        .map_err(|e| format!("Failed writing {}: {e}", cc_p.display()))?;
        cc_path_str = Some(cc_p.to_string_lossy().into_owned());
    }

    Ok(LspBspReport {
        ok: true,
        project_dir: cfg.project_dir.to_string_lossy().into_owned(),
        target_triple: triple,
        sdk_root: sdk_str,
        bsp_config_path: bsp_path.to_string_lossy().into_owned(),
        sourcekit_config_path: sk_path.to_string_lossy().into_owned(),
        compile_commands_path: cc_path_str,
        indexed_c_objc_files: c_files.len(),
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

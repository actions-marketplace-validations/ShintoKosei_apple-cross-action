// SPDX-License-Identifier: Apache-2.0
//! `apple-cross-core` CLI & `< 0.3ms` `argv[0]` native multicall entrypoint.

mod gpu_daemon;

use apple_cross_core::asc_jwt::{
    run_asc_jwt, AscJwtConfig, DEFAULT_ASC_AUDIENCE, DEFAULT_ASC_TTL_SECS,
};
use apple_cross_core::auto_pch::{run_plan_pch, PlanPchConfig};
use apple_cross_core::gpu_cc::{
    load_hybrid_config_from_compile_commands, run_gpu_bench,
    run_gpu_hybrid_compile, run_gpu_mega_compile, run_gpu_swift_scan, GpuCompileConfig,
    GpuHybridCompileConfig, GpuMegaCompileConfig,
};
use apple_cross_core::shader_pipeline::{
    run_shader_compile, run_shader_matrix, ShaderCompileConfig,
};
use apple_cross_core::gpu_runtime::{GpuBackendPref, GpuEngine};
use apple_cross_core::bundle_pipeline::{run_bundle_pipeline, BundlePipelineSpec};
use apple_cross_core::cache_gc::{run_cache_gc, CacheGcConfig};
use apple_cross_core::dmg_pack::{run_dmg_pack, DmgPackConfig, VirtualSymlinkSpec};
use apple_cross_core::certs::{run_certs_inspect, CertsInspectConfig};
use apple_cross_core::codesign::{
    run_codesign_adhoc, CodesignAdhocConfig, PKCS12_FALLBACK_PREFIX,
};
use apple_cross_core::constants::{
    init_rayon_global_pool, ENGINE_VERSION, SYNTHESIS_SCHEMA_VERSION,
};
use apple_cross_core::doctor::{run_doctor, DoctorConfig};
use apple_cross_core::driver::run_driver_invocation;
use apple_cross_core::entitlements::{run_entitlements_sanitize, EntitlementsSanitizeConfig};
use apple_cross_core::fetch_range::{run_fetch_clt_range, FetchRangeConfig};
use apple_cross_core::framework_symlinks::{
    run_zip_pack, scan_framework_symlinks, ZipPackConfig,
};
use apple_cross_core::macho::{
    run_macho_align, run_macho_verify, MachoVerifyOptions, EMBEDDED_APPLE_PLATFORMS, MH_BUNDLE,
    MH_DYLIB, MH_EXECUTE, MH_OBJECT, PLATFORM_BRIDGEOS, PLATFORM_DRIVERKIT, PLATFORM_IOS,
    PLATFORM_IOSSIMULATOR, PLATFORM_MACCATALYST, PLATFORM_MACOS, PLATFORM_TVOS,
    PLATFORM_TVOSSIMULATOR, PLATFORM_WATCHOS, PLATFORM_WATCHOSSIMULATOR, PLATFORM_XROS,
    PLATFORM_XROSSIMULATOR,
};
use apple_cross_core::synth_sdks::{run_synth_sdks, SynthSdksConfig};
use apple_cross_core::udzo::{run_udzo_compress, UdzoCompressConfig};
use serde_json::json;
use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn normalize_stem(p: &Path) -> String {
    let fname = p
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("apple-cross-core");
    let lower = fname.to_ascii_lowercase();
    if cfg!(windows) && lower.ends_with(".exe") {
        return fname[..fname.len() - 4].to_string();
    }
    if lower.ends_with(".wasm") {
        return fname[..fname.len() - 5].to_string();
    }
    fname.to_string()
}

fn resolve_invoked_stem_and_dir(argv0: &str) -> (String, PathBuf) {
    let argv_p = Path::new(argv0);
    let invoked_stem = normalize_stem(argv_p);
    if let Some(parent) = argv_p.parent() {
        if !parent.as_os_str().is_empty() {
            return (invoked_stem, parent.to_path_buf());
        
        }
    }
    if let Ok(cur_exe) = env::current_exe() {
        let cur_stem = normalize_stem(&cur_exe);
        if cur_stem.eq_ignore_ascii_case(&invoked_stem) {
            if let Some(p) = cur_exe.parent() {
                return (invoked_stem, p.to_path_buf());
            
            }
        }
        // Search PATH when invoked as bare symlink name (e.g. `macos-arm64-clang`)
        if let Ok(raw_path) = env::var("PATH") {
            let sep = if cfg!(windows) { ';' } else { ':' };
            for dir in raw_path.split(sep) {
                let d = dir.trim().trim_matches('"');
                if d.is_empty() {
                    continue;
                }
                let cand = Path::new(d).join(argv0);
                if cand.exists() {
                    return (invoked_stem, PathBuf::from(d));
                }
                if cfg!(windows) && !argv0.to_ascii_lowercase().ends_with(".exe") {
                    let cand_exe = Path::new(d).join(format!("{argv0}.exe"));
                    if cand_exe.exists() {
                        return (invoked_stem, PathBuf::from(d));
                    }
                }
            }
        }
        if let Some(p) = cur_exe.parent() {
            return (invoked_stem, p.to_path_buf());
        }
    }
    (invoked_stem, PathBuf::from("."))
}

pub(crate) fn emit_json_error(msg: &str) {
    let payload = json!({ "ok": false, "error": msg });
    println!("{payload}");
    eprintln!("[apple-cross-core] ERROR: {msg}");
}

fn configure_threads(threads: Option<usize>) {
    init_rayon_global_pool(threads);
}

fn parse_platform_list(csv: &str) -> Result<Option<Vec<u32>>, String> {
    let trimmed = csv.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed == "any" {
        return Ok(None);
    }
    let mut out = Vec::new();
    for part in trimmed.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if p == "any" {
            return Ok(None);
        }
        if p == "embedded" || p == "mobile" {
            out.extend_from_slice(EMBEDDED_APPLE_PLATFORMS);
            continue;
        }
        if let Ok(num) = p.parse::<u32>() {
            out.push(num);
            continue;
        }
        let id = match p {
            "macos" | "macosx" => PLATFORM_MACOS,
            "ios" | "iphoneos" => PLATFORM_IOS,
            "tvos" | "appletvos" => PLATFORM_TVOS,
            "watchos" => PLATFORM_WATCHOS,
            "bridgeos" => PLATFORM_BRIDGEOS,
            "maccatalyst" | "catalyst" => PLATFORM_MACCATALYST,
            "iossimulator" | "ios-simulator" | "iphonesimulator" => PLATFORM_IOSSIMULATOR,
            "tvossimulator" | "tvos-simulator" | "appletvsimulator" => PLATFORM_TVOSSIMULATOR,
            "watchossimulator" | "watchos-simulator" | "watchsimulator" => {
                PLATFORM_WATCHOSSIMULATOR
            }
            "driverkit" => PLATFORM_DRIVERKIT,
            "xros" | "visionos" => PLATFORM_XROS,
            "xrossimulator" | "xros-simulator" | "xrsimulator" | "visionos-simulator"
            | "visionossimulator" => PLATFORM_XROSSIMULATOR,
            other => return Err(format!("Unknown Mach-O platform specifier: {other:?}")),
        };
        out.push(id);
    }
    Ok(if out.is_empty() { None } else { Some(out) })
}

fn parse_filetype_list(csv: &str) -> Result<Vec<u32>, String> {
    let mut out = Vec::new();
    for part in csv.split(',') {
        let p = part.trim().to_ascii_lowercase();
        if p.is_empty() {
            continue;
        }
        let ft = match p.as_str() {
            "object" | "mh_object" => MH_OBJECT,
            "execute" | "mh_execute" => MH_EXECUTE,
            "dylib" | "mh_dylib" => MH_DYLIB,
            "bundle" | "mh_bundle" => MH_BUNDLE,
            other => {
                return Err(format!(
                    "Unknown --filetype value {other:?} (expected execute, dylib, or bundle)"
                ))
            }
        };
        out.push(ft);
    }
    Ok(out)
}

fn cmd_synth_sdks(args: &[String]) -> i32 {
    let mut macos_sdk: Option<PathBuf> = None;
    let mut output_dir: Option<PathBuf> = None;
    let mut sdk_output: Option<PathBuf> = None;
    let mut platforms: Vec<String> = Vec::new();
    let mut ios_deploy = "16.0".to_string();
    let mut watchos_deploy = "10.0".to_string();
    let mut tvos_deploy = "17.0".to_string();
    let mut visionos_deploy = "2.0".to_string();
    let mut deploy_override: Option<String> = None;
    let mut runtime_swift_root: Option<PathBuf> = None;
    let mut flat_override: Option<bool> = None;
    let mut force = false;
    let mut threads: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next_val = |idx: &mut usize, flag: &str| -> Result<String, String> {
            if *idx + 1 >= args.len() {
                return Err(format!("Missing value for {flag}"));
            }
            *idx += 1;
            Ok(args[*idx].clone())
        };
        match a {
            "--macos-sdk" => match next_val(&mut i, a) {
                Ok(v) => macos_sdk = Some(PathBuf::from(v)),
                Err(e) => {
                    emit_json_error(&e);
                    return 2;
                }
            },
            "--output-dir" => match next_val(&mut i, a) {
                Ok(v) => output_dir = Some(PathBuf::from(v)),
                Err(e) => {
                    emit_json_error(&e);
                    return 2;
                }
            },
            "--sdk-output" => match next_val(&mut i, a) {
                Ok(v) => sdk_output = Some(PathBuf::from(v)),
                Err(e) => {
                    emit_json_error(&e);
                    return 2;
                }
            },
            "--platforms" | "--platform" => match next_val(&mut i, a) {
                Ok(v) => {
                    for p in v.split(',') {
                        let t = p.trim();
                        if !t.is_empty() {
                            platforms.push(t.to_string());
                        }
                    }
                }
                Err(e) => {
                    emit_json_error(&e);
                    return 2;
                }
            },
            "--ios-deploy" => match next_val(&mut i, a) {
                Ok(v) => ios_deploy = v,
                Err(e) => {
                    emit_json_error(&e);
                    return 2;
                }
            },
            "--watchos-deploy" => match next_val(&mut i, a) {
                Ok(v) => watchos_deploy = v,
                Err(e) => {
                    emit_json_error(&e);
                    return 2;
                }
            },
            "--tvos-deploy" => match next_val(&mut i, a) {
                Ok(v) => tvos_deploy = v,
                Err(e) => {
                    emit_json_error(&e);
                    return 2;
                }
            },
            "--visionos-deploy" => match next_val(&mut i, a) {
                Ok(v) => visionos_deploy = v,
                Err(e) => {
                    emit_json_error(&e);
                    return 2;
                }
            },
            "--deploy" => match next_val(&mut i, a) {
                Ok(v) => deploy_override = Some(v),
                Err(e) => {
                    emit_json_error(&e);
                    return 2;
                }
            },
            "--runtime-swift-root" => match next_val(&mut i, a) {
                Ok(v) => runtime_swift_root = Some(PathBuf::from(v)),
                Err(e) => {
                    emit_json_error(&e);
                    return 2;
                }
            },
            "--flat" => flat_override = Some(true),
            "--symlinks" => flat_override = Some(false),
            "--force" => force = true,
            "--threads" => match next_val(&mut i, a) {
                Ok(v) => threads = v.parse().ok(),
                Err(e) => {
                    emit_json_error(&e);
                    return 2;
                }
            },
            other => {
                emit_json_error(&format!("Unknown synth-sdks argument: {other}"));
                return 2;
            }
        }
        i += 1;
    }

    let Some(macos_sdk) = macos_sdk else {
        emit_json_error("synth-sdks requires --macos-sdk <path>");
        return 2;
    };
    configure_threads(threads);

    let cfg = SynthSdksConfig {
        macos_sdk,
        output_dir,
        sdk_output,
        platforms,
        ios_deploy,
        watchos_deploy,
        tvos_deploy,
        visionos_deploy,
        deploy_override,
        runtime_swift_root,
        flat_override,
        force,
    };
    match run_synth_sdks(&cfg) {
        Ok(report) => {
            println!("{}", serde_json::to_string(&report).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_driver(args: &[String], exe_dir: &Path) -> i32 {
    if args.is_empty() {
        emit_json_error("driver requires <stem> [--config <json>] -- <args...>");
        return 2;
    }
    let stem = args[0].clone();
    let mut explicit_config: Option<PathBuf> = None;
    let mut rest_idx = 1usize;
    while rest_idx < args.len() {
        match args[rest_idx].as_str() {
            "--" => {
                rest_idx += 1;
                break;
            }
            "--config" if rest_idx + 1 < args.len() => {
                explicit_config = Some(PathBuf::from(&args[rest_idx + 1]));
                rest_idx += 2;
            }
            _ => break,
        }
    }
    let user_args = &args[rest_idx..];
    let dir = explicit_config
        .as_deref()
        .and_then(|p| p.parent())
        .unwrap_or(exe_dir);
    match run_driver_invocation(&stem, dir, explicit_config.as_deref(), user_args) {
        Ok(code) => code,
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_macho_align(args: &[String]) -> i32 {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut check_only = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--path" if i + 1 < args.len() => {
                paths.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--check-only" => {
                check_only = true;
                i += 1;
            }
            other if other.starts_with('-') => {
                emit_json_error(&format!("Unknown macho-align option: {other}"));
                return 2;
            }
            pos => {
                paths.push(PathBuf::from(pos));
                i += 1;
            }
        }
    }
    if paths.is_empty() {
        emit_json_error("macho-align requires at least one <path>");
        return 2;
    }
    match run_macho_align(&paths, check_only) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_macho_verify(args: &[String]) -> i32 {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut expected_archs: Vec<String> = Vec::new();
    let mut expected_platforms: Option<Vec<u32>> = None;
    let mut allowed_filetypes: Vec<u32> = Vec::new();
    let mut require_codesign = true;
    let mut strict_codesign = false;
    let mut check_linkage = true;
    let mut check_nested = true;
    let mut bundle_root: Option<PathBuf> = None;
    let mut executable_dir: Option<PathBuf> = None;
    let mut entitlements_path: Option<PathBuf> = None;
    let mut require_authentic_ui = false;
    let mut ui_stack = "auto".to_string();
    let mut min_bytes: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--path" | "--macho" | "--app" if i + 1 < args.len() => {
                paths.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--arch" | "--arches" if i + 1 < args.len() => {
                for p in args[i + 1].split(',') {
                    let t = p.trim();
                    if !t.is_empty() {
                        expected_archs.push(t.to_string());
                    }
                }
                i += 2;
            }
            "--platform" if i + 1 < args.len() => match parse_platform_list(&args[i + 1]) {
                Ok(p) => {
                    expected_platforms = p;
                    i += 2;
                }
                Err(e) => {
                    emit_json_error(&e);
                    return 2;
                }
            },
            "--filetype" if i + 1 < args.len() => match parse_filetype_list(&args[i + 1]) {
                Ok(fts) => {
                    allowed_filetypes.extend(fts);
                    i += 2;
                }
                Err(e) => {
                    emit_json_error(&e);
                    return 2;
                }
            },
            "--require-codesign" => {
                require_codesign = true;
                i += 1;
            }
            "--no-require-codesign" => {
                require_codesign = false;
                i += 1;
            }
            "--strict-codesign" => {
                strict_codesign = true;
                i += 1;
            }
            "--check-linkage" => {
                check_linkage = true;
                i += 1;
            }
            "--no-check-linkage" => {
                check_linkage = false;
                i += 1;
            }
            "--check-nested" => {
                check_nested = true;
                i += 1;
            }
            "--no-check-nested" => {
                check_nested = false;
                i += 1;
            }
            "--bundle-root" if i + 1 < args.len() => {
                bundle_root = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--executable-dir" if i + 1 < args.len() => {
                executable_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--entitlements" | "--check-entitlements" if i + 1 < args.len() => {
                entitlements_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--require-authentic-ui" => {
                require_authentic_ui = true;
                i += 1;
            }
            "--ui-stack" if i + 1 < args.len() => {
                ui_stack = args[i + 1].clone();
                i += 2;
            }
            "--min-bytes" if i + 1 < args.len() => match args[i + 1].parse::<u64>() {
                Ok(n) => {
                    min_bytes = Some(n);
                    i += 2;
                }
                Err(_) => {
                    emit_json_error("Invalid --min-bytes value");
                    return 2;
                }
            },
            other if other.starts_with('-') => {
                emit_json_error(&format!("Unknown macho-verify option: {other}"));
                return 2;
            }
            pos => {
                paths.push(PathBuf::from(pos));
                i += 1;
            }
        }
    }

    if paths.is_empty() {
        emit_json_error("macho-verify requires at least one <path>");
        return 2;
    }

    let opts = MachoVerifyOptions {
        paths,
        expected_archs: if expected_archs.is_empty() {
            None
        } else {
            Some(expected_archs)
        },
        expected_platforms,
        allowed_filetypes: if allowed_filetypes.is_empty() {
            None
        } else {
            Some(allowed_filetypes)
        },
        require_codesign,
        strict_codesign,
        check_linkage,
        check_nested,
        bundle_root,
        executable_dir,
        entitlements_path,
        require_authentic_ui,
        ui_stack,
        min_bytes,
    };

    let rep = run_macho_verify(&opts);
    println!("{}", serde_json::to_string(&rep).unwrap());
    if rep.ok {
        0
    } else {
        if let Some(first) = rep.errors.first() {
            eprintln!("[macho-verify] FAILED: {first}");
        }
        1
    }
}

fn cmd_udzo_compress(args: &[String]) -> i32 {
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut volume_name = String::new();
    let mut level = 6u32;
    let mut deterministic = true;
    let mut threads: Option<usize> = None;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" | "-i" if i + 1 < args.len() => {
                input = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--output" | "-o" if i + 1 < args.len() => {
                output = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--volume-name" if i + 1 < args.len() => {
                volume_name = args[i + 1].clone();
                i += 2;
            }
            "--level" if i + 1 < args.len() => {
                level = args[i + 1].parse().unwrap_or(6);
                i += 2;
            }
            "--deterministic" => {
                deterministic = true;
                i += 1;
            }
            "--no-deterministic" => {
                deterministic = false;
                i += 1;
            }
            "--threads" if i + 1 < args.len() => {
                threads = args[i + 1].parse().ok();
                i += 2;
            }
            other if other.starts_with('-') => {
                emit_json_error(&format!("Unknown udzo-compress option: {other}"));
                return 2;
            }
            pos => {
                positional.push(pos.to_string());
                i += 1;
            }
        }
    }

    if input.is_none() && !positional.is_empty() {
        input = Some(PathBuf::from(&positional[0]));
    }
    if output.is_none() && positional.len() >= 2 {
        output = Some(PathBuf::from(&positional[1]));
    }
    let (Some(input), Some(output)) = (input, output) else {
        emit_json_error("udzo-compress requires --input <raw.img> --output <out.dmg>");
        return 2;
    };
    configure_threads(threads);

    match run_udzo_compress(&UdzoCompressConfig {
        input,
        output,
        volume_name,
        compression_level: level,
        deterministic,
    }) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_cache_gc(args: &[String]) -> i32 {
    let mut cache_dir: Option<PathBuf> = None;
    let mut max_size_bytes: u64 = 20 * 1024 * 1024 * 1024;
    let mut max_unused_secs: u64 = 7 * 86400;
    let mut dry_run = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cache-dir" if i + 1 < args.len() => {
                cache_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--max-size-gib" if i + 1 < args.len() => match args[i + 1].parse::<f64>() {
                Ok(v) if v >= 0.0 => {
                    max_size_bytes = (v * (1024.0 * 1024.0 * 1024.0)) as u64;
                    i += 2;
                }
                _ => {
                    emit_json_error("Invalid --max-size-gib value");
                    return 2;
                }
            },
            "--max-size-bytes" if i + 1 < args.len() => match args[i + 1].parse::<u64>() {
                Ok(v) => {
                    max_size_bytes = v;
                    i += 2;
                }
                Err(_) => {
                    emit_json_error("Invalid --max-size-bytes value");
                    return 2;
                }
            },
            "--max-unused-days" if i + 1 < args.len() => match args[i + 1].parse::<f64>() {
                Ok(v) if v >= 0.0 => {
                    max_unused_secs = (v * 86400.0) as u64;
                    i += 2;
                }
                _ => {
                    emit_json_error("Invalid --max-unused-days value");
                    return 2;
                }
            },
            "--max-unused-secs" if i + 1 < args.len() => match args[i + 1].parse::<u64>() {
                Ok(v) => {
                    max_unused_secs = v;
                    i += 2;
                }
                Err(_) => {
                    emit_json_error("Invalid --max-unused-secs value");
                    return 2;
                }
            },
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            other => {
                emit_json_error(&format!("Unknown cache-gc option: {other}"));
                return 2;
            }
        }
    }

    let Some(cache_dir) = cache_dir else {
        emit_json_error("cache-gc requires --cache-dir <dir>");
        return 2;
    };

    match run_cache_gc(&CacheGcConfig {
        cache_dir,
        max_size_bytes,
        max_unused_secs,
        dry_run,
    }) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_entitlements_sanitize(args: &[String]) -> i32 {
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut mode: Option<String> = None;
    let mut bundle_id = String::new();
    let mut team_id = String::new();
    let mut profile: Option<PathBuf> = None;
    let mut preserve_raw = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" | "-i" if i + 1 < args.len() => {
                input = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--output" | "-o" if i + 1 < args.len() => {
                output = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--mode" if i + 1 < args.len() => {
                mode = Some(args[i + 1].clone());
                i += 2;
            }
            "--bundle-id" if i + 1 < args.len() => {
                bundle_id = args[i + 1].clone();
                i += 2;
            }
            "--team-id" if i + 1 < args.len() => {
                team_id = args[i + 1].clone();
                i += 2;
            }
            "--profile" if i + 1 < args.len() => {
                profile = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--preserve-raw" => {
                preserve_raw = true;
                i += 1;
            }
            other => {
                emit_json_error(&format!("Unknown entitlements-sanitize option: {other}"));
                return 2;
            }
        }
    }

    let (Some(input), Some(output)) = (input, output) else {
        emit_json_error("entitlements-sanitize requires --input <plist> --output <plist>");
        return 2;
    };
    let effective_mode = mode.unwrap_or_else(|| {
        if profile.is_some() {
            "profile".to_string()
        } else {
            "adhoc".to_string()
        }
    });

    match run_entitlements_sanitize(&EntitlementsSanitizeConfig {
        input,
        output,
        mode: effective_mode,
        bundle_id,
        team_id,
        profile,
        preserve_raw,
    }) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_certs_inspect(args: &[String]) -> i32 {
    let mut p12: Option<PathBuf> = None;
    let mut password = String::new();
    let mut password_file: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--p12" if i + 1 < args.len() => {
                p12 = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--password" if i + 1 < args.len() => {
                password = args[i + 1].clone();
                i += 2;
            }
            "--password-file" if i + 1 < args.len() => {
                password_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other => {
                emit_json_error(&format!("Unknown certs-inspect option: {other}"));
                return 2;
            }
        }
    }

    let Some(p12) = p12 else {
        emit_json_error("certs-inspect requires --p12 <path>");
        return 2;
    };
    if let Some(pf) = password_file {
        match std::fs::read_to_string(&pf) {
            Ok(raw) => {
                password = raw.trim_end_matches(&['\r', '\n'][..]).to_string();
            }
            Err(e) => {
                emit_json_error(&format!("Failed reading --password-file {}: {e}", pf.display()));
                return 1;
            }
        }
    }

    match run_certs_inspect(&CertsInspectConfig { p12, password }) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_fetch_clt_range(args: &[String]) -> i32 {
    let mut url: Option<String> = None;
    let mut output: Option<PathBuf> = None;
    let mut sha256: Option<String> = None;
    let mut range_start: Option<u64> = None;
    let mut range_end: Option<u64> = None;
    let mut extract_prefixes: Vec<String> = Vec::new();
    let mut fallback_full = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--url" if i + 1 < args.len() => {
                url = Some(args[i + 1].clone());
                i += 2;
            }
            "--output" | "-o" if i + 1 < args.len() => {
                output = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--sha256" if i + 1 < args.len() => {
                sha256 = Some(args[i + 1].clone());
                i += 2;
            }
            "--range-start" if i + 1 < args.len() => match args[i + 1].parse::<u64>() {
                Ok(n) => {
                    range_start = Some(n);
                    i += 2;
                }
                Err(_) => {
                    emit_json_error("Invalid --range-start value");
                    return 2;
                }
            },
            "--range-end" if i + 1 < args.len() => match args[i + 1].parse::<u64>() {
                Ok(n) => {
                    range_end = Some(n);
                    i += 2;
                }
                Err(_) => {
                    emit_json_error("Invalid --range-end value");
                    return 2;
                }
            },
            "--extract-prefixes" if i + 1 < args.len() => {
                for p in args[i + 1].split(',') {
                    let t = p.trim();
                    if !t.is_empty() {
                        extract_prefixes.push(t.to_string());
                    }
                }
                i += 2;
            }
            "--fallback-full" => {
                fallback_full = true;
                i += 1;
            }
            other => {
                emit_json_error(&format!("Unknown fetch-clt-range option: {other}"));
                return 2;
            }
        }
    }

    let (Some(url), Some(output)) = (url, output) else {
        emit_json_error("fetch-clt-range requires --url <url> --output <path>");
        return 2;
    };

    match run_fetch_clt_range(&FetchRangeConfig {
        url,
        output,
        sha256,
        range_start,
        range_end,
        extract_prefixes,
        fallback_full,
    }) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_doctor(args: &[String]) -> i32 {
    let mut project_dir = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut github_annotations = false;
    let mut _json_flag = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--project-dir" if i + 1 < args.len() => {
                project_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--github-annotations" => {
                github_annotations = true;
                i += 1;
            }
            "--json" => {
                _json_flag = true;
                i += 1;
            }
            other => {
                emit_json_error(&format!("Unknown doctor option: {other}"));
                return 2;
            }
        }
    }

    match run_doctor(&DoctorConfig {
        project_dir,
        github_annotations,
    }) {
        Ok(rep) => {
            if github_annotations {
                for ann in &rep.annotations {
                    println!("{ann}");
                }
            }
            println!("{}", serde_json::to_string(&rep).unwrap());
            if rep.ok { 0 } else { 1 }
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_framework_symlinks(args: &[String]) -> i32 {
    let mut root: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" | "--input" if i + 1 < args.len() => {
                root = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other if other.starts_with('-') => {
                emit_json_error(&format!("Unknown framework-symlinks option: {other}"));
                return 2;
            }
            pos => {
                if root.is_none() {
                    root = Some(PathBuf::from(pos));
                }
                i += 1;
            }
        }
    }
    let Some(root) = root else {
        emit_json_error("framework-symlinks requires --root <app_dir>");
        return 2;
    };
    match scan_framework_symlinks(&root) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_zip_pack(args: &[String]) -> i32 {
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut prefix: Option<String> = None;
    let mut restore_framework_symlinks = false;
    let mut deterministic = true;
    let mut level = 6u32;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" | "-i" if i + 1 < args.len() => {
                input = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--output" | "-o" if i + 1 < args.len() => {
                output = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--prefix" if i + 1 < args.len() => {
                prefix = Some(args[i + 1].clone());
                i += 2;
            }
            "--restore-framework-symlinks" => {
                restore_framework_symlinks = true;
                i += 1;
            }
            "--deterministic" => {
                deterministic = true;
                i += 1;
            }
            "--no-deterministic" => {
                deterministic = false;
                i += 1;
            }
            "--level" if i + 1 < args.len() => match args[i + 1].parse::<u32>() {
                Ok(n) if n <= 9 => {
                    level = n;
                    i += 2;
                }
                _ => {
                    emit_json_error("Invalid --level value (expected 0..=9)");
                    return 2;
                }
            },
            other => {
                emit_json_error(&format!("Unknown zip-pack option: {other}"));
                return 2;
            }
        }
    }

    let (Some(input), Some(output)) = (input, output) else {
        emit_json_error("zip-pack requires --input <app_dir> --output <zip_path>");
        return 2;
    };

    match run_zip_pack(&ZipPackConfig {
        input,
        output,
        prefix,
        restore_framework_symlinks,
        deterministic,
        compression_level: level,
    }) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_codesign_adhoc(args: &[String]) -> i32 {
    let mut target_path: Option<PathBuf> = None;
    let mut identifier: Option<String> = None;
    let mut entitlements_xml_file: Option<PathBuf> = None;
    let mut extension_entitlements = std::collections::BTreeMap::new();
    let mut hardened_runtime = false;
    let mut deep = false;
    let mut p12_file: Option<PathBuf> = None;
    let mut p12_password_file: Option<PathBuf> = None;
    let mut p12_password: Option<String> = None;
    let mut cert_sha1: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--identifier" if i + 1 < args.len() => {
                identifier = Some(args[i + 1].clone());
                i += 2;
            }
            "--entitlements-xml-file" | "--entitlements" if i + 1 < args.len() => {
                entitlements_xml_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--ext-entitlements" if i + 1 < args.len() => {
                let raw = &args[i + 1];
                let Some((k, v)) = raw.split_once('=') else {
                    emit_json_error("--ext-entitlements expects <ext_name_or_stem>=<xml_path>");
                    return 2;
                };
                extension_entitlements.insert(k.trim().to_string(), PathBuf::from(v.trim()));
                i += 2;
            }
            "--hardened-runtime" => {
                hardened_runtime = true;
                i += 1;
            }
            "--deep" => {
                deep = true;
                i += 1;
            }
            "--p12-file" if i + 1 < args.len() => {
                p12_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--p12-password-file" if i + 1 < args.len() => {
                p12_password_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--p12-password" if i + 1 < args.len() => {
                p12_password = Some(args[i + 1].clone());
                i += 2;
            }
            "--cert-sha1" if i + 1 < args.len() => {
                cert_sha1 = Some(args[i + 1].clone());
                i += 2;
            }
            "--target" if i + 1 < args.len() => {
                target_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            s if !s.starts_with('-') && target_path.is_none() => {
                target_path = Some(PathBuf::from(s));
                i += 1;
            }
            other => {
                emit_json_error(&format!("Unknown codesign option: {other}"));
                return 2;
            }
        }
    }

    let Some(target_path) = target_path else {
        emit_json_error(
            "codesign requires <target_path> [--identifier <id>] [--entitlements-xml-file <path>] [--hardened-runtime] [--deep] [--p12-file <path>]",
        );
        return 2;
    };

    configure_threads(None);
    match run_codesign_adhoc(&CodesignAdhocConfig {
        target_path,
        identifier,
        entitlements_xml_file,
        extension_entitlements,
        hardened_runtime,
        deep,
        p12_file,
        p12_password_file,
        p12_password,
        cert_sha1,
    }) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            if let Some(msg) = e.strip_prefix(PKCS12_FALLBACK_PREFIX) {
                let clean = msg.trim();
                let payload = json!({
                    "ok": false,
                    "fallback": "rcodesign",
                    "error": clean,
                });
                println!("{payload}");
                eprintln!("[apple-cross-core] {clean}");
                1
            } else {
                emit_json_error(&e);
                1
            }
        }
    }
}

fn cmd_asc_jwt(args: &[String]) -> i32 {
    let mut key_id = String::new();
    let mut issuer_id = String::new();
    let mut private_key_file: Option<PathBuf> = None;
    let mut private_key_base64: Option<String> = None;
    let mut audience = DEFAULT_ASC_AUDIENCE.to_string();
    let mut ttl_secs = DEFAULT_ASC_TTL_SECS;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--key-id" if i + 1 < args.len() => {
                key_id = args[i + 1].clone();
                i += 2;
            }
            "--issuer-id" if i + 1 < args.len() => {
                issuer_id = args[i + 1].clone();
                i += 2;
            }
            "--private-key-file" if i + 1 < args.len() => {
                private_key_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--private-key-base64" if i + 1 < args.len() => {
                private_key_base64 = Some(args[i + 1].clone());
                i += 2;
            }
            "--audience" if i + 1 < args.len() => {
                audience = args[i + 1].clone();
                i += 2;
            }
            "--ttl" if i + 1 < args.len() => match args[i + 1].parse::<u64>() {
                Ok(n) if n > 0 => {
                    ttl_secs = n;
                    i += 2;
                }
                _ => {
                    emit_json_error("Invalid --ttl value (expected positive integer seconds)");
                    return 2;
                }
            },
            other => {
                emit_json_error(&format!("Unknown asc-jwt option: {other}"));
                return 2;
            }
        }
    }

    if key_id.trim().is_empty() || issuer_id.trim().is_empty() {
        emit_json_error(
            "asc-jwt requires --key-id <KID> --issuer-id <ISS> (--private-key-file <p8> | --private-key-base64 <b64>)",
        );
        return 2;
    }

    match run_asc_jwt(&AscJwtConfig {
        key_id,
        issuer_id,
        private_key_file,
        private_key_base64,
        audience,
        ttl_secs,
    }) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}


fn read_json_input_arg(spec_arg: &str) -> Result<String, String> {
    if spec_arg == "-" {
        use std::io::Read as _;
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| format!("Failed reading JSON from stdin: {e}"))?;
        Ok(s)
    } else {
        std::fs::read_to_string(spec_arg)
            .map_err(|e| format!("Failed reading JSON spec {spec_arg}: {e}"))
    }
}

fn cmd_plan_pch(args: &[String]) -> i32 {
    let mut spec_arg: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--compile-db" | "--spec" if i + 1 < args.len() => {
                spec_arg = Some(args[i + 1].clone());
                i += 2;
            }
            other => {
                emit_json_error(&format!("Unknown plan-pch option: {other}"));
                return 2;
            }
        }
    }
    let Some(spec_arg) = spec_arg else {
        emit_json_error("plan-pch requires --spec <json_path | ->");
        return 2;
    };
    let raw = match read_json_input_arg(&spec_arg) {
        Ok(s) => s,
        Err(e) => {
            emit_json_error(&e);
            return 2;
        }
    };
    let cfg: PlanPchConfig = match serde_json::from_str(&raw) {
        Ok(c) => c,
        Err(e) => {
            emit_json_error(&format!("Invalid plan-pch JSON: {e}"));
            return 2;
        }
    };
    match run_plan_pch(&cfg) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_dmg_pack(args: &[String]) -> i32 {
    let mut app_bundle: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut volume_name = String::new();
    let mut level = 6u32;
    let mut include_apps = true;
    let mut restore_fw = true;
    let mut deterministic = true;
    let mut extra_symlinks: Vec<VirtualSymlinkSpec> = Vec::new();
    let mut threads: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--app-bundle" | "--input" if i + 1 < args.len() => {
                app_bundle = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--output" if i + 1 < args.len() => {
                output = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--volume-name" if i + 1 < args.len() => {
                volume_name = args[i + 1].clone();
                i += 2;
            }
            "--level" if i + 1 < args.len() => {
                level = args[i + 1].parse().unwrap_or(6);
                i += 2;
            }
            "--threads" if i + 1 < args.len() => {
                threads = args[i + 1].parse().ok();
                i += 2;
            }
            "--extra-symlink" if i + 1 < args.len() => {
                let raw = &args[i + 1];
                let Some((rel, tgt)) = raw.split_once('=') else {
                    emit_json_error("--extra-symlink expects <rel_path>=<target>");
                    return 2;
                };
                extra_symlinks.push(VirtualSymlinkSpec {
                    rel_path: rel.to_string(),
                    target: tgt.to_string(),
                });
                i += 2;
            }
            "--no-applications-symlink" => {
                include_apps = false;
                i += 1;
            }
            "--no-restore-framework-symlinks" => {
                restore_fw = false;
                i += 1;
            }
            "--no-deterministic" => {
                deterministic = false;
                i += 1;
            }
            "--deterministic" => {
                deterministic = true;
                i += 1;
            }
            other => {
                emit_json_error(&format!("Unknown dmg-pack option: {other}"));
                return 2;
            }
        }
    }

    let (Some(app_bundle), Some(output)) = (app_bundle, output) else {
        emit_json_error("dmg-pack requires --app-bundle <App.app> --output <Out.dmg>");
        return 2;
    };
    configure_threads(threads);
    match run_dmg_pack(&DmgPackConfig {
        app_bundle,
        output,
        volume_name,
        compression_level: level,
        include_applications_symlink: include_apps,
        restore_framework_symlinks: restore_fw,
        extra_symlinks,
        deterministic,
    }) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_bundle_pipeline(args: &[String]) -> i32 {
    let mut spec_arg: Option<String> = None;
    let mut threads: Option<usize> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--spec" if i + 1 < args.len() => {
                spec_arg = Some(args[i + 1].clone());
                i += 2;
            }
            "--threads" if i + 1 < args.len() => {
                threads = args[i + 1].parse().ok();
                i += 2;
            }
            other => {
                emit_json_error(&format!("Unknown bundle-pipeline option: {other}"));
                return 2;
            }
        }
    }
    let Some(spec_arg) = spec_arg else {
        emit_json_error("bundle-pipeline requires --spec <json_path | ->");
        return 2;
    };
    let raw = match read_json_input_arg(&spec_arg) {
        Ok(s) => s,
        Err(e) => {
            emit_json_error(&e);
            return 2;
        }
    };
    let spec: BundlePipelineSpec = match serde_json::from_str(&raw) {
        Ok(s) => s,
        Err(e) => {
            emit_json_error(&format!("Invalid bundle-pipeline JSON: {e}"));
            return 2;
        }
    };
    configure_threads(threads);
    match run_bundle_pipeline(&spec) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_gpu_probe(args: &[String]) -> i32 {
    let mut backend = "auto".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--gpu-backend" | "--backend" if i + 1 < args.len() => {
                backend = args[i + 1].clone();
                i += 2;
            }
            other => {
                emit_json_error(&format!("Unknown gpu-probe option: {other}"));
                return 2;
            }
        }
    }
    let pref = match GpuBackendPref::parse_str(&backend) {
        Ok(p) => p,
        Err(e) => {
            emit_json_error(&e);
            return 2;
        }
    };
    let rep = GpuEngine::global().probe_report(pref);
    println!("{}", serde_json::to_string(&rep).unwrap());
    0
}

fn cmd_gpu_bench(args: &[String]) -> i32 {
    let mut backend = "auto".to_string();
    let mut tu_count: usize = 64;
    let mut macho_mb: usize = 16;
    let mut threads: Option<usize> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--gpu-backend" | "--backend" if i + 1 < args.len() => {
                backend = args[i + 1].clone();
                i += 2;
            }
            "--tu-count" if i + 1 < args.len() => {
                tu_count = args[i + 1].parse().unwrap_or(64);
                i += 2;
            }
            "--macho-mb" if i + 1 < args.len() => {
                macho_mb = args[i + 1].parse().unwrap_or(16);
                i += 2;
            }
            "--threads" if i + 1 < args.len() => {
                threads = args[i + 1].parse().ok();
                i += 2;
            }
            other => {
                emit_json_error(&format!("Unknown gpu-bench option: {other}"));
                return 2;
            }
        }
    }
    configure_threads(threads);
    match run_gpu_bench(&backend, tu_count, macho_mb) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_gpu_compile(args: &[String]) -> i32 {
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut platform = "macos".to_string();
    let mut deploy = "15.0".to_string();
    let mut backend = "auto".to_string();
    let mut target_arch = "arm64".to_string();
    let mut include_dirs: Vec<PathBuf> = Vec::new();
    let mut defines: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--input" | "-c" if i + 1 < args.len() => {
                input = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--output" | "-o" if i + 1 < args.len() => {
                output = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--platform" if i + 1 < args.len() => {
                platform = args[i + 1].clone();
                i += 2;
            }
            "--deployment-target" if i + 1 < args.len() => {
                deploy = args[i + 1].clone();
                i += 2;
            }
            "--gpu-backend" | "--backend" if i + 1 < args.len() => {
                backend = args[i + 1].clone();
                i += 2;
            }
            "--arch" | "--target-arch" if i + 1 < args.len() => {
                target_arch = args[i + 1].clone();
                i += 2;
            }
            "-I" if i + 1 < args.len() => {
                include_dirs.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-D" if i + 1 < args.len() => {
                defines.push(args[i + 1].clone());
                i += 2;
            }
            _ if a.starts_with("-I") && a.len() > 2 => {
                include_dirs.push(PathBuf::from(&a[2..]));
                i += 1;
            }
            _ if a.starts_with("-D") && a.len() > 2 => {
                defines.push(a[2..].to_string());
                i += 1;
            }
            "--daemon" => {
                i += 1;
            }
            other => {
                emit_json_error(&format!("Unknown gpu-compile option: {other}"));
                return 2;
            }
        }
    }
    let (Some(input), Some(output)) = (input, output) else {
        emit_json_error("gpu-compile requires --input <file.c|file.m> --output <out.o>");
        return 2;
    };
    let gcfg = GpuCompileConfig {
        input,
        output,
        platform,
        deployment_target: deploy,
        include_dirs,
        defines,
        gpu_backend: backend,
    };
    let use_d = args.iter().any(|x| x == "--daemon")
        || std::env::var("APPLE_CROSS_GPU_DAEMON")
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
            .unwrap_or(false);
    if use_d && (target_arch == "arm64" || target_arch == "aarch64") {
        if let Ok(pj) = serde_json::to_string(&gcfg) {
            if let Some(dr) = gpu_daemon::try_forward_to_daemon("gpu-compile", &pj) {
                if dr.ok {
                    println!("{}", dr.result_json);
                    return 0;
                }
            }
        }
    }
    match apple_cross_core::gpu_cc::run_gpu_compile_for_arch(&gcfg, &target_arch) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_gpu_swift_scan(args: &[String]) -> i32 {
    let mut inputs: Vec<PathBuf> = Vec::new();
    let mut backend = "auto".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" | "--inputs" if i + 1 < args.len() => {
                for part in args[i + 1].split(',') {
                    let t = part.trim();
                    if !t.is_empty() {
                        inputs.push(PathBuf::from(t));
                    }
                }
                i += 2;
            }
            "--gpu-backend" | "--backend" if i + 1 < args.len() => {
                backend = args[i + 1].clone();
                i += 2;
            }
            other if !other.starts_with('-') => {
                inputs.push(PathBuf::from(other));
                i += 1;
            }
            other => {
                emit_json_error(&format!("Unknown gpu-swift-scan option: {other}"));
                return 2;
            }
        }
    }
    if inputs.is_empty() {
        emit_json_error("gpu-swift-scan requires at least one --input <dir_or_swift_file>");
        return 2;
    }
    match run_gpu_swift_scan(&inputs, &backend) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_gpu_hybrid_compile(args: &[String]) -> i32 {
    let mut spec_arg: Option<String> = None;
    let mut cc_arg: Option<String> = None;
    let mut work_dir_override: Option<PathBuf> = None;
    let mut platform_override: Option<String> = None;
    let mut deploy_override: Option<String> = None;
    let mut gpu_backend = "auto".to_string();
    let mut clang_override: Option<String> = None;
    let mut clangxx_override: Option<String> = None;
    let mut threads: Option<usize> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--spec" if i + 1 < args.len() => {
                spec_arg = Some(args[i + 1].clone());
                i += 2;
            }
            "--compile-commands" | "--compdb" if i + 1 < args.len() => {
                cc_arg = Some(args[i + 1].clone());
                i += 2;
            }
            "--work-dir" if i + 1 < args.len() => {
                work_dir_override = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--platform" if i + 1 < args.len() => {
                platform_override = Some(args[i + 1].clone());
                i += 2;
            }
            "--deployment-target" if i + 1 < args.len() => {
                deploy_override = Some(args[i + 1].clone());
                i += 2;
            }
            "--gpu-backend" | "--backend" if i + 1 < args.len() => {
                gpu_backend = args[i + 1].clone();
                i += 2;
            }
            "--clang" if i + 1 < args.len() => {
                clang_override = Some(args[i + 1].clone());
                i += 2;
            }
            "--clangxx" if i + 1 < args.len() => {
                clangxx_override = Some(args[i + 1].clone());
                i += 2;
            }
            "--threads" if i + 1 < args.len() => {
                threads = args[i + 1].parse().ok();
                i += 2;
            }
            other => {
                emit_json_error(&format!("Unknown gpu-hybrid-compile option: {other}"));
                return 2;
            }
        }
    }
    let cfg: GpuHybridCompileConfig = if let Some(cc_path) = cc_arg {
        let raw = match read_json_input_arg(&cc_path) {
            Ok(s) => s,
            Err(e) => {
                emit_json_error(&e);
                return 2;
            }
        };
        match load_hybrid_config_from_compile_commands(
            &raw,
            work_dir_override,
            platform_override,
            deploy_override,
            gpu_backend,
            clang_override,
            clangxx_override,
        ) {
            Ok(c) => c,
            Err(e) => {
                emit_json_error(&e);
                return 2;
            }
        }
    } else if let Some(spec_arg) = spec_arg {
        let raw = match read_json_input_arg(&spec_arg) {
            Ok(s) => s,
            Err(e) => {
                emit_json_error(&e);
                return 2;
            }
        };
        match serde_json::from_str(&raw) {
            Ok(c) => c,
            Err(e) => {
                emit_json_error(&format!("Invalid gpu-hybrid-compile JSON: {e}"));
                return 2;
            }
        }
    } else {
        emit_json_error(
            "gpu-hybrid-compile requires --spec <json_path | -> or --compile-commands <compile_commands.json>",
        );
        return 2;
    };
    configure_threads(threads);
    match run_gpu_hybrid_compile(&cfg) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

#[cfg(any(not(windows), test))]
fn normalize_posix_exit_byte(code: i32) -> u8 {
    if code == 0 {
        0
    } else {
        let low = (code & 0xFF) as u8;
        if low == 0 {
            1
        } else {
            low
        }
    }
}

fn exit_with_code(code: i32) -> ExitCode {
    if code == 0 {
        return ExitCode::SUCCESS;
    }
    #[cfg(windows)]
    {
        std::process::exit(code);
    }
    #[cfg(not(windows))]
    {
        ExitCode::from(normalize_posix_exit_byte(code))
    }
}

fn is_core_cli_stem(stem: &str) -> bool {
    let lower = stem.to_ascii_lowercase();
    if lower == "apple-cross-core" || lower == "apple_cross_core" {
        return true;
    }
    if let Some(suffix) = lower
        .strip_prefix("apple-cross-core-")
        .or_else(|| lower.strip_prefix("apple_cross_core_"))
    {
        let is_driver_alias = suffix.ends_with("clang")
            || suffix.ends_with("clang++")
            || suffix.ends_with("swiftc")
            || suffix.ends_with("ld64")
            || suffix.ends_with("ld64.lld");
        return !suffix.is_empty() && !is_driver_alias;
    }
    false
}


fn cmd_gpu_mega_compile(args: &[String]) -> i32 {
    let mut spec_path: Option<PathBuf> = None;
    let mut threads: Option<usize> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--spec" | "--spec-json" => {
                i += 1;
                spec_path = args.get(i).map(PathBuf::from);
            }
            "--allow-partial" => {}
            "--threads" => {
                i += 1;
                threads = args.get(i).and_then(|s| s.parse::<usize>().ok());
            }
            "--daemon" => {}
            other => {
                emit_json_error(&format!("Unknown gpu-mega-compile option: {other}"));
                return 2;
            }
        }
        i += 1;
    }
    let Some(sp) = spec_path else {
        emit_json_error("gpu-mega-compile requires --spec <spec.json>");
        return 2;
    };
    configure_threads(threads);
    let raw = match std::fs::read_to_string(&sp) {
        Ok(s) => s,
        Err(e) => {
            emit_json_error(&format!("Failed reading {}: {e}", sp.display()));
            return 1;
        }
    };
    let spec: GpuMegaCompileConfig = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            emit_json_error(&format!("Invalid gpu-mega-compile JSON spec: {e}"));
            return 1;
        }
    };
    let daemon_enabled = args.iter().any(|a| a == "--daemon")
        || std::env::var("APPLE_CROSS_GPU_DAEMON")
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
            .unwrap_or(false);
    if daemon_enabled {
        if let Some(dresp) = gpu_daemon::try_forward_to_daemon("gpu-mega-compile", &raw) {
            if dresp.ok {
                println!("{}", dresp.result_json);
                return 0;
            }
        }
    }
    match run_gpu_mega_compile(&spec) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}


#[derive(serde::Deserialize)]
struct WholeProjectUnitSpec {
    input: PathBuf,
    #[serde(default)]
    lang: String,
    #[serde(default)]
    include_dirs: Vec<PathBuf>,
    #[serde(default)]
    defines: Vec<String>,
    #[serde(default)]
    cflags: Vec<String>,
}

#[derive(serde::Deserialize)]
struct WholeProjectBuildSpec {
    project_name: String,
    #[serde(default = "default_wp_platform")]
    platform: String,
    #[serde(default = "default_wp_minos")]
    deployment_target: String,
    sdk_root: PathBuf,
    #[serde(default = "default_wp_clang")]
    clang_bin: String,
    #[serde(default = "default_wp_lld")]
    lld_bin: String,
    #[serde(default)]
    link_flags: Vec<String>,
    #[serde(default)]
    bundle_resources_dir: Option<PathBuf>,
    output_dir: PathBuf,
    #[serde(default = "default_wp_backend")]
    gpu_backend: String,
    #[serde(default)]
    direct_link: bool,
    units: Vec<WholeProjectUnitSpec>,
}

fn default_wp_platform() -> String {
    "macos".to_string()
}
fn default_wp_minos() -> String {
    "14.0".to_string()
}
fn default_wp_clang() -> String {
    "clang".to_string()
}
fn default_wp_lld() -> String {
    "ld64.lld".to_string()
}
fn default_wp_backend() -> String {
    "auto".to_string()
}

#[derive(serde::Serialize)]
struct WholeProjectModeTiming {
    mode: String,
    gpu_backend_used: String,
    direct_link_used: bool,
    zero_obj_disk_writes: bool,
    zero_lld_subprocess: bool,
    total_tus: usize,
    gpu_c99_tus_succeeded: usize,
    clang_pch_clusters: usize,
    clang_tus_compiled: usize,
    prelinked_objects_merged: usize,
    prelinked_relocs_remapped: usize,
    compile_ms: f64,
    prelink_ms: f64,
    lld_link_ms: f64,
    codesign_ms: f64,
    dmg_pack_ms: f64,
    total_wall_ms: f64,
    binary_bytes: u64,
    dmg_bytes: u64,
}

fn has_warm_fmodules_pcm_cache(units: &[WholeProjectUnitSpec], indices: &[usize]) -> bool {
    for &idx in indices {
        let cflags = &units[idx].cflags;
        let uses_modules = cflags.iter().any(|f| f == "-fmodules");
        if !uses_modules {
            continue;
        }
        let mut k = 0usize;
        while k < cflags.len() {
            let f = cflags[k].as_str();
            let cache_dir_opt = if let Some(rest) = f.strip_prefix("-fmodules-cache-path=") {
                Some(PathBuf::from(rest))
            } else if f == "-fmodules-cache-path" && k + 1 < cflags.len() {
                k += 1;
                Some(PathBuf::from(&cflags[k]))
            } else {
                None
            };
            if let Some(cdir) = cache_dir_opt {
                if dir_contains_pcm_recursive(&cdir, 0) {
                    return true;
                }
            }
            k += 1;
        }
    }
    false
}

fn dir_contains_pcm_recursive(dir: &Path, depth: usize) -> bool {
    if depth > 3 || !dir.is_dir() {
        return false;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return false;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("pcm") {
            return true;
        }
        if p.is_dir() && dir_contains_pcm_recursive(&p, depth + 1) {
            return true;
        }
    }
    false
}

fn extract_link_libs_from_flags(flags: &[String]) -> Vec<String> {
    let mut libs = Vec::new();
    let mut i = 0usize;
    while i < flags.len() {
        let f = flags[i].as_str();
        if f == "-framework" && i + 1 < flags.len() {
            libs.push(format!("framework:{}", flags[i + 1]));
            i += 2;
            continue;
        }
        if let Some(rest) = f.strip_prefix("-l") {
            if !rest.is_empty() {
                libs.push(rest.to_string());
            } else if i + 1 < flags.len() {
                libs.push(flags[i + 1].clone());
                i += 1;
            }
        }
        i += 1;
    }
    libs
}

fn run_whole_project_once(
    spec: &WholeProjectBuildSpec,
    gpu_on: bool,
) -> Result<WholeProjectModeTiming, String> {
    use core_archive::dmg_pack::{run_dmg_pack, DmgPackConfig};
    use core_macho::gpu_linker::{run_gpu_prelink, GpuPrelinkConfig};
    use core_macho::gpu_runtime::{GpuBackendPref, GpuEngine};
    use core_sdk::auto_pch::{run_plan_pch, CompileUnitSpec, PlanPchConfig};
    use core_sdk::gpu_cc::{run_gpu_mega_compile, GpuMegaCompileConfig, MegaBatchTuSpec};

    let mode_tag = if gpu_on { "gpu_on" } else { "gpu_off" };
    let work_dir = spec.output_dir.join(mode_tag);
    let obj_dir = work_dir.join("objs");
    let app_dir = work_dir.join(format!("{}.app", spec.project_name));
    let macos_dir = app_dir.join("Contents/MacOS");
    let res_dir = app_dir.join("Contents/Resources");
    let _ = std::fs::remove_dir_all(&work_dir);
    std::fs::create_dir_all(&obj_dir).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&macos_dir).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&res_dir).map_err(|e| e.to_string())?;

    if let Some(src_res) = &spec.bundle_resources_dir {
        if src_res.exists() {
            for ent in std::fs::read_dir(src_res).map_err(|e| e.to_string())? {
                let ent = ent.map_err(|e| e.to_string())?;
                if ent.path().is_file() {
                    let _ = std::fs::copy(ent.path(), res_dir.join(ent.file_name()));
                }
            }
        }
    }

    let pref = if gpu_on {
        GpuBackendPref::parse_str(&spec.gpu_backend)?
    } else {
        GpuBackendPref::Cpu
    };
    if gpu_on {
        let _ = GpuEngine::global().select_backend_tag(pref);
    }

    let t_wall = std::time::Instant::now();
    let t_comp = std::time::Instant::now();
    let target_triple = format!("arm64-apple-macosx{}", spec.deployment_target);

    let all_objs: Vec<PathBuf> = (0..spec.units.len())
        .map(|idx| obj_dir.join(format!("tu_{idx}.o")))
        .collect();

    let mut gpu_c99_ok = 0usize;
    let mut clang_indices: Vec<usize> = Vec::new();
    let mut backend_used = if gpu_on {
        GpuEngine::global().select_backend_tag(pref).to_string()
    } else {
        "disabled (clang+lld)".to_string()
    };

    let want_direct_link = gpu_on
        && (spec.direct_link
            || std::env::var("APPLE_CROSS_DIRECT_LINK")
                .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
                .unwrap_or(false));
    let mut in_mem_c99_objs: Vec<(String, Vec<u8>)> = Vec::new();
    let mut zero_obj_disk_writes = false;

    if gpu_on {
        let mut mega_specs = Vec::new();
        let mut mega_map = Vec::new();
        for (idx, u) in spec.units.iter().enumerate() {
            let is_c = u.lang == "c"
                || (u.lang.is_empty()
                    && u.input.extension().and_then(|s| s.to_str()) == Some("c"));
            let has_arc_or_mod = u
                .cflags
                .iter()
                .any(|f| f.contains("-fobjc-arc") || f.contains("-fmodules"));
            if is_c && !has_arc_or_mod {
                mega_map.push(idx);
                mega_specs.push(MegaBatchTuSpec {
                    input: u.input.clone(),
                    output: all_objs[idx].clone(),
                    include_dirs: u.include_dirs.clone(),
                    defines: u.defines.clone(),
                });
            } else {
                clang_indices.push(idx);
            }
        }
        if want_direct_link && clang_indices.is_empty() && !mega_specs.is_empty() {
            // In-Memory Fast Path: ZERO `.o` disk writes! Keep all `MH_OBJECT` buffers purely in RAM!
            let raw_srcs: Vec<Result<String, String>> = mega_specs
                .iter()
                .map(|ms| {
                    std::fs::read_to_string(&ms.input)
                        .map_err(|e| format!("Failed reading {}: {e}", ms.input.display()))
                })
                .collect();
            if let Ok(plain_srcs) = raw_srcs.into_iter().collect::<Result<Vec<String>, _>>() {
                let mem_tus: Vec<core_sdk::gpu_cc::InMemoryMegaTu<'_>> = mega_specs
                    .iter()
                    .enumerate()
                    .map(|(k, ms)| core_sdk::gpu_cc::InMemoryMegaTu {
                        raw_src: &plain_srcs[k],
                        src_dir: ms.input.parent(),
                        include_dirs: &ms.include_dirs,
                        defines: &ms.defines,
                    })
                    .collect();
                let mem_out = core_sdk::gpu_cc::compile_c_objc_mega_batch_in_memory(
                    &mem_tus,
                    &spec.platform,
                    &spec.deployment_target,
                    pref,
                );
                backend_used = mem_out.backend_used;
                let mut failed_local = Vec::new();
                for (local_i, res) in mem_out.objects.into_iter().enumerate() {
                    let orig_idx = mega_map[local_i];
                    match res {
                        Ok((bytes, _rep)) => {
                            in_mem_c99_objs.push((format!("tu_{orig_idx}.o"), bytes));
                        }
                        Err(_) => {
                            failed_local.push(orig_idx);
                        }
                    }
                }
                gpu_c99_ok = in_mem_c99_objs.len();
                if failed_local.is_empty() {
                    zero_obj_disk_writes = true;
                } else {
                    // Partial Fail-Open: flush succeeded `.o` buffers to disk and let Clang compile the rest!
                    for (lbl, bytes) in in_mem_c99_objs.drain(..) {
                        let _ = std::fs::write(obj_dir.join(lbl), bytes);
                    }
                    clang_indices.extend(failed_local);
                }
            }
        } else if !mega_specs.is_empty() {
            let mcfg = GpuMegaCompileConfig {
                platform: spec.platform.clone(),
                deployment_target: spec.deployment_target.clone(),
                gpu_backend: spec.gpu_backend.clone(),
                tus: mega_specs,
            };
            let daemon_on = std::env::var("APPLE_CROSS_GPU_DAEMON")
                .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
                .unwrap_or(false);
            let mrep = if daemon_on {
                if let Some(dr) = serde_json::to_string(&mcfg)
                    .ok()
                    .and_then(|s| gpu_daemon::try_forward_to_daemon("gpu-mega-compile", &s))
                    .filter(|r| r.ok)
                    .and_then(|r| serde_json::from_str::<core_sdk::gpu_cc::GpuMegaCompileReport>(&r.result_json).ok())
                {
                    dr
                } else {
                    run_gpu_mega_compile(&mcfg)?
                }
            } else {
                run_gpu_mega_compile(&mcfg)?
            };
            backend_used = mrep.backend_used;
            gpu_c99_ok = mrep.succeeded_tus;
            let failed_set: std::collections::HashSet<usize> =
                mrep.failed_tus.iter().map(|(i, _)| *i).collect();
            for (local_i, &orig_idx) in mega_map.iter().enumerate() {
                if failed_set.contains(&local_i) || !all_objs[orig_idx].exists() {
                    clang_indices.push(orig_idx);
                }
            }
        }
    } else {
        clang_indices.extend(0..spec.units.len());
    }

    let mut pch_clusters = 0usize;
    let mut pch_path_per_idx: std::collections::HashMap<usize, PathBuf> =
        std::collections::HashMap::new();
    // Warm-Module Fast Path: Auto-bypass redundant `.pch` generation when `-fmodules` already has warm `.pcm` cache!
    if gpu_on
        && clang_indices.len() >= 3
        && !has_warm_fmodules_pcm_cache(&spec.units, &clang_indices)
    {
        let mut plan_units = Vec::new();
        for (u_pos, &idx) in clang_indices.iter().enumerate() {
            let u = &spec.units[idx];
            let mut args = vec![
                "-target".to_string(),
                target_triple.clone(),
                "-isysroot".to_string(),
                spec.sdk_root.to_string_lossy().into_owned(),
                "-O2".to_string(),
            ];
            for idir in &u.include_dirs {
                args.push("-I".to_string());
                args.push(idir.to_string_lossy().into_owned());
            }
            for d in &u.defines {
                args.push(format!("-D{d}"));
            }
            args.extend(u.cflags.clone());
            args.push("-c".to_string());
            args.push(u.input.to_string_lossy().into_owned());
            plan_units.push(CompileUnitSpec {
                id: u_pos.to_string(),
                source: u.input.clone(),
                compiler: spec.clang_bin.clone(),
                args,
            });
        }
        if let Ok(plan) = run_plan_pch(&PlanPchConfig {
            units: plan_units,
            output_dir: work_dir.join("pch"),
            min_tu_count: 3,
            max_clusters: 4,
        }) {
            for cl in &plan.clusters {
                let mut cmd = std::process::Command::new(&spec.clang_bin);
                cmd.args(&cl.pch_compile_args);
                if let Ok(st) = cmd.status() {
                    if st.success() && std::path::Path::new(&cl.pch_path).exists() {
                        pch_clusters += 1;
                        for uid_str in &cl.unit_ids {
                            if let Ok(up) = uid_str.parse::<usize>() {
                                if let Some(&orig_idx) = clang_indices.get(up) {
                                    pch_path_per_idx.insert(orig_idx, PathBuf::from(&cl.pch_path));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if !clang_indices.is_empty() {
        let n_workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .min(clang_indices.len())
            .max(1);
        let next_job = std::sync::atomic::AtomicUsize::new(0);
        let first_err: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
        std::thread::scope(|s| {
            for _ in 0..n_workers {
                s.spawn(|| loop {
                    let pos = next_job.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if pos >= clang_indices.len() {
                        break;
                    }
                    let idx = clang_indices[pos];
                    let u = &spec.units[idx];
                    let mut cmd = std::process::Command::new(&spec.clang_bin);
                    cmd.arg("-target")
                        .arg(&target_triple)
                        .arg("-isysroot")
                        .arg(&spec.sdk_root)
                        .arg("-O2");
                    for idir in &u.include_dirs {
                        cmd.arg("-I").arg(idir);
                    }
                    for d in &u.defines {
                        cmd.arg(format!("-D{d}"));
                    }
                    cmd.args(&u.cflags);
                    if let Some(pch_p) = pch_path_per_idx.get(&idx) {
                        cmd.arg("-include-pch").arg(pch_p);
                    }
                    cmd.arg("-c").arg(&u.input).arg("-o").arg(&all_objs[idx]);
                    match cmd.output() {
                        Ok(o) if o.status.success() => {}
                        Ok(o) => {
                            let mut g = first_err.lock().unwrap();
                            if g.is_none() {
                                *g = Some(format!(
                                    "clang failed on {}: {}",
                                    u.input.display(),
                                    String::from_utf8_lossy(&o.stderr)
                                ));
                            }
                        }
                        Err(e) => {
                            let mut g = first_err.lock().unwrap();
                            if g.is_none() {
                                *g = Some(format!("clang spawn error: {e}"));
                            }
                        }
                    }
                });
            }
        });
        if let Some(e) = first_err.into_inner().unwrap() {
            return Err(e);
        }
    }
    let compile_ms = t_comp.elapsed().as_secs_f64() * 1000.0;

    let exe_path = macos_dir.join(&spec.project_name);
    let ident = format!("dev.applecross.{}", spec.project_name.to_lowercase());
    let info_plist_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n         <plist version=\"1.0\"><dict>\n         <key>CFBundleExecutable</key><string>{}</string>\n         <key>CFBundleIdentifier</key><string>{}</string>\n         <key>CFBundleName</key><string>{}</string>\n         <key>CFBundlePackageType</key><string>APPL</string>\n         <key>CFBundleShortVersionString</key><string>1.0</string>\n         </dict></plist>\n",
        spec.project_name, ident, spec.project_name
    );
    std::fs::write(app_dir.join("Contents/Info.plist"), info_plist_xml.as_bytes())
        .map_err(|e| e.to_string())?;

    let mut prelinked_merged = 0usize;
    let mut prelinked_relocs = 0usize;
    let mut prelink_ms = 0.0f64;
    let mut lld_link_ms = 0.0f64;
    let mut codesign_ms = 0.0f64;
    let mut direct_link_used = false;
    let mut zero_lld_subprocess = false;

    // In-Memory Direct Link: Zero-`.o` Disk + Zero-`ld64.lld` In-Memory Direct `MH_EXECUTE` Link + In-Memory GPU `sign_macho_bytes`!
    if want_direct_link {
        let link_libs = extract_link_libs_from_flags(&spec.link_flags);
        let direct_attempt = if zero_obj_disk_writes && !in_mem_c99_objs.is_empty() {
            let refs: Vec<(&str, &[u8])> = in_mem_c99_objs
                .iter()
                .map(|(n, b)| (n.as_str(), b.as_slice()))
                .collect();
            core_macho::gpu_direct_linker::link_macho_executable_in_memory(
                &refs,
                &spec.platform,
                &spec.deployment_target,
                &link_libs,
                None,
                pref,
            )
        } else {
            let mut disk_bufs: Vec<(String, Vec<u8>)> = Vec::with_capacity(all_objs.len());
            for p in &all_objs {
                let data = std::fs::read(p)
                    .map_err(|e| format!("Failed reading {}: {e}", p.display()))?;
                disk_bufs.push((p.to_string_lossy().into_owned(), data));
            }
            let refs: Vec<(&str, &[u8])> = disk_bufs
                .iter()
                .map(|(n, b)| (n.as_str(), b.as_slice()))
                .collect();
            core_macho::gpu_direct_linker::link_macho_executable_in_memory(
                &refs,
                &spec.platform,
                &spec.deployment_target,
                &link_libs,
                None,
                pref,
            )
        };

        if let Ok((unsigned_exe, drep)) = direct_attempt {
            direct_link_used = true;
            zero_lld_subprocess = true;
            prelinked_merged = drep.input_objects_count;
            prelinked_relocs = drep.chained_binds_count + drep.chained_rebases_count;
            prelink_ms = drep.prelink_ms;
            lld_link_ms = drep.final_layout_and_fixup_ms;

            let t_cs = std::time::Instant::now();
            let (signed_exe, _slices, _is_uni) = core_crypto::codesign::sign_macho_bytes(
                &unsigned_exe,
                &ident,
                Some(info_plist_xml.as_bytes()),
                None,
                None,
                false,
            )?;
            std::fs::write(&exe_path, &signed_exe)
                .map_err(|e| format!("Failed writing signed executable {}: {e}", exe_path.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = std::fs::metadata(&exe_path) {
                    let mut perms = meta.permissions();
                    perms.set_mode(0o755);
                    let _ = std::fs::set_permissions(&exe_path, perms);
                }
            }
            codesign_ms = t_cs.elapsed().as_secs_f64() * 1000.0;
        } else if zero_obj_disk_writes {
            // Automatic Fail-Open to `gpu-prelink` + `ld64.lld` (e.g. ObjC metadata / C++ EH sections):
            // materialize RAM `.o` buffers to `obj_dir` cleanly!
            zero_obj_disk_writes = false;
            for (idx, (_lbl, bytes)) in in_mem_c99_objs.iter().enumerate() {
                std::fs::write(&all_objs[idx], bytes)
                    .map_err(|e| format!("Fail-open object write failed: {e}"))?;
            }
        }
    }

    if !direct_link_used {
        let t_pre = std::time::Instant::now();
        let mut lld_inputs: Vec<PathBuf> = Vec::new();
        if gpu_on && all_objs.len() >= 2 {
            let merged_o = work_dir.join("whole_project_prelinked.o");
            let prep = run_gpu_prelink(&GpuPrelinkConfig {
                inputs: all_objs,
                output: merged_o.clone(),
                gpu_backend: spec.gpu_backend.clone(),
            })?;
            prelinked_merged = prep.object_members_merged;
            prelinked_relocs = prep.total_relocations_remapped;
            lld_inputs.push(merged_o);
        } else {
            lld_inputs = all_objs;
        }
        prelink_ms = t_pre.elapsed().as_secs_f64() * 1000.0;

        let t_lld = std::time::Instant::now();
        let minos_ver = if spec.deployment_target.matches('.').count() == 1 {
            format!("{}.0", spec.deployment_target)
        } else {
            spec.deployment_target.clone()
        };
        let mut lcmd = std::process::Command::new(&spec.lld_bin);
        lcmd.arg("-arch")
            .arg("arm64")
            .arg("-platform_version")
            .arg(&spec.platform)
            .arg(&minos_ver)
            .arg(&minos_ver)
            .arg("-syslibroot")
            .arg(&spec.sdk_root)
            .arg("-dead_strip")
            .arg("-lSystem");
        lcmd.args(&spec.link_flags);
        for inp in &lld_inputs {
            lcmd.arg(inp);
        }
        lcmd.arg("-o").arg(&exe_path);
        let lout = lcmd.output().map_err(|e| format!("lld spawn failed: {e}"))?;
        if !lout.status.success() {
            return Err(format!(
                "ld64.lld failed: {}",
                String::from_utf8_lossy(&lout.stderr)
            ));
        }
        lld_link_ms = t_lld.elapsed().as_secs_f64() * 1000.0;

        let t_cs = std::time::Instant::now();
        let _ = run_codesign_adhoc(&CodesignAdhocConfig {
            target_path: exe_path.clone(),
            identifier: Some(ident),
            entitlements_xml_file: None,
            extension_entitlements: std::collections::BTreeMap::new(),
            hardened_runtime: false,
            deep: false,
            p12_file: None,
            p12_password_file: None,
            p12_password: None,
            cert_sha1: None,
        })?;
        codesign_ms = t_cs.elapsed().as_secs_f64() * 1000.0;
    }

    let t_dmg = std::time::Instant::now();
    let dmg_path = work_dir.join(format!("{}.dmg", spec.project_name));
    let _ = run_dmg_pack(&DmgPackConfig {
        app_bundle: app_dir,
        output: dmg_path,
        volume_name: spec.project_name.clone(),
        compression_level: 1,
        restore_framework_symlinks: false,
        extra_symlinks: Vec::new(),
        deterministic: true,
        include_applications_symlink: true,
    })?;
    let dmg_pack_ms = t_dmg.elapsed().as_secs_f64() * 1000.0;
    let total_wall_ms = t_wall.elapsed().as_secs_f64() * 1000.0;
    let bin_bytes = std::fs::metadata(&exe_path).map(|m| m.len()).unwrap_or(0);

    Ok(WholeProjectModeTiming {
        mode: mode_tag.to_string(),
        gpu_backend_used: backend_used,
        direct_link_used,
        zero_obj_disk_writes,
        zero_lld_subprocess,
        total_tus: spec.units.len(),
        gpu_c99_tus_succeeded: gpu_c99_ok,
        clang_pch_clusters: pch_clusters,
        clang_tus_compiled: clang_indices.len(),
        prelinked_objects_merged: prelinked_merged,
        prelinked_relocs_remapped: prelinked_relocs,
        compile_ms,
        prelink_ms,
        lld_link_ms,
        codesign_ms,
        dmg_pack_ms,
        total_wall_ms,
        binary_bytes: bin_bytes,
        dmg_bytes: std::fs::metadata(work_dir.join(format!("{}.dmg", spec.project_name)))
            .map(|m| m.len())
            .unwrap_or(0),
    })
}

fn cmd_gpu_build_project(args: &[String]) -> i32 {
    let mut spec_path: Option<PathBuf> = None;
    let mut gpu_mode = "ab".to_string();
    let mut threads: Option<usize> = None;
    let mut cli_direct_link = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--spec" | "--spec-json" => {
                i += 1;
                spec_path = args.get(i).map(PathBuf::from);
            }
            "--gpu" => {
                i += 1;
                if let Some(m) = args.get(i) {
                    gpu_mode = m.clone();
                }
            }
            "--ab-compare" => {
                gpu_mode = "ab".to_string();
            }
            "--direct-link" => {
                cli_direct_link = true;
            }
            "--threads" => {
                i += 1;
                threads = args.get(i).and_then(|s| s.parse::<usize>().ok());
            }
            "--daemon" => {}
            other => {
                emit_json_error(&format!("Unknown gpu-build-project option: {other}"));
                return 2;
            }
        }
        i += 1;
    }
    let Some(sp) = spec_path else {
        emit_json_error("gpu-build-project requires --spec <project.json>");
        return 2;
    };
    configure_threads(threads);
    let raw = match std::fs::read_to_string(&sp) {
        Ok(s) => s,
        Err(e) => {
            emit_json_error(&format!("Failed reading {}: {e}", sp.display()));
            return 1;
        }
    };
    let mut spec: WholeProjectBuildSpec = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            emit_json_error(&format!("Invalid project JSON: {e}"));
            return 1;
        }
    };
    if cli_direct_link {
        spec.direct_link = true;
    }

    match gpu_mode.as_str() {
        "off" | "0" | "false" => match run_whole_project_once(&spec, false) {
            Ok(off) => {
                println!("{}", serde_json::json!({ "ok": true, "gpu_off": off }));
                0
            }
            Err(e) => {
                emit_json_error(&e);
                1
            }
        },
        "on" | "1" | "true" => match run_whole_project_once(&spec, true) {
            Ok(on) => {
                println!("{}", serde_json::json!({ "ok": true, "gpu_on": on }));
                0
            }
            Err(e) => {
                emit_json_error(&e);
                1
            }
        },
        _ => {
            let off = match run_whole_project_once(&spec, false) {
                Ok(v) => v,
                Err(e) => {
                    emit_json_error(&format!("GPU OFF baseline failed: {e}"));
                    return 1;
                }
            };
            let on = match run_whole_project_once(&spec, true) {
                Ok(v) => v,
                Err(e) => {
                    emit_json_error(&format!("GPU ON build failed: {e}"));
                    return 1;
                }
            };
            let compile_speedup = off.compile_ms / on.compile_ms.max(0.01);
            let link_stage_speedup = off.lld_link_ms / (on.prelink_ms + on.lld_link_ms).max(0.01);
            let lld_only_speedup = off.lld_link_ms / on.lld_link_ms.max(0.01);
            let total_speedup = off.total_wall_ms / on.total_wall_ms.max(0.01);
            println!(
                "{}",
                serde_json::json!({
                    "ok": true,
                    "project_name": spec.project_name,
                    "total_tus": spec.units.len(),
                    "compile_speedup_x": compile_speedup,
                    "link_total_speedup_x": link_stage_speedup,
                    "lld_input_reduction_speedup_x": lld_only_speedup,
                    "whole_project_speedup_x": total_speedup,
                    "gpu_off": off,
                    "gpu_on": on,
                })
            );
            0
        }
    }
}

fn cmd_gpu_prelink(args: &[String]) -> i32 {
    let mut inputs: Vec<PathBuf> = Vec::new();
    let mut output: Option<PathBuf> = None;
    let mut gpu_backend = String::new();
    let mut threads: Option<usize> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--input" | "--inputs" | "-i" => {
                i += 1;
                if i < args.len() {
                    inputs.push(PathBuf::from(&args[i]));
                }
            }
            "--output" | "-o" => {
                i += 1;
                if i < args.len() {
                    output = Some(PathBuf::from(&args[i]));
                }
            }
            "--gpu-backend" | "--backend" => {
                i += 1;
                if i < args.len() {
                    gpu_backend = args[i].clone();
                }
            }
            "--threads" | "-j" => {
                i += 1;
                if i < args.len() {
                    threads = args[i].parse().ok();
                }
            }
            "--daemon" => {}
            other if !other.starts_with('-') => {
                if let Some(rsp) = other.strip_prefix('@') {
                    if let Ok(content) = std::fs::read_to_string(rsp) {
                        for line in content.lines() {
                            let t = line.trim();
                            if !t.is_empty() {
                                inputs.push(PathBuf::from(t));
                            }
                        }
                    }
                } else {
                    inputs.push(PathBuf::from(other));
                }
            }
            other => {
                emit_json_error(&format!("Unknown gpu-prelink argument: {other}"));
                return 2;
            }
        }
        i += 1;
    }
    let Some(output_path) = output else {
        emit_json_error("gpu-prelink requires --output <merged.o>");
        return 2;
    };
    configure_threads(threads);
    let pcfg = core_macho::gpu_linker::GpuPrelinkConfig {
        inputs,
        output: output_path,
        gpu_backend,
    };
    let use_d_pl = args.iter().any(|x| x == "--daemon")
        || std::env::var("APPLE_CROSS_GPU_DAEMON")
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
            .unwrap_or(false);
    if use_d_pl {
        if let Ok(pj) = serde_json::to_string(&pcfg) {
            if let Some(dr) = gpu_daemon::try_forward_to_daemon("gpu-prelink", &pj) {
                if dr.ok {
                    println!("{}", dr.result_json);
                    return 0;
                }
            }
        }
    }
    match core_macho::gpu_linker::run_gpu_prelink(&pcfg) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap_or_default());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_lsp_bsp(args: &[String]) -> i32 {
    let mut project_dir = PathBuf::from(".");
    let mut sdk_root: Option<PathBuf> = None;
    let mut platform = "ios".to_string();
    let mut deployment_target = "17.0".to_string();
    let mut clang_bin: Option<String> = None;
    let mut swiftc_bin: Option<String> = None;
    let mut emit_cc = true;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--project-dir" | "--project" | "-C" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    project_dir = PathBuf::from(p);
                }
            }
            "--sdk-root" | "--sdk" | "-isysroot" => {
                i += 1;
                sdk_root = args.get(i).map(PathBuf::from);
            }
            "--platform" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    platform = p.clone();
                }
            }
            "--deployment-target" | "--minos" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    deployment_target = v.clone();
                }
            }
            "--clang" => {
                i += 1;
                clang_bin = args.get(i).cloned();
            }
            "--swiftc" => {
                i += 1;
                swiftc_bin = args.get(i).cloned();
            }
            "--no-compile-commands" => {
                emit_cc = false;
            }
            other => {
                emit_json_error(&format!("Unknown lsp-bsp option: {other}"));
                return 2;
            }
        }
        i += 1;
    }
    let resolved_sdk = sdk_root
        .or_else(|| env::var("SDKROOT").ok().map(PathBuf::from))
        .unwrap_or_else(|| project_dir.join(".apple-cross-sdk"));
    let cfg = apple_cross_core::lsp_bsp::LspBspConfig {
        project_dir,
        sdk_root: resolved_sdk,
        platform,
        deployment_target,
        clang_bin,
        swiftc_bin,
        emit_compile_commands: emit_cc,
    };
    match apple_cross_core::lsp_bsp::run_lsp_bsp(&cfg) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap_or_default());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_sdk_symtab(args: &[String]) -> i32 {
    let mut sdk_root: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut max_headers: usize = 512;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--sdk-root" | "--sdk" | "-isysroot" => {
                i += 1;
                sdk_root = args.get(i).map(PathBuf::from);
            }
            "--output" | "-o" => {
                i += 1;
                output = args.get(i).map(PathBuf::from);
            }
            "--max-headers" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse::<usize>().ok()) {
                    max_headers = v;
                }
            }
            other => {
                emit_json_error(&format!("Unknown sdk-symtab option: {other}"));
                return 2;
            }
        }
        i += 1;
    }
    let Some(root) = sdk_root else {
        emit_json_error("sdk-symtab requires --sdk-root <path-to-.sdk>");
        return 2;
    };
    let cfg = core_sdk::sdk_symtab::SdkSymtabConfig {
        sdk_root: root,
        output,
        max_headers,
    };
    match core_sdk::sdk_symtab::run_sdk_symtab(&cfg) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap_or_default());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_gpu_direct_link(args: &[String]) -> i32 {
    let mut inputs: Vec<PathBuf> = Vec::new();
    let mut x86_64_inputs: Vec<PathBuf> = Vec::new();
    let mut universal = false;
    let mut output_kind = "executable".to_string();
    let mut install_name: Option<String> = None;
    let mut dyld_format = "auto".to_string();
    let mut rpaths: Vec<String> = Vec::new();
    let mut dynamic_linker: Option<String> = None;
    let mut headers_dir: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut platform = "macos".to_string();
    let mut deployment_target = "15.0".to_string();
    let mut sdk_root: Option<PathBuf> = None;
    let mut link_libs: Vec<String> = Vec::new();
    let mut entry_symbol: Option<String> = None;
    let mut gpu_backend = "auto".to_string();
    let mut sign_adhoc = false;
    let mut sign_id: Option<String> = None;
    let mut threads: Option<usize> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--input" | "-i" | "--arm64-input" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    inputs.push(PathBuf::from(p));
                }
            }
            "--x86-64-input" | "--x64-input" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    x86_64_inputs.push(PathBuf::from(p));
                }
                universal = true;
            }
            "--universal" => {
                universal = true;
            }
            "--dylib" | "-dynamiclib" => {
                output_kind = "dylib".to_string();
            }
            "--bundle" | "-bundle" => {
                output_kind = "bundle".to_string();
            }
            "--framework-out" | "--emit-framework" => {
                output_kind = "framework".to_string();
            }
            "--output-kind" => {
                i += 1;
                if let Some(k) = args.get(i) {
                    output_kind = k.clone();
                }
            }
            "--install-name" | "-install_name" => {
                i += 1;
                install_name = args.get(i).cloned();
            }
            "--dyld-format" => {
                i += 1;
                if let Some(df) = args.get(i) {
                    dyld_format = df.clone();
                }
            }
            "--rpath" | "-rpath" => {
                i += 1;
                if let Some(rp) = args.get(i) {
                    rpaths.push(rp.clone());
                }
            }
            "--dynamic-linker" | "-dynamic-linker" => {
                i += 1;
                dynamic_linker = args.get(i).cloned();
            }
            "--headers-dir" => {
                i += 1;
                headers_dir = args.get(i).map(PathBuf::from);
            }
            "-weak_framework" => {
                i += 1;
                if let Some(fw) = args.get(i) {
                    link_libs.push(format!("weak_framework:{fw}"));
                }
            }
            "-weak_library" => {
                i += 1;
                if let Some(lb) = args.get(i) {
                    link_libs.push(format!("weak:{lb}"));
                }
            }
            "-reexport_library" => {
                i += 1;
                if let Some(lb) = args.get(i) {
                    link_libs.push(format!("reexport:{lb}"));
                }
            }
            "--output" | "-o" => {
                i += 1;
                output = args.get(i).map(PathBuf::from);
            }
            "--platform" => {
                i += 1;
                if let Some(p) = args.get(i) {
                    platform = p.clone();
                }
            }
            "--deployment-target" | "--minos" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    deployment_target = v.clone();
                }
            }
            "--sdk-root" | "-syslibroot" => {
                i += 1;
                sdk_root = args.get(i).map(PathBuf::from);
            }
            "-framework" => {
                i += 1;
                if let Some(fw) = args.get(i) {
                    link_libs.push(format!("framework:{fw}"));
                }
            }
            "-l" => {
                i += 1;
                if let Some(lb) = args.get(i) {
                    link_libs.push(lb.clone());
                }
            }
            "--entry" | "-e" => {
                i += 1;
                entry_symbol = args.get(i).cloned();
            }
            "--gpu-backend" => {
                i += 1;
                if let Some(b) = args.get(i) {
                    gpu_backend = b.clone();
                }
            }
            "--codesign" => {
                sign_adhoc = true;
            }
            "--identifier" => {
                i += 1;
                sign_id = args.get(i).cloned();
                sign_adhoc = true;
            }
            "--threads" => {
                i += 1;
                threads = args.get(i).and_then(|s| s.parse::<usize>().ok());
            }
            "--daemon" => {}
            other if other.starts_with("-l") && other.len() > 2 => {
                link_libs.push(other[2..].to_string());
            }
            other if !other.starts_with('-') => {
                inputs.push(PathBuf::from(other));
            }
            other => {
                emit_json_error(&format!("Unknown gpu-direct-link option: {other}"));
                return 2;
            }
        }
        i += 1;
    }
    let Some(out_path) = output else {
        emit_json_error("gpu-direct-link requires --output <executable>");
        return 2;
    };
    if inputs.is_empty() {
        emit_json_error("gpu-direct-link requires at least one `.o` or `.a` input");
        return 2;
    }
    configure_threads(threads);
    let dcfg = core_macho::gpu_direct_linker::GpuDirectLinkConfig {
        inputs,
        x86_64_inputs,
        universal,
        output: out_path.clone(),
        output_kind,
        install_name,
        dyld_format,
        rpaths,
        dynamic_linker,
        headers_dir,
        bundle_id: sign_id.clone(),
        platform,
        deployment_target,
        sdk_root,
        link_libs,
        entry_symbol,
        gpu_backend,
    };
    let use_daemon = args.iter().any(|x| x == "--daemon")
        || std::env::var("APPLE_CROSS_GPU_DAEMON")
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
            .unwrap_or(false);
    if use_daemon && !sign_adhoc {
        if let Ok(pj) = serde_json::to_string(&dcfg) {
            if let Some(dr) = gpu_daemon::try_forward_to_daemon("gpu-direct-link", &pj) {
                if dr.ok {
                    println!("{}", dr.result_json);
                    return 0;
                }
            }
        }
    }
    match core_macho::gpu_direct_linker::run_gpu_direct_link(&dcfg) {
        Ok(rep) => {
            if sign_adhoc {
                let ident = sign_id.unwrap_or_else(|| {
                    out_path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("a.out")
                        .to_string()
                });
                let deep_sign = out_path.is_dir();
                if let Err(e) = run_codesign_adhoc(&CodesignAdhocConfig {
                    target_path: out_path,
                    identifier: Some(ident),
                    entitlements_xml_file: None,
                    extension_entitlements: std::collections::BTreeMap::new(),
                    hardened_runtime: false,
                    deep: deep_sign,
                    p12_file: None,
                    p12_password_file: None,
                    p12_password: None,
                    cert_sha1: None,
                }) {
                    emit_json_error(&format!("gpu-direct-link codesign failed: {e}"));
                    return 1;
                }
            }
            println!("{}", serde_json::to_string(&rep).unwrap_or_default());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_shader_compile(args: &[String]) -> i32 {
    let mut chain = String::new();
    let mut input_path: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut stage: Option<String> = None;
    let mut entry_point = String::new();
    let mut platform = "ios".to_string();
    let mut deployment_target = "16.0".to_string();
    let mut sm_arch = "sm_75".to_string();
    let mut builtin_only = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--chain" => {
                i += 1;
                chain = args.get(i).cloned().unwrap_or_default();
            }
            "--input" | "-i" => {
                i += 1;
                input_path = args.get(i).map(PathBuf::from);
            }
            "--output" | "-o" => {
                i += 1;
                output_path = args.get(i).map(PathBuf::from);
            }
            "--stage" => {
                i += 1;
                stage = args.get(i).cloned();
            }
            "--entry" | "--entry-point" => {
                i += 1;
                entry_point = args.get(i).cloned().unwrap_or_default();
            }
            "--platform" => {
                i += 1;
                platform = args.get(i).cloned().unwrap_or_else(|| "ios".to_string());
            }
            "--deployment-target" => {
                i += 1;
                deployment_target = args.get(i).cloned().unwrap_or_else(|| "16.0".to_string());
            }
            "--sm-arch" => {
                i += 1;
                sm_arch = args.get(i).cloned().unwrap_or_else(|| "sm_75".to_string());
            }
            "--builtin-only" => {
                builtin_only = true;
            }
            other => {
                emit_json_error(&format!("Unknown shader-compile option: {other}"));
                return 2;
            }
        }
        i += 1;
    }

    let (Some(inp), Some(outp)) = (input_path, output_path) else {
        emit_json_error("shader-compile requires --chain <chain> --input <file> --output <file>");
        return 2;
    };
    if chain.is_empty() {
        emit_json_error("shader-compile requires --chain <glsl-to-spirv|hlsl-to-spirv|spirv-to-msl|msl-to-air|air-to-metallib|msl-to-metallib|glsl-to-metallib|hlsl-to-metallib|cuda-to-ptx>");
        return 2;
    }
    let cfg = ShaderCompileConfig {
        chain,
        input_path: inp,
        output_path: outp,
        stage,
        entry_point,
        platform,
        deployment_target,
        sm_arch,
        builtin_only,
    };
    match run_shader_compile(&cfg) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_shader_matrix(args: &[String]) -> i32 {
    let mut run_self_test = false;
    let mut builtin_only = false;
    for a in args {
        match a.as_str() {
            "--run-self-test" | "--self-test" => run_self_test = true,
            "--builtin-only" => builtin_only = true,
            other => {
                emit_json_error(&format!("Unknown shader-matrix option: {other}"));
                return 2;
            }
        }
    }
    match run_shader_matrix(run_self_test, builtin_only) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            if rep.ok { 0 } else { 1 }
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_icon_gen(args: &[String]) -> i32 {
    let mut input_path: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut mode = "icns".to_string();
    let mut size: Option<u32> = None;
    let mut opaque_rgb = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" | "-i" if i + 1 < args.len() => {
                input_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--output" | "-o" if i + 1 < args.len() => {
                output_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--mode" if i + 1 < args.len() => {
                mode = args[i + 1].clone();
                i += 2;
            }
            "--size" if i + 1 < args.len() => {
                size = args[i + 1].parse::<u32>().ok();
                i += 2;
            }
            "--opaque-rgb" => {
                opaque_rgb = true;
                i += 1;
            }
            other => {
                emit_json_error(&format!("icon-gen: unknown flag {other:?}"));
                return 2;
            }
        }
    }
    let (Some(inp), Some(out)) = (input_path, output_path) else {
        emit_json_error("icon-gen requires --input <src.png> --output <dst>");
        return 2;
    };
    match apple_cross_core::apple_assets::run_icon_gen(&apple_cross_core::apple_assets::IconGenConfig {
        input_path: inp,
        output_path: out,
        mode,
        size,
        opaque_rgb,
    }) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_car_compile(args: &[String]) -> i32 {
    let mut xcassets_dirs: Vec<PathBuf> = Vec::new();
    let mut output_dir: Option<PathBuf> = None;
    let mut platform = "ios".to_string();
    let mut swift_symbols_out: Option<PathBuf> = None;
    let mut module_visibility = "internal".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--xcassets" | "--input" if i + 1 < args.len() => {
                xcassets_dirs.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--output-dir" | "--output" | "-o" if i + 1 < args.len() => {
                output_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--platform" if i + 1 < args.len() => {
                platform = args[i + 1].clone();
                i += 2;
            }
            "--swift-symbols-out" if i + 1 < args.len() => {
                swift_symbols_out = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--visibility" if i + 1 < args.len() => {
                module_visibility = args[i + 1].clone();
                i += 2;
            }
            other => {
                emit_json_error(&format!("car-compile: unknown flag {other:?}"));
                return 2;
            }
        }
    }
    let Some(out_dir) = output_dir else {
        emit_json_error("car-compile requires --xcassets <Assets.xcassets> --output-dir <dir>");
        return 2;
    };
    match apple_cross_core::apple_assets::run_car_compile(
        &apple_cross_core::apple_assets::CarCompileConfig {
            xcassets_dirs,
            output_dir: out_dir,
            platform,
            swift_symbols_out,
            module_visibility,
        },
    ) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_pkg_pack(args: &[String]) -> i32 {
    let mut source_path: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut bundle_id = "com.example.pkg".to_string();
    let mut version = "1.0.0".to_string();
    let mut install_location = "/Applications".to_string();
    let mut scripts_dir: Option<PathBuf> = None;
    let mut product_archive = false;
    let mut title: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--source" | "--input" if i + 1 < args.len() => {
                source_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--output" | "-o" if i + 1 < args.len() => {
                output_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--bundle-id" | "--identifier" if i + 1 < args.len() => {
                bundle_id = args[i + 1].clone();
                i += 2;
            }
            "--version" if i + 1 < args.len() => {
                version = args[i + 1].clone();
                i += 2;
            }
            "--install-location" if i + 1 < args.len() => {
                install_location = args[i + 1].clone();
                i += 2;
            }
            "--scripts-dir" if i + 1 < args.len() => {
                scripts_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--product-archive" => {
                product_archive = true;
                i += 1;
            }
            "--title" if i + 1 < args.len() => {
                title = Some(args[i + 1].clone());
                i += 2;
            }
            other => {
                emit_json_error(&format!("pkg-pack: unknown flag {other:?}"));
                return 2;
            }
        }
    }
    let (Some(src), Some(out)) = (source_path, output_path) else {
        emit_json_error("pkg-pack requires --source <App.app> --output <out.pkg>");
        return 2;
    };
    match apple_cross_core::pkg_pack::run_pkg_pack(&apple_cross_core::pkg_pack::PkgPackConfig {
        source_path: src,
        output_path: out,
        bundle_id,
        version,
        install_location,
        scripts_dir,
        product_archive,
        title,
    }) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_xcframework_pack(args: &[String]) -> i32 {
    let mut output_path: Option<PathBuf> = None;
    let mut slices: Vec<apple_cross_core::xcfw::XcframeworkSliceSpec> = Vec::new();
    let mut headers_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--output" | "-o" if i + 1 < args.len() => {
                output_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--headers" if i + 1 < args.len() => {
                headers_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            // Format: `--slice <platform>[:<variant>]=<binary_path>` (e.g. `ios=libfoo_ios.a` or `ios:simulator=libfoo_sim.a`)
            "--slice" if i + 1 < args.len() => {
                let spec_str = &args[i + 1];
                let Some((lhs, rhs)) = spec_str.split_once('=') else {
                    emit_json_error("xcframework-pack --slice expects <platform>[:<variant>]=<path>");
                    return 2;
                };
                let (plat, var) = match lhs.split_once(':') {
                    Some((p, v)) => (p.to_string(), Some(v.to_string())),
                    None => (lhs.to_string(), None),
                };
                slices.push(apple_cross_core::xcfw::XcframeworkSliceSpec {
                    binary_path: PathBuf::from(rhs),
                    headers_dir: headers_dir.clone(),
                    platform: plat,
                    variant: var,
                    arches: Vec::new(),
                });
                i += 2;
            }
            other => {
                emit_json_error(&format!("xcframework-pack: unknown flag {other:?}"));
                return 2;
            }
        }
    }
    let Some(out) = output_path else {
        emit_json_error("xcframework-pack requires --output <Out.xcframework> --slice <plat>=<lib>");
        return 2;
    };
    for s in &mut slices {
        if s.headers_dir.is_none() {
            s.headers_dir = headers_dir.clone();
        }
    }
    match apple_cross_core::xcfw::run_xcframework_pack(
        &apple_cross_core::xcfw::XcframeworkPackConfig {
            output_path: out,
            slices,
        },
    ) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_verify_artifact(args: &[String]) -> i32 {
    let mut path: Option<PathBuf> = None;
    let mut require_signed = true;
    let mut strict_codesign = true;
    let mut require_authentic_ui = false;
    let mut ui_stack: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--path" if i + 1 < args.len() => {
                path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--no-require-signed" => {
                require_signed = false;
                strict_codesign = false;
                i += 1;
            }
            "--no-strict-codesign" => {
                strict_codesign = false;
                i += 1;
            }
            "--require-authentic-ui" => {
                require_authentic_ui = true;
                i += 1;
            }
            "--ui-stack" if i + 1 < args.len() => {
                ui_stack = Some(args[i + 1].clone());
                i += 2;
            }
            other if !other.starts_with('-') && path.is_none() => {
                path = Some(PathBuf::from(other));
                i += 1;
            }
            other => {
                emit_json_error(&format!("verify-artifact: unknown flag {other:?}"));
                return 2;
            }
        }
    }
    let Some(target) = path else {
        emit_json_error("verify-artifact requires <artifact_path>");
        return 2;
    };
    match apple_cross_core::artifact_verify::run_artifact_verify(
        &apple_cross_core::artifact_verify::ArtifactVerifyConfig {
            path: target,
            require_signed,
            strict_codesign,
            require_authentic_ui,
            ui_stack,
        },
    ) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            if rep.ok { 0 } else { 1 }
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_build_lean(args: &[String]) -> i32 {
    let mut project_dir: Option<PathBuf> = None;
    let mut output_dir: Option<PathBuf> = None;
    let mut module_name = "LeanSyncCore".to_string();
    let mut bundle_id = "org.leanprover.synccore".to_string();
    let mut platform = "macos".to_string();
    let mut deployment_target = String::new();
    let mut output_format = "staticlib".to_string();
    let mut lean_bin: Option<PathBuf> = None;
    let mut lean_runtime_dir: Option<PathBuf> = None;
    let mut runtime_profile = "auto".to_string();
    let mut arch = "arm64".to_string();
    let mut install_name: Option<String> = None;
    let mut dyld_format = "auto".to_string();
    let mut universal = false;
    let mut sdk_root: Option<PathBuf> = None;
    let mut gpu_backend = "auto".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--project-dir" | "--input" if i + 1 < args.len() => {
                project_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--output-dir" | "--output" | "-o" if i + 1 < args.len() => {
                output_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--module-name" | "--app-name" if i + 1 < args.len() => {
                module_name = args[i + 1].clone();
                i += 2;
            }
            "--bundle-id" if i + 1 < args.len() => {
                bundle_id = args[i + 1].clone();
                i += 2;
            }
            "--platform" if i + 1 < args.len() => {
                platform = args[i + 1].clone();
                i += 2;
            }
            "--deployment-target" if i + 1 < args.len() => {
                deployment_target = args[i + 1].clone();
                i += 2;
            }
            "--output-format" | "--format" if i + 1 < args.len() => {
                output_format = args[i + 1].clone();
                i += 2;
            }
            "--lean-bin" if i + 1 < args.len() => {
                lean_bin = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--lean-runtime-dir" if i + 1 < args.len() => {
                lean_runtime_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--runtime-profile" if i + 1 < args.len() => {
                runtime_profile = args[i + 1].clone();
                i += 2;
            }
            "--arch" if i + 1 < args.len() => {
                arch = args[i + 1].clone();
                if arch.eq_ignore_ascii_case("universal") {
                    universal = true;
                }
                i += 2;
            }
            "--install-name" if i + 1 < args.len() => {
                install_name = Some(args[i + 1].clone());
                i += 2;
            }
            "--dyld-format" if i + 1 < args.len() => {
                dyld_format = args[i + 1].clone();
                i += 2;
            }
            "--universal" => {
                universal = true;
                arch = "universal".to_string();
                i += 1;
            }
            "--sdk-root" if i + 1 < args.len() => {
                sdk_root = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--gpu-backend" if i + 1 < args.len() => {
                gpu_backend = args[i + 1].clone();
                i += 2;
            }
            other => {
                emit_json_error(&format!("build-lean: unknown flag {other:?}"));
                return 2;
            }
        }
    }
    let (Some(proj), Some(out_d)) = (project_dir, output_dir) else {
        emit_json_error("build-lean requires --project-dir <dir> --output-dir <dir>");
        return 2;
    };
    if deployment_target.is_empty() {
        deployment_target = match platform.to_ascii_lowercase().as_str() {
            "ios" | "iphoneos" | "iossimulator" | "ios-simulator" => "16.0".to_string(),
            "tvos" => "17.0".to_string(),
            "watchos" => "10.0".to_string(),
            "xros" | "visionos" => "2.0".to_string(),
            _ => "15.0".to_string(),
        };
    }
    match apple_cross_core::lean_apple::run_build_lean(
        &apple_cross_core::lean_apple::BuildLeanConfig {
            project_dir: proj,
            output_dir: out_d,
            module_name,
            bundle_id,
            platform,
            deployment_target,
            output_format,
            lean_bin,
            lean_runtime_dir,
            runtime_profile,
            arch,
            universal,
            install_name,
            dyld_format,
            sdk_root,
            gpu_backend,
        },
    ) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_build_lean_rust(args: &[String]) -> i32 {
    let mut project_dir: Option<PathBuf> = None;
    let mut output_dir: Option<PathBuf> = None;
    let mut rust_sources: Vec<PathBuf> = Vec::new();
    let mut module_name = "SyncVaultCore".to_string();
    let mut bundle_id = "org.leanprover.syncvault".to_string();
    let mut platform = "macos".to_string();
    let mut deployment_target = String::new();
    let mut output_format = "staticlib".to_string();
    let mut stack = "lean-rust".to_string();
    let mut arch = "arm64".to_string();
    let mut runtime_profile = "auto".to_string();
    let mut install_name: Option<String> = None;
    let mut dyld_format = "auto".to_string();
    let mut lean_bin: Option<PathBuf> = None;
    let mut rustc_bin: Option<PathBuf> = None;
    let mut universal = false;
    let mut sdk_root: Option<PathBuf> = None;
    let mut gpu_backend = "auto".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--project-dir" | "--input" if i + 1 < args.len() => {
                project_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--output-dir" | "--output" | "-o" if i + 1 < args.len() => {
                output_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--rust-src" | "--rust-source" if i + 1 < args.len() => {
                rust_sources.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--module-name" | "--app-name" if i + 1 < args.len() => {
                module_name = args[i + 1].clone();
                i += 2;
            }
            "--bundle-id" if i + 1 < args.len() => {
                bundle_id = args[i + 1].clone();
                i += 2;
            }
            "--platform" if i + 1 < args.len() => {
                platform = args[i + 1].clone();
                i += 2;
            }
            "--deployment-target" if i + 1 < args.len() => {
                deployment_target = args[i + 1].clone();
                i += 2;
            }
            "--output-format" | "--format" if i + 1 < args.len() => {
                output_format = args[i + 1].clone();
                i += 2;
            }
            "--lean-bin" if i + 1 < args.len() => {
                lean_bin = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--rustc-bin" if i + 1 < args.len() => {
                rustc_bin = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--stack" if i + 1 < args.len() => {
                stack = args[i + 1].clone();
                i += 2;
            }
            "--arch" if i + 1 < args.len() => {
                arch = args[i + 1].clone();
                if arch.eq_ignore_ascii_case("universal") {
                    universal = true;
                }
                i += 2;
            }
            "--runtime-profile" if i + 1 < args.len() => {
                runtime_profile = args[i + 1].clone();
                i += 2;
            }
            "--install-name" if i + 1 < args.len() => {
                install_name = Some(args[i + 1].clone());
                i += 2;
            }
            "--dyld-format" if i + 1 < args.len() => {
                dyld_format = args[i + 1].clone();
                i += 2;
            }
            "--universal" => {
                universal = true;
                arch = "universal".to_string();
                i += 1;
            }
            "--sdk-root" if i + 1 < args.len() => {
                sdk_root = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--gpu-backend" if i + 1 < args.len() => {
                gpu_backend = args[i + 1].clone();
                i += 2;
            }
            other => {
                emit_json_error(&format!("build-lean-rust: unknown flag {other:?}"));
                return 2;
            }
        }
    }
    let (Some(proj), Some(out_d)) = (project_dir, output_dir) else {
        emit_json_error("build-lean-rust requires --project-dir <dir> --output-dir <dir>");
        return 2;
    };
    if deployment_target.is_empty() {
        deployment_target = match platform.to_ascii_lowercase().as_str() {
            "ios" | "iphoneos" | "iossimulator" | "ios-simulator" => "16.0".to_string(),
            "tvos" => "17.0".to_string(),
            "watchos" => "10.0".to_string(),
            "xros" | "visionos" => "2.0".to_string(),
            _ => "15.0".to_string(),
        };
    }
    match apple_cross_core::lean_rust_fusion::run_build_lean_rust(
        &apple_cross_core::lean_rust_fusion::BuildLeanRustConfig {
            project_dir: proj,
            output_dir: out_d,
            rust_sources,
            module_name,
            bundle_id,
            platform,
            deployment_target,
            output_format,
            stack,
            arch,
            runtime_profile,
            install_name,
            dyld_format,
            lean_bin,
            rustc_bin,
            universal,
            sdk_root,
            gpu_backend,
        },
    ) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_lipo_create(args: &[String]) -> i32 {
    let mut inputs: Vec<PathBuf> = Vec::new();
    let mut output: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" | "-i" if i + 1 < args.len() => {
                inputs.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--output" | "-o" if i + 1 < args.len() => {
                output = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "-create" => i += 1,
            other if !other.starts_with('-') => {
                inputs.push(PathBuf::from(other));
                i += 1;
            }
            other => {
                emit_json_error(&format!("lipo-create: unknown flag {other:?}"));
                return 2;
            }
        }
    }
    let Some(out_p) = output else {
        emit_json_error("lipo-create requires --output <fat_binary> and --input <slice>...");
        return 2;
    };
    match apple_cross_core::xcfw::run_lipo_create(&apple_cross_core::xcfw::LipoCreateConfig {
        inputs,
        output: out_p,
    }) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_pbxproj_parse(args: &[String]) -> i32 {
    let mut path: Option<PathBuf> = None;
    let mut mode = "auto".to_string();
    let mut sdk = "macosx".to_string();
    let mut arch = "arm64".to_string();
    let mut config_name = "Release".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--path" | "--input" | "-i" if i + 1 < args.len() => {
                path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--mode" if i + 1 < args.len() => {
                mode = args[i + 1].clone();
                i += 2;
            }
            "--sdk" | "--platform" if i + 1 < args.len() => {
                sdk = args[i + 1].clone();
                i += 2;
            }
            "--arch" if i + 1 < args.len() => {
                arch = args[i + 1].clone();
                i += 2;
            }
            "--config" | "--configuration" if i + 1 < args.len() => {
                config_name = args[i + 1].clone();
                i += 2;
            }
            other if !other.starts_with('-') && path.is_none() => {
                path = Some(PathBuf::from(other));
                i += 1;
            }
            other => {
                emit_json_error(&format!("pbxproj-parse: unknown flag {other:?}"));
                return 2;
            }
        }
    }
    let Some(target) = path else {
        emit_json_error("pbxproj-parse requires --path <project.pbxproj|.xcconfig>");
        return 2;
    };
    match apple_cross_core::ecosystem_builders::run_pbxproj_parse(
        &apple_cross_core::ecosystem_builders::PbxprojParseConfig {
            path: target,
            mode,
            sdk,
            arch,
            config_name,
        },
    ) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_ib_compile(args: &[String]) -> i32 {
    let mut input_path: Option<PathBuf> = None;
    let mut output_dir: Option<PathBuf> = None;
    let mut module_name = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" | "-i" if i + 1 < args.len() => {
                input_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--output-dir" | "--output" | "-o" if i + 1 < args.len() => {
                output_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--module-name" | "--module" if i + 1 < args.len() => {
                module_name = args[i + 1].clone();
                i += 2;
            }
            other => {
                emit_json_error(&format!("ib-compile: unknown flag {other:?}"));
                return 2;
            }
        }
    }
    let (Some(inp), Some(out_d)) = (input_path, output_dir) else {
        emit_json_error("ib-compile requires --input <file.xib|.storyboard> --output-dir <dir>");
        return 2;
    };
    match apple_cross_core::ecosystem_builders::run_ib_compile(
        &apple_cross_core::ecosystem_builders::IbCompileConfig {
            input_path: inp,
            output_dir: out_d,
            module_name,
        },
    ) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_flutter_codec(args: &[String]) -> i32 {
    let mut mode = "encode-manifest".to_string();
    let mut input_path: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" if i + 1 < args.len() => {
                mode = args[i + 1].clone();
                i += 2;
            }
            "--input" | "-i" if i + 1 < args.len() => {
                input_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--output" | "-o" if i + 1 < args.len() => {
                output_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other => {
                emit_json_error(&format!("flutter-codec: unknown flag {other:?}"));
                return 2;
            }
        }
    }
    let Some(inp) = input_path else {
        emit_json_error("flutter-codec requires --input <AssetManifest.json|AssetManifest.bin>");
        return 2;
    };
    match apple_cross_core::ecosystem_builders::run_flutter_codec(
        &apple_cross_core::ecosystem_builders::FlutterCodecConfig {
            mode,
            input_path: inp,
            output_path,
        },
    ) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_rn_prep(args: &[String]) -> i32 {
    let mut project_dir = PathBuf::from(".");
    let mut hbc_path: Option<PathBuf> = None;
    let mut stage_fonts_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--project-dir" | "--input" if i + 1 < args.len() => {
                project_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--hbc" if i + 1 < args.len() => {
                hbc_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--stage-fonts-dir" if i + 1 < args.len() => {
                stage_fonts_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other => {
                emit_json_error(&format!("rn-prep: unknown flag {other:?}"));
                return 2;
            }
        }
    }
    match apple_cross_core::ecosystem_builders::run_rn_prep(
        &apple_cross_core::ecosystem_builders::RnPrepConfig {
            project_dir,
            hbc_path,
            stage_fonts_dir,
        },
    ) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            if rep.ok { 0 } else { 1 }
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_package_app(args: &[String]) -> i32 {
    let mut platform = "macos".to_string();
    let mut binary_path: Option<PathBuf> = None;
    let mut app_name = "App".to_string();
    let mut bundle_id = "com.example.app".to_string();
    let mut version = "1.0.0".to_string();
    let mut build_number = "1".to_string();
    let mut min_os_version = String::new();
    let mut icon_png: Option<PathBuf> = None;
    let mut output_dir: Option<PathBuf> = None;
    let mut emit_dmg = false;
    let mut emit_pkg = false;
    let mut emit_ipa = false;
    let mut emit_tipa = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--platform" if i + 1 < args.len() => {
                platform = args[i + 1].clone();
                i += 2;
            }
            "--binary" | "--input" if i + 1 < args.len() => {
                binary_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--app-name" if i + 1 < args.len() => {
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
            "--build-number" if i + 1 < args.len() => {
                build_number = args[i + 1].clone();
                i += 2;
            }
            "--min-os-version" if i + 1 < args.len() => {
                min_os_version = args[i + 1].clone();
                i += 2;
            }
            "--icon" if i + 1 < args.len() => {
                icon_png = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--output-dir" | "-o" if i + 1 < args.len() => {
                output_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--dmg" => {
                emit_dmg = true;
                i += 1;
            }
            "--pkg" => {
                emit_pkg = true;
                i += 1;
            }
            "--ipa" => {
                emit_ipa = true;
                i += 1;
            }
            "--tipa" => {
                emit_tipa = true;
                i += 1;
            }
            other => {
                emit_json_error(&format!("package-app: unknown flag {other:?}"));
                return 2;
            }
        }
    }
    let (Some(bin_p), Some(out_d)) = (binary_path, output_dir) else {
        emit_json_error("package-app requires --binary <macho> --output-dir <dir>");
        return 2;
    };
    let is_mac = matches!(platform.to_ascii_lowercase().as_str(), "" | "macos" | "macosx");
    if min_os_version.is_empty() {
        min_os_version = if is_mac { "15.0".to_string() } else { "16.0".to_string() };
    }
    if is_mac && !emit_dmg && !emit_pkg {
        emit_dmg = true;
    } else if !is_mac && !emit_ipa && !emit_tipa {
        emit_ipa = true;
    }
    match apple_cross_core::ecosystem_builders::run_package_app(
        &apple_cross_core::ecosystem_builders::PackageAppConfig {
            platform,
            binary_path: bin_p,
            app_name,
            bundle_id,
            version,
            build_number,
            min_os_version,
            icon_png,
            output_dir: out_d,
            emit_dmg,
            emit_pkg,
            emit_ipa,
            emit_tipa,
        },
    ) {
        Ok(rep) => {
            println!("{}", serde_json::to_string(&rep).unwrap());
            0
        }
        Err(e) => {
            emit_json_error(&e);
            1
        }
    }
}

fn cmd_runner_probe(args: &[String]) -> i32 {
    let mut skip_gpu = false;
    for a in args {
        if a == "--skip-gpu" || a == "--cpu-only" {
            skip_gpu = true;
        }
    }
    let rep = apple_cross_core::runner_probe::run_runner_probe(skip_gpu);
    println!("{}", serde_json::to_string(&rep).unwrap());
    0
}

fn cmd_release_gate(args: &[String]) -> i32 {
    let mut repo_root = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut target_tag = format!("v{ENGINE_VERSION}");
    let mut floating_tag = "v3".to_string();
    let mut github_repo = env::var("GITHUB_REPOSITORY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "ShintoKosei/apple-cross-action".to_string());
    let mut verify_remote = false;
    let mut extra_urls: Vec<String> = Vec::new();
    let mut run_canaries = false;
    let mut sdk_root: Option<PathBuf> = None;
    let mut promote = false;
    let mut dry_run = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo-root" if i + 1 < args.len() => {
                repo_root = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--target-tag" | "--tag" if i + 1 < args.len() => {
                target_tag = args[i + 1].clone();
                i += 2;
            }
            "--floating-tag" if i + 1 < args.len() => {
                floating_tag = args[i + 1].clone();
                i += 2;
            }
            "--promote-floating" if i + 1 < args.len() => {
                floating_tag = args[i + 1].clone();
                promote = true;
                i += 2;
            }
            "--promote-v3" => {
                floating_tag = "v3".to_string();
                promote = true;
                i += 1;
            }
            "--promote-v2" => {
                floating_tag = "v2".to_string();
                promote = true;
                i += 1;
            }
            "--github-repo" if i + 1 < args.len() => {
                github_repo = args[i + 1].clone();
                i += 2;
            }
            "--verify-remote-release" => {
                verify_remote = true;
                i += 1;
            }
            "--asset-url" if i + 1 < args.len() => {
                extra_urls.push(args[i + 1].clone());
                verify_remote = true;
                i += 2;
            }
            "--run-canaries" => {
                run_canaries = true;
                i += 1;
            }
            "--sdk-root" if i + 1 < args.len() => {
                sdk_root = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            other => {
                emit_json_error(&format!("release-gate: unknown option {other:?}"));
                return 2;
            }
        }
    }

    let cfg = apple_cross_core::release_gate::ReleaseGateConfig {
        repo_root,
        target_tag,
        floating_tag,
        github_repo,
        verify_remote_release: verify_remote,
        extra_asset_urls: extra_urls,
        run_canaries,
        sdk_root,
        promote_floating: promote,
        dry_run,
    };
    let rep = apple_cross_core::release_gate::run_release_gate(&cfg);
    println!("{}", serde_json::to_string(&rep).unwrap());
    if rep.ok { 0 } else { 1 }
}

fn cmd_linker_probe(args: &[String]) -> i32 {
    let mut root_opt: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" | "--wasi-root" if i + 1 < args.len() => {
                root_opt = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            _ => i += 1,
        }
    }
    let rep = apple_cross_core::linker_matrix::run_linker_probe(root_opt.as_deref());
    println!("{}", serde_json::to_string(&rep).unwrap());
    0
}

fn dispatch_subcommand_once(sub: &str, rest: &[String], exe_dir: &Path) -> i32 {
    match sub {
        "synth-sdks" => cmd_synth_sdks(rest),
        "driver" => {
            configure_threads(None);
            cmd_driver(rest, exe_dir)
        }
        "macho-align" => {
            configure_threads(None);
            cmd_macho_align(rest)
        }
        "macho-verify" => {
            configure_threads(None);
            cmd_macho_verify(rest)
        }
        "udzo-compress" => cmd_udzo_compress(rest),
        "cache-gc" => {
            configure_threads(None);
            cmd_cache_gc(rest)
        }
        "entitlements-sanitize" => cmd_entitlements_sanitize(rest),
        "certs-inspect" => cmd_certs_inspect(rest),
        "fetch-clt-range" => cmd_fetch_clt_range(rest),
        "doctor" => cmd_doctor(rest),
        "framework-symlinks" => cmd_framework_symlinks(rest),
        "zip-pack" => {
            configure_threads(None);
            cmd_zip_pack(rest)
        }
        "codesign" | "codesign-adhoc" => cmd_codesign_adhoc(rest),
        "asc-jwt" => cmd_asc_jwt(rest),
        "plan-pch" => cmd_plan_pch(rest),
        "dmg-pack" => cmd_dmg_pack(rest),
        "bundle-pipeline" => cmd_bundle_pipeline(rest),
        "gpu-probe" => cmd_gpu_probe(rest),
        "gpu-bench" => cmd_gpu_bench(rest),
        "gpu-compile" => cmd_gpu_compile(rest),
        "gpu-mega-compile" => cmd_gpu_mega_compile(rest),
        "gpu-swift-scan" => cmd_gpu_swift_scan(rest),
        "gpu-hybrid-compile" => cmd_gpu_hybrid_compile(rest),
        "gpu-prelink" => cmd_gpu_prelink(rest),
        "gpu-direct-link" => cmd_gpu_direct_link(rest),
        "gpu-build-project" => cmd_gpu_build_project(rest),
        "gpu-daemon" => gpu_daemon::cmd_gpu_daemon(rest),
        "sdk-symtab" => cmd_sdk_symtab(rest),
        "lsp-bsp" => cmd_lsp_bsp(rest),
        "shader-compile" => cmd_shader_compile(rest),
        "shader-matrix" => cmd_shader_matrix(rest),
        "icon-gen" => cmd_icon_gen(rest),
        "car-compile" => cmd_car_compile(rest),
        "pkg-pack" => cmd_pkg_pack(rest),
        "xcframework-pack" => cmd_xcframework_pack(rest),
        "verify-artifact" => cmd_verify_artifact(rest),
        "build-lean" => cmd_build_lean(rest),
        "build-lean-rust" => cmd_build_lean_rust(rest),
        "lipo-create" => cmd_lipo_create(rest),
        "pbxproj-parse" => cmd_pbxproj_parse(rest),
        "ib-compile" => cmd_ib_compile(rest),
        "flutter-codec" => cmd_flutter_codec(rest),
        "rn-prep" => cmd_rn_prep(rest),
        "package-app" => cmd_package_app(rest),
        "linker-probe" => cmd_linker_probe(rest),
        "batch" => cmd_batch(rest, exe_dir),
        "runner-probe" => cmd_runner_probe(rest),
        "release-gate" => cmd_release_gate(rest),
        "mobile-bridge" => apple_cross_core::mobile_bridge::cmd_mobile_bridge(rest),
        "polyglot-build" => apple_cross_core::polyglot_builders::cmd_polyglot_build(rest),
        "formal-verify" => cmd_formal_verify(rest),
        "worker-node" => apple_cross_core::worker_mesh::cmd_worker_node(rest),
        "xpu-cc" => cmd_xpu_cc(rest),
        "rust-gpu-cc" => apple_cross_core::rust_gpu_cc::cmd_rust_gpu_cc(rest),
        other => {
            emit_json_error(&format!("Unknown subcommand: {other}"));
            2
        }
    }
}

fn cmd_formal_verify(args: &[String]) -> i32 {
    let mut lean_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--lean-spec" if i + 1 < args.len() => {
                lean_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            _ => i += 1,
        }
    }
    if lean_path.is_none() {
        let cand = PathBuf::from("formal/VerifiedBackend.lean");
        if cand.is_file() {
            lean_path = Some(cand);
        }
    }
    let rep = apple_cross_core::verified_isa::run_formal_verification_suite(lean_path.as_deref());
    println!("{}", serde_json::to_string(&rep).unwrap_or_default());
    if rep.ok { 0 } else { 1 }
}

fn cmd_xpu_cc(args: &[String]) -> i32 {
    let mut emit_onnx: Option<PathBuf> = None;
    let mut emit_hvx: Option<PathBuf> = None;
    let mut emit_pallas: Option<PathBuf> = None;
    let mut emit_ascendc: Option<PathBuf> = None;
    let mut tile_len: usize = 16;
    let mut corpus_bytes: usize = 262_144;
    let mut probe_only = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--probe" => {
                probe_only = true;
                i += 1;
            }
            "--emit-onnx" if i + 1 < args.len() => {
                emit_onnx = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--emit-hvx" if i + 1 < args.len() => {
                emit_hvx = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--emit-pallas" if i + 1 < args.len() => {
                emit_pallas = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--emit-ascendc" | "--emit-ascend" if i + 1 < args.len() => {
                emit_ascendc = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--tile-len" if i + 1 < args.len() => {
                tile_len = args[i + 1].parse().unwrap_or(16);
                i += 2;
            }
            "--corpus-bytes" if i + 1 < args.len() => {
                corpus_bytes = args[i + 1].parse().unwrap_or(262_144);
                i += 2;
            }
            _ => i += 1,
        }
    }

    if probe_only {
        let rep = apple_cross_core::xpu_cc::probe_xpu_accelerators();
        println!("{}", serde_json::to_string(&rep).unwrap_or_default());
        return 0;
    }

    if let Some(ref op) = emit_onnx {
        match apple_cross_core::xpu_cc::emit_npu_dfa_onnx_model(tile_len) {
            Ok(bytes) => {
                if let Some(p) = op.parent() {
                    if !p.as_os_str().is_empty() {
                        let _ = std::fs::create_dir_all(p);
                    }
                }
                if let Err(e) = std::fs::write(op, &bytes) {
                    emit_json_error(&format!("Failed writing ONNX model {}: {e}", op.display()));
                    return 1;
                }
            }
            Err(e) => {
                emit_json_error(&e);
                return 2;
            }
        }
    }
    if let Some(ref hp) = emit_hvx {
        if let Some(p) = hp.parent() {
            if !p.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(p);
            }
        }
        if let Err(e) = std::fs::write(hp, apple_cross_core::xpu_cc::emit_hexagon_hvx_vlut32_kernel_c()) {
            emit_json_error(&format!("Failed writing Hexagon HVX kernel {}: {e}", hp.display()));
            return 1;
        }
    }
    if let Some(ref pp) = emit_pallas {
        if let Some(p) = pp.parent() {
            if !p.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(p);
            }
        }
        if let Err(e) = std::fs::write(pp, apple_cross_core::xpu_cc::emit_tpu_pallas_dfa_kernel_py()) {
            emit_json_error(&format!("Failed writing TPU Pallas kernel {}: {e}", pp.display()));
            return 1;
        }
    }
    if let Some(ref ap) = emit_ascendc {
        if let Some(p) = ap.parent() {
            if !p.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(p);
            }
        }
        if let Err(e) = std::fs::write(ap, apple_cross_core::xpu_cc::emit_ascend_c_aicore_dfa_kernel_cpp()) {
            emit_json_error(&format!("Failed writing Huawei AscendC kernel {}: {e}", ap.display()));
            return 1;
        }
    }

    let rep = apple_cross_core::xpu_cc::run_xpu_benchmark_and_self_check(corpus_bytes);
    println!("{}", serde_json::to_string(&rep).unwrap_or_default());
    if rep.ok { 0 } else { 1 }
}

/// Executes N `apple-cross-core` subcommands inside a SINGLE process / SINGLE WASI VM instantiation!
fn cmd_batch(args: &[String], exe_dir: &Path) -> i32 {
    let t0 = std::time::Instant::now();
    let mut spec_json = String::new();
    let mut stop_on_error = true;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--spec" | "-f" if i + 1 < args.len() => {
                match std::fs::read_to_string(&args[i + 1]) {
                    Ok(s) => spec_json = s,
                    Err(e) => {
                        emit_json_error(&format!("batch: failed reading {}: {e}", args[i + 1]));
                        return 2;
                    }
                }
                i += 2;
            }
            "--inline" | "-j" if i + 1 < args.len() => {
                spec_json = args[i + 1].clone();
                i += 2;
            }
            "--keep-going" => {
                stop_on_error = false;
                i += 1;
            }
            other => {
                emit_json_error(&format!("batch: unknown flag {other:?}"));
                return 2;
            }
        }
    }
    let cmds: Vec<Vec<String>> = match serde_json::from_str(&spec_json) {
        Ok(v) => v,
        Err(e) => {
            emit_json_error(&format!("batch: expected JSON array of command arrays: {e}"));
            return 2;
        }
    };
    let mut codes = Vec::with_capacity(cmds.len());
    let mut step_ms = Vec::with_capacity(cmds.len());
    let mut final_rc = 0;
    for argv in &cmds {
        if argv.is_empty() {
            continue;
        }
        let ts = std::time::Instant::now();
        #[cfg(target_os = "wasi")]
        let norm_argv: Vec<String> = argv.iter().map(|s| normalize_wasi_host_arg(s)).collect();
        #[cfg(target_os = "wasi")]
        let rc = dispatch_subcommand_once(&norm_argv[0], &norm_argv[1..], exe_dir);
        #[cfg(not(target_os = "wasi"))]
        let rc = dispatch_subcommand_once(&argv[0], &argv[1..], exe_dir);
        step_ms.push((ts.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0);
        codes.push(rc);
        if rc != 0 {
            if final_rc == 0 {
                final_rc = rc;
            }
            if stop_on_error {
                break;
            }
        }
    }
    let summary = json!({
        "ok": final_rc == 0,
        "commands_executed": codes.len(),
        "exit_codes": codes,
        "step_elapsed_ms": step_ms,
        "total_elapsed_ms": t0.elapsed().as_secs_f64() * 1000.0,
    });
    println!("{summary}");
    final_rc
}

fn main() -> ExitCode {
    #[cfg(target_os = "wasi")]
    if let Ok(pwd) = env::var("PWD") {
        let norm_pwd = normalize_wasi_host_arg(pwd.trim());
        if !norm_pwd.is_empty() {
            let _ = env::set_current_dir(&norm_pwd);
        }
    }
    let raw_args: Vec<String> = {
        #[cfg(target_os = "wasi")]
        {
            env::args().map(|a| normalize_wasi_host_arg(&a)).collect()
        }
        #[cfg(not(target_os = "wasi"))]
        {
            env::args().collect()
        }
    };
    let argv0 = raw_args
        .first()
        .map(|s| s.as_str())
        .unwrap_or("apple-cross-core");
    let (invoked_stem, exe_dir) = resolve_invoked_stem_and_dir(argv0);

    // Native argv[0] multicall dispatch (< 0.3ms overhead)
    if !is_core_cli_stem(&invoked_stem) {
        configure_threads(None);
        let user_args = if raw_args.len() > 1 {
            &raw_args[1..]
        } else {
            &[]
        };
        let code = match run_driver_invocation(&invoked_stem, &exe_dir, None, user_args) {
            Ok(rc) => rc,
            Err(e) => {
                eprintln!("[{invoked_stem}] ERROR: {e}");
                1
            }
        };
        return exit_with_code(code);
    }

    if raw_args.len() < 2 {
        emit_json_error(
            "Missing subcommand (expected version, synth-sdks, driver, macho-align, macho-verify, udzo-compress, cache-gc, entitlements-sanitize, certs-inspect, fetch-clt-range, doctor, framework-symlinks, zip-pack, codesign, codesign-adhoc, asc-jwt, plan-pch, dmg-pack, bundle-pipeline, gpu-probe, gpu-bench, gpu-compile, gpu-mega-compile, gpu-swift-scan, gpu-hybrid-compile, gpu-prelink, gpu-direct-link, gpu-build-project, gpu-daemon, sdk-symtab, lsp-bsp, shader-compile, shader-matrix, linker-probe, or batch)",
        );
        return ExitCode::from(2);
    }

    let sub = raw_args[1].as_str();
    let rest = &raw_args[2..];
    let rc = match sub {
        "version" | "--version" | "-V" => {
            let info = json!({
                "ok": true,
                "name": "apple-cross-core",
                "version": ENGINE_VERSION,
                "schema_version": SYNTHESIS_SCHEMA_VERSION,
                "subcommands": [
                    "synth-sdks",
                    "driver",
                    "macho-align",
                    "macho-verify",
                    "udzo-compress",
                    "cache-gc",
                    "entitlements-sanitize",
                    "certs-inspect",
                    "fetch-clt-range",
                    "doctor",
                    "framework-symlinks",
                    "zip-pack",
                    "codesign",
                    "codesign-adhoc",
                    "asc-jwt",
                    "plan-pch",
                    "dmg-pack",
                    "bundle-pipeline",
                    "gpu-probe",
                    "gpu-bench",
                    "gpu-compile",
                    "gpu-mega-compile",
                    "gpu-swift-scan",
                    "gpu-hybrid-compile",
                    "gpu-prelink",
                    "gpu-direct-link",
                    "gpu-build-project",
                    "gpu-daemon",
                    "sdk-symtab",
                    "lsp-bsp",
                    "shader-compile",
                    "shader-matrix",
                    "icon-gen",
                    "car-compile",
                    "pkg-pack",
                    "xcframework-pack",
                    "verify-artifact",
                    "build-lean",
                    "lipo-create",
                    "pbxproj-parse",
                    "ib-compile",
                    "flutter-codec",
                    "rn-prep",
                    "package-app",
                    "build-lean-rust",
                    "linker-probe",
                    "batch",
                    "runner-probe",
                    "release-gate",
                    "mobile-bridge",
                    "polyglot-build",
                    "formal-verify",
                    "worker-node",
                    "xpu-cc",
                    "rust-gpu-cc",
                ]
            });
            println!("{info}");
            0
        }
        "--help" | "-h" | "help" => {
            println!(
                "apple-cross-core {ENGINE_VERSION} (schema={SYNTHESIS_SCHEMA_VERSION})\n\
                 Subcommands (55): version, synth-sdks, driver, macho-align, macho-verify, udzo-compress, cache-gc, entitlements-sanitize, certs-inspect, fetch-clt-range, doctor, framework-symlinks, zip-pack, codesign, codesign-adhoc, asc-jwt, plan-pch, dmg-pack, bundle-pipeline, gpu-probe, gpu-bench, gpu-compile, gpu-mega-compile, gpu-swift-scan, gpu-hybrid-compile, gpu-prelink, gpu-direct-link, gpu-build-project, gpu-daemon, sdk-symtab, lsp-bsp, shader-compile, shader-matrix, icon-gen, car-compile, pkg-pack, xcframework-pack, verify-artifact, build-lean, lipo-create, pbxproj-parse, ib-compile, flutter-codec, rn-prep, package-app, build-lean-rust, linker-probe, batch, runner-probe, release-gate, mobile-bridge, polyglot-build, formal-verify, worker-node, xpu-cc, rust-gpu-cc"
            );
            0
        }
        other => dispatch_subcommand_once(other, rest, &exe_dir),
    };

    exit_with_code(rc)
}

#[cfg(target_os = "wasi")]
fn normalize_wasi_host_arg(raw: &str) -> String {
    let bytes = raw.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && (bytes[2] == 0x5C || bytes[2] == b'/') {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let rest: String = raw[2..].chars().map(|c| if c == '\\' { '/' } else { c }).collect();
        return format!("/{drive}{rest}");
    }
    raw.to_string()
}

#[cfg(test)]
mod tests {
    use super::{is_core_cli_stem, normalize_posix_exit_byte};

    #[test]
    fn exit_code_never_masks_nonzero_to_zero() {
        assert_eq!(normalize_posix_exit_byte(0), 0);
        assert_eq!(normalize_posix_exit_byte(1), 1);
        assert_eq!(normalize_posix_exit_byte(42), 42);
        assert_eq!(normalize_posix_exit_byte(256), 1);
        assert_eq!(normalize_posix_exit_byte(-256), 1);
        assert_eq!(normalize_posix_exit_byte(0x0100_0000), 1);
    }

    #[test]
    fn core_cli_stem_accepts_platform_suffixes_and_rejects_driver_aliases() {
        assert!(is_core_cli_stem("apple-cross-core"));
        assert!(is_core_cli_stem("apple_cross_core"));
        assert!(is_core_cli_stem("apple-cross-core-ios-arm64"));
        assert!(is_core_cli_stem("apple-cross-core-linux-x86_64"));
        assert!(is_core_cli_stem("apple-cross-core-ohos-aarch64"));
        assert!(is_core_cli_stem("apple-cross-core-wasi"));
        assert!(!is_core_cli_stem("apple-cross-core-"));
        assert!(!is_core_cli_stem("apple-cross-core-clang"));
        assert!(!is_core_cli_stem("apple-cross-core-clang++"));
        assert!(!is_core_cli_stem("apple-cross-core-swiftc"));
        assert!(!is_core_cli_stem("apple-cross-core-ld64"));
        assert!(!is_core_cli_stem("apple-cross-core-ld64.lld"));
        assert!(!is_core_cli_stem("ios-arm64-clang"));
        assert!(!is_core_cli_stem("ld64.lld"));
    }
}

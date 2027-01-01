// SPDX-License-Identifier: Apache-2.0
//! Physical hardware ceiling, cgroup v1/v2 CPU quota, `/dev/shm` RAM-disk, CPU SIMD/crypto ISA,
//! and Hardware vs Software GPU capability detector for GitHub Actions & local build runners.

use std::collections::BTreeMap;
use std::env;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(all(unix, not(target_os = "wasi")))]
use std::path::Path;
use std::time::Instant;

use core_macho::gpu_runtime::{GpuBackendPref, GpuEngine, GpuProbeReport};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct RunnerProbeReport {
    pub ok: bool,
    pub host_os: String,
    pub host_arch: String,
    pub is_github_actions: bool,
    pub runner_environment: String,
    pub cpu_model: String,
    pub host_logical_cpus: usize,
    pub cgroup_cpu_quota_vcpus: Option<f64>,
    pub effective_max_vcpus: usize,
    pub total_ram_mib: u64,
    pub available_ram_mib: u64,
    pub shm_tmpfs_total_mib: u64,
    pub shm_tmpfs_free_mib: u64,
    pub ramdisk_recommended: bool,
    pub recommended_ramdisk_dir: Option<String>,
    pub cpu_isa_features: Vec<String>,
    pub recommended_rust_target_cpu: String,
    pub gpu_tier: String,
    pub hardware_gpu_acceleration_active: bool,
    pub software_vulkan_filtered: bool,
    pub active_compute_backend: String,
    pub gpu_probe: GpuProbeReport,
    pub recommended_env: BTreeMap<String, String>,
    pub probe_elapsed_ms: f64,
}

fn detect_cpu_model() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = fs::read_to_string("/proc/cpuinfo") {
            let mut fallback = None;
            for line in raw.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    let key = k.trim();
                    let val = v.trim();
                    if val.is_empty() || val.chars().all(|c| c.is_ascii_digit()) {
                        continue;
                    }
                    if key.eq_ignore_ascii_case("model name") || key.eq_ignore_ascii_case("Model") {
                        return val.to_string();
                    }
                    if fallback.is_none()
                        && (key.eq_ignore_ascii_case("Hardware") || key.eq_ignore_ascii_case("Processor"))
                    {
                        fallback = Some(val.to_string());
                    }
                }
            }
            if let Some(fb) = fallback {
                return fb;
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("/usr/sbin/sysctl")
            .args(["-n", "machdep.cpu.brand_string"])
            .output()
        {
            if out.status.success() {
                let brand = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !brand.is_empty() {
                    return brand;
                }
            }
        }
    }
    if let Ok(id) = env::var("PROCESSOR_IDENTIFIER") {
        let t = id.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    format!("{}-{}", env::consts::ARCH, env::consts::OS)
}

fn detect_cgroup_vcpu_quota() -> Option<f64> {
    #[cfg(target_os = "linux")]
    {
        // cgroup v2: `/sys/fs/cgroup/cpu.max` -> `<quota_us> <period_us>` (or `max 100000`)
        if let Ok(raw) = fs::read_to_string("/sys/fs/cgroup/cpu.max") {
            let mut parts = raw.split_whitespace();
            if let (Some(q_str), Some(p_str)) = (parts.next(), parts.next()) {
                if q_str != "max" {
                    if let (Ok(q), Ok(p)) = (q_str.parse::<f64>(), p_str.parse::<f64>()) {
                        if q > 0.0 && p > 0.0 {
                            return Some((q / p * 100.0).round() / 100.0);
                        }
                    }
                }
            }
        }
        // cgroup v1 fallback
        if let (Ok(q_raw), Ok(p_raw)) = (
            fs::read_to_string("/sys/fs/cgroup/cpu/cpu.cfs_quota_us"),
            fs::read_to_string("/sys/fs/cgroup/cpu/cpu.cfs_period_us"),
        ) {
            if let (Ok(q), Ok(p)) = (q_raw.trim().parse::<f64>(), p_raw.trim().parse::<f64>()) {
                if q > 0.0 && p > 0.0 {
                    return Some((q / p * 100.0).round() / 100.0);
                }
            }
        }
    }
    None
}

fn detect_ram_mib() -> (u64, u64) {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = fs::read_to_string("/proc/meminfo") {
            let mut total_kb = 0u64;
            let mut avail_kb = 0u64;
            let mut free_kb = 0u64;
            for line in raw.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    total_kb = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                    avail_kb = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                } else if let Some(rest) = line.strip_prefix("MemFree:") {
                    free_kb = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                }
            }
            let eff_avail = if avail_kb > 0 { avail_kb } else { free_kb };
            return (total_kb / 1024, eff_avail / 1024);
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("/usr/sbin/sysctl")
            .args(["-n", "hw.memsize"])
            .output()
        {
            if out.status.success() {
                if let Ok(bytes) = String::from_utf8_lossy(&out.stdout).trim().parse::<u64>() {
                    let total_mib = bytes / (1024 * 1024);
                    return (total_mib, (total_mib * 3) / 4);
                }
            }
        }
    }
    (0, 0)
}

#[cfg(all(unix, not(target_os = "wasi")))]
fn detect_shm_tmpfs_mib() -> (u64, u64) {
    let shm = Path::new("/dev/shm");
    if !shm.is_dir() {
        return (0, 0);
    }
    // Zero-unsafe fallback via `df -Pk /dev/shm` so we need zero `libc::statvfs` FFI!
    if let Ok(out) = std::process::Command::new("df")
        .args(["-Pk", "/dev/shm"])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(line) = text.lines().nth(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 4 {
                    let total_kb = cols[1].parse::<u64>().unwrap_or(0);
                    let avail_kb = cols[3].parse::<u64>().unwrap_or(0);
                    return (total_kb / 1024, avail_kb / 1024);
                }
            }
        }
    }
    (0, 0)
}

#[cfg(any(not(unix), target_os = "wasi"))]
fn detect_shm_tmpfs_mib() -> (u64, u64) {
    (0, 0)
}

fn detect_full_cpu_isa() -> (Vec<String>, String) {
    let mut feats: Vec<String> = Vec::new();
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("sse4.2") {
            feats.push("sse4.2".to_string());
        }
        if std::arch::is_x86_feature_detected!("aes") {
            feats.push("aes".to_string());
        }
        if std::arch::is_x86_feature_detected!("pclmulqdq") {
            feats.push("pclmulqdq".to_string());
        }
        if std::arch::is_x86_feature_detected!("avx2") {
            feats.push("avx2".to_string());
        }
        if std::arch::is_x86_feature_detected!("fma") {
            feats.push("fma".to_string());
        }
        if std::arch::is_x86_feature_detected!("bmi2") {
            feats.push("bmi2".to_string());
        }
        if std::arch::is_x86_feature_detected!("sha") {
            feats.push("sha_ni".to_string());
        }
        if std::arch::is_x86_feature_detected!("avx512f") {
            feats.push("avx512f".to_string());
        }
        if std::arch::is_x86_feature_detected!("avx512bw") {
            feats.push("avx512bw".to_string());
        }
        if std::arch::is_x86_feature_detected!("avx512vl") {
            feats.push("avx512vl".to_string());
        }
        if std::arch::is_x86_feature_detected!("avx512vbmi2") {
            feats.push("avx512vbmi2".to_string());
        }
        if std::arch::is_x86_feature_detected!("vaes") {
            feats.push("vaes".to_string());
        }
        if std::arch::is_x86_feature_detected!("vpclmulqdq") {
            feats.push("vpclmulqdq".to_string());
        }
        let target_cpu = if feats.iter().any(|f| f == "avx512bw") {
            "x86-64-v4"
        } else if feats.iter().any(|f| f == "avx2") {
            "x86-64-v3"
        } else {
            "x86-64"
        };
        return (feats, target_cpu.to_string());
    }
    #[cfg(target_arch = "aarch64")]
    {
        feats.push("neon".to_string());
        if std::arch::is_aarch64_feature_detected!("sha2") {
            feats.push("feat_sha256".to_string());
        }
        if std::arch::is_aarch64_feature_detected!("aes") {
            feats.push("aes".to_string());
        }
        if std::arch::is_aarch64_feature_detected!("crc") {
            feats.push("crc32".to_string());
        }
        if std::arch::is_aarch64_feature_detected!("dotprod") {
            feats.push("dotprod".to_string());
        }
        return (feats, "native".to_string());
    }
    #[cfg(target_arch = "wasm32")]
    {
        #[cfg(target_feature = "simd128")]
        feats.push("simd128".to_string());
        #[cfg(target_feature = "bulk-memory")]
        feats.push("bulk-memory".to_string());
        return (feats, "wasm32-simd128".to_string());
    }
    #[allow(unreachable_code)]
    (feats, "native".to_string())
}

pub fn run_runner_probe(skip_gpu_driver: bool) -> RunnerProbeReport {
    let t0 = Instant::now();
    let host_logical = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let quota = detect_cgroup_vcpu_quota();
    let mut eff_vcpus = match quota {
        Some(q) if q >= 1.0 => (q.ceil() as usize).clamp(1, host_logical.max(1)),
        Some(_) => 1,
        None => host_logical.max(1),
    };
    let (total_ram_mib, avail_ram_mib) = detect_ram_mib();
    // Guard against OOM on high-core low-RAM containers (require >= 768 MiB per heavy LTO/Swift job when >4 cores)
    if avail_ram_mib > 0 && eff_vcpus > 4 {
        let ram_cap = ((avail_ram_mib / 768) as usize).max(4);
        if ram_cap < eff_vcpus {
            eff_vcpus = ram_cap;
        }
    }

    let (shm_total_mib, shm_free_mib) = detect_shm_tmpfs_mib();
    let ramdisk_ok = shm_free_mib >= 1536;
    let ramdisk_dir = if ramdisk_ok {
        Some("/dev/shm/apple-cross-work".to_string())
    } else {
        None
    };

    let (isa_feats, rec_cpu) = detect_full_cpu_isa();
    let gpu_rep = if skip_gpu_driver {
        GpuEngine::global().probe_report(GpuBackendPref::Cpu)
    } else {
        GpuEngine::global().probe_report(GpuBackendPref::Auto)
    };

    let hw_gpu_active = gpu_rep.cuda_available
        || gpu_rep.metal_available
        || (gpu_rep.vulkan_available && gpu_rep.vulkan_is_hardware_gpu);
    let sw_vk_filtered = gpu_rep.vulkan_available && !gpu_rep.vulkan_is_hardware_gpu;

    let gpu_tier = if gpu_rep.cuda_available {
        "hardware-cuda"
    } else if gpu_rep.metal_available {
        "hardware-metal-uma"
    } else if gpu_rep.vulkan_available && gpu_rep.vulkan_is_hardware_gpu {
        if gpu_rep.vulkan_is_uma_zero_copy {
            "mobile-vulkan-uma"
        } else {
            "hardware-vulkan"
        }
    } else {
        "cpu-simd-lockstep"
    };

    let is_gha = env::var("GITHUB_ACTIONS")
        .map(|v| v.eq_ignore_ascii_case("true") || v == "1")
        .unwrap_or(false);
    let runner_env = if is_gha {
        let r_os = env::var("RUNNER_OS").unwrap_or_else(|_| env::consts::OS.to_string());
        let r_arch = env::var("RUNNER_ARCH").unwrap_or_else(|_| env::consts::ARCH.to_string());
        format!("github-actions-{r_os}-{r_arch}").to_ascii_lowercase()
    } else {
        format!("local-{}-{}", env::consts::OS, env::consts::ARCH)
    };

    let mut rec_env = BTreeMap::new();
    let v_str = eff_vcpus.to_string();
    rec_env.insert("CMAKE_BUILD_PARALLEL_LEVEL".to_string(), v_str.clone());
    rec_env.insert("CARGO_BUILD_JOBS".to_string(), v_str.clone());
    rec_env.insert("RAYON_NUM_THREADS".to_string(), v_str.clone());
    rec_env.insert("APPLE_CROSS_LLD_THREADS".to_string(), v_str.clone());
    rec_env.insert("APPLE_CROSS_MAX_JOBS".to_string(), v_str.clone());
    rec_env.insert("MAKEFLAGS".to_string(), format!("-j{eff_vcpus}"));
    rec_env.insert(
        "APPLE_CROSS_HOST_RUSTFLAGS".to_string(),
        "-C target-cpu=native -C codegen-units=1".to_string(),
    );
    if let Some(ref rd) = ramdisk_dir {
        rec_env.insert("APPLE_CROSS_RAMDISK_DIR".to_string(), rd.clone());
    }
    let tmp_base = env::var("RUNNER_TEMP").unwrap_or_else(|_| "/tmp".to_string());
    rec_env.insert(
        "NODE_COMPILE_CACHE".to_string(),
        format!("{}/.node-compile-cache", tmp_base.trim_end_matches('/')),
    );

    RunnerProbeReport {
        ok: true,
        host_os: env::consts::OS.to_string(),
        host_arch: env::consts::ARCH.to_string(),
        is_github_actions: is_gha,
        runner_environment: runner_env,
        cpu_model: detect_cpu_model(),
        host_logical_cpus: host_logical,
        cgroup_cpu_quota_vcpus: quota,
        effective_max_vcpus: eff_vcpus,
        total_ram_mib,
        available_ram_mib: avail_ram_mib,
        shm_tmpfs_total_mib: shm_total_mib,
        shm_tmpfs_free_mib: shm_free_mib,
        ramdisk_recommended: ramdisk_ok,
        recommended_ramdisk_dir: ramdisk_dir,
        cpu_isa_features: isa_feats,
        recommended_rust_target_cpu: rec_cpu,
        gpu_tier: gpu_tier.to_string(),
        hardware_gpu_acceleration_active: hw_gpu_active,
        software_vulkan_filtered: sw_vk_filtered,
        active_compute_backend: gpu_rep.selected_backend.clone(),
        gpu_probe: gpu_rep,
        recommended_env: rec_env,
        probe_elapsed_ms: (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
    }
}

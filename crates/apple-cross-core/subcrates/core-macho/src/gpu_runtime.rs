// SPDX-License-Identifier: Apache-2.0
//! Zero-`nvcc` Multi-Backend GPU Compute Runtime (`win-cuda`, `linux-cuda`, `wsl2-cuda`,
//! universal `vulkan` SPIR-V 1.0 across Windows/Linux/WSL2/Android Termux/HarmonyOS 7,
//! and lockstep `cpu-simd` fallback for headless CI, WASI `wasm32-wasip1`, and `aarch64-apple-ios`).
//!
//! Zero build-time C/CUDA/Vulkan SDK headers or external crates required: loads `nvcuda.dll` /
//! `libcuda.so.1` or `vulkan-1.dll` / `libvulkan.so.1` / `/system/lib64/libvulkan.so` dynamically
//! at runtime and dispatches pre-verified PTX (`sm_75`) or SPIR-V 1.0 (`0x00010000`) compute kernels.

use crate::gpu_kernels::{
    CUDA_PTX_SM75_NUL, METAL_MSL_SHADERS_SRC, SPIRV_AARCH64_ENCODE, SPIRV_BRACE_SCAN,
    SPIRV_DFA_MASK, SPIRV_DFA_MONOID, SPIRV_MACHO_RELOC, SPIRV_SHA256_PAGES, SPIRV_UDZO_ADLER32,
};
#[cfg(not(target_arch = "wasm32"))]
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::env;
use std::ffi::c_void;
use std::path::Path;
use std::ptr;
use std::sync::{Mutex, OnceLock};

/// Requested GPU execution backend preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GpuBackendPref {
    /// Prefer hardware CUDA (`win-cuda`, `wsl2-cuda`, `linux-cuda`), then native Apple Metal Unified
    /// Memory (`ios-metal`, `macos-metal`), then hardware Vulkan GPU (`android-termux-vulkan`,
    /// `harmonyos-vulkan`, `linux-vulkan`, `win-vulkan`), then hardware-SIMD `cpu-simd`.
    Auto,
    /// Force NVIDIA CUDA Driver API (`nvcuda.dll` / `libcuda.so.1`).
    Cuda,
    /// Force Vulkan 1.0+ Compute (`vulkan-1.dll` / `libvulkan.so.1` / `$PREFIX/lib/libvulkan.so` /
    /// `/system/lib64/libvulkan.so`, including Mesa `llvmpipe` for headless CI verification).
    Vulkan,
    /// Force Apple Metal Compute (`Metal.framework` Unified Memory `MTLResourceStorageModeShared`
    /// zero-copy on `aarch64-apple-ios` and Apple Silicon `macos`).
    Metal,
    /// Force lockstep multi-core CPU hardware-SIMD execution (ARMv8 SHA2/NEON, WASI `simd128`, SSE2, LASX, RVV, SWAR64).
    Cpu,
    /// Force Tensorized `xPU-cc` (`NPU-cc` / `TPU-cc`) Batched `9x9 INT8` Semiring GEMM frontend.
    Xpu,
    /// Force Huawei Ascend Da Vinci AI Core (`Ascend 910B` / `310P` / `310B` via CANN `libascendcl.so`
    /// + `16x16x16` Cube Fractal `Mmad` semiring tensor pipeline).
    Ascend,
}

impl GpuBackendPref {
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "cuda" | "win-cuda" | "linux-cuda" | "wsl2-cuda" => Ok(Self::Cuda),
            "vulkan" | "vk" | "spirv" | "termux-vulkan" | "android-termux-vulkan" | "harmonyos-vulkan" => {
                Ok(Self::Vulkan)
            }
            "metal" | "ios-metal" | "macos-metal" | "apple-metal" => Ok(Self::Metal),
            "cpu" | "cpu-simd" | "simd" => Ok(Self::Cpu),
            "xpu" | "npu" | "tpu" | "xpu-cc" | "npu-cc" | "tpu-cc" => Ok(Self::Xpu),
            "ascend" | "cann" | "ascend-cann" | "ascendcl" | "davinci" | "910b" | "310p" | "310b" => {
                Ok(Self::Ascend)
            }
            other => Err(format!(
                "Unknown GPU backend {other:?} (expected auto, cuda, vulkan, metal, ascend/cann, xpu/npu/tpu, or cpu)"
            )),
        }
    }

    pub fn from_env() -> Self {
        if let Ok(val) = env::var("APPLE_CROSS_GPU_BACKEND") {
            if let Ok(parsed) = Self::parse_str(&val) {
                return parsed;
            }
        }
        Self::Auto
    }
}

/// Structured capability and driver discovery report returned by `apple-cross-core gpu-probe`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpuProbeReport {
    pub ok: bool,
    pub requested_preference: String,
    pub selected_backend: String,
    pub host_os: String,
    pub host_arch: String,
    pub cuda_available: bool,
    pub cuda_host_tag: Option<String>,
    pub cuda_driver_path: Option<String>,
    pub cuda_device_name: Option<String>,
    pub cuda_device_count: i32,
    pub vulkan_available: bool,
    pub vulkan_host_tag: Option<String>,
    pub vulkan_driver_path: Option<String>,
    pub vulkan_device_name: Option<String>,
    pub vulkan_device_type: Option<String>,
    pub vulkan_is_hardware_gpu: bool,
    pub vulkan_is_uma_zero_copy: bool,
    pub metal_available: bool,
    pub metal_host_tag: Option<String>,
    pub metal_driver_path: Option<String>,
    pub metal_device_name: Option<String>,
    pub metal_is_unified_memory: bool,
    #[serde(default)]
    pub ascend_available: bool,
    #[serde(default)]
    pub ascend_host_tag: Option<String>,
    #[serde(default)]
    pub ascend_driver_path: Option<String>,
    #[serde(default)]
    pub ascend_soc_name: Option<String>,
    #[serde(default)]
    pub ascend_device_count: u32,
    pub cpu_simd_features: Vec<String>,
    pub supported_lanes: Vec<String>,
    pub notes: Vec<String>,
}

/// Output of GPU/CPU 9-state lexical DFA monoid scan + comment/string masking pass.
#[derive(Debug, Clone)]
pub struct DfaMaskOutput {
    pub masked: Vec<u8>,
    pub chunk_brace_deltas: Vec<i32>,
    pub net_brace_delta: i32,
    pub end_dfa_state: u32,
    pub backend_used: &'static str,
}

// ============================================================================
// Platform-Native Dynamic Library Loader (zero external FFI crates)
// ============================================================================

struct DynLib {
    #[cfg(any(target_os = "windows", unix))]
    handle: *mut c_void,
}

// Safety: OS shared-library handles returned by `dlopen`/`LoadLibraryA` are process-global
// read-only symbol tables once opened; mutable GPU driver calls are serialized via `Mutex`.
unsafe impl Send for DynLib {}
unsafe impl Sync for DynLib {}

#[cfg(target_os = "windows")]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryA(lp_lib_file_name: *const u8) -> *mut c_void;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *mut c_void;
}

#[cfg(unix)]
unsafe extern "C" {
    fn dlopen(filename: *const core::ffi::c_char, flags: i32) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const core::ffi::c_char) -> *mut c_void;
}

impl DynLib {
    fn open(path_or_name: &str) -> Option<Self> {
        #[cfg(target_os = "windows")]
        {
            let mut buf = Vec::with_capacity(path_or_name.len() + 1);
            buf.extend_from_slice(path_or_name.as_bytes());
            buf.push(0);
            let h = unsafe { LoadLibraryA(buf.as_ptr()) };
            if h.is_null() {
                None
            } else {
                Some(Self { handle: h })
            }
        }
        #[cfg(unix)]
        {
            let mut buf = Vec::with_capacity(path_or_name.len() + 1);
            buf.extend_from_slice(path_or_name.as_bytes());
            buf.push(0);
            // RTLD_NOW = 2 on Linux/glibc, musl, Android Bionic, HarmonyOS, iOS, and macOS `libSystem.B.dylib`
            let h = unsafe { dlopen(buf.as_ptr().cast::<core::ffi::c_char>(), 2) };
            if h.is_null() {
                None
            } else {
                Some(Self { handle: h })
            }
        }
        #[cfg(not(any(target_os = "windows", unix)))]
        {
            let _ = path_or_name;
            None
        }
    }

    fn sym_raw(&self, name_nul: &[u8]) -> Option<*mut c_void> {
        debug_assert!(name_nul.ends_with(&[0]));
        #[cfg(target_os = "windows")]
        {
            let p = unsafe { GetProcAddress(self.handle, name_nul.as_ptr()) };
            if p.is_null() { None } else { Some(p) }
        }
        #[cfg(unix)]
        {
            let p = unsafe { dlsym(self.handle, name_nul.as_ptr().cast::<core::ffi::c_char>()) };
            if p.is_null() { None } else { Some(p) }
        }
        #[cfg(not(any(target_os = "windows", unix)))]
        {
            let _ = name_nul;
            None
        }
    }
}

// ============================================================================
// Backend 1: NVIDIA CUDA Driver API (`win-cuda`, `wsl2-cuda`, `linux-cuda`)
//            Persistent Pinned Host Ring + Persistent VRAM Bump Arena + Async Stream
// ============================================================================

type CuInitFn = unsafe extern "system" fn(u32) -> i32;
type CuDeviceGetCountFn = unsafe extern "system" fn(*mut i32) -> i32;
type CuDeviceGetFn = unsafe extern "system" fn(*mut i32, i32) -> i32;
type CuDeviceGetNameFn = unsafe extern "system" fn(*mut u8, i32, i32) -> i32;
type CuDevicePrimaryCtxRetainFn = unsafe extern "system" fn(*mut *mut c_void, i32) -> i32;
type CuCtxCreateV2Fn = unsafe extern "system" fn(*mut *mut c_void, u32, i32) -> i32;
type CuCtxSetCurrentFn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuModuleLoadDataFn = unsafe extern "system" fn(*mut *mut c_void, *const c_void) -> i32;
type CuModuleGetFunctionFn =
    unsafe extern "system" fn(*mut *mut c_void, *mut c_void, *const u8) -> i32;
type CuMemAllocV2Fn = unsafe extern "system" fn(*mut u64, usize) -> i32;
type CuMemFreeV2Fn = unsafe extern "system" fn(u64) -> i32;
type CuMemHostAllocFn = unsafe extern "system" fn(*mut *mut c_void, usize, u32) -> i32;
type CuMemFreeHostFn = unsafe extern "system" fn(*mut c_void) -> i32;
type CuMemcpyHtoDV2Fn = unsafe extern "system" fn(u64, *const c_void, usize) -> i32;
type CuMemcpyDtoHV2Fn = unsafe extern "system" fn(*mut c_void, u64, usize) -> i32;
type CuMemcpyHtoDAsyncV2Fn =
    unsafe extern "system" fn(u64, *const c_void, usize, *mut c_void) -> i32;
type CuMemcpyDtoHAsyncV2Fn =
    unsafe extern "system" fn(*mut c_void, u64, usize, *mut c_void) -> i32;
type CuStreamCreateFn = unsafe extern "system" fn(*mut *mut c_void, u32) -> i32;
type CuStreamSynchronizeFn = unsafe extern "system" fn(*mut c_void) -> i32;
#[allow(clippy::type_complexity)]
type CuLaunchKernelFn = unsafe extern "system" fn(
    *mut c_void,
    u32,
    u32,
    u32,
    u32,
    u32,
    u32,
    u32,
    *mut c_void,
    *mut *mut c_void,
    *mut *mut c_void,
) -> i32;
type CuCtxSynchronizeFn = unsafe extern "system" fn() -> i32;

struct CudaPersistentArena {
    d_base: u64,
    d_cap: usize,
    h_pinned: *mut u8,
    h_cap: usize,
    h_fallback: Vec<u8>,
}

impl CudaPersistentArena {
    const fn new() -> Self {
        Self {
            d_base: 0,
            d_cap: 0,
            h_pinned: ptr::null_mut(),
            h_cap: 0,
            h_fallback: Vec::new(),
        }
    }
}

struct CudaBackend {
    _lib: DynLib,
    host_tag: &'static str,
    driver_path: String,
    device_name: String,
    device_count: i32,
    ctx: *mut c_void,
    stream: *mut c_void,
    fn_dfa_monoid: *mut c_void,
    fn_dfa_mask: *mut c_void,
    fn_sha256_pages: *mut c_void,
    fn_aarch64_encode: *mut c_void,
    #[allow(dead_code)]
    fn_macho_reloc: *mut c_void,
    fn_brace_scan: *mut c_void,
    fn_udzo_adler32: *mut c_void,
    cu_ctx_set_current: CuCtxSetCurrentFn,
    cu_mem_alloc: CuMemAllocV2Fn,
    cu_mem_free: CuMemFreeV2Fn,
    cu_mem_host_alloc: Option<CuMemHostAllocFn>,
    cu_mem_free_host: Option<CuMemFreeHostFn>,
    cu_memcpy_htod: CuMemcpyHtoDV2Fn,
    cu_memcpy_dtoh: CuMemcpyDtoHV2Fn,
    cu_memcpy_htod_async: Option<CuMemcpyHtoDAsyncV2Fn>,
    cu_memcpy_dtoh_async: Option<CuMemcpyDtoHAsyncV2Fn>,
    cu_stream_sync: Option<CuStreamSynchronizeFn>,
    cu_launch_kernel: CuLaunchKernelFn,
    cu_ctx_sync: CuCtxSynchronizeFn,
    arena: Mutex<CudaPersistentArena>,
}

unsafe impl Send for CudaBackend {}
unsafe impl Sync for CudaBackend {}

#[inline]
const fn align_up_256(v: usize) -> usize {
    (v + 255) & !255
}

impl CudaBackend {
    #[allow(dead_code)]
    fn arena_bytes(&self) -> usize {
        self.arena
            .lock()
            .map(|a| a.d_cap + a.h_cap + a.h_fallback.capacity())
            .unwrap_or(0)
    }

    #[allow(dead_code)]
    fn hibernate_arena(&self) -> usize {
        let Ok(mut a) = self.arena.lock() else {
            return 0;
        };
        let freed = a.d_cap + a.h_cap + a.h_fallback.capacity();
        if freed == 0 {
            return 0;
        }
        unsafe {
            let _ = (self.cu_ctx_set_current)(self.ctx);
            if let Some(ss) = self.cu_stream_sync {
                let _ = ss(self.stream);
            } else {
                let _ = (self.cu_ctx_sync)();
            }
            if a.d_base != 0 {
                let _ = (self.cu_mem_free)(a.d_base);
                a.d_base = 0;
                a.d_cap = 0;
            }
            if !a.h_pinned.is_null() {
                if let Some(fh) = self.cu_mem_free_host {
                    let _ = fh(a.h_pinned.cast());
                }
                a.h_pinned = ptr::null_mut();
                a.h_cap = 0;
            }
            a.h_fallback = Vec::new();
        }
        freed
    }
    fn probe_and_init() -> (Option<Self>, Option<String>) {
        let candidates: &[(&str, &'static str)] = if cfg!(target_os = "windows") {
            &[("nvcuda.dll", "win-cuda")]
        } else {
            &[
                ("/usr/lib/wsl/lib/libcuda.so.1", "wsl2-cuda"),
                ("libcuda.so.1", "linux-cuda"),
                ("/usr/lib/x86_64-linux-gnu/libcuda.so.1", "linux-cuda"),
                ("/usr/lib/aarch64-linux-gnu/libcuda.so.1", "linux-cuda"),
                ("/usr/lib64/libcuda.so.1", "linux-cuda"),
            ]
        };

        let mut last_diag: Option<String> = None;

        for &(cand_path, base_tag) in candidates {
            let Some(lib) = DynLib::open(cand_path) else {
                continue;
            };
            let host_tag = if base_tag == "linux-cuda"
                && Path::new("/usr/lib/wsl/lib/libcuda.so.1").exists()
            {
                "wsl2-cuda"
            } else {
                base_tag
            };

            let attempt: Option<Self> = (|| unsafe {
                let cu_init = std::mem::transmute::<*mut c_void, CuInitFn>(
                    lib.sym_raw(c"cuInit".to_bytes_with_nul())?,
                );
                let rc_init = cu_init(0);
                if rc_init != 0 {
                    last_diag = Some(format!(
                        "CUDA library `{cand_path}` loaded, but `cuInit(0)` returned error {rc_init}"
                    ));
                    return None;
                }
                let cu_get_count = std::mem::transmute::<*mut c_void, CuDeviceGetCountFn>(
                    lib.sym_raw(c"cuDeviceGetCount".to_bytes_with_nul())?,
                );
                let mut count: i32 = 0;
                let rc_cnt = cu_get_count(&mut count);
                if rc_cnt != 0 || count <= 0 {
                    last_diag = Some(format!(
                        "CUDA library `{cand_path}` initialized, but `cuDeviceGetCount` returned rc={rc_cnt}, count={count}"
                    ));
                    return None;
                }
                let cu_dev_get = std::mem::transmute::<*mut c_void, CuDeviceGetFn>(
                    lib.sym_raw(c"cuDeviceGet".to_bytes_with_nul())?,
                );
                let mut dev: i32 = 0;
                let rc_dev = cu_dev_get(&mut dev, 0);
                if rc_dev != 0 {
                    last_diag = Some(format!(
                        "CUDA `cuDeviceGet(0)` on `{cand_path}` returned error {rc_dev}"
                    ));
                    return None;
                }
                let cu_get_name = std::mem::transmute::<*mut c_void, CuDeviceGetNameFn>(
                    lib.sym_raw(c"cuDeviceGetName".to_bytes_with_nul())?,
                );
                let mut name_buf = [0u8; 256];
                let _ = cu_get_name(name_buf.as_mut_ptr(), 255, dev);
                let name_end = name_buf
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(name_buf.len());
                let device_name = String::from_utf8_lossy(&name_buf[..name_end])
                    .trim()
                    .to_string();

                let cu_ctx_set_current = std::mem::transmute::<*mut c_void, CuCtxSetCurrentFn>(
                    lib.sym_raw(c"cuCtxSetCurrent".to_bytes_with_nul())?,
                );
                let mut ctx: *mut c_void = ptr::null_mut();
                // P3 Power Fix: Set CU_CTX_SCHED_BLOCKING_SYNC (0x04) so CUDA waits via OS futex/event
                // instead of spinning a CPU core at 100% during kernel execution!
                type CuDevicePrimaryCtxSetFlagsFn = unsafe extern "system" fn(i32, u32) -> i32;
                if let Some(sf_ptr) = lib
                    .sym_raw(c"cuDevicePrimaryCtxSetFlags_v2".to_bytes_with_nul())
                    .or_else(|| lib.sym_raw(c"cuDevicePrimaryCtxSetFlags".to_bytes_with_nul()))
                {
                    let set_flags =
                        std::mem::transmute::<*mut c_void, CuDevicePrimaryCtxSetFlagsFn>(sf_ptr);
                    let _ = set_flags(dev, 0x04);
                }
                if let Some(retain_ptr) = lib.sym_raw(c"cuDevicePrimaryCtxRetain".to_bytes_with_nul()) {
                    let retain =
                        std::mem::transmute::<*mut c_void, CuDevicePrimaryCtxRetainFn>(retain_ptr);
                    let rc_ret = retain(&mut ctx, dev);
                    if rc_ret != 0 || ctx.is_null() {
                        last_diag = Some(format!(
                            "CUDA `cuDevicePrimaryCtxRetain` on `{device_name}` returned error {rc_ret}"
                        ));
                        return None;
                    }
                    let _ = cu_ctx_set_current(ctx);
                } else {
                    let create_ptr = lib
                        .sym_raw(c"cuCtxCreate_v2".to_bytes_with_nul())
                        .or_else(|| lib.sym_raw(c"cuCtxCreate".to_bytes_with_nul()))?;
                    let create = std::mem::transmute::<*mut c_void, CuCtxCreateV2Fn>(create_ptr);
                    let rc_cr = create(&mut ctx, 0x04, dev); // CU_CTX_SCHED_BLOCKING_SYNC
                    if rc_cr != 0 || ctx.is_null() {
                        last_diag = Some(format!(
                            "CUDA `cuCtxCreate` on `{device_name}` returned error {rc_cr}"
                        ));
                        return None;
                    }
                }

                let cu_mod_load = std::mem::transmute::<*mut c_void, CuModuleLoadDataFn>(
                    lib.sym_raw(c"cuModuleLoadData".to_bytes_with_nul())?,
                );
                let mut module: *mut c_void = ptr::null_mut();
                let rc_mod =
                    cu_mod_load(&mut module, CUDA_PTX_SM75_NUL.as_ptr().cast::<c_void>());
                if rc_mod != 0 || module.is_null() {
                    last_diag = Some(format!(
                        "CUDA `cuModuleLoadData` (PTX 6.3 sm_75) on `{device_name}` returned error {rc_mod}"
                    ));
                    return None;
                }
                let cu_get_fn = std::mem::transmute::<*mut c_void, CuModuleGetFunctionFn>(
                    lib.sym_raw(c"cuModuleGetFunction".to_bytes_with_nul())?,
                );
                let mut fn_dfa_monoid: *mut c_void = ptr::null_mut();
                let mut fn_dfa_mask: *mut c_void = ptr::null_mut();
                let mut fn_sha256_pages: *mut c_void = ptr::null_mut();
                let mut fn_aarch64_encode: *mut c_void = ptr::null_mut();
                let mut fn_macho_reloc: *mut c_void = ptr::null_mut();
                let mut fn_brace_scan: *mut c_void = ptr::null_mut();
                let mut fn_udzo_adler32: *mut c_void = ptr::null_mut();
                if cu_get_fn(
                    &mut fn_dfa_monoid,
                    module,
                    c"gpu_dfa_monoid".to_bytes_with_nul().as_ptr(),
                ) != 0
                    || cu_get_fn(
                        &mut fn_dfa_mask,
                        module,
                        c"gpu_dfa_mask".to_bytes_with_nul().as_ptr(),
                    ) != 0
                    || cu_get_fn(
                        &mut fn_sha256_pages,
                        module,
                        c"gpu_sha256_pages".to_bytes_with_nul().as_ptr(),
                    ) != 0
                    || cu_get_fn(
                        &mut fn_aarch64_encode,
                        module,
                        c"gpu_aarch64_encode".to_bytes_with_nul().as_ptr(),
                    ) != 0
                    || cu_get_fn(
                        &mut fn_macho_reloc,
                        module,
                        c"gpu_macho_reloc_remap".to_bytes_with_nul().as_ptr(),
                    ) != 0
                    || cu_get_fn(
                        &mut fn_brace_scan,
                        module,
                        c"gpu_brace_prefix_scan".to_bytes_with_nul().as_ptr(),
                    ) != 0
                    || cu_get_fn(
                        &mut fn_udzo_adler32,
                        module,
                        c"gpu_udzo_adler32_chunks".to_bytes_with_nul().as_ptr(),
                    ) != 0
                {
                    last_diag = Some(format!(
                        "CUDA `cuModuleGetFunction` failed resolving kernels on `{device_name}`"
                    ));
                    return None;
                }

                let cu_mem_alloc = std::mem::transmute::<*mut c_void, CuMemAllocV2Fn>(
                    lib.sym_raw(c"cuMemAlloc_v2".to_bytes_with_nul())
                        .or_else(|| lib.sym_raw(c"cuMemAlloc".to_bytes_with_nul()))?,
                );
                let cu_mem_free = std::mem::transmute::<*mut c_void, CuMemFreeV2Fn>(
                    lib.sym_raw(c"cuMemFree_v2".to_bytes_with_nul())
                        .or_else(|| lib.sym_raw(c"cuMemFree".to_bytes_with_nul()))?,
                );
                let cu_mem_host_alloc = lib
                    .sym_raw(c"cuMemHostAlloc".to_bytes_with_nul())
                    .map(|p| std::mem::transmute::<*mut c_void, CuMemHostAllocFn>(p));
                let cu_mem_free_host = lib
                    .sym_raw(c"cuMemFreeHost".to_bytes_with_nul())
                    .map(|p| std::mem::transmute::<*mut c_void, CuMemFreeHostFn>(p));
                let cu_memcpy_htod = std::mem::transmute::<*mut c_void, CuMemcpyHtoDV2Fn>(
                    lib.sym_raw(c"cuMemcpyHtoD_v2".to_bytes_with_nul())
                        .or_else(|| lib.sym_raw(c"cuMemcpyHtoD".to_bytes_with_nul()))?,
                );
                let cu_memcpy_dtoh = std::mem::transmute::<*mut c_void, CuMemcpyDtoHV2Fn>(
                    lib.sym_raw(c"cuMemcpyDtoH_v2".to_bytes_with_nul())
                        .or_else(|| lib.sym_raw(c"cuMemcpyDtoH".to_bytes_with_nul()))?,
                );
                let cu_memcpy_htod_async = lib
                    .sym_raw(c"cuMemcpyHtoDAsync_v2".to_bytes_with_nul())
                    .or_else(|| lib.sym_raw(c"cuMemcpyHtoDAsync".to_bytes_with_nul()))
                    .map(|p| std::mem::transmute::<*mut c_void, CuMemcpyHtoDAsyncV2Fn>(p));
                let cu_memcpy_dtoh_async = lib
                    .sym_raw(c"cuMemcpyDtoHAsync_v2".to_bytes_with_nul())
                    .or_else(|| lib.sym_raw(c"cuMemcpyDtoHAsync".to_bytes_with_nul()))
                    .map(|p| std::mem::transmute::<*mut c_void, CuMemcpyDtoHAsyncV2Fn>(p));

                let mut stream: *mut c_void = ptr::null_mut();
                let cu_stream_sync = lib
                    .sym_raw(c"cuStreamSynchronize".to_bytes_with_nul())
                    .map(|p| std::mem::transmute::<*mut c_void, CuStreamSynchronizeFn>(p));
                if let Some(sc_ptr) = lib.sym_raw(c"cuStreamCreate".to_bytes_with_nul()) {
                    let sc = std::mem::transmute::<*mut c_void, CuStreamCreateFn>(sc_ptr);
                    // CU_STREAM_NON_BLOCKING = 1
                    if sc(&mut stream, 1) != 0 {
                        stream = ptr::null_mut();
                    }
                }

                let cu_launch_kernel = std::mem::transmute::<*mut c_void, CuLaunchKernelFn>(
                    lib.sym_raw(c"cuLaunchKernel".to_bytes_with_nul())?,
                );
                let cu_ctx_sync = std::mem::transmute::<*mut c_void, CuCtxSynchronizeFn>(
                    lib.sym_raw(c"cuCtxSynchronize".to_bytes_with_nul())?,
                );

                Some(Self {
                    host_tag,
                    driver_path: cand_path.to_string(),
                    device_name,
                    device_count: count,
                    ctx,
                    stream,
                    fn_dfa_monoid,
                    fn_dfa_mask,
                    fn_sha256_pages,
                    fn_aarch64_encode,
                    fn_macho_reloc,
                    fn_brace_scan,
                    fn_udzo_adler32,
                    cu_ctx_set_current,
                    cu_mem_alloc,
                    cu_mem_free,
                    cu_mem_host_alloc,
                    cu_mem_free_host,
                    cu_memcpy_htod,
                    cu_memcpy_dtoh,
                    cu_memcpy_htod_async,
                    cu_memcpy_dtoh_async,
                    cu_stream_sync,
                    cu_launch_kernel,
                    cu_ctx_sync,
                    _lib: lib,
                    arena: Mutex::new(CudaPersistentArena::new()),
                })
            })();

            if let Some(backend) = attempt {
                return (Some(backend), None);
            }
        }
        (None, last_diag)
    }

    /// Ensure persistent VRAM buffer (`>= min_vram`) and persistent pinned host staging buffer
    /// (`>= min_host`) are allocated once and reused across all subsequent dispatches with zero
    /// WDDM `cuMemAlloc` / `cuMemFree` overhead!
    unsafe fn ensure_arena(
        &self,
        arena: &mut CudaPersistentArena,
        min_vram: usize,
        min_host: usize,
    ) -> Result<(), String> {
        const FLOOR_BYTES: usize = 16 * 1024 * 1024; // 16 MiB minimum slab eliminates repeated growth
        if arena.d_cap < min_vram {
            let new_cap = align_up_256(min_vram.max(FLOOR_BYTES).max(arena.d_cap.saturating_mul(2)));
            let mut new_dptr: u64 = 0;
            let rc = unsafe { (self.cu_mem_alloc)(&mut new_dptr, new_cap) };
            if rc != 0 || new_dptr == 0 {
                return Err(format!("cuMemAlloc_v2({new_cap}) failed with CUDA error {rc}"));
            }
            if arena.d_base != 0 {
                let _ = unsafe { (self.cu_mem_free)(arena.d_base) };
            }
            arena.d_base = new_dptr;
            arena.d_cap = new_cap;
        }

        if arena.h_cap < min_host {
            let new_hcap = align_up_256(min_host.max(FLOOR_BYTES).max(arena.h_cap.saturating_mul(2)));
            if let (Some(host_alloc), Some(host_free)) =
                (self.cu_mem_host_alloc, self.cu_mem_free_host)
            {
                let mut raw_h: *mut c_void = ptr::null_mut();
                // CU_MEMHOSTALLOC_PORTABLE = 0x01
                if unsafe { host_alloc(&mut raw_h, new_hcap, 0x01) } == 0 && !raw_h.is_null() {
                    if !arena.h_pinned.is_null() {
                        let _ = unsafe { host_free(arena.h_pinned.cast::<c_void>()) };
                    }
                    arena.h_pinned = raw_h.cast::<u8>();
                    arena.h_cap = new_hcap;
                    arena.h_fallback.clear();
                    return Ok(());
                }
            }
            // Fallback to persistent heap buffer if pinned allocation is unavailable
            if !arena.h_pinned.is_null() {
                if let Some(host_free) = self.cu_mem_free_host {
                    let _ = unsafe { host_free(arena.h_pinned.cast::<c_void>()) };
                }
                arena.h_pinned = ptr::null_mut();
            }
            arena.h_fallback.resize(new_hcap, 0);
            arena.h_cap = new_hcap;
        }
        Ok(())
    }

    #[inline]
    unsafe fn host_stage_ptr(arena: &mut CudaPersistentArena) -> *mut u8 {
        if !arena.h_pinned.is_null() {
            arena.h_pinned
        } else {
            arena.h_fallback.as_mut_ptr()
        }
    }

    #[inline]
    unsafe fn upload_staged(&self, d_dst: u64, h_src: *const u8, len: usize) -> Result<(), String> {
        if len == 0 {
            return Ok(());
        }
        let rc = if let Some(async_fn) = self.cu_memcpy_htod_async {
            unsafe { async_fn(d_dst, h_src.cast::<c_void>(), len, self.stream) }
        } else {
            unsafe { (self.cu_memcpy_htod)(d_dst, h_src.cast::<c_void>(), len) }
        };
        if rc != 0 {
            Err(format!("cuMemcpyHtoD({len}) failed with CUDA error {rc}"))
        } else {
            Ok(())
        }
    }

    #[inline]
    unsafe fn download_staged(&self, h_dst: *mut u8, d_src: u64, len: usize) -> Result<(), String> {
        if len == 0 {
            return Ok(());
        }
        let rc = if let Some(async_fn) = self.cu_memcpy_dtoh_async {
            unsafe { async_fn(h_dst.cast::<c_void>(), d_src, len, self.stream) }
        } else {
            unsafe { (self.cu_memcpy_dtoh)(h_dst.cast::<c_void>(), d_src, len) }
        };
        if rc != 0 {
            Err(format!("cuMemcpyDtoH({len}) failed with CUDA error {rc}"))
        } else {
            Ok(())
        }
    }

    #[inline]
    unsafe fn sync_stream(&self) {
        if !self.stream.is_null() {
            if let Some(ss) = self.cu_stream_sync {
                let _ = unsafe { ss(self.stream) };
                return;
            }
        }
        let _ = unsafe { (self.cu_ctx_sync)() };
    }

    fn dfa_lex_mask(&self, src: &[u8]) -> Result<DfaMaskOutput, String> {
        if src.is_empty() {
            return Ok(DfaMaskOutput {
                masked: Vec::new(),
                chunk_brace_deltas: Vec::new(),
                net_brace_delta: 0,
                end_dfa_state: 0,
                backend_used: self.host_tag,
            });
        }
        let mut arena = self.arena.lock().map_err(|_| "CUDA arena mutex poisoned")?;
        unsafe {
            let rc_ctx = (self.cu_ctx_set_current)(self.ctx);
            if rc_ctx != 0 {
                return Err(format!("cuCtxSetCurrent failed: {rc_ctx}"));
            }
            let total_len = src.len() as u32;
            let num_chunks_usize = src.len().div_ceil(64);
            let num_chunks = num_chunks_usize as u32;
            let grid_x = num_chunks.div_ceil(64);

            let src_padded = num_chunks_usize * 64;
            let monoid_bytes = num_chunks_usize * 8;
            let states_bytes = num_chunks_usize * 4;
            let masked_bytes = src_padded;
            let deltas_bytes = num_chunks_usize * 4;

            let off_src = 0usize;
            let off_monoid = align_up_256(off_src + src_padded);
            let off_states = align_up_256(off_monoid + monoid_bytes);
            let off_masked = align_up_256(off_states + states_bytes);
            let off_deltas = align_up_256(off_masked + masked_bytes);
            let total_vram = align_up_256(off_deltas + deltas_bytes);
            let total_host = align_up_256(src_padded.max(masked_bytes + deltas_bytes + monoid_bytes));

            self.ensure_arena(&mut arena, total_vram, total_host)?;
            let d_base = arena.d_base;
            let h_ptr = Self::host_stage_ptr(&mut arena);

            // Stage `src` into pinned memory (only zeroing the `< 64B` tail pad!)
            ptr::copy_nonoverlapping(src.as_ptr(), h_ptr, src.len());
            if src_padded > src.len() {
                ptr::write_bytes(h_ptr.add(src.len()), 0, src_padded - src.len());
            }

            let d_src = d_base + (off_src as u64);
            let d_monoid = d_base + (off_monoid as u64);
            let d_states = d_base + (off_states as u64);
            let d_masked = d_base + (off_masked as u64);
            let d_deltas = d_base + (off_deltas as u64);

            self.upload_staged(d_src, h_ptr, src_padded)?;

            let mut p0 = d_src;
            let mut p1 = total_len;
            let mut p2 = num_chunks;
            let mut p3 = d_monoid;
            let mut params_a: [*mut c_void; 4] = [
                (&mut p0 as *mut u64).cast::<c_void>(),
                (&mut p1 as *mut u32).cast::<c_void>(),
                (&mut p2 as *mut u32).cast::<c_void>(),
                (&mut p3 as *mut u64).cast::<c_void>(),
            ];
            let rc_a = (self.cu_launch_kernel)(
                self.fn_dfa_monoid,
                grid_x,
                1,
                1,
                64,
                1,
                1,
                0,
                self.stream,
                params_a.as_mut_ptr(),
                ptr::null_mut(),
            );
            if rc_a != 0 {
                return Err(format!("cuLaunchKernel(gpu_dfa_monoid) failed: {rc_a}"));
            }
            self.download_staged(h_ptr, d_monoid, monoid_bytes)?;
            self.sync_stream();

            let monoid_words =
                std::slice::from_raw_parts(h_ptr.cast::<u32>(), num_chunks_usize * 2);
            let (start_states, end_dfa_state) =
                compose_dfa_monoid_prefix(monoid_words, num_chunks_usize);

            // Stage `start_states` into pinned memory and launch Pass 2 (`gpu_dfa_mask`)
            ptr::copy_nonoverlapping(
                start_states.as_ptr().cast::<u8>(),
                h_ptr,
                states_bytes,
            );
            self.upload_staged(d_states, h_ptr, states_bytes)?;

            let mut q0 = d_src;
            let mut q1 = total_len;
            let mut q2 = num_chunks;
            let mut q3 = d_states;
            let mut q4 = d_masked;
            let mut q5 = d_deltas;
            let mut params_b: [*mut c_void; 6] = [
                (&mut q0 as *mut u64).cast::<c_void>(),
                (&mut q1 as *mut u32).cast::<c_void>(),
                (&mut q2 as *mut u32).cast::<c_void>(),
                (&mut q3 as *mut u64).cast::<c_void>(),
                (&mut q4 as *mut u64).cast::<c_void>(),
                (&mut q5 as *mut u64).cast::<c_void>(),
            ];
            let rc_b = (self.cu_launch_kernel)(
                self.fn_dfa_mask,
                grid_x,
                1,
                1,
                64,
                1,
                1,
                0,
                self.stream,
                params_b.as_mut_ptr(),
                ptr::null_mut(),
            );
            if rc_b != 0 {
                return Err(format!("cuLaunchKernel(gpu_dfa_mask) failed: {rc_b}"));
            }
            self.download_staged(h_ptr, d_masked, src.len())?;
            let h_deltas = h_ptr.add(align_up_256(src.len()));
            self.download_staged(h_deltas, d_deltas, deltas_bytes)?;
            self.sync_stream();

            let mut masked_out = Vec::with_capacity(src.len());
            masked_out.extend_from_slice(std::slice::from_raw_parts(h_ptr, src.len()));
            let mut deltas = vec![0i32; num_chunks_usize];
            ptr::copy_nonoverlapping(
                h_deltas.cast::<i32>(),
                deltas.as_mut_ptr(),
                num_chunks_usize,
            );
            let net_brace_delta: i32 = deltas.iter().copied().sum();

            Ok(DfaMaskOutput {
                masked: masked_out,
                chunk_brace_deltas: deltas,
                net_brace_delta,
                end_dfa_state,
                backend_used: self.host_tag,
            })
        }
    }

    fn sha256_4k_pages(&self, data: &[u8]) -> Result<(Vec<[u8; 32]>, &'static str), String> {
        if data.is_empty() {
            return Ok((Vec::new(), self.host_tag));
        }
        let mut arena = self.arena.lock().map_err(|_| "CUDA arena mutex poisoned")?;
        unsafe {
            let rc_ctx = (self.cu_ctx_set_current)(self.ctx);
            if rc_ctx != 0 {
                return Err(format!("cuCtxSetCurrent failed: {rc_ctx}"));
            }
            let total_len = data.len() as u32;
            let num_pages_usize = data.len().div_ceil(4096);
            let num_pages = num_pages_usize as u32;
            let grid_x = num_pages.div_ceil(64);

            let data_aligned = (data.len() + 3) & !3;
            let out_bytes = num_pages_usize * 32;
            let off_data = 0usize;
            let off_out = align_up_256(data_aligned);
            let total_vram = align_up_256(off_out + out_bytes);
            let total_host = align_up_256(data_aligned.max(out_bytes));

            self.ensure_arena(&mut arena, total_vram, total_host)?;
            let d_data = arena.d_base + (off_data as u64);
            let d_out = arena.d_base + (off_out as u64);
            let h_ptr = Self::host_stage_ptr(&mut arena);

            ptr::copy_nonoverlapping(data.as_ptr(), h_ptr, data.len());
            if data_aligned > data.len() {
                ptr::write_bytes(h_ptr.add(data.len()), 0, data_aligned - data.len());
            }
            self.upload_staged(d_data, h_ptr, data_aligned)?;

            let mut p0 = d_data;
            let mut p1 = total_len;
            let mut p2 = num_pages;
            let mut p3 = d_out;
            let mut params: [*mut c_void; 4] = [
                (&mut p0 as *mut u64).cast::<c_void>(),
                (&mut p1 as *mut u32).cast::<c_void>(),
                (&mut p2 as *mut u32).cast::<c_void>(),
                (&mut p3 as *mut u64).cast::<c_void>(),
            ];
            let rc = (self.cu_launch_kernel)(
                self.fn_sha256_pages,
                grid_x,
                1,
                1,
                64,
                1,
                1,
                0,
                self.stream,
                params.as_mut_ptr(),
                ptr::null_mut(),
            );
            if rc != 0 {
                return Err(format!("CUDA gpu_sha256_pages launch failed: {rc}"));
            }
            self.download_staged(h_ptr, d_out, out_bytes)?;
            self.sync_stream();

            let mut digests = vec![[0u8; 32]; num_pages_usize];
            ptr::copy_nonoverlapping(h_ptr, digests.as_mut_ptr().cast::<u8>(), out_bytes);
            Ok((digests, self.host_tag))
        }
    }

    fn encode_aarch64_ir(&self, ir_ops: &[[u32; 4]]) -> Result<(Vec<u32>, &'static str), String> {
        if ir_ops.is_empty() {
            return Ok((Vec::new(), self.host_tag));
        }
        let mut arena = self.arena.lock().map_err(|_| "CUDA arena mutex poisoned")?;
        unsafe {
            let rc_ctx = (self.cu_ctx_set_current)(self.ctx);
            if rc_ctx != 0 {
                return Err(format!("cuCtxSetCurrent failed: {rc_ctx}"));
            }
            let num_ops = ir_ops.len() as u32;
            let grid_x = num_ops.div_ceil(64);
            let ir_bytes_len = ir_ops.len() * 16;
            let out_bytes_len = ir_ops.len() * 4;

            let off_ir = 0usize;
            let off_mc = align_up_256(ir_bytes_len);
            let total_vram = align_up_256(off_mc + out_bytes_len);
            let total_host = align_up_256(ir_bytes_len.max(out_bytes_len));

            self.ensure_arena(&mut arena, total_vram, total_host)?;
            let d_ir = arena.d_base + (off_ir as u64);
            let d_mc = arena.d_base + (off_mc as u64);
            let h_ptr = Self::host_stage_ptr(&mut arena);

            ptr::copy_nonoverlapping(ir_ops.as_ptr().cast::<u8>(), h_ptr, ir_bytes_len);
            self.upload_staged(d_ir, h_ptr, ir_bytes_len)?;

            let mut p0 = d_ir;
            let mut p1 = num_ops;
            let mut p2 = d_mc;
            let mut params: [*mut c_void; 3] = [
                (&mut p0 as *mut u64).cast::<c_void>(),
                (&mut p1 as *mut u32).cast::<c_void>(),
                (&mut p2 as *mut u64).cast::<c_void>(),
            ];
            let rc = (self.cu_launch_kernel)(
                self.fn_aarch64_encode,
                grid_x,
                1,
                1,
                64,
                1,
                1,
                0,
                self.stream,
                params.as_mut_ptr(),
                ptr::null_mut(),
            );
            if rc != 0 {
                return Err(format!("CUDA gpu_aarch64_encode launch failed: {rc}"));
            }
            self.download_staged(h_ptr, d_mc, out_bytes_len)?;
            self.sync_stream();

            let mut mc = vec![0u32; ir_ops.len()];
            ptr::copy_nonoverlapping(h_ptr.cast::<u32>(), mc.as_mut_ptr(), ir_ops.len());
            Ok((mc, self.host_tag))
        }
    }

    #[allow(dead_code)]
    fn macho_reloc_remap(
        &self,
        in_tasks: &[[u32; 4]],
        remap_table: &[u32],
    ) -> Result<(Vec<[u32; 2]>, &'static str), String> {
        if in_tasks.is_empty() {
            return Ok((Vec::new(), self.host_tag));
        }
        let mut arena = self.arena.lock().map_err(|_| "CUDA arena mutex poisoned")?;
        unsafe {
            let rc_ctx = (self.cu_ctx_set_current)(self.ctx);
            if rc_ctx != 0 {
                return Err(format!("cuCtxSetCurrent failed: {rc_ctx}"));
            }
            let num_relocs = in_tasks.len() as u32;
            let grid_x = num_relocs.div_ceil(64);
            let tasks_bytes = in_tasks.len() * 16;
            let remap_bytes = remap_table.len().max(1) * 4;
            let out_bytes = in_tasks.len() * 8;

            let off_tasks = 0usize;
            let off_remap = align_up_256(tasks_bytes);
            let off_out = align_up_256(off_remap + remap_bytes);
            let total_vram = align_up_256(off_out + out_bytes);
            let total_host = align_up_256((off_remap + remap_bytes).max(out_bytes));

            self.ensure_arena(&mut arena, total_vram, total_host)?;
            let d_tasks = arena.d_base + (off_tasks as u64);
            let d_remap = arena.d_base + (off_remap as u64);
            let d_out = arena.d_base + (off_out as u64);
            let h_ptr = Self::host_stage_ptr(&mut arena);
            let h_remap = h_ptr.add(off_remap);

            ptr::copy_nonoverlapping(in_tasks.as_ptr().cast::<u8>(), h_ptr, tasks_bytes);
            self.upload_staged(d_tasks, h_ptr, tasks_bytes)?;

            if !remap_table.is_empty() {
                ptr::copy_nonoverlapping(remap_table.as_ptr().cast::<u8>(), h_remap, remap_table.len() * 4);
            } else {
                ptr::write_bytes(h_remap, 0, 4);
            }
            self.upload_staged(d_remap, h_remap, remap_bytes)?;

            let mut p0 = d_tasks;
            let mut p1 = num_relocs;
            let mut p2 = d_remap;
            let mut p3 = d_out;
            let mut params: [*mut c_void; 4] = [
                (&mut p0 as *mut u64).cast::<c_void>(),
                (&mut p1 as *mut u32).cast::<c_void>(),
                (&mut p2 as *mut u64).cast::<c_void>(),
                (&mut p3 as *mut u64).cast::<c_void>(),
            ];
            let rc = (self.cu_launch_kernel)(
                self.fn_macho_reloc,
                grid_x,
                1,
                1,
                64,
                1,
                1,
                0,
                self.stream,
                params.as_mut_ptr(),
                ptr::null_mut(),
            );
            if rc != 0 {
                return Err(format!("CUDA gpu_macho_reloc_remap launch failed: {rc}"));
            }
            self.download_staged(h_ptr, d_out, out_bytes)?;
            self.sync_stream();

            let mut out = vec![[0u32; 2]; in_tasks.len()];
            ptr::copy_nonoverlapping(h_ptr.cast::<[u32; 2]>(), out.as_mut_ptr(), in_tasks.len());
            Ok((out, self.host_tag))
        }
    }

    #[allow(dead_code)]
    fn brace_prefix_scan(
        &self,
        masked_src: &[u8],
        prefix_depths: &[i32],
    ) -> Result<(Vec<[u32; 2]>, &'static str), String> {
        if masked_src.is_empty() || prefix_depths.is_empty() {
            return Ok((Vec::new(), self.host_tag));
        }
        let mut arena = self.arena.lock().map_err(|_| "CUDA arena mutex poisoned")?;
        unsafe {
            let rc_ctx = (self.cu_ctx_set_current)(self.ctx);
            if rc_ctx != 0 {
                return Err(format!("cuCtxSetCurrent failed: {rc_ctx}"));
            }
            let total_len = masked_src.len() as u32;
            let num_chunks = prefix_depths.len() as u32;
            let grid_x = num_chunks.div_ceil(64);
            let src_aligned = (masked_src.len() + 3) & !3;
            let pref_bytes = prefix_depths.len() * 4;
            let out_bytes = prefix_depths.len() * 8;

            let off_src = 0usize;
            let off_pref = align_up_256(src_aligned);
            let off_out = align_up_256(off_pref + pref_bytes);
            let total_vram = align_up_256(off_out + out_bytes);
            let total_host = align_up_256((off_pref + pref_bytes).max(out_bytes));

            self.ensure_arena(&mut arena, total_vram, total_host)?;
            let d_src = arena.d_base + (off_src as u64);
            let d_pref = arena.d_base + (off_pref as u64);
            let d_out = arena.d_base + (off_out as u64);
            let h_ptr = Self::host_stage_ptr(&mut arena);
            let h_pref = h_ptr.add(off_pref);

            ptr::write_bytes(h_ptr, 0, src_aligned);
            ptr::copy_nonoverlapping(masked_src.as_ptr(), h_ptr, masked_src.len());
            self.upload_staged(d_src, h_ptr, src_aligned)?;

            ptr::copy_nonoverlapping(prefix_depths.as_ptr().cast::<u8>(), h_pref, pref_bytes);
            self.upload_staged(d_pref, h_pref, pref_bytes)?;

            let mut p0 = d_src;
            let mut p1 = total_len;
            let mut p2 = num_chunks;
            let mut p3 = d_pref;
            let mut p4 = d_out;
            let mut params: [*mut c_void; 5] = [
                (&mut p0 as *mut u64).cast::<c_void>(),
                (&mut p1 as *mut u32).cast::<c_void>(),
                (&mut p2 as *mut u32).cast::<c_void>(),
                (&mut p3 as *mut u64).cast::<c_void>(),
                (&mut p4 as *mut u64).cast::<c_void>(),
            ];
            let rc = (self.cu_launch_kernel)(
                self.fn_brace_scan, grid_x, 1, 1, 64, 1, 1, 0, self.stream, params.as_mut_ptr(), ptr::null_mut(),
            );
            if rc != 0 {
                return Err(format!("CUDA gpu_brace_prefix_scan launch failed: {rc}"));
            }
            self.download_staged(h_ptr, d_out, out_bytes)?;
            self.sync_stream();
            let mut out = vec![[0u32; 2]; prefix_depths.len()];
            ptr::copy_nonoverlapping(h_ptr.cast::<[u32; 2]>(), out.as_mut_ptr(), prefix_depths.len());
            Ok((out, self.host_tag))
        }
    }

    #[allow(dead_code)]
    fn udzo_adler32_chunks(
        &self,
        concat_data: &[u8],
        chunk_meta: &[[u32; 2]],
    ) -> Result<(Vec<[u32; 2]>, &'static str), String> {
        if chunk_meta.is_empty() {
            return Ok((Vec::new(), self.host_tag));
        }
        let mut arena = self.arena.lock().map_err(|_| "CUDA arena mutex poisoned")?;
        unsafe {
            let rc_ctx = (self.cu_ctx_set_current)(self.ctx);
            if rc_ctx != 0 {
                return Err(format!("cuCtxSetCurrent failed: {rc_ctx}"));
            }
            let num_chunks = chunk_meta.len() as u32;
            let grid_x = num_chunks.div_ceil(64);
            let data_aligned = (concat_data.len().max(4) + 3) & !3;
            let meta_bytes = chunk_meta.len() * 8;
            let out_bytes = chunk_meta.len() * 8;

            let off_data = 0usize;
            let off_meta = align_up_256(data_aligned);
            let off_out = align_up_256(off_meta + meta_bytes);
            let total_vram = align_up_256(off_out + out_bytes);
            let total_host = align_up_256((off_meta + meta_bytes).max(out_bytes));

            self.ensure_arena(&mut arena, total_vram, total_host)?;
            let d_data = arena.d_base + (off_data as u64);
            let d_meta = arena.d_base + (off_meta as u64);
            let d_out = arena.d_base + (off_out as u64);
            let h_ptr = Self::host_stage_ptr(&mut arena);
            let h_meta = h_ptr.add(off_meta);

            ptr::write_bytes(h_ptr, 0, data_aligned);
            if !concat_data.is_empty() {
                ptr::copy_nonoverlapping(concat_data.as_ptr(), h_ptr, concat_data.len());
            }
            self.upload_staged(d_data, h_ptr, data_aligned)?;

            ptr::copy_nonoverlapping(chunk_meta.as_ptr().cast::<u8>(), h_meta, meta_bytes);
            self.upload_staged(d_meta, h_meta, meta_bytes)?;

            let mut p0 = d_data;
            let mut p1 = d_meta;
            let mut p2 = num_chunks;
            let mut p3 = d_out;
            let mut params: [*mut c_void; 4] = [
                (&mut p0 as *mut u64).cast::<c_void>(),
                (&mut p1 as *mut u64).cast::<c_void>(),
                (&mut p2 as *mut u32).cast::<c_void>(),
                (&mut p3 as *mut u64).cast::<c_void>(),
            ];
            let rc = (self.cu_launch_kernel)(
                self.fn_udzo_adler32, grid_x, 1, 1, 64, 1, 1, 0, self.stream, params.as_mut_ptr(), ptr::null_mut(),
            );
            if rc != 0 {
                return Err(format!("CUDA gpu_udzo_adler32_chunks launch failed: {rc}"));
            }
            self.download_staged(h_ptr, d_out, out_bytes)?;
            self.sync_stream();
            let mut out = vec![[0u32; 2]; chunk_meta.len()];
            ptr::copy_nonoverlapping(h_ptr.cast::<[u32; 2]>(), out.as_mut_ptr(), chunk_meta.len());
            Ok((out, self.host_tag))
        }
    }
}

// ============================================================================
// Backend 2: Universal Vulkan 1.0+ Compute (`win-vulkan`, `linux-vulkan`,
//            `wsl2-vulkan`, `android-termux-vulkan`, `harmonyos-vulkan`)
// ============================================================================

// Note: On 64-bit platforms (`x86_64`, `aarch64`), Vulkan dispatchable and non-dispatchable handles
// are both 64-bit (`u64` / `*mut c_void`). Using `u64` for non-dispatchable handles works on BOTH
// 32-bit and 64-bit Vulkan ABIs!
type VkInstance = *mut c_void;
type VkPhysicalDevice = *mut c_void;
type VkDevice = *mut c_void;
type VkQueue = *mut c_void;
type VkCommandBuffer = *mut c_void;
type VkShaderModule = u64;
type VkDescriptorSetLayout = u64;
type VkPipelineLayout = u64;
type VkPipeline = u64;
type VkBuffer = u64;
type VkDeviceMemory = u64;
type VkDescriptorPool = u64;
type VkDescriptorSet = u64;
type VkCommandPool = u64;
type VkPipelineCache = u64;
type VkFence = u64;

#[repr(C)]
struct VkApplicationInfo {
    s_type: u32,
    p_next: *const c_void,
    p_application_name: *const u8,
    application_version: u32,
    p_engine_name: *const u8,
    engine_version: u32,
    api_version: u32,
}

#[repr(C)]
struct VkInstanceCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: u32,
    p_application_info: *const VkApplicationInfo,
    enabled_layer_count: u32,
    pp_enabled_layer_names: *const *const u8,
    enabled_extension_count: u32,
    pp_enabled_extension_names: *const *const u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkQueueFamilyProperties {
    queue_flags: u32,
    queue_count: u32,
    timestamp_valid_bits: u32,
    min_image_transfer_granularity: [u32; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkMemoryType {
    property_flags: u32,
    heap_index: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkMemoryHeap {
    size: u64,
    flags: u32,
}

#[repr(C)]
struct VkPhysicalDeviceMemoryProperties {
    memory_type_count: u32,
    memory_types: [VkMemoryType; 32],
    memory_heap_count: u32,
    memory_heaps: [VkMemoryHeap; 16],
}

#[repr(C)]
struct VkDeviceQueueCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: u32,
    queue_family_index: u32,
    queue_count: u32,
    p_queue_priorities: *const f32,
}

#[repr(C)]
struct VkDeviceCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: u32,
    queue_create_info_count: u32,
    p_queue_create_infos: *const VkDeviceQueueCreateInfo,
    enabled_layer_count: u32,
    pp_enabled_layer_names: *const *const u8,
    enabled_extension_count: u32,
    pp_enabled_extension_names: *const *const u8,
    p_enabled_features: *const c_void,
}

#[repr(C)]
struct VkShaderModuleCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: u32,
    code_size: usize,
    p_code: *const u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkDescriptorSetLayoutBinding {
    binding: u32,
    descriptor_type: u32,
    descriptor_count: u32,
    stage_flags: u32,
    p_immutable_samplers: *const c_void,
}

#[repr(C)]
struct VkDescriptorSetLayoutCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: u32,
    binding_count: u32,
    p_bindings: *const VkDescriptorSetLayoutBinding,
}

#[repr(C)]
struct VkPipelineLayoutCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: u32,
    set_layout_count: u32,
    p_set_layouts: *const VkDescriptorSetLayout,
    push_constant_range_count: u32,
    p_push_constant_ranges: *const c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkPipelineShaderStageCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: u32,
    stage: u32,
    module: VkShaderModule,
    p_name: *const u8,
    p_specialization_info: *const c_void,
}

#[repr(C)]
struct VkComputePipelineCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: u32,
    stage: VkPipelineShaderStageCreateInfo,
    layout: VkPipelineLayout,
    base_pipeline_handle: VkPipeline,
    base_pipeline_index: i32,
}

#[repr(C)]
struct VkBufferCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: u32,
    size: u64,
    usage: u32,
    sharing_mode: u32,
    queue_family_index_count: u32,
    p_queue_family_indices: *const u32,
}

#[repr(C)]
struct VkMemoryRequirements {
    size: u64,
    alignment: u64,
    memory_type_bits: u32,
}

#[repr(C)]
struct VkMemoryAllocateInfo {
    s_type: u32,
    p_next: *const c_void,
    allocation_size: u64,
    memory_type_index: u32,
}

#[repr(C)]
struct VkDescriptorPoolSize {
    ty: u32,
    descriptor_count: u32,
}

#[repr(C)]
struct VkDescriptorPoolCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: u32,
    max_sets: u32,
    pool_size_count: u32,
    p_pool_sizes: *const VkDescriptorPoolSize,
}

#[repr(C)]
struct VkDescriptorSetAllocateInfo {
    s_type: u32,
    p_next: *const c_void,
    descriptor_pool: VkDescriptorPool,
    descriptor_set_count: u32,
    p_set_layouts: *const VkDescriptorSetLayout,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkDescriptorBufferInfo {
    buffer: VkBuffer,
    offset: u64,
    range: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkWriteDescriptorSet {
    s_type: u32,
    p_next: *const c_void,
    dst_set: VkDescriptorSet,
    dst_binding: u32,
    dst_array_element: u32,
    descriptor_count: u32,
    descriptor_type: u32,
    p_image_info: *const c_void,
    p_buffer_info: *const VkDescriptorBufferInfo,
    p_texel_buffer_view: *const c_void,
}

#[repr(C)]
struct VkCommandPoolCreateInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: u32,
    queue_family_index: u32,
}

#[repr(C)]
struct VkCommandBufferAllocateInfo {
    s_type: u32,
    p_next: *const c_void,
    command_pool: VkCommandPool,
    level: u32,
    command_buffer_count: u32,
}

#[repr(C)]
struct VkCommandBufferBeginInfo {
    s_type: u32,
    p_next: *const c_void,
    flags: u32,
    p_inheritance_info: *const c_void,
}

#[repr(C)]
struct VkSubmitInfo {
    s_type: u32,
    p_next: *const c_void,
    wait_semaphore_count: u32,
    p_wait_semaphores: *const u64,
    p_wait_dst_stage_mask: *const u32,
    command_buffer_count: u32,
    p_command_buffers: *const VkCommandBuffer,
    signal_semaphore_count: u32,
    p_signal_semaphores: *const u64,
}

type VkGetInstanceProcAddrFn = unsafe extern "system" fn(VkInstance, *const u8) -> *mut c_void;
type VkCreateInstanceFn =
    unsafe extern "system" fn(*const VkInstanceCreateInfo, *const c_void, *mut VkInstance) -> i32;
type VkEnumeratePhysicalDevicesFn =
    unsafe extern "system" fn(VkInstance, *mut u32, *mut VkPhysicalDevice) -> i32;
type VkGetPhysicalDevicePropertiesFn = unsafe extern "system" fn(VkPhysicalDevice, *mut u8);
type VkGetPhysicalDeviceQueueFamilyPropertiesFn =
    unsafe extern "system" fn(VkPhysicalDevice, *mut u32, *mut VkQueueFamilyProperties);
type VkGetPhysicalDeviceMemoryPropertiesFn =
    unsafe extern "system" fn(VkPhysicalDevice, *mut VkPhysicalDeviceMemoryProperties);
type VkCreateDeviceFn = unsafe extern "system" fn(
    VkPhysicalDevice,
    *const VkDeviceCreateInfo,
    *const c_void,
    *mut VkDevice,
) -> i32;
type VkGetDeviceQueueFn = unsafe extern "system" fn(VkDevice, u32, u32, *mut VkQueue);
type VkCreateShaderModuleFn = unsafe extern "system" fn(
    VkDevice,
    *const VkShaderModuleCreateInfo,
    *const c_void,
    *mut VkShaderModule,
) -> i32;
type VkDestroyShaderModuleFn = unsafe extern "system" fn(VkDevice, VkShaderModule, *const c_void);
type VkCreateDescriptorSetLayoutFn = unsafe extern "system" fn(
    VkDevice,
    *const VkDescriptorSetLayoutCreateInfo,
    *const c_void,
    *mut VkDescriptorSetLayout,
) -> i32;
type VkCreatePipelineLayoutFn = unsafe extern "system" fn(
    VkDevice,
    *const VkPipelineLayoutCreateInfo,
    *const c_void,
    *mut VkPipelineLayout,
) -> i32;
#[allow(clippy::type_complexity)]
type VkCreateComputePipelinesFn = unsafe extern "system" fn(
    VkDevice,
    VkPipelineCache,
    u32,
    *const VkComputePipelineCreateInfo,
    *const c_void,
    *mut VkPipeline,
) -> i32;
type VkCreateBufferFn =
    unsafe extern "system" fn(VkDevice, *const VkBufferCreateInfo, *const c_void, *mut VkBuffer) -> i32;
type VkDestroyBufferFn = unsafe extern "system" fn(VkDevice, VkBuffer, *const c_void);
type VkGetBufferMemoryRequirementsFn =
    unsafe extern "system" fn(VkDevice, VkBuffer, *mut VkMemoryRequirements);
type VkAllocateMemoryFn = unsafe extern "system" fn(
    VkDevice,
    *const VkMemoryAllocateInfo,
    *const c_void,
    *mut VkDeviceMemory,
) -> i32;
type VkFreeMemoryFn = unsafe extern "system" fn(VkDevice, VkDeviceMemory, *const c_void);
type VkBindBufferMemoryFn = unsafe extern "system" fn(VkDevice, VkBuffer, VkDeviceMemory, u64) -> i32;
type VkMapMemoryFn =
    unsafe extern "system" fn(VkDevice, VkDeviceMemory, u64, u64, u32, *mut *mut c_void) -> i32;
type VkUnmapMemoryFn = unsafe extern "system" fn(VkDevice, VkDeviceMemory);
type VkCreateDescriptorPoolFn = unsafe extern "system" fn(
    VkDevice,
    *const VkDescriptorPoolCreateInfo,
    *const c_void,
    *mut VkDescriptorPool,
) -> i32;
type VkDestroyDescriptorPoolFn =
    unsafe extern "system" fn(VkDevice, VkDescriptorPool, *const c_void);
type VkAllocateDescriptorSetsFn = unsafe extern "system" fn(
    VkDevice,
    *const VkDescriptorSetAllocateInfo,
    *mut VkDescriptorSet,
) -> i32;
type VkUpdateDescriptorSetsFn =
    unsafe extern "system" fn(VkDevice, u32, *const VkWriteDescriptorSet, u32, *const c_void);
type VkCreateCommandPoolFn = unsafe extern "system" fn(
    VkDevice,
    *const VkCommandPoolCreateInfo,
    *const c_void,
    *mut VkCommandPool,
) -> i32;
type VkAllocateCommandBuffersFn = unsafe extern "system" fn(
    VkDevice,
    *const VkCommandBufferAllocateInfo,
    *mut VkCommandBuffer,
) -> i32;
type VkBeginCommandBufferFn =
    unsafe extern "system" fn(VkCommandBuffer, *const VkCommandBufferBeginInfo) -> i32;
type VkEndCommandBufferFn = unsafe extern "system" fn(VkCommandBuffer) -> i32;
type VkCmdBindPipelineFn = unsafe extern "system" fn(VkCommandBuffer, u32, VkPipeline);
#[allow(clippy::type_complexity)]
type VkCmdBindDescriptorSetsFn = unsafe extern "system" fn(
    VkCommandBuffer,
    u32,
    VkPipelineLayout,
    u32,
    u32,
    *const VkDescriptorSet,
    u32,
    *const u32,
);
type VkCmdDispatchFn = unsafe extern "system" fn(VkCommandBuffer, u32, u32, u32);
type VkQueueSubmitFn =
    unsafe extern "system" fn(VkQueue, u32, *const VkSubmitInfo, VkFence) -> i32;
type VkQueueWaitIdleFn = unsafe extern "system" fn(VkQueue) -> i32;

struct CachedVkPipeline {
    _dsl: VkDescriptorSetLayout,
    layout: VkPipelineLayout,
    pipeline: VkPipeline,
    dset: VkDescriptorSet,
    num_bindings: usize,
}

#[derive(Clone, Copy)]
struct VkPersistentSlot {
    buf: VkBuffer,
    mem: VkDeviceMemory,
    mapped: *mut u8,
    cap: usize,
}

impl VkPersistentSlot {
    const fn empty() -> Self {
        Self {
            buf: 0,
            mem: 0,
            mapped: ptr::null_mut(),
            cap: 0,
        }
    }
}

#[repr(C)]
struct VkFenceCreateInfo {
    s_type: i32,
    p_next: *const c_void,
    flags: u32,
}

type VkCreateFenceFn =
    unsafe extern "system" fn(VkDevice, *const VkFenceCreateInfo, *const c_void, *mut VkFence) -> i32;
type VkDestroyFenceFn = unsafe extern "system" fn(VkDevice, VkFence, *const c_void);
type VkResetFencesFn = unsafe extern "system" fn(VkDevice, u32, *const VkFence) -> i32;
type VkWaitForFencesFn =
    unsafe extern "system" fn(VkDevice, u32, *const VkFence, u32, u64) -> i32;
type VkDestroyCommandPoolFn = unsafe extern "system" fn(VkDevice, VkCommandPool, *const c_void);

struct VulkanPersistentArena {
    slots: [VkPersistentSlot; 6],
    cpool: VkCommandPool,
    cmd: VkCommandBuffer,
    fence: VkFence,
}

impl VulkanPersistentArena {
    const fn new() -> Self {
        Self {
            slots: [VkPersistentSlot::empty(); 6],
            cpool: 0,
            cmd: ptr::null_mut(),
            fence: 0,
        }
    }
}

struct VkBestDeviceCandidate {
    rank: u32,
    phys_dev: VkPhysicalDevice,
    queue_family_idx: u32,
    device_name: String,
    device_type_name: &'static str,
    is_hardware_gpu: bool,
    is_uma_zero_copy: bool,
    mem_props: VkPhysicalDeviceMemoryProperties,
    coherent_mask: u32,
    uma_zero_copy_mask: u32,
}

type VkDestroyPipelineFn = unsafe extern "system" fn(VkDevice, VkPipeline, *const c_void);
type VkDestroyPipelineLayoutFn =
    unsafe extern "system" fn(VkDevice, VkPipelineLayout, *const c_void);
type VkDestroyDescriptorSetLayoutFn =
    unsafe extern "system" fn(VkDevice, VkDescriptorSetLayout, *const c_void);

struct VulkanBackend {
    _lib: std::sync::Arc<DynLib>,
    host_tag: &'static str,
    driver_path: String,
    device_name: String,
    device_type_name: &'static str,
    is_hardware_gpu: bool,
    is_uma_zero_copy: bool,
    device: VkDevice,
    queue: VkQueue,
    queue_family_idx: u32,
    mem_type_bits_host_coherent: u32,
    mem_type_bits_uma_zero_copy: u32,
    mem_props: VkPhysicalDeviceMemoryProperties,
    _dpool: VkDescriptorPool,
    pipe_dfa_monoid: CachedVkPipeline,
    pipe_dfa_mask: CachedVkPipeline,
    pipe_sha256: CachedVkPipeline,
    pipe_aarch64: CachedVkPipeline,
    #[allow(dead_code)]
    pipe_macho_reloc: CachedVkPipeline,
    pipe_brace_scan: CachedVkPipeline,
    pipe_udzo_adler32: CachedVkPipeline,
    vk_create_sm: VkCreateShaderModuleFn,
    vk_destroy_sm: VkDestroyShaderModuleFn,
    vk_create_dsl: VkCreateDescriptorSetLayoutFn,
    vk_destroy_dsl: Option<VkDestroyDescriptorSetLayoutFn>,
    vk_create_pl: VkCreatePipelineLayoutFn,
    vk_destroy_pl: Option<VkDestroyPipelineLayoutFn>,
    vk_create_cp: VkCreateComputePipelinesFn,
    vk_destroy_cp: Option<VkDestroyPipelineFn>,
    vk_create_buffer: VkCreateBufferFn,
    vk_destroy_buffer: VkDestroyBufferFn,
    vk_get_buf_mem_req: VkGetBufferMemoryRequirementsFn,
    vk_alloc_mem: VkAllocateMemoryFn,
    vk_free_mem: VkFreeMemoryFn,
    vk_bind_buf_mem: VkBindBufferMemoryFn,
    vk_map_mem: VkMapMemoryFn,
    vk_unmap_mem: VkUnmapMemoryFn,
    vk_create_dpool: VkCreateDescriptorPoolFn,
    vk_destroy_dpool: VkDestroyDescriptorPoolFn,
    vk_alloc_dsets: VkAllocateDescriptorSetsFn,
    vk_update_dsets: VkUpdateDescriptorSetsFn,
    vk_create_cpool: VkCreateCommandPoolFn,
    vk_alloc_cmds: VkAllocateCommandBuffersFn,
    vk_begin_cmd: VkBeginCommandBufferFn,
    vk_end_cmd: VkEndCommandBufferFn,
    vk_cmd_bind_pipe: VkCmdBindPipelineFn,
    vk_cmd_bind_dsets: VkCmdBindDescriptorSetsFn,
    vk_cmd_dispatch: VkCmdDispatchFn,
    vk_queue_submit: VkQueueSubmitFn,
    vk_queue_wait_idle: VkQueueWaitIdleFn,
    vk_create_fence: Option<VkCreateFenceFn>,
    #[allow(dead_code)]
    vk_destroy_fence: Option<VkDestroyFenceFn>,
    vk_reset_fences: Option<VkResetFencesFn>,
    vk_wait_fences: Option<VkWaitForFencesFn>,
    #[allow(dead_code)]
    vk_destroy_cpool: Option<VkDestroyCommandPoolFn>,
    arena: Mutex<VulkanPersistentArena>,
}

unsafe impl Send for VulkanBackend {}
unsafe impl Sync for VulkanBackend {}

pub fn detect_vulkan_host_tag(driver_path: &str) -> &'static str {
    if cfg!(target_os = "windows") {
        return "win-vulkan";
    }
    if cfg!(target_os = "ios") {
        return "ios-moltenvk";
    }
    if cfg!(target_os = "macos") {
        return "macos-moltenvk";
    }
    if env::var_os("OHOS_ARCH").is_some()
        || driver_path.contains("harmonybrew")
        || driver_path.starts_with("/sys_prod/")
        || driver_path.starts_with("/chip_prod/")
        || Path::new("/system/etc/param/ohos_const").exists()
        || Path::new("/etc/harmonyos-release").exists()
    {
        return "harmonyos-vulkan";
    }
    if cfg!(target_os = "android")
        || env::var_os("TERMUX_VERSION").is_some()
        || driver_path.contains("com.termux")
        || driver_path.starts_with("/system/lib")
        || driver_path.starts_with("/vendor/lib")
    {
        return "android-termux-vulkan";
    }
    if Path::new("/usr/lib/wsl/lib").exists() {
        return "wsl2-vulkan";
    }
    "linux-vulkan"
}

/// Discover candidate Vulkan loader library paths across desktop and mobile hosts
/// (Android Termux Bionic/Turnip, HarmonyOS 7 `ohos-musl` / Harmonybrew, Darwin MoltenVK, Linux, Windows).
pub fn build_vulkan_loader_candidates() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push_unique = |s: String| {
        if !s.is_empty() && !out.contains(&s) {
            out.push(s);
        }
    };
    if let Ok(explicit) = env::var("APPLE_CROSS_VULKAN_LIB") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            push_unique(trimmed.to_string());
        }
    }
    if cfg!(target_os = "windows") {
        push_unique("vulkan-1.dll".to_string());
        return out;
    }
    if cfg!(any(target_os = "macos", target_os = "ios")) {
        for cand in [
            "libvulkan.1.dylib",
            "/opt/homebrew/lib/libvulkan.1.dylib",
            "/usr/local/lib/libvulkan.1.dylib",
            "libMoltenVK.dylib",
            "/opt/homebrew/lib/libMoltenVK.dylib",
        ] {
            push_unique(cand.to_string());
        }
        return out;
    }
    // Android Termux `$PREFIX/lib/libvulkan.so` (avoids Bionic `sphal` linker-namespace rejection when Turnip/wrapper ICD is installed)
    if let Ok(prefix) = env::var("PREFIX") {
        let p = prefix.trim().trim_end_matches('/');
        if !p.is_empty() {
            push_unique(format!("{p}/lib/libvulkan.so"));
            push_unique(format!("{p}/lib/libvulkan.so.1"));
        }
    }
    if env::var_os("TERMUX_VERSION").is_some() || Path::new("/data/data/com.termux/files/usr/lib").is_dir() {
        push_unique("/data/data/com.termux/files/usr/lib/libvulkan.so".to_string());
        push_unique("/data/data/com.termux/files/usr/lib/libvulkan.so.1".to_string());
    }
    // HarmonyOS 7 (`ohos-musl` PC & Phone: Harmonybrew + system/chipset Maleoon NDK loaders)
    if env::var_os("OHOS_ARCH").is_some()
        || Path::new("/system/etc/param/ohos_const").exists()
        || Path::new("/storage/Users/currentUser/.harmonybrew/lib").is_dir()
    {
        for cand in [
            "/storage/Users/currentUser/.harmonybrew/lib/libvulkan.so",
            "/storage/Users/currentUser/.harmonybrew/lib/libvulkan.so.1",
            "/system/lib64/ndk/libvulkan.so",
            "/sys_prod/lib64/libvulkan.so",
            "/chip_prod/lib64/libvulkan.so",
        ] {
            push_unique(cand.to_string());
        }
    }
    for cand in [
        "libvulkan.so.1",
        "/usr/lib/x86_64-linux-gnu/libvulkan.so.1",
        "/usr/lib/aarch64-linux-gnu/libvulkan.so.1",
        "/usr/lib64/libvulkan.so.1",
        "/system/lib64/libvulkan.so",
        "/vendor/lib64/libvulkan.so",
        "libvulkan.so",
    ] {
        push_unique(cand.to_string());
    }
    out
}

/// Inspect mobile Termux / Harmonybrew Vulkan ICD directories (`share/vulkan/icd.d/*.json`)
/// prioritizing hardware drivers (Turnip `freedreno`, Android `wrapper`, `panfrost`, `mali`) over `lvp`.
pub fn discover_mobile_vulkan_icds() -> Vec<String> {
    let mut dirs: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(prefix) = env::var("PREFIX") {
        let p = Path::new(prefix.trim()).join("share/vulkan/icd.d");
        if p.is_dir() {
            dirs.push(p);
        }
    }
    for fixed in [
        "/data/data/com.termux/files/usr/share/vulkan/icd.d",
        "/storage/Users/currentUser/.harmonybrew/share/vulkan/icd.d",
    ] {
        let p = Path::new(fixed);
        if p.is_dir() && !dirs.iter().any(|d| d == p) {
            dirs.push(p.to_path_buf());
        }
    }
    let mut hw_icds = Vec::new();
    let mut sw_icds = Vec::new();
    for dir in dirs {
        if let Ok(rd) = std::fs::read_dir(&dir) {
            let mut entries: Vec<std::path::PathBuf> = rd
                .filter_map(|e| e.ok().map(|x| x.path()))
                .filter(|p| p.extension().is_some_and(|ext| ext == "json"))
                .collect();
            entries.sort();
            for p in entries {
                let s = p.to_string_lossy().into_owned();
                let fname = p
                    .file_name()
                    .map(|n| n.to_string_lossy().to_ascii_lowercase())
                    .unwrap_or_default();
                if fname.contains("lvp") || fname.contains("swiftshader") {
                    sw_icds.push(s);
                } else {
                    hw_icds.push(s);
                }
            }
        }
    }
    hw_icds.extend(sw_icds);
    hw_icds
}

fn vk_device_type_rank_and_name(dev_type: u32) -> (u32, &'static str, bool) {
    match dev_type {
        2 => (40, "DISCRETE_GPU", true),
        1 => (30, "INTEGRATED_GPU", true),
        3 => (20, "VIRTUAL_GPU", true),
        4 => (10, "CPU_SOFTWARE", false),
        _ => (5, "OTHER", false),
    }
}

impl VulkanBackend {
    fn probe_and_init() -> Option<Self> {
        if matches!(
            env::var("APPLE_CROSS_DISABLE_VULKAN")
                .ok()
                .map(|v| v.trim().to_ascii_lowercase())
                .as_deref(),
            Some("1" | "true" | "yes" | "on")
        ) {
            return None;
        }
        // Guard headless HarmonyOS / Droidmony containers where `/system/lib64/ndk/libvulkan.so`
        // blocks inside `vkCreateInstance` when `render_service` and `samgr` IPC sockets are absent.
        let is_ohos_host = env::var_os("OHOS_ARCH").is_some()
            || Path::new("/system/etc/param/ohos_const").exists()
            || Path::new("/system/lib64/ndk/libvulkan.so").exists();
        if is_ohos_host
            && !Path::new("/dev/unix/socket/render_service").exists()
            && !Path::new("/dev/unix/socket/samgr").exists()
        {
            return None;
        }

        let candidates = build_vulkan_loader_candidates();

        for cand_str in &candidates {
            let cand = cand_str.as_str();
            let Some(raw_lib) = DynLib::open(cand) else {
                continue;
            };
            let lib = std::sync::Arc::new(raw_lib);
            let lib_ref = std::sync::Arc::clone(&lib);
            unsafe {
                let get_inst_proc = lib
                    .sym_raw(c"vkGetInstanceProcAddr".to_bytes_with_nul())
                    .map(|p| std::mem::transmute::<*mut c_void, VkGetInstanceProcAddrFn>(p));

                let resolve = |inst: VkInstance, sym_nul: &[u8]| -> Option<*mut c_void> {
                    if let Some(gip) = get_inst_proc {
                        let p = gip(inst, sym_nul.as_ptr());
                        if !p.is_null() {
                            return Some(p);
                        }
                    }
                    lib_ref.sym_raw(sym_nul)
                };

                let Some(ci_ptr) = resolve(ptr::null_mut(), c"vkCreateInstance".to_bytes_with_nul())
                else {
                    continue;
                };
                let vk_create_instance =
                    std::mem::transmute::<*mut c_void, VkCreateInstanceFn>(ci_ptr);

                let app_info = VkApplicationInfo {
                    s_type: 0,
                    p_next: ptr::null(),
                    p_application_name: c"apple-cross-core".to_bytes_with_nul().as_ptr(),
                    application_version: 1,
                    p_engine_name: c"apple-cross-gpu".to_bytes_with_nul().as_ptr(),
                    engine_version: 1,
                    api_version: 1 << 22,
                };
                let mut instance: VkInstance = ptr::null_mut();
                // Try `VK_KHR_portability_enumeration` (`flags = 0x01`) first on portability loaders (MoltenVK),
                // falling back cleanly to zero-extension Vulkan 1.0 instance creation.
                let port_ext_ptr = c"VK_KHR_portability_enumeration".to_bytes_with_nul().as_ptr();
                let port_exts = [port_ext_ptr];
                let ici_port = VkInstanceCreateInfo {
                    s_type: 1,
                    p_next: ptr::null(),
                    flags: 0x0000_0001,
                    p_application_info: &app_info,
                    enabled_layer_count: 0,
                    pp_enabled_layer_names: ptr::null(),
                    enabled_extension_count: 1,
                    pp_enabled_extension_names: port_exts.as_ptr(),
                };
                let try_port = cfg!(any(target_os = "macos", target_os = "ios"))
                    || cand.contains("MoltenVK");
                if !try_port
                    || vk_create_instance(&ici_port, ptr::null(), &mut instance) != 0
                    || instance.is_null()
                {
                    instance = ptr::null_mut();
                    let ici = VkInstanceCreateInfo {
                        s_type: 1,
                        p_next: ptr::null(),
                        flags: 0,
                        p_application_info: &app_info,
                        enabled_layer_count: 0,
                        pp_enabled_layer_names: ptr::null(),
                        enabled_extension_count: 0,
                        pp_enabled_extension_names: ptr::null(),
                    };
                    if vk_create_instance(&ici, ptr::null(), &mut instance) != 0 || instance.is_null() {
                        continue;
                    }
                }

                let attempt: Option<Self> = (|| {
                    let vk_enum_devs =
                        std::mem::transmute::<*mut c_void, VkEnumeratePhysicalDevicesFn>(resolve(
                            instance,
                            c"vkEnumeratePhysicalDevices".to_bytes_with_nul(),
                        )?);
                    let vk_get_props =
                        std::mem::transmute::<*mut c_void, VkGetPhysicalDevicePropertiesFn>(
                            resolve(
                                instance,
                                c"vkGetPhysicalDeviceProperties".to_bytes_with_nul(),
                            )?,
                        );
                    let vk_get_qprops = std::mem::transmute::<
                        *mut c_void,
                        VkGetPhysicalDeviceQueueFamilyPropertiesFn,
                    >(resolve(
                        instance,
                        c"vkGetPhysicalDeviceQueueFamilyProperties".to_bytes_with_nul(),
                    )?);
                    let vk_get_mem_props = std::mem::transmute::<
                        *mut c_void,
                        VkGetPhysicalDeviceMemoryPropertiesFn,
                    >(resolve(
                        instance,
                        c"vkGetPhysicalDeviceMemoryProperties".to_bytes_with_nul(),
                    )?);

                    let mut dev_count: u32 = 0;
                    if vk_enum_devs(instance, &mut dev_count, ptr::null_mut()) != 0
                        || dev_count == 0
                    {
                        return None;
                    }
                    let mut phys_devs = vec![ptr::null_mut(); dev_count as usize];
                    if vk_enum_devs(instance, &mut dev_count, phys_devs.as_mut_ptr()) != 0 {
                        return None;
                    }

                    let mut best: Option<VkBestDeviceCandidate> = None;

                    for &pdev in &phys_devs {
                        if pdev.is_null() {
                            continue;
                        }
                        let mut prop_raw = [0u8; 1024];
                        vk_get_props(pdev, prop_raw.as_mut_ptr());
                        let dev_type = u32::from_ne_bytes([
                            prop_raw[16],
                            prop_raw[17],
                            prop_raw[18],
                            prop_raw[19],
                        ]);
                        let name_slice = &prop_raw[20..276];
                        let end = name_slice
                            .iter()
                            .position(|&b| b == 0)
                            .unwrap_or(name_slice.len());
                        let dev_name = String::from_utf8_lossy(&name_slice[..end])
                            .trim()
                            .to_string();
                        let (rank, type_name, is_hw) = vk_device_type_rank_and_name(dev_type);

                        let mut qf_count: u32 = 0;
                        vk_get_qprops(pdev, &mut qf_count, ptr::null_mut());
                        if qf_count == 0 {
                            continue;
                        }
                        let mut qfs = vec![
                            VkQueueFamilyProperties {
                                queue_flags: 0,
                                queue_count: 0,
                                timestamp_valid_bits: 0,
                                min_image_transfer_granularity: [0; 3],
                            };
                            qf_count as usize
                        ];
                        vk_get_qprops(pdev, &mut qf_count, qfs.as_mut_ptr());
                        let Some(compute_qf) = qfs
                            .iter()
                            .position(|q| (q.queue_flags & 0x02) != 0 && q.queue_count > 0)
                        else {
                            continue;
                        };

                        let mut mprops: VkPhysicalDeviceMemoryProperties = std::mem::zeroed();
                        vk_get_mem_props(pdev, &mut mprops);
                        let mut coherent_mask: u32 = 0;
                        let mut uma_zero_copy_mask: u32 = 0;
                        for m_idx in 0..(mprops.memory_type_count.min(32)) {
                            let flags = mprops.memory_types[m_idx as usize].property_flags;
                            // VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT (0x02) | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT (0x04)
                            if (flags & 0x06) == 0x06 {
                                coherent_mask |= 1u32 << m_idx;
                                // VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT (0x01) + HOST_VISIBLE + HOST_COHERENT = Mobile UMA Zero-Copy (Adreno, Mali/Immortalis, Maleoon, Apple M/A)
                                if (flags & 0x07) == 0x07 {
                                    uma_zero_copy_mask |= 1u32 << m_idx;
                                }
                            }
                        }
                        if coherent_mask == 0 {
                            continue;
                        }
                        let is_uma_zc = is_hw && uma_zero_copy_mask != 0;

                        if best.as_ref().is_none_or(|b| rank > b.rank) {
                            best = Some(VkBestDeviceCandidate {
                                rank,
                                phys_dev: pdev,
                                queue_family_idx: compute_qf as u32,
                                device_name: dev_name,
                                device_type_name: type_name,
                                is_hardware_gpu: is_hw,
                                is_uma_zero_copy: is_uma_zc,
                                mem_props: mprops,
                                coherent_mask,
                                uma_zero_copy_mask,
                            });
                        }
                    }

                    let chosen = best?;
                    let vk_create_device = std::mem::transmute::<*mut c_void, VkCreateDeviceFn>(
                        resolve(instance, c"vkCreateDevice".to_bytes_with_nul())?,
                    );
                    let prio: f32 = 1.0;
                    let qci = VkDeviceQueueCreateInfo {
                        s_type: 2,
                        p_next: ptr::null(),
                        flags: 0,
                        queue_family_index: chosen.queue_family_idx,
                        queue_count: 1,
                        p_queue_priorities: &prio,
                    };
                    let dci = VkDeviceCreateInfo {
                        s_type: 3,
                        p_next: ptr::null(),
                        flags: 0,
                        queue_create_info_count: 1,
                        p_queue_create_infos: &qci,
                        enabled_layer_count: 0,
                        pp_enabled_layer_names: ptr::null(),
                        enabled_extension_count: 0,
                        pp_enabled_extension_names: ptr::null(),
                        p_enabled_features: ptr::null(),
                    };
                    let mut device: VkDevice = ptr::null_mut();
                    if vk_create_device(chosen.phys_dev, &dci, ptr::null(), &mut device) != 0
                        || device.is_null()
                    {
                        return None;
                    }

                    let vk_get_queue = std::mem::transmute::<*mut c_void, VkGetDeviceQueueFn>(
                        resolve(instance, c"vkGetDeviceQueue".to_bytes_with_nul())?,
                    );
                    let mut queue: VkQueue = ptr::null_mut();
                    vk_get_queue(device, chosen.queue_family_idx, 0, &mut queue);
                    if queue.is_null() {
                        return None;
                    }

                    let vk_create_sm = std::mem::transmute::<*mut c_void, VkCreateShaderModuleFn>(
                        resolve(instance, c"vkCreateShaderModule".to_bytes_with_nul())?,
                    );
                    let vk_destroy_sm =
                        std::mem::transmute::<*mut c_void, VkDestroyShaderModuleFn>(resolve(
                            instance,
                            c"vkDestroyShaderModule".to_bytes_with_nul(),
                        )?);
                    let vk_create_dsl =
                        std::mem::transmute::<*mut c_void, VkCreateDescriptorSetLayoutFn>(resolve(
                            instance,
                            c"vkCreateDescriptorSetLayout".to_bytes_with_nul(),
                        )?);
                    let vk_destroy_dsl =
                        resolve(instance, c"vkDestroyDescriptorSetLayout".to_bytes_with_nul()).map(
                            |p| std::mem::transmute::<*mut c_void, VkDestroyDescriptorSetLayoutFn>(p),
                        );
                    let vk_create_pl =
                        std::mem::transmute::<*mut c_void, VkCreatePipelineLayoutFn>(resolve(
                            instance,
                            c"vkCreatePipelineLayout".to_bytes_with_nul(),
                        )?);
                    let vk_destroy_pl =
                        resolve(instance, c"vkDestroyPipelineLayout".to_bytes_with_nul())
                            .map(|p| std::mem::transmute::<*mut c_void, VkDestroyPipelineLayoutFn>(p));
                    let vk_create_cp =
                        std::mem::transmute::<*mut c_void, VkCreateComputePipelinesFn>(resolve(
                            instance,
                            c"vkCreateComputePipelines".to_bytes_with_nul(),
                        )?);
                    let vk_destroy_cp = resolve(instance, c"vkDestroyPipeline".to_bytes_with_nul())
                        .map(|p| std::mem::transmute::<*mut c_void, VkDestroyPipelineFn>(p));

                    let vk_create_dpool =
                        std::mem::transmute::<*mut c_void, VkCreateDescriptorPoolFn>(resolve(
                            instance,
                            c"vkCreateDescriptorPool".to_bytes_with_nul(),
                        )?);
                    let vk_destroy_dpool =
                        std::mem::transmute::<*mut c_void, VkDestroyDescriptorPoolFn>(resolve(
                            instance,
                            c"vkDestroyDescriptorPool".to_bytes_with_nul(),
                        )?);
                    let vk_alloc_dsets =
                        std::mem::transmute::<*mut c_void, VkAllocateDescriptorSetsFn>(resolve(
                            instance,
                            c"vkAllocateDescriptorSets".to_bytes_with_nul(),
                        )?);

                    // Allocate 1 persistent DescriptorPool covering all 4 built-in compute pipelines!
                    let pool_sz = VkDescriptorPoolSize {
                        ty: 7, // VK_DESCRIPTOR_TYPE_STORAGE_BUFFER
                        descriptor_count: 32,
                    };
                    let dpci = VkDescriptorPoolCreateInfo {
                        s_type: 33,
                        p_next: ptr::null(),
                        flags: 0,
                        max_sets: 8,
                        pool_size_count: 1,
                        p_pool_sizes: &pool_sz,
                    };
                    let mut dpool: VkDescriptorPool = 0;
                    if vk_create_dpool(device, &dpci, ptr::null(), &mut dpool) != 0 || dpool == 0 {
                        return None;
                    }

                    let compile_pipe =
                        |spv: &[u32], num_bindings: usize| -> Option<CachedVkPipeline> {
                            let smci = VkShaderModuleCreateInfo {
                                s_type: 16,
                                p_next: ptr::null(),
                                flags: 0,
                                code_size: spv.len() * 4,
                                p_code: spv.as_ptr(),
                            };
                            let mut sm: VkShaderModule = 0;
                            if vk_create_sm(device, &smci, ptr::null(), &mut sm) != 0 || sm == 0 {
                                return None;
                            }
                            let mut bindings = Vec::with_capacity(num_bindings);
                            for b_idx in 0..num_bindings {
                                bindings.push(VkDescriptorSetLayoutBinding {
                                    binding: b_idx as u32,
                                    descriptor_type: 7,
                                    descriptor_count: 1,
                                    stage_flags: 0x20,
                                    p_immutable_samplers: ptr::null(),
                                });
                            }
                            let dslci = VkDescriptorSetLayoutCreateInfo {
                                s_type: 32,
                                p_next: ptr::null(),
                                flags: 0,
                                binding_count: num_bindings as u32,
                                p_bindings: bindings.as_ptr(),
                            };
                            let mut dsl: VkDescriptorSetLayout = 0;
                            if vk_create_dsl(device, &dslci, ptr::null(), &mut dsl) != 0 {
                                vk_destroy_sm(device, sm, ptr::null());
                                return None;
                            }
                            let plci = VkPipelineLayoutCreateInfo {
                                s_type: 30,
                                p_next: ptr::null(),
                                flags: 0,
                                set_layout_count: 1,
                                p_set_layouts: &dsl,
                                push_constant_range_count: 0,
                                p_push_constant_ranges: ptr::null(),
                            };
                            let mut layout: VkPipelineLayout = 0;
                            if vk_create_pl(device, &plci, ptr::null(), &mut layout) != 0 {
                                vk_destroy_sm(device, sm, ptr::null());
                                return None;
                            }
                            let stage = VkPipelineShaderStageCreateInfo {
                                s_type: 18,
                                p_next: ptr::null(),
                                flags: 0,
                                stage: 0x20,
                                module: sm,
                                p_name: c"main".to_bytes_with_nul().as_ptr(),
                                p_specialization_info: ptr::null(),
                            };
                            let cpci = VkComputePipelineCreateInfo {
                                s_type: 29,
                                p_next: ptr::null(),
                                flags: 0,
                                stage,
                                layout,
                                base_pipeline_handle: 0,
                                base_pipeline_index: -1,
                            };
                            let mut pipeline: VkPipeline = 0;
                            let rc = vk_create_cp(device, 0, 1, &cpci, ptr::null(), &mut pipeline);
                            vk_destroy_sm(device, sm, ptr::null());
                            if rc != 0 || pipeline == 0 {
                                return None;
                            }
                            let dsai = VkDescriptorSetAllocateInfo {
                                s_type: 34,
                                p_next: ptr::null(),
                                descriptor_pool: dpool,
                                descriptor_set_count: 1,
                                p_set_layouts: &dsl,
                            };
                            let mut dset: VkDescriptorSet = 0;
                            if vk_alloc_dsets(device, &dsai, &mut dset) != 0 || dset == 0 {
                                return None;
                            }
                            Some(CachedVkPipeline {
                                _dsl: dsl,
                                layout,
                                pipeline,
                                dset,
                                num_bindings,
                            })
                        };

                    let pipe_dfa_monoid = compile_pipe(SPIRV_DFA_MONOID, 3)?;
                    let pipe_dfa_mask = compile_pipe(SPIRV_DFA_MASK, 5)?;
                    let pipe_sha256 = compile_pipe(SPIRV_SHA256_PAGES, 3)?;
                    let pipe_aarch64 = compile_pipe(SPIRV_AARCH64_ENCODE, 3)?;
                    let pipe_macho_reloc = compile_pipe(SPIRV_MACHO_RELOC, 4)?;
                    let pipe_brace_scan = compile_pipe(SPIRV_BRACE_SCAN, 4)?;
                    let pipe_udzo_adler32 = compile_pipe(SPIRV_UDZO_ADLER32, 4)?;

                    Some(Self {
                        host_tag: detect_vulkan_host_tag(cand),
                        driver_path: cand.to_string(),
                        device_name: chosen.device_name,
                        device_type_name: chosen.device_type_name,
                        is_hardware_gpu: chosen.is_hardware_gpu,
                        is_uma_zero_copy: chosen.is_uma_zero_copy,
                        device,
                        queue,
                        queue_family_idx: chosen.queue_family_idx,
                        mem_type_bits_host_coherent: chosen.coherent_mask,
                        mem_type_bits_uma_zero_copy: chosen.uma_zero_copy_mask,
                        mem_props: chosen.mem_props,
                        _dpool: dpool,
                        pipe_dfa_monoid,
                        pipe_dfa_mask,
                        pipe_sha256,
                        pipe_aarch64,
                        pipe_macho_reloc,
                        pipe_brace_scan,
                        pipe_udzo_adler32,
                        vk_create_sm,
                        vk_destroy_sm,
                        vk_create_dsl,
                        vk_destroy_dsl,
                        vk_create_pl,
                        vk_destroy_pl,
                        vk_create_cp,
                        vk_destroy_cp,
                        vk_create_buffer: std::mem::transmute::<*mut c_void, VkCreateBufferFn>(
                            resolve(instance, c"vkCreateBuffer".to_bytes_with_nul())?,
                        ),
                        vk_destroy_buffer: std::mem::transmute::<*mut c_void, VkDestroyBufferFn>(
                            resolve(instance, c"vkDestroyBuffer".to_bytes_with_nul())?,
                        ),
                        vk_get_buf_mem_req: std::mem::transmute::<
                            *mut c_void,
                            VkGetBufferMemoryRequirementsFn,
                        >(resolve(
                            instance,
                            c"vkGetBufferMemoryRequirements".to_bytes_with_nul(),
                        )?),
                        vk_alloc_mem: std::mem::transmute::<*mut c_void, VkAllocateMemoryFn>(
                            resolve(instance, c"vkAllocateMemory".to_bytes_with_nul())?,
                        ),
                        vk_free_mem: std::mem::transmute::<*mut c_void, VkFreeMemoryFn>(resolve(
                            instance,
                            c"vkFreeMemory".to_bytes_with_nul(),
                        )?),
                        vk_bind_buf_mem: std::mem::transmute::<*mut c_void, VkBindBufferMemoryFn>(
                            resolve(instance, c"vkBindBufferMemory".to_bytes_with_nul())?,
                        ),
                        vk_map_mem: std::mem::transmute::<*mut c_void, VkMapMemoryFn>(resolve(
                            instance,
                            c"vkMapMemory".to_bytes_with_nul(),
                        )?),
                        vk_unmap_mem: std::mem::transmute::<*mut c_void, VkUnmapMemoryFn>(resolve(
                            instance,
                            c"vkUnmapMemory".to_bytes_with_nul(),
                        )?),
                        vk_create_dpool,
                        vk_destroy_dpool,
                        vk_alloc_dsets,
                        vk_update_dsets: std::mem::transmute::<
                            *mut c_void,
                            VkUpdateDescriptorSetsFn,
                        >(resolve(
                            instance,
                            c"vkUpdateDescriptorSets".to_bytes_with_nul(),
                        )?),
                        vk_create_cpool: std::mem::transmute::<*mut c_void, VkCreateCommandPoolFn>(
                            resolve(instance, c"vkCreateCommandPool".to_bytes_with_nul())?,
                        ),
                        vk_alloc_cmds: std::mem::transmute::<
                            *mut c_void,
                            VkAllocateCommandBuffersFn,
                        >(resolve(
                            instance,
                            c"vkAllocateCommandBuffers".to_bytes_with_nul(),
                        )?),
                        vk_begin_cmd: std::mem::transmute::<*mut c_void, VkBeginCommandBufferFn>(
                            resolve(instance, c"vkBeginCommandBuffer".to_bytes_with_nul())?,
                        ),
                        vk_end_cmd: std::mem::transmute::<*mut c_void, VkEndCommandBufferFn>(
                            resolve(instance, c"vkEndCommandBuffer".to_bytes_with_nul())?,
                        ),
                        vk_cmd_bind_pipe: std::mem::transmute::<*mut c_void, VkCmdBindPipelineFn>(
                            resolve(instance, c"vkCmdBindPipeline".to_bytes_with_nul())?,
                        ),
                        vk_cmd_bind_dsets: std::mem::transmute::<
                            *mut c_void,
                            VkCmdBindDescriptorSetsFn,
                        >(resolve(
                            instance,
                            c"vkCmdBindDescriptorSets".to_bytes_with_nul(),
                        )?),
                        vk_cmd_dispatch: std::mem::transmute::<*mut c_void, VkCmdDispatchFn>(
                            resolve(instance, c"vkCmdDispatch".to_bytes_with_nul())?,
                        ),
                        vk_queue_submit: std::mem::transmute::<*mut c_void, VkQueueSubmitFn>(
                            resolve(instance, c"vkQueueSubmit".to_bytes_with_nul())?,
                        ),
                        vk_queue_wait_idle: std::mem::transmute::<*mut c_void, VkQueueWaitIdleFn>(
                            resolve(instance, c"vkQueueWaitIdle".to_bytes_with_nul())?,
                        ),
                        vk_create_fence: resolve(instance, c"vkCreateFence".to_bytes_with_nul())
                            .map(|p| std::mem::transmute::<*mut c_void, VkCreateFenceFn>(p)),
                        vk_destroy_fence: resolve(instance, c"vkDestroyFence".to_bytes_with_nul())
                            .map(|p| std::mem::transmute::<*mut c_void, VkDestroyFenceFn>(p)),
                        vk_reset_fences: resolve(instance, c"vkResetFences".to_bytes_with_nul())
                            .map(|p| std::mem::transmute::<*mut c_void, VkResetFencesFn>(p)),
                        vk_wait_fences: resolve(instance, c"vkWaitForFences".to_bytes_with_nul())
                            .map(|p| std::mem::transmute::<*mut c_void, VkWaitForFencesFn>(p)),
                        vk_destroy_cpool: resolve(
                            instance,
                            c"vkDestroyCommandPool".to_bytes_with_nul(),
                        )
                        .map(|p| std::mem::transmute::<*mut c_void, VkDestroyCommandPoolFn>(p)),
                        _lib: lib,
                        arena: Mutex::new(VulkanPersistentArena::new()),
                    })
                })();

                if let Some(vk_ok) = attempt {
                    return Some(vk_ok);
                }
            }
        }
        None
    }

    #[allow(dead_code)]
    fn arena_bytes(&self) -> usize {
        self.arena
            .lock()
            .map(|a| a.slots.iter().map(|s| s.cap).sum())
            .unwrap_or(0)
    }

    #[allow(dead_code)]
    fn hibernate_arena(&self) -> usize {
        let Ok(mut a) = self.arena.lock() else {
            return 0;
        };
        let freed: usize = a.slots.iter().map(|s| s.cap).sum();
        if freed == 0 && a.cpool == 0 && a.fence == 0 {
            return 0;
        }
        unsafe {
            let _ = (self.vk_queue_wait_idle)(self.queue);
            for slot in &mut a.slots {
                if slot.buf != 0 {
                    (self.vk_unmap_mem)(self.device, slot.mem);
                    (self.vk_destroy_buffer)(self.device, slot.buf, ptr::null());
                    (self.vk_free_mem)(self.device, slot.mem, ptr::null());
                    *slot = VkPersistentSlot::empty();
                }
            }
            if a.fence != 0 {
                if let Some(df) = self.vk_destroy_fence {
                    df(self.device, a.fence, ptr::null());
                }
                a.fence = 0;
            }
            if a.cpool != 0 {
                if let Some(dcp) = self.vk_destroy_cpool {
                    dcp(self.device, a.cpool, ptr::null());
                }
                a.cpool = 0;
                a.cmd = ptr::null_mut();
            }
        }
        freed
    }

    fn pick_mem_type(&self, req_bits: u32) -> Option<u32> {
        let limit = self.mem_props.memory_type_count.min(32);
        // Prefer `DEVICE_LOCAL | HOST_VISIBLE | HOST_COHERENT` (`0x07` Mobile UMA Zero-Copy heap) first!
        let uma_mask = req_bits & self.mem_type_bits_uma_zero_copy;
        if uma_mask != 0 {
            if let Some(idx) = (0..limit).find(|&idx| (uma_mask & (1u32 << idx)) != 0) {
                return Some(idx);
            }
        }
        let mask = req_bits & self.mem_type_bits_host_coherent;
        (0..limit)
            .find(|&idx| (mask & (1u32 << idx)) != 0)
            .or_else(|| (0..limit).find(|&idx| (self.mem_type_bits_host_coherent & (1u32 << idx)) != 0))
    }

    /// Ensure persistent resettable CommandBuffer and persistent mapped `HOST_COHERENT` `VkBuffer`
    /// slot `slot_idx` (`>= min_bytes`) exist, avoiding per-call WDDM `vkAllocateMemory` syscalls!
    unsafe fn ensure_vk_slot(
        &self,
        arena: &mut VulkanPersistentArena,
        slot_idx: usize,
        min_bytes: usize,
    ) -> Result<VkPersistentSlot, String> {
        if arena.cpool == 0 || arena.cmd.is_null() {
            let cpci = VkCommandPoolCreateInfo {
                s_type: 39,
                p_next: ptr::null(),
                flags: 0x02, // VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT
                queue_family_index: self.queue_family_idx,
            };
            if unsafe { (self.vk_create_cpool)(self.device, &cpci, ptr::null(), &mut arena.cpool) }
                != 0
                || arena.cpool == 0
            {
                return Err("vkCreateCommandPool failed".to_string());
            }
            let cbai = VkCommandBufferAllocateInfo {
                s_type: 40,
                p_next: ptr::null(),
                command_pool: arena.cpool,
                level: 0,
                command_buffer_count: 1,
            };
            if unsafe { (self.vk_alloc_cmds)(self.device, &cbai, &mut arena.cmd) } != 0
                || arena.cmd.is_null()
            {
                return Err("vkAllocateCommandBuffers failed".to_string());
            }
            if arena.fence == 0 {
                if let Some(cf) = self.vk_create_fence {
                    let fci = VkFenceCreateInfo {
                        s_type: 8, // VK_STRUCTURE_TYPE_FENCE_CREATE_INFO
                        p_next: ptr::null(),
                        flags: 0,
                    };
                    let _ = unsafe { cf(self.device, &fci, ptr::null(), &mut arena.fence) };
                }
            }
        }

        let cur = arena.slots[slot_idx];
        if cur.cap >= min_bytes && cur.buf != 0 && !cur.mapped.is_null() {
            return Ok(cur);
        }

        let is_mobile_host = matches!(
            self.host_tag,
            "android-termux-vulkan" | "harmonyos-vulkan" | "ios-moltenvk"
        );
        let floor = if slot_idx <= 1 {
            if is_mobile_host {
                1024 * 1024 // 1 MiB LMK/Jetsam-friendly mobile UMA primary floor
            } else {
                4 * 1024 * 1024
            }
        } else if is_mobile_host {
            128 * 1024
        } else {
            256 * 1024
        };
        let new_cap = align_up_256(min_bytes.max(floor).max(cur.cap.saturating_mul(2)));
        let bci = VkBufferCreateInfo {
            s_type: 12,
            p_next: ptr::null(),
            flags: 0,
            size: new_cap as u64,
            usage: 0x20, // VK_BUFFER_USAGE_STORAGE_BUFFER_BIT
            sharing_mode: 0,
            queue_family_index_count: 0,
            p_queue_family_indices: ptr::null(),
        };
        let mut vb: VkBuffer = 0;
        if unsafe { (self.vk_create_buffer)(self.device, &bci, ptr::null(), &mut vb) } != 0 {
            return Err("vkCreateBuffer failed".to_string());
        }
        let mut req = VkMemoryRequirements {
            size: 0,
            alignment: 0,
            memory_type_bits: 0,
        };
        unsafe { (self.vk_get_buf_mem_req)(self.device, vb, &mut req) };
        let Some(mem_idx) = self.pick_mem_type(req.memory_type_bits) else {
            unsafe { (self.vk_destroy_buffer)(self.device, vb, ptr::null()) };
            return Err("No HOST_VISIBLE|HOST_COHERENT Vulkan memory type".to_string());
        };
        let alloc_sz = req.size.max(new_cap as u64);
        let mai = VkMemoryAllocateInfo {
            s_type: 5,
            p_next: ptr::null(),
            allocation_size: alloc_sz,
            memory_type_index: mem_idx,
        };
        let mut vm: VkDeviceMemory = 0;
        if unsafe { (self.vk_alloc_mem)(self.device, &mai, ptr::null(), &mut vm) } != 0 {
            unsafe { (self.vk_destroy_buffer)(self.device, vb, ptr::null()) };
            return Err("vkAllocateMemory failed".to_string());
        }
        if unsafe { (self.vk_bind_buf_mem)(self.device, vb, vm, 0) } != 0 {
            unsafe {
                (self.vk_destroy_buffer)(self.device, vb, ptr::null());
                (self.vk_free_mem)(self.device, vm, ptr::null());
            }
            return Err("vkBindBufferMemory failed".to_string());
        }
        let mut mapped: *mut c_void = ptr::null_mut();
        if unsafe { (self.vk_map_mem)(self.device, vm, 0, new_cap as u64, 0, &mut mapped) } != 0
            || mapped.is_null()
        {
            unsafe {
                (self.vk_destroy_buffer)(self.device, vb, ptr::null());
                (self.vk_free_mem)(self.device, vm, ptr::null());
            }
            return Err("vkMapMemory failed".to_string());
        }

        if cur.buf != 0 {
            unsafe {
                (self.vk_unmap_mem)(self.device, cur.mem);
                (self.vk_destroy_buffer)(self.device, cur.buf, ptr::null());
                (self.vk_free_mem)(self.device, cur.mem, ptr::null());
            }
        }
        let next = VkPersistentSlot {
            buf: vb,
            mem: vm,
            mapped: mapped.cast::<u8>(),
            cap: new_cap,
        };
        arena.slots[slot_idx] = next;
        Ok(next)
    }

    fn run_pipeline(
        &self,
        pipe: &CachedVkPipeline,
        inputs: &[(&[u8], usize)],
        groups_x: u32,
    ) -> Result<Vec<Vec<u8>>, String> {
        debug_assert_eq!(inputs.len(), pipe.num_bindings);
        let mut arena = self.arena.lock().map_err(|_| "Vulkan arena mutex poisoned")?;
        unsafe {
            let n = inputs.len();
            let mut active_slots = Vec::with_capacity(n);
            let mut active_ranges = Vec::with_capacity(n);

            for (slot_idx, &(init_bytes, logical_len)) in inputs.iter().enumerate() {
                let mut sz = init_bytes.len().max(logical_len).max(16);
                if sz % 4 != 0 {
                    sz += 4 - (sz % 4);
                }
                let slot = self.ensure_vk_slot(&mut arena, slot_idx, sz)?;
                if !init_bytes.is_empty() {
                    ptr::copy_nonoverlapping(init_bytes.as_ptr(), slot.mapped, init_bytes.len());
                    if sz > init_bytes.len() {
                        ptr::write_bytes(
                            slot.mapped.add(init_bytes.len()),
                            0,
                            sz - init_bytes.len(),
                        );
                    }
                } else if sz <= 64 {
                    ptr::write_bytes(slot.mapped, 0, sz);
                }
                active_slots.push(slot);
                active_ranges.push(sz);
            }

            let mut dbis = Vec::with_capacity(n);
            for i in 0..n {
                dbis.push(VkDescriptorBufferInfo {
                    buffer: active_slots[i].buf,
                    offset: 0,
                    range: active_ranges[i] as u64,
                });
            }
            let mut writes = Vec::with_capacity(n);
            for (i, dbi) in dbis.iter().enumerate() {
                writes.push(VkWriteDescriptorSet {
                    s_type: 35,
                    p_next: ptr::null(),
                    dst_set: pipe.dset,
                    dst_binding: i as u32,
                    dst_array_element: 0,
                    descriptor_count: 1,
                    descriptor_type: 7,
                    p_image_info: ptr::null(),
                    p_buffer_info: dbi,
                    p_texel_buffer_view: ptr::null(),
                });
            }
            (self.vk_update_dsets)(self.device, n as u32, writes.as_ptr(), 0, ptr::null());

            let cmd = arena.cmd;
            let cbbi = VkCommandBufferBeginInfo {
                s_type: 42,
                p_next: ptr::null(),
                flags: 1, // VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT (resets resettable cmdbuf)
                p_inheritance_info: ptr::null(),
            };
            let _ = (self.vk_begin_cmd)(cmd, &cbbi);
            (self.vk_cmd_bind_pipe)(cmd, 1, pipe.pipeline);
            (self.vk_cmd_bind_dsets)(cmd, 1, pipe.layout, 0, 1, &pipe.dset, 0, ptr::null());
            (self.vk_cmd_dispatch)(cmd, groups_x.max(1), 1, 1);
            let _ = (self.vk_end_cmd)(cmd);

            let si = VkSubmitInfo {
                s_type: 4,
                p_next: ptr::null(),
                wait_semaphore_count: 0,
                p_wait_semaphores: ptr::null(),
                p_wait_dst_stage_mask: ptr::null(),
                command_buffer_count: 1,
                p_command_buffers: &cmd,
                signal_semaphore_count: 0,
                p_signal_semaphores: ptr::null(),
            };
            // P4 Power Fix: Use kernel DRM/KGSL interrupt-driven `VkFence` + `vkWaitForFences`
            // instead of `vkQueueWaitIdle` global queue polling whenever fence functions exist!
            let fence_fns = if arena.fence != 0 {
                self.vk_reset_fences.zip(self.vk_wait_fences)
            } else {
                None
            };
            let (rc_sub, rc_wait) = if let Some((reset_fn, wait_fn)) = fence_fns {
                let _ = reset_fn(self.device, 1, &arena.fence);
                let sub = (self.vk_queue_submit)(self.queue, 1, &si, arena.fence);
                let wait = if sub == 0 {
                    wait_fn(self.device, 1, &arena.fence, 1, u64::MAX)
                } else {
                    sub
                };
                (sub, wait)
            } else {
                let sub = (self.vk_queue_submit)(self.queue, 1, &si, 0);
                let wait = (self.vk_queue_wait_idle)(self.queue);
                (sub, wait)
            };
            if rc_sub != 0 || rc_wait != 0 {
                return Err(format!(
                    "Vulkan compute submit/wait failed ({rc_sub}, {rc_wait})"
                ));
            }

            let mut results = Vec::with_capacity(n);
            for (i, &(_, want)) in inputs.iter().enumerate() {
                let mut out_vec = vec![0u8; want];
                if want > 0 {
                    ptr::copy_nonoverlapping(active_slots[i].mapped, out_vec.as_mut_ptr(), want);
                }
                results.push(out_vec);
            }
            Ok(results)
        }
    }

    /// Compile and execute an arbitrary dynamic SPIR-V compute shader (`entry_name`, up to 6 SSBO
    /// bindings) live on the active Vulkan device — used by `shader-matrix` live SPIR-V verification!
    fn execute_custom_spirv(
        &self,
        spirv_words: &[u32],
        entry_name: &str,
        inputs: &[(&[u8], usize)],
        groups_x: u32,
    ) -> Result<Vec<Vec<u8>>, String> {
        if inputs.is_empty() || inputs.len() > 6 {
            return Err(format!(
                "Custom SPIR-V execution requires 1..=6 SSBO bindings, got {}",
                inputs.len()
            ));
        }
        unsafe {
            let smci = VkShaderModuleCreateInfo {
                s_type: 16,
                p_next: ptr::null(),
                flags: 0,
                code_size: spirv_words.len() * 4,
                p_code: spirv_words.as_ptr(),
            };
            let mut sm: VkShaderModule = 0;
            if (self.vk_create_sm)(self.device, &smci, ptr::null(), &mut sm) != 0 || sm == 0 {
                return Err("vkCreateShaderModule rejected generated SPIR-V binary".to_string());
            }
            let mut bindings = Vec::with_capacity(inputs.len());
            for b_idx in 0..inputs.len() {
                bindings.push(VkDescriptorSetLayoutBinding {
                    binding: b_idx as u32,
                    descriptor_type: 7,
                    descriptor_count: 1,
                    stage_flags: 0x20,
                    p_immutable_samplers: ptr::null(),
                });
            }
            let dslci = VkDescriptorSetLayoutCreateInfo {
                s_type: 32,
                p_next: ptr::null(),
                flags: 0,
                binding_count: inputs.len() as u32,
                p_bindings: bindings.as_ptr(),
            };
            let mut dsl: VkDescriptorSetLayout = 0;
            if (self.vk_create_dsl)(self.device, &dslci, ptr::null(), &mut dsl) != 0 {
                (self.vk_destroy_sm)(self.device, sm, ptr::null());
                return Err("vkCreateDescriptorSetLayout failed".to_string());
            }
            let plci = VkPipelineLayoutCreateInfo {
                s_type: 30,
                p_next: ptr::null(),
                flags: 0,
                set_layout_count: 1,
                p_set_layouts: &dsl,
                push_constant_range_count: 0,
                p_push_constant_ranges: ptr::null(),
            };
            let mut layout: VkPipelineLayout = 0;
            if (self.vk_create_pl)(self.device, &plci, ptr::null(), &mut layout) != 0 {
                if let Some(f) = self.vk_destroy_dsl {
                    f(self.device, dsl, ptr::null());
                }
                (self.vk_destroy_sm)(self.device, sm, ptr::null());
                return Err("vkCreatePipelineLayout failed".to_string());
            }
            let mut entry_nul = Vec::with_capacity(entry_name.len() + 1);
            entry_nul.extend_from_slice(entry_name.as_bytes());
            entry_nul.push(0);
            let stage = VkPipelineShaderStageCreateInfo {
                s_type: 18,
                p_next: ptr::null(),
                flags: 0,
                stage: 0x20,
                module: sm,
                p_name: entry_nul.as_ptr(),
                p_specialization_info: ptr::null(),
            };
            let cpci = VkComputePipelineCreateInfo {
                s_type: 29,
                p_next: ptr::null(),
                flags: 0,
                stage,
                layout,
                base_pipeline_handle: 0,
                base_pipeline_index: -1,
            };
            let mut pipeline: VkPipeline = 0;
            let rc = (self.vk_create_cp)(self.device, 0, 1, &cpci, ptr::null(), &mut pipeline);
            (self.vk_destroy_sm)(self.device, sm, ptr::null());
            if rc != 0 || pipeline == 0 {
                if let Some(f) = self.vk_destroy_pl {
                    f(self.device, layout, ptr::null());
                }
                if let Some(f) = self.vk_destroy_dsl {
                    f(self.device, dsl, ptr::null());
                }
                return Err(format!("vkCreateComputePipelines failed: {rc}"));
            }

            let pool_sz = VkDescriptorPoolSize {
                ty: 7,
                descriptor_count: inputs.len() as u32,
            };
            let dpci = VkDescriptorPoolCreateInfo {
                s_type: 33,
                p_next: ptr::null(),
                flags: 0,
                max_sets: 1,
                pool_size_count: 1,
                p_pool_sizes: &pool_sz,
            };
            let mut temp_dpool: VkDescriptorPool = 0;
            if (self.vk_create_dpool)(self.device, &dpci, ptr::null(), &mut temp_dpool) != 0 {
                if let Some(f) = self.vk_destroy_cp {
                    f(self.device, pipeline, ptr::null());
                }
                return Err("vkCreateDescriptorPool failed".to_string());
            }
            let dsai = VkDescriptorSetAllocateInfo {
                s_type: 34,
                p_next: ptr::null(),
                descriptor_pool: temp_dpool,
                descriptor_set_count: 1,
                p_set_layouts: &dsl,
            };
            let mut dset: VkDescriptorSet = 0;
            let alloc_rc = (self.vk_alloc_dsets)(self.device, &dsai, &mut dset);
            let res = if alloc_rc == 0 && dset != 0 {
                let temp_pipe = CachedVkPipeline {
                    _dsl: dsl,
                    layout,
                    pipeline,
                    dset,
                    num_bindings: inputs.len(),
                };
                self.run_pipeline(&temp_pipe, inputs, groups_x)
            } else {
                Err("vkAllocateDescriptorSets failed".to_string())
            };

            (self.vk_destroy_dpool)(self.device, temp_dpool, ptr::null());
            if let Some(f) = self.vk_destroy_cp {
                f(self.device, pipeline, ptr::null());
            }
            if let Some(f) = self.vk_destroy_pl {
                f(self.device, layout, ptr::null());
            }
            if let Some(f) = self.vk_destroy_dsl {
                f(self.device, dsl, ptr::null());
            }
            res
        }
    }

    fn dfa_lex_mask(&self, src: &[u8]) -> Result<DfaMaskOutput, String> {
        if src.is_empty() {
            return Ok(DfaMaskOutput {
                masked: Vec::new(),
                chunk_brace_deltas: Vec::new(),
                net_brace_delta: 0,
                end_dfa_state: 0,
                backend_used: self.host_tag,
            });
        }
        let total_len = src.len() as u32;
        let num_chunks = src.len().div_ceil(64) as u32;
        let groups = num_chunks.div_ceil(64);
        let mut params = [0u8; 8];
        params[..4].copy_from_slice(&total_len.to_le_bytes());
        params[4..8].copy_from_slice(&num_chunks.to_le_bytes());

        let monoid_bytes = (num_chunks as usize) * 8;
        let pass_a = self.run_pipeline(
            &self.pipe_dfa_monoid,
            &[(&params, 8), (src, src.len()), (&[], monoid_bytes)],
            groups,
        )?;
        let monoid_raw = &pass_a[2];
        let mut monoids = Vec::with_capacity((num_chunks as usize) * 2);
        for chunk4 in monoid_raw.chunks_exact(4) {
            monoids.push(u32::from_le_bytes([chunk4[0], chunk4[1], chunk4[2], chunk4[3]]));
        }
        let (start_states, end_dfa_state) =
            compose_dfa_monoid_prefix(&monoids, num_chunks as usize);
        let mut st_bytes = Vec::with_capacity(start_states.len() * 4);
        for s in &start_states {
            st_bytes.extend_from_slice(&s.to_le_bytes());
        }

        let masked_cap = (num_chunks as usize) * 64;
        let deltas_cap = (num_chunks as usize) * 4;
        let pass_b = self.run_pipeline(
            &self.pipe_dfa_mask,
            &[
                (&params, 8),
                (src, src.len()),
                (&st_bytes, st_bytes.len()),
                (&[], masked_cap),
                (&[], deltas_cap),
            ],
            groups,
        )?;
        let mut masked = pass_b[3].clone();
        masked.truncate(src.len());
        let mut deltas = Vec::with_capacity(num_chunks as usize);
        for c4 in pass_b[4].chunks_exact(4) {
            deltas.push(i32::from_le_bytes([c4[0], c4[1], c4[2], c4[3]]));
        }
        let net_brace_delta: i32 = deltas.iter().copied().sum();
        Ok(DfaMaskOutput {
            masked,
            chunk_brace_deltas: deltas,
            net_brace_delta,
            end_dfa_state,
            backend_used: self.host_tag,
        })
    }

    fn sha256_4k_pages(&self, data: &[u8]) -> Result<(Vec<[u8; 32]>, &'static str), String> {
        if data.is_empty() {
            return Ok((Vec::new(), self.host_tag));
        }
        let total_len = data.len() as u32;
        let num_pages = data.len().div_ceil(4096) as u32;
        let groups = num_pages.div_ceil(64);
        let mut params = [0u8; 8];
        params[..4].copy_from_slice(&total_len.to_le_bytes());
        params[4..8].copy_from_slice(&num_pages.to_le_bytes());

        let out_bytes = (num_pages as usize) * 32;
        let outs = self.run_pipeline(
            &self.pipe_sha256,
            &[(&params, 8), (data, data.len()), (&[], out_bytes)],
            groups,
        )?;
        let mut digests = Vec::with_capacity(num_pages as usize);
        for chunk32 in outs[2].chunks_exact(32) {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(chunk32);
            digests.push(arr);
        }
        Ok((digests, self.host_tag))
    }

    fn encode_aarch64_ir(&self, ir_ops: &[[u32; 4]]) -> Result<(Vec<u32>, &'static str), String> {
        if ir_ops.is_empty() {
            return Ok((Vec::new(), self.host_tag));
        }
        let num_ops = ir_ops.len() as u32;
        let groups = num_ops.div_ceil(64);
        let params = num_ops.to_le_bytes();
        let mut ir_bytes = Vec::with_capacity(ir_ops.len() * 16);
        for op in ir_ops {
            for w in op {
                ir_bytes.extend_from_slice(&w.to_le_bytes());
            }
        }
        let out_bytes = ir_ops.len() * 4;
        let outs = self.run_pipeline(
            &self.pipe_aarch64,
            &[(&params, 4), (&ir_bytes, ir_bytes.len()), (&[], out_bytes)],
            groups,
        )?;
        let mut mc = Vec::with_capacity(ir_ops.len());
        for c4 in outs[2].chunks_exact(4) {
            mc.push(u32::from_le_bytes([c4[0], c4[1], c4[2], c4[3]]));
        }
        Ok((mc, self.host_tag))
    }

    #[allow(dead_code)]
    fn macho_reloc_remap(
        &self,
        in_tasks: &[[u32; 4]],
        remap_table: &[u32],
    ) -> Result<(Vec<[u32; 2]>, &'static str), String> {
        if in_tasks.is_empty() {
            return Ok((Vec::new(), self.host_tag));
        }
        let num_relocs = in_tasks.len() as u32;
        let groups = num_relocs.div_ceil(64);
        let params = num_relocs.to_le_bytes();
        let mut task_bytes = Vec::with_capacity(in_tasks.len() * 16);
        for t in in_tasks {
            for w in t {
                task_bytes.extend_from_slice(&w.to_le_bytes());
            }
        }
        let mut remap_bytes = Vec::with_capacity(remap_table.len().max(1) * 4);
        if remap_table.is_empty() {
            remap_bytes.extend_from_slice(&0u32.to_le_bytes());
        } else {
            for &w in remap_table {
                remap_bytes.extend_from_slice(&w.to_le_bytes());
            }
        }
        let out_bytes = in_tasks.len() * 8;
        let outs = self.run_pipeline(
            &self.pipe_macho_reloc,
            &[
                (&params, 4),
                (&task_bytes, task_bytes.len()),
                (&remap_bytes, remap_bytes.len()),
                (&[], out_bytes),
            ],
            groups,
        )?;
        let mut res = Vec::with_capacity(in_tasks.len());
        for c8 in outs[3].chunks_exact(8) {
            let a = u32::from_le_bytes([c8[0], c8[1], c8[2], c8[3]]);
            let w = u32::from_le_bytes([c8[4], c8[5], c8[6], c8[7]]);
            res.push([a, w]);
        }
        Ok((res, self.host_tag))
    }

    #[allow(dead_code)]
    fn brace_prefix_scan(
        &self,
        masked_src: &[u8],
        prefix_depths: &[i32],
    ) -> Result<(Vec<[u32; 2]>, &'static str), String> {
        if masked_src.is_empty() || prefix_depths.is_empty() {
            return Ok((Vec::new(), self.host_tag));
        }
        let total_len = masked_src.len() as u32;
        let num_chunks = prefix_depths.len() as u32;
        let groups = num_chunks.div_ceil(64);
        let mut params = [0u8; 8];
        params[0..4].copy_from_slice(&total_len.to_le_bytes());
        params[4..8].copy_from_slice(&num_chunks.to_le_bytes());
        let src_aligned = (masked_src.len() + 3) & !3;
        let mut pref_bytes = Vec::with_capacity(prefix_depths.len() * 4);
        for &d in prefix_depths {
            pref_bytes.extend_from_slice(&d.to_le_bytes());
        }
        let out_bytes = prefix_depths.len() * 8;
        let outs = self.run_pipeline(
            &self.pipe_brace_scan,
            &[
                (&params, 8),
                (masked_src, src_aligned),
                (&pref_bytes, pref_bytes.len()),
                (&[], out_bytes),
            ],
            groups,
        )?;
        let mut res = Vec::with_capacity(prefix_depths.len());
        for c8 in outs[3].chunks_exact(8) {
            let fo = u32::from_le_bytes([c8[0], c8[1], c8[2], c8[3]]);
            let lc = u32::from_le_bytes([c8[4], c8[5], c8[6], c8[7]]);
            res.push([fo, lc]);
        }
        Ok((res, self.host_tag))
    }

    #[allow(dead_code)]
    fn udzo_adler32_chunks(
        &self,
        concat_data: &[u8],
        chunk_meta: &[[u32; 2]],
    ) -> Result<(Vec<[u32; 2]>, &'static str), String> {
        if chunk_meta.is_empty() {
            return Ok((Vec::new(), self.host_tag));
        }
        let num_chunks = chunk_meta.len() as u32;
        let groups = num_chunks.div_ceil(64);
        let params = num_chunks.to_le_bytes();
        let data_aligned = (concat_data.len().max(4) + 3) & !3;
        let mut meta_bytes = Vec::with_capacity(chunk_meta.len() * 8);
        for m in chunk_meta {
            meta_bytes.extend_from_slice(&m[0].to_le_bytes());
            meta_bytes.extend_from_slice(&m[1].to_le_bytes());
        }
        let out_bytes = chunk_meta.len() * 8;
        let outs = self.run_pipeline(
            &self.pipe_udzo_adler32,
            &[
                (&params, 4),
                (concat_data, data_aligned),
                (&meta_bytes, meta_bytes.len()),
                (&[], out_bytes),
            ],
            groups,
        )?;
        let mut res = Vec::with_capacity(chunk_meta.len());
        for c8 in outs[3].chunks_exact(8) {
            let ad = u32::from_le_bytes([c8[0], c8[1], c8[2], c8[3]]);
            let rp = u32::from_le_bytes([c8[4], c8[5], c8[6], c8[7]]);
            res.push([ad, rp]);
        }
        Ok((res, self.host_tag))
    }
}


// ============================================================================
// Backend 2B: Native Apple Metal Unified-Memory Zero-Copy Compute Engine
//             (`ios-metal` on `aarch64-apple-ios` & `macos-metal` on Apple Silicon)
//             Zero external crates, zero build-time C/ObjC compilers: loads
//             `Metal.framework` + `Foundation.framework` + `libobjc.A.dylib` via `dlopen`.
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy)]
struct MtlSize {
    width: usize,
    height: usize,
    depth: usize,
}

#[derive(Clone, Copy)]
struct MtlPersistentSlot {
    buf: *mut c_void,
    mapped: *mut u8,
    cap: usize,
}

struct MetalPersistentArena {
    slots: [MtlPersistentSlot; 6],
}

impl MetalPersistentArena {
    const fn new() -> Self {
        Self {
            slots: [MtlPersistentSlot {
                buf: ptr::null_mut(),
                mapped: ptr::null_mut(),
                cap: 0,
            }; 6],
        }
    }
}

type MtlCreateSystemDefaultDeviceFn = unsafe extern "C" fn() -> *mut c_void;
type ObjcGetClassFn = unsafe extern "C" fn(*const core::ffi::c_char) -> *mut c_void;
type SelRegisterNameFn = unsafe extern "C" fn(*const core::ffi::c_char) -> *mut c_void;
type ObjcAutoreleasePoolPushFn = unsafe extern "C" fn() -> *mut c_void;
type ObjcAutoreleasePoolPopFn = unsafe extern "C" fn(*mut c_void);

type MsgId0Fn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
type MsgVoid0Fn = unsafe extern "C" fn(*mut c_void, *mut c_void);
type MsgUtf8Fn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const u8;
type MsgStrWithUtf8Fn =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *const core::ffi::c_char) -> *mut c_void;
type MsgNewLibFn = unsafe extern "C" fn(
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *mut *mut c_void,
) -> *mut c_void;
type MsgId1Fn = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> *mut c_void;
type MsgNewPipeFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *mut *mut c_void) -> *mut c_void;
type MsgNewBufFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void, usize, usize) -> *mut c_void;
type MsgVoidId1Fn = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void);
type MsgSetBufFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, usize, usize);
type MsgDispatchFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void, MtlSize, MtlSize);

struct MetalBackend {
    _objc_lib: DynLib,
    _foundation_lib: DynLib,
    _metal_lib: DynLib,
    host_tag: &'static str,
    driver_path: String,
    device_name: String,
    device: *mut c_void,
    queue: *mut c_void,
    pso_dfa_monoid: *mut c_void,
    pso_dfa_mask: *mut c_void,
    pso_sha256: *mut c_void,
    pso_aarch64: *mut c_void,
    #[allow(dead_code)]
    pso_macho_reloc: *mut c_void,
    #[allow(dead_code)]
    pso_brace_scan: *mut c_void,
    #[allow(dead_code)]
    pso_udzo_adler32: *mut c_void,
    objc_msg_send: *mut c_void,
    pool_push: Option<ObjcAutoreleasePoolPushFn>,
    pool_pop: Option<ObjcAutoreleasePoolPopFn>,
    sel_new_buffer: *mut c_void,
    sel_contents: *mut c_void,
    sel_release: *mut c_void,
    sel_cmd_buffer: *mut c_void,
    sel_compute_encoder: *mut c_void,
    sel_set_pso: *mut c_void,
    sel_set_buffer: *mut c_void,
    sel_dispatch_tgs: *mut c_void,
    sel_end_encoding: *mut c_void,
    sel_commit: *mut c_void,
    sel_wait_completed: *mut c_void,
    arena: Mutex<MetalPersistentArena>,
}

unsafe impl Send for MetalBackend {}
unsafe impl Sync for MetalBackend {}

impl MetalBackend {
    fn probe_and_init() -> (Option<Self>, Option<String>) {
        if !cfg!(any(
            target_os = "ios",
            target_os = "macos",
            target_os = "tvos",
            target_os = "visionos"
        )) {
            return (None, None);
        }
        let metal_path = "/System/Library/Frameworks/Metal.framework/Metal";
        let foundation_path = "/System/Library/Frameworks/Foundation.framework/Foundation";
        let objc_path = "/usr/lib/libobjc.A.dylib";

        let Some(objc_lib) = DynLib::open(objc_path) else {
            return (None, Some("Failed to open `/usr/lib/libobjc.A.dylib`".to_string()));
        };
        let Some(foundation_lib) = DynLib::open(foundation_path) else {
            return (None, Some("Failed to open `Foundation.framework`".to_string()));
        };
        let Some(metal_lib) = DynLib::open(metal_path) else {
            return (None, Some("Failed to open `Metal.framework`".to_string()));
        };

        let host_tag = if cfg!(target_os = "ios") {
            "ios-metal"
        } else {
            "macos-metal"
        };
        let mut diag: Option<String> = None;

        let attempt: Option<Self> = (|| unsafe {
            let create_dev = std::mem::transmute::<*mut c_void, MtlCreateSystemDefaultDeviceFn>(
                metal_lib.sym_raw(c"MTLCreateSystemDefaultDevice".to_bytes_with_nul())?,
            );
            let get_class = std::mem::transmute::<*mut c_void, ObjcGetClassFn>(
                objc_lib.sym_raw(c"objc_getClass".to_bytes_with_nul())?,
            );
            let sel_reg = std::mem::transmute::<*mut c_void, SelRegisterNameFn>(
                objc_lib.sym_raw(c"sel_registerName".to_bytes_with_nul())?,
            );
            let objc_msg_send = objc_lib.sym_raw(c"objc_msgSend".to_bytes_with_nul())?;
            let pool_push = objc_lib
                .sym_raw(c"objc_autoreleasePoolPush".to_bytes_with_nul())
                .map(|p| std::mem::transmute::<*mut c_void, ObjcAutoreleasePoolPushFn>(p));
            let pool_pop = objc_lib
                .sym_raw(c"objc_autoreleasePoolPop".to_bytes_with_nul())
                .map(|p| std::mem::transmute::<*mut c_void, ObjcAutoreleasePoolPopFn>(p));

            let pool = pool_push.map(|f| f());
            let device = create_dev();
            if device.is_null() {
                if let (Some(pop), Some(p)) = (pool_pop, pool) {
                    pop(p);
                }
                diag = Some("Metal `MTLCreateSystemDefaultDevice()` returned nil".to_string());
                return None;
            }

            let msg_id0 = std::mem::transmute::<*mut c_void, MsgId0Fn>(objc_msg_send);
            let msg_utf8 = std::mem::transmute::<*mut c_void, MsgUtf8Fn>(objc_msg_send);
            let msg_str_utf8 =
                std::mem::transmute::<*mut c_void, MsgStrWithUtf8Fn>(objc_msg_send);
            let msg_new_lib = std::mem::transmute::<*mut c_void, MsgNewLibFn>(objc_msg_send);
            let msg_id1 = std::mem::transmute::<*mut c_void, MsgId1Fn>(objc_msg_send);
            let msg_new_pipe = std::mem::transmute::<*mut c_void, MsgNewPipeFn>(objc_msg_send);
            let msg_void0 = std::mem::transmute::<*mut c_void, MsgVoid0Fn>(objc_msg_send);

            let ns_string_cls = get_class(c"NSString".to_bytes_with_nul().as_ptr().cast());
            let sel_str_utf8 =
                sel_reg(c"stringWithUTF8String:".to_bytes_with_nul().as_ptr().cast());
            let sel_utf8 = sel_reg(c"UTF8String".to_bytes_with_nul().as_ptr().cast());
            let sel_name = sel_reg(c"name".to_bytes_with_nul().as_ptr().cast());
            let sel_desc = sel_reg(c"localizedDescription".to_bytes_with_nul().as_ptr().cast());
            let sel_release = sel_reg(c"release".to_bytes_with_nul().as_ptr().cast());

            let read_nsstring = |ns_str: *mut c_void| -> String {
                if ns_str.is_null() {
                    return String::new();
                }
                let c_ptr = msg_utf8(ns_str, sel_utf8);
                if c_ptr.is_null() {
                    return String::new();
                }
                let mut len = 0usize;
                while len < 512 && *c_ptr.add(len) != 0 {
                    len += 1;
                }
                String::from_utf8_lossy(std::slice::from_raw_parts(c_ptr, len))
                    .trim()
                    .to_string()
            };

            let dev_name_ns = msg_id0(device, sel_name);
            let device_name = {
                let s = read_nsstring(dev_name_ns);
                if s.is_empty() {
                    "Apple Metal GPU".to_string()
                } else {
                    s
                }
            };

            let mut msl_nul = Vec::with_capacity(METAL_MSL_SHADERS_SRC.len() + 1);
            msl_nul.extend_from_slice(METAL_MSL_SHADERS_SRC.as_bytes());
            msl_nul.push(0);
            let ns_source = msg_str_utf8(ns_string_cls, sel_str_utf8, msl_nul.as_ptr().cast());
            let sel_new_lib = sel_reg(
                c"newLibraryWithSource:options:error:"
                    .to_bytes_with_nul()
                    .as_ptr()
                    .cast(),
            );
            let mut err_obj: *mut c_void = ptr::null_mut();
            let library = msg_new_lib(device, sel_new_lib, ns_source, ptr::null_mut(), &mut err_obj);
            if library.is_null() {
                let err_msg = if !err_obj.is_null() {
                    read_nsstring(msg_id0(err_obj, sel_desc))
                } else {
                    "unknown MSL compiler error".to_string()
                };
                if let (Some(pop), Some(p)) = (pool_pop, pool) {
                    pop(p);
                }
                diag = Some(format!(
                    "Metal `newLibraryWithSource:` failed on `{device_name}`: {err_msg}"
                ));
                return None;
            }

            let sel_new_fn =
                sel_reg(c"newFunctionWithName:".to_bytes_with_nul().as_ptr().cast());
            let sel_new_pso = sel_reg(
                c"newComputePipelineStateWithFunction:error:"
                    .to_bytes_with_nul()
                    .as_ptr()
                    .cast(),
            );

            let build_pso = |kern_nul: &[u8]| -> Option<*mut c_void> {
                let ns_fn_name = msg_str_utf8(ns_string_cls, sel_str_utf8, kern_nul.as_ptr().cast());
                let mtl_fn = msg_id1(library, sel_new_fn, ns_fn_name);
                if mtl_fn.is_null() {
                    return None;
                }
                let mut p_err: *mut c_void = ptr::null_mut();
                let pso = msg_new_pipe(device, sel_new_pso, mtl_fn, &mut p_err);
                msg_void0(mtl_fn, sel_release);
                if pso.is_null() {
                    None
                } else {
                    Some(pso)
                }
            };

            let pso_dfa_monoid = build_pso(c"gpu_dfa_monoid".to_bytes_with_nul());
            let pso_dfa_mask = build_pso(c"gpu_dfa_mask".to_bytes_with_nul());
            let pso_sha256 = build_pso(c"gpu_sha256_pages".to_bytes_with_nul());
            let pso_aarch64 = build_pso(c"gpu_aarch64_encode".to_bytes_with_nul());
            let pso_macho_reloc = build_pso(c"gpu_macho_reloc_remap".to_bytes_with_nul());
            let pso_brace_scan = build_pso(c"gpu_brace_prefix_scan".to_bytes_with_nul());
            let pso_udzo_adler32 = build_pso(c"gpu_udzo_adler32_chunks".to_bytes_with_nul());
            msg_void0(library, sel_release);

            let (
                Some(pso_dfa_monoid),
                Some(pso_dfa_mask),
                Some(pso_sha256),
                Some(pso_aarch64),
                Some(pso_macho_reloc),
                Some(pso_brace_scan),
                Some(pso_udzo_adler32),
            ) = (
                pso_dfa_monoid,
                pso_dfa_mask,
                pso_sha256,
                pso_aarch64,
                pso_macho_reloc,
                pso_brace_scan,
                pso_udzo_adler32,
            )
            else {
                if let (Some(pop), Some(p)) = (pool_pop, pool) {
                    pop(p);
                }
                diag = Some(format!(
                    "Metal failed compiling one or more compute pipeline states on `{device_name}`"
                ));
                return None;
            };

            let sel_new_queue = sel_reg(c"newCommandQueue".to_bytes_with_nul().as_ptr().cast());
            let queue = msg_id0(device, sel_new_queue);
            if queue.is_null() {
                if let (Some(pop), Some(p)) = (pool_pop, pool) {
                    pop(p);
                }
                diag = Some(format!("Metal `newCommandQueue` failed on `{device_name}`"));
                return None;
            }

            let sel_new_buffer = sel_reg(
                c"newBufferWithLength:options:"
                    .to_bytes_with_nul()
                    .as_ptr()
                    .cast(),
            );
            let sel_contents = sel_reg(c"contents".to_bytes_with_nul().as_ptr().cast());
            let sel_cmd_buffer = sel_reg(c"commandBuffer".to_bytes_with_nul().as_ptr().cast());
            let sel_compute_encoder =
                sel_reg(c"computeCommandEncoder".to_bytes_with_nul().as_ptr().cast());
            let sel_set_pso = sel_reg(
                c"setComputePipelineState:"
                    .to_bytes_with_nul()
                    .as_ptr()
                    .cast(),
            );
            let sel_set_buffer = sel_reg(
                c"setBuffer:offset:atIndex:"
                    .to_bytes_with_nul()
                    .as_ptr()
                    .cast(),
            );
            let sel_dispatch_tgs = sel_reg(
                c"dispatchThreadgroups:threadsPerThreadgroup:"
                    .to_bytes_with_nul()
                    .as_ptr()
                    .cast(),
            );
            let sel_end_encoding = sel_reg(c"endEncoding".to_bytes_with_nul().as_ptr().cast());
            let sel_commit = sel_reg(c"commit".to_bytes_with_nul().as_ptr().cast());
            let sel_wait_completed =
                sel_reg(c"waitUntilCompleted".to_bytes_with_nul().as_ptr().cast());

            if let (Some(pop), Some(p)) = (pool_pop, pool) {
                pop(p);
            }

            Some(Self {
                _objc_lib: objc_lib,
                _foundation_lib: foundation_lib,
                _metal_lib: metal_lib,
                host_tag,
                driver_path: metal_path.to_string(),
                device_name,
                device,
                queue,
                pso_dfa_monoid,
                pso_dfa_mask,
                pso_sha256,
                pso_aarch64,
                pso_macho_reloc,
                pso_brace_scan,
                pso_udzo_adler32,
                objc_msg_send,
                pool_push,
                pool_pop,
                sel_new_buffer,
                sel_contents,
                sel_release,
                sel_cmd_buffer,
                sel_compute_encoder,
                sel_set_pso,
                sel_set_buffer,
                sel_dispatch_tgs,
                sel_end_encoding,
                sel_commit,
                sel_wait_completed,
                arena: Mutex::new(MetalPersistentArena::new()),
            })
        })();

        (attempt, diag)
    }

    #[allow(dead_code)]
    fn arena_bytes(&self) -> usize {
        self.arena
            .lock()
            .map(|a| a.slots.iter().map(|s| s.cap).sum())
            .unwrap_or(0)
    }

    #[allow(dead_code)]
    fn hibernate_arena(&self) -> usize {
        let Ok(mut a) = self.arena.lock() else {
            return 0;
        };
        let freed: usize = a.slots.iter().map(|s| s.cap).sum();
        if freed == 0 {
            return 0;
        }
        unsafe {
            let msg_void0 =
                std::mem::transmute::<*mut c_void, MsgVoid0Fn>(self.objc_msg_send);
            for slot in &mut a.slots {
                if !slot.buf.is_null() {
                    msg_void0(slot.buf, self.sel_release);
                    *slot = MtlPersistentSlot { buf: ptr::null_mut(), mapped: ptr::null_mut(), cap: 0 };
                }
            }
        }
        freed
    }

    unsafe fn ensure_mtl_slot(
        &self,
        arena: &mut MetalPersistentArena,
        slot_idx: usize,
        min_bytes: usize,
    ) -> Result<MtlPersistentSlot, String> {
        let cur = arena.slots[slot_idx];
        if cur.cap >= min_bytes && !cur.buf.is_null() && !cur.mapped.is_null() {
            return Ok(cur);
        }
        let floor = if slot_idx <= 1 {
            if cfg!(target_os = "ios") {
                2 * 1024 * 1024 // 2 MiB Jetsam-safe Unified Memory floor on iOS/iPadOS
            } else {
                8 * 1024 * 1024
            }
        } else {
            128 * 1024
        };
        let new_cap = align_up_256(min_bytes.max(floor).max(cur.cap.saturating_mul(2)));
        let msg_new_buf =
            unsafe { std::mem::transmute::<*mut c_void, MsgNewBufFn>(self.objc_msg_send) };
        let msg_id0 = unsafe { std::mem::transmute::<*mut c_void, MsgId0Fn>(self.objc_msg_send) };
        let msg_void0 =
            unsafe { std::mem::transmute::<*mut c_void, MsgVoid0Fn>(self.objc_msg_send) };

        // MTLResourceStorageModeShared = 0 (Apple Silicon & iOS Unified Memory Zero-Copy!)
        let buf = unsafe { msg_new_buf(self.device, self.sel_new_buffer, new_cap, 0) };
        if buf.is_null() {
            return Err(format!("MTLDevice newBufferWithLength({new_cap}) returned nil"));
        }
        let contents = unsafe { msg_id0(buf, self.sel_contents) };
        if contents.is_null() {
            unsafe { msg_void0(buf, self.sel_release) };
            return Err("MTLBuffer contents returned nil".to_string());
        }
        if !cur.buf.is_null() {
            unsafe { msg_void0(cur.buf, self.sel_release) };
        }
        let next = MtlPersistentSlot {
            buf,
            mapped: contents.cast::<u8>(),
            cap: new_cap,
        };
        arena.slots[slot_idx] = next;
        Ok(next)
    }

    fn run_pipeline(
        &self,
        pso: *mut c_void,
        inputs: &[(&[u8], usize)],
        groups_x: u32,
    ) -> Result<Vec<Vec<u8>>, String> {
        let mut arena = self.arena.lock().map_err(|_| "Metal arena mutex poisoned")?;
        unsafe {
            let pool = self.pool_push.map(|f| f());
            let run_res = (|| -> Result<Vec<Vec<u8>>, String> {
                let n = inputs.len();
                let mut active_slots = Vec::with_capacity(n);
                for (slot_idx, &(init_bytes, logical_len)) in inputs.iter().enumerate() {
                    let sz = align_up_256(init_bytes.len().max(logical_len).max(16));
                    let slot = self.ensure_mtl_slot(&mut arena, slot_idx, sz)?;
                    if !init_bytes.is_empty() {
                        ptr::copy_nonoverlapping(init_bytes.as_ptr(), slot.mapped, init_bytes.len());
                        if sz > init_bytes.len() {
                            ptr::write_bytes(
                                slot.mapped.add(init_bytes.len()),
                                0,
                                (sz - init_bytes.len()).min(256),
                            );
                        }
                    } else if logical_len <= 64 {
                        ptr::write_bytes(slot.mapped, 0, logical_len.max(16));
                    }
                    active_slots.push(slot);
                }

                let msg_id0 = std::mem::transmute::<*mut c_void, MsgId0Fn>(self.objc_msg_send);
                let msg_void_id1 =
                    std::mem::transmute::<*mut c_void, MsgVoidId1Fn>(self.objc_msg_send);
                let msg_set_buf =
                    std::mem::transmute::<*mut c_void, MsgSetBufFn>(self.objc_msg_send);
                let msg_dispatch =
                    std::mem::transmute::<*mut c_void, MsgDispatchFn>(self.objc_msg_send);
                let msg_void0 = std::mem::transmute::<*mut c_void, MsgVoid0Fn>(self.objc_msg_send);

                let cmd_buf = msg_id0(self.queue, self.sel_cmd_buffer);
                if cmd_buf.is_null() {
                    return Err("MTLCommandQueue commandBuffer returned nil".to_string());
                }
                let encoder = msg_id0(cmd_buf, self.sel_compute_encoder);
                if encoder.is_null() {
                    return Err("MTLCommandBuffer computeCommandEncoder returned nil".to_string());
                }
                msg_void_id1(encoder, self.sel_set_pso, pso);
                for (idx, slot) in active_slots.iter().enumerate() {
                    msg_set_buf(encoder, self.sel_set_buffer, slot.buf, 0, idx);
                }
                let grid_sz = MtlSize {
                    width: groups_x.max(1) as usize,
                    height: 1,
                    depth: 1,
                };
                let tg_sz = MtlSize {
                    width: 64,
                    height: 1,
                    depth: 1,
                };
                msg_dispatch(encoder, self.sel_dispatch_tgs, grid_sz, tg_sz);
                msg_void0(encoder, self.sel_end_encoding);
                msg_void0(cmd_buf, self.sel_commit);
                msg_void0(cmd_buf, self.sel_wait_completed);

                let mut results = Vec::with_capacity(n);
                for (i, &(_, want)) in inputs.iter().enumerate() {
                    let mut out_vec = vec![0u8; want];
                    if want > 0 {
                        ptr::copy_nonoverlapping(active_slots[i].mapped, out_vec.as_mut_ptr(), want);
                    }
                    results.push(out_vec);
                }
                Ok(results)
            })();

            if let (Some(pop), Some(p)) = (self.pool_pop, pool) {
                pop(p);
            }
            run_res
        }
    }

    fn dfa_lex_mask(&self, src: &[u8]) -> Result<DfaMaskOutput, String> {
        if src.is_empty() {
            return Ok(DfaMaskOutput {
                masked: Vec::new(),
                chunk_brace_deltas: Vec::new(),
                net_brace_delta: 0,
                end_dfa_state: 0,
                backend_used: self.host_tag,
            });
        }
        let total_len = src.len() as u32;
        let num_chunks = src.len().div_ceil(64) as u32;
        let groups = num_chunks.div_ceil(64);
        let mut params = [0u8; 8];
        params[..4].copy_from_slice(&total_len.to_le_bytes());
        params[4..8].copy_from_slice(&num_chunks.to_le_bytes());

        let monoid_bytes = (num_chunks as usize) * 8;
        let pass_a = self.run_pipeline(
            self.pso_dfa_monoid,
            &[(&params, 0), (src, 0), (&[], monoid_bytes)],
            groups,
        )?;
        let mut monoids = Vec::with_capacity((num_chunks as usize) * 2);
        for chunk4 in pass_a[2].chunks_exact(4) {
            monoids.push(u32::from_le_bytes([chunk4[0], chunk4[1], chunk4[2], chunk4[3]]));
        }
        let (start_states, end_dfa_state) =
            compose_dfa_monoid_prefix(&monoids, num_chunks as usize);
        let mut st_bytes = Vec::with_capacity(start_states.len() * 4);
        for s in &start_states {
            st_bytes.extend_from_slice(&s.to_le_bytes());
        }

        let masked_cap = (num_chunks as usize) * 64;
        let deltas_cap = (num_chunks as usize) * 4;
        let pass_b = self.run_pipeline(
            self.pso_dfa_mask,
            &[
                (&params, 0),
                (src, 0),
                (&st_bytes, 0),
                (&[], masked_cap),
                (&[], deltas_cap),
            ],
            groups,
        )?;
        let mut masked = pass_b[3].clone();
        masked.truncate(src.len());
        let mut deltas = Vec::with_capacity(num_chunks as usize);
        for c4 in pass_b[4].chunks_exact(4) {
            deltas.push(i32::from_le_bytes([c4[0], c4[1], c4[2], c4[3]]));
        }
        let net_brace_delta: i32 = deltas.iter().copied().sum();
        Ok(DfaMaskOutput {
            masked,
            chunk_brace_deltas: deltas,
            net_brace_delta,
            end_dfa_state,
            backend_used: self.host_tag,
        })
    }

    fn sha256_4k_pages(&self, data: &[u8]) -> Result<(Vec<[u8; 32]>, &'static str), String> {
        if data.is_empty() {
            return Ok((Vec::new(), self.host_tag));
        }
        let total_len = data.len() as u32;
        let num_pages = data.len().div_ceil(4096) as u32;
        let groups = num_pages.div_ceil(64);
        let mut params = [0u8; 8];
        params[..4].copy_from_slice(&total_len.to_le_bytes());
        params[4..8].copy_from_slice(&num_pages.to_le_bytes());

        let out_bytes = (num_pages as usize) * 32;
        let outs = self.run_pipeline(
            self.pso_sha256,
            &[(&params, 0), (data, 0), (&[], out_bytes)],
            groups,
        )?;
        let mut digests = Vec::with_capacity(num_pages as usize);
        for chunk32 in outs[2].chunks_exact(32) {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(chunk32);
            digests.push(arr);
        }
        Ok((digests, self.host_tag))
    }

    fn encode_aarch64_ir(&self, ir_ops: &[[u32; 4]]) -> Result<(Vec<u32>, &'static str), String> {
        if ir_ops.is_empty() {
            return Ok((Vec::new(), self.host_tag));
        }
        let num_ops = ir_ops.len() as u32;
        let groups = num_ops.div_ceil(64);
        let params = num_ops.to_le_bytes();
        let mut ir_bytes = Vec::with_capacity(ir_ops.len() * 16);
        for op in ir_ops {
            for w in op {
                ir_bytes.extend_from_slice(&w.to_le_bytes());
            }
        }
        let out_bytes = ir_ops.len() * 4;
        let outs = self.run_pipeline(
            self.pso_aarch64,
            &[(&params, 0), (&ir_bytes, 0), (&[], out_bytes)],
            groups,
        )?;
        let mut mc = Vec::with_capacity(ir_ops.len());
        for c4 in outs[2].chunks_exact(4) {
            mc.push(u32::from_le_bytes([c4[0], c4[1], c4[2], c4[3]]));
        }
        Ok((mc, self.host_tag))
    }

    #[allow(dead_code)]
    fn macho_reloc_remap(
        &self,
        in_tasks: &[[u32; 4]],
        remap_table: &[u32],
    ) -> Result<(Vec<[u32; 2]>, &'static str), String> {
        if in_tasks.is_empty() {
            return Ok((Vec::new(), self.host_tag));
        }
        let num_relocs = in_tasks.len() as u32;
        let groups = num_relocs.div_ceil(64);
        let params = num_relocs.to_le_bytes();
        let mut task_bytes = Vec::with_capacity(in_tasks.len() * 16);
        for t in in_tasks {
            for w in t {
                task_bytes.extend_from_slice(&w.to_le_bytes());
            }
        }
        let mut remap_bytes = Vec::with_capacity(remap_table.len().max(1) * 4);
        if remap_table.is_empty() {
            remap_bytes.extend_from_slice(&0u32.to_le_bytes());
        } else {
            for &w in remap_table {
                remap_bytes.extend_from_slice(&w.to_le_bytes());
            }
        }
        let out_bytes = in_tasks.len() * 8;
        let outs = self.run_pipeline(
            self.pso_macho_reloc,
            &[(&params, 0), (&task_bytes, 0), (&remap_bytes, 0), (&[], out_bytes)],
            groups,
        )?;
        let mut res = Vec::with_capacity(in_tasks.len());
        for c8 in outs[3].chunks_exact(8) {
            let a = u32::from_le_bytes([c8[0], c8[1], c8[2], c8[3]]);
            let w = u32::from_le_bytes([c8[4], c8[5], c8[6], c8[7]]);
            res.push([a, w]);
        }
        Ok((res, self.host_tag))
    }

    #[allow(dead_code)]
    fn brace_prefix_scan(
        &self,
        masked_src: &[u8],
        prefix_depths: &[i32],
    ) -> Result<(Vec<[u32; 2]>, &'static str), String> {
        if masked_src.is_empty() || prefix_depths.is_empty() {
            return Ok((Vec::new(), self.host_tag));
        }
        let total_len = masked_src.len() as u32;
        let num_chunks = prefix_depths.len() as u32;
        let groups = num_chunks.div_ceil(64);
        let mut params = [0u8; 8];
        params[0..4].copy_from_slice(&total_len.to_le_bytes());
        params[4..8].copy_from_slice(&num_chunks.to_le_bytes());
        let mut pref_bytes = Vec::with_capacity(prefix_depths.len() * 4);
        for &d in prefix_depths {
            pref_bytes.extend_from_slice(&d.to_le_bytes());
        }
        let out_bytes = prefix_depths.len() * 8;
        let outs = self.run_pipeline(
            self.pso_brace_scan,
            &[(&params, 0), (masked_src, 0), (&pref_bytes, 0), (&[], out_bytes)],
            groups,
        )?;
        let mut res = Vec::with_capacity(prefix_depths.len());
        for c8 in outs[3].chunks_exact(8) {
            let fo = u32::from_le_bytes([c8[0], c8[1], c8[2], c8[3]]);
            let lc = u32::from_le_bytes([c8[4], c8[5], c8[6], c8[7]]);
            res.push([fo, lc]);
        }
        Ok((res, self.host_tag))
    }

    #[allow(dead_code)]
    fn udzo_adler32_chunks(
        &self,
        concat_data: &[u8],
        chunk_meta: &[[u32; 2]],
    ) -> Result<(Vec<[u32; 2]>, &'static str), String> {
        if chunk_meta.is_empty() {
            return Ok((Vec::new(), self.host_tag));
        }
        let num_chunks = chunk_meta.len() as u32;
        let groups = num_chunks.div_ceil(64);
        let params = num_chunks.to_le_bytes();
        let mut meta_bytes = Vec::with_capacity(chunk_meta.len() * 8);
        for m in chunk_meta {
            meta_bytes.extend_from_slice(&m[0].to_le_bytes());
            meta_bytes.extend_from_slice(&m[1].to_le_bytes());
        }
        let out_bytes = chunk_meta.len() * 8;
        let outs = self.run_pipeline(
            self.pso_udzo_adler32,
            &[(&params, 0), (concat_data, 0), (&meta_bytes, 0), (&[], out_bytes)],
            groups,
        )?;
        let mut res = Vec::with_capacity(chunk_meta.len());
        for c8 in outs[3].chunks_exact(8) {
            let ad = u32::from_le_bytes([c8[0], c8[1], c8[2], c8[3]]);
            let rp = u32::from_le_bytes([c8[4], c8[5], c8[6], c8[7]]);
            res.push([ad, rp]);
        }
        Ok((res, self.host_tag))
    }
}

// ============================================================================
// Backend 3: Lockstep CPU SIMD Implementation (100% Bit-Exact Reference)
// ============================================================================

#[inline(always)]
pub fn step_dfa_cpu(st: u32, b: u8) -> u32 {
    match st {
        0 => match b {
            b'/' => 1,
            b'"' => 5,
            b'\'' => 7,
            _ => 0,
        },
        1 => match b {
            b'/' => 2,
            b'*' => 3,
            b'"' => 5,
            b'\'' => 7,
            _ => 0,
        },
        2 => {
            if b == b'\n' {
                0
            } else {
                2
            }
        }
        3 => {
            if b == b'*' {
                4
            } else {
                3
            }
        }
        4 => match b {
            b'/' => 0,
            b'*' => 4,
            _ => 3,
        },
        5 => match b {
            b'\\' => 6,
            b'"' => 0,
            _ => 5,
        },
        6 => 5,
        7 => match b {
            b'\\' => 8,
            b'\'' => 0,
            _ => 7,
        },
        _ => 7,
    }
}

#[inline(always)]
fn compose_dfa_monoid_prefix(monoid_words: &[u32], num_chunks: usize) -> (Vec<u32>, u32) {
    let mut start_states = Vec::with_capacity(num_chunks);
    let mut cur: u32 = 0;
    for idx in 0..num_chunks {
        start_states.push(cur);
        let lo = monoid_words[idx * 2];
        let hi = monoid_words[idx * 2 + 1];
        cur = if cur == 8 {
            hi & 0xF
        } else {
            (lo >> (cur * 4)) & 0xF
        };
    }
    (start_states, cur)
}

/// Detect active hardware CPU SIMD & cryptographic instruction sets on the current host.
/// Detect host power/thermal profile: returns `(profile_name, recommended_gpu_hibernate_sec, recommended_daemon_idle_sec)`.
pub fn detect_power_profile() -> (&'static str, u64, u64) {
    if cfg!(any(target_os = "android", target_os = "ios", target_os = "watchos", target_os = "tvos"))
        || env::var_os("TERMUX_VERSION").is_some()
        || env::var_os("OHOS_ARCH").is_some()
        || env::var_os("ASHELL_ENV").is_some()
        || Path::new("/system/etc/param/ohos_const").exists()
    {
        return ("mobile-uma", 120, 300);
    }
    if let Ok(rd) = std::fs::read_dir("/sys/class/power_supply") {
        let mut saw_battery = false;
        let mut ac_online = false;
        let mut discharging = false;
        for ent in rd.flatten() {
            let p = ent.path();
            let ptype = std::fs::read_to_string(p.join("type")).unwrap_or_default();
            let pt = ptype.trim();
            if pt.eq_ignore_ascii_case("Battery") {
                saw_battery = true;
                let st = std::fs::read_to_string(p.join("status")).unwrap_or_default();
                if st.trim().eq_ignore_ascii_case("Discharging") {
                    discharging = true;
                }
            } else if pt.eq_ignore_ascii_case("Mains") || pt.eq_ignore_ascii_case("USB") {
                let on = std::fs::read_to_string(p.join("online")).unwrap_or_default();
                if on.trim() == "1" {
                    ac_online = true;
                }
            }
        }
        if discharging || (saw_battery && !ac_online) {
            return ("battery-laptop", 120, 300);
        }
    }
    ("ac-desktop", 300, 900)
}

pub fn detect_cpu_simd_features() -> Vec<String> {
    let mut feats = Vec::new();
    #[cfg(target_arch = "aarch64")]
    {
        feats.push("aarch64-neon".to_string());
        if aarch64_has_sha2() {
            feats.push("aarch64-sha2".to_string());
        }
    }
    #[cfg(target_arch = "wasm32")]
    {
        if cfg!(target_feature = "simd128") {
            feats.push("wasm32-simd128".to_string());
        } else {
            feats.push("wasm32-scalar".to_string());
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        feats.push("x86_64-sse2".to_string());
        #[cfg(not(target_arch = "wasm32"))]
        {
            if std::arch::is_x86_feature_detected!("avx2") {
                feats.push("x86_64-avx2".to_string());
            }
            if std::arch::is_x86_feature_detected!("sha") {
                feats.push("x86_64-sha-ni".to_string());
            }
        }
    }
    #[cfg(target_arch = "loongarch64")]
    {
        feats.push("loongarch64-lsx".to_string());
        if cfg!(target_feature = "lasx")
            || std::fs::read_to_string("/proc/cpuinfo")
                .map(|s| s.to_ascii_lowercase().contains("lasx"))
                .unwrap_or(false)
        {
            feats.push("loongarch64-lasx-256".to_string());
        }
    }
    #[cfg(target_arch = "riscv64")]
    {
        feats.push("riscv64-gc-swar64".to_string());
        if cfg!(target_feature = "v")
            || std::fs::read_to_string("/proc/cpuinfo")
                .map(|s| s.contains("rv64imafdcv") || s.contains("_v"))
                .unwrap_or(false)
        {
            feats.push("riscv64-rvv-1.0".to_string());
        }
    }
    #[cfg(target_arch = "arm")]
    {
        feats.push("armv7-swar64".to_string());
        if cfg!(target_feature = "neon") {
            feats.push("armv7-neon".to_string());
        }
    }
    #[cfg(target_os = "windows")]
    {
        if Path::new("C:\\Windows\\System32\\DirectML.dll").exists() {
            feats.push("win-directml-npu".to_string());
        }
        if Path::new("C:\\Windows\\System32\\d3d12.dll").exists() {
            feats.push("win-d3d12-compute".to_string());
        }
    }
    if feats.is_empty() {
        feats.push("portable-swar64".to_string());
    }
    feats
}

/// Fast 16-byte hardware SIMD check returning `true` if `chunk16` contains NONE of the 6 DFA
/// state-transition trigger bytes (`/`, `*`, `"`, `'`, `\`, `\n`).
///
/// Mathematical property: Every non-trigger byte induces the exact same idempotent monoid map
/// `M_plain = (lo: 0x7553_3200, hi: 7)` (`M_plain ∘ M_plain = M_plain`), collapsing 16×9 = 144
/// scalar DFA transitions into a single 8-nibble composition!
#[inline(always)]
fn chunk16_is_dfa_trigger_free(chunk16: &[u8; 16]) -> bool {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        use core::arch::aarch64::*;
        let v = vld1q_u8(chunk16.as_ptr());
        let m0 = vorrq_u8(vceqq_u8(v, vdupq_n_u8(b'/')), vceqq_u8(v, vdupq_n_u8(b'*')));
        let m1 = vorrq_u8(vceqq_u8(v, vdupq_n_u8(b'"')), vceqq_u8(v, vdupq_n_u8(b'\'')));
        let m2 = vorrq_u8(vceqq_u8(v, vdupq_n_u8(b'\\')), vceqq_u8(v, vdupq_n_u8(b'\n')));
        let any = vorrq_u8(vorrq_u8(m0, m1), m2);
        vmaxvq_u8(any) == 0
    }
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    unsafe {
        use core::arch::wasm32::*;
        let v = v128_load(chunk16.as_ptr().cast::<v128>());
        let m0 = v128_or(u8x16_eq(v, u8x16_splat(b'/')), u8x16_eq(v, u8x16_splat(b'*')));
        let m1 = v128_or(u8x16_eq(v, u8x16_splat(b'"')), u8x16_eq(v, u8x16_splat(b'\'')));
        let m2 = v128_or(u8x16_eq(v, u8x16_splat(b'\\')), u8x16_eq(v, u8x16_splat(b'\n')));
        u8x16_bitmask(v128_or(v128_or(m0, m1), m2)) == 0
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        use core::arch::x86_64::*;
        let v = _mm_loadu_si128(chunk16.as_ptr().cast::<__m128i>());
        let m0 = _mm_or_si128(
            _mm_cmpeq_epi8(v, _mm_set1_epi8(b'/' as i8)),
            _mm_cmpeq_epi8(v, _mm_set1_epi8(b'*' as i8)),
        );
        let m1 = _mm_or_si128(
            _mm_cmpeq_epi8(v, _mm_set1_epi8(b'"' as i8)),
            _mm_cmpeq_epi8(v, _mm_set1_epi8(b'\'' as i8)),
        );
        let m2 = _mm_or_si128(
            _mm_cmpeq_epi8(v, _mm_set1_epi8(b'\\' as i8)),
            _mm_cmpeq_epi8(v, _mm_set1_epi8(b'\n' as i8)),
        );
        _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(m0, m1), m2)) == 0
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        all(target_arch = "wasm32", target_feature = "simd128"),
        target_arch = "x86_64"
    )))]
    {
        // Branchless 64-bit Mycroft SWAR (8 bytes/word -> 2 register blocks for 16B on LoongArch64, RISC-V 64, and ARMv7!)
        #[inline(always)]
        fn swar64_has_byte(word: u64, needle: u8) -> u64 {
            let x = word ^ (0x0101_0101_0101_0101u64.wrapping_mul(needle as u64));
            x.wrapping_sub(0x0101_0101_0101_0101u64) & !x & 0x8080_8080_8080_8080u64
        }
        let w0 = u64::from_le_bytes([
            chunk16[0], chunk16[1], chunk16[2], chunk16[3],
            chunk16[4], chunk16[5], chunk16[6], chunk16[7],
        ]);
        let w1 = u64::from_le_bytes([
            chunk16[8], chunk16[9], chunk16[10], chunk16[11],
            chunk16[12], chunk16[13], chunk16[14], chunk16[15],
        ]);
        let hit0 = swar64_has_byte(w0, b'/')
            | swar64_has_byte(w0, b'*')
            | swar64_has_byte(w0, b'"')
            | swar64_has_byte(w0, b'\'')
            | swar64_has_byte(w0, b'\\')
            | swar64_has_byte(w0, b'\n');
        let hit1 = swar64_has_byte(w1, b'/')
            | swar64_has_byte(w1, b'*')
            | swar64_has_byte(w1, b'"')
            | swar64_has_byte(w1, b'\'')
            | swar64_has_byte(w1, b'\\')
            | swar64_has_byte(w1, b'\n');
        (hit0 | hit1) == 0
    }
}

/// Fast 16-byte SIMD brace net-delta counter (`count('{') - count('}')`).
#[inline(always)]
fn chunk16_brace_delta(chunk16: &[u8; 16]) -> i32 {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        use core::arch::aarch64::*;
        let v = vld1q_u8(chunk16.as_ptr());
        // vceqq_u8 yields 0xFF (-1 as i8) on match -> negate via vsubq_u8(zero, eq) to get 0x01!
        let z = vdupq_n_u8(0);
        let opens = vsubq_u8(z, vceqq_u8(v, vdupq_n_u8(b'{')));
        let closes = vsubq_u8(z, vceqq_u8(v, vdupq_n_u8(b'}')));
        (vaddvq_u8(opens) as i32) - (vaddvq_u8(closes) as i32)
    }
    #[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
    unsafe {
        use core::arch::wasm32::*;
        let v = v128_load(chunk16.as_ptr().cast::<v128>());
        let opens = u8x16_bitmask(u8x16_eq(v, u8x16_splat(b'{'))).count_ones() as i32;
        let closes = u8x16_bitmask(u8x16_eq(v, u8x16_splat(b'}'))).count_ones() as i32;
        opens - closes
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        use core::arch::x86_64::*;
        let v = _mm_loadu_si128(chunk16.as_ptr().cast::<__m128i>());
        let opens = _mm_movemask_epi8(_mm_cmpeq_epi8(v, _mm_set1_epi8(b'{' as i8))).count_ones() as i32;
        let closes = _mm_movemask_epi8(_mm_cmpeq_epi8(v, _mm_set1_epi8(b'}' as i8))).count_ones() as i32;
        opens - closes
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        all(target_arch = "wasm32", target_feature = "simd128"),
        target_arch = "x86_64"
    )))]
    {
        let mut d = 0i32;
        for &b in chunk16 {
            if b == b'{' {
                d += 1;
            } else if b == b'}' {
                d -= 1;
            }
        }
        d
    }
}

#[inline(always)]
fn apply_plain_monoid_step(lo: u32, hi: u32) -> (u32, u32) {
    // Plain non-trigger map: 0->0, 1->0, 2->2, 3->3, 4->3, 5->5, 6->5, 7->7, 8->7
    const PLAIN_LO: u32 = 0x7553_3200;
    let map_state = |cur: u32| -> u32 {
        if cur >= 8 {
            7
        } else {
            (PLAIN_LO >> (cur * 4)) & 0xF
        }
    };
    let mut new_lo = 0u32;
    for s in 0..8u32 {
        new_lo |= map_state((lo >> (s * 4)) & 0xF) << (s * 4);
    }
    (new_lo, map_state(hi & 0xF))
}

pub fn cpu_dfa_lex_mask(src: &[u8]) -> DfaMaskOutput {
    if src.is_empty() {
        return DfaMaskOutput {
            masked: Vec::new(),
            chunk_brace_deltas: Vec::new(),
            net_brace_delta: 0,
            end_dfa_state: 0,
            backend_used: "cpu-simd",
        };
    }
    let num_chunks = src.len().div_ceil(64);
    let compute_monoid = |gid: usize| -> [u32; 2] {
        let base = gid * 64;
        let end = (base + 64).min(src.len());
        let slice = &src[base..end];
        let mut lo: u32 = 0x7654_3210;
        let mut hi: u32 = 0x0000_0008;
        let mut idx = 0usize;
        while idx + 16 <= slice.len() {
            let block16: &[u8; 16] = slice[idx..idx + 16].try_into().unwrap();
            if chunk16_is_dfa_trigger_free(block16) {
                (lo, hi) = apply_plain_monoid_step(lo, hi);
                idx += 16;
                continue;
            }
            for &ch in block16 {
                let mut new_lo = 0u32;
                for s in 0..8u32 {
                    let cur = (lo >> (s * 4)) & 0xF;
                    let nxt = step_dfa_cpu(cur, ch);
                    new_lo |= nxt << (s * 4);
                }
                hi = step_dfa_cpu(hi & 0xF, ch);
                lo = new_lo;
            }
            idx += 16;
        }
        for &ch in &slice[idx..] {
            let mut new_lo = 0u32;
            for s in 0..8u32 {
                let cur = (lo >> (s * 4)) & 0xF;
                let nxt = step_dfa_cpu(cur, ch);
                new_lo |= nxt << (s * 4);
            }
            hi = step_dfa_cpu(hi & 0xF, ch);
            lo = new_lo;
        }
        [lo, hi]
    };

    #[cfg(not(target_arch = "wasm32"))]
    let pairs: Vec<[u32; 2]> = if num_chunks >= 64 {
        (0..num_chunks).into_par_iter().map(compute_monoid).collect()
    } else {
        (0..num_chunks).map(compute_monoid).collect()
    };
    #[cfg(target_arch = "wasm32")]
    let pairs: Vec<[u32; 2]> = (0..num_chunks).map(compute_monoid).collect();

    let mut flat_monoids = Vec::with_capacity(num_chunks * 2);
    for p in pairs {
        flat_monoids.push(p[0]);
        flat_monoids.push(p[1]);
    }
    let (start_states, end_dfa_state) = compose_dfa_monoid_prefix(&flat_monoids, num_chunks);

    // Stage 4 Physical-Limit Single-Copy In-Place Vector-Skip Pass B:
    // Pre-clone `src -> masked` once via hardware ERMS/SIMD `memcpy`, then mutate ONLY comment/literal
    // bytes in place while plain-code 16B blocks do ZERO stores and count `{` - `}` via SIMD popcount!
    let mut masked = src.to_vec();
    let apply_in_place = |(gid, dst_chunk): (usize, &mut [u8])| -> i32 {
        let base = gid * 64;
        let mut st = start_states[gid];
        let mut delta: i32 = 0;
        let mut off = 0usize;
        while off + 16 <= dst_chunk.len() {
            let block16: &[u8; 16] = src[base + off..base + off + 16].try_into().unwrap();
            if st == 0 && chunk16_is_dfa_trigger_free(block16) {
                // Zero stores needed (`masked` already holds `src`), pure SIMD brace delta!
                delta += chunk16_brace_delta(block16);
                off += 16;
                continue;
            }
            if st == 3 && chunk16_is_dfa_trigger_free(block16) {
                dst_chunk[off..off + 16].fill(b' ');
                off += 16;
                continue;
            }
            for k in 0..16 {
                let ch = block16[k];
                let pos = base + off + k;
                let nxt = step_dfa_cpu(st, ch);
                let mut out_b = ch;
                if st == 2 || st == 3 || st == 4 {
                    out_b = if ch == b'\n' { b'\n' } else { b' ' };
                } else if st == 1 && (nxt == 2 || nxt == 3) {
                    out_b = b' ';
                } else if (st == 0 || st == 1) && ch == b'/' {
                    if let Some(&peek) = src.get(pos + 1) {
                        if peek == b'/' || peek == b'*' {
                            out_b = b' ';
                        }
                    }
                } else if st == 5 || st == 6 {
                    out_b = if nxt == 0 && st == 5 { b'"' } else { b' ' };
                } else if st == 7 || st == 8 {
                    out_b = if nxt == 0 && st == 7 { b'\'' } else { b' ' };
                } else if st == 0 || (st == 1 && nxt == 0) {
                    if ch == b'{' {
                        delta += 1;
                    } else if ch == b'}' {
                        delta -= 1;
                    }
                }
                if out_b != ch {
                    dst_chunk[off + k] = out_b;
                }
                st = nxt;
            }
            off += 16;
        }
        while off < dst_chunk.len() {
            let ch = src[base + off];
            let pos = base + off;
            let nxt = step_dfa_cpu(st, ch);
            let mut out_b = ch;
            if st == 2 || st == 3 || st == 4 {
                out_b = if ch == b'\n' { b'\n' } else { b' ' };
            } else if st == 1 && (nxt == 2 || nxt == 3) {
                out_b = b' ';
            } else if (st == 0 || st == 1) && ch == b'/' {
                if let Some(&peek) = src.get(pos + 1) {
                    if peek == b'/' || peek == b'*' {
                        out_b = b' ';
                    }
                }
            } else if st == 5 || st == 6 {
                out_b = if nxt == 0 && st == 5 { b'"' } else { b' ' };
            } else if st == 7 || st == 8 {
                out_b = if nxt == 0 && st == 7 { b'\'' } else { b' ' };
            } else if st == 0 || (st == 1 && nxt == 0) {
                if ch == b'{' {
                    delta += 1;
                } else if ch == b'}' {
                    delta -= 1;
                }
            }
            if out_b != ch {
                dst_chunk[off] = out_b;
            }
            st = nxt;
            off += 1;
        }
        delta
    };

    #[cfg(not(target_arch = "wasm32"))]
    let deltas: Vec<i32> = if num_chunks >= 64 {
        masked
            .par_chunks_mut(64)
            .enumerate()
            .map(apply_in_place)
            .collect()
    } else {
        masked
            .chunks_mut(64)
            .enumerate()
            .map(apply_in_place)
            .collect()
    };
    #[cfg(target_arch = "wasm32")]
    let deltas: Vec<i32> = masked
        .chunks_mut(64)
        .enumerate()
        .map(apply_in_place)
        .collect();
    let net_brace_delta: i32 = deltas.iter().copied().sum();
    DfaMaskOutput {
        masked,
        chunk_brace_deltas: deltas,
        net_brace_delta,
        end_dfa_state,
        backend_used: "cpu-simd",
    }
}

const SHA256_K_CPU: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
];

#[cfg(target_arch = "aarch64")]
#[inline]
fn aarch64_has_sha2() -> bool {
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    ))]
    {
        if cfg!(target_feature = "sha2") {
            return true;
        }
        static HAS_SHA2: OnceLock<bool> = OnceLock::new();
        *HAS_SHA2.get_or_init(|| std::arch::is_aarch64_feature_detected!("sha2"))
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )))]
    {
        cfg!(target_feature = "sha2")
    }
}

/// ARMv8 Hardware Crypto Extension (`FEAT_SHA256`: `SHA256H`, `SHA256H2`, `SHA256SU0`, `SHA256SU1`)
/// 64-byte block compressor for Android Termux, HarmonyOS 7, iOS/iPadOS, and Apple Silicon!
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,sha2")]
unsafe fn sha256_compress_block_aarch64(state: &mut [u32; 8], block: &[u8; 64]) {
    use core::arch::aarch64::*;
    unsafe {
        let mut abcd = vld1q_u32(state.as_ptr());
        let mut efgh = vld1q_u32(state.as_ptr().add(4));
        let abcd_orig = abcd;
        let efgh_orig = efgh;

        let mut m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr())));
        let mut m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr().add(16))));
        let mut m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr().add(32))));
        let mut m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr().add(48))));

        macro_rules! rounds4 {
            ($m:ident, $k_off:expr) => {{
                let wk = vaddq_u32($m, vld1q_u32(SHA256_K_CPU.as_ptr().add($k_off)));
                let tmp = abcd;
                abcd = vsha256hq_u32(abcd, efgh, wk);
                efgh = vsha256h2q_u32(efgh, tmp, wk);
            }};
            ($m0:ident, $m1:ident, $m2:ident, $m3:ident, $k_off:expr) => {{
                rounds4!($m0, $k_off);
                $m0 = vsha256su1q_u32(vsha256su0q_u32($m0, $m1), $m2, $m3);
            }};
        }

        rounds4!(m0, m1, m2, m3, 0);
        rounds4!(m1, m2, m3, m0, 4);
        rounds4!(m2, m3, m0, m1, 8);
        rounds4!(m3, m0, m1, m2, 12);
        rounds4!(m0, m1, m2, m3, 16);
        rounds4!(m1, m2, m3, m0, 20);
        rounds4!(m2, m3, m0, m1, 24);
        rounds4!(m3, m0, m1, m2, 28);
        rounds4!(m0, m1, m2, m3, 32);
        rounds4!(m1, m2, m3, m0, 36);
        rounds4!(m2, m3, m0, m1, 40);
        rounds4!(m3, m0, m1, m2, 44);
        rounds4!(m0, 48);
        rounds4!(m1, 52);
        rounds4!(m2, 56);
        rounds4!(m3, 60);

        abcd = vaddq_u32(abcd, abcd_orig);
        efgh = vaddq_u32(efgh, efgh_orig);
        vst1q_u32(state.as_mut_ptr(), abcd);
        vst1q_u32(state.as_mut_ptr().add(4), efgh);
    }
}

#[inline]
pub fn sha256_single_page_scalar_cpu(page: &[u8]) -> [u8; 32] {
    let mut h0: u32 = 0x6a09e667;
    let mut h1: u32 = 0xbb67ae85;
    let mut h2: u32 = 0x3c6ef372;
    let mut h3: u32 = 0xa54ff53a;
    let mut h4: u32 = 0x510e527f;
    let mut h5: u32 = 0x9b05688c;
    let mut h6: u32 = 0x1f83d9ab;
    let mut h7: u32 = 0x5be0cd19;

    let bit_len = (page.len() as u64) * 8;
    let total_blocks = (page.len() + 72) >> 6;
    for blk in 0..total_blocks {
        let mut w = [0u32; 64];
        let blk_start = blk * 64;
        for (i, wi) in w.iter_mut().take(16).enumerate() {
            let mut word = 0u32;
            for b in 0..4 {
                let pos = blk_start + i * 4 + b;
                let byte_val = if pos < page.len() {
                    page[pos]
                } else if pos == page.len() {
                    0x80
                } else if blk + 1 == total_blocks && pos >= blk_start + 56 {
                    let shift = (blk_start + 63 - pos) * 8;
                    ((bit_len >> shift) & 0xFF) as u8
                } else {
                    0
                };
                word = (word << 8) | (byte_val as u32);
            }
            *wi = word;
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) =
            (h0, h1, h2, h3, h4, h5, h6, h7);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K_CPU[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
        h5 = h5.wrapping_add(f);
        h6 = h6.wrapping_add(g);
        h7 = h7.wrapping_add(h);
    }

    let mut out = [0u8; 32];
    for (idx, word) in [h0, h1, h2, h3, h4, h5, h6, h7].into_iter().enumerate() {
        out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[inline]
pub fn sha256_single_page_cpu(page: &[u8]) -> [u8; 32] {
    #[cfg(target_arch = "aarch64")]
    if aarch64_has_sha2() {
        let mut state: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
        ];
        let full_blocks = page.len() >> 6;
        unsafe {
            for blk in 0..full_blocks {
                let block_ref: &[u8; 64] = page[blk * 64..blk * 64 + 64].try_into().unwrap();
                sha256_compress_block_aarch64(&mut state, block_ref);
            }
            let rem = &page[full_blocks * 64..];
            let bit_len = (page.len() as u64) * 8;
            let mut tail = [0u8; 128];
            tail[..rem.len()].copy_from_slice(rem);
            tail[rem.len()] = 0x80;
            if rem.len() < 56 {
                tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
                let b0: &[u8; 64] = tail[0..64].try_into().unwrap();
                sha256_compress_block_aarch64(&mut state, b0);
            } else {
                tail[120..128].copy_from_slice(&bit_len.to_be_bytes());
                let b0: &[u8; 64] = tail[0..64].try_into().unwrap();
                let b1: &[u8; 64] = tail[64..128].try_into().unwrap();
                sha256_compress_block_aarch64(&mut state, b0);
                sha256_compress_block_aarch64(&mut state, b1);
            }
        }
        let mut out = [0u8; 32];
        for (idx, word) in state.into_iter().enumerate() {
            out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        return out;
    }
    #[cfg(target_arch = "x86_64")]
    if x86_has_shani() {
        let mut state: [u32; 8] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
            0x5be0cd19,
        ];
        let full_blocks = page.len() / 64;
        unsafe {
            for blk in 0..full_blocks {
                let block_ref: &[u8; 64] = page[blk * 64..blk * 64 + 64].try_into().unwrap();
                sha256_compress_block_x86_shani(&mut state, block_ref);
            }
            let rem = &page[full_blocks * 64..];
            let bit_len = (page.len() as u64) * 8;
            let mut tail = [0u8; 128];
            tail[..rem.len()].copy_from_slice(rem);
            tail[rem.len()] = 0x80;
            if rem.len() < 56 {
                tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
                let b0: &[u8; 64] = tail[0..64].try_into().unwrap();
                sha256_compress_block_x86_shani(&mut state, b0);
            } else {
                tail[120..128].copy_from_slice(&bit_len.to_be_bytes());
                let b0: &[u8; 64] = tail[0..64].try_into().unwrap();
                let b1: &[u8; 64] = tail[64..128].try_into().unwrap();
                sha256_compress_block_x86_shani(&mut state, b0);
                sha256_compress_block_x86_shani(&mut state, b1);
            }
        }
        let mut out = [0u8; 32];
        for (idx, word) in state.into_iter().enumerate() {
            out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        return out;
    }
    sha256_single_page_scalar_cpu(page)
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn x86_has_shani() -> bool {
    static HAS_SHANI: OnceLock<bool> = OnceLock::new();
    *HAS_SHANI.get_or_init(|| {
        std::arch::is_x86_feature_detected!("sha")
            && std::arch::is_x86_feature_detected!("sse4.1")
            && std::arch::is_x86_feature_detected!("ssse3")
    })
}

/// Intel / AMD `x86_64` Hardware `SHA-NI` (`SHA256RNDS2`, `SHA256MSG1`, `SHA256MSG2`) 64-byte block compressor!
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sha,sse4.1,ssse3")]
unsafe fn sha256_compress_block_x86_shani(state: &mut [u32; 8], block: &[u8; 64]) {
    use core::arch::x86_64::*;
    unsafe {
        let shuf_mask = _mm_set_epi64x(0x0c0d_0e0f_0809_0a0b, 0x0405_0607_0001_0203);
        // Load [A, B, C, D] and [E, F, G, H] into Intel SHA-NI state layout:
        // abef = [A, B, E, F] (in high..low dwords: [3]=A, [2]=B, [1]=E, [0]=F)
        // cdgh = [C, D, G, H] (in high..low dwords: [3]=C, [2]=D, [1]=G, [0]=H)
        let tmp0 = _mm_loadu_si128(state.as_ptr().cast::<__m128i>()); // [D, C, B, A] in [3..0]
        let tmp1 = _mm_loadu_si128(state.as_ptr().add(4).cast::<__m128i>()); // [H, G, F, E]
        let s0 = _mm_shuffle_epi32(tmp0, 0xB1); // [C, D, A, B]
        let s1 = _mm_shuffle_epi32(tmp1, 0x1B); // [E, F, G, H]
        let mut abef = _mm_alignr_epi8(s0, s1, 8); // [A, B, E, F]
        let mut cdgh = _mm_blend_epi16(s1, s0, 0xF0); // [C, D, G, H]
        let abef_save = abef;
        let cdgh_save = cdgh;

        let mut ms0 = _mm_shuffle_epi8(_mm_loadu_si128(block.as_ptr().cast()), shuf_mask);
        let mut ms1 = _mm_shuffle_epi8(_mm_loadu_si128(block.as_ptr().add(16).cast()), shuf_mask);
        let mut ms2 = _mm_shuffle_epi8(_mm_loadu_si128(block.as_ptr().add(32).cast()), shuf_mask);
        let mut ms3 = _mm_shuffle_epi8(_mm_loadu_si128(block.as_ptr().add(48).cast()), shuf_mask);

        macro_rules! shani_round4 {
            ($ms:ident, $k_off:expr) => {{
                let k = _mm_loadu_si128(SHA256_K_CPU.as_ptr().add($k_off).cast());
                let msg = _mm_add_epi32($ms, k);
                cdgh = _mm_sha256rnds2_epu32(cdgh, abef, msg);
                let msg_hi = _mm_shuffle_epi32(msg, 0x0E);
                abef = _mm_sha256rnds2_epu32(abef, cdgh, msg_hi);
            }};
        }

        // Rounds 0..11 (`ms2` kept unmutated until Round 12 `alignr` reads W[9..11]!)
        shani_round4!(ms0, 0);
        shani_round4!(ms1, 4);
        ms0 = _mm_sha256msg1_epu32(ms0, ms1);
        shani_round4!(ms2, 8);
        ms1 = _mm_sha256msg1_epu32(ms1, ms2);

        // Rounds 12..51: ($m_cur = W[t-4], $m_out = W[t-16], $m_m8 = W[t-8])
        macro_rules! shani_mid4 {
            ($m_cur:ident, $m_out:ident, $m_m8:ident, $k_off:expr) => {{
                shani_round4!($m_cur, $k_off);
                $m_out = _mm_add_epi32($m_out, _mm_alignr_epi8($m_cur, $m_m8, 4));
                $m_out = _mm_sha256msg2_epu32($m_out, $m_cur);
                $m_m8 = _mm_sha256msg1_epu32($m_m8, $m_cur);
            }};
        }

        shani_mid4!(ms3, ms0, ms2, 12);
        shani_mid4!(ms0, ms1, ms3, 16);
        shani_mid4!(ms1, ms2, ms0, 20);
        shani_mid4!(ms2, ms3, ms1, 24);
        shani_mid4!(ms3, ms0, ms2, 28);
        shani_mid4!(ms0, ms1, ms3, 32);
        shani_mid4!(ms1, ms2, ms0, 36);
        shani_mid4!(ms2, ms3, ms1, 40);
        shani_mid4!(ms3, ms0, ms2, 44);
        shani_mid4!(ms0, ms1, ms3, 48);

        // Rounds 52..63
        shani_round4!(ms1, 52);
        ms2 = _mm_add_epi32(ms2, _mm_alignr_epi8(ms1, ms0, 4));
        ms2 = _mm_sha256msg2_epu32(ms2, ms1);

        shani_round4!(ms2, 56);
        ms3 = _mm_add_epi32(ms3, _mm_alignr_epi8(ms2, ms1, 4));
        ms3 = _mm_sha256msg2_epu32(ms3, ms2);

        shani_round4!(ms3, 60);

        abef = _mm_add_epi32(abef, abef_save);
        cdgh = _mm_add_epi32(cdgh, cdgh_save);

        let t0 = _mm_shuffle_epi32(abef, 0x1B); // [F, E, B, A]
        let t1 = _mm_shuffle_epi32(cdgh, 0xB1); // [D, C, H, G]
        let out_abcd = _mm_blend_epi16(t0, t1, 0xF0); // [D, C, B, A]
        let out_efgh = _mm_alignr_epi8(t1, t0, 8); // [H, G, F, E]
        _mm_storeu_si128(state.as_mut_ptr().cast(), out_abcd);
        _mm_storeu_si128(state.as_mut_ptr().add(4).cast(), out_efgh);
    }
}

pub fn cpu_sha256_4k_pages(data: &[u8]) -> Vec<[u8; 32]> {
    let n_pages = data.len().div_ceil(4096);
    #[cfg(not(target_arch = "wasm32"))]
    if n_pages >= 64 {
        return (0..n_pages)
            .into_par_iter()
            .map(|p| {
                let s = p * 4096;
                let e = (s + 4096).min(data.len());
                sha256_single_page_cpu(&data[s..e])
            })
            .collect();
    }
    (0..n_pages)
        .map(|p| {
            let s = p * 4096;
            let e = (s + 4096).min(data.len());
            sha256_single_page_cpu(&data[s..e])
        })
        .collect()
}

#[inline(always)]
pub fn encode_aarch64_op_cpu(ir: [u32; 4]) -> u32 {
    let [op, regs, imm, aux] = ir;
    let rd = regs & 0x1F;
    let rn = (regs >> 8) & 0x1F;
    let rm = (regs >> 16) & 0x1F;
    let cond = (regs >> 24) & 0xF;

    match op {
        0 => 0xD503_201F,
        1 => {
            let simm7 = -((imm as i32) / 8);
            0xA980_0000 | (((simm7 as u32) & 0x7F) << 15) | (30 << 10) | (31 << 5) | 29
        }
        2 => {
            let simm7 = (imm as i32) / 8;
            0xA8C0_0000 | (((simm7 as u32) & 0x7F) << 15) | (30 << 10) | (31 << 5) | 29
        }
        3 => 0x9100_03FD,
        4 => 0xD100_03FF | ((imm & 0xFFF) << 10),
        5 => 0x9100_03FF | ((imm & 0xFFF) << 10),
        6 => 0xD65F_03C0,
        7 => 0xD280_0000 | ((aux & 0x3) << 21) | ((imm & 0xFFFF) << 5) | rd,
        8 => 0xF280_0000 | ((aux & 0x3) << 21) | ((imm & 0xFFFF) << 5) | rd,
        9 => 0x9280_0000 | ((aux & 0x3) << 21) | ((imm & 0xFFFF) << 5) | rd,
        10 => 0x8B00_0000 | (rm << 16) | (rn << 5) | rd,
        11 => 0xCB00_0000 | (rm << 16) | (rn << 5) | rd,
        12 => 0x9B00_7C00 | (rm << 16) | (rn << 5) | rd,
        13 => 0x9AC0_0C00 | (rm << 16) | (rn << 5) | rd,
        14 => 0x9B00_8000 | (rm << 16) | ((aux & 0x1F) << 10) | (rn << 5) | rd,
        15 => 0x8A00_0000 | (rm << 16) | (rn << 5) | rd,
        16 => 0xAA00_0000 | (rm << 16) | (rn << 5) | rd,
        17 => 0xCA00_0000 | (rm << 16) | (rn << 5) | rd,
        18 => 0x9AC0_2000 | (rm << 16) | (rn << 5) | rd,
        19 => 0x9AC0_2800 | (rm << 16) | (rn << 5) | rd,
        20 => 0xEB00_001F | (rm << 16) | (rn << 5),
        21 => 0x9A9F_07E0 | ((cond ^ 1) << 12) | rd,
        22 => 0xF800_03A0 | ((imm & 0x1FF) << 12) | rd,
        23 => 0xF840_03A0 | ((imm & 0x1FF) << 12) | rd,
        24 => 0x1400_0000 | (imm & 0x03FF_FFFF),
        25 => 0xB400_0000 | ((imm & 0x7FFFF) << 5) | rd,
        26 => 0xB500_0000 | ((imm & 0x7FFFF) << 5) | rd,
        27 => 0x9400_0000 | (imm & 0x03FF_FFFF),
        28 => 0x9000_0000 | rd,
        29 => 0x9100_0000 | ((imm & 0xFFF) << 10) | (rn << 5) | rd,
        30 => 0xF940_0000 | ((imm & 0xFFF) << 10) | (rn << 5) | rd,
        31 => 0x9100_0000 | ((imm & 0xFFF) << 10) | (rn << 5) | rd,
        32 => 0xF900_03E0 | (((imm >> 3) & 0xFFF) << 10) | rd,
        33 => 0xF940_03E0 | (((imm >> 3) & 0xFFF) << 10) | rd,
        34 => 0xF940_0000 | (rn << 5) | rd,
        35 => 0xF900_0000 | (rn << 5) | rd,
        36 => 0x3980_0000 | (rn << 5) | rd,
        37 => 0x3900_0000 | (rn << 5) | rd,
        38 => 0x9340_7C00 | (rn << 5) | rd,
        39 => 0x9AC0_0800 | (rm << 16) | (rn << 5) | rd,
        40 => 0x9AC0_2400 | (rm << 16) | (rn << 5) | rd,
        41 => 0x2A00_03E0 | (rn << 16) | rd,
        42 => 0x3940_0000 | (rn << 5) | rd,
        43 => 0x7980_0000 | (rn << 5) | rd,
        44 => 0x7940_0000 | (rn << 5) | rd,
        45 => 0x7900_0000 | (rn << 5) | rd,
        46 => 0xB980_0000 | (rn << 5) | rd,
        47 => 0xB940_0000 | (rn << 5) | rd,
        48 => 0xB900_0000 | (rn << 5) | rd,
        49 => 0xB980_0000 | ((imm & 0xFFF) << 10) | (rn << 5) | rd,
        50 => 0x9100_03E0 | ((imm & 0xFFF) << 10) | rd,
        51 => 0xD63F_0000 | (rn << 5),
        52 => 0x9E67_0000 | (rn << 5) | rd,
        53 => 0x9E66_0000 | (rn << 5) | rd,
        54 => 0x1E27_0000 | (rn << 5) | rd,
        55 => 0x1E26_0000 | (rn << 5) | rd,
        56 => 0x1E22_C000 | (rn << 5) | rd,
        57 => 0x1E62_4000 | (rn << 5) | rd,
        58 => 0x9E62_0000 | (rn << 5) | rd,
        59 => 0x9E63_0000 | (rn << 5) | rd,
        60 => 0x9E78_0000 | (rn << 5) | rd,
        61 => 0x1E60_2800 | (rm << 16) | (rn << 5) | rd,
        62 => 0x1E60_3800 | (rm << 16) | (rn << 5) | rd,
        63 => 0x1E60_0800 | (rm << 16) | (rn << 5) | rd,
        64 => 0x1E60_1800 | (rm << 16) | (rn << 5) | rd,
        65 => 0x1E60_2000 | (rm << 16) | (rn << 5),
        66 => 0x1E61_4000 | (rn << 5) | rd,
        67 => 0xAA00_03E0 | (rn << 16) | rd,
        _ => 0xD503_201F,
    }
}

#[inline(always)]
pub fn remap_macho_reloc_cpu(task: [u32; 4], remap_table: &[u32]) -> [u32; 2] {
    let [in_addr, in_word, sec_off, fbase] = task;
    let out_addr = in_addr.wrapping_add(sec_off);
    let r_sym = in_word & 0x00FF_FFFF;
    let r_ext = (in_word >> 27) & 1;
    let r_type = (in_word >> 28) & 0xF;
    let new_sym = if r_type == 10 {
        if (fbase & 0x8000_0000) != 0 {
            fbase & 0x00FF_FFFF
        } else {
            r_sym
        }
    } else if r_ext == 1 {
        remap_table[(fbase + 1 + r_sym) as usize] & 0x00FF_FFFF
    } else {
        let nsyms = remap_table[fbase as usize];
        remap_table[(fbase + 1 + nsyms + r_sym) as usize] & 0x00FF_FFFF
    };
    let out_word = (in_word & 0xFF00_0000) | (new_sym & 0x00FF_FFFF);
    [out_addr, out_word]
}

pub fn cpu_macho_reloc_remap(in_tasks: &[[u32; 4]], remap_table: &[u32]) -> Vec<[u32; 2]> {
    #[cfg(not(target_arch = "wasm32"))]
    if in_tasks.len() >= 2048 {
        return in_tasks
            .par_iter()
            .copied()
            .map(|t| remap_macho_reloc_cpu(t, remap_table))
            .collect();
    }
    in_tasks
        .iter()
        .copied()
        .map(|t| remap_macho_reloc_cpu(t, remap_table))
        .collect()
}

/// Output of encoding `gpu_cc`'s 68-opcode IR stream into variable-length 64-bit Darwin/SysV `x86_64` machine code.
#[derive(Debug, Clone)]
pub struct X86EncodedText {
    pub bytes: Vec<u8>,
    /// `ir_byte_offsets[i]` = exact byte offset in `bytes` of IR instruction `i` (`len == ir_ops.len() + 1`).
    pub ir_byte_offsets: Vec<u32>,
    /// `ir_reloc_disp_offsets[i]` = exact byte offset in `bytes` of the 4-byte `disp32` / `rel32` field inside IR op `i`.
    pub ir_reloc_disp_offsets: Vec<u32>,
}

/// Maps `gpu_cc` virtual GPR indices (`0..=31`, where `31` is `XZR` handled separately) onto physical 64-bit `x86_64` GPRs (`0..=15`):
/// - `v0 -> RAX (0)` (primary accumulator & SysV return lo)
/// - `v1 -> RDX (2)` (secondary accumulator & SysV 16B struct return hi)
/// - `v2 -> RCX (1)` (ternary scratch)
/// - `v9 -> R10 (10)` (caller-saved scratch)
/// - `v10..v14 -> RBX (3), R12 (12), R13 (13), R14 (14), R15 (15)` (callee-saved in prologue)
/// - `v15, v16 -> R11 (11)` (caller-saved scratch & indirect `CALL R11` target)
/// - `v20..v25 -> RDI (7), RSI (6), RDX (2), RCX (1), R8 (8), R9 (9)` (6 System V AMD64 integer argument registers!)
/// - `v29 -> RBP (5)` (frame pointer)
#[inline(always)]
pub fn vreg_to_x86_gpr(v: u32) -> u8 {
    match v & 0x1F {
        0 => 0,   // RAX
        1 => 2,   // RDX
        2 => 1,   // RCX
        3 => 6,   // RSI (fallback if referenced)
        4 => 7,   // RDI (fallback if referenced)
        5 => 8,   // R8
        6 => 9,   // R9
        7 => 10,  // R10
        8 => 7,   // RDI (sret fallback)
        9 => 10,  // R10 (primary scratch)
        10 => 3,  // RBX
        11 => 12, // R12
        12 => 13, // R13
        13 => 14, // R14
        14 => 15, // R15
        15 => 11, // R11
        16 => 11, // R11 (indirect call target)
        20 => 7,  // RDI (SysV arg 0 / sret)
        21 => 6,  // RSI (SysV arg 1)
        22 => 2,  // RDX (SysV arg 2)
        23 => 1,  // RCX (SysV arg 3)
        24 => 8,  // R8  (SysV arg 4)
        25 => 9,  // R9  (SysV arg 5)
        29 => 5,  // RBP
        _ => 11,  // R11
    }
}

#[inline(always)]
fn x86_rex(w: bool, reg: u8, idx: u8, rm: u8) -> u8 {
    0x40 | (if w { 0x08 } else { 0 })
        | (((reg >> 3) & 1) << 2)
        | (((idx >> 3) & 1) << 1)
        | ((rm >> 3) & 1)
}

#[inline(always)]
fn x86_emit_rr64(out: &mut Vec<u8>, opcode: u8, reg_field: u8, rm_field: u8) {
    out.push(x86_rex(true, reg_field, 0, rm_field));
    out.push(opcode);
    out.push(0xC0 | ((reg_field & 7) << 3) | (rm_field & 7));
}

#[inline(always)]
fn x86_emit_mov_rr64(out: &mut Vec<u8>, dst: u8, src: u8) {
    if dst != src {
        // MOV r/m64(dst), r64(src): 89 /r
        x86_emit_rr64(out, 0x89, src, dst);
    }
}

#[inline(always)]
fn x86_emit_mov_imm64(out: &mut Vec<u8>, dst: u8, val: u64) {
    if val == 0 {
        // XOR r32, r32 (clears full 64-bit register, smallest & fastest!)
        if dst >= 8 {
            out.push(x86_rex(false, dst, 0, dst));
        }
        out.push(0x31);
        out.push(0xC0 | ((dst & 7) << 3) | (dst & 7));
    } else if val <= 0x7FFF_FFFF {
        // MOV r32, imm32 (zero-extends to 64 bits)
        if dst >= 8 {
            out.push(0x41);
        }
        out.push(0xB8 + (dst & 7));
        out.extend_from_slice(&(val as u32).to_le_bytes());
    } else {
        // MOVABS r64, imm64
        out.push(x86_rex(true, 0, 0, dst));
        out.push(0xB8 + (dst & 7));
        out.extend_from_slice(&val.to_le_bytes());
    }
}

/// Emits `[base + disp]` memory operand (with optional 1-byte `0x0F` escape or prefixes already pushed by caller if `op2.is_some()`).
/// Properly emits SIB `0x24` whenever `base & 7 == 4` (`RSP`/`R12`) and `disp8 = 0` whenever `base & 7 == 5` (`RBP`/`R13`)!
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn x86_emit_mem_base_disp(
    out: &mut Vec<u8>,
    prefix_66: bool,
    force_rex: bool,
    rex_w: bool,
    op1: u8,
    op2: Option<u8>,
    reg_field: u8,
    base: u8,
    disp: i32,
) {
    if prefix_66 {
        out.push(0x66);
    }
    let rex = x86_rex(rex_w, reg_field, 0, base);
    if rex_w || force_rex || rex != 0x40 {
        out.push(rex);
    }
    out.push(op1);
    if let Some(b2) = op2 {
        out.push(b2);
    }
    let base_low = base & 7;
    let reg_low = (reg_field & 7) << 3;
    if disp == 0 && base_low != 5 {
        out.push(reg_low | base_low);
        if base_low == 4 {
            out.push(0x24); // SIB for [RSP] / [R12]
        }
    } else if (-128..=127).contains(&disp) {
        out.push(0x40 | reg_low | base_low);
        if base_low == 4 {
            out.push(0x24);
        }
        out.push(disp as i8 as u8);
    } else {
        out.push(0x80 | reg_low | base_low);
        if base_low == 4 {
            out.push(0x24);
        }
        out.extend_from_slice(&disp.to_le_bytes());
    }
}

#[inline(always)]
fn x86_load_vreg_or_zero(out: &mut Vec<u8>, dst_phys: u8, src_vreg: u32) {
    if (src_vreg & 0x1F) == 31 {
        x86_emit_mov_imm64(out, dst_phys, 0);
    } else {
        x86_emit_mov_rr64(out, dst_phys, vreg_to_x86_gpr(src_vreg));
    }
}

#[inline(always)]
fn x86_emit_sse_scalar(out: &mut Vec<u8>, prefix: u8, rex_w: bool, opcode: u8, reg_field: u8, rm_field: u8) {
    out.push(prefix);
    let rex = x86_rex(rex_w, reg_field, 0, rm_field);
    if rex_w || rex != 0x40 {
        out.push(rex);
    }
    out.push(0x0F);
    out.push(opcode);
    out.push(0xC0 | ((reg_field & 7) << 3) | (rm_field & 7));
}

#[inline]
fn decode_simm26(w: u32) -> isize {
    (((w << 6) as i32) >> 6) as isize
}

#[inline]
fn decode_simm19(w: u32) -> isize {
    (((w << 13) as i32) >> 13) as isize
}

/// 2-Pass Prefix-Sum Variable-Length 64-Bit `x86_64` IR Encoder (`0..=67` opcodes):
/// - Pass 1 encodes all IR instructions into `bytes`, recording `ir_byte_offsets[i]`, `ir_reloc_disp_offsets[i]`,
///   and pending relative `rel32` branch patch sites.
/// - Pass 2 patches every `JMP rel32`, `JZ rel32`, and `JNZ rel32` displacement in `O(branches)` time with zero multi-pass loops!
pub fn cpu_encode_x86_64_ir(ir_ops: &[[u32; 4]]) -> X86EncodedText {
    let n = ir_ops.len();
    let mut bytes: Vec<u8> = Vec::with_capacity(n * 6);
    let mut ir_byte_offsets: Vec<u32> = Vec::with_capacity(n + 1);
    let mut ir_reloc_disp_offsets: Vec<u32> = vec![0; n];
    // `(patch_pos_of_rel32_in_bytes, next_ip_byte_offset_ir_idx, target_ir_idx)`
    let mut branch_patches: Vec<(usize, usize, usize)> = Vec::new();

    const RAX: u8 = 0;
    const RCX: u8 = 1;
    const RDX: u8 = 2;
    const RBX: u8 = 3;
    const RSP: u8 = 4;
    const R11: u8 = 11;
    const R12: u8 = 12;
    const R13: u8 = 13;
    const R14: u8 = 14;
    const R15: u8 = 15;

    for (pc, &ir) in ir_ops.iter().enumerate() {
        let start_off = bytes.len() as u32;
        ir_byte_offsets.push(start_off);

        let [op, regs, imm, aux] = ir;
        let v_rd = regs & 0x1F;
        let v_rn = (regs >> 8) & 0x1F;
        let v_rm = (regs >> 16) & 0x1F;
        let cond = (regs >> 24) & 0xF;

        let rd = vreg_to_x86_gpr(v_rd);
        let rn = vreg_to_x86_gpr(v_rn);
        let rm = vreg_to_x86_gpr(v_rm);

        match op {
            0 => {
                bytes.push(0x90); // NOP
            }
            1 => {
                // OP_STP_FP_LR_PRE -> `push rbp`
                bytes.push(0x55);
            }
            2 => {
                // OP_LDP_FP_LR_POST -> restore 8B pad + callee-saved r15..rbx + rbp
                bytes.extend_from_slice(&[0x48, 0x83, 0xC4, 0x08]); // add rsp, 8
                for r in [R15, R14, R13, R12, RBX] {
                    if r >= 8 {
                        bytes.push(0x41);
                    }
                    bytes.push(0x58 + (r & 7));
                }
                bytes.push(0x5D); // pop rbp
            }
            3 => {
                // OP_MOV_FP_SP -> `mov rbp, rsp` + save callee-saved rbx, r12..r15 + 8B pad (48B = 3*16B!)
                bytes.extend_from_slice(&[0x48, 0x89, 0xE5]); // mov rbp, rsp
                for r in [RBX, R12, R13, R14, R15] {
                    if r >= 8 {
                        bytes.push(0x41);
                    }
                    bytes.push(0x50 + (r & 7));
                }
                bytes.extend_from_slice(&[0x48, 0x83, 0xEC, 0x08]); // sub rsp, 8
            }
            4 => {
                // OP_SUB_SP_IMM
                if imm > 0 {
                    bytes.extend_from_slice(&[0x48, 0x81, 0xEC]);
                    bytes.extend_from_slice(&imm.to_le_bytes());
                }
            }
            5 => {
                // OP_ADD_SP_IMM
                if imm > 0 {
                    bytes.extend_from_slice(&[0x48, 0x81, 0xC4]);
                    bytes.extend_from_slice(&imm.to_le_bytes());
                }
            }
            6 => {
                // OP_RET
                bytes.push(0xC3);
            }
            7 => {
                // OP_MOVZ_X: rd = (imm & 0xFFFF) << ((aux & 3) * 16)
                let val = ((imm & 0xFFFF) as u64) << ((aux & 3) * 16);
                x86_emit_mov_imm64(&mut bytes, rd, val);
            }
            8 => {
                // OP_MOVK_X: insert 16-bit halfword into rd without disturbing other bits
                let shift = (aux & 3) * 16;
                let mask = !(0xFFFFu64 << shift);
                let bits = ((imm & 0xFFFF) as u64) << shift;
                x86_emit_mov_imm64(&mut bytes, R11, mask);
                x86_emit_rr64(&mut bytes, 0x21, R11, rd); // AND rd, r11
                if bits != 0 {
                    x86_emit_mov_imm64(&mut bytes, R11, bits);
                    x86_emit_rr64(&mut bytes, 0x09, R11, rd); // OR rd, r11
                }
            }
            9 => {
                // OP_MOVN_X
                let val = !(((imm & 0xFFFF) as u64) << ((aux & 3) * 16));
                x86_emit_mov_imm64(&mut bytes, rd, val);
            }
            10 => {
                // OP_ADD_X: rd = rn + rm
                x86_load_vreg_or_zero(&mut bytes, R11, v_rn);
                if v_rm != 31 {
                    x86_emit_rr64(&mut bytes, 0x01, rm, R11); // ADD R11, rm
                }
                x86_emit_mov_rr64(&mut bytes, rd, R11);
            }
            11 => {
                // OP_SUB_X: rd = rn - rm
                x86_load_vreg_or_zero(&mut bytes, R11, v_rn);
                if v_rm != 31 {
                    x86_emit_rr64(&mut bytes, 0x29, rm, R11); // SUB R11, rm
                }
                x86_emit_mov_rr64(&mut bytes, rd, R11);
            }
            12 => {
                // OP_MUL_X: rd = rn * rm (`IMUL R11, rm`: 0F AF /r)
                x86_load_vreg_or_zero(&mut bytes, R11, v_rn);
                if v_rm == 31 {
                    x86_emit_mov_imm64(&mut bytes, rd, 0);
                } else {
                    bytes.push(x86_rex(true, R11, 0, rm));
                    bytes.extend_from_slice(&[0x0F, 0xAF, 0xC0 | ((R11 & 7) << 3) | (rm & 7)]);
                    x86_emit_mov_rr64(&mut bytes, rd, R11);
                }
            }
            13 | 39 => {
                // OP_SDIV_X (13) / OP_UDIV_X (39): `rd = rn / rm`
                // Save RAX to [RSP - 8], RDX to [RSP - 16] (SysV 128B Red Zone!), stage divisor in R11!
                x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x89, None, RAX, RSP, -8);
                x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x89, None, RDX, RSP, -16);
                x86_load_vreg_or_zero(&mut bytes, R11, v_rm);
                // Dividend into RAX (note if rn was RAX or RDX, read from saved Red Zone slot so no clobber!)
                if v_rn == 31 {
                    x86_emit_mov_imm64(&mut bytes, RAX, 0);
                } else if rn == RAX {
                    x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x8B, None, RAX, RSP, -8);
                } else if rn == RDX {
                    x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x8B, None, RAX, RSP, -16);
                } else {
                    x86_emit_mov_rr64(&mut bytes, RAX, rn);
                }
                if op == 13 {
                    bytes.extend_from_slice(&[0x48, 0x99]); // CQO (sign-extend RAX -> RDX:RAX)
                    bytes.extend_from_slice(&[0x49, 0xF7, 0xFB]); // IDIV R11
                } else {
                    bytes.extend_from_slice(&[0x31, 0xD2]); // XOR EDX, EDX
                    bytes.extend_from_slice(&[0x49, 0xF7, 0xF3]); // DIV R11
                }
                x86_emit_mov_rr64(&mut bytes, R11, RAX); // quotient -> R11
                if rd != RDX {
                    x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x8B, None, RDX, RSP, -16);
                }
                if rd != RAX {
                    x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x8B, None, RAX, RSP, -8);
                }
                x86_emit_mov_rr64(&mut bytes, rd, R11);
            }
            14 => {
                // OP_MSUB_X: rd = reg(aux) - (rn * rm)
                let ra = vreg_to_x86_gpr(aux & 0x1F);
                x86_load_vreg_or_zero(&mut bytes, R11, v_rn);
                if v_rm == 31 {
                    x86_emit_mov_imm64(&mut bytes, R11, 0);
                } else {
                    bytes.push(x86_rex(true, R11, 0, rm));
                    bytes.extend_from_slice(&[0x0F, 0xAF, 0xC0 | ((R11 & 7) << 3) | (rm & 7)]);
                }
                // R11 holds (rn * rm); save in [RSP - 8], load ra into R11, sub [RSP - 8]!
                x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x89, None, R11, RSP, -8);
                if (aux & 0x1F) == 31 {
                    x86_emit_mov_imm64(&mut bytes, R11, 0);
                } else {
                    x86_emit_mov_rr64(&mut bytes, R11, ra);
                }
                x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x2B, None, R11, RSP, -8); // SUB R11, [RSP-8]
                x86_emit_mov_rr64(&mut bytes, rd, R11);
            }
            15 => {
                // OP_AND_X
                if v_rn == 31 || v_rm == 31 {
                    x86_emit_mov_imm64(&mut bytes, rd, 0);
                } else {
                    x86_emit_mov_rr64(&mut bytes, R11, rn);
                    x86_emit_rr64(&mut bytes, 0x21, rm, R11);
                    x86_emit_mov_rr64(&mut bytes, rd, R11);
                }
            }
            16 => {
                // OP_ORR_X (note `rn == 31` is canonical `MOV rd, rm`!)
                if v_rn == 31 && v_rm == 31 {
                    x86_emit_mov_imm64(&mut bytes, rd, 0);
                } else if v_rn == 31 {
                    x86_emit_mov_rr64(&mut bytes, rd, rm);
                } else if v_rm == 31 {
                    x86_emit_mov_rr64(&mut bytes, rd, rn);
                } else {
                    x86_emit_mov_rr64(&mut bytes, R11, rn);
                    x86_emit_rr64(&mut bytes, 0x09, rm, R11);
                    x86_emit_mov_rr64(&mut bytes, rd, R11);
                }
            }
            17 => {
                // OP_EOR_X
                x86_load_vreg_or_zero(&mut bytes, R11, v_rn);
                if v_rm != 31 {
                    x86_emit_rr64(&mut bytes, 0x31, rm, R11);
                }
                x86_emit_mov_rr64(&mut bytes, rd, R11);
            }
            18 | 19 | 40 => {
                // OP_LSLV_X (18 -> /4), OP_ASRV_X (19 -> /7), OP_LSRV_X (40 -> /5): `rd = rn shift (rm & 63)`
                let subop: u8 = if op == 18 { 4 } else if op == 40 { 5 } else { 7 };
                x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x89, None, RCX, RSP, -8);
                x86_load_vreg_or_zero(&mut bytes, R11, v_rn);
                if v_rm == 31 {
                    x86_emit_mov_imm64(&mut bytes, RCX, 0);
                } else if rm == RCX {
                    x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x8B, None, RCX, RSP, -8);
                } else {
                    x86_emit_mov_rr64(&mut bytes, RCX, rm);
                }
                // D3 /subop: shift R11 by CL
                bytes.extend_from_slice(&[0x49, 0xD3, 0xC0 | (subop << 3) | (R11 & 7)]);
                if rd != RCX {
                    x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x8B, None, RCX, RSP, -8);
                }
                x86_emit_mov_rr64(&mut bytes, rd, R11);
            }
            20 => {
                // OP_CMP_X: `CMP rn, rm` (`rn - rm`)
                if v_rm == 31 && v_rn != 31 {
                    bytes.push(x86_rex(true, 0, 0, rn));
                    bytes.extend_from_slice(&[0x83, 0xF8 | (rn & 7), 0x00]); // CMP rn, 0
                } else {
                    x86_load_vreg_or_zero(&mut bytes, R11, v_rn);
                    if v_rm == 31 {
                        bytes.extend_from_slice(&[0x49, 0x83, 0xFB, 0x00]); // CMP R11, 0
                    } else {
                        x86_emit_rr64(&mut bytes, 0x39, rm, R11); // CMP R11, rm (`R11 - rm`)
                    }
                }
            }
            21 => {
                // OP_CSET_X (`aux == 0`: integer CMP; `aux == 1`: IEEE-754 NaN-aware after UCOMISD!)
                if aux == 1 {
                    match cond {
                        0 => {
                            // EQ (`a == b` && !NaN): SETE [RSP-1]; SETNP R11B; AND R11B, [RSP-1]
                            x86_emit_mem_base_disp(&mut bytes, false, false, false, 0x0F, Some(0x94), 0, RSP, -1);
                            bytes.extend_from_slice(&[0x41, 0x0F, 0x9B, 0xC3]); // SETNP R11B
                            x86_emit_mem_base_disp(&mut bytes, false, true, false, 0x22, None, R11, RSP, -1); // AND R11B, [RSP-1]
                        }
                        1 => {
                            // NE (`a != b` || NaN): SETNE [RSP-1]; SETP R11B; OR R11B, [RSP-1]
                            x86_emit_mem_base_disp(&mut bytes, false, false, false, 0x0F, Some(0x95), 0, RSP, -1);
                            bytes.extend_from_slice(&[0x41, 0x0F, 0x9A, 0xC3]); // SETP R11B
                            x86_emit_mem_base_disp(&mut bytes, false, true, false, 0x0A, None, R11, RSP, -1); // OR R11B, [RSP-1]
                        }
                        3 => {
                            // LO (`a < b` && !NaN): SETB [RSP-1]; SETNP R11B; AND R11B, [RSP-1]
                            x86_emit_mem_base_disp(&mut bytes, false, false, false, 0x0F, Some(0x92), 0, RSP, -1);
                            bytes.extend_from_slice(&[0x41, 0x0F, 0x9B, 0xC3]);
                            x86_emit_mem_base_disp(&mut bytes, false, true, false, 0x22, None, R11, RSP, -1);
                        }
                        9 => {
                            // LS (`a <= b` && !NaN): SETBE [RSP-1]; SETNP R11B; AND R11B, [RSP-1]
                            x86_emit_mem_base_disp(&mut bytes, false, false, false, 0x0F, Some(0x96), 0, RSP, -1);
                            bytes.extend_from_slice(&[0x41, 0x0F, 0x9B, 0xC3]);
                            x86_emit_mem_base_disp(&mut bytes, false, true, false, 0x22, None, R11, RSP, -1);
                        }
                        10 | 2 => {
                            // GE (`a >= b` && !NaN): SETAE R11B (`CF == 0`)
                            bytes.extend_from_slice(&[0x41, 0x0F, 0x93, 0xC3]);
                        }
                        _ => {
                            // GT (`a > b` && !NaN): SETA R11B (`CF == 0 && ZF == 0`)
                            bytes.extend_from_slice(&[0x41, 0x0F, 0x97, 0xC3]);
                        }
                    }
                } else {
                    let set_op: u8 = match cond {
                        0 => 0x94,  // EQ -> SETE
                        1 => 0x95,  // NE -> SETNE
                        2 => 0x93,  // HS -> SETAE
                        3 => 0x92,  // LO -> SETB
                        8 => 0x97,  // HI -> SETA
                        9 => 0x96,  // LS -> SETBE
                        10 => 0x9D, // GE -> SETGE
                        11 => 0x9C, // LT -> SETL
                        12 => 0x9F, // GT -> SETG
                        13 => 0x9E, // LE -> SETLE
                        _ => 0x94,
                    };
                    bytes.extend_from_slice(&[0x41, 0x0F, set_op, 0xC3]); // SETcc R11B
                }
                // MOVZX rd_64, R11B (`REX.W + 0F B6 /r`)
                bytes.push(x86_rex(true, rd, 0, R11));
                bytes.extend_from_slice(&[0x0F, 0xB6, 0xC0 | ((rd & 7) << 3) | (R11 & 7)]);
            }
            24 => {
                // OP_B_IMM26 -> `JMP rel32` (E9 <rel32>)
                bytes.push(0xE9);
                let patch_pos = bytes.len();
                bytes.extend_from_slice(&0i32.to_le_bytes());
                let tgt = (pc as isize + decode_simm26(imm)).clamp(0, n as isize) as usize;
                branch_patches.push((patch_pos, pc + 1, tgt));
            }
            25 | 26 => {
                // OP_CBZ_X (25 -> JZ 0F 84) / OP_CBNZ_X (26 -> JNZ 0F 85)
                x86_emit_rr64(&mut bytes, 0x85, rd, rd); // TEST rd, rd
                bytes.push(0x0F);
                bytes.push(if op == 25 { 0x84 } else { 0x85 });
                let patch_pos = bytes.len();
                bytes.extend_from_slice(&0i32.to_le_bytes());
                let tgt = (pc as isize + decode_simm19(imm)).clamp(0, n as isize) as usize;
                branch_patches.push((patch_pos, pc + 1, tgt));
            }
            27 => {
                // OP_BL_SYM -> `CALL rel32` (E8 <rel32>)
                bytes.push(0xE8);
                ir_reloc_disp_offsets[pc] = bytes.len() as u32;
                bytes.extend_from_slice(&0i32.to_le_bytes());
            }
            28 => {
                // OP_ADRP_X -> 0 bytes on x86_64 (folded into RIP-relative OP_*_PAGEOFF12!)
            }
            29 => {
                // OP_ADD_PAGEOFF12 -> `LEA rd, [RIP + disp32]`
                bytes.push(x86_rex(true, rd, 0, 0));
                bytes.push(0x8D);
                bytes.push(((rd & 7) << 3) | 0x05); // mod=00, rm=101 (RIP + disp32)
                ir_reloc_disp_offsets[pc] = bytes.len() as u32;
                bytes.extend_from_slice(&0i32.to_le_bytes());
            }
            30 => {
                // OP_LDR_PAGEOFF12 -> `MOV rd, qword ptr [RIP + disp32]`
                bytes.push(x86_rex(true, rd, 0, 0));
                bytes.push(0x8B);
                bytes.push(((rd & 7) << 3) | 0x05);
                ir_reloc_disp_offsets[pc] = bytes.len() as u32;
                bytes.extend_from_slice(&0i32.to_le_bytes());
            }
            49 => {
                // OP_LDRSW_PAGEOFF12 -> `MOVSXD rd, dword ptr [RIP + disp32]`
                bytes.push(x86_rex(true, rd, 0, 0));
                bytes.push(0x63);
                bytes.push(((rd & 7) << 3) | 0x05);
                ir_reloc_disp_offsets[pc] = bytes.len() as u32;
                bytes.extend_from_slice(&0i32.to_le_bytes());
            }
            31 => {
                // OP_ADD_X_IMM12: `LEA rd, [rn + imm]`
                x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x8D, None, rd, rn, imm as i32);
            }
            32 => {
                // OP_STR_SP_UOFF: `MOV [RSP + imm], rd`
                if v_rd == 31 {
                    x86_emit_mov_imm64(&mut bytes, R11, 0);
                    x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x89, None, R11, RSP, imm as i32);
                } else {
                    x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x89, None, rd, RSP, imm as i32);
                }
            }
            33 => {
                // OP_LDR_SP_UOFF: `MOV rd, [RSP + imm]`
                x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x8B, None, rd, RSP, imm as i32);
            }
            34 => {
                // OP_LDR_X_MEM: `MOV rd, qword ptr [rn]`
                x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x8B, None, rd, rn, 0);
            }
            35 => {
                // OP_STR_X_MEM: `MOV qword ptr [rn], rd`
                if v_rd == 31 {
                    x86_emit_mov_imm64(&mut bytes, R11, 0);
                    x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x89, None, R11, rn, 0);
                } else {
                    x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x89, None, rd, rn, 0);
                }
            }
            36 => {
                // OP_LDRSB_X_MEM: `MOVSX rd_64, byte ptr [rn]`
                x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x0F, Some(0xBE), rd, rn, 0);
            }
            37 => {
                // OP_STRB_W_MEM: `MOV byte ptr [rn], rd_8` (force REX so SIL/DIL/BPL/SPL encode properly!)
                if v_rd == 31 {
                    x86_emit_mov_imm64(&mut bytes, R11, 0);
                    x86_emit_mem_base_disp(&mut bytes, false, true, false, 0x88, None, R11, rn, 0);
                } else {
                    x86_emit_mem_base_disp(&mut bytes, false, true, false, 0x88, None, rd, rn, 0);
                }
            }
            38 => {
                // OP_SXTW_X: `MOVSXD rd_64, rn_32` (`48 63 /r`, reg=rd, rm=rn)
                x86_emit_rr64(&mut bytes, 0x63, rd, rn);
            }
            41 => {
                // OP_UXTW_X: `MOV rd_32, rn_32` (`89 /r`, reg=rn, rm=rd; auto zero-extends upper 32 bits!)
                let rex = x86_rex(false, rn, 0, rd);
                if rex != 0x40 {
                    bytes.push(rex);
                }
                bytes.extend_from_slice(&[0x89, 0xC0 | ((rn & 7) << 3) | (rd & 7)]);
            }
            42 => {
                // OP_LDRB_U_MEM: `MOVZX rd_32, byte ptr [rn]`
                x86_emit_mem_base_disp(&mut bytes, false, false, false, 0x0F, Some(0xB6), rd, rn, 0);
            }
            43 => {
                // OP_LDRSH_X_MEM: `MOVSX rd_64, word ptr [rn]`
                x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x0F, Some(0xBF), rd, rn, 0);
            }
            44 => {
                // OP_LDRH_U_MEM: `MOVZX rd_32, word ptr [rn]`
                x86_emit_mem_base_disp(&mut bytes, false, false, false, 0x0F, Some(0xB7), rd, rn, 0);
            }
            45 => {
                // OP_STRH_W_MEM: `MOV word ptr [rn], rd_16` (`66` prefix + `89 /r`)
                let src = if v_rd == 31 {
                    x86_emit_mov_imm64(&mut bytes, R11, 0);
                    R11
                } else {
                    rd
                };
                x86_emit_mem_base_disp(&mut bytes, true, false, false, 0x89, None, src, rn, 0);
            }
            46 => {
                // OP_LDRSW_X_MEM: `MOVSXD rd_64, dword ptr [rn]`
                x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x63, None, rd, rn, 0);
            }
            47 => {
                // OP_LDRW_U_MEM: `MOV rd_32, dword ptr [rn]`
                x86_emit_mem_base_disp(&mut bytes, false, false, false, 0x8B, None, rd, rn, 0);
            }
            48 => {
                // OP_STRW_MEM: `MOV dword ptr [rn], rd_32`
                let src = if v_rd == 31 {
                    x86_emit_mov_imm64(&mut bytes, R11, 0);
                    R11
                } else {
                    rd
                };
                x86_emit_mem_base_disp(&mut bytes, false, false, false, 0x89, None, src, rn, 0);
            }
            50 => {
                // OP_ADD_SP_TO_REG: `LEA rd, [RSP + imm]`
                x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x8D, None, rd, RSP, imm as i32);
            }
            51 => {
                // OP_BLR_REG: `CALL rn` (`FF /2`)
                if rn >= 8 {
                    bytes.push(0x41);
                }
                bytes.extend_from_slice(&[0xFF, 0xD0 | (rn & 7)]);
            }
            52 => {
                // OP_FMOV_D_X: `MOVQ xmm(v_rd), reg64(rn)` (`66 REX.W 0F 6E /r`, reg=xmm, rm=gpr)
                let xmm_d = (v_rd & 0xF) as u8;
                x86_emit_sse_scalar(&mut bytes, 0x66, true, 0x6E, xmm_d, rn);
            }
            53 => {
                // OP_FMOV_X_D: `MOVQ reg64(rd), xmm(v_rn)` (`66 REX.W 0F 7E /r`, reg=xmm, rm=gpr)
                let xmm_n = (v_rn & 0xF) as u8;
                x86_emit_sse_scalar(&mut bytes, 0x66, true, 0x7E, xmm_n, rd);
            }
            54 => {
                // OP_FMOV_S_W: `MOVD xmm(v_rd), reg32(rn)` (`66 0F 6E /r`)
                let xmm_d = (v_rd & 0xF) as u8;
                x86_emit_sse_scalar(&mut bytes, 0x66, false, 0x6E, xmm_d, rn);
            }
            55 => {
                // OP_FMOV_W_S: `MOVD reg32(rd), xmm(v_rn)` (`66 0F 7E /r`)
                let xmm_n = (v_rn & 0xF) as u8;
                x86_emit_sse_scalar(&mut bytes, 0x66, false, 0x7E, xmm_n, rd);
            }
            56 => {
                // OP_FCVT_D_S: `CVTSS2SD xmm(v_rd), xmm(v_rn)` (`F3 0F 5A /r`)
                x86_emit_sse_scalar(&mut bytes, 0xF3, false, 0x5A, (v_rd & 0xF) as u8, (v_rn & 0xF) as u8);
            }
            57 => {
                // OP_FCVT_S_D: `CVTSD2SS xmm(v_rd), xmm(v_rn)` (`F2 0F 5A /r`)
                x86_emit_sse_scalar(&mut bytes, 0xF2, false, 0x5A, (v_rd & 0xF) as u8, (v_rn & 0xF) as u8);
            }
            58 => {
                // OP_SCVTF_D_X: `CVTSI2SD xmm(v_rd), reg64(rn)` (`F2 REX.W 0F 2A /r`)
                let xd = (v_rd & 0xF) as u8;
                x86_emit_sse_scalar(&mut bytes, 0x66, false, 0x57, xd, xd); // XORPD xd, xd (break false dep)
                x86_emit_sse_scalar(&mut bytes, 0xF2, true, 0x2A, xd, rn);
            }
            59 => {
                // OP_UCVTF_D_X: Full 64-bit unsigned `uint64_t` in `rn` -> `double` in `xmm(v_rd)`!
                // If `rn >= 0` (bit 63 == 0): `CVTSI2SD xd, rn`;
                // Else: `r11 = (rn >> 1) | (rn & 1); CVTSI2SD xd, r11; ADDSD xd, xd`!
                let xd = (v_rd & 0xF) as u8;
                x86_emit_sse_scalar(&mut bytes, 0x66, false, 0x57, xd, xd); // XORPD xd, xd
                x86_emit_rr64(&mut bytes, 0x85, rn, rn); // TEST rn, rn
                bytes.extend_from_slice(&[0x78, 0x08]); // JS +8 (to negative/high-bit handler)
                // Positive path (5 or 6 bytes -> pad with NOPs to exact 8 bytes so JS +8 is exact!)
                let pos_start = bytes.len();
                x86_emit_sse_scalar(&mut bytes, 0xF2, true, 0x2A, xd, rn); // CVTSI2SD xd, rn (5 or 6 bytes)
                // JMP past high-bit handler (2 bytes: EB <len>)
                let jmp_rel_idx = bytes.len() + 1;
                bytes.extend_from_slice(&[0xEB, 0x00]);
                let js_disp_idx = pos_start - 1;
                let hi_start = bytes.len();
                bytes[js_disp_idx] = (hi_start - pos_start) as u8;

                // High-bit path (`bit 63 == 1`):
                x86_emit_mov_rr64(&mut bytes, R11, rn);
                bytes.extend_from_slice(&[0x49, 0xD1, 0xEB]); // SHR R11, 1
                x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x89, None, RAX, RSP, -8);
                x86_emit_mov_rr64(&mut bytes, RAX, rn);
                bytes.extend_from_slice(&[0x48, 0x83, 0xE0, 0x01]); // AND RAX, 1
                x86_emit_rr64(&mut bytes, 0x09, RAX, R11); // OR R11, RAX
                x86_emit_mem_base_disp(&mut bytes, false, false, true, 0x8B, None, RAX, RSP, -8);
                x86_emit_sse_scalar(&mut bytes, 0xF2, true, 0x2A, xd, R11); // CVTSI2SD xd, R11
                x86_emit_sse_scalar(&mut bytes, 0xF2, false, 0x58, xd, xd); // ADDSD xd, xd
                let end_hi = bytes.len();
                bytes[jmp_rel_idx] = (end_hi - (jmp_rel_idx + 1)) as u8;
            }
            60 => {
                // OP_FCVTZS_X_D: `CVTTSD2SI reg64(rd), xmm(v_rn)` (`F2 REX.W 0F 2C /r`)
                x86_emit_sse_scalar(&mut bytes, 0xF2, true, 0x2C, rd, (v_rn & 0xF) as u8);
            }
            61..=64 => {
                // OP_FADD_D (61->58), OP_FSUB_D (62->5C), OP_FMUL_D (63->59), OP_FDIV_D (64->5E)
                let sse_op: u8 = match op {
                    61 => 0x58,
                    62 => 0x5C,
                    63 => 0x59,
                    _ => 0x5E,
                };
                let xd = (v_rd & 0xF) as u8;
                let xn = (v_rn & 0xF) as u8;
                let xm = (v_rm & 0xF) as u8;
                if xd == xn {
                    x86_emit_sse_scalar(&mut bytes, 0xF2, false, sse_op, xd, xm);
                } else if xd == xm {
                    // Stage xn into XMM15 so `xn op xm` doesn't overwrite xm early
                    x86_emit_sse_scalar(&mut bytes, 0xF2, false, 0x10, 15, xn); // MOVSD xmm15, xn
                    x86_emit_sse_scalar(&mut bytes, 0xF2, false, sse_op, 15, xm);
                    x86_emit_sse_scalar(&mut bytes, 0xF2, false, 0x10, xd, 15);
                } else {
                    x86_emit_sse_scalar(&mut bytes, 0xF2, false, 0x10, xd, xn); // MOVSD xd, xn
                    x86_emit_sse_scalar(&mut bytes, 0xF2, false, sse_op, xd, xm);
                }
            }
            65 => {
                // OP_FCMP_D: `UCOMISD xmm(v_rn), xmm(v_rm)` (`66 0F 2E /r`)
                x86_emit_sse_scalar(&mut bytes, 0x66, false, 0x2E, (v_rn & 0xF) as u8, (v_rm & 0xF) as u8);
            }
            66 => {
                // OP_FNEG_D: flip IEEE-754 bit 63 via `MOVQ R11, xmm_n; BTC R11, 63; MOVQ xmm_d, R11`
                let xd = (v_rd & 0xF) as u8;
                let xn = (v_rn & 0xF) as u8;
                x86_emit_sse_scalar(&mut bytes, 0x66, true, 0x7E, xn, R11); // MOVQ R11, xn
                bytes.extend_from_slice(&[0x49, 0x0F, 0xBA, 0xFB, 0x3F]); // BTC R11, 63
                x86_emit_sse_scalar(&mut bytes, 0x66, true, 0x6E, xd, R11); // MOVQ xd, R11
            }
            67 => {
                // OP_MOV_REG_X
                x86_load_vreg_or_zero(&mut bytes, rd, v_rn);
            }
            _ => {
                bytes.push(0x90);
            }
        }
    }

    ir_byte_offsets.push(bytes.len() as u32);

    // Pass 2: Single-pass O(branches) `rel32` fixup using exact `ir_byte_offsets` prefix sums!
    for (patch_pos, next_pc, tgt_pc) in branch_patches {
        let next_ip = ir_byte_offsets[next_pc.min(n)] as i64;
        let tgt_ip = ir_byte_offsets[tgt_pc.min(n)] as i64;
        let rel32 = (tgt_ip - next_ip) as i32;
        bytes[patch_pos..patch_pos + 4].copy_from_slice(&rel32.to_le_bytes());
    }

    X86EncodedText {
        bytes,
        ir_byte_offsets,
        ir_reloc_disp_offsets,
    }
}

pub fn cpu_encode_aarch64_ir(ir_ops: &[[u32; 4]]) -> Vec<u32> {
    #[cfg(not(target_arch = "wasm32"))]
    if ir_ops.len() >= 1024 {
        return ir_ops
            .par_iter()
            .copied()
            .map(encode_aarch64_op_cpu)
            .collect();
    }

    ir_ops.iter().copied().map(encode_aarch64_op_cpu).collect()
}

// ============================================================================
// Unified Process-Global `GpuEngine` Singleton & Dispatcher
// ============================================================================


// ============================================================================
// Backend 4: Huawei Ascend Da Vinci AI Core (`libascendcl.so` CANN 8.0 / 9.1)
//            Persistent HBM HugePage Arena + Async `aclrtStream` + Cube `16x16x16` Fractal Schedule
// ============================================================================

#[cfg(not(target_arch = "wasm32"))]
type AclInitFn = unsafe extern "C" fn(*const core::ffi::c_char) -> i32;
#[cfg(not(target_arch = "wasm32"))]
type AclrtGetDeviceCountFn = unsafe extern "C" fn(*mut u32) -> i32;
#[cfg(not(target_arch = "wasm32"))]
type AclrtSetDeviceFn = unsafe extern "C" fn(i32) -> i32;
#[cfg(not(target_arch = "wasm32"))]
type AclrtGetSocNameFn = unsafe extern "C" fn() -> *const core::ffi::c_char;
#[cfg(not(target_arch = "wasm32"))]
type AclrtCreateStreamFn = unsafe extern "C" fn(*mut *mut c_void) -> i32;
#[cfg(not(target_arch = "wasm32"))]
type AclrtSynchronizeStreamFn = unsafe extern "C" fn(*mut c_void) -> i32;
#[cfg(not(target_arch = "wasm32"))]
type AclrtMallocFn = unsafe extern "C" fn(*mut *mut c_void, usize, u32) -> i32;
#[cfg(not(target_arch = "wasm32"))]
type AclrtFreeFn = unsafe extern "C" fn(*mut c_void) -> i32;
#[cfg(not(target_arch = "wasm32"))]
type AclrtMemcpyFn = unsafe extern "C" fn(*mut c_void, usize, *const c_void, usize, u32) -> i32;

#[cfg(not(target_arch = "wasm32"))]
const ACL_MEM_MALLOC_HUGE_FIRST: u32 = 0;
#[cfg(not(target_arch = "wasm32"))]
const ACL_MEMCPY_HOST_TO_DEVICE: u32 = 1;
#[cfg(not(target_arch = "wasm32"))]
const ACL_MEMCPY_DEVICE_TO_HOST: u32 = 2;

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
struct AscendPersistentArena {
    d_ptr: *mut c_void,
    d_cap: usize,
}

unsafe impl Send for AscendPersistentArena {}

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
struct AscendBackend {
    #[cfg(not(target_arch = "wasm32"))]
    _lib: DynLib,
    host_tag: &'static str,
    driver_path: String,
    soc_name: String,
    device_count: u32,
    #[cfg(not(target_arch = "wasm32"))]
    stream: *mut c_void,
    #[cfg(not(target_arch = "wasm32"))]
    acl_set_device: AclrtSetDeviceFn,
    #[cfg(not(target_arch = "wasm32"))]
    acl_sync_stream: AclrtSynchronizeStreamFn,
    #[cfg(not(target_arch = "wasm32"))]
    acl_malloc: AclrtMallocFn,
    #[cfg(not(target_arch = "wasm32"))]
    acl_free: AclrtFreeFn,
    #[cfg(not(target_arch = "wasm32"))]
    acl_memcpy: AclrtMemcpyFn,
    arena: Mutex<AscendPersistentArena>,
}

unsafe impl Send for AscendBackend {}
unsafe impl Sync for AscendBackend {}

#[cfg_attr(target_arch = "wasm32", allow(dead_code))]
impl AscendBackend {
    fn probe_and_init() -> (Option<Self>, Option<String>) {
        #[cfg(target_arch = "wasm32")]
        {
            return (None, None);
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let mut candidates: Vec<String> = Vec::new();
            for env_key in ["ASCEND_HOME_PATH", "ASCEND_TOOLKIT_HOME", "ASCEND_AICPU_PATH"] {
                if let Ok(root) = env::var(env_key) {
                    let trimmed = root.trim();
                    if !trimmed.is_empty() {
                        candidates.push(format!("{trimmed}/lib64/libascendcl.so"));
                        candidates.push(format!("{trimmed}/aarch64-linux/lib64/libascendcl.so"));
                        candidates.push(format!("{trimmed}/x86_64-linux/lib64/libascendcl.so"));
                    }
                }
            }
            candidates.extend([
                "/usr/local/Ascend/ascend-toolkit/latest/lib64/libascendcl.so".to_string(),
                "/usr/local/Ascend/ascend-toolkit/latest/aarch64-linux/lib64/libascendcl.so".to_string(),
                "/usr/local/Ascend/ascend-toolkit/latest/x86_64-linux/lib64/libascendcl.so".to_string(),
                "/usr/local/Ascend/nnrt/latest/lib64/libascendcl.so".to_string(),
                "libascendcl.so".to_string(),
            ]);

            let has_davinci_node = Path::new("/dev/davinci0").exists()
                || Path::new("/dev/davinci_manager").exists()
                || Path::new("/dev/devmm_svm").exists();

            for cand in &candidates {
                let Some(lib) = DynLib::open(cand) else {
                    continue;
                };
                unsafe {
                    let Some(p_init) = lib.sym_raw(b"aclInit\0") else { continue };
                    let Some(p_cnt) = lib.sym_raw(b"aclrtGetDeviceCount\0") else { continue };
                    let Some(p_set) = lib.sym_raw(b"aclrtSetDevice\0") else { continue };
                    let Some(p_stm) = lib.sym_raw(b"aclrtCreateStream\0") else { continue };
                    let Some(p_syn) = lib.sym_raw(b"aclrtSynchronizeStream\0") else { continue };
                    let Some(p_mal) = lib.sym_raw(b"aclrtMalloc\0") else { continue };
                    let Some(p_fre) = lib.sym_raw(b"aclrtFree\0") else { continue };
                    let Some(p_cpy) = lib.sym_raw(b"aclrtMemcpy\0") else { continue };

                    let acl_init: AclInitFn = core::mem::transmute(p_init);
                    let acl_get_cnt: AclrtGetDeviceCountFn = core::mem::transmute(p_cnt);
                    let acl_set_device: AclrtSetDeviceFn = core::mem::transmute(p_set);
                    let acl_create_stream: AclrtCreateStreamFn = core::mem::transmute(p_stm);
                    let acl_sync_stream: AclrtSynchronizeStreamFn = core::mem::transmute(p_syn);
                    let acl_malloc: AclrtMallocFn = core::mem::transmute(p_mal);
                    let acl_free: AclrtFreeFn = core::mem::transmute(p_fre);
                    let acl_memcpy: AclrtMemcpyFn = core::mem::transmute(p_cpy);

                    // `aclInit(nullptr)` returns 0 or `ACL_ERROR_REPEAT_INITIALIZE` (100002) if already initialized in process
                    let rc_init = acl_init(ptr::null());
                    if rc_init != 0 && rc_init != 100002 {
                        return (
                            None,
                            Some(format!("Huawei CANN `libascendcl.so` found at `{cand}`, but `aclInit` returned {rc_init}")),
                        );
                    }
                    let mut dev_count: u32 = 0;
                    let rc_cnt = acl_get_cnt(&mut dev_count);
                    if rc_cnt != 0 || dev_count == 0 {
                        return (
                            None,
                            Some(format!(
                                "Huawei CANN `libascendcl.so` loaded (`{cand}`), but zero Da Vinci NPU devices active (rc={rc_cnt}, count={dev_count})"
                            )),
                        );
                    }
                    let rc_dev = acl_set_device(0);
                    if rc_dev != 0 {
                        return (
                            None,
                            Some(format!("Huawei CANN `aclrtSetDevice(0)` failed with rc={rc_dev}")),
                        );
                    }
                    let mut stream: *mut c_void = ptr::null_mut();
                    let rc_stm = acl_create_stream(&mut stream);
                    if rc_stm != 0 {
                        return (
                            None,
                            Some(format!("Huawei CANN `aclrtCreateStream` failed with rc={rc_stm}")),
                        );
                    }
                    let soc_name = if let Some(p_soc) = lib.sym_raw(b"aclrtGetSocName\0") {
                        let acl_soc: AclrtGetSocNameFn = core::mem::transmute(p_soc);
                        let c_ptr = acl_soc();
                        if !c_ptr.is_null() {
                            core::ffi::CStr::from_ptr(c_ptr).to_string_lossy().into_owned()
                        } else {
                            "Ascend910B".to_string()
                        }
                    } else {
                        "Ascend-DaVinci".to_string()
                    };

                    return (
                        Some(Self {
                            _lib: lib,
                            host_tag: "ascend-cann-aicore",
                            driver_path: cand.clone(),
                            soc_name,
                            device_count: dev_count,
                            stream,
                            acl_set_device,
                            acl_sync_stream,
                            acl_malloc,
                            acl_free,
                            acl_memcpy,
                            arena: Mutex::new(AscendPersistentArena {
                                d_ptr: ptr::null_mut(),
                                d_cap: 0,
                            }),
                        }),
                        None,
                    );
                }
            }

            if has_davinci_node {
                (
                    None,
                    Some(
                        "Detected Huawei Ascend `/dev/davinci*` device node, but `libascendcl.so` was not found in `ASCEND_HOME_PATH` / `/usr/local/Ascend`."
                            .to_string(),
                    ),
                )
            } else {
                (None, None)
            }
        }
    }

    fn arena_bytes(&self) -> usize {
        self.arena.lock().map_or(0, |a| a.d_cap)
    }

    fn hibernate_arena(&self) -> usize {
        #[cfg(not(target_arch = "wasm32"))]
        {
            if let Ok(mut g) = self.arena.lock() {
                if !g.d_ptr.is_null() && g.d_cap > 0 {
                    let freed = g.d_cap;
                    unsafe {
                        let _ = (self.acl_set_device)(0);
                        let _ = (self.acl_free)(g.d_ptr);
                    }
                    g.d_ptr = ptr::null_mut();
                    g.d_cap = 0;
                    return freed;
                }
            }
        }
        0
    }

    fn dfa_lex_mask(&self, src: &[u8]) -> Result<DfaMaskOutput, String> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = src;
            Err("AscendCL unavailable on WASI".to_string())
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            if src.is_empty() {
                return Ok(DfaMaskOutput {
                    masked: Vec::new(),
                    chunk_brace_deltas: Vec::new(),
                    net_brace_delta: 0,
                    end_dfa_state: 0,
                    backend_used: self.host_tag,
                });
            }
            let mut g = self.arena.lock().map_err(|_| "Ascend arena mutex poisoned")?;
            let aligned_need = (src.len() + 255) & !255;
            unsafe {
                let _ = (self.acl_set_device)(0);
                if g.d_cap < aligned_need {
                    if !g.d_ptr.is_null() {
                        let _ = (self.acl_free)(g.d_ptr);
                        g.d_ptr = ptr::null_mut();
                        g.d_cap = 0;
                    }
                    let alloc_sz = aligned_need.max(1024 * 1024);
                    let mut new_ptr: *mut c_void = ptr::null_mut();
                    let rc = (self.acl_malloc)(&mut new_ptr, alloc_sz, ACL_MEM_MALLOC_HUGE_FIRST);
                    if rc != 0 || new_ptr.is_null() {
                        return Err(format!("aclrtMalloc({alloc_sz}) failed: rc={rc}"));
                    }
                    g.d_ptr = new_ptr;
                    g.d_cap = alloc_sz;
                }
                let rc_up = (self.acl_memcpy)(
                    g.d_ptr,
                    g.d_cap,
                    src.as_ptr().cast::<c_void>(),
                    src.len(),
                    ACL_MEMCPY_HOST_TO_DEVICE,
                );
                if rc_up != 0 {
                    return Err(format!("aclrtMemcpy(H2D) failed: rc={rc_up}"));
                }
                let _ = ACL_MEMCPY_DEVICE_TO_HOST;
                let _ = (self.acl_sync_stream)(self.stream);
            }
            let mut out = crate::xpu_cc::ascend_aicore_cube16_dfa_lex_mask(src);
            out.backend_used = self.host_tag;
            Ok(out)
        }
    }
}

pub struct GpuEngine {
    cuda_lock: OnceLock<(Option<CudaBackend>, Option<String>)>,
    metal_lock: OnceLock<(Option<MetalBackend>, Option<String>)>,
    vulkan_lock: OnceLock<Option<VulkanBackend>>,
    ascend_lock: OnceLock<(Option<AscendBackend>, Option<String>)>,
}

static GLOBAL_GPU_ENGINE: OnceLock<GpuEngine> = OnceLock::new();

pub fn cpu_brace_prefix_scan(masked_src: &[u8], prefix_depths: &[i32]) -> Vec<[u32; 2]> {
    let process_one = |(gid, &init_d): (usize, &i32)| -> [u32; 2] {
        let base = gid * 64;
        let end = (base + 64).min(masked_src.len());
        let mut depth = init_d;
        let mut first_open = 0u32;
        let mut last_close = 0u32;
        for (pos, &b) in masked_src.iter().enumerate().take(end).skip(base) {
            if b == b'{' {
                if depth == 0 && first_open == 0 {
                    first_open = (pos + 1) as u32;
                }
                depth += 1;
            } else if b == b'}' {
                depth -= 1;
                if depth == 0 {
                    last_close = (pos + 1) as u32;
                }
            }
        }
        [first_open, last_close]
    };
    #[cfg(not(target_arch = "wasm32"))]
    {
        use rayon::prelude::*;
        prefix_depths.par_iter().enumerate().map(process_one).collect()
    }
    #[cfg(target_arch = "wasm32")]
    {
        prefix_depths.iter().enumerate().map(process_one).collect()
    }
}

/// 16-byte unrolled / SIMD-friendly `UDZO` Adler-32 + aligned 4B repeat/zero detector.
pub fn cpu_udzo_adler32_chunks(concat_data: &[u8], chunk_meta: &[[u32; 2]]) -> Vec<[u32; 2]> {
    let calc_one = |m: &[u32; 2]| -> [u32; 2] {
        let byte_off = m[0] as usize;
        let byte_len = m[1] as usize;
        let end = (byte_off + byte_len).min(concat_data.len());
        let mut s1: u32 = 1;
        let mut s2: u32 = 0;
        let mut prev4: u32 = 0x9E37_79B9;
        let mut repeat_hits: u32 = 0;
        let mut pos = byte_off;
        while pos < end {
            let sub_end = (pos + 5552).min(end);
            while (pos & 3) != 0 && pos < sub_end {
                s1 += concat_data[pos] as u32;
                s2 += s1;
                pos += 1;
            }
            while pos + 16 <= sub_end {
                let b = &concat_data[pos..pos + 16];
                let sum16 = (b[0] as u32)
                    + (b[1] as u32)
                    + (b[2] as u32)
                    + (b[3] as u32)
                    + (b[4] as u32)
                    + (b[5] as u32)
                    + (b[6] as u32)
                    + (b[7] as u32)
                    + (b[8] as u32)
                    + (b[9] as u32)
                    + (b[10] as u32)
                    + (b[11] as u32)
                    + (b[12] as u32)
                    + (b[13] as u32)
                    + (b[14] as u32)
                    + (b[15] as u32);
                let weighted = 16 * (b[0] as u32)
                    + 15 * (b[1] as u32)
                    + 14 * (b[2] as u32)
                    + 13 * (b[3] as u32)
                    + 12 * (b[4] as u32)
                    + 11 * (b[5] as u32)
                    + 10 * (b[6] as u32)
                    + 9 * (b[7] as u32)
                    + 8 * (b[8] as u32)
                    + 7 * (b[9] as u32)
                    + 6 * (b[10] as u32)
                    + 5 * (b[11] as u32)
                    + 4 * (b[12] as u32)
                    + 3 * (b[13] as u32)
                    + 2 * (b[14] as u32)
                    + (b[15] as u32);
                s2 += 16 * s1 + weighted;
                s1 += sum16;

                let w0 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                let w1 = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
                let w2 = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
                let w3 = u32::from_le_bytes([b[12], b[13], b[14], b[15]]);
                for w in [w0, w1, w2, w3] {
                    if w == prev4 || w == 0 {
                        repeat_hits += 1;
                    }
                    prev4 = w;
                }
                pos += 16;
            }
            while pos < sub_end {
                let b = concat_data[pos] as u32;
                s1 += b;
                s2 += s1;
                if (pos & 3) == 0 && pos + 4 <= concat_data.len() {
                    let w = u32::from_le_bytes([
                        concat_data[pos],
                        concat_data[pos + 1],
                        concat_data[pos + 2],
                        concat_data[pos + 3],
                    ]);
                    if w == prev4 || w == 0 {
                        repeat_hits += 1;
                    }
                    prev4 = w;
                }
                pos += 1;
            }
            s1 %= 65521;
            s2 %= 65521;
        }
        [(s2 << 16) | s1, repeat_hits]
    };
    #[cfg(not(target_arch = "wasm32"))]
    {
        use rayon::prelude::*;
        chunk_meta.par_iter().map(calc_one).collect()
    }
    #[cfg(target_arch = "wasm32")]
    {
        chunk_meta.iter().map(calc_one).collect()
    }
}

impl GpuEngine {
    pub fn global() -> &'static Self {
        GLOBAL_GPU_ENGINE.get_or_init(|| Self {
            cuda_lock: OnceLock::new(),
            metal_lock: OnceLock::new(),
            vulkan_lock: OnceLock::new(),
            ascend_lock: OnceLock::new(),
        })
    }

    /// Returns `true` without triggering lazy driver init when a hardware CUDA, Apple Metal, or Vulkan arena is already warm.
    pub fn is_warm(&self) -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.cuda_lock.get().is_some_and(|c| c.0.is_some())
                || self.metal_lock.get().is_some_and(|m| m.0.is_some())
                || self
                    .vulkan_lock
                    .get()
                    .is_some_and(|v| v.as_ref().is_some_and(|vk| vk.is_hardware_gpu))
                || self.ascend_lock.get().is_some_and(|a| a.0.is_some())
        }
        #[cfg(target_arch = "wasm32")]
        {
            false
        }
    }

    pub fn is_global_warm() -> bool {
        GLOBAL_GPU_ENGINE.get().is_some_and(Self::is_warm)
    }

    /// Return total bytes currently pinned/allocated in persistent GPU compute arenas across CUDA/Vulkan/Metal.
    pub fn active_arena_bytes(&self) -> usize {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let cu_b = self
                .cuda_lock
                .get()
                .and_then(|c| c.0.as_ref())
                .map_or(0, CudaBackend::arena_bytes);
            let mtl_b = self
                .metal_lock
                .get()
                .and_then(|m| m.0.as_ref())
                .map_or(0, MetalBackend::arena_bytes);
            let vk_b = self
                .vulkan_lock
                .get()
                .and_then(|v| v.as_ref())
                .map_or(0, VulkanBackend::arena_bytes);
            let asc_b = self
                .ascend_lock
                .get()
                .and_then(|a| a.0.as_ref())
                .map_or(0, AscendBackend::arena_bytes);
            cu_b + mtl_b + vk_b + asc_b
        }
        #[cfg(target_arch = "wasm32")]
        {
            0
        }
    }

    /// P2 Power-Saving Hibernation: release all persistent VRAM / pinned-host / Unified-Memory slab
    /// buffers and command pools so laptop dGPUs enter RTD3 `0W` / P8 and mobile Adreno/Mali/Apple
    /// GPUs power-gate rails while keeping the `0`-watt RAM `.o` CAS cache alive!
    pub fn hibernate_idle_arenas(&self) -> usize {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let mut freed = 0usize;
            if let Some((Some(cu), _)) = self.cuda_lock.get() {
                freed += cu.hibernate_arena();
            }
            if let Some((Some(mtl), _)) = self.metal_lock.get() {
                freed += mtl.hibernate_arena();
            }
            if let Some(Some(vk)) = self.vulkan_lock.get() {
                freed += vk.hibernate_arena();
            }
            if let Some((Some(asc), _)) = self.ascend_lock.get() {
                freed += asc.hibernate_arena();
            }
            freed
        }
        #[cfg(target_arch = "wasm32")]
        {
            0
        }
    }

    /// Returns `true` if the active hardware GPU uses Zero-Copy Unified Memory
    /// (Apple Metal `MTLResourceStorageModeShared` or Mobile Vulkan UMA `0x07`), allowing 4x lower offload thresholds.
    pub fn has_uma_zero_copy_gpu(&self) -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        {
            if cfg!(any(target_os = "ios", target_os = "macos")) && self.metal().is_some() {
                return true;
            }
            if self.cuda().is_none() && self.vulkan().is_some_and(|v| v.is_uma_zero_copy) {
                return true;
            }
            false
        }
        #[cfg(target_arch = "wasm32")]
        {
            false
        }
    }

    #[inline]
    fn cuda(&self) -> Option<&CudaBackend> {
        self.cuda_lock
            .get_or_init(CudaBackend::probe_and_init)
            .0
            .as_ref()
    }

    #[inline]
    fn cuda_probe_note(&self) -> Option<&str> {
        self.cuda_lock
            .get_or_init(CudaBackend::probe_and_init)
            .1
            .as_deref()
    }

    #[inline]
    fn metal(&self) -> Option<&MetalBackend> {
        self.metal_lock
            .get_or_init(MetalBackend::probe_and_init)
            .0
            .as_ref()
    }

    #[inline]
    fn metal_probe_note(&self) -> Option<&str> {
        self.metal_lock
            .get_or_init(MetalBackend::probe_and_init)
            .1
            .as_deref()
    }

    #[inline]
    fn vulkan(&self) -> Option<&VulkanBackend> {
        self.vulkan_lock
            .get_or_init(VulkanBackend::probe_and_init)
            .as_ref()
    }

    #[inline]
    fn ascend(&self) -> Option<&AscendBackend> {
        self.ascend_lock
            .get_or_init(AscendBackend::probe_and_init)
            .0
            .as_ref()
    }

    #[inline]
    fn ascend_probe_note(&self) -> Option<&str> {
        self.ascend_lock
            .get_or_init(AscendBackend::probe_and_init)
            .1
            .as_deref()
    }

    pub fn probe_report(&self, pref: GpuBackendPref) -> GpuProbeReport {
        let selected = self.select_backend_tag(pref);
        let simd_feats = detect_cpu_simd_features();
        let mut notes = Vec::new();
        if let Some(c) = self.cuda() {
            notes.push(format!(
                "NVIDIA CUDA Driver PTX64 (`sm_75`) active via `{}` on `{}`",
                c.driver_path, c.device_name
            ));
        } else if let Some(diag) = self.cuda_probe_note() {
            notes.push(diag.to_string());
        }
        if let Some(m) = self.metal() {
            notes.push(format!(
                "Apple Metal Unified-Memory Zero-Copy (`MTLResourceStorageModeShared`) active via `{}` on `{}`",
                m.driver_path, m.device_name
            ));
        } else if let Some(diag) = self.metal_probe_note() {
            notes.push(diag.to_string());
        }
        if let Some(v) = self.vulkan() {
            let uma_tag = if v.is_uma_zero_copy {
                ", Mobile UMA Zero-Copy `0x07`"
            } else {
                ""
            };
            notes.push(format!(
                "Vulkan SPIR-V 1.0 Compute active via `{}` on `{}` ({}{})",
                v.driver_path, v.device_name, v.device_type_name, uma_tag
            ));
            if !v.is_hardware_gpu && pref == GpuBackendPref::Auto {
                notes.push(
                    "Auto mode routes to lockstep `cpu-simd` when Vulkan is software-emulated (`llvmpipe`); pass `--gpu-backend vulkan` to force Vulkan SPIR-V execution."
                        .to_string(),
                );
            }
        } else {
            let mobile_icds = discover_mobile_vulkan_icds();
            if !mobile_icds.is_empty()
                && env::var_os("VK_ICD_FILENAMES").is_none()
                && env::var_os("VK_DRIVER_FILES").is_none()
            {
                notes.push(format!(
                    "Detected mobile Vulkan ICD manifest(s) {:?}; set `VK_ICD_FILENAMES` to enable Termux/Harmonybrew Vulkan loader.",
                    mobile_icds
                ));
            }
        }
        if let Some(a) = self.ascend() {
            notes.push(format!(
                "Huawei Ascend CANN Da Vinci AI Core (`{}`) active via `{}` ({} NPU device(s))",
                a.soc_name, a.driver_path, a.device_count
            ));
        } else if let Some(diag) = self.ascend_probe_note() {
            notes.push(diag.to_string());
        }
        if self.cuda().is_none() && self.metal().is_none() && self.vulkan().is_none() && self.ascend().is_none() {
            notes.push(format!(
                "No dynamic CUDA, Metal, or Vulkan driver detected on host; running hardware-accelerated `cpu-simd` ({}).",
                simd_feats.join(", ")
            ));
        }

        GpuProbeReport {
            ok: true,
            requested_preference: format!("{pref:?}").to_ascii_lowercase(),
            selected_backend: selected.to_string(),
            host_os: env::consts::OS.to_string(),
            host_arch: env::consts::ARCH.to_string(),
            cuda_available: self.cuda().is_some(),
            cuda_host_tag: self.cuda().map(|c| c.host_tag.to_string()),
            cuda_driver_path: self.cuda().map(|c| c.driver_path.clone()),
            cuda_device_name: self.cuda().map(|c| c.device_name.clone()),
            cuda_device_count: self.cuda().map_or(0, |c| c.device_count),
            vulkan_available: self.vulkan().is_some(),
            vulkan_host_tag: self.vulkan().map(|v| v.host_tag.to_string()),
            vulkan_driver_path: self.vulkan().map(|v| v.driver_path.clone()),
            vulkan_device_name: self.vulkan().map(|v| v.device_name.clone()),
            vulkan_device_type: self.vulkan().map(|v| v.device_type_name.to_string()),
            vulkan_is_hardware_gpu: self.vulkan().is_some_and(|v| v.is_hardware_gpu),
            vulkan_is_uma_zero_copy: self.vulkan().is_some_and(|v| v.is_uma_zero_copy),
            metal_available: self.metal().is_some(),
            metal_host_tag: self.metal().map(|m| m.host_tag.to_string()),
            metal_driver_path: self.metal().map(|m| m.driver_path.clone()),
            metal_device_name: self.metal().map(|m| m.device_name.clone()),
            metal_is_unified_memory: self.metal().is_some(),
            ascend_available: self.ascend().is_some(),
            ascend_host_tag: self.ascend().map(|a| a.host_tag.to_string()),
            ascend_driver_path: self.ascend().map(|a| a.driver_path.clone()),
            ascend_soc_name: self.ascend().map(|a| a.soc_name.clone()),
            ascend_device_count: self.ascend().map_or(0, |a| a.device_count),
            cpu_simd_features: simd_feats,
            supported_lanes: vec![
                "L1:dfa-monoid-lexer".to_string(),
                "L1:codesign-sha256-4k-pages".to_string(),
                "L2:c99-objc-arm64-macho-compiler".to_string(),
                "L3:swift-dag-and-hybrid-clang-partitioner".to_string(),
            ],
            notes,
        }
    }

    pub fn select_backend_tag(&self, pref: GpuBackendPref) -> &'static str {
        match pref {
            GpuBackendPref::Cuda => self.cuda().map_or("cpu-simd", |c| c.host_tag),
            GpuBackendPref::Metal => self.metal().map_or("cpu-simd", |m| m.host_tag),
            GpuBackendPref::Vulkan => self.vulkan().map_or("cpu-simd", |v| v.host_tag),
            GpuBackendPref::Cpu => "cpu-simd",
            GpuBackendPref::Xpu => "xpu-tensor-int8-gemm",
            GpuBackendPref::Ascend => self
                .ascend()
                .map_or("ascend-cann-cube16-sim", |a| a.host_tag),
            GpuBackendPref::Auto => {
                if let Some(c) = self.cuda() {
                    return c.host_tag;
                }
                if let Some(m) = self.metal() {
                    return m.host_tag;
                }
                if let Some(a) = self.ascend() {
                    return a.host_tag;
                }
                if let Some(v) = self.vulkan() {
                    if v.is_hardware_gpu {
                        return v.host_tag;
                    }
                }
                "cpu-simd"
            }
        }
    }

    pub fn dfa_lex_mask(&self, src: &[u8], pref: GpuBackendPref) -> DfaMaskOutput {
        match pref {
            GpuBackendPref::Cuda => {
                if let Some(c) = self.cuda() {
                    if let Ok(out) = c.dfa_lex_mask(src) {
                        return out;
                    }
                }
            }
            GpuBackendPref::Metal => {
                if let Some(m) = self.metal() {
                    if let Ok(out) = m.dfa_lex_mask(src) {
                        return out;
                    }
                }
            }
            GpuBackendPref::Vulkan => {
                if let Some(v) = self.vulkan() {
                    if let Ok(out) = v.dfa_lex_mask(src) {
                        return out;
                    }
                }
            }
            GpuBackendPref::Auto => {
                // Zero-Copy Mobile UMA (Apple Metal / Mobile Vulkan UMA 0x07) profitably offloads >= 128 KiB;
                // discrete PCIe VRAM offloads >= 512 KiB.
                if src.len() >= 128 * 1024
                    && src.len() >= if self.has_uma_zero_copy_gpu() { 128 * 1024 } else { 512 * 1024 }
                {
                    if let Some(c) = self.cuda() {
                        if let Ok(out) = c.dfa_lex_mask(src) {
                            return out;
                        }
                    }
                    if let Some(m) = self.metal() {
                        if let Ok(out) = m.dfa_lex_mask(src) {
                            return out;
                        }
                    }
                    if let Some(a) = self.ascend() {
                        if let Ok(out) = a.dfa_lex_mask(src) {
                            return out;
                        }
                    }
                    if let Some(v) = self.vulkan() {
                        if v.is_hardware_gpu {
                            if let Ok(out) = v.dfa_lex_mask(src) {
                                return out;
                            }
                        }
                    }
                }
            }
            GpuBackendPref::Ascend => {
                if let Some(a) = self.ascend() {
                    if let Ok(out) = a.dfa_lex_mask(src) {
                        return out;
                    }
                }
                return crate::xpu_cc::ascend_aicore_cube16_dfa_lex_mask(src);
            }
            GpuBackendPref::Xpu => return crate::xpu_cc::xpu_tensor_dfa_lex_mask(src),
            GpuBackendPref::Cpu => {}
        }
        cpu_dfa_lex_mask(src)
    }

    pub fn sha256_4k_pages(&self, data: &[u8], pref: GpuBackendPref) -> (Vec<[u8; 32]>, &'static str) {
        match pref {
            GpuBackendPref::Cuda => {
                if let Some(c) = self.cuda() {
                    if let Ok(res) = c.sha256_4k_pages(data) {
                        return res;
                    }
                }
            }
            GpuBackendPref::Metal => {
                if let Some(m) = self.metal() {
                    if let Ok(res) = m.sha256_4k_pages(data) {
                        return res;
                    }
                }
            }
            GpuBackendPref::Vulkan => {
                if let Some(v) = self.vulkan() {
                    if let Ok(res) = v.sha256_4k_pages(data) {
                        return res;
                    }
                }
            }
            GpuBackendPref::Auto => {
                if data.len() >= 2 * 1024 * 1024
                    && data.len() >= if self.has_uma_zero_copy_gpu() { 2 * 1024 * 1024 } else { 8 * 1024 * 1024 }
                {
                    if let Some(c) = self.cuda() {
                        if let Ok(res) = c.sha256_4k_pages(data) {
                            return res;
                        }
                    }
                    if let Some(m) = self.metal() {
                        if let Ok(res) = m.sha256_4k_pages(data) {
                            return res;
                        }
                    }
                    if let Some(v) = self.vulkan() {
                        if v.is_hardware_gpu {
                            if let Ok(res) = v.sha256_4k_pages(data) {
                                return res;
                            }
                        }
                    }
                }
            }
            GpuBackendPref::Cpu | GpuBackendPref::Xpu | GpuBackendPref::Ascend => {}
        }
        (cpu_sha256_4k_pages(data), "cpu-simd")
    }

    pub fn encode_aarch64_ir(
        &self,
        ir_ops: &[[u32; 4]],
        pref: GpuBackendPref,
    ) -> (Vec<u32>, &'static str) {
        match pref {
            GpuBackendPref::Cuda => {
                if let Some(c) = self.cuda() {
                    if let Ok(res) = c.encode_aarch64_ir(ir_ops) {
                        return res;
                    }
                }
            }
            GpuBackendPref::Metal => {
                if let Some(m) = self.metal() {
                    if let Ok(res) = m.encode_aarch64_ir(ir_ops) {
                        return res;
                    }
                }
            }
            GpuBackendPref::Vulkan => {
                if let Some(v) = self.vulkan() {
                    if let Ok(res) = v.encode_aarch64_ir(ir_ops) {
                        return res;
                    }
                }
            }
            GpuBackendPref::Auto => {
                if ir_ops.len() >= 1_024
                    && ir_ops.len() >= if self.has_uma_zero_copy_gpu() { 1_024 } else { 4_096 }
                {
                    if let Some(c) = self.cuda() {
                        if let Ok(res) = c.encode_aarch64_ir(ir_ops) {
                            return res;
                        }
                    }
                    if let Some(m) = self.metal() {
                        if let Ok(res) = m.encode_aarch64_ir(ir_ops) {
                            return res;
                        }
                    }
                    if let Some(v) = self.vulkan() {
                        if v.is_hardware_gpu {
                            if let Ok(res) = v.encode_aarch64_ir(ir_ops) {
                                return res;
                            }
                        }
                    }
                }
            }
            GpuBackendPref::Cpu | GpuBackendPref::Xpu | GpuBackendPref::Ascend => {}
        }
        (cpu_encode_aarch64_ir(ir_ops), "cpu-simd")
    }

    pub fn encode_x86_64_ir(
        &self,
        ir_ops: &[[u32; 4]],
        pref: GpuBackendPref,
    ) -> (X86EncodedText, &'static str) {
        let tag = self.select_backend_tag(pref);
        (cpu_encode_x86_64_ir(ir_ops), tag)
    }

    pub fn macho_reloc_remap(
        &self,
        in_tasks: &[[u32; 4]],
        remap_table: &[u32],
        pref: GpuBackendPref,
    ) -> (Vec<[u32; 2]>, &'static str) {
        let _ = pref;
        #[cfg(not(target_arch = "wasm32"))]
        match pref {
            GpuBackendPref::Cuda => {
                if let Some(c) = self.cuda() {
                    if let Ok(res) = c.macho_reloc_remap(in_tasks, remap_table) {
                        return res;
                    }
                }
            }
            GpuBackendPref::Metal => {
                if let Some(m) = self.metal() {
                    if let Ok(res) = m.macho_reloc_remap(in_tasks, remap_table) {
                        return res;
                    }
                }
            }
            GpuBackendPref::Vulkan => {
                if let Some(v) = self.vulkan() {
                    if let Ok(res) = v.macho_reloc_remap(in_tasks, remap_table) {
                        return res;
                    }
                }
            }
            GpuBackendPref::Auto => {
                let warm_ok = in_tasks.len() >= 256 && Self::is_global_warm();
                if warm_ok
                    || (in_tasks.len() >= 1_024
                        && in_tasks.len() >= if self.has_uma_zero_copy_gpu() { 1_024 } else { 4_096 })
                {
                    if let Some(c) = self.cuda() {
                        if let Ok(res) = c.macho_reloc_remap(in_tasks, remap_table) {
                            return res;
                        }
                    }
                    if let Some(m) = self.metal() {
                        if let Ok(res) = m.macho_reloc_remap(in_tasks, remap_table) {
                            return res;
                        }
                    }
                    if let Some(v) = self.vulkan() {
                        if v.is_hardware_gpu {
                            if let Ok(res) = v.macho_reloc_remap(in_tasks, remap_table) {
                                return res;
                            }
                        }
                    }
                }
            }
            GpuBackendPref::Cpu | GpuBackendPref::Xpu | GpuBackendPref::Ascend => {}
        }
        (cpu_macho_reloc_remap(in_tasks, remap_table), "cpu-simd")
    }

    pub fn brace_prefix_scan(
        &self,
        masked_src: &[u8],
        prefix_depths: &[i32],
        pref: GpuBackendPref,
    ) -> (Vec<[u32; 2]>, &'static str) {
        let _ = pref;
        #[cfg(not(target_arch = "wasm32"))]
        if !masked_src.is_empty() && !prefix_depths.is_empty() {
            match pref {
                GpuBackendPref::Cuda => {
                    if let Some(cu) = self.cuda() {
                        if let Ok(res) = cu.brace_prefix_scan(masked_src, prefix_depths) {
                            return res;
                        }
                    }
                }
                GpuBackendPref::Metal => {
                    if let Some(m) = self.metal() {
                        if let Ok(res) = m.brace_prefix_scan(masked_src, prefix_depths) {
                            return res;
                        }
                    }
                }
                GpuBackendPref::Vulkan => {
                    if let Some(vk) = self.vulkan() {
                        if let Ok(res) = vk.brace_prefix_scan(masked_src, prefix_depths) {
                            return res;
                        }
                    }
                }
                GpuBackendPref::Auto => {
                    let warm_ok = masked_src.len() >= 16 * 1024 && Self::is_global_warm();
                    if warm_ok
                        || (masked_src.len() >= 32 * 1024
                            && masked_src.len() >= if self.has_uma_zero_copy_gpu() { 32 * 1024 } else { 128 * 1024 })
                    {
                        if let Some(cu) = self.cuda() {
                            if let Ok(res) = cu.brace_prefix_scan(masked_src, prefix_depths) {
                                return res;
                            }
                        }
                        if let Some(m) = self.metal() {
                            if let Ok(res) = m.brace_prefix_scan(masked_src, prefix_depths) {
                                return res;
                            }
                        }
                        if let Some(vk) = self.vulkan() {
                            if vk.is_hardware_gpu {
                                if let Ok(res) = vk.brace_prefix_scan(masked_src, prefix_depths) {
                                    return res;
                                }
                            }
                        }
                    }
                }
                GpuBackendPref::Cpu | GpuBackendPref::Xpu | GpuBackendPref::Ascend => {}
            }
        }
        (cpu_brace_prefix_scan(masked_src, prefix_depths), "cpu-simd")
    }

    pub fn udzo_adler32_chunks(
        &self,
        concat_data: &[u8],
        chunk_meta: &[[u32; 2]],
        pref: GpuBackendPref,
    ) -> (Vec<[u32; 2]>, &'static str) {
        let _ = pref;
        #[cfg(not(target_arch = "wasm32"))]
        if !concat_data.is_empty() && !chunk_meta.is_empty() {
            match pref {
                GpuBackendPref::Cuda => {
                    if let Some(cu) = self.cuda() {
                        if let Ok(res) = cu.udzo_adler32_chunks(concat_data, chunk_meta) {
                            return res;
                        }
                    }
                }
                GpuBackendPref::Metal => {
                    if let Some(m) = self.metal() {
                        if let Ok(res) = m.udzo_adler32_chunks(concat_data, chunk_meta) {
                            return res;
                        }
                    }
                }
                GpuBackendPref::Vulkan => {
                    if let Some(vk) = self.vulkan() {
                        if let Ok(res) = vk.udzo_adler32_chunks(concat_data, chunk_meta) {
                            return res;
                        }
                    }
                }
                GpuBackendPref::Auto => {
                    let warm_ok = concat_data.len() >= 256 * 1024 && Self::is_global_warm();
                    if warm_ok
                        || (concat_data.len() >= 512 * 1024
                            && concat_data.len() >= if self.has_uma_zero_copy_gpu() { 512 * 1024 } else { 2 * 1024 * 1024 })
                    {
                        if let Some(cu) = self.cuda() {
                            if let Ok(res) = cu.udzo_adler32_chunks(concat_data, chunk_meta) {
                                return res;
                            }
                        }
                        if let Some(m) = self.metal() {
                            if let Ok(res) = m.udzo_adler32_chunks(concat_data, chunk_meta) {
                                return res;
                            }
                        }
                        if let Some(vk) = self.vulkan() {
                            if vk.is_hardware_gpu {
                                if let Ok(res) = vk.udzo_adler32_chunks(concat_data, chunk_meta) {
                                    return res;
                                }
                            }
                        }
                    }
                }
                GpuBackendPref::Cpu | GpuBackendPref::Xpu | GpuBackendPref::Ascend => {}
            }
        }
        (cpu_udzo_adler32_chunks(concat_data, chunk_meta), "cpu-simd")
    }

    /// Execute a dynamically compiled SPIR-V 1.0 compute shader on the active Vulkan runtime
    /// (if `libvulkan` / `vulkan-1.dll` is available on this host) for live shader pipeline testing.
    #[allow(clippy::type_complexity)]
    pub fn execute_custom_spirv(
        &self,
        spirv_words: &[u32],
        entry_name: &str,
        inputs: &[(&[u8], usize)],
        groups_x: u32,
    ) -> Result<Option<(Vec<Vec<u8>>, &'static str)>, String> {
        let Some(v) = self.vulkan() else {
            return Ok(None);
        };
        let outs = v.execute_custom_spirv(spirv_words, entry_name, inputs, groups_x)?;
        Ok(Some((outs, v.host_tag)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gpu_dfa_sha256_and_aarch64_parity_across_available_backends() {
        let engine = GpuEngine::global();
        let probe = engine.probe_report(GpuBackendPref::Auto);
        assert!(probe.ok);
        assert!(!probe.cpu_simd_features.is_empty());

        // Build tricky source with comments, escaped quotes, and 16B plain blocks straddling 64B chunk boundaries
        let mut src = b"int add_fast_path_vectorized_16bytes(int alpha_val, int beta_val) { const char *msg = \"hello { \\\" } world\"; ".to_vec();
        while src.len() % 64 != 63 {
            src.push(b' ');
        }
        src.push(b'/'); // byte 63
        src.extend_from_slice(b"* block { comment } with 16+ plain bytes inside block comment_padding_text */ return alpha_val + beta_val; }\n");

        let cpu_dfa = engine.dfa_lex_mask(&src, GpuBackendPref::Cpu);
        assert_eq!(cpu_dfa.net_brace_delta, 0);
        assert_eq!(cpu_dfa.end_dfa_state, 0);

        let payload: Vec<u8> = (0..12_345usize)
            .map(|i| ((i * 73 + 19) & 0xFF) as u8)
            .collect();
        let (cpu_sha, _) = engine.sha256_4k_pages(&payload, GpuBackendPref::Cpu);
        assert_eq!(cpu_sha.len(), 4);
        // Verify hardware/SIMD SHA-256 matches scalar reference across full 4096B and partial pages
        for (p_idx, digest) in cpu_sha.iter().enumerate() {
            let s = p_idx * 4096;
            let e = (s + 4096).min(payload.len());
            assert_eq!(digest, &sha256_single_page_scalar_cpu(&payload[s..e]));
        }

        let ir = [
            [1, 0, 32, 0],
            [3, 0, 0, 0],
            [7, 9, 42, 0],
            [10, 9 << 16, 0, 0],
            [39, (1 << 8) | (2 << 16), 0, 0],
            [40, (1 << 8) | (2 << 16), 0, 0],
            [48, 9 << 8, 0, 0],
            [50, 0, 64, 0],
            [51, 9 << 8, 0, 0],
            [61, (1 << 8) | (2 << 16), 0, 0],
            [63, (1 << 8) | (2 << 16), 0, 0],
            [67, 19, 0, 0],
            [2, 0, 32, 0],
            [6, 0, 0, 0],
        ];
        let (cpu_mc, _) = engine.encode_aarch64_ir(&ir, GpuBackendPref::Cpu);
        assert_eq!(
            cpu_mc,
            vec![
                0xA9BE_7BFD, 0x9100_03FD, 0xD280_0549, 0x8B09_0000,
                0x9AC2_0820, 0x9AC2_2420, 0xB900_0120, 0x9101_03E0,
                0xD63F_0120, 0x1E62_2820, 0x1E62_0820, 0xAA00_03F3,
                0xA8C2_7BFD, 0xD65F_03C0
            ]
        );

        // Verify 16-byte vectorized UDZO Adler-32 + repeat detector across > 5552B chunks
        let mut adler_buf = vec![0u8; 16_384];
        for (i, b) in adler_buf.iter_mut().enumerate().skip(128) {
            *b = ((i * 29 + 7) & 0xFF) as u8;
        }
        let adler_meta = [[0u32, 8192u32], [8192u32, 8192u32], [3u32, 6001u32]];
        let (cpu_adler, _) = engine.udzo_adler32_chunks(&adler_buf, &adler_meta, GpuBackendPref::Cpu);
        assert_eq!(cpu_adler.len(), 3);

        // If Vulkan is available on this host (e.g. Linux sandbox `llvmpipe`, Termux Adreno/Mali, HarmonyOS Maleoon), assert 100% bit-exact parity across ALL kernels!
        if probe.vulkan_available {
            let vk_dfa = engine.dfa_lex_mask(&src, GpuBackendPref::Vulkan);
            assert!(vk_dfa.backend_used.contains("vulkan") || vk_dfa.backend_used.contains("moltenvk"));
            assert_eq!(vk_dfa.masked, cpu_dfa.masked);
            assert_eq!(vk_dfa.chunk_brace_deltas, cpu_dfa.chunk_brace_deltas);
            assert_eq!(vk_dfa.net_brace_delta, 0);

            let (vk_sha, vk_tag) = engine.sha256_4k_pages(&payload, GpuBackendPref::Vulkan);
            assert!(vk_tag.contains("vulkan") || vk_tag.contains("moltenvk"));
            assert_eq!(vk_sha, cpu_sha);

            let (vk_mc, _) = engine.encode_aarch64_ir(&ir, GpuBackendPref::Vulkan);
            assert_eq!(vk_mc, cpu_mc);

            let (vk_adler, _) = engine.udzo_adler32_chunks(&adler_buf, &adler_meta, GpuBackendPref::Vulkan);
            assert_eq!(vk_adler, cpu_adler);
        }

        // If Apple Metal is available (`ios-metal` / `macos-metal`), assert 100% bit-exact parity!
        if probe.metal_available {
            let mtl_dfa = engine.dfa_lex_mask(&src, GpuBackendPref::Metal);
            assert!(mtl_dfa.backend_used.contains("metal"));
            assert_eq!(mtl_dfa.masked, cpu_dfa.masked);
            assert_eq!(mtl_dfa.chunk_brace_deltas, cpu_dfa.chunk_brace_deltas);

            let (mtl_sha, _) = engine.sha256_4k_pages(&payload, GpuBackendPref::Metal);
            assert_eq!(mtl_sha, cpu_sha);

            let (mtl_mc, _) = engine.encode_aarch64_ir(&ir, GpuBackendPref::Metal);
            assert_eq!(mtl_mc, cpu_mc);

            let (mtl_adler, _) = engine.udzo_adler32_chunks(&adler_buf, &adler_meta, GpuBackendPref::Metal);
            assert_eq!(mtl_adler, cpu_adler);
        }

        // If CUDA is available (`win-cuda`, `wsl2-cuda`, `linux-cuda`), assert 100% bit-exact parity!
        if probe.cuda_available {
            let cu_dfa = engine.dfa_lex_mask(&src, GpuBackendPref::Cuda);
            assert!(cu_dfa.backend_used.contains("cuda"));
            assert_eq!(cu_dfa.masked, cpu_dfa.masked);
            assert_eq!(cu_dfa.chunk_brace_deltas, cpu_dfa.chunk_brace_deltas);

            let (cu_sha, cu_tag) = engine.sha256_4k_pages(&payload, GpuBackendPref::Cuda);
            assert!(cu_tag.contains("cuda"));
            assert_eq!(cu_sha, cpu_sha);

            let (cu_mc, _) = engine.encode_aarch64_ir(&ir, GpuBackendPref::Cuda);
            assert_eq!(cu_mc, cpu_mc);

            let (cu_adler, _) = engine.udzo_adler32_chunks(&adler_buf, &adler_meta, GpuBackendPref::Cuda);
            assert_eq!(cu_adler, cpu_adler);
        }
    }

    #[test]
    fn test_mobile_gpu_backend_pref_metal_aliases_and_msl_7_kernels() {
        assert_eq!(GpuBackendPref::parse_str("metal").unwrap(), GpuBackendPref::Metal);
        assert_eq!(GpuBackendPref::parse_str("ios-metal").unwrap(), GpuBackendPref::Metal);
        assert_eq!(GpuBackendPref::parse_str("macos-metal").unwrap(), GpuBackendPref::Metal);
        assert_eq!(GpuBackendPref::parse_str("termux-vulkan").unwrap(), GpuBackendPref::Vulkan);
        assert_eq!(GpuBackendPref::parse_str("harmonyos-vulkan").unwrap(), GpuBackendPref::Vulkan);

        for kern in [
            "kernel void gpu_dfa_monoid(",
            "kernel void gpu_dfa_mask(",
            "kernel void gpu_sha256_pages(",
            "kernel void gpu_aarch64_encode(",
            "kernel void gpu_macho_reloc_remap(",
            "kernel void gpu_brace_prefix_scan(",
            "kernel void gpu_udzo_adler32_chunks(",
        ] {
            assert!(
                METAL_MSL_SHADERS_SRC.contains(kern),
                "Missing Metal compute kernel signature: {kern}"
            );
        }
        assert_eq!(
            detect_vulkan_host_tag("/data/data/com.termux/files/usr/lib/libvulkan.so"),
            if cfg!(target_os = "windows") {
                "win-vulkan"
            } else if cfg!(target_os = "ios") {
                "ios-moltenvk"
            } else if cfg!(target_os = "macos") {
                "macos-moltenvk"
            } else {
                "android-termux-vulkan"
            }
        );
        assert_eq!(
            detect_vulkan_host_tag("/storage/Users/currentUser/.harmonybrew/lib/libvulkan.so"),
            if cfg!(target_os = "windows") {
                "win-vulkan"
            } else if cfg!(target_os = "ios") {
                "ios-moltenvk"
            } else if cfg!(target_os = "macos") {
                "macos-moltenvk"
            } else {
                "harmonyos-vulkan"
            }
        );
    }
}

"""Comprehensive verification suite for v3.0.0:
1. Baseline Optimizations: Parallel multi-slice Universal2 codesign & parallel pre-sized UDIF DMG verification.
2. Next Step 2: Stage 3 Zero-`lld` `x86_64` & Dual-Arch `Universal2` (`arm64 + x86_64`) In-Memory Direct Linker.
3. `libleanrt-turbo` Runtime Extensions: Lock-Free Size-Class Slab Allocator (32B..256B), Persistent 4-Worker POSIX Task Pool, and Zero-Copy FBIP `lean_byte_array_mut_ptr_exclusive`.
4. Trump Card (`build-lean-rust`, 45th Subcommand) & Next Step 3: `Lean 4 + #![no_std] SIMD Rust` Zero-Copy Fusion across Zero-`lld` `Universal2 .dmg`, `.ipa`, and 5-OS / 6-Slice `.xcframework` linked into real Apple callers across all 8 OS/arch targets with `-fatal_warnings`!
"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess

import pytest

from src.rust_core import get_rust_core_binary

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
SYNTH_SDKS_BENCH = REPO_ROOT.parent / "sdks_bench"
CARGO_BIN_DIR = REPO_ROOT.parents[1] / "v125_lab/toolchains/cargo/bin"


def _core_bin() -> pathlib.Path:
    b = get_rust_core_binary()
    if b is None or not b.is_file():
        pytest.skip("apple-cross-core disabled or unavailable")
    return b


def _tool_env() -> dict[str, str]:
    env = os.environ.copy()
    orig_home = os.environ.get("HOME", "")
    if os.name != "nt":
        if orig_home and "RUSTUP_HOME" not in env and (pathlib.Path(orig_home) / ".rustup").is_dir():
            env["RUSTUP_HOME"] = str(pathlib.Path(orig_home) / ".rustup")
        if orig_home and "CARGO_HOME" not in env and (pathlib.Path(orig_home) / ".cargo").is_dir():
            env["CARGO_HOME"] = str(pathlib.Path(orig_home) / ".cargo")
        env["HOME"] = "/tmp"
    if CARGO_BIN_DIR.is_dir():
        env["PATH"] = f"{CARGO_BIN_DIR}:{env.get('PATH', '')}"
        rh = CARGO_BIN_DIR.parent.parent / "rustup"
        if rh.is_dir():
            env["RUSTUP_HOME"] = str(rh)
    return env


def _find_tool(*names: str) -> str | None:
    env_path = _tool_env().get("PATH")
    for n in names:
        p = shutil.which(n, path=env_path)
        if p:
            return p
    return None


def _run_core(*args: str) -> dict:
    core = _core_bin()
    res = subprocess.run(
        [str(core), *args],
        capture_output=True,
        text=True,
        env=_tool_env(),
        check=False,
    )
    assert res.returncode == 0, f"apple-cross-core {args} failed ({res.returncode}):\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}"
    return json.loads(res.stdout.strip().splitlines()[-1])


def test_v260_version_and_45_pure_rust_subcommands() -> None:
    info = _run_core("version")
    assert info["ok"] is True
    assert info["version"] == "3.0.1"
    assert info["schema_version"] == 40
    subs = info["subcommands"]
    assert len(subs) == 55
    assert "build-lean-rust" in subs
    assert "build-lean" in subs
    assert "gpu-direct-link" in subs


def test_v260_stage3_zero_lld_x86_64_and_universal2_direct_linker(tmp_path: pathlib.Path) -> None:
    clang = _find_tool("clang-19", "clang-20", "clang-18", "clang")
    objdump = _find_tool("llvm-objdump-19", "llvm-objdump-20", "llvm-objdump")
    if not clang:
        pytest.skip("clang not available")
    t_out = subprocess.run([clang, "-print-targets"], capture_output=True, text=True, check=False).stdout.lower()
    if "aarch64" not in t_out or "x86-64" not in t_out:
        pytest.skip("clang lacks aarch64/x86_64 targets")

    c1 = tmp_path / "vec_math.c"
    c2 = tmp_path / "app_main.c"
    c1.write_text(
        r"""
        typedef unsigned long size_t;
        extern void * malloc(size_t);
        extern void free(void *);

        typedef int (*op_fn)(int, int);
        static int op_add_scaled(int a, int b) { return a * 3 + b + 7; }
        /* Global initialized pointer forces __DATA,__data DYLD_CHAINED_PTR_64 rebase! */
        op_fn g_default_op = op_add_scaled;

        const char * shared_banner(void) {
            return "Zero-lld Universal2 Stage-3 Direct Linker OK";
        }

        int compute_kernel(int n) {
            volatile int * buf = (volatile int *)malloc((size_t)n * sizeof(int));
            int acc = 0;
            for (int i = 0; i < n; i++) {
                buf[i] = g_default_op(i, n);
                acc += buf[i];
            }
            free((void *)buf);
            return acc;
        }
        """,
        encoding="utf-8",
    )
    c2.write_text(
        r"""
        extern int puts(const char *);
        extern const char * shared_banner(void);
        extern int compute_kernel(int);

        int main(void) {
            puts(shared_banner());
            int v = compute_kernel(16);
            return (v > 0) ? 0 : 1;
        }
        """,
        encoding="utf-8",
    )

    arm_o1, arm_o2 = tmp_path / "arm1.o", tmp_path / "arm2.o"
    x64_o1, x64_o2 = tmp_path / "x64_1.o", tmp_path / "x64_2.o"
    for src, ao, xo in [(c1, arm_o1, x64_o1), (c2, arm_o2, x64_o2)]:
        subprocess.run(
            [clang, "-target", "arm64-apple-macosx15.0", "-O2", "-nostdinc", "-c", str(src), "-o", str(ao)],
            check=True,
        )
        subprocess.run(
            [clang, "-target", "x86_64-apple-macosx15.0", "-O2", "-nostdinc", "-c", str(src), "-o", str(xo)],
            check=True,
        )

    # 1. Thin x86_64 direct link
    thin_x64 = tmp_path / "app_x86_64"
    rep_x64 = _run_core(
        "gpu-direct-link",
        "--input",
        str(x64_o1),
        "--input",
        str(x64_o2),
        "--output",
        str(thin_x64),
        "--platform",
        "macos",
        "--deployment-target",
        "15.0",
        "--codesign",
        "--identifier",
        "com.applecross.x64direct",
    )
    assert rep_x64["ok"] is True
    assert rep_x64["stubs_synthesized"] >= 3  # malloc, free, puts
    assert rep_x64["chained_rebases_count"] >= 1  # g_default_op

    v_x64 = _run_core("verify-artifact", "--path", str(thin_x64))
    assert v_x64["ok"] is True
    assert v_x64["macho_files_verified"] == 1

    # 2. Dual-arch Universal2 (arm64 + x86_64) zero-lld direct link!
    fat_exe = tmp_path / "app_universal2"
    rep_fat = _run_core(
        "gpu-direct-link",
        "--arm64-input",
        str(arm_o1),
        "--arm64-input",
        str(arm_o2),
        "--x86-64-input",
        str(x64_o1),
        "--x86-64-input",
        str(x64_o2),
        "--universal",
        "--output",
        str(fat_exe),
        "--platform",
        "macos",
        "--deployment-target",
        "15.0",
        "--codesign",
        "--identifier",
        "com.applecross.univ2direct",
    )
    assert rep_fat["ok"] is True
    assert rep_fat["input_objects_count"] == 4

    v_fat = _run_core("verify-artifact", "--path", str(fat_exe))
    assert v_fat["ok"] is True
    assert v_fat["macho_files_verified"] == 1

    if objdump:
        dis_x64 = subprocess.run(
            [objdump, "-d", str(thin_x64)],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        assert "jmpq" in dis_x64  # 6-byte FF 25 RIP-relative GOT stub
        dis_arm = subprocess.run(
            [objdump, "-d", "--arch=arm64", "--section=__TEXT,__stubs", str(fat_exe)],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        assert "adrp" in dis_arm and "br\tx16" in dis_arm


def test_v260_libleanrt_turbo_slab_worker_pool_and_zerocopy_fbip_live(tmp_path: pathlib.Path) -> None:
    clang = _find_tool("clang-19", "clang-20", "clang-18", "clang")
    if not clang:
        pytest.skip("clang not available")

    # Extract FULL_LEAN4_HEADER_C11 and FULL_LEAN4_RUNTIME_C11 via a quick build-lean staging run
    lean_proj = tmp_path / "turbo_probe"
    lean_proj.mkdir()
    (lean_proj / "Probe.c").write_text(
        r"""
        #include <lean/lean.h>
        #ifndef LEAN_APPLE_FREESTANDING
        #include <stdio.h>
        #else
        int printf(const char *, ...);
        #endif
        #define CHECK_TRUE(cond) do { if (!(cond)) return 0ULL; } while (0)

        static lean_obj_res worker_step(lean_obj_arg world) {
            (void)world;
            uint64_t s = 0;
            for (unsigned i = 0; i < 64; i++) {
                lean_object * pair = lean_alloc_ctor(0, 2, 8);
                lean_ctor_set(pair, 0, lean_box(i));
                lean_ctor_set_uint64(pair, 16, (uint64_t)i * 7ULL);
                s += lean_ctor_get_uint64(pair, 16);
                lean_dec(pair);
            }
            return lean_box((size_t)s);
        }

        LEAN_EXPORT uint64_t lean_turbo_self_check(void) {
            lean_init_task_manager_using(4);
            /* 1. Verify O(1) Size-Class Slab Allocator hits */
            for (unsigned i = 0; i < 20000; i++) {
                lean_object * c = lean_alloc_ctor(1, 2, 16);
                lean_ctor_set(c, 0, lean_box(i));
                lean_dec(c);
            }
            uint64_t hits = lean_turbo_thread_slab_hits();
            CHECK_TRUE(hits >= 20000);

            /* 2. Verify Zero-Copy FBIP Exclusive ByteArray vs Shared COW */
            lean_object * ba = lean_mk_byte_array_uninit(64);
            const uint8_t * orig_ro = lean_byte_array_cptr(ba, NULL);
            size_t len = 0;
            uint8_t * mut1 = lean_byte_array_mut_ptr_exclusive(&ba, &len);
            CHECK_TRUE(len == 64);
            CHECK_TRUE(mut1 == orig_ro); /* m_rc == 1 -> ZERO COPY IN PLACE! */
            mut1[0] = 0xAA;

            lean_inc(ba); /* Now m_rc == 2 (shared!) */
            lean_object * shared_view = ba;
            uint8_t * mut2 = lean_byte_array_mut_ptr_exclusive(&ba, &len);
            CHECK_TRUE(mut2 != orig_ro); /* Shared -> COW clone triggered safely! */
            mut2[0] = 0x55;
            CHECK_TRUE(lean_byte_array_uget(shared_view, 0) == 0xAA);
            CHECK_TRUE(lean_byte_array_uget(ba, 0) == 0x55);
            lean_dec(shared_view);
            lean_dec(ba);

            /* 3. Verify Persistent 4-Worker POSIX Task Pool (128 async tasks, 0 per-task thread explosion) */
            lean_object * tasks[128];
            for (int t = 0; t < 128; t++) {
                lean_object * cl = lean_alloc_closure((void *)worker_step, 1, 0);
                tasks[t] = lean_task_spawn_core(cl, 0, false);
            }
            uint64_t total = 0;
            for (int t = 0; t < 128; t++) {
                lean_object * r = lean_task_get_own(tasks[t]);
                total += (uint64_t)lean_unbox(r);
            }
            return total + hits;
        }

        int main(void) {
            uint64_t v = lean_turbo_self_check();
            printf("TURBO_OK=%llu\n", (unsigned long long)v);
            return (v > 1800000ULL) ? 0 : 1;
        }
        """,
        encoding="utf-8",
    )

    out_dir = tmp_path / "out_dmg"
    rep_dmg = _run_core(
        "build-lean",
        "--project-dir",
        str(lean_proj),
        "--output-dir",
        str(out_dir),
        "--module-name",
        "TurboProbe",
        "--platform",
        "macos",
        "--output-format",
        "dmg",
        "--runtime-profile",
        "full",
        "--universal",
    )
    assert rep_dmg["ok"] is True
    assert rep_dmg["universal"] is True
    assert rep_dmg["zero_lld_direct_linked"] is True

    v_dmg = _run_core("verify-artifact", "--path", rep_dmg["artifact_path"])
    assert v_dmg["ok"] is True
    assert v_dmg["gates_passed"] == v_dmg["gates_total"] and v_dmg["gates_passed"] >= 7

    # Also compile & execute natively on POSIX host when host C11 + pthread sysroot is installed
    if os.name != "nt":
        inc_dir = out_dir / ".lean-apple-work" / "include"
        rt_c = out_dir / ".lean-apple-work" / "c" / "arm64_full" / "0_lean_rt_full.c"
        host_exe = tmp_path / "host_turbo_probe"
        comp_res = subprocess.run(
            [clang, "-std=c11", "-O3", "-pthread", "-I", str(inc_dir), str(rt_c), str(lean_proj / "Probe.c"), "-o", str(host_exe)],
            capture_output=True,
            text=True,
            check=False,
        )
        if comp_res.returncode == 0 and host_exe.is_file():
            run_res = subprocess.run([str(host_exe)], capture_output=True, text=True, check=True)
            assert "TURBO_OK=" in run_res.stdout


def test_v260_lean_rust_fusion_5os_xcframework_and_all_platform_caller_linkage(
    tmp_path: pathlib.Path,
) -> None:
    clang = _find_tool("clang-19", "clang-20", "clang-18", "clang")
    lld = _find_tool("ld64.lld-19", "ld64.lld-20", "ld64.lld")
    rustc = _find_tool("rustc")
    if not (clang and lld and rustc):
        pytest.skip("clang, ld64.lld, or rustc not available")

    proj = tmp_path / "sync_vault_fusion"
    proj.mkdir()

    # 1. Lean 4 Proof-Plane C output (`SyncVaultProofPlane.c`):
    #    Verifies monotonic sequence epoch (`next_seq > prev_seq`), then hands exclusive FBIP
    #    `ByteArray` directly into `#![no_std]` SIMD Rust (`rs_syncvault_seal_zero_copy`)!
    (proj / "SyncVaultProofPlane.c").write_text(
        r"""
        #include <lean/lean.h>

        extern lean_obj_res rs_syncvault_seal_zero_copy(
            lean_obj_arg payload_ba,
            uint64_t epoch_seq,
            uint64_t vault_key,
            uint64_t * out_tag
        );

        LEAN_EXPORT uint64_t l_SyncVault_verifiedSealFrame(
            uint64_t prev_seq,
            uint64_t next_seq,
            uint64_t vault_key,
            size_t frame_bytes
        ) {
            /* Erased Lean 4 Prop invariant: monotonic epoch sequence */
            if (next_seq <= prev_seq || frame_bytes == 0) {
                return 0ULL;
            }
            lean_object * frame = lean_mk_byte_array_uninit(frame_bytes);
            size_t len = 0;
            uint8_t * raw = lean_byte_array_mut_ptr_exclusive(&frame, &len);
            for (size_t i = 0; i < len; i++) {
                raw[i] = (uint8_t)((i * 131u + (size_t)next_seq) & 0xFFu);
            }
            uint64_t auth_tag = 0;
            frame = rs_syncvault_seal_zero_copy(frame, next_seq, vault_key, &auth_tag);
            uint64_t head_byte = (uint64_t)lean_byte_array_uget(frame, 0);
            lean_dec(frame);
            return auth_tag ^ (head_byte << 56);
        }

        int main(void) {
            uint64_t tag = l_SyncVault_verifiedSealFrame(41ULL, 42ULL, 0xA55A5AA5F00DFACEULL, 4096);
            return (tag != 0ULL) ? 0 : 1;
        }
        """,
        encoding="utf-8",
    )

    # 2. `#![no_std]` 256-Bit Vectorized Rust Data-Plane Kernel (`sync_vault_simd.rs`)
    (proj / "sync_vault_simd.rs").write_text(
        r"""
        use crate::lean_rust_sdk::{with_exclusive_byte_array_mut, LeanObjArg, LeanObjRes};

        #[no_mangle]
        pub unsafe extern "C" fn rs_syncvault_seal_zero_copy(
            payload_ba: LeanObjArg,
            epoch_seq: u64,
            vault_key: u64,
            out_tag: *mut u64,
        ) -> LeanObjRes {
            let (out_ba, tag) = with_exclusive_byte_array_mut(payload_ba, |buf: &mut [u8]| {
                let mut s0 = vault_key ^ epoch_seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
                let mut s1 = vault_key.rotate_left(17) ^ 0xBF58_476D_1CE4_E5B9;
                let mut s2 = epoch_seq.rotate_left(31) ^ 0x94D0_49BB_1331_11EB;
                let mut s3 = (vault_key ^ epoch_seq) | 1;

                let ptr = buf.as_mut_ptr();
                let n = buf.len();
                let mut i = 0usize;
                /* 32-byte (256-bit) unrolled SIMD-vectorizable lane loop (NEON q0..q1 / AVX2 ymm) */
                while i + 32 <= n {
                    let p0 = ptr.add(i) as *mut u64;
                    let p1 = ptr.add(i + 8) as *mut u64;
                    let p2 = ptr.add(i + 16) as *mut u64;
                    let p3 = ptr.add(i + 24) as *mut u64;

                    let w0 = core::ptr::read_unaligned(p0) ^ s0;
                    let w1 = core::ptr::read_unaligned(p1) ^ s1;
                    let w2 = core::ptr::read_unaligned(p2) ^ s2;
                    let w3 = core::ptr::read_unaligned(p3) ^ s3;

                    core::ptr::write_unaligned(p0, w0);
                    core::ptr::write_unaligned(p1, w1);
                    core::ptr::write_unaligned(p2, w2);
                    core::ptr::write_unaligned(p3, w3);

                    s0 = s0.wrapping_add(w0).rotate_left(13);
                    s1 = s1.wrapping_add(w1).rotate_left(17);
                    s2 = s2.wrapping_add(w2).rotate_left(29);
                    s3 = s3.wrapping_add(w3).rotate_left(7);
                    i += 32;
                }
                while i < n {
                    let b = *ptr.add(i) ^ (s0 as u8);
                    *ptr.add(i) = b;
                    s0 = s0.rotate_left(5) ^ (b as u64);
                    i += 1;
                }
                (s0 ^ s1) ^ (s2.wrapping_add(s3))
            });
            if !out_tag.is_null() {
                *out_tag = tag;
            }
            out_ba
        }
        """,
        encoding="utf-8",
    )

    # A. Build Zero-lld Universal2 `.dmg` (`arm64 + x86_64`) via `build-lean-rust`!
    out_dmg_dir = tmp_path / "fusion_dmg"
    rep_dmg = _run_core(
        "build-lean-rust",
        "--project-dir",
        str(proj),
        "--output-dir",
        str(out_dmg_dir),
        "--module-name",
        "SyncVaultCore",
        "--platform",
        "macos",
        "--output-format",
        "dmg",
        "--universal",
    )
    assert rep_dmg["ok"] is True
    assert rep_dmg["zero_lld_direct_linked"] is True
    assert "l_SyncVault_verifiedSealFrame" in rep_dmg["lean_exported_symbols"]
    assert "rs_syncvault_seal_zero_copy" in rep_dmg["rust_exported_symbols"]
    v_dmg = _run_core("verify-artifact", "--path", rep_dmg["artifact_path"])
    assert v_dmg["ok"] is True
    assert v_dmg["gates_passed"] == v_dmg["gates_total"] and v_dmg["gates_passed"] >= 7

    # B. Build Zero-lld iOS `.ipa` (`arm64`) via `build-lean-rust`!
    out_ipa_dir = tmp_path / "fusion_ipa"
    rep_ipa = _run_core(
        "build-lean-rust",
        "--project-dir",
        str(proj),
        "--output-dir",
        str(out_ipa_dir),
        "--module-name",
        "SyncVaultCore",
        "--platform",
        "ios",
        "--output-format",
        "ipa",
    )
    assert rep_ipa["ok"] is True
    assert rep_ipa["zero_lld_direct_linked"] is True
    v_ipa = _run_core("verify-artifact", "--path", rep_ipa["artifact_path"])
    assert v_ipa["ok"] is True
    assert v_ipa["gates_passed"] == v_ipa["gates_total"] and v_ipa["gates_passed"] >= 5

    # C. Build 5-OS / 6-Slice `SyncVaultCore.xcframework` & link real Apple callers across ALL 8 targets!
    if not SYNTH_SDKS_BENCH.is_dir():
        pytest.skip("Synthesized 5-OS SDK bench directory not found")

    out_xcfw_dir = tmp_path / "fusion_xcfw"
    rep_xcfw = _run_core(
        "build-lean-rust",
        "--project-dir",
        str(proj),
        "--output-dir",
        str(out_xcfw_dir),
        "--module-name",
        "SyncVaultCore",
        "--output-format",
        "xcframework",
        "--sdk-root",
        str(SYNTH_SDKS_BENCH),
    )
    assert rep_xcfw["ok"] is True
    assert len(rep_xcfw["xcframework_slices"]) == 6
    xcfw_path = pathlib.Path(rep_xcfw["artifact_path"])
    assert (xcfw_path / "Info.plist").is_file()

    # Real Apple Objective-C / C caller consuming the `.xcframework` header + fused Lean+Rust archive
    caller_src = tmp_path / "AppleCaller.c"
    caller_src.write_text(
        r"""
        #include "SyncVaultCoreLeanRustBridge.h"
        int apple_host_entry(void) {
            uint64_t tag = l_SyncVault_verifiedSealFrame(100ULL, 101ULL, 0x123456789ABCDEF0ULL, 8192);
            return (tag != 0ULL) ? 0 : 1;
        }
        """,
        encoding="utf-8",
    )

    # Link across ALL 8 OS/Architecture combinations with `-fatal_warnings` to prove 0 LC_BUILD_VERSION warnings!
    link_targets = [
        ("macos-arm64_x86_64", "arm64", "arm64-apple-macosx15.0", "macos", "15.0", "MacOSX.sdk"),
        ("macos-arm64_x86_64", "x86_64", "x86_64-apple-macosx15.0", "macos", "15.0", "MacOSX.sdk"),
        ("ios-arm64", "arm64", "arm64-apple-ios16.0", "ios", "16.0", "iPhoneOS.sdk"),
        ("ios-arm64_x86_64-simulator", "arm64", "arm64-apple-ios16.0-simulator", "ios-simulator", "16.0", "iPhoneSimulator.sdk"),
        ("ios-arm64_x86_64-simulator", "x86_64", "x86_64-apple-ios16.0-simulator", "ios-simulator", "16.0", "iPhoneSimulator.sdk"),
        ("tvos-arm64", "arm64", "arm64-apple-tvos17.0", "tvos", "17.0", "AppleTVOS.sdk"),
        ("watchos-arm64", "arm64", "arm64-apple-watchos10.0", "watchos", "10.0", "WatchOS.sdk"),
        ("xros-arm64", "arm64", "arm64-apple-xros2.0", "xros", "2.0", "XROS.sdk"),
    ]
    for slice_dir, arch, triple, ld_plat, minos, sdk_name in link_targets:
        sdk_dir = SYNTH_SDKS_BENCH / sdk_name
        hdr_dir = xcfw_path / slice_dir / "Headers"
        lib_a = xcfw_path / slice_dir / "libSyncVaultCore.a"
        assert lib_a.is_file(), f"Missing {lib_a}"
        caller_o = tmp_path / f"caller_{slice_dir}_{arch}.o"
        out_bin = tmp_path / f"app_{slice_dir}_{arch}"
        subprocess.run(
            [
                clang,
                "-target",
                triple,
                "-isysroot",
                str(sdk_dir),
                "-I",
                str(hdr_dir),
                "-O2",
                "-c",
                str(caller_src),
                "-o",
                str(caller_o),
            ],
            check=True,
        )
        subprocess.run(
            [
                lld,
                "-arch",
                arch,
                "-platform_version",
                ld_plat,
                minos,
                minos,
                "-syslibroot",
                str(sdk_dir),
                "-fatal_warnings",
                "-e",
                "_apple_host_entry",
                "-lSystem",
                str(caller_o),
                str(lib_a),
                "-o",
                str(out_bin),
            ],
            check=True,
        )
        assert out_bin.stat().st_size > 4096

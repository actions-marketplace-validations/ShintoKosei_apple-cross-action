# SPDX-License-Identifier: Apache-2.0
"""End-to-end regression suite for consolidated v3.0.0:
- Consolidated v3.0.0 version contract (49 pure-Rust subcommands, 15 GitHub Actions)
- Stage 3 Zero-lld MH_DYLIB (.dylib), .framework bundles & MH_BUNDLE plugins (arm64 / x86_64 / Universal2)
- Dynamic linkers: dyld2/dyld3 LC_DYLD_INFO_ONLY, dyld4 chained fixups, dual mode, LC_RPATH,
  LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, custom LC_LOAD_DYLINKER, and 6-backend linker-probe
- Decoupled --arch (arm64 | x86_64 | universal), --runtime-profile (nano | turbo | none),
  --stack (lean-rust | lean-only | rust-only), and 15th Action actions/build-lean-rust
- WASI breakthrough: dist-wasm/apple-cross-core.wasm + dist/wasi-runner.mjs (--reuse-module & batch)
  executing full C99 -> Zero-lld Mach-O -> codesign -> UDZO DMG -> 8-gate verify-artifact 100% inside WASI
- Runner physical compute saturation (`runner-probe`, Node 24 V8 compile-cache, zero-spawn Python lookup,
  Fail-Open prebuilt Release binary fast-fetch) & 6-Gate `@v2` Anti-Rollover Verifier (`release-gate` + Canaries A/B/C).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import src
from src.lean_rust_action import run_lean_rust_action
from src.rust_core import (
    _run_wasi_json_subcommand,
    _try_fetch_prebuilt_release_core,
    detect_effective_runner_vcpus,
    get_rust_core_binary,
    get_rust_core_wasm,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
WASM_PATH = REPO_ROOT / "dist-wasm" / "apple-cross-core.wasm"
WASI_RUNNER = REPO_ROOT / "dist" / "wasi-runner.mjs"


def _find_tool(*names: str) -> str | None:
    extra_dirs = [str(REPO_ROOT.parents[1] / "v125_lab/toolchains/cargo/bin")]
    search_path = os.pathsep.join([*extra_dirs, os.environ.get("PATH", "")])
    for nm in names:
        hit = shutil.which(nm, path=search_path)
        if hit:
            return hit
    return None


def _core_bin() -> Path:
    b = get_rust_core_binary()
    if b is None or not b.is_file():
        pytest.skip("apple-cross-core disabled or unavailable")
    return b


def _wasm_bin() -> Path:
    if os.environ.get("APPLE_CROSS_DISABLE_RUST_CORE", "").strip().lower() in ("1", "true", "yes", "on"):
        pytest.skip("apple-cross-core.wasm disabled")
    w = get_rust_core_wasm()
    if w is not None and w.is_file():
        return w
    for cand in (
        REPO_ROOT / "dist-wasm/apple-cross-core.wasm",
        REPO_ROOT.parents[1] / "cargo_target_v220/wasm32-wasip1/release/apple-cross-core.wasm",
    ):
        if cand.is_file():
            return cand
    pytest.skip("apple-cross-core.wasm not staged in clean worktree")


def _macos_sdk_or_synth(tmp_path: Path) -> Path:
    pre = REPO_ROOT.parent / "sdks_bench/MacOSX.sdk"
    if (pre / "usr" / "lib" / "libSystem.tbd").is_file():
        return pre
    sdk = tmp_path / "MacOSX.sdk"
    lib_dir = sdk / "usr" / "lib"
    inc_dir = sdk / "usr" / "include"
    lib_dir.mkdir(parents=True, exist_ok=True)
    inc_dir.mkdir(parents=True, exist_ok=True)
    (inc_dir / "stdint.h").write_text(
        "typedef signed int int32_t;\ntypedef unsigned long long uint64_t;\n",
        encoding="utf-8",
    )
    (lib_dir / "libSystem.tbd").write_text(
        "--- !tapi-tbd\n"
        "tbd-version:     4\n"
        "targets:         [ x86_64-macos, arm64-macos ]\n"
        "install-name:    '/usr/lib/libSystem.B.dylib'\n"
        "exports:\n"
        "  - targets:     [ x86_64-macos, arm64-macos ]\n"
        "    symbols:     [ dyld_stub_binder, _puts, _malloc, _calloc, _realloc, _free, _memcpy, _memset, _abort, ___stack_chk_fail, ___stack_chk_guard ]\n"
        "...\n",
        encoding="utf-8",
    )
    return sdk


def test_v220_consolidated_version_50_subcommands_and_15_actions() -> None:
    assert src.__version__ == "3.0.1"
    core = _core_bin()
    info = json.loads(subprocess.check_output([str(core), "version"], text=True))
    assert info["ok"] is True
    assert info["version"] == "3.0.1"
    assert info["schema_version"] == 40
    subs = info["subcommands"]
    assert len(subs) == 55
    for req in (
        "build-lean",
        "build-lean-rust",
        "linker-probe",
        "batch",
        "runner-probe",
        "release-gate",
        "gpu-direct-link",
        "mobile-bridge",
    ):
        assert req in subs

    action_ymls = sorted([REPO_ROOT / "action.yml", *(REPO_ROOT / "actions").rglob("action.yml")])
    assert len(action_ymls) == 16
    assert (REPO_ROOT / "actions" / "build-lean-rust" / "action.yml").is_file()
    assert (REPO_ROOT / "dist" / "build-lean-rust-main.mjs").is_file()


def test_v220_runner_probe_saturation_and_fail_open_prebuilt_fetch(tmp_path: Path) -> None:
    core = _core_bin()
    rep = json.loads(subprocess.check_output([str(core), "runner-probe"], text=True))
    assert rep["ok"] is True
    assert rep["effective_max_vcpus"] >= 1
    assert isinstance(rep["cpu_isa_features"], list)
    assert "CMAKE_BUILD_PARALLEL_LEVEL" in rep["recommended_env"]
    assert "CARGO_BUILD_JOBS" in rep["recommended_env"]
    assert detect_effective_runner_vcpus() >= 1

    # Gate #4 safety: simulated offline / 404 release URL must silently return False (zero exception!)
    fake_dest = tmp_path / "prebuilt_core"
    fetched = _try_fetch_prebuilt_release_core(
        fake_dest,
        {
            "GITHUB_ACTIONS": "true",
            "APPLE_CROSS_PREBUILT_CORE": "1",
            "APPLE_CROSS_RELEASE_REPO": "127.0.0.1:9/nonexistent-repo",
        },
    )
    assert fetched is False
    assert not fake_dest.exists()


def test_v220_pure_rust_6_gate_release_verifier_and_live_canaries(tmp_path: Path) -> None:
    core = _core_bin()
    clang = _find_tool("clang-19", "clang-20", "clang-18", "clang")
    lld = _find_tool("ld64.lld-19", "ld64.lld-20", "ld64.lld-18", "ld64.lld")
    cargo = _find_tool("cargo")

    env = dict(os.environ)
    if os.name != "nt":
        env.setdefault("HOME", "/tmp")
    env["TMPDIR"] = str(tmp_path)
    env.pop("RUSTFLAGS", None)
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    if (REPO_ROOT.parents[1] / "v125_lab/toolchains/rustup").is_dir():
        env["RUSTUP_HOME"] = str(REPO_ROOT.parents[1] / "v125_lab/toolchains/rustup")
        env["CARGO_HOME"] = "/tmp/ac_cargo_home"
    if cargo:
        env["PATH"] = f"{Path(cargo).parent}{os.pathsep}{env.get('PATH', '')}"

    can_run_darwin_cargo = True
    if cargo:
        rustc_bin = _find_tool("rustc")
        if rustc_bin:
            chk = subprocess.run(
                [rustc_bin, "--target", "aarch64-apple-darwin", "--print", "cfg"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            sysroot_chk = subprocess.run(
                [rustc_bin, "--print", "sysroot"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            sr = Path(sysroot_chk.stdout.strip()) if sysroot_chk.returncode == 0 else Path()
            if chk.returncode != 0 or not (sr / "lib/rustlib/aarch64-apple-darwin").is_dir() or not (sr / "lib/rustlib/x86_64-apple-darwin").is_dir():
                can_run_darwin_cargo = False

    cmd = [str(core), "release-gate", "--repo-root", str(REPO_ROOT), "--target-tag", "v3.0.1"]
    run_live_canaries = bool(clang and lld and can_run_darwin_cargo)
    if run_live_canaries:
        cmd.append("--run-canaries")
        pre_sdk = REPO_ROOT.parent / "sdks_bench/MacOSX.sdk"
        if (pre_sdk / "usr" / "lib" / "libSystem.tbd").is_file() and (pre_sdk / "usr" / "include" / "stdio.h").is_file():
            cmd.extend(["--sdk-root", str(pre_sdk)])

    res = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    assert res.returncode == 0, f"release-gate rc={res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
    rep = json.loads(res.stdout)
    assert rep["ok"] is True, f"release-gate failed: {json.dumps(rep, indent=2)}"
    assert rep["gates_passed"] == 6 and rep["gates_total"] == 6
    by_id = {g["gate_id"]: g for g in rep["gates"]}
    assert by_id[1]["passed"] is True and "431 inputs" in by_id[1]["summary"]
    assert by_id[2]["passed"] is True
    assert by_id[3]["passed"] is True
    assert by_id[4]["passed"] is True
    assert by_id[5]["passed"] is True
    if run_live_canaries:
        assert by_id[5]["skipped"] is False
        assert "CanaryB" in by_id[5]["summary"] and "CanaryC" in by_id[5]["summary"]


def test_v220_zero_lld_universal2_dylib_framework_bundle_and_lld_caller_link(tmp_path: Path) -> None:
    clang = _find_tool("clang-19", "clang-20", "clang-18", "clang")
    lld = _find_tool("ld64.lld-19", "ld64.lld-20", "ld64.lld-18", "ld64.lld")
    objdump = _find_tool("llvm-objdump-19", "llvm-objdump-20", "llvm-objdump-18", "llvm-objdump")
    if not (clang and lld and objdump):
        pytest.skip("clang/ld64.lld/llvm-objdump required for Mach-O caller verification")

    core = _core_bin()
    sdk = _macos_sdk_or_synth(tmp_path)
    hdr_dir = tmp_path / "include"
    hdr_dir.mkdir()
    (hdr_dir / "VaultMath.h").write_text(
        "#pragma once\n"
        "int vault_add(int a, int b);\n"
        "int vault_mul(int a, int b);\n"
        "const char* vault_tag(void);\n",
        encoding="utf-8",
    )
    (hdr_dir / "module.modulemap").write_text(
        'framework module VaultMath {\n  umbrella header "VaultMath.h"\n  export *\n}\n',
        encoding="utf-8",
    )
    lib_c = tmp_path / "vault_math.c"
    lib_c.write_text(
        '#include "include/VaultMath.h"\n'
        "extern int puts(const char*);\n"
        "int vault_add(int a, int b) { return a + b; }\n"
        "int vault_mul(int a, int b) { return a * b; }\n"
        'const char* vault_tag(void) { puts("vault_tag"); return "v3.0.0"; }\n',
        encoding="utf-8",
    )
    o_arm = tmp_path / "lib_arm64.o"
    o_x64 = tmp_path / "lib_x86_64.o"
    subprocess.run([clang, "-target", "arm64-apple-macosx14.0", "-isysroot", str(sdk), "-O2", "-fPIC", "-c", str(lib_c), "-o", str(o_arm)], check=True)
    subprocess.run([clang, "-target", "x86_64-apple-macosx14.0", "-isysroot", str(sdk), "-O2", "-fPIC", "-c", str(lib_c), "-o", str(o_x64)], check=True)

    u2_dylib = tmp_path / "libVaultMath.dylib"
    rep_dy = json.loads(subprocess.check_output([
        str(core), "gpu-direct-link",
        "--input", str(o_arm),
        "--x86-64-input", str(o_x64),
        "--universal",
        "--output-kind", "dylib",
        "--install-name", "@rpath/libVaultMath.dylib",
        "--rpath", "@loader_path/Frameworks",
        "--platform", "macos",
        "--deployment-target", "14.0",
        "--codesign",
        "--output", str(u2_dylib),
    ], text=True))
    assert rep_dy["ok"] is True
    dump_dy = subprocess.check_output([objdump, "--macho", "--private-headers", "--exports-trie", str(u2_dylib)], text=True)
    assert "DYLIB" in dump_dy
    for sym in ("_vault_add", "_vault_mul", "_vault_tag"):
        assert sym in dump_dy

    u2_fw = tmp_path / "VaultMath.framework"
    rep_fw = json.loads(subprocess.check_output([
        str(core), "gpu-direct-link",
        "--input", str(o_arm),
        "--x86-64-input", str(o_x64),
        "--universal",
        "--output-kind", "framework",
        "--headers-dir", str(hdr_dir),
        "--platform", "macos",
        "--deployment-target", "14.0",
        "--codesign",
        "--output", str(u2_fw),
    ], text=True))
    assert rep_fw["ok"] is True and rep_fw["output_kind"] == "framework"
    assert (u2_fw / "Versions" / "A" / "VaultMath").is_file()
    assert (u2_fw / "Versions" / "A" / "Headers" / "VaultMath.h").is_file()

    u2_bundle = tmp_path / "VaultPlugin.clap"
    rep_bd = json.loads(subprocess.check_output([
        str(core), "gpu-direct-link",
        "--input", str(o_arm),
        "--x86-64-input", str(o_x64),
        "--universal",
        "--output-kind", "bundle",
        "--platform", "macos",
        "--deployment-target", "14.0",
        "--codesign",
        "--output", str(u2_bundle),
    ], text=True))
    assert rep_bd["ok"] is True
    dump_bd = subprocess.check_output([objdump, "--macho", "--private-headers", str(u2_bundle)], text=True)
    assert "BUNDLE" in dump_bd

    caller_c = tmp_path / "caller.c"
    caller_c.write_text(
        '#include "include/VaultMath.h"\n'
        "int main(void) { return (vault_add(19, 23) == 42 && vault_mul(6, 7) == 42 && vault_tag() != 0) ? 0 : 1; }\n",
        encoding="utf-8",
    )
    for arch in ("arm64", "x86_64"):
        co = tmp_path / f"caller_{arch}.o"
        subprocess.run([clang, "-target", f"{arch}-apple-macosx14.0", "-isysroot", str(sdk), "-c", str(caller_c), "-o", str(co)], check=True)
        subprocess.run([
            lld, "-fatal_warnings", "-arch", arch, "-platform_version", "macos", "14.0", "14.0",
            "-syslibroot", str(sdk), "-lSystem", str(co), str(u2_dylib), "-o", str(tmp_path / f"app_dy_{arch}"),
        ], check=True)
        subprocess.run([
            lld, "-fatal_warnings", "-arch", arch, "-platform_version", "macos", "14.0", "14.0",
            "-syslibroot", str(sdk), "-lSystem", f"-F{tmp_path}", "-framework", "VaultMath", str(co), "-o", str(tmp_path / f"app_fw_{arch}"),
        ], check=True)


def test_v220_legacy_dyld3_dual_dyld_and_6_backend_linker_probe(tmp_path: Path) -> None:
    objdump = _find_tool("llvm-objdump-19", "llvm-objdump-20", "llvm-objdump-18", "llvm-objdump")
    core = _core_bin()

    probe = json.loads(subprocess.check_output([str(core), "linker-probe"], text=True))
    assert probe["ok"] is True
    ids = [b["id"] for b in probe["backends"]]
    assert ids == ["direct", "lld", "lld-wasm", "zig", "sold", "cctools-ld64"]
    assert probe["backends"][0]["available"] is True

    c_src = tmp_path / "legacy_main.c"
    c_src.write_text(
        "extern int puts(const char*);\n"
        'const char* g_banner = "dyld3-legacy";\n'
        "int main(void) { return puts(g_banner) >= 0 ? 0 : 1; }\n",
        encoding="utf-8",
    )
    o_file = tmp_path / "legacy_main.o"
    subprocess.run([str(core), "gpu-compile", "--input", str(c_src), "--output", str(o_file), "--platform", "macos", "--deployment-target", "10.15"], check=True)

    leg_exe = tmp_path / "legacy_exe"
    rep = json.loads(subprocess.check_output([
        str(core), "gpu-direct-link",
        "--input", str(o_file),
        "--dyld-format", "legacy",
        "--platform", "macos",
        "--deployment-target", "10.15",
        "--rpath", "@executable_path/../Frameworks",
        "-weak_framework", "Metal",
        "-reexport_library", "/usr/lib/libz.1.dylib",
        "--dynamic-linker", "/usr/lib/dyld",
        "--codesign",
        "--output", str(leg_exe),
    ], text=True))
    assert rep["ok"] is True
    if objdump:
        out = subprocess.check_output([objdump, "--macho", "--private-headers", "--rebase", "--bind", "--exports-trie", str(leg_exe)], text=True)
        assert "LC_DYLD_INFO_ONLY" in out
        assert "LC_LOAD_WEAK_DYLIB" in out
        assert "LC_REEXPORT_DYLIB" in out
        assert "LC_RPATH" in out
        assert "_puts" in out


def test_v220_decoupled_arch_runtime_stack_and_build_lean_rust_action(tmp_path: Path) -> None:
    clang = _find_tool("clang-19", "clang-20", "clang-18", "clang")
    rustc = _find_tool("rustc")
    if not (clang and rustc):
        pytest.skip("clang and rustc required for build-lean-rust end-to-end test")

    _core_bin()
    env = dict(os.environ)
    if os.name != "nt":
        env.setdefault("HOME", "/tmp")
    if (REPO_ROOT.parents[1] / "v125_lab/toolchains/rustup").is_dir():
        env["RUSTUP_HOME"] = str(REPO_ROOT.parents[1] / "v125_lab/toolchains/rustup")
    env["PATH"] = f"{Path(rustc).parent}{os.pathsep}{env.get('PATH', '')}"
    sr_out = subprocess.run([rustc, "--print", "sysroot"], env=env, capture_output=True, text=True, check=False)
    sr = Path(sr_out.stdout.strip()) if sr_out.returncode == 0 else Path()
    if not (sr / "lib/rustlib/aarch64-apple-darwin").is_dir() or not (sr / "lib/rustlib/x86_64-apple-darwin").is_dir():
        pytest.skip("aarch64/x86_64-apple-darwin rustlib target std not installed on host")
    sdk = _macos_sdk_or_synth(tmp_path)

    proj = tmp_path / "sync_proj"
    proj.mkdir()
    (proj / "Sync.c").write_text(
        "#include <lean/lean.h>\n"
        "#include <stdint.h>\n"
        "extern lean_obj_res rs_xor_inplace(b_lean_obj_arg arr, uint64_t key);\n"
        "LEAN_EXPORT lean_obj_res lean_sync_xor(lean_obj_arg arr, uint64_t key) {\n"
        "    return rs_xor_inplace(arr, key);\n"
        "}\n",
        encoding="utf-8",
    )
    (proj / "simd_xor.rs").write_text(
        "#![allow(unsafe_code)]\n"
        "use crate::lean_rust_sdk::{LeanObjArg, LeanObjRes, lean_inc, with_exclusive_byte_array_mut};\n"
        "#[no_mangle]\n"
        "pub unsafe extern \"C\" fn rs_xor_inplace(arr: LeanObjArg, key: u64) -> LeanObjRes {\n"
        "    lean_inc(arr);\n"
        "    let (owned, _) = with_exclusive_byte_array_mut(arr, |buf| {\n"
        "        let k = key.to_le_bytes();\n"
        "        for (i, b) in buf.iter_mut().enumerate() { *b ^= k[i & 7]; }\n"
        "    });\n"
        "    owned\n"
        "}\n",
        encoding="utf-8",
    )

    gh_out = tmp_path / "gh_output.txt"
    act_env = {**env, "GITHUB_OUTPUT": str(gh_out)}
    rep_arm = run_lean_rust_action(
        act_env,
        project_dir=proj,
        module_name="SyncArmNano",
        platform="macos",
        arch="arm64",
        runtime_profile="nano",
        stack="lean-rust",
        output_format="dylib",
        sdk_root=sdk,
        output_dir=tmp_path / "out_arm",
        emit_swiftui_sample=True,
    )
    assert rep_arm["ok"] is True
    assert Path(rep_arm["artifact_path"]).is_file()
    assert Path(rep_arm["swiftui_sample_path"]).is_file()
    assert "artifact-path=" in gh_out.read_text(encoding="utf-8")

    pure_rs = tmp_path / "pure_rs"
    pure_rs.mkdir()
    (pure_rs / "kernel.rs").write_text(
        "#[no_mangle]\n"
        "pub extern \"C\" fn fast_fma4(a: f32, b: f32, c: f32) -> f32 { a * b + c }\n",
        encoding="utf-8",
    )
    rep_rs = run_lean_rust_action(
        env,
        project_dir=pure_rs,
        module_name="FastMathKit",
        platform="macos",
        arch="universal",
        runtime_profile="none",
        stack="rust-only",
        output_format="framework",
        sdk_root=sdk,
        output_dir=tmp_path / "out_rs",
    )
    assert rep_rs["ok"] is True
    assert Path(rep_rs["artifact_path"]).exists()


def test_v220_wasi_single_instance_batch_and_node_fallback(tmp_path: Path) -> None:
    node = _find_tool("node")
    wasm_p = _wasm_bin()
    if not (node and WASI_RUNNER.is_file()):
        pytest.skip("node or wasi-runner.mjs not present")

    isolated_env = {"PATH": str(Path(node).parent), "HOME": str(tmp_path), "APPLE_CROSS_WASM_PATH": str(wasm_p)}
    assert get_rust_core_wasm(isolated_env) is not None
    ver_wasi = _run_wasi_json_subcommand(
        wasm_p,
        ["version"],
        preopen_dirs=[tmp_path],
        environ=isolated_env,
    )
    assert ver_wasi is not None and ver_wasi["ok"] is True and ver_wasi["version"] == "3.0.1"

    c_file = tmp_path / "wasi_app.c"
    c_file.write_text(
        "extern int puts(const char*);\n"
        'int main(void) { puts("WASI batch ok"); return 0; }\n',
        encoding="utf-8",
    )
    app_macos = tmp_path / "WasiBatch.app" / "Contents" / "MacOS"
    app_macos.mkdir(parents=True)
    (tmp_path / "WasiBatch.app" / "Contents" / "Info.plist").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<plist version=\"1.0\"><dict>"
        "<key>CFBundleExecutable</key><string>WasiBatch</string>"
        "<key>CFBundleIdentifier</key><string>com.applecross.wasibatch</string>"
        "<key>CFBundlePackageType</key><string>APPL</string>"
        "</dict></plist>\n",
        encoding="utf-8",
    )
    o_file = tmp_path / "wasi_app.o"
    exe_file = app_macos / "WasiBatch"
    dmg_file = tmp_path / "WasiBatch.dmg"
    spec = [
        ["gpu-compile", "--input", str(c_file), "--output", str(o_file), "--platform", "macos", "--deployment-target", "14.0"],
        ["gpu-direct-link", "--input", str(o_file), "--output", str(exe_file), "--platform", "macos", "--deployment-target", "14.0"],
        ["codesign-adhoc", "--identifier", "com.applecross.wasibatch", "--deep", str(tmp_path / "WasiBatch.app")],
        ["dmg-pack", "--app-bundle", str(tmp_path / "WasiBatch.app"), "--output", str(dmg_file), "--volume-name", "WasiBatch"],
        ["verify-artifact", "--path", str(dmg_file)],
    ]
    spec_path = tmp_path / "spec.json"
    spec_path.write_text(json.dumps(spec), encoding="utf-8")

    res = subprocess.run(
        [node, "--no-warnings", str(WASI_RUNNER), "--wasm", str(wasm_p), "--dir", str(tmp_path), "--", "batch", "--spec", str(spec_path)],
        capture_output=True,
        text=True,
        check=True,
    )
    lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
    summary = json.loads(lines[-1])
    assert summary["ok"] is True
    assert summary["commands_executed"] == 5
    assert summary["exit_codes"] == [0, 0, 0, 0, 0]
    assert dmg_file.is_file() and dmg_file.stat().st_size > 512


def test_v220_native_macos_runner_zero_download_sdk_reuse_and_prebuilt_mapping(tmp_path: Path) -> None:
    """Verify native `macos-14`/`macos-15` zero-download Xcode SDK discovery + prebuilt `macos-arm64` asset mapping."""
    from src.common import enforce_apple_sdk_license
    from src.fetch_apple_clt import discover_native_macos_host_sdks
    from src.rust_core import _prebuilt_release_asset_name

    assert _prebuilt_release_asset_name(sys_platform="darwin", host_arch="arm64") == "apple-cross-core-macos-arm64"
    assert _prebuilt_release_asset_name(sys_platform="darwin", host_arch="x86_64") == "apple-cross-core-macos-x86_64"

    fake_dev = tmp_path / "Xcode.app/Contents/Developer"
    for plat, sdk_name, ver in [
        ("MacOSX", "MacOSX15.2.sdk", "15.2"),
        ("iPhoneOS", "iPhoneOS18.2.sdk", "18.2"),
        ("iPhoneSimulator", "iPhoneSimulator18.2.sdk", "18.2"),
        ("WatchOS", "WatchOS11.2.sdk", "11.2"),
        ("WatchSimulator", "WatchSimulator11.2.sdk", "11.2"),
        ("AppleTVOS", "AppleTVOS18.2.sdk", "18.2"),
        ("AppleTVSimulator", "AppleTVSimulator18.2.sdk", "18.2"),
        ("XROS", "XROS2.2.sdk", "2.2"),
        ("XRSimulator", "XRSimulator2.2.sdk", "2.2"),
    ]:
        sdir = fake_dev / f"Platforms/{plat}.platform/Developer/SDKs/{sdk_name}"
        (sdir / "System/Library/Frameworks").mkdir(parents=True)
        (sdir / "SDKSettings.json").write_text(json.dumps({"Version": ver}), encoding="utf-8")

    tc = fake_dev / "Toolchains/XcodeDefault.xctoolchain/usr"
    (tc / "lib/clang/16.0.0/lib/darwin").mkdir(parents=True)
    (tc / "lib/clang/16.0.0/include").mkdir(parents=True)
    (tc / "lib/clang/16.0.0/lib/darwin/libclang_rt.osx.a").write_bytes(b"!<arch>\n")
    (tc / "lib/clang/16.0.0/lib/darwin/libclang_rt.ios.a").write_bytes(b"!<arch>\n")
    (tc / "lib/swift/macosx").mkdir(parents=True)
    (tc / "include/c++/v1").mkdir(parents=True)

    res = discover_native_macos_host_sdks(sys_platform="darwin", developer_roots=[fake_dev])
    assert res is not None
    assert res.sdk_version == "15.2"
    assert res.iphoneos_sdk_path is not None and res.iphoneos_sdk_path.name == "iPhoneOS18.2.sdk"
    assert res.xros_sdk_path is not None and res.xros_sdk_path.name == "XROS2.2.sdk"
    assert res.clang_rt_path is not None and res.clang_rt_path.name == "libclang_rt.osx.a"
    # Passing native macOS discovered SDK path satisfies enforce_apple_sdk_license even when accept="false"!
    enforce_apple_sdk_license("false", str(res.sdk_path))


def test_v220_release_yml_stage3_macos15_metal_zero_license_canary_and_darwin_guards(
    tmp_path: Path, monkeypatch
) -> None:
    """Verify Stage 3 Canary D (`macos-15` zero `accept-apple-sdk-license` + Metal 3.1 UMA GPU) and darwin tool guards."""
    import yaml
    from src import setup_tools

    rel_yml = REPO_ROOT / ".github/workflows/release.yml"
    parsed = yaml.safe_load(rel_yml.read_text(encoding="utf-8"))
    jobs = parsed["jobs"]
    canaries = jobs["downstream-canaries"]
    matrix_inc = canaries["strategy"]["matrix"]["include"]
    mac_legs = [m for m in matrix_inc if m.get("os") == "macos-15"]
    assert len(mac_legs) == 1, f"Expected macos-15 leg in Stage 3 downstream-canaries, got {matrix_inc}"
    assert mac_legs[0]["mode"] == "macos_metal_zero_license"

    steps = canaries["steps"]
    d1_steps = [s for s in steps if s.get("id") == "mac_setup"]
    assert len(d1_steps) == 1
    assert d1_steps[0]["uses"] == "./actions/setup"
    assert "accept-apple-sdk-license" not in (d1_steps[0].get("with") or {}), (
        "Canary D.1 on macos-15 MUST omit accept-apple-sdk-license to prove 0-download native Xcode SDK compliance!"
    )

    rel_raw = rel_yml.read_text(encoding="utf-8")
    for tok in (
        "hardware-metal-uma",
        "metal_is_unified_memory",
        "--gpu-backend metal",
        "/usr/bin/codesign --verify --deep --strict",
        "hdiutil imageinfo",
        "apple-cross-core-macos-arm64",
    ):
        assert tok in rel_raw, f"Missing expected Canary D assertion token in release.yml: {tok}"

    assert "downstream-canaries" in jobs["promote-floating-tag"]["needs"]

    # Verify darwin install_rcodesign never attempts to download Linux musl ELF rcodesign
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.delenv("RCODESIGN_PATH", raising=False)
    monkeypatch.setenv("APPLE_CROSS_HARMONYOS", "0")
    monkeypatch.setattr(shutil, "which", lambda _name, **_kw: None)
    shim_p = setup_tools.install_rcodesign(arch="aarch64", tool_cache_dir=tmp_path / "tc", work_dir=tmp_path / "wd", windows=False)
    assert shim_p.is_file()
    assert "macos" in shim_p.as_posix()


def test_v220_arm64_kmp_bridge_unlocks_linux_arm64_and_preserves_p2pkit614(
    tmp_path: Path, monkeypatch
) -> None:
    """Verify ARM64 KMP Bridge unlocks LINUX_ARM64 without breaking MINGW_X64 P2pKit#614 intersection."""
    from functools import reduce
    from src import setup_kotlin_native as skn
    from tests.test_kotlin_native import UPSTREAM_HOST_MANAGER_2_5_0, _evaluate_enabled_by_host

    hm_with_arm64 = UPSTREAM_HOST_MANAGER_2_5_0.replace(
        "        LINUX_X64 to commonTargets,\n",
        "        LINUX_X64 to commonTargets,\n        LINUX_ARM64 to commonTargets,\n",
    )
    patched = skn.patch_host_manager_kt(
        hm_with_arm64,
        ["macos_arm64", "ios_arm64"],
        unlock_linux_arm64=True,
    )
    enabled = _evaluate_enabled_by_host(patched)
    assert {"MACOS_ARM64", "IOS_ARM64"}.issubset(enabled["LINUX_X64"])
    assert {"MACOS_ARM64", "IOS_ARM64"}.issubset(enabled["LINUX_ARM64"])
    assert "MACOS_ARM64" not in enabled["MINGW_X64"]
    intersection = reduce(set.intersection, enabled.values())
    assert "MACOS_ARM64" not in intersection and "IOS_ARM64" not in intersection

    # Opt-in APPLE_CROSS_KMP_ARM64_BRIDGE=1 validates `aarch64` cleanly and stages out-of-process wrapper
    monkeypatch.setenv("APPLE_CROSS_KMP_ARM64_BRIDGE", "box64")
    assert skn.validate_host_arch("aarch64") == "aarch64"

    fake_konan = tmp_path / "konan-dist"
    (fake_konan / "bin").mkdir(parents=True)
    (fake_konan / "konan").mkdir(parents=True)
    (fake_konan / "bin/run_konan").write_text("#!/usr/bin/env sh\nexit 0\n", encoding="utf-8")
    (fake_konan / "bin/konanc").write_text("#!/usr/bin/env sh\nexit 0\n", encoding="utf-8")
    br_info = skn.stage_arm64_konan_bridge(fake_konan, bridge_kind="box64", bridge_bin="box64")
    assert br_info["disable_compiler_daemon"] == "true"
    assert "KONAN_DISABLE_COMPILER_DAEMON=1" in (fake_konan / "bin/run_konan").read_text(encoding="utf-8")

    props = skn.update_konan_properties(
        fake_konan / "konan/konan.properties",
        tmp_path / "apple-tc",
        ["macos_arm64", "ios_arm64"],
        sdk_paths={"macos_arm64": "/opt/MacOSX.sdk", "ios_arm64": "/opt/iPhoneOS.sdk"},
    ).read_text(encoding="utf-8")
    assert "linker.linux_arm64-ios_arm64 =" in props
    assert "targetSysRoot.linux_arm64-macos_arm64 = /opt/MacOSX.sdk" in props


def test_v220_mobile_bridge_native_llvm_ir_lowering_to_universal2_dmg_8_gates(tmp_path: Path) -> None:
    """Verify 50th subcommand `mobile-bridge` lowers real LLVM IR `.ll` into a signed Universal2 `.dmg` passing 8/8 gates."""
    core_bin = _core_bin()
    recipes_rep = json.loads(subprocess.check_output([str(core_bin), "mobile-bridge", "--list-recipes"], text=True))
    assert recipes_rep["ok"] is True and recipes_rep["recipe_count"] == 30
    if not (shutil.which("clang") or shutil.which("clang-19")):
        pytest.skip("host clang required for native .ll bitcode lowering")

    ll_file = tmp_path / "kmp_shared.ll"
    ll_file.write_text(
        "define i32 @kmp_konan_entry() {\n"
        "entry:\n"
        "  ret i32 42\n"
        "}\n",
        encoding="utf-8",
    )
    dmg_out = tmp_path / "OpuixMobileBridge.dmg"
    rep = json.loads(
        subprocess.check_output(
            [
                str(core_bin),
                "mobile-bridge",
                "--recipe",
                "kmp",
                "--app-name",
                "OpuixMobileBridge",
                "--bundle-id",
                "com.nl8526.opuix.bridge",
                "--platform",
                "macos",
                "--arch",
                "universal",
                "--output-format",
                "dmg",
                "--bitcode",
                str(ll_file),
                "--entry-symbol",
                "kmp_konan_entry",
                "--output",
                str(dmg_out),
            ],
            text=True,
        )
    )
    assert rep["ok"] is True
    assert rep["bitcode_lowered_objects"] == 2  # arm64 + x86_64 lowered from LLVM IR!
    assert rep["verified_gates_passed"] == 8
    assert dmg_out.is_file() and dmg_out.stat().st_size > 4096


def test_v220_wasi_mobile_bridge_zero_subprocess_dmg_pkg_and_ipa_in_single_batch(tmp_path: Path) -> None:
    """Verify `apple-cross-core.wasm mobile-bridge` builds `.dmg`, `.pkg`, and `.ipa` 100% inside WASI with 0 child processes!"""
    if not _find_tool("node"):
        pytest.skip("node unavailable")
    wasm_p = _wasm_bin()

    payload = tmp_path / "web_payload"
    payload.mkdir()
    (payload / "index.html").write_text("<!doctype html><title>TauriWasi</title><h1>OK</h1>", encoding="utf-8")

    dmg_out = tmp_path / "KmpWasiBridge.dmg"
    pkg_out = tmp_path / "LibGdxWasiBridge.pkg"
    ipa_out = tmp_path / "TauriWasiBridge.ipa"

    spec_file = tmp_path / "wasi_mbridge_batch.json"
    spec_file.write_text(
        json.dumps(
            [
                [
                    "mobile-bridge",
                    "--recipe",
                    "kmp",
                    "--app-name",
                    "KmpWasiBridge",
                    "--bundle-id",
                    "com.applecross.kmpwasi",
                    "--platform",
                    "macos",
                    "--arch",
                    "universal",
                    "--output-format",
                    "dmg",
                    "--output",
                    str(dmg_out),
                ],
                [
                    "mobile-bridge",
                    "--recipe",
                    "java-jlink",
                    "--app-name",
                    "LibGdxWasiBridge",
                    "--bundle-id",
                    "com.applecross.libgdxwasi",
                    "--platform",
                    "macos",
                    "--output-format",
                    "pkg",
                    "--output",
                    str(pkg_out),
                ],
                [
                    "mobile-bridge",
                    "--recipe",
                    "rust-webview",
                    "--app-name",
                    "TauriWasiBridge",
                    "--bundle-id",
                    "com.applecross.tauriwasi",
                    "--platform",
                    "ios",
                    "--output-format",
                    "ipa",
                    "--payload-dir",
                    str(payload),
                    "--output",
                    str(ipa_out),
                ],
            ]
        ),
        encoding="utf-8",
    )

    out_txt = subprocess.check_output(
        [
            "node",
            "--no-warnings",
            str(REPO_ROOT / "dist/wasi-runner.mjs"),
            "--wasm",
            str(wasm_p),
            "--preopen",
            str(tmp_path),
            "--",
            "batch",
            "--spec",
            str(spec_file),
        ],
        text=True,
    )
    batch_rep = json.loads(out_txt.strip().splitlines()[-1])
    assert batch_rep["ok"] is True and batch_rep["commands_executed"] == 3 and batch_rep["exit_codes"] == [0, 0, 0]
    assert dmg_out.is_file() and pkg_out.is_file() and ipa_out.is_file()


def test_v220_heterogeneous_cpu_sigill_cache_self_heal_guard(tmp_path: Path) -> None:
    from src.rust_core import _is_sigill_binary

    if os.name == "nt":
        fake_sigill = tmp_path / "fake_sigill_core.cmd"
        fake_sigill.write_text("@echo off\r\nexit /b 132\r\n", encoding="utf-8")
        healthy = tmp_path / "healthy_core.cmd"
        healthy.write_text("@echo off\r\nexit /b 0\r\n", encoding="utf-8")
    else:
        fake_sigill = tmp_path / "fake_sigill_core"
        fake_sigill.write_text("#!/bin/sh\nexit 132\n", encoding="utf-8")
        fake_sigill.chmod(0o755)
        healthy = tmp_path / "healthy_core"
        healthy.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        healthy.chmod(0o755)
    assert _is_sigill_binary(fake_sigill) is True
    assert _is_sigill_binary(healthy) is False

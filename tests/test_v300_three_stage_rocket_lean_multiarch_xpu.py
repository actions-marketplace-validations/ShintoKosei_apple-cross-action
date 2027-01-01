# SPDX-License-Identifier: Apache-2.0
"""End-to-end regression suite for `apple-cross-action` `v3.0.0` formal ISA, multi-arch ELF64, and XPU lexer:
- Stage 1: Lean 4 `bv_decide` formal verification (`formal/VerifiedBackend.lean`, `formal-verify`),
  `Windows ARM64` + `Android x86_64` + `LoongArch64` + `RISC-V 64` host binary routing, and
  low-carbon idle-device distributed compilation mesh (`worker-node`).
- Stage 2: Native 68-opcode `LoongArch64` (`EM_LOONGARCH=258`) & `RISC-V 64` (`EM_RISCV=243`)
  machine-code backends + `ELF64` `.o` serializer (`ld.lld` link & `llvm-objdump` zero-`<unknown>` verification).
- Stage 3: `xpu-cc` (`NPU-cc` ONNX IR v8/Opset 18 neural tensor graph executed via `onnxruntime`,
  Qualcomm Hexagon NPU V73 1024-bit `HVX` `vlut32` C kernel compilation, Cloud TPU JAX `Pallas`
  `(8, 128)` `VMEM`/`MXU` kernel AST, and `gpu-compile --gpu-backend xpu`).
"""

from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from src.common import get_host_arch
from src.rust_core import _prebuilt_release_asset_name, get_rust_core_binary, get_rust_core_wasm

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_rocket_stage1_lean4_formal_verify_host_matrix_and_green_worker_mesh() -> None:
    core = get_rust_core_binary()
    if core is None or not core.is_file():
        pytest.skip("apple-cross-core disabled or unavailable")

    # 1) Lean 4 `bv_decide` formal specification & 725,525+ exhaustive proof cases
    lean_spec = REPO_ROOT / "formal/VerifiedBackend.lean"
    assert lean_spec.is_file()
    fv = json.loads(
        subprocess.check_output(
            [str(core), "formal-verify", "--lean-spec", str(lean_spec)],
            text=True,
        )
    )
    assert fv["ok"] is True
    assert fv["lean_spec_present"] is True
    assert fv["lean_zero_sorry_verified"] is True
    assert fv["total_exhaustive_cases_checked"] >= 725_000
    assert all(t["passed"] is True for t in fv["theorems"])

    # 2) Host asset resolution across Windows ARM64, Android x86_64/ARM64, LoongArch64, and RISC-V 64
    assert (
        _prebuilt_release_asset_name(sys_platform="win32", host_arch="arm64", environ={})
        == "apple-cross-core-windows-arm64.exe"
    )
    assert (
        _prebuilt_release_asset_name(
            sys_platform="linux", host_arch="x86_64", environ={"ANDROID_ROOT": "/system"}
        )
        == "apple-cross-core-android-x86_64"
    )
    assert (
        _prebuilt_release_asset_name(
            sys_platform="linux", host_arch="aarch64", environ={"TERMUX_VERSION": "0.119"}
        )
        == "apple-cross-core-android-arm64"
    )
    assert (
        _prebuilt_release_asset_name(sys_platform="linux", host_arch="loongarch64", environ={})
        == "apple-cross-core-linux-loongarch64"
    )
    assert (
        _prebuilt_release_asset_name(sys_platform="linux", host_arch="riscv64", environ={})
        == "apple-cross-core-linux-riscv64"
    )
    assert get_host_arch() in ("x86_64", "aarch64", "loongarch64", "riscv64", "armv7")

    node = shutil.which("node")
    if node:
        js_out = subprocess.check_output(
            [
                node,
                "--input-type=module",
                "-e",
                (
                    "import { resolvePrebuiltCoreAssetName } from './dist/runner.mjs';"
                    "console.log(JSON.stringify(["
                    "resolvePrebuiltCoreAssetName('win32', 'arm64', {}),"
                    "resolvePrebuiltCoreAssetName('linux', 'x64', { ANDROID_ROOT: '/system' }),"
                    "resolvePrebuiltCoreAssetName('linux', 'loong64', {}),"
                    "resolvePrebuiltCoreAssetName('linux', 'riscv64', {})"
                    "]));"
                ),
            ],
            cwd=str(REPO_ROOT),
            text=True,
        )
        assert json.loads(js_out) == [
            "apple-cross-core-windows-arm64.exe",
            "apple-cross-core-android-x86_64",
            "apple-cross-core-linux-loongarch64",
            "apple-cross-core-linux-riscv64",
        ]

    # 3) Live TCP loopback 4-ISA (`arm64`, `x86_64`, `loongarch64`, `riscv64`) low-carbon worker mesh
    wm = json.loads(subprocess.check_output([str(core), "worker-node", "--self-test"], text=True))
    assert wm["ok"] is True
    assert [d["arch"] for d in wm["dispatched_targets"]] == [
        "arm64",
        "x86_64",
        "loongarch64",
        "riscv64",
    ]
    assert wm["total_operational_co2e_saved_mg"] > 0.0


def test_rocket_stage2_native_loongarch64_and_riscv64_elf64_lld_and_objdump(tmp_path: Path) -> None:
    core = get_rust_core_binary()
    if core is None or not core.is_file():
        pytest.skip("apple-cross-core disabled or unavailable")

    c_src = tmp_path / "multiarch_math.c"
    c_src.write_text(
        'static const char *TAG = "STAGE2_ELF64_OK";\n'
        "long rocket_math(long n, double factor) {\n"
        "    long acc = 3;\n"
        "    for (long i = 0; i < n; i = i + 1) { acc = acc + (i * 2); }\n"
        "    double prod = ((double)acc) * factor + 1.25;\n"
        "    return ((long)prod) + (long)TAG[0];\n"
        "}\n"
        "long _start(void) { return rocket_math(6, 1.5); }\n",
        encoding="utf-8",
    )

    lld = shutil.which("ld.lld-19") or shutil.which("ld.lld")
    objdump = shutil.which("llvm-objdump-19") or shutil.which("llvm-objdump")

    for arch, expected_em in (("loongarch64", 258), ("riscv64", 243)):
        obj_p = tmp_path / f"math_{arch}.o"
        rep = json.loads(
            subprocess.check_output(
                [
                    str(core),
                    "gpu-compile",
                    "--arch",
                    arch,
                    "--input",
                    str(c_src),
                    "--output",
                    str(obj_p),
                ],
                text=True,
            )
        )
        assert rep["ok"] is True
        assert rep["platform_id"] == expected_em
        raw = obj_p.read_bytes()
        assert raw[:4] == b"\x7fELF"

        if lld and objdump:
            ver_txt = subprocess.run([objdump, "--version"], capture_output=True, text=True, check=False).stdout.lower()
            want_tgt = "loongarch64" if arch == "loongarch64" else "riscv64"
            if want_tgt in ver_txt:
                exe_p = tmp_path / f"math_{arch}.elf"
                link_res = subprocess.run([lld, "-e", "_start", str(obj_p), "-o", str(exe_p)], capture_output=True, text=True, check=False)
                if link_res.returncode == 0 and exe_p.is_file():
                    extra_flags = ["--mattr=+m,+a,+f,+d"] if arch == "riscv64" else []
                    dis = subprocess.check_output([objdump, *extra_flags, "-d", str(exe_p)], text=True)
                    assert "<unknown>" not in dis
                    assert "<rocket_math>:" in dis and "<_start>:" in dis


def test_rocket_stage3_xpu_cc_onnxruntime_hexagon_hvx_and_gpu_compile_xpu(tmp_path: Path) -> None:
    core = get_rust_core_binary()
    if core is None or not core.is_file():
        pytest.skip("apple-cross-core disabled or unavailable")

    onnx_p = tmp_path / "npu_dfa_16.onnx"
    hvx_p = tmp_path / "npu_hvx.c"
    pallas_p = tmp_path / "tpu_pallas.py"

    rep = json.loads(
        subprocess.check_output(
            [
                str(core),
                "xpu-cc",
                "--emit-onnx",
                str(onnx_p),
                "--emit-hvx",
                str(hvx_p),
                "--emit-pallas",
                str(pallas_p),
                "--tile-len",
                "16",
                "--corpus-bytes",
                "65536",
            ],
            text=True,
        )
    )
    assert rep["ok"] is True
    assert rep["bit_exact_match"] is True
    assert onnx_p.is_file() and onnx_p.stat().st_size > 80_000
    ast.parse(pallas_p.read_text(encoding="utf-8"))

    # End-to-end C99 -> Mach-O compilation using `--gpu-backend xpu` (`NPU-cc`/`TPU-cc` tensorized frontend)!
    c_in = tmp_path / "xpu_tu.c"
    c_in.write_text(
        '/* { fake comment brace } */\nconst char *MSG = "str { fake }";\nint xpu_entry(int x) { return x + 42; }\n',
        encoding="utf-8",
    )
    o_out = tmp_path / "xpu_tu.o"
    crep = json.loads(
        subprocess.check_output(
            [
                str(core),
                "gpu-compile",
                "--gpu-backend",
                "xpu",
                "--input",
                str(c_in),
                "--output",
                str(o_out),
            ],
            text=True,
        )
    )
    assert crep["ok"] is True and crep["backend_used"] == "xpu-tensor-int8-gemm"

    # Live ONNX Runtime NPU graph execution verification when `onnxruntime` is available
    try:
        import numpy as np
        import onnxruntime as ort
    except ImportError:
        ort = None  # type: ignore[assignment]

    if ort is not None:
        sess = ort.InferenceSession(str(onnx_p), providers=["CPUExecutionProvider"])
        sample = (
            b'/* block { comment } **/\nconst char *q = "esc \\" { str }";\nint f(void) { char c = \'{\'; return 0; }\n'
            * 16
        )
        pad = (-len(sample)) % 16
        padded = sample + (b" " * pad)
        tiles = np.frombuffer(padded, dtype=np.uint8).astype(np.int64).reshape(-1, 16)
        mats, _braces = sess.run(None, {"src_bytes": tiles})
        assert mats.shape == (tiles.shape[0], 9, 9)
        vec = np.zeros((9,), dtype=np.float32)
        vec[0] = 1.0
        for ti in range(tiles.shape[0]):
            vec = vec @ mats[ti]
        assert int(np.argmax(vec)) == 0

    # Live Qualcomm Hexagon NPU V73 1024-bit HVX `vlut32` machine-code compilation when Clang Hexagon target is registered
    clang = shutil.which("clang-19") or shutil.which("clang")
    objdump = shutil.which("llvm-objdump-19") or shutil.which("llvm-objdump")
    if clang and objdump:
        targets_txt = subprocess.run([objdump, "--version"], capture_output=True, text=True, check=False).stdout.lower()
        clang_tgts = subprocess.run([clang, "-print-targets"], capture_output=True, text=True, check=False).stdout.lower()
        if "hexagon" in targets_txt and "hexagon" in clang_tgts:
            hvx_o = tmp_path / "npu_hvx.o"
            subprocess.run(
                [
                    clang,
                    "-ffreestanding",
                    "-target",
                    "hexagon",
                    "-mv73",
                    "-mhvx",
                    "-mhvx-length=128B",
                    "-O3",
                    "-c",
                    str(hvx_p),
                    "-o",
                    str(hvx_o),
                ],
                check=True,
            )
            hvx_dis = subprocess.check_output([objdump, "-d", str(hvx_o)], text=True)
            assert "vlut32" in hvx_dis and "vrmpy" in hvx_dis


def test_rocket_wasi_zero_subprocess_formal_verify_xpu_cc_and_4isa_worker(tmp_path: Path) -> None:
    node = shutil.which("node")
    wasm_p = get_rust_core_wasm() or (REPO_ROOT / "dist-wasm/apple-cross-core.wasm")
    runner_p = REPO_ROOT / "dist/wasi-runner.mjs"
    if not (node and wasm_p.is_file() and runner_p.is_file()):
        pytest.skip("Node + apple-cross-core.wasm required")

    for subcmd in (["formal-verify"], ["xpu-cc", "--corpus-bytes", "8192"], ["worker-node"]):
        out = subprocess.check_output(
            [
                node,
                "--no-warnings",
                str(runner_p),
                "--wasm",
                str(wasm_p),
                "--dir",
                str(tmp_path),
                "--",
                *subcmd,
            ],
            text=True,
        )
        parsed = json.loads(out)
        assert parsed["ok"] is True


def test_rocket_stage2_ascend_backend_and_polyglot_action_xpu_wiring(tmp_path: Path) -> None:
    from src.polyglot_apple_builder import run_polyglot_action

    core = get_rust_core_binary()
    if core is None or not core.is_file():
        pytest.skip("apple-cross-core disabled or unavailable")

    # 1) Huawei Ascend (`--gpu-backend ascend`) probe, AscendC Da Vinci Cube kernel emission & C++17 verification
    probe = json.loads(
        subprocess.check_output([str(core), "gpu-probe", "--gpu-backend", "ascend"], text=True)
    )
    assert probe["ok"] is True
    assert probe["selected_backend"] in ("ascend-cann-aicore", "ascend-cann-cube16-sim")

    xprobe = json.loads(subprocess.check_output([str(core), "xpu-cc", "--probe"], text=True))
    assert any(a["kind"] == "npu-huawei-ascend" for a in xprobe["accelerators"])

    asc_cpp = tmp_path / "ascend_aicore_dfa.cpp"
    xrep = json.loads(
        subprocess.check_output(
            [str(core), "xpu-cc", "--emit-ascendc", str(asc_cpp), "--corpus-bytes", "32768"],
            text=True,
        )
    )
    assert xrep["ok"] is True and xrep["ascendc_kernel_bytes"] > 4000
    assert asc_cpp.is_file()
    cxx = shutil.which("clang++-19") or shutil.which("clang++") or shutil.which("g++")
    if cxx:
        probe_cpp = tmp_path / "_cxx17_probe.cpp"
        probe_o = tmp_path / "_cxx17_probe.o"
        probe_cpp.write_text("#include <cstdint>\n#include <cstring>\nuint32_t p(void){return 1;}\n", encoding="utf-8")
        probe_ok = subprocess.run([cxx, "-std=c++17", "-c", str(probe_cpp), "-o", str(probe_o)], capture_output=True, check=False).returncode == 0
        if probe_ok:
            asc_o = tmp_path / "ascend_aicore_dfa.o"
            subprocess.run(
                [cxx, "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror", "-c", str(asc_cpp), "-o", str(asc_o)],
                check=True,
            )
            assert asc_o.is_file() and asc_o.stat().st_size > 256

    # 2) End-to-end `apple-cross-action` (`run_polyglot_action`) wiring for BOTH `xpu` and `ascend` backends!
    c_mod = tmp_path / "real_cmark_node.c"
    c_mod.write_text(
        "/* Block comment { ignored } */\n"
        "int cmark_heading_weight(int lvl) { return (lvl >= 1 && lvl <= 6) ? (7 - lvl) * 10 : 0; }\n",
        encoding="utf-8",
    )
    c_main = tmp_path / "real_cmark_main.c"
    c_main.write_text(
        "extern int puts(const char *);\n"
        "extern int cmark_heading_weight(int);\n"
        "int main(void) { if (cmark_heading_weight(2) == 50) { puts(\"cmark:xpu:OK\"); return 0; } return 1; }\n",
        encoding="utf-8",
    )
    for backend, expected_prefixes in (
        ("xpu", ("xpu-tensor-int8-gemm",)),
        ("ascend", ("ascend-cann-aicore", "ascend-cann-cube16-sim")),
    ):
        env = dict(os.environ)
        env["APPLE_CROSS_CAS_DIR"] = str(tmp_path / f"cas_{backend}")
        rep = run_polyglot_action(
            env,
            lang="moonbit",
            project_dir=tmp_path,
            sources=[c_mod, c_main],
            app_name=f"Cmark_{backend}",
            bundle_id=f"org.applecross.test.{backend}",
            platform="macos",
            arch="universal",
            output_format="dmg",
            strict_real_project=True,
            gpu_backend=backend,
            output_dir=tmp_path / f"dist_{backend}",
        )
        assert rep["ok"] is True
        assert rep["gpu_backend_used"] in expected_prefixes
        assert rep["verified_gates_passed"] == 8


def test_v300_q1_q2_rust_gpu_cc_zero_o_and_release_gate_rocket_core(tmp_path: Path) -> None:
    core = get_rust_core_binary()
    if core is None or not core.is_file():
        pytest.skip("apple-cross-core disabled or unavailable")
    cg_dir = tmp_path / "rustc_codegen_gpucc"
    st_rep = json.loads(
        subprocess.check_output(
            [str(core), "rust-gpu-cc", "--self-test", "--emit-codegen-backend", str(cg_dir)],
            text=True,
        )
    )
    assert st_rep["ok"] is True
    assert st_rep["zero_o_files_written"] == 0
    assert st_rep["zero_rlib_files_written"] == 0
    assert st_rep["zero_lld_direct_linked"] is True
    assert st_rep["verified_gates_passed"] == 8
    assert st_rep["polonius"]["ok"] is True
    assert st_rep["debug_str_dedup"]["saved_bytes"] > 0
    assert (cg_dir / "Cargo.toml").is_file() and (cg_dir / "src/lib.rs").is_file()

    rg_rep = json.loads(
        subprocess.check_output(
            [str(core), "release-gate", "--repo-root", str(REPO_ROOT), "--target-tag", "v3.0.1"],
            text=True,
        )
    )
    assert rg_rep["ok"] is True and rg_rep["gates_passed"] == 6
    g5 = {g["gate_id"]: g for g in rg_rep["gates"]}[5]
    assert g5["passed"] is True
    assert "CoreVerify(formal=" in g5["summary"] and "rust_gpu_cc_zero_o_u2_dmg_8/8)=PASS" in g5["summary"]

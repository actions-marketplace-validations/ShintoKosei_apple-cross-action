# SPDX-License-Identifier: Apache-2.0
"""End-to-end regression suite for `v3.0.0` 30-Language + Wasm2C Architecture-Complete Matrix,
`--strict-real-project` anti-toy enforcement, real `MacOSX.sdk` `execv` / `dlopen` / `Accelerate` /
`libiconv` linking, `src/verify_polyglot_real_projects.py` 16-repo manifest, and WASI `batch`."""

from __future__ import annotations

import json
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

from src.polyglot_apple_builder import run_polyglot_action
from src.rust_core import get_rust_core_binary, get_rust_core_wasm
from src.verify_polyglot_real_projects import REAL_POLYGLOT_PROJECT_GATES

REPO_ROOT = Path(__file__).resolve().parents[1]


def _core_bin() -> Path:
    b = get_rust_core_binary()
    if b is None or not b.is_file():
        pytest.skip("apple-cross-core disabled or unavailable")
    return b


def test_v260_30_languages_16_polyglot_tiers_30_mobile_bridge_recipes_and_real_repo_specs() -> None:
    core = _core_bin()
    ver = json.loads(subprocess.check_output([str(core), "version"], text=True))
    assert ver["ok"] is True
    assert ver["version"] == "3.0.1"
    assert len(ver["subcommands"]) == 55
    assert "polyglot-build" in ver["subcommands"]

    poly_list = json.loads(subprocess.check_output([str(core), "polyglot-build", "--list-languages"], text=True))
    assert poly_list["ok"] is True
    assert poly_list["count"] == 17
    assert poly_list["apple_obfuscation_hardening"] is True
    assert poly_list["total_repo_languages"] == 30
    assert poly_list["wasm2c_long_tail_closure"] is True

    mb_list = json.loads(subprocess.check_output([str(core), "mobile-bridge", "--list-recipes"], text=True))
    assert mb_list["ok"] is True
    assert mb_list["recipe_count"] == 30

    assert len(REAL_POLYGLOT_PROJECT_GATES) == 17
    spec_out = json.loads(
        subprocess.check_output(
            [sys.executable, "-m", "src.verify_polyglot_real_projects", "--list-specs"],
            cwd=str(REPO_ROOT),
            text=True,
        )
    )
    assert spec_out["ok"] is True and spec_out["count"] == 17


import sys


def test_v260_strict_real_project_rejects_empty_and_builds_real_sdk_linked_launchers(tmp_path: Path) -> None:
    _core_bin()
    empty_dir = tmp_path / "empty_only"
    empty_dir.mkdir()
    with pytest.raises(RuntimeError, match="strict-real-project"):
        run_polyglot_action(
            lang="vlang",
            project_dir=empty_dir,
            strict_real_project=True,
            output_dir=tmp_path / "out_should_fail",
        )

    sdks_bench = REPO_ROOT.parent / "sdks_bench"
    sdk_arg = sdks_bench if (sdks_bench / "MacOSX.sdk").is_dir() and (shutil.which("clang") or shutil.which("clang-19")) else None

    # 1. Real javac JVM JAR + real MacOSX.sdk dlopen("libjli.dylib") -> dlsym("JLI_Launch") Universal2 launcher
    if shutil.which("javac"):
        jvm_input = tmp_path / "IndigoMain.java"
        jvm_input.write_text(
            'public class IndigoMain { public static void main(String[] a) { System.out.println("Scala/JVM OK"); } }\n',
            encoding="utf-8",
        )
    else:
        jvm_input = tmp_path / "IndigoMain.jar"
        with zipfile.ZipFile(jvm_input, "w") as zf:
            zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nMain-Class: IndigoMain\r\n\r\n")
    rep_jvm = run_polyglot_action(
        lang="scala",
        project_dir=tmp_path,
        sources=[jvm_input],
        app_name="IndigoScala",
        bundle_id="ch.epfl.scala.indigo",
        platform="macos",
        arch="universal",
        output_format="pkg",
        sdk_root=sdk_arg,
        strict_real_project=True,
        min_artifact_bytes=8192,
        output_dir=tmp_path / "out_scala",
    )
    assert rep_jvm["ok"] is True
    assert rep_jvm["strict_real_project"] is True
    if sdk_arg is not None:
        assert rep_jvm["sdk_linked"] is True

    # 2. Real BEAM .beam + C NIF .so + real MacOSX.sdk _NSGetExecutablePath/execv launcher + BeamAsm allow-jit DER entitlements
    beam_file = tmp_path / "Elixir.Livebook.App.beam"
    beam_file.write_bytes(b"FOR1\x00\x00\x00\x18BEAMAtU8\x00\x00\x00\x08Livebook")
    nif_c = tmp_path / "exla_nif.c"
    nif_c.write_text("int exla_dot(int a, int b) { return a * b + 1; }\n", encoding="utf-8")
    rep_beam = run_polyglot_action(
        lang="elixir",
        project_dir=tmp_path,
        sources=[beam_file],
        nif_sources=[nif_c],
        app_name="LivebookApp",
        bundle_id="dev.livebook.desktop",
        platform="macos",
        arch="universal",
        output_format="dmg",
        sdk_root=sdk_arg,
        strict_real_project=True,
        min_artifact_bytes=8192,
        output_dir=tmp_path / "out_beam",
    )
    assert rep_beam["ok"] is True
    assert rep_beam["hardened_jit_entitlements"] is True
    assert rep_beam["nested_nif_dylibs"] == 1
    assert rep_beam["verified_gates_passed"] == 8
    if sdk_arg is not None:
        assert rep_beam["sdk_linked"] is True
    app_exe = tmp_path / "out_beam" / "LivebookApp.app" / "Contents" / "MacOS" / "LivebookApp"
    assert b"com.apple.security.cs.allow-jit" in app_exe.read_bytes()


def test_v260_new_6_languages_vlang_dlang_php_wasm2c_pascal_scheme_all_pass_8_gates(tmp_path: Path) -> None:
    _core_bin()
    sdks_bench = REPO_ROOT.parent / "sdks_bench"
    sdk_arg = sdks_bench if (sdks_bench / "MacOSX.sdk").is_dir() else None

    # V (vlang C99)
    v_c = tmp_path / "v_2048.c"
    v_c.write_text('extern int puts(const char *s);\nint main(void) { puts("vlang:OK"); return 0; }\n', encoding="utf-8")
    r_v = run_polyglot_action(
        lang="vlang",
        project_dir=tmp_path,
        sources=[v_c],
        app_name="Vlang2048",
        platform="macos",
        arch="universal",
        output_format="dmg",
        strict_real_project=True,
        output_dir=tmp_path / "out_v",
    )
    assert r_v["ok"] is True and r_v["verified_gates_passed"] == 8

    # D (LDC2) & Crystal LLVM IR
    d_ll = tmp_path / "dplug.ll"
    d_ll.write_text("define i32 @dlang_entry() {\nentry:\n  ret i32 42\n}\n", encoding="utf-8")
    r_d = run_polyglot_action(
        lang="dlang",
        project_dir=tmp_path,
        sources=[d_ll],
        app_name="DplugSynth",
        platform="macos",
        arch="universal",
        output_format="dmg",
        strict_real_project=True,
        output_dir=tmp_path / "out_d",
    )
    assert r_d["ok"] is True and r_d["verified_gates_passed"] == 8

    # PHP (static-php-cli / PHAR)
    phar = tmp_path / "app.phar"
    phar.write_bytes(b"<?php echo 'NativePHP'; __HALT_COMPILER(); ?>")
    r_php = run_polyglot_action(
        lang="php",
        project_dir=tmp_path,
        sources=[phar],
        app_name="NativePhpApp",
        platform="macos",
        arch="universal",
        output_format="pkg",
        strict_real_project=True,
        output_dir=tmp_path / "out_php",
    )
    assert r_php["ok"] is True

    # Wasm2C Native AOT
    w2c = tmp_path / "grain_mod.c"
    w2c.write_text(
        '#include "wasm-rt.h"\nextern int puts(const char *s);\nu32 w2c_run(void) { return 42; }\nint main(void) { if (w2c_run() == 42) puts("w2c:OK"); return 0; }\n',
        encoding="utf-8",
    )
    r_w2c = run_polyglot_action(
        lang="wasm2c",
        project_dir=tmp_path,
        sources=[w2c],
        app_name="GrainWasmAot",
        platform="ios",
        arch="arm64",
        output_format="ipa",
        strict_real_project=True,
        output_dir=tmp_path / "out_w2c",
    )
    assert r_w2c["ok"] is True

    # FreePascal / Lazarus LLVM IR + Gambit Scheme C99 + Fortran Accelerate
    fpc_ll = tmp_path / "lazpaint.ll"
    fpc_ll.write_text("define i32 @fpc_entry() {\nentry:\n  ret i32 42\n}\n", encoding="utf-8")
    r_fpc = run_polyglot_action(
        lang="pascal",
        project_dir=tmp_path,
        sources=[fpc_ll],
        app_name="LazPaintApp",
        platform="macos",
        arch="universal",
        output_format="dmg",
        strict_real_project=True,
        output_dir=tmp_path / "out_fpc",
    )
    assert r_fpc["ok"] is True and r_fpc["verified_gates_passed"] == 8

    scm_c = tmp_path / "gambit_fib.c"
    scm_c.write_text('extern int puts(const char *s);\nint main(void) { puts("gambit:OK"); return 0; }\n', encoding="utf-8")
    r_scm = run_polyglot_action(
        lang="scheme",
        project_dir=tmp_path,
        sources=[scm_c],
        app_name="GambitFib",
        platform="macos",
        arch="universal",
        output_format="dmg",
        strict_real_project=True,
        output_dir=tmp_path / "out_scm",
    )
    assert r_scm["ok"] is True and r_scm["verified_gates_passed"] == 8

    blas_c = tmp_path / "lapack_bench.c"
    if sdk_arg is not None:
        blas_c.write_text(
            "enum CBLAS_ORDER { CblasRowMajor = 101 };\n"
            "enum CBLAS_TRANSPOSE { CblasNoTrans = 111 };\n"
            "extern void cblas_dgemm(enum CBLAS_ORDER, enum CBLAS_TRANSPOSE, enum CBLAS_TRANSPOSE,"
            " int M, int N, int K, double alpha, const double *A, int lda, const double *B, int ldb, double beta, double *C, int ldc);\n"
            "int main(void) { double a[4]={1,2,3,4}, b[4]={1,0,0,1}, c[4]={0};"
            " cblas_dgemm(CblasRowMajor, CblasNoTrans, CblasNoTrans, 2, 2, 2, 1.0, a, 2, b, 2, 0.0, c, 2);"
            " return ((int)c[3] == 4) ? 0 : 1; }\n",
            encoding="utf-8",
        )
    else:
        blas_c.write_text("int main(void) { return 0; }\n", encoding="utf-8")
    r_ft = run_polyglot_action(
        lang="fortran",
        project_dir=tmp_path,
        sources=[blas_c],
        app_name="LapackAccelerate",
        platform="macos",
        arch="universal",
        output_format="dmg",
        sdk_root=sdk_arg,
        strict_real_project=True,
        output_dir=tmp_path / "out_ft",
    )
    assert r_ft["ok"] is True and r_ft["verified_gates_passed"] == 8


def test_v260_wasi_single_instance_polyglot_zero_subprocess_batch(tmp_path: Path) -> None:
    node_bin = shutil.which("node")
    wasm_path = get_rust_core_wasm() or (REPO_ROOT / "dist-wasm" / "apple-cross-core.wasm")
    if not node_bin or not wasm_path.is_file():
        pytest.skip("node or dist-wasm/apple-cross-core.wasm unavailable")

    batch_cmds = [
        [
            "polyglot-build",
            "--lang",
            "moonbit",
            "--project-dir",
            str(tmp_path),
            "--output-dir",
            str(tmp_path / "wasi_mb"),
            "--app-name",
            "MoonWasi",
            "--bundle-id",
            "org.moonbit.wasi",
            "--platform",
            "macos",
            "--arch",
            "arm64",
            "--output-format",
            "dmg",
        ],
        [
            "polyglot-build",
            "--lang",
            "wasm2c",
            "--project-dir",
            str(tmp_path),
            "--output-dir",
            str(tmp_path / "wasi_w2c"),
            "--app-name",
            "Wasm2cWasi",
            "--bundle-id",
            "org.wabt.wasi",
            "--platform",
            "ios",
            "--arch",
            "arm64",
            "--output-format",
            "ipa",
        ],
        [
            "polyglot-build",
            "--lang",
            "elixir",
            "--project-dir",
            str(tmp_path),
            "--output-dir",
            str(tmp_path / "wasi_beam"),
            "--app-name",
            "BeamWasi",
            "--bundle-id",
            "org.elixir.wasi",
            "--platform",
            "macos",
            "--arch",
            "arm64",
            "--output-format",
            "pkg",
        ],
    ]
    spec_file = tmp_path / "wasi_poly_batch.json"
    spec_file.write_text(json.dumps(batch_cmds), encoding="utf-8")

    proc = subprocess.run(
        [
            node_bin,
            "--no-warnings",
            str(REPO_ROOT / "dist" / "wasi-runner.mjs"),
            "--wasm",
            str(wasm_path),
            "--dir",
            str(tmp_path),
            "--",
            "batch",
            "--spec",
            str(spec_file),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip().startswith("{")]
    batch_summary = json.loads(lines[-1])
    assert batch_summary["ok"] is True
    assert batch_summary["exit_codes"] == [0, 0, 0]


def test_v260_apple_macho_obfuscation_pre_codesign_enc_vault_and_16tu_gpu_mega_prelink(tmp_path: Path) -> None:
    _core_bin()
    # 1. Verify Apple Mach-O __DATA,__enc_vault post-link / pre-codesign stream sealing (`--obfuscate hardened`)
    vault_c = tmp_path / "vault_secret.c"
    vault_c.write_text(
        '#include "apple_obfuscate.h"\n'
        'extern int puts(const char *s);\n'
        'AC_ENC_VAULT_SECTION static uint8_t kVault[28] = {\n'
        "  'A','C','V','1', 'S','U','P','E','R','_','S','E','C','R','E','T','_','V','A','U','L','T','_','K','E','Y','!',0\n"
        '};\n'
        'int main(void) {\n'
        '  if (ac_unseal_vault_in_place(kVault, sizeof(kVault), AC_DEFAULT_VAULT_SEED)) {\n'
        '    if (kVault[4] == \'S\') { puts("vault:OK"); return 0; }\n'
        '  }\n'
        '  return 1;\n'
        '}\n',
        encoding="utf-8",
    )
    for plat, arch, fmt, exp_gates in [("macos", "universal", "dmg", 8), ("ios", "arm64", "ipa", 5)]:
        out_d = tmp_path / f"obf_{plat}"
        rep_obf = run_polyglot_action(
            lang="obfuscated",
            project_dir=tmp_path,
            sources=[vault_c],
            app_name="HardenedVault",
            bundle_id="org.applecross.hardenedvault",
            platform=plat,
            arch=arch,
            output_format=fmt,
            obfuscate="hardened",
            strict_real_project=True,
            output_dir=out_d,
        )
        assert rep_obf["ok"] is True
        assert rep_obf["obfuscation_mode"] == "hardened"
        assert rep_obf["encrypted_macho_sections"] >= (2 if arch == "universal" else 1)
        assert rep_obf["encrypted_section_bytes"] >= 24
        assert rep_obf["verified_gates_passed"] == exp_gates
        exe_p = (
            out_d / "HardenedVault.app/Contents/MacOS/HardenedVault"
            if plat == "macos"
            else out_d / "Payload/HardenedVault.app/HardenedVault"
        )
        if exe_p.is_file():
            assert b"SUPER_SECRET_VAULT_KEY!" not in exe_p.read_bytes()

    # 2. Verify 16-TU Whole-Project GPU Mega-Batch + GPU ld -r Prelink + Zero-lld Universal2 Direct Link
    tu_dir = tmp_path / "mega16"
    tu_dir.mkdir()
    tus = []
    for idx in range(15):
        p = tu_dir / f"mod_{idx}.c"
        p.write_text(f"int poly_fn_{idx}(int x) {{ return (x * {idx + 3}) ^ {idx + 11}; }}\n", encoding="utf-8")
        tus.append(p)
    main_p = tu_dir / "mod_main.c"
    decls = "\n".join(f"extern int poly_fn_{i}(int);" for i in range(15))
    calls = " + ".join(f"poly_fn_{i}({i + 1})" for i in range(15))
    main_p.write_text(
        f'extern int puts(const char *s);\n{decls}\nint main(void) {{ if (({calls}) != 0) puts("mega16:OK"); return 0; }}\n',
        encoding="utf-8",
    )
    tus.append(main_p)
    rep_gpu = run_polyglot_action(
        lang="moonbit",
        project_dir=tu_dir,
        sources=tus,
        app_name="Mega16Poly",
        platform="macos",
        arch="universal",
        output_format="dmg",
        gpu_backend="auto",
        strict_real_project=True,
        output_dir=tmp_path / "out_mega16",
    )
    assert rep_gpu["ok"] is True
    assert rep_gpu["gpu_accelerated"] is True
    assert rep_gpu["gpu_compiled_tus"] == 16
    assert rep_gpu["gpu_prelinked"] is True
    assert rep_gpu["zero_lld_direct_linked"] is True
    assert rep_gpu["verified_gates_passed"] == 8


def test_v260_unlocked_4_gpu_seals_cas_incremental_and_stage_telemetry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _core_bin()
    cas_dir = tmp_path / "cas_test"
    monkeypatch.setenv("APPLE_CROSS_CACHE_DIR", str(cas_dir))
    monkeypatch.delenv("APPLE_CROSS_COLD_CACHE", raising=False)

    tu_dir = tmp_path / "inc8"
    tu_dir.mkdir()
    tus = []
    for idx in range(7):
        p = tu_dir / f"unit_{idx}.c"
        p.write_text(
            f"#include <stdint.h>\nint seal_fn_{idx}(int v) {{ return (v + {idx + 5}) ^ 0x33; }}\n",
            encoding="utf-8",
        )
        tus.append(p)
    mp = tu_dir / "unit_main.c"
    decls = "\n".join(f"extern int seal_fn_{i}(int);" for i in range(7))
    calls = " + ".join(f"seal_fn_{i}({i})" for i in range(7))
    mp.write_text(
        f'#include <stdio.h>\n{decls}\nint main(void) {{ if (({calls}) != 0) puts("seal4:OK"); return 0; }}\n',
        encoding="utf-8",
    )
    tus.append(mp)

    rep1 = run_polyglot_action(
        lang="moonbit",
        project_dir=tu_dir,
        sources=tus,
        app_name="Seal4Cold",
        platform="macos",
        arch="arm64",
        output_format="dmg",
        gpu_backend="auto",
        strict_real_project=True,
        output_dir=tmp_path / "out1",
    )
    assert rep1["ok"] is True
    assert rep1["zero_lld_direct_linked"] is True
    assert rep1["gpu_compiled_tus"] == 8
    assert rep1["compile_link_ms"] >= 0.0
    assert rep1["package_verify_ms"] >= 0.0

    # Modify 1 of 8 TUs and verify 7/8 hit CAS!
    tus[0].write_text(
        tus[0].read_text(encoding="utf-8") + "int seal_extra(int z) { return z + 1; }\n",
        encoding="utf-8",
    )
    rep2 = run_polyglot_action(
        lang="moonbit",
        project_dir=tu_dir,
        sources=tus,
        app_name="Seal4Warm",
        platform="macos",
        arch="arm64",
        output_format="dmg",
        gpu_backend="auto",
        strict_real_project=True,
        output_dir=tmp_path / "out2",
    )
    assert rep2["ok"] is True
    assert rep2["cas_object_hits"] == 7
    assert rep2["verified_gates_passed"] == 8


def test_v300_route_a_zero_clang_universal2_and_wasi_fat_dmg(tmp_path: Path) -> None:
    """Verify v3.0.0 Single-Parse Dual-IR x86_64 + arm64 native Mach-O backend:
    1) Zero-Clang (`PATH=""`) multi-TU `Universal2` (`0xCAFEBABE`: `0x01000007` + `0x0100000C`) `.dmg` & Mach-O build.
    2) Pure WebAssembly WASI (`dist-wasm/apple-cross-core.wasm` via `dist/wasi-runner.mjs`) Zero-Subprocess `Universal2` `.dmg` (8/8 gates).
    """
    import os
    import shutil
    import struct
    import subprocess
    from src.rust_core import get_rust_core_binary, get_rust_core_wasm

    core = _core_bin()

    c0 = tmp_path / "u2_a.c"
    c1 = tmp_path / "u2_b.c"
    c0.write_text(
        "#include <stdint.h>\n#include <stdio.h>\n"
        "extern long route_a_mix(long x, double y);\n"
        'int main(void) { if (route_a_mix(14, 3.0) == 42) puts("ROUTE_A_OK"); return 0; }\n',
        encoding="utf-8",
    )
    c1.write_text(
        "long route_a_mix(long x, double y) { return (long)((double)x * y); }\n",
        encoding="utf-8",
    )

    empty_env = {"PATH": "", "HOME": str(tmp_path), "TMPDIR": str(tmp_path), "APPLE_CROSS_COLD_CACHE": "1"}
    out_native = tmp_path / "out_native"
    rep_dmg = json.loads(
        subprocess.check_output(
            [
                str(core), "polyglot-build", "--lang", "moonbit",
                "--project-dir", str(tmp_path), "--source", str(c0), "--source", str(c1),
                "--output-dir", str(out_native), "--app-name", "RouteAZeroClang",
                "--bundle-id", "dev.applecross.routea", "--platform", "macos",
                "--arch", "universal", "--output-format", "dmg",
            ],
            env=empty_env,
            text=True,
        )
    )
    assert rep_dmg["ok"] is True
    assert rep_dmg["zero_lld_direct_linked"] is True
    assert rep_dmg["gpu_compiled_tus"] == 2
    assert rep_dmg["verified_gates_passed"] == 8

    rep_bin = json.loads(
        subprocess.check_output(
            [
                str(core), "polyglot-build", "--lang", "moonbit",
                "--project-dir", str(tmp_path), "--source", str(c0), "--source", str(c1),
                "--output-dir", str(out_native), "--app-name", "RouteABin",
                "--bundle-id", "dev.applecross.routeabin", "--platform", "macos",
                "--arch", "universal", "--output-format", "macho",
            ],
            env=empty_env,
            text=True,
        )
    )
    raw_bin = Path(rep_bin["artifact_path"]).read_bytes()
    magic, nfat = struct.unpack(">II", raw_bin[:8])
    assert magic == 0xCAFEBABE and nfat == 2
    cpus = sorted(struct.unpack(">I", raw_bin[8 + i * 20 : 12 + i * 20])[0] for i in range(2))
    assert cpus == [0x01000007, 0x0100000C]

    node = shutil.which("node")
    wasm_p = get_rust_core_wasm() or (REPO_ROOT / "dist-wasm/apple-cross-core.wasm")
    runner_p = REPO_ROOT / "dist/wasi-runner.mjs"
    if node and wasm_p.is_file() and runner_p.is_file():
        out_wasi = tmp_path / "out_wasi"
        out_wasi.mkdir()
        wasi_env = {"PATH": str(Path(node).parent), "HOME": str(tmp_path)}
        if os.name == "nt":
            for _win_key in ("SystemRoot", "WINDIR"):
                if os.environ.get(_win_key):
                    wasi_env[_win_key] = os.environ[_win_key]
        w_res = subprocess.run(
            [
                node, "--no-warnings", str(runner_p), "--wasm", str(wasm_p), "--dir", str(tmp_path), "--",
                "polyglot-build", "--lang", "moonbit", "--project-dir", str(tmp_path),
                "--source", str(c0), "--source", str(c1), "--output-dir", str(out_wasi),
                "--app-name", "WasiRouteAU2", "--bundle-id", "dev.applecross.wasiroutea",
                "--platform", "macos", "--arch", "universal", "--output-format", "dmg",
            ],
            env=wasi_env,
            capture_output=True,
            text=True,
            check=True,
        )
        w_rep = json.loads(w_res.stdout)
        assert w_rep["ok"] is True and w_rep["verified_gates_passed"] == 8

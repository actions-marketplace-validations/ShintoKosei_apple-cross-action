# SPDX-License-Identifier: Apache-2.0
"""v3.0.0 Multi-pass GPU compiler, Zero-lld direct Mach-O linker, and Clean-Room reference tests."""

from __future__ import annotations

import json
import os
import plistlib
import shutil
import subprocess
import zlib
from pathlib import Path

import pytest

from src.rust_core import get_rust_core_binary

REPO_ROOT = Path(__file__).resolve().parents[1]


def _core_bin() -> Path:
    b = get_rust_core_binary()
    if b is None or not b.is_file():
        pytest.skip("apple-cross-core disabled or unavailable")
    return b


def test_v220_version_and_32_subcommands() -> None:
    core = _core_bin()
    res = subprocess.run([str(core), "version"], capture_output=True, text=True, check=True)
    info = json.loads(res.stdout)
    assert info["ok"] is True
    assert info["version"] == "3.0.1"
    assert info["schema_version"] == 40
    subs = info["subcommands"]
    assert len(subs) >= 38, f"Expected >= 38 subcommands, got {len(subs)}: {subs}"
    for expected in (
        "gpu-mega-compile",
        "gpu-prelink",
        "gpu-direct-link",
        "gpu-build-project",
        "gpu-daemon",
        "sdk-symtab",
        "lsp-bsp",
        "shader-compile",
        "shader-matrix",
    ):
        assert expected in subs

    help_res = subprocess.run([str(core), "--help"], capture_output=True, text=True, check=True)
    for expected in ("gpu-direct-link", "sdk-symtab", "lsp-bsp", "gpu-daemon"):
        assert expected in help_res.stdout


def test_v220_stage1_sdk_symtab_c99_unlocks_and_o1_peephole(tmp_path: Path) -> None:
    core = _core_bin()
    sdk_dir = tmp_path / "MacOSX.sdk"
    inc_dir = sdk_dir / "usr" / "include"
    inc_dir.mkdir(parents=True)
    (inc_dir / "demo_apple.h").write_text(
        "#ifndef DEMO_APPLE_H\n"
        "#define DEMO_APPLE_H\n"
        "#define DEMO_MAGIC_CONST 0x2200\n"
        "typedef unsigned long DemoUInt;\n"
        "int demo_apple_calc(DemoUInt a, int const *b) "
        "__attribute__((availability(macos, introduced=14.0))) "
        "API_AVAILABLE(macos(14.0), ios(17.0)) NS_SWIFT_NAME(demoCalc(_:_:));\n"
        "#endif\n",
        encoding="utf-8",
    )
    sym_out = tmp_path / "symtab.json"
    r_sym = subprocess.run(
        [str(core), "sdk-symtab", "--sdk-root", str(sdk_dir), "--output", str(sym_out)],
        capture_output=True,
        text=True,
        check=True,
    )
    sym_rep = json.loads(r_sym.stdout)
    assert sym_rep["ok"] is True
    assert sym_rep["headers_scanned"] >= 1
    assert "DemoUInt" in sym_rep["typedef_map"]
    assert sym_rep["macro_constants"].get("DEMO_MAGIC_CONST") == "0x2200"
    fn_names = {f["name"] for f in sym_rep["func_protos"]}
    assert "demo_apple_calc" in fn_names

    c_src = tmp_path / "c99_torture.c"
    c_src.write_text(
        "#include <float.h>\n"
        "#include <setjmp.h>\n"
        "#include <stddef.h>\n"
        "typedef struct Node {\n"
        "    int tag;\n"
        "    union {\n"
        "        struct { int x; int y; };\n"
        "        long raw;\n"
        "    };\n"
        "} Node;\n"
        "int (parenthesized_add)(int const *a, int volatile b) {\n"
        "    int acc = *a + b;\n"
        "    for (int i = 0; i < 8; i++) { acc += (i * 3); }\n"
        "    return acc;\n"
        "}\n"
        "int eval_nodes(Node *arr[2]) {\n"
        "    double eps = DBL_EPSILON;\n"
        "    jmp_buf jb;\n"
        "    (void)jb;\n"
        "    int v = arr[1]->x + arr[0]->y;\n"
        "    return eps > 0.0 ? parenthesized_add(&v, 5) : 0;\n"
        "}\n"
        "int main(void) {\n"
        "    Node n0;\n"
        "    Node n1;\n"
        "    Node *pair[2];\n"
        "    n0.tag = 1; n0.x = 3; n0.y = 4;\n"
        "    n1.tag = 2; n1.x = 5; n1.y = 6;\n"
        "    pair[0] = &n0;\n"
        "    pair[1] = &n1;\n"
        "    return eval_nodes(pair) != 0 ? 0 : 1;\n"
        "}\n",
        encoding="utf-8",
    )
    o1_obj = tmp_path / "c99_o1.o"
    r_o1 = subprocess.run(
        [
            str(core),
            "gpu-compile",
            "--input",
            str(c_src),
            "--output",
            str(o1_obj),
            "--platform",
            "macos",
            "--deployment-target",
            "15.0",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    rep_o1 = json.loads(r_o1.stdout)
    assert rep_o1["ok"] is True
    assert rep_o1["functions_compiled"] == 3
    assert o1_obj.is_file() and o1_obj.stat().st_size > 256

    exe_out = tmp_path / "c99_torture_exe"
    r_dl = subprocess.run(
        [
            str(core),
            "gpu-direct-link",
            "--input",
            str(o1_obj),
            "--output",
            str(exe_out),
            "--platform",
            "macos",
            "--deployment-target",
            "15.0",
            "--codesign",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(r_dl.stdout)["ok"] is True
    v_res = subprocess.run(
        [str(core), "macho-verify", "--path", str(exe_out), "--platform", "macos", "--strict-codesign"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(v_res.stdout)["ok"] is True


def test_v220_stage1d_warm_pcm_bypass_and_daemon_incremental(tmp_path: Path) -> None:
    core = _core_bin()
    env = {**os.environ, "APPLE_CROSS_GPU_DAEMON_STATE": str(tmp_path / "daemon_state.json")}
    try:
        subprocess.run([str(core), "gpu-daemon", "start", "--gpu-backend", "auto"], env=env, capture_output=True, text=True, check=True)
        r_ping = subprocess.run([str(core), "gpu-daemon", "ping"], env=env, capture_output=True, text=True, check=True)
        assert json.loads(r_ping.stdout)["ok"] is True

        tus = []
        objs = tmp_path / "objs"
        objs.mkdir()
        for idx in range(6):
            cp = tmp_path / f"mod_{idx}.c"
            cp.write_text(f"int m_{idx}(int a) {{ return a + {idx * 7}; }}\n", encoding="utf-8")
            tus.append({"input": str(cp), "output": str(objs / f"mod_{idx}.o")})
        mspec = tmp_path / "mega.json"
        mspec.write_text(json.dumps({"platform": "macos", "deployment_target": "15.0", "tus": tus}), encoding="utf-8")

        subprocess.run([str(core), "gpu-mega-compile", "--spec", str(mspec), "--daemon"], env=env, capture_output=True, text=True, check=True)
        (tmp_path / "mod_2.c").write_text("int m_2(int a) { return a + 999; }\n", encoding="utf-8")
        subprocess.run([str(core), "gpu-mega-compile", "--spec", str(mspec), "--daemon"], env=env, capture_output=True, text=True, check=True)

        st_res = subprocess.run([str(core), "gpu-daemon", "status"], env=env, capture_output=True, text=True, check=True)
        st = json.loads(st_res.stdout)
        assert st["cache_hits"] >= 5, f"Expected >=5 RAM .o cache hits on 1-line edit, got {st}"
    finally:
        subprocess.run([str(core), "gpu-daemon", "stop"], env=env, capture_output=True, text=True)

    clang_bin = shutil.which("clang-19") or shutil.which("clang")
    lld_bin = shutil.which("ld64.lld-19") or shutil.which("ld64.lld")
    if clang_bin and lld_bin:
        inc = tmp_path / "inc"
        inc.mkdir()
        for ch in ("a", "b", "c"):
            (inc / f"h_{ch}.h").write_text(
                f"#ifndef H_{ch.upper()}_H\n#define H_{ch.upper()}_H\nstatic inline int f_{ch}(int v){{return v+1;}}\n#endif\n",
                encoding="utf-8",
            )
        mod_cache = tmp_path / "WarmModCache"
        mod_cache.mkdir()
        (mod_cache / "DummyMod-ABCD.pcm").write_bytes(b"CPCH" + b"\x00" * 128)
        sdk_stub = tmp_path / "StubSDK.sdk"
        (sdk_stub / "usr" / "lib").mkdir(parents=True)
        tbd_text = (
            "--- !tapi-tbd\n"
            "tbd-version: 4\n"
            "targets: [ arm64-macos ]\n"
            "install-name: '/usr/lib/libSystem.B.dylib'\n"
            "exports:\n"
            "  - targets: [ arm64-macos ]\n"
            "    symbols: [ ___System_B_Symbol ]\n"
            "...\n"
        )
        (sdk_stub / "usr" / "lib" / "libSystem.tbd").write_text(tbd_text, encoding="utf-8")
        (sdk_stub / "usr" / "lib" / "libSystem.B.tbd").write_text(tbd_text, encoding="utf-8")
        units = []
        for idx in range(4):
            sp = tmp_path / f"u_{idx}.m"
            sp.write_text('#include "h_a.h"\n#include "h_b.h"\n#include "h_c.h"\nint x_' + f"{idx}(int v){{return f_a(v)+{idx};}}\n")
            units.append({"input": str(sp), "include_dirs": [str(inc)], "cflags": ["-fmodules", f"-fmodules-cache-path={mod_cache}"]})
        mp = tmp_path / "u_main.m"
        mp.write_text('#include "h_a.h"\nint x_0(int);\nint main(void){return x_0(1) - 2;}\n')
        units.append({"input": str(mp), "include_dirs": [str(inc)], "cflags": ["-fmodules", f"-fmodules-cache-path={mod_cache}"]})

        wspec = tmp_path / "warm_proj.json"
        wspec.write_text(
            json.dumps(
                {
                    "project_name": "WarmPcmBypassTest",
                    "platform": "macos",
                    "deployment_target": "15.0",
                    "sdk_root": str(sdk_stub),
                    "clang_bin": clang_bin,
                    "lld_bin": lld_bin,
                    "output_dir": str(tmp_path / "warm_out"),
                    "units": units,
                }
            ),
            encoding="utf-8",
        )
        r_wp = subprocess.run([str(core), "gpu-build-project", "--spec", str(wspec), "--gpu", "on"], capture_output=True, text=True, check=True)
        assert json.loads(r_wp.stdout)["gpu_on"]["clang_pch_clusters"] == 0


def test_v220_stage3_zero_lld_direct_linker_and_ds_store_dmg(tmp_path: Path) -> None:
    core = _core_bin()
    c1 = tmp_path / "math_util.c"
    c2 = tmp_path / "vec_ops.c"
    cm = tmp_path / "main.c"
    c1.write_text("int fast_sq(int x) { return x * x; }\n", encoding="utf-8")
    c2.write_text("int fast_sq(int x);\nint vec_energy(int a, int b) { return fast_sq(a) + fast_sq(b); }\n", encoding="utf-8")
    cm.write_text("int vec_energy(int a, int b);\nint main(void) { return vec_energy(3, 4) - 25; }\n", encoding="utf-8")

    sdk_stub = tmp_path / "StubMacOSX.sdk"
    sdk_stub.mkdir()
    out_dir = tmp_path / "direct_build"
    spec = {
        "project_name": "DirectLinkApp",
        "platform": "macos",
        "deployment_target": "15.0",
        "sdk_root": str(sdk_stub),
        "output_dir": str(out_dir),
        "gpu_backend": "auto",
        "direct_link": True,
        "units": [
            {"input": str(c1)},
            {"input": str(c2)},
            {"input": str(cm)},
        ],
    }
    spec_p = tmp_path / "direct_project.json"
    spec_p.write_text(json.dumps(spec), encoding="utf-8")
    res = subprocess.run(
        [str(core), "gpu-build-project", "--spec", str(spec_p), "--gpu", "on", "--direct-link"],
        capture_output=True,
        text=True,
        check=True,
    )
    rep = json.loads(res.stdout)["gpu_on"]
    assert rep["direct_link_used"] is True
    assert rep["zero_obj_disk_writes"] is True
    assert rep["zero_lld_subprocess"] is True
    assert rep["gpu_c99_tus_succeeded"] == 3

    work_dir = out_dir / "gpu_on"
    exe_path = work_dir / "DirectLinkApp.app" / "Contents" / "MacOS" / "DirectLinkApp"
    dmg_path = work_dir / "DirectLinkApp.dmg"
    assert exe_path.is_file()
    assert dmg_path.is_file()

    mv = subprocess.run(
        [str(core), "macho-verify", "--path", str(exe_path), "--platform", "macos", "--strict-codesign"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(mv.stdout)["ok"] is True

    objdump = shutil.which("llvm-objdump-19") or shutil.which("llvm-objdump")
    if objdump:
        od = subprocess.run(
            [objdump, "--macho", "--private-headers", "--exports-trie", str(exe_path)],
            capture_output=True,
            text=True,
            check=True,
        )
        assert "EXECUTE" in od.stdout
        assert "LC_MAIN" in od.stdout
        assert "__mh_execute_header" in od.stdout
        assert "_main" in od.stdout

    dmg_bytes = dmg_path.read_bytes()
    assert dmg_bytes[-512:-508] == b"koly"
    iso_payload = bytearray()
    idx = 0
    while idx < len(dmg_bytes) - 512:
        pos = dmg_bytes.find(b"\x78", idx, len(dmg_bytes) - 512)
        if pos == -1:
            break
        if pos + 1 < len(dmg_bytes) and dmg_bytes[pos + 1] in (0x01, 0x5E, 0x9C, 0xDA):
            try:
                dobj = zlib.decompressobj()
                chunk = dobj.decompress(dmg_bytes[pos : len(dmg_bytes) - 512])
                if dobj.eof and len(chunk) > 0:
                    iso_payload.extend(chunk)
                    idx = len(dmg_bytes) - 512 - len(dobj.unused_data)
                    continue
            except zlib.error:
                pass
        idx = pos + 1
    assert b"Bud1" in iso_payload, "Expected pure-Rust Finder .DS_Store Bud1 B-tree record inside UDZO DMG"
    assert b"Ilocblob" in iso_payload, "Expected Finder Iloc icon coordinates for .app and Applications"


def test_v220_clean_room_wildcard_entitlements_and_lsp_bsp(tmp_path: Path) -> None:
    core = _core_bin()
    app_ent = tmp_path / "App.entitlements"
    app_ent.write_bytes(
        plistlib.dumps(
            {
                "application-identifier": "TEAM123456.com.example.rocket",
                "aps-environment": "development",
                "get-task-allow": True,
                "com.apple.developer.associated-domains": ["applinks:rocket.example.com"],
                "com.apple.security.application-groups": ["group.com.example.rocket"],
                "com.apple.developer.ungranted-secret": True,
            }
        )
    )
    prof_plist = plistlib.dumps(
        {
            "TeamIdentifier": ["TEAM123456"],
            "Entitlements": {
                "application-identifier": "TEAM123456.*",
                "com.apple.developer.team-identifier": "TEAM123456",
                "aps-environment": "production",
                "get-task-allow": False,
                "beta-reports-active": True,
                "com.apple.developer.associated-domains": "*",
                "com.apple.security.application-groups": ["*"],
            },
        }
    )
    prof_file = tmp_path / "embedded.mobileprovision"
    prof_file.write_bytes(b"\x30\x82\x01\x00CMS_HEADER" + prof_plist + b"CMS_TRAILER\x00")
    out_ent = tmp_path / "Merged.entitlements"

    subprocess.run(
        [
            str(core),
            "entitlements-sanitize",
            "--input",
            str(app_ent),
            "--output",
            str(out_ent),
            "--mode",
            "profile",
            "--bundle-id",
            "com.example.rocket",
            "--team-id",
            "TEAM123456",
            "--profile",
            str(prof_file),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    merged = plistlib.loads(out_ent.read_bytes())
    assert merged["aps-environment"] == "production"
    assert merged["get-task-allow"] is False
    assert merged["beta-reports-active"] is True
    assert merged["com.apple.developer.associated-domains"] == ["applinks:rocket.example.com"]
    assert merged["com.apple.security.application-groups"] == ["group.com.example.rocket"]
    assert "com.apple.developer.ungranted-secret" not in merged

    proj = tmp_path / "ios_proj"
    (proj / "Sources").mkdir(parents=True)
    (proj / "Sources" / "bridge.c").write_text("int bridge_ping(void) { return 42; }\n", encoding="utf-8")
    (proj / "Sources" / "App.swift").write_text("print(42)\n", encoding="utf-8")
    sdk = tmp_path / "iPhoneOS.sdk"
    sdk.mkdir()

    r_lsp = subprocess.run(
        [
            str(core),
            "lsp-bsp",
            "--project-dir",
            str(proj),
            "--sdk-root",
            str(sdk),
            "--platform",
            "ios",
            "--deployment-target",
            "17.0",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    lsp_rep = json.loads(r_lsp.stdout)
    assert lsp_rep["ok"] is True
    assert lsp_rep["target_triple"] == "arm64-apple-ios17.0"
    assert (proj / ".bsp" / "apple-cross.json").is_file()
    assert (proj / ".sourcekit-lsp" / "config.json").is_file()
    cc_json = json.loads((proj / "compile_commands.json").read_text(encoding="utf-8"))
    assert len(cc_json) == 1
    assert "arm64-apple-ios17.0" in " ".join(cc_json[0]["arguments"])

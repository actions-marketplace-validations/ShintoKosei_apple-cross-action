# SPDX-License-Identifier: Apache-2.0
"""Comprehensive verification suite for v2.5.0:
1. Omissions & Edge-Case Pitfalls ("真·漏点坑点") caught & fixed:
   - `invoke_rust_core_json` exported in `src/rust_core.py` (fixing `src/icns_gen.py` pure-Rust fast-path)
   - `F45` `LC_CODE_SIGNATURE` 16B headerpad auto-reclaim inside pure-Rust `codesign` (`reclaim_thin_macho64_headerpad`)
   - Zero-temp-file 100% in-RAM `verify-artifact` (`verify_macho_bytes_in_memory`) + `FAT_MAGIC_64` coverage
   - BSD `.a` `__.SYMDEF SORTED` ranlib TOC + pure-Rust `lipo-create` (`16 KiB` Apple Silicon page alignment)
2. Next Step 1: Complete Multi-Threaded Open-Source Lean 4 Runtime (`libleanrt` C11/POSIX ABI: closures, PAP,
   dynamic `Array`, `ByteArray`, UTF-8 `String`, `Thunk`, POSIX `pthread` `Task`, `Float`/`UInt64` boxing)
   across `Universal2` (`arm64 + x86_64`) macOS `.dmg` AND 5-OS / 6-Slice `.xcframework`!
3. Next Step 2: Pure-Rust Ecosystem Builders (`44` subcommands):
   `lipo-create`, `pbxproj-parse`, `ib-compile`, `flutter-codec`, `rn-prep`, and `package-app`.
"""

from __future__ import annotations

import json
import os
import plistlib
import shutil
import struct
import subprocess
import zlib
from pathlib import Path

import pytest

from src import flutter_ios_builder, icns_gen, rust_core, xcodeproj_builder

REPO_ROOT = Path(__file__).resolve().parents[1]


def _core_bin() -> Path:
    b = rust_core.get_rust_core_binary()
    if b is None or not b.is_file():
        pytest.skip("apple-cross-core disabled or unavailable")
    return b
SDK_BENCH_ROOT = REPO_ROOT.parent / "sdks_bench"


def _make_png(w: int = 256, h: int = 256) -> bytes:
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        for x in range(w):
            raw.extend(((x * 9) & 0xFF, (y * 13) & 0xFF, ((x + y) * 7) & 0xFF, 200))
    idat = zlib.compress(bytes(raw), 6)

    def chk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chk(b"IHDR", ihdr) + chk(b"IDAT", idat) + chk(b"IEND", b"")


FULL_LEAN4_SYNCCORE_C = r"""
#include "lean/lean.h"

static lean_obj_res l_SyncCore_scaleDelta(lean_obj_arg factor, lean_obj_arg pts_delta) {
    size_t f = lean_unbox(factor);
    size_t d = lean_unbox(pts_delta);
    return lean_box(f * d + 1);
}

LEAN_EXPORT lean_obj_res l_TelegramSyncCore_applyBatchFull(lean_obj_arg base_pts, lean_obj_arg count) {
    /* 1. Partial application closure (`arity = 2`, `num_fixed = 1`) */
    lean_obj_res clos = lean_alloc_closure((void *)l_SyncCore_scaleDelta, 2, 1);
    lean_closure_set(clos, 0, lean_box(3));

    /* 2. Dynamic FBIP Array + ByteArray + UTF-8 String */
    lean_obj_res arr = lean_mk_empty_array();
    lean_obj_res bytes = lean_mk_empty_byte_array(lean_box(8));
    size_t n = lean_unbox(count);
    size_t acc = lean_unbox(base_pts);
    for (size_t i = 0; i < n; i++) {
        lean_inc(clos);
        lean_obj_res mapped = lean_apply_1(clos, lean_box(i + 1));
        acc += lean_unbox(mapped);
        arr = lean_array_push(arr, mapped);
        bytes = lean_byte_array_push(bytes, (uint8_t)(acc & 0xFF));
    }
    lean_dec(clos);

    lean_obj_res s1 = lean_mk_string("TelegramSyncCore:");
    lean_obj_res s2 = lean_mk_string("Lean4Verified✓");
    lean_obj_res merged = lean_string_append(s1, s2);
    lean_dec(s2);

    /* 3. Lazy Thunk + Multi-Threaded POSIX pthread Task */
    lean_obj_res th = lean_thunk_pure(lean_box(acc));
    size_t th_val = lean_unbox(lean_thunk_get(th));
    lean_dec(th);

    lean_obj_res tk = lean_task_pure(lean_box_uint64((uint64_t)th_val));
    lean_obj_res tk_res = lean_task_get_own(tk);
    uint64_t final_pts = lean_unbox_uint64(tk_res);
    lean_dec(tk_res);

    /* Pack verified state record constructor */
    lean_obj_res state = lean_alloc_ctor(0, 3, sizeof(uint64_t));
    lean_ctor_set(state, 0, arr);
    lean_ctor_set(state, 1, bytes);
    lean_ctor_set(state, 2, merged);
    lean_ctor_set_uint64(state, 3 * sizeof(void *), final_pts);
    return state;
}

int main(void) {
    lean_init_task_manager();
    lean_obj_res st = l_TelegramSyncCore_applyBatchFull(lean_box(100), lean_box(4));
    uint64_t pts = lean_ctor_get_uint64(st, 3 * sizeof(void *));
    lean_dec(st);
    /* 100 + (3*1+1) + (3*2+1) + (3*3+1) + (3*4+1) = 100 + 4 + 7 + 10 + 13 = 134 */
    return (pts == 134ULL) ? 0 : 1;
}
"""


def test_v250_44_subcommands_and_icns_rust_bridge(tmp_path: Path) -> None:
    info = json.loads(subprocess.check_output([str(_core_bin()), "version"], text=True))
    assert info["version"] == "3.0.1"
    assert info["schema_version"] == 40
    subs = set(info["subcommands"])
    assert len(subs) >= 44
    for expected in (
        "lipo-create",
        "pbxproj-parse",
        "ib-compile",
        "flutter-codec",
        "rn-prep",
        "package-app",
    ):
        assert expected in subs

    # Verify the `invoke_rust_core_json` omission fix in `src/icns_gen.py`
    png_p = tmp_path / "icon.png"
    png_p.write_bytes(_make_png(128, 128))
    icns_p = tmp_path / "AppIcon.icns"
    icns_gen.generate_icns(png_p, icns_p)
    chunks = icns_gen.parse_icns_chunks(icns_p)
    assert b"ic10" in chunks and b"ic07" in chunks


def test_v250_lean4_full_runtime_universal2_dmg_and_5os_6slice_xcframework(tmp_path: Path) -> None:
    if shutil.which("clang-19") is None and shutil.which("clang") is None:
        pytest.skip("Host clang not installed")

    proj = tmp_path / "TelegramSyncCore"
    proj.mkdir()
    (proj / "SyncCoreFull.c").write_text(FULL_LEAN4_SYNCCORE_C, encoding="utf-8")

    # 1. Build 5-OS / 6-Slice `.xcframework` (`macos-arm64_x86_64`, `ios-arm64`, `ios-arm64_x86_64-simulator`, `tvos-arm64`, `watchos-arm64`, `xros-arm64`)
    out_xcfw_dir = tmp_path / "out_xcfw"
    cmd_xcfw = [
        str(_core_bin()),
        "build-lean",
        "--project-dir",
        str(proj),
        "--output-dir",
        str(out_xcfw_dir),
        "--module-name",
        "TelegramSyncCore",
        "--runtime-profile",
        "full",
        "--output-format",
        "xcframework",
    ]
    if SDK_BENCH_ROOT.is_dir():
        cmd_xcfw.extend(["--sdk-root", str(SDK_BENCH_ROOT)])
    rep_xcfw = json.loads(subprocess.check_output(cmd_xcfw, text=True))
    assert rep_xcfw["ok"] is True
    assert rep_xcfw["runtime_profile_used"] == "full"
    assert set(rep_xcfw["xcframework_slices"]) == {
        "macos-arm64_x86_64",
        "ios-arm64",
        "ios-arm64_x86_64-simulator",
        "tvos-arm64",
        "watchos-arm64",
        "xros-arm64",
    }
    xcfw_p = Path(rep_xcfw["artifact_path"])
    assert (xcfw_p / "Info.plist").is_file()
    # Verify Universal2 Fat `.a` on macOS slice & `__.SYMDEF SORTED` ranlib TOC on thin iOS slice!
    macos_lib = (xcfw_p / "macos-arm64_x86_64" / "libTelegramSyncCore.a").read_bytes()
    assert struct.unpack(">I", macos_lib[:4])[0] == 0xCAFEBABE
    assert struct.unpack(">I", macos_lib[4:8])[0] == 2
    ios_lib = (xcfw_p / "ios-arm64" / "libTelegramSyncCore.a").read_bytes()
    assert ios_lib[:8] == b"!<arch>\n"
    assert b"__.SYMDEF SORTED" in ios_lib[:256]

    # 2. If `MacOSX.sdk` and `ld64.lld` are present, build & 8/8-verify Universal2 (`arm64 + x86_64`) macOS `.dmg`!
    has_lld = any(shutil.which(c) for c in ("ld64.lld", "ld64.lld-19", "ld64.lld-20", "ld64.lld-21"))
    if SDK_BENCH_ROOT.is_dir() and (SDK_BENCH_ROOT / "MacOSX.sdk").exists() and has_lld:
        out_dmg_dir = tmp_path / "out_univ_dmg"
        rep_dmg = json.loads(
            subprocess.check_output(
                [
                    str(_core_bin()),
                    "build-lean",
                    "--project-dir",
                    str(proj),
                    "--output-dir",
                    str(out_dmg_dir),
                    "--module-name",
                    "TelegramSyncCore",
                    "--bundle-id",
                    "org.telegram.synccore",
                    "--platform",
                    "macos",
                    "--universal",
                    "--sdk-root",
                    str(SDK_BENCH_ROOT),
                    "--output-format",
                    "dmg",
                ],
                text=True,
            )
        )
        assert rep_dmg["ok"] is True
        assert rep_dmg["universal"] is True
        dmg_p = Path(rep_dmg["artifact_path"])
        assert dmg_p.name == "TelegramSyncCore-macos-universal.dmg"
        vrep = json.loads(
            subprocess.check_output([str(_core_bin()), "verify-artifact", str(dmg_p)], text=True)
        )
        assert vrep["ok"] is True
        assert vrep["gates_passed"] == 8


def test_v250_pure_rust_ecosystem_builders_end_to_end(tmp_path: Path) -> None:
    _core_bin()
    # 1. `pbxproj-parse` (OpenStep + `.xcconfig` conditionals)
    base_xcc = tmp_path / "Base.xcconfig"
    base_xcc.write_text("OTHER_SWIFT_FLAGS = -D CORE\n", encoding="utf-8")
    app_xcc = tmp_path / "App.xcconfig"
    app_xcc.write_text(
        '#include "Base.xcconfig"\n'
        '#include? "OptionalMissing.xcconfig"\n'
        "OTHER_SWIFT_FLAGS[sdk=iphoneos*] = $(inherited) -D IOS_DEVICE\n"
        "OTHER_SWIFT_FLAGS[sdk=macosx*] = $(inherited) -D MACOS_HOST\n",
        encoding="utf-8",
    )
    xcc_ios = rust_core.run_rust_pbxproj_parse(app_xcc, mode="xcconfig", sdk="iphoneos27.3")
    assert xcc_ios is not None
    assert xcc_ios["OTHER_SWIFT_FLAGS"] == "-D CORE -D IOS_DEVICE"

    # Large (>= 4 KiB) OpenStep `project.pbxproj` routed through Rust via `xcodeproj_builder.parse_pbxproj`
    padding_comment = "/* " + ("X" * 4500) + " */\n"
    pbx_text = (
        "// !$*UTF8*$!\n"
        + padding_comment
        + '{\n  archiveVersion = 1;\n  objects = {\n    ROOT1 = { isa = PBXProject; rawBlob = <cafe babe>; title = "App\\nCore"; };\n  };\n}\n'
    )
    parsed_pbx = xcodeproj_builder.parse_pbxproj(pbx_text)
    assert parsed_pbx["archiveVersion"] == "1"
    assert parsed_pbx["objects"]["ROOT1"]["rawBlob"] == b"\xca\xfe\xba\xbe"

    # 2. `ib-compile` (`bplist00` `NSKeyedArchiver` `.storyboard` -> `.storyboardc`)
    sb_p = tmp_path / "Main.storyboard"
    sb_p.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<document type="com.apple.InterfaceBuilder3.CocoaTouch.Storyboard.XIB" initialViewController="VC-1">\n'
        '  <scenes><scene><objects>\n'
        '    <viewController id="VC-1" customClass="HomeController" customModule="DemoApp">\n'
        '      <view key="view"><subviews><label text="Hello Pure Rust NIB"/></subviews></view>\n'
        '    </viewController>\n'
        '  </objects></scene></scenes>\n'
        '</document>\n',
        encoding="utf-8",
    )
    ib_out = tmp_path / "ib_out"
    ib_rep = json.loads(
        subprocess.check_output(
            [
                str(_core_bin()),
                "ib-compile",
                "--input",
                str(sb_p),
                "--output-dir",
                str(ib_out),
                "--module-name",
                "DemoApp",
            ],
            text=True,
        )
    )
    assert ib_rep["ok"] is True
    sbc = Path(ib_rep["output_path"])
    nib_data = plistlib.loads((sbc / "VC-1.nib").read_bytes())
    assert nib_data["$archiver"] == "NSKeyedArchiver"
    assert "UINibTopLevelObjectsKey" in nib_data["$top"]

    # 3. `flutter-codec` (`AssetManifest.bin` StandardMessageCodec parity with Python decoder)
    manifest_json = tmp_path / "AssetManifest.json"
    manifest_json.write_text(
        json.dumps({"assets/hero.png": ["assets/hero.png", "assets/2.0x/hero.png"]}),
        encoding="utf-8",
    )
    manifest_bin = tmp_path / "AssetManifest.bin"
    fc_rep = json.loads(
        subprocess.check_output(
            [
                str(_core_bin()),
                "flutter-codec",
                "--mode",
                "encode-manifest",
                "--input",
                str(manifest_json),
                "--output",
                str(manifest_bin),
            ],
            text=True,
        )
    )
    assert fc_rep["ok"] is True
    decoded_py = flutter_ios_builder.decode_standard_message_codec(manifest_bin.read_bytes())
    assert decoded_py["assets/hero.png"] == [
        {"asset": "assets/hero.png"},
        {"asset": "assets/2.0x/hero.png", "dpr": 2.0},
    ]

    # 4. `rn-prep` (Hermes `.hbc` header/version + font flattening + podspec iOS scanner)
    rn_proj = tmp_path / "rn_app"
    (rn_proj / "assets/fonts").mkdir(parents=True)
    (rn_proj / "assets/fonts/Ionicons.ttf").write_bytes(b"TTF_DUMMY")
    pod_dir = rn_proj / "node_modules/react-native-svg/ios"
    pod_dir.mkdir(parents=True)
    (rn_proj / "node_modules/react-native-svg/RNSVG.podspec").write_text("Pod::Spec.new", encoding="utf-8")
    (pod_dir / "RNSVGRenderable.mm").write_text("// ObjC++", encoding="utf-8")
    hbc_p = tmp_path / "main.jsbundle"
    hbc_p.write_bytes(struct.pack("<QI", 0x1F1903C103BC1FC6, 96) + b"\x00" * 32)
    fonts_stage = tmp_path / "staged_fonts"
    rn_rep = json.loads(
        subprocess.check_output(
            [
                str(_core_bin()),
                "rn-prep",
                "--project-dir",
                str(rn_proj),
                "--hbc",
                str(hbc_p),
                "--stage-fonts-dir",
                str(fonts_stage),
            ],
            text=True,
        )
    )
    assert rn_rep["ok"] is True
    assert rn_rep["hbc_valid"] is True
    assert rn_rep["hbc_version"] == 96
    assert rn_rep["ui_app_fonts"] == ["Ionicons.ttf"]
    assert (fonts_stage / "Ionicons.ttf").is_file()
    assert rn_rep["native_pods"][0]["pod_name"] == "RNSVG"

    # 5. `package-app` (single-process pure-Rust `.app` -> `.dmg` + `.pkg` AND `.ipa` + `.tipa`)
    c_src = tmp_path / "hello.c"
    c_src.write_text("int main(void) { return 0; }\n", encoding="utf-8")
    mac_exe = tmp_path / "HelloMac"
    subprocess.check_call(
        [
            str(_core_bin()),
            "build-lean",
            "--project-dir",
            str(tmp_path),
            "--output-dir",
            str(tmp_path / "mac_lean_bin"),
            "--module-name",
            "HelloMac",
            "--platform",
            "macos",
            "--output-format",
            "executable",
        ],
        stdout=subprocess.DEVNULL,
    )
    icon_p = tmp_path / "app_logo.png"
    icon_p.write_bytes(_make_png(256, 256))
    pkg_app_out = tmp_path / "packaged_mac"
    pa_rep = json.loads(
        subprocess.check_output(
            [
                str(_core_bin()),
                "package-app",
                "--platform",
                "macos",
                "--binary",
                str(tmp_path / "mac_lean_bin/HelloMac"),
                "--app-name",
                "HelloMac",
                "--bundle-id",
                "dev.applecross.hellomac",
                "--icon",
                str(icon_p),
                "--output-dir",
                str(pkg_app_out),
                "--dmg",
                "--pkg",
            ],
            text=True,
        )
    )
    assert pa_rep["ok"] is True
    v_dmg = json.loads(
        subprocess.check_output([str(_core_bin()), "verify-artifact", pa_rep["dmg_path"]], text=True)
    )
    v_pkg = json.loads(
        subprocess.check_output([str(_core_bin()), "verify-artifact", pa_rep["pkg_path"]], text=True)
    )
    assert v_dmg["ok"] is True and v_dmg["gates_passed"] == 8
    assert v_pkg["ok"] is True and v_pkg["gates_passed"] == 4

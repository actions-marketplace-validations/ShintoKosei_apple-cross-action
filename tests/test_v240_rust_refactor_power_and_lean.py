# SPDX-License-Identifier: Apache-2.0
"""Regression tests for v3.0.0:
1. Power-drain fixes P1-P6 (0 Hz blocking gpu-daemon, GPU arena hibernation, CUDA blocking sync,
   Vulkan VkFence interrupt wait, iOS SceneBridge background render pause, zero-Python CLI fast-path).
2. Python -> Pure-Rust core refactors (`icon-gen`, `car-compile`, `pkg-pack`, `xcframework-pack`, `verify-artifact`).
3. Stage 4 x86_64 SHA-NI / ARMv8 FEAT_SHA256 + Single-Copy In-Place 64B Vector-Skip DFA + Header VFS cache.
4. Native Lean 4 (`build-lean`, Language #15, Telegram-iOS SyncCore architecture) -> signed .dmg, .ipa, .a, & .xcframework.
"""

from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import time
import zlib
from pathlib import Path

import pytest

from src.ios_scene_bridge import IOS_SCENE_BRIDGE_OBJC_SRC
from src.rust_core import get_rust_core_binary

REPO_ROOT = Path(__file__).resolve().parents[1]


def _core_bin() -> Path:
    b = get_rust_core_binary()
    if b is None or not b.is_file():
        pytest.skip("apple-cross-core disabled or unavailable")
    return b


def _make_test_png(width: int, height: int) -> bytes:
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        for x in range(width):
            raw.extend(((x * 7) & 0xFF, (y * 11) & 0xFF, ((x ^ y) * 5) & 0xFF, 220))
    idat = zlib.compress(bytes(raw), 6)

    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def test_v240_version_and_38_subcommands() -> None:
    out = subprocess.check_output([str(_core_bin()), "version"], text=True)
    data = json.loads(out)
    assert data["version"] == "3.0.1"
    assert data["schema_version"] == 40
    subs = set(data["subcommands"])
    for expected in (
        "icon-gen",
        "car-compile",
        "pkg-pack",
        "xcframework-pack",
        "verify-artifact",
        "build-lean",
        "gpu-direct-link",
        "gpu-daemon",
    ):
        assert expected in subs, f"Missing v3.0.0 subcommand {expected} in {subs}"
    assert len(subs) >= 38


def test_v240_pure_rust_icon_gen_car_compile_and_pkg_pack(tmp_path: Path) -> None:
    src_png = tmp_path / "logo.png"
    src_png.write_bytes(_make_test_png(256, 256))

    # 1. Pure-Rust macOS .icns
    out_icns = tmp_path / "AppIcon.icns"
    rep_icns = json.loads(
        subprocess.check_output(
            [str(_core_bin()), "icon-gen", "--mode", "icns", "--input", str(src_png), "--output", str(out_icns)],
            text=True,
        )
    )
    assert rep_icns["ok"] is True
    raw_icns = out_icns.read_bytes()
    assert raw_icns[:4] == b"icns"
    assert struct.unpack(">I", raw_icns[4:8])[0] == len(raw_icns)

    # 2. Pure-Rust iOS 6-size opaque RGB SpringBoard icons (`color_type == 2`)
    ios_icons_dir = tmp_path / "ios_icons"
    rep_ios = json.loads(
        subprocess.check_output(
            [str(_core_bin()), "icon-gen", "--mode", "ios", "--input", str(src_png), "--output", str(ios_icons_dir)],
            text=True,
        )
    )
    assert rep_ios["ok"] is True
    icon_2x = (ios_icons_dir / "AppIcon60x60@2x.png").read_bytes()
    assert icon_2x[:8] == b"\x89PNG\r\n\x1a\n"
    w, h, depth, ctype = struct.unpack(">IIBB", icon_2x[16:26])
    assert (w, h, depth, ctype) == (120, 120, 8, 2)  # Opaque 24-bit RGB!

    # 3. Pure-Rust `.xcassets` -> `Assets.car` + `GeneratedAssetSymbols.swift`
    xc = tmp_path / "Assets.xcassets"
    cset = xc / "BrandPrimary.colorset"
    cset.mkdir(parents=True)
    (cset / "Contents.json").write_text(
        json.dumps(
            {
                "colors": [
                    {
                        "idiom": "universal",
                        "color": {
                            "color-space": "display-p3",
                            "components": {"red": "0.10", "green": "0.72", "blue": "0.45", "alpha": "1.0"},
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    iset = xc / "HeroBanner.imageset"
    iset.mkdir(parents=True)
    (iset / "hero@2x.png").write_bytes(_make_test_png(64, 64))
    (iset / "Contents.json").write_text(
        json.dumps({"images": [{"idiom": "universal", "scale": "2x", "filename": "hero@2x.png"}]}),
        encoding="utf-8",
    )
    car_out_dir = tmp_path / "car_out"
    swift_sym = tmp_path / "GeneratedAssetSymbols.swift"
    rep_car = json.loads(
        subprocess.check_output(
            [
                str(_core_bin()),
                "car-compile",
                "--xcassets",
                str(xc),
                "--output-dir",
                str(car_out_dir),
                "--platform",
                "ios",
                "--swift-symbols-out",
                str(swift_sym),
            ],
            text=True,
        )
    )
    assert rep_car["ok"] is True
    assert rep_car["rendition_count"] == 2
    car_bytes = (car_out_dir / "Assets.car").read_bytes()
    assert car_bytes[:8] == b"BOMStore"
    assert b"CTAR" in car_bytes
    assert "brandPrimary" in swift_sym.read_text(encoding="utf-8")
    assert "heroBanner" in swift_sym.read_text(encoding="utf-8")

    # 4. Pure-Rust macOS Flat `.pkg` + pure-Rust `verify-artifact`
    app_dir = tmp_path / "DemoPlugin.clap"
    (app_dir / "Contents" / "MacOS").mkdir(parents=True)
    (app_dir / "Contents" / "MacOS" / "DemoPlugin").write_bytes(b"binary_placeholder")
    out_pkg = tmp_path / "DemoPlugin.pkg"
    rep_pkg = json.loads(
        subprocess.check_output(
            [
                str(_core_bin()),
                "pkg-pack",
                "--source",
                str(app_dir),
                "--output",
                str(out_pkg),
                "--bundle-id",
                "com.example.demoplugin",
                "--version",
                "3.0.0",
                "--install-location",
                "/Library/Audio/Plug-Ins/CLAP",
            ],
            text=True,
        )
    )
    assert rep_pkg["ok"] is True
    v_pkg = json.loads(
        subprocess.check_output([str(_core_bin()), "verify-artifact", str(out_pkg)], text=True)
    )
    assert v_pkg["ok"] is True
    assert v_pkg["gates_passed"] == 4


def test_v240_lean4_synccore_end_to_end_dmg_ipa_and_xcframework(tmp_path: Path) -> None:
    """Verify Telegram-iOS style Lean 4 SyncCore -> GPU C99 Mega-Batch + Zero-lld Direct Link -> .dmg, .ipa, .a, .xcframework."""
    lean_proj = tmp_path / "TelegramSyncCore"
    lean_proj.mkdir()

    # Authentic Lean-4-emitted C representation of a state-sync kernel using tagged scalars & FBIP exclusive constructor reuse
    sync_c = r"""#include "lean/lean.h"

/* SyncState := mk (pts : Nat) (qts : Nat) (unread : Nat) */
LEAN_EXPORT lean_obj_res tg_sync_mk_state(lean_obj_arg pts, lean_obj_arg qts, lean_obj_arg unread) {
    lean_object * st = lean_alloc_ctor(0, 3, 0);
    lean_ctor_set(st, 0, pts);
    lean_ctor_set(st, 1, qts);
    lean_ctor_set(st, 2, unread);
    return st;
}

/* Theorem-backed monotonic PTS step with Lean 4 FBIP (Functional-But-In-Place) exclusive reuse */
LEAN_EXPORT lean_obj_res tg_sync_apply_pts(lean_obj_arg st, lean_obj_arg delta_pts, lean_obj_arg delta_unread) {
    size_t cur_pts = lean_unbox(lean_ctor_get(st, 0));
    size_t cur_qts = lean_unbox(lean_ctor_get(st, 1));
    size_t cur_unr = lean_unbox(lean_ctor_get(st, 2));
    size_t step_p = lean_unbox(delta_pts);
    size_t step_u = lean_unbox(delta_unread);
    size_t next_pts = cur_pts + step_p;
    size_t next_unr = cur_unr + step_u;

    if (lean_is_exclusive(st)) {
        lean_ctor_set(st, 0, lean_box(next_pts));
        lean_ctor_set(st, 2, lean_box(next_unr));
        return st;
    } else {
        lean_dec(st);
        return tg_sync_mk_state(lean_box(next_pts), lean_box(cur_qts), lean_box(next_unr));
    }
}

LEAN_EXPORT int tg_sync_verify_invariant(b_lean_obj_arg st, size_t expected_pts) {
    size_t actual = lean_unbox(lean_ctor_get(st, 0));
    return actual == expected_pts ? 1 : 0;
}

int main(void) {
    lean_object * st = tg_sync_mk_state(lean_box(100), lean_box(50), lean_box(3));
    st = tg_sync_apply_pts(st, lean_box(42), lean_box(7));
    int ok = tg_sync_verify_invariant(st, (size_t)142);
    lean_dec(st);
    return ok ? 0 : 1;
}
"""
    (lean_proj / "SyncCore.c").write_text(sync_c, encoding="utf-8")

    # 1. Build signed macOS .dmg via 100% pure-GPU C99 + Zero-lld Direct Linker!
    out_mac = tmp_path / "out_macos"
    rep_dmg = json.loads(
        subprocess.check_output(
            [
                str(_core_bin()),
                "build-lean",
                "--project-dir",
                str(lean_proj),
                "--output-dir",
                str(out_mac),
                "--module-name",
                "TelegramSyncCore",
                "--bundle-id",
                "org.telegram.synccore.lean",
                "--platform",
                "macos",
                "--output-format",
                "dmg",
            ],
            text=True,
        )
    )
    assert rep_dmg["ok"] is True
    assert rep_dmg["pure_gpu_c_units"] == 2  # Both lean_rt_nano.c AND SyncCore.c compiled 100% on GPU C99!
    assert rep_dmg["zero_lld_direct_linked"] is True
    assert "tg_sync_apply_pts" in rep_dmg["exported_symbols"]
    assert Path(rep_dmg["bridge_header_path"]).is_file()
    assert Path(rep_dmg["modulemap_path"]).is_file()
    assert Path(rep_dmg["swift_bridge_path"]).is_file()

    # Verify all 8 mountless DMG gates in pure Rust!
    v_dmg = json.loads(
        subprocess.check_output([str(_core_bin()), "verify-artifact", rep_dmg["artifact_path"]], text=True)
    )
    assert v_dmg["ok"] is True, f"Lean DMG failed gates: {v_dmg}"
    assert v_dmg["gates_passed"] == 8

    # 2. Build signed iOS .ipa via 100% pure-GPU C99 + Zero-lld Direct Linker!
    out_ios = tmp_path / "out_ios"
    rep_ipa = json.loads(
        subprocess.check_output(
            [
                str(_core_bin()),
                "build-lean",
                "--project-dir",
                str(lean_proj),
                "--output-dir",
                str(out_ios),
                "--module-name",
                "TelegramSyncCore",
                "--bundle-id",
                "org.telegram.synccore.lean",
                "--platform",
                "ios",
                "--output-format",
                "ipa",
            ],
            text=True,
        )
    )
    assert rep_ipa["ok"] is True
    assert rep_ipa["pure_gpu_c_units"] == 2
    assert rep_ipa["zero_lld_direct_linked"] is True

    v_ipa = json.loads(
        subprocess.check_output([str(_core_bin()), "verify-artifact", rep_ipa["artifact_path"]], text=True)
    )
    assert v_ipa["ok"] is True, f"Lean IPA failed gates: {v_ipa}"
    assert v_ipa["gates_passed"] == 5

    # 3. Build macOS + iOS static `.a` slices and assemble multi-platform `.xcframework` in pure Rust!
    lib_mac_dir = tmp_path / "lib_mac"
    lib_ios_dir = tmp_path / "lib_ios"
    r_lm = json.loads(
        subprocess.check_output(
            [
                str(_core_bin()),
                "build-lean",
                "--project-dir",
                str(lean_proj),
                "--output-dir",
                str(lib_mac_dir),
                "--module-name",
                "TelegramSyncCore",
                "--platform",
                "macos",
                "--output-format",
                "staticlib",
            ],
            text=True,
        )
    )
    r_li = json.loads(
        subprocess.check_output(
            [
                str(_core_bin()),
                "build-lean",
                "--project-dir",
                str(lean_proj),
                "--output-dir",
                str(lib_ios_dir),
                "--module-name",
                "TelegramSyncCore",
                "--platform",
                "ios",
                "--output-format",
                "staticlib",
            ],
            text=True,
        )
    )
    xcfw_out = tmp_path / "TelegramSyncCore.xcframework"
    rep_xcfw = json.loads(
        subprocess.check_output(
            [
                str(_core_bin()),
                "xcframework-pack",
                "--output",
                str(xcfw_out),
                "--headers",
                str(lib_ios_dir),
                "--slice",
                f"macos={r_lm['artifact_path']}",
                "--slice",
                f"ios={r_li['artifact_path']}",
            ],
            text=True,
        )
    )
    assert rep_xcfw["ok"] is True
    assert rep_xcfw["slice_count"] == 2
    assert (xcfw_out / "Info.plist").is_file()


def test_v240_power_drain_zero_wakeup_daemon_and_gpu_hibernation(tmp_path: Path) -> None:
    """Verify P1 (0.0 Hz idle polling vs 500 Hz) & P2 (automatic GPU arena hibernation keeping RAM cache warm)."""
    state_file = tmp_path / "daemon_power_test.json"
    env = {
        **os.environ,
        "APPLE_CROSS_DAEMON_STATE": str(state_file),
        "APPLE_CROSS_GPU_HIBERNATE_SEC": "1",
    }
    try:
        start_out = json.loads(
            subprocess.check_output(
                [str(_core_bin()), "gpu-daemon", "start", "--gpu-backend", "vulkan", "--idle-timeout-sec", "30"],
                env=env,
                text=True,
            )
        )
        assert start_out["ok"] is True
        pid = int(start_out["pid"])

        def read_ctxt_switches(target_pid: int) -> int:
            status_p = Path(f"/proc/{target_pid}/status")
            if not status_p.is_file():
                return 0
            total = 0
            for line in status_p.read_text(encoding="utf-8").splitlines():
                if line.startswith(("voluntary_ctxt_switches:", "nonvoluntary_ctxt_switches:")):
                    total += int(line.split(":", 1)[1].strip())
            return total

        # Wait 1.3s so the 1s auto-hibernation fires, then measure idle wakeups over a clean 0.8s idle window
        time.sleep(1.3)
        c0 = read_ctxt_switches(pid)
        time.sleep(0.8)
        c1 = read_ctxt_switches(pid)
        # Legacy 500 Hz (2ms sleep) caused ~400 context switches in 0.8s; event-driven blocking accept causes 0..2!
        assert (c1 - c0) <= 5, f"Expected ~0 idle context switches, saw {c1 - c0}"

        st = json.loads(
            subprocess.check_output([str(_core_bin()), "gpu-daemon", "status"], env=env, text=True)
        )
        assert st["ok"] is True
        assert st["idle_polling_hz"] == 0.0
        assert st["gpu_hibernated"] is True
        assert st["gpu_arena_bytes"] == 0
    finally:
        subprocess.run([str(_core_bin()), "gpu-daemon", "stop"], env=env, capture_output=True, check=False)


def test_v240_p5_ios_scene_bridge_background_render_pause_compiles_werror(tmp_path: Path) -> None:
    """Verify P5 background render-loop pause (`_acsbSetViewTreeRenderPaused`) is present and compiles -Werror clean."""
    assert "_acsbSetViewTreeRenderPaused(self.window, YES);" in IOS_SCENE_BRIDGE_OBJC_SRC
    assert "_acsbSetViewTreeRenderPaused(self.window, NO);" in IOS_SCENE_BRIDGE_OBJC_SRC
    assert "stopRendering" in IOS_SCENE_BRIDGE_OBJC_SRC

    clang = shutil.which("clang-19") or shutil.which("clang")
    ios_sdk = None
    for cand in (
        REPO_ROOT.parents[1] / "v125_lab/sdks/iPhoneOS.sdk",
        REPO_ROOT / ".apple-sdks/iPhoneOS.sdk",
    ):
        if cand.is_dir():
            ios_sdk = cand
            break
    if clang and ios_sdk:
        src_m = tmp_path / "scene_bridge_p5.m"
        out_o = tmp_path / "scene_bridge_p5.o"
        src_m.write_text(IOS_SCENE_BRIDGE_OBJC_SRC, encoding="utf-8")
        subprocess.check_call(
            [
                clang,
                "-target",
                "arm64-apple-ios16.0",
                "-isysroot",
                str(ios_sdk),
                "-fobjc-arc",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                str(src_m),
                "-o",
                str(out_o),
            ]
        )
        assert out_o.is_file()

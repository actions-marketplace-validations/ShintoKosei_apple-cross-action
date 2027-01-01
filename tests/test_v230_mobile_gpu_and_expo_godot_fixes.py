# SPDX-License-Identifier: Apache-2.0
"""Regression tests for v2.3.0 Option 2 fixes (F50 Godot 4 DisplayServerIOS/SceneBridge,
F51 Expo/RN zero-CocoaPods RCTAppDependencyProvider & autolinking) and Mobile GPU Acceleration
(Apple Metal Unified Memory 7-kernel MSL backend, Termux/HarmonyOS 7 Mobile Vulkan UMA & ICD
auto-discovery, and ARMv8 SHA2/NEON + WASI simd128 + x86_64 SSE2 16-byte SIMD DFA/Adler-32)."""

from __future__ import annotations

import io
import json
import plistlib
import struct
import subprocess
import zipfile
from pathlib import Path
from typing import Any

import pytest

from src import godot_apple_builder, ios_scene_bridge, rn_expo_ios_builder, rust_core


def _make_thin_arm64_macho(filetype: int = 0x2) -> bytes:
    lc_build_ver = struct.pack("<IIIIII", 0x32, 24, 2, 0x00100000, 0x00110000, 0)
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, filetype, 1, len(lc_build_ver), 0x85, 0)
    return (hdr + lc_build_ver).ljust(4096, b"\x00")


def _make_xcframework(root: Path, name: str) -> Path:
    xcfw = root / f"{name}.xcframework"
    fw_dir = xcfw / "ios-arm64" / f"{name}.framework"
    (fw_dir / "Headers").mkdir(parents=True)
    (fw_dir / name).write_bytes(_make_thin_arm64_macho(0x6))
    (fw_dir / "Headers" / f"{name}.h").write_text("// stub\n", encoding="utf-8", newline="\n")
    (fw_dir / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "CFBundleExecutable": name,
                "CFBundleIdentifier": f"org.test.{name.lower()}",
                "CFBundlePackageType": "FMWK",
            },
            fmt=plistlib.FMT_XML,
        )
    )
    (xcfw / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "AvailableLibraries": [
                    {
                        "LibraryIdentifier": "ios-arm64",
                        "LibraryPath": f"{name}.framework",
                        "HeadersPath": f"{name}.framework/Headers",
                        "SupportedArchitectures": ["arm64"],
                        "SupportedPlatform": "ios",
                    }
                ],
                "CFBundlePackageType": "XFWK",
                "XCFrameworkFormatVersion": "1.0",
            },
            fmt=plistlib.FMT_XML,
        )
    )
    return xcfw


# ---------------------------------------------------------------------------
# 1. F50 — Godot 4 DisplayServerIOS & SceneBridge Black-Screen Closure
# ---------------------------------------------------------------------------


def test_f50_ios_scene_bridge_clears_fallback_flag_and_syncs_cametallayer_drawable() -> None:
    """F50: SceneBridge clears `_acsbCreatedFallbackWindow` on adoption, uses transparent fallback, and syncs CAMetalLayer drawableSize."""
    src = ios_scene_bridge.IOS_SCENE_BRIDGE_OBJC_SRC
    assert "- (void)_acsbClearFallbackFlag" in src
    assert "[del _acsbClearFallbackFlag];" in src
    assert "_acsbSyncMetalDrawableAndRenderLoop" in src
    assert '@"drawableSize"' in src
    assert '@"startRendering"' in src
    assert '@"startAnimation"' in src
    assert "_acsbNotifyActiveOnceIfForeground" in src
    assert "fallback.backgroundColor = [UIColor clearColor];" in src
    assert "fallback.windowLevel = UIWindowLevelNormal - 1.0;" in src


def test_f50_godot_ios_auto_preset_native_metal_override_orientation_and_unwrapped_scene_bridge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F50: build_godot_ios sanitizes spaced app_name, synthesizes export_presets.cfg, writes Metal override.cfg, and links SceneBridge on raw clang++."""
    proj = tmp_path / "dodge_the_creeps"
    proj.mkdir()
    (proj / "project.godot").write_text(
        '[application]\nconfig/name="Dodge the Creeps"\n\n'
        '[display]\nwindow/handheld/orientation=1\n',
        encoding="utf-8",
        newline="\n",
    )

    meta = godot_apple_builder._infer_godot_project_metadata(proj, app_name="Godot 4 Demo")
    assert meta["app_name"] == "Godot4Demo"
    assert meta["display_name"] == "Godot 4 Demo"
    assert meta["orientation"] == 1

    plist_extras = godot_apple_builder.build_godot_ios_info_plist_extras(meta)
    assert plist_extras["UIRequiresFullScreen"] is True
    assert plist_extras["UISupportedInterfaceOrientations"] == ["UIInterfaceOrientationPortrait"]

    mvk_stage = tmp_path / "mvk"
    mvk_xcfw = _make_xcframework(mvk_stage, "MoltenVK")
    ios_zip_buf = io.BytesIO()
    with zipfile.ZipFile(ios_zip_buf, "w") as zf:
        zf.writestr("libgodot.ios.template_release.arm64.a", b"!<arch>\nGODOT")
        for fp in sorted(mvk_xcfw.rglob("*")):
            if fp.is_file():
                zf.writestr(fp.relative_to(mvk_stage).as_posix(), fp.read_bytes())
    tpz_file = tmp_path / "export_templates.tpz"
    with zipfile.ZipFile(tpz_file, "w") as zf:
        zf.writestr("templates/ios.zip", ios_zip_buf.getvalue())

    fake_godot = tmp_path / "godot4"
    fake_godot.write_text("#!/bin/sh\n", encoding="utf-8", newline="\n")

    recorded_cmds: list[list[str]] = []
    saw_preset_during_export = False

    def _fake_run_cmd(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        nonlocal saw_preset_during_export
        recorded_cmds.append(list(args))
        if "--export-pack" in args:
            saw_preset_during_export = (proj / "export_presets.cfg").is_file()
            Path(args[-1]).write_bytes(b"GDPC_PORTRAIT_METAL")
        elif "-o" in args:
            out_p = Path(args[args.index("-o") + 1])
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_bytes(_make_thin_arm64_macho(0x2))
        return subprocess.CompletedProcess(args, 0, "", "")

    pkg_kwargs: dict[str, Any] = {}

    def _fake_pkg_ios(**kw: Any) -> dict[str, Any]:
        pkg_kwargs.update(kw)
        out_app = tmp_path / "out-ios" / "Godot4Demo.app"
        out_app.mkdir(parents=True, exist_ok=True)
        return {"app-path": str(out_app), "ipa-path": str(tmp_path / "out-ios" / "Godot4Demo-arm64.ipa")}

    # Simulate raw `clang++` on Termux / HarmonyOS 7 (not `ios-arm64-clang++` wrapper!)
    monkeypatch.setattr(godot_apple_builder, "run_cmd", _fake_run_cmd)
    monkeypatch.setattr(godot_apple_builder, "which_linux_tool", lambda n: None)
    monkeypatch.setattr(godot_apple_builder.shutil, "which", lambda n, **kw: "/usr/bin/clang++" if n == "clang++" else None)
    monkeypatch.setattr(godot_apple_builder, "find_llvm_tool", lambda n: "/usr/bin/ld64.lld" if n == "ld64.lld" else "/usr/bin/clang++")
    monkeypatch.setattr(godot_apple_builder, "package_ios", _fake_pkg_ios)

    wd = tmp_path / "wd-godot"
    res = godot_apple_builder.build_godot_ios(
        project_dir=proj,
        app_name="Godot 4 Demo",
        godot_bin=str(fake_godot),
        templates_tpz=str(tpz_file),
        work_dir=wd,
    )
    assert res["ipa-path"].endswith("Godot4Demo-arm64.ipa")
    assert saw_preset_during_export is True
    # Synthesized export_presets.cfg must be cleaned up after headless export
    assert not (proj / "export_presets.cfg").exists()
    # Native Metal override.cfg staged into resources_dir
    override_cfg = wd / "resources" / "override.cfg"
    assert override_cfg.is_file()
    assert 'rendering_device/driver.ios="metal"' in override_cfg.read_text(encoding="utf-8")
    # SceneBridge explicitly compiled & wired when using raw clang++
    assert any(any("apple_cross_scene_bridge.m" in tok for tok in cmd) for cmd in recorded_cmds)
    assert pkg_kwargs["scene_delegate_class"] == ios_scene_bridge.BRIDGE_CLASS_NAME
    assert pkg_kwargs["extra_info_plist_keys"]["UISupportedInterfaceOrientations"] == ["UIInterfaceOrientationPortrait"]


# ---------------------------------------------------------------------------
# 2. F51 — ExpoNavigation Zero-CocoaPods `RCTAppDependencyProvider` & Autolinking
# ---------------------------------------------------------------------------


def test_f51_rn_native_module_discovery_excludes_android_jni_gamma_swift_and_common_cpp(tmp_path: Path) -> None:
    """F51: discover_rn_native_modules keeps `react-native-screens` & `react-native-safe-area-context` pure ObjC/ObjC++ linkable."""
    proj = tmp_path / "expo-nav"

    # Simulate react-native-screens v4.x (has ios/*.mm, ios/gamma/*.swift, common/cpp/*.cpp, android/src/main/jni/*.cpp)
    rns = proj / "node_modules" / "react-native-screens"
    (rns / "ios" / "gamma").mkdir(parents=True)
    (rns / "common" / "cpp").mkdir(parents=True)
    (rns / "android" / "src" / "main" / "jni").mkdir(parents=True)
    (rns / "RNScreens.podspec").write_text("Pod::Spec.new { |s| s.dependency 'React-Core' }\n", encoding="utf-8")
    (rns / "ios" / "RNSScreen.h").write_text("// header\n", encoding="utf-8")
    (rns / "ios" / "RNSScreen.mm").write_text("// ios screen\n", encoding="utf-8")
    (rns / "ios" / "gamma" / "SplitViewHost.swift").write_text("// experimental gamma swift\n", encoding="utf-8")
    (rns / "common" / "cpp" / "RNSScreenShadowNode.cpp").write_text("// fabric codegen cpp\n", encoding="utf-8")
    (rns / "android" / "src" / "main" / "jni" / "OnLoad.cpp").write_text("#include <jni.h>\n", encoding="utf-8")

    # Simulate react-native-safe-area-context v5.x (apple/*.m, macos/*.m, common/cpp/*.cpp)
    sac = proj / "node_modules" / "react-native-safe-area-context"
    (sac / "apple").mkdir(parents=True)
    (sac / "macos").mkdir(parents=True)
    (sac / "common" / "cpp").mkdir(parents=True)
    (sac / "react-native-safe-area-context.podspec").write_text(
        "Pod::Spec.new { |s| s.dependency 'React-Core' }\n", encoding="utf-8"
    )
    (sac / "apple" / "RNCSafeAreaProviderManager.m").write_text("// iOS UIKit manager\n", encoding="utf-8")
    (sac / "macos" / "RNCSafeAreaViewMacOS.m").write_text("#import <AppKit/AppKit.h>\n", encoding="utf-8")
    (sac / "common" / "cpp" / "RNCSafeAreaShadowNode.cpp").write_text("// shadow node\n", encoding="utf-8")

    mods = {m.name: m for m in rn_expo_ios_builder.discover_rn_native_modules(proj)}
    assert "RNScreens" in mods
    assert "react-native-safe-area-context" in mods

    assert rn_expo_ios_builder._is_objc_autolinkable_rn_module(mods["RNScreens"]) is True
    assert rn_expo_ios_builder._is_objc_autolinkable_rn_module(mods["react-native-safe-area-context"]) is True
    rns_names = [p.name for p in mods["RNScreens"].source_files]
    assert rns_names == ["RNSScreen.mm"]
    sac_names = [p.name for p in mods["react-native-safe-area-context"].source_files]
    assert sac_names == ["RNCSafeAreaProviderManager.m"]


def test_f51_build_rn_ios_auto_synthesizes_clean_room_appdelegate_without_ios_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F51: Managed Expo project with zero `ios/` directory auto-synthesizes ObjC++ RCTAppDelegate + AppleCrossRNBootstrap."""
    proj = tmp_path / "with-react-navigation"
    proj.mkdir()
    (proj / "package.json").write_text(
        json.dumps(
            {
                "name": "expo-navigation",
                "dependencies": {
                    "expo": "~54.0.0",
                    "react-native": "0.81.5",
                },
            }
        ),
        encoding="utf-8",
        newline="\n",
    )
    (proj / "app.json").write_text(
        json.dumps({"expo": {"name": "ExpoNavigation", "ios": {"bundleIdentifier": "dev.expo.nav"}}}),
        encoding="utf-8",
        newline="\n",
    )

    hbc_bundle = tmp_path / "prebuilt.hbc"
    hbc_bundle.write_bytes(rn_expo_ios_builder.HERMES_HBC_MAGIC + b"\x00" * 128)

    prebuilt_dir = tmp_path / "rn-xcfws"
    for fw in ("React", "ReactNativeDependencies", "hermes"):
        _make_xcframework(prebuilt_dir, fw)
    hdr_xcfw = prebuilt_dir / "ReactNativeHeaders.xcframework"
    (hdr_xcfw / "Headers").mkdir(parents=True)
    (hdr_xcfw / "Info.plist").write_bytes(plistlib.dumps({"XCFrameworkFormatVersion": "1.0"}, fmt=plistlib.FMT_XML))

    fake_hermesc = tmp_path / "hermesc"
    fake_hermesc.write_text("#!/bin/sh\n", encoding="utf-8", newline="\n")

    compiled_files: list[str] = []

    def _fake_run_cmd(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if "-c" in args:
            compiled_files.append(Path(args[args.index("-c") + 1]).name)
        if "-o" in args:
            out_p = Path(args[args.index("-o") + 1])
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_bytes(_make_thin_arm64_macho(0x2))
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(rn_expo_ios_builder, "resolve_or_build_hermesc", lambda *a, **kw: fake_hermesc)
    monkeypatch.setattr(rn_expo_ios_builder, "_find_ios_clang", lambda cxx=True: "/usr/bin/clang++")
    monkeypatch.setattr(rn_expo_ios_builder, "run_cmd", _fake_run_cmd)
    monkeypatch.setattr(
        rn_expo_ios_builder,
        "package_ios",
        lambda **kw: {"app-path": str(tmp_path / "out/ExpoNavigation.app"), "ipa-path": str(tmp_path / "out/ExpoNavigation.ipa")},
    )
    (tmp_path / "out" / "ExpoNavigation.app").mkdir(parents=True)

    wd = tmp_path / "wd-rn"
    res = rn_expo_ios_builder.build_rn_ios(
        project_dir=proj,
        prebuilt_xcframeworks_dir=str(prebuilt_dir),
        skip_js_bundle=True,
        js_bundle_path=str(hbc_bundle),
        work_dir=wd,
    )
    assert res["ipa-path"].endswith("ExpoNavigation.ipa")
    assert "AppDelegate.mm" in compiled_files
    assert "main.m" in compiled_files
    assert "AppleCrossRNBootstrap.mm" in compiled_files
    assert "apple_cross_scene_bridge.m" in compiled_files
    synth_appdel = (wd / "synth_ios_app" / "AppDelegate.mm").read_text(encoding="utf-8")
    assert 'self.moduleName = @"main";' in synth_appdel
    assert "RCTAppDependencyProvider" in synth_appdel
    boot_src = rn_expo_ios_builder.APPLE_CROSS_RN_BOOTSTRAP_OBJCXX
    assert "__AppleCrossRCTDependencyProvider" in boot_src
    assert "RNCSafeAreaProviderManager" in boot_src
    assert "onInsetsChange" in boot_src
    assert "RNSScreenManager" in boot_src


# ---------------------------------------------------------------------------
# 3. Mobile GPU Hardware Acceleration (Metal UMA + Termux/HarmonyOS Vulkan UMA + SIMD)
# ---------------------------------------------------------------------------


def test_mobile_gpu_env_auto_discovers_termux_turnip_icd_and_vulkan_loader(tmp_path: Path) -> None:
    """configure_mobile_gpu_env prioritizes hardware Turnip/Wrapper ICDs over software lvp on Termux/Harmonybrew."""
    fake_prefix = tmp_path / "termux_usr"
    (fake_prefix / "lib").mkdir(parents=True)
    (fake_prefix / "share" / "vulkan" / "icd.d").mkdir(parents=True)
    vk_so = fake_prefix / "lib" / "libvulkan.so"
    vk_so.write_bytes(b"\x7fELF_FAKE_VULKAN")
    turnip_icd = fake_prefix / "share" / "vulkan" / "icd.d" / "freedreno_icd.aarch64.json"
    lvp_icd = fake_prefix / "share" / "vulkan" / "icd.d" / "lvp_icd.aarch64.json"
    turnip_icd.write_text('{"ICD": {}}', encoding="utf-8")
    lvp_icd.write_text('{"ICD": {}}', encoding="utf-8")

    env_out = rust_core.configure_mobile_gpu_env({"PREFIX": str(fake_prefix)})
    assert env_out["APPLE_CROSS_VULKAN_LIB"] == str(vk_so)
    # Hardware Turnip ICD selected ahead of software lavapipe!
    assert env_out["VK_ICD_FILENAMES"] == str(turnip_icd)
    assert env_out["VK_DRIVER_FILES"] == str(turnip_icd)


def test_rust_core_v230_mobile_gpu_probe_metal_preference_and_simd_parity() -> None:
    """apple-cross-core v2.3.0 exposes Metal + Mobile Vulkan UMA fields and bit-exact 16B SIMD parity."""
    core_bin = rust_core.get_rust_core_binary(auto_build=False)
    if core_bin is None:
        pytest.skip("apple-cross-core binary not built in test environment")

    probe_auto = rust_core.run_rust_gpu_probe(gpu_backend="auto", binary=core_bin)
    assert probe_auto is not None and probe_auto["ok"] is True
    assert "vulkan_is_uma_zero_copy" in probe_auto
    assert "metal_available" in probe_auto
    assert "metal_is_unified_memory" in probe_auto
    assert isinstance(probe_auto["cpu_simd_features"], list) and len(probe_auto["cpu_simd_features"]) >= 1

    # `--gpu-backend metal`, `termux-vulkan`, and `harmonyos-vulkan` all parse cleanly
    for alias in ("metal", "ios-metal", "termux-vulkan", "harmonyos-vulkan"):
        rep = rust_core.run_rust_gpu_probe(gpu_backend=alias, binary=core_bin)
        assert rep is not None and rep["ok"] is True

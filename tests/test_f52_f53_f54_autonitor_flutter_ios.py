# SPDX-License-Identifier: Apache-2.0
"""End-to-end verification for F52 (out-of-the-box Release AOT gen_snapshot),
F53 (Dart Native Assets hook/build.dart + code_assets), and F54 (Flutter + iOS 26+
multi-file SwiftUI hybrid host + BGContinuedProcessingTask + Localizable.xcstrings + SVG xcassets),
modeled directly on ShintoKosei/autonitor (Flutter 3.50.2, engine 243fd893673d44defeb76ee3f6d310a5f386b419)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import plistlib
import shutil
import struct
import subprocess
import sys
import zipfile

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from typing import Any

import pytest

from src import rust_core

from src import (
    build_ios_gen_snapshot,
    flutter_ios_builder,
    setup_tools,
    synthesize_ios_sdk,
    verify_artifacts,
    xcassets_compiler,
)
from src.common import find_llvm_tool

AUTONITOR_ENGINE = "243fd893673d44defeb76ee3f6d310a5f386b419"
LIVE_MACOS_SDK = Path(__file__).resolve().parents[3] / "v125_lab/live_sdk_root/MacOSX27.3.sdk"
LIVE_IOS_SDK = Path(__file__).resolve().parents[2] / "sdks_bench/iPhoneOS.sdk"


class _MockHTTPResp:
    def __init__(self, body: bytes) -> None:
        self._buf = io.BytesIO(body)

    def read(self) -> bytes:
        return self._buf.read()

    def __enter__(self) -> "_MockHTTPResp":
        return self

    def __exit__(self, *args: object) -> None:
        return None


def _pack_fat_macho(slices: list[tuple[int, int, bytes]]) -> bytes:
    """Construct a valid big-endian `0xcafebabe` fat Mach-O from `(cputype, cpusubtype, payload)`."""
    hdr = bytearray(struct.pack(">II", 0xCAFEBABE, len(slices)))
    align = 16
    cur_off = ((8 + 20 * len(slices)) + (align - 1)) & ~(align - 1)
    entries: list[tuple[int, bytes]] = []
    for cpu, sub, data in slices:
        hdr.extend(struct.pack(">IIIII", cpu, sub, cur_off, len(data), 4))
        entries.append((cur_off, data))
        cur_off = (cur_off + len(data) + (align - 1)) & ~(align - 1)
    out = bytearray(hdr)
    for off, data in entries:
        if len(out) < off:
            out.extend(b"\x00" * (off - len(out)))
        out.extend(data)
    return bytes(out)


def test_f52_out_of_the_box_companion_repo_fallback_and_fat_ikernel_thinning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert flutter_ios_builder.DEFAULT_GEN_SNAPSHOT_REPO == "ShintoKosei/flutter-ios-gen-snapshot"
    assert "ShintoKosei/apple-cross-action" in flutter_ios_builder.FALLBACK_GEN_SNAPSHOT_REPOS

    snap_bytes = b"\x7fELF-FAKE-LINUX-GEN-SNAPSHOT-AUTONITOR"
    snap_sha = hashlib.sha256(snap_bytes).hexdigest()
    profile_asset = flutter_ios_builder._host_gen_snapshot_asset_name("profile")
    release_asset = flutter_ios_builder._host_gen_snapshot_asset_name("release")
    tried_urls: list[str] = []

    # Primary companion repo returns 404 -> falls back seamlessly to ShintoKosei/apple-cross-action!
    def _mock_http(url: str, **kwargs: Any) -> _MockHTTPResp:
        tried_urls.append(url)
        if "ShintoKosei/flutter-ios-gen-snapshot" in url:
            raise OSError("HTTP 404 Not Found")
        assert f"ShintoKosei/apple-cross-action/releases/download/engine-{AUTONITOR_ENGINE}/SHA256SUMS.txt" in url
        sums = f"{snap_sha}  {release_asset}\n{snap_sha}  {profile_asset}\n"
        return _MockHTTPResp(sums.encode("utf-8"))

    def _mock_dl(url: str, dest: str | Path, expected_sha256: str = "", **kwargs: Any) -> Path:
        assert "ShintoKosei/apple-cross-action" in url
        assert expected_sha256 == snap_sha
        p = Path(dest)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(snap_bytes)
        return p

    monkeypatch.setattr(flutter_ios_builder, "http_request_with_retry", _mock_http)
    monkeypatch.setattr(flutter_ios_builder, "download_file", _mock_dl)
    monkeypatch.delenv("APPLE_CROSS_GEN_SNAPSHOT_REPO", raising=False)

    resolved = flutter_ios_builder.resolve_ios_gen_snapshot(
        AUTONITOR_ENGINE,
        tool_cache_dir=tmp_path / "tc-auto",
        build_mode="release",
    )
    assert resolved.strategy == "companion-dual-sha256"
    assert resolved.binary_path.name == release_asset
    assert any("ShintoKosei/flutter-ios-gen-snapshot" in u for u in tried_urls)
    assert any("ShintoKosei/apple-cross-action" in u for u in tried_urls)

    # Fat Universal2 Darwin gen_snapshot_arm64 thinning for ARM64 Linux ikernel
    arm64_thin = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0) + b"ARM64_SLICE"
    x64_thin = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x01000007, 3, 2, 0, 0, 0, 0) + b"X86_64_SLICE"
    fat_blob = _pack_fat_macho([(0x01000007, 3, x64_thin), (0x0100000C, 0, arm64_thin)])

    eng_dir = tmp_path / "ios-release"
    eng_dir.mkdir()
    fat_snap = eng_dir / "gen_snapshot_arm64"
    fat_snap.write_bytes(fat_blob)

    ikernel_exe = tmp_path / "ikernel"
    ikernel_exe.write_bytes(b"#!/bin/sh\nexit 0\n")

    monkeypatch.setattr(flutter_ios_builder, "get_host_arch", lambda: "aarch64")
    ik_runner = flutter_ios_builder.resolve_ios_gen_snapshot(
        AUTONITOR_ENGINE,
        companion_repo="none",
        tool_cache_dir=tmp_path / "tc-ik",
        flutter_engine_cache_dir=eng_dir,
        ikernel_path=str(ikernel_exe),
    )
    assert ik_runner.strategy == "ikernel"
    assert ik_runner.binary_path.name == "gen_snapshot_arm64.arm64"
    assert ik_runner.binary_path.read_bytes() == arm64_thin

    # Test setup_tools.install_ikernel_arm64 staging & build_ios_gen_snapshot GN patcher
    sample_deps = "vars = {\n  'dart_revision': 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678',\n}\n"
    assert (
        build_ios_gen_snapshot.parse_dart_revision_from_deps_text(sample_deps)
        == "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
    )
    sample_gn = '''config("dart_os_config") {
  if (target_os == "ios") {
    defines += [ "DART_TARGET_OS_MACOS" ]
    defines += [ "DART_TARGET_OS_MACOS_IOS" ]
  } else if (target_os == "linux") {
    defines += [ "DART_TARGET_OS_LINUX" ]
  }
}'''
    patched_gn = build_ios_gen_snapshot.patch_dart_runtime_build_gn_for_ios_target(sample_gn)
    assert '"DART_TARGET_OS_MACOS", "DART_TARGET_OS_MACOS_IOS"' in patched_gn
    assert '"DART_TARGET_OS_LINUX"' not in patched_gn
    assert callable(setup_tools.install_ikernel_arm64)


def test_f54_svg_xcassets_xcstrings_and_recursive_ios26_swiftui_discovery(tmp_path: Path) -> None:
    proj = tmp_path / "autonitor"
    runner_dir = proj / "ios" / "Runner"
    pbx_dir = proj / "ios" / "Runner.xcodeproj"
    pbx_dir.mkdir(parents=True)
    (pbx_dir / "project.pbxproj").write_text(
        '''// !$*UTF8*$!
{
  objects = {
    AA01 = {
      isa = XCBuildConfiguration;
      buildSettings = {
        IPHONEOS_DEPLOYMENT_TARGET = 26.1;
        PRODUCT_BUNDLE_IDENTIFIER = com.nl8526.autonitor;
        CODE_SIGN_ENTITLEMENTS = Runner/Runner.entitlements;
      };
    };
  };
}
''',
        encoding="utf-8",
    )

    # Create 26 SwiftUI + Pigeon files across nested subfolders + redundant main.m (should be pruned by @main)
    (runner_dir / "AppDelegate.swift").parent.mkdir(parents=True, exist_ok=True)
    (runner_dir / "AppDelegate.swift").write_text(
        "import UIKit\nimport Flutter\nimport SwiftUI\nimport BackgroundTasks\n\n"
        "@main\nclass AppDelegate: FlutterAppDelegate {}\n",
        encoding="utf-8",
    )
    (runner_dir / "main.m").write_text("int main(int argc, char **argv) { return 0; }\n", encoding="utf-8")
    for idx in range(25):
        sub = ("Views", "Services", "Models", "Pigeon", "Widgets")[idx % 5]
        sf = runner_dir / sub / f"Screen_{idx:02d}.swift"
        sf.parent.mkdir(parents=True, exist_ok=True)
        sf.write_text(
            f"import SwiftUI\nimport Combine\nstruct Screen_{idx:02d}: View {{ var body: some View {{ EmptyView() }} }}\n",
            encoding="utf-8",
        )

    # SVG Assets.xcassets
    svg_set = runner_dir / "Assets.xcassets" / "PulseLogo.imageset"
    svg_set.mkdir(parents=True)
    (svg_set / "pulse.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 96"><circle cx="64" cy="48" r="40"/></svg>\n',
        encoding="utf-8",
    )
    (svg_set / "Contents.json").write_text(
        json.dumps(
            {
                "images": [{"filename": "pulse.svg", "idiom": "universal"}],
                "info": {"author": "xcode", "version": 1},
                "properties": {"preserves-vector-representation": True},
            }
        ),
        encoding="utf-8",
    )

    # Localizable.xcstrings
    (runner_dir / "Localizable.xcstrings").write_text(
        json.dumps(
            {
                "sourceLanguage": "en",
                "strings": {
                    "sync_active": {
                        "localizations": {
                            "en": {"stringUnit": {"state": "translated", "value": "Background Sync Active"}},
                            "zh-Hans": {"stringUnit": {"state": "translated", "value": "后台同步进行中"}},
                        }
                    }
                },
                "version": "1.0",
            }
        ),
        encoding="utf-8",
    )

    assert flutter_ios_builder._infer_project_min_ios_version(proj, "16.0") == "26.1"

    res_out = tmp_path / "res_out"
    gen_out = tmp_path / "gen_out"
    xc_res = xcassets_compiler.compile_xcassets(
        runner_dir / "Assets.xcassets",
        res_out,
        platform="ios",
        codegen_dir=gen_out,
    )
    assert Path(xc_res["assets_car_path"]).is_file()
    assert Path(xc_res["generated_swift_path"]).is_file()
    assert "pulseLogo" in Path(xc_res["generated_swift_path"]).read_text(encoding="utf-8")
    assert xcassets_compiler._png_dimensions(svg_set / "pulse.svg") == (128, 96)

    strings_files = xcassets_compiler.compile_xcstrings(runner_dir / "Localizable.xcstrings", res_out)
    assert len(strings_files) == 2
    assert (res_out / "zh-Hans.lproj" / "Localizable.strings").is_file()

    c_srcs, sw_srcs, inc_dirs = flutter_ios_builder._discover_runner_sources_recursive(proj, runner_dir)
    assert len(sw_srcs) == 26
    assert c_srcs == [], "Redundant main.m must be skipped when @main is present in Swift sources"
    imported_fws = flutter_ios_builder._scan_swift_imported_frameworks(
        sw_srcs, ios_sdk=None, excluded_modules={"Runner"}
    )
    assert "SwiftUI" in imported_fws
    assert "BackgroundTasks" in imported_fws
    assert "Combine" in imported_fws


@pytest.mark.skipif(
    not (LIVE_MACOS_SDK.is_dir() and LIVE_IOS_SDK.is_dir() and find_llvm_tool("clang") and find_llvm_tool("ld64.lld")),
    reason="Requires live sandbox Apple SDKs and clang/ld64.lld",
)
def test_f52_f53_f54_live_autonitor_release_aot_ipa_with_native_assets_and_ios26_bg_tasks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Live zero-Mac cross-compile & verify of an autonitor-mirroring Flutter 3.50.2 Release AOT .ipa:
      - Engine 243fd893673d44defeb76ee3f6d310a5f386b419
      - Dart Native Assets hook/build.dart compiling C/Rust FFI dylib `package:autonitor/autonitor_net`
        exporting `_autonitor_http_get` and `_autonitor_free`
      - iOS 26.0 `BGContinuedProcessingTask` & `BGContinuedProcessingTaskRequest` linked against synthesized
        `BackgroundTasks.framework` + `Localizable.xcstrings` + SVG `Assets.xcassets`
      - Verified by `verify_artifacts.verify_artifact_path(..., require_authentic_ui=True, ui_stack='flutter')`
        and `llvm-nm -gU` symbol export check!
    """
    clang = find_llvm_tool("clang")
    lld = find_llvm_tool("ld64.lld")
    nm = find_llvm_tool("llvm-nm")
    assert clang and lld and nm
    if os.name == "nt" or (rust_core.get_rust_core_binary() is None and shutil.which("rcodesign") is None):
        pytest.skip("Requires POSIX host and either apple-cross-core or rcodesign for live iOS IPA signing")

    # Stage a writable copy of iPhoneOS.sdk BackgroundTasks + core linkage surface (or patch sdk overlay)
    ios_sdk = tmp_path / "iPhoneOS.sdk"
    ios_sdk.mkdir()
    for sub in ("usr", "SDKSettings.json"):
        src_p = LIVE_IOS_SDK / sub
        if src_p.exists():
            os.symlink(src_p, ios_sdk / sub)
    sys_lib = ios_sdk / "System" / "Library"
    (sys_lib / "Frameworks").mkdir(parents=True)
    if (LIVE_IOS_SDK / "System" / "Library" / "PrivateFrameworks").exists():
        os.symlink(LIVE_IOS_SDK / "System" / "Library" / "PrivateFrameworks", sys_lib / "PrivateFrameworks")
    for fw_entry in (LIVE_IOS_SDK / "System" / "Library" / "Frameworks").iterdir():
        if fw_entry.name == "BackgroundTasks.framework":
            shutil.copytree(fw_entry, sys_lib / "Frameworks" / fw_entry.name, symlinks=False)
        else:
            os.symlink(fw_entry, sys_lib / "Frameworks" / fw_entry.name)

    # Patch BackgroundTasks.tbd via our F54 SDK patcher and assert BGContinuedProcessingTask is exported
    synthesize_ios_sdk._patch_ios_backgroundtasks_tbd(ios_sdk, llvm_sys="ios")
    bg_tbd_txt = (
        sys_lib / "Frameworks" / "BackgroundTasks.framework" / "BackgroundTasks.tbd"
    ).read_text(encoding="utf-8")
    assert "BGContinuedProcessingTask" in bg_tbd_txt
    assert "BGContinuedProcessingTaskRequest" in bg_tbd_txt

    monkeypatch.setenv("IPHONEOS_SDKROOT", str(ios_sdk))
    monkeypatch.setenv("SDKROOT", str(ios_sdk))

    # Build a fake host Flutter 3.50.2 SDK (`dart` + `frontend_server` + `gen_snapshot` emitting real ARM64 assembly)
    fake_flutter = tmp_path / "flutter-3.50.2"
    (fake_flutter / "bin" / "internal").mkdir(parents=True)
    (fake_flutter / "bin" / "internal" / "engine.version").write_text(AUTONITOR_ENGINE + "\n", encoding="utf-8")
    dart_bin_dir = fake_flutter / "bin" / "cache" / "dart-sdk" / "bin"
    (dart_bin_dir / "snapshots").mkdir(parents=True)
    (fake_flutter / "bin" / "cache" / "artifacts" / "engine" / "common" / "flutter_patched_sdk_product").mkdir(
        parents=True
    )
    (fake_flutter / "bin" / "cache" / "artifacts" / "engine" / "linux-x64").mkdir(parents=True)

    # Host `dart` driver: handles both `frontend_server.dart.snapshot` AND `hook/build.dart --config=...`!
    dart_bin = dart_bin_dir / "dart"
    dart_bin.write_text(
        '''#!/usr/bin/env python3
import json, os, subprocess, sys
from pathlib import Path

args = sys.argv[1:]
if any("frontend_server" in a for a in args):
    assert any(a == "--native-assets" for a in args), f"Missing --native-assets in frontend_server args: {args}"
    na_uri = args[args.index("--native-assets") + 1]
    assert na_uri.startswith("file://"), na_uri
    out_dill = Path(args[args.index("--output-dill") + 1])
    out_dill.parent.mkdir(parents=True, exist_ok=True)
    out_dill.write_bytes(b"AUTONITOR_KERNEL_DILL_V240")
    sys.exit(0)

cfg_arg = next((a for a in args if a.startswith("--config=")), "")
assert cfg_arg, f"Expected --config= for hook/build.dart, got: {args}"
cfg = json.loads(Path(cfg_arg.split("=", 1)[1]).read_text(encoding="utf-8"))
assert cfg["config"]["extensions"]["code_assets"]["target_os"] == "ios"
assert cfg["config"]["extensions"]["code_assets"]["target_architecture"] == "arm64"
assert cfg["config"]["extensions"]["code_assets"]["ios"]["target_version"] == 26
assert os.environ.get("CARGO_TARGET_AARCH64_APPLE_IOS_LINKER"), "Missing CARGO_TARGET_AARCH64_APPLE_IOS_LINKER"
assert os.environ.get("IPHONEOS_DEPLOYMENT_TARGET") == "26.0"

# Verify xcrun shim works on Linux
xcrun_out = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"], text=True).strip()
assert Path(xcrun_out).is_dir(), f"xcrun --show-sdk-path invalid: {xcrun_out}"

cc = cfg["config"]["extensions"]["code_assets"]["c_compiler"]["cc"]
out_dir = Path(cfg["out_dir"])
c_src = out_dir / "autonitor_net.c"
c_src.write_text(
    '__attribute__((visibility("default"))) const char* autonitor_http_get(const char* url) { return url; }\\n'
    '__attribute__((visibility("default"))) void autonitor_free(void* ptr) { (void)ptr; }\\n',
    encoding="utf-8",
)
# Simulate Cargo cdylib output with an absolute build-dir install_name (to verify F53 LC_ID_DYLIB rewrite!)
raw_dylib = out_dir / "libautonitor_net.dylib"
subprocess.check_call([
    cc,
    "-dynamiclib",
    f"-Wl,-install_name,{raw_dylib}",
    str(c_src),
    "-o",
    str(raw_dylib),
])
out_json = {
    "status": "success",
    "assets": [
        {
            "type": "code_assets/code",
            "encoding": {
                "id": "package:autonitor/autonitor_net",
                "file": raw_dylib.as_uri(),
                "link_mode": {"type": "dynamic_loading_bundle"},
            },
        }
    ],
}
Path(cfg["out_file"]).write_text(json.dumps(out_json, indent=2), encoding="utf-8")
''',
        encoding="utf-8",
    )
    dart_bin.chmod(0o755)
    (dart_bin_dir / "snapshots" / "frontend_server.dart.snapshot").write_bytes(b"SNAP")

    # Pre-stage a real Mach-O ARM64 `Flutter.xcframework` in tool_cache_dir so no GCS network call is needed
    tc_dir = tmp_path / "tool-cache"
    fl_fw_dir = (
        tc_dir
        / "flutter-engine"
        / AUTONITOR_ENGINE
        / "ios-release"
        / "Flutter.xcframework"
        / "ios-arm64"
        / "Flutter.framework"
    )
    (fl_fw_dir / "Headers").mkdir(parents=True)
    (fl_fw_dir / "Modules").mkdir(parents=True)
    (fl_fw_dir / "Headers" / "Flutter.h").write_text(
        "#import <Foundation/Foundation.h>\n"
        "#import <UIKit/UIKit.h>\n"
        "@protocol FlutterPluginRegistry <NSObject>\n"
        "- (id)registrarForPlugin:(NSString*)pluginKey;\n"
        "@end\n"
        "@interface FlutterAppDelegate : UIResponder <UIApplicationDelegate, FlutterPluginRegistry>\n"
        "@end\n"
        "int FlutterEngineRun(void);\n",
        encoding="utf-8",
    )
    (fl_fw_dir / "Modules" / "module.modulemap").write_text(
        'framework module Flutter {\n  umbrella header "Flutter.h"\n  export *\n  module * { export * }\n}\n',
        encoding="utf-8",
    )
    fl_c = tmp_path / "flutter_stub.m"
    fl_c.write_text(
        "#import <UIKit/UIKit.h>\n"
        "@protocol FlutterPluginRegistry <NSObject>\n- (id)registrarForPlugin:(NSString*)k;\n@end\n"
        "@interface FlutterAppDelegate : UIResponder <UIApplicationDelegate, FlutterPluginRegistry>\n@end\n"
        "@implementation FlutterAppDelegate\n- (id)registrarForPlugin:(NSString*)k { return nil; }\n@end\n"
        '__attribute__((visibility("default"))) int FlutterEngineRun(void) { return 0; }\n',
        encoding="utf-8",
    )
    subprocess.check_call(
        [
            clang,
            "-target",
            "arm64-apple-ios16.0",
            "-isysroot",
            str(ios_sdk),
            "-fuse-ld=lld",
            "-fobjc-arc",
            "-dynamiclib",
            "-Wl,-install_name,@rpath/Flutter.framework/Flutter",
            "-framework",
            "Foundation",
            "-framework",
            "UIKit",
            str(fl_c),
            "-o",
            str(fl_fw_dir / "Flutter"),
        ]
    )
    (fl_fw_dir / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "CFBundleExecutable": "Flutter",
                "CFBundleIdentifier": "io.flutter.flutter",
                "CFBundleName": "Flutter",
                "CFBundlePackageType": "FMWK",
                "CFBundleShortVersionString": "1.0",
                "CFBundleSupportedPlatforms": ["iPhoneOS"],
                "CFBundleVersion": "1",
                "MinimumOSVersion": "16.0",
            }
        )
    )
    (fl_fw_dir.parent.parent / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "AvailableLibraries": [
                    {
                        "BinaryPath": "Flutter.framework/Flutter",
                        "LibraryIdentifier": "ios-arm64",
                        "LibraryPath": "Flutter.framework",
                        "SupportedArchitectures": ["arm64"],
                        "SupportedPlatform": "ios",
                    }
                ],
                "CFBundlePackageType": "XFWK",
                "XCFrameworkFormatVersion": "1.0",
            }
        )
    )

    # Host companion `gen_snapshot-linux-<arch>` emitting real ARM64 Mach-O assembly
    companion_snap = tmp_path / "gen_snapshot_host"
    companion_snap.write_text(
        '''#!/usr/bin/env python3
import sys
from pathlib import Path
asm_arg = next(a for a in sys.argv[1:] if a.startswith("--assembly="))
Path(asm_arg.split("=", 1)[1]).write_text(
    ".section __TEXT,__text,regular,pure_instructions\\n"
    ".globl _kDartVmSnapshotInstructions\\n"
    ".p2align 2\\n"
    "_kDartVmSnapshotInstructions:\\n"
    "  ret\\n"
    ".globl _kDartIsolateSnapshotInstructions\\n"
    "_kDartIsolateSnapshotInstructions:\\n"
    "  ret\\n",
    encoding="utf-8",
)
''',
        encoding="utf-8",
    )
    companion_snap.chmod(0o755)
    snap_bytes = companion_snap.read_bytes()
    snap_sha = hashlib.sha256(snap_bytes).hexdigest()
    host_asset = flutter_ios_builder._host_gen_snapshot_asset_name("release")

    def _companion_http(url: str, **kwargs: Any) -> _MockHTTPResp:
        return _MockHTTPResp(f"{snap_sha}  {host_asset}\n".encode("utf-8"))

    def _companion_dl(url: str, dest: str | Path, expected_sha256: str = "", **kwargs: Any) -> Path:
        p = Path(dest)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(snap_bytes)
        p.chmod(0o755)
        return p

    monkeypatch.setattr(flutter_ios_builder, "http_request_with_retry", _companion_http)
    monkeypatch.setattr(flutter_ios_builder, "download_file", _companion_dl)

    # Assemble the `autonitor` Flutter project (hook/build.dart + iOS 26.0 BGContinuedProcessingTask + xcstrings + SVG xcassets)
    proj = tmp_path / "autonitor"
    (proj / "lib").mkdir(parents=True)
    (proj / "hook").mkdir(parents=True)
    (proj / ".dart_tool").mkdir(parents=True)
    (proj / "pubspec.yaml").write_text(
        "name: autonitor\nversion: 1.2.0+42\nflutter:\n  uses-material-design: false\n",
        encoding="utf-8",
    )
    (proj / ".dart_tool" / "package_config.json").write_text(
        json.dumps(
            {
                "configVersion": 2,
                "packages": [
                    {"name": "autonitor", "rootUri": "../", "packageUri": "lib/", "languageVersion": "3.8"}
                ],
            }
        ),
        encoding="utf-8",
    )
    (proj / "lib" / "main.dart").write_text(
        "import 'dart:ffi';\n"
        "@Native<Pointer<Utf8> Function(Pointer<Utf8>)>(assetId: 'package:autonitor/autonitor_net')\n"
        "external Pointer<Utf8> autonitor_http_get(Pointer<Utf8> url);\n"
        "void main() {}\n",
        encoding="utf-8",
    )
    (proj / "hook" / "build.dart").write_text("// invoked by fake dart host binary above\n", encoding="utf-8")

    runner_dir = proj / "ios" / "Runner"
    (runner_dir / "Services").mkdir(parents=True)
    (proj / "ios" / "Runner.xcodeproj").mkdir(parents=True)
    (proj / "ios" / "Runner.xcodeproj" / "project.pbxproj").write_text(
        "{ objects = { A1 = { buildSettings = { IPHONEOS_DEPLOYMENT_TARGET = 26.0; PRODUCT_BUNDLE_IDENTIFIER = com.nl8526.autonitor; }; }; }; }\n",
        encoding="utf-8",
    )
    (runner_dir / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "CFBundleDevelopmentRegion": "$(DEVELOPMENT_LANGUAGE)",
                "CFBundleDisplayName": "Autonitor",
                "CFBundleExecutable": "$(EXECUTABLE_NAME)",
                "CFBundleIdentifier": "$(PRODUCT_BUNDLE_IDENTIFIER)",
                "CFBundleName": "$(PRODUCT_NAME)",
                "CFBundlePackageType": "APPL",
                "CFBundleShortVersionString": "$(FLUTTER_BUILD_NAME)",
                "CFBundleVersion": "$(FLUTTER_BUILD_NUMBER)",
                "UILaunchScreen": {},
            }
        )
    )
    # Real iOS 26.0 BGContinuedProcessingTask + BGContinuedProcessingTaskRequest host code!
    (runner_dir / "Services" / "ContinuedSyncBridge.m").write_text(
        "#import <Foundation/Foundation.h>\n"
        "#import <BackgroundTasks/BackgroundTasks.h>\n"
        "Class AutonitorVerifyIOS26ContinuedTaskClass(void) {\n"
        "  BGContinuedProcessingTaskRequest *req = [[BGContinuedProcessingTaskRequest alloc]\n"
        '    initWithIdentifier:@"com.nl8526.autonitor.sync.1" title:@"Syncing" subtitle:@"Running"];\n'
        "  (void)req;\n"
        "  return [BGContinuedProcessingTask class];\n"
        "}\n",
        encoding="utf-8",
    )
    (runner_dir / "main.m").write_text(
        "#import <UIKit/UIKit.h>\n"
        "#import <Flutter/Flutter.h>\n"
        '#import "GeneratedPluginRegistrant.h"\n'
        "extern Class AutonitorVerifyIOS26ContinuedTaskClass(void);\n"
        "int main(int argc, char *argv[]) {\n"
        "  @autoreleasepool {\n"
        "    (void)AutonitorVerifyIOS26ContinuedTaskClass();\n"
        "    (void)FlutterEngineRun();\n"
        "    return UIApplicationMain(argc, argv, nil, NSStringFromClass([FlutterAppDelegate class]));\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    # Add BackgroundTasks framework via a lightweight local podspec plugin so clang links BackgroundTasks
    (proj / ".flutter-plugins-dependencies").write_text(
        json.dumps({"plugins": {"ios": [{"name": "bg_sync", "path": str(proj / "plugins" / "bg_sync")}]}}),
        encoding="utf-8",
    )
    (proj / "plugins" / "bg_sync" / "ios").mkdir(parents=True)
    (proj / "plugins" / "bg_sync" / "pubspec.yaml").write_text(
        "name: bg_sync\nflutter:\n  plugin:\n    platforms:\n      ios:\n        pluginClass: none\n",
        encoding="utf-8",
    )
    (proj / "plugins" / "bg_sync" / "ios" / "bg_sync.podspec").write_text(
        "Pod::Spec.new do |s|\n  s.name = 'bg_sync'\n  s.frameworks = 'BackgroundTasks'\nend\n",
        encoding="utf-8",
    )

    # SVG Assets.xcassets + Localizable.xcstrings
    icon_dir = runner_dir / "Assets.xcassets" / "AppIcon.appiconset"
    icon_dir.mkdir(parents=True)
    xcassets_compiler._write_solid_rgba_png(icon_dir / "Icon-1024.png", 18, 92, 211, 255, size=128)
    (icon_dir / "Contents.json").write_text(
        json.dumps({"images": [{"filename": "Icon-1024.png", "idiom": "universal", "platform": "ios", "size": "1024x1024"}]}),
        encoding="utf-8",
    )
    svg_dir = runner_dir / "Assets.xcassets" / "NetBadge.imageset"
    svg_dir.mkdir(parents=True)
    (svg_dir / "badge.svg").write_text('<svg viewBox="0 0 48 48"><rect width="48" height="48"/></svg>\n', encoding="utf-8")
    (svg_dir / "Contents.json").write_text(
        json.dumps({"images": [{"filename": "badge.svg", "idiom": "universal"}]}),
        encoding="utf-8",
    )
    (runner_dir / "Localizable.xcstrings").write_text(
        json.dumps(
            {
                "sourceLanguage": "en",
                "strings": {"app_title": {"localizations": {"zh-Hans": {"stringUnit": {"value": "Autonitor 监控"}}}}},
            }
        ),
        encoding="utf-8",
    )

    out_dir = tmp_path / "dist-autonitor"
    build_res = flutter_ios_builder.build_flutter_ios(
        project_dir=proj,
        flutter_sdk=str(fake_flutter),
        build_mode="release",
        tool_cache_dir=str(tc_dir),
        output_dir=str(out_dir),
        check_linkage=True,
    )

    ipa_path = Path(build_res["ipa-path"])
    assert ipa_path.is_file()
    assert build_res["engine-version"] == AUTONITOR_ENGINE
    assert build_res["native-assets-count"] == "1"

    # 1. Verify via actions/verify@v2 equivalent (`require_authentic_ui=True, ui_stack="flutter"`)
    ver_summary = verify_artifacts.verify_artifact_path(
        ipa_path,
        expected_arches=["arm64"],
        require_signed=True,
        check_linkage=True,
        check_nested=True,
        require_authentic_ui=True,
        ui_stack="flutter",
    )
    assert ver_summary["format"] == "ipa"

    # 2. Extract IPA and verify NativeAssetsManifest.json, Localizable.strings, and exported _autonitor_http_get / _autonitor_free!
    unpack_dir = tmp_path / "unpacked-ipa"
    with zipfile.ZipFile(ipa_path, "r") as zf:
        zf.extractall(unpack_dir)

    app_root = unpack_dir / "Payload" / "Runner.app"
    na_manifest_path = app_root / "Frameworks" / "App.framework" / "flutter_assets" / "NativeAssetsManifest.json"
    assert na_manifest_path.is_file()
    na_manifest = json.loads(na_manifest_path.read_text(encoding="utf-8"))
    assert na_manifest["native-assets"]["ios_arm64"]["package:autonitor/autonitor_net"] == [
        "absolute",
        "@rpath/autonitor_net.framework/autonitor_net",
    ]
    assert (app_root / "zh-Hans.lproj" / "Localizable.strings").is_file()
    assert (app_root / "Assets.car").is_file()

    net_dylib = app_root / "Frameworks" / "autonitor_net.framework" / "autonitor_net"
    assert net_dylib.is_file()
    nm_out = subprocess.check_output([nm, "-gU", str(net_dylib)], text=True)
    assert "_autonitor_http_get" in nm_out
    assert "_autonitor_free" in nm_out


def test_f54_swiftui_25_files_and_swift_plugin_compile_and_link_wiring(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify 25+ nested SwiftUI files + Swift Flutter plugin + GeneratedAssetSymbols.swift
    compile with `-target arm64-apple-ios26.0` and link via `ios-arm64-swiftc`."""
    proj = tmp_path / "autonitor_swiftui"
    (proj / "lib").mkdir(parents=True)
    (proj / "pubspec.yaml").write_text("name: autonitor_swiftui\nversion: 3.0.0+1\n", encoding="utf-8")
    (proj / "lib" / "main.dart").write_text("void main() {}\n", encoding="utf-8")

    # Local Swift Flutter plugin (e.g. pigeon_bg_plugin)
    p_root = proj / "plugins" / "pigeon_bg"
    (p_root / "ios" / "Classes").mkdir(parents=True)
    (p_root / "pubspec.yaml").write_text(
        "name: pigeon_bg\nflutter:\n  plugin:\n    platforms:\n      ios:\n        pluginClass: PigeonBgPlugin\n",
        encoding="utf-8",
    )
    (p_root / "ios" / "pigeon_bg.podspec").write_text(
        "Pod::Spec.new do |s|\n  s.name = 'pigeon_bg'\n  s.source_files = 'Classes/**/*.swift'\nend\n",
        encoding="utf-8",
    )
    (p_root / "ios" / "Classes" / "PigeonBgPlugin.swift").write_text(
        "import Flutter\nimport UIKit\nimport BackgroundTasks\npublic class PigeonBgPlugin: NSObject {}\n",
        encoding="utf-8",
    )
    (proj / ".flutter-plugins-dependencies").write_text(
        json.dumps({"plugins": {"ios": [{"name": "pigeon_bg", "path": str(p_root)}]}}),
        encoding="utf-8",
    )

    runner_dir = proj / "ios" / "Runner"
    (proj / "ios" / "Runner.xcodeproj").mkdir(parents=True)
    (proj / "ios" / "Runner.xcodeproj" / "project.pbxproj").write_text(
        "{ objects = { A1 = { buildSettings = { IPHONEOS_DEPLOYMENT_TARGET = 26.0; PRODUCT_BUNDLE_IDENTIFIER = com.nl8526.autonitor; }; }; }; }\n",
        encoding="utf-8",
    )
    runner_dir.mkdir(parents=True)
    (runner_dir / "Runner-Bridging-Header.h").write_text('#import "GeneratedPluginRegistrant.h"\n', encoding="utf-8")
    (runner_dir / "AppDelegate.swift").write_text(
        "import UIKit\nimport Flutter\nimport SwiftUI\nimport BackgroundTasks\n@main\nclass AppDelegate: FlutterAppDelegate {}\n",
        encoding="utf-8",
    )
    for i in range(25):
        f = runner_dir / f"Group{i % 4}" / f"View{i:02d}.swift"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(f"import SwiftUI\nstruct View{i:02d}: View {{ var body: some View {{ EmptyView() }} }}\n", encoding="utf-8")

    svg_set = runner_dir / "Assets.xcassets" / "HeroIcon.imageset"
    svg_set.mkdir(parents=True)
    (svg_set / "hero.svg").write_text('<svg width="64" height="64"></svg>\n', encoding="utf-8")
    (svg_set / "Contents.json").write_text(
        json.dumps({"images": [{"filename": "hero.svg", "idiom": "universal"}]}),
        encoding="utf-8",
    )

    fake_flutter = tmp_path / "flutter"
    (fake_flutter / "bin" / "internal").mkdir(parents=True)
    (fake_flutter / "bin" / "internal" / "engine.version").write_text(AUTONITOR_ENGINE + "\n", encoding="utf-8")
    (fake_flutter / "bin" / "cache" / "dart-sdk" / "bin" / "snapshots").mkdir(parents=True)
    (fake_flutter / "bin" / "cache" / "dart-sdk" / "bin" / "dart").write_text("#!/bin/sh\n", encoding="utf-8")
    (fake_flutter / "bin" / "cache" / "dart-sdk" / "bin" / "dart.exe").write_bytes(b"MZ_FAKE_DART")
    (fake_flutter / "bin" / "cache" / "dart-sdk" / "bin" / "dart.bat").write_text("@echo off\r\n", encoding="utf-8")
    (fake_flutter / "bin" / "cache" / "dart-sdk" / "bin" / "snapshots" / "frontend_server.dart.snapshot").write_bytes(b"S")
    (fake_flutter / "bin" / "cache" / "artifacts" / "engine" / "common" / "flutter_patched_sdk").mkdir(parents=True)
    (fake_flutter / "bin" / "cache" / "artifacts" / "engine" / "linux-x64").mkdir(parents=True)

    tc_dir = tmp_path / "tc"
    fl_fw = tc_dir / "flutter-engine" / AUTONITOR_ENGINE / "ios" / "Flutter.xcframework" / "ios-arm64" / "Flutter.framework"
    fl_fw.mkdir(parents=True)
    (fl_fw / "Flutter").write_bytes(struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 6, 0, 0, 0, 0))
    (fl_fw / "Info.plist").write_bytes(plistlib.dumps({"CFBundleExecutable": "Flutter", "CFBundlePackageType": "FMWK"}))
    (fl_fw.parent.parent / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "AvailableLibraries": [
                    {
                        "BinaryPath": "Flutter.framework/Flutter",
                        "LibraryIdentifier": "ios-arm64",
                        "LibraryPath": "Flutter.framework",
                        "SupportedArchitectures": ["arm64"],
                        "SupportedPlatform": "ios",
                    }
                ],
                "CFBundlePackageType": "XFWK",
                "XCFrameworkFormatVersion": "1.0",
            }
        )
    )

    recorded_swiftc_cmds: list[list[str]] = []

    def _mock_run_cmd(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        exe_name = Path(cmd[0]).name
        if "frontend_server" in " ".join(cmd):
            out_d = Path(cmd[cmd.index("--output-dill") + 1])
            out_d.parent.mkdir(parents=True, exist_ok=True)
            out_d.write_bytes(b"DILL")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if exe_name == "ios-arm64-swiftc":
            recorded_swiftc_cmds.append(list(cmd))
            if "-emit-objc-header-path" in cmd:
                hp = Path(cmd[cmd.index("-emit-objc-header-path") + 1])
                hp.parent.mkdir(parents=True, exist_ok=True)
                hp.write_text("// ObjC header\n", encoding="utf-8")
            if "-emit-module-path" in cmd:
                mp = Path(cmd[cmd.index("-emit-module-path") + 1])
                mp.parent.mkdir(parents=True, exist_ok=True)
                mp.write_bytes(b"SWIFTMOD")
        if "-o" in cmd:
            op = Path(cmd[cmd.index("-o") + 1])
            op.parent.mkdir(parents=True, exist_ok=True)
            op.write_bytes(struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(flutter_ios_builder, "run_cmd", _mock_run_cmd)
    monkeypatch.setattr(flutter_ios_builder, "_find_ios_clang", lambda cxx=False: "ios-arm64-clang")
    monkeypatch.setattr(
        flutter_ios_builder,
        "which_linux_tool",
        lambda name, **kw: "/usr/local/bin/ios-arm64-swiftc" if name == "ios-arm64-swiftc" else None,
    )
    monkeypatch.setattr(
        flutter_ios_builder,
        "package_ios",
        lambda **kw: {"app-path": str(tmp_path / "Runner.app"), "ipa-path": str(tmp_path / "Runner.ipa")},
    )
    (tmp_path / "Runner.app").mkdir()
    (tmp_path / "Runner.ipa").write_bytes(b"PK")

    res = flutter_ios_builder.build_flutter_ios(
        project_dir=proj,
        flutter_sdk=str(fake_flutter),
        build_mode="debug",
        tool_cache_dir=str(tc_dir),
        output_dir=str(tmp_path / "out"),
        check_linkage=False,
    )
    assert res["plugins-count"] == "1"
    # 3 swiftc invocations: 1) pigeon_bg Swift plugin module, 2) 26 Runner SwiftUI files + 1 GeneratedAssetSymbols_Assets.swift = 27 files, 3) Runner final link!
    assert len(recorded_swiftc_cmds) == 3
    plugin_sw_cmd, runner_sw_cmd, link_sw_cmd = recorded_swiftc_cmds
    assert "arm64-apple-ios26.0" in plugin_sw_cmd
    assert "pigeon_bg" in plugin_sw_cmd
    swift_inputs = [a for a in runner_sw_cmd if a.endswith(".swift")]
    assert len(swift_inputs) == 27  # AppDelegate + 25 Views + GeneratedAssetSymbols_Assets.swift
    assert any("GeneratedAssetSymbols_Assets.swift" in s for s in swift_inputs)
    assert "-import-objc-header" in runner_sw_cmd
    assert "SwiftUI" in link_sw_cmd
    assert "BackgroundTasks" in link_sw_cmd
    assert "/usr/lib/swift" in link_sw_cmd

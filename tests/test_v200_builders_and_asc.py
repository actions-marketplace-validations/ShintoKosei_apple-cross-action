# SPDX-License-Identifier: Apache-2.0
"""Comprehensive unit & integration tests for v2.0.0 builders, ASC provisioning/TestFlight, and cleanup-guard."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import plistlib
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import urllib.request
import zipfile
import zlib
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src import (
    asc_upload,
    dotnet_ios_aot_builder,
    flutter_ios_builder,
    rn_expo_ios_builder,
)


# ---------------------------------------------------------------------------
# Helpers for synthetic binaries, archives, and HTTP mock responses
# ---------------------------------------------------------------------------


def _make_elf64_stub(e_machine: int) -> bytes:
    """Build a minimal 64-byte valid ELF64 header with specified e_machine."""
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = 2  # ELFCLASS64
    hdr[5] = 1  # ELFDATA2LSB
    hdr[6] = 1  # EV_CURRENT
    struct.pack_into("<H", hdr, 16, 2)  # ET_EXEC
    struct.pack_into("<H", hdr, 18, e_machine)
    return bytes(hdr)


def _make_thin_arm64_macho_dylib(extra_marker: bytes = b"") -> bytes:
    """Build a minimal 64-bit ARM64 MH_DYLIB Mach-O header recognizable by xcframework_resolver."""
    hdr = struct.pack(
        "<IIIIIIII",
        0xFEEDFACF,  # MH_MAGIC_64
        0x0100000C,  # CPU_TYPE_ARM64
        0,
        0x6,  # MH_DYLIB
        0,
        0,
        0,
        0,
    )
    return hdr + extra_marker


def _make_xcframework_dir(root: Path, fw_name: str, *, include_headers: bool = True) -> Path:
    xcfw = root / f"{fw_name}.xcframework"
    slice_dir = xcfw / "ios-arm64"
    fw_dir = slice_dir / f"{fw_name}.framework"
    fw_dir.mkdir(parents=True, exist_ok=True)
    (fw_dir / fw_name).write_bytes(_make_thin_arm64_macho_dylib(fw_name.encode("ascii")))
    if include_headers:
        hdr_dir = fw_dir / "Headers"
        hdr_dir.mkdir(exist_ok=True)
        (hdr_dir / f"{fw_name}.h").write_text(f"// {fw_name} umbrella header\n", encoding="utf-8")
    plist = {
        "AvailableLibraries": [
            {
                "BinaryPath": f"{fw_name}.framework/{fw_name}",
                "LibraryIdentifier": "ios-arm64",
                "LibraryPath": f"{fw_name}.framework",
                "SupportedArchitectures": ["arm64"],
                "SupportedPlatform": "ios",
            }
        ],
        "CFBundlePackageType": "XFWK",
        "XCFrameworkFormatVersion": "1.0",
    }
    (xcfw / "Info.plist").write_bytes(plistlib.dumps(plist, fmt=plistlib.FMT_XML))
    return xcfw


class _MockHTTPResponse:
    def __init__(self, body: bytes, status: int = 200, headers: dict[str, str] | None = None) -> None:
        self._body = body
        self.status = status
        self.headers = headers or {}
        self._buf = io.BytesIO(body)

    def read(self, amt: int = -1) -> bytes:
        return self._buf.read(amt)

    def getcode(self) -> int:
        return self.status

    def __enter__(self) -> "_MockHTTPResponse":
        return self

    def __exit__(self, *args: object) -> None:
        return None


def _make_cms_wrapped_mobileprovision(plist_dict: dict[str, Any]) -> bytes:
    xml_bytes = plistlib.dumps(plist_dict, fmt=plistlib.FMT_XML, sort_keys=True)
    return b"\x30\x82\x09\x00FAKE_CMS_HEADER" + xml_bytes + b"FAKE_CMS_SIGNATURE_TRAILER\x00"


def _make_sample_ipa(
    dest: Path,
    *,
    app_name: str = "DemoApp",
    bundle_id: str = "org.example.demo",
    short_version: str = "1.2.0",
    build_number: str = "10",
    extra_files: dict[str, bytes] | None = None,
    exe_payload: bytes | None = None,
) -> Path:
    info = {
        "CFBundleExecutable": app_name,
        "CFBundleIdentifier": bundle_id,
        "CFBundleShortVersionString": short_version,
        "CFBundleVersion": build_number,
        "MinimumOSVersion": "16.0",
    }
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr(f"Payload/{app_name}.app/Info.plist", plistlib.dumps(info, fmt=plistlib.FMT_XML))
        zf.writestr(
            f"Payload/{app_name}.app/{app_name}",
            exe_payload if exe_payload is not None else _make_thin_arm64_macho_dylib(b"DemoApp"),
        )
        for rel, data in (extra_files or {}).items():
            zf.writestr(rel, data)
    return dest


def _make_sample_xar_pkg(
    dest: Path,
    *,
    bundle_id: str = "org.example.macapp",
    version: str = "2.1.0",
) -> Path:
    dist_xml = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<installer-gui-script minSpecVersion="1">\n'
        f'  <product id="{bundle_id}" version="{version}"/>\n'
        f'  <pkg-ref id="{bundle_id}" version="{version}">app.pkg</pkg-ref>\n'
        "</installer-gui-script>\n"
    ).encode("utf-8")
    comp_dist = zlib.compress(dist_xml)
    toc_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<xar><toc><file id=\"1\">"
        "<name>Distribution</name>"
        f"<data><offset>0</offset><length>{len(comp_dist)}</length>"
        f"<size>{len(dist_xml)}</size>"
        '<encoding style="application/x-gzip"/>'
        "</data></file></toc></xar>"
    ).encode("utf-8")
    comp_toc = zlib.compress(toc_xml)
    hdr = struct.pack(">4sHHQQI", b"xar!", 28, 1, len(comp_toc), len(toc_xml), 1)
    dest.write_bytes(hdr + comp_toc + comp_dist)
    return dest


# ---------------------------------------------------------------------------
# 1. Task 2a — Flutter iOS Builder Tests
# ---------------------------------------------------------------------------


def test_flutter_engine_version_and_gcs_urls(tmp_path: Path) -> None:
    sdk = tmp_path / "flutter-sdk"
    ver_file = sdk / "bin" / "internal" / "engine.version"
    ver_file.parent.mkdir(parents=True)
    engine_hash = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
    ver_file.write_text(engine_hash + "\n", encoding="utf-8")

    assert flutter_ios_builder.read_flutter_engine_version(sdk) == engine_hash
    assert (
        flutter_ios_builder.build_flutter_artifacts_url(engine_hash, "release")
        == f"https://storage.googleapis.com/flutter_infra_release/flutter/{engine_hash}/ios-release/artifacts.zip"
    )
    assert (
        flutter_ios_builder.build_flutter_artifacts_url(engine_hash, "profile")
        == f"https://storage.googleapis.com/flutter_infra_release/flutter/{engine_hash}/ios-profile/artifacts.zip"
    )
    assert (
        flutter_ios_builder.build_flutter_artifacts_url(engine_hash, "debug")
        == f"https://storage.googleapis.com/flutter_infra_release/flutter/{engine_hash}/ios/artifacts.zip"
    )

    with pytest.raises(ValueError):
        flutter_ios_builder.build_flutter_artifacts_url(
            engine_hash, "release", mirror_base="http://insecure.example.com"
        )


def test_flutter_fetch_xcframework_caching_and_zero_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine_hash = "0123456789abcdef0123456789abcdef01234567"
    src_stage = tmp_path / "src-stage"
    xcfw_src = _make_xcframework_dir(src_stage, "Flutter")

    # Pack artifacts.zip including a symlink entry inside the zip
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fp in sorted(xcfw_src.rglob("*")):
            if fp.is_file():
                rel = fp.relative_to(src_stage).as_posix()
                zi = zipfile.ZipInfo(rel)
                zi.external_attr = (0o100644 << 16)
                zf.writestr(zi, fp.read_bytes())
        # Add a symlink zip entry pointing to Flutter.h
        sym_zi = zipfile.ZipInfo("Flutter.xcframework/ios-arm64/Flutter.framework/Headers/FlutterLink.h")
        sym_zi.external_attr = 0o120777 << 16
        zf.writestr(sym_zi, b"Flutter.h")
    archive_bytes = zip_buf.getvalue()

    download_calls: list[str] = []

    def _fake_download(url: str, dest: str | Path, **kwargs: Any) -> Path:
        download_calls.append(url)
        Path(dest).write_bytes(archive_bytes)
        return Path(dest)

    monkeypatch.setattr(flutter_ios_builder, "download_file", _fake_download)
    monkeypatch.setenv("APPLE_CROSS_FLAT_SDK", "1")

    cache_dir = tmp_path / "tool-cache"
    xcfw_out = flutter_ios_builder.fetch_flutter_xcframework(
        engine_hash, build_mode="release", cache_dir=cache_dir
    )
    assert (xcfw_out / "Info.plist").is_file()
    assert len(download_calls) == 1
    assert "ios-release/artifacts.zip" in download_calls[0]

    # Verify zero symlinks materialized when flattened
    for item in xcfw_out.rglob("*"):
        assert not item.is_symlink(), f"Unexpected symlink in Flutter.xcframework: {item}"
    link_copy = xcfw_out / "ios-arm64" / "Flutter.framework" / "Headers" / "FlutterLink.h"
    assert link_copy.is_file() and "Flutter umbrella header" in link_copy.read_text(encoding="utf-8")

    # Second call must hit cache without downloading again
    xcfw_cached = flutter_ios_builder.fetch_flutter_xcframework(
        engine_hash, build_mode="release", cache_dir=cache_dir
    )
    assert xcfw_cached == xcfw_out
    assert len(download_calls) == 1


def test_flutter_gen_snapshot_three_tiers_and_aot_debug_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng = "fedcba9876543210fedcba9876543210fedcba98"

    # Tier 1: Explicit --ios-gen-snapshot
    explicit_bin = tmp_path / "gen_snapshot_custom"
    explicit_bin.write_bytes(b"#!/bin/sh\n")
    r1 = flutter_ios_builder.resolve_ios_gen_snapshot(eng, explicit_path=str(explicit_bin))
    assert r1.strategy == "explicit"
    assert r1.binary_path == explicit_bin.resolve()

    # Tier 2: Dual-SHA256 verified fetch from an explicitly configured companion repo
    snap_bytes = b"FAKE-IOS-GEN-SNAPSHOT-BINARY"
    snap_sha = hashlib.sha256(snap_bytes).hexdigest()
    asset_name = flutter_ios_builder._host_gen_snapshot_asset_name()
    custom_repo = "example-org/custom-gen-snapshot"

    def _fake_http(url: str, **kwargs: Any) -> _MockHTTPResponse:
        assert custom_repo in url
        assert f"engine-{eng}" in url
        return _MockHTTPResponse(f"{snap_sha}  {asset_name}\n".encode("utf-8"))

    def _fake_dl(url: str, dest: str | Path, expected_sha256: str = "", **kwargs: Any) -> Path:
        assert expected_sha256 == snap_sha
        Path(dest).write_bytes(snap_bytes)
        return Path(dest)

    monkeypatch.setattr(flutter_ios_builder, "http_request_with_retry", _fake_http)
    monkeypatch.setattr(flutter_ios_builder, "download_file", _fake_dl)
    r2 = flutter_ios_builder.resolve_ios_gen_snapshot(
        eng,
        companion_repo=custom_repo,
        gen_snapshot_sha256=snap_sha,
        tool_cache_dir=tmp_path / "tc-tier2",
    )
    assert r2.strategy == "companion-dual-sha256"
    assert r2.binary_path.is_file()

    # Dual-SHA256 mismatch must fail cleanly
    with pytest.raises(flutter_ios_builder.FlutterIosBuildError):
        flutter_ios_builder.resolve_ios_gen_snapshot(
            eng,
            companion_repo=custom_repo,
            gen_snapshot_sha256="0" * 64,
            tool_cache_dir=tmp_path / "tc-mismatch",
        )

    # Default empty gen_snapshot_url + empty companion_repo must skip Tier 2 HTTP completely
    http_called: list[str] = []

    def _forbid_http(url: str, **kwargs: Any) -> _MockHTTPResponse:
        http_called.append(url)
        raise AssertionError(f"Tier 2 HTTP must not run when repo and url are empty: {url}")

    monkeypatch.setattr(flutter_ios_builder, "http_request_with_retry", _forbid_http)
    monkeypatch.setattr(flutter_ios_builder, "get_host_arch", lambda: "aarch64")
    ikernel_bin = tmp_path / "ikernel"
    ikernel_bin.write_bytes(b"ikernel")
    eng_cache = tmp_path / "eng-cache"
    eng_cache.mkdir()
    darwin_snap = eng_cache / "gen_snapshot_arm64"
    darwin_snap.write_bytes(b"darwin-snap")
    r3 = flutter_ios_builder.resolve_ios_gen_snapshot(
        eng,
        companion_repo="",
        tool_cache_dir=tmp_path / "tc-tier3",
        flutter_engine_cache_dir=eng_cache,
        ikernel_path=str(ikernel_bin),
    )
    assert r3.strategy == "ikernel"
    assert http_called == []

    # Restore offline fallback test check if needed below
    def _fail_http(url: str, **kwargs: Any) -> _MockHTTPResponse:
        raise OSError("offline")

    monkeypatch.setattr(flutter_ios_builder, "http_request_with_retry", _fail_http)
    r3 = flutter_ios_builder.resolve_ios_gen_snapshot(
        eng,
        tool_cache_dir=tmp_path / "tc-tier3",
        flutter_engine_cache_dir=eng_cache,
        ikernel_path=str(ikernel_bin),
    )
    assert r3.strategy == "ikernel"
    assert r3.command_prefix == (str(ikernel_bin.resolve()), str(darwin_snap.resolve()))

    # Verify AOT assembly compile & link + 8B stroff align + Debug JIT kernel_blob.bin
    cmds_run: list[list[str]] = []

    def _fake_run_cmd(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        cmds_run.append(list(args))
        for tok in args:
            if tok.startswith("--assembly="):
                Path(tok.split("=", 1)[1]).write_text(".text\n", encoding="utf-8")
        if "-o" in args:
            out_p = Path(args[args.index("-o") + 1])
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_bytes(_make_thin_arm64_macho_dylib())
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(flutter_ios_builder, "run_cmd", _fake_run_cmd)
    monkeypatch.setattr(flutter_ios_builder, "_find_ios_clang", lambda cxx=False: "ios-arm64-clang")

    dill = tmp_path / "app.dill"
    dill.write_bytes(b"\x90\xab\xcd\xefKERNEL_DILL")
    assets = tmp_path / "flutter_assets"
    assets.mkdir()
    (assets / "AssetManifest.json").write_text("{}\n", encoding="utf-8")

    aot_fw = flutter_ios_builder.compile_aot_app_framework(
        dill_path=dill,
        flutter_assets_dir=assets,
        output_dir=tmp_path / "aot-out",
        gen_snapshot=r1,
        bundle_id="org.example.flutter",
    )
    assert (aot_fw / "App").is_file()
    assert (aot_fw / "Info.plist").is_file()
    assert any("--snapshot_kind=app-aot-assembly" in c for c in cmds_run)

    jit_fw = flutter_ios_builder.build_debug_jit_app_framework(
        dill_path=dill,
        flutter_assets_dir=assets,
        output_dir=tmp_path / "jit-out",
        bundle_id="org.example.flutter",
    )
    assert (jit_fw / "flutter_assets" / "kernel_blob.bin").read_bytes() == dill.read_bytes()
    assert (jit_fw / "App").is_file()


def test_flutter_plugins_swiftpm_podspec_cargokit_and_registrant(tmp_path: Path) -> None:
    proj = tmp_path / "flutter-app"
    proj.mkdir()

    # 1. Flutter 3.44+ SwiftPM plugin
    spm_plugin_dir = tmp_path / "plugins" / "shared_preferences_foundation"
    (spm_plugin_dir / "Sources" / "shared_preferences_foundation").mkdir(parents=True)
    (spm_plugin_dir / "Package.swift").write_text("// swift-tools-version: 5.9\n", encoding="utf-8")
    (spm_plugin_dir / "Sources" / "shared_preferences_foundation" / "Plugin.swift").write_text(
        "public final class SharedPreferencesPlugin {}\n", encoding="utf-8"
    )
    (spm_plugin_dir / "pubspec.yaml").write_text(
        "name: shared_preferences_foundation\nflutter:\n  plugin:\n    platforms:\n      ios:\n        pluginClass: SharedPreferencesPlugin\n",
        encoding="utf-8",
    )

    gen_spm = (
        proj
        / "ios"
        / "Flutter"
        / "ephemeral"
        / "Packages"
        / "FlutterGeneratedPluginSwiftPackage"
    )
    gen_spm.mkdir(parents=True)
    (gen_spm / "Package.swift").write_text(
        f'let package = Package(dependencies: [.package(name: "shared_preferences_foundation", path: "{spm_plugin_dir.as_posix()}")])\n',
        encoding="utf-8",
    )

    # 2. Legacy .podspec plugin
    pod_plugin_dir = tmp_path / "plugins" / "url_launcher_ios"
    (pod_plugin_dir / "ios" / "Classes").mkdir(parents=True)
    (pod_plugin_dir / "ios" / "Classes" / "FLTURLLauncherPlugin.h").write_text("@interface FLTURLLauncherPlugin : NSObject @end\n", encoding="utf-8")
    (pod_plugin_dir / "ios" / "Classes" / "FLTURLLauncherPlugin.m").write_text('#import "FLTURLLauncherPlugin.h"\n', encoding="utf-8")
    (pod_plugin_dir / "ios" / "url_launcher_ios.podspec").write_text(
        "Pod::Spec.new do |s|\n"
        "  s.name = 'url_launcher_ios'\n"
        "  s.source_files = 'Classes/**/*.{h,m}'\n"
        "  s.frameworks = 'SafariServices', 'UIKit'\n"
        "  s.libraries = 'z'\n"
        "end\n",
        encoding="utf-8",
    )
    (pod_plugin_dir / "pubspec.yaml").write_text(
        "name: url_launcher_ios\nflutter:\n  plugin:\n    platforms:\n      ios:\n        pluginClass: FLTURLLauncherPlugin\n",
        encoding="utf-8",
    )

    # 3. Cargokit Rust FFI plugin (e.g. LocalSend rust_lib_localsend_app)
    cargo_plugin_dir = tmp_path / "plugins" / "rust_lib_localsend_app"
    (cargo_plugin_dir / "ios").mkdir(parents=True)
    (cargo_plugin_dir / "rust").mkdir(parents=True)
    (cargo_plugin_dir / "cargokit").mkdir(parents=True)
    (cargo_plugin_dir / "rust" / "Cargo.toml").write_text(
        '[package]\nname = "rust_lib_localsend_app"\nversion = "0.1.0"\n[lib]\nname = "rust_lib_localsend_app"\n',
        encoding="utf-8",
    )
    (cargo_plugin_dir / "ios" / "rust_lib_localsend_app.podspec").write_text(
        "Pod::Spec.new do |s|\n"
        "  s.name = 'rust_lib_localsend_app'\n"
        "  s.script_phase = { :script => 'sh \"$PODS_TARGET_SRCROOT/../cargokit/build_pod.sh\" ../rust rust_lib_localsend_app' }\n"
        "end\n",
        encoding="utf-8",
    )

    (proj / ".flutter-plugins-dependencies").write_text(
        json.dumps(
            {
                "plugins": {
                    "ios": [
                        {"name": "shared_preferences_foundation", "path": str(spm_plugin_dir)},
                        {"name": "url_launcher_ios", "path": str(pod_plugin_dir)},
                        {"name": "rust_lib_localsend_app", "path": str(cargo_plugin_dir)},
                    ]
                }
            }
        ),
        encoding="utf-8",
    )

    plugins = flutter_ios_builder.discover_flutter_plugins(proj)
    by_name = {p.name: p for p in plugins}
    assert by_name["shared_preferences_foundation"].kind == "swiftpm"
    assert by_name["shared_preferences_foundation"].plugin_class == "SharedPreferencesPlugin"
    assert by_name["url_launcher_ios"].kind == "podspec"
    assert "SafariServices" in by_name["url_launcher_ios"].frameworks
    assert by_name["rust_lib_localsend_app"].kind == "cargokit"
    assert by_name["rust_lib_localsend_app"].rust_lib_name == "rust_lib_localsend_app"

    reg_h, reg_m = flutter_ios_builder.generate_plugin_registrant_m(plugins, tmp_path / "gen")
    assert reg_h.is_file() and reg_m.is_file()
    reg_src = reg_m.read_text(encoding="utf-8")
    assert "FLTURLLauncherPlugin registerWithRegistrar" in reg_src
    assert "SharedPreferencesPlugin registerWithRegistrar" in reg_src


def test_f37_cargokit_dylib_framework_wrap_and_embed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    static_a = tmp_path / "librust_lib_localsend_app.a"
    static_a.write_bytes(b"!<arch>\nFAKE_RUST_LIB")
    cmds: list[list[str]] = []

    def _fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        cmds.append(list(args))
        if "-o" in args:
            out_p = Path(args[args.index("-o") + 1])
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_bytes(_make_thin_arm64_macho_dylib())
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(flutter_ios_builder, "run_cmd", _fake_run)
    fw_dir = flutter_ios_builder.build_cargokit_dylib_framework(
        static_a,
        framework_name="rust_lib_localsend_app",
        output_dir=tmp_path / "fw-stage",
        bundle_id="org.localsend.localsendApp.rust_lib_localsend_app",
        version="1.19.1",
        min_ios_version="16.0",
        clang_bin="ios-arm64-clang",
    )
    assert fw_dir == (tmp_path / "fw-stage" / "rust_lib_localsend_app.framework").resolve()
    assert (fw_dir / "rust_lib_localsend_app").is_file()
    info = plistlib.loads((fw_dir / "Info.plist").read_bytes())
    assert info["CFBundleExecutable"] == "rust_lib_localsend_app"
    assert info["CFBundlePackageType"] == "FMWK"
    assert info["CFBundleIdentifier"] == "org.localsend.localsendApp.rust_lib_localsend_app"
    assert len(cmds) == 1
    assert "-dynamiclib" in cmds[0]
    assert "-Wl,-install_name,@rpath/rust_lib_localsend_app.framework/rust_lib_localsend_app" in cmds[0]
    assert "-Wl,-force_load" in cmds[0]
    assert str(static_a.resolve()) in cmds[0]


def test_flutter_assets_font_subset_and_impellerc(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proj = tmp_path / "app"
    (proj / "assets" / "fonts").mkdir(parents=True)
    (proj / "shaders").mkdir(parents=True)
    (proj / "assets" / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    (proj / "assets" / "fonts" / "Icons.ttf").write_bytes(b"FAKE-TTF")
    (proj / "shaders" / "blur.frag").write_text("void main() {}\n", encoding="utf-8")
    (proj / "pubspec.yaml").write_text(
        "name: demo\nflutter:\n"
        "  assets:\n    - assets/logo.png\n"
        "  fonts:\n    - family: Icons\n      fonts:\n        - asset: assets/fonts/Icons.ttf\n"
        "  shaders:\n    - shaders/blur.frag\n",
        encoding="utf-8",
    )

    fake_font_subset = tmp_path / "font-subset"
    fake_impellerc = tmp_path / "impellerc"
    fake_font_subset.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_impellerc.write_text("#!/bin/sh\n", encoding="utf-8")

    tools = flutter_ios_builder.FlutterHostTools(
        flutter_sdk=tmp_path / "sdk",
        engine_version="a" * 40,
        dart_bin=tmp_path / "dart",
        dartaotruntime_bin=None,
        frontend_server_snapshot=tmp_path / "frontend_server.dart.snapshot",
        frontend_server_is_aot=False,
        patched_sdk_dir=tmp_path / "patched",
        font_subset_bin=fake_font_subset,
        impellerc_bin=fake_impellerc,
        host_artifact_dir=tmp_path,
    )

    invoked: list[list[str]] = []

    def _fake_subproc_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        invoked.append(list(cmd))
        Path(cmd[1]).write_bytes(b"SUBSET-TTF")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def _fake_run_cmd(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        invoked.append(list(cmd))
        for tok in cmd:
            if tok.startswith("--sl="):
                Path(tok.split("=", 1)[1]).write_bytes(b"IPLR-METAL-SHADER")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", _fake_subproc_run)
    monkeypatch.setattr(flutter_ios_builder, "run_cmd", _fake_run_cmd)

    out_assets = tmp_path / "out_assets"
    res = flutter_ios_builder.build_flutter_assets(
        proj, out_assets, tools=tools, tree_shake_icons=True, used_codepoints=[0xE001, 0xE002]
    )
    assert res["subset_fonts"] == ["assets/fonts/Icons.ttf"]
    assert res["compiled_shaders"] == ["shaders/blur.frag"]
    assert (out_assets / "assets" / "fonts" / "Icons.ttf").read_bytes() == b"SUBSET-TTF"
    assert (out_assets / "shaders" / "blur.frag").read_bytes() == b"IPLR-METAL-SHADER"
    assert json.loads((out_assets / "AssetManifest.json").read_text(encoding="utf-8"))


def test_f39_federated_dart_plugin_discovery_and_registrant_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proj = tmp_path / "federated-app"
    (proj / "lib").mkdir(parents=True)
    (proj / ".dart_tool").mkdir(parents=True)
    entry_dart = proj / "lib" / "main.dart"
    entry_dart.write_text(
        "Future<void> main(List<String> args) async {\n  // app start\n}\n",
        encoding="utf-8",
    )
    (proj / "pubspec.yaml").write_text(
        "name: sample_app\n"
        "version: 1.0.0+1\n"
        "dependencies:\n"
        "  flutter:\n"
        "    sdk: flutter\n"
        "  shared_preferences: ^2.3.0\n"
        "  path_provider: ^2.1.0\n"
        "  url_launcher: ^6.3.0\n",
        encoding="utf-8",
    )

    pkgs_root = tmp_path / "pub-pkgs"

    def _write_pkg(name: str, pubspec_body: str) -> Path:
        p = pkgs_root / name
        (p / "lib").mkdir(parents=True, exist_ok=True)
        (p / "pubspec.yaml").write_text(pubspec_body, encoding="utf-8")
        (p / "lib" / f"{name}.dart").write_text(f"// {name}\n", encoding="utf-8")
        return p

    sp_iface = _write_pkg(
        "shared_preferences",
        "name: shared_preferences\n"
        "flutter:\n"
        "  plugin:\n"
        "    platforms:\n"
        "      ios:\n"
        "        default_package: shared_preferences_foundation\n",
    )
    sp_ios = _write_pkg(
        "shared_preferences_foundation",
        "name: shared_preferences_foundation\n"
        "flutter:\n"
        "  plugin:\n"
        "    implements: shared_preferences\n"
        "    platforms:\n"
        "      ios:\n"
        "        pluginClass: SharedPreferencesPlugin\n"
        "        dartPluginClass: SharedPreferencesFoundation\n"
        "        sharedDarwinSource: true\n",
    )
    pp_ios = _write_pkg(
        "path_provider_foundation",
        "name: path_provider_foundation\n"
        "flutter:\n"
        "  plugin:\n"
        "    implements: path_provider\n"
        "    platforms:\n"
        "      ios:\n"
        "        dartPluginClass: PathProviderFoundation\n",
    )
    ul_ios = _write_pkg(
        "url_launcher_ios",
        "name: url_launcher_ios\n"
        "flutter:\n"
        "  plugin:\n"
        "    implements: url_launcher\n"
        "    platforms:\n"
        "      ios:\n"
        "        pluginClass: URLLauncherPlugin\n"
        "        dartPluginClass: UrlLauncherIOS\n",
    )
    ul_android = _write_pkg(
        "url_launcher_android",
        "name: url_launcher_android\n"
        "flutter:\n"
        "  plugin:\n"
        "    implements: url_launcher\n"
        "    platforms:\n"
        "      android:\n"
        "        dartPluginClass: UrlLauncherAndroid\n",
    )
    dev_only_ios = _write_pkg(
        "dev_only_ios",
        "name: dev_only_ios\n"
        "flutter:\n"
        "  plugin:\n"
        "    platforms:\n"
        "      ios:\n"
        "        dartPluginClass: DevOnlyIOS\n",
    )

    rel_pp_uri = os.path.relpath(pp_ios, proj / ".dart_tool").replace("\\", "/")
    (proj / ".dart_tool" / "package_config.json").write_text(
        json.dumps(
            {
                "configVersion": 2,
                "packages": [
                    {"name": "sample_app", "rootUri": "../", "packageUri": "lib/", "languageVersion": "3.5"},
                    {"name": "shared_preferences", "rootUri": sp_iface.as_uri(), "packageUri": "lib/"},
                    {"name": "shared_preferences_foundation", "rootUri": sp_ios.as_uri(), "packageUri": "lib/"},
                    {"name": "path_provider_foundation", "rootUri": rel_pp_uri, "packageUri": "lib/"},
                    {"name": "url_launcher_ios", "rootUri": ul_ios.as_uri(), "packageUri": "lib/"},
                    {"name": "url_launcher_android", "rootUri": ul_android.as_uri(), "packageUri": "lib/"},
                    {"name": "dev_only_ios", "rootUri": dev_only_ios.as_uri(), "packageUri": "lib/"},
                ],
            }
        ),
        encoding="utf-8",
    )
    (proj / "pubspec.lock").write_text(
        "packages:\n"
        "  shared_preferences_foundation:\n"
        "    dependency: transitive\n"
        "    source: hosted\n"
        '    version: "2.5.6"\n'
        "  path_provider_foundation:\n"
        "    dependency: transitive\n"
        "    source: hosted\n"
        '    version: "3.0.0"\n'
        "  url_launcher_ios:\n"
        "    dependency: transitive\n"
        "    source: hosted\n"
        '    version: "6.4.1"\n'
        "  dev_only_ios:\n"
        "    dependency: \"direct dev\"\n"
        "    source: hosted\n"
        '    version: "0.1.0"\n',
        encoding="utf-8",
    )

    discovered = flutter_ios_builder.discover_ios_dart_plugins(proj)
    assert [(p.package_name, p.dart_plugin_class) for p in discovered] == [
        ("path_provider_foundation", "PathProviderFoundation"),
        ("shared_preferences_foundation", "SharedPreferencesFoundation"),
        ("url_launcher_ios", "UrlLauncherIOS"),
    ]

    # Exercise compile_kernel_dill end-to-end (with mocked frontend_server invocation)
    tools = flutter_ios_builder.FlutterHostTools(
        flutter_sdk=tmp_path / "sdk",
        engine_version="b" * 40,
        dart_bin=tmp_path / "dart",
        dartaotruntime_bin=None,
        frontend_server_snapshot=tmp_path / "frontend_server.dart.snapshot",
        frontend_server_is_aot=False,
        patched_sdk_dir=tmp_path / "patched",
        font_subset_bin=None,
        impellerc_bin=None,
        host_artifact_dir=tmp_path,
    )
    captured_cmds: list[list[str]] = []

    def _fake_run_cmd(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured_cmds.append(list(args))
        out_idx = args.index("--output-dill") + 1
        Path(args[out_idx]).write_bytes(b"\x90\xab\xcd\xefDILL")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(flutter_ios_builder, "run_cmd", _fake_run_cmd)
    out_dill = tmp_path / "out" / "app.dill"
    flutter_ios_builder.compile_kernel_dill(
        tools,
        project_dir=proj,
        entry_dart=entry_dart,
        output_dill=out_dill,
        build_mode="release",
    )

    reg_file = proj / ".dart_tool" / "flutter_build" / "dart_plugin_registrant.dart"
    wrapper_file = proj / ".dart_tool" / "flutter_build" / "main_ios_with_registrant.dart"
    assert reg_file.is_file() and wrapper_file.is_file()

    reg_bytes = reg_file.read_bytes()
    wrapper_bytes = wrapper_file.read_bytes()
    assert b"\r" not in reg_bytes and b"\r" not in wrapper_bytes

    reg_text = reg_bytes.decode("utf-8")
    assert "// @dart = 3.5" in reg_text
    assert "@pragma('vm:entry-point')" in reg_text
    assert "class _PluginRegistrant" in reg_text
    assert "static void register()" in reg_text
    assert "if (Platform.isIOS)" in reg_text
    assert "PathProviderFoundation.registerWith();" in reg_text
    assert "SharedPreferencesFoundation.registerWith();" in reg_text
    assert "UrlLauncherIOS.registerWith();" in reg_text
    assert "DevOnlyIOS" not in reg_text
    assert "UrlLauncherAndroid" not in reg_text

    wrapper_text = wrapper_bytes.decode("utf-8")
    assert "import 'dart_plugin_registrant.dart' as _registrant;" in wrapper_text
    assert "import 'package:sample_app/main.dart' as _entrypoint;" in wrapper_text
    assert "Future<void> main(List<String> args) async {" in wrapper_text
    assert wrapper_text.index("_registrant.registerIosDartPlugins();") < wrapper_text.index(
        "await _entrypoint.main(args);"
    )

    assert len(captured_cmds) == 1
    cmd = captured_cmds[0]
    reg_uri = reg_file.resolve().as_uri()
    assert "--aot" in cmd and "--tfa" in cmd
    assert "--source" in cmd and reg_uri in cmd
    assert "package:flutter/src/dart_plugin_registrant.dart" in cmd
    assert f"-Dflutter.dart_plugin_registrant={reg_uri}" in cmd
    assert cmd[-1] == str(wrapper_file.resolve())

    # Verify idempotent re-run & synchronous void main() signature adaptation
    entry_dart.write_text("void main() {\n  // sync main\n}\n", encoding="utf-8")
    res_sync = flutter_ios_builder.prepare_dart_plugin_registrant(
        project_dir=proj, entry_dart=entry_dart, wrap_entrypoint=True
    )
    assert res_sync.generated and res_sync.wrapped_entrypoint and not res_sync.preserved_existing
    sync_wrapper = wrapper_file.read_text(encoding="utf-8")
    assert "void main() {" in sync_wrapper
    assert "_entrypoint.main();" in sync_wrapper
    assert "await _entrypoint.main" not in sync_wrapper


def test_f39_dart_plugin_registrant_non_federated_skip_and_custom_preserve(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tools = flutter_ios_builder.FlutterHostTools(
        flutter_sdk=tmp_path / "sdk",
        engine_version="c" * 40,
        dart_bin=tmp_path / "dart",
        dartaotruntime_bin=None,
        frontend_server_snapshot=tmp_path / "frontend_server.dart.snapshot",
        frontend_server_is_aot=False,
        patched_sdk_dir=tmp_path / "patched",
        font_subset_bin=None,
        impellerc_bin=None,
        host_artifact_dir=tmp_path,
    )
    captured_cmds: list[list[str]] = []

    def _fake_run_cmd(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured_cmds.append(list(args))
        out_idx = args.index("--output-dill") + 1
        Path(args[out_idx]).write_bytes(b"\x90\xab\xcd\xefDILL")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(flutter_ios_builder, "run_cmd", _fake_run_cmd)

    # 1. Non-federated project: safely skips without creating any registrant files
    plain_proj = tmp_path / "plain-app"
    (plain_proj / "lib").mkdir(parents=True)
    (plain_proj / ".dart_tool").mkdir(parents=True)
    plain_entry = plain_proj / "lib" / "main.dart"
    plain_entry.write_text("void main() {}\n", encoding="utf-8")
    (plain_proj / "pubspec.yaml").write_text("name: plain_app\n", encoding="utf-8")
    plain_dep = tmp_path / "plain-dep"
    plain_dep.mkdir()
    (plain_dep / "pubspec.yaml").write_text("name: collection\n", encoding="utf-8")
    (plain_proj / ".dart_tool" / "package_config.json").write_text(
        json.dumps(
            {
                "configVersion": 2,
                "packages": [
                    {"name": "plain_app", "rootUri": "../", "packageUri": "lib/"},
                    {"name": "collection", "rootUri": plain_dep.as_uri(), "packageUri": "lib/"},
                ],
            }
        ),
        encoding="utf-8",
    )

    plain_res = flutter_ios_builder.prepare_dart_plugin_registrant(
        project_dir=plain_proj, entry_dart=plain_entry
    )
    assert plain_res.plugins == ()
    assert plain_res.registrant_path is None
    assert plain_res.effective_entry_dart == plain_entry.resolve()
    assert not plain_res.generated and not plain_res.preserved_existing and not plain_res.wrapped_entrypoint
    assert not (plain_proj / ".dart_tool" / "flutter_build" / "dart_plugin_registrant.dart").exists()

    flutter_ios_builder.compile_kernel_dill(
        tools,
        project_dir=plain_proj,
        entry_dart=plain_entry,
        output_dill=tmp_path / "plain.dill",
        build_mode="release",
    )
    assert "--source" not in captured_cmds[-1]
    assert not any(tok.startswith("-Dflutter.dart_plugin_registrant=") for tok in captured_cmds[-1])
    assert captured_cmds[-1][-1] == str(plain_entry.resolve())

    # 2. Existing custom registrant: preserved untouched and still wired into frontend_server
    custom_proj = tmp_path / "custom-app"
    (custom_proj / "lib").mkdir(parents=True)
    (custom_proj / ".dart_tool" / "flutter_build").mkdir(parents=True)
    custom_entry = custom_proj / "lib" / "main.dart"
    custom_entry.write_text("void main() {}\n", encoding="utf-8")
    (custom_proj / "pubspec.yaml").write_text("name: custom_app\n", encoding="utf-8")

    fed_pkg = tmp_path / "fed-pkg"
    fed_pkg.mkdir()
    (fed_pkg / "pubspec.yaml").write_text(
        "name: shared_preferences_foundation\n"
        "flutter:\n"
        "  plugin:\n"
        "    platforms:\n"
        "      ios:\n"
        "        dartPluginClass: SharedPreferencesFoundation\n",
        encoding="utf-8",
    )
    (custom_proj / ".dart_tool" / "package_config.json").write_text(
        json.dumps(
            {
                "configVersion": 2,
                "packages": [
                    {"name": "custom_app", "rootUri": "../", "packageUri": "lib/"},
                    {"name": "shared_preferences_foundation", "rootUri": fed_pkg.as_uri(), "packageUri": "lib/"},
                ],
            }
        ),
        encoding="utf-8",
    )

    custom_reg = custom_proj / ".dart_tool" / "flutter_build" / "dart_plugin_registrant.dart"
    custom_body = (
        "// Custom project-owned Dart plugin registrant\n"
        "@pragma('vm:entry-point')\n"
        "class _PluginRegistrant {\n"
        "  @pragma('vm:entry-point')\n"
        "  static void register() {}\n"
        "}\n"
    )
    custom_reg.write_bytes(custom_body.encode("utf-8"))

    res_custom = flutter_ios_builder.prepare_dart_plugin_registrant(
        project_dir=custom_proj, entry_dart=custom_entry
    )
    assert res_custom.preserved_existing is True
    assert res_custom.generated is False
    assert res_custom.wrapped_entrypoint is False
    assert res_custom.registrant_path == custom_reg.resolve()
    assert res_custom.effective_entry_dart == custom_entry.resolve()
    assert custom_reg.read_text(encoding="utf-8") == custom_body
    assert not (custom_proj / ".dart_tool" / "flutter_build" / "main_ios_with_registrant.dart").exists()

    flutter_ios_builder.compile_kernel_dill(
        tools,
        project_dir=custom_proj,
        entry_dart=custom_entry,
        output_dill=tmp_path / "custom.dill",
        build_mode="release",
    )
    cmd_custom = captured_cmds[-1]
    custom_uri = custom_reg.resolve().as_uri()
    assert "--source" in cmd_custom and custom_uri in cmd_custom
    assert f"-Dflutter.dart_plugin_registrant={custom_uri}" in cmd_custom
    assert cmd_custom[-1] == str(custom_entry.resolve())
    assert custom_reg.read_text(encoding="utf-8") == custom_body


def test_f40_material_icons_pub_workspace_package_fonts_and_asset_manifest_bin(
    tmp_path: Path,
) -> None:
    # Dart Pub Workspace layout: parent workspace holds `.dart_tool/package_config.json` & `pubspec.lock`
    ws_root = tmp_path / "pub-workspace"
    app_dir = ws_root / "app"
    (app_dir / "assets").mkdir(parents=True)
    (ws_root / ".dart_tool").mkdir(parents=True)
    (ws_root / "pubspec.yaml").write_text(
        "name: ws_root\nworkspace:\n  - app\n",
        encoding="utf-8",
    )
    (app_dir / "assets" / "brand.png").write_bytes(b"\x89PNG\r\n\x1a\nBRAND")
    (app_dir / "pubspec.yaml").write_text(
        "name: ws_app\n"
        "dependencies:\n"
        "  cupertino_icons: ^1.0.8\n"
        "  yaru: ^5.0.0\n"
        "flutter:\n"
        "  uses-material-design: true\n"
        "  assets:\n"
        "    - assets/brand.png\n",
        encoding="utf-8",
    )

    # Dependency packages declaring `flutter.fonts` and `flutter.assets`
    pkgs_root = tmp_path / "pub-cache-pkgs"
    cup_dir = pkgs_root / "cupertino_icons"
    (cup_dir / "assets").mkdir(parents=True)
    (cup_dir / "assets" / "CupertinoIcons.ttf").write_bytes(b"CUPERTINO-TTF-DATA")
    (cup_dir / "pubspec.yaml").write_text(
        "name: cupertino_icons\n"
        "flutter:\n"
        "  fonts:\n"
        "    - family: CupertinoIcons\n"
        "      fonts:\n"
        "        - asset: assets/CupertinoIcons.ttf\n",
        encoding="utf-8",
    )

    yaru_dir = pkgs_root / "yaru"
    (yaru_dir / "assets" / "icons").mkdir(parents=True)
    (yaru_dir / "assets" / "icons" / "badge.svg").write_bytes(b"<svg/>")
    (yaru_dir / "fonts").mkdir(parents=True)
    (yaru_dir / "fonts" / "YaruIcons.ttf").write_bytes(b"YARU-TTF-DATA")
    (yaru_dir / "pubspec.yaml").write_text(
        "name: yaru\n"
        "flutter:\n"
        "  assets:\n"
        "    - assets/icons/\n"
        "  fonts:\n"
        "    - family: YaruIcons\n"
        "      fonts:\n"
        "        - asset: fonts/YaruIcons.ttf\n"
        "          weight: 400\n",
        encoding="utf-8",
    )

    dev_pkg_dir = pkgs_root / "dev_theme_pkg"
    (dev_pkg_dir / "assets").mkdir(parents=True)
    (dev_pkg_dir / "assets" / "dev_only.png").write_bytes(b"DEV-ONLY")
    (dev_pkg_dir / "pubspec.yaml").write_text(
        "name: dev_theme_pkg\n"
        "flutter:\n"
        "  assets:\n"
        "    - assets/dev_only.png\n",
        encoding="utf-8",
    )

    (ws_root / ".dart_tool" / "package_config.json").write_text(
        json.dumps(
            {
                "configVersion": 2,
                "packages": [
                    {"name": "ws_app", "rootUri": "../app", "packageUri": "lib/"},
                    {"name": "cupertino_icons", "rootUri": cup_dir.as_uri(), "packageUri": "lib/"},
                    {"name": "yaru", "rootUri": yaru_dir.as_uri(), "packageUri": "lib/"},
                    {"name": "dev_theme_pkg", "rootUri": dev_pkg_dir.as_uri(), "packageUri": "lib/"},
                ],
            }
        ),
        encoding="utf-8",
    )
    (ws_root / "pubspec.lock").write_text(
        "packages:\n"
        "  cupertino_icons:\n"
        '    dependency: "direct main"\n'
        "    source: hosted\n"
        '    version: "1.0.8"\n'
        "  yaru:\n"
        '    dependency: "direct main"\n'
        "    source: hosted\n"
        '    version: "5.0.0"\n'
        "  dev_theme_pkg:\n"
        '    dependency: "direct dev"\n'
        "    source: hosted\n"
        '    version: "0.1.0"\n',
        encoding="utf-8",
    )

    # Mock Flutter SDK with MaterialIcons-Regular.otf
    sdk = tmp_path / "flutter-sdk"
    mat_otf = sdk / "bin" / "cache" / "artifacts" / "material_fonts" / "MaterialIcons-Regular.otf"
    mat_otf.parent.mkdir(parents=True)
    mat_otf.write_bytes(b"OTTO-FAKE-MATERIAL-ICONS-OTF")

    tools = flutter_ios_builder.FlutterHostTools(
        flutter_sdk=sdk,
        engine_version="d" * 40,
        dart_bin=tmp_path / "dart",
        dartaotruntime_bin=None,
        frontend_server_snapshot=tmp_path / "frontend_server.dart.snapshot",
        frontend_server_is_aot=False,
        patched_sdk_dir=tmp_path / "patched",
        font_subset_bin=None,
        impellerc_bin=None,
        host_artifact_dir=tmp_path,
    )

    out_assets = tmp_path / "flutter_assets_out"
    res = flutter_ios_builder.build_flutter_assets(
        app_dir,
        out_assets,
        tools=tools,
        tree_shake_icons=False,
    )

    assert res["material_icons_bundled"] is True
    assert res["package_assets_bundled"] == 3
    assert (out_assets / "fonts" / "MaterialIcons-Regular.otf").read_bytes() == b"OTTO-FAKE-MATERIAL-ICONS-OTF"
    assert (
        out_assets / "packages" / "cupertino_icons" / "assets" / "CupertinoIcons.ttf"
    ).read_bytes() == b"CUPERTINO-TTF-DATA"
    assert (
        out_assets / "packages" / "yaru" / "fonts" / "YaruIcons.ttf"
    ).read_bytes() == b"YARU-TTF-DATA"
    assert (
        out_assets / "packages" / "yaru" / "assets" / "icons" / "badge.svg"
    ).read_bytes() == b"<svg/>"
    assert not (out_assets / "packages" / "dev_theme_pkg").exists()

    # Verify FontManifest.json (pure LF)
    font_manifest_bytes = (out_assets / "FontManifest.json").read_bytes()
    assert b"\r" not in font_manifest_bytes
    font_manifest = json.loads(font_manifest_bytes.decode("utf-8"))
    by_family = {entry["family"]: entry["fonts"] for entry in font_manifest}
    assert by_family["MaterialIcons"] == [{"asset": "fonts/MaterialIcons-Regular.otf"}]
    assert by_family["packages/cupertino_icons/CupertinoIcons"] == [
        {"asset": "packages/cupertino_icons/assets/CupertinoIcons.ttf"}
    ]
    assert by_family["packages/yaru/YaruIcons"] == [
        {"asset": "packages/yaru/fonts/YaruIcons.ttf", "weight": 400}
    ]

    # Verify AssetManifest.json & StandardMessageCodec binary AssetManifest.bin round-trip
    json_manifest_bytes = (out_assets / "AssetManifest.json").read_bytes()
    assert b"\r" not in json_manifest_bytes
    json_manifest = json.loads(json_manifest_bytes.decode("utf-8"))
    assert "fonts/MaterialIcons-Regular.otf" in json_manifest
    assert "packages/cupertino_icons/assets/CupertinoIcons.ttf" in json_manifest
    assert "packages/yaru/fonts/YaruIcons.ttf" in json_manifest
    assert "packages/yaru/assets/icons/badge.svg" in json_manifest
    assert "assets/brand.png" in json_manifest

    bin_path = out_assets / "AssetManifest.bin"
    assert bin_path.is_file() and bin_path.stat().st_size > 0
    decoded = flutter_ios_builder.decode_standard_message_codec(bin_path.read_bytes())
    assert isinstance(decoded, dict)
    assert decoded["fonts/MaterialIcons-Regular.otf"] == [
        {"asset": "fonts/MaterialIcons-Regular.otf"}
    ]
    assert decoded["packages/cupertino_icons/assets/CupertinoIcons.ttf"] == [
        {"asset": "packages/cupertino_icons/assets/CupertinoIcons.ttf"}
    ]
    assert decoded["packages/yaru/assets/icons/badge.svg"] == [
        {"asset": "packages/yaru/assets/icons/badge.svg"}
    ]
    assert decoded["assets/brand.png"] == [{"asset": "assets/brand.png"}]

    # Also verify StandardMessageCodec handles all primitive/nested types cleanly
    sample = {
        "flag_t": True,
        "flag_f": False,
        "nil": None,
        "i32": 42,
        "i64": 1 << 40,
        "dpr": 2.0,
        "items": ["a", "b"],
    }
    encoded = flutter_ios_builder.encode_standard_message_codec(sample)
    assert flutter_ios_builder.decode_standard_message_codec(encoded) == sample


# ---------------------------------------------------------------------------
# 2. Task 2b — React Native / Expo iOS Builder Tests (F30 + Prebuilt + .hbc)
# ---------------------------------------------------------------------------


def test_rn_f30_hermesc_resolver_rejects_x86_64_on_arm64_and_builds_from_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    proj = tmp_path / "expo-app"
    # Stage an x86_64-only npm hermes-compiler binary (exact F30 scenario on ARM64 Linux / Termux!)
    npm_x64 = proj / "node_modules" / "hermes-compiler" / "hermesc" / "linux64-bin" / "hermesc"
    npm_x64.parent.mkdir(parents=True)
    npm_x64.write_bytes(_make_elf64_stub(62))  # EM_X86_64
    (proj / "node_modules" / "hermes-compiler" / "package.json").write_text(
        json.dumps({"name": "hermes-compiler", "version": "0.12.0"}), encoding="utf-8"
    )

    # Verify x86_64 ELF is rejected on linux-arm64
    assert rn_expo_ios_builder.binary_matches_host_arch(
        npm_x64, host_os="linux", host_arch="x86_64"
    )
    assert not rn_expo_ios_builder.binary_matches_host_arch(
        npm_x64, host_os="linux", host_arch="aarch64"
    )

    # Prepare a mock MIT Hermes source tarball & mock cmake/ninja build emitting an aarch64 ELF
    src_tar_bytes = io.BytesIO()
    with tarfile.open(fileobj=src_tar_bytes, mode="w:gz") as tf:
        info = tarfile.TarInfo("hermes-v0.12.0/CMakeLists.txt")
        data = b"project(hermes)\n"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    tar_payload = src_tar_bytes.getvalue()

    built_urls: list[str] = []
    cmake_cmds: list[list[str]] = []

    def _fake_download(url: str, dest: str | Path, **kwargs: Any) -> Path:
        built_urls.append(url)
        Path(dest).write_bytes(tar_payload)
        return Path(dest)

    def _fake_run_cmd(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        cmake_cmds.append(list(args))
        if "--build" in args:
            bdir = Path(args[args.index("--build") + 1])
            out_bin = bdir / "bin" / ("hermesc.exe" if os.name == "nt" else "hermesc")
            out_bin.parent.mkdir(parents=True, exist_ok=True)
            out_bin.write_bytes(_make_elf64_stub(183))  # EM_AARCH64
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(rn_expo_ios_builder, "download_file", _fake_download)
    monkeypatch.setattr(rn_expo_ios_builder, "run_cmd", _fake_run_cmd)
    monkeypatch.setattr(rn_expo_ios_builder, "which_linux_tool", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(shutil, "which", lambda name: None if name == "hermesc" else f"/usr/bin/{name}")

    tc = tmp_path / "tool-cache"
    resolved = rn_expo_ios_builder.resolve_or_build_hermesc(
        proj,
        tool_cache_dir=tc,
        host_os="linux",
        host_arch="aarch64",
        env={},
        work_dir=tmp_path / "hermes-wd",
    )
    assert resolved.is_file()
    assert len(built_urls) == 1 and "facebook/hermes/archive/refs/tags/v0.12.0.tar.gz" in built_urls[0]
    assert any("--target" in c and "hermesc" in c for c in cmake_cmds)
    assert rn_expo_ios_builder.detect_binary_arch(resolved) == ("linux", "aarch64")

    # Second resolution on linux-aarch64 must reuse tool_cache without rebuilding
    resolved_cached = rn_expo_ios_builder.resolve_or_build_hermesc(
        proj,
        tool_cache_dir=tc,
        host_os="linux",
        host_arch="aarch64",
        env={},
    )
    assert resolved_cached == resolved
    assert len(built_urls) == 1

    # Explicit HERMES_CLI_PATH override takes top priority
    override_bin = tmp_path / "custom-hermesc-arm64"
    override_bin.write_bytes(_make_elf64_stub(183))
    r_override = rn_expo_ios_builder.resolve_or_build_hermesc(
        proj,
        host_os="linux",
        host_arch="aarch64",
        env={"HERMES_CLI_PATH": str(override_bin)},
    )
    assert r_override == override_bin.resolve()


def test_rn_hbc_compilation_and_prebuilt_xcframework_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Verify hermesc invocation and Hermes .hbc magic check
    js_in = tmp_path / "index.js"
    js_in.write_text("console.log('hello');\n", encoding="utf-8")
    hbc_out = tmp_path / "main.jsbundle"
    hermesc_bin = tmp_path / "hermesc"
    hermesc_bin.write_bytes(_make_elf64_stub(62))

    recorded: list[list[str]] = []

    def _fake_hermesc(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded.append(list(args))
        out_p = Path(args[args.index("-out") + 1])
        out_p.write_bytes(rn_expo_ios_builder.HERMES_HBC_MAGIC + b"\x60\x00\x00\x00HBC_BODY")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(rn_expo_ios_builder, "run_cmd", _fake_hermesc)
    out = rn_expo_ios_builder.compile_hbc_bundle(hermesc_bin, js_in, hbc_out)
    assert out == hbc_out
    assert "-emit-binary" in recorded[0]
    assert hbc_out.read_bytes().startswith(rn_expo_ios_builder.HERMES_HBC_MAGIC)

    # 2. Verify React-Core-prebuilt & Hermes XCFramework staging with SHA-256 verification
    archives: dict[str, tuple[bytes, str]] = {}
    for fw_full in rn_expo_ios_builder.REACT_PREBUILT_XCFRAMEWORKS:
        fw_stem = Path(fw_full).stem
        stage = tmp_path / f"mk-{fw_stem}"
        xcfw = _make_xcframework_dir(stage, fw_stem)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            tf.add(xcfw, arcname=fw_full)
        raw = buf.getvalue()
        archives[fw_full] = (raw, hashlib.sha256(raw).hexdigest())

    def _fake_dl(url: str, dest: str | Path, expected_sha256: str = "", **kwargs: Any) -> Path:
        dest_name = Path(dest).name
        for fw_full, (raw, sha) in archives.items():
            if dest_name.startswith(fw_full):
                assert expected_sha256 == sha
                Path(dest).write_bytes(raw)
                return Path(dest)
        raise AssertionError(f"Unexpected prebuilt URL/dest: {url} -> {dest_name}")

    monkeypatch.setattr(rn_expo_ios_builder, "download_file", _fake_dl)
    staged = rn_expo_ios_builder.stage_react_prebuilt_xcframeworks(
        rn_version="0.79.0",
        cache_dir=tmp_path / "rn-cache",
        expected_sha256s={k: v[1] for k, v in archives.items()},
    )
    assert set(staged.keys()) == set(rn_expo_ios_builder.REACT_PREBUILT_XCFRAMEWORKS)
    for fw_path in staged.values():
        assert (fw_path / "Info.plist").is_file()

    # 3. Verify RN IPA authenticity floor (>= 6 MiB + .hbc + React linkage)
    stub_ipa = _make_sample_ipa(tmp_path / "stub.ipa")
    stub_res = rn_expo_ios_builder.verify_rn_ipa_authenticity(stub_ipa)
    assert not stub_res["passed"]

    real_ipa = _make_sample_ipa(
        tmp_path / "authentic-rn.ipa",
        exe_payload=_make_thin_arm64_macho_dylib(b"@rpath/React.framework/React\x00RCTAppDelegate\x00"),
        extra_files={
            "Payload/DemoApp.app/main.jsbundle": rn_expo_ios_builder.HERMES_HBC_MAGIC + (b"\x00" * (6 * 1024 * 1024)),
            "Payload/DemoApp.app/Frameworks/React.framework/React": _make_thin_arm64_macho_dylib(),
        },
    )
    real_res = rn_expo_ios_builder.verify_rn_ipa_authenticity(real_ipa)
    assert real_res["passed"] is True
    assert real_res["is_hermes_hbc"] is True
    assert real_res["links_react"] is True


def test_f33_rn_tar_dot_root_header_normalization_and_cmake4_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Tarball containing root '.' directory entry (Maven hermes-ios-release.tar.gz) extracts cleanly
    src_dir = tmp_path / "tar-src"
    (src_dir / "hermes.xcframework").mkdir(parents=True)
    (src_dir / "hermes.xcframework" / "Info.plist").write_text("<plist/>", encoding="utf-8")
    tgz = tmp_path / "hermes-root-dot.tar.gz"
    with tarfile.open(tgz, "w:gz") as tf:
        dot_info = tarfile.TarInfo(name=".")
        dot_info.type = tarfile.DIRTYPE
        tf.addfile(dot_info)
        tf.add(src_dir / "hermes.xcframework", arcname="./hermes.xcframework")

    extract_dest = tmp_path / "tar-out"
    rn_expo_ios_builder._extract_archive_zero_symlink(tgz, extract_dest)
    assert (extract_dest / "hermes.xcframework" / "Info.plist").is_file()

    # Path traversal still rejected
    bad_tgz = tmp_path / "bad.tar.gz"
    with tarfile.open(bad_tgz, "w:gz") as tf:
        ti = tarfile.TarInfo(name="../escape.txt")
        ti.size = 1
        tf.addfile(ti, io.BytesIO(b"x"))
    with pytest.raises(rn_expo_ios_builder.ReactNativeIosBuildError, match="Unsafe tar member"):
        rn_expo_ios_builder._extract_archive_zero_symlink(bad_tgz, tmp_path / "bad-out")

    # 2. RN 0.81 React.xcframework header normalization: React_Core/ -> React/ & Yoga/ -> yoga/ (zero symlinks)
    react_xcfw = _make_xcframework_dir(tmp_path / "rn081", "React")
    hdrs = react_xcfw / "ios-arm64" / "React.framework" / "Headers"
    (hdrs / "React_Core").mkdir(parents=True)
    (hdrs / "React_Core" / "RCTBundleURLProvider.h").write_text("// core\n", encoding="utf-8")
    (hdrs / "React_RCTAppDelegate").mkdir(parents=True)
    (hdrs / "React_RCTAppDelegate" / "RCTAppDelegate.h").write_text("// appdelegate\n", encoding="utf-8")
    (hdrs / "Yoga").mkdir(parents=True)
    (hdrs / "Yoga" / "Yoga.h").write_text("// yoga\n", encoding="utf-8")

    overlay = rn_expo_ios_builder.normalize_react_xcframework_headers(
        {"React.xcframework": react_xcfw}, tmp_path / "wd-norm"
    )
    assert overlay is not None
    assert (overlay / "React" / "RCTBundleURLProvider.h").is_file()
    assert (overlay / "React" / "RCTAppDelegate.h").is_file()
    assert (overlay / "yoga" / "Yoga.h").is_file()
    assert not (overlay / "yoga").is_symlink()

    # 3. Hermes v0.12.0 source fallback passes -DCMAKE_POLICY_VERSION_MINIMUM=3.5 for CMake 4.x
    hermes_tgz = tmp_path / "hermes-v0.12.0.tar.gz"
    with tarfile.open(hermes_tgz, "w:gz") as tf:
        ti = tarfile.TarInfo(name="hermes-0.12.0/CMakeLists.txt")
        ti.size = 4
        tf.addfile(ti, io.BytesIO(b"#ok\n"))

    cmake_cmds: list[list[str]] = []

    def _fake_hermes_dl(url: str, dest: str | Path, **kwargs: Any) -> Path:
        shutil.copy2(hermes_tgz, dest)
        return Path(dest)

    def _fake_cmake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        cmake_cmds.append(list(args))
        if "--build" in args:
            bdir = Path(args[args.index("--build") + 1])
            exe = "hermesc.exe" if os.name == "nt" else "hermesc"
            out_b = bdir / "bin" / exe
            out_b.parent.mkdir(parents=True, exist_ok=True)
            out_b.write_bytes(b"FAKE_HERMESC")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(rn_expo_ios_builder, "download_file", _fake_hermes_dl)
    monkeypatch.setattr(rn_expo_ios_builder, "run_cmd", _fake_cmake_run)
    monkeypatch.setattr(rn_expo_ios_builder, "which_linux_tool", lambda n: f"/usr/bin/{n}")
    built = rn_expo_ios_builder.build_hermesc_from_source(
        hermes_tag="v0.12.0",
        dest_binary=tmp_path / "out-hermesc",
        work_dir=tmp_path / "hermesc-wd",
    )
    assert built.is_file()
    assert "-DCMAKE_POLICY_VERSION_MINIMUM=3.5" in cmake_cmds[0]


# ---------------------------------------------------------------------------
# 3. Task 2c — .NET 9/10/11 NativeAOT `ilc` + `.podspec` `:http` Fetcher Tests
# ---------------------------------------------------------------------------


def test_dotnet_nativeaot_ilc_and_ld64_lld_command_builders(tmp_path: Path) -> None:
    msb = dotnet_ios_aot_builder.build_msbuild_bypass_args(tfm="net10.0-ios", rid="ios-arm64")
    assert "-p:_CanOutputAppBundle=false" in msb
    assert "-p:EnableCodeSigning=false" in msb
    assert "-p:SkipXcodeValidation=true" in msb
    assert "-p:PublishAot=true" in msb
    assert "-p:RuntimeIdentifier=ios-arm64" in msb

    rt_dir = tmp_path / "runtimes" / "ios-arm64" / "native"
    rt_dir.mkdir(parents=True)
    for lib_name in (
        "libbootstrapper.o",
        "libRuntime.WorkstationGC.a",
        "libSystem.Native.a",
        "libSystem.Globalization.Native.a",
    ):
        (rt_dir / lib_name).write_bytes(b"!<arch>\n")

    rsp_path = tmp_path / "ilc.rsp"
    ilc_cmd = dotnet_ios_aot_builder.build_ilc_command(
        ilc_bin=tmp_path / "ilc",
        input_assembly=tmp_path / "MyApp.dll",
        output_obj=tmp_path / "MyApp.o",
        reference_assemblies=[tmp_path / "System.Private.CoreLib.dll", tmp_path / "Microsoft.iOS.dll"],
        runtime_native_dir=rt_dir,
        target_os="ios",
        target_arch="arm64",
        response_file=rsp_path,
    )
    assert ilc_cmd == [str(tmp_path / "ilc"), f"@{rsp_path}"]
    rsp_bytes = rsp_path.read_bytes()
    assert b"\r\n" not in rsp_bytes  # Pure LF response file
    rsp_text = rsp_bytes.decode("utf-8")
    assert "--targetos:ios" in rsp_text
    assert "--targetarch:arm64" in rsp_text
    assert "-O" in rsp_text

    ios_sdk = tmp_path / "iPhoneOS.sdk"
    (ios_sdk / "System" / "Library" / "Frameworks").mkdir(parents=True)
    (ios_sdk / "usr" / "lib").mkdir(parents=True)
    (ios_sdk / "SDKSettings.json").write_text(json.dumps({"Version": "18.2"}), encoding="utf-8")

    link_cmd = dotnet_ios_aot_builder.build_ld64_lld_link_command(
        linker_bin="/usr/bin/ld64.lld",
        object_files=[tmp_path / "MyApp.o"],
        runtime_native_dir=rt_dir,
        ios_sdk_path=ios_sdk,
        output_binary=tmp_path / "MyApp",
        ios_deployment_target="16.0",
    )
    assert link_cmd[0] == "/usr/bin/ld64.lld"
    assert "-platform_version" in link_cmd
    idx_pv = link_cmd.index("-platform_version")
    assert link_cmd[idx_pv + 1 : idx_pv + 4] == ["ios", "16.0", "18.2"]
    assert str(rt_dir / "libRuntime.WorkstationGC.a") in link_cmd
    assert "-syslibroot" in link_cmd


def test_podspec_http_fetcher_mobilevlckit_sha256_and_zero_symlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Build a real tar.gz containing MobileVLCKit.xcframework + an internal symlink
    stage = tmp_path / "vlc-src"
    xcfw = _make_xcframework_dir(stage, "MobileVLCKit")
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
        tf.add(xcfw, arcname="MobileVLCKit-binary/MobileVLCKit.xcframework")
        sym = tarfile.TarInfo("MobileVLCKit-binary/MobileVLCKit.xcframework/ios-arm64/MobileVLCKit.framework/Headers/Current.h")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "MobileVLCKit.h"
        tf.addfile(sym)
    tar_bytes = tar_buf.getvalue()
    tar_sha = hashlib.sha256(tar_bytes).hexdigest()

    podspec_file = tmp_path / "MobileVLCKit.podspec"
    podspec_file.write_text(
        "Pod::Spec.new do |s|\n"
        "  s.name = 'MobileVLCKit'\n"
        "  s.version = '3.6.0'\n"
        "  s.ios.deployment_target = '12.0'\n"
        f"  s.source = {{ :http => 'https://download.videolan.org/pub/cocoapods/prod/MobileVLCKit-#{{s.version}}.tar.gz', :sha256 => '{tar_sha}' }}\n"
        "  s.vendored_frameworks = 'MobileVLCKit.xcframework'\n"
        "  s.frameworks = ['AudioToolbox', 'AVFoundation', 'VideoToolbox']\n"
        "  s.libraries = 'bz2', 'iconv'\n"
        "end\n",
        encoding="utf-8",
    )

    parsed = dotnet_ios_aot_builder.parse_podspec_http_source(podspec_file)
    assert parsed.name == "MobileVLCKit"
    assert parsed.http_url == "https://download.videolan.org/pub/cocoapods/prod/MobileVLCKit-3.6.0.tar.gz"
    assert parsed.sha256 == tar_sha
    assert "MobileVLCKit.xcframework" in parsed.vendored_frameworks
    assert "VideoToolbox" in parsed.frameworks

    def _fake_download(url: str, dest: str | Path, expected_sha256: str = "", **kwargs: Any) -> Path:
        assert url == parsed.http_url
        assert expected_sha256 == tar_sha
        Path(dest).write_bytes(tar_bytes)
        return Path(dest)

    monkeypatch.setattr(dotnet_ios_aot_builder, "download_file", _fake_download)
    fetched = dotnet_ios_aot_builder.fetch_podspec_http_framework(
        podspec_file,
        cache_dir=tmp_path / "pod-cache",
        flatten_symlinks=True,
    )
    assert fetched.archive_sha256 == tar_sha
    assert len(fetched.xcframework_paths) == 1
    assert fetched.resolved_slices[0].library_path.name == "MobileVLCKit.framework"

    # Assert zero symlinks across extracted tree (NTFS ReparsePoint == 0)
    for item in fetched.cache_dir.rglob("*"):
        assert not item.is_symlink(), f"Unexpected symlink in extracted podspec framework: {item}"
    flat_hdr = (
        fetched.xcframework_paths[0]
        / "ios-arm64"
        / "MobileVLCKit.framework"
        / "Headers"
        / "Current.h"
    )
    assert flat_hdr.is_file() and "MobileVLCKit umbrella header" in flat_hdr.read_text(encoding="utf-8")

    # Plain HTTP URL must be rejected strictly
    bad_pod = tmp_path / "Insecure.podspec.json"
    bad_pod.write_text(
        json.dumps({"name": "Bad", "version": "1.0", "source": {"http": "http://example.com/bad.zip"}}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        dotnet_ios_aot_builder.fetch_podspec_http_framework(bad_pod, cache_dir=tmp_path / "bad-cache")


# ---------------------------------------------------------------------------
# 4. Task 4 — ASC Provisioning (`actions/provision`) & TestFlight Uploader Tests
# ---------------------------------------------------------------------------


def test_asc_appstore_env_secret_masking(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("APPSTORE_API_KEY_ID", "KEYID12345")
    monkeypatch.setenv("APPSTORE_ISSUER_ID", "11111111-2222-3333-4444-555555555555")
    monkeypatch.setenv("APPSTORE_API_PRIVATE_KEY", "-----BEGIN PRIVATE KEY-----\nSECRET_LINE\n-----END PRIVATE KEY-----")
    monkeypatch.setenv("APPSTORE_CERTIFICATES_FILE_BASE64", "U0VDUkVUX1AxMg==")
    monkeypatch.setenv("APPSTORE_CERTIFICATES_PASSWORD", "SUPER_P12_PASS")

    creds = asc_upload.resolve_asc_credentials()
    out = capsys.readouterr().out
    assert creds["key_id"] == "KEYID12345"
    assert creds["issuer_id"] == "11111111-2222-3333-4444-555555555555"
    assert "::add-mask::KEYID12345" in out
    assert "::add-mask::SECRET_LINE" in out
    assert "::add-mask::U0VDUkVUX1AxMg==" in out
    assert "::add-mask::SUPER_P12_PASS" in out


def test_asc_provision_fetches_profile_and_aligns_f27_entitlements(tmp_path: Path) -> None:
    prof_dict = {
        "Name": "ElementX AppStore",
        "UUID": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "TeamIdentifier": ["TEAM998877"],
        "ApplicationIdentifierPrefix": ["TEAM998877"],
        "Entitlements": {
            "application-identifier": "TEAM998877.io.element.elementx",
            "com.apple.developer.team-identifier": "TEAM998877",
            "com.apple.security.application-groups": ["group.io.element.elementx"],
            "keychain-access-groups": ["TEAM998877.*"],
            "get-task-allow": False,
        },
    }
    cms_bytes = _make_cms_wrapped_mobileprovision(prof_dict)
    cms_b64 = base64.b64encode(cms_bytes).decode("ascii")

    # Input entitlements containing $(AppIdentifierPrefix) + allowed app-group + disallowed portal key
    in_ent = tmp_path / "App.entitlements"
    in_ent.write_bytes(
        plistlib.dumps(
            {
                "application-identifier": "$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER)",
                "com.apple.security.application-groups": ["group.io.element.elementx", "group.unpermitted.other"],
                "keychain-access-groups": ["$(AppIdentifierPrefix)io.element.elementx"],
                "com.apple.developer.applesignin": ["Default"],
                "aps-environment": "production",
            },
            fmt=plistlib.FMT_XML,
        )
    )

    def _mock_opener(req: urllib.request.Request, timeout: float = 60) -> _MockHTTPResponse:
        assert "/v1/profiles" in req.full_url
        payload = {
            "data": [
                {
                    "id": "PROF-1",
                    "type": "profiles",
                    "attributes": {"name": "ElementX AppStore", "profileContent": cms_b64},
                    "relationships": {"bundleId": {"data": {"type": "bundleIds", "id": "BID-1"}}},
                }
            ],
            "included": [
                {
                    "id": "BID-1",
                    "type": "bundleIds",
                    "attributes": {"identifier": "io.element.elementx"},
                }
            ],
        }
        return _MockHTTPResponse(json.dumps(payload).encode("utf-8"))

    res = asc_upload.provision_and_align(
        bundle_id="io.element.elementx",
        key_id="K1",
        issuer_id="ISS1",
        private_key="-----BEGIN PRIVATE KEY-----\nMOCK\n-----END PRIVATE KEY-----",
        entitlements_in=str(in_ent),
        output_dir=str(tmp_path / "prov-out"),
        opener=_mock_opener,
        jwt_builder=lambda **kw: "mock.jwt.token",
    )
    assert res["team-id"] == "TEAM998877"
    assert res["profile-uuid"] == "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    assert Path(res["mobileprovision-path"]).is_file()

    aligned = plistlib.loads(Path(res["entitlements-path"]).read_bytes())
    assert aligned["application-identifier"] == "TEAM998877.io.element.elementx"
    assert aligned["com.apple.security.application-groups"] == ["group.io.element.elementx"]
    assert aligned["keychain-access-groups"] == ["TEAM998877.io.element.elementx"]
    assert "com.apple.developer.applesignin" not in aligned
    assert "aps-environment" not in aligned


def test_asc_upload_testflight_chunked_auto_build_number_resumable_and_macos_pkg(
    tmp_path: Path,
) -> None:
    ipa = _make_sample_ipa(
        tmp_path / "App.ipa",
        bundle_id="org.example.tfapp",
        short_version="2.0.0",
        build_number="1",
        extra_files={"Payload/DemoApp.app/data.bin": b"A" * 4096},
    )
    ipa_bytes = ipa.read_bytes()
    mid = len(ipa_bytes) // 2

    requests_log: list[tuple[str, str, dict[str, str], Any]] = []
    chunk_put_data: dict[int, bytes] = {}
    poll_count = 0

    def _mock_opener(req: urllib.request.Request, timeout: float = 60) -> _MockHTTPResponse:
        nonlocal poll_count
        url = req.full_url
        method = req.get_method()
        hdrs = {k.lower(): v for k, v in req.header_items()}
        body = req.data or b""
        requests_log.append((method, url, hdrs, body))

        # Pre-signed chunk PUTs must NEVER carry ASC Authorization Bearer header
        if url.startswith("https://storage.apple.example/chunk/"):
            assert "authorization" not in hdrs
            idx = int(url.rsplit("/", 1)[1])
            chunk_put_data[idx] = bytes(body)
            return _MockHTTPResponse(b"", status=200, headers={"ETag": f'"etag-{idx}"'})

        assert hdrs.get("authorization") == "Bearer mock.asc.jwt"

        if "/v1/apps?" in url:
            return _MockHTTPResponse(
                json.dumps(
                    {"data": [{"id": "APP-42", "attributes": {"bundleId": "org.example.tfapp"}}]}
                ).encode("utf-8")
            )
        if "/v1/builds?" in url and "filter[version]=" not in url:
            return _MockHTTPResponse(
                json.dumps(
                    {"data": [{"id": "B-OLD", "attributes": {"version": "41"}}]}
                ).encode("utf-8")
            )
        if url.endswith("/v1/buildUploads") and method == "POST":
            payload = json.loads(body.decode("utf-8"))
            assert payload["data"]["attributes"]["platform"] == "IOS"
            # auto-build-number: highest=41 -> base 42; GITHUB_RUN_ATTEMPT=3 -> +2 => 44
            assert payload["data"]["attributes"]["cfBundleVersion"] == "44"
            return _MockHTTPResponse(json.dumps({"data": {"id": "UP-100"}}).encode("utf-8"))
        if url.endswith("/v1/buildUploadFiles") and method == "POST":
            return _MockHTTPResponse(
                json.dumps(
                    {
                        "data": {
                            "id": "UF-200",
                            "attributes": {
                                "uploadOperations": [
                                    {
                                        "method": "PUT",
                                        "url": "https://storage.apple.example/chunk/0",
                                        "offset": 0,
                                        "length": mid,
                                        "requestHeaders": [{"name": "Content-Type", "value": "application/octet-stream"}],
                                    },
                                    {
                                        "method": "PUT",
                                        "url": "https://storage.apple.example/chunk/1",
                                        "offset": mid,
                                        "length": len(ipa_bytes) - mid,
                                        "requestHeaders": [{"name": "Content-Type", "value": "application/octet-stream"}],
                                    },
                                ]
                            },
                        }
                    }
                ).encode("utf-8")
            )
        if "/v1/buildUploadFiles/UF-200" in url and method == "PATCH":
            patch_body = json.loads(body.decode("utf-8"))
            ck = patch_body["data"]["attributes"]["sourceFileChecksums"]
            assert ck["file"]["hash"] == hashlib.sha256(ipa_bytes).hexdigest()
            assert ck["composite"]["hash"] == hashlib.md5(ipa_bytes).hexdigest()
            return _MockHTTPResponse(json.dumps({"data": {"id": "UF-200"}}).encode("utf-8"))
        if "/v1/buildUploads/UP-100" in url and method == "GET":
            return _MockHTTPResponse(
                json.dumps({"data": {"id": "UP-100", "attributes": {"state": {"state": "COMPLETE"}}}}).encode("utf-8")
            )
        if "/v1/builds?" in url and "filter[version]=" in url:
            poll_count += 1
            state = "PROCESSING" if poll_count == 1 else "VALID"
            return _MockHTTPResponse(
                json.dumps(
                    {"data": [{"id": "BUILD-999", "attributes": {"processingState": state}}]}
                ).encode("utf-8")
            )
        if "/v1/builds/BUILD-999/betaBuildLocalizations" in url and method == "GET":
            return _MockHTTPResponse(json.dumps({"data": []}).encode("utf-8"))
        if url.endswith("/v1/betaBuildLocalizations") and method == "POST":
            return _MockHTTPResponse(json.dumps({"data": {"id": "LOC-1"}}).encode("utf-8"))
        if "/v1/apps/APP-42/betaGroups" in url:
            return _MockHTTPResponse(
                json.dumps(
                    {"data": [{"id": "GRP-1", "attributes": {"name": "Beta Testers"}}]}
                ).encode("utf-8")
            )
        if "/v1/betaGroups/GRP-1/relationships/builds" in url and method == "POST":
            return _MockHTTPResponse(b"", status=204)
        raise AssertionError(f"Unhandled request: {method} {url}")

    res = asc_upload.upload_to_testflight(
        artifact_path=ipa,
        auto_build_number=True,
        key_id="K1",
        issuer_id="I1",
        private_key="-----BEGIN PRIVATE KEY-----\nMOCK\n-----END PRIVATE KEY-----",
        concurrency=2,
        testflight_groups="Beta Testers",
        whats_new=json.dumps({"en-US": "Release notes", "zh-Hans": "更新说明"}),
        opener=_mock_opener,
        jwt_builder=lambda **kw: "mock.asc.jwt",
        sleep_fn=lambda _s: None,
        environ={"GITHUB_RUN_ATTEMPT": "3"},
    )
    assert res["upload-id"] == "UP-100"
    assert res["build-number"] == "44"
    assert res["build-id"] == "BUILD-999"
    assert res["processing-state"] == "VALID"
    assert res["testflight-groups-attached"] == "GRP-1"
    assert chunk_put_data[0] + chunk_put_data[1] == ipa_bytes

    # Resumable retry on same upload_id: chunk 0 already uploaded, only chunk 1 uploaded
    resumed_puts: list[int] = []

    def _resume_opener(req: urllib.request.Request, timeout: float = 60) -> _MockHTTPResponse:
        url = req.full_url
        method = req.get_method()
        if url.startswith("https://storage.apple.example/chunk/"):
            idx = int(url.rsplit("/", 1)[1])
            resumed_puts.append(idx)
            return _MockHTTPResponse(b"", status=200)
        if "/v1/apps?" in url:
            return _MockHTTPResponse(
                json.dumps({"data": [{"id": "APP-42", "attributes": {"bundleId": "org.example.tfapp"}}]}).encode("utf-8")
            )
        if url.endswith("/v1/buildUploads/UP-100/buildUploadFiles"):
            return _MockHTTPResponse(
                json.dumps(
                    {
                        "data": [
                            {
                                "id": "UF-200",
                                "attributes": {
                                    "uploaded": False,
                                    "uploadOperations": [
                                        {"method": "PUT", "url": "https://storage.apple.example/chunk/0", "offset": 0, "length": mid, "uploaded": True},
                                        {"method": "PUT", "url": "https://storage.apple.example/chunk/1", "offset": mid, "length": len(ipa_bytes) - mid, "uploaded": False},
                                    ],
                                },
                            }
                        ]
                    }
                ).encode("utf-8")
            )
        if "/v1/buildUploads/UP-100" in url and method == "GET":
            return _MockHTTPResponse(json.dumps({"data": {"id": "UP-100", "attributes": {"state": {"state": "AWAITING_UPLOAD"}}}}).encode("utf-8"))
        if "/v1/buildUploadFiles/UF-200" in url and method == "PATCH":
            return _MockHTTPResponse(json.dumps({"data": {"id": "UF-200"}}).encode("utf-8"))
        raise AssertionError(f"Unexpected resume call: {method} {url}")

    res_resume = asc_upload.upload_to_testflight(
        artifact_path=ipa,
        upload_id="UP-100",
        wait_for_processing=False,
        key_id="K1",
        issuer_id="I1",
        private_key="-----BEGIN PRIVATE KEY-----\nMOCK\n-----END PRIVATE KEY-----",
        opener=_resume_opener,
        jwt_builder=lambda **kw: "mock.asc.jwt",
    )
    assert res_resume["upload-id"] == "UP-100"
    assert resumed_puts == [1]
    assert res_resume["chunks-uploaded"] == 1

    # macOS .pkg inspection (MAC_OS platform & com.apple.pkg UTI)
    pkg = _make_sample_xar_pkg(tmp_path / "MacApp.pkg", bundle_id="org.example.macapp", version="2.1.0")
    pkg_meta = asc_upload.inspect_upload_artifact(pkg)
    assert pkg_meta["platform"] == "MAC_OS"
    assert pkg_meta["uti"] == "com.apple.pkg"
    assert pkg_meta["bundle_id"] == "org.example.macapp"
    assert pkg_meta["short_version"] == "2.1.0"


# ---------------------------------------------------------------------------
# 5. Task 7 — REAL Node 24 `actions/cleanup-guard` Overwrite-Shred & Safety Test
# ---------------------------------------------------------------------------


def test_real_node_cleanup_guard_shreds_secrets_and_protects_critical_dirs(tmp_path: Path) -> None:
    cleanup_main = REPO_ROOT / "dist" / "cleanup-main.mjs"
    cleanup_post = REPO_ROOT / "dist" / "cleanup-post.mjs"
    assert cleanup_main.is_file() and cleanup_post.is_file()

    runner_temp = tmp_path / "runner-temp"
    workspace = tmp_path / "workspace" / "repo"
    runner_temp.mkdir(parents=True)
    workspace.mkdir(parents=True)
    (workspace / "keep.txt").write_text("must-survive\n", encoding="utf-8")

    gh_state = tmp_path / "github-state"
    gh_output = tmp_path / "github-output"
    gh_state.write_text("", encoding="utf-8")
    gh_output.write_text("", encoding="utf-8")

    # Stage real secret files (.p12, .p8, .mobileprovision, .pass, .key, .pem) & transient dir
    secret_p12 = runner_temp / "dist-cert.p12"
    secret_p12_payload = b"TOP-SECRET-PKCS12-PRIVATE-KEY-PAYLOAD" * 16
    secret_p12.write_bytes(secret_p12_payload)
    # Create a hardlink to the SAME underlying inode to prove in-place overwrite/truncate before unlink!
    p12_inode_probe = tmp_path / "p12-inode-probe.bin"
    can_probe_inode = False
    if hasattr(os, "link"):
        try:
            os.link(secret_p12, p12_inode_probe)
            can_probe_inode = True
        except OSError:
            can_probe_inode = False

    secret_p8 = runner_temp / "AuthKey.p8"
    secret_p8.write_text("-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n", encoding="utf-8")
    secret_mp = runner_temp / "embedded.mobileprovision"
    secret_mp.write_bytes(b"MOBILEPROVISION-SECRET")
    secret_pass = runner_temp / "cert.pass"
    secret_pass.write_text("p12-passphrase", encoding="utf-8")

    transient_sdk = runner_temp / "transient-sdk"
    (transient_sdk / "nested").mkdir(parents=True)
    (transient_sdk / "nested" / "signing.pem").write_text("PEM-SECRET", encoding="utf-8")
    (transient_sdk / "nested" / "api.key").write_text("KEY-SECRET", encoding="utf-8")
    (transient_sdk / "SDKSettings.json").write_text("{}", encoding="utf-8")

    # 1. Execute REAL `node dist/cleanup-main.mjs`
    env_main = dict(os.environ)
    env_main["RUNNER_TEMP"] = str(runner_temp)
    env_main["GITHUB_WORKSPACE"] = str(workspace)
    env_main["GITHUB_STATE"] = str(gh_state)
    env_main["GITHUB_OUTPUT"] = str(gh_output)
    env_main["INPUT_SECRET_PATHS"] = "\n".join(
        [str(secret_p12), str(secret_p8), str(secret_mp), str(secret_pass)]
    )
    env_main["INPUT_TRANSIENT_DIRS"] = "\n".join(
        [
            str(transient_sdk),
            str(runner_temp),       # Protected: must NOT be deleted
            str(workspace),         # Protected: must NOT be deleted
            str(workspace.parent),  # Protected ancestor of GITHUB_WORKSPACE: must NOT be deleted!
        ]
    )
    env_main["INPUT_SHRED_PASSES"] = "2"

    proc_main = subprocess.run(
        ["node", str(cleanup_main)],
        env=env_main,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_main.returncode == 0, proc_main.stderr
    manifest_file = runner_temp / ".macos-cross-scrub-paths"
    assert manifest_file.is_file()
    out_text = gh_output.read_text(encoding="utf-8")
    assert "registered-secret-count=4" in out_text

    # Parse GITHUB_STATE into STATE_* env vars exactly as GitHub Actions runner does
    state_env = dict(os.environ)
    state_env["RUNNER_TEMP"] = str(runner_temp)
    state_env["GITHUB_WORKSPACE"] = str(workspace)
    lines = gh_state.read_text(encoding="utf-8").splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        if "<<" in line and "=" not in line.split("<<", 1)[0]:
            k, delim = line.split("<<", 1)
            idx += 1
            buf = []
            while idx < len(lines) and lines[idx] != delim:
                buf.append(lines[idx])
                idx += 1
            state_env[f"STATE_{k}"] = "\n".join(buf)
        elif "=" in line:
            k, v = line.split("=", 1)
            state_env[f"STATE_{k}"] = v
        idx += 1

    # 2. Execute REAL `node dist/cleanup-post.mjs`
    proc_post = subprocess.run(
        ["node", str(cleanup_post)],
        env=state_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_post.returncode == 0, proc_post.stderr

    # Secret files & transient dir must be gone
    assert not secret_p12.exists()
    assert not secret_p8.exists()
    assert not secret_mp.exists()
    assert not secret_pass.exists()
    assert not transient_sdk.exists()
    assert not manifest_file.exists()

    # Inode probe proves in-place overwrite + zero + truncate occurred before unlink (plaintext destroyed!)
    if can_probe_inode:
        remaining = p12_inode_probe.read_bytes()
        assert b"TOP-SECRET-PKCS12" not in remaining
        assert remaining == b""
        p12_inode_probe.unlink(missing_ok=True)

    # Protected directories MUST remain intact
    assert runner_temp.is_dir()
    assert workspace.is_dir()
    assert (workspace / "keep.txt").read_text(encoding="utf-8") == "must-survive\n"


# ---------------------------------------------------------------------------
# 6. Action YAML Schema & Entrypoint Contract Validation
# ---------------------------------------------------------------------------


def test_v200_action_yaml_schemas_and_entrypoints() -> None:
    expected_actions = {
        "build-flutter-ios": ("../../dist/build-flutter-ios-main.mjs", "../../dist/post.mjs"),
        "build-rn-ios": ("../../dist/build-rn-ios-main.mjs", "../../dist/post.mjs"),
        "provision": ("../../dist/provision-main.mjs", "../../dist/post.mjs"),
        "upload-testflight": ("../../dist/upload-testflight-main.mjs", "../../dist/post.mjs"),
        "cleanup-guard": ("../../dist/cleanup-main.mjs", "../../dist/cleanup-post.mjs"),
    }
    for action_name, (exp_main, exp_post) in expected_actions.items():
        yml_path = REPO_ROOT / "actions" / action_name / "action.yml"
        assert yml_path.is_file(), f"Missing {yml_path}"
        raw_bytes = yml_path.read_bytes()
        assert b"\r\n" not in raw_bytes, f"CRLF detected in {yml_path}"
        data = yaml.safe_load(raw_bytes.decode("utf-8"))
        runs = data["runs"]
        assert runs["using"] == "node24"
        assert runs["main"] == exp_main
        assert runs["post"] == exp_post
        assert (yml_path.parent / runs["main"]).resolve().is_file()
        assert (yml_path.parent / runs["post"]).resolve().is_file()
        if action_name == "cleanup-guard":
            assert runs.get("post-if") == "always()"

    # Verify required Python entrypoints exist and are callable
    assert callable(flutter_ios_builder.run) and callable(flutter_ios_builder.main)
    assert callable(rn_expo_ios_builder.run) and callable(rn_expo_ios_builder.main)
    assert callable(dotnet_ios_aot_builder.fetch_podspec_http_framework) and callable(dotnet_ios_aot_builder.main)
    assert callable(asc_upload.run_provision) and callable(asc_upload.run) and callable(asc_upload.main)

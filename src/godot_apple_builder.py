# SPDX-License-Identifier: Apache-2.0
"""Zero-Mac Godot 4 macOS Universal (.dmg) & iOS (.ipa) cross-builder (M13).

Supports password-free Godot 4 cross-packaging without macOS or Xcode:
  - Fetches & caches official Godot 4 CLI + `export_templates.tpz` from
    `godotengine/godot` GitHub Releases (zero symlinks on Windows NTFS, `0o755` perms).
  - Headless macOS Universal `.app` export -> restores `0o755` executable bits ->
    bottom-up signs via `package_macos` -> packs `UDZO` `.dmg`.
  - Headless iOS `.pck` export -> extracts `libgodot.ios.template_release.arm64.a`
    and `MoltenVK.xcframework` from `export_templates.tpz` -> compiles iOS launch bridge
    via `ios-arm64-clang++` + `ld64.lld` linking `Metal`/`AudioToolbox`/`GameController`/
    `QuartzCore` -> aligns 8B `LC_SYMTAB.stroff` (`F24`) -> signs `.ipa`.
"""

from __future__ import annotations

import argparse
import json
import os
import plistlib
import re
import shutil
import stat
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from src.common import (
    download_file,
    ensure_executable,
    find_llvm_tool,
    get_bool_input,
    get_host_arch,
    get_input,
    get_work_dir,
    log_error,
    log_info,
    run_cmd,
    set_github_output,
    validate_https_url,
    which_linux_tool,
)
from src.host_adapter import detect_host_environment, is_flat_sdk_requested
from src.ios_scene_bridge import BRIDGE_CLASS_NAME, IOS_SCENE_BRIDGE_OBJC_SRC
from src.macho_align import align_bundle_machos, align_macho64_linkedit_stroff_file
from src.package_ios import package_ios
from src.package_macos import SigningConfig, package_macos
from src.verify_artifacts import is_macho_file
from src.xcframework_resolver import (
    extract_thin_archive_slice,
    is_fat_apple_binary,
    resolve_xcframework_slice,
)

DEFAULT_GODOT_VERSION = "4.4.1-stable"
GODOT_RELEASE_BASE = "https://github.com/godotengine/godot/releases/download"

DEFAULT_GODOT_IOS_FRAMEWORKS: tuple[str, ...] = (
    "Metal",
    "MetalKit",
    "AudioToolbox",
    "AVFoundation",
    "CoreAudio",
    "GameController",
    "CoreHaptics",
    "CoreMotion",
    "QuartzCore",
    "CoreGraphics",
    "UIKit",
    "Foundation",
    "IOSurface",
    "Security",
    "CoreMedia",
    "CoreText",
)

DEFAULT_GODOT_IOS_WEAK_FRAMEWORKS: tuple[str, ...] = ("MetalFX",)

GODOT_IOS_BRIDGE_OBJCXX = r"""// Godot 4.4+ official libgodot.ios.template_*.a provides main() directly and
// expects these C++ plugin lifecycle hooks (weakly defined so real iOS plugins
// can override them cleanly at link time).
__attribute__((weak)) void godot_ios_plugins_initialize() {}
__attribute__((weak)) void godot_ios_plugins_deinitialize() {}
"""


class GodotAppleBuildError(RuntimeError):
    """Raised when Godot 4 toolchain fetch or macOS/iOS cross-packaging fails."""


@dataclass(frozen=True)
class GodotToolchainPaths:
    """Cached paths to official Godot 4 CLI binary and export_templates.tpz."""

    version: str
    template_dir_name: str
    cli_bin: Path
    templates_tpz: Path
    cache_root: Path


# ---------------------------------------------------------------------------
# Godot 4 Release URL Resolution, Caching & Safe Zero-Symlink Extraction
# ---------------------------------------------------------------------------


def _godot_template_folder_name(godot_version: str) -> str:
    """Convert `4.4.1-stable` -> `4.4.1.stable` (Godot's export_templates directory naming)."""
    return godot_version.strip().replace("-", ".")


def build_godot_release_urls(
    godot_version: str = DEFAULT_GODOT_VERSION,
    *,
    host_os: str | None = None,
    host_arch: str | None = None,
) -> dict[str, str]:
    """Construct password-free official `godotengine/godot` Release URLs for CLI and `.tpz`."""
    ver = godot_version.strip() or DEFAULT_GODOT_VERSION
    host = detect_host_environment()
    eff_os = (host_os or ("windows" if host.is_windows else "linux")).strip().lower()
    if eff_os in ("wsl", "wsl2", "android", "android-termux", "termux"):
        eff_os = "linux"
    eff_arch = (host_arch or get_host_arch()).strip().lower()
    if eff_arch == "arm64":
        eff_arch = "aarch64"
    elif eff_arch in ("amd64", "x64"):
        eff_arch = "x86_64"

    if eff_os == "windows":
        cli_asset = (
            f"Godot_v{ver}_windows_arm64.exe.zip"
            if eff_arch == "aarch64"
            else f"Godot_v{ver}_win64.exe.zip"
        )
    elif eff_os == "darwin":
        cli_asset = f"Godot_v{ver}_macos.universal.zip"
    else:
        cli_asset = (
            f"Godot_v{ver}_linux.arm64.zip"
            if eff_arch == "aarch64"
            else f"Godot_v{ver}_linux.x86_64.zip"
        )

    tpz_asset = f"Godot_v{ver}_export_templates.tpz"
    cli_url = validate_https_url(f"{GODOT_RELEASE_BASE}/{ver}/{cli_asset}", "godot-cli-url")
    tpz_url = validate_https_url(f"{GODOT_RELEASE_BASE}/{ver}/{tpz_asset}", "godot-templates-url")
    return {
        "cli_url": cli_url,
        "templates_url": tpz_url,
        "cli_asset": cli_asset,
        "templates_asset": tpz_asset,
    }


def _safe_extract_zip_zero_symlink(
    zip_path: Path,
    dest_dir: Path,
    *,
    flatten_symlinks: bool | None = None,
) -> list[Path]:
    dest = dest_dir.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    flatten = (os.name == "nt" or is_flat_sdk_requested()) if flatten_symlinks is None else flatten_symlinks
    deferred_links: list[tuple[Path, str]] = []
    out_files: list[Path] = []

    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            rel = info.filename.replace("\\", "/")
            if not rel or rel.startswith("/") or ".." in Path(rel).parts:
                raise GodotAppleBuildError(f"Unsafe zip member path: {info.filename!r}")
            target = (dest / rel).resolve()
            if dest not in target.parents and target != dest:
                raise GodotAppleBuildError(f"Zip-slip member escaped dest: {info.filename!r}")
            unix_mode = (info.external_attr >> 16) & 0xFFFF
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if stat.S_IFMT(unix_mode) == stat.S_IFLNK:
                deferred_links.append((target, zf.read(info).decode("utf-8", errors="replace").strip()))
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src_fh, open(target, "wb") as dst_fh:
                shutil.copyfileobj(src_fh, dst_fh, length=1024 * 1024)
            out_files.append(target)
            if os.name != "nt" and (unix_mode & 0o111 or is_macho_file(target)):
                try:
                    target.chmod(0o755)
                except OSError:
                    pass

    for link_path, link_target in deferred_links:
        src = (link_path.parent / link_target).resolve()
        if dest not in src.parents and src != dest:
            continue
        if not src.exists():
            continue
        link_path.parent.mkdir(parents=True, exist_ok=True)
        if flatten:
            if src.is_dir():
                if link_path.exists():
                    shutil.rmtree(link_path)
                shutil.copytree(src, link_path, symlinks=False)
            elif src.is_file():
                shutil.copy2(src, link_path)
                out_files.append(link_path)
        else:
            if link_path.exists() or link_path.is_symlink():
                link_path.unlink()
            os.symlink(link_target, link_path)
    return out_files


def _resolve_tool_cache_dir(explicit: str | Path | None = None) -> Path:
    if explicit is not None and str(explicit).strip():
        p = Path(os.path.abspath(str(explicit).strip()))
        p.mkdir(parents=True, exist_ok=True)
        return p
    for env_key in ("APPLE_CROSS_TOOL_CACHE", "RUNNER_TOOL_CACHE"):
        val = os.environ.get(env_key, "").strip()
        if val:
            p = Path(os.path.abspath(val))
            p.mkdir(parents=True, exist_ok=True)
            return p
    p = Path.home() / ".cache" / "macos-cross" / "tools"
    p.mkdir(parents=True, exist_ok=True)
    return p


def fetch_godot_toolchain(
    godot_version: str = DEFAULT_GODOT_VERSION,
    *,
    cache_dir: str | Path | None = None,
    explicit_godot_bin: str = "",
    explicit_templates_tpz: str = "",
    cli_sha256: str = "",
    templates_sha256: str = "",
    force: bool = False,
) -> GodotToolchainPaths:
    """Fetch and cache official Godot 4 CLI binary and `export_templates.tpz`."""
    ver = godot_version.strip() or DEFAULT_GODOT_VERSION
    tc = _resolve_tool_cache_dir(cache_dir)
    cache_root = tc / "godot" / ver
    cli_dir = cache_root / "cli"
    tpz_path = cache_root / f"Godot_v{ver}_export_templates.tpz"
    urls = build_godot_release_urls(ver)

    cli_bin: Path | None = None
    if explicit_godot_bin.strip():
        cand = Path(os.path.expanduser(explicit_godot_bin.strip())).resolve()
        if not cand.is_file():
            raise FileNotFoundError(f"Explicit godot binary not found: {cand}")
        cli_bin = cand
    else:
        if not force and cli_dir.is_dir():
            hits = [
                p
                for p in sorted(cli_dir.rglob("*"))
                if p.is_file() and "godot" in p.name.lower() and not p.name.endswith(".zip")
            ]
            if hits:
                cli_bin = hits[0]
        if cli_bin is None:
            cli_zip = cache_root / urls["cli_asset"]
            log_info(f"Fetching Godot {ver} CLI ({urls['cli_asset']})...")
            download_file(urls["cli_url"], cli_zip, expected_sha256=cli_sha256)
            try:
                extracted = _safe_extract_zip_zero_symlink(cli_zip, cli_dir)
            finally:
                cli_zip.unlink(missing_ok=True)
            hits = [p for p in extracted if "godot" in p.name.lower() and not p.name.endswith(".console.exe")]
            if not hits:
                hits = extracted
            if not hits:
                raise GodotAppleBuildError(f"No Godot executable extracted from {urls['cli_asset']}")
            cli_bin = hits[0]
            ensure_executable([cli_bin])

    if explicit_templates_tpz.strip():
        tpz_cand = Path(os.path.expanduser(explicit_templates_tpz.strip())).resolve()
        if not tpz_cand.is_file():
            raise FileNotFoundError(f"Explicit export_templates.tpz not found: {tpz_cand}")
        tpz_path = tpz_cand
    elif force or not tpz_path.is_file():
        log_info(f"Fetching Godot {ver} export_templates.tpz...")
        download_file(urls["templates_url"], tpz_path, expected_sha256=templates_sha256)

    return GodotToolchainPaths(
        version=ver,
        template_dir_name=_godot_template_folder_name(ver),
        cli_bin=cli_bin.resolve(),
        templates_tpz=tpz_path.resolve(),
        cache_root=cache_root.resolve(),
    )


def extract_ios_artifacts_from_tpz(
    templates_tpz: str | Path,
    dest_dir: str | Path,
    *,
    debug: bool = False,
) -> dict[str, Path]:
    """Extract `libgodot.ios.template_{release,debug}.arm64.a` & `MoltenVK.xcframework` from `.tpz`."""
    tpz = Path(templates_tpz).resolve()
    if not tpz.is_file():
        raise FileNotFoundError(f"Godot export_templates.tpz not found: {tpz}")
    dest = Path(dest_dir).resolve()
    dest.mkdir(parents=True, exist_ok=True)

    ios_zip_dest = dest / "ios.zip"
    with zipfile.ZipFile(tpz, "r") as zf:
        ios_zip_member = next(
            (n for n in zf.namelist() if n.replace("\\", "/").endswith("/ios.zip") or n == "ios.zip"),
            None,
        )
        if ios_zip_member is None:
            raise GodotAppleBuildError(f"export_templates.tpz lacks templates/ios.zip: {tpz}")
        with zf.open(ios_zip_member, "r") as src_fh, open(ios_zip_dest, "wb") as dst_fh:
            shutil.copyfileobj(src_fh, dst_fh, length=1024 * 1024)

    ios_unpacked = dest / "ios-template"
    _safe_extract_zip_zero_symlink(ios_zip_dest, ios_unpacked)
    ios_zip_dest.unlink(missing_ok=True)

    flavor = "debug" if debug else "release"
    target_names = (
        f"libgodot.ios.template_{flavor}.arm64.a",
        f"libgodot.ios.{flavor}.arm64.a",
        f"libgodot.ios.template_{flavor}.xcframework",
        f"libgodot.ios.{flavor}.xcframework",
    )

    godot_lib: Path | None = None
    for cand_name in target_names:
        hits = sorted(ios_unpacked.rglob(cand_name))
        if not hits:
            continue
        hit = hits[0]
        if hit.is_dir() and hit.name.endswith(".xcframework"):
            sl = resolve_xcframework_slice(hit, platform="ios", arch="arm64", simulator=False)
            godot_lib = sl.library_path
            break
        if hit.is_file():
            godot_lib = hit
            break

    if godot_lib is None:
        # Fallback: any libgodot*.a matching flavor
        fallback_a = [
            p for p in sorted(ios_unpacked.rglob("libgodot*.a"))
            if flavor in p.name.lower() or "release" in p.name.lower()
        ]
        if fallback_a:
            godot_lib = fallback_a[0]
    if godot_lib is None:
        raise GodotAppleBuildError(
            f"Could not find libgodot.ios.template_{flavor}.arm64.a inside {tpz}"
        )

    # Thin universal/fat static archive to pure arm64 if needed
    if is_fat_apple_binary(godot_lib):
        thin_out = dest / f"libgodot.ios.template_{flavor}.arm64.thin.a"
        extract_thin_archive_slice(godot_lib, "arm64", thin_out)
        godot_lib = thin_out

    mvk_plists = sorted(ios_unpacked.rglob("MoltenVK.xcframework/Info.plist"))
    if not mvk_plists:
        raise GodotAppleBuildError(f"Could not find MoltenVK.xcframework inside {tpz}")
    mvk_xcfw = mvk_plists[0].parent

    return {
        "godot_static_lib": godot_lib.resolve(),
        "moltenvk_xcframework": mvk_xcfw.resolve(),
        "ios_template_dir": ios_unpacked.resolve(),
    }


def _infer_godot_project_metadata(
    project_dir: Path,
    *,
    app_name: str = "",
    bundle_id: str = "",
) -> dict[str, Any]:
    proj_godot = project_dir / "project.godot"
    name = ""
    orientation = -1
    mobile_renderer = ""
    ios_rd_driver = ""
    if proj_godot.is_file():
        raw = proj_godot.read_text(encoding="utf-8", errors="replace")
        m = re.search(r'(?m)^config/name\s*=\s*"([^"]+)"', raw)
        if m:
            name = m.group(1).strip()
        m_ori = re.search(r"(?m)^window/handheld/orientation\s*=\s*(\d+)", raw)
        if m_ori:
            orientation = int(m_ori.group(1))
        m_rend = re.search(r'(?m)^renderer/rendering_method\.mobile\s*=\s*"([^"]+)"', raw)
        if m_rend:
            mobile_renderer = m_rend.group(1).strip().lower()
        m_drv = re.search(r'(?m)^rendering_device/driver\.ios\s*=\s*"([^"]+)"', raw)
        if m_drv:
            ios_rd_driver = m_drv.group(1).strip().lower()
    raw_stem = app_name.strip() or name or project_dir.name or "GodotGame"
    eff_name = re.sub(r"[^A-Za-z0-9_.\-]+", "", raw_stem) or "GodotGame"
    eff_bid = bundle_id.strip() or f"org.godotengine.{re.sub(r'[^A-Za-z0-9]+', '', eff_name.lower()) or 'game'}"
    return {
        "app_name": eff_name,
        "display_name": app_name.strip() or name or eff_name,
        "bundle_id": eff_bid,
        "orientation": orientation,
        "mobile_renderer": mobile_renderer,
        "ios_rd_driver": ios_rd_driver,
    }


def ensure_godot_ios_export_preset(
    project_dir: Path,
    *,
    preset_name: str = "iOS",
    bundle_id: str = "org.godotengine.game",
) -> Path | None:
    """Synthesize a temporary `export_presets.cfg` when an upstream Godot demo repo omits one (F50)."""
    cfg_path = project_dir / "export_presets.cfg"
    if cfg_path.is_file():
        txt = cfg_path.read_text(encoding="utf-8", errors="replace")
        if f'name="{preset_name}"' in txt:
            return None
        return None
    preset_body = (
        '[preset.0]\n\n'
        f'name="{preset_name}"\n'
        'platform="iOS"\n'
        'runnable=true\n'
        'dedicated_server=false\n'
        'custom_features=""\n'
        'export_filter="all_resources"\n'
        'include_filter=""\n'
        'exclude_filter=""\n'
        'export_path=""\n'
        'encryption_include_filters=""\n'
        'encryption_exclude_filters=""\n'
        'encrypt_pck=false\n'
        'encrypt_directory=false\n\n'
        '[preset.0.options]\n\n'
        f'application/bundle_identifier="{bundle_id}"\n'
        'architectures/arm64=true\n'
    )
    cfg_path.write_text(preset_body, encoding="utf-8", newline="\n")
    return cfg_path


def build_godot_ios_info_plist_extras(meta: Mapping[str, Any]) -> dict[str, object]:
    """Build iOS fullscreen & handheld orientation Info.plist keys matching `project.godot` (F50)."""
    ori = int(meta.get("orientation", -1))
    if ori == 1:
        orientations = ["UIInterfaceOrientationPortrait"]
    elif ori in (0, 2, 4):
        orientations = [
            "UIInterfaceOrientationLandscapeLeft",
            "UIInterfaceOrientationLandscapeRight",
        ]
    elif ori == 3:
        orientations = [
            "UIInterfaceOrientationPortrait",
            "UIInterfaceOrientationPortraitUpsideDown",
        ]
    else:
        orientations = [
            "UIInterfaceOrientationPortrait",
            "UIInterfaceOrientationLandscapeLeft",
            "UIInterfaceOrientationLandscapeRight",
        ]
    return {
        "UIRequiresFullScreen": True,
        "UIStatusBarHidden": True,
        "UIViewControllerBasedStatusBarAppearance": False,
        "UISupportedInterfaceOrientations": orientations,
        "UISupportedInterfaceOrientations~ipad": orientations,
    }


# ---------------------------------------------------------------------------
# Headless macOS Universal `.app` -> 0o755 Restore -> Signed `UDZO` `.dmg`
# ---------------------------------------------------------------------------


def restore_godot_macos_permissions(app_bundle: str | Path) -> list[Path]:
    """Restore `0o755` executable bits on Godot exported macOS `.app` binaries."""
    root = Path(app_bundle).resolve()
    restored: list[Path] = []
    for sub in (root / "Contents" / "MacOS", root / "Contents" / "Frameworks"):
        if not sub.is_dir():
            continue
        for fp in sorted(sub.rglob("*")):
            if fp.is_file() and not fp.is_symlink():
                if fp.parent.name == "MacOS" or fp.suffix.lower() == ".dylib" or is_macho_file(fp):
                    ensure_executable([fp])
                    restored.append(fp)
    return restored


def build_godot_macos(
    *,
    project_dir: str | Path = ".",
    godot_version: str = DEFAULT_GODOT_VERSION,
    preset_name: str = "macOS",
    app_name: str = "",
    bundle_id: str = "",
    version: str = "1.0.0",
    min_macos_version: str = "13.0",
    exported_app_or_zip: str = "",
    godot_bin: str = "",
    templates_tpz: str = "",
    tool_cache_dir: str = "",
    strip_symbols: bool = False,
    codesign_identity: str = "adhoc",
    p12_file: str = "",
    p12_base64: str = "",
    p12_password: str = "",
    windows_cert_thumbprint: str = "",
    entitlements_path: str = "",
    output_dir: str = "dist-godot-apple",
    dmg_out: str = "",
    check_linkage: bool = True,
    work_dir: Path | None = None,
) -> dict[str, Any]:
    """Export Godot 4 macOS Universal `.app` headless, restore 0o755, sign bottom-up, pack UDZO .dmg."""
    proj = Path(os.path.abspath(str(project_dir)))
    meta = _infer_godot_project_metadata(proj, app_name=app_name, bundle_id=bundle_id)
    wd = work_dir or get_work_dir(prefix="godot-macos-", register_scrub=True)

    exported_app: Path | None = None
    if exported_app_or_zip.strip():
        src = Path(os.path.abspath(exported_app_or_zip.strip()))
        if src.is_dir() and src.suffix.lower() == ".app":
            exported_app = wd / src.name
            shutil.copytree(src, exported_app, symlinks=False, dirs_exist_ok=True)
        elif src.is_file() and src.suffix.lower() == ".zip":
            unpack = wd / "unpacked"
            _safe_extract_zip_zero_symlink(src, unpack)
            apps = sorted(unpack.rglob("*.app"))
            if not apps:
                raise GodotAppleBuildError(f"No .app bundle found inside {src}")
            exported_app = apps[0]
        else:
            raise FileNotFoundError(f"exported_app_or_zip not found: {src}")
    else:
        tc = fetch_godot_toolchain(
            godot_version,
            cache_dir=tool_cache_dir or None,
            explicit_godot_bin=godot_bin,
            explicit_templates_tpz=templates_tpz,
        )
        # Stage export templates into isolated XDG_DATA_HOME so headless Godot finds macos.zip
        xdg_data = wd / "xdg-data"
        tpl_target = xdg_data / "godot" / "export_templates" / tc.template_dir_name
        tpl_unpack = wd / "tpz-unpack"
        _safe_extract_zip_zero_symlink(tc.templates_tpz, tpl_unpack)
        inner_tpl = tpl_unpack / "templates"
        shutil.copytree(inner_tpl if inner_tpl.is_dir() else tpl_unpack, tpl_target, symlinks=False, dirs_exist_ok=True)

        export_zip = wd / f"{meta['app_name']}.zip"
        proc_env = dict(os.environ)
        proc_env["XDG_DATA_HOME"] = str(xdg_data)
        cmd = [
            str(tc.cli_bin),
            "--headless",
            "--path",
            str(proj),
            "--export-release",
            preset_name,
            str(export_zip),
        ]
        log_info(f"Running headless Godot {tc.version} macOS Universal export ({preset_name})...")
        run_cmd(cmd, env=proc_env)
        unpack = wd / "unpacked"
        _safe_extract_zip_zero_symlink(export_zip, unpack)
        apps = sorted(unpack.rglob("*.app"))
        if not apps:
            raise GodotAppleBuildError(f"Godot headless macOS export did not emit a .app bundle in {export_zip}")
        exported_app = apps[0]

    assert exported_app is not None
    restore_godot_macos_permissions(exported_app)
    align_bundle_machos(exported_app)

    cfg = SigningConfig(
        identity=codesign_identity,
        p12_file=p12_file,
        p12_base64=p12_base64,
        p12_password=p12_password,
        windows_cert_thumbprint=windows_cert_thumbprint,
        entitlements_path=entitlements_path,
    )
    pkg_res = package_macos(
        app_name=meta["app_name"],
        bundle_id=meta["bundle_id"],
        version=version,
        min_macos_version=min_macos_version,
        app_bundle=str(exported_app),
        strip_symbols=strip_symbols,
        check_linkage=check_linkage,
        signing_cfg=cfg,
        output_dir=output_dir,
        dmg_out=dmg_out,
        build_dmg=True,
    )
    dmg_path = pkg_res.get("dmg-universal-path") or pkg_res.get("dmg-arm64-path") or pkg_res.get("dmg-x64-path") or ""
    return {
        "app-path": str(pkg_res.get("app-path", "")),
        "dmg-path": str(dmg_path),
        "ipa-path": "",
        "godot-version": godot_version,
    }


# ---------------------------------------------------------------------------
# Headless iOS `.pck` Export + `libgodot` + `MoltenVK` + `ld64.lld` -> `.ipa`
# ---------------------------------------------------------------------------


def build_godot_ios_link_command(
    *,
    clangxx: str,
    bridge_obj: Path,
    godot_static_lib: Path,
    moltenvk_xcframework: Path,
    output_binary: Path,
    min_ios_version: str = "16.0",
    ios_sdk_path: Path | None = None,
    linker_bin: str = "",
    extra_objs: Sequence[Path] = (),
) -> tuple[list[str], Path | None]:
    """Build the `ios-arm64-clang++` + `ld64.lld` link command linking `libgodot` + `MoltenVK`."""
    mvk_slice = resolve_xcframework_slice(moltenvk_xcframework, platform="ios", arch="arm64", simulator=False)
    is_wrapped = Path(clangxx).stem.lower().startswith("ios-arm64-clang")
    cmd: list[str] = [clangxx]
    if not is_wrapped:
        cmd.extend(["-target", f"arm64-apple-ios{min_ios_version}"])
        if ios_sdk_path is not None and ios_sdk_path.is_dir():
            cmd.extend(["-isysroot", str(ios_sdk_path)])
    if linker_bin.strip():
        cmd.append(f"-fuse-ld={linker_bin.strip()}")
    else:
        lld = find_llvm_tool("ld64.lld")
        if lld and not is_wrapped:
            cmd.append(f"-fuse-ld={lld}")

    cmd.extend(
        [
            "-ObjC",
            "-fobjc-arc",
            "-Wl,-rpath,@executable_path/Frameworks",
            str(bridge_obj),
            *[str(o) for o in extra_objs],
            str(godot_static_lib),
        ]
    )
    embed_mvk: Path | None = None
    if mvk_slice.library_path.suffix.lower() == ".framework":
        cmd.extend([f"-F{mvk_slice.slice_dir}", "-framework", mvk_slice.library_path.stem])
        if mvk_slice.binary_kind == "dylib":
            embed_mvk = mvk_slice.library_path
    else:
        cmd.append(str(mvk_slice.library_path))

    for fw in DEFAULT_GODOT_IOS_FRAMEWORKS:
        cmd.extend(["-framework", fw])
    for wfw in DEFAULT_GODOT_IOS_WEAK_FRAMEWORKS:
        cmd.extend(["-weak_framework", wfw])
    cmd.extend(["-lc++", "-lz", "-liconv", "-o", str(output_binary)])
    return cmd, embed_mvk


def discover_godot_ios_icon(project_dir: Path) -> Path | None:
    """Auto-discover Godot 4 project icon from `project.godot` (`config/icon="res://..."`) (F43)."""
    proj_godot = project_dir / "project.godot"
    if proj_godot.is_file():
        raw = proj_godot.read_text(encoding="utf-8", errors="replace")
        m = re.search(r'(?m)^config/icon\s*=\s*"([^"]+)"', raw)
        if m:
            raw_ref = m.group(1).strip()
            rel = raw_ref[len("res://") :] if raw_ref.startswith("res://") else raw_ref
            cand = (project_dir / rel).resolve()
            if cand.is_file() and cand.suffix.lower() in (".png", ".webp", ".jpg", ".jpeg", ".icns"):
                return cand
    for fallback in ("icon.png", "icon.webp", "icon.jpg"):
        cand = project_dir / fallback
        if cand.is_file():
            return cand
    return None


def build_godot_ios(
    *,
    project_dir: str | Path = ".",
    godot_version: str = DEFAULT_GODOT_VERSION,
    preset_name: str = "iOS",
    app_name: str = "",
    bundle_id: str = "",
    version: str = "1",
    short_version: str = "1.0.0",
    min_ios_version: str = "16.0",
    icon_path: str = "",
    pck_path: str = "",
    debug: bool = False,
    godot_bin: str = "",
    templates_tpz: str = "",
    tool_cache_dir: str = "",
    strip_symbols: bool = True,
    codesign_identity: str = "adhoc",
    p12_file: str = "",
    p12_base64: str = "",
    p12_password: str = "",
    windows_cert_thumbprint: str = "",
    mobileprovision_file: str = "",
    mobileprovision_base64: str = "",
    entitlements_path: str = "",
    output_dir: str = "dist-godot-apple",
    ipa_out: str = "",
    check_linkage: bool = True,
    work_dir: Path | None = None,
) -> dict[str, Any]:
    """Export Godot 4 `.pck` headless, link `libgodot` + `MoltenVK` with `ld64.lld`, align `stroff`, sign `.ipa`."""
    proj = Path(os.path.abspath(str(project_dir)))
    meta = _infer_godot_project_metadata(proj, app_name=app_name, bundle_id=bundle_id)
    wd = work_dir or get_work_dir(prefix="godot-ios-", register_scrub=True)

    tc = fetch_godot_toolchain(
        godot_version,
        cache_dir=tool_cache_dir or None,
        explicit_godot_bin=godot_bin,
        explicit_templates_tpz=templates_tpz,
    )

    # 1. Headless iOS `.pck` export (or reuse provided `.pck`)
    res_stage = wd / "resources"
    res_stage.mkdir(parents=True, exist_ok=True)
    staged_pck = res_stage / f"{meta['app_name']}.pck"
    if pck_path.strip():
        src_pck = Path(os.path.abspath(pck_path.strip()))
        if not src_pck.is_file():
            raise FileNotFoundError(f"Godot .pck file not found: {src_pck}")
        shutil.copy2(src_pck, staged_pck)
    else:
        synth_preset = ensure_godot_ios_export_preset(
            proj, preset_name=preset_name, bundle_id=str(meta["bundle_id"])
        )
        try:
            log_info(f"Running headless Godot {tc.version} iOS .pck export ({preset_name})...")
            run_cmd(
                [
                    str(tc.cli_bin),
                    "--headless",
                    "--path",
                    str(proj),
                    "--export-pack",
                    preset_name,
                    str(staged_pck),
                ]
            )
        finally:
            if synth_preset is not None:
                synth_preset.unlink(missing_ok=True)
        if not staged_pck.is_file():
            raise GodotAppleBuildError(f"Godot headless --export-pack did not emit {staged_pck}")

    # F50: Godot 4.4+ ships a native Apple Metal RenderingDevice driver (`driver.ios="metal"`).
    # Defaulting to native Metal when `project.godot` does not pin `driver.ios="vulkan"` or
    # `gl_compatibility` avoids MoltenVK swapchain freezes on virtual GPUs (`reims-vgpu`) and
    # eliminates Vulkan-to-Metal translation overhead on physical Apple A/M-series GPUs.
    if (
        meta.get("mobile_renderer") != "gl_compatibility"
        and not str(meta.get("ios_rd_driver") or "").strip()
        and not (proj / "override.cfg").is_file()
    ):
        (res_stage / "override.cfg").write_text(
            '[rendering]\n\nrendering_device/driver.ios="metal"\n',
            encoding="utf-8",
            newline="\n",
        )

    # 2. Extract libgodot.ios.template_release.arm64.a & MoltenVK.xcframework from export_templates.tpz
    extracted = extract_ios_artifacts_from_tpz(tc.templates_tpz, wd / "ios-libs", debug=debug)
    godot_a = extracted["godot_static_lib"]
    mvk_xcfw = extracted["moltenvk_xcframework"]

    # 3. Compile launch bridge & link via ios-arm64-clang++ + ld64.lld
    clangxx = (
        which_linux_tool("ios-arm64-clang++")
        or shutil.which("ios-arm64-clang++")
        or find_llvm_tool("clang++")
        or shutil.which("clang++")
    )
    if not clangxx:
        raise GodotAppleBuildError("Required 'ios-arm64-clang++' (or 'clang++') not found on PATH.")

    ios_sdk_env = os.environ.get("IPHONEOS_SDKROOT", "").strip() or os.environ.get("SDKROOT", "").strip()
    ios_sdk = Path(ios_sdk_env) if ios_sdk_env and Path(ios_sdk_env).is_dir() else None

    bridge_mm = wd / "godot_ios_bridge.mm"
    bridge_mm.write_text(GODOT_IOS_BRIDGE_OBJCXX, encoding="utf-8")
    bridge_obj = wd / "godot_ios_bridge.o"

    is_wrapped = Path(clangxx).stem.lower().startswith("ios-arm64-clang")
    compile_cmd = [clangxx]
    if not is_wrapped:
        compile_cmd.extend(["-target", f"arm64-apple-ios{min_ios_version}"])
        if ios_sdk is not None:
            compile_cmd.extend(["-isysroot", str(ios_sdk)])
    compile_cmd.extend(["-ObjC++", "-fobjc-arc", "-std=c++17", "-O2", "-c", str(bridge_mm), "-o", str(bridge_obj)])
    run_cmd(compile_cmd)

    extra_link_objs: list[Path] = []
    if not is_wrapped:
        # F50: When compiling with raw `clang++` on Termux / HarmonyOS 7 (outside `ios-arm64-clang++`),
        # explicitly compile `__AppleCrossSceneBridgeDelegate` so `DisplayServerIOS` always receives
        # F28/F38/F42/F50 `UIWindowScene` & `CAMetalLayer` drawable handoff.
        sb_m = wd / "apple_cross_scene_bridge.m"
        sb_m.write_text(IOS_SCENE_BRIDGE_OBJC_SRC, encoding="utf-8", newline="\n")
        sb_o = wd / "apple_cross_scene_bridge.o"
        sb_cmd = [clangxx, "-target", f"arm64-apple-ios{min_ios_version}"]
        if ios_sdk is not None:
            sb_cmd.extend(["-isysroot", str(ios_sdk)])
        sb_cmd.extend(["-ObjC", "-fobjc-arc", "-O2", "-c", str(sb_m), "-o", str(sb_o)])
        run_cmd(sb_cmd)
        if sb_o.is_file():
            extra_link_objs.append(sb_o)

    app_bin = wd / meta["app_name"]
    link_cmd, embed_mvk = build_godot_ios_link_command(
        clangxx=clangxx,
        bridge_obj=bridge_obj,
        godot_static_lib=godot_a,
        moltenvk_xcframework=mvk_xcfw,
        output_binary=app_bin,
        min_ios_version=min_ios_version,
        ios_sdk_path=ios_sdk,
        extra_objs=extra_link_objs,
    )
    run_cmd(link_cmd)
    ensure_executable([app_bin])
    align_macho64_linkedit_stroff_file(app_bin)

    eff_icon = icon_path.strip()
    if not eff_icon:
        discovered_icon = discover_godot_ios_icon(proj)
        if discovered_icon is not None:
            eff_icon = str(discovered_icon)

    pkg_res = package_ios(
        app_name=meta["app_name"],
        bundle_id=meta["bundle_id"],
        display_name=meta["display_name"],
        version=version,
        short_version=short_version,
        min_ios_version=min_ios_version,
        arm64_binary=str(app_bin),
        icon_path=eff_icon,
        resources_dir=str(res_stage),
        frameworks_dir=str(embed_mvk) if embed_mvk is not None else "",
        scene_delegate_class=BRIDGE_CLASS_NAME,
        extra_info_plist_keys=build_godot_ios_info_plist_extras(meta),
        strip_symbols=strip_symbols,
        codesign_identity=codesign_identity,
        p12_file=p12_file,
        p12_base64=p12_base64,
        p12_password=p12_password,
        windows_cert_thumbprint=windows_cert_thumbprint,
        mobileprovision_file=mobileprovision_file,
        mobileprovision_base64=mobileprovision_base64,
        entitlements_path=entitlements_path,
        output_dir=output_dir,
        ipa_out=ipa_out,
        check_linkage=check_linkage,
        work_dir=wd,
    )
    app_path = Path(str(pkg_res["app-path"]))
    align_bundle_machos(app_path)

    return {
        "app-path": str(app_path),
        "dmg-path": "",
        "ipa-path": str(pkg_res.get("ipa-path", "")),
        "pck-path": str(staged_pck),
        "godot-version": tc.version,
        "godot-static-lib": str(godot_a),
        "moltenvk-xcframework": str(mvk_xcfw),
    }


def run() -> dict[str, Any]:
    """GitHub Action & `src.cli` entrypoint for `build-godot-apple`."""
    platform = get_input("platform", "ios").strip().lower()
    if platform in ("macos", "osx", "darwin"):
        res = build_godot_macos(
            project_dir=get_input("project-dir", "."),
            godot_version=get_input("godot-version", DEFAULT_GODOT_VERSION),
            preset_name=get_input("preset-name", "macOS"),
            app_name=get_input("app-name", ""),
            bundle_id=get_input("bundle-id", ""),
            version=get_input("version", "1.0.0"),
            min_macos_version=get_input("min-macos-version", "13.0"),
            exported_app_or_zip=get_input("exported-app-or-zip", ""),
            godot_bin=get_input("godot-bin", ""),
            templates_tpz=get_input("templates-tpz", ""),
            tool_cache_dir=get_input("tool-cache-dir", ""),
            strip_symbols=get_bool_input("strip-symbols", False),
            codesign_identity=get_input("codesign-identity", "adhoc"),
            p12_file=get_input("p12-file", ""),
            p12_base64=get_input("p12-base64", ""),
            p12_password=get_input("p12-password", ""),
            windows_cert_thumbprint=get_input("windows-cert-thumbprint", ""),
            entitlements_path=get_input("entitlements-path", ""),
            output_dir=get_input("output-dir", "dist-godot-apple"),
            dmg_out=get_input("dmg-out", ""),
            check_linkage=get_bool_input("check-linkage", True),
        )
    elif platform in ("ios", "iphoneos"):
        res = build_godot_ios(
            project_dir=get_input("project-dir", "."),
            godot_version=get_input("godot-version", DEFAULT_GODOT_VERSION),
            preset_name=get_input("preset-name", "iOS"),
            app_name=get_input("app-name", ""),
            bundle_id=get_input("bundle-id", ""),
            version=get_input("version", "1"),
            short_version=get_input("short-version", "1.0.0"),
            min_ios_version=get_input("min-ios-version", "16.0"),
            pck_path=get_input("pck-path", ""),
            debug=get_bool_input("debug", False),
            godot_bin=get_input("godot-bin", ""),
            templates_tpz=get_input("templates-tpz", ""),
            tool_cache_dir=get_input("tool-cache-dir", ""),
            strip_symbols=get_bool_input("strip-symbols", True),
            codesign_identity=get_input("codesign-identity", "adhoc"),
            p12_file=get_input("p12-file", ""),
            p12_base64=get_input("p12-base64", ""),
            p12_password=get_input("p12-password", ""),
            windows_cert_thumbprint=get_input("windows-cert-thumbprint", ""),
            mobileprovision_file=get_input("mobileprovision-file", ""),
            mobileprovision_base64=get_input("mobileprovision-base64", ""),
            entitlements_path=get_input("entitlements-path", ""),
            output_dir=get_input("output-dir", "dist-godot-apple"),
            ipa_out=get_input("ipa-out", ""),
            check_linkage=get_bool_input("check-linkage", True),
        )
    else:
        raise ValueError(f"Unsupported Godot Apple platform {platform!r}; expected 'macos' or 'ios'.")

    for key, val in res.items():
        set_github_output(key, str(val))
    return res


def main(argv: list[str] | None = None) -> int:
    """Standalone CLI entrypoint (`python -m src.godot_apple_builder`)."""
    parser = argparse.ArgumentParser(
        description="Zero-Mac Godot 4 macOS Universal (.dmg) and iOS (.ipa) cross-builder"
    )
    parser.add_argument("--platform", default="ios", choices=["ios", "macos"])
    parser.add_argument("--project-dir", default=".")
    parser.add_argument("--godot-version", default=DEFAULT_GODOT_VERSION)
    parser.add_argument("--preset-name", default="")
    parser.add_argument("--app-name", default="")
    parser.add_argument("--bundle-id", default="")
    parser.add_argument("--version", default="1")
    parser.add_argument("--short-version", default="1.0.0")
    parser.add_argument("--min-macos-version", default="13.0")
    parser.add_argument("--min-ios-version", default="16.0")
    parser.add_argument("--exported-app-or-zip", default="")
    parser.add_argument("--pck-path", default="")
    parser.add_argument("--debug", action="store_true")
    parser.add_argument("--godot-bin", default="")
    parser.add_argument("--templates-tpz", default="")
    parser.add_argument("--tool-cache-dir", default="")
    parser.add_argument("--no-strip", action="store_true")
    parser.add_argument("--codesign-identity", default="adhoc")
    parser.add_argument("--p12-file", default="")
    parser.add_argument("--mobileprovision-file", default="")
    parser.add_argument("--entitlements-path", default="")
    parser.add_argument("--output-dir", default="dist-godot-apple")
    parser.add_argument("--dmg-out", default="")
    parser.add_argument("--ipa-out", default="")
    parser.add_argument("--no-check-linkage", action="store_true")
    args = parser.parse_args(argv)

    try:
        if args.platform == "macos":
            res = build_godot_macos(
                project_dir=args.project_dir,
                godot_version=args.godot_version,
                preset_name=args.preset_name or "macOS",
                app_name=args.app_name,
                bundle_id=args.bundle_id,
                version=args.version,
                min_macos_version=args.min_macos_version,
                exported_app_or_zip=args.exported_app_or_zip,
                godot_bin=args.godot_bin,
                templates_tpz=args.templates_tpz,
                tool_cache_dir=args.tool_cache_dir,
                strip_symbols=not args.no_strip,
                codesign_identity=args.codesign_identity,
                p12_file=args.p12_file,
                entitlements_path=args.entitlements_path,
                output_dir=args.output_dir,
                dmg_out=args.dmg_out,
                check_linkage=not args.no_check_linkage,
            )
        else:
            res = build_godot_ios(
                project_dir=args.project_dir,
                godot_version=args.godot_version,
                preset_name=args.preset_name or "iOS",
                app_name=args.app_name,
                bundle_id=args.bundle_id,
                version=args.version,
                short_version=args.short_version,
                min_ios_version=args.min_ios_version,
                pck_path=args.pck_path,
                debug=args.debug,
                godot_bin=args.godot_bin,
                templates_tpz=args.templates_tpz,
                tool_cache_dir=args.tool_cache_dir,
                strip_symbols=not args.no_strip,
                codesign_identity=args.codesign_identity,
                p12_file=args.p12_file,
                mobileprovision_file=args.mobileprovision_file,
                entitlements_path=args.entitlements_path,
                output_dir=args.output_dir,
                ipa_out=args.ipa_out,
                check_linkage=not args.no_check_linkage,
            )
        print(json.dumps(res, indent=2))
        return 0
    except Exception as exc:
        log_error(str(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

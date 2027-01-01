# SPDX-License-Identifier: Apache-2.0
"""Zero-Mac Flutter iOS cross-builder (Release/Profile AOT & Debug JIT, SwiftPM/podspec/Cargokit).

Builds authentic Flutter iOS `.ipa` bundles on Linux, WSL2, Windows, and Android Termux
without macOS, Xcode, or CocoaPods:
  - Reads `<flutter_sdk>/bin/internal/engine.version` and caches `Flutter.xcframework`
    from official Flutter GCS artifacts (`ios-release`, `ios-profile`, `ios`) with `0755`
    permission repair and zero-symlink NTFS-safe extraction.
  - Invokes host Flutter SDK `frontend_server.dart.snapshot`, `font-subset`, and `impellerc`
    to produce `app.dill` and `flutter_assets` (including Impeller Metal shaders).
  - Supports Release/Profile AOT (pass a host or upstream Flutter Engine matching
    `gen_snapshot_arm64` via `--ios-gen-snapshot` / `--gen-snapshot-bin`, optional
    dual-SHA256 verified `--gen-snapshot-url` / `--gen-snapshot-repo`, or ARM64
    `ikernel` executing official `gen_snapshot_arm64` -> `snapshot_assembly.S` ->
    Clang cross-compile/link `App.framework` + 8-byte `LC_SYMTAB.stroff` alignment)
    and Debug JIT (`build-mode: "debug"` / `kernel_blob.bin` when AOT snapshotter
    is not provided).
  - Parses and cross-compiles Flutter 3.44+ `FlutterGeneratedPluginSwiftPackage` (SwiftPM),
    legacy `.podspec` plugins, Cargokit Rust FFI crates (`rust_lib_*`),
    `GeneratedPluginRegistrant.m`, and upstream `ios/Runner/` -> packaged & signed `.ipa`.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import plistlib
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import unquote, urlparse
from urllib.request import url2pathname

from src.common import (
    download_file,
    ensure_executable,
    find_llvm_tool,
    get_bool_input,
    get_host_arch,
    get_input,
    get_work_dir,
    http_request_with_retry,
    log_error,
    log_info,
    log_warn,
    register_scrub_path,
    run_cmd,
    set_github_output,
    validate_https_url,
    verify_sha256,
    which_linux_tool,
)
from src.host_adapter import detect_host_environment, is_flat_sdk_requested
from src.macho_align import align_bundle_machos, align_macho64_linkedit_stroff_file
from src.package_ios import package_ios
from src.xcframework_resolver import resolve_xcframework_slice

DEFAULT_FLUTTER_STORAGE_BASE = "https://storage.googleapis.com"
DEFAULT_GEN_SNAPSHOT_REPO = "ShintoKosei/flutter-ios-gen-snapshot"
FALLBACK_GEN_SNAPSHOT_REPOS: tuple[str, ...] = (
    "ShintoKosei/flutter-ios-gen-snapshot",
    "ShintoKosei/apple-cross-action",
)
APPLE_CROSS_DART_REGISTRANT_MARKER = "apple-cross-action F39"
_CPU_TYPE_X86_64 = 0x01000007
_CPU_TYPE_ARM64 = 0x0100000C
_ENGINE_HASH_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")

_BUILD_MODE_BUCKETS: dict[str, str] = {
    "release": "ios-release",
    "profile": "ios-profile",
    "debug": "ios",
}


class FlutterIosBuildError(RuntimeError):
    """Raised when Flutter iOS cross-compilation or asset staging fails."""


@dataclass(frozen=True)
class FlutterHostTools:
    """Resolved host Flutter SDK executables and engine snapshots."""

    flutter_sdk: Path
    engine_version: str
    dart_bin: Path
    dartaotruntime_bin: Path | None
    frontend_server_snapshot: Path
    frontend_server_is_aot: bool
    patched_sdk_dir: Path
    font_subset_bin: Path | None
    impellerc_bin: Path | None
    host_artifact_dir: Path


@dataclass(frozen=True)
class GenSnapshotRunner:
    """Descriptor for invoking an iOS ARM64 Dart AOT `gen_snapshot` compiler."""

    strategy: str  # "explicit" | "companion-dual-sha256" | "ikernel"
    command_prefix: tuple[str, ...]
    binary_path: Path
    engine_version: str


@dataclass(frozen=True)
class DartPluginInfo:
    """Metadata for a federated iOS Dart plugin resolved from package_config/pubspec."""

    package_name: str
    dart_plugin_class: str
    dart_file_name: str
    implements: str = ""
    root_dir: Path | None = None


@dataclass(frozen=True)
class DartPluginRegistrantResult:
    """Outcome of F39 iOS federated Dart plugin registrant discovery & generation."""

    plugins: tuple[DartPluginInfo, ...]
    registrant_path: Path | None
    effective_entry_dart: Path
    generated: bool
    preserved_existing: bool
    wrapped_entrypoint: bool


@dataclass
class FlutterPluginInfo:
    """Parsed metadata for an iOS Flutter plugin (SwiftPM, podspec, or Cargokit)."""

    name: str
    root_dir: Path
    kind: str  # "swiftpm" | "podspec" | "cargokit"
    plugin_class: str = ""
    module_name: str = ""
    podspec_path: Path | None = None
    swift_package_path: Path | None = None
    cargokit_manifest: Path | None = None
    source_files: list[Path] = field(default_factory=list)
    public_headers: list[Path] = field(default_factory=list)
    include_dirs: list[Path] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)
    weak_frameworks: list[str] = field(default_factory=list)
    libraries: list[str] = field(default_factory=list)
    vendored_frameworks: list[Path] = field(default_factory=list)
    resource_paths: list[Path] = field(default_factory=list)
    rust_crate_name: str = ""
    rust_lib_name: str = ""


@dataclass(frozen=True)
class NativeCodeAssetItem:
    """Resolved Dart Native Assets (`package:hooks` / `package:code_assets`) item for iOS ARM64 (F53)."""

    asset_id: str
    package_name: str
    link_mode_type: str  # "dynamic_loading_bundle" | "static" | "dynamic_loading_system" | "dynamic_loading_process" | "dynamic_loading_executable"
    source_file: Path | None = None
    framework_name: str = ""
    framework_dir: Path | None = None
    runtime_target: tuple[str, ...] = ()


@dataclass(frozen=True)
class NativeAssetsBuildResult:
    """Aggregated outcome of running `hook/build.dart` (+ optional `hook/link.dart`) across packages (F53)."""

    assets: tuple[NativeCodeAssetItem, ...]
    embedded_frameworks: tuple[Path, ...]
    force_load_archives: tuple[Path, ...]
    native_assets_yaml: Path | None
    manifest_json: dict[str, Any]


# ---------------------------------------------------------------------------
# Safe Zero-Symlink Archive Extraction & Permission Repair
# ---------------------------------------------------------------------------


def _safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    *,
    flatten_symlinks: bool | None = None,
    fix_exec_perms: bool = True,
) -> list[Path]:
    """Extract a ZIP archive safely with zip-slip checks, NTFS zero-symlink flattening, and 0755 perms."""
    dest = dest_dir.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    should_flatten = (
        (os.name == "nt" or is_flat_sdk_requested())
        if flatten_symlinks is None
        else flatten_symlinks
    )
    deferred_links: list[tuple[Path, str]] = []
    extracted_paths: list[Path] = []

    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            rel_name = info.filename.replace("\\", "/")
            if not rel_name or rel_name.startswith("/") or ".." in Path(rel_name).parts:
                raise FlutterIosBuildError(f"Refusing unsafe archive member path: {info.filename!r}")
            target = (dest / rel_name).resolve()
            if dest not in target.parents and target != dest:
                raise FlutterIosBuildError(f"Zip-slip path escaped destination: {info.filename!r}")

            unix_mode = (info.external_attr >> 16) & 0xFFFF
            file_type = stat.S_IFMT(unix_mode)

            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                if fix_exec_perms and os.name != "nt":
                    try:
                        target.chmod(0o755)
                    except OSError:
                        pass
                continue

            if file_type == stat.S_IFLNK:
                link_target = zf.read(info).decode("utf-8", errors="replace").strip()
                deferred_links.append((target, link_target))
                continue

            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src_fh, open(target, "wb") as dst_fh:
                shutil.copyfileobj(src_fh, dst_fh, length=1024 * 1024)
            extracted_paths.append(target)

            if fix_exec_perms and os.name != "nt":
                is_exec = bool(unix_mode & 0o111) or _looks_like_binary_executable(target)
                try:
                    target.chmod(0o755 if is_exec else 0o644)
                except OSError:
                    pass

    # Materialize symlink entries safely (copy on Windows / flat mode to keep ReparsePoint == 0)
    for link_path, link_target in deferred_links:
        resolved_src = (link_path.parent / link_target).resolve()
        if dest not in resolved_src.parents and resolved_src != dest:
            log_warn(f"Skipping out-of-tree symlink in archive: {link_path.name} -> {link_target}")
            continue
        link_path.parent.mkdir(parents=True, exist_ok=True)
        if should_flatten:
            if resolved_src.is_dir():
                if link_path.exists():
                    shutil.rmtree(link_path)
                shutil.copytree(resolved_src, link_path, symlinks=False)
            elif resolved_src.is_file():
                shutil.copy2(resolved_src, link_path)
                extracted_paths.append(link_path)
                if fix_exec_perms and os.name != "nt":
                    try:
                        link_path.chmod(0o755 if _looks_like_binary_executable(link_path) else 0o644)
                    except OSError:
                        pass
        else:
            if link_path.exists() or link_path.is_symlink():
                link_path.unlink()
            os.symlink(link_target, link_path)

    if fix_exec_perms and os.name != "nt":
        for root_str, dirnames, filenames in os.walk(dest, followlinks=False):
            cur = Path(root_str)
            try:
                cur.chmod(0o755)
            except OSError:
                pass
            for fname in filenames:
                fp = cur / fname
                if not fp.is_symlink() and _looks_like_binary_executable(fp):
                    try:
                        fp.chmod(0o755)
                    except OSError:
                        pass

    return extracted_paths


def _looks_like_binary_executable(path: Path) -> bool:
    if not path.is_file():
        return False
    if path.suffix.lower() in (".dylib", ".so", ".sh", ".exe"):
        return True
    if path.name.startswith("gen_snapshot") or path.parent.name.endswith(".framework"):
        if path.name == path.parent.stem:
            return True
    try:
        with open(path, "rb") as fh:
            magic = fh.read(4)
        return magic in (
            b"\xcf\xfa\xed\xfe",
            b"\xfe\xed\xfa\xcf",
            b"\xca\xfe\xba\xbe",
            b"\xca\xfe\xba\xbf",
            b"\x7fELF",
            b"#!/",
        )
    except OSError:
        return False


# ---------------------------------------------------------------------------
# Flutter SDK Inspection & Engine Artifact Caching
# ---------------------------------------------------------------------------


def locate_flutter_sdk(explicit: str = "") -> Path:
    """Locate the host Flutter SDK root directory."""
    candidates: list[Path] = []
    if explicit.strip():
        candidates.append(Path(os.path.expanduser(explicit.strip())).resolve())
    env_root = os.environ.get("FLUTTER_ROOT", "").strip()
    if env_root:
        candidates.append(Path(os.path.expanduser(env_root)).resolve())
    flutter_exe = shutil.which("flutter") or which_linux_tool("flutter")
    if flutter_exe:
        candidates.append(Path(flutter_exe).resolve().parent.parent)

    for cand in candidates:
        if (cand / "bin" / "internal" / "engine.version").is_file():
            return cand

    raise FlutterIosBuildError(
        "Unable to locate host Flutter SDK (missing bin/internal/engine.version). "
        "Install Flutter on PATH or pass --flutter-sdk / FLUTTER_ROOT."
    )


def read_flutter_engine_version(flutter_sdk: str | Path) -> str:
    """Read and validate the Flutter engine commit hash from `bin/internal/engine.version`."""
    sdk = Path(flutter_sdk)
    ver_file = sdk / "bin" / "internal" / "engine.version"
    if not ver_file.is_file():
        raise FlutterIosBuildError(f"Flutter engine.version file not found: {ver_file}")
    raw = ver_file.read_text(encoding="utf-8").strip()
    if not raw or not _ENGINE_HASH_RE.fullmatch(raw):
        raise FlutterIosBuildError(
            f"Malformed Flutter engine hash in {ver_file}: {raw!r}"
        )
    return raw.lower()


def build_flutter_artifacts_url(
    engine_version: str,
    build_mode: str = "release",
    *,
    mirror_base: str = "",
) -> str:
    """Construct the official Flutter GCS URL for iOS engine `artifacts.zip`."""
    mode = (build_mode or "release").strip().lower()
    if mode not in _BUILD_MODE_BUCKETS:
        raise ValueError(
            f"Unsupported Flutter build-mode {build_mode!r}; expected one of: release, profile, debug."
        )
    eng = engine_version.strip().lower()
    if not _ENGINE_HASH_RE.fullmatch(eng):
        raise ValueError(f"Invalid Flutter engine version hash: {engine_version!r}")

    base = (
        mirror_base.strip()
        or os.environ.get("FLUTTER_STORAGE_BASE_URL", "").strip()
        or DEFAULT_FLUTTER_STORAGE_BASE
    ).rstrip("/")
    validate_https_url(base, "flutter-storage-base-url")
    bucket = _BUILD_MODE_BUCKETS[mode]
    return f"{base}/flutter_infra_release/flutter/{eng}/{bucket}/artifacts.zip"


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


def fetch_flutter_xcframework(
    engine_version: str,
    *,
    build_mode: str = "release",
    cache_dir: str | Path | None = None,
    mirror_base: str = "",
    expected_sha256: str = "",
    force: bool = False,
) -> Path:
    """Download, extract (zero symlinks, 0755 perms), and cache `Flutter.xcframework`."""
    mode = (build_mode or "release").strip().lower()
    bucket = _BUILD_MODE_BUCKETS.get(mode)
    if not bucket:
        raise ValueError(f"Unsupported Flutter build-mode: {build_mode!r}")

    tc = _resolve_tool_cache_dir(cache_dir)
    engine_cache = tc / "flutter-engine" / engine_version.strip().lower() / bucket
    xcfw_dir = engine_cache / "Flutter.xcframework"
    if not force and (xcfw_dir / "Info.plist").is_file():
        log_info(f"Reusing cached Flutter.xcframework ({mode}): {xcfw_dir}")
        return xcfw_dir

    url = build_flutter_artifacts_url(engine_version, mode, mirror_base=mirror_base)
    engine_cache.mkdir(parents=True, exist_ok=True)
    archive_path = engine_cache / "artifacts.zip"
    log_info(f"Fetching Flutter iOS engine artifacts ({bucket}) for engine {engine_version[:12]}...")
    download_file(url, archive_path, expected_sha256=expected_sha256)

    try:
        _safe_extract_zip(archive_path, engine_cache, fix_exec_perms=True)
    finally:
        archive_path.unlink(missing_ok=True)

    # Locate Flutter.xcframework (may be at root or inside a nested subfolder)
    if not (xcfw_dir / "Info.plist").is_file():
        matches = list(engine_cache.rglob("Flutter.xcframework/Info.plist"))
        if not matches:
            raise FlutterIosBuildError(
                f"Extracted Flutter {bucket}/artifacts.zip did not contain Flutter.xcframework/Info.plist"
            )
        found = matches[0].parent
        if found != xcfw_dir:
            if xcfw_dir.exists():
                shutil.rmtree(xcfw_dir)
            shutil.move(str(found), str(xcfw_dir))

    # Ensure executable permissions on Flutter framework binaries
    for fw_bin in xcfw_dir.rglob("Flutter"):
        if fw_bin.is_file() and fw_bin.parent.name == "Flutter.framework":
            ensure_executable([fw_bin])
    return xcfw_dir


def locate_flutter_host_tools(
    flutter_sdk: str | Path,
    *,
    build_mode: str = "release",
) -> FlutterHostTools:
    """Resolve host Dart VM, frontend_server snapshot, patched SDK, font-subset, and impellerc."""
    sdk = Path(flutter_sdk).resolve()
    engine_version = read_flutter_engine_version(sdk)
    host = detect_host_environment()
    exe_suf = ".exe" if host.is_windows else ""

    dart_bin = sdk / "bin" / "cache" / "dart-sdk" / "bin" / f"dart{exe_suf}"
    if not dart_bin.is_file():
        alt_dart = shutil.which("dart")
        if alt_dart:
            dart_bin = Path(alt_dart)
        else:
            raise FlutterIosBuildError(f"Host Dart executable not found under Flutter SDK: {dart_bin}")

    dartaot = sdk / "bin" / "cache" / "dart-sdk" / "bin" / f"dartaotruntime{exe_suf}"
    dartaot_opt = dartaot if dartaot.is_file() else None

    snap_dir = sdk / "bin" / "cache" / "dart-sdk" / "bin" / "snapshots"
    aot_snap = snap_dir / "frontend_server_aot.dart.snapshot"
    jit_snap = snap_dir / "frontend_server.dart.snapshot"
    if aot_snap.is_file() and dartaot_opt is not None:
        fe_snap = aot_snap
        fe_is_aot = True
    elif jit_snap.is_file():
        fe_snap = jit_snap
        fe_is_aot = False
    else:
        raise FlutterIosBuildError(
            f"Flutter frontend_server.dart.snapshot not found in {snap_dir}. "
            "Run `flutter precache` on host first."
        )

    common_engine = sdk / "bin" / "cache" / "artifacts" / "engine" / "common"
    mode = (build_mode or "release").strip().lower()
    if mode in ("release", "profile") and (common_engine / "flutter_patched_sdk_product").is_dir():
        patched_sdk = common_engine / "flutter_patched_sdk_product"
    else:
        patched_sdk = common_engine / "flutter_patched_sdk"
    if not patched_sdk.is_dir():
        raise FlutterIosBuildError(f"Flutter patched SDK not found: {patched_sdk}")

    engine_dir = sdk / "bin" / "cache" / "artifacts" / "engine"
    host_candidates: list[str] = []
    if host.is_windows:
        host_candidates = ["windows-x64", "windows-arm64"]
    elif host.arch == "aarch64":
        host_candidates = ["linux-arm64", "linux-x64"]
    else:
        host_candidates = ["linux-x64", "linux-arm64"]

    host_art_dir = engine_dir / host_candidates[0]
    for cname in host_candidates:
        if (engine_dir / cname).is_dir():
            host_art_dir = engine_dir / cname
            break

    font_subset = host_art_dir / f"font-subset{exe_suf}"
    impellerc = host_art_dir / f"impellerc{exe_suf}"
    return FlutterHostTools(
        flutter_sdk=sdk,
        engine_version=engine_version,
        dart_bin=dart_bin,
        dartaotruntime_bin=dartaot_opt,
        frontend_server_snapshot=fe_snap,
        frontend_server_is_aot=fe_is_aot,
        patched_sdk_dir=patched_sdk,
        font_subset_bin=font_subset if font_subset.is_file() else None,
        impellerc_bin=impellerc if impellerc.is_file() else None,
        host_artifact_dir=host_art_dir,
    )


# ---------------------------------------------------------------------------
# F39: Federated iOS Dart Plugin Discovery & `dart_plugin_registrant.dart`
# ---------------------------------------------------------------------------


def _resolve_package_config_uri(root_uri: str, package_config_path: Path) -> Path | None:
    """Resolve a `package_config.json` `rootUri` (`file://` or relative) to a filesystem Path."""
    raw = (root_uri or "").strip()
    if not raw:
        return None
    if raw.lower().startswith("file://"):
        parsed = urlparse(raw)
        path_part = url2pathname(unquote(parsed.path))
        if parsed.netloc and parsed.netloc.lower() != "localhost":
            path_part = f"//{parsed.netloc}{path_part}"
        return Path(path_part).resolve()
    return (package_config_path.parent / unquote(raw)).resolve()


def _resolve_pub_cache_dir() -> Path:
    env_cache = os.environ.get("PUB_CACHE", "").strip()
    if env_cache:
        return Path(os.path.expanduser(env_cache)).resolve()
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app:
            win_pub = Path(local_app) / "Pub" / "Cache"
            if win_pub.is_dir():
                return win_pub.resolve()
    return (Path.home() / ".pub-cache").resolve()


def _find_dart_package_config(project_dir: Path, *, max_depth: int = 8) -> Path | None:
    """Locate `.dart_tool/package_config.json`, walking upward for Dart Pub Workspaces."""
    proj = project_dir.resolve()
    direct = proj / ".dart_tool" / "package_config.json"
    if direct.is_file():
        return direct

    app_name = str(_parse_pubspec(proj).get("name") or "").strip()
    cur = proj.parent
    for _ in range(max_depth):
        cand = cur / ".dart_tool" / "package_config.json"
        if cand.is_file():
            # Confirm ancestor workspace owns project_dir (via workspace: pubspec or package entry)
            ws_pub = _parse_pubspec(cur)
            if isinstance(ws_pub.get("workspace"), list):
                return cand
            ws_pub_path = cur / "pubspec.yaml"
            if ws_pub_path.is_file():
                raw_ws = ws_pub_path.read_text(encoding="utf-8", errors="replace")
                if re.search(r"(?m)^workspace:\s*$", raw_ws):
                    return cand
            try:
                cfg = json.loads(cand.read_text(encoding="utf-8"))
                for item in cfg.get("packages") or []:
                    if not isinstance(item, dict):
                        continue
                    name = str(item.get("name") or "").strip()
                    root_uri = str(item.get("rootUri") or "").strip()
                    resolved = _resolve_package_config_uri(root_uri, cand)
                    if resolved is not None and (resolved == proj or (app_name and name == app_name)):
                        return cand
            except (OSError, json.JSONDecodeError):
                pass
        if cur.parent == cur:
            break
        cur = cur.parent
    return None


def _find_pubspec_lock(project_dir: Path) -> Path | None:
    """Locate `pubspec.lock` in `project_dir` or its enclosing Dart Pub Workspace root."""
    proj = project_dir.resolve()
    direct = proj / "pubspec.lock"
    if direct.is_file():
        return direct
    pkg_cfg = _find_dart_package_config(proj)
    if pkg_cfg is not None:
        ws_lock = pkg_cfg.parent.parent / "pubspec.lock"
        if ws_lock.is_file():
            return ws_lock
    return None


def _parse_pubspec_lock(project_dir: Path) -> dict[str, dict[str, Any]]:
    """Parse `pubspec.lock` packages map (dependency type, source, description, version)."""
    lock_path = _find_pubspec_lock(project_dir)
    if lock_path is None or not lock_path.is_file():
        return {}
    raw = lock_path.read_text(encoding="utf-8", errors="replace")
    try:
        import yaml

        loaded = yaml.safe_load(raw)
        if isinstance(loaded, dict) and isinstance(loaded.get("packages"), dict):
            return {
                str(k): v
                for k, v in loaded["packages"].items()
                if isinstance(v, dict)
            }
    except Exception:
        pass

    # Minimal stdlib fallback when PyYAML is unavailable
    packages: dict[str, dict[str, Any]] = {}
    in_packages = False
    cur_pkg = ""
    for line in raw.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            in_packages = line.strip() == "packages:"
            cur_pkg = ""
            continue
        if not in_packages:
            continue
        m_pkg = re.match(r"^  ([A-Za-z0-9_.\-]+):\s*$", line)
        if m_pkg:
            cur_pkg = m_pkg.group(1)
            packages[cur_pkg] = {}
            continue
        if cur_pkg:
            m_kv = re.match(r"^    (dependency|source|version):\s*['\"]?([^'\"#]+?)['\"]?\s*$", line)
            if m_kv:
                packages[cur_pkg][m_kv.group(1)] = m_kv.group(2).strip()
            m_path = re.match(r"^      path:\s*['\"]?([^'\"#]+?)['\"]?\s*$", line)
            if m_path:
                desc = packages[cur_pkg].setdefault("description", {})
                if isinstance(desc, dict):
                    desc["path"] = m_path.group(1).strip()
    return packages


def _extract_ios_dart_plugin_meta(
    pkg_name: str,
    pkg_root: Path,
) -> tuple[DartPluginInfo | None, str]:
    """Read a package's `pubspec.yaml` and extract iOS `dartPluginClass` + `default_package`."""
    pubspec_path = pkg_root / "pubspec.yaml"
    if not pubspec_path.is_file():
        return None, ""

    pub = _parse_pubspec(pkg_root)
    implements = ""
    dart_cls = ""
    dart_file = ""
    default_pkg = ""

    flutter_sec = pub.get("flutter") if isinstance(pub.get("flutter"), dict) else {}
    plugin_sec = flutter_sec.get("plugin") if isinstance(flutter_sec.get("plugin"), dict) else {}
    if plugin_sec:
        implements = str(plugin_sec.get("implements") or "").strip()
        platforms = plugin_sec.get("platforms") if isinstance(plugin_sec.get("platforms"), dict) else {}
        ios_plat = platforms.get("ios") if isinstance(platforms.get("ios"), dict) else {}
        if ios_plat:
            dart_cls = str(ios_plat.get("dartPluginClass") or "").strip()
            dart_file = str(ios_plat.get("dartFileName") or "").strip()
            default_pkg = str(ios_plat.get("default_package") or "").strip()
    else:
        # Fallback regex parse if PyYAML was unavailable in _parse_pubspec
        raw = pubspec_path.read_text(encoding="utf-8", errors="replace")
        imp_m = re.search(r"(?m)^\s+implements:\s*([A-Za-z0-9_]+)\s*$", raw)
        if imp_m:
            implements = imp_m.group(1).strip()
        ios_sec_m = re.search(
            r"(?ms)^([ \t]+)ios:\s*\n((?:\1[ \t]+[^\n]*\n?)*)",
            raw,
        )
        if ios_sec_m:
            ios_block = ios_sec_m.group(2)
            cls_m = re.search(r"(?m)^\s+dartPluginClass:\s*([A-Za-z0-9_]+)\s*$", ios_block)
            if cls_m:
                dart_cls = cls_m.group(1).strip()
            file_m = re.search(r"(?m)^\s+dartFileName:\s*([^\s#]+)\s*$", ios_block)
            if file_m:
                dart_file = file_m.group(1).strip().strip("'\"")
            def_m = re.search(r"(?m)^\s+default_package:\s*([A-Za-z0-9_]+)\s*$", ios_block)
            if def_m:
                default_pkg = def_m.group(1).strip()

    if dart_cls and dart_cls.lower() != "none":
        info = DartPluginInfo(
            package_name=pkg_name,
            dart_plugin_class=dart_cls,
            dart_file_name=dart_file or f"{pkg_name}.dart",
            implements=implements,
            root_dir=pkg_root,
        )
        return info, default_pkg
    return None, default_pkg


def discover_ios_dart_plugins(project_dir: Path) -> list[DartPluginInfo]:
    """Discover federated iOS Dart plugins (`dartPluginClass`) via package_config & pubspec.lock."""
    proj = project_dir.resolve()
    app_pub = _parse_pubspec(proj)
    app_name = str(app_pub.get("name") or "").strip()
    raw_deps = app_pub.get("dependencies")
    direct_deps = set(raw_deps.keys()) if isinstance(raw_deps, dict) else set()
    locked_pkgs = _parse_pubspec_lock(proj)

    candidate_roots: dict[str, Path] = {}

    # 1. Primary source: `.dart_tool/package_config.json` (including Dart Pub Workspace ancestors)
    pkg_cfg_path = _find_dart_package_config(proj)
    if pkg_cfg_path is not None and pkg_cfg_path.is_file():
        try:
            cfg_data = json.loads(pkg_cfg_path.read_text(encoding="utf-8"))
            for item in cfg_data.get("packages") or []:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or "").strip()
                root_uri = str(item.get("rootUri") or "").strip()
                if not name or not root_uri:
                    continue
                resolved = _resolve_package_config_uri(root_uri, pkg_cfg_path)
                if resolved is not None and resolved.is_dir():
                    candidate_roots[name] = resolved
        except (OSError, json.JSONDecodeError) as exc:
            log_warn(f"Failed to parse {pkg_cfg_path} for federated Dart plugins: {exc}")

    # 2. Secondary source: `.flutter-plugins-dependencies` / `.flutter-plugins`
    deps_json = proj / ".flutter-plugins-dependencies"
    if deps_json.is_file():
        try:
            data = json.loads(deps_json.read_text(encoding="utf-8"))
            for item in (data.get("plugins") or {}).get("ios") or []:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or "").strip()
                p_str = str(item.get("path") or "").strip()
                if name and p_str and name not in candidate_roots:
                    p = Path(p_str)
                    if not p.is_absolute():
                        p = (proj / p).resolve()
                    if p.is_dir():
                        candidate_roots[name] = p
        except (OSError, json.JSONDecodeError):
            pass

    legacy_plugins = proj / ".flutter-plugins"
    if legacy_plugins.is_file():
        for raw_line in legacy_plugins.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            name, raw_p = line.split("=", 1)
            name = name.strip()
            if name and name not in candidate_roots:
                p = Path(raw_p.strip())
                if not p.is_absolute():
                    p = (proj / p).resolve()
                if p.is_dir():
                    candidate_roots[name] = p

    # 3. Tertiary fallback: resolve remaining `pubspec.lock` path/hosted packages
    if locked_pkgs:
        pub_cache = _resolve_pub_cache_dir()
        for name, entry in locked_pkgs.items():
            if name in candidate_roots:
                continue
            source = str(entry.get("source") or "").strip().lower()
            desc = entry.get("description")
            if source == "path" and isinstance(desc, dict) and desc.get("path"):
                p = Path(str(desc["path"]))
                if not p.is_absolute():
                    p = (proj / p).resolve()
                if p.is_dir():
                    candidate_roots[name] = p
            elif source == "hosted" and entry.get("version"):
                ver = str(entry["version"]).strip()
                for host_dir in ("pub.dev", "pub.dartlang.org"):
                    cand = pub_cache / "hosted" / host_dir / f"{name}-{ver}"
                    if cand.is_dir():
                        candidate_roots[name] = cand
                        break

    default_packages: dict[str, str] = {}
    discovered_raw: list[DartPluginInfo] = []
    for pkg_name, pkg_root in sorted(candidate_roots.items()):
        if app_name and pkg_name == app_name and pkg_root == proj:
            continue
        lock_meta = locked_pkgs.get(pkg_name)
        if (
            isinstance(lock_meta, dict)
            and str(lock_meta.get("dependency") or "").strip().lower() == "direct dev"
            and pkg_name not in direct_deps
        ):
            continue
        info, default_pkg = _extract_ios_dart_plugin_meta(pkg_name, pkg_root)
        if default_pkg:
            default_packages[pkg_name] = default_pkg
        if info is not None:
            discovered_raw.append(info)

    # Resolve federated interface overrides cleanly (direct dependency > default_package)
    standalone: list[DartPluginInfo] = []
    by_interface: dict[str, list[DartPluginInfo]] = {}
    for info in discovered_raw:
        if info.implements:
            by_interface.setdefault(info.implements, []).append(info)
        else:
            standalone.append(info)

    resolved_plugins: list[DartPluginInfo] = list(standalone)
    for iface, impls in sorted(by_interface.items()):
        if len(impls) == 1:
            resolved_plugins.append(impls[0])
            continue
        direct_hits = [
            p
            for p in impls
            if p.package_name in direct_deps
            or str((locked_pkgs.get(p.package_name) or {}).get("dependency") or "").strip().lower()
            == "direct main"
        ]
        if direct_hits:
            resolved_plugins.extend(sorted(direct_hits, key=lambda p: p.package_name))
            continue
        preferred = default_packages.get(iface, "")
        endorsed = [p for p in impls if p.package_name == preferred]
        if endorsed:
            resolved_plugins.extend(endorsed)
        else:
            resolved_plugins.extend(sorted(impls, key=lambda p: p.package_name))

    deduped: list[DartPluginInfo] = []
    seen: set[tuple[str, str]] = set()
    for p in sorted(resolved_plugins, key=lambda item: (item.package_name, item.dart_plugin_class)):
        key = (p.package_name, p.dart_plugin_class)
        if key not in seen:
            seen.add(key)
            deduped.append(p)
    return deduped


def _detect_project_dart_language_version(project_dir: Path, app_name: str = "") -> str:
    pkg_cfg_path = _find_dart_package_config(project_dir)
    if pkg_cfg_path is not None and pkg_cfg_path.is_file():
        try:
            cfg = json.loads(pkg_cfg_path.read_text(encoding="utf-8"))
            proj_abs = project_dir.resolve()
            for item in cfg.get("packages") or []:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or "").strip()
                root_uri = str(item.get("rootUri") or "").strip()
                lang_ver = str(item.get("languageVersion") or "").strip()
                resolved = _resolve_package_config_uri(root_uri, pkg_cfg_path)
                if (
                    lang_ver
                    and re.fullmatch(r"\d+\.\d+", lang_ver)
                    and (
                        (app_name and name == app_name)
                        or root_uri in ("../", "..")
                        or (resolved is not None and resolved == proj_abs)
                    )
                ):
                    return lang_ver
        except (OSError, json.JSONDecodeError):
            pass
    return "3.0"


def _detect_dart_main_signature(entry_dart: Path) -> tuple[bool, bool]:
    """Inspect a Dart entrypoint file to determine `(takes_args, is_async_or_future)`."""
    if not entry_dart.is_file():
        return False, False
    src = entry_dart.read_text(encoding="utf-8", errors="replace")
    # Strip block and line comments so commented declarations are ignored
    stripped = re.sub(r"/\*.*?\*/", "", src, flags=re.DOTALL)
    stripped = re.sub(r"//[^\n]*", "", stripped)
    m = re.search(
        r"(?m)^\s*(?:(Future(?:Or)?\s*(?:<[^>]+>)?|void|dynamic)\s+)?main\s*\(([^)]*)\)\s*(async\b)?",
        stripped,
    )
    if not m:
        return False, False
    ret_type = (m.group(1) or "").strip()
    params = (m.group(2) or "").strip()
    async_kw = (m.group(3) or "").strip()
    takes_args = bool(params)
    is_async_or_future = bool(async_kw) or ret_type.startswith("Future")
    return takes_args, is_async_or_future


def _resolve_dart_entry_import_uri(project_dir: Path, entry_dart: Path) -> str:
    """Resolve `entry_dart` to a portable `package:<app>/...` URI when under `lib/`, else `file://`."""
    proj = project_dir.resolve()
    entry_abs = entry_dart.resolve()
    lib_dir = proj / "lib"
    app_pub = _parse_pubspec(proj)
    app_name = str(app_pub.get("name") or "").strip()

    if app_name and lib_dir.is_dir():
        try:
            rel_lib = entry_abs.relative_to(lib_dir)
            pkg_cfg_path = _find_dart_package_config(proj)
            pkg_known = True
            if pkg_cfg_path is not None and pkg_cfg_path.is_file():
                try:
                    cfg = json.loads(pkg_cfg_path.read_text(encoding="utf-8"))
                    pkg_names = {
                        str(item.get("name") or "").strip()
                        for item in (cfg.get("packages") or [])
                        if isinstance(item, dict)
                    }
                    pkg_known = app_name in pkg_names
                except (OSError, json.JSONDecodeError):
                    pkg_known = False
            if pkg_known:
                return f"package:{app_name}/{rel_lib.as_posix()}"
        except ValueError:
            pass
    return entry_abs.as_uri()


def _safe_dart_import_alias(package_name: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_]", "_", package_name)
    return f"_plugin_{clean}"


def generate_dart_plugin_registrant_source(
    plugins: Sequence[DartPluginInfo],
    *,
    dart_language_version: str = "3.0",
) -> str:
    """Render `dart_plugin_registrant.dart` with `@pragma('vm:entry-point')` `_PluginRegistrant`."""
    imports = [
        f"import 'package:{p.package_name}/{p.dart_file_name}' as {_safe_dart_import_alias(p.package_name)};"
        for p in plugins
    ]
    calls: list[str] = []
    for p in plugins:
        alias = _safe_dart_import_alias(p.package_name)
        calls.append(
            "    try {\n"
            f"      {alias}.{p.dart_plugin_class}.registerWith();\n"
            "    } catch (err) {\n"
            f"      print('`{p.package_name}` threw an error: $err.');\n"
            "    }"
        )

    lines = [
        "//",
        f"// Auto-emitted file. Do not edit. ({APPLE_CROSS_DART_REGISTRANT_MARKER})",
        "//",
        "",
        f"// @dart = {dart_language_version}",
        "",
        "import 'dart:io'; // flutter_ignore: dart_io_import.",
        *imports,
        "",
        "bool _iosDartPluginsRegistered = false;",
        "",
        "void registerIosDartPlugins() {",
        "  if (_iosDartPluginsRegistered) {",
        "    return;",
        "  }",
        "  _iosDartPluginsRegistered = true;",
        "  if (Platform.isIOS) {",
        *calls,
        "  }",
        "}",
        "",
        "@pragma('vm:entry-point')",
        "class _PluginRegistrant {",
        "  @pragma('vm:entry-point')",
        "  static void register() {",
        "    registerIosDartPlugins();",
        "  }",
        "}",
        "",
    ]
    return "\n".join(lines)


def generate_ios_entrypoint_wrapper_source(
    *,
    entry_import_uri: str,
    registrant_import_uri: str = "dart_plugin_registrant.dart",
    dart_language_version: str = "3.0",
    takes_args: bool = False,
    is_async_or_future: bool = False,
) -> str:
    """Render pre-startup wrapper entrypoint calling `registerIosDartPlugins()` before `main()`."""
    lines = [
        f"// Auto-emitted iOS entrypoint wrapper ({APPLE_CROSS_DART_REGISTRANT_MARKER}).",
        f"// @dart = {dart_language_version}",
        "",
        f"import '{registrant_import_uri}' as _registrant;",
        f"import '{entry_import_uri}' as _entrypoint;",
        "",
    ]
    if is_async_or_future:
        if takes_args:
            lines.extend(
                [
                    "Future<void> main(List<String> args) async {",
                    "  _registrant.registerIosDartPlugins();",
                    "  await _entrypoint.main(args);",
                    "}",
                ]
            )
        else:
            lines.extend(
                [
                    "Future<void> main() async {",
                    "  _registrant.registerIosDartPlugins();",
                    "  await _entrypoint.main();",
                    "}",
                ]
            )
    else:
        if takes_args:
            lines.extend(
                [
                    "void main(List<String> args) {",
                    "  _registrant.registerIosDartPlugins();",
                    "  _entrypoint.main(args);",
                    "}",
                ]
            )
        else:
            lines.extend(
                [
                    "void main() {",
                    "  _registrant.registerIosDartPlugins();",
                    "  _entrypoint.main();",
                    "}",
                ]
            )
    lines.append("")
    return "\n".join(lines)


def prepare_dart_plugin_registrant(
    *,
    project_dir: Path,
    entry_dart: Path,
    output_dir: Path | None = None,
    wrap_entrypoint: bool = True,
    force_overwrite: bool = False,
) -> DartPluginRegistrantResult:
    """Discover federated iOS Dart plugins and emit `dart_plugin_registrant.dart` + wrapper (F39).

    Guarantees:
      - Existing project-supplied custom `dart_plugin_registrant.dart` files are preserved
        untouched and wired into `frontend_server` via `--source` / `-Dflutter.dart_plugin_registrant`.
      - Non-federated projects with zero iOS Dart plugins are safely skipped without creating files.
      - Federated projects receive both `@pragma('vm:entry-point') _PluginRegistrant.register()`
        (for Flutter engine / background Isolate initialization) and an explicit pre-startup
        wrapper entrypoint (preventing `--tfa` tree-shaking or pre-`runApp()` `MissingPluginException`).
    """
    proj = project_dir.resolve()
    entry_abs = entry_dart.resolve()
    default_out_dir = proj / ".dart_tool" / "flutter_build"
    out_dir = output_dir.resolve() if output_dir is not None else default_out_dir
    registrant_path = out_dir / "dart_plugin_registrant.dart"
    wrapper_path = out_dir / "main_ios_with_registrant.dart"

    # Check both target path and canonical project registrant path for custom user registrants
    existing_candidates = [default_out_dir / "dart_plugin_registrant.dart"]
    if registrant_path != existing_candidates[0]:
        existing_candidates.insert(0, registrant_path)

    if not force_overwrite:
        for cand in existing_candidates:
            if cand.is_file():
                existing_text = cand.read_text(encoding="utf-8", errors="replace")
                if existing_text.strip() and APPLE_CROSS_DART_REGISTRANT_MARKER not in existing_text:
                    plugins = tuple(discover_ios_dart_plugins(proj))
                    log_info(f"Preserving existing dart_plugin_registrant.dart: {cand}")
                    return DartPluginRegistrantResult(
                        plugins=plugins,
                        registrant_path=cand,
                        effective_entry_dart=entry_abs,
                        generated=False,
                        preserved_existing=True,
                        wrapped_entrypoint=False,
                    )

    plugins = tuple(discover_ios_dart_plugins(proj))
    if not plugins:
        # Clean up any stale auto-emitted files from a prior federated build; leave custom files alone
        for stale in (registrant_path, wrapper_path):
            if stale.is_file():
                txt = stale.read_text(encoding="utf-8", errors="replace")
                if APPLE_CROSS_DART_REGISTRANT_MARKER in txt:
                    stale.unlink(missing_ok=True)
        return DartPluginRegistrantResult(
            plugins=(),
            registrant_path=None,
            effective_entry_dart=entry_abs,
            generated=False,
            preserved_existing=False,
            wrapped_entrypoint=False,
        )

    app_name = str(_parse_pubspec(proj).get("name") or "").strip()
    lang_ver = _detect_project_dart_language_version(proj, app_name=app_name)

    out_dir.mkdir(parents=True, exist_ok=True)
    reg_source = generate_dart_plugin_registrant_source(
        plugins, dart_language_version=lang_ver
    )
    registrant_path.write_bytes(reg_source.encode("utf-8"))
    log_info(
        f"Emitted F39 dart_plugin_registrant.dart ({len(plugins)} iOS Dart plugin(s)): {registrant_path}"
    )

    if wrap_entrypoint:
        takes_args, is_async_or_future = _detect_dart_main_signature(entry_abs)
        entry_import_uri = _resolve_dart_entry_import_uri(proj, entry_abs)
        wrapper_source = generate_ios_entrypoint_wrapper_source(
            entry_import_uri=entry_import_uri,
            registrant_import_uri=registrant_path.name,
            dart_language_version=lang_ver,
            takes_args=takes_args,
            is_async_or_future=is_async_or_future,
        )
        wrapper_path.write_bytes(wrapper_source.encode("utf-8"))
        return DartPluginRegistrantResult(
            plugins=plugins,
            registrant_path=registrant_path,
            effective_entry_dart=wrapper_path,
            generated=True,
            preserved_existing=False,
            wrapped_entrypoint=True,
        )

    return DartPluginRegistrantResult(
        plugins=plugins,
        registrant_path=registrant_path,
        effective_entry_dart=entry_abs,
        generated=True,
        preserved_existing=False,
        wrapped_entrypoint=False,
    )


# ---------------------------------------------------------------------------
# Dart Kernel (`app.dill`) & Flutter Assets (`font-subset`, `impellerc`)
# ---------------------------------------------------------------------------


def build_frontend_server_command(
    tools: FlutterHostTools,
    *,
    project_dir: Path,
    entry_dart: Path,
    output_dill: Path,
    build_mode: str = "release",
    dart_defines: Sequence[str] = (),
    dart_plugin_registrant: Path | None = None,
    native_assets_yaml: Path | None = None,
) -> list[str]:
    """Construct the host `frontend_server.dart.snapshot` compilation command."""
    mode = (build_mode or "release").strip().lower()
    if tools.frontend_server_is_aot and tools.dartaotruntime_bin is not None:
        cmd = [str(tools.dartaotruntime_bin), str(tools.frontend_server_snapshot)]
    else:
        cmd = [str(tools.dart_bin), str(tools.frontend_server_snapshot)]

    cmd.extend(
        [
            "--sdk-root",
            str(tools.patched_sdk_dir) + os.sep,
            "--target=flutter",
            "--no-print-incremental-dependencies",
            "-DFLUTTER_WEB=false",
        ]
    )
    if mode == "release":
        cmd.extend(["-Ddart.vm.product=true", "--aot", "--tfa"])
    elif mode == "profile":
        cmd.extend(["-Ddart.vm.profile=true", "--aot", "--tfa"])
    else:
        cmd.append("--no-aot")

    for define in dart_defines:
        clean = define.strip()
        if clean:
            cmd.append(f"-D{clean}" if not clean.startswith("-D") else clean)

    pkg_config = _find_dart_package_config(project_dir)
    if pkg_config is not None and pkg_config.is_file():
        cmd.extend(["--packages", str(pkg_config)])

    if dart_plugin_registrant is not None and dart_plugin_registrant.is_file():
        reg_uri = dart_plugin_registrant.resolve().as_uri()
        cmd.extend(
            [
                "--source",
                reg_uri,
                "--source",
                "package:flutter/src/dart_plugin_registrant.dart",
                f"-Dflutter.dart_plugin_registrant={reg_uri}",
            ]
        )

    if native_assets_yaml is not None and native_assets_yaml.is_file():
        cmd.extend(["--native-assets", native_assets_yaml.resolve().as_uri()])

    cmd.extend(["--output-dill", str(output_dill), str(entry_dart)])
    return cmd


def compile_kernel_dill(
    tools: FlutterHostTools,
    *,
    project_dir: Path,
    entry_dart: Path,
    output_dill: Path,
    build_mode: str = "release",
    dart_defines: Sequence[str] = (),
    dart_plugin_registrant: Path | None = None,
    auto_dart_plugin_registrant: bool = True,
    registrant_output_dir: Path | None = None,
    native_assets_yaml: Path | None = None,
) -> Path:
    """Compile Dart sources into `app.dill` using host Flutter `frontend_server`."""
    output_dill.parent.mkdir(parents=True, exist_ok=True)
    effective_entry = entry_dart
    effective_registrant = dart_plugin_registrant
    if auto_dart_plugin_registrant and effective_registrant is None:
        reg_res = prepare_dart_plugin_registrant(
            project_dir=project_dir,
            entry_dart=entry_dart,
            output_dir=registrant_output_dir,
            wrap_entrypoint=True,
        )
        effective_entry = reg_res.effective_entry_dart
        effective_registrant = reg_res.registrant_path

    cmd = build_frontend_server_command(
        tools,
        project_dir=project_dir,
        entry_dart=effective_entry,
        output_dill=output_dill,
        build_mode=build_mode,
        dart_defines=dart_defines,
        dart_plugin_registrant=effective_registrant,
        native_assets_yaml=native_assets_yaml,
    )
    log_info(f"Compiling Dart kernel ({build_mode}): {effective_entry.name} -> {output_dill.name}")
    run_cmd(cmd, cwd=project_dir)
    if not output_dill.is_file():
        raise FlutterIosBuildError(f"frontend_server did not emit output dill: {output_dill}")
    return output_dill


def _parse_pubspec(project_dir: Path) -> dict[str, Any]:
    pubspec_path = project_dir / "pubspec.yaml"
    if not pubspec_path.is_file():
        return {}
    raw = pubspec_path.read_text(encoding="utf-8", errors="replace")
    try:
        import yaml

        loaded = yaml.safe_load(raw)
        if isinstance(loaded, dict):
            return loaded
    except Exception:
        pass
    # Minimal stdlib fallback when PyYAML is unavailable
    meta: dict[str, Any] = {}
    name_m = re.search(r"(?m)^name:\s*([A-Za-z0-9_.\-]+)\s*$", raw)
    if name_m:
        meta["name"] = name_m.group(1)
    ver_m = re.search(r"(?m)^version:\s*([^\s#]+)", raw)
    if ver_m:
        meta["version"] = ver_m.group(1)
    return meta


# ---------------------------------------------------------------------------
# F40: Pure-Python Flutter `StandardMessageCodec` & `AssetManifest.bin`
# ---------------------------------------------------------------------------

_SMC_NULL = 0
_SMC_TRUE = 1
_SMC_FALSE = 2
_SMC_INT32 = 3
_SMC_INT64 = 4
_SMC_FLOAT64 = 6
_SMC_STRING = 7
_SMC_LIST = 12
_SMC_MAP = 13


def _smc_write_size(buf: bytearray, size: int) -> None:
    if size < 0 or size > 0xFFFFFFFF:
        raise ValueError(f"StandardMessageCodec size out of range: {size}")
    if size < 254:
        buf.append(size)
    elif size <= 0xFFFF:
        buf.extend(struct.pack("<BH", 254, size))
    else:
        buf.extend(struct.pack("<BI", 255, size))


def _smc_write_value(buf: bytearray, value: Any) -> None:
    if value is None:
        buf.append(_SMC_NULL)
    elif isinstance(value, bool):
        buf.append(_SMC_TRUE if value else _SMC_FALSE)
    elif isinstance(value, int):
        if -0x80000000 <= value <= 0x7FFFFFFF:
            buf.append(_SMC_INT32)
            buf.extend(struct.pack("<i", value))
        else:
            buf.append(_SMC_INT64)
            buf.extend(struct.pack("<q", value))
    elif isinstance(value, float):
        buf.append(_SMC_FLOAT64)
        rem = len(buf) % 8
        if rem:
            buf.extend(b"\x00" * (8 - rem))
        buf.extend(struct.pack("<d", value))
    elif isinstance(value, str):
        raw = value.encode("utf-8")
        buf.append(_SMC_STRING)
        _smc_write_size(buf, len(raw))
        buf.extend(raw)
    elif isinstance(value, (list, tuple)):
        buf.append(_SMC_LIST)
        _smc_write_size(buf, len(value))
        for item in value:
            _smc_write_value(buf, item)
    elif isinstance(value, Mapping):
        buf.append(_SMC_MAP)
        _smc_write_size(buf, len(value))
        for k, v in value.items():
            _smc_write_value(buf, k)
            _smc_write_value(buf, v)
    else:
        raise TypeError(f"Unsupported value type for StandardMessageCodec: {type(value).__name__}")


def encode_standard_message_codec(value: Any) -> bytes:
    """Encode a Python object into Flutter's little-endian `StandardMessageCodec` binary format."""
    buf = bytearray()
    _smc_write_value(buf, value)
    return bytes(buf)


def decode_standard_message_codec(data: bytes | bytearray | memoryview) -> Any:
    """Decode a Flutter little-endian `StandardMessageCodec` buffer back into Python values."""
    mv = memoryview(data)
    pos = 0

    def _read_u8() -> int:
        nonlocal pos
        if pos >= len(mv):
            raise ValueError("Truncated StandardMessageCodec stream")
        b = mv[pos]
        pos += 1
        return int(b)

    def _read_size() -> int:
        nonlocal pos
        first = _read_u8()
        if first < 254:
            return first
        if first == 254:
            val = struct.unpack_from("<H", mv, pos)[0]
            pos += 2
            return int(val)
        val = struct.unpack_from("<I", mv, pos)[0]
        pos += 4
        return int(val)

    def _read_value() -> Any:
        nonlocal pos
        tag = _read_u8()
        if tag == _SMC_NULL:
            return None
        if tag == _SMC_TRUE:
            return True
        if tag == _SMC_FALSE:
            return False
        if tag == _SMC_INT32:
            val = struct.unpack_from("<i", mv, pos)[0]
            pos += 4
            return int(val)
        if tag == _SMC_INT64:
            val = struct.unpack_from("<q", mv, pos)[0]
            pos += 8
            return int(val)
        if tag == _SMC_FLOAT64:
            rem = pos % 8
            if rem:
                pos += 8 - rem
            val = struct.unpack_from("<d", mv, pos)[0]
            pos += 8
            return float(val)
        if tag == _SMC_STRING:
            length = _read_size()
            raw = bytes(mv[pos : pos + length])
            pos += length
            return raw.decode("utf-8")
        if tag == _SMC_LIST:
            count = _read_size()
            return [_read_value() for _ in range(count)]
        if tag == _SMC_MAP:
            count = _read_size()
            out: dict[Any, Any] = {}
            for _ in range(count):
                k = _read_value()
                v = _read_value()
                out[k] = v
            return out
        raise ValueError(f"Unsupported StandardMessageCodec type tag: {tag}")

    return _read_value()


def build_asset_manifest_bin(asset_manifest: Mapping[str, Sequence[str]]) -> bytes:
    """Serialize an asset manifest dict into Flutter 3.24+ `AssetManifest.bin` binary format."""
    structured: dict[str, list[dict[str, Any]]] = {}
    for key in sorted(asset_manifest.keys()):
        variants = list(dict.fromkeys(asset_manifest[key]))
        structured[key] = [{"asset": variant} for variant in variants]
    return encode_standard_message_codec(structured)


def _stage_font_file(
    src_font: Path,
    dst_font: Path,
    *,
    asset_key: str,
    tools: FlutterHostTools,
    tree_shake_icons: bool,
    used_codepoints: Sequence[int],
    subset_fonts: list[str],
) -> None:
    dst_font.parent.mkdir(parents=True, exist_ok=True)
    did_subset = False
    if (
        tree_shake_icons
        and tools.font_subset_bin is not None
        and src_font.suffix.lower() in (".ttf", ".otf")
        and used_codepoints
    ):
        cmd = [str(tools.font_subset_bin), str(dst_font), str(src_font)]
        cp_stdin = " ".join(str(cp) for cp in used_codepoints) + "\n"
        proc = subprocess.run(
            cmd,
            input=cp_stdin,
            text=True,
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0 and dst_font.is_file():
            did_subset = True
            subset_fonts.append(asset_key)
    if not did_subset:
        shutil.copy2(src_font, dst_font)


def _register_asset_entry(asset_manifest: dict[str, list[str]], key: str) -> None:
    variants = asset_manifest.setdefault(key, [])
    if key not in variants:
        variants.append(key)


def _bundle_dependency_package_assets_and_fonts(
    project_dir: Path,
    output_assets_dir: Path,
    *,
    app_pubspec: Mapping[str, Any],
    tools: FlutterHostTools,
    tree_shake_icons: bool,
    used_codepoints: Sequence[int],
    asset_manifest: dict[str, list[str]],
    font_manifest: list[dict[str, Any]],
    subset_fonts: list[str],
) -> int:
    """Scan `.dart_tool/package_config.json` (incl. Pub Workspace parents) for package fonts/assets."""
    proj = project_dir.resolve()
    pkg_cfg_path = _find_dart_package_config(proj)
    if pkg_cfg_path is None or not pkg_cfg_path.is_file():
        return 0

    try:
        cfg_data = json.loads(pkg_cfg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        log_warn(f"Failed to read {pkg_cfg_path} while bundling package assets: {exc}")
        return 0

    app_name = str(app_pubspec.get("name") or "").strip()
    raw_deps = app_pubspec.get("dependencies")
    direct_deps = set(raw_deps.keys()) if isinstance(raw_deps, dict) else set()
    locked_pkgs = _parse_pubspec_lock(proj)

    pkg_roots: list[tuple[str, Path]] = []
    seen_pkgs: set[str] = set()
    for item in cfg_data.get("packages") or []:
        if not isinstance(item, dict):
            continue
        pkg_name = str(item.get("name") or "").strip()
        root_uri = str(item.get("rootUri") or "").strip()
        if not pkg_name or not root_uri or pkg_name in seen_pkgs:
            continue
        pkg_root = _resolve_package_config_uri(root_uri, pkg_cfg_path)
        if pkg_root is None or not pkg_root.is_dir() or pkg_root == proj:
            continue
        if app_name and pkg_name == app_name:
            continue
        lock_meta = locked_pkgs.get(pkg_name)
        if (
            isinstance(lock_meta, dict)
            and str(lock_meta.get("dependency") or "").strip().lower() == "direct dev"
            and pkg_name not in direct_deps
        ):
            continue
        seen_pkgs.add(pkg_name)
        pkg_roots.append((pkg_name, pkg_root))

    staged_pkg_items = 0
    existing_families = {str(item.get("family") or "") for item in font_manifest}

    for pkg_name, pkg_root in sorted(pkg_roots, key=lambda pair: pair[0]):
        pkg_pub = _parse_pubspec(pkg_root)
        pkg_flutter = pkg_pub.get("flutter") if isinstance(pkg_pub.get("flutter"), dict) else {}
        if not pkg_flutter:
            continue

        pkg_prefix = f"packages/{pkg_name}/"

        # Package flutter.assets -> packages/<pkg>/<asset>
        for entry in pkg_flutter.get("assets") or []:
            rel_raw = str(entry.get("path") if isinstance(entry, dict) else entry).strip().lstrip("/")
            if not rel_raw:
                continue
            rel_norm = rel_raw[len(pkg_prefix) :] if rel_raw.startswith(pkg_prefix) else rel_raw
            src = (pkg_root / rel_norm).resolve()
            src_base = pkg_root
            if not src.exists():
                lib_alt = (pkg_root / "lib" / rel_norm).resolve()
                if lib_alt.exists():
                    src = lib_alt
                    src_base = pkg_root / "lib"
                else:
                    continue
            if src.is_dir():
                for fp in sorted(src.rglob("*")):
                    if not fp.is_file():
                        continue
                    rel_posix = fp.relative_to(src_base).as_posix()
                    if rel_posix.startswith("lib/"):
                        rel_posix = rel_posix[4:]
                    bundle_rel = (
                        rel_posix if rel_posix.startswith(pkg_prefix) else f"{pkg_prefix}{rel_posix}"
                    )
                    dst = output_assets_dir / bundle_rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(fp, dst)
                    _register_asset_entry(asset_manifest, bundle_rel)
                    staged_pkg_items += 1
            elif src.is_file():
                rel_posix = src.relative_to(src_base).as_posix()
                if rel_posix.startswith("lib/"):
                    rel_posix = rel_posix[4:]
                bundle_rel = (
                    rel_posix if rel_posix.startswith(pkg_prefix) else f"{pkg_prefix}{rel_posix}"
                )
                dst = output_assets_dir / bundle_rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                _register_asset_entry(asset_manifest, bundle_rel)
                staged_pkg_items += 1

        # Package flutter.fonts -> family: packages/<pkg>/<family>, asset: packages/<pkg>/<asset>
        for fam_entry in pkg_flutter.get("fonts") or []:
            if not isinstance(fam_entry, dict):
                continue
            raw_family = str(fam_entry.get("family") or "").strip()
            if not raw_family:
                continue
            pkg_family = raw_family if raw_family.startswith(pkg_prefix) else f"{pkg_prefix}{raw_family}"
            fam_fonts: list[dict[str, Any]] = []
            for font_item in fam_entry.get("fonts") or []:
                if not isinstance(font_item, dict):
                    continue
                asset_raw = str(font_item.get("asset") or "").strip().lstrip("/")
                if not asset_raw:
                    continue
                asset_norm = asset_raw[len(pkg_prefix) :] if asset_raw.startswith(pkg_prefix) else asset_raw
                src_font = (pkg_root / asset_norm).resolve()
                if not src_font.is_file():
                    lib_alt = (pkg_root / "lib" / asset_norm).resolve()
                    if lib_alt.is_file():
                        src_font = lib_alt
                    else:
                        continue
                bundle_sub = asset_norm[4:] if asset_norm.startswith("lib/") else asset_norm
                bundle_rel = (
                    bundle_sub if bundle_sub.startswith(pkg_prefix) else f"{pkg_prefix}{bundle_sub}"
                )
                _stage_font_file(
                    src_font,
                    output_assets_dir / bundle_rel,
                    asset_key=bundle_rel,
                    tools=tools,
                    tree_shake_icons=tree_shake_icons,
                    used_codepoints=used_codepoints,
                    subset_fonts=subset_fonts,
                )
                font_meta: dict[str, Any] = {"asset": bundle_rel}
                for k in ("weight", "style"):
                    if k in font_item:
                        font_meta[k] = font_item[k]
                fam_fonts.append(font_meta)
                _register_asset_entry(asset_manifest, bundle_rel)
                staged_pkg_items += 1
            if fam_fonts and pkg_family not in existing_families:
                font_manifest.append({"family": pkg_family, "fonts": fam_fonts})
                existing_families.add(pkg_family)

    return staged_pkg_items


def build_flutter_assets(
    project_dir: Path,
    output_assets_dir: Path,
    *,
    tools: FlutterHostTools,
    tree_shake_icons: bool = True,
    used_codepoints: Sequence[int] = (),
    native_assets_manifest: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble `flutter_assets` with Material/package fonts, AssetManifest.json/.bin, and `impellerc`."""
    output_assets_dir.mkdir(parents=True, exist_ok=True)
    pubspec = _parse_pubspec(project_dir)
    flutter_cfg = pubspec.get("flutter") if isinstance(pubspec.get("flutter"), dict) else {}

    asset_manifest: dict[str, list[str]] = {}
    font_manifest: list[dict[str, Any]] = []
    compiled_shaders: list[str] = []
    subset_fonts: list[str] = []
    material_icons_bundled = False

    # 1. Stage declared app assets
    raw_assets = flutter_cfg.get("assets") or []
    for entry in raw_assets:
        rel_str = str(entry.get("path") if isinstance(entry, dict) else entry).strip()
        if not rel_str:
            continue
        src = (project_dir / rel_str).resolve()
        if src.is_dir():
            for fp in sorted(src.rglob("*")):
                if fp.is_file():
                    rel = fp.relative_to(project_dir).as_posix()
                    dst = output_assets_dir / rel
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(fp, dst)
                    _register_asset_entry(asset_manifest, rel)
        elif src.is_file():
            rel = src.relative_to(project_dir).as_posix()
            dst = output_assets_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            _register_asset_entry(asset_manifest, rel)

    # 2. Stage declared app fonts (+ optional font-subset icon tree-shaking)
    raw_fonts = flutter_cfg.get("fonts") or []
    for fam_entry in raw_fonts:
        if not isinstance(fam_entry, dict):
            continue
        family = str(fam_entry.get("family") or "").strip()
        if not family:
            continue
        fam_fonts: list[dict[str, Any]] = []
        for font_item in fam_entry.get("fonts") or []:
            if not isinstance(font_item, dict):
                continue
            asset_rel = str(font_item.get("asset") or "").strip()
            if not asset_rel:
                continue
            src_font = (project_dir / asset_rel).resolve()
            if not src_font.is_file():
                continue
            _stage_font_file(
                src_font,
                output_assets_dir / asset_rel,
                asset_key=asset_rel,
                tools=tools,
                tree_shake_icons=tree_shake_icons,
                used_codepoints=used_codepoints,
                subset_fonts=subset_fonts,
            )
            font_meta: dict[str, Any] = {"asset": asset_rel}
            for k in ("weight", "style"):
                if k in font_item:
                    font_meta[k] = font_item[k]
            fam_fonts.append(font_meta)
            _register_asset_entry(asset_manifest, asset_rel)
        if fam_fonts:
            font_manifest.append({"family": family, "fonts": fam_fonts})

    # 2b. F40: Auto-bundle MaterialIcons-Regular.otf when `flutter.uses-material-design: true`
    uses_material = bool(flutter_cfg.get("uses-material-design"))
    if not uses_material and not flutter_cfg:
        pubspec_path = project_dir / "pubspec.yaml"
        if pubspec_path.is_file():
            raw_pub = pubspec_path.read_text(encoding="utf-8", errors="replace")
            uses_material = bool(re.search(r"(?m)^\s+uses-material-design:\s*true\b", raw_pub))
    if uses_material:
        mat_src = (
            tools.flutter_sdk
            / "bin"
            / "cache"
            / "artifacts"
            / "material_fonts"
            / "MaterialIcons-Regular.otf"
        )
        mat_rel = "fonts/MaterialIcons-Regular.otf"
        if mat_src.is_file():
            _stage_font_file(
                mat_src,
                output_assets_dir / mat_rel,
                asset_key=mat_rel,
                tools=tools,
                tree_shake_icons=tree_shake_icons,
                used_codepoints=used_codepoints,
                subset_fonts=subset_fonts,
            )
            if not any(f.get("family") == "MaterialIcons" for f in font_manifest):
                font_manifest.append(
                    {"family": "MaterialIcons", "fonts": [{"asset": mat_rel}]}
                )
            _register_asset_entry(asset_manifest, mat_rel)
            material_icons_bundled = True
        else:
            log_warn(
                f"uses-material-design is true but MaterialIcons-Regular.otf not found at {mat_src}"
            )

    # 2c. F40: Auto-bundle dependency package `flutter.fonts` & `flutter.assets` (`packages/<pkg>/...`)
    package_assets_bundled = _bundle_dependency_package_assets_and_fonts(
        project_dir,
        output_assets_dir,
        app_pubspec=pubspec,
        tools=tools,
        tree_shake_icons=tree_shake_icons,
        used_codepoints=used_codepoints,
        asset_manifest=asset_manifest,
        font_manifest=font_manifest,
        subset_fonts=subset_fonts,
    )

    # 3. Compile Impeller Metal shaders with impellerc when declared
    raw_shaders = flutter_cfg.get("shaders") or []
    shader_lib_dir = tools.flutter_sdk / "packages" / "flutter_tools" / "lib" / "src" / "build_system" / "targets"
    with tempfile.TemporaryDirectory(prefix="flutter-impellerc-") as tmp_dir:
        for shader_entry in raw_shaders:
            rel_shader = str(shader_entry).strip()
            if not rel_shader:
                continue
            src_shader = (project_dir / rel_shader).resolve()
            if not src_shader.is_file():
                continue
            dst_shader = output_assets_dir / rel_shader
            dst_shader.parent.mkdir(parents=True, exist_ok=True)
            if tools.impellerc_bin is not None:
                spirv_tmp = Path(tmp_dir) / f"{src_shader.stem}.spirv"
                cmd = [
                    str(tools.impellerc_bin),
                    "--iplr",
                    "--metal-ios",
                    f"--sl={dst_shader}",
                    f"--spirv={spirv_tmp}",
                    f"--input={src_shader}",
                    "--input-type=frag",
                    f"--include={src_shader.parent}",
                ]
                if shader_lib_dir.is_dir():
                    cmd.append(f"--include={shader_lib_dir}")
                proc = run_cmd(cmd, check=False, capture_output=True)
                if proc.returncode == 0 and dst_shader.is_file():
                    compiled_shaders.append(rel_shader)
                else:
                    log_warn(
                        f"impellerc failed for {rel_shader} (rc={proc.returncode}); copying raw shader source."
                    )
                    shutil.copy2(src_shader, dst_shader)
            else:
                shutil.copy2(src_shader, dst_shader)
            _register_asset_entry(asset_manifest, rel_shader)

    native_manifest_written = False
    if native_assets_manifest and native_assets_manifest.get("native-assets"):
        na_json_path = output_assets_dir / "NativeAssetsManifest.json"
        na_json_path.write_bytes(
            (json.dumps(dict(native_assets_manifest), indent=2, sort_keys=True) + "\n").encode("utf-8")
        )
        _register_asset_entry(asset_manifest, "NativeAssetsManifest.json")
        native_manifest_written = True

    (output_assets_dir / "AssetManifest.json").write_bytes(
        (json.dumps(asset_manifest, sort_keys=True) + "\n").encode("utf-8")
    )
    asset_manifest_bin_path = output_assets_dir / "AssetManifest.bin"
    asset_manifest_bin_path.write_bytes(build_asset_manifest_bin(asset_manifest))
    (output_assets_dir / "FontManifest.json").write_bytes(
        (json.dumps(font_manifest, sort_keys=True) + "\n").encode("utf-8")
    )
    return {
        "assets_dir": str(output_assets_dir),
        "asset_count": len(asset_manifest),
        "font_families": len(font_manifest),
        "subset_fonts": subset_fonts,
        "compiled_shaders": compiled_shaders,
        "material_icons_bundled": material_icons_bundled,
        "package_assets_bundled": package_assets_bundled,
        "asset_manifest_bin": str(asset_manifest_bin_path),
        "native_assets_manifest_written": native_manifest_written,
    }


# ---------------------------------------------------------------------------
# Release/Profile AOT `gen_snapshot` Resolution & Dual-SHA256 Companion Fetch
# ---------------------------------------------------------------------------


def verify_dual_sha256(
    *,
    primary_path: Path,
    primary_expected_sha256: str,
    secondary_path: Path,
    secondary_expected_sha256: str,
) -> tuple[str, str]:
    """Perform dual-SHA256 verification across both manifest/archive and extracted binary."""
    h1 = verify_sha256(primary_path, primary_expected_sha256)
    h2 = verify_sha256(secondary_path, secondary_expected_sha256)
    return h1, h2


def _parse_sha256sums_text(text: str) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2 and len(parts[0]) == 64:
            fname = parts[1].lstrip("*")
            mapping[fname] = parts[0].lower()
    return mapping


def _host_gen_snapshot_asset_name(build_mode: str = "release") -> str:
    host = detect_host_environment()
    mode = (build_mode or "release").strip().lower()
    if host.is_windows:
        if mode == "profile":
            return f"gen_snapshot-profile-windows-{host.arch}.exe"
        return f"gen_snapshot-windows-{host.arch}.exe"
    if mode == "profile":
        return f"gen_snapshot-profile-linux-{host.arch}"
    return f"gen_snapshot-linux-{host.arch}"


def _host_gen_snapshot_asset_candidates(build_mode: str = "release") -> tuple[str, ...]:
    host = detect_host_environment()
    mode = (build_mode or "release").strip().lower()
    if host.is_windows:
        if mode == "profile":
            return (
                f"gen_snapshot-profile-windows-{host.arch}.exe",
                f"gen_snapshot-windows-{host.arch}.exe",
            )
        return (
            f"gen_snapshot-windows-{host.arch}.exe",
            f"gen_snapshot-release-windows-{host.arch}.exe",
        )
    if mode == "profile":
        return (
            f"gen_snapshot-profile-linux-{host.arch}",
            f"gen_snapshot-linux-{host.arch}",
        )
    return (
        f"gen_snapshot-linux-{host.arch}",
        f"gen_snapshot-release-linux-{host.arch}",
    )


def extract_macho_host_slice(
    binary_path: Path,
    target_cputype: int,
    out_dir: Path,
) -> Path | None:
    """Extract a thin 64-bit Mach-O slice matching `target_cputype` from a fat Universal2 Mach-O (F52).

    Returns `binary_path` unchanged if it is already a matching thin 64-bit Mach-O or a non-Mach-O
    test stub, `out_dir/<name>.<arch>` if thinned from a `0xcafebabe`/`0xcafebabf` fat binary, or
    `None` if the binary is a Mach-O that lacks `target_cputype`.
    """
    if not binary_path.is_file():
        return None
    try:
        raw = binary_path.read_bytes()
    except OSError:
        return None
    if len(raw) < 16:
        return binary_path

    magic = raw[:4]
    # Thin 64-bit little-endian Mach-O (MH_MAGIC_64 = 0xfeedfacf -> bytes cf fa ed fe)
    if magic == b"\xcf\xfa\xed\xfe":
        cputype = struct.unpack_from("<I", raw, 4)[0]
        return binary_path if cputype == target_cputype else None

    arch_tag = "arm64" if target_cputype == _CPU_TYPE_ARM64 else "x86_64"
    # Fat 32-bit big-endian header (FAT_MAGIC = 0xcafebabe)
    if magic == b"\xca\xfe\xba\xbe":
        nfat = struct.unpack_from(">I", raw, 4)[0]
        pos = 8
        for _ in range(min(nfat, 16)):
            if pos + 20 > len(raw):
                break
            cputype, _sub, offset, size, _align = struct.unpack_from(">IIIII", raw, pos)
            pos += 20
            if cputype == target_cputype and 0 < size and offset + size <= len(raw):
                out_dir.mkdir(parents=True, exist_ok=True)
                thinned = out_dir / f"{binary_path.name}.{arch_tag}"
                thinned.write_bytes(raw[offset : offset + size])
                ensure_executable([thinned])
                return thinned
        return None

    # Fat 64-bit big-endian header (FAT_MAGIC_64 = 0xcafebabf)
    if magic == b"\xca\xfe\xba\xbf":
        nfat = struct.unpack_from(">I", raw, 4)[0]
        pos = 8
        for _ in range(min(nfat, 16)):
            if pos + 32 > len(raw):
                break
            cputype, _sub, offset, size, _align, _res = struct.unpack_from(">IIQQII", raw, pos)
            pos += 32
            if cputype == target_cputype and 0 < size and offset + size <= len(raw):
                out_dir.mkdir(parents=True, exist_ok=True)
                thinned = out_dir / f"{binary_path.name}.{arch_tag}"
                thinned.write_bytes(raw[offset : offset + size])
                ensure_executable([thinned])
                return thinned
        return None

    # Non-Mach-O file (e.g. unit-test stub script/bytes)
    return binary_path


def _locate_cached_darwin_gen_snapshot(flutter_engine_cache_dir: Path | None) -> Path | None:
    if flutter_engine_cache_dir is None or not flutter_engine_cache_dir.is_dir():
        return None
    for cand_name in (
        "gen_snapshot_arm64",
        "arm64/gen_snapshot_arm64",
        "gen_snapshot",
        "gen_snapshot_x64",
    ):
        cand = flutter_engine_cache_dir / cand_name
        if cand.is_file():
            return cand
    return None


def resolve_ios_gen_snapshot(
    engine_version: str,
    *,
    explicit_path: str = "",
    gen_snapshot_url: str = "",
    gen_snapshot_sha256: str = "",
    companion_repo: str | None = None,
    tool_cache_dir: str | Path | None = None,
    flutter_engine_cache_dir: Path | None = None,
    ikernel_path: str = "",
    build_mode: str = "release",
    auto_build_gen_snapshot: str | bool = "auto",
    flutter_sdk: Path | None = None,
) -> GenSnapshotRunner:
    """Resolve host-runnable iOS ARM64 Dart AOT `gen_snapshot` out-of-the-box (F52).

    Priority chain:
      1. Explicit `--ios-gen-snapshot` / `FLUTTER_IOS_GEN_SNAPSHOT` (or native macOS Darwin
         `gen_snapshot_arm64` from `ios-release/artifacts.zip`).
      2. Dual-SHA256 verified prebuilt Linux/Windows `gen_snapshot` from `gen_snapshot_url`
         or companion repo (`DEFAULT_GEN_SNAPSHOT_REPO` + `FALLBACK_GEN_SNAPSHOT_REPOS`;
         pass `companion_repo=""` or `"none"` to skip HTTP).
      3. ARM64 Linux `ikernel` (auto-staged via `setup_tools.install_ikernel_arm64` when
         available) executing official Darwin `gen_snapshot_arm64` with automatic Universal2
         fat Mach-O slice thinning.
      4. On-demand Dart SDK `runtime/bin:gen_snapshot` (`DART_TARGET_OS_MACOS_IOS`, `SIMARM64`)
         source build when `auto_build_gen_snapshot` is enabled.
    """
    eng = engine_version.strip().lower()
    mode = (build_mode or "release").strip().lower()
    tc = _resolve_tool_cache_dir(tool_cache_dir)

    # Tier 1: Explicit host gen_snapshot binary
    cand_explicit = explicit_path.strip() or os.environ.get("FLUTTER_IOS_GEN_SNAPSHOT", "").strip()
    if cand_explicit:
        p = Path(os.path.expanduser(cand_explicit)).resolve()
        if not p.is_file():
            raise FlutterIosBuildError(f"Explicit --ios-gen-snapshot path not found: {p}")
        ensure_executable([p])
        return GenSnapshotRunner(
            strategy="explicit",
            command_prefix=(str(p),),
            binary_path=p,
            engine_version=eng,
        )

    darwin_snap = _locate_cached_darwin_gen_snapshot(flutter_engine_cache_dir)

    # Tier 1b: Native macOS runner executes official Darwin gen_snapshot_arm64 directly (0 B download)
    if sys.platform == "darwin" and darwin_snap is not None:
        ensure_executable([darwin_snap])
        return GenSnapshotRunner(
            strategy="darwin-native",
            command_prefix=(str(darwin_snap.resolve()),),
            binary_path=darwin_snap.resolve(),
            engine_version=eng,
        )

    # Tier 2: Dual-SHA256 verified remote fetch (default companion repo chain; skipped when repo == "" or "none")
    companion_errors: list[str] = []
    explicit_url = gen_snapshot_url.strip()
    env_repo = os.environ.get("APPLE_CROSS_GEN_SNAPSHOT_REPO", "").strip()
    if companion_repo is None:
        eff_repo_input = env_repo or DEFAULT_GEN_SNAPSHOT_REPO
    else:
        eff_repo_input = companion_repo.strip()

    if eff_repo_input.lower() in ("none", "off", "disabled", "false"):
        repo_candidates: list[str] = []
    elif not eff_repo_input:
        repo_candidates = []
    elif eff_repo_input == DEFAULT_GEN_SNAPSHOT_REPO and not env_repo:
        repo_candidates = list(dict.fromkeys((DEFAULT_GEN_SNAPSHOT_REPO, *FALLBACK_GEN_SNAPSHOT_REPOS)))
    else:
        repo_candidates = [eff_repo_input]

    asset_candidates = _host_gen_snapshot_asset_candidates(mode)
    snap_cache_dir = tc / "flutter-ios-gen-snapshot" / eng

    # Check local tool-cache first
    if explicit_url or repo_candidates:
        for asset_cand in asset_candidates:
            cached_bin = snap_cache_dir / asset_cand
            cached_sha_file = snap_cache_dir / f"{asset_cand}.sha256"
            if cached_bin.is_file() and cached_sha_file.is_file():
                saved_sha = cached_sha_file.read_text(encoding="utf-8").strip().lower()
                if len(saved_sha) == 64:
                    if gen_snapshot_sha256.strip() and not hmac.compare_digest(
                        saved_sha, gen_snapshot_sha256.strip().lower()
                    ):
                        log_warn("Cached gen_snapshot SHA-256 differs from pinned digest; re-fetching.")
                    else:
                        verify_sha256(cached_bin, saved_sha)
                        ensure_executable([cached_bin])
                        return GenSnapshotRunner(
                            strategy="companion-dual-sha256",
                            command_prefix=(str(cached_bin),),
                            binary_path=cached_bin,
                            engine_version=eng,
                        )

    if explicit_url:
        asset_name = asset_candidates[0]
        cached_bin = snap_cache_dir / asset_name
        cached_sha_file = snap_cache_dir / f"{asset_name}.sha256"
        try:
            validate_https_url(explicit_url, "gen-snapshot-url")
            pinned_sha = gen_snapshot_sha256.strip().lower()
            if not pinned_sha:
                raise FlutterIosBuildError(
                    "Dual-SHA256 verification for --gen-snapshot-url requires --gen-snapshot-sha256."
                )
            snap_cache_dir.mkdir(parents=True, exist_ok=True)
            download_file(explicit_url, cached_bin, expected_sha256=pinned_sha)
            actual_sha = hashlib.sha256(cached_bin.read_bytes()).hexdigest().lower()
            if not hmac.compare_digest(actual_sha, pinned_sha):
                cached_bin.unlink(missing_ok=True)
                raise FlutterIosBuildError(f"Secondary SHA-256 check failed for {cached_bin}")
            cached_sha_file.write_text(actual_sha + "\n", encoding="utf-8")
            ensure_executable([cached_bin])
            return GenSnapshotRunner(
                strategy="companion-dual-sha256",
                command_prefix=(str(cached_bin),),
                binary_path=cached_bin,
                engine_version=eng,
            )
        except FlutterIosBuildError:
            if gen_snapshot_sha256.strip():
                raise
        except Exception as exc:
            companion_errors.append(str(exc))
    else:
        for repo_slug in repo_candidates:
            sums_url = f"https://github.com/{repo_slug}/releases/download/engine-{eng}/SHA256SUMS.txt"
            try:
                validate_https_url(sums_url, "gen-snapshot-sums-url")
                with http_request_with_retry(sums_url, timeout=20.0, max_retries=2) as resp:
                    sums_text = resp.read().decode("utf-8", errors="replace")
                sums_map = _parse_sha256sums_text(sums_text)
                chosen_asset = next((a for a in asset_candidates if a in sums_map), "")
                if not chosen_asset:
                    raise FlutterIosBuildError(
                        f"None of {asset_candidates!r} found in {sums_url}"
                    )
                manifest_sha = sums_map[chosen_asset]
                pinned_sha = gen_snapshot_sha256.strip().lower()
                if pinned_sha and not hmac.compare_digest(pinned_sha, manifest_sha):
                    raise FlutterIosBuildError(
                        f"Dual-SHA256 conflict for {chosen_asset}: pinned {pinned_sha} != manifest {manifest_sha}"
                    )
                effective_sha = pinned_sha or manifest_sha
                asset_url = f"https://github.com/{repo_slug}/releases/download/engine-{eng}/{chosen_asset}"
                validate_https_url(asset_url, "gen-snapshot-url")
                snap_cache_dir.mkdir(parents=True, exist_ok=True)
                cached_bin = snap_cache_dir / chosen_asset
                cached_sha_file = snap_cache_dir / f"{chosen_asset}.sha256"
                download_file(asset_url, cached_bin, expected_sha256=effective_sha)
                actual_sha = hashlib.sha256(cached_bin.read_bytes()).hexdigest().lower()
                if not hmac.compare_digest(actual_sha, effective_sha):
                    cached_bin.unlink(missing_ok=True)
                    raise FlutterIosBuildError(f"Secondary SHA-256 check failed for {cached_bin}")
                cached_sha_file.write_text(actual_sha + "\n", encoding="utf-8")
                ensure_executable([cached_bin])
                return GenSnapshotRunner(
                    strategy="companion-dual-sha256",
                    command_prefix=(str(cached_bin),),
                    binary_path=cached_bin,
                    engine_version=eng,
                )
            except FlutterIosBuildError as exc:
                if "Dual-SHA256 conflict" in str(exc):
                    raise
                companion_errors.append(f"{repo_slug}: {exc}")
            except Exception as exc:
                companion_errors.append(f"{repo_slug}: {exc}")

    if companion_errors:
        log_warn(
            f"Remote gen_snapshot fetch unavailable ({'; '.join(companion_errors)}); checking local Mach-O runner / source builder."
        )

    # Tier 3a: ARM64 Linux ikernel executing official Apple Darwin gen_snapshot_arm64 (with fat-slice auto-thinning)
    host_arch = get_host_arch()
    ikernel_bin = (
        ikernel_path.strip()
        or os.environ.get("IKERNEL_PATH", "").strip()
        or shutil.which("ikernel")
        or ""
    )
    if not ikernel_bin and host_arch == "aarch64" and darwin_snap is not None:
        try:
            from src.setup_tools import install_ikernel_arm64

            staged_ik = install_ikernel_arm64(tool_cache_dir=tc, write_github_files=False)
            if staged_ik is not None and staged_ik.is_file():
                ikernel_bin = str(staged_ik)
        except Exception:
            pass

    if ikernel_bin and Path(ikernel_bin).is_file() and darwin_snap is not None and host_arch == "aarch64":
        thinned_arm = extract_macho_host_slice(
            darwin_snap, _CPU_TYPE_ARM64, snap_cache_dir / "thinned-darwin"
        )
        if thinned_arm is not None and thinned_arm.is_file():
            ensure_executable([Path(ikernel_bin), thinned_arm])
            return GenSnapshotRunner(
                strategy="ikernel",
                command_prefix=(str(Path(ikernel_bin).resolve()), str(thinned_arm.resolve())),
                binary_path=thinned_arm.resolve(),
                engine_version=eng,
            )

    # Tier 4: Optional on-demand Linux Dart SDK gen_snapshot source build
    auto_mode = (
        "true"
        if auto_build_gen_snapshot is True
        else ("false" if auto_build_gen_snapshot is False else str(auto_build_gen_snapshot or "auto").strip().lower())
    )
    env_auto = os.environ.get("APPLE_CROSS_AUTO_BUILD_GEN_SNAPSHOT", "").strip().lower()
    should_build_src = auto_mode in ("1", "true", "yes", "always") or (
        auto_mode == "auto" and env_auto in ("1", "true", "yes")
    )
    if should_build_src:
        try:
            from src.build_ios_gen_snapshot import build_ios_gen_snapshot_from_dart_sdk

            built_map = build_ios_gen_snapshot_from_dart_sdk(
                engine_version=eng,
                modes=(mode,),
                output_dir=snap_cache_dir,
                flutter_sdk=flutter_sdk,
                host_arch=host_arch,
            )
            chosen_built = next(
                (built_map[a] for a in asset_candidates if a in built_map and built_map[a].is_file()),
                None,
            )
            if chosen_built is not None:
                sha_hex = hashlib.sha256(chosen_built.read_bytes()).hexdigest().lower()
                (snap_cache_dir / f"{chosen_built.name}.sha256").write_text(sha_hex + "\n", encoding="utf-8")
                ensure_executable([chosen_built])
                return GenSnapshotRunner(
                    strategy="source-dart-sdk",
                    command_prefix=(str(chosen_built.resolve()),),
                    binary_path=chosen_built.resolve(),
                    engine_version=eng,
                )
        except Exception as exc:
            companion_errors.append(f"source-build: {exc}")

    tier2_hint = f" (remote fetch failed: {'; '.join(companion_errors)})" if companion_errors else ""
    raise FlutterIosBuildError(
        f"Unable to resolve iOS ARM64 gen_snapshot for engine {eng}{tier2_hint}. "
        f"Run `.github/workflows/sync-flutter-gen-snapshot.yml` (or `python3 -m src.build_ios_gen_snapshot --engine-version {eng}`), "
        f"set auto-build-gen-snapshot: 'true', pass --ios-gen-snapshot, run on ubuntu-24.04-arm with ikernel, "
        f"or use --build-mode debug (JIT kernel_blob.bin)."
    )


def _write_app_framework_info_plist(
    app_fw_dir: Path,
    *,
    bundle_id: str,
    version: str = "1.0.0",
    min_ios_version: str = "16.0",
) -> Path:
    plist_path = app_fw_dir / "Info.plist"
    payload = {
        "CFBundleDevelopmentRegion": "en",
        "CFBundleExecutable": "App",
        "CFBundleIdentifier": f"{bundle_id}.AppFramework" if bundle_id else "io.flutter.flutter.app",
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": "App",
        "CFBundlePackageType": "FMWK",
        "CFBundleShortVersionString": version,
        "CFBundleSignature": "????",
        "CFBundleSupportedPlatforms": ["iPhoneOS"],
        "CFBundleVersion": version,
        "MinimumOSVersion": min_ios_version,
    }
    plist_path.write_bytes(plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True))
    return plist_path


def _find_ios_clang(cxx: bool = False) -> str:
    names = ("ios-arm64-clang++", "clang++") if cxx else ("ios-arm64-clang", "clang")
    for name in names:
        hit = which_linux_tool(name) or shutil.which(name)
        if hit:
            return hit
    llvm = find_llvm_tool("clang++" if cxx else "clang")
    if llvm:
        return llvm
    raise FlutterIosBuildError(f"Required iOS cross-compiler not found on PATH: {names[0]}")


def _is_wrapped_ios_clang(bin_path: str) -> bool:
    stem = Path(bin_path).stem.lower()
    return stem.startswith("ios-arm64-clang")


def _parse_ios_version_tuple(ver: str) -> tuple[int, int]:
    parts = [p for p in re.split(r"[^0-9]+", (ver or "").strip()) if p]
    if not parts:
        return (16, 0)
    major = int(parts[0])
    minor = int(parts[1]) if len(parts) > 1 else 0
    return (major, minor)


_CACHED_BARE_CLANG_RES_DIRS: dict[str, str] = {}


def _ios_clang_base_flags(clang_bin: str, *, ios_sdk: Path | None, min_ios_version: str) -> list[str]:
    if _is_wrapped_ios_clang(clang_bin):
        if _parse_ios_version_tuple(min_ios_version) > (16, 0):
            return [f"-miphoneos-version-min={min_ios_version}"]
        return []
    flags = ["-target", f"arm64-apple-ios{min_ios_version}"]
    if ios_sdk is not None and ios_sdk.is_dir():
        flags.extend(["-isysroot", str(ios_sdk)])
    if sys.platform != "darwin":
        lld = find_llvm_tool("ld64.lld")
        if lld:
            flags.append("-fuse-ld=lld")
        if ios_sdk is not None and ios_sdk.is_dir() and Path(clang_bin).is_file():
            res_str = _CACHED_BARE_CLANG_RES_DIRS.get(clang_bin)
            if res_str is None:
                try:
                    from src.export_env import _prepare_clang_resource_dir

                    shim_wd = Path(tempfile.gettempdir()) / "apple-cross-bare-clang-res"
                    shim_wd.mkdir(parents=True, exist_ok=True)
                    res_dir = _prepare_clang_resource_dir(
                        shim_wd, None, clang_exe_override=clang_bin
                    )
                    res_str = str(res_dir) if (res_dir and res_dir.is_dir()) else ""
                except Exception:
                    res_str = ""
                _CACHED_BARE_CLANG_RES_DIRS[clang_bin] = res_str
            if res_str:
                flags.extend(["-resource-dir", res_str])
    return flags


def compile_aot_app_framework(
    *,
    dill_path: Path,
    flutter_assets_dir: Path,
    output_dir: Path,
    gen_snapshot: GenSnapshotRunner,
    bundle_id: str,
    version: str = "1.0.0",
    min_ios_version: str = "16.0",
    ios_sdk: Path | None = None,
    extra_gen_snapshot_args: Sequence[str] = (),
) -> Path:
    """Compile `app.dill` -> `snapshot_assembly.S` -> `App.framework/App` (+ 8B stroff align)."""
    output_dir.mkdir(parents=True, exist_ok=True)
    asm_path = output_dir / "snapshot_assembly.S"
    obj_path = output_dir / "snapshot_assembly.o"

    snap_cmd = [
        *gen_snapshot.command_prefix,
        "--deterministic",
        "--snapshot_kind=app-aot-assembly",
        f"--assembly={asm_path}",
        *extra_gen_snapshot_args,
        str(dill_path),
    ]
    log_info(f"Running AOT gen_snapshot ({gen_snapshot.strategy}) -> {asm_path.name}")
    run_cmd(snap_cmd)
    if not asm_path.is_file():
        raise FlutterIosBuildError(f"gen_snapshot failed to emit {asm_path}")

    clang = _find_ios_clang(cxx=False)
    base_flags = _ios_clang_base_flags(clang, ios_sdk=ios_sdk, min_ios_version=min_ios_version)
    run_cmd([clang, *base_flags, "-c", str(asm_path), "-o", str(obj_path)])

    app_fw = output_dir / "App.framework"
    if app_fw.exists():
        shutil.rmtree(app_fw)
    app_fw.mkdir(parents=True, exist_ok=True)
    app_bin = app_fw / "App"

    link_cmd = [
        clang,
        *base_flags,
        "-dynamiclib",
        "-Wl,-install_name,@rpath/App.framework/App",
        "-Wl,-compatibility_version,1.0.0",
        "-Wl,-current_version,1.0.0",
        str(obj_path),
        "-o",
        str(app_bin),
    ]
    run_cmd(link_cmd)
    ensure_executable([app_bin])
    align_macho64_linkedit_stroff_file(app_bin)

    _write_app_framework_info_plist(
        app_fw, bundle_id=bundle_id, version=version, min_ios_version=min_ios_version
    )
    dst_assets = app_fw / "flutter_assets"
    if flutter_assets_dir.is_dir():
        shutil.copytree(flutter_assets_dir, dst_assets, symlinks=False, dirs_exist_ok=True)
    return app_fw


def build_debug_jit_app_framework(
    *,
    dill_path: Path,
    flutter_assets_dir: Path,
    output_dir: Path,
    bundle_id: str,
    version: str = "1.0.0",
    min_ios_version: str = "16.0",
    ios_sdk: Path | None = None,
    vm_snapshot_data: Path | None = None,
    isolate_snapshot_data: Path | None = None,
) -> Path:
    """Build Debug JIT `App.framework` embedding `flutter_assets/kernel_blob.bin`."""
    output_dir.mkdir(parents=True, exist_ok=True)
    app_fw = output_dir / "App.framework"
    if app_fw.exists():
        shutil.rmtree(app_fw)
    app_fw.mkdir(parents=True, exist_ok=True)

    stub_c = output_dir / "flutter_debug_app_fw.c"
    stub_c.write_text(
        '__attribute__((visibility("default"))) const char *const kFlutterAppFrameworkMode = "debug-jit";\n',
        encoding="utf-8",
    )
    app_bin = app_fw / "App"
    clang = _find_ios_clang(cxx=False)
    base_flags = _ios_clang_base_flags(clang, ios_sdk=ios_sdk, min_ios_version=min_ios_version)
    run_cmd(
        [
            clang,
            *base_flags,
            "-dynamiclib",
            "-Wl,-install_name,@rpath/App.framework/App",
            "-Wl,-compatibility_version,1.0.0",
            "-Wl,-current_version,1.0.0",
            str(stub_c),
            "-o",
            str(app_bin),
        ]
    )
    ensure_executable([app_bin])
    align_macho64_linkedit_stroff_file(app_bin)

    _write_app_framework_info_plist(
        app_fw, bundle_id=bundle_id, version=version, min_ios_version=min_ios_version
    )
    dst_assets = app_fw / "flutter_assets"
    dst_assets.mkdir(parents=True, exist_ok=True)
    if flutter_assets_dir.is_dir():
        shutil.copytree(flutter_assets_dir, dst_assets, symlinks=False, dirs_exist_ok=True)
    shutil.copy2(dill_path, dst_assets / "kernel_blob.bin")
    if vm_snapshot_data is not None and vm_snapshot_data.is_file():
        shutil.copy2(vm_snapshot_data, dst_assets / "vm_snapshot_data")
    if isolate_snapshot_data is not None and isolate_snapshot_data.is_file():
        shutil.copy2(isolate_snapshot_data, dst_assets / "isolate_snapshot_data")
    return app_fw


# ---------------------------------------------------------------------------
# Zero-CocoaPods Plugin Discovery (SwiftPM 3.44+, .podspec, Cargokit Rust FFI)
# ---------------------------------------------------------------------------


def _parse_ruby_string_list(podspec_text: str, attr_name: str) -> list[str]:
    values: list[str] = []
    # Array form: s.source_files = ['Classes/**/*', 'Other/*.m']
    arr_pat = re.compile(
        rf"\b[a-z_][a-z0-9_]*\.{re.escape(attr_name)}\s*=\s*\[([^\]]*)\]",
        re.DOTALL,
    )
    for m in arr_pat.finditer(podspec_text):
        for s_m in re.finditer(r"['\"]([^'\"]+)['\"]", m.group(1)):
            values.append(s_m.group(1).strip())
    # Single or comma-separated string form: s.frameworks = 'UIKit', 'AVFoundation'
    line_pat = re.compile(
        rf"(?m)^\s*[a-z_][a-z0-9_]*\.{re.escape(attr_name)}\s*=\s*([^#\n\[][^\n#]*)$"
    )
    for m in line_pat.finditer(podspec_text):
        for s_m in re.finditer(r"['\"]([^'\"]+)['\"]", m.group(1)):
            tok = s_m.group(1).strip()
            if tok not in values:
                values.append(tok)
    return values


def _expand_podspec_globs(base_dir: Path, patterns: Sequence[str]) -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()
    for pat in patterns:
        # Handle brace expansion like *.{h,m,mm,swift}
        expanded_pats: list[str] = [pat]
        brace_m = re.search(r"\{([^}]+)\}", pat)
        if brace_m:
            alts = [a.strip() for a in brace_m.group(1).split(",") if a.strip()]
            prefix = pat[: brace_m.start()]
            suffix = pat[brace_m.end() :]
            expanded_pats = [f"{prefix}{alt}{suffix}" for alt in alts]
        for ep in expanded_pats:
            for cand in sorted(base_dir.glob(ep)):
                if cand.is_file():
                    rp = cand.resolve()
                    if rp not in seen:
                        seen.add(rp)
                        found.append(rp)
    return found


def parse_flutter_swiftpm_plugins(project_dir: Path) -> list[FlutterPluginInfo]:
    """Parse Flutter 3.44+ `FlutterGeneratedPluginSwiftPackage/Package.swift` local dependencies."""
    pkg_swift = (
        project_dir
        / "ios"
        / "Flutter"
        / "ephemeral"
        / "Packages"
        / "FlutterGeneratedPluginSwiftPackage"
        / "Package.swift"
    )
    if not pkg_swift.is_file():
        return []
    text = pkg_swift.read_text(encoding="utf-8", errors="replace")
    plugins: list[FlutterPluginInfo] = []
    # Match .package(name: "foo", path: "/path/to/foo/ios/foo")
    dep_re = re.compile(
        r'\.package\s*\(\s*name\s*:\s*"([^"]+)"\s*,\s*path\s*:\s*"([^"]+)"\s*\)'
    )
    for m in dep_re.finditer(text):
        pkg_name = m.group(1).strip()
        raw_path = m.group(2).strip()
        pkg_dir = (pkg_swift.parent / raw_path).resolve()
        if not pkg_dir.is_dir():
            continue
        inner_pkg = pkg_dir / "Package.swift"
        src_files: list[Path] = []
        hdr_files: list[Path] = []
        inc_dirs: list[Path] = []
        sources_root = pkg_dir / "Sources"
        if sources_root.is_dir():
            for fp in sorted(sources_root.rglob("*")):
                if not fp.is_file():
                    continue
                suf = fp.suffix.lower()
                if suf in (".swift", ".m", ".mm", ".c", ".cc", ".cpp"):
                    src_files.append(fp.resolve())
                elif suf in (".h", ".hpp"):
                    hdr_files.append(fp.resolve())
                    if fp.parent.resolve() not in inc_dirs:
                        inc_dirs.append(fp.parent.resolve())
        plugins.append(
            FlutterPluginInfo(
                name=pkg_name,
                root_dir=pkg_dir,
                kind="swiftpm",
                module_name=pkg_name.replace("-", "_"),
                swift_package_path=inner_pkg if inner_pkg.is_file() else None,
                source_files=src_files,
                public_headers=hdr_files,
                include_dirs=inc_dirs,
            )
        )
    return plugins


def parse_cargokit_crate(plugin_root: Path, podspec_text: str = "") -> tuple[Path | None, str, str]:
    """Detect a Cargokit Rust FFI crate (`rust_lib_*`) inside a Flutter plugin."""
    has_cargokit = (
        "cargokit" in podspec_text.lower()
        or (plugin_root / "cargokit").is_dir()
        or (plugin_root / "rust_builder").is_dir()
        or plugin_root.name.startswith("rust_lib_")
    )
    if not has_cargokit:
        return None, "", ""

    manifest_candidates = [
        plugin_root / "rust" / "Cargo.toml",
        plugin_root / "Cargo.toml",
        plugin_root.parent / "rust" / "Cargo.toml",
        plugin_root / ".." / "rust" / "Cargo.toml",
    ]
    # Also inspect cargokit/build_pod.sh invocation inside podspec for relative manifest path
    m_dir = re.search(r"build_pod\.sh[^\n]*?\s+(\S+)", podspec_text)
    if m_dir:
        hint = m_dir.group(1).strip("'\"")
        manifest_candidates.insert(0, (plugin_root / "ios" / hint / "Cargo.toml").resolve())
        manifest_candidates.insert(1, (plugin_root / hint / "Cargo.toml").resolve())

    for cand in manifest_candidates:
        if cand.is_file():
            raw = cand.read_text(encoding="utf-8", errors="replace")
            pkg_m = re.search(r'(?ms)^\[package\].*?^name\s*=\s*"([^"]+)"', raw)
            lib_m = re.search(r'(?ms)^\[lib\].*?^name\s*=\s*"([^"]+)"', raw)
            crate_name = pkg_m.group(1).strip() if pkg_m else plugin_root.name
            lib_name = (lib_m.group(1).strip() if lib_m else crate_name).replace("-", "_")
            return cand.resolve(), crate_name, lib_name

    return None, "", ""


def discover_flutter_plugins(project_dir: Path) -> list[FlutterPluginInfo]:
    """Discover all iOS Flutter plugins across SwiftPM (3.44+), `.podspec`, and Cargokit."""
    discovered: dict[str, FlutterPluginInfo] = {}

    # 1. Flutter 3.44+ SwiftPM generated package
    for spm_plugin in parse_flutter_swiftpm_plugins(project_dir):
        discovered[spm_plugin.name] = spm_plugin

    # 2. `.flutter-plugins-dependencies` JSON (standard Flutter >= 1.20)
    plugin_entries: list[tuple[str, Path, str]] = []
    deps_json = project_dir / ".flutter-plugins-dependencies"
    if deps_json.is_file():
        try:
            data = json.loads(deps_json.read_text(encoding="utf-8"))
            ios_list = (data.get("plugins") or {}).get("ios") or []
            for item in ios_list:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or "").strip()
                p_path = str(item.get("path") or "").strip()
                if name and p_path:
                    resolved = Path(p_path)
                    if not resolved.is_absolute():
                        resolved = (project_dir / resolved).resolve()
                    plugin_entries.append((name, resolved, ""))
        except (OSError, json.JSONDecodeError) as exc:
            log_warn(f"Failed to parse {deps_json}: {exc}")

    # 3. Legacy `.flutter-plugins` key=value fallback
    legacy_file = project_dir / ".flutter-plugins"
    if not plugin_entries and legacy_file.is_file():
        for raw_line in legacy_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            name, raw_p = line.split("=", 1)
            p = Path(raw_p.strip())
            if not p.is_absolute():
                p = (project_dir / p).resolve()
            plugin_entries.append((name.strip(), p, ""))

    for name, root_dir, _hint in plugin_entries:
        # Read plugin class from plugin's pubspec.yaml if available
        plugin_pub = _parse_pubspec(root_dir)
        plugin_class = ""
        try:
            platforms = plugin_pub.get("flutter", {}).get("plugin", {}).get("platforms", {})
            ios_plat = platforms.get("ios") or {}
            if isinstance(ios_plat, dict):
                plugin_class = str(ios_plat.get("pluginClass") or "").strip()
        except Exception:
            pass

        if name in discovered:
            if plugin_class and not discovered[name].plugin_class:
                discovered[name].plugin_class = plugin_class
            continue

        # Locate .podspec under ios/ or darwin/
        podspec_path: Path | None = None
        for sub in ("ios", "darwin", ""):
            search_dir = (root_dir / sub) if sub else root_dir
            if search_dir.is_dir():
                pods = sorted(search_dir.glob("*.podspec"))
                if pods:
                    podspec_path = pods[0]
                    break

        podspec_text = podspec_path.read_text(encoding="utf-8", errors="replace") if podspec_path else ""
        cargo_manifest, crate_name, lib_name = parse_cargokit_crate(root_dir, podspec_text)

        if cargo_manifest is not None:
            discovered[name] = FlutterPluginInfo(
                name=name,
                root_dir=root_dir,
                kind="cargokit",
                plugin_class=plugin_class,
                module_name=name.replace("-", "_"),
                podspec_path=podspec_path,
                cargokit_manifest=cargo_manifest,
                rust_crate_name=crate_name,
                rust_lib_name=lib_name,
            )
            continue

        if podspec_path is not None:
            pod_base = podspec_path.parent
            src_pats = _parse_ruby_string_list(podspec_text, "source_files") or [
                "Classes/**/*.{h,m,mm,c,cpp,swift}",
                "Sources/**/*.{h,m,mm,c,cpp,swift}",
            ]
            hdr_pats = _parse_ruby_string_list(podspec_text, "public_header_files")
            all_files = _expand_podspec_globs(pod_base, src_pats)
            src_files = [
                f for f in all_files if f.suffix.lower() in (".m", ".mm", ".c", ".cc", ".cpp", ".swift")
            ]
            hdr_files = _expand_podspec_globs(pod_base, hdr_pats) if hdr_pats else [
                f for f in all_files if f.suffix.lower() in (".h", ".hpp")
            ]
            inc_dirs = sorted({f.parent for f in hdr_files} | {f.parent for f in all_files})
            vendored = [
                (pod_base / vf).resolve()
                for vf in _parse_ruby_string_list(podspec_text, "vendored_frameworks")
                if (pod_base / vf).exists()
            ]
            discovered[name] = FlutterPluginInfo(
                name=name,
                root_dir=root_dir,
                kind="podspec",
                plugin_class=plugin_class,
                module_name=name.replace("-", "_"),
                podspec_path=podspec_path,
                source_files=src_files,
                public_headers=hdr_files,
                include_dirs=inc_dirs,
                frameworks=_parse_ruby_string_list(podspec_text, "frameworks"),
                weak_frameworks=_parse_ruby_string_list(podspec_text, "weak_frameworks"),
                libraries=_parse_ruby_string_list(podspec_text, "libraries"),
                vendored_frameworks=vendored,
            )

    return list(discovered.values())


def generate_plugin_registrant_m(
    plugins: Sequence[FlutterPluginInfo],
    output_dir: Path,
) -> tuple[Path, Path]:
    """Emit `GeneratedPluginRegistrant.h` and `GeneratedPluginRegistrant.m` for iOS plugins."""
    output_dir.mkdir(parents=True, exist_ok=True)
    header_path = output_dir / "GeneratedPluginRegistrant.h"
    impl_path = output_dir / "GeneratedPluginRegistrant.m"

    header_src = (
        "// Flutter plugin registrant header emitted automatically by apple-cross-action.\n"
        "#ifndef GeneratedPluginRegistrant_h\n"
        "#define GeneratedPluginRegistrant_h\n\n"
        "#import <Flutter/Flutter.h>\n\n"
        "NS_ASSUME_NONNULL_BEGIN\n\n"
        "@interface GeneratedPluginRegistrant : NSObject\n"
        "+ (void)registerWithRegistry:(NSObject<FlutterPluginRegistry>*)registry;\n"
        "@end\n\n"
        "NS_ASSUME_NONNULL_END\n"
        "#endif /* GeneratedPluginRegistrant_h */\n"
    )

    imports: list[str] = []
    registrations: list[str] = []
    for plugin in plugins:
        cls = plugin.plugin_class.strip()
        if not cls or cls == "none":
            continue
        mod = plugin.module_name or plugin.name.replace("-", "_")
        header_name = f"{cls}.h"
        imports.append(
            f"#if __has_include(<{mod}/{header_name}>)\n"
            f"#import <{mod}/{header_name}>\n"
            f"#elif __has_include(\"{header_name}\")\n"
            f"#import \"{header_name}\"\n"
            f"#else\n"
            f"@import {mod};\n"
            f"#endif\n"
        )
        registrations.append(
            f'  [{cls} registerWithRegistrar:[registry registrarForPlugin:@"{cls}"]];\n'
        )

    impl_src = (
        "// Flutter plugin registrant source emitted automatically by apple-cross-action.\n"
        '#import "GeneratedPluginRegistrant.h"\n\n'
        + "".join(imports)
        + "\n@implementation GeneratedPluginRegistrant\n\n"
        "+ (void)registerWithRegistry:(NSObject<FlutterPluginRegistry>*)registry {\n"
        + ("".join(registrations) if registrations else "  (void)registry;\n")
        + "}\n\n"
        "@end\n"
    )

    header_path.write_text(header_src, encoding="utf-8")
    impl_path.write_text(impl_src, encoding="utf-8")
    return header_path, impl_path


def compile_cargokit_rust_crate(
    plugin: FlutterPluginInfo,
    *,
    target_dir: Path,
    release: bool = True,
) -> Path:
    """Cross-compile a Cargokit Rust FFI plugin crate (`rust_lib_*`) for `aarch64-apple-ios`."""
    if plugin.cargokit_manifest is None or not plugin.cargokit_manifest.is_file():
        raise FlutterIosBuildError(f"Cargokit plugin {plugin.name} lacks Cargo.toml")
    cargo_bin = shutil.which("cargo") or which_linux_tool("cargo")
    if not cargo_bin:
        raise FlutterIosBuildError("Rust 'cargo' binary is required to build Cargokit FFI plugins")

    profile = "release" if release else "debug"
    cmd = [
        cargo_bin,
        "build",
        "--manifest-path",
        str(plugin.cargokit_manifest),
        "--target",
        "aarch64-apple-ios",
        "--target-dir",
        str(target_dir),
    ]
    if release:
        cmd.append("--release")

    log_info(f"Building Cargokit Rust FFI crate {plugin.rust_crate_name} for aarch64-apple-ios...")
    run_cmd(cmd, cwd=plugin.cargokit_manifest.parent)

    lib_name = plugin.rust_lib_name or plugin.rust_crate_name.replace("-", "_")
    static_lib = target_dir / "aarch64-apple-ios" / profile / f"lib{lib_name}.a"
    if not static_lib.is_file():
        candidates = list((target_dir / "aarch64-apple-ios" / profile).glob("lib*.a"))
        if candidates:
            static_lib = candidates[0]
        else:
            raise FlutterIosBuildError(
                f"Cargokit cargo build did not produce static archive {static_lib}"
            )
    return static_lib


def build_cargokit_dylib_framework(
    static_lib: str | Path,
    *,
    framework_name: str,
    output_dir: str | Path,
    bundle_id: str = "",
    version: str = "1.0.0",
    min_ios_version: str = "16.0",
    ios_sdk: Path | None = None,
    clang_bin: str = "",
    extra_frameworks: Sequence[str] = (
        "Foundation",
        "Security",
        "SystemConfiguration",
        "CFNetwork",
        "Network",
    ),
) -> Path:
    """Wrap a Cargokit Rust FFI static archive (`librust_lib_*.a`) into an embedded `.framework` dylib (F37).

    `flutter_rust_bridge` v2 opens Rust libraries on iOS at runtime via
    `DynamicLibrary.open('<crate>.framework/<crate>')`. Linking the staticlib into
    `<output_dir>/<framework_name>.framework/<framework_name>` with `-dynamiclib`,
    `-Wl,-install_name,@rpath/<name>.framework/<name>`, and `-Wl,-force_load` makes
    runtime `dlopen` succeed cleanly alongside main-binary exports.
    """
    src_a = Path(os.path.abspath(str(static_lib)))
    if not src_a.is_file():
        raise FileNotFoundError(f"Cargokit static archive not found: {src_a}")
    fw_name = framework_name.strip().replace("-", "_")
    if not fw_name:
        raise ValueError("framework_name must be non-empty")

    out_root = Path(os.path.abspath(str(output_dir)))
    fw_dir = out_root / f"{fw_name}.framework"
    fw_dir.mkdir(parents=True, exist_ok=True)
    dylib_path = fw_dir / fw_name

    clang = clang_bin.strip() or _find_ios_clang(cxx=False)
    base_flags = _ios_clang_base_flags(clang, ios_sdk=ios_sdk, min_ios_version=min_ios_version)
    cmd = [
        clang,
        *base_flags,
        "-dynamiclib",
        f"-Wl,-install_name,@rpath/{fw_name}.framework/{fw_name}",
        "-Wl,-force_load",
        str(src_a),
        *[arg for fw in extra_frameworks for arg in ("-framework", fw)],
        "-lc++",
        "-lresolv",
        "-o",
        str(dylib_path),
    ]
    log_info(f"Wrapping Cargokit FFI staticlib into embedded framework: {fw_name}.framework")
    run_cmd(cmd)
    ensure_executable([dylib_path])
    align_macho64_linkedit_stroff_file(dylib_path)

    eff_bid = bundle_id.strip() or f"org.applecross.cargokit.{fw_name}"
    fw_plist = {
        "CFBundleDevelopmentRegion": "en",
        "CFBundleExecutable": fw_name,
        "CFBundleIdentifier": eff_bid,
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": fw_name,
        "CFBundlePackageType": "FMWK",
        "CFBundleShortVersionString": version or "1.0.0",
        "CFBundleSupportedPlatforms": ["iPhoneOS"],
        "CFBundleVersion": "1",
        "MinimumOSVersion": min_ios_version,
        "UIDeviceFamily": [1, 2],
    }
    (fw_dir / "Info.plist").write_bytes(plistlib.dumps(fw_plist, fmt=plistlib.FMT_XML, sort_keys=True))
    return fw_dir


# ---------------------------------------------------------------------------
# Upstream `ios/Runner/` Metadata & Cross-Compilation
# ---------------------------------------------------------------------------


def _expand_ios_plist_vars(
    plist_obj: Any,
    variables: Mapping[str, str],
) -> Any:
    if isinstance(plist_obj, str):
        def _repl(match: re.Match[str]) -> str:
            key = (match.group(1) or match.group(2) or "").strip()
            return variables.get(key, "")

        return re.sub(r"\$\(([^)]+)\)|\$\{([^}]+)\}", _repl, plist_obj)
    if isinstance(plist_obj, list):
        return [_expand_ios_plist_vars(v, variables) for v in plist_obj]
    if isinstance(plist_obj, dict):
        return {k: _expand_ios_plist_vars(v, variables) for k, v in plist_obj.items()}
    return plist_obj


def _infer_runner_metadata(
    project_dir: Path,
    *,
    app_name: str = "",
    bundle_id: str = "",
    version: str = "",
    short_version: str = "",
) -> dict[str, str]:
    pubspec = _parse_pubspec(project_dir)
    pub_name = str(pubspec.get("name") or "Runner").strip()
    pub_ver = str(pubspec.get("version") or "1.0.0+1").strip()
    if "+" in pub_ver:
        p_short, p_build = pub_ver.split("+", 1)
    else:
        p_short, p_build = pub_ver, "1"

    pbxproj = project_dir / "ios" / "Runner.xcodeproj" / "project.pbxproj"
    pbx_bid = ""
    if pbxproj.is_file():
        pbx_text = pbxproj.read_text(encoding="utf-8", errors="replace")
        m = re.search(r'PRODUCT_BUNDLE_IDENTIFIER\s*=\s*"?([A-Za-z0-9_.\-]+)"?\s*;', pbx_text)
        if m:
            pbx_bid = m.group(1).strip()

    eff_app = app_name.strip() or "Runner"
    eff_bid = bundle_id.strip() or pbx_bid or f"com.example.{re.sub(r'[^A-Za-z0-9]+', '', pub_name.lower()) or 'flutterapp'}"
    eff_short = short_version.strip() or p_short or "1.0.0"
    eff_build = version.strip() or p_build or "1"
    return {
        "app_name": eff_app,
        "display_name": app_name.strip() or pub_name,
        "bundle_id": eff_bid,
        "short_version": eff_short,
        "version": eff_build,
    }


def discover_flutter_ios_icon(project_dir: Path) -> Path | None:
    """Auto-discover a Flutter iOS app icon (AppIcon.appiconset or high-res asset logo) (F43)."""
    candidates = [
        project_dir / "ios" / "Runner" / "Assets.xcassets" / "AppIcon.appiconset",
        project_dir / "assets" / "img" / "logo-512.png",
        project_dir / "assets" / "icon" / "icon.png",
        project_dir / "assets" / "icons" / "icon.png",
        project_dir / "assets" / "logo.png",
        project_dir / "assets" / "icon.png",
    ]
    for cand in candidates:
        if cand.is_dir():
            if any(p.is_file() and p.suffix.lower() in (".png", ".jpg", ".jpeg", ".webp") for p in cand.iterdir()):
                return cand
        elif cand.is_file():
            return cand
    return None



# ---------------------------------------------------------------------------
# F53: Dart Native Assets (`hook/build.dart` + `package:hooks` / `package:code_assets`)
# ---------------------------------------------------------------------------


def discover_native_asset_hook_packages(project_dir: Path) -> list[tuple[str, Path]]:
    """Discover all packages (dependencies + root app package) providing `hook/build.dart` (F53)."""
    proj = project_dir.resolve()
    app_pub = _parse_pubspec(proj)
    app_pkg_name = str(app_pub.get("name") or proj.name).strip() or proj.name
    raw_deps = app_pub.get("dependencies")
    direct_deps = set(raw_deps.keys()) if isinstance(raw_deps, dict) else set()
    locked_pkgs = _parse_pubspec_lock(proj)

    dep_roots: dict[str, Path] = {}
    pkg_cfg_path = _find_dart_package_config(proj)
    if pkg_cfg_path is not None and pkg_cfg_path.is_file():
        try:
            cfg_data = json.loads(pkg_cfg_path.read_text(encoding="utf-8"))
            for item in cfg_data.get("packages") or []:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name") or "").strip()
                root_uri = str(item.get("rootUri") or "").strip()
                if not name or not root_uri:
                    continue
                resolved = _resolve_package_config_uri(root_uri, pkg_cfg_path)
                if resolved is None or not resolved.is_dir():
                    continue
                if resolved == proj or name == app_pkg_name:
                    continue
                lock_meta = locked_pkgs.get(name)
                if (
                    isinstance(lock_meta, dict)
                    and str(lock_meta.get("dependency") or "").strip().lower() == "direct dev"
                    and name not in direct_deps
                ):
                    continue
                dep_roots[name] = resolved
        except (OSError, json.JSONDecodeError) as exc:
            log_warn(f"Failed reading {pkg_cfg_path} for Dart Native Assets hooks: {exc}")

    ordered: list[tuple[str, Path]] = []
    for name in sorted(dep_roots.keys()):
        rdir = dep_roots[name]
        if (rdir / "hook" / "build.dart").is_file():
            ordered.append((name, rdir))

    if (proj / "hook" / "build.dart").is_file():
        ordered.append((app_pkg_name, proj))
    return ordered


def _rewrite_macho_dylib_install_name(dylib_path: Path, new_install_name: str) -> None:
    """Rewrite a 64-bit Mach-O `MH_DYLIB` `LC_ID_DYLIB` load command to `new_install_name` (F53).

    Uses `llvm-install-name-tool -id` when available, with a pure-Python Mach-O load-command
    binary rewriter fallback so Cargo `cdylib` absolute build paths become `@rpath/<fw>.framework/<fw>`.
    """
    inst_tool = (
        find_llvm_tool("llvm-install-name-tool")
        or which_linux_tool("install_name_tool")
        or shutil.which("llvm-install-name-tool")
        or shutil.which("install_name_tool")
    )
    if inst_tool:
        res = run_cmd([inst_tool, "-id", new_install_name, str(dylib_path)], check=False, capture_output=True)
        if res.returncode == 0:
            align_macho64_linkedit_stroff_file(dylib_path)
            return

    raw = bytearray(dylib_path.read_bytes())
    if len(raw) < 32 or raw[:4] != b"\xcf\xfa\xed\xfe":
        return
    _magic, _cpu, _sub, filetype, ncmds, sizeofcmds, _flags, _res = struct.unpack_from("<IIIIIIII", raw, 0)
    if filetype != 6:  # MH_DYLIB = 6
        return

    # Find LC_ID_DYLIB (0x0d) and earliest section/segment payload offset
    LC_ID_DYLIB = 0x0D
    LC_SEGMENT_64 = 0x19
    pos = 32
    id_off = -1
    id_size = 0
    id_ts = 2
    id_cur_ver = 0x00010000
    id_compat_ver = 0x00010000
    min_sect_fileoff = len(raw)

    for _ in range(ncmds):
        if pos + 8 > len(raw):
            return
        cmd, cmdsize = struct.unpack_from("<II", raw, pos)
        if cmdsize < 8 or pos + cmdsize > len(raw):
            return
        if cmd == LC_ID_DYLIB and cmdsize >= 24:
            id_off = pos
            id_size = cmdsize
            _str_off, id_ts, id_cur_ver, id_compat_ver = struct.unpack_from("<IIII", raw, pos + 8)
        elif cmd == LC_SEGMENT_64 and cmdsize >= 72:
            nsects = struct.unpack_from("<I", raw, pos + 64)[0]
            spos = pos + 72
            for _s in range(nsects):
                if spos + 80 > pos + cmdsize:
                    break
                sect_size = struct.unpack_from("<Q", raw, spos + 40)[0]
                sect_off = struct.unpack_from("<I", raw, spos + 48)[0]
                if sect_size > 0 and sect_off > 0:
                    min_sect_fileoff = min(min_sect_fileoff, sect_off)
                spos += 80
        pos += cmdsize

    name_bytes = new_install_name.encode("utf-8") + b"\x00"
    new_cmdsize = (24 + len(name_bytes) + 7) & ~7
    new_cmd = bytearray(new_cmdsize)
    struct.pack_into(
        "<IIIIII",
        new_cmd,
        0,
        LC_ID_DYLIB,
        new_cmdsize,
        24,
        id_ts,
        id_cur_ver,
        id_compat_ver,
    )
    new_cmd[24 : 24 + len(name_bytes)] = name_bytes

    cmds_end = 32 + sizeofcmds
    if id_off != -1:
        new_sizeofcmds = sizeofcmds - id_size + new_cmdsize
        if 32 + new_sizeofcmds > min_sect_fileoff:
            return
        tail = bytes(raw[id_off + id_size : cmds_end])
        raw[id_off : id_off + new_cmdsize] = new_cmd
        raw[id_off + new_cmdsize : id_off + new_cmdsize + len(tail)] = tail
        if new_sizeofcmds < sizeofcmds:
            raw[32 + new_sizeofcmds : cmds_end] = b"\x00" * (sizeofcmds - new_sizeofcmds)
        struct.pack_into("<I", raw, 20, new_sizeofcmds)
    else:
        new_sizeofcmds = sizeofcmds + new_cmdsize
        if 32 + new_sizeofcmds > min_sect_fileoff:
            return
        raw[cmds_end : cmds_end + new_cmdsize] = new_cmd
        struct.pack_into("<II", raw, 16, ncmds + 1, new_sizeofcmds)

    dylib_path.write_bytes(bytes(raw))
    align_macho64_linkedit_stroff_file(dylib_path)


def wrap_dylib_into_ios_framework(
    dylib_src: str | Path,
    *,
    framework_name: str,
    output_dir: str | Path,
    bundle_id: str = "",
    version: str = "1.0.0",
    min_ios_version: str = "16.0",
) -> Path:
    """Package a compiled `aarch64-apple-ios` `.dylib` into `Frameworks/<name>.framework/<name>` (F53)."""
    src_p = Path(os.path.abspath(str(dylib_src)))
    if not src_p.is_file():
        raise FileNotFoundError(f"Native CodeAsset dylib not found: {src_p}")
    fw_name = re.sub(r"[^A-Za-z0-9_]", "_", framework_name.strip()).strip("_") or "native_asset"
    out_root = Path(os.path.abspath(str(output_dir)))
    fw_dir = out_root / f"{fw_name}.framework"
    if fw_dir.exists():
        shutil.rmtree(fw_dir)
    fw_dir.mkdir(parents=True, exist_ok=True)
    dst_bin = fw_dir / fw_name
    shutil.copy2(src_p, dst_bin)
    ensure_executable([dst_bin])
    _rewrite_macho_dylib_install_name(dst_bin, f"@rpath/{fw_name}.framework/{fw_name}")
    ensure_executable([dst_bin])

    eff_bid = bundle_id.strip() or f"org.applecross.nativeassets.{fw_name}"
    fw_plist = {
        "CFBundleDevelopmentRegion": "en",
        "CFBundleExecutable": fw_name,
        "CFBundleIdentifier": eff_bid.replace("_", "-"),
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": fw_name,
        "CFBundlePackageType": "FMWK",
        "CFBundleShortVersionString": version or "1.0.0",
        "CFBundleSupportedPlatforms": ["iPhoneOS"],
        "CFBundleVersion": "1",
        "MinimumOSVersion": min_ios_version,
        "UIDeviceFamily": [1, 2],
    }
    (fw_dir / "Info.plist").write_bytes(plistlib.dumps(fw_plist, fmt=plistlib.FMT_XML, sort_keys=True))
    return fw_dir


def _derive_framework_name_from_asset_id(asset_id: str, used_names: set[str]) -> str:
    raw = asset_id.strip()
    if raw.startswith("package:"):
        raw = raw[len("package:") :]
    parts = [p for p in raw.split("/") if p]
    pkg_part = re.sub(r"[^A-Za-z0-9_]", "_", parts[0]) if parts else "native_asset"
    leaf = parts[-1] if len(parts) > 1 else pkg_part
    if leaf.endswith(".dart"):
        leaf = leaf[:-5]
    cand = re.sub(r"[^A-Za-z0-9_]", "_", leaf).strip("_") or pkg_part
    if cand.lower() in ("ffi", "bindings", "native", "lib", "src"):
        cand = f"{pkg_part}_{cand}"
    base = cand
    idx = 2
    while cand in used_names:
        cand = f"{base}_{idx}"
        idx += 1
    used_names.add(cand)
    return cand


def _prepare_ios_hook_toolchain_shims(
    work_dir: Path,
    *,
    ios_sdk: Path | None,
    clang_bin: str,
    clangxx_bin: str,
    min_ios_version: str,
) -> dict[str, str]:
    """Create space-free single-file compiler/linker/`xcrun` shims for `hook/build.dart` & Cargo (F53)."""
    import shlex

    shim_dir = work_dir / "hook-toolchain-bin"
    shim_dir.mkdir(parents=True, exist_ok=True)

    ar_bin = (
        find_llvm_tool("llvm-ar")
        or which_linux_tool("ios-arm64-ar")
        or which_linux_tool("ar")
        or shutil.which("ar")
        or "ar"
    )
    ld_bin = (
        which_linux_tool("macos-ld64")
        or shutil.which("macos-ld64")
        or find_llvm_tool("ld64.lld")
        or clang_bin
    )
    strip_bin = find_llvm_tool("llvm-strip") or shutil.which("strip") or "strip"
    ranlib_bin = find_llvm_tool("llvm-ranlib") or shutil.which("ranlib") or "ranlib"

    c_flags = _ios_clang_base_flags(clang_bin, ios_sdk=ios_sdk, min_ios_version=min_ios_version)
    cxx_flags = _ios_clang_base_flags(clangxx_bin, ios_sdk=ios_sdk, min_ios_version=min_ios_version)

    cc_shim = shim_dir / "apple-cross-ios-clang"
    cxx_shim = shim_dir / "apple-cross-ios-clang++"
    if os.name != "nt":
        c_flags_q = " ".join(shlex.quote(x) for x in c_flags)
        cxx_flags_q = " ".join(shlex.quote(x) for x in cxx_flags)
        cc_shim.write_text(
            f"#!/usr/bin/env bash\nexec {shlex.quote(clang_bin)} {c_flags_q} \"$@\"\n",
            encoding="utf-8",
            newline="\n",
        )
        cxx_shim.write_text(
            f"#!/usr/bin/env bash\nexec {shlex.quote(clangxx_bin)} {cxx_flags_q} \"$@\"\n",
            encoding="utf-8",
            newline="\n",
        )
        ensure_executable([cc_shim, cxx_shim])

        if sys.platform != "darwin" and not (which_linux_tool("xcrun") or shutil.which("xcrun")):
            sdk_str = str(ios_sdk) if ios_sdk is not None else ""
            xcrun_shim = shim_dir / "xcrun"
            xcrun_shim.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                "FIND_MODE=0\n"
                "while [ $# -gt 0 ]; do\n"
                '  case "$1" in\n'
                "    --sdk|-sdk) shift 2 || break ;;\n"
                "    --show-sdk-path) echo " + shlex.quote(sdk_str) + "; exit 0 ;;\n"
                "    --show-sdk-platform-path) echo " + shlex.quote(sdk_str) + "; exit 0 ;;\n"
                "    --show-sdk-version|--show-sdk-platform-version) echo " + shlex.quote(min_ios_version) + "; exit 0 ;;\n"
                "    --show-sdk-build-version) echo '24A335'; exit 0 ;;\n"
                "    --find|-f) FIND_MODE=1; shift ;;\n"
                "    --run|-r|--log|--verbose|-n|--no-cache|-k|--kill-cache) shift ;;\n"
                "    *) break ;;\n"
                "  esac\n"
                "done\n"
                "TOOL=${1:-}\n"
                '[ -z "$TOOL" ] && exit 0\n'
                "shift || true\n"
                'case "$TOOL" in\n'
                f"  clang|cc) RESOLVED={shlex.quote(str(cc_shim))} ;;\n"
                f"  clang++|c++) RESOLVED={shlex.quote(str(cxx_shim))} ;;\n"
                f"  ar) RESOLVED={shlex.quote(str(ar_bin))} ;;\n"
                f"  ranlib) RESOLVED={shlex.quote(str(ranlib_bin))} ;;\n"
                f"  strip) RESOLVED={shlex.quote(str(strip_bin))} ;;\n"
                f"  ld) RESOLVED={shlex.quote(str(ld_bin))} ;;\n"
                '  *) RESOLVED=$(command -v "$TOOL" || echo "$TOOL") ;;\n'
                "esac\n"
                'if [ "$FIND_MODE" -eq 1 ]; then echo "$RESOLVED"; exit 0; fi\n'
                'exec "$RESOLVED" "$@"\n',
                encoding="utf-8",
                newline="\n",
            )
            ensure_executable([xcrun_shim])
        eff_cc = str(cc_shim)
        eff_cxx = str(cxx_shim)
    else:
        eff_cc = clang_bin
        eff_cxx = clangxx_bin

    return {
        "bin_dir": str(shim_dir),
        "cc": eff_cc,
        "cxx": eff_cxx,
        "ar": str(ar_bin),
        "ld": str(ld_bin),
    }


def _maybe_ensure_rust_ios_target(hook_packages: Sequence[tuple[str, Path]]) -> None:
    """Auto-install `aarch64-apple-ios` Rust stdlib via `rustup` when a hook package uses Rust (F53)."""
    rustup_bin = shutil.which("rustup") or which_linux_tool("rustup")
    if not rustup_bin:
        return
    uses_rust = False
    for _pkg_name, pkg_root in hook_packages:
        hook_file = pkg_root / "hook" / "build.dart"
        if hook_file.is_file():
            txt = hook_file.read_text(encoding="utf-8", errors="ignore")
            if "cargo" in txt.lower() or "rust" in txt.lower():
                uses_rust = True
                break
        if any(pkg_root.glob("**/Cargo.toml")):
            uses_rust = True
            break
    if not uses_rust:
        return
    chk = run_cmd([rustup_bin, "target", "list", "--installed"], check=False, capture_output=True)
    if chk.returncode == 0 and "aarch64-apple-ios" in chk.stdout.splitlines():
        return
    log_info("Installing Rust target `aarch64-apple-ios` via rustup for Dart Native Assets hook...")
    run_cmd([rustup_bin, "target", "add", "aarch64-apple-ios"], check=False)


def _resolve_hook_asset_file_path(raw_file: str, base_dir: Path) -> Path | None:
    val = (raw_file or "").strip()
    if not val:
        return None
    if val.lower().startswith("file://"):
        parsed = urlparse(val)
        p = Path(url2pathname(unquote(parsed.path)))
        return p.resolve()
    p = Path(val)
    if not p.is_absolute():
        p = (base_dir / p).resolve()
    return p


def _parse_hook_emitted_code_assets(
    output_json: Mapping[str, Any],
    *,
    package_name: str,
    package_root: Path,
) -> list[dict[str, Any]]:
    """Extract emitted `code_assets/code` (and legacy `native_code`) entries from `output.json`."""
    raw_items: list[Any] = []
    for key in ("assets", "assets_for_linking", "assetsForLinking"):
        val = output_json.get(key)
        if isinstance(val, list):
            raw_items.extend(val)
        elif isinstance(val, dict):
            for nested in val.values():
                if isinstance(nested, list):
                    raw_items.extend(nested)

    parsed_list: list[dict[str, Any]] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        asset_type = str(item.get("type") or "").strip()
        if asset_type and asset_type not in (
            "code_assets/code",
            "native_code",
            "native_assets_cli/native_code",
        ):
            continue
        payload = item.get("encoding") if isinstance(item.get("encoding"), dict) else item
        raw_id = str(payload.get("id") or item.get("id") or "").strip()
        if not raw_id:
            continue
        if not raw_id.startswith("package:"):
            raw_id = f"package:{package_name}/{raw_id.lstrip('/')}"
        raw_file = str(payload.get("file") or item.get("file") or "").strip()
        lm = payload.get("link_mode") or item.get("link_mode") or {}
        if isinstance(lm, dict):
            lm_type = str(lm.get("type") or "dynamic_loading_bundle").strip()
            lm_uri = str(lm.get("uri") or "").strip()
        else:
            lm_str = str(lm).strip().lower()
            lm_type = "static" if lm_str == "static" else "dynamic_loading_bundle"
            lm_uri = ""
        if not raw_file and lm_uri and lm_type != "dynamic_loading_system":
            raw_file = lm_uri
        parsed_list.append(
            {
                "id": raw_id,
                "package_name": package_name,
                "file": _resolve_hook_asset_file_path(raw_file, package_root),
                "link_mode_type": lm_type,
                "system_uri": lm_uri,
                "raw": item,
            }
        )
    return parsed_list


def format_native_assets_yaml(manifest_map: Mapping[str, Sequence[str]]) -> str:
    """Render `native_assets.yaml` consumed by `frontend_server --native-assets` AND `NativeAssetsManifest.json`."""
    lines = [
        "format-version:",
        "  - 1",
        "  - 0",
        "  - 0",
        "native-assets:",
        "  ios_arm64:",
    ]
    for asset_id in sorted(manifest_map.keys()):
        target = list(manifest_map[asset_id])
        escaped_id = json.dumps(asset_id)
        lines.append(f"    {escaped_id}:")
        for elem in target:
            lines.append(f"      - {json.dumps(str(elem))}")
    lines.append("")
    return "\n".join(lines)


def run_dart_native_assets_build_hooks(
    tools: FlutterHostTools,
    *,
    project_dir: Path,
    work_dir: Path,
    frameworks_out_dir: Path,
    build_mode: str = "release",
    bundle_id: str = "",
    version: str = "1.0.0",
    min_ios_version: str = "16.0",
    ios_sdk: Path | None = None,
    clang_bin: str = "",
    clangxx_bin: str = "",
) -> NativeAssetsBuildResult:
    """Discover and execute Dart Native Assets `hook/build.dart` (+ `hook/link.dart`) for iOS ARM64 (F53).

    Injects full `aarch64-apple-ios` Cargo + C/C++ cross-compilation environment variables,
    packages emitted `CodeAsset` `.dylib` / `.a` artifacts into `Frameworks/<name>.framework/<name>`
    with `@rpath/<name>.framework/<name>` `LC_ID_DYLIB` + 8-byte `stroff` alignment, and generates
    both compile-time `native_assets.yaml` and runtime `NativeAssetsManifest.json`.
    """
    proj = project_dir.resolve()
    hook_pkgs = discover_native_asset_hook_packages(proj)
    if not hook_pkgs:
        return NativeAssetsBuildResult(
            assets=(),
            embedded_frameworks=(),
            force_load_archives=(),
            native_assets_yaml=None,
            manifest_json={},
        )

    _maybe_ensure_rust_ios_target(hook_pkgs)
    clang = clang_bin.strip() or _find_ios_clang(cxx=False)
    clangxx = clangxx_bin.strip() or _find_ios_clang(cxx=True)
    shims = _prepare_ios_hook_toolchain_shims(
        work_dir,
        ios_sdk=ios_sdk,
        clang_bin=clang,
        clangxx_bin=clangxx,
        min_ios_version=min_ios_version,
    )

    hook_env = dict(os.environ)
    hook_env["PATH"] = f"{shims['bin_dir']}{os.pathsep}{hook_env.get('PATH', '')}"
    if ios_sdk is not None and ios_sdk.is_dir():
        hook_env["SDKROOT"] = str(ios_sdk)
        hook_env["IPHONEOS_SDKROOT"] = str(ios_sdk)
    hook_env["IPHONEOS_DEPLOYMENT_TARGET"] = min_ios_version
    hook_env["CC_aarch64_apple_ios"] = shims["cc"]
    hook_env["CXX_aarch64_apple_ios"] = shims["cxx"]
    hook_env["AR_aarch64_apple_ios"] = shims["ar"]
    hook_env["CARGO_TARGET_AARCH64_APPLE_IOS_LINKER"] = shims["cc"]
    # Clear host-only Linux RUSTFLAGS (like -C target-cpu=native) so cargo --target aarch64-apple-ios succeeds cleanly
    if "-C target-cpu=native" in hook_env.get("RUSTFLAGS", ""):
        hook_env["RUSTFLAGS"] = hook_env["RUSTFLAGS"].replace("-C target-cpu=native", "").strip()

    pkg_cfg = _find_dart_package_config(proj)
    ios_target_major = _parse_ios_version_tuple(min_ios_version)[0]
    mode = (build_mode or "release").strip().lower()
    hooks_root = work_dir / "dart_native_assets"
    shared_root = hooks_root / "shared"
    shared_root.mkdir(parents=True, exist_ok=True)

    dep_encoded_assets: dict[str, list[Any]] = {}
    collected_raw_assets: list[dict[str, Any]] = []

    for pkg_name, pkg_root in hook_pkgs:
        hook_script = pkg_root / "hook" / "build.dart"
        link_script = pkg_root / "hook" / "link.dart"
        has_link_hook = link_script.is_file() and mode in ("release", "profile")

        pkg_out_dir = hooks_root / "build" / pkg_name
        pkg_shared_dir = shared_root / pkg_name
        pkg_out_dir.mkdir(parents=True, exist_ok=True)
        pkg_shared_dir.mkdir(parents=True, exist_ok=True)
        out_file = pkg_out_dir / "output.json"

        code_assets_ext = {
            "target_os": "ios",
            "target_architecture": "arm64",
            "link_mode_preference": "dynamic",
            "ios": {
                "target_sdk": "iphoneos",
                "target_version": ios_target_major,
            },
            "c_compiler": {
                "ar": shims["ar"],
                "cc": shims["cc"],
                "ld": shims["ld"],
            },
        }
        build_input: dict[str, Any] = {
            "assets": dict(dep_encoded_assets),
            "config": {
                "build_asset_types": ["code_assets/code", "native_code"],
                "linking_enabled": bool(has_link_hook),
                "extensions": {
                    "code_assets": code_assets_ext,
                },
            },
            "out_dir": str(pkg_out_dir),
            "out_dir_shared": str(pkg_shared_dir),
            "out_file": str(out_file),
            "package_name": pkg_name,
            "package_root": str(pkg_root),
            "user_defines": {},
            # Legacy native_assets_cli v1.4 top-level compatibility fields
            "version": "1.9.0",
            "build_mode": "release" if mode in ("release", "profile") else "debug",
            "dry_run": False,
            "target_os": "ios",
            "target_architecture": "arm64",
            "target_ios_sdk": "iphoneos",
            "target_ios_version": ios_target_major,
            "link_mode_preference": "dynamic",
            "supported_asset_types": ["code_assets/code", "native_code"],
            "c_compiler": code_assets_ext["c_compiler"],
        }
        input_path = pkg_out_dir / "input.json"
        input_path.write_text(json.dumps(build_input, indent=2) + "\n", encoding="utf-8")

        dart_cmd = [str(tools.dart_bin)]
        if pkg_cfg is not None and pkg_cfg.is_file():
            dart_cmd.append(f"--packages={pkg_cfg}")
        dart_cmd.extend([str(hook_script), f"--config={input_path}"])
        log_info(f"Running Dart Native Assets hook/build.dart for package `{pkg_name}` (ios-arm64)...")
        run_cmd(dart_cmd, cwd=pkg_root, env=hook_env)

        actual_out = out_file if out_file.is_file() else (pkg_out_dir / "build_output.json")
        if not actual_out.is_file():
            raise FlutterIosBuildError(
                f"Dart Native Assets hook {hook_script} did not emit {out_file}"
            )
        out_data = json.loads(actual_out.read_text(encoding="utf-8"))
        status = str(out_data.get("status") or "success").strip().lower()
        if status not in ("", "success", "ok"):
            raise FlutterIosBuildError(
                f"Dart Native Assets hook {hook_script} reported failure: {out_data}"
            )

        if has_link_hook:
            link_dir = hooks_root / "link" / pkg_name
            link_dir.mkdir(parents=True, exist_ok=True)
            link_out_file = link_dir / "output.json"
            for_linking = (
                out_data.get("assets_for_linking", {}).get(pkg_name)
                if isinstance(out_data.get("assets_for_linking"), dict)
                else (out_data.get("assetsForLinking", {}).get(pkg_name) if isinstance(out_data.get("assetsForLinking"), dict) else [])
            ) or []
            link_input = dict(build_input)
            link_input["assets"] = for_linking
            link_input["out_dir"] = str(link_dir)
            link_input["out_file"] = str(link_out_file)
            link_in_path = link_dir / "input.json"
            link_in_path.write_text(json.dumps(link_input, indent=2) + "\n", encoding="utf-8")
            link_cmd = [str(tools.dart_bin)]
            if pkg_cfg is not None and pkg_cfg.is_file():
                link_cmd.append(f"--packages={pkg_cfg}")
            link_cmd.extend([str(link_script), f"--config={link_in_path}"])
            run_cmd(link_cmd, cwd=pkg_root, env=hook_env)
            if link_out_file.is_file():
                link_data = json.loads(link_out_file.read_text(encoding="utf-8"))
                collected_raw_assets.extend(
                    _parse_hook_emitted_code_assets(link_data, package_name=pkg_name, package_root=pkg_root)
                )

        emitted = _parse_hook_emitted_code_assets(out_data, package_name=pkg_name, package_root=pkg_root)
        collected_raw_assets.extend(emitted)
        if isinstance(out_data.get("assets"), list):
            dep_encoded_assets[pkg_name] = list(out_data["assets"])

    if not collected_raw_assets:
        return NativeAssetsBuildResult(
            assets=(),
            embedded_frameworks=(),
            force_load_archives=(),
            native_assets_yaml=None,
            manifest_json={},
        )

    frameworks_out_dir.mkdir(parents=True, exist_ok=True)
    used_fw_names: set[str] = {"Flutter", "App"}
    built_items: list[NativeCodeAssetItem] = []
    embedded_fws: list[Path] = []
    force_loads: list[Path] = []
    file_to_fw: dict[Path, tuple[str, Path]] = {}
    manifest_entries: dict[str, tuple[str, ...]] = {}

    for entry in collected_raw_assets:
        aid = str(entry["id"])
        pname = str(entry["package_name"])
        lm_type = str(entry["link_mode_type"])
        src_file: Path | None = entry["file"]
        sys_uri = str(entry["system_uri"] or "")

        if lm_type == "dynamic_loading_process":
            rt_target: tuple[str, ...] = ("process",)
            built_items.append(
                NativeCodeAssetItem(
                    asset_id=aid,
                    package_name=pname,
                    link_mode_type=lm_type,
                    runtime_target=rt_target,
                )
            )
            manifest_entries[aid] = rt_target
            continue

        if lm_type == "dynamic_loading_executable":
            rt_target = ("executable",)
            built_items.append(
                NativeCodeAssetItem(
                    asset_id=aid,
                    package_name=pname,
                    link_mode_type=lm_type,
                    source_file=src_file,
                    runtime_target=rt_target,
                )
            )
            if src_file is not None and src_file.is_file() and src_file.suffix.lower() == ".a":
                force_loads.append(src_file)
            manifest_entries[aid] = rt_target
            continue

        if lm_type == "dynamic_loading_system":
            clean_sys = sys_uri
            if clean_sys.lower().startswith("file://"):
                clean_sys = url2pathname(unquote(urlparse(clean_sys).path))
            rt_target = ("system", clean_sys or sys_uri)
            built_items.append(
                NativeCodeAssetItem(
                    asset_id=aid,
                    package_name=pname,
                    link_mode_type=lm_type,
                    runtime_target=rt_target,
                )
            )
            manifest_entries[aid] = rt_target
            continue

        if src_file is None or not src_file.is_file():
            raise FlutterIosBuildError(
                f"Dart Native Assets CodeAsset {aid!r} file does not exist: {src_file}"
            )

        # Deduplicate when multiple `@Native` asset IDs point to the exact same compiled binary
        if src_file in file_to_fw:
            fw_name, fw_dir = file_to_fw[src_file]
        else:
            fw_name = _derive_framework_name_from_asset_id(aid, used_fw_names)
            is_static = lm_type == "static" or src_file.suffix.lower() == ".a" or src_file.read_bytes()[:8] == b"!<arch>\n"
            if is_static:
                force_loads.append(src_file)
                fw_dir = build_cargokit_dylib_framework(
                    src_file,
                    framework_name=fw_name,
                    output_dir=frameworks_out_dir,
                    bundle_id=f"{bundle_id}.{fw_name}" if bundle_id else f"org.applecross.nativeassets.{fw_name}",
                    version=version,
                    min_ios_version=min_ios_version,
                    ios_sdk=ios_sdk,
                    clang_bin=clang,
                )
            else:
                fw_dir = wrap_dylib_into_ios_framework(
                    src_file,
                    framework_name=fw_name,
                    output_dir=frameworks_out_dir,
                    bundle_id=f"{bundle_id}.{fw_name}" if bundle_id else f"org.applecross.nativeassets.{fw_name}",
                    version=version,
                    min_ios_version=min_ios_version,
                )
            file_to_fw[src_file] = (fw_name, fw_dir)
            embedded_fws.append(fw_dir)

        rt_target = ("absolute", f"@rpath/{fw_name}.framework/{fw_name}")
        manifest_entries[aid] = rt_target
        built_items.append(
            NativeCodeAssetItem(
                asset_id=aid,
                package_name=pname,
                link_mode_type=lm_type,
                source_file=src_file,
                framework_name=fw_name,
                framework_dir=fw_dir,
                runtime_target=rt_target,
            )
        )

    yaml_path = work_dir / "native_assets.yaml"
    yaml_path.write_text(format_native_assets_yaml(manifest_entries), encoding="utf-8", newline="\n")
    manifest_json = {
        "format-version": [1, 0, 0],
        "native-assets": {
            "ios_arm64": {k: list(v) for k, v in sorted(manifest_entries.items())},
        },
    }
    log_info(
        f"Packaged {len(built_items)} Dart Native Assets CodeAsset(s) into {len(embedded_fws)} embedded iOS framework(s)."
    )
    return NativeAssetsBuildResult(
        assets=tuple(built_items),
        embedded_frameworks=tuple(embedded_fws),
        force_load_archives=tuple(dict.fromkeys(force_loads)),
        native_assets_yaml=yaml_path,
        manifest_json=manifest_json,
    )


# ---------------------------------------------------------------------------
# F54: iOS 26+ Multi-File SwiftUI Hybrid Host & SDK Compatibility Helpers
# ---------------------------------------------------------------------------

_STANDARD_IOS_FRAMEWORKS: frozenset[str] = frozenset(
    {
        "AVFoundation",
        "AVKit",
        "Accelerate",
        "ActivityKit",
        "AudioToolbox",
        "AuthenticationServices",
        "BackgroundTasks",
        "CFNetwork",
        "Charts",
        "Combine",
        "Contacts",
        "CoreAnimation",
        "CoreAudio",
        "CoreBluetooth",
        "CoreData",
        "CoreFoundation",
        "CoreGraphics",
        "CoreHaptics",
        "CoreImage",
        "CoreLocation",
        "CoreMedia",
        "CoreML",
        "CoreMotion",
        "CoreServices",
        "CoreTelephony",
        "CoreText",
        "CoreVideo",
        "CryptoKit",
        "DeviceCheck",
        "EventKit",
        "FileProvider",
        "Foundation",
        "GameController",
        "GameplayKit",
        "HealthKit",
        "ImageIO",
        "Intents",
        "JavaScriptCore",
        "LinkPresentation",
        "LocalAuthentication",
        "MapKit",
        "MediaPlayer",
        "MessageUI",
        "Metal",
        "MetalKit",
        "MetalPerformanceShaders",
        "MetricKit",
        "NaturalLanguage",
        "Network",
        "NetworkExtension",
        "NotificationCenter",
        "OSLog",
        "Observation",
        "PDFKit",
        "PassKit",
        "PencilKit",
        "Photos",
        "PhotosUI",
        "PushKit",
        "QuartzCore",
        "QuickLook",
        "ReplayKit",
        "SafariServices",
        "SceneKit",
        "Security",
        "SensorKit",
        "Social",
        "SoundAnalysis",
        "Speech",
        "SpriteKit",
        "StoreKit",
        "SwiftData",
        "SwiftUI",
        "SystemConfiguration",
        "TipKit",
        "UIKit",
        "UniformTypeIdentifiers",
        "UserNotifications",
        "VideoToolbox",
        "Vision",
        "VisionKit",
        "WatchConnectivity",
        "WebKit",
        "WidgetKit",
    }
)


def ensure_ios_sdk_backgroundtasks_tbd(ios_sdk: Path | None) -> None:
    """Idempotently ensure `BGContinuedProcessingTask` & `BGContinuedProcessingTaskRequest`
    exist in synthesized `iPhoneOS.sdk`'s `BackgroundTasks.tbd` (F54)."""
    if ios_sdk is None or not ios_sdk.is_dir():
        return
    try:
        from src.synthesize_ios_sdk import _patch_ios_backgroundtasks_tbd

        _patch_ios_backgroundtasks_tbd(ios_sdk, llvm_sys="ios")
    except OSError:
        pass


def _infer_project_min_ios_version(project_dir: Path, requested_min_ios: str = "16.0") -> str:
    """Infer effective `IPHONEOS_DEPLOYMENT_TARGET` from `Runner.xcodeproj/project.pbxproj` / `Podfile` (F54).

    When `requested_min_ios` is at the default `'16.0'` and the upstream Xcode project targets
    a newer iOS release (such as iOS `26.0` / `26.1` for `BGContinuedProcessingTask` & Liquid Glass
    SwiftUI APIs), automatically upgrades the deployment target so unguarded iOS 26+ Swift APIs compile.
    """
    best_str = (requested_min_ios or "16.0").strip() or "16.0"
    best_ver = _parse_ios_version_tuple(best_str)

    pbxproj = project_dir / "ios" / "Runner.xcodeproj" / "project.pbxproj"
    if pbxproj.is_file():
        pbx_txt = pbxproj.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r'IPHONEOS_DEPLOYMENT_TARGET\s*=\s*"?([0-9]+(?:\.[0-9]+)?)"?\s*;', pbx_txt):
            cand_s = m.group(1).strip()
            cand_t = _parse_ios_version_tuple(cand_s)
            if cand_t > best_ver:
                best_ver = cand_t
                best_str = cand_s

    podfile = project_dir / "ios" / "Podfile"
    if podfile.is_file():
        pod_txt = podfile.read_text(encoding="utf-8", errors="replace")
        m_pod = re.search(r"""(?m)^\s*platform\s*:ios\s*,\s*['"]([0-9]+(?:\.[0-9]+)?)['"]""", pod_txt)
        if m_pod:
            cand_s = m_pod.group(1).strip()
            cand_t = _parse_ios_version_tuple(cand_s)
            if cand_t > best_ver:
                best_ver = cand_t
                best_str = cand_s

    return best_str


def _discover_runner_sources_recursive(
    project_dir: Path,
    runner_dir: Path,
) -> tuple[list[Path], list[Path], list[Path]]:
    """Recursively discover `ios/Runner/**/*` C/ObjC/ObjC++, Swift, and header include directories (F54)."""
    skip_dir_names = {
        ".git",
        ".svn",
        ".symlinks",
        ".build",
        "build",
        "deriveddata",
        "pods",
        "ephemeral",
        "flutter",
        "runner.xcodeproj",
        "runner.xcworkspace",
        "runnertests",
        "runneruitests",
    }
    skip_dir_suffixes = (
        ".xcassets",
        ".lproj",
        ".bundle",
        ".framework",
        ".xcframework",
        ".storyboardc",
        ".xcstrings",
    )

    c_sources: list[Path] = []
    swift_sources: list[Path] = []
    inc_dirs: list[Path] = [runner_dir.resolve()]
    seen_files: set[Path] = set()

    for root_str, dirnames, filenames in os.walk(runner_dir, followlinks=False):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if not d.startswith(".")
            and d.lower() not in skip_dir_names
            and not d.lower().endswith(skip_dir_suffixes)
            and not d.lower().endswith("tests")
        )
        cur_dir = Path(root_str)
        for fname in sorted(filenames):
            if fname.startswith("."):
                continue
            fp = (cur_dir / fname).resolve()
            suf = fp.suffix.lower()
            if suf in (".h", ".hpp"):
                if fp.parent not in inc_dirs:
                    inc_dirs.append(fp.parent)
            elif suf in (".m", ".mm", ".c", ".cc", ".cpp") and fp not in seen_files:
                seen_files.add(fp)
                c_sources.append(fp)
            elif suf == ".swift" and fp not in seen_files:
                seen_files.add(fp)
                swift_sources.append(fp)

    # Also check project.pbxproj for relative source files outside ios/Runner (e.g. ios/Pigeon/*.swift)
    pbxproj = project_dir / "ios" / "Runner.xcodeproj" / "project.pbxproj"
    if pbxproj.is_file():
        ios_root = project_dir / "ios"
        pbx_txt = pbxproj.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(
            r'path\s*=\s*"?([^";\n]+\.(?:swift|m|mm|c|cc|cpp|h|hpp))"?\s*;',
            pbx_txt,
        ):
            rel_p = m.group(1).strip()
            if "$" in rel_p or "Pods/" in rel_p or "Flutter/" in rel_p or "Tests/" in rel_p:
                continue
            for base_cand in (ios_root, runner_dir):
                cand = (base_cand / rel_p).resolve()
                if cand.is_file() and (project_dir.resolve() in cand.parents):
                    suf = cand.suffix.lower()
                    if suf in (".h", ".hpp"):
                        if cand.parent not in inc_dirs:
                            inc_dirs.append(cand.parent)
                    elif cand not in seen_files:
                        seen_files.add(cand)
                        if suf == ".swift":
                            swift_sources.append(cand)
                        else:
                            c_sources.append(cand)
                    break

    # Prevent duplicate `_main` if Swift sources declare `@main` / `@UIApplicationMain` alongside a legacy `main.m`
    if swift_sources and any(p.stem.lower() == "main" for p in c_sources):
        swift_has_entry = False
        entry_re = re.compile(r"(?m)^\s*@(?:main|UIApplicationMain)\b")
        for sw_p in swift_sources:
            try:
                if entry_re.search(sw_p.read_text(encoding="utf-8", errors="ignore")):
                    swift_has_entry = True
                    break
            except OSError:
                pass
        if swift_has_entry:
            c_sources = [p for p in c_sources if p.stem.lower() != "main"]

    return c_sources, swift_sources, inc_dirs


def _scan_swift_imported_frameworks(
    swift_files: Sequence[Path],
    *,
    ios_sdk: Path | None,
    excluded_modules: set[str],
) -> list[str]:
    """Scan `import <Framework>` declarations across Swift files to auto-populate linker `-framework` flags (F54)."""
    import_re = re.compile(
        r"(?m)^\s*(?:@preconcurrency\s+)?(?:@_exported\s+)?import\s+"
        r"(?:(?:struct|class|enum|protocol|func|var|let|typealias)\s+)?"
        r"([A-Za-z_][A-Za-z0-9_]*)"
    )
    sdk_fw_root = (ios_sdk / "System" / "Library" / "Frameworks") if (ios_sdk is not None and ios_sdk.is_dir()) else None
    found: list[str] = []
    skip = {"Swift", "Darwin", "Dispatch", "ObjectiveC", "_Concurrency", "Flutter", "App"} | excluded_modules

    for sf in swift_files:
        try:
            txt = sf.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for m in import_re.finditer(txt):
            mod = m.group(1).strip()
            if mod in skip or mod in found:
                continue
            if sdk_fw_root is not None and sdk_fw_root.is_dir():
                if (sdk_fw_root / f"{mod}.framework").is_dir():
                    found.append(mod)
            elif mod in _STANDARD_IOS_FRAMEWORKS:
                found.append(mod)
    return found


def _discover_runner_entitlements(project_dir: Path, runner_dir: Path, build_mode: str) -> str:
    """Auto-discover upstream `ios/Runner/*.entitlements` when `entitlements_path` is not explicitly set (F54)."""
    pbxproj = project_dir / "ios" / "Runner.xcodeproj" / "project.pbxproj"
    ios_dir = project_dir / "ios"
    if pbxproj.is_file():
        pbx_txt = pbxproj.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r'CODE_SIGN_ENTITLEMENTS\s*=\s*"?([^";\n]+\.entitlements)"?\s*;', pbx_txt):
            rel = m.group(1).strip()
            if "$" in rel:
                continue
            for base in (ios_dir, runner_dir):
                cand = (base / rel).resolve()
                if cand.is_file():
                    return str(cand)

    names = (
        ("RunnerRelease.entitlements", "Runner.entitlements")
        if build_mode != "debug"
        else ("RunnerProfile.entitlements", "RunnerDebug.entitlements", "Runner.entitlements")
    )
    for name in names:
        cand = runner_dir / name
        if cand.is_file():
            return str(cand.resolve())
    return ""


def build_flutter_ios(
    *,
    project_dir: str | Path = ".",
    flutter_sdk: str = "",
    build_mode: str = "release",
    target: str = "lib/main.dart",
    app_name: str = "",
    bundle_id: str = "",
    version: str = "",
    short_version: str = "",
    min_ios_version: str = "16.0",
    icon_path: str = "",
    ios_gen_snapshot: str = "",
    gen_snapshot_url: str = "",
    gen_snapshot_sha256: str = "",
    gen_snapshot_repo: str = DEFAULT_GEN_SNAPSHOT_REPO,
    flutter_storage_base_url: str = "",
    tool_cache_dir: str = "",
    dart_defines: Sequence[str] = (),
    tree_shake_icons: bool = True,
    strip_symbols: bool = True,
    codesign_identity: str = "adhoc",
    p12_file: str = "",
    p12_base64: str = "",
    p12_password: str = "",
    windows_cert_thumbprint: str = "",
    mobileprovision_file: str = "",
    mobileprovision_base64: str = "",
    entitlements_path: str = "",
    output_dir: str = "dist-flutter-ios",
    ipa_out: str = "",
    check_linkage: bool = True,
    enable_native_assets: bool = True,
    auto_build_gen_snapshot: str | bool = "auto",
    work_dir: Path | None = None,
) -> dict[str, Any]:
    """End-to-end zero-Mac Flutter iOS build producing a signed `.ipa` (F37-F43, F52-F54)."""
    proj = Path(os.path.abspath(str(project_dir)))
    if not proj.is_dir():
        raise FileNotFoundError(f"Flutter project directory not found: {proj}")
    mode = (build_mode or "release").strip().lower()
    if mode not in _BUILD_MODE_BUCKETS:
        raise ValueError(f"Unsupported Flutter build-mode: {build_mode!r}")

    wd = work_dir or get_work_dir(prefix="flutter-ios-", register_scrub=True)
    sdk_root = locate_flutter_sdk(flutter_sdk)
    tools = locate_flutter_host_tools(sdk_root, build_mode=mode)
    meta = _infer_runner_metadata(
        proj,
        app_name=app_name,
        bundle_id=bundle_id,
        version=version,
        short_version=short_version,
    )
    eff_min_ios = _infer_project_min_ios_version(proj, min_ios_version)
    if eff_min_ios != min_ios_version:
        log_info(f"Auto-upgraded iOS deployment target from {min_ios_version} to {eff_min_ios} (from Xcode project config).")

    ios_sdk_env = os.environ.get("IPHONEOS_SDKROOT", "").strip() or os.environ.get("SDKROOT", "").strip()
    ios_sdk = Path(ios_sdk_env) if ios_sdk_env and Path(ios_sdk_env).is_dir() else None
    ensure_ios_sdk_backgroundtasks_tbd(ios_sdk)

    # 1. Stage Flutter.xcframework from GCS
    flutter_xcfw = fetch_flutter_xcframework(
        tools.engine_version,
        build_mode=mode,
        cache_dir=tool_cache_dir or None,
        mirror_base=flutter_storage_base_url,
    )
    flutter_slice = resolve_xcframework_slice(flutter_xcfw, platform="ios", arch="arm64", simulator=False)

    fw_stage = wd / "frameworks"
    fw_stage.mkdir(parents=True, exist_ok=True)
    clang = _find_ios_clang(cxx=False)
    clangxx = _find_ios_clang(cxx=True)

    # 2. F53: Run Dart Native Assets (`hook/build.dart` + `code_assets`) BEFORE kernel compilation
    if enable_native_assets:
        native_assets_res = run_dart_native_assets_build_hooks(
            tools,
            project_dir=proj,
            work_dir=wd,
            frameworks_out_dir=fw_stage,
            build_mode=mode,
            bundle_id=meta["bundle_id"],
            version=meta["short_version"],
            min_ios_version=eff_min_ios,
            ios_sdk=ios_sdk,
            clang_bin=clang,
            clangxx_bin=clangxx,
        )
    else:
        native_assets_res = NativeAssetsBuildResult(
            assets=(),
            embedded_frameworks=(),
            force_load_archives=(),
            native_assets_yaml=None,
            manifest_json={},
        )

    # 3. Prepare F39 federated Dart plugin registrant, compile app.dill and Flutter assets
    entry_path = (proj / target).resolve()
    if not entry_path.is_file():
        raise FileNotFoundError(f"Flutter entry Dart target not found: {entry_path}")
    dill_path = wd / "app.dill"
    registrant_res = prepare_dart_plugin_registrant(
        project_dir=proj,
        entry_dart=entry_path,
        wrap_entrypoint=True,
    )
    compile_kernel_dill(
        tools,
        project_dir=proj,
        entry_dart=registrant_res.effective_entry_dart,
        output_dill=dill_path,
        build_mode=mode,
        dart_defines=dart_defines,
        dart_plugin_registrant=registrant_res.registrant_path,
        auto_dart_plugin_registrant=False,
        native_assets_yaml=native_assets_res.native_assets_yaml,
    )
    assets_dir = wd / "flutter_assets"
    build_flutter_assets(
        proj,
        assets_dir,
        tools=tools,
        tree_shake_icons=tree_shake_icons,
        native_assets_manifest=native_assets_res.manifest_json,
    )

    # 4. Build App.framework (Release/Profile AOT or Debug JIT)
    if mode in ("release", "profile"):
        runner = resolve_ios_gen_snapshot(
            tools.engine_version,
            explicit_path=ios_gen_snapshot,
            gen_snapshot_url=gen_snapshot_url,
            gen_snapshot_sha256=gen_snapshot_sha256,
            companion_repo=gen_snapshot_repo,
            tool_cache_dir=tool_cache_dir or None,
            flutter_engine_cache_dir=flutter_xcfw.parent,
            build_mode=mode,
            auto_build_gen_snapshot=auto_build_gen_snapshot,
            flutter_sdk=sdk_root,
        )
        app_fw = compile_aot_app_framework(
            dill_path=dill_path,
            flutter_assets_dir=assets_dir,
            output_dir=fw_stage,
            gen_snapshot=runner,
            bundle_id=meta["bundle_id"],
            version=meta["short_version"],
            min_ios_version=eff_min_ios,
            ios_sdk=ios_sdk,
        )
    else:
        vm_snap = flutter_xcfw.parent / "vm_snapshot_data"
        iso_snap = flutter_xcfw.parent / "isolate_snapshot_data"
        app_fw = build_debug_jit_app_framework(
            dill_path=dill_path,
            flutter_assets_dir=assets_dir,
            output_dir=fw_stage,
            bundle_id=meta["bundle_id"],
            version=meta["short_version"],
            min_ios_version=eff_min_ios,
            ios_sdk=ios_sdk,
            vm_snapshot_data=vm_snap if vm_snap.is_file() else None,
            isolate_snapshot_data=iso_snap if iso_snap.is_file() else None,
        )

    # 5. Pre-compile xcassets (with GeneratedAssetSymbols.swift codegen), .xcstrings, .lproj, .storyboard, .xib (F54)
    runner_dir = proj / "ios" / "Runner"
    if not runner_dir.is_dir():
        raise FlutterIosBuildError(f"Upstream Flutter ios/Runner directory not found: {runner_dir}")

    gen_dir = wd / "generated"
    gen_dir.mkdir(parents=True, exist_ok=True)
    res_stage = wd / "resources"
    res_stage.mkdir(parents=True, exist_ok=True)
    generated_asset_swift_files: list[Path] = []

    for xcassets in sorted(p for p in runner_dir.rglob("*.xcassets") if p.is_dir()):
        from src.xcassets_compiler import compile_xcassets

        xc_res = compile_xcassets(xcassets, res_stage, platform="ios", codegen_dir=gen_dir)
        gen_sw = str(xc_res.get("generated_swift_path") or "").strip()
        if gen_sw and Path(gen_sw).is_file():
            generated_asset_swift_files.append(Path(gen_sw).resolve())

    for xcstrings in sorted(p for p in runner_dir.rglob("*.xcstrings") if p.is_file()):
        from src.xcassets_compiler import compile_xcstrings

        compile_xcstrings(xcstrings, res_stage)

    for lproj in sorted(p for p in runner_dir.glob("*.lproj") if p.is_dir()):
        dst_lproj = res_stage / lproj.name
        dst_lproj.mkdir(parents=True, exist_ok=True)
        for item in sorted(lproj.iterdir()):
            if item.is_file() and item.suffix.lower() not in (".storyboard", ".xib"):
                shutil.copy2(item, dst_lproj / item.name)

    for ib_file in sorted(
        p for p in runner_dir.rglob("*") if p.is_file() and p.suffix.lower() in (".storyboard", ".xib")
    ):
        from src.apple_asset_compilers import compile_ib_asset

        ib_out = (res_stage / ib_file.parent.name) if ib_file.parent.name.endswith(".lproj") else res_stage
        ib_out.mkdir(parents=True, exist_ok=True)
        compile_ib_asset(ib_file, ib_out, module_name=meta["app_name"], platform="ios")
        if ib_out != res_stage:
            # Also mirror compiled LaunchScreen/Main at top-level bundle root for UILaunchStoryboardName lookup
            compile_ib_asset(ib_file, res_stage, module_name=meta["app_name"], platform="ios")

    # 6. Discover & compile native plugins (SwiftPM 3.44+, .podspec ObjC + Swift, Cargokit Rust FFI)
    plugins = discover_flutter_plugins(proj)
    _reg_h, reg_m = generate_plugin_registrant_m(plugins, gen_dir)

    obj_dir = wd / "obj"
    obj_dir.mkdir(parents=True, exist_ok=True)
    swift_mod_dir = wd / "swift-modules"
    swift_mod_dir.mkdir(parents=True, exist_ok=True)
    base_flags = _ios_clang_base_flags(clang, ios_sdk=ios_sdk, min_ios_version=eff_min_ios)
    cxx_base_flags = _ios_clang_base_flags(clangxx, ios_sdk=ios_sdk, min_ios_version=eff_min_ios)

    compiled_objs: list[Path] = []
    force_load_libs: list[Path] = list(native_assets_res.force_load_archives)
    plugin_frameworks: list[str] = ["UIKit", "Foundation", "CoreGraphics", "QuartzCore", "Metal"]
    for na_fw in native_assets_res.embedded_frameworks:
        if na_fw.stem not in plugin_frameworks:
            plugin_frameworks.append(na_fw.stem)
    plugin_weak_frameworks: list[str] = []
    plugin_libraries: list[str] = []
    extra_fw_dirs: list[Path] = [flutter_slice.slice_dir, fw_stage]
    extra_inc_dirs: list[Path] = [gen_dir, swift_mod_dir]
    embed_fw_paths: list[Path] = [
        flutter_slice.library_path,
        app_fw,
        *native_assets_res.embedded_frameworks,
    ]
    plugin_module_names: set[str] = set()
    has_swift_units = False
    swiftc_bin: str | None = None

    def _require_ios_swiftc() -> str:
        nonlocal swiftc_bin
        if swiftc_bin is not None:
            return swiftc_bin
        found = which_linux_tool("ios-arm64-swiftc") or shutil.which("ios-arm64-swiftc")
        if not found and sys.platform == "darwin":
            found = shutil.which("swiftc")
        if not found:
            raise FlutterIosBuildError(
                "Project uses Swift sources (AppDelegate.swift / SwiftUI / Swift plugin) but 'ios-arm64-swiftc' is not on PATH. "
                "Run actions/setup with enable-ios='true' and install-swift='true'."
            )
        swiftc_bin = found
        return found

    def _swiftc_target_flags(sw_exe: str) -> list[str]:
        flags = ["-target", f"arm64-apple-ios{eff_min_ios}"]
        if Path(sw_exe).stem == "swiftc" and ios_sdk is not None and ios_sdk.is_dir():
            flags.extend(["-sdk", str(ios_sdk)])
        return flags

    for plugin in plugins:
        if plugin.kind == "cargokit":
            static_a = compile_cargokit_rust_crate(
                plugin,
                target_dir=wd / "cargo-target" / plugin.name,
                release=(mode != "debug"),
            )
            force_load_libs.append(static_a)
            cargokit_fw_name = (
                plugin.rust_lib_name or plugin.rust_crate_name or plugin.name
            ).replace("-", "_")
            cargokit_fw = build_cargokit_dylib_framework(
                static_a,
                framework_name=cargokit_fw_name,
                output_dir=fw_stage,
                bundle_id=f"{meta['bundle_id']}.{cargokit_fw_name}",
                version=meta["short_version"],
                min_ios_version=eff_min_ios,
                ios_sdk=ios_sdk,
                clang_bin=clang,
            )
            embed_fw_paths.append(cargokit_fw)
            continue

        for fw in plugin.frameworks:
            if fw not in plugin_frameworks:
                plugin_frameworks.append(fw)
        for wfw in plugin.weak_frameworks:
            if wfw not in plugin_weak_frameworks:
                plugin_weak_frameworks.append(wfw)
        for lib in plugin.libraries:
            if lib not in plugin_libraries:
                plugin_libraries.append(lib)
        for inc in plugin.include_dirs:
            if inc not in extra_inc_dirs:
                extra_inc_dirs.append(inc)
        for vfw in plugin.vendored_frameworks:
            if vfw.suffix.lower() == ".xcframework":
                sl = resolve_xcframework_slice(vfw, platform="ios", arch="arm64", simulator=False)
                extra_fw_dirs.append(sl.slice_dir)
                embed_fw_paths.append(sl.library_path)
            elif vfw.suffix.lower() == ".framework":
                extra_fw_dirs.append(vfw.parent)
                embed_fw_paths.append(vfw)

        plugin_c_files = [s for s in plugin.source_files if s.suffix.lower() != ".swift"]
        plugin_swift_files = [s for s in plugin.source_files if s.suffix.lower() == ".swift"]

        for idx, src in enumerate(plugin_c_files):
            is_cxx = src.suffix.lower() in (".mm", ".cpp", ".cc", ".cxx")
            compiler = clangxx if is_cxx else clang
            cflags = cxx_base_flags if is_cxx else base_flags
            out_o = obj_dir / f"plugin_{plugin.name}_{idx}_{src.stem}.o"
            c_cmd = [
                compiler,
                *cflags,
                "-fobjc-arc",
                "-fmodules",
                f"-F{flutter_slice.slice_dir}",
                *[f"-I{d}" for d in plugin.include_dirs],
                "-c",
                str(src),
                "-o",
                str(out_o),
            ]
            run_cmd(c_cmd)
            compiled_objs.append(out_o)

        if plugin_swift_files:
            sw_exe = _require_ios_swiftc()
            has_swift_units = True
            pmod = re.sub(r"[^A-Za-z0-9_]", "_", plugin.module_name or plugin.name)
            plugin_module_names.add(pmod)
            for auto_fw in _scan_swift_imported_frameworks(
                plugin_swift_files, ios_sdk=ios_sdk, excluded_modules=plugin_module_names
            ):
                if auto_fw not in plugin_frameworks:
                    plugin_frameworks.append(auto_fw)
            pmod_o = obj_dir / f"plugin_swift_{pmod}.o"
            pmod_swiftmod = swift_mod_dir / f"{pmod}.swiftmodule"
            pmod_objc_hdr = swift_mod_dir / f"{pmod}-Swift.h"
            pmod_cmd = [
                sw_exe,
                *_swiftc_target_flags(sw_exe),
                "-parse-as-library",
                "-whole-module-optimization",
                "-module-name",
                pmod,
                "-emit-module",
                "-emit-module-path",
                str(pmod_swiftmod),
                "-emit-objc-header",
                "-emit-objc-header-path",
                str(pmod_objc_hdr),
                "-emit-object",
                *[f"-F{d}" for d in dict.fromkeys(extra_fw_dirs)],
                f"-I{swift_mod_dir}",
                *[f"-I{d}" for d in plugin.include_dirs],
                *[arg for inc_d in plugin.include_dirs for arg in ("-Xcc", f"-I{inc_d}")],
                *[str(s) for s in plugin_swift_files],
                "-o",
                str(pmod_o),
            ]
            run_cmd(pmod_cmd)
            compiled_objs.append(pmod_o)
            # Emit Clang modulemap shim if GeneratedPluginRegistrant.m uses `@import <pmod>;`
            pmod_map_dir = swift_mod_dir / pmod
            pmod_map_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(pmod_objc_hdr, pmod_map_dir / f"{pmod}.h")
            (pmod_map_dir / "module.modulemap").write_text(
                f'module {pmod} {{\n  header "{pmod}.h"\n  export *\n}}\n',
                encoding="utf-8",
                newline="\n",
            )

    # Compile GeneratedPluginRegistrant.m
    reg_o = obj_dir / "GeneratedPluginRegistrant.o"
    run_cmd(
        [
            clang,
            *base_flags,
            "-fobjc-arc",
            "-fmodules",
            f"-F{flutter_slice.slice_dir}",
            *[f"-I{d}" for d in dict.fromkeys(extra_inc_dirs)],
            "-c",
            str(reg_m),
            "-o",
            str(reg_o),
        ]
    )
    compiled_objs.append(reg_o)

    # 7. Cross-compile upstream ios/Runner/**/* C/ObjC/SwiftUI hybrid host sources (F54)
    runner_c_sources, runner_swift_sources, runner_inc_dirs = _discover_runner_sources_recursive(
        proj, runner_dir
    )
    for r_inc in runner_inc_dirs:
        if r_inc not in extra_inc_dirs:
            extra_inc_dirs.append(r_inc)
    if runner_swift_sources:
        for gen_sw in generated_asset_swift_files:
            if gen_sw not in runner_swift_sources:
                runner_swift_sources.append(gen_sw)

    for idx, src in enumerate(runner_c_sources):
        is_cxx = src.suffix.lower() in (".mm", ".cpp", ".cc", ".cxx")
        compiler = clangxx if is_cxx else clang
        cflags = cxx_base_flags if is_cxx else base_flags
        out_o = obj_dir / f"runner_{idx}_{src.stem}.o"
        run_cmd(
            [
                compiler,
                *cflags,
                "-fobjc-arc",
                "-fmodules",
                f"-F{flutter_slice.slice_dir}",
                *[f"-I{d}" for d in dict.fromkeys(extra_inc_dirs)],
                "-c",
                str(src),
                "-o",
                str(out_o),
            ]
        )
        compiled_objs.append(out_o)

    if runner_swift_sources:
        sw_exe = _require_ios_swiftc()
        has_swift_units = True
        for auto_fw in _scan_swift_imported_frameworks(
            runner_swift_sources,
            ios_sdk=ios_sdk,
            excluded_modules=plugin_module_names | {meta["app_name"]},
        ):
            if auto_fw not in plugin_frameworks:
                plugin_frameworks.append(auto_fw)

        swift_o = obj_dir / "runner_swift.o"
        bridging = runner_dir / "Runner-Bridging-Header.h"
        if not bridging.is_file():
            alt_bridging = next(iter(sorted(runner_dir.rglob("*-Bridging-Header.h"))), None)
            if alt_bridging is not None:
                bridging = alt_bridging
        sw_cmd = [
            sw_exe,
            *_swiftc_target_flags(sw_exe),
            "-parse-as-library",
            "-whole-module-optimization",
            "-module-name",
            re.sub(r"[^A-Za-z0-9_]", "_", meta["app_name"]) or "Runner",
            *[f"-F{d}" for d in dict.fromkeys(extra_fw_dirs)],
            *[f"-I{d}" for d in dict.fromkeys(extra_inc_dirs)],
            *[arg for inc_d in dict.fromkeys(runner_inc_dirs) for arg in ("-Xcc", f"-I{inc_d}")],
            "-Xcc",
            f"-I{gen_dir}",
            "-c",
            *[str(s) for s in runner_swift_sources],
            "-o",
            str(swift_o),
        ]
        if bridging.is_file():
            sw_cmd.extend(["-import-objc-header", str(bridging)])
        log_info(
            f"Compiling {len(runner_swift_sources)} iOS Swift/SwiftUI source file(s) (target=ios{eff_min_ios})..."
        )
        run_cmd(sw_cmd)
        compiled_objs.append(swift_o)

    # 8. Link Runner ARM64 Mach-O executable (via ios-arm64-swiftc when Swift/SwiftUI is active, else clang)
    runner_bin = wd / meta["app_name"]
    dedup_fw_dirs = list(dict.fromkeys(extra_fw_dirs))
    dedup_fws = [fw for fw in dict.fromkeys(plugin_frameworks) if fw not in ("Flutter", "App")]
    dedup_weak_fws = [wfw for wfw in dict.fromkeys(plugin_weak_frameworks) if wfw not in dedup_fws]

    if has_swift_units:
        sw_exe = _require_ios_swiftc()
        link_cmd = [
            sw_exe,
            *_swiftc_target_flags(sw_exe),
            "-Xlinker",
            "-rpath",
            "-Xlinker",
            "/usr/lib/swift",
            "-Xlinker",
            "-rpath",
            "-Xlinker",
            "@executable_path/Frameworks",
            *[f"-F{d}" for d in dedup_fw_dirs],
            *[str(o) for o in compiled_objs],
            *[arg for lib in force_load_libs for arg in ("-Xlinker", "-force_load", "-Xlinker", str(lib))],
            "-framework",
            "Flutter",
            "-framework",
            "App",
            *[arg for fw in dedup_fws for arg in ("-framework", fw)],
            *[arg for wfw in dedup_weak_fws for arg in ("-Xlinker", "-weak_framework", "-Xlinker", wfw)],
            *[f"-l{lib}" for lib in dict.fromkeys(plugin_libraries)],
            "-o",
            str(runner_bin),
        ]
    else:
        link_cmd = [
            clang,
            *base_flags,
            "-fobjc-arc",
            "-Wl,-rpath,@executable_path/Frameworks",
            *[f"-F{d}" for d in dedup_fw_dirs],
            *[str(o) for o in compiled_objs],
            *[arg for lib in force_load_libs for arg in ("-Wl,-force_load", str(lib))],
            "-framework",
            "Flutter",
            "-framework",
            "App",
            *[arg for fw in dedup_fws for arg in ("-framework", fw)],
            *[arg for wfw in dedup_weak_fws for arg in ("-weak_framework", wfw)],
            *[f"-l{lib}" for lib in dict.fromkeys(plugin_libraries)],
            "-o",
            str(runner_bin),
        ]
    run_cmd(link_cmd)
    ensure_executable([runner_bin])
    align_macho64_linkedit_stroff_file(runner_bin)

    # 9. Prepare expanded Info.plist, PrivacyInfo.xcprivacy, entitlements, and package signed .ipa
    runner_plist_src = runner_dir / "Info.plist"
    expanded_plist_path = ""
    if runner_plist_src.is_file():
        plist_data = plistlib.loads(runner_plist_src.read_bytes())
        vars_map = {
            "PRODUCT_BUNDLE_IDENTIFIER": meta["bundle_id"],
            "PRODUCT_NAME": meta["app_name"],
            "EXECUTABLE_NAME": meta["app_name"],
            "FLUTTER_BUILD_NAME": meta["short_version"],
            "FLUTTER_BUILD_NUMBER": meta["version"],
            "DEVELOPMENT_LANGUAGE": "en",
        }
        expanded = _expand_ios_plist_vars(plist_data, vars_map)
        expanded["CFBundleExecutable"] = meta["app_name"]
        expanded["CFBundleIdentifier"] = meta["bundle_id"]
        expanded["CFBundleShortVersionString"] = meta["short_version"]
        expanded["CFBundleVersion"] = meta["version"]
        expanded["MinimumOSVersion"] = eff_min_ios
        expanded.setdefault("UILaunchScreen", {})
        dst_plist = wd / "Info.plist"
        dst_plist.write_bytes(plistlib.dumps(expanded, fmt=plistlib.FMT_XML, sort_keys=True))
        expanded_plist_path = str(dst_plist)

    eff_icon = icon_path.strip()
    if not eff_icon:
        discovered_icon = discover_flutter_ios_icon(proj)
        if discovered_icon is not None:
            eff_icon = str(discovered_icon)

    privacy_src = runner_dir / "PrivacyInfo.xcprivacy"
    eff_privacy = str(privacy_src.resolve()) if privacy_src.is_file() else ""
    eff_entitlements = entitlements_path.strip() or _discover_runner_entitlements(proj, runner_dir, mode)

    fw_list_str = "\n".join(str(p) for p in dict.fromkeys(embed_fw_paths))
    pkg_res = package_ios(
        app_name=meta["app_name"],
        bundle_id=meta["bundle_id"],
        display_name=meta["display_name"],
        version=meta["version"],
        short_version=meta["short_version"],
        min_ios_version=eff_min_ios,
        arm64_binary=str(runner_bin),
        icon_path=eff_icon,
        info_plist_path=expanded_plist_path,
        privacy_manifest_path=eff_privacy,
        resources_dir=str(res_stage),
        frameworks_dir=fw_list_str,
        strip_symbols=strip_symbols,
        codesign_identity=codesign_identity,
        p12_file=p12_file,
        p12_base64=p12_base64,
        p12_password=p12_password,
        windows_cert_thumbprint=windows_cert_thumbprint,
        mobileprovision_file=mobileprovision_file,
        mobileprovision_base64=mobileprovision_base64,
        entitlements_path=eff_entitlements,
        output_dir=output_dir,
        ipa_out=ipa_out,
        check_linkage=check_linkage,
        work_dir=wd,
    )
    app_path = Path(str(pkg_res["app-path"]))
    align_bundle_machos(app_path)

    return {
        "ipa-path": str(pkg_res.get("ipa-path", "")),
        "app-path": str(app_path),
        "engine-version": tools.engine_version,
        "build-mode": mode,
        "flutter-xcframework-path": str(flutter_xcfw),
        "app-framework-path": str(app_fw),
        "plugins-count": str(len(plugins)),
        "dart-plugins-count": str(len(registrant_res.plugins)),
        "native-assets-count": str(len(native_assets_res.assets)),
    }


def _parse_multi_defines(raw: str) -> list[str]:
    out: list[str] = []
    for line in raw.replace(",", "\n").splitlines():
        tok = line.strip()
        if tok:
            out.append(tok)
    return out


def run() -> dict[str, Any]:
    """GitHub Action & `src.cli` entrypoint for `build-flutter-ios`."""
    raw_repo = get_input("gen-snapshot-repo", "").strip()
    result = build_flutter_ios(
        project_dir=get_input("project-dir", "."),
        flutter_sdk=get_input("flutter-sdk", ""),
        build_mode=get_input("build-mode", "release"),
        target=get_input("target", "lib/main.dart"),
        app_name=get_input("app-name", ""),
        bundle_id=get_input("bundle-id", ""),
        version=get_input("version", ""),
        short_version=get_input("short-version", ""),
        min_ios_version=get_input("min-ios-version", "16.0"),
        ios_gen_snapshot=get_input("ios-gen-snapshot", ""),
        gen_snapshot_url=get_input("gen-snapshot-url", ""),
        gen_snapshot_sha256=get_input("gen-snapshot-sha256", ""),
        gen_snapshot_repo=raw_repo if raw_repo else DEFAULT_GEN_SNAPSHOT_REPO,
        flutter_storage_base_url=get_input("flutter-storage-base-url", ""),
        tool_cache_dir=get_input("tool-cache-dir", ""),
        dart_defines=_parse_multi_defines(get_input("dart-defines", "")),
        tree_shake_icons=get_bool_input("tree-shake-icons", True),
        strip_symbols=get_bool_input("strip-symbols", True),
        codesign_identity=get_input("codesign-identity", "adhoc"),
        p12_file=get_input("p12-file", ""),
        p12_base64=get_input("p12-base64", ""),
        p12_password=get_input("p12-password", ""),
        windows_cert_thumbprint=get_input("windows-cert-thumbprint", ""),
        mobileprovision_file=get_input("mobileprovision-file", ""),
        mobileprovision_base64=get_input("mobileprovision-base64", ""),
        entitlements_path=get_input("entitlements-path", ""),
        output_dir=get_input("output-dir", "dist-flutter-ios"),
        ipa_out=get_input("ipa-out", ""),
        check_linkage=get_bool_input("check-linkage", True),
        enable_native_assets=get_bool_input("enable-native-assets", True),
        auto_build_gen_snapshot=get_input("auto-build-gen-snapshot", "auto"),
    )
    for key, val in result.items():
        set_github_output(key, str(val))
    log_info(f"Built Flutter iOS IPA ({result['build-mode']}): {result['ipa-path']}")
    return result


def main(argv: list[str] | None = None) -> int:
    """Standalone CLI entrypoint (`python -m src.flutter_ios_builder`)."""
    parser = argparse.ArgumentParser(
        description="Zero-Mac Flutter iOS AOT/JIT cross-builder and .ipa packager"
    )
    parser.add_argument("--project-dir", default=".")
    parser.add_argument("--flutter-sdk", default="")
    parser.add_argument("--build-mode", default="release", choices=["release", "profile", "debug"])
    parser.add_argument("--target", default="lib/main.dart")
    parser.add_argument("--app-name", default="")
    parser.add_argument("--bundle-id", default="")
    parser.add_argument("--version", default="")
    parser.add_argument("--short-version", default="")
    parser.add_argument("--min-ios-version", default="16.0")
    parser.add_argument("--ios-gen-snapshot", "--gen-snapshot-bin", dest="ios_gen_snapshot", default="")
    parser.add_argument("--gen-snapshot-url", default="")
    parser.add_argument("--gen-snapshot-sha256", default="")
    parser.add_argument("--gen-snapshot-repo", default=DEFAULT_GEN_SNAPSHOT_REPO)
    parser.add_argument("--flutter-storage-base-url", default="")
    parser.add_argument("--tool-cache-dir", default="")
    parser.add_argument("--dart-define", action="append", default=[])
    parser.add_argument("--no-tree-shake-icons", action="store_true")
    parser.add_argument("--no-strip", action="store_true")
    parser.add_argument("--no-native-assets", action="store_true")
    parser.add_argument("--auto-build-gen-snapshot", default="auto")
    parser.add_argument("--codesign-identity", default="adhoc")
    parser.add_argument("--p12-file", default="")
    parser.add_argument("--mobileprovision-file", default="")
    parser.add_argument("--entitlements-path", default="")
    parser.add_argument("--output-dir", default="dist-flutter-ios")
    parser.add_argument("--ipa-out", default="")
    parser.add_argument("--no-check-linkage", action="store_true")
    args = parser.parse_args(argv)

    try:
        res = build_flutter_ios(
            project_dir=args.project_dir,
            flutter_sdk=args.flutter_sdk,
            build_mode=args.build_mode,
            target=args.target,
            app_name=args.app_name,
            bundle_id=args.bundle_id,
            version=args.version,
            short_version=args.short_version,
            min_ios_version=args.min_ios_version,
            ios_gen_snapshot=args.ios_gen_snapshot,
            gen_snapshot_url=args.gen_snapshot_url,
            gen_snapshot_sha256=args.gen_snapshot_sha256,
            gen_snapshot_repo=args.gen_snapshot_repo,
            flutter_storage_base_url=args.flutter_storage_base_url,
            tool_cache_dir=args.tool_cache_dir,
            dart_defines=args.dart_define,
            tree_shake_icons=not args.no_tree_shake_icons,
            strip_symbols=not args.no_strip,
            codesign_identity=args.codesign_identity,
            p12_file=args.p12_file,
            mobileprovision_file=args.mobileprovision_file,
            entitlements_path=args.entitlements_path,
            output_dir=args.output_dir,
            ipa_out=args.ipa_out,
            check_linkage=not args.no_check_linkage,
            enable_native_assets=not args.no_native_assets,
            auto_build_gen_snapshot=args.auto_build_gen_snapshot,
        )
        print(json.dumps(res, indent=2))
        return 0
    except Exception as exc:
        log_error(str(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

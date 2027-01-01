# SPDX-License-Identifier: Apache-2.0
"""Engine-pinned Linux host -> iOS ARM64 Dart AOT `gen_snapshot` builder & release packager (F52).

Builds native Linux (`x86_64` and `aarch64`) ELF `gen_snapshot` binaries targeting iOS ARM64
(`DART_TARGET_OS_MACOS` + `DART_TARGET_OS_MACOS_IOS`, `SIMARM64`) for any Flutter engine commit
(including Flutter 3.50.2 `243fd893673d44defeb76ee3f6d310a5f386b419`) without macOS or full 30 GB
Flutter Skia/Impeller checkouts by compiling standalone `dart-lang/sdk` `runtime/bin:gen_snapshot`
at the exact `dart_revision` pinned by the Flutter engine `DEPS`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Sequence

from src.common import (
    ensure_executable,
    get_host_arch,
    http_request_with_retry,
    log_info,
    log_warn,
    run_cmd,
    validate_https_url,
)

_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
_DART_REV_RE = re.compile(r"""['"]dart_revision['"]\s*:\s*['"]([0-9a-fA-F]{40})['"]""")


def parse_dart_revision_from_deps_text(deps_text: str) -> str:
    """Extract the 40-char `dart_revision` SHA from a Flutter `DEPS` file."""
    m = _DART_REV_RE.search(deps_text)
    if not m:
        raise ValueError("Unable to locate 'dart_revision' 40-hex commit in Flutter DEPS text.")
    return m.group(1).lower()


def resolve_dart_revision_for_engine(
    engine_version: str,
    *,
    flutter_sdk: str | Path | None = None,
) -> str:
    """Resolve the exact `dart-lang/sdk` git revision corresponding to a Flutter engine commit."""
    eng = engine_version.strip().lower()
    if not _HEX_SHA_RE.fullmatch(eng):
        raise ValueError(f"Invalid Flutter engine commit hash: {engine_version!r}")

    if flutter_sdk is not None and str(flutter_sdk).strip():
        sdk_root = Path(flutter_sdk).resolve()
        eng_file = sdk_root / "bin" / "internal" / "engine.version"
        dart_rev_file = sdk_root / "bin" / "cache" / "dart-sdk" / "revision"
        if (
            eng_file.is_file()
            and dart_rev_file.is_file()
            and eng_file.read_text(encoding="utf-8").strip().lower() == eng
        ):
            rev = dart_rev_file.read_text(encoding="utf-8").strip().lower()
            if _HEX_SHA_RE.fullmatch(rev):
                return rev

    deps_urls = (
        f"https://raw.githubusercontent.com/flutter/flutter/{eng}/DEPS",
        f"https://raw.githubusercontent.com/flutter/flutter/{eng}/engine/src/flutter/DEPS",
        f"https://raw.githubusercontent.com/flutter/engine/{eng}/DEPS",
    )
    last_err = ""
    for url in deps_urls:
        try:
            validate_https_url(url, "flutter-deps-url")
            with http_request_with_retry(url, timeout=30.0, max_retries=2) as resp:
                body = resp.read().decode("utf-8", errors="replace")
            return parse_dart_revision_from_deps_text(body)
        except Exception as exc:
            last_err = str(exc)
    raise RuntimeError(
        f"Failed to resolve dart_revision for Flutter engine {eng}: {last_err}"
    )


def patch_dart_runtime_build_gn_for_ios_target(build_gn_text: str) -> str:
    """Patch `dart-lang/sdk/runtime/BUILD.gn` `config("dart_os_config")` so Linux host builds
    emit iOS Mach-O ARM64 AOT snapshots (`DART_TARGET_OS_MACOS` + `DART_TARGET_OS_MACOS_IOS`)."""
    if "APPLE_CROSS_FORCE_IOS_TARGET_OS" in build_gn_text:
        return build_gn_text

    pattern = re.compile(
        r'(config\(\s*"dart_os_config"\s*\)\s*\{.*?else\s+if\s*\(\s*target_os\s*==\s*"linux"\s*\)\s*\{\s*)'
        r'defines\s*\+=\s*\[\s*"DART_TARGET_OS_LINUX"\s*\]',
        flags=re.DOTALL,
    )
    replacement = (
        r'\1# APPLE_CROSS_FORCE_IOS_TARGET_OS\n'
        r'    defines += [ "DART_TARGET_OS_MACOS", "DART_TARGET_OS_MACOS_IOS" ]'
    )
    patched, count = pattern.subn(replacement, build_gn_text, count=1)
    if count == 0:
        raise ValueError('Could not locate `config("dart_os_config")` `DART_TARGET_OS_LINUX` block in runtime/BUILD.gn')
    return patched


def ensure_depot_tools(work_dir: Path) -> Path:
    """Locate `gclient` on PATH or shallow-clone Chromium `depot_tools` into `work_dir`."""
    existing = shutil.which("gclient")
    if existing:
        return Path(existing).resolve().parent
    dt_dir = work_dir / "depot_tools"
    if not (dt_dir / "gclient").is_file():
        log_info(f"Cloning depot_tools into {dt_dir}...")
        run_cmd(
            [
                "git",
                "clone",
                "--depth",
                "1",
                "https://chromium.googlesource.com/chromium/tools/depot_tools.git",
                str(dt_dir),
            ]
        )
    return dt_dir


def build_ios_gen_snapshot_from_dart_sdk(
    *,
    engine_version: str,
    modes: Sequence[str] = ("release",),
    output_dir: str | Path,
    work_dir: str | Path | None = None,
    flutter_sdk: str | Path | None = None,
    host_arch: str | None = None,
) -> dict[str, Path]:
    """Checkout `dart-lang/sdk` at `dart_revision` and build Linux-hosted iOS ARM64 `gen_snapshot`."""
    eng = engine_version.strip().lower()
    arch = (host_arch or get_host_arch()).strip()
    out_root = Path(os.path.abspath(str(output_dir)))
    out_root.mkdir(parents=True, exist_ok=True)
    wd = Path(os.path.abspath(str(work_dir))) if work_dir else (out_root / f".build-dart-{eng[:12]}")
    wd.mkdir(parents=True, exist_ok=True)

    dart_rev = resolve_dart_revision_for_engine(eng, flutter_sdk=flutter_sdk)
    log_info(f"Resolved Flutter engine {eng[:12]} -> dart_revision {dart_rev}")

    dt_dir = ensure_depot_tools(wd)
    env = dict(os.environ)
    env["PATH"] = f"{dt_dir}{os.pathsep}{env.get('PATH', '')}"
    env["DEPOT_TOOLS_UPDATE"] = "0"

    ws_dir = wd / "dart-ws"
    ws_dir.mkdir(parents=True, exist_ok=True)
    gclient_file = ws_dir / ".gclient"
    gclient_file.write_text(
        "solutions = [\n"
        "  {\n"
        '    "name": "sdk",\n'
        f'    "url": "https://dart.googlesource.com/sdk.git@{dart_rev}",\n'
        '    "deps_file": "DEPS",\n'
        '    "managed": False,\n'
        "  },\n"
        "]\n",
        encoding="utf-8",
        newline="\n",
    )
    run_cmd(
        ["gclient", "sync", "--no-history", "--shallow", "--nohooks", "-D", f"--revision=sdk@{dart_rev}"],
        cwd=ws_dir,
        env=env,
    )
    run_cmd(["gclient", "runhooks"], cwd=ws_dir, env=env)

    sdk_dir = ws_dir / "sdk"
    build_gn = sdk_dir / "runtime" / "BUILD.gn"
    orig_gn = build_gn.read_text(encoding="utf-8")
    build_gn.write_text(
        patch_dart_runtime_build_gn_for_ios_target(orig_gn),
        encoding="utf-8",
        newline="\n",
    )

    built_assets: dict[str, Path] = {}
    for raw_mode in modes:
        f_mode = raw_mode.strip().lower()
        if f_mode not in ("release", "profile"):
            raise ValueError(f"Unsupported AOT build mode {raw_mode!r}; expected release or profile.")
        # Flutter release -> Dart VM 'product'; Flutter profile -> Dart VM 'release'
        dart_mode = "product" if f_mode == "release" else "release"
        dart_arch = "simarm64"
        log_info(f"Building iOS ARM64 gen_snapshot (flutter={f_mode}, dart_mode={dart_mode}, host={arch})...")
        run_cmd(
            [
                sys.executable,
                "./tools/build.py",
                "--no-rbe",
                "-m",
                dart_mode,
                "-a",
                dart_arch,
                "gen_snapshot",
            ],
            cwd=sdk_dir,
            env=env,
        )
        mode_cap = "Product" if dart_mode == "product" else "Release"
        candidates = [
            sdk_dir / "out" / f"{mode_cap}SIMARM64" / "gen_snapshot",
            sdk_dir / "out" / f"{mode_cap}ARM64" / "gen_snapshot",
            sdk_dir / "out" / f"{mode_cap}SIMARM64" / "clang_x64" / "gen_snapshot",
            sdk_dir / "out" / f"{mode_cap}SIMARM64" / "clang_arm64" / "gen_snapshot",
        ]
        found_bin = next((c for c in candidates if c.is_file()), None)
        if found_bin is None:
            raise RuntimeError(f"Built gen_snapshot not found under {sdk_dir / 'out'} for mode={f_mode}")

        mode_asset = f"gen_snapshot-{f_mode}-linux-{arch}"
        dst_mode = out_root / mode_asset
        shutil.copy2(found_bin, dst_mode)
        ensure_executable([dst_mode])
        built_assets[mode_asset] = dst_mode

        if f_mode == "release":
            canonical_asset = f"gen_snapshot-linux-{arch}"
            dst_canon = out_root / canonical_asset
            shutil.copy2(found_bin, dst_canon)
            ensure_executable([dst_canon])
            built_assets[canonical_asset] = dst_canon

    write_sha256sums_manifest(out_root)
    return built_assets


def write_sha256sums_manifest(output_dir: Path) -> Path:
    """Write deterministic `SHA256SUMS.txt` covering all `gen_snapshot*` binaries in `output_dir`."""
    lines: list[str] = []
    for fp in sorted(output_dir.iterdir()):
        if fp.is_file() and fp.name.startswith("gen_snapshot"):
            digest = hashlib.sha256(fp.read_bytes()).hexdigest().lower()
            lines.append(f"{digest}  {fp.name}")
    sums_path = output_dir / "SHA256SUMS.txt"
    sums_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8", newline="\n")
    return sums_path


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build Linux-hosted iOS ARM64 Flutter gen_snapshot.")
    parser.add_argument("--engine-version", required=True, help="40-char Flutter engine commit SHA.")
    parser.add_argument("--modes", default="release,profile", help="Comma-separated modes (release,profile).")
    parser.add_argument("--output-dir", default="dist-gen-snapshot", help="Output directory for binaries + SHA256SUMS.txt.")
    parser.add_argument("--work-dir", default="", help="Optional scratch directory for Dart SDK checkout.")
    parser.add_argument("--flutter-sdk", default="", help="Optional local Flutter SDK root.")
    parser.add_argument("--resolve-only", action="store_true", help="Only resolve and print dart_revision JSON.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.resolve_only:
        rev = resolve_dart_revision_for_engine(args.engine_version, flutter_sdk=args.flutter_sdk or None)
        print(json.dumps({"engine_version": args.engine_version.strip().lower(), "dart_revision": rev}))
        return 0

    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    built = build_ios_gen_snapshot_from_dart_sdk(
        engine_version=args.engine_version,
        modes=modes,
        output_dir=args.output_dir,
        work_dir=args.work_dir or None,
        flutter_sdk=args.flutter_sdk or None,
    )
    print(json.dumps({k: str(v) for k, v in built.items()}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

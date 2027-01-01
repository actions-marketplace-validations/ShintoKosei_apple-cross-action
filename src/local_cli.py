"""Local Linux and WSL2 CLI (`bin/macos-cross`) with persistent native ext4 caching."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from src.brew_deps import parse_brew_deps_list, stage_brew_deps
from src.common import (
    enforce_apple_sdk_license,
    get_host_arch,
    is_drvfs_or_9p_path,
    is_wsl_environment,
    log_error,
    log_info,
    log_warn,
    resolve_effective_deployment_target,
    resolve_local_cache_dir,
    run_cmd,
    sanitize_wsl_path,
    which_linux_tool,
)
from src.export_env import export_toolchain_env
from src.fetch_apple_clt import stage_sdk
from src.setup_tools import (
    LIBDMG_COMMIT_SHA,
    RCODESIGN_VERSION,
    install_apt_packages,
    install_libdmg_hfsplus,
    install_nsh,
    install_rcodesign,
    install_swift_toolchain,
)

STATE_FILE_NAME = "state.json"
STATE_SCHEMA_VERSION = 1


def _load_state(cache_dir: Path) -> dict[str, Any] | None:
    state_path = cache_dir / STATE_FILE_NAME
    if not state_path.is_file():
        return None
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("schema_version") == STATE_SCHEMA_VERSION:
            return data
    except Exception:
        return None
    return None


def _save_state(cache_dir: Path, state: Mapping[str, Any]) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    state_path = cache_dir / STATE_FILE_NAME
    tmp_path = cache_dir / f"{STATE_FILE_NAME}.tmp"
    tmp_path.write_text(
        json.dumps(dict(state), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(tmp_path, state_path)
    return state_path


def _maybe_check_signpost(workspace: Path, *, has_native_inputs: bool = False) -> None:
    try:
        signpost = importlib.import_module("src.signpost")
    except ImportError:
        return
    try:
        signpost.check_workspace_signpost(
            workspace,
            requested_ipa=False,
            has_native_inputs=has_native_inputs,
        )
    except Exception:
        pass


def _core_cache_is_valid(
    state: Mapping[str, Any],
    args: argparse.Namespace,
    *,
    effective_deployment_target: str,
) -> bool:
    from src.host_adapter import detect_host_environment

    host = detect_host_environment()
    if state.get("arch") != get_host_arch():
        return False
    if state.get("host_kind", host.host_kind) != host.host_kind:
        return False
    if state.get("deployment_target") != effective_deployment_target:
        return False
    if bool(state.get("enable_ios", False)) != bool(getattr(args, "enable_ios", False)):
        return False
    if getattr(args, "enable_ios", False) and (
        state.get("ios_deployment_target", "16.0") != getattr(args, "ios_deployment_target", "16.0")
    ):
        return False
    if state.get("sdk_major_version", "") != args.sdk_major_version:
        return False
    if state.get("sdk_archive_url", "") != args.sdk_archive_url:
        return False
    if args.local_sdk_path.strip():
        expected_local = str(Path(os.path.abspath(args.local_sdk_path.strip())))
        if state.get("local_sdk_path", "") != expected_local:
            return False
    elif state.get("local_sdk_path", ""):
        return False

    required_paths = (
        state.get("sdk_path", ""),
        state.get("rcodesign_path", ""),
        state.get("dmg_path", ""),
        state.get("bin_dir", ""),
        state.get("cmake_toolchain_arm64", ""),
        state.get("cmake_toolchain_x64", ""),
        state.get("meson_cross_arm64", ""),
        state.get("meson_cross_x64", ""),
    )
    if not all(p and Path(p).exists() for p in required_paths):
        return False

    if not getattr(args, "no_codesign_shim", False):
        shim = state.get("codesign_shim_path", "")
        if not shim or not Path(shim).exists():
            return False

    if args.install_swift:
        swift_info = state.get("swift") or {}
        if not swift_info.get("bundle_path") or not Path(swift_info["bundle_path"]).exists():
            return False
        if args.swift_version.strip() and swift_info.get("requested_version") != args.swift_version.strip():
            return False

    if getattr(args, "install_nsh", False):
        nsh_info = state.get("nsh") or {}
        if not nsh_info.get("nsh_path") or not Path(nsh_info["nsh_path"]).exists():
            return False
        req_nsh = getattr(args, "nsh_version", "").strip() or "latest"
        if nsh_info.get("nsh_version") != req_nsh:
            return False

    req_brew = parse_brew_deps_list(getattr(args, "brew_deps", ""))
    cached_brew = state.get("brew_deps") or []
    if req_brew != cached_brew:
        return False

    return True


def _kotlin_cache_is_valid(state: Mapping[str, Any], args: argparse.Namespace) -> bool:
    kn = state.get("kotlin_native")
    if not isinstance(kn, dict):
        return False
    if kn.get("kotlin_version") != args.kotlin_version:
        return False
    if kn.get("compose_version", "") != args.compose_version:
        return False
    if kn.get("targets") != args.targets:
        return False
    for key in ("konan_dir", "init_script", "overlay_repo"):
        p = kn.get(key, "")
        if not p or not Path(p).exists():
            return False
    return True


def _parse_github_output_file(path: Path) -> dict[str, str]:
    results: dict[str, str] = {}
    if not path.is_file():
        return results
    lines = path.read_text(encoding="utf-8").splitlines()
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        if "<<" in line and "=" not in line.split("<<", 1)[0]:
            key, delim = line.split("<<", 1)
            idx += 1
            buf: list[str] = []
            while idx < len(lines) and lines[idx] != delim:
                buf.append(lines[idx])
                idx += 1
            results[key.strip()] = "\n".join(buf)
        elif "=" in line:
            key, val = line.split("=", 1)
            results[key.strip()] = val
        idx += 1
    return results


def _scrub_manifest_paths(manifest_path: Path) -> None:
    """Wipe temporary secret/scratch files listed in a local-CLI scrub manifest."""
    if not manifest_path.is_file():
        return
    try:
        raw_lines = manifest_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for raw in raw_lines:
        target = raw.strip()
        if not target:
            continue
        p = Path(target)
        try:
            if p.is_symlink() or p.is_file():
                p.unlink(missing_ok=True)
            elif p.is_dir():
                shutil.rmtree(p, ignore_errors=True)
        except OSError:
            pass
    manifest_path.unlink(missing_ok=True)


def _run_kotlin_native_local(
    cache_dir: Path,
    state: Mapping[str, Any],
    args: argparse.Namespace,
) -> dict[str, str]:
    konan_dir = cache_dir / "konan"
    overlay_dir = cache_dir / "kotlin-overlay"
    konan_dir.mkdir(parents=True, exist_ok=True)
    overlay_dir.mkdir(parents=True, exist_ok=True)

    env_vars = dict(state.get("env_vars") or {})
    sdk_path = str(state.get("sdk_path") or env_vars.get("MACOSX_SDKROOT") or "")
    ios_sdk = args.ios_sdk_path.strip() or str(env_vars.get("IPHONEOS_SDKROOT") or "")
    ios_sim_sdk = args.ios_simulator_sdk_path.strip() or str(
        env_vars.get("IPHONESIMULATOR_SDKROOT") or ""
    )

    tmp_dir = Path(tempfile.mkdtemp(prefix="macos-cross-kn-out-"))
    out_file = tmp_dir / "github_output"
    out_file.write_text("", encoding="utf-8")

    saved_env = dict(os.environ)
    try:
        os.environ.pop("GITHUB_ACTIONS", None)
        os.environ.pop("GITHUB_ENV", None)
        os.environ["GITHUB_OUTPUT"] = str(out_file)
        os.environ["MACOS_CROSS_LOCAL_CACHE_DIR"] = str(cache_dir)
        os.environ["MACOS_CROSS_KOTLIN_OVERLAY_DIR"] = str(overlay_dir)
        os.environ["INPUT_KOTLIN-VERSION"] = args.kotlin_version
        os.environ["INPUT_COMPOSE-VERSION"] = args.compose_version
        os.environ["INPUT_TARGETS"] = args.targets
        os.environ["INPUT_KONAN-DATA-DIR"] = str(konan_dir)
        os.environ["INPUT_SDK-PATH"] = sdk_path
        os.environ["INPUT_IOS-SDK-PATH"] = ios_sdk
        os.environ["INPUT_IOS-SIMULATOR-SDK-PATH"] = ios_sim_sdk

        for k, v in env_vars.items():
            if v:
                os.environ[k] = str(v)

        kn_mod = importlib.import_module("src.setup_kotlin_native")
        kn_mod.run()

        outputs = _parse_github_output_file(out_file)
        init_script = outputs.get("init-script") or os.environ.get("KMP_MACOS_INIT_GRADLE", "")
        gradle_args = outputs.get("gradle-args") or os.environ.get("KMP_MACOS_GRADLE_ARGS", "")
        resolved_konan = outputs.get("konan-dir") or os.environ.get("KONAN_DATA_DIR", str(konan_dir))
        resolved_overlay = outputs.get("overlay-repo") or str(overlay_dir)
        apple_tc = os.environ.get("KONAN_APPLE_TOOLCHAIN", "")

        kn_state: dict[str, str] = {
            "kotlin_version": args.kotlin_version,
            "compose_version": args.compose_version,
            "targets": args.targets,
            "konan_dir": resolved_konan,
            "init_script": init_script,
            "gradle_args": gradle_args,
            "overlay_repo": resolved_overlay,
        }
        if apple_tc:
            kn_state["apple_toolchain"] = apple_tc
        return kn_state
    finally:
        os.environ.clear()
        os.environ.update(saved_env)
        shutil.rmtree(tmp_dir, ignore_errors=True)


def cmd_setup(args: argparse.Namespace) -> int:
    """Persistently stage SDK, tools, wrappers, and optional Kotlin/Native under native ext4 cache."""
    try:
        cache_dir = resolve_local_cache_dir(
            args.cache_dir,
            strict_drvfs=args.strict_cache_dir,
        )
    except ValueError as exc:
        log_error(str(exc))
        return 1

    accept_val = "true" if args.accept_apple_sdk_license else "false"
    skip_sdk = bool(getattr(args, "skip_sdk", False))
    sdk_mode = str(getattr(args, "sdk_mode", "full") or "full").strip().lower()
    enforce_apple_sdk_license(
        accept_val,
        args.local_sdk_path,
        skip_sdk=skip_sdk,
        sdk_mode=sdk_mode,
        sdk_archive_url=args.sdk_archive_url,
    )
    if skip_sdk:
        log_info("skip-sdk enabled: skipping Apple SDK staging (<1s fast path).")
        return 0

    effective_deployment_target, nsh_detected = resolve_effective_deployment_target(
        args.deployment_target,
        install_nsh=getattr(args, "install_nsh", False),
    )

    existing = None if args.force else _load_state(cache_dir)
    core_cached = existing is not None and _core_cache_is_valid(
        existing,
        args,
        effective_deployment_target=effective_deployment_target,
    )

    if core_cached and existing is not None:
        if not args.kotlin_native or _kotlin_cache_is_valid(existing, args):
            log_info(f"Reusing cached macos-cross toolchain at {cache_dir} (0s reuse)")
            return 0
        state = dict(existing)
        log_info(
            f"Reusing cached SDK/tools at {cache_dir}; staging Kotlin/Native {args.kotlin_version}..."
        )
    else:
        sdk_dir = cache_dir / "sdk"
        tools_dir = cache_dir / "tools"
        env_dir = cache_dir / "env"
        sdk_dir.mkdir(parents=True, exist_ok=True)
        tools_dir.mkdir(parents=True, exist_ok=True)
        env_dir.mkdir(parents=True, exist_ok=True)

        if sdk_mode != "minimal-stubs":
            install_apt_packages(tool_cache_dir=tools_dir)
        from src.host_adapter import detect_host_environment

        host = detect_host_environment()
        if host.is_ashell or host.uses_wasi:
            log_info(
                f"WASI host mode active ({host.host_tag}, runtime={host.wasi_runtime or 'wasi'}): "
                "native compiler wrappers will delegate to llvm-apple-wasi / apple-cross-core.wasm."
            )
        staged = stage_sdk(
            sdk_dir,
            local_sdk_path=args.local_sdk_path,
            sdk_archive_url=args.sdk_archive_url,
            sdk_archive_sha256=args.sdk_archive_sha256,
            sdk_major_version=args.sdk_major_version,
            sdk_mode=sdk_mode,
            deployment_target=effective_deployment_target,
            persist_cache=True,
            enable_ios=bool(getattr(args, "enable_ios", False)),
            ios_deployment_target=getattr(args, "ios_deployment_target", "16.0"),
            enable_watchos=bool(getattr(args, "enable_watchos", False)),
            watchos_deployment_target=getattr(args, "watchos_deployment_target", "10.0"),
            enable_tvos=bool(getattr(args, "enable_tvos", False)),
            tvos_deployment_target=getattr(args, "tvos_deployment_target", "17.0"),
            enable_visionos=bool(getattr(args, "enable_visionos", False)),
            visionos_deployment_target=getattr(args, "visionos_deployment_target", "2.0"),
            enable_all_apple_sdks=bool(getattr(args, "enable_all_apple_sdks", False)),
        )
        if args.local_sdk_path.strip():
            if staged.clang_rt_path is None:
                env_rt = os.environ.get("APPLE_CLANG_RT_OSX", "").strip()
                if env_rt and Path(env_rt).is_file():
                    staged.clang_rt_path = Path(env_rt).resolve()
            if staged.swift_macosx_dir is None:
                env_swift = (
                    os.environ.get("APPLE_SWIFT_LIB_DIR", "").strip()
                    or os.environ.get("APPLE_SWIFT_MACOSX_LIB", "").strip()
                )
                if env_swift and Path(env_swift).is_dir():
                    staged.swift_macosx_dir = Path(env_swift).resolve()
            if staged.cxx_include_dir is None:
                env_cxx = os.environ.get("APPLE_CXX_INCLUDE_DIR", "").strip()
                if env_cxx and Path(env_cxx).is_dir():
                    staged.cxx_include_dir = Path(env_cxx).resolve()

        arch = get_host_arch()
        runner_cache = os.environ.get("RUNNER_TOOL_CACHE", "").strip()
        rcodesign_cache_dir = tools_dir
        dmg_cache_dir = tools_dir
        if runner_cache:
            rc_path = Path(runner_cache)
            if (
                not (tools_dir / "rcodesign" / RCODESIGN_VERSION / arch / "bin" / "rcodesign").is_file()
                and (rc_path / "rcodesign" / RCODESIGN_VERSION / arch / "bin" / "rcodesign").is_file()
            ):
                rcodesign_cache_dir = rc_path
            if (
                not (tools_dir / "libdmg-hfsplus" / LIBDMG_COMMIT_SHA / arch / "bin" / "dmg").is_file()
                and (rc_path / "libdmg-hfsplus" / LIBDMG_COMMIT_SHA / arch / "bin" / "dmg").is_file()
            ):
                dmg_cache_dir = rc_path

        rcodesign_path = install_rcodesign(
            tool_cache_dir=rcodesign_cache_dir, work_dir=tools_dir
        )
        dmg_path = install_libdmg_hfsplus(
            tool_cache_dir=dmg_cache_dir, work_dir=tools_dir
        )

        brew_formulas = parse_brew_deps_list(getattr(args, "brew_deps", ""))
        brew_arm64: Path | None = None
        brew_x64: Path | None = None
        if brew_formulas:
            brew_res = stage_brew_deps(
                brew_formulas,
                cache_dir / "brew-sysroot",
                work_dir=tools_dir,
                persist_cache=True,
            )
            brew_arm64 = brew_res.arm64_dir
            brew_x64 = brew_res.x86_64_dir

        exported = export_toolchain_env(
            work_dir=env_dir,
            staged=staged,
            deployment_target=effective_deployment_target,
            ios_deployment_target=getattr(args, "ios_deployment_target", "16.0"),
            watchos_deployment_target=getattr(args, "watchos_deployment_target", "10.0"),
            tvos_deployment_target=getattr(args, "tvos_deployment_target", "17.0"),
            visionos_deployment_target=getattr(args, "visionos_deployment_target", "2.0"),
            rcodesign_path=rcodesign_path,
            dmg_path=dmg_path,
            write_github_files=False,
            install_codesign_shim=not getattr(args, "no_codesign_shim", False),
            nsh_detected=nsh_detected,
            brew_sysroot_arm64=brew_arm64,
            brew_sysroot_x64=brew_x64,
        )

        swift_state: dict[str, str] = {}
        nsh_state: dict[str, str] = {}
        env_vars = dict(exported.env_vars)
        if args.install_swift:
            bundle_info = install_swift_toolchain(
                work_dir=env_dir,
                sdk_path=staged.sdk_path,
                bin_dir=exported.bin_dir,
                deployment_target=effective_deployment_target,
                swift_version=args.swift_version,
                clang_rt_path=staged.clang_rt_path,
                swift_macosx_dir=staged.swift_macosx_dir,
                ios_sdk_path=staged.iphoneos_sdk_path,
                ios_sim_sdk_path=staged.iphonesimulator_sdk_path,
                ios_deployment_target=getattr(args, "ios_deployment_target", "17.0"),
                clang_rt_ios_path=staged.clang_rt_ios_path,
                clang_rt_iossim_path=staged.clang_rt_iossim_path,
                watchos_sdk_path=staged.watchos_sdk_path,
                watchos_sim_sdk_path=staged.watchsimulator_sdk_path,
                watchos_deployment_target=getattr(args, "watchos_deployment_target", "10.0"),
                tvos_sdk_path=staged.appletvos_sdk_path,
                tvos_sim_sdk_path=staged.appletvsimulator_sdk_path,
                tvos_deployment_target=getattr(args, "tvos_deployment_target", "17.0"),
                visionos_sdk_path=staged.xros_sdk_path,
                visionos_sim_sdk_path=staged.xrsimulator_sdk_path,
                visionos_deployment_target=getattr(args, "visionos_deployment_target", "2.0"),
                tool_cache_dir=tools_dir,
            )
            swift_state = {
                "requested_version": args.swift_version.strip(),
                "bundle_path": bundle_info.get("bundle_path", ""),
                "arm64": bundle_info.get("arm64", "arm64-apple-macosx"),
                "x86_64": bundle_info.get("x86_64", "x86_64-apple-macosx"),
                "ios_bundle_path": bundle_info.get("ios_bundle_path", ""),
                "ios_arm64": bundle_info.get("ios_arm64", ""),
                "swift_bin_dir": bundle_info.get("swift_bin_dir", ""),
            }
            env_vars["SWIFT_SDK_BUNDLE"] = swift_state["bundle_path"]
            env_vars["SWIFT_SDK_ARM64"] = swift_state["arm64"]
            env_vars["SWIFT_SDK_X86_64"] = swift_state["x86_64"]
            if swift_state["ios_arm64"]:
                env_vars["SWIFT_IOS_SDK_BUNDLE"] = swift_state["ios_bundle_path"]
                env_vars["SWIFT_IOS_SDK_ARM64"] = swift_state["ios_arm64"]

        if getattr(args, "install_nsh", False):
            nsh_state = install_nsh(
                nsh_version=getattr(args, "nsh_version", ""),
                tool_cache_dir=tools_dir,
                work_dir=tools_dir,
                write_github_files=False,
            )
            env_vars["NSH_INSTALL_DIR"] = nsh_state["nsh_install_dir"]

        from src.host_adapter import detect_host_environment

        state = {
            "schema_version": STATE_SCHEMA_VERSION,
            "host_kind": detect_host_environment().host_kind,
            "arch": get_host_arch(),
            "cache_dir": str(cache_dir),
            "deployment_target": effective_deployment_target,
            "sdk_major_version": args.sdk_major_version,
            "sdk_archive_url": args.sdk_archive_url,
            "local_sdk_path": (
                str(Path(os.path.abspath(args.local_sdk_path.strip())))
                if args.local_sdk_path.strip()
                else ""
            ),
            "sdk_path": str(staged.sdk_path),
            "sdk_version": staged.sdk_version,
            "clang_rt_path": str(staged.clang_rt_path) if staged.clang_rt_path else "",
            "swift_macosx_dir": str(staged.swift_macosx_dir) if staged.swift_macosx_dir else "",
            "cxx_include_dir": str(staged.cxx_include_dir) if staged.cxx_include_dir else "",
            "rcodesign_path": str(rcodesign_path),
            "dmg_path": str(dmg_path),
            "bin_dir": str(exported.bin_dir),
            "codesign_shim_path": (
                str(exported.codesign_shim_path) if exported.codesign_shim_path else ""
            ),
            "cmake_toolchain_arm64": str(exported.cmake_toolchain_arm64),
            "cmake_toolchain_x64": str(exported.cmake_toolchain_x64),
            "meson_cross_arm64": (
                str(exported.meson_cross_arm64) if exported.meson_cross_arm64 else ""
            ),
            "meson_cross_x64": (
                str(exported.meson_cross_x64) if exported.meson_cross_x64 else ""
            ),
            "brew_deps": brew_formulas,
            "env_vars": env_vars,
            "swift": swift_state,
            "nsh": nsh_state,
        }
        if existing and isinstance(existing.get("kotlin_native"), dict):
            state["kotlin_native"] = existing["kotlin_native"]

    if args.kotlin_native:
        kn_state = _run_kotlin_native_local(cache_dir, state, args)
        state["kotlin_native"] = kn_state

    _save_state(cache_dir, state)
    _maybe_check_signpost(
        Path(os.getcwd()),
        has_native_inputs=bool(args.install_swift or args.install_nsh or args.kotlin_native),
    )
    log_info(
        f"macOS cross-compilation cache ready at {cache_dir}. "
        f'Run: eval "$(./bin/macos-cross env --cache-dir {shlex.quote(str(cache_dir))})"'
    )
    return 0


def _build_sanitized_tool_path(
    state: Mapping[str, Any],
    *,
    base_path: str | None = None,
    is_wsl: bool | None = None,
) -> str:
    wsl = is_wsl_environment() if is_wsl is None else is_wsl
    raw = os.environ.get("PATH", "") if base_path is None else base_path
    sanitized = sanitize_wsl_path(raw, is_wsl=wsl)

    prepend_dirs: list[str] = []
    for candidate in (
        state.get("bin_dir", ""),
        str(Path(state["rcodesign_path"]).parent) if state.get("rcodesign_path") else "",
        str(Path(state["dmg_path"]).parent) if state.get("dmg_path") else "",
        (state.get("swift") or {}).get("swift_bin_dir", ""),
        (state.get("nsh") or {}).get("nsh_bin_dir", ""),
    ):
        if candidate and candidate not in prepend_dirs:
            prepend_dirs.append(candidate)

    sep = ":" if (wsl or os.name != "nt" or (":" in sanitized and ";" not in sanitized)) else os.pathsep
    existing = [p for p in sanitized.split(sep) if p] if sanitized else []
    merged: list[str] = []
    for item in [*prepend_dirs, *existing]:
        if item not in merged:
            merged.append(item)
    return sep.join(merged)


def render_env_exports(
    state: Mapping[str, Any],
    *,
    include_kotlin_native: bool = False,
    base_path: str | None = None,
    is_wsl: bool | None = None,
    shell: str = "posix",
) -> list[str]:
    """Build strictly shell-eval-safe `export KEY='...'` lines from cached state."""
    exports: dict[str, str] = {}
    exports["PATH"] = _build_sanitized_tool_path(
        state, base_path=base_path, is_wsl=is_wsl
    )

    env_vars = state.get("env_vars") or {}
    ordered_keys = (
        "SDKROOT",
        "MACOSX_SDKROOT",
        "MACOSX_DEPLOYMENT_TARGET",
        "APPLE_CLANG_RT_OSX",
        "APPLE_SWIFT_MACOSX_LIB",
        "APPLE_SWIFT_LIB_DIR",
        "APPLE_CXX_INCLUDE_DIR",
        "IPHONEOS_SDKROOT",
        "IPHONESIMULATOR_SDKROOT",
        "CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER",
        "CARGO_TARGET_X86_64_APPLE_DARWIN_LINKER",
        "CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS",
        "CARGO_TARGET_X86_64_APPLE_DARWIN_RUSTFLAGS",
        "CC_aarch64_apple_darwin",
        "CXX_aarch64_apple_darwin",
        "CC_x86_64_apple_darwin",
        "CXX_x86_64_apple_darwin",
        "AR_aarch64_apple_darwin",
        "AR_x86_64_apple_darwin",
        "CFLAGS_aarch64_apple_darwin",
        "CFLAGS_x86_64_apple_darwin",
        "OBJCFLAGS_aarch64_apple_darwin",
        "OBJCFLAGS_x86_64_apple_darwin",
        "BINDGEN_EXTRA_CLANG_ARGS_aarch64_apple_darwin",
        "BINDGEN_EXTRA_CLANG_ARGS_x86_64_apple_darwin",
        "CMAKE_TOOLCHAIN_MACOS_ARM64",
        "CMAKE_TOOLCHAIN_MACOS_X86_64",
        "MESON_CROSS_MACOS_ARM64",
        "MESON_CROSS_MACOS_X86_64",
        "ZIG_MACOS_SDK_ARGS",
        "PYO3_CROSS_MACOS_SDKROOT",
        "ARCHFLAGS_MACOS_ARM64",
        "ARCHFLAGS_MACOS_X86_64",
        "_PYTHON_HOST_PLATFORM",
        "_PYTHON_HOST_PLATFORM_ARM64",
        "_PYTHON_HOST_PLATFORM_X86_64",
        "BREW_SYSROOT_ARM64",
        "BREW_SYSROOT_X86_64",
        "PKG_CONFIG_SYSROOT_DIR_ARM64",
        "PKG_CONFIG_LIBDIR_ARM64",
        "PKG_CONFIG_SYSROOT_DIR_X86_64",
        "PKG_CONFIG_LIBDIR_X86_64",
        "PKG_CONFIG_PATH",
        "NSH_INSTALL_DIR",
        "MACOS_CROSS_NSH_DETECTED",
        "SWIFT_SDK_BUNDLE",
        "SWIFT_SDK_ARM64",
        "SWIFT_SDK_X86_64",
    )
    for key in ordered_keys:
        if key in env_vars and env_vars[key] is not None:
            exports[key] = str(env_vars[key])

    for key, val in env_vars.items():
        if key not in exports and val is not None:
            exports[key] = str(val)

    kn = state.get("kotlin_native")
    if isinstance(kn, dict) and kn:
        if kn.get("konan_dir"):
            exports["KONAN_DATA_DIR"] = str(kn["konan_dir"])
        if kn.get("init_script"):
            exports["KMP_MACOS_INIT_GRADLE"] = str(kn["init_script"])
        if kn.get("gradle_args"):
            exports["KMP_MACOS_GRADLE_ARGS"] = str(kn["gradle_args"])
        if kn.get("apple_toolchain"):
            exports["KONAN_APPLE_TOOLCHAIN"] = str(kn["apple_toolchain"])
    elif include_kotlin_native:
        raise ValueError(
            "Kotlin/Native is not configured in this cache directory. "
            "Run `macos-cross setup --accept-apple-sdk-license --kotlin-native` first."
        )

    eff_shell = shell.strip().lower() or "posix"
    if eff_shell == "auto":
        if os.name == "nt":
            eff_shell = "powershell" if os.environ.get("PSModulePath", "").strip() else "cmd"
        else:
            eff_shell = "posix"

    if eff_shell in ("powershell", "pwsh"):
        return [f"$env:{k} = '{v.replace(chr(39), chr(39) * 2)}'" for k, v in exports.items()]
    if eff_shell == "cmd":
        return [f'set "{k}={v}"' for k, v in exports.items()]
    return [f"export {k}={shlex.quote(v)}" for k, v in exports.items()]


def cmd_env(args: argparse.Namespace) -> int:
    """Print ONLY `export KEY='...'` lines to stdout suitable for `eval \"$(macos-cross env)\"`."""
    try:
        cache_dir = resolve_local_cache_dir(
            args.cache_dir,
            strict_drvfs=args.strict_cache_dir,
        )
    except ValueError as exc:
        log_error(str(exc))
        return 1

    state = _load_state(cache_dir)
    if state is None:
        log_error(
            f"No cached toolchain state found at {cache_dir / STATE_FILE_NAME}. "
            "Run `macos-cross setup --accept-apple-sdk-license` first."
        )
        return 1

    try:
        lines = render_env_exports(
            state,
            include_kotlin_native=args.kotlin_native,
            shell=getattr(args, "shell", "posix"),
        )
    except ValueError as exc:
        log_error(str(exc))
        return 1

    sys.stdout.write("\n".join(lines) + "\n")
    sys.stdout.flush()
    return 0


def compute_workspace_ext4_cache(cache_dir: Path, workspace_dir: str | Path) -> Path:
    """Return a deterministic native ext4 workspace build-cache dir `<cache>/workspaces/<sha256-12>`."""
    norm = str(workspace_dir).strip().replace("\\", "/")
    digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:12]
    return cache_dir / "workspaces" / digest


def build_local_build_env(
    *,
    cache_dir: Path,
    state: Mapping[str, Any],
    workspace_dir: str | Path,
    base_env: Mapping[str, str] | None = None,
    mounts_text: str | None = None,
) -> dict[str, str]:
    """Assemble cross-build env pinning Cargo/Gradle/CMake caches on native ext4 when on DrvFS."""
    env = dict(os.environ if base_env is None else base_env)
    env["PATH"] = _build_sanitized_tool_path(state, base_path=env.get("PATH", ""))

    for k, v in (state.get("env_vars") or {}).items():
        if v is not None:
            env[k] = str(v)

    kn = state.get("kotlin_native")
    if isinstance(kn, dict) and kn:
        if kn.get("konan_dir"):
            env["KONAN_DATA_DIR"] = str(kn["konan_dir"])
        if kn.get("init_script"):
            env["KMP_MACOS_INIT_GRADLE"] = str(kn["init_script"])
        if kn.get("gradle_args"):
            env["KMP_MACOS_GRADLE_ARGS"] = str(kn["gradle_args"])
        if kn.get("apple_toolchain"):
            env["KONAN_APPLE_TOOLCHAIN"] = str(kn["apple_toolchain"])

    from src.host_adapter import is_android_fuse_path

    ws_cache = compute_workspace_ext4_cache(cache_dir, workspace_dir)
    on_drvfs = is_drvfs_or_9p_path(str(workspace_dir), mounts_text=mounts_text) or is_android_fuse_path(
        str(workspace_dir), mounts_text=mounts_text
    )
    env["MACOS_CROSS_WORKSPACE_CACHE"] = str(ws_cache)
    env.setdefault("MACOS_CROSS_CMAKE_BUILD_DIR", str(ws_cache / "cmake-build"))

    if on_drvfs or not env.get("CARGO_TARGET_DIR"):
        if on_drvfs or not env.get("CARGO_TARGET_DIR", "").strip():
            env["CARGO_TARGET_DIR"] = str(ws_cache / "cargo-target")
    if on_drvfs or not env.get("GRADLE_USER_HOME", "").strip():
        env["GRADLE_USER_HOME"] = str(ws_cache / "gradle-user-home")

    return env


def cmd_build(args: argparse.Namespace) -> int:
    """Run a build command with cached macOS cross env and native ext4 project build caches."""
    command = list(args.build_cmd)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        log_error("macos-cross build requires a command after `--`, e.g. `macos-cross build -- cargo build --release --target aarch64-apple-darwin`")
        return 2

    try:
        cache_dir = resolve_local_cache_dir(
            args.cache_dir,
            strict_drvfs=args.strict_cache_dir,
        )
    except ValueError as exc:
        log_error(str(exc))
        return 1

    state = _load_state(cache_dir)
    if state is None:
        log_error(
            f"No cached toolchain state found at {cache_dir / STATE_FILE_NAME}. "
            "Run `macos-cross setup --accept-apple-sdk-license` first."
        )
        return 1

    workspace = Path(os.path.abspath(args.workspace)) if args.workspace else Path(os.getcwd())
    _maybe_check_signpost(workspace, has_native_inputs=True)

    proc_env = build_local_build_env(
        cache_dir=cache_dir,
        state=state,
        workspace_dir=workspace,
    )
    ws_cache = Path(proc_env["MACOS_CROSS_WORKSPACE_CACHE"])
    for sub in ("cargo-target", "gradle-user-home", "cmake-build"):
        (ws_cache / sub).mkdir(parents=True, exist_ok=True)

    log_info(
        f"Running cross-build in {workspace} (ext4 build cache: {ws_cache})"
    )
    res = subprocess.run(command, cwd=str(workspace), env=proc_env, check=False)
    return int(res.returncode)


def cmd_remote_test(args: argparse.Namespace) -> int:
    """Trigger a remote GitHub Actions Apple-OS test workflow via `gh`, poll gently, and download artifacts."""
    gh_exe = which_linux_tool("gh") or shutil.which("gh")
    if not gh_exe:
        log_error(
            "`gh` CLI is required for `macos-cross remote-test`. "
            "Install GitHub CLI (`https://cli.github.com/`) and run `gh auth login`."
        )
        return 1

    repo = args.repo.strip()
    workflow = args.workflow.strip()
    ref = args.ref.strip()
    out_dir = Path(os.path.abspath(args.out_dir))
    poll_seconds = max(10, int(args.poll_seconds))
    deadline = time.monotonic() + max(60, int(args.timeout_minutes) * 60)

    dispatch_cmd = [gh_exe, "workflow", "run", workflow, "--repo", repo]
    if ref:
        dispatch_cmd.extend(["--ref", ref])
    for kv in args.input or []:
        if "=" not in kv:
            log_error(f"Invalid --input {kv!r}: expected KEY=VALUE")
            return 2
        dispatch_cmd.extend(["-f", kv])

    log_info(f"Dispatching remote workflow {workflow} on {repo}...")
    run_cmd(dispatch_cmd)

    # Locate the newly created run via `gh run list`
    run_id: int | None = None
    run_url = ""
    for _ in range(6):
        list_res = run_cmd(
            [
                gh_exe,
                "run",
                "list",
                "--repo",
                repo,
                "--workflow",
                workflow,
                "--limit",
                "5",
                "--json",
                "databaseId,status,conclusion,url,createdAt",
            ],
            capture_output=True,
        )
        runs = json.loads(list_res.stdout or "[]")
        if runs:
            run_id = int(runs[0]["databaseId"])
            run_url = str(runs[0].get("url", ""))
            break
        time.sleep(min(5, poll_seconds))

    if run_id is None:
        log_error(f"Could not locate workflow run for {workflow} on {repo}")
        return 1

    log_info(f"Tracking remote Apple OS test run #{run_id} ({run_url})...")
    conclusion = ""
    while True:
        view_res = run_cmd(
            [
                gh_exe,
                "run",
                "view",
                str(run_id),
                "--repo",
                repo,
                "--json",
                "status,conclusion,url",
            ],
            capture_output=True,
        )
        info = json.loads(view_res.stdout or "{}")
        status = str(info.get("status", ""))
        conclusion = str(info.get("conclusion", "") or "")
        if status == "completed":
            break
        if time.monotonic() >= deadline:
            log_error(f"Timed out waiting for remote run #{run_id} ({run_url})")
            return 1
        log_info(f"Run #{run_id} status={status}; polling again in {poll_seconds}s...")
        time.sleep(poll_seconds)

    out_dir.mkdir(parents=True, exist_ok=True)
    dl_cmd = [gh_exe, "run", "download", str(run_id), "--repo", repo, "--dir", str(out_dir)]
    if args.artifact.strip():
        dl_cmd.extend(["--name", args.artifact.strip()])
    dl_res = run_cmd(dl_cmd, check=False, capture_output=True)
    if dl_res.returncode == 0:
        log_info(f"Downloaded remote Apple OS test artifacts (screenshots/audio/logs) -> {out_dir}")
    else:
        log_warn(
            f"No downloadable artifacts or download warning for run #{run_id}: {dl_res.stderr.strip()}"
        )

    if conclusion == "success":
        log_info(f"Remote Apple OS test run #{run_id} succeeded ({run_url})")
        return 0
    log_error(f"Remote Apple OS test run #{run_id} finished with conclusion={conclusion!r} ({run_url})")
    return 1


def cmd_package(args: argparse.Namespace) -> int:
    """Invoke `src.package_macos.run()` using cached local tools; supports DrvFS output paths."""
    try:
        cache_dir = resolve_local_cache_dir(
            args.cache_dir,
            strict_drvfs=args.strict_cache_dir,
        )
    except ValueError as exc:
        log_error(str(exc))
        return 1

    state = _load_state(cache_dir)

    tmp_manifest_dir = Path(tempfile.mkdtemp(prefix="macos-cross-pkg-scrub-"))
    scrub_manifest = tmp_manifest_dir / ".macos-cross-scrub-paths"

    saved_env = dict(os.environ)
    try:
        os.environ.pop("GITHUB_ACTIONS", None)
        os.environ.pop("GITHUB_ENV", None)
        os.environ["MACOS_CROSS_SCRUB_MANIFEST"] = str(scrub_manifest)

        if state is not None:
            os.environ["PATH"] = _build_sanitized_tool_path(state)
            for k, v in (state.get("env_vars") or {}).items():
                if v:
                    os.environ[k] = str(v)

        input_map: dict[str, str] = {
            "app-name": args.app_name,
            "bundle-id": args.bundle_id,
            "version": args.version,
            "short-version": args.short_version,
            "min-macos-version": args.min_macos_version,
            "bundle-type": args.bundle_type,
            "bundle-extension": args.bundle_extension,
            "arm64-binary": args.arm64_binary,
            "x64-binary": args.x64_binary,
            "universal": "true" if args.universal else "false",
            "app-bundle": args.app_bundle,
            "jvm-jars-dir": args.jvm_jars_dir,
            "main-class": args.main_class,
            "main-jar": args.main_jar,
            "jdk-version": args.jdk_version,
            "jdk-modules": args.jdk_modules,
            "jvm-options": args.jvm_options,
            "jvm-arch": args.jvm_arch,
            "icon-path": args.icon_path,
            "info-plist-path": args.info_plist_path,
            "info-plist-extra": getattr(args, "info_plist_extra", ""),
            "resources-dir": args.resources_dir,
            "frameworks-dir": args.frameworks_dir,
            "strip-symbols": "false" if args.no_strip_symbols else "true",
            "extract-dsym": "true" if args.extract_dsym else "false",
            "codesign-identity": args.codesign_identity,
            "p12-file": args.p12_file,
            "p12-base64": args.p12_base64,
            "p12-password": args.p12_password,
            "cert-sha1": getattr(args, "cert_sha1", ""),
            "windows-cert-thumbprint": getattr(args, "windows_cert_thumbprint", ""),
            "entitlements-path": args.entitlements_path,
            "notarize": "true" if args.notarize else "false",
            "notary-submission-id": getattr(args, "notary_submission_id", ""),
            "timestamp-url": getattr(args, "timestamp_url", ""),
            "app-store-connect-key-id": args.app_store_connect_key_id,
            "app-store-connect-issuer-id": args.app_store_connect_issuer_id,
            "app-store-connect-private-key": args.app_store_connect_private_key,
            "output-dir": args.output_dir,
            "dmg-out": args.dmg_out,
            "build-dmg": "false" if args.no_dmg else "true",
            "build-pkg": "true" if args.build_pkg else "false",
            "channels": getattr(args, "channels", ""),
            "pkg-install-location": args.pkg_install_location,
            "pkg-scripts-dir": args.pkg_scripts_dir,
            "installer-p12-file": args.installer_p12_file,
            "installer-p12-base64": args.installer_p12_base64,
            "installer-p12-password": args.installer_p12_password,
            "build-xcframework": "true" if args.build_xcframework else "false",
            "xcframework-name": args.xcframework_name,
            "xcframework-slices": args.xcframework_slices,
            "xcframework-headers": args.xcframework_headers,
            "xcframework-modulemap": args.xcframework_modulemap,
            "generate-homebrew": "true" if args.generate_homebrew else "false",
            "homebrew-url-arm64": args.homebrew_url_arm64,
            "homebrew-url-x64": args.homebrew_url_x64,
            "homebrew-homepage": args.homebrew_homepage,
            "homebrew-desc": args.homebrew_desc,
            "build-updater-archive": "true" if args.build_updater_archive else "false",
        }
        for key, val in input_map.items():
            env_name = f"INPUT_{key.upper()}"
            env_alt = f"INPUT_{key.upper().replace('-', '_')}"
            if val != "":
                os.environ[env_name] = val
                os.environ[env_alt] = val
            else:
                os.environ.pop(env_name, None)
                os.environ.pop(env_alt, None)

        pkg_mod = importlib.import_module("src.package_macos")
        pkg_mod.run()
        return 0
    finally:
        _scrub_manifest_paths(scrub_manifest)
        shutil.rmtree(tmp_manifest_dir, ignore_errors=True)
        os.environ.clear()
        os.environ.update(saved_env)


def cmd_package_ipa(args: argparse.Namespace) -> int:
    pkg_ios = importlib.import_module("src.package_ios")
    res = pkg_ios.package_ios(
        windows_cert_thumbprint=getattr(args, "windows_cert_thumbprint", ""),
        app_name=args.app_name,
        bundle_id=args.bundle_id,
        display_name=args.display_name,
        version=args.version,
        short_version=args.short_version,
        min_ios_version=args.min_ios_version,
        arm64_binary=args.arm64_binary,
        source_app_bundle=args.app_bundle,
        icon_path=args.icon_path,
        info_plist_path=args.info_plist_path,
        privacy_manifest_path=args.privacy_manifest_path,
        resources_dir=args.resources_dir,
        frameworks_dir=args.frameworks_dir,
        bundles_dir=args.bundles_dir,
        scene_delegate_class=args.scene_delegate_class,
        info_plist_extra=getattr(args, "info_plist_extra", ""),
        allow_local_networking=bool(getattr(args, "allow_local_networking", False)),
        strip_symbols=not args.no_strip_symbols,
        extract_dsym=bool(args.extract_dsym),
        codesign_identity=args.codesign_identity,
        p12_file=args.p12_file,
        p12_base64=args.p12_base64,
        p12_password=args.p12_password,
        cert_sha1=getattr(args, "cert_sha1", ""),
        mobileprovision_file=args.mobileprovision_file,
        mobileprovision_base64=args.mobileprovision_base64,
        entitlements_path=args.entitlements_path,
        preserve_raw_entitlements=bool(getattr(args, "preserve_raw_entitlements", False)),
        package_format=args.package_format,
        output_dir=args.output_dir,
        ipa_out=args.ipa_out,
        check_linkage=bool(args.check_linkage),
        altstore_source_out=args.altstore_source_out,
        download_url=args.download_url,
    )
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


def cmd_miniapp(args: argparse.Namespace) -> int:
    """Package H5/WebView, FinClip, or uni-app offline projects into .ipa/.tipa & optional .dmg."""
    mod = importlib.import_module("src.package_miniapp")
    res = mod.package_miniapp(
        engine=args.engine,
        app_name=args.app_name,
        bundle_id=args.bundle_id,
        display_name=args.display_name,
        version=args.version,
        short_version=args.short_version,
        min_ios_version=args.min_ios_version,
        min_macos_version=args.min_macos_version,
        www_dir=args.www_dir,
        respect_safe_area=bool(args.respect_safe_area),
        build_macos_dmg=bool(args.build_macos_dmg),
        sdk_path=args.sdk_path,
        sdk_url=args.sdk_url,
        sdk_sha256=args.sdk_sha256,
        ext_sdk_path=args.ext_sdk_path,
        ext_sdk_url=args.ext_sdk_url,
        miniapp_dir=args.miniapp_dir,
        miniapp_zip=args.miniapp_zip,
        applet_id=args.applet_id,
        finclip_sdk_key=args.finclip_sdk_key,
        finclip_sdk_secret=args.finclip_sdk_secret,
        finclip_api_server=args.finclip_api_server,
        crypt_type=args.crypt_type,
        uni_sdk_dir=args.uni_sdk_dir,
        uni_appid=args.uni_appid,
        dcloud_appkey=args.dcloud_appkey,
        dcloud_uniplugins=args.dcloud_uniplugins,
        icon_path=args.icon_path,
        info_plist_path=args.info_plist_path,
        privacy_manifest_path=args.privacy_manifest_path,
        strip_symbols=not args.no_strip_symbols,
        codesign_identity=args.codesign_identity,
        p12_file=args.p12_file,
        p12_base64=args.p12_base64,
        p12_password=args.p12_password,
        mobileprovision_file=args.mobileprovision_file,
        mobileprovision_base64=args.mobileprovision_base64,
        entitlements_path=args.entitlements_path,
        package_format=args.package_format,
        create_tipa=bool(args.create_tipa),
        output_dir=args.output_dir,
        ipa_out=args.ipa_out,
        check_linkage=bool(args.check_linkage),
        altstore_source_out=args.altstore_source_out,
        download_url=args.download_url,
        icon_url=args.icon_url,
        tint_color=args.tint_color,
        developer_name=args.developer_name,
        app_subtitle=args.app_subtitle,
        localized_description=args.localized_description,
    )
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


def cmd_xcodebuild(args: argparse.Namespace) -> int:
    mod = importlib.import_module("src.xcodeproj_builder")
    res = mod.build_xcodeproj(
        windows_cert_thumbprint=getattr(args, "windows_cert_thumbprint", ""),
        project_path=args.project_path,
        workspace_path=args.workspace_path,
        package_path=args.package_path,
        scheme=args.scheme,
        target=args.target,
        configuration=args.configuration,
        platform=args.platform,
        arch=getattr(args, "arch", "arm64"),
        bundle_id=args.bundle_id,
        version=args.version,
        short_version=args.short_version,
        deployment_target=args.deployment_target,
        scene_delegate_class=args.scene_delegate_class,
        allow_skip_proprietary_assets=args.allow_skip_proprietary_assets,
        strip_symbols=not args.no_strip_symbols,
        codesign_identity=args.codesign_identity,
        p12_file=args.p12_file,
        p12_base64=args.p12_base64,
        p12_password=args.p12_password,
        mobileprovision_file=args.mobileprovision_file,
        mobileprovision_base64=args.mobileprovision_base64,
        entitlements_path=args.entitlements_path,
        output_dir=args.output_dir,
        ipa_out=args.ipa_out,
        create_tipa=args.create_tipa,
        dmg_out=args.dmg_out,
        altstore_source_out=args.altstore_source_out,
        download_url=args.download_url,
        icon_url=args.icon_url,
        check_linkage=args.check_linkage,
    )
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    """Zero-SDK verification of Mach-O, bundles, .dmg, .pkg, or .xcframework(.zip)."""
    verify_mod = importlib.import_module("src.verify_artifacts")
    expected_arches = (
        [a.strip() for a in args.arches.split(",") if a.strip()]
        if args.arches.strip()
        else None
    )
    ent_path = args.entitlements_path.strip() or None
    try:
        summary = verify_mod.verify_artifact_path(
            args.path,
            expected_arches=expected_arches,
            require_signed=bool(args.require_signed),
            check_linkage=bool(args.check_linkage),
            check_nested=bool(args.check_nested),
            entitlements_path=ent_path,
            require_authentic_ui=bool(getattr(args, "require_authentic_ui", False)),
            ui_stack=getattr(args, "ui_stack", "auto"),
            min_bytes=getattr(args, "min_bytes", None),
            ui_tree_path=getattr(args, "ui_tree", "") or None,
        )
    except verify_mod.VerificationError as exc:
        log_error(f"Verification failed: {exc}")
        return 1

    log_info(f"Verification passed ({summary['format']}): {summary['path']}")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    """Inspect host capabilities (Linux, WSL2, Native Windows, Android Termux) and discovered tools."""
    from src.common import emit_github_annotation
    from src.host_adapter import collect_doctor_report
    from src.rust_core import run_rust_doctor

    cache_dir: Path | None = None
    try:
        cache_dir = resolve_local_cache_dir(args.cache_dir, strict_drvfs=False)
    except ValueError:
        cache_dir = None

    proj_raw = str(getattr(args, "project_dir", "") or "").strip()
    proj_dir = Path(os.path.abspath(proj_raw)) if proj_raw else None
    gh_ann = bool(getattr(args, "github_annotations", False))

    report = collect_doctor_report(cache_dir=cache_dir)
    rust_doc = run_rust_doctor(project_dir=proj_dir, github_annotations=gh_ann, json_output=True)
    if isinstance(rust_doc, dict):
        report["rust_doctor"] = rust_doc
    if gh_ann:
        for note in report.get("recommendations") or []:
            emit_github_annotation("warning", str(note), title="apple-cross doctor", emit=True)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0

    log_info(
        f"Host: {report['host_kind']} ({report['arch']}), Python {report['python_version']}, "
        f"SDK layout: {report['sdk_layout_mode']}"
    )
    log_info(f"UDIF DMG engine: {report['udif_dmg_engine']}")
    if report["tls_ca_bundle"]:
        log_info(f"TLS CA bundle: {report['tls_ca_bundle']}")
    tools = report.get("discovered_tools") or {}
    for k in sorted(tools):
        log_info(f"  tool[{k}] = {tools[k]}")
    for note in report.get("recommendations") or []:
        log_warn(note)
    return 0


def cmd_build_swiftpm(args: argparse.Namespace) -> int:
    """Build a `Package.swift` executable target and package it directly into `.ipa`/`.tipa`/`.dmg`."""
    from src.xcodeproj_builder import build_xcodeproj

    res = build_xcodeproj(
        package_path=args.package_path,
        target=args.product,
        configuration=args.configuration,
        platform=args.platform,
        bundle_id=args.bundle_id,
        version=args.version,
        short_version=args.short_version,
        deployment_target=args.deployment_target,
        codesign_identity=args.codesign_identity,
        p12_file=args.p12_file,
        p12_password=args.p12_password,
        windows_cert_thumbprint=args.windows_cert_thumbprint,
        mobileprovision_file=args.mobileprovision_file,
        entitlements_path=args.entitlements_path,
        output_dir=args.output_dir,
        ipa_out=args.ipa_out,
        create_tipa=bool(args.create_tipa),
        dmg_out=args.dmg_out,
        check_linkage=bool(args.check_linkage),
    )
    print(json.dumps(res, indent=2, sort_keys=True))
    return 0


def cmd_extract_tbd(args: argparse.Namespace) -> int:
    """Extract TAPI `.tbd` v4 link stubs from a Mach-O dylib or `dyld_shared_cache`."""
    from src.dyld_tbd_extractor import main as tbd_main

    cli_args: list[str] = ["--output", args.output, "--platform", args.platform]
    if args.macho:
        cli_args.extend(["--macho", args.macho])
    if args.dyld_cache:
        cli_args.extend(["--dyld-cache", args.dyld_cache])
    if args.install_name:
        cli_args.extend(["--install-name", args.install_name])
    for fw in args.framework:
        cli_args.extend(["--framework", fw])
    for et in args.extra_target:
        cli_args.extend(["--extra-target", et])
    return int(tbd_main(cli_args))


def cmd_deploy_idroid(args: argparse.Namespace) -> int:
    """Unpack an `.ipa`/`.tipa` and stage it into a local rooted Android `iDroid` container."""
    from src.host_adapter import stage_ipa_for_local_idroid

    result = stage_ipa_for_local_idroid(
        args.ipa,
        idroid_root=args.idroid_root,
        bundle_id_override=args.bundle_id,
        app_uuid=args.uuid,
        dry_run=bool(args.dry_run),
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def _cmd_provision(args: argparse.Namespace) -> int:
    from src.provision_and_sideload import provision_via_app_store_connect

    out = provision_via_app_store_connect(
        key_id=args.key_id,
        issuer_id=args.issuer_id,
        private_key_input=args.private_key,
        bundle_id=args.bundle_id,
        out_dir=args.out_dir,
        profile_type=args.profile_type,
        certificate_type=args.certificate_type,
        device_udid=args.device_udid,
        p12_password=args.p12_password,
    )
    print(json.dumps(out, indent=2))
    return 0


def _cmd_sideload(args: argparse.Namespace) -> int:
    from src.provision_and_sideload import (
        audit_ipa_for_livecontainer_and_sidestore,
        generate_sidestore_source_feed,
        push_ipa_to_connected_device,
    )

    payload: dict[str, Any] = {
        "audit": audit_ipa_for_livecontainer_and_sidestore(args.ipa_path),
    }
    if args.source_out:
        dl = args.download_url or f"http://127.0.0.1:8000/{Path(args.ipa_path).name}"
        payload["feed"] = generate_sidestore_source_feed(
            args.ipa_path,
            args.source_out,
            download_url=dl,
            icon_url=args.icon_url,
        )
    if args.install:
        payload["install"] = push_ipa_to_connected_device(args.ipa_path, udid=args.udid)
    print(json.dumps(payload, indent=2))
    return 0 if payload["audit"]["passed"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="macos-cross",
        description=(
            "Cross-compile, sign, notarize, and package macOS .app/.dmg/.pkg/.xcframework "
            "apps locally on Linux and Windows WSL2."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # --- setup ---
    p_setup = sub.add_parser(
        "setup",
        help="Stage macOS SDK, LLVM wrappers, rcodesign, dmg, brew-deps, and optional Swift/NSH/Kotlin/Native into persistent native ext4 cache.",
    )
    p_setup.add_argument(
        "--accept-apple-sdk-license",
        action="store_true",
        help="Accept the Apple Xcode and Apple SDKs Agreement before fetching Apple CLT SDK packages.",
    )
    p_setup.add_argument(
        "--skip-sdk",
        action="store_true",
        help="Skip Apple SDK staging (<1s fast path for sign/package/verify-only jobs).",
    )
    p_setup.add_argument(
        "--sdk-mode",
        default="full",
        choices=("full", "minimal-stubs"),
        help="SDK staging mode: 'full' (default Apple CLT) or 'minimal-stubs' (Clean-Room zero-CDN stubs).",
    )
    p_setup.add_argument(
        "--cache-dir",
        default=None,
        help="Persistent cache directory on native Linux ext4 (default: ~/.cache/macos-cross).",
    )
    p_setup.add_argument(
        "--strict-cache-dir",
        action="store_true",
        help="Fail immediately instead of auto-falling back to ~/.cache/macos-cross when --cache-dir is on DrvFS/9p.",
    )
    p_setup.add_argument("--deployment-target", default="13.0")
    p_setup.add_argument(
        "--enable-ios",
        action="store_true",
        help="Synthesize zero-Xcode iPhoneOS.sdk & iPhoneSimulator.sdk from MacOSX.sdk/System/iOSSupport and export iOS cross toolchains.",
    )
    p_setup.add_argument("--ios-deployment-target", default="16.0")
    p_setup.add_argument("--enable-watchos", action="store_true", help="Synthesize WatchOS.sdk & WatchSimulator.sdk.")
    p_setup.add_argument("--watchos-deployment-target", default="10.0")
    p_setup.add_argument("--enable-tvos", action="store_true", help="Synthesize AppleTVOS.sdk & AppleTVSimulator.sdk.")
    p_setup.add_argument("--tvos-deployment-target", default="17.0")
    p_setup.add_argument("--enable-visionos", action="store_true", help="Synthesize XROS.sdk & XRSimulator.sdk (visionOS).")
    p_setup.add_argument("--visionos-deployment-target", default="2.0")
    p_setup.add_argument("--enable-all-apple-sdks", action="store_true", help="Synthesize iOS, watchOS, tvOS, and visionOS SDKs in one step.")
    p_setup.add_argument("--sdk-major-version", default="")
    p_setup.add_argument("--sdk-archive-url", default="")
    p_setup.add_argument("--sdk-archive-sha256", default="")
    p_setup.add_argument("--local-sdk-path", default="")
    p_setup.add_argument(
        "--brew-deps",
        default="",
        help="Comma-separated Homebrew Core formulas to stage as prebuilt macOS arm64/x86_64 sysroots (e.g. 'sdl3,libusb,zstd').",
    )
    p_setup.add_argument("--install-swift", action="store_true")
    p_setup.add_argument("--swift-version", default="")
    p_setup.add_argument(
        "--install-nsh",
        action="store_true",
        help="Install Native Shell (nsh.dev) into persistent cache and auto-bump MACOSX_DEPLOYMENT_TARGET to 14.0.",
    )
    p_setup.add_argument("--nsh-version", default="")
    p_setup.add_argument(
        "--no-codesign-shim",
        action="store_true",
        help="Skip installing the drop-in Linux `codesign` shim wrapper into <cache>/env/bin.",
    )
    p_setup.add_argument("--kotlin-native", action="store_true")
    p_setup.add_argument("--kotlin-version", default="2.5.0")
    p_setup.add_argument("--compose-version", default="")
    p_setup.add_argument("--targets", default="macos_arm64")
    p_setup.add_argument("--ios-sdk-path", default="")
    p_setup.add_argument("--ios-simulator-sdk-path", default="")
    p_setup.add_argument(
        "--force",
        action="store_true",
        help="Force re-staging even if a valid cached toolchain already exists.",
    )
    p_setup.set_defaults(handler=cmd_setup)

    # --- env ---
    p_env = sub.add_parser(
        "env",
        help='Print shell-safe `export KEY=...` lines for `eval "$(macos-cross env)"`.',
    )
    p_env.add_argument("--cache-dir", default=None)
    p_env.add_argument("--strict-cache-dir", action="store_true")
    p_env.add_argument(
        "--shell",
        default="posix",
        choices=("auto", "posix", "powershell", "pwsh", "cmd"),
        help="Target shell syntax for exported environment variables (default: posix).",
    )
    p_env.add_argument(
        "--kotlin-native",
        action="store_true",
        help="Require and export Kotlin/Native environment variables (also exported automatically if configured).",
    )
    p_env.set_defaults(handler=cmd_env)

    # --- build ---
    p_build = sub.add_parser(
        "build",
        help="Execute a build command with cached macOS cross env and native WSL2 ext4 Cargo/Gradle/CMake build caches.",
    )
    p_build.add_argument("--cache-dir", default=None)
    p_build.add_argument("--strict-cache-dir", action="store_true")
    p_build.add_argument(
        "--workspace",
        default="",
        help="Workspace directory to execute the build command in (defaults to current directory).",
    )
    p_build.add_argument(
        "build_cmd",
        nargs=argparse.REMAINDER,
        help="Build command to execute (pass after `--`).",
    )
    p_build.set_defaults(handler=cmd_build)

    # --- remote-test ---
    p_remote = sub.add_parser(
        "remote-test",
        help="Dispatch a remote GitHub Actions Apple-OS test workflow (e.g. xcode-linux-arm-action) and download screenshots/audio/logs.",
    )
    p_remote.add_argument("--repo", required=True, help="Target GitHub repository (`owner/repo`).")
    p_remote.add_argument(
        "--workflow",
        default="build-and-test-on-idroid.yml",
        help="Workflow filename or ID to dispatch via `gh workflow run`.",
    )
    p_remote.add_argument("--ref", default="", help="Optional git branch or tag ref.")
    p_remote.add_argument("--artifact", default="", help="Optional specific artifact name to download.")
    p_remote.add_argument(
        "--out-dir",
        default="remote-test-artifacts",
        help="Local output directory for downloaded screenshots, .wav audio, and symbolicated logs.",
    )
    p_remote.add_argument("--poll-seconds", type=int, default=30)
    p_remote.add_argument("--timeout-minutes", type=int, default=30)
    p_remote.add_argument(
        "--input",
        action="append",
        default=[],
        help="Optional workflow_dispatch input as KEY=VALUE (repeatable).",
    )
    p_remote.set_defaults(handler=cmd_remote_test)

    # --- package ---
    p_pkg = sub.add_parser(
        "package",
        help="Bundle, strip, sign, optionally notarize, and build .dmg/.pkg/.xcframework/Homebrew/updater artifacts using cached tools.",
    )
    p_pkg.add_argument("--cache-dir", default=None)
    p_pkg.add_argument("--strict-cache-dir", action="store_true")
    p_pkg.add_argument("--app-name", required=True)
    p_pkg.add_argument("--bundle-id", required=True)
    p_pkg.add_argument("--version", default="1.0.0")
    p_pkg.add_argument("--short-version", default="")
    p_pkg.add_argument("--min-macos-version", default="13.0")
    p_pkg.add_argument("--bundle-type", default="app")
    p_pkg.add_argument("--bundle-extension", default="")
    p_pkg.add_argument("--arm64-binary", default="")
    p_pkg.add_argument("--x64-binary", default="")
    p_pkg.add_argument("--universal", action="store_true")
    p_pkg.add_argument("--app-bundle", default="")
    p_pkg.add_argument("--jvm-jars-dir", default="")
    p_pkg.add_argument("--main-class", default="")
    p_pkg.add_argument("--main-jar", default="")
    p_pkg.add_argument("--jdk-version", default="21")
    p_pkg.add_argument(
        "--jdk-modules",
        default="java.base,java.desktop,java.logging,jdk.unsupported",
    )
    p_pkg.add_argument("--jvm-options", default="")
    p_pkg.add_argument("--jvm-arch", default="arm64")
    p_pkg.add_argument("--icon-path", default="")
    p_pkg.add_argument("--info-plist-path", default="")
    p_pkg.add_argument("--info-plist-extra", default="")
    p_pkg.add_argument("--resources-dir", default="")
    p_pkg.add_argument("--frameworks-dir", default="")
    p_pkg.add_argument("--no-strip-symbols", action="store_true")
    p_pkg.add_argument("--extract-dsym", action="store_true")
    p_pkg.add_argument("--codesign-identity", default="adhoc")
    p_pkg.add_argument("--p12-file", default="")
    p_pkg.add_argument("--p12-base64", default="")
    p_pkg.add_argument("--p12-password", default="")
    p_pkg.add_argument("--cert-sha1", default="")
    p_pkg.add_argument("--windows-cert-thumbprint", default="")
    p_pkg.add_argument("--entitlements-path", default="")
    p_pkg.add_argument("--notarize", action="store_true")
    p_pkg.add_argument("--notary-submission-id", default="")
    p_pkg.add_argument("--timestamp-url", default="")
    p_pkg.add_argument("--app-store-connect-key-id", default="")
    p_pkg.add_argument("--app-store-connect-issuer-id", default="")
    p_pkg.add_argument("--app-store-connect-private-key", default="")
    p_pkg.add_argument("--output-dir", default="dist-macos")
    p_pkg.add_argument(
        "--dmg-out",
        default="",
        help="Optional exact destination file path for the final .dmg (supports /mnt/c/... on WSL2).",
    )
    p_pkg.add_argument("--no-dmg", action="store_true")
    p_pkg.add_argument("--build-pkg", action="store_true")
    p_pkg.add_argument("--channels", default="", help="Comma-separated distribution channels ('app-store,developer-id').")
    p_pkg.add_argument("--pkg-install-location", default="/Applications")
    p_pkg.add_argument("--pkg-scripts-dir", default="")
    p_pkg.add_argument("--installer-p12-file", default="")
    p_pkg.add_argument("--installer-p12-base64", default="")
    p_pkg.add_argument("--installer-p12-password", default="")
    p_pkg.add_argument("--build-xcframework", action="store_true")
    p_pkg.add_argument("--xcframework-name", default="")
    p_pkg.add_argument("--xcframework-slices", default="")
    p_pkg.add_argument("--xcframework-headers", default="")
    p_pkg.add_argument("--xcframework-modulemap", default="")
    p_pkg.add_argument("--generate-homebrew", action="store_true")
    p_pkg.add_argument("--homebrew-url-arm64", default="")
    p_pkg.add_argument("--homebrew-url-x64", default="")
    p_pkg.add_argument("--homebrew-homepage", default="")
    p_pkg.add_argument("--homebrew-desc", default="")
    p_pkg.add_argument("--build-updater-archive", action="store_true")
    p_pkg.set_defaults(handler=cmd_package)

    # --- package-ipa ---
    p_ipa = sub.add_parser(
        "package-ipa",
        help="Assemble, strip, bottom-up sign, pack, and verify iOS .ipa / .tipa bundles locally on Linux/WSL2.",
    )
    p_ipa.add_argument("--app-name", required=True)
    p_ipa.add_argument("--bundle-id", required=True)
    p_ipa.add_argument("--display-name", default="")
    p_ipa.add_argument("--version", default="1")
    p_ipa.add_argument("--short-version", default="1.0.0")
    p_ipa.add_argument("--min-ios-version", default="16.0")
    p_ipa.add_argument("--arm64-binary", default="")
    p_ipa.add_argument("--app-bundle", default="")
    p_ipa.add_argument("--icon-path", default="")
    p_ipa.add_argument("--info-plist-path", default="")
    p_ipa.add_argument("--privacy-manifest-path", default="")
    p_ipa.add_argument("--resources-dir", default="")
    p_ipa.add_argument("--frameworks-dir", default="")
    p_ipa.add_argument("--bundles-dir", default="")
    p_ipa.add_argument("--scene-delegate-class", default="")
    p_ipa.add_argument("--info-plist-extra", default="")
    p_ipa.add_argument("--allow-local-networking", action="store_true")
    p_ipa.add_argument("--no-strip-symbols", action="store_true")
    p_ipa.add_argument("--extract-dsym", action="store_true")
    p_ipa.add_argument("--codesign-identity", default="adhoc")
    p_ipa.add_argument("--p12-file", default="")
    p_ipa.add_argument("--p12-base64", default="")
    p_ipa.add_argument("--p12-password", default="")
    p_ipa.add_argument("--cert-sha1", default="")
    p_ipa.add_argument("--windows-cert-thumbprint", default="")
    p_ipa.add_argument("--mobileprovision-file", default="")
    p_ipa.add_argument("--mobileprovision-base64", default="")
    p_ipa.add_argument("--entitlements-path", default="")
    p_ipa.add_argument("--preserve-raw-entitlements", action="store_true")
    p_ipa.add_argument("--package-format", default="ipa", choices=("ipa", "tipa", "both"))
    p_ipa.add_argument("--output-dir", default="dist-ios")
    p_ipa.add_argument("--ipa-out", default="")
    p_ipa.add_argument("--altstore-source-out", default="")
    p_ipa.add_argument("--download-url", default="")
    p_ipa.add_argument(
        "--check-linkage",
        action=argparse.BooleanOptionalAction,
        default=True,
    )
    p_ipa.set_defaults(handler=cmd_package_ipa)

    # --- miniapp ---
    p_mini = sub.add_parser(
        "miniapp",
        help="Package H5/WebView, FinClip, or uni-app offline projects into iOS .ipa/.tipa & optional macOS .dmg.",
    )
    p_mini.add_argument("--engine", default="webview", choices=("webview", "finclip", "uniapp"))
    p_mini.add_argument("--app-name", required=True)
    p_mini.add_argument("--bundle-id", required=True)
    p_mini.add_argument("--display-name", default="")
    p_mini.add_argument("--version", default="1")
    p_mini.add_argument("--short-version", default="1.0.0")
    p_mini.add_argument("--min-ios-version", default="16.0")
    p_mini.add_argument("--min-macos-version", default="13.0")
    p_mini.add_argument("--www-dir", default="")
    p_mini.add_argument("--respect-safe-area", action="store_true")
    p_mini.add_argument("--build-macos-dmg", action="store_true")
    p_mini.add_argument("--sdk-path", default="")
    p_mini.add_argument("--sdk-url", default="")
    p_mini.add_argument("--sdk-sha256", default="")
    p_mini.add_argument("--ext-sdk-path", default="")
    p_mini.add_argument("--ext-sdk-url", default="")
    p_mini.add_argument("--miniapp-dir", default="")
    p_mini.add_argument("--miniapp-zip", default="")
    p_mini.add_argument("--applet-id", default="")
    p_mini.add_argument("--finclip-sdk-key", default="")
    p_mini.add_argument("--finclip-sdk-secret", default="")
    p_mini.add_argument("--finclip-api-server", default="https://api.finclip.com")
    p_mini.add_argument("--crypt-type", default="SM")
    p_mini.add_argument("--uni-sdk-dir", default="")
    p_mini.add_argument("--uni-appid", default="")
    p_mini.add_argument("--dcloud-appkey", default="")
    p_mini.add_argument("--dcloud-uniplugins", default="")
    p_mini.add_argument("--icon-path", default="")
    p_mini.add_argument("--info-plist-path", default="")
    p_mini.add_argument("--privacy-manifest-path", default="")
    p_mini.add_argument("--no-strip-symbols", action="store_true")
    p_mini.add_argument("--codesign-identity", default="adhoc")
    p_mini.add_argument("--p12-file", default="")
    p_mini.add_argument("--p12-base64", default="")
    p_mini.add_argument("--p12-password", default="")
    p_mini.add_argument("--mobileprovision-file", default="")
    p_mini.add_argument("--mobileprovision-base64", default="")
    p_mini.add_argument("--entitlements-path", default="")
    p_mini.add_argument("--package-format", default="ipa", choices=("ipa", "tipa", "both"))
    p_mini.add_argument("--create-tipa", action="store_true")
    p_mini.add_argument("--output-dir", default="dist-miniapp")
    p_mini.add_argument("--ipa-out", default="")
    p_mini.add_argument("--altstore-source-out", default="")
    p_mini.add_argument("--download-url", default="")
    p_mini.add_argument("--icon-url", default="")
    p_mini.add_argument("--tint-color", default="#0366d6")
    p_mini.add_argument("--developer-name", default="")
    p_mini.add_argument("--app-subtitle", default="")
    p_mini.add_argument("--localized-description", default="")
    p_mini.add_argument("--check-linkage", action=argparse.BooleanOptionalAction, default=True)
    p_mini.set_defaults(handler=cmd_miniapp)

    # --- xcodebuild ---
    p_xc = sub.add_parser(
        "xcodebuild",
        aliases=["build-xcodeproj"],
        help="Directly compile pure SwiftUI .xcodeproj / .xcworkspace / Package.swift to iOS .ipa/.tipa or macOS .dmg.",
    )
    p_xc.add_argument("--project-path", default="")
    p_xc.add_argument("--workspace-path", default="")
    p_xc.add_argument("--package-path", default="")
    p_xc.add_argument("--scheme", default="")
    p_xc.add_argument("--target", default="")
    p_xc.add_argument("--configuration", default="Release")
    p_xc.add_argument("--arch", default="arm64", choices=["arm64", "x86_64", "universal"], help="Target architecture (universal supported on macOS).")
    p_xc.add_argument("--platform", default="ios", choices=("ios", "macos", "watchos", "tvos", "visionos"))
    p_xc.add_argument("--bundle-id", default="")
    p_xc.add_argument("--version", default="")
    p_xc.add_argument("--short-version", default="")
    p_xc.add_argument("--deployment-target", default="")
    p_xc.add_argument("--scene-delegate-class", default="")
    p_xc.add_argument("--allow-skip-proprietary-assets", action="store_true")
    p_xc.add_argument("--no-strip-symbols", action="store_true")
    p_xc.add_argument("--codesign-identity", default="adhoc")
    p_xc.add_argument("--p12-file", default="")
    p_xc.add_argument("--p12-base64", default="")
    p_xc.add_argument("--p12-password", default="")
    p_xc.add_argument("--windows-cert-thumbprint", default="")
    p_xc.add_argument("--mobileprovision-file", default="")
    p_xc.add_argument("--mobileprovision-base64", default="")
    p_xc.add_argument("--entitlements-path", default="")
    p_xc.add_argument("--output-dir", default="dist-xcodebuild")
    p_xc.add_argument("--ipa-out", default="")
    p_xc.add_argument("--create-tipa", action="store_true")
    p_xc.add_argument("--dmg-out", default="")
    p_xc.add_argument("--altstore-source-out", default="")
    p_xc.add_argument("--download-url", default="")
    p_xc.add_argument("--icon-url", default="")
    p_xc.add_argument("--check-linkage", action=argparse.BooleanOptionalAction, default=True)
    p_xc.set_defaults(handler=cmd_xcodebuild)

    # --- verify ---
    p_verify = sub.add_parser(
        "verify",
        help="Verify Mach-O binaries, bundles, @rpath linkage, entitlements, .dmg, Flat .pkg, or .xcframework(.zip).",
    )
    p_verify.add_argument(
        "path",
        help="Path to Mach-O binary, macOS bundle, .dmg, .pkg, or .xcframework(.zip).",
    )
    p_verify.add_argument(
        "--arches",
        default="",
        help="Comma-separated expected CPU architectures (e.g. 'arm64', 'arm64,x86_64', 'universal').",
    )
    p_verify.add_argument(
        "--require-signed",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Require valid LC_CODE_SIGNATURE SuperBlob and CodeDirectory on every Mach-O slice.",
    )
    p_verify.add_argument(
        "--check-linkage",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Audit LC_RPATH and dylib load command closure (default: enabled).",
    )
    p_verify.add_argument(
        "--check-nested",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Recursively scan and verify nested Mach-O binaries in bundles (default: enabled).",
    )
    p_verify.add_argument(
        "--entitlements-path",
        default="",
        help="Optional entitlements .plist file to verify against embedded CSSLOT_ENTITLEMENTS (0xFADE7171).",
    )
    p_verify.add_argument("--require-authentic-ui", action="store_true")
    p_verify.add_argument("--ui-stack", default="auto")
    p_verify.add_argument("--min-bytes", type=int, default=None)
    p_verify.add_argument("--ui-tree", default="")
    p_verify.set_defaults(handler=cmd_verify)

    # --- doctor ---
    p_doc = sub.add_parser(
        "doctor",
        help="Inspect multi-host capabilities (Linux, WSL2, Pure Native Windows, Android Termux) and discovered tools.",
    )
    p_doc.add_argument("--cache-dir", default=None)
    p_doc.add_argument("--project-dir", default="")
    p_doc.add_argument("--github-annotations", action="store_true")
    p_doc.add_argument("--json", action="store_true", help="Emit machine-readable JSON diagnostic report.")
    p_doc.set_defaults(handler=cmd_doctor)

    # --- deploy-idroid ---
    p_idroid = sub.add_parser(
        "deploy-idroid",
        help="Stage a built .ipa/.tipa directly into a local rooted Android iDroid container.",
    )
    p_idroid.add_argument("--ipa", required=True, help="Path to built .ipa or .tipa archive.")
    p_idroid.add_argument(
        "--idroid-root",
        default="/data/local/idroid",
        help="Root directory of the local Android iDroid container (default: /data/local/idroid).",
    )
    p_idroid.add_argument("--bundle-id", default="", help="Optional bundle identifier override.")
    p_idroid.add_argument("--uuid", default="", help="Optional deterministic MCMAppContainer UUID.")
    p_idroid.add_argument("--dry-run", action="store_true", help="Inspect and validate IPA without writing container files.")
    p_idroid.set_defaults(handler=cmd_deploy_idroid)

    # --- build-swiftpm ---
    p_spm = sub.add_parser(
        "build-swiftpm",
        help="Compile a SwiftPM Package.swift executable target and bundle it into a signed .ipa/.tipa or UDZO .dmg.",
    )
    p_spm.add_argument("--package-path", default=".", help="Directory containing Package.swift (default: current directory).")
    p_spm.add_argument("--product", default="", help="Executable product name in Package.swift.")
    p_spm.add_argument("--configuration", default="Release")
    p_spm.add_argument("--platform", default="ios", choices=("ios", "macos", "watchos", "tvos", "visionos"))
    p_spm.add_argument("--bundle-id", default="com.example.swiftpmapp")
    p_spm.add_argument("--version", default="1")
    p_spm.add_argument("--short-version", default="1.0.0")
    p_spm.add_argument("--deployment-target", default="")
    p_spm.add_argument("--codesign-identity", default="adhoc")
    p_spm.add_argument("--p12-file", default="")
    p_spm.add_argument("--p12-password", default="")
    p_spm.add_argument("--windows-cert-thumbprint", default="")
    p_spm.add_argument("--mobileprovision-file", default="")
    p_spm.add_argument("--entitlements-path", default="")
    p_spm.add_argument("--output-dir", default="dist-swiftpm")
    p_spm.add_argument("--ipa-out", default="")
    p_spm.add_argument("--create-tipa", action="store_true")
    p_spm.add_argument("--dmg-out", default="")
    p_spm.add_argument("--check-linkage", action=argparse.BooleanOptionalAction, default=True)
    p_spm.set_defaults(handler=cmd_build_swiftpm)

    # --- extract-tbd ---
    p_tbd = sub.add_parser(
        "extract-tbd",
        help="Extract TAPI .tbd v4 link stubs from a Mach-O dylib or Apple dyld_shared_cache.",
    )
    p_tbd.add_argument("--macho", default="", help="Path to thin or Universal Mach-O dylib.")
    p_tbd.add_argument("--dyld-cache", default="", help="Path to dyld_shared_cache primary file.")
    p_tbd.add_argument("--output", "-o", required=True, help="Destination .tbd file or SDK root directory.")
    p_tbd.add_argument("--install-name", default="")
    p_tbd.add_argument("--platform", default="ios")
    p_tbd.add_argument("--framework", action="append", default=[])
    p_tbd.add_argument("--extra-target", action="append", default=[])
    p_tbd.set_defaults(handler=cmd_extract_tbd)

    p_prov = sub.add_parser(
        "provision",
        help="Zero-Keychain RSA CSR + App Store Connect API v1 certificate & .mobileprovision generator.",
    )
    p_prov.add_argument("--key-id", required=True, help="App Store Connect API Key ID.")
    p_prov.add_argument("--issuer-id", required=True, help="App Store Connect Issuer ID.")
    p_prov.add_argument("--private-key", required=True, help="Path, PEM, or base64 of AuthKey_*.p8.")
    p_prov.add_argument("--bundle-id", required=True, help="Bundle identifier to register/provision.")
    p_prov.add_argument("--out-dir", default="dist-provision", help="Output directory for key, .cer, .p12, and profile.")
    p_prov.add_argument("--profile-type", default="IOS_APP_DEVELOPMENT")
    p_prov.add_argument("--certificate-type", default="IOS_DEVELOPMENT")
    p_prov.add_argument("--device-udid", default="")
    p_prov.add_argument("--p12-password", default="")
    p_prov.set_defaults(handler=_cmd_provision)

    p_side = sub.add_parser(
        "sideload",
        help="Audit .ipa for LiveContainer/SideStore, generate SideStore apps.json feed, or push over USB/Wi-Fi.",
    )
    p_side.add_argument("ipa_path", help="Path to signed .ipa or .tipa archive.")
    p_side.add_argument("--source-out", default="", help="Optional output path for SideStore/AltStore apps.json feed.")
    p_side.add_argument("--download-url", default="", help="Public/LAN download URL when generating apps.json.")
    p_side.add_argument("--icon-url", default="")
    p_side.add_argument("--install", action="store_true", help="Push .ipa to connected iOS/iPadOS device via pymobiledevice3/ideviceinstaller.")
    p_side.add_argument("--udid", default="", help="Optional target device UDID.")
    p_side.set_defaults(handler=_cmd_sideload)

    def _lazy_run(module_name: str, func_name: str = "run"):
        def _handler(_args: argparse.Namespace) -> int:
            mod = importlib.import_module(module_name)
            getattr(mod, func_name)()
            return 0
        return _handler

    p_fl = sub.add_parser("build-flutter-ios", help="Build authentic zero-Mac Flutter iOS .ipa (via src.flutter_ios_builder).")
    p_fl.set_defaults(handler=_lazy_run("src.flutter_ios_builder"))

    p_rn = sub.add_parser("build-rn-ios", help="Build authentic zero-Mac React Native / Expo iOS .ipa (via src.rn_expo_ios_builder).")
    p_rn.set_defaults(handler=_lazy_run("src.rn_expo_ios_builder"))

    p_unity = sub.add_parser("build-unity-apple", help="Build/sign Unity StandaloneOSX .dmg or Unity-iPhone IL2CPP .ipa (via src.unity_apple_builder).")
    p_unity.set_defaults(handler=_lazy_run("src.unity_apple_builder"))

    p_lr = sub.add_parser("build-lean-rust", help="Build decoupled Lean 4, #![no_std] SIMD Rust, or fused Lean+Rust (via src.lean_rust_action).")
    p_lr.set_defaults(handler=_lazy_run("src.lean_rust_action"))

    p_poly = sub.add_parser("build-polyglot", help="Build 30-language polyglot Apple apps + Wasm2C AOT (via src.polyglot_apple_builder).")
    p_poly.set_defaults(handler=_lazy_run("src.polyglot_apple_builder"))

    p_vpoly = sub.add_parser("verify-polyglot-oss", help="Clone, compile, and 8-gate verify real upstream open-source projects across all 16 polyglot tiers.")
    p_vpoly.add_argument("vpoly_args", nargs=argparse.REMAINDER)
    p_vpoly.set_defaults(handler=lambda ns: int(importlib.import_module("src.verify_polyglot_real_projects").main(list(getattr(ns, "vpoly_args", []) or []))))

    p_godot = sub.add_parser("build-godot-apple", help="Build Godot 4 macOS Universal .dmg or iOS .ipa (via src.godot_apple_builder).")
    p_godot.set_defaults(handler=_lazy_run("src.godot_apple_builder"))

    p_tauri = sub.add_parser("build-tauri-ios", help="Build Tauri v2 iOS .ipa or macOS .dmg bypassing xcode-script (via src.tauri_ios_builder).")
    p_tauri.set_defaults(handler=_lazy_run("src.tauri_ios_builder"))

    p_tf = sub.add_parser("upload-testflight", help="Upload signed iOS .ipa to TestFlight / App Store Connect (via src.asc_upload).")
    p_tf.set_defaults(handler=_lazy_run("src.asc_upload"))

    p_wasi = sub.add_parser("ashell-wasi", help="Run Sixth Host iOS a-Shell / WASI toolchain driver (via src.ashell_wasi_driver).")
    p_wasi.add_argument("wasi_args", nargs=argparse.REMAINDER)

    def _cmd_ashell_wasi(ns: argparse.Namespace) -> int:
        mod = importlib.import_module("src.ashell_wasi_driver")
        if hasattr(mod, "main"):
            return int(mod.main(list(getattr(ns, "wasi_args", []) or [])))
        mod.run()
        return 0

    p_wasi.set_defaults(handler=_cmd_ashell_wasi)

    p_rinit = sub.add_parser(
        "ashell-relay-init",
        help="Generate ~/Documents/.relay.json (0o600) with all 5 required a-Shell HTTPS relay fields.",
    )
    p_rinit.add_argument("--output", default="", help="Explicit .relay.json path (default: ~/Documents/.relay.json).")
    p_rinit.add_argument("--home-dir", default="", help="Override home directory for ~/Documents/.relay.json.")
    p_rinit.add_argument("--bind", default="", help="Relay bind host (default: 127.0.0.1).")
    p_rinit.add_argument("--port", type=int, default=None, help="Relay HTTPS port (default: 8765; e.g. 8766 for mini).")
    p_rinit.add_argument("--mutual-tls", action="store_true", help="Enable mutualTLS (default: false).")
    p_rinit.add_argument("--token", default="", help="Explicit whitespace-free ASCII token (default: random 48 chars).")
    p_rinit.add_argument("--token-length", type=int, default=48, help="Generated random token length (default: 48).")
    p_rinit.add_argument("--force", action="store_true", help="Overwrite existing .relay.json.")

    def _cmd_ashell_relay_init(ns: argparse.Namespace) -> int:
        from src.ashell_wasi_driver import init_ashell_relay_config

        res = init_ashell_relay_config(
            output_path=ns.output or None,
            home_dir=ns.home_dir or None,
            bind=ns.bind,
            port=ns.port,
            mutual_tls=ns.mutual_tls,
            token=ns.token,
            token_length=ns.token_length,
            force=ns.force,
        )
        print(json.dumps(res, indent=2))
        return 0

    p_rinit.set_defaults(handler=_cmd_ashell_relay_init)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    return int(args.handler(args))


if __name__ == "__main__":
    raise SystemExit(main())

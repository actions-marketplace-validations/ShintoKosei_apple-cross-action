"""CLI dispatcher for macos-cross-action modes (`all`, `setup`, `setup-kotlin-native`, `package`, `verify`)."""

from __future__ import annotations

import importlib
import os
import subprocess
import sys
from pathlib import Path

from src.brew_deps import stage_brew_deps
from src.common import (
    emit_github_annotation,
    enforce_apple_sdk_license,
    get_bool_input,
    get_input,
    get_work_dir,
    is_wsl_environment,
    log_error,
    log_info,
    resolve_effective_deployment_target,
    sanitize_wsl_path,
    set_github_output,
    which_linux_tool,
)
from src.export_env import export_toolchain_env
from src.fetch_apple_clt import discover_native_macos_host_sdks, stage_sdk
from src.setup_tools import (
    install_apt_packages,
    install_ikernel_arm64,
    install_libdmg_hfsplus,
    install_nsh,
    install_rcodesign,
    install_rust_core,
    install_swift_toolchain,
)


def _maybe_check_signpost(*, has_native_inputs: bool = False) -> None:
    try:
        signpost = importlib.import_module("src.signpost")
    except ImportError:
        return
    workspace = Path(os.environ.get("GITHUB_WORKSPACE", "").strip() or os.getcwd())
    requested_ipa = any(
        get_input(k, "").lower().endswith(".ipa")
        for k in ("dmg-out", "output-dir", "app-bundle")
    )
    try:
        signpost.check_workspace_signpost(
            workspace,
            requested_ipa=requested_ipa,
            has_native_inputs=has_native_inputs,
        )
    except Exception:
        pass


def run_setup() -> dict[str, str]:
    """Execute the `setup` action workflow: license gate, SDK staging, tools, and env exports."""
    accept_license = get_input("accept-apple-sdk-license", "false")
    skip_sdk = get_bool_input("skip-sdk", False)
    sdk_mode = get_input("sdk-mode", "full").strip().lower() or "full"
    local_sdk_path = get_input("local-sdk-path", "")
    sdk_cache_dir = get_input("sdk-cache-dir", "")
    sdk_archive_url = get_input("sdk-archive-url", "")
    sdk_archive_sha256 = get_input("sdk-archive-sha256", "")
    sdk_major_version = get_input("sdk-major-version", "")
    deployment_target = get_input("deployment-target", "13.0")
    enable_ios = get_bool_input("enable-ios", False)
    ios_deployment_target = get_input("ios-deployment-target", "16.0")
    enable_watchos = get_bool_input("enable-watchos", False)
    watchos_deployment_target = get_input("watchos-deployment-target", "10.0")
    enable_tvos = get_bool_input("enable-tvos", False)
    tvos_deployment_target = get_input("tvos-deployment-target", "17.0")
    enable_visionos = get_bool_input("enable-visionos", False)
    visionos_deployment_target = get_input("visionos-deployment-target", "2.0")
    enable_all_apple_sdks = get_bool_input("enable-all-apple-sdks", False)
    install_swift = get_bool_input("install-swift", False)
    swift_version = get_input("swift-version", "")
    should_install_nsh = get_bool_input("install-nsh", False)
    nsh_version = get_input("nsh-version", "")
    install_codesign_shim = get_bool_input("install-codesign-shim", True)
    brew_deps = get_input("brew-deps", "")
    explicit_work_dir = get_input("work-dir", "")

    native_macos_sdks = (
        discover_native_macos_host_sdks()
        if (
            sys.platform == "darwin"
            and not local_sdk_path.strip()
            and not sdk_archive_url.strip()
            and not skip_sdk
            and sdk_mode != "minimal-stubs"
        )
        else None
    )
    enforce_apple_sdk_license(
        accept_license,
        str(native_macos_sdks.sdk_path) if native_macos_sdks is not None else local_sdk_path,
        skip_sdk=skip_sdk,
        sdk_mode=sdk_mode,
        sdk_archive_url=sdk_archive_url,
    )

    if skip_sdk:
        log_info("skip-sdk='true' active: bypassing Apple SDK staging (<1s fast path).")
        rc_existing = which_linux_tool("rcodesign") or ""
        fast_outputs = {
            "sdk-path": "",
            "clang-rt-path": "",
            "cmake-toolchain-arm64": "",
            "cmake-toolchain-x64": "",
            "meson-cross-arm64": "",
            "meson-cross-x64": "",
            "rcodesign-path": rc_existing,
            "dmg-path": "",
            "nsh-path": "",
            "codesign-shim-path": "",
            "ios-sdk-path": "",
            "ios-simulator-sdk-path": "",
            "clang-rt-ios-path": "",
            "cmake-toolchain-ios-arm64": "",
            "meson-cross-ios-arm64": "",
            "watchos-sdk-path": "",
            "tvos-sdk-path": "",
            "visionos-sdk-path": "",
            "skip-sdk": "true",
            "sdk-mode": "skipped",
        }
        for key, val in fast_outputs.items():
            set_github_output(key, val)
        return fast_outputs

    effective_deployment_target, nsh_detected = resolve_effective_deployment_target(
        deployment_target,
        install_nsh=should_install_nsh,
    )

    work_dir = get_work_dir(explicit_work_dir)
    mirror_profile = get_input("mirror-profile", "auto").strip().lower()
    if mirror_profile == "cn":
        os.environ["APPLE_CROSS_MIRROR_PROFILE"] = "cn"
        os.environ["MACOS_CROSS_MIRROR_PROFILE"] = "cn"

    tool_cache_dir = (
        Path(os.path.abspath(sdk_cache_dir.strip())) / "tools"
        if sdk_cache_dir.strip()
        else None
    )
    if sdk_mode != "minimal-stubs":
        install_apt_packages(tool_cache_dir=tool_cache_dir)

    if tool_cache_dir is not None:
        os.environ["APPLE_CROSS_TOOL_CACHE"] = str(tool_cache_dir)
    from src.host_adapter import detect_host_environment

    host = detect_host_environment()
    rust_core_path: Path | None = None
    if host.is_ios_native:
        from src.rust_core import find_native_ios_rust_core_binary

        rust_core_path = find_native_ios_rust_core_binary(procursus_prefix=host.procursus_prefix)
        if rust_core_path is not None:
            os.environ["APPLE_CROSS_RUST_CORE_BIN"] = str(rust_core_path)
            log_info(
                f"Track B native iOS POSIX host detected: bypassing Wasm sandbox and using native Mach-O core {rust_core_path}."
            )
        else:
            rust_core_path = install_rust_core(tool_cache_dir=tool_cache_dir, work_dir=work_dir)
            if rust_core_path is not None:
                os.environ["APPLE_CROSS_RUST_CORE_BIN"] = str(rust_core_path)
    elif host.is_ashell:
        log_info("Track A iOS/iPadOS a-Shell WASI host detected: skipping native cargo build (delegating to apple-cross-core.wasm).")
    else:
        rust_core_path = install_rust_core(
            tool_cache_dir=tool_cache_dir, work_dir=work_dir
        )
        if rust_core_path is not None:
            os.environ["APPLE_CROSS_RUST_CORE_BIN"] = str(rust_core_path)

    staged = stage_sdk(
        work_dir,
        local_sdk_path=local_sdk_path,
        sdk_archive_url=sdk_archive_url,
        sdk_archive_sha256=sdk_archive_sha256,
        sdk_major_version=sdk_major_version,
        sdk_mode=sdk_mode,
        deployment_target=effective_deployment_target,
        sdk_cache_dir=sdk_cache_dir,
        enable_ios=enable_ios,
        ios_deployment_target=ios_deployment_target,
        enable_watchos=enable_watchos,
        watchos_deployment_target=watchos_deployment_target,
        enable_tvos=enable_tvos,
        tvos_deployment_target=tvos_deployment_target,
        enable_visionos=enable_visionos,
        visionos_deployment_target=visionos_deployment_target,
        enable_all_apple_sdks=enable_all_apple_sdks,
    )

    rcodesign_path = install_rcodesign(
        tool_cache_dir=tool_cache_dir, work_dir=work_dir
    )
    dmg_path = install_libdmg_hfsplus(
        tool_cache_dir=tool_cache_dir, work_dir=work_dir
    )
    if enable_ios or enable_all_apple_sdks:
        install_ikernel_arm64(tool_cache_dir=tool_cache_dir, work_dir=work_dir)

    brew_arm64: Path | None = None
    brew_x64: Path | None = None
    if brew_deps.strip():
        brew_base = (
            Path(os.path.abspath(sdk_cache_dir.strip())) / "brew-sysroot"
            if sdk_cache_dir.strip()
            else work_dir / "brew-sysroot"
        )
        brew_res = stage_brew_deps(
            brew_deps,
            brew_base,
            work_dir=work_dir,
            persist_cache=bool(sdk_cache_dir.strip()),
        )
        brew_arm64 = brew_res.arm64_dir
        brew_x64 = brew_res.x86_64_dir

    exported = export_toolchain_env(
        work_dir=work_dir,
        staged=staged,
        deployment_target=effective_deployment_target,
        ios_deployment_target=ios_deployment_target,
        watchos_deployment_target=watchos_deployment_target,
        tvos_deployment_target=tvos_deployment_target,
        visionos_deployment_target=visionos_deployment_target,
        rcodesign_path=rcodesign_path,
        dmg_path=dmg_path,
        install_codesign_shim=install_codesign_shim,
        nsh_detected=nsh_detected,
        brew_sysroot_arm64=brew_arm64,
        brew_sysroot_x64=brew_x64,
    )

    if install_swift:
        install_swift_toolchain(
            work_dir=work_dir,
            sdk_path=staged.sdk_path,
            bin_dir=exported.bin_dir,
            deployment_target=effective_deployment_target,
            swift_version=swift_version,
            clang_rt_path=staged.clang_rt_path,
            swift_macosx_dir=staged.swift_macosx_dir,
            ios_sdk_path=staged.iphoneos_sdk_path,
            ios_sim_sdk_path=staged.iphonesimulator_sdk_path,
            ios_deployment_target=ios_deployment_target,
            clang_rt_ios_path=staged.clang_rt_ios_path,
            clang_rt_iossim_path=staged.clang_rt_iossim_path,
            watchos_sdk_path=staged.watchos_sdk_path,
            watchos_sim_sdk_path=staged.watchsimulator_sdk_path,
            watchos_deployment_target=watchos_deployment_target,
            tvos_sdk_path=staged.appletvos_sdk_path,
            tvos_sim_sdk_path=staged.appletvsimulator_sdk_path,
            tvos_deployment_target=tvos_deployment_target,
            visionos_sdk_path=staged.xros_sdk_path,
            visionos_sim_sdk_path=staged.xrsimulator_sdk_path,
            visionos_deployment_target=visionos_deployment_target,
            tool_cache_dir=tool_cache_dir,
        )

    nsh_path = ""
    if should_install_nsh:
        nsh_info = install_nsh(
            nsh_version=nsh_version,
            tool_cache_dir=tool_cache_dir,
            work_dir=work_dir,
        )
        nsh_path = nsh_info["nsh_path"]

    _maybe_check_signpost(
        has_native_inputs=bool(
            install_swift
            or should_install_nsh
            or brew_deps.strip()
            or get_input("build-command", "")
            or get_input("arm64-binary", "")
            or get_input("x64-binary", "")
            or get_input("app-bundle", "")
            or get_input("jvm-jars-dir", "")
            or get_input("xcframework-slices", "")
        )
    )

    outputs = {
        "sdk-path": str(staged.sdk_path),
        "clang-rt-path": str(staged.clang_rt_path) if staged.clang_rt_path else "",
        "cmake-toolchain-arm64": str(exported.cmake_toolchain_arm64),
        "cmake-toolchain-x64": str(exported.cmake_toolchain_x64),
        "meson-cross-arm64": (
            str(exported.meson_cross_arm64) if exported.meson_cross_arm64 else ""
        ),
        "meson-cross-x64": (
            str(exported.meson_cross_x64) if exported.meson_cross_x64 else ""
        ),
        "rcodesign-path": str(rcodesign_path),
        "dmg-path": str(dmg_path),
        "nsh-path": nsh_path,
        "codesign-shim-path": (
            str(exported.codesign_shim_path) if exported.codesign_shim_path else ""
        ),
        "ios-sdk-path": str(staged.iphoneos_sdk_path) if staged.iphoneos_sdk_path else "",
        "ios-simulator-sdk-path": (
            str(staged.iphonesimulator_sdk_path) if staged.iphonesimulator_sdk_path else ""
        ),
        "clang-rt-ios-path": str(staged.clang_rt_ios_path) if staged.clang_rt_ios_path else "",
        "cmake-toolchain-ios-arm64": (
            str(exported.cmake_toolchain_ios_arm64)
            if exported.cmake_toolchain_ios_arm64
            else ""
        ),
        "meson-cross-ios-arm64": (
            str(exported.meson_cross_ios_arm64)
            if exported.meson_cross_ios_arm64
            else ""
        ),
        "watchos-sdk-path": str(staged.watchos_sdk_path) if staged.watchos_sdk_path else "",
        "tvos-sdk-path": str(staged.appletvos_sdk_path) if staged.appletvos_sdk_path else "",
        "visionos-sdk-path": str(staged.xros_sdk_path) if staged.xros_sdk_path else "",
    }
    for key, val in outputs.items():
        set_github_output(key, val)
    return outputs


def _run_build_command(command: str) -> None:
    log_info("Running build-command...")
    proc_env = dict(os.environ)
    if is_wsl_environment(proc_env):
        proc_env["PATH"] = sanitize_wsl_path(proc_env.get("PATH", ""), is_wsl=True)
    bash_exe = which_linux_tool("bash", path=proc_env.get("PATH"))
    if os.name != "nt" and bash_exe:
        subprocess.run(
            [bash_exe, "-eo", "pipefail", "-c", command],
            env=proc_env,
            check=True,
        )
    else:
        subprocess.run(command, shell=True, env=proc_env, check=True)


def _should_run_package() -> bool:
    if get_bool_input("build-xcframework", False) and get_input("xcframework-slices", ""):
        return True
    app_name = get_input("app-name", "")
    if not app_name:
        return False
    return any(
        get_input(field, "")
        for field in (
            "arm64-binary",
            "x64-binary",
            "app-bundle",
            "jvm-jars-dir",
            "xcframework-slices",
        )
    )


def run_all() -> None:
    """Execute root all-in-one action: setup -> optional build-command -> optional package."""
    run_setup()

    build_command = get_input("build-command", "")
    if build_command:
        _run_build_command(build_command)

    if _should_run_package():
        pkg_mod = importlib.import_module("src.package_macos")
        pkg_mod.run()


def run_verify() -> dict[str, object]:
    """Execute zero-SDK `verify` mode on a Mach-O, bundle, .dmg, .pkg, or .xcframework."""
    verify_mod = importlib.import_module("src.verify_artifacts")

    target_path = get_input("path", "")
    if not target_path:
        raise ValueError("Missing required input 'path' for verify mode.")

    raw_arches = get_input("arches", "")
    expected_arches = [a.strip() for a in raw_arches.split(",") if a.strip()] or None
    require_signed = get_bool_input("require-signed", True)
    check_linkage = get_bool_input("check-linkage", True)
    check_nested = get_bool_input("check-nested", True)
    entitlements_path = get_input("entitlements-path", "") or None
    require_authentic_ui = get_bool_input("require-authentic-ui", False)
    ui_stack = get_input("ui-stack", "auto") or "auto"
    raw_min_bytes = get_input("min-bytes", "").strip()
    min_bytes = int(raw_min_bytes) if raw_min_bytes.isdigit() else None
    ui_tree_path = get_input("ui-tree-path", "") or None

    summary = verify_mod.verify_artifact_path(
        target_path,
        expected_arches=expected_arches,
        require_signed=require_signed,
        check_linkage=check_linkage,
        check_nested=check_nested,
        entitlements_path=entitlements_path,
        require_authentic_ui=require_authentic_ui,
        ui_stack=ui_stack,
        min_bytes=min_bytes,
        ui_tree_path=ui_tree_path,
    )
    log_info(f"Verification passed ({summary['format']}): {summary['path']}")
    return summary


def run_doctor(
    *,
    project_dir: str | Path | None = None,
    github_annotations: bool | None = None,
) -> dict[str, object]:
    """Run Rust-accelerated or pure-Python environment & project preflight diagnostics."""
    import json
    from src.host_adapter import collect_doctor_report
    from src.rust_core import run_rust_doctor

    eff_proj = Path(project_dir) if project_dir is not None else Path(
        get_input("project-dir", "") or os.environ.get("GITHUB_WORKSPACE", "").strip() or os.getcwd()
    )
    eff_gh_ann = (
        get_bool_input("github-annotations", False)
        if github_annotations is None
        else bool(github_annotations)
    )

    rust_report = run_rust_doctor(
        project_dir=eff_proj if eff_proj.is_dir() else None,
        github_annotations=eff_gh_ann,
        json_output=True,
    )
    py_report = collect_doctor_report()
    findings: list[dict[str, object]] = []
    if isinstance(rust_report, dict) and isinstance(rust_report.get("findings"), list):
        findings.extend(rust_report["findings"])
    elif eff_proj.is_dir():
        for ent_file in sorted(eff_proj.rglob("*.entitlements"))[:16]:
            try:
                txt = ent_file.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if "aps-environment" in txt or "com.apple.developer.associated-domains" in txt:
                findings.append(
                    {
                        "level": "warning",
                        "file": str(ent_file),
                        "line": 1,
                        "message": "Cloud-portal entitlement detected; ad-hoc signing will auto-sanitize unless preserve-raw-entitlements='true'.",
                    }
                )
        for wf_file in sorted((eff_proj / ".github" / "workflows").glob("*.yml"))[:16] if (eff_proj / ".github" / "workflows").is_dir() else []:
            try:
                wf_txt = wf_file.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if "macos-cross-action" in wf_txt and "accept-apple-sdk-license" not in wf_txt and "skip-sdk" not in wf_txt:
                findings.append(
                    {
                        "level": "warning",
                        "file": str(wf_file),
                        "line": 1,
                        "message": "Workflow references apple-cross-action without explicit accept-apple-sdk-license or skip-sdk.",
                    }
                )

    annotations: list[str] = []
    if eff_gh_ann:
        for item in findings:
            ann = emit_github_annotation(
                str(item.get("level") or "warning"),
                str(item.get("message") or ""),
                file=str(item.get("file") or ""),
                line=int(item["line"]) if isinstance(item.get("line"), int) else None,
                title=str(item.get("title") or "apple-cross doctor"),
                emit=True,
            )
            annotations.append(ann)

    combined: dict[str, object] = {
        **py_report,
        "project_dir": str(eff_proj),
        "rust_doctor": rust_report,
        "findings": findings,
        "annotations": annotations,
        "ok": True,
    }
    print(json.dumps(combined, indent=2, sort_keys=True))
    return combined


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        log_error(
            "Missing mode argument. Expected one of: all, setup, setup-kotlin-native, "
            "package, package-ipa, package-miniapp, build-xcodeproj, build-flutter-ios, "
            "build-rn-ios, build-unity-apple, build-godot-apple, build-tauri-ios, "
            "provision, upload-testflight, verify, doctor"
        )
        return 2

    mode = args[0].strip()
    if mode == "setup":
        run_setup()
        return 0
    if mode == "all":
        run_all()
        return 0
    if mode == "setup-kotlin-native":
        mod = importlib.import_module("src.setup_kotlin_native")
        mod.run()
        return 0
    if mode == "package":
        mod = importlib.import_module("src.package_macos")
        mod.run()
        return 0
    if mode == "package-ipa":
        mod = importlib.import_module("src.package_ios")
        mod.run()
        return 0
    if mode == "package-miniapp":
        mod = importlib.import_module("src.package_miniapp")
        mod.run()
        return 0
    if mode == "build-xcodeproj":
        mod = importlib.import_module("src.xcodeproj_builder")
        mod.run()
        return 0
    if mode == "build-flutter-ios":
        mod = importlib.import_module("src.flutter_ios_builder")
        mod.run()
        return 0
    if mode == "build-rn-ios":
        mod = importlib.import_module("src.rn_expo_ios_builder")
        mod.run()
        return 0
    if mode == "build-unity-apple":
        mod = importlib.import_module("src.unity_apple_builder")
        mod.run()
        return 0
    if mode == "build-lean-rust":
        mod = importlib.import_module("src.lean_rust_action")
        mod.run()
        return 0
    if mode == "build-polyglot":
        mod = importlib.import_module("src.polyglot_apple_builder")
        mod.run()
        return 0
    if mode == "verify-polyglot-oss":
        mod = importlib.import_module("src.verify_polyglot_real_projects")
        return int(mod.main(args[1:]))
    if mode == "build-godot-apple":
        mod = importlib.import_module("src.godot_apple_builder")
        mod.run()
        return 0
    if mode == "build-tauri-ios":
        mod = importlib.import_module("src.tauri_ios_builder")
        mod.run()
        return 0
    if mode == "provision":
        mod = importlib.import_module("src.asc_upload")
        mod.run_provision()
        return 0
    if mode == "upload-testflight":
        mod = importlib.import_module("src.asc_upload")
        mod.run()
        return 0
    if mode in ("ashell-wasi", "wasi"):
        mod = importlib.import_module("src.ashell_wasi_driver")
        if hasattr(mod, "main"):
            return int(mod.main(args[1:]))
        mod.run()
        return 0
    if mode == "ashell-relay-init":
        mod = importlib.import_module("src.ashell_wasi_driver")
        return int(mod.main(["ashell-relay-init", *args[1:]]))
    if mode == "doctor":
        run_doctor()
        return 0
    if mode == "verify":
        verify_mod = importlib.import_module("src.verify_artifacts")
        try:
            run_verify()
            return 0
        except (verify_mod.VerificationError, ValueError) as exc:
            log_error(str(exc))
            return 1

    log_error(
        f"Unknown mode: {mode!r}. Expected one of: all, setup, setup-kotlin-native, "
        "package, package-ipa, package-miniapp, build-xcodeproj, build-flutter-ios, "
        "build-rn-ios, build-unity-apple, build-godot-apple, build-tauri-ios, "
        "provision, upload-testflight, verify, doctor"
    )
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

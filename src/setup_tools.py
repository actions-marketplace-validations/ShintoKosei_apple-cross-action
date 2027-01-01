"""Install and verify Linux cross-compilation tools (LLVM 18, rcodesign, libdmg-hfsplus, Swift)."""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tarfile
import zipfile
from pathlib import Path

from src.common import (
    LLVM_PREFERRED_VERSIONS,
    append_github_env,
    append_github_path,
    download_file,
    ensure_executable,
    find_llvm_tool,
    get_host_arch,
    http_request_with_retry,
    is_github_actions,
    log_info,
    log_warn,
    register_scrub_path,
    run_cmd,
    verify_sha256,
    which_linux_tool,
)
from src.fetch_apple_clt import sanitize_archive_path

APT_BASE_PACKAGES: tuple[str, ...] = (
    "cmake",
    "zlib1g-dev",
    "genisoimage",
    "pkg-config",
    "cpio",
)
APT_PACKAGES: tuple[str, ...] = (
    "clang-18",
    "lld-18",
    "llvm-18",
    "cmake",
    "zlib1g-dev",
    "genisoimage",
    "pkg-config",
    "cpio",
)

RCODESIGN_VERSION = "0.29.0"
RCODESIGN_URLS: dict[str, str] = {
    "x86_64": (
        "https://github.com/indygreg/apple-platform-rs/releases/download/"
        "apple-codesign/0.29.0/"
        "apple-codesign-0.29.0-x86_64-unknown-linux-musl.tar.gz"
    ),
    "aarch64": (
        "https://github.com/indygreg/apple-platform-rs/releases/download/"
        "apple-codesign/0.29.0/"
        "apple-codesign-0.29.0-aarch64-unknown-linux-musl.tar.gz"
    ),
}
RCODESIGN_SHA256: dict[str, str] = {
    "x86_64": "dbe85cedd8ee4217b64e9a0e4c2aef92ab8bcaaa41f20bde99781ff02e600002",
    "aarch64": "4af92c87ddf52f5f2d1258a3b4e56c7dcb8f1b2468df744976c5f139e031961f",
}
RCODESIGN_WINDOWS_URLS: dict[str, str] = {
    "x86_64": (
        "https://github.com/indygreg/apple-platform-rs/releases/download/"
        "apple-codesign/0.29.0/"
        "apple-codesign-0.29.0-x86_64-pc-windows-msvc.zip"
    ),
}
RCODESIGN_WINDOWS_SHA256: dict[str, str] = {
    "x86_64": "54bb500e2da7a8de02fcae0f331d1cac6e6d7173b4281042ff9c528ba3159aaa",
}

LIBDMG_REPO_URL = "https://github.com/fanquake/libdmg-hfsplus.git"
LIBDMG_BRANCH = "only_what_core_needs"
LIBDMG_COMMIT_SHA = "1cc791e4173da9cb0b0cc16c5a1aaa25d5eb5efa"

NSH_INSTALL_SCRIPT_URL = "https://nsh.dev/install.sh"

# Default Ubuntu 24.04 Swift release mapping by major.minor when SDK version is inferred
SWIFT_DEFAULT_PATCH_VERSIONS: dict[str, str] = {
    "6.4": "6.4.4",
    "6.3": "6.3.3",
    "6.2": "6.2",
    "6.1": "6.1.2",
    "6.0": "6.0.3",
    "5.10": "5.10.1",
}

_SWIFT_COMPAT_ARCHIVES: tuple[str, ...] = (
    "libswiftCompatibility50.a",
    "libswiftCompatibility51.a",
    "libswiftCompatibility56.a",
    "libswiftCompatibilityConcurrency.a",
    "libswiftCompatibilityPacks.a",
    "libswiftCompatibilityDynamicReplacements.a",
    "libswiftCompatibilitySpan.a",
)


def _resolve_tool_cache(explicit: Path | None = None, fallback: Path | None = None) -> Path:
    if explicit is not None:
        return explicit
    env_cache = os.environ.get("RUNNER_TOOL_CACHE", "").strip()
    if env_cache:
        cache_path = Path(env_cache)
        try:
            cache_path.mkdir(parents=True, exist_ok=True)
            return cache_path
        except OSError:
            pass
    if fallback is not None:
        return fallback / "tool-cache"
    return Path.home() / ".cache" / "macos-cross-action"


def _select_apt_llvm_version(env: dict[str, str]) -> str:
    """Return the highest APT-available LLVM major version from 21 -> 20 -> 19 -> 18."""
    for ver in LLVM_PREFERRED_VERSIONS:
        res = run_cmd(
            ["apt-cache", "show", f"clang-{ver}"],
            env=env,
            check=False,
            capture_output=True,
        )
        if res.returncode == 0 and f"Package: clang-{ver}" in res.stdout:
            lld_res = run_cmd(
                ["apt-cache", "show", f"lld-{ver}"],
                env=env,
                check=False,
                capture_output=True,
            )
            if lld_res.returncode == 0 and f"Package: lld-{ver}" in lld_res.stdout:
                return ver
    return "18"


def _detected_clang_major(clang_path: str | None) -> int:
    """Return the major version of a detected clang binary, or 0 if unavailable."""
    if not clang_path:
        return 0
    m = re.search(r"clang(?:\+\+)?-(\d+)$", Path(clang_path).name)
    if m:
        return int(m.group(1))
    res = run_cmd([clang_path, "--version"], check=False, capture_output=True)
    if res.returncode == 0:
        vm = re.search(r"clang version (\d+)\.", res.stdout)
        if vm:
            return int(vm.group(1))
    return 0


def _try_offline_apt_deb_cache(
    tool_cache_dir: Path,
    *,
    prefix: list[str],
    env: dict[str, str],
    min_llvm_major: int = 19,
) -> bool:
    """Install cached Ubuntu .deb packages offline via dpkg -i when available."""
    apt_root = tool_cache_dir / "apt-debs"
    if not apt_root.is_dir():
        return False
    resolved_arch = get_host_arch()
    pattern = f"{resolved_arch}-ubuntu2404-llvm*"
    candidates = sorted(
        (d for d in apt_root.glob(pattern) if d.is_dir() and (d / ".complete").is_file()),
        reverse=True,
    )
    for deb_dir in candidates:
        m = re.search(r"llvm(\d+)$", deb_dir.name)
        cached_major = int(m.group(1)) if m else 0
        if cached_major and cached_major < min_llvm_major:
            continue
        debs = sorted(deb_dir.glob("*.deb"))
        if not debs:
            continue
        log_info(f"Installing {len(debs)} cached APT .deb package(s) offline from {deb_dir}...")
        res = run_cmd(
            [*prefix, "dpkg", "-i", *(str(p) for p in debs)],
            env=env,
            check=False,
            capture_output=True,
        )
        if res.returncode == 0:
            return True
        log_warn(f"Offline dpkg -i returned {res.returncode}; repairing dependencies via apt-get -f...")
        run_cmd([*prefix, "apt-get", "update", "-qq"], env=env, check=False)
        fix = run_cmd(
            [*prefix, "apt-get", "install", "-f", "-y", "--no-install-recommends"],
            env=env,
            check=False,
        )
        if fix.returncode == 0:
            return True
    return False


def install_apt_packages(tool_cache_dir: Path | None = None) -> None:
    """Install highest available LLVM (21->18) and host build prerequisites across Linux, Termux, HarmonyOS, and Windows."""
    from src.host_adapter import (
        detect_host_environment,
        discover_harmonyos_tools,
        discover_termux_tools,
        discover_windows_tools,
    )

    host = detect_host_environment()
    if host.is_windows:
        win_tools = discover_windows_tools()
        win_linker = win_tools.get("ld64.lld") or win_tools.get("lld")
        if "clang" in win_tools and win_linker:
            log_info(
                f"Using native Windows LLVM toolchain: clang={win_tools['clang']}, linker={win_linker}"
            )
        else:
            log_warn(
                "Native Windows clang.exe / lld.exe not yet on PATH; install via "
                "`winget install Swift.Toolchain` or `winget install LLVM.LLVM`."
            )
        return

    if host.is_termux:
        t_tools = discover_termux_tools()
        if "clang" in t_tools and "ld64.lld" in t_tools:
            log_info(
                f"Using native Android Termux Bionic LLVM toolchain: clang={t_tools['clang']}, ld64.lld={t_tools['ld64.lld']}"
            )
            return
        pkg_exe = t_tools.get("pkg") or shutil.which("pkg") or shutil.which("apt-get")
        if pkg_exe:
            log_info("Installing native Android Termux packages: clang, lld, llvm...")
            run_cmd([pkg_exe, "install", "-y", "clang", "lld", "llvm"], check=False)
        else:
            log_warn("Termux `pkg` not found; run `pkg install clang lld llvm swift python`.")
        return

    if host.is_ashell:
        log_info(
            "iOS a-Shell WASI host detected: skipping apt-get; using WASI toolchain (`llvm-apple-wasi` + `apple-cross-core.wasm`)."
        )
        return

    if host.is_harmonyos:
        hb_tools = discover_harmonyos_tools()
        hb_clang = str(hb_tools.get("clang", "") or "")
        hb_lld = str(hb_tools.get("ld64.lld") or hb_tools.get("lld") or "")
        if hb_clang and hb_lld:
            log_info(
                f"Using native HarmonyOS Harmonybrew LLVM toolchain: clang={hb_clang}, ld64.lld={hb_lld}"
            )
        elif host.uses_wasi:
            log_info(
                f"HarmonyOS WASI fallback active ({host.wasi_runtime}): skipping apt-get; "
                "using `llvm-apple-wasi` + `apple-cross-core.wasm`."
            )
        else:
            log_warn(
                "HarmonyOS Harmonybrew LLVM 19+ / lld not yet detected; "
                "install split `llvm` and `lld` packages via Harmonybrew (`brew install llvm lld`) "
                "or install `wasmtime`/`iwasm` for WASI fallback."
            )
        return

    if which_linux_tool("apt-get") is None:
        log_warn("apt-get not available on this host; skipping APT package installation.")
        return

    needed: list[str] = []
    clang_path = find_llvm_tool("clang")
    clang_major = _detected_clang_major(clang_path)
    need_llvm = (
        clang_path is None
        or find_llvm_tool("ld64.lld") is None
        or find_llvm_tool("llvm-lipo") is None
    )
    want_llvm_upgrade = not need_llvm and clang_major > 0 and clang_major < 19

    binary_checks = {
        "cmake": "cmake",
        "genisoimage": "genisoimage",
        "pkg-config": "pkg-config",
        "cpio": "cpio",
    }
    for pkg in APT_BASE_PACKAGES:
        bin_name = binary_checks.get(pkg)
        if bin_name is None:
            res = run_cmd(["dpkg", "-s", pkg], check=False, capture_output=True)
            if res.returncode != 0:
                needed.append(pkg)
        elif which_linux_tool(bin_name) is None:
            needed.append(pkg)

    if not need_llvm and not want_llvm_upgrade and not needed:
        log_info(
            "All required APT packages (LLVM 21-18, CMake, zlib1g-dev, genisoimage, pkg-config, cpio) already installed."
        )
        return

    prefix = []
    if hasattr(os, "geteuid") and os.geteuid() != 0 and which_linux_tool("sudo"):
        prefix = ["sudo", "-E"]

    env = dict(os.environ)
    env["DEBIAN_FRONTEND"] = "noninteractive"

    if tool_cache_dir is not None and _try_offline_apt_deb_cache(
        Path(tool_cache_dir), prefix=prefix, env=env, min_llvm_major=19 if (need_llvm or want_llvm_upgrade) else 0
    ):
        return

    run_cmd([*prefix, "apt-get", "update", "-qq"], env=env)

    target_llvm_major = clang_major
    if need_llvm:
        llvm_ver = _select_apt_llvm_version(env)
        target_llvm_major = int(llvm_ver)
        needed = [f"clang-{llvm_ver}", f"lld-{llvm_ver}", f"llvm-{llvm_ver}", *needed]
    elif want_llvm_upgrade:
        llvm_ver = _select_apt_llvm_version(env)
        if int(llvm_ver) > clang_major:
            target_llvm_major = int(llvm_ver)
            log_info(
                f"Upgrading host LLVM from clang-{clang_major} to clang-{llvm_ver} for Apple CLT libc++ compatibility."
            )
            needed = [f"clang-{llvm_ver}", f"lld-{llvm_ver}", f"llvm-{llvm_ver}", *needed]

    if not needed:
        log_info(
            f"All required APT packages already installed (clang-{clang_major}; no newer LLVM found in APT)."
        )
        return

    log_info(f"Installing APT packages: {', '.join(needed)}")
    apt_opts: list[str] = []
    deb_dir: Path | None = None
    if tool_cache_dir is not None:
        resolved_arch = get_host_arch()
        deb_dir = Path(tool_cache_dir) / "apt-debs" / f"{resolved_arch}-ubuntu2404-llvm{target_llvm_major or 0}"
        (deb_dir / "partial").mkdir(parents=True, exist_ok=True)
        apt_opts = [
            "-o",
            "APT::Keep-Downloaded-Packages=true",
            "-o",
            f"Dir::Cache::archives={deb_dir}",
        ]
    run_cmd(
        [*prefix, "apt-get", "install", "-y", "--no-install-recommends", *apt_opts, *needed],
        env=env,
    )
    if deb_dir is not None:
        # apt-get runs as _apt/root and may leave root-owned 0700 partial/ or lock files.
        run_cmd([*prefix, "rm", "-rf", str(deb_dir / "partial"), str(deb_dir / "lock")], env=env, check=False)
        run_cmd([*prefix, "chmod", "-R", "a+rX", str(deb_dir)], env=env, check=False)
        if any(deb_dir.glob("*.deb")):
            (deb_dir / ".complete").write_text("ok\n", encoding="utf-8", newline="\n")


def _write_harmonyos_rcodesign_shim(bin_dir: Path) -> Path:
    """Create a lightweight HarmonyOS rcodesign shim delegating ad-hoc sign to apple-cross-core."""
    import shlex
    from src.host_adapter import posix_bash_shebang

    bin_dir.mkdir(parents=True, exist_ok=True)
    shim_path = bin_dir / "rcodesign"
    repo_root_q = shlex.quote(str(Path(__file__).resolve().parent.parent))
    shim_path.write_text(
        "\n".join(
            [
                posix_bash_shebang(),
                "set -euo pipefail",
                'if [ "${1:-}" = "sign" ]; then',
                "  shift",
                '  _ent=""',
                '  _id=""',
                '  _runtime=0',
                '  _needs_real=0',
                '  _target=""',
                '  while [ "$#" -gt 0 ]; do',
                '    case "$1" in',
                '      --p12-file|--p12-password|--p12-password-file|--pem-file|--windows-store-*|--timestamp-url)',
                "        _needs_real=1",
                "        break",
                "        ;;",
                "      --entitlements-xml-file|--entitlements-xml-path)",
                '        _ent="${2:-}"',
                "        shift 2 || true",
                "        ;;",
                "      --binary-identifier)",
                '        _id="${2:-}"',
                "        shift 2 || true",
                "        ;;",
                "      --code-signature-flags)",
                '        if [ "${2:-}" = "runtime" ]; then _runtime=1; fi',
                "        shift 2 || true",
                "        ;;",
                "      -*)",
                "        shift",
                "        ;;",
                "      *)",
                '        _target="$1"',
                "        shift",
                "        ;;",
                "    esac",
                "  done",
                '  if [ "$_needs_real" -eq 0 ] && [ -n "$_target" ]; then',
                f'    PYTHONPATH={repo_root_q}:${{PYTHONPATH:-}} python3 -c \'import sys; from src.rust_core import run_rust_codesign_adhoc; res = run_rust_codesign_adhoc(sys.argv[1], identifier=sys.argv[2], entitlements_xml_file=sys.argv[3], hardened_runtime=(sys.argv[4] == "1")); sys.exit(0 if res else 1)\' "$_target" "$_id" "$_ent" "$_runtime" && exit 0',
                "  fi",
                "fi",
                'echo "[macos-cross-action] HarmonyOS ohos-musl uses built-in apple-cross-core codesign-adhoc for ad-hoc signing (static Linux rcodesign binaries are incompatible). For .p12 signing or notarization, build rcodesign natively (`cargo install --locked apple-codesign` or set APPLE_CROSS_BUILD_RCODESIGN_FROM_SOURCE=1) or set RCODESIGN_PATH." >&2',
                "exit 1",
                "",
            ]
        ),
        encoding="utf-8",
        newline="\n",
    )
    ensure_executable([shim_path])
    return shim_path


def install_rcodesign(
    *,
    arch: str | None = None,
    tool_cache_dir: Path | None = None,
    work_dir: Path | None = None,
    windows: bool | None = None,
) -> Path:
    """Download and verify pinned apple-codesign (rcodesign) for Linux/Termux musl or Windows MSVC.

    On HarmonyOS (`ohos-musl`), static Linux `musl` binaries are not downloaded (raw `svc #0`
    breaks user-space syscall translation); prefers native HarmonyOS `rcodesign` if present,
    optional dynamic source build (`APPLE_CROSS_BUILD_RCODESIGN_FROM_SOURCE=1`), or a shim
    backed by built-in pure-Rust `apple-cross-core codesign-adhoc`.
    """
    from src.host_adapter import (
        detect_host_environment,
        discover_harmonyos_tools,
        is_path_noexec,
        resolve_executable_work_dir,
    )

    host = detect_host_environment()
    is_win = host.is_windows if windows is None else windows
    resolved_arch = arch or get_host_arch()
    if not is_win and sys.platform == "darwin" and not host.is_ashell:
        override = os.environ.get("RCODESIGN_PATH", "").strip()
        if override and Path(override).is_file():
            log_info(f"Using explicit macOS rcodesign via RCODESIGN_PATH: {override}")
            return Path(override)
        host_rc = shutil.which("rcodesign")
        if host_rc and Path(host_rc).is_file():
            log_info(f"Using pre-installed macOS rcodesign on PATH: {host_rc}")
            return Path(host_rc)
        cache_root = _resolve_tool_cache(tool_cache_dir, work_dir)
        macos_rc_dir = cache_root / "rcodesign" / "macos" / resolved_arch / "bin"
        log_info(
            "Native macOS host detected: skipping Linux ELF rcodesign download; "
            "using built-in pure-Rust `apple-cross-core codesign` shim."
        )
        return _write_harmonyos_rcodesign_shim(macos_rc_dir)
    if not is_win and host.is_ashell:
        cache_root = _resolve_tool_cache(tool_cache_dir, work_dir)
        wasi_bin_dir = cache_root / "rcodesign" / "ios-ashell-wasi" / "bin"
        log_info(
            "iOS a-Shell WASI host detected: skipping external rcodesign download; "
            "using built-in `apple-cross-core.wasm codesign`."
        )
        return _write_harmonyos_rcodesign_shim(wasi_bin_dir)
    if not is_win and host.is_harmonyos:
        override = os.environ.get("RCODESIGN_PATH", "").strip()
        if override and Path(override).is_file():
            log_info(f"Using explicit HarmonyOS rcodesign via RCODESIGN_PATH: {override}")
            return Path(override)
        hb_tools = discover_harmonyos_tools()
        hb_rc = str(hb_tools.get("rcodesign", "") or "")
        if hb_rc and Path(hb_rc).is_file():
            log_info(f"Using native Harmonybrew rcodesign: {hb_rc}")
            return Path(hb_rc)
        path_rc = which_linux_tool("rcodesign")
        if path_rc and Path(path_rc).is_file():
            log_info(f"Using host HarmonyOS rcodesign on PATH: {path_rc}")
            return Path(path_rc)

        cache_root = _resolve_tool_cache(tool_cache_dir, work_dir)
        if is_path_noexec(cache_root):
            cache_root = resolve_executable_work_dir(cache_root)
        hb_bin_dir = cache_root / "rcodesign" / "harmonyos" / resolved_arch / "bin"
        hb_rc_bin = hb_bin_dir / "rcodesign"
        if hb_rc_bin.is_file():
            ensure_executable([hb_rc_bin])
            return hb_rc_bin

        if os.environ.get("APPLE_CROSS_BUILD_RCODESIGN_FROM_SOURCE", "").strip().lower() in (
            "1",
            "true",
            "yes",
        ):
            cargo_exe = shutil.which("cargo")
            if cargo_exe:
                from src.rust_core import sanitize_rustflags_for_harmonyos

                build_env = dict(os.environ)
                for rk in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS"):
                    if rk in build_env:
                        build_env[rk] = sanitize_rustflags_for_harmonyos(build_env[rk])
                hb_libs = [str(p) for p in hb_tools.get("ld_library_paths", ())]  # type: ignore[union-attr]
                if hb_libs:
                    existing_ld = build_env.get("LD_LIBRARY_PATH", "").strip()
                    build_env["LD_LIBRARY_PATH"] = f"{':'.join(hb_libs)}:{existing_ld}" if existing_ld else ":".join(hb_libs)
                install_root = hb_bin_dir.parent
                install_root.mkdir(parents=True, exist_ok=True)
                log_info("Building rcodesign from source for HarmonyOS (ohos-musl dynamic libc.so)...")
                res = run_cmd(
                    [cargo_exe, "install", "--locked", "--root", str(install_root), "apple-codesign"],
                    env=build_env,
                    check=False,
                )
                if res.returncode == 0 and hb_rc_bin.is_file():
                    ensure_executable([hb_rc_bin])
                    log_info(f"Built native HarmonyOS rcodesign from source: {hb_rc_bin}")
                    return hb_rc_bin
                log_warn("HarmonyOS rcodesign source build failed; falling back to built-in codesign-adhoc shim.")

        log_info(
            "HarmonyOS host detected: skipping static Linux rcodesign download; "
            "ad-hoc signing will use built-in pure-Rust apple-cross-core codesign-adhoc."
        )
        return _write_harmonyos_rcodesign_shim(hb_bin_dir)
    if is_win:
        win_arch = "x86_64"
        cache_root = _resolve_tool_cache(tool_cache_dir, work_dir)
        bin_dir = cache_root / "rcodesign" / RCODESIGN_VERSION / f"windows-{win_arch}" / "bin"
        rcodesign_exe = bin_dir / "rcodesign.exe"
        if rcodesign_exe.is_file():
            log_info(f"Using cached Windows rcodesign.exe: {rcodesign_exe}")
            return rcodesign_exe

        bin_dir.mkdir(parents=True, exist_ok=True)
        archive_dir = work_dir if work_dir is not None else bin_dir
        archive_dir.mkdir(parents=True, exist_ok=True)
        archive_path = archive_dir / f"apple-codesign-{RCODESIGN_VERSION}-windows-{win_arch}.zip"
        url = RCODESIGN_WINDOWS_URLS[win_arch]
        expected_sha = RCODESIGN_WINDOWS_SHA256[win_arch]

        log_info(f"Downloading Windows rcodesign {RCODESIGN_VERSION} ({win_arch})...")
        download_file(url, archive_path, expected_sha256=expected_sha)
        verify_sha256(archive_path, expected_sha)

        extracted = False
        try:
            with zipfile.ZipFile(archive_path, "r") as zf:
                for info in zf.infolist():
                    clean = sanitize_archive_path(info.filename.replace("\\", "/"))
                    if not info.is_dir() and clean.rsplit("/", 1)[-1].lower() == "rcodesign.exe":
                        with zf.open(info, "r") as src_fp, open(rcodesign_exe, "wb") as dst_fp:
                            shutil.copyfileobj(src_fp, dst_fp)
                        extracted = True
                        break
        finally:
            archive_path.unlink(missing_ok=True)

        if not extracted:
            raise RuntimeError(f"rcodesign.exe not found inside downloaded archive from {url}")
        log_info(f"Installed verified Windows rcodesign.exe to {rcodesign_exe}")
        return rcodesign_exe
    if resolved_arch not in RCODESIGN_URLS:
        raise ValueError(
            f"Unsupported host architecture for rcodesign: {resolved_arch!r}. "
            f"Supported: {sorted(RCODESIGN_URLS.keys())}"
        )

    cache_root = _resolve_tool_cache(tool_cache_dir, work_dir)
    bin_dir = cache_root / "rcodesign" / RCODESIGN_VERSION / resolved_arch / "bin"
    rcodesign_bin = bin_dir / "rcodesign"

    if rcodesign_bin.is_file():
        log_info(f"Using cached rcodesign: {rcodesign_bin}")
        ensure_executable([rcodesign_bin])
        from src.host_adapter import wrap_termux_static_et_exec

        wrap_termux_static_et_exec(rcodesign_bin)
        return rcodesign_bin

    bin_dir.mkdir(parents=True, exist_ok=True)
    archive_dir = work_dir if work_dir is not None else bin_dir
    archive_path = archive_dir / f"apple-codesign-{RCODESIGN_VERSION}-{resolved_arch}.tar.gz"
    url = RCODESIGN_URLS[resolved_arch]
    expected_sha = RCODESIGN_SHA256[resolved_arch]

    log_info(f"Downloading rcodesign {RCODESIGN_VERSION} ({resolved_arch})...")
    download_file(url, archive_path, expected_sha256=expected_sha)
    verify_sha256(archive_path, expected_sha)

    extracted = False
    try:
        with tarfile.open(archive_path, mode="r:gz") as tf:
            for member in tf.getmembers():
                clean = sanitize_archive_path(member.name)
                if member.isfile() and clean.rsplit("/", 1)[-1] == "rcodesign":
                    src_fp = tf.extractfile(member)
                    if src_fp is None:
                        continue
                    with src_fp, open(rcodesign_bin, "wb") as dst_fp:
                        shutil.copyfileobj(src_fp, dst_fp)
                    extracted = True
                    break
    finally:
        archive_path.unlink(missing_ok=True)

    if not extracted:
        raise RuntimeError(
            f"rcodesign binary not found inside downloaded archive from {url}"
        )

    ensure_executable([rcodesign_bin])
    from src.host_adapter import wrap_termux_static_et_exec

    if wrap_termux_static_et_exec(rcodesign_bin):
        log_info(f"Installed Android Termux clean-env trampoline for static ET_EXEC: {rcodesign_bin}")
    log_info(f"Installed verified rcodesign to {rcodesign_bin}")
    return rcodesign_bin


def _write_pure_python_dmg_shim(bin_dir: Path) -> Path:
    """Install a zero-compile pure-Python `dmg` CLI wrapper backed by `src.udif_dmg_writer`."""
    import shlex
    from src.host_adapter import (
        detect_host_environment,
        posix_bash_shebang,
        write_windows_native_wrapper_bundle,
    )

    host = detect_host_environment()
    bin_dir.mkdir(parents=True, exist_ok=True)
    repo_root = Path(__file__).resolve().parent.parent
    udif_py = repo_root / "src" / "udif_dmg_writer.py"
    dmg_bin = bin_dir / "dmg"
    dmg_bin.write_text(
        "\n".join(
            [
                posix_bash_shebang(host),
                "set -euo pipefail",
                'PYTHON_BIN="${APPLE_CROSS_PYTHON:-${MACOS_CROSS_PYTHON:-}}"',
                'if [ -z "$PYTHON_BIN" ]; then',
                '  if command -v python3 >/dev/null 2>&1 && python3 --version >/dev/null 2>&1; then',
                '    PYTHON_BIN="python3"',
                "  else",
                '    PYTHON_BIN="python"',
                "  fi",
                "fi",
                f"export PYTHONPATH={shlex.quote(str(repo_root))}${{PYTHONPATH:+:$PYTHONPATH}}",
                f'exec "$PYTHON_BIN" {shlex.quote(str(udif_py))} "$@"',
                "",
            ]
        ),
        encoding="utf-8",
        newline="\n",
    )
    ensure_executable([dmg_bin])
    emit_win = host.is_windows or (
        os.environ.get("APPLE_CROSS_EMIT_WINDOWS_SHIMS", "").strip().lower() in ("1", "true", "yes")
    )
    if emit_win:
        dmg_exe, _dmg_cmd, _dmg_py = write_windows_native_wrapper_bundle(
            bin_dir=bin_dir,
            stem="dmg",
            driver_config={"mode": "dmg"},
        )
        if host.is_windows:
            return dmg_exe
    return dmg_bin


def install_libdmg_hfsplus(
    *,
    arch: str | None = None,
    tool_cache_dir: Path | None = None,
    work_dir: Path | None = None,
    use_legacy_c_build: bool = False,
) -> Path:
    """Install the pure-Python UDZO `dmg` CLI shim (or build legacy C `libdmg-hfsplus` when opted in)."""
    resolved_arch = arch or get_host_arch()
    cache_root = _resolve_tool_cache(tool_cache_dir, work_dir)
    bin_dir = (
        cache_root / "libdmg-hfsplus" / LIBDMG_COMMIT_SHA / resolved_arch / "bin"
    )
    from src.host_adapter import detect_host_environment

    host = detect_host_environment()
    dmg_bin = bin_dir / ("dmg.exe" if host.is_windows else "dmg")

    if dmg_bin.is_file():
        log_info(f"Using cached dmg tool: {dmg_bin}")
        ensure_executable([dmg_bin])
        return dmg_bin

    want_legacy = use_legacy_c_build or (
        os.environ.get("APPLE_CROSS_LEGACY_LIBDMG", "").strip().lower() in ("1", "true", "yes")
    )
    if not want_legacy:
        installed = _write_pure_python_dmg_shim(bin_dir)
        log_info(f"Installed zero-compile pure-Python UDZO dmg tool at {installed}")
        return installed

    build_base = (work_dir / "libdmg-build") if work_dir is not None else (bin_dir.parent / "build-tmp")
    src_dir = build_base / "src"
    cmake_build_dir = build_base / "build"
    if is_github_actions():
        register_scrub_path(build_base)
    if build_base.exists():
        shutil.rmtree(build_base, ignore_errors=True)
    build_base.mkdir(parents=True, exist_ok=True)

    try:
        log_info(
            f"Cloning libdmg-hfsplus ({LIBDMG_BRANCH} @ {LIBDMG_COMMIT_SHA[:12]})..."
        )
        run_cmd(
            [
                "git",
                "clone",
                "--branch",
                LIBDMG_BRANCH,
                "--single-branch",
                LIBDMG_REPO_URL,
                str(src_dir),
            ]
        )
        run_cmd(["git", "checkout", "--detach", LIBDMG_COMMIT_SHA], cwd=src_dir)
        rev = run_cmd(["git", "rev-parse", "HEAD"], cwd=src_dir, capture_output=True)
        actual_sha = rev.stdout.strip()
        if actual_sha != LIBDMG_COMMIT_SHA:
            raise RuntimeError(
                f"libdmg-hfsplus commit mismatch: expected {LIBDMG_COMMIT_SHA}, got {actual_sha}"
            )

        jobs = str(os.cpu_count() or 2)
        run_cmd(
            [
                "cmake",
                "-S",
                str(src_dir),
                "-B",
                str(cmake_build_dir),
                "-DCMAKE_BUILD_TYPE=Release",
            ]
        )
        run_cmd(["cmake", "--build", str(cmake_build_dir), "--target", "dmg-bin", "-j", jobs])

        built_dmg: Path | None = None
        for candidate in (
            cmake_build_dir / "dmg" / "dmg",
            cmake_build_dir / "dmg" / "dmg-bin",
            cmake_build_dir / "dmg",
        ):
            if candidate.is_file():
                built_dmg = candidate
                break
        if built_dmg is None:
            raise RuntimeError(f"Built `dmg` executable not found under {cmake_build_dir}")

        bin_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(built_dmg, dmg_bin)
        ensure_executable([dmg_bin])
    finally:
        shutil.rmtree(build_base, ignore_errors=True)
    log_info(f"Built and cached libdmg-hfsplus dmg at {dmg_bin}")
    return dmg_bin


def detect_sdk_swift_version(
    sdk_path: Path, swift_macosx_dir: Path | None = None
) -> str | None:
    """Inspect SDK .swiftinterface headers to infer the matching Swift compiler version."""
    search_roots = [sdk_path]
    if swift_macosx_dir and swift_macosx_dir.is_dir():
        search_roots.insert(0, swift_macosx_dir)

    version_re = re.compile(
        r"//\s*swift-compiler-version:.*Swift version\s+(\d+\.\d+(?:\.\d+)?)"
    )

    for root in search_roots:
        for dirpath, _dirs, filenames in os.walk(root):
            for fname in filenames:
                if not fname.endswith(".swiftinterface"):
                    continue
                fpath = Path(dirpath) / fname
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as fh:
                        head = fh.read(2048)
                except OSError:
                    continue
                match = version_re.search(head)
                if match:
                    return match.group(1)
    return None


def resolve_swift_download_url(swift_version: str, arch: str) -> tuple[str, str]:
    """Build official swift.org Ubuntu 24.04 toolchain URL for x86_64 or aarch64."""
    ver = swift_version.strip()
    if ver in SWIFT_DEFAULT_PATCH_VERSIONS:
        ver = SWIFT_DEFAULT_PATCH_VERSIONS[ver]
    if not ver:
        ver = "6.0.3"

    if arch == "x86_64":
        platform_dir = "ubuntu2404"
        platform_suffix = "ubuntu24.04"
    elif arch == "aarch64":
        platform_dir = "ubuntu2404-aarch64"
        platform_suffix = "ubuntu24.04-aarch64"
    else:
        raise ValueError(f"Unsupported architecture for Swift toolchain: {arch!r}")

    url = (
        f"https://download.swift.org/swift-{ver}-release/{platform_dir}/"
        f"swift-{ver}-RELEASE/swift-{ver}-RELEASE-{platform_suffix}.tar.gz"
    )
    return ver, url


def _symlink_or_copy_file(src: Path, dst: Path) -> None:
    if dst.exists() or dst.is_symlink():
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.symlink(src, dst)
    except OSError:
        shutil.copy2(src, dst)


def _symlink_or_copy_dir(src: Path, dst: Path) -> None:
    if dst.exists() or dst.is_symlink():
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.symlink(src, dst)
    except OSError:
        shutil.copytree(src, dst, dirs_exist_ok=True)


def _create_swift_darwin_tools_dir(work_dir: Path) -> Path:
    """Create `<work_dir>/swift-darwin-tools/` containing ONLY `ld` and `ld64.lld` -> `ld64_wrapper.py`."""
    import shlex
    from src.host_adapter import (
        detect_host_environment,
        posix_bash_shebang,
        write_windows_native_wrapper_bundle,
    )

    host = detect_host_environment()
    emit_win = host.is_windows or (
        os.environ.get("APPLE_CROSS_EMIT_WINDOWS_SHIMS", "").strip().lower() in ("1", "true", "yes")
    )
    allowed_names = {
        "ld",
        "ld64.lld",
        "ld.exe",
        "ld.cmd",
        ".ld-driver.py",
        "ld64.lld.exe",
        "ld64.lld.cmd",
        ".ld64.lld-driver.py",
    }
    tools_dir = work_dir / "swift-darwin-tools"
    tools_dir.mkdir(parents=True, exist_ok=True)
    # Remove any stray executables (e.g. clang/swift/swiftc) so -tools-directory stays strictly linker-only.
    for existing in list(tools_dir.iterdir()):
        if existing.name not in allowed_names:
            if existing.is_dir() and not existing.is_symlink():
                shutil.rmtree(existing)
            else:
                existing.unlink(missing_ok=True)

    wrapper_py = Path(__file__).resolve().parent / "ld64_wrapper.py"
    shim_text = "\n".join(
        [
            posix_bash_shebang(host),
            "set -euo pipefail",
            'PYTHON_BIN="${APPLE_CROSS_PYTHON:-${MACOS_CROSS_PYTHON:-}}"',
            'if [ -z "$PYTHON_BIN" ]; then',
            '  if command -v python3 >/dev/null 2>&1 && python3 --version >/dev/null 2>&1; then',
            '    PYTHON_BIN="python3"',
            "  else",
            '    PYTHON_BIN="python"',
            "  fi",
            "fi",
            f'exec "$PYTHON_BIN" {shlex.quote(str(wrapper_py))} "$@"',
            "",
        ]
    )
    for name in ("ld", "ld64.lld"):
        shim = tools_dir / name
        if shim.is_symlink():
            shim.unlink()
        shim.write_text(shim_text, encoding="utf-8", newline="\n")
        ensure_executable([shim])
        if emit_win:
            write_windows_native_wrapper_bundle(
                bin_dir=tools_dir,
                stem=name,
                driver_config={"mode": "ld64-wrapper"},
            )
    if not host.is_windows:
        libtool_shim = tools_dir / "libtool"
        libtool_py = tools_dir / "_apple_cross_libtool.py"
        libtool_py.write_text(
            "#!/usr/bin/env python3\n"
            "import os, shutil, subprocess, sys\n"
            "for cand in ('llvm-libtool-darwin-20', 'llvm-libtool-darwin-19', 'llvm-libtool-darwin-18', 'llvm-libtool-darwin'):\n"
            "    hit = shutil.which(cand)\n"
            "    if hit:\n"
            "        os.execv(hit, [hit, *sys.argv[1:]])\n"
            "out = ''\n"
            "objs = []\n"
            "args = sys.argv[1:]\n"
            "i = 0\n"
            "while i < len(args):\n"
            "    a = args[i]\n"
            "    if a == '-o' and i + 1 < len(args):\n"
            "        out = args[i + 1]; i += 2; continue\n"
            "    if a == '-filelist' and i + 1 < len(args):\n"
            "        with open(args[i + 1], 'r', encoding='utf-8') as fh:\n"
            "            objs.extend(ln.strip() for ln in fh if ln.strip())\n"
            "        i += 2; continue\n"
            "    if a in ('-syslibroot', '-arch_only', '-L') and i + 1 < len(args):\n"
            "        i += 2; continue\n"
            "    if not a.startswith('-'):\n"
            "        objs.append(a)\n"
            "    i += 1\n"
            "ar = shutil.which('llvm-ar-19') or shutil.which('llvm-ar') or shutil.which('ar')\n"
            "if not ar or not out:\n"
            "    sys.exit('apple-cross libtool shim: missing llvm-ar or -o output')\n"
            "raise SystemExit(subprocess.call([ar, 'rcs', out, *objs]))\n",
            encoding="utf-8",
            newline="\n",
        )
        libtool_shim.write_text(
            f"{posix_bash_shebang(host)}\nexec python3 \"{libtool_py}\" \"$@\"\n",
            encoding="utf-8",
            newline="\n",
        )
        ensure_executable([libtool_py, libtool_shim])

    return tools_dir


def _create_swift_darwin_resource_dir(
    work_dir: Path,
    install_dir: Path,
    *,
    shims_dir: Path | None = None,
    swift_macosx_dir: Path | None = None,
) -> Path:
    """Create a Darwin-only Swift `-resource-dir` excluding Linux libdispatch/CoreFoundation headers.

    Official swift.org Linux toolchains place Linux `os/`, `dispatch/`, `Block/`, and `linux/`
    headers directly inside `usr/lib/swift/`. Passing that directory as `-resource-dir` lets
    ClangImporter shadow Apple's Darwin SDK headers (breaking `os/workgroup_object.h`).
    """
    resource_dir = work_dir / "swift-darwin-resource-dir"
    resource_dir.mkdir(parents=True, exist_ok=True)
    for existing in list(resource_dir.iterdir()):
        if existing.is_dir() and not existing.is_symlink():
            shutil.rmtree(existing)
        else:
            existing.unlink(missing_ok=True)

    inst_swift = install_dir / "usr" / "lib" / "swift"

    def _link_entry(name: str, src: Path) -> None:
        resolved = src.resolve()
        if resolved.is_dir():
            _symlink_or_copy_dir(resolved, resource_dir / name)
        elif resolved.is_file():
            _symlink_or_copy_file(resolved, resource_dir / name)

    # shims
    if shims_dir is not None and shims_dir.is_dir():
        _link_entry("shims", shims_dir)
    elif (inst_swift / "shims").is_dir():
        _link_entry("shims", inst_swift / "shims")

    # clang (resolve relative ../clang/<ver> symlinks so they stay valid inside work_dir)
    swift_clang = inst_swift / "clang"
    if swift_clang.exists() and swift_clang.resolve().is_dir():
        _link_entry("clang", swift_clang)
    else:
        clang_root = install_dir / "usr" / "lib" / "clang"
        if clang_root.is_dir():
            clang_vers = sorted(p for p in clang_root.iterdir() if p.is_dir())
            if clang_vers:
                _link_entry("clang", clang_vers[-1])

    # macosx
    if swift_macosx_dir is not None and swift_macosx_dir.is_dir():
        _link_entry("macosx", swift_macosx_dir)
    elif (inst_swift / "macosx").is_dir():
        _link_entry("macosx", inst_swift / "macosx")

    # Darwin-safe allowlist (explicitly omits Linux os/, dispatch/, Block/, CoreFoundation/, linux/)
    for name in (
        "host",
        "bridging",
        "swiftToCxx",
        "iphoneos",
        "iphonesimulator",
        "watchos",
        "watchsimulator",
        "appletvos",
        "appletvsimulator",
        "xros",
        "xrsimulator",
    ):
        cand = inst_swift / name
        if cand.exists() or cand.is_symlink():
            _link_entry(name, cand)

    return resource_dir


def _create_swift_macro_plugin_launcher(
    work_dir: Path,
    install_dir: Path,
) -> Path:
    """Create a host-native SwiftCompilerPlugin launcher for Swift 100% modern macros."""
    from src.host_adapter import (
        detect_host_environment,
        posix_bash_shebang,
        write_windows_native_wrapper_bundle,
    )
    import shlex

    plugin_dir = work_dir / "swift-macro-plugin"
    plugin_dir.mkdir(parents=True, exist_ok=True)
    host = detect_host_environment()

    server_candidates = [
        install_dir / "usr" / "bin" / ("swift-plugin-server.exe" if host.is_windows else "swift-plugin-server"),
        install_dir / "bin" / ("swift-plugin-server.exe" if host.is_windows else "swift-plugin-server"),
    ]
    plugin_server_bin = next((str(c) for c in server_candidates if c.is_file()), "")

    foundation_candidates = [
        install_dir / "usr" / "lib" / "swift" / "host" / "plugins" / "libFoundationMacros.so",
        install_dir / "usr" / "lib" / "swift" / "host" / "plugins" / "FoundationMacros.dll",
        install_dir / "usr" / "bin" / "FoundationMacros.dll",
        install_dir / "bin" / "FoundationMacros.dll",
    ]
    foundation_lib = next((str(c) for c in foundation_candidates if c.is_file()), "")

    env_map: dict[str, str] = {}
    host_lib_dirs = [
        str(d)
        for d in (
            install_dir / "usr" / "lib" / "swift" / "host",
            install_dir / "usr" / "lib",
        )
        if d.is_dir()
    ]
    if host_lib_dirs and not host.is_windows:
        env_map["LD_LIBRARY_PATH"] = ":".join(host_lib_dirs)

    cfg_path = plugin_dir / "macro-plugin-config.json"
    cfg_path.write_text(
        json.dumps(
            {
                "plugin_server_bin": plugin_server_bin,
                "foundation_plugin_lib": foundation_lib,
                "env": env_map,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )

    server_py = Path(__file__).resolve().parent / "swift_macro_plugin_server.py"
    launcher = plugin_dir / "apple-cross-macro-plugin"
    q = shlex.quote
    launcher.write_text(
        "\n".join(
            [
                posix_bash_shebang(host),
                "set -euo pipefail",
                'PYTHON_BIN="${APPLE_CROSS_PYTHON:-${MACOS_CROSS_PYTHON:-}}"',
                'if [ -z "$PYTHON_BIN" ]; then',
                '  if command -v python3 >/dev/null 2>&1 && python3 --version >/dev/null 2>&1; then PYTHON_BIN="python3"; else PYTHON_BIN="python"; fi',
                "fi",
                f'exec "$PYTHON_BIN" {q(str(server_py))} --config {q(str(cfg_path))} "$@"',
                "",
            ]
        ),
        encoding="utf-8",
        newline="\n",
    )
    ensure_executable([launcher])

    emit_win = host.is_windows or (
        os.environ.get("APPLE_CROSS_EMIT_WINDOWS_SHIMS", "").strip().lower() in ("1", "true", "yes")
    )
    if emit_win:
        exe_p, _cmd_p, _py_p = write_windows_native_wrapper_bundle(
            bin_dir=plugin_dir,
            stem="apple-cross-macro-plugin",
            driver_config={
                "mode": "macro-plugin",
                "config_path": str(cfg_path),
            },
        )
        if host.is_windows:
            return exe_p

    return launcher




def ensure_builtin_macro_plugin_flags(work_dir: Path, swiftc_bin: str | Path) -> list[str]:
    """Ensure the built-in SwiftCompilerPlugin launcher exists and return `-load-resolved-plugin` flags if needed."""
    which_hit = shutil.which(str(swiftc_bin)) if not Path(swiftc_bin).is_file() else str(swiftc_bin)
    swiftc_path = Path(which_hit) if which_hit else Path(swiftc_bin)
    wrapper_plugin_target: Path | None = None
    real_swiftc_from_wrapper: Path | None = None
    try:
        if swiftc_path.is_file() and swiftc_path.stat().st_size < 65536:
            head = swiftc_path.read_text(encoding="utf-8", errors="ignore")
            m_plug = re.search(r"#([^#\s'\"]+[\\/]apple-cross-macro-plugin(?:\.exe)?)#", head)
            m_exec = re.search(r"exec\s+['\"]?([^'\"\s]+[\\/]swiftc(?:\.exe)?)", head)
            if m_exec:
                real_swiftc_from_wrapper = Path(m_exec.group(1))
            if m_plug:
                wrapper_plugin_target = Path(m_plug.group(1))
                if wrapper_plugin_target.is_file():
                    return []
    except OSError:
        pass

    base_bin = real_swiftc_from_wrapper or (swiftc_path.resolve() if swiftc_path.exists() else swiftc_path)
    if base_bin.parent.name == "bin" and base_bin.parent.parent.name == "usr":
        install_dir = base_bin.parent.parent.parent
    elif base_bin.parent.name == "bin":
        install_dir = base_bin.parent.parent
    else:
        install_dir = base_bin.parent
    try:
        if wrapper_plugin_target is not None:
            _create_swift_macro_plugin_launcher(wrapper_plugin_target.parent.parent, install_dir)
            return []
        launcher = _create_swift_macro_plugin_launcher(work_dir, install_dir)
        from src.swift_macro_plugin_server import INTERCEPTED_MACRO_MODULES

        mod_csv = ",".join(INTERCEPTED_MACRO_MODULES)
        return ["-Xfrontend", "-load-resolved-plugin", "-Xfrontend", f"#{launcher}#{mod_csv}"]
    except Exception:
        return []

def _has_swiftshims_modulemap(shims_dir: Path) -> Path | None:
    if not shims_dir.is_dir():
        return None
    for name in ("module.modulemap", "module.map"):
        cand = shims_dir / name
        if cand.is_file():
            try:
                if "SwiftShims" in cand.read_text(encoding="utf-8", errors="ignore"):
                    return cand
            except OSError:
                continue
    return None


def _locate_swift_shims_dir(install_dir: Path, *sdk_paths: Path | None) -> Path | None:
    candidates: list[Path] = [
        install_dir / "usr" / "lib" / "swift" / "shims",
        install_dir / "usr" / "lib" / "swift_static" / "shims",
    ]
    for sdk in sdk_paths:
        if sdk is not None:
            candidates.append(sdk / "usr" / "lib" / "swift" / "shims")

    for cand in candidates:
        if _has_swiftshims_modulemap(cand) is not None:
            return cand

    lib_root = install_dir / "usr" / "lib"
    if lib_root.is_dir():
        for name in ("module.modulemap", "module.map"):
            for mm in sorted(lib_root.rglob(name)):
                try:
                    if "module SwiftShims" in mm.read_text(encoding="utf-8", errors="ignore"):
                        return mm.parent
                except OSError:
                    continue
    return None


def _bridge_swift_darwin_resources(
    *,
    install_dir: Path,
    sdk_path: Path,
    ios_sdk_path: Path | None = None,
    ios_sim_sdk_path: Path | None = None,
    ios_deployment_target: str = "17.0",
    clang_rt_path: Path | None = None,
    clang_rt_ios_path: Path | None = None,
    clang_rt_iossim_path: Path | None = None,
) -> Path | None:
    """Bridge SwiftShims, Darwin compiler-rt archives, and empty compat archives for Swift 6.x."""
    shims_dir = _locate_swift_shims_dir(install_dir, sdk_path, ios_sdk_path, ios_sim_sdk_path)
    if shims_dir is not None:
        log_info(f"Resolved canonical SwiftShims directory: {shims_dir}")
        inst_shims = install_dir / "usr" / "lib" / "swift" / "shims"
        if inst_shims.resolve() != shims_dir.resolve():
            if _has_swiftshims_modulemap(inst_shims) is None:
                if inst_shims.is_symlink() or inst_shims.is_file():
                    inst_shims.unlink()
                elif inst_shims.is_dir():
                    shutil.rmtree(inst_shims)
                _symlink_or_copy_dir(shims_dir, inst_shims)

        for target_sdk in (sdk_path, ios_sdk_path, ios_sim_sdk_path):
            if target_sdk is not None and target_sdk.is_dir():
                dst_shims = target_sdk / "usr" / "lib" / "swift" / "shims"
                if dst_shims.exists() and dst_shims.resolve() == shims_dir.resolve():
                    continue
                if _has_swiftshims_modulemap(dst_shims) is None or (
                    dst_shims.is_dir() and not dst_shims.is_symlink()
                ):
                    if dst_shims.is_symlink() or dst_shims.is_file():
                        dst_shims.unlink()
                    elif dst_shims.is_dir():
                        shutil.rmtree(dst_shims)
                    _symlink_or_copy_dir(shims_dir, dst_shims)
    else:
        inst_swift = install_dir / "usr" / "lib" / "swift"
        inst_list = sorted(p.name for p in inst_swift.iterdir())[:20] if inst_swift.is_dir() else []
        ios_swift = ios_sdk_path / "usr" / "lib" / "swift" if ios_sdk_path else None
        ios_list = sorted(p.name for p in ios_swift.iterdir())[:20] if (ios_swift and ios_swift.is_dir()) else []
        log_warn(
            f"Could not locate SwiftShims modulemap. "
            f"toolchain={inst_list}, ios_sdk={ios_list}"
        )

    # Link libclang_rt.*.a into every clang/<ver>/lib/darwin/ and usr/lib/swift/clang/lib/darwin/
    darwin_rt_dirs: list[Path] = []
    clang_root = install_dir / "usr" / "lib" / "clang"
    if clang_root.is_dir():
        for child in sorted(clang_root.iterdir()):
            if child.is_dir():
                darwin_rt_dirs.append(child / "lib" / "darwin")
    swift_clang = install_dir / "usr" / "lib" / "swift" / "clang"
    if swift_clang.is_dir():
        darwin_rt_dirs.append(swift_clang / "lib" / "darwin")

    from src.dyld_tbd_extractor import retag_macho_or_ar_platform

    rt_items = (
        ("libclang_rt.osx.a", clang_rt_path),
        ("libclang_rt.ios.a", clang_rt_ios_path),
        ("libclang_rt.iossim.a", clang_rt_iossim_path),
    )
    retagged_ios_blobs: dict[str, bytes] = {}
    if clang_rt_ios_path is not None and clang_rt_ios_path.is_file():
        raw_ios_rt = clang_rt_ios_path.read_bytes()
        for plat_sys, min_v, fname in (
            ("watchos", "10.0", "libclang_rt.watchos.a"),
            ("tvos", "17.0", "libclang_rt.tvos.a"),
            ("xros", "2.0", "libclang_rt.xros.a"),
        ):
            retagged_ios_blobs[fname] = retag_macho_or_ar_platform(
                raw_ios_rt, target_platform=plat_sys, minos_version=min_v
            )
    if clang_rt_iossim_path is not None and clang_rt_iossim_path.is_file():
        raw_sim_rt = clang_rt_iossim_path.read_bytes()
        for plat_sys, min_v, fname in (
            ("watchos-simulator", "10.0", "libclang_rt.watchossim.a"),
            ("tvos-simulator", "17.0", "libclang_rt.tvossim.a"),
            ("xros-simulator", "2.0", "libclang_rt.xrossim.a"),
        ):
            retagged_ios_blobs[fname] = retag_macho_or_ar_platform(
                raw_sim_rt, target_platform=plat_sys, minos_version=min_v
            )

    for ddir in darwin_rt_dirs:
        ddir.mkdir(parents=True, exist_ok=True)
        for fname, src_rt in rt_items:
            if src_rt is not None and src_rt.is_file():
                _symlink_or_copy_file(src_rt, ddir / fname)
        for fname, blob in retagged_ios_blobs.items():
            dst_rt = ddir / fname
            if not dst_rt.is_file():
                dst_rt.write_bytes(blob)

    for plat_leaf in (
        "iphoneos",
        "iphonesimulator",
        "watchos",
        "watchsimulator",
        "appletvos",
        "appletvsimulator",
        "xros",
        "xrsimulator",
    ):
        plat_dir = install_dir / "usr" / "lib" / "swift" / plat_leaf
        plat_dir.mkdir(parents=True, exist_ok=True)
        for archive_name in _SWIFT_COMPAT_ARCHIVES:
            archive_path = plat_dir / archive_name
            if not archive_path.exists() and not archive_path.is_symlink():
                archive_path.write_bytes(b"!<arch>\n")

    return shims_dir


def _render_swiftc_wrapper(
    *,
    swiftc_exe: Path,
    default_target: str,
    sdk_path: Path,
    tools_dir: Path,
    extra_include_dirs: tuple[Path, ...] = (),
    extra_lib_dirs: tuple[Path, ...] = (),
    resource_dir: Path | None = None,
    shims_dir: Path | None = None,
    macro_plugin_exe: Path | None = None,
) -> str:
    import shlex

    q = shlex.quote
    base_flags: list[str] = [
        "-F",
        str(sdk_path / "System" / "Library" / "Frameworks"),
        "-L",
        str(sdk_path / "usr" / "lib"),
        "-Xfrontend",
        "-enable-cross-import-overlays",
        "-tools-directory",
        str(tools_dir),
        "-Xclang-linker",
        f"-B{tools_dir}",
        "-Xclang-linker",
        f"--ld-path={tools_dir / 'ld64.lld'}",
    ]
    if resource_dir is not None and resource_dir.is_dir():
        base_flags.extend(["-resource-dir", str(resource_dir)])
    if shims_dir is not None and _has_swiftshims_modulemap(shims_dir) is not None:
        base_flags.extend(["-I", str(shims_dir), "-Xcc", "-isystem", "-Xcc", str(shims_dir)])
    for inc_dir in extra_include_dirs:
        base_flags.extend(["-I", str(inc_dir)])
    for lib_dir in extra_lib_dirs:
        base_flags.extend(["-L", str(lib_dir)])
    if macro_plugin_exe is not None and macro_plugin_exe.is_file():
        from src.swift_macro_plugin_server import INTERCEPTED_MACRO_MODULES

        mod_csv = ",".join(INTERCEPTED_MACRO_MODULES)
        base_flags.extend(
            ["-Xfrontend", "-load-resolved-plugin", "-Xfrontend", f"#{macro_plugin_exe}#{mod_csv}"]
        )

    from src.host_adapter import detect_host_environment, posix_bash_shebang

    host = detect_host_environment()
    ld_shim_leaf = "ld64.lld.exe" if host.is_windows else "ld64.lld"
    base_flags = [
        f"--ld-path={tools_dir / ld_shim_leaf}" if x.startswith("--ld-path=") else x
        for x in base_flags
    ]
    lines = [
        posix_bash_shebang(host),
        "set -euo pipefail",
        'case "${LD_PRELOAD:-}" in',
        '  *libtermux-exec*) unset LD_PRELOAD ;;',
        'esac',
        "HAS_TARGET=0",
        "HAS_SDK=0",
        f"EFF_SDK={q(str(sdk_path))}",
        "PREV_IS_SDK=0",
        'for arg in "$@"; do',
        '  if [ "$PREV_IS_SDK" -eq 1 ]; then',
        '    EFF_SDK="$arg"',
        "    PREV_IS_SDK=0",
        "    continue",
        "  fi",
        '  case "$arg" in',
        "    -target|--target|-target=*) HAS_TARGET=1 ;;",
        "    -sdk|--sdk) HAS_SDK=1; PREV_IS_SDK=1 ;;",
        '    -sdk=*|--sdk=*) HAS_SDK=1; EFF_SDK="${arg#*=}" ;;',
        "  esac",
        "done",
        "DEFAULT_ARGS=()",
        'if [ "$HAS_TARGET" -eq 0 ]; then',
        f"  DEFAULT_ARGS+=(-target {q(default_target)})",
        "fi",
        'if [ "$HAS_SDK" -eq 0 ]; then',
        f"  DEFAULT_ARGS+=(-sdk {q(str(sdk_path))})",
        "fi",
        'export SDKROOT="$EFF_SDK"',
        f"EXTRA_ARGS=({' '.join(q(x) for x in base_flags)})",
        'exec '
        f'{q(str(swiftc_exe))} "${{DEFAULT_ARGS[@]}}" "${{EXTRA_ARGS[@]}}" '
        '-Xclang-linker -isysroot -Xclang-linker "$EFF_SDK" "$@"',
        "",
    ]
    return "\n".join(lines)


def _create_swiftc_wrappers(
    *,
    bin_dir: Path,
    swiftc_exe: Path,
    tools_dir: Path,
    sdk_path: Path,
    deployment_target: str,
    swift_macosx_dir: Path | None = None,
    ios_sdk_path: Path | None = None,
    ios_sim_sdk_path: Path | None = None,
    ios_deployment_target: str = "17.0",
    watchos_sdk_path: Path | None = None,
    watchos_sim_sdk_path: Path | None = None,
    watchos_deployment_target: str = "10.0",
    tvos_sdk_path: Path | None = None,
    tvos_sim_sdk_path: Path | None = None,
    tvos_deployment_target: str = "17.0",
    visionos_sdk_path: Path | None = None,
    visionos_sim_sdk_path: Path | None = None,
    visionos_deployment_target: str = "2.0",
    resource_dir: Path | None = None,
    shims_dir: Path | None = None,
    macro_plugin_exe: Path | None = None,
) -> dict[str, Path]:
    bin_dir.mkdir(parents=True, exist_ok=True)
    mac_lib = (swift_macosx_dir,) if (swift_macosx_dir and swift_macosx_dir.is_dir()) else ()

    created: dict[str, Path] = {}
    specs: list[tuple[str, str, Path, tuple[Path, ...], tuple[Path, ...]]] = [
        ("macos-arm64-swiftc", f"arm64-apple-macos{deployment_target}", sdk_path, (), mac_lib),
        ("macos-x64-swiftc", f"x86_64-apple-macos{deployment_target}", sdk_path, (), mac_lib),
    ]
    if ios_sdk_path is not None:
        ios_swift = ios_sdk_path / "usr" / "lib" / "swift"
        ios_lib = (ios_swift,) if ios_swift.is_dir() else ()
        specs.append(
            ("ios-arm64-swiftc", f"arm64-apple-ios{ios_deployment_target}", ios_sdk_path, (), ios_lib)
        )
        sim_sdk = ios_sim_sdk_path or ios_sdk_path
        sim_swift = sim_sdk / "usr" / "lib" / "swift"
        sim_lib = (sim_swift,) if sim_swift.is_dir() else ()
        specs.append(
            (
                "ios-sim-arm64-swiftc",
                f"arm64-apple-ios{ios_deployment_target}-simulator",
                sim_sdk,
                (),
                sim_lib,
            )
        )
    for prefix_label, llvm_sys, dev_sdk, sim_sdk_opt, fam_deploy in (
        ("watchos", "watchos", watchos_sdk_path, watchos_sim_sdk_path, watchos_deployment_target),
        ("tvos", "tvos", tvos_sdk_path, tvos_sim_sdk_path, tvos_deployment_target),
        ("visionos", "xros", visionos_sdk_path, visionos_sim_sdk_path, visionos_deployment_target),
    ):
        if dev_sdk is None:
            continue
        dev_swift = dev_sdk / "usr" / "lib" / "swift"
        dev_lib = (dev_swift,) if dev_swift.is_dir() else ()
        specs.append(
            (f"{prefix_label}-arm64-swiftc", f"arm64-apple-{llvm_sys}{fam_deploy}", dev_sdk, (), dev_lib)
        )
        eff_sim = sim_sdk_opt or dev_sdk
        sim_swift = eff_sim / "usr" / "lib" / "swift"
        sim_lib = (sim_swift,) if sim_swift.is_dir() else ()
        specs.append(
            (
                f"{prefix_label}-sim-arm64-swiftc",
                f"arm64-apple-{llvm_sys}{fam_deploy}-simulator",
                eff_sim,
                (),
                sim_lib,
            )
        )

    from src.host_adapter import (
        detect_host_environment,
        write_windows_native_wrapper_bundle,
    )

    host = detect_host_environment()
    emit_win = host.is_windows or (
        os.environ.get("APPLE_CROSS_EMIT_WINDOWS_SHIMS", "").strip().lower() in ("1", "true", "yes")
    )
    ld_leaf = "ld64.lld.exe" if host.is_windows else "ld64.lld"

    for label, triple, target_sdk, inc_dirs, lib_dirs in specs:
        wp = bin_dir / label
        wp.write_text(
            _render_swiftc_wrapper(
                swiftc_exe=swiftc_exe,
                default_target=triple,
                sdk_path=target_sdk,
                tools_dir=tools_dir,
                extra_include_dirs=inc_dirs,
                extra_lib_dirs=lib_dirs,
                resource_dir=resource_dir,
                shims_dir=shims_dir,
                macro_plugin_exe=macro_plugin_exe,
            ),
            encoding="utf-8",
            newline="\n",
        )
        ensure_executable([wp])
        created[label] = wp

        if emit_win:
            base_flags: list[str] = [
                "-F",
                str(target_sdk / "System" / "Library" / "Frameworks"),
                "-L",
                str(target_sdk / "usr" / "lib"),
                "-Xfrontend",
                "-enable-cross-import-overlays",
                "-tools-directory",
                str(tools_dir),
                "-Xclang-linker",
                f"-B{tools_dir}",
                "-Xclang-linker",
                f"--ld-path={tools_dir / ld_leaf}",
            ]
            if resource_dir is not None and resource_dir.is_dir():
                base_flags.extend(["-resource-dir", str(resource_dir)])
            if shims_dir is not None and _has_swiftshims_modulemap(shims_dir) is not None:
                base_flags.extend(["-I", str(shims_dir), "-Xcc", "-isystem", "-Xcc", str(shims_dir)])
            for inc_d in inc_dirs:
                base_flags.extend(["-I", str(inc_d)])
            for lib_d in lib_dirs:
                base_flags.extend(["-L", str(lib_d)])
            if macro_plugin_exe is not None and macro_plugin_exe.is_file():
                from src.swift_macro_plugin_server import INTERCEPTED_MACRO_MODULES

                mod_csv = ",".join(INTERCEPTED_MACRO_MODULES)
                base_flags.extend(
                    ["-Xfrontend", "-load-resolved-plugin", "-Xfrontend", f"#{macro_plugin_exe}#{mod_csv}"]
                )

            exe_p, _cmd_p, _py_p = write_windows_native_wrapper_bundle(
                bin_dir=bin_dir,
                stem=label,
                driver_config={
                    "mode": "swiftc",
                    "swiftc_exe": str(swiftc_exe),
                    "default_target": triple,
                    "sdk_path": str(target_sdk),
                    "base_flags": base_flags,
                },
            )
            if host.is_windows:
                created[label] = exe_p

    return created


def generate_swift_sdk_bundle(
    *,
    work_dir: Path,
    sdk_path: Path,
    bin_dir: Path,
    deployment_target: str,
    clang_rt_path: Path | None = None,
    swift_macosx_dir: Path | None = None,
    ios_sdk_path: Path | None = None,
    ios_sim_sdk_path: Path | None = None,
    ios_deployment_target: str = "17.0",
    clang_rt_ios_path: Path | None = None,
    clang_rt_iossim_path: Path | None = None,
    darwin_tools_dir: Path | None = None,
    shims_dir: Path | None = None,
    resource_dir: Path | None = None,
    macro_plugin_exe: Path | None = None,
) -> dict[str, str]:
    """Generate SwiftPM cross-compilation Swift SDK artifact bundles for macOS (and optional iOS)."""
    bundle_dir = work_dir / "swift-sdks" / "macos-cross.artifactbundle"
    sdk_def_dir = bundle_dir / "macos-cross-sdk"
    sdk_def_dir.mkdir(parents=True, exist_ok=True)

    def _toolset(arch_tag: str, triple: str) -> dict[str, object]:
        clang_wrapper = str(bin_dir / f"macos-{arch_tag}-clang")
        clangxx_wrapper = str(bin_dir / f"macos-{arch_tag}-clang++")
        ld_wrapper = str(bin_dir / "macos-ld64")
        extra_linker_flags = [
            f"-F{sdk_path / 'System' / 'Library' / 'Frameworks'}",
            f"-L{sdk_path / 'usr' / 'lib'}",
        ]
        if swift_macosx_dir and swift_macosx_dir.is_dir():
            extra_linker_flags.append(f"-L{swift_macosx_dir}")
        if clang_rt_path and clang_rt_path.is_file():
            extra_linker_flags.append(str(clang_rt_path))

        swift_flags = [
            "-sdk",
            str(sdk_path),
            "-target",
            f"{triple}{deployment_target}",
        ]
        if darwin_tools_dir is not None:
            swift_flags.extend(
                [
                    "-Xfrontend",
                    "-enable-cross-import-overlays",
                    "-tools-directory",
                    str(darwin_tools_dir),
                    "-Xclang-linker",
                    f"-B{darwin_tools_dir}",
                    "-Xclang-linker",
                    f"--ld-path={darwin_tools_dir / 'ld64.lld'}",
                    "-Xclang-linker",
                    "-isysroot",
                    "-Xclang-linker",
                    str(sdk_path),
                ]
            )
        if resource_dir is not None and resource_dir.is_dir():
            swift_flags.extend(["-resource-dir", str(resource_dir)])
        if swift_macosx_dir and swift_macosx_dir.is_dir():
            swift_flags.extend(["-I", str(swift_macosx_dir), "-L", str(swift_macosx_dir)])
        if macro_plugin_exe is not None and macro_plugin_exe.is_file():
            from src.swift_macro_plugin_server import INTERCEPTED_MACRO_MODULES

            mod_csv = ",".join(INTERCEPTED_MACRO_MODULES)
            swift_flags.extend(
                ["-Xfrontend", "-load-resolved-plugin", "-Xfrontend", f"#{macro_plugin_exe}#{mod_csv}"]
            )

        return {
            "schemaVersion": "1.0",
            "swiftCompiler": {"extraCLIOptions": swift_flags},
            "cCompiler": {"path": clang_wrapper},
            "cxxCompiler": {"path": clangxx_wrapper},
            "linker": {"path": ld_wrapper, "extraCLIOptions": extra_linker_flags},
        }

    (sdk_def_dir / "toolset-arm64.json").write_text(
        json.dumps(_toolset("arm64", "arm64-apple-macosx"), indent=2) + "\n",
        encoding="utf-8",
    )
    (sdk_def_dir / "toolset-x86_64.json").write_text(
        json.dumps(_toolset("x64", "x86_64-apple-macosx"), indent=2) + "\n",
        encoding="utf-8",
    )

    swift_sdk_json = {
        "schemaVersion": "4.0",
        "targetTriples": {
            "arm64-apple-macosx": {
                "sdkRootPath": str(sdk_path),
                "toolsetPaths": ["toolset-arm64.json"],
            },
            "x86_64-apple-macosx": {
                "sdkRootPath": str(sdk_path),
                "toolsetPaths": ["toolset-x86_64.json"],
            },
        },
    }
    (sdk_def_dir / "swift-sdk.json").write_text(
        json.dumps(swift_sdk_json, indent=2) + "\n", encoding="utf-8"
    )

    info_json = {
        "schemaVersion": "1.0",
        "artifacts": {
            "macos-cross-sdk": {
                "version": deployment_target,
                "type": "swiftSDK",
                "variants": [{"path": "macos-cross-sdk"}],
            }
        },
    }
    (bundle_dir / "info.json").write_text(
        json.dumps(info_json, indent=2) + "\n", encoding="utf-8"
    )

    result: dict[str, str] = {
        "bundle_path": str(bundle_dir),
        "arm64": "arm64-apple-macosx",
        "x86_64": "x86_64-apple-macosx",
    }

    if ios_sdk_path is not None:
        ios_bundle_dir = work_dir / "swift-sdks" / "ios-cross.artifactbundle"
        ios_def_dir = ios_bundle_dir / "ios-cross-sdk"
        ios_def_dir.mkdir(parents=True, exist_ok=True)
        sim_sdk = ios_sim_sdk_path or ios_sdk_path
        ld_path = str(darwin_tools_dir / "ld") if darwin_tools_dir is not None else str(bin_dir / "macos-ld64")

        def _ios_toolset(wrapper_prefix: str, triple: str, target_sdk: Path, rt_path: Path | None) -> dict[str, object]:
            extra_linker_flags = [
                f"-F{target_sdk / 'System' / 'Library' / 'Frameworks'}",
                f"-L{target_sdk / 'usr' / 'lib'}",
                f"-L{target_sdk / 'usr' / 'lib' / 'swift'}",
            ]
            if rt_path is not None and rt_path.is_file():
                extra_linker_flags.append(str(rt_path))
            swift_flags = [
                "-sdk",
                str(target_sdk),
                "-target",
                triple,
                "-L",
                str(target_sdk / "usr" / "lib" / "swift"),
            ]
            if darwin_tools_dir is not None:
                swift_flags.extend(
                    [
                        "-Xfrontend",
                        "-enable-cross-import-overlays",
                        "-tools-directory",
                        str(darwin_tools_dir),
                        "-Xclang-linker",
                        f"-B{darwin_tools_dir}",
                        "-Xclang-linker",
                        f"--ld-path={darwin_tools_dir / 'ld64.lld'}",
                        "-Xclang-linker",
                        "-isysroot",
                        "-Xclang-linker",
                        str(target_sdk),
                    ]
                )
            if resource_dir is not None and resource_dir.is_dir():
                swift_flags.extend(["-resource-dir", str(resource_dir)])
            if shims_dir is not None and _has_swiftshims_modulemap(shims_dir) is not None:
                swift_flags.extend(["-I", str(shims_dir), "-Xcc", "-isystem", "-Xcc", str(shims_dir)])
            if macro_plugin_exe is not None and macro_plugin_exe.is_file():
                from src.swift_macro_plugin_server import INTERCEPTED_MACRO_MODULES

                mod_csv = ",".join(INTERCEPTED_MACRO_MODULES)
                swift_flags.extend(
                    ["-Xfrontend", "-load-resolved-plugin", "-Xfrontend", f"#{macro_plugin_exe}#{mod_csv}"]
                )
            return {
                "schemaVersion": "1.0",
                "swiftCompiler": {"extraCLIOptions": swift_flags},
                "cCompiler": {"path": str(bin_dir / f"{wrapper_prefix}-clang")},
                "cxxCompiler": {"path": str(bin_dir / f"{wrapper_prefix}-clang++")},
                "linker": {"path": ld_path, "extraCLIOptions": extra_linker_flags},
            }

        (ios_def_dir / "toolset-ios-arm64.json").write_text(
            json.dumps(
                _ios_toolset("ios-arm64", f"arm64-apple-ios{ios_deployment_target}", ios_sdk_path, clang_rt_ios_path),
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        (ios_def_dir / "toolset-ios-sim-arm64.json").write_text(
            json.dumps(
                _ios_toolset(
                    "ios-sim-arm64",
                    f"arm64-apple-ios{ios_deployment_target}-simulator",
                    sim_sdk,
                    clang_rt_iossim_path,
                ),
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        ios_sdk_json = {
            "schemaVersion": "4.0",
            "targetTriples": {
                "arm64-apple-ios": {
                    "sdkRootPath": str(ios_sdk_path),
                    "toolsetPaths": ["toolset-ios-arm64.json"],
                },
                "arm64-apple-ios-simulator": {
                    "sdkRootPath": str(sim_sdk),
                    "toolsetPaths": ["toolset-ios-sim-arm64.json"],
                },
            },
        }
        (ios_def_dir / "swift-sdk.json").write_text(
            json.dumps(ios_sdk_json, indent=2) + "\n", encoding="utf-8"
        )
        ios_info_json = {
            "schemaVersion": "1.0",
            "artifacts": {
                "ios-cross-sdk": {
                    "version": ios_deployment_target,
                    "type": "swiftSDK",
                    "variants": [{"path": "ios-cross-sdk"}],
                }
            },
        }
        (ios_bundle_dir / "info.json").write_text(
            json.dumps(ios_info_json, indent=2) + "\n", encoding="utf-8"
        )
        result["ios_bundle_path"] = str(ios_bundle_dir)
        result["ios_arm64"] = "arm64-apple-ios"
        result["ios_sim_arm64"] = "arm64-apple-ios-simulator"

    return result


def _extract_elf_exported_symbols(so_path: Path) -> list[str]:
    """Pure-Python 64-bit little-endian ELF `.dynsym` defined global symbol reader for `libTesting.so`."""
    raw = so_path.read_bytes()
    if len(raw) < 64 or raw[:4] != b"\x7fELF" or raw[4] != 2 or raw[5] != 1:
        return []
    import struct as _st

    e_shoff = _st.unpack_from("<Q", raw, 40)[0]
    e_shentsize, e_shnum = _st.unpack_from("<HH", raw, 58)
    if e_shoff == 0 or e_shnum == 0 or e_shoff + e_shentsize * e_shnum > len(raw):
        return []

    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, _fl, _addr, sh_offset, sh_size, sh_link, _info, _align, sh_entsize = _st.unpack_from(
            "<IIQQQQIIQQ", raw, off
        )
        sections.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))

    exports: set[str] = set()
    for sh_type, sh_offset, sh_size, sh_link, sh_entsize in sections:
        if sh_type != 11 or sh_entsize < 24 or sh_link >= len(sections):  # SHT_DYNSYM = 11
            continue
        _st_type, str_off, str_sz, _sl, _se = sections[sh_link]
        if str_off + str_sz > len(raw):
            continue
        strtab = raw[str_off : str_off + str_sz]
        count = sh_size // sh_entsize
        for idx in range(count):
            entry_off = sh_offset + idx * sh_entsize
            if entry_off + 24 > len(raw):
                break
            st_name, st_info, _other, st_shndx, _val, _sz = _st.unpack_from("<IBBHQQ", raw, entry_off)
            bind = st_info >> 4
            if st_shndx != 0 and bind in (1, 2) and 0 < st_name < len(strtab):  # STB_GLOBAL=1, STB_WEAK=2, defined
                end = strtab.find(b"\x00", st_name)
                if end != -1:
                    sym = strtab[st_name:end].decode("utf-8", errors="ignore")
                    if sym.startswith(("$s", "swt_")):
                        exports.add("_" + sym)
    return sorted(exports)


def _synthesize_darwin_testing_module(
    *,
    install_dir: Path,
    sdks: list[Path | None],
    deployment_target: str,
    ios_deployment_target: str,
    watchos_deployment_target: str = "10.0",
    tvos_deployment_target: str = "17.0",
    visionos_deployment_target: str = "2.0",
) -> None:
    """Synthesize Darwin `Testing.swiftmodule` + `libTesting.tbd` from host Swift 6.x `Testing.swiftinterface`."""
    candidates = list((install_dir / "usr" / "lib" / "swift").glob("*/Testing.swiftmodule/*.swiftinterface"))
    if not candidates:
        return
    raw_txt = candidates[0].read_text(encoding="utf-8", errors="replace")
    import re as _re

    target_triples = {
        "arm64-apple-macos": f"arm64-apple-macos{deployment_target}",
        "x86_64-apple-macos": f"x86_64-apple-macos{deployment_target}",
        "arm64-apple-ios": f"arm64-apple-ios{ios_deployment_target}",
        "arm64-apple-ios-simulator": f"arm64-apple-ios{ios_deployment_target}-simulator",
        "arm64-apple-watchos": f"arm64-apple-watchos{watchos_deployment_target}",
        "arm64-apple-watchos-simulator": f"arm64-apple-watchos{watchos_deployment_target}-simulator",
        "arm64-apple-tvos": f"arm64-apple-tvos{tvos_deployment_target}",
        "arm64-apple-tvos-simulator": f"arm64-apple-tvos{tvos_deployment_target}-simulator",
        "arm64-apple-xros": f"arm64-apple-xros{visionos_deployment_target}",
        "arm64-apple-xros-simulator": f"arm64-apple-xros{visionos_deployment_target}-simulator",
    }

    rendered_ifaces: dict[str, str] = {}
    for stem, triple in target_triples.items():
        patched_lines = []
        for ln in raw_txt.splitlines():
            if ln.startswith("// swift-module-flags:"):
                ln = _re.sub(r"-target\s+\S+", f"-target {triple}", ln)
                ln = ln.replace(" -disable-objc-interop", "")
            patched_lines.append(ln)
        rendered_ifaces[stem] = "\n".join(patched_lines) + "\n"

    so_cands = list((install_dir / "usr" / "lib" / "swift").glob("*/libTesting.so"))
    syms = _extract_elf_exported_symbols(so_cands[0]) if so_cands else ["_swt_abiv0_getEntryPoint"]
    if "_swt_abiv0_getEntryPoint" not in syms:
        syms.insert(0, "_swt_abiv0_getEntryPoint")

    tbd_targets = [
        "arm64-macos", "x86_64-macos",
        "arm64-ios", "arm64-ios-simulator",
        "arm64-watchos", "arm64-watchos-simulator",
        "arm64-tvos", "arm64-tvos-simulator",
        "arm64-xros", "arm64-xros-simulator",
    ]
    sym_csv = ", ".join(syms)
    tbd_content = (
        "--- !tapi-tbd\n"
        "tbd-version:     4\n"
        f"targets:         [ {', '.join(tbd_targets)} ]\n"
        "install-name:    '@rpath/libTesting.dylib'\n"
        "swift-abi-version: 7\n"
        "exports:\n"
        f"  - targets:         [ {', '.join(tbd_targets)} ]\n"
        f"    symbols:         [ {sym_csv} ]\n"
        "...\n"
    )

    for sdk in sdks:
        if sdk is None or not sdk.is_dir():
            continue
        mod_dir = sdk / "usr" / "lib" / "swift" / "Testing.swiftmodule"
        mod_dir.mkdir(parents=True, exist_ok=True)
        for stem, body in rendered_ifaces.items():
            (mod_dir / f"{stem}.swiftinterface").write_text(body, encoding="utf-8")
        for lib_d in (sdk / "usr" / "lib", sdk / "usr" / "lib" / "swift"):
            lib_d.mkdir(parents=True, exist_ok=True)
            (lib_d / "libTesting.tbd").write_text(tbd_content, encoding="utf-8")


def install_swift_toolchain(
    *,
    work_dir: Path,
    sdk_path: Path,
    bin_dir: Path,
    deployment_target: str,
    swift_version: str = "",
    clang_rt_path: Path | None = None,
    swift_macosx_dir: Path | None = None,
    ios_sdk_path: Path | None = None,
    ios_sim_sdk_path: Path | None = None,
    ios_deployment_target: str = "17.0",
    clang_rt_ios_path: Path | None = None,
    clang_rt_iossim_path: Path | None = None,
    watchos_sdk_path: Path | None = None,
    watchos_sim_sdk_path: Path | None = None,
    watchos_deployment_target: str = "10.0",
    tvos_sdk_path: Path | None = None,
    tvos_sim_sdk_path: Path | None = None,
    tvos_deployment_target: str = "17.0",
    visionos_sdk_path: Path | None = None,
    visionos_sim_sdk_path: Path | None = None,
    visionos_deployment_target: str = "2.0",
    arch: str | None = None,
    tool_cache_dir: Path | None = None,
) -> dict[str, str]:
    """Install matching swift.org Ubuntu 24.04 toolchain, bridge Darwin resources, and emit wrappers."""
    resolved_arch = arch or get_host_arch()
    requested = swift_version.strip()
    if not requested:
        detected = detect_sdk_swift_version(sdk_path, swift_macosx_dir)
        if detected:
            parts = detected.split(".")
            minor_key = ".".join(parts[:2])
            requested = SWIFT_DEFAULT_PATCH_VERSIONS.get(minor_key, detected)
            log_info(
                f"Detected Swift version {detected} from SDK .swiftinterface; "
                f"selecting toolchain {requested}"
            )
        else:
            requested = "6.0.3"
            log_info(f"Using default Swift toolchain version {requested}")

    from src.common import tar_extract_member_compat
    from src.host_adapter import (
        detect_host_environment,
        discover_host_swift_toolchain,
        stage_host_swift_overlay,
    )

    host = detect_host_environment()
    cache_root = _resolve_tool_cache(tool_cache_dir, work_dir)
    host_swift = discover_host_swift_toolchain(host)

    if host_swift is not None:
        resolved_ver = requested if requested else "host"
        install_dir = cache_root / "swift-host-overlay" / f"{host.host_kind}-{resolved_ver}" / resolved_arch
        log_info(
            f"Adopting native {host.host_kind} Swift toolchain from {host_swift[0]} "
            f"(overlay={install_dir}; skipping incompatible Ubuntu glibc tarball)"
        )
        stage_host_swift_overlay(
            host_swift_bin_dir=host_swift[0],
            host_swift_lib_dir=host_swift[1],
            overlay_dir=install_dir,
        )
        swift_bin_dir = install_dir / "usr" / "bin"
    else:
        resolved_ver, url = resolve_swift_download_url(requested, resolved_arch)
        install_dir = cache_root / "swift" / resolved_ver / resolved_arch
        swift_bin_dir = install_dir / "usr" / "bin"

        if not (swift_bin_dir / "swift").is_file():
            archive_path = work_dir / f"swift-{resolved_ver}-{resolved_arch}.tar.gz"
            if is_github_actions():
                register_scrub_path(archive_path)
            log_info(f"Downloading Swift {resolved_ver} toolchain from {url}")
            try:
                download_file(url, archive_path)
                install_dir.mkdir(parents=True, exist_ok=True)
                with tarfile.open(archive_path, mode="r:gz") as tf:
                    members = tf.getmembers()
                    for member in members:
                        sanitize_archive_path(member.name)
                        if member.islnk() and member.linkname:
                            sanitize_archive_path(member.linkname)
                    # Strip leading top-level swift-... directory from names and hardlinks
                    for member in members:
                        parts = member.name.split("/", 1)
                        if len(parts) < 2 or not parts[1]:
                            continue
                        member.name = parts[1]
                        if member.islnk() and member.linkname:
                            link_parts = member.linkname.split("/", 1)
                            if len(link_parts) == 2 and link_parts[1]:
                                member.linkname = link_parts[1]
                        tar_extract_member_compat(tf, member, install_dir)
            finally:
                archive_path.unlink(missing_ok=True)

    from src.synthesize_ios_sdk import sanitize_macos_sdk_for_swift

    sanitize_macos_sdk_for_swift(sdk_path, min_macos_version="13.0")

    shims_dir = _bridge_swift_darwin_resources(
        install_dir=install_dir,
        sdk_path=sdk_path,
        ios_sdk_path=ios_sdk_path,
        ios_sim_sdk_path=ios_sim_sdk_path,
        ios_deployment_target=ios_deployment_target,
        clang_rt_path=clang_rt_path,
        clang_rt_ios_path=clang_rt_ios_path,
        clang_rt_iossim_path=clang_rt_iossim_path,
    )
    darwin_tools_dir = _create_swift_darwin_tools_dir(work_dir)
    # Use abspath (NOT resolve) so argv[0] remains `swiftc` rather than symlink target `swift-driver`.
    swiftc_leaf = "swiftc.exe" if (swift_bin_dir / "swiftc.exe").is_file() else "swiftc"
    swiftc_exe = Path(os.path.abspath(str(swift_bin_dir / swiftc_leaf)))
    swift_resource_dir = _create_swift_darwin_resource_dir(
        work_dir,
        install_dir,
        shims_dir=shims_dir,
        swift_macosx_dir=swift_macosx_dir,
    )
    effective_shims_dir = (
        swift_resource_dir / "shims"
        if (swift_resource_dir / "shims").is_dir()
        else shims_dir
    )
    _synthesize_darwin_testing_module(
        install_dir=install_dir,
        sdks=[
            sdk_path,
            ios_sdk_path,
            ios_sim_sdk_path,
            watchos_sdk_path,
            watchos_sim_sdk_path,
            tvos_sdk_path,
            tvos_sim_sdk_path,
            visionos_sdk_path,
            visionos_sim_sdk_path,
        ],
        deployment_target=deployment_target,
        ios_deployment_target=ios_deployment_target,
        watchos_deployment_target=watchos_deployment_target,
        tvos_deployment_target=tvos_deployment_target,
        visionos_deployment_target=visionos_deployment_target,
    )
    macro_plugin_exe = _create_swift_macro_plugin_launcher(work_dir, install_dir)
    _create_swiftc_wrappers(
        bin_dir=bin_dir,
        swiftc_exe=swiftc_exe,
        tools_dir=darwin_tools_dir,
        sdk_path=sdk_path,
        deployment_target=deployment_target,
        swift_macosx_dir=swift_macosx_dir,
        ios_sdk_path=ios_sdk_path,
        ios_sim_sdk_path=ios_sim_sdk_path,
        ios_deployment_target=ios_deployment_target,
        watchos_sdk_path=watchos_sdk_path,
        watchos_sim_sdk_path=watchos_sim_sdk_path,
        watchos_deployment_target=watchos_deployment_target,
        tvos_sdk_path=tvos_sdk_path,
        tvos_sim_sdk_path=tvos_sim_sdk_path,
        tvos_deployment_target=tvos_deployment_target,
        visionos_sdk_path=visionos_sdk_path,
        visionos_sim_sdk_path=visionos_sim_sdk_path,
        visionos_deployment_target=visionos_deployment_target,
        resource_dir=swift_resource_dir,
        shims_dir=effective_shims_dir,
        macro_plugin_exe=macro_plugin_exe,
    )

    append_github_path(swift_bin_dir)
    if (swift_bin_dir / "clang").is_file():
        from src.export_env import _prepare_clang_resource_dir

        _prepare_clang_resource_dir(
            work_dir,
            clang_rt_path,
            clang_rt_ios_path=clang_rt_ios_path,
            clang_rt_iossim_path=clang_rt_iossim_path,
            clang_exe_override=swift_bin_dir / "clang",
        )

    bundle_info = generate_swift_sdk_bundle(
        work_dir=work_dir,
        sdk_path=sdk_path,
        bin_dir=bin_dir,
        deployment_target=deployment_target,
        clang_rt_path=clang_rt_path,
        swift_macosx_dir=swift_macosx_dir,
        ios_sdk_path=ios_sdk_path,
        ios_sim_sdk_path=ios_sim_sdk_path,
        ios_deployment_target=ios_deployment_target,
        clang_rt_ios_path=clang_rt_ios_path,
        clang_rt_iossim_path=clang_rt_iossim_path,
        darwin_tools_dir=darwin_tools_dir,
        shims_dir=effective_shims_dir,
        resource_dir=swift_resource_dir,
        macro_plugin_exe=macro_plugin_exe,
    )
    bundle_info["macro_plugin_exe"] = str(macro_plugin_exe)
    bundle_info["swift_bin_dir"] = str(swift_bin_dir)
    bundle_info["swift_version"] = resolved_ver
    bundle_info["darwin_tools_dir"] = str(darwin_tools_dir)
    bundle_info["swift_resource_dir"] = str(swift_resource_dir)

    swift_exe = swift_bin_dir / "swift"
    if swift_exe.is_file() and os.name != "nt":
        ensure_executable([swift_exe])
        for bpath in [bundle_info["bundle_path"], bundle_info.get("ios_bundle_path", "")]:
            if not bpath:
                continue
            res = run_cmd(
                [str(swift_exe), "sdk", "install", bpath],
                check=False,
                capture_output=True,
            )
            combined = res.stderr + res.stdout
            if (
                res.returncode != 0
                and "already installed" not in combined
                and "already included in an installed bundle" not in combined
            ):
                log_warn(f"`swift sdk install` exited {res.returncode}: {res.stderr.strip()}")

    append_github_env("SWIFT_SDK_BUNDLE", bundle_info["bundle_path"])
    append_github_env("SWIFT_SDK_ARM64", bundle_info["arm64"])
    append_github_env("SWIFT_SDK_X86_64", bundle_info["x86_64"])
    append_github_env("SWIFT_DARWIN_TOOLS_DIR", str(darwin_tools_dir))
    if bundle_info.get("ios_bundle_path"):
        append_github_env("SWIFT_IOS_SDK_BUNDLE", bundle_info["ios_bundle_path"])
        append_github_env("SWIFT_IOS_SDK_ARM64", bundle_info["ios_arm64"])
        append_github_env("SWIFT_IOS_SDK_SIM_ARM64", bundle_info["ios_sim_arm64"])
    return bundle_info


def install_nsh(
    *,
    nsh_version: str = "",
    arch: str | None = None,
    tool_cache_dir: Path | None = None,
    work_dir: Path | None = None,
    write_github_files: bool = True,
) -> dict[str, str]:
    """Install and cache Native Shell (`nsh.dev`) keeping NSH_INSTALL_DIR whole."""
    resolved_arch = arch or get_host_arch()
    requested = nsh_version.strip()
    ver_key = requested or "latest"
    cache_root = _resolve_tool_cache(tool_cache_dir, work_dir)
    nsh_install_dir = cache_root / "nsh" / ver_key / resolved_arch
    nsh_bin_dir = nsh_install_dir / "bin"
    nsh_bin = nsh_bin_dir / "nsh"

    if nsh_bin.is_file():
        log_info(f"Using cached Native Shell (nsh) at {nsh_install_dir}")
        ensure_executable([nsh_bin])
    else:
        nsh_install_dir.mkdir(parents=True, exist_ok=True)
        script_dir = work_dir if work_dir is not None else nsh_install_dir.parent
        script_dir.mkdir(parents=True, exist_ok=True)
        script_path = script_dir / "nsh-install.sh"

        log_info(
            f"Downloading Native Shell installer ({NSH_INSTALL_SCRIPT_URL}) "
            f"into NSH_INSTALL_DIR={nsh_install_dir}..."
        )
        try:
            with http_request_with_retry(NSH_INSTALL_SCRIPT_URL, timeout=60.0) as resp:
                script_bytes = resp.read()
            script_path.write_bytes(script_bytes)

            sh_exe = which_linux_tool("sh") or "sh"
            env = dict(os.environ)
            env["NSH_INSTALL_DIR"] = str(nsh_install_dir)
            cmd = [sh_exe, str(script_path)]
            if requested.lower() == "nightly":
                cmd.append("--nightly")
            elif requested:
                env["NSH_VERSION"] = requested

            run_cmd(cmd, env=env)
        finally:
            script_path.unlink(missing_ok=True)

        if not nsh_bin.is_file():
            raise RuntimeError(
                f"Native Shell binary not found at {nsh_bin} after running {NSH_INSTALL_SCRIPT_URL}"
            )
        ensure_executable([nsh_bin])
        log_info(f"Installed Native Shell (nsh) at {nsh_bin}")

    if write_github_files:
        append_github_path(nsh_bin_dir)
        append_github_env("NSH_INSTALL_DIR", nsh_install_dir)

    return {
        "nsh_install_dir": str(nsh_install_dir),
        "nsh_bin_dir": str(nsh_bin_dir),
        "nsh_path": str(nsh_bin),
        "nsh_version": ver_key,
    }
def install_rust_core(
    *,
    tool_cache_dir: Path | None = None,
    work_dir: Path | None = None,
    force_rebuild: bool = False,
) -> Path | None:
    """Auto-build and cache `apple-cross-core` when host `cargo` is present; return None to fall back to Python."""
    from src.rust_core import ensure_rust_core_binary

    cache_root = _resolve_tool_cache(tool_cache_dir, work_dir)
    built = ensure_rust_core_binary(tool_cache_dir=cache_root, force_rebuild=force_rebuild)
    if built is not None:
        log_info(f"Using Rust acceleration core: {built}")
    return built
def install_ikernel_arm64(
    *,
    tool_cache_dir: Path | None = None,
    work_dir: Path | None = None,
    write_github_files: bool = True,
) -> Path | None:
    """Discover or stage an ARM64 Linux `ikernel` Mach-O runner for official Darwin `gen_snapshot_arm64` (F52).

    Non-fatal when unavailable offline: checks `IKERNEL_PATH`, `PATH`, tool-cache, and optional
    dual-SHA256 verified `APPLE_CROSS_IKERNEL_URL` / companion release `ikernel-arm64`.
    """
    from src.host_adapter import detect_host_environment

    host = detect_host_environment()
    if not host.is_linux or host.is_termux or host.is_harmonyos or get_host_arch() != "aarch64":
        return None

    explicit = os.environ.get("IKERNEL_PATH", "").strip()
    if explicit and Path(explicit).is_file():
        p = Path(explicit).resolve()
        ensure_executable([p])
        if write_github_files:
            append_github_env("IKERNEL_PATH", str(p))
            append_github_path(p.parent)
        return p

    on_path = which_linux_tool("ikernel") or shutil.which("ikernel")
    if on_path and Path(on_path).is_file():
        p = Path(on_path).resolve()
        ensure_executable([p])
        if write_github_files:
            append_github_env("IKERNEL_PATH", str(p))
        return p

    cache_root = _resolve_tool_cache(tool_cache_dir, work_dir)
    bin_dir = cache_root / "ikernel" / "aarch64" / "bin"
    cached_bin = bin_dir / "ikernel"
    if cached_bin.is_file():
        ensure_executable([cached_bin])
        os.environ["IKERNEL_PATH"] = str(cached_bin)
        if write_github_files:
            append_github_env("IKERNEL_PATH", str(cached_bin))
            append_github_path(bin_dir)
        return cached_bin

    custom_url = os.environ.get("APPLE_CROSS_IKERNEL_URL", "").strip()
    custom_sha = os.environ.get("APPLE_CROSS_IKERNEL_SHA256", "").strip().lower()
    repo_slug = (
        os.environ.get("APPLE_CROSS_GEN_SNAPSHOT_REPO", "").strip()
        or "ShintoKosei/apple-cross-action"
    )
    if not custom_url and repo_slug.lower() in ("none", "off", "disabled"):
        return None

    try:
        bin_dir.mkdir(parents=True, exist_ok=True)
        expected_sha = custom_sha
        dl_url = custom_url
        if not dl_url:
            sums_url = f"https://github.com/{repo_slug}/releases/download/ikernel-arm64/SHA256SUMS.txt"
            with http_request_with_retry(sums_url, timeout=10.0, max_retries=1) as resp:
                sums_txt = resp.read().decode("utf-8", errors="replace")
            for raw_ln in sums_txt.splitlines():
                parts = raw_ln.strip().split()
                if len(parts) >= 2 and len(parts[0]) == 64 and parts[1].lstrip("*") in (
                    "ikernel-linux-aarch64",
                    "ikernel",
                ):
                    expected_sha = parts[0].lower()
                    dl_url = f"https://github.com/{repo_slug}/releases/download/ikernel-arm64/{parts[1].lstrip('*')}"
                    break
        if not dl_url or not expected_sha:
            return None
        download_file(dl_url, cached_bin, expected_sha256=expected_sha)
        verify_sha256(cached_bin, expected_sha)
        ensure_executable([cached_bin])
        os.environ["IKERNEL_PATH"] = str(cached_bin)
        cur_path = os.environ.get("PATH", "")
        if str(bin_dir) not in cur_path.split(os.pathsep):
            os.environ["PATH"] = f"{bin_dir}{os.pathsep}{cur_path}" if cur_path else str(bin_dir)
        if write_github_files:
            append_github_env("IKERNEL_PATH", str(cached_bin))
            append_github_path(bin_dir)
        log_info(f"Staged verified Linux ARM64 ikernel Mach-O runner: {cached_bin}")
        return cached_bin
    except Exception as exc:
        log_info(f"Optional Linux ARM64 ikernel prebuilt not staged ({exc}); companion Linux gen_snapshot remains active.")
        cached_bin.unlink(missing_ok=True)
        return None

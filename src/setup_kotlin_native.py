"""Kotlin/Native Apple cross-compilation setup for Linux x86_64 runners.

Performs host/version preflight guards, fetches exact upstream JetBrains/kotlin
HostManager.kt / Apple.kt / ClangArgs.kt sources, applies targeted Linux-only
patches (preserving MINGW_X64 untouched to prevent KGP metadata omission),
compiles and ABI-verifies classes via javap -p -s, overlays runner-local Maven
and konan/lib JARs, selectively merges macOS platform klibs, wires ld64_wrapper
into konan.properties, and writes a Gradle 8/9 safe --init-script.
"""

from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
import shutil
import stat
import struct
import tarfile
import tempfile
import urllib.error
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Iterable, Mapping, Sequence

from src.common import (
    append_github_env,
    download_file,
    ensure_executable,
    get_bool_input,
    get_host_arch,
    get_input,
    get_work_dir,
    http_request_with_retry,
    is_drvfs_or_9p_path,
    is_github_actions,
    is_wsl_environment,
    log_error,
    log_info,
    log_warn,
    register_scrub_path,
    resolve_local_cache_dir,
    run_cmd,
    sanitize_wsl_path,
    set_github_output,
    which_linux_tool,
)

# Exact pinned upstream JetBrains/kotlin commits for verified releases.
KOTLIN_UPSTREAM_COMMITS: dict[str, str] = {
    "2.2.21": "2146684dcba708e5a304758b41a9e4ec9c7eff71",
    "2.4.10": "5687445832cd835b4509b9fbc264cdf1a8201093",
    "2.4.20": "890ac1d94fdb80eb85f0eeb5be5e4352df987b2f",
    "2.4.21": "9180ce6a7a7d3627f88b424717583f28ddca052d",
    "2.5.0": "9e595e8c8769c928d75875e38cf9daa27f10105e",
}

UPSTREAM_TARGET_REL_PATH = "native/utils/src/org/jetbrains/kotlin/konan/target"
UPSTREAM_PATCH_FILES: tuple[str, ...] = ("HostManager.kt", "Apple.kt", "ClangArgs.kt")

MAVEN_CENTRAL_BASE = "https://repo1.maven.org/maven2"
GOOGLE_MAVEN_CENTRAL_MIRROR = "https://maven-central.storage-download.googleapis.com/maven2"
ALIYUN_MAVEN_CENTRAL_MIRROR = "https://maven.aliyun.com/repository/central"
MAVEN_CENTRAL_MIRRORS: tuple[str, ...] = (
    "https://repo1.maven.org/maven2",
    GOOGLE_MAVEN_CENTRAL_MIRROR,
    "https://repo.maven.apache.org/maven2",
)
CI_MAVEN_CENTRAL_MIRRORS: tuple[str, ...] = (
    GOOGLE_MAVEN_CENTRAL_MIRROR,
    "https://repo1.maven.org/maven2",
    "https://repo.maven.apache.org/maven2",
)
CN_MAVEN_CENTRAL_MIRRORS: tuple[str, ...] = (
    GOOGLE_MAVEN_CENTRAL_MIRROR,
    ALIYUN_MAVEN_CENTRAL_MIRROR,
    "https://repo1.maven.org/maven2",
    "https://repo.maven.apache.org/maven2",
)
KOTLIN_RELEASE_BASE = "https://github.com/JetBrains/kotlin/releases/download"

_PREFERRED_MAVEN_MIRROR: str | None = None


def get_maven_central_mirrors(
    environ: Mapping[str, str] | None = None,
    *,
    mirror_profile: str = "auto",
) -> tuple[str, ...]:
    """Return ordered Maven Central mirrors, honoring mirror_profile ('auto' | 'cn') and CI."""
    env = os.environ if environ is None else environ
    profile = (
        mirror_profile.strip().lower()
        if mirror_profile and mirror_profile.strip().lower() != "auto"
        else (
            env.get("APPLE_CROSS_MIRROR_PROFILE", "").strip().lower()
            or env.get("MACOS_CROSS_MIRROR_PROFILE", "").strip().lower()
            or "auto"
        )
    )
    if profile == "cn":
        return CN_MAVEN_CENTRAL_MIRRORS
    in_ci = (
        env.get("CI", "").strip().lower() == "true"
        or env.get("GITHUB_ACTIONS", "").strip().lower() == "true"
    )
    return CI_MAVEN_CENTRAL_MIRRORS if in_ci else MAVEN_CENTRAL_MIRRORS

TARGET_ALIASES: dict[str, str] = {
    "macos_arm64": "macos_arm64",
    "macosarm64": "macos_arm64",
    "macos-arm64": "macos_arm64",
    "macos_x64": "macos_x64",
    "macosx64": "macos_x64",
    "macos-x64": "macos_x64",
    "ios_arm64": "ios_arm64",
    "iosarm64": "ios_arm64",
    "ios-arm64": "ios_arm64",
    "ios_simulator_arm64": "ios_simulator_arm64",
    "iossimulatorarm64": "ios_simulator_arm64",
    "ios-simulator-arm64": "ios_simulator_arm64",
}

TARGET_TO_KONAN_ENUM: dict[str, str] = {
    "macos_arm64": "MACOS_ARM64",
    "macos_x64": "MACOS_X64",
    "ios_arm64": "IOS_ARM64",
    "ios_simulator_arm64": "IOS_SIMULATOR_ARM64",
}

# Class prefixes owned by HostManager.kt, Apple.kt, and ClangArgs.kt.
OWNED_CLASS_PREFIXES: tuple[str, ...] = (
    "org/jetbrains/kotlin/konan/target/HostManager",
    "org/jetbrains/kotlin/konan/target/TargetSupportException",
    "org/jetbrains/kotlin/konan/target/AppleConfigurablesImpl",
    "org/jetbrains/kotlin/konan/target/AppleKt",
    "org/jetbrains/kotlin/konan/target/ClangArgs",
    "org/jetbrains/kotlin/konan/target/Android",
)

ABI_CHECK_CLASSES: tuple[str, ...] = (
    "org/jetbrains/kotlin/konan/target/HostManager.class",
    "org/jetbrains/kotlin/konan/target/HostManager$Companion.class",
    "org/jetbrains/kotlin/konan/target/AppleConfigurablesImpl.class",
    "org/jetbrains/kotlin/konan/target/AppleKt.class",
    "org/jetbrains/kotlin/konan/target/ClangArgs.class",
    "org/jetbrains/kotlin/konan/target/ClangArgs$Native.class",
    "org/jetbrains/kotlin/konan/target/ClangArgs$Jni.class",
)

KONAN_PROPS_BEGIN = "# BEGIN macos-cross-action"
KONAN_PROPS_END = "# END macos-cross-action"
KMP_CACHE_STATE_FILENAME = ".macos-cross-kmp-state.json"
LLVM_PREFERRED_VERSIONS: tuple[str, ...] = ("21", "20", "19", "18")


def _find_llvm_tool_descending(
    stem: str,
    *,
    preferred_versions: Sequence[str] = LLVM_PREFERRED_VERSIONS,
    path: str | None = None,
    is_wsl: bool | None = None,
    include_system_dirs: bool = True,
) -> str | None:
    """Probe LLVM tools descending 21 -> 20 -> 19 -> 18 -> unversioned, avoiding Swift's bundled ld64.lld."""
    try:
        from src.common import find_llvm_tool as _common_find_llvm_tool
    except ImportError:
        _common_find_llvm_tool = None

    if _common_find_llvm_tool is not None and path is None and include_system_dirs:
        return _common_find_llvm_tool(stem, preferred_versions=preferred_versions, is_wsl=is_wsl)

    wsl = is_wsl_environment() if is_wsl is None else is_wsl
    swift_bin = which_linux_tool("swift", path=path, is_wsl=wsl)
    swift_dir = Path(swift_bin).resolve().parent if swift_bin else None
    fallback: str | None = None

    def _is_swift_bundled(found_path: str) -> bool:
        if swift_dir is None:
            return False
        try:
            return Path(found_path).resolve().parent == swift_dir
        except OSError:
            return Path(found_path).parent == swift_dir

    candidates: list[str] = [f"{stem}-{ver}" for ver in preferred_versions]
    if include_system_dirs:
        for ver in preferred_versions:
            candidates.extend(
                [
                    f"/usr/lib/llvm-{ver}/bin/{stem}",
                    f"/usr/bin/{stem}-{ver}",
                ]
            )
    candidates.append(stem)

    for cand in candidates:
        found = _find_linux_tool((cand,), path=path, is_wsl=wsl)
        if not found:
            continue
        if stem == "ld64.lld" and _is_swift_bundled(found):
            if fallback is None:
                fallback = found
            continue
        return found
    return fallback


def _konan_os_min_format(version: str) -> str:
    """Normalize OS deployment target for konan.properties osVersionMin.<target>.

    Kotlin/Native's MacOSBasedLinker appends '.0' when constructing
    '-platform_version <plat> <osVersionMin>.0 <sdkVersion>', so normalize
    '13' -> '13.0' and '13.0.0' -> '13.0' to avoid invalid 4-part versions.
    """
    cleaned = version.strip()
    if not cleaned:
        return "13.0"
    parts = cleaned.split(".")
    if len(parts) == 1:
        return f"{parts[0]}.0"
    if len(parts) == 3 and parts[2] == "0":
        return f"{parts[0]}.{parts[1]}"
    return cleaned


def _read_sdk_version(sdk_path: str | Path, fallback: str = "15.0") -> str:
    """Read SDK Version string from SDKSettings.json or SDKSettings.plist."""
    sdk_root = Path(sdk_path)
    json_file = sdk_root / "SDKSettings.json"
    if json_file.is_file():
        try:
            data = json.loads(json_file.read_text(encoding="utf-8"))
            ver = str(data.get("Version", "")).strip()
            if ver:
                return ver
        except (OSError, ValueError):
            pass
    plist_file = sdk_root / "SDKSettings.plist"
    if plist_file.is_file():
        try:
            data = plistlib.loads(plist_file.read_bytes())
            ver = str(data.get("Version", "")).strip()
            if ver:
                return ver
        except Exception:
            pass
    return fallback


def _find_linux_tool(
    candidates: Sequence[str],
    *,
    path: str | None = None,
    is_wsl: bool | None = None,
) -> str | None:
    """Resolve the first available native Linux binary, skipping Windows /mnt/* and .exe on WSL."""
    wsl = is_wsl_environment() if is_wsl is None else is_wsl
    for cand in candidates:
        if "/" in cand or "\\" in cand:
            if wsl and (
                is_drvfs_or_9p_path(cand, mounts_text="")
                or cand.lower().endswith((".exe", ".bat", ".cmd", ".com"))
            ):
                continue
            p = Path(cand)
            if p.is_file() and (os.name == "nt" or os.access(p, os.X_OK)):
                return str(p)
            continue
        found = which_linux_tool(cand, path=path, is_wsl=wsl)
        if found:
            return found
    return None


def parse_semver(version: str) -> tuple[int, int, int]:
    """Parse a semantic version string (e.g. '2.5.0', '1.11.0-alpha01') into (major, minor, patch)."""
    cleaned = version.strip().lstrip("vV")
    match = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?", cleaned)
    if not match:
        raise ValueError(f"Invalid version string: {version!r}")
    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3)) if match.group(3) is not None else 0
    return (major, minor, patch)


def normalize_targets(raw_targets: str | Sequence[str]) -> list[str]:
    """Normalize comma/whitespace-separated Apple target names into canonical Konan names."""
    if isinstance(raw_targets, str):
        parts = [tok for tok in re.split(r"[\s,;]+", raw_targets.strip()) if tok]
    else:
        parts = [str(tok).strip() for tok in raw_targets if str(tok).strip()]

    if not parts:
        return ["macos_arm64"]

    normalized: list[str] = []
    for raw in parts:
        key = raw.lower()
        canonical = TARGET_ALIASES.get(key)
        if canonical is None:
            supported = ", ".join(sorted(TARGET_TO_KONAN_ENUM.keys()))
            raise ValueError(
                f"Unsupported Apple Konan target {raw!r}. Supported targets: {supported}"
            )
        if canonical not in normalized:
            normalized.append(canonical)
    return normalized


def detect_arm64_kmp_bridge(environ: Mapping[str, str] | None = None) -> tuple[str, str] | None:
    """Detect an opt-in or pre-staged ARM64 KMP execution bridge (`LINUX_ARM64` + box64/qemu-x86_64/bitcode)
    for Android Termux, HarmonyOS 7, and `ubuntu-24.04-arm`.
    """
    env = os.environ if environ is None else environ
    native_arm = env.get("KONAN_ARM64_HOME", "").strip()
    if native_arm and Path(native_arm).is_dir():
        return ("native-arm64", native_arm)

    raw = env.get("APPLE_CROSS_KMP_ARM64_BRIDGE", "").strip()
    if not raw or raw.lower() in ("0", "false", "no", "off"):
        return None

    low = raw.lower()
    if low in ("bitcode", "mobile-bridge"):
        return ("bitcode", "mobile-bridge")
    if Path(raw).is_file():
        return ("custom-translator", raw)

    for cand in ("box64", "qemu-x86_64-static", "qemu-x86_64"):
        if low in ("1", "true", "yes", "on", "auto", cand):
            hit = which_linux_tool(cand, path=env.get("PATH"))
            if hit:
                return (cand, hit)
    if low in ("1", "true", "yes", "on", "auto", "box64", "qemu-x86_64"):
        return ("hybrid-bridge", low)
    return None


def validate_host_arch(
    host_arch: str | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> str:
    """Validate host architecture (`x86_64` directly, or `aarch64` when ARM64 KMP Bridge is active)."""
    arch = get_host_arch() if host_arch is None else host_arch.strip().lower()
    if arch in ("arm64", "aarch64"):
        arch = "aarch64"
    if arch == "aarch64":
        bridge = detect_arm64_kmp_bridge(environ)
        if bridge is not None:
            log_info(
                f"ARM64 KMP Bridge active ({bridge[0]} -> {bridge[1]}): unlocking LINUX_ARM64 + native aarch64 ld64.lld."
            )
            return "aarch64"
    if arch != "x86_64":
        raise RuntimeError(
            f"Unsupported host architecture {arch!r} for setup-kotlin-native without ARM64 KMP Bridge. "
            "JetBrains currently publishes only kotlin-native-prebuilt-linux-x86_64. "
            "Set `APPLE_CROSS_KMP_ARM64_BRIDGE=1` (with `box64` / `qemu-x86_64` or `apple-cross mobile-bridge --recipe kmp`) "
            "on Android Termux / HarmonyOS 7 / `ubuntu-24.04-arm`, or run on `runs-on: ubuntu-24.04`."
        )
    return arch


def validate_version_and_targets(
    kotlin_version: str,
    compose_version: str = "",
    targets: str | Sequence[str] = "macos_arm64",
) -> list[str]:
    """Enforce Kotlin 2.5.0 and Compose Multiplatform 1.11+ macos_x64 removal guards."""
    normalized = normalize_targets(targets)
    kt_ver = parse_semver(kotlin_version)

    if "macos_x64" in normalized:
        if kt_ver >= (2, 5, 0):
            raise ValueError(
                f"Target 'macos_x64' is not supported on Kotlin {kotlin_version}: "
                "JetBrains removed MACOS_X64 from Kotlin/Native in Kotlin 2.5.0. "
                "Use targets: 'macos_arm64' on Kotlin >= 2.5.0, or pin kotlin-version <= 2.4.21 "
                "if you require legacy Intel macOS binaries."
            )
        if compose_version.strip():
            cmp_ver = parse_semver(compose_version)
            if cmp_ver >= (1, 11, 0):
                raise ValueError(
                    f"Target 'macos_x64' is not supported with Compose Multiplatform {compose_version}: "
                    "Compose Multiplatform 1.11.0+ stopped publishing macosx64 artifacts. "
                    "Drop 'macos_x64' from targets or pin compose-version < 1.11.0 with Kotlin <= 2.4.21."
                )

    return normalized


def resolve_upstream_ref(kotlin_version: str) -> str:
    """Return pinned upstream JetBrains/kotlin commit SHA, or 'v<ver>' tag for newer releases."""
    ver = kotlin_version.strip()
    if ver in KOTLIN_UPSTREAM_COMMITS:
        return KOTLIN_UPSTREAM_COMMITS[ver]
    return f"v{ver}"


def upstream_raw_url(kotlin_version: str, filename: str) -> str:
    """Construct raw.githubusercontent.com URL for an upstream Kotlin target source file."""
    ref = resolve_upstream_ref(kotlin_version)
    return f"https://raw.githubusercontent.com/JetBrains/kotlin/{ref}/{UPSTREAM_TARGET_REL_PATH}/{filename}"


def fetch_upstream_sources(kotlin_version: str, dest_dir: Path) -> dict[str, Path]:
    """Download HostManager.kt, Apple.kt, and ClangArgs.kt at the pinned commit or v<ver> tag."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    paths: dict[str, Path] = {}
    for filename in UPSTREAM_PATCH_FILES:
        url = upstream_raw_url(kotlin_version, filename)
        out_path = dest_dir / filename
        log_info(f"Fetching upstream {filename} from {url}")
        download_file(url, out_path)
        paths[filename] = out_path
    return paths


def patch_host_manager_kt(
    source: str,
    targets: Sequence[str],
    *,
    unlock_linux_arm64: bool = False,
) -> str:
    """Patch HostManager.kt to unlock requested Apple targets on LINUX_X64 (and LINUX_ARM64 when ARM64 KMP Bridge is active).

    CRITICAL (P2pKit#614 safety): MINGW_X64 MUST remain untouched (`commonTargets`)
    so `enabledByHost.values.reduce(intersect)` still excludes Apple targets and
    Kotlin Gradle Plugin continues emitting host-specific `-metadata.jar` artifacts.
    """
    normalized = normalize_targets(targets)
    konan_enums = [TARGET_TO_KONAN_ENUM[t] for t in normalized]
    target_set_expr = f"setOf({', '.join(konan_enums)})"

    pattern = re.compile(
        r"(?m)^([ \t]*)LINUX_X64\s+to\s+commonTargets\s*,[ \t]*$"
    )
    matches = list(pattern.finditer(source))
    if len(matches) != 1:
        raise RuntimeError(
            f"Expected exactly 1 'LINUX_X64 to commonTargets,' entry in HostManager.kt, found {len(matches)}"
        )

    patched = pattern.sub(
        rf"\1LINUX_X64 to commonTargets + {target_set_expr},",
        source,
        count=1,
    )
    if unlock_linux_arm64:
        arm_pat = re.compile(
            r"(?m)^([ \t]*)LINUX_ARM64\s+to\s+commonTargets\s*,[ \t]*$"
        )
        patched = arm_pat.sub(
            rf"\1LINUX_ARM64 to commonTargets + {target_set_expr},",
            patched,
            count=1,
        )

    # Verify MINGW_X64 remained strictly commonTargets (P2pKit#614 invariant).
    mingw_ok = re.search(
        r"(?m)^[ \t]*MINGW_X64\s+to\s+commonTargets\s*,[ \t]*$", patched
    )
    if not mingw_ok:
        raise RuntimeError(
            "Safety invariant violated: MINGW_X64 entry in HostManager.kt must remain 'MINGW_X64 to commonTargets,'."
        )

    return patched


def patch_apple_kt(source: str) -> str:
    """Patch Apple.kt so AppleConfigurablesImpl resolves SDK and toolchain paths on Linux
    from staged environment variables without ever invoking macOS xcrun/xcode-select.
    """
    patched = source

    # 1. Avoid NPE during AppleConfigurablesImpl init for targets lacking host-specific keys.
    for prop_name in ("targetSysRoot", "targetToolchain", "additionalToolsDir"):
        patched = re.sub(
            rf"(private\s+val\s+\w+\s*=\s*this\.{prop_name})!!",
            r'\1 ?: ""',
            patched,
        )

    # 2. Patch absoluteTargetSysRoot getter.
    sysroot_pattern = re.compile(
        r"(override\s+val\s+absoluteTargetSysRoot:\s*String\s+get\(\)\s*=\s*)"
        r"(when\s*\(val\s+provider\s*=\s*xcodePartsProvider\)\s*\{[\s\S]*?\n    \})",
    )
    sysroot_guard = (
        "override val absoluteTargetSysRoot: String get() {\n"
        "        if (HostManager.hostIsLinux) {\n"
        "            val plat = platformName()\n"
        "            val envSdk = when (plat) {\n"
        '                "MacOSX" -> System.getenv("MACOSX_SDKROOT") ?: System.getenv("SDKROOT")\n'
        '                "iPhoneOS" -> System.getenv("IPHONEOS_SDKROOT")\n'
        '                "iPhoneSimulator" -> System.getenv("IPHONESIMULATOR_SDKROOT")\n'
        '                else -> System.getenv("SDKROOT")\n'
        "            }?.takeIf { it.isNotBlank() }\n"
        '            if (envSdk != null) return envSdk\n'
        '            val propSdk = (properties.getProperty("targetSysRoot.linux_arm64-${target.name}") ?: properties.getProperty("targetSysRoot.linux_x64-${target.name}"))?.takeIf { it.isNotBlank() }\n'
        '            if (propSdk != null && propSdk.startsWith("/")) return propSdk\n'
        '            error("Missing staged Apple SDK environment variable for $plat ($target). Set MACOSX_SDKROOT / IPHONEOS_SDKROOT / IPHONESIMULATOR_SDKROOT.")\n'
        "        }\n"
        "        return \\2\n"
        "    }"
    )
    patched, count_sys = sysroot_pattern.subn(sysroot_guard, patched, count=1)
    if count_sys != 1:
        raise RuntimeError(
            f"Failed to patch absoluteTargetSysRoot in Apple.kt (matches={count_sys})"
        )

    # 3. Patch absoluteTargetToolchain getter.
    toolchain_pattern = re.compile(
        r"(override\s+val\s+absoluteTargetToolchain:\s*String\s+get\(\)\s*=\s*)"
        r"(when\s*\(val\s+provider\s*=\s*xcodePartsProvider\)\s*\{[\s\S]*?\n    \})",
    )
    toolchain_guard = (
        "override val absoluteTargetToolchain: String get() {\n"
        "        if (HostManager.hostIsLinux) {\n"
        '            val envTc = System.getenv("KONAN_APPLE_TOOLCHAIN")?.takeIf { it.isNotBlank() }\n'
        "            if (envTc != null) return envTc\n"
        '            val propTc = (properties.getProperty("targetToolchain.linux_arm64-${target.name}") ?: properties.getProperty("targetToolchain.linux_x64-${target.name}"))?.takeIf { it.isNotBlank() }\n'
        '            if (propTc != null && propTc.startsWith("/")) return propTc\n'
        '            return "/usr/lib/llvm-18"\n'
        "        }\n"
        "        return \\2\n"
        "    }"
    )
    patched, count_tc = toolchain_pattern.subn(toolchain_guard, patched, count=1)
    if count_tc != 1:
        raise RuntimeError(
            f"Failed to patch absoluteTargetToolchain in Apple.kt (matches={count_tc})"
        )

    # 4. Patch absoluteAdditionalToolsDir getter.
    tools_pattern = re.compile(
        r"(override\s+val\s+absoluteAdditionalToolsDir:\s*String\s+get\(\)\s*=\s*)"
        r"(when\s*\(val\s+provider\s*=\s*xcodePartsProvider\)\s*\{[\s\S]*?\n    \})",
    )
    tools_guard = (
        "override val absoluteAdditionalToolsDir: String get() {\n"
        "        if (HostManager.hostIsLinux) {\n"
        '            return System.getenv("KONAN_APPLE_ADDITIONAL_TOOLS")?.takeIf { it.isNotBlank() }\n'
        "                ?: absoluteTargetToolchain\n"
        "        }\n"
        "        return \\2\n"
        "    }"
    )
    patched, count_tools = tools_pattern.subn(tools_guard, patched, count=1)
    if count_tools != 1:
        raise RuntimeError(
            f"Failed to patch absoluteAdditionalToolsDir in Apple.kt (matches={count_tools})"
        )

    return patched


def patch_clang_args_kt(source: str) -> str:
    """Patch ClangArgs.kt for Apple cross-compilation on Linux hosts."""
    patched = source

    # 1. Append explicit -F<sdk>/System/Library/Frameworks when compiling Apple targets on Linux.
    block_apple_pattern = re.compile(
        r"(is\s+AppleConfigurables\s*->\s*\{\s*\n\s*add\(listOf\(\"-isysroot\",\s*absoluteTargetSysRoot\)\))"
    )
    single_apple_pattern = re.compile(
        r"(is\s+AppleConfigurables\s*->\s*)add\(listOf\(\"-isysroot\",\s*absoluteTargetSysRoot\)\)"
    )

    if block_apple_pattern.search(patched):
        patched, count_fw = block_apple_pattern.subn(
            r'\1\n                    if (HostManager.hostIsLinux) {\n'
            r'                        add(listOf("-F$absoluteTargetSysRoot/System/Library/Frameworks"))\n'
            r"                    }",
            patched,
            count=1,
        )
    else:
        patched, count_fw = single_apple_pattern.subn(
            r"\1{\n"
            r'                    add(listOf("-isysroot", absoluteTargetSysRoot))\n'
            r"                    if (HostManager.hostIsLinux) {\n"
            r'                        add(listOf("-F$absoluteTargetSysRoot/System/Library/Frameworks"))\n'
            r"                    }\n"
            r"                }",
            patched,
            count=1,
        )

    if count_fw != 1:
        raise RuntimeError(
            f"Failed to patch AppleConfigurables sysroot branch in ClangArgs.kt (matches={count_fw})"
        )

    # 2. Ensure C++ compilation on Linux finds staged SDK / CLT libc++ headers.
    cxx_pattern = re.compile(
        r'is\s+AppleConfigurables\s*->\s*arrayOf\(\s*"-stdlib=libc\+\+"\s*\)'
    )
    cxx_replacement = (
        "is AppleConfigurables -> if (HostManager.hostIsLinux) {\n"
        '            val extra = mutableListOf("-stdlib=libc++")\n'
        '            val sdkCxx = "$absoluteTargetSysRoot/usr/include/c++/v1"\n'
        "            if (java.io.File(sdkCxx).isDirectory) {\n"
        '                extra.add("-isystem")\n'
        "                extra.add(sdkCxx)\n"
        "            }\n"
        '            val cltCxx = System.getenv("APPLE_CXX_INCLUDE_DIR")?.takeIf { it.isNotBlank() }\n'
        "            if (cltCxx != null && java.io.File(cltCxx).isDirectory) {\n"
        '                extra.add("-isystem")\n'
        "                extra.add(cltCxx)\n"
        "            }\n"
        "            extra.toTypedArray()\n"
        "        } else {\n"
        '            arrayOf("-stdlib=libc++")\n'
        "        }"
    )
    patched, count_cxx = cxx_pattern.subn(cxx_replacement, patched, count=1)
    if count_cxx != 1:
        raise RuntimeError(
            f"Failed to patch clangXXArgs libc++ branch in ClangArgs.kt (matches={count_cxx})"
        )

    return patched


def detect_class_jvm_target(jar_path: Path, class_entry: str = "org/jetbrains/kotlin/konan/target/HostManager.class") -> str:
    """Inspect original .class bytecode major version and map to kotlinc -jvm-target."""
    with zipfile.ZipFile(jar_path, "r") as zf:
        data = zf.read(class_entry)
    if len(data) < 8 or data[:4] != b"\xca\xfe\xba\xbe":
        return "1.8"
    major = struct.unpack_from(">H", data, 6)[0]
    mapping = {52: "1.8", 53: "9", 54: "10", 55: "11", 56: "12", 57: "13", 58: "14", 59: "15", 60: "16", 61: "17", 65: "21"}
    return mapping.get(major, "1.8" if major <= 52 else "17")


def build_stripped_friend_jar(orig_jar: Path, dest_jar: Path) -> Path:
    """Create a compile-only copy of kotlin-native-utils omitting the 3 patched source files' classes."""
    dest_jar.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(orig_jar, "r") as zin, zipfile.ZipFile(
        dest_jar, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for info in zin.infolist():
            name = info.filename
            if name.endswith(".class") and any(
                name == f"{prefix}.class" or name.startswith(f"{prefix}$")
                for prefix in OWNED_CLASS_PREFIXES
            ):
                continue
            zout.writestr(info, zin.read(name))
    return dest_jar


def parse_javap_descriptors(javap_output: str) -> dict[str, set[str]]:
    """Parse `javap -p -s` output into {'header': ..., 'non_private': set, 'all': set}.

    Extracts `(member_declaration, descriptor)` strings so ABI compatibility checks can
    verify every non-private JVM method, constructor, and field descriptor matches verbatim.
    """
    lines = javap_output.splitlines()
    header = ""
    non_private: set[str] = set()
    all_members: set[str] = set()

    current_decl: str | None = None
    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("Compiled from "):
            continue
        if stripped.endswith("{") and ("class " in stripped or "interface " in stripped):
            header = stripped
            continue
        if stripped == "}":
            continue
        if stripped.startswith("descriptor:"):
            desc = stripped.split(":", 1)[1].strip()
            if current_decl is not None:
                entry = f"{current_decl} :: {desc}"
                all_members.add(entry)
                if not current_decl.startswith("private "):
                    non_private.add(entry)
                current_decl = None
            continue
        if stripped.endswith(";"):
            current_decl = stripped

    return {
        "header": {header} if header else set(),
        "non_private": non_private,
        "all": all_members,
    }


def verify_jvm_abi_compat(orig_jar: Path, compiled_classes_dir: Path) -> None:
    """Run `javap -p -s` on original vs compiled classes and assert non-private JVM ABI identity."""
    javap = _find_linux_tool(("javap",))
    if not javap:
        raise FileNotFoundError(
            "Linux javap not found in PATH; a Linux JDK (not JRE or Windows javap.exe) is required to verify JVM ABI descriptors."
        )

    with tempfile.TemporaryDirectory(prefix="kmp-javap-") as tmp:
        orig_dir = Path(tmp) / "orig"
        with zipfile.ZipFile(orig_jar, "r") as zf:
            available = set(zf.namelist())
            for rel_class in ABI_CHECK_CLASSES:
                if rel_class not in available:
                    continue
                patched_class = compiled_classes_dir / rel_class
                if not patched_class.is_file():
                    raise RuntimeError(
                        f"ABI check failed: expected compiled class missing: {rel_class}"
                    )
                orig_class = orig_dir / rel_class
                orig_class.parent.mkdir(parents=True, exist_ok=True)
                orig_class.write_bytes(zf.read(rel_class))

                orig_proc = run_cmd([javap, "-p", "-s", str(orig_class)], capture_output=True)
                new_proc = run_cmd([javap, "-p", "-s", str(patched_class)], capture_output=True)

                orig_abi = parse_javap_descriptors(orig_proc.stdout)
                new_abi = parse_javap_descriptors(new_proc.stdout)

                if orig_abi["header"] != new_abi["header"]:
                    raise RuntimeError(
                        f"JVM class header mismatch for {rel_class}: "
                        f"original={orig_abi['header']} vs patched={new_abi['header']}"
                    )

                missing = orig_abi["non_private"] - new_abi["non_private"]
                if missing:
                    diff_text = "\n  - ".join(sorted(missing))
                    raise RuntimeError(
                        f"JVM ABI descriptor mismatch for {rel_class}; missing original members:\n  - {diff_text}"
                    )

    log_info("Verified JVM ABI compatibility via javap -p -s across all patched classes.")


def overlay_jar_classes(
    source_jar: Path,
    dest_jar: Path,
    compiled_classes_dir: Path,
) -> Path:
    """Write a copy of source_jar with all compiled .class files overlaid."""
    replacements: dict[str, bytes] = {}
    for cls_file in sorted(compiled_classes_dir.rglob("*.class")):
        rel = cls_file.relative_to(compiled_classes_dir).as_posix()
        replacements[rel] = cls_file.read_bytes()

    if not replacements:
        raise RuntimeError(f"No compiled .class files found under {compiled_classes_dir}")

    dest_jar.parent.mkdir(parents=True, exist_ok=True)
    tmp_jar = dest_jar.with_suffix(".jar.tmp")
    with zipfile.ZipFile(source_jar, "r") as zin, zipfile.ZipFile(
        tmp_jar, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for info in zin.infolist():
            name = info.filename
            # Drop stale owned inner/lambda classes before writing freshly compiled set.
            if name.endswith(".class") and any(
                name == f"{prefix}.class" or name.startswith(f"{prefix}$")
                for prefix in OWNED_CLASS_PREFIXES
            ):
                continue
            if name in replacements:
                continue
            zout.writestr(info, zin.read(name))
        for rel, content in sorted(replacements.items()):
            zout.writestr(rel, content)

    os.replace(tmp_jar, dest_jar)
    return dest_jar


def write_maven_checksums(artifact_path: Path) -> None:
    """Write .md5, .sha1, and .sha256 sidecars for a local Maven repository artifact."""
    data = artifact_path.read_bytes()
    for algo in ("md5", "sha1", "sha256"):
        digest = hashlib.new(algo, data).hexdigest()
        sidecar = artifact_path.with_name(f"{artifact_path.name}.{algo}")
        sidecar.write_text(digest, encoding="utf-8")


def _jar_contains_host_manager(jar_path: Path) -> bool:
    try:
        with zipfile.ZipFile(jar_path, "r") as zf:
            return "org/jetbrains/kotlin/konan/target/HostManager.class" in zf.namelist()
    except zipfile.BadZipFile:
        return False


def parse_pom_dependencies(pom_path: Path) -> list[tuple[str, str, str, bool]]:
    """Parse direct compile/runtime (groupId, artifactId, version, exclude_all) dependencies from a Maven POM.

    Ignores `<dependencyManagement>` blocks so only actual project `<dependencies>` are resolved.
    """
    tree = ET.parse(pom_path)
    root = tree.getroot()
    deps: list[tuple[str, str, str, bool]] = []
    seen: set[tuple[str, str, str]] = set()
    for top_child in root:
        if top_child.tag.split("}")[-1] != "dependencies":
            continue
        for elem in top_child:
            if elem.tag.split("}")[-1] != "dependency":
                continue
            fields: dict[str, str] = {}
            exclude_all = False
            for child in elem:
                tag = child.tag.split("}")[-1]
                if tag == "exclusions":
                    for excl in child:
                        if excl.tag.split("}")[-1] == "exclusion":
                            ex_g = ""
                            ex_a = ""
                            for sub in excl:
                                st = sub.tag.split("}")[-1]
                                if st == "groupId" and sub.text:
                                    ex_g = sub.text.strip()
                                elif st == "artifactId" and sub.text:
                                    ex_a = sub.text.strip()
                            if ex_g == "*" and ex_a == "*":
                                exclude_all = True
                elif child.text is not None:
                    fields[tag] = child.text.strip()
            if fields.get("optional", "").lower() == "true":
                continue
            if fields.get("type", "jar").lower() != "jar":
                continue
            scope = fields.get("scope", "compile").lower()
            if scope not in ("compile", "runtime"):
                continue
            group_id = fields.get("groupId", "")
            artifact_id = fields.get("artifactId", "")
            version = fields.get("version", "")
            if group_id and artifact_id and version and not version.startswith("$"):
                coord = (group_id, artifact_id, version)
                if coord not in seen:
                    seen.add(coord)
                    deps.append((group_id, artifact_id, version, exclude_all))
    return deps


def _find_in_local_gradle_cache(
    group_id: str,
    artifact_id: str,
    version: str,
    ext: str,
    *,
    gradle_user_home: Path | None = None,
) -> Path | None:
    """Return an existing artifact from ~/.gradle/caches/modules-2/files-2.1 if already cached."""
    if gradle_user_home is None:
        env_home = os.environ.get("GRADLE_USER_HOME", "").strip()
        gradle_user_home = Path(env_home) if env_home else (Path.home() / ".gradle")
    base = gradle_user_home / "caches" / "modules-2" / "files-2.1" / group_id / artifact_id / version
    if not base.is_dir():
        return None
    expected_name = f"{artifact_id}-{version}.{ext}"
    for candidate in sorted(base.glob(f"*/{expected_name}")):
        if candidate.is_file() and candidate.stat().st_size > 0:
            return candidate
    return None


def _download_maven_artifact(
    dl_dir: Path,
    group_id: str,
    artifact_id: str,
    version: str,
    ext: str = "jar",
    *,
    mirrors: Sequence[str] | None = None,
    gradle_user_home: Path | None = None,
) -> Path:
    """Download a Maven artifact with local Gradle cache check and fast mirror failover on HTTP 429."""
    global _PREFERRED_MAVEN_MIRROR

    dl_dir.mkdir(parents=True, exist_ok=True)
    dest = dl_dir / f"{artifact_id}-{version}.{ext}"
    if dest.is_file():
        if ext != "jar" or zipfile.is_zipfile(dest):
            return dest
        dest.unlink(missing_ok=True)

    cached_local = _find_in_local_gradle_cache(
        group_id, artifact_id, version, ext, gradle_user_home=gradle_user_home
    )
    if cached_local is not None:
        log_info(
            f"Reusing {group_id}:{artifact_id}:{version} (.{ext}) from local Gradle cache"
        )
        shutil.copy2(cached_local, dest)
        return dest

    base_mirrors = list(get_maven_central_mirrors() if mirrors is None else mirrors)
    if mirrors is None and _PREFERRED_MAVEN_MIRROR in base_mirrors:
        base_mirrors.remove(_PREFERRED_MAVEN_MIRROR)
        base_mirrors.insert(0, _PREFERRED_MAVEN_MIRROR)

    group_path = group_id.replace(".", "/")
    rel_url = f"{group_path}/{artifact_id}/{version}/{artifact_id}-{version}.{ext}"
    last_error: Exception | None = None

    for mirror in base_mirrors:
        url = f"{mirror.rstrip('/')}/{rel_url}"
        part_path = dest.with_name(f"{dest.name}.part")
        try:
            log_info(f"Downloading {group_id}:{artifact_id}:{version} (.{ext}) from {mirror}")
            # Fail over immediately on HTTP 429 instead of burning retries against a rate-limited mirror.
            with http_request_with_retry(
                url,
                timeout=120.0,
                max_retries=1,
                base_delay=0.5,
                retry_statuses=(408, 500, 502, 503, 504),
            ) as resp:
                raw_cl = None
                resp_headers = getattr(resp, "headers", None)
                if resp_headers is not None and hasattr(resp_headers, "get"):
                    raw_cl = resp_headers.get("Content-Length")
                with open(part_path, "wb") as out_fh:
                    shutil.copyfileobj(resp, out_fh, length=1024 * 1024)
                if raw_cl is not None:
                    try:
                        exp_cl = int(str(raw_cl).strip())
                    except ValueError:
                        exp_cl = -1
                    act_cl = part_path.stat().st_size if part_path.is_file() else 0
                    if exp_cl > 0 and act_cl < exp_cl:
                        part_path.unlink(missing_ok=True)
                        download_file(url, part_path, timeout=120.0, max_retries=4, base_delay=0.5)
            if ext == "jar" and not zipfile.is_zipfile(part_path):
                raise OSError(f"Downloaded {artifact_id}-{version}.jar is not a valid ZIP/JAR archive")
            os.replace(part_path, dest)
            if mirrors is None:
                _PREFERRED_MAVEN_MIRROR = mirror
            return dest
        except (urllib.error.HTTPError, urllib.error.URLError, OSError) as exc:
            part_path.unlink(missing_ok=True)
            last_error = exc
            log_warn(f"Maven mirror {mirror} failed for {artifact_id}-{version}.{ext} ({exc}); trying next mirror")

    assert last_error is not None
    raise last_error


def resolve_maven_runtime_jars(
    dl_dir: Path,
    root_group: str,
    root_artifact: str,
    root_version: str,
    root_pom: Path,
) -> list[Path]:
    """Transitively resolve compile/runtime dependency JARs from Maven Central POMs."""
    root_jar = _download_maven_artifact(dl_dir, root_group, root_artifact, root_version, "jar")
    resolved_jars: list[Path] = [root_jar]
    visited: set[tuple[str, str]] = {(root_group, root_artifact)}
    queue: list[tuple[Path, bool]] = [(root_pom, False)]

    while queue:
        pom_path, skip_children = queue.pop(0)
        if skip_children:
            continue
        for g, a, v, exclude_all in parse_pom_dependencies(pom_path):
            if (g, a) in visited:
                continue
            visited.add((g, a))
            jar_path = _download_maven_artifact(dl_dir, g, a, v, "jar")
            resolved_jars.append(jar_path)
            if not exclude_all:
                dep_pom = _download_maven_artifact(dl_dir, g, a, v, "pom")
                queue.append((dep_pom, False))

    return resolved_jars


def compile_and_overlay_jars(
    kotlin_version: str,
    patched_sources: Mapping[str, Path],
    work_dir: Path,
    overlay_repo: Path,
    konan_dist_dir: Path | None = None,
) -> Path:
    """Download official Kotlin JARs, compile the 3 patched .kt files, verify ABI, and overlay."""
    dl_dir = work_dir / "maven-downloads"
    dl_dir.mkdir(parents=True, exist_ok=True)

    artifacts = [
        ("kotlin-native-utils", "jar"),
        ("kotlin-native-utils", "pom"),
        ("kotlin-compiler-embeddable", "jar"),
        ("kotlin-compiler-embeddable", "pom"),
        ("kotlin-stdlib", "jar"),
        ("kotlin-util-io", "jar"),
        ("kotlin-util-klib", "jar"),
    ]
    downloaded: dict[tuple[str, str], Path] = {}
    for artifact_id, ext in artifacts:
        downloaded[(artifact_id, ext)] = _download_maven_artifact(
            dl_dir, "org.jetbrains.kotlin", artifact_id, kotlin_version, ext
        )

    orig_utils_jar = downloaded[("kotlin-native-utils", "jar")]
    orig_compiler_jar = downloaded[("kotlin-compiler-embeddable", "jar")]
    orig_compiler_pom = downloaded[("kotlin-compiler-embeddable", "pom")]

    # Transitively resolve full JVM runtime classpath for K2JVMCompiler
    # (kotlin-stdlib, org.jetbrains:annotations, kotlin-reflect, kotlin-daemon-embeddable, coroutines, etc.).
    compiler_runtime_jars = resolve_maven_runtime_jars(
        dl_dir,
        "org.jetbrains.kotlin",
        "kotlin-compiler-embeddable",
        kotlin_version,
        orig_compiler_pom,
    )
    if downloaded[("kotlin-stdlib", "jar")] not in compiler_runtime_jars:
        compiler_runtime_jars.append(downloaded[("kotlin-stdlib", "jar")])

    jvm_target = detect_class_jvm_target(orig_utils_jar)
    friend_jar = build_stripped_friend_jar(orig_utils_jar, work_dir / "friend-kotlin-native-utils.jar")

    classes_dir = work_dir / "compiled-classes"
    if classes_dir.exists():
        shutil.rmtree(classes_dir)
    classes_dir.mkdir(parents=True, exist_ok=True)

    java_bin = _find_linux_tool(("java",))
    if not java_bin:
        raise FileNotFoundError(
            "Linux java binary not found in PATH (Windows java.exe on /mnt/* is skipped on WSL)."
        )

    compiler_runtime_cp = os.pathsep.join(str(p) for p in compiler_runtime_jars)
    compile_cp_jars: list[Path] = [
        friend_jar,
        downloaded[("kotlin-util-io", "jar")],
        downloaded[("kotlin-util-klib", "jar")],
        downloaded[("kotlin-stdlib", "jar")],
    ]
    # Also include annotations JAR on compile classpath when resolved transitively.
    for dep_jar in compiler_runtime_jars:
        if dep_jar.name.startswith("annotations-") and dep_jar not in compile_cp_jars:
            compile_cp_jars.append(dep_jar)
    compile_cp = os.pathsep.join(str(p) for p in compile_cp_jars)
    kt_files = [str(patched_sources[name]) for name in UPSTREAM_PATCH_FILES]

    cmd = [
        java_bin,
        "-cp",
        compiler_runtime_cp,
        "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler",
        "-no-stdlib",
        "-jvm-target",
        jvm_target,
        "-module-name",
        "kotlin-native-utils",
        f"-Xfriend-paths={friend_jar}",
        "-cp",
        compile_cp,
        "-d",
        str(classes_dir),
        *kt_files,
    ]
    log_info(f"Compiling patched Kotlin/Native target classes (jvm-target={jvm_target})")
    proc = run_cmd(cmd, check=False, capture_output=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"K2JVMCompiler failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
        )

    verify_jvm_abi_compat(orig_utils_jar, classes_dir)

    # Publish overlaid kotlin-native-utils and kotlin-compiler-embeddable into local Maven overlay repo.
    for artifact_id in ("kotlin-native-utils", "kotlin-compiler-embeddable"):
        art_dir = overlay_repo / "org" / "jetbrains" / "kotlin" / artifact_id / kotlin_version
        art_dir.mkdir(parents=True, exist_ok=True)
        dst_jar = art_dir / f"{artifact_id}-{kotlin_version}.jar"
        dst_pom = art_dir / f"{artifact_id}-{kotlin_version}.pom"
        overlay_jar_classes(downloaded[(artifact_id, "jar")], dst_jar, classes_dir)
        shutil.copy2(downloaded[(artifact_id, "pom")], dst_pom)
        write_maven_checksums(dst_jar)
        write_maven_checksums(dst_pom)

    # Overlay every konan/lib/*.jar containing HostManager.class.
    if konan_dist_dir is not None:
        konan_lib_dir = konan_dist_dir / "konan" / "lib"
        if konan_lib_dir.is_dir():
            overlaid_count = 0
            for jar_file in sorted(konan_lib_dir.glob("*.jar")):
                if _jar_contains_host_manager(jar_file):
                    log_info(f"Overlaying patched classes into {jar_file.name}")
                    overlay_jar_classes(jar_file, jar_file, classes_dir)
                    overlaid_count += 1
            if overlaid_count == 0:
                log_warn(f"No JARs containing HostManager.class found under {konan_lib_dir}")

    return overlay_repo


def _safe_extract_member(
    tar: tarfile.TarFile,
    member: tarfile.TarInfo,
    dest_root: Path,
    rel_path: str,
) -> None:
    """Safely extract one tar member under dest_root/rel_path preventing path traversal."""
    normalized = Path(rel_path)
    if normalized.is_absolute() or ".." in normalized.parts:
        raise ValueError(f"Unsafe archive member path rejected: {rel_path!r}")

    target_path = (dest_root / normalized).resolve()
    root_resolved = dest_root.resolve()
    if target_path != root_resolved and root_resolved not in target_path.parents:
        raise ValueError(f"Archive path escapes destination root: {rel_path!r}")

    if member.isdir():
        target_path.mkdir(parents=True, exist_ok=True)
        return

    target_path.parent.mkdir(parents=True, exist_ok=True)
    if member.issym():
        if target_path.exists() or target_path.is_symlink():
            target_path.unlink()
        os.symlink(member.linkname, target_path)
        return
    if member.islnk():
        link_parts = Path(member.linkname).parts
        link_rel = Path(*link_parts[1:]) if len(link_parts) > 1 else Path(member.linkname)
        link_target = (dest_root / link_rel).resolve()
        if root_resolved not in link_target.parents:
            raise ValueError(f"Unsafe hardlink target rejected: {member.linkname!r}")
        if target_path.exists() or target_path.is_symlink():
            target_path.unlink()
        if link_target.exists():
            linked = False
            if hasattr(os, "link"):
                try:
                    os.link(link_target, target_path)
                    linked = True
                except (AttributeError, OSError, NotImplementedError):
                    linked = False
            if not linked:
                shutil.copy2(link_target, target_path)
        return
    if member.isfile():
        src_obj = tar.extractfile(member)
        if src_obj is None:
            return
        with src_obj, open(target_path, "wb") as out_fh:
            shutil.copyfileobj(src_obj, out_fh, length=1024 * 1024)
        if os.name != "nt" and member.mode:
            os.chmod(target_path, stat.S_IMODE(member.mode))


def extract_apple_platform_libs(
    macos_tarball_stream,
    konan_dist_dir: Path,
    targets: Sequence[str],
) -> int:
    """Stream-extract ONLY konan/targets/<t>/, klib/platform/<t>/, and
    klib/common/stdlib/default/targets/<t>/ from the macOS Kotlin/Native tarball.
    """
    normalized = normalize_targets(targets)
    allowed_prefixes = tuple(
        prefix
        for target in normalized
        for prefix in (
            f"konan/targets/{target}/",
            f"klib/platform/{target}/",
            f"klib/common/stdlib/default/targets/{target}/",
        )
    )
    allowed_exact = {p.rstrip("/") for p in allowed_prefixes}

    extracted = 0
    with tarfile.open(fileobj=macos_tarball_stream, mode="r|gz") as tar:
        for member in tar:
            tar.members = []
            raw_name = member.name.lstrip("./")
            parts = raw_name.split("/", 1)
            if len(parts) < 2:
                continue
            rel = parts[1]
            if rel in allowed_exact or rel.startswith(allowed_prefixes):
                _safe_extract_member(tar, member, konan_dist_dir, rel)
                extracted += 1
    return extracted


def ensure_linux_konan_dist(kotlin_version: str, konan_data_dir: Path, work_dir: Path) -> Path:
    """Ensure kotlin-native-prebuilt-linux-x86_64-<ver> is installed under KONAN_DATA_DIR."""
    dist_name = f"kotlin-native-prebuilt-linux-x86_64-{kotlin_version}"
    dist_dir = konan_data_dir / dist_name
    if (dist_dir / "konan" / "konan.properties").is_file():
        log_info(f"Reusing existing Kotlin/Native Linux distribution at {dist_dir}")
        return dist_dir

    konan_data_dir.mkdir(parents=True, exist_ok=True)
    tar_url = f"{KOTLIN_RELEASE_BASE}/v{kotlin_version}/{dist_name}.tar.gz"
    tar_path = work_dir / f"{dist_name}.tar.gz"
    log_info(f"Downloading {dist_name}.tar.gz")
    download_file(tar_url, tar_path)

    log_info(f"Extracting {dist_name} into {konan_data_dir}")
    with tarfile.open(tar_path, mode="r:gz") as tar:
        for member in tar.getmembers():
            raw_name = member.name.lstrip("./")
            if not raw_name:
                continue
            _safe_extract_member(tar, member, konan_data_dir, raw_name)

    tar_path.unlink(missing_ok=True)
    if not (dist_dir / "konan" / "konan.properties").is_file():
        raise RuntimeError(f"Expected konan.properties missing after extracting {dist_name}")
    return dist_dir


def zlib_error_type():
    import zlib
    return zlib.error


def merge_macos_platform_libs(
    kotlin_version: str,
    konan_dist_dir: Path,
    targets: Sequence[str],
) -> int:
    """Stream-merge Apple platform klibs from official macos-aarch64 prebuilt tarball."""
    normalized = normalize_targets(targets)
    already_present = all(
        (konan_dist_dir / "klib" / "platform" / t).is_dir()
        and (konan_dist_dir / "konan" / "targets" / t).is_dir()
        for t in normalized
    )
    if already_present:
        log_info(f"Apple platform libs already merged for {', '.join(normalized)}")
        return 0

    tar_url = (
        f"{KOTLIN_RELEASE_BASE}/v{kotlin_version}/"
        f"kotlin-native-prebuilt-macos-aarch64-{kotlin_version}.tar.gz"
    )
    log_info(f"Streaming Apple platform klibs ({', '.join(normalized)}) from {tar_url}")
    try:
        with http_request_with_retry(tar_url, timeout=600.0) as resp:
            count = extract_apple_platform_libs(resp, konan_dist_dir, normalized)
    except (EOFError, OSError, tarfile.TarError, zlib_error_type()) as err:
        log_warn(
            f"Streaming macOS klib archive interrupted ({err}); retrying with Range-resumable download"
        )
        fallback_tar = konan_dist_dir.parent / f".macos-klibs-{kotlin_version}.tar.gz"
        try:
            download_file(tar_url, fallback_tar, max_retries=8)
            with open(fallback_tar, "rb") as fh:
                count = extract_apple_platform_libs(fh, konan_dist_dir, normalized)
        finally:
            fallback_tar.unlink(missing_ok=True)
    if count == 0:
        raise RuntimeError(
            f"No platform klibs were extracted for targets {normalized} from {tar_url}"
        )
    log_info(f"Merged {count} Apple platform entries into {konan_dist_dir}")
    return count


def _link_or_copy_dir(src: Path, dst: Path) -> None:
    if os.path.lexists(dst):
        if dst.is_symlink() or dst.is_file():
            dst.unlink()
        else:
            shutil.rmtree(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.symlink(src.resolve(), dst, target_is_directory=True)
    except OSError:
        shutil.copytree(src, dst, symlinks=True)


def stage_apple_linux_toolchain(
    konan_dist_dir: Path,
    *,
    clang_rt_osx: str = "",
) -> Path:
    """Stage a synthetic Linux toolchain dir exposing bin/ld -> ld64_wrapper.py,
    descending-probed LLVM tools (21 -> 20 -> 19 -> 18 -> unversioned), and
    lib/{clang,swift} layout (stddef.h + libclang_rt.osx.a + Swift libs).
    """
    toolchain_dir = konan_dist_dir / "apple-linux-toolchain"
    bin_dir = toolchain_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)

    # Install standalone copy of ld64_wrapper.py + sibling xcframework_resolver.py + bin/ld shim.
    wrapper_src = Path(__file__).resolve().parent / "ld64_wrapper.py"
    wrapper_dst = bin_dir / "ld64_wrapper.py"
    shutil.copy2(wrapper_src, wrapper_dst)
    resolver_src = Path(__file__).resolve().parent / "xcframework_resolver.py"
    if resolver_src.is_file():
        shutil.copy2(resolver_src, bin_dir / "xcframework_resolver.py")

    ld_shim = bin_dir / "ld"
    ld_shim.write_text(
        "#!/usr/bin/env sh\n"
        'PY_BIN="python3"\n'
        'if [ -x "/usr/bin/python3" ]; then PY_BIN="/usr/bin/python3"; fi\n'
        f'exec "$PY_BIN" "{wrapper_dst}" "$@"\n',
        encoding="utf-8",
    )
    ensure_executable([wrapper_dst, ld_shim])

    tool_stems: dict[str, tuple[str, ...]] = {
        "libtool": ("llvm-libtool-darwin",),
        "strip": ("llvm-strip", "strip"),
        "dsymutil": ("dsymutil",),
        "clang": ("clang",),
        "clang++": ("clang++",),
        "llvm-ar": ("llvm-ar",),
        "ar": ("llvm-ar", "ar"),
    }
    for alias, stems in tool_stems.items():
        resolved = None
        for stem in stems:
            resolved = _find_llvm_tool_descending(stem)
            if resolved:
                break
        if resolved:
            shim = bin_dir / alias
            shim.write_text(
                f'#!/usr/bin/env sh\nexec "{resolved}" "$@"\n',
                encoding="utf-8",
            )
            ensure_executable([shim])

    # Stage lib/clang/<ver>/{lib/darwin/libclang_rt.osx.a, include/stddef.h} and lib/swift/.
    rt_source = clang_rt_osx.strip() or os.environ.get("APPLE_CLANG_RT_OSX", "").strip()
    swift_lib_env = (
        os.environ.get("APPLE_SWIFT_LIB_DIR", "").strip()
        or os.environ.get("APPLE_SWIFT_MACOSX_LIB", "").strip()
    )
    clang_inc_env = os.environ.get("APPLE_CLANG_INCLUDE_DIR", "").strip()

    lib_dir = toolchain_dir / "lib"
    lib_dir.mkdir(parents=True, exist_ok=True)

    # 1. Stage lib/clang/<ver>/lib/darwin/libclang_rt.osx.a + include/ (stddef.h).
    clang_staged = False
    if rt_source and Path(rt_source).is_file():
        rt_path = Path(rt_source).resolve()
        # Expected Apple CLT layout: .../lib/clang/<ver>/lib/darwin/libclang_rt.osx.a
        if rt_path.parent.name == "darwin" and rt_path.parent.parent.name == "lib":
            ver_dir = rt_path.parent.parent.parent
            if ver_dir.parent.name == "clang":
                _link_or_copy_dir(ver_dir.parent, lib_dir / "clang")
                clang_staged = True
        if not clang_staged:
            darwin_rt_dir = lib_dir / "clang" / "current" / "lib" / "darwin"
            darwin_rt_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(rt_path, darwin_rt_dir / rt_path.name)
            if clang_inc_env and Path(clang_inc_env).is_dir():
                _link_or_copy_dir(Path(clang_inc_env), lib_dir / "clang" / "current" / "include")
            clang_staged = True
    if not clang_staged:
        (lib_dir / "clang" / "current" / "lib" / "darwin").mkdir(parents=True, exist_ok=True)
        if clang_inc_env and Path(clang_inc_env).is_dir():
            _link_or_copy_dir(Path(clang_inc_env), lib_dir / "clang" / "current" / "include")

    # 2. Stage lib/swift/<platform> (and swift/clang/include when present).
    if swift_lib_env and Path(swift_lib_env).is_dir():
        swift_dir_path = Path(swift_lib_env).resolve()
        if swift_dir_path.parent.name == "swift":
            _link_or_copy_dir(swift_dir_path.parent, lib_dir / "swift")
        else:
            _link_or_copy_dir(swift_dir_path, lib_dir / "swift" / "macosx")

    return toolchain_dir


def stage_arm64_konan_bridge(
    konan_dist_dir: Path,
    *,
    bridge_kind: str = "box64",
    bridge_bin: str = "box64",
) -> dict[str, str]:
    """Wrap `bin/run_konan` & `bin/konanc` on ARM64 Linux / Android Termux / HarmonyOS 7 so out-of-process
    `konanc` executes cleanly via `box64`/`qemu-x86_64` while Mach-O linking (`ld64.lld`) runs 100% natively on `aarch64`.
    """
    bin_dir = konan_dist_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    wrapped: list[str] = []
    for name in ("run_konan", "konanc"):
        orig = bin_dir / name
        orig_saved = bin_dir / f".{name}.x86_64.orig"
        if orig.is_file() and not orig_saved.is_file():
            shutil.move(str(orig), str(orig_saved))
        target_script = orig_saved if orig_saved.is_file() else orig
        shim = (
            "#!/usr/bin/env sh\n"
            "set -eu\n"
            "# Force out-of-process Konan execution so aarch64 Gradle JVM never dlopens x86_64 libllvmstubs.so\n"
            "export KONAN_DISABLE_COMPILER_DAEMON=1\n"
            f'if [ -n "${{APPLE_CROSS_X86_64_JAVA_HOME:-}}" ] && [ -x "${{APPLE_CROSS_X86_64_JAVA_HOME}}/bin/java" ]; then\n'
            f'  export JAVA_HOME="${{APPLE_CROSS_X86_64_JAVA_HOME}}"\n'
            "fi\n"
            f'if command -v "{bridge_bin}" >/dev/null 2>&1; then\n'
            f'  exec "{bridge_bin}" "{target_script}" "$@"\n'
            "fi\n"
            f'exec "{target_script}" "$@"\n'
        )
        orig.write_text(shim, encoding="utf-8", newline="\n")
        ensure_executable([orig])
        wrapped.append(str(orig))
    return {
        "bridge_kind": bridge_kind,
        "bridge_bin": bridge_bin,
        "disable_compiler_daemon": "true",
        "wrapped_launchers": ",".join(wrapped),
    }


def update_konan_properties(
    konan_properties_path: Path,
    toolchain_dir: Path,
    targets: Sequence[str],
    *,
    sdk_paths: Mapping[str, str] | None = None,
    macos_deployment_target: str | None = None,
    ios_deployment_target: str | None = None,
) -> Path:
    """Idempotently wire Apple Linux cross-link properties into konan.properties."""
    existing = konan_properties_path.read_text(encoding="utf-8") if konan_properties_path.is_file() else ""
    block_re = re.compile(
        rf"\n?{re.escape(KONAN_PROPS_BEGIN)}[\s\S]*?{re.escape(KONAN_PROPS_END)}\n?",
        re.MULTILINE,
    )
    cleaned = block_re.sub("\n", existing).rstrip() + "\n"

    tc_posix = toolchain_dir.as_posix()
    ld_posix = (toolchain_dir / "bin" / "ld").as_posix()
    macos_min = _konan_os_min_format(
        macos_deployment_target
        or os.environ.get("MACOSX_DEPLOYMENT_TARGET", "").strip()
        or "13.0"
    )
    ios_min = _konan_os_min_format(
        ios_deployment_target
        or os.environ.get("IPHONEOS_DEPLOYMENT_TARGET", "").strip()
        or "15.0"
    )

    lines = [
        "",
        KONAN_PROPS_BEGIN,
        "ignoreXcodeVersionCheck = true",
        f"additionalToolsDir.linux_x64 = {tc_posix}",
        f"additionalToolsDir.linux_arm64 = {tc_posix}",
    ]
    for target in normalize_targets(targets):
        for host_key in ("linux_x64", "linux_arm64"):
            lines.append(f"targetToolchain.{host_key}-{target} = {tc_posix}")
            lines.append(f"additionalToolsDir.{host_key}-{target} = {tc_posix}")
            lines.append(f"dependencies.{host_key}-{target} =")
            lines.append(f"linker.{host_key}-{target} = {ld_posix}")
        os_min = macos_min if target.startswith("macos_") else ios_min
        lines.append(f"osVersionMin.{target} = {os_min}")
        if sdk_paths and sdk_paths.get(target):
            sdk_str = sdk_paths[target]
            lines.append(f"targetSysRoot.{target} = {sdk_str}")
            lines.append(f"targetSysRoot.linux_x64-{target} = {sdk_str}")
            lines.append(f"targetSysRoot.linux_arm64-{target} = {sdk_str}")
            sdk_ver = _read_sdk_version(sdk_str, fallback=os_min)
            lines.append(f"sdkVersion.{target} = {sdk_ver}")
    lines.append(KONAN_PROPS_END)
    lines.append("")

    konan_properties_path.write_text(cleaned + "\n".join(lines), encoding="utf-8")
    return konan_properties_path


def _merge_gradle_opts(existing_opts: str, project_props: Mapping[str, str]) -> str:
    """Append -Dorg.gradle.project.<key>=<val> defaults to GRADLE_OPTS without overriding existing flags."""
    parts = [existing_opts.strip()] if existing_opts.strip() else []
    for key, value in project_props.items():
        prefix = f"-Dorg.gradle.project.{key}="
        if prefix in existing_opts:
            continue
        token = f"{prefix}{value}"
        if any(ch.isspace() for ch in token):
            escaped = token.replace('"', '\\"')
            token = f'"{escaped}"'
        parts.append(token)
    return " ".join(parts)


def generate_gradle_init_script(
    overlay_repo: Path,
    kotlin_version: str,
    dest_path: Path,
    *,
    konan_dist_dir: Path | None = None,
) -> Path:
    """Write a Gradle 8 & Gradle 9 compatible --init-script injecting the local overlay repo first.

    Adds the overlay repository to `settings.pluginManagement.repositories` and
    `settings.dependencyResolutionManagement.repositories` without creating
    project-level repositories when a project delegates repository resolution to
    settings (avoiding Gradle's PREFER_PROJECT override).

    Also injects default Linux->Apple cross-compilation properties (`kotlin.native.home`,
    `kotlin.disableSwiftPMImport`, `kotlin.native.cacheKind`, and
    `kotlin.native.binary.enableDebugTransparentStepping`) via `gradle.beforeSettings`
    into `settings.gradle.startParameter.projectProperties` using `putIfAbsent(...)` so
    Gradle 8 and Gradle 9 `providers.gradleProperty(...)` sees them even when Gradle is
    invoked solely with `--init-script "$KMP_MACOS_INIT_GRADLE"` without extra `-P` flags,
    while keeping `gradle.beforeProject` `extraProperties` underneath as compatibility fallback.
    """
    escaped_repo = overlay_repo.resolve().as_posix().replace('"', '\\"')
    escaped_ver = kotlin_version.strip().replace('"', '\\"')
    escaped_konan = (
        konan_dist_dir.resolve().as_posix().replace('"', '\\"')
        if konan_dist_dir is not None
        else ""
    )

    konan_home_decl = (
        f'def premergedKonanHome = "{escaped_konan}"\n'
        if escaped_konan
        else ""
    )

    before_settings_lines: list[str] = [
        "    def mergedProps = new LinkedHashMap<String, String>(startParam.projectProperties)",
    ]
    if escaped_konan:
        before_settings_lines.append(
            '    mergedProps.putIfAbsent("kotlin.native.home", premergedKonanHome)'
        )
    before_settings_lines.append(
        '    mergedProps.putIfAbsent("kotlin.disableSwiftPMImport", "true")'
    )
    before_settings_lines.append(
        '    mergedProps.putIfAbsent("kotlin.native.cacheKind", "none")'
    )
    before_settings_lines.append(
        '    mergedProps.putIfAbsent("kotlin.native.binary.enableDebugTransparentStepping", "false")'
    )
    before_settings_lines.append("    startParam.projectProperties = mergedProps")

    before_settings_block = (
        "// Inject default cross-compilation properties via a mutable LinkedHashMap copy\n"
        "// (Gradle 9.9.4 returns an unmodifiable Map from startParameter.projectProperties)\n"
        "// so Gradle 8 and Gradle 9 preserve explicit -P flags while supplying defaults.\n"
        "def injectCrossProjectProps = { startParam ->\n"
        + "\n".join(before_settings_lines)
        + "\n}\n\n"
        "injectCrossProjectProps(gradle.startParameter)\n\n"
        "gradle.beforeSettings { settings ->\n"
        "    injectCrossProjectProps(settings.gradle.startParameter)\n"
        "}\n\n"
    )

    before_project_lines: list[str] = []
    if escaped_konan:
        before_project_lines.append('    if (!proj.hasProperty("kotlin.native.home")) {')
        before_project_lines.append(
            '        proj.extensions.extraProperties.set("kotlin.native.home", premergedKonanHome)'
        )
        before_project_lines.append("    }")
    # Disable Kotlin 2.5.0+ SwiftPM xcodebuild import tasks on Linux hosts so
    # KotlinNativeLink does not look for missing build/kotlin/swiftImportLdDump/*.ld files.
    before_project_lines.append('    if (!proj.hasProperty("kotlin.disableSwiftPMImport")) {')
    before_project_lines.append(
        '        proj.extensions.extraProperties.set("kotlin.disableSwiftPMImport", "true")'
    )
    before_project_lines.append("    }")
    # Disable static klib cache building and transparent debug stepping on Linux->Apple cross-links.
    before_project_lines.append('    if (!proj.hasProperty("kotlin.native.cacheKind")) {')
    before_project_lines.append(
        '        proj.extensions.extraProperties.set("kotlin.native.cacheKind", "none")'
    )
    before_project_lines.append("    }")
    before_project_lines.append(
        '    if (!proj.hasProperty("kotlin.native.binary.enableDebugTransparentStepping")) {'
    )
    before_project_lines.append(
        '        proj.extensions.extraProperties.set("kotlin.native.binary.enableDebugTransparentStepping", "false")'
    )
    before_project_lines.append("    }")

    before_project_block = (
        "gradle.beforeProject { proj ->\n"
        + "\n".join(before_project_lines)
        + "\n}\n\n"
    )

    content = (
        "// Auto-created by macos-cross-action (setup-kotlin-native)\n"
        "// Injects the runner-local Kotlin overlay repository FIRST with strict version scoping\n"
        "// so Gradle 8 and Gradle 9 resolve overlaid artifacts without shadowing gradlePluginPortal()\n"
        "// or triggering PREFER_PROJECT over settings.dependencyResolutionManagement.\n"
        f'def overlayRepoUri = new File("{escaped_repo}").toURI()\n'
        f'def kotlinOverlayVersion = "{escaped_ver}"\n'
        + konan_home_decl
        + "\n"
        + before_settings_block
        + before_project_block
        + "def configureOverlayRepo = { repositories ->\n"
        '    if (System.getenv("CI") == "true") {\n'
        "        def hasGcsMirror = repositories.any { r ->\n"
        '            r.metaClass.respondsTo(r, "getUrl") && r.url?.toString()?.contains("maven-central.storage-download.googleapis.com")\n'
        "        }\n"
        "        if (!hasGcsMirror) {\n"
        "            def gcsMirror = repositories.maven {\n"
        '                name = "GoogleMavenCentralMirror"\n'
        '                url = java.net.URI.create("https://maven-central.storage-download.googleapis.com/maven2")\n'
        "            }\n"
        "            repositories.remove(gcsMirror)\n"
        "            repositories.addFirst(gcsMirror)\n"
        "        }\n"
        "    }\n"
        "    def repo = repositories.maven {\n"
        '        name = "MacosCrossKotlinOverlay"\n'
        "        url = overlayRepoUri\n"
        "        metadataSources {\n"
        "            mavenPom()\n"
        "            artifact()\n"
        "        }\n"
        "        content {\n"
        '            includeVersion("org.jetbrains.kotlin", "kotlin-native-utils", kotlinOverlayVersion)\n'
        '            includeVersion("org.jetbrains.kotlin", "kotlin-compiler-embeddable", kotlinOverlayVersion)\n'
        "        }\n"
        "    }\n"
        "    repositories.remove(repo)\n"
        "    repositories.addFirst(repo)\n"
        "}\n"
        "\n"
        "gradle.settingsEvaluated { settings ->\n"
        "    configureOverlayRepo(settings.pluginManagement.repositories)\n"
        "    configureOverlayRepo(settings.dependencyResolutionManagement.repositories)\n"
        "}\n"
        "\n"
        "gradle.allprojects { proj ->\n"
        "    configureOverlayRepo(proj.buildscript.repositories)\n"
        "    proj.tasks.configureEach { task ->\n"
        "        def cn = task.class.name\n"
        "        if (cn.contains(\".swiftexport.\") || cn.contains(\"EmbedSwiftExportForXcode\") || cn.contains(\"XCFrameworkTask\")) {\n"
        "            task.setOnlyIf { true }\n"
        "        }\n"
        "    }\n"        "    proj.plugins.withId(\"org.jetbrains.kotlin.multiplatform\") {\n"
        "        def kExt = proj.extensions.findByName(\"kotlin\")\n"
        "        def srcRoot = proj.file(\"src\")\n"
        "        if (kExt != null && srcRoot.isDirectory()) {\n"
        "            def childDirs = srcRoot.listFiles()?.findAll { it.isDirectory() } ?: []\n"
        "            kExt.sourceSets.configureEach { ss ->\n"
        "                def exactDir = new File(srcRoot, ss.name)\n"
        "                if (!exactDir.exists()) {\n"
        "                    def ciMatch = childDirs.find { it.name.equalsIgnoreCase(ss.name) }\n"
        "                    if (ciMatch != null) {\n"
        "                        def ktSub = new File(ciMatch, \"kotlin\")\n"
        "                        if (ktSub.isDirectory()) { ss.kotlin.srcDir(ktSub) }\n"
        "                        def resSub = new File(ciMatch, \"resources\")\n"
        "                        if (resSub.isDirectory()) { ss.resources.srcDir(resSub) }\n"
        "                    }\n"
        "                }\n"
        "            }\n"
        "        }\n"
        "    }\n"

        "    proj.afterEvaluate {\n"
        "        // Only prepend to project repositories if the project itself declared repositories;\n"
        "        // adding a repo to an otherwise empty proj.repositories causes Gradle's default\n"
        "        // PREFER_PROJECT mode to ignore settings.dependencyResolutionManagement.\n"
        "        if (!proj.repositories.isEmpty()) {\n"
        "            try {\n"
        "                configureOverlayRepo(proj.repositories)\n"
        "            } catch (Exception ignored) {\n"
        "                // RepositoriesMode.FAIL_ON_PROJECT_REPOS relies on settings repositories above.\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "}\n"
    )
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    dest_path.write_text(content, encoding="utf-8")
    return dest_path


def can_reuse_cached_kotlin_native(
    overlay_repo: Path,
    konan_data_dir: Path,
    kotlin_version: str,
    targets: Sequence[str],
    init_script_path: Path,
) -> dict[str, str] | None:
    """Return cached metadata if Kotlin/Native overlay, platform klibs, and toolchain are already staged."""
    state_file = overlay_repo / KMP_CACHE_STATE_FILENAME
    if not state_file.is_file() or not init_script_path.is_file():
        return None
    try:
        state = json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None

    normalized = sorted(normalize_targets(targets))
    if state.get("kotlin_version") != kotlin_version:
        return None
    if sorted(state.get("targets", [])) != normalized:
        return None

    konan_dist = konan_data_dir / f"kotlin-native-prebuilt-linux-x86_64-{kotlin_version}"
    toolchain_dir = konan_dist / "apple-linux-toolchain"
    required_files = [
        overlay_repo
        / "org"
        / "jetbrains"
        / "kotlin"
        / "kotlin-native-utils"
        / kotlin_version
        / f"kotlin-native-utils-{kotlin_version}.jar",
        overlay_repo
        / "org"
        / "jetbrains"
        / "kotlin"
        / "kotlin-compiler-embeddable"
        / kotlin_version
        / f"kotlin-compiler-embeddable-{kotlin_version}.jar",
        konan_dist / "konan" / "konan.properties",
        toolchain_dir / "bin" / "ld",
    ]
    if not all(p.is_file() for p in required_files):
        return None
    if not all(
        (konan_dist / "klib" / "platform" / t).is_dir()
        and (konan_dist / "konan" / "targets" / t).is_dir()
        for t in normalized
    ):
        return None

    return {
        "konan_dist": str(konan_dist),
        "toolchain_dir": str(toolchain_dir),
        "init_script": str(init_script_path),
        "overlay_repo": str(overlay_repo),
        "konan_dir": str(konan_data_dir),
    }


def _write_kmp_cache_state(
    overlay_repo: Path,
    kotlin_version: str,
    targets: Sequence[str],
    konan_dist_dir: Path,
    toolchain_dir: Path,
    init_script_path: Path,
) -> Path:
    state_file = overlay_repo / KMP_CACHE_STATE_FILENAME
    payload = {
        "kotlin_version": kotlin_version,
        "targets": sorted(normalize_targets(targets)),
        "konan_dist": str(konan_dist_dir),
        "toolchain_dir": str(toolchain_dir),
        "init_script": str(init_script_path),
        "overlay_repo": str(overlay_repo),
    }
    state_file.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return state_file


def setup_kotlin_native(
    *,
    kotlin_version: str = "2.5.0",
    compose_version: str = "",
    targets: str | Sequence[str] = "macos_arm64",
    konan_data_dir: str | Path | None = None,
    sdk_path: str = "",
    ios_sdk_path: str = "",
    ios_simulator_sdk_path: str = "",
    cache_dir: str | Path | None = None,
    overlay_repo_dir: str | Path | None = None,
    init_script_path: str | Path | None = None,
    mirror_profile: str = "auto",
    force: bool = False,
    strict_drvfs: bool = False,
) -> dict[str, str]:
    """Configure Kotlin/Native Apple cross-compilation on Linux x86_64 (CI and local/WSL2)."""
    host_arch = validate_host_arch()
    normalized_targets = validate_version_and_targets(kotlin_version, compose_version, targets)

    resolved_sdk = (
        sdk_path.strip()
        or os.environ.get("MACOSX_SDKROOT", "").strip()
        or os.environ.get("SDKROOT", "").strip()
    )
    resolved_ios_sdk = ios_sdk_path.strip() or os.environ.get("IPHONEOS_SDKROOT", "").strip()
    resolved_ios_sim_sdk = (
        ios_simulator_sdk_path.strip() or os.environ.get("IPHONESIMULATOR_SDKROOT", "").strip()
    )

    if any(t.startswith("macos_") for t in normalized_targets) and not resolved_sdk:
        raise RuntimeError(
            "MacOSX SDK path is required for macOS Kotlin/Native targets. "
            "Run actions/setup (or `macos-cross setup`) first or pass sdk-path / MACOSX_SDKROOT."
        )
    if (
        ("ios_arm64" in normalized_targets and not resolved_ios_sdk)
        or ("ios_simulator_arm64" in normalized_targets and not resolved_ios_sim_sdk)
    ) and resolved_sdk and Path(resolved_sdk).is_dir():
        from src.synthesize_ios_sdk import synthesize_ios_sdks

        synth_root = Path(resolved_sdk).parent / "synthesized"
        if is_github_actions():
            register_scrub_path(synth_root)
        ios_synth, sim_synth = synthesize_ios_sdks(
            Path(resolved_sdk),
            synth_root,
            ios_deployment_target=os.environ.get("IPHONEOS_DEPLOYMENT_TARGET", "16.0"),
        )
        if not resolved_ios_sdk:
            resolved_ios_sdk = str(ios_synth)
        if not resolved_ios_sim_sdk:
            resolved_ios_sim_sdk = str(sim_synth)

    if "ios_arm64" in normalized_targets and not resolved_ios_sdk:
        raise RuntimeError(
            "iPhoneOS SDK path is required for ios_arm64 target. "
            "Provide ios-sdk-path or export IPHONEOS_SDKROOT."
        )
    if "ios_simulator_arm64" in normalized_targets and not resolved_ios_sim_sdk:
        raise RuntimeError(
            "iPhoneSimulator SDK path is required for ios_simulator_arm64 target. "
            "Provide ios-simulator-sdk-path or export IPHONESIMULATOR_SDKROOT."
        )

    if resolved_sdk:
        append_github_env("MACOSX_SDKROOT", resolved_sdk)
        append_github_env("SDKROOT", resolved_sdk)
    if resolved_ios_sdk:
        append_github_env("IPHONEOS_SDKROOT", resolved_ios_sdk)
    if resolved_ios_sim_sdk:
        append_github_env("IPHONESIMULATOR_SDKROOT", resolved_ios_sim_sdk)

    in_gha = is_github_actions()
    eff_mirror_profile = mirror_profile.strip().lower() if mirror_profile else "auto"
    if eff_mirror_profile == "cn":
        os.environ["APPLE_CROSS_MIRROR_PROFILE"] = "cn"
        os.environ["MACOS_CROSS_MIRROR_PROFILE"] = "cn"
    target_sdk_map = {
        "macos_arm64": resolved_sdk,
        "macos_x64": resolved_sdk,
        "ios_arm64": resolved_ios_sdk,
        "ios_simulator_arm64": resolved_ios_sim_sdk,
    }

    ephemeral_scratch: Path | None = None
    if in_gha:
        konan_dir = Path(
            str(konan_data_dir).strip()
            if konan_data_dir is not None and str(konan_data_dir).strip()
            else (os.environ.get("KONAN_DATA_DIR", "").strip() or str(Path.home() / ".konan"))
        ).resolve()
        work_dir = get_work_dir(prefix="macos-cross-kmp-", register_scrub=True)
        overlay_repo = (
            Path(overlay_repo_dir).resolve()
            if overlay_repo_dir is not None and str(overlay_repo_dir).strip()
            else (konan_dir / "kotlin-overlay" / kotlin_version).resolve()
        )
        init_script = (
            Path(init_script_path).resolve()
            if init_script_path is not None and str(init_script_path).strip()
            else (konan_dir / "kotlin-overlay" / f"kmp-apple-init-{kotlin_version}.gradle").resolve()
        )
        try:
            in_konan = overlay_repo.is_relative_to(konan_dir)
        except ValueError:
            in_konan = False
        if not in_konan:
            register_scrub_path(overlay_repo)
    else:
        local_cache = resolve_local_cache_dir(cache_dir, strict_drvfs=strict_drvfs).resolve()
        if konan_data_dir is not None and str(konan_data_dir).strip():
            konan_dir = resolve_local_cache_dir(
                konan_data_dir, strict_drvfs=strict_drvfs
            ).resolve()
        elif os.environ.get("KONAN_DATA_DIR", "").strip() and not is_drvfs_or_9p_path(
            os.environ["KONAN_DATA_DIR"]
        ):
            konan_dir = Path(os.environ["KONAN_DATA_DIR"]).resolve()
        else:
            konan_dir = (local_cache / "konan").resolve()

        overlay_repo = (
            Path(overlay_repo_dir).resolve()
            if overlay_repo_dir is not None and str(overlay_repo_dir).strip()
            else (local_cache / "kotlin-overlay" / kotlin_version).resolve()
        )
        init_script = (
            Path(init_script_path).resolve()
            if init_script_path is not None and str(init_script_path).strip()
            else (local_cache / "env" / f"kmp-macos-init-{kotlin_version}.gradle").resolve()
        )
        # Never register persistent local cache directories for post.mjs scrubbing.
        tmp_base = local_cache / "tmp"
        tmp_base.mkdir(parents=True, exist_ok=True)
        work_dir = Path(tempfile.mkdtemp(prefix="kmp-build-", dir=str(tmp_base)))
        ephemeral_scratch = work_dir

    konan_dir.mkdir(parents=True, exist_ok=True)
    overlay_repo.mkdir(parents=True, exist_ok=True)

    reused = False
    try:
        cached = (
            None
            if force
            else can_reuse_cached_kotlin_native(
                overlay_repo, konan_dir, kotlin_version, normalized_targets, init_script
            )
        )
        if cached is not None:
            konan_dist_dir = Path(cached["konan_dist"])
            toolchain_dir = Path(cached["toolchain_dir"])
            # Always refresh standalone linker wrapper scripts so cached konan dists pick up fixes.
            tc_bin = toolchain_dir / "bin"
            if tc_bin.is_dir():
                for helper_name in ("ld64_wrapper.py", "xcframework_resolver.py"):
                    src_helper = Path(__file__).resolve().parent / helper_name
                    if src_helper.is_file():
                        shutil.copy2(src_helper, tc_bin / helper_name)
            update_konan_properties(
                konan_dist_dir / "konan" / "konan.properties",
                toolchain_dir,
                normalized_targets,
                sdk_paths=target_sdk_map,
            )
            generate_gradle_init_script(
                overlay_repo,
                kotlin_version,
                init_script,
                konan_dist_dir=konan_dist_dir,
            )
            reused = True
            log_info(
                f"Reusing cached Kotlin/Native {kotlin_version} overlay ({', '.join(normalized_targets)}) "
                f"at {overlay_repo}"
            )
        else:
            # 1. Ensure Linux x86_64 Kotlin/Native prebuilt distribution + merge Apple platform klibs.
            konan_dist_dir = ensure_linux_konan_dist(kotlin_version, konan_dir, work_dir)
            merge_macos_platform_libs(kotlin_version, konan_dist_dir, normalized_targets)

            # 2. Fetch upstream HostManager.kt, Apple.kt, ClangArgs.kt and apply clean patches.
            sources_dir = work_dir / "upstream-kt"
            fetched = fetch_upstream_sources(kotlin_version, sources_dir)

            patched_dir = work_dir / "patched-kt"
            patched_dir.mkdir(parents=True, exist_ok=True)
            patched_paths: dict[str, Path] = {}

            hm_patched = patch_host_manager_kt(
                fetched["HostManager.kt"].read_text(encoding="utf-8"), normalized_targets
            )
            patched_paths["HostManager.kt"] = patched_dir / "HostManager.kt"
            patched_paths["HostManager.kt"].write_text(hm_patched, encoding="utf-8")

            apple_patched = patch_apple_kt(fetched["Apple.kt"].read_text(encoding="utf-8"))
            patched_paths["Apple.kt"] = patched_dir / "Apple.kt"
            patched_paths["Apple.kt"].write_text(apple_patched, encoding="utf-8")

            clang_patched = patch_clang_args_kt(fetched["ClangArgs.kt"].read_text(encoding="utf-8"))
            patched_paths["ClangArgs.kt"] = patched_dir / "ClangArgs.kt"
            patched_paths["ClangArgs.kt"].write_text(clang_patched, encoding="utf-8")

            # 3. Compile patched classes, verify ABI with javap -p -s, and overlay Maven + konan/lib JARs.
            compile_and_overlay_jars(
                kotlin_version,
                patched_paths,
                work_dir,
                overlay_repo,
                konan_dist_dir=konan_dist_dir,
            )

            # 4. Stage Linux Apple toolchain shim (bin/ld -> ld64_wrapper.py) and update konan.properties.
            toolchain_dir = stage_apple_linux_toolchain(konan_dist_dir)
            update_konan_properties(
                konan_dist_dir / "konan" / "konan.properties",
                toolchain_dir,
                normalized_targets,
                sdk_paths=target_sdk_map,
            )

            # 5. Generate Gradle init script and persist cache marker.
            generate_gradle_init_script(
                overlay_repo,
                kotlin_version,
                init_script,
                konan_dist_dir=konan_dist_dir,
            )
            _write_kmp_cache_state(
                overlay_repo,
                kotlin_version,
                normalized_targets,
                konan_dist_dir,
                toolchain_dir,
                init_script,
            )
    finally:
        if ephemeral_scratch is not None and ephemeral_scratch.exists():
            shutil.rmtree(ephemeral_scratch, ignore_errors=True)

    gradle_args = (
        f"--init-script={init_script} "
        f"-Pkotlin.native.home={konan_dist_dir} "
        f"-Pkotlin.disableSwiftPMImport=true "
        f"-Pkotlin.native.cacheKind=none "
        f"-Pkotlin.native.binary.enableDebugTransparentStepping=false"
    )

    # Also append -Dorg.gradle.project.* defaults to GRADLE_OPTS (preserving any user flags
    # and letting explicit -P flags win) because Gradle 9.9.4 snapshots GradleProperties
    # before init scripts execute; this ensures providers.gradleProperty(...) sees all 4
    # defaults even when users run standalone `--init-script "$KMP_MACOS_INIT_GRADLE"`.
    default_gradle_project_props = {
        "kotlin.native.home": str(konan_dist_dir),
        "kotlin.disableSwiftPMImport": "true",
        "kotlin.native.cacheKind": "none",
        "kotlin.native.binary.enableDebugTransparentStepping": "false",
    }
    merged_gradle_opts = _merge_gradle_opts(
        os.environ.get("GRADLE_OPTS", ""),
        default_gradle_project_props,
    )

    append_github_env("KONAN_DATA_DIR", konan_dir)
    append_github_env("KONAN_APPLE_TOOLCHAIN", toolchain_dir)
    append_github_env("KMP_MACOS_INIT_GRADLE", init_script)
    append_github_env("KMP_MACOS_GRADLE_ARGS", gradle_args)
    append_github_env("GRADLE_OPTS", merged_gradle_opts)

    set_github_output("init-script", init_script)
    set_github_output("gradle-args", gradle_args)
    set_github_output("konan-dir", konan_dir)
    set_github_output("overlay-repo", overlay_repo)

    log_info(
        f"Kotlin/Native {kotlin_version} unlocked on Linux x86_64 for targets: {', '.join(normalized_targets)}"
    )
    return {
        "init_script": str(init_script),
        "gradle_args": gradle_args,
        "konan_dir": str(konan_dir),
        "overlay_repo": str(overlay_repo),
        "toolchain_dir": str(toolchain_dir),
        "reused": "true" if reused else "false",
    }


def run() -> None:
    """Entry point invoked by `python -m src.cli setup-kotlin-native`."""
    local_cache_env = os.environ.get("MACOS_CROSS_LOCAL_CACHE_DIR", "").strip()
    overlay_dir_env = os.environ.get("MACOS_CROSS_KOTLIN_OVERLAY_DIR", "").strip()
    try:
        setup_kotlin_native(
            kotlin_version=get_input("kotlin-version", "2.5.0"),
            compose_version=get_input("compose-version", ""),
            targets=get_input("targets", "macos_arm64"),
            konan_data_dir=get_input("konan-data-dir", ""),
            sdk_path=get_input("sdk-path", ""),
            ios_sdk_path=get_input("ios-sdk-path", ""),
            ios_simulator_sdk_path=get_input("ios-simulator-sdk-path", ""),
            cache_dir=get_input("cache-dir", "") or local_cache_env or None,
            overlay_repo_dir=overlay_dir_env or None,
            mirror_profile=get_input("mirror-profile", "auto"),
            force=get_bool_input("force", False),
            strict_drvfs=get_bool_input("strict-cache-dir", False),
        )
    except (RuntimeError, ValueError) as exc:
        log_error(str(exc))
        raise SystemExit(1) from exc

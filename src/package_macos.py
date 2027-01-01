"""macOS .app bundler, JVM jlink packager, bottom-up rcodesign signer, notarizer, and DMG builder.

Supports three packaging modes on Linux runners:
  1. Native Binary mode: arm64-binary and/or x64-binary -> separate thin .dmg images
     by default, or optional Universal fat binary via llvm-lipo-18 when universal='true'.
  2. Pre-Built .app mode: existing .app directory (e.g. Electron) -> strip, bottom-up
     sign nested binaries/frameworks/helpers/app, optional notarize, pack .dmg.
  3. JVM jlink mode: downloads Eclipse Temurin macOS JDK, creates stripped compressed
     jlink runtime, compiles a lightweight Mach-O C launcher calling JLI_Launch via
     dlopen(libjli.dylib), bundles JARs into Contents/Java/, signs, and packs .dmg.
"""

from __future__ import annotations

import base64
import hashlib
import importlib
import inspect
import json
import os
import sys
import plistlib
import re
import shlex
import shutil
import stat
import struct
import subprocess
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

import src.common as _common
from src.common import (
    download_file,
    ensure_executable,
    get_bool_input,
    get_input,
    get_work_dir,
    is_drvfs_or_9p_path,
    is_github_actions,
    is_wsl_environment,
    log_error,
    log_info,
    log_warn,
    parse_info_plist_extra,
    register_scrub_path,
    resolve_local_cache_dir,
    run_cmd,
    tar_extractall_compat,
    set_github_output,
    which_linux_tool,
)
from src.icns_gen import generate_icns
from src.macho_align import align_bundle_machos
from src.udif_dmg_writer import (
    pack_macos_zip_with_virtual_symlinks,
    plan_versioned_framework_virtual_symlinks,
)
from src.verify_artifacts import (
    FAT_MAGIC,
    FAT_MAGIC_64,
    MH_MAGIC_64,
    PLATFORM_MACOS,
    is_macho_file,
    prune_unsignable_bundle_build_objects,
    verify_app_bundle,
    verify_dmg,
    verify_macho,
)

LC_SEGMENT_64 = 0x19
DEFAULT_MIN_MACOS_VERSION = "13.0"
NSH_MIN_MACOS_VERSION = "14.0"
LLVM_PREFERRED_VERSIONS: tuple[str, ...] = ("21", "20", "19", "18")

# Bundle extensions ordered by signing priority when at identical path depth.
BUNDLE_EXTENSIONS: dict[str, int] = {
    ".framework": 1,
    ".kext": 2,
    ".driver": 2,
    ".bundle": 2,
    ".plugin": 2,
    ".vst3": 2,
    ".clap": 2,
    ".component": 2,
    ".xpc": 3,
    ".appex": 3,
    ".app": 4,
}

CONTENTS_MACOS_BUNDLE_EXTS: frozenset[str] = frozenset(
    {
        ".app",
        ".xpc",
        ".appex",
        ".plugin",
        ".bundle",
        ".vst3",
        ".clap",
        ".component",
        ".driver",
    }
)

BUNDLE_TYPE_DEFAULTS: dict[str, tuple[str, str]] = {
    "app": (".app", "APPL"),
    "plugin": (".bundle", "BNDL"),
    "framework": (".framework", "FMWK"),
    "binary": ("", "BIN "),
}


def resolve_bundle_format(bundle_type: str = "app", bundle_extension: str = "") -> tuple[str, str, str]:
    """Return (normalized_type, extension_with_dot, cf_bundle_package_type)."""
    btype = (bundle_type or "app").strip().lower()
    if btype not in BUNDLE_TYPE_DEFAULTS:
        raise ValueError(
            f"Unsupported bundle-type {bundle_type!r}; expected one of: app, plugin, framework, binary."
        )
    default_ext, pkg_type = BUNDLE_TYPE_DEFAULTS[btype]
    raw_ext = (bundle_extension or "").strip()
    if raw_ext:
        ext = raw_ext if raw_ext.startswith(".") else f".{raw_ext}"
    else:
        ext = default_ext
    return (btype, ext, pkg_type)

# Compact native Mach-O C launcher for JVM jlink mode (~60 lines).
# Resolves Contents/runtime/lib/libjli.dylib relative to _NSGetExecutablePath,
# loads JLI_Launch via dlopen/dlsym, and launches either -jar or main-class.
JVM_LAUNCHER_C_TEMPLATE = r"""#include <dlfcn.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int (*JLI_Launch_fn)(
    int argc, char **argv,
    int jargc, const char **jargv,
    int appclassc, const char **appclassv,
    const char *fullversion, const char *dotversion,
    const char *pname, const char *lname,
    int javaargs, int cpwildcard, int javaw, int ergo
);

static int resolve_contents_dir(char *out, size_t out_sz) {
    char raw[PATH_MAX];
    uint32_t sz = (uint32_t)sizeof(raw);
    if (_NSGetExecutablePath(raw, &sz) != 0) return -1;
    char resolved[PATH_MAX];
    if (!realpath(raw, resolved)) strncpy(resolved, raw, sizeof(resolved) - 1);
    resolved[sizeof(resolved) - 1] = '\0';
    for (int i = 0; i < 2; i++) {
        char *slash = strrchr(resolved, '/');
        if (!slash) return -1;
        *slash = '\0';
    }
    if (strlen(resolved) >= out_sz) return -1;
    strcpy(out, resolved);
    return 0;
}

int main(int argc, char **argv) {
    char contents[PATH_MAX];
    if (resolve_contents_dir(contents, sizeof(contents)) != 0) {
        fprintf(stderr, "Failed to resolve .app Contents directory\n");
        return 1;
    }
    char jli_path[PATH_MAX];
    snprintf(jli_path, sizeof(jli_path), "%s/runtime/lib/libjli.dylib", contents);
    void *handle = dlopen(jli_path, RTLD_NOW | RTLD_GLOBAL);
    if (!handle) {
        snprintf(jli_path, sizeof(jli_path), "%s/runtime/lib/jli/libjli.dylib", contents);
        handle = dlopen(jli_path, RTLD_NOW | RTLD_GLOBAL);
    }
    if (!handle) {
        fprintf(stderr, "dlopen(libjli.dylib) failed: %s\n", dlerror());
        return 1;
    }
    JLI_Launch_fn launch = (JLI_Launch_fn)dlsym(handle, "JLI_Launch");
    if (!launch) {
        fprintf(stderr, "dlsym(JLI_Launch) failed: %s\n", dlerror());
        return 1;
    }

    char cp_arg[PATH_MAX];
    snprintf(cp_arg, sizeof(cp_arg), "%s/Java/*", contents);
    char jar_arg[PATH_MAX];
    snprintf(jar_arg, sizeof(jar_arg), "%s/Java/%s", contents, MACOS_MAIN_JAR);

    const char *extra_opts[] = { MACOS_EXTRA_JVM_OPTS NULL };
    int extra_count = 0;
    while (extra_opts[extra_count] != NULL) extra_count++;

    int max_args = argc + extra_count + 8;
    char **jargs = (char **)calloc((size_t)max_args, sizeof(char *));
    int n = 0;
    jargs[n++] = argv[0];
    for (int i = 0; i < extra_count; i++) jargs[n++] = (char *)extra_opts[i];
    if (strlen(MACOS_MAIN_JAR) > 0) {
        jargs[n++] = "-jar";
        jargs[n++] = jar_arg;
    } else {
        jargs[n++] = "-cp";
        jargs[n++] = cp_arg;
        jargs[n++] = (char *)MACOS_MAIN_CLASS;
    }
    for (int i = 1; i < argc; i++) jargs[n++] = argv[i];

    int rc = launch(n, jargs, 0, NULL, 0, NULL, "1.0", "1.0",
                    MACOS_APP_NAME, MACOS_APP_NAME, 0, 1, 0, 0);
    free(jargs);
    return rc;
}
"""


def resolve_appstore_env_credentials(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """Read and mask standard `APPSTORE_*` signing/notarization environment secrets."""
    env = os.environ if environ is None else environ
    resolved = {
        "asc_issuer_id": env.get("APPSTORE_ISSUER_ID", "").strip(),
        "asc_key_id": env.get("APPSTORE_API_KEY_ID", "").strip(),
        "asc_private_key": env.get("APPSTORE_API_PRIVATE_KEY", "").strip(),
        "p12_base64": env.get("APPSTORE_CERTIFICATES_FILE_BASE64", "").strip(),
        "p12_password": env.get("APPSTORE_CERTIFICATES_PASSWORD", ""),
    }
    for secret_val in resolved.values():
        if secret_val:
            _mask_secret(secret_val)
    return resolved


DEFAULT_APPLE_TIMESTAMP_URL = "http://timestamp.apple.com/ts01"


@dataclass(frozen=True)
class SigningConfig:
    """Normalized signing and notarization configuration."""

    identity: str = "adhoc"
    p12_file: str = ""
    p12_base64: str = ""
    p12_password: str = ""
    cert_sha1: str = ""
    windows_cert_thumbprint: str = ""
    entitlements_path: str = ""
    notarize: bool = False
    notary_submission_id: str = ""
    timestamp_url: str = ""
    asc_key_id: str = ""
    asc_issuer_id: str = ""
    asc_private_key: str = ""

    @property
    def is_adhoc(self) -> bool:
        return (
            self.identity.strip().lower() == "adhoc"
            and not self.p12_file
            and not self.p12_base64
            and not self.windows_cert_thumbprint.strip()
        )


def _find_tool(candidates: Sequence[str], env_var: str = "") -> str:
    wsl = is_wsl_environment()
    if env_var:
        explicit = os.environ.get(env_var, "").strip()
        if explicit and Path(explicit).is_file():
            return explicit
    for cand in candidates:
        if "/" in cand or "\\" in cand:
            if wsl and (
                is_drvfs_or_9p_path(cand, mounts_text="")
                or cand.lower().endswith((".exe", ".bat", ".cmd", ".com"))
            ):
                continue
            if Path(cand).is_file():
                return cand
            continue
        found = which_linux_tool(cand, is_wsl=wsl)
        if found:
            return found
        if os.name == "nt" and not cand.lower().endswith(".exe"):
            found_exe = shutil.which(f"{cand}.exe")
            if found_exe:
                return found_exe
    raise FileNotFoundError(
        f"Required tool not found. Tried: {', '.join(candidates)}"
    )


def resolve_package_staging(
    output_dir: str | Path,
    dmg_out: str | Path = "",
    *,
    mounts_text: str | None = None,
    cache_dir: str | Path | None = None,
) -> tuple[Path, bool]:
    """Return (staging_root, uses_ephemeral_ext4_stage).

    When output_dir or dmg_out resides on a Windows DrvFS (/mnt/<drive>) or 9p
    mount, intermediate .app bundle assembly, rcodesign signing, and genisoimage
    HFS+ /Applications symlink staging MUST execute on a native Linux ext4
    directory before copying the finished .dmg to /mnt/*.
    """
    out_str = str(output_dir).strip()
    dmg_str = str(dmg_out).strip()
    on_drvfs = is_drvfs_or_9p_path(out_str, mounts_text=mounts_text) or (
        bool(dmg_str) and is_drvfs_or_9p_path(dmg_str, mounts_text=mounts_text)
    )
    if not on_drvfs:
        return Path(os.path.abspath(out_str)), False

    ext4_parent: Path
    if is_github_actions():
        base = os.environ.get("RUNNER_TEMP", "").strip() or tempfile.gettempdir()
        ext4_parent = Path(base)
    else:
        try:
            ext4_parent = resolve_local_cache_dir(
                cache_dir, strict_drvfs=False, mounts_text=mounts_text
            ) / "tmp"
        except ValueError:
            ext4_parent = Path(tempfile.gettempdir())
    ext4_parent.mkdir(parents=True, exist_ok=True)
    stage_root = Path(tempfile.mkdtemp(prefix="macos-cross-ext4-stage-", dir=str(ext4_parent)))
    log_info(
        f"DrvFS/9p target detected; staging intermediate .app/HFS+ work on native ext4: {stage_root}"
    )
    return stage_root, True


def finalize_dmg_destination(
    built_dmg: Path,
    *,
    final_output_dir: Path,
    dmg_out: str | Path = "",
    total_dmgs: int = 1,
    on_drvfs: bool = False,
) -> Path:
    """Place the finished UDIF .dmg at exact dmg_out (or final_output_dir when staged on ext4)."""
    dmg_out_str = str(dmg_out).strip()
    if dmg_out_str:
        dst = Path(os.path.abspath(dmg_out_str))
        if total_dmgs > 1:
            if dst.suffix.lower() == ".dmg":
                raise ValueError(
                    "dmg-out specifies a single .dmg file path, but multiple .dmg images were built. "
                    "Pass a single architecture, enable universal='true', or pass a directory for dmg-out."
                )
            dst = dst / built_dmg.name
        dst.parent.mkdir(parents=True, exist_ok=True)
        if built_dmg.resolve() != dst.resolve():
            shutil.copy2(built_dmg, dst)
        return dst

    if on_drvfs:
        final_output_dir.mkdir(parents=True, exist_ok=True)
        dst = final_output_dir / built_dmg.name
        if built_dmg.resolve() != dst.resolve():
            shutil.copy2(built_dmg, dst)
        return dst

    return built_dmg


def sanitize_filename(name: str) -> str:
    """Create a filesystem-friendly lowercase slug from an application name for DMG filenames."""
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", name.strip()).strip("-")
    return slug or "App"


def _write_secret_file(path: Path, data: bytes) -> Path:
    """Write secret bytes with 0o600 permissions and register path for post.mjs scrubbing."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    if os.name != "nt":
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    register_scrub_path(path)
    return path


def _parse_macos_version_tuple(raw: str) -> tuple[int, int]:
    """Parse a macOS version string like '13.0' or '14.2.1' into (major, minor)."""
    cleaned = raw.strip()
    match = re.match(r"^(\d+)(?:\.(\d+))?", cleaned)
    if not match:
        return (0, 0)
    return (int(match.group(1)), int(match.group(2) or 0))


def resolve_effective_min_macos_version(
    requested: str = DEFAULT_MIN_MACOS_VERSION,
    *,
    environ: Mapping[str, str] | None = None,
    workspace_dir: str | Path | None = None,
) -> tuple[str, bool]:
    """Resolve effective LSMinimumSystemVersion with Native Shell (NSH) 14.0 safeguard.

    Returns (effective_version, was_bumped). Automatically bumps versions < 14.0 to
    '14.0' when MACOS_CROSS_NSH_DETECTED == 'true', when nsh.json exists in
    $GITHUB_WORKSPACE or cwd, or when requested is left at default '13.0' while
    MACOSX_DEPLOYMENT_TARGET >= 14.0. Explicit higher versions (e.g. '15.0') are
    always preserved untouched.
    """
    env = os.environ if environ is None else environ
    req = requested.strip() or DEFAULT_MIN_MACOS_VERSION
    req_ver = _parse_macos_version_tuple(req)

    if req_ver >= (14, 0):
        return (req, False)

    nsh_detected = env.get("MACOS_CROSS_NSH_DETECTED", "").strip().lower() == "true"
    if not nsh_detected:
        candidates: list[Path] = []
        if workspace_dir is not None and str(workspace_dir).strip():
            candidates.append(Path(workspace_dir))
        else:
            gh_ws = env.get("GITHUB_WORKSPACE", "").strip()
            if gh_ws:
                candidates.append(Path(gh_ws))
            candidates.append(Path.cwd())
        for root in candidates:
            try:
                if (root / "nsh.json").is_file():
                    nsh_detected = True
                    break
            except OSError:
                continue

    if nsh_detected:
        log_info(
            f"Native Shell (nsh) detected; raising LSMinimumSystemVersion from {req} to {NSH_MIN_MACOS_VERSION}."
        )
        return (NSH_MIN_MACOS_VERSION, True)

    deploy_target = env.get("MACOSX_DEPLOYMENT_TARGET", "").strip()
    if req == DEFAULT_MIN_MACOS_VERSION and deploy_target:
        if _parse_macos_version_tuple(deploy_target) >= (14, 0):
            log_info(
                f"MACOSX_DEPLOYMENT_TARGET={deploy_target} >= 14.0 with default min-macos-version={req}; "
                f"raising LSMinimumSystemVersion to {NSH_MIN_MACOS_VERSION}."
            )
            return (NSH_MIN_MACOS_VERSION, True)

    return (req, False)


def _find_llvm_tool(
    stem: str,
    *,
    extra_fallbacks: Sequence[str] = (),
    preferred_versions: Sequence[str] = LLVM_PREFERRED_VERSIONS,
) -> str:
    """Probe LLVM binary descending 21 -> 20 -> 19 -> 18 -> unversioned, avoiding Windows .exe on WSL."""
    try:
        from src.common import find_llvm_tool as _common_find_llvm_tool
    except ImportError:
        _common_find_llvm_tool = None

    if _common_find_llvm_tool is not None:
        found = _common_find_llvm_tool(stem, preferred_versions=preferred_versions)
        if found:
            return found

    candidates: list[str] = [f"{stem}-{ver}" for ver in preferred_versions]
    for ver in preferred_versions:
        candidates.extend(
            [
                f"/usr/lib/llvm-{ver}/bin/{stem}",
                f"/usr/bin/{stem}-{ver}",
            ]
        )
    candidates.append(stem)
    candidates.extend(extra_fallbacks)
    return _find_tool(candidates)


def build_info_plist(
    *,
    app_name: str,
    bundle_id: str,
    version: str,
    short_version: str = "",
    min_macos_version: str = "13.0",
    executable_name: str = "",
    has_icon: bool = False,
    package_type: str = "APPL",
) -> bytes:
    """Build standard Apple XML Info.plist bytes for a macOS .app, plugin, or .framework bundle."""
    exe = executable_name or app_name
    short_ver = short_version.strip() or version.strip() or "1.0.0"
    payload: dict[str, object] = {
        "CFBundleDevelopmentRegion": "en",
        "CFBundleDisplayName": app_name,
        "CFBundleExecutable": exe,
        "CFBundleIdentifier": bundle_id,
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundleName": app_name,
        "CFBundlePackageType": package_type,
        "CFBundleShortVersionString": short_ver,
        "CFBundleSignature": "????",
        "CFBundleVersion": version.strip() or short_ver,
        "LSMinimumSystemVersion": min_macos_version.strip() or "13.0",
        "NSHighResolutionCapable": True,
    }
    if has_icon:
        payload["CFBundleIconFile"] = "AppIcon"
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True)


def _slice_has_segment_after_linkedit(data: bytes, offset: int, size: int) -> bool:
    """Return True if a thin 64-bit Mach-O slice has any LC_SEGMENT_64 after __LINKEDIT."""
    if size < 32 or offset + size > len(data):
        return False
    raw_le = struct.unpack_from("<I", data, offset)[0]
    raw_be = struct.unpack_from(">I", data, offset)[0]
    if raw_le == MH_MAGIC_64:
        endian = "<"
    elif raw_be == MH_MAGIC_64:
        endian = ">"
    else:
        return False

    _, _, _, _, ncmds, sizeofcmds, _, _ = struct.unpack_from(f"{endian}IIIIIIII", data, offset)
    pos = offset + 32
    cmds_end = min(pos + sizeofcmds, offset + size)
    segments: list[str] = []
    for _ in range(ncmds):
        if pos + 8 > cmds_end:
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", data, pos)
        if cmdsize < 8 or pos + cmdsize > cmds_end:
            break
        if cmd == LC_SEGMENT_64 and cmdsize >= 24:
            segname = data[pos + 8 : pos + 24].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
            segments.append(segname)
        pos += cmdsize
    return "__LINKEDIT" in segments and segments[-1] != "__LINKEDIT"


def has_segment_after_linkedit(binary_path: Path) -> bool:
    """Return True if any Mach-O slice has an LC_SEGMENT_64 after __LINKEDIT (e.g. Go __DWARF)."""
    try:
        data = binary_path.read_bytes()
    except OSError:
        return False
    if len(data) < 32:
        return False

    be_magic = struct.unpack_from(">I", data, 0)[0]
    le_magic = struct.unpack_from("<I", data, 0)[0]
    if be_magic in (FAT_MAGIC, FAT_MAGIC_64) or le_magic in (FAT_MAGIC, FAT_MAGIC_64):
        fat_endian = ">" if be_magic in (FAT_MAGIC, FAT_MAGIC_64) else "<"
        is_fat64 = (be_magic == FAT_MAGIC_64) or (le_magic == FAT_MAGIC_64)
        _, nfat_arch = struct.unpack_from(f"{fat_endian}II", data, 0)
        entry_size = 32 if is_fat64 else 20
        for idx in range(min(nfat_arch, 64)):
            entry_off = 8 + idx * entry_size
            if entry_off + entry_size > len(data):
                break
            if is_fat64:
                _, _, slice_off, slice_sz, _, _ = struct.unpack_from(
                    f"{fat_endian}IIQQII", data, entry_off
                )
            else:
                _, _, slice_off, slice_sz, _ = struct.unpack_from(
                    f"{fat_endian}IIIII", data, entry_off
                )
            if _slice_has_segment_after_linkedit(data, slice_off, slice_sz):
                return True
        return False
    return _slice_has_segment_after_linkedit(data, 0, len(data))


_LC_CODE_SIGNATURE = 0x1D
_LC_FUNCTION_STARTS = 0x26
_LC_DATA_IN_CODE = 0x29
_RECLAIMABLE_EMPTY_LINKEDIT_CMDS = frozenset({_LC_FUNCTION_STARTS, _LC_DATA_IN_CODE})


def _reclaim_slice_codesig_headerpad(buf: bytearray, offset: int, size: int) -> bool:
    """Reclaim >=16 bytes of Mach-O header padding for LC_CODE_SIGNATURE when free pad < 16.

    Zig's x86_64-macos Mach-O linker omits LC_CODE_SIGNATURE, packs __TEXT,__text with <16 bytes
    of headerpad (typically 8 bytes), and emits an empty 16-byte LC_FUNCTION_STARTS (datasize=0).
    Dropping that empty zero-byte metadata command frees 16 bytes for LC_CODE_SIGNATURE without
    shifting any segment, section, symbol, relocation, or fat slice offset.
    """
    if size < 32 or offset + size > len(buf):
        return False
    raw_le = struct.unpack_from("<I", buf, offset)[0]
    raw_be = struct.unpack_from(">I", buf, offset)[0]
    if raw_le == MH_MAGIC_64:
        endian = "<"
    elif raw_be == MH_MAGIC_64:
        endian = ">"
    else:
        return False

    _, _, _, _, ncmds, sizeofcmds, _, _ = struct.unpack_from(f"{endian}IIIIIIII", buf, offset)
    cmds_start = offset + 32
    cmds_end = cmds_start + sizeofcmds
    if cmds_end > offset + size:
        return False

    pos = cmds_start
    min_sec_off = size
    cmd_spans: list[tuple[int, int, int, bool]] = []
    for _ in range(ncmds):
        if pos + 8 > cmds_end:
            return False
        cmd, cmdsize = struct.unpack_from(f"{endian}II", buf, pos)
        if cmdsize < 8 or pos + cmdsize > cmds_end:
            return False
        if cmd == _LC_CODE_SIGNATURE:
            return False
        if cmd == LC_SEGMENT_64 and cmdsize >= 72:
            seg_fileoff, seg_filesize = struct.unpack_from(f"{endian}QQ", buf, pos + 40)
            if seg_fileoff > 0 and seg_filesize > 0:
                min_sec_off = min(min_sec_off, seg_fileoff)
            nsects = struct.unpack_from(f"{endian}I", buf, pos + 64)[0]
            spos = pos + 72
            for _s in range(nsects):
                if spos + 80 > pos + cmdsize:
                    break
                sec_size = struct.unpack_from(f"{endian}Q", buf, spos + 40)[0]
                sec_off = struct.unpack_from(f"{endian}I", buf, spos + 48)[0]
                if sec_size > 0 and sec_off > 0:
                    min_sec_off = min(min_sec_off, sec_off)
                spos += 80
        reclaimable = False
        if cmd in _RECLAIMABLE_EMPTY_LINKEDIT_CMDS and cmdsize == 16:
            _dataoff, datasize = struct.unpack_from(f"{endian}II", buf, pos + 8)
            if datasize == 0:
                reclaimable = True
        cmd_spans.append((pos, cmdsize, cmd, reclaimable))
        pos += cmdsize

    free_pad = min_sec_off - (32 + sizeofcmds)
    if free_pad >= 16:
        return False

    needed = 16 - free_pad
    reclaimed = 0
    kept_chunks: list[bytes] = []
    dropped_count = 0
    for cpos, csz, _cmd, is_reclaimable in cmd_spans:
        if is_reclaimable and reclaimed < needed:
            reclaimed += csz
            dropped_count += 1
            continue
        kept_chunks.append(bytes(buf[cpos : cpos + csz]))

    if reclaimed < needed or dropped_count == 0:
        return False

    new_cmds_bytes = b"".join(kept_chunks)
    new_ncmds = ncmds - dropped_count
    new_sizeofcmds = len(new_cmds_bytes)
    buf[cmds_start : cmds_start + new_sizeofcmds] = new_cmds_bytes
    buf[cmds_start + new_sizeofcmds : cmds_end] = b"\x00" * (sizeofcmds - new_sizeofcmds)
    struct.pack_into(f"{endian}II", buf, offset + 16, new_ncmds, new_sizeofcmds)
    return True


def ensure_macho64_codesig_headerpad(binary_path: Path) -> bool:
    """Ensure thin or Universal 64-bit Mach-O slices have >=16 bytes headerpad for LC_CODE_SIGNATURE."""
    try:
        raw = binary_path.read_bytes()
    except OSError:
        return False
    if len(raw) < 32:
        return False

    buf = bytearray(raw)
    modified = False
    be_magic = struct.unpack_from(">I", buf, 0)[0]
    le_magic = struct.unpack_from("<I", buf, 0)[0]
    if be_magic in (FAT_MAGIC, FAT_MAGIC_64) or le_magic in (FAT_MAGIC, FAT_MAGIC_64):
        fat_endian = ">" if be_magic in (FAT_MAGIC, FAT_MAGIC_64) else "<"
        is_fat64 = (be_magic == FAT_MAGIC_64) or (le_magic == FAT_MAGIC_64)
        _, nfat_arch = struct.unpack_from(f"{fat_endian}II", buf, 0)
        entry_size = 32 if is_fat64 else 20
        for idx in range(min(nfat_arch, 64)):
            entry_off = 8 + idx * entry_size
            if entry_off + entry_size > len(buf):
                break
            if is_fat64:
                _, _, slice_off, slice_sz, _, _ = struct.unpack_from(
                    f"{fat_endian}IIQQII", buf, entry_off
                )
            else:
                _, _, slice_off, slice_sz, _ = struct.unpack_from(
                    f"{fat_endian}IIIII", buf, entry_off
                )
            if _reclaim_slice_codesig_headerpad(buf, slice_off, slice_sz):
                modified = True
    else:
        modified = _reclaim_slice_codesig_headerpad(buf, 0, len(buf))

    if modified:
        binary_path.write_bytes(bytes(buf))
    return modified


def ensure_bundle_macho_codesig_headerpad(app_bundle: Path) -> list[Path]:
    """Reclaim LC_CODE_SIGNATURE header padding on all Mach-O binaries inside a bundle."""
    reclaimed: list[Path] = []
    for fpath in sorted(app_bundle.rglob("*")):
        if fpath.is_symlink() or not fpath.is_file():
            continue
        if fpath.name.lower().endswith(".a") or not is_macho_file(fpath):
            continue
        if ensure_macho64_codesig_headerpad(fpath):
            reclaimed.append(fpath)
    return reclaimed


def _ensure_bundle_icon_plist_key(app_bundle: Path, icon_name: str = "AppIcon") -> bool:
    """Ensure Contents/Info.plist declares CFBundleIconFile when AppIcon.icns was injected."""
    plist_path = app_bundle / "Contents" / "Info.plist"
    if not plist_path.is_file() or plist_path.is_symlink():
        return False
    try:
        data = plistlib.loads(plist_path.read_bytes())
    except Exception:
        return False
    if not isinstance(data, dict):
        return False
    if str(data.get("CFBundleIconFile") or "").strip():
        return False
    data["CFBundleIconFile"] = icon_name
    plist_path.write_bytes(plistlib.dumps(data, fmt=plistlib.FMT_XML, sort_keys=True))
    return True


def extract_dsym_archive(
    binary_path: Path,
    output_zip: Path,
    *,
    work_dir: Path,
) -> Path:
    """Extract DWARF debug symbols via dsymutil (descending 21 -> 18) into a .dSYM.zip archive."""
    dsymutil_bin = _find_llvm_tool("dsymutil")
    output_zip.parent.mkdir(parents=True, exist_ok=True)
    dsym_stage = Path(tempfile.mkdtemp(prefix="dsym-stage-", dir=str(work_dir)))
    dsym_name = output_zip.name[:-4] if output_zip.name.endswith(".zip") else f"{binary_path.name}.dSYM"
    if not dsym_name.endswith(".dSYM"):
        dsym_name = f"{dsym_name}.dSYM"
    dsym_dir = dsym_stage / dsym_name
    try:
        log_info(f"Extracting dSYM symbols via {Path(dsymutil_bin).name}: {binary_path.name} -> {output_zip.name}")
        run_cmd([dsymutil_bin, str(binary_path), "-o", str(dsym_dir)])
        has_dsym_files = (
            dsym_dir.is_file()
            or (dsym_dir.is_dir() and any(p.is_file() for p in dsym_dir.rglob("*")))
        )
        if not has_dsym_files:
            log_warn(
                f"No DWARF debug symbols found in {binary_path.name} "
                "(build with -g / debugoptimized for full symbolication); "
                f"writing minimal {dsym_name}/Contents/Info.plist."
            )
            contents_dir = dsym_dir / "Contents"
            contents_dir.mkdir(parents=True, exist_ok=True)
            dsym_plist = {
                "CFBundleDevelopmentRegion": "English",
                "CFBundleIdentifier": f"com.apple.xcode.dsym.{binary_path.name}",
                "CFBundleInfoDictionaryVersion": "6.0",
                "CFBundlePackageType": "dSYM",
                "CFBundleSignature": "????",
                "CFBundleShortVersionString": "1.0",
                "CFBundleVersion": "1",
            }
            (contents_dir / "Info.plist").write_bytes(plistlib.dumps(dsym_plist, fmt=plistlib.FMT_XML))

        with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            if dsym_dir.is_dir():
                for item in sorted(dsym_dir.rglob("*")):
                    if item.is_file():
                        rel = item.relative_to(dsym_stage).as_posix()
                        zf.write(item, arcname=rel)
            elif dsym_dir.is_file():
                zf.write(dsym_dir, arcname=dsym_dir.name)
    finally:
        shutil.rmtree(dsym_stage, ignore_errors=True)
    return output_zip


def strip_macho_binary(binary_path: Path) -> None:
    """Strip symbols from a Mach-O binary via llvm-strip (descending 21 -> 18, removing trailing __DWARF if present)."""
    strip_bin = _find_llvm_tool("llvm-strip", extra_fallbacks=("strip",))
    if has_segment_after_linkedit(binary_path):
        log_info(
            f"Stripping debug and local symbols (-S -x) to keep __LINKEDIT final: {binary_path.name}"
        )
        run_cmd([strip_bin, "-S", "-x", str(binary_path)])
    else:
        log_info(f"Stripping local symbols: {binary_path.name}")
        run_cmd([strip_bin, "-x", str(binary_path)])


def strip_app_bundle_machos(app_bundle: Path) -> int:
    """Find every Mach-O binary inside an .app/plugin/framework bundle and strip local symbols."""
    count = 0
    for root, _dirs, files in os.walk(app_bundle, followlinks=False):
        root_path = Path(root)
        for fname in sorted(files):
            candidate = root_path / fname
            if is_macho_file(candidate):
                strip_macho_binary(candidate)
                count += 1
    return count


def lipo_universal_binary(arm64_bin: Path, x64_bin: Path, output_bin: Path) -> Path:
    """Combine thin arm64 and x86_64 Mach-O binaries into a fat Universal binary via llvm-lipo (descending 21 -> 18)."""
    output_bin.parent.mkdir(parents=True, exist_ok=True)
    try:
        from src.rust_core import run_rust_lipo_create

        rep = run_rust_lipo_create([arm64_bin, x64_bin], output_bin)
        if rep is not None and output_bin.is_file():
            ensure_executable([output_bin])
            return output_bin
    except Exception:
        pass
    lipo_bin = _find_llvm_tool("llvm-lipo", extra_fallbacks=("lipo",))
    log_info(f"Creating Universal Mach-O binary via {Path(lipo_bin).name}: {output_bin.name}")
    run_cmd([lipo_bin, "-create", str(arm64_bin), str(x64_bin), "-output", str(output_bin)])
    ensure_executable([output_bin])
    return output_bin


def normalize_bundle_executables(bundle_root: Path) -> int:
    """Normalize missing 0o755 executable bits under every Contents/MacOS/ directory.

    Prevents Apple Silicon AMFI 'App is damaged' errors on pre-exported Unity,
    Godot 4, LOVE, .NET Avalonia, Electron, and audio plugin bundles.
    """
    normalized = 0
    for dirpath, _dirnames, filenames in os.walk(bundle_root, followlinks=False):
        p = Path(dirpath)
        if p.name == "MacOS" and p.parent.name == "Contents":
            for fname in sorted(filenames):
                exe = p / fname
                if exe.is_symlink() or not exe.is_file():
                    continue
                if os.name != "nt":
                    st_mode = exe.stat().st_mode
                    if (st_mode & 0o111) != 0o111:
                        exe.chmod(st_mode | 0o755)
                        normalized += 1
                else:
                    normalized += 1
    return normalized


def _copy_tree_contents(src_dir: Path, dst_dir: Path) -> None:
    """Copy directory contents into dst_dir preserving symlinks."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    for entry in sorted(src_dir.iterdir()):
        target = dst_dir / entry.name
        if entry.is_symlink():
            if target.exists() or target.is_symlink():
                if target.is_dir() and not target.is_symlink():
                    shutil.rmtree(target)
                else:
                    target.unlink()
            os.symlink(os.readlink(entry), target)
        elif entry.is_dir():
            shutil.copytree(entry, target, symlinks=True, dirs_exist_ok=True)
        else:
            shutil.copy2(entry, target)


def prune_flattened_framework_duplicate_apps(bundle_root: Path) -> list[Path]:
    """Remove shallow duplicate Resources/*.app inside NTFS-flattened versioned .framework bundles."""
    pruned: list[Path] = []
    if not bundle_root.is_dir():
        return pruned
    for fw in sorted(bundle_root.rglob('*.framework')):
        if fw.is_symlink() or not fw.is_dir():
            continue
        shallow_res = fw / 'Resources'
        if shallow_res.is_symlink() or not shallow_res.is_dir():
            continue
        ver_res_dirs = [d for d in sorted(fw.glob('Versions/*/Resources')) if d.is_dir()]
        if not ver_res_dirs:
            continue
        for cand_app in sorted(shallow_res.glob('*.app')):
            if cand_app.is_symlink() or not cand_app.is_dir():
                continue
            if any((vr / cand_app.name).is_dir() for vr in ver_res_dirs):
                shutil.rmtree(cand_app, ignore_errors=True)
                pruned.append(cand_app)
    return pruned


def _apply_optional_bundle_assets(
    app_bundle: Path,
    *,
    icon_path: str = "",
    resources_dir: str = "",
    frameworks_dir: str = "",
) -> bool:
    """Embed icon, resources-dir, and frameworks-dir into an .app bundle; return True if icon added."""
    contents = app_bundle / "Contents"
    res_dst = contents / "Resources"
    fw_dst = contents / "Frameworks"
    res_dst.mkdir(parents=True, exist_ok=True)

    has_icon = False
    if icon_path.strip():
        generate_icns(Path(icon_path), res_dst / "AppIcon.icns")
        has_icon = True

    if resources_dir.strip():
        src_res = Path(resources_dir)
        if not src_res.is_dir():
            raise FileNotFoundError(f"resources-dir not found: {src_res}")
        _copy_tree_contents(src_res, res_dst)

    if frameworks_dir.strip():
        src_fw = Path(frameworks_dir)
        if not src_fw.is_dir():
            raise FileNotFoundError(f"frameworks-dir not found: {src_fw}")
        if src_fw.suffix.lower() == ".framework":
            fw_dst.mkdir(parents=True, exist_ok=True)
            _copy_tree_contents(src_fw, fw_dst / src_fw.name)
        else:
            _copy_tree_contents(src_fw, fw_dst)
        if fw_dst.is_dir():
            for emb_fw in list(fw_dst.glob("*.framework")):
                for hdr_rel in ("Headers", "PrivateHeaders", "Modules"):
                    for hp in [emb_fw / hdr_rel, *emb_fw.glob(f"Versions/*/{hdr_rel}")]:
                        if hp.is_symlink() or hp.is_file():
                            hp.unlink()
                        elif hp.is_dir():
                            shutil.rmtree(hp)
            for dup_app in prune_flattened_framework_duplicate_apps(fw_dst):
                log_info(f'Pruned flattened framework shallow duplicate: {dup_app.relative_to(app_bundle)}')

    return has_icon


def assemble_framework_bundle(
    *,
    binary_path: Path,
    framework_bundle: Path,
    framework_name: str,
    bundle_id: str,
    version: str,
    short_version: str = "",
    min_macos_version: str = "13.0",
    info_plist_path: str = "",
    resources_dir: str = "",
) -> Path:
    """Assemble a canonical versioned macOS .framework bundle around a Mach-O MH_DYLIB."""
    if framework_bundle.exists():
        shutil.rmtree(framework_bundle)

    ver_a = framework_bundle / "Versions" / "A"
    res_dir = ver_a / "Resources"
    res_dir.mkdir(parents=True, exist_ok=True)

    dst_bin = ver_a / framework_name
    shutil.copy2(binary_path, dst_bin)
    ensure_executable([dst_bin])

    if resources_dir.strip():
        src_res = Path(resources_dir)
        if not src_res.is_dir():
            raise FileNotFoundError(f"resources-dir not found: {src_res}")
        _copy_tree_contents(src_res, res_dir)

    if info_plist_path.strip():
        src_plist = Path(info_plist_path)
        if not src_plist.is_file():
            raise FileNotFoundError(f"info-plist-path not found: {src_plist}")
        shutil.copy2(src_plist, res_dir / "Info.plist")
    else:
        plist_bytes = build_info_plist(
            app_name=framework_name,
            bundle_id=bundle_id,
            version=version,
            short_version=short_version,
            min_macos_version=min_macos_version,
            executable_name=framework_name,
            has_icon=False,
            package_type="FMWK",
        )
        (res_dir / "Info.plist").write_bytes(plist_bytes)

    if os.name != "nt":
        os.symlink("A", framework_bundle / "Versions" / "Current")
        os.symlink(f"Versions/Current/{framework_name}", framework_bundle / framework_name)
        os.symlink("Versions/Current/Resources", framework_bundle / "Resources")
    else:
        shutil.copy2(dst_bin, framework_bundle / framework_name)
        shutil.copytree(res_dir, framework_bundle / "Resources", dirs_exist_ok=True)

    return framework_bundle


def assemble_native_app_bundle(
    *,
    binary_path: Path,
    app_bundle: Path,
    app_name: str,
    bundle_id: str,
    version: str,
    short_version: str = "",
    min_macos_version: str = "13.0",
    icon_path: str = "",
    info_plist_path: str = "",
    resources_dir: str = "",
    frameworks_dir: str = "",
    package_type: str = "APPL",
) -> Path:
    """Assemble a complete macOS .app or plugin (.vst3/.clap/.component/.bundle) around a Mach-O binary."""
    if app_bundle.exists():
        shutil.rmtree(app_bundle)

    contents = app_bundle / "Contents"
    macos_dir = contents / "MacOS"
    macos_dir.mkdir(parents=True, exist_ok=True)

    dst_binary = macos_dir / app_name
    shutil.copy2(binary_path, dst_binary)
    ensure_executable([dst_binary])

    has_icon = _apply_optional_bundle_assets(
        app_bundle,
        icon_path=icon_path,
        resources_dir=resources_dir,
        frameworks_dir=frameworks_dir,
    )

    (contents / "PkgInfo").write_bytes(f"{package_type[:4]:<4}????".encode("ascii"))

    if info_plist_path.strip():
        src_plist = Path(info_plist_path)
        if not src_plist.is_file():
            raise FileNotFoundError(f"info-plist-path not found: {src_plist}")
        shutil.copy2(src_plist, contents / "Info.plist")
        if has_icon:
            _ensure_bundle_icon_plist_key(app_bundle)
    else:
        plist_bytes = build_info_plist(
            app_name=app_name,
            bundle_id=bundle_id,
            version=version,
            short_version=short_version,
            min_macos_version=min_macos_version,
            executable_name=app_name,
            has_icon=has_icon,
            package_type=package_type,
        )
        (contents / "Info.plist").write_bytes(plist_bytes)

    return app_bundle


def _is_valid_nested_bundle(bundle_dir: Path) -> bool:
    """Return True if a nested bundle has an Info.plist structure recognized by rcodesign."""
    suffix = bundle_dir.suffix.lower()
    if suffix == ".framework":
        candidates = (
            bundle_dir / "Resources" / "Info.plist",
            bundle_dir / "Versions" / "Current" / "Resources" / "Info.plist",
            bundle_dir / "Versions" / "A" / "Resources" / "Info.plist",
            bundle_dir / "Info.plist",
        )
        return any(c.is_file() for c in candidates)
    return (bundle_dir / "Contents" / "Info.plist").is_file() or (bundle_dir / "Info.plist").is_file()


def _enclosing_bundle_for_file(file_path: Path, root_app: Path) -> Path:
    """Return the innermost enclosing bundle directory (.app/.framework/.xpc/...) for file_path."""
    current = file_path.parent
    while current != root_app and root_app in current.parents:
        if current.suffix.lower() in BUNDLE_EXTENSIONS:
            return current
        current = current.parent
    return root_app


def _read_bundle_executable_name(bundle_dir: Path) -> str | None:
    """Read CFBundleExecutable from bundle_dir/Contents/Info.plist when present and valid."""
    plist_path = bundle_dir / "Contents" / "Info.plist"
    if not plist_path.is_file():
        return None
    try:
        data = plistlib.loads(plist_path.read_bytes())
        if isinstance(data, dict):
            exe = data.get("CFBundleExecutable")
            if isinstance(exe, str) and exe.strip():
                return exe.strip()
    except Exception:
        return None
    return None


def _is_bundle_main_executable(macho_path: Path, enclosing_bundle: Path) -> bool:
    """Return True if macho_path is the main executable inside enclosing_bundle/Contents/MacOS/."""
    if enclosing_bundle.suffix.lower() in CONTENTS_MACOS_BUNDLE_EXTS:
        try:
            rel = macho_path.relative_to(enclosing_bundle)
            if len(rel.parts) == 3 and rel.parts[0] == "Contents" and rel.parts[1] == "MacOS":
                main_exe = _read_bundle_executable_name(enclosing_bundle)
                if main_exe is not None:
                    return macho_path.name == main_exe
                return True
        except ValueError:
            return False
    return False


ELECTRON_V8_JIT_ENTITLEMENTS: dict[str, object] = {
    "com.apple.security.cs.allow-jit": True,
    "com.apple.security.cs.allow-unsigned-executable-memory": True,
    "com.apple.security.cs.disable-library-validation": True,
}

_ELECTRON_HELPER_EXE_NAMES: frozenset[str] = frozenset(
    {
        "chrome_crashpad_handler",
        "ShipIt",
    }
)


def is_electron_app_bundle(app_bundle: Path) -> bool:
    """Return True when `app_bundle` has an Electron macOS bundle layout."""
    fw_dir = app_bundle / "Contents" / "Frameworks"
    if not fw_dir.is_dir():
        return False
    if (fw_dir / "Electron Framework.framework").is_dir():
        return True
    for child in fw_dir.iterdir():
        name_low = child.name.lower()
        if child.is_dir() and "electron" in name_low and name_low.endswith(".framework"):
            return True
    helper_apps = discover_electron_helpers(app_bundle)
    if len(helper_apps) >= 2 and any("renderer" in h.name.lower() or "gpu" in h.name.lower() for h in helper_apps):
        return True
    return False


def discover_electron_helpers(app_bundle: Path) -> list[Path]:
    """Return nested Electron Helper `.app` bundles (Helper, GPU, Renderer, Plugin) under Contents/Frameworks."""
    fw_dir = app_bundle / "Contents" / "Frameworks"
    if not fw_dir.is_dir():
        return []
    helpers: list[Path] = []
    for child in sorted(fw_dir.iterdir(), key=lambda p: p.name):
        if child.is_symlink() or not child.is_dir():
            continue
        if child.suffix.lower() == ".app" and "helper" in child.name.lower():
            helpers.append(child)
    return helpers


def collect_sign_targets(app_bundle: Path) -> list[Path]:
    """Return all signing targets inside app_bundle in strict bottom-up (deepest-first) order.

    Order invariant:
      1. Nested Mach-O binaries (`.dylib`, `.so`, framework binaries, Electron `Libraries/*.dylib`
         & `Helpers/chrome_crashpad_handler`, helper binaries that are not a bundle's own
         Contents/MacOS main executable) sorted deepest-first.
      2. Nested bundles (`.framework`, `.plugin`, `.kext`, `.xpc`, `.appex`, `.app` including
         all 4 Electron Helper apps) sorted deepest-first (at equal depth: `.framework` before `.app`).
      3. Top-level `app_bundle` ALWAYS last, sealing all already-signed nested artifacts.
      4. Flattened Windows NTFS shallow duplicates of Versioned `.framework` entries (which are
         suppressed and replaced by virtual symlinks during DMG/ZIP packing) are skipped so only
         canonical `Versions/<ver>/...` Mach-O payloads are signed.
    """
    root = app_bundle.resolve()
    if not root.is_dir():
        raise FileNotFoundError(f".app bundle not found: {root}")

    for pruned_obj in prune_unsignable_bundle_build_objects(root):
        log_info(f"Pruned unsignable build-time object before code signing: {pruned_obj.relative_to(root)}")
    for dup_app in prune_flattened_framework_duplicate_apps(root):
        log_info(f"Pruned flattened framework shallow duplicate before signing: {dup_app.relative_to(root)}")

    _fw_vlinks, suppressed_rel_set = plan_versioned_framework_virtual_symlinks(root)

    def _is_suppressed_path(p: Path) -> bool:
        if not suppressed_rel_set:
            return False
        try:
            rel = p.relative_to(root).as_posix()
        except ValueError:
            return False
        if rel in suppressed_rel_set:
            return True
        parts = rel.split("/")
        for idx in range(1, len(parts)):
            if "/".join(parts[:idx]) in suppressed_rel_set:
                return True
        return False

    nested_bundles: list[Path] = []
    standalone_machos: list[Path] = []

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current_dir = Path(dirpath)
        dirnames[:] = [
            d
            for d in sorted(dirnames)
            if not d.lower().endswith(".dsym") and not _is_suppressed_path(current_dir / d)
        ]
        for dname in dirnames:
            dpath = current_dir / dname
            if dpath.is_symlink():
                continue
            if dpath.suffix.lower() in BUNDLE_EXTENSIONS:
                nested_bundles.append(dpath)

        for fname in sorted(filenames):
            fpath = current_dir / fname
            if _is_suppressed_path(fpath):
                continue
            if fname.lower().endswith(".a") or not is_macho_file(fpath):
                continue
            enclosing = _enclosing_bundle_for_file(fpath, root)
            # Bundle main executables under Contents/MacOS/ are signed when their enclosing bundle is signed.
            if (enclosing == root or _is_valid_nested_bundle(enclosing)) and _is_bundle_main_executable(fpath, enclosing):
                continue
            standalone_machos.append(fpath)

    # Sort deepest first, deterministic lexicographical tie-breaker.
    standalone_machos.sort(
        key=lambda p: (-len(p.relative_to(root).parts), p.relative_to(root).as_posix())
    )
    nested_bundles.sort(
        key=lambda p: (
            -len(p.relative_to(root).parts),
            BUNDLE_EXTENSIONS.get(p.suffix.lower(), 99),
            p.relative_to(root).as_posix(),
        )
    )

    ordered: list[Path] = []
    seen: set[Path] = set()

    # Interleave standalone Mach-O binaries and nested bundles strictly from deepest to shallowest
    # so a binary inside a deeply nested Helper.app is always signed before Helper.app itself.
    combined: list[tuple[int, int, str, Path]] = []
    for m in standalone_machos:
        rel = m.relative_to(root)
        # Priority 0 for raw binaries before bundle wrappers at the same depth.
        combined.append((-len(rel.parts), 0, rel.as_posix(), m))
    for b in nested_bundles:
        if not _is_valid_nested_bundle(b):
            # Minimal frameworks without Info.plist still had their Mach-O binaries collected above.
            continue
        rel = b.relative_to(root)
        combined.append((-len(rel.parts), BUNDLE_EXTENSIONS.get(b.suffix.lower(), 50), rel.as_posix(), b))

    combined.sort(key=lambda item: (item[0], item[1], item[2]))
    for _, _, _, path in combined:
        if path not in seen:
            ordered.append(path)
            seen.add(path)

    ordered.append(root)
    return ordered


def _mask_secret(secret: str | None) -> None:
    fn = getattr(_common, "mask_secret", None)
    if callable(fn):
        fn(secret)
        return
    if not secret:
        return
    if os.environ.get("GITHUB_ACTIONS", "").strip().lower() == "true":
        for line in str(secret).splitlines():
            if line:
                print(f"::add-mask::{line}", flush=True)


def _resolve_bundle_main_binary(bundle_path: Path) -> Path | None:
    """Resolve the primary Mach-O executable inside a macOS bundle for entitlements checks."""
    exe_name = _read_bundle_executable_name(bundle_path)
    if exe_name:
        cand = bundle_path / "Contents" / "MacOS" / exe_name
        if cand.is_file() and is_macho_file(cand):
            return cand
    macos_dir = bundle_path / "Contents" / "MacOS"
    if macos_dir.is_dir():
        for item in sorted(macos_dir.iterdir()):
            if item.is_file() and not item.is_symlink() and is_macho_file(item):
                return item
    return None


def _normalize_cert_sha1(raw: str) -> str:
    cleaned = re.sub(r"[\s:]+", "", str(raw or "")).lower()
    if not cleaned:
        return ""
    if not re.fullmatch(r"[0-9a-f]{40}", cleaned):
        raise ValueError(
            f"Invalid cert-sha1 thumbprint {raw!r}; expected 40 hexadecimal characters."
        )
    return cleaned


def _parse_pem_cert_blocks(pem_text: str) -> list[bytes]:
    blocks: list[bytes] = []
    for match in re.finditer(
        r"-----BEGIN CERTIFICATE-----\s*(.*?)\s*-----END CERTIFICATE-----",
        pem_text,
        re.DOTALL,
    ):
        b64 = re.sub(r"\s+", "", match.group(1))
        try:
            blocks.append(base64.b64decode(b64))
        except Exception:
            continue
    return blocks


def inspect_p12_identities(
    p12_path: str | Path,
    *,
    p12_password: str = "",
    work_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Inspect certificates/identities inside a PKCS#12 `.p12` bundle (Rust core + OpenSSL fallback)."""
    src = Path(p12_path).resolve()
    if not src.is_file():
        raise FileNotFoundError(f"p12 file not found: {src}")

    try:
        from src.rust_core import run_rust_certs_inspect

        rust_res = run_rust_certs_inspect(p12_path=src, password=p12_password)
        if isinstance(rust_res, dict) and rust_res.get("ok") is True and isinstance(rust_res.get("identities"), list):
            return list(rust_res["identities"])
    except Exception:
        pass

    openssl_bin = which_linux_tool("openssl") or (shutil.which("openssl.exe") if os.name == "nt" else None)
    if not openssl_bin:
        return []

    if work_dir is not None:
        work_dir.mkdir(parents=True, exist_ok=True)
    tmp_ctx = tempfile.TemporaryDirectory(
        prefix="apple-cross-p12-insp-",
        dir=str(work_dir) if work_dir is not None else None,
    )
    try:
        tmp_dir = Path(tmp_ctx.name)
        pw_file = _write_secret_file(tmp_dir / "pw.txt", p12_password.encode("utf-8"))
        # Prefer client signing identities (`-clcerts`, matching Rust `certs-inspect`),
        # trying default provider first, then `-legacy` for older RC2/3DES macOS .p12 exports.
        pem_out = ""
        for extra in (["-clcerts"], ["-clcerts", "-legacy"], [], ["-legacy"]):
            res = subprocess.run(
                [
                    openssl_bin,
                    "pkcs12",
                    "-in",
                    str(src),
                    "-nokeys",
                    "-passin",
                    f"file:{pw_file}",
                    *extra,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode == 0 and "BEGIN CERTIFICATE" in res.stdout:
                pem_out = res.stdout
                break

        has_key = False
        for extra in ([], ["-legacy"]):
            kres = subprocess.run(
                [
                    openssl_bin,
                    "pkcs12",
                    "-in",
                    str(src),
                    "-nocerts",
                    "-nodes",
                    "-passin",
                    f"file:{pw_file}",
                    *extra,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if kres.returncode == 0 and "PRIVATE KEY" in kres.stdout:
                has_key = True
                break

        identities: list[dict[str, Any]] = []
        for idx, der in enumerate(_parse_pem_cert_blocks(pem_out)):
            sha1_hex = hashlib.sha1(der).hexdigest().lower()
            cert_file = tmp_dir / f"cert_{idx}.der"
            cert_file.write_bytes(der)
            xres = subprocess.run(
                [
                    openssl_bin,
                    "x509",
                    "-inform",
                    "DER",
                    "-in",
                    str(cert_file),
                    "-noout",
                    "-subject",
                    "-enddate",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            subject = ""
            not_after = ""
            cn = ""
            team_id = ""
            if xres.returncode == 0:
                for line in xres.stdout.splitlines():
                    if line.startswith("subject="):
                        subject = line.split("=", 1)[1].strip()
                    elif line.startswith("notAfter="):
                        not_after = line.split("=", 1)[1].strip()
                m_cn = re.search(r"CN\s*=\s*([^,/]+)", subject)
                if m_cn:
                    cn = m_cn.group(1).strip()
                m_ou = re.search(r"OU\s*=\s*([A-Z0-9]{10})\b", subject)
                if m_ou:
                    team_id = m_ou.group(1)
            identities.append(
                {
                    "sha1": sha1_hex,
                    "subject": subject,
                    "cn": cn,
                    "team_id": team_id,
                    "not_after": not_after,
                    "has_private_key": has_key,
                }
            )
        return identities
    finally:
        tmp_ctx.cleanup()


def select_p12_identity(
    p12_path: str | Path,
    *,
    cert_sha1: str = "",
    p12_password: str = "",
    work_dir: Path | None = None,
) -> tuple[Path, dict[str, Any] | None]:
    """Validate and select a specific 40-char SHA-1 certificate identity from a `.p12` bundle."""
    src = Path(p12_path).resolve()
    wanted = _normalize_cert_sha1(cert_sha1)
    if not wanted:
        return src, None

    identities = inspect_p12_identities(src, p12_password=p12_password, work_dir=work_dir)
    if not identities:
        raise ValueError(
            f"Unable to inspect identities in {src} while selecting cert-sha1={wanted}"
        )

    matched = next((ident for ident in identities if str(ident.get("sha1", "")).lower() == wanted), None)
    if matched is None:
        avail = ", ".join(str(i.get("sha1", "")) for i in identities)
        raise ValueError(
            f"cert-sha1 {wanted} not found in {src.name}; available SHA-1 thumbprints: [{avail}]"
        )

    if len(identities) == 1:
        return src, matched

    # Multi-identity .p12: isolate the matched cert + matching key into a dedicated 0o600 .p12.
    openssl_bin = which_linux_tool("openssl") or (shutil.which("openssl.exe") if os.name == "nt" else None)
    if not openssl_bin or work_dir is None:
        return src, matched

    work_dir.mkdir(parents=True, exist_ok=True)
    pw_file = _write_secret_file(work_dir / "select-p12.pass", p12_password.encode("utf-8"))
    all_pem = ""
    for extra in ([], ["-legacy"]):
        res = subprocess.run(
            [openssl_bin, "pkcs12", "-in", str(src), "-nodes", "-passin", f"file:{pw_file}", *extra],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0 and "BEGIN CERTIFICATE" in res.stdout:
            all_pem = res.stdout
            break
    if not all_pem:
        return src, matched

    selected_cert_pem = ""
    for m in re.finditer(
        r"-----BEGIN CERTIFICATE-----\s*.*?\s*-----END CERTIFICATE-----",
        all_pem,
        re.DOTALL,
    ):
        block = m.group(0)
        b64 = re.sub(r"-----[^-]+-----|\s+", "", block)
        try:
            der = base64.b64decode(b64)
        except Exception:
            continue
        if hashlib.sha1(der).hexdigest().lower() == wanted:
            selected_cert_pem = block + "\n"
            break

    if not selected_cert_pem:
        return src, matched

    key_blocks = re.findall(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----\s*.*?\s*-----END [A-Z ]*PRIVATE KEY-----",
        all_pem,
        re.DOTALL,
    )
    if not key_blocks:
        return src, matched

    cert_pem_path = _write_secret_file(work_dir / f"sel-{wanted[:8]}.crt.pem", selected_cert_pem.encode("utf-8"))
    # Match the private key whose public key matches selected_cert_pem.
    chosen_key_pem = key_blocks[0]
    if len(key_blocks) > 1:
        cpub = subprocess.run(
            [openssl_bin, "x509", "-in", str(cert_pem_path), "-pubkey", "-noout"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()
        for idx, kb in enumerate(key_blocks):
            kp = _write_secret_file(work_dir / f"cand-{idx}.key.pem", (kb + "\n").encode("utf-8"))
            kpub = subprocess.run(
                [openssl_bin, "pkey", "-in", str(kp), "-pubout"],
                capture_output=True,
                text=True,
                check=False,
            ).stdout.strip()
            if cpub and kpub == cpub:
                chosen_key_pem = kb
                break

    key_pem_path = _write_secret_file(work_dir / f"sel-{wanted[:8]}.key.pem", (chosen_key_pem + "\n").encode("utf-8"))
    out_p12 = work_dir / f"selected-{wanted[:12]}.p12"
    register_scrub_path(out_p12)
    exp = subprocess.run(
        [
            openssl_bin,
            "pkcs12",
            "-export",
            "-in",
            str(cert_pem_path),
            "-inkey",
            str(key_pem_path),
            "-out",
            str(out_p12),
            "-passout",
            f"file:{pw_file}",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if exp.returncode == 0 and out_p12.is_file():
        if os.name != "nt":
            os.chmod(out_p12, stat.S_IRUSR | stat.S_IWUSR)
        log_info(f"Selected PKCS#12 identity SHA-1 {wanted} from multi-identity {src.name}")
        return out_p12, matched
    return src, matched


def _prepare_signing_credentials(
    cfg: SigningConfig, secrets_dir: Path
) -> tuple[Path | None, Path | None]:
    """Stage temporary .p12 and password files with 0o600 perms and post.mjs scrub registration."""
    _mask_secret(cfg.p12_base64)
    _mask_secret(cfg.p12_password)
    if cfg.is_adhoc or (cfg.windows_cert_thumbprint.strip() and not cfg.p12_file.strip() and not cfg.p12_base64.strip()):
        return None, None

    p12_path: Path | None = None
    if cfg.p12_file.strip():
        p12_path = Path(cfg.p12_file).resolve()
        if not p12_path.is_file():
            raise FileNotFoundError(f"p12-file not found: {p12_path}")
    elif cfg.p12_base64.strip():
        raw_p12 = base64.b64decode(cfg.p12_base64.strip())
        p12_path = _write_secret_file(secrets_dir / "signing-cert.p12", raw_p12)
    else:
        raise ValueError(
            "Developer ID signing requested (codesign-identity != 'adhoc') "
            "but neither p12-file nor p12-base64 was provided."
        )

    if cfg.cert_sha1.strip() and p12_path is not None:
        p12_path, _matched = select_p12_identity(
            p12_path,
            cert_sha1=cfg.cert_sha1.strip(),
            p12_password=cfg.p12_password,
            work_dir=secrets_dir,
        )

    pw_path: Path | None = None
    if cfg.p12_password != "":
        pw_path = _write_secret_file(
            secrets_dir / "signing-cert.pass",
            cfg.p12_password.encode("utf-8"),
        )

    return p12_path, pw_path


def _resolve_rcodesign_tool() -> str:
    """Locate rcodesign with a HarmonyOS-specific guidance message if missing."""
    from src.host_adapter import detect_host_environment

    try:
        return _find_tool(("rcodesign",), env_var="RCODESIGN_PATH")
    except FileNotFoundError as exc:
        if detect_host_environment().is_harmonyos:
            raise FileNotFoundError(
                f"{exc} On HarmonyOS, ad-hoc signing uses built-in apple-cross-core codesign-adhoc; "
                "for .p12 signing or notarization, build rcodesign natively (`cargo install --locked apple-codesign`) "
                "or set RCODESIGN_PATH."
            ) from exc
        raise


def _extract_macho64_slice_info_plist_bundle_id(raw: bytes, slice_off: int, slice_size: int) -> str:
    if slice_off < 0 or slice_size < 32 or slice_off + slice_size > len(raw):
        return ""
    magic = struct.unpack_from("<I", raw, slice_off)[0]
    if magic != 0xFEEDFACF:
        return ""
    ncmds = struct.unpack_from("<I", raw, slice_off + 16)[0]
    pos = slice_off + 32
    end = slice_off + slice_size
    for _ in range(ncmds):
        if pos + 8 > end:
            break
        cmd, cmdsize = struct.unpack_from("<II", raw, pos)
        if cmdsize < 8 or pos + cmdsize > end:
            break
        # LC_SEGMENT_64 (0x19)
        if cmd == 0x19 and cmdsize >= 72:
            segname = raw[pos + 8 : pos + 24].split(b"\x00", 1)[0]
            if segname == b"__TEXT":
                nsects = struct.unpack_from("<I", raw, pos + 64)[0]
                sec_pos = pos + 72
                for _s in range(nsects):
                    if sec_pos + 80 > pos + cmdsize:
                        break
                    sectname = raw[sec_pos : sec_pos + 16].split(b"\x00", 1)[0]
                    if sectname == b"__info_plist":
                        sec_size = struct.unpack_from("<Q", raw, sec_pos + 40)[0]
                        sec_off = struct.unpack_from("<I", raw, sec_pos + 48)[0]
                        abs_off = slice_off + sec_off
                        if sec_size > 0 and abs_off + sec_size <= end:
                            plist_raw = raw[abs_off : abs_off + sec_size]
                            try:
                                parsed = plistlib.loads(plist_raw)
                                if isinstance(parsed, dict):
                                    bid = str(parsed.get("CFBundleIdentifier") or "").strip()
                                    if bid:
                                        return bid
                            except Exception:
                                m = re.search(
                                    rb"<key>\s*CFBundleIdentifier\s*</key>\s*<string>\s*([^<\s]+)\s*</string>",
                                    plist_raw,
                                )
                                if m:
                                    return m.group(1).decode("utf-8", errors="ignore").strip()
                    sec_pos += 80
        pos += cmdsize
    return ""


def _extract_macho_embedded_info_plist_bundle_id(path: Path) -> str:
    """Extract CFBundleIdentifier from an embedded `__TEXT,__info_plist` section in a thin 64-bit or Universal2 Mach-O."""
    try:
        if not path.is_file() or path.is_symlink():
            return ""
        raw = path.read_bytes()
    except OSError:
        return ""
    if len(raw) < 32:
        return ""
    magic_be = struct.unpack_from(">I", raw, 0)[0]
    if magic_be == 0xCAFEBABE:
        nfat = struct.unpack_from(">I", raw, 4)[0]
        if nfat > 32 or 8 + nfat * 20 > len(raw):
            return ""
        for i in range(nfat):
            _ct, _cst, s_off, s_sz, _al = struct.unpack_from(">IIIII", raw, 8 + i * 20)
            bid = _extract_macho64_slice_info_plist_bundle_id(raw, s_off, s_sz)
            if bid:
                return bid
        return ""
    if magic_be == 0xCAFEBABF:
        nfat = struct.unpack_from(">I", raw, 4)[0]
        if nfat > 32 or 8 + nfat * 32 > len(raw):
            return ""
        for i in range(nfat):
            _ct, _cst, s_off, s_sz, _al, _res = struct.unpack_from(">IIQQII", raw, 8 + i * 32)
            bid = _extract_macho64_slice_info_plist_bundle_id(raw, s_off, s_sz)
            if bid:
                return bid
        return ""
    return _extract_macho64_slice_info_plist_bundle_id(raw, 0, len(raw))


def _inspect_macho64_slice_existing_codesign(raw: bytes, slice_off: int, slice_size: int) -> tuple[bool, bytes | None]:
    if slice_off < 0 or slice_size < 32 or slice_off + slice_size > len(raw):
        return (False, None)
    magic_le = struct.unpack_from("<I", raw, slice_off)[0]
    magic_be = struct.unpack_from(">I", raw, slice_off)[0]
    if magic_le == 0xFEEDFACF:
        endian = "<"
    elif magic_be == 0xFEEDFACF:
        endian = ">"
    else:
        return (False, None)
    ncmds, sizeofcmds = struct.unpack_from(f"{endian}II", raw, slice_off + 16)
    pos = slice_off + 32
    end = min(slice_off + slice_size, pos + sizeofcmds)
    cs_off = 0
    cs_size = 0
    for _ in range(ncmds):
        if pos + 8 > end:
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", raw, pos)
        if cmdsize < 8 or pos + cmdsize > end:
            break
        if cmd == 0x1D and cmdsize >= 16:
            cs_off, cs_size = struct.unpack_from(f"{endian}II", raw, pos + 8)
            break
        pos += cmdsize
    if cs_off == 0 or cs_size < 12 or slice_off + cs_off + cs_size > slice_off + slice_size:
        return (False, None)
    sb_start = slice_off + cs_off
    sb_magic, sb_len, sb_count = struct.unpack_from(">III", raw, sb_start)
    if sb_magic != 0xFADE0CC0 or sb_count > 64:
        return (False, None)
    sb_end = min(slice_off + cs_off + cs_size, sb_start + sb_len)
    if sb_start + 12 + sb_count * 8 > sb_end:
        return (False, None)
    has_runtime = False
    ent_bytes: bytes | None = None
    for idx in range(sb_count):
        slot, boff = struct.unpack_from(">II", raw, sb_start + 12 + idx * 8)
        bpos = sb_start + boff
        if bpos + 8 > sb_end:
            continue
        bmagic, blen = struct.unpack_from(">II", raw, bpos)
        if blen < 8 or bpos + blen > sb_end:
            continue
        if (slot == 0 or 0x1000 <= slot <= 0x1006) and bmagic == 0xFADE0C02 and blen >= 44:
            flags = struct.unpack_from(">I", raw, bpos + 12)[0]
            if flags & 0x00010000:
                has_runtime = True
        elif slot == 5 and bmagic == 0xFADE7171 and blen > 8:
            payload = raw[bpos + 8 : bpos + blen].rstrip(b"\x00")
            if payload.strip():
                ent_bytes = payload
    return (has_runtime, ent_bytes)


def _inspect_target_existing_codesign(target: Path) -> tuple[bool, bytes | None]:
    """Inspect an existing Mach-O file or bundle main executable for CS_RUNTIME & XML entitlements."""
    bin_p: Path | None = None
    if target.is_file() and not target.is_symlink():
        bin_p = target
    elif target.is_dir():
        bin_p = _resolve_bundle_main_binary(target)
        if bin_p is None and target.suffix.lower() == ".framework":
            stem = target.stem
            for cand in (target / "Versions" / "A" / stem, target / stem):
                if cand.is_file() and not cand.is_symlink() and is_macho_file(cand):
                    bin_p = cand
                    break
        if bin_p is None:
            flat_cand = target / target.stem
            if flat_cand.is_file() and not flat_cand.is_symlink() and is_macho_file(flat_cand):
                bin_p = flat_cand
    if bin_p is None:
        return (False, None)
    try:
        raw = bin_p.read_bytes()
    except OSError:
        return (False, None)
    if len(raw) < 32:
        return (False, None)
    magic_be = struct.unpack_from(">I", raw, 0)[0]
    if magic_be == 0xCAFEBABE:
        nfat = struct.unpack_from(">I", raw, 4)[0]
        if 0 < nfat <= 32 and 8 + nfat * 20 <= len(raw):
            for i in range(nfat):
                _ct, _cst, s_off, s_sz, _al = struct.unpack_from(">IIIII", raw, 8 + i * 20)
                hr, ent = _inspect_macho64_slice_existing_codesign(raw, s_off, s_sz)
                if hr or ent is not None:
                    return (hr, ent)
        return (False, None)
    if magic_be == 0xCAFEBABF:
        nfat = struct.unpack_from(">I", raw, 4)[0]
        if 0 < nfat <= 32 and 8 + nfat * 32 <= len(raw):
            for i in range(nfat):
                _ct, _cst, s_off, s_sz, _al, _res = struct.unpack_from(">IIQQII", raw, 8 + i * 32)
                hr, ent = _inspect_macho64_slice_existing_codesign(raw, s_off, s_sz)
                if hr or ent is not None:
                    return (hr, ent)
        return (False, None)
    return _inspect_macho64_slice_existing_codesign(raw, 0, len(raw))


def _apply_bundle_root_overlay(bundle_dir: Path, overlay_dir: str | Path) -> list[Path]:
    """Merge an overlay directory (e.g. Contents/Helpers, Contents/Library/LaunchDaemons, Contents/PlugIns) into bundle_dir."""
    raw = str(overlay_dir or "").strip()
    if not raw:
        return []
    src_root = Path(raw).resolve()
    if not src_root.is_dir():
        return []
    copied: list[Path] = []
    bundle_resolved = bundle_dir.resolve()
    for cur_dir, _dirnames, filenames in os.walk(src_root, followlinks=False):
        cur_p = Path(cur_dir)
        rel_dir = cur_p.relative_to(src_root)
        dst_dir = (bundle_resolved / rel_dir).resolve()
        try:
            dst_dir.relative_to(bundle_resolved)
        except ValueError as exc:
            raise ValueError(f"Bundle overlay path escapes target bundle: {rel_dir}") from exc
        dst_dir.mkdir(parents=True, exist_ok=True)
        for fname in sorted(filenames):
            src_file = cur_p / fname
            if src_file.is_symlink() or not src_file.is_file():
                continue
            dst_file = dst_dir / fname
            shutil.copy2(src_file, dst_file)
            if is_macho_file(dst_file) or (os.name != "nt" and bool(src_file.stat().st_mode & 0o111)):
                ensure_executable([dst_file])
            copied.append(dst_file)
    return copied


def sign_app_bundle(
    app_bundle: Path,
    cfg: SigningConfig,
    work_dir: Path,
    *,
    extension_entitlements: Mapping[str, Path | str] | None = None,
) -> list[Path]:
    """Sign an .app bundle bottom-up using built-in codesign-adhoc (ad-hoc) or rcodesign.

    Main `cfg.entitlements_path` applies strictly to the top-level `app_bundle` so nested
    `.appex`/`.xpc`/`.app` bundles retain their own entitlements via `extension_entitlements`
    (while Electron auto V8 JIT behavior remains unchanged when no explicit main entitlements are set).
    Standalone bare Mach-O binaries automatically inherit embedded `__TEXT,__info_plist`
    `CFBundleIdentifier` when present.
    """
    from src.rust_core import run_rust_codesign_adhoc

    allow_rust_adhoc = cfg.is_adhoc and (run_cmd is _common.run_cmd)
    rcodesign: str | None = None if allow_rust_adhoc else _resolve_rcodesign_tool()
    targets = collect_sign_targets(app_bundle)
    for aligned_p in align_bundle_machos(app_bundle):
        log_info(f"Aligned 64-bit Mach-O LC_SYMTAB.stroff to 8-byte boundary: {aligned_p.name}")
    for padded_p in ensure_bundle_macho_codesig_headerpad(app_bundle):
        log_info(f"Reclaimed Mach-O header padding for LC_CODE_SIGNATURE: {padded_p.name}")

    secrets_dir = work_dir / "signing-secrets"
    secrets_dir.mkdir(parents=True, exist_ok=True)
    register_scrub_path(secrets_dir)

    p12_path, pw_path = _prepare_signing_credentials(cfg, secrets_dir)

    electron_app = is_electron_app_bundle(app_bundle)
    electron_ent_path: Path | None = None
    if electron_app and not cfg.entitlements_path.strip():
        electron_ent_path = _write_secret_file(
            secrets_dir / "electron-v8-jit.entitlements",
            plistlib.dumps(ELECTRON_V8_JIT_ENTITLEMENTS, fmt=plistlib.FMT_XML, sort_keys=True),
        )
        helpers_found = discover_electron_helpers(app_bundle)
        log_info(
            f"Electron bundle detected ({len(helpers_found)} Helper app(s)); "
            "auto-applying V8 JIT Hardened Runtime entitlements across Helpers, crashpad, and outer .app."
        )

    ext_ent_lookup: dict[str, Path] = {}
    if extension_entitlements:
        for raw_k, raw_v in extension_entitlements.items():
            if not str(raw_v or "").strip():
                continue
            vp = Path(str(raw_v)).resolve()
            if not vp.is_file():
                raise FileNotFoundError(f"extension entitlements file not found for {raw_k!r}: {vp}")
            k_norm = str(raw_k).strip().replace("\\", "/")
            if k_norm:
                ext_ent_lookup[k_norm.lower()] = vp
                ext_ent_lookup[Path(k_norm).name.lower()] = vp
                ext_ent_lookup[Path(k_norm).stem.lower()] = vp

    resolved_root = app_bundle.resolve()
    try:
        for target_idx, target in enumerate(targets):
            resolved_target = target.resolve()
            is_root_bundle = resolved_target == resolved_root
            is_entitleable = target.is_dir() and target.suffix.lower() in (".app", ".xpc", ".appex")
            is_electron_helper_exe = (
                electron_app
                and target.is_file()
                and (target.name in _ELECTRON_HELPER_EXE_NAMES or target.parent.name == "Helpers")
            )
            existing_has_runtime, existing_ent_bytes = _inspect_target_existing_codesign(target)
            effective_ent: Path | None = None
            if is_root_bundle:
                if cfg.entitlements_path.strip() and is_entitleable:
                    ent_path = Path(cfg.entitlements_path).resolve()
                    if not ent_path.is_file():
                        raise FileNotFoundError(f"entitlements-path not found: {ent_path}")
                    effective_ent = ent_path
                elif electron_ent_path is not None and is_entitleable:
                    effective_ent = electron_ent_path
            elif is_entitleable:
                try:
                    rel_key = resolved_target.relative_to(resolved_root).as_posix().lower()
                except ValueError:
                    rel_key = ""
                matched_ext = (
                    ext_ent_lookup.get(rel_key)
                    or ext_ent_lookup.get(target.name.lower())
                    or ext_ent_lookup.get(target.stem.lower())
                )
                if matched_ext is not None:
                    effective_ent = matched_ext
                elif electron_ent_path is not None:
                    effective_ent = electron_ent_path
            elif electron_ent_path is not None and is_electron_helper_exe:
                effective_ent = electron_ent_path

            if effective_ent is None and existing_ent_bytes is not None:
                effective_ent = _write_secret_file(
                    secrets_dir / f"preserved-{target_idx}.entitlements",
                    existing_ent_bytes,
                )

            effective_hardened_runtime = existing_has_runtime or (
                electron_ent_path is not None and effective_ent == electron_ent_path
            )

            embedded_bid = _extract_macho_embedded_info_plist_bundle_id(target) if target.is_file() else ""

            if allow_rust_adhoc:
                rust_res = run_rust_codesign_adhoc(
                    target,
                    identifier=embedded_bid,
                    entitlements_xml_file=str(effective_ent) if effective_ent is not None else "",
                    hardened_runtime=effective_hardened_runtime,
                    deep=False,
                )
                if rust_res is not None:
                    log_info(f"Signing (adhoc, rust-core): {target.name}")
                    continue

            if rcodesign is None:
                rcodesign = _resolve_rcodesign_tool()
            cmd: list[str] = [rcodesign, "sign"]
            if p12_path is not None:
                cmd.extend(["--p12-file", str(p12_path)])
                if pw_path is not None:
                    cmd.extend(["--p12-password-file", str(pw_path)])
                cmd.extend(["--code-signature-flags", "runtime"])
            elif cfg.windows_cert_thumbprint.strip():
                cmd.extend(
                    [
                        "--windows-store-name",
                        "My",
                        "--windows-store-sha1-fingerprint",
                        cfg.windows_cert_thumbprint.strip(),
                        "--code-signature-flags",
                        "runtime",
                    ]
                )
            elif existing_has_runtime:
                cmd.extend(["--code-signature-flags", "runtime"])

            if embedded_bid:
                cmd.extend(["--binary-identifier", embedded_bid])
            if effective_ent is not None:
                cmd.extend(["--entitlements-xml-file", _common.format_rcodesign_entitlements_arg(effective_ent)])

            cmd.append(str(target))
            log_info(f"Signing ({'adhoc' if cfg.is_adhoc else 'Developer ID'}): {target.name}")
            run_cmd(cmd, env=_common.strip_rcodesign_figment_env())
    finally:
        # Immediately erase staged secret files after signing completes.
        if secrets_dir.exists():
            shutil.rmtree(secrets_dir, ignore_errors=True)

    return targets


def sign_xcframework_bundle(
    xcf_dir: Path,
    cfg: SigningConfig,
    work_dir: Path,
) -> list[Path]:
    """Sign nested Mach-O/.framework slices inside an .xcframework (and the wrapper with Developer ID).

    Static-archive (`.a`) slices are `ar` archives rather than Mach-O binaries, and Apple
    does not support ad-hoc signing of `.xcframework` wrappers; under ad-hoc identity only
    nested Mach-O `.dylib` and `.framework` slices are signed.
    """
    from src.rust_core import run_rust_codesign_adhoc

    resolved_root = xcf_dir.resolve()
    nested_targets = [
        t for t in collect_sign_targets(resolved_root) if t.resolve() != resolved_root
    ]
    targets = list(nested_targets)
    if not cfg.is_adhoc:
        targets.append(resolved_root)

    if not targets:
        log_info(
            f"Skipping ad-hoc signing for static-archive {xcf_dir.name} "
            "(supply Developer ID p12 to sign the .xcframework wrapper)."
        )
        return []

    for aligned_p in align_bundle_machos(resolved_root):
        log_info(f"Aligned XCFramework Mach-O LC_SYMTAB.stroff to 8-byte boundary: {aligned_p.name}")
    allow_rust_adhoc = cfg.is_adhoc and (run_cmd is _common.run_cmd)
    rcodesign: str | None = None if allow_rust_adhoc else _resolve_rcodesign_tool()
    secrets_dir = work_dir / "xcframework-signing-secrets"
    secrets_dir.mkdir(parents=True, exist_ok=True)
    register_scrub_path(secrets_dir)

    p12_path, pw_path = _prepare_signing_credentials(cfg, secrets_dir)
    try:
        for target in targets:
            if allow_rust_adhoc:
                rust_res = run_rust_codesign_adhoc(target, deep=False)
                if rust_res is not None:
                    log_info(f"Signing XCFramework target (adhoc, rust-core): {target.name}")
                    continue
            if rcodesign is None:
                rcodesign = _resolve_rcodesign_tool()
            cmd: list[str] = [rcodesign, "sign"]
            if p12_path is not None:
                cmd.extend(["--p12-file", str(p12_path)])
                if pw_path is not None:
                    cmd.extend(["--p12-password-file", str(pw_path)])
                if target.resolve() != resolved_root:
                    cmd.extend(["--code-signature-flags", "runtime"])
            cmd.append(str(target))
            log_info(f"Signing XCFramework target ({'adhoc' if cfg.is_adhoc else 'Developer ID'}): {target.name}")
            run_cmd(cmd, env=_common.strip_rcodesign_figment_env())
    finally:
        if secrets_dir.exists():
            shutil.rmtree(secrets_dir, ignore_errors=True)

    return targets


def _decode_private_key_pem(raw_key: str) -> bytes:
    stripped = raw_key.strip()
    if "BEGIN PRIVATE KEY" in stripped or "BEGIN EC PRIVATE KEY" in stripped:
        return (stripped + "\n").encode("utf-8")
    return base64.b64decode(stripped)


def sign_dmg_artifact(
    dmg_path: Path,
    cfg: SigningConfig,
    work_dir: Path,
) -> bool:
    """Sign an outer UDIF `.dmg` with Developer ID + RFC-3161 timestamp via `rcodesign`."""
    if cfg.is_adhoc:
        return False

    rcodesign = _find_tool(("rcodesign",), env_var="RCODESIGN_PATH")
    secrets_dir = work_dir / "dmg-signing-secrets"
    secrets_dir.mkdir(parents=True, exist_ok=True)
    register_scrub_path(secrets_dir)

    p12_path, pw_path = _prepare_signing_credentials(cfg, secrets_dir)
    ts_url = cfg.timestamp_url.strip() or DEFAULT_APPLE_TIMESTAMP_URL
    try:
        cmd: list[str] = [rcodesign, "sign"]
        if p12_path is not None:
            cmd.extend(["--p12-file", str(p12_path)])
            if pw_path is not None:
                cmd.extend(["--p12-password-file", str(pw_path)])
        elif cfg.windows_cert_thumbprint.strip():
            cmd.extend(
                [
                    "--windows-store-name",
                    "My",
                    "--windows-store-sha1-fingerprint",
                    cfg.windows_cert_thumbprint.strip(),
                ]
            )
        if ts_url:
            cmd.extend(["--timestamp-url", ts_url])
        cmd.append(str(dmg_path))
        log_info(f"Signing outer DMG with Developer ID + RFC-3161 timestamp: {dmg_path.name}")
        run_cmd(cmd, env=_common.strip_rcodesign_figment_env())
        return True
    finally:
        if secrets_dir.exists():
            shutil.rmtree(secrets_dir, ignore_errors=True)


def notarize_artifact(artifact_path: Path, cfg: SigningConfig, work_dir: Path) -> dict[str, str]:
    """Notarize (or resume via `notary_submission_id`) and staple an artifact via `rcodesign`.

    - Supports resumable polling via `cfg.notary_submission_id` (`rcodesign notary-wait`).
    - Automatically skips `--staple` / `rcodesign staple` for `.zip` archives (Apple Notary
      does not support stapling tickets directly onto `.zip` files).
    """
    _mask_secret(cfg.asc_private_key)
    if not cfg.notarize and not cfg.notary_submission_id.strip():
        return {"status": "skipped", "stapled": "false", "submission_id": ""}
    if cfg.is_adhoc and not cfg.notary_submission_id.strip():
        raise ValueError(
            "Apple notarization requires a Developer ID certificate (p12-file/p12-base64); "
            "ad-hoc signed artifacts cannot be notarized."
        )
    if not (cfg.asc_key_id.strip() and cfg.asc_issuer_id.strip() and cfg.asc_private_key.strip()):
        raise ValueError(
            "Notarization enabled (notarize='true') but app-store-connect-key-id, "
            "app-store-connect-issuer-id, and app-store-connect-private-key are all required."
        )

    rcodesign = _find_tool(("rcodesign",), env_var="RCODESIGN_PATH")
    notary_dir = work_dir / "notary-secrets"
    notary_dir.mkdir(parents=True, exist_ok=True)
    register_scrub_path(notary_dir)
    is_zip = artifact_path.suffix.lower() == ".zip"
    resume_id = cfg.notary_submission_id.strip()

    try:
        p8_path = _write_secret_file(
            notary_dir / f"AuthKey_{cfg.asc_key_id.strip()}.p8",
            _decode_private_key_pem(cfg.asc_private_key),
        )
        api_key_json = notary_dir / "asc-api-key.json"
        register_scrub_path(api_key_json)

        _rc_env = _common.strip_rcodesign_figment_env()
        run_cmd(
            [
                rcodesign,
                "encode-app-store-connect-api-key",
                "--output-path",
                str(api_key_json),
                cfg.asc_issuer_id.strip(),
                cfg.asc_key_id.strip(),
                str(p8_path),
            ],
            env=_rc_env,
        )
        if os.name != "nt" and api_key_json.exists():
            os.chmod(api_key_json, stat.S_IRUSR | stat.S_IWUSR)

        if resume_id:
            log_info(f"Resuming Apple Notary submission {resume_id} for {artifact_path.name}")
            run_cmd(
                [
                    rcodesign,
                    "notary-wait",
                    "--api-key-path",
                    str(api_key_json),
                    resume_id,
                ],
                env=_rc_env,
            )
            if not is_zip and artifact_path.exists():
                log_info(f"Stapling notarization ticket onto {artifact_path.name}")
                run_cmd([rcodesign, "staple", str(artifact_path)], env=_rc_env)
            return {
                "status": "resumed",
                "submission_id": resume_id,
                "stapled": "false" if is_zip else "true",
            }

        submit_cmd = [
            rcodesign,
            "notary-submit",
            "--api-key-path",
            str(api_key_json),
            "--wait",
        ]
        if not is_zip:
            submit_cmd.append("--staple")
            log_info(f"Submitting {artifact_path.name} to Apple Notary service (--wait --staple)")
        else:
            log_info(f"Submitting {artifact_path.name} to Apple Notary service (--wait; staple skipped for .zip)")
        submit_cmd.append(str(artifact_path))
        run_cmd(submit_cmd, env=_rc_env)
        return {
            "status": "submitted",
            "submission_id": "",
            "stapled": "false" if is_zip else "true",
        }
    finally:
        if notary_dir.exists():
            shutil.rmtree(notary_dir, ignore_errors=True)


def create_dmg(
    app_bundle: Path,
    output_dmg: Path,
    *,
    volume_name: str,
    work_dir: Path,
    backend: str = "",
) -> Path:
    """Create a compressed UDIF UDZO .dmg via pure-Python `udif_dmg_writer` (default) or legacy `genisoimage`+`dmg`."""
    eff_backend = (
        backend.strip()
        or os.environ.get("APPLE_CROSS_DMG_BACKEND", "").strip()
        or "python"
    ).lower()
    if eff_backend not in ("legacy", "libdmg"):
        from src.udif_dmg_writer import create_udzo_dmg

        output_dmg.parent.mkdir(parents=True, exist_ok=True)
        log_info(f"Building pure-Python UDIF UDZO DMG: {output_dmg.name}")
        create_udzo_dmg(
            app_bundle,
            output_dmg,
            volume_name=volume_name,
            deterministic=False,
        )
        verify_dmg(output_dmg, deep_payload=True)
        return output_dmg

    genisoimage = _find_tool(("genisoimage", "mkisofs"))
    dmg_tool = _find_tool(("dmg",), env_var="DMG_PATH")

    output_dmg.parent.mkdir(parents=True, exist_ok=True)
    stage_dir = Path(tempfile.mkdtemp(prefix="dmg-stage-", dir=str(work_dir)))
    raw_iso = work_dir / f"{output_dmg.stem}.raw.iso"
    try:
        staged_app = stage_dir / app_bundle.name
        shutil.copytree(app_bundle, staged_app, symlinks=True)
        apps_link = stage_dir / "Applications"
        os.symlink("/Applications", apps_link)

        log_info(f"Building HFS+ image for {app_bundle.name}")
        run_cmd(
            [
                genisoimage,
                "-V",
                volume_name[:27],
                "-D",
                "-R",
                "-apple",
                "-no-pad",
                "-o",
                str(raw_iso),
                str(stage_dir),
            ]
        )

        log_info(f"Compressing UDIF UDZO DMG: {output_dmg.name}")
        run_cmd([dmg_tool, str(raw_iso), str(output_dmg)])
    finally:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raw_iso.unlink(missing_ok=True)

    verify_dmg(output_dmg)
    return output_dmg


def _c_string_literal(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _download_temurin_macos_jdk(
    jdk_version: str,
    arch: str,
    work_dir: Path,
) -> Path:
    """Download and extract official Eclipse Temurin macOS JDK for jlink cross-targeting."""
    adoptium_arch = "aarch64" if arch == "arm64" else "x64"
    cache_base = Path(
        os.environ.get("RUNNER_TOOL_CACHE", "").strip() or str(work_dir)
    ) / "temurin-macos-jdk" / jdk_version / adoptium_arch
    jmods_marker = list(cache_base.glob("**/Contents/Home/jmods"))
    if jmods_marker:
        return jmods_marker[0].parent

    cache_base.mkdir(parents=True, exist_ok=True)
    url = (
        f"https://api.adoptium.net/v3/binary/latest/{jdk_version}/ga/mac/"
        f"{adoptium_arch}/jdk/hotspot/normal/eclipse"
    )
    tar_path = work_dir / f"temurin-{jdk_version}-mac-{adoptium_arch}.tar.gz"
    log_info(f"Downloading Eclipse Temurin macOS JDK {jdk_version} ({adoptium_arch})")
    download_file(url, tar_path)

    with tarfile.open(tar_path, mode="r:gz") as tar:
        root_resolved = cache_base.resolve()
        for member in tar.getmembers():
            rel = member.name.lstrip("./")
            if not rel:
                continue
            target = (cache_base / rel).resolve()
            if target != root_resolved and root_resolved not in target.parents:
                raise ValueError(f"Unsafe JDK archive path rejected: {member.name!r}")
        if os.name == "nt":
            _deferred_links: list[tuple[Path, str, bool]] = []
            for _m in tar.getmembers():
                _rel = _m.name.lstrip("./")
                if not _rel:
                    continue
                _out_p = cache_base / _rel
                if _m.isdir():
                    _out_p.mkdir(parents=True, exist_ok=True)
                elif _m.issym() or _m.islnk():
                    _deferred_links.append((_out_p, _m.linkname, _m.islnk()))
                elif _m.isfile():
                    _out_p.parent.mkdir(parents=True, exist_ok=True)
                    _sf = tar.extractfile(_m)
                    if _sf is not None:
                        _out_p.write_bytes(_sf.read())
            for _ in range(5):
                _rem: list[tuple[Path, str, bool]] = []
                for _lp, _trel, _is_hard in _deferred_links:
                    if _is_hard:
                        _cand = (cache_base / _trel.lstrip("./")).resolve()
                    else:
                        _cand = (_lp.parent / _trel).resolve() if not os.path.isabs(_trel) else Path(_trel).resolve()
                    if _cand != root_resolved and root_resolved not in _cand.parents:
                        raise ValueError(f"Unsafe JDK link target rejected: {_trel!r}")
                    if _cand.is_file():
                        _lp.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(_cand, _lp)
                    elif _cand.is_dir():
                        shutil.copytree(_cand, _lp, symlinks=False, dirs_exist_ok=True)
                    else:
                        _rem.append((_lp, _trel, _is_hard))
                if not _rem or len(_rem) == len(_deferred_links):
                    break
                _deferred_links = _rem
        else:
            tar_extractall_compat(tar, cache_base)
    tar_path.unlink(missing_ok=True)

    jmods_found = list(cache_base.glob("**/Contents/Home/jmods"))
    if not jmods_found:
        raise RuntimeError(f"Unable to locate Contents/Home/jmods inside extracted JDK at {cache_base}")
    return jmods_found[0].parent


def _compile_jvm_launcher(
    *,
    arch: str,
    app_name: str,
    main_class: str,
    main_jar: str,
    jvm_options: str,
    min_macos_version: str,
    output_bin: Path,
    work_dir: Path,
) -> Path:
    """Compile the compact native Mach-O C launcher invoking JLI_Launch via dlopen(libjli.dylib)."""
    extra_tokens = shlex.split(jvm_options) if jvm_options.strip() else []
    extra_c = " ".join(f"{_c_string_literal(tok)}," for tok in extra_tokens)

    c_source = (
        f"#define MACOS_APP_NAME {_c_string_literal(app_name)}\n"
        f"#define MACOS_MAIN_CLASS {_c_string_literal(main_class)}\n"
        f"#define MACOS_MAIN_JAR {_c_string_literal(main_jar)}\n"
        f"#define MACOS_EXTRA_JVM_OPTS {extra_c}\n"
        + JVM_LAUNCHER_C_TEMPLATE
    )
    src_file = work_dir / f"jvm_launcher_{arch}.c"
    src_file.write_text(c_source, encoding="utf-8")

    wrapper_name = "macos-arm64-clang" if arch == "arm64" else "macos-x64-clang"
    compiler = which_linux_tool(wrapper_name)
    output_bin.parent.mkdir(parents=True, exist_ok=True)

    if compiler:
        cmd = [
            compiler,
            "-Os",
            "-Wl,-dead_strip",
            str(src_file),
            "-o",
            str(output_bin),
        ]
    else:
        clang = _find_llvm_tool("clang")
        sdk = os.environ.get("MACOSX_SDKROOT", "") or os.environ.get("SDKROOT", "")
        if not sdk:
            raise RuntimeError(
                "MACOSX_SDKROOT / SDKROOT must be set to compile the JVM Mach-O launcher."
            )
        target_triple = (
            f"{'arm64' if arch == 'arm64' else 'x86_64'}-apple-macos{min_macos_version}"
        )
        cmd = [
            clang,
            "-target",
            target_triple,
            "-isysroot",
            sdk,
            "-fuse-ld=lld",
            "-Os",
            "-Wl,-dead_strip",
            str(src_file),
            "-o",
            str(output_bin),
        ]

    log_info(f"Compiling native Mach-O JVM launcher ({arch}) -> {output_bin.name}")
    run_cmd(cmd)
    ensure_executable([output_bin])
    return output_bin


def build_jvm_jlink_app(
    *,
    arch: str,
    app_bundle: Path,
    app_name: str,
    bundle_id: str,
    version: str,
    short_version: str,
    min_macos_version: str,
    jvm_jars_dir: Path,
    main_class: str,
    main_jar: str,
    jdk_version: str,
    jdk_modules: str,
    jvm_options: str,
    icon_path: str,
    info_plist_path: str,
    resources_dir: str,
    frameworks_dir: str,
    strip_symbols: bool,
    work_dir: Path,
) -> Path:
    """Mode 3: Build a self-contained macOS .app using Eclipse Temurin jlink + native C launcher."""
    if not jvm_jars_dir.is_dir():
        raise FileNotFoundError(f"jvm-jars-dir not found: {jvm_jars_dir}")
    if not main_class.strip() and not main_jar.strip():
        raise ValueError("JVM jlink mode requires either main-class or main-jar.")

    jlink_bin = _find_tool(
        (
            str(Path(os.environ.get("JAVA_HOME", "")) / "bin" / "jlink")
            if os.environ.get("JAVA_HOME")
            else "jlink",
            "jlink",
        )
    )
    macos_jdk_home = _download_temurin_macos_jdk(jdk_version, arch, work_dir)
    launcher_bin = _compile_jvm_launcher(
        arch=arch,
        app_name=app_name,
        main_class=main_class.strip(),
        main_jar=main_jar.strip(),
        jvm_options=jvm_options,
        min_macos_version=min_macos_version,
        output_bin=work_dir / f"launcher-{arch}",
        work_dir=work_dir,
    )
    if strip_symbols:
        strip_macho_binary(launcher_bin)

    assemble_native_app_bundle(
        binary_path=launcher_bin,
        app_bundle=app_bundle,
        app_name=app_name,
        bundle_id=bundle_id,
        version=version,
        short_version=short_version,
        min_macos_version=min_macos_version,
        icon_path=icon_path,
        info_plist_path=info_plist_path,
        resources_dir=resources_dir,
        frameworks_dir=frameworks_dir,
    )

    runtime_dir = app_bundle / "Contents" / "runtime"
    jlink_compress_flag = "--compress=zip-9"
    try:
        jlink_ver_str = subprocess.check_output([jlink_bin, "--version"], text=True, stderr=subprocess.STDOUT).strip()
        jlink_major = int(jlink_ver_str.split(".", 1)[0].split()[-1])
        if jlink_major < 21:
            jlink_compress_flag = "--compress=2"
    except Exception:
        try:
            if int(str(jdk_version).strip().split(".", 1)[0]) < 21:
                jlink_compress_flag = "--compress=2"
        except ValueError:
            pass
    log_info(f"Running jlink for macOS {arch} modules={jdk_modules} ({jlink_compress_flag})")
    run_cmd(
        [
            jlink_bin,
            "--module-path",
            str(macos_jdk_home / "jmods"),
            "--add-modules",
            jdk_modules,
            "--output",
            str(runtime_dir),
            jlink_compress_flag,
            "--strip-debug" if sys.platform == "darwin" else "--strip-java-debug-attributes",
            "--no-man-pages",
            "--no-header-files",
        ]
    )

    # Ensure Contents/runtime/lib/libjli.dylib symlink exists for dlopen.
    lib_dir = runtime_dir / "lib"
    jli_direct = lib_dir / "libjli.dylib"
    jli_nested = lib_dir / "jli" / "libjli.dylib"
    if jli_nested.is_file() and not jli_direct.exists():
        shutil.copy2(jli_nested, jli_direct) if os.name == "nt" else os.symlink("jli/libjli.dylib", jli_direct)

    if strip_symbols:
        for dylib in sorted(runtime_dir.rglob("*.dylib")):
            if is_macho_file(dylib):
                strip_macho_binary(dylib)

    java_dir = app_bundle / "Contents" / "Java"
    _copy_tree_contents(jvm_jars_dir, java_dir)
    return app_bundle


def _parse_jvm_arches(raw: str) -> list[str]:
    arches: list[str] = []
    for part in re.split(r"[\s,;]+", raw.strip().lower()):
        if not part:
            continue
        if part in ("both", "all"):
            for a in ("arm64", "x64"):
                if a not in arches:
                    arches.append(a)
        elif part in ("arm64", "aarch64"):
            if "arm64" not in arches:
                arches.append("arm64")
        elif part in ("x64", "x86_64", "amd64"):
            if "x64" not in arches:
                arches.append("x64")
        else:
            raise ValueError(f"Unsupported jvm-arch value: {part!r} (use arm64, x64, or arm64,x64)")
    return arches or ["arm64"]


def package_macos(
    *,
    app_name: str,
    bundle_id: str,
    version: str = "1.0.0",
    short_version: str = "",
    min_macos_version: str = "13.0",
    bundle_type: str = "app",
    bundle_extension: str = "",
    arm64_binary: str = "",
    x64_binary: str = "",
    universal: bool = False,
    app_bundle: str = "",
    jvm_jars_dir: str = "",
    main_class: str = "",
    main_jar: str = "",
    jdk_version: str = "21",
    jdk_modules: str = "java.base,java.desktop,java.logging,jdk.unsupported",
    jvm_options: str = "",
    jvm_arch: str = "arm64",
    icon_path: str = "",
    info_plist_path: str = "",
    info_plist_extra: str | Mapping[str, object] = "",
    resources_dir: str = "",
    frameworks_dir: str = "",
    bundle_root_overlay_dir: str = "",
    extension_entitlements: Mapping[str, Path | str] | None = None,
    strip_symbols: bool = True,
    extract_dsym: bool = False,
    check_linkage: bool = True,
    signing_cfg: SigningConfig | None = None,
    output_dir: str | Path = "dist-macos",
    dmg_out: str | Path = "",
    build_dmg: bool = True,
    build_pkg: bool = False,
    channels: str = "",
    pkg_install_location: str = "/Applications",
    pkg_scripts_dir: str = "",
    installer_p12_file: str = "",
    installer_p12_base64: str = "",
    installer_p12_password: str = "",
    build_xcframework: bool = False,
    xcframework_name: str = "",
    xcframework_slices: str = "",
    xcframework_headers: str = "",
    xcframework_modulemap: str = "",
    generate_homebrew: bool = False,
    homebrew_url_arm64: str = "",
    homebrew_url_x64: str = "",
    homebrew_homepage: str = "",
    homebrew_desc: str = "",
    build_updater_archive: bool = False,
    cache_dir: str | Path | None = None,
    mounts_text: str | None = None,
) -> dict[str, str]:
    """Package, sign, optionally notarize, and build macOS distribution artifacts (CI & local/WSL2)."""
    if not app_name.strip():
        raise ValueError("Missing required input: app-name")
    if not bundle_id.strip():
        raise ValueError("Missing required input: bundle-id")

    norm_btype, norm_bext, cf_pkg_type = resolve_bundle_format(bundle_type, bundle_extension)
    min_macos_version, _ = resolve_effective_min_macos_version(min_macos_version)

    parsed_channels: list[str] = []
    if channels.strip():
        for ch_tok in re.split(r"[\s,]+", channels.strip()):
            ch = ch_tok.strip().lower()
            if not ch:
                continue
            if ch not in ("app-store", "developer-id"):
                raise ValueError(
                    f"Unsupported channel {ch_tok!r}; expected comma-separated 'app-store' and/or 'developer-id'."
                )
            if ch not in parsed_channels:
                parsed_channels.append(ch)
        if "developer-id" in parsed_channels:
            build_dmg = True
        if "app-store" in parsed_channels:
            build_pkg = True
        if parsed_channels == ["app-store"]:
            build_dmg = False

    extra_plist_dict = parse_info_plist_extra(info_plist_extra)

    cfg = SigningConfig() if signing_cfg is None else signing_cfg
    _asc_env = resolve_appstore_env_credentials()
    if any(_asc_env.values()):
        cfg = SigningConfig(
            identity=cfg.identity,
            p12_file=cfg.p12_file,
            p12_base64=cfg.p12_base64 or _asc_env["p12_base64"],
            p12_password=cfg.p12_password if cfg.p12_password != "" else _asc_env["p12_password"],
            cert_sha1=cfg.cert_sha1,
            windows_cert_thumbprint=cfg.windows_cert_thumbprint,
            entitlements_path=cfg.entitlements_path,
            notarize=cfg.notarize,
            notary_submission_id=cfg.notary_submission_id,
            timestamp_url=cfg.timestamp_url,
            asc_key_id=cfg.asc_key_id or _asc_env["asc_key_id"],
            asc_issuer_id=cfg.asc_issuer_id or _asc_env["asc_issuer_id"],
            asc_private_key=cfg.asc_private_key or _asc_env["asc_private_key"],
        )
    for secret_val in (
        cfg.p12_base64,
        cfg.p12_password,
        cfg.asc_private_key,
        installer_p12_base64,
        installer_p12_password,
    ):
        _mask_secret(secret_val)
    final_output_dir = Path(os.path.abspath(str(output_dir)))
    dmg_out_str = str(dmg_out).strip()

    stage_root, on_drvfs = resolve_package_staging(
        output_dir, dmg_out_str, mounts_text=mounts_text, cache_dir=cache_dir
    )
    if on_drvfs:
        stage_root.mkdir(parents=True, exist_ok=True)
        work_dir = stage_root / ".work"
        work_dir.mkdir(parents=True, exist_ok=True)
        active_out_dir = stage_root / "out"
        active_out_dir.mkdir(parents=True, exist_ok=True)
    else:
        final_output_dir.mkdir(parents=True, exist_ok=True)
        work_dir = get_work_dir(prefix="macos-cross-pkg-")
        active_out_dir = final_output_dir

    slug = sanitize_filename(app_name)
    # Built artifacts keyed by variant: 'arm64', 'x64', 'universal', or 'bundle'.
    built_apps: list[tuple[str, Path]] = []
    dsym_paths: list[str] = []

    def _deliver_aux_file(staged_file: Path) -> Path:
        if on_drvfs:
            final_output_dir.mkdir(parents=True, exist_ok=True)
            dst = final_output_dir / staged_file.name
            shutil.copy2(staged_file, dst)
            return dst
        return staged_file

    def _merge_extra_plist_into_bundle(bundle_dir: Path) -> None:
        if not extra_plist_dict:
            return
        candidates = (
            bundle_dir / "Contents" / "Info.plist",
            bundle_dir / "Versions" / "A" / "Resources" / "Info.plist",
            bundle_dir / "Resources" / "Info.plist",
            bundle_dir / "Info.plist",
        )
        for cand in candidates:
            if cand.is_file() and not cand.is_symlink():
                data = plistlib.loads(cand.read_bytes())
                if isinstance(data, dict):
                    data.update(extra_plist_dict)
                    cand.write_bytes(plistlib.dumps(data, fmt=plistlib.FMT_XML, sort_keys=True))
                break

    def _assemble_target_bundle(binary_path: Path, dst_bundle: Path) -> Path:
        if norm_btype == "framework":
            out_b = assemble_framework_bundle(
                binary_path=binary_path,
                framework_bundle=dst_bundle,
                framework_name=app_name,
                bundle_id=bundle_id,
                version=version,
                short_version=short_version,
                min_macos_version=min_macos_version,
                info_plist_path=info_plist_path,
                resources_dir=resources_dir,
            )
            _merge_extra_plist_into_bundle(out_b)
            return out_b
        out_b = assemble_native_app_bundle(
            binary_path=binary_path,
            app_bundle=dst_bundle,
            app_name=app_name,
            bundle_id=bundle_id,
            version=version,
            short_version=short_version,
            min_macos_version=min_macos_version,
            icon_path=icon_path,
            info_plist_path=info_plist_path,
            resources_dir=resources_dir,
            frameworks_dir=frameworks_dir,
            package_type=cf_pkg_type,
        )
        _merge_extra_plist_into_bundle(out_b)
        if bundle_root_overlay_dir.strip():
            _apply_bundle_root_overlay(out_b, bundle_root_overlay_dir)
        return out_b

    try:
        has_bundle_inputs = bool(app_bundle or jvm_jars_dir or arm64_binary or x64_binary)
        if not has_bundle_inputs and not build_xcframework:
            raise ValueError(
                "No package input specified. Provide arm64-binary/x64-binary (Native mode), "
                "app-bundle (Pre-Built bundle mode), jvm-jars-dir (JVM jlink mode), "
                "or build-xcframework='true' with xcframework-slices."
            )

        if app_bundle:
            # Mode 2: Pre-Built .app / plugin bundle (Electron, Unity, Godot 4, LOVE, Avalonia, audio plugins)
            src_app = Path(app_bundle).resolve()
            if not src_app.is_dir():
                raise FileNotFoundError(f"Pre-built app-bundle not found: {src_app}")
            effective_ext = (
                norm_bext
                if bundle_extension.strip() or norm_btype != "app"
                else (src_app.suffix or ".app")
            )
            dst_app = active_out_dir / f"{app_name}{effective_ext}"
            if dst_app.exists():
                shutil.rmtree(dst_app)
            shutil.copytree(src_app, dst_app, symlinks=True)
            has_mode2_icon = _apply_optional_bundle_assets(
                dst_app,
                icon_path=icon_path,
                resources_dir=resources_dir,
                frameworks_dir=frameworks_dir,
            )
            if has_mode2_icon:
                _ensure_bundle_icon_plist_key(dst_app)
            fixed_execs = normalize_bundle_executables(dst_app)
            if fixed_execs:
                log_info(f"Normalized 0o755 permissions on {fixed_execs} Contents/MacOS executable(s)")
            if extract_dsym:
                main_candidates = list((dst_app / "Contents" / "MacOS").glob("*")) if (dst_app / "Contents" / "MacOS").is_dir() else []
                for cand in sorted(main_candidates):
                    if is_macho_file(cand):
                        staged_dsym = active_out_dir / f"{slug}-bundle.dSYM.zip"
                        extract_dsym_archive(cand, staged_dsym, work_dir=work_dir)
                        dsym_paths.append(str(_deliver_aux_file(staged_dsym)))
                        break
            if strip_symbols:
                strip_app_bundle_machos(dst_app)
            if bundle_root_overlay_dir.strip():
                _apply_bundle_root_overlay(dst_app, bundle_root_overlay_dir)
            _merge_extra_plist_into_bundle(dst_app)
            built_apps.append(("bundle", dst_app))

        elif jvm_jars_dir:
            # Mode 3: JVM jlink
            arches = _parse_jvm_arches(jvm_arch)
            for arch in arches:
                variant_dir = active_out_dir / arch if len(arches) > 1 else active_out_dir
                variant_dir.mkdir(parents=True, exist_ok=True)
                dst_app = variant_dir / f"{app_name}{norm_bext}"
                build_jvm_jlink_app(
                    arch=arch,
                    app_bundle=dst_app,
                    app_name=app_name,
                    bundle_id=bundle_id,
                    version=version,
                    short_version=short_version,
                    min_macos_version=min_macos_version,
                    jvm_jars_dir=Path(jvm_jars_dir),
                    main_class=main_class,
                    main_jar=main_jar,
                    jdk_version=jdk_version,
                    jdk_modules=jdk_modules,
                    jvm_options=jvm_options,
                    icon_path=icon_path,
                    info_plist_path=info_plist_path,
                    resources_dir=resources_dir,
                    frameworks_dir=frameworks_dir,
                    strip_symbols=strip_symbols,
                    work_dir=work_dir,
                )
                built_apps.append((arch, dst_app))

        elif arm64_binary or x64_binary:
            # Mode 1: Native Binary (separate thin by default, optional Universal fat, or standalone CLI binary)
            staged_bins: dict[str, Path] = {}
            for arch_key, raw_path in (("arm64", arm64_binary), ("x64", x64_binary)):
                if not raw_path:
                    continue
                src_bin = Path(raw_path).resolve()
                if not src_bin.is_file():
                    raise FileNotFoundError(f"{arch_key}-binary not found: {src_bin}")
                copied = work_dir / f"{slug}-{arch_key}"
                shutil.copy2(src_bin, copied)
                ensure_executable([copied])
                # Extract .dSYM from original unstripped binary BEFORE stripping DWARF/local symbols.
                if extract_dsym:
                    staged_dsym = active_out_dir / f"{slug}-{arch_key}.dSYM.zip"
                    extract_dsym_archive(src_bin, staged_dsym, work_dir=work_dir)
                    dsym_paths.append(str(_deliver_aux_file(staged_dsym)))
                if strip_symbols:
                    strip_macho_binary(copied)
                staged_bins[arch_key] = copied

            if norm_btype == "binary":
                # Zero-bundle <1s standalone Mach-O CLI binary signing & delivery mode.
                from src.rust_core import run_rust_codesign_adhoc

                allow_rust_adhoc = cfg.is_adhoc and (run_cmd is _common.run_cmd)
                rcodesign_bin: str | None = None if allow_rust_adhoc else _resolve_rcodesign_tool()
                secrets_dir = work_dir / "binary-signing-secrets"
                secrets_dir.mkdir(parents=True, exist_ok=True)
                register_scrub_path(secrets_dir)
                p12_path, pw_path = _prepare_signing_credentials(cfg, secrets_dir)
                cli_targets: list[tuple[str, Path]] = []
                if universal:
                    if "arm64" not in staged_bins or "x64" not in staged_bins:
                        raise ValueError("universal='true' requires both arm64-binary and x64-binary inputs.")
                    uni_bin = lipo_universal_binary(staged_bins["arm64"], staged_bins["x64"], active_out_dir / f"{slug}{norm_bext}")
                    cli_targets.append(("universal", uni_bin))
                else:
                    multi = len(staged_bins) > 1
                    for arch_key in ("arm64", "x64"):
                        if arch_key not in staged_bins:
                            continue
                        dst_bin = active_out_dir / (f"{slug}-{arch_key}{norm_bext}" if multi else f"{slug}{norm_bext}")
                        shutil.copy2(staged_bins[arch_key], dst_bin)
                        ensure_executable([dst_bin])
                        cli_targets.append((arch_key, dst_bin))

                delivered_bins: list[str] = []
                try:
                    for _v, bin_p in cli_targets:
                        from src.macho_align import align_macho64_linkedit_stroff_file

                        align_macho64_linkedit_stroff_file(bin_p)
                        if ensure_macho64_codesig_headerpad(bin_p):
                            log_info(f"Reclaimed Mach-O header padding for LC_CODE_SIGNATURE: {bin_p.name}")
                        cli_has_runtime, cli_ent_bytes = _inspect_target_existing_codesign(bin_p)
                        cli_preserved_ent: Path | None = None
                        if not cfg.entitlements_path.strip() and cli_ent_bytes is not None:
                            cli_preserved_ent = _write_secret_file(
                                secrets_dir / f"preserved-cli-{bin_p.name}.entitlements",
                                cli_ent_bytes,
                            )
                        signed_via_rust = False
                        if allow_rust_adhoc:
                            ent_arg = (
                                str(Path(cfg.entitlements_path).resolve())
                                if cfg.entitlements_path.strip()
                                else (str(cli_preserved_ent) if cli_preserved_ent is not None else "")
                            )
                            rust_res = run_rust_codesign_adhoc(
                                bin_p,
                                entitlements_xml_file=ent_arg,
                                hardened_runtime=cli_has_runtime,
                                deep=False,
                            )
                            if rust_res is not None:
                                log_info(f"Signing standalone binary (adhoc, rust-core): {bin_p.name}")
                                signed_via_rust = True
                        if not signed_via_rust:
                            if rcodesign_bin is None:
                                rcodesign_bin = _resolve_rcodesign_tool()
                            scmd: list[str] = [rcodesign_bin, "sign"]
                            if p12_path is not None:
                                scmd.extend(["--p12-file", str(p12_path)])
                                if pw_path is not None:
                                    scmd.extend(["--p12-password-file", str(pw_path)])
                                scmd.extend(["--code-signature-flags", "runtime"])
                            elif cfg.windows_cert_thumbprint.strip():
                                scmd.extend(
                                    [
                                        "--windows-store-name",
                                        "My",
                                        "--windows-store-sha1-fingerprint",
                                        cfg.windows_cert_thumbprint.strip(),
                                        "--code-signature-flags",
                                        "runtime",
                                    ]
                                )
                            if cfg.entitlements_path.strip():
                                scmd.extend([
                                    "--entitlements-xml-file",
                                    _common.format_rcodesign_entitlements_arg(Path(cfg.entitlements_path).resolve()),
                                ])
                            scmd.append(str(bin_p))
                            run_cmd(scmd, env=_common.strip_rcodesign_figment_env())
                        if check_linkage:
                            va_mod = importlib.import_module("src.verify_artifacts")
                            va_mod.verify_artifact_path(
                                bin_p,
                                require_signed=True,
                                check_linkage=True,
                                entitlements_path=cfg.entitlements_path.strip() or None,
                            )
                        delivered_bins.append(str(_deliver_aux_file(bin_p)))
                finally:
                    if secrets_dir.exists():
                        shutil.rmtree(secrets_dir, ignore_errors=True)

                outputs = {
                    "app-path": delivered_bins[0] if delivered_bins else "",
                    "app-paths": ",".join(delivered_bins),
                    "binary-path": delivered_bins[0] if delivered_bins else "",
                    "dmg-paths": "",
                    "dmg-arm64-path": "",
                    "dmg-x64-path": "",
                    "dmg-universal-path": "",
                    "dsym-paths": ",".join(dsym_paths),
                    "pkg-paths": "",
                    "xcframework-path": "",
                    "xcframework-checksum": "",
                    "homebrew-path": "",
                    "updater-archive-paths": "",
                    "channels-output": "",
                }
                for key, value in outputs.items():
                    set_github_output(key, value)
                log_info(f"Signed standalone Mach-O CLI binary ({len(delivered_bins)} file(s)).")
                return outputs

            if universal:
                if "arm64" not in staged_bins or "x64" not in staged_bins:
                    raise ValueError(
                        "universal='true' requires both arm64-binary and x64-binary inputs."
                    )
                uni_bin = lipo_universal_binary(
                    staged_bins["arm64"],
                    staged_bins["x64"],
                    work_dir / f"{slug}-universal",
                )
                dst_app = active_out_dir / f"{app_name}{norm_bext}"
                _assemble_target_bundle(uni_bin, dst_app)
                built_apps.append(("universal", dst_app))
            else:
                multi = len(staged_bins) > 1
                for arch_key in ("arm64", "x64"):
                    if arch_key not in staged_bins:
                        continue
                    variant_dir = active_out_dir / arch_key if multi else active_out_dir
                    variant_dir.mkdir(parents=True, exist_ok=True)
                    dst_app = variant_dir / f"{app_name}{norm_bext}"
                    _assemble_target_bundle(staged_bins[arch_key], dst_app)
                    built_apps.append((arch_key, dst_app))

        app_paths: list[str] = []
        dmg_paths: list[str] = []
        pkg_paths: list[str] = []
        updater_archive_paths: list[str] = []
        dmg_arm64 = ""
        dmg_x64 = ""
        dmg_universal = ""
        pkg_by_arch: dict[str, str] = {}
        dmg_by_arch: dict[str, str] = {}

        for variant, app_path in built_apps:
            if extension_entitlements:
                sign_app_bundle(
                    app_path,
                    cfg,
                    work_dir,
                    extension_entitlements=extension_entitlements,
                )
            else:
                sign_app_bundle(app_path, cfg, work_dir)
            verified = verify_app_bundle(
                app_path,
                expected_platform=PLATFORM_MACOS,
                require_code_signature=True,
            )
            va_mod = importlib.import_module("src.verify_artifacts")
            if check_linkage:
                verify_bundle_fn = getattr(va_mod, "verify_bundle", None)
                if callable(verify_bundle_fn):
                    vb_params = inspect.signature(verify_bundle_fn).parameters
                    if "check_linkage" in vb_params and "check_nested" in vb_params:
                        vb_kwargs: dict[str, object] = {
                            "check_linkage": True,
                            "check_nested": True,
                        }
                        if "require_signed" in vb_params:
                            vb_kwargs["require_signed"] = True
                        verify_bundle_fn(app_path, **vb_kwargs)
            if cfg.entitlements_path.strip():
                verify_ent_fn = getattr(va_mod, "verify_entitlements_slot", None)
                main_bin = _resolve_bundle_main_binary(app_path)
                is_entitleable_root = app_path.suffix.lower() in (".app", ".xpc", ".appex")
                if callable(verify_ent_fn) and main_bin is not None and is_entitleable_root:
                    verify_ent_fn(main_bin, cfg.entitlements_path.strip())
            log_info(
                f"Verified signed bundle {app_path.name} "
                f"({len(verified)} Mach-O binary/binaries checked)"
            )

            # Determine arch label for output filenames.
            if variant == "bundle":
                slices = {s.arch for res in verified for s in res.slices}
                if slices == {"arm64"}:
                    arch_label = "arm64"
                elif slices == {"x86_64"}:
                    arch_label = "x64"
                elif slices == {"arm64", "x86_64"}:
                    arch_label = "universal"
                else:
                    arch_label = "bundle"
            else:
                arch_label = variant

            # Copy bundle out of ephemeral ext4 staging when output_dir is requested on another mount.
            delivered_app = app_path
            if on_drvfs:
                rel_app = app_path.relative_to(active_out_dir)
                target_app = final_output_dir / rel_app
                target_app.parent.mkdir(parents=True, exist_ok=True)
                try:
                    if target_app.exists():
                        shutil.rmtree(target_app)
                    shutil.copytree(app_path, target_app, symlinks=True)
                    delivered_app = target_app
                except OSError as copy_err:
                    if build_dmg or build_pkg or build_updater_archive:
                        log_warn(
                            f"Skipped copying bundle to DrvFS ({target_app}): {copy_err}; "
                            "delivering archive/installer outputs instead."
                        )
                    else:
                        raise
            app_paths.append(str(delivered_app))

            if build_dmg:
                staged_dmg = active_out_dir / f"{slug}-macos-{arch_label}.dmg"
                create_dmg(app_path, staged_dmg, volume_name=app_name, work_dir=work_dir)

                if not cfg.is_adhoc:
                    sign_dmg_artifact(staged_dmg, cfg, work_dir)

                if cfg.notarize or cfg.notary_submission_id.strip():
                    notarize_artifact(staged_dmg, cfg, work_dir)

                final_dmg = finalize_dmg_destination(
                    staged_dmg,
                    final_output_dir=final_output_dir,
                    dmg_out=dmg_out_str,
                    total_dmgs=len(built_apps),
                    on_drvfs=on_drvfs,
                )
                dmg_paths.append(str(final_dmg))
                dmg_by_arch[arch_label] = str(final_dmg)
                if arch_label == "arm64":
                    dmg_arm64 = str(final_dmg)
                elif arch_label == "x64":
                    dmg_x64 = str(final_dmg)
                elif arch_label == "universal":
                    dmg_universal = str(final_dmg)
            elif cfg.notarize and not build_pkg:
                notarize_artifact(app_path, cfg, work_dir)

            if build_pkg:
                pkg_mod = importlib.import_module("src.pkg_builder")
                staged_pkg = active_out_dir / f"{slug}-macos-{arch_label}.pkg"
                pkg_mod.build_flat_pkg(
                    app_path,
                    staged_pkg,
                    bundle_id=bundle_id,
                    version=version,
                    install_location=pkg_install_location.strip() or "/Applications",
                    scripts_dir=pkg_scripts_dir.strip() or None,
                    distribution_title=app_name,
                    p12_file=installer_p12_file.strip() or None,
                    p12_base64=installer_p12_base64.strip() or None,
                    p12_password=installer_p12_password if installer_p12_password != "" else None,
                    notarize_opts=cfg if cfg.notarize else None,
                    work_dir=work_dir,
                )
                final_pkg = _deliver_aux_file(staged_pkg)
                pkg_paths.append(str(final_pkg))
                pkg_by_arch[arch_label] = str(final_pkg)

            if build_updater_archive:
                dist_mod = importlib.import_module("src.dist_generators")
                staged_upd = active_out_dir / f"{slug}-macos-{arch_label}.app.tar.gz"
                dist_mod.build_updater_archive(app_path, staged_upd)
                final_upd = _deliver_aux_file(staged_upd)
                updater_archive_paths.append(str(final_upd))

        xcfw_path = ""
        xcfw_checksum = ""
        if build_xcframework:
            if not xcframework_slices.strip():
                raise ValueError(
                    "build-xcframework='true' requires xcframework-slices (e.g. macos-arm64=/path/libfoo.a)."
                )
            xcfw_mod = importlib.import_module("src.xcframework_builder")
            xcfw_res = xcfw_mod.build_xcframework(
                xcframework_name.strip() or app_name,
                xcframework_slices,
                active_out_dir,
                headers_dir=xcframework_headers.strip() or None,
                modulemap_path=xcframework_modulemap.strip() or None,
                sign_fn=lambda target_p: sign_xcframework_bundle(target_p, cfg, work_dir)
                if target_p.is_dir()
                else None,
            )
            staged_xcfw_zip = Path(xcfw_res["xcframework_zip"])
            final_xcfw_zip = _deliver_aux_file(staged_xcfw_zip)
            xcfw_path = str(final_xcfw_zip)
            xcfw_checksum = str(xcfw_res.get("checksum", ""))

        homebrew_path = ""
        if generate_homebrew:
            dist_mod = importlib.import_module("src.dist_generators")
            rb_out = active_out_dir / f"{slug.lower()}.rb"
            prefer_pkg = bool(pkg_by_arch) and (not dmg_by_arch or norm_btype != "app")
            if prefer_pkg:
                arm_art = pkg_by_arch.get("arm64") or pkg_by_arch.get("universal") or pkg_by_arch.get("bundle")
                x64_art = pkg_by_arch.get("x64")
                art_type = "pkg"
            else:
                arm_art = dmg_by_arch.get("arm64") or dmg_by_arch.get("universal") or dmg_by_arch.get("bundle")
                x64_art = dmg_by_arch.get("x64")
                art_type = "app"
            if arm_art or x64_art:
                dist_mod.generate_homebrew_cask(
                    app_name=app_name,
                    version=version,
                    url_arm64=homebrew_url_arm64.strip(),
                    url_x64=homebrew_url_x64.strip(),
                    artifact_arm64_path=arm_art,
                    artifact_x64_path=x64_art,
                    homepage=homebrew_homepage.strip(),
                    desc=homebrew_desc.strip(),
                    bundle_id=bundle_id,
                    artifact_type=art_type,
                    artifact_name=f"{app_name}{norm_bext}" if art_type == "app" else Path(arm_art or x64_art or "").name,
                    min_macos=min_macos_version,
                    output_path=rb_out,
                )
            else:
                dist_mod.generate_homebrew_formula(
                    name=app_name,
                    version=version,
                    binary_name=slug.lower(),
                    url_arm64=homebrew_url_arm64.strip(),
                    url_x64=homebrew_url_x64.strip(),
                    artifact_arm64_path=arm64_binary.strip() or None,
                    artifact_x64_path=x64_binary.strip() or None,
                    homepage=homebrew_homepage.strip(),
                    desc=homebrew_desc.strip(),
                    output_path=rb_out,
                )
            homebrew_path = str(_deliver_aux_file(rb_out))

        channel_artifacts: dict[str, list[str]] = {}
        if parsed_channels:
            if "developer-id" in parsed_channels:
                channel_artifacts["developer-id"] = list(dmg_paths)
            if "app-store" in parsed_channels:
                channel_artifacts["app-store"] = list(pkg_paths)

        outputs = {
            "app-path": app_paths[0] if app_paths else "",
            "app-paths": ",".join(app_paths),
            "dmg-paths": ",".join(dmg_paths),
            "dmg-arm64-path": dmg_arm64,
            "dmg-x64-path": dmg_x64,
            "dmg-universal-path": dmg_universal,
            "dsym-paths": ",".join(dsym_paths),
            "pkg-paths": ",".join(pkg_paths),
            "xcframework-path": xcfw_path,
            "xcframework-checksum": xcfw_checksum,
            "homebrew-path": homebrew_path,
            "updater-archive-paths": ",".join(updater_archive_paths),
            "channels-output": json.dumps(channel_artifacts, sort_keys=True) if channel_artifacts else "",
        }
        for key, value in outputs.items():
            set_github_output(key, value)

        # Append optional collapsible companion signposting to $GITHUB_STEP_SUMMARY.
        summary_artifacts = [
            *dmg_paths,
            *pkg_paths,
            *([xcfw_path] if xcfw_path else []),
            *updater_archive_paths,
            *dsym_paths,
            *(app_paths if not (dmg_paths or pkg_paths) else []),
        ]
        if summary_artifacts and os.environ.get("GITHUB_STEP_SUMMARY", "").strip():
            try:
                signpost_mod = importlib.import_module("src.signpost")
                signpost_mod.append_step_summary_signpost(summary_artifacts)
            except Exception as sp_err:
                log_warn(f"Skipped step summary signpost: {sp_err}")

        log_info(
            f"Packaging complete: {len(app_paths)} bundle(s), {len(dmg_paths)} .dmg, "
            f"{len(pkg_paths)} .pkg, {len(dsym_paths)} .dSYM.zip, "
            f"{len(updater_archive_paths)} updater archive(s)."
        )
        return outputs
    finally:
        if on_drvfs and stage_root.exists():
            shutil.rmtree(stage_root, ignore_errors=True)


def run() -> None:
    """Entry point invoked by `python -m src.cli package`."""
    _asc_env = resolve_appstore_env_credentials()
    p12_base64 = get_input("p12-base64", "") or _asc_env["p12_base64"]
    _raw_pw = get_input("p12-password", "")
    p12_password = _raw_pw if _raw_pw != "" else _asc_env["p12_password"]
    asc_private_key = get_input("app-store-connect-private-key", "") or _asc_env["asc_private_key"]
    installer_p12_base64 = get_input("installer-p12-base64", "")
    installer_p12_password = get_input("installer-p12-password", "")
    for secret_val in (
        p12_base64,
        p12_password,
        asc_private_key,
        installer_p12_base64,
        installer_p12_password,
    ):
        _mask_secret(secret_val)

    signing_cfg = SigningConfig(
        identity=get_input("codesign-identity", "adhoc"),
        p12_file=get_input("p12-file", ""),
        p12_base64=p12_base64,
        p12_password=p12_password,
        cert_sha1=get_input("cert-sha1", ""),
        windows_cert_thumbprint=get_input("windows-cert-thumbprint", ""),
        entitlements_path=get_input("entitlements-path", ""),
        notarize=get_bool_input("notarize", False),
        notary_submission_id=get_input("notary-submission-id", ""),
        timestamp_url=get_input("timestamp-url", ""),
        asc_key_id=get_input("app-store-connect-key-id", "") or _asc_env["asc_key_id"],
        asc_issuer_id=get_input("app-store-connect-issuer-id", "") or _asc_env["asc_issuer_id"],
        asc_private_key=asc_private_key,
    )
    try:
        package_macos(
            app_name=get_input("app-name", ""),
            bundle_id=get_input("bundle-id", ""),
            version=get_input("version", "1.0.0"),
            short_version=get_input("short-version", ""),
            min_macos_version=get_input("min-macos-version", "13.0"),
            bundle_type=get_input("bundle-type", "app"),
            bundle_extension=get_input("bundle-extension", ""),
            arm64_binary=get_input("arm64-binary", ""),
            x64_binary=get_input("x64-binary", ""),
            universal=get_bool_input("universal", False),
            app_bundle=get_input("app-bundle", ""),
            jvm_jars_dir=get_input("jvm-jars-dir", ""),
            main_class=get_input("main-class", ""),
            main_jar=get_input("main-jar", ""),
            jdk_version=get_input("jdk-version", "21"),
            jdk_modules=get_input("jdk-modules", "java.base,java.desktop,java.logging,jdk.unsupported"),
            jvm_options=get_input("jvm-options", ""),
            jvm_arch=get_input("jvm-arch", "arm64"),
            icon_path=get_input("icon-path", ""),
            info_plist_path=get_input("info-plist-path", ""),
            info_plist_extra=get_input("info-plist-extra", ""),
            resources_dir=get_input("resources-dir", ""),
            frameworks_dir=get_input("frameworks-dir", ""),
            strip_symbols=get_bool_input("strip-symbols", True),
            extract_dsym=get_bool_input("extract-dsym", False),
            check_linkage=get_bool_input("check-linkage", True),
            signing_cfg=signing_cfg,
            output_dir=get_input("output-dir", "dist-macos"),
            dmg_out=get_input("dmg-out", ""),
            build_dmg=get_bool_input("build-dmg", True),
            build_pkg=get_bool_input("build-pkg", False),
            channels=get_input("channels", ""),
            pkg_install_location=get_input("pkg-install-location", "/Applications"),
            pkg_scripts_dir=get_input("pkg-scripts-dir", ""),
            installer_p12_file=get_input("installer-p12-file", ""),
            installer_p12_base64=installer_p12_base64,
            installer_p12_password=installer_p12_password,
            build_xcframework=get_bool_input("build-xcframework", False),
            xcframework_name=get_input("xcframework-name", ""),
            xcframework_slices=get_input("xcframework-slices", ""),
            xcframework_headers=get_input("xcframework-headers", ""),
            xcframework_modulemap=get_input("xcframework-modulemap", ""),
            generate_homebrew=get_bool_input("generate-homebrew", False),
            homebrew_url_arm64=get_input("homebrew-url-arm64", ""),
            homebrew_url_x64=get_input("homebrew-url-x64", ""),
            homebrew_homepage=get_input("homebrew-homepage", ""),
            homebrew_desc=get_input("homebrew-desc", ""),
            build_updater_archive=get_bool_input("build-updater-archive", False),
            cache_dir=get_input("cache-dir", "") or os.environ.get("MACOS_CROSS_LOCAL_CACHE_DIR", "").strip() or None,
        )
    except Exception as exc:
        log_error(str(exc))
        raise SystemExit(1) from exc

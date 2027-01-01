"""Clean-Room headless `xcodebuild` & `xcrun` compatibility shim for non-macOS hosts.

Supports:
  1. `xcodebuild -version` / `-showsdks` metadata probes (used by Kotlin Gradle Plugin & CMake).
  2. `xcodebuild -create-xcframework -library <lib> [-headers <dir>] ... -output <out.xcframework>`.
  3. Headless SwiftPM synthetic package compilation (`Package.swift` + `Sources/<Target>`) invoked
     by Kotlin Multiplatform 2.5+ `BuildSPMSwiftExportPackage` (`TARGET_BUILD_DIR` + `BUILT_PRODUCTS_DIR`).
  4. `xcrun` SDK path/version lookup (`--sdk <name> --show-sdk-path` / `--show-sdk-version` / `--find`)
     and transparent tool forwarding.
"""

from __future__ import annotations

import os
import plistlib
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Sequence

from src.common import find_llvm_tool, log_info, log_warn, which_linux_tool
from src.verify_artifacts import (
    AR_MAGIC,
    PLATFORM_IOS,
    PLATFORM_IOSSIMULATOR,
    PLATFORM_MACOS,
    PLATFORM_TVOS,
    PLATFORM_TVOSSIMULATOR,
    PLATFORM_VISIONOS,
    PLATFORM_VISIONOSSIMULATOR,
    PLATFORM_WATCHOS,
    PLATFORM_WATCHOSSIMULATOR,
    verify_macho,
)

XCODE_SHIM_VERSION = "16.4"
XCODE_SHIM_BUILD = "16F6"

_SDK_ENV_MAP: dict[str, tuple[str, str]] = {
    "macosx": ("MACOSX_SDKROOT", "14.0"),
    "iphoneos": ("IPHONEOS_SDKROOT", "18.0"),
    "iphonesimulator": ("IPHONESIMULATOR_SDKROOT", "18.0"),
    "watchos": ("WATCHOS_SDKROOT", "10.2"),
    "watchsimulator": ("WATCHSIMULATOR_SDKROOT", "10.2"),
    "appletvos": ("APPLETVOS_SDKROOT", "17.0"),
    "appletvsimulator": ("APPLETVSIMULATOR_SDKROOT", "17.0"),
    "xros": ("XROS_SDKROOT", "2.0"),
    "xrsimulator": ("XRSIMULATOR_SDKROOT", "2.0"),
}


def _resolve_sdk_root(sdk_name: str) -> Path | None:
    key = sdk_name.strip().lower()
    for prefix, (env_var, _) in _SDK_ENV_MAP.items():
        if key == prefix or key.startswith(prefix):
            val = os.environ.get(env_var, "").strip()
            if val and Path(val).is_dir():
                return Path(val)
    fallback = os.environ.get("SDKROOT", "").strip()
    if fallback and Path(fallback).is_dir():
        return Path(fallback)
    return None


def _read_sdk_version(sdk_root: Path | None, default: str = "18.0") -> str:
    if sdk_root is None:
        return default
    import json

    sjson = sdk_root / "SDKSettings.json"
    if sjson.is_file():
        try:
            ver = str(json.loads(sjson.read_text(encoding="utf-8")).get("Version", "")).strip()
            if ver:
                return ver
        except Exception:
            pass
    splist = sdk_root / "SDKSettings.plist"
    if splist.is_file():
        try:
            ver = str(plistlib.loads(splist.read_bytes()).get("Version", "")).strip()
            if ver:
                return ver
        except Exception:
            pass
    return default


def _split_balanced_calls(text: str, token: str) -> list[str]:
    blocks: list[str] = []
    idx = 0
    while True:
        pos = text.find(token, idx)
        if pos < 0:
            break
        paren_start = text.find("(", pos)
        if paren_start < 0:
            break
        depth = 0
        in_str = False
        esc = False
        end_pos = paren_start
        for i in range(paren_start, len(text)):
            ch = text[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    end_pos = i
                    break
        blocks.append(text[paren_start + 1 : end_pos])
        idx = end_pos + 1
    return blocks


def parse_spm_manifest_dependencies(package_swift: Path) -> dict[str, list[str]]:
    """Extract `.target(name: ..., dependencies: [...])` dependency edges from a `Package.swift` manifest."""
    src = package_swift.read_text(encoding="utf-8")
    deps_map: dict[str, list[str]] = {}
    for block in _split_balanced_calls(src, ".target"):
        m_name = re.search(r'name\s*:\s*"([^"]+)"', block)
        if not m_name:
            continue
        t_name = m_name.group(1)
        # Exclude nested `.target(name: "X", condition: ...)` dependency expressions
        if re.search(r"\bcondition\s*:", block) and "dependencies" not in block:
            continue
        dep_idx = block.find("dependencies")
        t_deps: list[str] = []
        if dep_idx >= 0:
            br_start = block.find("[", dep_idx)
            if br_start >= 0:
                depth = 0
                br_end = br_start
                for i in range(br_start, len(block)):
                    if block[i] == "[":
                        depth += 1
                    elif block[i] == "]":
                        depth -= 1
                        if depth == 0:
                            br_end = i
                            break
                dep_body = block[br_start + 1 : br_end]
                for s_match in re.finditer(r'"([^"]+)"', dep_body):
                    val = s_match.group(1)
                    # Filter out platform literals inside `.when(platforms: [...])`
                    if val.startswith(".") or val in ("iOS", "macOS", "tvOS", "watchOS", "visionOS"):
                        continue
                    if val != t_name and val not in t_deps:
                        t_deps.append(val)
        deps_map[t_name] = t_deps
    return deps_map


def _toposort_targets(target_names: Sequence[str], deps_map: dict[str, list[str]]) -> list[str]:
    known = set(target_names)
    visited: set[str] = set()
    temp: set[str] = set()
    order: list[str] = []

    def _visit(node: str) -> None:
        if node in visited or node not in known:
            return
        if node in temp:
            return
        temp.add(node)
        for dep in deps_map.get(node, []):
            if dep in known:
                _visit(dep)
        temp.remove(node)
        visited.add(node)
        order.append(node)

    for name in target_names:
        _visit(name)
    return order


def _detect_spm_platform(destination: str, sdk_arg: str, build_settings: dict[str, str]) -> tuple[str, bool]:
    dest_l = destination.lower()
    sdk_l = sdk_arg.lower()
    dep_key = build_settings.get("DEPLOYMENT_TARGET_SETTING_NAME", "").upper()
    is_sim = "simulator" in dest_l or "simulator" in sdk_l
    if "macos" in dest_l or "macosx" in sdk_l or dep_key == "MACOSX_DEPLOYMENT_TARGET":
        return "macos", False
    if "tvos" in dest_l or "appletv" in sdk_l or dep_key == "TVOS_DEPLOYMENT_TARGET":
        return "tvos", is_sim
    if "watchos" in dest_l or "watch" in sdk_l or dep_key == "WATCHOS_DEPLOYMENT_TARGET":
        return "watchos", is_sim
    if "visionos" in dest_l or "xros" in dest_l or "xr" in sdk_l or dep_key == "XROS_DEPLOYMENT_TARGET":
        return "visionos", is_sim
    return "ios", is_sim


def _resolve_platform_compilers(
    platform: str,
    is_sim: bool,
    arch: str,
    deploy_target: str,
) -> tuple[list[str], list[str], str]:
    """Return `(clang_base_cmd, swiftc_base_cmd, module_triple_stem)` for the requested Apple target."""
    norm_arch = "x86_64" if arch in ("x86_64", "x64", "amd64") else "arm64"
    wrapper_arch = "x64" if norm_arch == "x86_64" else "arm64"

    if platform == "macos":
        c_wrap = which_linux_tool(f"macos-{wrapper_arch}-clang")
        s_wrap = which_linux_tool(f"macos-{wrapper_arch}-swiftc")
        eff_dep = deploy_target or os.environ.get("MACOSX_DEPLOYMENT_TARGET", "14.0")
        triple_stem = f"{norm_arch}-apple-macos"
        sdk = _resolve_sdk_root("macosx")
        c_cmd = [c_wrap] if c_wrap else [find_llvm_tool("clang") or "clang", "-target", f"{norm_arch}-apple-macos{eff_dep}"] + (["-isysroot", str(sdk)] if sdk else [])
        s_cmd = [s_wrap] if s_wrap else [which_linux_tool("swiftc") or "swiftc", "-target", f"{norm_arch}-apple-macos{eff_dep}"] + (["-sdk", str(sdk)] if sdk else [])
        return c_cmd, s_cmd, triple_stem

    sim_mid = "-sim" if is_sim else ""
    c_wrap = which_linux_tool(f"{platform}{sim_mid}-{wrapper_arch}-clang")
    s_wrap = which_linux_tool(f"{platform}{sim_mid}-{wrapper_arch}-swiftc")

    llvm_sys_map = {
        "ios": ("ios", "iphoneos", "iphonesimulator", "18.0"),
        "tvos": ("tvos", "appletvos", "appletvsimulator", "17.0"),
        "watchos": ("watchos", "watchos", "watchsimulator", "10.2"),
        "visionos": ("xros", "xros", "xrsimulator", "2.0"),
    }
    llvm_sys, dev_sdk_key, sim_sdk_key, def_dep = llvm_sys_map.get(platform, ("ios", "iphoneos", "iphonesimulator", "18.0"))
    eff_dep = deploy_target or def_dep
    suffix = "-simulator" if is_sim else ""
    triple = f"{norm_arch}-apple-{llvm_sys}{eff_dep}{suffix}"
    triple_stem = f"{norm_arch}-apple-{llvm_sys}{suffix}"
    sdk = _resolve_sdk_root(sim_sdk_key if is_sim else dev_sdk_key)

    if c_wrap:
        c_cmd = [c_wrap, f"-target", triple]
    else:
        c_cmd = [find_llvm_tool("clang") or "clang", "-target", triple]
        if sdk:
            c_cmd.extend(["-isysroot", str(sdk)])

    if s_wrap:
        s_cmd = [s_wrap, "-target", triple]
    else:
        s_cmd = [which_linux_tool("swiftc") or "swiftc", "-target", triple]
        if sdk:
            s_cmd.extend(["-sdk", str(sdk)])

    return c_cmd, s_cmd, triple_stem


def _build_spm_package(
    package_root: Path,
    *,
    destination: str,
    sdk_arg: str,
    build_settings: dict[str, str],
) -> int:
    package_swift = package_root / "Package.swift"
    sources_root = package_root / "Sources"
    if not package_swift.is_file() or not sources_root.is_dir():
        raise RuntimeError(f"Package.swift or Sources/ missing in {package_root}")

    target_build_dir = Path(build_settings.get("TARGET_BUILD_DIR") or (package_root / ".build/o"))
    built_products_dir = Path(build_settings.get("BUILT_PRODUCTS_DIR") or (package_root / ".build/interfaces"))
    target_build_dir.mkdir(parents=True, exist_ok=True)
    built_products_dir.mkdir(parents=True, exist_ok=True)

    archs_raw = build_settings.get("ARCHS", "arm64").split()
    arch = archs_raw[0] if archs_raw else "arm64"
    cfg = build_settings.get("CONFIGURATION", "Release").strip()
    dep_setting = build_settings.get("DEPLOYMENT_TARGET_SETTING_NAME", "").strip()
    deploy_ver = build_settings.get(dep_setting, "").strip() if dep_setting else ""

    platform, is_sim = _detect_spm_platform(destination, sdk_arg, build_settings)
    clang_base, swiftc_base, triple_stem = _resolve_platform_compilers(platform, is_sim, arch, deploy_ver)

    pkg_src = package_swift.read_text(encoding="utf-8")
    m_pkg = re.search(r'Package\s*\(\s*name\s*:\s*"([^"]+)"', pkg_src)
    spm_package_name = (m_pkg.group(1).strip() if m_pkg else package_root.name) or "SwiftExportPackage"
    deps_map = parse_spm_manifest_dependencies(package_swift)
    target_dirs = sorted([d for d in sources_root.iterdir() if d.is_dir()], key=lambda p: p.name)
    c_targets: list[str] = []
    swift_targets: list[str] = []
    for td in target_dirs:
        if list(td.rglob("*.swift")):
            swift_targets.append(td.name)
        else:
            c_targets.append(td.name)

    ordered_names = _toposort_targets(c_targets + swift_targets, deps_map)

    c_include_dirs: list[Path] = []
    modulemap_files: list[Path] = []
    for t_name in ordered_names:
        inc_d = sources_root / t_name / "include"
        if inc_d.is_dir():
            c_include_dirs.append(inc_d)
            mm = inc_d / "module.modulemap"
            if mm.is_file():
                modulemap_files.append(mm)
        mm_root = sources_root / t_name / "module.modulemap"
        if mm_root.is_file() and mm_root not in modulemap_files:
            c_include_dirs.append(sources_root / t_name)
            modulemap_files.append(mm_root)

    opt_c = "-O2" if cfg.lower() == "release" else "-O0"
    opt_swift = "-O" if cfg.lower() == "release" else "-Onone"
    other_swift_flags = shlex.split(build_settings.get("OTHER_SWIFT_FLAGS", ""))

    for t_name in ordered_names:
        td = sources_root / t_name
        swift_files = sorted(str(p) for p in td.rglob("*.swift"))
        out_obj = target_build_dir / f"{t_name}.o"

        if not swift_files:
            c_files = sorted(p for p in td.rglob("*") if p.is_file() and p.suffix.lower() in (".c", ".m", ".mm", ".cpp"))
            if not c_files:
                stub_c = target_build_dir / f"_{t_name}_empty.c"
                stub_c.write_text("int __apple_cross_spm_stub_" + re.sub(r"[^A-Za-z0-9_]", "_", t_name) + "(void) { return 0; }\n", encoding="utf-8")
                c_files = [stub_c]
            inc_flags = [f"-I{inc}" for inc in c_include_dirs]
            if len(c_files) == 1:
                cmd = [*clang_base, opt_c, *inc_flags, "-c", str(c_files[0]), "-o", str(out_obj)]
                log_info(f"[xcodebuild-shim] Compiling C target {t_name} -> {out_obj.name}")
                subprocess.run(cmd, check=True)
            else:
                part_objs: list[Path] = []
                for idx, cf in enumerate(c_files):
                    po = target_build_dir / f".{t_name}_{idx}.o"
                    subprocess.run([*clang_base, opt_c, *inc_flags, "-c", str(cf), "-o", str(po)], check=True)
                    part_objs.append(po)
                ld_bin = find_llvm_tool("ld64.lld") or "ld64.lld"
                subprocess.run([ld_bin, "-r", "-arch", "x86_64" if arch in ("x86_64", "x64") else "arm64", *[str(p) for p in part_objs], "-o", str(out_obj)], check=True)
                for po in part_objs:
                    po.unlink(missing_ok=True)
        else:
            swiftmod_dir = built_products_dir / f"{t_name}.swiftmodule"
            swiftmod_dir.mkdir(parents=True, exist_ok=True)
            mod_out = swiftmod_dir / f"{triple_stem}.swiftmodule"

            xcc_flags: list[str] = []
            for inc in c_include_dirs:
                xcc_flags.extend(["-Xcc", f"-I{inc}"])
            for mm in modulemap_files:
                xcc_flags.extend(["-Xcc", f"-fmodule-map-file={mm}"])

            cmd = [
                *swiftc_base,
                opt_swift,
                "-whole-module-optimization",
                "-parse-as-library",
                "-package-name",
                spm_package_name,
                "-module-name",
                t_name,
                "-I",
                str(built_products_dir),
                *xcc_flags,
                *other_swift_flags,
                "-emit-object",
                "-o",
                str(out_obj),
                "-emit-module",
                "-emit-module-path",
                str(mod_out),
                *swift_files,
            ]
            log_info(f"[xcodebuild-shim] Compiling Swift target {t_name} ({len(swift_files)} file(s)) -> {out_obj.name}")
            subprocess.run(cmd, check=True)

            norm_arch = "x86_64" if arch in ("x86_64", "x64") else "arm64"
            arch_alias = swiftmod_dir / f"{norm_arch}.swiftmodule"
            if mod_out.is_file() and not arch_alias.exists():
                shutil.copy2(mod_out, arch_alias)

    return 0


def _scan_ar_bytes_meta(ar_bytes: bytes) -> tuple[list[str], int | None]:
    import struct
    archs: list[str] = []
    plat_code: int | None = None
    pos = 8
    while pos + 60 <= len(ar_bytes):
        name_field = ar_bytes[pos : pos + 16].decode("latin1", errors="ignore")
        size_str = ar_bytes[pos + 48 : pos + 58].decode("latin1", errors="ignore").strip()
        pos += 60
        try:
            msize = int(size_str)
        except ValueError:
            break
        body = ar_bytes[pos : pos + msize]
        pos += msize + (msize % 2)
        if name_field.startswith("#1/"):
            try:
                nlen = int(name_field[3:].strip())
                body = body[nlen:]
            except ValueError:
                pass
        if len(body) >= 32 and body[:4] in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"):
            le = body[:4] == b"\xcf\xfa\xed\xfe"
            e = "<" if le else ">"
            cputype, _, _, ncmds, _ = struct.unpack_from(f"{e}IIIII", body, 4)
            arch_name = "arm64" if cputype == 0x0100000C else ("x86_64" if cputype == 0x01000007 else "arm64")
            if arch_name not in archs:
                archs.append(arch_name)
            cpos = 32
            for _ in range(ncmds):
                if cpos + 8 > len(body):
                    break
                cmd, cmdsize = struct.unpack_from(f"{e}II", body, cpos)
                if cmd == 0x32 and cpos + 16 <= len(body):
                    plat_code = struct.unpack_from(f"{e}I", body, cpos + 8)[0]
                    break
                if cmd == 0x24:
                    plat_code = PLATFORM_MACOS
                    break
                if cmd == 0x25:
                    plat_code = PLATFORM_IOS
                    break
                if cmdsize < 8:
                    break
                cpos += cmdsize
            if plat_code is not None:
                break
    return archs, plat_code


def _extract_fat_ar_slices(raw: bytes) -> list[bytes] | None:
    import struct
    if len(raw) < 8:
        return None
    magic_be = struct.unpack_from(">I", raw, 0)[0]
    if magic_be not in (0xCAFEBABE, 0xCAFEBABF):
        return None
    nfat = struct.unpack_from(">I", raw, 4)[0]
    if nfat == 0 or nfat > 16:
        return None
    is64 = magic_be == 0xCAFEBABF
    stride = 32 if is64 else 20
    if 8 + nfat * stride > len(raw):
        return None
    slices: list[bytes] = []
    for idx in range(nfat):
        off = 8 + idx * stride
        if is64:
            _, _, s_off, s_sz, _, _ = struct.unpack_from(">IIQQII", raw, off)
        else:
            _, _, s_off, s_sz, _ = struct.unpack_from(">IIIII", raw, off)
        sb = raw[s_off : s_off + s_sz]
        if not sb.startswith(b"!<arch>\n"):
            return None
        slices.append(sb)
    return slices


def _inspect_library_slice_meta(lib_path: Path) -> tuple[list[str], str, str | None]:
    """Return `(archs, platform_str, platform_variant)` for a Mach-O, thin `.a`, or fat Universal2 `.a`."""
    raw = lib_path.read_bytes()
    plat_code: int | None = None
    archs: list[str] = []

    if raw[:8] == AR_MAGIC:
        archs, plat_code = _scan_ar_bytes_meta(raw)
    else:
        fat_ars = _extract_fat_ar_slices(raw)
        if fat_ars is not None:
            for sb in fat_ars:
                s_archs, s_plat = _scan_ar_bytes_meta(sb)
                for a in s_archs:
                    if a not in archs:
                        archs.append(a)
                if plat_code is None and s_plat is not None:
                    plat_code = s_plat
        else:
            res = verify_macho(lib_path, require_code_signature=False)
            archs = list(res.archs)
            for sl in res.slices:
                if sl.build_platform is not None:
                    plat_code = sl.build_platform
                    break

    if not archs:
        archs = ["arm64"]

    plat_map: dict[int | None, tuple[str, str | None]] = {
        PLATFORM_MACOS: ("macos", None),
        PLATFORM_IOS: ("ios", None),
        PLATFORM_IOSSIMULATOR: ("ios", "simulator"),
        PLATFORM_TVOS: ("tvos", None),
        PLATFORM_TVOSSIMULATOR: ("tvos", "simulator"),
        PLATFORM_WATCHOS: ("watchos", None),
        PLATFORM_WATCHOSSIMULATOR: ("watchos", "simulator"),
        PLATFORM_VISIONOS: ("xros", None),
        PLATFORM_VISIONOSSIMULATOR: ("xros", "simulator"),
    }
    p_str, p_var = plat_map.get(plat_code, ("ios", None))
    return archs, p_str, p_var


def _create_xcframework(argv: Sequence[str]) -> int:
    libs: list[tuple[Path, Path | None]] = []
    out_dir: Path | None = None
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in ("-library", "-framework") and i + 1 < len(argv):
            lp = Path(argv[i + 1]).resolve()
            hdr: Path | None = None
            if i + 3 < len(argv) and argv[i + 2] == "-headers":
                hdr = Path(argv[i + 3]).resolve()
                i += 4
            else:
                i += 2
            libs.append((lp, hdr))
        elif arg == "-output" and i + 1 < len(argv):
            out_dir = Path(argv[i + 1]).resolve()
            i += 2
        else:
            i += 1

    if out_dir is None or not libs:
        raise ValueError("xcodebuild -create-xcframework requires -library/-framework and -output")

    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    avail_libs: list[dict[str, object]] = []
    for lp, hdr in libs:
        archs, p_str, p_var = _inspect_library_slice_meta(lp)
        slice_id = f"{p_str}-{'_'.join(sorted(archs))}" + (f"-{p_var}" if p_var else "")
        s_dir = out_dir / slice_id
        s_dir.mkdir(parents=True, exist_ok=True)
        if lp.is_dir():
            shutil.copytree(lp, s_dir / lp.name, symlinks=True)
        else:
            shutil.copy2(lp, s_dir / lp.name)
        entry: dict[str, object] = {
            "BinaryPath": lp.name,
            "LibraryIdentifier": slice_id,
            "LibraryPath": lp.name,
            "SupportedArchitectures": sorted(archs),
            "SupportedPlatform": p_str,
        }
        if p_var:
            entry["SupportedPlatformVariant"] = p_var
        if hdr and hdr.is_dir():
            shutil.copytree(hdr, s_dir / "Headers", dirs_exist_ok=True)
            entry["HeadersPath"] = "Headers"
        avail_libs.append(entry)

    plist_data = {
        "AvailableLibraries": avail_libs,
        "CFBundlePackageType": "XFWK",
        "XCFrameworkFormatVersion": "1.0",
    }
    (out_dir / "Info.plist").write_bytes(plistlib.dumps(plist_data, fmt=plistlib.FMT_XML, sort_keys=True))
    log_info(f"[xcodebuild-shim] Created XCFramework at {out_dir} ({len(avail_libs)} slice(s))")
    return 0


def _list_xcode_project(args: Sequence[str]) -> int:
    import json
    from src.xcodeproj_builder import parse_pbxproj, parse_xcproj_to_pbx

    proj_arg = ""
    as_json = "-json" in args
    i = 0
    while i < len(args):
        if args[i] == "-project" and i + 1 < len(args):
            proj_arg = args[i + 1]
            i += 2
            continue
        i += 1
    cwd = Path.cwd()
    proj_dir: Path | None = Path(proj_arg) if proj_arg else None
    if proj_dir is None:
        cands = sorted(cwd.glob("*.xcodeproj"))
        if cands:
            proj_dir = cands[0]
    if proj_dir is None or not proj_dir.is_dir():
        log_warn(f"[xcodebuild-shim] No .xcodeproj found for -list in {cwd}")
        return 1
    pbx_p = proj_dir / "project.pbxproj"
    if not pbx_p.is_file() and (proj_dir / "project.xcproj").is_file():
        pbx_p = proj_dir / "project.xcproj"
    targets: list[str] = []
    configs: list[str] = []
    if pbx_p.is_file():
        try:
            raw_proj = parse_xcproj_to_pbx(pbx_p.read_bytes()) if pbx_p.suffix == '.xcproj' else parse_pbxproj(pbx_p.read_bytes())
            objs_map = raw_proj.get('objects', {}) if isinstance(raw_proj, dict) else {}
            seen_t: set[str] = set()
            seen_c: set[str] = set()
            for obj in objs_map.values():
                if not isinstance(obj, dict):
                    continue
                isa = str(obj.get("isa", ""))
                if isa in ("PBXNativeTarget", "PBXAggregateTarget", "PBXLegacyTarget"):
                    nm = str(obj.get("name", "")).strip()
                    if nm and nm not in seen_t:
                        seen_t.add(nm)
                        targets.append(nm)
                elif isa == "XCBuildConfiguration":
                    nm = str(obj.get("name", "")).strip()
                    if nm and nm not in seen_c:
                        seen_c.add(nm)
                        configs.append(nm)
        except Exception as exc:
            log_warn(f"[xcodebuild-shim] pbxproj parse fallback during -list: {exc}")
    schemes = sorted(
        p.stem for p in proj_dir.glob("xcshareddata/xcschemes/*.xcscheme")
    )
    if not schemes and targets:
        schemes = list(targets)
    proj_name = proj_dir.stem
    if as_json:
        print(
            json.dumps(
                {
                    "project": {
                        "name": proj_name,
                        "targets": targets,
                        "configurations": configs or ["Debug", "Release"],
                        "schemes": schemes,
                    }
                },
                indent=2,
            )
        )
    else:
        lines = [f'Information about project "{proj_name}":', "    Targets:"]
        lines.extend(f"        {t}" for t in targets)
        lines.append("    Build Configurations:")
        lines.extend(f"        {c}" for c in (configs or ["Debug", "Release"]))
        lines.append("    Schemes:")
        lines.extend(f"        {s}" for s in schemes)
        print("\n".join(lines))
    return 0


def main_xcodebuild(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or "-version" in args:
        print(f"Xcode {XCODE_SHIM_VERSION}\nBuild version {XCODE_SHIM_BUILD}")
        return 0
    if "-showsdks" in args:
        for sdk_key, (env_var, def_v) in _SDK_ENV_MAP.items():
            root = _resolve_sdk_root(sdk_key)
            if root:
                ver = _read_sdk_version(root, def_v)
                print(f"{sdk_key} {ver} -sdk {sdk_key}{ver} ({root})")
        return 0
    if "-create-xcframework" in args:
        return _create_xcframework(args)
    if "-list" in args:
        return _list_xcode_project(args)

    destination = ""
    sdk_arg = ""
    build_settings: dict[str, str] = {}
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-destination" and i + 1 < len(args):
            destination = args[i + 1]
            i += 2
            continue
        if a == "-sdk" and i + 1 < len(args):
            sdk_arg = args[i + 1]
            i += 2
            continue
        if a in ("-derivedDataPath", "-scheme", "-configuration", "-clonedSourcePackagesDirPath", "-arch") and i + 1 < len(args):
            if a == "-configuration":
                build_settings.setdefault("CONFIGURATION", args[i + 1])
            elif a == "-arch":
                build_settings.setdefault("ARCHS", args[i + 1])
            i += 2
            continue
        if "=" in a and not a.startswith("-"):
            k, v = a.split("=", 1)
            build_settings[k.strip()] = v
        i += 1

    cwd = Path.cwd()
    if (cwd / "Package.swift").is_file():
        return _build_spm_package(cwd, destination=destination, sdk_arg=sdk_arg, build_settings=build_settings)

    log_warn(f"[xcodebuild-shim] Unsupported xcodebuild invocation in {cwd}: {' '.join(args)}")
    return 1


def main_xcrun(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    sdk_name = "macosx"
    show_sdk_path = False
    show_sdk_version = False
    find_mode = False
    rem: list[str] = []

    i = 0
    while i < len(args):
        a = args[i]
        if a in ("--sdk", "-sdk") and i + 1 < len(args):
            sdk_name = args[i + 1]
            i += 2
        elif a == "--show-sdk-path":
            show_sdk_path = True
            i += 1
        elif a == "--show-sdk-version":
            show_sdk_version = True
            i += 1
        elif a in ("--find", "-f"):
            find_mode = True
            i += 1
        elif a in ("--log", "-l", "--verbose", "-v", "--no-cache", "-n"):
            i += 1
        else:
            rem = args[i:]
            break

    sdk_root = _resolve_sdk_root(sdk_name)
    if show_sdk_path:
        if sdk_root is None:
            return 1
        print(str(sdk_root))
        return 0
    if show_sdk_version:
        print(_read_sdk_version(sdk_root))
        return 0
    if not rem:
        return 0

    tool = rem[0]
    tool_map = {
        "libtool": find_llvm_tool("llvm-libtool-darwin") or which_linux_tool("libtool"),
        "lipo": find_llvm_tool("llvm-lipo") or which_linux_tool("lipo"),
        "ar": find_llvm_tool("llvm-ar") or which_linux_tool("ar"),
        "ranlib": find_llvm_tool("llvm-ranlib") or which_linux_tool("ranlib"),
        "strip": find_llvm_tool("llvm-strip") or which_linux_tool("strip"),
        "otool": find_llvm_tool("llvm-otool") or which_linux_tool("otool") or shutil.which("otool"),
        "install_name_tool": find_llvm_tool("llvm-install-name-tool") or which_linux_tool("install_name_tool") or shutil.which("install_name_tool"),
        "nm": find_llvm_tool("llvm-nm") or which_linux_tool("nm"),
        "clang": find_llvm_tool("clang") or which_linux_tool("clang"),
        "clang++": find_llvm_tool("clang++") or which_linux_tool("clang++"),
        "swift": which_linux_tool("swift"),
        "swiftc": which_linux_tool("swiftc"),
        "xcodebuild": which_linux_tool("xcodebuild"),
    }
    resolved = tool_map.get(tool) or which_linux_tool(tool)
    if not resolved:
        return 1
    if find_mode:
        print(resolved)
        return 0
    return subprocess.call([resolved, *rem[1:]])


if __name__ == "__main__":
    prog = Path(sys.argv[0]).stem.lower()
    if "xcrun" in prog or (len(sys.argv) > 1 and sys.argv[1] == "--xcrun-mode"):
        extra = sys.argv[2:] if (len(sys.argv) > 1 and sys.argv[1] == "--xcrun-mode") else sys.argv[1:]
        raise SystemExit(main_xcrun(extra))
    raise SystemExit(main_xcodebuild(sys.argv[1:]))

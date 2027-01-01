"""Prebuilt macOS Homebrew bottle sysroot downloader and relocator for Linux cross-builds."""

from __future__ import annotations

import dataclasses
import json
import os
import re
import shutil
import struct
import tarfile
from pathlib import Path
from typing import Mapping, Sequence

from src.common import (
    download_file,
    find_llvm_tool,
    http_request_with_retry,
    is_github_actions,
    log_info,
    log_warn,
    register_scrub_path,
    run_cmd,
)
from src.fetch_apple_clt import sanitize_archive_path

HOMEBREW_FORMULA_API = "https://formulae.brew.sh/api/formula/{formula}.json"
GHCR_TOKEN_URL = (
    "https://ghcr.io/token?service=ghcr.io&scope=repository:homebrew/core/{formula}:pull"
)
CN_HOMEBREW_BOTTLE_MIRRORS: tuple[str, ...] = (
    "https://mirrors.tuna.tsinghua.edu.cn/homebrew-bottles",
    "https://mirrors.ustc.edu.cn/homebrew-bottles",
)


def _bottle_candidate_urls(
    blob_url: str,
    formula: str,
    tag: str,
    *,
    mirror_profile: str = "auto",
) -> list[tuple[str, bool]]:
    """Return (url, needs_ghcr_token) candidates ordered by mirror_profile."""
    profile = (
        mirror_profile.strip().lower()
        if mirror_profile and mirror_profile.strip().lower() != "auto"
        else (
            os.environ.get("APPLE_CROSS_MIRROR_PROFILE", "").strip().lower()
            or os.environ.get("MACOS_CROSS_MIRROR_PROFILE", "").strip().lower()
            or "auto"
        )
    )
    cn_candidates: list[tuple[str, bool]] = []
    if "/blobs/sha256:" in blob_url:
        digest = blob_url.split("/blobs/sha256:", 1)[1].split("?", 1)[0]
        for base in CN_HOMEBREW_BOTTLE_MIRRORS:
            cn_candidates.append(
                (f"{base}/core/{formula}/blobs/sha256:{digest}", False)
            )
    ghcr_entry = (blob_url, "ghcr.io" in blob_url)
    if profile == "cn" and cn_candidates:
        return [*cn_candidates, ghcr_entry]
    return [ghcr_entry, *cn_candidates]

BOTTLE_TAGS_BY_ARCH: dict[str, tuple[str, ...]] = {
    "arm64": (
        "arm64_tahoe",
        "arm64_sequoia",
        "arm64_sonoma",
        "arm64_ventura",
        "arm64_monterey",
        "all",
    ),
    "x86_64": (
        "tahoe",
        "sequoia",
        "sonoma",
        "ventura",
        "monterey",
        "all",
    ),
}

_REWRITE_TEXT_EXTS = frozenset({".pc", ".cmake", ".la"})
_HOMEBREW_PLACEHOLDER_RE = re.compile(
    r"@@HOMEBREW_(?:PREFIX|CELLAR|OPT|REPOSITORY)@@"
)

# Mach-O load command IDs for pure-Python dylib install-name inspection
_MH_MAGIC_64 = 0xFEEDFACF
_MH_CIGAM_64 = 0xCFFAEDFE
_LC_LOAD_DYLIB = 0x0C
_LC_ID_DYLIB = 0x0D
_LC_LOAD_WEAK_DYLIB = 0x80000018
_LC_REEXPORT_DYLIB = 0x8000001F
_DYLIB_CMDS = frozenset({_LC_LOAD_DYLIB, _LC_ID_DYLIB, _LC_LOAD_WEAK_DYLIB, _LC_REEXPORT_DYLIB})


@dataclasses.dataclass
class BrewSysrootResult:
    """Staged per-architecture Homebrew bottle sysroots for macOS cross-compilation."""

    arm64_dir: Path | None = None
    x86_64_dir: Path | None = None
    formulas: tuple[str, ...] = ()

    def pkg_config_libdir(self, arch: str) -> str:
        base = self.arm64_dir if arch == "arm64" else self.x86_64_dir
        if base is None:
            return ""
        dirs = [
            str(d)
            for d in (base / "lib" / "pkgconfig", base / "share" / "pkgconfig")
            if d.is_dir()
        ]
        return ":".join(dirs) if dirs else str(base / "lib" / "pkgconfig")


def parse_brew_deps_list(raw: str | Sequence[str]) -> list[str]:
    """Parse comma- or whitespace-separated Homebrew formula names."""
    if isinstance(raw, str):
        tokens = re.split(r"[\s,;]+", raw.strip())
    else:
        tokens = [str(item).strip() for item in raw]
    cleaned: list[str] = []
    for tok in tokens:
        name = tok.strip()
        if not name:
            continue
        if not re.match(r"^[A-Za-z0-9_.@+-]+$", name):
            raise ValueError(f"Invalid Homebrew formula name: {name!r}")
        if name not in cleaned:
            cleaned.append(name)
    return cleaned


def fetch_formula_metadata(formula: str) -> dict[str, object]:
    """Fetch official JSON metadata for a Homebrew Core formula."""
    url = HOMEBREW_FORMULA_API.format(formula=formula)
    with http_request_with_retry(url, timeout=30.0) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Unexpected Homebrew API response for {formula!r}")
    return data


def select_bottle_spec(
    formula_meta: Mapping[str, object], arch: str
) -> tuple[str, str, str]:
    """Select (tag, blob_url, sha256) from Homebrew formula metadata for `arm64` or `x86_64`."""
    if arch not in BOTTLE_TAGS_BY_ARCH:
        raise ValueError(f"Unsupported macOS bottle architecture: {arch!r}")

    bottle = formula_meta.get("bottle")
    stable = bottle.get("stable") if isinstance(bottle, dict) else None
    files = stable.get("files") if isinstance(stable, dict) else None
    if not isinstance(files, dict) or not files:
        raise ValueError(
            f"No prebuilt Homebrew bottles available for formula {formula_meta.get('name')!r}"
        )

    for tag in BOTTLE_TAGS_BY_ARCH[arch]:
        entry = files.get(tag)
        if isinstance(entry, dict) and entry.get("url") and entry.get("sha256"):
            return tag, str(entry["url"]), str(entry["sha256"]).strip().lower()

    # Fallback: match any arm64_* or non-arm64 macOS tag
    for tag, entry in files.items():
        if not isinstance(entry, dict) or not entry.get("url") or not entry.get("sha256"):
            continue
        if "linux" in tag:
            continue
        is_arm_tag = tag.startswith("arm64_")
        if (arch == "arm64" and is_arm_tag) or (arch == "x86_64" and not is_arm_tag):
            return tag, str(entry["url"]), str(entry["sha256"]).strip().lower()

    raise ValueError(
        f"No macOS {arch} bottle found for formula {formula_meta.get('name')!r}. "
        f"Available tags: {sorted(files.keys())}"
    )


def fetch_ghcr_anonymous_token(formula: str) -> str:
    """Request an anonymous pull-only GHCR bearer token for `homebrew/core/<formula>`."""
    url = GHCR_TOKEN_URL.format(formula=formula)
    with http_request_with_retry(url, timeout=30.0) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    token = str(payload.get("token") or "").strip()
    if not token:
        raise RuntimeError(f"Failed to acquire anonymous GHCR token for {formula!r}")
    return token


def _merge_tree_into_prefix(src_dir: Path, dst_dir: Path) -> None:
    """Merge extracted Homebrew formula subdir (include/lib/share) into unified sysroot prefix."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    for root, dirs, files in os.walk(src_dir, followlinks=False):
        rel_root = Path(root).relative_to(src_dir)
        target_root = dst_dir / rel_root
        target_root.mkdir(parents=True, exist_ok=True)
        for d in dirs:
            src_sub = Path(root) / d
            dst_sub = target_root / d
            if src_sub.is_symlink():
                if dst_sub.is_symlink() or dst_sub.exists():
                    if dst_sub.is_dir() and not dst_sub.is_symlink():
                        shutil.rmtree(dst_sub)
                    else:
                        dst_sub.unlink()
                os.symlink(os.readlink(src_sub), dst_sub)
            else:
                dst_sub.mkdir(parents=True, exist_ok=True)
        for f in files:
            src_f = Path(root) / f
            dst_f = target_root / f
            if dst_f.is_symlink() or dst_f.exists():
                dst_f.unlink()
            if src_f.is_symlink():
                os.symlink(os.readlink(src_f), dst_f)
            else:
                shutil.copy2(src_f, dst_f)


def rewrite_homebrew_text_placeholders(sysroot_dir: Path) -> int:
    """Rewrite @@HOMEBREW_PREFIX@@ and @@HOMEBREW_CELLAR@@ in .pc and .cmake files."""
    prefix_str = sysroot_dir.resolve().as_posix()
    cellar_str = (sysroot_dir / "Cellar").resolve().as_posix()
    opt_str = (sysroot_dir / "opt").resolve().as_posix()

    rewritten = 0
    for root, _dirs, files in os.walk(sysroot_dir, followlinks=False):
        cur = Path(root)
        for fname in files:
            fpath = cur / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            if fpath.suffix.lower() not in _REWRITE_TEXT_EXTS:
                continue
            try:
                original = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if not _HOMEBREW_PLACEHOLDER_RE.search(original):
                continue
            updated = (
                original.replace("@@HOMEBREW_PREFIX@@", prefix_str)
                .replace("@@HOMEBREW_CELLAR@@", cellar_str)
                .replace("@@HOMEBREW_OPT@@", opt_str)
                .replace("@@HOMEBREW_REPOSITORY@@", prefix_str)
            )
            if updated != original:
                if os.name != "nt":
                    try:
                        mode = fpath.stat().st_mode
                        if not (mode & 0o200):
                            os.chmod(fpath, mode | 0o200)
                    except OSError:
                        pass
                fpath.write_text(updated, encoding="utf-8")
                rewritten += 1
    return rewritten


def parse_macho_dylib_names(dylib_path: Path) -> tuple[str | None, list[str]]:
    """Read (LC_ID_DYLIB, [LC_LOAD_DYLIB...]) paths from a 64-bit Mach-O binary."""
    try:
        with open(dylib_path, "rb") as fh:
            header = fh.read(32)
            if len(header) < 32:
                return None, []
            le_magic = struct.unpack_from("<I", header, 0)[0]
            be_magic = struct.unpack_from(">I", header, 0)[0]
            if le_magic == _MH_MAGIC_64:
                endian = "<"
            elif be_magic == _MH_MAGIC_64:
                endian = ">"
            else:
                return None, []
            _magic, _cpu, _sub, _ftype, ncmds, sizeofcmds, _flags, _res = struct.unpack_from(
                f"{endian}IiiIIIII", header, 0
            )
            # Cap load-command read to 16 MiB to guard against malformed headers.
            cmds_data = fh.read(min(sizeofcmds, 16 * 1024 * 1024))
    except OSError:
        return None, []

    pos = 0
    end = len(cmds_data)
    dylib_id: str | None = None
    deps: list[str] = []

    for _ in range(ncmds):
        if pos + 8 > end:
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", cmds_data, pos)
        if cmdsize < 8 or pos + cmdsize > end:
            break
        if cmd in _DYLIB_CMDS and cmdsize >= 24:
            str_off = struct.unpack_from(f"{endian}I", cmds_data, pos + 8)[0]
            if 24 <= str_off < cmdsize:
                raw_str = cmds_data[pos + str_off : pos + cmdsize].split(b"\x00", 1)[0]
                name = raw_str.decode("utf-8", errors="ignore")
                if name:
                    if cmd == _LC_ID_DYLIB:
                        dylib_id = name
                    else:
                        deps.append(name)
        pos += cmdsize

    return dylib_id, deps


def _relocate_install_name(raw_name: str, sysroot_dir: Path) -> str:
    prefix_str = sysroot_dir.resolve().as_posix()
    cellar_str = (sysroot_dir / "Cellar").resolve().as_posix()
    opt_str = (sysroot_dir / "opt").resolve().as_posix()

    updated = (
        raw_name.replace("@@HOMEBREW_PREFIX@@", prefix_str)
        .replace("@@HOMEBREW_CELLAR@@", cellar_str)
        .replace("@@HOMEBREW_OPT@@", opt_str)
    )
    for standard_prefix in ("/opt/homebrew", "/usr/local"):
        if updated.startswith(standard_prefix + "/"):
            candidate = sysroot_dir / updated[len(standard_prefix) + 1 :]
            if candidate.exists() or candidate.is_symlink():
                updated = candidate.resolve().as_posix()
    return updated


def relocate_macho_install_names(sysroot_dir: Path) -> int:
    """Rewrite Homebrew placeholder install names in staged .dylib files via llvm-install-name-tool."""
    tool = find_llvm_tool("llvm-install-name-tool") or shutil.which("install_name_tool")
    if not tool:
        return 0

    relocated = 0
    for root, _dirs, files in os.walk(sysroot_dir, followlinks=False):
        cur = Path(root)
        for fname in files:
            if not fname.endswith(".dylib"):
                continue
            fpath = cur / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            dylib_id, deps = parse_macho_dylib_names(fpath)
            args: list[str] = [tool]
            changed = False

            if dylib_id:
                new_id = _relocate_install_name(dylib_id, sysroot_dir)
                if new_id != dylib_id:
                    args.extend(["-id", new_id])
                    changed = True

            for dep in deps:
                new_dep = _relocate_install_name(dep, sysroot_dir)
                if new_dep != dep:
                    args.extend(["-change", dep, new_dep])
                    changed = True

            if not changed:
                continue

            if os.name != "nt":
                try:
                    mode = fpath.stat().st_mode
                    if not (mode & 0o200):
                        os.chmod(fpath, mode | 0o200)
                except OSError:
                    pass
            args.append(str(fpath))
            res = run_cmd(args, check=False, capture_output=True)
            if res.returncode == 0:
                relocated += 1
            else:
                log_warn(
                    f"llvm-install-name-tool failed on {fpath.name}: {res.stderr.strip()}"
                )
    return relocated


def _extract_bottle_tarball(tar_path: Path, cellar_dir: Path) -> None:
    """Safely extract a Homebrew bottle tarball using explicit filter='tar'."""
    cellar_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tar_path, mode="r:*") as tf:
        for member in tf.getmembers():
            sanitize_archive_path(member.name)
            if member.islnk() and member.linkname:
                sanitize_archive_path(member.linkname)
        from src.common import tar_extractall_compat

        tar_extractall_compat(tf, cellar_dir)


def stage_brew_deps(
    formulas: str | Sequence[str],
    sysroot_base: Path,
    *,
    arches: Sequence[str] = ("arm64", "x86_64"),
    work_dir: Path | None = None,
    persist_cache: bool = False,
    resolve_dependencies: bool = True,
) -> BrewSysrootResult:
    """Download, verify, extract, and relocate prebuilt macOS Homebrew bottles on Linux."""
    requested = parse_brew_deps_list(formulas)
    if not requested:
        return BrewSysrootResult()

    if is_github_actions() and not persist_cache:
        register_scrub_path(sysroot_base)

    # Resolve transitive formula metadata (BFS)
    meta_by_name: dict[str, dict[str, object]] = {}
    queue = list(requested)
    while queue:
        name = queue.pop(0)
        if name in meta_by_name:
            continue
        meta = fetch_formula_metadata(name)
        meta_by_name[name] = meta
        if resolve_dependencies:
            deps = meta.get("dependencies")
            if isinstance(deps, list):
                for dep in deps:
                    dep_str = str(dep).strip()
                    if dep_str and dep_str not in meta_by_name:
                        queue.append(dep_str)

    all_formulas = tuple(meta_by_name.keys())
    dl_root = (work_dir / "brew-downloads") if work_dir is not None else (sysroot_base / ".downloads")
    dl_root.mkdir(parents=True, exist_ok=True)

    staged_dirs: dict[str, Path] = {}
    try:
        for arch in arches:
            arch_root = sysroot_base / arch
            cellar_dir = arch_root / "Cellar"
            opt_dir = arch_root / "opt"
            marker = arch_root / ".brew-sysroot-manifest.json"
            if marker.is_file():
                try:
                    prev = json.loads(marker.read_text(encoding="utf-8"))
                    if prev.get("formulas") == list(all_formulas):
                        log_info(
                            f"Reusing cached Homebrew {arch} sysroot at {arch_root} "
                            f"({len(all_formulas)} formula(s))"
                        )
                        staged_dirs[arch] = arch_root.resolve()
                        continue
                except Exception:
                    pass

            cellar_dir.mkdir(parents=True, exist_ok=True)
            opt_dir.mkdir(parents=True, exist_ok=True)

            for formula in all_formulas:
                meta = meta_by_name[formula]
                tag, blob_url, expected_sha = select_bottle_spec(meta, arch)
                tar_path = dl_root / f"{formula}-{tag}.bottle.tar.gz"
                candidates = _bottle_candidate_urls(blob_url, formula, tag)
                last_err: Exception | None = None
                for cand_url, needs_token in candidates:
                    headers: dict[str, str] = {}
                    try:
                        if needs_token:
                            token = fetch_ghcr_anonymous_token(formula)
                            headers["Authorization"] = f"Bearer {token}"
                        log_info(f"Downloading Homebrew bottle {formula} ({tag}, {arch}) from {cand_url}...")
                        download_file(
                            cand_url,
                            tar_path,
                            expected_sha256=expected_sha,
                            headers=headers,
                        )
                        last_err = None
                        break
                    except Exception as exc:
                        last_err = exc
                        tar_path.unlink(missing_ok=True)
                if last_err is not None:
                    raise last_err
                try:
                    _extract_bottle_tarball(tar_path, cellar_dir)
                finally:
                    tar_path.unlink(missing_ok=True)

                formula_cellar = cellar_dir / formula
                if formula_cellar.is_dir():
                    ver_dirs = sorted(
                        [p for p in formula_cellar.iterdir() if p.is_dir()]
                    )
                    if ver_dirs:
                        latest_ver = ver_dirs[-1]
                        opt_link = opt_dir / formula
                        if opt_link.is_symlink() or opt_link.is_file():
                            opt_link.unlink()
                        elif opt_link.is_dir():
                            shutil.rmtree(opt_link)
                        if os.name == "nt":
                            shutil.copytree(latest_ver, opt_link, symlinks=False)
                        else:
                            try:
                                os.symlink(
                                    os.path.relpath(latest_ver, opt_dir),
                                    opt_link,
                                )
                            except OSError:
                                shutil.copytree(latest_ver, opt_link, symlinks=False)
                        for subdir in ("include", "lib", "share"):
                            src_sub = latest_ver / subdir
                            if src_sub.is_dir():
                                _merge_tree_into_prefix(src_sub, arch_root / subdir)

            rewritten = rewrite_homebrew_text_placeholders(arch_root)
            relocated = relocate_macho_install_names(arch_root)
            marker.write_text(
                json.dumps({"arch": arch, "formulas": list(all_formulas)}, indent=2) + "\n",
                encoding="utf-8",
            )
            log_info(
                f"Staged Homebrew {arch} sysroot at {arch_root} "
                f"(formulas={len(all_formulas)}, text_rewrites={rewritten}, dylib_relocs={relocated})"
            )
            staged_dirs[arch] = arch_root.resolve()
    finally:
        shutil.rmtree(dl_root, ignore_errors=True)

    return BrewSysrootResult(
        arm64_dir=staged_dirs.get("arm64"),
        x86_64_dir=staged_dirs.get("x86_64"),
        formulas=all_formulas,
    )

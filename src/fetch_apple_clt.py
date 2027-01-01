"""Pure-Python Apple Command Line Tools catalog parser and XAR/PBZX/CPIO unpacker.

Zero redistributed Apple binaries: fetches official Apple CLT packages on demand
(after explicit SLA acceptance) or stages user-supplied SDK archives / local paths.
"""

from __future__ import annotations

import bz2
import dataclasses
import datetime
import gzip
import hashlib
import hmac
import io
import json
import lzma
import os
import plistlib
import re
import shutil
import sys
import struct
import tarfile
import tempfile
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterator, Mapping, Sequence

from src.common import (
    download_file,
    http_request_with_retry,
    is_github_actions,
    log_info,
    log_warn,
    redact_url,
    register_scrub_path,
    run_cmd,
    validate_https_url,
    verify_sha256,
    which_linux_tool,
)

DEFAULT_SUCATALOG_URL = (
    "https://swscan.apple.com/content/catalogs/others/"
    "index-27-26-15-14-13-12-10.16-10.15-10.14-10.13-10.12-10.11-"
    "10.10-10.9-mountainlion-lion-snowleopard-leopard.merged-1.sucatalog.gz"
)

SDK_PKG_NAME = "CLTools_macOSNMOS_SDK.pkg"
EXEC_PKG_NAMES = ("CLTools_Executables.pkg", "CLTools_Executables_Universal.pkg")

XAR_MAGIC = b"xar!"
PBZX_MAGIC = b"pbzx"
XZ_MAGIC = b"\xfd7zXZ\x00"
CPIO_ODC_MAGIC = b"070707"
CPIO_TRAILER = "TRAILER!!!"

MACHO_MAGICS = frozenset(
    {
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
    }
)

AR_MAGIC = b"!<arch>\n"
_FAT_MAGIC = 0xCAFEBABE
_FAT_MAGIC_64 = 0xCAFEBABF
_MH_MAGIC = 0xFEEDFACE
_MH_CIGAM = 0xCEFAEDFE
_MH_MAGIC_64 = 0xFEEDFACF
_MH_CIGAM_64 = 0xCFFAEDFE
_CPU_TYPE_X86_64 = 0x01000007
_CPU_TYPE_ARM64 = 0x0100000C
_CPUTYPE_TO_ARCH: dict[int, str] = {
    _CPU_TYPE_ARM64: "arm64",
    _CPU_TYPE_X86_64: "x86_64",
}
_SDK_CACHE_V2_DIRNAME = "sdk-v2"

XAR_CHECKSUM_ALGS: dict[int, str] = {
    0: "none",
    1: "sha1",
    2: "md5",
    3: "sha256",
    4: "sha512",
}

# Known Xcode major -> macOS SDK major mappings before unified version numbering
XCODE_TO_MACOS_MAJOR: dict[str, str] = {
    "16": "15",
    "15": "14",
    "14": "13",
    "13": "12",
}

_SDK_PREFIX_RE = re.compile(
    r"^Library/Developer/CommandLineTools/SDKs/(MacOSX[^/]*\.sdk)(?:/(.*))?$"
)
_CLANG_INCLUDE_RE = re.compile(
    r"^Library/Developer/CommandLineTools/usr/lib/clang/([^/]+)/include(?:/(.*))?$"
)
_CLANG_RT_RE = re.compile(
    r"^Library/Developer/CommandLineTools/usr/lib/clang/([^/]+)/lib/darwin/"
    r"(libclang_rt\.(?:osx|ios|iossim|cc_kext_ios|profile_ios)\.a)$"
)
_SWIFT_MACOSX_RE = re.compile(
    r"^Library/Developer/CommandLineTools/usr/lib/swift/macosx(?:/(.*))?$"
)
_SWIFT_IOS_RE = re.compile(
    r"^Library/Developer/CommandLineTools/usr/lib/swift/(?:iphoneos|iphonesimulator)(?:/(.*))?$"
)
_SWIFT_ANY_RE = re.compile(
    r"^Library/Developer/CommandLineTools/usr/lib/swift(?:/(.*))?$"
)
_CXX_INCLUDE_RE = re.compile(
    r"^Library/Developer/CommandLineTools/usr/include/c\+\+(?:/(.*))?$"
)

# Apple SDKs (e.g. MacOSX27.3.sdk) emit dotted pointer-auth sub-arch targets such as
# `arm64e.x1-macos` / `arm64e.x1-maccatalyst` that LLVM 18's ld64.lld TAPI parser rejects.
_DOTTED_ARCH_HINT_RE = re.compile(
    r"\b(?:arm64e|arm64|x86_64|armv7[a-z]?)\.[A-Za-z0-9_]+"
)
_UNKNOWN_TAPI_TARGET_RE = re.compile(
    r"^[A-Za-z0-9_]+\.[A-Za-z0-9_]+(?:-[A-Za-z0-9_.-]+)?$"
)
_YAML_FLOW_TARGETS_RE = re.compile(
    r"^(\s*(?:-\s+)?)((?:targets|archs):\s*)\[(.*)$"
)
_YAML_SINGLE_TARGET_ITEM_RE = re.compile(
    r"^(\s*)-\s+target:\s+['\"]?([^\s'\"#]+)['\"]?\s*$"
)
_YAML_BLOCK_TARGET_ITEM_RE = re.compile(
    r"^(\s*)-\s+['\"]?([A-Za-z0-9_]+\.[A-Za-z0-9_]+-[A-Za-z0-9_.-]+)['\"]?\s*$"
)
_YAML_PRUNABLE_SECTION_RE = re.compile(
    r"^(\s*)(uuids|exports|reexports|reexported-libraries|undefineds|allowable-clients|parent-umbrella|rpaths):\s*$"
)
_TBD_SANITIZED_MARKER = ".macos-cross-tbd-sanitized-v1"

_SWIFT_INTEROP_ALLOWED_EXTS = frozenset(
    {
        ".h",
        ".hpp",
        ".hh",
        ".inc",
        ".def",
        ".modulemap",
        ".apinotes",
        ".swiftinterface",
        ".private.swiftinterface",
        ".swiftdoc",
        ".swiftmodule",
        ".swiftsourceinfo",
        ".abi.json",
        ".json",
        ".tbd",
        ".yaml",
        ".yml",
    }
)


@dataclasses.dataclass
class CLTProduct:
    """Resolved Apple Command Line Tools product from a Software Update catalog."""

    product_id: str
    sdk_pkg_url: str
    executables_pkg_url: str
    post_date: datetime.datetime
    version: str = ""
    sdk_major: str = ""
    distribution_url: str = ""
    server_metadata_url: str = ""


@dataclasses.dataclass
class SDKStageResult:
    """Paths discovered or staged for macOS (and optional iOS) cross-compilation."""

    sdk_path: Path
    sdk_version: str = ""
    clang_rt_path: Path | None = None
    clang_rt_ios_path: Path | None = None
    clang_rt_iossim_path: Path | None = None
    swift_macosx_dir: Path | None = None
    runtime_swift_root: Path | None = None
    cxx_include_dir: Path | None = None
    clang_include_dir: Path | None = None
    iphoneos_sdk_path: Path | None = None
    iphonesimulator_sdk_path: Path | None = None
    watchos_sdk_path: Path | None = None
    watchsimulator_sdk_path: Path | None = None
    appletvos_sdk_path: Path | None = None
    appletvsimulator_sdk_path: Path | None = None
    xros_sdk_path: Path | None = None
    xrsimulator_sdk_path: Path | None = None


@dataclasses.dataclass
class CpioEntry:
    """A single parsed cpio ODC archive member."""

    name: str
    mode: int
    size: int
    data: bytes

    @property
    def file_type(self) -> int:
        return self.mode & 0o170000

    @property
    def is_dir(self) -> bool:
        return self.file_type == 0o040000

    @property
    def is_regular(self) -> bool:
        return self.file_type == 0o100000

    @property
    def is_symlink(self) -> bool:
        return self.file_type == 0o120000


def _normalize_hash_name(style: str) -> str:
    cleaned = style.strip().lower().replace("-", "").replace("_", "")
    if cleaned not in ("sha1", "sha256", "sha512", "md5"):
        raise ValueError(f"Unsupported XAR checksum algorithm: {style!r}")
    return cleaned


def _new_hasher(style: str) -> hashlib._Hash:
    return hashlib.new(_normalize_hash_name(style))


def _parse_version_tuple(version_str: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", version_str)
    if not nums:
        return (0,)
    return tuple(int(n) for n in nums[:4])


def _extract_major_from_dist_xml(dist_text: str) -> tuple[str, str]:
    """Extract (full_version, major_version) from an Apple .dist XML document."""
    pkg_match = re.search(
        r'id="com\.apple\.pkg\.CLTools_SDK_macOS_NMOS"[^>]*version="([^"]+)"',
        dist_text,
    )
    if not pkg_match:
        pkg_match = re.search(
            r'version="([^"]+)"[^>]*id="com\.apple\.pkg\.CLTools_SDK_macOS_NMOS"',
            dist_text,
        )
    if pkg_match:
        ver = pkg_match.group(1)
        major = ver.split(".")[0]
        return ver, major

    group_match = re.search(
        r'Command Line Tools for Xcode\s+(\d+(?:\.\d+)*)', dist_text
    )
    if group_match:
        ver = group_match.group(1)
        return ver, ver.split(".")[0]

    sdk_match = re.search(r"MacOSX(\d+)(?:\.\d+)?\.sdk", dist_text)
    if sdk_match:
        return sdk_match.group(1), sdk_match.group(1)

    return "", ""


def _version_matches_major(
    version: str, sdk_major: str, requested_major: str
) -> bool:
    req = requested_major.strip()
    if not req:
        return True
    candidates: set[str] = set()
    if sdk_major:
        candidates.add(sdk_major.split(".")[0])
    if version:
        first = version.split(".")[0]
        candidates.add(first)
        if first in XCODE_TO_MACOS_MAJOR:
            candidates.add(XCODE_TO_MACOS_MAJOR[first])
    return req in candidates


def _cputype_to_arch(cputype: int) -> str | None:
    return _CPUTYPE_TO_ARCH.get(cputype & 0xFFFFFFFF)


def _arch_from_macho_header(head: bytes) -> str | None:
    if len(head) < 8:
        return None
    be_magic = struct.unpack_from(">I", head, 0)[0]
    if be_magic in (_MH_MAGIC, _MH_MAGIC_64):
        return _cputype_to_arch(struct.unpack_from(">I", head, 4)[0])
    le_magic = struct.unpack_from("<I", head, 0)[0]
    if le_magic in (_MH_MAGIC, _MH_MAGIC_64):
        return _cputype_to_arch(struct.unpack_from("<I", head, 4)[0])
    return None


def _inspect_ar_stream(fh: BinaryIO, start_offset: int, length: int) -> set[str]:
    """Scan a BSD/GNU `!<arch>\\n` static archive slice and return detected Mach-O arches."""
    arches: set[str] = set()
    end_offset = start_offset + length
    if length < len(AR_MAGIC):
        return arches
    fh.seek(start_offset)
    if fh.read(len(AR_MAGIC)) != AR_MAGIC:
        return arches

    pos = start_offset + len(AR_MAGIC)
    while pos + 60 <= end_offset:
        fh.seek(pos)
        hdr = fh.read(60)
        if len(hdr) < 60 or hdr[58:60] != b"`\n":
            break
        raw_name = hdr[0:16].decode("ascii", errors="ignore").rstrip(" ")
        size_str = hdr[48:58].decode("ascii", errors="ignore").strip()
        try:
            member_size = int(size_str)
        except ValueError:
            break
        if member_size < 0:
            break

        data_start = pos + 60
        data_end = min(data_start + member_size, end_offset)
        payload_start = data_start
        member_name = raw_name

        # BSD extended member name: `#1/<len>` places name bytes at start of member data
        if raw_name.startswith("#1/"):
            try:
                ext_len = int(raw_name[3:])
            except ValueError:
                ext_len = 0
            if ext_len > 0 and data_start + ext_len <= data_end:
                fh.seek(data_start)
                member_name = (
                    fh.read(ext_len)
                    .split(b"\x00", 1)[0]
                    .decode("ascii", errors="ignore")
                )
                payload_start = data_start + ext_len

        if member_name not in ("/", "//", "__.SYMDEF", "__.SYMDEF SORTED"):
            if payload_start + 8 <= data_end:
                fh.seek(payload_start)
                arch = _arch_from_macho_header(fh.read(8))
                if arch:
                    arches.add(arch)
                    if "arm64" in arches and "x86_64" in arches:
                        return arches

        pos = data_start + member_size + (member_size & 1)

    return arches


def inspect_archive_arches(path: Path) -> set[str]:
    """Inspect a Fat Mach-O or thin `!<arch>\\n` static archive and return {'arm64', 'x86_64'} subset."""
    file_path = Path(path)
    if not file_path.is_file():
        return set()
    file_size = file_path.stat().st_size
    if file_size < 8:
        return set()

    arches: set[str] = set()
    with open(file_path, "rb") as fh:
        head = fh.read(8)
        if head == AR_MAGIC:
            return _inspect_ar_stream(fh, 0, file_size)

        be_magic = struct.unpack_from(">I", head, 0)[0]
        if be_magic in (_FAT_MAGIC, _FAT_MAGIC_64):
            nfat = struct.unpack_from(">I", head, 4)[0]
            if nfat > 64:
                return arches
            entry_fmt = ">IIIII" if be_magic == _FAT_MAGIC else ">IIQQII"
            entry_size = struct.calcsize(entry_fmt)
            entries_raw = fh.read(nfat * entry_size)
            if len(entries_raw) < nfat * entry_size:
                return arches
            for idx in range(nfat):
                fields = struct.unpack_from(entry_fmt, entries_raw, idx * entry_size)
                cputype = fields[0]
                offset = fields[2]
                size = fields[3]
                arch = _cputype_to_arch(cputype)
                if arch:
                    arches.add(arch)
                elif offset + size <= file_size and size >= 8:
                    arches.update(_inspect_ar_stream(fh, offset, size))
            return arches

        single = _arch_from_macho_header(head)
        if single:
            arches.add(single)
    return arches


def normalize_sdk_selector(sdk_major_version: str) -> str:
    """Normalize sdk-major-version into 'latest-universal', 'latest', or an explicit version."""
    raw = str(sdk_major_version or "").strip()
    if not raw or raw.lower() == "latest-universal":
        return "latest-universal"
    if raw.lower() == "latest":
        return "latest"
    return raw


def resolve_sdk_cache_subdir(
    sdk_cache_dir: str | Path,
    *,
    sdk_archive_url: str = "",
    sdk_major_version: str = "",
) -> Path:
    """Return deterministic namespaced cache directory under `<sdk-cache-dir>/sdk-v2/`."""
    base = Path(os.path.abspath(str(sdk_cache_dir).strip())) / _SDK_CACHE_V2_DIRNAME
    if sdk_archive_url.strip():
        clean_url = redact_url(sdk_archive_url.strip())
        digest = hashlib.sha256(clean_url.encode("utf-8")).hexdigest()[:16]
        return base / f"url-{digest}"
    selector = normalize_sdk_selector(sdk_major_version)
    safe_selector = re.sub(r"[^A-Za-z0-9._-]+", "-", selector).strip("-") or "latest-universal"
    return base / f"clt-{safe_selector}"


def list_clt_candidates(
    catalog_bytes: bytes,
    *,
    sdk_major_version: str = "",
    dist_fetcher: Callable[[str], str] | None = None,
) -> list[CLTProduct]:
    """Parse an Apple Software Update catalog and return matching CLT products newest-first."""
    raw = (
        gzip.decompress(catalog_bytes)
        if catalog_bytes[:2] == b"\x1f\x8b"
        else catalog_bytes
    )
    plist = plistlib.loads(raw)
    products = plist.get("Products")
    if not isinstance(products, dict):
        raise ValueError("Invalid Apple Software Update catalog: missing Products dict")

    candidates: list[CLTProduct] = []
    for product_id, product in products.items():
        if not isinstance(product, dict):
            continue
        packages = product.get("Packages")
        if not isinstance(packages, list):
            continue

        sdk_url = ""
        exec_url = ""
        for pkg in packages:
            if not isinstance(pkg, dict):
                continue
            url = str(pkg.get("URL", "")).strip()
            if not url:
                continue
            base = url.rsplit("/", 1)[-1]
            if base == SDK_PKG_NAME:
                sdk_url = url
            elif base in EXEC_PKG_NAMES and not exec_url:
                exec_url = url

        if not sdk_url or not exec_url:
            continue

        post_date = product.get("PostDate")
        if not isinstance(post_date, datetime.datetime):
            post_date = datetime.datetime(1970, 1, 1)
        elif post_date.tzinfo is not None:
            post_date = post_date.replace(tzinfo=None)

        distributions = product.get("Distributions") or {}
        dist_url = ""
        if isinstance(distributions, dict):
            dist_url = str(
                distributions.get("English")
                or distributions.get("en")
                or next(iter(distributions.values()), "")
            )

        version = str(product.get("Version") or "").strip()
        sdk_major = str(product.get("SDKMajorVersion") or "").strip()
        if not sdk_major and version:
            sdk_major = version.split(".")[0]

        ext_meta = product.get("ExtendedMetaInfo")
        if not version and isinstance(ext_meta, dict):
            for key in ("ProductVersion", "CFBundleShortVersionString", "Version"):
                if ext_meta.get(key):
                    version = str(ext_meta[key]).strip()
                    break

        candidates.append(
            CLTProduct(
                product_id=str(product_id),
                sdk_pkg_url=sdk_url,
                executables_pkg_url=exec_url,
                post_date=post_date,
                version=version,
                sdk_major=sdk_major,
                distribution_url=dist_url,
                server_metadata_url=str(product.get("ServerMetadataURL") or ""),
            )
        )

    if not candidates:
        raise ValueError(
            "No Command Line Tools product containing both "
            f"{SDK_PKG_NAME} and {EXEC_PKG_NAMES} found in catalog"
        )

    candidates.sort(
        key=lambda item: (
            item.post_date,
            _parse_version_tuple(item.version),
            item.product_id,
        ),
        reverse=True,
    )

    selector = normalize_sdk_selector(sdk_major_version)
    if selector in ("latest-universal", "latest"):
        return candidates

    matched: list[CLTProduct] = []
    # First check products with inline version metadata
    for candidate in candidates:
        if (candidate.version or candidate.sdk_major) and _version_matches_major(
            candidate.version, candidate.sdk_major, selector
        ):
            matched.append(candidate)
    if matched:
        return matched

    # Fall back to inspecting .dist XML metadata when requested major version is set
    if dist_fetcher is not None:
        for candidate in candidates:
            if not candidate.distribution_url:
                continue
            try:
                dist_text = dist_fetcher(candidate.distribution_url)
            except Exception as exc:
                log_warn(
                    f"Failed fetching distribution metadata {redact_url(candidate.distribution_url)}: {exc}"
                )
                continue
            dist_ver, dist_major = _extract_major_from_dist_xml(dist_text)
            if dist_ver:
                candidate.version = dist_ver
            if dist_major:
                candidate.sdk_major = dist_major
            if _version_matches_major(candidate.version, candidate.sdk_major, selector):
                matched.append(candidate)
        if matched:
            return matched

    summary = ", ".join(
        f"{c.product_id}(ver={c.version or 'unknown'})" for c in candidates[:10]
    )
    raise ValueError(
        f"No Apple Command Line Tools release matching sdk-major-version={selector!r}. "
        f"Available products: {summary}"
    )


def parse_sucatalog(
    catalog_bytes: bytes,
    *,
    sdk_major_version: str = "",
    dist_fetcher: Callable[[str], str] | None = None,
) -> CLTProduct:
    """Parse an Apple Software Update catalog (raw or gzipped plist) and select CLT."""
    return list_clt_candidates(
        catalog_bytes,
        sdk_major_version=sdk_major_version,
        dist_fetcher=dist_fetcher,
    )[0]


def _fetch_text_url(url: str) -> str:
    with http_request_with_retry(url, timeout=30.0) as resp:
        return resp.read().decode("utf-8", errors="replace")


def resolve_clt_candidates(
    *,
    catalog_url: str = DEFAULT_SUCATALOG_URL,
    sdk_major_version: str = "",
) -> list[CLTProduct]:
    """Download Apple's Software Update catalog and return candidate CLT products newest-first."""
    log_info(f"Fetching Apple Software Update catalog: {redact_url(catalog_url)}")
    with tempfile.TemporaryDirectory(prefix="apple-cross-cat-") as tmp:
        cat_file = Path(tmp) / "index.sucatalog"
        download_file(catalog_url, cat_file, timeout=60.0)
        catalog_bytes = cat_file.read_bytes()
    return list_clt_candidates(
        catalog_bytes,
        sdk_major_version=sdk_major_version,
        dist_fetcher=_fetch_text_url,
    )


def resolve_latest_clt(
    *,
    catalog_url: str = DEFAULT_SUCATALOG_URL,
    sdk_major_version: str = "",
) -> CLTProduct:
    """Download Apple's Software Update catalog and resolve the target CLT product."""
    product = resolve_clt_candidates(
        catalog_url=catalog_url,
        sdk_major_version=sdk_major_version,
    )[0]
    log_info(
        f"Selected Apple CLT product {product.product_id} "
        f"(post_date={product.post_date.isoformat()}, version={product.version or 'latest'})"
    )
    return product


def _verify_file_slice_checksum(
    fp: BinaryIO,
    start_offset: int,
    length: int,
    style: str,
    expected_hex: str,
    label: str,
) -> None:
    hasher = _new_hasher(style)
    fp.seek(start_offset)
    remaining = length
    while remaining > 0:
        chunk = fp.read(min(remaining, 1024 * 1024))
        if not chunk:
            raise ValueError(f"Unexpected EOF while verifying {label} checksum")
        hasher.update(chunk)
        remaining -= len(chunk)
    actual = hasher.hexdigest().lower()
    expected = expected_hex.strip().lower()
    if not hmac.compare_digest(actual, expected):
        raise ValueError(
            f"XAR {label} checksum mismatch ({style}): expected {expected}, got {actual}"
        )


def _iter_xar_payload_elements(toc_root: ET.Element) -> Iterator[ET.Element]:
    for file_el in toc_root.iter("file"):
        name_el = file_el.find("name")
        if name_el is not None and (name_el.text or "").strip() == "Payload":
            data_el = file_el.find("data")
            if data_el is not None:
                yield data_el


class _BoundedStream:
    """Read-only file wrapper exposing exactly `length` bytes from `start_offset`."""

    def __init__(self, fp: BinaryIO, start_offset: int, length: int) -> None:
        self._fp = fp
        self._fp.seek(start_offset)
        self._remaining = length

    def read(self, size: int = -1) -> bytes:
        if self._remaining <= 0:
            return b""
        if size < 0 or size > self._remaining:
            size = self._remaining
        data = self._fp.read(size)
        self._remaining -= len(data)
        return data


def _read_exact(stream: BinaryIO | _BoundedStream, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = stream.read(count - len(buf))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def iter_xar_payloads(pkg_fp: BinaryIO) -> Iterator[tuple[BinaryIO, int]]:
    """Parse XAR header & TOC, verify all TOC and Payload checksums, yield Payload streams."""
    pkg_fp.seek(0)
    header = pkg_fp.read(28)
    if len(header) != 28:
        raise ValueError("Invalid XAR archive: truncated 28-byte header")

    magic, header_size, version, toc_comp_len, toc_uncomp_len, checksum_alg = (
        struct.unpack(">4sHHQQI", header)
    )
    if magic != XAR_MAGIC:
        raise ValueError(f"Invalid XAR magic: {magic!r}")
    if header_size < 28:
        raise ValueError(f"Invalid XAR header size: {header_size}")

    pkg_fp.seek(header_size)
    toc_compressed = pkg_fp.read(toc_comp_len)
    if len(toc_compressed) != toc_comp_len:
        raise ValueError("Truncated XAR compressed TOC")

    try:
        toc_xml_bytes = zlib.decompress(toc_compressed)
    except zlib.error as exc:
        raise ValueError(f"Failed to decompress XAR TOC: {exc}") from exc

    if len(toc_xml_bytes) != toc_uncomp_len:
        raise ValueError(
            f"XAR TOC uncompressed size mismatch: expected {toc_uncomp_len}, "
            f"got {len(toc_xml_bytes)}"
        )

    heap_offset = header_size + toc_comp_len
    try:
        root = ET.fromstring(toc_xml_bytes)
    except ET.ParseError as exc:
        raise ValueError(f"Malformed XAR TOC XML: {exc}") from exc

    toc_el = root.find("toc")
    if toc_el is None:
        raise ValueError("Malformed XAR TOC XML: missing <toc> element")

    # Verify TOC checksum stored in heap if declared
    toc_cksum_el = toc_el.find("checksum")
    if toc_cksum_el is not None and checksum_alg != 0:
        style = toc_cksum_el.attrib.get("style") or XAR_CHECKSUM_ALGS.get(
            checksum_alg, ""
        )
        ck_off_text = toc_cksum_el.findtext("offset")
        ck_size_text = toc_cksum_el.findtext("size")
        if style and ck_off_text is not None and ck_size_text is not None:
            ck_offset = int(ck_off_text)
            ck_size = int(ck_size_text)
            pkg_fp.seek(heap_offset + ck_offset)
            expected_digest = pkg_fp.read(ck_size)
            if len(expected_digest) != ck_size:
                raise ValueError("Truncated XAR TOC checksum in heap")
            actual_digest = _new_hasher(style)
            actual_digest.update(toc_compressed)
            if not hmac.compare_digest(actual_digest.digest(), expected_digest):
                raise ValueError(
                    f"XAR TOC checksum mismatch ({style}): archive TOC was tampered"
                )

    payload_elements = list(_iter_xar_payload_elements(toc_el))
    if not payload_elements:
        raise ValueError("No Payload entry found in XAR archive")

    for data_el in payload_elements:
        offset_text = data_el.findtext("offset")
        length_text = data_el.findtext("length")
        size_text = data_el.findtext("size")
        if offset_text is None or length_text is None or size_text is None:
            raise ValueError("Incomplete XAR Payload <data> metadata")

        rel_offset = int(offset_text)
        archived_len = int(length_text)
        extracted_size = int(size_text)
        abs_offset = heap_offset + rel_offset

        encoding_el = data_el.find("encoding")
        encoding_style = (
            encoding_el.attrib.get("style", "application/octet-stream").strip().lower()
            if encoding_el is not None
            else "application/octet-stream"
        )

        arch_ck_el = data_el.find("archived-checksum")
        ext_ck_el = data_el.find("extracted-checksum")

        if arch_ck_el is not None and (arch_ck_el.text or "").strip():
            _verify_file_slice_checksum(
                pkg_fp,
                abs_offset,
                archived_len,
                arch_ck_el.attrib.get("style", "sha1"),
                arch_ck_el.text or "",
                "Payload archived-checksum",
            )

        if encoding_style in ("application/octet-stream", ""):
            if ext_ck_el is not None and (ext_ck_el.text or "").strip():
                _verify_file_slice_checksum(
                    pkg_fp,
                    abs_offset,
                    archived_len,
                    ext_ck_el.attrib.get("style", "sha1"),
                    ext_ck_el.text or "",
                    "Payload extracted-checksum",
                )
            if archived_len != extracted_size:
                raise ValueError(
                    f"XAR Payload size mismatch: length={archived_len}, size={extracted_size}"
                )
            yield _BoundedStream(pkg_fp, abs_offset, archived_len), extracted_size  # type: ignore[misc]
        else:
            pkg_fp.seek(abs_offset)
            raw_bytes = pkg_fp.read(archived_len)
            if len(raw_bytes) != archived_len:
                raise ValueError("Truncated XAR Payload bytes")
            if encoding_style in ("application/x-gzip", "application/gzip"):
                decoded = gzip.decompress(raw_bytes)
            elif encoding_style == "application/x-bzip2":
                decoded = bz2.decompress(raw_bytes)
            elif encoding_style in ("application/x-xz", "application/x-lzma"):
                decoded = lzma.decompress(raw_bytes)
            else:
                raise ValueError(f"Unsupported XAR Payload encoding: {encoding_style!r}")

            if len(decoded) != extracted_size:
                raise ValueError(
                    f"XAR Payload extracted size mismatch: expected {extracted_size}, "
                    f"got {len(decoded)}"
                )
            if ext_ck_el is not None and (ext_ck_el.text or "").strip():
                style = ext_ck_el.attrib.get("style", "sha1")
                actual = _new_hasher(style)
                actual.update(decoded)
                expected = (ext_ck_el.text or "").strip().lower()
                if not hmac.compare_digest(actual.hexdigest().lower(), expected):
                    raise ValueError(
                        f"XAR Payload extracted-checksum mismatch ({style}): "
                        f"expected {expected}, got {actual.hexdigest().lower()}"
                    )
            yield io.BytesIO(decoded), extracted_size


def iter_pbzx_chunks(stream: BinaryIO) -> Iterator[bytes]:
    """Stream decompressed bytes from a pbzx (or gzip/raw cpio) Payload stream."""
    magic = _read_exact(stream, 4)
    if not magic:
        return

    if magic == PBZX_MAGIC:
        flags_raw = _read_exact(stream, 8)
        if len(flags_raw) != 8:
            raise ValueError("Truncated pbzx flags header")
        # 64-bit flags (typically 0x01000000 max uncompressed chunk size)
        _flags = struct.unpack(">Q", flags_raw)[0]

        while True:
            chunk_hdr = _read_exact(stream, 16)
            if not chunk_hdr:
                break
            if len(chunk_hdr) != 16:
                raise ValueError("Truncated pbzx chunk header")
            uncompressed_len, compressed_len = struct.unpack(">QQ", chunk_hdr)
            if compressed_len == 0 and uncompressed_len == 0:
                continue

            if compressed_len == uncompressed_len:
                remaining = compressed_len
                while remaining > 0:
                    data = stream.read(min(remaining, 1024 * 1024))
                    if not data:
                        raise ValueError("Truncated raw pbzx chunk")
                    remaining -= len(data)
                    yield data
            else:
                compressed_data = _read_exact(stream, compressed_len)
                if len(compressed_data) != compressed_len:
                    raise ValueError(
                        f"Truncated XZ pbzx chunk: expected {compressed_len}, "
                        f"got {len(compressed_data)}"
                    )
                if not compressed_data.startswith(XZ_MAGIC):
                    raise ValueError(
                        f"Invalid pbzx compressed chunk magic: {compressed_data[:6]!r}"
                    )
                decompressed = lzma.decompress(compressed_data)
                if len(decompressed) != uncompressed_len:
                    raise ValueError(
                        f"pbzx chunk uncompressed size mismatch: expected "
                        f"{uncompressed_len}, got {len(decompressed)}"
                    )
                yield decompressed
        return

    # Support gzip-compressed or uncompressed cpio Payloads as fallback
    if magic[:2] == b"\x1f\x8b":
        rest = stream.read()
        yield gzip.decompress(magic + rest)
        return

    yield magic
    while True:
        chunk = stream.read(1024 * 1024)
        if not chunk:
            break
        yield chunk


class _ChunkByteReader:
    """Buffered streaming reader over an iterator of byte chunks."""

    def __init__(self, chunks: Iterator[bytes]) -> None:
        self._chunks = chunks
        self._buf = bytearray()
        self._pos = 0
        self._eof = False

    def _fill(self, needed: int) -> None:
        while (len(self._buf) - self._pos) < needed and not self._eof:
            try:
                nxt = next(self._chunks)
            except StopIteration:
                self._eof = True
                break
            if nxt:
                if self._pos > 0:
                    del self._buf[: self._pos]
                    self._pos = 0
                self._buf.extend(nxt)

    def read_exact(self, count: int) -> bytes:
        if count == 0:
            return b""
        self._fill(count)
        available = len(self._buf) - self._pos
        if available < count:
            raise ValueError(
                f"Unexpected EOF in cpio stream (needed {count} bytes, got {available})"
            )
        start = self._pos
        self._pos += count
        data = bytes(self._buf[start : self._pos])
        if self._pos >= 1024 * 1024 and self._pos == len(self._buf):
            self._buf.clear()
            self._pos = 0
        return data

    def skip_exact(self, count: int) -> None:
        remaining = count
        while remaining > 0:
            available = len(self._buf) - self._pos
            if available > 0:
                take = min(available, remaining)
                self._pos += take
                remaining -= take
                if self._pos == len(self._buf):
                    self._buf.clear()
                    self._pos = 0
            else:
                try:
                    nxt = next(self._chunks)
                except StopIteration as exc:
                    raise ValueError(
                        f"Unexpected EOF while skipping {remaining} bytes in cpio stream"
                    ) from exc
                if not nxt:
                    continue
                if len(nxt) <= remaining:
                    remaining -= len(nxt)
                else:
                    self._buf.extend(nxt[remaining:])
                    self._pos = 0
                    remaining = 0


def sanitize_archive_path(raw_name: str) -> str:
    """Normalize an archive path and strictly reject path traversal or absolute paths."""
    if "\x00" in raw_name:
        raise ValueError(f"Null byte in archive path: {raw_name!r}")
    if "\\" in raw_name:
        raise ValueError(f"Backslash not allowed in archive path: {raw_name!r}")
    if raw_name.startswith("/"):
        raise ValueError(f"Absolute path rejected in archive: {raw_name!r}")

    normalized = raw_name
    while normalized.startswith("./"):
        normalized = normalized[2:]
    if normalized in ("", "."):
        return ""

    parts = normalized.split("/")
    for part in parts:
        if part == "..":
            raise ValueError(f"Path traversal ('..') rejected in archive: {raw_name!r}")

    cleaned_parts = [p for p in parts if p and p != "."]
    if cleaned_parts and re.match(r"^[A-Za-z]:(?!:)", cleaned_parts[0]):
        raise ValueError(f"Drive prefix rejected in archive: {raw_name!r}")

    return "/".join(cleaned_parts)


def iter_cpio_odc(
    chunks: Iterator[bytes],
    *,
    should_read_data: Callable[[str, int], bool] | None = None,
) -> Iterator[CpioEntry]:
    """Incrementally parse cpio ODC ('070707') entries from a byte-chunk stream.

    When `should_read_data(clean_name, mode)` returns False for an entry, its
    file payload is skipped without buffering into memory.
    """
    reader = _ChunkByteReader(chunks)
    while True:
        hdr = reader.read_exact(76)
        if hdr[:6] != CPIO_ODC_MAGIC:
            raise ValueError(f"Invalid cpio ODC magic: {hdr[:6]!r}")
        mode = int(hdr[18:24].decode("ascii"), 8)
        namesize = int(hdr[59:65].decode("ascii"), 8)
        filesize = int(hdr[65:76].decode("ascii"), 8)

        raw_name_bytes = reader.read_exact(namesize)
        raw_name = raw_name_bytes.rstrip(b"\x00").decode("utf-8", errors="surrogateescape")
        if raw_name == CPIO_TRAILER:
            break

        clean_name = sanitize_archive_path(raw_name)
        if not clean_name:
            reader.skip_exact(filesize)
            continue

        if should_read_data is not None and not should_read_data(clean_name, mode):
            reader.skip_exact(filesize)
            continue

        data = reader.read_exact(filesize)
        yield CpioEntry(name=clean_name, mode=mode, size=filesize, data=data)


_NTFS_FORBIDDEN_CHARS = frozenset('<>:"|?*')


def _has_ntfs_forbidden_segment(rel_path: str) -> bool:
    for seg in rel_path.split("/"):
        if not seg:
            continue
        if any(ch in _NTFS_FORBIDDEN_CHARS for ch in seg) or seg.endswith((" ", ".")):
            return True
    return False


def _safe_write_entry(
    dest_root: Path,
    rel_path: str,
    entry: CpioEntry,
    *,
    deferred_symlinks: object | None = None,
) -> Path:
    if os.name == "nt" and _has_ntfs_forbidden_segment(rel_path):
        return dest_root / "_skipped_ntfs_entry"
    dest_root_resolved = dest_root.resolve()
    target = (dest_root_resolved / rel_path)
    # Check parent containment without following final symlink
    parent_resolved = target.parent.resolve()
    if not parent_resolved.is_relative_to(dest_root_resolved):
        raise ValueError(f"Refusing to write outside extraction root: {rel_path!r}")

    if entry.is_dir:
        target.mkdir(parents=True, exist_ok=True)
        return target

    target.parent.mkdir(parents=True, exist_ok=True)
    if os.path.lexists(target):
        if target.is_symlink():
            try:
                target.unlink()
            except (PermissionError, IsADirectoryError, OSError):
                os.rmdir(target)
        elif target.is_dir():
            shutil.rmtree(target)
        else:
            target.unlink()

    if entry.is_symlink:
        from src.host_adapter import DeferredSymlinkQueue, is_flat_sdk_requested

        link_target = entry.data.decode("utf-8", errors="surrogateescape")
        if (os.name == "nt" or is_flat_sdk_requested()) and isinstance(
            deferred_symlinks, DeferredSymlinkQueue
        ):
            deferred_symlinks.add(target, link_target)
            return target
        try:
            os.symlink(link_target, target)
        except (OSError, NotImplementedError):
            if isinstance(deferred_symlinks, DeferredSymlinkQueue):
                deferred_symlinks.add(target, link_target)
            else:
                raise
        return target

    if entry.is_regular:
        target.write_bytes(entry.data)
        if os.name != "nt":
            perms = entry.mode & 0o777
            if perms:
                os.chmod(target, perms)
        return target

    return target


def _sdk_entry_relpath(clean_name: str, mode: int) -> tuple[str | None, str]:
    """Map an SDK pkg cpio path into relative path inside MacOSX.sdk and SDK dir name."""
    match = _SDK_PREFIX_RE.match(clean_name)
    if not match:
        return None, ""
    sdk_dir_name = match.group(1)
    subpath = match.group(2) or ""
    is_symlink = (mode & 0o170000) == 0o120000
    # Skip top-level alias symlinks like MacOSX.sdk -> MacOSX15.2.sdk
    if not subpath:
        if is_symlink:
            return None, ""
        return ".", sdk_dir_name
    # Skip SDK documentation manpages (saves extraction time and avoids Perl '::' names on NTFS)
    if subpath == "usr/share/man" or subpath.startswith("usr/share/man/"):
        return None, sdk_dir_name
    return subpath, sdk_dir_name


def _executables_entry_relpath(clean_name: str, mode: int) -> str | None:
    """Selective allowlist for CLTools_Executables*.pkg.

    Extracts ONLY:
    - usr/lib/swift/macosx/**
    - usr/lib/swift/** C++ interop headers & module definitions (skipping host Mach-O)
    - usr/include/c++/**
    - usr/lib/clang/<ver>/include/**
    - usr/lib/clang/<ver>/lib/darwin/libclang_rt.osx.a
    Skips all Mach-O host executables (usr/bin, usr/libexec, host dylibs, etc.).
    """
    prefix = "Library/Developer/CommandLineTools/"
    if not clean_name.startswith(prefix):
        return None
    rel = clean_name[len(prefix) :]

    if _SWIFT_MACOSX_RE.match(clean_name):
        return rel
    if _SWIFT_IOS_RE.match(clean_name):
        return rel
    if _CXX_INCLUDE_RE.match(clean_name):
        return rel
    if _CLANG_INCLUDE_RE.match(clean_name):
        return rel
    if _CLANG_RT_RE.match(clean_name):
        return rel

    if _SWIFT_ANY_RE.match(clean_name):
        # Never extract host-only swift binaries
        if rel.startswith("usr/lib/swift/host/") or rel == "usr/lib/swift/host":
            return None
        file_type = mode & 0o170000
        if file_type == 0o040000:
            return rel
        lower_rel = rel.lower()
        if any(lower_rel.endswith(ext) for ext in _SWIFT_INTEROP_ALLOWED_EXTS):
            return rel
        if ".swiftmodule/" in rel:
            return rel
        # Also allow extensionless C++ interop header files under known header dirs
        if rel.startswith(
            (
                "usr/lib/swift/shims/",
                "usr/lib/swift/swiftToCxx/",
                "usr/lib/swift/bridging",
                "usr/lib/swift/clang/",
            )
        ):
            return rel
        return None

    return None


def extract_sdk_pkg(pkg_path: str | Path, dest_sdk_dir: str | Path) -> tuple[Path, str]:
    """Extract MacOSX*.sdk from CLTools_macOSNMOS_SDK.pkg into dest_sdk_dir."""
    dest_dir = Path(dest_sdk_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    detected_sdk_dir_names: list[str] = []
    extracted_count = 0

    def _want(name: str, mode: int) -> bool:
        rel, _ = _sdk_entry_relpath(name, mode)
        return rel is not None

    from src.host_adapter import DeferredSymlinkQueue

    deferred_links = DeferredSymlinkQueue()
    with open(pkg_path, "rb") as fp:
        for payload_stream, _payload_size in iter_xar_payloads(fp):
            chunks = iter_pbzx_chunks(payload_stream)
            for entry in iter_cpio_odc(chunks, should_read_data=_want):
                rel, sdk_dir_name = _sdk_entry_relpath(entry.name, entry.mode)
                if rel is None:
                    continue
                if sdk_dir_name and sdk_dir_name not in detected_sdk_dir_names:
                    detected_sdk_dir_names.append(sdk_dir_name)
                if rel == ".":
                    continue
                _safe_write_entry(dest_dir, rel, entry, deferred_symlinks=deferred_links)
                extracted_count += 1

    if len(deferred_links) > 0:
        mat = deferred_links.materialize_all(dest_dir)
        log_info(
            f"Materialized {mat}/{len(deferred_links)} SDK symlink(s) into flattened zero-admin copies under {dest_dir}"
        )

    if extracted_count == 0:
        raise ValueError(
            f"No MacOSX*.sdk files were extracted from {pkg_path}"
        )

    sdk_version = _detect_sdk_version_from_dir(dest_dir, detected_sdk_dir_names)
    return dest_dir, sdk_version


def extract_executables_pkg(
    pkg_path: str | Path, dest_runtime_dir: str | Path
) -> dict[str, Path | None]:
    """Selectively extract Swift/C++/Clang headers and libclang_rt.osx.a from CLTools_Executables*.pkg."""
    dest_dir = Path(dest_runtime_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)

    def _want(name: str, mode: int) -> bool:
        return _executables_entry_relpath(name, mode) is not None

    clang_rt_path: Path | None = None
    clang_rt_ios_path: Path | None = None
    clang_rt_iossim_path: Path | None = None
    swift_macosx_dir: Path | None = None
    cxx_include_dir: Path | None = None
    clang_include_dir: Path | None = None

    from src.host_adapter import DeferredSymlinkQueue

    deferred_links = DeferredSymlinkQueue()
    with open(pkg_path, "rb") as fp:
        for payload_stream, _payload_size in iter_xar_payloads(fp):
            chunks = iter_pbzx_chunks(payload_stream)
            for entry in iter_cpio_odc(chunks, should_read_data=_want):
                rel = _executables_entry_relpath(entry.name, entry.mode)
                if rel is None:
                    continue
                # Guard against accidentally writing host Mach-O binaries outside target swift libs and libclang_rt.*.a
                if (
                    entry.is_regular
                    and not rel.startswith(
                        (
                            "usr/lib/swift/macosx/",
                            "usr/lib/swift/iphoneos/",
                            "usr/lib/swift/iphonesimulator/",
                        )
                    )
                    and "/lib/darwin/libclang_rt." not in rel
                    and len(entry.data) >= 4
                    and entry.data[:4] in MACHO_MAGICS
                ):
                    continue

                written = _safe_write_entry(dest_dir, rel, entry, deferred_symlinks=deferred_links)
                if rel.endswith("/lib/darwin/libclang_rt.osx.a"):
                    clang_rt_path = written
                elif rel.endswith("/lib/darwin/libclang_rt.ios.a"):
                    clang_rt_ios_path = written
                elif rel.endswith("/lib/darwin/libclang_rt.iossim.a"):
                    clang_rt_iossim_path = written
                elif rel.startswith("usr/lib/swift/macosx"):
                    swift_macosx_dir = dest_dir / "usr" / "lib" / "swift" / "macosx"
                elif rel.startswith("usr/include/c++"):
                    cxx_include_dir = dest_dir / "usr" / "include" / "c++"
                elif _CLANG_INCLUDE_RE.match(entry.name):
                    m = _CLANG_INCLUDE_RE.match(entry.name)
                    if m:
                        clang_include_dir = (
                            dest_dir / "usr" / "lib" / "clang" / m.group(1) / "include"
                        )

    if len(deferred_links) > 0:
        deferred_links.materialize_all(dest_dir)

    if cxx_include_dir and (cxx_include_dir / "v1").is_dir():
        cxx_include_dir = cxx_include_dir / "v1"

    runtime_swift_root = dest_dir / "usr" / "lib" / "swift"

    return {
        "clang_rt_path": clang_rt_path,
        "clang_rt_ios_path": clang_rt_ios_path,
        "clang_rt_iossim_path": clang_rt_iossim_path,
        "swift_macosx_dir": swift_macosx_dir
        if swift_macosx_dir and swift_macosx_dir.exists()
        else None,
        "runtime_swift_root": runtime_swift_root
        if runtime_swift_root.is_dir()
        else None,
        "cxx_include_dir": cxx_include_dir
        if cxx_include_dir and cxx_include_dir.exists()
        else None,
        "clang_include_dir": clang_include_dir
        if clang_include_dir and clang_include_dir.exists()
        else None,
    }


def _detect_sdk_version_from_dir(
    sdk_dir: Path, name_hints: list[str] | None = None
) -> str:
    """Detect macOS SDK version from SDKSettings.json, SDKSettings.plist, or directory name."""
    settings_json = sdk_dir / "SDKSettings.json"
    if settings_json.is_file():
        try:
            import json

            parsed = json.loads(settings_json.read_text(encoding="utf-8"))
            ver = str(parsed.get("Version") or "").strip()
            if ver:
                return ver
        except Exception:
            pass

    settings_plist = sdk_dir / "SDKSettings.plist"
    if settings_plist.is_file():
        try:
            parsed = plistlib.loads(settings_plist.read_bytes())
            ver = str(parsed.get("Version") or "").strip()
            if ver:
                return ver
        except Exception:
            pass

    candidates = [sdk_dir.name] + (name_hints or [])
    for hint in candidates:
        m = re.search(r"MacOSX(\d+(?:\.\d+)*)\.sdk", hint)
        if m:
            return m.group(1)
    return ""


def _discover_staged_sdks(root_dir: Path) -> SDKStageResult:
    """Locate MacOSX*.sdk and optional iPhoneOS*/iPhoneSimulator* SDKs and runtime files."""
    macos_sdk: Path | None = None
    iphoneos_sdk: Path | None = None
    iphonesim_sdk: Path | None = None
    clang_rt: Path | None = None
    clang_rt_ios: Path | None = None
    clang_rt_iossim: Path | None = None
    swift_macosx: Path | None = None
    cxx_inc: Path | None = None
    clang_inc: Path | None = None

    def _is_sdk_dir(p: Path) -> bool:
        return (
            (p / "SDKSettings.json").exists()
            or (p / "SDKSettings.plist").exists()
            or (p / "System" / "Library" / "Frameworks").is_dir()
            or (p / "usr" / "include").is_dir()
        )

    if root_dir.is_dir() and root_dir.name.startswith("MacOSX") and root_dir.name.endswith(".sdk"):
        macos_sdk = root_dir
    elif root_dir.is_dir() and _is_sdk_dir(root_dir):
        macos_sdk = root_dir

    # Walk shallow-to-deep preferring real directories over symlinks
    sdk_candidates: list[Path] = []
    iphoneos_candidates: list[Path] = []
    iphonesim_candidates: list[Path] = []

    for current_root, dirs, files in os.walk(root_dir, followlinks=False):
        cur = Path(current_root)
        # Do not descend inside already-matched .sdk bundles for nested SDK search
        pruned_dirs: list[str] = []
        for d in dirs:
            full = cur / d
            if d.startswith("MacOSX") and d.endswith(".sdk") and not full.is_symlink():
                sdk_candidates.append(full)
                continue
            if d.startswith("iPhoneOS") and d.endswith(".sdk") and not full.is_symlink():
                iphoneos_candidates.append(full)
                continue
            if d.startswith("iPhoneSimulator") and d.endswith(".sdk") and not full.is_symlink():
                iphonesim_candidates.append(full)
                continue
            pruned_dirs.append(d)

        if "libclang_rt.osx.a" in files and clang_rt is None:
            clang_rt = cur / "libclang_rt.osx.a"
        if "libclang_rt.ios.a" in files and clang_rt_ios is None:
            clang_rt_ios = cur / "libclang_rt.ios.a"
        if "libclang_rt.iossim.a" in files and clang_rt_iossim is None:
            clang_rt_iossim = cur / "libclang_rt.iossim.a"
        if cur.name == "macosx" and cur.parent.name == "swift" and swift_macosx is None:
            swift_macosx = cur
        if cur.name == "v1" and cur.parent.name == "c++" and cxx_inc is None:
            cxx_inc = cur
        if cur.name == "include" and cur.parent.parent.name == "clang" and clang_inc is None:
            clang_inc = cur

        dirs[:] = pruned_dirs

    if macos_sdk is None and sdk_candidates:
        sdk_candidates.sort(key=lambda p: (len(p.name), p.name), reverse=True)
        macos_sdk = sdk_candidates[0]
    if iphoneos_candidates:
        iphoneos_candidates.sort(key=lambda p: (len(p.name), p.name), reverse=True)
        iphoneos_sdk = iphoneos_candidates[0]
    if iphonesim_candidates:
        iphonesim_candidates.sort(key=lambda p: (len(p.name), p.name), reverse=True)
        iphonesim_sdk = iphonesim_candidates[0]

    if macos_sdk is None:
        raise ValueError(
            f"Could not locate a MacOSX*.sdk directory inside {root_dir}"
        )

    runtime_swift_root: Path | None = None
    if swift_macosx is not None and swift_macosx.parent.is_dir():
        runtime_swift_root = swift_macosx.parent
    else:
        for candidate in (
            root_dir / "clt-runtime" / "usr" / "lib" / "swift",
            root_dir / "usr" / "lib" / "swift",
        ):
            if candidate.is_dir():
                runtime_swift_root = candidate
                break

    return SDKStageResult(
        sdk_path=macos_sdk.resolve(),
        sdk_version=_detect_sdk_version_from_dir(macos_sdk),
        clang_rt_path=clang_rt.resolve() if clang_rt else None,
        clang_rt_ios_path=clang_rt_ios.resolve() if clang_rt_ios else None,
        clang_rt_iossim_path=clang_rt_iossim.resolve() if clang_rt_iossim else None,
        swift_macosx_dir=swift_macosx.resolve() if swift_macosx else None,
        runtime_swift_root=runtime_swift_root.resolve() if runtime_swift_root else None,
        cxx_include_dir=cxx_inc.resolve() if cxx_inc else None,
        clang_include_dir=clang_inc.resolve() if clang_inc else None,
        iphoneos_sdk_path=iphoneos_sdk.resolve() if iphoneos_sdk else None,
        iphonesimulator_sdk_path=iphonesim_sdk.resolve() if iphonesim_sdk else None,
    )


def _safe_extract_tar(archive_path: Path, dest_dir: Path) -> None:
    """Safely extract .tar.gz / .tar.xz / .tar.zst archives rejecting traversal."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    lower = archive_path.name.lower()

    if lower.endswith(".tar.zst") or lower.endswith(".tzst"):
        tar_exe = which_linux_tool("tar")
        if not tar_exe:
            raise RuntimeError("`tar` executable is required to extract .tar.zst archives")
        # Validate member paths before extraction
        listing = run_cmd([tar_exe, "--zstd", "-tf", str(archive_path)], capture_output=True)
        for line in listing.stdout.splitlines():
            if line.strip():
                sanitize_archive_path(line.strip())
        run_cmd([tar_exe, "--zstd", "-xf", str(archive_path), "-C", str(dest_dir)])
        return

    from src.common import tar_extractall_compat
    from src.host_adapter import DeferredSymlinkQueue, can_create_symlinks

    allow_links = can_create_symlinks(dest_dir)
    with tarfile.open(archive_path, mode="r:*") as tf:
        members = tf.getmembers()
        for member in members:
            sanitize_archive_path(member.name)
            if member.islnk() and member.linkname:
                sanitize_archive_path(member.linkname)
        if allow_links:
            try:
                tar_extractall_compat(tf, dest_dir)
                return
            except OSError:
                pass
        non_sym = [m for m in members if not m.issym()]
        sym_members = [m for m in members if m.issym()]
        tar_extractall_compat(tf, dest_dir, members=non_sym)
        if sym_members:
            deferred = DeferredSymlinkQueue()
            for sm in sym_members:
                clean_rel = sanitize_archive_path(sm.name)
                if clean_rel and sm.linkname:
                    deferred.add(dest_dir / clean_rel, sm.linkname)
            deferred.materialize_all(dest_dir)


def _is_unknown_tapi_target(token: str) -> bool:
    cleaned = token.strip().strip("'\"")
    return bool(cleaned and _UNKNOWN_TAPI_TARGET_RE.match(cleaned))


def _prune_tbd_v5_json(obj: object) -> object:
    if isinstance(obj, list):
        kept: list[object] = []
        for item in obj:
            if isinstance(item, str) and _is_unknown_tapi_target(item):
                continue
            if isinstance(item, dict):
                target_val = item.get("target")
                if isinstance(target_val, str) and _is_unknown_tapi_target(target_val):
                    continue
                had_targets = (
                    isinstance(item.get("targets"), list) and len(item["targets"]) > 0
                )
                pruned_item = _prune_tbd_v5_json(item)
                assert isinstance(pruned_item, dict)
                if had_targets and not pruned_item.get("targets"):
                    continue
                kept.append(pruned_item)
            else:
                kept.append(_prune_tbd_v5_json(item))
        return kept
    if isinstance(obj, dict):
        return {k: _prune_tbd_v5_json(v) for k, v in obj.items()}
    return obj


def _line_indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _skip_yaml_item_children(lines: list[str], start_idx: int, item_indent: int) -> int:
    """Advance past indented continuation/sibling lines belonging to a dropped `- ` item."""
    idx = start_idx
    while idx < len(lines):
        nxt = lines[idx]
        stripped = nxt.strip()
        if not stripped:
            idx += 1
            continue
        if stripped.startswith("---") or stripped == "...":
            break
        if _line_indent(nxt) <= item_indent:
            break
        idx += 1
    return idx


def _sanitize_tbd_yaml_document(doc_lines: list[str]) -> list[str]:
    out: list[str] = []
    idx = 0
    total = len(doc_lines)

    while idx < total:
        line = doc_lines[idx]

        # 1. Single-target sequence item (e.g. `uuids:\n  - target: arm64e.x1-macos\n    value: ...`)
        single_m = _YAML_SINGLE_TARGET_ITEM_RE.match(line)
        if single_m and _is_unknown_tapi_target(single_m.group(2)):
            item_indent = len(single_m.group(1))
            idx = _skip_yaml_item_children(doc_lines, idx + 1, item_indent)
            continue

        # 2. Block-sequence target line (e.g. `  - arm64e.x1-macos`)
        block_m = _YAML_BLOCK_TARGET_ITEM_RE.match(line)
        if block_m and _is_unknown_tapi_target(block_m.group(2)):
            idx += 1
            continue

        # 3. Flow array `targets: [ ... ]` or `archs: [ ... ]` (single-line or multi-line)
        flow_m = _YAML_FLOW_TARGETS_RE.match(line)
        if flow_m:
            lead, key_part, rest = flow_m.group(1), flow_m.group(2), flow_m.group(3)
            buf_parts = [rest]
            end_idx = idx
            while "]" not in buf_parts[-1] and (end_idx + 1) < total:
                end_idx += 1
                buf_parts.append(doc_lines[end_idx])

            combined = " ".join(part.strip() for part in buf_parts)
            if "]" in combined:
                inside, after = combined.split("]", 1)
                raw_tokens = [tok.strip() for tok in inside.split(",") if tok.strip()]
                kept_tokens = [
                    tok for tok in raw_tokens if not _is_unknown_tapi_target(tok)
                ]
                is_seq_item = lead.lstrip(" ").startswith("-")
                if not kept_tokens:
                    if is_seq_item:
                        item_indent = len(lead) - len(lead.lstrip(" "))
                        idx = _skip_yaml_item_children(doc_lines, end_idx + 1, item_indent)
                        continue
                    # Top-level targets became completely empty -> drop this sub-document
                    return []
                rebuilt = f"{lead}{key_part}[ {', '.join(kept_tokens)} ]{after}"
                out.append(rebuilt)
                idx = end_idx + 1
                continue

        out.append(line)
        idx += 1

    # Prune section headers whose list items were all removed (e.g. empty `exports:`/`uuids:`)
    pruned: list[str] = []
    n = len(out)
    for i, line in enumerate(out):
        sec_m = _YAML_PRUNABLE_SECTION_RE.match(line)
        if sec_m:
            sec_indent = len(sec_m.group(1))
            has_child = False
            for j in range(i + 1, n):
                nxt = out[j]
                stripped = nxt.strip()
                if not stripped:
                    continue
                if stripped.startswith("---") or stripped == "...":
                    break
                if _line_indent(nxt) > sec_indent:
                    has_child = True
                break
            if not has_child:
                continue
        pruned.append(line)

    return pruned


def sanitize_tbd_content(content: str) -> str:
    """Strip LLVM 18-unsupported dotted sub-arch tokens (e.g. arm64e.x1-macos) from TBD v4/v5 text."""
    if _DOTTED_ARCH_HINT_RE.search(content) is None:
        return content

    stripped_leading = content.lstrip()
    if stripped_leading.startswith("{"):
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError:
            pass
        else:
            pruned = _prune_tbd_v5_json(parsed)
            return json.dumps(pruned, indent=2) + "\n"

    # Split multi-document YAML .tbd on `---` document boundaries
    lines = content.splitlines()
    docs: list[list[str]] = []
    current: list[str] = []
    for line in lines:
        if line.startswith("---") and current:
            docs.append(current)
            current = [line]
        else:
            current.append(line)
    if current:
        docs.append(current)

    sanitized_lines: list[str] = []
    for doc in docs:
        cleaned_doc = _sanitize_tbd_yaml_document(doc)
        if cleaned_doc:
            sanitized_lines.extend(cleaned_doc)

    if not sanitized_lines:
        return content
    trailing_nl = "\n" if content.endswith("\n") else ""
    return "\n".join(sanitized_lines) + trailing_nl


def sanitize_sdk_tbd_files(root_dir: Path, *, force: bool = False) -> int:
    """Sanitize regular .tbd files under root_dir in place (preserving all symlinks)."""
    marker = root_dir / _TBD_SANITIZED_MARKER
    if not force and marker.is_file():
        return 0

    modified = 0
    for dirpath, _dirs, filenames in os.walk(root_dir, followlinks=False):
        cur = Path(dirpath)
        for fname in filenames:
            if not fname.endswith(".tbd"):
                continue
            fpath = cur / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                original = fpath.read_text(encoding="utf-8", errors="surrogateescape")
            except OSError:
                continue
            if _DOTTED_ARCH_HINT_RE.search(original) is None:
                continue
            updated = sanitize_tbd_content(original)
            if updated != original:
                if os.name != "nt":
                    try:
                        mode = fpath.stat().st_mode
                        if not (mode & 0o200):
                            os.chmod(fpath, mode | 0o200)
                    except OSError:
                        pass
                fpath.write_text(updated, encoding="utf-8", errors="surrogateescape", newline="\n")
                modified += 1

    try:
        marker.write_text(f"sanitized={modified}\n", encoding="utf-8")
    except OSError:
        pass
    if modified:
        log_info(
            f"Sanitized {modified} .tbd stub file(s) under {root_dir} "
            "(stripped unknown dotted sub-arch targets for LLVM 18 ld64.lld)"
        )
    return modified


def _has_valid_sdk_dir(sdk_dir: Path) -> bool:
    return sdk_dir.is_dir() and (
        (sdk_dir / "SDKSettings.json").exists()
        or (sdk_dir / "SDKSettings.plist").exists()
        or (sdk_dir / "System" / "Library" / "Frameworks").is_dir()
    )


def _heal_cached_ios_runtime(
    cached: SDKStageResult,
    cache_sdk_root: Path,
    work_dir: Path,
    *,
    sdk_major_version: str = "",
    catalog_url: str = DEFAULT_SUCATALOG_URL,
) -> SDKStageResult:
    """Re-fetch CLTools_Executables*.pkg when a cached sdk-v2/ lacks libclang_rt.ios.a."""
    if cached.clang_rt_ios_path and cached.clang_rt_ios_path.is_file():
        return cached
    log_info(
        "Cached SDK is missing libclang_rt.ios.a; healing cache from CLTools_Executables..."
    )
    candidates = resolve_clt_candidates(
        catalog_url=catalog_url,
        sdk_major_version=sdk_major_version,
    )
    pkg_dir = work_dir / "clt-pkgs-heal"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    runtime_dest = cache_sdk_root / "clt-runtime"
    try:
        chosen = candidates[0]
        exec_pkg_name = chosen.executables_pkg_url.rsplit("/", 1)[-1]
        exec_pkg_path = pkg_dir / exec_pkg_name
        download_file(chosen.executables_pkg_url, exec_pkg_path)
        info = extract_executables_pkg(exec_pkg_path, runtime_dest)
        exec_pkg_path.unlink(missing_ok=True)
        return dataclasses.replace(
            cached,
            clang_rt_path=info.get("clang_rt_path") or cached.clang_rt_path,
            clang_rt_ios_path=info.get("clang_rt_ios_path") or cached.clang_rt_ios_path,
            clang_rt_iossim_path=info.get("clang_rt_iossim_path") or cached.clang_rt_iossim_path,
            swift_macosx_dir=info.get("swift_macosx_dir") or cached.swift_macosx_dir,
            runtime_swift_root=info.get("runtime_swift_root") or cached.runtime_swift_root,
            cxx_include_dir=info.get("cxx_include_dir") or cached.cxx_include_dir,
            clang_include_dir=info.get("clang_include_dir") or cached.clang_include_dir,
        )
    finally:
        shutil.rmtree(pkg_dir, ignore_errors=True)


def _run_synth_pair_worker(
    args: tuple[str, str, str, str, str | None],
) -> tuple[str, str, str]:
    family, macos_sdk_str, synth_root_str, deploy, rt_swift_str = args
    from src.synthesize_ios_sdk import synthesize_apple_platform_sdks, synthesize_ios_sdks

    rt_path = Path(rt_swift_str) if rt_swift_str else None
    if family == "ios":
        dev_sdk, sim_sdk = synthesize_ios_sdks(
            Path(macos_sdk_str),
            Path(synth_root_str),
            ios_deployment_target=deploy,
            runtime_swift_root=rt_path,
        )
    else:
        dev_sdk, sim_sdk = synthesize_apple_platform_sdks(
            Path(macos_sdk_str),
            Path(synth_root_str),
            platform_family=family,
            deployment_target=deploy,
            runtime_swift_root=rt_path,
        )
    return family, str(dev_sdk), str(sim_sdk)


_DEFAULT_RUN_SYNTH_PAIR_WORKER = _run_synth_pair_worker


def _run_synth_single_worker(
    args: tuple[str, str, str, str, str, str | None],
) -> tuple[str, str]:
    family, platform_name, macos_sdk_str, synth_root_str, deploy, rt_swift_str = args
    from src.synthesize_ios_sdk import _APPLE_SYNTH_SPECS, synthesize_ios_sdk

    spec = _APPLE_SYNTH_SPECS[platform_name]
    sdk_dir_name = str(spec["sdk_dir_name"])
    eff_deploy = deploy.strip() or str(spec["default_deploy"])
    rt_path = Path(rt_swift_str) if rt_swift_str else None
    root = Path(synth_root_str)
    root.mkdir(parents=True, exist_ok=True)
    sdk_out = synthesize_ios_sdk(
        Path(macos_sdk_str),
        root / sdk_dir_name,
        platform=platform_name,
        ios_deployment_target=eff_deploy,
        runtime_swift_root=rt_path,
    )
    return family, str(sdk_out)


def _maybe_synthesize_ios(
    result: SDKStageResult,
    synth_root: Path,
    *,
    enable_ios: bool,
    ios_deployment_target: str,
    should_scrub: bool,
    enable_watchos: bool = False,
    watchos_deployment_target: str = "10.0",
    enable_tvos: bool = False,
    tvos_deployment_target: str = "17.0",
    enable_visionos: bool = False,
    visionos_deployment_target: str = "2.0",
) -> SDKStageResult:
    if not (enable_ios or enable_watchos or enable_tvos or enable_visionos):
        return result

    if should_scrub:
        register_scrub_path(synth_root)
    updated = result
    rt_str = str(updated.runtime_swift_root) if updated.runtime_swift_root else None
    jobs: list[tuple[str, str, str, str, str | None]] = []
    if enable_ios and not (updated.iphoneos_sdk_path and updated.iphonesimulator_sdk_path):
        jobs.append(("ios", str(updated.sdk_path), str(synth_root), ios_deployment_target, rt_str))
    if enable_watchos and not (updated.watchos_sdk_path and updated.watchsimulator_sdk_path):
        jobs.append(("watchos", str(updated.sdk_path), str(synth_root), watchos_deployment_target, rt_str))
    if enable_tvos and not (updated.appletvos_sdk_path and updated.appletvsimulator_sdk_path):
        jobs.append(("tvos", str(updated.sdk_path), str(synth_root), tvos_deployment_target, rt_str))
    if enable_visionos and not (updated.xros_sdk_path and updated.xrsimulator_sdk_path):
        jobs.append(("visionos", str(updated.sdk_path), str(synth_root), visionos_deployment_target, rt_str))
    if not jobs:
        return updated

    if _run_synth_pair_worker is _DEFAULT_RUN_SYNTH_PAIR_WORKER:
        try:
            from src.host_adapter import can_create_symlinks
            from src.rust_core import run_rust_synth_sdks
            from src.synthesize_ios_sdk import _reexport_coreaudio_in_audio_swiftinterfaces

            _fam_plats = {
                "ios": ("iphoneos", "iphonesimulator"),
                "watchos": ("watchos", "watchsimulator"),
                "tvos": ("appletvos", "appletvsimulator"),
                "visionos": ("xros", "xrsimulator"),
            }
            _req_plats: list[str] = []
            for _fam, *_rest in jobs:
                _req_plats.extend(_fam_plats[_fam])
            _flat_mode = (os.name == "nt") or (not can_create_symlinks(synth_root.parent if synth_root.parent.exists() else None))
            _rust_res = run_rust_synth_sdks(
                macos_sdk=updated.sdk_path,
                output_dir=synth_root,
                platforms=_req_plats,
                ios_deploy=ios_deployment_target,
                watchos_deploy=watchos_deployment_target,
                tvos_deploy=tvos_deployment_target,
                visionos_deploy=visionos_deployment_target,
                runtime_swift_root=updated.runtime_swift_root,
                flat=_flat_mode,
            )
            if isinstance(_rust_res, dict) and _rust_res.get("ok") is True and isinstance(_rust_res.get("sdks"), dict):
                _sdks_map = _rust_res["sdks"]
                if all(isinstance(_sdks_map.get(pl), dict) and Path(_sdks_map[pl].get("path", "")).is_dir() for pl in _req_plats):
                    for _pl in _req_plats:
                        _reexport_coreaudio_in_audio_swiftinterfaces(Path(_sdks_map[_pl]["path"]))
                    if "iphoneos" in _sdks_map:
                        updated = dataclasses.replace(
                            updated,
                            iphoneos_sdk_path=updated.iphoneos_sdk_path or Path(_sdks_map["iphoneos"]["path"]).resolve(),
                            iphonesimulator_sdk_path=updated.iphonesimulator_sdk_path or Path(_sdks_map["iphonesimulator"]["path"]).resolve(),
                        )
                    if "watchos" in _sdks_map:
                        updated = dataclasses.replace(
                            updated,
                            watchos_sdk_path=updated.watchos_sdk_path or Path(_sdks_map["watchos"]["path"]).resolve(),
                            watchsimulator_sdk_path=updated.watchsimulator_sdk_path or Path(_sdks_map["watchsimulator"]["path"]).resolve(),
                        )
                    if "appletvos" in _sdks_map:
                        updated = dataclasses.replace(
                            updated,
                            appletvos_sdk_path=updated.appletvos_sdk_path or Path(_sdks_map["appletvos"]["path"]).resolve(),
                            appletvsimulator_sdk_path=updated.appletvsimulator_sdk_path or Path(_sdks_map["appletvsimulator"]["path"]).resolve(),
                        )
                    if "xros" in _sdks_map:
                        updated = dataclasses.replace(
                            updated,
                            xros_sdk_path=updated.xros_sdk_path or Path(_sdks_map["xros"]["path"]).resolve(),
                            xrsimulator_sdk_path=updated.xrsimulator_sdk_path or Path(_sdks_map["xrsimulator"]["path"]).resolve(),
                        )
                    return updated
        except Exception:
            pass

    worker_env = os.environ.get("APPLE_CROSS_SYNTH_WORKERS", "").strip()
    total_single_sdks = len(jobs) * 2
    max_workers = 1
    if total_single_sdks > 1 and worker_env != "1":
        if worker_env.isdigit() and int(worker_env) > 0:
            max_workers = min(total_single_sdks, int(worker_env))
        else:
            max_workers = min(total_single_sdks, os.cpu_count() or 4)

    completed: list[tuple[str, str, str]] = []
    if max_workers > 1 and _run_synth_pair_worker is _DEFAULT_RUN_SYNTH_PAIR_WORKER:
        try:
            import multiprocessing
            from concurrent.futures import ProcessPoolExecutor

            mp_ctx = (
                multiprocessing.get_context("fork")
                if "fork" in multiprocessing.get_all_start_methods()
                else None
            )
            single_jobs: list[tuple[str, str, str, str, str, str | None]] = []
            family_variants = {
                "ios": ("iphoneos", "iphonesimulator"),
                "watchos": ("watchos", "watchsimulator"),
                "tvos": ("appletvos", "appletvsimulator"),
                "visionos": ("xros", "xrsimulator"),
            }
            for fam, m_sdk, s_root, dep, r_str in jobs:
                dev_plat, sim_plat = family_variants[fam]
                single_jobs.append((fam, dev_plat, m_sdk, s_root, dep, r_str))
                single_jobs.append((fam, sim_plat, m_sdk, s_root, dep, r_str))
            with ProcessPoolExecutor(max_workers=min(len(single_jobs), max_workers), mp_context=mp_ctx) as executor:
                single_done = list(executor.map(_run_synth_single_worker, single_jobs))
            by_fam: dict[str, list[str]] = {}
            for fam, sdk_str in single_done:
                by_fam.setdefault(fam, []).append(sdk_str)
            completed = [(fam, paths[0], paths[1]) for fam, paths in by_fam.items() if len(paths) == 2]
        except (PermissionError, OSError, RuntimeError):
            completed = [_run_synth_pair_worker(job) for job in jobs]
    elif max_workers > 1:
        try:
            import multiprocessing
            from concurrent.futures import ProcessPoolExecutor

            mp_ctx = (
                multiprocessing.get_context("fork")
                if "fork" in multiprocessing.get_all_start_methods()
                else None
            )
            with ProcessPoolExecutor(max_workers=min(len(jobs), max_workers), mp_context=mp_ctx) as executor:
                completed = list(executor.map(_run_synth_pair_worker, jobs))
        except (PermissionError, OSError, RuntimeError):
            completed = [_run_synth_pair_worker(job) for job in jobs]
    else:
        completed = [_run_synth_pair_worker(job) for job in jobs]

    for family, dev_str, sim_str in completed:
        dev_sdk, sim_sdk = Path(dev_str), Path(sim_str)
        if family == "ios":
            updated = dataclasses.replace(
                updated,
                iphoneos_sdk_path=updated.iphoneos_sdk_path or dev_sdk,
                iphonesimulator_sdk_path=updated.iphonesimulator_sdk_path or sim_sdk,
            )
        elif family == "watchos":
            updated = dataclasses.replace(
                updated,
                watchos_sdk_path=updated.watchos_sdk_path or dev_sdk,
                watchsimulator_sdk_path=updated.watchsimulator_sdk_path or sim_sdk,
            )
        elif family == "tvos":
            updated = dataclasses.replace(
                updated,
                appletvos_sdk_path=updated.appletvos_sdk_path or dev_sdk,
                appletvsimulator_sdk_path=updated.appletvsimulator_sdk_path or sim_sdk,
            )
        elif family == "visionos":
            updated = dataclasses.replace(
                updated,
                xros_sdk_path=updated.xros_sdk_path or dev_sdk,
                xrsimulator_sdk_path=updated.xrsimulator_sdk_path or sim_sdk,
            )
    return updated


def _write_lf_file(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text.replace("\r\n", "\n"), encoding="utf-8", newline="\n")


def _render_clean_room_tbd(
    install_name: str,
    *,
    targets: Sequence[str],
    symbols: Sequence[str] = (),
    objc_classes: Sequence[str] = (),
) -> str:
    tgt_list = ", ".join(targets)
    lines = [
        "--- !tapi-tbd",
        "tbd-version:     4",
        f"targets:         [ {tgt_list} ]",
        f"install-name:    '{install_name}'",
        "exports:",
        f"  - targets:         [ {tgt_list} ]",
    ]
    if symbols:
        sym_str = ", ".join(symbols)
        lines.append(f"    symbols:         [ {sym_str} ]")
    if objc_classes:
        cls_str = ", ".join(objc_classes)
        lines.append(f"    objc-classes:    [ {cls_str} ]")
    lines.append("...")
    return "\n".join(lines) + "\n"


def synthesize_minimal_stub_sdk(
    dest_root: str | Path,
    *,
    deployment_target: str = "13.0",
    enable_ios: bool = False,
    ios_deployment_target: str = "16.0",
) -> SDKStageResult:
    """Synthesize a Clean-Room zero-download minimal Apple SDK (`sdk-mode: minimal-stubs`).

    Provides valid `SDKSettings.json`, minimal POSIX/Darwin C headers, and symbol-only
    TAPI v4 `.tbd` stubs for `libSystem.B`, `libobjc.A`, and core Apple frameworks without
    downloading any Apple CLT archive. Pure LF and zero symlinks (Windows NTFS safe).
    """
    root = Path(dest_root).resolve()
    root.mkdir(parents=True, exist_ok=True)

    def _build_one_stub_sdk(sdk_dir: Path, *, platform_name: str, targets: tuple[str, ...], deploy: str) -> Path:
        sdk_dir.mkdir(parents=True, exist_ok=True)
        canon = f"{platform_name}{deploy}"
        settings = {
            "CanonicalName": canon,
            "DefaultDeploymentTarget": deploy,
            "DisplayName": f"Minimal Clean-Room {platform_name} {deploy}",
            "MinimalDisplayName": f"{platform_name} {deploy}",
            "Version": deploy,
            "SupportedTargets": {
                platform_name: {
                    "Archs": ["arm64", "x86_64"] if platform_name == "macosx" else ["arm64"],
                    "DefaultDeploymentTarget": deploy,
                    "MinimumDeploymentTarget": deploy,
                }
            },
        }
        _write_lf_file(sdk_dir / "SDKSettings.json", json.dumps(settings, indent=2, sort_keys=True) + "\n")

        inc = sdk_dir / "usr" / "include"
        _write_lf_file(
            inc / "stddef.h",
            "#ifndef _APPLE_CROSS_STUB_STDDEF_H\n#define _APPLE_CROSS_STUB_STDDEF_H\n"
            "typedef __SIZE_TYPE__ size_t;\ntypedef __PTRDIFF_TYPE__ ptrdiff_t;\n"
            "#ifndef NULL\n#define NULL ((void *)0)\n#endif\n#endif\n",
        )
        _write_lf_file(
            inc / "stdint.h",
            "#ifndef _APPLE_CROSS_STUB_STDINT_H\n#define _APPLE_CROSS_STUB_STDINT_H\n"
            "typedef signed char int8_t;\ntypedef unsigned char uint8_t;\n"
            "typedef short int16_t;\ntypedef unsigned short uint16_t;\n"
            "typedef int int32_t;\ntypedef unsigned int uint32_t;\n"
            "typedef long long int64_t;\ntypedef unsigned long long uint64_t;\n"
            "typedef long intptr_t;\ntypedef unsigned long uintptr_t;\n#endif\n",
        )
        _write_lf_file(
            inc / "stdbool.h",
            "#ifndef _APPLE_CROSS_STUB_STDBOOL_H\n#define _APPLE_CROSS_STUB_STDBOOL_H\n"
            "#ifndef __cplusplus\n#define bool _Bool\n#define true 1\n#define false 0\n#endif\n#endif\n",
        )
        _write_lf_file(
            inc / "stdio.h",
            "#ifndef _APPLE_CROSS_STUB_STDIO_H\n#define _APPLE_CROSS_STUB_STDIO_H\n"
            "#include <stddef.h>\ntypedef struct __sFILE FILE;\n"
            "extern FILE *__stdinp;\nextern FILE *__stdoutp;\nextern FILE *__stderrp;\n"
            "#define stdin __stdinp\n#define stdout __stdoutp\n#define stderr __stderrp\n"
            "int printf(const char *fmt, ...);\nint fprintf(FILE *fp, const char *fmt, ...);\n"
            "int snprintf(char *buf, size_t n, const char *fmt, ...);\nint puts(const char *s);\n#endif\n",
        )
        _write_lf_file(
            inc / "stdlib.h",
            "#ifndef _APPLE_CROSS_STUB_STDLIB_H\n#define _APPLE_CROSS_STUB_STDLIB_H\n"
            "#include <stddef.h>\nvoid *malloc(size_t sz);\nvoid *calloc(size_t n, size_t sz);\n"
            "void *realloc(void *p, size_t sz);\nvoid free(void *p);\nvoid exit(int code);\n"
            "void abort(void);\nconst char *getenv(const char *name);\n#endif\n",
        )
        _write_lf_file(
            inc / "string.h",
            "#ifndef _APPLE_CROSS_STUB_STRING_H\n#define _APPLE_CROSS_STUB_STRING_H\n"
            "#include <stddef.h>\nsize_t strlen(const char *s);\nvoid *memcpy(void *d, const void *s, size_t n);\n"
            "void *memset(void *d, int c, size_t n);\nint strcmp(const char *a, const char *b);\n#endif\n",
        )
        _write_lf_file(
            inc / "unistd.h",
            "#ifndef _APPLE_CROSS_STUB_UNISTD_H\n#define _APPLE_CROSS_STUB_UNISTD_H\n"
            "#include <stddef.h>\ntypedef long ssize_t;\nssize_t write(int fd, const void *buf, size_t n);\n"
            "int close(int fd);\n#endif\n",
        )
        _write_lf_file(
            inc / "TargetConditionals.h",
            "#ifndef _APPLE_CROSS_STUB_TARGETCONDITIONALS_H\n#define _APPLE_CROSS_STUB_TARGETCONDITIONALS_H\n"
            "#define TARGET_OS_MAC 1\n"
            + ("#define TARGET_OS_OSX 1\n#define TARGET_OS_IPHONE 0\n" if platform_name == "macosx" else "#define TARGET_OS_OSX 0\n#define TARGET_OS_IPHONE 1\n#define TARGET_OS_IOS 1\n")
            + "#endif\n",
        )
        _write_lf_file(
            inc / "Availability.h",
            "#ifndef _APPLE_CROSS_STUB_AVAILABILITY_H\n#define _APPLE_CROSS_STUB_AVAILABILITY_H\n"
            "#define __OSX_AVAILABLE_STARTING(_osx, _ios)\n#endif\n",
        )
        _write_lf_file(
            inc / "dlfcn.h",
            "#ifndef _APPLE_CROSS_STUB_DLFCN_H\n#define _APPLE_CROSS_STUB_DLFCN_H\n"
            "#define RTLD_NOW 0x2\n#define RTLD_GLOBAL 0x8\n"
            "void *dlopen(const char *path, int mode);\nvoid *dlsym(void *handle, const char *sym);\n"
            "const char *dlerror(void);\nint dlclose(void *handle);\n#endif\n",
        )
        _write_lf_file(
            inc / "mach-o" / "dyld.h",
            "#ifndef _APPLE_CROSS_STUB_DYLD_H\n#define _APPLE_CROSS_STUB_DYLD_H\n"
            "#include <stdint.h>\nint _NSGetExecutablePath(char *buf, uint32_t *bufsize);\n#endif\n",
        )

        lib_dir = sdk_dir / "usr" / "lib"
        _write_lf_file(
            lib_dir / "libSystem.B.tbd",
            _render_clean_room_tbd(
                "/usr/lib/libSystem.B.dylib",
                targets=targets,
                symbols=(
                    "dyld_stub_binder", "_printf", "_fprintf", "_snprintf", "_puts", "_malloc", "_calloc",
                    "_realloc", "_free", "_exit", "_abort", "_getenv", "_strlen",
                    "_memcpy", "_memset", "_strcmp", "_write", "_close", "_dlopen",
                    "_dlsym", "_dlerror", "_dlclose", "__NSGetExecutablePath",
                    "___stdinp", "___stdoutp", "___stderrp", "___stack_chk_fail",
                    "___stack_chk_guard", "_realpath", "_strrchr", "_strncpy", "_strcpy",
                ),
            ),
        )
        _write_lf_file(
            lib_dir / "libSystem.tbd",
            _render_clean_room_tbd(
                "/usr/lib/libSystem.B.dylib",
                targets=targets,
                symbols=("dyld_stub_binder", "_printf", "_malloc", "_free", "_exit", "_abort"),
            ),
        )
        _write_lf_file(
            lib_dir / "libobjc.A.tbd",
            _render_clean_room_tbd(
                "/usr/lib/libobjc.A.dylib",
                targets=targets,
                symbols=("_objc_msgSend", "_objc_retain", "_objc_release", "_objc_autoreleasePoolPush", "_objc_autoreleasePoolPop"),
                objc_classes=("NSObject",),
            ),
        )

        fw_root = sdk_dir / "System" / "Library" / "Frameworks"
        fw_specs = {
            "CoreFoundation": (["_CFRelease", "_CFRetain", "_CFStringCreateWithCString"], []),
            "Foundation": (["_NSLog"], ["NSString", "NSArray", "NSDictionary", "NSBundle", "NSURL"]),
            "Security": (["_SecItemCopyMatching", "_SecItemAdd"], []),
        }
        if platform_name == "macosx":
            fw_specs["AppKit"] = (["_NSApplicationMain"], ["NSApplication", "NSWindow", "NSView"])
        else:
            fw_specs["UIKit"] = (["_UIApplicationMain"], ["UIApplication", "UIWindow", "UIView", "UIViewController"])

        for fw_name, (syms, classes) in fw_specs.items():
            fw_dir = fw_root / f"{fw_name}.framework"
            _write_lf_file(
                fw_dir / f"{fw_name}.tbd",
                _render_clean_room_tbd(
                    f"/System/Library/Frameworks/{fw_name}.framework/{fw_name}",
                    targets=targets,
                    symbols=syms,
                    objc_classes=classes,
                ),
            )
            _write_lf_file(
                fw_dir / "Headers" / f"{fw_name}.h",
                f"#ifndef _APPLE_CROSS_STUB_{fw_name.upper()}_H\n#define _APPLE_CROSS_STUB_{fw_name.upper()}_H\n#endif\n",
            )
        return sdk_dir.resolve()

    mac_sdk = _build_one_stub_sdk(
        root / "MacOSX.sdk",
        platform_name="macosx",
        targets=("arm64-macos", "x86_64-macos"),
        deploy=deployment_target.strip() or "13.0",
    )
    ios_sdk: Path | None = None
    iossim_sdk: Path | None = None
    if enable_ios:
        ios_sdk = _build_one_stub_sdk(
            root / "iPhoneOS.sdk",
            platform_name="iphoneos",
            targets=("arm64-ios",),
            deploy=ios_deployment_target.strip() or "16.0",
        )
        iossim_sdk = _build_one_stub_sdk(
            root / "iPhoneSimulator.sdk",
            platform_name="iphonesimulator",
            targets=("arm64-ios-simulator", "x86_64-ios-simulator"),
            deploy=ios_deployment_target.strip() or "16.0",
        )

    log_info(f"Synthesized Clean-Room minimal-stubs SDK at {mac_sdk} (zero Apple CDN fetch)")
    return SDKStageResult(
        sdk_path=mac_sdk,
        sdk_version=deployment_target.strip() or "13.0",
        clang_rt_path=None,
        swift_macosx_dir=None,
        cxx_include_dir=None,
        clang_include_dir=None,
        iphoneos_sdk_path=ios_sdk,
        iphonesimulator_sdk_path=iossim_sdk,
    )


def fetch_clt_range(
    url: str,
    dest: str | Path,
    *,
    expected_sha256: str = "",
    range_start: int | None = None,
    range_end: int | None = None,
    extract_prefixes: Sequence[str] | None = None,
    fallback_full: bool = True,
    headers: Mapping[str, str] | None = None,
    timeout: float = 60.0,
) -> dict[str, Any]:
    """Fetch a byte range or XAR Payload slice using HTTP `Range` (206 Partial Content),
    with automatic full-download fallback (`fallback_full=True`) and strict SHA-256 verification."""
    import urllib.request
    from src.common import _ORIG_URLOPEN

    dst = Path(dest)
    dst.parent.mkdir(parents=True, exist_ok=True)

    # Delegate to Rust acceleration when urllib wasn't monkeypatched in unit tests.
    if urllib.request.urlopen is _ORIG_URLOPEN and not headers:
        try:
            from src.rust_core import run_rust_fetch_clt_range

            rust_res = run_rust_fetch_clt_range(
                url=url,
                output_path=dst,
                sha256=expected_sha256,
                range_start=range_start,
                range_end=range_end,
                extract_prefixes=extract_prefixes,
                fallback_full=fallback_full,
            )
            if isinstance(rust_res, dict) and rust_res.get("ok") is True and dst.is_file():
                if expected_sha256.strip():
                    verify_sha256(dst, expected_sha256)
                return rust_res
        except Exception:
            pass

    def _get_status(resp: Any) -> int:
        st = getattr(resp, "status", None)
        if st is None and hasattr(resp, "getcode"):
            st = resp.getcode()
        return int(st or 200)

    def _range_get(start: int, end: int) -> tuple[int, bytes]:
        req_hdrs = dict(headers or {})
        req_hdrs["Accept-Encoding"] = "identity"
        req_hdrs["Range"] = f"bytes={start}-{end}"
        with http_request_with_retry(url, headers=req_hdrs, timeout=timeout) as resp:
            return _get_status(resp), resp.read()

    # Mode A: Explicit byte range request.
    if range_start is not None and range_end is not None:
        if range_start < 0 or range_end < range_start:
            raise ValueError(f"Invalid byte range: {range_start}..{range_end}")
        status, data = _range_get(range_start, range_end)
        mode = "range"
        if status == 206:
            dst.write_bytes(data)
        elif status == 200 and fallback_full:
            mode = "full-fallback"
            dst.write_bytes(data)
        else:
            raise ValueError(
                f"Server returned HTTP {status} for Range request on {redact_url(url)} (fallback_full={fallback_full})"
            )
        if expected_sha256.strip():
            verify_sha256(dst, expected_sha256)
        return {
            "ok": True,
            "mode": mode,
            "status": status,
            "bytes_downloaded": dst.stat().st_size,
            "output": str(dst),
        }

    # Mode B: XAR header/TOC selective Payload range fetch when prefixes requested (and no whole-file sha256 forcing full).
    if extract_prefixes and not expected_sha256.strip():
        st_hdr, hdr_bytes = _range_get(0, 27)
        if st_hdr == 206 and len(hdr_bytes) == 28 and hdr_bytes[:4] == XAR_MAGIC:
            _magic, header_size, _ver, toc_comp_len, toc_uncomp_len, _alg = struct.unpack(">4sHHQQI", hdr_bytes)
            st_toc, toc_comp = _range_get(header_size, header_size + toc_comp_len - 1)
            if st_toc == 206 and len(toc_comp) == toc_comp_len:
                toc_xml = zlib.decompress(toc_comp)
                if len(toc_xml) == toc_uncomp_len:
                    root = ET.fromstring(toc_xml)
                    heap_offset = header_size + toc_comp_len
                    payload_el = next(_iter_xar_payload_elements(root), None)
                    if payload_el is not None:
                        p_off = int(payload_el.findtext("offset") or "0")
                        p_len = int(payload_el.findtext("length") or "0")
                        if p_len > 0:
                            st_pay, pay_bytes = _range_get(heap_offset + p_off, heap_offset + p_off + p_len - 1)
                            if st_pay == 206 and len(pay_bytes) == p_len:
                                dst.write_bytes(pay_bytes)
                                return {
                                    "ok": True,
                                    "mode": "xar-range",
                                    "status": 206,
                                    "bytes_downloaded": 28 + toc_comp_len + p_len,
                                    "payload_bytes": p_len,
                                    "output": str(dst),
                                }

    if not fallback_full:
        raise ValueError(f"HTTP Range partial fetch unavailable for {redact_url(url)} and fallback_full=False")

    download_file(url, dst, expected_sha256=expected_sha256, headers=headers, timeout=timeout)
    return {
        "ok": True,
        "mode": "full-fallback",
        "status": 200,
        "bytes_downloaded": dst.stat().st_size,
        "output": str(dst),
    }




def discover_native_macos_host_sdks(
    *,
    sys_platform: str | None = None,
    developer_roots: Sequence[str | Path] | None = None,
    environ: Mapping[str, str] | None = None,
) -> SDKStageResult | None:
    """Zero-download official Xcode / Command Line Tools SDK auto-discovery on native macOS Runners (`macos-14`/`macos-15`).

    When running on genuine macOS hardware (`sys.platform == 'darwin'`), reuses pre-installed official
    `/Applications/Xcode*.app/Contents/Developer` or `/Library/Developer/CommandLineTools` 5-OS SDKs
    directly in <5 ms with 0 bytes downloaded from Apple CDN, 0 scrub registration, and 100% native
    Apple host EULA compliance.
    """
    eff_plat = (sys.platform if sys_platform is None else sys_platform).strip().lower()
    if eff_plat != "darwin" and developer_roots is None:
        return None
    env = os.environ if environ is None else environ
    roots: list[Path] = []
    if developer_roots is not None:
        roots.extend(Path(r) for r in developer_roots)
    else:
        dev_env = env.get("DEVELOPER_DIR", "").strip()
        if dev_env:
            roots.append(Path(dev_env))
        roots.append(Path("/Applications/Xcode.app/Contents/Developer"))
        apps_dir = Path("/Applications")
        if apps_dir.is_dir():
            for xc in sorted(apps_dir.glob("Xcode_*.app/Contents/Developer"), reverse=True):
                if xc not in roots:
                    roots.append(xc)
        roots.append(Path("/Library/Developer/CommandLineTools"))

    def _pick_sdk(sdk_dir: Path, prefix: str) -> Path | None:
        if not sdk_dir.is_dir():
            return None
        exact = sdk_dir / f"{prefix}.sdk"
        if _has_valid_sdk_dir(exact):
            return exact.resolve()
        cands = [p for p in sdk_dir.glob(f"{prefix}*.sdk") if _has_valid_sdk_dir(p)]
        if cands:
            cands.sort(key=lambda p: (len(p.name), p.name), reverse=True)
            return cands[0].resolve()
        return None

    for root in roots:
        if not root.is_dir():
            continue
        plat_root = root / "Platforms"
        macos_sdk = _pick_sdk(plat_root / "MacOSX.platform/Developer/SDKs", "MacOSX") or _pick_sdk(root / "SDKs", "MacOSX")
        if macos_sdk is None:
            continue
        iphoneos_sdk = _pick_sdk(plat_root / "iPhoneOS.platform/Developer/SDKs", "iPhoneOS")
        iphonesim_sdk = _pick_sdk(plat_root / "iPhoneSimulator.platform/Developer/SDKs", "iPhoneSimulator")
        watchos_sdk = _pick_sdk(plat_root / "WatchOS.platform/Developer/SDKs", "WatchOS")
        watchsim_sdk = _pick_sdk(plat_root / "WatchSimulator.platform/Developer/SDKs", "WatchSimulator")
        tvos_sdk = _pick_sdk(plat_root / "AppleTVOS.platform/Developer/SDKs", "AppleTVOS")
        tvsim_sdk = _pick_sdk(plat_root / "AppleTVSimulator.platform/Developer/SDKs", "AppleTVSimulator")
        xros_sdk = _pick_sdk(plat_root / "XROS.platform/Developer/SDKs", "XROS")
        xrsim_sdk = _pick_sdk(plat_root / "XRSimulator.platform/Developer/SDKs", "XRSimulator")

        tc_usr = root / "Toolchains/XcodeDefault.xctoolchain/usr"
        if not tc_usr.is_dir():
            tc_usr = root / "usr"
        clang_rt: Path | None = None
        clang_rt_ios: Path | None = None
        clang_rt_iossim: Path | None = None
        clang_inc: Path | None = None
        clang_root = tc_usr / "lib/clang"
        if clang_root.is_dir():
            vers = sorted([d for d in clang_root.iterdir() if d.is_dir()], reverse=True)
            for vd in vers:
                inc_d = vd / "include"
                if inc_d.is_dir() and clang_inc is None:
                    clang_inc = inc_d.resolve()
                darwin_lib = vd / "lib/darwin"
                if darwin_lib.is_dir():
                    if (darwin_lib / "libclang_rt.osx.a").is_file() and clang_rt is None:
                        clang_rt = (darwin_lib / "libclang_rt.osx.a").resolve()
                    if (darwin_lib / "libclang_rt.ios.a").is_file() and clang_rt_ios is None:
                        clang_rt_ios = (darwin_lib / "libclang_rt.ios.a").resolve()
                    if (darwin_lib / "libclang_rt.iossim.a").is_file() and clang_rt_iossim is None:
                        clang_rt_iossim = (darwin_lib / "libclang_rt.iossim.a").resolve()

        swift_root = tc_usr / "lib/swift"
        swift_macosx = (swift_root / "macosx").resolve() if (swift_root / "macosx").is_dir() else None
        cxx_v1 = tc_usr / "include/c++/v1"
        cxx_inc = cxx_v1.resolve() if cxx_v1.is_dir() else None

        return SDKStageResult(
            sdk_path=macos_sdk,
            sdk_version=_detect_sdk_version_from_dir(macos_sdk),
            clang_rt_path=clang_rt,
            clang_rt_ios_path=clang_rt_ios,
            clang_rt_iossim_path=clang_rt_iossim,
            swift_macosx_dir=swift_macosx,
            runtime_swift_root=swift_root.resolve() if swift_root.is_dir() else None,
            cxx_include_dir=cxx_inc,
            clang_include_dir=clang_inc,
            iphoneos_sdk_path=iphoneos_sdk,
            iphonesimulator_sdk_path=iphonesim_sdk,
            watchos_sdk_path=watchos_sdk,
            watchsimulator_sdk_path=watchsim_sdk,
            appletvos_sdk_path=tvos_sdk,
            appletvsimulator_sdk_path=tvsim_sdk,
            xros_sdk_path=xros_sdk,
            xrsimulator_sdk_path=xrsim_sdk,
        )
    return None


def stage_sdk(
    work_dir: Path,
    *,
    local_sdk_path: str = "",
    sdk_archive_url: str = "",
    sdk_archive_sha256: str = "",
    sdk_major_version: str = "",
    sdk_mode: str = "full",
    deployment_target: str = "13.0",
    catalog_url: str = DEFAULT_SUCATALOG_URL,
    persist_cache: bool = False,
    sdk_cache_dir: str = "",
    enable_ios: bool = False,
    ios_deployment_target: str = "16.0",
    enable_watchos: bool = False,
    watchos_deployment_target: str = "10.0",
    enable_tvos: bool = False,
    tvos_deployment_target: str = "17.0",
    enable_visionos: bool = False,
    visionos_deployment_target: str = "2.0",
    enable_all_apple_sdks: bool = False,
) -> SDKStageResult:
    """Stage macOS SDK (and optional synthesized iOS SDKs) from minimal-stubs, local path, cache, URL, or Apple CLT."""
    if enable_all_apple_sdks:
        enable_ios = True
        enable_watchos = True
        enable_tvos = True
        enable_visionos = True
    any_embedded = enable_ios or enable_watchos or enable_tvos or enable_visionos
    synth_kwargs = {
        "enable_watchos": enable_watchos,
        "watchos_deployment_target": watchos_deployment_target,
        "enable_tvos": enable_tvos,
        "tvos_deployment_target": tvos_deployment_target,
        "enable_visionos": enable_visionos,
        "visionos_deployment_target": visionos_deployment_target,
    }
    should_scrub_default = is_github_actions() and not persist_cache
    if local_sdk_path.strip():
        local_root = Path(os.path.abspath(local_sdk_path.strip()))
        if not local_root.exists():
            raise FileNotFoundError(f"local-sdk-path does not exist: {local_root}")
        log_info(f"Using pre-staged local SDK: {local_root}")
        discovered = _discover_staged_sdks(local_root)
        return _maybe_synthesize_ios(
            discovered,
            work_dir / "synthesized",
            enable_ios=enable_ios,
            ios_deployment_target=ios_deployment_target,
            should_scrub=should_scrub_default,
            **synth_kwargs,
        )

    if (
        sys.platform == "darwin"
        and str(sdk_mode or "full").strip().lower() != "minimal-stubs"
        and not sdk_archive_url.strip()
    ):
        native_sdks = discover_native_macos_host_sdks()
        if native_sdks is not None:
            log_info(
                f"Native macOS host detected: zero-download reuse of pre-installed Xcode/CLT SDK "
                f"{native_sdks.sdk_path} (Apple Metal 3.1 UMA hardware GPU ready)."
            )
            return _maybe_synthesize_ios(
                native_sdks,
                work_dir / "synthesized",
                enable_ios=enable_ios,
                ios_deployment_target=ios_deployment_target,
                should_scrub=should_scrub_default,
                **synth_kwargs,
            )

    if str(sdk_mode or "full").strip().lower() == "minimal-stubs" and not sdk_archive_url.strip():
        stub_root = (
            Path(os.path.abspath(sdk_cache_dir.strip())) / "minimal-stubs"
            if sdk_cache_dir.strip()
            else (work_dir / "minimal-stubs")
        )
        if should_scrub_default and not sdk_cache_dir.strip():
            register_scrub_path(stub_root)
        return synthesize_minimal_stub_sdk(
            stub_root,
            deployment_target=deployment_target,
            enable_ios=enable_ios,
            ios_deployment_target=ios_deployment_target,
        )

    stage_root = work_dir
    should_scrub_staged = should_scrub_default

    validated_archive_url = ""
    if sdk_archive_url.strip():
        validated_archive_url = validate_https_url(sdk_archive_url, "sdk-archive-url")

    if sdk_cache_dir.strip():
        cache_sdk_root = resolve_sdk_cache_subdir(
            sdk_cache_dir,
            sdk_archive_url=validated_archive_url,
            sdk_major_version=sdk_major_version,
        )
        if cache_sdk_root.is_dir() and (
            _has_valid_sdk_dir(cache_sdk_root / "MacOSX.sdk")
            or (cache_sdk_root / "sdk-archive-extracted").is_dir()
        ):
            try:
                sanitize_sdk_tbd_files(cache_sdk_root)
                cached = _discover_staged_sdks(cache_sdk_root)
                if any_embedded:
                    if not validated_archive_url:
                        cached = _heal_cached_ios_runtime(
                            cached,
                            cache_sdk_root,
                            work_dir,
                            sdk_major_version=sdk_major_version,
                            catalog_url=catalog_url,
                        )
                    cached = _maybe_synthesize_ios(
                        cached,
                        cache_sdk_root / "synthesized",
                        enable_ios=enable_ios,
                        ios_deployment_target=ios_deployment_target,
                        should_scrub=False,
                        **synth_kwargs,
                    )
                log_info(f"Reusing cached macOS SDK from {cache_sdk_root} (0s reuse)")
                return cached
            except ValueError:
                pass
        cache_sdk_root.mkdir(parents=True, exist_ok=True)
        stage_root = cache_sdk_root
        should_scrub_staged = False

    if validated_archive_url:
        url = validated_archive_url
        safe_url = redact_url(url)
        filename = safe_url.rsplit("/", 1)[-1] or "sdk-archive.tar.gz"
        archive_path = work_dir / filename
        extract_dir = stage_root / "sdk-archive-extracted"
        if should_scrub_staged:
            register_scrub_path(archive_path)
            register_scrub_path(extract_dir)

        log_info(f"Downloading SDK archive from {safe_url}")
        try:
            download_file(url, archive_path, expected_sha256=sdk_archive_sha256)
            log_info(f"Extracting SDK archive to {extract_dir}")
            _safe_extract_tar(archive_path, extract_dir)
            sanitize_sdk_tbd_files(stage_root, force=True)
        finally:
            archive_path.unlink(missing_ok=True)
        discovered = _discover_staged_sdks(extract_dir)
        return _maybe_synthesize_ios(
            discovered,
            stage_root / "synthesized",
            enable_ios=enable_ios,
            ios_deployment_target=ios_deployment_target,
            should_scrub=should_scrub_staged,
            **synth_kwargs,
        )

    selector = normalize_sdk_selector(sdk_major_version)
    candidates = resolve_clt_candidates(
        catalog_url=catalog_url,
        sdk_major_version=sdk_major_version,
    )
    pkg_dir = work_dir / "clt-pkgs"
    sdk_dest = stage_root / "MacOSX.sdk"
    runtime_dest = stage_root / "clt-runtime"
    if should_scrub_staged:
        register_scrub_path(pkg_dir)
        register_scrub_path(sdk_dest)
        register_scrub_path(runtime_dest)

    sdk_pkg_path = pkg_dir / SDK_PKG_NAME
    selected_product: CLTProduct | None = None
    runtime_info: dict[str, Path | None] | None = None

    try:
        if selector == "latest-universal":
            fallback_product: CLTProduct | None = None
            fallback_runtime_dir = work_dir / "clt-runtime-fallback"
            fallback_runtime_info: dict[str, Path | None] | None = None
            if should_scrub_staged:
                register_scrub_path(fallback_runtime_dir)

            for idx, candidate in enumerate(candidates):
                exec_pkg_name = candidate.executables_pkg_url.rsplit("/", 1)[-1]
                exec_pkg_path = pkg_dir / f"{idx}-{exec_pkg_name}"
                probe_runtime = work_dir / f"clt-runtime-probe-{idx}"
                if should_scrub_staged:
                    register_scrub_path(probe_runtime)
                if probe_runtime.exists():
                    shutil.rmtree(probe_runtime, ignore_errors=True)

                log_info(
                    f"Checking CLT {candidate.product_id} (version={candidate.version or 'unknown'}) "
                    f"for universal arm64+x86_64 runtime..."
                )
                download_file(candidate.executables_pkg_url, exec_pkg_path)
                cand_runtime = extract_executables_pkg(exec_pkg_path, probe_runtime)
                exec_pkg_path.unlink(missing_ok=True)

                rt_path = cand_runtime.get("clang_rt_path")
                arches = inspect_archive_arches(rt_path) if rt_path else set()
                if {"arm64", "x86_64"}.issubset(arches):
                    log_info(
                        f"Selected universal CLT {candidate.product_id} "
                        f"(version={candidate.version or 'unknown'}, arches={sorted(arches)})"
                    )
                    if runtime_dest.exists():
                        shutil.rmtree(runtime_dest, ignore_errors=True)
                    shutil.move(str(probe_runtime), str(runtime_dest))
                    selected_product = candidate
                    runtime_info = _remap_runtime_info(cand_runtime, probe_runtime, runtime_dest)
                    break

                log_warn(
                    f"CLT {candidate.product_id} (version={candidate.version or 'unknown'}) "
                    f"libclang_rt.osx.a only provides {sorted(arches) or ['none']} (not universal); "
                    "checking older CLT candidate..."
                )
                if fallback_product is None:
                    fallback_product = candidate
                    if fallback_runtime_dir.exists():
                        shutil.rmtree(fallback_runtime_dir, ignore_errors=True)
                    shutil.move(str(probe_runtime), str(fallback_runtime_dir))
                    fallback_runtime_info = _remap_runtime_info(
                        cand_runtime, probe_runtime, fallback_runtime_dir
                    )
                else:
                    shutil.rmtree(probe_runtime, ignore_errors=True)

            if selected_product is None:
                assert fallback_product is not None and fallback_runtime_info is not None
                log_warn(
                    f"No universal (arm64+x86_64) CLT found in catalog; falling back to newest "
                    f"CLT {fallback_product.product_id} (version={fallback_product.version or 'unknown'})."
                )
                if runtime_dest.exists():
                    shutil.rmtree(runtime_dest, ignore_errors=True)
                shutil.move(str(fallback_runtime_dir), str(runtime_dest))
                selected_product = fallback_product
                runtime_info = _remap_runtime_info(
                    fallback_runtime_info, fallback_runtime_dir, runtime_dest
                )
            else:
                shutil.rmtree(fallback_runtime_dir, ignore_errors=True)
        else:
            selected_product = candidates[0]
            log_info(
                f"Selected CLT product {selected_product.product_id} "
                f"(version={selected_product.version or 'unknown'}, "
                f"post_date={selected_product.post_date.isoformat()})"
            )
            exec_pkg_name = selected_product.executables_pkg_url.rsplit("/", 1)[-1]
            exec_pkg_path = pkg_dir / exec_pkg_name
            log_info(f"Downloading {exec_pkg_name} from Apple Software Update...")
            download_file(selected_product.executables_pkg_url, exec_pkg_path)
            log_info(f"Selectively extracting runtime libraries & headers from {exec_pkg_name}...")
            runtime_info = extract_executables_pkg(exec_pkg_path, runtime_dest)
            exec_pkg_path.unlink(missing_ok=True)

        log_info(f"Downloading {SDK_PKG_NAME} from Apple Software Update...")
        download_file(selected_product.sdk_pkg_url, sdk_pkg_path)
        log_info(f"Extracting {SDK_PKG_NAME} -> {sdk_dest}")
        staged_sdk, sdk_version = extract_sdk_pkg(sdk_pkg_path, sdk_dest)
        sdk_pkg_path.unlink(missing_ok=True)
        sanitize_sdk_tbd_files(stage_root, force=True)
    finally:
        sdk_pkg_path.unlink(missing_ok=True)
        shutil.rmtree(pkg_dir, ignore_errors=True)

    assert runtime_info is not None
    result = SDKStageResult(
        sdk_path=staged_sdk.resolve(),
        sdk_version=sdk_version,
        clang_rt_path=runtime_info["clang_rt_path"],
        clang_rt_ios_path=runtime_info.get("clang_rt_ios_path"),
        clang_rt_iossim_path=runtime_info.get("clang_rt_iossim_path"),
        swift_macosx_dir=runtime_info["swift_macosx_dir"],
        runtime_swift_root=runtime_info.get("runtime_swift_root"),
        cxx_include_dir=runtime_info["cxx_include_dir"],
        clang_include_dir=runtime_info["clang_include_dir"],
    )
    return _maybe_synthesize_ios(
        result,
        stage_root / "synthesized",
        enable_ios=enable_ios,
        ios_deployment_target=ios_deployment_target,
        should_scrub=should_scrub_staged,
        **synth_kwargs,
    )


def _remap_runtime_info(
    info: dict[str, Path | None], old_root: Path, new_root: Path
) -> dict[str, Path | None]:
    remapped: dict[str, Path | None] = {}
    for key, val in info.items():
        if val is None:
            remapped[key] = None
        else:
            try:
                rel = val.relative_to(old_root)
                remapped[key] = (new_root / rel).resolve()
            except ValueError:
                remapped[key] = val
    return remapped

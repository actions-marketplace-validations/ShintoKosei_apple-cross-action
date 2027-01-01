"""Pure-Python binary verifier for macOS Mach-O binaries, bundles, UDIF .dmg, Flat .pkg, and .xcframework.

Implements Apple `<mach-o/loader.h>` and Code Signing SuperBlob structural verification
using only the Python standard library (zero macOS SDK or third-party dependencies):
  - Thin 64-bit & Universal/Fat Mach-O architecture, platform, filetype, and `__LINKEDIT` audit
  - `LC_CODE_SIGNATURE` big-endian `CS_SuperBlob` (`0xFADE0CC0`) & `CodeDirectory` (`0xFADE0C02`)
  - Embedded XML Entitlements (`CSSLOT_ENTITLEMENTS=5`, `0xFADE7171`) plist equality check
  - Dynamic linkage & `@rpath` / `@executable_path` / `@loader_path` closure audit
  - Recursive nested bundle scan (`.app`, `.vst3`, `.clap`, `.component`, `.framework`, `.bundle`)
  - UDIF `koly` v4 `.dmg`, Flat XAR/BOMStore `.pkg`, and `.xcframework`/`.xcframework.zip`

CLI usage:
    python3 -m src.verify_artifacts --path <artifact> --arches arm64,x86_64 --check-linkage --check-nested
    python3 -m src.verify_artifacts --macho <path> --dmg <path>
"""

from __future__ import annotations

import argparse
import json
import os
import plistlib
import re
import struct
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

# Mach-O magic numbers (<mach-o/loader.h>, <mach-o/fat.h>)
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA

# Mach-O CPU types
CPU_TYPE_X86_64 = 0x01000007
CPU_TYPE_ARM64 = 0x0100000C

CPU_TYPE_NAMES: dict[int, str] = {
    CPU_TYPE_ARM64: "arm64",
    CPU_TYPE_X86_64: "x86_64",
}

ARCH_TO_CPU_TYPE: dict[str, int] = {
    "arm64": CPU_TYPE_ARM64,
    "aarch64": CPU_TYPE_ARM64,
    "x86_64": CPU_TYPE_X86_64,
    "x64": CPU_TYPE_X86_64,
    "amd64": CPU_TYPE_X86_64,
}

# Mach-O load commands (<mach-o/loader.h>)
LC_REQ_DYLD = 0x80000000
LC_SYMTAB = 0x02
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x18 | LC_REQ_DYLD
LC_SEGMENT_64 = 0x19
LC_RPATH = 0x1C | LC_REQ_DYLD
LC_CODE_SIGNATURE = 0x1D
LC_REEXPORT_DYLIB = 0x1F | LC_REQ_DYLD
LC_LAZY_LOAD_DYLIB = 0x20
LC_LOAD_UPWARD_DYLIB = 0x23 | LC_REQ_DYLD
LC_BUILD_VERSION = 0x32

_DYLIB_LOAD_COMMANDS = frozenset(
    {
        LC_LOAD_DYLIB,
        LC_LOAD_WEAK_DYLIB,
        0x18,  # Unmasked LC_LOAD_WEAK_DYLIB fallback
        LC_REEXPORT_DYLIB,
        0x1F,  # Unmasked LC_REEXPORT_DYLIB fallback
        LC_LAZY_LOAD_DYLIB,
        LC_LOAD_UPWARD_DYLIB,
        0x23,  # Unmasked LC_LOAD_UPWARD_DYLIB fallback
    }
)
_WEAK_DYLIB_COMMANDS = frozenset({LC_LOAD_WEAK_DYLIB, 0x18})
_RPATH_COMMANDS = frozenset({LC_RPATH, 0x1C})

# Code Signing SuperBlob constants (big-endian)
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSSLOT_CODEDIRECTORY = 0
CSSLOT_ENTITLEMENTS = 5

# Mach-O file types (mach_header_64.filetype)
MH_OBJECT = 0x1
MH_EXECUTE = 0x2
MH_DYLIB = 0x6
MH_BUNDLE = 0x8

FILETYPE_NAMES: dict[int, str] = {
    MH_OBJECT: "object",
    MH_EXECUTE: "execute",
    MH_DYLIB: "dylib",
    MH_BUNDLE: "bundle",
}

NAME_TO_FILETYPE: dict[str, int] = {
    "object": MH_OBJECT,
    "mh_object": MH_OBJECT,
    "execute": MH_EXECUTE,
    "mh_execute": MH_EXECUTE,
    "dylib": MH_DYLIB,
    "mh_dylib": MH_DYLIB,
    "bundle": MH_BUNDLE,
    "mh_bundle": MH_BUNDLE,
}

# Mach-O platform identifiers (LC_BUILD_VERSION.platform)
PLATFORM_MACOS = 1
PLATFORM_IOS = 2
PLATFORM_TVOS = 3
PLATFORM_WATCHOS = 4
PLATFORM_BRIDGEOS = 5
PLATFORM_MACCATALYST = 6
PLATFORM_IOSSIMULATOR = 7
PLATFORM_TVOSSIMULATOR = 8
PLATFORM_WATCHOSSIMULATOR = 9
PLATFORM_DRIVERKIT = 10
PLATFORM_XROS = 11
PLATFORM_VISIONOS = 11
PLATFORM_XROSSIMULATOR = 12
PLATFORM_VISIONOSSIMULATOR = 12

_MACOS_ONLY_FRAMEWORKS: frozenset[str] = frozenset({
    "AppKit",
    "AppleScriptKit",
    "AppleScriptObjC",
    "ApplicationServices",
    "Automator",
    "Carbon",
    "Cocoa",
    "Collaboration",
    "CoreWLAN",
    "DiscRecording",
    "DiscRecordingUI",
    "DiskArbitration",
    "DVDPlayback",
    "ExceptionHandling",
    "FinderSync",
    "GLUT",
    "InputMethodKit",
    "InstallerPlugins",
    "OpenDirectory",
    "OSAKit",
    "PreferencePanes",
    "Quartz",
    "ScreenSaver",
    "ScriptingBridge",
    "SecurityInterface",
    "SecurityUI",
    "ServiceManagement",
    "SyncServices",
    "Virtualization",
    "Tcl",
    "Tk",
    "TWAIN",
})

EMBEDDED_APPLE_PLATFORMS: tuple[int, ...] = (
    PLATFORM_IOS,
    PLATFORM_IOSSIMULATOR,
    PLATFORM_TVOS,
    PLATFORM_TVOSSIMULATOR,
    PLATFORM_WATCHOS,
    PLATFORM_WATCHOSSIMULATOR,
    PLATFORM_XROS,
    PLATFORM_XROSSIMULATOR,
)

PLATFORM_NAMES: dict[int, str] = {
    PLATFORM_MACOS: "macOS",
    PLATFORM_IOS: "iOS",
    PLATFORM_TVOS: "tvOS",
    PLATFORM_WATCHOS: "watchOS",
    PLATFORM_BRIDGEOS: "bridgeOS",
    PLATFORM_MACCATALYST: "MacCatalyst",
    PLATFORM_IOSSIMULATOR: "iOSSimulator",
    PLATFORM_TVOSSIMULATOR: "tvOSSimulator",
    PLATFORM_WATCHOSSIMULATOR: "watchOSSimulator",
    PLATFORM_DRIVERKIT: "DriverKit",
    PLATFORM_XROS: "visionOS",
    PLATFORM_XROSSIMULATOR: "visionOSSimulator",
}

# Apple UDIF trailer constants
KOLY_SIGNATURE = b"koly"
KOLY_VERSION = 4
KOLY_HEADER_SIZE = 512

# XAR & BOMStore constants
XAR_MAGIC = b"xar!"
BOM_MAGIC = b"BOMStore"
AR_MAGIC = b"!<arch>\n"

# Raw 4-byte prefixes recognized as 64-bit or Universal Mach-O files.
MACHO_MAGIC_BYTES: frozenset[bytes] = frozenset(
    {
        struct.pack("<I", MH_MAGIC_64),
        struct.pack(">I", MH_MAGIC_64),
        struct.pack(">I", FAT_MAGIC),
        struct.pack("<I", FAT_MAGIC),
        struct.pack(">I", FAT_MAGIC_64),
        struct.pack("<I", FAT_MAGIC_64),
    }
)

_ALLOWED_SYSTEM_PREFIXES = ("/System/Library/", "/usr/lib/")


class VerificationError(RuntimeError):
    """Raised when a Mach-O binary, bundle, .dmg, .pkg, or .xcframework fails verification."""


@dataclass(frozen=True)
class MachOSegmentInfo:
    """Parsed 64-bit Mach-O LC_SEGMENT_64 entry."""

    name: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int


@dataclass(frozen=True)
class MachODylibDep:
    """Parsed Mach-O dynamic library dependency load command."""

    cmd: int
    path: str

    @property
    def is_weak(self) -> bool:
        return self.cmd in _WEAK_DYLIB_COMMANDS


@dataclass(frozen=True)
class MachOSliceInfo:
    """Parsed metadata for one thin Mach-O 64-bit slice."""

    cputype: int
    arch: str
    cpusubtype: int
    filetype: int
    ncmds: int
    build_platform: int | None
    minos: tuple[int, int, int] | None
    sdk: tuple[int, int, int] | None
    has_code_signature: bool
    code_signature_offset: int | None
    code_signature_size: int | None
    slice_offset: int = 0
    slice_size: int = 0
    segments: tuple[MachOSegmentInfo, ...] = field(default_factory=tuple)
    rpaths: tuple[str, ...] = field(default_factory=tuple)
    dylibs: tuple[MachODylibDep, ...] = field(default_factory=tuple)
    has_code_directory: bool = False
    has_entitlements_slot: bool = False
    symtab_stroff: int | None = None
    symtab_strsize: int = 0


@dataclass(frozen=True)
class MachOVerificationResult:
    """Aggregated verification result for a thin or fat/universal Mach-O file."""

    path: Path
    is_universal: bool
    slices: tuple[MachOSliceInfo, ...]

    @property
    def archs(self) -> tuple[str, ...]:
        return tuple(s.arch for s in self.slices)


@dataclass(frozen=True)
class DmgVerificationResult:
    """Parsed UDIF koly v4 trailer metadata for a .dmg file."""

    path: Path
    file_size: int
    version: int
    header_size: int
    data_fork_offset: int
    data_fork_length: int
    xml_offset: int
    xml_length: int
    sector_count: int


def _decode_packed_version(raw: int) -> tuple[int, int, int]:
    """Decode Mach-O XXXX.YY.ZZ packed version uint32 into (major, minor, patch)."""
    return ((raw >> 16) & 0xFFFF, (raw >> 8) & 0xFF, raw & 0xFF)


def _read_lc_str(data: bytes, cmd_pos: int, cmdsize: int, str_offset: int, label: str) -> str:
    if str_offset < 8 or str_offset >= cmdsize:
        raise VerificationError(
            f"{label}: load command string offset {str_offset} out of bounds (cmdsize={cmdsize})"
        )
    raw = data[cmd_pos + str_offset : cmd_pos + cmdsize]
    nul = raw.find(b"\x00")
    if nul >= 0:
        raw = raw[:nul]
    return raw.decode("utf-8", errors="surrogateescape")


_THIN_MACHO_LE_MAGICS = frozenset({b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"})
_THIN_MACHO_BE_MAGICS = frozenset({b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"})


def _is_linked_thin_macho_header(hdr: bytes) -> bool:
    if len(hdr) < 4:
        return False
    magic = hdr[:4]
    if magic in _THIN_MACHO_LE_MAGICS:
        if len(hdr) >= 16:
            filetype = struct.unpack_from("<I", hdr, 12)[0]
            return filetype != 1  # Exclude MH_OBJECT (.o relocatable objects)
        return True
    if magic in _THIN_MACHO_BE_MAGICS:
        if len(hdr) >= 16:
            filetype = struct.unpack_from(">I", hdr, 12)[0]
            return filetype != 1
        return True
    return False


def is_macho_file(path: str | Path) -> bool:
    """Return True if path is a regular non-symlink linked Mach-O binary (excluding .o/.a/bitcode/Java .class)."""
    p = Path(path)
    if p.is_symlink() or not p.is_file():
        return False
    if p.suffix.lower() in (".o", ".a", ".bc", ".class"):
        return False
    try:
        with open(p, "rb") as fh:
            head = fh.read(32)
            if len(head) < 4 or head[:4] not in MACHO_MAGIC_BYTES:
                return False
            magic = head[:4]
            if magic in _THIN_MACHO_LE_MAGICS or magic in _THIN_MACHO_BE_MAGICS:
                return _is_linked_thin_macho_header(head)
            # Fat / Universal container (0xCAFEBABE or 0xCAFEBABF; note Java .class also uses 0xCAFEBABE!)
            if len(head) < 8:
                return True
            is_le_fat = magic in (b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca")
            endian = "<" if is_le_fat else ">"
            nfat = struct.unpack_from(f"{endian}I", head, 4)[0]
            if nfat == 0 or nfat > 16:
                return False
            is_fat64 = magic in (b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca")
            if is_fat64 and len(head) >= 24:
                slice_off = struct.unpack_from(f"{endian}Q", head, 16)[0]
            elif not is_fat64 and len(head) >= 20:
                slice_off = struct.unpack_from(f"{endian}I", head, 16)[0]
            else:
                return True
            if slice_off == 0:
                return True
            fh.seek(slice_off)
            slice_hdr = fh.read(16)
            if not slice_hdr:
                return True
            return _is_linked_thin_macho_header(slice_hdr)
    except OSError:
        return False


_LLVM_BITCODE_MAGICS = frozenset({b"\xde\xc0\x17\x0b", b"BC\xc0\xde"})


def is_unsignable_fat_build_object(path: str | Path) -> bool:
    """Return True if path is a build-time .o/.bc object or Fat container wrapping LLVM Bitcode / MH_OBJECT.

    Tools such as `rcodesign` inspect every `0xCAFEBABE` file inside a `.framework` or `.app` bundle
    when sealing `CodeResources` and abort if a Fat container wraps LLVM LTO bitcode slices (such as
    `Python.framework/.../config-3.13-darwin/python.o`).
    """
    p = Path(path)
    if p.is_symlink() or not p.is_file():
        return False
    suffix = p.suffix.lower()
    if suffix not in (".o", ".bc"):
        return False
    try:
        with open(p, "rb") as fh:
            head = fh.read(32)
            if len(head) < 4:
                return False
            magic = head[:4]
            if magic in _LLVM_BITCODE_MAGICS:
                return True
            if magic in _THIN_MACHO_LE_MAGICS or magic in _THIN_MACHO_BE_MAGICS:
                return not _is_linked_thin_macho_header(head)
            if magic not in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"):
                return False
            if len(head) < 20:
                return False
            is_le_fat = magic in (b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca")
            endian = "<" if is_le_fat else ">"
            nfat = struct.unpack_from(f"{endian}I", head, 4)[0]
            if nfat == 0 or nfat > 16:
                return False
            is_fat64 = magic in (b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca")
            slice_off = (
                struct.unpack_from(f"{endian}Q", head, 16)[0]
                if (is_fat64 and len(head) >= 24)
                else struct.unpack_from(f"{endian}I", head, 16)[0]
            )
            if slice_off == 0:
                return False
            fh.seek(slice_off)
            slice_hdr = fh.read(16)
            if len(slice_hdr) < 4:
                return False
            if slice_hdr[:4] in _LLVM_BITCODE_MAGICS:
                return True
            return not _is_linked_thin_macho_header(slice_hdr)
    except OSError:
        return False


def prune_unsignable_bundle_build_objects(bundle_root: str | Path) -> list[Path]:
    """Remove build-time `.o`/`.bc` Fat bitcode or `MH_OBJECT` artifacts inside an app/framework bundle before signing."""
    root = Path(bundle_root)
    removed: list[Path] = []
    if not root.is_dir():
        return removed
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if not d.lower().endswith(".dsym")]
        cur = Path(dirpath)
        for fname in sorted(filenames):
            fpath = cur / fname
            if is_unsignable_fat_build_object(fpath):
                fpath.unlink(missing_ok=True)
                removed.append(fpath)
    return removed


def _inspect_superblob(
    data: bytes,
    cs_abs_off: int,
    cs_size: int,
    label: str,
    *,
    strict_code_signature: bool = False,
) -> tuple[bool, bytes | None]:
    """Validate big-endian CS_SuperBlob header, CodeDirectory, and extract optional entitlements XML.

    Returns (has_code_directory, entitlements_xml_bytes_or_None).
    """
    if cs_size < 12 or cs_abs_off + cs_size > len(data):
        raise VerificationError(
            f"{label}: LC_CODE_SIGNATURE SuperBlob truncated (size={cs_size})"
        )

    sb_magic, sb_length, sb_count = struct.unpack_from(">III", data, cs_abs_off)
    if sb_magic != CSMAGIC_EMBEDDED_SIGNATURE:
        raise VerificationError(
            f"{label}: invalid CS_SuperBlob magic 0x{sb_magic:08x} "
            f"(expected 0x{CSMAGIC_EMBEDDED_SIGNATURE:08x})"
        )

    # Allow legacy minimal synthetic stubs (magic=0xFADE0CC0, length=0, count=0) unless strict.
    if sb_length == 0 and sb_count == 0 and not strict_code_signature:
        return False, None

    if sb_length < 12 or sb_length > cs_size:
        raise VerificationError(
            f"{label}: CS_SuperBlob length {sb_length} out of bounds (datasize={cs_size})"
        )
    table_end = 12 + sb_count * 8
    if table_end > sb_length:
        raise VerificationError(
            f"{label}: CS_SuperBlob blob index table ({sb_count} entries) exceeds length {sb_length}"
        )

    has_code_dir = False
    entitlements_xml: bytes | None = None

    for idx in range(sb_count):
        blob_type, blob_offset = struct.unpack_from(">II", data, cs_abs_off + 12 + idx * 8)
        if blob_offset < table_end or blob_offset + 8 > sb_length:
            raise VerificationError(
                f"{label}: CS_BlobIndex #{idx} (slot={blob_type}) offset {blob_offset} out of bounds"
            )
        sub_magic, sub_length = struct.unpack_from(">II", data, cs_abs_off + blob_offset)
        if sub_length < 8 or blob_offset + sub_length > sb_length:
            raise VerificationError(
                f"{label}: CS_BlobIndex #{idx} (slot={blob_type}) length {sub_length} out of bounds"
            )

        if blob_type == CSSLOT_CODEDIRECTORY or sub_magic == CSMAGIC_CODEDIRECTORY:
            if blob_type == CSSLOT_CODEDIRECTORY and sub_magic != CSMAGIC_CODEDIRECTORY:
                raise VerificationError(
                    f"{label}: CSSLOT_CODEDIRECTORY (slot 0) has invalid magic 0x{sub_magic:08x} "
                    f"(expected 0x{CSMAGIC_CODEDIRECTORY:08x})"
                )
            has_code_dir = True
        elif blob_type == CSSLOT_ENTITLEMENTS and sub_magic == CSMAGIC_EMBEDDED_ENTITLEMENTS:
            entitlements_xml = data[
                cs_abs_off + blob_offset + 8 : cs_abs_off + blob_offset + sub_length
            ]

    if not has_code_dir:
        raise VerificationError(
            f"{label}: CS_SuperBlob missing valid CodeDirectory "
            f"(slot={CSSLOT_CODEDIRECTORY}, magic=0x{CSMAGIC_CODEDIRECTORY:08x})"
        )

    return has_code_dir, entitlements_xml


def _validate_linkedit_trailing(
    segments: Sequence[MachOSegmentInfo],
    slice_size: int,
    cs_off: int,
    cs_size: int,
    label: str,
) -> None:
    """Assert __LINKEDIT is the final file-backed segment and covers LC_CODE_SIGNATURE & slice end."""
    if not segments:
        return

    linkedit_segs = [seg for seg in segments if seg.name == "__LINKEDIT"]
    if not linkedit_segs:
        raise VerificationError(
            f"{label}: signed Mach-O slice is missing __LINKEDIT segment"
        )
    linkedit = linkedit_segs[-1]
    linkedit_end = linkedit.fileoff + linkedit.filesize

    if linkedit_end > slice_size:
        raise VerificationError(
            f"{label}: __LINKEDIT segment end ({linkedit_end}) exceeds slice size ({slice_size})"
        )

    for seg in segments:
        if seg is linkedit or seg.filesize == 0:
            continue
        seg_end = seg.fileoff + seg.filesize
        if seg_end > linkedit_end or seg.fileoff > linkedit.fileoff:
            raise VerificationError(
                f"{label}: __LINKEDIT (fileoff={linkedit.fileoff}, end={linkedit_end}) "
                f"is not the final segment (segment {seg.name!r} has fileoff={seg.fileoff}, end={seg_end})"
            )

    if cs_off < linkedit.fileoff or cs_off + cs_size > linkedit_end:
        raise VerificationError(
            f"{label}: LC_CODE_SIGNATURE ({cs_off}..{cs_off + cs_size}) "
            f"is outside __LINKEDIT ({linkedit.fileoff}..{linkedit_end})"
        )

    # Allow up to 16 bytes of alignment padding at EOF.
    if slice_size - linkedit_end > 16:
        raise VerificationError(
            f"{label}: __LINKEDIT ends at {linkedit_end}, leaving {slice_size - linkedit_end} "
            f"unclaimed trailing bytes before slice end {slice_size}"
        )


def _parse_thin_macho64(
    data: bytes,
    slice_offset: int,
    slice_size: int,
    label: str,
    *,
    strict_code_signature: bool = False,
) -> tuple[MachOSliceInfo, bytes | None]:
    """Parse a 64-bit Mach-O header and walk its load commands."""
    if slice_size < 32 or slice_offset + slice_size > len(data):
        raise VerificationError(
            f"{label}: truncated Mach-O 64-bit slice (offset={slice_offset}, size={slice_size})"
        )

    raw_le = struct.unpack_from("<I", data, slice_offset)[0]
    raw_be = struct.unpack_from(">I", data, slice_offset)[0]
    if raw_le == MH_MAGIC_64:
        endian = "<"
    elif raw_be == MH_MAGIC_64:
        endian = ">"
    else:
        raise VerificationError(
            f"{label}: expected MH_MAGIC_64 (0x{MH_MAGIC_64:08x}), got 0x{raw_le:08x}"
        )

    (
        _magic,
        cputype,
        cpusubtype,
        filetype,
        ncmds,
        sizeofcmds,
        _flags,
        _reserved,
    ) = struct.unpack_from(f"{endian}IIIIIIII", data, slice_offset)

    cmds_start = slice_offset + 32
    cmds_end = cmds_start + sizeofcmds
    slice_end = slice_offset + slice_size
    if cmds_end > slice_end:
        raise VerificationError(
            f"{label}: sizeofcmds ({sizeofcmds}) exceeds slice size ({slice_size})"
        )

    build_platform: int | None = None
    minos: tuple[int, int, int] | None = None
    sdk: tuple[int, int, int] | None = None
    has_code_signature = False
    cs_off: int | None = None
    cs_size: int | None = None
    symtab_stroff: int | None = None
    symtab_strsize = 0
    segments: list[MachOSegmentInfo] = []
    rpaths: list[str] = []
    dylibs: list[MachODylibDep] = []

    pos = cmds_start
    for idx in range(ncmds):
        if pos + 8 > cmds_end:
            raise VerificationError(
                f"{label}: load command #{idx} header exceeds sizeofcmds"
            )
        cmd, cmdsize = struct.unpack_from(f"{endian}II", data, pos)
        if cmdsize < 8 or pos + cmdsize > cmds_end:
            raise VerificationError(
                f"{label}: invalid load command #{idx} size {cmdsize} at offset {pos}"
            )

        if cmd == LC_SEGMENT_64:
            if cmdsize < 72:
                raise VerificationError(
                    f"{label}: LC_SEGMENT_64 too small ({cmdsize} bytes)"
                )
            segname_raw, vmaddr, vmsize, fileoff, filesize = struct.unpack_from(
                f"{endian}16sQQQQ", data, pos + 8
            )
            segname = segname_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
            segments.append(
                MachOSegmentInfo(
                    name=segname,
                    vmaddr=vmaddr,
                    vmsize=vmsize,
                    fileoff=fileoff,
                    filesize=filesize,
                )
            )
        elif cmd == LC_BUILD_VERSION:
            if cmdsize < 24:
                raise VerificationError(
                    f"{label}: LC_BUILD_VERSION too small ({cmdsize} bytes)"
                )
            platform, minos_raw, sdk_raw, _ntools = struct.unpack_from(
                f"{endian}IIII", data, pos + 8
            )
            build_platform = platform
            minos = _decode_packed_version(minos_raw)
            sdk = _decode_packed_version(sdk_raw)
        elif cmd in (0x24, 0x25, 0x2F, 0x30) and build_platform is None:
            if cmdsize >= 16:
                minos_raw, sdk_raw = struct.unpack_from(f"{endian}II", data, pos + 8)
                build_platform = {0x24: 1, 0x25: 2, 0x2F: 3, 0x30: 4}[cmd]
                minos = _decode_packed_version(minos_raw)
                sdk = _decode_packed_version(sdk_raw)
        elif cmd == LC_SYMTAB:
            if cmdsize < 24:
                raise VerificationError(
                    f"{label}: LC_SYMTAB too small ({cmdsize} bytes)"
                )
            _symoff, _nsyms, stroff, strsize = struct.unpack_from(
                f"{endian}IIII", data, pos + 8
            )
            symtab_stroff = stroff
            symtab_strsize = strsize
        elif cmd == LC_CODE_SIGNATURE:
            if cmdsize < 16:
                raise VerificationError(
                    f"{label}: LC_CODE_SIGNATURE too small ({cmdsize} bytes)"
                )
            dataoff, datasize = struct.unpack_from(f"{endian}II", data, pos + 8)
            if datasize == 0 or dataoff + datasize > slice_size:
                raise VerificationError(
                    f"{label}: LC_CODE_SIGNATURE range invalid "
                    f"(dataoff={dataoff}, datasize={datasize}, slice_size={slice_size})"
                )
            has_code_signature = True
            cs_off = dataoff
            cs_size = datasize
        elif cmd in _RPATH_COMMANDS:
            if cmdsize < 12:
                raise VerificationError(f"{label}: LC_RPATH too small ({cmdsize} bytes)")
            path_off = struct.unpack_from(f"{endian}I", data, pos + 8)[0]
            rpaths.append(_read_lc_str(data, pos, cmdsize, path_off, label))
        elif cmd in _DYLIB_LOAD_COMMANDS:
            if cmdsize < 24:
                raise VerificationError(
                    f"{label}: dylib load command 0x{cmd:x} too small ({cmdsize} bytes)"
                )
            name_off = struct.unpack_from(f"{endian}I", data, pos + 8)[0]
            dep_path = _read_lc_str(data, pos, cmdsize, name_off, label)
            dylibs.append(MachODylibDep(cmd=cmd, path=dep_path))

        pos += cmdsize

    required_stroff_align = 4 if build_platform == PLATFORM_MACOS else 8
    if (
        filetype in (MH_EXECUTE, MH_DYLIB, MH_BUNDLE)
        and symtab_strsize > 0
        and symtab_stroff is not None
        and symtab_stroff != 0
        and (symtab_stroff % required_stroff_align) != 0
    ):
        raise VerificationError(
            f"{label}: mis-aligned LINKEDIT string pool, fileOffset=0x{symtab_stroff:08X}"
        )

    has_code_dir = False
    entitlements_xml: bytes | None = None
    if has_code_signature and cs_off is not None and cs_size is not None:
        _validate_linkedit_trailing(segments, slice_size, cs_off, cs_size, label)
        has_code_dir, entitlements_xml = _inspect_superblob(
            data,
            slice_offset + cs_off,
            cs_size,
            label,
            strict_code_signature=strict_code_signature,
        )

    arch = CPU_TYPE_NAMES.get(cputype, f"0x{cputype:08x}")
    slice_info = MachOSliceInfo(
        cputype=cputype,
        arch=arch,
        cpusubtype=cpusubtype,
        filetype=filetype,
        ncmds=ncmds,
        build_platform=build_platform,
        minos=minos,
        sdk=sdk,
        has_code_signature=has_code_signature,
        code_signature_offset=cs_off,
        code_signature_size=cs_size,
        slice_offset=slice_offset,
        slice_size=slice_size,
        segments=tuple(segments),
        rpaths=tuple(rpaths),
        dylibs=tuple(dylibs),
        has_code_directory=has_code_dir,
        has_entitlements_slot=entitlements_xml is not None,
        symtab_stroff=symtab_stroff,
        symtab_strsize=symtab_strsize,
    )
    return slice_info, entitlements_xml


def _parse_macho_slices_with_entitlements(
    file_path: Path,
    *,
    strict_code_signature: bool = False,
) -> tuple[bool, list[tuple[MachOSliceInfo, bytes | None]]]:
    if not file_path.is_file():
        raise VerificationError(f"Mach-O file does not exist: {file_path}")

    data = file_path.read_bytes()
    if len(data) < 8:
        raise VerificationError(
            f"{file_path}: file too small to be Mach-O ({len(data)} bytes)"
        )

    be_magic = struct.unpack_from(">I", data, 0)[0]
    le_magic = struct.unpack_from("<I", data, 0)[0]

    parsed: list[tuple[MachOSliceInfo, bytes | None]] = []
    is_universal = False

    if be_magic in (FAT_MAGIC, FAT_MAGIC_64) or le_magic in (FAT_MAGIC, FAT_MAGIC_64):
        is_universal = True
        if be_magic in (FAT_MAGIC, FAT_MAGIC_64):
            fat_endian = ">"
            is_fat64 = be_magic == FAT_MAGIC_64
        else:
            fat_endian = "<"
            is_fat64 = le_magic == FAT_MAGIC_64

        _, nfat_arch = struct.unpack_from(f"{fat_endian}II", data, 0)
        if nfat_arch == 0 or nfat_arch > 64:
            raise VerificationError(
                f"{file_path}: invalid fat binary slice count ({nfat_arch})"
            )

        entry_size = 32 if is_fat64 else 20
        header_end = 8 + nfat_arch * entry_size
        if header_end > len(data):
            raise VerificationError(
                f"{file_path}: truncated fat arch table ({nfat_arch} slices)"
            )

        for idx in range(nfat_arch):
            entry_off = 8 + idx * entry_size
            if is_fat64:
                fat_cpu, _fat_sub, slice_off, slice_sz, _align, _res = struct.unpack_from(
                    f"{fat_endian}IIQQII", data, entry_off
                )
            else:
                fat_cpu, _fat_sub, slice_off, slice_sz, _align = struct.unpack_from(
                    f"{fat_endian}IIIII", data, entry_off
                )
            slice_info, ent_xml = _parse_thin_macho64(
                data,
                slice_off,
                slice_sz,
                f"{file_path}[slice {idx}]",
                strict_code_signature=strict_code_signature,
            )
            if slice_info.cputype != fat_cpu:
                raise VerificationError(
                    f"{file_path}[slice {idx}]: fat header cputype 0x{fat_cpu:08x} "
                    f"does not match Mach-O header cputype 0x{slice_info.cputype:08x}"
                )
            parsed.append((slice_info, ent_xml))
    elif le_magic == MH_MAGIC_64 or be_magic == MH_MAGIC_64:
        parsed.append(
            _parse_thin_macho64(
                data,
                0,
                len(data),
                str(file_path),
                strict_code_signature=strict_code_signature,
            )
        )
    else:
        raise VerificationError(
            f"{file_path}: unrecognized Mach-O magic 0x{le_magic:08x} (BE 0x{be_magic:08x})"
        )

    return is_universal, parsed


def _parse_ver_str(raw: Any) -> tuple[int, int, int] | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    parts = [int(x) for x in raw.strip().split(".") if x.isdigit()]
    if not parts:
        return None
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])


def _rust_slice_to_info(sd: dict[str, Any]) -> MachOSliceInfo:
    dylibs = tuple(
        MachODylibDep(cmd=int(d["cmd"]), path=str(d["path"]))
        for d in (sd.get("dylibs") or [])
        if isinstance(d, dict)
    )
    rpaths = tuple(str(r) for r in (sd.get("rpaths") or []))
    bp = sd.get("build_platform")
    stroff = sd.get("symtab_stroff")
    return MachOSliceInfo(
        cputype=int(sd["cputype"]),
        arch=str(sd["arch"]),
        cpusubtype=int(sd.get("cpusubtype", 0)),
        filetype=int(sd["filetype"]),
        ncmds=0,
        build_platform=int(bp) if bp is not None else None,
        minos=_parse_ver_str(sd.get("minos")),
        sdk=_parse_ver_str(sd.get("sdk")),
        has_code_signature=bool(sd.get("has_code_signature")),
        code_signature_offset=None,
        code_signature_size=None,
        rpaths=rpaths,
        dylibs=dylibs,
        has_code_directory=bool(sd.get("has_code_directory")),
        has_entitlements_slot=bool(sd.get("has_entitlements_slot")),
        symtab_stroff=int(stroff) if stroff is not None else None,
        symtab_strsize=int(sd.get("symtab_strsize", 0)),
    )


def _format_platform_arg(expected_platform: int | Sequence[int] | None, *, require_build_version: bool = True) -> str:
    if not require_build_version or expected_platform is None:
        return "any"
    if isinstance(expected_platform, int):
        return str(expected_platform)
    return ",".join(str(int(x)) for x in expected_platform)


def _format_filetypes_arg(allowed_filetypes: Sequence[int] | None) -> list[str] | None:
    if allowed_filetypes is None:
        return None
    return [FILETYPE_NAMES.get(int(ft), str(int(ft))) for ft in allowed_filetypes]


def verify_macho(
    path: str | Path,
    *,
    expected_archs: Sequence[str] | None = None,
    expected_platform: int | Sequence[int] | None = PLATFORM_MACOS,
    allowed_filetypes: Sequence[int] | None = None,
    require_code_signature: bool = True,
    require_build_version: bool = True,
    strict_code_signature: bool = False,
) -> MachOVerificationResult:
    """Verify a thin 64-bit or Universal/Fat Mach-O binary."""
    file_path = Path(path)
    _rust_err: str | None = None
    try:
        from src.rust_core import run_rust_macho_verify

        _r_res = run_rust_macho_verify(
            [file_path],
            arches=expected_archs,
            platform=_format_platform_arg(expected_platform, require_build_version=require_build_version),
            filetypes=_format_filetypes_arg(allowed_filetypes),
            require_codesign=require_code_signature,
            strict_codesign=strict_code_signature,
            check_linkage=False,
            check_nested=False,
        )
        if isinstance(_r_res, dict):
            if _r_res.get("ok") is True and _r_res.get("files"):
                _f0 = _r_res["files"][0]
                _sls = tuple(_rust_slice_to_info(s) for s in (_f0.get("slices") or []))
                if require_build_version and any(s.build_platform is None for s in _sls):
                    _rust_err = f"{file_path}: missing LC_BUILD_VERSION (0x{LC_BUILD_VERSION:02x}) load command"
                else:
                    return MachOVerificationResult(path=file_path, is_universal=bool(_f0.get("is_universal")), slices=_sls)
            elif _r_res.get("ok") is False:
                _errs = _r_res.get("errors") or ([_r_res.get("error")] if _r_res.get("error") else [])
                if _errs:
                    _rust_err = "; ".join(str(e) for e in _errs)
    except Exception:
        pass
    if _rust_err:
        raise VerificationError(_rust_err)
    is_universal, parsed = _parse_macho_slices_with_entitlements(
        file_path,
        strict_code_signature=strict_code_signature,
    )
    slices = [s for s, _ent in parsed]

    for s in slices:
        if s.cputype not in (CPU_TYPE_ARM64, CPU_TYPE_X86_64):
            raise VerificationError(
                f"{file_path}: unexpected CPU type 0x{s.cputype:08x} "
                f"(expected arm64 0x{CPU_TYPE_ARM64:08x} or x86_64 0x{CPU_TYPE_X86_64:08x})"
            )
        if require_build_version:
            if s.build_platform is None:
                raise VerificationError(
                    f"{file_path} ({s.arch}): missing LC_BUILD_VERSION (0x{LC_BUILD_VERSION:02x}) load command"
                )
            if expected_platform is not None:
                allowed_plats = (expected_platform,) if isinstance(expected_platform, int) else tuple(expected_platform)
                if s.build_platform not in allowed_plats:
                    got_name = PLATFORM_NAMES.get(s.build_platform, str(s.build_platform))
                    exp_names = "/".join(PLATFORM_NAMES.get(x, str(x)) for x in allowed_plats)
                    raise VerificationError(
                        f"{file_path} ({s.arch}): LC_BUILD_VERSION platform mismatch: "
                        f"got {s.build_platform} ({got_name}), expected {exp_names}"
                    )
        if require_code_signature and not s.has_code_signature:
            raise VerificationError(
                f"{file_path} ({s.arch}): missing LC_CODE_SIGNATURE (0x{LC_CODE_SIGNATURE:02x}) load command"
            )
        if allowed_filetypes is not None and s.filetype not in allowed_filetypes:
            got_ft = FILETYPE_NAMES.get(s.filetype, f"0x{s.filetype:x}")
            exp_ft = [FILETYPE_NAMES.get(ft, f"0x{ft:x}") for ft in allowed_filetypes]
            raise VerificationError(
                f"{file_path} ({s.arch}): Mach-O filetype mismatch: got {got_ft}, expected one of {exp_ft}"
            )

    if expected_archs is not None:
        normalized_expected: set[int] = set()
        for name in expected_archs:
            key = name.strip().lower()
            if key == "universal":
                normalized_expected.update({CPU_TYPE_ARM64, CPU_TYPE_X86_64})
            elif key in ARCH_TO_CPU_TYPE:
                normalized_expected.add(ARCH_TO_CPU_TYPE[key])
            else:
                raise VerificationError(f"Unknown expected architecture: {name!r}")
        actual_cpus = {s.cputype for s in slices}
        if actual_cpus != normalized_expected:
            exp_names = sorted(CPU_TYPE_NAMES.get(c, hex(c)) for c in normalized_expected)
            got_names = sorted(CPU_TYPE_NAMES.get(c, hex(c)) for c in actual_cpus)
            raise VerificationError(
                f"{file_path}: CPU slice mismatch: got {got_names}, expected {exp_names}"
            )

    return MachOVerificationResult(
        path=file_path,
        is_universal=is_universal,
        slices=tuple(slices),
    )


def verify_entitlements_slot(
    macho_path: str | Path,
    entitlements_plist_path: str | Path,
) -> dict[str, Any]:
    """Verify embedded XML Entitlements (CSSLOT_ENTITLEMENTS=5, 0xFADE7171) in every Mach-O slice."""
    ent_path = Path(entitlements_plist_path)
    if not ent_path.is_file():
        raise VerificationError(f"Entitlements plist not found: {ent_path}")
    try:
        expected_ent = plistlib.loads(ent_path.read_bytes())
    except Exception as exc:
        raise VerificationError(f"Failed to parse entitlements plist {ent_path}: {exc}") from exc
    if not isinstance(expected_ent, dict):
        raise VerificationError(f"Entitlements plist {ent_path} must contain a top-level dict")

    binary_path = Path(macho_path)
    _is_uni, parsed = _parse_macho_slices_with_entitlements(
        binary_path,
        strict_code_signature=True,
    )

    verified_per_slice: dict[str, dict[str, Any]] = {}
    for slice_info, ent_xml in parsed:
        if not slice_info.has_code_signature:
            raise VerificationError(
                f"{binary_path} ({slice_info.arch}): missing LC_CODE_SIGNATURE for entitlements verification"
            )
        if ent_xml is None:
            raise VerificationError(
                f"{binary_path} ({slice_info.arch}): missing embedded entitlements slot "
                f"(CSSLOT_ENTITLEMENTS={CSSLOT_ENTITLEMENTS}, magic=0x{CSMAGIC_EMBEDDED_ENTITLEMENTS:08x})"
            )
        try:
            embedded = plistlib.loads(ent_xml)
        except Exception as exc:
            raise VerificationError(
                f"{binary_path} ({slice_info.arch}): malformed embedded entitlements XML: {exc}"
            ) from exc
        if not isinstance(embedded, dict):
            raise VerificationError(
                f"{binary_path} ({slice_info.arch}): embedded entitlements payload is not a plist dict"
            )

        for key, expected_val in expected_ent.items():
            if key not in embedded:
                raise VerificationError(
                    f"{binary_path} ({slice_info.arch}): missing required entitlement key {key!r}"
                )
            if embedded[key] != expected_val:
                raise VerificationError(
                    f"{binary_path} ({slice_info.arch}): entitlement mismatch for {key!r}: "
                    f"got {embedded[key]!r}, expected {expected_val!r}"
                )
        verified_per_slice[slice_info.arch] = embedded

    return {
        "path": str(binary_path),
        "entitlements_file": str(ent_path),
        "slices": list(verified_per_slice.keys()),
        "entitlements": verified_per_slice,
    }


def _is_within_root(candidate: Path, bundle_root: Path) -> bool:
    try:
        candidate.resolve().relative_to(bundle_root.resolve())
        return True
    except ValueError:
        return False


def _resolve_at_path(
    raw: str,
    *,
    executable_dir: Path,
    loader_dir: Path,
    bundle_root: Path | None,
    label: str,
    kind: str,
) -> Path:
    if raw == "@executable_path" or raw.startswith("@executable_path/"):
        rel = raw[len("@executable_path") :].lstrip("/")
        resolved = (executable_dir / rel).resolve() if rel else executable_dir.resolve()
    elif raw == "@loader_path" or raw.startswith("@loader_path/"):
        rel = raw[len("@loader_path") :].lstrip("/")
        resolved = (loader_dir / rel).resolve() if rel else loader_dir.resolve()
    else:
        raise VerificationError(
            f"{label}: invalid {kind} {raw!r} (must start with @executable_path or @loader_path)"
        )

    if bundle_root is not None and not _is_within_root(resolved, bundle_root):
        raise VerificationError(
            f"{label}: {kind} {raw!r} resolves to {resolved}, escaping bundle root {bundle_root.resolve()}"
        )
    return resolved


def _read_macho_cputypes(path: Path, cache: dict[Path, set[int]]) -> set[int]:
    resolved = path.resolve()
    if resolved in cache:
        return cache[resolved]
    _is_uni, parsed = _parse_macho_slices_with_entitlements(
        resolved,
        strict_code_signature=False,
    )
    cpus = {s.cputype for s, _ent in parsed}
    cache[resolved] = cpus
    return cpus


def verify_macho_linkage(
    macho_path: str | Path,
    *,
    executable_dir: str | Path | None = None,
    bundle_root: str | Path | None = None,
    extra_rpath_dirs: Sequence[Path] = (),
    _arch_cache: dict[Path, set[int]] | None = None,
) -> list[Path]:
    """Audit LC_RPATH and all 5 dylib load commands on every slice of macho_path.

    Returns resolved LC_RPATH directories from this binary (useful when auditing nested dylibs).
    """
    binary = Path(macho_path).resolve()
    loader_dir = binary.parent
    exec_dir = Path(executable_dir).resolve() if executable_dir is not None else loader_dir
    root = Path(bundle_root).resolve() if bundle_root is not None else None
    arch_cache = _arch_cache if _arch_cache is not None else {}

    _is_uni, parsed = _parse_macho_slices_with_entitlements(
        binary,
        strict_code_signature=False,
    )

    all_resolved_rpaths: list[Path] = []
    for slice_info, _ent in parsed:
        label = f"{binary.name} ({slice_info.arch})"
        slice_rpath_dirs: list[Path] = []

        for rpath in slice_info.rpaths:
            if rpath.rstrip("/") == "/usr/lib/swift":
                continue
            if not (
                rpath == "@executable_path"
                or rpath.startswith("@executable_path/")
                or rpath == "@loader_path"
                or rpath.startswith("@loader_path/")
            ):
                raise VerificationError(
                    f"{label}: forbidden LC_RPATH entry {rpath!r} "
                    "(must start with @executable_path or @loader_path)"
                )
            resolved_rp = _resolve_at_path(
                rpath,
                executable_dir=exec_dir,
                loader_dir=loader_dir,
                bundle_root=root,
                label=label,
                kind="LC_RPATH",
            )
            if resolved_rp not in slice_rpath_dirs:
                slice_rpath_dirs.append(resolved_rp)
            if resolved_rp not in all_resolved_rpaths:
                all_resolved_rpaths.append(resolved_rp)

        search_rpaths: list[Path] = list(slice_rpath_dirs)
        for extra_rp in extra_rpath_dirs:
            if extra_rp not in search_rpaths:
                search_rpaths.append(extra_rp)

        for dep in slice_info.dylibs:
            dep_path = dep.path.strip()
            if not dep_path:
                raise VerificationError(f"{label}: empty dylib dependency path")

            if (
                slice_info.build_platform in EMBEDDED_APPLE_PLATFORMS
                and dep.cmd in (LC_LOAD_DYLIB, LC_REEXPORT_DYLIB, 0x1F)
                and dep_path.startswith("/System/Library/Frameworks/")
            ):
                _fw_seg = dep_path[len("/System/Library/Frameworks/") :].split("/", 1)[0]
                if _fw_seg.endswith(".framework"):
                    _fw_name = _fw_seg[: -len(".framework")]
                    if _fw_name in _MACOS_ONLY_FRAMEWORKS:
                        raise VerificationError(
                            f"{label}: non-macOS Mach-O links macOS-only framework "
                            f"{_fw_name!r} ({dep_path})"
                        )

            # Allow Apple system frameworks & libraries
            if dep_path.startswith(_ALLOWED_SYSTEM_PREFIXES):
                continue

            # Reject any other hardcoded absolute path (even for LC_LOAD_WEAK_DYLIB)
            if dep_path.startswith("/"):
                raise VerificationError(
                    f"{label}: forbidden non-system absolute dylib dependency {dep_path!r}"
                )

            resolved_target: Path | None = None
            if dep_path.startswith("@executable_path/") or dep_path.startswith("@loader_path/"):
                cand = _resolve_at_path(
                    dep_path,
                    executable_dir=exec_dir,
                    loader_dir=loader_dir,
                    bundle_root=root,
                    label=label,
                    kind="dylib dependency",
                )
                if cand.is_file():
                    resolved_target = cand
            elif dep_path.startswith("@rpath/"):
                rel_lib = dep_path[len("@rpath/") :]
                for rp_dir in search_rpaths:
                    sub_cands = [rp_dir / rel_lib]
                    if rel_lib == "libjvm.dylib":
                        sub_cands.append(rp_dir / "server" / rel_lib)
                        sub_cands.append(rp_dir / "client" / rel_lib)
                    for raw_cand in sub_cands:
                        cand = raw_cand.resolve()
                        if root is not None and not _is_within_root(cand, root):
                            raise VerificationError(
                                f"{label}: @rpath dependency {dep_path!r} resolves to {cand}, "
                                f"escaping bundle root {root}"
                            )
                        if cand.is_file():
                            resolved_target = cand
                            break
                    if resolved_target is not None:
                        break
            else:
                raise VerificationError(
                    f"{label}: unsupported relative dylib dependency {dep_path!r} "
                    "(must use /System/Library/, /usr/lib/, @rpath/, @executable_path/, or @loader_path/)"
                )

            if resolved_target is None:
                if dep.is_weak:
                    continue
                raise VerificationError(
                    f"{label}: unresolved dylib dependency {dep_path!r} "
                    f"(searched rpaths={[str(p) for p in search_rpaths]})"
                )

            target_cpus = _read_macho_cputypes(resolved_target, arch_cache)
            if slice_info.cputype not in target_cpus:
                got_arches = sorted(CPU_TYPE_NAMES.get(c, hex(c)) for c in target_cpus)
                raise VerificationError(
                    f"{label}: dylib dependency {dep_path!r} ({resolved_target}) "
                    f"does not contain required slice {slice_info.arch!r} (found {got_arches})"
                )

    return all_resolved_rpaths


def _locate_bundle_main_executable(bundle: Path, macho_files: Sequence[Path]) -> Path | None:
    """Resolve the primary executable Mach-O for a macOS bundle (.app, .vst3, .framework, etc.)."""
    info_candidates = (
        bundle / "Contents" / "Info.plist",
        bundle / "Resources" / "Info.plist",
        bundle / "Versions" / "Current" / "Resources" / "Info.plist",
        bundle / "Info.plist",
    )
    exec_name = ""
    for info_plist in info_candidates:
        if info_plist.is_file():
            try:
                parsed = plistlib.loads(info_plist.read_bytes())
                if isinstance(parsed, dict) and parsed.get("CFBundleExecutable"):
                    exec_name = str(parsed["CFBundleExecutable"]).strip()
                    break
            except Exception:
                pass

    if exec_name:
        for cand in (
            bundle / "Contents" / "MacOS" / exec_name,
            bundle / "Versions" / "Current" / exec_name,
            bundle / exec_name,
        ):
            if cand.exists():
                resolved = cand.resolve()
                if is_macho_file(resolved):
                    return resolved

    macos_dir = bundle / "Contents" / "MacOS"
    if macos_dir.is_dir():
        for mf in macho_files:
            if mf.parent.resolve() == macos_dir.resolve():
                return mf

    return macho_files[0] if macho_files else None


def is_ios_flat_app_bundle(bundle: Path) -> bool:
    """Return True if bundle is a flat iOS .app (Info.plist at root rather than Contents/)."""
    return (
        bundle.is_dir()
        and bundle.suffix.lower() == ".app"
        and (bundle / "Info.plist").is_file()
        and not (bundle / "Contents" / "Info.plist").is_file()
    )


def _verify_ios_bundle_metadata(app_dir: Path) -> dict[str, Any]:
    """Validate required iOS Info.plist keys, PrivacyInfo.xcprivacy, and icon PNG dimensions."""
    info_path = app_dir / "Info.plist"
    if not info_path.is_file():
        raise VerificationError(f"{app_dir}: missing iOS Info.plist")
    try:
        info = plistlib.loads(info_path.read_bytes())
    except Exception as exc:
        raise VerificationError(f"{info_path}: malformed Info.plist: {exc}") from exc
    if not isinstance(info, dict):
        raise VerificationError(f"{info_path}: Info.plist must be a dictionary")
    required_keys = (
        "CFBundleIdentifier",
        "CFBundleExecutable",
        "CFBundleShortVersionString",
        "CFBundleVersion",
        "MinimumOSVersion",
    )
    missing = [k for k in required_keys if not str(info.get(k) or "").strip()]
    if missing:
        raise VerificationError(
            f"{info_path}: missing required iOS Info.plist key(s): {', '.join(missing)}"
        )
    privacy_path = app_dir / "PrivacyInfo.xcprivacy"
    if not privacy_path.is_file():
        raise VerificationError(f"{app_dir}: missing required PrivacyInfo.xcprivacy")
    try:
        privacy = plistlib.loads(privacy_path.read_bytes())
    except Exception as exc:
        raise VerificationError(f"{privacy_path}: malformed PrivacyInfo.xcprivacy: {exc}") from exc
    if not isinstance(privacy, dict):
        raise VerificationError(f"{privacy_path}: PrivacyInfo.xcprivacy must be a dictionary")
    icon_names: list[str] = []
    icon_file = info.get("CFBundleIconFile")
    if isinstance(icon_file, str) and icon_file.strip():
        icon_names.append(icon_file.strip())
    icon_files = info.get("CFBundleIconFiles")
    if isinstance(icon_files, list):
        icon_names.extend(str(x).strip() for x in icon_files if str(x).strip())
    for icon_name in icon_names:
        cand = app_dir / icon_name
        if not cand.is_file() and not icon_name.lower().endswith(".png"):
            cand = app_dir / f"{icon_name}.png"
        if not cand.is_file():
            continue
        raw = cand.read_bytes()
        if len(raw) >= 24 and raw[:8] == b"\x89PNG\r\n\x1a\n":
            w, h = struct.unpack_from(">II", raw, 16)
            if w < 120 or h < 120:
                raise VerificationError(
                    f"{cand}: iOS icon PNG dimensions {w}x{h} below required 120x120"
                )
    return {
        "bundle_id": str(info["CFBundleIdentifier"]),
        "executable": str(info["CFBundleExecutable"]),
        "min_ios_version": str(info["MinimumOSVersion"]),
        "privacy_manifest": True,
    }


def _safe_extract_zip_with_symlinks(archive_path: Path, dest_dir: Path) -> None:
    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            for member in zf.infolist():
                norm = Path(member.filename)
                if norm.is_absolute() or ".." in norm.parts:
                    raise VerificationError(
                        f"{archive_path}: unsafe path in zip archive: {member.filename!r}"
                    )
                target = dest_dir / member.filename
                unix_mode = (member.external_attr >> 16) & 0o170000
                if unix_mode == 0o120000:
                    link_target = zf.read(member).decode("utf-8")
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if target.exists() or target.is_symlink():
                        target.unlink()
                    try:
                        os.symlink(link_target, target)
                    except OSError:
                        pass
                elif member.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(member, "r") as src, open(target, "wb") as dst:
                        dst.write(src.read())
    except zipfile.BadZipFile as exc:
        raise VerificationError(f"{archive_path}: invalid zip archive: {exc}") from exc


_SYNTHETIC_STUB_MARKERS: tuple[bytes, ...] = (
    b"__apple_cross_stub__",
    b"APPLE_CROSS_SYNTHETIC_STUB",
    b"apple-cross synthetic stub",
    b"synthetic placeholder stub",
)

_UI_STACK_MIN_BYTES: dict[str, int] = {
    "rn": 6 * 1024 * 1024,
    "expo": 6 * 1024 * 1024,
    "kmp": 4 * 1024 * 1024,
}


def _collect_ui_tree_classes(node: Any, classes: set[str], texts: list[str]) -> None:
    if isinstance(node, dict):
        for k in ("class", "className", "type", "viewClass", "elementType", "name"):
            v = node.get(k)
            if isinstance(v, str) and v.strip():
                classes.add(v.strip())
        for k in ("text", "label", "title", "value"):
            v = node.get(k)
            if isinstance(v, str) and v.strip():
                texts.append(v.strip())
        for k in ("children", "subviews", "nodes", "elements", "windows"):
            sub = node.get(k)
            if isinstance(sub, list):
                for child in sub:
                    _collect_ui_tree_classes(child, classes, texts)
        for v in node.values():
            if isinstance(v, (dict, list)):
                _collect_ui_tree_classes(v, classes, texts)
    elif isinstance(node, list):
        for item in node:
            _collect_ui_tree_classes(item, classes, texts)


def verify_authentic_ui_tree(
    ui_tree: str | Path | Mapping[str, Any] | Sequence[Any],
    *,
    ui_stack: str = "auto",
) -> dict[str, Any]:
    """Audit a captured runtime UI view hierarchy against anti-stub authenticity rules."""
    raw_text = ""
    classes: set[str] = set()
    texts: list[str] = []

    if isinstance(ui_tree, (str, Path)) and Path(str(ui_tree)).is_file():
        raw_text = Path(str(ui_tree)).read_text(encoding="utf-8", errors="replace")
        try:
            parsed = json.loads(raw_text)
            _collect_ui_tree_classes(parsed, classes, texts)
        except json.JSONDecodeError:
            classes.update(re.findall(r"\b(?:UI|RCT|Flutter|WK|GLK|MTK|NS|SwiftUI)[A-Za-z0-9_]+\b", raw_text))
    elif isinstance(ui_tree, (Mapping, list, tuple)):
        _collect_ui_tree_classes(ui_tree, classes, texts)
        raw_text = json.dumps(ui_tree)
    else:
        raw_text = str(ui_tree)
        try:
            parsed = json.loads(raw_text)
            _collect_ui_tree_classes(parsed, classes, texts)
        except json.JSONDecodeError:
            classes.update(re.findall(r"\b(?:UI|RCT|Flutter|WK|GLK|MTK|NS|SwiftUI)[A-Za-z0-9_]+\b", raw_text))

    lower_blob = (raw_text + "\n" + "\n".join(texts)).lower()
    for marker in _SYNTHETIC_STUB_MARKERS:
        if marker.decode("ascii", errors="ignore").lower() in lower_blob:
            raise VerificationError(
                f"Anti-stub UI tree check failed: synthetic stub marker {marker.decode('ascii', errors='ignore')!r} detected."
            )

    stack = (ui_stack or "auto").strip().lower()
    if stack == "flutter":
        if not any("FlutterView" in c or c == "FlutterSurfaceView" for c in classes):
            raise VerificationError(
                f"Anti-stub UI tree check failed (flutter): expected FlutterView in UI tree, got classes={sorted(classes)[:12]}"
            )
    elif stack in ("rn", "expo"):
        if not any(c.startswith("RCT") or "RNCSafeArea" in c or "Fabric" in c for c in classes):
            raise VerificationError(
                f"Anti-stub UI tree check failed ({stack}): expected RCT* view class in UI tree, got classes={sorted(classes)[:12]}"
            )
    else:
        non_trivial = {
            c
            for c in classes
            if c not in ("UIWindow", "UIView", "UILabel", "UITransitionView", "UIDropShadowView", "UILayoutContainerView")
        }
        if classes and not non_trivial and any("stub" in t.lower() or "placeholder" in t.lower() for t in texts):
            raise VerificationError(
                "Anti-stub UI tree check failed: hierarchy consists solely of static UILabel placeholder."
            )

    return {
        "ui_stack": stack,
        "detected_classes": sorted(classes),
        "authentic_ui_tree": True,
    }


def _detect_bundle_ui_stack(bundle_dir: Path, main_exe: Path | None) -> str:
    fw_dir = bundle_dir / "Frameworks"
    if (fw_dir / "Flutter.framework").is_dir() or (bundle_dir / "flutter_assets").is_dir():
        return "flutter"
    if (
        (fw_dir / "React.framework").is_dir()
        or (fw_dir / "hermes.framework").is_dir()
        or (bundle_dir / "main.jsbundle").is_file()
    ):
        return "rn"
    if main_exe is not None and main_exe.is_file():
        try:
            head = main_exe.read_bytes()
            if b"RCTBridge" in head or b"React.framework" in head or b"EXAppDelegate" in head:
                return "rn"
            if b"FlutterEngine" in head or b"Flutter.framework" in head:
                return "flutter"
        except OSError:
            pass
    return "uikit"


def verify_authentic_ui_bundle(
    bundle_dir: Path,
    *,
    ui_stack: str = "auto",
    min_bytes: int | None = None,
    ui_tree_path: str | Path | None = None,
    main_exe: Path | None = None,
) -> dict[str, Any]:
    """Enforce Task 3 Anti-Stub UI Authenticity Gate on a bundle directory."""
    stack = (ui_stack or "auto").strip().lower()
    if stack == "auto":
        stack = _detect_bundle_ui_stack(bundle_dir, main_exe)

    if main_exe is None:
        machos = [
            Path(r) / f
            for r, _ds, fs in os.walk(bundle_dir, followlinks=False)
            for f in sorted(fs)
            if is_macho_file(Path(r) / f)
        ]
        main_exe = _locate_bundle_main_executable(bundle_dir, sorted(machos))

    if main_exe is None or not main_exe.is_file():
        raise VerificationError(f"{bundle_dir}: anti-stub gate could not locate main Mach-O executable")

    exe_bytes = main_exe.read_bytes()
    for marker in _SYNTHETIC_STUB_MARKERS:
        if marker in exe_bytes:
            raise VerificationError(
                f"{main_exe}: anti-stub gate rejected synthetic stub marker {marker.decode('ascii', errors='ignore')!r}"
            )

    # Check total relevant binary payload size (main executable + dynamic frameworks).
    exe_size = len(exe_bytes)
    payload_size = exe_size
    fw_dir = bundle_dir / "Frameworks"
    if fw_dir.is_dir():
        for item in fw_dir.rglob("*"):
            if item.is_file() and not item.is_symlink():
                payload_size += item.stat().st_size

    eff_min = min_bytes if (min_bytes is not None and min_bytes > 0) else _UI_STACK_MIN_BYTES.get(stack)
    if eff_min is not None and max(exe_size, payload_size) < eff_min:
        raise VerificationError(
            f"{bundle_dir}: anti-stub gate ({stack}) size {max(exe_size, payload_size)} bytes "
            f"< minimum required {eff_min} bytes"
        )

    if stack == "flutter":
        has_flutter_fw = (fw_dir / "Flutter.framework").is_dir()
        has_app_fw = (fw_dir / "App.framework").is_dir()
        has_kernel_blob = (bundle_dir / "flutter_assets" / "kernel_blob.bin").is_file() or any(
            bundle_dir.rglob("kernel_blob.bin")
        )
        if not has_flutter_fw:
            raise VerificationError(
                f"{bundle_dir}: anti-stub gate (flutter) missing Frameworks/Flutter.framework"
            )
        if not (has_app_fw or has_kernel_blob):
            raise VerificationError(
                f"{bundle_dir}: anti-stub gate (flutter) missing Frameworks/App.framework or flutter_assets/kernel_blob.bin"
            )
    elif stack in ("rn", "expo"):
        has_react = (
            (fw_dir / "React.framework").is_dir()
            or (fw_dir / "hermes.framework").is_dir()
            or (fw_dir / "hermesvm.framework").is_dir()
            or b"React.framework" in exe_bytes
            or b"RCTBridge" in exe_bytes
            or b"RCTRootView" in exe_bytes
            or b"facebook::react" in exe_bytes
            or (bundle_dir / "main.jsbundle").is_file()
        )
        if not has_react:
            raise VerificationError(
                f"{bundle_dir}: anti-stub gate ({stack}) missing React/Hermes linkage or main.jsbundle"
            )

    # On iOS bundles: zero ApplicationServices linkage and no raw unexpanded $(...) in embedded entitlements.
    if is_ios_flat_app_bundle(bundle_dir):
        if b"ApplicationServices.framework" in exe_bytes:
            raise VerificationError(
                f"{main_exe}: anti-stub gate rejected macOS-only ApplicationServices linkage in iOS binary"
            )
        check_bins = [main_exe]
        plugins_dir = bundle_dir / "PlugIns"
        if plugins_dir.is_dir():
            for appex in sorted(plugins_dir.glob("*.appex")):
                if appex.is_dir():
                    for cand in sorted(appex.iterdir()):
                        if cand.is_file() and is_macho_file(cand):
                            check_bins.append(cand)
        for bin_p in check_bins:
            try:
                _u, parsed_slices = _parse_macho_slices_with_entitlements(bin_p, strict_code_signature=False)
                for _sl, ent_xml in parsed_slices:
                    if ent_xml and (b"$(" in ent_xml or b"${" in ent_xml):
                        raise VerificationError(
                            f"{bin_p}: anti-stub gate found unexpanded build setting variable in embedded entitlements"
                        )
            except VerificationError:
                raise
            except Exception:
                pass

    tree_report: dict[str, Any] = {}
    if ui_tree_path is not None and str(ui_tree_path).strip():
        tree_report = verify_authentic_ui_tree(ui_tree_path, ui_stack=stack)

    return {
        "authentic_ui": True,
        "ui_stack": stack,
        "main_binary_bytes": exe_size,
        "payload_bytes": payload_size,
        **tree_report,
    }


def verify_ipa(
    ipa_path: str | Path,
    *,
    expected_arches: Sequence[str] | None = None,
    require_signed: bool = True,
    check_linkage: bool = True,
    check_nested: bool = True,
    entitlements_path: str | Path | None = None,
    require_authentic_ui: bool = False,
    ui_stack: str = "auto",
    min_bytes: int | None = None,
    ui_tree_path: str | Path | None = None,
) -> dict[str, Any]:
    """Verify an iOS .ipa or .tipa archive (Payload/<App>.app, metadata, Mach-O, linkage, signature, anti-stub)."""
    archive = Path(ipa_path)
    if not archive.is_file():
        raise VerificationError(f"IPA/TIPA file does not exist: {archive}")
    with tempfile.TemporaryDirectory(prefix="macos-cross-ipa-verify-") as tmp:
        tmp_root = Path(tmp)
        _safe_extract_zip_with_symlinks(archive, tmp_root)
        payload_dir = tmp_root / "Payload"
        if not payload_dir.is_dir():
            raise VerificationError(f"{archive}: missing Payload/ directory")
        app_dirs = sorted(x for x in payload_dir.iterdir() if x.is_dir() and x.suffix.lower() == ".app")
        if not app_dirs:
            raise VerificationError(f"{archive}: no .app bundle found under Payload/")
        app_dir = app_dirs[0]
        meta = _verify_ios_bundle_metadata(app_dir)
        results = verify_bundle(
            app_dir,
            expected_arches=expected_arches,
            require_signed=require_signed,
            check_linkage=check_linkage,
            check_nested=check_nested,
            check_entitlements_path=entitlements_path,
            expected_platform=EMBEDDED_APPLE_PLATFORMS,
            strict_code_signature=require_signed,
            require_authentic_ui=require_authentic_ui,
            ui_stack=ui_stack,
            min_bytes=min_bytes,
            ui_tree_path=ui_tree_path,
        )
        auth_meta: dict[str, Any] = {}
        if require_authentic_ui:
            auth_meta = verify_authentic_ui_bundle(
                app_dir,
                ui_stack=ui_stack,
                min_bytes=min_bytes,
                ui_tree_path=ui_tree_path,
            )
        return {
            "format": "ipa" if archive.name.lower().endswith(".ipa") else "tipa",
            "path": str(archive),
            "app_name": app_dir.name,
            "verified_macho_count": len(results),
            "arches": sorted({a for r in results for a in r.archs}),
            "signed": all(all(s.has_code_signature for s in r.slices) for r in results),
            **meta,
            **auth_meta,
        }


def verify_bundle(
    bundle_path: str | Path,
    *,
    expected_arches: Sequence[str] | None = None,
    require_signed: bool = False,
    check_linkage: bool = True,
    check_nested: bool = True,
    check_entitlements_path: str | Path | None = None,
    expected_platform: int | Sequence[int] | None = PLATFORM_MACOS,
    allowed_filetypes: Sequence[int] | None = None,
    require_code_signature: bool | None = None,
    strict_code_signature: bool = False,
    require_authentic_ui: bool = False,
    ui_stack: str = "auto",
    min_bytes: int | None = None,
    ui_tree_path: str | Path | None = None,
) -> list[MachOVerificationResult]:
    """Walk a macOS bundle (.app, .vst3, .clap, .component, .plugin, .driver, .bundle, .framework)
    and verify its main executable and (when check_nested=True) all nested Mach-O binaries.
    """
    bundle = Path(bundle_path)
    if not bundle.is_dir():
        raise VerificationError(f"Bundle directory does not exist: {bundle}")

    macho_files: list[Path] = []
    for root_str, _dirs, files in os.walk(bundle, followlinks=False):
        root_path = Path(root_str)
        for fname in sorted(files):
            candidate = root_path / fname
            if is_macho_file(candidate):
                macho_files.append(candidate)

    if not macho_files:
        raise VerificationError(f"No Mach-O binaries found inside {bundle}")

    macho_files = sorted(macho_files)
    main_exe = _locate_bundle_main_executable(bundle, macho_files)
    exec_dir = main_exe.parent if main_exe is not None else (bundle / "Contents" / "MacOS")

    effective_signed = (
        require_code_signature if require_code_signature is not None else require_signed
    )
    _bundle_rust_err: str | None = None
    try:
        from src.rust_core import run_rust_macho_verify

        _rb_res = run_rust_macho_verify(
            [bundle],
            arches=expected_arches,
            platform=_format_platform_arg(expected_platform, require_build_version=True),
            filetypes=_format_filetypes_arg(allowed_filetypes),
            require_codesign=effective_signed,
            strict_codesign=strict_code_signature,
            check_linkage=check_linkage,
            check_nested=check_nested,
            require_authentic_ui=require_authentic_ui,
            ui_stack=ui_stack if require_authentic_ui else "",
            min_bytes=min_bytes if require_authentic_ui else None,
        )
        if isinstance(_rb_res, dict):
            if _rb_res.get("ok") is True and _rb_res.get("files"):
                _out_results = [
                    MachOVerificationResult(
                        path=Path(f["path"]),
                        is_universal=bool(f.get("is_universal")),
                        slices=tuple(_rust_slice_to_info(s) for s in (f.get("slices") or [])),
                    )
                    for f in _rb_res["files"]
                ]
                if check_entitlements_path is not None and str(check_entitlements_path).strip():
                    if main_exe is None:
                        raise VerificationError(f"Cannot verify entitlements: no main executable found in {bundle}")
                    verify_entitlements_slot(main_exe, check_entitlements_path)
                if require_authentic_ui:
                    verify_authentic_ui_bundle(
                        bundle,
                        ui_stack=ui_stack,
                        min_bytes=min_bytes,
                        ui_tree_path=ui_tree_path,
                        main_exe=main_exe,
                    )
                return _out_results
            elif _rb_res.get("ok") is False:
                _errs = _rb_res.get("errors") or ([_rb_res.get("error")] if _rb_res.get("error") else [])
                if _errs:
                    _bundle_rust_err = "; ".join(str(e) for e in _errs)
    except VerificationError:
        raise
    except Exception:
        pass
    if _bundle_rust_err:
        raise VerificationError(_bundle_rust_err)
    targets = macho_files if check_nested else ([main_exe] if main_exe is not None else [])
    if not targets:
        raise VerificationError(f"Could not locate main Mach-O executable inside {bundle}")

    # Collect main executable's resolved LC_RPATH directories first so nested dylibs can resolve @rpath.
    arch_cache: dict[Path, set[int]] = {}
    main_rpaths: list[Path] = []
    if check_linkage and main_exe is not None:
        main_rpaths = verify_macho_linkage(
            main_exe,
            executable_dir=exec_dir,
            bundle_root=bundle,
            _arch_cache=arch_cache,
        )

    results: list[MachOVerificationResult] = []
    for binary in targets:
        is_main = main_exe is not None and binary.resolve() == main_exe.resolve()
        res = verify_macho(
            binary,
            expected_archs=expected_arches,
            expected_platform=expected_platform,
            allowed_filetypes=allowed_filetypes,
            require_code_signature=effective_signed,
            strict_code_signature=strict_code_signature,
        )
        if check_linkage and not is_main:
            is_own_exec = any(s.filetype in (MH_EXECUTE, "execute", "MH_EXECUTE") for s in res.slices)
            bin_exec_dir = binary.parent if is_own_exec else exec_dir
            verify_macho_linkage(
                binary,
                executable_dir=bin_exec_dir,
                bundle_root=bundle,
                extra_rpath_dirs=() if is_own_exec else main_rpaths,
                _arch_cache=arch_cache,
            )
        results.append(res)

    if check_entitlements_path is not None and str(check_entitlements_path).strip():
        if main_exe is None:
            raise VerificationError(
                f"Cannot verify entitlements: no main executable found in {bundle}"
            )
        verify_entitlements_slot(main_exe, check_entitlements_path)

    if require_authentic_ui:
        verify_authentic_ui_bundle(
            bundle,
            ui_stack=ui_stack,
            min_bytes=min_bytes,
            ui_tree_path=ui_tree_path,
            main_exe=main_exe,
        )

    return results


def verify_app_bundle(
    app_path: str | Path,
    *,
    expected_platform: int | Sequence[int] | None = PLATFORM_MACOS,
    require_code_signature: bool = True,
) -> list[MachOVerificationResult]:
    """Walk a .app (or plugin/framework) bundle and verify every Mach-O binary inside it."""
    return verify_bundle(
        app_path,
        expected_platform=expected_platform,
        require_code_signature=require_code_signature,
    )


def verify_dmg(
    path: str | Path,
    *,
    max_size_bytes: int | None = None,
    deep_payload: bool = False,
) -> DmgVerificationResult:
    """Verify a compressed UDIF .dmg file's 512-byte koly v4 trailer at EOF."""
    file_path = Path(path)
    if not file_path.is_file():
        raise VerificationError(f"DMG file does not exist: {file_path}")

    file_size = file_path.stat().st_size
    if file_size < KOLY_HEADER_SIZE:
        raise VerificationError(
            f"{file_path}: file too small ({file_size} bytes) to contain a 512-byte UDIF koly trailer"
        )
    if max_size_bytes is not None and file_size > max_size_bytes:
        raise VerificationError(
            f"{file_path}: DMG size {file_size} bytes exceeds max allowed {max_size_bytes} bytes"
        )

    with open(file_path, "rb") as fh:
        fh.seek(file_size - KOLY_HEADER_SIZE)
        trailer = fh.read(KOLY_HEADER_SIZE)

        if len(trailer) != KOLY_HEADER_SIZE:
            raise VerificationError(f"{file_path}: failed to read 512-byte EOF trailer")

        signature = trailer[0:4]
        if signature != KOLY_SIGNATURE:
            raise VerificationError(
                f"{file_path}: invalid UDIF trailer signature {signature!r} (expected {KOLY_SIGNATURE!r})"
            )

        version, header_size, _flags = struct.unpack_from(">III", trailer, 4)
        if version != KOLY_VERSION:
            raise VerificationError(
                f"{file_path}: unsupported UDIF koly version {version} (expected {KOLY_VERSION})"
            )
        if header_size != KOLY_HEADER_SIZE:
            raise VerificationError(
                f"{file_path}: invalid UDIF koly header_size {header_size} (expected {KOLY_HEADER_SIZE})"
            )

        _running_data_off, data_fork_offset, data_fork_length = struct.unpack_from(
            ">QQQ", trailer, 16
        )
        xml_offset, xml_length = struct.unpack_from(">QQ", trailer, 216)
        sector_count = struct.unpack_from(">Q", trailer, 492)[0]

        payload_limit = file_size - KOLY_HEADER_SIZE
        if data_fork_length == 0 or data_fork_offset + data_fork_length > payload_limit:
            raise VerificationError(
                f"{file_path}: invalid UDIF data fork range "
                f"(offset={data_fork_offset}, length={data_fork_length}, limit={payload_limit})"
            )
        if xml_length == 0 or xml_offset + xml_length > payload_limit:
            raise VerificationError(
                f"{file_path}: invalid UDIF XML fork range "
                f"(offset={xml_offset}, length={xml_length}, limit={payload_limit})"
            )
        if (
            data_fork_offset < xml_offset + xml_length
            and xml_offset < data_fork_offset + data_fork_length
        ):
            raise VerificationError(
                f"{file_path}: UDIF data fork and XML fork overlap "
                f"(data={data_fork_offset}..{data_fork_offset + data_fork_length}, "
                f"xml={xml_offset}..{xml_offset + xml_length})"
            )

        fh.seek(xml_offset)
        xml_head = fh.read(min(xml_length, 4096))
        if b"<plist" not in xml_head:
            raise VerificationError(
                f"{file_path}: UDIF XML fork at offset {xml_offset} does not contain a plist header"
            )

    if deep_payload:
        from src.udif_dmg_writer import UdzoFormatError, verify_udzo_payload

        try:
            verify_udzo_payload(file_path)
        except UdzoFormatError as exc:
            raise VerificationError(str(exc)) from exc

    return DmgVerificationResult(
        path=file_path,
        file_size=file_size,
        version=version,
        header_size=header_size,
        data_fork_offset=data_fork_offset,
        data_fork_length=data_fork_length,
        xml_offset=xml_offset,
        xml_length=xml_length,
        sector_count=sector_count,
    )


def verify_pkg(pkg_path: str | Path) -> dict[str, Any]:
    """Verify an Apple Flat `.pkg` archive: `xar!` header, zlib TOC XML, PackageInfo, BOMStore, Payload."""
    path = Path(pkg_path)
    if not path.is_file():
        raise VerificationError(f"Flat .pkg file does not exist: {path}")

    with open(path, "rb") as fp:
        header = fp.read(28)
        if len(header) != 28:
            raise VerificationError(f"{path}: truncated XAR header")
        magic, header_size, xar_version, toc_comp_len, toc_uncomp_len, _alg = struct.unpack(
            ">4sHHQQI", header
        )
        if magic != XAR_MAGIC:
            raise VerificationError(
                f"{path}: invalid XAR magic {magic!r} (expected {XAR_MAGIC!r})"
            )
        if header_size < 28:
            raise VerificationError(f"{path}: invalid XAR header_size {header_size}")

        fp.seek(header_size)
        toc_compressed = fp.read(toc_comp_len)
        if len(toc_compressed) != toc_comp_len:
            raise VerificationError(f"{path}: truncated XAR compressed TOC")
        try:
            toc_xml_bytes = zlib.decompress(toc_compressed)
        except zlib.error as exc:
            raise VerificationError(f"{path}: failed to decompress XAR TOC: {exc}") from exc
        if len(toc_xml_bytes) != toc_uncomp_len:
            raise VerificationError(
                f"{path}: XAR TOC uncompressed length mismatch "
                f"(got {len(toc_xml_bytes)}, expected {toc_uncomp_len})"
            )

        heap_offset = header_size + toc_comp_len
        try:
            root = ET.fromstring(toc_xml_bytes)
        except ET.ParseError as exc:
            raise VerificationError(f"{path}: malformed XAR TOC XML: {exc}") from exc

        toc_el = root.find("toc")
        if toc_el is None:
            raise VerificationError(f"{path}: XAR TOC XML missing <toc> element")

        signed = (
            toc_el.find("signature") is not None
            or toc_el.find("x-signature") is not None
        )

        files: list[str] = []
        has_package_info = False
        has_payload = False
        has_bom = False
        bom_magic_ok = False

        for file_el in toc_el.iter("file"):
            name = (file_el.findtext("name") or "").strip()
            ftype = (file_el.findtext("type") or "").strip()
            if not name:
                continue
            files.append(name)
            if ftype != "file":
                continue

            data_el = file_el.find("data")
            if name == "PackageInfo":
                has_package_info = True
            elif name == "Payload":
                if data_el is None or int(data_el.findtext("length") or "0") <= 0:
                    raise VerificationError(f"{path}: empty Payload entry in XAR TOC")
                has_payload = True
            elif name == "Bom":
                has_bom = True
                if data_el is not None:
                    rel_off = int(data_el.findtext("offset") or "0")
                    length = int(data_el.findtext("length") or "0")
                    fp.seek(heap_offset + rel_off)
                    bom_head = fp.read(min(length, 8))
                    if bom_head == BOM_MAGIC:
                        bom_magic_ok = True

    if not has_package_info:
        raise VerificationError(f"{path}: Flat .pkg missing PackageInfo")
    if not has_payload:
        raise VerificationError(f"{path}: Flat .pkg missing Payload")
    if not has_bom or not bom_magic_ok:
        raise VerificationError(f"{path}: Flat .pkg missing valid Bom (BOMStore magic)")

    return {
        "format": "pkg",
        "path": str(path),
        "xar_version": xar_version,
        "files": files,
        "has_package_info": has_package_info,
        "has_bom": has_bom,
        "has_payload": has_payload,
        "signed": signed,
    }


def _inspect_ar_member_arches(ar_bytes: bytes, label: str) -> set[str]:
    """Parse BSD/GNU `!<arch>\\n` static archive bytes and collect Mach-O member architectures."""
    if not ar_bytes.startswith(AR_MAGIC):
        raise VerificationError(f"{label}: invalid static archive magic (expected !<arch>\\n)")

    arches: set[str] = set()
    pos = len(AR_MAGIC)
    total = len(ar_bytes)
    while pos + 60 <= total:
        hdr = ar_bytes[pos : pos + 60]
        if hdr[58:60] != b"`\n":
            raise VerificationError(f"{label}: malformed ar member header at offset {pos}")
        name_field = hdr[0:16].decode("ascii", errors="replace").strip()
        size_str = hdr[48:58].decode("ascii", errors="replace").strip()
        try:
            member_size = int(size_str)
        except ValueError as exc:
            raise VerificationError(
                f"{label}: invalid ar member size {size_str!r} at offset {pos}"
            ) from exc

        data_start = pos + 60
        data_end = data_start + member_size
        if data_end > total:
            raise VerificationError(f"{label}: truncated ar member at offset {pos}")

        member_data = ar_bytes[data_start:data_end]
        # Skip BSD extended name prefix (#1/<len>) before inspecting Mach-O object header.
        payload = member_data
        if name_field.startswith("#1/"):
            try:
                ext_len = int(name_field[3:])
                payload = member_data[ext_len:]
            except ValueError:
                pass

        if len(payload) >= 8:
            le_magic = struct.unpack_from("<I", payload, 0)[0]
            be_magic = struct.unpack_from(">I", payload, 0)[0]
            if le_magic == MH_MAGIC_64:
                cputype = struct.unpack_from("<I", payload, 4)[0]
                if cputype in CPU_TYPE_NAMES:
                    arches.add(CPU_TYPE_NAMES[cputype])
            elif be_magic == MH_MAGIC_64:
                cputype = struct.unpack_from(">I", payload, 4)[0]
                if cputype in CPU_TYPE_NAMES:
                    arches.add(CPU_TYPE_NAMES[cputype])

        pos = data_end + (member_size & 1)
    return arches


def _inspect_binary_or_archive_arches(path: Path) -> set[str]:
    """Return architecture names present in a Mach-O binary OR static `!<arch>\\n` (thin or fat)."""
    if not path.is_file():
        raise VerificationError(f"XCFramework slice binary not found: {path}")
    raw = path.read_bytes()
    if len(raw) < 8:
        raise VerificationError(f"{path}: slice binary too small ({len(raw)} bytes)")

    if raw.startswith(AR_MAGIC):
        return _inspect_ar_member_arches(raw, str(path))

    be_magic = struct.unpack_from(">I", raw, 0)[0]
    le_magic = struct.unpack_from("<I", raw, 0)[0]
    if be_magic in (FAT_MAGIC, FAT_MAGIC_64) or le_magic in (FAT_MAGIC, FAT_MAGIC_64):
        fat_endian = ">" if be_magic in (FAT_MAGIC, FAT_MAGIC_64) else "<"
        is_fat64 = (be_magic == FAT_MAGIC_64) or (le_magic == FAT_MAGIC_64)
        _, nfat = struct.unpack_from(f"{fat_endian}II", raw, 0)
        entry_size = 32 if is_fat64 else 20
        arches: set[str] = set()
        for idx in range(nfat):
            entry_off = 8 + idx * entry_size
            if is_fat64:
                fat_cpu, _sub, s_off, s_sz, _al, _res = struct.unpack_from(
                    f"{fat_endian}IIQQII", raw, entry_off
                )
            else:
                fat_cpu, _sub, s_off, s_sz, _al = struct.unpack_from(
                    f"{fat_endian}IIIII", raw, entry_off
                )
            slice_bytes = raw[s_off : s_off + s_sz]
            if slice_bytes.startswith(AR_MAGIC):
                sub_arches = _inspect_ar_member_arches(slice_bytes, f"{path}[slice {idx}]")
                if sub_arches:
                    arches.update(sub_arches)
                elif fat_cpu in CPU_TYPE_NAMES:
                    arches.add(CPU_TYPE_NAMES[fat_cpu])
            elif fat_cpu in CPU_TYPE_NAMES:
                arches.add(CPU_TYPE_NAMES[fat_cpu])
        return arches

    if le_magic == MH_MAGIC_64 or be_magic == MH_MAGIC_64:
        res = verify_macho(
            path,
            expected_platform=None,
            require_code_signature=False,
            require_build_version=False,
        )
        return set(res.archs)

    raise VerificationError(
        f"{path}: unrecognized XCFramework slice binary format (neither Mach-O nor static archive)"
    )


def _verify_xcframework_dir(
    xcf_dir: Path,
    *,
    expected_arches: Sequence[str] | None = None,
) -> dict[str, Any]:
    info_plist = xcf_dir / "Info.plist"
    if not info_plist.is_file():
        raise VerificationError(f"{xcf_dir}: missing XCFramework Info.plist")

    try:
        info = plistlib.loads(info_plist.read_bytes())
    except Exception as exc:
        raise VerificationError(f"{info_plist}: malformed Info.plist: {exc}") from exc

    if not isinstance(info, dict) or info.get("CFBundlePackageType") != "XFWK":
        raise VerificationError(
            f"{info_plist}: expected CFBundlePackageType == 'XFWK'"
        )
    avail = info.get("AvailableLibraries")
    if not isinstance(avail, list) or not avail:
        raise VerificationError(f"{info_plist}: AvailableLibraries must be a non-empty list")

    verified_slices: list[dict[str, Any]] = []
    all_arches: set[str] = set()

    for entry in avail:
        if not isinstance(entry, dict):
            raise VerificationError(f"{info_plist}: invalid AvailableLibraries entry")
        lib_id = str(entry.get("LibraryIdentifier") or "").strip()
        lib_path = str(entry.get("LibraryPath") or "").strip()
        bin_path = str(entry.get("BinaryPath") or "").strip()
        declared_arches = [str(a).strip() for a in (entry.get("SupportedArchitectures") or [])]
        platform = str(entry.get("SupportedPlatform") or "").strip()

        if not lib_id or not lib_path or not declared_arches or not platform:
            raise VerificationError(
                f"{info_plist}: incomplete AvailableLibraries entry for {lib_id!r}"
            )

        slice_root = xcf_dir / lib_id
        if bin_path:
            candidate = slice_root / bin_path
        else:
            lib_fs = slice_root / lib_path
            if lib_fs.is_dir() and lib_fs.suffix.lower() == ".framework":
                candidate = lib_fs / lib_fs.stem
            else:
                candidate = lib_fs

        if not candidate.exists():
            raise VerificationError(
                f"{xcf_dir}: slice {lib_id!r} binary missing at {candidate}"
            )

        actual_arches = _inspect_binary_or_archive_arches(candidate.resolve())
        declared_set = set(declared_arches)
        if actual_arches and not declared_set.issubset(actual_arches):
            raise VerificationError(
                f"{xcf_dir}: slice {lib_id!r} architecture mismatch: "
                f"declared {sorted(declared_set)}, found {sorted(actual_arches)}"
            )

        all_arches.update(actual_arches or declared_set)
        verified_slices.append(
            {
                "id": lib_id,
                "platform": platform,
                "declared_arches": declared_arches,
                "actual_arches": sorted(actual_arches),
                "binary": str(candidate),
            }
        )

    if expected_arches is not None:
        normalized_expected: set[str] = set()
        for name in expected_arches:
            key = name.strip().lower()
            if key == "universal":
                normalized_expected.update({"arm64", "x86_64"})
            elif key in ARCH_TO_CPU_TYPE:
                normalized_expected.add(CPU_TYPE_NAMES[ARCH_TO_CPU_TYPE[key]])
            else:
                raise VerificationError(f"Unknown expected architecture: {name!r}")
        if not normalized_expected.issubset(all_arches):
            raise VerificationError(
                f"{xcf_dir}: XCFramework missing expected architectures "
                f"{sorted(normalized_expected - all_arches)} (found {sorted(all_arches)})"
            )

    return {
        "format": "xcframework",
        "path": str(xcf_dir),
        "slices": verified_slices,
        "arches": sorted(all_arches),
    }


def verify_xcframework(
    xcframework_path: str | Path,
    *,
    expected_arches: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Verify an `.xcframework` directory or `.xcframework.zip` archive."""
    target = Path(xcframework_path)
    if not target.exists():
        raise VerificationError(f"XCFramework path does not exist: {target}")

    if target.is_dir():
        return _verify_xcframework_dir(target, expected_arches=expected_arches)

    if target.is_file() and target.name.lower().endswith(".zip"):
        with tempfile.TemporaryDirectory(prefix="macos-cross-xcf-verify-") as tmp:
            tmp_root = Path(tmp)
            try:
                with zipfile.ZipFile(target, "r") as zf:
                    for member in zf.infolist():
                        # Guard against ZipSlip traversal
                        norm = Path(member.filename)
                        if norm.is_absolute() or ".." in norm.parts:
                            raise VerificationError(
                                f"{target}: unsafe path in zip archive: {member.filename!r}"
                            )
                    zf.extractall(tmp_root)
            except zipfile.BadZipFile as exc:
                raise VerificationError(f"{target}: invalid zip archive: {exc}") from exc

            xcf_dirs = sorted(
                p for p in tmp_root.rglob("*.xcframework") if p.is_dir()
            )
            if not xcf_dirs:
                raise VerificationError(
                    f"{target}: zip archive does not contain an .xcframework directory"
                )
            res = _verify_xcframework_dir(xcf_dirs[0], expected_arches=expected_arches)
            res["path"] = str(target)
            return res

    raise VerificationError(
        f"{target}: expected an .xcframework directory or .xcframework.zip file"
    )


def verify_artifact_path(
    target_path: str | Path,
    *,
    expected_arches: Sequence[str] | None = None,
    require_signed: bool = False,
    check_linkage: bool = True,
    check_nested: bool = True,
    entitlements_path: str | Path | None = None,
    expected_platform: int | Sequence[int] | None = PLATFORM_MACOS,
    require_authentic_ui: bool = False,
    ui_stack: str = "auto",
    min_bytes: int | None = None,
    ui_tree_path: str | Path | None = None,
) -> dict[str, Any]:
    """Auto-detect and verify a Mach-O file, macOS bundle, .dmg, .pkg, or .xcframework(.zip)."""
    target = Path(target_path)
    if not target.exists():
        raise VerificationError(f"Artifact path does not exist: {target}")

    lower_name = target.name.lower()

    if lower_name.endswith(".ipa") or lower_name.endswith(".tipa"):
        return verify_ipa(
            target,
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

    if lower_name.endswith(".xcframework") or lower_name.endswith(".xcframework.zip"):
        return verify_xcframework(target, expected_arches=expected_arches)

    if target.is_dir():
        is_ios = is_ios_flat_app_bundle(target)
        meta = _verify_ios_bundle_metadata(target) if is_ios else {}
        eff_platform = (PLATFORM_IOS, PLATFORM_IOSSIMULATOR) if is_ios else expected_platform
        results = verify_bundle(
            target,
            expected_arches=expected_arches,
            require_signed=require_signed,
            check_linkage=check_linkage,
            check_nested=check_nested,
            check_entitlements_path=entitlements_path,
            expected_platform=eff_platform,
            strict_code_signature=require_signed,
            require_authentic_ui=require_authentic_ui,
            ui_stack=ui_stack,
            min_bytes=min_bytes,
            ui_tree_path=ui_tree_path,
        )
        auth_meta = (
            verify_authentic_ui_bundle(
                target,
                ui_stack=ui_stack,
                min_bytes=min_bytes,
                ui_tree_path=ui_tree_path,
            )
            if require_authentic_ui
            else {}
        )
        return {
            "format": "ios-app" if is_ios else "bundle",
            "path": str(target),
            "verified_macho_count": len(results),
            "arches": sorted({a for r in results for a in r.archs}),
            "signed": all(all(s.has_code_signature for s in r.slices) for r in results),
            **meta,
            **auth_meta,
        }

    if lower_name.endswith(".dmg"):
        dmg_res = verify_dmg(target)
        return {
            "format": "dmg",
            "path": str(dmg_res.path),
            "version": dmg_res.version,
            "file_size": dmg_res.file_size,
            "data_fork_length": dmg_res.data_fork_length,
            "xml_length": dmg_res.xml_length,
        }

    if lower_name.endswith(".pkg"):
        return verify_pkg(target)

    if is_macho_file(target):
        macho_res = verify_macho(
            target,
            expected_archs=expected_arches,
            expected_platform=expected_platform,
            require_code_signature=require_signed,
            strict_code_signature=require_signed,
        )
        if check_linkage:
            verify_macho_linkage(target)
        if entitlements_path is not None and str(entitlements_path).strip():
            verify_entitlements_slot(target, entitlements_path)
        if require_authentic_ui:
            raw_m = target.read_bytes()
            for marker in _SYNTHETIC_STUB_MARKERS:
                if marker in raw_m:
                    raise VerificationError(
                        f"{target}: anti-stub gate rejected synthetic stub marker {marker.decode('ascii', errors='ignore')!r}"
                    )
            eff_min = min_bytes if (min_bytes is not None and min_bytes > 0) else _UI_STACK_MIN_BYTES.get((ui_stack or "auto").strip().lower())
            if eff_min is not None and len(raw_m) < eff_min:
                raise VerificationError(
                    f"{target}: anti-stub gate size {len(raw_m)} bytes < minimum {eff_min} bytes"
                )
            if ui_tree_path is not None and str(ui_tree_path).strip():
                verify_authentic_ui_tree(ui_tree_path, ui_stack=ui_stack)
        return {
            "format": "macho",
            "path": str(macho_res.path),
            "is_universal": macho_res.is_universal,
            "arches": list(macho_res.archs),
            "signed": all(s.has_code_signature for s in macho_res.slices),
            **({"authentic_ui": True, "ui_stack": (ui_stack or "auto").strip().lower()} if require_authentic_ui else {}),
        }

    raise VerificationError(
        f"{target}: unrecognized artifact format (expected Mach-O, bundle dir, .dmg, .pkg, or .xcframework[.zip])"
    )


def _parse_arch_args(values: Iterable[str] | None) -> list[str] | None:
    if not values:
        return None
    result: list[str] = []
    for entry in values:
        for part in entry.split(","):
            stripped = part.strip()
            if stripped:
                result.append(stripped)
    return result or None


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m src.verify_artifacts",
        description="Verify macOS Mach-O binaries, bundles, UDIF .dmg, Flat .pkg, and .xcframework artifacts.",
    )
    parser.add_argument(
        "--path",
        action="append",
        default=[],
        help="Auto-detected artifact path (Mach-O, .app/plugin bundle, .dmg, .pkg, .xcframework[.zip]).",
    )
    parser.add_argument(
        "--macho",
        action="append",
        default=[],
        help="Path to a Mach-O binary to verify (repeatable).",
    )
    parser.add_argument(
        "--app",
        action="append",
        default=[],
        help="Path to a .app / plugin / .framework bundle whose nested Mach-O binaries will all be verified (repeatable).",
    )
    parser.add_argument(
        "--pkg",
        action="append",
        default=[],
        help="Path to a Flat .pkg installer to verify (repeatable).",
    )
    parser.add_argument(
        "--xcframework",
        action="append",
        default=[],
        help="Path to an .xcframework directory or .xcframework.zip archive to verify (repeatable).",
    )
    parser.add_argument(
        "--arch",
        "--arches",
        dest="arch",
        action="append",
        default=[],
        help="Expected CPU slice(s) (e.g. arm64, x86_64, universal, arm64,x86_64).",
    )
    parser.add_argument(
        "--filetype",
        action="append",
        default=[],
        help="Allowed Mach-O filetype(s) for --macho (execute, dylib, bundle).",
    )
    parser.add_argument(
        "--platform",
        type=int,
        default=PLATFORM_MACOS,
        help="Expected LC_BUILD_VERSION platform id (default 1 = macOS).",
    )
    parser.add_argument(
        "--no-require-codesign",
        action="store_true",
        help="Do not require LC_CODE_SIGNATURE on Mach-O slices.",
    )
    parser.add_argument(
        "--check-linkage",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Audit LC_RPATH and dylib load command closure (default: enabled).",
    )
    parser.add_argument(
        "--check-nested",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Recursively scan nested Mach-O binaries inside bundles (default: enabled).",
    )
    parser.add_argument(
        "--check-entitlements",
        default="",
        help="Path to expected entitlements .plist to verify against embedded CSSLOT_ENTITLEMENTS (0xFADE7171).",
    )
    parser.add_argument(
        "--dmg",
        action="append",
        default=[],
        help="Path to a UDIF .dmg file to verify (repeatable).",
    )
    parser.add_argument(
        "--max-dmg-bytes",
        type=int,
        default=None,
        help="Optional maximum permitted DMG file size in bytes.",
    )
    parser.add_argument(
        "--require-authentic-ui",
        action="store_true",
        help="Enforce anti-stub UI authenticity gate (real framework/runtime size & non-stub checks).",
    )
    parser.add_argument(
        "--ui-stack",
        default="auto",
        help="Target UI stack for authenticity gate (auto, flutter, rn, expo, kmp, swiftui, uikit, dioxus).",
    )
    parser.add_argument(
        "--min-bytes",
        type=int,
        default=None,
        help="Minimum required binary/payload size in bytes when --require-authentic-ui is enabled.",
    )
    parser.add_argument(
        "--ui-tree",
        default="",
        help="Optional captured runtime UI view hierarchy JSON/text path to audit.",
    )
    args = parser.parse_args(argv)

    if not any((args.path, args.macho, args.app, args.dmg, args.pkg, args.xcframework)):
        parser.error("Provide at least one of --path, --macho, --app, --dmg, --pkg, or --xcframework.")

    expected_archs = _parse_arch_args(args.arch)
    raw_filetypes = _parse_arch_args(args.filetype)
    allowed_filetypes: list[int] | None = None
    if raw_filetypes:
        allowed_filetypes = []
        for ft_name in raw_filetypes:
            ft_val = NAME_TO_FILETYPE.get(ft_name.lower())
            if ft_val is None:
                parser.error(
                    f"Unknown --filetype value: {ft_name!r} (expected execute, dylib, or bundle)"
                )
            allowed_filetypes.append(ft_val)
    require_cs = not args.no_require_codesign
    ent_path = args.check_entitlements.strip() or None

    try:
        for target_path in args.path:
            summary = verify_artifact_path(
                target_path,
                expected_arches=expected_archs,
                require_signed=require_cs,
                check_linkage=args.check_linkage,
                check_nested=args.check_nested,
                entitlements_path=ent_path,
                expected_platform=args.platform,
                require_authentic_ui=bool(args.require_authentic_ui),
                ui_stack=args.ui_stack,
                min_bytes=args.min_bytes,
                ui_tree_path=args.ui_tree.strip() or None,
            )
            print(f"[verify] OK ({summary['format']}): {summary['path']} {summary}")

        for macho_path in args.macho:
            res = verify_macho(
                macho_path,
                expected_archs=expected_archs,
                expected_platform=args.platform,
                allowed_filetypes=allowed_filetypes,
                require_code_signature=require_cs,
            )
            if args.check_linkage:
                verify_macho_linkage(macho_path)
            if ent_path:
                verify_entitlements_slot(macho_path, ent_path)
            kind = "universal" if res.is_universal else "thin"
            fts = ",".join(FILETYPE_NAMES.get(s.filetype, hex(s.filetype)) for s in res.slices)
            print(
                f"[verify] OK Mach-O ({kind}): {res.path} "
                f"archs={','.join(res.archs)} filetypes={fts} codesigned={all(s.has_code_signature for s in res.slices)}"
            )

        for app_path in args.app:
            results = verify_bundle(
                app_path,
                expected_arches=expected_archs,
                require_signed=require_cs,
                check_linkage=args.check_linkage,
                check_nested=args.check_nested,
                check_entitlements_path=ent_path,
                expected_platform=args.platform,
            )
            print(
                f"[verify] OK bundle: {app_path} "
                f"verified_macho_count={len(results)}"
            )

        for dmg_path in args.dmg:
            res = verify_dmg(dmg_path, max_size_bytes=args.max_dmg_bytes)
            print(
                f"[verify] OK DMG (UDIF koly v{res.version}): {res.path} "
                f"size={res.file_size} data={res.data_fork_length} xml={res.xml_length}"
            )

        for pkg_path in args.pkg:
            res = verify_pkg(pkg_path)
            print(
                f"[verify] OK Flat .pkg (XAR v{res['xar_version']}): {res['path']} "
                f"files={','.join(res['files'])}"
            )

        for xcf_path in args.xcframework:
            res = verify_xcframework(xcf_path, expected_arches=expected_archs)
            print(
                f"[verify] OK XCFramework: {res['path']} "
                f"slices={len(res['slices'])} arches={','.join(res['arches'])}"
            )
    except VerificationError as exc:
        print(f"[verify] FAILED: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

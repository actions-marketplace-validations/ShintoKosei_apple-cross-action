# SPDX-License-Identifier: Apache-2.0
"""64-bit Mach-O __LINKEDIT LC_SYMTAB.stroff 8-byte alignment repair (F24).

Apple's real dyld loader enforces 8-byte alignment for 64-bit Mach-O string
tables inside __LINKEDIT (`LC_SYMTAB.stroff % 8 == 0` when `strsize > 0`).
`llvm-strip` and certain linkers can leave `stroff` only 4-byte aligned, which
causes dyld to abort loading with `mis-aligned LINKEDIT string pool`.

This pure-Python module repairs both thin 64-bit Mach-O binaries and Universal
fat binaries (skipping static `.a` archives and non-Mach-O files), updating all
`__LINKEDIT` sub-table offsets, `LC_CODE_SIGNATURE` 16-byte alignment, and
`__LINKEDIT` segment file/VM sizes cleanly before code signing.
"""

from __future__ import annotations

import os
import struct
import tempfile
from pathlib import Path
from typing import Any

# Mach-O / Fat magic numbers
MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
AR_MAGIC = b"!<arch>\n"

# CPU types
CPU_TYPE_ARM64 = 0x0100000C
CPU_TYPE_ARM64_32 = 0x0200000C
CPU_TYPE_X86_64 = 0x01000007

# Linked Mach-O file types subject to dyld loading
MH_EXECUTE = 0x2
MH_DYLIB = 0x6
MH_BUNDLE = 0x8
_LINKED_FILETYPES = frozenset({MH_EXECUTE, MH_DYLIB, MH_BUNDLE})

# Load command constants
LC_REQ_DYLD = 0x80000000
LC_SYMTAB = 0x02
LC_DYSYMTAB = 0x0B
LC_TWOLEVEL_HINTS = 0x16
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
LC_SEGMENT_SPLIT_INFO = 0x1E
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x22 | LC_REQ_DYLD
LC_FUNCTION_STARTS = 0x26
LC_DATA_IN_CODE = 0x29
LC_DYLIB_CODE_SIGN_DRS = 0x2B
LC_LINKER_OPTIMIZATION_HINT = 0x2E
LC_NOTE = 0x31
LC_DYLD_EXPORTS_TRIE = 0x33 | LC_REQ_DYLD
LC_DYLD_CHAINED_FIXUPS = 0x34 | LC_REQ_DYLD
LC_ATOM_INFO = 0x36

_LINKEDIT_DATA_COMMANDS = frozenset(
    {
        LC_CODE_SIGNATURE,
        LC_SEGMENT_SPLIT_INFO,
        LC_FUNCTION_STARTS,
        LC_DATA_IN_CODE,
        LC_DYLIB_CODE_SIGN_DRS,
        LC_LINKER_OPTIMIZATION_HINT,
        LC_DYLD_EXPORTS_TRIE,
        0x33,
        LC_DYLD_CHAINED_FIXUPS,
        0x34,
        LC_ATOM_INFO,
    }
)

# (offset_field_rel, count_field_rel, element_byte_size, label)
_DYSYMTAB_SPECS: tuple[tuple[int, int, int, str], ...] = (
    (32, 36, 8, "dysymtab.toc"),
    (40, 44, 56, "dysymtab.modtab"),
    (48, 52, 4, "dysymtab.extrefsym"),
    (56, 60, 4, "dysymtab.indirectsym"),
    (64, 68, 8, "dysymtab.extrel"),
    (72, 76, 8, "dysymtab.locrel"),
)

# (offset_field_rel, size_field_rel, label)
_DYLD_INFO_SPECS: tuple[tuple[int, int, str], ...] = (
    (8, 12, "dyld_info.rebase"),
    (16, 20, "dyld_info.bind"),
    (24, 28, "dyld_info.weak_bind"),
    (32, 36, "dyld_info.lazy_bind"),
    (40, 44, "dyld_info.export"),
)


def _page_size_for_cputype(cputype: int) -> int:
    if cputype in (CPU_TYPE_ARM64, CPU_TYPE_ARM64_32):
        return 0x4000  # 16 KB on Apple Silicon / arm64
    return 0x1000  # 4 KB on x86_64


def _align_up(val: int, align: int) -> int:
    if align <= 1:
        return val
    return ((val + align - 1) // align) * align


def align_thin_macho64_linkedit_stroff(data: bytes) -> tuple[bytes, bool]:
    """Ensure a thin 64-bit Mach-O's LC_SYMTAB.stroff is 8-byte aligned.

    Returns `(updated_bytes, modified)`. Raises `ValueError` if the Mach-O
    header or `__LINKEDIT` tables are structurally inconsistent or overlapping.
    """
    nbytes = len(data)
    if nbytes < 32:
        return data, False

    raw_le = struct.unpack_from("<I", data, 0)[0]
    raw_be = struct.unpack_from(">I", data, 0)[0]
    if raw_le == MH_MAGIC_64:
        endian = "<"
    elif raw_be == MH_MAGIC_64:
        endian = ">"
    else:
        return data, False

    (
        _magic,
        cputype,
        _cpusubtype,
        filetype,
        ncmds,
        sizeofcmds,
        _flags,
        _reserved,
    ) = struct.unpack_from(f"{endian}IIIIIIII", data, 0)

    if filetype not in _LINKED_FILETYPES:
        return data, False

    cmds_start = 32
    cmds_end = cmds_start + sizeofcmds
    if cmds_end > nbytes:
        raise ValueError(
            f"Truncated Mach-O load commands (sizeofcmds={sizeofcmds}, size={nbytes})"
        )

    linkedit_pos: int | None = None
    linkedit_vmaddr = 0
    linkedit_vmsize = 0
    linkedit_fileoff = 0
    linkedit_filesize = 0
    other_segments: list[tuple[str, int, int]] = []

    symtab_pos: int | None = None
    symoff = 0
    nsyms = 0
    stroff = 0
    strsize = 0

    codesig_pos: int | None = None
    cs_off = 0
    cs_size = 0
    build_platform: int | None = None

    # Each entry: [field_pos, is_u64, offset_val, byte_size, kind]
    table_refs: list[list[Any]] = []

    pos = cmds_start
    for idx in range(ncmds):
        if pos + 8 > cmds_end:
            raise ValueError(f"Load command #{idx} header exceeds sizeofcmds")
        cmd, cmdsize = struct.unpack_from(f"{endian}II", data, pos)
        if cmdsize < 8 or pos + cmdsize > cmds_end:
            raise ValueError(f"Invalid load command #{idx} size={cmdsize} at {pos}")

        if cmd == LC_SEGMENT_64:
            if cmdsize < 72:
                raise ValueError(f"LC_SEGMENT_64 too small ({cmdsize} bytes)")
            seg_raw, vmaddr, vmsize, fileoff, filesize = struct.unpack_from(
                f"{endian}16sQQQQ", data, pos + 8
            )
            segname = seg_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
            if segname == "__LINKEDIT":
                linkedit_pos = pos
                linkedit_vmaddr = vmaddr
                linkedit_vmsize = vmsize
                linkedit_fileoff = fileoff
                linkedit_filesize = filesize
            elif filesize > 0:
                other_segments.append((segname, fileoff, filesize))

        elif cmd == LC_SYMTAB:
            if cmdsize < 24:
                raise ValueError(f"LC_SYMTAB too small ({cmdsize} bytes)")
            symtab_pos = pos
            symoff, nsyms, stroff, strsize = struct.unpack_from(
                f"{endian}IIII", data, pos + 8
            )
            table_refs.append([pos + 8, False, symoff, nsyms * 16, "symtab.sym"])
            table_refs.append([pos + 16, False, stroff, strsize, "symtab.str"])

        elif cmd == LC_DYSYMTAB:
            if cmdsize < 80:
                raise ValueError(f"LC_DYSYMTAB too small ({cmdsize} bytes)")
            for off_rel, cnt_rel, elem_sz, label in _DYSYMTAB_SPECS:
                t_off = struct.unpack_from(f"{endian}I", data, pos + off_rel)[0]
                t_cnt = struct.unpack_from(f"{endian}I", data, pos + cnt_rel)[0]
                table_refs.append([pos + off_rel, False, t_off, t_cnt * elem_sz, label])

        elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
            if cmdsize < 48:
                raise ValueError(f"LC_DYLD_INFO too small ({cmdsize} bytes)")
            for off_rel, sz_rel, label in _DYLD_INFO_SPECS:
                t_off, t_sz = struct.unpack_from(f"{endian}II", data, pos + off_rel)
                table_refs.append([pos + off_rel, False, t_off, t_sz, label])

        elif cmd in _LINKEDIT_DATA_COMMANDS:
            if cmdsize < 16:
                raise ValueError(f"linkedit_data_command 0x{cmd:x} too small ({cmdsize} bytes)")
            d_off, d_sz = struct.unpack_from(f"{endian}II", data, pos + 8)
            kind = "code_signature" if cmd == LC_CODE_SIGNATURE else f"linkedit_data_0x{cmd:x}"
            if cmd == LC_CODE_SIGNATURE:
                codesig_pos = pos
                cs_off = d_off
                cs_size = d_sz
            table_refs.append([pos + 8, False, d_off, d_sz, kind])

        elif cmd == LC_TWOLEVEL_HINTS:
            if cmdsize < 16:
                raise ValueError(f"LC_TWOLEVEL_HINTS too small ({cmdsize} bytes)")
            h_off, h_cnt = struct.unpack_from(f"{endian}II", data, pos + 8)
            table_refs.append([pos + 8, False, h_off, h_cnt * 4, "twolevel_hints"])

        elif cmd == LC_NOTE:
            if cmdsize < 40:
                raise ValueError(f"LC_NOTE too small ({cmdsize} bytes)")
            n_off, n_sz = struct.unpack_from(f"{endian}QQ", data, pos + 24)
            table_refs.append([pos + 24, True, n_off, n_sz, "note"])

        elif cmd == 0x32 and cmdsize >= 24:
            build_platform = struct.unpack_from(f"{endian}I", data, pos + 8)[0]

        elif build_platform is None and cmd in (0x24, 0x25, 0x2F, 0x30) and cmdsize >= 16:
            build_platform = {0x24: 1, 0x25: 2, 0x2F: 3, 0x30: 4}[cmd]

        pos += cmdsize

    required_stroff_align = 4 if build_platform == 1 else 8
    if symtab_pos is None or strsize == 0 or stroff == 0 or (stroff % required_stroff_align) == 0:
        return data, False

    if linkedit_pos is None:
        raise ValueError("Cannot align LC_SYMTAB.stroff: missing LC_SEGMENT_64(__LINKEDIT)")

    linkedit_end = linkedit_fileoff + linkedit_filesize
    if linkedit_end > nbytes:
        raise ValueError(
            f"__LINKEDIT out of bounds: {linkedit_fileoff}+{linkedit_filesize} > {nbytes}"
        )
    if stroff < linkedit_fileoff or stroff + strsize > linkedit_end:
        raise ValueError(
            f"LC_SYMTAB string pool [{stroff}..{stroff + strsize}) outside __LINKEDIT "
            f"[{linkedit_fileoff}..{linkedit_end})"
        )

    for segname, seg_off, seg_sz in other_segments:
        seg_end = seg_off + seg_sz
        if seg_off >= stroff or seg_end > stroff:
            raise ValueError(
                f"Non-__LINKEDIT segment {segname!r} [{seg_off}..{seg_end}) overlaps or follows "
                f"LC_SYMTAB.stroff=0x{stroff:08x}"
            )

    for _fpos, _is64, t_off, t_sz, kind in table_refs:
        if t_sz == 0:
            continue
        if t_off + t_sz > nbytes:
            raise ValueError(
                f"Mach-O table {kind} [{t_off}..{t_off + t_sz}) exceeds file size {nbytes}"
            )
        if kind == "symtab.str":
            continue
        if t_off < stroff and t_off + t_sz > stroff:
            raise ValueError(
                f"Mach-O table {kind} [{t_off}..{t_off + t_sz}) crosses LC_SYMTAB.stroff=0x{stroff:08x}"
            )

    pad = (8 - (stroff % 8)) % 8

    # Zero-growth fast path: if LC_CODE_SIGNATURE follows strtab with >= pad trailing zero bytes
    # and no other non-empty table occupies [stroff, cs_off), slide strtab in-place without growing file.
    if codesig_pos is not None and cs_size > 0 and cs_off >= stroff + strsize:
        gap = cs_off - (stroff + strsize)
        if gap >= pad and all(b == 0 for b in data[stroff + strsize : cs_off]):
            intervening = any(
                t_sz > 0 and kind != "symtab.str" and stroff <= t_off < cs_off
                for _fp, _i64, t_off, t_sz, kind in table_refs
            )
            if not intervening:
                buf = bytearray(data)
                buf[stroff + pad : stroff + pad + strsize] = data[stroff : stroff + strsize]
                buf[stroff : stroff + pad] = b"\x00" * pad
                struct.pack_into(f"{endian}I", buf, symtab_pos + 16, stroff + pad)
                return bytes(buf), True

    # General insertion path: insert `pad` NUL bytes at `stroff` and shift all offsets >= stroff.
    buf = bytearray(data[:stroff])
    buf.extend(b"\x00" * pad)
    buf.extend(data[stroff:])
    total_added = pad

    for entry in table_refs:
        fpos, is64, t_off, _t_sz, kind = entry
        if kind == "symtab.str" or (t_off > 0 and t_off >= stroff):
            new_off = t_off + pad
            entry[2] = new_off
            struct.pack_into(f"{endian}{'Q' if is64 else 'I'}", buf, fpos, new_off)

    # Re-align LC_CODE_SIGNATURE to 16 bytes if present and misaligned after shifting.
    if codesig_pos is not None and cs_size > 0 and cs_off >= stroff:
        cur_cs_off = struct.unpack_from(f"{endian}I", buf, codesig_pos + 8)[0]
        if (cur_cs_off % 16) != 0:
            cs_pad = (16 - (cur_cs_off % 16)) % 16
            buf = buf[:cur_cs_off] + bytearray(cs_pad) + buf[cur_cs_off:]
            total_added += cs_pad
            for entry in table_refs:
                fpos, is64, t_off, _t_sz, _kind = entry
                if t_off > 0 and t_off >= cur_cs_off:
                    new_off = t_off + cs_pad
                    entry[2] = new_off
                    struct.pack_into(f"{endian}{'Q' if is64 else 'I'}", buf, fpos, new_off)

    # Update __LINKEDIT filesize and page-aligned vmsize.
    new_filesize = linkedit_filesize + total_added
    page_sz = _page_size_for_cputype(cputype)
    min_vmsize = _align_up(new_filesize, page_sz)
    new_vmsize = _align_up(max(linkedit_vmsize, min_vmsize), page_sz)
    struct.pack_into(f"{endian}Q", buf, linkedit_pos + 32, new_vmsize)
    struct.pack_into(f"{endian}Q", buf, linkedit_pos + 48, new_filesize)

    _ = linkedit_vmaddr
    return bytes(buf), True


def align_macho64_linkedit_stroff_bytes(data: bytes) -> tuple[bytes, bool]:
    """Align thin 64-bit or Universal/Fat Mach-O bytes; skips fat static `.a` archives & non-Mach-O."""
    if len(data) < 8 or data.startswith(AR_MAGIC):
        return data, False

    be_magic = struct.unpack_from(">I", data, 0)[0]
    le_magic = struct.unpack_from("<I", data, 0)[0]

    if be_magic in (FAT_MAGIC, FAT_MAGIC_64) or le_magic in (FAT_MAGIC, FAT_MAGIC_64):
        if be_magic in (FAT_MAGIC, FAT_MAGIC_64):
            fat_endian = ">"
            is_fat64 = be_magic == FAT_MAGIC_64
        else:
            fat_endian = "<"
            is_fat64 = le_magic == FAT_MAGIC_64

        fat_magic_val, nfat = struct.unpack_from(f"{fat_endian}II", data, 0)
        # Reject Java .class files (which share 0xCAFEBABE magic) and corrupt headers.
        if nfat == 0 or nfat > 64:
            return data, False

        entry_sz = 32 if is_fat64 else 20
        header_end = 8 + nfat * entry_sz
        if header_end > len(data):
            return data, False

        slices_meta: list[tuple[int, int, int, int, int, int]] = []
        for idx in range(nfat):
            eoff = 8 + idx * entry_sz
            if is_fat64:
                cpu, sub, sl_off, sl_sz, align_bits, resv = struct.unpack_from(
                    f"{fat_endian}IIQQII", data, eoff
                )
            else:
                cpu, sub, sl_off, sl_sz, align_bits = struct.unpack_from(
                    f"{fat_endian}IIIII", data, eoff
                )
                resv = 0
            if sl_off < header_end or sl_off + sl_sz > len(data):
                return data, False
            # Skip fat static archives (`.a`) and bitcode slices.
            if data[sl_off : sl_off + 8] == AR_MAGIC:
                return data, False
            slices_meta.append((cpu, sub, sl_off, sl_sz, align_bits, resv))

        any_changed = False
        updated_slices: list[tuple[int, int, int, int, bytes]] = []
        for cpu, sub, sl_off, sl_sz, align_bits, resv in slices_meta:
            raw_slice = data[sl_off : sl_off + sl_sz]
            new_slice, changed = align_thin_macho64_linkedit_stroff(raw_slice)
            if changed:
                any_changed = True
            updated_slices.append((cpu, sub, align_bits, resv, new_slice))

        if not any_changed:
            return data, False

        # Repack slices respecting each slice's 1 << align_bits boundary.
        out = bytearray(struct.pack(f"{fat_endian}II", fat_magic_val, nfat))
        out.extend(b"\x00" * (nfat * entry_sz))
        cursor = header_end
        new_entries: list[tuple[int, int, int, int, int, int]] = []
        for cpu, sub, align_bits, resv, sl_bytes in updated_slices:
            safe_bits = align_bits if 0 <= align_bits <= 20 else 14
            step = 1 << safe_bits
            aligned_off = _align_up(cursor, step)
            if aligned_off > len(out):
                out.extend(b"\x00" * (aligned_off - len(out)))
            out.extend(sl_bytes)
            new_entries.append((cpu, sub, aligned_off, len(sl_bytes), align_bits, resv))
            cursor = aligned_off + len(sl_bytes)

        for idx, (cpu, sub, sl_off, sl_sz, align_bits, resv) in enumerate(new_entries):
            eoff = 8 + idx * entry_sz
            if is_fat64:
                struct.pack_into(
                    f"{fat_endian}IIQQII", out, eoff, cpu, sub, sl_off, sl_sz, align_bits, resv
                )
            else:
                if sl_off > 0xFFFFFFFF or sl_sz > 0xFFFFFFFF:
                    raise ValueError(f"Fat32 slice overflow after alignment (offset={sl_off}, size={sl_sz})")
                struct.pack_into(
                    f"{fat_endian}IIIII", out, eoff, cpu, sub, sl_off, sl_sz, align_bits
                )

        return bytes(out), True

    if le_magic == MH_MAGIC_64 or be_magic == MH_MAGIC_64:
        return align_thin_macho64_linkedit_stroff(data)

    return data, False


def align_macho64_linkedit_stroff_file(path: str | Path) -> bool:
    """Repair a 64-bit thin or Universal Mach-O file in place if LC_SYMTAB.stroff % 8 != 0."""
    p = Path(path)
    if p.is_symlink() or not p.is_file():
        return False
    if p.suffix.lower() in (".o", ".a", ".bc", ".class"):
        return False
    try:
        from src.rust_core import run_rust_macho_align

        _r_res = run_rust_macho_align([p])
        if isinstance(_r_res, dict) and _r_res.get("ok") is True:
            return int(_r_res.get("aligned_count", 0)) > 0
    except Exception:
        pass
    raw = p.read_bytes()
    updated, changed = align_macho64_linkedit_stroff_bytes(raw)
    if not changed:
        return False

    mode = p.stat().st_mode
    fd, tmp_name = tempfile.mkstemp(prefix=f".{p.name}.align.", dir=str(p.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(updated)
        if os.name != "nt":
            try:
                os.chmod(tmp_path, mode)
            except OSError:
                pass
        os.replace(tmp_path, p)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return True


def align_bundle_machos(target_root: str | Path) -> list[Path]:
    """Walk a Mach-O file or bundle directory and 8-byte-align every Mach-O's LC_SYMTAB.stroff."""
    from src.verify_artifacts import is_macho_file

    root = Path(target_root)
    aligned: list[Path] = []
    if root.is_symlink():
        return aligned
    if root.is_file():
        if is_macho_file(root) and align_macho64_linkedit_stroff_file(root):
            aligned.append(root)
        return aligned
    if not root.is_dir():
        return aligned

    try:
        from src.rust_core import run_rust_macho_align

        _b_res = run_rust_macho_align([root])
        if isinstance(_b_res, dict) and _b_res.get("ok") is True:
            return [Path(x) for x in (_b_res.get("aligned_paths") or [])]
    except Exception:
        pass

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if not d.lower().endswith(".dsym")]
        cur = Path(dirpath)
        for fname in sorted(filenames):
            fp = cur / fname
            if fp.is_symlink():
                continue
            if is_macho_file(fp) and align_macho64_linkedit_stroff_file(fp):
                aligned.append(fp)
    return aligned

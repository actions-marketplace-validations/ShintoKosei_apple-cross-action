# SPDX-License-Identifier: Apache-2.0
"""Regression tests for Issue #2 (dacsang97/gorca pre-built macOS .app packaging & verification).

Verifies all 3 fixes reported on `v2.1.0` (`24a6ee598d5a43208f02617834f648f48e046ad2`):
  1. Pre-built `PLATFORM_MACOS (1)` binaries with 4-byte-aligned `LC_SYMTAB.stroff` (`stroff % 8 == 4`,
     as emitted by Go `CGO_ENABLED=0` `cmd/link`) keep `stroff` and `SignatureInvariantDigestHex`
     100% unchanged during `package-macos` and pass both Rust `macho-verify` and Python `--verify`
     (while `PLATFORM_IOS (2)` 4-byte `stroff` continues to be repaired/rejected as 8-byte required).
  2. Pre-signed Hardened Runtime (`-o runtime` / `CS_RUNTIME = 0x10000`) and per-binary embedded
     entitlements (`Contents/Resources/gorcad/{gorcad,gorca}` `helper.plist` + `GOrca.app`
     `app-adhoc.plist`) are preserved across re-signing (with both XML `0xFADE7171` and DER
     `0xFADE7172` slots intact), without adding spurious `CS_RUNTIME` or entitlements to `.dylib`s.
  3. macOS `Contents/` bundles emit Apple `BundleDiskRep` `"Resources/"` rules in
     `Contents/_CodeSignature/CodeResources` (`^Resources/.*\\.lproj/locversion.plist$`, passing
     `SecStaticCode::hasWeakResourceRules` with zero `errSecCSWeakResourceRules` `-67013`), and
     seal nested POSIX `.framework` / helper code objects via `<cdhash>` + `<requirement>`.
"""

from __future__ import annotations

import base64
import hashlib
import os
import plistlib
import struct
import sys
from pathlib import Path
from typing import Any

import pytest

_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from src import macho_align, package_macos, rust_core, verify_artifacts

# Apple StaticCode.cpp::allowedResourceOmissions() for non-shallow Contents/ bundles ("Resources/")
APPLE_MACOS_ALLOWED_OMIT_RULES = frozenset(
    {
        r"^(.*/)?\.DS_Store$",
        r"^Info\.plist$",
        r"^PkgInfo$",
        r"^Resources/.*\.lproj/locversion.plist$",
    }
)


def _align_up(val: int, align: int) -> int:
    return ((val + align - 1) // align) * align if align > 1 else val


def _build_go_style_macos_macho64(
    *,
    filetype: int = 0x2,  # MH_EXECUTE
    platform: int = 1,  # PLATFORM_MACOS = 1
    stroff_mod8: int = 4,  # 4-byte aligned, NOT 8-byte aligned (mirrors GOrca 85663852 / gorcad 59300140)
    payload_tag: bytes = b"gorca-daemon-payload",
) -> bytes:
    """Build a 64-bit arm64 Mach-O matching Go `CGO_ENABLED=0` macOS layout (`stroff % 8 == 4`)."""
    page_sz = 0x4000
    text_sec_off = 0x1000
    text_code = b"\xc0\x03\x5f\xd6" * 8 + payload_tag
    linkedit_off = 0x4000

    cur = linkedit_off
    blobs: list[tuple[int, bytes]] = []

    def alloc(raw: bytes, align: int = 1) -> tuple[int, int]:
        nonlocal cur
        cur = _align_up(cur, align)
        off = cur
        blobs.append((off, raw))
        cur += len(raw)
        return off, len(raw)

    func_off, func_sz = alloc(b"\x08\x00\x00\x00", 8)
    sym_off, _sym_sz = alloc(b"\x00" * 16, 8)  # 1 nlist_64
    while (cur % 8) != (stroff_mod8 % 8):
        cur += 1
    str_blob = b"\x00_main\x00_gorca_entry\x00"
    str_off, str_sz = alloc(str_blob, 1)

    le_filesz = cur - linkedit_off
    le_vmsz = _align_up(le_filesz, page_sz)

    sec_text = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__text".ljust(16, b"\x00"),
        b"__TEXT".ljust(16, b"\x00"),
        0x100000000 + text_sec_off,
        len(text_code),
        text_sec_off,
        2,
        0,
        0,
        0x80000400,
        0,
        0,
        0,
    )
    cmd_text = (
        struct.pack(
            "<II16sQQQQIIII",
            0x19,
            72 + 80,
            b"__TEXT".ljust(16, b"\x00"),
            0x100000000,
            linkedit_off,
            0,
            linkedit_off,
            5,
            5,
            1,
            0,
        )
        + sec_text
    )
    cmd_le = struct.pack(
        "<II16sQQQQIIII",
        0x19,
        72,
        b"__LINKEDIT".ljust(16, b"\x00"),
        0x100000000 + linkedit_off,
        le_vmsz,
        linkedit_off,
        le_filesz,
        1,
        1,
        0,
        0,
    )
    # LC_BUILD_VERSION: platform (1=macOS, 2=iOS), minos=13.0 (0x000D0000), sdk=26.2 (0x001A0200)
    cmd_bv = struct.pack("<IIIIII", 0x32, 24, platform, 0x000D0000, 0x001A0200, 0)
    cmd_sym = struct.pack("<IIIIII", 0x02, 24, sym_off, 1, str_off, str_sz)
    cmd_dysym = struct.pack("<20I", 0x0B, 80, *([0] * 18))
    cmd_fs = struct.pack("<IIII", 0x26, 16, func_off, func_sz)
    dylib_name = b"/usr/lib/libSystem.B.dylib\x00"
    dylib_csz = _align_up(24 + len(dylib_name), 8)
    cmd_dylib = (
        struct.pack("<IIIIII", 0x0C, dylib_csz, 24, 2, 0x054B0000, 0x00010000)
        + dylib_name
        + b"\x00" * (dylib_csz - 24 - len(dylib_name))
    )

    cmds = [cmd_text, cmd_le, cmd_bv, cmd_sym, cmd_dysym, cmd_fs, cmd_dylib]
    all_cmds = b"".join(cmds)
    hdr = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, filetype, len(cmds), len(all_cmds), 0x00200085, 0)

    buf = bytearray(cur)
    buf[0:32] = hdr
    buf[32 : 32 + len(all_cmds)] = all_cmds
    buf[text_sec_off : text_sec_off + len(text_code)] = text_code
    for off, raw in blobs:
        buf[off : off + len(raw)] = raw
    return bytes(buf)


def signature_invariant_digest_hex(binary_path: Path) -> str:
    """Exact Python port of `dacsang97/gorca` `internal/orcad/binary_hash.go::SignatureInvariantDigestHex`."""
    data = binary_path.read_bytes()
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from("<8I", data, 0)
    assert magic == 0xFEEDFACF, f"Expected thin 64-bit Mach-O, got 0x{magic:08x}"

    pos = 32
    cmds_end = 32 + sizeofcmds
    kept_cmds: list[bytes] = []
    first_content_off: int | None = None
    code_sig_off: int | None = None

    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        raw_cmd = bytearray(data[pos : pos + cmdsize])
        if cmd == 0x1D:  # LC_CODE_SIGNATURE
            cs_dataoff, _cs_datasize = struct.unpack_from("<II", data, pos + 8)
            code_sig_off = cs_dataoff
            pos += cmdsize
            continue
        if cmd == 0x19 and cmdsize >= 72:  # LC_SEGMENT_64
            segname = bytes(raw_cmd[8:24]).split(b"\x00", 1)[0]
            if segname == b"__LINKEDIT":
                # Zero out vmsize (+32) and filesize (+48) in normalized header copy
                struct.pack_into("<Q", raw_cmd, 32, 0)
                struct.pack_into("<Q", raw_cmd, 48, 0)
            else:
                seg_fileoff, seg_filesz = struct.unpack_from("<QQ", raw_cmd, 40)
                if seg_fileoff > 0 and seg_filesz > 0:
                    first_content_off = seg_fileoff if first_content_off is None else min(first_content_off, seg_fileoff)
            nsects = struct.unpack_from("<I", raw_cmd, 64)[0]
            for s in range(nsects):
                soff = 72 + s * 80
                sec_sz = struct.unpack_from("<Q", raw_cmd, soff + 40)[0]
                sec_off = struct.unpack_from("<I", raw_cmd, soff + 48)[0]
                if sec_sz > 0 and sec_off > 0:
                    first_content_off = sec_off if first_content_off is None else min(first_content_off, sec_off)
        kept_cmds.append(bytes(raw_cmd))
        pos += cmdsize
    assert pos == cmds_end

    joined_cmds = b"".join(kept_cmds)
    norm_hdr = struct.pack(
        "<8I",
        magic,
        cputype,
        cpusubtype,
        filetype,
        len(kept_cmds),
        len(joined_cmds),
        flags,
        reserved,
    )
    if first_content_off is None:
        first_content_off = len(data)
    payload_end = code_sig_off if code_sig_off is not None else len(data)
    aligned_end = _align_up(payload_end, 16)

    h = hashlib.sha256()
    h.update(norm_hdr)
    h.update(joined_cmds)
    assert 32 + len(joined_cmds) <= first_content_off
    h.update(b"\x00" * (first_content_off - (32 + len(joined_cmds))))
    h.update(data[first_content_off:payload_end])
    if aligned_end > payload_end:
        h.update(b"\x00" * (aligned_end - payload_end))
    return h.hexdigest()


def _inspect_macho_symtab_and_sig(binary_path: Path) -> dict[str, Any]:
    data = binary_path.read_bytes()
    ncmds = struct.unpack_from("<I", data, 16)[0]
    pos = 32
    stroff = 0
    cs_off = 0
    cs_size = 0
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, pos)
        if cmd == 0x02:
            _symoff, _nsyms, stroff, _strsize = struct.unpack_from("<IIII", data, pos + 8)
        elif cmd == 0x1D:
            cs_off, cs_size = struct.unpack_from("<II", data, pos + 8)
        pos += cmdsize

    assert cs_off > 0 and cs_size >= 12, f"{binary_path} missing LC_CODE_SIGNATURE"
    sb = data[cs_off : cs_off + cs_size]
    sb_magic, _sb_len, sb_count = struct.unpack_from(">III", sb, 0)
    assert sb_magic == 0xFADE0CC0

    cd_flags = 0
    cd_ident = ""
    cd_blob = b""
    ent_dict: dict[str, Any] | None = None
    has_der_ent = False
    for idx in range(sb_count):
        slot, boff = struct.unpack_from(">II", sb, 12 + idx * 8)
        bmagic, blen = struct.unpack_from(">II", sb, boff)
        blob = sb[boff : boff + blen]
        if slot == 0 and bmagic == 0xFADE0C02:
            cd_blob = blob
            cd_flags = struct.unpack_from(">I", blob, 12)[0]
            ident_off = struct.unpack_from(">I", blob, 20)[0]
            cd_ident = blob[ident_off:].split(b"\x00", 1)[0].decode("utf-8")
        elif slot == 5 and bmagic == 0xFADE7171:
            ent_dict = plistlib.loads(blob[8:].rstrip(b"\x00"))
        elif slot == 7 and bmagic == 0xFADE7172:
            has_der_ent = blen > 8

    return {
        "stroff": stroff,
        "cd_flags": cd_flags,
        "has_runtime": bool(cd_flags & 0x00010000),
        "has_adhoc": bool(cd_flags & 0x00000002),
        "identifier": cd_ident,
        "entitlements": ent_dict,
        "has_der_entitlements": has_der_ent,
        "cdhash20": hashlib.sha256(cd_blob).digest()[:20],
    }


def _presign_like_macos_codesign(
    target: Path,
    *,
    identifier: str = "",
    entitlements_file: Path | None = None,
    hardened_runtime: bool = False,
) -> None:
    res = rust_core.run_rust_codesign_adhoc(
        target,
        identifier=identifier,
        entitlements_xml_file=entitlements_file or "",
        hardened_runtime=hardened_runtime,
        deep=False,
    )
    assert res is not None and res.get("ok") is True, f"Failed pre-signing {target}: {res}"


def test_issue2_gorca_prebuilt_macos_preserves_stroff_digest_runtime_entitlements_and_resources_rules(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    core_bin = rust_core.get_rust_core_binary()
    if core_bin is None or not core_bin.is_file():
        pytest.skip("Rust core disabled or unavailable (e.g. APPLE_CROSS_DISABLE_RUST_CORE=1)")

    # 1. Author app-adhoc.plist and helper.plist matching dacsang97/gorca/scripts/package-macos.sh
    app_ent = tmp_path / "app-adhoc.plist"
    app_ent.write_bytes(
        plistlib.dumps(
            {
                "com.apple.security.network.client": True,
                "com.apple.security.device.audio-input": True,
            },
            fmt=plistlib.FMT_XML,
            sort_keys=True,
        )
    )
    helper_ent = tmp_path / "helper.plist"
    helper_ent.write_bytes(
        plistlib.dumps(
            {
                "com.apple.security.cs.allow-jit": True,
                "com.apple.security.cs.disable-library-validation": True,
            },
            fmt=plistlib.FMT_XML,
            sort_keys=True,
        )
    )

    # 2. Stage pre-built GOrca.app with 4-byte-aligned (mod 8 == 4) Go binaries
    src_app = tmp_path / "staging" / "GOrca.app"
    macos_dir = src_app / "Contents" / "MacOS"
    gorcad_dir = src_app / "Contents" / "Resources" / "gorcad"
    en_lproj = src_app / "Contents" / "Resources" / "en.lproj"
    base_lproj = src_app / "Contents" / "Resources" / "Base.lproj"
    for d in (macos_dir, gorcad_dir, en_lproj, base_lproj):
        d.mkdir(parents=True, exist_ok=True)

    (src_app / "Contents" / "PkgInfo").write_bytes(b"APPL????")
    (src_app / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "CFBundleExecutable": "GOrca",
                "CFBundleIdentifier": "com.dacsang97.gorca",
                "CFBundleName": "GOrca",
                "CFBundlePackageType": "APPL",
                "CFBundleShortVersionString": "0.1.0",
                "CFBundleVersion": "1",
                "LSMinimumSystemVersion": "13.0",
            },
            fmt=plistlib.FMT_XML,
            sort_keys=True,
        )
    )
    (src_app / "Contents" / "Resources" / "AppIcon.icns").write_bytes(b"icns" + struct.pack(">I", 8))
    (en_lproj / "Localizable.strings").write_text('"ok" = "OK";\n', encoding="utf-8")
    (en_lproj / "locversion.plist").write_text("<plist><dict/></plist>\n", encoding="utf-8")
    (base_lproj / "Main.storyboardc").write_bytes(b"STORYBOARD_BASE")

    main_bin = macos_dir / "GOrca"
    gorcad_bin = gorcad_dir / "gorcad"
    gorca_cli = gorcad_dir / "gorca"
    helper_dylib = gorcad_dir / "libonnx_helper.dylib"

    main_bin.write_bytes(_build_go_style_macos_macho64(filetype=0x2, platform=1, stroff_mod8=4, payload_tag=b"GOrca-GUI"))
    gorcad_bin.write_bytes(_build_go_style_macos_macho64(filetype=0x2, platform=1, stroff_mod8=4, payload_tag=b"gorcad-daemon"))
    gorca_cli.write_bytes(_build_go_style_macos_macho64(filetype=0x2, platform=1, stroff_mod8=4, payload_tag=b"gorca-cli"))
    helper_dylib.write_bytes(_build_go_style_macos_macho64(filetype=0x6, platform=1, stroff_mod8=4, payload_tag=b"helper-dylib"))

    for p in (main_bin, gorcad_bin, gorca_cli, helper_dylib):
        os.chmod(p, 0o755)

    # Pre-sign exactly as scripts/package-macos.sh does before apple-cross-action runs:
    _presign_like_macos_codesign(helper_dylib)
    _presign_like_macos_codesign(gorcad_bin, entitlements_file=helper_ent, hardened_runtime=True)
    _presign_like_macos_codesign(gorca_cli, entitlements_file=helper_ent, hardened_runtime=True)
    _presign_like_macos_codesign(src_app, entitlements_file=app_ent, hardened_runtime=True)

    pre_state: dict[str, tuple[int, str]] = {}
    for rel in (
        "Contents/MacOS/GOrca",
        "Contents/Resources/gorcad/gorcad",
        "Contents/Resources/gorcad/gorca",
        "Contents/Resources/gorcad/libonnx_helper.dylib",
    ):
        bp = src_app / rel
        meta = _inspect_macho_symtab_and_sig(bp)
        assert meta["stroff"] % 8 == 4, f"Expected pre-built Go binary {rel} to have 4-byte-only stroff"
        pre_state[rel] = (meta["stroff"], signature_invariant_digest_hex(bp))

    # 3. Package via package_macos (matching .github/workflows/macos-toolkit-benchmark.yml: prebuilt app + adhoc + dmg)
    out_dir = tmp_path / "out"
    outputs = package_macos.package_macos(
        app_name="GOrca",
        bundle_id="com.dacsang97.gorca",
        version="0.1.0",
        app_bundle=str(src_app),
        strip_symbols=False,
        build_dmg=True,
        output_dir=str(out_dir),
        signing_cfg=package_macos.SigningConfig(identity="adhoc"),
    )
    packaged_app = Path(outputs["app-path"])
    assert packaged_app.is_dir()
    assert Path(outputs["dmg-arm64-path"]).is_file()

    # 4. Assert Problem 1 fixed: LC_SYMTAB.stroff and SignatureInvariantDigestHex are 100% UNCHANGED!
    for rel, (orig_stroff, orig_digest) in pre_state.items():
        pkg_bin = packaged_app / rel
        after_meta = _inspect_macho_symtab_and_sig(pkg_bin)
        assert after_meta["stroff"] == orig_stroff, (
            f"{rel}: LC_SYMTAB.stroff shifted from {orig_stroff} to {after_meta['stroff']}"
        )
        after_digest = signature_invariant_digest_hex(pkg_bin)
        assert after_digest == orig_digest, (
            f"{rel}: orcad.SignatureInvariantDigestHex mutated ({orig_digest} -> {after_digest})"
        )

    # 5. Assert Problem 2 fixed: CS_RUNTIME (-o runtime) & per-binary entitlements preserved!
    main_sig = _inspect_macho_symtab_and_sig(packaged_app / "Contents/MacOS/GOrca")
    assert main_sig["has_adhoc"] and main_sig["has_runtime"]
    assert main_sig["has_der_entitlements"]
    assert main_sig["entitlements"] == {
        "com.apple.security.network.client": True,
        "com.apple.security.device.audio-input": True,
    }

    for helper_rel in ("Contents/Resources/gorcad/gorcad", "Contents/Resources/gorcad/gorca"):
        hsig = _inspect_macho_symtab_and_sig(packaged_app / helper_rel)
        assert hsig["has_adhoc"] and hsig["has_runtime"], f"{helper_rel} lost CS_RUNTIME (-o runtime)"
        assert hsig["has_der_entitlements"], f"{helper_rel} missing DER entitlements slot (-7)"
        assert hsig["entitlements"] == {
            "com.apple.security.cs.allow-jit": True,
            "com.apple.security.cs.disable-library-validation": True,
        }, f"{helper_rel} lost helper.plist entitlements"

    dylib_sig = _inspect_macho_symtab_and_sig(packaged_app / "Contents/Resources/gorcad/libonnx_helper.dylib")
    assert dylib_sig["has_adhoc"]
    assert not dylib_sig["has_runtime"]
    assert dylib_sig["entitlements"] is None

    # 6. Assert Problem 3 fixed: CodeResources rules2 satisfies Apple SecStaticCode::hasWeakResourceRules
    cr_path = packaged_app / "Contents" / "_CodeSignature" / "CodeResources"
    cr = plistlib.loads(cr_path.read_bytes())
    rules1 = cr["rules"]
    rules2 = cr["rules2"]
    assert rules2.get("^.*") is True
    omit_keys_v2 = {k for k, v in rules2.items() if isinstance(v, dict) and v.get("omit") is True}
    assert omit_keys_v2 <= APPLE_MACOS_ALLOWED_OMIT_RULES, (
        f"Custom omit rules would trigger errSecCSWeakResourceRules (-67013): {omit_keys_v2 - APPLE_MACOS_ALLOWED_OMIT_RULES}"
    )
    assert r"^Resources/.*\.lproj/locversion.plist$" in omit_keys_v2
    assert r"^.*\.lproj/locversion.plist$" not in rules2
    assert r"^Resources/" in rules1 and r"^.*" not in rules1

    # Verify V1 <files> only seals Resources/* (and optional flag on en.lproj vs Base.lproj)
    files1 = cr["files"]
    assert all(k == "version.plist" or k.startswith("Resources/") for k in files1)
    assert isinstance(files1["Resources/en.lproj/Localizable.strings"], dict)
    assert files1["Resources/en.lproj/Localizable.strings"]["optional"] is True
    assert isinstance(files1["Resources/Base.lproj/Main.storyboardc"], bytes)

    # Verify V2 <files2> hashes final signed bytes of Resources/gorcad/gorcad and omits locversion.plist
    files2 = cr["files2"]
    assert "Resources/en.lproj/locversion.plist" not in files2
    gorcad_sha256 = hashlib.sha256((packaged_app / "Contents/Resources/gorcad/gorcad").read_bytes()).digest()
    assert files2["Resources/gorcad/gorcad"]["hash2"] == gorcad_sha256

    # 7. Verify BOTH Rust macho-verify AND pure-Python verify_artifacts (--verify) pass on 4B macOS stroff,
    #    while still rejecting 4B iOS stroff!
    r_ver = rust_core.run_rust_macho_verify(
        paths=[packaged_app],
        platform="macos",
        require_codesign=True,
        strict_codesign=True,
        check_linkage=True,
        check_nested=True,
    )
    assert r_ver is not None and r_ver.get("ok") is True, f"Rust macho-verify failed: {r_ver}"

    monkeypatch.setenv("APPLE_CROSS_DISABLE_RUST_CORE", "1")
    verify_artifacts.verify_bundle(
        packaged_app,
        expected_platform=verify_artifacts.PLATFORM_MACOS,
        require_signed=True,
        check_linkage=True,
        check_nested=True,
        strict_code_signature=True,
    )
    assert macho_align.align_macho64_linkedit_stroff_file(packaged_app / "Contents/MacOS/GOrca") is False

    ios_4b = tmp_path / "IosMisaligned4B"
    ios_4b.write_bytes(_build_go_style_macos_macho64(filetype=0x2, platform=2, stroff_mod8=4))
    with pytest.raises(verify_artifacts.VerificationError, match="mis-aligned LINKEDIT string pool"):
        verify_artifacts.verify_macho(ios_4b, expected_platform=2, require_code_signature=False)


def test_macos_code_resources_seals_nested_framework_and_helper_via_cdhash(tmp_path: Path) -> None:
    core_bin = rust_core.get_rust_core_binary()
    if core_bin is None or not core_bin.is_file():
        pytest.skip("Rust core disabled or unavailable (e.g. APPLE_CROSS_DISABLE_RUST_CORE=1)")
    app = tmp_path / "NestedSeal.app"
    (app / "Contents" / "MacOS").mkdir(parents=True)
    (app / "Contents" / "Helpers").mkdir(parents=True)
    fw = app / "Contents" / "Frameworks" / "CoreEngine.framework" / "Versions" / "A"
    (fw / "Resources").mkdir(parents=True)

    (app / "Contents" / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "CFBundleExecutable": "NestedSeal",
                "CFBundleIdentifier": "com.example.nestedseal",
                "CFBundlePackageType": "APPL",
            },
            fmt=plistlib.FMT_XML,
        )
    )
    (app / "Contents" / "MacOS" / "NestedSeal").write_bytes(
        _build_go_style_macos_macho64(filetype=0x2, platform=1, stroff_mod8=0)
    )
    (app / "Contents" / "Helpers" / "seal-helper").write_bytes(
        _build_go_style_macos_macho64(filetype=0x2, platform=1, stroff_mod8=4)
    )
    (fw / "CoreEngine").write_bytes(_build_go_style_macos_macho64(filetype=0x6, platform=1, stroff_mod8=4))
    (fw / "Resources" / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "CFBundleExecutable": "CoreEngine",
                "CFBundleIdentifier": "com.example.coreengine",
                "CFBundlePackageType": "FMWK",
            },
            fmt=plistlib.FMT_XML,
        )
    )
    fw_top = app / "Contents" / "Frameworks" / "CoreEngine.framework"
    try:
        os.symlink("A", fw_top / "Versions" / "Current")
        os.symlink("Versions/Current/CoreEngine", fw_top / "CoreEngine")
        os.symlink("Versions/Current/Resources", fw_top / "Resources")
    except OSError:
        pytest.skip("POSIX symlink privilege unavailable on this Windows NTFS host")

    package_macos.sign_app_bundle(
        app,
        package_macos.SigningConfig(identity="adhoc"),
        tmp_path / "work",
    )

    cr = plistlib.loads((app / "Contents" / "_CodeSignature" / "CodeResources").read_bytes())
    f2 = cr["files2"]
    assert "Frameworks/CoreEngine.framework" in f2
    fw_entry = f2["Frameworks/CoreEngine.framework"]
    fw_sig = _inspect_macho_symtab_and_sig(fw / "CoreEngine")
    assert fw_entry["cdhash"] == fw_sig["cdhash20"]
    assert fw_entry["requirement"] == f'cdhash H"{fw_sig["cdhash20"].hex()}"'
    assert not any(k.startswith("Frameworks/CoreEngine.framework/") for k in f2)

    helper_entry = f2["Helpers/seal-helper"]
    helper_sig = _inspect_macho_symtab_and_sig(app / "Contents" / "Helpers" / "seal-helper")
    assert helper_entry["cdhash"] == helper_sig["cdhash20"]
    assert helper_entry["requirement"] == f'cdhash H"{helper_sig["cdhash20"].hex()}"'
    assert base64.b64encode(helper_entry["cdhash"]).decode("ascii")

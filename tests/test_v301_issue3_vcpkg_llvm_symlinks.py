# SPDX-License-Identifier: Apache-2.0
"""Regression tests for `v3.0.1` ([Issue #3](https://github.com/ShintoKosei/apple-cross-action/issues/3)):
`vcpkg` Apple cross-compilation `install_name_tool` & `otool` LLVM tool symlinks/copies across Linux & Windows.
"""

from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

import src.export_env as export_env
import src.host_adapter as host_adapter
import src.rust_core as rust_core
import src.xcodebuild_shim as xcodebuild_shim


def _make_minimal_macho64_dylib(path: Path, install_id: str = "@rpath/liborig.dylib") -> None:
    """Emit a valid 64-bit ARM64 `MH_DYLIB` (`0xFEEDFACF`) with generous header padding for `install_name_tool`."""
    id_bytes = install_id.encode("utf-8") + b"\x00"
    lc_id_size = (24 + len(id_bytes) + 7) & ~7
    lc_id = struct.pack("<IIIIII", 0x0D, lc_id_size, 24, 2, 0x00010000, 0x00010000) + id_bytes.ljust(
        lc_id_size - 24, b"\x00"
    )
    seg_text = struct.pack(
        "<II16sQQQQIIII",
        0x19,
        72,
        b"__TEXT".ljust(16, b"\x00"),
        0,
        0x4000,
        0,
        0x4000,
        5,
        5,
        0,
        0,
    )
    cmds = seg_text + lc_id
    hdr = struct.pack(
        "<IIIIIIII",
        0xFEEDFACF,  # MH_MAGIC_64
        0x0100000C,  # CPU_TYPE_ARM64
        0,
        6,  # MH_DYLIB
        2,  # ncmds
        len(cmds),
        0x00000085,  # MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL
        0,
    )
    buf = bytearray(0x4000)
    buf[0:32] = hdr
    buf[32 : 32 + len(cmds)] = cmds
    path.write_bytes(buf)


def test_v301_posix_symlinks_direct_and_multicall_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify POSIX `_create_llvm_tool_symlinks` stages `install_name_tool` & `otool` without polluting GNU binutils."""
    fake_llvm = tmp_path / "fake-llvm"
    fake_llvm.mkdir()
    for tool in ("llvm-objcopy", "llvm-objdump", "llvm-ar", "llvm-lipo"):
        fp = fake_llvm / tool
        fp.write_text("#!/bin/sh\necho \"$0 $*\"\n", encoding="utf-8", newline="\n")
        fp.chmod(0o755)

    def _fake_find(stem: str, **_kw: object) -> str | None:
        cand = fake_llvm / stem
        return str(cand) if cand.is_file() else None

    monkeypatch.setattr(export_env, "find_llvm_tool", _fake_find)

    bin_dir = tmp_path / "staged-bin"
    bin_dir.mkdir()
    export_env._create_llvm_tool_symlinks(
        bin_dir,
        os_name="posix",
        sys_platform="linux",
        is_ios_or_ashell=False,
    )

    for expected in (
        "llvm-install-name-tool",
        "llvm-otool",
        "llvm-strip",
        "llvm-ranlib",
        "llvm-ar",
        "llvm-lipo",
        "install_name_tool",
        "otool",
    ):
        p = bin_dir / expected
        assert p.exists() or p.is_symlink(), f"Expected staged tool `{expected}` in {bin_dir}"

    for forbidden_bare in ("ar", "ranlib", "strip", "nm", "ld"):
        assert not (bin_dir / forbidden_bare).exists() and not (
            bin_dir / forbidden_bare
        ).is_symlink(), f"Bare `{forbidden_bare}` must never pollute host PATH"


def test_v301_windows_ntfs_copies_zero_reparse_points(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify Windows `_create_llvm_tool_symlinks` emits `.exe` copies (`ReparsePoint == 0`) with multicall fallback."""
    win_llvm = tmp_path / "win-llvm"
    win_llvm.mkdir()
    objcopy_exe = win_llvm / "llvm-objcopy.exe"
    objdump_exe = win_llvm / "llvm-objdump.exe"
    lipo_exe = win_llvm / "llvm-lipo.exe"
    objcopy_exe.write_bytes(b"MZ-FAKE-OBJCOPY")
    objdump_exe.write_bytes(b"MZ-FAKE-OBJDUMP")
    lipo_exe.write_bytes(b"MZ-FAKE-LIPO")

    monkeypatch.setattr(export_env, "find_llvm_tool", lambda _stem, **_kw: None)
    monkeypatch.setattr(
        host_adapter,
        "discover_windows_tools",
        lambda *_a, **_kw: {
            "llvm-objcopy": str(objcopy_exe),
            "llvm-objdump": str(objdump_exe),
            "llvm-lipo": str(lipo_exe),
        },
    )

    bin_dir = tmp_path / "win-bin"
    bin_dir.mkdir()
    export_env._create_llvm_tool_symlinks(
        bin_dir,
        os_name="nt",
        sys_platform="win32",
        is_ios_or_ashell=False,
    )

    for expected_exe, expected_payload in (
        ("llvm-install-name-tool.exe", b"MZ-FAKE-OBJCOPY"),
        ("install_name_tool.exe", b"MZ-FAKE-OBJCOPY"),
        ("llvm-otool.exe", b"MZ-FAKE-OBJDUMP"),
        ("otool.exe", b"MZ-FAKE-OBJDUMP"),
        ("llvm-lipo.exe", b"MZ-FAKE-LIPO"),
        ("lipo.exe", b"MZ-FAKE-LIPO"),
    ):
        ep = bin_dir / expected_exe
        assert ep.is_file(), f"Missing Windows staged executable `{expected_exe}`"
        assert not ep.is_symlink(), f"Windows NTFS must keep ReparsePoint == 0 (`{expected_exe}`)"
        assert ep.read_bytes() == expected_payload

    for forbidden_win in ("ar.exe", "ranlib.exe", "strip.exe", "nm.exe"):
        assert not (bin_dir / forbidden_win).exists()


def test_v301_native_macos_never_shadows_usr_bin_cctools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify native macOS (`sys.platform == 'darwin'`) does not create bare `install_name_tool` or `otool` shims."""
    fake_llvm = tmp_path / "mac-llvm"
    fake_llvm.mkdir()
    for tool in ("llvm-install-name-tool", "llvm-otool"):
        fp = fake_llvm / tool
        fp.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8", newline="\n")
        fp.chmod(0o755)

    monkeypatch.setattr(
        export_env,
        "find_llvm_tool",
        lambda stem, **_kw: str(fake_llvm / stem) if (fake_llvm / stem).is_file() else None,
    )

    bin_dir = tmp_path / "mac-bin"
    bin_dir.mkdir()
    export_env._create_llvm_tool_symlinks(
        bin_dir,
        os_name="posix",
        sys_platform="darwin",
        is_ios_or_ashell=False,
    )

    assert (bin_dir / "llvm-install-name-tool").exists()
    assert (bin_dir / "llvm-otool").exists()
    assert not (bin_dir / "install_name_tool").exists()
    assert not (bin_dir / "otool").exists()


def test_v301_print_prog_name_and_xcrun_resolve_otool_and_install_name_tool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify `--print-prog-name=otool` / `install_name_tool` and `xcrun -f` resolve staged `bin_dir` tools."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    ext = ".exe" if os.name == "nt" else ""
    for nm in ("llvm-otool", "otool", "llvm-install-name-tool", "install_name_tool"):
        fp = bin_dir / f"{nm}{ext}"
        fp.write_bytes(b"#!/bin/sh\nexit 0\n")
        if os.name != "nt":
            fp.chmod(0o755)

    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    assert xcodebuild_shim.main_xcrun(["-f", "otool"]) == 0
    assert xcodebuild_shim.main_xcrun(["-f", "install_name_tool"]) == 0

    core = rust_core.get_rust_core_binary()
    if core is not None:
        cfg_file = tmp_path / "drivers.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "macos-arm64-clang": {
                        "mode": "macos-clang",
                        "arch": "arm64",
                        "is_cxx": False,
                        "compiler_path": "clang",
                        "sdk_path": str(tmp_path),
                        "deployment_target": "13.0",
                        "bin_dir": str(bin_dir),
                    }
                }
            ),
            encoding="utf-8",
        )
        for query_tool, expected_stem in (
            ("otool", f"llvm-otool{ext}"),
            ("install_name_tool", f"llvm-install-name-tool{ext}"),
        ):
            out = subprocess.check_output(
                [
                    str(core),
                    "driver",
                    "macos-arm64-clang",
                    "--config",
                    str(cfg_file),
                    "--",
                    f"--print-prog-name={query_tool}",
                ],
                text=True,
            ).strip()
            assert Path(out).resolve() == (bin_dir / expected_stem).resolve()


def test_v301_live_vcpkg_macho_dylib_install_name_tool_and_otool_roundtrip(
    tmp_path: Path,
) -> None:
    """End-to-end `vcpkg` Mach-O post-build verification: bare `install_name_tool` + bare `otool` on a real 64-bit `.dylib`."""
    has_objcopy = (
        export_env.find_llvm_tool("llvm-install-name-tool")
        or export_env.find_llvm_tool("llvm-objcopy")
        or shutil.which("install_name_tool")
    )
    has_objdump = (
        export_env.find_llvm_tool("llvm-otool")
        or export_env.find_llvm_tool("llvm-objdump")
        or shutil.which("otool")
    )
    if not has_objcopy or not has_objdump:
        pytest.skip("Host LLVM objcopy/objdump tools not installed on PATH")

    bin_dir = tmp_path / "vcpkg-bin"
    bin_dir.mkdir()
    export_env._create_llvm_tool_symlinks(
        bin_dir,
        sys_platform="linux" if os.name != "nt" else "win32",
        is_ios_or_ashell=False,
    )

    ext = ".exe" if os.name == "nt" else ""
    staged_int = bin_dir / f"install_name_tool{ext}"
    staged_otool = bin_dir / f"otool{ext}"
    assert staged_int.exists() and staged_otool.exists()

    dylib = tmp_path / "libvcpkg_apple_cross.dylib"
    _make_minimal_macho64_dylib(dylib, install_id="/tmp/buildtrees/demo/libvcpkg_apple_cross.dylib")

    env = dict(os.environ)
    env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"

    subprocess.run(
        [
            str(staged_int),
            "-id",
            "@rpath/libvcpkg_apple_cross.1.dylib",
            "-add_rpath",
            "@loader_path/../Frameworks",
            str(dylib),
        ],
        env=env,
        check=True,
    )

    out_d = subprocess.check_output([str(staged_otool), "-D", str(dylib)], env=env, text=True)
    assert "@rpath/libvcpkg_apple_cross.1.dylib" in out_d

    out_l = subprocess.check_output([str(staged_otool), "-l", str(dylib)], env=env, text=True)
    assert "LC_RPATH" in out_l
    assert "@loader_path/../Frameworks" in out_l

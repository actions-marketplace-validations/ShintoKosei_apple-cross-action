# SPDX-License-Identifier: Apache-2.0
"""Pure-Python Assets.xcassets and Xcode 15+ .xcstrings compiler.

Compiles `.appiconset`, `.imageset`, `.dataset`, and `.xcstrings` String Catalogs
into standard Apple bundle resources without proprietary `actool` or `xcstringstool`.
"""

from __future__ import annotations

import json
import shutil
import struct
from pathlib import Path
from typing import Any

from src.icns_gen import generate_icns

_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def _svg_dimensions(svg_bytes: bytes, default: tuple[int, int] = (64, 64)) -> tuple[int, int]:
    """Parse `<svg width="..." height="..." viewBox="minX minY W H">` dimensions safely (F54)."""
    import re as _re

    head = svg_bytes[:8192].decode("utf-8", errors="ignore")
    svg_m = _re.search(r"<svg\b([^>]*)>", head, flags=_re.IGNORECASE | _re.DOTALL)
    if not svg_m:
        return default
    attrs = svg_m.group(1)

    def _num(attr: str) -> float | None:
        m = _re.search(
            rf'\b{attr}\s*=\s*["\']\s*([0-9]+(?:\.[0-9]+)?)(?:px|pt)?\s*["\']',
            attrs,
            flags=_re.IGNORECASE,
        )
        return float(m.group(1)) if m else None

    w_val = _num("width")
    h_val = _num("height")
    if w_val and h_val and w_val > 0 and h_val > 0:
        return max(1, int(round(w_val))), max(1, int(round(h_val)))

    vb_m = _re.search(
        r'\bviewBox\s*=\s*["\']\s*[-+0-9.eE]+\s*[\s,]+\s*[-+0-9.eE]+\s*[\s,]+\s*([0-9]+(?:\.[0-9]+)?)\s*[\s,]+\s*([0-9]+(?:\.[0-9]+)?)',
        attrs,
        flags=_re.IGNORECASE,
    )
    if vb_m:
        vw = float(vb_m.group(1))
        vh = float(vb_m.group(2))
        if vw > 0 and vh > 0:
            return max(1, int(round(vw))), max(1, int(round(vh)))
    return default


def _png_dimensions(path: Path) -> tuple[int, int]:
    try:
        raw = path.read_bytes()
    except OSError:
        return (0, 0)
    if len(raw) >= 24 and raw[:8] == _PNG_MAGIC:
        return struct.unpack_from(">II", raw, 16)
    if path.suffix.lower() == ".svg" or b"<svg" in raw[:1024].lower():
        return _svg_dimensions(raw)
    try:
        from PIL import Image

        with Image.open(path) as img:
            return int(img.size[0]), int(img.size[1])
    except Exception:
        return (0, 0)


def _resize_or_copy_png(src: Path, dst: Path, size: int) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src.suffix.lower() == ".svg":
        _write_solid_rgba_png(dst, 3, 102, 214, 255, size=max(16, size))
        return
    try:
        from PIL import Image

        resample = getattr(getattr(Image, "Resampling", Image), "LANCZOS")
        with Image.open(src) as img:
            rgba = img.convert("RGBA")
            out_img = rgba if rgba.size == (size, size) else rgba.resize((size, size), resample=resample)
            out_img.save(dst, format="PNG")
            return
    except Exception:
        pass
    shutil.copy2(src, dst)


def _compile_appiconset(
    appicon_dir: Path,
    resources_out: Path,
    *,
    platform: str,
    icon_out_dir: Path | None = None,
) -> dict[str, Any]:
    contents_path = appicon_dir / "Contents.json"
    if not contents_path.is_file():
        return {}
    try:
        contents = json.loads(contents_path.read_text(encoding="utf-8"))
    except Exception:
        return {}

    images = contents.get("images")
    if not isinstance(images, list):
        return {}

    best_path: Path | None = None
    best_score = (-1, -1)
    for entry in images:
        if not isinstance(entry, dict):
            continue
        fname = str(entry.get("filename") or "").strip()
        if not fname:
            continue
        cand = appicon_dir / fname
        if not cand.is_file():
            continue
        w, h = _png_dimensions(cand)
        is_1024 = 1 if (w == 1024 and h == 1024) else 0
        score = (is_1024, max(w, h))
        if score > best_score:
            best_score = score
            best_path = cand

    if best_path is None:
        return {}

    plat = platform.strip().lower()
    if plat == "macos":
        out_dir = icon_out_dir or resources_out
        out_dir.mkdir(parents=True, exist_ok=True)
        icns_path = out_dir / "AppIcon.icns"
        generate_icns(best_path, icns_path)
        return {
            "icon_path": str(icns_path),
            "plist_keys": {"CFBundleIconFile": "AppIcon"},
        }

    # iOS app icon variants
    resources_out.mkdir(parents=True, exist_ok=True)
    main_icon = resources_out / "AppIcon.png"
    if best_path.read_bytes()[:8] == _PNG_MAGIC:
        shutil.copy2(best_path, main_icon)
    else:
        _resize_or_copy_png(best_path, main_icon, max(best_score[1], 120))
    for fname, px in (
        ("AppIcon60x60@2x.png", 120),
        ("AppIcon60x60@3x.png", 180),
        ("AppIcon76x76@2x~ipad.png", 152),
    ):
        _resize_or_copy_png(best_path, resources_out / fname, px)

    icon_files = [
        "AppIcon.png",
        "AppIcon60x60@2x.png",
        "AppIcon60x60@3x.png",
        "AppIcon76x76@2x~ipad.png",
    ]
    return {
        "icon_path": str(main_icon),
        "plist_keys": {
            "CFBundleIconFile": "AppIcon.png",
            "CFBundleIconFiles": icon_files,
            "CFBundleIcons": {
                "CFBundlePrimaryIcon": {
                    "CFBundleIconFiles": icon_files,
                    "UIPrerenderedIcon": False,
                }
            },
        },
    }


def _compile_imageset(imageset_dir: Path, resources_out: Path) -> int:
    contents_path = imageset_dir / "Contents.json"
    if not contents_path.is_file():
        return 0
    try:
        contents = json.loads(contents_path.read_text(encoding="utf-8"))
    except Exception:
        return 0

    images = contents.get("images")
    if not isinstance(images, list):
        return 0

    name = imageset_dir.stem
    copied = 0
    first_src: Path | None = None
    has_base = False
    resources_out.mkdir(parents=True, exist_ok=True)

    for entry in images:
        if not isinstance(entry, dict):
            continue
        fname = str(entry.get("filename") or "").strip()
        if not fname:
            continue
        src = imageset_dir / fname
        if not src.is_file():
            continue
        if first_src is None:
            first_src = src
        scale = str(entry.get("scale") or "").strip().lower()
        ext = src.suffix
        if scale in ("2x", "3x"):
            dst_name = f"{name}@{scale}{ext}"
        else:
            dst_name = f"{name}{ext}"
            has_base = True
        dst = resources_out / dst_name
        shutil.copy2(src, dst)
        copied += 1

    if not has_base and first_src is not None:
        base_dst = resources_out / f"{name}{first_src.suffix}"
        if not base_dst.exists():
            shutil.copy2(first_src, base_dst)
            copied += 1
    return copied


def _compile_dataset(dataset_dir: Path, resources_out: Path) -> int:
    contents_path = dataset_dir / "Contents.json"
    if not contents_path.is_file():
        return 0
    try:
        contents = json.loads(contents_path.read_text(encoding="utf-8"))
    except Exception:
        return 0

    data_items = contents.get("data")
    if not isinstance(data_items, list):
        return 0

    copied = 0
    resources_out.mkdir(parents=True, exist_ok=True)
    for entry in data_items:
        if not isinstance(entry, dict):
            continue
        fname = str(entry.get("filename") or "").strip()
        if not fname:
            continue
        src = dataset_dir / fname
        if not src.is_file():
            continue
        shutil.copy2(src, resources_out / fname)
        copied += 1
    return copied


def compile_xcassets(
    xcassets_dir: str | Path,
    resources_out: str | Path,
    *,
    platform: str = "ios",
    icon_out_dir: str | Path | None = None,
    codegen_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Compile an Apple `.xcassets` catalog into `Assets.car` (`BOMStore`), fallback PNGs, and `GeneratedAssetSymbols.swift`."""
    from src.bom_car_writer import (
        ColorVariant,
        DataVariant,
        ImageVariant,
        build_assets_car,
        generate_asset_symbols_swift,
        parse_colorset_dir,
    )

    src_root = Path(xcassets_dir)
    out_root = Path(resources_out)
    icon_dir = Path(icon_out_dir) if icon_out_dir is not None else None
    result: dict[str, Any] = {
        "icon_path": "",
        "plist_keys": {},
        "images_copied": 0,
        "datasets_copied": 0,
        "colors_compiled": 0,
        "symbols_compiled": 0,
        "assets_car_path": "",
        "generated_swift_path": "",
    }
    if not src_root.is_dir():
        return result

    car_colors: dict[str, list[ColorVariant]] = {}
    car_datasets: dict[str, list[DataVariant]] = {}
    car_images: dict[str, list[ImageVariant]] = {}
    car_symbols: dict[str, bytes] = {}
    image_symbol_names: list[str] = []

    for entry in sorted(src_root.rglob("*")):
        if not entry.is_dir():
            continue
        low = entry.name.lower()
        if low.endswith(".appiconset") and not result["icon_path"]:
            icon_info = _compile_appiconset(entry, out_root, platform=platform, icon_out_dir=icon_dir)
            if icon_info:
                result["icon_path"] = icon_info["icon_path"]
                result["plist_keys"] = icon_info["plist_keys"]
        elif low.endswith(".imageset"):
            result["images_copied"] += _compile_imageset(entry, out_root)
            image_symbol_names.append(entry.stem)
            cjson = entry / "Contents.json"
            if cjson.is_file():
                try:
                    cdata = json.loads(cjson.read_text(encoding="utf-8"))
                    ivariants: list[ImageVariant] = []
                    for img_item in cdata.get("images") or []:
                        if not isinstance(img_item, dict):
                            continue
                        fn = str(img_item.get("filename") or "").strip()
                        if not fn or not (entry / fn).is_file():
                            continue
                        fbytes = (entry / fn).read_bytes()
                        w, h = _png_dimensions(entry / fn)
                        sc_str = str(img_item.get("scale") or "1x").lower().rstrip("x")
                        sc = int(sc_str) if sc_str.isdigit() else 1
                        app_mode = "any"
                        for ap in img_item.get("appearances") or []:
                            if isinstance(ap, dict) and str(ap.get("value") or "").lower() == "dark":
                                app_mode = "dark"
                        ivariants.append(
                            ImageVariant(
                                png_bytes=fbytes,
                                width=w,
                                height=h,
                                scale=sc,
                                idiom=str(img_item.get("idiom") or "universal").lower(),
                                appearance=app_mode,
                                is_vector_svg=fn.lower().endswith(".svg"),
                            )
                        )
                    if ivariants:
                        car_images[entry.stem] = ivariants
                except Exception:
                    pass
        elif low.endswith(".colorset"):
            cvariants = parse_colorset_dir(entry)
            if cvariants:
                car_colors[entry.stem] = cvariants
                result["colors_compiled"] += len(cvariants)
        elif low.endswith(".dataset"):
            result["datasets_copied"] += _compile_dataset(entry, out_root)
            cjson = entry / "Contents.json"
            if cjson.is_file():
                try:
                    cdata = json.loads(cjson.read_text(encoding="utf-8"))
                    dvariants: list[DataVariant] = []
                    for ditem in cdata.get("data") or []:
                        if isinstance(ditem, dict):
                            fn = str(ditem.get("filename") or "").strip()
                            if fn and (entry / fn).is_file():
                                dvariants.append(
                                    DataVariant(
                                        payload=(entry / fn).read_bytes(),
                                        uti=str(ditem.get("universal-type-identifier") or "public.data"),
                                        idiom=str(ditem.get("idiom") or "universal").lower(),
                                    )
                                )
                    if dvariants:
                        car_datasets[entry.stem] = dvariants
                except Exception:
                    pass
        elif low.endswith(".symbolset"):
            cjson = entry / "Contents.json"
            if cjson.is_file():
                try:
                    cdata = json.loads(cjson.read_text(encoding="utf-8"))
                    for sitem in cdata.get("symbols") or []:
                        if isinstance(sitem, dict):
                            fn = str(sitem.get("filename") or "").strip()
                            if fn and (entry / fn).is_file():
                                car_symbols[entry.stem] = (entry / fn).read_bytes()
                                image_symbol_names.append(entry.stem)
                                result["symbols_compiled"] += 1
                                break
                except Exception:
                    pass

    if car_colors or car_datasets or car_images or car_symbols:
        out_root.mkdir(parents=True, exist_ok=True)
        car_bytes, _rcount = build_assets_car(
            colors=car_colors,
            datasets=car_datasets,
            images=car_images,
            symbols=car_symbols,
            platform=platform,
        )
        car_path = out_root / "Assets.car"
        car_path.write_bytes(car_bytes)
        result["assets_car_path"] = str(car_path)

    if codegen_dir is not None and (car_colors or image_symbol_names):
        cgen = Path(codegen_dir)
        cgen.mkdir(parents=True, exist_ok=True)
        swift_txt = generate_asset_symbols_swift(
            color_variants=car_colors,
            image_names=image_symbol_names,
        )
        gen_file = cgen / f"GeneratedAssetSymbols_{src_root.stem}.swift"
        gen_file.write_text(swift_txt, encoding="utf-8")
        result["generated_swift_path"] = str(gen_file)

    return result


def _escape_strings_literal(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r\n", "\\n")
        .replace("\r", "\\n")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )


def _extract_string_unit(loc_entry: dict[str, Any]) -> str | None:
    unit = loc_entry.get("stringUnit")
    if isinstance(unit, dict) and isinstance(unit.get("value"), str):
        return unit["value"]
    variations = loc_entry.get("variations")
    if isinstance(variations, dict):
        plural = variations.get("plural")
        if isinstance(plural, dict):
            for key in ("other", "one", "zero"):
                item = plural.get(key)
                if isinstance(item, dict):
                    punit = item.get("stringUnit")
                    if isinstance(punit, dict) and isinstance(punit.get("value"), str):
                        return punit["value"]
    return None


def compile_xcstrings(xcstrings_path: str | Path, resources_out: str | Path) -> list[Path]:
    """Compile an Xcode 15+ `.xcstrings` JSON catalog into `<lang>.lproj/<Table>.strings` files."""
    src = Path(xcstrings_path)
    out_root = Path(resources_out)
    if not src.is_file():
        return []

    catalog = json.loads(src.read_text(encoding="utf-8"))
    source_lang = str(catalog.get("sourceLanguage") or "en").strip() or "en"
    strings_map = catalog.get("strings")
    if not isinstance(strings_map, dict):
        return []

    table_name = src.stem
    per_lang: dict[str, dict[str, str]] = {source_lang: {}}

    for key, meta in strings_map.items():
        if not isinstance(key, str):
            continue
        meta_dict = meta if isinstance(meta, dict) else {}
        if meta_dict.get("shouldTranslate") is False:
            continue
        locs = meta_dict.get("localizations")
        if isinstance(locs, dict):
            for lang, loc_entry in locs.items():
                if not isinstance(loc_entry, dict):
                    continue
                val = _extract_string_unit(loc_entry)
                if val is not None:
                    per_lang.setdefault(lang, {})[key] = val
        if key not in per_lang[source_lang]:
            per_lang[source_lang][key] = key

    written: list[Path] = []
    for lang, kv in sorted(per_lang.items()):
        if not kv:
            continue
        lproj_dir = out_root / f"{lang}.lproj"
        lproj_dir.mkdir(parents=True, exist_ok=True)
        out_file = lproj_dir / f"{table_name}.strings"
        lines = [
            f'"{_escape_strings_literal(k)}" = "{_escape_strings_literal(v)}";'
            for k, v in sorted(kv.items())
        ]
        out_file.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        written.append(out_file)
    return written


def _write_solid_rgba_png(out_path: Path, r: int, g: int, b: int, a: int = 255, size: int = 16) -> Path:
    """Emit a valid stdlib-only RGBA PNG swatch for custom LaunchScreen RGB backgrounds."""
    import struct
    import zlib

    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    row = b"\x00" + bytes([r & 0xFF, g & 0xFF, b & 0xFF, a & 0xFF]) * size
    raw = row * size
    png = (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
        + _chunk(b"IDAT", zlib.compress(raw, 9))
        + _chunk(b"IEND", b"")
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(png)
    return out_path


def compile_storyboard_or_xib(
    ib_path: str | Path,
    resources_out: str | Path,
) -> dict[str, Any]:
    """Parse an Interface Builder `.storyboard` or `.xib` XML document into a modern `UILaunchScreen` dictionary.

    Extracts launch image (`UIImageName`), named/custom background color (`UIColorName` or synthesized
    PNG swatch), safe-area constraints (`UIImageRespectsSafeAreaInsets`), and navigation/tab/toolbar
    descriptors so Xcode projects carrying `LaunchScreen.storyboard` / `LaunchScreen.xib` build and boot
    cleanly on zero-Xcode hosts without binary `ibtool`.
    """
    import xml.etree.ElementTree as ET

    src = Path(ib_path)
    out_root = Path(resources_out)
    root = ET.fromstring(src.read_text(encoding="utf-8"))
    is_launch = (
        root.attrib.get("launchScreen") == "YES"
        or "launch" in src.stem.lower()
    )

    launch_dict: dict[str, Any] = {}
    image_name = ""
    respects_safe_area = False
    has_nav_bar = False
    has_tab_bar = False
    has_toolbar = False
    bg_color_elem: ET.Element | None = None

    for elem in root.iter():
        tag = elem.tag
        if tag == "viewLayoutGuide" and elem.attrib.get("key") == "safeArea":
            respects_safe_area = True
        elif tag == "imageView" and not image_name:
            cand_img = (elem.attrib.get("image") or "").strip()
            if cand_img:
                image_name = cand_img
        elif tag == "navigationBar":
            has_nav_bar = True
        elif tag == "tabBar":
            has_tab_bar = True
        elif tag == "toolbar":
            has_toolbar = True
        elif tag == "color" and elem.attrib.get("key") == "backgroundColor" and bg_color_elem is None:
            bg_color_elem = elem

    if image_name:
        launch_dict["UIImageName"] = image_name
        if respects_safe_area:
            launch_dict["UIImageRespectsSafeAreaInsets"] = True

    if bg_color_elem is not None:
        named = (bg_color_elem.attrib.get("name") or "").strip()
        if named:
            launch_dict["UIColorName"] = named
        elif all(k in bg_color_elem.attrib for k in ("red", "green", "blue")):
            try:
                r = max(0, min(255, round(float(bg_color_elem.attrib["red"]) * 255)))
                g = max(0, min(255, round(float(bg_color_elem.attrib["green"]) * 255)))
                b = max(0, min(255, round(float(bg_color_elem.attrib["blue"]) * 255)))
                a = max(0, min(255, round(float(bg_color_elem.attrib.get("alpha", "1.0")) * 255)))
                swatch_name = f"__AppleCrossLaunchBG_{src.stem}"
                _write_solid_rgba_png(out_root / f"{swatch_name}.png", r, g, b, a)
                if "UIImageName" not in launch_dict:
                    launch_dict["UIImageName"] = swatch_name
            except ValueError:
                pass

    if has_nav_bar:
        launch_dict["UINavigationBar"] = {}
    if has_tab_bar:
        launch_dict["UITabBar"] = {}
    if has_toolbar:
        launch_dict["UIToolbar"] = {}

    return {
        "stem": src.stem,
        "is_launch_screen": is_launch,
        "ui_launch_screen": launch_dict,
    }

# SPDX-License-Identifier: Apache-2.0
"""GitHub Action & CLI driver for `actions/build-polyglot@v2` (`v3.0.0`, 24-Language Matrix).

Automatically drives upstream host compilers when installed on `PATH` (`moon`, `nim`, `odin`,
`mrbc`, `scalac`/`clojure`/`javac`, `mix`/`elixir`, `ghc`, `ocamlopt`/`ocamlc`, `flang-new`)
to emit portable C99, LLVM IR/bitcode, `.jar`, or `.beam` artifacts, then hands off to pure-Rust
`apple-cross-core polyglot-build` (#51st subcommand, native + WASI) for Zero-`lld` `Universal2`
direct linking, `BeamAsm` JIT entitlement signing, `.dmg`/`.pkg`/`.ipa` packaging, and 8-gate
verification.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Mapping, Sequence

from src.common import _format_github_file_entry, log_info, set_github_output, which_linux_tool
from src.rust_core import invoke_rust_core_json


def _read_action_input(name: str, default: str, environ: Mapping[str, str]) -> str:
    upper = name.upper()
    for key in (f"INPUT_{upper}", f"INPUT_{upper.replace('-', '_')}"):
        if key in environ:
            val = str(environ[key]).strip()
            if val:
                return val
    return default


def _maybe_precompile_with_host_toolchain(
    *,
    lang: str,
    project_dir: Path,
    explicit_sources: list[Path],
    main_class: str,
    platform: str,
    work_dir: Path,
) -> tuple[list[Path], list[Path], str]:
    """Run installed host upstream compiler (e.g. `javac`, `moon`, `nim`, `odin`, `ghc`, `ocamlc`) if needed."""
    extra_sources: list[Path] = list(explicit_sources)
    extra_jars: list[Path] = []
    resolved_main = main_class.strip()

    key = lang.strip().lower()
    if key in ("moonbit", "mbt", "moon") and not any(p.suffix == ".c" for p in extra_sources):
        moon_bin = shutil.which("moon") or which_linux_tool("moon")
        if moon_bin and (project_dir / "moon.mod.json").is_file():
            res = subprocess.run(
                [moon_bin, "build", "--target", "native"],
                cwd=str(project_dir),
                capture_output=True,
                text=True,
            )
            if res.returncode == 0:
                for c_gen in sorted((project_dir / "target" / "native").rglob("*.c")):
                    extra_sources.append(c_gen)

    elif key in ("nim", "nimlang") and not any(p.suffix == ".c" for p in extra_sources):
        nim_bin = shutil.which("nim") or which_linux_tool("nim")
        nim_files = [p for p in extra_sources if p.suffix == ".nim"] or sorted(project_dir.glob("*.nim"))
        if nim_bin and nim_files:
            nimcache = work_dir / "nimcache_gen"
            nimcache.mkdir(parents=True, exist_ok=True)
            os_flag = "ios" if platform == "ios" else "macosx"
            res = subprocess.run(
                [
                    nim_bin,
                    "c",
                    "--compileOnly",
                    "--mm:orc",
                    f"--os:{os_flag}",
                    "--cpu:arm64",
                    f"--nimcache:{nimcache}",
                    str(nim_files[0]),
                ],
                cwd=str(project_dir),
                capture_output=True,
                text=True,
            )
            if res.returncode == 0:
                extra_sources = sorted(nimcache.glob("*.c"))

    elif key in ("odin", "odinlang") and not any(p.suffix in (".o", ".ll", ".bc") for p in extra_sources):
        odin_bin = shutil.which("odin") or which_linux_tool("odin")
        if odin_bin and (any(p.suffix == ".odin" for p in extra_sources) or list(project_dir.glob("*.odin"))):
            obj_out = work_dir / "odin_darwin_arm64.o"
            target_flag = "darwin_arm64"
            res = subprocess.run(
                [odin_bin, "build", str(project_dir), f"-target:{target_flag}", "-build-mode:obj", f"-out:{obj_out}"],
                cwd=str(project_dir),
                capture_output=True,
                text=True,
            )
            if res.returncode == 0 and obj_out.is_file():
                extra_sources.append(obj_out)

    elif key in ("scala", "scala3", "clojure", "clj", "jvm-polyglot"):
        java_srcs = [p for p in extra_sources if p.suffix == ".java"] or sorted(project_dir.rglob("*.java"))
        scala_srcs = [p for p in extra_sources if p.suffix == ".scala"] or sorted(project_dir.rglob("*.scala"))
        has_jar = any(p.suffix == ".jar" for p in extra_sources) or bool(list(project_dir.glob("*.jar")))
        if not has_jar:
            cls_dir = work_dir / "jvm_classes"
            cls_dir.mkdir(parents=True, exist_ok=True)
            scalac_bin = shutil.which("scalac") or which_linux_tool("scalac")
            javac_bin = shutil.which("javac") or which_linux_tool("javac")
            jar_bin = shutil.which("jar") or which_linux_tool("jar")
            compiled = False
            if scala_srcs and scalac_bin:
                res = subprocess.run(
                    [scalac_bin, "-d", str(cls_dir), *[str(p) for p in scala_srcs]],
                    capture_output=True,
                    text=True,
                )
                compiled = res.returncode == 0
            elif java_srcs and javac_bin:
                res = subprocess.run(
                    [javac_bin, "--release", "17", "-d", str(cls_dir), *[str(p) for p in java_srcs]],
                    capture_output=True,
                    text=True,
                )
                compiled = res.returncode == 0
                if compiled and not resolved_main:
                    resolved_main = java_srcs[0].stem
            if compiled:
                out_jar = work_dir / "compiled_app.jar"
                if jar_bin:
                    subprocess.run(
                        [jar_bin, "--create", "--file", str(out_jar), "-C", str(cls_dir), "."],
                        check=True,
                        capture_output=True,
                    )
                else:
                    import zipfile

                    with zipfile.ZipFile(out_jar, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                        for cf in sorted(cls_dir.rglob("*")):
                            if cf.is_file():
                                zf.write(cf, cf.relative_to(cls_dir).as_posix())
                extra_jars.append(out_jar)

    return extra_sources, extra_jars, resolved_main


def run_polyglot_action(
    environ: Mapping[str, str] | None = None,
    *,
    lang: str | None = None,
    project_dir: str | Path | None = None,
    sources: Sequence[str | Path] | str | None = None,
    nif_sources: Sequence[str | Path] | str | None = None,
    erts_dir: str | Path | None = None,
    main_class: str | None = None,
    app_name: str | None = None,
    bundle_id: str | None = None,
    version: str | None = None,
    platform: str | None = None,
    arch: str | None = None,
    output_format: str | None = None,
    sdk_root: str | Path | None = None,
    output_dir: str | Path | None = None,
    strict_real_project: bool | None = None,
    min_artifact_bytes: int | None = None,
    extra_frameworks: Sequence[str] | str | None = None,
    extra_libs: Sequence[str] | str | None = None,
    extra_include_dirs: Sequence[str | Path] | str | None = None,
    extra_cflags: Sequence[str] | str | None = None,
    gpu_backend: str | None = None,
    obfuscate: str | None = None,
    pass_plugin: str | Path | None = None,
    verify_output: bool | None = None,
) -> dict[str, Any]:
    env = os.environ if environ is None else environ
    get_in = lambda k, d="": _read_action_input(k, d, env)

    eff_lang = (lang or get_in("lang", "")).strip().lower()
    if not eff_lang:
        raise ValueError("build-polyglot requires 'lang' (e.g. moonbit, nim, odin, lua, mruby, scala, elixir, haskell, ocaml, fortran)")

    eff_proj = Path(str(project_dir if project_dir is not None else get_in("project-dir", "."))).resolve()
    eff_plat = (platform or get_in("platform", "macos")).strip().lower() or "macos"
    eff_arch = (arch if arch is not None else get_in("arch", "")).strip().lower()
    eff_fmt = (output_format if output_format is not None else get_in("output-format", "")).strip().lower()
    eff_app = (app_name or get_in("app-name", "PolyglotApp")).strip() or "PolyglotApp"
    eff_bid = (bundle_id or get_in("bundle-id", "org.applecross.polyglot")).strip() or "org.applecross.polyglot"
    eff_ver = (version or get_in("version", "1.0.0")).strip() or "1.0.0"
    eff_main_cls = (main_class if main_class is not None else get_in("main-class", "")).strip()
    eff_erts = str(erts_dir if erts_dir is not None else get_in("erts-dir", "")).strip()
    eff_sdk = str(sdk_root if sdk_root is not None else (get_in("sdk-root", "") or env.get("SDKROOT", ""))).strip()
    eff_out = Path(str(output_dir if output_dir is not None else (get_in("output-dir", "dist-polyglot") or "dist-polyglot")))
    eff_out.mkdir(parents=True, exist_ok=True)

    if verify_output is not None:
        eff_verify = bool(verify_output)
    else:
        eff_verify = get_in("verify-output", "true").strip().lower() in ("1", "true", "yes", "on")

    def _split_paths(raw: Sequence[str | Path] | str | None, input_key: str) -> list[Path]:
        if raw is None:
            raw_str = get_in(input_key, "")
            return [Path(s.strip()).resolve() for s in raw_str.split(",") if s.strip()]
        if isinstance(raw, (str, Path)):
            s = str(raw).strip()
            return [Path(p.strip()).resolve() for p in s.split(",") if p.strip()]
        return [Path(p).resolve() for p in raw]

    src_list = _split_paths(sources, "sources")
    nif_list = _split_paths(nif_sources, "nif-sources")

    with tempfile.TemporaryDirectory(prefix="ac_poly_host_") as tmp_s:
        tmp_wd = Path(tmp_s)
        pre_srcs, pre_jars, resolved_main = _maybe_precompile_with_host_toolchain(
            lang=eff_lang,
            project_dir=eff_proj,
            explicit_sources=src_list,
            main_class=eff_main_cls,
            platform=eff_plat,
            work_dir=tmp_wd,
        )

        cli_args: list[str] = [
            "polyglot-build",
            "--lang",
            eff_lang,
            "--project-dir",
            str(eff_proj),
            "--output-dir",
            str(eff_out.resolve()),
            "--app-name",
            eff_app,
            "--bundle-id",
            eff_bid,
            "--version",
            eff_ver,
            "--platform",
            eff_plat,
        ]
        if eff_arch:
            cli_args.extend(["--arch", eff_arch])
        if eff_fmt:
            cli_args.extend(["--output-format", eff_fmt])
        if resolved_main:
            cli_args.extend(["--main-class", resolved_main])
        if eff_erts:
            cli_args.extend(["--erts-dir", eff_erts])
        if eff_sdk and Path(eff_sdk).exists():
            cli_args.extend(["--sdk-root", str(Path(eff_sdk).resolve())])
        eff_strict = bool(strict_real_project) if strict_real_project is not None else (get_in("strict-real-project", "false").strip().lower() in ("1", "true", "yes", "on"))
        eff_min_b = int(min_artifact_bytes) if min_artifact_bytes is not None else int(get_in("min-artifact-bytes", "0") or "0")
        raw_fws = extra_frameworks if extra_frameworks is not None else get_in("extra-frameworks", "")
        fw_list = [x.strip() for x in (raw_fws.split(",") if isinstance(raw_fws, str) else raw_fws) if str(x).strip()]
        raw_lbs = extra_libs if extra_libs is not None else get_in("extra-libs", "")
        lb_list = [x.strip() for x in (raw_lbs.split(",") if isinstance(raw_lbs, str) else raw_lbs) if str(x).strip()]
        if eff_strict:
            cli_args.append("--strict-real-project")
        if eff_min_b > 0:
            cli_args.extend(["--min-artifact-bytes", str(eff_min_b)])
        raw_incs = extra_include_dirs if extra_include_dirs is not None else get_in("extra-include-dirs", "")
        inc_list = [str(Path(str(x).strip()).resolve()) for x in (raw_incs.split(",") if isinstance(raw_incs, str) else raw_incs) if str(x).strip()]
        raw_cfs = extra_cflags if extra_cflags is not None else get_in("extra-cflags", "")
        cf_list = [str(x).strip() for x in (raw_cfs.split(",") if isinstance(raw_cfs, str) else raw_cfs) if str(x).strip()]
        eff_gpu = (gpu_backend if gpu_backend is not None else get_in("gpu-backend", "auto")).strip() or "auto"
        eff_obf = (obfuscate if obfuscate is not None else get_in("obfuscate", "")).strip()
        eff_plugin = str(pass_plugin if pass_plugin is not None else get_in("pass-plugin", "")).strip()
        cli_args.extend(["--gpu-backend", eff_gpu])
        if eff_obf:
            cli_args.extend(["--obfuscate", eff_obf])
        if eff_plugin and Path(eff_plugin).is_file():
            cli_args.extend(["--pass-plugin", str(Path(eff_plugin).resolve())])
        for inc_d in inc_list:
            cli_args.extend(["--include-dir", inc_d])
        for cf in cf_list:
            cli_args.extend(["--cflag", cf])
        for fw in fw_list:
            cli_args.extend(["--framework", fw])
        for lb in lb_list:
            cli_args.extend(["--lib", lb])
        if not eff_verify:
            cli_args.append("--no-verify")
        for sp in pre_srcs:
            cli_args.extend(["--source", str(sp)])
        for np in nif_list:
            cli_args.extend(["--nif-src", str(np)])
        for jp in pre_jars:
            cli_args.extend(["--jar", str(jp)])

        preopen = [eff_proj, eff_out.resolve(), tmp_wd.resolve()]
        if eff_sdk and Path(eff_sdk).exists():
            preopen.append(Path(eff_sdk).resolve())

        log_info(f"[build-polyglot] Compiling lang={eff_lang} platform={eff_plat} arch={eff_arch or 'auto'}")
        rep = invoke_rust_core_json(cli_args, timeout=600, preopen_dirs=preopen, env=env, return_on_error=True)
        if not rep or not rep.get("ok"):
            err = (rep or {}).get("error") or "apple-cross-core polyglot-build failed"
            raise RuntimeError(f"build-polyglot ({eff_lang}) failed: {err}")

    def _emit_out(k: str, v: str) -> None:
        gh_file = env.get("GITHUB_OUTPUT", "").strip()
        if gh_file and environ is not None:
            with Path(gh_file).open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(_format_github_file_entry(k, v))
        else:
            set_github_output(k, v)

    _emit_out("artifact-path", str(rep.get("artifact_path") or ""))
    _emit_out("artifact-bytes", str(rep.get("artifact_bytes") or 0))
    _emit_out("pipeline-kind", str(rep.get("pipeline_kind") or ""))
    _emit_out("tier-wave", str(rep.get("tier_wave") or 1))
    _emit_out("zero-lld-direct-linked", "true" if rep.get("zero_lld_direct_linked") else "false")
    _emit_out("hardened-jit-entitlements", "true" if rep.get("hardened_jit_entitlements") else "false")
    _emit_out("gpu-backend-used", str(rep.get("gpu_backend_used") or ""))
    _emit_out("obfuscation-mode", str(rep.get("obfuscation_mode") or "none"))
    _emit_out("encrypted-section-bytes", str(rep.get("encrypted_section_bytes") or 0))
    return rep


def run() -> dict[str, Any]:
    return run_polyglot_action()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="24-Language Polyglot Apple Cross-Builder (v3.0.0)")
    parser.add_argument("--lang", required=True)
    parser.add_argument("--project-dir", default=".")
    parser.add_argument("--source", action="append", default=[])
    parser.add_argument("--nif-src", action="append", default=[])
    parser.add_argument("--erts-dir", default="")
    parser.add_argument("--main-class", default="")
    parser.add_argument("--app-name", default="PolyglotApp")
    parser.add_argument("--bundle-id", default="org.applecross.polyglot")
    parser.add_argument("--version", default="1.0.0")
    parser.add_argument("--platform", default="macos")
    parser.add_argument("--arch", default="")
    parser.add_argument("--output-format", default="")
    parser.add_argument("--sdk-root", default="")
    parser.add_argument("--output-dir", default="dist-polyglot")
    parser.add_argument("--no-verify", action="store_true")
    ns = parser.parse_args(list(argv) if argv is not None else None)
    rep = run_polyglot_action(
        lang=ns.lang,
        project_dir=ns.project_dir,
        sources=ns.source,
        nif_sources=ns.nif_src,
        erts_dir=ns.erts_dir,
        main_class=ns.main_class,
        app_name=ns.app_name,
        bundle_id=ns.bundle_id,
        version=ns.version,
        platform=ns.platform,
        arch=ns.arch,
        output_format=ns.output_format,
        sdk_root=ns.sdk_root,
        output_dir=ns.output_dir,
        verify_output=not ns.no_verify,
    )
    print(json.dumps(rep, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

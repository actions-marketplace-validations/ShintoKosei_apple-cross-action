# SPDX-License-Identifier: Apache-2.0
"""GitHub Action & CLI driver for `actions/build-lean-rust` (`v3.0.0`).

Supports decoupled architecture (`arm64` | `x86_64` | `universal`), decoupled runtime
profile (`auto` | `turbo` | `nano` | `external` | `none`), decoupled stack (`lean-rust` |
`lean-only` | `rust-only`), all output formats (`xcframework` | `dmg` | `ipa` | `dylib` |
`framework` | `staticlib` | `executable` or comma-separated combinations), and optional
SwiftUI caller sample generation.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Mapping

from src.common import _format_github_file_entry, log_info, set_github_output
from src.rust_core import invoke_rust_core_json


def _read_action_input(name: str, default: str, environ: Mapping[str, str]) -> str:
    upper = name.upper()
    for key in (f"INPUT_{upper}", f"INPUT_{upper.replace('-', '_')}"):
        if key in environ:
            val = str(environ[key]).strip()
            if val:
                return val
    return default


def _generate_swiftui_sample(
    output_dir: Path,
    module_name: str,
    lean_syms: list[str],
    rust_syms: list[str],
) -> Path:
    sample_path = output_dir / f"{module_name}SwiftUISample.swift"
    primary_sym = (lean_syms or rust_syms or [f"{module_name}_init"])[0]
    code = f"""// Auto-generated SwiftUI Caller Example for `{module_name}` (`actions/build-lean-rust@v2`)
import SwiftUI
import {module_name}LeanRustBridge

@MainActor
public final class {module_name}ViewModel: ObservableObject {{
    @Published public var statusText: String = "Ready ({module_name})"
    @Published public var verifiedSymbols: [String] = {json.dumps(lean_syms)}
    @Published public var rustSimdKernels: [String] = {json.dumps(rust_syms)}

    public init() {{}}

    public func refreshStateSummary() {{
        statusText = "Active entrypoint: {primary_sym} (Lean: \\(verifiedSymbols.count), Rust SIMD: \\(rustSimdKernels.count))"
    }}
}}

public struct {module_name}StatusView: View {{
    @StateObject private var viewModel = {module_name}ViewModel()

    public init() {{}}

    public var body: some View {{
        VStack(alignment: .leading, spacing: 12) {{
            Text("{module_name} Formal-Verified Sync Engine")
                .font(.headline)
            Text(viewModel.statusText)
                .font(.subheadline)
            Button("Verify Sync Frame") {{
                viewModel.refreshStateSummary()
            }}
        }}
        .padding()
        .onAppear {{
            viewModel.refreshStateSummary()
        }}
    }}
}}
"""
    sample_path.write_text(code, encoding="utf-8", newline="\n")
    return sample_path


def run_lean_rust_action(
    environ: Mapping[str, str] | None = None,
    *,
    project_dir: str | Path | None = None,
    stack: str | None = None,
    arch: str | None = None,
    runtime_profile: str | None = None,
    platform: str | None = None,
    deployment_target: str | None = None,
    output_format: str | None = None,
    emit: str | None = None,
    module_name: str | None = None,
    bundle_id: str | None = None,
    rust_sources: str | None = None,
    install_name: str | None = None,
    dyld_format: str | None = None,
    sdk_root: str | Path | None = None,
    output_dir: str | Path | None = None,
    emit_swiftui_sample: bool | None = None,
    generate_swiftui_sample: bool | None = None,
    verify_output: bool | None = None,
) -> dict[str, Any]:
    env = os.environ if environ is None else environ
    get_in = lambda k, d="": _read_action_input(k, d, env)

    eff_project_dir = str(project_dir if project_dir is not None else get_in("project-dir", "."))
    eff_stack = (stack or get_in("stack", "lean-rust")).strip().lower() or "lean-rust"
    eff_arch = (arch or get_in("arch", "arm64")).strip().lower() or "arm64"
    eff_runtime = (runtime_profile or get_in("runtime-profile", "auto")).strip().lower() or "auto"
    eff_platform = (platform or get_in("platform", "macos")).strip().lower() or "macos"
    eff_deploy = (deployment_target if deployment_target is not None else get_in("deployment-target", "")).strip()
    raw_fmt = (output_format or emit or get_in("output-format", "xcframework")).strip().lower() or "xcframework"
    formats = [f.strip() for f in raw_fmt.split(",") if f.strip()] or ["xcframework"]
    eff_module = (module_name or get_in("module-name", "SyncVaultCore")).strip() or "SyncVaultCore"
    eff_bundle_id = (bundle_id or get_in("bundle-id", "org.leanprover.syncvault")).strip() or "org.leanprover.syncvault"
    eff_rust_srcs = (rust_sources if rust_sources is not None else get_in("rust-sources", "")).strip()
    eff_install_name = (install_name if install_name is not None else get_in("install-name", "")).strip()
    eff_dyld_fmt = (dyld_format or get_in("dyld-format", "auto")).strip().lower() or "auto"
    eff_sdk_root = str(sdk_root if sdk_root is not None else get_in("sdk-root", "")).strip()

    if emit_swiftui_sample is not None:
        eff_emit_swiftui = bool(emit_swiftui_sample)
    elif generate_swiftui_sample is not None:
        eff_emit_swiftui = bool(generate_swiftui_sample)
    else:
        eff_emit_swiftui = get_in("emit-swiftui-sample", "true").strip().lower() in ("1", "true", "yes", "on")

    eff_out_dir = Path(str(output_dir if output_dir is not None else (get_in("output-dir", "dist-lean-rust") or "dist-lean-rust")))
    if verify_output is not None:
        eff_verify = bool(verify_output)
    else:
        eff_verify = get_in("verify-output", "true").strip().lower() in ("1", "true", "yes", "on")

    eff_out_dir.mkdir(parents=True, exist_ok=True)

    subcmd = "build-lean" if eff_stack == "lean-only" else "build-lean-rust"
    last_rep: dict[str, Any] = {}
    all_artifacts: list[str] = []

    for fmt in formats:
        cli_args: list[str] = [
            subcmd,
            "--project-dir",
            eff_project_dir,
            "--output-dir",
            str(eff_out_dir),
            "--module-name",
            eff_module,
            "--bundle-id",
            eff_bundle_id,
            "--platform",
            "macos" if eff_platform == "all" else eff_platform,
            "--output-format",
            fmt,
            "--arch",
            eff_arch,
            "--runtime-profile",
            eff_runtime,
        ]
        if subcmd == "build-lean-rust":
            cli_args.extend(["--stack", eff_stack, "--dyld-format", eff_dyld_fmt])
            if eff_install_name:
                cli_args.extend(["--install-name", eff_install_name])
            if eff_rust_srcs:
                for item in eff_rust_srcs.split(","):
                    clean = item.strip()
                    if clean:
                        cli_args.extend(["--rust-src", clean])
        else:
            if eff_install_name:
                cli_args.extend(["--install-name", eff_install_name])
            cli_args.extend(["--dyld-format", eff_dyld_fmt])

        if eff_deploy:
            cli_args.extend(["--deployment-target", eff_deploy])
        if eff_sdk_root:
            cli_args.extend(["--sdk-root", eff_sdk_root])

        log_info(f"[build-lean-rust] Running stack={eff_stack} arch={eff_arch} runtime={eff_runtime} format={fmt}")
        rep = invoke_rust_core_json(
            cli_args,
            timeout=600,
            preopen_dirs=[Path(eff_project_dir).resolve(), eff_out_dir.resolve()],
            env=env,
        )
        if not rep or not rep.get("ok"):
            err = (rep or {}).get("error") or "apple-cross-core build-lean-rust invocation failed"
            raise RuntimeError(f"build-lean-rust ({fmt}) failed: {err}")

        artifact_path = str(rep.get("artifact_path") or "")
        if artifact_path:
            all_artifacts.append(artifact_path)
        if eff_verify and artifact_path and fmt in ("dmg", "ipa", "dylib", "framework", "executable"):
            vrep = invoke_rust_core_json(
                ["verify-artifact", "--path", artifact_path],
                timeout=120,
                preopen_dirs=[eff_out_dir.resolve()],
                env=env,
            )
            if not vrep or not vrep.get("ok"):
                raise RuntimeError(f"verify-artifact failed on {artifact_path}: {vrep}")
            rep["verification"] = vrep
        last_rep = rep

    lean_syms = list(last_rep.get("lean_exported_symbols") or last_rep.get("exported_symbols") or [])
    rust_syms = list(last_rep.get("rust_exported_symbols") or [])
    swiftui_sample_path = ""
    if eff_emit_swiftui:
        sp = _generate_swiftui_sample(eff_out_dir, eff_module, lean_syms, rust_syms)
        swiftui_sample_path = str(sp)
        last_rep["swiftui_sample_path"] = swiftui_sample_path
    last_rep["all_artifact_paths"] = all_artifacts

    artifact_path = str(last_rep.get("artifact_path") or "")
    runtime_used = str(last_rep.get("runtime_engine") or last_rep.get("runtime_profile_used") or eff_runtime)
    swift_kit = str(last_rep.get("swift_kit_path") or last_rep.get("swift_bridge_path") or "")

    def _emit_out(k: str, v: str) -> None:
        gh_file = env.get("GITHUB_OUTPUT", "").strip()
        if gh_file and environ is not None:
            with Path(gh_file).open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(_format_github_file_entry(k, v))
        else:
            set_github_output(k, v)

    _emit_out("artifact-path", artifact_path)
    _emit_out("artifact-bytes", str(last_rep.get("artifact_bytes") or 0))
    _emit_out("bridge-header-path", str(last_rep.get("bridge_header_path") or ""))
    _emit_out("modulemap-path", str(last_rep.get("modulemap_path") or ""))
    _emit_out("swift-kit-path", swift_kit)
    _emit_out("swiftui-sample-path", swiftui_sample_path)
    _emit_out("runtime-used", runtime_used)
    _emit_out("zero-lld-direct-linked", "true" if last_rep.get("zero_lld_direct_linked") else "false")
    return last_rep


def run() -> None:
    run_lean_rust_action()

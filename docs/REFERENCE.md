# Complete Reference: Actions, CLI, Five Hosts, Ecosystems & Production Delivery

[Back to README](../README.md) · [简体中文 README](../README.zh-CN.md) · [Engineering Notes & Artifact Ledger](ENGINEERING-NOTES.md) · [Changelog](../CHANGELOG.md)

This single reference covers every GitHub Action entrypoint (root `action.yml` + 15 sub-actions under `actions/`, current floating tag `@v3` with `@v2` frozen on `v2.1.x` 14-action LTS and `@v1` on `v1.8.x`), local CLI (`apple-cross` / `macos-cross`) and pure-Rust `apple-cross-core` subcommands, all **5 non-Mac host platforms (6 execution environments including Windows Native & WSL2)**: `Linux`, `Windows (Native NTFS & WSL2)`, `Android Termux`, `HarmonyOS 7 PC & Phone`, and dual-track `📱 iOS/iPadOS a-Shell`, multi-ecosystem zero-Mac build flows, and optional Tier 1/Tier 2 production signing, provisioning, notarization, TestFlight upload, and unconditional secret shredding.

---

## 1. GitHub Actions Overview (16 Actions Total, `@v3`)

All actions run on **`runs.using: "node24"`** with **zero npm dependencies** and unconditional teardown scrubbing (`dist/post.mjs` or `dist/cleanup-post.mjs`). Floating tag **`@v3`** targets `v3.0.0+` (all 16 Actions; **`@v2`** remains frozen at `v2.1.1` for 14-action LTS compatibility, and **`@v1`** for `v1.8.x`).

| Action Entrypoint | Role |
| --- | --- |
| `ShintoKosei/apple-cross-action@v3` | All-in-one root action: `setup` -> optional `build-command` -> optional `package` (`action.yml`) |
| `ShintoKosei/apple-cross-action/actions/setup@v3` | Stage 5-OS Apple SDK (`schema=40` / `skip-sdk` / `minimal-stubs`), Rust `apple-cross-core`, LLVM/Swift/Go/Zig wrappers, `rcodesign`, `nsh`, `brew-deps` |
| `ShintoKosei/apple-cross-action/actions/setup-kotlin-native@v3` | Linux `x86_64` Kotlin/Native bytecode overlay (`LINUX_X64`, Kotlin `2.5.0` / CMP `1.13.0`) |
| `ShintoKosei/apple-cross-action/actions/build-xcodeproj@v3` | Zero-secret pure SwiftUI `.xcodeproj` / `.xcworkspace` / `Package.swift` direct compiler -> `.ipa`/`.tipa`/`.dmg` |
| `ShintoKosei/apple-cross-action/actions/build-flutter-ios@v3` | Zero-Mac Flutter iOS compiler (out-of-the-box Release/Profile AOT `gen_snapshot` or Debug JIT, Dart Native Assets `hook/build.dart` `code_assets`, iOS 26+ multi-file SwiftUI hybrid host, SwiftPM, podspec, Cargokit Rust FFI) -> `.ipa` |
| `ShintoKosei/apple-cross-action/actions/build-rn-ios@v3` | Zero-Mac React Native / Expo iOS compiler (Metro/Expo + Hermes `.hbc` + `React-Core-prebuilt` XCFrameworks + `RCTAppDelegate` + icon font aliases) -> `.ipa` |
| `ShintoKosei/apple-cross-action/actions/build-unity-apple@v3` | Zero-Mac Unity `StandaloneOSX` (`.app` -> Hardened Runtime `.dmg`) & `Unity-iPhone` IL2CPP export -> `.ipa` |
| `ShintoKosei/apple-cross-action/actions/build-lean-rust@v3` | Decoupled `Lean 4 + #![no_std] SIMD Rust` zero-copy fusion builder (`arch: arm64\|x86_64\|universal`, `runtime-profile: auto\|turbo\|nano\|none`, `stack: lean-rust\|lean-only\|rust-only`) -> `.xcframework` / `.dylib` / `.framework` / `.dmg` / `.ipa` + SwiftUI sample |
| `ShintoKosei/apple-cross-action/actions/build-polyglot@v3` | Ordered 30-language (+ Wasm2C) polyglot Apple builder (`lang: moonbit\|nim\|odin\|lua\|mruby\|scala\|elixir\|haskell\|ocaml\|fortran`) -> signed `Universal2 .dmg` / Flat `.pkg` / iOS `.ipa` / `.dylib` / `.framework` |
| `ShintoKosei/apple-cross-action/actions/package@v3` | Package, strip, sign, notarize, and verify macOS `.app`, plugins (`.vst3`/`.clap`/`.component`), `.framework`, standalone CLI `binary`, `UDZO` `.dmg`, Flat `.pkg`, `.xcframework.zip`, `.dSYM.zip`, Homebrew Cask/Formula, and `.app.tar.gz` updaters |
| `ShintoKosei/apple-cross-action/actions/package-ipa@v3` | Assemble, strip, align, stage opaque RGB SpringBoard icons (`CFBundleIcons`), bottom-up sign, and verify iOS `.ipa` / `.tipa` + AltStore/SideStore JSON |
| `ShintoKosei/apple-cross-action/actions/package-miniapp@v3` | Package H5/WebView, FinClip (`FinApplet.xcframework`, bring-your-own commercial SDK), or DCloud `uni-app` offline SDK -> `.ipa`/`.tipa` & optional `.dmg` |
| `ShintoKosei/apple-cross-action/actions/provision@v3` | Zero-Keychain App Store Connect API v1 provisioning profile fetch/create & entitlement whitelist alignment |
| `ShintoKosei/apple-cross-action/actions/upload-testflight@v3` | Pure-HTTPS concurrent chunked App Store Connect `v1/buildUploads` + `v1/buildUploadFiles` uploader for iOS `.ipa` & macOS `.pkg` |
| `ShintoKosei/apple-cross-action/actions/verify@v3` | Zero-SDK structural, Mach-O, `stroff % 8 == 0`, `@rpath`, Entitlements, Anti-Stub Authentic UI, `.dmg`, `.pkg`, and `.xcframework` verifier |
| `ShintoKosei/apple-cross-action/actions/cleanup-guard@v3` | Zero-dep `node24` unconditional secret overwrite-shredder (`.p12`/`.p8`/`.mobileprovision`/`.key`/`.pem`/`.pass`) & transient dir cleaner (`post-if: "always()"`) |

---

## 2. Inputs, Outputs & Environment Controls

### 2.1 Root Action (`action.yml`) & `actions/setup@v3`

| Input | Default | Description |
| --- | --- | --- |
| `accept-apple-sdk-license` | `"false"` | Fail-closed confirmation of the Apple Xcode and Apple SDKs Agreement before downloading Apple CLT SDK components. |
| `skip-sdk` | `"false"` | `<1s` fast path bypassing Apple SDK staging for sign/package/verify-only jobs (zero Apple CDN fetch; license gate exempt when no Apple download occurs). |
| `sdk-mode` | `"full"` | `"full"` (Apple CLT `MacOSX.sdk` + 5-OS synthesis) or `"minimal-stubs"` (Clean-Room zero-CDN minimal symbol stubs for fast offline/CI checks). |
| `sdk-archive-url` / `sdk-archive-sha256` | `""` | Optional HTTPS URL (and pinned SHA-256) to a user-provided `.tar.gz`/`.tar.xz`/`.tar.zst` macOS SDK archive (still enforces license gate). |
| `local-sdk-path` / `sdk-cache-dir` | `""` | Pre-staged local `MacOSX*.sdk` directory or persistent cache directory (`sdk-v2/` namespaced) for cross-job reuse. |
| `sdk-major-version` / `deployment-target` | `""` (resolves to `"latest-universal"`) / `"13.0"` | Apple Software Update CLT selector and `MACOSX_DEPLOYMENT_TARGET` (raised to `14.0` when `install-nsh: "true"` or `nsh.json` is detected). |
| `enable-ios` / `ios-deployment-target` | `"false"` / `"16.0"` | Synthesize zero-Xcode `iPhoneOS.sdk` & `iPhoneSimulator.sdk` (`schema=40`) and export `ios-arm64-*` toolchains. |
| `enable-watchos` / `enable-tvos` / `enable-visionos` / `enable-all-apple-sdks` | `"false"` | Synthesize `WatchOS` (`10.0`), `AppleTVOS` (`17.0`), `XROS` (`2.0`) + Simulators (or all 5 OS families in one step). Generated iOS `27.2+` WidgetKit `.appex` extensions and audio/video bundles natively support **Apple HomeView** with zero additional SDK required. |
| `mirror-profile` / `brew-deps` | `"auto"` / `""` | `"auto"` or `"cn"` mirrors; comma-separated Homebrew Core formulas staged from GHCR macOS bottles (`BREW_SYSROOT_{ARM64,X86_64}`). |
| `install-swift` / `swift-version` | `"false"` / `""` | Install matching `swift.org` toolchain + Darwin SDK bundle (`swift-version` auto-inferred from SDK `.swiftinterface` when omitted). |
| `install-nsh` / `nsh-version` / `install-codesign-shim` / `work-dir` | `"false"` / `""` / `"true"` / `""` | Optional Native Shell (`nsh.dev`), cross-platform `codesign` shim, and auto-scrubbed working directory. |

- **Setup Outputs**: `sdk-path`, `clang-rt-path`, `cmake-toolchain-{arm64,x64,ios-arm64}`, `meson-cross-{arm64,x64,ios-arm64}`, `rcodesign-path`, `dmg-path`, `nsh-path`, `codesign-shim-path`, `ios-sdk-path`, `ios-simulator-sdk-path`, `clang-rt-ios-path`, `watchos-sdk-path`, `tvos-sdk-path`, `visionos-sdk-path`.
- **Key Environment Exports & Controls**:
  - `install_name_tool` & `otool` (`GITHUB_PATH` / `bin_dir`, `v3.0.1+` Issue #3): Automatically staged on Linux, Windows (`install_name_tool.exe`, `otool.exe`, `lipo.exe` with `ReparsePoint == 0`), Termux, and HarmonyOS 7 (with `llvm-objcopy` / `llvm-objdump` `argv[0]` multicall fallback and zero bare GNU `ar`/`strip`/`ranlib`/`nm` shadowing) for out-of-the-box `vcpkg` (`arm64-osx`, `x64-osx`, `arm64-ios`) post-build `@rpath` fixups.
  - `ZIG_MACOS_SDK_ARGS` / `ZIG_IOS_SDK_ARGS` (legacy glued form) and `ZIG_CC_MACOS_SDK_ARGS` / `ZIG_CC_IOS_SDK_ARGS` (space-separated `-iframework <dir> -F <dir> -L <dir>` for Zig `0.14` `zig cc`).
  - `APPLE_CROSS_AUTO_PCH=0`: Disable Wave-0 Automatic Multi-PCH header closure clustering (enabled by default).
  - `APPLE_CROSS_FLAT_SDK=1`: Force zero-symlink flattened SDK materialization (default on Windows NTFS).
  - `APPLE_CROSS_SYNTH_WORKERS=<N>`: Override multi-SDK synthesis worker count.
  - `APPLE_CROSS_HARMONYOS=1` / `APPLE_CROSS_ASHELL=1` / `ASHELL_WASI_ENGINE=wasmkit` / `APPLE_CROSS_HOST_OVERRIDE=<host>`: Explicit host/runtime controls for HarmonyOS 7 and iOS/iPadOS `a-Shell`.

### 2.2 `actions/package@v3` (macOS `.app`, Plugins, CLI `binary`, `.dmg`, `.pkg`, `.xcframework`)

| Input | Default | Description |
| --- | --- | --- |
| `app-name` / `bundle-id` / `version` / `short-version` / `min-macos-version` | required / `"1.0.0"` / `""` / `"13.0"` | Display/bundle name, `CFBundleIdentifier`, versions, and `LSMinimumSystemVersion`. |
| `bundle-type` / `bundle-extension` | `"app"` / `""` | `"app"` (`.app`), `"plugin"` (`.vst3`/`.clap`/`.component`/`.plugin`/`.driver`/`.bundle`), `"framework"` (`.framework`), or **`"binary"`** (standalone signed CLI Mach-O). |
| `arm64-binary` / `x64-binary` / `universal` / `app-bundle` | `""` / `""` / `"false"` / `""` | Native binaries (split thin `.dmg` default; `universal: "true"` merges via `llvm-lipo`) or pre-built `.app` (Electron 4-Helper auto-detection + virtual `0o120777` `.framework` symlinks, Unity, Godot 4, Avalonia). |
| `jvm-jars-dir` / `main-class` / `main-jar` / `jdk-version` / `jdk-modules` / `jvm-options` / `jvm-arch` | `""` / `"21"` / `"arm64"` | Self-contained `jlink` Temurin macOS JDK bundle + native `JLI_Launch` Mach-O launcher (zero-symlink on NTFS). |
| `icon-path` / `info-plist-path` / `info-plist-extra` / `resources-dir` / `frameworks-dir` | `""` | `.png`/`.icns` (automatically populates `CFBundleIconFile = "AppIcon"` when missing), custom `Info.plist`, extra JSON or `KEY=VALUE` lines, resources, and frameworks. |
| `strip-symbols` / `extract-dsym` / `check-linkage` | `"true"` / `"false"` / `"true"` | `llvm-strip -x`, pre-strip `.dSYM.zip` extraction, headerpad reclamation (Zig `x86_64`), and post-sign linkage & alignment audit. |
| `codesign-identity` / `p12-file` / `p12-base64` / `p12-password` / `cert-sha1` / `windows-cert-thumbprint` / `entitlements-path` | `"adhoc"` / `""` | Zero-secret pure-Rust `codesign` (default `adhoc`) or `.p12` / Windows `CurrentUser\My` formal signing (`cert-sha1` selects an identity from multi-identity `.p12`). |
| `notarize` / `notary-submission-id` / `channels` / `app-store-connect-*` | `"false"` / `""` | Apple Notary + staple (`notary-submission-id` resumes wait/staple without re-uploading), single-build dual-channel `"app-store,developer-id"`, and ASC API credentials (`APPSTORE_*` aliases accepted). |
| `build-dmg` / `dmg-out` / `build-pkg` / `pkg-install-location` / `pkg-scripts-dir` / `installer-p12-*` | `"true"` / `""` / `"false"` / `"/Applications"` | Parallel `zlib-rs` SIMD `UDZO` `.dmg` and Apple Flat `.pkg` controls. |
| `build-xcframework` / `xcframework-name` / `xcframework-slices` / `xcframework-headers` / `xcframework-modulemap` | `"false"` / `""` | Pure-Linux multi-slice `.xcframework.zip` + SwiftPM checksum (`xcframework-slices` accepts per-slice `;headers=<dir>;modulemap=<file>`). |
| `generate-homebrew` / `homebrew-url-{arm64,x64}` / `homebrew-homepage` / `homebrew-desc` / `build-updater-archive` | `"false"` / `""` | Homebrew Cask/Formula `.rb` and post-signing `.app.tar.gz` updater archive. |

- **Outputs**: `app-path`, `app-paths`, `dmg-paths`, `dmg-arm64-path`, `dmg-x64-path`, `dmg-universal-path`, `dsym-paths`, `pkg-paths`, `xcframework-path`, `xcframework-checksum`, `homebrew-path`, `updater-archive-paths`.

### 2.3 `actions/package-ipa@v3` (iOS `.ipa` / `.tipa`)

| Input | Default | Description |
| --- | --- | --- |
| `app-name` / `bundle-id` / `display-name` / `version` / `short-version` / `min-ios-version` | required / `"1"` / `"1.0.0"` / `"16.0"` | Flat iOS `.app` metadata. |
| `arm64-binary` / `app-bundle` / `icon-path` / `info-plist-path` / `info-plist-extra` / `privacy-manifest-path` | `""` | Executable or pre-assembled `.app`, icon (`.png`/`.icns`/`.webp`/`.jpg`/`.appiconset` auto-staged as opaque RGB `@2x`/`@3x` + `CFBundleIcons`), `Info.plist` + JSON/`KEY=VALUE` extras, and `PrivacyInfo.xcprivacy`. |
| `allow-local-networking` / `scene-delegate-class` | `"false"` / `""` | Injects `NSAppTransportSecurity.NSAllowsLocalNetworking = true`; pure-UIKit apps auto-bridge lossless `__AppleCrossSceneBridgeDelegate` with full-bleed `WKWebView`/`GodotView` sync. |
| `resources-dir` / `frameworks-dir` / `bundles-dir` | `""` | Resources, dynamic/static `.framework`/`.xcframework`/`.dylib`, and `.bundle` assets. |
| `codesign-identity` / `p12-*` / `cert-sha1` / `windows-cert-thumbprint` / `mobileprovision-*` / `entitlements-path` / `preserve-raw-entitlements` | `"adhoc"` / `""` / `"false"` | Bottom-up signing for main `.app`, nested `.framework`s, and `.appex` extensions (auto-expands `$(AppIdentifierPrefix)`/`$(CFBundleIdentifier)` & sanitizes entitlements unless `preserve-raw-entitlements: "true"`). |
| `package-format` / `output-dir` / `ipa-out` / `check-linkage` / `altstore-source-out` | `"ipa"` / `"dist-ios"` / `""` / `"true"` / `""` | Emit `.ipa`, `.tipa`, or `"both"` + AltStore/SideStore JSON feed. |

- **Outputs**: `app-path`, `ipa-path`, `tipa-path`, `dsym-paths`, `altstore-source-path`.

### 2.4 `actions/verify@v3` (Zero-SDK Structural & Anti-Stub Gate)

| Input | Default | Description |
| --- | --- | --- |
| `path` / `arches` | required / `""` | Target Mach-O, `.app`/plugin/framework, `.ipa`/`.tipa`, `.dmg`, Flat `.pkg`, or `.xcframework(.zip)`; expected architectures (`arm64`, `x86_64`, `arm64,x86_64`, `universal`). |
| `require-signed` / `check-linkage` / `check-nested` / `entitlements-path` | `"true"` / `"true"` / `"true"` / `""` | Enforce `LC_CODE_SIGNATURE` SuperBlob, `@rpath` closure + 32 non-macOS framework guard, `LC_SYMTAB.stroff % 8 == 0`, nested binary recursion, and embedded `CSSLOT_ENTITLEMENTS` (`0xFADE7171`). |
| `require-authentic-ui` / `ui-stack` / `min-bytes` / `ui-tree-path` | `"false"` / `"auto"` / `""` / `""` | Anti-stub UI authenticity gate (`auto`, `flutter`, `rn`, `expo`, `kmp`, `swiftui`, `uikit`, `dioxus`), payload byte floor (`>= 6 MiB` RN/Expo, `>= 4 MiB` KMP SwiftUI), and optional runtime UI-tree JSON verification. |

### 2.5 Dedicated Builder, Provisioning, TestFlight & Cleanup Sub-Actions

- **`actions/build-flutter-ios@v3`**: `project-dir`, `flutter-sdk`, `build-mode` (`"release"` | `"profile"` | `"debug"`), `target` (`"lib/main.dart"`), `app-name`, `bundle-id`, `version`, `short-version`, `min-ios-version` (`"16.0"`), `ios-gen-snapshot` (or CLI `--gen-snapshot-bin`), `gen-snapshot-url`, `gen-snapshot-sha256`, `gen-snapshot-repo` (`""` — defaults at runtime to `ShintoKosei/flutter-ios-gen-snapshot` with fallback to `ShintoKosei/apple-cross-action` + ARM64 `ikernel` auto-thinning), `enable-native-assets` (`"true"`), `auto-build-gen-snapshot` (`"auto"`), `flutter-storage-base-url`, `tool-cache-dir`, `dart-defines`, `tree-shake-icons`, `strip-symbols`, signing inputs, `output-dir`, `ipa-out`, `check-linkage`. Outputs: `ipa-path`, `app-path`, `engine-version`, `build-mode`, `flutter-xcframework-path`, `app-framework-path`, `plugins-count`, `native-assets-count`.
- **`actions/build-rn-ios@v3`**: `project-dir`, `entry-file`, `app-name`, `bundle-id`, `version`, `short-version`, `min-ios-version`, `build-mode` (`"release"` | `"debug"`), `react-native-version`, `hermes-version`, `hermesc-path`, `allow-hermesc-source-build` (`"true"` — builds MIT `facebook/hermes` on ARM64 Linux/Termux), `prebuilt-xcframeworks-dir`, `prebuilt-manifest-json`, `tool-cache-dir`, `skip-js-bundle`, `js-bundle-path`, `strip-symbols`, signing inputs, `output-dir`, `ipa-out`, `check-linkage`. Outputs: `ipa-path`, `app-path`, `js-bundle-path`, `hermesc-path`, `react-xcframework-dir`.
- **`actions/build-unity-apple@v3`**: `platform` (`"ios"` | `"macos"`), `project-dir`, `app-name`, `bundle-id`, `version`, `short-version`, `min-macos-version`, `min-ios-version`, `jobs`, `use-pch`, `strip-symbols`, signing inputs, `entitlements-path`, `preserve-raw-entitlements`, `output-dir`, `dmg-out`, `ipa-out`, `check-linkage`. Outputs: `app-path`, `dmg-path`, `ipa-path`, `entitlements-path`, `compiled-units`.
- **`actions/build-xcodeproj@v3`**: `project-path`, `workspace-path`, `package-path`, `scheme`, `target`, `configuration`, `platform` (`ios`/`macos`/`watchos`/`tvos`/`visionos`), `arch`, `bundle-id`, `version`, `short-version`, `deployment-target`, `scene-delegate-class`, `allow-skip-proprietary-assets`, signing inputs, `output-dir`, `ipa-out`, `create-tipa`, `dmg-out`, `altstore-source-out`, `check-linkage`. Outputs: `binary-path`, `app-path`, `ipa-path`, `tipa-path`, `dmg-path`, `altstore-source-path`.
- **`actions/setup-kotlin-native@v3`**: `kotlin-version` (`"2.5.0"`), `compose-version`, `targets` (`"macos_arm64"`), `konan-data-dir`, `sdk-path`, `ios-sdk-path`, `ios-simulator-sdk-path`, `mirror-profile`. Outputs: `init-script`, `gradle-args`, `konan-dir`, `overlay-repo`.
- **`actions/package-miniapp@v3`**: `engine` (`"webview"` | `"finclip"` *(bring-your-own commercial SDK)* | `"uniapp"`), `app-name`, `bundle-id`, `www-dir`, `respect-safe-area`, `build-macos-dmg`, FinClip/uni-app inputs, signing & AltStore inputs. Outputs: `app-path`, `ipa-path`, `tipa-path`, `dmg-arm64-path`, `altstore-source-path`.
- **`actions/provision@v3`**: `bundle-id`, ASC credentials (`APPSTORE_*` aliases supported), `profile-type` (`IOS_APP_STORE`, `IOS_APP_DEVELOPMENT`, `IOS_APP_ADHOC`, `MAC_APP_STORE`, `MAC_APP_DIRECT`), `profile-name`, `certificate-type`, `device-udid`, `device-name`, `p12-password`, `reuse-existing-profile`, `create-certificate`, `entitlements-in`, `entitlements-out`, `preserve-raw-entitlements`, `output-dir`. Outputs: `mobileprovision-path`, `entitlements-path`, `team-id`, `profile-uuid`, `profile-name`, `p12-path`, `certificate-id`.
- **`actions/upload-testflight@v3`**: `artifact-path` (`.ipa` or `.pkg`), `platform` (`auto`/`IOS`/`MAC_OS`), `app-id`, `bundle-id`, `short-version`, `build-number`, `auto-build-number`, `upload-id` (resumable), ASC credentials, `concurrency` (`"4"`), `max-retries` (`"5"`), `wait-for-processing`, `poll-timeout-seconds`, `poll-interval-seconds`, `testflight-groups`, `whats-new`, `locale`. Outputs: `upload-id`, `upload-file-id`, `build-id`, `build-number`, `processing-state`, `platform`, `sha256`, `testflight-groups-attached`.
- **`actions/cleanup-guard@v3`**: `secret-paths`, `transient-dirs`, `scrub-manifest-path`, `shred-passes` (`"1"` cryptographic random pass + final zero pass + `fsyncSync` + `ftruncateSync` + `unlinkSync`). Outputs: `manifest-path`, `registered-secret-count`, `registered-transient-count`.

---

## 3. Local CLI (`apple-cross`) & Pure-Rust `apple-cross-core` CLI

### 3.1 Unified Local CLI (`./bin/apple-cross` & `.\bin\apple-cross.ps1 [--native]`)

`bin/macos-cross*` aliases are retained for 100% backward compatibility.

| Subcommand | Description |
| --- | --- |
| `setup` / `env` / `build` / `doctor` | Stage/reuse persistent local cache, print shell exports (`bash`/`powershell`), run commands under cross env, or emit host/Rust/TLS diagnostics (`--json`, `--github-annotations`). |
| `package` / `package-ipa` / `miniapp` | Package macOS `.app`/`.dmg`/`.pkg`/`.xcframework`/`binary`, iOS `.ipa`/`.tipa`, or H5/FinClip/uni-app bundles. |
| `xcodebuild` (`build-xcodeproj`) / `build-swiftpm` | Direct `.xcodeproj`/`.xcworkspace`/`Package.swift` compilation to `.ipa`/`.tipa`/`.dmg`. |
| `build-flutter-ios` / `build-rn-ios` / `build-unity-apple` | Dedicated zero-Mac Flutter, React Native/Expo, and Unity Apple builders (same engine as the sub-actions). |
| `build-godot-apple` / `build-tauri-ios` / `build-polyglot` | Headless Godot 4, Tauri v2, and 30-language (+ Wasm2C) polyglot builder (`moonbit`, `nim`, `odin`, `lua`, `mruby`, `scala`, `elixir`, `haskell`, `ocaml`, `fortran`). |
| `ashell-wasi` / `ashell-relay-init` | iOS/iPadOS `a-Shell` WASI driver and one-command `~/Documents/.relay.json` (`0o600`) generator. |
| `provision` / `upload-testflight` / `sideload` | ASC API v1 provisioning, concurrent chunked TestFlight uploads, and SideStore/AltStore/USB-WiFi sideloading. |
| `verify` / `extract-tbd` / `deploy-idroid` / `remote-test` | Zero-SDK verification (`--require-authentic-ui`, `--ui-stack`, `--min-bytes`), Clean-Room TBD v4 extraction, local `iDroid` staging, and remote E2E dispatch. |

### 3.2 `apple-cross-core` Three-Target Build & CLI Subcommands (`rustc >= 1.85.0`, Zero C Deps)

All flags below are verified directly against `crates/apple-cross-core/src/main.rs`, `crates/apple-cross-core/src/bundle_pipeline.rs`, `crates/apple-cross-core/subcrates/core-sdk/src/auto_pch.rs`, `crates/apple-cross-core/subcrates/core-sdk/src/gpu_cc.rs`, `crates/apple-cross-core/subcrates/core-macho/src/gpu_runtime.rs`, `crates/apple-cross-core/subcrates/core-macho/src/gpu_kernels.rs`, and `crates/apple-cross-core/subcrates/core-archive/src/dmg_pack.rs` (`22` functional subcommands + `codesign-adhoc` alias + `version`; 5-member workspace with `default-members` and `.cargo/config.toml` `+simd128`):

```bash
# 1. Native host build (Linux / Windows Native & WSL2 / Android Termux / HarmonyOS 7)
cargo build --release --manifest-path crates/apple-cross-core/Cargo.toml

# 2. WASI Preview 1 build with SIMD128 (enabled by default in crates/apple-cross-core/.cargo/config.toml)
RUSTFLAGS="-C target-feature=+simd128" cargo build --release --target wasm32-wasip1 --manifest-path crates/apple-cross-core/Cargo.toml

# 3. Native iOS ARM64 Mach-O build (jailbroken OpenSSH / Procursus & container native mode)
cargo build --release --target aarch64-apple-ios --manifest-path crates/apple-cross-core/Cargo.toml

# Full 5-member workspace test suite
cargo test --workspace --release --locked --manifest-path crates/apple-cross-core/Cargo.toml

# Core CLI subcommands (JSON stdout)
apple-cross-core version
apple-cross-core doctor [--project-dir <dir>] [--github-annotations] [--json]
apple-cross-core synth-sdks --macos-sdk <MacOSX.sdk> --output-dir <out_dir> [--platforms <csv>] [--flat|--symlinks] [--threads <n>]
apple-cross-core driver <stem> [--config <json>] -- <args...>
apple-cross-core macho-align [--check-only] <path...>
apple-cross-core macho-verify [--require-codesign|--no-require-codesign] [--strict-codesign] [--arch <csv>] [--platform <csv>] [--require-authentic-ui --ui-stack <stack>] <path...>
apple-cross-core codesign <target_path> [--identifier <id>] [--entitlements-xml-file <plist>] [--ext-entitlements <name.appex=plist>] [--hardened-runtime] [--deep]
apple-cross-core plan-pch --spec <plan-pch.json | ->
apple-cross-core dmg-pack --app-bundle <App.app> --output <out.dmg> [--volume-name <name>] [--level 6] [--threads <n>]
apple-cross-core bundle-pipeline --spec <bundle-pipeline.json | -> [--threads <n>]
apple-cross-core gpu-probe [--gpu-backend auto|cuda|vulkan|metal|cpu]
apple-cross-core gpu-bench [--gpu-backend auto|cuda|vulkan|metal|cpu] [--tu-count 64] [--macho-mb 16]
apple-cross-core gpu-compile --input <src.c|src.m> --output <out.o> [--platform macos|ios|tvos|watchos|xros] [--deployment-target 16.0] [--gpu-backend auto|cuda|vulkan|metal|cpu]
apple-cross-core gpu-swift-scan --inputs <dir_or_swift_files> [--gpu-backend auto|cuda|vulkan|metal|cpu]
apple-cross-core gpu-hybrid-compile --spec <hybrid-compile.json | -> [--threads <n>]
apple-cross-core gpu-mega-compile --spec <mega-compile.json> [--daemon] [--threads <n>]
apple-cross-core gpu-prelink --input <a.o> [--input <b.o> ...] --output <merged.o> [--gpu-backend auto] [--daemon]
apple-cross-core gpu-direct-link --input <a.o> [--input <b.o> ...] --output <exe> [--platform macos] [--deployment-target 15.0] [--codesign] [--daemon]
apple-cross-core gpu-build-project --spec <project.json> [--ab-compare | --gpu on|off] [--direct-link] [--daemon]
apple-cross-core gpu-daemon <start|status|ping|hibernate|clear-cache|stop> [--gpu-backend auto]
apple-cross-core sdk-symtab --sdk-root <path-to-.sdk> [--output <symtab.json>] [--max-headers 512]
apple-cross-core lsp-bsp --project-dir <dir> [--sdk-root <sdk>] [--platform ios] [--deployment-target 17.0]
apple-cross-core shader-compile --chain <glsl-to-spirv|hlsl-to-spirv|spirv-to-msl|msl-to-air|air-to-metallib|cuda-to-ptx> --input <in> --output <out>
apple-cross-core shader-matrix [--run-self-test] [--builtin-only]
apple-cross-core icon-gen --mode <icns|ios|png> --input <src.png> --output <dst> [--size <px>] [--opaque-rgb]
apple-cross-core car-compile --xcassets <Assets.xcassets> --output-dir <dir> [--platform ios] [--swift-symbols-out <Sym.swift>]
apple-cross-core pkg-pack --source <App.app> --output <out.pkg> [--bundle-id <id>] [--version <v>] [--product-archive]
apple-cross-core xcframework-pack --output <Out.xcframework> [--headers <dir>] --slice <platform[:variant]=binary>...
apple-cross-core verify-artifact <path.dmg|path.ipa|path.pkg|App.app> [--no-require-signed] [--require-authentic-ui]
apple-cross-core build-lean --project-dir <dir> --output-dir <dir> [--module-name <Name>] [--platform macos|ios|tvos|watchos|xros] [--output-format staticlib|executable|dmg|ipa]
apple-cross-core polyglot-build [--list-languages] --lang <moonbit|nim|odin|lua|mruby|scala|elixir|haskell|ocaml|fortran> --project-dir <dir> --output-dir <dir> [--platform macos|ios] [--arch arm64|x86_64|universal] [--output-format dmg|pkg|ipa|dylib|framework]
apple-cross-core asc-jwt --key-id <KID> --issuer-id <ISS> (--private-key-file <AuthKey.p8> | --private-key-base64 <b64>) [--audience appstoreconnect-v1] [--ttl 1140]
apple-cross-core udzo-compress --input <raw.iso> --output <out.dmg> [--volume-name <name>] [--level 6] [--threads <n>]
apple-cross-core zip-pack --input <app_dir> --output <out.zip> [--prefix <pfx>] [--restore-framework-symlinks]
apple-cross-core framework-symlinks --root <app_dir>
apple-cross-core entitlements-sanitize --input <in.plist> --output <out.plist> [--mode adhoc|profile] [--bundle-id <id>] [--team-id <id>] [--profile <mobileprovision>]
apple-cross-core certs-inspect --p12 <bundle.p12> [--password-file <pass.txt>]
apple-cross-core cache-gc --cache-dir <dir> [--max-size-gib 20] [--max-unused-days 7] [--dry-run]
apple-cross-core fetch-clt-range --url <https_url> --output <path> [--sha256 <hex>] [--range-start <n>] [--range-end <n>]
```

- `codesign-adhoc` is kept as an exact alias of `codesign`. Built-in pure-Rust `codesign` signs thin 64-bit, Universal2 Fat, and nested `.app`/`.framework`/`.appex` bundles with automatic 8B `stroff` / 16B `LC_CODE_SIGNATURE` alignment, `_CodeSignature/CodeResources` (including virtual `<symlink>` entries on NTFS), and pure-Rust ASN.1 DER entitlements (`0xFADE7172`), eliminating external `rcodesign` downloads for zero-secret ad-hoc signing.

---

## 4. Five Non-Mac Host Platforms (6 Execution Environments Including Windows Native & WSL2)

| Host | Detection & Binary Mode | Key Host-Specific Behavior |
| --- | --- | --- |
| **🐧 Linux (`x86_64` & `arm64`)** | Native ELF (`ubuntu-24.04`, `ubuntu-24.04-arm`, Docker) | Full 5-OS synthesis, Swift 6.4+, LLVM `21->18`, ARM64 `hermesc` auto source-build, `x86_64` KMP (`konanc`). |
| **🪟 Windows (Native NTFS & WSL2)** | **Native (`--native`)**: PE32+ `.exe` drivers + `@args.rsp`; **WSL2 (`ext4`)**: Linux ELF + `sanitize_wsl_path()` | **Native**: zero UAC / zero Developer Mode (`ReparsePoint == 0`, `0` CRLF `.tbd`), `ZIG_CC_MACOS_SDK_ARGS`, `main:` scope auto-prefix for `rcodesign.exe`, Windows `CurrentUser\My` cert store (`windows-cert-thumbprint`), virtual `0o120777` `.framework` symlinks in `.dmg`/`.zip`. **WSL2**: strips Windows `/mnt/*` `PATH` leakage and provides full Linux toolchain parity (Swift 6.4+, ObjC, C++ Metal, KMP, Flutter, RN, Unity, Godot, Electron, Python, `.NET`) with direct Windows drive artifact writeback. |
| **🤖 Android Termux (`aarch64` Bionic)** | Native `aarch64` ELF (`os.link`-guarded) | Termux LLVM 21 + 10 Rust drivers, Go `1.27+` CGO, Swift 6.4 overlay, `schema=40` 8-SDK (`17.59s`–`23.99s` cold / `0.01s` warm), unrooted build (`root` only for local `iDroid` deploy). |
| **🏵️ HarmonyOS 7 PC & Phone (`ohos-musl`)** | Native `uname -s` (`HarmonyOS`/`OpenHarmony`), `/storage/Users/currentUser/.harmonybrew`, `/system/etc/param`, or `APPLE_CROSS_HARMONYOS=1` | **Dynamic `musl` `libc.so` linkage** (strips `-C target-feature=+crt-static`), **8 MiB Rayon thread stacks**, split Harmonybrew `opt/llvm/bin` + `opt/lld/bin` LLVM 19+ discovery overriding legacy `ohos-sdk` LLVM 15, automatic `LD_LIBRARY_PATH` injection, `/proc/mounts` `noexec` auto-relocation, CMake `Platform/HarmonyOS.cmake` guard, pure-Rust `codesign` & `asc-jwt`, and **automatic WASI fallback via `wasmtime`/`iwasm`** on HarmonyOS phones when native LLVM 19+ is absent. |
| **📱 iOS/iPadOS `a-Shell` (Dual-Track)** | **Track A**: `sys.platform == "ios"`, `APP_SANDBOX_CONTAINER_ID`, `ASHELL_ENV`, `APPLE_CROSS_ASHELL=1`; **Track B**: Procursus `/var/jb/usr/bin`, `SSH_CONNECTION`, or `iDroid` `ikernel` | **Track A (Non-Jailbroken App Store WASI)**: `src/ashell_wasi_driver.py` using `ShintoKosei/llvm-apple-wasi` + `apple-cross-core.wasm` in `~/Library/bin/` (`wasm` WebKit JIT with automatic `wasmkit` fallback); **Track B (Jailbroken OpenSSH / Container Native)**: bypasses Wasm sandbox and runs native `aarch64-apple-ios` Mach-O `apple-cross-core` directly. |

### 4.1 iOS / iPadOS `a-Shell` Dual-Track & WASI Driver (`python3 -m src.ashell_wasi_driver`)

Designed specifically for iOS `ios_system` constraints (zero `os.fork`, zero `ProcessPoolExecutor`, zero `#!/bin/sh` wrappers, `lg2` git fallback, `os.path.realpath()` `/private/var/...` pure-LF `@args.rsp`, hard concurrency cap `<= 2` to prevent iOS Jetsam kills):

- **Automatic 2-Step Compile/Link Split**: Splits mixed compile+link invocations into independent single-process WASI calls (`clang-apple.wasm -c` -> `.o`, then `ld64-lld.wasm` -> Mach-O) across all 5 Apple OS families (`macos`, `ios`, `tvos`, `watchos`, `xros` + Simulators), including Godot `.pck` / staticlib linking and `-needed_framework WebKit` preservation under `-dead_strip_dylibs`.
- **Standalone CLI & Relay Setup**:
  ```bash
  apple-cross ashell-relay-init                                    # generates 0o600 ~/Documents/.relay.json
  python3 -m src.ashell_wasi_driver detect
  python3 -m src.ashell_wasi_driver fetch --dest-dir ~/Library/bin --require-core-wasm
  python3 -m src.ashell_wasi_driver synth-sdks --core-wasm ~/Library/bin/apple-cross-core.wasm --macos-sdk ./MacOSX.sdk --output-dir ./sdks --flat
  python3 -m src.ashell_wasi_driver build --target-os ios --sdk-root ./sdks/iPhoneOS.sdk -- main.m -framework UIKit -o MyApp
  python3 -m src.ashell_wasi_driver codesign --core-wasm ~/Library/bin/apple-cross-core.wasm --deep --target MyApp.app
  python3 -m src.ashell_wasi_driver pack --core-wasm ~/Library/bin/apple-cross-core.wasm --mode zip-pack --input MyApp.app --output MyApp.zip
  python3 -m src.ashell_wasi_driver upload-testflight -- --artifact-path MyApp.ipa
  python3 -m src.ashell_wasi_driver relay --url https://<device-ip>:8765 --token "$ASHELL_RELAY_TOKEN" --exec "uname -a"
  ```

---

## 5. Multi-Ecosystem Zero-Mac Build Guides

### 5.1 Flutter iOS (`actions/build-flutter-ios@v3`)

1. Reads `bin/internal/engine.version`, caches Google GCS `Flutter.xcframework` (`ios-release`, `ios-profile`, or `ios` Debug) with zero-symlink extraction and `0o755` permissions.
2. Discovers Pub Workspace `.dart_tool/package_config.json`, generates federated iOS Dart plugin registration (`dart_plugin_registrant.dart` + pre-startup entrypoint wrapper), runs `frontend_server.dart.snapshot` -> `app.dill`, and auto-bundles `MaterialIcons-Regular.otf`, dependency `flutter.fonts` / `flutter.assets` under `packages/<pkg>/...`, `FontManifest.json`, `AssetManifest.json`, and Flutter 3.24+ binary `AssetManifest.bin`.
3. **Out-of-the-Box Release / Profile AOT (`F52`)**: Automatically resolves engine-pinned Linux `x86_64`/`aarch64` or Windows `gen_snapshot` from `ShintoKosei/flutter-ios-gen-snapshot` (falling back to `ShintoKosei/apple-cross-action`, Dual-SHA256 `SHA256SUMS.txt` verified, synced by `src/build_ios_gen_snapshot.py` & `.github/workflows/sync-flutter-gen-snapshot.yml`), or runs Google's official Darwin `gen_snapshot_arm64` directly via auto-staged `ikernel` on `ubuntu-24.04-arm` (auto-thinning Universal2 `0xcafebabe` slices), `darwin-native` on macOS, or `auto-build-gen-snapshot` (`build-mode: "debug"` remains available for instant `kernel_blob.bin` JIT).
4. **Dart Native Assets (`F53`) & iOS 26+ Multi-File SwiftUI Hybrid Host (`F54`)**: Auto-discovers `hook/build.dart` (`package:hooks` + `package:code_assets`) across dependencies and the root app package, injects `aarch64-apple-ios` Cargo/Clang/LLD/`xcrun` env, wraps emitted `CodeAsset`s into `Frameworks/<name>.framework/<name>` (`@rpath/<name>.framework/<name>` + 8B `stroff` alignment), passes `--native-assets` to `frontend_server`, and writes `NativeAssetsManifest.json`; also compiles 25+ recursive `ios/Runner/**/*.swift` files, Pigeon bridges, SwiftPM/`.podspec`/Cargokit plugins, `Localizable.xcstrings`, SVG `Assets.xcassets` (`GeneratedAssetSymbols_*.swift`), and iOS 26 `BGContinuedProcessingTask` (`BackgroundTasks.tbd`), verifying via `ui_stack="flutter"`.

### 5.2 React Native & Expo iOS (`actions/build-rn-ios@v3`)

- Bundles JS/TS via Metro/Expo, compiles `main.jsbundle` -> Hermes `.hbc` (verifying 64-bit big-endian magic `>Q` `0xc61fbc03c103191f`), and auto-builds MIT `facebook/hermes` via CMake (`-DCMAKE_POLICY_VERSION_MINIMUM=3.5`) + Ninja on ARM64 Linux/Termux when npm `hermesc` arch mismatches.
- Stages `React.xcframework`, `ReactNativeDependencies.xcframework`, `ReactNativeHeaders.xcframework`, and `hermes.xcframework`, auto-links `EXPO_VECTOR_ICON_FONT_ALIAS_OBJC` (`UIFont`/`UIFontDescriptor` OpenType `name`-table alias bridge for all 19 `@expo/vector-icons` TTFs), compiles `RCTAppDelegate`, and passes `verify_rn_ipa_authenticity()` (`>= 6 MiB`).

### 5.3 Kotlin Multiplatform (`SwiftExport` & Compose Skiko Metal)

- **`actions/setup-kotlin-native@v3`** unlocks `macos_arm64`, `ios_arm64`, and `ios_simulator_arm64` on Linux `x86_64` / WSL2 (`Kotlin 2.5.0`, `Compose Multiplatform 1.13.0`, `Skiko 0.150.2`, `Gradle 9.9.4`).
- **SwiftExport + Upstream SwiftUI (`PeopleInSpace`)**: Builds `:ios-export:linkSwiftExportBinaryReleaseStaticIosArm64` and compiles upstream SwiftUI with `-package-name Shared -target arm64-apple-ios18.0`.
- **Compose Multiplatform Skiko Metal**: Produces zero-JVM native macOS `.dmg` and iOS `.ipa` (`Kotlin 2.5.0` + `Skiko 0.150.2`).

### 5.4 Swift, ObjC, C/C++ Metal, Zig, Go CGO, Unity, Godot 4, Tauri v2, Bevy, Electron, Java 21, `.NET` & Python

- **Swift (`SwiftPM`) & Objective-C (`AppKit/Cocoa`)**: Cross-compile pure Swift (`macos-{arm64,x64}-swiftc`, targeting `x86_64-apple-macosx14.0` to avoid arm64-only CLT 26 `libswiftCompatibilityPacks.a`) and pure ObjC (`macos-{arm64,x64}-clang -fobjc-arc -fmodules`) into Universal2 `.dmg`s.
- **Zig `0.14` (`ZIG_CC_MACOS_SDK_ARGS`)**: Cross-compile Universal2 macOS binaries on Windows Native (`ReparsePoint == 0`) or Linux; `package_macos.py` automatically reclaims 16B headerpad from empty `LC_FUNCTION_STARTS` for pure-Rust `codesign`.
- **Unity (`actions/build-unity-apple@v3`)**: `platform: "macos"` restores NTFS-lost `0o755` bits + Hardened Runtime JIT entitlements -> `UDZO` `.dmg`; `platform: "ios"` precompiles Objective-C++ PCH (`-c`), compiles IL2CPP C++/ObjC++ in parallel, links `UnityFramework.framework` + `Unity-iPhone`, aligns `stroff % 8 == 0`, and signs `.ipa`.
- **Godot 4 (`apple-cross build-godot-apple`)**: Caches official `godot` CLI + `export_templates.tpz` (zero NTFS symlinks); exports Universal `arm64+x86_64` `.dmg` and portrait native Metal iOS `.ipa` with `libgodot.a` + `MoltenVK.xcframework`, weak `godot_ios_plugins_*` hooks, `-weak_framework MetalFX`, and full-bleed `GDTView`/`GodotView` touch alignment.
- **Tauri v2 (`apple-cross build-tauri-ios`)**: Invokes `cargo rustc --target aarch64-apple-ios --lib --crate-type staticlib` directly (bypassing macOS-only `xcode-script`), links `-Wl,-needed_framework,WebKit`, attaches full-bleed `WKWebView` Scene bridge + `UILaunchScreen: {}`, and signs `.ipa` / macOS `.dmg`.
- **Bevy (Rust Metal)**: Cross-compile macOS Universal2 (`universal: "true"`) and iOS staticlib (`RUSTFLAGS="-A dangerous_implicit_autorefs"` for Bevy `v0.15.3` on Rust `1.94+`).
- **Electron (`v45.8.2`+, Windows NTFS & Linux/WSL2)**: Bottom-up signs `Electron Framework.framework` + all 4 Helper `.app`s with V8 JIT Hardened Runtime entitlements and injects real POSIX `0o120777` virtual framework symlinks inside `.dmg` (Rock Ridge `SL`+`PX`) and `.zip` while keeping NTFS disk `ReparsePoint == 0`.
- **`.NET 9/10/11` NativeAOT (`ilc`) & CocoaPods `:http`**: `src/dotnet_ios_aot_builder.py` runs MSBuild managed IL + pure-LF `@ilc.rsp` + `ld64.lld` (bypassing `NETSDK1147`) and stages vendor `:http` XCFrameworks (e.g. `MobileVLCKit.xcframework`).
- **Audio Plugins (`.clap` / `.vst3` / `.component`)**: Universal2 `MH_BUNDLE` via `actions/package@v3` (`bundle-type: "plugin"`, `build-pkg: "true"`, `pkg-install-location: "/Library/Audio/Plug-Ins/CLAP"`).

---

## 6. Production Signing, Provisioning, Notarization, TestFlight & Cleanup Guard

| Tier | Credentials Required | Capabilities |
| --- | --- | --- |
| **Default (Zero-Secret)** | None (`adhoc` — powered by built-in pure-Rust `apple-cross-core codesign`) | Compile all 5 Apple OS families, align Mach-O, ad-hoc sign, pack `.dmg`/`.pkg`/`.ipa`/`.tipa`/`.xcframework`, verify & container-test |
| **Tier 1 (Certificates)** | `.p12` (+ password or Windows `CurrentUser\My` `windows-cert-thumbprint`) + optional `.mobileprovision` | Formal Developer ID / Apple Distribution / Ad-Hoc / Development signing, multi-identity `cert-sha1` selection (`certs-inspect`), physical iPhone install, Gatekeeper-ready bundles |
| **Tier 2 (ASC API `.p8`)** | App Store Connect Key ID, Issuer UUID, `.p8` Private Key (`APPSTORE_*` aliases supported) | Pure-Rust ES256 JWT (`apple-cross-core asc-jwt`, zero `openssl`/`cryptography` C ext), zero-Keychain provisioning (`actions/provision@v3`), outer `.dmg` signing + resumable Apple Notarization (`notary-submission-id`), dual-channel `channels: "app-store,developer-id"`, concurrent chunked TestFlight/App Store uploads (`actions/upload-testflight@v3`, `v1/buildUploads` + `auto-build-number`), and unconditional `node24` overwrite-shredding (`actions/cleanup-guard@v3`) |

> Every `APPSTORE_*` secret is masked via `::add-mask::`, passed via `0o700` dir + `0o600` `--p12-password-file` (never plaintext CLI args), and overwrite-shredded (cryptographic random pass + zero pass + `fsyncSync` + `ftruncateSync(0)` + `unlinkSync`) by `actions/cleanup-guard@v3` (`post-if: "always()"`), refusing to touch filesystem roots, `$HOME`, `$GITHUB_WORKSPACE`, ancestor directories, or `$RUNNER_TEMP`.

### Unified GPU & Mobile UMA Compiler (`CUDA` / `Vulkan` / `Apple Metal`), Zero-`lld` Direct Linker & Clean-Room Tooling (`v3.0.1`, `55` Subcommands, Lean 4 & Zero-Drain Power Gating)

- `crates/apple-cross-core/subcrates/core-macho/src/gpu_kernels.rs` & `crates/apple-cross-core/subcrates/core-macho/src/gpu_runtime.rs`: **7 zero-`nvcc` hardware compute kernels** across **3 native GPU runtimes** (`PTX64 sm_75` CUDA, `Vulkan 1.0 SPIR-V` including Android Termux `termux-vulkan` & HarmonyOS 7 `harmonyos-vulkan` `0x07` Unified-Memory Zero-Copy + `$APPLE_CROSS_VULKAN_LIB` / Turnip ICD auto-discovery, and zero-crate Apple `Metal 3.1 MSL` `ios-metal` / `macos-metal` `MTLResourceStorageModeShared` Zero-Copy UMA) plus ARMv8 `FEAT_SHA256` crypto intrinsics & 16-byte SIMD DFA (`NEON` / `WASI simd128` / `SSE2`) — covering L1 DFA lexer, Swift import DAG scanner, 68-opcode Apple Silicon `arm64` encoder, 4KB-page parallel SHA-256 `codesign` hasher, `gpu_macho_reloc_remap`, **Kernel #6 `gpu_brace_prefix_scan`**, and **Kernel #7 `gpu_udzo_adler32_chunks`** (`gpu-probe` reports `unified_memory` and `zero_copy_uma`).
- `crates/apple-cross-core/subcrates/core-sdk/src/sdk_symtab.rs` (`sdk-symtab`) & `crates/apple-cross-core/subcrates/core-sdk/src/gpu_cc.rs` (`gpu-mega-compile`, `gpu-compile`, `gpu-hybrid-compile`, `gpu-bench`): Single-pass balanced Apple `API_AVAILABLE(...)` / `NS_SWIFT_NAME(...)` / `__attribute__((...))` stripper (`3,607` C99 prototypes + `6,087` macro constants + `628` typedefs indexed from `MacOSX27.3.sdk` in `28.3 ms`), Stage 1C `-O1` IR peephole & register-promotion optimizer (`-12.1%` instructions on `gumbo-parser`), intra-TU parallel Rayon function-body IR lowering, and real-world C99 unlocks (`100%` pure-GPU on `zlib`, `cJSON`, and `gumbo-parser`; `141/247` TUs / `484,483` IR ops on `SDL 3.2.8`).
- `crates/apple-cross-core/subcrates/core-macho/src/gpu_direct_linker.rs` (`gpu-direct-link`, `gpu-build-project --direct-link`) & `crates/apple-cross-core/subcrates/core-macho/src/gpu_linker.rs` (`gpu-prelink`): Stage 3 in-memory zero-`.o`-disk, zero-`ld64.lld` direct `MH_EXECUTE` Mach-O 64-bit Darwin `arm64` linker emitting `LC_DYLD_CHAINED_FIXUPS` (`DYLD_CHAINED_PTR_64_OFFSET`), `LC_DYLD_EXPORTS_TRIE` (ULEB128 radix trie), `ADRP+ADD` local folding, and synthesized `BR X16` GOT stubs (`0.41–1.54 ms` link time, `24x–80x` faster than `ld64.lld`), feeding directly into in-memory `crates/apple-cross-core/subcrates/core-crypto/src/codesign.rs` (`sign_macho_bytes`) and `crates/apple-cross-core/subcrates/core-archive/src/dmg_pack.rs`.
- `crates/apple-cross-core/src/gpu_daemon.rs` (`gpu-daemon`, `TCP_NODELAY` `0.56 ms` ping RTT, `0.92 ms` internal / `4.30 ms` wall 1-line incremental C99 edit) & `crates/apple-cross-core/subcrates/core-sdk/src/auto_pch.rs` (Stage 1D warm `-fmodules-cache-path` `.pcm` auto-bypass eliminating redundant `.pch` rebuilds).
- `crates/apple-cross-core/src/lsp_bsp.rs` (`lsp-bsp`), `crates/apple-cross-core/subcrates/core-crypto/src/entitlements.rs`, `crates/apple-cross-core/subcrates/core-archive/src/dmg_pack.rs`, & `crates/apple-cross-core/src/doctor.rs`: Zero-Mac `.bsp/apple-cross.json` + `.sourcekit-lsp/config.json` + `compile_commands.json` generator for VS Code/Neovim, pure-Rust in-memory Finder `.DS_Store` (`Bud1`/`DSDB` B-tree `Iloc` placing `<App>.app` at `(160, 200)` and `Applications` at `(480, 200)`), wildcard & profile-owned entitlements hierarchy (`aps-environment`, `get-task-allow`, `beta-reports-active`, `*` domain/group preservation), `_LIBCPP_VERSION` vs Clang major skew check, and `crates/apple-cross-core/subcrates/core-sdk/src/shader_pipeline.rs` (`shader-compile`, `shader-matrix`).

## 7. `v3.0.1` Pure-Rust Ecosystem, Zero-`lld` `Universal2`, WASI `batch`, `Lean 4 + Rust`, `xpu-cc` & `rust-gpu-cc` Subcommands (`55` Total in `apple-cross-core`)

- `apple-cross-core build-lean --project-dir <dir> --output-dir <out> [--module-name <Name>] [--runtime-profile auto|nano|full] [--universal] [--sdk-root <sdks>] [--output-format staticlib|executable|dmg|ipa|xcframework]` (`crates/apple-cross-core/src/lean_apple.rs`)
- `apple-cross-core lipo-create --input <arm64_slice> --input <x86_64_slice> --output <universal_out>` (`crates/apple-cross-core/subcrates/core-macho/src/xcfw.rs`)
- `apple-cross-core pbxproj-parse --path <project.pbxproj|App.xcconfig> [--mode auto|pbxproj|xcproj|xcconfig] [--sdk iphoneos] [--arch arm64] [--config Release]` (`crates/apple-cross-core/src/ecosystem_builders.rs`)
- `apple-cross-core ib-compile --input <Main.storyboard|View.xib> --output-dir <out> [--module-name <SwiftMod>]` (`crates/apple-cross-core/src/ecosystem_builders.rs`)
- `apple-cross-core flutter-codec --mode encode-manifest|encode-raw|decode --input <AssetManifest.json> [--output <AssetManifest.bin>]` (`crates/apple-cross-core/src/ecosystem_builders.rs`)
- `apple-cross-core rn-prep --project-dir <dir> [--hbc <main.jsbundle>] [--stage-fonts-dir <dir>]` (`crates/apple-cross-core/src/ecosystem_builders.rs`)
- `apple-cross-core package-app --platform macos|ios|tvos|watchos|xros --binary <exe> --app-name <App> --bundle-id <id> --output-dir <out> [--icon <logo.png>] [--dmg] [--pkg] [--ipa] [--tipa]` (`crates/apple-cross-core/src/ecosystem_builders.rs`)
- `apple-cross-core build-lean-rust --project-dir <dir> --output-dir <out> [--rust-src <kernel.rs>] [--module-name <Name>] [--universal] [--sdk-root <sdks>] [--output-format staticlib|executable|dmg|ipa|xcframework]` (`crates/apple-cross-core/src/lean_rust_fusion.rs`)
- `apple-cross-core gpu-direct-link --arm64-input <a.o> [--x86-64-input <x.o> --universal] --output <exe> [--platform macos] [--codesign --identifier <id>]` (`crates/apple-cross-core/subcrates/core-macho/src/gpu_direct_linker.rs`)
- `apple-cross-core linker-probe [--root <dir>]` (`crates/apple-cross-core/src/linker_matrix.rs` — discovers all 6 Mach-O linkers: `direct`, `lld`, `lld-wasm`, `zig`, `sold`, `cctools-ld64` + target `dyld4`/`dyld2/dyld3` load-command matrix)
- `apple-cross-core batch --spec <commands.json> [--keep-going]` (`crates/apple-cross-core/src/main.rs` & `dist/wasi-runner.mjs --reuse-module` — executes N subcommands inside 1 process / 1 WASI linear-memory instance)
- `apple-cross-core runner-probe [--skip-gpu]` (`crates/apple-cross-core/src/runner_probe.rs` — detects cgroup v1/v2 vCPU quota, `/dev/shm` RAM-disk, CPU SIMD/crypto ISA, and hardware vs software-emulated GPU)
- `apple-cross-core release-gate [--target-tag v3.0.1] [--floating-tag v3] [--run-canaries] [--verify-remote-release] [--promote-floating]` (`crates/apple-cross-core/src/release_gate.rs` — pure-Rust 6-gate frozen-schema contract verifier + Canaries A/B/C + atomic floating tag switcher)
- `apple-cross-core mobile-bridge [--list-recipes] --recipe <kmp|swift-bc|rust-webview|go-carchive|zig-bc|java-jlink|dotnet-aot|python-toga|flutter|godot-unity|miniapp-h5|lean-c99> --output <out.dmg|out.pkg|out.ipa>` (`crates/apple-cross-core/src/mobile_bridge.rs` — 15-ecosystem mobile & WASI zero-subprocess / LLVM bitcode & archive relink engine)
- `apple-cross-core polyglot-build --lang <lang> --project-dir <dir> --app-name <App> --bundle-id <id> [--universal] [--obfuscate none|hardened] --output-dir <out>` (`crates/apple-cross-core/src/polyglot_builders.rs` — 30-language + `Wasm2C` Zero-Clang/SDK Apple packager)
- `apple-cross-core formal-verify [--lean-spec formal/VerifiedBackend.lean]` (`crates/apple-cross-core/subcrates/core-macho/src/verified_isa.rs` — `725,525` exhaustive bitvector & `9x9` DFA matrix homomorphism checks)
- `apple-cross-core worker-node [--self-test | --serve 127.0.0.1:0]` (`crates/apple-cross-core/src/worker_mesh.rs` — low-carbon 4-ISA distributed compile mesh with Joule / `mgCO2e` telemetry)
- `apple-cross-core xpu-cc [--probe | --emit-onnx <out.onnx> | --emit-hvx <out.c> | --emit-ascendc <out.cpp> | --emit-pallas <out.py>]` (`crates/apple-cross-core/subcrates/core-macho/src/xpu_cc.rs` — tensorized NPU/TPU lexer frontend)
- `apple-cross-core rust-gpu-cc [--self-test | --mir-input <app.mir> --output <App.dmg>]` (`crates/apple-cross-core/src/rust_gpu_cc.rs` — Zero-`.o` / Zero-`.rlib` Rust MIR -> HISA Polonius -> `Universal2 .dmg` & `LoongArch64`/`RISC-V 64` `ELF64` compiler)

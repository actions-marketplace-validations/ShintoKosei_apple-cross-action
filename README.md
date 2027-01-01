# apple-cross-action

**Zero Mac, Zero Xcode, Zero Secrets — Build, Sign, Package, Verify & Ship Apps for All 5 Apple OSes Across 5 Non-Mac Host Platforms and Native macOS Runners.**

**English** · [简体中文](README.zh-CN.md)

| Dimension | Build Status & Heterogeneous Acceleration Backends |
| :--- | :--- |
| **CI & Release** | [![CI](https://img.shields.io/github/actions/workflow/status/ShintoKosei/apple-cross-action/ci.yml?branch=main&logo=githubactions&logoColor=white&label=CI)](https://github.com/ShintoKosei/apple-cross-action/actions/workflows/ci.yml) [![Rust Core](https://img.shields.io/github/actions/workflow/status/ShintoKosei/apple-cross-action/rust-core.yml?branch=main&logo=rust&logoColor=white&label=Rust%20Core)](https://github.com/ShintoKosei/apple-cross-action/actions/workflows/rust-core.yml) [![Release](https://img.shields.io/github/v/release/ShintoKosei/apple-cross-action?display_name=tag&logo=github&logoColor=white&label=Release)](https://github.com/ShintoKosei/apple-cross-action/releases) [![Marketplace](https://img.shields.io/badge/Marketplace-apple--cross--action-2563EB?logo=githubactions&logoColor=white)](https://github.com/marketplace/actions/macos-cross-compile-dmg-packager-linux) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-2563EB?logo=apache&logoColor=white)](LICENSE) |
| **GPU & WASI** | [![CUDA PTX64](https://img.shields.io/badge/GPU-CUDA%20PTX64-76B900?logo=nvidia&logoColor=white)](docs/REFERENCE.md) [![Vulkan SPIR-V + UMA](https://img.shields.io/badge/GPU-Vulkan%20SPIR--V%20%2B%20UMA-AC162C?logo=vulkan&logoColor=white)](docs/REFERENCE.md) [![Apple Metal 3.1](https://img.shields.io/badge/GPU-Metal%203.1%20UMA-1D1D1F?logo=apple&logoColor=white)](docs/REFERENCE.md) [![WASI simd128](https://img.shields.io/badge/WASI-simd128-654FF0?logo=webassembly&logoColor=white)](https://github.com/ShintoKosei/llvm-apple-wasi) |
| **NPU / TPU / Formal** | [![xpu-cc ONNX Opset 18](https://img.shields.io/badge/NPU-ONNX%20Opset%2018%20%7C%20HVX-0F766E)](https://github.com/ShintoKosei/xpu-cc) [![Ascend Da Vinci Cube](https://img.shields.io/badge/Ascend-Cube%2016x16-C2410C)](https://github.com/ShintoKosei/xpu-cc) [![Cloud TPU Pallas](https://img.shields.io/badge/TPU-Pallas%20MXU-1D4ED8)](https://github.com/ShintoKosei/xpu-cc) [![Lean 4 bv_decide](https://img.shields.io/badge/Formal-Lean%204%20bv__decide-4F46E5)](formal/VerifiedBackend.lean) |

Compile, sign, and package **14 mainstream programming languages/frameworks + 16 extended languages and universal `Wasm2C` native AOT** into installable **macOS (`.dmg`/`.pkg`)**, **iOS/iPadOS (`.ipa`/`.tipa`)**, and **watchOS / tvOS / visionOS** artifacts directly on **Linux, Windows (Native NTFS & WSL2), Android Termux, HarmonyOS 7, iPhone/iPad `a-Shell`**, or native GitHub **`macos-14`/`macos-15` Runners (with Apple Metal 3.1 UMA GPU acceleration)** — works out of the box with zero Apple account or certificates, with optional `.p12`/`.p8` credentials for production signing, notarization, and TestFlight delivery.

> **5 Non-Mac Host Platforms + Native `macos-14`/`15` Metal 3.1 GPU Mode** × **5 Apple Targets** (`macOS` · `iOS/iPadOS` · `watchOS` · `tvOS` · `visionOS`) × **14 Mainstream Ecosystems + 16 Extended Languages & `Wasm2C` AOT** — powered by pure-Rust **`apple-cross-core`** (**`v3.0.1` / `@v3`**, backwards-compatible with `@v2` & `@v1`; **`55` subcommands**, **`16` Actions**).

## 1. Core Pipeline & Multi-Host × Five-OS Matrix

```mermaid
flowchart LR
    S["1. Setup<br/>5-OS SDK (schema=40)<br/>skip-sdk / Rust Core"] --> B["2. Multi-Language & GPU Build<br/>14 Mainstream + 16 Extended Langs<br/>CUDA / Vulkan / Metal Batch & Daemon"]
    B --> P["3. Zero-lld Direct Link & Pack<br/>MH_EXECUTE / .dylib / .framework<br/>Pure-Rust codesign · WASI batch · .dmg"]
    P --> V["4. Audit & Ship<br/>UDIF / Mach-O / Signature & Live-UI Check<br/>Notary · TestFlight · cleanup-guard"]
```

| Host Platform (5 Non-Mac + Native macOS) | Target Apple OSes (`schema=40`) | Key Toolchain, SDK Staging & Hardware Compute Capabilities | Privilege |
| :--- | :--- | :--- | :---: |
| **🐧 Linux (`x86_64` & `arm64`)** | All 5 OS + Simulators | All mainstream & extended languages (Swift 6.4+, LLVM `21->18`, Flutter AOT, RN/Expo, KMP, `.NET 11`, Godot, Unity, Electron, `vcpkg` `otool`/`install_name_tool`) | Zero |
| **🪟 Windows (Native NTFS & WSL2)** | All 5 OS + Simulators (`ReparsePoint == 0`) | **Native (`--native`)**: Win64 LLVM + Rust/PE `.exe` drivers, Windows Cert Store, virtual `.framework` symlinks, `vcpkg` aliases; **WSL2 (`ext4`)**: full Linux parity | **Zero UAC / Zero Dev Mode** |
| **🤖 Android Termux (`aarch64`)** | All 5 OS + Simulators (`17.6s` cold) | Termux LLVM 21 + Rust drivers, **Adreno/Turnip/Mali Vulkan `0x07` Zero-Copy UMA (`0.358 GiB/s` measured, `2.54x`) + ARMv8 SHA2 (`4.27 GiB/s`)**, Swift/Go/Flutter/ARM64 KMP bridge | Unrooted build |
| **🏵️ HarmonyOS 7 PC & Phone (`ohos-musl`)** | All 5 OS + Simulators (`35.1s` cold / `21.0ms` warm) | Dynamic `musl` Rust, Harmonybrew LLVM 23 + `ld64.lld`, **Mobile Vulkan `0x07` UMA + ARMv8 SHA2/NEON** (auto `cpu-simd` / WASI fallback in headless containers) | Zero Root |
| **📱 iOS/iPadOS a-Shell (Dual-Track)** | All 5 OS + Simulators | **Track A (App Store WASI)**: `+simd128` 16B DFA + single-instance `apple-cross-core.wasm` `Universal2` output; **Track B (Native)**: **`ios-metal` UMA + ARMv8 SHA2** | App Sandbox / SSH |
| **🍎 macOS Runner (`macos-14`/`15` M1–M4)** | All 5 OS + Simulators (`0s` native SDK) | **Native Pre-Installed SDK Reuse** (`0 B` external fetch; directly uses runner Xcode 5-OS SDKs without `accept-apple-sdk-license`) + **`macos-metal` Metal 3.1 UMA GPU**, Zero-`lld` `Universal2` linking (`39.2x`), Keychain-free `codesign` & mountless `UDZO .dmg` packaging (avoiding CI `hdiutil` detach stalls and Keychain lockups) | Native Mac EULA |

- **All 5 Apple Targets & HomeView Compatibility**: Outputs `macOS` (`arm64`/`x86_64`/Universal2 `.app`/`.dmg`/Flat `.pkg`/`.clap`/`.vst3`/`.component`/CLI `binary`), `iOS`/`iPadOS` (`.ipa`/`.tipa`), `watchOS`, `tvOS`, `visionOS`, and multi-slice `.xcframework`. Generated iOS `27.2+` WidgetKit `.appex` extensions and audio/video bundles natively support **Apple HomeView** without any extra SDK.
- **Live Production Release Adoption**: [**`DEEIX-AI/Winc`**](https://github.com/DEEIX-AI/winc) (`10.4k+` Stars, native Rust + CPUI desktop code editor) uses this Action in its production [`.github/workflows/release-macos.yml`](https://github.com/DEEIX-AI/Winc/blob/dev/.github/workflows/release-macos.yml) pipeline on `ubuntu-24.04` Linux runners to cross-compile `aarch64-apple-darwin` and `x86_64-apple-darwin` Release binaries — offloading heavy Rust compilation from macOS runners across every stable and nightly release (e.g. [`v0.4.408`](https://github.com/DEEIX-AI/Winc/releases/tag/v0.4.408) `13.9 MB` `arm64` & `15.3 MB` `x64` `.dmg`).

## 2. Mainstream Ecosystems & Extended Language Multi-Host Matrix

**Status Legend**: **`🟢 Live-UI Verified`** (cold-launch native UI rendering & interaction verified, `0` crashes) · **`✅ Upstream Repo Built`** (real upstream open-source repository compiled & bundle/signature verified) · **`🧪 SDK-Linked`** (verified against `MacOSX.sdk` / `iPhoneOS.sdk` linkage & bundle integrity, covered by `verify-polyglot-oss --strict-real-project` regression) · **`🧬 Cross-Arch Bridge`** (ARM64 KMP bridge or WASI `mobile-bridge` relink). *(🍎 `macos-14`/`15` supports all mainstream and extended languages natively with Metal 3.1 GPU.)*

### Mainstream Programming Languages & Cross-Platform Frameworks (14 Core Ecosystems)

| Mainstream Language / Framework & Representative Projects (`.dmg` / `.pkg` / `.ipa`) | 🐧 Linux | 🪟 Windows (Native / WSL2) | 🤖 Android Termux | 📱 iOS/iPadOS (a-Shell / Native Shell) |
| :--- | :---: | :---: | :---: | :---: |
| **🧡 Swift** — `nicklockwood/SwiftFormat` · `element-hq/element-x-ios` · `WatchNotes` *(`.dmg` / `.ipa` / watchOS)* | 🟢 `.dmg` · ✅ `.ipa` | 🧬 `.bc` / ✅ WSL2 | ✅ Native Swift 6 | 🧬 a-Shell `.bc` / ✅ Native |
| **💙 Objective-C** — `objective-see/KnockKnock` · `VLCPlayer (MobileVLCKit 3.7)` *(`.dmg` / `.ipa`)* | 🟢 `.dmg` & `.ipa` | 🟢 Native & WSL2 | 🟢 `.dmg` & `.ipa` | ✅ a-Shell WASI & Native |
| **⚙️ C (CMake / `vcpkg`)** — `libsdl-org/SDL (SDL3)` *(5-OS `.ipa` · `Universal2 .dmg` · `6-Slice .xcframework`)* | 🟢 5-OS All Pass | 🟢 Native & WSL2 | 🟢 5-OS All Pass | 🟢 a-Shell WASI & Native |
| **🎮 C++ / ObjC++** — `ocornut/imgui (Metal)` · `DISTRHO / CLAP` *(`.dmg` / `.pkg` / `.vst3` / `.clap`)* | ✅ `.dmg` & `.pkg` | ✅ Native & WSL2 | ✅ `.dmg` & `.pkg` | ✅ a-Shell WASI & Native |
| **🦀 Rust** — `DEEIX-AI/Winc` · `DioxusLabs/dioxus` · `tauri-apps/tauri (v2)` · `bevyengine/bevy` *(`Universal2 .dmg` / `.ipa`)* | 🟢 `.dmg` & `.ipa` | 🟢 Native & WSL2 | 🟢 `.dmg` & `.ipa` | 🧬 a-Shell `.bc` / ✅ Native |
| **⚡ Zig** — `zigtools/zls` · `floooh/pacman.zig (Sokol Metal)` *(`Universal2 .dmg` / `.ipa`)* | 🟢 `.dmg` & `.ipa` | 🟢 Native & WSL2 | 🟢 `.dmg` & `.ipa` | 🧬 a-Shell `.bc` / ✅ Native |
| **🐹 Go (CGO)** — `fyne-io/fyne` · `dacsang97/gorca` *(`Universal2 .dmg` / `.ipa`)* | 🟢 `.dmg` & `.ipa` | 🟢 Native & WSL2 | 🟢 `.dmg` & `.ipa` | 🧬 a-Shell `.a` / ✅ Native |
| **💜 Kotlin / KMP & CMP** — `joreilly/PeopleInSpace` · `Compose Multiplatform (Skiko Metal)` *(`.dmg` / `.ipa`)* | 🟢 x64 · 🧬 ARM64 | 🧬 `.bc` / 🟢 WSL2 | 🧬 ARM64 KMP Bridge | 🧬 a-Shell `.bc` & Bridge |
| **☕ Java 21 (`jlink`)** — `libgdx/libgdx-demo-superjumper` *(30-Mach-O `.dmg` / Flat `.pkg`)* | ✅ `.dmg` & `.pkg` | ✅ Native & WSL2 | ✅ OpenJDK 21 `jlink` | 🧬 a-Shell JLI Bridge |
| **🟣 C# / F# (.NET 11)** — `AvaloniaUI/Avalonia` *(18-Mach-O `Universal2 .dmg` / NativeAOT `.ipa`)* | ✅ `.dmg` & `.ipa` | ✅ Native & WSL2 | ✅ ARM64 AOT Pack | 🧬 a-Shell AOT Bridge |
| **🌐 TypeScript / JS** — `expo/examples (RN 0.81)` · `electron` · `oven-sh/bun` *(`.dmg` / `.pkg` / `.ipa`)* | 🟢 `.dmg` / `.pkg` / `.ipa` | 🟢 Native & WSL2 | 🟢 H5 · ✅ Expo | ✅ MiniApp · 🧬 RN Bridge |
| **🐍 Python 3.13** — `beeware/toga` *(88-Mach-O `Universal2 .dmg` / `.ipa`)* | ✅ `.dmg` & `.ipa` | ✅ Native & WSL2 | ✅ Python 3.13 Pack | 🧬 a-Shell Py3.13 Bridge |
| **🐦 Dart / Flutter** — `localsend/localsend` *(Release AOT + Rust FFI + `hook/build.dart` `.dmg` / `.ipa`)* | 🟢 `.dmg` & `.ipa` | ✅ `.dmg` / 🟢 WSL2 | 🟢 `.dmg` & `.ipa` | 🧬 a-Shell / ✅ Native |
| **🤖 Godot 4 & 🕹️ Unity 6** — `godot-demo-projects` · `daggerfall-unity` · `Unity 6000` *(`.dmg` / `.ipa`)* | 🟢 `.dmg` & `.ipa` | ✅ Native / 🟢 WSL2 | ✅ Template & IL2CPP | 🧬 a-Shell `.pck` / IL2CPP |

<details><summary><b>Expand: Additional 16 Extended Languages, Scientific Toolchains & Wasm2C Native AOT Matrix (Lean 4 · Lua · MoonBit · Nim · V · Odin · D · Ruby · PHP · Scala · Elixir · Haskell · Pascal · OCaml · Scheme · Fortran · Wasm2C)</b></summary>

| Extended Language / Toolchain & Upstream Open-Source Repositories (`.dmg` / `.pkg` / `.ipa`) | 🐧 Linux | 🪟 Windows (Native / WSL2) | 🤖 Android Termux | 📱 iOS/iPadOS (a-Shell / Native Shell) |
| :--- | :---: | :---: | :---: | :---: |
| **∀ Lean 4 + 🦀 SIMD Rust** — `TelegramSyncCore` · `SyncVault` *(`.dmg` / `.ipa` / `.xcframework`)* | ✅ `41.1x` Zero-`lld` | ✅ Native & WSL2 | ✅ Native C99 + SIMD | ✅ a-Shell WASI & Native |
| **🌙 Lua 5.4 / Luau** — `Stabyourself/mari0` · `love2d/love` *(`13.4 MiB .dmg` · `125 KB .ipa`)* | ✅ `.dmg` & `.ipa` | ✅ `.dmg` / ✅ WSL2 | 🧪 `.love` + Zero-`lld` | ✅ a-Shell WASI & Native |
| **🥮 MoonBit** — `moonbit-community/cmark.mbt` *(Zero-Clang Dual-IR C99 `Universal2 .dmg` / `.ipa`)* | ✅ `.dmg` (`3.50x`/`5.74x`) | 🧪 Native & ✅ WSL2 | 🧪 C99 + Zero-`lld` | ✅ a-Shell WASI `Universal2` |
| **👑 Nim** — `treeform/jsony` · `nimble` *(`--mm:orc` 47.9K-line Auto-PCH `nimcache` `.dmg`)* | ✅ `.dmg` (`1.84x`/`21.5x`) | 🧪 Native & ✅ WSL2 | 🧪 Native Nim C99 | ✅ a-Shell WASI `Universal2` |
| **🔷 V (`vlang`)** — `vlang/v` · `vlang/ui` *(`v -os macos` 503 KB Darwin C99 `Universal2 .dmg`)* | ✅ `.dmg` (`1.90x`/`23.2x`) | 🧪 Native & ✅ WSL2 | 🧪 Native V C99 | ✅ a-Shell WASI `Universal2` |
| **🔱 Odin** — `odin-lang/examples` *(108-Obj `darwin_arm64/amd64` `Universal2 .dmg`)* | ✅ `.dmg` (`1.40x`/`1.69x`) | 🧪 Native & ✅ WSL2 | 🧬 LLVM `.bc`/`.o` | 🧬 a-Shell `.bc` / 🧪 Native |
| **🔴 D (`LDC2`) & 💎 Crystal** — `dlang/undeaD` · `Dplug` *(Zero-Clang `-betterC` `Universal2 .dmg`)* | ✅ `.dmg` (`2.63x`/`4.86x`) | 🧪 Native & ✅ WSL2 | 🧬 LDC2 LLVM `.o` | 🧬 a-Shell `.bc` Relink |
| **♦️ Ruby / mruby** — `mruby/mruby` · `Taylor` *(`mrbc` RiteVM `RITE0300` Zero-Clang `Universal2 .dmg`)* | ✅ `.dmg` (`2.72x`/`5.72x`) | 🧪 Native & ✅ WSL2 | 🧪 Native `mrbc` C99 | ✅ a-Shell WASI `Universal2` |
| **🐘 PHP** — `crazywhalecc/static-php-cli` · `NativePHP` *(`182 KB` PHAR + `micro.sfx` Flat `.pkg`)* | ✅ `.pkg` (`1.76x`/`3.58x`) | 🧪 Native & ✅ WSL2 | 🧪 `spc` PHAR Pack | ✅ a-Shell WASI Pack |
| **💎 Scala 3 & Clojure** — `scala/scala3-example-project` *(`scalac 3.10` + Zero-`lld` JLI `.pkg`)* | ✅ `.pkg` (`1.34x`/`4.20x`) | 🧪 Native & ✅ WSL2 | 🧪 OpenJDK 21 JAR | 🧬 a-Shell JLI Bridge |
| **💧 Elixir / Erlang & Gleam** — `elixir-plug/plug_crypto` *(6 `.beam` + NIF `.so` + `allow-jit` `.dmg`)* | ✅ `.dmg` (`1.31x`/`3.39x`) | 🧪 Native & ✅ WSL2 | 🧪 BEAM + NIF `.so` | ✅ a-Shell BEAM Pack |
| **λ Haskell (GHC)** — `haskell/filepath` · `shellcheck` *(GHC `-fllvm` + SDK `libiconv` `.dmg`)* | ✅ `.dmg` (`1.13x`/`1.97x`) | 🧬 `.bc` / ✅ WSL2 | 🧬 LLVM `.bc` + RTS | 🧬 a-Shell `.bc` Relink |
| **🏛️ FreePascal (Lazarus)** — `Xor-el/HashLib4Pascal` · `lazpaint` *(`fpc` Mach-O + `Cocoa` `.dmg`)* | ✅ `.dmg` (`Cocoa`) | 🧪 Native & ✅ WSL2 | 🧬 FPC `.o` + `ld64` | 🧬 a-Shell `.bc` Relink |
| **🐫 OCaml & λ Scheme** — `bcpierce00/unison` · `gambit/gambit` *(Zero-Clang `-output-obj` & `gsc` `.dmg`)* | ✅ `.dmg` (`3.26x`/`5.49x`) | 🧪 Native & ✅ WSL2 | 🧪 C99 & `Caml1999X` | ✅ a-Shell WASI `Universal2` |
| **📐 Fortran / Julia / R** — `Reference-LAPACK/lapack` *(9-TU Dual-IR BLAS + `Accelerate` `.dmg`)* | ✅ `.dmg` (`6.66x`/`8.67x`) | 🧪 Native & ✅ WSL2 | 🧪 `f2c`/`flang` BLAS | ✅ a-Shell C99 BLAS |
| **🕸️ Wasm2C Native AOT** — `WebAssembly/wabt` *(Zero-Clang Dual-IR `.wasm -> C99` `.dmg` / `.ipa`)* | ✅ `.dmg` (`3.19x`) & `.ipa` | 🧪 Native & ✅ WSL2 | 🧪 `wasm2c` + Zero-`lld` | ✅ a-Shell WASI `Universal2` |
| **🛡️ Compile-Time Section Cipher** — `adamyaxley/Obfuscate` *(LLVM `-fpass-plugin` + `__DATA,__enc_vault`)* | ✅ `.dmg` & `.ipa` (`0` leak) | ✅ Native & WSL2 | ✅ Section Cipher | ✅ a-Shell WASI & Native |

> Full per-project SHA-256 artifact digests, multi-host cold-launch audit records, and `mobile-bridge` cross-architecture linking notes are archived in [docs/ENGINEERING-NOTES.md](docs/ENGINEERING-NOTES.md).

</details>

## 3. Quickstart (`@v3`)

```yaml
jobs:
  build-apple:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v7
      - uses: ShintoKosei/apple-cross-action/actions/setup@v3
        with:
          accept-apple-sdk-license: "true"
          enable-ios: "true"
          install-swift: "true"
      - uses: ShintoKosei/apple-cross-action/actions/build-xcodeproj@v3
        with:
          project-path: MyApp.xcodeproj
          platform: ios          # or "macos" for parallel zlib-rs SIMD UDZO .dmg
          create-tipa: "true"
# Note: To use pre-installed Xcode SDKs with hardware GPU acceleration, set `runs-on: macos-15` (omit `accept-apple-sdk-license` —
# directly reuses the runner's built-in Xcode SDKs with zero download and enables Apple Metal 3.1 UMA GPU, Zero-lld link & mountless UDZO .dmg).
```

```bash
# Local unified CLI (Linux, Windows/WSL2, Android Termux, HarmonyOS 7; auto-exposes otool / install_name_tool on PATH for vcpkg):
./bin/apple-cross doctor
./bin/apple-cross setup --accept-apple-sdk-license --enable-ios --install-swift
eval "$(./bin/apple-cross env)"
./bin/apple-cross package-ipa --app-name MyApp --bundle-id com.example.myapp --arm64-binary build/MyApp
# Pure Native Windows PowerShell (zero WSL2, zero UAC, NTFS ReparsePoint == 0):
#   .inpple-cross.ps1 --native setup --accept-apple-sdk-license --enable-ios
```

<details><summary><b>Optional Tier 2 Workflow: Provision -> Flutter iOS Release AOT Build -> Authentic-UI Check -> TestFlight + Cleanup Guard</b></summary>

```yaml
jobs:
  release-testflight:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v7
      - uses: ShintoKosei/apple-cross-action/actions/cleanup-guard@v3
        with:
          secret-paths: "${{ runner.temp }}/signing.p12,${{ runner.temp }}/AuthKey.p8"
          transient-dirs: "${{ runner.temp }}/apple-sdk-work"
      - uses: ShintoKosei/apple-cross-action/actions/setup@v3
        with: { accept-apple-sdk-license: "true", enable-ios: "true", install-swift: "true" }
      - uses: ShintoKosei/apple-cross-action/actions/provision@v3
        id: prov
        with:
          bundle-id: com.example.myapp
          profile-type: IOS_APP_STORE
          entitlements-in: ios/Runner/Runner.entitlements
          app-store-connect-key-id: ${{ secrets.ASC_KEY_ID }}
          app-store-connect-issuer-id: ${{ secrets.ASC_ISSUER_ID }}
          app-store-connect-private-key: ${{ secrets.ASC_PRIVATE_KEY_P8 }}
      - uses: ShintoKosei/apple-cross-action/actions/build-flutter-ios@v3
        id: build
        with:
          project-dir: .
          codesign-identity: "Apple Distribution"
          p12-base64: ${{ secrets.IOS_DIST_P12_BASE64 }}
          p12-password: ${{ secrets.IOS_DIST_P12_PASSWORD }}
          mobileprovision-file: ${{ steps.prov.outputs.mobileprovision-path }}
          entitlements-path: ${{ steps.prov.outputs.entitlements-path }}
      - uses: ShintoKosei/apple-cross-action/actions/verify@v3
        with: { path: "${{ steps.build.outputs.ipa-path }}", require-authentic-ui: "true", ui-stack: flutter }
      - uses: ShintoKosei/apple-cross-action/actions/upload-testflight@v3
        with:
          artifact-path: ${{ steps.build.outputs.ipa-path }}
          auto-build-number: "true"
          testflight-groups: "Internal QA"
          app-store-connect-key-id: ${{ secrets.ASC_KEY_ID }}
          app-store-connect-issuer-id: ${{ secrets.ASC_ISSUER_ID }}
          app-store-connect-private-key: ${{ secrets.ASC_PRIVATE_KEY_P8 }}
```

</details>

## 4. Action Inputs & Parameters (`@v3`, Backwards-Compatible with `@v2` / `@v1`)

All 16 actions run on a zero-npm-dependency `node24` runtime (`@v3` tracks the full 16-action `v3.x` line; `@v2` preserves the frozen 14-action `v2.1.x` contract, and `@v1` remains available for `v1.8.x`). Full input, output, and environment variable specs live in [Complete Reference](docs/REFERENCE.md):

<details><summary><b>Expand: All 16 @v3 Actions Key Inputs & Defaults Table</b></summary>

| Action Group | Key Inputs & Defaults | Purpose |
| :--- | :--- | :--- |
| **`actions/setup@v3`** (and root `@v3`) | `accept-apple-sdk-license` (`"false"`), `skip-sdk` (`"false"`), `sdk-mode` (`"full"` \| `"minimal-stubs"`), `sdk-cache-dir`, `sdk-major-version` (auto-latest), `deployment-target` (`"13.0"`), `enable-ios` (`"false"`), `enable-watchos` / `enable-tvos` / `enable-visionos` / `enable-all-apple-sdks`, `install-swift` / `swift-version`, `brew-deps`, `mirror-profile` (`"auto"` \| `"cn"`) | Stage & cache 5-OS SDKs (`schema=40`) or `<1s` zero-CDN mode, Rust core, LLVM/Swift/Go/Zig/`vcpkg` (`otool`/`install_name_tool`) wrappers & Homebrew bottles |
| **`actions/package@v3`** (macOS) | `app-name`, `bundle-id`, `version` (`"1.0.0"`), `bundle-type` (`"app"` \| `"plugin"` \| `"framework"` \| `"binary"`), `arm64-binary` / `x64-binary` / `universal` (`"false"`), `app-bundle`, `icon-path`, `info-plist-extra`, `codesign-identity` (`"adhoc"`), `p12-base64` / `p12-password` / `cert-sha1` / `windows-cert-thumbprint`, `entitlements-path`, `build-dmg` (`"true"`), `build-pkg`, `build-xcframework`, `channels` (e.g. `"app-store,developer-id"`), `notarize` / `notary-submission-id` | Strip, align, sign (preserving pre-signed Hardened Runtime & per-helper entitlements), notarize & pack macOS `.app`, `.dmg`, Flat `.pkg`, audio plugins, `.xcframework.zip` & Homebrew Cask |
| **`actions/package-ipa@v3`** (iOS) | `app-name`, `bundle-id`, `min-ios-version` (`"16.0"`), `arm64-binary` / `app-bundle`, `icon-path` (auto opaque RGB `@2x`/`@3x` + `CFBundleIcons`), `info-plist-extra`, `allow-local-networking` (`"false"`), `scene-delegate-class`, `resources-dir` / `frameworks-dir`, `codesign-identity` (`"adhoc"`), `p12-*` / `cert-sha1` / `mobileprovision-*` / `entitlements-path` / `preserve-raw-entitlements`, `package-format` (`"ipa"` \| `"tipa"` \| `"both"`) | Assemble, align (`stroff % 8 == 0`), inject opaque RGB SpringBoard icons & Scene bridge, bottom-up sign & pack `.ipa` / `.tipa` |
| **Ecosystem Builders** (`build-xcodeproj`, `build-flutter-ios`, `build-rn-ios`, `build-unity-apple`, `build-lean-rust`, `build-polyglot`, `setup-kotlin-native`, `package-miniapp`) | `project-path` / `project-dir`, `platform` (all 5 OSes), `arch` (`"arm64"` \| `"x86_64"` \| `"universal"`), `runtime-profile` (`"auto"` \| `"turbo"` \| `"nano"` \| `"none"`), `stack` (`"lean-rust"` \| `"lean-only"` \| `"rust-only"`), `output-format` (`"xcframework"` \| `"dylib"` \| `"framework"` \| `"dmg"` \| `"ipa"`), `build-mode`, `enable-native-assets` (`"true"`), `auto-build-gen-snapshot` (`"auto"`), `use-pch`, `kotlin-version` (`"2.5.0"`), `engine` | End-to-end zero-Mac builds for SwiftUI/SwiftPM, **Lean 4 + `#![no_std]` SIMD Rust**, Flutter (Release AOT + `hook/build.dart` + iOS 26+ SwiftUI), RN/Expo, Unity, KMP, extended languages & Mini-Programs |
| **Verify, Ship & Clean** (`verify`, `provision`, `upload-testflight`, `cleanup-guard`) | `path`, `arches`, `require-signed` (`"true"`), `require-authentic-ui` (`"false"`), `ui-stack`; `bundle-id`, `profile-type` (`"IOS_APP_STORE"`), `app-store-connect-key-id` / `issuer-id` / `private-key`; `artifact-path`, `auto-build-number`, `testflight-groups`, `whats-new`; `secret-paths`, `transient-dirs`, `shred-passes` (`"1"`) | Zero-SDK bundle/anti-stub UI verification, zero-Keychain ASC provisioning, concurrent chunked TestFlight upload & unconditional `node24` secret overwrite cleanup |

</details>

## 5. 🦀 Pure-Rust Core (`v3.0.1`, `55` Subcommands), Zero-`lld` `Universal2` Linker & Heterogeneous Acceleration

`crates/apple-cross-core` is a **zero-C-dependency, zero-FFI-crate** 5-member pure-Rust workspace (`edition = "2024"`, **`rustc >= 1.85.0`** MSRV) embedding **7 zero-`nvcc` CUDA / Vulkan / Apple Metal 3.1 compute kernels** (desktop pinned VRAM + **Mobile Zero-Copy Unified Memory `0x07` / `StorageModeShared` & ARMv8 `FEAT_SHA256`**): featuring a **Single-Parse Dual-IR (`arm64` + `x86_64`) `Mega-Batch` Compiler** (`sdk-symtab`, `-O1` IR peephole `-12.1%` ops, **100% pure-GPU on `zlib`, `cJSON` & 33K-LOC `gumbo-parser`**), an **In-Memory Zero-`.o` Zero-`ld64.lld` Direct `Universal2` Linker (`gpu-direct-link`)**, **4-Way Byte-Identical `gpu-prelink`**, **Sub-ms `TCP_NODELAY` `gpu-daemon`**, **`xpu-cc` NPU/TPU Tensorized Lexer**, **`rust-gpu-cc` MIR Direct Compiler**, **`lsp-bsp`** IDE config, and a **6-Chain Shader Pipeline**:

```bash
# 1. Three-target build: Native host (Linux / Win Native & WSL2 / Termux / HarmonyOS 7) · WASI (+simd128, a-Shell) · iOS Native Mach-O
cargo build --release --manifest-path crates/apple-cross-core/Cargo.toml
RUSTFLAGS="-C target-feature=+simd128" cargo build --release --target wasm32-wasip1 --manifest-path crates/apple-cross-core/Cargo.toml
cargo build --release --target aarch64-apple-ios --manifest-path crates/apple-cross-core/Cargo.toml

# 2. Run 71 workspace tests, zero-lld direct-link A/B build, SourceKit-LSP/clangd BSP & 6-chain shader self-test
cargo test --workspace --release --locked --manifest-path crates/apple-cross-core/Cargo.toml
./crates/apple-cross-core/target/release/apple-cross-core gpu-build-project --spec project.json --ab-compare --direct-link
./crates/apple-cross-core/target/release/apple-cross-core lsp-bsp --project-dir . --platform ios --deployment-target 17.0
./crates/apple-cross-core/target/release/apple-cross-core shader-matrix --run-self-test
```

- **Release Baseline (`v3.0.1`)**: 5-member pure-Rust + Lean-4-verified workspace providing **`55` subcommands** & **`16` Actions** (WASI `apple-cross-core.wasm` **`4.87 MiB`**; **Physical RTX 4090 Dual-IR Zero-Clang `Universal2 .dmg`**: 128-TU **`242.62 ms` WSL2 Cold** / **`187.35 ms` Incremental** (`404.13 ms` Win NTFS, byte-identical `19,401 B`), **400-TU Zero-`lld` `178.43 ms` Win wall (`54.77 ms` core / `0.26 ms` link)**; **Physical OnePlus 15 (`SM8850` / `Adreno 840` / `Hexagon V73`) Tri-Host Benchmark**: `android-termux-vulkan` Zero-Copy UMA 4 MiB DFA **`0.3578 GiB/s`** (**`2.54x`** vs phone CPU, **`26.50x`** vs desktop PCIe Vulkan), ARMv8 `SHA2` **`4.2673 GiB/s`**, on-device 128-TU `.dmg` **`70.63 ms`** / `.ipa` **`77.02 ms`** (iOS `27.2.1` cold launch **`585.46 ms`**, `0` crashes), `HarmonyOS 7` 8-SDK warm cache **`20.95 ms` (`1,674.6x`)**; **Formal & Heterogeneous Backends**: Lean 4 `bv_decide` (`725,525` cases) + `LoongArch64`/`RISC-V 64` `ELF64` + **Ascend Cube `16x16`** + **`xpu-cc` ONNX Opset 18 (`88.96 MiB/s` DirectML `14.60x` / `79.75 MiB/s` CUDA 13 `12.62x`)** + **`rust-gpu-cc` (`36.11 ms` WSL2, `4.12x` Win vs `cargo`, `102x–165x` less disk)**; **Rust `71 passed, 0 warnings`**, `pytest` **`418+ passed`**).

### 🛡️ GitHub Actions Runner & Host Hardware Acceleration + SDK Staging Matrix

| Runner / Host Tier | SDK Source & License Staging | Active Hardware Compute Backend (`runner-probe`) | Measured / Architectural Performance Comparison |
| :--- | :--- | :--- | :--- |
| **🍎 `macos-14` / `macos-15` & Local Mac (Apple Silicon M1–M4)** | **Directly reuses pre-installed Xcode SDK (`0 B` external fetch, no `accept-apple-sdk-license` required, native Apple host EULA)** | **`macos-metal` Apple Metal 3.1 Zero-Copy UMA (`MTLStorageModeShared`)** + ARMv8 `FEAT_SHA256` | **`39.21x` Zero-`lld` `Universal2` link** *(Measured)* · **No `hdiutil`/Keychain stalls** · **`3x–8x` UMA GPU kernel offload** *(Architectural est.)* |
| **🐧 `ubuntu-24.04` / `ubuntu-24.04-arm` & `windows-latest` (Free CPU)** | On-demand Apple CLT (`accept-apple-sdk-license: "true"`, wiped post-job) or **`minimal-stubs` / `skip-sdk`** | Auto-filters software Mesa `llvmpipe` Vulkan -> **`cpu-simd` Lockstep (`AVX-512`/`AVX2`+`SHA-NI` / `NEON`+`FEAT_SHA256`)** | **`0` macOS CI billed minutes (`10x` lower multiplier)** · **`6.49x` `SHA-NI` `codesign`** · **`31.62x` mountless `.dmg` audit** *(Measured)* |
| **🚀 Larger GPU Runners (`T4`/`L4`) & Workstations (`RTX 4090`)** | On-demand Apple CLT, `local-sdk-path`, or `minimal-stubs` | **`linux-cuda` / `win-cuda` / `wsl2-cuda` (`PTX64 sm_75`, zero `nvcc`)** + **`ONNX CUDA 13 / DirectML`** | **`6.30x–109.4x` `.c -> .dmg`** · **`0.262 ms` kernel (`3.21 ms` wall) 1-line VRAM rebuild** · **`2.35 GiB/s` DFA & `27.32 GiB/s` CPU SHA-NI** *(RTX 4090 Measured)* |
| **🤖 Termux · 🏵️ HarmonyOS 7 · 📱 iOS/iPadOS `a-Shell`** | On-device `.sdk-shared-pool` CAS (`-75%` disk) or WASI sysroot | **`termux-vulkan` / `harmonyos-vulkan` `0x07` UMA** + **`ios-metal` UMA** + **`npu-qnn-hvx`** + WASI `+simd128` | **`Adreno 840` UMA DFA `0.358 GiB/s` (`2.54x` phone CPU / `26.5x` desktop PCIe Vulkan)** · **`61.24x` warm WASI `batch`** *(OnePlus 15 & Sandbox Measured)* |

### ⚡ Whole-Project Acceleration OFF vs ON Build Latency (Physical RTX 4090 & OnePlus 15 `SM8850`)

| Workload / Pipeline Stage | Acceleration OFF Baseline | Multi-Core CPU SIMD / Mobile UMA | Physical **RTX 4090** (`cuda` / DirectML) Measured | Speedup |
| :--- | :---: | :---: | :--- | :---: |
| **Zero-`.o` Zero-`lld` `.c → .dmg` (`Gumbo` / `128-TU` / `400-TU`)** | `429.62 ms` `Gumbo-12` (`400-TU` `5,581 ms`) | **OnePlus 15 128-TU `.dmg` `70.63 ms`** · **Win `400-TU` core `54.77 ms`** | **RTX 4090 `wsl2-cuda` `Gumbo-12` `67.55 ms` (`6.30x`)** · **In-Memory Direct Link `0.26–0.30 ms`** | **🚀 `6.30x`–`109.4x`** |
| **Resident `TCP_NODELAY` `gpu-daemon` Incremental** | `159.19–2,326 ms` (cold) | **`0.262 ms` WSL2 kernel** (`3.21 ms` CLI wall) | **WSL2 Ping `1.06 ms` / 1-line `3.21 ms` wall** · **Win NTFS `4.91 ms` kernel (`30.04 ms` wall)** | **🚀 `20.8x`–`70.8x`** |
| **`rust-gpu-cc` (`rustc 1.101.0` MIR → `Universal2 .dmg`)** | `cargo --release`: `508.91 ms` Win / `54.66 ms` WSL2 | **OnePlus 15 Stage B `18.12 ms`** · **WSL2 Stage B `15.05 ms`** | **A+B `36.11 ms` WSL2 (`1.51x`) / `123.39 ms` Win (`4.12x`, Stage B `13.11x`)** · **`102x–165x` less disk** | **🚀 `1.51x`–`13.11x`** |
| **L1 4 MiB DFA + 16 MiB `codesign` & ONNX Multi-EP** | ORT CPU `228.8–236.1 ms` (`real_c99` 49-file) | **OnePlus 15 `Adreno 840` UMA `0.358 GiB/s` (`2.54x`)** · **SHA-NI `27.32 GiB/s`** | **RTX 4090 `win-cuda` DFA `1.66 ms` (`2.347 GiB/s`)** · **ONNX DirectML `15.67 ms` (`14.60x`) / CUDA `18.71 ms` (`12.62x`)** | **🚀 `2.29x`–`14.60x`** |
| **8-SDK Synthesis, L2 Codegen & Swift DAG** | `2m 31s` (`2 GiB` unshared) | **HarmonyOS 7 warm `20.95 ms` (`1,674.6x`)** · `.sdk-shared-pool/` `10.26s` | **RTX 4090 `wsl2-cuda` L2 `9,362.5 TU/s` (`1.86M ops/s`)** · **128-file Swift DAG `0.38 ms` WSL2 / `0.59 ms` Win** | **🚀 `20x`–`1,674x`** |

<details><summary><b>Expand: Standalone All-Platform GPU & Shader Compilation Matrix (macOS Apple Silicon · Linux · Windows Native · WSL2 · Android · HarmonyOS · iOS)</b></summary>

| Shader / GPU Compilation Chain | 🍎 macOS (`macos-14`/`15` M1–M4) | 🐧 Linux (`x86_64`/`arm64`) | 🪟 Windows Native (`MSVC`) | 🐧 WSL2 (`GPU-PV`) | 🤖 Android (`Termux`) | 🏵️ HarmonyOS 7 (`musl`) | 📱 iOS/iPadOS (`a-Shell` WASI / Native) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`GLSL -> SPIR-V` (`0x07230203`)** | ✅ Built-in Rust + MoltenVK / `glslc` | ✅ Built-in Rust + `glslc` + **Live Vulkan** | ✅ Built-in Rust + `glslc` + **Live `win-vulkan`** | ✅ Built-in Rust + `glslc` + Vulkan | ✅ Built-in Rust + `libvulkan.so` dispatch | ✅ Built-in Rust + `libvulkan.so` dispatch | ✅ Built-in WASI Pure-Rust (`0.80 ms`, 0-proc) |
| **`HLSL -> SPIR-V` (`[numthreads]` CS 6.0)** | ✅ Built-in Rust + `dxc` / Metal Converter | ✅ Built-in Rust + `dxc` + **Live Vulkan** | ✅ Built-in Rust + `dxc` + **Live `win-vulkan`** | ✅ Built-in Rust + `dxc` + Vulkan | ✅ Built-in Rust + `libvulkan.so` dispatch | ✅ Built-in Rust + `libvulkan.so` dispatch | ✅ Built-in WASI Pure-Rust (`0.04 ms`, 0-proc) |
| **`SPIR-V -> MSL` (Apple Metal 3.1 `.metal`)** | ✅ Built-in Rust SSA + Native Metal 3.1 | ✅ Built-in Rust SSA decoder + `spirv-cross` | ✅ Built-in Rust SSA decoder + `spirv-cross` | ✅ Built-in Rust SSA decoder + `spirv-cross` | ✅ Built-in Rust Metal 3.1 emitter | ✅ Built-in Rust Metal 3.1 emitter | ✅ Built-in WASI Pure-Rust (`0.10 ms`, 0-proc) |
| **`MSL -> AIR` (Darwin `0x0B17C0DE` `.air`)** | ✅ **Native `xcrun metal`** + Built-in `air64` | ✅ `llvm-as` `air64` bitcode (`2.2 KB`) + Built-in | ✅ Auto BYO `metal.exe` + `llvm-as` `air64` | ✅ WSL2 `/mnt/c` `metal.exe` + `llvm-as` `air64` | ✅ Termux `llvm-as` `air64` + Built-in | ✅ Harmonybrew `llvm-as` `air64` + Built-in | ✅ Built-in WASI Pure-Rust `0x0B17C0DE` bitcode |
| **`AIR -> metallib` (Apple `MTLB` `.metallib`)** | ✅ **Native `xcrun metallib`** + Pure-Rust `MTLB` | ✅ Built-in Pure-Rust `MTLB` packager (`SHA-256`) | ✅ Auto BYO `metallib.exe` + Built-in `MTLB` | ✅ WSL2 `/mnt/c` `metallib.exe` + Built-in `MTLB` | ✅ Built-in `MTLB` packager + runtime shim | ✅ Built-in `MTLB` packager + runtime shim | ✅ Built-in WASI `MTLB` + `MTLDevice` bridge |
| **`CUDA (.cu) -> PTX` (Zero-`nvcc` `sm_75`)** | ✅ Zero-`nvcc` Clang `nvptx64` + Built-in Rust | ✅ Zero-`nvcc` `clang -x cuda` + Built-in Rust | ✅ Zero-`nvcc` Win Clang `nvptx64` + Built-in | ✅ Zero-`nvcc` Clang `nvptx64` + Built-in | ✅ Termux Clang `nvptx64` + Built-in Rust | ✅ Harmonybrew Clang `nvptx64` + Built-in | ✅ Built-in WASI Pure-Rust PTX64 (`0.07 ms`) |
| **`Zero-lld Dual-IR + 7 Compute Kernels`** | ✅ **`macos-metal` Metal 3.1 UMA** + `FEAT_SHA256` | ✅ `cuda` / `vulkan` / `cpu-simd` | ✅ **RTX 4090 `win-cuda` + Winsock** | ✅ **RTX 4090 `wsl2-cuda` (`3.21 ms`)** | ✅ **`Adreno 840` UMA (`2.54x`)** + SHA2 | ✅ `harmonyos-vulkan` UMA + SHA2 | ✅ **`ios-metal` UMA** + WASI `simd128` |

</details>

## 6. Capability & Credential Boundaries

| Tier | Credentials Needed | Supported Capabilities | Explicit Boundary |
| :--- | :--- | :--- | :--- |
| **Default (Zero-Secret)** | None (pure-Rust ad-hoc `codesign`) | Compile mainstream & extended languages + `Wasm2C` AOT for all 5 Apple OSes, ad-hoc sign, pack `.dmg`/`.pkg`/`.ipa`/`.tipa`/`.xcframework`, run bundle & anti-stub UI verification | **Not** for App Store upload or direct install on stock non-jailbroken iPhones (re-sign via AltStore/SideStore/Tier 1 first) |
| **Optional Tier 1** | `.p12` (+ password or Windows Cert Store) + `.mobileprovision` | Formal Developer ID & Apple Distribution / Ad-Hoc / Development signing (`cert-sha1`), physical iPhone install, Gatekeeper-ready `.app`/`.dmg`/`.pkg` | No Apple Notary or TestFlight upload without Tier 2 |
| **Optional Tier 2** | App Store Connect `.p8` API key (`APPSTORE_*` aliases supported) | Pure-Rust `asc-jwt`, macOS notarization & stapling (`notary-submission-id`), zero-Keychain provisioning (`actions/provision`), concurrent TestFlight upload (`actions/upload-testflight`), unconditional secret cleanup (`actions/cleanup-guard`) | Requires Apple Developer Program membership |

## 7. Documentation, Companion Repositories & License

- **[Complete Reference](docs/REFERENCE.md)** — Full inputs/outputs for all 16 Actions (`@v3`, backwards-compatible with `@v2` / `@v1`), local `apple-cross` & pure-Rust `apple-cross-core` CLIs (`55` subcommands), 5 non-Mac host platforms + native macOS Metal mode, multi-ecosystem builders, and TestFlight / Notarization / `cleanup-guard`.
- **[Engineering Notes & Artifact Ledger](docs/ENGINEERING-NOTES.md)** — Complete engineering findings archive (`F01`–`F64` + `B1`–`B9`), physical RTX 4090 & OnePlus 15 (`SM8850` / `Adreno 840` / `Hexagon V73` / `HarmonyOS 7` / `iOS 27.2.1`) hardware audits, and full SHA-256 artifact ledger.
- **[Changelog](CHANGELOG.md)** — Full bilingual release history (`v3.0.1` down to `v1.0.0`).

| Use Case | Recommended Repository | License |
| :--- | :--- | :---: |
| Zero-Mac 5-OS build, signing, notarization, packaging, bundle/live-UI verification & TestFlight upload | [**`ShintoKosei/apple-cross-action`**](https://github.com/ShintoKosei/apple-cross-action) (this repo) | `Apache-2.0` |
| Tensorized compiler lexer frontend for NPU / TPU / GPU (ONNX Opset 18 / Hexagon `vlut32` / Ascend Cube / Pallas) | [**`ShintoKosei/xpu-cc`**](https://github.com/ShintoKosei/xpu-cc) | `Apache-2.0` |
| Streamlined LLVM/Clang/LLD `wasm32-wasip1` toolchains for `📱 iOS/iPadOS a-Shell` & WASI | [**`ShintoKosei/llvm-apple-wasi`**](https://github.com/ShintoKosei/llvm-apple-wasi) | `Apache-2.0 WITH LLVM-exception` |
| Headless real iOS / macOS VM boot, live UI-tree/screenshot/audio E2E, or CocoaPods `xcodebuild` | [**`ShintoKosei/xcode-linux-arm-action`**](https://github.com/ShintoKosei/xcode-linux-arm-action) | `GPL-3.0-only` |

> **Compatibility & License**: Listed on GitHub Marketplace as **Apple Cross-Compile & DMG/IPA Packager (Linux)** (formerly `ShintoKosei/macos-cross-action`; permanent `301` redirect, `macos-cross` CLI alias, and floating `@v2` / `@v1` compatibility tags preserved). Zero npm dependencies (`runs.using: "node24"`), zero redistributed Apple proprietary binaries, powered by a unified pure-Rust + WASI core engine (`crates/apple-cross-core` `v3.0.1`). Licensed under [`Apache-2.0`](LICENSE) ([`NOTICE`](NOTICE) · [`SECURITY.md`](SECURITY.md)). Setting `accept-apple-sdk-license: "true"` confirms acceptance of the [Apple Xcode and Apple SDKs Agreement](https://www.apple.com/legal/sla/docs/xcode.pdf); `dist/post.mjs` and `actions/cleanup-guard` unconditionally wipe staged SDKs and signing secrets at teardown.

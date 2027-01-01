# apple-cross-action

**零 Mac、零 Xcode、零密钥 —— 在 5 大非 Mac 宿主平台与原生 macOS Runner 上完成五大 Apple 系统的编译、签名、打包、校验与 TestFlight 交付。**

[English](README.md) · **简体中文**

| 能力维度 | 构建状态与异构加速后端 |
| :--- | :--- |
| **持续集成与发布** | [![CI](https://img.shields.io/github/actions/workflow/status/ShintoKosei/apple-cross-action/ci.yml?branch=main&logo=githubactions&logoColor=white&label=CI)](https://github.com/ShintoKosei/apple-cross-action/actions/workflows/ci.yml) [![Rust Core](https://img.shields.io/github/actions/workflow/status/ShintoKosei/apple-cross-action/rust-core.yml?branch=main&logo=rust&logoColor=white&label=Rust%20Core)](https://github.com/ShintoKosei/apple-cross-action/actions/workflows/rust-core.yml) [![Release](https://img.shields.io/github/v/release/ShintoKosei/apple-cross-action?display_name=tag&logo=github&logoColor=white&label=Release)](https://github.com/ShintoKosei/apple-cross-action/releases) [![Marketplace](https://img.shields.io/badge/Marketplace-apple--cross--action-2563EB?logo=githubactions&logoColor=white)](https://github.com/marketplace/actions/macos-cross-compile-dmg-packager-linux) [![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-2563EB?logo=apache&logoColor=white)](LICENSE) |
| **GPU 与 WASI 引擎** | [![CUDA PTX64](https://img.shields.io/badge/GPU-CUDA%20PTX64-76B900?logo=nvidia&logoColor=white)](docs/REFERENCE.md) [![Vulkan SPIR-V + UMA](https://img.shields.io/badge/GPU-Vulkan%20SPIR--V%20%2B%20UMA-AC162C?logo=vulkan&logoColor=white)](docs/REFERENCE.md) [![Apple Metal 3.1](https://img.shields.io/badge/GPU-Metal%203.1%20UMA-1D1D1F?logo=apple&logoColor=white)](docs/REFERENCE.md) [![WASI simd128](https://img.shields.io/badge/WASI-simd128-654FF0?logo=webassembly&logoColor=white)](https://github.com/ShintoKosei/llvm-apple-wasi) |
| **NPU / TPU 与形式化** | [![xpu-cc ONNX Opset 18](https://img.shields.io/badge/NPU-ONNX%20Opset%2018%20%7C%20HVX-0F766E)](https://github.com/ShintoKosei/xpu-cc) [![Ascend Da Vinci Cube](https://img.shields.io/badge/Ascend-Cube%2016x16-C2410C)](https://github.com/ShintoKosei/xpu-cc) [![Cloud TPU Pallas](https://img.shields.io/badge/TPU-Pallas%20MXU-1D4ED8)](https://github.com/ShintoKosei/xpu-cc) [![Lean 4 bv_decide](https://img.shields.io/badge/Formal-Lean%204%20bv__decide-4F46E5)](formal/VerifiedBackend.lean) |

支持在 **Linux、Windows（原生 NTFS 与 WSL2）、Android Termux、HarmonyOS 7、iPhone/iPad `a-Shell`** 以及原生 GitHub **`macos-14`/`macos-15` Runner（启用 Apple Metal 3.1 统一内存 GPU 加速）** 上，将 **14 类主流编程语言/跨端框架 + 16 门扩展语言与通用 `Wasm2C` 原生 AOT** 编译、签名并封装为 **macOS（`.dmg`/`.pkg`）**、**iOS/iPadOS（`.ipa`/`.tipa`）** 及 **watchOS / tvOS / visionOS** 产物；默认零账号零证书即可完成自签名构建，按需配置 `.p12`/`.p8` 即可接入正式证书签名、Apple 公证与 TestFlight 分发。

> **5 大非 Mac 宿主平台 + 原生 `macos-14`/`15` Metal 3.1 GPU 模式** × **五大 Apple 目标系统**（`macOS` · `iOS/iPadOS` · `watchOS` · `tvOS` · `visionOS`）× **14 类主流生态 + 16 门扩展语言与 `Wasm2C` AOT** —— 由纯 Rust 内核 **`apple-cross-core`** 驱动（当前版本 **`v3.0.1` / `@v3`**，向下兼容 `@v2` 与 `@v1`；共 **`55` 项子命令**、**`16` 个 Action**）。

## 一、核心管线与全宿主 × 五端支持矩阵

```mermaid
flowchart LR
    S["1. Setup 环境装配<br/>五端 SDK (schema=40)<br/>skip-sdk / Rust 内核"] --> B["2. 多语言编译与异构加速<br/>14 类主流生态 + 16 门扩展语言<br/>CUDA / Vulkan / Metal 批编译与热守护"]
    B --> P["3. 零 lld 内存直链与封包<br/>MH_EXECUTE / .dylib / .framework<br/>纯 Rust codesign · WASI batch · .dmg"]
    P --> V["4. 产物校验与分发交付<br/>UDIF / Mach-O / 签名与真 UI 校验<br/>公证 · TestFlight · cleanup-guard"]
```

| 宿主平台（5 大非 Mac + 原生 macOS） | 目标 Apple 系统（`schema=40`） | 核心工具链、SDK 装配与硬件计算特性 | 权限需求 |
| :--- | :--- | :--- | :---: |
| **🐧 Linux（`x86_64` 与 `arm64`）** | 全部五端 + 模拟器 | 全部主流与扩展语言（Swift 6.4+、LLVM `21->18`、Flutter AOT、RN/Expo、KMP、`.NET 11`、Godot、Unity、Electron、`vcpkg` `otool`/`install_name_tool`） | 零特权 |
| **🪟 Windows（原生 NTFS 与 WSL2）** | 全部五端 + 模拟器（`ReparsePoint == 0`） | **原生（`--native`）**：Win64 LLVM + Rust/PE `.exe` 驱动、Windows 证书库、虚拟 `.framework` 软链、`vcpkg` 工具别名；**WSL2（`ext4`）**：完整 Linux 工具链能力 | **免 UAC / 免开发者模式** |
| **🤖 Android Termux（`aarch64`）** | 全部五端 + 模拟器（冷合成 `17.6s`） | Termux LLVM 21 + Rust 驱动、**Adreno/Turnip/Mali Vulkan `0x07` 统一内存零拷贝（实测 `0.358 GiB/s`，`2.54x`）+ ARMv8 SHA2（`4.27 GiB/s`）**、Swift/Go/Flutter/ARM64 KMP 桥接 | 免 Root 编译 |
| **🏵️ HarmonyOS 7 PC 与手机（`ohos-musl`）** | 全部五端 + 模拟器（冷 `35.1s` / 热 `21.0ms`） | 动态 `musl` Rust、Harmonybrew LLVM 23 + `ld64.lld`、**移动端 Vulkan `0x07` 统一内存 + ARMv8 SHA2/NEON**（无图形服务容器自动回退 `cpu-simd` / WASI） | 零 Root |
| **📱 iOS/iPadOS a-Shell（双轨模式）** | 全部五端 + 模拟器 | **轨道 A（App Store WASI）**：`+simd128` 16B DFA + 单实例 `apple-cross-core.wasm` `Universal2` 直出；**轨道 B（原生）**：**`ios-metal` 统一内存 + ARMv8 SHA2** | 应用沙盒 / SSH |
| **🍎 macOS Runner（`macos-14`/`15` M1–M4）** | 全部五端 + 模拟器（`0s` 原生 SDK） | **原生预装 SDK 直连**（`0 B` 外部下载，直接复用预装 Xcode 五端 SDK，免配 `accept-apple-sdk-license`）+ **`macos-metal` Metal 3.1 统一内存 GPU**、零 `lld` `Universal2` 直链（`39.2x`）、免钥匙串 `codesign` 与免挂载 `UDZO .dmg` 封装（规避 CI 中 `hdiutil` 挂载阻塞与 Keychain 锁死） | 原生 Mac 许可 |

- **全目标产物与 HomeView 兼容**：支持输出 `macOS`（`arm64`/`x86_64`/Universal2 `.app`/`.dmg`/Flat `.pkg`/`.clap`/`.vst3`/`.component`/CLI `binary`）、`iOS`/`iPadOS`（`.ipa`/`.tipa`）、`watchOS`、`tvOS`、`visionOS` 与多切片 `.xcframework`。产出的 iOS `27.2+` WidgetKit `.appex` 扩展与音视频包原生兼容 **Apple HomeView**（无需额外独立 SDK）。
- **线上生产发版实证**：[**`DEEIX-AI/Winc`**](https://github.com/DEEIX-AI/winc)（`10.4k+` Stars，Rust + 自研 CPUI 原生桌面代码编辑器）在正式发版管线 [`.github/workflows/release-macos.yml`](https://github.com/DEEIX-AI/Winc/blob/dev/.github/workflows/release-macos.yml) 中通过本 Action 在 `ubuntu-24.04` Linux Runner 上交叉编译 `aarch64-apple-darwin` 与 `x86_64-apple-darwin` 双架构 Release 二进制，将重负载 Rust 编译阶段卸载出 macOS Runner 并持续交付正式版与 Nightly 安装包（如 [`v0.4.408`](https://github.com/DEEIX-AI/Winc/releases/tag/v0.4.408) `13.9 MB` `arm64` 与 `15.3 MB` `x64` `.dmg`）。

## 二、主流语言生态与扩展语言全宿主构建矩阵

**状态说明**：**`🟢 实机已验证`**（冷启动原生 UI 渲染与交互正常、零崩溃）· **`✅ 上游仓实测`**（真实上游开源仓库完整编译并通过产物签名与结构校验）· **`🧪 SDK 链接已验`**（已通过 `MacOSX.sdk` / `iPhoneOS.sdk` 链接与包结构校验，纳入 `verify-polyglot-oss --strict-real-project` 持续回归）· **`🧬 跨架构桥接`**（ARM64 KMP 桥接或 WASI `mobile-bridge` 重链）。*（🍎 `macos-14`/`15` 原生支持全部主流与扩展语言并启用 Metal 3.1 GPU。）*

### 主流编程语言与跨端客户端框架（14 类核心生态）

| 主流语言 / 跨端框架与代表开源项目（`.dmg` / `.pkg` / `.ipa`） | 🐧 Linux | 🪟 Windows（原生 / WSL2） | 🤖 Android Termux | 📱 iOS/iPadOS（a-Shell / 原生 Shell） |
| :--- | :---: | :---: | :---: | :---: |
| **🧡 Swift** — `nicklockwood/SwiftFormat` · `element-hq/element-x-ios` · `WatchNotes` *(`.dmg` / `.ipa` / watchOS)* | 🟢 `.dmg` · ✅ `.ipa` | 🧬 `.bc` / ✅ WSL2 | ✅ 原生 Swift 6 | 🧬 a-Shell `.bc` / ✅ 原生 |
| **💙 Objective-C** — `objective-see/KnockKnock` · `VLCPlayer (MobileVLCKit 3.7)` *(`.dmg` / `.ipa`)* | 🟢 `.dmg` & `.ipa` | 🟢 原生 & WSL2 | 🟢 `.dmg` & `.ipa` | ✅ a-Shell WASI & 原生 |
| **⚙️ C (CMake / `vcpkg`)** — `libsdl-org/SDL (SDL3)` *(五端 `.ipa` · `Universal2 .dmg` · `6-Slice .xcframework`)* | 🟢 五端全通 | 🟢 原生 & WSL2 | 🟢 五端全通 | 🟢 a-Shell WASI & 原生 |
| **🎮 C++ / ObjC++** — `ocornut/imgui (Metal)` · `DISTRHO / CLAP` *(`.dmg` / `.pkg` / `.vst3` / `.clap`)* | ✅ `.dmg` & `.pkg` | ✅ 原生 & WSL2 | ✅ `.dmg` & `.pkg` | ✅ a-Shell WASI & 原生 |
| **🦀 Rust** — `DEEIX-AI/Winc` · `DioxusLabs/dioxus` · `tauri-apps/tauri (v2)` · `bevyengine/bevy` *(`Universal2 .dmg` / `.ipa`)* | 🟢 `.dmg` & `.ipa` | 🟢 原生 & WSL2 | 🟢 `.dmg` & `.ipa` | 🧬 a-Shell `.bc` / ✅ 原生 |
| **⚡ Zig** — `zigtools/zls` · `floooh/pacman.zig (Sokol Metal)` *(`Universal2 .dmg` / `.ipa`)* | 🟢 `.dmg` & `.ipa` | 🟢 原生 & WSL2 | 🟢 `.dmg` & `.ipa` | 🧬 a-Shell `.bc` / ✅ 原生 |
| **🐹 Go (CGO)** — `fyne-io/fyne` · `dacsang97/gorca` *(`Universal2 .dmg` / `.ipa`)* | 🟢 `.dmg` & `.ipa` | 🟢 原生 & WSL2 | 🟢 `.dmg` & `.ipa` | 🧬 a-Shell `.a` / ✅ 原生 |
| **💜 Kotlin / KMP & CMP** — `joreilly/PeopleInSpace` · `Compose Multiplatform (Skiko Metal)` *(`.dmg` / `.ipa`)* | 🟢 x64 · 🧬 ARM64 | 🧬 `.bc` / 🟢 WSL2 | 🧬 ARM64 KMP 桥接 | 🧬 a-Shell `.bc` & 桥接 |
| **☕ Java 21 (`jlink`)** — `libgdx/libgdx-demo-superjumper` *(30-Mach-O `.dmg` / Flat `.pkg`)* | ✅ `.dmg` & `.pkg` | ✅ 原生 & WSL2 | ✅ OpenJDK 21 `jlink` | 🧬 a-Shell JLI 桥接 |
| **🟣 C# / F# (.NET 11)** — `AvaloniaUI/Avalonia` *(18-Mach-O `Universal2 .dmg` / NativeAOT `.ipa`)* | ✅ `.dmg` & `.ipa` | ✅ 原生 & WSL2 | ✅ ARM64 AOT 出包 | 🧬 a-Shell AOT 桥接 |
| **🌐 TypeScript / JS** — `expo/examples (RN 0.81)` · `electron` · `oven-sh/bun` *(`.dmg` / `.pkg` / `.ipa`)* | 🟢 `.dmg` / `.pkg` / `.ipa` | 🟢 原生 & WSL2 | 🟢 H5 · ✅ Expo | ✅ 小程序 · 🧬 RN 桥接 |
| **🐍 Python 3.13** — `beeware/toga` *(88-Mach-O `Universal2 .dmg` / `.ipa`)* | ✅ `.dmg` & `.ipa` | ✅ 原生 & WSL2 | ✅ Python 3.13 封包 | 🧬 a-Shell Py3.13 桥接 |
| **🐦 Dart / Flutter** — `localsend/localsend` *(Release AOT + Rust FFI + `hook/build.dart` `.dmg` / `.ipa`)* | 🟢 `.dmg` & `.ipa` | ✅ `.dmg` / 🟢 WSL2 | 🟢 `.dmg` & `.ipa` | 🧬 a-Shell / ✅ 原生 |
| **🤖 Godot 4 & 🕹️ Unity 6** — `godot-demo-projects` · `daggerfall-unity` · `Unity 6000` *(`.dmg` / `.ipa`)* | 🟢 `.dmg` & `.ipa` | ✅ 原生 / 🟢 WSL2 | ✅ 模板导出 & IL2CPP | 🧬 a-Shell `.pck` / IL2CPP |

<details><summary><b>展开查看：其余 16 门扩展语言、科学计算与 Wasm2C 原生 AOT 支持矩阵（Lean 4 · Lua · MoonBit · Nim · V · Odin · D · Ruby · PHP · Scala · Elixir · Haskell · Pascal · OCaml · Scheme · Fortran · Wasm2C）</b></summary>

| 扩展语言 / 工具链与代表上游开源仓库（`.dmg` / `.pkg` / `.ipa`） | 🐧 Linux | 🪟 Windows（原生 / WSL2） | 🤖 Android Termux | 📱 iOS/iPadOS（a-Shell / 原生 Shell） |
| :--- | :---: | :---: | :---: | :---: |
| **∀ Lean 4 + 🦀 SIMD Rust** — `TelegramSyncCore` · `SyncVault` *(`.dmg` / `.ipa` / `.xcframework`)* | ✅ `41.1x` 零 `lld` | ✅ 原生 & WSL2 | ✅ 原生 C99 + SIMD | ✅ a-Shell WASI & 原生 |
| **🌙 Lua 5.4 / Luau** — `Stabyourself/mari0` · `love2d/love` *(`13.4 MiB .dmg` · `125 KB .ipa`)* | ✅ `.dmg` & `.ipa` | ✅ `.dmg` / ✅ WSL2 | 🧪 `.love` + 零 `lld` | ✅ a-Shell WASI & 原生 |
| **🥮 MoonBit** — `moonbit-community/cmark.mbt` *(零 Clang 双端 C99 `Universal2 .dmg` / `.ipa`)* | ✅ `.dmg` (`3.50x`/`5.74x`) | 🧪 原生 & ✅ WSL2 | 🧪 C99 + 零 `lld` | ✅ a-Shell WASI `Universal2` |
| **👑 Nim** — `treeform/jsony` · `nimble` *(`--mm:orc` 4.79 万行 Auto-PCH `nimcache` `.dmg`)* | ✅ `.dmg` (`1.84x`/`21.5x`) | 🧪 原生 & ✅ WSL2 | 🧪 原生 Nim C99 | ✅ a-Shell WASI `Universal2` |
| **🔷 V (`vlang`)** — `vlang/v` · `vlang/ui` *(`v -os macos` 503 KB Darwin C99 `Universal2 .dmg`)* | ✅ `.dmg` (`1.90x`/`23.2x`) | 🧪 原生 & ✅ WSL2 | 🧪 原生 V C99 | ✅ a-Shell WASI `Universal2` |
| **🔱 Odin** — `odin-lang/examples` *(108-Obj `darwin_arm64/amd64` `Universal2 .dmg`)* | ✅ `.dmg` (`1.40x`/`1.69x`) | 🧪 原生 & ✅ WSL2 | 🧬 LLVM `.bc`/`.o` | 🧬 a-Shell `.bc` / 🧪 原生 |
| **🔴 D (`LDC2`) & 💎 Crystal** — `dlang/undeaD` · `Dplug` *(零 Clang `-betterC` `Universal2 .dmg`)* | ✅ `.dmg` (`2.63x`/`4.86x`) | 🧪 原生 & ✅ WSL2 | 🧬 LDC2 LLVM `.o` | 🧬 a-Shell `.bc` 重链 |
| **♦️ Ruby / mruby** — `mruby/mruby` · `Taylor` *(`mrbc` RiteVM `RITE0300` 零 Clang `Universal2 .dmg`)* | ✅ `.dmg` (`2.72x`/`5.72x`) | 🧪 原生 & ✅ WSL2 | 🧪 原生 `mrbc` C99 | ✅ a-Shell WASI `Universal2` |
| **🐘 PHP** — `crazywhalecc/static-php-cli` · `NativePHP` *(`182 KB` PHAR + `micro.sfx` Flat `.pkg`)* | ✅ `.pkg` (`1.76x`/`3.58x`) | 🧪 原生 & ✅ WSL2 | 🧪 `spc` PHAR 封包 | ✅ a-Shell WASI 封包 |
| **💎 Scala 3 & Clojure** — `scala/scala3-example-project` *(`scalac 3.10` + 零 `lld` JLI `.pkg`)* | ✅ `.pkg` (`1.34x`/`4.20x`) | 🧪 原生 & ✅ WSL2 | 🧪 OpenJDK 21 JAR | 🧬 a-Shell JLI 桥接 |
| **💧 Elixir / Erlang & Gleam** — `elixir-plug/plug_crypto` *(6 `.beam` + NIF `.so` + `allow-jit` `.dmg`)* | ✅ `.dmg` (`1.31x`/`3.39x`) | 🧪 原生 & ✅ WSL2 | 🧪 BEAM + NIF `.so` | ✅ a-Shell BEAM 封包 |
| **λ Haskell (GHC)** — `haskell/filepath` · `shellcheck` *(GHC `-fllvm` + SDK `libiconv` `.dmg`)* | ✅ `.dmg` (`1.13x`/`1.97x`) | 🧬 `.bc` / ✅ WSL2 | 🧬 LLVM `.bc` + RTS | 🧬 a-Shell `.bc` 重链 |
| **🏛️ FreePascal (Lazarus)** — `Xor-el/HashLib4Pascal` · `lazpaint` *(`fpc` Mach-O + `Cocoa` `.dmg`)* | ✅ `.dmg` (`Cocoa`) | 🧪 原生 & ✅ WSL2 | 🧬 FPC `.o` + `ld64` | 🧬 a-Shell `.bc` 重链 |
| **🐫 OCaml & λ Scheme** — `bcpierce00/unison` · `gambit/gambit` *(零 Clang `-output-obj` 与 `gsc` `.dmg`)* | ✅ `.dmg` (`3.26x`/`5.49x`) | 🧪 原生 & ✅ WSL2 | 🧪 C99 & `Caml1999X` | ✅ a-Shell WASI `Universal2` |
| **📐 Fortran / Julia / R** — `Reference-LAPACK/lapack` *(9-TU 双端 BLAS + `Accelerate` `.dmg`)* | ✅ `.dmg` (`6.66x`/`8.67x`) | 🧪 原生 & ✅ WSL2 | 🧪 `f2c`/`flang` BLAS | ✅ a-Shell C99 BLAS |
| **🕸️ Wasm2C 原生 AOT** — `WebAssembly/wabt` *(零 Clang 双端 `.wasm -> C99` `.dmg` / `.ipa`)* | ✅ `.dmg` (`3.19x`) & `.ipa` | 🧪 原生 & ✅ WSL2 | 🧪 `wasm2c` + 零 `lld` | ✅ a-Shell WASI `Universal2` |
| **🛡️ 编译期段加密加固** — `adamyaxley/Obfuscate` *(LLVM `-fpass-plugin` + `__DATA,__enc_vault`)* | ✅ `.dmg` & `.ipa` (零明文) | ✅ 原生 & WSL2 | ✅ 段流加密深签 | ✅ a-Shell WASI & 原生 |

> 各项目完整 SHA-256 产物台账、多宿主实机冷启动审计明细及 `mobile-bridge` 跨架构链接说明统一归档于 [docs/ENGINEERING-NOTES.md](docs/ENGINEERING-NOTES.md)。

</details>

## 三、快速上手（`@v3`）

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
          platform: ios          # 或设为 "macos" 输出并行 zlib-rs SIMD UDZO .dmg
          create-tipa: "true"
# 注：如希望直接使用预装官方 SDK 并启用硬件 GPU 加速，可将环境切换为 `runs-on: macos-15`（无需配置 `accept-apple-sdk-license`，
# 自动零下载复用 Runner 内置 Xcode SDK，并启用 Apple Metal 3.1 统一内存 GPU、零 lld 直链与免挂载 UDZO .dmg 封装）。
```

```bash
# 本机统一 CLI（Linux、Windows/WSL2、Android Termux、HarmonyOS 7；自动在 PATH 暴露 otool / install_name_tool 兼容 vcpkg）：
./bin/apple-cross doctor
./bin/apple-cross setup --accept-apple-sdk-license --enable-ios --install-swift
eval "$(./bin/apple-cross env)"
./bin/apple-cross package-ipa --app-name MyApp --bundle-id com.example.myapp --arm64-binary build/MyApp
# 纯原生 Windows PowerShell（零 WSL2、免 UAC、NTFS ReparsePoint == 0）：
#   .inpple-cross.ps1 --native setup --accept-apple-sdk-license --enable-ios
```

<details><summary><b>可选第二层工作流：自动签发描述文件 -> Flutter iOS Release AOT 构建 -> 真 UI 校验 -> 直传 TestFlight + 密钥粉碎</b></summary>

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

## 四、Action 可用参数一览（`@v3`，向下兼容 `@v2` / `@v1`）

全部 16 个 Action 均基于零 npm 依赖 `node24` 运行时构建（`@v3` 对应 `v3.x` 全量 16 个 Action；`@v2` 锁定维护 `v2.1.x` 14 个 Action 契约，`@v1` 保留兼容 `v1.8.x`），完整输入、输出与环境变量详见[全量参考手册](docs/REFERENCE.md)：

<details><summary><b>展开查看：全部 16 个 @v3 Action 核心参数与默认值速查表</b></summary>

| Action 分组 | 核心可用参数与默认值 | 作用说明 |
| :--- | :--- | :--- |
| **`actions/setup@v3`**（及根 `@v3`） | `accept-apple-sdk-license`（`"false"`）、`skip-sdk`（`"false"`）、`sdk-mode`（`"full"` \| `"minimal-stubs"`）、`sdk-cache-dir`、`sdk-major-version`（自动最新）、`deployment-target`（`"13.0"`）、`enable-ios`（`"false"`）、`enable-watchos` / `enable-tvos` / `enable-visionos` / `enable-all-apple-sdks`、`install-swift` / `swift-version`、`brew-deps`、`mirror-profile`（`"auto"` \| `"cn"`） | 装配并缓存五端 SDK（`schema=40`）或 `<1s` 免 CDN 路径、纯 Rust 核心、LLVM/Swift/Go/Zig/`vcpkg`（`otool`/`install_name_tool`）包装器与 Homebrew 依赖瓶 |
| **`actions/package@v3`**（macOS） | `app-name`、`bundle-id`、`version`（`"1.0.0"`）、`bundle-type`（`"app"` \| `"plugin"` \| `"framework"` \| `"binary"`）、`arm64-binary` / `x64-binary` / `universal`（`"false"`）、`app-bundle`、`icon-path`、`info-plist-extra`、`codesign-identity`（`"adhoc"`）、`p12-base64` / `p12-password` / `cert-sha1` / `windows-cert-thumbprint`、`entitlements-path`、`build-dmg`（`"true"`）、`build-pkg`、`build-xcframework`、`channels`（如 `"app-store,developer-id"`）、`notarize` / `notary-submission-id` | 剥离、对齐、签名（保留预签 Hardened Runtime 与嵌套 Helper 独立权限）、公证并打包 macOS `.app`、`.dmg`、Flat `.pkg`、音频插件、`.xcframework.zip` 与 Homebrew Cask |
| **`actions/package-ipa@v3`**（iOS） | `app-name`、`bundle-id`、`min-ios-version`（`"16.0"`）、`arm64-binary` / `app-bundle`、`icon-path`（自动生成不透明 RGB `@2x`/`@3x` 与 `CFBundleIcons`）、`info-plist-extra`、`allow-local-networking`（`"false"`）、`scene-delegate-class`、`resources-dir` / `frameworks-dir`、`codesign-identity`（`"adhoc"`）、`p12-*` / `cert-sha1` / `mobileprovision-*` / `entitlements-path` / `preserve-raw-entitlements`、`package-format`（`"ipa"` \| `"tipa"` \| `"both"`） | 组装、8B `stroff` 对齐、注入全尺寸不透明桌面图标与 Scene 桥接、自底向上签名并输出 `.ipa` / `.tipa` |
| **多生态构建器**（`build-xcodeproj`、`build-flutter-ios`、`build-rn-ios`、`build-unity-apple`、`build-lean-rust`、`build-polyglot`、`setup-kotlin-native`、`package-miniapp`） | `project-path` / `project-dir`、`platform`（全部五端）、`arch`（`"arm64"` \| `"x86_64"` \| `"universal"`）、`runtime-profile`（`"auto"` \| `"turbo"` \| `"nano"` \| `"none"`）、`stack`（`"lean-rust"` \| `"lean-only"` \| `"rust-only"`）、`output-format`（`"xcframework"` \| `"dylib"` \| `"framework"` \| `"dmg"` \| `"ipa"`）、`build-mode`、`enable-native-assets`（`"true"`）、`auto-build-gen-snapshot`（`"auto"`）、`use-pch`、`kotlin-version`（`"2.5.0"`）、`engine` | 零 Mac 端到端构建 SwiftUI/SwiftPM、**Lean 4 + `#![no_std]` SIMD Rust**、Flutter（Release AOT + `hook/build.dart` + iOS 26+ SwiftUI）、RN/Expo、Unity、KMP、扩展多语言与小程序 |
| **校验、直传与清理**（`verify`、`provision`、`upload-testflight`、`cleanup-guard`） | `path`、`arches`、`require-signed`（`"true"`）、`require-authentic-ui`（`"false"`）、`ui-stack`；`bundle-id`、`profile-type`（`"IOS_APP_STORE"`）、`app-store-connect-key-id` / `issuer-id` / `private-key`；`artifact-path`、`auto-build-number`、`testflight-groups`、`whats-new`；`secret-paths`、`transient-dirs`、`shred-passes`（`"1"`） | 免 SDK 包结构与反桩真 UI 校验、免钥匙串 ASC 自动签发、并发分片直传 TestFlight 以及 `node24` 无条件密钥覆写清理 |

</details>

## 五、🦀 全链路纯 Rust 核心（`v3.0.1`、`55` 子命令）、零 `lld` `Universal2` 直链引擎与异构加速架构

`crates/apple-cross-core` 是**零 C 构建依赖、零外部 FFI crate** 的 5 成员纯 Rust 微工作区（`edition = "2024"`、**`rustc >= 1.85.0`** MSRV），内嵌 **7 颗免 `nvcc` CUDA / Vulkan / Apple Metal 3.1 硬件计算核函数**（桌面锁页显存 + **移动端零拷贝统一内存 `0x07` / `StorageModeShared` 与 ARMv8 `FEAT_SHA256` 硬件指令**）：支持 **单次解析双 IR（`arm64` + `x86_64`）`Mega-Batch` 批编译器**（`sdk-symtab`、`-O1` 窥孔优化缩减 `12.1%` 指令，**`zlib`、`cJSON` 与 3.3 万行 `gumbo-parser` 100% 纯 GPU 直通**）、**零 `.o` 落盘零 `ld64.lld` 内存直出 `Universal2` 直链器（`gpu-direct-link`）**、**4 路一致 `gpu-prelink`**、**亚毫秒 `TCP_NODELAY` `gpu-daemon`**、**`xpu-cc` NPU/TPU 张量化词法引擎**、**`rust-gpu-cc` MIR 直链编译器**、**`lsp-bsp`** 补全及 **6 链路着色器管线**：

```bash
# 1. 三目标构建：本机原生（Linux / Win 原生与 WSL2 / Termux / HarmonyOS 7）· WASI (+simd128, a-Shell) · iOS 原生 Mach-O
cargo build --release --manifest-path crates/apple-cross-core/Cargo.toml
RUSTFLAGS="-C target-feature=+simd128" cargo build --release --target wasm32-wasip1 --manifest-path crates/apple-cross-core/Cargo.toml
cargo build --release --target aarch64-apple-ios --manifest-path crates/apple-cross-core/Cargo.toml

# 2. 运行 71 项工作区单测、零 lld 内存直链对照构建、SourceKit-LSP/clangd 补全生成与 6 链路着色器自检
cargo test --workspace --release --locked --manifest-path crates/apple-cross-core/Cargo.toml
./crates/apple-cross-core/target/release/apple-cross-core gpu-build-project --spec project.json --ab-compare --direct-link
./crates/apple-cross-core/target/release/apple-cross-core lsp-bsp --project-dir . --platform ios --deployment-target 17.0
./crates/apple-cross-core/target/release/apple-cross-core shader-matrix --run-self-test
```

- **版本基线指标（`v3.0.1`）**：5 成员纯 Rust + Lean 4 形式化验证工作区提供 **`55` 项子命令** 与 **`16` 个 Action**（WASI `apple-cross-core.wasm` **`4.87 MiB`**；**物理 RTX 4090 单次解析双架构零 Clang `Universal2 .dmg`**：128-TU **WSL2 冷构建 `242.62 ms`** / **增量 `187.35 ms`**（Win NTFS `404.13 ms`，双端逐字节一致 `19,401 B`），**400-TU 零 `lld` 直链 Win 墙钟 `178.43 ms`（内核 `54.77 ms` / 直链 `0.26 ms`）**；**物理一加 15（`SM8850` / `Adreno 840` / `Hexagon V73`）三宿主实测**：`android-termux-vulkan` 统一内存零拷贝 4 MiB DFA **`0.3578 GiB/s`**（较本机 CPU 快 **`2.54x`**、较桌面 PCIe Vulkan 快 **`26.50x`**），ARMv8 `SHA2` **`4.2673 GiB/s`**，手机端直出 128-TU `.dmg` **`70.63 ms`** / `.ipa` **`77.02 ms`**（iOS `27.2.1` 冷启 **`585.46 ms`** 零崩溃），`HarmonyOS 7` 8-SDK 热缓存 **`20.95 ms`（`1,674.6x`）**；**形式化与异构后端**：Lean 4 `bv_decide`（`725,525` 用例）+ `LoongArch64`/`RISC-V 64` `ELF64` + **昇腾 Cube `16x16`** + **`xpu-cc` ONNX Opset 18（DirectML `88.96 MiB/s` `14.60x` / CUDA 13 `79.75 MiB/s` `12.62x`）** + **`rust-gpu-cc`（WSL2 `36.11 ms`，Win 较 `cargo` 快 `4.12x`、省磁盘 `102x–165x`）**；**Rust `71 passed` 零告警**，`pytest` **`418+ passed`**）。

### 🛡️ GitHub Actions Runner 与全宿主硬件加速及 SDK 装配矩阵

| Runner / 宿主机层级 | SDK 来源与许可装配方式 | 激活的硬件计算后端（`runner-probe`） | 实测 / 架构级性能对比 |
| :--- | :--- | :--- | :--- |
| **🍎 `macos-14` / `macos-15` 及本地 Mac（Apple Silicon M1–M4）** | **直接复用预装官方 Xcode SDK（`0 B` 外部下载、无需 `accept-apple-sdk-license`、遵循原生 Apple 宿主 EULA）** | **`macos-metal` Apple Metal 3.1 零拷贝统一内存（`MTLStorageModeShared`）** + ARMv8 `FEAT_SHA256` | **零 `lld` `Universal2` 直链快 `39.21x`** *（实测）* · **免 `hdiutil`/Keychain 阻塞** · **统一内存 GPU 核函数卸载快 `3x–8x`** *（架构估算）* |
| **🐧 `ubuntu-24.04` / `ubuntu-24.04-arm` 与 `windows-latest`（免费 CPU）** | 按需拉取官方 CLT（`accept-apple-sdk-license: "true"`，任务结束自动清理）或 **`minimal-stubs` / `skip-sdk`** | 自动过滤软件模拟 Mesa `llvmpipe` Vulkan -> **`cpu-simd` 指令集（`AVX-512`/`AVX2`+`SHA-NI` / `NEON`+`FEAT_SHA256`）** | **`0` macOS CI 计费分钟（省 `10x` 倍率）** · **`SHA-NI` 签名快 `6.49x`** · **免挂载 `.dmg` 完整性校验快 `31.62x`** *（实测）* |
| **🚀 Larger GPU Runner（`T4`/`L4`）与独显工作站（`RTX 4090`）** | 按需 CLT、`local-sdk-path` 或 `minimal-stubs` | **`linux-cuda` / `win-cuda` / `wsl2-cuda`（`PTX64 sm_75` 免 `nvcc`）** + **`ONNX CUDA 13 / DirectML`** | **整包 `.c -> .dmg` 快 `6.30x–109.4x`** · **热显存改 1 行内核 `0.262 ms`（墙钟 `3.21 ms`）** · **DFA `2.35 GiB/s` & CPU SHA-NI `27.32 GiB/s`** *（RTX 4090 实测）* |
| **🤖 Termux · 🏵️ 鸿蒙 7 · 📱 iOS/iPadOS `a-Shell`** | 端侧 `.sdk-shared-pool` 硬链池（节省 `75%` 磁盘）或 WASI sysroot | **`termux-vulkan` / `harmonyos-vulkan` `0x07` UMA** + **`ios-metal` UMA** + **`npu-qnn-hvx`** + WASI `+simd128` | **`Adreno 840` UMA DFA `0.358 GiB/s`（`2.54x` 手机 CPU / `26.5x` 桌面 PCIe Vulkan）** · **WASI 热态 `batch` 快 `61.24x`** *（一加 15 与沙盒实测）* |

### ⚡ 整项目加速关闭 vs 加速开启构建耗时对比（物理 RTX 4090 与一加 15 `SM8850` 实测）

| 真实工程 / 构建管线阶段 | 关闭加速基线（GPU OFF） | 多核 CPU SIMD / 移动端 UMA | 物理 **RTX 4090**（`cuda` / DirectML）实测 | 实测加速比 |
| :--- | :---: | :---: | :--- | :---: |
| **零 `.o` 零 `lld` `.c → .dmg`（`Gumbo` / `128-TU` / `400-TU`）** | `Gumbo-12` `429.62 ms`（`400-TU` `5,581 ms`） | **一加 15 128-TU `.dmg` `70.63 ms`** · **Win `400-TU` 内核 `54.77 ms`** | **RTX 4090 `wsl2-cuda` `Gumbo-12` `67.55 ms`（`6.30x`）** · **内存零 `lld` 直链 `0.26–0.30 ms`** | **🚀 `6.30x`–`109.4x`** |
| **`TCP_NODELAY` `gpu-daemon` 亚毫秒级增量重编** | `159.19–2,326 ms`（冷启） | **WSL2 内核 `0.262 ms`**（CLI 墙钟 `3.21 ms`） | **WSL2 心跳 `1.06 ms` / 改 1 行墙钟 `3.21 ms`** · **Win NTFS 内核 `4.91 ms`（墙钟 `30.04 ms`）** | **🚀 `20.8x`–`70.8x`** |
| **`rust-gpu-cc`（`rustc 1.101.0` MIR → `Universal2 .dmg`）** | `cargo --release`：Win `508.91 ms` / WSL2 `54.66 ms` | **一加 15 阶段 B `18.12 ms`** · **WSL2 阶段 B `15.05 ms`** | **A+B WSL2 `36.11 ms`（`1.51x`）/ Win `123.39 ms`（`4.12x`，阶段 B `13.11x`）** · **省磁盘 `102x–165x`** | **🚀 `1.51x`–`13.11x`** |
| **L1 4 MiB DFA + 16 MiB `codesign` 与 ONNX 双 EP** | ORT CPU `228.8–236.1 ms`（49 文件真实 C99） | **一加 15 `Adreno 840` UMA `0.358 GiB/s`（`2.54x`）** · **SHA-NI `27.32 GiB/s`** | **RTX 4090 `win-cuda` DFA `1.66 ms`（`2.347 GiB/s`）** · **ONNX DirectML `15.67 ms`（`14.60x`）/ CUDA `18.71 ms`（`12.62x`）** | **🚀 `2.29x`–`14.60x`** |
| **8-SDK 合成、L2 机器码编码与 Swift DAG** | `2m 31s`（`2 GiB` 传统展开） | **鸿蒙 7 热缓存 `20.95 ms`（`1,674.6x`）** · `.sdk-shared-pool/` `10.26s` | **RTX 4090 `wsl2-cuda` L2 `9,362.5 TU/s`（`1.86M ops/s`）** · **128 文件 Swift DAG WSL2 `0.38 ms` / Win `0.59 ms`** | **🚀 `20x`–`1,674x`** |

<details><summary><b>展开查看：独立全平台 GPU 与着色器编译能力矩阵（macOS Apple Silicon · Linux · Windows Native · WSL2 · Android · HarmonyOS · iOS）</b></summary>

| 着色器 / GPU 编译链路 | 🍎 macOS (`macos-14`/`15` M1–M4) | 🐧 Linux (`x86_64`/`arm64`) | 🪟 Windows Native (`MSVC`) | 🐧 WSL2 (`GPU-PV`) | 🤖 Android (`Termux`) | 🏵️ HarmonyOS 7 (`musl`) | 📱 iOS/iPadOS (`a-Shell` WASI / 原生) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`GLSL -> SPIR-V` (`0x07230203`)** | ✅ 内置纯 Rust + MoltenVK / `glslc` | ✅ 内置纯 Rust + `glslc` + **Vulkan 实跑** | ✅ 内置纯 Rust + `glslc` + **`win-vulkan` 实跑** | ✅ 内置纯 Rust + `glslc` + Vulkan | ✅ 内置纯 Rust + `libvulkan.so` 实跑 | ✅ 内置纯 Rust + `libvulkan.so` 实跑 | ✅ 内置 WASI 纯 Rust（`0.80 ms` 零子进程） |
| **`HLSL -> SPIR-V` (`[numthreads]` CS 6.0)** | ✅ 内置纯 Rust + `dxc` / Metal 转换器 | ✅ 内置纯 Rust + `dxc` + **Vulkan 实跑** | ✅ 内置纯 Rust + `dxc` + **`win-vulkan` 实跑** | ✅ 内置纯 Rust + `dxc` + Vulkan | ✅ 内置纯 Rust + `libvulkan.so` 实跑 | ✅ 内置纯 Rust + `libvulkan.so` 实跑 | ✅ 内置 WASI 纯 Rust（`0.04 ms` 零子进程） |
| **`SPIR-V -> MSL`（Apple Metal 3.1 `.metal`）** | ✅ 内置纯 Rust SSA + 原生 Metal 3.1 | ✅ 内置纯 Rust SSA 反编译 + `spirv-cross` | ✅ 内置纯 Rust SSA 反编译 + `spirv-cross` | ✅ 内置纯 Rust SSA 反编译 + `spirv-cross` | ✅ 内置纯 Rust Metal 3.1 生成器 | ✅ 内置纯 Rust Metal 3.1 生成器 | ✅ 内置 WASI 纯 Rust（`0.10 ms` 零子进程） |
| **`MSL -> AIR`（Darwin `0x0B17C0DE` `.air`）** | ✅ **原生 `xcrun metal`** + 内置 `air64` | ✅ `llvm-as` `air64` 位码（`2.2 KB`）+ 内置 | ✅ 自动探测官方 `metal.exe` + `llvm-as` `air64` | ✅ 跨 `/mnt/c` 调 `metal.exe` + `llvm-as` `air64` | ✅ Termux `llvm-as` `air64` + 内置位码 | ✅ Harmonybrew `llvm-as` `air64` + 内置 | ✅ 内置 WASI 纯 Rust `0x0B17C0DE` 位码合成 |
| **`AIR -> metallib`（Apple `MTLB` `.metallib`）** | ✅ **原生 `xcrun metallib`** + 纯 Rust `MTLB` | ✅ 内置纯 Rust `MTLB` 封包器（含 `SHA-256`） | ✅ 自动探测 `metallib.exe` + 内置 `MTLB` 封包 | ✅ 跨 `/mnt/c` `metallib.exe` + 内置 `MTLB` | ✅ 内置纯 Rust `MTLB` 封包 + 运行时桥接 | ✅ 内置纯 Rust `MTLB` 封包 + 运行时桥接 | ✅ 内置 WASI `MTLB` 封包 + `MTLDevice` 桥接 |
| **`CUDA (.cu) -> PTX`（免 `nvcc` `sm_75`）** | ✅ 免 `nvcc` Clang `nvptx64` + 内置纯 Rust | ✅ 免 `nvcc` `clang -x cuda` + 内置纯 Rust | ✅ 免 `nvcc` Win Clang `nvptx64` + 内置纯 Rust | ✅ 免 `nvcc` Clang `nvptx64` + 内置纯 Rust | ✅ Termux Clang `nvptx64` + 内置纯 Rust | ✅ Harmonybrew Clang `nvptx64` + 内置纯 Rust | ✅ 内置 WASI 纯 Rust PTX64 生成（`0.07 ms`） |
| **`零 lld 双架构直链 + 7 颗硬件核函数`** | ✅ **`macos-metal` Metal 3.1 UMA** + `FEAT_SHA256` | ✅ `cuda` / `vulkan` / `cpu-simd` | ✅ **RTX 4090 `win-cuda` + Winsock** | ✅ **RTX 4090 `wsl2-cuda`（`3.21 ms`）** | ✅ **`Adreno 840` UMA (`2.54x`)** + SHA2 | ✅ `harmonyos-vulkan` UMA + SHA2 | ✅ **`ios-metal` UMA** + WASI `simd128` |

</details>

## 六、三层能力与凭据边界声明

| 能力层级 | 所需凭据 | 支持能力 | 明确边界 |
| :--- | :--- | :--- | :--- |
| **默认层级（零密钥）** | 无（纯 Rust `codesign` 自签名） | 主流与扩展语言 + `Wasm2C` 原生 AOT 五端编译、自签名、打包 `.dmg`/`.pkg`/`.ipa`/`.tipa`/`.xcframework`、包结构与反桩真 UI 校验 | **不可**直接上传 App Store 或直装未越狱实体 iPhone（需经 AltStore/SideStore 或第一层重签） |
| **可选第一层（证书签名）** | `.p12`（密码或 Windows 证书库）+ `.mobileprovision` | 正式 Developer ID 与 Apple Distribution / Ad-Hoc / Development 签名（`cert-sha1`）、实体 iPhone 安装、Gatekeeper 就绪 `.app`/`.dmg`/`.pkg` | 不含云端公证与 TestFlight 直传（需叠加第二层） |
| **可选第二层（ASC `.p8` API）** | App Store Connect API `.p8` 密钥（兼容 `APPSTORE_*` 别名） | 纯 Rust `asc-jwt`、macOS 公证与装订（`notary-submission-id`）、免钥匙串自动签发描述文件（`actions/provision`）、并发直传 TestFlight（`actions/upload-testflight`）、无条件密钥清理（`actions/cleanup-guard`） | 需具备有效 Apple Developer Program 会员资格 |

## 七、完整文档、姊妹仓与开源许可

- **[全量参考手册](docs/REFERENCE.md)** — 全部 16 个 Action（`@v3`，向下兼容 `@v2` / `@v1`）输入输出、`apple-cross` 与纯 Rust `apple-cross-core` CLI（`55` 项子命令）、5 大非 Mac 宿主平台与原生 macOS Metal 模式、多生态构建与 TestFlight / 公证 / `cleanup-guard`。
- **[工程发现与实测台账](docs/ENGINEERING-NOTES.md)** — 全量工程发现归档（`F01`–`F64` + `B1`–`B9`）、桌面 RTX 4090 与一加 15（`SM8850` / `Adreno 840` / `Hexagon V73` / `HarmonyOS 7` / `iOS 27.2.1`）真机审计及完整 SHA-256 产物台账。
- **[版本更新日志](CHANGELOG.md)** — 完整中英双语发布历史（`v3.0.1` 至 `v1.0.0`）。

| 场景需求 | 推荐仓库 | 许可证 |
| :--- | :--- | :---: |
| 零 Mac 五端编译、签名、公证、全格式打包、产物完整性/真 UI 校验与 TestFlight 直传 | [**`ShintoKosei/apple-cross-action`**](https://github.com/ShintoKosei/apple-cross-action)（本仓） | `Apache-2.0` |
| 面向 NPU / TPU / GPU 的张量化词法前端（ONNX Opset 18 / Hexagon `vlut32` / 昇腾 Cube / Pallas） | [**`ShintoKosei/xpu-cc`**](https://github.com/ShintoKosei/xpu-cc) | `Apache-2.0` |
| 面向 `📱 iOS/iPadOS a-Shell` 与 WASI 的精简 LLVM/Clang/LLD `wasm32-wasip1` 工具链 | [**`ShintoKosei/llvm-apple-wasi`**](https://github.com/ShintoKosei/llvm-apple-wasi) | `Apache-2.0 WITH LLVM-exception` |
| 无头真 iOS / macOS 虚拟机启动、实时 UI 树/截屏/音频 E2E 或 CocoaPods `xcodebuild` | [**`ShintoKosei/xcode-linux-arm-action`**](https://github.com/ShintoKosei/xcode-linux-arm-action) | `GPL-3.0-only` |

> **兼容性与开源许可**：GitHub Marketplace 注册名称为 **Apple Cross-Compile & DMG/IPA Packager (Linux)**（原名 `ShintoKosei/macos-cross-action`，永久 `301` 重定向、`macos-cross` CLI 及 `@v2` / `@v1` 浮动标签同步保留兼容）。零 npm 依赖（`runs.using: "node24"`）、零苹果专有二进制再分发，统一由纯 Rust + WASI 核心引擎（`crates/apple-cross-core` `v3.0.1`）驱动。本项目基于 [`Apache-2.0`](LICENSE) 协议开源（[`NOTICE`](NOTICE) · [`SECURITY.md`](SECURITY.md)）。设置 `accept-apple-sdk-license: "true"` 即表示确认接受 [Apple Xcode and Apple SDKs Agreement](https://www.apple.com/legal/sla/docs/xcode.pdf)；任务结束时 `dist/post.mjs` 与 `actions/cleanup-guard` 会无条件擦除临时 SDK 与全部签名密钥。

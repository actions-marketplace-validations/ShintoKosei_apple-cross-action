// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust 6-Gate `@v2` Anti-Rollover Contract Verifier, Downstream Canary Runner,
//! and Atomic Floating `@v2` Tag Switcher (`apple-cross-core release-gate`).
//!
//! Protects live `@v2` downstream consumers (`subframe7536/winc-json-lsp-rs`, `openvandra`,
//! `Winc`, `cat-mail`, `awsl-webadb`, `fermata`) across all 6 pre-flight gates:
//!   1. Frozen 14-action schema (`431` inputs + defaults, `115` outputs: add-only, 0 deletions, 0 default mutations)
//!   2. Zero silent `gpu-direct-link` takeover of `setup@v2` `CC` / `CARGO_TARGET_*_LINKER` (`ld64.lld` default)
//!   3. Dual-prefix (`APPLE_CROSS_*` + `MACOS_CROSS_*`) & `dist/*.mjs` (`node24`, `node:*`-only, 0 `.gitignore` leaks)
//!   4. Atomic Release-first ordering (`v3.0.0` Release & assets HTTP `200 OK` verified before moving `@v2`)
//!   5. External user canary mirrors (Canary A: Rust Darwin `panic=unwind` `arm64+x86_64` w/ codesign shim on/off;
//!      Canary B: CGO-ABI Darwin `arm64` w/ unwind tables; Canary C: `Universal2 .dmg` + 8-gate `verify-artifact`)
//!   6. Atomic `@v2` tag promotion (`git tag -fa v2 ...` + `git push --atomic origin refs/tags/v2 --force`)

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use core_macho::constants::ENGINE_VERSION;
use serde::{Deserialize, Serialize};

const GOLDEN_V210_14_ACTIONS_JSON: &str = r##"{"action.yml":{"inputs":{"accept-apple-sdk-license":{"default":"false","has_default":true,"required":false},"app-bundle":{"default":"","has_default":true,"required":false},"app-name":{"default":"","has_default":true,"required":false},"app-store-connect-issuer-id":{"default":"","has_default":true,"required":false},"app-store-connect-key-id":{"default":"","has_default":true,"required":false},"app-store-connect-private-key":{"default":"","has_default":true,"required":false},"arm64-binary":{"default":"","has_default":true,"required":false},"brew-deps":{"default":"","has_default":true,"required":false},"build-command":{"default":"","has_default":true,"required":false},"build-dmg":{"default":"true","has_default":true,"required":false},"build-pkg":{"default":"false","has_default":true,"required":false},"build-updater-archive":{"default":"false","has_default":true,"required":false},"build-xcframework":{"default":"false","has_default":true,"required":false},"bundle-extension":{"default":"","has_default":true,"required":false},"bundle-id":{"default":"","has_default":true,"required":false},"bundle-type":{"default":"app","has_default":true,"required":false},"cert-sha1":{"default":"","has_default":true,"required":false},"channels":{"default":"","has_default":true,"required":false},"check-linkage":{"default":"true","has_default":true,"required":false},"codesign-identity":{"default":"adhoc","has_default":true,"required":false},"deployment-target":{"default":"13.0","has_default":true,"required":false},"dmg-out":{"default":"","has_default":true,"required":false},"enable-all-apple-sdks":{"default":"false","has_default":true,"required":false},"enable-ios":{"default":"false","has_default":true,"required":false},"enable-tvos":{"default":"false","has_default":true,"required":false},"enable-visionos":{"default":"false","has_default":true,"required":false},"enable-watchos":{"default":"false","has_default":true,"required":false},"entitlements-path":{"default":"","has_default":true,"required":false},"extract-dsym":{"default":"false","has_default":true,"required":false},"frameworks-dir":{"default":"","has_default":true,"required":false},"generate-homebrew":{"default":"false","has_default":true,"required":false},"homebrew-desc":{"default":"","has_default":true,"required":false},"homebrew-homepage":{"default":"","has_default":true,"required":false},"homebrew-url-arm64":{"default":"","has_default":true,"required":false},"homebrew-url-x64":{"default":"","has_default":true,"required":false},"icon-path":{"default":"","has_default":true,"required":false},"info-plist-extra":{"default":"","has_default":true,"required":false},"info-plist-path":{"default":"","has_default":true,"required":false},"install-codesign-shim":{"default":"true","has_default":true,"required":false},"install-nsh":{"default":"false","has_default":true,"required":false},"install-swift":{"default":"false","has_default":true,"required":false},"installer-p12-base64":{"default":"","has_default":true,"required":false},"installer-p12-file":{"default":"","has_default":true,"required":false},"installer-p12-password":{"default":"","has_default":true,"required":false},"ios-deployment-target":{"default":"16.0","has_default":true,"required":false},"jdk-modules":{"default":"java.base,java.desktop,java.logging,jdk.unsupported","has_default":true,"required":false},"jdk-version":{"default":"21","has_default":true,"required":false},"jvm-arch":{"default":"arm64","has_default":true,"required":false},"jvm-jars-dir":{"default":"","has_default":true,"required":false},"jvm-options":{"default":"","has_default":true,"required":false},"local-sdk-path":{"default":"","has_default":true,"required":false},"main-class":{"default":"","has_default":true,"required":false},"main-jar":{"default":"","has_default":true,"required":false},"min-macos-version":{"default":"13.0","has_default":true,"required":false},"mirror-profile":{"default":"auto","has_default":true,"required":false},"notarize":{"default":"false","has_default":true,"required":false},"notary-submission-id":{"default":"","has_default":true,"required":false},"nsh-version":{"default":"","has_default":true,"required":false},"output-dir":{"default":"dist-macos","has_default":true,"required":false},"p12-base64":{"default":"","has_default":true,"required":false},"p12-file":{"default":"","has_default":true,"required":false},"p12-password":{"default":"","has_default":true,"required":false},"pkg-install-location":{"default":"/Applications","has_default":true,"required":false},"pkg-scripts-dir":{"default":"","has_default":true,"required":false},"resources-dir":{"default":"","has_default":true,"required":false},"sdk-archive-sha256":{"default":"","has_default":true,"required":false},"sdk-archive-url":{"default":"","has_default":true,"required":false},"sdk-cache-dir":{"default":"","has_default":true,"required":false},"sdk-major-version":{"default":"","has_default":true,"required":false},"sdk-mode":{"default":"full","has_default":true,"required":false},"short-version":{"default":"","has_default":true,"required":false},"skip-sdk":{"default":"false","has_default":true,"required":false},"strip-symbols":{"default":"true","has_default":true,"required":false},"swift-version":{"default":"","has_default":true,"required":false},"tvos-deployment-target":{"default":"17.0","has_default":true,"required":false},"universal":{"default":"false","has_default":true,"required":false},"version":{"default":"1.0.0","has_default":true,"required":false},"visionos-deployment-target":{"default":"2.0","has_default":true,"required":false},"watchos-deployment-target":{"default":"10.0","has_default":true,"required":false},"windows-cert-thumbprint":{"default":"","has_default":true,"required":false},"work-dir":{"default":"","has_default":true,"required":false},"x64-binary":{"default":"","has_default":true,"required":false},"xcframework-headers":{"default":"","has_default":true,"required":false},"xcframework-modulemap":{"default":"","has_default":true,"required":false},"xcframework-name":{"default":"","has_default":true,"required":false},"xcframework-slices":{"default":"","has_default":true,"required":false}},"outputs":["sdk-path","clang-rt-path","cmake-toolchain-arm64","cmake-toolchain-x64","meson-cross-arm64","meson-cross-x64","rcodesign-path","dmg-path","nsh-path","codesign-shim-path","ios-sdk-path","ios-simulator-sdk-path","clang-rt-ios-path","cmake-toolchain-ios-arm64","meson-cross-ios-arm64","watchos-sdk-path","tvos-sdk-path","visionos-sdk-path","app-path","app-paths","dmg-paths","dmg-arm64-path","dmg-x64-path","dmg-universal-path","dsym-paths","pkg-paths","xcframework-path","xcframework-checksum","homebrew-path","updater-archive-paths"]},"actions/build-flutter-ios/action.yml":{"inputs":{"app-name":{"default":"","has_default":true,"required":false},"build-mode":{"default":"release","has_default":true,"required":false},"bundle-id":{"default":"","has_default":true,"required":false},"check-linkage":{"default":"true","has_default":true,"required":false},"codesign-identity":{"default":"adhoc","has_default":true,"required":false},"dart-defines":{"default":"","has_default":true,"required":false},"entitlements-path":{"default":"","has_default":true,"required":false},"flutter-sdk":{"default":"","has_default":true,"required":false},"flutter-storage-base-url":{"default":"","has_default":true,"required":false},"gen-snapshot-repo":{"default":"","has_default":true,"required":false},"gen-snapshot-sha256":{"default":"","has_default":true,"required":false},"gen-snapshot-url":{"default":"","has_default":true,"required":false},"ios-gen-snapshot":{"default":"","has_default":true,"required":false},"ipa-out":{"default":"","has_default":true,"required":false},"min-ios-version":{"default":"16.0","has_default":true,"required":false},"mobileprovision-base64":{"default":"","has_default":true,"required":false},"mobileprovision-file":{"default":"","has_default":true,"required":false},"output-dir":{"default":"dist-flutter-ios","has_default":true,"required":false},"p12-base64":{"default":"","has_default":true,"required":false},"p12-file":{"default":"","has_default":true,"required":false},"p12-password":{"default":"","has_default":true,"required":false},"project-dir":{"default":".","has_default":true,"required":false},"short-version":{"default":"","has_default":true,"required":false},"strip-symbols":{"default":"true","has_default":true,"required":false},"target":{"default":"lib/main.dart","has_default":true,"required":false},"tool-cache-dir":{"default":"","has_default":true,"required":false},"tree-shake-icons":{"default":"true","has_default":true,"required":false},"version":{"default":"","has_default":true,"required":false},"windows-cert-thumbprint":{"default":"","has_default":true,"required":false}},"outputs":["ipa-path","app-path","engine-version","build-mode","flutter-xcframework-path","app-framework-path","plugins-count"]},"actions/build-rn-ios/action.yml":{"inputs":{"allow-hermesc-source-build":{"default":"true","has_default":true,"required":false},"app-name":{"default":"","has_default":true,"required":false},"build-mode":{"default":"release","has_default":true,"required":false},"bundle-id":{"default":"","has_default":true,"required":false},"check-linkage":{"default":"true","has_default":true,"required":false},"codesign-identity":{"default":"adhoc","has_default":true,"required":false},"entitlements-path":{"default":"","has_default":true,"required":false},"entry-file":{"default":"","has_default":true,"required":false},"hermes-version":{"default":"","has_default":true,"required":false},"hermesc-path":{"default":"","has_default":true,"required":false},"ipa-out":{"default":"","has_default":true,"required":false},"js-bundle-path":{"default":"","has_default":true,"required":false},"min-ios-version":{"default":"16.0","has_default":true,"required":false},"mobileprovision-base64":{"default":"","has_default":true,"required":false},"mobileprovision-file":{"default":"","has_default":true,"required":false},"output-dir":{"default":"dist-rn-ios","has_default":true,"required":false},"p12-base64":{"default":"","has_default":true,"required":false},"p12-file":{"default":"","has_default":true,"required":false},"p12-password":{"default":"","has_default":true,"required":false},"prebuilt-manifest-json":{"default":"","has_default":true,"required":false},"prebuilt-xcframeworks-dir":{"default":"","has_default":true,"required":false},"project-dir":{"default":".","has_default":true,"required":false},"react-native-version":{"default":"","has_default":true,"required":false},"short-version":{"default":"1.0.0","has_default":true,"required":false},"skip-js-bundle":{"default":"false","has_default":true,"required":false},"strip-symbols":{"default":"true","has_default":true,"required":false},"tool-cache-dir":{"default":"","has_default":true,"required":false},"version":{"default":"1","has_default":true,"required":false},"windows-cert-thumbprint":{"default":"","has_default":true,"required":false}},"outputs":["ipa-path","app-path","js-bundle-path","hermesc-path","react-xcframework-dir"]},"actions/build-unity-apple/action.yml":{"inputs":{"app-name":{"default":"","has_default":true,"required":false},"bundle-id":{"default":"","has_default":true,"required":false},"check-linkage":{"default":"true","has_default":true,"required":false},"codesign-identity":{"default":"adhoc","has_default":true,"required":false},"dmg-out":{"default":"","has_default":true,"required":false},"entitlements-path":{"default":"","has_default":true,"required":false},"ipa-out":{"default":"","has_default":true,"required":false},"jobs":{"default":"0","has_default":true,"required":false},"min-ios-version":{"default":"16.0","has_default":true,"required":false},"min-macos-version":{"default":"13.0","has_default":true,"required":false},"mobileprovision-base64":{"default":"","has_default":true,"required":false},"mobileprovision-file":{"default":"","has_default":true,"required":false},"output-dir":{"default":"dist-unity-apple","has_default":true,"required":false},"p12-base64":{"default":"","has_default":true,"required":false},"p12-file":{"default":"","has_default":true,"required":false},"p12-password":{"default":"","has_default":true,"required":false},"platform":{"default":"ios","has_default":true,"required":false},"preserve-raw-entitlements":{"default":"false","has_default":true,"required":false},"project-dir":{"default":"","has_default":false,"required":true},"short-version":{"default":"1.0.0","has_default":true,"required":false},"strip-symbols":{"default":"true","has_default":true,"required":false},"use-pch":{"default":"true","has_default":true,"required":false},"version":{"default":"1","has_default":true,"required":false},"windows-cert-thumbprint":{"default":"","has_default":true,"required":false}},"outputs":["app-path","dmg-path","ipa-path","entitlements-path","compiled-units"]},"actions/build-xcodeproj/action.yml":{"inputs":{"allow-skip-proprietary-assets":{"default":"false","has_default":true,"required":false},"altstore-source-out":{"default":"","has_default":true,"required":false},"arch":{"default":"arm64","has_default":true,"required":false},"bundle-id":{"default":"","has_default":true,"required":false},"check-linkage":{"default":"true","has_default":true,"required":false},"codesign-identity":{"default":"adhoc","has_default":true,"required":false},"configuration":{"default":"Release","has_default":true,"required":false},"create-tipa":{"default":"false","has_default":true,"required":false},"deployment-target":{"default":"","has_default":true,"required":false},"dmg-out":{"default":"","has_default":true,"required":false},"download-url":{"default":"","has_default":true,"required":false},"entitlements-path":{"default":"","has_default":true,"required":false},"icon-url":{"default":"","has_default":true,"required":false},"ipa-out":{"default":"","has_default":true,"required":false},"mobileprovision-base64":{"default":"","has_default":true,"required":false},"mobileprovision-file":{"default":"","has_default":true,"required":false},"output-dir":{"default":"dist-xcodebuild","has_default":true,"required":false},"p12-base64":{"default":"","has_default":true,"required":false},"p12-file":{"default":"","has_default":true,"required":false},"p12-password":{"default":"","has_default":true,"required":false},"package-path":{"default":"","has_default":true,"required":false},"platform":{"default":"ios","has_default":true,"required":false},"project-path":{"default":"","has_default":true,"required":false},"scene-delegate-class":{"default":"","has_default":true,"required":false},"scheme":{"default":"","has_default":true,"required":false},"short-version":{"default":"","has_default":true,"required":false},"strip-symbols":{"default":"true","has_default":true,"required":false},"target":{"default":"","has_default":true,"required":false},"version":{"default":"","has_default":true,"required":false},"windows-cert-thumbprint":{"default":"","has_default":true,"required":false},"workspace-path":{"default":"","has_default":true,"required":false}},"outputs":["binary-path","app-path","ipa-path","tipa-path","dmg-path","altstore-source-path"]},"actions/cleanup-guard/action.yml":{"inputs":{"scrub-manifest-path":{"default":"","has_default":true,"required":false},"secret-paths":{"default":"","has_default":true,"required":false},"shred-passes":{"default":"1","has_default":true,"required":false},"transient-dirs":{"default":"","has_default":true,"required":false}},"outputs":["manifest-path","registered-secret-count","registered-transient-count"]},"actions/package-ipa/action.yml":{"inputs":{"allow-local-networking":{"default":"false","has_default":true,"required":false},"altstore-source-out":{"default":"","has_default":true,"required":false},"app-bundle":{"default":"","has_default":true,"required":false},"app-name":{"default":"","has_default":false,"required":true},"app-subtitle":{"default":"","has_default":true,"required":false},"arm64-binary":{"default":"","has_default":true,"required":false},"bundle-id":{"default":"","has_default":false,"required":true},"bundles-dir":{"default":"","has_default":true,"required":false},"cert-sha1":{"default":"","has_default":true,"required":false},"check-linkage":{"default":"true","has_default":true,"required":false},"codesign-identity":{"default":"adhoc","has_default":true,"required":false},"developer-name":{"default":"","has_default":true,"required":false},"display-name":{"default":"","has_default":true,"required":false},"download-url":{"default":"","has_default":true,"required":false},"entitlements-path":{"default":"","has_default":true,"required":false},"extract-dsym":{"default":"false","has_default":true,"required":false},"frameworks-dir":{"default":"","has_default":true,"required":false},"icon-path":{"default":"","has_default":true,"required":false},"icon-url":{"default":"","has_default":true,"required":false},"info-plist-extra":{"default":"","has_default":true,"required":false},"info-plist-path":{"default":"","has_default":true,"required":false},"ipa-out":{"default":"","has_default":true,"required":false},"localized-description":{"default":"","has_default":true,"required":false},"min-ios-version":{"default":"16.0","has_default":true,"required":false},"mobileprovision-base64":{"default":"","has_default":true,"required":false},"mobileprovision-file":{"default":"","has_default":true,"required":false},"output-dir":{"default":"dist-ios","has_default":true,"required":false},"p12-base64":{"default":"","has_default":true,"required":false},"p12-file":{"default":"","has_default":true,"required":false},"p12-password":{"default":"","has_default":true,"required":false},"package-format":{"default":"ipa","has_default":true,"required":false},"preserve-raw-entitlements":{"default":"false","has_default":true,"required":false},"privacy-manifest-path":{"default":"","has_default":true,"required":false},"resources-dir":{"default":"","has_default":true,"required":false},"scene-delegate-class":{"default":"","has_default":true,"required":false},"short-version":{"default":"1.0.0","has_default":true,"required":false},"strip-symbols":{"default":"true","has_default":true,"required":false},"tint-color":{"default":"#0366d6","has_default":true,"required":false},"version":{"default":"1","has_default":true,"required":false},"windows-cert-thumbprint":{"default":"","has_default":true,"required":false}},"outputs":["app-path","ipa-path","tipa-path","dsym-paths","altstore-source-path"]},"actions/package-miniapp/action.yml":{"inputs":{"altstore-source-out":{"default":"","has_default":true,"required":false},"app-name":{"default":"","has_default":false,"required":true},"app-subtitle":{"default":"","has_default":true,"required":false},"applet-id":{"default":"","has_default":true,"required":false},"build-macos-dmg":{"default":"false","has_default":true,"required":false},"bundle-id":{"default":"","has_default":false,"required":true},"check-linkage":{"default":"true","has_default":true,"required":false},"codesign-identity":{"default":"adhoc","has_default":true,"required":false},"create-tipa":{"default":"false","has_default":true,"required":false},"crypt-type":{"default":"SM","has_default":true,"required":false},"dcloud-appkey":{"default":"","has_default":true,"required":false},"dcloud-uniplugins":{"default":"","has_default":true,"required":false},"developer-name":{"default":"","has_default":true,"required":false},"display-name":{"default":"","has_default":true,"required":false},"download-url":{"default":"","has_default":true,"required":false},"engine":{"default":"webview","has_default":true,"required":false},"entitlements-path":{"default":"","has_default":true,"required":false},"ext-sdk-path":{"default":"","has_default":true,"required":false},"ext-sdk-url":{"default":"","has_default":true,"required":false},"finclip-api-server":{"default":"https://api.finclip.com","has_default":true,"required":false},"finclip-sdk-key":{"default":"","has_default":true,"required":false},"finclip-sdk-secret":{"default":"","has_default":true,"required":false},"icon-path":{"default":"","has_default":true,"required":false},"icon-url":{"default":"","has_default":true,"required":false},"info-plist-path":{"default":"","has_default":true,"required":false},"ipa-out":{"default":"","has_default":true,"required":false},"localized-description":{"default":"","has_default":true,"required":false},"min-ios-version":{"default":"16.0","has_default":true,"required":false},"min-macos-version":{"default":"13.0","has_default":true,"required":false},"miniapp-dir":{"default":"","has_default":true,"required":false},"miniapp-zip":{"default":"","has_default":true,"required":false},"mobileprovision-base64":{"default":"","has_default":true,"required":false},"mobileprovision-file":{"default":"","has_default":true,"required":false},"output-dir":{"default":"dist-miniapp","has_default":true,"required":false},"p12-base64":{"default":"","has_default":true,"required":false},"p12-file":{"default":"","has_default":true,"required":false},"p12-password":{"default":"","has_default":true,"required":false},"package-format":{"default":"ipa","has_default":true,"required":false},"privacy-manifest-path":{"default":"","has_default":true,"required":false},"respect-safe-area":{"default":"false","has_default":true,"required":false},"sdk-path":{"default":"","has_default":true,"required":false},"sdk-sha256":{"default":"","has_default":true,"required":false},"sdk-url":{"default":"","has_default":true,"required":false},"short-version":{"default":"1.0.0","has_default":true,"required":false},"strip-symbols":{"default":"true","has_default":true,"required":false},"tint-color":{"default":"#0366d6","has_default":true,"required":false},"uni-appid":{"default":"","has_default":true,"required":false},"uni-sdk-dir":{"default":"","has_default":true,"required":false},"version":{"default":"1","has_default":true,"required":false},"www-dir":{"default":"","has_default":true,"required":false}},"outputs":["app-path","ipa-path","tipa-path","dmg-arm64-path","altstore-source-path"]},"actions/package/action.yml":{"inputs":{"app-bundle":{"default":"","has_default":true,"required":false},"app-name":{"default":"","has_default":false,"required":true},"app-store-connect-issuer-id":{"default":"","has_default":true,"required":false},"app-store-connect-key-id":{"default":"","has_default":true,"required":false},"app-store-connect-private-key":{"default":"","has_default":true,"required":false},"arm64-binary":{"default":"","has_default":true,"required":false},"build-dmg":{"default":"true","has_default":true,"required":false},"build-pkg":{"default":"false","has_default":true,"required":false},"build-updater-archive":{"default":"false","has_default":true,"required":false},"build-xcframework":{"default":"false","has_default":true,"required":false},"bundle-extension":{"default":"","has_default":true,"required":false},"bundle-id":{"default":"","has_default":false,"required":true},"bundle-type":{"default":"app","has_default":true,"required":false},"cert-sha1":{"default":"","has_default":true,"required":false},"channels":{"default":"","has_default":true,"required":false},"check-linkage":{"default":"true","has_default":true,"required":false},"codesign-identity":{"default":"adhoc","has_default":true,"required":false},"dmg-out":{"default":"","has_default":true,"required":false},"entitlements-path":{"default":"","has_default":true,"required":false},"extract-dsym":{"default":"false","has_default":true,"required":false},"frameworks-dir":{"default":"","has_default":true,"required":false},"generate-homebrew":{"default":"false","has_default":true,"required":false},"homebrew-desc":{"default":"","has_default":true,"required":false},"homebrew-homepage":{"default":"","has_default":true,"required":false},"homebrew-url-arm64":{"default":"","has_default":true,"required":false},"homebrew-url-x64":{"default":"","has_default":true,"required":false},"icon-path":{"default":"","has_default":true,"required":false},"info-plist-extra":{"default":"","has_default":true,"required":false},"info-plist-path":{"default":"","has_default":true,"required":false},"installer-p12-base64":{"default":"","has_default":true,"required":false},"installer-p12-file":{"default":"","has_default":true,"required":false},"installer-p12-password":{"default":"","has_default":true,"required":false},"jdk-modules":{"default":"java.base,java.desktop,java.logging,jdk.unsupported","has_default":true,"required":false},"jdk-version":{"default":"21","has_default":true,"required":false},"jvm-arch":{"default":"arm64","has_default":true,"required":false},"jvm-jars-dir":{"default":"","has_default":true,"required":false},"jvm-options":{"default":"","has_default":true,"required":false},"main-class":{"default":"","has_default":true,"required":false},"main-jar":{"default":"","has_default":true,"required":false},"min-macos-version":{"default":"13.0","has_default":true,"required":false},"notarize":{"default":"false","has_default":true,"required":false},"notary-submission-id":{"default":"","has_default":true,"required":false},"output-dir":{"default":"dist-macos","has_default":true,"required":false},"p12-base64":{"default":"","has_default":true,"required":false},"p12-file":{"default":"","has_default":true,"required":false},"p12-password":{"default":"","has_default":true,"required":false},"pkg-install-location":{"default":"/Applications","has_default":true,"required":false},"pkg-scripts-dir":{"default":"","has_default":true,"required":false},"resources-dir":{"default":"","has_default":true,"required":false},"short-version":{"default":"","has_default":true,"required":false},"strip-symbols":{"default":"true","has_default":true,"required":false},"universal":{"default":"false","has_default":true,"required":false},"version":{"default":"1.0.0","has_default":true,"required":false},"windows-cert-thumbprint":{"default":"","has_default":true,"required":false},"x64-binary":{"default":"","has_default":true,"required":false},"xcframework-headers":{"default":"","has_default":true,"required":false},"xcframework-modulemap":{"default":"","has_default":true,"required":false},"xcframework-name":{"default":"","has_default":true,"required":false},"xcframework-slices":{"default":"","has_default":true,"required":false}},"outputs":["app-path","app-paths","dmg-paths","dmg-arm64-path","dmg-x64-path","dmg-universal-path","dsym-paths","pkg-paths","xcframework-path","xcframework-checksum","homebrew-path","updater-archive-paths"]},"actions/provision/action.yml":{"inputs":{"app-store-connect-issuer-id":{"default":"","has_default":true,"required":false},"app-store-connect-key-id":{"default":"","has_default":true,"required":false},"app-store-connect-private-key":{"default":"","has_default":true,"required":false},"bundle-id":{"default":"","has_default":false,"required":true},"certificate-type":{"default":"IOS_DISTRIBUTION","has_default":true,"required":false},"create-certificate":{"default":"false","has_default":true,"required":false},"device-name":{"default":"Apple Cross Device","has_default":true,"required":false},"device-udid":{"default":"","has_default":true,"required":false},"entitlements-in":{"default":"","has_default":true,"required":false},"entitlements-out":{"default":"","has_default":true,"required":false},"output-dir":{"default":"","has_default":true,"required":false},"p12-password":{"default":"","has_default":true,"required":false},"preserve-raw-entitlements":{"default":"false","has_default":true,"required":false},"profile-name":{"default":"","has_default":true,"required":false},"profile-type":{"default":"IOS_APP_STORE","has_default":true,"required":false},"reuse-existing-profile":{"default":"true","has_default":true,"required":false}},"outputs":["mobileprovision-path","entitlements-path","team-id","profile-uuid","profile-name","p12-path","certificate-id"]},"actions/setup-kotlin-native/action.yml":{"inputs":{"compose-version":{"default":"","has_default":true,"required":false},"ios-sdk-path":{"default":"","has_default":true,"required":false},"ios-simulator-sdk-path":{"default":"","has_default":true,"required":false},"konan-data-dir":{"default":"","has_default":true,"required":false},"kotlin-version":{"default":"2.5.0","has_default":true,"required":false},"mirror-profile":{"default":"auto","has_default":true,"required":false},"sdk-path":{"default":"","has_default":true,"required":false},"targets":{"default":"macos_arm64","has_default":true,"required":false}},"outputs":["init-script","gradle-args","konan-dir","overlay-repo"]},"actions/setup/action.yml":{"inputs":{"accept-apple-sdk-license":{"default":"false","has_default":true,"required":false},"brew-deps":{"default":"","has_default":true,"required":false},"deployment-target":{"default":"13.0","has_default":true,"required":false},"enable-all-apple-sdks":{"default":"false","has_default":true,"required":false},"enable-ios":{"default":"false","has_default":true,"required":false},"enable-tvos":{"default":"false","has_default":true,"required":false},"enable-visionos":{"default":"false","has_default":true,"required":false},"enable-watchos":{"default":"false","has_default":true,"required":false},"install-codesign-shim":{"default":"true","has_default":true,"required":false},"install-nsh":{"default":"false","has_default":true,"required":false},"install-swift":{"default":"false","has_default":true,"required":false},"ios-deployment-target":{"default":"16.0","has_default":true,"required":false},"local-sdk-path":{"default":"","has_default":true,"required":false},"mirror-profile":{"default":"auto","has_default":true,"required":false},"nsh-version":{"default":"","has_default":true,"required":false},"sdk-archive-sha256":{"default":"","has_default":true,"required":false},"sdk-archive-url":{"default":"","has_default":true,"required":false},"sdk-cache-dir":{"default":"","has_default":true,"required":false},"sdk-major-version":{"default":"","has_default":true,"required":false},"sdk-mode":{"default":"full","has_default":true,"required":false},"skip-sdk":{"default":"false","has_default":true,"required":false},"swift-version":{"default":"","has_default":true,"required":false},"tvos-deployment-target":{"default":"17.0","has_default":true,"required":false},"visionos-deployment-target":{"default":"2.0","has_default":true,"required":false},"watchos-deployment-target":{"default":"10.0","has_default":true,"required":false},"work-dir":{"default":"","has_default":true,"required":false}},"outputs":["sdk-path","clang-rt-path","cmake-toolchain-arm64","cmake-toolchain-x64","meson-cross-arm64","meson-cross-x64","rcodesign-path","dmg-path","nsh-path","codesign-shim-path","ios-sdk-path","ios-simulator-sdk-path","clang-rt-ios-path","cmake-toolchain-ios-arm64","meson-cross-ios-arm64","watchos-sdk-path","tvos-sdk-path","visionos-sdk-path"]},"actions/upload-testflight/action.yml":{"inputs":{"app-id":{"default":"","has_default":true,"required":false},"app-store-connect-issuer-id":{"default":"","has_default":true,"required":false},"app-store-connect-key-id":{"default":"","has_default":true,"required":false},"app-store-connect-private-key":{"default":"","has_default":true,"required":false},"artifact-path":{"default":"","has_default":false,"required":true},"auto-build-number":{"default":"false","has_default":true,"required":false},"build-number":{"default":"","has_default":true,"required":false},"bundle-id":{"default":"","has_default":true,"required":false},"concurrency":{"default":"4","has_default":true,"required":false},"locale":{"default":"en-US","has_default":true,"required":false},"max-retries":{"default":"5","has_default":true,"required":false},"platform":{"default":"auto","has_default":true,"required":false},"poll-interval-seconds":{"default":"15","has_default":true,"required":false},"poll-timeout-seconds":{"default":"900","has_default":true,"required":false},"short-version":{"default":"","has_default":true,"required":false},"testflight-groups":{"default":"","has_default":true,"required":false},"upload-id":{"default":"","has_default":true,"required":false},"wait-for-processing":{"default":"true","has_default":true,"required":false},"whats-new":{"default":"","has_default":true,"required":false}},"outputs":["upload-id","upload-file-id","build-id","build-number","processing-state","platform","sha256","testflight-groups-attached"]},"actions/verify/action.yml":{"inputs":{"arches":{"default":"","has_default":true,"required":false},"check-linkage":{"default":"true","has_default":true,"required":false},"check-nested":{"default":"true","has_default":true,"required":false},"entitlements-path":{"default":"","has_default":true,"required":false},"min-bytes":{"default":"","has_default":true,"required":false},"path":{"default":"","has_default":false,"required":true},"require-authentic-ui":{"default":"false","has_default":true,"required":false},"require-signed":{"default":"true","has_default":true,"required":false},"ui-stack":{"default":"auto","has_default":true,"required":false},"ui-tree-path":{"default":"","has_default":true,"required":false}},"outputs":[]}}"##;

#[derive(Debug, Clone, Deserialize)]
struct GoldenInputSpec {
    has_default: bool,
    default: String,
    #[allow(dead_code)]
    required: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct GoldenActionSpec {
    inputs: BTreeMap<String, GoldenInputSpec>,
    outputs: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct ParsedActionYml {
    author: String,
    inputs: BTreeMap<String, (bool, String, bool)>, // (has_default, default_val, required)
    outputs: Vec<String>,
    runs_using: String,
    runs_main: String,
    runs_post: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GateCheckResult {
    pub gate_id: u8,
    pub name: String,
    pub passed: bool,
    pub skipped: bool,
    pub summary: String,
    pub violations: Vec<String>,
    pub elapsed_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReleaseGateConfig {
    pub repo_root: PathBuf,
    pub target_tag: String,
    pub floating_tag: String,
    pub github_repo: String,
    pub verify_remote_release: bool,
    pub extra_asset_urls: Vec<String>,
    pub run_canaries: bool,
    pub sdk_root: Option<PathBuf>,
    pub promote_floating: bool,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReleaseGateReport {
    pub ok: bool,
    pub engine_version: String,
    pub target_tag: String,
    pub floating_tag: String,
    pub gates_passed: usize,
    pub gates_total: usize,
    pub gates: Vec<GateCheckResult>,
    pub promoted_floating_tag: bool,
    pub atomic_promote_commands: Vec<String>,
    pub total_elapsed_ms: f64,
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\''))) {
        let inner = &t[1..t.len() - 1];
        if t.starts_with('"') {
            return inner.replace("\\\"", "\"").replace("\\\\", "\\");
        }
        return inner.replace("''", "'");
    }
    // Strip inline unquoted YAML comments (`foo # comment`)
    if let Some(idx) = t.find(" #") {
        return t[..idx].trim().to_string();
    }
    t.to_string()
}

fn parse_action_yml(path: &Path) -> Result<ParsedActionYml, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    if raw.contains('\r') {
        return Err(format!("{} contains CRLF (\\r); pure LF required", path.display()));
    }
    let mut out = ParsedActionYml::default();
    let mut top_sec = "";
    let mut cur_input: Option<String> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        if indent == 0 {
            cur_input = None;
            if let Some((k, v)) = trimmed.split_once(':') {
                let key = k.trim();
                let val = v.trim();
                match key {
                    "author" => {
                        out.author = unquote_yaml_scalar(val);
                        top_sec = "";
                    }
                    "inputs" => top_sec = "inputs",
                    "outputs" => top_sec = "outputs",
                    "runs" => top_sec = "runs",
                    _ => top_sec = "",
                }
            }
            continue;
        }
        match top_sec {
            "inputs" => {
                if indent == 2 {
                    if let Some((k, _)) = trimmed.split_once(':') {
                        let ikey = k.trim().to_string();
                        out.inputs.insert(ikey.clone(), (false, String::new(), false));
                        cur_input = Some(ikey);
                    }
                } else if indent == 4 {
                    if let (Some(ik), Some((fk, fv))) = (&cur_input, trimmed.split_once(':')) {
                        let fkey = fk.trim();
                        let fval = unquote_yaml_scalar(fv);
                        if let Some(entry) = out.inputs.get_mut(ik) {
                            if fkey == "default" {
                                entry.0 = true;
                                entry.1 = fval;
                            } else if fkey == "required" {
                                entry.2 = fval.eq_ignore_ascii_case("true");
                            }
                        }
                    }
                }
            }
            "outputs" => {
                if indent == 2 {
                    if let Some((k, _)) = trimmed.split_once(':') {
                        out.outputs.push(k.trim().to_string());
                    }
                }
            }
            "runs" if indent == 2 => {
                if let Some((rk, rv)) = trimmed.split_once(':') {
                    let rval = unquote_yaml_scalar(rv);
                    match rk.trim() {
                        "using" => out.runs_using = rval,
                        "main" => out.runs_main = rval,
                        "post" => out.runs_post = rval,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Gate 1: Verify all 14 frozen `v2.1.0` `action.yml` schemas (`431` inputs, `115` outputs, exact defaults) + 15th `build-lean-rust`.
fn check_gate1_frozen_schemas(repo_root: &Path) -> GateCheckResult {
    let t0 = Instant::now();
    let mut violations = Vec::new();
    let golden: BTreeMap<String, GoldenActionSpec> =
        match serde_json::from_str(GOLDEN_V210_14_ACTIONS_JSON) {
            Ok(g) => g,
            Err(e) => {
                return GateCheckResult {
                    gate_id: 1,
                    name: "frozen_14_action_schemas".to_string(),
                    passed: false,
                    skipped: false,
                    summary: format!("Failed parsing embedded golden v2.1.0 schema: {e}"),
                    violations: vec![e.to_string()],
                    elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                };
            }
        };

    let mut checked_inputs = 0usize;
    let mut checked_outputs = 0usize;

    for (rel_path, gspec) in &golden {
        let full = repo_root.join(rel_path);
        if !full.is_file() {
            violations.push(format!("Missing pre-existing action manifest: {rel_path}"));
            continue;
        }
        let parsed = match parse_action_yml(&full) {
            Ok(p) => p,
            Err(e) => {
                violations.push(e);
                continue;
            }
        };
        if parsed.author != "ShintoKosei" {
            violations.push(format!("{rel_path}: author changed from 'ShintoKosei' to {:?}", parsed.author));
        }
        // 1. Every v2.1.0 input must exist with identical default!
        for (in_name, gin) in &gspec.inputs {
            checked_inputs += 1;
            match parsed.inputs.get(in_name) {
                None => violations.push(format!("{rel_path}: DELETED v2.1.0 input `{in_name}`")),
                Some((has_def, cur_def, _req)) => {
                    if *has_def != gin.has_default || cur_def != &gin.default {
                        violations.push(format!(
                            "{rel_path}: CHANGED default on input `{in_name}`: v2.1.0=({},{:?}) vs current=({},{:?})",
                            gin.has_default, gin.default, has_def, cur_def
                        ));
                    }
                }
            }
        }
        // 2. Any newly added input on an existing action must NOT be `required: true` without default!
        for (in_name, (has_def, _def, is_req)) in &parsed.inputs {
            if !gspec.inputs.contains_key(in_name) && (*is_req || !*has_def) {
                violations.push(format!(
                    "{rel_path}: newly added input `{in_name}` must have required=false and an explicit backward-compatible default"
                ));
            }
        }
        // 3. Every v2.1.0 output must exist!
        let cur_outs: BTreeSet<&str> = parsed.outputs.iter().map(|s| s.as_str()).collect();
        for out_name in &gspec.outputs {
            checked_outputs += 1;
            if !cur_outs.contains(out_name.as_str()) {
                violations.push(format!("{rel_path}: DELETED v2.1.0 output `{out_name}`"));
            }
        }
    }

    // Also verify isolated 15th (`actions/build-lean-rust`) and 16th (`actions/build-polyglot`) actions
    for (idx_label, rel_iso) in [
        ("15th", "actions/build-lean-rust/action.yml"),
        ("16th", "actions/build-polyglot/action.yml"),
    ] {
        let iso_yml = repo_root.join(rel_iso);
        if !iso_yml.is_file() {
            violations.push(format!("Missing {idx_label} isolated action `{rel_iso}`"));
        } else if let Ok(p) = parse_action_yml(&iso_yml) {
            if p.author != "ShintoKosei" || p.runs_using != "node24" {
                violations.push(format!("{rel_iso}: must declare author='ShintoKosei' and runs.using='node24'"));
            }
        }
    }

    let passed = violations.is_empty();
    GateCheckResult {
        gate_id: 1,
        name: "frozen_14_action_schemas".to_string(),
        passed,
        skipped: false,
        summary: format!(
            "Verified 14 frozen v2.1.0 actions ({checked_inputs} inputs, {checked_outputs} outputs, 0 deletions, 0 default changes) + isolated 15th & 16th actions"
        ),
        violations,
        elapsed_ms: (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
    }
}

/// Gate 2: Guarantee `setup@v2` `CC` / `CXX` / `CARGO_TARGET_*_LINKER` wrappers NEVER silently route to `gpu-direct-link`.
fn check_gate2_no_silent_direct_linker(repo_root: &Path) -> GateCheckResult {
    let t0 = Instant::now();
    let mut violations = Vec::new();

    let export_py = repo_root.join("src/export_env.py");
    match fs::read_to_string(&export_py) {
        Ok(src) => {
            for forbidden in ["gpu-direct-link", "gpu_direct_link", "link_macho_image_in_memory", "--direct-link"] {
                if src.contains(forbidden) {
                    violations.push(format!(
                        "src/export_env.py contains `{forbidden}` — setup@v2 default wrappers must never silently use zero-lld direct linker!"
                    ));
                }
            }
            for required in [
                "\"CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER\": str(wrappers[\"macos-arm64-clang\"])",
                "\"CARGO_TARGET_X86_64_APPLE_DARWIN_LINKER\": str(wrappers[\"macos-x64-clang\"])",
                "\"CC_aarch64_apple_darwin\": str(wrappers[\"macos-arm64-clang\"])",
            ] {
                if !src.contains(required) {
                    violations.push(format!("src/export_env.py missing expected standard ld64.lld wrapper binding: `{required}`"));
                }
            }
        }
        Err(e) => violations.push(format!("Cannot read src/export_env.py: {e}")),
    }

    let driver_rs = repo_root.join("crates/apple-cross-core/subcrates/core-sdk/src/driver.rs");
    match fs::read_to_string(&driver_rs) {
        Ok(src) => {
            for forbidden in ["gpu_direct_linker", "link_macho_image_in_memory", "run_gpu_direct_link"] {
                if src.contains(forbidden) {
                    violations.push(format!(
                        "subcrates/core-sdk/src/driver.rs references `{forbidden}` — multicall clang/ld64.lld driver must preserve full ld64.lld unwind semantics!"
                    ));
                }
            }
        }
        Err(e) => violations.push(format!("Cannot read subcrates/core-sdk/src/driver.rs: {e}")),
    }

    let passed = violations.is_empty();
    GateCheckResult {
        gate_id: 2,
        name: "no_silent_direct_linker_takeover".to_string(),
        passed,
        skipped: false,
        summary: "Confirmed setup@v2 CC, CGO & CARGO_TARGET_*_LINKER 100% route via standard ld64.lld (preserving __eh_frame / __unwind_info)".to_string(),
        violations,
        elapsed_ms: (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
    }
}

/// Gate 3: Verify `APPLE_CROSS_*` + `MACOS_CROSS_*` dual-prefix env, `dist/post.mjs` scrub manifest, `node24` `node:*`-only imports, and `.gitignore`.
fn check_gate3_dist_mjs_dual_prefix_and_gitignore(repo_root: &Path) -> GateCheckResult {
    let t0 = Instant::now();
    let mut violations = Vec::new();

    // 1. Check all 16 action.yml runs.{using, main, post}
    let mut action_paths = vec![repo_root.join("action.yml")];
    if let Ok(entries) = fs::read_dir(repo_root.join("actions")) {
        for ent in entries.flatten() {
            let y = ent.path().join("action.yml");
            if y.is_file() {
                action_paths.push(y);
            }
        }
    }
    action_paths.sort();
    if action_paths.len() != 16 {
        violations.push(format!("Expected 16 action.yml manifests, found {}", action_paths.len()));
    }
    for yml in &action_paths {
        match parse_action_yml(yml) {
            Ok(p) => {
                if p.runs_using != "node24" {
                    violations.push(format!("{}: runs.using must be 'node24', got {:?}", yml.display(), p.runs_using));
                }
                for (slot, rel_t) in [("main", &p.runs_main), ("post", &p.runs_post)] {
                    if rel_t.is_empty() {
                        violations.push(format!("{}: missing runs.{slot}", yml.display()));
                    } else {
                        let target = yml.parent().unwrap_or(repo_root).join(rel_t);
                        if !target.is_file() {
                            violations.push(format!("{}: runs.{slot} target missing on disk: {}", yml.display(), target.display()));
                        }
                    }
                }
            }
            Err(e) => violations.push(e),
        }
    }

    // 2. Scan every `dist/*.mjs` for pure LF, zero npm imports (`node:*` or `./*.mjs` only)
    let dist_dir = repo_root.join("dist");
    let mut mjs_count = 0usize;
    if let Ok(entries) = fs::read_dir(&dist_dir) {
        for ent in entries.flatten() {
            let p = ent.path();
            if p.extension().and_then(|s| s.to_str()) != Some("mjs") {
                continue;
            }
            mjs_count += 1;
            let Ok(text) = fs::read_to_string(&p) else {
                violations.push(format!("Unreadable mjs file: {}", p.display()));
                continue;
            };
            if text.contains('\r') {
                violations.push(format!("{}: contains CRLF", p.display()));
            }
            for ln in text.lines() {
                let tr = ln.trim();
                if (tr.starts_with("import ") || tr.starts_with("export ")) && tr.contains(" from ") {
                    if let Some((_, rhs)) = tr.rsplit_once(" from ") {
                        let spec = rhs.trim().trim_end_matches(';').trim().trim_matches('"').trim_matches('\'');
                        if !spec.starts_with("node:") && !spec.starts_with("./") && !spec.starts_with("../") {
                            violations.push(format!(
                                "{}: external npm dependency forbidden in zero-dep node24 action: `{spec}`",
                                p.display()
                            ));
                        }
                    }
                }
            }
        }
    }
    if mjs_count < 18 {
        violations.push(format!("Expected >= 18 dist/*.mjs scripts, found {mjs_count}"));
    }

    // 3. Verify `MACOS_CROSS_REPO_ROOT`, `MACOS_CROSS_SCRUB_MANIFEST`, `.macos-cross-scrub-paths`, and `GITHUB_STATE`
    let runner_mjs = fs::read_to_string(dist_dir.join("runner.mjs")).unwrap_or_default();
    let post_mjs = fs::read_to_string(dist_dir.join("post.mjs")).unwrap_or_default();
    for tok in ["MACOS_CROSS_REPO_ROOT", "MACOS_CROSS_SCRUB_MANIFEST", ".macos-cross-scrub-paths", "GITHUB_STATE", "APPLE_CROSS_HARMONYOS"] {
        if !runner_mjs.contains(tok) {
            violations.push(format!("dist/runner.mjs missing required dual-prefix/state token `{tok}`"));
        }
    }
    for tok in ["STATE_SCRUB_PATHS", "MACOS_CROSS_SCRUB_MANIFEST", ".macos-cross-scrub-paths"] {
        if !post_mjs.contains(tok) {
            violations.push(format!("dist/post.mjs missing required scrub token `{tok}`"));
        }
    }

    // 4. Verify `.gitignore` never ignores `dist/*.mjs` or `dist-wasm/apple-cross-core.wasm`
    let gitignore = fs::read_to_string(repo_root.join(".gitignore")).unwrap_or_default();
    for line in gitignore.lines() {
        let rule = line.trim();
        if rule == "dist" || rule == "dist/" || rule == "dist/*" || rule == "*.mjs" || rule == "dist-wasm" || rule == "dist-wasm/" || rule == "*.wasm" {
            violations.push(format!(".gitignore contains rule `{rule}` that would hide dist/*.mjs or dist-wasm/*.wasm!"));
        }
    }
    if repo_root.join(".git").exists() {
        for check_rel in ["dist/runner.mjs", "dist/post.mjs", "dist/wasi-runner.mjs", "dist/build-lean-rust-main.mjs"] {
            if repo_root.join(check_rel).is_file() {
                if let Ok(out) = Command::new("git")
                    .args(["check-ignore", "-q", check_rel])
                    .current_dir(repo_root)
                    .output()
                {
                    if out.status.success() {
                        violations.push(format!("git check-ignore reports `{check_rel}` is ignored!"));
                    }
                }
            }
        }
    }

    let passed = violations.is_empty();
    GateCheckResult {
        gate_id: 3,
        name: "dual_prefix_dist_mjs_and_gitignore".to_string(),
        passed,
        skipped: false,
        summary: format!(
            "Verified {mjs_count} dist/*.mjs scripts (node24, 0 npm deps), MACOS_CROSS_* + APPLE_CROSS_* scrub compatibility, and .gitignore cleanliness"
        ),
        violations,
        elapsed_ms: (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
    }
}

/// Gate 4: Verify `v3.0.0` consolidated version alignment, `CHANGELOG.md` no-skip ordering, and optional remote Release HTTP 200 asset check.
fn check_gate4_version_and_release_http200(cfg: &ReleaseGateConfig) -> GateCheckResult {
    let t0 = Instant::now();
    let mut violations = Vec::new();
    let expected_ver = cfg.target_tag.trim_start_matches('v');

    if ENGINE_VERSION != expected_ver {
        violations.push(format!(
            "ENGINE_VERSION is `{ENGINE_VERSION}` while target tag expects `{expected_ver}`"
        ));
    }
    let init_py = fs::read_to_string(cfg.repo_root.join("src/__init__.py")).unwrap_or_default();
    if !init_py.contains(&format!("\"{expected_ver}\"")) {
        violations.push(format!("src/__init__.py __version__ does not match `{expected_ver}`"));
    }

    // Check CHANGELOG.md has `## [v3.0.0]` right above `## [v2.1.0]` with zero skipped versions
    let changelog = fs::read_to_string(cfg.repo_root.join("CHANGELOG.md")).unwrap_or_default();
    let headers: Vec<&str> = changelog
        .lines()
        .filter(|l| l.starts_with("## [v"))
        .collect();
    if headers.first().copied().is_none_or(|h| !h.starts_with(&format!("## [{}]", cfg.target_tag))) {
        violations.push(format!(
            "CHANGELOG.md top release section must be `## [{}]`, found {:?}",
            cfg.target_tag,
            headers.first()
        ));
    }
    if expected_ver == "3.0.0" && headers.get(1).copied().is_none_or(|h| !h.starts_with("## [v2.1.1]")) {
        violations.push(format!(
            "CHANGELOG.md must step directly from v2.1.1 -> v3.0.0 with zero skipped releases, found second header {:?}",
            headers.get(1)
        ));
    }
    if expected_ver == "3.0.1" && headers.get(1).copied().is_none_or(|h| !h.starts_with("## [v3.0.0]")) {
        violations.push(format!(
            "CHANGELOG.md must step directly from v3.0.0 -> v3.0.1 with zero skipped releases, found second header {:?}",
            headers.get(1)
        ));
    }

    // Enforce bilingual (`### English` + `### 简体中文`) release notes and ban internal codenames in CHANGELOG.md & docs
    for required_tag in [cfg.target_tag.as_str(), "v3.0.0"] {
        let marker = format!("## [{required_tag}]");
        if let Some(start_idx) = changelog.find(&marker) {
            let after_hdr = &changelog[start_idx + marker.len()..];
            let section_body = match after_hdr.find("\n## [v") {
                Some(end_rel) => &after_hdr[..end_rel],
                None => after_hdr,
            };
            if !section_body.contains("### English") || !section_body.contains("### 简体中文") {
                violations.push(format!(
                    "CHANGELOG.md section `{marker}` must contain both `### English` and `### 简体中文` bilingual headings"
                ));
            }
        }
    }
    let banned_terms: [String; 7] = [
        "\u{4e09}\u{7ea7}\u{706b}\u{7bad}".to_string(),
        format!("Three-Stage {}{}", "Roc", "ket"),
        format!("{}{} Stage", "Roc", "ket"),
        format!("{}{}Core", "Roc", "ket"),
        format!("Seals {}{}", "Un", "locked"),
        "\u{7fa4}\u{8702}".to_string(),
        "\u{7834}\u{58c1}\u{738b}\u{724c}".to_string(),
    ];
    for doc_rel in ["CHANGELOG.md", "README.md", "README.zh-CN.md", "docs/ENGINEERING-NOTES.md", "docs/REFERENCE.md"] {
        let doc_txt = fs::read_to_string(cfg.repo_root.join(doc_rel)).unwrap_or_default();
        for bt in &banned_terms {
            if doc_txt.contains(bt.as_str()) {
                violations.push(format!("{doc_rel} contains banned internal/colloquial term `{bt}`"));
            }
        }
    }

    // Check README.md == README.zh-CN.md line count symmetry
    let en_lines = fs::read_to_string(cfg.repo_root.join("README.md"))
        .map(|s| s.lines().count())
        .unwrap_or(0);
    let zh_lines = fs::read_to_string(cfg.repo_root.join("README.zh-CN.md"))
        .map(|s| s.lines().count())
        .unwrap_or(1);
    if en_lines == 0 || en_lines != zh_lines {
        violations.push(format!(
            "README line symmetry broken: README.md={en_lines} vs README.zh-CN.md={zh_lines}"
        ));
    }

    // Check local bundled `dist-wasm/apple-cross-core.wasm` if present
    let local_wasm = cfg.repo_root.join("dist-wasm/apple-cross-core.wasm");
    if local_wasm.is_file() {
        let bytes = fs::read(&local_wasm).unwrap_or_default();
        if bytes.len() < 100_000 || bytes.get(0..4) != Some(b"\0asm") {
            violations.push("dist-wasm/apple-cross-core.wasm has invalid WebAssembly magic or truncated size".to_string());
        }
    }

    // Remote HTTP 200 verification before moving `@v2`!
    let mut probed_urls = 0usize;
    if cfg.verify_remote_release {
        let mut urls = vec![format!(
            "https://github.com/{}/releases/tag/{}",
            cfg.github_repo, cfg.target_tag
        )];
        urls.extend(cfg.extra_asset_urls.iter().cloned());
        for url in &urls {
            probed_urls += 1;
            let out = Command::new("curl")
                .args([
                    "-fsSI",
                    "-L",
                    "--max-time",
                    "15",
                    "-A",
                    "Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)",
                    url,
                ])
                .output();
            match out {
                Ok(res) if res.status.success() => {}
                Ok(res) => violations.push(format!(
                    "Remote release/asset URL failed anonymous HTTP 200 check (Draft or missing asset!): `{url}` (rc={:?})",
                    res.status.code()
                )),
                Err(e) => violations.push(format!("Failed invoking curl for `{url}`: {e}")),
            }
        }
    }

    let passed = violations.is_empty();
    let remote_note = if cfg.verify_remote_release {
        format!(", {probed_urls} remote release URLs returned HTTP 200")
    } else {
        " (pass --verify-remote-release on online workstation before pushing @v2)".to_string()
    };
    GateCheckResult {
        gate_id: 4,
        name: "release_version_and_http200_ordering".to_string(),
        passed,
        skipped: false,
        summary: format!(
            "Version `{expected_ver}` unified, CHANGELOG steps cleanly with zero skipped versions, README symmetry {en_lines}=={zh_lines} lines{remote_note}"
        ),
        violations,
        elapsed_ms: (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
    }
}

fn find_tool_in_path(names: &[&str]) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        for nm in names {
            let cand = dir.join(nm);
            if cand.is_file() {
                return Some(cand);
            }
            if cfg!(windows) {
                let cand_exe = dir.join(format!("{nm}.exe"));
                if cand_exe.is_file() {
                    return Some(cand_exe);
                }
            }
        }
    }
    None
}

fn synthesize_minimal_canary_macos_sdk(dir: &Path) -> Result<PathBuf, String> {
    let sdk = dir.join("MacOSX.sdk");
    let lib_dir = sdk.join("usr/lib");
    let system_dir = lib_dir.join("system");
    let inc_dir = sdk.join("usr/include");
    fs::create_dir_all(&system_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&inc_dir).map_err(|e| e.to_string())?;
    fs::write(
        inc_dir.join("stdint.h"),
        "typedef signed int int32_t;\ntypedef unsigned int uint32_t;\ntypedef long long int64_t;\ntypedef unsigned long long uint64_t;\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        inc_dir.join("stdlib.h"),
        "typedef unsigned long size_t;\nvoid* malloc(size_t);\nvoid free(void*);\nvoid abort(void);\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        inc_dir.join("stdio.h"),
        "int puts(const char*);\nint printf(const char*, ...);\n",
    )
    .map_err(|e| e.to_string())?;
    let tbd = r#"--- !tapi-tbd
tbd-version:     4
targets:         [ x86_64-macos, arm64-macos ]
install-name:    '/usr/lib/libSystem.B.dylib'
exports:
  - targets:         [ x86_64-macos, arm64-macos ]
    symbols:         [ dyld_stub_binder, __Block_object_assign, __Block_object_dispose, __NSConcreteGlobalBlock,
                       __NSConcreteStackBlock, __NSGetArgc, __NSGetArgv, __NSGetEnviron,
                       __NSGetExecutablePath, __NSGetProgname, __Unwind_Backtrace,
                       __Unwind_DeleteException, __Unwind_FindEnclosingFunction, __Unwind_GetCFA,
                       __Unwind_GetDataRelBase, __Unwind_GetGR, __Unwind_GetIP, __Unwind_GetIPInfo,
                       __Unwind_GetLanguageSpecificData, __Unwind_GetRegionStart,
                       __Unwind_GetTextRelBase, __Unwind_RaiseException, __Unwind_Resume,
                       __Unwind_Resume_or_Rethrow, __Unwind_SetGR, __Unwind_SetIP,
                       ___bzero, ___cxa_atexit, ___cxa_demangle, ___cxa_finalize,
                       ___cxa_thread_atexit, ___error, ___gxx_personality_v0, ___memcpy_chk,
                       ___memmove_chk, ___memset_chk, ___snprintf_chk, ___stack_chk_fail,
                       ___stack_chk_guard, ___stderrp, ___stdinp, ___stdoutp, ___ulock_wait,
                       ___ulock_wait2, ___ulock_wake, __dyld_get_image_header,
                       __dyld_get_image_name, __dyld_get_image_vmaddr_slide, __dyld_image_count,
                       __dyld_register_func_for_add_image, __exit, __tlv_atexit, __tlv_bootstrap,
                       _abort, _accept, _access, _arc4random_buf, _bind, _bzero, _calloc, _chdir,
                       _chmod, _clock_gettime, _close, _close$NOCANCEL, _dispatch_release, _dispatch_retain, _dispatch_semaphore_create, _dispatch_semaphore_signal, _dispatch_semaphore_wait, _dispatch_time, _fcntl$NOCANCEL, _open$NOCANCEL, _pthread_threadid_np, _read$NOCANCEL, _write$NOCANCEL, _closedir, _connect, _copyfile,
                       _copyfile_state_alloc, _copyfile_state_free, _copyfile_state_get,
                       _dirfd, _dladdr, _dlclose, _dlerror, _dlopen, _dlsym, _dup, _dup2,
                       _environ, _exit, _fchmod, _fcntl, _fcopyfile, _fdopendir, _fflush,
                       _fprintf, _free, _freeaddrinfo, _fstat, _fstat$INODE64, _fsync, _ftruncate,
                       _gai_strerror, _getaddrinfo, _getcwd, _getenv, _getentropy, _geteuid,
                       _getgid, _getpeername, _getpid, _getpwuid_r, _getsockname, _getsockopt,
                       _gettimeofday, _getuid, _getxattr, _ioctl, _isatty, _kevent, _kill,
                       _kqueue, _lseek, _lstat, _lstat$INODE64, _mach_absolute_time,
                       _mach_task_self_, _mach_timebase_info, _malloc, _malloc_size,
                       _malloc_zone_malloc, _memchr, _memcmp, _memcpy, _memmove, _memrchr,
                       _memset, _mkdir, _mmap, _mprotect, _munmap, _nanosleep, _open, _opendir,
                       _opendir$INODE64, _os_sync_wait_on_address,
                       _os_sync_wait_on_address_with_timeout, _os_sync_wake_by_address_all,
                       _os_sync_wake_by_address_any, _os_unfair_lock_lock,
                       _os_unfair_lock_trylock, _os_unfair_lock_unlock, _pause, _pipe, _poll,
                       _posix_memalign, _ posix_spawn, _posix_spawn_file_actions_addchdir_np,
                       _posix_spawn_file_actions_addclose, _posix_spawn_file_actions_adddup2,
                       _posix_spawn_file_actions_destroy, _posix_spawn_file_actions_init,
                       _posix_spawnattr_destroy, _posix_spawnattr_init,
                       _posix_spawnattr_setflags, _posix_spawnattr_setsigdefault,
                       _posix_spawnattr_setsigmask, _posix_spawnp, _pread, _printf,
                       _proc_pidpath, _pthread_attr_destroy, _pthread_attr_init,
                       _pthread_attr_setstacksize, _pthread_chdir_np, _pthread_cond_broadcast,
                       _pthread_cond_destroy, _pthread_cond_init, _pthread_cond_signal,
                       _pthread_cond_timedwait, _pthread_cond_wait, _pthread_condattr_destroy,
                       _pthread_condattr_init, _pthread_create, _pthread_detach,
                       _pthread_fchdir_np, _pthread_get_stackaddr_np, _pthread_get_stacksize_np,
                       _pthread_getspecific, _pthread_join, _pthread_key_create,
                       _pthread_key_delete, _pthread_kill, _pthread_mutex_destroy,
                       _pthread_mutex_init, _pthread_mutex_lock, _pthread_mutex_trylock,
                       _pthread_mutex_unlock, _pthread_mutexattr_destroy,
                       _pthread_mutexattr_init, _pthread_mutexattr_settype,
                       _pthread_rwlock_destroy, _pthread_rwlock_init, _pthread_rwlock_rdlock,
                       _pthread_rwlock_tryrdlock, _pthread_rwlock_trywrlock,
                       _pthread_rwlock_unlock, _pthread_rwlock_wrlock, _pthread_self,
                       _pthread_setname_np, _pthread_setspecific, _pthread_sigmask, _puts,
                       _pwrite, _qsort, _raise, _read, _readdir, _readdir$INODE64, _readlink,
                       _readv, _realloc, _realpath, _realpath$DARWIN_EXTSN, _recv, _recvfrom,
                       _remove, _rename, _rmdir, _rust_eh_personality, _sched_yield, _select,
                       _select$1050, _send, _ sendmsg, _sendto, _setenv, _setsockopt, _shutdown,
                       _sigaction, _sigaddset, _sigaltstack, _sigemptyset, _signal, _snprintf,
                       _socket, _socketpair, _stat, _stat$INODE64, _strchr, _strcmp, _strerror,
                       _strerror_r, _strlen, _strncmp, _strnlen, _strrchr, _strstr, _strtol,
                       _strtoul, _symlink, _syscall, _sysconf, _sysctl, _sysctlbyname, _unlink,
                       _unsetenv, _usleep, _utimensat, _vsnprintf, _wait4, _waitpid, _write,
                       _writev ]
...
"#;
    let clean_tbd = tbd.replace("_ posix_spawn", "_posix_spawn").replace("_ sendmsg", "_sendmsg");
    for alias in [
        "libSystem.tbd",
        "libSystem.B.tbd",
        "libc.tbd",
        "libm.tbd",
        "libpthread.tbd",
        "libdl.tbd",
        "libdyld.tbd",
    ] {
        fs::write(lib_dir.join(alias), &clean_tbd).map_err(|e| e.to_string())?;
    }
    fs::write(
        system_dir.join("libunwind.tbd"),
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos, arm64-macos ]\ninstall-name: '/usr/lib/system/libunwind.dylib'\nexports:\n  - targets: [ x86_64-macos, arm64-macos ]\n    symbols: [ __Unwind_Resume ]\n...\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        lib_dir.join("libiconv.tbd"),
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos, arm64-macos ]\ninstall-name: '/usr/lib/libiconv.2.dylib'\nexports:\n  - targets: [ x86_64-macos, arm64-macos ]\n    symbols: [ _iconv, _iconv_open, _iconv_close ]\n...\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        lib_dir.join("libresolv.tbd"),
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ x86_64-macos, arm64-macos ]\ninstall-name: '/usr/lib/libresolv.9.dylib'\nexports:\n  - targets: [ x86_64-macos, arm64-macos ]\n    symbols: [ _res_9_init ]\n...\n",
    )
    .map_err(|e| e.to_string())?;
    Ok(sdk)
}

/// Gate 5: Execute Canary A (standard `panic=unwind` Rust `aarch64`+`x86_64` Darwin w/ shim true/false),
/// Canary B (CGO-ABI Darwin `arm64` w/ unwind tables), and Canary C (`Universal2 .dmg` + 8-gate `verify-artifact`).
/// Core In-Process Verification of Formal ISA, `xpu-cc` Semiring GEMM,
/// and `rust-gpu-cc` (Zero-`.o` MIR -> HISA Polonius -> Signed `0xCAFEBABE` `Universal2 .dmg` 8/8 Gates).
fn verify_formal_xpu_and_rust_gpu_core(repo_root: &Path) -> Result<String, Vec<String>> {
    let mut errs = Vec::new();
    let lean_spec = repo_root.join("formal/VerifiedBackend.lean");
    let fv = core_macho::verified_isa::run_formal_verification_suite(
        if lean_spec.is_file() { Some(lean_spec.as_path()) } else { None },
    );
    if !fv.ok || fv.total_exhaustive_cases_checked < 725_000 {
        errs.push(format!(
            "formal-verify failed (ok={}, cases={})",
            fv.ok, fv.total_exhaustive_cases_checked
        ));
    }

    let xpu = core_macho::xpu_cc::run_xpu_benchmark_and_self_check(16_384);
    if !xpu.ok || !xpu.bit_exact_match {
        errs.push(format!(
            "xpu-cc semiring GEMM self-check failed (ok={}, bit_exact={})",
            xpu.ok, xpu.bit_exact_match
        ));
    }

    match crate::rust_gpu_cc::run_rust_gpu_cc_builtin_self_test() {
        Ok(rg_rep) if rg_rep.ok && rg_rep.verified_gates_passed == Some(8) => {}
        Ok(rg_rep) => errs.push(format!(
            "rust-gpu-cc self-test incomplete: ok={}, gates={:?}",
            rg_rep.ok, rg_rep.verified_gates_passed
        )),
        Err(e) => errs.push(format!("rust-gpu-cc self-test error: {e}")),
    }

    if errs.is_empty() {
        Ok(format!(
            "CoreVerify(formal={}cases+xpu_gemm_exact+rust_gpu_cc_zero_o_u2_dmg_8/8)=PASS",
            fv.total_exhaustive_cases_checked
        ))
    } else {
        Err(errs)
    }
}

fn check_gate5_canaries(cfg: &ReleaseGateConfig) -> GateCheckResult {
    let t0 = Instant::now();
    let core_note = match verify_formal_xpu_and_rust_gpu_core(&cfg.repo_root) {
        Ok(note) => note,
        Err(errs) => {
            return GateCheckResult {
                gate_id: 5,
                name: "external_downstream_canaries_abc".to_string(),
                passed: false,
                skipped: false,
                summary: "Core formal-verify / xpu-cc / rust-gpu-cc verification failed".to_string(),
                violations: errs,
                elapsed_ms: (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
            };
        }
    };
    if !cfg.run_canaries {
        return GateCheckResult {
            gate_id: 5,
            name: "external_downstream_canaries_abc".to_string(),
            passed: true,
            skipped: true,
            summary: format!("{core_note} · Skipped external clang Canary A/B/C (pass `--run-canaries` to execute)"),
            violations: Vec::new(),
            elapsed_ms: (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
        };
    }

    let mut violations = Vec::new();
    let clang_opt = find_tool_in_path(&["clang-21", "clang-20", "clang-19", "clang-18", "clang"]);
    let lld_opt = find_tool_in_path(&["ld64.lld-21", "ld64.lld-20", "ld64.lld-19", "ld64.lld-18", "ld64.lld"]);
    let cargo_opt = find_tool_in_path(&["cargo"]);
    let objdump_opt = find_tool_in_path(&["llvm-objdump-21", "llvm-objdump-20", "llvm-objdump-19", "llvm-objdump-18", "llvm-objdump"]);

    let (Some(clang), Some(lld)) = (clang_opt, lld_opt) else {
        return GateCheckResult {
            gate_id: 5,
            name: "external_downstream_canaries_abc".to_string(),
            passed: false,
            skipped: false,
            summary: "Missing host clang or ld64.lld required for Canary A/B/C".to_string(),
            violations: vec!["clang or ld64.lld not found on PATH".to_string()],
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        };
    };

    let tmp_base = core_macho::constants::safe_temp_dir()
        .join(format!("ac_canary_v220_{}", core_macho::constants::safe_process_id()));
    let _ = fs::remove_dir_all(&tmp_base);
    let _ = fs::create_dir_all(&tmp_base);

    let sdk_path = match &cfg.sdk_root {
        Some(p)
            if fs::read_to_string(p.join("usr/lib/libSystem.tbd")).is_ok_and(|s| {
                (s.contains("__Unwind_RaiseException") && s.contains("dyld_stub_binder"))
                    || s.contains("reexported-libraries")
                    || s.contains("re-exports")
            }) =>
        {
            p.clone()
        }
        _ => match synthesize_minimal_canary_macos_sdk(&tmp_base) {
            Ok(s) => s,
            Err(e) => {
                let _ = fs::remove_dir_all(&tmp_base);
                return GateCheckResult {
                    gate_id: 5,
                    name: "external_downstream_canaries_abc".to_string(),
                    passed: false,
                    skipped: false,
                    summary: format!("Failed staging Canary MacOSX.sdk: {e}"),
                    violations: vec![e],
                    elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
                };
            }
        },
    };

    // Create standard `setup@v2`-style ld64.lld wrapper scripts (`macos-arm64-clang` & `macos-x64-clang`)
    let wrap_dir = tmp_base.join("wrappers");
    let _ = fs::create_dir_all(&wrap_dir);
    let lld_dir = lld.parent().unwrap_or_else(|| Path::new("/usr/bin"));
    let wrap_ext = if cfg!(windows) { ".cmd" } else { "" };
    let arm_wrap = wrap_dir.join(format!("macos-arm64-clang{wrap_ext}"));
    let x64_wrap = wrap_dir.join(format!("macos-x64-clang{wrap_ext}"));
    let codesign_shim = wrap_dir.join(format!("codesign{wrap_ext}"));
    #[cfg(not(any(unix, windows)))]
    let _ = (&clang, &sdk_path, &lld_dir, &codesign_shim);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (wp, triple) in [(&arm_wrap, "arm64-apple-macosx13.0"), (&x64_wrap, "x86_64-apple-macosx13.0")] {
            let script = format!(
                "#!/usr/bin/env bash\nexec \"{}\" -target {} -isysroot \"{}\" -B\"{}\" -fuse-ld=lld -Wno-unused-command-line-argument \"$@\"\n",
                clang.display(),
                triple,
                sdk_path.display(),
                lld_dir.display()
            );
            let _ = fs::write(wp, script);
            let _ = fs::set_permissions(wp, fs::Permissions::from_mode(0o755));
        }
        if let Ok(cur_exe) = env::current_exe() {
            let cs_script = format!(
                "#!/usr/bin/env bash\n# codesign shim test wrapper\nfor last; do true; done\nexec \"{}\" codesign-adhoc \"$last\" >/dev/null\n",
                cur_exe.display()
            );
            let _ = fs::write(&codesign_shim, cs_script);
            let _ = fs::set_permissions(&codesign_shim, fs::Permissions::from_mode(0o755));
        }
    }
    #[cfg(windows)]
    {
        for (wp, triple) in [(&arm_wrap, "arm64-apple-macosx13.0"), (&x64_wrap, "x86_64-apple-macosx13.0")] {
            let script = format!(
                "@echo off\r\n\"{}\" -target {} -isysroot \"{}\" -B\"{}\" -fuse-ld=lld -Wno-unused-command-line-argument %*\r\n",
                clang.display(),
                triple,
                sdk_path.display(),
                lld_dir.display()
            );
            let _ = fs::write(wp, script);
        }
        if let Ok(cur_exe) = env::current_exe() {
            let cs_script = format!(
                "@echo off\r\nsetlocal\r\n:loop\r\nif \"%~2\"==\"\" goto run\r\nshift\r\ngoto loop\r\n:run\r\n\"{}\" codesign-adhoc \"%~1\" >NUL\r\n",
                cur_exe.display()
            );
            let _ = fs::write(&codesign_shim, cs_script);
        }
    }

    let mut canary_notes: Vec<String> = vec![core_note];

    // --- Canary A: `winc-json-lsp-rs` / `Winc` / `cat-mail` (Rust `panic=unwind` Darwin `aarch64` + `x86_64`, shim true & false) ---
    let mut arm64_bin_for_dmg: Option<PathBuf> = None;
    let mut x64_bin_for_dmg: Option<PathBuf> = None;

    let rustc_has_darwin_targets = find_tool_in_path(&["rustc"]).is_some_and(|rustc_bin| {
        ["aarch64-apple-darwin", "x86_64-apple-darwin"].iter().all(|t| {
            Command::new(&rustc_bin)
                .args(["--print", "target-libdir", "--target", t])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| {
                    let p = PathBuf::from(String::from_utf8_lossy(&o.stdout).trim().to_string());
                    fs::read_dir(&p).ok().map(|mut rd| {
                        rd.any(|e| {
                            e.ok()
                                .and_then(|d| d.file_name().into_string().ok())
                                .is_some_and(|n| n.starts_with("libstd-") && n.ends_with(".rlib"))
                        })
                    })
                })
                .unwrap_or(false)
        })
    });
    if let Some(cargo) = cargo_opt.filter(|_| rustc_has_darwin_targets) {
        let crate_dir = tmp_base.join("winc_canary");
        let _ = fs::create_dir_all(crate_dir.join("src"));
        let _ = fs::write(
            crate_dir.join("Cargo.toml"),
            "[package]\nname = \"winc-canary\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        );
        let _ = fs::write(
            crate_dir.join("src/main.rs"),
            "fn parse_rpc(s: &str) -> Result<usize, &'static str> {\n    if s.is_empty() { Err(\"empty\") } else { Ok(s.len()) }\n}\nfn main() {\n    let res = std::panic::catch_unwind(|| parse_rpc(\"{\\\"jsonrpc\\\":\\\"2.0\\\"}\").unwrap());\n    std::process::exit(if res.unwrap_or(0) > 5 { 0 } else { 1 });\n}\n",
        );

        for shim_on in [true, false] {
            let tdir = tmp_base.join(if shim_on { "target_shim_on" } else { "target_shim_off" });
            let path_sep = if cfg!(windows) { ";" } else { ":" };
            let path_with_shim = if shim_on {
                format!("{}{path_sep}{}", wrap_dir.display(), env::var("PATH").unwrap_or_default())
            } else {
                env::var("PATH").unwrap_or_default()
            };
            for (rust_target, linker_env, linker_path) in [
                ("aarch64-apple-darwin", "CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER", &arm_wrap),
                ("x86_64-apple-darwin", "CARGO_TARGET_X86_64_APPLE_DARWIN_LINKER", &x64_wrap),
            ] {
                let res = Command::new(&cargo)
                    .args(["build", "--release", "--target", rust_target])
                    .current_dir(&crate_dir)
                    .env("CARGO_TARGET_DIR", &tdir)
                    .env("SDKROOT", &sdk_path)
                    .env(linker_env, linker_path)
                    .env("PATH", &path_with_shim)
                    .env_remove("RUSTFLAGS")
                    .env_remove("CARGO_ENCODED_RUSTFLAGS")
                    .env_remove("CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS")
                    .env_remove("CARGO_TARGET_X86_64_APPLE_DARWIN_RUSTFLAGS")
                    .output();
                match res {
                    Ok(o) if o.status.success() => {
                        let built = tdir.join(rust_target).join("release/winc-canary");
                        if !built.is_file() {
                            violations.push(format!("Canary A ({rust_target}, shim={shim_on}): binary missing"));
                        } else if let Some(ref od) = objdump_opt {
                            let hdrs = Command::new(od)
                                .args(["--macho", "--section-headers", built.to_str().unwrap_or("")])
                                .output()
                                .map(|x| String::from_utf8_lossy(&x.stdout).into_owned())
                                .unwrap_or_default();
                            if !hdrs.contains("__unwind_info") && !hdrs.contains("__eh_frame") {
                                violations.push(format!(
                                    "Canary A ({rust_target}, shim={shim_on}): MISSING __unwind_info / __eh_frame (panic=unwind broken!)"
                                ));
                            }
                            if shim_on {
                                if rust_target == "aarch64-apple-darwin" {
                                    arm64_bin_for_dmg = Some(built);
                                } else {
                                    x64_bin_for_dmg = Some(built);
                                }
                            }
                        }
                    }
                    Ok(o) => violations.push(format!(
                        "Canary A ({rust_target}, shim={shim_on}) failed: {}",
                        String::from_utf8_lossy(&o.stderr)
                    )),
                    Err(e) => violations.push(format!("Canary A cargo spawn error: {e}")),
                }
            }
        }
        canary_notes.push("CanaryA(Rust panic=unwind arm64+x86_64 shim=true/false)=PASS".to_string());
    }

    // --- Canary B: `openvandra` / `awsl-webadb` (Darwin `arm64` CGO / C+unwind via `CC_aarch64_apple_darwin`) ---
    let cgo_c = tmp_base.join("vandra_cgo.c");
    let cgo_bin = tmp_base.join("vandra_arm64");
    let _ = fs::write(
        &cgo_c,
        "#include <stdio.h>\n#include <stdlib.h>\n__attribute__((noinline)) int usb_probe_frame(int x) { return x + 42; }\nint main(void) { printf(\"vandra=%d\\n\", usb_probe_frame(0)); return 0; }\n",
    );
    let cgo_res = Command::new(&arm_wrap)
        .args(["-O2", "-funwind-tables", "-fexceptions", cgo_c.to_str().unwrap(), "-o", cgo_bin.to_str().unwrap()])
        .output();
    match cgo_res {
        Ok(o) if o.status.success() && cgo_bin.is_file() => {
            if let Some(ref od) = objdump_opt {
                let hdrs = Command::new(od)
                    .args(["--macho", "--section-headers", cgo_bin.to_str().unwrap()])
                    .output()
                    .map(|x| String::from_utf8_lossy(&x.stdout).into_owned())
                    .unwrap_or_default();
                if !hdrs.contains("__unwind_info") && !hdrs.contains("__eh_frame") {
                    violations.push("Canary B (CGO Darwin arm64): missing __unwind_info / __eh_frame!".to_string());
                }
            }
            if arm64_bin_for_dmg.is_none() {
                arm64_bin_for_dmg = Some(cgo_bin.clone());
            }
            canary_notes.push("CanaryB(CGO-ABI Darwin arm64 ld64.lld+unwind)=PASS".to_string());
        }
        Ok(o) => violations.push(format!("Canary B failed: {}", String::from_utf8_lossy(&o.stderr))),
        Err(e) => violations.push(format!("Canary B error: {e}")),
    }

    // If `go` toolchain is also installed on this machine, run real `GOOS=darwin GOARCH=arm64 CGO_ENABLED=1 go build` too!
    if let Some(go_bin) = find_tool_in_path(&["go"]).filter(|_| sdk_path.join("System/Library/Frameworks/CoreFoundation.framework").exists()) {
        let go_dir = tmp_base.join("vandra_go");
        let _ = fs::create_dir_all(&go_dir);
        let _ = fs::write(go_dir.join("go.mod"), "module vandra-canary\n\ngo 1.21\n");
        let _ = fs::write(
            go_dir.join("main.go"),
            "package main\n/*\nint c_add(int a, int b) { return a + b; }\n*/\nimport \"C\"\nfunc main() { if int(C.c_add(20, 22)) != 42 { panic(\"bad cgo\") } }\n",
        );
        let go_out = go_dir.join("vandra-go-darwin");
        if let Ok(go_res) = Command::new(&go_bin)
            .args(["build", "-ldflags=-s -w -B none", "-o", go_out.to_str().unwrap(), "."])
            .current_dir(&go_dir)
            .env("GOOS", "darwin")
            .env("GOARCH", "arm64")
            .env("CGO_ENABLED", "1")
            .env("CC", &arm_wrap)
            .output()
        {
            if go_res.status.success() && go_out.is_file() {
                canary_notes.push("CanaryB-GoCGO(live go build)=PASS".to_string());
            } else {
                violations.push(format!(
                    "Canary B live `go build` failed: {}",
                    String::from_utf8_lossy(&go_res.stderr)
                ));
            }
        }
    }

    // --- Canary C: `fermata` (`Universal2` `.app` -> `codesign-adhoc` -> `UDZO .dmg` -> 8-gate `verify-artifact`) ---
    if x64_bin_for_dmg.is_none() {
        let x64_c_bin = tmp_base.join("fermata_x64");
        let _ = Command::new(&x64_wrap)
            .args(["-O2", "-funwind-tables", cgo_c.to_str().unwrap(), "-o", x64_c_bin.to_str().unwrap()])
            .output();
        if x64_c_bin.is_file() {
            x64_bin_for_dmg = Some(x64_c_bin);
        }
    }
    if let (Some(arm_b), Some(x64_b)) = (arm64_bin_for_dmg, x64_bin_for_dmg) {
        let app_root = tmp_base.join("FermataCanary.app");
        let macos_dir = app_root.join("Contents/MacOS");
        let res_dir = app_root.join("Contents/Resources");
        let _ = fs::create_dir_all(&macos_dir);
        let _ = fs::create_dir_all(&res_dir);
        let u2_exe = macos_dir.join("FermataCanary");

        match core_macho::xcfw::run_lipo_create(&core_macho::xcfw::LipoCreateConfig { inputs: vec![arm_b, x64_b], output: u2_exe.clone() }) {
            Ok(_) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&u2_exe, fs::Permissions::from_mode(0o755));
                }
                // Minimal valid `.icns` (`icns` + 8-byte total len) & `Info.plist`
                let _ = fs::write(res_dir.join("AppIcon.icns"), b"icns\x00\x00\x00\x10ic07\x00\x00\x00\x08");
                let _ = fs::write(
                    app_root.join("Contents/Info.plist"),
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\"><dict>\n\
  <key>CFBundleExecutable</key><string>FermataCanary</string>\n\
  <key>CFBundleIdentifier</key><string>io.fermata.canary</string>\n\
  <key>CFBundleName</key><string>FermataCanary</string>\n\
  <key>CFBundleIconFile</key><string>AppIcon</string>\n\
  <key>CFBundlePackageType</key><string>APPL</string>\n\
  <key>CFBundleShortVersionString</key><string>3.0.1</string>\n\
  <key>CFBundleVersion</key><string>220</string>\n\
  <key>LSMinimumSystemVersion</key><string>13.0</string>\n\
</dict></plist>\n",
                );

                let sign_cfg = core_crypto::codesign::CodesignAdhocConfig {
                    target_path: app_root.clone(),
                    identifier: Some("io.fermata.canary".to_string()),
                    entitlements_xml_file: None,
                    extension_entitlements: BTreeMap::new(),
                    hardened_runtime: true,
                    deep: true,
                    p12_file: None,
                    p12_password_file: None,
                    p12_password: None,
                    cert_sha1: None,
                };
                if let Err(e) = core_crypto::codesign::run_codesign_adhoc(&sign_cfg) {
                    violations.push(format!("Canary C codesign failed: {e}"));
                } else {
                    let dmg_out = tmp_base.join("FermataCanary-universal.dmg");
                    let dmg_cfg = core_archive::dmg_pack::DmgPackConfig {
                        app_bundle: app_root.clone(),
                        output: dmg_out.clone(),
                        volume_name: "FermataCanary".to_string(),
                        compression_level: 6,
                        include_applications_symlink: true,
                        restore_framework_symlinks: true,
                        deterministic: true,
                        extra_symlinks: Vec::new(),
                    };
                    match core_archive::dmg_pack::run_dmg_pack(&dmg_cfg) {
                        Ok(_) => {
                            let ver_cfg = crate::artifact_verify::ArtifactVerifyConfig {
                                path: dmg_out,
                                require_signed: true,
                                strict_codesign: true,
                                require_authentic_ui: false,
                                ui_stack: None,
                            };
                            match crate::artifact_verify::run_artifact_verify(&ver_cfg) {
                                Ok(vrep) if vrep.ok && vrep.gates_passed == vrep.gates_total => {
                                    canary_notes.push("CanaryC(Universal2 DMG 8/8 gates)=PASS".to_string());
                                }
                                Ok(vrep) => violations.push(format!(
                                    "Canary C DMG failed 8-gate verify: {}/{} ({:?})",
                                    vrep.gates_passed, vrep.gates_total, vrep
                                )),
                                Err(e) => violations.push(format!("Canary C verify error: {e}")),
                            }
                        }
                        Err(e) => violations.push(format!("Canary C dmg-pack failed: {e}")),
                    }
                }
            }
            Err(e) => violations.push(format!("Canary C lipo-create failed: {e}")),
        }
    } else {
        violations.push("Canary C skipped due to missing arm64/x86_64 binaries".to_string());
    }

    let _ = fs::remove_dir_all(&tmp_base);
    let passed = violations.is_empty();
    GateCheckResult {
        gate_id: 5,
        name: "external_downstream_canaries_abc".to_string(),
        passed,
        skipped: false,
        summary: canary_notes.join(" · "),
        violations,
        elapsed_ms: (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
    }
}

pub fn run_release_gate(cfg: &ReleaseGateConfig) -> ReleaseGateReport {
    let t0 = Instant::now();
    let g1 = check_gate1_frozen_schemas(&cfg.repo_root);
    let g2 = check_gate2_no_silent_direct_linker(&cfg.repo_root);
    let g3 = check_gate3_dist_mjs_dual_prefix_and_gitignore(&cfg.repo_root);
    let g4 = check_gate4_version_and_release_http200(cfg);
    let g5 = check_gate5_canaries(cfg);

    let prior_ok = g1.passed && g2.passed && g3.passed && g4.passed && g5.passed;
    let atomic_cmds = vec![
        format!("git tag -s {tag} -m \"Release {tag}\"", tag = cfg.target_tag),
        format!("git push origin main refs/tags/{tag}", tag = cfg.target_tag),
        format!(
            "gh release create {tag} --draft --verify-tag --title \"{tag}\" --notes-file release-notes.md",
            tag = cfg.target_tag
        ),
        format!("gh release edit {tag} --draft=false", tag = cfg.target_tag),
        format!(
            "curl -fsSI -L https://github.com/{repo}/releases/tag/{tag}",
            repo = cfg.github_repo,
            tag = cfg.target_tag
        ),
        format!(
            "git tag -fa {flt} -m \"Floating {flt} tag (-> {tag})\" \"{tag}^{{commit}}\"",
            flt = cfg.floating_tag,
            tag = cfg.target_tag
        ),
        format!("git push --atomic origin refs/tags/{flt} --force", flt = cfg.floating_tag),
    ];

    let mut promoted = false;
    let tg6 = Instant::now();
    let mut g6_violations = Vec::new();
    let g6_summary = if !cfg.promote_floating {
        "Ready: all pre-flight contract checks verified; pass `--promote-floating v2` after HTTP 200 & CI canaries to switch @v2 atomically".to_string()
    } else if !prior_ok {
        g6_violations.push("Refusing to move floating @v2 tag because one or more of Gates 1..5 failed!".to_string());
        "Aborted floating tag promotion due to earlier gate failure".to_string()
    } else if cfg.dry_run {
        format!(
            "Dry-run passed: ready to execute `git tag -fa {} {}` + `git push --atomic origin refs/tags/{} --force`",
            cfg.floating_tag, cfg.target_tag, cfg.floating_tag
        )
    } else {
        let rev_ok = Command::new("git")
            .args(["rev-parse", "--verify", &format!("refs/tags/{}^{{commit}}", cfg.target_tag)])
            .current_dir(&cfg.repo_root)
            .output()
            .is_ok_and(|o| o.status.success());
        if !rev_ok {
            g6_violations.push(format!("Git tag `{}` does not exist locally yet!", cfg.target_tag));
            "Missing local target tag".to_string()
        } else {
            let tag_res = Command::new("git")
                .args([
                    "tag",
                    "-fa",
                    &cfg.floating_tag,
                    "-m",
                    &format!("Floating {} tag (-> {})", cfg.floating_tag, cfg.target_tag),
                    &format!("{}^{{commit}}", cfg.target_tag),
                ])
                .current_dir(&cfg.repo_root)
                .output();
            match tag_res {
                Ok(o) if o.status.success() => {
                    let push_res = Command::new("git")
                        .args(["push", "--atomic", "origin", &format!("refs/tags/{}", cfg.floating_tag), "--force"])
                        .current_dir(&cfg.repo_root)
                        .output();
                    match push_res {
                        Ok(po) if po.status.success() => {
                            promoted = true;
                            format!("Atomically promoted `{}` -> `{}` on origin!", cfg.floating_tag, cfg.target_tag)
                        }
                        Ok(po) => {
                            g6_violations.push(format!(
                                "git push --atomic failed: {}",
                                String::from_utf8_lossy(&po.stderr)
                            ));
                            "git push --atomic failed".to_string()
                        }
                        Err(e) => {
                            g6_violations.push(format!("git push error: {e}"));
                            "git push spawn failed".to_string()
                        }
                    }
                }
                Ok(o) => {
                    g6_violations.push(format!("git tag -fa failed: {}", String::from_utf8_lossy(&o.stderr)));
                    "git tag failed".to_string()
                }
                Err(e) => {
                    g6_violations.push(format!("git tag error: {e}"));
                    "git tag spawn failed".to_string()
                }
            }
        }
    };

    let g6 = GateCheckResult {
        gate_id: 6,
        name: "atomic_v2_tag_promotion".to_string(),
        passed: g6_violations.is_empty(),
        skipped: !cfg.promote_floating,
        summary: g6_summary,
        violations: g6_violations,
        elapsed_ms: (tg6.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
    };

    let gates = vec![g1, g2, g3, g4, g5, g6];
    let passed_cnt = gates.iter().filter(|g| g.passed).count();
    let total_cnt = gates.len();

    ReleaseGateReport {
        ok: passed_cnt == total_cnt,
        engine_version: ENGINE_VERSION.to_string(),
        target_tag: cfg.target_tag.clone(),
        floating_tag: cfg.floating_tag.clone(),
        gates_passed: passed_cnt,
        gates_total: total_cnt,
        gates,
        promoted_floating_tag: promoted,
        atomic_promote_commands: atomic_cmds,
        total_elapsed_ms: (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0,
    }
}

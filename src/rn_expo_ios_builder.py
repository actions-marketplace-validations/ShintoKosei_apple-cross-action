# SPDX-License-Identifier: Apache-2.0
"""Zero-Mac React Native & Expo iOS cross-builder with F30 ARM64 `hermesc` resolver.

Builds authentic React Native / Expo iOS `.ipa` bundles without macOS, Xcode, or CocoaPods:
  - F30 ARM64 `hermesc` resolver (`resolve_or_build_hermesc`): probes `HERMES_CLI_PATH`
    -> host-architecture-verified npm `hermes-compiler`/`hermesc` binary -> cached or
    auto-built MIT `hermes` source tarball (`cmake` + `ninja`) on `linux-arm64` / Android
    Termux `aarch64` hosts where npm only ships x86_64 binaries.
  - Bundles JS/TS via Metro or Expo (`expo export:embed` / `react-native bundle`) and
    compiles Hermes `.hbc` bytecode (`main.jsbundle`, verified magic `0x1f1903c103bc1fc6`).
  - Downloads, SHA-256-verifies, and caches official prebuilt `React-Core-prebuilt` /
    SwiftPM binary XCFrameworks (`React.xcframework`, `ReactNativeDependencies.xcframework`,
    `ReactNativeHeaders.xcframework`, `hermes.xcframework`).
  - Cross-compiles real upstream `RCTAppDelegate` + native modules + embeds `main.jsbundle`
    into a signed `.ipa` linking `React` (`>= 6 MiB` authenticity verification).
"""

from __future__ import annotations

import argparse
import json
import os
import plistlib
import re
import shutil
import stat
import struct
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

from src.common import (
    download_file,
    ensure_executable,
    find_llvm_tool,
    get_bool_input,
    get_host_arch,
    get_input,
    get_work_dir,
    log_error,
    log_info,
    log_warn,
    run_cmd,
    set_github_output,
    tar_extractall_compat,
    validate_https_url,
    verify_sha256,
    which_linux_tool,
)
from src.host_adapter import detect_host_environment, is_flat_sdk_requested
from src.ios_scene_bridge import BRIDGE_CLASS_NAME, IOS_SCENE_BRIDGE_OBJC_SRC
from src.macho_align import align_bundle_machos, align_macho64_linkedit_stroff_file
from src.package_ios import package_ios
from src.xcframework_resolver import resolve_xcframework_slice

# Official Hermes bytecode magic (64-bit little-endian 0x1f1903c103bc1fc6)
HERMES_HBC_MAGIC = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"

# F41: Native UIFont / UIFontDescriptor alias bridge for @expo/vector-icons TTF families.
# Maps logical JS font names (e.g. 'material', 'material-community', 'FontAwesome5Free-Brand',
# 'ionicons', 'anticon', 'foundation') to real OpenType family & PostScript names bundled in UIAppFonts.
EXPO_VECTOR_ICON_FONT_ALIAS_OBJC = r"""#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <CoreText/CoreText.h>
#import <objc/runtime.h>

static NSDictionary<NSString *, NSString *> *_acExpoPostScriptAliasMap(void) {
    static NSDictionary<NSString *, NSString *> *map = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        map = @{
            @"antdesign": @"AntDesign",
            @"anticon": @"AntDesign",
            @"entypo": @"Entypo",
            @"evilicons": @"EvilIcons",
            @"feather": @"Feather",
            @"fontawesome": @"FontAwesome",
            @"fontawesome5_brands": @"FontAwesome5Brands-Regular",
            @"fontawesome5brands": @"FontAwesome5Brands-Regular",
            @"fontawesome5brands-regular": @"FontAwesome5Brands-Regular",
            @"fontawesome5free-brand": @"FontAwesome5Brands-Regular",
            @"font awesome 5 brands": @"FontAwesome5Brands-Regular",
            @"font awesome 5 brands regular": @"FontAwesome5Brands-Regular",
            @"fontawesome5_regular": @"FontAwesome5Free-Regular",
            @"fontawesome5free": @"FontAwesome5Free-Regular",
            @"fontawesome5free-regular": @"FontAwesome5Free-Regular",
            @"fontawesome5free-light": @"FontAwesome5Free-Regular",
            @"font awesome 5 free": @"FontAwesome5Free-Regular",
            @"font awesome 5 free regular": @"FontAwesome5Free-Regular",
            @"fontawesome5_solid": @"FontAwesome5Free-Solid",
            @"fontawesome5free-solid": @"FontAwesome5Free-Solid",
            @"font awesome 5 free solid": @"FontAwesome5Free-Solid",
            @"fontawesome6_brands": @"FontAwesome6Brands-Regular",
            @"fontawesome6brands": @"FontAwesome6Brands-Regular",
            @"fontawesome6brands-regular": @"FontAwesome6Brands-Regular",
            @"fontawesome6free-brand": @"FontAwesome6Brands-Regular",
            @"font awesome 6 brands": @"FontAwesome6Brands-Regular",
            @"font awesome 6 brands regular": @"FontAwesome6Brands-Regular",
            @"fontawesome6_regular": @"FontAwesome6Free-Regular",
            @"fontawesome6free": @"FontAwesome6Free-Regular",
            @"fontawesome6free-regular": @"FontAwesome6Free-Regular",
            @"fontawesome6free-light": @"FontAwesome6Free-Regular",
            @"font awesome 6 free": @"FontAwesome6Free-Regular",
            @"font awesome 6 free regular": @"FontAwesome6Free-Regular",
            @"fontawesome6_solid": @"FontAwesome6Free-Solid",
            @"fontawesome6free-solid": @"FontAwesome6Free-Solid",
            @"font awesome 6 free solid": @"FontAwesome6Free-Solid",
            @"fontisto": @"fontisto",
            @"foundation": @"fontcustom",
            @"fontcustom": @"fontcustom",
            @"ionicons": @"Ionicons",
            @"material": @"MaterialIcons-Regular",
            @"materialicons": @"MaterialIcons-Regular",
            @"material icons": @"MaterialIcons-Regular",
            @"materialicons-regular": @"MaterialIcons-Regular",
            @"material-community": @"MaterialDesignIcons",
            @"materialcommunityicons": @"MaterialDesignIcons",
            @"material design icons": @"MaterialDesignIcons",
            @"materialdesignicons": @"MaterialDesignIcons",
            @"octicons": @"Octicons",
            @"simple-line-icons": @"simple-line-icons",
            @"simplelineicons": @"simple-line-icons",
            @"zocial": @"zocial",
        };
    });
    return map;
}

static NSDictionary<NSString *, NSString *> *_acExpoFamilyAliasMap(void) {
    static NSDictionary<NSString *, NSString *> *map = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        map = @{
            @"antdesign": @"AntDesign",
            @"anticon": @"AntDesign",
            @"entypo": @"Entypo",
            @"evilicons": @"EvilIcons",
            @"feather": @"Feather",
            @"fontawesome": @"FontAwesome",
            @"fontawesome5_brands": @"Font Awesome 5 Brands Regular",
            @"fontawesome5brands": @"Font Awesome 5 Brands Regular",
            @"fontawesome5brands-regular": @"Font Awesome 5 Brands Regular",
            @"fontawesome5free-brand": @"Font Awesome 5 Brands Regular",
            @"fontawesome5_regular": @"Font Awesome 5 Free Regular",
            @"fontawesome5free": @"Font Awesome 5 Free Regular",
            @"fontawesome5free-regular": @"Font Awesome 5 Free Regular",
            @"fontawesome5free-light": @"Font Awesome 5 Free Regular",
            @"fontawesome5_solid": @"Font Awesome 5 Free Solid",
            @"fontawesome5free-solid": @"Font Awesome 5 Free Solid",
            @"fontawesome6_brands": @"Font Awesome 6 Brands Regular",
            @"fontawesome6brands": @"Font Awesome 6 Brands Regular",
            @"fontawesome6brands-regular": @"Font Awesome 6 Brands Regular",
            @"fontawesome6free-brand": @"Font Awesome 6 Brands Regular",
            @"fontawesome6_regular": @"Font Awesome 6 Free Regular",
            @"fontawesome6free": @"Font Awesome 6 Free Regular",
            @"fontawesome6free-regular": @"Font Awesome 6 Free Regular",
            @"fontawesome6free-light": @"Font Awesome 6 Free Regular",
            @"fontawesome6_solid": @"Font Awesome 6 Free Solid",
            @"fontawesome6free-solid": @"Font Awesome 6 Free Solid",
            @"fontisto": @"fontisto",
            @"foundation": @"fontcustom",
            @"ionicons": @"Ionicons",
            @"material": @"Material Icons",
            @"materialicons": @"Material Icons",
            @"materialicons-regular": @"Material Icons",
            @"material-community": @"Material Design Icons",
            @"materialcommunityicons": @"Material Design Icons",
            @"materialdesignicons": @"Material Design Icons",
            @"octicons": @"Octicons",
            @"simple-line-icons": @"simple-line-icons",
            @"simplelineicons": @"simple-line-icons",
            @"zocial": @"zocial",
        };
    });
    return map;
}

static NSString *_acExpoResolvePostScriptName(NSString *rawName) {
    if (!rawName || rawName.length == 0) {
        return nil;
    }
    return _acExpoPostScriptAliasMap()[rawName.lowercaseString];
}

static NSString *_acExpoResolveFamilyName(NSString *rawName) {
    if (!rawName || rawName.length == 0) {
        return nil;
    }
    return _acExpoFamilyAliasMap()[rawName.lowercaseString];
}

static void _acExpoRegisterBundledFonts(void) {
    NSBundle *bundle = [NSBundle mainBundle];
    NSArray<NSString *> *exts = @[@"ttf", @"otf"];
    NSArray<NSString *> *subdirs = @[@"Fonts", @""];
    for (NSString *sub in subdirs) {
        for (NSString *ext in exts) {
            NSArray<NSURL *> *urls = (sub.length > 0)
                ? [bundle URLsForResourcesWithExtension:ext subdirectory:sub]
                : [bundle URLsForResourcesWithExtension:ext subdirectory:nil];
            for (NSURL *url in urls) {
                CTFontManagerRegisterFontsForURL((__bridge CFURLRef)url, kCTFontManagerScopeProcess, NULL);
            }
        }
    }
}

@implementation UIFont (__AppleCrossExpoVectorIconAlias)

+ (nullable UIFont *)_acExpo_fontWithName:(NSString *)fontName size:(CGFloat)fontSize {
    UIFont *font = [self _acExpo_fontWithName:fontName size:fontSize];
    if (font || !fontName || fontName.length == 0) {
        return font;
    }
    NSString *psAlias = _acExpoResolvePostScriptName(fontName);
    if (psAlias && ![psAlias isEqualToString:fontName]) {
        font = [self _acExpo_fontWithName:psAlias size:fontSize];
        if (font) {
            return font;
        }
    }
    NSString *famAlias = _acExpoResolveFamilyName(fontName);
    if (famAlias) {
        NSArray<NSString *> *names = [self _acExpo_fontNamesForFamilyName:famAlias];
        if (names.count > 0) {
            font = [self _acExpo_fontWithName:names.firstObject size:fontSize];
            if (font) {
                return font;
            }
        }
    }
    NSString *lower = fontName.lowercaseString;
    for (NSString *fam in [UIFont familyNames]) {
        if ([fam.lowercaseString isEqualToString:lower]) {
            NSArray<NSString *> *names = [self _acExpo_fontNamesForFamilyName:fam];
            if (names.count > 0) {
                font = [self _acExpo_fontWithName:names.firstObject size:fontSize];
                if (font) {
                    return font;
                }
            }
        }
        for (NSString *cand in [self _acExpo_fontNamesForFamilyName:fam]) {
            if ([cand.lowercaseString isEqualToString:lower]) {
                font = [self _acExpo_fontWithName:cand size:fontSize];
                if (font) {
                    return font;
                }
            }
        }
    }
    return nil;
}

+ (NSArray<NSString *> *)_acExpo_fontNamesForFamilyName:(NSString *)familyName {
    NSArray<NSString *> *names = [self _acExpo_fontNamesForFamilyName:familyName];
    if (names.count > 0 || !familyName || familyName.length == 0) {
        return names;
    }
    NSString *famAlias = _acExpoResolveFamilyName(familyName);
    if (famAlias && ![famAlias isEqualToString:familyName]) {
        names = [self _acExpo_fontNamesForFamilyName:famAlias];
        if (names.count > 0) {
            return names;
        }
    }
    NSString *psAlias = _acExpoResolvePostScriptName(familyName);
    if (psAlias) {
        if ([self _acExpo_fontWithName:psAlias size:12.0] != nil) {
            return @[psAlias];
        }
    }
    NSString *lower = familyName.lowercaseString;
    for (NSString *fam in [UIFont familyNames]) {
        if ([fam.lowercaseString isEqualToString:lower]) {
            names = [self _acExpo_fontNamesForFamilyName:fam];
            if (names.count > 0) {
                return names;
            }
        }
    }
    return @[];
}

@end

@implementation UIFontDescriptor (__AppleCrossExpoVectorIconAlias)

+ (UIFontDescriptor *)_acExpo_fontDescriptorWithName:(NSString *)fontName size:(CGFloat)size {
    NSString *psAlias = _acExpoResolvePostScriptName(fontName);
    if (psAlias && ![psAlias isEqualToString:fontName] &&
        [UIFont _acExpo_fontWithName:fontName size:12.0] == nil &&
        [UIFont _acExpo_fontWithName:psAlias size:12.0] != nil) {
        return [self _acExpo_fontDescriptorWithName:psAlias size:size];
    }
    return [self _acExpo_fontDescriptorWithName:fontName size:size];
}

+ (UIFontDescriptor *)_acExpo_fontDescriptorWithFontAttributes:(NSDictionary<UIFontDescriptorAttributeName, id> *)attributes {
    if (!attributes || attributes.count == 0) {
        return [self _acExpo_fontDescriptorWithFontAttributes:attributes];
    }
    NSMutableDictionary<UIFontDescriptorAttributeName, id> *mut = nil;
    id rawFam = attributes[UIFontDescriptorFamilyAttribute];
    if ([rawFam isKindOfClass:[NSString class]]) {
        NSString *famStr = (NSString *)rawFam;
        NSString *mappedFam = _acExpoResolveFamilyName(famStr);
        NSString *mappedPS = _acExpoResolvePostScriptName(famStr);
        if (mappedPS && [UIFont _acExpo_fontWithName:mappedPS size:12.0] != nil) {
            mut = [attributes mutableCopy];
            [mut removeObjectForKey:UIFontDescriptorFamilyAttribute];
            mut[UIFontDescriptorNameAttribute] = mappedPS;
        } else if (mappedFam && ![mappedFam isEqualToString:famStr]) {
            mut = [attributes mutableCopy];
            mut[UIFontDescriptorFamilyAttribute] = mappedFam;
        } else if (famStr.length > 0 && [UIFont _acExpo_fontNamesForFamilyName:famStr].count == 0) {
            NSString *lower = famStr.lowercaseString;
            for (NSString *fam in [UIFont familyNames]) {
                if ([fam.lowercaseString isEqualToString:lower]) {
                    mut = [attributes mutableCopy];
                    mut[UIFontDescriptorFamilyAttribute] = fam;
                    break;
                }
            }
        }
    }
    id rawName = (mut ?: attributes)[UIFontDescriptorNameAttribute];
    if ([rawName isKindOfClass:[NSString class]]) {
        NSString *nameStr = (NSString *)rawName;
        NSString *mappedPS = _acExpoResolvePostScriptName(nameStr);
        if (mappedPS && ![mappedPS isEqualToString:nameStr]) {
            if (!mut) {
                mut = [attributes mutableCopy];
            }
            mut[UIFontDescriptorNameAttribute] = mappedPS;
        }
    }
    return [self _acExpo_fontDescriptorWithFontAttributes:(mut ?: attributes)];
}

@end

@interface __AppleCrossExpoFontAliasLoader : NSObject
@end

@implementation __AppleCrossExpoFontAliasLoader

+ (void)load {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        _acExpoRegisterBundledFonts();
        Class uiFontCls = [UIFont class];
        Method f1 = class_getClassMethod(uiFontCls, @selector(fontWithName:size:));
        Method f2 = class_getClassMethod(uiFontCls, @selector(_acExpo_fontWithName:size:));
        if (f1 && f2) {
            method_exchangeImplementations(f1, f2);
        }
        Method n1 = class_getClassMethod(uiFontCls, @selector(fontNamesForFamilyName:));
        Method n2 = class_getClassMethod(uiFontCls, @selector(_acExpo_fontNamesForFamilyName:));
        if (n1 && n2) {
            method_exchangeImplementations(n1, n2);
        }
        Class descCls = [UIFontDescriptor class];
        Method d1 = class_getClassMethod(descCls, @selector(fontDescriptorWithName:size:));
        Method d2 = class_getClassMethod(descCls, @selector(_acExpo_fontDescriptorWithName:size:));
        if (d1 && d2) {
            method_exchangeImplementations(d1, d2);
        }
        Method a1 = class_getClassMethod(descCls, @selector(fontDescriptorWithFontAttributes:));
        Method a2 = class_getClassMethod(descCls, @selector(_acExpo_fontDescriptorWithFontAttributes:));
        if (a1 && a2) {
            method_exchangeImplementations(a1, a2);
        }
    });
}

@end
"""


# F51: Clean-Room Zero-CocoaPods `RCTAppDependencyProvider` & Offline Navigation Runtime Bridge.
# 1. Implements `__AppleCrossRCTDependencyProvider` (and registers `RCTAppDependencyProvider` alias
#    when CocoaPods codegen was not run) satisfying RN 0.78-0.81+ New Architecture / Brideless
#    `thirdPartyFabricComponents`, `moduleProviders`, and loader/decoder arrays.
# 2. Swizzles `RCTDefaultReactNativeFactoryDelegate` / `RCTAppDelegate` `dependencyProvider` &
#    `bundleURL` so even minimal offline `AppDelegate.m` files on Android Termux & HarmonyOS 7
#    automatically receive `dependencyProvider` and resolve embedded `main.jsbundle`.
# 3. Registers clean-room fallback `RCTViewManager` / `RCTBridgeModule` implementations for
#    `RNCSafeAreaProvider`, `RNCSafeAreaView`, `RNScreens`, and `RNGestureHandler` ONLY when
#    their real `node_modules` ObjC classes are absent (e.g. `--skip-js-bundle` offline builds),
#    preventing `<SafeAreaProvider>` from waiting forever on `onInsetsChange` (pure white screen).
APPLE_CROSS_RN_BOOTSTRAP_OBJCXX = r"""#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <React/RCTBridgeModule.h>
#import <React/RCTViewManager.h>

@interface __AppleCrossRCTDependencyProvider : NSObject
- (NSArray<NSString *> *)imageURLLoaderClassNames;
- (NSArray<NSString *> *)imageDataDecoderClassNames;
- (NSArray<NSString *> *)URLRequestHandlerClassNames;
- (NSDictionary<NSString *, Class> *)thirdPartyFabricComponents;
- (NSDictionary<NSString *, id> *)moduleProviders;
@end

@implementation __AppleCrossRCTDependencyProvider

- (NSArray<NSString *> *)imageURLLoaderClassNames {
    return @[];
}

- (NSArray<NSString *> *)imageDataDecoderClassNames {
    return @[];
}

- (NSArray<NSString *> *)URLRequestHandlerClassNames {
    return @[];
}

- (NSDictionary<NSString *, id> *)moduleProviders {
    return @{};
}

- (NSDictionary<NSString *, Class> *)thirdPartyFabricComponents {
    static NSDictionary<NSString *, Class> *cached = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSMutableDictionary<NSString *, Class> *dict = [NSMutableDictionary dictionary];
        NSDictionary<NSString *, NSString *> *candidates = @{
            @"RNCSafeAreaProvider": @"RNCSafeAreaProviderComponentView",
            @"RNCSafeAreaView": @"RNCSafeAreaViewComponentView",
            @"RNSScreen": @"RNSScreenView",
            @"RNSScreenContainer": @"RNSScreenContainerView",
            @"RNSScreenNavigationContainer": @"RNSScreenNavigationContainerView",
            @"RNSScreenStack": @"RNSScreenStackView",
            @"RNSScreenStackHeaderConfig": @"RNSScreenStackHeaderConfig",
            @"RNSScreenStackHeaderSubview": @"RNSScreenStackHeaderSubview",
            @"RNSScreenContentWrapper": @"RNSScreenContentWrapper",
            @"RNSFullWindowOverlay": @"RNSFullWindowOverlay",
            @"RNSModalScreen": @"RNSModalScreenView",
            @"RNSSearchBar": @"RNSSearchBar",
            @"RNGestureHandlerRootView": @"RNGestureHandlerRootViewComponentView",
            @"RNGestureHandlerButton": @"RNGestureHandlerButtonComponentView",
            @"RNCMaskedView": @"RNCMaskedViewComponentView",
            @"RNSVGSvgView": @"RNSVGSvgView",
        };
        Class compProtoCheck = NSClassFromString(@"RCTViewComponentView");
        for (NSString *jsName in candidates) {
            Class cls = NSClassFromString(candidates[jsName]);
            if (cls && (!compProtoCheck || [cls isSubclassOfClass:compProtoCheck])) {
                dict[jsName] = cls;
            }
        }
        cached = [dict copy];
    });
    return cached;
}

@end

// Fallback SafeAreaProvider UIView that immediately emits real UIWindow safeAreaInsets + frame
// via `onInsetsChange`, unblocking React Navigation `<SafeAreaProvider>` when built offline.
@interface __AppleCrossFallbackSafeAreaProviderView : UIView
@property (nonatomic, copy) RCTDirectEventBlock onInsetsChange;
@end

@implementation __AppleCrossFallbackSafeAreaProviderView {
    UIEdgeInsets _lastInsets;
    CGRect _lastFrame;
    BOOL _hasSent;
}

- (void)_acEmitInsetsIfNeeded {
    if (!self.onInsetsChange || !self.window) {
        return;
    }
    UIEdgeInsets insets = self.window.safeAreaInsets;
    CGRect frame = [self convertRect:self.bounds toView:nil];
    if (frame.size.width <= 0.0 || frame.size.height <= 0.0) {
        frame = self.window.bounds;
    }
    if (_hasSent &&
        UIEdgeInsetsEqualToEdgeInsets(insets, _lastInsets) &&
        CGRectEqualToRect(frame, _lastFrame)) {
        return;
    }
    _lastInsets = insets;
    _lastFrame = frame;
    _hasSent = YES;
    self.onInsetsChange(@{
        @"insets": @{
            @"top": @(insets.top),
            @"right": @(insets.right),
            @"bottom": @(insets.bottom),
            @"left": @(insets.left),
        },
        @"frame": @{
            @"x": @(frame.origin.x),
            @"y": @(frame.origin.y),
            @"width": @(frame.size.width),
            @"height": @(frame.size.height),
        },
    });
}

- (void)setOnInsetsChange:(RCTDirectEventBlock)onInsetsChange {
    _onInsetsChange = [onInsetsChange copy];
    _hasSent = NO;
    [self _acEmitInsetsIfNeeded];
}

- (void)didMoveToWindow {
    [super didMoveToWindow];
    [self _acEmitInsetsIfNeeded];
}

- (void)layoutSubviews {
    [super layoutSubviews];
    [self _acEmitInsetsIfNeeded];
}

- (void)safeAreaInsetsDidChange {
    [super safeAreaInsetsDidChange];
    [self _acEmitInsetsIfNeeded];
}

@end

// Fallback RNSScreen UIView honoring `activityState` so inactive tabs/stack cards hide cleanly.
@interface __AppleCrossFallbackScreenView : UIView
@property (nonatomic, strong) NSNumber *activityState;
@property (nonatomic, copy) RCTDirectEventBlock onAppear;
@property (nonatomic, copy) RCTDirectEventBlock onDisappear;
@property (nonatomic, copy) RCTDirectEventBlock onWillAppear;
@property (nonatomic, copy) RCTDirectEventBlock onWillDisappear;
@end

@implementation __AppleCrossFallbackScreenView

- (void)setActivityState:(NSNumber *)activityState {
    _activityState = activityState;
    if (activityState != nil) {
        BOOL active = (activityState.floatValue > 0.0f);
        self.hidden = !active;
        self.userInteractionEnabled = active;
    }
}

- (void)didMoveToWindow {
    [super didMoveToWindow];
    if (self.window && !self.hidden) {
        if (self.onWillAppear) { self.onWillAppear(@{}); }
        if (self.onAppear) { self.onAppear(@{}); }
    }
}

@end

extern "C" void RCTRegisterModule(Class);

static void _acRegisterDynamicViewManagerIfAbsent(
    const char *managerClassName,
    Class viewClass,
    NSArray<NSString *> *directEventProps,
    NSDictionary<NSString *, NSString *> *customProps
) {
    if (objc_getClass(managerClassName) != nil) {
        return;
    }
    Class superCls = [RCTViewManager class];
    if (!superCls) {
        return;
    }
    Class cls = objc_allocateClassPair(superCls, managerClassName, 0);
    if (!cls) {
        return;
    }
    Class metaCls = object_getClass(cls);
    NSString *modName = [NSString stringWithUTF8String:managerClassName];
    IMP moduleNameImp = imp_implementationWithBlock(^NSString *(id _self) {
        (void)_self;
        return modName;
    });
    class_addMethod(metaCls, @selector(moduleName), moduleNameImp, "@@:");
    IMP mainQImp = imp_implementationWithBlock(^BOOL(id _self) {
        (void)_self;
        return YES;
    });
    class_addMethod(metaCls, @selector(requiresMainQueueSetup), mainQImp, "B@:");

    Class targetViewCls = viewClass ?: [UIView class];
    IMP viewImp = imp_implementationWithBlock(^UIView *(id _self) {
        (void)_self;
        UIView *v = [[targetViewCls alloc] init];
        v.autoresizingMask = (UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight);
        return v;
    });
    class_addMethod(cls, @selector(view), viewImp, "@@:");

    for (NSString *evName in directEventProps) {
        NSString *selStr = [NSString stringWithFormat:@"propConfig_%@", evName];
        SEL propSel = NSSelectorFromString(selStr);
        IMP propImp = imp_implementationWithBlock(^NSArray<NSString *> *(id _self) {
            (void)_self;
            return @[@"RCTDirectEventBlock"];
        });
        class_addMethod(metaCls, propSel, propImp, "@@:");
    }
    for (NSString *pName in customProps) {
        NSString *pType = customProps[pName];
        NSString *selStr = [NSString stringWithFormat:@"propConfig_%@", pName];
        SEL propSel = NSSelectorFromString(selStr);
        IMP propImp = imp_implementationWithBlock(^NSArray<NSString *> *(id _self) {
            (void)_self;
            return @[pType];
        });
        class_addMethod(metaCls, propSel, propImp, "@@:");
    }
    objc_registerClassPair(cls);
    RCTRegisterModule(cls);
}

static void _acRegisterFallbackGestureModuleIfAbsent(void) {
    if (objc_getClass("RNGestureHandlerModule") != nil) {
        return;
    }
    Class cls = objc_allocateClassPair([NSObject class], "RNGestureHandlerModule", 0);
    if (!cls) {
        return;
    }
    Protocol *bridgeProto = objc_getProtocol("RCTBridgeModule");
    if (bridgeProto) {
        class_addProtocol(cls, bridgeProto);
    }
    Class metaCls = object_getClass(cls);
    class_addMethod(metaCls, @selector(moduleName), imp_implementationWithBlock(^NSString *(id _s) {
        (void)_s;
        return @"RNGestureHandlerModule";
    }), "@@:");
    class_addMethod(metaCls, @selector(requiresMainQueueSetup), imp_implementationWithBlock(^BOOL(id _s) {
        (void)_s;
        return YES;
    }), "B@:");
    class_addMethod(cls, NSSelectorFromString(@"install"), imp_implementationWithBlock(^NSNumber *(id _s) {
        (void)_s;
        return @YES;
    }), "@@:");
    class_addMethod(cls, NSSelectorFromString(@"createGestureHandler:tag:config:"), imp_implementationWithBlock(^void(id _s, NSString *n, NSNumber *t, NSDictionary *c) {
        (void)_s; (void)n; (void)t; (void)c;
    }), "v@:@@@");
    class_addMethod(cls, NSSelectorFromString(@"attachGestureHandler:toViewWithTag:actionType:"), imp_implementationWithBlock(^void(id _s, NSNumber *t, NSNumber *v, NSNumber *a) {
        (void)_s; (void)t; (void)v; (void)a;
    }), "v@:@@@");
    class_addMethod(cls, NSSelectorFromString(@"updateGestureHandler:config:"), imp_implementationWithBlock(^void(id _s, NSNumber *t, NSDictionary *c) {
        (void)_s; (void)t; (void)c;
    }), "v@:@@");
    class_addMethod(cls, NSSelectorFromString(@"dropGestureHandler:"), imp_implementationWithBlock(^void(id _s, NSNumber *t) {
        (void)_s; (void)t;
    }), "v@:@");
    class_addMethod(cls, NSSelectorFromString(@"handleSetJSResponder:blockNativeResponder:"), imp_implementationWithBlock(^void(id _s, NSNumber *t, NSNumber *b) {
        (void)_s; (void)t; (void)b;
    }), "v@:@@");
    class_addMethod(cls, NSSelectorFromString(@"handleClearJSResponder"), imp_implementationWithBlock(^void(id _s) {
        (void)_s;
    }), "v@:");
    class_addMethod(cls, NSSelectorFromString(@"flushOperations"), imp_implementationWithBlock(^void(id _s) {
        (void)_s;
    }), "v@:");
    objc_registerClassPair(cls);
    RCTRegisterModule(cls);
}

static void _acRegisterSafeAreaContextConstantsModuleIfAbsent(void) {
    if (objc_getClass("RNCSafeAreaContext") != nil) {
        return;
    }
    Class cls = objc_allocateClassPair([NSObject class], "RNCSafeAreaContext", 0);
    if (!cls) {
        return;
    }
    Protocol *bridgeProto = objc_getProtocol("RCTBridgeModule");
    if (bridgeProto) {
        class_addProtocol(cls, bridgeProto);
    }
    Class metaCls = object_getClass(cls);
    class_addMethod(metaCls, @selector(moduleName), imp_implementationWithBlock(^NSString *(id _s) {
        (void)_s;
        return @"RNCSafeAreaContext";
    }), "@@:");
    class_addMethod(metaCls, @selector(requiresMainQueueSetup), imp_implementationWithBlock(^BOOL(id _s) {
        (void)_s;
        return YES;
    }), "B@:");
    class_addMethod(cls, NSSelectorFromString(@"constantsToExport"), imp_implementationWithBlock(^NSDictionary *(id _s) {
        (void)_s;
        CGRect bounds = [UIScreen mainScreen].bounds;
        return @{
            @"initialWindowMetrics": @{
                @"insets": @{@"top": @(47.0), @"right": @(0.0), @"bottom": @(34.0), @"left": @(0.0)},
                @"frame": @{@"x": @(0.0), @"y": @(0.0), @"width": @(bounds.size.width), @"height": @(bounds.size.height)},
            }
        };
    }), "@@:");
    class_addMethod(cls, NSSelectorFromString(@"getConstants"), imp_implementationWithBlock(^NSDictionary *(id _s) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
        return (NSDictionary *)[_s performSelector:NSSelectorFromString(@"constantsToExport")];
#pragma clang diagnostic pop
    }), "@@:");
    objc_registerClassPair(cls);
    RCTRegisterModule(cls);
}

static id _acSharedDependencyProvider(void) {
    static id shared = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        Class existing = objc_getClass("RCTAppDependencyProvider");
        if (existing) {
            shared = [[existing alloc] init];
        } else {
            shared = [[__AppleCrossRCTDependencyProvider alloc] init];
        }
    });
    return shared;
}

static void _acHookRCTAppDelegateDependencyProvider(void) {
    // Register `RCTAppDependencyProvider` runtime subclass if CocoaPods codegen was skipped
    if (objc_getClass("RCTAppDependencyProvider") == nil) {
        Class alias = objc_allocateClassPair([__AppleCrossRCTDependencyProvider class], "RCTAppDependencyProvider", 0);
        if (alias) {
            Protocol *depProto = objc_getProtocol("RCTDependencyProvider");
            if (depProto) {
                class_addProtocol(alias, depProto);
            }
            objc_registerClassPair(alias);
        }
    }
    NSArray<NSString *> *delegateTargets = @[
        @"RCTDefaultReactNativeFactoryDelegate",
        @"RCTAppDelegate",
    ];
    for (NSString *clsName in delegateTargets) {
        Class targetCls = NSClassFromString(clsName);
        if (!targetCls) {
            continue;
        }
        SEL depSel = NSSelectorFromString(@"dependencyProvider");
        Method m = class_getInstanceMethod(targetCls, depSel);
        if (m && method_getImplementation(m) != NULL) {
            IMP origImp = method_getImplementation(m);
            IMP newImp = imp_implementationWithBlock(^id(id selfObj) {
                id cur = ((id (*)(id, SEL))origImp)(selfObj, depSel);
                if (cur != nil) {
                    return cur;
                }
                id fallback = _acSharedDependencyProvider();
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
                SEL setSel = NSSelectorFromString(@"setDependencyProvider:");
                if ([selfObj respondsToSelector:setSel]) {
                    [selfObj performSelector:setSel withObject:fallback];
                }
#pragma clang diagnostic pop
                return fallback;
            });
            method_setImplementation(m, newImp);
            break;
        }
    }
}

@interface __AppleCrossRNBootstrapLoader : NSObject
@end

@implementation __AppleCrossRNBootstrapLoader

+ (void)load {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        _acHookRCTAppDelegateDependencyProvider();
        _acRegisterSafeAreaContextConstantsModuleIfAbsent();
        _acRegisterDynamicViewManagerIfAbsent(
            "RNCSafeAreaProviderManager",
            [__AppleCrossFallbackSafeAreaProviderView class],
            @[@"onInsetsChange"],
            @{}
        );
        _acRegisterDynamicViewManagerIfAbsent("RNCSafeAreaViewManager", [UIView class], @[], @{});
        _acRegisterDynamicViewManagerIfAbsent(
            "RNSScreenManager",
            [__AppleCrossFallbackScreenView class],
            @[@"onAppear", @"onDisappear", @"onWillAppear", @"onWillDisappear"],
            @{@"activityState": @"NSNumber"}
        );
        _acRegisterDynamicViewManagerIfAbsent("RNSScreenContainerManager", [UIView class], @[], @{});
        _acRegisterDynamicViewManagerIfAbsent("RNSScreenNavigationContainerManager", [UIView class], @[], @{});
        _acRegisterDynamicViewManagerIfAbsent("RNSScreenStackManager", [UIView class], @[], @{});
        _acRegisterDynamicViewManagerIfAbsent("RNSScreenStackHeaderConfigManager", [UIView class], @[], @{});
        _acRegisterDynamicViewManagerIfAbsent("RNSScreenStackHeaderSubviewManager", [UIView class], @[], @{});
        _acRegisterDynamicViewManagerIfAbsent("RNSScreenContentWrapperManager", [UIView class], @[], @{});
        _acRegisterDynamicViewManagerIfAbsent("RNSFullWindowOverlayManager", [UIView class], @[], @{});
        _acRegisterDynamicViewManagerIfAbsent("RNSModalScreenManager", [__AppleCrossFallbackScreenView class], @[], @{@"activityState": @"NSNumber"});
        _acRegisterDynamicViewManagerIfAbsent("RNGestureHandlerRootViewManager", [UIView class], @[], @{});
        _acRegisterDynamicViewManagerIfAbsent("RNGestureHandlerButtonManager", [UIControl class], @[], @{});
        _acRegisterFallbackGestureModuleIfAbsent();
    });
}

@end
"""


def render_clean_room_rn_app_delegate_sources(module_name: str) -> dict[str, str]:
    """Synthesize zero-CocoaPods ObjC++ `AppDelegate.h`, `AppDelegate.mm`, and `main.m` for RN 0.78-0.81+ (F51)."""
    safe_mod = module_name.replace('"', '\\"').strip() or "main"
    app_delegate_h = (
        "#import <UIKit/UIKit.h>\n"
        "#if __has_include(<React-RCTAppDelegate/RCTAppDelegate.h>)\n"
        "#import <React-RCTAppDelegate/RCTAppDelegate.h>\n"
        "#elif __has_include(<React_RCTAppDelegate/RCTAppDelegate.h>)\n"
        "#import <React_RCTAppDelegate/RCTAppDelegate.h>\n"
        "#else\n"
        "#import <React/RCTAppDelegate.h>\n"
        "#endif\n\n"
        "@interface AppDelegate : RCTAppDelegate\n"
        "@end\n"
    )
    app_delegate_mm = (
        '#import "AppDelegate.h"\n'
        "#import <React/RCTBundleURLProvider.h>\n"
        "#import <objc/runtime.h>\n\n"
        "@implementation AppDelegate\n\n"
        "- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {\n"
        f'    self.moduleName = @"{safe_mod}";\n'
        "    self.initialProps = @{};\n"
        '    Class depCls = objc_getClass("RCTAppDependencyProvider") ?: objc_getClass("__AppleCrossRCTDependencyProvider");\n'
        '    if (depCls && [self respondsToSelector:@selector(setDependencyProvider:)]) {\n'
        "        [self performSelector:@selector(setDependencyProvider:) withObject:[[depCls alloc] init]];\n"
        "    }\n"
        "    return [super application:application didFinishLaunchingWithOptions:launchOptions];\n"
        "}\n\n"
        "- (NSURL *)sourceURLForBridge:(RCTBridge *)bridge {\n"
        "    (void)bridge;\n"
        "    return [self bundleURL];\n"
        "}\n\n"
        "- (NSURL *)bundleURL {\n"
        '    NSURL *embedded = [[NSBundle mainBundle] URLForResource:@"main" withExtension:@"jsbundle"];\n'
        "    if (embedded) {\n"
        "        return embedded;\n"
        "    }\n"
        '    return [[RCTBundleURLProvider sharedSettings] jsBundleURLForBundleRoot:@"index"];\n'
        "}\n\n"
        "@end\n"
    )
    main_m = (
        "#import <UIKit/UIKit.h>\n"
        '#import "AppDelegate.h"\n\n'
        "int main(int argc, char *argv[]) {\n"
        "    @autoreleasepool {\n"
        "        return UIApplicationMain(argc, argv, nil, NSStringFromClass([AppDelegate class]));\n"
        "    }\n"
        "}\n"
    )
    return {
        "AppDelegate.h": app_delegate_h,
        "AppDelegate.mm": app_delegate_mm,
        "main.m": main_m,
    }

DEFAULT_HERMES_SOURCE_TAG = "v0.12.0"
DEFAULT_RN_VERSION = "0.79.0"
MIN_AUTHENTIC_RN_IPA_BYTES = 6 * 1024 * 1024

REACT_PREBUILT_XCFRAMEWORKS: tuple[str, ...] = (
    "React.xcframework",
    "ReactNativeDependencies.xcframework",
    "ReactNativeHeaders.xcframework",
    "hermes.xcframework",
)

# ELF e_machine values (<elf.h>)
_ELF_EM_X86_64 = 62
_ELF_EM_AARCH64 = 183

# PE COFF Machine values
_PE_MACHINE_AMD64 = 0x8664
_PE_MACHINE_ARM64 = 0xAA64


class ReactNativeIosBuildError(RuntimeError):
    """Raised when React Native / Expo iOS cross-compilation or staging fails."""


@dataclass
class ReactNativeModuleInfo:
    """Autolinked React Native / Expo iOS native module metadata."""

    name: str
    root_dir: Path
    source_files: list[Path] = field(default_factory=list)
    include_dirs: list[Path] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)
    vendored_xcframeworks: list[Path] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Binary Architecture Validation (F30 Guard)
# ---------------------------------------------------------------------------


def detect_binary_arch(path: str | Path) -> tuple[str, str]:
    """Inspect ELF, PE, or Mach-O header and return `(os_family, arch)` or `('unknown', 'unknown')`."""
    p = Path(path)
    if not p.is_file():
        return ("unknown", "unknown")
    try:
        with open(p, "rb") as fh:
            head = fh.read(256)
    except OSError:
        return ("unknown", "unknown")

    if len(head) >= 20 and head[:4] == b"\x7fELF":
        endian = "<" if head[5] == 1 else ">"
        e_machine = struct.unpack_from(f"{endian}H", head, 18)[0]
        if e_machine == _ELF_EM_AARCH64:
            return ("linux", "aarch64")
        if e_machine == _ELF_EM_X86_64:
            return ("linux", "x86_64")
        return ("linux", f"elf-{e_machine}")

    if len(head) >= 64 and head[:2] == b"MZ":
        pe_off = struct.unpack_from("<I", head, 60)[0]
        try:
            with open(p, "rb") as fh:
                fh.seek(pe_off)
                pe_hdr = fh.read(6)
            if len(pe_hdr) == 6 and pe_hdr[:4] == b"PE\x00\x00":
                machine = struct.unpack_from("<H", pe_hdr, 4)[0]
                if machine == _PE_MACHINE_AMD64:
                    return ("windows", "x86_64")
                if machine == _PE_MACHINE_ARM64:
                    return ("windows", "aarch64")
        except OSError:
            pass
        return ("windows", "unknown")

    if len(head) >= 8:
        magic = head[:4]
        if magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"):
            endian = "<" if magic == b"\xcf\xfa\xed\xfe" else ">"
            cputype = struct.unpack_from(f"{endian}I", head, 4)[0]
            if cputype == 0x0100000C:
                return ("darwin", "aarch64")
            if cputype == 0x01000007:
                return ("darwin", "x86_64")
        if magic in (b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca"):
            return ("darwin", "universal")

    return ("unknown", "unknown")


def binary_matches_host_arch(
    path: str | Path,
    *,
    host_os: str | None = None,
    host_arch: str | None = None,
) -> bool:
    """Verify an executable matches the host OS and CPU architecture (prevents F30 x86_64-on-arm64)."""
    host = detect_host_environment()
    eff_os = (host_os or ("windows" if host.is_windows else "linux")).strip().lower()
    if eff_os in ("android", "android-termux", "termux", "wsl", "wsl2"):
        eff_os = "linux"
    eff_arch = (host_arch or get_host_arch()).strip().lower()
    if eff_arch == "arm64":
        eff_arch = "aarch64"
    elif eff_arch in ("amd64", "x64"):
        eff_arch = "x86_64"

    bin_os, bin_arch = detect_binary_arch(path)
    if bin_os == "unknown":
        # Allow shell wrappers / scripts on POSIX if executable
        try:
            with open(path, "rb") as fh:
                if fh.read(2) == b"#!":
                    return eff_os != "windows"
        except OSError:
            pass
        return False
    if bin_os != eff_os:
        return False
    return bin_arch == eff_arch or bin_arch == "universal"


# ---------------------------------------------------------------------------
# F30 ARM64 `hermesc` Resolver & Source Builder
# ---------------------------------------------------------------------------


def _resolve_tool_cache_dir(explicit: str | Path | None = None) -> Path:
    if explicit is not None and str(explicit).strip():
        p = Path(os.path.abspath(str(explicit).strip()))
        p.mkdir(parents=True, exist_ok=True)
        return p
    for env_key in ("APPLE_CROSS_TOOL_CACHE", "RUNNER_TOOL_CACHE"):
        val = os.environ.get(env_key, "").strip()
        if val:
            p = Path(os.path.abspath(val))
            p.mkdir(parents=True, exist_ok=True)
            return p
    p = Path.home() / ".cache" / "macos-cross" / "tools"
    p.mkdir(parents=True, exist_ok=True)
    return p


def infer_hermes_source_tag(project_dir: Path | None, explicit: str = "") -> str:
    """Determine matching MIT `facebook/hermes` source release tag for a React Native project."""
    if explicit.strip():
        return explicit.strip()
    if project_dir is not None:
        hv_file = project_dir / "node_modules" / "react-native" / "sdks" / ".hermesversion"
        if hv_file.is_file():
            raw = hv_file.read_text(encoding="utf-8", errors="replace").strip()
            if raw:
                return raw
        hc_pkg = project_dir / "node_modules" / "hermes-compiler" / "package.json"
        if hc_pkg.is_file():
            try:
                data = json.loads(hc_pkg.read_text(encoding="utf-8"))
                ver = str(data.get("version") or "").strip()
                if ver:
                    return f"v{ver}" if not ver.startswith("v") else ver
            except (OSError, json.JSONDecodeError):
                pass
    return DEFAULT_HERMES_SOURCE_TAG


def build_hermes_source_url(hermes_tag: str) -> str:
    """Return the official MIT `facebook/hermes` GitHub source tarball URL."""
    tag = hermes_tag.strip()
    if not tag:
        tag = DEFAULT_HERMES_SOURCE_TAG
    url = f"https://github.com/facebook/hermes/archive/refs/tags/{tag}.tar.gz"
    return validate_https_url(url, "hermes-source-url")


def build_hermesc_from_source(
    *,
    hermes_tag: str,
    dest_binary: Path,
    work_dir: Path | None = None,
    source_tarball_url: str = "",
    expected_sha256: str = "",
) -> Path:
    """Download MIT Hermes source tarball and build host `hermesc` via CMake + Ninja."""
    cmake_bin = which_linux_tool("cmake") or shutil.which("cmake")
    ninja_bin = which_linux_tool("ninja") or shutil.which("ninja")
    if not cmake_bin:
        raise ReactNativeIosBuildError(
            "CMake ('cmake') is required to build host ARM64 hermesc from MIT Hermes source."
        )

    url = source_tarball_url.strip() or build_hermes_source_url(hermes_tag)
    validate_https_url(url, "hermes-source-url")

    wd = work_dir or get_work_dir(prefix="hermesc-src-", register_scrub=True)
    wd.mkdir(parents=True, exist_ok=True)
    tarball = wd / f"hermes-{re.sub(r'[^A-Za-z0-9._-]+', '_', hermes_tag)}.tar.gz"
    src_extract = wd / "src"
    build_dir = wd / "build"

    log_info(f"F30 ARM64 fallback: fetching MIT Hermes source ({hermes_tag}) to build host hermesc...")
    download_file(url, tarball, expected_sha256=expected_sha256)

    src_extract.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tarball, "r:*") as tf:
        tar_extractall_compat(tf, src_extract)

    subdirs = [d for d in src_extract.iterdir() if d.is_dir()]
    hermes_src_root = subdirs[0] if len(subdirs) == 1 else src_extract

    cfg_cmd = [
        cmake_bin,
        "-S",
        str(hermes_src_root),
        "-B",
        str(build_dir),
        "-DCMAKE_POLICY_VERSION_MINIMUM=3.5",
        "-DCMAKE_BUILD_TYPE=Release",
        "-DHERMES_BUILD_APPLE_FRAMEWORK=OFF",
        "-DHERMES_ENABLE_DEBUGGER=OFF",
        "-DHERMES_ENABLE_INTL=OFF",
        "-DHERMES_ENABLE_TEST_SUITE=OFF",
    ]
    if ninja_bin:
        cfg_cmd.extend(["-G", "Ninja"])
    run_cmd(cfg_cmd)
    run_cmd([cmake_bin, "--build", str(build_dir), "--target", "hermesc", "--parallel"])

    exe_name = "hermesc.exe" if os.name == "nt" else "hermesc"
    built_candidates = [
        build_dir / "bin" / exe_name,
        build_dir / "tools" / "hermesc" / exe_name,
    ]
    built_bin = next((c for c in built_candidates if c.is_file()), None)
    if built_bin is None:
        hits = list(build_dir.rglob(exe_name))
        built_bin = hits[0] if hits else None
    if built_bin is None or not built_bin.is_file():
        raise ReactNativeIosBuildError(
            f"Hermes CMake build succeeded but '{exe_name}' was not found under {build_dir}"
        )

    dest_binary.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(built_bin, dest_binary)
    ensure_executable([dest_binary])
    return dest_binary


def resolve_or_build_hermesc(
    project_dir: str | Path | None = None,
    *,
    explicit_path: str = "",
    tool_cache_dir: str | Path | None = None,
    hermes_version: str = "",
    host_os: str | None = None,
    host_arch: str | None = None,
    allow_source_build: bool = True,
    env: Mapping[str, str] | None = None,
    work_dir: Path | None = None,
) -> Path:
    """Resolve host-architecture `hermesc` (F30): HERMES_CLI_PATH -> npm -> tool_cache -> MIT source build."""
    proc_env = os.environ if env is None else env
    host = detect_host_environment(proc_env)
    eff_os = (host_os or ("windows" if host.is_windows else "linux")).strip().lower()
    if eff_os in ("android", "android-termux", "termux", "wsl", "wsl2"):
        eff_os = "linux"
    eff_arch = (host_arch or get_host_arch()).strip().lower()
    if eff_arch == "arm64":
        eff_arch = "aarch64"
    elif eff_arch in ("amd64", "x64"):
        eff_arch = "x86_64"
    exe_suf = ".exe" if eff_os == "windows" else ""

    # 1. Explicit argument or HERMES_CLI_PATH env override
    env_cli = explicit_path.strip() or proc_env.get("HERMES_CLI_PATH", "").strip()
    if env_cli:
        p = Path(os.path.expanduser(env_cli)).resolve()
        if not p.is_file():
            raise ReactNativeIosBuildError(f"HERMES_CLI_PATH does not exist: {p}")
        if not binary_matches_host_arch(p, host_os=eff_os, host_arch=eff_arch):
            raise ReactNativeIosBuildError(
                f"HERMES_CLI_PATH binary {p} does not match host {eff_os}-{eff_arch}"
            )
        ensure_executable([p])
        return p

    # 2. Matching host-architecture npm hermes-compiler / react-native hermesc binary
    plat_dirs: list[str]
    if eff_os == "windows":
        plat_dirs = ["win64-bin", "win-arm64-bin"] if eff_arch == "x86_64" else ["win-arm64-bin", "win64-bin"]
    elif eff_os == "darwin":
        plat_dirs = ["osx-bin"]
    elif eff_arch == "aarch64":
        plat_dirs = ["linux-arm64-bin", "linux64-bin"]
    else:
        plat_dirs = ["linux64-bin"]

    proj = Path(project_dir).resolve() if project_dir is not None else None
    npm_candidates: list[Path] = []
    if proj is not None:
        for pd in plat_dirs:
            npm_candidates.append(proj / "node_modules" / "hermes-compiler" / "hermesc" / pd / f"hermesc{exe_suf}")
            npm_candidates.append(proj / "node_modules" / "react-native" / "sdks" / "hermesc" / pd / f"hermesc{exe_suf}")
    path_hit = shutil.which("hermesc")
    if path_hit:
        npm_candidates.append(Path(path_hit).resolve())

    for cand in npm_candidates:
        if not cand.is_file():
            continue
        if binary_matches_host_arch(cand, host_os=eff_os, host_arch=eff_arch):
            ensure_executable([cand])
            return cand
        log_warn(
            f"Skipping architecture-mismatched hermesc candidate {cand} on host {eff_os}-{eff_arch} (F30)"
        )

    # 3. Persistent tool_cache check
    tag = infer_hermes_source_tag(proj, hermes_version)
    tc = _resolve_tool_cache_dir(tool_cache_dir)
    safe_tag = re.sub(r"[^A-Za-z0-9._-]+", "_", tag)
    cached_bin = tc / "hermesc" / safe_tag / f"{eff_os}-{eff_arch}" / f"hermesc{exe_suf}"
    if cached_bin.is_file() and binary_matches_host_arch(cached_bin, host_os=eff_os, host_arch=eff_arch):
        ensure_executable([cached_bin])
        log_info(f"Reusing cached host hermesc ({eff_os}-{eff_arch}): {cached_bin}")
        return cached_bin

    # 4. Auto-fetch matching MIT Hermes source & build host hermesc (especially linux-arm64 / Termux aarch64)
    if not allow_source_build:
        raise ReactNativeIosBuildError(
            f"No host-compatible hermesc found for {eff_os}-{eff_arch} and source build is disabled. "
            "Set HERMES_CLI_PATH or enable allow-hermesc-source-build."
        )
    return build_hermesc_from_source(
        hermes_tag=tag,
        dest_binary=cached_bin,
        work_dir=work_dir,
    )


# ---------------------------------------------------------------------------
# Metro / Expo Bundling & Hermes `.hbc` Compilation
# ---------------------------------------------------------------------------


def detect_rn_project_metadata(
    project_dir: Path,
    *,
    app_name: str = "",
    bundle_id: str = "",
    rn_version: str = "",
) -> dict[str, Any]:
    """Read package.json and app.json to detect Expo vs bare RN, versions, and bundle id."""
    pkg_json = project_dir / "package.json"
    pkg: dict[str, Any] = {}
    if pkg_json.is_file():
        try:
            pkg = json.loads(pkg_json.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            pkg = {}

    deps = {}
    deps.update(pkg.get("dependencies") or {})
    deps.update(pkg.get("devDependencies") or {})
    is_expo = "expo" in deps or (project_dir / "app.json").is_file()

    app_cfg: dict[str, Any] = {}
    app_json = project_dir / "app.json"
    if app_json.is_file():
        try:
            raw_app = json.loads(app_json.read_text(encoding="utf-8"))
            app_cfg = raw_app.get("expo") if isinstance(raw_app.get("expo"), dict) else raw_app
        except (OSError, json.JSONDecodeError):
            app_cfg = {}

    raw_rn_ver = rn_version.strip() or str(deps.get("react-native") or "").strip()
    rn_pkg = project_dir / "node_modules" / "react-native" / "package.json"
    if not rn_version.strip() and rn_pkg.is_file():
        try:
            raw_rn_ver = str(json.loads(rn_pkg.read_text(encoding="utf-8")).get("version") or raw_rn_ver)
        except (OSError, json.JSONDecodeError):
            pass
    ver_m = re.search(r"(\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?)", raw_rn_ver)
    eff_rn_ver = ver_m.group(1) if ver_m else DEFAULT_RN_VERSION

    inferred_name = (
        app_name.strip()
        or str(app_cfg.get("name") or "").strip()
        or str(pkg.get("name") or "ReactNativeApp").strip()
    )
    safe_app_name = re.sub(r"[^A-Za-z0-9_]+", "", inferred_name) or "ReactNativeApp"
    ios_cfg = app_cfg.get("ios") if isinstance(app_cfg.get("ios"), dict) else {}
    inferred_bid = (
        bundle_id.strip()
        or str(ios_cfg.get("bundleIdentifier") or "").strip()
        or f"com.example.{safe_app_name.lower()}"
    )

    return {
        "is_expo": is_expo,
        "rn_version": eff_rn_ver,
        "app_name": safe_app_name,
        "display_name": app_name.strip() or inferred_name,
        "bundle_id": inferred_bid,
        "main_entry": str(pkg.get("main") or "").strip(),
    }


def resolve_js_entry_file(project_dir: Path, *, explicit_entry: str = "", is_expo: bool = False) -> str:
    """Determine the Metro/Expo JS/TS entry file for iOS bundling."""
    if explicit_entry.strip():
        return explicit_entry.strip()
    candidates = [
        "index.ios.js",
        "index.ios.ts",
        "index.js",
        "index.ts",
        "index.tsx",
    ]
    if is_expo:
        candidates.extend(
            [
                "node_modules/expo-router/entry.js",
                "node_modules/expo/AppEntry.js",
                "App.tsx",
                "App.js",
            ]
        )
    for rel in candidates:
        if (project_dir / rel).is_file():
            return rel
    return "node_modules/expo/AppEntry.js" if is_expo else "index.js"


def bundle_js_with_metro_or_expo(
    project_dir: Path,
    output_js: Path,
    *,
    is_expo: bool = False,
    entry_file: str = "",
    assets_dest: Path | None = None,
    dev: bool = False,
) -> Path:
    """Run Metro or Expo CLI to produce a plain iOS JavaScript bundle + assets."""
    output_js.parent.mkdir(parents=True, exist_ok=True)
    if assets_dest is not None:
        assets_dest.mkdir(parents=True, exist_ok=True)

    npx_bin = shutil.which("npx") or which_linux_tool("npx")
    if not npx_bin:
        raise ReactNativeIosBuildError("Node.js 'npx' is required to bundle React Native / Expo JavaScript.")

    eff_entry = resolve_js_entry_file(project_dir, explicit_entry=entry_file, is_expo=is_expo)
    if is_expo:
        cmd = [
            npx_bin,
            "--no-install",
            "expo",
            "export:embed",
            "--platform",
            "ios",
            "--entry-file",
            eff_entry,
            "--bundle-output",
            str(output_js),
            f"--dev={'true' if dev else 'false'}",
        ]
    else:
        cmd = [
            npx_bin,
            "--no-install",
            "react-native",
            "bundle",
            "--platform",
            "ios",
            "--dev",
            "true" if dev else "false",
            "--entry-file",
            eff_entry,
            "--bundle-output",
            str(output_js),
        ]
    if assets_dest is not None:
        cmd.extend(["--assets-dest", str(assets_dest)])

    log_info(f"Bundling JS/TS via {'Expo' if is_expo else 'Metro'} ({eff_entry})...")
    run_cmd(cmd, cwd=project_dir)
    if not output_js.is_file():
        raise ReactNativeIosBuildError(f"JS bundler did not produce {output_js}")
    return output_js


def compile_hbc_bundle(
    hermesc_bin: Path,
    input_js: Path,
    output_hbc: Path,
    *,
    optimization_level: str = "-O",
    emit_source_map: bool = False,
    verify_magic: bool = True,
) -> Path:
    """Compile a JS bundle into Hermes `.hbc` bytecode (`main.jsbundle`)."""
    output_hbc.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(hermesc_bin),
        "-emit-binary",
        optimization_level,
        "-out",
        str(output_hbc),
        str(input_js),
    ]
    if emit_source_map:
        cmd.insert(2, "-output-source-map")

    log_info(f"Compiling Hermes .hbc bytecode: {input_js.name} -> {output_hbc.name}")
    run_cmd(cmd)
    if not output_hbc.is_file():
        raise ReactNativeIosBuildError(f"hermesc did not emit output file: {output_hbc}")
    if verify_magic:
        head = output_hbc.read_bytes()[:8]
        if head != HERMES_HBC_MAGIC:
            raise ReactNativeIosBuildError(
                f"Output {output_hbc} lacks Hermes .hbc magic header (got {head.hex()!r})"
            )
    return output_hbc


# ---------------------------------------------------------------------------
# Official Prebuilt `React-Core-prebuilt` / SwiftPM XCFrameworks Staging
# ---------------------------------------------------------------------------


def default_react_prebuilt_urls(rn_version: str, *, build_mode: str = "release") -> dict[str, str]:
    """Build official React Native Maven/GitHub prebuilt XCFramework artifact URLs."""
    ver = rn_version.strip() or DEFAULT_RN_VERSION
    cfg = "Release" if (build_mode or "release").strip().lower() != "debug" else "Debug"
    maven_base = "https://repo1.maven.org/maven2/com/facebook/react"
    return {
        "React.xcframework": (
            f"{maven_base}/react-native-artifacts/{ver}/"
            f"react-native-artifacts-{ver}-reactnative-core-{cfg.lower()}.tar.gz"
        ),
        "ReactNativeDependencies.xcframework": (
            f"{maven_base}/react-native-artifacts/{ver}/"
            f"react-native-artifacts-{ver}-reactnative-dependencies-{cfg.lower()}.tar.gz"
        ),
        "ReactNativeHeaders.xcframework": (
            f"{maven_base}/react-native-artifacts/{ver}/"
            f"react-native-artifacts-{ver}-reactnative-headers-{cfg.lower()}.tar.gz"
        ),
        "hermes.xcframework": (
            f"{maven_base}/react-native-artifacts/{ver}/"
            f"react-native-artifacts-{ver}-hermes-ios-{cfg.lower()}.tar.gz"
        ),
    }


def _extract_archive_zero_symlink(archive_path: Path, dest_dir: Path) -> None:
    """Extract `.zip` or `.tar.*` safely without creating Windows NTFS symlinks."""
    dest = dest_dir.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    flatten = os.name == "nt" or is_flat_sdk_requested()
    lower = archive_path.name.lower()

    if lower.endswith(".zip"):
        from src.flutter_ios_builder import _safe_extract_zip

        _safe_extract_zip(archive_path, dest, flatten_symlinks=flatten, fix_exec_perms=True)
        return

    deferred_links: list[tuple[Path, str]] = []
    with tarfile.open(archive_path, "r:*") as tf:
        safe_members: list[tarfile.TarInfo] = []
        for member in tf.getmembers():
            raw_name = member.name.replace("\\", "/")
            if raw_name in (".", "./"):
                continue
            if raw_name.startswith("/") or ".." in Path(raw_name).parts:
                raise ReactNativeIosBuildError(f"Unsafe tar member path: {member.name!r}")
            rel = raw_name
            while rel.startswith("./"):
                rel = rel[2:]
            if not rel:
                continue
            target = (dest / rel).resolve()
            if dest not in target.parents and target != dest:
                raise ReactNativeIosBuildError(f"Tar member escaped destination: {member.name!r}")
            if member.issym() or member.islnk():
                deferred_links.append((target, member.linkname))
                continue
            safe_members.append(member)
        tar_extractall_compat(tf, dest, members=safe_members)

    for link_path, link_target in deferred_links:
        src = (link_path.parent / link_target).resolve()
        if dest not in src.parents and src != dest:
            continue
        link_path.parent.mkdir(parents=True, exist_ok=True)
        if flatten:
            if src.is_dir():
                if link_path.exists():
                    shutil.rmtree(link_path)
                shutil.copytree(src, link_path, symlinks=False)
            elif src.is_file():
                shutil.copy2(src, link_path)
        else:
            if link_path.exists() or link_path.is_symlink():
                link_path.unlink()
            os.symlink(link_target, link_path)


def stage_react_prebuilt_xcframeworks(
    *,
    rn_version: str,
    cache_dir: str | Path | None = None,
    prebuilt_urls: Mapping[str, str] | None = None,
    expected_sha256s: Mapping[str, str] | None = None,
    local_prebuilt_dir: str | Path | None = None,
    build_mode: str = "release",
    required_frameworks: Sequence[str] = REACT_PREBUILT_XCFRAMEWORKS,
) -> dict[str, Path]:
    """Stage, SHA-256 verify, and cache official `React-Core-prebuilt` + `hermes.xcframework`."""
    tc = _resolve_tool_cache_dir(cache_dir)
    ver = rn_version.strip() or DEFAULT_RN_VERSION
    mode = (build_mode or "release").strip().lower()
    stage_root = tc / "rn-prebuilt" / ver / mode
    stage_root.mkdir(parents=True, exist_ok=True)

    urls = default_react_prebuilt_urls(ver, build_mode=mode)
    if prebuilt_urls:
        urls.update(prebuilt_urls)
    sha_map = {k: v.strip().lower() for k, v in (expected_sha256s or {}).items() if v.strip()}

    local_dir = Path(local_prebuilt_dir).resolve() if local_prebuilt_dir and str(local_prebuilt_dir).strip() else None
    staged: dict[str, Path] = {}

    for xcfw_name in required_frameworks:
        # 1. Local pre-staged directory override
        if local_dir is not None:
            local_cand = local_dir / xcfw_name
            if (local_cand / "Info.plist").is_file():
                staged[xcfw_name] = local_cand
                continue

        # 2. Persistent tool_cache hit
        cached_xcfw = stage_root / xcfw_name
        if (cached_xcfw / "Info.plist").is_file():
            log_info(f"Reusing cached {xcfw_name}: {cached_xcfw}")
            staged[xcfw_name] = cached_xcfw
            continue

        # 3. HTTPS download + SHA-256 verification + zero-symlink extraction
        url = urls.get(xcfw_name, "").strip()
        if not url:
            raise ReactNativeIosBuildError(f"No prebuilt artifact URL configured for {xcfw_name}")
        validate_https_url(url, f"prebuilt-{xcfw_name}")

        ext = ".zip" if url.lower().endswith(".zip") else ".tar.gz"
        archive_path = stage_root / f"{xcfw_name}{ext}"
        exp_sha = sha_map.get(xcfw_name, "")
        log_info(f"Downloading prebuilt {xcfw_name} for React Native {ver}...")
        download_file(url, archive_path, expected_sha256=exp_sha)

        extract_tmp = stage_root / f".extract-{Path(xcfw_name).stem}"
        if extract_tmp.exists():
            shutil.rmtree(extract_tmp)
        try:
            _extract_archive_zero_symlink(archive_path, extract_tmp)
        finally:
            archive_path.unlink(missing_ok=True)

        # Locate extracted .xcframework bundle
        found_plist = next(extract_tmp.rglob(f"{xcfw_name}/Info.plist"), None)
        if found_plist is None:
            any_plist = next(extract_tmp.rglob("*.xcframework/Info.plist"), None)
            found_plist = any_plist
        if found_plist is None:
            raise ReactNativeIosBuildError(
                f"Downloaded archive for {xcfw_name} did not contain an .xcframework Info.plist"
            )
        found_xcfw = found_plist.parent
        if cached_xcfw.exists():
            shutil.rmtree(cached_xcfw)
        shutil.move(str(found_xcfw), str(cached_xcfw))
        shutil.rmtree(extract_tmp, ignore_errors=True)
        staged[xcfw_name] = cached_xcfw

    return staged


def normalize_react_xcframework_headers(
    xcfws: Mapping[str, Path],
    dest_dir: Path,
) -> Path | None:
    """Create zero-symlink `<React/*.h>` and lowercase `<yoga/*.h>` overlays for RN 0.81+ prebuilt XCFrameworks.

    React Native 0.81+ Maven `React.xcframework` nests public headers under
    `Headers/React_Core/`, `Headers/React_RCTAppDelegate/`, and `Headers/Yoga/`
    (capital `Y`), while upstream ObjC headers import `<React/...>` and
    `<yoga/Yoga.h>` (failing on case-sensitive Linux filesystems).
    """
    react_xcfw = xcfws.get("React.xcframework")
    if react_xcfw is None or not react_xcfw.is_dir():
        return None

    src_headers: Path | None = None
    try:
        sl = resolve_xcframework_slice(react_xcfw, platform="ios", arch="arm64", simulator=False)
        if sl.headers_dir and sl.headers_dir.is_dir():
            src_headers = sl.headers_dir
    except Exception:
        src_headers = None
    if src_headers is None:
        for cand in (
            react_xcfw / "ios-arm64" / "React.framework" / "Headers",
            react_xcfw / "Headers",
        ):
            if cand.is_dir():
                src_headers = cand
                break
    if src_headers is None:
        return None

    overlay = dest_dir / "rn-normalized-headers"
    react_out = overlay / "React"
    react_out.mkdir(parents=True, exist_ok=True)

    # Copy top-level and React_*/RCT* subpackage headers into `<React/*.h>`
    for top_h in sorted(src_headers.glob("*.h")):
        dst = react_out / top_h.name
        if not dst.exists():
            shutil.copy2(top_h, dst)

    for sub in sorted(src_headers.iterdir()):
        if not sub.is_dir():
            continue
        if sub.name.startswith("React_") or sub.name.startswith("RCT"):
            for hdr in sorted(sub.glob("*.h")):
                dst = react_out / hdr.name
                if not dst.exists():
                    shutil.copy2(hdr, dst)
        elif sub.name == "Yoga":
            yoga_dst = overlay / "yoga"
            if not yoga_dst.exists():
                shutil.copytree(sub, yoga_dst, symlinks=False)

    return overlay


# ---------------------------------------------------------------------------
# Autolinked Native Module Discovery & Upstream `RCTAppDelegate` Compilation
# ---------------------------------------------------------------------------


_RN_EXCLUDED_NATIVE_SUBDIRS: frozenset[str] = frozenset(
    {
        "android",
        "macos",
        "osx",
        "windows",
        "web",
        "tvos",
        "visionos",
        "watchos",
        "example",
        "examples",
        "__tests__",
        "test",
        "tests",
        "pods",
        "build",
        "codegen",
        "gamma",
        "paper",
    }
)


def _is_ios_pod_source_path(mod_root: Path, cand: Path) -> bool:
    """Filter out Android JNI, macOS AppKit, experimental `gamma/` Swift, and Fabric C++ codegen-only paths (F51)."""
    rel_parts = [pt.lower() for pt in cand.relative_to(mod_root).parts[:-1]]
    if any(pt in _RN_EXCLUDED_NATIVE_SUBDIRS for pt in rel_parts):
        return False
    # `common/cpp` in RN third-party pods holds Fabric ShadowNodes requiring CocoaPods-generated codegen headers
    if len(rel_parts) >= 2 and rel_parts[0] == "common" and rel_parts[1] == "cpp":
        return False
    if "fabric" in rel_parts and cand.suffix.lower() in (".cpp", ".mm", ".m"):
        try:
            head = cand.read_text(encoding="utf-8", errors="ignore")[:4096]
            if "react/renderer/components/" in head and "#ifdef RCT_NEW_ARCH_ENABLED" not in head and "#if RCT_NEW_ARCH_ENABLED" not in head:
                return False
        except OSError:
            return False
    return True


def discover_rn_native_modules(project_dir: Path) -> list[ReactNativeModuleInfo]:
    """Discover React Native / Expo native iOS modules under `node_modules/` via `.podspec`."""
    nm = project_dir / "node_modules"
    if not nm.is_dir():
        return []
    modules: list[ReactNativeModuleInfo] = []
    seen_roots: set[Path] = set()

    for podspec in sorted(nm.rglob("*.podspec")):
        rel_parts = podspec.relative_to(nm).parts
        if "node_modules" in rel_parts[2:]:
            continue
        top_pkg = rel_parts[0] if rel_parts else ""
        mod_root = podspec.parent.resolve()
        if mod_root in seen_roots or top_pkg in ("react-native", "hermes-engine") or mod_root.name in ("react-native", "hermes-engine"):
            continue
        seen_roots.add(mod_root)
        text = podspec.read_text(encoding="utf-8", errors="replace")
        if "React-Core" not in text and "ExpoModulesCore" not in text and "install_modules_dependencies" not in text:
            continue
        src_files = [
            p.resolve()
            for p in sorted(mod_root.rglob("*"))
            if p.is_file()
            and p.suffix.lower() in (".m", ".mm", ".c", ".cpp", ".swift")
            and _is_ios_pod_source_path(mod_root, p)
        ]
        inc_dirs = sorted(
            {
                p.parent.resolve()
                for p in mod_root.rglob("*.h")
                if p.is_file() and _is_ios_pod_source_path(mod_root, p)
            }
        )
        xcfws = [p.resolve() for p in mod_root.glob("*.xcframework") if p.is_dir()]
        modules.append(
            ReactNativeModuleInfo(
                name=podspec.stem,
                root_dir=mod_root,
                source_files=src_files,
                include_dirs=inc_dirs,
                vendored_xcframeworks=xcfws,
            )
        )
    return modules


def _is_objc_autolinkable_rn_module(mod: ReactNativeModuleInfo) -> bool:
    """Return True if a discovered RN pod can be compiled directly as pure C/ObjC without Expo Swift bridges (F48).

    Mixed Swift + ObjC++ Expo pods (`expo`, `expo-modules-core`, `expo-font`, etc.) import
    generated CocoaPods umbrella headers (`<Expo/...>`, `*-Swift.h`) that cannot compile
    when only ObjC/C++ files are passed into a prebuilt `RCTAppDelegate` link.
    """
    if mod.root_dir.name.lower() in ("expo", "expo-modules-core") or mod.name.lower() in (
        "expo",
        "expomodulescore",
    ):
        return False
    if any(p.suffix.lower() == ".swift" for p in mod.source_files):
        return False
    return True


def verify_rn_ipa_authenticity(
    ipa_path: str | Path,
    *,
    min_bytes: int = MIN_AUTHENTIC_RN_IPA_BYTES,
) -> dict[str, Any]:
    """Verify a packaged RN/Expo `.ipa` embeds Hermes `main.jsbundle`, links React, and meets size floor."""
    p = Path(ipa_path).resolve()
    if not p.is_file():
        raise ReactNativeIosBuildError(f"IPA not found: {p}")
    size = p.stat().st_size
    issues: list[str] = []
    if size < min_bytes:
        issues.append(
            f"RN IPA size {size} bytes is below authentic non-stub minimum {min_bytes} bytes (6 MiB)"
        )
    has_jsbundle = False
    is_hbc = False
    has_react_link = False
    with zipfile.ZipFile(p, "r") as zf:
        names = zf.namelist()
        bundle_hits = [n for n in names if n.endswith("/main.jsbundle")]
        if bundle_hits:
            has_jsbundle = True
            is_hbc = zf.read(bundle_hits[0])[:8] == HERMES_HBC_MAGIC
        else:
            issues.append("IPA missing Payload/<App>.app/main.jsbundle")
        react_fw_hits = [n for n in names if "React.framework" in n or "hermes.framework" in n]
        plist_hits = [n for n in names if n.startswith("Payload/") and n.count("/") == 2 and n.endswith(".app/Info.plist")]
        if plist_hits:
            info = plistlib.loads(zf.read(plist_hits[0]))
            exe_name = str(info.get("CFBundleExecutable") or "")
            exe_entry = f"{plist_hits[0][:-len('Info.plist')]}{exe_name}"
            if exe_entry in names:
                exe_bytes = zf.read(exe_entry)
                has_react_link = (
                    b"React.framework" in exe_bytes
                    or b"RCTAppDelegate" in exe_bytes
                    or b"RCTRootView" in exe_bytes
                    or bool(react_fw_hits)
                )
        if not has_react_link:
            issues.append("IPA executable does not link React / RCTAppDelegate")

    return {
        "passed": len(issues) == 0,
        "size": size,
        "has_main_jsbundle": has_jsbundle,
        "is_hermes_hbc": is_hbc,
        "links_react": has_react_link,
        "issues": issues,
    }


def _find_ios_clang(cxx: bool = True) -> str:
    names = ("ios-arm64-clang++", "clang++") if cxx else ("ios-arm64-clang", "clang")
    for name in names:
        hit = which_linux_tool(name) or shutil.which(name)
        if hit:
            return hit
    llvm = find_llvm_tool("clang++" if cxx else "clang")
    if llvm:
        return llvm
    raise ReactNativeIosBuildError(f"Required iOS compiler not found on PATH: {names[0]}")


def discover_rn_expo_ios_icon(project_dir: Path, app_src_dir: Path | None = None) -> Path | None:
    """Auto-discover React Native / Expo iOS app icon (`app.json` `expo.icon` or `AppIcon.appiconset`) (F43)."""
    app_json = project_dir / "app.json"
    if app_json.is_file():
        try:
            raw = json.loads(app_json.read_text(encoding="utf-8"))
            expo_cfg = raw.get("expo") if isinstance(raw.get("expo"), dict) else raw
            ios_cfg = expo_cfg.get("ios") if isinstance(expo_cfg.get("ios"), dict) else {}
            for raw_ic in (ios_cfg.get("icon"), expo_cfg.get("icon"), raw.get("icon")):
                if isinstance(raw_ic, str) and raw_ic.strip():
                    cand = (project_dir / raw_ic.strip()).resolve()
                    if cand.is_file():
                        return cand
        except (OSError, json.JSONDecodeError):
            pass

    search_dirs: list[Path] = []
    if app_src_dir is not None and app_src_dir.is_dir():
        search_dirs.append(app_src_dir / "Images.xcassets" / "AppIcon.appiconset")
        search_dirs.append(app_src_dir / "Assets.xcassets" / "AppIcon.appiconset")
    search_dirs.extend(
        [
            project_dir / "assets" / "icon.png",
            project_dir / "assets" / "images" / "icon.png",
        ]
    )
    for cand in search_dirs:
        if cand.is_dir():
            if any(p.is_file() and p.suffix.lower() in (".png", ".jpg", ".jpeg", ".webp") for p in cand.iterdir()):
                return cand
        elif cand.is_file():
            return cand
    return None


def stage_rn_expo_fonts(project_dir: Path, resources_dir: Path) -> list[str]:
    """Flatten Metro/Expo `.ttf`/`.otf` fonts into `<resources>/Fonts/` and return `UIAppFonts` entries (F47).

    `expo export:embed --assets-dest` places `@expo/vector-icons` TTFs deep under
    `assets/node_modules/@expo/vector-icons/.../Fonts/`, outside `NSBundle`'s `Fonts`
    subdirectory and absent from `Info.plist` `UIAppFonts`. Staging a clean zero-symlink
    copy into `Fonts/` and returning relative `Fonts/<name>` paths ensures iOS CoreText
    and the F41 `UIFont` alias bridge always discover every vector-icon and custom font.
    """
    font_candidates: list[Path] = []
    if resources_dir.is_dir():
        for p in sorted(resources_dir.rglob("*")):
            if p.is_file() and p.suffix.lower() in (".ttf", ".otf"):
                font_candidates.append(p)
    for extra_dir in (
        project_dir / "node_modules" / "@expo" / "vector-icons" / "build" / "vendor" / "react-native-vector-icons" / "Fonts",
        project_dir / "assets" / "fonts",
        project_dir / "src" / "assets" / "fonts",
    ):
        if extra_dir.is_dir():
            for p in sorted(extra_dir.rglob("*")):
                if p.is_file() and p.suffix.lower() in (".ttf", ".otf"):
                    font_candidates.append(p)

    if not font_candidates:
        return []

    fonts_out = resources_dir / "Fonts"
    fonts_out.mkdir(parents=True, exist_ok=True)
    staged: dict[str, Path] = {}
    for src_font in font_candidates:
        if src_font.name in staged:
            continue
        dst_font = fonts_out / src_font.name
        if src_font.resolve() != dst_font.resolve():
            shutil.copy2(src_font, dst_font)
        staged[src_font.name] = dst_font
    return [f"Fonts/{name}" for name in sorted(staged)]


def build_rn_ios(
    *,
    project_dir: str | Path = ".",
    entry_file: str = "",
    app_name: str = "",
    bundle_id: str = "",
    version: str = "1",
    short_version: str = "1.0.0",
    min_ios_version: str = "16.0",
    icon_path: str = "",
    build_mode: str = "release",
    react_native_version: str = "",
    hermes_version: str = "",
    hermesc_path: str = "",
    allow_hermesc_source_build: bool = True,
    prebuilt_xcframeworks_dir: str = "",
    prebuilt_manifest: Mapping[str, Mapping[str, str]] | None = None,
    tool_cache_dir: str = "",
    skip_js_bundle: bool = False,
    js_bundle_path: str = "",
    strip_symbols: bool = True,
    codesign_identity: str = "adhoc",
    p12_file: str = "",
    p12_base64: str = "",
    p12_password: str = "",
    windows_cert_thumbprint: str = "",
    mobileprovision_file: str = "",
    mobileprovision_base64: str = "",
    entitlements_path: str = "",
    output_dir: str = "dist-rn-ios",
    ipa_out: str = "",
    check_linkage: bool = True,
    work_dir: Path | None = None,
) -> dict[str, Any]:
    """End-to-end zero-Mac React Native / Expo iOS build producing a signed `.ipa`."""
    proj = Path(os.path.abspath(str(project_dir)))
    if not proj.is_dir():
        raise FileNotFoundError(f"React Native / Expo project directory not found: {proj}")
    wd = work_dir or get_work_dir(prefix="rn-ios-", register_scrub=True)

    meta = detect_rn_project_metadata(
        proj, app_name=app_name, bundle_id=bundle_id, rn_version=react_native_version
    )

    # 1. Resolve or source-build host-architecture hermesc (F30)
    hermesc = resolve_or_build_hermesc(
        proj,
        explicit_path=hermesc_path,
        tool_cache_dir=tool_cache_dir or None,
        hermes_version=hermes_version,
        allow_source_build=allow_hermesc_source_build,
        work_dir=wd / "hermesc-build",
    )

    # 2. Bundle JS/TS + compile Hermes .hbc main.jsbundle
    res_stage = wd / "resources"
    res_stage.mkdir(parents=True, exist_ok=True)
    main_jsbundle = res_stage / "main.jsbundle"

    if skip_js_bundle and js_bundle_path.strip():
        src_bundle = Path(os.path.abspath(js_bundle_path.strip()))
        if not src_bundle.is_file():
            raise FileNotFoundError(f"js-bundle-path not found: {src_bundle}")
        if src_bundle.read_bytes()[:8] == HERMES_HBC_MAGIC:
            shutil.copy2(src_bundle, main_jsbundle)
        else:
            compile_hbc_bundle(hermesc, src_bundle, main_jsbundle)
    else:
        raw_js = wd / "index.ios.bundle.js"
        bundle_js_with_metro_or_expo(
            proj,
            raw_js,
            is_expo=bool(meta["is_expo"]),
            entry_file=entry_file,
            assets_dest=res_stage,
            dev=(build_mode.strip().lower() == "debug"),
        )
        compile_hbc_bundle(hermesc, raw_js, main_jsbundle)

    # 3. Stage official React-Core-prebuilt & Hermes XCFrameworks
    url_overrides: dict[str, str] = {}
    sha_overrides: dict[str, str] = {}
    if prebuilt_manifest:
        for fw_name, entry in prebuilt_manifest.items():
            if entry.get("url"):
                url_overrides[fw_name] = str(entry["url"])
            if entry.get("sha256"):
                sha_overrides[fw_name] = str(entry["sha256"])

    xcfws = stage_react_prebuilt_xcframeworks(
        rn_version=meta["rn_version"],
        cache_dir=tool_cache_dir or None,
        prebuilt_urls=url_overrides or None,
        expected_sha256s=sha_overrides or None,
        local_prebuilt_dir=prebuilt_xcframeworks_dir or None,
        build_mode=build_mode,
    )

    # Resolve ios-arm64 slices for compiler flags and Frameworks embedding
    fw_search_dirs: list[Path] = []
    inc_dirs: list[Path] = []
    link_fw_names: list[str] = []
    link_static_libs: list[Path] = []
    embed_fws: list[Path] = []

    for fw_name, xcfw_path in xcfws.items():
        if fw_name == "ReactNativeHeaders.xcframework":
            for hdr_cand in (xcfw_path / "Headers", xcfw_path):
                if hdr_cand.is_dir():
                    inc_dirs.append(hdr_cand)
            try:
                sl = resolve_xcframework_slice(xcfw_path, platform="ios", arch="arm64", simulator=False)
                if sl.headers_dir and sl.headers_dir.is_dir():
                    inc_dirs.append(sl.headers_dir)
            except Exception:
                pass
            continue

        sl = resolve_xcframework_slice(xcfw_path, platform="ios", arch="arm64", simulator=False)
        if sl.headers_dir and sl.headers_dir.is_dir():
            inc_dirs.append(sl.headers_dir)
        if sl.library_path.suffix.lower() == ".framework":
            fw_search_dirs.append(sl.slice_dir)
            link_fw_names.append(sl.library_path.stem)
            if sl.binary_kind == "dylib":
                embed_fws.append(sl.library_path)
        else:
            link_static_libs.append(sl.library_path)

    norm_hdrs = normalize_react_xcframework_headers(xcfws, wd)
    if norm_hdrs is not None and norm_hdrs.is_dir():
        inc_dirs.append(norm_hdrs)

    # 4. Locate upstream ios/<App>/ RCTAppDelegate (or auto-synthesize zero-CocoaPods AppDelegate.mm) + native modules (F51)
    ios_dir = proj / "ios"
    app_src_dir: Path | None = None
    if ios_dir.is_dir():
        for cand in sorted(ios_dir.iterdir()):
            if cand.is_dir() and any(
                (cand / fn).is_file() for fn in ("AppDelegate.mm", "AppDelegate.m", "AppDelegate.swift")
            ):
                app_src_dir = cand
                break

    use_synthesized_objc_app_delegate = False
    if app_src_dir is None:
        use_synthesized_objc_app_delegate = True
    else:
        has_objc_del = (app_src_dir / "AppDelegate.mm").is_file() or (app_src_dir / "AppDelegate.m").is_file()
        swift_del = app_src_dir / "AppDelegate.swift"
        has_pods = (ios_dir / "Pods").is_dir()
        if not has_objc_del and swift_del.is_file() and not has_pods:
            swift_txt = swift_del.read_text(encoding="utf-8", errors="ignore")
            if "import Expo" in swift_txt or "import ReactAppDependencyProvider" in swift_txt:
                log_info(
                    "Detected CocoaPods-dependent AppDelegate.swift without ios/Pods; "
                    "auto-synthesizing clean-room ObjC++ RCTAppDelegate + RCTAppDependencyProvider (F51)."
                )
                use_synthesized_objc_app_delegate = True

    if use_synthesized_objc_app_delegate:
        synth_dir = wd / "synth_ios_app"
        synth_dir.mkdir(parents=True, exist_ok=True)
        root_mod_name = "main" if bool(meta.get("is_expo")) else str(meta["app_name"])
        for fname, content in render_clean_room_rn_app_delegate_sources(root_mod_name).items():
            (synth_dir / fname).write_text(content, encoding="utf-8", newline="\n")
        if app_src_dir is not None:
            # Preserve any existing xcassets / storyboards from ios/<App>/ while compiling synthesized ObjC++ entry
            for asset_item in sorted(app_src_dir.iterdir()):
                if asset_item.suffix.lower() in (".xcassets", ".storyboard"):
                    dst_asset = synth_dir / asset_item.name
                    if asset_item.is_dir():
                        shutil.copytree(asset_item, dst_asset, symlinks=False, dirs_exist_ok=True)
                    elif asset_item.is_file():
                        shutil.copy2(asset_item, dst_asset)
        app_src_dir = synth_dir

    assert app_src_dir is not None
    native_modules = discover_rn_native_modules(proj)
    clangxx = _find_ios_clang(cxx=True)
    ios_sdk_env = os.environ.get("IPHONEOS_SDKROOT", "").strip() or os.environ.get("SDKROOT", "").strip()
    is_wrapped = Path(clangxx).stem.lower().startswith("ios-arm64-clang")
    base_flags = [] if is_wrapped else ["-target", f"arm64-apple-ios{min_ios_version}"]
    if not is_wrapped and ios_sdk_env and Path(ios_sdk_env).is_dir():
        base_flags.extend(["-isysroot", ios_sdk_env])

    obj_dir = wd / "obj"
    obj_dir.mkdir(parents=True, exist_ok=True)
    objs: list[Path] = []

    core_c_sources: list[tuple[str, Path, list[Path]]] = []
    for src in sorted(app_src_dir.rglob("*")):
        if src.is_file() and src.suffix.lower() in (".m", ".mm", ".c", ".cpp"):
            core_c_sources.append(("app", src, [app_src_dir]))

    # F51: Always compile clean-room RCTAppDependencyProvider & SafeArea/Screens fallback bootstrap
    rn_boot_mm = wd / "AppleCrossRNBootstrap.mm"
    rn_boot_mm.write_text(APPLE_CROSS_RN_BOOTSTRAP_OBJCXX, encoding="utf-8", newline="\n")
    core_c_sources.append(("rn_bootstrap", rn_boot_mm, []))

    if not is_wrapped:
        sb_m = wd / "apple_cross_scene_bridge.m"
        sb_m.write_text(IOS_SCENE_BRIDGE_OBJC_SRC, encoding="utf-8", newline="\n")
        core_c_sources.append(("scene_bridge", sb_m, []))

    # F41: Auto-compile @expo/vector-icons UIFont/UIFontDescriptor alias bridge when Expo / icon fonts are present
    has_vector_icons = bool(meta.get("is_expo")) or (proj / "node_modules" / "@expo" / "vector-icons").is_dir() or any(
        res_stage.rglob("*.ttf")
    )
    if has_vector_icons:
        alias_m = wd / "AppleCrossExpoVectorIconAlias.m"
        alias_m.write_text(EXPO_VECTOR_ICON_FONT_ALIAS_OBJC, encoding="utf-8", newline="\n")
        core_c_sources.append(("expo_font_alias", alias_m, []))

    def _build_compile_cmd(src_file: Path, out_obj: Path, extra_incs: Sequence[Path]) -> list[str]:
        return [
            clangxx,
            *base_flags,
            "-fobjc-arc",
            "-ObjC++" if src_file.suffix.lower() in (".mm", ".cpp") else "-ObjC",
            "-std=c++20" if src_file.suffix.lower() in (".mm", ".cpp") else "-std=gnu11",
            "-DFOLLY_NO_CONFIG=1",
            "-DFOLLY_MOBILE=1",
            "-DFOLLY_USE_LIBCPP=1",
            *[f"-F{d}" for d in dict.fromkeys(fw_search_dirs)],
            *[f"-I{d}" for d in dict.fromkeys([*inc_dirs, *extra_incs])],
            "-c",
            str(src_file),
            "-o",
            str(out_obj),
        ]

    idx = 0
    for tag, src, mod_incs in core_c_sources:
        out_o = obj_dir / f"{tag}_{idx}_{src.stem}.o"
        idx += 1
        run_cmd(_build_compile_cmd(src, out_o, mod_incs))
        objs.append(out_o)

    for mod in native_modules:
        if not _is_objc_autolinkable_rn_module(mod):
            log_info(
                f"Skipping Swift/ExpoModulesCore bridge pod '{mod.name}' during prebuilt RCTAppDelegate ObjC link (F48)."
            )
            continue
        mod_objs: list[Path] = []
        mod_failed = False
        for src in mod.source_files:
            if src.suffix.lower() not in (".m", ".mm", ".c", ".cpp"):
                continue
            out_o = obj_dir / f"{mod.name}_{idx}_{src.stem}.o"
            idx += 1
            try:
                run_cmd(_build_compile_cmd(src, out_o, mod.include_dirs))
                mod_objs.append(out_o)
            except Exception as exc:
                log_warn(
                    f"Skipping optional native pod '{mod.name}' ({src.name} requires external CocoaPods codegen): {exc}"
                )
                mod_failed = True
                break
        if mod_failed:
            for stale_o in mod_objs:
                stale_o.unlink(missing_ok=True)
        else:
            objs.extend(mod_objs)
            for v_xcfw in mod.vendored_xcframeworks:
                try:
                    v_sl = resolve_xcframework_slice(v_xcfw, platform="ios", arch="arm64", simulator=False)
                    if v_sl.library_path.suffix.lower() == ".framework":
                        fw_search_dirs.append(v_sl.slice_dir)
                        link_fw_names.append(v_sl.library_path.stem)
                        if v_sl.binary_kind == "dylib":
                            embed_fws.append(v_sl.library_path)
                    else:
                        link_static_libs.append(v_sl.library_path)
                except Exception:
                    pass

    app_swift_sources = [] if use_synthesized_objc_app_delegate else sorted(app_src_dir.rglob("*.swift"))
    if app_swift_sources:
        swiftc = which_linux_tool("ios-arm64-swiftc") or shutil.which("ios-arm64-swiftc")
        if not swiftc:
            raise ReactNativeIosBuildError(
                "iOS project uses Swift AppDelegate.swift but 'ios-arm64-swiftc' is missing from PATH."
            )
        sw_o = obj_dir / "rn_app_swift.o"
        sw_cmd = [
            swiftc,
            "-parse-as-library",
            "-module-name",
            meta["app_name"],
            *[f"-F{d}" for d in dict.fromkeys(fw_search_dirs)],
            *[f"-I{d}" for d in dict.fromkeys(inc_dirs)],
            "-c",
            *[str(s) for s in app_swift_sources],
            "-o",
            str(sw_o),
        ]
        bridging = next(app_src_dir.glob("*-Bridging-Header.h"), None)
        if bridging and bridging.is_file():
            sw_cmd.extend(["-import-objc-header", str(bridging)])
        run_cmd(sw_cmd)
        objs.append(sw_o)

    # 5. Link real React Native ARM64 executable
    rn_bin = wd / meta["app_name"]
    apple_fws = [
        "UIKit",
        "Foundation",
        "CoreGraphics",
        "QuartzCore",
        "JavaScriptCore",
        "WebKit",
        "AudioToolbox",
        "CoreText",
        "MobileCoreServices",
        "AVFoundation",
        "Security",
    ]
    link_cmd = [
        clangxx,
        *base_flags,
        "-ObjC",
        "-fobjc-arc",
        "-Wl,-rpath,@executable_path/Frameworks",
        *[f"-F{d}" for d in dict.fromkeys(fw_search_dirs)],
        *[str(o) for o in objs],
        *[str(lib) for lib in link_static_libs],
        *[arg for fw in dict.fromkeys(link_fw_names) for arg in ("-framework", fw)],
        *[arg for fw in apple_fws for arg in ("-framework", fw)],
        "-lc++",
        "-o",
        str(rn_bin),
    ]
    run_cmd(link_cmd)
    ensure_executable([rn_bin])
    align_macho64_linkedit_stroff_file(rn_bin)

    # 6. Compile xcassets / LaunchScreen and package .ipa
    xcassets = next(app_src_dir.glob("*.xcassets"), None)
    if xcassets and xcassets.is_dir():
        from src.xcassets_compiler import compile_xcassets

        compile_xcassets(xcassets, res_stage, platform="ios")

    for sb in sorted(app_src_dir.rglob("*.storyboard")):
        from src.apple_asset_compilers import compile_ib_asset

        compile_ib_asset(sb, res_stage, module_name=meta["app_name"], platform="ios")

    eff_icon = icon_path.strip()
    if not eff_icon:
        discovered_icon = discover_rn_expo_ios_icon(proj, app_src_dir=app_src_dir)
        if discovered_icon is not None:
            eff_icon = str(discovered_icon)

    staged_fonts = stage_rn_expo_fonts(proj, res_stage)
    extra_plist: dict[str, object] | None = {"UIAppFonts": staged_fonts} if staged_fonts else None

    pkg_res = package_ios(
        app_name=meta["app_name"],
        bundle_id=meta["bundle_id"],
        display_name=meta["display_name"],
        version=version,
        short_version=short_version,
        min_ios_version=min_ios_version,
        arm64_binary=str(rn_bin),
        icon_path=eff_icon,
        resources_dir=str(res_stage),
        frameworks_dir="\n".join(str(p) for p in embed_fws),
        extra_info_plist_keys=extra_plist,
        strip_symbols=strip_symbols,
        codesign_identity=codesign_identity,
        p12_file=p12_file,
        p12_base64=p12_base64,
        p12_password=p12_password,
        windows_cert_thumbprint=windows_cert_thumbprint,
        mobileprovision_file=mobileprovision_file,
        mobileprovision_base64=mobileprovision_base64,
        entitlements_path=entitlements_path,
        output_dir=output_dir,
        ipa_out=ipa_out,
        check_linkage=check_linkage,
        work_dir=wd,
    )
    app_path = Path(str(pkg_res["app-path"]))
    align_bundle_machos(app_path)

    react_fw_dir = str(next(iter(xcfws.values())).parent) if xcfws else ""
    return {
        "ipa-path": str(pkg_res.get("ipa-path", "")),
        "app-path": str(app_path),
        "js-bundle-path": str(main_jsbundle),
        "hermesc-path": str(hermesc),
        "react-xcframework-dir": react_fw_dir,
    }


def run() -> dict[str, Any]:
    """GitHub Action & `src.cli` entrypoint for `build-rn-ios`."""
    raw_manifest = get_input("prebuilt-manifest-json", "")
    manifest: dict[str, dict[str, str]] | None = None
    if raw_manifest:
        loaded = json.loads(raw_manifest)
        if not isinstance(loaded, dict):
            raise ValueError("prebuilt-manifest-json must be a JSON object")
        manifest = loaded

    result = build_rn_ios(
        project_dir=get_input("project-dir", "."),
        entry_file=get_input("entry-file", ""),
        app_name=get_input("app-name", ""),
        bundle_id=get_input("bundle-id", ""),
        version=get_input("version", "1"),
        short_version=get_input("short-version", "1.0.0"),
        min_ios_version=get_input("min-ios-version", "16.0"),
        build_mode=get_input("build-mode", "release"),
        react_native_version=get_input("react-native-version", ""),
        hermes_version=get_input("hermes-version", ""),
        hermesc_path=get_input("hermesc-path", ""),
        allow_hermesc_source_build=get_bool_input("allow-hermesc-source-build", True),
        prebuilt_xcframeworks_dir=get_input("prebuilt-xcframeworks-dir", ""),
        prebuilt_manifest=manifest,
        tool_cache_dir=get_input("tool-cache-dir", ""),
        skip_js_bundle=get_bool_input("skip-js-bundle", False),
        js_bundle_path=get_input("js-bundle-path", ""),
        strip_symbols=get_bool_input("strip-symbols", True),
        codesign_identity=get_input("codesign-identity", "adhoc"),
        p12_file=get_input("p12-file", ""),
        p12_base64=get_input("p12-base64", ""),
        p12_password=get_input("p12-password", ""),
        windows_cert_thumbprint=get_input("windows-cert-thumbprint", ""),
        mobileprovision_file=get_input("mobileprovision-file", ""),
        mobileprovision_base64=get_input("mobileprovision-base64", ""),
        entitlements_path=get_input("entitlements-path", ""),
        output_dir=get_input("output-dir", "dist-rn-ios"),
        ipa_out=get_input("ipa-out", ""),
        check_linkage=get_bool_input("check-linkage", True),
    )
    for key, val in result.items():
        set_github_output(key, str(val))
    log_info(f"Built React Native / Expo iOS IPA: {result['ipa-path']}")
    return result


def main(argv: list[str] | None = None) -> int:
    """Standalone CLI entrypoint (`python -m src.rn_expo_ios_builder`)."""
    parser = argparse.ArgumentParser(
        description="Zero-Mac React Native / Expo iOS cross-builder with F30 ARM64 hermesc resolver"
    )
    parser.add_argument("--project-dir", default=".")
    parser.add_argument("--entry-file", default="")
    parser.add_argument("--app-name", default="")
    parser.add_argument("--bundle-id", default="")
    parser.add_argument("--version", default="1")
    parser.add_argument("--short-version", default="1.0.0")
    parser.add_argument("--min-ios-version", default="16.0")
    parser.add_argument("--build-mode", default="release", choices=["release", "debug"])
    parser.add_argument("--react-native-version", default="")
    parser.add_argument("--hermes-version", default="")
    parser.add_argument("--hermesc-path", default="")
    parser.add_argument("--no-hermesc-source-build", action="store_true")
    parser.add_argument("--prebuilt-xcframeworks-dir", default="")
    parser.add_argument("--tool-cache-dir", default="")
    parser.add_argument("--skip-js-bundle", action="store_true")
    parser.add_argument("--js-bundle-path", default="")
    parser.add_argument("--no-strip", action="store_true")
    parser.add_argument("--codesign-identity", default="adhoc")
    parser.add_argument("--p12-file", default="")
    parser.add_argument("--mobileprovision-file", default="")
    parser.add_argument("--entitlements-path", default="")
    parser.add_argument("--output-dir", default="dist-rn-ios")
    parser.add_argument("--ipa-out", default="")
    parser.add_argument("--no-check-linkage", action="store_true")
    args = parser.parse_args(argv)

    try:
        res = build_rn_ios(
            project_dir=args.project_dir,
            entry_file=args.entry_file,
            app_name=args.app_name,
            bundle_id=args.bundle_id,
            version=args.version,
            short_version=args.short_version,
            min_ios_version=args.min_ios_version,
            build_mode=args.build_mode,
            react_native_version=args.react_native_version,
            hermes_version=args.hermes_version,
            hermesc_path=args.hermesc_path,
            allow_hermesc_source_build=not args.no_hermesc_source_build,
            prebuilt_xcframeworks_dir=args.prebuilt_xcframeworks_dir,
            tool_cache_dir=args.tool_cache_dir,
            skip_js_bundle=args.skip_js_bundle,
            js_bundle_path=args.js_bundle_path,
            strip_symbols=not args.no_strip,
            codesign_identity=args.codesign_identity,
            p12_file=args.p12_file,
            mobileprovision_file=args.mobileprovision_file,
            entitlements_path=args.entitlements_path,
            output_dir=args.output_dir,
            ipa_out=args.ipa_out,
            check_linkage=not args.no_check_linkage,
        )
        print(json.dumps(res, indent=2))
        return 0
    except Exception as exc:
        log_error(str(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

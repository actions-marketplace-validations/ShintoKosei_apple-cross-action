# SPDX-License-Identifier: Apache-2.0
"""Automatic iOS 27+ UIWindowSceneDelegate bridge for legacy pure-UIKit apps (F23).

On iOS 27+ (BaseBoard / UIKit), pure UIKit apps linked against SDK 27+ crash at
launch (`brk 0x1859b72d8`) if `UIApplicationSceneManifest` has an empty
`UISceneConfigurations: {}` dictionary without a concrete `UISceneDelegate`.
Pure SwiftUI `@main` apps register their own scene delegate dynamically, while
legacy UIKit apps (`UIApplicationDelegate` creating `UIWindow` in
`application:didFinishLaunchingWithOptions:`) require a concrete
`UIWindowSceneDelegate` class to bind the window to the connected `UIWindowScene`.

This module provides:
  1. Clean-Room ObjC `__AppleCrossSceneBridgeDelegate` (`UIWindowSceneDelegate`)
  2. Precompilation into `.o` (auto-linked by `ld64_wrapper`) and `.dylib`
     (fallback injection by `package_ios` for prebuilt binaries)
  3. Pure-Python Mach-O scene-profile inspector (`inspect_ios_binary_scene_profile`)
  4. Pure-Python `LC_LOAD_DYLIB` injector (`inject_lc_load_dylib`) preserving
     8-byte `LC_SYMTAB.stroff` alignment
"""

from __future__ import annotations

import os
import re
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Mapping

from src.common import log_warn
from src.macho_align import (
    AR_MAGIC,
    FAT_MAGIC,
    FAT_MAGIC_64,
    MH_MAGIC_64,
    align_macho64_linkedit_stroff_file,
    align_thin_macho64_linkedit_stroff,
)

BRIDGE_CLASS_NAME = "__AppleCrossSceneBridgeDelegate"
BRIDGE_CLASS_SYMBOL = f"_OBJC_CLASS_$_{BRIDGE_CLASS_NAME}"
BRIDGE_DYLIB_BASENAME = "libAppleCrossSceneBridge.dylib"
BRIDGE_DYLIB_INSTALL_NAME = f"@executable_path/Frameworks/{BRIDGE_DYLIB_BASENAME}"

LC_REQ_DYLD = 0x80000000
LC_SYMTAB = 0x02
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x18 | LC_REQ_DYLD
LC_SEGMENT_64 = 0x19
LC_REEXPORT_DYLIB = 0x1F | LC_REQ_DYLD
LC_LAZY_LOAD_DYLIB = 0x20
LC_LOAD_UPWARD_DYLIB = 0x23 | LC_REQ_DYLD

_DYLIB_LOAD_CMDS = frozenset(
    {
        LC_LOAD_DYLIB,
        LC_LOAD_WEAK_DYLIB,
        0x18,
        LC_REEXPORT_DYLIB,
        0x1F,
        LC_LAZY_LOAD_DYLIB,
        LC_LOAD_UPWARD_DYLIB,
        0x23,
    }
)

# Section type masks (<mach-o/loader.h>)
_SECTION_TYPE_MASK = 0x000000FF
_S_ZEROFILL = 0x01
_S_GB_ZEROFILL = 0x0C
_S_THREAD_LOCAL_ZEROFILL = 0x12
_ZEROFILL_TYPES = frozenset({_S_ZEROFILL, _S_GB_ZEROFILL, _S_THREAD_LOCAL_ZEROFILL})

_IGNORED_SCENE_DELEGATE_EXACT = frozenset(
    {
        "UIWindowSceneDelegate",
        "UISceneDelegate",
        BRIDGE_CLASS_NAME,
    }
)
_IGNORED_SCENE_DELEGATE_PREFIXES = ("_UI", "UI", "NS", "FBS", "_FBS", "BS")
_SCENE_DELEGATE_TOKEN_RE = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_.]*)?SceneDelegate$")

IOS_SCENE_BRIDGE_OBJC_SRC = r"""#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <dispatch/dispatch.h>
#import <objc/runtime.h>

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

@interface __AppleCrossSceneBridgeDelegate : UIResponder <UIWindowSceneDelegate>
@property (strong, nonatomic) UIWindow *window;
@property (weak, nonatomic) UIWindowScene *activeScene;
- (void)_acsbClearFallbackFlag;
@end

static NSHashTable<UIWindow *> *gAcsbTrackedWindows = nil;
static __weak UIWindowScene *gAcsbActiveScene = nil;
static __weak __AppleCrossSceneBridgeDelegate *gAcsbActiveDelegate = nil;
static __weak UIWindow *gAcsbFallbackWindow = nil;
static BOOL gAcsbInAdopt = NO;
static const char kAcsbDidNotifyActiveKey = 0;

static BOOL _acsbIsInternalSystemWindow(UIWindow *win) {
    if (!win) {
        return YES;
    }
    NSString *clsName = NSStringFromClass([win class]) ?: @"";
    return [clsName hasPrefix:@"_UI"] ||
           [clsName hasPrefix:@"UITextEffects"] ||
           [clsName hasPrefix:@"UIRemoteKeyboard"] ||
           [clsName hasPrefix:@"UIAutoRotating"] ||
           [clsName hasPrefix:@"UIPeripheralHost"] ||
           [clsName hasPrefix:@"_FBS"];
}

static BOOL _acsbIsWinitManagedView(UIView *view) {
    if (!view) {
        return NO;
    }
    NSString *clsName = NSStringFromClass([view class]) ?: @"";
    return [clsName containsString:@"WinitUIView"] ||
           [clsName containsString:@"WinitView"] ||
           [clsName containsString:@"WinitViewController"];
}

static BOOL _acsbIsWinitManagedWindow(UIWindow *win) {
    if (!win) {
        return NO;
    }
    NSString *clsName = NSStringFromClass([win class]) ?: @"";
    if ([clsName containsString:@"WinitUIWindow"] || [clsName containsString:@"WinitWindow"]) {
        return YES;
    }
    UIViewController *rvc = win.rootViewController;
    if (rvc) {
        NSString *rvcName = NSStringFromClass([rvc class]) ?: @"";
        if ([rvcName containsString:@"Winit"]) {
            return YES;
        }
    }
    return NO;
}

static BOOL _acsbIsGodotView(UIView *view) {
    if (!view) {
        return NO;
    }
    NSString *clsName = NSStringFromClass([view class]) ?: @"";
    return [clsName containsString:@"GDTView"] ||
           [clsName containsString:@"GodotView"] ||
           [clsName containsString:@"GDTMetalView"] ||
           [clsName containsString:@"GDTVulkanView"];
}

static BOOL _acsbIsMetalOrGameView(UIView *view) {
    if (!view) {
        return NO;
    }
    NSString *clsName = NSStringFromClass([view class]) ?: @"";
    if (_acsbIsGodotView(view) ||
        [clsName containsString:@"GDTView"] ||
        [clsName containsString:@"GodotView"] ||
        [clsName containsString:@"MetalView"] ||
        [clsName containsString:@"WinitView"] ||
        [clsName containsString:@"WinitUIView"]) {
        return YES;
    }
    Class metalLayerCls = NSClassFromString(@"CAMetalLayer");
    Class layerCls = [[view class] layerClass];
    if (metalLayerCls && layerCls && [layerCls isSubclassOfClass:metalLayerCls]) {
        return YES;
    }
    return NO;
}

static CGFloat _acsbEffectiveNativeScale(UIWindow *win) {
    CGFloat scale = 0.0;
    if (win && win.windowScene && win.windowScene.screen) {
        scale = win.windowScene.screen.nativeScale;
        if (scale <= 0.0) {
            scale = win.windowScene.screen.scale;
        }
    }
    if (scale <= 0.0 && gAcsbActiveScene && gAcsbActiveScene.screen) {
        scale = gAcsbActiveScene.screen.nativeScale;
        if (scale <= 0.0) {
            scale = gAcsbActiveScene.screen.scale;
        }
    }
    if (scale <= 0.0) {
        scale = [UIScreen mainScreen].nativeScale;
    }
    return (scale > 0.0) ? scale : 2.0;
}

// F50: Synchronize CAMetalLayer contentsScale & drawableSize when DisplayServerIOS / Metal views
// were instantiated before `UIWindowScene` attachment (when drawableSize defaulted to 0x0) and
// unpause Godot's CADisplayLink (`startRendering` / `startAnimation`) if scene was already active.
static void _acsbSyncMetalDrawableAndRenderLoop(UIView *view) {
    if (!view || !view.window) {
        return;
    }
    CGFloat scale = _acsbEffectiveNativeScale(view.window);
    if (view.contentScaleFactor <= 0.0) {
        view.contentScaleFactor = scale;
    }
    CALayer *layer = view.layer;
    Class metalLayerCls = NSClassFromString(@"CAMetalLayer");
    if (layer && metalLayerCls && [layer isKindOfClass:metalLayerCls]) {
        if (layer.contentsScale <= 0.0) {
            layer.contentsScale = scale;
        } else {
            scale = layer.contentsScale;
        }
        @try {
            id rawDraw = [layer valueForKey:@"drawableSize"];
            if ([rawDraw isKindOfClass:[NSValue class]]) {
                CGSize curDraw = [(NSValue *)rawDraw CGSizeValue];
                CGRect b = view.bounds;
                if ((curDraw.width <= 1.0 || curDraw.height <= 1.0) &&
                    b.size.width > 1.0 && b.size.height > 1.0) {
                    CGSize targetDraw = CGSizeMake(b.size.width * scale, b.size.height * scale);
                    [layer setValue:[NSValue valueWithCGSize:targetDraw] forKey:@"drawableSize"];
                }
            }
        } @catch (__unused NSException *exc) {
        }
    }
    if (_acsbIsGodotView(view)) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
        SEL startRenderSel = NSSelectorFromString(@"startRendering");
        SEL startAnimSel = NSSelectorFromString(@"startAnimation");
        if ([view respondsToSelector:startRenderSel]) {
            [view performSelector:startRenderSel];
        } else if ([view respondsToSelector:startAnimSel]) {
            [view performSelector:startAnimSel];
        }
#pragma clang diagnostic pop
    }
}

static BOOL _acsbIsFullBleedCandidateView(UIView *sub) {
    if (!sub) {
        return NO;
    }
    NSString *clsName = NSStringFromClass([sub class]) ?: @"";
    if ([clsName containsString:@"KeyboardInput"]) {
        return NO;
    }
    Class wkCls = NSClassFromString(@"WKWebView");
    if (wkCls && [sub isKindOfClass:wkCls]) {
        return YES;
    }
    if ([clsName containsString:@"WKWebView"] || _acsbIsMetalOrGameView(sub)) {
        return YES;
    }
    // F42: wry-0.53.5 hardcodes UIViewAutoresizing::from_bits(31) (missing FlexibleBottomMargin=32),
    // causing WKWebView to shrink into a small strip at the bottom when window grows to full screen.
    if (sub.autoresizingMask == (UIViewAutoresizing)31) {
        return YES;
    }
    return NO;
}

static void _acsbSyncFullBleedSubviewsDepth(UIView *rootView, int depth) {
    if (!rootView || !rootView.window || depth > 3) {
        return;
    }
    if (_acsbIsWinitManagedView(rootView)) {
        [rootView setNeedsLayout];
        return;
    }
    CGRect bounds = rootView.bounds;
    if (bounds.size.width <= 0.0 || bounds.size.height <= 0.0) {
        return;
    }
    rootView.autoresizingMask = (UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight);
    if (_acsbIsMetalOrGameView(rootView)) {
        rootView.userInteractionEnabled = YES;
        rootView.multipleTouchEnabled = YES;
        [rootView setNeedsLayout];
        if (rootView.window != nil) {
            [rootView layoutIfNeeded];
        }
        if (rootView.layer) {
            rootView.layer.frame = bounds;
        }
        _acsbSyncMetalDrawableAndRenderLoop(rootView);
    }
    NSArray<UIView *> *subviews = [rootView.subviews copy];
    for (UIView *sub in subviews) {
        if (_acsbIsWinitManagedView(sub)) {
            continue;
        }
        if (!_acsbIsFullBleedCandidateView(sub)) {
            if (depth < 2 && sub.subviews.count > 0) {
                _acsbSyncFullBleedSubviewsDepth(sub, depth + 1);
            }
            continue;
        }
        sub.autoresizingMask = (UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight);
        CGRect cur = sub.frame;
        if (cur.origin.x != bounds.origin.x || cur.origin.y != bounds.origin.y ||
            cur.size.width != bounds.size.width || cur.size.height != bounds.size.height) {
            sub.frame = bounds;
        }
        NSString *clsName = NSStringFromClass([sub class]) ?: @"";
        Class wkCls = NSClassFromString(@"WKWebView");
        BOOL isWebView = (wkCls && [sub isKindOfClass:wkCls]) || [clsName containsString:@"WKWebView"];
        if (isWebView && [sub respondsToSelector:@selector(scrollView)]) {
            id svObj = [sub performSelector:@selector(scrollView)];
            if ([svObj isKindOfClass:[UIScrollView class]]) {
                UIScrollView *sv = (UIScrollView *)svObj;
                if ([sv respondsToSelector:@selector(setContentInsetAdjustmentBehavior:)]) {
                    sv.contentInsetAdjustmentBehavior = UIScrollViewContentInsetAdjustmentAutomatic;
                }
            }
        }
        [sub setNeedsLayout];
        if (sub.window != nil) {
            [sub layoutIfNeeded];
        }
        if (_acsbIsMetalOrGameView(sub)) {
            sub.userInteractionEnabled = YES;
            sub.multipleTouchEnabled = YES;
            if (sub.layer) {
                sub.layer.frame = sub.bounds;
            }
            _acsbSyncMetalDrawableAndRenderLoop(sub);
        }
        if (depth < 2 && sub.subviews.count > 0) {
            _acsbSyncFullBleedSubviewsDepth(sub, depth + 1);
        }
    }
}

static void _acsbSyncFullBleedSubviews(UIView *rootView) {
    if (!rootView || !rootView.window) {
        return;
    }
    _acsbSyncFullBleedSubviewsDepth(rootView, 0);
}

static void _acsbNotifyActiveOnceIfForeground(UIWindow *win) {
    if (!win || !gAcsbActiveScene) {
        return;
    }
    if (gAcsbActiveScene.activationState != UISceneActivationStateForegroundActive) {
        return;
    }
    if (objc_getAssociatedObject(win, &kAcsbDidNotifyActiveKey) != nil) {
        return;
    }
    objc_setAssociatedObject(win, &kAcsbDidNotifyActiveKey, @YES, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    __weak UIWindow *weakWin = win;
    dispatch_async(dispatch_get_main_queue(), ^{
        UIWindow *strongWin = weakWin;
        if (!strongWin || strongWin == gAcsbFallbackWindow) {
            return;
        }
        if (strongWin.rootViewController && strongWin.rootViewController.isViewLoaded) {
            _acsbSyncFullBleedSubviews(strongWin.rootViewController.view);
        }
        UIApplication *app = [UIApplication sharedApplication];
        id<UIApplicationDelegate> appDel = app.delegate;
        if (appDel && [appDel respondsToSelector:@selector(applicationDidBecomeActive:)]) {
            [appDel applicationDidBecomeActive:app];
        }
    });
}

static void _acsbScheduleFullBleedSync(UIWindow *win) {
    if (!win || win == gAcsbFallbackWindow || _acsbIsInternalSystemWindow(win) || _acsbIsWinitManagedWindow(win)) {
        return;
    }
    __weak UIWindow *weakWin = win;
    int64_t delaysMs[2] = {50, 250};
    for (int i = 0; i < 2; i++) {
        dispatch_after(
            dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delaysMs[i] * NSEC_PER_MSEC)),
            dispatch_get_main_queue(),
            ^{
                UIWindow *strongWin = weakWin;
                if (strongWin && strongWin != gAcsbFallbackWindow &&
                    !_acsbIsInternalSystemWindow(strongWin) &&
                    !_acsbIsWinitManagedWindow(strongWin) &&
                    strongWin.rootViewController &&
                    strongWin.rootViewController.isViewLoaded &&
                    strongWin.rootViewController.view.window == strongWin) {
                    _acsbSyncFullBleedSubviews(strongWin.rootViewController.view);
                }
            }
        );
    }
    dispatch_after(
        dispatch_time(DISPATCH_TIME_NOW, (int64_t)(750 * NSEC_PER_MSEC)),
        dispatch_get_main_queue(),
        ^{
            UIWindow *strongWin = weakWin;
            if (strongWin && strongWin != gAcsbFallbackWindow &&
                !_acsbIsInternalSystemWindow(strongWin) &&
                !_acsbIsWinitManagedWindow(strongWin) &&
                strongWin.rootViewController &&
                strongWin.rootViewController.isViewLoaded &&
                strongWin.rootViewController.view.window == strongWin) {
                _acsbSyncFullBleedSubviews(strongWin.rootViewController.view);
            }
        }
    );
}

static void _acsbAdoptRealWindow(UIWindow *win) {
    if (!win || gAcsbInAdopt || win == gAcsbFallbackWindow || _acsbIsInternalSystemWindow(win)) {
        return;
    }
    if (!gAcsbTrackedWindows) {
        gAcsbTrackedWindows = [NSHashTable weakObjectsHashTable];
    }
    [gAcsbTrackedWindows addObject:win];

    UIWindowScene *windowScene = gAcsbActiveScene;
    if (!windowScene) {
        return;
    }
    gAcsbInAdopt = YES;
    if (win.windowScene != windowScene) {
        win.windowScene = windowScene;
    }
    CGRect bounds = windowScene.coordinateSpace.bounds;
    if (bounds.size.width > 0.0 && bounds.size.height > 0.0) {
        CGRect cur = win.frame;
        if (cur.origin.x != bounds.origin.x || cur.origin.y != bounds.origin.y ||
            cur.size.width != bounds.size.width || cur.size.height != bounds.size.height) {
            win.frame = bounds;
        }
        UIViewController *rvc = win.rootViewController;
        if (rvc && rvc.isViewLoaded) {
            UIView *rv = rvc.view;
            if (rv && rv.window == win) {
                if (_acsbIsWinitManagedWindow(win) || _acsbIsWinitManagedView(rv)) {
                    CGRect rvCur = rv.frame;
                    if (rvCur.origin.x != bounds.origin.x || rvCur.origin.y != bounds.origin.y ||
                        rvCur.size.width != bounds.size.width || rvCur.size.height != bounds.size.height) {
                        rv.frame = bounds;
                    }
                    [rv setNeedsLayout];
                } else {
                    rv.frame = bounds;
                    [rv setNeedsLayout];
                    [rv layoutIfNeeded];
                    _acsbSyncFullBleedSubviews(rv);
                }
            }
        }
    }
    UIWindow *fb = gAcsbFallbackWindow;
    if (fb && fb != win) {
        fb.hidden = YES;
        fb.windowScene = nil;
        gAcsbFallbackWindow = nil;
    }
    __AppleCrossSceneBridgeDelegate *del = gAcsbActiveDelegate;
    if (del) {
        if (!del.window || del.window == fb) {
            del.window = win;
        }
        // F50: Always clear `_acsbCreatedFallbackWindow` once a real window has been adopted so
        // subsequent scene lifecycle events never mistake the real window (e.g. Godot DisplayServerIOS)
        // for a synthetic fallback window and hide/detach it!
        if (del.window != fb) {
            [del _acsbClearFallbackFlag];
        }
    }
    gAcsbInAdopt = NO;
    _acsbScheduleFullBleedSync(win);
    _acsbNotifyActiveOnceIfForeground(win);
}

@implementation UIView (__AppleCrossSceneBridgeFullBleed)

- (void)_acsb_didAddSubview:(UIView *)subview {
    [self _acsb_didAddSubview:subview];
    if (!subview || !gAcsbActiveScene) {
        return;
    }
    UIWindow *win = self.window;
    if (!win || win == gAcsbFallbackWindow || _acsbIsInternalSystemWindow(win) || _acsbIsWinitManagedWindow(win)) {
        return;
    }
    if (_acsbIsWinitManagedView(subview)) {
        return;
    }
    if (_acsbIsFullBleedCandidateView(subview)) {
        _acsbSyncFullBleedSubviews(self);
        __weak UIView *weakSelf = self;
        dispatch_async(dispatch_get_main_queue(), ^{
            UIView *strongSelf = weakSelf;
            if (strongSelf && strongSelf.window) {
                _acsbSyncFullBleedSubviews(strongSelf);
            }
        });
    }
}

@end

@implementation UIWindow (__AppleCrossSceneBridgeSwizzle)

- (void)_acsb_makeKeyAndVisible {
    _acsbAdoptRealWindow(self);
    [self _acsb_makeKeyAndVisible];
    if (!_acsbIsInternalSystemWindow(self) && self != gAcsbFallbackWindow &&
        !_acsbIsWinitManagedWindow(self) &&
        self.rootViewController &&
        self.rootViewController.isViewLoaded &&
        self.rootViewController.view.window == self) {
        _acsbSyncFullBleedSubviews(self.rootViewController.view);
    }
}

- (void)_acsb_setHidden:(BOOL)hidden {
    if (!hidden && !_acsbIsInternalSystemWindow(self)) {
        _acsbAdoptRealWindow(self);
    }
    [self _acsb_setHidden:hidden];
}

@end

@implementation __AppleCrossSceneBridgeDelegate {
    BOOL _acsbObservingWindows;
    BOOL _acsbCreatedFallbackWindow;
}

- (void)_acsbClearFallbackFlag {
    _acsbCreatedFallbackWindow = NO;
}

+ (void)load {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        gAcsbTrackedWindows = [NSHashTable weakObjectsHashTable];
        Class cls = [UIWindow class];
        Method m1 = class_getInstanceMethod(cls, @selector(makeKeyAndVisible));
        Method m2 = class_getInstanceMethod(cls, @selector(_acsb_makeKeyAndVisible));
        if (m1 && m2) {
            method_exchangeImplementations(m1, m2);
        }
        Method h1 = class_getInstanceMethod(cls, @selector(setHidden:));
        Method h2 = class_getInstanceMethod(cls, @selector(_acsb_setHidden:));
        if (h1 && h2) {
            method_exchangeImplementations(h1, h2);
        }
        Class viewCls = [UIView class];
        Method v1 = class_getInstanceMethod(viewCls, @selector(didAddSubview:));
        Method v2 = class_getInstanceMethod(viewCls, @selector(_acsb_didAddSubview:));
        if (v1 && v2) {
            method_exchangeImplementations(v1, v2);
        }
    });
}

- (void)_acsbBindWindow:(UIWindow *)win toScene:(UIWindowScene *)windowScene {
    if (!win || !windowScene) {
        return;
    }
    if (win == gAcsbFallbackWindow) {
        return;
    }
    UIWindow *prevFallback = _acsbCreatedFallbackWindow ? (gAcsbFallbackWindow ?: self.window) : gAcsbFallbackWindow;
    if (prevFallback && prevFallback != win) {
        prevFallback.hidden = YES;
        prevFallback.windowScene = nil;
    }
    _acsbCreatedFallbackWindow = NO;
    gAcsbFallbackWindow = nil;
    _acsbAdoptRealWindow(win);
    if (!self.window || self.window == prevFallback) {
        self.window = win;
    }
    [win makeKeyAndVisible];
}

- (BOOL)_acsbAttachWindowsToScene:(UIWindowScene *)windowScene {
    if (!windowScene) {
        return NO;
    }
    gAcsbActiveScene = windowScene;
    gAcsbActiveDelegate = self;
    BOOL adopted = NO;
    UIApplication *app = [UIApplication sharedApplication];
    id<UIApplicationDelegate> appDel = app.delegate;
    if (appDel && [appDel respondsToSelector:@selector(window)]) {
        UIWindow *delWin = [appDel window];
        if (delWin && delWin != gAcsbFallbackWindow) {
            [self _acsbBindWindow:delWin toScene:windowScene];
            adopted = YES;
        }
    }
    if (gAcsbTrackedWindows) {
        NSArray<UIWindow *> *tracked = [gAcsbTrackedWindows allObjects];
        for (UIWindow *w in tracked) {
            if (w && w != gAcsbFallbackWindow && !_acsbIsInternalSystemWindow(w)) {
                [self _acsbBindWindow:w toScene:windowScene];
                adopted = YES;
            }
        }
    }
    NSArray<UIWindow *> *allWindows = app.windows;
    for (UIWindow *w in allWindows) {
        if (w == gAcsbFallbackWindow || _acsbIsInternalSystemWindow(w) || (w == self.window && _acsbCreatedFallbackWindow)) {
            continue;
        }
        if (w.windowScene == nil || w.windowScene == windowScene) {
            [self _acsbBindWindow:w toScene:windowScene];
            adopted = YES;
        }
    }
    if (self.window && !_acsbCreatedFallbackWindow && self.window != gAcsbFallbackWindow) {
        [self _acsbBindWindow:self.window toScene:windowScene];
        adopted = YES;
    }
    return adopted;
}

- (void)_acsbEnsureFallbackWindowIfNeeded:(UIWindowScene *)windowScene {
    if (!windowScene) {
        return;
    }
    if ([self _acsbAttachWindowsToScene:windowScene]) {
        return;
    }
    if (self.window && !_acsbCreatedFallbackWindow) {
        [self _acsbBindWindow:self.window toScene:windowScene];
        return;
    }
    if (gAcsbFallbackWindow) {
        return;
    }
    UIWindow *fallback = [[UIWindow alloc] initWithWindowScene:windowScene];
    CGRect bounds = windowScene.coordinateSpace.bounds;
    if (bounds.size.width > 0.0 && bounds.size.height > 0.0) {
        fallback.frame = bounds;
    }
    // F50: Keep synthetic fallback window completely transparent, non-interactive, and below
    // UIWindowLevelNormal so late-attaching game/engine windows (Godot 4 DisplayServerIOS) are
    // never occluded by an opaque black layer.
    fallback.backgroundColor = [UIColor clearColor];
    fallback.opaque = NO;
    fallback.userInteractionEnabled = NO;
    fallback.windowLevel = UIWindowLevelNormal - 1.0;
    UIViewController *fbVc = [[UIViewController alloc] init];
    fbVc.view.backgroundColor = [UIColor clearColor];
    fbVc.view.opaque = NO;
    fbVc.view.userInteractionEnabled = NO;
    fallback.rootViewController = fbVc;
    self.window = fallback;
    _acsbCreatedFallbackWindow = YES;
    gAcsbFallbackWindow = fallback;
    [fallback makeKeyAndVisible];
}

- (void)_acsbWindowDidBecomeVisible:(NSNotification *)note {
    UIWindowScene *ws = self.activeScene ?: gAcsbActiveScene;
    if (!ws) {
        return;
    }
    id obj = note.object;
    if ([obj isKindOfClass:[UIWindow class]]) {
        UIWindow *win = (UIWindow *)obj;
        if (win == gAcsbFallbackWindow || _acsbIsInternalSystemWindow(win)) {
            return;
        }
        if (win.windowScene == nil || _acsbCreatedFallbackWindow || win.windowScene != ws) {
            [self _acsbBindWindow:win toScene:ws];
        }
    }
}

- (void)scene:(UIScene *)scene
    willConnectToSession:(UISceneSession *)session
                 options:(UISceneConnectionOptions *)connectionOptions {
    (void)session;
    (void)connectionOptions;
    if (![scene isKindOfClass:[UIWindowScene class]]) {
        return;
    }
    UIWindowScene *windowScene = (UIWindowScene *)scene;
    self.activeScene = windowScene;
    gAcsbActiveScene = windowScene;
    gAcsbActiveDelegate = self;
    if (!_acsbObservingWindows) {
        _acsbObservingWindows = YES;
        [[NSNotificationCenter defaultCenter] addObserver:self
                                                 selector:@selector(_acsbWindowDidBecomeVisible:)
                                                     name:UIWindowDidBecomeVisibleNotification
                                                   object:nil];
    }
    [self _acsbAttachWindowsToScene:windowScene];
    __weak __AppleCrossSceneBridgeDelegate *weakSelf = self;
    __weak UIWindowScene *weakScene = windowScene;
    dispatch_async(dispatch_get_main_queue(), ^{
        __AppleCrossSceneBridgeDelegate *strongSelf = weakSelf;
        UIWindowScene *strongScene = weakScene;
        if (strongSelf && strongScene) {
            [strongSelf _acsbAttachWindowsToScene:strongScene];
        }
    });
    int64_t retryDelaysMs[3] = {120, 400, 800};
    for (int i = 0; i < 3; i++) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(retryDelaysMs[i] * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
            __AppleCrossSceneBridgeDelegate *strongSelf = weakSelf;
            UIWindowScene *strongScene = weakScene;
            if (strongSelf && strongScene) {
                [strongSelf _acsbAttachWindowsToScene:strongScene];
            }
        });
    }
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1200 * NSEC_PER_MSEC)), dispatch_get_main_queue(), ^{
        __AppleCrossSceneBridgeDelegate *strongSelf = weakSelf;
        UIWindowScene *strongScene = weakScene;
        if (strongSelf && strongScene) {
            [strongSelf _acsbEnsureFallbackWindowIfNeeded:strongScene];
        }
    });
}

- (void)sceneDidDisconnect:(UIScene *)scene {
    (void)scene;
    if (gAcsbActiveScene == scene) {
        gAcsbActiveScene = nil;
    }
    if (_acsbObservingWindows) {
        _acsbObservingWindows = NO;
        [[NSNotificationCenter defaultCenter] removeObserver:self
                                                        name:UIWindowDidBecomeVisibleNotification
                                                      object:nil];
    }
}

- (void)sceneDidBecomeActive:(UIScene *)scene {
    if ([scene isKindOfClass:[UIWindowScene class]]) {
        UIWindowScene *ws = (UIWindowScene *)scene;
        self.activeScene = ws;
        gAcsbActiveScene = ws;
        gAcsbActiveDelegate = self;
        [self _acsbAttachWindowsToScene:ws];
    }
    UIApplication *app = [UIApplication sharedApplication];
    id<UIApplicationDelegate> appDel = app.delegate;
    if (appDel && [appDel respondsToSelector:@selector(applicationDidBecomeActive:)]) {
        [appDel applicationDidBecomeActive:app];
    }
}

// P5 Power Fix: Recursively pause/resume CADisplayLink & MTKView/GDTView/GodotView render loops
// when entering background (`0 Hz` background GPU submissions, preventing battery drain & 0xdead10cc/GPU kills)!
static void _acsbSetViewTreeRenderPaused(UIView *root, BOOL paused) {
    if (!root) {
        return;
    }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
    if (_acsbIsGodotView(root)) {
        SEL selPrimary = NSSelectorFromString(paused ? @"stopRendering" : @"startRendering");
        SEL selAlt = NSSelectorFromString(paused ? @"stopAnimation" : @"startAnimation");
        if ([root respondsToSelector:selPrimary]) {
            [root performSelector:selPrimary];
        } else if ([root respondsToSelector:selAlt]) {
            [root performSelector:selAlt];
        }
    }
    Class mtkCls = NSClassFromString(@"MTKView");
    if (mtkCls && [root isKindOfClass:mtkCls]) {
        @try {
            [root setValue:@(paused) forKey:@"paused"];
        } @catch (__unused NSException *exc) {
        }
    }
#pragma clang diagnostic pop
    for (UIView *child in [root.subviews copy]) {
        _acsbSetViewTreeRenderPaused(child, paused);
    }
}

- (void)sceneWillResignActive:(UIScene *)scene {
    (void)scene;
    if (self.window) {
        _acsbSetViewTreeRenderPaused(self.window, YES);
    }
    UIApplication *app = [UIApplication sharedApplication];
    id<UIApplicationDelegate> appDel = app.delegate;
    if (appDel && [appDel respondsToSelector:@selector(applicationWillResignActive:)]) {
        [appDel applicationWillResignActive:app];
    }
}

- (void)sceneWillEnterForeground:(UIScene *)scene {
    (void)scene;
    UIApplication *app = [UIApplication sharedApplication];
    id<UIApplicationDelegate> appDel = app.delegate;
    if (appDel && [appDel respondsToSelector:@selector(applicationWillEnterForeground:)]) {
        [appDel applicationWillEnterForeground:app];
    }
    if (self.window) {
        _acsbSetViewTreeRenderPaused(self.window, NO);
    }
}

- (void)sceneDidEnterBackground:(UIScene *)scene {
    (void)scene;
    if (self.window) {
        _acsbSetViewTreeRenderPaused(self.window, YES);
    }
    UIApplication *app = [UIApplication sharedApplication];
    id<UIApplicationDelegate> appDel = app.delegate;
    if (appDel && [appDel respondsToSelector:@selector(applicationDidEnterBackground:)]) {
        [appDel applicationDidEnterBackground:app];
    }
}

@end

#pragma clang diagnostic pop
"""


def compile_ios_scene_bridge_artifacts(
    *,
    sdk_path: Path,
    is_sim: bool,
    deployment_target: str,
    clang_wrapper: Path,
    out_dir: Path,
    env: Mapping[str, str] | None = None,
) -> tuple[Path | None, Path | None]:
    """Precompile iOS scene bridge `.o` and `.dylib` if real UIKit headers are present.

    Gracefully returns `(None, None)` on stub SDKs lacking `UIKit.framework/Headers/UIKit.h`
    or when the host compiler is unavailable (e.g. unit test mocks).
    """
    uikit_hdr = sdk_path / "System" / "Library" / "Frameworks" / "UIKit.framework" / "Headers" / "UIKit.h"
    if not uikit_hdr.is_file() or not clang_wrapper.is_file():
        return None, None

    out_dir.mkdir(parents=True, exist_ok=True)
    src_m = out_dir / "apple_cross_scene_bridge.m"
    if not src_m.is_file() or src_m.read_text(encoding="utf-8", errors="replace") != IOS_SCENE_BRIDGE_OBJC_SRC:
        src_m.write_text(IOS_SCENE_BRIDGE_OBJC_SRC, encoding="utf-8", newline="\n")

    suffix = "iossim" if is_sim else "ios"
    obj_path = out_dir / f"apple_cross_scene_bridge_{suffix}.o"
    dylib_path = out_dir / f"libAppleCrossSceneBridge_{suffix}.dylib"

    child_env = dict(os.environ if env is None else env)
    child_env["APPLE_CROSS_SKIP_SCENE_BRIDGE"] = "1"
    if is_sim:
        child_env["IPHONESIMULATOR_SDKROOT"] = str(sdk_path)
    else:
        child_env["IPHONEOS_SDKROOT"] = str(sdk_path)
    child_env["IPHONEOS_DEPLOYMENT_TARGET"] = deployment_target

    try:
        res_obj = subprocess.run(
            [str(clang_wrapper), "-O2", "-fobjc-arc", "-c", str(src_m), "-o", str(obj_path)],
            env=child_env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        if res_obj.returncode != 0 or not obj_path.is_file():
            log_warn(f"Failed to compile iOS scene bridge obj ({suffix}): {(res_obj.stderr or res_obj.stdout)[-400:]}")
            obj_path.unlink(missing_ok=True)
            return None, None

        res_dy = subprocess.run(
            [
                str(clang_wrapper),
                "-O2",
                "-fobjc-arc",
                "-dynamiclib",
                "-install_name",
                BRIDGE_DYLIB_INSTALL_NAME,
                str(obj_path),
                "-framework",
                "Foundation",
                "-framework",
                "UIKit",
                "-o",
                str(dylib_path),
            ],
            env=child_env,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        if res_dy.returncode != 0 or not dylib_path.is_file():
            log_warn(f"Failed to link iOS scene bridge dylib ({suffix}): {(res_dy.stderr or res_dy.stdout)[-400:]}")
            dylib_path.unlink(missing_ok=True)
            return obj_path, None

        align_macho64_linkedit_stroff_file(dylib_path)
        return obj_path, dylib_path
    except Exception:
        return (obj_path if obj_path.is_file() else None), (dylib_path if dylib_path.is_file() else None)


def _is_custom_scene_delegate_name(name: str) -> bool:
    clean = name.strip()
    if not clean or clean in _IGNORED_SCENE_DELEGATE_EXACT:
        return False
    if clean.startswith(_IGNORED_SCENE_DELEGATE_PREFIXES):
        return False
    return bool(_SCENE_DELEGATE_TOKEN_RE.match(clean))


def _iter_thin_slices(data: bytes) -> list[bytes]:
    if len(data) < 8 or data.startswith(AR_MAGIC):
        return []
    be_magic = struct.unpack_from(">I", data, 0)[0]
    le_magic = struct.unpack_from("<I", data, 0)[0]
    if be_magic in (FAT_MAGIC, FAT_MAGIC_64) or le_magic in (FAT_MAGIC, FAT_MAGIC_64):
        fat_endian = ">" if be_magic in (FAT_MAGIC, FAT_MAGIC_64) else "<"
        is_fat64 = (be_magic == FAT_MAGIC_64) if fat_endian == ">" else (le_magic == FAT_MAGIC_64)
        _, nfat = struct.unpack_from(f"{fat_endian}II", data, 0)
        if nfat == 0 or nfat > 64:
            return []
        entry_sz = 32 if is_fat64 else 20
        header_end = 8 + nfat * entry_sz
        if header_end > len(data):
            return []
        slices: list[bytes] = []
        for idx in range(nfat):
            eoff = 8 + idx * entry_sz
            if is_fat64:
                _cpu, _sub, sl_off, sl_sz, _al, _res = struct.unpack_from(
                    f"{fat_endian}IIQQII", data, eoff
                )
            else:
                _cpu, _sub, sl_off, sl_sz, _al = struct.unpack_from(
                    f"{fat_endian}IIIII", data, eoff
                )
            if sl_off < header_end or sl_off + sl_sz > len(data):
                continue
            slices.append(data[sl_off : sl_off + sl_sz])
        return slices
    if le_magic == MH_MAGIC_64 or be_magic == MH_MAGIC_64:
        return [data]
    return []


def inspect_ios_binary_scene_profile(binary_path: str | Path) -> dict[str, Any]:
    """Inspect a thin or fat 64-bit iOS Mach-O binary for UIKit/SwiftUI/SceneDelegate profile."""
    profile: dict[str, Any] = {
        "is_macho": False,
        "links_uikit": False,
        "links_swiftui": False,
        "links_webkit": False,
        "has_bridge_class": False,
        "has_custom_scene_delegate": False,
        "custom_scene_delegate_names": [],
    }
    p = Path(binary_path)
    if p.is_symlink() or not p.is_file():
        return profile
    try:
        data = p.read_bytes()
    except OSError:
        return profile

    slices = _iter_thin_slices(data)
    if not slices:
        return profile

    custom_names: set[str] = set()
    for sl in slices:
        if len(sl) < 32:
            continue
        raw_le = struct.unpack_from("<I", sl, 0)[0]
        raw_be = struct.unpack_from(">I", sl, 0)[0]
        if raw_le == MH_MAGIC_64:
            endian = "<"
        elif raw_be == MH_MAGIC_64:
            endian = ">"
        else:
            continue

        profile["is_macho"] = True
        _magic, _cpu, _sub, _ft, ncmds, sizeofcmds, _flags, _res = struct.unpack_from(
            f"{endian}IIIIIIII", sl, 0
        )
        cmds_end = min(32 + sizeofcmds, len(sl))
        pos = 32
        str_off = 0
        str_sz = 0
        objc_classname_spans: list[tuple[int, int]] = []

        for _ in range(ncmds):
            if pos + 8 > cmds_end:
                break
            cmd, cmdsize = struct.unpack_from(f"{endian}II", sl, pos)
            if cmdsize < 8 or pos + cmdsize > cmds_end:
                break

            if cmd in _DYLIB_LOAD_CMDS and cmdsize >= 24:
                name_off = struct.unpack_from(f"{endian}I", sl, pos + 8)[0]
                if 8 <= name_off < cmdsize:
                    raw_s = sl[pos + name_off : pos + cmdsize].split(b"\x00", 1)[0]
                    dep_path = raw_s.decode("utf-8", errors="replace")
                    if "UIKit.framework/" in dep_path or dep_path.endswith("/UIKit"):
                        profile["links_uikit"] = True
                    if "SwiftUI.framework/" in dep_path or dep_path.endswith("/SwiftUI"):
                        profile["links_swiftui"] = True
                    if "WebKit.framework/" in dep_path or dep_path.endswith("/WebKit"):
                        profile["links_webkit"] = True
                    if BRIDGE_DYLIB_BASENAME in dep_path:
                        profile["has_bridge_class"] = True

            elif cmd == LC_SYMTAB and cmdsize >= 24:
                _symoff, _nsyms, str_off, str_sz = struct.unpack_from(
                    f"{endian}IIII", sl, pos + 8
                )

            elif cmd == LC_SEGMENT_64 and cmdsize >= 72:
                nsects = struct.unpack_from(f"{endian}I", sl, pos + 64)[0]
                sec_pos = pos + 72
                for _sidx in range(nsects):
                    if sec_pos + 80 > pos + cmdsize:
                        break
                    sectname_raw, _segname_raw, _addr, sec_size, sec_off = struct.unpack_from(
                        f"{endian}16s16sQQI", sl, sec_pos
                    )
                    sectname = sectname_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                    if sectname == "__objc_classname" and sec_off > 0 and sec_off + sec_size <= len(sl):
                        objc_classname_spans.append((sec_off, sec_size))
                    sec_pos += 80

            pos += cmdsize

        # 1. Inspect __TEXT,__objc_classname (survives llvm-strip -x!)
        for span_off, span_sz in objc_classname_spans:
            blob = sl[span_off : span_off + span_sz]
            for raw_tok in blob.split(b"\x00"):
                if not raw_tok:
                    continue
                tok = raw_tok.decode("utf-8", errors="ignore")
                if tok == BRIDGE_CLASS_NAME:
                    profile["has_bridge_class"] = True
                elif _is_custom_scene_delegate_name(tok):
                    custom_names.add(tok)

        # 2. Inspect LC_SYMTAB string table for _OBJC_CLASS_$_* definitions
        if str_off > 0 and str_sz > 0 and str_off + str_sz <= len(sl):
            strtab = sl[str_off : str_off + str_sz]
            if BRIDGE_CLASS_SYMBOL.encode("ascii") in strtab or BRIDGE_CLASS_NAME.encode("ascii") in strtab:
                profile["has_bridge_class"] = True
            for raw_tok in strtab.split(b"\x00"):
                if not raw_tok.startswith(b"_OBJC_CLASS_$_"):
                    continue
                cls_name = raw_tok[len(b"_OBJC_CLASS_$_") :].decode("utf-8", errors="ignore")
                if cls_name == BRIDGE_CLASS_NAME:
                    profile["has_bridge_class"] = True
                elif _is_custom_scene_delegate_name(cls_name):
                    custom_names.add(cls_name)

    if custom_names:
        profile["has_custom_scene_delegate"] = True
        profile["custom_scene_delegate_names"] = sorted(custom_names)
    return profile


def _inject_lc_load_dylib_thin(data: bytes, install_name: str) -> tuple[bytes, bool]:
    if len(data) < 32:
        return data, False
    raw_le = struct.unpack_from("<I", data, 0)[0]
    raw_be = struct.unpack_from(">I", data, 0)[0]
    if raw_le == MH_MAGIC_64:
        endian = "<"
    elif raw_be == MH_MAGIC_64:
        endian = ">"
    else:
        return data, False

    _magic, _cpu, _sub, _ft, ncmds, sizeofcmds, _flags, _res = struct.unpack_from(
        f"{endian}IIIIIIII", data, 0
    )
    cmds_start = 32
    cmds_end = cmds_start + sizeofcmds
    if cmds_end > len(data):
        raise ValueError(f"Truncated Mach-O load commands (sizeofcmds={sizeofcmds}, size={len(data)})")

    first_content_off = len(data)
    pos = cmds_start
    for idx in range(ncmds):
        if pos + 8 > cmds_end:
            raise ValueError(f"Load command #{idx} header exceeds sizeofcmds")
        cmd, cmdsize = struct.unpack_from(f"{endian}II", data, pos)
        if cmdsize < 8 or pos + cmdsize > cmds_end:
            raise ValueError(f"Invalid load command #{idx} size={cmdsize}")

        if cmd in _DYLIB_LOAD_CMDS and cmdsize >= 24:
            name_off = struct.unpack_from(f"{endian}I", data, pos + 8)[0]
            if 8 <= name_off < cmdsize:
                existing = data[pos + name_off : pos + cmdsize].split(b"\x00", 1)[0].decode(
                    "utf-8", errors="replace"
                )
                if existing == install_name:
                    aligned_bytes, aligned_changed = align_thin_macho64_linkedit_stroff(data)
                    return aligned_bytes, aligned_changed

        elif cmd == LC_SEGMENT_64 and cmdsize >= 72:
            seg_raw, _vmaddr, _vmsize, fileoff, filesize = struct.unpack_from(
                f"{endian}16sQQQQ", data, pos + 8
            )
            segname = seg_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
            if segname != "__TEXT" and filesize > 0 and fileoff > 0:
                first_content_off = min(first_content_off, fileoff)
            nsects = struct.unpack_from(f"{endian}I", data, pos + 64)[0]
            sec_pos = pos + 72
            for _sidx in range(nsects):
                if sec_pos + 80 > pos + cmdsize:
                    break
                _sectn, _segn, _addr, sec_size, sec_off, _al, _reloff, _nreloc, sec_flags = struct.unpack_from(
                    f"{endian}16s16sQQIIIII", data, sec_pos
                )
                sec_type = sec_flags & _SECTION_TYPE_MASK
                if sec_type not in _ZEROFILL_TYPES and sec_size > 0 and sec_off > 0:
                    first_content_off = min(first_content_off, sec_off)
                sec_pos += 80

        pos += cmdsize

    name_bytes = install_name.encode("utf-8") + b"\x00"
    new_cmdsize = ((24 + len(name_bytes) + 7) // 8) * 8
    pad_len = new_cmdsize - 24 - len(name_bytes)
    new_cmd = (
        struct.pack(f"{endian}IIIIII", LC_LOAD_DYLIB, new_cmdsize, 24, 2, 0x00010000, 0x00010000)
        + name_bytes
        + (b"\x00" * pad_len)
    )

    if cmds_end + new_cmdsize > first_content_off:
        raise ValueError(
            f"Insufficient Mach-O header padding for LC_LOAD_DYLIB "
            f"(need {new_cmdsize} bytes at 0x{cmds_end:x}, first content at 0x{first_content_off:x})"
        )
    if any(b != 0 for b in data[cmds_end : cmds_end + new_cmdsize]):
        raise ValueError(
            f"Non-zero bytes found in Mach-O header padding at 0x{cmds_end:x}..0x{cmds_end + new_cmdsize:x}"
        )

    buf = bytearray(data)
    buf[cmds_end : cmds_end + new_cmdsize] = new_cmd
    struct.pack_into(f"{endian}II", buf, 16, ncmds + 1, sizeofcmds + new_cmdsize)

    aligned_bytes, _ = align_thin_macho64_linkedit_stroff(bytes(buf))
    return aligned_bytes, True


def inject_lc_load_dylib(
    binary_path: str | Path,
    install_name: str = BRIDGE_DYLIB_INSTALL_NAME,
) -> bool:
    """Inject an `LC_LOAD_DYLIB` load command into a thin or fat 64-bit Mach-O binary in place."""
    p = Path(binary_path)
    if p.is_symlink() or not p.is_file():
        return False
    data = p.read_bytes()
    if len(data) < 8 or data.startswith(AR_MAGIC):
        return False

    be_magic = struct.unpack_from(">I", data, 0)[0]
    le_magic = struct.unpack_from("<I", data, 0)[0]

    changed = False
    updated_data = data

    if be_magic in (FAT_MAGIC, FAT_MAGIC_64) or le_magic in (FAT_MAGIC, FAT_MAGIC_64):
        fat_endian = ">" if be_magic in (FAT_MAGIC, FAT_MAGIC_64) else "<"
        is_fat64 = (be_magic == FAT_MAGIC_64) if fat_endian == ">" else (le_magic == FAT_MAGIC_64)
        fat_magic_val, nfat = struct.unpack_from(f"{fat_endian}II", data, 0)
        if nfat == 0 or nfat > 64:
            return False
        entry_sz = 32 if is_fat64 else 20
        header_end = 8 + nfat * entry_sz
        if header_end > len(data):
            return False

        slices: list[tuple[int, int, int, int, bytes]] = []
        for idx in range(nfat):
            eoff = 8 + idx * entry_sz
            if is_fat64:
                cpu, sub, sl_off, sl_sz, align_bits, resv = struct.unpack_from(
                    f"{fat_endian}IIQQII", data, eoff
                )
            else:
                cpu, sub, sl_off, sl_sz, align_bits = struct.unpack_from(
                    f"{fat_endian}IIIII", data, eoff
                )
                resv = 0
            if sl_off < header_end or sl_off + sl_sz > len(data):
                raise ValueError(f"Invalid fat slice #{idx} range")
            new_sl, sl_changed = _inject_lc_load_dylib_thin(data[sl_off : sl_off + sl_sz], install_name)
            if sl_changed:
                changed = True
            slices.append((cpu, sub, align_bits, resv, new_sl))

        if changed:
            out = bytearray(struct.pack(f"{fat_endian}II", fat_magic_val, nfat))
            out.extend(b"\x00" * (nfat * entry_sz))
            cursor = header_end
            new_entries: list[tuple[int, int, int, int, int, int]] = []
            for cpu, sub, align_bits, resv, sl_bytes in slices:
                safe_bits = align_bits if 0 <= align_bits <= 20 else 14
                step = 1 << safe_bits
                aligned_off = ((cursor + step - 1) // step) * step
                if aligned_off > len(out):
                    out.extend(b"\x00" * (aligned_off - len(out)))
                out.extend(sl_bytes)
                new_entries.append((cpu, sub, aligned_off, len(sl_bytes), align_bits, resv))
                cursor = aligned_off + len(sl_bytes)
            for idx, (cpu, sub, sl_off, sl_sz, align_bits, resv) in enumerate(new_entries):
                eoff = 8 + idx * entry_sz
                if is_fat64:
                    struct.pack_into(
                        f"{fat_endian}IIQQII", out, eoff, cpu, sub, sl_off, sl_sz, align_bits, resv
                    )
                else:
                    struct.pack_into(
                        f"{fat_endian}IIIII", out, eoff, cpu, sub, sl_off, sl_sz, align_bits
                    )
            updated_data = bytes(out)
    elif le_magic == MH_MAGIC_64 or be_magic == MH_MAGIC_64:
        updated_data, changed = _inject_lc_load_dylib_thin(data, install_name)
    else:
        return False

    if not changed:
        return False

    mode = p.stat().st_mode
    fd, tmp_name = tempfile.mkstemp(prefix=f".{p.name}.dylib.", dir=str(p.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(updated_data)
        if os.name != "nt":
            try:
                os.chmod(tmp_path, mode)
            except OSError:
                pass
        os.replace(tmp_path, p)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return True

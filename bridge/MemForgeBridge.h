#pragma once

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

/// Objective-C++ bridge exposing MemForgeRuntime + McpServer to SwiftUI/UIKit Overlay.
@interface MemForgeBridge : NSObject

@property (class, readonly) MemForgeBridge *shared;

/// Lifecycle & MCP Server Status
- (void)boot;
- (NSString *)mcpEndpointURL;
- (NSString *)mcpAuthToken;
- (BOOL)isMcpRunning;
- (BOOL)allowLAN;
- (void)setAllowLAN:(BOOL)allow;
- (BOOL)requireWriteConfirmation;
- (void)setRequireWriteConfirmation:(BOOL)require;

/// Process & Engine Info
- (NSString *)bundleIdentifier;
- (NSString *)detectedEngineName;
- (NSString *)activeWriteMethod;
- (void)setWriteMethod:(NSString *)method;
- (BOOL)isStealthEnabled;
- (void)setStealthEnabledAll:(BOOL)enabled;
- (double)speedMultiplier;
- (void)setSpeedMultiplier:(double)multiplier;

/// Scanner & Memory (iGameGod / GameGuardian full workflow)
- (NSInteger)firstScanValue:(NSString *)value type:(NSString *)type mode:(NSString *)mode
    NS_SWIFT_NAME(firstScanValue(_:type:mode:));
- (NSInteger)firstScanValue:(NSString *)value maxValue:(NSString *)maxValue type:(NSString *)type mode:(NSString *)mode
    NS_SWIFT_NAME(firstScanValue(_:maxValue:type:mode:));
- (NSInteger)nextScanValue:(NSString *)value type:(NSString *)type mode:(NSString *)mode
    NS_SWIFT_NAME(nextScanValue(_:type:mode:));
- (NSDictionary<NSString *, id> *)firstScanAuto:(NSString *)value
    NS_SWIFT_NAME(firstScanAuto(_:));
- (void)resetScan NS_SWIFT_NAME(resetScan());
- (NSInteger)scanResultCount NS_SWIFT_NAME(scanResultCount());
- (NSString *)activeScanType NS_SWIFT_NAME(activeScanType());
/// Each dictionary contains: address, moduleOffset, type, scanValue, liveValue, hex, frozen (NSNumber BOOL),
/// freezeMode, favorite (NSNumber BOOL), label.
- (NSArray<NSDictionary<NSString *, id> *> *)scanResultsOffset:(NSInteger)offset limit:(NSInteger)limit
    NS_SWIFT_NAME(scanResultsOffset(_:limit:));

/// Single & Batch Value Editing
- (BOOL)writeValue:(NSString *)value type:(NSString *)type atAddressHex:(NSString *)addrHex error:(NSError * _Nullable * _Nullable)error;
- (NSInteger)batchWriteAddresses:(NSArray<NSString *> *)addressesHex value:(NSString *)value type:(NSString *)type
    NS_SWIFT_NAME(batchWriteAddresses(_:value:type:));
- (NSString *)readLiveValueAtAddressHex:(NSString *)addrHex type:(NSString *)type
    NS_SWIFT_NAME(readLiveValue(atAddressHex:type:));
- (NSString *)readHexDumpAtAddressHex:(NSString *)addrHex length:(NSInteger)length
    NS_SWIFT_NAME(readHexDump(atAddressHex:length:));
- (BOOL)undoLastWrite NS_SWIFT_NAME(undoLastWrite());

/// Freeze Engine (=, >=, <=)
- (BOOL)setFreezeAtAddressHex:(NSString *)addrHex
                        value:(NSString *)value
                         type:(NSString *)type
                         mode:(NSString *)mode
                        label:(NSString *)label
                      enabled:(BOOL)enabled
    NS_SWIFT_NAME(setFreeze(addressHex:value:type:mode:label:enabled:));
- (BOOL)removeFreezeAtAddressHex:(NSString *)addrHex
    NS_SWIFT_NAME(removeFreeze(addressHex:));
- (void)unfreezeAll NS_SWIFT_NAME(unfreezeAll());
- (BOOL)isAddressFrozen:(NSString *)addrHex
    NS_SWIFT_NAME(isAddressFrozen(_:));
- (NSInteger)activeFreezeCount NS_SWIFT_NAME(activeFreezeCount());

/// Favorites / Saved Addresses (persisted per app in <Documents>/MemForge/favorites.json)
- (BOOL)addFavoriteAddressHex:(NSString *)addrHex
                        label:(NSString *)label
                         type:(NSString *)type
                        value:(NSString *)value
                       freeze:(BOOL)freeze
                   freezeMode:(NSString *)freezeMode
    NS_SWIFT_NAME(addFavorite(addressHex:label:type:value:freeze:freezeMode:));
- (BOOL)removeFavoriteAddressHex:(NSString *)addrHex
    NS_SWIFT_NAME(removeFavorite(addressHex:));
- (void)clearFavorites NS_SWIFT_NAME(clearFavorites());
- (NSArray<NSDictionary<NSString *, id> *> *)listFavorites
    NS_SWIFT_NAME(listFavorites());

/// IL2CPP & Dump Browser
- (BOOL)isIl2CppAvailable;
- (NSDictionary<NSString *, id> *)runIl2CppDump;
- (NSArray<NSDictionary<NSString *, id> *> *)searchIl2CppDump:(NSString *)query;

/// Lua Scripting
- (NSArray<NSDictionary<NSString *, id> *> *)listLuaScripts;
- (NSString *)getLuaScript:(NSString *)name;
- (BOOL)saveLuaScript:(NSString *)name code:(NSString *)code;
- (NSString *)runLuaCode:(NSString *)code name:(NSString *)name;
- (NSDictionary<NSString *, id> *)luaRunStatus:(NSString *)runId;
- (NSArray<NSString *> *)luaRunLogs:(NSString *)runId;
- (void)stopLuaRun:(NSString *)runId;

/// Declarative Mod-Menu & Patches
- (NSString *)exportModMenuJSON NS_SWIFT_NAME(exportModMenuJSON());
- (BOOL)importModMenuJSON:(NSString *)json NS_SWIFT_NAME(importModMenuJSON(_:));
- (NSArray<NSDictionary<NSString *, id> *> *)listMenuEntries NS_SWIFT_NAME(listMenuEntries());
- (BOOL)toggleMenuEntry:(NSString *)entryId enabled:(BOOL)enabled NS_SWIFT_NAME(toggleMenuEntry(_:enabled:));
- (BOOL)setMenuSliderValue:(double)sliderValue forEntry:(NSString *)entryId NS_SWIFT_NAME(setMenuSliderValue(_:forEntry:));
- (BOOL)triggerMenuButton:(NSString *)entryId NS_SWIFT_NAME(triggerMenuButton(_:));

/// Persistent Debug Log & Diagnostics
- (NSArray<NSString *> *)recentLogs:(NSInteger)limit NS_SWIFT_NAME(recentLogs(_:));
- (NSArray<NSString *> *)formattedLogs:(NSInteger)limit NS_SWIFT_NAME(formattedLogs(_:));
- (NSString *)debugLogFilePath NS_SWIFT_NAME(debugLogFilePath());
- (BOOL)isDebugLogFileReady NS_SWIFT_NAME(isDebugLogFileReady());
- (NSInteger)debugLogBytesWritten NS_SWIFT_NAME(debugLogBytesWritten());
- (BOOL)isDebugTraceEnabled NS_SWIFT_NAME(isDebugTraceEnabled());
- (void)setDebugTraceEnabled:(BOOL)enabled NS_SWIFT_NAME(setDebugTraceEnabled(_:));
- (NSString *)fullDebugLogText NS_SWIFT_NAME(fullDebugLogText());
- (void)clearLogs NS_SWIFT_NAME(clearLogs());
- (void)logUIEvent:(NSString *)event NS_SWIFT_NAME(logUIEvent(_:));

/// Screen Capture (PNG base64)
- (NSString *)captureScreenshotPNGBase64;

@end

NS_ASSUME_NONNULL_END

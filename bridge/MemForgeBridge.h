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

/// Scanner & Memory
- (NSInteger)firstScanValue:(NSString *)value type:(NSString *)type mode:(NSString *)mode;
- (NSInteger)nextScanValue:(NSString *)value type:(NSString *)type mode:(NSString *)mode;
/// Auto-detect scan: tries int32, float, int64, double and returns the first type
/// that produces hits. Result: @{@"count": NSNumber, @"type": NSString}.
- (NSDictionary<NSString *, id> *)firstScanAuto:(NSString *)value;
/// Current number of live scan results held by the C++ scanner (survives the
/// SwiftUI menu being closed/reopened).
- (NSInteger)scanResultCount;
- (NSArray<NSDictionary<NSString *, NSString *> *> *)scanResultsOffset:(NSInteger)offset limit:(NSInteger)limit;
- (BOOL)writeValue:(NSString *)value type:(NSString *)type atAddressHex:(NSString *)addrHex error:(NSError **)error;
- (NSString *)readHexDumpAtAddressHex:(NSString *)addrHex length:(NSInteger)length;
- (BOOL)undoLastWrite;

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
- (NSString *)exportModMenuJSON;
- (BOOL)importModMenuJSON:(NSString *)json;
- (NSArray<NSDictionary<NSString *, id> *> *)listMenuEntries;
- (BOOL)toggleMenuEntry:(NSString *)entryId enabled:(BOOL)enabled;
- (NSArray<NSString *> *)recentLogs:(NSInteger)limit;

/// Screen Capture (PNG base64) & Toast
- (NSString *)captureScreenshotPNGBase64;

@end

NS_ASSUME_NONNULL_END

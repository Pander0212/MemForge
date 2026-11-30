#pragma once

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Objective-C bridge for the iOS Dummy Test App (Gold/HP/Timer + Fake Tamper Detector).
@interface MemForgeDummyState : NSObject

@property (class, readonly) MemForgeDummyState *shared;

@property (nonatomic, assign) int32_t gold;
@property (nonatomic, assign) float hp;
@property (nonatomic, assign) float maxHP;
@property (nonatomic, assign) int32_t ammo;
@property (nonatomic, assign) double timerSeconds;
@property (nonatomic, assign) BOOL godMode;
@property (nonatomic, readonly) uint64_t vmProtectCallCount;
@property (nonatomic, readonly) uint64_t regionViolationCount;
@property (nonatomic, readonly) NSString *startupTamperStatus;
@property (nonatomic, readonly) NSArray<NSString *> *startupTamperFindings;

- (void)tick:(double)dt;
- (void)earnGold:(int32_t)amount;
- (void)takeDamage:(float)amount;
- (void)installFakeTamperDetector;
- (BOOL)pollMemoryIntegrity;
- (BOOL)runStartupTamperChecks;

@end

NS_ASSUME_NONNULL_END

// SPDX-License-Identifier: GPL-3.0-or-later

// Clean-room Apple Pencil connection state bridge for iPad and iPhone Duo.
//
// Reads host stylus attachment state and battery percentage published by ikernel
// via kern.idroid.stylus_connected / kern.idroid.stylus_battery / kern.idroid.stylus_gen.
// - In Preferences.app, when PencilSettings.bundle loads, reports the connected Android
//   stylus as a paired 2nd-generation Apple Pencil (B332) and posts PencilInfoDidChange
//   whenever host attachment or battery changes.
// - In PencilPairingAngel.app, suppresses the Bluetooth-off / disconnected Pencil banner
//   (DynamicBatteryStateController / BatteryPillViewController) while a stylus is attached.

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <stdint.h>
#include <sys/sysctl.h>

static int32_t readIdroidSysctl(const char *name, int32_t fallback) {
  int32_t val = fallback;
  size_t len = sizeof(val);
  if (sysctlbyname(name, &val, &len, NULL, 0) != 0 || len != sizeof(val)) {
    return fallback;
  }
  return val;
}

static BOOL idroidStylusConnected(void) {
  return readIdroidSysctl("kern.idroid.stylus_connected", 0) != 0;
}

static NSInteger idroidStylusBattery(void) {
  int32_t pct = readIdroidSysctl("kern.idroid.stylus_battery", -1);
  if (pct >= 1 && pct <= 100) {
    return (NSInteger)pct;
  }
  return 100;
}

static uint32_t idroidStylusGen(void) {
  return (uint32_t)readIdroidSysctl("kern.idroid.stylus_gen", 0);
}

static void postPencilInfoDidChange(void) {
  dispatch_async(dispatch_get_main_queue(), ^{
    [[NSNotificationCenter defaultCenter]
        postNotificationName:@"com.apple.pencilkit.PencilInfoDidChange"
                      object:nil];
  });
}

// ---- PencilData hooks (Preferences.app / PencilSettings.bundle) ----

typedef BOOL (*BoolGetterIMP)(id, SEL);
typedef NSInteger (*IntGetterIMP)(id, SEL);
typedef id (*ObjGetterIMP)(id, SEL);
typedef void (*VoidIMP)(id, SEL);
typedef void (*VoidIntIMP)(id, SEL, NSInteger);

static BoolGetterIMP gOrigConnected = NULL;
static BoolGetterIMP gOrigPaired = NULL;
static BoolGetterIMP gOrigIsBluetoothOn = NULL;
static IntGetterIMP gOrigType = NULL;
static IntGetterIMP gOrigBatteryPercentage = NULL;
static BoolGetterIMP gOrigCharging = NULL;
static ObjGetterIMP gOrigDisplayName = NULL;
static ObjGetterIMP gOrigName = NULL;
static ObjGetterIMP gOrigUniqueID = NULL;
static VoidIMP gOrigSynchronize = NULL;
static VoidIntIMP gOrigSynchronizeWithNewPencil = NULL;

static BOOL gPencilDataHooksInstalled = NO;
static dispatch_source_t gStylusPollTimer = NULL;
static BOOL gLastConnected = NO;
static NSInteger gLastBattery = -1;
static uint32_t gLastGen = 0;

static BOOL hook_connected(id self, SEL _cmd) {
  if (idroidStylusConnected()) return YES;
  return gOrigConnected ? gOrigConnected(self, _cmd) : NO;
}

static BOOL hook_paired(id self, SEL _cmd) {
  if (idroidStylusConnected()) return YES;
  return gOrigPaired ? gOrigPaired(self, _cmd) : NO;
}

static BOOL hook_isBluetoothOn(id self, SEL _cmd) {
  if (idroidStylusConnected()) return YES;
  return gOrigIsBluetoothOn ? gOrigIsBluetoothOn(self, _cmd) : NO;
}

static NSInteger hook_type(id self, SEL _cmd) {
  // PencilData.type == 2 corresponds to 2nd-generation Apple Pencil (B332).
  if (idroidStylusConnected()) return 2;
  return gOrigType ? gOrigType(self, _cmd) : 0;
}

static NSInteger hook_batteryPercentage(id self, SEL _cmd) {
  if (idroidStylusConnected()) return idroidStylusBattery();
  return gOrigBatteryPercentage ? gOrigBatteryPercentage(self, _cmd) : -1;
}

static BOOL hook_charging(id self, SEL _cmd) {
  if (idroidStylusConnected()) return NO;
  return gOrigCharging ? gOrigCharging(self, _cmd) : NO;
}

static id hook_displayName(id self, SEL _cmd) {
  if (idroidStylusConnected()) return @"Apple Pencil";
  return gOrigDisplayName ? gOrigDisplayName(self, _cmd) : nil;
}

static id hook_name(id self, SEL _cmd) {
  if (idroidStylusConnected()) return @"Apple Pencil";
  return gOrigName ? gOrigName(self, _cmd) : nil;
}

static id hook_uniqueID(id self, SEL _cmd) {
  if (idroidStylusConnected()) return @"idroid-apple-pencil-b332";
  return gOrigUniqueID ? gOrigUniqueID(self, _cmd) : nil;
}

static void hook_synchronize(id self, SEL _cmd) {
  if (gOrigSynchronize) gOrigSynchronize(self, _cmd);
  if (idroidStylusConnected()) postPencilInfoDidChange();
}

static void hook_synchronizeWithNewPencil(id self, SEL _cmd, NSInteger arg) {
  if (gOrigSynchronizeWithNewPencil) gOrigSynchronizeWithNewPencil(self, _cmd, arg);
  if (idroidStylusConnected()) postPencilInfoDidChange();
}

static IMP replaceInstanceMethod(Class cls, SEL sel, IMP newImp) {
  Method m = class_getInstanceMethod(cls, sel);
  if (!m) return NULL;
  return method_setImplementation(m, newImp);
}

static void startStylusPollTimerIfNeeded(void) {
  if (gStylusPollTimer) return;
  gLastConnected = idroidStylusConnected();
  gLastBattery = idroidStylusBattery();
  gLastGen = idroidStylusGen();
  dispatch_source_t timer =
      dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
  if (!timer) return;
  dispatch_source_set_timer(timer, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC), NSEC_PER_SEC,
                            200 * NSEC_PER_MSEC);
  dispatch_source_set_event_handler(timer, ^{
    BOOL conn = idroidStylusConnected();
    NSInteger bat = idroidStylusBattery();
    uint32_t gen = idroidStylusGen();
    if (conn != gLastConnected || bat != gLastBattery || gen != gLastGen) {
      gLastConnected = conn;
      gLastBattery = bat;
      gLastGen = gen;
      [[NSNotificationCenter defaultCenter]
          postNotificationName:@"com.apple.pencilkit.PencilInfoDidChange"
                        object:nil];
    }
  });
  dispatch_resume(timer);
  gStylusPollTimer = timer;
}

static void installPencilDataHooksIfLoaded(void) {
  @synchronized([NSProcessInfo class]) {
    if (gPencilDataHooksInstalled) return;
    Class cls = NSClassFromString(@"PencilData");
    if (!cls) return;

    gOrigConnected = (BoolGetterIMP)replaceInstanceMethod(cls, @selector(connected), (IMP)hook_connected);
    gOrigPaired = (BoolGetterIMP)replaceInstanceMethod(cls, @selector(paired), (IMP)hook_paired);
    gOrigIsBluetoothOn =
        (BoolGetterIMP)replaceInstanceMethod(cls, @selector(isBluetoothOn), (IMP)hook_isBluetoothOn);
    gOrigType = (IntGetterIMP)replaceInstanceMethod(cls, @selector(type), (IMP)hook_type);
    gOrigBatteryPercentage = (IntGetterIMP)replaceInstanceMethod(cls, @selector(batteryPercentage),
                                                                 (IMP)hook_batteryPercentage);
    gOrigCharging = (BoolGetterIMP)replaceInstanceMethod(cls, @selector(charging), (IMP)hook_charging);
    gOrigDisplayName = (ObjGetterIMP)replaceInstanceMethod(cls, @selector(displayName), (IMP)hook_displayName);
    gOrigName = (ObjGetterIMP)replaceInstanceMethod(cls, @selector(name), (IMP)hook_name);
    gOrigUniqueID = (ObjGetterIMP)replaceInstanceMethod(cls, @selector(uniqueID), (IMP)hook_uniqueID);
    gOrigSynchronize = (VoidIMP)replaceInstanceMethod(cls, @selector(synchronize), (IMP)hook_synchronize);
    gOrigSynchronizeWithNewPencil = (VoidIntIMP)replaceInstanceMethod(
        cls, @selector(synchronizeWithNewPencil:), (IMP)hook_synchronizeWithNewPencil);

    gPencilDataHooksInstalled = YES;
    dispatch_async(dispatch_get_main_queue(), ^{
      startStylusPollTimerIfNeeded();
      if (idroidStylusConnected()) {
        [[NSNotificationCenter defaultCenter]
            postNotificationName:@"com.apple.pencilkit.PencilInfoDidChange"
                          object:nil];
      }
    });
  }
}

// ---- BNBannerSource hook (PencilPairingAngel.app) ----

typedef BOOL (*PostPresentableIMP)(id, SEL, id, NSUInteger, NSDictionary *, NSError **);

static PostPresentableIMP gOrigPostPresentable = NULL;
static BOOL gBannerHooksInstalled = NO;

static BOOL hook_postPresentable(id self, SEL _cmd, id presentable, NSUInteger options,
                                 NSDictionary *userInfo, NSError **error) {
  if (idroidStylusConnected() && presentable != nil) {
    NSString *clsName = NSStringFromClass([presentable class]);
    if (clsName &&
        ([clsName rangeOfString:@"DynamicBatteryStateController"].location != NSNotFound ||
         [clsName rangeOfString:@"BatteryPillViewController"].location != NSNotFound)) {
      if (error) *error = nil;
      return YES;
    }
  }
  return gOrigPostPresentable ? gOrigPostPresentable(self, _cmd, presentable, options, userInfo, error) : NO;
}

static BOOL isPencilPairingAngelProcess(void) {
  NSString *bid = [[NSBundle mainBundle] bundleIdentifier];
  if ([bid isEqualToString:@"com.apple.pencil.pairing.app"]) return YES;
  NSString *pname = [[NSProcessInfo processInfo] processName];
  return [pname isEqualToString:@"PencilPairingAngel"];
}

static void installBannerHooksIfLoaded(void) {
  @synchronized([NSProcessInfo class]) {
    if (gBannerHooksInstalled) return;
    Class cls = NSClassFromString(@"BNBannerSource");
    if (!cls) return;
    SEL sel = @selector(postPresentable:options:userInfo:error:);
    if (!class_getInstanceMethod(cls, sel)) return;
    gOrigPostPresentable = (PostPresentableIMP)replaceInstanceMethod(cls, sel, (IMP)hook_postPresentable);
    gBannerHooksInstalled = YES;
  }
}

__attribute__((constructor))
static void idroidPencilInit(void) {
  @autoreleasepool {
    if (isPencilPairingAngelProcess()) {
      installBannerHooksIfLoaded();
      [[NSNotificationCenter defaultCenter]
          addObserverForName:NSBundleDidLoadNotification
                      object:nil
                       queue:nil
                  usingBlock:^(NSNotification *note) {
                    (void)note;
                    installBannerHooksIfLoaded();
                  }];
    } else {
      installPencilDataHooksIfLoaded();
      [[NSNotificationCenter defaultCenter]
          addObserverForName:NSBundleDidLoadNotification
                      object:nil
                       queue:nil
                  usingBlock:^(NSNotification *note) {
                    (void)note;
                    installPencilDataHooksIfLoaded();
                  }];
    }
  }
}

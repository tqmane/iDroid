// SPDX-License-Identifier: GPL-3.0-or-later

// The app installer: puts the apps the Android side unpacked from IPA files into iOS.
//
// The app (app/src/.../Installer.java) unpacks an IPA's Payload/ into the inbox,
// /private/var/mobile/Media/iDroidInbox/NAME (as NAME.part, renamed when whole), then writes
// a byte to the FIFO .wake there. This daemon waits on that FIFO and installs every whole
// entry of the inbox, oldest first; also when it starts, for what came while iOS was not
// running. Tracked jobs report to Android. Other senders see failures in an iOS alert.
//
// How an app is installed: iOS 27's LaunchServices registers apps only for installd, and
// installd checks the signature an app came with (an IPA's own, or none, does not pass).
// What does: the bundle goes into a bundle container of containermanagerd's, the app gets
// its data container, and a rebuild of LaunchServices' database asks installd what is
// installed: it reports the bundles of its containers, ours too, and they are registered
// as user apps. Apps encrypted by the App Store (FairPlay) are refused: nothing here can
// decrypt them. Unsigned arm64 Mach-O binaries in the bundle are given an ad-hoc code
// signature (LC_CODE_SIGNATURE), because dyld refuses unsigned code even though ikernel
// accepts any signature. The main executables among them (the app's, its extensions') are
// signed as a development signature would sign them, with a team and the entitlements
// that make TEAM.BUNDLE_ID their keychain access group: securityd refuses keychain calls
// from a client whose entitlements name no access group (errSecMissingEntitlement).
//
// It also tells the app when the Home Screen is up (SpringBoard has finished starting, its
// Apple logo boot screen gone): it writes kHomeReady, which the app watches (HomeReady.java)
// to end its boot animation. The app removes the file before it boots iOS.
#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <poll.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <notify.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

extern int proc_pidpath(int pid, void* buffer, uint32_t buffersize);
extern int proc_pidinfo(int pid, int flavor, uint64_t arg, void* buffer, int buffersize);
extern int proc_listpids(uint32_t type, uint32_t typeinfo, void* buffer, int buffersize);

#include "adhoc_sign.h"
#import "install_transaction.h"
#import "install_registration.h"
#import "network_check.h"

@interface LSApplicationWorkspace : NSObject
+ (instancetype)defaultWorkspace;
- (BOOL)openApplicationWithBundleID:(NSString *)identifier;
- (BOOL)_LSPrivateRebuildApplicationDatabasesForSystemApps:(BOOL)system internal:(BOOL)internal user:(BOOL)user;
- (BOOL)openSensitiveURL:(NSURL*)url withOptions:(NSDictionary*)options;
- (BOOL)applicationIsInstalled:(NSString*)bundleID;
@end

@interface IDroidAXServer : NSObject
+ (instancetype)server;
- (BOOL)showControlCenter:(BOOL)show;
- (BOOL)showNotificationCenter:(BOOL)show;
@end

@interface MCMContainer : NSObject
+ (instancetype)containerWithIdentifier:(NSString*)ident createIfNecessary:(BOOL)create existed:(BOOL*)existed error:(NSError**)error;
@property(readonly) NSURL* url;
@end

// CFUserNotification is marked unavailable on iOS in the SDK's headers; iOS's CoreFoundation
// has it (SpringBoard shows the alerts): the same symbol under a name of our own.
extern SInt32 displayNotice(CFTimeInterval timeout, CFOptionFlags flags, CFURLRef iconURL,
                                                  CFURLRef soundURL, CFURLRef localizationURL, CFStringRef alertHeader,
                                                  CFStringRef alertMessage, CFStringRef defaultButtonTitle)
    __asm__("_CFUserNotificationDisplayNotice");

static NSString* const kTransactions = @"/private/var/mobile/Library/iDroidInstallTransactions";
static NSString* const kInbox = @"/private/var/mobile/Media/iDroidInbox";
static NSString* const kJBApps = @"/private/var/jb/Applications";
// (Not in /var/run, which the boot makes anew: the app watches the directory.)
static const char kHomeReady[] = "/private/var/idroid/home-ready";
static pthread_mutex_t g_install_lock = PTHREAD_MUTEX_INITIALIZER;

static void registerJBApps(void);

// kHomeReady once SpringBoard says it has finished starting (written whole: the app sees it
// appear by its name).
static void watchHome(void) {
  static int token;
  notify_register_dispatch("com.apple.springboard.finishedstartup", &token,
                           dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^(int t) {
    (void)t;
    mkdir("/private/var/idroid", 0755);
    char part[sizeof kHomeReady + 5];
    snprintf(part, sizeof part, "%s.part", kHomeReady);
    int fd = open(part, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    bool written = fd >= 0 && write(fd, "1\n", 2) == 2;
    if (fd >= 0 && close(fd) != 0) written = false;
    if (!written || rename(part, kHomeReady) != 0)
      NSLog(@"%s: %s", kHomeReady, strerror(errno));
    else
      NSLog(@"the Home Screen is up");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
      @autoreleasepool { registerJBApps(); }
    });
  });
}

// An alert on the iOS screen (it does not wait for the OK).
static void alert(NSString* title, NSString* message) {
  NSLog(@"%@: %@", title, message);
  displayNotice(0, 0 /* plain alert */, NULL, NULL, NULL, (__bridge CFStringRef)title,
                                  (__bridge CFStringRef)message, CFSTR("OK"));
}

// What is wrong with the app's executable, or nil: no 64-bit ARM code, or code the App
// Store encrypted (LC_ENCRYPTION_INFO_64 with a cryptid).
static NSString* executableProblem(NSString* path) {
  NSData* d = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:nil];
  if (d.length < sizeof(struct mach_header_64)) return @"Its executable is missing.";
  const uint8_t* base = (const uint8_t*)d.bytes;
  NSMutableArray<NSNumber*>* slices = [NSMutableArray array];  // offsets of arm64 Mach-Os
  uint32_t magic = *(const uint32_t*)base;
  if (magic == FAT_CIGAM) {
    uint32_t n = OSSwapBigToHostInt32(((const struct fat_header*)base)->nfat_arch);
    const struct fat_arch* a = (const struct fat_arch*)(base + sizeof(struct fat_header));
    for (uint32_t i = 0; i < n && (const uint8_t*)(a + i + 1) <= base + d.length; ++i)
      if ((cpu_type_t)OSSwapBigToHostInt32(a[i].cputype) == CPU_TYPE_ARM64) [slices addObject:@(OSSwapBigToHostInt32(a[i].offset))];
  } else if (magic == MH_MAGIC_64 && ((const struct mach_header_64*)base)->cputype == CPU_TYPE_ARM64) {
    [slices addObject:@0];
  }
  if (!slices.count) return @"It has no 64-bit ARM code.";
  for (NSNumber* o in slices) {
    uint64_t at = o.unsignedLongLongValue;
    if (at + sizeof(struct mach_header_64) > d.length) return @"Its executable is cut short.";
    const struct mach_header_64* mh = (const struct mach_header_64*)(base + at);
    uint64_t end = at + sizeof *mh + mh->sizeofcmds;
    if (end > d.length) return @"Its executable is cut short.";
    at += sizeof *mh;
    for (uint32_t i = 0; i < mh->ncmds && at + sizeof(struct encryption_info_command_64) <= end; ++i) {
      const struct load_command* lc = (const struct load_command*)(base + at);
      if (lc->cmdsize < sizeof *lc) break;
      if (lc->cmd == LC_ENCRYPTION_INFO_64 && ((const struct encryption_info_command_64*)lc)->cryptid)
        return @"It is encrypted by the App Store. Only decrypted IPA files can be installed.";
      at += lc->cmdsize;
    }
  }
  return nil;
}

static NSURL* container(NSString* cls, NSString* bundleID, NSError** err) {
  BOOL existed = NO;
  return [[NSClassFromString(cls) containerWithIdentifier:bundleID createIfNecessary:YES existed:&existed error:err] url];
}

// Android stores a job record before publishing the payload. Preserve alerts for
// older hosts and for files put into the inbox directly.
static BOOL trackedInstall(NSString* entry) {
  NSString* job = [@"/private/var/idroid/install-jobs" stringByAppendingPathComponent:entry.lastPathComponent];
  return regularMarker(job);
}

static BOOL installReceipt(NSString* entry, NSString* stage, NSString* detail) {
  NSString* dir = [kInbox stringByAppendingPathComponent:@".results"];
  if (mkdir(dir.fileSystemRepresentation, 0700) && errno != EEXIST) return NO;
  if (!realDirectory(dir)) return NO;
  NSString* file = [dir stringByAppendingPathComponent:entry.lastPathComponent];
  NSString* text = [NSString stringWithFormat:@"%@\n%@", stage, detail ?: @""];
  return [text writeToFile:file atomically:YES encoding:NSUTF8StringEncoding error:nil];
}

// A crash after the receipt rename but before retiring the transaction leaves a completed job.
static BOOL completedInstall(NSString* entry) {
  NSString* dir = [kInbox stringByAppendingPathComponent:@".results"];
  NSString* file = [dir stringByAppendingPathComponent:entry.lastPathComponent];
  if (!realDirectory(dir) || !regularMarker(file)) return NO;
  int fd = open(file.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0) return NO;
  char buf[32] = {0};
  ssize_t n = read(fd, buf, sizeof buf - 1);
  close(fd);
  if (n <= 0) return NO;
  return !strncmp(buf, "installed\n", 10) || !strncmp(buf, "invalid\n", 8) ||
         !strncmp(buf, "failed\n", 7) || !strncmp(buf, "restored\n", 9);
}

// The team of the apps signed here, the prefix of their application identifiers and keychain
// access groups. Fixed, so that an app keeps its keychain items across updates.
static const char kSideloadTeam[] = "IDROIDAPPS";

// The Info.plist of the bundle directory `dir` if it has one with a CFBundleIdentifier
// (cached per directory), else nil.
static NSDictionary* bundleInfo(NSString* dir, NSMutableDictionary<NSString*, id>* cache) {
  id cached = cache[dir];
  if (cached) return [cached isKindOfClass:NSDictionary.class] ? (NSDictionary*)cached : nil;
  NSData* data = [NSData dataWithContentsOfFile:[dir stringByAppendingPathComponent:@"Info.plist"]];
  NSDictionary* info = data ? [NSPropertyListSerialization propertyListWithData:data
                                                                        options:NSPropertyListImmutable
                                                                         format:NULL
                                                                          error:nil] : nil;
  id bid = [info isKindOfClass:NSDictionary.class] ? info[@"CFBundleIdentifier"] : nil;
  BOOL ok = [bid isKindOfClass:NSString.class] && ((NSString*)bid).length > 0;
  cache[dir] = ok ? info : NSNull.null;
  return ok ? info : nil;
}

// Ad-hoc signs the Mach-O at `path` if it is unsigned. Its signing identifier is its parent
// bundle's CFBundleIdentifier if an Info.plist sits beside it, otherwise its own name. The
// main executable of an app or app extension bundle also gets the team and entitlements.
static enum AdhocSignResult signBinary(NSString* path, NSMutableDictionary<NSString*, id>* cache) {
  NSString* dir = path.stringByDeletingLastPathComponent;
  NSDictionary* info = bundleInfo(dir, cache);
  NSString* ident = info ? info[@"CFBundleIdentifier"] : path.lastPathComponent;
  id exe = info[@"CFBundleExecutable"];
  BOOL main = [exe isKindOfClass:NSString.class] && [exe isEqualToString:path.lastPathComponent] &&
              ([dir.pathExtension isEqualToString:@"app"] || [dir.pathExtension isEqualToString:@"appex"]);
  struct AdhocSignInfo sign = {ident.UTF8String, kSideloadTeam, NULL, 0, NULL, 0};
  uint8_t *xml = NULL, *der = NULL;
  if (main && !adhoc_app_entitlements(kSideloadTeam, ident.UTF8String, &xml, &sign.ents_xml_len, &der,
                                      &sign.ents_der_len))
    return ADHOC_SIGN_ERROR;
  sign.ents_xml = xml;
  sign.ents_der = der;
  enum AdhocSignResult result = adhoc_sign_file_info(path.fileSystemRepresentation, &sign);
  free(xml);
  free(der);
  if (main && result == ADHOC_SIGN_SIGNED)
    NSLog(@"%@: signed with the keychain access group %s.%@", path.lastPathComponent, kSideloadTeam, ident);
  return result;
}

static RegisterBundle const rebuildRegistration = ^BOOL(NSString* ident, NSString* path, BOOL required, NSDictionary* info) {
  LSApplicationWorkspace* ws = [NSClassFromString(@"LSApplicationWorkspace") defaultWorkspace];
  NSDate* t0 = [NSDate date];
  BOOL rebuilt = [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES internal:NO user:NO];
  BOOL present = [ws applicationIsInstalled:ident];
  NSLog(@"%@ LaunchServices rebuilt=%d present=%d in %.1f s", ident, rebuilt, present, -t0.timeIntervalSinceNow);
  return rebuilt && (present ? path && registeredAt(ident, path, info) : !required);
};

static BOOL canRetireInstall(NSString* entry) {
  if (regularMarker([entry stringByAppendingPathComponent:@".committed"])) return YES;
  return absent([entry stringByAppendingPathComponent:@".previous"]) &&
         (absent([entry stringByAppendingPathComponent:@".install.plist"]) ||
          regularMarker([entry stringByAppendingPathComponent:@".rolled-back"]));
}

// Once the bundle is safe, retire the whole job in one rename. A crash while removing
// the old files must not turn half a journal into a new installation on the next boot.
static BOOL retireInstall(NSString* entry) {
  if (!canRetireInstall(entry)) return NO;
  NSString* trash = [kTransactions stringByAppendingPathComponent:
      [@".retired-" stringByAppendingString:NSUUID.UUID.UUIDString]];
  if (!moveAside(entry, trash)) return NO;
  [NSFileManager.defaultManager removeItemAtPath:trash error:nil];
  return YES;
}

static NSString* recoverInstall(NSString* entry, NSString** name, ReportInstall report) {
  NSString* path = [entry stringByAppendingPathComponent:@".install.plist"];
  NSDictionary* j = installDictionary(path);
  NSString* ident = j[@"id"];
  if (![ident isKindOfClass:NSString.class] || !ident.length) {
    report(@"recovery", nil);
    return @"Cannot read the installation journal.";
  }
  *name = ident;
  BOOL previous = [j[@"old"] isKindOfClass:NSString.class] && [j[@"old"] length] > 0;
  if (!regularMarker([entry stringByAppendingPathComponent:@".rolled-back"])) {
    report(@"restoring", nil);
    BOOL existed = NO;
    NSURL* dir = [[NSClassFromString(@"MCMAppContainer") containerWithIdentifier:ident
                      createIfNecessary:NO existed:&existed error:nil] url];
    if (!dir || !restoreInstall(entry, j, dir.path, rebuildRegistration) || !markInstall(entry, @".rolled-back")) {
      report(@"recovery", nil);
      return @"Interrupted install. The installer will retry recovery on restart.";
    }
  }
  report(previous ? @"restored" : @"failed", nil);
  return previous ? @"Installation was interrupted. The previous app was restored." : @"Installation was interrupted.";
}

// Install or recover a claimed transaction. Only the daemon owns its journal and markers.
static NSString* installEntry(NSString* entry, NSString** name, NSSet* blocked, BOOL* deferred, ReportInstall report) {
  NSFileManager* fm = NSFileManager.defaultManager;
  if (regularMarker([entry stringByAppendingPathComponent:@".committed"])) return nil;
  if (!absent([entry stringByAppendingPathComponent:@".install.plist"]))
    return recoverInstall(entry, name, report);
  if (!absent([entry stringByAppendingPathComponent:@".previous"])) {
    report(@"recovery", nil);
    return @"Cannot recover the previous app without a journal.";
  }
  report(@"checking", nil);
  NSString* payload = [entry stringByAppendingPathComponent:@"input/Payload"];
  NSArray* apps = [[fm contentsOfDirectoryAtPath:payload error:nil]
      filteredArrayUsingPredicate:[NSPredicate predicateWithFormat:@"pathExtension == 'app'"]];
  if (apps.count != 1 || !realDirectory(payload) || !appName(apps[0])) return @"The IPA file does not have one app in it.";
  NSString* app = [payload stringByAppendingPathComponent:apps[0]];
  if (!realDirectory(app)) return @"Invalid application directory.";
  *name = [apps[0] stringByDeletingPathExtension];
  // Info.plist in either format, binary or XML (what some tools that decrypt an IPA write): the
  // file's bytes through the parser that takes both, and its own words where it takes neither.
  NSError* why = nil;
  NSData* plist = [NSData dataWithContentsOfFile:[app stringByAppendingPathComponent:@"Info.plist"] options:0 error:&why];
  NSDictionary* info = plist ? [NSPropertyListSerialization propertyListWithData:plist options:NSPropertyListImmutable
                                                                         format:NULL error:&why] : nil;
  if (![info isKindOfClass:NSDictionary.class])
    return [NSString stringWithFormat:@"Its Info.plist cannot be read (%@).",
                                      why.localizedDescription ?: @"it is not a dictionary"];
  NSString* bundleID = info[@"CFBundleIdentifier"], *exe = info[@"CFBundleExecutable"];
  if (![bundleID isKindOfClass:NSString.class] || !bundleID.length || ![exe isKindOfClass:NSString.class] ||
      !exe.length || ![exe isEqualToString:exe.lastPathComponent])
    return @"Its Info.plist has no bundle identifier or executable.";
  if ([blocked containsObject:bundleID]) {
    *deferred = YES;
    report(@"waiting", nil);
    return nil;
  }
  id shown = info[@"CFBundleDisplayName"] ?: info[@"CFBundleName"];
  if ([shown isKindOfClass:NSString.class]) *name = shown;
  NSString* problem = executableProblem([app stringByAppendingPathComponent:exe]);
  if (problem) return problem;
  // What the Android side wrote is rw for its owner only: as an install leaves it.
  // dyld refuses unsigned Mach-O binaries even though ikernel accepts any signature, so
  // unsigned arm64 binaries (e.g. --no-codesign builds) get an ad-hoc signature here.
  chmod(app.fileSystemRepresentation, 0755);
  NSArray<NSString*>* entries = [[fm enumeratorAtPath:app] allObjects];
  NSMutableDictionary<NSString*, id>* infoCache = [NSMutableDictionary dictionary];
  infoCache[app] = info;
  unsigned signedCount = 0;
  NSString* signError = nil;
  for (NSString* rel in entries) {
    @autoreleasepool {
      NSString* full = [app stringByAppendingPathComponent:rel];
      chmod(full.fileSystemRepresentation, 0755);
      enum AdhocSignResult sr = signBinary(full, infoCache);
      if (sr == ADHOC_SIGN_SIGNED) {
        ++signedCount;
      } else if (sr == ADHOC_SIGN_ERROR) {
        NSLog(@"%@: failed to ad-hoc sign %@", bundleID, rel);
        signError = [NSString stringWithFormat:@"Could not ad-hoc sign %@.", rel];
        break;
      }
    }
  }
  if (signError) return signError;
  if (signedCount > 0) NSLog(@"%@: ad-hoc signed %u unsigned Mach-O binaries", bundleID, signedCount);

  report(@"moving", nil);
  pthread_mutex_lock(&g_install_lock);
  NSError* err = nil;
  NSURL* bundle = container(@"MCMAppContainer", bundleID, &err);
  if (!bundle || !container(@"MCMAppDataContainer", bundleID, &err)) {
    pthread_mutex_unlock(&g_install_lock);
    return [NSString stringWithFormat:@"No container for it: %@", err.localizedDescription];
  }
  LSApplicationWorkspace* ws = [NSClassFromString(@"LSApplicationWorkspace") defaultWorkspace];
  NSString* res = replaceInstall(entry, bundle.path, bundleID, apps[0], [ws applicationIsInstalled:bundleID],
                                 info, rebuildRegistration, report);
  pthread_mutex_unlock(&g_install_lock);
  return res;
}

static NSString* const kJBRegisteredApps = @"/private/var/idroid/jb-apps.plist";

// Ensures Sileo's giveMeRoot helper is our peer-authenticated idroid-pkgclient binary so a
// Sileo self-update via apt/dpkg cannot overwrite it with the stock setuid binary.
static void ensurePkgClientBinaryAt(NSString* dstPath) {
  if (!dstPath.length) return;
  NSData* client = [NSData dataWithContentsOfFile:@"/usr/libexec/idroid-pkgclient"];
  if (!client.length) return;
  NSData* existing = [NSData dataWithContentsOfFile:dstPath];
  if (existing && [existing isEqualToData:client]) {
    chmod(dstPath.fileSystemRepresentation, 0755);
    return;
  }
  NSString* tmp = [dstPath stringByAppendingString:@".new"];
  if ([client writeToFile:tmp atomically:NO]) {
    chmod(tmp.fileSystemRepresentation, 0755);
    if (rename(tmp.fileSystemRepresentation, dstPath.fileSystemRepresentation) != 0) {
      unlink(tmp.fileSystemRepresentation);
    }
  }
}

static void ensureSileoPkgClient(NSString* appPath) {
  if (!appPath.length) return;
  ensurePkgClientBinaryAt([appPath stringByAppendingPathComponent:@"giveMeRoot"]);
}

static void ensureRebootHelpers(void) {
  static NSString* const kPaths[] = {
      @"/private/var/jb/usr/bin/sbreload",
      @"/private/var/jb/usr/bin/ldrestart",
      @"/private/var/jb/usr/bin/launchctl",
      @"/private/var/jb/sbin/reboot",
  };
  for (size_t i = 0; i < sizeof(kPaths) / sizeof(kPaths[0]); ++i) {
    ensurePkgClientBinaryAt(kPaths[i]);
  }
}

// Registers Sileo and any other .app bundles installed in /private/var/jb/Applications into
// MCMAppContainer + LaunchServices so they appear on the Home Screen and launch under iOS 27,
// and unregisters bundles whose source .app was removed by apt/dpkg.
static void registerJBApps(void) {
  NSFileManager* fm = NSFileManager.defaultManager;
  NSArray<NSString*>* items = [fm contentsOfDirectoryAtPath:kJBApps error:nil] ?: @[];

  pthread_mutex_lock(&g_install_lock);
  NSDictionary<NSString*, NSString*>* prevTracked =
      [NSDictionary dictionaryWithContentsOfFile:kJBRegisteredApps];
  if (![prevTracked isKindOfClass:NSDictionary.class]) prevTracked = @{};
  if (!items.count && !prevTracked.count) {
    pthread_mutex_unlock(&g_install_lock);
    return;
  }

  LSApplicationWorkspace* ws = [NSClassFromString(@"LSApplicationWorkspace") defaultWorkspace];
  NSMutableDictionary<NSString*, NSString*>* tracked = [NSMutableDictionary dictionary];
  bool needRebuild = false;

  for (NSString* item in items) {
    if (![item.pathExtension isEqualToString:@"app"]) continue;
    @autoreleasepool {
      NSString* srcApp = [kJBApps stringByAppendingPathComponent:item];
      NSData* plist = [NSData dataWithContentsOfFile:[srcApp stringByAppendingPathComponent:@"Info.plist"] options:0 error:nil];
      NSDictionary* info = plist ? [NSPropertyListSerialization propertyListWithData:plist options:NSPropertyListImmutable
                                                                             format:NULL error:nil] : nil;
      if (![info isKindOfClass:NSDictionary.class]) continue;
      NSString* bundleID = info[@"CFBundleIdentifier"];
      NSString* exe = info[@"CFBundleExecutable"];
      if (![bundleID isKindOfClass:NSString.class] || ![exe isKindOfClass:NSString.class]) continue;

      struct stat srcSt;
      if (stat([srcApp stringByAppendingPathComponent:exe].fileSystemRepresentation, &srcSt) != 0) continue;

      const BOOL isSileo = [bundleID isEqualToString:@"org.coolstar.SileoStore"];
      if (isSileo) ensureSileoPkgClient(srcApp);

      NSError* err = nil;
      NSURL* bundle = container(@"MCMAppContainer", bundleID, &err);
      if (!bundle || !container(@"MCMAppDataContainer", bundleID, &err)) {
        NSLog(@"JB app %@: container failed: %@", bundleID, err.localizedDescription);
        continue;
      }
      tracked[bundleID] = bundle.path;

      NSString* dstApp = [bundle.path stringByAppendingPathComponent:item];
      struct stat dstSt;
      bool upToDate = (stat([dstApp stringByAppendingPathComponent:exe].fileSystemRepresentation, &dstSt) == 0 &&
                       dstSt.st_size == srcSt.st_size && dstSt.st_mtime >= srcSt.st_mtime);
      if (upToDate) {
        if (isSileo) ensureSileoPkgClient(dstApp);
        if ([ws applicationIsInstalled:bundleID]) continue;
      }

      if (!upToDate) {
        // Stage and sign into a temporary sibling directory before swapping so a copy or
        // move failure never destroys the previously working app bundle.
        NSString* stagingApp = [bundle.path stringByAppendingPathComponent:[item stringByAppendingString:@".staging"]];
        NSString* backupDir = [bundle.path stringByAppendingPathComponent:@".jb-backup"];
        [fm removeItemAtPath:stagingApp error:nil];
        [fm removeItemAtPath:backupDir error:nil];

        if (![fm copyItemAtPath:srcApp toPath:stagingApp error:&err]) {
          NSLog(@"JB app %@: copy failed: %@", bundleID, err.localizedDescription);
          [fm removeItemAtPath:stagingApp error:nil];
          continue;
        }
        chmod(stagingApp.fileSystemRepresentation, 0755);
        NSMutableDictionary<NSString*, id>* infoCache = [NSMutableDictionary dictionary];
        infoCache[stagingApp] = info;
        unsigned signedCount = 0;
        for (NSString* rel in [[fm enumeratorAtPath:stagingApp] allObjects]) {
          @autoreleasepool {
            NSString* full = [stagingApp stringByAppendingPathComponent:rel];
            chmod(full.fileSystemRepresentation, 0755);
            if (signBinary(full, infoCache) == ADHOC_SIGN_SIGNED) ++signedCount;
          }
        }
        if (isSileo) ensureSileoPkgClient(stagingApp);

        // Move existing .app bundle(s) into backupDir, install stagingApp, and roll back on error.
        NSMutableArray<NSString*>* backedUp = [NSMutableArray array];
        BOOL backupOk = YES;
        for (NSString* old in [fm contentsOfDirectoryAtPath:bundle.path error:nil]) {
          if (![old.pathExtension isEqualToString:@"app"]) continue;
          if (!backedUp.count && ![fm createDirectoryAtPath:backupDir withIntermediateDirectories:YES attributes:nil error:&err]) {
            backupOk = NO;
            break;
          }
          if (![fm moveItemAtPath:[bundle.path stringByAppendingPathComponent:old]
                           toPath:[backupDir stringByAppendingPathComponent:old] error:&err]) {
            backupOk = NO;
            break;
          }
          [backedUp addObject:old];
        }
        BOOL swapOk = backupOk && [fm moveItemAtPath:stagingApp toPath:dstApp error:&err];
        if (!swapOk) {
          NSLog(@"JB app %@: atomic swap failed: %@", bundleID, err.localizedDescription);
          [fm removeItemAtPath:stagingApp error:nil];
          for (NSString* old in backedUp) {
            [fm moveItemAtPath:[backupDir stringByAppendingPathComponent:old]
                        toPath:[bundle.path stringByAppendingPathComponent:old] error:nil];
          }
          [fm removeItemAtPath:backupDir error:nil];
          continue;
        }
        [fm removeItemAtPath:backupDir error:nil];
        if (signedCount > 0) NSLog(@"JB app %@: ad-hoc signed %u Mach-O file(s)", bundleID, signedCount);
      }
      needRebuild = true;
      NSLog(@"JB app %@ staged from %@", bundleID, srcApp);
    }
  }

  // Remove bundle copies for previously registered /var/jb/Applications apps that were uninstalled.
  for (NSString* oldID in prevTracked) {
    if (tracked[oldID]) continue;
    NSString* oldContainer = prevTracked[oldID];
    if (![oldContainer isKindOfClass:NSString.class] || !oldContainer.length) continue;
    BOOL removedAny = NO;
    for (NSString* entry in [fm contentsOfDirectoryAtPath:oldContainer error:nil]) {
      if ([entry.pathExtension isEqualToString:@"app"]) {
        if ([fm removeItemAtPath:[oldContainer stringByAppendingPathComponent:entry] error:nil])
          removedAny = YES;
      }
    }
    if (removedAny) {
      needRebuild = true;
      NSLog(@"JB app %@ removed from %@", oldID, oldContainer);
    }
  }

  if (![tracked isEqualToDictionary:prevTracked]) {
    mkdir("/private/var/idroid", 0755);
    [tracked writeToFile:kJBRegisteredApps atomically:YES];
  }

  if (needRebuild) {
    NSDate* t0 = [NSDate date];
    [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES internal:NO user:NO];
    NSLog(@"JB apps registered, LaunchServices rebuilt in %.1f s", -t0.timeIntervalSinceNow);
  }
  pthread_mutex_unlock(&g_install_lock);
}

// Preserve the original error across restarts, but never let a receipt skip journal recovery.
static NSString* installAndReport(NSString* entry, NSString** name, NSSet* blocked, BOOL* deferred) {
  BOOL tracked = trackedInstall(entry);
  if (tracked && completedInstall(entry) && canRetireInstall(entry)) return nil;
  __block NSString* stage = nil;
  ReportInstall report = ^(NSString* state, NSString* detail) {
    if ([state isEqual:stage]) return;
    stage = state;
    NSLog(@"%@ installation %@ %@", entry.lastPathComponent, state, detail ?: @"");
    // Write the outcome once, with the full error returned by installEntry.
    if (tracked && ![state isEqual:@"restored"] && ![state isEqual:@"failed"] && ![state isEqual:@"recovery"])
      installReceipt(entry, state, detail);
  };
  NSString* why = installEntry(entry, name, blocked, deferred, report);
  if (!tracked || *deferred) return why;
  if (!why) stage = @"installed";
  else if ([stage isEqual:@"checking"]) stage = @"invalid";
  else if ([stage isEqual:@"moving"]) stage = @"failed";
  if (why) NSLog(@"Cannot install %@: %@", *name, why);
  // Fall back to the iOS alert when Android cannot see the failure.
  return installReceipt(entry, stage, why) ? nil : why;
}

static void processClaim(NSString* entry, NSMutableSet* blocked) {
  NSString* name = entry.lastPathComponent;
  BOOL deferred = NO;
  NSString* why = installAndReport(entry, &name, blocked, &deferred);
  if (deferred) return;  // Leave the entire input intact for the next scan.
  if (!retireInstall(entry)) {
    NSString* journal = [entry stringByAppendingPathComponent:@".install.plist"];
    NSString* ident = installDictionary(journal)[@"id"];
    if ([ident isKindOfClass:NSString.class]) [blocked addObject:ident];
  }
  if (why) alert([NSString stringWithFormat:@"Cannot install “%@”", name], why);
}

static void scan(void) {
  NSFileManager* fm = NSFileManager.defaultManager;
  if (mkdir(kTransactions.fileSystemRepresentation, 0700) != 0 && errno != EEXIST) return;
  if (!realDirectory(kTransactions)) return;
  NSMutableSet* blocked = [NSMutableSet set];
  NSMutableArray* ready = [NSMutableArray array];
  // 先恢复已领取的任务。恢复失败仅挂起相同标识符的更新。
  NSArray* claims = [fm contentsOfDirectoryAtPath:kTransactions error:nil];
  if (!claims) return;
  for (NSString* n in [claims sortedArrayUsingSelector:@selector(compare:)]) {
    NSString* entry = [kTransactions stringByAppendingPathComponent:n];
    if (!realDirectory(entry)) continue;
    if ([n hasPrefix:@".retired-"] && [[NSUUID alloc] initWithUUIDString:[n substringFromIndex:9]]) {
      [fm removeItemAtPath:entry error:nil];
    } else if (![n hasPrefix:@"."]) {
      if (!absent([entry stringByAppendingPathComponent:@".install.plist"])) {
        @autoreleasepool { processClaim(entry, blocked); }
      } else if (realDirectory([entry stringByAppendingPathComponent:@"input"])) {
        [ready addObject:entry];
      } else {
        rmdir(entry.fileSystemRepresentation);  // Empty wrapper left before the claim rename.
      }
    }
  }
  for (NSString* entry in ready) {
    @autoreleasepool { processClaim(entry, blocked); }
  }
  NSArray* names = [[fm contentsOfDirectoryAtPath:kInbox error:nil] sortedArrayUsingSelector:@selector(compare:)];
  for (NSString* n in names) {
    if ([n hasPrefix:@"."] || [n hasSuffix:@".part"]) continue;
    @autoreleasepool {
      NSString* drop = [kInbox stringByAppendingPathComponent:n];
      NSString* entry = [kTransactions stringByAppendingPathComponent:n];
      // Never consume an old build's outstanding backup as a new inbox submission.
      if (!absent([drop stringByAppendingPathComponent:@".previous"])) continue;
      if (claimInstall(drop, entry)) processClaim(entry, blocked);
    }
  }
  registerJBApps();
}

// Only fixed actions and Settings pages are accepted.
static void runAction(char command) {
  if (command == 'D') { checkNetwork(); return; }
  if (command == 'C' || command == 'N') {
    // SpringBoard presents these in the current interface orientation, without touching the app.
    static dispatch_once_t once;
    dispatch_once(&once, ^{
      dlopen("/System/Library/PrivateFrameworks/AccessibilityUtilities.framework/AccessibilityUtilities", RTLD_LAZY);
    });
    Class cls = NSClassFromString(@"AXSpringBoardServer");
    IDroidAXServer *server = [cls respondsToSelector:@selector(server)] ? [cls server] : nil;
    BOOL ok = command == 'C'
        ? ([server respondsToSelector:@selector(showControlCenter:)] && [server showControlCenter:YES])
        : ([server respondsToSelector:@selector(showNotificationCenter:)] && [server showNotificationCenter:YES]);
    if (!ok) alert(@"Guest quick actions", @"SpringBoard could not open the requested center.");
    return;
  }
  if (command=='E') {
    void *ax=dlopen("/usr/lib/libAccessibility.dylib",RTLD_LAZY);
    void (*enable)(Boolean)=ax?dlsym(ax,"_AXSAssistiveTouchSetEnabled"):NULL;
    if (enable) {
      // The bridge runs as root. Apply the preference to the mobile session as well.
      CFStringRef domain=CFSTR("com.apple.Accessibility"), user=CFSTR("mobile");
      for (NSString *key in @[@"AssistiveTouchEnabled", @"AssistiveTouchUIEnabled"])
        CFPreferencesSetValue((__bridge CFStringRef)key,kCFBooleanTrue,domain,user,kCFPreferencesAnyHost);
      CFPreferencesSynchronize(domain,user,kCFPreferencesAnyHost);
      enable(true);
      void (*enableUI)(Boolean)=dlsym(ax,"_AXSAssistiveTouchSetUIEnabled");
      if(enableUI) enableUI(true);
      CFStringRef *changed=(CFStringRef*)dlsym(ax,"kAXSAssistiveTouchEnabledNotification");
      if(changed && *changed) CFNotificationCenterPostNotification(CFNotificationCenterGetDarwinNotifyCenter(),*changed,NULL,NULL,true);
      return;
    }
    command='A'; // An older firmware may expose only the Settings pane.
  }
  NSString *page = command=='W' ? @"WIFI" : command=='L' ? @"Privacy&path=LOCATION" : command=='A' ? @"ACCESSIBILITY&path=TOUCH_REACHABILITY_TITLE/AIR_TOUCH_TITLE" : nil;
  if (!page) return;
  NSURL *url = [NSURL URLWithString:[@"prefs:root=" stringByAppendingString:page]];
  dlopen("/System/Library/Frameworks/CoreServices.framework/CoreServices",RTLD_LAZY);
  LSApplicationWorkspace *ws=[NSClassFromString(@"LSApplicationWorkspace") defaultWorkspace];
  BOOL ok=[ws respondsToSelector:@selector(openSensitiveURL:withOptions:)] && [ws openSensitiveURL:url withOptions:@{}];
  if(!ok) {
    void *framework=dlopen("/System/Library/PrivateFrameworks/SpringBoardServices.framework/SpringBoardServices",RTLD_LAZY);
    Boolean (*openSettingsURL)(CFURLRef,Boolean)=framework?dlsym(framework,"SBSOpenSensitiveURLAndUnlock"):NULL;
    if(openSettingsURL) {
      openSettingsURL((__bridge CFURLRef)url, false);
    }
  }
}

// The host closes its writer after each action. Keep a reader alive across every
// handover so a second writer can never drop a command into a disappearing pipe.
static void watchControls(void) {
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
    const char *path = "/dev/idroid-quick-actions";
    struct pollfd p = {open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC), POLLIN, 0};
    while (p.fd >= 0) {
      if (poll(&p, 1, -1) < 0) {
        if (errno == EINTR) continue;
        break;
      }
      if (p.revents & (POLLERR | POLLNVAL)) break;
      if (p.revents & POLLIN) {
        char commands[64];
        ssize_t n = read(p.fd, commands, sizeof commands);
        if (n < 0 && errno != EINTR && errno != EAGAIN) break;
        for (ssize_t i = 0; i < n; ++i) @autoreleasepool { runAction(commands[i]); }
      }
      if (p.revents & POLLHUP) {
        // A fresh Linux FIFO reader waits for the next writer without polling the old HUP.
        // Open it before closing the old one: unread bytes stay in the same kernel pipe.
        int next;
        do { next = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC); } while (next < 0 && errno == EINTR);
        close(p.fd);
        p.fd = next;
      }
    }
    if (p.fd >= 0) close(p.fd);
    NSLog(@"guest quick action reader stopped");
  });
}

// ---- Scoped, peer-authenticated package-management service (/private/var/idroid/pkgd.sock) ----
//
// Privileged package operations requested by Sileo's giveMeRoot helper (idroid-pkgclient) run
// here under idroid-installd instead of elevating arbitrary executables in ikernel. Every
// connection is authenticated via LOCAL_PEERPID + proc_pidpath + Info.plist + parent check,
// and only a narrow allowlist of package-management commands and /var/jb APT/dpkg paths is
// permitted.

static const char kPkgSock[] = "/private/var/idroid/pkgd.sock";
static const uint32_t kPkgMagic = 0x4944504Bu;  // "IDPK"
static const uint32_t kPkgMaxArgs = 256u;
static const uint32_t kPkgMaxArgLen = 16384u;
static const size_t kPkgMaxTotalBytes = 256u * 1024u;

static BOOL pkgWriteAll(int fd, const void* buf, size_t len) {
  const uint8_t* p = (const uint8_t*)buf;
  while (len > 0) {
    ssize_t n = write(fd, p, len);
    if (n < 0) {
      if (errno == EINTR) continue;
      return NO;
    }
    p += (size_t)n;
    len -= (size_t)n;
  }
  return YES;
}

static BOOL pkgReadAll(int fd, void* buf, size_t len) {
  uint8_t* p = (uint8_t*)buf;
  while (len > 0) {
    ssize_t n = read(fd, p, len);
    if (n < 0) {
      if (errno == EINTR) continue;
      return NO;
    }
    if (n == 0) return NO;
    p += (size_t)n;
    len -= (size_t)n;
  }
  return YES;
}

static void pkgSendFrame(int fd, uint8_t tag, const void* data, uint32_t len) {
  uint8_t hdr[5];
  hdr[0] = tag;
  memcpy(hdr + 1, &len, sizeof len);
  if (!pkgWriteAll(fd, hdr, sizeof hdr)) return;
  if (len > 0) (void)pkgWriteAll(fd, data, len);
}

static void pkgSendExit(int fd, int32_t code) {
  pkgSendFrame(fd, 'X', &code, sizeof code);
}

static void pkgSendError(int fd, const char* msg) {
  pkgSendFrame(fd, 'E', msg, (uint32_t)strlen(msg));
  pkgSendExit(fd, 1);
}

static BOOL pkgVerifySileoBundleDir(NSString* bundleDir) {
  if (!bundleDir) return NO;
  NSDictionary* info = [NSDictionary dictionaryWithContentsOfFile:[bundleDir stringByAppendingPathComponent:@"Info.plist"]];
  NSString* bid = [info isKindOfClass:NSDictionary.class] ? info[@"CFBundleIdentifier"] : nil;
  return [bid isKindOfClass:NSString.class] && [bid isEqualToString:@"org.coolstar.SileoStore"];
}

static BOOL pkgIsDirectRebootHelperPath(const char* peerReal) {
  return strcmp(peerReal, "/private/var/jb/usr/bin/sbreload") == 0 ||
         strcmp(peerReal, "/private/var/jb/usr/bin/ldrestart") == 0 ||
         strcmp(peerReal, "/private/var/jb/usr/bin/launchctl") == 0 ||
         strcmp(peerReal, "/private/var/jb/sbin/reboot") == 0;
}

static BOOL authenticatePkgPeer(int cfd, BOOL* outRebootOnly) {
  if (outRebootOnly) *outRebootOnly = NO;
  int32_t peerPid = 0;
  socklen_t plen = sizeof peerPid;
  if (getsockopt(cfd, 0 /* SOL_LOCAL */, 2 /* LOCAL_PEERPID */, &peerPid, &plen) != 0 ||
      plen != sizeof peerPid || peerPid <= 1) {
    return NO;
  }

  char peerRaw[4096];
  if (proc_pidpath(peerPid, peerRaw, (uint32_t)sizeof peerRaw) <= 0) return NO;
  char peerReal[PATH_MAX];
  if (!realpath(peerRaw, peerReal)) return NO;

  // Verify the peer's parent process via PROC_PIDT_SHORTBSDINFO (flavor 13: [0]=pid, [1]=ppid).
  uint32_t shortInfo[16] = {0};
  if (proc_pidinfo(peerPid, 13, 0, shortInfo, (int)sizeof shortInfo) < 16) return NO;
  int32_t ppid = (int32_t)shortInfo[1];
  if (ppid <= 1) return NO;

  char parentRaw[4096];
  if (proc_pidpath(ppid, parentRaw, (uint32_t)sizeof parentRaw) <= 0) return NO;
  char parentReal[PATH_MAX];
  if (!realpath(parentRaw, parentReal)) return NO;

  const char* kContainerPrefix = "/private/var/containers/Bundle/Application/";
  const char* kJbAppsPrefix = "/private/var/jb/Applications/";

  if (pkgIsDirectRebootHelperPath(peerReal)) {
    const char* kSileoSuffix = "/Sileo.app/Sileo";
    size_t plenStr = strlen(parentReal);
    size_t slen = strlen(kSileoSuffix);
    if (plenStr <= slen || strcmp(parentReal + plenStr - slen, kSileoSuffix) != 0) return NO;
    if (strncmp(parentReal, kContainerPrefix, strlen(kContainerPrefix)) != 0 &&
        strncmp(parentReal, kJbAppsPrefix, strlen(kJbAppsPrefix)) != 0) {
      return NO;
    }
    size_t bLen = plenStr - strlen("/Sileo");
    NSString* bundleDir = [[NSString alloc] initWithBytes:parentReal length:bLen encoding:NSUTF8StringEncoding];
    if (!pkgVerifySileoBundleDir(bundleDir)) return NO;
    if (outRebootOnly) *outRebootOnly = YES;
    return YES;
  }

  const char* kHelperSuffix = "/Sileo.app/giveMeRoot";
  size_t len = strlen(peerReal);
  size_t sufLen = strlen(kHelperSuffix);
  if (len <= sufLen || strcmp(peerReal + len - sufLen, kHelperSuffix) != 0) return NO;
  if (strncmp(peerReal, kContainerPrefix, strlen(kContainerPrefix)) != 0 &&
      strncmp(peerReal, kJbAppsPrefix, strlen(kJbAppsPrefix)) != 0) {
    return NO;
  }

  // Bundle directory is peerReal up to "/Sileo.app".
  size_t bundleLen = len - strlen("/giveMeRoot");
  NSString* bundleDir = [[NSString alloc] initWithBytes:peerReal length:bundleLen encoding:NSUTF8StringEncoding];
  if (!pkgVerifySileoBundleDir(bundleDir)) return NO;

  NSString* expectedParent = [bundleDir stringByAppendingPathComponent:@"Sileo"];
  return strcmp(parentReal, expectedParent.fileSystemRepresentation) == 0;
}

static BOOL pkgHasDotDot(const char* p) {
  if (!p || p[0] != '/') return YES;
  const char* cur = p;
  while (*cur) {
    while (*cur == '/') ++cur;
    const char* seg = cur;
    while (*cur && *cur != '/') ++cur;
    size_t slen = (size_t)(cur - seg);
    if (slen == 2 && seg[0] == '.' && seg[1] == '.') return YES;
  }
  return NO;
}

static const char* pkgNormalizePath(const char* p) {
  if (strncmp(p, "/private/var/", 13) == 0 || strncmp(p, "/private/tmp/", 13) == 0 ||
      strcmp(p, "/private/tmp") == 0) {
    return p + 8;
  }
  return p;
}

static BOOL pkgMatchesDir(const char* norm, const char* dir) {
  size_t dlen = strlen(dir);
  return strncmp(norm, dir, dlen) == 0 && (norm[dlen] == '/' || norm[dlen] == '\0');
}

static BOOL pkgIsWritablePath(const char* p) {
  if (pkgHasDotDot(p)) return NO;
  const char* n = pkgNormalizePath(p);
  if (!(pkgMatchesDir(n, "/var/jb/etc/apt") ||
        pkgMatchesDir(n, "/var/jb/var/lib/apt") ||
        pkgMatchesDir(n, "/var/jb/var/cache/apt") ||
        pkgMatchesDir(n, "/var/jb/Library/dpkg") ||
        pkgMatchesDir(n, "/var/jb/tmp") ||
        pkgMatchesDir(n, "/var/jb/Library/LaunchDaemons"))) {
    return NO;
  }
  // Resolve the deepest existing ancestor via realpath() so a symlink inside /var/jb
  // cannot redirect a write outside the allowed package-manager directories.
  char probe[PATH_MAX];
  if (snprintf(probe, sizeof probe, "%s", p) >= (int)sizeof probe) return NO;
  char resolved[PATH_MAX];
  while (!realpath(probe, resolved)) {
    char* slash = strrchr(probe, '/');
    if (!slash || slash == probe) return NO;
    *slash = '\0';
  }
  const char* rn = pkgNormalizePath(resolved);
  return pkgMatchesDir(rn, "/var/jb/etc/apt") ||
         pkgMatchesDir(rn, "/var/jb/var/lib/apt") ||
         pkgMatchesDir(rn, "/var/jb/var/cache/apt") ||
         pkgMatchesDir(rn, "/var/jb/Library/dpkg") ||
         pkgMatchesDir(rn, "/var/jb/tmp") ||
         pkgMatchesDir(rn, "/var/jb/Library/LaunchDaemons");
}

static BOOL pkgIsReadableSourcePath(const char* p) {
  if (pkgIsWritablePath(p)) return YES;
  if (pkgHasDotDot(p)) return NO;
  const char* n = pkgNormalizePath(p);
  return pkgMatchesDir(n, "/var/mobile/Containers/Data/Application") ||
         pkgMatchesDir(n, "/tmp");
}

static BOOL pkgIsValidChmodMode(const char* m) {
  if (!m || !m[0]) return NO;
  size_t len = strlen(m);
  if (len >= 3 && len <= 4) {
    BOOL octal = YES;
    for (size_t i = 0; i < len; ++i) {
      if (m[i] < '0' || m[i] > '7') { octal = NO; break; }
    }
    if (octal) return YES;
  }
  const char* p = m;
  while (*p == 'u' || *p == 'g' || *p == 'o' || *p == 'a') ++p;
  if (*p != '+' && *p != '-' && *p != '=') return NO;
  ++p;
  if (!*p) return NO;
  while (*p) {
    if (*p != 'r' && *p != 'w' && *p != 'x' && *p != 'X') return NO;
    ++p;
  }
  return YES;
}

static BOOL pkgIsValidChownSpec(const char* s) {
  if (!s || !s[0]) return NO;
  const char* colon = strchr(s, ':');
  const char* parts[2] = {s, colon ? colon + 1 : NULL};
  size_t lens[2] = {colon ? (size_t)(colon - s) : strlen(s), colon ? strlen(colon + 1) : 0};
  if (lens[0] == 0 && lens[1] == 0) return NO;
  for (int i = 0; i < 2; ++i) {
    if (!parts[i] || lens[i] == 0) continue;
    for (size_t j = 0; j < lens[i]; ++j) {
      char c = parts[i][j];
      if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '-')) {
        return NO;
      }
    }
  }
  return YES;
}

static void pkgKillByExactPath(const char* const* targets, size_t nTargets) {
  int bytes = proc_listpids(1 /* PROC_ALL_PIDS */, 0, NULL, 0);
  if (bytes <= 0) return;
  size_t count = (size_t)bytes / sizeof(int32_t) + 32;
  int32_t* pids = (int32_t*)calloc(count, sizeof(int32_t));
  if (!pids) return;
  int got = proc_listpids(1, 0, pids, (int)(count * sizeof(int32_t)));
  size_t n = got > 0 ? (size_t)got / sizeof(int32_t) : 0;
  for (size_t t = 0; t < nTargets; ++t) {
    for (size_t i = 0; i < n; ++i) {
      if (pids[i] <= 1) continue;
      char p[4096];
      if (proc_pidpath(pids[i], p, (uint32_t)sizeof p) > 0) {
        if (strcmp(p, targets[t]) == 0 ||
            (strcmp(targets[t], "Sileo") == 0 && strstr(p, "/Sileo.app/Sileo") != NULL)) {
          kill(pids[i], SIGKILL);
        }
      }
    }
  }
  free(pids);
}

static void pkgRestartSpringBoard(void) {
  // Always restart Preferences, SpringBoard, and Sileo so Sileo's blackout transition
  // overlay clears cleanly and newly installed PreferenceLoader/Choicy bundles take effect.
  static const char* const kTargets[] = {
      "/Applications/Preferences.app/Preferences",
      "/System/Library/CoreServices/SpringBoard.app/SpringBoard",
      "Sileo",
  };
  pkgKillByExactPath(kTargets, 3);
}

static void pkgRestartUserspace(void) {
  pkgRestartSpringBoard();
}

static int pkgRunAllowedBinary(int cfd, const char* binPath, uint32_t argc, char* const* argv) {
  BOOL wantStatusFd5 = NO;
  BOOL wantFinishFd6 = NO;
  for (uint32_t i = 1; i < argc; ++i) {
    if (strcmp(argv[i], "-oAPT::Status-Fd=5") == 0 ||
        strcmp(argv[i], "APT::Status-Fd=5") == 0) {
      wantStatusFd5 = YES;
    } else if (strcmp(argv[i], "-oAPT::Keep-Fds::=6") == 0 ||
               strcmp(argv[i], "APT::Keep-Fds::=6") == 0) {
      wantFinishFd6 = YES;
    }
  }

  int outPipe[2] = {-1, -1};
  int errPipe[2] = {-1, -1};
  int st5Pipe[2] = {-1, -1};
  int fin6Pipe[2] = {-1, -1};
  if (pipe(outPipe) != 0 || pipe(errPipe) != 0 ||
      (wantStatusFd5 && pipe(st5Pipe) != 0) ||
      (wantFinishFd6 && pipe(fin6Pipe) != 0)) {
    if (outPipe[0] >= 0) { close(outPipe[0]); close(outPipe[1]); }
    if (errPipe[0] >= 0) { close(errPipe[0]); close(errPipe[1]); }
    if (st5Pipe[0] >= 0) { close(st5Pipe[0]); close(st5Pipe[1]); }
    if (fin6Pipe[0] >= 0) { close(fin6Pipe[0]); close(fin6Pipe[1]); }
    pkgSendError(cfd, "idroid-pkgd: pipe failed\n");
    return 1;
  }

  posix_spawn_file_actions_t fa;
  posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_addopen(&fa, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
  posix_spawn_file_actions_adddup2(&fa, outPipe[1], STDOUT_FILENO);
  posix_spawn_file_actions_adddup2(&fa, errPipe[1], STDERR_FILENO);
  if (wantStatusFd5) posix_spawn_file_actions_adddup2(&fa, st5Pipe[1], 5);
  if (wantFinishFd6) posix_spawn_file_actions_adddup2(&fa, fin6Pipe[1], 6);
  posix_spawn_file_actions_addclose(&fa, outPipe[0]);
  posix_spawn_file_actions_addclose(&fa, outPipe[1]);
  posix_spawn_file_actions_addclose(&fa, errPipe[0]);
  posix_spawn_file_actions_addclose(&fa, errPipe[1]);
  if (wantStatusFd5) {
    posix_spawn_file_actions_addclose(&fa, st5Pipe[0]);
    posix_spawn_file_actions_addclose(&fa, st5Pipe[1]);
  }
  if (wantFinishFd6) {
    posix_spawn_file_actions_addclose(&fa, fin6Pipe[0]);
    posix_spawn_file_actions_addclose(&fa, fin6Pipe[1]);
  }

  char* envp[10];
  int ei = 0;
  envp[ei++] = (char*)"PATH=/var/jb/usr/bin:/var/jb/bin:/var/jb/usr/sbin:/var/jb/sbin:/usr/bin:/bin:/usr/sbin:/sbin";
  envp[ei++] = (char*)"HOME=/var/root";
  envp[ei++] = (char*)"TMPDIR=/var/jb/tmp";
  envp[ei++] = (char*)"TERM=dumb";
  envp[ei++] = (char*)"DEBIAN_FRONTEND=noninteractive";
  if (wantFinishFd6) {
    envp[ei++] = (char*)"CYDIA=6 1";
    envp[ei++] = (char*)"SILEO=6 1";
  }
  envp[ei] = NULL;

  pid_t child = -1;
  int rc = posix_spawn(&child, binPath, &fa, NULL, argv, envp);
  posix_spawn_file_actions_destroy(&fa);
  close(outPipe[1]);
  close(errPipe[1]);
  if (st5Pipe[1] >= 0) close(st5Pipe[1]);
  if (fin6Pipe[1] >= 0) close(fin6Pipe[1]);
  if (rc != 0) {
    close(outPipe[0]);
    close(errPipe[0]);
    if (st5Pipe[0] >= 0) close(st5Pipe[0]);
    if (fin6Pipe[0] >= 0) close(fin6Pipe[0]);
    char msg[160];
    snprintf(msg, sizeof msg, "idroid-pkgd: spawn %s failed: %s\n", binPath, strerror(rc));
    pkgSendError(cfd, msg);
    return 1;
  }

  struct pollfd pfds[4] = {
      {outPipe[0], POLLIN, 0},
      {errPipe[0], POLLIN, 0},
      {st5Pipe[0], POLLIN, 0},
      {fin6Pipe[0], POLLIN, 0},
  };
  static const uint8_t kTags[4] = {'O', 'E', '5', '6'};
  int openCount = 2 + (st5Pipe[0] >= 0 ? 1 : 0) + (fin6Pipe[0] >= 0 ? 1 : 0);
  uint8_t buf[4096];
  while (openCount > 0) {
    int pr = poll(pfds, 4, -1);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    for (int i = 0; i < 4; ++i) {
      if (pfds[i].fd < 0 || !pfds[i].revents) continue;
      if (pfds[i].revents & (POLLIN | POLLHUP | POLLERR)) {
        ssize_t n = read(pfds[i].fd, buf, sizeof buf);
        if (n > 0) {
          pkgSendFrame(cfd, kTags[i], buf, (uint32_t)n);
        } else if (n == 0 || (n < 0 && errno != EINTR)) {
          close(pfds[i].fd);
          pfds[i].fd = -1;
          --openCount;
        }
      }
    }
  }
  for (int i = 0; i < 4; ++i) {
    if (pfds[i].fd >= 0) close(pfds[i].fd);
  }

  int status = 0;
  while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
  int32_t code = WIFEXITED(status) ? WEXITSTATUS(status) : (WIFSIGNALED(status) ? 128 + WTERMSIG(status) : 1);
  pkgSendExit(cfd, code);
  return code;
}

static const char* pkgResolveCommandName(const char* raw) {
  if (!raw || !raw[0]) return NULL;
  if (!strchr(raw, '/')) return raw;
  static const char* const kPrefixes[] = {
      "/var/jb/usr/bin/",
      "/private/var/jb/usr/bin/",
      "/var/jb/bin/",
      "/private/var/jb/bin/",
      "/var/jb/usr/sbin/",
      "/private/var/jb/usr/sbin/",
      "/var/jb/sbin/",
      "/private/var/jb/sbin/",
      "/usr/bin/",
      "/bin/",
      "/usr/sbin/",
      "/sbin/",
  };
  for (size_t i = 0; i < sizeof(kPrefixes) / sizeof(kPrefixes[0]); ++i) {
    size_t plen = strlen(kPrefixes[i]);
    if (strncmp(raw, kPrefixes[i], plen) == 0 && raw[plen] && !strchr(raw + plen, '/')) {
      return raw + plen;
    }
  }
  return NULL;
}

static void handlePkgClient(int cfd) {
  BOOL rebootOnly = NO;
  if (!authenticatePkgPeer(cfd, &rebootOnly)) {
    NSLog(@"pkgd: rejected unauthorized peer");
    pkgSendError(cfd, "idroid-pkgd: unauthorized caller\n");
    close(cfd);
    return;
  }

  uint32_t hdr[2] = {0, 0};
  if (!pkgReadAll(cfd, hdr, sizeof hdr) || hdr[0] != kPkgMagic || hdr[1] == 0 || hdr[1] > kPkgMaxArgs) {
    pkgSendError(cfd, "idroid-pkgd: invalid request\n");
    close(cfd);
    return;
  }

  uint32_t argc = hdr[1];
  char** argv = (char**)calloc((size_t)argc + 1, sizeof(char*));
  if (!argv) {
    close(cfd);
    return;
  }

  size_t total = 0;
  BOOL ok = YES;
  for (uint32_t i = 0; i < argc; ++i) {
    uint32_t len = 0;
    if (!pkgReadAll(cfd, &len, sizeof len) || len > kPkgMaxArgLen || total + len > kPkgMaxTotalBytes) {
      ok = NO;
      break;
    }
    argv[i] = (char*)malloc((size_t)len + 1);
    if (!argv[i] || (len > 0 && !pkgReadAll(cfd, argv[i], len))) {
      ok = NO;
      break;
    }
    argv[i][len] = '\0';
    total += len;
  }

  if (!ok) {
    pkgSendError(cfd, "idroid-pkgd: truncated request\n");
    goto done;
  }

  const char* cmd = pkgResolveCommandName(argv[0]);
  if (!cmd) {
    pkgSendError(cfd, "idroid-pkgd: command not permitted\n");
    goto done;
  }

  if (strcmp(cmd, "sbreload") == 0) {
    if (argc != 1) {
      pkgSendError(cfd, "idroid-pkgd: invalid sbreload arguments\n");
    } else {
      pkgRestartSpringBoard();
      pkgSendExit(cfd, 0);
    }
    goto done;
  }

  if (strcmp(cmd, "ldrestart") == 0 || strcmp(cmd, "reboot") == 0 ||
      strcmp(cmd, "userspace_reboot") == 0) {
    BOOL argsOk = (argc == 1) || (argc == 2 && strcmp(cmd, "reboot") == 0 && strcmp(argv[1], "-q") == 0);
    if (!argsOk) {
      pkgSendError(cfd, "idroid-pkgd: invalid reboot arguments\n");
    } else {
      pkgRestartUserspace();
      pkgSendExit(cfd, 0);
    }
    goto done;
  }

  if (strcmp(cmd, "launchctl") == 0) {
    BOOL allowReload = NO;
    BOOL userspace = NO;
    if (argc >= 2 && strcmp(argv[1], "reboot") == 0) {
      allowReload = YES;
      userspace = YES;
    } else if (argc >= 3 && (strcmp(argv[1], "kickstart") == 0 || strcmp(argv[1], "stop") == 0)) {
      for (uint32_t i = 2; i < argc; ++i) {
        if (strcasestr(argv[i], "SpringBoard") != NULL) { allowReload = YES; break; }
      }
    }
    if (!allowReload) {
      pkgSendError(cfd, "idroid-pkgd: launchctl action not permitted\n");
    } else {
      if (userspace) pkgRestartUserspace();
      else pkgRestartSpringBoard();
      pkgSendExit(cfd, 0);
    }
    goto done;
  }

  if (rebootOnly) {
    pkgSendError(cfd, "idroid-pkgd: command not permitted for reboot helper\n");
    goto done;
  }

  if (strcmp(cmd, "sync") == 0) {
    if (argc != 1) {
      pkgSendError(cfd, "idroid-pkgd: invalid sync arguments\n");
    } else {
      sync();
      pkgSendExit(cfd, 0);
    }
    goto done;
  }

  if (strcmp(cmd, "whoami") == 0) {
    if (argc != 1) {
      pkgSendError(cfd, "idroid-pkgd: invalid whoami arguments\n");
    } else {
      pkgSendFrame(cfd, 'O', "root\n", 5);
      pkgSendExit(cfd, 0);
    }
    goto done;
  }

  if (strcmp(cmd, "uicache") == 0) {
    @autoreleasepool { registerJBApps(); }
    pkgSendExit(cfd, 0);
    goto done;
  }

  static const char* const kPkgManagers[] = {
      "apt-get", "apt", "dpkg", "dpkg-deb", "dpkg-query", "dpkg-divert", "dpkg-trigger",
  };
  for (size_t i = 0; i < sizeof(kPkgManagers) / sizeof(kPkgManagers[0]); ++i) {
    if (strcmp(cmd, kPkgManagers[i]) == 0) {
      char binPath[128];
      snprintf(binPath, sizeof binPath, "/var/jb/usr/bin/%s", cmd);
      char* orig0 = argv[0];
      argv[0] = binPath;
      pkgRunAllowedBinary(cfd, binPath, argc, argv);
      argv[0] = orig0;
      // Preserve our peer-authenticated giveMeRoot client and reboot helpers if apt/dpkg updated
      // Sileo, uikittools, launchctl, or system-cmds.
      @autoreleasepool {
        ensureSileoPkgClient(@"/private/var/jb/Applications/Sileo.app");
        ensureRebootHelpers();
      }
      goto done;
    }
  }

  static const char* const kScopedFileOps[] = {
      "mv", "cp", "rm", "mkdir", "chmod", "chown", "touch", "ln",
  };
  BOOL isFileOp = NO;
  for (size_t i = 0; i < sizeof(kScopedFileOps) / sizeof(kScopedFileOps[0]); ++i) {
    if (strcmp(cmd, kScopedFileOps[i]) == 0) { isFileOp = YES; break; }
  }
  if (isFileOp) {
    // Allow only a strict set of safe short flags (never -t / --target-directory or
    // unrecognized options that could shift positional path validation).
    uint32_t posIdx[kPkgMaxArgs];
    uint32_t nPos = 0;
    BOOL afterDashDash = NO;
    for (uint32_t i = 1; i < argc; ++i) {
      if (!afterDashDash && strcmp(argv[i], "--") == 0) { afterDashDash = YES; continue; }
      if (!afterDashDash && argv[i][0] == '-' && argv[i][1] != '\0') {
        if (argv[i][1] == '-') {
          pkgSendError(cfd, "idroid-pkgd: flag not permitted\n");
          goto done;
        }
        for (const char* f = argv[i] + 1; *f; ++f) {
          if (*f != 'f' && *f != 'r' && *f != 'R' && *f != 'p' && *f != 'v' &&
              *f != 'n' && *f != 's' && *f != 'i' && *f != 'a') {
            pkgSendError(cfd, "idroid-pkgd: flag not permitted\n");
            goto done;
          }
        }
        continue;
      }
      posIdx[nPos++] = i;
    }

    BOOL allowed = NO;
    if (strcmp(cmd, "mv") == 0 || strcmp(cmd, "cp") == 0) {
      if (nPos >= 2 && pkgIsWritablePath(argv[posIdx[nPos - 1]])) {
        allowed = YES;
        for (uint32_t k = 0; k + 1 < nPos; ++k) {
          if (!pkgIsReadableSourcePath(argv[posIdx[k]])) { allowed = NO; break; }
        }
      }
    } else if (strcmp(cmd, "ln") == 0) {
      if (nPos == 2 && pkgIsWritablePath(argv[posIdx[0]]) && pkgIsWritablePath(argv[posIdx[1]])) {
        allowed = YES;
      }
    } else if (strcmp(cmd, "chmod") == 0) {
      if (nPos >= 2 && pkgIsValidChmodMode(argv[posIdx[0]])) {
        allowed = YES;
        for (uint32_t k = 1; k < nPos; ++k) {
          if (!pkgIsWritablePath(argv[posIdx[k]])) { allowed = NO; break; }
        }
      }
    } else if (strcmp(cmd, "chown") == 0) {
      if (nPos >= 2 && pkgIsValidChownSpec(argv[posIdx[0]])) {
        allowed = YES;
        for (uint32_t k = 1; k < nPos; ++k) {
          if (!pkgIsWritablePath(argv[posIdx[k]])) { allowed = NO; break; }
        }
      }
    } else {  // rm, mkdir, touch
      if (nPos >= 1) {
        allowed = YES;
        for (uint32_t k = 0; k < nPos; ++k) {
          if (!pkgIsWritablePath(argv[posIdx[k]])) { allowed = NO; break; }
        }
      }
    }

    if (!allowed) {
      pkgSendError(cfd, "idroid-pkgd: path outside package-manager directories\n");
      goto done;
    }

    char binPath[128];
    snprintf(binPath, sizeof binPath, "/var/jb/usr/bin/%s", cmd);
    char* orig0 = argv[0];
    argv[0] = binPath;
    pkgRunAllowedBinary(cfd, binPath, argc, argv);
    argv[0] = orig0;
    goto done;
  }

  pkgSendError(cfd, "idroid-pkgd: command not permitted\n");

done:
  for (uint32_t i = 0; i < argc; ++i) free(argv[i]);
  free(argv);
  close(cfd);
}

static void watchPkgService(void) {
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
    mkdir("/private/var/idroid", 0755);
    unlink(kPkgSock);
    int sfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sfd < 0) {
      NSLog(@"pkgd: socket failed: %s", strerror(errno));
      return;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof addr.sun_path, "%s", kPkgSock);
    if (bind(sfd, (struct sockaddr*)&addr, sizeof addr) != 0) {
      NSLog(@"pkgd: bind %s failed: %s", kPkgSock, strerror(errno));
      close(sfd);
      return;
    }
    chmod(kPkgSock, 0666);
    if (listen(sfd, 16) != 0) {
      NSLog(@"pkgd: listen failed: %s", strerror(errno));
      close(sfd);
      return;
    }
    for (;;) {
      int cfd = accept(sfd, NULL, NULL);
      if (cfd < 0) {
        if (errno == EINTR) continue;
        break;
      }
      dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool { handlePkgClient(cfd); }
      });
    }
    close(sfd);
  });
}


// The Procursus bootstrap ships prep_bootstrap.sh, which builds the
// password database (pwd_mkdb) login(1)/pam_unix reads, runs the base
// packages' postinsts and sets mobile/root shells. Nothing ran it, so
// NewTerm answered "Login incorrect" before any password prompt even
// with correct passwd/master.passwd entries. Run it once at startup
// when present; it deletes itself on success. NO_PASSWORD_PROMPT skips
// its interactive password alert (accounts are seeded by fwprep).
static void prepBootstrap(void) {
  const char* script = "/var/jb/prep_bootstrap.sh";
  struct stat st;
  if (stat(script, &st) == 0) {
  char* argv[] = {"/var/jb/bin/sh", (char*)script, NULL};
  char* envp[] = {"NO_PASSWORD_PROMPT=1", "PATH=/var/jb/usr/bin:/var/jb/bin:/usr/bin:/bin", NULL};
  pid_t pid;
  int rc = posix_spawn(&pid, argv[0], NULL, NULL, argv, envp);
  if (rc != 0) {
    NSLog(@"prep_bootstrap: posix_spawn: %s", strerror(rc));
    return;
  }
  int status;
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
  }
  NSLog(@"prep_bootstrap: exited with status %d", status);
  }

  // Virtual dpkg packages (libkrw0-plugin etc.) build-sileo.sh records
  // can be missing after a clean install: fwprep seeds them before
  // boot, but the bootstrap is only extracted on first boot, after
  // fwprep ran. Without them apt refuses every install. Append any
  // missing ones here, where the bootstrap definitely exists.
  {
    NSString* statusPath = @"/var/jb/Library/dpkg/status";
    NSString* status = [NSString stringWithContentsOfFile:statusPath
                                                 encoding:NSUTF8StringEncoding
                                                    error:nil];
    if (status) {
      NSDictionary* virtualPkgs = @{
        @"firmware" : @"27.2.1", @"cy+os.ios" : @"27.2.1",
        @"cy+cpu.arm64" : @"0", @"org.swift.libswift" : @"5.0",
        @"libkrw0-plugin" : @"1.0",
      };
      NSMutableString* out = [status mutableCopy];
      for (NSString* pkg in virtualPkgs) {
        if (![status containsString:[@"\nPackage: " stringByAppendingFormat:@"%@\n", pkg]] &&
            ![status hasPrefix:[@"Package: " stringByAppendingFormat:@"%@\n", pkg]]) {
          [out appendFormat:@"\nPackage: %@\nStatus: install ok installed\n"
                             "Priority: required\nSection: System\n"
                             "Maintainer: iDroid\nArchitecture: iphoneos-arm64\n"
                             "Version: %@\nDescription: Virtual package (iDroid)\n",
                            pkg, virtualPkgs[pkg]];
        }
      }
      if (![out isEqualToString:status])
        [out writeToFile:statusPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    }
  }
  // Bootstrap extraction on the Android side cannot preserve root
  // ownership, so setuid tools land owned by mobile: sudo refuses to
  // run ("must be owned by uid 0 and have the setuid bit set") and su
  // says "not running setuid". Restore owner/mode every boot.
  struct { const char* path; mode_t mode; } fixups[] = {
    {"/var/jb/usr/bin/sudo", 04755},
    {"/var/jb/usr/bin/su", 04755},
    {"/var/jb/usr/bin/login", 04755},
    {"/var/jb/etc/sudo.conf", 0644},
    {"/var/jb/etc/sudoers", 0440},
    // libpam refuses modules/libpam not owned by root when the caller
    // is setuid root ("pam_start: System error" from su).
    {"/var/jb/usr/lib/libpam.2.dylib", 0755},
    {"/var/jb/usr/lib/pam", 0755},
    {"/var/jb/usr/lib/pam/pam_deny.so", 0755},
    {"/var/jb/usr/lib/pam/pam_group.so", 0755},
    {"/var/jb/usr/lib/pam/pam_launchd.so", 0755},
    {"/var/jb/usr/lib/pam/pam_nologin.so", 0755},
    {"/var/jb/usr/lib/pam/pam_permit.so", 0755},
    {"/var/jb/usr/lib/pam/pam_rootok.so", 0755},
    {"/var/jb/usr/lib/pam/pam_sacl.so", 0755},
    {"/var/jb/usr/lib/pam/pam_self.so", 0755},
    {"/var/jb/usr/lib/pam/pam_unix.so", 0755},
    {"/var/jb/usr/lib/pam/pam_uwtmp.so", 0755},
  };
  for (size_t i = 0; i < sizeof fixups / sizeof fixups[0]; i++) {
    if (chown(fixups[i].path, 0, 0) == 0) chmod(fixups[i].path, fixups[i].mode);
  }
}

int main(void) {
  @autoreleasepool {
    watchControls();
    prepBootstrap();
    watchPkgService();
    watchHome();  // first: SpringBoard may finish while the inbox is scanned
    dlopen("/System/Library/PrivateFrameworks/MobileContainerManager.framework/MobileContainerManager", RTLD_NOW);
    [NSFileManager.defaultManager createDirectoryAtPath:kInbox withIntermediateDirectories:YES attributes:nil error:nil];
    NSString* wake = [kInbox stringByAppendingPathComponent:@".wake"];
    struct stat st;
    if (lstat(wake.fileSystemRepresentation, &st) != 0 || !S_ISFIFO(st.st_mode)) {
      unlink(wake.fileSystemRepresentation);
      mkfifo(wake.fileSystemRepresentation, 0666);
    }
    // Read and write: there is always a writer (this), so a read waits instead of ending.
    int fd = open(wake.fileSystemRepresentation, O_RDWR | O_CLOEXEC);
    if (fd < 0) NSLog(@"%@: %s; looking every 10 s", wake, strerror(errno));
    while (true) {
      scan();
      char buf[64];
      if (fd < 0) sleep(10);
      else {
        ssize_t n = read(fd, buf, sizeof buf);
        if (n < 0 && errno != EINTR) return 1;  // launchd starts it again
        // An explicit request can only open our own app. Text never travels via the IPA inbox.
        if (n > 0 && memchr(buf, 'C', n)) @autoreleasepool {
          LSApplicationWorkspace *ws = [NSClassFromString(@"LSApplicationWorkspace") defaultWorkspace];
          if ([ws respondsToSelector:@selector(openApplicationWithBundleID:)])
            [ws openApplicationWithBundleID:@"dev.idroid.clip"];
        }
      }
    }
  }
}

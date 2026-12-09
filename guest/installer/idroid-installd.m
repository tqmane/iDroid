// The app installer: puts the apps the Android side unpacked from IPA files into iOS,
// and ensures preinstalled bootstrap apps (Irisin under /private/var/jb) are registered
// with LaunchServices on boot.
//
// The app (app/src/.../Installer.java) unpacks an IPA's Payload/ into the inbox,
// /private/var/mobile/Media/iDroidInbox/NAME (as NAME.part, renamed when whole), then writes
// a byte to the FIFO .wake there. This daemon waits on that FIFO and installs every whole
// entry of the inbox, oldest first; also when it starts, for what came while iOS was not
// running. An entry is gone afterwards; an app that cannot be installed is said in an alert.
//
// How an app is installed: iOS 27's LaunchServices registers apps only for installd, and
// installd checks the signature an app came with (an IPA's own, or none, does not pass).
// What does: the bundle goes into a bundle container of containermanagerd's, the app gets
// its data container, and a rebuild of LaunchServices' database asks installd what is
// installed: it reports the bundles of its containers, ours too, and they are registered
// as user apps. Apps encrypted by the App Store (FairPlay) are refused: nothing here can
// decrypt them.
//
// It also tells the app when the Home Screen is up (SpringBoard has finished starting, its
// Apple logo boot screen gone): it writes kHomeReady, which the app watches (HomeReady.java)
// to end its boot animation. The app removes the file before it boots iOS.
#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <notify.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

@interface LSApplicationWorkspace : NSObject
+ (instancetype)defaultWorkspace;
- (BOOL)_LSPrivateRebuildApplicationDatabasesForSystemApps:(BOOL)system internal:(BOOL)internal user:(BOOL)user;
- (BOOL)applicationIsInstalled:(NSString*)bundleID;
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

typedef void* SpawnActions;
extern int spawnActionsInit(SpawnActions* actions) __asm__("_posix_spawn_file_actions_init");
extern int spawnActionsDestroy(SpawnActions* actions) __asm__("_posix_spawn_file_actions_destroy");
extern int spawnActionsAddOpen(SpawnActions* actions, int fd, const char* path, int oflag, mode_t mode)
    __asm__("_posix_spawn_file_actions_addopen");
extern int spawnProcess(pid_t* pid, const char* path, const SpawnActions* actions,
                        const void* attrp, char* const argv[], char* const envp[])
    __asm__("_posix_spawn");

static NSString* const kInbox = @"/private/var/mobile/Media/iDroidInbox";
// (Not in /var/run, which the boot makes anew: the app watches the directory.)
static const char kHomeReady[] = "/private/var/idroid/home-ready";

static void ensureMobileDir(const char* path) {
  struct stat st;
  if (lstat(path, &st) == 0) {
    if (S_ISDIR(st.st_mode) && st.st_uid == 0) lchown(path, 501, 501);
    return;
  }
  if (mkdir(path, 0755) == 0) lchown(path, 501, 501);
}

// Registers preinstalled Irisin (/private/var/jb/Applications/irisin.app) when bundled in the
// root. Runs irisin-install's rebuildIconCache first; if LaunchServices still does not list
// wiki.qaq.irisin, exposes /Applications/irisin.app as a symlink to the rootless bundle (so
// realpath keeps /private/var/jb/Applications/irisin.app/irisin for irisind's PeerAuthenticator)
// and rebuilds the system app database.
static void ensureIrisin(void) {
  static const char kIrisinApp[] = "/private/var/jb/Applications/irisin.app";
  static const char kIrisinInfo[] = "/private/var/jb/Applications/irisin.app/Info.plist";
  static const char kIrisinHelper[] = "/private/var/jb/usr/libexec/irisin-install";
  if (access(kIrisinInfo, R_OK) != 0) return;

  ensureMobileDir("/private/var/mobile");
  ensureMobileDir("/private/var/mobile/Documents");
  ensureMobileDir("/private/var/mobile/Documents/wiki.qaq.irisin");

  LSApplicationWorkspace* ws = [NSClassFromString(@"LSApplicationWorkspace") defaultWorkspace];
  if ([ws applicationIsInstalled:@"wiki.qaq.irisin"]) return;

  if (access(kIrisinHelper, X_OK) == 0) {
    static const char kJobFile[] = "/private/var/tmp/irisin-rebuild.json";
    static const char kJobJson[] = "{\"rebuildIconCache\":{}}\n";
    int jfd = open(kJobFile, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (jfd >= 0) {
      (void)write(jfd, kJobJson, sizeof kJobJson - 1);
      close(jfd);
      SpawnActions fa = NULL;
      if (spawnActionsInit(&fa) == 0) {
        spawnActionsAddOpen(&fa, STDIN_FILENO, kJobFile, O_RDONLY, 0);
        spawnActionsAddOpen(&fa, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
        char* const argv[] = {(char*)kIrisinHelper, NULL};
        char* const envp[] = {(char*)"PATH=/var/jb/usr/bin:/var/jb/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                              (char*)"DISABLE_TWEAKS=1", NULL};
        pid_t pid = 0;
        if (spawnProcess(&pid, kIrisinHelper, &fa, NULL, argv, envp) == 0 && pid > 0) {
          int status = 0;
          (void)waitpid(pid, &status, 0);
        }
        spawnActionsDestroy(&fa);
      }
      unlink(kJobFile);
    }
  }

  if (![ws applicationIsInstalled:@"wiki.qaq.irisin"]) {
    struct stat st;
    if (lstat("/Applications/irisin.app", &st) != 0) {
      (void)symlink(kIrisinApp, "/Applications/irisin.app");
    }
    [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES internal:NO user:NO];
  }
  NSLog(@"Irisin registration checked (installed=%d)", [ws applicationIsInstalled:@"wiki.qaq.irisin"]);
}

// kHomeReady once SpringBoard says it has finished starting (written whole: the app sees it
// appear by its name).
static void watchHome(void) {
  static int token;
  notify_register_dispatch("com.apple.springboard.finishedstartup", &token,
                           dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^(int t) {
    (void)t;
    ensureIrisin();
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

// Installs the entry (a directory with Payload/X.app). Returns why not, or nil when it did.
static NSString* installEntry(NSString* entry, NSString** name) {
  NSFileManager* fm = NSFileManager.defaultManager;
  NSString* payload = [entry stringByAppendingPathComponent:@"Payload"];
  NSArray* apps = [[fm contentsOfDirectoryAtPath:payload error:nil]
      filteredArrayUsingPredicate:[NSPredicate predicateWithFormat:@"pathExtension == 'app'"]];
  if (apps.count != 1) return @"The IPA file does not have one app in it.";
  NSString* app = [payload stringByAppendingPathComponent:apps[0]];
  *name = [apps[0] stringByDeletingPathExtension];
  NSDictionary* info = [NSDictionary dictionaryWithContentsOfFile:[app stringByAppendingPathComponent:@"Info.plist"]];
  NSString* bundleID = info[@"CFBundleIdentifier"], *exe = info[@"CFBundleExecutable"];
  if (![bundleID isKindOfClass:NSString.class] || ![exe isKindOfClass:NSString.class])
    return @"Its Info.plist has no bundle identifier or executable.";
  id shown = info[@"CFBundleDisplayName"] ?: info[@"CFBundleName"];
  if ([shown isKindOfClass:NSString.class]) *name = shown;
  NSString* problem = executableProblem([app stringByAppendingPathComponent:exe]);
  if (problem) return problem;
  // What the Android side wrote is rw for its owner only: as an install leaves it.
  chmod(app.fileSystemRepresentation, 0755);
  for (NSString* rel in [fm enumeratorAtPath:app]) chmod([app stringByAppendingPathComponent:rel].fileSystemRepresentation, 0755);

  NSError* err = nil;
  NSURL* bundle = container(@"MCMAppContainer", bundleID, &err);
  if (!bundle || !container(@"MCMAppDataContainer", bundleID, &err))
    return [NSString stringWithFormat:@"No container for it: %@", err.localizedDescription];
  for (NSString* old in [fm contentsOfDirectoryAtPath:bundle.path error:nil])  // an update: its data stays
    if ([old.pathExtension isEqualToString:@"app"]) [fm removeItemAtPath:[bundle.path stringByAppendingPathComponent:old] error:nil];
  if (![fm moveItemAtPath:app toPath:[bundle.path stringByAppendingPathComponent:apps[0]] error:&err])
    return err.localizedDescription;

  LSApplicationWorkspace* ws = [NSClassFromString(@"LSApplicationWorkspace") defaultWorkspace];
  NSDate* t0 = [NSDate date];
  [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES internal:NO user:NO];
  NSLog(@"%@ installed, LaunchServices rebuilt in %.1f s", bundleID, -t0.timeIntervalSinceNow);
  return [ws applicationIsInstalled:bundleID] ? nil : @"LaunchServices did not register it.";
}

// Installs every whole entry of the inbox, oldest first (names start with the time).
static void scan(void) {
  NSFileManager* fm = NSFileManager.defaultManager;
  NSArray* names = [[fm contentsOfDirectoryAtPath:kInbox error:nil] sortedArrayUsingSelector:@selector(compare:)];
  for (NSString* n in names) {
    if ([n hasPrefix:@"."] || [n hasSuffix:@".part"]) continue;
    @autoreleasepool {
      NSString* entry = [kInbox stringByAppendingPathComponent:n], *name = n;
      NSString* why = installEntry(entry, &name);
      [fm removeItemAtPath:entry error:nil];
      if (why) alert([NSString stringWithFormat:@"Cannot install “%@”", name], why);
    }
  }
}

int main(void) {
  @autoreleasepool {
    watchHome();  // first: SpringBoard may finish while the inbox is scanned
    dlopen("/System/Library/PrivateFrameworks/MobileContainerManager.framework/MobileContainerManager", RTLD_NOW);
    ensureIrisin();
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
      else if (read(fd, buf, sizeof buf) < 0 && errno != EINTR) return 1;  // launchd starts it again
    }
  }
}

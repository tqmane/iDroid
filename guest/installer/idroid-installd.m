// SPDX-License-Identifier: GPL-3.0-or-later

// The app installer & guest helper daemon:
//   1. Installs unpacked IPA bundles from /private/var/mobile/Media/iDroidInbox into
//      MCMAppContainer + MCMAppDataContainer and rebuilds LaunchServices.
//   2. Ad-hoc signs unsigned or partially signed Mach-O executables, frameworks, dylibs,
//      and plug-ins inside installed .app bundles (both during installation and at boot for
//      already-installed bundles under /private/var/containers/Bundle/Application) so iOS 27's
//      dyld never aborts embedded frameworks with "missing code signature".
//   3. Signals kHomeReady on com.apple.springboard.finishedstartup and registers preinstalled
//      rootless apps such as Sileo under /private/var/jb/Applications.
#import <CommonCrypto/CommonDigest.h>
#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <notify.h>
#include <pthread.h>
#include <spawn.h>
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

static NSString* const kInbox = @"/private/var/mobile/Media/iDroidInbox";
// (Not in /var/run, which the boot makes anew: the app watches the directory.)
static const char kHomeReady[] = "/private/var/idroid/home-ready";
static pthread_mutex_t g_install_lock = PTHREAD_MUTEX_INITIALIZER;

static inline uint32_t readBE32(const uint8_t* p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void writeBE32(uint8_t* p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

static inline uint64_t readBE64(const uint8_t* p) {
  return ((uint64_t)readBE32(p) << 32) | (uint64_t)readBE32(p + 4);
}

// ---- In-process Mach-O ad-hoc code signer --------------------------------------------------

// Checks whether a thin 64-bit ARM64 Mach-O slice already carries a structurally valid
// LC_CODE_SIGNATURE (CS_SuperBlob 0xfade0cc0 containing a CS_CodeDirectory 0xfade0c02).
static bool sliceHasValidCodeSignature(const uint8_t* slice, size_t len) {
  if (len < sizeof(struct mach_header_64)) return false;
  const struct mach_header_64* mh = (const struct mach_header_64*)slice;
  if (mh->magic != MH_MAGIC_64 || mh->cputype != CPU_TYPE_ARM64) return false;
  if (sizeof(*mh) + (size_t)mh->sizeofcmds > len) return false;

  uint64_t leFileOff = 0, leFileSize = 0;
  bool hasLinkedit = false;
  uint32_t sigOff = 0, sigSize = 0;
  bool hasSig = false;

  size_t off = sizeof(*mh);
  for (uint32_t i = 0; i < mh->ncmds && off + sizeof(struct load_command) <= sizeof(*mh) + mh->sizeofcmds; ++i) {
    const struct load_command* lc = (const struct load_command*)(slice + off);
    if (lc->cmdsize < sizeof(*lc) || off + lc->cmdsize > sizeof(*mh) + mh->sizeofcmds) return false;
    if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
      const struct segment_command_64* seg = (const struct segment_command_64*)lc;
      if (strncmp(seg->segname, "__LINKEDIT", 16) == 0) {
        leFileOff = seg->fileoff;
        leFileSize = seg->filesize;
        hasLinkedit = true;
      }
    } else if (lc->cmd == LC_CODE_SIGNATURE && lc->cmdsize >= sizeof(struct linkedit_data_command)) {
      const struct linkedit_data_command* sig = (const struct linkedit_data_command*)lc;
      sigOff = sig->dataoff;
      sigSize = sig->datasize;
      hasSig = true;
    }
    off += lc->cmdsize;
  }
  if (!hasLinkedit || !hasSig || sigSize < 20) return false;
  if ((uint64_t)sigOff < leFileOff || (uint64_t)sigOff + sigSize > leFileOff + leFileSize) return false;
  if ((size_t)sigOff + sigSize > len) return false;

  const uint8_t* blob = slice + sigOff;
  if (readBE32(blob) != 0xfade0cc0u) return false;
  uint32_t totalLen = readBE32(blob + 4);
  uint32_t count = readBE32(blob + 8);
  if (totalLen > sigSize || totalLen < 12 || count > 32 || 12 + (uint64_t)count * 8 > totalLen) return false;
  for (uint32_t k = 0; k < count; ++k) {
    uint32_t type = readBE32(blob + 12 + k * 8);
    uint32_t boff = readBE32(blob + 16 + k * 8);
    if (boff + 44 > totalLen) continue;
    if (type == 0 && readBE32(blob + boff) == 0xfade0c02u) {
      uint32_t cdLen = readBE32(blob + boff + 4);
      if (boff + cdLen <= totalLen) return true;
    }
  }
  return false;
}

// Builds an ad-hoc signed thin ARM64 Mach-O from `slice` (len bytes), returning signed bytes
// or nil if the file cannot be signed.
static NSData* buildAdHocSignedSlice(const uint8_t* slice, size_t len, NSString* ident) {
  if (len < sizeof(struct mach_header_64)) return nil;
  const struct mach_header_64* origMh = (const struct mach_header_64*)slice;
  if (origMh->magic != MH_MAGIC_64 || origMh->cputype != CPU_TYPE_ARM64) return nil;
  if (sizeof(*origMh) + (size_t)origMh->sizeofcmds > len) return nil;

  NSMutableData* out = [NSMutableData dataWithBytes:slice length:len];
  uint8_t* buf = (uint8_t*)out.mutableBytes;
  struct mach_header_64* mh = (struct mach_header_64*)buf;

  size_t linkeditCmdOff = 0;
  size_t sigCmdOff = 0;
  uint64_t firstContentOff = UINT64_MAX;
  uint64_t textOff = 0, textSize = 0;

  size_t off = sizeof(*mh);
  size_t cmdEnd = sizeof(*mh) + mh->sizeofcmds;
  for (uint32_t i = 0; i < mh->ncmds && off + sizeof(struct load_command) <= cmdEnd; ++i) {
    const struct load_command* lc = (const struct load_command*)(buf + off);
    if (lc->cmdsize < sizeof(*lc) || off + lc->cmdsize > cmdEnd) return nil;
    if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
      const struct segment_command_64* seg = (const struct segment_command_64*)lc;
      if (strncmp(seg->segname, "__LINKEDIT", 16) == 0) {
        linkeditCmdOff = off;
      } else if (strncmp(seg->segname, "__TEXT", 16) == 0) {
        textOff = seg->fileoff;
        textSize = seg->filesize;
      }
      if (seg->fileoff > 0 && seg->filesize > 0 && seg->fileoff < firstContentOff) {
        firstContentOff = seg->fileoff;
      }
      const struct section_64* secs = (const struct section_64*)((const uint8_t*)seg + sizeof(*seg));
      uint32_t maxSecs = (seg->cmdsize - (uint32_t)sizeof(*seg)) / (uint32_t)sizeof(struct section_64);
      uint32_t nsects = seg->nsects < maxSecs ? seg->nsects : maxSecs;
      for (uint32_t s = 0; s < nsects; ++s) {
        if (secs[s].offset > 0 && secs[s].size > 0 && secs[s].offset < firstContentOff) {
          firstContentOff = secs[s].offset;
        }
      }
    } else if (lc->cmd == LC_CODE_SIGNATURE && lc->cmdsize >= sizeof(struct linkedit_data_command)) {
      sigCmdOff = off;
    }
    off += lc->cmdsize;
  }
  if (!linkeditCmdOff) return nil;

  uint32_t codeLimit = 0;
  if (sigCmdOff) {
    const struct linkedit_data_command* oldSig = (const struct linkedit_data_command*)(buf + sigCmdOff);
    const struct segment_command_64* le = (const struct segment_command_64*)(buf + linkeditCmdOff);
    if (oldSig->dataoff >= le->fileoff && oldSig->dataoff <= len) {
      codeLimit = (oldSig->dataoff + 15u) & ~15u;
    }
  }
  if (!codeLimit) {
    codeLimit = ((uint32_t)len + 15u) & ~15u;
  }

  if (!sigCmdOff) {
    if (cmdEnd + sizeof(struct linkedit_data_command) > firstContentOff) {
      NSLog(@"ad-hoc sign (%@): no header padding for LC_CODE_SIGNATURE (cmdEnd=%zu first=%llu)",
            ident, cmdEnd, (unsigned long long)firstContentOff);
      return nil;
    }
    sigCmdOff = cmdEnd;
    struct linkedit_data_command newSig = {};
    newSig.cmd = LC_CODE_SIGNATURE;
    newSig.cmdsize = sizeof(struct linkedit_data_command);
    memcpy(buf + sigCmdOff, &newSig, sizeof(newSig));
    mh->ncmds += 1;
    mh->sizeofcmds += sizeof(struct linkedit_data_command);
  }

  if (out.length < codeLimit) {
    [out setLength:codeLimit];
  } else if (out.length > codeLimit) {
    [out setLength:codeLimit];
  }
  buf = (uint8_t*)out.mutableBytes;
  mh = (struct mach_header_64*)buf;

  const char* identCStr = ident.UTF8String ?: "dev.idroid.unsigned";
  uint32_t identLen = (uint32_t)strlen(identCStr) + 1;

  bool addEnts = (mh->filetype == MH_EXECUTE);
  NSData* entsBlob = nil;
  if (addEnts) {
    NSString* xml = [NSString stringWithFormat:
        @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
         "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
         "<plist version=\"1.0\">\n<dict>\n"
         "\t<key>application-identifier</key>\n\t<string>0000000000.%@</string>\n"
         "\t<key>get-task-allow</key>\n\t<true/>\n"
         "</dict>\n</plist>\n", ident];
    NSData* xmlBytes = [xml dataUsingEncoding:NSUTF8StringEncoding];
    uint32_t ebLen = 8 + (uint32_t)xmlBytes.length;
    NSMutableData* eb = [NSMutableData dataWithLength:ebLen];
    uint8_t* ep = (uint8_t*)eb.mutableBytes;
    writeBE32(ep + 0, 0xfade7171u);
    writeBE32(ep + 4, ebLen);
    memcpy(ep + 8, xmlBytes.bytes, xmlBytes.length);
    entsBlob = eb;
  }

  uint32_t nSpecialSlots = addEnts ? 5 : 0;
  uint32_t nCodeSlots = (codeLimit + 4095u) / 4096u;
  uint32_t cdHeaderSize = 88;  // CS_CodeDirectory v0x20400 (execSegBase/Limit/Flags included)
  uint32_t identOff = cdHeaderSize;
  uint32_t hashesOff = (identOff + identLen + 15u) & ~15u;
  uint32_t hashOff = hashesOff + nSpecialSlots * 32u;
  uint32_t cdLen = hashOff + nCodeSlots * 32u;

  uint32_t blobCount = addEnts ? 2 : 1;
  uint32_t sbHeaderSize = 12 + blobCount * 8;
  uint32_t cdOffsetInSB = (sbHeaderSize + 15u) & ~15u;
  uint32_t entsOffsetInSB = (cdOffsetInSB + cdLen + 15u) & ~15u;
  uint32_t sbTotalLen = addEnts ? (entsOffsetInSB + (uint32_t)entsBlob.length) : (cdOffsetInSB + cdLen);
  uint32_t sigDataSize = (sbTotalLen + 15u) & ~15u;

  // Update __LINKEDIT and LC_CODE_SIGNATURE before hashing pages 0..codeLimit so page 0's
  // SHA-256 matches the exact final bytes on disk.
  struct segment_command_64* le = (struct segment_command_64*)(buf + linkeditCmdOff);
  uint64_t newLeFilesize = ((uint64_t)codeLimit + sigDataSize) - le->fileoff;
  le->filesize = newLeFilesize;
  uint64_t minVmSize = (newLeFilesize + 0x3fffull) & ~0x3fffull;
  if (le->vmsize < minVmSize) le->vmsize = minVmSize;

  struct linkedit_data_command* sigCmd = (struct linkedit_data_command*)(buf + sigCmdOff);
  sigCmd->dataoff = codeLimit;
  sigCmd->datasize = sigDataSize;

  [out setLength:(NSUInteger)codeLimit + sigDataSize];
  buf = (uint8_t*)out.mutableBytes;
  mh = (struct mach_header_64*)buf;

  uint8_t* sb = buf + codeLimit;
  memset(sb, 0, sigDataSize);
  writeBE32(sb + 0, 0xfade0cc0u);  // CSMAGIC_EMBEDDED_SIGNATURE
  writeBE32(sb + 4, sbTotalLen);
  writeBE32(sb + 8, blobCount);
  writeBE32(sb + 12, 0u);          // CSSLOT_CODEDIRECTORY
  writeBE32(sb + 16, cdOffsetInSB);
  if (addEnts) {
    writeBE32(sb + 20, 5u);        // CSSLOT_ENTITLEMENTS
    writeBE32(sb + 24, entsOffsetInSB);
    memcpy(sb + entsOffsetInSB, entsBlob.bytes, entsBlob.length);
  }

  uint8_t* cd = sb + cdOffsetInSB;
  writeBE32(cd + 0, 0xfade0c02u);  // CSMAGIC_CODEDIRECTORY
  writeBE32(cd + 4, cdLen);
  writeBE32(cd + 8, 0x00020400u);  // CS_SUPPORTSEXECSEG
  writeBE32(cd + 12, 0x00000002u); // CS_ADHOC
  writeBE32(cd + 16, hashOff);
  writeBE32(cd + 20, identOff);
  writeBE32(cd + 24, nSpecialSlots);
  writeBE32(cd + 28, nCodeSlots);
  writeBE32(cd + 32, codeLimit);
  cd[36] = 32;                     // SHA-256 digest length
  cd[37] = 2;                      // CS_HASHTYPE_SHA256
  cd[38] = 0;                      // platform
  cd[39] = 12;                     // 2^12 = 4096-byte pages
  writeBE32(cd + 40, 0);           // spare2
  writeBE32(cd + 44, 0);           // scatterOffset
  writeBE32(cd + 48, 0);           // teamOffset
  writeBE32(cd + 52, 0);           // spare3
  writeBE32(cd + 56, 0);           // codeLimit64 high
  writeBE32(cd + 60, 0);           // codeLimit64 low
  writeBE32(cd + 64, (uint32_t)(textOff >> 32));
  writeBE32(cd + 68, (uint32_t)textOff);
  writeBE32(cd + 72, (uint32_t)(textSize >> 32));
  writeBE32(cd + 76, (uint32_t)textSize);
  uint64_t execFlags = (mh->filetype == MH_EXECUTE) ? 1ull /* CS_EXECSEG_MAIN_BINARY */ : 0ull;
  writeBE32(cd + 80, (uint32_t)(execFlags >> 32));
  writeBE32(cd + 84, (uint32_t)execFlags);

  memcpy(cd + identOff, identCStr, identLen);

  // Special slot -5 (entitlements hash) if entitlements were embedded.
  if (addEnts) {
    CC_SHA256(entsBlob.bytes, (CC_LONG)entsBlob.length, cd + hashOff - 5 * 32);
  }
  // Code page hashes across [0, codeLimit).
  for (uint32_t p = 0; p < nCodeSlots; ++p) {
    uint32_t pOff = p * 4096u;
    uint32_t pLen = (codeLimit - pOff) < 4096u ? (codeLimit - pOff) : 4096u;
    CC_SHA256(buf + pOff, (CC_LONG)pLen, cd + hashOff + p * 32u);
  }
  return out;
}

// Ensures a Mach-O file at `path` has a valid ARM64 LC_CODE_SIGNATURE. Non-Mach-O files and
// already-signed Mach-Os are skipped without touching disk. Returns true if re-signed.
static bool ensureMachOSigned(NSString* path, NSString* defaultIdent) {
  int fd = open(path.fileSystemRepresentation, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  uint8_t hdr[32];
  ssize_t n = pread(fd, hdr, sizeof(hdr), 0);
  close(fd);
  if (n < 4) return false;

  uint32_t mLE = 0;
  memcpy(&mLE, hdr, 4);
  uint32_t mBE = readBE32(hdr);
  if (mLE != MH_MAGIC_64 && mBE != 0xCAFEBABEu && mBE != 0xCAFEBABFu) return false;

  NSError* err = nil;
  NSData* data = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:&err];
  if (!data || data.length < sizeof(struct mach_header_64)) return false;

  const uint8_t* bytes = (const uint8_t*)data.bytes;
  const uint8_t* bestSlice = NULL;
  size_t bestLen = 0;
  int bestRank = -1;

  if (mLE == MH_MAGIC_64) {
    const struct mach_header_64* mh = (const struct mach_header_64*)bytes;
    if (mh->cputype != CPU_TYPE_ARM64) return false;
    if (sliceHasValidCodeSignature(bytes, data.length)) return false;
    bestSlice = bytes;
    bestLen = data.length;
    bestRank = 1;
  } else if (mBE == 0xCAFEBABEu && data.length >= 8) {
    uint32_t nfat = readBE32(bytes + 4);
    for (uint32_t i = 0; i < nfat && 8 + (size_t)(i + 1) * 20 <= data.length; ++i) {
      const uint8_t* a = bytes + 8 + i * 20;
      uint32_t cputype = readBE32(a);
      uint32_t cpusub = readBE32(a + 4) & 0xffu;
      uint32_t off = readBE32(a + 8);
      uint32_t sz = readBE32(a + 12);
      if ((cpu_type_t)cputype != CPU_TYPE_ARM64 || (uint64_t)off + sz > data.length) continue;
      int rank = (cpusub == 2) ? 2 : 1;
      if (rank > bestRank) {
        bestRank = rank;
        bestSlice = bytes + off;
        bestLen = sz;
      }
    }
    if (!bestSlice || sliceHasValidCodeSignature(bestSlice, bestLen)) return false;
  } else if (mBE == 0xCAFEBABFu && data.length >= 8) {
    uint32_t nfat = readBE32(bytes + 4);
    for (uint32_t i = 0; i < nfat && 8 + (size_t)(i + 1) * 32 <= data.length; ++i) {
      const uint8_t* a = bytes + 8 + i * 32;
      uint32_t cputype = readBE32(a);
      uint32_t cpusub = readBE32(a + 4) & 0xffu;
      uint64_t off = readBE64(a + 8);
      uint64_t sz = readBE64(a + 16);
      if ((cpu_type_t)cputype != CPU_TYPE_ARM64 || off + sz > data.length) continue;
      int rank = (cpusub == 2) ? 2 : 1;
      if (rank > bestRank) {
        bestRank = rank;
        bestSlice = bytes + off;
        bestLen = (size_t)sz;
      }
    }
    if (!bestSlice || sliceHasValidCodeSignature(bestSlice, bestLen)) return false;
  }

  if (!bestSlice) return false;
  NSString* ident = defaultIdent.length ? defaultIdent : path.lastPathComponent;
  NSData* signedData = buildAdHocSignedSlice(bestSlice, bestLen, ident);
  if (!signedData) return false;

  NSString* tmp = [path stringByAppendingString:@".idsign"];
  unlink(tmp.fileSystemRepresentation);
  if (![signedData writeToFile:tmp options:0 error:&err]) {
    NSLog(@"ad-hoc sign write %@ failed: %@", tmp, err.localizedDescription);
    return false;
  }
  lchown(tmp.fileSystemRepresentation, 0, 0);
  chmod(tmp.fileSystemRepresentation, 0755);
  if (rename(tmp.fileSystemRepresentation, path.fileSystemRepresentation) != 0) {
    unlink(tmp.fileSystemRepresentation);
    NSLog(@"ad-hoc sign rename %@ failed: %s", path, strerror(errno));
    return false;
  }
  NSLog(@"ad-hoc signed unsigned Mach-O: %@", path);
  return true;
}

static NSUInteger adHocSignBundle(NSString* appPath, NSString* bundleID) {
  NSFileManager* fm = NSFileManager.defaultManager;
  NSDictionary* info = [NSDictionary dictionaryWithContentsOfFile:[appPath stringByAppendingPathComponent:@"Info.plist"]];
  NSString* mainExe = [info[@"CFBundleExecutable"] isKindOfClass:NSString.class] ? info[@"CFBundleExecutable"] : nil;
  NSUInteger signedCount = 0;
  for (NSString* rel in [fm enumeratorAtPath:appPath]) {
    @autoreleasepool {
      NSString* full = [appPath stringByAppendingPathComponent:rel];
      struct stat st;
      if (lstat(full.fileSystemRepresentation, &st) != 0 || !S_ISREG(st.st_mode)) continue;
      NSString* ident = (mainExe && [rel isEqualToString:mainExe]) ? bundleID : full.lastPathComponent;
      if (ensureMachOSigned(full, ident)) signedCount++;
    }
  }
  return signedCount;
}

// Repairs any already-installed user apps under /private/var/containers/Bundle/Application
// whose embedded frameworks or executables lack LC_CODE_SIGNATURE (such as iMonos.app).
static void repairInstalledApps(void) {
  NSString* containersRoot = @"/private/var/containers/Bundle/Application";
  NSFileManager* fm = NSFileManager.defaultManager;
  NSArray<NSString*>* uuids = [fm contentsOfDirectoryAtPath:containersRoot error:nil];
  for (NSString* uuid in uuids) {
    if ([uuid hasPrefix:@"."]) continue;
    NSString* dir = [containersRoot stringByAppendingPathComponent:uuid];
    for (NSString* item in [fm contentsOfDirectoryAtPath:dir error:nil]) {
      if (![item.pathExtension isEqualToString:@"app"]) continue;
      NSString* app = [dir stringByAppendingPathComponent:item];
      NSDictionary* info = [NSDictionary dictionaryWithContentsOfFile:[app stringByAppendingPathComponent:@"Info.plist"]];
      NSString* bid = [info[@"CFBundleIdentifier"] isKindOfClass:NSString.class] ? info[@"CFBundleIdentifier"] : item.stringByDeletingPathExtension;
      NSUInteger n = adHocSignBundle(app, bid);
      if (n > 0) NSLog(@"repaired %lu unsigned Mach-O file(s) in %@", (unsigned long)n, app);
    }
  }
}

// ---- Irisin & IPA installation -------------------------------------------------------------

static void ensureMobileDir(const char* path) {
  struct stat st;
  if (lstat(path, &st) == 0) {
    if (S_ISDIR(st.st_mode) && st.st_uid == 0) lchown(path, 501, 501);
    return;
  }
  if (mkdir(path, 0755) == 0) lchown(path, 501, 501);
}

static void removeStaleIrisinSymlink(void) {
  struct stat st;
  if (lstat("/Applications/irisin.app", &st) == 0 && S_ISLNK(st.st_mode)) {
    unlink("/Applications/irisin.app");
  }
}

static void fixRootOwnedBundlePermissions(NSString* rootPath) {
  NSFileManager* fm = NSFileManager.defaultManager;
  lchown(rootPath.fileSystemRepresentation, 0, 0);
  chmod(rootPath.fileSystemRepresentation, 0755);
  for (NSString* rel in [fm enumeratorAtPath:rootPath]) {
    NSString* full = [rootPath stringByAppendingPathComponent:rel];
    const char* cpath = full.fileSystemRepresentation;
    struct stat st;
    if (lstat(cpath, &st) != 0) continue;
    lchown(cpath, 0, 0);
    if (!S_ISLNK(st.st_mode)) chmod(cpath, 0755);
  }
}


static bool dpkgNeedsConfigure(void) {
  FILE* f = fopen("/private/var/jb/Library/dpkg/status", "r");
  if (!f) return false;
  char line[256];
  bool unpacked = false;
  while (fgets(line, sizeof line, f)) {
    if (strcmp(line, "Status: install ok unpacked\n") == 0) {
      unpacked = true;
      break;
    }
  }
  fclose(f);
  return unpacked;
}

static void configureBootstrapPackages(void) {
  if (!dpkgNeedsConfigure() || access("/private/var/jb/usr/bin/dpkg", X_OK) != 0) return;
  NSLog(@"configuring rootless bootstrap packages");
  char* argv[] = {(char*)"/var/jb/usr/bin/dpkg", (char*)"--configure", (char*)"-a", NULL};
  char* envp[] = {
      (char*)"PATH=/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/sbin:/var/jb/bin:/usr/sbin:/usr/bin:/sbin:/bin",
      (char*)"DEBIAN_FRONTEND=noninteractive",
      (char*)"DPKG_FRONTEND_LOCKED=true",
      (char*)"TERM=dumb",
      NULL,
  };
  pid_t pid = 0;
  int rc = posix_spawn(&pid, argv[0], NULL, NULL, argv, envp);
  if (rc != 0) {
    NSLog(@"dpkg configure spawn failed: %s", strerror(rc));
    return;
  }
  int status = 0;
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  NSLog(@"dpkg configure exit %d", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
}

static void removeLegacyIrisinRegistration(LSApplicationWorkspace* ws) {
  // Skip the container lookup entirely once no Irisin payload remains: on this firmware a
  // lookup for a bundle id that has never been registered aborts the caller instead of
  // returning nil, which killed the installer right after the home-ready pass.
  if (access("/private/var/jb/Applications/irisin.app/Info.plist", R_OK) != 0) return;
  NSError* err = nil;
  NSURL* bundle = nil;
  @try {
    bundle = [[NSClassFromString(@"MCMContainer") containerWithIdentifier:@"wiki.qaq.irisin" createIfNecessary:NO existed:NULL error:&err] url];
  } @catch (__unused NSException* e) {
    bundle = nil;
  }
  if (!bundle) return;
  NSFileManager* fm = NSFileManager.defaultManager;
  bool removed = false;
  for (NSString* item in [fm contentsOfDirectoryAtPath:bundle.path error:nil]) {
    if ([item.pathExtension isEqualToString:@"app"]) {
      [fm removeItemAtPath:[bundle.path stringByAppendingPathComponent:item] error:nil];
      removed = true;
    }
  }
  if (removed) {
    [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES internal:NO user:NO];
    NSLog(@"removed legacy Irisin registration");
  }
}

static NSURL* container(NSString* cls, NSString* bundleID, NSError** err) {
  BOOL existed = NO;
  return [[NSClassFromString(cls) containerWithIdentifier:bundleID createIfNecessary:YES existed:&existed error:err] url];
}

static void ensureIrisin(void) {
  NSString* srcApp = @"/private/var/jb/Applications/irisin.app";
  NSString* srcExe = [srcApp stringByAppendingPathComponent:@"irisin"];
  if (access([srcApp stringByAppendingPathComponent:@"Info.plist"].fileSystemRepresentation, R_OK) != 0) return;

  pthread_mutex_lock(&g_install_lock);
  removeStaleIrisinSymlink();
  ensureMobileDir("/private/var/mobile");
  ensureMobileDir("/private/var/mobile/Documents");
  ensureMobileDir("/private/var/mobile/Documents/wiki.qaq.irisin");

  NSError* err = nil;
  NSURL* bundle = container(@"MCMAppContainer", @"wiki.qaq.irisin", &err);
  if (!bundle || !container(@"MCMAppDataContainer", @"wiki.qaq.irisin", &err)) {
    NSLog(@"Irisin container unavailable: %@", err.localizedDescription);
    pthread_mutex_unlock(&g_install_lock);
    return;
  }

  NSString* dstApp = [bundle.path stringByAppendingPathComponent:@"irisin.app"];
  NSString* dstExe = [dstApp stringByAppendingPathComponent:@"irisin"];
  LSApplicationWorkspace* ws = [NSClassFromString(@"LSApplicationWorkspace") defaultWorkspace];
  NSData* srcBytes = [NSData dataWithContentsOfFile:srcExe];
  NSData* dstBytes = [NSData dataWithContentsOfFile:dstExe];
  struct stat exeSt;
  bool upToDate = srcBytes != nil && dstBytes != nil && [srcBytes isEqualToData:dstBytes]
      && stat(dstExe.fileSystemRepresentation, &exeSt) == 0
      && exeSt.st_uid == 0 && (exeSt.st_mode & S_IXUSR) != 0 && (exeSt.st_mode & (S_IWGRP | S_IWOTH)) == 0;
  if (upToDate && [ws applicationIsInstalled:@"wiki.qaq.irisin"]) {
    pthread_mutex_unlock(&g_install_lock);
    return;
  }

  NSFileManager* fm = NSFileManager.defaultManager;
  NSString* staged = [bundle.path stringByAppendingPathComponent:@"irisin.app.new"];
  [fm removeItemAtPath:staged error:nil];
  if (![fm copyItemAtPath:srcApp toPath:staged error:&err]) {
    NSLog(@"Irisin bundle copy failed: %@", err.localizedDescription);
    pthread_mutex_unlock(&g_install_lock);
    return;
  }
  lchown(bundle.path.fileSystemRepresentation, 0, 0);
  chmod(bundle.path.fileSystemRepresentation, 0755);
  fixRootOwnedBundlePermissions(staged);

  for (NSString* old in [fm contentsOfDirectoryAtPath:bundle.path error:nil]) {
    if ([old.pathExtension isEqualToString:@"app"])
      [fm removeItemAtPath:[bundle.path stringByAppendingPathComponent:old] error:nil];
  }
  if (![fm moveItemAtPath:staged toPath:dstApp error:&err]) {
    [fm removeItemAtPath:staged error:nil];
    NSLog(@"Irisin bundle commit failed: %@", err.localizedDescription);
    pthread_mutex_unlock(&g_install_lock);
    return;
  }

  NSDate* t0 = [NSDate date];
  [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES internal:NO user:NO];
  NSLog(@"Irisin registered in %.1f s (installed=%d)", -t0.timeIntervalSinceNow,
        [ws applicationIsInstalled:@"wiki.qaq.irisin"]);
  pthread_mutex_unlock(&g_install_lock);
}

// Mirrors any rootless .app bundles installed into /private/var/jb/Applications (such as
// Fila.app, Filza.app, NewTerm.app) into MCMAppContainer + MCMAppDataContainer, ad-hoc
// signs unsigned Mach-Os, and rebuilds LaunchServices so they appear on the Home Screen.
static void syncRootlessApps(void) {
  if (access(kHomeReady, F_OK) != 0) return;
  NSString* jbApps = @"/private/var/jb/Applications";
  NSFileManager* fm = NSFileManager.defaultManager;
  NSArray<NSString*>* items = [fm contentsOfDirectoryAtPath:jbApps error:nil];
  pthread_mutex_lock(&g_install_lock);
  LSApplicationWorkspace* ws = [NSClassFromString(@"LSApplicationWorkspace") defaultWorkspace];
  bool changed = false;
  NSMutableSet<NSString*>* activeBids = [NSMutableSet set];
  for (NSString* item in items) {
    if (![item.pathExtension isEqualToString:@"app"] || [item isEqualToString:@"irisin.app"]) continue;
    @autoreleasepool {
      NSString* srcApp = [jbApps stringByAppendingPathComponent:item];
      NSDictionary* info = [NSDictionary dictionaryWithContentsOfFile:[srcApp stringByAppendingPathComponent:@"Info.plist"]];
      NSString* bid = info[@"CFBundleIdentifier"];
      NSString* exe = info[@"CFBundleExecutable"];
      if (![bid isKindOfClass:NSString.class] || ![exe isKindOfClass:NSString.class] || !bid.length || !exe.length) continue;
      [activeBids addObject:bid];
      NSString* srcExe = [srcApp stringByAppendingPathComponent:exe];
      struct stat srcSt;
      if (stat(srcExe.fileSystemRepresentation, &srcSt) != 0) continue;
      NSError* err = nil;
      NSURL* bundle = container(@"MCMAppContainer", bid, &err);
      if (!bundle || !container(@"MCMAppDataContainer", bid, &err)) continue;
      NSString* dstApp = [bundle.path stringByAppendingPathComponent:item];
      NSString* stampPath = [bundle.path stringByAppendingPathComponent:@".idroid-rootless"];
      NSString* wantStamp = [NSString stringWithFormat:@"%@:%lld:%ld\n", bid, (long long)srcSt.st_size, (long)srcSt.st_mtime];
      NSString* haveStamp = [NSString stringWithContentsOfFile:stampPath encoding:NSUTF8StringEncoding error:nil];
      if ([haveStamp isEqualToString:wantStamp] && [fm fileExistsAtPath:dstApp] && [ws applicationIsInstalled:bid]) continue;
      NSString* staged = [bundle.path stringByAppendingPathComponent:[item stringByAppendingString:@".new"]];
      [fm removeItemAtPath:staged error:nil];
      if (![fm copyItemAtPath:srcApp toPath:staged error:&err]) {
        NSLog(@"rootless app copy %@ failed: %@", srcApp, err.localizedDescription);
        continue;
      }
      adHocSignBundle(staged, bid);
      lchown(bundle.path.fileSystemRepresentation, 0, 0);
      chmod(bundle.path.fileSystemRepresentation, 0755);
      fixRootOwnedBundlePermissions(staged);
      for (NSString* old in [fm contentsOfDirectoryAtPath:bundle.path error:nil]) {
        if ([old.pathExtension isEqualToString:@"app"])
          [fm removeItemAtPath:[bundle.path stringByAppendingPathComponent:old] error:nil];
      }
      if (![fm moveItemAtPath:staged toPath:dstApp error:&err]) {
        [fm removeItemAtPath:staged error:nil];
        continue;
      }
      [wantStamp writeToFile:stampPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
      NSLog(@"synced rootless app %@ (%@)", item, bid);
      changed = true;
    }
  }
  NSString* containersRoot = @"/private/var/containers/Bundle/Application";
  for (NSString* uuid in [fm contentsOfDirectoryAtPath:containersRoot error:nil]) {
    if ([uuid hasPrefix:@"."]) continue;
    NSString* dir = [containersRoot stringByAppendingPathComponent:uuid];
    NSString* stampPath = [dir stringByAppendingPathComponent:@".idroid-rootless"];
    NSString* stamp = [NSString stringWithContentsOfFile:stampPath encoding:NSUTF8StringEncoding error:nil];
    if (!stamp.length) continue;
    NSString* bid = [[stamp componentsSeparatedByString:@":"] firstObject];
    if (bid.length && ![activeBids containsObject:bid]) {
      for (NSString* old in [fm contentsOfDirectoryAtPath:dir error:nil]) {
        if ([old.pathExtension isEqualToString:@"app"])
          [fm removeItemAtPath:[dir stringByAppendingPathComponent:old] error:nil];
      }
      [fm removeItemAtPath:stampPath error:nil];
      NSLog(@"removed uninstalled rootless app %@", bid);
      changed = true;
    }
  }
  if (changed) {
    [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES internal:NO user:NO];
  }
  pthread_mutex_unlock(&g_install_lock);
}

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
      @autoreleasepool {
        configureBootstrapPackages();
        removeLegacyIrisinRegistration([NSClassFromString(@"LSApplicationWorkspace") defaultWorkspace]);
        syncRootlessApps();
        repairInstalledApps();
      }
    });
  });
}

static void alert(NSString* title, NSString* message) {
  NSLog(@"%@: %@", title, message);
  displayNotice(0, 0 /* plain alert */, NULL, NULL, NULL, (__bridge CFStringRef)title,
                (__bridge CFStringRef)message, CFSTR("OK"));
}

static NSString* executableProblem(NSString* path) {
  NSData* d = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:nil];
  if (d.length < sizeof(struct mach_header_64)) return @"Its executable is missing.";
  const uint8_t* base = (const uint8_t*)d.bytes;
  NSMutableArray<NSNumber*>* slices = [NSMutableArray array];
  uint32_t magic = *(const uint32_t*)base;
  if (magic == FAT_CIGAM) {
    uint32_t n = OSSwapBigToHostInt32(((const struct fat_header*)base)->nfat_arch);
    const struct fat_arch* a = (const struct fat_arch*)(base + sizeof(struct fat_header));
    for (uint32_t i = 0; i < n && (const uint8_t*)(a + i + 1) <= base + d.length; ++i)
      if ((cpu_type_t)OSSwapBigToHostInt32(a[i].cputype) == CPU_TYPE_ARM64) [slices addObject:@(OSSwapBigToHostInt32(a[i].offset))];
  } else if (magic == FAT_CIGAM_64) {
    uint32_t n = OSSwapBigToHostInt32(((const struct fat_header*)base)->nfat_arch);
    const struct fat_arch_64* a = (const struct fat_arch_64*)(base + sizeof(struct fat_header));
    for (uint32_t i = 0; i < n && (const uint8_t*)(a + i + 1) <= base + d.length; ++i)
      if ((cpu_type_t)OSSwapBigToHostInt32(a[i].cputype) == CPU_TYPE_ARM64) [slices addObject:@(OSSwapBigToHostInt64(a[i].offset))];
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

static NSString* installEntry(NSString* entry, NSString** name) {
  NSFileManager* fm = NSFileManager.defaultManager;
  NSString* payload = [entry stringByAppendingPathComponent:@"Payload"];
  NSArray* apps = [[fm contentsOfDirectoryAtPath:payload error:nil]
      filteredArrayUsingPredicate:[NSPredicate predicateWithFormat:@"pathExtension == 'app'"]];
  if (apps.count != 1) return @"The IPA file does not have one app in it.";
  NSString* app = [payload stringByAppendingPathComponent:apps[0]];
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
  if (![bundleID isKindOfClass:NSString.class] || ![exe isKindOfClass:NSString.class])
    return @"Its Info.plist has no bundle identifier or executable.";
  id shown = info[@"CFBundleDisplayName"] ?: info[@"CFBundleName"];
  if ([shown isKindOfClass:NSString.class]) *name = shown;
  NSString* problem = executableProblem([app stringByAppendingPathComponent:exe]);
  if (problem) return problem;

  adHocSignBundle(app, bundleID);
  fixRootOwnedBundlePermissions(app);

  pthread_mutex_lock(&g_install_lock);
  NSError* err = nil;
  NSURL* bundle = container(@"MCMAppContainer", bundleID, &err);
  if (!bundle || !container(@"MCMAppDataContainer", bundleID, &err)) {
    pthread_mutex_unlock(&g_install_lock);
    return [NSString stringWithFormat:@"No container for it: %@", err.localizedDescription];
  }
  for (NSString* old in [fm contentsOfDirectoryAtPath:bundle.path error:nil])
    if ([old.pathExtension isEqualToString:@"app"]) [fm removeItemAtPath:[bundle.path stringByAppendingPathComponent:old] error:nil];
  if (![fm moveItemAtPath:app toPath:[bundle.path stringByAppendingPathComponent:apps[0]] error:&err]) {
    pthread_mutex_unlock(&g_install_lock);
    return err.localizedDescription;
  }

  LSApplicationWorkspace* ws = [NSClassFromString(@"LSApplicationWorkspace") defaultWorkspace];
  NSDate* t0 = [NSDate date];
  [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES internal:NO user:NO];
  NSLog(@"%@ installed, LaunchServices rebuilt in %.1f s", bundleID, -t0.timeIntervalSinceNow);
  BOOL installed = [ws applicationIsInstalled:bundleID];
  pthread_mutex_unlock(&g_install_lock);
  return installed ? nil : @"LaunchServices did not register it.";
}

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
    removeStaleIrisinSymlink();
    watchHome();
    dlopen("/System/Library/PrivateFrameworks/MobileContainerManager.framework/MobileContainerManager", RTLD_NOW);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
      @autoreleasepool {
        repairInstalledApps();
        if (access(kHomeReady, F_OK) == 0) {
          ensureIrisin();
          syncRootlessApps();
        }
      }
    });
    [NSFileManager.defaultManager createDirectoryAtPath:kInbox withIntermediateDirectories:YES attributes:nil error:nil];
    NSString* wake = [kInbox stringByAppendingPathComponent:@".wake"];
    struct stat st;
    if (lstat(wake.fileSystemRepresentation, &st) != 0 || !S_ISFIFO(st.st_mode)) {
      unlink(wake.fileSystemRepresentation);
      mkfifo(wake.fileSystemRepresentation, 0666);
    }
    int fd = open(wake.fileSystemRepresentation, O_RDWR | O_CLOEXEC);
    if (fd < 0) NSLog(@"%@: %s; looking every 10 s", wake, strerror(errno));
    static dispatch_source_t jbTimer;
    jbTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0,
                                     dispatch_get_global_queue(QOS_CLASS_UTILITY, 0));
    if (jbTimer) {
      dispatch_source_set_timer(jbTimer, dispatch_time(DISPATCH_TIME_NOW, 4 * NSEC_PER_SEC),
                                4 * NSEC_PER_SEC, 1 * NSEC_PER_SEC);
      dispatch_source_set_event_handler(jbTimer, ^{ @autoreleasepool { syncRootlessApps(); } });
      dispatch_resume(jbTimer);
    }
    while (true) {
      scan();
      syncRootlessApps();
      char buf[64];
      if (fd < 0) sleep(10);
      else if (read(fd, buf, sizeof buf) < 0 && errno != EINTR) return 1;
    }
  }
}

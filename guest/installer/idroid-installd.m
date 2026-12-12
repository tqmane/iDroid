// SPDX-License-Identifier: GPL-3.0-or-later

// The app installer: puts the apps the Android side unpacked from IPA files into iOS,
// ad-hoc signs unsigned or partially signed Mach-O binaries inside user bundles, and
// registers rootless package-manager apps (Sileo and any /var/jb/Applications/*.app).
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
// accepts any signature.
//
// It also tells the app when the Home Screen is up (SpringBoard has finished starting, its
// Apple logo boot screen gone): it writes kHomeReady, which the app watches (HomeReady.java)
// to end its boot animation. The app removes the file before it boots iOS.
#import <CommonCrypto/CommonDigest.h>
#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <poll.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <notify.h>
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>

#include "adhoc_sign.h"
#import "install_transaction.h"
#import "install_registration.h"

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

// ---- In-process ARM64 Mach-O ad-hoc SHA-256 code signer ------------------------------------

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
  bool hasCD = false, hasXml = false, hasDer = false;
  for (uint32_t k = 0; k < count; ++k) {
    uint32_t type = readBE32(blob + 12 + k * 8);
    uint32_t boff = readBE32(blob + 16 + k * 8);
    if (boff + 8 > totalLen) continue;
    uint32_t magic = readBE32(blob + boff);
    uint32_t blen = readBE32(blob + boff + 4);
    if (boff + blen > totalLen) continue;
    if (type == 0 && magic == 0xfade0c02u && blen >= 44) hasCD = true;
    else if (magic == 0xfade7171u) hasXml = true;
    else if (magic == 0xfade7172u && blen > 8 && blob[boff + 8] == 0x70) hasDer = true;
  }
  if (!hasCD) return false;
  if (mh->filetype == MH_EXECUTE) return hasXml && hasDer;
  return true;
}


static void derAppendTLV(NSMutableData* dst, uint8_t tag, const void* body, size_t len) {
  [dst appendBytes:&tag length:1];
  if (len < 128) {
    uint8_t b = (uint8_t)len;
    [dst appendBytes:&b length:1];
  } else if (len < 256) {
    uint8_t hdr[2] = {0x81, (uint8_t)len};
    [dst appendBytes:hdr length:2];
  } else {
    uint8_t hdr[3] = {0x82, (uint8_t)((len >> 8) & 0xff), (uint8_t)(len & 0xff)};
    [dst appendBytes:hdr length:3];
  }
  if (len > 0) [dst appendBytes:body length:len];
}

static NSData* derUTF8(NSString* str) {
  NSData* b = [str dataUsingEncoding:NSUTF8StringEncoding] ?: [NSData data];
  NSMutableData* out = [NSMutableData dataWithCapacity:b.length + 4];
  derAppendTLV(out, 0x0c, b.bytes, b.length);
  return out;
}

static NSData* derPair(NSString* key, NSData* valDer) {
  NSMutableData* body = [NSMutableData data];
  [body appendData:derUTF8(key)];
  [body appendData:valDer];
  NSMutableData* seq = [NSMutableData dataWithCapacity:body.length + 4];
  derAppendTLV(seq, 0x30, body.bytes, body.length);
  return seq;
}

// Encodes Apple CSSLOT_DER_ENTITLEMENTS (0xfade7172) for a third-party ad-hoc signed app.
static NSData* buildDerEntitlementsBlob(NSString* ident) {
  NSString* appId = [NSString stringWithFormat:@"IDROID0000.%@", ident];
  uint8_t trueVal = 0xff;
  NSMutableData* boolTrue = [NSMutableData data];
  derAppendTLV(boolTrue, 0x01, &trueVal, 1);

  NSData* kcgElem = derUTF8(appId);
  NSMutableData* kcgSeq = [NSMutableData data];
  derAppendTLV(kcgSeq, 0x30, kcgElem.bytes, kcgElem.length);

  NSMutableData* pairs = [NSMutableData data];
  [pairs appendData:derPair(@"application-identifier", derUTF8(appId))];
  [pairs appendData:derPair(@"com.apple.developer.team-identifier", derUTF8(@"IDROID0000"))];
  [pairs appendData:derPair(@"get-task-allow", boolTrue)];
  [pairs appendData:derPair(@"keychain-access-groups", kcgSeq)];

  NSMutableData* dict = [NSMutableData data];
  derAppendTLV(dict, 0xb0, pairs.bytes, pairs.length);  // CoreEntitlements dict tag

  uint8_t verOne = 1;
  NSMutableData* outerBody = [NSMutableData data];
  derAppendTLV(outerBody, 0x02, &verOne, 1);
  [outerBody appendData:dict];

  NSMutableData* derPayload = [NSMutableData data];
  derAppendTLV(derPayload, 0x70, outerBody.bytes, outerBody.length);  // CoreEntitlements root tag

  uint32_t blobLen = 8 + (uint32_t)derPayload.length;
  NSMutableData* blob = [NSMutableData dataWithLength:blobLen];
  uint8_t* p = (uint8_t*)blob.mutableBytes;
  writeBE32(p + 0, 0xfade7172u);  // CSMAGIC_EMBEDDED_DER_ENTITLEMENTS
  writeBE32(p + 4, blobLen);
  memcpy(p + 8, derPayload.bytes, derPayload.length);
  return blob;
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
    } else if (lc->cmd == LC_ENCRYPTION_INFO_64 && lc->cmdsize >= sizeof(struct encryption_info_command_64)) {
      const struct encryption_info_command_64* enc = (const struct encryption_info_command_64*)lc;
      if (enc->cryptid != 0) {
        NSLog(@"warning: Mach-O (%@) has FairPlay LC_ENCRYPTION_INFO_64 cryptid=%u (encrypted App Store IPA cannot execute without decryption)",
              ident, enc->cryptid);
      }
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

  [out setLength:codeLimit];
  buf = (uint8_t*)out.mutableBytes;
  mh = (struct mach_header_64*)buf;

  const char* identCStr = ident.UTF8String ?: "dev.idroid.unsigned";
  uint32_t identLen = (uint32_t)strlen(identCStr) + 1;

  bool addEnts = (mh->filetype == MH_EXECUTE);
  NSData* entsBlob = nil;
  NSData* derEntsBlob = nil;
  if (addEnts) {
    NSString* xml = [NSString stringWithFormat:
        @"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
         "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
         "<plist version=\"1.0\">\n<dict>\n"
         "\t<key>application-identifier</key>\n\t<string>IDROID0000.%@</string>\n"
         "\t<key>com.apple.developer.team-identifier</key>\n\t<string>IDROID0000</string>\n"
         "\t<key>get-task-allow</key>\n\t<true/>\n"
         "\t<key>keychain-access-groups</key>\n\t<array>\n\t\t<string>IDROID0000.%@</string>\n\t</array>\n"
         "</dict>\n</plist>\n", ident, ident];
    NSData* xmlBytes = [xml dataUsingEncoding:NSUTF8StringEncoding];
    uint32_t ebLen = 8 + (uint32_t)xmlBytes.length;
    NSMutableData* eb = [NSMutableData dataWithLength:ebLen];
    uint8_t* ep = (uint8_t*)eb.mutableBytes;
    writeBE32(ep + 0, 0xfade7171u);
    writeBE32(ep + 4, ebLen);
    memcpy(ep + 8, xmlBytes.bytes, xmlBytes.length);
    entsBlob = eb;
    derEntsBlob = buildDerEntitlementsBlob(ident);
  }

  const uint32_t pageShift = 14u;  // 16384-byte ARM64 iOS pages
  const uint32_t pageSize = 1u << pageShift;
  uint32_t nSpecialSlots = addEnts ? 7 : 0;
  uint32_t nCodeSlots = (codeLimit + pageSize - 1u) / pageSize;
  uint32_t cdHeaderSize = 88;  // CS_CodeDirectory v0x20400 (execSegBase/Limit/Flags included)
  uint32_t identOff = cdHeaderSize;
  uint32_t hashesOff = (identOff + identLen + 15u) & ~15u;
  uint32_t hashOff = hashesOff + nSpecialSlots * 32u;
  uint32_t cdLen = hashOff + nCodeSlots * 32u;

  uint32_t blobCount = addEnts ? 3 : 1;
  uint32_t sbHeaderSize = 12 + blobCount * 8;
  uint32_t cdOffsetInSB = (sbHeaderSize + 15u) & ~15u;
  uint32_t entsOffsetInSB = (cdOffsetInSB + cdLen + 15u) & ~15u;
  uint32_t derOffsetInSB = addEnts ? ((entsOffsetInSB + (uint32_t)entsBlob.length + 15u) & ~15u) : 0;
  uint32_t sbTotalLen = addEnts ? (derOffsetInSB + (uint32_t)derEntsBlob.length) : (cdOffsetInSB + cdLen);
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
    writeBE32(sb + 28, 7u);        // CSSLOT_DER_ENTITLEMENTS
    writeBE32(sb + 32, derOffsetInSB);
    memcpy(sb + entsOffsetInSB, entsBlob.bytes, entsBlob.length);
    memcpy(sb + derOffsetInSB, derEntsBlob.bytes, derEntsBlob.length);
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
  cd[39] = (uint8_t)pageShift;     // 2^14 = 16384-byte pages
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

  // Special slots -5 (XML entitlements) and -7 (DER entitlements).
  if (addEnts) {
    CC_SHA256(entsBlob.bytes, (CC_LONG)entsBlob.length, cd + hashOff - 5 * 32);
    CC_SHA256(derEntsBlob.bytes, (CC_LONG)derEntsBlob.length, cd + hashOff - 7 * 32);
  }
  // Code page hashes across [0, codeLimit).
  for (uint32_t p = 0; p < nCodeSlots; ++p) {
    uint32_t pOff = p * pageSize;
    uint32_t pLen = (codeLimit - pOff) < pageSize ? (codeLimit - pOff) : pageSize;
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
// whose embedded frameworks or executables lack LC_CODE_SIGNATURE.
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
      NSString* bid = [info[@"CFBundleIdentifier"] isKindOfClass:NSString.class]
          ? info[@"CFBundleIdentifier"]
          : item.stringByDeletingPathExtension;
      NSUInteger n = adHocSignBundle(app, bid);
      if (n > 0) NSLog(@"repaired %lu unsigned Mach-O file(s) in %@", (unsigned long)n, app);
    }
  }
}

static NSURL* container(NSString* cls, NSString* bundleID, NSError** err) {
  BOOL existed = NO;
  return [[NSClassFromString(cls) containerWithIdentifier:bundleID createIfNecessary:YES existed:&existed error:err] url];
}

// Registers Sileo and any other .app bundles installed in /private/var/jb/Applications into
// MCMAppContainer + LaunchServices so they appear on the Home Screen and launch under iOS 27.
static void registerJBApps(void) {
  NSFileManager* fm = NSFileManager.defaultManager;
  NSArray<NSString*>* items = [fm contentsOfDirectoryAtPath:kJBApps error:nil];
  if (!items.count) return;

  pthread_mutex_lock(&g_install_lock);
  LSApplicationWorkspace* ws = [NSClassFromString(@"LSApplicationWorkspace") defaultWorkspace];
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

      NSError* err = nil;
      NSURL* bundle = container(@"MCMAppContainer", bundleID, &err);
      if (!bundle || !container(@"MCMAppDataContainer", bundleID, &err)) {
        NSLog(@"JB app %@: container failed: %@", bundleID, err.localizedDescription);
        continue;
      }

      NSString* dstApp = [bundle.path stringByAppendingPathComponent:item];
      struct stat dstSt;
      bool upToDate = (stat([dstApp stringByAppendingPathComponent:exe].fileSystemRepresentation, &dstSt) == 0 &&
                       dstSt.st_size == srcSt.st_size && dstSt.st_mtime >= srcSt.st_mtime);
      if (upToDate && [ws applicationIsInstalled:bundleID]) continue;

      if (!upToDate) {
        for (NSString* old in [fm contentsOfDirectoryAtPath:bundle.path error:nil]) {
          if ([old.pathExtension isEqualToString:@"app"])
            [fm removeItemAtPath:[bundle.path stringByAppendingPathComponent:old] error:nil];
        }
        if (![fm copyItemAtPath:srcApp toPath:dstApp error:&err]) {
          NSLog(@"JB app %@: copy failed: %@", bundleID, err.localizedDescription);
          continue;
        }
        chmod(dstApp.fileSystemRepresentation, 0755);
        for (NSString* rel in [fm enumeratorAtPath:dstApp]) {
          chmod([dstApp stringByAppendingPathComponent:rel].fileSystemRepresentation, 0755);
        }
        NSUInteger signedN = adHocSignBundle(dstApp, bundleID);
        if (signedN > 0) NSLog(@"JB app %@: ad-hoc signed %lu Mach-O file(s)", bundleID, (unsigned long)signedN);
      }
      needRebuild = true;
      NSLog(@"JB app %@ staged from %@", bundleID, srcApp);
    }
  }

  if (needRebuild) {
    NSDate* t0 = [NSDate date];
    [ws _LSPrivateRebuildApplicationDatabasesForSystemApps:YES internal:NO user:NO];
    NSLog(@"JB apps registered, LaunchServices rebuilt in %.1f s", -t0.timeIntervalSinceNow);
  }
  pthread_mutex_unlock(&g_install_lock);
}

// kHomeReady once SpringBoard says it has finished starting (written whole: the app sees it
// appear by its name). Also triggers post-boot unsigned-app repair and /var/jb app registration.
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
        pthread_mutex_lock(&g_install_lock);
        repairInstalledApps();
        pthread_mutex_unlock(&g_install_lock);
        registerJBApps();
      }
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

// The signing identifier for a Mach-O at `path`: its parent bundle's CFBundleIdentifier if
// an Info.plist sits beside it (cached per directory), otherwise the file's own name.
static NSString* signingIdentifier(NSString* path, NSMutableDictionary<NSString*, id>* cache) {
  NSString* dir = path.stringByDeletingLastPathComponent;
  id cached = cache[dir];
  if (cached) return [cached isKindOfClass:NSString.class] ? (NSString*)cached : path.lastPathComponent;
  NSData* data = [NSData dataWithContentsOfFile:[dir stringByAppendingPathComponent:@"Info.plist"]];
  NSDictionary* info = data ? [NSPropertyListSerialization propertyListWithData:data
                                                                        options:NSPropertyListImmutable
                                                                         format:NULL
                                                                          error:nil] : nil;
  id bid = [info isKindOfClass:NSDictionary.class] ? info[@"CFBundleIdentifier"] : nil;
  if ([bid isKindOfClass:NSString.class] && ((NSString*)bid).length > 0) {
    cache[dir] = bid;
    return (NSString*)bid;
  }
  cache[dir] = NSNull.null;
  return path.lastPathComponent;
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
  for (NSString* rel in entries) {
    chmod([app stringByAppendingPathComponent:rel].fileSystemRepresentation, 0755);
  }
  NSUInteger signedCount = adHocSignBundle(app, bundleID);
  if (signedCount > 0) NSLog(@"%@: ad-hoc signed %lu Mach-O binaries", bundleID, (unsigned long)signedCount);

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

int main(void) {
  @autoreleasepool {
    watchControls();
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

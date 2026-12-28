// SPDX-License-Identifier: GPL-3.0-or-later

// Clean-room Anisette v3 / v1 provider bridge for AuthKit's akd on iDroid.
//
// On non-Apple hardware without a physical Secure Enclave (SEP) or FairPlayIOKit
// kernel extension, adid cannot locally mint hardware-bound Anisette headers
// (X-Apple-I-MD / X-Apple-I-MD-M / X-Apple-I-MD-RINFO). This dylib hooks
// AKNativeAnisetteService inside akd and supplies valid Anisette data from a
// user-configurable Anisette v3 (or v1) server (default: https://ani.sidestore.io,
// configurable via /private/var/idroid/anisette.conf).

#import <Foundation/Foundation.h>
#import <objc/message.h>
#import <objc/runtime.h>
#include <TargetConditionals.h>
#include <CommonCrypto/CommonDigest.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#include <zlib.h>

static NSString *const kConfPath = @"/private/var/idroid/anisette.conf";
static NSString *const kStatePath = @"/private/var/idroid/anisette-state.json";
static NSString *const kAmdStatePath = @"/private/var/idroid/anisette-state-amd.json";
static NSString *const kMetaPath = @"/private/var/idroid/anisette-meta.json";
static NSString *const kLivePath = @"/private/var/idroid/anisette-live.json";
static NSString *const kSmbiosPath = @"/private/var/idroid/smbios.conf";
static NSString *const kLogPath = @"/private/var/idroid/anisette.log";
static NSString *const kDefaultServerURL = @"http://127.0.0.1:6969";

static BOOL isLocalAuthdURL(NSString *u) {
  if (!u.length) return NO;
  NSString *lu = u.lowercaseString;
  return [lu hasPrefix:@"http://127.0.0.1"] || [lu hasPrefix:@"http://localhost"];
}

static NSLock *gEraseLock = nil;
static NSMutableDictionary<NSString *, NSNumber *> *gLastEraseAt = nil;

static BOOL allowEraseNow(NSString *key) {
  if (!key.length) return NO;
  if (!gEraseLock) return YES;
  NSTimeInterval now = [NSDate timeIntervalSinceReferenceDate];
  [gEraseLock lock];
  NSNumber *prev = gLastEraseAt[key];
  BOOL allow = (!prev || (now - prev.doubleValue) >= 15.0);
  if (allow) gLastEraseAt[key] = @(now);
  [gEraseLock unlock];
  return allow;
}

static NSData *httpRequestPlain(NSString *method, NSURL *url, NSData *body,
                                NSString *contentType, NSInteger *statusOut);

static NSLock *gLock = nil;
static NSURLSession *gInternalSession = nil;
static NSDictionary<NSString *, NSString *> *gCachedHeaders = nil;
static NSTimeInterval gCachedAt = 0;
static NSDictionary<NSString *, NSString *> *gCachedAmdHeaders = nil;
static NSTimeInterval gCachedAmdAt = 0;
static NSDictionary<NSString *, NSString *> *gCachedMeta = nil;
static time_t gCachedMetaMtime = 0;
static BOOL gIsProvider = NO;
static NSString *gProcName = nil;
static BOOL gEnabled = YES;
static NSString *gServerURL = nil;
static NSString *gSpURL = nil;
static NSString *gMescalURL = nil;
static NSString *gAbsintheURL = nil;
static NSString *gKbsyncURL = nil;
static NSLock *gSpLock = nil;
static NSMutableDictionary<NSNumber *, NSDictionary *> *gSpSessions = nil;
static uint32_t gNextSpSessionID = 0x40000001u;

static void alog(NSString *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
  va_end(ap);

  NSDateFormatter *df = [[NSDateFormatter alloc] init];
  df.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
  df.dateFormat = @"HH:mm:ss.SSS";
  NSString *proc = gProcName ?: [NSProcessInfo processInfo].processName ?: @"?";
  NSString *line = [NSString stringWithFormat:@"[%@] [%@] %@\n", [df stringFromDate:[NSDate date]], proc, msg];
  NSData *data = [line dataUsingEncoding:NSUTF8StringEncoding];
  if (!data) return;

  int fd = open(kLogPath.UTF8String, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
  if (fd >= 0) {
    if (gIsProvider) (void)fchmod(fd, 0666);
    (void)write(fd, data.bytes, data.length);
    close(fd);
  }
}

static NSString *iso8601NowUTC(void) {
  NSDateFormatter *df = [[NSDateFormatter alloc] init];
  df.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
  df.timeZone = [NSTimeZone timeZoneWithAbbreviation:@"UTC"];
  df.dateFormat = @"yyyy-MM-dd'T'HH:mm:ss'Z'";
  return [df stringFromDate:[NSDate date]];
}

static void loadConfig(void) {
  gEnabled = YES;
  gServerURL = kDefaultServerURL;
  gSpURL = nil;
  gMescalURL = nil;
  gAbsintheURL = nil;
  gKbsyncURL = nil;
  BOOL allowRemote = NO;
  BOOL sawLegacyDefault = NO;

  NSFileManager *fm = [NSFileManager defaultManager];
  [fm createDirectoryAtPath:@"/private/var/idroid"
      withIntermediateDirectories:YES
                       attributes:nil
                            error:nil];

  NSString *txt = [NSString stringWithContentsOfFile:kConfPath
                                            encoding:NSUTF8StringEncoding
                                               error:nil];
  if (!txt || txt.length == 0) {
    NSString *def = [NSString stringWithFormat:@"enabled=1\nurl=%@\n", kDefaultServerURL];
    [def writeToFile:kConfPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    chmod(kConfPath.UTF8String, 0644);
    gSpURL = gServerURL;
    gMescalURL = [gServerURL stringByAppendingString:@"/mescal"];
    gKbsyncURL = [gServerURL stringByAppendingString:@"/kbsync"];
    return;
  }

  for (NSString *raw in [txt componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
    NSString *line = [raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    if (line.length == 0 || [line hasPrefix:@"#"]) continue;
    NSRange eq = [line rangeOfString:@"="];
    if (eq.location == NSNotFound) continue;
    NSString *k = [[line substringToIndex:eq.location]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    NSString *v = [[line substringFromIndex:eq.location + 1]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    if ([k isEqualToString:@"enabled"]) {
      gEnabled = !([v isEqualToString:@"0"] || [v.lowercaseString isEqualToString:@"false"]);
    } else if ([k isEqualToString:@"allow_remote"]) {
      allowRemote = ([v isEqualToString:@"1"] || [v.lowercaseString isEqualToString:@"true"]);
    } else if ([k isEqualToString:@"url"] && v.length > 0) {
      while ([v hasSuffix:@"/"]) v = [v substringToIndex:v.length - 1];
      gServerURL = v;
    } else if ([k isEqualToString:@"sp_url"] && v.length > 0) {
      while ([v hasSuffix:@"/"]) v = [v substringToIndex:v.length - 1];
      gSpURL = v;
    } else if ([k isEqualToString:@"mescal_url"] && v.length > 0) {
      while ([v hasSuffix:@"/"]) v = [v substringToIndex:v.length - 1];
      gMescalURL = v;
    } else if ([k isEqualToString:@"absinthe_url"] && v.length > 0) {
      while ([v hasSuffix:@"/"]) v = [v substringToIndex:v.length - 1];
      gAbsintheURL = v;
    } else if ([k isEqualToString:@"kbsync_url"] && v.length > 0) {
      while ([v hasSuffix:@"/"]) v = [v substringToIndex:v.length - 1];
      gKbsyncURL = v;
    }
  }

  // Migrate retired default public Anisette servers to the local host authd daemon unless the
  // user explicitly opted into a remote server with allow_remote=1.
  NSString *lurl = gServerURL.lowercaseString;
  if (!allowRemote &&
      ([lurl containsString:@"mac-ani.jkcoxson.com"] || [lurl containsString:@"ani.sidestore.io"])) {
    gServerURL = kDefaultServerURL;
    sawLegacyDefault = YES;
  }
  if (sawLegacyDefault && gIsProvider) {
    NSString *def = [NSString stringWithFormat:@"enabled=%d\nurl=%@\n", (int)gEnabled, kDefaultServerURL];
    (void)[def writeToFile:kConfPath atomically:YES encoding:NSUTF8StringEncoding error:nil];
    (void)chmod(kConfPath.UTF8String, 0644);
  }
  if (isLocalAuthdURL(gServerURL)) {
    if (!gSpURL.length) gSpURL = gServerURL;
    if (!gMescalURL.length) gMescalURL = [gServerURL stringByAppendingString:@"/mescal"];
    if (!gKbsyncURL.length) gKbsyncURL = [gServerURL stringByAppendingString:@"/kbsync"];
  }
}

static NSDictionary<NSString *, NSString *> *loadSmbiosMap(void) {
  NSMutableDictionary<NSString *, NSString *> *m = [NSMutableDictionary dictionary];
  NSString *txt = [NSString stringWithContentsOfFile:kSmbiosPath
                                            encoding:NSUTF8StringEncoding
                                               error:nil];
  if (!txt) return m;
  for (NSString *raw in [txt componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
    NSRange eq = [raw rangeOfString:@"="];
    if (eq.location == NSNotFound) continue;
    NSString *k = [raw substringToIndex:eq.location];
    NSString *v = [raw substringFromIndex:eq.location + 1];
    if (k.length && v.length) m[k] = v;
  }
  return m;
}

static NSString *deviceUUIDFromSmbios(void) {
  NSString *u = loadSmbiosMap()[@"uuid"];
  if (u.length >= 32) return u.uppercaseString;
  return [[NSUUID UUID] UUIDString].uppercaseString;
}

static NSString *deterministicIdentifierBase64(NSString *uuidStr) {
  NSData *d = [uuidStr dataUsingEncoding:NSUTF8StringEncoding];
  uint8_t digest[CC_SHA256_DIGEST_LENGTH];
  CC_SHA256(d.bytes, (CC_LONG)d.length, digest);
  NSData *id16 = [NSData dataWithBytes:digest length:16];
  return [id16 base64EncodedStringWithOptions:0];
}

static NSString *localUserUUIDHeader(NSString *uuidStr) {
  NSData *d = [uuidStr dataUsingEncoding:NSUTF8StringEncoding];
  uint8_t digest[CC_SHA256_DIGEST_LENGTH];
  CC_SHA256(d.bytes, (CC_LONG)d.length, digest);
  NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
  for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; ++i) {
    [hex appendFormat:@"%02X", digest[i]];
  }
  return hex;
}

static NSURLSession *getInternalSession(void) {
  [gLock lock];
  if (!gInternalSession) {
    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    cfg.timeoutIntervalForRequest = 15.0;
    cfg.timeoutIntervalForResource = 30.0;
    gInternalSession = [NSURLSession sessionWithConfiguration:cfg];
  }
  NSURLSession *sess = gInternalSession;
  [gLock unlock];
  return sess;
}

// Synchronous HTTP helper using our internal session (never swizzled).
static NSData *syncHTTPRequest(NSURLRequest *req, NSInteger *outStatus, NSError **outError) {
  __block NSData *resultData = nil;
  __block NSInteger status = 0;
  __block NSError *err = nil;
  dispatch_semaphore_t sem = dispatch_semaphore_create(0);

  NSURLSessionDataTask *task = [getInternalSession()
      dataTaskWithRequest:req
        completionHandler:^(NSData *data, NSURLResponse *resp, NSError *error) {
          resultData = data;
          if ([resp isKindOfClass:[NSHTTPURLResponse class]]) {
            status = ((NSHTTPURLResponse *)resp).statusCode;
          }
          err = error;
          dispatch_semaphore_signal(sem);
        }];
  [task resume];
  dispatch_time_t deadline = dispatch_time(DISPATCH_TIME_NOW, 15 * NSEC_PER_SEC);
  if (dispatch_semaphore_wait(sem, deadline) != 0) {
    [task cancel];
    err = [NSError errorWithDomain:@"iDroidAnisette"
                              code:-1001
                          userInfo:@{NSLocalizedDescriptionKey : @"Anisette HTTP request timed out"}];
  }
  if (outStatus) *outStatus = status;
  if (outError) *outError = err;
  return resultData;
}

static NSString *const kModernGSAUserAgent = @"akd/1.0 CFNetwork/1568.200.51 Darwin/24.1.0";
static NSString *const kDefaultMacClientInfo =
    @"<MacBookAir10,1> <macOS;27.2.1;26B131> <com.apple.AuthKit/1 (com.apple.akd/1.0)>";

// Apple's GSA edge (gsa.apple.com/grandslam/GsService2) aggressively returns HTTP 503 HTML
// (~70% rate) to legacy macOS 10.12 Sierra User-Agents (CFNetwork/811.x / Darwin/16.x)
// returned by older Anisette v3 templates. Upgrade legacy UAs to a modern Darwin UA.
static NSString *sanitizeGSAUserAgent(NSString *ua) {
  if (!ua.length) return kModernGSAUserAgent;
  if ([ua containsString:@"Darwin/16."] || [ua containsString:@"Darwin/17."] ||
      [ua containsString:@"Darwin/18."] || [ua containsString:@"CFNetwork/811."] ||
      [ua containsString:@"CFNetwork/889."] || [ua containsString:@"CFNetwork/978."]) {
    return kModernGSAUserAgent;
  }
  return ua;
}

static NSDictionary *syncApplePlistPOST(NSString *urlStr,
                                        NSDictionary *requestDict,
                                        NSString *clientInfo,
                                        NSString *userAgent,
                                        NSString *deviceID,
                                        NSString *serial) {
  NSURL *url = [NSURL URLWithString:urlStr];
  if (!url) return nil;
  NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
  req.HTTPMethod = @"POST";
  req.timeoutInterval = 15.0;
  [req setValue:@"application/x-apple-plist" forHTTPHeaderField:@"Content-Type"];
  [req setValue:@"application/x-apple-plist" forHTTPHeaderField:@"Accept"];
  [req setValue:clientInfo ?: kDefaultMacClientInfo
      forHTTPHeaderField:@"X-MMe-Client-Info"];
  [req setValue:sanitizeGSAUserAgent(userAgent)
      forHTTPHeaderField:@"User-Agent"];
  [req setValue:deviceID forHTTPHeaderField:@"X-Mme-Device-Id"];
  [req setValue:iso8601NowUTC() forHTTPHeaderField:@"X-Apple-I-Client-Time"];
  [req setValue:@"UTC" forHTTPHeaderField:@"X-Apple-I-TimeZone"];
  [req setValue:@"en_US" forHTTPHeaderField:@"X-Apple-Locale"];
  [req setValue:serial ?: @"0" forHTTPHeaderField:@"X-Apple-I-SRL-NO"];

  NSDictionary *payload = @{
    @"Header" : @{},
    @"Request" : requestDict ?: @{},
  };
  NSError *serErr = nil;
  NSData *body = [NSPropertyListSerialization dataWithPropertyList:payload
                                                            format:NSPropertyListXMLFormat_v1_0
                                                           options:0
                                                             error:&serErr];
  if (!body) return nil;
  req.HTTPBody = body;

  NSInteger status = 0;
  NSError *httpErr = nil;
  NSData *respData = syncHTTPRequest(req, &status, &httpErr);
  if (httpErr || !respData || status < 200 || status >= 300) {
    alog(@"Apple plist POST %@ failed status=%ld err=%@", urlStr, (long)status, httpErr.localizedDescription);
    return nil;
  }
  id plist = [NSPropertyListSerialization propertyListWithData:respData
                                                       options:NSPropertyListImmutable
                                                        format:NULL
                                                         error:nil];
  return [plist isKindOfClass:[NSDictionary class]] ? (NSDictionary *)plist : nil;
}

static NSDictionary *fetchAppleURLBag(NSString *clientInfo, NSString *userAgent, NSString *deviceID) {
  NSURL *url = [NSURL URLWithString:@"https://gsa.apple.com/grandslam/GsService2/lookup"];
  NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
  req.HTTPMethod = @"GET";
  req.timeoutInterval = 15.0;
  [req setValue:@"application/x-apple-plist" forHTTPHeaderField:@"Accept"];
  [req setValue:clientInfo ?: kDefaultMacClientInfo
      forHTTPHeaderField:@"X-MMe-Client-Info"];
  [req setValue:sanitizeGSAUserAgent(userAgent)
      forHTTPHeaderField:@"User-Agent"];
  [req setValue:deviceID forHTTPHeaderField:@"X-Mme-Device-Id"];
  [req setValue:iso8601NowUTC() forHTTPHeaderField:@"X-Apple-I-Client-Time"];

  NSInteger status = 0;
  NSError *err = nil;
  NSData *data = syncHTTPRequest(req, &status, &err);
  if (err || !data || status < 200 || status >= 300) {
    alog(@"URL bag lookup failed status=%ld err=%@", (long)status, err.localizedDescription);
    return nil;
  }
  id plist = [NSPropertyListSerialization propertyListWithData:data
                                                       options:NSPropertyListImmutable
                                                        format:NULL
                                                         error:nil];
  if ([plist isKindOfClass:[NSDictionary class]]) {
    id urls = ((NSDictionary *)plist)[@"urls"];
    if ([urls isKindOfClass:[NSDictionary class]]) return (NSDictionary *)urls;
  }
  return nil;
}

static NSDictionary *loadPersistedV3StateAt(NSString *path) {
  NSData *d = [NSData dataWithContentsOfFile:path];
  if (!d) return nil;
  id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
  if (![obj isKindOfClass:[NSDictionary class]]) return nil;
  NSDictionary *dict = (NSDictionary *)obj;
  if ([dict[@"identifier"] isKindOfClass:[NSString class]] &&
      [dict[@"adi_pb"] isKindOfClass:[NSString class]] &&
      ((NSString *)dict[@"adi_pb"]).length > 0) {
    return dict;
  }
  return nil;
}

static NSDictionary *loadPersistedV3State(void) {
  return loadPersistedV3StateAt(kStatePath);
}

static NSDictionary *loadPersistedAmdState(void) {
  return loadPersistedV3StateAt(kAmdStatePath);
}

static void writePublicMetaFromState(NSDictionary *state) {
  if (!state) return;
  NSMutableDictionary<NSString *, NSString *> *meta = [NSMutableDictionary dictionary];
  if ([state[@"device_id"] isKindOfClass:[NSString class]]) meta[@"device_id"] = state[@"device_id"];
  meta[@"client_info"] = [state[@"client_info"] isKindOfClass:[NSString class]]
                             ? state[@"client_info"]
                             : kDefaultMacClientInfo;
  meta[@"user_agent"] = sanitizeGSAUserAgent(
      [state[@"user_agent"] isKindOfClass:[NSString class]] ? state[@"user_agent"] : nil);
  if ([state[@"routing_info"] isKindOfClass:[NSString class]]) {
    meta[@"rinfo"] = state[@"routing_info"];
  }
  NSData *md = [NSJSONSerialization dataWithJSONObject:meta options:0 error:nil];
  if (md) {
    [md writeToFile:kMetaPath atomically:YES];
    chmod(kMetaPath.UTF8String, 0644);
  }
}

static NSDictionary<NSString *, NSString *> *loadPublicMeta(void) {
  struct stat st;
  if (stat(kMetaPath.UTF8String, &st) != 0) return nil;
  [gLock lock];
  if (gCachedMeta && st.st_mtime == gCachedMetaMtime) {
    NSDictionary<NSString *, NSString *> *copy = gCachedMeta;
    [gLock unlock];
    return copy;
  }
  [gLock unlock];

  NSData *d = [NSData dataWithContentsOfFile:kMetaPath];
  if (!d) return nil;
  id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
  if (![obj isKindOfClass:[NSDictionary class]]) return nil;
  NSMutableDictionary<NSString *, NSString *> *m = [NSMutableDictionary dictionary];
  [(NSDictionary *)obj enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *stop) {
    if ([k isKindOfClass:[NSString class]] && [v isKindOfClass:[NSString class]]) {
      m[k] = v;
    }
  }];
  NSDictionary<NSString *, NSString *> *frozen = [m copy];
  [gLock lock];
  gCachedMeta = frozen;
  gCachedMetaMtime = st.st_mtime;
  [gLock unlock];
  return frozen;
}

static void writeLiveHeaders(NSDictionary<NSString *, NSString *> *hdrs) {
  if (!hdrs) return;
  NSMutableDictionary *live = [NSMutableDictionary dictionary];
  for (NSString *k in @[
         @"X-Apple-I-MD", @"X-Apple-I-MD-M", @"X-Apple-I-MD-RINFO", @"X-Apple-I-MD-LU",
         @"X-Mme-Device-Id", @"X-MMe-Client-Info", @"User-Agent"
       ]) {
    if ([hdrs[k] isKindOfClass:[NSString class]] && hdrs[k].length > 0) {
      live[k] = hdrs[k];
    }
  }
  live[@"ts"] = @((long long)[[NSDate date] timeIntervalSince1970]);
  NSData *d = [NSJSONSerialization dataWithJSONObject:live options:0 error:nil];
  if (d) {
    [d writeToFile:kLivePath atomically:YES];
    chmod(kLivePath.UTF8String, 0644);
  }

  NSMutableDictionary<NSString *, NSString *> *meta = [NSMutableDictionary dictionary];
  if ([hdrs[@"X-Mme-Device-Id"] isKindOfClass:[NSString class]] && hdrs[@"X-Mme-Device-Id"].length > 0) {
    meta[@"device_id"] = hdrs[@"X-Mme-Device-Id"];
  }
  if ([hdrs[@"X-Apple-I-MD-RINFO"] isKindOfClass:[NSString class]] && hdrs[@"X-Apple-I-MD-RINFO"].length > 0) {
    meta[@"rinfo"] = hdrs[@"X-Apple-I-MD-RINFO"];
  }
  if ([hdrs[@"X-MMe-Client-Info"] isKindOfClass:[NSString class]] && hdrs[@"X-MMe-Client-Info"].length > 0) {
    meta[@"client_info"] = hdrs[@"X-MMe-Client-Info"];
  }
  if ([hdrs[@"User-Agent"] isKindOfClass:[NSString class]] && hdrs[@"User-Agent"].length > 0) {
    meta[@"user_agent"] = hdrs[@"User-Agent"];
  }
  if (meta.count > 0) {
    NSDictionary<NSString *, NSString *> *curMeta = loadPublicMeta();
    if (!curMeta || ![curMeta isEqualToDictionary:meta]) {
      NSData *md = [NSJSONSerialization dataWithJSONObject:meta options:0 error:nil];
      if (md) {
        [md writeToFile:kMetaPath atomically:YES];
        chmod(kMetaPath.UTF8String, 0644);
        struct stat mst;
        time_t mtime = (stat(kMetaPath.UTF8String, &mst) == 0) ? mst.st_mtime : 0;
        NSDictionary<NSString *, NSString *> *frozen = [meta copy];
        [gLock lock];
        gCachedMeta = frozen;
        gCachedMetaMtime = mtime;
        [gLock unlock];
      }
    }
  }
}

static NSDictionary<NSString *, NSString *> *loadFreshLiveHeaders(BOOL allowRefresh, BOOL forceRefresh) {
  NSDictionary<NSString *, NSString *> *(^readWithMaxAge)(long long) =
      ^NSDictionary<NSString *, NSString *> *(long long maxAgeSec) {
    NSData *d = [NSData dataWithContentsOfFile:kLivePath];
    if (!d) return nil;
    id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
    if (![obj isKindOfClass:[NSDictionary class]]) return nil;
    NSDictionary *dict = (NSDictionary *)obj;
    long long ts = [dict[@"ts"] respondsToSelector:@selector(longLongValue)]
                       ? [dict[@"ts"] longLongValue]
                       : 0;
    long long now = (long long)[[NSDate date] timeIntervalSince1970];
    if (ts == 0 || llabs(now - ts) > maxAgeSec) return nil;
    NSMutableDictionary<NSString *, NSString *> *out = [NSMutableDictionary dictionary];
    [dict enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *stop) {
      (void)stop;
      if ([k isKindOfClass:[NSString class]] && [v isKindOfClass:[NSString class]]) {
        out[k] = v;
      }
    }];
    return out[@"X-Apple-I-MD"].length && out[@"X-Apple-I-MD-M"].length ? out : nil;
  };
  NSDictionary<NSString *, NSString *> *fresh = forceRefresh ? nil : readWithMaxAge(20);
  if (fresh || !allowRefresh) return fresh ?: readWithMaxAge(45);
  // Trigger akd via AuthKit's public XPC client to mint a fresh live header tuple.
  Class ctrlCls = NSClassFromString(@"AKAnisetteProvisioningController");
  if (ctrlCls) {
    id ctrl = [[ctrlCls alloc] init];
    SEL sel = NSSelectorFromString(@"anisetteDataWithError:");
    if (ctrl && [ctrl respondsToSelector:sel]) {
      NSError *err = nil;
      (void)((id (*)(id, SEL, NSError **))objc_msgSend)(ctrl, sel, &err);
      fresh = readWithMaxAge(20);
    }
  }
  return fresh ?: readWithMaxAge(45);
}

static void savePersistedV3State(NSDictionary *state) {
  NSData *d = [NSJSONSerialization dataWithJSONObject:state options:0 error:nil];
  if (!d) return;
  [d writeToFile:kStatePath atomically:YES];
  chmod(kStatePath.UTF8String, 0600);
  writePublicMetaFromState(state);
}

static void savePersistedAmdState(NSDictionary *state) {
  NSData *d = [NSJSONSerialization dataWithJSONObject:state options:0 error:nil];
  if (!d) return;
  [d writeToFile:kAmdStatePath atomically:YES];
  chmod(kAmdStatePath.UTF8String, 0666);
}

static NSString *wsURLStringFromHTTP(NSString *httpBase) {
  if ([httpBase hasPrefix:@"https://"]) {
    return [@"wss://" stringByAppendingString:[httpBase substringFromIndex:8]];
  }
  if ([httpBase hasPrefix:@"http://"]) {
    return [@"ws://" stringByAppendingString:[httpBase substringFromIndex:7]];
  }
  return httpBase;
}

// Perform Anisette v3 WebSocket provisioning to obtain a per-device persistent adi_pb.
static NSDictionary *provisionAnisetteV3(void) {
  NSString *deviceID = deviceUUIDFromSmbios();
  NSString *serial = loadSmbiosMap()[@"serial"] ?: @"0";
  NSString *identifier = deterministicIdentifierBase64(deviceID);

  // 1. Query /v3/client_info
  NSString *clientInfo = kDefaultMacClientInfo;
  NSString *userAgent = kModernGSAUserAgent;
  {
    NSURL *ciURL = [NSURL URLWithString:[gServerURL stringByAppendingString:@"/v3/client_info"]];
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:ciURL];
    req.timeoutInterval = 10.0;
    NSInteger st = 0;
    NSData *d = syncHTTPRequest(req, &st, nil);
    if (d && st == 200) {
      NSDictionary *j = [NSJSONSerialization JSONObjectWithData:d options:0 error:nil];
      if ([j isKindOfClass:[NSDictionary class]]) {
        if ([j[@"client_info"] isKindOfClass:[NSString class]]) clientInfo = j[@"client_info"];
        if ([j[@"user_agent"] isKindOfClass:[NSString class]]) {
          userAgent = sanitizeGSAUserAgent(j[@"user_agent"]);
        }
      }
    } else {
      alog(@"v3 /client_info unavailable (status=%ld), skipping v3 provisioning", (long)st);
      return nil;
    }
  }

  // 2. Fetch Apple URL bag for midStartProvisioning / midFinishProvisioning
  NSDictionary *urls = fetchAppleURLBag(clientInfo, userAgent, deviceID);
  NSString *startURL = urls[@"midStartProvisioning"] ?: @"https://gsa.apple.com/grandslam/GsService2/midStartProvisioning";
  NSString *endURL = urls[@"midFinishProvisioning"] ?: @"https://gsa.apple.com/grandslam/GsService2/midFinishProvisioning";

  // 3. Open WebSocket to wss://<server>/v3/provisioning_session
  NSString *wsStr = [wsURLStringFromHTTP(gServerURL) stringByAppendingString:@"/v3/provisioning_session"];
  NSURL *wsURL = [NSURL URLWithString:wsStr];
  if (!wsURL) return nil;

  alog(@"v3 provisioning start ws=%@ dev=%@", wsStr, deviceID);
  NSURLSessionWebSocketTask *ws = [getInternalSession() webSocketTaskWithURL:wsURL];
  [ws resume];

  NSString *routingInfo = @"17106176";
  NSString *adiPB = nil;

  for (int step = 0; step < 8; ++step) {
    __block NSURLSessionWebSocketMessage *msg = nil;
    __block NSError *recvErr = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [ws receiveMessageWithCompletionHandler:^(NSURLSessionWebSocketMessage *message, NSError *error) {
      msg = message;
      recvErr = error;
      dispatch_semaphore_signal(sem);
    }];
    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 15 * NSEC_PER_SEC)) != 0) {
      alog(@"v3 ws receive timeout at step %d", step);
      break;
    }
    if (recvErr || !msg) {
      alog(@"v3 ws receive err=%@", recvErr.localizedDescription);
      break;
    }

    NSData *jsonData = (msg.type == NSURLSessionWebSocketMessageTypeString)
                           ? [msg.string dataUsingEncoding:NSUTF8StringEncoding]
                           : msg.data;
    if (!jsonData) break;
    NSDictionary *obj = [NSJSONSerialization JSONObjectWithData:jsonData options:0 error:nil];
    if (![obj isKindOfClass:[NSDictionary class]]) break;
    NSString *result = obj[@"result"];
    alog(@"v3 ws step %d result=%@", step, result);

    NSDictionary *reply = nil;
    if ([result isEqualToString:@"GiveIdentifier"]) {
      reply = @{@"identifier" : identifier};
    } else if ([result isEqualToString:@"GiveStartProvisioningData"]) {
      NSDictionary *resp = syncApplePlistPOST(startURL, @{}, clientInfo, userAgent, deviceID, serial);
      NSDictionary *rbody = [resp[@"Response"] isKindOfClass:[NSDictionary class]] ? resp[@"Response"] : nil;
      NSString *spim = [rbody[@"spim"] isKindOfClass:[NSString class]] ? rbody[@"spim"] : nil;
      if (!spim) {
        alog(@"v3 midStartProvisioning missing spim");
        break;
      }
      reply = @{@"spim" : spim};
    } else if ([result isEqualToString:@"GiveEndProvisioningData"]) {
      NSString *cpim = [obj[@"cpim"] isKindOfClass:[NSString class]] ? obj[@"cpim"] : nil;
      if (!cpim) break;
      NSDictionary *resp = syncApplePlistPOST(endURL, @{@"cpim" : cpim}, clientInfo, userAgent, deviceID, serial);
      NSDictionary *rbody = [resp[@"Response"] isKindOfClass:[NSDictionary class]] ? resp[@"Response"] : nil;
      NSString *ptm = [rbody[@"ptm"] isKindOfClass:[NSString class]] ? rbody[@"ptm"] : nil;
      NSString *tk = [rbody[@"tk"] isKindOfClass:[NSString class]] ? rbody[@"tk"] : nil;
      id rinfo = rbody[@"X-Apple-I-MD-RINFO"];
      if (rinfo) routingInfo = [NSString stringWithFormat:@"%@", rinfo];
      if (!ptm || !tk) {
        alog(@"v3 midFinishProvisioning missing ptm/tk");
        break;
      }
      reply = @{@"ptm" : ptm, @"tk" : tk};
    } else if ([result isEqualToString:@"ProvisioningSuccess"]) {
      if ([obj[@"adi_pb"] isKindOfClass:[NSString class]]) {
        adiPB = obj[@"adi_pb"];
      }
      break;
    } else {
      alog(@"v3 provisioning error: %@", obj);
      break;
    }

    if (reply) {
      NSData *rdata = [NSJSONSerialization dataWithJSONObject:reply options:0 error:nil];
      NSString *rstr = [[NSString alloc] initWithData:rdata encoding:NSUTF8StringEncoding];
      dispatch_semaphore_t ssem = dispatch_semaphore_create(0);
      __block NSError *sendErr = nil;
      [ws sendMessage:[[NSURLSessionWebSocketMessage alloc] initWithString:rstr]
          completionHandler:^(NSError *error) {
            sendErr = error;
            dispatch_semaphore_signal(ssem);
          }];
      dispatch_semaphore_wait(ssem, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC));
      if (sendErr) {
        alog(@"v3 ws send err=%@", sendErr.localizedDescription);
        break;
      }
    }
  }

  [ws cancelWithCloseCode:NSURLSessionWebSocketCloseCodeNormalClosure reason:nil];

  if (!adiPB.length) return nil;
  NSDictionary *state = @{
    @"identifier" : identifier,
    @"adi_pb" : adiPB,
    @"routing_info" : routingInfo,
    @"device_id" : deviceID,
    @"client_info" : clientInfo,
    @"user_agent" : userAgent,
    @"server_url" : gServerURL,
  };
  savePersistedV3State(state);
  alog(@"v3 provisioning succeeded! saved adi_pb (%lu chars) rinfo=%@",
       (unsigned long)adiPB.length, routingInfo);
  return state;
}

static NSDictionary<NSString *, NSString *> *fetchHeadersV3(NSDictionary *state, BOOL *outNeedReprovision) {
  if (outNeedReprovision) *outNeedReprovision = NO;
  NSURL *url = [NSURL URLWithString:[gServerURL stringByAppendingString:@"/v3/get_headers"]];
  if (!url) return nil;
  NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
  req.HTTPMethod = @"POST";
  req.timeoutInterval = 12.0;
  [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
  [req setValue:@"iDroid/1.0" forHTTPHeaderField:@"User-Agent"];

  NSDictionary *bodyObj = @{
    @"identifier" : state[@"identifier"] ?: @"",
    @"adi_pb" : state[@"adi_pb"] ?: @"",
  };
  req.HTTPBody = [NSJSONSerialization dataWithJSONObject:bodyObj options:0 error:nil];

  NSInteger st = 0;
  NSError *err = nil;
  NSData *data = syncHTTPRequest(req, &st, &err);
  if (err || !data) return nil;

  NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
  if (![json isKindOfClass:[NSDictionary class]]) return nil;

  NSString *md = [json[@"X-Apple-I-MD"] isKindOfClass:[NSString class]] ? json[@"X-Apple-I-MD"] : nil;
  NSString *mdm = [json[@"X-Apple-I-MD-M"] isKindOfClass:[NSString class]] ? json[@"X-Apple-I-MD-M"] : nil;
  if (!md.length || !mdm.length) {
    NSString *res = [json[@"result"] isKindOfClass:[NSString class]] ? json[@"result"] : @"";
    if ([res isEqualToString:@"GetHeadersError"] && outNeedReprovision) *outNeedReprovision = YES;
    alog(@"v3 get_headers failed status=%ld json=%@", (long)st, json);
    return nil;
  }

  NSMutableDictionary<NSString *, NSString *> *hdrs = [NSMutableDictionary dictionary];
  for (NSString *k in json) {
    id v = json[k];
    if ([v isKindOfClass:[NSString class]] || [v isKindOfClass:[NSNumber class]]) {
      hdrs[k] = [NSString stringWithFormat:@"%@", v];
    }
  }
  NSString *devID = state[@"device_id"] ?: deviceUUIDFromSmbios();
  // ani.sidestore.io /v3/get_headers returns a static default rinfo (17106176) that does
  // not reflect the shard Apple assigned during midFinishProvisioning. Always prefer the
  // authoritative routing_info persisted from Apple's midFinishProvisioning response.
  NSString *persistedRinfo =
      [state[@"routing_info"] isKindOfClass:[NSString class]] ? state[@"routing_info"] : nil;
  if (persistedRinfo.length > 0) {
    hdrs[@"X-Apple-I-MD-RINFO"] = persistedRinfo;
  } else if (!hdrs[@"X-Apple-I-MD-RINFO"]) {
    hdrs[@"X-Apple-I-MD-RINFO"] = @"17106176";
  }
  if (!hdrs[@"X-Apple-I-MD-LU"]) hdrs[@"X-Apple-I-MD-LU"] = localUserUUIDHeader(devID);
  if (!hdrs[@"X-Mme-Device-Id"]) hdrs[@"X-Mme-Device-Id"] = devID;
  if ([state[@"client_info"] isKindOfClass:[NSString class]]) {
    hdrs[@"X-MMe-Client-Info"] = state[@"client_info"];
  }
  if ([state[@"user_agent"] isKindOfClass:[NSString class]]) {
    hdrs[@"User-Agent"] = sanitizeGSAUserAgent(state[@"user_agent"]);
  }
  hdrs[@"X-Apple-I-Client-Time"] = iso8601NowUTC();
  return hdrs;
}

static NSDictionary<NSString *, NSString *> *fetchHeadersV1(void) {
  NSURL *url = [NSURL URLWithString:gServerURL];
  if (!url) return nil;
  NSInteger st = 0;
  NSError *err = nil;
  NSData *data = nil;
  if (isLocalAuthdURL(gServerURL)) {
    data = httpRequestPlain(@"GET", url, nil, nil, &st);
  } else {
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"GET";
    req.timeoutInterval = 12.0;
    [req setValue:@"iDroid/1.0" forHTTPHeaderField:@"User-Agent"];
    data = syncHTTPRequest(req, &st, &err);
  }
  if (err || !data || st < 200 || st >= 300) {
    alog(@"v1 GET %@ failed status=%ld err=%@", gServerURL, (long)st, err.localizedDescription);
    return nil;
  }
  NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
  if (![json isKindOfClass:[NSDictionary class]]) return nil;
  if (![json[@"X-Apple-I-MD"] isKindOfClass:[NSString class]] ||
      ![json[@"X-Apple-I-MD-M"] isKindOfClass:[NSString class]]) {
    return nil;
  }
  NSMutableDictionary<NSString *, NSString *> *hdrs = [NSMutableDictionary dictionary];
  for (NSString *k in json) {
    id v = json[k];
    if ([v isKindOfClass:[NSString class]] || [v isKindOfClass:[NSNumber class]]) {
      hdrs[k] = [NSString stringWithFormat:@"%@", v];
    }
  }
  return hdrs;
}

static NSDictionary<NSString *, NSString *> *fetchAnisetteHeaders(BOOL forceFresh) {
  [gLock lock];
  NSTimeInterval now = [NSDate timeIntervalSinceReferenceDate];
  if (!forceFresh && gCachedHeaders && (now - gCachedAt) < 1.0) {
    NSDictionary<NSString *, NSString *> *hit = [gCachedHeaders copy];
    [gLock unlock];
    return hit;
  }
  [gLock unlock];

  NSDictionary<NSString *, NSString *> *hdrs = nil;

  if (isLocalAuthdURL(gServerURL)) {
    NSString *path = @"/";
    NSURL *u = [NSURL URLWithString:[gServerURL stringByAppendingString:path]];
    NSInteger sc = 0;
    NSData *data = u ? httpRequestPlain(@"GET", u, nil, nil, &sc) : nil;
    if (sc >= 200 && sc < 300 && data.length > 0) {
      id json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
      if ([json isKindOfClass:[NSDictionary class]] &&
          [json[@"X-Apple-I-MD"] isKindOfClass:[NSString class]] &&
          [json[@"X-Apple-I-MD-M"] isKindOfClass:[NSString class]]) {
        NSMutableDictionary<NSString *, NSString *> *m = [NSMutableDictionary dictionary];
        for (NSString *k in (NSDictionary *)json) {
          id v = ((NSDictionary *)json)[k];
          if ([v isKindOfClass:[NSString class]] || [v isKindOfClass:[NSNumber class]]) {
            m[k] = [NSString stringWithFormat:@"%@", v];
          }
        }
        hdrs = m;
      }
    } else {
      alog(@"local authd GET %@ failed status=%ld", path, (long)sc);
    }
  } else {
    // Legacy remote Anisette v3 (persistent per-device adi_pb) when explicitly configured.
    NSDictionary *state = loadPersistedV3State();
    if (state && ![state[@"server_url"] isEqualToString:gServerURL]) {
      state = nil;
    }
    if (!state) {
      state = provisionAnisetteV3();
    }
    if (state) {
      BOOL needReprov = NO;
      hdrs = fetchHeadersV3(state, &needReprov);
      if (!hdrs && needReprov) {
        [[NSFileManager defaultManager] removeItemAtPath:kStatePath error:nil];
        state = provisionAnisetteV3();
        if (state) hdrs = fetchHeadersV3(state, NULL);
      }
    }

    // Fallback to Anisette v1 GET / if v3 is unsupported or failed.
    if (!hdrs) {
      alog(@"falling back to Anisette v1 GET %@", gServerURL);
      hdrs = fetchHeadersV1();
    }
  }

  if (hdrs) {
    [gLock lock];
    gCachedHeaders = [hdrs copy];
    gCachedAt = [NSDate timeIntervalSinceReferenceDate];
    [gLock unlock];
    writeLiveHeaders(hdrs);
    alog(@"fetched Anisette OK rinfo=%@ dev=%@", hdrs[@"X-Apple-I-MD-RINFO"], hdrs[@"X-Mme-Device-Id"]);
  } else {
    alog(@"failed to fetch Anisette from %@", gServerURL);
  }
  return hdrs;
}

static id makeAKAnisetteData(NSDictionary<NSString *, NSString *> *hdrs) {
  if (!hdrs) return nil;
  Class cls = NSClassFromString(@"AKAnisetteData");
  if (!cls) {
    alog(@"AKAnisetteData class not found!");
    return nil;
  }
  id obj = [[cls alloc] init];
  if (!obj) return nil;

  NSString *mid = hdrs[@"X-Apple-I-MD-M"];
  NSString *otp = hdrs[@"X-Apple-I-MD"];
  NSString *lu = hdrs[@"X-Apple-I-MD-LU"];
  NSString *devID = hdrs[@"X-Mme-Device-Id"];
  NSString *rinfoStr = hdrs[@"X-Apple-I-MD-RINFO"] ?: @"17106176";
  unsigned long long rinfo = strtoull(rinfoStr.UTF8String, NULL, 10);

  SEL setMID = NSSelectorFromString(@"setMachineID:");
  SEL setOTP = NSSelectorFromString(@"setOneTimePassword:");
  SEL setRInfo = NSSelectorFromString(@"setRoutingInfo:");
  SEL setLU = NSSelectorFromString(@"setLocalUserUUID:");
  SEL setDevID = NSSelectorFromString(@"setDeviceID:");
  if ([obj respondsToSelector:setMID]) {
    ((void (*)(id, SEL, id))objc_msgSend)(obj, setMID, mid);
  }
  if ([obj respondsToSelector:setOTP]) {
    ((void (*)(id, SEL, id))objc_msgSend)(obj, setOTP, otp);
  }
  if ([obj respondsToSelector:setRInfo]) {
    ((void (*)(id, SEL, unsigned long long))objc_msgSend)(obj, setRInfo, rinfo);
  }
  if (lu.length && [obj respondsToSelector:setLU]) {
    ((void (*)(id, SEL, id))objc_msgSend)(obj, setLU, lu);
  }
  if (devID.length && [obj respondsToSelector:setDevID]) {
    ((void (*)(id, SEL, id))objc_msgSend)(obj, setDevID, devID);
  }
  return obj;
}

// ---- Swizzled AKNativeAnisetteService methods ----

static void hooked_fetchAnisette(id self, SEL _cmd, BOOL provision, void (^completion)(id, NSError *)) {
  alog(@"hooked fetchAnisetteDataAndProvisionIfNecessary:%d", (int)provision);
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
    NSDictionary<NSString *, NSString *> *hdrs = fetchAnisetteHeaders(NO);
    id data = makeAKAnisetteData(hdrs);
    NSError *err = data ? nil : [NSError errorWithDomain:@"AKAnisetteError"
                                                    code:-8004
                                                userInfo:@{NSLocalizedDescriptionKey : @"iDroid Anisette server unavailable"}];
    if (completion) completion(data, err);
  });
}

static void hooked_legacyAnisette(id self, SEL _cmd, NSString *dsid, void (^completion)(id, NSError *)) {
  alog(@"hooked legacyAnisetteDataForDSID:%@", dsid);
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
    NSDictionary<NSString *, NSString *> *hdrs = fetchAnisetteHeaders(NO);
    id data = makeAKAnisetteData(hdrs);
    NSError *err = data ? nil : [NSError errorWithDomain:@"AKAnisetteError"
                                                    code:-8004
                                                userInfo:@{NSLocalizedDescriptionKey : @"iDroid Anisette server unavailable"}];
    if (completion) completion(data, err);
  });
}

static id hooked_tqAnisetteForDSID(id self, SEL _cmd, uint64_t dsid, NSError **error) {
  alog(@"hooked _tq_anisetteDataForDSID:%llu", (unsigned long long)dsid);
  NSDictionary<NSString *, NSString *> *hdrs = fetchAnisetteHeaders(NO);
  id data = makeAKAnisetteData(hdrs);
  if (!data && error) {
    *error = [NSError errorWithDomain:@"AKAnisetteError"
                                 code:-8004
                             userInfo:@{NSLocalizedDescriptionKey : @"iDroid Anisette server unavailable"}];
  }
  return data;
}

static id hooked_tqAnisetteLastDSID(id self, SEL _cmd, NSError **error) {
  alog(@"hooked _tq_anisetteDataWithRoutingInfoForLastKnownDSIDWithError:");
  NSDictionary<NSString *, NSString *> *hdrs = fetchAnisetteHeaders(NO);
  id data = makeAKAnisetteData(hdrs);
  if (!data && error) {
    *error = [NSError errorWithDomain:@"AKAnisetteError"
                                 code:-8004
                             userInfo:@{NSLocalizedDescriptionKey : @"iDroid Anisette server unavailable"}];
  }
  return data;
}

static void hooked_provisionAnisette(id self, SEL _cmd, void (^completion)(BOOL, NSError *)) {
  alog(@"hooked provisionAnisetteWithCompletion:");
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
    NSDictionary<NSString *, NSString *> *hdrs = fetchAnisetteHeaders(YES);
    BOOL ok = (hdrs != nil);
    NSError *err = ok ? nil : [NSError errorWithDomain:@"AKAnisetteError"
                                                  code:-8004
                                              userInfo:@{NSLocalizedDescriptionKey : @"iDroid Anisette provisioning failed"}];
    if (completion) completion(ok, err);
  });
}

static void hooked_syncAnisette(id self, SEL _cmd, NSData *simData, void (^completion)(BOOL, NSError *)) {
  alog(@"hooked syncAnisetteWithSIMData:");
  if (completion) completion(YES, nil);
}

static void hooked_eraseAnisette(id self, SEL _cmd, void (^completion)(BOOL, NSError *)) {
  alog(@"hooked eraseAnisetteWithCompletion:");
  [gLock lock];
  gCachedHeaders = nil;
  gCachedAt = 0;
  [gLock unlock];
  [[NSFileManager defaultManager] removeItemAtPath:kStatePath error:nil];
  if (isLocalAuthdURL(gServerURL) && allowEraseNow(@"gsa")) {
    NSURL *u = [NSURL URLWithString:[gServerURL stringByAppendingString:@"/reprovision"]];
    if (u) {
      NSInteger sc = 0;
      (void)httpRequestPlain(@"GET", u, nil, nil, &sc);
    }
  }
  if (completion) completion(YES, nil);
}

// ---- Swizzled AKAppleIDPushHelperService (avoid 30s APNs token semaphore stall) ----

static NSString *hooked_publicAPSTokenString(id self, SEL _cmd) {
  // Without physical Apple SEP activation certificates, apsd never receives an APNs push
  // token and akd otherwise blocks for 30 seconds waiting on a semaphore before every
  // GrandSlam request. Return nil immediately if no token is cached.
  return nil;
}

// ---- NSURLSession header/body alignment & safe redacted response diagnostics ----

static IMP gOrigDataTaskWithReqComp = NULL;
static IMP gOrigDataTaskWithReq = NULL;
static IMP gOrigUploadTaskWithReqData = NULL;
static IMP gOrigUploadTaskWithReqDataComp = NULL;
static IMP gOrigBeginDataTask = NULL;
static IMP gOrigBeginAuthDataTask = NULL;
static IMP gOrigWKLoadRequest = NULL;
static IMP gOrigSignCommonHeaders = NULL;
static IMP gOrigAKSessGetHeaders = NULL;
static IMP gOrigAKSessGetReqOrHeaders = NULL;
static IMP gOrigAKSessHeadersForReq = NULL;
static IMP gOrigAKSessHeadersForReqComp = NULL;
static IMP gOrigAACtxGetHeaders = NULL;
static BOOL gHookedAKAppleIDSession = NO;
static BOOL gHookedAAURLSessionContext = NO;

static NSLock *gRespLock = nil;
static NSMutableDictionary<NSString *, NSMutableData *> *gTaskBodies = nil;
static NSMutableDictionary<NSString *, NSNumber *> *gTaskStatus = nil;
static NSMutableDictionary<NSString *, NSString *> *gTaskURLs = nil;

static NSString *taskKeyFor(NSURLSession *session, NSURLSessionTask *task) {
  return [NSString stringWithFormat:@"%p:%lu", (__bridge void *)session,
                                    (unsigned long)task.taskIdentifier];
}

static void logRedactedErrorHeaders(NSString *urlStr, NSHTTPURLResponse *resp) {
  if (!resp || resp.statusCode < 400) return;
  NSMutableArray<NSString *> *parts = [NSMutableArray array];
  [resp.allHeaderFields enumerateKeysAndObjectsUsingBlock:^(id k, id v, BOOL *stop) {
    (void)stop;
    if (![k isKindOfClass:[NSString class]]) return;
    NSString *lk = [(NSString *)k lowercaseString];
    if ([lk containsString:@"cookie"] || [lk containsString:@"token"] ||
        [lk containsString:@"auth-token"] || [lk isEqualToString:@"authorization"]) {
      [parts addObject:[NSString stringWithFormat:@"%@=<redacted>", k]];
      return;
    }
    if ([lk hasPrefix:@"x-apple-"] || [lk hasPrefix:@"x-mme-"] ||
        [lk isEqualToString:@"www-authenticate"] || [lk isEqualToString:@"content-type"]) {
      [parts addObject:[NSString stringWithFormat:@"%@=%@", k, v]];
    }
  }];
  if (parts.count > 0) {
    [parts sortUsingSelector:@selector(compare:)];
    alog(@"GSA ERR HDRS status=%ld url=%@ [%@]", (long)resp.statusCode, urlStr,
         [parts componentsJoinedByString:@"; "]);
  }
}
static NSMutableSet<NSString *> *gHookedDelegates = nil;
static NSMutableDictionary<NSString *, NSValue *> *gOrigDelRespMap = nil;
static NSMutableDictionary<NSString *, NSValue *> *gOrigDelDataMap = nil;
static NSMutableDictionary<NSString *, NSValue *> *gOrigDelCompMap = nil;
static NSMutableDictionary<NSString *, NSValue *> *gOrigDelChalMap = nil;
static NSMutableDictionary<NSString *, NSValue *> *gOrigDelTaskChalMap = nil;

static NSString *safeURLString(NSURL *url) {
  if (!url) return @"";
  NSString *host = url.host ?: @"";
  NSString *path = url.path ?: @"";
  return [NSString stringWithFormat:@"%@://%@%@", url.scheme ?: @"https", host, path];
}

static NSString *headerValueCI(NSDictionary<NSString *, NSString *> *hdrs, NSString *name) {
  for (NSString *k in hdrs) {
    if ([k caseInsensitiveCompare:name] == NSOrderedSame) return hdrs[k];
  }
  return nil;
}

static BOOL isGSATrackedURL(NSURL *url) {
  NSString *host = url.host.lowercaseString;
  if (!host.length) return NO;
  return [host containsString:@"gsa.apple.com"] ||
         [host containsString:@"idmsa.apple.com"] ||
         [host containsString:@"setup.icloud.com"] ||
         [host containsString:@"appleid.apple.com"] ||
         [host containsString:@"auth.itunes.apple.com"] ||
         [host containsString:@"buy.itunes.apple.com"] ||
         [host containsString:@"fpinit.itunes.apple.com"] ||
         [host containsString:@"init.ess.apple.com"];
}

static NSString *shortHashHex4(NSString *s) {
  if (!s.length) return @"-";
  NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding];
  uint8_t digest[CC_SHA256_DIGEST_LENGTH];
  CC_SHA256(d.bytes, (CC_LONG)d.length, digest);
  return [NSString stringWithFormat:@"%02x%02x%02x%02x", digest[0], digest[1], digest[2], digest[3]];
}

static NSData *maybeGunzipData(NSData *body) {
  if (!body || body.length < 2) return body;
  const uint8_t *b = (const uint8_t *)body.bytes;
  if (b[0] != 0x1f || b[1] != 0x8b) return body;
  z_stream zs;
  memset(&zs, 0, sizeof(zs));
  if (inflateInit2(&zs, 16 + MAX_WBITS) != Z_OK) return body;
  zs.next_in = (Bytef *)body.bytes;
  zs.avail_in = (uInt)body.length;
  NSMutableData *out = [NSMutableData dataWithCapacity:MIN(body.length * 4, (NSUInteger)(64 * 1024))];
  uint8_t chunk[4096];
  const NSUInteger kMaxOut = 256 * 1024;
  int ret = Z_OK;
  while (ret == Z_OK && out.length < kMaxOut) {
    zs.next_out = chunk;
    zs.avail_out = sizeof(chunk);
    ret = inflate(&zs, 0);
    if (ret == Z_OK || ret == Z_STREAM_END) {
      NSUInteger produced = sizeof(chunk) - zs.avail_out;
      if (produced > 0) {
        NSUInteger keep = MIN(produced, kMaxOut - out.length);
        [out appendBytes:chunk length:keep];
      }
    }
  }
  inflateEnd(&zs);
  return ((ret == Z_STREAM_END || ret == Z_OK) && out.length > 0) ? out : body;
}

static void logRedactedGSAResponse(NSString *urlStr, NSInteger statusCode, NSData *body, NSError *err) {
  if (err) {
    alog(@"GSA RESP status=%ld url=%@ err=%@(%ld) %@",
         (long)statusCode, urlStr, err.domain, (long)err.code, err.localizedDescription);
    return;
  }
  if (!body.length) {
    alog(@"GSA RESP status=%ld url=%@ empty body", (long)statusCode, urlStr);
    return;
  }
  NSData *parseBody = maybeGunzipData(body);
  BOOL wasGz = (parseBody != body);
  id plist = [NSPropertyListSerialization propertyListWithData:parseBody
                                                       options:NSPropertyListImmutable
                                                        format:NULL
                                                         error:nil];
  if ([plist isKindOfClass:[NSDictionary class]]) {
    NSDictionary *dict = (NSDictionary *)plist;
    NSDictionary *resp = [dict[@"Response"] isKindOfClass:[NSDictionary class]] ? dict[@"Response"] : dict;
    NSDictionary *st = [resp[@"Status"] isKindOfClass:[NSDictionary class]] ? resp[@"Status"] : nil;
    id ec = st[@"ec"] ?: resp[@"ec"];
    id em = st[@"em"] ?: resp[@"em"];
    id hs = st[@"hs"];
    id au = st[@"au"];
    id ed = st[@"ed"];
    NSMutableString *extra = [NSMutableString string];
    if (wasGz) [extra appendString:@" gz=1"];
    if (statusCode >= 400 || [urlStr containsString:@"setup.icloud.com"] ||
        [urlStr containsString:@"itunes.apple.com"]) {
      NSArray *pk = [[dict allKeys] sortedArrayUsingSelector:@selector(compare:)];
      [extra appendFormat:@" plistKeys=[%@]", [pk componentsJoinedByString:@","]];
      // Non-secret status/error fields only (never log tokens, emails, names, cookies, or IDs).
      for (NSString *k in @[
             @"status", @"status-message", @"localizedError", @"error", @"errorCode",
             @"errorNumber", @"errorMessageKey", @"errorType", @"errorMessage", @"errorTitle",
             @"code", @"title", @"message", @"reason", @"protocolVersion", @"failureType",
             @"customerMessage", @"jingleDocType", @"action", @"jingleAction",
             @"cancel-purchase-batch", @"m-allowed"
           ]) {
        id v = dict[k] ?: (resp != dict ? resp[k] : nil);
        if ([v isKindOfClass:[NSString class]] || [v isKindOfClass:[NSNumber class]]) {
          NSString *sv = [NSString stringWithFormat:@"%@", v];
          if (sv.length > 160) sv = [[sv substringToIndex:160] stringByAppendingString:@"..."];
          [extra appendFormat:@" %@=%@", k, sv];
        }
      }
      id sl = dict[@"songList"] ?: (resp != dict ? resp[@"songList"] : nil);
      if ([sl isKindOfClass:[NSArray class]]) {
        [extra appendFormat:@" songCount=%lu", (unsigned long)[(NSArray *)sl count]];
      }
      id dlg = dict[@"dialog"] ?: (resp != dict ? resp[@"dialog"] : nil);
      if ([dlg isKindOfClass:[NSDictionary class]]) {
        NSDictionary *dd = (NSDictionary *)dlg;
        NSString *dm = [dd[@"message"] isKindOfClass:[NSString class]] ? dd[@"message"] : @"";
        NSString *de = [dd[@"explanation"] isKindOfClass:[NSString class]] ? dd[@"explanation"] : @"";
        if (dm.length > 120) dm = [[dm substringToIndex:120] stringByAppendingString:@"..."];
        if (de.length > 120) de = [[de substringToIndex:120] stringByAppendingString:@"..."];
        [extra appendFormat:@" dlgMsg=%@ dlgExp=%@", dm, de];
      }
      if ([dict[@"delegates"] isKindOfClass:[NSDictionary class]]) {
        NSDictionary *dd = (NSDictionary *)dict[@"delegates"];
        NSMutableArray<NSString *> *dparts = [NSMutableArray array];
        for (id dk in [[dd allKeys] sortedArrayUsingSelector:@selector(compare:)]) {
          id dv = dd[dk];
          if ([dv isKindOfClass:[NSDictionary class]]) {
            id dst = ((NSDictionary *)dv)[@"status"];
            id dmsg = ((NSDictionary *)dv)[@"status-message"];
            [dparts addObject:[NSString stringWithFormat:@"%@:(st=%@,msg=%@)", dk, dst, dmsg]];
          }
        }
        if (dparts.count > 0) {
          [extra appendFormat:@" delStatus=[%@]", [dparts componentsJoinedByString:@";"]];
        }
      }
    }
    alog(@"GSA RESP status=%ld url=%@ len=%lu ec=%@ hs=%@ au=%@ em=%@ ed=%@%@",
         (long)statusCode, urlStr, (unsigned long)body.length, ec, hs, au, em, ed, extra);
  } else {
    id json = [NSJSONSerialization JSONObjectWithData:parseBody options:0 error:nil];
    if ([json isKindOfClass:[NSDictionary class]]) {
      NSDictionary *jd = (NSDictionary *)json;
      NSArray *jk = [[jd allKeys] sortedArrayUsingSelector:@selector(compare:)];
      alog(@"GSA RESP status=%ld url=%@ len=%lu jsonKeys=[%@] code=%@ status=%@ title=%@",
           (long)statusCode, urlStr, (unsigned long)body.length,
           [jk componentsJoinedByString:@","],
           jd[@"errorCode"] ?: jd[@"code"] ?: jd[@"ec"],
           jd[@"status"], jd[@"title"] ?: jd[@"error"]);
    } else {
      NSString *snippet = @"";
      if (statusCode >= 400 || [urlStr containsString:@"buyProduct"]) {
        const uint8_t *hb = (const uint8_t *)parseBody.bytes;
        NSUInteger hn = MIN(parseBody.length, (NSUInteger)16);
        NSMutableString *hx = [NSMutableString stringWithCapacity:hn * 2];
        for (NSUInteger i = 0; i < hn; ++i) [hx appendFormat:@"%02x", hb[i]];
        snippet = [NSString stringWithFormat:@" gz=%d headHex=%@", (int)wasGz, hx];
      }
      if (statusCode >= 500 && parseBody.length > 0 && parseBody.length <= 2048) {
        NSString *txt = [[NSString alloc] initWithData:parseBody encoding:NSUTF8StringEncoding];
        if (txt.length > 0) {
          txt = [[txt stringByReplacingOccurrencesOfString:@"\r" withString:@" "]
              stringByReplacingOccurrencesOfString:@"\n" withString:@" "];
          if (txt.length > 160) txt = [[txt substringToIndex:160] stringByAppendingString:@"..."];
          snippet = [snippet stringByAppendingFormat:@" body=[%@]", txt];
        }
      }
      alog(@"GSA RESP status=%ld url=%@ len=%lu (non-plist)%@",
           (long)statusCode, urlStr, (unsigned long)body.length, snippet);
    }
  }
}

static NSString *alignClientInfoPreservingApp(NSString *origCI, NSString *anisetteCI) {
  if (!anisetteCI.length) return origCI;
  // X-MMe-Client-Info has three angle-bracket segments: <Model> <OS> <App>.
  // Keep the first two from the provisioned Anisette profile and preserve the
  // caller's third <App> segment when present (e.g. AppleAccount/Preferences).
  NSRange firstClose = [anisetteCI rangeOfString:@">"];
  if (firstClose.location == NSNotFound) return anisetteCI;
  NSRange secondClose = [anisetteCI rangeOfString:@">"
                                          options:0
                                            range:NSMakeRange(NSMaxRange(firstClose),
                                                              anisetteCI.length - NSMaxRange(firstClose))];
  if (secondClose.location == NSNotFound) return anisetteCI;
  NSString *machinePrefix = [anisetteCI substringToIndex:NSMaxRange(secondClose)];

  if (!origCI.length) return anisetteCI;
  NSRange oFirst = [origCI rangeOfString:@">"];
  if (oFirst.location == NSNotFound) return anisetteCI;
  NSRange oSecond = [origCI rangeOfString:@">"
                                  options:0
                                    range:NSMakeRange(NSMaxRange(oFirst),
                                                      origCI.length - NSMaxRange(oFirst))];
  if (oSecond.location == NSNotFound) return anisetteCI;
  NSString *appSuffix = [[origCI substringFromIndex:NSMaxRange(oSecond)]
      stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
  if (!appSuffix.length) return anisetteCI;
  return [NSString stringWithFormat:@"%@ %@", machinePrefix, appSuffix];
}

static NSUInteger replaceDeviceIDInPlist(id obj, NSString *origDev, NSString *devID) {
  if (!obj || !origDev.length || !devID.length) return 0;
  if ([origDev caseInsensitiveCompare:devID] == NSOrderedSame) return 0;
  NSUInteger count = 0;
  if ([obj isKindOfClass:[NSMutableDictionary class]]) {
    NSMutableDictionary *d = (NSMutableDictionary *)obj;
    NSArray *keys = [d allKeys];
    for (id k in keys) {
      id v = d[k];
      if ([v isKindOfClass:[NSString class]]) {
        if ([(NSString *)v caseInsensitiveCompare:origDev] == NSOrderedSame) {
          d[k] = devID;
          count++;
        }
      } else {
        count += replaceDeviceIDInPlist(v, origDev, devID);
      }
    }
  } else if ([obj isKindOfClass:[NSMutableArray class]]) {
    NSMutableArray *a = (NSMutableArray *)obj;
    for (NSUInteger i = 0; i < a.count; i++) {
      id v = a[i];
      if ([v isKindOfClass:[NSString class]]) {
        if ([(NSString *)v caseInsensitiveCompare:origDev] == NSOrderedSame) {
          a[i] = devID;
          count++;
        }
      } else {
        count += replaceDeviceIDInPlist(v, origDev, devID);
      }
    }
  }
  return count;
}

static BOOL requestHasAnisetteHeader(NSDictionary<NSString *, NSString *> *hdrs) {
  for (NSString *k in hdrs) {
    if ([k caseInsensitiveCompare:@"X-Apple-I-MD-M"] == NSOrderedSame ||
        [k caseInsensitiveCompare:@"X-Apple-I-MD"] == NSOrderedSame ||
        [k caseInsensitiveCompare:@"X-Apple-MD-M"] == NSOrderedSame ||
        [k caseInsensitiveCompare:@"X-Apple-MD"] == NSOrderedSame) {
      return YES;
    }
  }
  return NO;
}

static BOOL isGSAAuthEndpoint(NSURL *url) {
  if (!isGSATrackedURL(url)) return NO;
  NSString *path = url.path ?: @"";
  // URL bag lookup does not require Anisette/client-info rewriting.
  if ([path containsString:@"/lookup"] || [path containsString:@"/fetchGlobalConfigs"]) return NO;
  return YES;
}

static void alignMutableURLRequestInPlace(NSMutableURLRequest *mreq) {
  if (!mreq) return;
  NSDictionary<NSString *, NSString *> *reqHdrs = mreq.allHTTPHeaderFields;
  BOOL hasAnisette = requestHasAnisetteHeader(reqHdrs);
  BOOL isAuth = isGSAAuthEndpoint(mreq.URL);
  if (!hasAnisette && !isAuth) return;

  NSString *origDev = headerValueCI(reqHdrs, @"X-Mme-Device-Id");
  NSString *freshTime = iso8601NowUTC();

  NSString *md = nil, *mdm = nil, *rinfo = nil, *lu = nil, *devID = nil, *ci = nil, *ua = nil;
  if (gIsProvider) {
    NSDictionary<NSString *, NSString *> *snap = nil;
    BOOL stale = NO;
    [gLock lock];
    NSTimeInterval age = [NSDate timeIntervalSinceReferenceDate] - gCachedAt;
    if (gCachedHeaders && age < 1.5) {
      snap = [gCachedHeaders copy];
    } else {
      stale = YES;
    }
    [gLock unlock];
    if (stale || !snap) {
      snap = fetchAnisetteHeaders(NO);
    }
    if (!snap) return;
    md = snap[@"X-Apple-I-MD"];
    mdm = snap[@"X-Apple-I-MD-M"];
    rinfo = snap[@"X-Apple-I-MD-RINFO"];
    lu = snap[@"X-Apple-I-MD-LU"];
    devID = snap[@"X-Mme-Device-Id"];
    ci = snap[@"X-MMe-Client-Info"];
    ua = snap[@"User-Agent"];
  } else {
    NSDictionary<NSString *, NSString *> *meta = loadPublicMeta();
    if (!meta) return;
    rinfo = meta[@"rinfo"];
    devID = meta[@"device_id"];
    ci = meta[@"client_info"];
    ua = meta[@"user_agent"];
    // Client processes (Preferences/AppleAccount/AppStore/iTunes) calling setup.icloud.com
    // or auth endpoints need the complete live OTP tuple minted by akd (including a matching
    // X-Apple-I-MD-LU and X-Mme-Device-Id), even when the caller already attached partial
    // Anisette headers computed against a stale local device identifier.
    NSString *host = mreq.URL.host.lowercaseString ?: @"";
    NSString *path = mreq.URL.path ?: @"";
    BOOL isICloudOrStore = [host containsString:@"setup.icloud.com"] ||
                           [host containsString:@"auth.itunes.apple.com"] ||
                           [host containsString:@"buy.itunes.apple.com"] ||
                           [path containsString:@"/setup/signin/"] ||
                           [path containsString:@"/setup/account/"];
    if (isICloudOrStore || !hasAnisette) {
      BOOL isSignin = [path containsString:@"/setup/signin/"] || [path containsString:@"/setup/account/"];
      BOOL alreadyAligned = hasAnisette && origDev.length && devID.length &&
                            [origDev caseInsensitiveCompare:devID] == NSOrderedSame;
      NSDictionary<NSString *, NSString *> *live =
          loadFreshLiveHeaders(isICloudOrStore, isSignin && !alreadyAligned);
      if (live) {
        md = live[@"X-Apple-I-MD"];
        mdm = live[@"X-Apple-I-MD-M"];
        if (live[@"X-Apple-I-MD-RINFO"].length) rinfo = live[@"X-Apple-I-MD-RINFO"];
        if (live[@"X-Apple-I-MD-LU"].length) lu = live[@"X-Apple-I-MD-LU"];
        if (live[@"X-Mme-Device-Id"].length) devID = live[@"X-Mme-Device-Id"];
      }
    }
    if (!lu.length && devID.length) {
      lu = localUserUUIDHeader(devID);
    }
  }

  NSString *alignHost = mreq.URL.host.lowercaseString ?: @"";
  NSString *alignPath = mreq.URL.path ?: @"";
  BOOL isBuyProduct = [alignPath containsString:@"buyProduct"];
  if (md) {
    [mreq setValue:md forHTTPHeaderField:@"X-Apple-I-MD"];
    if (!isBuyProduct &&
        (headerValueCI(reqHdrs, @"X-Apple-MD") != nil || [alignHost containsString:@"setup.icloud.com"])) {
      [mreq setValue:md forHTTPHeaderField:@"X-Apple-MD"];
    }
  }
  if (mdm) {
    [mreq setValue:mdm forHTTPHeaderField:@"X-Apple-I-MD-M"];
    if (!isBuyProduct &&
        (headerValueCI(reqHdrs, @"X-Apple-MD-M") != nil || [alignHost containsString:@"setup.icloud.com"])) {
      [mreq setValue:mdm forHTTPHeaderField:@"X-Apple-MD-M"];
    }
  }
  if (rinfo && (gIsProvider || hasAnisette || md != nil || headerValueCI(reqHdrs, @"X-Apple-I-MD-RINFO"))) {
    [mreq setValue:rinfo forHTTPHeaderField:@"X-Apple-I-MD-RINFO"];
  }
  if (lu && (gIsProvider || hasAnisette || md != nil || headerValueCI(reqHdrs, @"X-Apple-I-MD-LU"))) {
    [mreq setValue:lu forHTTPHeaderField:@"X-Apple-I-MD-LU"];
  }
  if (devID && (gIsProvider || hasAnisette || isAuth || origDev)) {
    [mreq setValue:devID forHTTPHeaderField:@"X-Mme-Device-Id"];
    if (headerValueCI(reqHdrs, @"Device-UDID")) {
      [mreq setValue:devID forHTTPHeaderField:@"Device-UDID"];
    }
  }
  if (gIsProvider || hasAnisette || md != nil) {
    [mreq setValue:freshTime forHTTPHeaderField:@"X-Apple-I-Client-Time"];
  }
  // Align X-MMe-Client-Info with the provisioned Anisette machine profile so Apple's
  // GrandSlam and setup.icloud.com servers see a consistent hardware/OS pair. On
  // setup.icloud.com, preserve the caller's third <App> segment (e.g. AppleAccount).
  NSString *host = mreq.URL.host.lowercaseString ?: @"";
  if (isAuth || hasAnisette) {
    if ([host containsString:@"setup.icloud.com"]) {
      NSString *origCI = headerValueCI(reqHdrs, @"X-MMe-Client-Info");
      if (ci && origCI.length) {
        [mreq setValue:alignClientInfoPreservingApp(origCI, ci) forHTTPHeaderField:@"X-MMe-Client-Info"];
      }
    } else {
      if (ci) [mreq setValue:ci forHTTPHeaderField:@"X-MMe-Client-Info"];
      if (ua && ([host containsString:@"gsa.apple.com"] || [host containsString:@"idmsa.apple.com"])) {
        [mreq setValue:sanitizeGSAUserAgent(ua) forHTTPHeaderField:@"User-Agent"];
      }
#if !TARGET_OS_OSX
      if (gMescalURL.length > 0 &&
          ([host containsString:@"auth.itunes.apple.com"] ||
           [host containsString:@"buy.itunes.apple.com"])) {
        // Apple's Store auth/buy endpoints verify that X-Apple-ActionSignature (Mescal/SAP)
        // matches the platform family declared in User-Agent; align to macOS AMS/1 when
        // signatures are minted by a macOS Mescal relay.
        [mreq setValue:@"AppStore/1.2 (Macintosh; OS X 27.2.1; 26B131) AppleWebKit/2625.2.8.11.9 AMS/1 (dt:1)"
            forHTTPHeaderField:@"User-Agent"];
        if (headerValueCI(reqHdrs, @"X-Apple-Product-Type")) {
          [mreq setValue:@"MacBookAir10,1" forHTTPHeaderField:@"X-Apple-Product-Type"];
        }
      }
#endif
    }
  }

  // Also align Request.cpd (GrandSlam) and top-level plist bodies (e.g. setup.icloud.com
  // /setup/signin/v2/login) so embedded Anisette & Device-ID fields match the HTTP headers
  // (never log credentials/A2k/M1/passwords/emails/tokens).
  NSString *cpdSummary = @"none";
  NSUInteger bodyDevReplaced = 0;
  if (mreq.HTTPBody.length > 0 && isGSATrackedURL(mreq.URL)) {
    NSPropertyListFormat fmt = NSPropertyListXMLFormat_v1_0;
    id plist = [NSPropertyListSerialization propertyListWithData:mreq.HTTPBody
                                                         options:NSPropertyListMutableContainersAndLeaves
                                                          format:&fmt
                                                           error:nil];
    if ([plist isKindOfClass:[NSMutableDictionary class]]) {
      NSMutableDictionary *root = (NSMutableDictionary *)plist;
      BOOL modified = NO;
      NSMutableDictionary *reqDict =
          [root[@"Request"] isKindOfClass:[NSMutableDictionary class]] ? root[@"Request"] : nil;
      NSMutableDictionary *cpd =
          [reqDict[@"cpd"] isKindOfClass:[NSMutableDictionary class]] ? reqDict[@"cpd"] : nil;
      if (cpd) {
        NSString *cpdOrigDev = [cpd[@"X-Mme-Device-Id"] isKindOfClass:[NSString class]] ? cpd[@"X-Mme-Device-Id"] : @"";
        NSString *cpdOrigRinfo = cpd[@"X-Apple-I-MD-RINFO"] ? [NSString stringWithFormat:@"%@", cpd[@"X-Apple-I-MD-RINFO"]] : @"";
        BOOL rinfoWasNum = [cpd[@"X-Apple-I-MD-RINFO"] isKindOfClass:[NSNumber class]];
        if (md) cpd[@"X-Apple-I-MD"] = md;
        if (mdm) cpd[@"X-Apple-I-MD-M"] = mdm;
        if (rinfo) {
          cpd[@"X-Apple-I-MD-RINFO"] = rinfoWasNum ? @(rinfo.longLongValue) : (id)rinfo;
        }
        if (lu && cpd[@"X-Apple-I-MD-LU"]) cpd[@"X-Apple-I-MD-LU"] = lu;
        if (devID) cpd[@"X-Mme-Device-Id"] = devID;
        if (cpd[@"X-Apple-I-Client-Time"]) cpd[@"X-Apple-I-Client-Time"] = freshTime;
        // Strip failed SEP BAA attestation fields that do not apply to the provisioned Mac client.
        [cpd removeObjectForKey:@"x-apple-baa-error"];
        [cpd removeObjectForKey:@"x-apple-baa-time"];
        [cpd removeObjectForKey:@"x-apple-baa-version"];
        modified = YES;
        NSString *opName = [reqDict[@"o"] isKindOfClass:[NSString class]] ? reqDict[@"o"] : @"-";
        NSArray *keys = [[cpd allKeys] sortedArrayUsingSelector:@selector(compare:)];
        cpdSummary = [NSString stringWithFormat:@"op=%@ rNum=%d origDev=%@ origRinfo=%@ keys=%@",
                                                opName, (int)rinfoWasNum, cpdOrigDev, cpdOrigRinfo,
                                                [keys componentsJoinedByString:@","]];
      }
      if (origDev.length && devID.length) {
        bodyDevReplaced = replaceDeviceIDInPlist(root, origDev, devID);
        if (bodyDevReplaced > 0) modified = YES;
      }
      if ([host containsString:@"setup.icloud.com"] && devID.length) {
        if ([root[@"client-id"] isKindOfClass:[NSString class]]) {
          NSString *cid = (NSString *)root[@"client-id"];
          if ([cid caseInsensitiveCompare:devID] != NSOrderedSame) {
            root[@"client-id"] = devID;
            bodyDevReplaced++;
            modified = YES;
          }
        }
        NSMutableDictionary *uinfo =
            [root[@"userInfo"] isKindOfClass:[NSMutableDictionary class]] ? root[@"userInfo"] : nil;
        if (uinfo && [uinfo[@"client-id"] isKindOfClass:[NSString class]]) {
          NSString *cid = (NSString *)uinfo[@"client-id"];
          if ([cid caseInsensitiveCompare:devID] != NSOrderedSame) {
            uinfo[@"client-id"] = devID;
            bodyDevReplaced++;
            modified = YES;
          }
        }
      }
      if (modified) {
        NSData *newBody = [NSPropertyListSerialization dataWithPropertyList:root
                                                                     format:fmt
                                                                    options:0
                                                                      error:nil];
        if (newBody) {
          mreq.HTTPBody = newBody;
          if (headerValueCI(mreq.allHTTPHeaderFields, @"Content-Length")) {
            [mreq setValue:[NSString stringWithFormat:@"%lu", (unsigned long)newBody.length]
                forHTTPHeaderField:@"Content-Length"];
          }
        }
      }
    }
  }

  if (isGSATrackedURL(mreq.URL)) {
    NSDictionary<NSString *, NSString *> *ah = mreq.allHTTPHeaderFields;
    NSString *extra = @"";
    if ([host containsString:@"setup.icloud.com"]) {
      NSArray *hkeys = [[ah allKeys] sortedArrayUsingSelector:@selector(compare:)];
      NSString *authHdr = headerValueCI(ah, @"Authorization");
      NSString *authScheme = @"none";
      if (authHdr.length > 0) {
        NSRange sp = [authHdr rangeOfString:@" "];
        authScheme = sp.location != NSNotFound ? [authHdr substringToIndex:sp.location] : @"present";
        if ([authScheme isEqualToString:@"Basic"] && sp.location != NSNotFound) {
          NSString *b64 = [[authHdr substringFromIndex:sp.location + 1]
              stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
          NSData *dec = [[NSData alloc] initWithBase64EncodedString:b64 options:0];
          if (dec.length > 0) {
            NSString *s = [[NSString alloc] initWithData:dec encoding:NSUTF8StringEncoding];
            NSRange col = s ? [s rangeOfString:@":"] : NSMakeRange(NSNotFound, 0);
            if (col.location != NSNotFound) {
              NSString *lhs = [s substringToIndex:col.location];
              NSString *rhs = [s substringFromIndex:col.location + 1];
              BOOL lhsNumeric = lhs.length > 0 &&
                  [lhs rangeOfCharacterFromSet:[[NSCharacterSet decimalDigitCharacterSet] invertedSet]].location == NSNotFound;
              BOOL lhsHasAt = [lhs containsString:@"@"];
              BOOL rhsStartsPET = [rhs hasPrefix:@"PET-"] || [rhs hasPrefix:@"pet-"];
              BOOL rhsStartsAQ = [rhs hasPrefix:@"AQ"];
              BOOL rhsHasDash = [rhs containsString:@"-"];
              BOOL rhsHasColon = [rhs containsString:@":"];
              BOOL rhsHasEq = [rhs containsString:@"="];
              authScheme = [NSString stringWithFormat:@"Basic(lhsLen=%lu,num=%d,at=%d,rhsLen=%lu,pet=%d,aq=%d,dash=%d,col=%d,eq=%d)",
                                                      (unsigned long)lhs.length, (int)lhsNumeric, (int)lhsHasAt,
                                                      (unsigned long)rhs.length, (int)rhsStartsPET, (int)rhsStartsAQ,
                                                      (int)rhsHasDash, (int)rhsHasColon, (int)rhsHasEq];
            }
          }
        }
      }
      NSString *bodyInfo = @"";
      if (mreq.HTTPBody.length > 0) {
        id bp = [NSPropertyListSerialization propertyListWithData:mreq.HTTPBody
                                                          options:NSPropertyListImmutable
                                                           format:NULL
                                                            error:nil];
        if ([bp isKindOfClass:[NSDictionary class]]) {
          NSDictionary *bd = (NSDictionary *)bp;
          NSArray *bk = [[bd allKeys] sortedArrayUsingSelector:@selector(compare:)];
          NSMutableString *sub = [NSMutableString stringWithFormat:@" bodyKeys=[%@]",
                                                                   [bk componentsJoinedByString:@","]];
          if ([bd[@"protocolVersion"] isKindOfClass:[NSString class]]) {
            [sub appendFormat:@" proto=%@", bd[@"protocolVersion"]];
          }
          if ([bd[@"delegates"] isKindOfClass:[NSDictionary class]]) {
            NSDictionary *dd = (NSDictionary *)bd[@"delegates"];
            NSArray *dk = [[dd allKeys] sortedArrayUsingSelector:@selector(compare:)];
            [sub appendFormat:@" delegates=[%@]", [dk componentsJoinedByString:@","]];
            id mm = dd[@"com.apple.mobileme"];
            if ([mm isKindOfClass:[NSDictionary class]]) {
              NSArray *mk = [[(NSDictionary *)mm allKeys] sortedArrayUsingSelector:@selector(compare:)];
              [sub appendFormat:@" mmKeys=[%@]", [mk componentsJoinedByString:@","]];
            }
          }
          if ([bd[@"userInfo"] isKindOfClass:[NSDictionary class]]) {
            NSDictionary *ud = (NSDictionary *)bd[@"userInfo"];
            NSArray *uk = [[ud allKeys] sortedArrayUsingSelector:@selector(compare:)];
            [sub appendFormat:@" userInfoKeys=[%@]", [uk componentsJoinedByString:@","]];
            id cid = ud[@"client-id"];
            if ([cid isKindOfClass:[NSString class]]) {
              NSString *cs = (NSString *)cid;
              BOOL eqOrig = origDev.length > 0 && [cs caseInsensitiveCompare:origDev] == NSOrderedSame;
              BOOL eqDev = devID.length > 0 && [cs caseInsensitiveCompare:devID] == NSOrderedSame;
              [sub appendFormat:@" clientIdLen=%lu(eqOrig=%d,eqDev=%d)",
                                (unsigned long)cs.length, (int)eqOrig, (int)eqDev];
            }
          }
          bodyInfo = sub;
        }
      }
      NSString *adsid = headerValueCI(ah, @"X-Apple-ADSID");
      NSString *adsidDesc = @"none";
      if (adsid.length > 0) {
        BOOL adNum = [adsid rangeOfCharacterFromSet:[[NSCharacterSet decimalDigitCharacterSet] invertedSet]].location == NSNotFound;
        BOOL adDash = [adsid containsString:@"-"];
        adsidDesc = [NSString stringWithFormat:@"len=%lu,num=%d,dash=%d",
                                               (unsigned long)adsid.length, (int)adNum, (int)adDash];
      }
      extra = [NSString stringWithFormat:@" auth=%@ adsid=(%@) mdHash=%@/%@ mdLen=%lu/%lu luLen=%lu ua=%@ bodyDevRep=%lu hasStream=%d clen=%@ hdrKeys=[%@] bodyLen=%lu%@",
                                         authScheme, adsidDesc,
                                         shortHashHex4(headerValueCI(ah, @"X-Apple-I-MD")),
                                         shortHashHex4(headerValueCI(ah, @"X-Apple-I-MD-M")),
                                         (unsigned long)headerValueCI(ah, @"X-Apple-I-MD").length,
                                         (unsigned long)headerValueCI(ah, @"X-Apple-I-MD-M").length,
                                         (unsigned long)headerValueCI(ah, @"X-Apple-I-MD-LU").length,
                                         headerValueCI(ah, @"User-Agent") ?: @"-",
                                         (unsigned long)bodyDevReplaced,
                                         (int)(mreq.HTTPBodyStream != nil),
                                         headerValueCI(ah, @"Content-Length") ?: @"-",
                                         [hkeys componentsJoinedByString:@","],
                                         (unsigned long)mreq.HTTPBody.length, bodyInfo];
    }
    alog(@"GSA REQ %@ %@ rinfo=%@ dev=%@ origDev=%@ hasMD=%d md=%@ ci=%@ cpd=[%@]%@",
         mreq.HTTPMethod ?: @"GET", safeURLString(mreq.URL),
         headerValueCI(ah, @"X-Apple-I-MD-RINFO"), headerValueCI(ah, @"X-Mme-Device-Id"), origDev,
         requestHasAnisetteHeader(ah), shortHashHex4(headerValueCI(ah, @"X-Apple-I-MD")),
         headerValueCI(ah, @"X-MMe-Client-Info"), cpdSummary, extra);
  }
}

static NSURLRequest *alignAnisetteHeaders(NSURLRequest *req) {
  if (!req) return req;
  NSDictionary<NSString *, NSString *> *reqHdrs = req.allHTTPHeaderFields;
  BOOL hasAnisette = requestHasAnisetteHeader(reqHdrs);
  if (!hasAnisette && !isGSAAuthEndpoint(req.URL)) return req;
  // CFNetwork re-dispatches already-aligned POST requests internally with delegate=nil after
  // moving HTTPBody into HTTPBodyStream / attaching Content-Length. Never mutableCopy those
  // requests, or the underlying body stream / Content-Length pairing can be lost.
  NSString *curDev = headerValueCI(reqHdrs, @"X-Mme-Device-Id");
  NSDictionary<NSString *, NSString *> *meta = gIsProvider ? nil : loadPublicMeta();
  NSString *expectedDev = nil;
  if (gIsProvider) {
    [gLock lock];
    expectedDev = gCachedHeaders[@"X-Mme-Device-Id"];
    [gLock unlock];
  } else {
    expectedDev = meta[@"device_id"];
  }
  if (hasAnisette && curDev.length && expectedDev.length &&
      [curDev caseInsensitiveCompare:expectedDev] == NSOrderedSame &&
      req.HTTPBody == nil &&
      (req.HTTPBodyStream != nil || headerValueCI(reqHdrs, @"Content-Length") != nil)) {
    if (isGSATrackedURL(req.URL)) {
      NSArray *ptKeys = [[reqHdrs allKeys] sortedArrayUsingSelector:@selector(compare:)];
      alog(@"GSA REQ PASS-THROUGH %@ %@ hasStream=%d clen=%@ mdHash=%@ hdrKeys=[%@]",
           req.HTTPMethod ?: @"GET", safeURLString(req.URL),
           (int)(req.HTTPBodyStream != nil),
           headerValueCI(reqHdrs, @"Content-Length") ?: @"-",
           shortHashHex4(headerValueCI(reqHdrs, @"X-Apple-I-MD")),
           [ptKeys componentsJoinedByString:@","]);
    }
    return req;
  }
  NSMutableURLRequest *mreq = [req mutableCopy];
  alignMutableURLRequestInPlace(mreq);
  return mreq;
}

static NSURLSessionDataTask *hooked_dataTaskWithReqComp(
    NSURLSession *self, SEL _cmd, NSURLRequest *request,
    void (^completionHandler)(NSData *, NSURLResponse *, NSError *)) {
  if (self == gInternalSession) {
    return ((NSURLSessionDataTask *(*)(id, SEL, id, id))gOrigDataTaskWithReqComp)(
        self, _cmd, request, completionHandler);
  }
  NSURLRequest *aligned = alignAnisetteHeaders(request);
  BOOL logReq = isGSATrackedURL(aligned.URL) || requestHasAnisetteHeader(aligned.allHTTPHeaderFields);
  NSString *u = safeURLString(aligned.URL);
  if (logReq) {
    alog(@"HTTP %@ %@", aligned.HTTPMethod ?: @"GET", u);
  }
  void (^wrapped)(NSData *, NSURLResponse *, NSError *) = completionHandler;
  if (logReq && completionHandler) {
    wrapped = ^(NSData *data, NSURLResponse *resp, NSError *err) {
      NSInteger sc = [resp isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)resp).statusCode : 0;
      if (isGSATrackedURL(aligned.URL)) {
        if ([resp isKindOfClass:[NSHTTPURLResponse class]]) {
          logRedactedErrorHeaders(u, (NSHTTPURLResponse *)resp);
        }
        logRedactedGSAResponse(u, sc, data, err);
      } else {
        alog(@"HTTP RESP %ld %@ len=%lu err=%@", (long)sc, u, (unsigned long)data.length, err.localizedDescription);
      }
      completionHandler(data, resp, err);
    };
  }
  return ((NSURLSessionDataTask *(*)(id, SEL, id, id))gOrigDataTaskWithReqComp)(
      self, _cmd, aligned, wrapped);
}

static Class owningClassForMethod(Class cls, SEL sel, Method m) {
  Class owner = cls;
  for (Class c = cls; c != Nil; c = class_getSuperclass(c)) {
    Class sup = class_getSuperclass(c);
    if (!sup || class_getInstanceMethod(sup, sel) != m) {
      owner = c;
      break;
    }
  }
  return owner;
}

static IMP lookupOrigDelegateIMP(NSDictionary<NSString *, NSValue *> *map, Class cls) {
  if (!map || !cls) return NULL;
  IMP orig = NULL;
  [gRespLock lock];
  for (Class c = cls; c != Nil; c = class_getSuperclass(c)) {
    NSString *cname = NSStringFromClass(c);
    if (!cname) continue;
    NSValue *v = map[cname];
    if (v) {
      orig = (IMP)v.pointerValue;
      break;
    }
  }
  [gRespLock unlock];
  return orig;
}

static void hooked_dynDelegateResp(
    id self, SEL _cmd, NSURLSession *session, NSURLSessionDataTask *task,
    NSURLResponse *resp, void (^completionHandler)(NSURLSessionResponseDisposition)) {
  if (task && [resp isKindOfClass:[NSHTTPURLResponse class]]) {
    NSString *tkey = taskKeyFor(session, task);
    [gRespLock lock];
    if (gTaskURLs[tkey]) {
      gTaskStatus[tkey] = @(((NSHTTPURLResponse *)resp).statusCode);
    }
    [gRespLock unlock];
  }
  IMP orig = lookupOrigDelegateIMP(gOrigDelRespMap, [self class]);
  if (orig) {
    ((void (*)(id, SEL, id, id, id, id))orig)(self, _cmd, session, task, resp, completionHandler);
  } else if (completionHandler) {
    completionHandler(NSURLSessionResponseAllow);
  }
}

static void hooked_dynDelegateData(
    id self, SEL _cmd, NSURLSession *session, NSURLSessionDataTask *task, NSData *data) {
  if (task && data.length > 0) {
    NSString *tkey = taskKeyFor(session, task);
    [gRespLock lock];
    NSMutableData *buf = gTaskBodies[tkey];
    if (buf && buf.length < 65536) {
      [buf appendData:data];
    }
    [gRespLock unlock];
  }
  IMP orig = lookupOrigDelegateIMP(gOrigDelDataMap, [self class]);
  if (orig) ((void (*)(id, SEL, id, id, id))orig)(self, _cmd, session, task, data);
}

static BOOL gRanGetPhoto401Probe = NO;

static void runGetPhoto401Probe(NSURLRequest *origReq) {
  if (!origReq || !origReq.URL) return;
  [gRespLock lock];
  BOOL already = gRanGetPhoto401Probe;
  gRanGetPhoto401Probe = YES;
  [gRespLock unlock];
  if (already) return;

  NSURLRequest *baseCopy = [origReq copy];
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
    @autoreleasepool {
      NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
      cfg.timeoutIntervalForRequest = 10.0;
      NSURLSession *sess = [NSURLSession sessionWithConfiguration:cfg];
      NSDictionary<NSString *, NSString *> *fresh = loadFreshLiveHeaders(YES, YES);

      NSArray<NSString *> *variants = @[ @"noMD", @"noIMD", @"freshOTP", @"noADSID", @"iosCI" ];
      for (NSString *v in variants) {
        NSMutableURLRequest *r = [baseCopy mutableCopy];
        if ([v isEqualToString:@"noMD"]) {
          [r setValue:nil forHTTPHeaderField:@"X-Apple-MD"];
          [r setValue:nil forHTTPHeaderField:@"X-Apple-MD-M"];
        } else if ([v isEqualToString:@"noIMD"]) {
          [r setValue:nil forHTTPHeaderField:@"X-Apple-I-MD"];
          [r setValue:nil forHTTPHeaderField:@"X-Apple-I-MD-M"];
        } else if ([v isEqualToString:@"freshOTP"]) {
          if (fresh[@"X-Apple-I-MD"].length && fresh[@"X-Apple-I-MD-M"].length) {
            [r setValue:fresh[@"X-Apple-I-MD"] forHTTPHeaderField:@"X-Apple-I-MD"];
            [r setValue:fresh[@"X-Apple-I-MD-M"] forHTTPHeaderField:@"X-Apple-I-MD-M"];
            [r setValue:fresh[@"X-Apple-I-MD"] forHTTPHeaderField:@"X-Apple-MD"];
            [r setValue:fresh[@"X-Apple-I-MD-M"] forHTTPHeaderField:@"X-Apple-MD-M"];
            [r setValue:iso8601NowUTC() forHTTPHeaderField:@"X-Apple-I-Client-Time"];
          }
        } else if ([v isEqualToString:@"noADSID"]) {
          [r setValue:nil forHTTPHeaderField:@"X-Apple-ADSID"];
        } else if ([v isEqualToString:@"iosCI"]) {
#if defined(TARGET_OS_OSX) && TARGET_OS_OSX
          [r setValue:@"<MacBookAir10,1> <macOS;27.2.1;26B131> <com.apple.AppleAccount/1.0 (com.apple.systempreferences/15.0)>"
              forHTTPHeaderField:@"X-MMe-Client-Info"];
#else
          [r setValue:@"<iPad14,5> <iPhone OS;27.2.1;24B156> <com.apple.AppleAccount/1.0 (com.apple.Preferences/2027.1.9.100)>"
              forHTTPHeaderField:@"X-MMe-Client-Info"];
#endif
        }
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block NSInteger psc = 0;
        __block NSString *reason = @"-";
        __block NSUInteger blen = 0;
        void (^cb)(NSData *, NSURLResponse *, NSError *) = ^(NSData *d, NSURLResponse *resp, NSError *err) {
          (void)err;
          blen = d.length;
          if ([resp isKindOfClass:[NSHTTPURLResponse class]]) {
            NSHTTPURLResponse *hr = (NSHTTPURLResponse *)resp;
            psc = hr.statusCode;
            NSString *rc = headerValueCI(hr.allHeaderFields, @"x-apple-reason-code");
            if (rc.length) reason = rc;
          }
          dispatch_semaphore_signal(sem);
        };
        NSURLSessionDataTask *t = gOrigDataTaskWithReqComp
                                      ? ((id (*)(id, SEL, id, id))gOrigDataTaskWithReqComp)(
                                            sess, @selector(dataTaskWithRequest:completionHandler:), r, cb)
                                      : [sess dataTaskWithRequest:r completionHandler:cb];
        [t resume];
        dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 12 * NSEC_PER_SEC));
        alog(@"getPhoto 401 probe[%@] sc=%ld len=%lu rc=%@", v, (long)psc, (unsigned long)blen, reason);
      }
      [sess finishTasksAndInvalidate];
    }
  });
}

static NSInteger gFamily404Streak = 0;
static NSInteger gGsa503Streak = 0;
static int32_t gImgFailLogCount = 0;
static NSString *formatErrChain(NSError *err);

static void hooked_dynDelegateComplete(
    id self, SEL _cmd, NSURLSession *session, NSURLSessionTask *task, NSError *error) {
  NSTimeInterval backoffSec = 0;
  if (task) {
    NSURL *rawTaskURL = task.currentRequest.URL ?: task.originalRequest.URL;
    if ([gProcName isEqualToString:@"App Store"] && rawTaskURL &&
        [rawTaskURL.host.lowercaseString containsString:@"mzstatic.com"]) {
      NSInteger imgSc = [task.response isKindOfClass:[NSHTTPURLResponse class]]
                            ? ((NSHTTPURLResponse *)task.response).statusCode
                            : 0;
      if ((error != nil || imgSc >= 400) &&
          __atomic_fetch_add(&gImgFailLogCount, 1, __ATOMIC_RELAXED) < 15) {
        alog(@"IMG FAIL sc=%ld err=%@ host=%@ pathTail=%@",
             (long)imgSc, error ? formatErrChain(error) : @"(none)",
             rawTaskURL.host ?: @"-", rawTaskURL.path.lastPathComponent ?: @"-");
      }
    }
    NSString *tkey = taskKeyFor(session, task);
    NSString *u = nil;
    NSData *body = nil;
    NSInteger sc = 0;
    [gRespLock lock];
    u = gTaskURLs[tkey];
    if (u) {
      body = [gTaskBodies[tkey] copy];
      sc = gTaskStatus[tkey].integerValue;
      [gTaskURLs removeObjectForKey:tkey];
      [gTaskBodies removeObjectForKey:tkey];
      [gTaskStatus removeObjectForKey:tkey];
    }
    [gRespLock unlock];
    if (u) {
      if (sc == 0 && [task.response isKindOfClass:[NSHTTPURLResponse class]]) {
        sc = ((NSHTTPURLResponse *)task.response).statusCode;
      }
      if ([task.response isKindOfClass:[NSHTTPURLResponse class]]) {
        logRedactedErrorHeaders(u, (NSHTTPURLResponse *)task.response);
      }
      logRedactedGSAResponse(u, sc, body, error);
      if (sc == 401 && [u containsString:@"/setup/account/getPhoto"]) {
        runGetPhoto401Probe(task.currentRequest ?: task.originalRequest);
      }
      // Prevent tight retry storms (e.g. familycircled looping on 404 getFamilyDetails and
      // hammering akd/GsService2 multiple times per second until Apple throttles with 503).
      if ([u containsString:@"/setup/familykit/getFamilyDetails"]) {
        [gRespLock lock];
        if (sc == 404) {
          gFamily404Streak++;
          if (gFamily404Streak == 2) backoffSec = 30.0;
          else if (gFamily404Streak == 3) backoffSec = 60.0;
          else if (gFamily404Streak >= 4) backoffSec = 300.0;
        } else if (sc >= 200 && sc < 300) {
          gFamily404Streak = 0;
        }
        [gRespLock unlock];
      } else if (gIsProvider && [u containsString:@"/grandslam/GsService2"]) {
        [gRespLock lock];
        if (sc == 503) {
          gGsa503Streak++;
          if (gGsa503Streak == 2) backoffSec = 5.0;
          else if (gGsa503Streak == 3) backoffSec = 15.0;
          else if (gGsa503Streak == 4) backoffSec = 30.0;
          else if (gGsa503Streak >= 5) backoffSec = 60.0;
        } else if (sc >= 200 && sc < 300) {
          gGsa503Streak = 0;
        }
        [gRespLock unlock];
        if (sc == 503) {
          // Force a fresh OTP on the next retry instead of re-sending a stale cached OTP.
          [gLock lock];
          gCachedHeaders = nil;
          gCachedAt = 0;
          [gLock unlock];
        }
      }
    }
  }
  IMP orig = lookupOrigDelegateIMP(gOrigDelCompMap, [self class]);
  if (!orig) return;
  if (backoffSec > 0) {
    alog(@"backoff %.0fs before retry completion in %@", backoffSec, gProcName ?: @"?");
    NSOperationQueue *q = session.delegateQueue;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(backoffSec * NSEC_PER_SEC)),
                   dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
                     void (^invoke)(void) = ^{
                       ((void (*)(id, SEL, id, id, id))orig)(self, _cmd, session, task, error);
                     };
                     if (q) {
                       [q addOperationWithBlock:invoke];
                     } else {
                       invoke();
                     }
                   });
    return;
  }
  ((void (*)(id, SEL, id, id, id))orig)(self, _cmd, session, task, error);
}

static void hooked_dynDelegateChallenge(
    id self, SEL _cmd, NSURLSession *session, NSURLAuthenticationChallenge *challenge,
    void (^completionHandler)(NSURLSessionAuthChallengeDisposition, NSURLCredential *)) {
  NSString *host = challenge.protectionSpace.host ?: @"";
  NSString *method = challenge.protectionSpace.authenticationMethod ?: @"";
  void (^wrapped)(NSURLSessionAuthChallengeDisposition, NSURLCredential *) =
      ^(NSURLSessionAuthChallengeDisposition disp, NSURLCredential *cred) {
        alog(@"GSA CHALLENGE(sess) host=%@ method=%@ disp=%ld hasCred=%d",
             host, method, (long)disp, cred != nil);
        if (completionHandler) completionHandler(disp, cred);
      };
  IMP orig = lookupOrigDelegateIMP(gOrigDelChalMap, [self class]);
  if (orig) {
    ((void (*)(id, SEL, id, id, id))orig)(self, _cmd, session, challenge, wrapped);
  } else if (completionHandler) {
    completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
  }
}

static void hooked_dynDelegateTaskChallenge(
    id self, SEL _cmd, NSURLSession *session, NSURLSessionTask *task,
    NSURLAuthenticationChallenge *challenge,
    void (^completionHandler)(NSURLSessionAuthChallengeDisposition, NSURLCredential *)) {
  NSString *host = challenge.protectionSpace.host ?: @"";
  NSString *method = challenge.protectionSpace.authenticationMethod ?: @"";
  void (^wrapped)(NSURLSessionAuthChallengeDisposition, NSURLCredential *) =
      ^(NSURLSessionAuthChallengeDisposition disp, NSURLCredential *cred) {
        alog(@"GSA CHALLENGE(task) host=%@ method=%@ disp=%ld hasCred=%d",
             host, method, (long)disp, cred != nil);
        if (completionHandler) completionHandler(disp, cred);
      };
  IMP orig = lookupOrigDelegateIMP(gOrigDelTaskChalMap, [self class]);
  if (orig) {
    ((void (*)(id, SEL, id, id, id, id))orig)(self, _cmd, session, task, challenge, wrapped);
  } else if (completionHandler) {
    completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
  }
}

static void hookDelegateClassIfNeeded(Class cls) {
  if (!cls) return;
  NSString *name = NSStringFromClass(cls);
  if (!name.length) return;
  [gRespLock lock];
  BOOL already = [gHookedDelegates containsObject:name];
  if (!already) [gHookedDelegates addObject:name];
  [gRespLock unlock];
  if (already) return;

  BOOL (^swizzleOne)(SEL, IMP, NSMutableDictionary<NSString *, NSValue *> *) =
      ^BOOL(SEL sel, IMP hook, NSMutableDictionary<NSString *, NSValue *> *map) {
        Method m = class_getInstanceMethod(cls, sel);
        if (!m) return NO;
        if (method_getImplementation(m) == hook) return YES;
        IMP o = method_setImplementation(m, hook);
        NSValue *val = [NSValue valueWithPointer:(void *)o];
        NSString *ownerName = NSStringFromClass(owningClassForMethod(cls, sel, m));
        [gRespLock lock];
        map[name] = val;
        if (ownerName.length && ![ownerName isEqualToString:name]) {
          map[ownerName] = val;
        }
        [gRespLock unlock];
        return YES;
      };

  BOOL hr = swizzleOne(@selector(URLSession:dataTask:didReceiveResponse:completionHandler:),
                       (IMP)hooked_dynDelegateResp, gOrigDelRespMap);
  BOOL hd = swizzleOne(@selector(URLSession:dataTask:didReceiveData:),
                       (IMP)hooked_dynDelegateData, gOrigDelDataMap);
  BOOL hc = swizzleOne(@selector(URLSession:task:didCompleteWithError:),
                       (IMP)hooked_dynDelegateComplete, gOrigDelCompMap);
  BOOL hch = swizzleOne(@selector(URLSession:didReceiveChallenge:completionHandler:),
                        (IMP)hooked_dynDelegateChallenge, gOrigDelChalMap);
  BOOL htch = swizzleOne(@selector(URLSession:task:didReceiveChallenge:completionHandler:),
                         (IMP)hooked_dynDelegateTaskChallenge, gOrigDelTaskChalMap);
  alog(@"hooked delegate %@ (resp=%d data=%d comp=%d chal=%d tchal=%d)",
       name, (int)hr, (int)hd, (int)hc, (int)hch, (int)htch);
  if ([name isEqualToString:@"AMSURLDelegateProxy"]) {
    Class amsSessCls = NSClassFromString(@"AMSURLSession");
    if (amsSessCls && amsSessCls != cls) {
      hookDelegateClassIfNeeded(amsSessCls);
    }
  }
}

static id hooked_beginDataTask(
    id self, SEL _cmd, NSURLRequest *request,
    void (^completionHandler)(NSData *, NSURLResponse *, NSError *)) {
  NSURL *url = request.URL;
  BOOL track = isGSATrackedURL(url);
  NSString *u = url.absoluteString ?: @"";
  void (^wrapped)(NSData *, NSURLResponse *, NSError *) = completionHandler;
  if (track && completionHandler) {
    wrapped = ^(NSData *data, NSURLResponse *resp, NSError *err) {
      NSInteger sc = [resp isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)resp).statusCode : 0;
      alog(@"AKURLSession beginDataTask done sc=%ld len=%lu err=%@(%ld) url=%@",
           (long)sc, (unsigned long)data.length, err.domain, (long)err.code, u);
      logRedactedGSAResponse(u, sc, data, err);
      completionHandler(data, resp, err);
    };
  }
  return ((id (*)(id, SEL, id, id))gOrigBeginDataTask)(self, _cmd, request, wrapped);
}

static id hooked_beginAuthDataTask(
    id self, SEL _cmd, NSURLRequest *request, id serviceErrHandler,
    void (^completionHandler)(NSData *, NSURLResponse *, NSError *)) {
  NSURL *url = request.URL;
  BOOL track = isGSATrackedURL(url);
  NSString *u = url.absoluteString ?: @"";
  void (^wrapped)(NSData *, NSURLResponse *, NSError *) = completionHandler;
  if (track && completionHandler) {
    wrapped = ^(NSData *data, NSURLResponse *resp, NSError *err) {
      NSInteger sc = [resp isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)resp).statusCode : 0;
      alog(@"AKURLSession beginAuthDataTask done sc=%ld len=%lu err=%@(%ld) url=%@",
           (long)sc, (unsigned long)data.length, err.domain, (long)err.code, u);
      logRedactedGSAResponse(u, sc, data, err);
      completionHandler(data, resp, err);
    };
  }
  return ((id (*)(id, SEL, id, id, id))gOrigBeginAuthDataTask)(self, _cmd, request, serviceErrHandler, wrapped);
}

static NSURLSessionDataTask *hooked_dataTaskWithReq(NSURLSession *self, SEL _cmd, NSURLRequest *request) {
  if (self == gInternalSession) {
    return ((NSURLSessionDataTask *(*)(id, SEL, id))gOrigDataTaskWithReq)(self, _cmd, request);
  }
  NSURLRequest *aligned = alignAnisetteHeaders(request);
  BOOL track = isGSATrackedURL(aligned.URL) || requestHasAnisetteHeader(aligned.allHTTPHeaderFields);
  if (track && self.delegate) {
    hookDelegateClassIfNeeded([self.delegate class]);
  }
  NSURLSessionDataTask *task =
      ((NSURLSessionDataTask *(*)(id, SEL, id))gOrigDataTaskWithReq)(self, _cmd, aligned);
  if (task && track) {
    NSString *u = aligned.URL.absoluteString ?: @"";
    alog(@"AKD HTTP(delegate=%@ tid=%lu) %@ %@",
         NSStringFromClass([self.delegate class]), (unsigned long)task.taskIdentifier,
         aligned.HTTPMethod ?: @"GET", u);
    if (isGSATrackedURL(aligned.URL)) {
      NSString *tkey = taskKeyFor(self, task);
      [gRespLock lock];
      gTaskURLs[tkey] = u;
      gTaskBodies[tkey] = [NSMutableData data];
      gTaskStatus[tkey] = @(0);
      [gRespLock unlock];
    }
  }
  return task;
}

static NSURLSessionUploadTask *hooked_uploadTaskWithReqData(
    NSURLSession *self, SEL _cmd, NSURLRequest *request, NSData *bodyData) {
  if (self == gInternalSession) {
    return ((NSURLSessionUploadTask *(*)(id, SEL, id, id))gOrigUploadTaskWithReqData)(
        self, _cmd, request, bodyData);
  }
  NSURLRequest *aligned = alignAnisetteHeaders(request);
  BOOL track = isGSATrackedURL(aligned.URL) || requestHasAnisetteHeader(aligned.allHTTPHeaderFields);
  if (track && self.delegate) hookDelegateClassIfNeeded([self.delegate class]);
  NSURLSessionUploadTask *task =
      ((NSURLSessionUploadTask *(*)(id, SEL, id, id))gOrigUploadTaskWithReqData)(
          self, _cmd, aligned, bodyData);
  if (task && track) {
    NSString *u = safeURLString(aligned.URL);
    alog(@"HTTP UPLOAD(delegate=%@ tid=%lu) %@ %@",
         NSStringFromClass([self.delegate class]), (unsigned long)task.taskIdentifier,
         aligned.HTTPMethod ?: @"POST", u);
    if (isGSATrackedURL(aligned.URL)) {
      NSString *tkey = taskKeyFor(self, task);
      [gRespLock lock];
      gTaskURLs[tkey] = u;
      gTaskBodies[tkey] = [NSMutableData data];
      gTaskStatus[tkey] = @(0);
      [gRespLock unlock];
    }
  }
  return task;
}

static NSURLSessionUploadTask *hooked_uploadTaskWithReqDataComp(
    NSURLSession *self, SEL _cmd, NSURLRequest *request, NSData *bodyData,
    void (^completionHandler)(NSData *, NSURLResponse *, NSError *)) {
  if (self == gInternalSession) {
    return ((NSURLSessionUploadTask *(*)(id, SEL, id, id, id))gOrigUploadTaskWithReqDataComp)(
        self, _cmd, request, bodyData, completionHandler);
  }
  NSURLRequest *aligned = alignAnisetteHeaders(request);
  BOOL logReq = isGSATrackedURL(aligned.URL) || requestHasAnisetteHeader(aligned.allHTTPHeaderFields);
  NSString *u = safeURLString(aligned.URL);
  if (logReq) alog(@"HTTP UPLOAD %@ %@", aligned.HTTPMethod ?: @"POST", u);
  void (^wrapped)(NSData *, NSURLResponse *, NSError *) = completionHandler;
  if (logReq && completionHandler) {
    wrapped = ^(NSData *data, NSURLResponse *resp, NSError *err) {
      NSInteger sc = [resp isKindOfClass:[NSHTTPURLResponse class]] ? ((NSHTTPURLResponse *)resp).statusCode : 0;
      if (isGSATrackedURL(aligned.URL)) {
        if ([resp isKindOfClass:[NSHTTPURLResponse class]]) {
          logRedactedErrorHeaders(u, (NSHTTPURLResponse *)resp);
        }
        logRedactedGSAResponse(u, sc, data, err);
      } else {
        alog(@"HTTP UPLOAD RESP %ld %@ len=%lu err=%@", (long)sc, u, (unsigned long)data.length, err.localizedDescription);
      }
      completionHandler(data, resp, err);
    };
  }
  return ((NSURLSessionUploadTask *(*)(id, SEL, id, id, id))gOrigUploadTaskWithReqDataComp)(
      self, _cmd, aligned, bodyData, wrapped);
}

static id hooked_wkLoadRequest(id self, SEL _cmd, NSURLRequest *request) {
  NSURLRequest *aligned = alignAnisetteHeaders(request);
  return ((id (*)(id, SEL, id))gOrigWKLoadRequest)(self, _cmd, aligned);
}

static void hooked_signCommonHeaders(id self, SEL _cmd, NSMutableURLRequest *request) {
  ((void (*)(id, SEL, id))gOrigSignCommonHeaders)(self, _cmd, request);
  alignMutableURLRequestInPlace(request);
}

static void removeHeaderCI(NSMutableDictionary<NSString *, NSString *> *dict, NSString *name) {
  NSArray *keys = [dict allKeys];
  for (id k in keys) {
    if ([k isKindOfClass:[NSString class]] &&
        [(NSString *)k caseInsensitiveCompare:name] == NSOrderedSame) {
      [dict removeObjectForKey:k];
    }
  }
}

static void setHeaderCI(NSMutableDictionary<NSString *, NSString *> *dict, NSString *name, NSString *val) {
  removeHeaderCI(dict, name);
  if (val.length > 0) dict[name] = val;
}

// CFNetwork invokes NSURLSessionAppleIDContext (AKAppleIDSession) right before transmitting
// a task on the wire, merging the returned dictionary over the NSURLRequest headers. Without
// aligning that dictionary, AKAppleIDSession overwrites X-MMe-Client-Info / X-Mme-Device-Id
// back to the local iOS device identity (and may attach failed SEP BAA error headers), causing
// setup.icloud.com to reject requests with 401 UNAUTHORIZED even when the initial request was
// aligned.
static NSDictionary *alignAppleIDSessionHeaders(NSDictionary *hdrs, NSURLRequest *origReq, const char *caller) {
  if (![hdrs isKindOfClass:[NSDictionary class]] || hdrs.count == 0) return hdrs;

  NSString *rinfo = nil, *devID = nil, *ci = nil, *lu = nil;
  if (gIsProvider) {
    [gLock lock];
    NSDictionary<NSString *, NSString *> *snap = [gCachedHeaders copy];
    [gLock unlock];
    if (snap) {
      rinfo = snap[@"X-Apple-I-MD-RINFO"];
      devID = snap[@"X-Mme-Device-Id"];
      ci = snap[@"X-MMe-Client-Info"];
      lu = snap[@"X-Apple-I-MD-LU"];
    }
  } else {
    NSDictionary<NSString *, NSString *> *meta = loadPublicMeta();
    rinfo = meta[@"rinfo"];
    devID = meta[@"device_id"];
    ci = meta[@"client_info"];
    NSDictionary<NSString *, NSString *> *live = loadFreshLiveHeaders(NO, NO);
    if (live) {
      if (live[@"X-Apple-I-MD-RINFO"].length) rinfo = live[@"X-Apple-I-MD-RINFO"];
      if (live[@"X-Mme-Device-Id"].length) devID = live[@"X-Mme-Device-Id"];
      if (live[@"X-Apple-I-MD-LU"].length) lu = live[@"X-Apple-I-MD-LU"];
    }
    if (!lu.length && devID.length) lu = localUserUUIDHeader(devID);
  }
  if (!devID.length && !ci.length) return hdrs;

  NSMutableDictionary<NSString *, NSString *> *m = [hdrs mutableCopy];
  NSString *origHdrCI = headerValueCI(m, @"X-MMe-Client-Info");
  NSString *origHdrDev = headerValueCI(m, @"X-Mme-Device-Id");
  NSArray *origKeys = [[m allKeys] sortedArrayUsingSelector:@selector(compare:)];

  NSURL *url = origReq.URL;
  NSString *host = url.host.lowercaseString ?: @"";
  BOOL tracked = isGSATrackedURL(url);
  BOOL isSetupICloud = [host containsString:@"setup.icloud.com"];

  // Strip failed SEP BAA attestation headers (and iOS-only device-type / LDUID headers on
  // setup.icloud.com) that do not belong on the provisioned Mac profile.
  NSUInteger strippedBAA = 0;
  for (id k in [m allKeys]) {
    if ([k isKindOfClass:[NSString class]]) {
      NSString *lk = [(NSString *)k lowercaseString];
      if ([lk containsString:@"-baa"] || [lk containsString:@"baa-"] ||
          (isSetupICloud && ([lk isEqualToString:@"x-apple-i-device-type"] ||
                             [lk isEqualToString:@"x-apple-i-lduid"]))) {
        [m removeObjectForKey:k];
        strippedBAA++;
      }
    }
  }

  if (ci.length && (origHdrCI.length || tracked)) {
    if (isSetupICloud) {
      NSString *reqCI = headerValueCI(origReq.allHTTPHeaderFields, @"X-MMe-Client-Info");
      NSString *srcCI = reqCI.length ? reqCI : origHdrCI;
      setHeaderCI(m, @"X-MMe-Client-Info", alignClientInfoPreservingApp(srcCI, ci));
    } else if (origHdrCI.length || isGSAAuthEndpoint(url)) {
      setHeaderCI(m, @"X-MMe-Client-Info", ci);
    }
  }
  if (devID.length && (origHdrDev.length || tracked)) {
    setHeaderCI(m, @"X-Mme-Device-Id", devID);
    if (headerValueCI(m, @"Device-UDID").length) {
      setHeaderCI(m, @"Device-UDID", devID);
    }
  }
  if (rinfo.length && headerValueCI(m, @"X-Apple-I-MD-RINFO").length) {
    setHeaderCI(m, @"X-Apple-I-MD-RINFO", rinfo);
  }
  if (lu.length && headerValueCI(m, @"X-Apple-I-MD-LU").length) {
    setHeaderCI(m, @"X-Apple-I-MD-LU", lu);
  }
  NSString *newMD = headerValueCI(m, @"X-Apple-I-MD");
  NSString *newMDM = headerValueCI(m, @"X-Apple-I-MD-M");
  BOOL isBuyProduct = [(url.path ?: @"") containsString:@"buyProduct"];
  if (!isBuyProduct &&
      (isSetupICloud || headerValueCI(origReq.allHTTPHeaderFields, @"X-Apple-MD").length)) {
    if (newMD.length) setHeaderCI(m, @"X-Apple-MD", newMD);
    if (newMDM.length) setHeaderCI(m, @"X-Apple-MD-M", newMDM);
  }

  if (tracked) {
    alog(@"AKAppleIDSession(%s) url=%@ keys=[%@] origCI=%@ -> ci=%@ origDev=%@ -> dev=%@ strippedBAA=%lu",
         caller, safeURLString(url), [origKeys componentsJoinedByString:@","],
         origHdrCI ?: @"-", headerValueCI(m, @"X-MMe-Client-Info") ?: @"-",
         origHdrDev ?: @"-", headerValueCI(m, @"X-Mme-Device-Id") ?: @"-",
         (unsigned long)strippedBAA);
  }
  return m;
}

static void hooked_akSessGetHeaders(
    id self, SEL _cmd, NSURLSession *session, NSURLSessionTask *task,
    NSURLResponse *resp, void (^completionHandler)(BOOL, NSDictionary *)) {
  NSURLRequest *origReq = task.currentRequest ?: task.originalRequest;
  void (^wrapped)(BOOL, NSDictionary *) = completionHandler
      ? ^(BOOL shouldRetry, NSDictionary *hdrs) {
          NSDictionary *aligned = alignAppleIDSessionHeaders(hdrs, origReq, "getHeaders");
          completionHandler(shouldRetry, aligned);
        }
      : nil;
  ((void (*)(id, SEL, id, id, id, id))gOrigAKSessGetHeaders)(self, _cmd, session, task, resp, wrapped);
}

static void hooked_akSessGetReqOrHeaders(
    id self, SEL _cmd, NSURLSession *session, NSURLSessionTask *task,
    NSURLResponse *resp, void (^completionHandler)(BOOL, NSDictionary *, NSURLRequest *)) {
  NSURLRequest *origReq = task.currentRequest ?: task.originalRequest;
  void (^wrapped)(BOOL, NSDictionary *, NSURLRequest *) = completionHandler
      ? ^(BOOL shouldRetry, NSDictionary *hdrs, NSURLRequest *newReq) {
          NSDictionary *alignedHdrs = alignAppleIDSessionHeaders(hdrs, newReq ?: origReq, "getReqOrHeaders");
          NSURLRequest *alignedReq = newReq ? alignAnisetteHeaders(newReq) : nil;
          completionHandler(shouldRetry, alignedHdrs, alignedReq);
        }
      : nil;
  ((void (*)(id, SEL, id, id, id, id))gOrigAKSessGetReqOrHeaders)(self, _cmd, session, task, resp, wrapped);
}

static NSDictionary *hooked_akSessHeadersForReq(id self, SEL _cmd, NSURLRequest *req) {
  NSDictionary *hdrs = ((NSDictionary *(*)(id, SEL, id))gOrigAKSessHeadersForReq)(self, _cmd, req);
  return alignAppleIDSessionHeaders(hdrs, req, "headersForReq");
}

static void hooked_akSessHeadersForReqComp(
    id self, SEL _cmd, NSURLRequest *req, void (^completion)(NSDictionary *, NSError *)) {
  void (^wrapped)(NSDictionary *, NSError *) = completion
      ? ^(NSDictionary *hdrs, NSError *err) {
          NSDictionary *aligned = alignAppleIDSessionHeaders(hdrs, req, "headersForReqComp");
          completion(aligned, err);
        }
      : nil;
  ((void (*)(id, SEL, id, id))gOrigAKSessHeadersForReqComp)(self, _cmd, req, wrapped);
}

static void hooked_aaCtxGetHeaders(
    id self, SEL _cmd, NSURLSession *session, NSURLSessionTask *task,
    NSURLResponse *resp, void (^completionHandler)(BOOL, NSDictionary *)) {
  NSURLRequest *origReq = task.currentRequest ?: task.originalRequest;
  void (^wrapped)(BOOL, NSDictionary *) = completionHandler
      ? ^(BOOL shouldRetry, NSDictionary *hdrs) {
          NSDictionary *aligned = alignAppleIDSessionHeaders(hdrs, origReq, "AAURLSessionContext");
          completionHandler(shouldRetry, aligned);
        }
      : nil;
  ((void (*)(id, SEL, id, id, id, id))gOrigAACtxGetHeaders)(self, _cmd, session, task, resp, wrapped);
}

static void installAppleIDSessionHooksIfPresent(void) {
  Class cls = NSClassFromString(@"AKAppleIDSession");
  if (cls) {
    [gLock lock];
    BOOL done = gHookedAKAppleIDSession;
    if (!done) gHookedAKAppleIDSession = YES;
    [gLock unlock];
    if (!done) {
      Method m1 = class_getInstanceMethod(
          cls, NSSelectorFromString(@"URLSession:task:getAppleIDHeadersForResponse:completionHandler:"));
      if (m1) {
        gOrigAKSessGetHeaders = method_setImplementation(m1, (IMP)hooked_akSessGetHeaders);
        alog(@"hooked -[AKAppleIDSession URLSession:task:getAppleIDHeadersForResponse:completionHandler:]");
      }
      Method m2 = class_getInstanceMethod(
          cls, NSSelectorFromString(@"URLSession:task:getAppleIDRequestOrHeadersForResponse:completionHandler:"));
      if (m2) {
        gOrigAKSessGetReqOrHeaders = method_setImplementation(m2, (IMP)hooked_akSessGetReqOrHeaders);
        alog(@"hooked -[AKAppleIDSession URLSession:task:getAppleIDRequestOrHeadersForResponse:completionHandler:]");
      }
      Method m3 = class_getInstanceMethod(cls, NSSelectorFromString(@"appleIDHeadersForRequest:"));
      if (m3) {
        gOrigAKSessHeadersForReq = method_setImplementation(m3, (IMP)hooked_akSessHeadersForReq);
        alog(@"hooked -[AKAppleIDSession appleIDHeadersForRequest:]");
      }
      Method m4 = class_getInstanceMethod(cls, NSSelectorFromString(@"appleIDHeadersForRequest:completion:"));
      if (m4) {
        gOrigAKSessHeadersForReqComp = method_setImplementation(m4, (IMP)hooked_akSessHeadersForReqComp);
        alog(@"hooked -[AKAppleIDSession appleIDHeadersForRequest:completion:]");
      }
    }
  }
  Class aaCtx = NSClassFromString(@"AAURLSessionContext");
  if (aaCtx) {
    [gLock lock];
    BOOL doneAA = gHookedAAURLSessionContext;
    if (!doneAA) gHookedAAURLSessionContext = YES;
    [gLock unlock];
    if (!doneAA) {
      Method maa = class_getInstanceMethod(
          aaCtx, NSSelectorFromString(@"URLSession:task:getAppleIDHeadersForResponse:completionHandler:"));
      if (maa) {
        gOrigAACtxGetHeaders = method_setImplementation(maa, (IMP)hooked_aaCtxGetHeaders);
        alog(@"hooked -[AAURLSessionContext URLSession:task:getAppleIDHeadersForResponse:completionHandler:]");
      }
    }
  }
}

static void replaceMethodIfPresent(Class cls, const char *selName, IMP newImp) {
  SEL sel = sel_registerName(selName);
  Method m = class_getInstanceMethod(cls, sel);
  if (m) {
    method_setImplementation(m, newImp);
    alog(@"hooked -[%s %s]", class_getName(cls), selName);
  }
}

// ---- Swizzled AADeviceProvisioningSession (bypass CoreADI adid -45061 on iCloud setup) ----
// Verified iPadOS 27.2.1 (24B156) AppleAccount disassembly (0x01a8a74ddc, 0x01a8a8c4c4):
// -[AADeviceProvisioningSession deviceProvisioningInfo] calls ADIOTPRequest (adid), which
// fails with -45061 without physical FairPlay whitebox OTP, leaving X-Apple-MD / X-Apple-MD-M
// empty on AARequest (setup.icloud.com /setup/ws/1/loginDelegates, /validate, /getPhoto).

static BOOL gHookedDeviceProvSession = NO;

static NSDictionary<NSString *, NSString *> *resolveCurrentAnisetteTuple(void) {
  if (gIsProvider) {
    return fetchAnisetteHeaders(NO);
  }
  NSDictionary<NSString *, NSString *> *live = loadFreshLiveHeaders(YES, NO);
  if (live) return live;
  NSDictionary<NSString *, NSString *> *meta = loadPublicMeta();
  return meta;
}

static NSDictionary *hooked_aaDeviceProvisioningInfo(id self, SEL _cmd) {
  (void)self;
  (void)_cmd;
  NSDictionary<NSString *, NSString *> *hdrs = resolveCurrentAnisetteTuple();
  NSString *md = hdrs[@"X-Apple-I-MD"];
  NSString *mdm = hdrs[@"X-Apple-I-MD-M"];
  if (md.length && mdm.length) {
    return @{@"mid_data" : mdm, @"otp_data" : md};
  }
  return nil;
}

static void applyProvisioningHeadersToMutableRequest(NSMutableURLRequest *req, BOOL sendEmpty) {
  if (![req isKindOfClass:[NSMutableURLRequest class]]) return;
  NSDictionary<NSString *, NSString *> *hdrs = resolveCurrentAnisetteTuple();
  NSString *md = hdrs[@"X-Apple-I-MD"];
  NSString *mdm = hdrs[@"X-Apple-I-MD-M"];
  NSString *rinfo = hdrs[@"X-Apple-I-MD-RINFO"] ?: loadPublicMeta()[@"rinfo"];
  NSString *devID = hdrs[@"X-Mme-Device-Id"] ?: loadPublicMeta()[@"device_id"] ?: deviceUUIDFromSmbios();
  NSString *lu = hdrs[@"X-Apple-I-MD-LU"] ?: (devID.length ? localUserUUIDHeader(devID) : nil);
  if (md.length && mdm.length) {
    [req setValue:mdm forHTTPHeaderField:@"X-Apple-MD-M"];
    [req setValue:md forHTTPHeaderField:@"X-Apple-MD"];
    [req setValue:mdm forHTTPHeaderField:@"X-Apple-I-MD-M"];
    [req setValue:md forHTTPHeaderField:@"X-Apple-I-MD"];
  } else if (sendEmpty) {
    [req setValue:@"" forHTTPHeaderField:@"X-Apple-MD-M"];
    [req setValue:@"" forHTTPHeaderField:@"X-Apple-MD"];
  }
  if (rinfo.length) [req setValue:rinfo forHTTPHeaderField:@"X-Apple-I-MD-RINFO"];
  if (lu.length) [req setValue:lu forHTTPHeaderField:@"X-Apple-I-MD-LU"];
  if (devID.length) [req setValue:devID forHTTPHeaderField:@"X-Mme-Device-Id"];
  [req setValue:iso8601NowUTC() forHTTPHeaderField:@"X-Apple-I-Client-Time"];
}

static void hooked_aaAddProvInfoSendEmpty(id self, SEL _cmd, NSMutableURLRequest *req, BOOL sendEmpty) {
  (void)self;
  (void)_cmd;
  applyProvisioningHeadersToMutableRequest(req, sendEmpty);
}

static void hooked_aaAddProvInfo(id self, SEL _cmd, NSMutableURLRequest *req) {
  (void)self;
  (void)_cmd;
  applyProvisioningHeadersToMutableRequest(req, NO);
}

static int hooked_aaProvisionWithServerSyncData(id self, SEL _cmd, NSData *syncData) {
  (void)self;
  (void)_cmd;
  alog(@"AADeviceProvisioningSession provisionDeviceWithServerSyncData: len=%lu -> 0",
       (unsigned long)syncData.length);
  return 0;
}

static int hooked_aaEraseProvisioning(id self, SEL _cmd) {
  (void)self;
  (void)_cmd;
  alog(@"AADeviceProvisioningSession eraseProvisioning -> 0");
  return 0;
}

static void installDeviceProvisioningHooksIfPresent(void) {
  Class provCls = NSClassFromString(@"AADeviceProvisioningSession");
  if (!provCls) return;
  [gLock lock];
  BOOL done = gHookedDeviceProvSession;
  if (!done) gHookedDeviceProvSession = YES;
  [gLock unlock];
  if (done) return;

  Method mInfo = class_getInstanceMethod(provCls, NSSelectorFromString(@"deviceProvisioningInfo"));
  if (mInfo && method_getNumberOfArguments(mInfo) == 2) {
    char *rt = method_copyReturnType(mInfo);
    if (rt && rt[0] == '@') {
      method_setImplementation(mInfo, (IMP)hooked_aaDeviceProvisioningInfo);
      alog(@"hooked -[AADeviceProvisioningSession deviceProvisioningInfo]");
    }
    free(rt);
  }
  Method mAdd2 = class_getInstanceMethod(
      provCls, NSSelectorFromString(@"addProvisioningInfoToURLRequest:sendEmptyValues:"));
  if (mAdd2 && method_getNumberOfArguments(mAdd2) == 4) {
    char *rt = method_copyReturnType(mAdd2);
    if (rt && rt[0] == 'v') {
      method_setImplementation(mAdd2, (IMP)hooked_aaAddProvInfoSendEmpty);
      alog(@"hooked -[AADeviceProvisioningSession addProvisioningInfoToURLRequest:sendEmptyValues:]");
    }
    free(rt);
  }
  Method mAdd1 = class_getInstanceMethod(
      provCls, NSSelectorFromString(@"addProvisioningInfoToURLRequest:"));
  if (mAdd1 && method_getNumberOfArguments(mAdd1) == 3) {
    char *rt = method_copyReturnType(mAdd1);
    if (rt && rt[0] == 'v') {
      method_setImplementation(mAdd1, (IMP)hooked_aaAddProvInfo);
      alog(@"hooked -[AADeviceProvisioningSession addProvisioningInfoToURLRequest:]");
    }
    free(rt);
  }
  Method mSync = class_getInstanceMethod(
      provCls, NSSelectorFromString(@"provisionDeviceWithServerSyncData:"));
  if (mSync && method_getNumberOfArguments(mSync) == 3) {
    char *rt = method_copyReturnType(mSync);
    if (rt && (rt[0] == 'i' || rt[0] == 'q' || rt[0] == 'I' || rt[0] == 'Q')) {
      method_setImplementation(mSync, (IMP)hooked_aaProvisionWithServerSyncData);
      alog(@"hooked -[AADeviceProvisioningSession provisionDeviceWithServerSyncData:]");
    }
    free(rt);
  }
  Method mErase = class_getInstanceMethod(provCls, NSSelectorFromString(@"eraseProvisioning"));
  if (mErase && method_getNumberOfArguments(mErase) == 2) {
    char *rt = method_copyReturnType(mErase);
    if (rt && (rt[0] == 'i' || rt[0] == 'q' || rt[0] == 'I' || rt[0] == 'Q')) {
      method_setImplementation(mErase, (IMP)hooked_aaEraseProvisioning);
      alog(@"hooked -[AADeviceProvisioningSession eraseProvisioning]");
    }
    free(rt);
  }
}

static IMP gOrigGeneralSpecifiers = NULL;
static BOOL gLoggedGeneralSpecifiers = NO;
static IMP gOrigEstablishSigningSession = NULL;
static IMP gOrigSigningSessionSig = NULL;
static IMP gOrigAbsintheSig = NULL;
static IMP gOrigAbsCtxInit = NULL;
static SEL gAbsCtxInitSel = NULL;
static IMP gOrigAbsCtxKeyEst = NULL;
static IMP gOrigAbsCtxSign = NULL;

static void hooked_establishSigningSessionVoid(id self, SEL _cmd, NSError *__autoreleasing *error) {
  NSError *__autoreleasing localErr = nil;
  NSError *__autoreleasing *errPtr = error ? error : &localErr;
  ((void (*)(id, SEL, NSError *__autoreleasing *))gOrigEstablishSigningSession)(self, _cmd, errPtr);
  NSError *e = *errPtr;
  alog(@"AASigningSession establishSession(void) done err=%@(%ld) %@",
       e.domain, (long)e.code, e.localizedDescription);
}

static BOOL hooked_establishSigningSessionBool(id self, SEL _cmd, NSError *__autoreleasing *error) {
  NSError *__autoreleasing localErr = nil;
  NSError *__autoreleasing *errPtr = error ? error : &localErr;
  BOOL ok = ((BOOL (*)(id, SEL, NSError *__autoreleasing *))gOrigEstablishSigningSession)(self, _cmd, errPtr);
  NSError *e = *errPtr;
  alog(@"AASigningSession establishSession(bool)=%d err=%@(%ld) %@",
       (int)ok, e.domain, (long)e.code, e.localizedDescription);
  return ok;
}

static NSData *hooked_signingSessionSig(id self, SEL _cmd, NSData *data) {
  NSData *sig = ((NSData *(*)(id, SEL, id))gOrigSigningSessionSig)(self, _cmd, data);
  alog(@"AASigningSession signatureForData: inLen=%lu sigLen=%lu",
       (unsigned long)data.length, (unsigned long)sig.length);
  return sig;
}

static NSString *formatErrChain(NSError *err) {
  if (!err) return @"(null)";
  NSError *under = err.userInfo[NSUnderlyingErrorKey];
  if ([under isKindOfClass:[NSError class]]) {
    return [NSString stringWithFormat:@"%@(%ld) under=%@(%ld) userInfo=%@ %@",
                                      err.domain, (long)err.code,
                                      under.domain, (long)under.code,
                                      under.userInfo ?: @{},
                                      under.localizedDescription];
  }
  return [NSString stringWithFormat:@"%@(%ld) userInfo=%@ %@",
                                    err.domain, (long)err.code, err.userInfo ?: @{},
                                    err.localizedDescription];
}

static NSString *const kAbsintheRelayConfPath = @"/private/var/idroid/absinthe-relay.conf";

static NSString *loadAbsintheRelayURL(void) {
  static NSString *cachedURL = nil;
  static time_t cachedMtime = -1;
  struct stat st;
  if (stat(kAbsintheRelayConfPath.UTF8String, &st) != 0) {
    cachedURL = nil;
    cachedMtime = -1;
    return gAbsintheURL;
  }
  if (st.st_mtime == cachedMtime) return cachedURL;
  cachedMtime = st.st_mtime;
  cachedURL = nil;
  NSString *txt = [NSString stringWithContentsOfFile:kAbsintheRelayConfPath
                                            encoding:NSUTF8StringEncoding
                                               error:nil];
  for (NSString *raw in [txt componentsSeparatedByCharactersInSet:[NSCharacterSet newlineCharacterSet]]) {
    NSString *line = [raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (line.length == 0 || [line hasPrefix:@"#"]) continue;
    if ([line hasPrefix:@"url="]) line = [line substringFromIndex:4];
    line = [line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    while ([line hasSuffix:@"/"]) line = [line substringToIndex:line.length - 1];
    if ([line hasPrefix:@"http://"] || [line hasPrefix:@"https://"]) {
      cachedURL = [line copy];
      break;
    }
  }
  return cachedURL;
}

// Plain HTTP/1.1 helper for loopback authd/relays so App Transport Security and NSURLSession
// serialization never block inside sandboxed processes like AppStore or akd.
static NSData *httpRequestPlain(NSString *method, NSURL *url, NSData *body,
                                NSString *contentType, NSInteger *statusOut) {
  if (statusOut) *statusOut = 0;
  NSString *host = url.host;
  if (!host.length) return nil;
  NSInteger port = url.port ? url.port.integerValue : 80;
  NSString *path = url.path.length ? url.path : @"/";
  if (url.query.length) path = [path stringByAppendingFormat:@"?%@", url.query];

  int fd = -1;
  struct sockaddr_in sin4 = {};
  sin4.sin_family = AF_INET;
  sin4.sin_port = htons((uint16_t)port);
  if (inet_pton(AF_INET, host.UTF8String, &sin4.sin_addr) == 1) {
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd >= 0) {
      struct timeval tv = {.tv_sec = 20, .tv_usec = 0};
      setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
      setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
      if (connect(fd, (struct sockaddr *)&sin4, sizeof sin4) != 0) {
        close(fd);
        fd = -1;
      }
    }
  } else {
    struct addrinfo hints = {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char portStr[16];
    snprintf(portStr, sizeof portStr, "%ld", (long)port);
    struct addrinfo *res = NULL;
    if (getaddrinfo(host.UTF8String, portStr, &hints, &res) != 0 || !res) return nil;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
      fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
      if (fd < 0) continue;
      struct timeval tv = {.tv_sec = 20, .tv_usec = 0};
      setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
      setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
      if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
      close(fd);
      fd = -1;
    }
    freeaddrinfo(res);
  }
  if (fd < 0) return nil;

  NSMutableString *reqHdr = [NSMutableString stringWithFormat:
                                                 @"%@ %@ HTTP/1.1\r\n"
                                                  "Host: %@:%ld\r\n",
                                                 method ?: @"GET", path, host, (long)port];
  if (contentType.length > 0) {
    [reqHdr appendFormat:@"Content-Type: %@\r\n", contentType];
  }
  if (body.length > 0 || [method isEqualToString:@"POST"]) {
    [reqHdr appendFormat:@"Content-Length: %lu\r\n", (unsigned long)body.length];
  }
  [reqHdr appendString:@"Connection: close\r\n\r\n"];
  NSData *hdrData = [reqHdr dataUsingEncoding:NSUTF8StringEncoding];
  BOOL (^writeAll)(const uint8_t *, size_t) = ^BOOL(const uint8_t *p, size_t n) {
    while (n > 0) {
      ssize_t w = write(fd, p, n);
      if (w <= 0) {
        if (w < 0 && errno == EINTR) continue;
        return NO;
      }
      p += w;
      n -= (size_t)w;
    }
    return YES;
  };
  if (!writeAll(hdrData.bytes, hdrData.length) ||
      (body.length > 0 && !writeAll(body.bytes, body.length))) {
    close(fd);
    return nil;
  }

  NSMutableData *raw = [NSMutableData dataWithCapacity:1024];
  uint8_t tmp[4096];
  while (raw.length < 2 * 1024 * 1024) {
    ssize_t r = read(fd, tmp, sizeof tmp);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break;
    [raw appendBytes:tmp length:(NSUInteger)r];
  }
  close(fd);

  NSData *sep = [@"\r\n\r\n" dataUsingEncoding:NSASCIIStringEncoding];
  NSRange r = [raw rangeOfData:sep options:0 range:NSMakeRange(0, raw.length)];
  if (r.location == NSNotFound) return nil;
  NSString *head = [[NSString alloc] initWithBytes:raw.bytes length:r.location encoding:NSUTF8StringEncoding];
  NSArray<NSString *> *parts = [[head componentsSeparatedByString:@"\r\n"].firstObject
      componentsSeparatedByString:@" "];
  if (parts.count >= 2 && statusOut) *statusOut = parts[1].integerValue;
  NSUInteger bodyOff = r.location + 4;
  return [raw subdataWithRange:NSMakeRange(bodyOff, raw.length - bodyOff)];
}

static NSData *httpPostPlain(NSURL *url, NSData *body, NSInteger *statusOut) {
  return httpRequestPlain(@"POST", url, body, @"application/octet-stream", statusOut);
}

// Strict Content-Length binary HTTP POST helper for loopback KBCrypt chunk decryption
// (handles multi-megabyte payloads without header/body truncation).
static NSData *httpPostBinary(NSURL *url, const uint8_t *bytes, size_t len, NSInteger *statusOut) {
  if (statusOut) *statusOut = 0;
  NSString *host = url.host;
  if (!host.length) return nil;
  NSInteger port = url.port ? url.port.integerValue : 80;
  NSString *path = url.path.length ? url.path : @"/";
  if (url.query.length) path = [path stringByAppendingFormat:@"?%@", url.query];

  int fd = -1;
  struct sockaddr_in sin4 = {};
  sin4.sin_family = AF_INET;
  sin4.sin_port = htons((uint16_t)port);
  if (inet_pton(AF_INET, host.UTF8String, &sin4.sin_addr) == 1) {
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd >= 0) {
      struct timeval tv = {.tv_sec = 30, .tv_usec = 0};
      setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
      setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
      if (connect(fd, (struct sockaddr *)&sin4, sizeof sin4) != 0) {
        close(fd);
        fd = -1;
      }
    }
  }
  if (fd < 0) return nil;

  NSString *reqHdr = [NSString stringWithFormat:
                                   @"POST %@ HTTP/1.1\r\n"
                                    "Host: %@:%ld\r\n"
                                    "Content-Type: application/octet-stream\r\n"
                                    "Content-Length: %zu\r\n"
                                    "Connection: close\r\n\r\n",
                                   path, host, (long)port, len];
  NSData *hdrData = [reqHdr dataUsingEncoding:NSUTF8StringEncoding];
  BOOL (^writeAll)(const uint8_t *, size_t) = ^BOOL(const uint8_t *p, size_t n) {
    while (n > 0) {
      ssize_t w = write(fd, p, n);
      if (w <= 0) {
        if (w < 0 && errno == EINTR) continue;
        return NO;
      }
      p += w;
      n -= (size_t)w;
    }
    return YES;
  };
  if (!writeAll(hdrData.bytes, hdrData.length) ||
      (len > 0 && bytes != NULL && !writeAll(bytes, len))) {
    close(fd);
    return nil;
  }

  NSMutableData *hdrBuf = [NSMutableData dataWithCapacity:512];
  NSData *sep = [@"\r\n\r\n" dataUsingEncoding:NSASCIIStringEncoding];
  NSRange sepRange = NSMakeRange(NSNotFound, 0);
  uint8_t tmp[16384];
  while (sepRange.location == NSNotFound && hdrBuf.length < 8192) {
    ssize_t r = read(fd, tmp, sizeof tmp);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break;
    [hdrBuf appendBytes:tmp length:(NSUInteger)r];
    sepRange = [hdrBuf rangeOfData:sep options:0 range:NSMakeRange(0, hdrBuf.length)];
  }
  if (sepRange.location == NSNotFound) {
    close(fd);
    return nil;
  }

  NSString *head = [[NSString alloc] initWithBytes:hdrBuf.bytes
                                            length:sepRange.location
                                          encoding:NSUTF8StringEncoding];
  NSArray<NSString *> *lines = [head componentsSeparatedByString:@"\r\n"];
  NSArray<NSString *> *parts = [lines.firstObject componentsSeparatedByString:@" "];
  if (parts.count >= 2 && statusOut) *statusOut = parts[1].integerValue;

  BOOL hasContentLen = NO;
  NSUInteger contentLen = 0;
  for (NSUInteger i = 1; i < lines.count; ++i) {
    NSRange col = [lines[i] rangeOfString:@":"];
    if (col.location == NSNotFound) continue;
    NSString *k = [[lines[i] substringToIndex:col.location]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]].lowercaseString;
    if ([k isEqualToString:@"content-length"]) {
      NSString *v = [[lines[i] substringFromIndex:col.location + 1]
          stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
      long long cl = [v longLongValue];
      if (cl >= 0 && cl <= 8 * 1024 * 1024) {
        hasContentLen = YES;
        contentLen = (NSUInteger)cl;
      }
      break;
    }
  }

  NSUInteger bodyStart = sepRange.location + 4;
  NSUInteger initialLen = hdrBuf.length - bodyStart;
  NSMutableData *body = [NSMutableData dataWithCapacity:(hasContentLen ? contentLen : initialLen)];
  if (initialLen > 0) {
    [body appendBytes:((const uint8_t *)hdrBuf.bytes) + bodyStart length:initialLen];
  }
  const NSUInteger kMaxResp = 8 * 1024 * 1024;
  while (body.length < kMaxResp) {
    if (hasContentLen && body.length >= contentLen) break;
    size_t want = sizeof tmp;
    if (hasContentLen && (contentLen - body.length) < want) want = contentLen - body.length;
    ssize_t r = read(fd, tmp, want);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break;
    [body appendBytes:tmp length:(NSUInteger)r];
  }
  close(fd);
  if (hasContentLen) {
    if (body.length < contentLen) return nil;
    if (body.length > contentLen) body.length = contentLen;
  }
  return body;
}

static void hooked_absintheSig(id self, SEL _cmd, NSData *data, void (^completion)(NSData *, NSError *)) {
  void (^wrapped)(NSData *, NSError *) = ^(NSData *sig, NSError *err) {
    alog(@"AAAbsintheSigner signatureForData: inLen=%lu sigLen=%lu err=%@",
         (unsigned long)data.length, (unsigned long)sig.length, formatErrChain(err));
    if (completion) completion(sig, err);
  };
  NSString *relayBase = loadAbsintheRelayURL();
  if (relayBase.length > 0 && data.length > 0) {
    NSURL *url = [NSURL URLWithString:[relayBase stringByAppendingString:@"/absinthe/sign"]];
    if (url && [[url.scheme lowercaseString] isEqualToString:@"http"]) {
      dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
          NSInteger sc = 0;
          NSData *rd = httpPostPlain(url, data, &sc);
          if (sc == 200 && rd.length > 0) {
            alog(@"AAAbsintheSigner relay OK (%@) inLen=%lu sigLen=%lu",
                 relayBase, (unsigned long)data.length, (unsigned long)rd.length);
            if (completion) completion(rd, nil);
            return;
          }
          alog(@"AAAbsintheSigner relay fallback (%@) status=%ld len=%lu",
               relayBase, (long)sc, (unsigned long)rd.length);
          ((void (*)(id, SEL, id, id))gOrigAbsintheSig)(self, _cmd, data, wrapped);
        }
      });
      return;
    }
    if (url) {
      NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
      req.HTTPMethod = @"POST";
      req.timeoutInterval = 25.0;
      [req setValue:@"application/octet-stream" forHTTPHeaderField:@"Content-Type"];
      req.HTTPBody = data;
      NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
      cfg.timeoutIntervalForRequest = 25.0;
      cfg.timeoutIntervalForResource = 30.0;
      NSURLSession *sess = [NSURLSession sessionWithConfiguration:cfg];
      void (^onResp)(NSData *, NSURLResponse *, NSError *) = ^(NSData *rd, NSURLResponse *resp, NSError *err) {
        NSInteger sc = [resp isKindOfClass:[NSHTTPURLResponse class]]
                           ? [(NSHTTPURLResponse *)resp statusCode]
                           : 0;
        [sess finishTasksAndInvalidate];
        if (sc == 200 && rd.length > 0) {
          alog(@"AAAbsintheSigner relay OK (%@) inLen=%lu sigLen=%lu",
               relayBase, (unsigned long)data.length, (unsigned long)rd.length);
          if (completion) completion(rd, nil);
          return;
        }
        alog(@"AAAbsintheSigner relay fallback (%@) status=%ld len=%lu err=%@",
             relayBase, (long)sc, (unsigned long)rd.length, formatErrChain(err));
        ((void (*)(id, SEL, id, id))gOrigAbsintheSig)(self, _cmd, data, wrapped);
      };
      NSURLSessionDataTask *task = gOrigDataTaskWithReqComp
                                       ? ((id (*)(id, SEL, id, id))gOrigDataTaskWithReqComp)(
                                             sess, @selector(dataTaskWithRequest:completionHandler:),
                                             req, onResp)
                                       : [sess dataTaskWithRequest:req completionHandler:onResp];
      [task resume];
      return;
    }
  }
  ((void (*)(id, SEL, id, id))gOrigAbsintheSig)(self, _cmd, data, wrapped);
}

static id hooked_absCtxInit(id self, SEL _cmd, NSData *cert, NSError *__autoreleasing *error) {
  NSError *__autoreleasing localErr = nil;
  NSError *__autoreleasing *ep = error ? error : &localErr;
  id res = ((id (*)(id, SEL, id, NSError *__autoreleasing *))gOrigAbsCtxInit)(self, _cmd, cert, ep);
  NSUInteger outLen = [res isKindOfClass:[NSData class]] ? [(NSData *)res length] : 0;
  alog(@"AAAbsintheContext NACInit(%s) certLen=%lu outLen=%lu err=%@",
       sel_getName(_cmd), (unsigned long)cert.length, (unsigned long)outLen, formatErrChain(*ep));
  return res;
}

static void runAbsintheProbeIfRequested(void) {
  static NSString *const kProbeFlag = @"/private/var/idroid/absinthe-probe";
  if (access(kProbeFlag.UTF8String, F_OK) != 0) return;
  unlink(kProbeFlag.UTF8String);
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
    @autoreleasepool {
      sleep(1);
      Class signerCls = NSClassFromString(@"AAAbsintheSigner");
      if (!signerCls) {
        alog(@"absinthe-probe: AAAbsintheSigner not found");
        return;
      }
      SEL sharedSel = NSSelectorFromString(@"sharedSigner");
      id signer = [signerCls respondsToSelector:sharedSel]
                      ? ((id (*)(id, SEL))objc_msgSend)((id)signerCls, sharedSel)
                      : [[signerCls alloc] init];
      NSData *sample = [@"idroid-absinthe-probe" dataUsingEncoding:NSUTF8StringEncoding];
      dispatch_semaphore_t sem = dispatch_semaphore_create(0);
      __block NSUInteger sigLen = 0;
      __block NSError *sigErr = nil;
      void (^cb)(NSData *, NSError *) = ^(NSData *sig, NSError *err) {
        sigLen = sig.length;
        sigErr = err;
        dispatch_semaphore_signal(sem);
      };
      ((void (*)(id, SEL, id, id))objc_msgSend)(
          signer, NSSelectorFromString(@"signatureForData:completion:"), sample, cb);
      dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 30 * NSEC_PER_SEC));
      alog(@"absinthe-probe: AAAbsintheSigner done sigLen=%lu err=%@",
           (unsigned long)sigLen, formatErrChain(sigErr));
    }
  });
}

static BOOL hooked_absCtxKeyEst(id self, SEL _cmd, NSData *sessInfo, NSError *__autoreleasing *error) {
  NSError *__autoreleasing localErr = nil;
  NSError *__autoreleasing *ep = error ? error : &localErr;
  BOOL ok = ((BOOL (*)(id, SEL, id, NSError *__autoreleasing *))gOrigAbsCtxKeyEst)(self, _cmd, sessInfo, ep);
  alog(@"AAAbsintheContext NACKeyEst(R6Xt) infoLen=%lu ok=%d err=%@",
       (unsigned long)sessInfo.length, (int)ok, formatErrChain(*ep));
  return ok;
}

static id hooked_absCtxSign(id self, SEL _cmd, NSData *data, NSError *__autoreleasing *error) {
  NSError *__autoreleasing localErr = nil;
  NSError *__autoreleasing *ep = error ? error : &localErr;
  id res = ((id (*)(id, SEL, id, NSError *__autoreleasing *))gOrigAbsCtxSign)(self, _cmd, data, ep);
  NSUInteger outLen = [res isKindOfClass:[NSData class]] ? [(NSData *)res length] : 0;
  alog(@"AAAbsintheContext NACSign(cao1) inLen=%lu sigLen=%lu err=%@",
       (unsigned long)data.length, (unsigned long)outLen, formatErrChain(*ep));
  return res;
}

static id hooked_generalSpecifiers(id self, SEL _cmd) {
  id res = ((id (*)(id, SEL))gOrigGeneralSpecifiers)(self, _cmd);
  if (!gLoggedGeneralSpecifiers) {
    gLoggedGeneralSpecifiers = YES;
    NSUInteger cnt = [res isKindOfClass:[NSArray class]] ? [(NSArray *)res count] : 0;
    SEL nameSel = NSSelectorFromString(@"name");
    NSMutableArray *names = [NSMutableArray array];
    if ([res isKindOfClass:[NSArray class]]) {
      for (id sp in (NSArray *)res) {
        if ([sp respondsToSelector:nameSel]) {
          id nm = ((id (*)(id, SEL))objc_msgSend)(sp, nameSel);
          if ([nm isKindOfClass:[NSString class]] && [(NSString *)nm length] > 0) {
            [names addObject:nm];
          }
        }
      }
    }
    alog(@"prefs diag: -[PSGGeneralController specifiers] count=%lu tail=%@",
         (unsigned long)cnt,
         names.count > 6 ? [[names subarrayWithRange:NSMakeRange(names.count - 6, 6)] componentsJoinedByString:@","]
                         : [names componentsJoinedByString:@","]);
  }
  return res;
}

static BOOL gHookedAASigningSession = NO;
static BOOL gHookedAAAbsintheSigner = NO;
static BOOL gHookedAAAbsintheContext = NO;

static void installAbsintheHooksIfPresent(void) {
  Class ssCls = NSClassFromString(@"AASigningSession");
  if (ssCls) {
    [gLock lock];
    BOOL doneSS = gHookedAASigningSession;
    if (!doneSS) gHookedAASigningSession = YES;
    [gLock unlock];
    if (!doneSS) {
      Method me = class_getInstanceMethod(ssCls, NSSelectorFromString(@"establishSessionWithError:"));
      if (me) {
        char *retType = method_copyReturnType(me);
        if (retType && (retType[0] == 'v')) {
          gOrigEstablishSigningSession = method_setImplementation(me, (IMP)hooked_establishSigningSessionVoid);
          alog(@"hooked -[AASigningSession establishSessionWithError:] (void)");
        } else if (retType && (retType[0] == 'B' || retType[0] == 'c')) {
          gOrigEstablishSigningSession = method_setImplementation(me, (IMP)hooked_establishSigningSessionBool);
          alog(@"hooked -[AASigningSession establishSessionWithError:] (BOOL)");
        } else {
          alog(@"AASigningSession establishSessionWithError: retType=%s (unhooked)", retType ?: "?");
        }
        free(retType);
      }
      Method msig = class_getInstanceMethod(ssCls, NSSelectorFromString(@"signatureForData:"));
      if (msig) {
        gOrigSigningSessionSig = method_setImplementation(msig, (IMP)hooked_signingSessionSig);
        alog(@"hooked -[AASigningSession signatureForData:]");
      }
    }
  }
  Class abCls = NSClassFromString(@"AAAbsintheSigner");
  if (abCls) {
    [gLock lock];
    BOOL doneAB = gHookedAAAbsintheSigner;
    if (!doneAB) gHookedAAAbsintheSigner = YES;
    [gLock unlock];
    if (!doneAB) {
      Method ma = class_getInstanceMethod(abCls, NSSelectorFromString(@"signatureForData:completion:"));
      if (ma) {
        gOrigAbsintheSig = method_setImplementation(ma, (IMP)hooked_absintheSig);
        alog(@"hooked -[AAAbsintheSigner signatureForData:completion:]");
      }
    }
  }
  Class ctxCls = NSClassFromString(@"AAAbsintheContext");
  if (ctxCls) {
    [gLock lock];
    BOOL doneCtx = gHookedAAAbsintheContext;
    if (!doneCtx) gHookedAAAbsintheContext = YES;
    [gLock unlock];
    if (!doneCtx) {
      unsigned int mcnt = 0;
      Method *mlist = class_copyMethodList(ctxCls, &mcnt);
      NSMutableArray<NSString *> *mnames = [NSMutableArray array];
      for (unsigned int i = 0; i < mcnt; ++i) {
        SEL s = method_getName(mlist[i]);
        const char *sn = sel_getName(s);
        const char *enc = method_getTypeEncoding(mlist[i]);
        [mnames addObject:[NSString stringWithFormat:@"%s(%s)", sn, enc ?: "?"]];
        // Discover NACInit dynamically across iOS versions (takes (NSData*, NSError**) -> NSData*).
        if (!gOrigAbsCtxInit && strcmp(sn, "cao1NI5PNJBn:error:") != 0 &&
            strstr(sn, ":error:") != NULL && method_getNumberOfArguments(mlist[i]) == 4) {
          char *rt = method_copyReturnType(mlist[i]);
          if (rt && rt[0] == '@') {
            gAbsCtxInitSel = s;
            gOrigAbsCtxInit = method_setImplementation(mlist[i], (IMP)hooked_absCtxInit);
            alog(@"hooked -[AAAbsintheContext %s] (NACInit)", sn);
          }
          free(rt);
        }
      }
      free(mlist);
      alog(@"AAAbsintheContext methods(%u): %@", mcnt, [mnames componentsJoinedByString:@", "]);
      Method mKey = class_getInstanceMethod(ctxCls, NSSelectorFromString(@"R6XtwiyjL3q2:error:"));
      if (mKey) {
        char *rt = method_copyReturnType(mKey);
        if (rt && (rt[0] == 'B' || rt[0] == 'c')) {
          gOrigAbsCtxKeyEst = method_setImplementation(mKey, (IMP)hooked_absCtxKeyEst);
          alog(@"hooked -[AAAbsintheContext R6XtwiyjL3q2:error:]");
        }
        free(rt);
      }
      Method mSign = class_getInstanceMethod(ctxCls, NSSelectorFromString(@"cao1NI5PNJBn:error:"));
      if (mSign) {
        char *rt = method_copyReturnType(mSign);
        if (rt && rt[0] == '@') {
          gOrigAbsCtxSign = method_setImplementation(mSign, (IMP)hooked_absCtxSign);
          alog(@"hooked -[AAAbsintheContext cao1NI5PNJBn:error:]");
        }
        free(rt);
      }
      if ([gProcName isEqualToString:@"Preferences"]) {
        runAbsintheProbeIfRequested();
      }
    }
  }
}

static BOOL gHookedAMSAnisette = NO;
static IMP gOrigAMSAnisetteHeadersInternal = NULL;
static IMP gOrigAMSAnisetteHandleAction = NULL;
static IMP gOrigAMSAnisetteHandleResp = NULL;
static IMP gOrigAMSAnisetteErase = NULL;
static IMP gOrigAMSAnisetteSync = NULL;
static BOOL gHookedAMSProvisionTask = NO;
static BOOL gHookedSSVFairy = NO;
static IMP gOrigSSVSapSign = NULL;
static IMP gOrigSSVSapVerify = NULL;
static BOOL gHookedBAAExempt = NO;
#if !TARGET_OS_OSX
static BOOL gHookedStoreVariantB = NO;
static BOOL gHookedInstalld = NO;
static IMP gOrigMIValidateSinf = NULL;
static IMP gOrigMICopyItem = NULL;
static NSLock *gVariantSinfLock = nil;
static NSMutableDictionary<NSString *, NSData *> *gVariantSinfCache = nil;
#endif
static BOOL requestRemoteKbsyncImport(NSData *data);
#if TARGET_OS_OSX
static IMP gOrigAMSProvisionStart = NULL;
static IMP gOrigAMSProvisionFinish = NULL;
static __thread BOOL tInOrigAMSHeaders = NO;
static NSString *gLastLocalAmdErr = nil;
static NSString *gLastLocalAmdKeys = nil;
#endif
static BOOL gHookedAMSMescal = NO;
static IMP gOrigAMSMescalSignData = NULL;
static IMP gOrigAMSMescalSignDataProm = NULL;
static IMP gOrigAMSMescalSessionSign = NULL;
static IMP gOrigAMSMescalSessionSignErr = NULL;
static IMP gOrigAMSMescalSessionPrime = NULL;
static IMP gOrigAMSMescalSessionPrimeErr = NULL;
static IMP gOrigAMSMescalSessionVerify = NULL;
static BOOL gHookedAMSMescalFP = NO;
static const void *kFpStubKey = &kFpStubKey;
typedef id (*idroid_fp_init_fn)(__attribute__((ns_consumed)) id, SEL, NSInteger, id,
                                NSError *__autoreleasing *) __attribute__((ns_returns_retained));
typedef id (*idroid_objc_alloc_fn)(id, SEL) __attribute__((ns_returns_retained));
static idroid_fp_init_fn gOrigFPInit = NULL;
static IMP gOrigFPIsComplete = NULL;
static IMP gOrigFPSign = NULL;
static IMP gOrigFPVerifySig = NULL;
static IMP gOrigFPVerifyPrime = NULL;
static BOOL gHookedAMSKeybag = NO;
static IMP gOrigAMSKeybagSync = NULL;
static IMP gOrigAMSKeybagSyncLegacy = NULL;
static IMP gOrigAMSKeybagKybSync = NULL;
static IMP gOrigAMSKeybagImport = NULL;
static IMP gOrigAMSKeybagImportLegacy = NULL;
static BOOL gHookedAMSFairPlay = NO;
static IMP gOrigAMSFairPlayContextID = NULL;
static NSRecursiveLock *gFairPlayLock = nil;
static BOOL gLoggedLocalFPCtx = NO;
static BOOL gHookedSSCompat = NO;
static IMP gOrigSSDeviceType = NULL;
static BOOL gHookedNSFMGuard = NO;
static const char *(*gOrigFileSystemRep)(id, SEL, NSString *) = NULL;
static BOOL gHookedAMSDebug = NO;
static IMP gOrigAMSRespDecode = NULL;
static IMP gOrigAMSAuthSanitizeErr = NULL;

static NSString *base64StringFromValue(id v) {
  if ([v isKindOfClass:[NSData class]]) {
    return [(NSData *)v base64EncodedStringWithOptions:0];
  }
  if ([v isKindOfClass:[NSString class]]) {
    return (NSString *)v;
  }
  return nil;
}

static NSString *extractAccountDSIDString(id account) {
  if (!account) return nil;
  @try {
    id dsid = [account valueForKey:@"ams_DSID"];
    if (!dsid && [account respondsToSelector:@selector(accountPropertyForKey:)]) {
      dsid = ((id (*)(id, SEL, id))objc_msgSend)(account, @selector(accountPropertyForKey:), @"DSID");
    }
    if ([dsid isKindOfClass:[NSNumber class]]) {
      long long lv = [(NSNumber *)dsid longLongValue];
      if (lv > 0) return [NSString stringWithFormat:@"%lld", lv];
    } else if ([dsid isKindOfClass:[NSString class]]) {
      long long lv = [(NSString *)dsid longLongValue];
      if (lv > 0) return [NSString stringWithFormat:@"%lld", lv];
    }
  } @catch (NSException *ignored) {
  }
  return nil;
}

static NSDictionary<NSString *, NSString *> *fetchAmdHeadersV3(void) {
  [gLock lock];
  NSTimeInterval now = [NSDate timeIntervalSinceReferenceDate];
  if (gCachedAmdHeaders && (now - gCachedAmdAt) < 1.0) {
    NSDictionary<NSString *, NSString *> *hit = [gCachedAmdHeaders copy];
    [gLock unlock];
    return hit;
  }
  [gLock unlock];

  NSDictionary *state = loadPersistedAmdState();
  if (!state) return nil;
  if ([state[@"server_url"] isKindOfClass:[NSString class]] &&
      ![state[@"server_url"] isEqualToString:gServerURL]) {
    return nil;
  }
  BOOL needReprov = NO;
  NSDictionary<NSString *, NSString *> *hdrs = fetchHeadersV3(state, &needReprov);
  if (hdrs) {
    [gLock lock];
    gCachedAmdHeaders = [hdrs copy];
    gCachedAmdAt = [NSDate timeIntervalSinceReferenceDate];
    [gLock unlock];
  } else if (needReprov) {
    [[NSFileManager defaultManager] removeItemAtPath:kAmdStatePath error:nil];
  }
  return hdrs;
}

static NSDictionary *postJSONToSpRelay(NSString *path, NSDictionary *bodyObj) {
  if (!gSpURL.length) return nil;
  NSURL *endpoint = [NSURL URLWithString:[gSpURL stringByAppendingString:path]];
  if (!endpoint) return nil;
  NSData *jsonData = [NSJSONSerialization dataWithJSONObject:bodyObj options:0 error:nil];
  if (!jsonData) return nil;
  NSInteger sc = 0;
  NSData *resp = nil;
  if ([[endpoint.scheme lowercaseString] isEqualToString:@"http"]) {
    resp = httpRequestPlain(@"POST", endpoint, jsonData, @"application/json", &sc);
  } else {
    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:endpoint];
    req.HTTPMethod = @"POST";
    req.timeoutInterval = 20.0;
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    req.HTTPBody = jsonData;
    resp = syncHTTPRequest(req, &sc, nil);
  }
  if (!resp.length || sc < 200 || sc >= 300) return nil;
  id obj = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
  return [obj isKindOfClass:[NSDictionary class]] ? (NSDictionary *)obj : nil;
}

static BOOL wsSendJSON(NSURLSessionWebSocketTask *ws, NSDictionary *obj, NSError **errOut) {
  NSData *data = [NSJSONSerialization dataWithJSONObject:obj options:0 error:errOut];
  if (!data) return NO;
  NSString *str = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
  dispatch_semaphore_t sem = dispatch_semaphore_create(0);
  __block NSError *sendErr = nil;
  [ws sendMessage:[[NSURLSessionWebSocketMessage alloc] initWithString:str]
      completionHandler:^(NSError *error) {
        sendErr = error;
        dispatch_semaphore_signal(sem);
      }];
  if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 12 * NSEC_PER_SEC)) != 0) {
    if (errOut) {
      *errOut = [NSError errorWithDomain:@"iDroidAnisette"
                                    code:-1001
                                userInfo:@{NSLocalizedDescriptionKey : @"SP WS send timeout"}];
    }
    return NO;
  }
  if (sendErr && errOut) *errOut = sendErr;
  return sendErr == nil;
}

static NSDictionary *wsRecvJSON(NSURLSessionWebSocketTask *ws, NSError **errOut) {
  __block NSURLSessionWebSocketMessage *msg = nil;
  __block NSError *recvErr = nil;
  dispatch_semaphore_t sem = dispatch_semaphore_create(0);
  [ws receiveMessageWithCompletionHandler:^(NSURLSessionWebSocketMessage *message, NSError *error) {
    msg = message;
    recvErr = error;
    dispatch_semaphore_signal(sem);
  }];
  if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 15 * NSEC_PER_SEC)) != 0) {
    if (errOut) {
      *errOut = [NSError errorWithDomain:@"iDroidAnisette"
                                    code:-1001
                                userInfo:@{NSLocalizedDescriptionKey : @"SP WS recv timeout"}];
    }
    return nil;
  }
  if (recvErr || !msg) {
    if (errOut) *errOut = recvErr;
    return nil;
  }
  NSData *jsonData = (msg.type == NSURLSessionWebSocketMessageTypeString)
                         ? [msg.string dataUsingEncoding:NSUTF8StringEncoding]
                         : msg.data;
  if (!jsonData) return nil;
  id obj = [NSJSONSerialization JSONObjectWithData:jsonData options:0 error:errOut];
  return [obj isKindOfClass:[NSDictionary class]] ? (NSDictionary *)obj : nil;
}

static NSData *hooked_spStartProvisioning(id self, SEL _cmd, uint32_t *outSessionID, NSError **error) {
#if !TARGET_OS_OSX
  (void)_cmd;
#endif
  id rawData = nil;
  NSInteger type = 0;
  id account = nil;
  @try {
    if ([self respondsToSelector:@selector(data)]) rawData = [self valueForKey:@"data"];
    if ([self respondsToSelector:@selector(type)]) type = [[self valueForKey:@"type"] integerValue];
    if ([self respondsToSelector:@selector(account)]) account = [self valueForKey:@"account"];
  } @catch (NSException *ignored) {
  }
  NSString *dsidStr = extractAccountDSIDString(account);
  BOOL hasDSID = dsidStr.length > 0;
  NSString *spimB64 = base64StringFromValue(rawData) ?: @"";
  NSUInteger spimLen = [rawData isKindOfClass:[NSData class]] ? [(NSData *)rawData length] : spimB64.length;

  if (isLocalAuthdURL(gSpURL)) {
    BOOL useMD = (type == 1 && hasDSID);
    NSString *ep = useMD ? [NSString stringWithFormat:@"/md/start?dsid=%@", dsidStr] : @"/store/start";
    NSDictionary *startBody = useMD ? @{@"spim" : spimB64, @"dsid" : dsidStr} : @{@"spim" : spimB64};
    NSDictionary *j = postJSONToSpRelay(ep, startBody);
    NSString *cpimB64 = [j[@"cpim"] isKindOfClass:[NSString class]] ? j[@"cpim"] : nil;
    uint32_t srvSid = [j[@"session_id"] unsignedIntValue];
    if ([j[@"ok"] boolValue] && cpimB64.length > 0 && srvSid > 0) {
      NSData *cpim = [[NSData alloc] initWithBase64EncodedString:cpimB64 options:0];
      if (cpim.length > 0) {
        uint32_t localSid = 0;
        [gSpLock lock];
        localSid = gNextSpSessionID++;
        if (gNextSpSessionID < 0x40000001u) gNextSpSessionID = 0x40000001u;
        gSpSessions[@(localSid)] = @{
          @"local_authd" : @YES,
          @"type" : @(useMD ? 1 : 2),
          @"dsid" : hasDSID ? dsidStr : @"",
          @"server_sid" : @(srvSid),
        };
        [gSpLock unlock];
        if (outSessionID) *outSessionID = localSid;
        if (error) *error = nil;
        alog(@"SP start(authd %@) OK type=%ld hasDSID=%d spimLen=%lu cpimLen=%lu sid=%u",
             useMD ? @"md" : @"store", (long)type, (int)hasDSID,
             (unsigned long)spimLen, (unsigned long)cpim.length, (unsigned)srvSid);
        return cpim;
      }
    }
    alog(@"SP start(authd %@) fail type=%ld hasDSID=%d err=%@",
         useMD ? @"md" : @"store", (long)type, (int)hasDSID, j[@"error"]);
    if (error) {
      *error = [NSError errorWithDomain:@"AMSErrorDomain"
                                   code:307
                               userInfo:@{NSLocalizedDescriptionKey : @"Local authd SP start failed"}];
    }
    return nil;
  }

  if (gSpURL.length > 0) {
    NSDictionary *j = postJSONToSpRelay(@"/sp_start", @{
      @"data" : spimB64,
      @"type" : @(type),
      @"dsid" : hasDSID ? @([dsidStr longLongValue]) : @(-2),
    });
    NSString *cd = [j[@"clientData"] isKindOfClass:[NSString class]] ? j[@"clientData"] : nil;
    if ([j[@"ok"] boolValue] && cd.length > 0) {
      NSData *cpim = [[NSData alloc] initWithBase64EncodedString:cd options:0];
      if (cpim.length > 0) {
        if (outSessionID) *outSessionID = [j[@"sessionID"] unsignedIntValue];
        if (error) *error = nil;
        alog(@"SP start(relay) OK type=%ld hasDSID=%d spimLen=%lu cpimLen=%lu",
             (long)type, (int)hasDSID, (unsigned long)spimLen, (unsigned long)cpim.length);
        return cpim;
      }
    }
    alog(@"SP start(relay) fail type=%ld hasDSID=%d err=%@", (long)type, (int)hasDSID, j[@"err"]);
    if (error) {
      *error = [NSError errorWithDomain:@"AMSErrorDomain"
                                   code:307
                               userInfo:@{NSLocalizedDescriptionKey : @"SP relay start failed"}];
    }
    return nil;
  }

#if TARGET_OS_OSX
  if (gOrigAMSProvisionStart) {
    uint32_t localSid = 0;
    NSError *localErr = nil;
    NSData *localCpim = ((NSData *(*)(id, SEL, uint32_t *, NSError **))gOrigAMSProvisionStart)(
        self, _cmd, &localSid, &localErr);
    if (localCpim.length > 0) {
      [gSpLock lock];
      gSpSessions[@(localSid)] = @{
        @"local" : @YES,
        @"type" : @(type),
        @"hasDSID" : @(hasDSID),
      };
      [gSpLock unlock];
      if (outSessionID) *outSessionID = localSid;
      if (error) *error = nil;
      alog(@"SP start(local CoreADI) OK type=%ld hasDSID=%d spimLen=%lu cpimLen=%lu sid=%u",
           (long)type, (int)hasDSID, (unsigned long)spimLen, (unsigned long)localCpim.length, (unsigned)localSid);
      return localCpim;
    }
    alog(@"SP start(local CoreADI) fail type=%ld hasDSID=%d spimLen=%lu err=%@",
         (long)type, (int)hasDSID, (unsigned long)spimLen, formatErrChain(localErr));
  }
#endif

  NSDictionary<NSString *, NSString *> *meta = loadPublicMeta();
  NSString *devID = meta[@"device_id"] ?: deviceUUIDFromSmbios();
  NSString *clientInfo = meta[@"client_info"] ?: kDefaultMacClientInfo;
  NSString *userAgent = sanitizeGSAUserAgent(meta[@"user_agent"]);
  NSString *idSeed = [NSString stringWithFormat:@"%@:amd:%@", devID, hasDSID ? dsidStr : @"store"];
  NSString *identifier = deterministicIdentifierBase64(idSeed);

  NSString *wsStr = [wsURLStringFromHTTP(gServerURL) stringByAppendingString:@"/v3/provisioning_session"];
  NSURL *wsURL = [NSURL URLWithString:wsStr];
  if (!wsURL) {
    if (error) {
      *error = [NSError errorWithDomain:@"AMSErrorDomain"
                                   code:307
                               userInfo:@{NSLocalizedDescriptionKey : @"Invalid Anisette WS URL"}];
    }
    return nil;
  }

  NSURLSessionWebSocketTask *ws = [getInternalSession() webSocketTaskWithURL:wsURL];
  [ws resume];
  NSData *cpimData = nil;
  NSError *wsErr = nil;

  for (int step = 0; step < 6; ++step) {
    NSDictionary *msg = wsRecvJSON(ws, &wsErr);
    if (!msg) break;
    NSString *result = [msg[@"result"] isKindOfClass:[NSString class]] ? msg[@"result"] : @"";
    if ([result isEqualToString:@"GiveIdentifier"]) {
      if (!wsSendJSON(ws, @{@"identifier" : identifier}, &wsErr)) break;
    } else if ([result isEqualToString:@"GiveStartProvisioningData"]) {
      if (!spimB64.length) {
        wsErr = [NSError errorWithDomain:@"AMSErrorDomain"
                                    code:307
                                userInfo:@{NSLocalizedDescriptionKey : @"Empty spim"}];
        break;
      }
      if (!wsSendJSON(ws, @{@"spim" : spimB64}, &wsErr)) break;
    } else if ([result isEqualToString:@"GiveEndProvisioningData"]) {
      NSString *cpimB64 = [msg[@"cpim"] isKindOfClass:[NSString class]] ? msg[@"cpim"] : nil;
      if (cpimB64.length > 0) {
        cpimData = [[NSData alloc] initWithBase64EncodedString:cpimB64 options:0];
      }
      break;
    } else {
      NSString *msgText = [msg[@"message"] isKindOfClass:[NSString class]] ? msg[@"message"] : nil;
      NSString *errDesc = msgText.length
                              ? [NSString stringWithFormat:@"SP WS result=%@ msg=%@", result, msgText]
                              : [NSString stringWithFormat:@"SP WS result=%@", result];
      wsErr = [NSError errorWithDomain:@"AMSErrorDomain"
                                  code:307
                              userInfo:@{NSLocalizedDescriptionKey : errDesc}];
      break;
    }
  }

  if (!cpimData.length) {
    [ws cancelWithCloseCode:NSURLSessionWebSocketCloseCodeNormalClosure reason:nil];
    alog(@"SP start(ws) fail type=%ld hasDSID=%d spimLen=%lu err=%@",
         (long)type, (int)hasDSID, (unsigned long)spimLen, wsErr.localizedDescription);
    if (error) {
      *error = wsErr ?: [NSError errorWithDomain:@"AMSErrorDomain"
                                            code:307
                                        userInfo:@{NSLocalizedDescriptionKey : @"SP WS start failed"}];
    }
    return nil;
  }

  uint32_t sid = 0;
  [gSpLock lock];
  sid = gNextSpSessionID++;
  if (gNextSpSessionID < 0x40000001u) gNextSpSessionID = 0x40000001u;
  gSpSessions[@(sid)] = @{
    @"ws" : ws,
    @"type" : @(type),
    @"hasDSID" : @(hasDSID),
    @"identifier" : identifier,
    @"device_id" : devID,
    @"client_info" : clientInfo,
    @"user_agent" : userAgent,
    @"server_url" : gServerURL ?: kDefaultServerURL,
  };
  [gSpLock unlock];

  if (outSessionID) *outSessionID = sid;
  if (error) *error = nil;
  alog(@"SP start(ws) OK type=%ld hasDSID=%d spimLen=%lu cpimLen=%lu sid=%u",
       (long)type, (int)hasDSID, (unsigned long)spimLen, (unsigned long)cpimData.length, (unsigned)sid);
  return cpimData;
}

static BOOL hooked_spFinishProvisioning(id self, SEL _cmd, id resObj, uint32_t sessionID, NSError **error) {
#if !TARGET_OS_OSX
  (void)self;
  (void)_cmd;
#endif
  id obj = nil;
  NSData *bodyData = nil;
  NSHTTPURLResponse *hr = nil;
  @try {
    obj = [resObj valueForKey:@"object"];
    id bd = [resObj valueForKey:@"data"];
    if ([bd isKindOfClass:[NSData class]]) bodyData = (NSData *)bd;
    id r = [resObj valueForKey:@"response"];
    if ([r isKindOfClass:[NSHTTPURLResponse class]]) hr = (NSHTTPURLResponse *)r;
  } @catch (NSException *ignored) {
  }
  NSDictionary *dict = [obj isKindOfClass:[NSDictionary class]] ? (NSDictionary *)obj : nil;
  if (!dict && bodyData.length > 0) {
    id p = [NSPropertyListSerialization propertyListWithData:bodyData
                                                     options:NSPropertyListImmutable
                                                      format:NULL
                                                       error:nil];
    if ([p isKindOfClass:[NSDictionary class]]) dict = (NSDictionary *)p;
  }
  NSString *respKeys = dict ? [[[dict allKeys] sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@","] : @"";

  NSDictionary *authdSess = nil;
  [gSpLock lock];
  if ([gSpSessions[@(sessionID)][@"local_authd"] boolValue]) {
    authdSess = gSpSessions[@(sessionID)];
    [gSpSessions removeObjectForKey:@(sessionID)];
  }
  [gSpLock unlock];

  if (authdSess) {
    NSInteger sType = [authdSess[@"type"] integerValue];
    NSString *sDsid = authdSess[@"dsid"];
    uint32_t srvSid = [authdSess[@"server_sid"] unsignedIntValue];
    NSString *ptmB64 = base64StringFromValue(dict[@"settingInfo"] ?: dict[@"ptm"]) ?: @"";
    NSString *tkB64 = base64StringFromValue(dict[@"transportKey"] ?: dict[@"tk"]) ?: @"";
    NSString *rinfo = hr ? (headerValueCI(hr.allHeaderFields, @"X-Apple-I-MD-RINFO")
                            ?: headerValueCI(hr.allHeaderFields, @"X-Apple-AMD-RINFO"))
                         : nil;
    if (!rinfo.length && dict[@"X-Apple-I-MD-RINFO"]) {
      rinfo = [NSString stringWithFormat:@"%@", dict[@"X-Apple-I-MD-RINFO"]];
    }
    NSString *ep = (sType == 1 && sDsid.length > 0)
                       ? [NSString stringWithFormat:@"/md/finish?dsid=%@&session_id=%u", sDsid, (unsigned)srvSid]
                       : [NSString stringWithFormat:@"/store/finish?session_id=%u", (unsigned)srvSid];
    NSMutableDictionary *payload = [@{
      @"session_id" : @(srvSid),
      @"ptm" : ptmB64,
      @"tk" : tkB64,
    } mutableCopy];
    if (sType == 1 && sDsid.length > 0) payload[@"dsid"] = sDsid;
    if (rinfo.length > 0) payload[@"rinfo"] = rinfo;
    NSDictionary *j = postJSONToSpRelay(ep, payload);
    BOOL ok = [j[@"ok"] boolValue];
    NSString *kbB64 = base64StringFromValue(dict[@"keybag"]);
    if (kbB64.length > 0) {
      NSData *kbData = [[NSData alloc] initWithBase64EncodedString:kbB64 options:0];
      if (kbData.length > 0) {
#if TARGET_OS_OSX
        BOOL imported = NO;
        Class kbCls = NSClassFromString(@"AMSKeybag");
        SEL sharedSel = @selector(sharedInstance);
        SEL impSel = @selector(importKeybagWithData:error:);
        if (kbCls && [kbCls respondsToSelector:sharedSel]) {
          id kb = ((id (*)(id, SEL))objc_msgSend)((id)kbCls, sharedSel);
          if (kb && [kb respondsToSelector:impSel]) {
            NSError *impErr = nil;
            (void)((BOOL (*)(id, SEL, id, NSError **))objc_msgSend)(kb, impSel, kbData, &impErr);
            imported = YES;
          }
        }
        if (!imported) (void)requestRemoteKbsyncImport(kbData);
#else
        (void)requestRemoteKbsyncImport(kbData);
#endif
      }
    }
    alog(@"SP finish(authd %@) srvSid=%u ok=%d respKeys=[%@] err=%@",
         sType == 1 ? @"md" : @"store", (unsigned)srvSid, (int)ok, respKeys, j[@"error"]);
    if (ok) {
      [gLock lock];
      gCachedAmdHeaders = nil;
      gCachedAmdAt = 0;
      [gLock unlock];
      if (error) *error = nil;
      return YES;
    }
    if (error) {
      *error = [NSError errorWithDomain:@"AMSErrorDomain"
                                   code:307
                               userInfo:@{NSLocalizedDescriptionKey : @"Local authd SP finish failed"}];
    }
    return NO;
  }

  if (gSpURL.length > 0) {
    NSData *plistData = dict ? [NSPropertyListSerialization dataWithPropertyList:dict
                                                                          format:NSPropertyListXMLFormat_v1_0
                                                                         options:0
                                                                           error:nil]
                             : nil;
    NSDictionary *j = postJSONToSpRelay(@"/sp_finish", @{
      @"sessionID" : @(sessionID),
      @"data" : bodyData ? [bodyData base64EncodedStringWithOptions:0] : @"",
      @"plist" : plistData ? [plistData base64EncodedStringWithOptions:0] : @"",
      @"url" : (hr && hr.URL) ? hr.URL.absoluteString : @"https://auth.itunes.apple.com/auth/v1/otp/1.5/finish",
      @"status" : @(hr ? hr.statusCode : 200),
      @"hdrs" : (hr && hr.allHeaderFields) ? hr.allHeaderFields : @{},
    });
    BOOL ok = [j[@"ok"] boolValue];
    alog(@"SP finish(relay) sid=%u ok=%d respKeys=[%@] err=%@", sessionID, (int)ok, respKeys, j[@"err"]);
    if (ok && error) *error = nil;
    else if (!ok && error) {
      *error = [NSError errorWithDomain:@"AMSErrorDomain"
                                   code:307
                               userInfo:@{NSLocalizedDescriptionKey : @"SP relay finish failed"}];
    }
    return ok;
  }

  NSDictionary *sess = nil;
  [gSpLock lock];
  sess = gSpSessions[@(sessionID)];
  [gSpSessions removeObjectForKey:@(sessionID)];
  [gSpLock unlock];

#if TARGET_OS_OSX
  if ([sess[@"local"] boolValue] && gOrigAMSProvisionFinish) {
    NSError *localErr = nil;
    BOOL ok = ((BOOL (*)(id, SEL, id, uint32_t, NSError **))gOrigAMSProvisionFinish)(
        self, _cmd, resObj, sessionID, &localErr);
    alog(@"SP finish(local CoreADI) sid=%u type=%ld hasDSID=%d ok=%d respKeys=[%@] err=%@",
         sessionID, (long)[sess[@"type"] integerValue], (int)[sess[@"hasDSID"] boolValue],
         (int)ok, respKeys, formatErrChain(localErr));
    if (ok) {
      [[NSFileManager defaultManager] removeItemAtPath:kAmdStatePath error:nil];
      [gLock lock];
      gCachedAmdHeaders = nil;
      gCachedAmdAt = 0;
      gLastLocalAmdErr = nil;
      gLastLocalAmdKeys = nil;
      [gLock unlock];
      if (error) *error = nil;
      return YES;
    }
    if (error) {
      *error = localErr ?: [NSError errorWithDomain:@"AMSErrorDomain"
                                               code:307
                                           userInfo:@{NSLocalizedDescriptionKey : @"Local CoreADI SP finish failed"}];
    }
    return NO;
  }
#endif

  NSURLSessionWebSocketTask *ws = sess[@"ws"];
  if (!ws) {
    alog(@"SP finish(ws) fail sid=%u missing session respKeys=[%@]", sessionID, respKeys);
    if (error) {
      *error = [NSError errorWithDomain:@"AMSErrorDomain"
                                   code:307
                               userInfo:@{NSLocalizedDescriptionKey : @"SP WS session missing"}];
    }
    return NO;
  }

  NSString *ptmB64 = base64StringFromValue(dict[@"settingInfo"] ?: dict[@"ptm"]);
  NSString *tkB64 = base64StringFromValue(dict[@"transportKey"] ?: dict[@"tk"]);
  NSInteger type = [sess[@"type"] integerValue];
  BOOL hasDSID = [sess[@"hasDSID"] boolValue];

  if (!ptmB64.length || !tkB64.length) {
    [ws cancelWithCloseCode:NSURLSessionWebSocketCloseCodeNormalClosure reason:nil];
    alog(@"SP finish(ws) fail sid=%u type=%ld hasDSID=%d missing ptm/tk respKeys=[%@]",
         sessionID, (long)type, (int)hasDSID, respKeys);
    if (error) {
      *error = [NSError errorWithDomain:@"AMSErrorDomain"
                                   code:307
                               userInfo:@{NSLocalizedDescriptionKey : @"SP finish missing ptm/tk"}];
    }
    return NO;
  }

  NSError *wsErr = nil;
  NSString *adiPB = nil;
  if (wsSendJSON(ws, @{@"ptm" : ptmB64, @"tk" : tkB64}, &wsErr)) {
    NSDictionary *msg = wsRecvJSON(ws, &wsErr);
    NSString *result = [msg[@"result"] isKindOfClass:[NSString class]] ? msg[@"result"] : @"";
    if ([result isEqualToString:@"ProvisioningSuccess"] &&
        [msg[@"adi_pb"] isKindOfClass:[NSString class]] &&
        ((NSString *)msg[@"adi_pb"]).length > 0) {
      adiPB = msg[@"adi_pb"];
    } else if (!wsErr) {
      NSString *msgText = [msg[@"message"] isKindOfClass:[NSString class]] ? msg[@"message"] : nil;
      NSString *errDesc = msgText.length
                              ? [NSString stringWithFormat:@"SP finish result=%@ msg=%@", result, msgText]
                              : [NSString stringWithFormat:@"SP finish result=%@", result];
      wsErr = [NSError errorWithDomain:@"AMSErrorDomain"
                                  code:307
                              userInfo:@{NSLocalizedDescriptionKey : errDesc}];
    }
  }
  [ws cancelWithCloseCode:NSURLSessionWebSocketCloseCodeNormalClosure reason:nil];

  if (!adiPB.length) {
    alog(@"SP finish(ws) fail sid=%u type=%ld hasDSID=%d respKeys=[%@] err=%@",
         sessionID, (long)type, (int)hasDSID, respKeys, wsErr.localizedDescription);
    if (error) {
      *error = wsErr ?: [NSError errorWithDomain:@"AMSErrorDomain"
                                            code:307
                                        userInfo:@{NSLocalizedDescriptionKey : @"SP WS finish failed"}];
    }
    return NO;
  }

  NSString *rinfo = nil;
  if (hr) {
    rinfo = headerValueCI(hr.allHeaderFields, @"X-Apple-I-MD-RINFO");
  }
  if (!rinfo.length && dict[@"X-Apple-I-MD-RINFO"]) {
    rinfo = [NSString stringWithFormat:@"%@", dict[@"X-Apple-I-MD-RINFO"]];
  }
  if (!rinfo.length) {
    rinfo = loadPublicMeta()[@"rinfo"] ?: @"17106176";
  }

  NSDictionary *state = @{
    @"identifier" : sess[@"identifier"] ?: @"",
    @"adi_pb" : adiPB,
    @"routing_info" : rinfo,
    @"device_id" : sess[@"device_id"] ?: deviceUUIDFromSmbios(),
    @"client_info" : sess[@"client_info"] ?: @"",
    @"user_agent" : sess[@"user_agent"] ?: kModernGSAUserAgent,
    @"server_url" : sess[@"server_url"] ?: gServerURL ?: kDefaultServerURL,
  };
  savePersistedAmdState(state);
  [gLock lock];
  gCachedAmdHeaders = nil;
  gCachedAmdAt = 0;
  [gLock unlock];
  if (error) *error = nil;
  alog(@"SP finish(ws) OK sid=%u type=%ld hasDSID=%d respKeys=[%@]",
       sessionID, (long)type, (int)hasDSID, respKeys);
  return YES;
}

#if TARGET_OS_OSX
static NSDictionary<NSString *, NSString *> *fetchLocalCoreADIAmdHeaders(NSURLRequest *req, id account) {
  if (!gOrigAMSAnisetteHeadersInternal || tInOrigAMSHeaders) return nil;
  Class amsAni = NSClassFromString(@"AMSAnisette");
  if (!amsAni) return nil;
  NSURLRequest *callReq = req ?: [NSURLRequest requestWithURL:[NSURL URLWithString:@"https://auth.itunes.apple.com/auth/v1/native"]];
  SEL sel = NSSelectorFromString(@"_headersForRequest:account:type:");
  id res = nil;
  NSError *promErr = nil;
  tInOrigAMSHeaders = YES;
  @try {
    res = ((id (*)(id, SEL, id, id, NSInteger))gOrigAMSAnisetteHeadersInternal)(
        amsAni, sel, callReq, account, 2);
  } @catch (NSException *ex) {
    promErr = [NSError errorWithDomain:@"iDroidAnisette"
                                  code:-1
                              userInfo:@{NSLocalizedDescriptionKey : ex.reason ?: ex.name ?: @"exception"}];
  } @finally {
    tInOrigAMSHeaders = NO;
  }
  NSDictionary *raw = nil;
  if ([res isKindOfClass:[NSDictionary class]]) {
    raw = (NSDictionary *)res;
  } else if (res && [res respondsToSelector:@selector(resultWithError:)]) {
    @try {
      id unwrapped = ((id (*)(id, SEL, NSError **))objc_msgSend)(res, @selector(resultWithError:), &promErr);
      if ([unwrapped isKindOfClass:[NSDictionary class]]) raw = (NSDictionary *)unwrapped;
    } @catch (NSException *ex) {
      if (!promErr) {
        promErr = [NSError errorWithDomain:@"iDroidAnisette"
                                      code:-1
                                  userInfo:@{NSLocalizedDescriptionKey : ex.reason ?: ex.name ?: @"exception"}];
      }
    }
  }
  NSMutableDictionary<NSString *, NSString *> *out = [NSMutableDictionary dictionary];
  for (id k in raw) {
    if (![k isKindOfClass:[NSString class]]) continue;
    id v = raw[k];
    if (![v isKindOfClass:[NSString class]] || [(NSString *)v length] == 0) continue;
    if ([[(NSString *)k uppercaseString] hasPrefix:@"X-APPLE-AMD"]) {
      out[(NSString *)k] = (NSString *)v;
    }
  }
  if (out[@"X-Apple-AMD"].length == 0) {
    NSString *md = [raw[@"X-Apple-I-MD"] isKindOfClass:[NSString class]] ? raw[@"X-Apple-I-MD"] : nil;
    NSString *mdm = [raw[@"X-Apple-I-MD-M"] isKindOfClass:[NSString class]] ? raw[@"X-Apple-I-MD-M"] : nil;
    if (md.length > 0 && mdm.length > 0) {
      out[@"X-Apple-AMD"] = md;
      out[@"X-Apple-AMD-M"] = mdm;
      NSString *rinfo = [raw[@"X-Apple-I-MD-RINFO"] isKindOfClass:[NSString class]] ? raw[@"X-Apple-I-MD-RINFO"] : nil;
      NSString *lu = [raw[@"X-Apple-I-MD-LU"] isKindOfClass:[NSString class]] ? raw[@"X-Apple-I-MD-LU"] : nil;
      if (rinfo.length > 0) out[@"X-Apple-AMD-RINFO"] = rinfo;
      if (lu.length > 0) out[@"X-Apple-AMD-LU"] = lu;
    }
  }
  if (out[@"X-Apple-AMD"].length > 0 && out[@"X-Apple-AMD-M"].length > 0) {
    NSString *keyList = [[[out allKeys] sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@","];
    BOOL changed = NO;
    [gLock lock];
    if (![gLastLocalAmdKeys isEqualToString:keyList]) {
      gLastLocalAmdKeys = [keyList copy];
      gLastLocalAmdErr = nil;
      changed = YES;
    }
    [gLock unlock];
    if (changed) alog(@"local CoreADI AMD headers OK keys=[%@]", keyList);
    return out;
  }
  NSString *errStr = promErr ? formatErrChain(promErr) : @"missing X-Apple-AMD headers";
  BOOL changed = NO;
  [gLock lock];
  if (![gLastLocalAmdErr isEqualToString:errStr]) {
    gLastLocalAmdErr = [errStr copy];
    changed = YES;
  }
  [gLock unlock];
  if (changed) alog(@"local CoreADI AMD headers unavailable err=%@", errStr);
  return nil;
}
#endif

static NSDictionary<NSString *, NSString *> *buildAMSAnisetteHeaders(NSURLRequest *req, id account, NSInteger type) {
#if !TARGET_OS_OSX
  (void)req;
#endif
  NSString *dsidStr = extractAccountDSIDString(account);
  BOOL hasDSID = dsidStr.length > 0;
  NSDictionary<NSString *, NSString *> *live = loadFreshLiveHeaders(YES, NO);
  NSDictionary<NSString *, NSString *> *meta = loadPublicMeta();
  NSDictionary<NSString *, NSString *> *amd = nil;
#if TARGET_OS_OSX
  NSDictionary<NSString *, NSString *> *localAmd = nil;
#endif
  if (type == 2 || type == 0 || hasDSID) {
    amd = fetchAmdHeadersV3();
#if TARGET_OS_OSX
    if (!amd[@"X-Apple-I-MD"].length || !amd[@"X-Apple-I-MD-M"].length) {
      localAmd = fetchLocalCoreADIAmdHeaders(req, account);
    }
#endif
  }
  NSString *md = live[@"X-Apple-I-MD"];
  NSString *mdm = live[@"X-Apple-I-MD-M"];
  if (!md.length || !mdm.length) return nil;
  NSString *rinfo = live[@"X-Apple-I-MD-RINFO"] ?: meta[@"rinfo"] ?: @"17106176";
  NSString *devID = live[@"X-Mme-Device-Id"] ?: meta[@"device_id"] ?: deviceUUIDFromSmbios();
  NSString *lu = live[@"X-Apple-I-MD-LU"] ?: localUserUUIDHeader(devID);
  NSMutableDictionary<NSString *, NSString *> *out = [NSMutableDictionary dictionary];
  out[@"X-Apple-I-MD"] = md;
  out[@"X-Apple-I-MD-M"] = mdm;
  out[@"X-Apple-I-MD-RINFO"] = rinfo;
  if (lu.length) out[@"X-Apple-I-MD-LU"] = lu;
  out[@"X-Apple-I-Client-Time"] = iso8601NowUTC();
  if (devID.length) out[@"X-Mme-Device-Id"] = devID;
  if (type == 2 || type == 0 || hasDSID) {
    if (amd[@"X-Apple-I-MD"].length && amd[@"X-Apple-I-MD-M"].length) {
      out[@"X-Apple-AMD"] = amd[@"X-Apple-I-MD"];
      out[@"X-Apple-AMD-M"] = amd[@"X-Apple-I-MD-M"];
    }
#if TARGET_OS_OSX
    else if (localAmd.count > 0) {
      [out addEntriesFromDictionary:localAmd];
    }
#endif
  }
  return out;
}

static BOOL isValidPositiveDSID(NSString *dsidStr) {
  if (![dsidStr isKindOfClass:[NSString class]] || dsidStr.length == 0) return NO;
  const char *s = dsidStr.UTF8String;
  if (!s || !*s || *s == '-' || *s == '+' || isspace((unsigned char)*s)) return NO;
  char *end = NULL;
  errno = 0;
  unsigned long long v = strtoull(s, &end, 10);
  if (end == s || !end || *end != '\0' || errno != 0) return NO;
  return (v > 0ULL && v != UINT64_MAX && v != (UINT64_MAX - 1ULL));
}

static NSDictionary<NSString *, NSString *> *fetchLocalAuthdStoreHeaders(NSString *dsidStr, NSInteger type) {
  if (!isLocalAuthdURL(gServerURL)) return nil;
  NSString *ep = nil;
  if (type == 1) {
    if (!isValidPositiveDSID(dsidStr)) return @{};
    ep = [NSString stringWithFormat:@"/md?dsid=%@", dsidStr];
  } else if (type == 2) {
    ep = @"/store";
  } else {
    return nil;
  }
  NSURL *u = [NSURL URLWithString:[gServerURL stringByAppendingString:ep]];
  if (!u) return @{};
  NSInteger sc = 0;
  NSData *data = httpRequestPlain(@"GET", u, nil, nil, &sc);
  if (sc == 404) {
    // Signal AMSAnisette to run AMSAnisetteProvisionTask for this store/dsid profile.
    return @{};
  }
  if (sc < 200 || sc >= 300 || !data.length) return nil;
  id obj = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
  if (![obj isKindOfClass:[NSDictionary class]]) return nil;
  NSDictionary *dict = (NSDictionary *)obj;
  if (type == 1) {
    id md = dict[@"X-Apple-MD"];
    id mdm = dict[@"X-Apple-MD-M"];
    if (![md isKindOfClass:[NSString class]] || [(NSString *)md length] == 0 ||
        ![mdm isKindOfClass:[NSString class]] || [(NSString *)mdm length] == 0) {
      return nil;
    }
    return @{@"X-Apple-MD" : (NSString *)md, @"X-Apple-MD-M" : (NSString *)mdm};
  }
  id amd = dict[@"X-Apple-AMD"];
  id amdm = dict[@"X-Apple-AMD-M"];
  if (![amd isKindOfClass:[NSString class]] || [(NSString *)amd length] == 0 ||
      ![amdm isKindOfClass:[NSString class]] || [(NSString *)amdm length] == 0) {
    return nil;
  }
  return @{@"X-Apple-AMD" : (NSString *)amd, @"X-Apple-AMD-M" : (NSString *)amdm};
}

static id hooked_amsAnisetteHeadersInternal(id self, SEL _cmd, id req, id account, NSInteger type) {
#if TARGET_OS_OSX
  if (tInOrigAMSHeaders) {
    return gOrigAMSAnisetteHeadersInternal
               ? ((id (*)(id, SEL, id, id, NSInteger))gOrigAMSAnisetteHeadersInternal)(
                     self, _cmd, req, account, type)
               : nil;
  }
#endif
  NSURLRequest *urlReq = [req isKindOfClass:[NSURLRequest class]] ? req : nil;

  if (isLocalAuthdURL(gServerURL) && (type == 1 || type == 2)) {
    NSString *dsidStr = extractAccountDSIDString(account);
    NSDictionary<NSString *, NSString *> *hdrs = fetchLocalAuthdStoreHeaders(dsidStr, type);
    if (hdrs != nil) {
      alog(@"AMSAnisette _headersForRequest(type=%ld) authd -> %lu headers hasDSID=%d url=%@",
           (long)type, (unsigned long)hdrs.count, (int)(dsidStr.length > 0), safeURLString(urlReq.URL));
      return hdrs;
    }
  }

  NSDictionary<NSString *, NSString *> *hdrs = buildAMSAnisetteHeaders(urlReq, account, type);
  if (hdrs.count > 0) {
    alog(@"AMSAnisette _headersForRequest(type=%ld) -> supplied %lu headers hasAmd=%d hasDSID=%d url=%@",
         (long)type, (unsigned long)hdrs.count,
         (int)(hdrs[@"X-Apple-AMD"] != nil),
         (int)(extractAccountDSIDString(account).length > 0),
         safeURLString(urlReq.URL));
    return hdrs;
  }
  if (gOrigAMSAnisetteHeadersInternal) {
    return ((id (*)(id, SEL, id, id, NSInteger))gOrigAMSAnisetteHeadersInternal)(
        self, _cmd, req, account, type);
  }
  return nil;
}

static NSUInteger amsActionDataLength(id data) {
  if ([data isKindOfClass:[NSData class]]) return [(NSData *)data length];
  if ([data isKindOfClass:[NSString class]]) return [(NSString *)data length];
  return 0;
}

static BOOL triggerLocalAuthdErase(NSInteger type, id account, BOOL *rateLimitedOut) {
  if (rateLimitedOut) *rateLimitedOut = NO;
  if (!isLocalAuthdURL(gServerURL) || (type != 1 && type != 2)) return NO;
  NSString *dsidStr = (type == 1) ? extractAccountDSIDString(account) : nil;
  if (type == 1 && !isValidPositiveDSID(dsidStr)) return NO;
  NSString *key = [NSString stringWithFormat:@"%ld:%@", (long)type, (type == 1 ? dsidStr : @"store")];
  if (!allowEraseNow(key)) {
    if (rateLimitedOut) *rateLimitedOut = YES;
    return NO;
  }
  NSString *ep = (type == 1)
                     ? [NSString stringWithFormat:@"/md/erase?dsid=%@", dsidStr]
                     : @"/store/erase";
  NSURL *u = [NSURL URLWithString:[gServerURL stringByAppendingString:ep]];
  if (!u) return NO;
  NSInteger sc = 0;
  (void)httpRequestPlain(@"POST", u, [NSData data], @"application/json", &sc);
  alog(@"AMSAnisette local erase type=%ld -> %@ sc=%ld", (long)type, ep, (long)sc);
  if (sc >= 200 && sc < 300) {
    [gLock lock];
    gCachedAmdHeaders = nil;
    gCachedAmdAt = 0;
    [gLock unlock];
    return YES;
  }
  return NO;
}

static id amsRetryAction(void) {
  Class actCls = NSClassFromString(@"AMSURLAction");
  SEL sel = NSSelectorFromString(@"retryAction");
  if (actCls && [actCls respondsToSelector:sel]) {
    return ((id (*)(id, SEL))objc_msgSend)(actCls, sel);
  }
  return nil;
}

static id hooked_amsAnisetteErase(id self, SEL _cmd, NSInteger type, id account) {
  if (isLocalAuthdURL(gServerURL) && (type == 1 || type == 2)) {
    BOOL limited = NO;
    if (triggerLocalAuthdErase(type, account, &limited)) {
      id retry = amsRetryAction();
      if (retry) return retry;
    }
    if (limited) {
      alog(@"AMSAnisette erase rate-limited type=%ld -> stop retry loop", (long)type);
      return nil;
    }
  }
  if (gOrigAMSAnisetteErase) {
    return ((id (*)(id, SEL, NSInteger, id))gOrigAMSAnisetteErase)(self, _cmd, type, account);
  }
  return nil;
}

static id hooked_amsAnisetteSync(id self, SEL _cmd, id actionData, NSInteger type, id account, id bag) {
  if (isLocalAuthdURL(gServerURL) && (type == 1 || type == 2)) {
    BOOL limited = NO;
    if (triggerLocalAuthdErase(type, account, &limited)) {
      id retry = amsRetryAction();
      if (retry) return retry;
    }
    if (limited) {
      alog(@"AMSAnisette sync rate-limited type=%ld -> stop retry loop", (long)type);
      return nil;
    }
  }
  if (gOrigAMSAnisetteSync) {
    return ((id (*)(id, SEL, id, NSInteger, id, id))gOrigAMSAnisetteSync)(
        self, _cmd, actionData, type, account, bag);
  }
  return nil;
}

static id hooked_amsAnisetteHandleAction(id self, SEL _cmd, id name, id data, id account, NSInteger type, id bag) {
  NSString *dsidStr = extractAccountDSIDString(account);
  alog(@"AMSAnisette _handleActionName=%@ type=%ld dataLen=%lu hasDSID=%d",
       name, (long)type, (unsigned long)amsActionDataLength(data), (int)(dsidStr.length > 0));
  if (gOrigAMSAnisetteHandleAction) {
    return ((id (*)(id, SEL, id, id, id, NSInteger, id))gOrigAMSAnisetteHandleAction)(
        self, _cmd, name, data, account, type, bag);
  }
  return nil;
}

static BOOL hooked_amsAnisetteHandleRespBool(id self, SEL _cmd, id resp, id account, NSInteger type, id bag) {
  NSHTTPURLResponse *hr = [resp isKindOfClass:[NSHTTPURLResponse class]] ? (NSHTTPURLResponse *)resp : nil;
  NSString *amdAction = hr ? headerValueCI(hr.allHeaderFields, @"X-Apple-AMD-Action") : nil;
  NSString *mdAction = hr ? headerValueCI(hr.allHeaderFields, @"X-Apple-MD-Action") : nil;
  NSString *amdData = hr ? headerValueCI(hr.allHeaderFields, @"X-Apple-AMD-Data") : nil;
  if (amdAction.length || mdAction.length || amdData.length) {
    alog(@"AMSAnisette handleResponse(BOOL) type=%ld url=%@ amdAction=%@ mdAction=%@ amdDataLen=%lu hasDSID=%d",
         (long)type, safeURLString(hr.URL), amdAction, mdAction,
         (unsigned long)amdData.length, (int)(extractAccountDSIDString(account).length > 0));
  }
  if (gOrigAMSAnisetteHandleResp) {
    return ((BOOL (*)(id, SEL, id, id, NSInteger, id))gOrigAMSAnisetteHandleResp)(
        self, _cmd, resp, account, type, bag);
  }
  return NO;
}

static id hooked_amsAnisetteHandleRespObj(id self, SEL _cmd, id resp, id account, NSInteger type, id bag) {
  NSHTTPURLResponse *hr = [resp isKindOfClass:[NSHTTPURLResponse class]] ? (NSHTTPURLResponse *)resp : nil;
  NSString *amdAction = hr ? headerValueCI(hr.allHeaderFields, @"X-Apple-AMD-Action") : nil;
  NSString *mdAction = hr ? headerValueCI(hr.allHeaderFields, @"X-Apple-MD-Action") : nil;
  NSString *amdData = hr ? headerValueCI(hr.allHeaderFields, @"X-Apple-AMD-Data") : nil;
  if (amdAction.length || mdAction.length || amdData.length) {
    alog(@"AMSAnisette handleResponse(obj) type=%ld url=%@ amdAction=%@ mdAction=%@ amdDataLen=%lu hasDSID=%d",
         (long)type, safeURLString(hr.URL), amdAction, mdAction,
         (unsigned long)amdData.length, (int)(extractAccountDSIDString(account).length > 0));
  }
  if (gOrigAMSAnisetteHandleResp) {
    return ((id (*)(id, SEL, id, id, NSInteger, id))gOrigAMSAnisetteHandleResp)(
        self, _cmd, resp, account, type, bag);
  }
  return nil;
}

static NSData *requestRemoteMescalSignature(NSData *payload, NSInteger type, NSString *urlStr) {
  if (!gMescalURL.length) return nil;
  NSURL *endpoint = [NSURL URLWithString:gMescalURL];
  if (!endpoint) return nil;
  NSMutableDictionary *bodyObj = [NSMutableDictionary dictionary];
  bodyObj[@"type"] = @(type);
  if (payload.length > 0) bodyObj[@"data"] = [payload base64EncodedStringWithOptions:0];
  if (urlStr.length > 0) bodyObj[@"url"] = urlStr;
  NSData *jsonData = [NSJSONSerialization dataWithJSONObject:bodyObj options:0 error:nil];
  if (!jsonData) return nil;
  NSInteger sc = 0;
  NSError *err = nil;
  NSData *resp = nil;
  int savedErrno = 0;
  if ([[endpoint.scheme lowercaseString] isEqualToString:@"http"]) {
    // Use raw POSIX sockets for local HTTP relays so App Transport Security and NSURLSession
    // queue serialization never block or time out inside sandboxed apps like AppStore.
    errno = 0;
    resp = httpPostPlain(endpoint, jsonData, &sc);
    savedErrno = errno;
  } else {
    NSMutableURLRequest *r = [NSMutableURLRequest requestWithURL:endpoint];
    r.HTTPMethod = @"POST";
    [r setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    r.HTTPBody = jsonData;
    r.timeoutInterval = 10.0;
    resp = syncHTTPRequest(r, &sc, &err);
  }
  if (!resp.length || sc < 200 || sc >= 300) {
    alog(@"AMSMescal remote relay failed sc=%ld errno=%d err=%@",
         (long)sc, savedErrno, err.localizedDescription);
    return nil;
  }
  id obj = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
  if ([obj isKindOfClass:[NSDictionary class]]) {
    NSString *b64 = ((NSDictionary *)obj)[@"signature"];
    if ([b64 isKindOfClass:[NSString class]] && b64.length > 0) {
      NSData *sig = [[NSData alloc] initWithBase64EncodedString:b64 options:0];
      if (sig.length > 0) {
        alog(@"AMSMescal remote relay OK type=%ld sigLen=%lu", (long)type, (unsigned long)sig.length);
        return sig;
      }
    }
  }
  return nil;
}

static NSInteger mescalSessionType(id session) {
  if (!session) return 1;
  @try {
    id v = [session valueForKey:@"mescalType"];
    if ([v isKindOfClass:[NSNumber class]]) {
      NSInteger t = [(NSNumber *)v integerValue];
      if (t > 0) return t;
    }
  } @catch (NSException *ignored) {
  }
  return 1;
}

static id amsPromiseWithResult(id value) {
  Class promCls = NSClassFromString(@"AMSPromise");
  SEL pSel = @selector(promiseWithResult:);
  if (promCls && [promCls respondsToSelector:pSel]) {
    return ((id (*)(id, SEL, id))objc_msgSend)(promCls, pSel, value);
  }
  return nil;
}

static NSData *hooked_amsMescalSignData(id self, SEL _cmd, NSData *data, NSInteger type, id bag, NSError **error) {
  NSData *sig = requestRemoteMescalSignature(data, type, nil);
  if (sig.length > 0) return sig;
  if (gOrigAMSMescalSignData) {
    return ((NSData *(*)(id, SEL, id, NSInteger, id, NSError **))gOrigAMSMescalSignData)(
        self, _cmd, data, type, bag, error);
  }
  return nil;
}

static id hooked_amsMescalSignDataProm(id self, SEL _cmd, NSData *data, NSInteger type, id bag) {
  NSData *sig = requestRemoteMescalSignature(data, type, nil);
  if (sig.length > 0) {
    id p = amsPromiseWithResult(sig);
    if (p) return p;
  }
  if (gOrigAMSMescalSignDataProm) {
    return ((id (*)(id, SEL, id, NSInteger, id))gOrigAMSMescalSignDataProm)(self, _cmd, data, type, bag);
  }
  return nil;
}

__attribute__((ns_returns_retained))
static id hooked_fpInit(__attribute__((ns_consumed)) id self, SEL _cmd, NSInteger type, id logKey,
                        NSError *__autoreleasing *error) {
  if (gOrigFPInit) {
    NSError *localErr = nil;
    id res = gOrigFPInit(self, _cmd, type, logKey, &localErr);
    if (res) {
      if (error) *error = localErr;
      return res;
    }
  }
  if (gMescalURL.length > 0) {
    Class cls = NSClassFromString(@"AMSMescalFairPlay");
    if (cls) {
      id stub = ((idroid_objc_alloc_fn)objc_msgSend)((id)cls, @selector(alloc));
      if (stub) {
        objc_setAssociatedObject(stub, kFpStubKey, @(type > 0 ? type : 1), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        if (error) *error = nil;
        alog(@"AMSMescalFairPlay init stubbed type=%ld", (long)type);
        return stub;
      }
    }
  }
  if (error) {
    *error = [NSError errorWithDomain:@"AMSErrorDomain"
                                 code:204
                             userInfo:@{NSLocalizedDescriptionKey : @"FairPlay Mescal unavailable"}];
  }
  return nil;
}

static BOOL hooked_fpIsComplete(id self, SEL _cmd) {
  if (objc_getAssociatedObject(self, kFpStubKey) != nil) return YES;
  return gOrigFPIsComplete ? ((BOOL (*)(id, SEL))gOrigFPIsComplete)(self, _cmd) : NO;
}

static NSData *hooked_fpSignData(id self, SEL _cmd, NSData *data, NSError *__autoreleasing *error) {
  NSNumber *typeObj = objc_getAssociatedObject(self, kFpStubKey);
  NSInteger type = typeObj ? typeObj.integerValue : 1;
  NSData *sig = requestRemoteMescalSignature(data, type, nil);
  if (sig.length > 0) {
    if (error) *error = nil;
    return sig;
  }
  if (typeObj == nil && gOrigFPSign) {
    return ((NSData *(*)(id, SEL, id, NSError **))gOrigFPSign)(self, _cmd, data, error);
  }
  return nil;
}

static BOOL hooked_fpVerifySig(id self, SEL _cmd, NSData *sig, NSData *data, NSError *__autoreleasing *error) {
  if (objc_getAssociatedObject(self, kFpStubKey) != nil || gMescalURL.length > 0) {
    if (error) *error = nil;
    return YES;
  }
  return gOrigFPVerifySig ? ((BOOL (*)(id, SEL, id, id, NSError **))gOrigFPVerifySig)(self, _cmd, sig, data, error) : NO;
}

static BOOL hooked_fpVerifyPrime(id self, SEL _cmd, NSData *sig, NSError *__autoreleasing *error) {
  if (objc_getAssociatedObject(self, kFpStubKey) != nil || gMescalURL.length > 0) {
    if (error) *error = nil;
    return YES;
  }
  return gOrigFPVerifyPrime ? ((BOOL (*)(id, SEL, id, NSError **))gOrigFPVerifyPrime)(self, _cmd, sig, error) : NO;
}

static id hooked_amsMescalSessionSign(id self, SEL _cmd, NSData *data, id bag) {
  NSData *sig = requestRemoteMescalSignature(data, mescalSessionType(self), nil);
  if (sig.length > 0) {
    id p = amsPromiseWithResult(sig);
    if (p) return p;
  }
  if (gOrigAMSMescalSessionSign) {
    return ((id (*)(id, SEL, id, id))gOrigAMSMescalSessionSign)(self, _cmd, data, bag);
  }
  return nil;
}

static NSData *hooked_amsMescalSessionSignErr(id self, SEL _cmd, NSData *data, id bag, NSError **error) {
  NSData *sig = requestRemoteMescalSignature(data, mescalSessionType(self), nil);
  if (sig.length > 0) return sig;
  if (gOrigAMSMescalSessionSignErr) {
    return ((NSData *(*)(id, SEL, id, id, NSError **))gOrigAMSMescalSessionSignErr)(self, _cmd, data, bag, error);
  }
  return nil;
}

static id hooked_amsMescalSessionPrime(id self, SEL _cmd, NSData *data, id bag) {
  NSData *sig = requestRemoteMescalSignature(data, 2, nil);
  if (sig.length > 0) {
    id p = amsPromiseWithResult(sig);
    if (p) return p;
  }
  if (gOrigAMSMescalSessionPrime) {
    return ((id (*)(id, SEL, id, id))gOrigAMSMescalSessionPrime)(self, _cmd, data, bag);
  }
  return nil;
}

static NSData *hooked_amsMescalSessionPrimeErr(id self, SEL _cmd, NSData *data, id bag, NSError **error) {
  NSData *sig = requestRemoteMescalSignature(data, 2, nil);
  if (sig.length > 0) return sig;
  if (gOrigAMSMescalSessionPrimeErr) {
    return ((NSData *(*)(id, SEL, id, id, NSError **))gOrigAMSMescalSessionPrimeErr)(self, _cmd, data, bag, error);
  }
  return nil;
}

static id hooked_amsMescalSessionVerify(id self, SEL _cmd, NSData *data, NSData *sig, id bag) {
  if (gMescalURL.length > 0) {
    id p = amsPromiseWithResult(@YES);
    if (p) return p;
  }
  if (gOrigAMSMescalSessionVerify) {
    return ((id (*)(id, SEL, id, id, id))gOrigAMSMescalSessionVerify)(self, _cmd, data, sig, bag);
  }
  return nil;
}

static NSString *resolveKbsyncURL(void) {
  if (gKbsyncURL.length > 0) return gKbsyncURL;
  if ([gMescalURL hasSuffix:@"/mescal"]) {
    return [[gMescalURL substringToIndex:gMescalURL.length - 7] stringByAppendingString:@"/kbsync"];
  }
  return nil;
}

static NSString *extractDeviceGUIDHex(void) {
  Class devCls = NSClassFromString(@"AMSDevice");
  SEL sel = NSSelectorFromString(@"deviceGUID");
  if (!devCls || ![(id)devCls respondsToSelector:sel]) return nil;
  id guidObj = ((id (*)(id, SEL))objc_msgSend)((id)devCls, sel);
  if (![guidObj isKindOfClass:[NSString class]]) return nil;
  const char *s = [(NSString *)guidObj UTF8String];
  if (!s) return nil;
  char hex[41];
  size_t n = 0;
  for (size_t i = 0; s[i] != '\0'; ++i) {
    unsigned char c = (unsigned char)s[i];
    if (c == ':' || c == '-' || c == ' ') continue;
    if (!isxdigit(c) || n >= 40) return nil;
    hex[n++] = (char)toupper(c);
  }
  hex[n] = '\0';
  if (n != 12 && n != 40) return nil;
  return [NSString stringWithUTF8String:hex];
}

static NSData *requestRemoteKbsync(id accountID, NSUInteger txType) {
  NSString *urlStr = resolveKbsyncURL();
  if (!urlStr.length) return nil;
  NSURL *endpoint = [NSURL URLWithString:urlStr];
  if (!endpoint) return nil;
  NSMutableDictionary *bodyObj = [NSMutableDictionary dictionary];
  bodyObj[@"transaction_type"] = @(txType);
  if ([accountID isKindOfClass:[NSNumber class]]) {
    bodyObj[@"account_id"] = accountID;
  } else if ([accountID isKindOfClass:[NSString class]]) {
    bodyObj[@"account_id"] = @([((NSString *)accountID) longLongValue]);
  } else {
    bodyObj[@"account_id"] = @0;
  }
  NSString *hwHex = extractDeviceGUIDHex();
  if (hwHex.length > 0) {
    bodyObj[@"hw"] = hwHex;
  }
  NSData *jsonData = [NSJSONSerialization dataWithJSONObject:bodyObj options:0 error:nil];
  if (!jsonData) return nil;
  NSInteger sc = 0;
  NSError *err = nil;
  NSData *resp = nil;
  int savedErrno = 0;
  if ([[endpoint.scheme lowercaseString] isEqualToString:@"http"]) {
    errno = 0;
    resp = httpPostPlain(endpoint, jsonData, &sc);
    savedErrno = errno;
  } else {
    NSMutableURLRequest *r = [NSMutableURLRequest requestWithURL:endpoint];
    r.HTTPMethod = @"POST";
    [r setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    r.HTTPBody = jsonData;
    r.timeoutInterval = 10.0;
    resp = syncHTTPRequest(r, &sc, &err);
  }
  if (!resp.length || sc < 200 || sc >= 300) {
    alog(@"AMSKeybag remote relay failed tx=%lu hwLen=%lu sc=%ld errno=%d err=%@",
         (unsigned long)txType, (unsigned long)hwHex.length, (long)sc, savedErrno, err.localizedDescription);
    return nil;
  }
  id obj = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
  if ([obj isKindOfClass:[NSDictionary class]]) {
    NSString *b64 = ((NSDictionary *)obj)[@"data"];
    if ([b64 isKindOfClass:[NSString class]] && b64.length > 0) {
      NSData *kb = [[NSData alloc] initWithBase64EncodedString:b64 options:0];
      if (kb.length > 0) {
        alog(@"AMSKeybag remote relay OK tx=%lu len=%lu hwLen=%lu",
             (unsigned long)txType, (unsigned long)kb.length, (unsigned long)hwHex.length);
        return kb;
      }
    }
  }
  return nil;
}

static NSString *resolveAuthdBaseURL(void) {
  NSString *kb = resolveKbsyncURL();
  if ([kb hasSuffix:@"/kbsync"]) {
    NSString *base = [kb substringToIndex:kb.length - 7];
    if (isLocalAuthdURL(base)) return base;
  }
  if (isLocalAuthdURL(gServerURL)) return gServerURL;
  return nil;
}

static NSLock *gAuthdCapsLock = nil;
static BOOL gAuthdCapsChecked = NO;
static NSTimeInterval gAuthdCapsAt = 0;
static BOOL gAuthdHasCoreFpKeybag = NO;
static BOOL gAuthdHasKbcrypt = NO;

static void refreshAuthdCoreFpCaps(void) {
  static dispatch_once_t once;
  dispatch_once(&once, ^{ gAuthdCapsLock = [[NSLock alloc] init]; });
  NSTimeInterval now = [NSDate timeIntervalSinceReferenceDate];
  [gAuthdCapsLock lock];
  BOOL fresh = gAuthdCapsChecked &&
               ((gAuthdHasKbcrypt && (now - gAuthdCapsAt) < 60.0) ||
                (!gAuthdHasKbcrypt && (now - gAuthdCapsAt) < 5.0));
  [gAuthdCapsLock unlock];
  if (fresh) return;

  NSString *base = resolveAuthdBaseURL();
  BOOL kb = NO;
  BOOL tkbc = NO;
  BOOL ckbc = NO;
  if (base.length > 0) {
    NSURL *u = [NSURL URLWithString:[base stringByAppendingString:@"/v1/fairplay/status"]];
    NSInteger sc = 0;
    NSData *resp = u ? httpRequestPlain(@"GET", u, nil, nil, &sc) : nil;
    if (sc == 200 && resp.length > 0) {
      id obj = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
      if ([obj isKindOfClass:[NSDictionary class]]) {
        NSDictionary *d = (NSDictionary *)obj;
        kb = [d[@"corefp_keybag"] boolValue];
        tkbc = [d[@"transport_kbcrypt"] boolValue];
        ckbc = [d[@"corefp_kbcrypt"] boolValue];
      }
    }
  }
  BOOL kbc = (tkbc || ckbc);
  [gAuthdCapsLock lock];
  BOOL changed = (!gAuthdCapsChecked || gAuthdHasCoreFpKeybag != kb || gAuthdHasKbcrypt != kbc);
  gAuthdHasCoreFpKeybag = kb;
  gAuthdHasKbcrypt = kbc;
  gAuthdCapsChecked = YES;
  gAuthdCapsAt = now;
  [gAuthdCapsLock unlock];
  if (changed) {
    alog(@"authd caps: base=%@ transportKbcrypt=%d corefpKeybag=%d corefpKbcrypt=%d",
         base ?: @"(none)", (int)tkbc, (int)kb, (int)ckbc);
  }
}

__attribute__((unused))
static BOOL authdHasCoreFpKeybag(void) {
  refreshAuthdCoreFpCaps();
  return gAuthdHasCoreFpKeybag;
}

static BOOL authdHasKbcrypt(void) {
  refreshAuthdCoreFpCaps();
  return gAuthdHasKbcrypt;
}

static BOOL requestRemoteKbsyncImport(NSData *data) {
  NSString *base = resolveKbsyncURL();
  if (!base.length || !data.length) return NO;
  NSURL *endpoint = [NSURL URLWithString:[base stringByAppendingString:@"/import"]];
  if (!endpoint) return NO;
  NSDictionary *bodyObj = @{@"data" : [data base64EncodedStringWithOptions:0]};
  NSData *jsonData = [NSJSONSerialization dataWithJSONObject:bodyObj options:0 error:nil];
  if (!jsonData) return NO;
  NSInteger sc = 0;
  NSData *resp = nil;
  if ([[endpoint.scheme lowercaseString] isEqualToString:@"http"]) {
    resp = httpRequestPlain(@"POST", endpoint, jsonData, @"application/json", &sc);
  } else {
    NSMutableURLRequest *r = [NSMutableURLRequest requestWithURL:endpoint];
    r.HTTPMethod = @"POST";
    [r setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    r.HTTPBody = jsonData;
    r.timeoutInterval = 10.0;
    resp = syncHTTPRequest(r, &sc, nil);
  }
  BOOL ok = NO;
  NSString *backend = @"?";
  NSString *errMsg = nil;
  if (resp.length > 0) {
    id obj = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
    if ([obj isKindOfClass:[NSDictionary class]]) {
      NSDictionary *d = (NSDictionary *)obj;
      ok = (sc >= 200 && sc < 300 && [d[@"ok"] boolValue]);
      if ([d[@"backend"] isKindOfClass:[NSString class]]) backend = d[@"backend"];
      if ([d[@"message"] isKindOfClass:[NSString class]]) errMsg = d[@"message"];
      else if ([d[@"error"] isKindOfClass:[NSString class]]) errMsg = d[@"error"];
    }
  }
  alog(@"AMSKeybag remote import len=%lu sc=%ld ok=%d backend=%@ err=%@",
       (unsigned long)data.length, (long)sc, (int)ok, backend, errMsg ?: @"-");
  return ok;
}

static NSData *invokeKeybagSyncWithLock(IMP origImp, id self, SEL _cmd, id accountID,
                                        NSUInteger txType, const char *label, NSError **error) {
#if TARGET_OS_OSX
  NSData *kb = requestRemoteKbsync(accountID, txType);
  if (kb.length > 0) {
    if (error) *error = nil;
    return kb;
  }
  if (origImp) {
    NSData *orig = nil;
    NSError *localErr = nil;
    [gFairPlayLock lock];
    @try {
      orig = ((NSData *(*)(id, SEL, id, NSUInteger, NSError **))origImp)(
          self, _cmd, accountID, txType, &localErr);
    } @finally {
      [gFairPlayLock unlock];
    }
    if (orig.length > 0) {
      alog(@"AMSKeybag local CoreFP %s OK tx=%lu len=%lu",
           label, (unsigned long)txType, (unsigned long)orig.length);
      if (error) *error = nil;
      return orig;
    }
    SEL resetSel = NSSelectorFromString(@"resetContext");
    if ([self respondsToSelector:resetSel]) {
      NSData *retry = nil;
      NSError *retryErr = nil;
      [gFairPlayLock lock];
      @try {
        ((void (*)(id, SEL))objc_msgSend)(self, resetSel);
        retry = ((NSData *(*)(id, SEL, id, NSUInteger, NSError **))origImp)(
            self, _cmd, accountID, txType, &retryErr);
      } @finally {
        [gFairPlayLock unlock];
      }
      if (retry.length > 0) {
        alog(@"AMSKeybag local CoreFP %s OK (after resetContext) tx=%lu len=%lu",
             label, (unsigned long)txType, (unsigned long)retry.length);
        if (error) *error = nil;
        return retry;
      }
      if (retryErr) localErr = retryErr;
    }
    alog(@"AMSKeybag local CoreFP %s fail tx=%lu err=%@",
         label, (unsigned long)txType, formatErrChain(localErr));
  }
  if (error) *error = nil;
  return [NSData data];
#else
  NSData *kb = requestRemoteKbsync(accountID, txType);
  if (kb.length > 0) {
    if (error) *error = nil;
    return kb;
  }
  NSError *localErr = nil;
  NSData *orig = origImp
                     ? ((NSData *(*)(id, SEL, id, NSUInteger, NSError **))origImp)(
                           self, _cmd, accountID, txType, &localErr)
                     : nil;
  if (orig.length > 0) {
    if (error) *error = localErr;
    return orig;
  }
  alog(@"AMSKeybag local %s tx=%lu err=%@ -> empty fallback",
       label, (unsigned long)txType, formatErrChain(localErr));
  if (error) *error = nil;
  return [NSData data];
#endif
}

static NSData *hooked_amsKeybagSync(id self, SEL _cmd, id accountID, NSUInteger txType, NSError **error) {
  return invokeKeybagSyncWithLock(gOrigAMSKeybagSync, self, _cmd, accountID, txType, "sync", error);
}

static NSData *hooked_amsKeybagSyncLegacy(id self, SEL _cmd, id accountID, NSUInteger txType, NSError **error) {
  return invokeKeybagSyncWithLock(gOrigAMSKeybagSyncLegacy, self, _cmd, accountID, txType, "syncLegacy", error);
}

static NSData *hooked_amsKeybagKybSync(id self, SEL _cmd, id accountID, NSUInteger txType, NSError **error) {
  return invokeKeybagSyncWithLock(gOrigAMSKeybagKybSync, self, _cmd, accountID, txType, "kybsync", error);
}

static BOOL invokeKeybagImportWithLock(IMP origImp, id self, SEL _cmd, NSData *data, NSError **error) {
#if TARGET_OS_OSX
  if (requestRemoteKbsyncImport(data)) {
    if (error) *error = nil;
    return YES;
  }
  if (origImp) {
    BOOL ok = NO;
    NSError *localErr = nil;
    [gFairPlayLock lock];
    @try {
      ok = ((BOOL (*)(id, SEL, id, NSError **))origImp)(self, _cmd, data, &localErr);
    } @finally {
      [gFairPlayLock unlock];
    }
    alog(@"AMSKeybag local CoreFP import len=%lu ok=%d err=%@",
         (unsigned long)data.length, (int)ok, formatErrChain(localErr));
    if (ok) {
      if (error) *error = nil;
      return YES;
    }
  }
  if (error) *error = nil;
  return YES;
#else
  if (requestRemoteKbsyncImport(data)) {
    if (error) *error = nil;
    return YES;
  }
  if (origImp) {
    NSError *localErr = nil;
    if (((BOOL (*)(id, SEL, id, NSError **))origImp)(self, _cmd, data, &localErr)) {
      if (error) *error = nil;
      return YES;
    }
  }
  if (error) *error = nil;
  return YES;
#endif
}

static BOOL hooked_amsKeybagImport(id self, SEL _cmd, NSData *data, NSError **error) {
  return invokeKeybagImportWithLock(gOrigAMSKeybagImport, self, _cmd, data, error);
}

static BOOL hooked_amsKeybagImportLegacy(id self, SEL _cmd, NSData *data, NSError **error) {
  return invokeKeybagImportWithLock(gOrigAMSKeybagImportLegacy, self, _cmd, data, error);
}

static uint32_t hooked_amsFairPlayContextID(id self, SEL _cmd, NSError **error) {
  NSError *localErr = nil;
  uint32_t cid = 0;
  BOOL shouldLogLocal = NO;
  if (gOrigAMSFairPlayContextID) {
    [gFairPlayLock lock];
    @try {
      cid = ((uint32_t (*)(id, SEL, NSError **))gOrigAMSFairPlayContextID)(self, _cmd, &localErr);
      if (cid != 0 && !gLoggedLocalFPCtx) {
        gLoggedLocalFPCtx = YES;
        shouldLogLocal = YES;
      }
    } @finally {
      [gFairPlayLock unlock];
    }
  }
  if (cid != 0) {
    if (shouldLogLocal) {
      alog(@"AMSFairPlayContext fairplayContextIDWithError: local CoreFP ctx=%u", cid);
    }
    if (error) *error = localErr;
    return cid;
  }
  alog(@"AMSFairPlayContext fairplayContextIDWithError: local=0 err=%@ -> fallback 1",
       formatErrChain(localErr));
  if (error) *error = nil;
  return 1;
}

static int hooked_ssDeviceType(id self, SEL _cmd, int *outType, NSError **error) {
  NSError *localErr = nil;
  int rc = gOrigSSDeviceType
               ? ((int (*)(id, SEL, int *, NSError **))gOrigSSDeviceType)(self, _cmd, outType, &localErr)
               : -1;
  if (rc == 0) {
    if (error) *error = localErr;
    return 0;
  }
  if (outType) *outType = 1;
  if (error) *error = nil;
  return 0;
}

static void hooked_ssMachStart(id self, SEL _cmd, void (^cb)(NSError *)) {
  (void)self;
  (void)_cmd;
  if (cb) cb(nil);
}

static void hooked_ssMachDetail(id self, SEL _cmd, void (^cb)(BOOL, NSError *)) {
  (void)self;
  (void)_cmd;
  if (cb) cb(YES, nil);
}

static const char *hooked_fsRepGuard(id self, SEL _cmd, NSString *path) {
  if (!path || path.length == 0) return "";
  return gOrigFileSystemRep(self, _cmd, path);
}

static id hooked_amsRespDecode(id self, SEL _cmd, id result, NSError **error) {
  NSError *decErr = nil;
  id out = gOrigAMSRespDecode
               ? ((id (*)(id, SEL, id, NSError **))gOrigAMSRespDecode)(self, _cmd, result, &decErr)
               : nil;
  @try {
    id task = [result respondsToSelector:@selector(task)] ? [result valueForKey:@"task"] : nil;
    NSURL *u = [task respondsToSelector:@selector(originalRequest)]
                   ? ((NSURLSessionTask *)task).originalRequest.URL
                   : nil;
    NSString *us = u.absoluteString ?: @"";
    if ([us containsString:@"auth.itunes.apple.com"] || [us containsString:@"buy.itunes.apple.com"]) {
      NSData *d = [result respondsToSelector:@selector(data)] ? [result valueForKey:@"data"] : nil;
      NSInteger sc = 0;
      if ([result respondsToSelector:@selector(responseStatusCode)]) {
        sc = [[result valueForKey:@"responseStatusCode"] integerValue];
      }
      id rawResp = [result respondsToSelector:@selector(response)] ? [result valueForKey:@"response"] : nil;
      NSHTTPURLResponse *hr = [rawResp isKindOfClass:[NSHTTPURLResponse class]] ? (NSHTTPURLResponse *)rawResp : nil;
      NSURLRequest *origReq = [task respondsToSelector:@selector(currentRequest)]
                                  ? ((NSURLSessionTask *)task).currentRequest
                                  : nil;
      if (!origReq && [task respondsToSelector:@selector(originalRequest)]) {
        origReq = ((NSURLSessionTask *)task).originalRequest;
      }
      BOOL hasSig = origReq ? (headerValueCI(origReq.allHTTPHeaderFields, @"X-Apple-ActionSignature").length > 0) : NO;
      NSString *ct = hr ? (headerValueCI(hr.allHeaderFields, @"Content-Type") ?: @"-") : @"-";
      NSString *ce = hr ? (headerValueCI(hr.allHeaderFields, @"Content-Encoding") ?: @"-") : @"-";
      if ([us containsString:@"buyProduct"]) {
        alog(@"AMS req/resp sc=%ld hasSig=%d ct=%@ ce=%@ url=%@",
             (long)sc, (int)hasSig, ct, ce, safeURLString(u));
      }
      NSString *amdAction = hr ? headerValueCI(hr.allHeaderFields, @"X-Apple-AMD-Action") : nil;
      NSString *mdAction = hr ? headerValueCI(hr.allHeaderFields, @"X-Apple-MD-Action") : nil;
      NSString *amdData = hr ? headerValueCI(hr.allHeaderFields, @"X-Apple-AMD-Data") : nil;
      if (amdAction.length || mdAction.length || amdData.length) {
        alog(@"AMS hdrs sc=%ld url=%@ amdAction=%@ mdAction=%@ amdDataLen=%lu",
             (long)sc, safeURLString(u), amdAction, mdAction, (unsigned long)amdData.length);
      }
      BOOL needClearAmd = (amdAction && [amdAction caseInsensitiveCompare:@"RP"] == NSOrderedSame);
      logRedactedGSAResponse(us, sc, [d isKindOfClass:[NSData class]] ? d : nil, decErr);
      id obj = [out respondsToSelector:@selector(object)] ? [out valueForKey:@"object"] : nil;
      if ([obj isKindOfClass:[NSDictionary class]]) {
        NSDictionary *od = (NSDictionary *)obj;
        NSArray *ok = [[od allKeys] sortedArrayUsingSelector:@selector(compare:)];
        id ft = od[@"failureType"];
        id cm = od[@"customerMessage"];
        if (cm && [[NSString stringWithFormat:@"%@", cm] containsString:@"AMD-Action::RP"]) {
          needClearAmd = YES;
        }
        id dlg = od[@"dialog"];
        NSString *dlgInfo = @"";
        if ([dlg isKindOfClass:[NSDictionary class]]) {
          dlgInfo = [NSString stringWithFormat:@" dlg=(msg=%@,exp=%@)",
                                               ((NSDictionary *)dlg)[@"message"],
                                               ((NSDictionary *)dlg)[@"explanation"]];
        }
        alog(@"AMS decode sc=%ld url=%@ objKeys=[%@] failureType=%@ customerMessage=%@%@ err=%@",
             (long)sc, safeURLString(u), [ok componentsJoinedByString:@","], ft, cm, dlgInfo,
             formatErrChain(decErr));
      } else {
        alog(@"AMS decode sc=%ld url=%@ dataLen=%lu outObj=%@ err=%@",
             (long)sc, safeURLString(u), (unsigned long)([d isKindOfClass:[NSData class]] ? d.length : 0),
             NSStringFromClass([obj class]), formatErrChain(decErr));
      }
      if (needClearAmd) {
        [[NSFileManager defaultManager] removeItemAtPath:kAmdStatePath error:nil];
        [gLock lock];
        gCachedAmdHeaders = nil;
        gCachedAmdAt = 0;
        [gLock unlock];
        alog(@"AMS RP detected -> cleared cached AMD state");
      }
    }
  } @catch (NSException *ignored) {
  }
  if (error) *error = decErr;
  return out;
}

static id hooked_amsAuthSanitizeErr(id self, SEL _cmd, NSError *err) {
  if (err) {
    alog(@"AMSAuthenticateTask error=%@", formatErrChain(err));
  }
  if (gOrigAMSAuthSanitizeErr) {
    return ((id (*)(id, SEL, id))gOrigAMSAuthSanitizeErr)(self, _cmd, err);
  }
  return err;
}

static NSData *hooked_ssvSapSign(id self, SEL _cmd, NSData *data, NSError **error) {
  NSData *sig = requestRemoteMescalSignature(data, 1, nil);
  if (sig.length > 0) {
    if (error) *error = nil;
    return sig;
  }
  if (gOrigSSVSapSign) {
    return ((NSData *(*)(id, SEL, id, NSError **))gOrigSSVSapSign)(self, _cmd, data, error);
  }
  return nil;
}

static BOOL hooked_ssvSapVerify(id self, SEL _cmd, NSData *data, NSData *sig, NSError **error) {
  if (gMescalURL.length > 0) {
    if (error) *error = nil;
    return YES;
  }
  if (gOrigSSVSapVerify) {
    return ((BOOL (*)(id, SEL, id, id, NSError **))gOrigSSVSapVerify)(self, _cmd, data, sig, error);
  }
  return NO;
}

static BOOL hooked_returnNO(id self, SEL _cmd) {
  (void)self;
  (void)_cmd;
  return NO;
}

static BOOL hooked_returnYES(id self, SEL _cmd) {
  (void)self;
  (void)_cmd;
  return YES;
}

#if !TARGET_OS_OSX
static BOOL hooked_miValidateSinf(id self, SEL _cmd, NSError **error) {
  @try {
    id bundleURL = [self respondsToSelector:@selector(bundleURL)] ? [self valueForKey:@"bundleURL"] : nil;
    if ([bundleURL isKindOfClass:[NSURL class]]) {
      NSString *scDir = [((NSURL *)bundleURL).path stringByAppendingPathComponent:@"SC_Info"];
      NSArray<NSString *> *items = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:scDir error:nil];
      for (NSString *it in items) {
        if ([it.pathExtension.lowercaseString isEqualToString:@"sinf"]) {
          NSDictionary *attr = [[NSFileManager defaultManager] attributesOfItemAtPath:[scDir stringByAppendingPathComponent:it] error:nil];
          if ([attr fileSize] > 0) {
            if (error) *error = nil;
            alog(@"installd validateSinfWithError: accepted %@/%@", scDir.lastPathComponent, it);
            return YES;
          }
        }
      }
    }
  } @catch (NSException *ignored) {
  }
  if (gOrigMIValidateSinf) {
    return ((BOOL (*)(id, SEL, NSError **))gOrigMIValidateSinf)(self, _cmd, error);
  }
  return NO;
}

static BOOL hooked_miCopyItemNoClone(id self, SEL _cmd, NSURL *src, NSURL *dst, BOOL alwaysClone, NSError **error) {
  (void)alwaysClone;
  if (gOrigMICopyItem) {
    return ((BOOL (*)(id, SEL, id, id, BOOL, NSError **))gOrigMICopyItem)(self, _cmd, src, dst, NO, error);
  }
  return NO;
}
#endif

// --- appstoreagent DecryptDataConsumer -> authd KBCrypt bridge ---

static void destroyRemoteKbcSession(uint64_t sid) {
  if (sid == 0) return;
  NSString *base = resolveAuthdBaseURL();
  if (!base.length) return;
  NSURL *u = [NSURL URLWithString:[NSString stringWithFormat:@"%@/v1/fairplay/kbcrypt/destroy?session_id=%llu",
                                                             base, (unsigned long long)sid]];
  if (!u) return;
  NSInteger sc = 0;
  (void)httpRequestPlain(@"POST", u, [NSData data], @"application/json", &sc);
}

@interface IDroidKbcState : NSObject
@property(nonatomic, copy) NSData *dpInfo;
@property(nonatomic, assign) uint64_t sessionId;
@property(nonatomic, strong) NSMutableData *pending;
@property(nonatomic, strong) dispatch_queue_t fallbackQueue;
@property(nonatomic, assign) uint64_t totalBytesDecrypted;
@property(nonatomic, assign) uint64_t chunkCalls;
@end

@implementation IDroidKbcState
- (instancetype)initWithDpInfo:(NSData *)dpInfo {
  self = [super init];
  if (self) {
    _dpInfo = [dpInfo copy];
    _pending = [NSMutableData dataWithCapacity:65536];
    _fallbackQueue = dispatch_queue_create("dev.idroid.kbc", DISPATCH_QUEUE_SERIAL);
  }
  return self;
}
- (void)resetSession {
  uint64_t sid = _sessionId;
  _sessionId = 0;
  _pending.length = 0;
  if (sid != 0) destroyRemoteKbcSession(sid);
}
- (void)dealloc {
  uint64_t sid = _sessionId;
  _sessionId = 0;
  if (sid != 0) destroyRemoteKbcSession(sid);
}
@end

static const void *const kIDroidKbcStateKey = &kIDroidKbcStateKey;
static NSString *const kTlsDpInfoKey = @"dev.idroid.last_dp_info";
static NSLock *gDpInfoLock = nil;
static NSData *gRecentDpInfo = nil;
static NSTimeInterval gRecentDpInfoAt = 0;
static BOOL gHookedDecryptConsumer = NO;

static IMP gOrigDDCAllocWithZone = NULL;
static IMP gOrigDDCAlloc = NULL;
static IMP gOrigDDCConsume = NULL;
static IMP gOrigDDCConsumeWait = NULL;
static IMP gOrigDDCFinish = NULL;
static IMP gOrigDDCReset = NULL;
static IMP gOrigDDCTruncate = NULL;

static NSMutableDictionary<NSString *, NSValue *> *gOrigValForPropMap = nil;
static NSMutableDictionary<NSString *, NSValue *> *gOrigDpInfoGetterMap = nil;

static void recordCapturedDpInfo(NSData *d, const char *src) {
  if (![d isKindOfClass:[NSData class]] || d.length == 0) return;
  NSData *copy = [d copy];
  [NSThread currentThread].threadDictionary[kTlsDpInfoKey] = copy;
  if (!gDpInfoLock) gDpInfoLock = [[NSLock alloc] init];
  [gDpInfoLock lock];
  gRecentDpInfo = copy;
  gRecentDpInfoAt = [NSDate timeIntervalSinceReferenceDate];
  [gDpInfoLock unlock];
  alog(@"captured dpInfo len=%lu src=%s", (unsigned long)copy.length, src ?: "?");
}

static NSData *takeCapturedDpInfo(void) {
  NSData *tls = [NSThread currentThread].threadDictionary[kTlsDpInfoKey];
  if ([tls isKindOfClass:[NSData class]] && tls.length > 0) {
    return [tls copy];
  }
  if (!gDpInfoLock) return nil;
  NSData *recent = nil;
  NSTimeInterval now = [NSDate timeIntervalSinceReferenceDate];
  [gDpInfoLock lock];
  if (gRecentDpInfo.length > 0 && (now - gRecentDpInfoAt) < 15.0) {
    recent = [gRecentDpInfo copy];
  }
  [gDpInfoLock unlock];
  return recent;
}

static id hooked_valueForPropertyCapture(id self, SEL _cmd, id prop) {
  IMP orig = NULL;
  Class cls = object_getClass(self);
  while (cls && !orig) {
    NSValue *v = gOrigValForPropMap[[NSString stringWithUTF8String:class_getName(cls)]];
    if (v) orig = (IMP)[v pointerValue];
    cls = class_getSuperclass(cls);
  }
  id ret = orig ? ((id (*)(id, SEL, id))orig)(self, _cmd, prop) : nil;
  if ([prop isKindOfClass:[NSString class]] && [ret isKindOfClass:[NSData class]]) {
    NSString *ps = (NSString *)prop;
    if ([ps isEqualToString:@"dp_info"] || [ps isEqualToString:@"dpInfo"]) {
      recordCapturedDpInfo((NSData *)ret, ps.UTF8String);
    }
  }
  return ret;
}

static id hooked_dpInfoGetterCapture(id self, SEL _cmd) {
  IMP orig = NULL;
  Class cls = object_getClass(self);
  while (cls && !orig) {
    NSValue *v = gOrigDpInfoGetterMap[[NSString stringWithUTF8String:class_getName(cls)]];
    if (v) orig = (IMP)[v pointerValue];
    cls = class_getSuperclass(cls);
  }
  id ret = orig ? ((id (*)(id, SEL))orig)(self, _cmd) : nil;
  if ([ret isKindOfClass:[NSData class]] && ((NSData *)ret).length > 0) {
    recordCapturedDpInfo((NSData *)ret, class_getName(object_getClass(self)));
  }
  return ret;
}

static void attachKbcStateIfNeeded(id obj) {
  if (!obj) return;
  IDroidKbcState *st = objc_getAssociatedObject(obj, kIDroidKbcStateKey);
  if (st) return;
  NSData *dp = takeCapturedDpInfo();
  st = [[IDroidKbcState alloc] initWithDpInfo:dp];
  objc_setAssociatedObject(obj, kIDroidKbcStateKey, st, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
  alog(@"DecryptDataConsumer allocated: attached dpInfo len=%lu", (unsigned long)dp.length);
}

static id hooked_ddcAllocWithZone(id self, SEL _cmd, struct _NSZone *zone) {
  id obj = gOrigDDCAllocWithZone
               ? ((id (*)(id, SEL, struct _NSZone *))gOrigDDCAllocWithZone)(self, _cmd, zone)
               : class_createInstance((Class)self, 0);
  attachKbcStateIfNeeded(obj);
  return obj;
}

static id hooked_ddcAlloc(id self, SEL _cmd) {
  id obj = gOrigDDCAlloc
               ? ((id (*)(id, SEL))gOrigDDCAlloc)(self, _cmd)
               : class_createInstance((Class)self, 0);
  attachKbcStateIfNeeded(obj);
  return obj;
}

static id ddcGetIvarObj(id obj, const char *ivarName) {
  if (!obj || !ivarName) return nil;
  Ivar iv = class_getInstanceVariable(object_getClass(obj), ivarName);
  if (!iv) return nil;
  return object_getIvar(obj, iv);
}

static NSError *makeKbcError(NSInteger code, NSString *desc) {
  return [NSError errorWithDomain:@"ASDErrorDomain"
                             code:code
                         userInfo:@{NSDebugDescriptionErrorKey : desc ?: @"KBCrypt error"}];
}

static BOOL ensureRemoteKbcSession(IDroidKbcState *st, NSError **errOut) {
  if (st.sessionId != 0) return YES;
  if (!st.dpInfo.length) {
    NSData *late = takeCapturedDpInfo();
    if (late.length > 0) st.dpInfo = late;
  }
  if (!st.dpInfo.length) {
    if (errOut) *errOut = makeKbcError(711, @"Missing dpInfo for authd KBCrypt");
    return NO;
  }
  NSString *base = resolveAuthdBaseURL();
  if (!base.length) {
    if (errOut) *errOut = makeKbcError(711, @"authd base URL unavailable");
    return NO;
  }
  NSURL *u = [NSURL URLWithString:[base stringByAppendingString:@"/v1/fairplay/kbcrypt/create"]];
  NSMutableDictionary *reqDict = [@{
    @"dp_info" : [st.dpInfo base64EncodedStringWithOptions:0],
  } mutableCopy];
  NSString *hwHex = extractDeviceGUIDHex();
  if (hwHex.length > 0) {
    reqDict[@"hw"] = hwHex;
  }
  NSData *jsonBody = [NSJSONSerialization dataWithJSONObject:reqDict options:0 error:nil];
  NSInteger sc = 0;
  NSData *resp = u && jsonBody ? httpRequestPlain(@"POST", u, jsonBody, @"application/json", &sc) : nil;
  if (sc == 200 && resp.length > 0) {
    id obj = [NSJSONSerialization JSONObjectWithData:resp options:0 error:nil];
    if ([obj isKindOfClass:[NSDictionary class]]) {
      NSDictionary *d = (NSDictionary *)obj;
      NSNumber *sidNum = d[@"session_id"];
      if ([sidNum isKindOfClass:[NSNumber class]] && sidNum.unsignedLongLongValue != 0) {
        st.sessionId = sidNum.unsignedLongLongValue;
        NSString *backend = [d[@"backend"] isKindOfClass:[NSString class]] ? d[@"backend"] : @"?";
        alog(@"DecryptDataConsumer authd KBCrypt session created id=%llu backend=%@ dpInfoLen=%lu hwLen=%lu",
             (unsigned long long)st.sessionId, backend, (unsigned long)st.dpInfo.length,
             (unsigned long)hwHex.length);
        return YES;
      }
    }
  }
  NSString *respStr = resp.length ? [[NSString alloc] initWithData:resp encoding:NSUTF8StringEncoding] : @"";
  alog(@"DecryptDataConsumer authd KBCrypt create failed sc=%ld resp=%@", (long)sc, respStr ?: @"");
  if (errOut) *errOut = makeKbcError(711, [NSString stringWithFormat:@"authd KBCrypt create failed sc=%ld %@",
                                                                     (long)sc, respStr ?: @""]);
  return NO;
}

static NSData *decryptRemoteKbcBytes(IDroidKbcState *st, const uint8_t *bytes, size_t len,
                                     uint32_t blockSize, NSError **errOut) {
  if (len == 0) return [NSData data];
  if (!ensureRemoteKbcSession(st, errOut)) return nil;
  NSString *base = resolveAuthdBaseURL();
  if (!base.length) {
    if (errOut) *errOut = makeKbcError(711, @"authd base URL unavailable");
    return nil;
  }
  NSURL *u = [NSURL URLWithString:[NSString stringWithFormat:
                                                @"%@/v1/fairplay/kbcrypt/decrypt?session_id=%llu&block_size=%u",
                                                base, (unsigned long long)st.sessionId, blockSize]];
  if (!u) {
    if (errOut) *errOut = makeKbcError(711, @"invalid kbcrypt decrypt URL");
    return nil;
  }

  const size_t kMaxChunk = (blockSize > 0) ? (32u * (size_t)blockSize) : (2u * 1024u * 1024u);
  NSMutableData *out = [NSMutableData dataWithCapacity:len];
  size_t off = 0;
  while (off < len) {
    size_t piece = len - off;
    if (piece > kMaxChunk) piece = kMaxChunk;
    NSInteger sc = 0;
    NSData *dec = httpPostBinary(u, bytes + off, piece, &sc);
    if (sc != 200 || !dec || dec.length != piece) {
      NSString *errTxt = (dec.length > 0 && dec.length < 512)
                             ? [[NSString alloc] initWithData:dec encoding:NSUTF8StringEncoding]
                             : @"";
      alog(@"DecryptDataConsumer authd KBCrypt decrypt failed sid=%llu off=%zu piece=%zu bs=%u sc=%ld got=%lu %@",
           (unsigned long long)st.sessionId, off, piece, blockSize, (long)sc,
           (unsigned long)dec.length, errTxt ?: @"");
      if (errOut) {
        *errOut = makeKbcError(711, [NSString stringWithFormat:@"authd KBCrypt decrypt failed sc=%ld %@",
                                                               (long)sc, errTxt ?: @""]);
      }
      return nil;
    }
    [out appendData:dec];
    off += piece;
  }
  st.totalBytesDecrypted += len;
  st.chunkCalls += 1;
  return out;
}

static void handleDDCConsume(id self, SEL _cmd, NSData *data,
                             void (^completion)(NSError *, BOOL), IMP origImp,
                             BOOL andWait) {
  IDroidKbcState *st = objc_getAssociatedObject(self, kIDroidKbcStateKey);
  if (!st && authdHasKbcrypt()) {
    attachKbcStateIfNeeded(self);
    st = objc_getAssociatedObject(self, kIDroidKbcStateKey);
  }
  if (!authdHasKbcrypt() || !st || (!st.dpInfo.length && !takeCapturedDpInfo().length)) {
    alog(@"DecryptDataConsumer passthrough (kbcrypt=%d hasState=%d dpLen=%lu)",
         (int)authdHasKbcrypt(), (int)(st != nil), (unsigned long)st.dpInfo.length);
    if (origImp) {
      ((void (*)(id, SEL, id, id))origImp)(self, _cmd, data, completion);
    } else if (completion) {
      completion(nil, NO);
    }
    return;
  }

  dispatch_queue_t q = ddcGetIvarObj(self, "_consumerQueue") ?: st.fallbackQueue;
  NSData *inCopy = data;
  void (^cb)(NSError *, BOOL) = [completion copy];
  dispatch_async(q, ^{
    id adapter = ddcGetIvarObj(self, "_streamAdapter");
    if (!adapter) {
      if (cb) cb(makeKbcError(701, @"No processor was set when consuming data"), NO);
      return;
    }
    if (!inCopy.length) {
      if (cb) cb(nil, NO);
      return;
    }
    [st.pending appendData:inCopy];
    const NSUInteger kBlock = 32768;
    NSUInteger total = st.pending.length;
    NSUInteger fullBytes = (total / kBlock) * kBlock;
    if (fullBytes == 0) {
      if (cb) cb(nil, NO);
      return;
    }
    NSError *err = nil;
    uint8_t inHead[16] = {0};
    size_t inHeadLen = MIN(fullBytes, (NSUInteger)16);
    memcpy(inHead, st.pending.bytes, inHeadLen);
    BOOL isFirstChunk = (st.chunkCalls == 0);
    NSData *decrypted = decryptRemoteKbcBytes(st, (const uint8_t *)st.pending.bytes, fullBytes,
                                              (uint32_t)kBlock, &err);
    if (!decrypted) {
      if (cb) cb(err ?: makeKbcError(711, @"authd KBCrypt decrypt failed"), NO);
      return;
    }
    if (isFirstChunk && decrypted.length >= 16) {
      const uint8_t *dh = (const uint8_t *)decrypted.bytes;
      alog(@"DecryptDataConsumer first chunk adapter=%@ len=%lu in=%02x%02x%02x%02x%02x%02x%02x%02x out=%02x%02x%02x%02x%02x%02x%02x%02x",
           NSStringFromClass([adapter class]), (unsigned long)decrypted.length,
           inHead[0], inHead[1], inHead[2], inHead[3], inHead[4], inHead[5], inHead[6], inHead[7],
           dh[0], dh[1], dh[2], dh[3], dh[4], dh[5], dh[6], dh[7]);
    }
    NSUInteger rem = total - fullBytes;
    if (rem > 0) {
      memmove(st.pending.mutableBytes, ((const uint8_t *)st.pending.bytes) + fullBytes, rem);
    }
    st.pending.length = rem;

    SEL waitSel = NSSelectorFromString(@"consumeData:andWaitWithCompletionHandler:");
    SEL plainSel = NSSelectorFromString(@"consumeData:withCompletionHandler:");
    SEL consumeSel = (andWait && [adapter respondsToSelector:waitSel]) ? waitSel : plainSel;
    if ([adapter respondsToSelector:consumeSel]) {
      void (^wrappedCb)(NSError *, BOOL) = ^(NSError *cErr, BOOL hasSpace) {
        if (cErr) {
          alog(@"DecryptDataConsumer adapter consume err=%@ hasSpace=%d totalBytes=%llu",
               formatErrChain(cErr), (int)hasSpace, (unsigned long long)st.totalBytesDecrypted);
        }
        if (cb) cb(cErr, hasSpace);
      };
      ((void (*)(id, SEL, id, id))objc_msgSend)(adapter, consumeSel, decrypted, wrappedCb);
    } else if (cb) {
      cb(makeKbcError(701, @"Stream adapter missing consumeData:withCompletionHandler:"), NO);
    }
  });
}

static void hooked_ddcConsume(id self, SEL _cmd, NSData *data, void (^completion)(NSError *, BOOL)) {
  handleDDCConsume(self, _cmd, data, completion, gOrigDDCConsume, NO);
}

static void hooked_ddcConsumeWait(id self, SEL _cmd, NSData *data, void (^completion)(NSError *, BOOL)) {
  handleDDCConsume(self, _cmd, data, completion, gOrigDDCConsumeWait, YES);
}

static void hooked_ddcFinish(id self, SEL _cmd, void (^completion)(NSError *)) {
  IDroidKbcState *st = objc_getAssociatedObject(self, kIDroidKbcStateKey);
  if (!authdHasKbcrypt() || !st || (!st.dpInfo.length && st.sessionId == 0)) {
    if (gOrigDDCFinish) {
      ((void (*)(id, SEL, id))gOrigDDCFinish)(self, _cmd, completion);
    } else if (completion) {
      completion(nil);
    }
    return;
  }

  dispatch_queue_t q = ddcGetIvarObj(self, "_consumerQueue") ?: st.fallbackQueue;
  void (^cb)(NSError *) = [completion copy];
  dispatch_async(q, ^{
    id adapter = ddcGetIvarObj(self, "_streamAdapter");
    if (!adapter) {
      if (cb) cb(makeKbcError(701, @"No processor was set when finishing"));
      return;
    }
    SEL finishSel = NSSelectorFromString(@"finishWithCompletionHandler:");
    SEL waitSel = NSSelectorFromString(@"consumeData:andWaitWithCompletionHandler:");
    SEL plainSel = NSSelectorFromString(@"consumeData:withCompletionHandler:");
    BOOL useWait = [adapter respondsToSelector:waitSel];
    SEL consumeSel = useWait ? waitSel : plainSel;
    NSUInteger rem = st.pending.length;
    if (rem > 0) {
      NSError *err = nil;
      NSData *tail = decryptRemoteKbcBytes(st, (const uint8_t *)st.pending.bytes, rem, 0, &err);
      st.pending.length = 0;
      if (!tail) {
        [st resetSession];
        if (cb) cb(err ?: makeKbcError(711, @"authd KBCrypt final decrypt failed"));
        return;
      }
      alog(@"DecryptDataConsumer authd KBCrypt finish OK sid=%llu totalBytes=%llu chunks=%llu tail=%lu sel=%s",
           (unsigned long long)st.sessionId, (unsigned long long)st.totalBytesDecrypted,
           (unsigned long long)st.chunkCalls, (unsigned long)rem, useWait ? "wait" : "plain");
      [st resetSession];
      void (^wrappedFinishCb)(NSError *) = ^(NSError *fErr) {
        if (fErr) {
          alog(@"DecryptDataConsumer adapter finish err=%@", formatErrChain(fErr));
        }
        if (cb) cb(fErr);
      };
      ((void (*)(id, SEL, id, id))objc_msgSend)(
          adapter, consumeSel, tail, ^(NSError *cErr, BOOL ignored) {
            (void)ignored;
            if (cErr) {
              alog(@"DecryptDataConsumer adapter tail consume err=%@", formatErrChain(cErr));
              if (cb) cb(cErr);
            } else {
              ((void (*)(id, SEL, id))objc_msgSend)(adapter, finishSel, wrappedFinishCb);
            }
          });
      return;
    }
    alog(@"DecryptDataConsumer authd KBCrypt finish OK (no tail) sid=%llu totalBytes=%llu chunks=%llu",
         (unsigned long long)st.sessionId, (unsigned long long)st.totalBytesDecrypted,
         (unsigned long long)st.chunkCalls);
    [st resetSession];
    void (^wrappedFinishCb)(NSError *) = ^(NSError *fErr) {
      if (fErr) {
        alog(@"DecryptDataConsumer adapter finish(no-tail) err=%@", formatErrChain(fErr));
      }
      if (cb) cb(fErr);
    };
    ((void (*)(id, SEL, id))objc_msgSend)(adapter, finishSel, wrappedFinishCb);
  });
}

static void hooked_ddcReset(id self, SEL _cmd, void (^completion)(NSError *)) {
  IDroidKbcState *st = objc_getAssociatedObject(self, kIDroidKbcStateKey);
  if (st) {
    dispatch_queue_t q = ddcGetIvarObj(self, "_consumerQueue") ?: st.fallbackQueue;
    dispatch_async(q, ^{ [st resetSession]; });
  }
  if (gOrigDDCReset) {
    ((void (*)(id, SEL, id))gOrigDDCReset)(self, _cmd, completion);
  } else if (completion) {
    completion(nil);
  }
}

static void hooked_ddcTruncate(id self, SEL _cmd, void (^completion)(NSError *)) {
  IDroidKbcState *st = objc_getAssociatedObject(self, kIDroidKbcStateKey);
  if (st) {
    dispatch_queue_t q = ddcGetIvarObj(self, "_consumerQueue") ?: st.fallbackQueue;
    dispatch_async(q, ^{ [st resetSession]; });
  }
  if (gOrigDDCTruncate) {
    ((void (*)(id, SEL, id))gOrigDDCTruncate)(self, _cmd, completion);
  } else if (completion) {
    completion(nil);
  }
}

static void installDecryptDataConsumerHooksIfPresent(void) {
  Class ddcCls = NSClassFromString(@"DecryptDataConsumer");
  if (!ddcCls) return;
  [gLock lock];
  BOOL done = gHookedDecryptConsumer;
  if (!done) gHookedDecryptConsumer = YES;
  [gLock unlock];
  if (done) return;

  gDpInfoLock = [[NSLock alloc] init];
  gOrigValForPropMap = [NSMutableDictionary dictionary];
  gOrigDpInfoGetterMap = [NSMutableDictionary dictionary];

  // Log all instance methods of DecryptDataConsumer once for verification.
  unsigned int mcnt = 0;
  Method *mlist = class_copyMethodList(ddcCls, &mcnt);
  NSMutableArray<NSString *> *mnames = [NSMutableArray arrayWithCapacity:mcnt];
  for (unsigned int i = 0; i < mcnt; ++i) {
    [mnames addObject:[NSString stringWithFormat:@"%s(%s)",
                                                 sel_getName(method_getName(mlist[i])),
                                                 method_getTypeEncoding(mlist[i]) ?: "?"]];
  }
  free(mlist);
  alog(@"DecryptDataConsumer methods (%u): %@", mcnt, [mnames componentsJoinedByString:@", "]);

  // Hook valueForProperty: on SQLite entity classes to capture dp_info.
  SEL vfpSel = NSSelectorFromString(@"valueForProperty:");
  SEL dpSel = NSSelectorFromString(@"dpInfo");
  for (NSString *cn in @[@"ASUSQLiteMemoryEntity", @"ASUSQLiteEntity", @"SQLiteMemoryEntity", @"SQLiteEntity", @"MemoryEntity"]) {
    Class c = NSClassFromString(cn);
    if (!c) continue;
    Method m = class_getInstanceMethod(c, vfpSel);
    if (m) {
      IMP orig = method_setImplementation(m, (IMP)hooked_valueForPropertyCapture);
      gOrigValForPropMap[cn] = [NSValue valueWithPointer:(void *)orig];
      alog(@"hooked -[%@ valueForProperty:] for dp_info capture", cn);
    }
  }
  // Also scan appstoreagent classes for direct valueForProperty: or dpInfo getters.
  unsigned int ccnt = 0;
  Class *clist = objc_copyClassList(&ccnt);
  for (unsigned int i = 0; i < ccnt; ++i) {
    Class c = clist[i];
    const char *cname = class_getName(c);
    if (!cname) continue;
    // Only inspect classes defined in the main executable (avoid touching system frameworks).
    const char *img = class_getImageName(c);
    if (!img || !strstr(img, "appstoreagent")) continue;
    unsigned int cmcnt = 0;
    Method *cmlist = class_copyMethodList(c, &cmcnt);
    for (unsigned int j = 0; j < cmcnt; ++j) {
      SEL s = method_getName(cmlist[j]);
      if (s == vfpSel) {
        NSString *key = [NSString stringWithUTF8String:cname];
        if (!gOrigValForPropMap[key]) {
          IMP orig = method_setImplementation(cmlist[j], (IMP)hooked_valueForPropertyCapture);
          gOrigValForPropMap[key] = [NSValue valueWithPointer:(void *)orig];
          alog(@"hooked -[%s valueForProperty:] for dp_info capture", cname);
        }
      } else if (s == dpSel) {
        NSString *key = [NSString stringWithUTF8String:cname];
        if (!gOrigDpInfoGetterMap[key]) {
          IMP orig = method_setImplementation(cmlist[j], (IMP)hooked_dpInfoGetterCapture);
          gOrigDpInfoGetterMap[key] = [NSValue valueWithPointer:(void *)orig];
          alog(@"hooked -[%s dpInfo] for dpInfo capture", cname);
        }
      }
    }
    free(cmlist);
  }
  free(clist);

  // Hook +allocWithZone: and +alloc on DecryptDataConsumer metaclass so every new instance gets
  // an IDroidKbcState holding the just-captured dpInfo.
  Class meta = object_getClass((id)ddcCls);
  if (meta) {
    Method mawz = class_getInstanceMethod(meta, @selector(allocWithZone:));
    if (mawz) {
      gOrigDDCAllocWithZone = method_getImplementation(mawz);
      if (!class_addMethod(meta, @selector(allocWithZone:), (IMP)hooked_ddcAllocWithZone,
                           method_getTypeEncoding(mawz))) {
        gOrigDDCAllocWithZone = method_setImplementation(mawz, (IMP)hooked_ddcAllocWithZone);
      }
    }
    Method mall = class_getInstanceMethod(meta, @selector(alloc));
    if (mall) {
      gOrigDDCAlloc = method_getImplementation(mall);
      if (!class_addMethod(meta, @selector(alloc), (IMP)hooked_ddcAlloc,
                           method_getTypeEncoding(mall))) {
        gOrigDDCAlloc = method_setImplementation(mall, (IMP)hooked_ddcAlloc);
      }
    }
  }

  Method mc1 = class_getInstanceMethod(ddcCls, NSSelectorFromString(@"consumeData:withCompletionHandler:"));
  if (mc1) gOrigDDCConsume = method_setImplementation(mc1, (IMP)hooked_ddcConsume);
  Method mc2 = class_getInstanceMethod(ddcCls, NSSelectorFromString(@"consumeData:andWaitWithCompletionHandler:"));
  if (mc2) gOrigDDCConsumeWait = method_setImplementation(mc2, (IMP)hooked_ddcConsumeWait);
  Method mfin = class_getInstanceMethod(ddcCls, NSSelectorFromString(@"finishWithCompletionHandler:"));
  if (mfin) gOrigDDCFinish = method_setImplementation(mfin, (IMP)hooked_ddcFinish);
  Method mrst = class_getInstanceMethod(ddcCls, NSSelectorFromString(@"resetWithCompletionHandler:"));
  if (mrst) gOrigDDCReset = method_setImplementation(mrst, (IMP)hooked_ddcReset);
  Method mtrn = class_getInstanceMethod(ddcCls, NSSelectorFromString(@"truncateWithCompletionHandler:"));
  if (mtrn) gOrigDDCTruncate = method_setImplementation(mtrn, (IMP)hooked_ddcTruncate);

  alog(@"hooked DecryptDataConsumer (consume=%d consumeWait=%d finish=%d reset=%d truncate=%d)",
       (int)(mc1 != NULL), (int)(mc2 != NULL), (int)(mfin != NULL),
       (int)(mrst != NULL), (int)(mtrn != NULL));
}

// --- Strip SZExtractorOptionsUseFilesystemCompression (AFSC) ---
// ikernel does not support decmpfs/AFSC decompression and Linux caps xattr values at 64 KiB
// (E2BIG on AAAFSCStream's com.apple.ResourceFork writes). AppStore daemons unconditionally
// set SZExtractorOptionsUseFilesystemCompression = @YES; stripping it lets StreamingUnzipService
// extract files cleanly via normal plain-file writes.

typedef id (*idroid_ix_init5_fn)(__attribute__((ns_consumed)) id, SEL, id, uint64_t, id, uint64_t,
                                 uint64_t);
typedef id (*idroid_ix_init6_fn)(__attribute__((ns_consumed)) id, SEL, id, uint64_t, id, uint64_t,
                                 uint64_t, id);
typedef id (*idroid_sz_init_opts_err_fn)(__attribute__((ns_consumed)) id, SEL, id,
                                         NSError *__autoreleasing *);

static BOOL gHookedIXSZ = NO;
static BOOL gHookedSZExtractor = NO;
static IMP gOrigIXSeedSetSzOptions = NULL;
static idroid_ix_init5_fn gOrigIXInit5 = NULL;
static idroid_ix_init6_fn gOrigIXInit6 = NULL;
static IMP gOrigSZSetUp = NULL;
static idroid_sz_init_opts_err_fn gOrigSZInitOptsErr = NULL;

static id stripFSCompressionOption(id opts, const char *src) {
  if (![opts isKindOfClass:[NSDictionary class]]) return opts;
  NSDictionary *dict = (NSDictionary *)opts;
  id v = dict[@"SZExtractorOptionsUseFilesystemCompression"];
  if (!v || ([v respondsToSelector:@selector(boolValue)] && ![v boolValue])) return opts;
  NSMutableDictionary *m = [dict mutableCopy];
  [m removeObjectForKey:@"SZExtractorOptionsUseFilesystemCompression"];
  alog(@"stripped SZExtractorOptionsUseFilesystemCompression from %s (keys=%lu)",
       src ?: "?", (unsigned long)m.count);
  return [m copy];
}

static void hooked_ixSeedSetSzOptions(id self, SEL _cmd, id opts) {
  id cleanOpts = stripFSCompressionOption(opts, "IXPromisedStreamingZipTransferSeed.setSzOptions:");
  if (gOrigIXSeedSetSzOptions) {
    ((void (*)(id, SEL, id))gOrigIXSeedSetSzOptions)(self, _cmd, cleanOpts);
  }
}

__attribute__((ns_returns_retained))
static id hooked_ixInit5(__attribute__((ns_consumed)) id self, SEL _cmd, id name,
                         uint64_t client, id opts, uint64_t archiveSize, uint64_t diskSpace) {
  id cleanOpts = stripFSCompressionOption(opts, "IXPromisedStreamingZipTransfer.init5");
  return gOrigIXInit5
             ? gOrigIXInit5(self, _cmd, name, client, cleanOpts, archiveSize, diskSpace)
             : nil;
}

__attribute__((ns_returns_retained))
static id hooked_ixInit6(__attribute__((ns_consumed)) id self, SEL _cmd, id name,
                         uint64_t client, id opts, uint64_t archiveSize, uint64_t diskSpace,
                         id location) {
  id cleanOpts = stripFSCompressionOption(opts, "IXPromisedStreamingZipTransfer.init6");
  return gOrigIXInit6
             ? gOrigIXInit6(self, _cmd, name, client, cleanOpts, archiveSize, diskSpace, location)
             : nil;
}

static BOOL hooked_szSetUp(id self, SEL _cmd, id path, id opts, NSError *__autoreleasing *error) {
  id cleanOpts = stripFSCompressionOption(opts, "SZExtractor._setUpWithPath:options:error:");
  return gOrigSZSetUp
             ? ((BOOL (*)(id, SEL, id, id, NSError *__autoreleasing *))gOrigSZSetUp)(
                   self, _cmd, path, cleanOpts, error)
             : NO;
}

__attribute__((ns_returns_retained))
static id hooked_szInitOptsErr(__attribute__((ns_consumed)) id self, SEL _cmd, id opts,
                               NSError *__autoreleasing *error) {
  id cleanOpts = stripFSCompressionOption(opts, "SZExtractor.initWithOptions:error:");
  return gOrigSZInitOptsErr ? gOrigSZInitOptsErr(self, _cmd, cleanOpts, error) : nil;
}

static void installStreamingZipNoAFSCHooksIfPresent(void) {
  Class ixCls = NSClassFromString(@"IXPromisedStreamingZipTransfer");
  Class ixSeedCls = NSClassFromString(@"IXPromisedStreamingZipTransferSeed");
  if (ixCls || ixSeedCls) {
    [gLock lock];
    BOOL done = gHookedIXSZ;
    if (!done) gHookedIXSZ = YES;
    [gLock unlock];
    if (!done) {
      Method ms = ixSeedCls
                      ? class_getInstanceMethod(ixSeedCls, NSSelectorFromString(@"setSzOptions:"))
                      : NULL;
      if (ms) gOrigIXSeedSetSzOptions = method_setImplementation(ms, (IMP)hooked_ixSeedSetSzOptions);
      Method m5 = ixCls ? class_getInstanceMethod(
                              ixCls,
                              NSSelectorFromString(
                                  @"initWithName:client:streamingZipOptions:archiveSize:diskSpaceNeeded:"))
                        : NULL;
      if (m5) gOrigIXInit5 = (idroid_ix_init5_fn)method_setImplementation(m5, (IMP)hooked_ixInit5);
      Method m6 = ixCls ? class_getInstanceMethod(
                              ixCls,
                              NSSelectorFromString(
                                  @"initWithName:client:streamingZipOptions:archiveSize:diskSpaceNeeded:location:"))
                        : NULL;
      if (m6) gOrigIXInit6 = (idroid_ix_init6_fn)method_setImplementation(m6, (IMP)hooked_ixInit6);
      alog(@"hooked IXPromisedStreamingZipTransfer AFSC strip (seed=%d init5=%d init6=%d)",
           (int)(ms != NULL), (int)(m5 != NULL), (int)(m6 != NULL));
    }
  }

  Class szCls = NSClassFromString(@"SZExtractor");
  if (szCls) {
    [gLock lock];
    BOOL done = gHookedSZExtractor;
    if (!done) gHookedSZExtractor = YES;
    [gLock unlock];
    if (!done) {
      Method msu = class_getInstanceMethod(szCls, NSSelectorFromString(@"_setUpWithPath:options:error:"));
      if (msu) gOrigSZSetUp = method_setImplementation(msu, (IMP)hooked_szSetUp);
      Method mio = class_getInstanceMethod(szCls, NSSelectorFromString(@"initWithOptions:error:"));
      if (mio) {
        gOrigSZInitOptsErr =
            (idroid_sz_init_opts_err_fn)method_setImplementation(mio, (IMP)hooked_szInitOptsErr);
      }
      alog(@"hooked SZExtractor AFSC strip (setup=%d initOptsErr=%d)",
           (int)(msu != NULL), (int)(mio != NULL));
    }
  }
}

static void installAMSHooksIfPresent(void) {
  Class akDev = NSClassFromString(@"AKDevice");
  Class akNat = NSClassFromString(@"AKNativeAnisetteService");
  if (akDev || akNat) {
    [gLock lock];
    BOOL doneB = gHookedBAAExempt;
    if (!doneB) gHookedBAAExempt = YES;
    [gLock unlock];
    if (!doneB) {
      if (akDev) {
        Method mb = class_getInstanceMethod(akDev, NSSelectorFromString(@"isStrongDeviceIdentitySupported"));
        if (mb) {
          method_setImplementation(mb, (IMP)hooked_returnNO);
          alog(@"hooked -[AKDevice isStrongDeviceIdentitySupported] -> NO");
        }
      }
      if (akNat) {
        Method me = class_getInstanceMethod(akNat, NSSelectorFromString(@"_isProcessExemptedFromVMBAA"));
        if (me) {
          method_setImplementation(me, (IMP)hooked_returnYES);
          alog(@"hooked -[AKNativeAnisetteService _isProcessExemptedFromVMBAA] -> YES");
        }
      }
    }
  }

  Class amsAni = NSClassFromString(@"AMSAnisette");
  if (amsAni) {
    [gLock lock];
    BOOL doneA = gHookedAMSAnisette;
    if (!doneA) gHookedAMSAnisette = YES;
    [gLock unlock];
    if (!doneA) {
      // Hook ONLY _headersForRequest:account:type: (never short-circuit
      // headersForRequest:account:type:bag:) so AMS keeps bag checks and triggers
      // AMSAnisetteProvisionTask when authd returns 404 (empty dictionary).
      Method m2 = class_getClassMethod(amsAni, NSSelectorFromString(@"_headersForRequest:account:type:"));
      if (m2) {
        gOrigAMSAnisetteHeadersInternal = method_setImplementation(m2, (IMP)hooked_amsAnisetteHeadersInternal);
        alog(@"hooked +[AMSAnisette _headersForRequest:account:type:]");
      }
      Method mAct = class_getClassMethod(amsAni, NSSelectorFromString(@"_handleActionName:actionData:account:type:bag:"));
      if (mAct) {
        gOrigAMSAnisetteHandleAction = method_setImplementation(mAct, (IMP)hooked_amsAnisetteHandleAction);
        alog(@"hooked +[AMSAnisette _handleActionName:actionData:account:type:bag:]");
      }
      Method mResp = class_getClassMethod(amsAni, NSSelectorFromString(@"handleResponse:account:type:bag:"));
      if (mResp) {
        char *rt = method_copyReturnType(mResp);
        if (rt && (rt[0] == 'B' || rt[0] == 'c')) {
          gOrigAMSAnisetteHandleResp = method_setImplementation(mResp, (IMP)hooked_amsAnisetteHandleRespBool);
          alog(@"hooked +[AMSAnisette handleResponse:account:type:bag:] (BOOL)");
        } else if (rt && rt[0] == '@') {
          gOrigAMSAnisetteHandleResp = method_setImplementation(mResp, (IMP)hooked_amsAnisetteHandleRespObj);
          alog(@"hooked +[AMSAnisette handleResponse:account:type:bag:] (obj)");
        }
        free(rt);
      }
      Method mErase = class_getClassMethod(amsAni, NSSelectorFromString(@"_eraseProvisioningForType:account:"));
      if (mErase) {
        char *rt = method_copyReturnType(mErase);
        if (rt && rt[0] == '@') {
          gOrigAMSAnisetteErase = method_setImplementation(mErase, (IMP)hooked_amsAnisetteErase);
          alog(@"hooked +[AMSAnisette _eraseProvisioningForType:account:]");
        }
        free(rt);
      }
      Method mSync = class_getClassMethod(amsAni, NSSelectorFromString(@"_syncMachineWithActionData:type:account:bag:"));
      if (mSync) {
        char *rt = method_copyReturnType(mSync);
        if (rt && rt[0] == '@') {
          gOrigAMSAnisetteSync = method_setImplementation(mSync, (IMP)hooked_amsAnisetteSync);
          alog(@"hooked +[AMSAnisette _syncMachineWithActionData:type:account:bag:]");
        }
        free(rt);
      }
    }
  }
  Class amsMescal = NSClassFromString(@"AMSMescal");
  Class amsSession = NSClassFromString(@"AMSMescalSession");
  if (amsMescal || amsSession) {
    [gLock lock];
    BOOL doneM = gHookedAMSMescal;
    if (!doneM) gHookedAMSMescal = YES;
    [gLock unlock];
    if (!doneM) {
      if (amsMescal) {
        Method md = class_getClassMethod(amsMescal, NSSelectorFromString(@"signatureFromData:type:bag:error:"));
        if (md) {
          gOrigAMSMescalSignData = method_setImplementation(md, (IMP)hooked_amsMescalSignData);
        }
        Method mdp = class_getClassMethod(amsMescal, NSSelectorFromString(@"signaturePromiseFromData:type:bag:"));
        if (mdp) {
          gOrigAMSMescalSignDataProm = method_setImplementation(mdp, (IMP)hooked_amsMescalSignDataProm);
        }
        alog(@"hooked AMSMescal (sync=%d prom=%d relay=%d)",
             (int)(md != NULL), (int)(mdp != NULL), (int)(gMescalURL.length > 0));
      }
      if (amsSession) {
        Method s1 = class_getInstanceMethod(amsSession, NSSelectorFromString(@"signData:bag:"));
        if (s1) gOrigAMSMescalSessionSign = method_setImplementation(s1, (IMP)hooked_amsMescalSessionSign);
        Method s2 = class_getInstanceMethod(amsSession, NSSelectorFromString(@"signData:bag:error:"));
        if (s2) gOrigAMSMescalSessionSignErr = method_setImplementation(s2, (IMP)hooked_amsMescalSessionSignErr);
        Method p1 = class_getInstanceMethod(amsSession, NSSelectorFromString(@"primeSignatureForData:bag:"));
        if (p1) gOrigAMSMescalSessionPrime = method_setImplementation(p1, (IMP)hooked_amsMescalSessionPrime);
        Method p2 = class_getInstanceMethod(amsSession, NSSelectorFromString(@"primeSignatureForData:bag:error:"));
        if (p2) gOrigAMSMescalSessionPrimeErr = method_setImplementation(p2, (IMP)hooked_amsMescalSessionPrimeErr);
        Method v1 = class_getInstanceMethod(amsSession, NSSelectorFromString(@"verifyData:withSignature:bag:"));
        if (v1) gOrigAMSMescalSessionVerify = method_setImplementation(v1, (IMP)hooked_amsMescalSessionVerify);
        alog(@"hooked AMSMescalSession (sign=%d signErr=%d prime=%d verify=%d relay=%d)",
             (int)(s1 != NULL), (int)(s2 != NULL), (int)(p1 != NULL), (int)(v1 != NULL),
             (int)(gMescalURL.length > 0));
      }
    }
  }
  Class amsFP = NSClassFromString(@"AMSMescalFairPlay");
  if (amsFP && gMescalURL.length > 0) {
    [gLock lock];
    BOOL doneFP = gHookedAMSMescalFP;
    if (!doneFP) gHookedAMSMescalFP = YES;
    [gLock unlock];
    if (!doneFP) {
      Method fi = class_getInstanceMethod(amsFP, NSSelectorFromString(@"initWithMescalType:logKey:error:"));
      if (fi) gOrigFPInit = (idroid_fp_init_fn)method_setImplementation(fi, (IMP)hooked_fpInit);
      Method fc = class_getInstanceMethod(amsFP, NSSelectorFromString(@"isComplete"));
      if (fc) gOrigFPIsComplete = method_setImplementation(fc, (IMP)hooked_fpIsComplete);
      Method fs = class_getInstanceMethod(amsFP, NSSelectorFromString(@"signData:error:"));
      if (fs) gOrigFPSign = method_setImplementation(fs, (IMP)hooked_fpSignData);
      Method fv = class_getInstanceMethod(amsFP, NSSelectorFromString(@"verifySignature:forData:error:"));
      if (fv) gOrigFPVerifySig = method_setImplementation(fv, (IMP)hooked_fpVerifySig);
      Method fp = class_getInstanceMethod(amsFP, NSSelectorFromString(@"verifyPrimeSignature:error:"));
      if (fp) gOrigFPVerifyPrime = method_setImplementation(fp, (IMP)hooked_fpVerifyPrime);
      alog(@"hooked AMSMescalFairPlay (init=%d complete=%d sign=%d verify=%d prime=%d)",
           (int)(fi != NULL), (int)(fc != NULL), (int)(fs != NULL),
           (int)(fv != NULL), (int)(fp != NULL));
    }
  }
  Class amsProv = NSClassFromString(@"AMSAnisetteProvisionTask");
  if (amsProv) {
    [gLock lock];
    BOOL doneP = gHookedAMSProvisionTask;
    if (!doneP) gHookedAMSProvisionTask = YES;
    [gLock unlock];
    if (!doneP) {
      Method p1 = class_getInstanceMethod(
          amsProv, NSSelectorFromString(@"_startProvisioningWithOutputSessionID:error:"));
      if (p1) {
        IMP orig = method_setImplementation(p1, (IMP)hooked_spStartProvisioning);
#if TARGET_OS_OSX
        gOrigAMSProvisionStart = orig;
#else
        (void)orig;
#endif
      }
      Method p2 = class_getInstanceMethod(
          amsProv, NSSelectorFromString(@"_processFinishProvisioningResult:sessionID:error:"));
      if (p2) {
        IMP orig = method_setImplementation(p2, (IMP)hooked_spFinishProvisioning);
#if TARGET_OS_OSX
        gOrigAMSProvisionFinish = orig;
#else
        (void)orig;
#endif
      }
      alog(@"hooked AMSAnisetteProvisionTask (start=%d finish=%d spRelay=%d)",
           (int)(p1 != NULL), (int)(p2 != NULL), (int)(gSpURL.length > 0));
    }
  }
  Class amsKeybag = NSClassFromString(@"AMSKeybag");
  if (amsKeybag) {
    [gLock lock];
    BOOL doneK = gHookedAMSKeybag;
    if (!doneK) gHookedAMSKeybag = YES;
    [gLock unlock];
    if (!doneK) {
      Method k1 = class_getInstanceMethod(
          amsKeybag, NSSelectorFromString(@"keybagSyncDataWithAccountID:transactionType:error:"));
      if (k1) gOrigAMSKeybagSync = method_setImplementation(k1, (IMP)hooked_amsKeybagSync);
      Method k2 = class_getInstanceMethod(
          amsKeybag, NSSelectorFromString(@"keybagSyncData:transactionType:outError:"));
      if (k2) gOrigAMSKeybagSyncLegacy = method_setImplementation(k2, (IMP)hooked_amsKeybagSyncLegacy);
      Method k3 = class_getInstanceMethod(
          amsKeybag, NSSelectorFromString(@"kybsyncData:transationType:error:"));
      if (k3) gOrigAMSKeybagKybSync = method_setImplementation(k3, (IMP)hooked_amsKeybagKybSync);
      Method i1 = class_getInstanceMethod(
          amsKeybag, NSSelectorFromString(@"importKeybagWithData:error:"));
      if (i1) gOrigAMSKeybagImport = method_setImplementation(i1, (IMP)hooked_amsKeybagImport);
      Method i2 = class_getInstanceMethod(
          amsKeybag, NSSelectorFromString(@"importKeybagData:outError:"));
      if (i2) gOrigAMSKeybagImportLegacy = method_setImplementation(i2, (IMP)hooked_amsKeybagImportLegacy);
      alog(@"hooked AMSKeybag (sync=%d leg=%d kyb=%d imp=%d impLeg=%d relay=%d)",
           (int)(k1 != NULL), (int)(k2 != NULL), (int)(k3 != NULL), (int)(i1 != NULL),
           (int)(i2 != NULL), (int)(resolveKbsyncURL().length > 0));
    }
  }
  Class fpCtx = NSClassFromString(@"AMSFairPlayContext");
  if (fpCtx) {
    [gLock lock];
    BOOL doneFP = gHookedAMSFairPlay;
    if (!doneFP) gHookedAMSFairPlay = YES;
    [gLock unlock];
    if (!doneFP) {
      Method mf = class_getInstanceMethod(fpCtx, NSSelectorFromString(@"fairplayContextIDWithError:"));
      if (mf) {
        gOrigAMSFairPlayContextID = method_setImplementation(mf, (IMP)hooked_amsFairPlayContextID);
        alog(@"hooked -[AMSFairPlayContext fairplayContextIDWithError:]");
      }
    }
  }
  Class ssDev = NSClassFromString(@"SSDevice");
  Class ssMach = NSClassFromString(@"SSMachineDataRequest");
  if (ssDev || ssMach) {
    [gLock lock];
    BOOL doneSS = gHookedSSCompat;
    if (!doneSS) gHookedSSCompat = YES;
    [gLock unlock];
    if (!doneSS) {
      if (ssDev) {
        Method md = class_getInstanceMethod(ssDev, NSSelectorFromString(@"_getDeviceType:error:"));
        if (md) gOrigSSDeviceType = method_setImplementation(md, (IMP)hooked_ssDeviceType);
      }
      if (ssMach) {
        Method ms1 = class_getInstanceMethod(ssMach, NSSelectorFromString(@"startWithCompletionBlock:"));
        if (ms1) method_setImplementation(ms1, (IMP)hooked_ssMachStart);
        Method ms2 = class_getInstanceMethod(ssMach, NSSelectorFromString(@"startWithDetailedCompletionBlock:"));
        if (ms2) method_setImplementation(ms2, (IMP)hooked_ssMachDetail);
      }
      alog(@"hooked SSCompat (dev=%d mach=%d)", (int)(ssDev != nil), (int)(ssMach != nil));
    }
  }
  if ([gProcName isEqualToString:@"appstored"]) {
    [gLock lock];
    BOOL doneFM = gHookedNSFMGuard;
    if (!doneFM) gHookedNSFMGuard = YES;
    [gLock unlock];
    if (!doneFM) {
      Method mfm = class_getInstanceMethod([NSFileManager class], @selector(fileSystemRepresentationWithPath:));
      if (mfm) {
        gOrigFileSystemRep = (const char *(*)(id, SEL, NSString *))method_setImplementation(mfm, (IMP)hooked_fsRepGuard);
        alog(@"hooked -[NSFileManager fileSystemRepresentationWithPath:] guard");
      }
    }
  }
  Class ssvSap = NSClassFromString(@"SSVFairPlaySAPSession");
  if (ssvSap) {
    [gLock lock];
    BOOL doneS = gHookedSSVFairy;
    if (!doneS) gHookedSSVFairy = YES;
    [gLock unlock];
    if (!doneS) {
      Method s1 = class_getInstanceMethod(ssvSap, NSSelectorFromString(@"signatureWithData:error:"));
      if (s1) gOrigSSVSapSign = method_setImplementation(s1, (IMP)hooked_ssvSapSign);
      Method v1 = class_getInstanceMethod(ssvSap, NSSelectorFromString(@"verifyData:withSignature:error:"));
      if (v1) gOrigSSVSapVerify = method_setImplementation(v1, (IMP)hooked_ssvSapVerify);
      alog(@"hooked SSVFairPlaySAPSession (sign=%d verify=%d)", (int)(s1 != NULL), (int)(v1 != NULL));
    }
  }
#if !TARGET_OS_OSX
  if ([gProcName isEqualToString:@"appstored"]) {
    [gLock lock];
    BOOL doneV = gHookedStoreVariantB;
    if (!doneV) gHookedStoreVariantB = YES;
    [gLock unlock];
    if (!doneV) {
      Class dlCls = NSClassFromString(@"AppInstallDownloadTask");
      Class inCls = NSClassFromString(@"AppInstallInstallTask");
      if (!gVariantSinfLock) gVariantSinfLock = [[NSLock alloc] init];
      if (!gVariantSinfCache) gVariantSinfCache = [NSMutableDictionary dictionary];
      alog(@"appstored VariantB probe: dl=%d in=%d", (int)(dlCls != nil), (int)(inCls != nil));
    }
  }
  if ([gProcName isEqualToString:@"installd"] ||
      [gProcName isEqualToString:@"com.apple.MobileInstallationHelperService"]) {
    [gLock lock];
    BOOL doneI = gHookedInstalld;
    if (!doneI) gHookedInstalld = YES;
    [gLock unlock];
    if (!doneI) {
      Class miBundle = NSClassFromString(@"MIInstallableBundle") ?: NSClassFromString(@"MIExecutableBundle");
      Method ms = miBundle ? class_getInstanceMethod(miBundle, NSSelectorFromString(@"validateSinfWithError:")) : NULL;
      if (ms) {
        gOrigMIValidateSinf = method_setImplementation(ms, (IMP)hooked_miValidateSinf);
        alog(@"hooked -[%s validateSinfWithError:]", class_getName(miBundle));
      }
      Class miFM = NSClassFromString(@"MIFileManager");
      Method mc = miFM ? class_getInstanceMethod(miFM, NSSelectorFromString(@"copyItemAtURL:toURL:alwaysClone:error:")) : NULL;
      if (mc) {
        gOrigMICopyItem = method_setImplementation(mc, (IMP)hooked_miCopyItemNoClone);
        alog(@"hooked -[MIFileManager copyItemAtURL:toURL:alwaysClone:error:]");
      }
    }
  }
#endif
  Class amsDec = NSClassFromString(@"AMSURLResponseDecoder");
  Class amsAuth = NSClassFromString(@"AMSAuthenticateTask");
  if (amsDec || amsAuth) {
    [gLock lock];
    BOOL doneD = gHookedAMSDebug;
    if (!doneD) gHookedAMSDebug = YES;
    [gLock unlock];
    if (!doneD) {
      if (amsDec) {
        Method dm = class_getInstanceMethod(amsDec, NSSelectorFromString(@"resultFromResult:error:"));
        if (dm) gOrigAMSRespDecode = method_setImplementation(dm, (IMP)hooked_amsRespDecode);
      }
      if (amsAuth) {
        Method am = class_getInstanceMethod(amsAuth, NSSelectorFromString(@"_sanitizeError:"));
        if (am) gOrigAMSAuthSanitizeErr = method_setImplementation(am, (IMP)hooked_amsAuthSanitizeErr);
      }
      alog(@"hooked AMSDebug (dec=%d auth=%d)",
           (int)(gOrigAMSRespDecode != NULL), (int)(gOrigAMSAuthSanitizeErr != NULL));
    }
  }
  installDecryptDataConsumerHooksIfPresent();
  installStreamingZipNoAFSCHooksIfPresent();
}

__attribute__((constructor))
static void idroid_anisette_init(void) {
  @autoreleasepool {
    gProcName = [[NSProcessInfo processInfo].processName copy] ?: @"?";
    Class nativeCls = NSClassFromString(@"AKNativeAnisetteService");
    gIsProvider = (nativeCls != nil);

    loadConfig();
    if (!gEnabled) return;

    gLock = [[NSLock alloc] init];
    gFairPlayLock = [[NSRecursiveLock alloc] init];
    gEraseLock = [[NSLock alloc] init];
    gLastEraseAt = [NSMutableDictionary dictionary];
    gSpLock = [[NSLock alloc] init];
    gSpSessions = [NSMutableDictionary dictionary];
    gRespLock = [[NSLock alloc] init];
    gTaskBodies = [NSMutableDictionary dictionary];
    gTaskStatus = [NSMutableDictionary dictionary];
    gTaskURLs = [NSMutableDictionary dictionary];
    gHookedDelegates = [NSMutableSet set];
    gOrigDelRespMap = [NSMutableDictionary dictionary];
    gOrigDelDataMap = [NSMutableDictionary dictionary];
    gOrigDelCompMap = [NSMutableDictionary dictionary];
    gOrigDelChalMap = [NSMutableDictionary dictionary];
    gOrigDelTaskChalMap = [NSMutableDictionary dictionary];

    Class sessCls = [NSURLSession class];
    if (gIsProvider) {
      NSURLSession *internal = getInternalSession();
      if (internal) sessCls = [internal class];

      // Ensure non-secret client alignment metadata is published immediately for client processes.
      NSDictionary *existing = loadPersistedV3State();
      if (existing) writePublicMetaFromState(existing);

      alog(@"idroid-anisette loaded in %@ (provider) server=%@", gProcName, gServerURL);

      replaceMethodIfPresent(nativeCls, "fetchAnisetteDataAndProvisionIfNecessary:withCompletion:",
                             (IMP)hooked_fetchAnisette);
      replaceMethodIfPresent(nativeCls, "legacyAnisetteDataForDSID:withCompletion:",
                             (IMP)hooked_legacyAnisette);
      replaceMethodIfPresent(nativeCls, "_tq_anisetteDataForDSID:withError:",
                             (IMP)hooked_tqAnisetteForDSID);
      replaceMethodIfPresent(nativeCls, "_tq_anisetteDataWithRoutingInfoForLastKnownDSIDWithError:",
                             (IMP)hooked_tqAnisetteLastDSID);
      replaceMethodIfPresent(nativeCls, "provisionAnisetteWithCompletion:",
                             (IMP)hooked_provisionAnisette);
      replaceMethodIfPresent(nativeCls, "syncAnisetteWithSIMData:completion:",
                             (IMP)hooked_syncAnisette);
      replaceMethodIfPresent(nativeCls, "eraseAnisetteWithCompletion:",
                             (IMP)hooked_eraseAnisette);

      Class pushCls = NSClassFromString(@"AKAppleIDPushHelperService");
      if (pushCls) {
        replaceMethodIfPresent(pushCls, "publicAPSTokenString", (IMP)hooked_publicAPSTokenString);
      }
    } else {
      NSURLSession *shared = [NSURLSession sharedSession];
      if (shared) sessCls = [shared class];
      alog(@"idroid-anisette loaded in %@ (client)", gProcName);
      if ([gProcName isEqualToString:@"Preferences"]) {
        Class c1 = NSClassFromString(@"PSUIPrefsListController");
        Class c2 = NSClassFromString(@"PrefsListController");
        Class c3 = NSClassFromString(@"PSGGeneralController");
        Class psSpec = NSClassFromString(@"PSSpecifier");
        BOOL hasLibPrefs = psSpec && [psSpec respondsToSelector:NSSelectorFromString(@"environmentPassesPreferenceLoaderFilter:")];
        SEL specSel = NSSelectorFromString(@"specifiers");
        Method mg = c3 ? class_getInstanceMethod(c3, specSel) : NULL;
        Dl_info dli = {};
        if (mg) dladdr((void *)method_getImplementation(mg), &dli);
        alog(@"prefs diag: PSUI=%d PrefsList=%d PSGGeneral=%d libprefs=%d specImp=%s",
             c1 != nil, c2 != nil, c3 != nil, hasLibPrefs, dli.dli_fname ?: "(null)");
        if (mg) {
          gOrigGeneralSpecifiers = method_setImplementation(mg, (IMP)hooked_generalSpecifiers);
        }
      }
    }

    // NSURLSession is a class cluster (__NSURLSessionLocal); swizzle the concrete class.
    Method m1 = class_getInstanceMethod(sessCls, @selector(dataTaskWithRequest:completionHandler:));
    if (m1) gOrigDataTaskWithReqComp = method_setImplementation(m1, (IMP)hooked_dataTaskWithReqComp);
    Method m2 = class_getInstanceMethod(sessCls, @selector(dataTaskWithRequest:));
    if (m2) gOrigDataTaskWithReq = method_setImplementation(m2, (IMP)hooked_dataTaskWithReq);
    Method m3 = class_getInstanceMethod(sessCls, @selector(uploadTaskWithRequest:fromData:));
    if (m3) gOrigUploadTaskWithReqData = method_setImplementation(m3, (IMP)hooked_uploadTaskWithReqData);
    Method m4 = class_getInstanceMethod(sessCls, @selector(uploadTaskWithRequest:fromData:completionHandler:));
    if (m4) gOrigUploadTaskWithReqDataComp = method_setImplementation(m4, (IMP)hooked_uploadTaskWithReqDataComp);

    Class akUrlSess = NSClassFromString(@"AKURLSession");
    if (akUrlSess) {
      hookDelegateClassIfNeeded(akUrlSess);
      Method mb = class_getInstanceMethod(
          akUrlSess, @selector(beginDataTaskWithRequest:completionHandler:));
      if (mb) gOrigBeginDataTask = method_setImplementation(mb, (IMP)hooked_beginDataTask);
      Method mba = class_getInstanceMethod(
          akUrlSess,
          @selector(beginAuthenticationDataTaskWithRequest:serviceErrorHandler:completionHandler:));
      if (mba) gOrigBeginAuthDataTask = method_setImplementation(mba, (IMP)hooked_beginAuthDataTask);
    }

    Class wkCls = NSClassFromString(@"WKWebView");
    if (wkCls) {
      Method mwk = class_getInstanceMethod(wkCls, @selector(loadRequest:));
      if (mwk) gOrigWKLoadRequest = method_setImplementation(mwk, (IMP)hooked_wkLoadRequest);
    }

    Class rldCls = NSClassFromString(@"AKAppleIDServerResourceLoadDelegate");
    if (rldCls) {
      Method ms = class_getInstanceMethod(rldCls, @selector(signRequestWithCommonHeaders:));
      if (ms) {
        gOrigSignCommonHeaders = method_setImplementation(ms, (IMP)hooked_signCommonHeaders);
        alog(@"hooked -[AKAppleIDServerResourceLoadDelegate signRequestWithCommonHeaders:]");
      }
    }

    installAppleIDSessionHooksIfPresent();
    installDeviceProvisioningHooksIfPresent();
    installAbsintheHooksIfPresent();
    installAMSHooksIfPresent();
    (void)[[NSNotificationCenter defaultCenter]
        addObserverForName:NSBundleDidLoadNotification
                    object:nil
                     queue:nil
                usingBlock:^(NSNotification *note) {
                  (void)note;
                  installAppleIDSessionHooksIfPresent();
                  installDeviceProvisioningHooksIfPresent();
                  installAbsintheHooksIfPresent();
                  installAMSHooksIfPresent();
                }];
  }
}

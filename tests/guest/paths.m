// SPDX-License-Identifier: GPL-3.0-or-later

// Prints every way a guest can learn a path, to catch host paths leaking in.
#import <Foundation/Foundation.h>
#include <fcntl.h>
#include <fts.h>
#include <stdlib.h>
#include <sys/attr.h>
#include <sys/param.h>
#include <unistd.h>

int main(int argc, char** argv) {
  const char* d = argc > 1 ? argv[1] : "/System/Library/HIDPlugins";
  char buf[MAXPATHLEN];
  printf("realpath %s\n", realpath(d, buf));
  int fd = open(d, O_RDONLY);
  if (fcntl(fd, F_GETPATH, buf) == 0) printf("F_GETPATH %s\n", buf);
  struct attrlist al = {ATTR_BIT_MAP_COUNT, 0, ATTR_CMN_FULLPATH};
  struct { uint32_t len; attrreference_t ref; char path[MAXPATHLEN]; } __attribute__((packed)) out;
  if (getattrlist(d, &al, &out, sizeof out, 0) == 0) printf("FULLPATH %s\n", (char*)&out.ref + out.ref.attr_dataoffset);
  char* paths[] = {(char*)d, NULL};
  FTS* f = fts_open(paths, FTS_PHYSICAL, NULL);
  FTSENT* e;
  int n = 0;
  while ((e = fts_read(f)) && n++ < 4) printf("fts %s\n", e->fts_path);
  @autoreleasepool {
    NSArray* a = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:@(d) error:nil];
    printf("NSFileManager %lu first %s\n", (unsigned long)a.count, [[a firstObject] UTF8String]);
    NSURL* u = [NSURL fileURLWithPath:@(d)];
    NSError* err = nil;
    NSArray* b = [[NSFileManager defaultManager] contentsOfDirectoryAtURL:u includingPropertiesForKeys:nil options:0 error:&err];
    printf("URL first %s err %s\n", [[[b firstObject] path] UTF8String], err.description.UTF8String);
    NSBundle* bun = [NSBundle bundleWithPath:[@(d) stringByAppendingPathComponent:[a firstObject]]];
    printf("bundle %s\n", bun.bundlePath.UTF8String);
  }
  return 0;
}

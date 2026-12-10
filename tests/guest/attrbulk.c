// SPDX-License-Identifier: GPL-3.0-or-later

// Dumps getattrlistbulk records for a directory with fts's attribute set, and walks it
// with fts: compare the output with the same program on macOS.
#include <fcntl.h>
#include <fts.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char** argv) {
  const char* dir = argc > 1 ? argv[1] : "/tmp/attrbulk";
  mkdir(dir, 0755);
  char p[512];
  snprintf(p, sizeof p, "%s/file", dir);
  int f = open(p, O_CREAT | O_WRONLY, 0644);
  write(f, "hello", 5);
  close(f);
  snprintf(p, sizeof p, "%s/sub", dir);
  mkdir(p, 0755);

  struct attrlist al = {0};
  al.bitmapcount = ATTR_BIT_MAP_COUNT;
  al.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_DEVID | ATTR_CMN_OBJTYPE |
                  ATTR_CMN_CRTIME | ATTR_CMN_MODTIME | ATTR_CMN_CHGTIME | ATTR_CMN_ACCTIME |
                  ATTR_CMN_OWNERID | ATTR_CMN_GRPID | ATTR_CMN_ACCESSMASK | ATTR_CMN_FLAGS |
                  ATTR_CMN_FILEID;
  al.fileattr = ATTR_FILE_LINKCOUNT | ATTR_FILE_ALLOCSIZE | ATTR_FILE_IOBLOCKSIZE |
                ATTR_FILE_DEVTYPE | ATTR_FILE_DATALENGTH;
  int d = open(dir, O_RDONLY | O_DIRECTORY);
  static unsigned char buf[32768];
  int n = getattrlistbulk(d, &al, buf, sizeof buf, 0);
  printf("entries %d\n", n);
  unsigned char* r = buf;
  for (int i = 0; i < n; ++i) {
    unsigned len;
    memcpy(&len, r, 4);
    attribute_set_t set;
    memcpy(&set, r + 4, sizeof set);
    attrreference_t name;
    memcpy(&name, r + 24, sizeof name);
    printf("rec %d len %u set c=%#x v=%#x d=%#x f=%#x k=%#x name off %d len %u '%s'\n", i, len,
           set.commonattr, set.volattr, set.dirattr, set.fileattr, set.forkattr,
           name.attr_dataoffset, name.attr_length, (char*)(r + 24 + name.attr_dataoffset));
    for (unsigned k = 0; k < len; ++k) printf("%02x%s", r[k], (k % 32 == 31) ? "\n" : " ");
    printf("\n");
    r += len;
  }
  close(d);
  char* paths[] = {(char*)dir, NULL};
  FTS* fts = fts_open(paths, FTS_PHYSICAL, NULL);
  FTSENT* e;
  while ((e = fts_read(fts))) printf("fts %d %s\n", e->fts_info, e->fts_path);
  fts_close(fts);
  return 0;
}

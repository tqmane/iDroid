// SPDX-License-Identifier: GPL-3.0-or-later

// A directory with more entries than one getattrlistbulk buffer holds: every record must
// lie inside the buffer, every name must come back once, and fts (removefile) must be
// able to walk and delete it.
#include <fcntl.h>
#include <fts.h>
#include <removefile.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
  const char* dir = "/tmp/bigdir";
  enum { kFiles = 700 };
  removefile(dir, NULL, REMOVEFILE_RECURSIVE);
  mkdir(dir, 0755);
  char p[512];
  for (int i = 0; i < kFiles; ++i) {
    snprintf(p, sizeof p, "%s/entry-with-a-rather-long-name-%04d.lproj", dir, i);
    if (i % 3 == 0) mkdir(p, 0755); else close(open(p, O_CREAT | O_WRONLY, 0644));
  }
  struct attrlist al = {0};
  al.bitmapcount = ATTR_BIT_MAP_COUNT;
  al.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_OBJTYPE | ATTR_CMN_FILEID;
  int d = open(dir, O_RDONLY | O_DIRECTORY);
  static unsigned char buf[8192];
  static char seen[kFiles];
  int total = 0, calls = 0, bad = 0, n;
  while ((n = getattrlistbulk(d, &al, buf, sizeof buf, 0)) > 0) {
    ++calls;
    unsigned char* r = buf;
    for (int i = 0; i < n; ++i) {
      unsigned len;
      memcpy(&len, r, 4);
      attrreference_t name;
      memcpy(&name, r + 4 + sizeof(attribute_set_t), sizeof name);
      const char* nm = (const char*)r + 4 + sizeof(attribute_set_t) + name.attr_dataoffset;
      if (r + len > buf + sizeof buf || (const unsigned char*)nm + name.attr_length > buf + sizeof buf) { ++bad; break; }
      int idx = atoi(nm + strlen("entry-with-a-rather-long-name-"));
      if (idx >= 0 && idx < kFiles) seen[idx]++;
      r += len;
      ++total;
    }
  }
  close(d);
  int once = 0;
  for (int i = 0; i < kFiles; ++i) once += seen[i] == 1;
  printf("bulk: %d entries in %d calls, %d seen exactly once, %d records outside the buffer\n", total, calls, once, bad);

  char* paths[] = {(char*)dir, NULL};
  FTS* f = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
  int walked = 0;
  for (FTSENT* e; (e = fts_read(f));)
    if (e->fts_info == FTS_F || e->fts_info == FTS_D) ++walked;
  fts_close(f);
  printf("fts: %d of %d\n", walked, kFiles + 1);
  int rr = removefile(dir, NULL, REMOVEFILE_RECURSIVE);
  printf("removefile: %d, directory %s\n", rr, access(dir, F_OK) == 0 ? "still there" : "gone");
  printf(total == kFiles && once == kFiles && !bad && walked == kFiles + 1 && rr == 0 ? "done\n" : "FAILED\n");
  return 0;
}

// SPDX-License-Identifier: GPL-3.0-or-later

// CFURL's getattrlist for a directory (common 0xd03fde0d, dir 0x5, file 0x1, options 0x25):
// dump the reply to compare with macOS.
#include <stdio.h>
#include <string.h>
#include <sys/attr.h>
#include <unistd.h>
int main(int argc, char** argv) {
  struct attrlist al = {ATTR_BIT_MAP_COUNT, 0, 0xd03fde0d, 0, 0x5, 0x1, 0};
  unsigned char buf[962];
  memset(buf, 0xee, sizeof buf);
  int r = getattrlist(argc > 1 ? argv[1] : "/usr", &al, buf, sizeof buf, 0x25);
  unsigned len; memcpy(&len, buf, 4);
  printf("r %d len %u\n", r, len);
  for (unsigned i = 0; i < len && i < 256; ++i) printf("%02x%s", buf[i], i % 32 == 31 ? "\n" : " ");
  printf("\n");
  return 0;
}

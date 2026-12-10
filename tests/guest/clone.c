// SPDX-License-Identifier: GPL-3.0-or-later

// clonefile of a file and of a directory tree (how the system apps are installed), and
// the extended stat.
#include <fcntl.h>
#include <removefile.h>
#include <stdio.h>
#include <string.h>
#include <sys/clonefile.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
  removefile("/tmp/clone-test", NULL, REMOVEFILE_RECURSIVE);
  int bad = 0;
  mkdir("/tmp/clone-test", 0755);
  mkdir("/tmp/clone-test/src", 0750);
  mkdir("/tmp/clone-test/src/sub", 0700);
  int f = open("/tmp/clone-test/src/sub/file", O_CREAT | O_WRONLY, 0640);
  static char data[300000];
  memset(data, 'x', sizeof data);
  write(f, data, sizeof data);
  close(f);
  symlink("sub/file", "/tmp/clone-test/src/link");

  int r = clonefile("/tmp/clone-test/src", "/tmp/clone-test/dst", 0);
  struct stat a, b;
  stat("/tmp/clone-test/src/sub/file", &a);
  int rs = stat("/tmp/clone-test/dst/sub/file", &b);
  char target[64] = {0};
  readlink("/tmp/clone-test/dst/link", target, sizeof target - 1);
  struct stat ds, dd;
  stat("/tmp/clone-test/src/sub", &ds);
  stat("/tmp/clone-test/dst/sub", &dd);
  printf("tree: %d; file %d size %lld mode %o; link -> %s; dir mode %o\n", r, rs, (long long)b.st_size, b.st_mode & 0777,
         target, dd.st_mode & 0777);
  bad += r || rs || b.st_size != a.st_size || (b.st_mode & 0777) != 0640 || strcmp(target, "sub/file") ||
         (dd.st_mode & 0777) != 0700;

  r = clonefile("/tmp/clone-test/src", "/tmp/clone-test/dst", 0);
  printf("onto an existing name: %d (%s)\n", r, r ? "refused" : "accepted");
  bad += r == 0;

  int fd = open("/tmp/clone-test/src/sub/file", O_RDONLY);
  r = fclonefileat(fd, AT_FDCWD, "/tmp/clone-test/copy", 0);
  rs = stat("/tmp/clone-test/copy", &b);
  printf("by descriptor: %d; size %lld\n", r, (long long)b.st_size);
  bad += r || rs || b.st_size != a.st_size;
  close(fd);

  printf(bad ? "FAILED\n" : "done\n");
  return 0;
}

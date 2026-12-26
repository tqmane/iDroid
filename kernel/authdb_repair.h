// SPDX-License-Identifier: GPL-3.0-or-later

// Detects and removes macOS auth.db files corrupted by early host-fd contamination so authd
// rebuilds a valid SQLite database from /System/Library/Security/authorization.plist.
#pragma once

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <string>

namespace idroid::authdb {

inline bool is_corrupt_sqlite_file(const char* path) {
  if (!path || !path[0]) return false;
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st{};
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(fd);
    return false;
  }
  static constexpr char kMagic[16] = {'S', 'Q', 'L', 'i', 't', 'e', ' ', 'f',
                                      'o', 'r', 'm', 'a', 't', ' ', '3', '\0'};
  char hdr[16];
  size_t got = 0;
  while (got < sizeof hdr) {
    ssize_t n = read(fd, hdr + got, sizeof hdr - got);
    if (n < 0) {
      if (errno == EINTR) continue;
      close(fd);
      return false;
    }
    if (n == 0) break;
    got += static_cast<size_t>(n);
  }
  close(fd);
  return got < sizeof hdr || memcmp(hdr, kMagic, sizeof hdr) != 0;
}

inline bool repair_corrupt_auth_db(const char* root) {
  if (!root || !root[0]) return false;
  std::string base(root);
  while (base.size() > 1 && base.back() == '/') base.pop_back();
  base += "/private/var/db/auth.db";
  if (!is_corrupt_sqlite_file(base.c_str())) return false;
  const std::string wal = base + "-wal";
  const std::string shm = base + "-shm";
  unlink(base.c_str());
  unlink(wal.c_str());
  unlink(shm.c_str());
  return true;
}

}  // namespace idroid::authdb

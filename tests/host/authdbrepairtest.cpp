// SPDX-License-Identifier: GPL-3.0-or-later

// Host test for kernel/authdb_repair.h: detects corrupt auth.db headers while leaving valid
// or absent SQLite databases untouched.
//   scripts/test-host.sh
#include <sys/stat.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "../../kernel/authdb_repair.h"

static int failures;

static void check(bool ok, const char* what) {
  printf("%s %s\n", ok ? "ok" : "FAIL", what);
  if (!ok) ++failures;
}

static bool write_file(const std::string& path, const char* data, size_t len) {
  int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0) return false;
  size_t off = 0;
  while (off < len) {
    ssize_t n = write(fd, data + off, len - off);
    if (n <= 0) {
      close(fd);
      return false;
    }
    off += static_cast<size_t>(n);
  }
  return close(fd) == 0;
}

static bool exists(const std::string& path) {
  struct stat st{};
  return stat(path.c_str(), &st) == 0;
}

static void mkdir_p(const std::string& dir) {
  std::string cur;
  for (size_t i = 0; i < dir.size(); ++i) {
    cur.push_back(dir[i]);
    if (dir[i] == '/' && cur.size() > 1) mkdir(cur.c_str(), 0700);
  }
  mkdir(dir.c_str(), 0700);
}

int main() {
  char tmpl[] = "/tmp/authdbrepairtest.XXXXXX";
  char alt_tmpl[] = "/data/local/tmp/authdbrepairtest.XXXXXX";
  char* root = mkdtemp(tmpl);
  if (!root) root = mkdtemp(alt_tmpl);
  if (!root) {
    fprintf(stderr, "mkdtemp failed\n");
    return 1;
  }
  const std::string db_dir = std::string(root) + "/private/var/db";
  const std::string db = db_dir + "/auth.db";
  const std::string wal = db + "-wal";
  const std::string shm = db + "-shm";
  mkdir_p(db_dir);

  // 1. Missing file returns false.
  check(!idroid::authdb::is_corrupt_sqlite_file(db.c_str()), "missing auth.db is not corrupt");
  check(!idroid::authdb::repair_corrupt_auth_db(root), "missing auth.db is not repaired");

  // 2. Valid SQLite header is untouched.
  static constexpr char kValid[32] = "SQLite format 3\0valid-payload!!";
  check(write_file(db, kValid, sizeof kValid), "write valid auth.db");
  check(write_file(wal, "wal", 3) && write_file(shm, "shm", 3), "write valid wal/shm");
  check(!idroid::authdb::is_corrupt_sqlite_file(db.c_str()), "valid SQLite header is not corrupt");
  check(!idroid::authdb::repair_corrupt_auth_db(root), "valid auth.db is left untouched");
  check(exists(db) && exists(wal) && exists(shm), "valid auth.db, wal, and shm remain");

  // 3. Corrupted by bionic atrace text removes auth.db, -wal, and -shm.
  static constexpr char kCorrupt[] = "B|29051|pthread_createE|B|29051|Contending for pthread mutexE|";
  check(write_file(db, kCorrupt, sizeof kCorrupt - 1), "write atrace-corrupt auth.db");
  check(idroid::authdb::is_corrupt_sqlite_file(db.c_str()), "atrace-corrupt auth.db is detected");
  check(idroid::authdb::repair_corrupt_auth_db(root), "atrace-corrupt auth.db is repaired");
  check(!exists(db) && !exists(wal) && !exists(shm), "corrupt auth.db, wal, and shm are removed");

  // 4. Empty (0-byte) auth.db is also repaired.
  check(write_file(db, "", 0), "write empty auth.db");
  check(idroid::authdb::is_corrupt_sqlite_file(db.c_str()), "empty auth.db is detected");
  check(idroid::authdb::repair_corrupt_auth_db(root), "empty auth.db is repaired");
  check(!exists(db), "empty auth.db is removed");

  // Clean up temp directory.
  rmdir(db_dir.c_str());
  rmdir((std::string(root) + "/private/var").c_str());
  rmdir((std::string(root) + "/private").c_str());
  rmdir(root);

  if (failures) {
    fprintf(stderr, "authdbrepairtest: %d failed\n", failures);
    return 1;
  }
  printf("authdbrepairtest: all ok\n");
  return 0;
}

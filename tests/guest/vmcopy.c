// SPDX-License-Identifier: GPL-3.0-or-later

// Check shared writes, snapshot isolation, and faults during multi-mapping copies.
#include <mach/mach.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

extern kern_return_t mach_vm_copy(vm_map_t, mach_vm_address_t, mach_vm_size_t, mach_vm_address_t);

static int check_copy(int fd, const void* src, size_t size, int split) {
  int private_flags = MAP_PRIVATE | MAP_ANON;
  void* dst = mmap(NULL, size, PROT_READ | PROT_WRITE, private_flags, -1, 0);
  if (dst == MAP_FAILED) return 1;
  size_t start = split ? size / 4 : 0;
  size_t shared_size = split ? size / 2 : size;
  void* shared = mmap((char*)dst + start, shared_size, PROT_READ | PROT_WRITE,
                      MAP_SHARED | MAP_FIXED, fd, 0);
  void* alias = mmap(NULL, shared_size, PROT_READ, MAP_SHARED, fd, 0);
  int bad = shared == MAP_FAILED || alias == MAP_FAILED;
  if (!bad) {
    kern_return_t kr = mach_vm_copy(mach_task_self(), (mach_vm_address_t)src,
                                   size, (mach_vm_address_t)dst);
    bad = kr != KERN_SUCCESS || memcmp(dst, src, size) ||
          memcmp(alias, (const char*)src + start, shared_size);
  }
  if (alias != MAP_FAILED) munmap(alias, shared_size);
  munmap(dst, size);
  return bad;
}

static int check_read_only(const void* src, size_t size) {
  char* dst = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  if (dst == MAP_FAILED) return 1;
  char* read_only = dst + size / 4;
  int bad = mprotect(read_only, size / 2, PROT_READ) != 0;
  if (!bad) {
    kern_return_t kr = mach_vm_copy(mach_task_self(), (mach_vm_address_t)src,
                                   size, (mach_vm_address_t)dst);
    bad = kr != KERN_PROTECTION_FAILURE;
    for (size_t i = 0; i < size && !bad; ++i) bad = dst[i] != 0;
  }
  munmap(dst, size);
  return bad;
}

static int check_unreadable_source(int fd, size_t size, int unmapped) {
  size_t quarter = size / 4;
  size_t half = size / 2;
  unsigned char* src = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
  unsigned char* dst = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  int bad = src == MAP_FAILED || dst == MAP_FAILED;
  if (!bad) {
    bad = mmap(dst + quarter, half, PROT_READ | PROT_WRITE,
               MAP_SHARED | MAP_FIXED, fd, 0) == MAP_FAILED;
  }
  if (!bad) {
    memset(src, 0x53, size);
    memset(dst, 0x6a, size);
    bad = (unmapped ? munmap(src + quarter, half) : mprotect(src + quarter, half, PROT_NONE)) != 0;
  }
  if (!bad) {
    kern_return_t kr = mach_vm_copy(mach_task_self(), (mach_vm_address_t)src,
                                   size, (mach_vm_address_t)dst);
    bad = kr != (unmapped ? KERN_INVALID_ADDRESS : KERN_PROTECTION_FAILURE);
    for (size_t i = 0; i < size && !bad; ++i) bad = dst[i] != 0x6a;
  }
  if (dst != MAP_FAILED) munmap(dst, size);
  if (src != MAP_FAILED) munmap(src, size);
  return bad;
}

static int check_source_eof(int fd, size_t size) {
  size_t half = size / 2;
  if (ftruncate(fd, half) != 0) return 1;
  unsigned char* src = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  unsigned char* dst = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  int bad = src == MAP_FAILED || dst == MAP_FAILED;
  if (!bad) {
    bad = mmap(dst + half, half, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, 0) == MAP_FAILED;
  }
  if (!bad) {
    memset(src, 0x53, half);
    memset(dst, 0x6a, size);
    bad = mach_vm_copy(mach_task_self(), (mach_vm_address_t)src, size,
                       (mach_vm_address_t)dst) != KERN_SUCCESS;
    for (size_t i = 0; i < half && !bad; ++i) bad = dst[i] != 0x53 || dst[half + i] != 0;
  }
  if (!bad) {
    // An inaccessible VMA after a readable file tail must still reject the whole copy.
    size_t quarter = size / 4;
    bad = mprotect(src + 3 * quarter, quarter, PROT_NONE) != 0;
    if (!bad) {
      memset(dst, 0x6a, size);
      kern_return_t kr = mach_vm_copy(mach_task_self(), (mach_vm_address_t)src,
                                     size, (mach_vm_address_t)dst);
      bad = kr != KERN_PROTECTION_FAILURE;
      for (size_t i = 0; i < size && !bad; ++i) bad = dst[i] != 0x6a;
    }
  }
  if (dst != MAP_FAILED) munmap(dst, size);
  if (src != MAP_FAILED) munmap(src, size);
  return bad;
}

static int check_shared_alias(int fd, size_t size) {
  size_t quarter = size / 4;
  unsigned char* src = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  unsigned char* dst = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  int bad = src == MAP_FAILED || dst == MAP_FAILED;
  if (!bad) {
    // The middle of dst aliases the last half of src, which the copy still needs to read.
    bad = mmap(dst + quarter, 2 * quarter, PROT_READ | PROT_WRITE,
               MAP_SHARED | MAP_FIXED, fd, 2 * quarter) == MAP_FAILED;
  }
  if (!bad) {
    for (size_t i = 0; i < 4; ++i) memset(src + i * quarter, i + 1, quarter);
    bad = mprotect(src + quarter, quarter, PROT_READ) != 0;
  }
  if (!bad) {
    bad = mach_vm_copy(mach_task_self(), (mach_vm_address_t)src, size,
                       (mach_vm_address_t)dst) != KERN_SUCCESS;
    for (size_t i = 0; i < size && !bad; ++i) bad = dst[i] != i / quarter + 1;
    for (size_t i = 2 * quarter; i < size && !bad; ++i) bad = src[i] != i / quarter;
  }
  if (dst != MAP_FAILED) munmap(dst, size);
  if (src != MAP_FAILED) munmap(src, size);
  return bad;
}

int main(void) {
  const size_t size = 256 * 1024;
  const int private_flags = MAP_PRIVATE | MAP_ANON;
  void* src = mmap(NULL, size, PROT_READ | PROT_WRITE, private_flags, -1, 0);
  if (src == MAP_FAILED) return 1;
  char file[] = "/tmp/idroid-vmcopy.XXXXXX";
  int fd = mkstemp(file);
  if (fd < 0) return 1;
  unlink(file);
  if (ftruncate(fd, size) < 0) return 1;

  memset(src, 0x53, size);
  int shared = check_copy(fd, src, size, 0);
  // Copy to a private destination so that ikernel can use its existing snapshot path.
  void* snapshot = mmap(NULL, size, PROT_READ | PROT_WRITE, private_flags, -1, 0);
  if (snapshot == MAP_FAILED || mach_vm_copy(mach_task_self(), (mach_vm_address_t)src,
                                             size, (mach_vm_address_t)snapshot)) return 1;
  memset(src, 0x6a, size);
  if (ftruncate(fd, 0) < 0 || ftruncate(fd, size) < 0) return 1;
  int split = check_copy(fd, snapshot, size, 1);
  int isolated = ((const unsigned char*)snapshot)[0] == 0x53;
  int read_only = check_read_only(snapshot, size);
  int alias = check_shared_alias(fd, size);
  int protected_source = check_unreadable_source(fd, size, 0);
  int unmapped_source = check_unreadable_source(fd, size, 1);
  int eof = check_source_eof(fd, size);
  close(fd);
  munmap(snapshot, size);
  munmap(src, size);
  printf("shared file: %s\nsplit destination: %s\nprivate snapshot isolated: %s\n"
         "read-only destination: %s\nshared alias: %s\nprotected source: %s\n"
         "unmapped source: %s\nsource past EOF: %s\n",
         shared ? "FAIL" : "ok", split ? "FAIL" : "ok", isolated ? "ok" : "FAIL",
         read_only ? "FAIL" : "ok", alias ? "FAIL" : "ok", protected_source ? "FAIL" : "ok",
         unmapped_source ? "FAIL" : "ok", eof ? "FAIL" : "ok");
  int bad = shared || split || !isolated || read_only || alias || protected_source || unmapped_source || eof;
  puts(bad ? "FAILED" : "done");
  return bad;
}

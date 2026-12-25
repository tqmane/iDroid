// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

// The guest's /dev/fsevents descriptors (kernel/bsd.cpp), kept header-only and apart from
// the arm64 trap layer and shm.h so tests/host/fseventsidtest.cpp and bsd_fs.cpp unit tests
// can compile against it standalone.
//
// Constants and wire record layout follow Darwin <sys/fsevents.h> and XNU xnu-12377.1.9
// bsd/vfs/vfs_fsevents.c (copy_out_kfse / fill_buff / fseventsf_ioctl).
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include "darwin.h"

struct stat;

namespace idroid::fsevents {

// Event types (<sys/fsevents.h>).
inline constexpr int32_t kCreateFile = 0;
inline constexpr int32_t kDelete = 1;
inline constexpr int32_t kStatChanged = 2;
inline constexpr int32_t kRename = 3;
inline constexpr int32_t kContentModified = 4;
inline constexpr int32_t kExchange = 5;
inline constexpr int32_t kFinderInfoChanged = 6;
inline constexpr int32_t kCreateDir = 7;
inline constexpr int32_t kChown = 8;
inline constexpr int32_t kXattrModified = 9;
inline constexpr int32_t kXattrRemoved = 10;
inline constexpr int32_t kClone = 14;
inline constexpr int32_t kMaxEvents = 16;
inline constexpr int32_t kEventsDropped = 999;

inline constexpr int32_t kTypeMask = 0x0fff;

// Actions in fsevent_clone_args.event_list.
inline constexpr uint8_t kIgnore = 0;
inline constexpr uint8_t kReport = 1;

// Argument tags in serialized event records (<sys/fsevents.h>).
inline constexpr uint16_t kArgString = 0x0002;
inline constexpr uint16_t kArgInt32 = 0x0004;
inline constexpr uint16_t kArgInt64 = 0x0005;
inline constexpr uint16_t kArgIno = 0x0007;
inline constexpr uint16_t kArgUid = 0x0008;
inline constexpr uint16_t kArgDev = 0x0009;
inline constexpr uint16_t kArgMode = 0x000a;
inline constexpr uint16_t kArgGid = 0x000b;
inline constexpr uint16_t kArgFinfo = 0x000c;
inline constexpr uint16_t kArgDone = 0xb33f;

// ioctl numbers on /dev/fsevents and cloned watcher descriptors (<sys/fsevents.h>).
inline constexpr uint32_t kIoctlClone = 0x80187301u;         // _IOW('s', 1, fsevent_clone_args)
inline constexpr uint32_t kDeviceFilter = 0x800c7364u;       // _IOW('s', 100, fsevent_dev_filter_args)
inline constexpr uint32_t kWantCompact = 0x20007365u;        // _IO('s', 101)
inline constexpr uint32_t kWantExtended = 0x20007366u;       // _IO('s', 102)
inline constexpr uint32_t kGetCurrentId = 0x40087367u;       // _IOR('s', 103, uint64_t)
inline constexpr uint32_t kUnmountPendingAck = 0x80047368u;  // _IOW('s', 104, dev_t)

// The 8 bytes FSEVENTS_GET_CURRENT_ID writes: the descriptor's id of its last event.
inline constexpr size_t kIdBytes = 8;

// The id a descriptor that was given no event holds.
inline constexpr uint64_t kNoEvent = 0;

// Sentinel slot values in Watchers::fd.
inline constexpr int kUnwatched = -1;
inline constexpr int kClaiming = -2;

// How many descriptors are kept as watchers. A number leaves the table when its descriptor is
// closed and a duplicated descriptor carries its watch to its new number, so the table holds
// only the descriptors a process has open at once.
inline constexpr size_t kMaxWatched = 64;

inline constexpr size_t kMaxPath = 512;

// Packed FSE_ARG_FINFO payload (24 bytes): XNU's struct fse_info up to KFSE_INFO_COPYSIZE.
struct __attribute__((packed)) Finfo {
  uint64_t ino;
  int32_t dev;
  int32_t mode;
  uint32_t uid;
  uint32_t gid;
};
static_assert(sizeof(Finfo) == 24);

// Shared-memory ring entry describing one filesystem event.
struct Record {
  uint64_t seq;
  uint64_t event_id;
  int32_t type;
  int32_t pid;
  int32_t dev;
  uint64_t ino;
  int32_t mode;
  uint32_t uid;
  uint32_t gid;
  uint16_t path_len;
  uint16_t dest_path_len;
  int32_t dest_dev;
  uint64_t dest_ino;
  int32_t dest_mode;
  uint32_t dest_uid;
  uint32_t dest_gid;
  char path[kMaxPath];
  char dest_path[kMaxPath];
};

namespace detail {

inline bool append_raw(uint8_t* dst, size_t cap, size_t& off, const void* src, size_t n) {
  if (n > cap - off) return false;
  if (n) memcpy(dst + off, src, n);
  off += n;
  return true;
}

inline bool append_arg(uint8_t* dst, size_t cap, size_t& off, uint16_t tag,
                       const void* data, uint16_t len) {
  return append_raw(dst, cap, off, &tag, sizeof tag) &&
         append_raw(dst, cap, off, &len, sizeof len) &&
         append_raw(dst, cap, off, data, len);
}

inline bool append_path_and_info(uint8_t* dst, size_t cap, size_t& off, bool compact,
                                 const char* path, uint16_t path_len,
                                 int32_t dev, uint64_t ino, int32_t mode,
                                 uint32_t uid, uint32_t gid) {
  const char* p = (path && path_len > 0 && path[0] != '\0') ? path : "/";
  const uint16_t plen = (path && path_len > 0 && path[0] != '\0') ? path_len : 1;
  if (plen >= 0xffffu) return false;
  const uint16_t slen = static_cast<uint16_t>(plen + 1);
  if (!append_arg(dst, cap, off, kArgString, p, slen)) return false;
  if (dev == 0 && ino == 0) return true;
  if (compact) {
    Finfo fi{ino, dev, mode, uid, gid};
    return append_arg(dst, cap, off, kArgFinfo, &fi, sizeof fi);
  }
  return append_arg(dst, cap, off, kArgDev, &dev, sizeof dev) &&
         append_arg(dst, cap, off, kArgIno, &ino, sizeof ino) &&
         append_arg(dst, cap, off, kArgMode, &mode, sizeof mode) &&
         append_arg(dst, cap, off, kArgUid, &uid, sizeof uid) &&
         append_arg(dst, cap, off, kArgGid, &gid, sizeof gid);
}

}  // namespace detail

// Serializes one Record into XNU's /dev/fsevents stream format. Returns bytes written,
// or 0 if dst[0..cap) cannot hold the entire record (never writes a partial record).
inline size_t encode_record(const Record& r, bool compact, bool extended,
                            uint8_t* dst, size_t cap) {
  if (!dst || cap == 0) return 0;
  size_t off = 0;
  const int32_t wire_type = extended ? (r.type & kTypeMask) : r.type;
  if (!detail::append_raw(dst, cap, off, &wire_type, sizeof wire_type) ||
      !detail::append_raw(dst, cap, off, &r.pid, sizeof r.pid)) {
    return 0;
  }
  if (r.type == kEventsDropped) {
    return detail::append_raw(dst, cap, off, &kArgDone, sizeof kArgDone) ? off : 0;
  }
  if (!detail::append_path_and_info(dst, cap, off, compact, r.path, r.path_len,
                                    r.dev, r.ino, r.mode, r.uid, r.gid)) {
    return 0;
  }
  if ((r.type == kRename || r.type == kExchange || r.type == kClone) && r.dest_path_len > 0) {
    if (!detail::append_path_and_info(dst, cap, off, compact, r.dest_path, r.dest_path_len,
                                      r.dest_dev, r.dest_ino, r.dest_mode,
                                      r.dest_uid, r.dest_gid)) {
      return 0;
    }
  }
  if (!detail::append_arg(dst, cap, off, kArgInt64, &r.event_id, sizeof r.event_id) ||
      !detail::append_raw(dst, cap, off, &kArgDone, sizeof kArgDone)) {
    return 0;
  }
  return off;
}

using GetIdFn = uint64_t (*)(int sidx);
using RefFn = void (*)(int sidx);
using ReleaseFn = void (*)(int sidx);
using PublishFn = void (*)(int32_t type, const char* host_path, const char* dest_host_path,
                           int fd, const struct stat* pre_st);

// The descriptors that are fsevents watchers, each entry one descriptor number paired with
// an optional state index owned by kernel/bsd.cpp. Claimed and dropped by compare-exchange,
// so a clone racing a close takes or frees no other's entry.
struct Watchers {
  std::atomic<int> fd[kMaxWatched];
  std::atomic<int> state[kMaxWatched];
  std::atomic<GetIdFn> get_id_fn{nullptr};
  std::atomic<RefFn> ref_fn{nullptr};
  std::atomic<ReleaseFn> release_fn{nullptr};
  std::atomic<PublishFn> publish_fn{nullptr};

  Watchers() {
    for (size_t i = 0; i < kMaxWatched; ++i) {
      fd[i].store(kUnwatched, std::memory_order_relaxed);
      state[i].store(-1, std::memory_order_relaxed);
    }
  }

  bool has(int f) const {
    if (f < 0) return false;
    for (const std::atomic<int>& e : fd)
      if (e.load(std::memory_order_acquire) == f) return true;
    return false;
  }

  int state_of(int f) const {
    if (f < 0) return -1;
    for (size_t i = 0; i < kMaxWatched; ++i) {
      if (fd[i].load(std::memory_order_acquire) == f)
        return state[i].load(std::memory_order_acquire);
    }
    return -1;
  }

  bool note_with_state(int f, int sidx) {
    if (f < 0) return false;
    for (size_t i = 0; i < kMaxWatched; ++i) {
      int free = kUnwatched;
      if (fd[i].compare_exchange_strong(free, kClaiming, std::memory_order_acq_rel)) {
        state[i].store(sidx, std::memory_order_relaxed);
        fd[i].store(f, std::memory_order_release);
        return true;
      }
    }
    return false;
  }

  void note(int f) { (void)note_with_state(f, -1); }

  void forget(int f) {
    if (f < 0) return;
    ReleaseFn rel = release_fn.load(std::memory_order_acquire);
    for (size_t i = 0; i < kMaxWatched; ++i) {
      int held = f;
      if (fd[i].compare_exchange_strong(held, kClaiming, std::memory_order_acq_rel)) {
        const int sidx = state[i].exchange(-1, std::memory_order_relaxed);
        fd[i].store(kUnwatched, std::memory_order_release);
        if (sidx >= 0 && rel) rel(sidx);
      }
    }
  }
};

inline Watchers& watchers() {
  static Watchers w;
  return w;
}

inline void set_hooks(GetIdFn get_id, RefFn ref, ReleaseFn rel, PublishFn pub) {
  Watchers& w = watchers();
  w.get_id_fn.store(get_id, std::memory_order_release);
  w.ref_fn.store(ref, std::memory_order_release);
  w.release_fn.store(rel, std::memory_order_release);
  w.publish_fn.store(pub, std::memory_order_release);
}

inline PublishFn publish_fn() { return watchers().publish_fn.load(std::memory_order_acquire); }

inline void emit(int32_t type, const char* host_path, const char* dest_host_path = nullptr,
                 int fd = -1, const struct stat* pre_st = nullptr) {
  PublishFn fn = publish_fn();
  if (fn) fn(type, host_path, dest_host_path, fd, pre_st);
}

inline void note(int fd) { watchers().note(fd); }
inline bool note_with_state(int fd, int sidx) { return watchers().note_with_state(fd, sidx); }
inline void forget(int fd) { watchers().forget(fd); }
inline bool watched(int fd) { return watchers().has(fd); }
inline int state_of(int fd) { return watchers().state_of(fd); }

// A duplicated descriptor is the same watcher under two numbers: the new one becomes one and
// the number it took stops being whatever it was, as with the descriptors kevent and necp keep.
inline void fd_duplicated(int from, int to) {
  forget(to);
  if (from < 0 || to < 0) return;
  Watchers& w = watchers();
  for (size_t i = 0; i < kMaxWatched; ++i) {
    if (w.fd[i].load(std::memory_order_acquire) == from) {
      const int sidx = w.state[i].load(std::memory_order_acquire);
      if (sidx >= 0) {
        if (RefFn ref = w.ref_fn.load(std::memory_order_acquire)) ref(sidx);
      }
      if (!w.note_with_state(to, sidx) && sidx >= 0) {
        if (ReleaseFn rel = w.release_fn.load(std::memory_order_acquire)) rel(sidx);
      }
      return;
    }
  }
}

// FSEVENTS_GET_CURRENT_ID on fd: the descriptor's id of its last event, in the guest's 8 bytes
// at addr. ENOTTY where fd is not a descriptor of ours, as XNU keeps a watcher only on the one
// FSEVENTS_CLONE made, and EFAULT where those bytes cannot be written.
template <typename CopyOut>
int current_id(int fd, uint64_t addr, CopyOut&& copy_out) {
  namespace d = idroid::darwin;
  if (!watched(fd)) return d::ENOTTY_;
  if (!addr) return d::EFAULT_;
  uint64_t id = kNoEvent;
  const int sidx = state_of(fd);
  if (sidx >= 0) {
    if (GetIdFn fn = watchers().get_id_fn.load(std::memory_order_acquire)) id = fn(sidx);
  }
  return copy_out(addr, &id, kIdBytes) ? 0 : d::EFAULT_;
}

}  // namespace idroid::fsevents

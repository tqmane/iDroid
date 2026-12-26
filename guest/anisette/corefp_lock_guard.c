// SPDX-License-Identifier: GPL-3.0-or-later

// Clean-room pthread_rwlock leak guard for CoreFP on macOS.
//
// When com.apple.fairplayd / com.apple.fpsd is absent (no physical FairPlay SEP
// hardware), CoreFP's exported entrypoints can take an internal pthread_rwlock_t
// via pthread_rwlock_wrlock() and return along an error path without calling
// pthread_rwlock_unlock(), permanently deadlocking subsequent FairPlay calls
// (such as AMSKeybag and DecryptDataConsumer) in the same process.
//
// Compiled as plain C (no ObjC ARC) and linked into libidroid-anisette-mac.dylib.

#include <TargetConditionals.h>

#if TARGET_OS_OSX

#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct corefp_interpose_pair {
  const void *replacement;
  const void *replacee;
};

#define COREFP_INTERPOSE(repl, orig) \
  __attribute__((used, section("__DATA,__interpose"))) \
  static const struct corefp_interpose_pair _corefp_ip_##orig = { \
      (const void *)(uintptr_t)&(repl), (const void *)(uintptr_t)&(orig)}

typedef uintptr_t (*corefp_fn_t)(uintptr_t, uintptr_t, uintptr_t, uintptr_t,
                                 uintptr_t, uintptr_t, uintptr_t, uintptr_t);

#define MAX_COREFP_HANDLES 8
#define MAX_COREFP_SLOTS 16
#define MAX_TLS_RWLOCKS 8
#define MAX_GUARD_LOGS 16

struct corefp_slot {
  void *orig;
  char name[48];
};

static pthread_mutex_t g_table_lock = PTHREAD_MUTEX_INITIALIZER;
static void *g_cfp_handles[MAX_COREFP_HANDLES];
static int g_cfp_handle_count = 0;
static struct corefp_slot g_slots[MAX_COREFP_SLOTS];
static int g_slot_count = 0;
static int g_guard_log_count = 0;

static __thread int tls_guard_depth = 0;
static __thread int tls_in_guard = 0;
static __thread pthread_rwlock_t *tls_rwlocks[MAX_TLS_RWLOCKS];
static __thread int tls_rwlock_count = 0;

static int is_corefp_handle(void *h) {
  int cnt = __atomic_load_n(&g_cfp_handle_count, __ATOMIC_ACQUIRE);
  if (__builtin_expect(cnt == 0, 1)) return 0;
  for (int i = 0; i < cnt; ++i) {
    if (__atomic_load_n(&g_cfp_handles[i], __ATOMIC_ACQUIRE) == h) return 1;
  }
  return 0;
}

static void record_corefp_handle(void *h) {
  if (!h) return;
  pthread_mutex_lock(&g_table_lock);
  for (int i = 0; i < g_cfp_handle_count; ++i) {
    if (g_cfp_handles[i] == h) {
      pthread_mutex_unlock(&g_table_lock);
      return;
    }
  }
  if (g_cfp_handle_count < MAX_COREFP_HANDLES) {
    __atomic_store_n(&g_cfp_handles[g_cfp_handle_count], h, __ATOMIC_RELEASE);
    __atomic_store_n(&g_cfp_handle_count, g_cfp_handle_count + 1, __ATOMIC_RELEASE);
  }
  pthread_mutex_unlock(&g_table_lock);
}

static void corefp_log_release(int leaked, const char *sym, int32_t ret) {
  int n = __atomic_fetch_add(&g_guard_log_count, 1, __ATOMIC_RELAXED);
  if (n >= MAX_GUARD_LOGS) return;
  int fd = open("/private/var/idroid/anisette.log",
                O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
  if (fd < 0) return;
  const char *pn = getprogname();
  char buf[256];
  int len = snprintf(buf, sizeof(buf),
                     "[corefp-guard] [%s] released %d leaked rwlock(s) after %s (ret=%d)\n",
                     pn ? pn : "?", leaked, sym ? sym : "?", (int)ret);
  if (len > 0) {
    size_t wlen = (size_t)len < sizeof(buf) ? (size_t)len : sizeof(buf) - 1;
    (void)write(fd, buf, wlen);
  }
  close(fd);
}

static uintptr_t corefp_call_guarded(int idx, uintptr_t a0, uintptr_t a1, uintptr_t a2,
                                     uintptr_t a3, uintptr_t a4, uintptr_t a5,
                                     uintptr_t a6, uintptr_t a7) {
  corefp_fn_t orig = (corefp_fn_t)__atomic_load_n(&g_slots[idx].orig, __ATOMIC_ACQUIRE);
  if (!orig) return 0;

  int saved = tls_rwlock_count;
  tls_guard_depth++;
  uintptr_t ret = orig(a0, a1, a2, a3, a4, a5, a6, a7);
  tls_guard_depth--;

  if (__builtin_expect(tls_rwlock_count > saved, 0)) {
    int leaked = tls_rwlock_count - saved;
    tls_in_guard = 1;
    for (int i = tls_rwlock_count - 1; i >= saved; --i) {
      pthread_rwlock_t *rw = tls_rwlocks[i];
      if (rw) (void)pthread_rwlock_unlock(rw);
    }
    tls_rwlock_count = saved;
    tls_in_guard = 0;
    corefp_log_release(leaked, g_slots[idx].name, (int32_t)ret);
  }
  return ret;
}

#define DEFINE_COREFP_TRAMP(N) \
  static uintptr_t corefp_tramp_##N(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3, \
                                    uintptr_t a4, uintptr_t a5, uintptr_t a6, uintptr_t a7) { \
    return corefp_call_guarded(N, a0, a1, a2, a3, a4, a5, a6, a7); \
  }

DEFINE_COREFP_TRAMP(0)
DEFINE_COREFP_TRAMP(1)
DEFINE_COREFP_TRAMP(2)
DEFINE_COREFP_TRAMP(3)
DEFINE_COREFP_TRAMP(4)
DEFINE_COREFP_TRAMP(5)
DEFINE_COREFP_TRAMP(6)
DEFINE_COREFP_TRAMP(7)
DEFINE_COREFP_TRAMP(8)
DEFINE_COREFP_TRAMP(9)
DEFINE_COREFP_TRAMP(10)
DEFINE_COREFP_TRAMP(11)
DEFINE_COREFP_TRAMP(12)
DEFINE_COREFP_TRAMP(13)
DEFINE_COREFP_TRAMP(14)
DEFINE_COREFP_TRAMP(15)

static const corefp_fn_t g_tramps[MAX_COREFP_SLOTS] = {
    corefp_tramp_0,  corefp_tramp_1,  corefp_tramp_2,  corefp_tramp_3,
    corefp_tramp_4,  corefp_tramp_5,  corefp_tramp_6,  corefp_tramp_7,
    corefp_tramp_8,  corefp_tramp_9,  corefp_tramp_10, corefp_tramp_11,
    corefp_tramp_12, corefp_tramp_13, corefp_tramp_14, corefp_tramp_15,
};

static void *register_corefp_symbol(void *orig, const char *symbol) {
  pthread_mutex_lock(&g_table_lock);
  for (int i = 0; i < g_slot_count; ++i) {
    if (g_slots[i].orig == orig) {
      pthread_mutex_unlock(&g_table_lock);
      return (void *)(uintptr_t)g_tramps[i];
    }
  }
  if (g_slot_count >= MAX_COREFP_SLOTS) {
    pthread_mutex_unlock(&g_table_lock);
    return orig;
  }
  int idx = g_slot_count;
  snprintf(g_slots[idx].name, sizeof(g_slots[idx].name), "%s", symbol ? symbol : "?");
  __atomic_store_n(&g_slots[idx].orig, orig, __ATOMIC_RELEASE);
  g_slot_count = idx + 1;
  pthread_mutex_unlock(&g_table_lock);
  return (void *)(uintptr_t)g_tramps[idx];
}

static void *guard_dlopen(const char *path, int mode) {
  void *h = dlopen(path, mode);
  if (h && path && strstr(path, "CoreFP.framework") != NULL) {
    record_corefp_handle(h);
  }
  return h;
}
COREFP_INTERPOSE(guard_dlopen, dlopen);

static void *guard_dlsym(void *handle, const char *symbol) {
  void *p = dlsym(handle, symbol);
  if (p && symbol && handle && is_corefp_handle(handle)) {
    return register_corefp_symbol(p, symbol);
  }
  return p;
}
COREFP_INTERPOSE(guard_dlsym, dlsym);

static int guard_rw_wrlock(pthread_rwlock_t *rw) {
  if (__builtin_expect(tls_guard_depth == 0 || tls_in_guard, 1)) {
    return pthread_rwlock_wrlock(rw);
  }
  int rc = pthread_rwlock_wrlock(rw);
  if (rc == 0 && tls_rwlock_count < MAX_TLS_RWLOCKS) {
    tls_rwlocks[tls_rwlock_count++] = rw;
  }
  return rc;
}
COREFP_INTERPOSE(guard_rw_wrlock, pthread_rwlock_wrlock);

static int guard_rw_rdlock(pthread_rwlock_t *rw) {
  if (__builtin_expect(tls_guard_depth == 0 || tls_in_guard, 1)) {
    return pthread_rwlock_rdlock(rw);
  }
  int rc = pthread_rwlock_rdlock(rw);
  if (rc == 0 && tls_rwlock_count < MAX_TLS_RWLOCKS) {
    tls_rwlocks[tls_rwlock_count++] = rw;
  }
  return rc;
}
COREFP_INTERPOSE(guard_rw_rdlock, pthread_rwlock_rdlock);

static int guard_rw_unlock(pthread_rwlock_t *rw) {
  if (__builtin_expect(tls_guard_depth == 0 || tls_in_guard, 1)) {
    return pthread_rwlock_unlock(rw);
  }
  int rc = pthread_rwlock_unlock(rw);
  if (rc == 0) {
    for (int i = tls_rwlock_count - 1; i >= 0; --i) {
      if (tls_rwlocks[i] == rw) {
        for (int j = i; j + 1 < tls_rwlock_count; ++j) {
          tls_rwlocks[j] = tls_rwlocks[j + 1];
        }
        tls_rwlock_count--;
        break;
      }
    }
  }
  return rc;
}
COREFP_INTERPOSE(guard_rw_unlock, pthread_rwlock_unlock);

#endif  // TARGET_OS_OSX

// SPDX-License-Identifier: GPL-3.0-or-later

// P0 probe: what the host lets a fork-per-process, native-execution XNU personality do.
// Build: $NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin/aarch64-linux-android33-clang -O2 -static p0probe.c
#define _GNU_SOURCE
#include <errno.h>
#include <linux/filter.h>
#include <linux/futex.h>
#include <linux/seccomp.h>
#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

static sigjmp_buf jb;
static void on_ill(int sig) { siglongjmp(jb, sig); }

#define PROBE(name, ...)                                   \
  do {                                                              \
    int s = sigsetjmp(jb, 1);                                       \
    if (s == 0) {                                                   \
      __asm__ volatile(__VA_ARGS__);                        \
      printf("  %-28s ok\n", name);                                 \
    } else {                                                        \
      printf("  %-28s SIG%s\n", name, s == SIGILL ? "ILL" : "?");   \
    }                                                               \
  } while (0)

static void probe_isa(void) {
  struct sigaction sa = {0};
  sa.sa_handler = on_ill;
  sigaction(SIGILL, &sa, 0);
  uint64_t v = 1, w = 2;
  uint64_t *p = &v;
  printf("ISA (instructions arm64e iOS code assumes):\n");
  PROBE("LSE cas", ".arch_extension lse\n cas %0, %1, [%2]" : "+r"(w) : "r"(w), "r"(p) : "memory");
  PROBE("LSE ldadd", ".arch_extension lse\n ldadd %1, %0, [%2]" : "=r"(w) : "r"(w), "r"(p) : "memory");
  PROBE("RCpc ldapr", ".arch_extension rcpc\n ldapr %0, [%1]" : "=r"(w) : "r"(p) : "memory");
  PROBE("pacia (non-hint)", ".arch armv8.3-a\n pacia %0, %1" : "+r"(w) : "r"(v));
  PROBE("autia (non-hint)", ".arch armv8.3-a\n autia %0, %1" : "+r"(w) : "r"(v));
  PROBE("xpaci", ".arch armv8.3-a\n xpaci %0" : "+r"(w));
  PROBE("pacga", ".arch armv8.3-a\n pacga %0, %1, %1" : "=r"(w) : "r"(v));
  PROBE("ldraa", ".arch armv8.3-a\n ldraa %0, [%1]" : "=r"(w) : "r"(p) : "memory");
  PROBE("paciasp (hint)", ".arch armv8.3-a\n paciasp\n autiasp" ::: "x30");
  PROBE("fjcvtzs", ".arch armv8.3-a\n fmov d0, #1.0\n fjcvtzs w9, d0" ::: "d0", "x9");
  PROBE("fp16 fadd h", ".arch armv8.2-a+fp16\n fadd h0, h0, h0" ::: "d0");
  PROBE("dotprod sdot", ".arch armv8.2-a+dotprod\n sdot v0.4s, v1.16b, v2.16b" ::: "v0");
  PROBE("tpidrro_el0 read", "mrs %0, tpidrro_el0" : "=r"(w));
  PROBE("cntvct_el0 read", "mrs %0, cntvct_el0" : "=r"(w));
  // Turn the address keys off (Linux 5.13+): authentication then passes unsigned pointers.
  int k = prctl(60 /* PR_PAC_SET_ENABLED_KEYS */, 0xf, 0, 0, 0);
  printf("PAC keys disabled: %s\n", k == 0 ? "ok" : strerror(errno));
  if (k == 0) {
    w = (uint64_t)p;
    PROBE("  ldraa unsigned ptr", ".arch armv8.3-a\n ldraa %0, [%1]" : "=r"(w) : "r"(p) : "memory");
    w = 0x1234;
    PROBE("  autia unsigned", ".arch armv8.3-a\n autia %0, %1" : "+r"(w) : "r"(v));
    printf("  autia left pointer unchanged: %s\n", w == 0x1234 ? "yes" : "no");
  }
}

// seccomp: trap svc issued from [lo, hi) — the guest range — and pass the host's own.
static volatile int sigsys_seen;
static volatile long sigsys_nr;
static void on_sys(int sig, siginfo_t *si, void *uc) {
  (void)sig;
  sigsys_seen = 1;
  sigsys_nr = si->si_syscall;
  ucontext_t *u = uc;
  u->uc_mcontext.regs[0] = 42;  // the "XNU" answer
}

static int probe_seccomp(void) {
  // A guest code page at a fixed iOS-like address.
  void *code = mmap((void *)0x100000000ul, 0x4000, PROT_READ | PROT_WRITE | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  if (code != (void *)0x100000000ul) { printf("  guest code map failed: %s\n", strerror(errno)); return 1; }
  uint32_t *c = code;
  c[0] = 0xd2800030;  // mov x16, #1   (Darwin: exit; x16 holds the number)
  c[1] = 0xd4001001;  // svc #0x80
  c[2] = 0xd65f03c0;  // ret
  __builtin___clear_cache((char *)c, (char *)(c + 3));

  uint64_t lo = 0x100000000ul, hi = 0x1000000000ul;
  struct sock_filter f[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer) + 4),
    BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, (uint32_t)(lo >> 32), 0, 2),
    BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, (uint32_t)(hi >> 32), 1, 0),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog prog = {sizeof f / sizeof f[0], f};
  struct sigaction sa = {0};
  sa.sa_sigaction = on_sys;
  sa.sa_flags = SA_SIGINFO;
  sigaction(SIGSYS, &sa, 0);
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)) {
    printf("  seccomp install failed: %s\n", strerror(errno));
    return 1;
  }
  long r = ((long (*)(void))code)();
  printf("  guest svc trapped=%d linux-nr(x8)=%ld ret=%ld; host getpid still works: %d\n",
         sigsys_seen, sigsys_nr, r, getpid() > 0);
  return 0;
}

static void probe_memory(void) {
  // Reserve the iOS user range the loader will use (4 GiB .. 64 GiB).
  void *r = mmap((void *)0x200000000ul, 0xE00000000ul, PROT_NONE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
  printf("  reserve 8..64 GiB: %s\n", r == (void *)0x200000000ul ? "ok" : strerror(errno));
  if (r == (void *)0x200000000ul) munmap(r, 0xE00000000ul);
  // Reserve at the dyld shared cache base.
  void *sc = mmap((void *)0x180000000ul, 0x40000000ul, PROT_NONE,
                  MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0);
  printf("  reserve shared cache base 0x180000000: %s\n", sc == (void *)0x180000000ul ? "ok" : strerror(errno));

  // memfd shared across fork, at the same address in both, with a cross-process futex.
  int fd = (int)syscall(SYS_memfd_create, "kernel-arena", 0);
  if (fd < 0) { printf("  memfd_create: %s\n", strerror(errno)); return; }
  ftruncate(fd, 1 << 20);
  volatile uint32_t *a = mmap(0, 1 << 20, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  a[0] = 0;
  pid_t pid = fork();
  if (pid == 0) {
    a[1] = 0xC0FFEE;
    __atomic_store_n(&a[0], 1, __ATOMIC_RELEASE);
    syscall(SYS_futex, a, FUTEX_WAKE, 1, 0, 0, 0);  // shared futex (no _PRIVATE)
    _exit(0);
  }
  while (__atomic_load_n(&a[0], __ATOMIC_ACQUIRE) == 0) syscall(SYS_futex, a, FUTEX_WAIT, 0, 0, 0, 0);
  int st;
  waitpid(pid, &st, 0);
  printf("  memfd across fork + shared futex: %s\n", a[1] == 0xC0FFEE ? "ok" : "FAILED");
}

int main(void) {
  probe_isa();
  printf("memory:\n");
  probe_memory();
  printf("seccomp by instruction pointer:\n");
  return probe_seccomp();
}

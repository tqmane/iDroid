// SPDX-License-Identifier: GPL-3.0-or-later

// Times the kernel's basic operations, to compare places ikernel runs (as adb's shell
// user, inside the Android app): milliseconds for a fixed count of each.
#include <fcntl.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static double now_ms(void) {
  static mach_timebase_info_data_t tb;
  if (!tb.denom) mach_timebase_info(&tb);
  return (double)mach_absolute_time() * tb.numer / tb.denom / 1e6;
}
static void* nothing(void* a) { return a; }

int main(int argc, char** argv) {
  if (argc > 1) {  // bench N: only N kernel entries (to profile the trap path)
    long n = atol(argv[1]);
    double t0 = now_ms();
    for (long i = 0; i < n; ++i) getppid();
    printf("getppid x%ld: %.0f ms, %.2f us each\ndone\n", n, now_ms() - t0, (now_ms() - t0) * 1000 / n);
    return 0;
  }
  double t = now_ms();
  for (int i = 0; i < 200000; ++i) getppid();
  printf("getppid x200000        %7.0f ms\n", now_ms() - t);

  t = now_ms();
  for (int i = 0; i < 50000; ++i) {
    mach_port_t p = MACH_PORT_NULL;
    mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &p);
    mach_port_destroy(mach_task_self(), p);
  }
  printf("port alloc+destroy x50000 %4.0f ms\n", now_ms() - t);

  t = now_ms();
  for (int i = 0; i < 20000; ++i) {
    struct stat st;
    stat("/usr/lib/dyld", &st);
    int fd = open("/usr/lib/dyld", O_RDONLY);
    close(fd);
  }
  printf("stat+open+close x20000 %7.0f ms\n", now_ms() - t);

  t = now_ms();
  for (int i = 0; i < 20000; ++i) {
    void* m = mmap(NULL, 1 << 16, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    *(char*)m = 1;
    munmap(m, 1 << 16);
  }
  printf("mmap+touch+munmap x20000 %5.0f ms\n", now_ms() - t);

  t = now_ms();
  for (int i = 0; i < 3000; ++i) {
    pthread_t th;
    pthread_create(&th, NULL, nothing, NULL);
    pthread_join(th, NULL);
  }
  printf("thread create+join x3000 %5.0f ms\n", now_ms() - t);

  t = now_ms();
  for (int i = 0; i < 200; ++i) {
    pid_t pid = fork();
    if (pid == 0) _exit(0);
    int st;
    waitpid(pid, &st, 0);
  }
  printf("fork+exit+wait x200    %7.0f ms\n", now_ms() - t);
  printf("done\n");
  return 0;
}

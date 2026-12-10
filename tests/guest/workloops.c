// SPDX-License-Identifier: GPL-3.0-or-later

// More dispatch workloops alive at once than the kernel has kqueues: each runs one block
// and then sits idle, where it must not hold a kqueue (installcoordinationd keeps one per
// promise).
#include <dispatch/dispatch.h>
#include <stdio.h>

int main(void) {
  enum { kRounds = 3000 };
  int ran = 0;
  static dispatch_workloop_t all[kRounds];
  for (int i = 0; i < kRounds; ++i) {
    dispatch_workloop_t wl = dispatch_workloop_create("test");
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    __block int v = 0;
    dispatch_async(wl, ^{
      v = 1;
      dispatch_semaphore_signal(done);
    });
    if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC)) != 0) {
      printf("workloop %d never ran its block\n", i);
      break;
    }
    ran += v;
    all[i] = wl;
    dispatch_release(done);
  }
  printf("%d of %d workloops ran\n", ran, kRounds);
  printf(ran == kRounds ? "done\n" : "FAILED\n");
  return 0;
}

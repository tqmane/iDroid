// SPDX-License-Identifier: GPL-3.0-or-later

// Contended dispatch_sync across a hierarchy of serial queues targeting a shared
// dispatch_workloop_t: exercises iOS 27 libdispatch's intermediate-owner discovery
// (fflags=0x388) when a waiter blocks on a child queue whose uncontended sync owner is
// itself blocked in NOTE_WL_SYNC_WAIT on the base workloop. The intermediate owner must
// never wake prematurely while the base workloop is still held, and no thread may deadlock.
#include <dispatch/dispatch.h>
#include <stdatomic.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
  enum { kRounds = 40, kChildren = 4 };
  dispatch_workloop_t base = dispatch_workloop_create("wl.sync.base");
  dispatch_queue_t children[kChildren];
  for (int i = 0; i < kChildren; ++i)
    children[i] = dispatch_queue_create_with_target("wl.sync.child", DISPATCH_QUEUE_SERIAL, base);
  dispatch_queue_t callers = dispatch_queue_create("wl.sync.callers", DISPATCH_QUEUE_CONCURRENT);

  static atomic_int in_base = 0;
  static atomic_int overlap = 0;
  static atomic_int completed = 0;
  static atomic_int expected = 0;

  for (int r = 0; r < kRounds; ++r) {
    dispatch_semaphore_t base_entered = dispatch_semaphore_create(0);
    dispatch_semaphore_t release_base = dispatch_semaphore_create(0);
    dispatch_group_t grp = dispatch_group_create();

    // Hold the base workloop from an async servicer while multiple threads queue
    // dispatch_sync through child queues (forcing child-owner -> base-waiter chains).
    dispatch_async(base, ^{
      if (atomic_fetch_add(&in_base, 1) != 0) atomic_fetch_add(&overlap, 1);
      dispatch_semaphore_signal(base_entered);
      dispatch_semaphore_wait(release_base, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC));
      if (atomic_fetch_sub(&in_base, 1) != 1) atomic_fetch_add(&overlap, 1);
    });
    if (dispatch_semaphore_wait(base_entered, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC)) != 0) {
      printf("round %d: base never entered\n", r);
      return 1;
    }

    // Two concurrent sync waiters per child queue: the first takes the child queue
    // uncontended and sleeps in NOTE_WL_SYNC_WAIT on `base`; the second sees the first
    // owning the child queue and emits fflags=0x388 + NOTE_WL_SYNC_WAIT on `base`.
    for (int i = 0; i < kChildren * 2; ++i) {
      dispatch_queue_t cq = children[i % kChildren];
      atomic_fetch_add(&expected, 1);
      dispatch_group_async(grp, callers, ^{
        dispatch_sync(cq, ^{
          if (atomic_fetch_add(&in_base, 1) != 0) atomic_fetch_add(&overlap, 1);
          usleep(200);
          if (atomic_fetch_sub(&in_base, 1) != 1) atomic_fetch_add(&overlap, 1);
          atomic_fetch_add(&completed, 1);
        });
      });
    }

    // Give the waiters time to enter kevent_id and trigger intermediate-owner discovery
    // while `base` is still held by the async servicer.
    usleep(5000);
    dispatch_semaphore_signal(release_base);

    if (dispatch_group_wait(grp, dispatch_time(DISPATCH_TIME_NOW, 10 * NSEC_PER_SEC)) != 0) {
      printf("round %d: deadlock (%d/%d completed, overlap=%d)\n", r, atomic_load(&completed),
             atomic_load(&expected), atomic_load(&overlap));
      return 1;
    }
    dispatch_release(grp);
    dispatch_release(release_base);
    dispatch_release(base_entered);
  }

  int ov = atomic_load(&overlap);
  int done = atomic_load(&completed);
  int exp = atomic_load(&expected);
  printf("workloop_sync: %d/%d completed, overlap=%d\n", done, exp, ov);
  printf(done == exp && ov == 0 ? "done\n" : "FAILED\n");
  return done == exp && ov == 0 ? 0 : 1;
}

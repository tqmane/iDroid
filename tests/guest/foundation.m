// SPDX-License-Identifier: GPL-3.0-or-later

// P1 exit test: Foundation, GCD and the run loop from the firmware.
#import <Foundation/Foundation.h>
#include <dispatch/dispatch.h>
#include <pthread.h>

static void* thread_main(void* arg) {
  printf("pthread: running, arg %s\n", (const char*)arg);
  return (void*)42;
}

int main(int argc, char** argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  @autoreleasepool {
    // 1. Objective-C and Foundation basics.
    NSString* s = [NSString stringWithFormat:@"%@ %d", @"NSString", 27];
    printf("1 foundation: %s, array count %lu\n", s.UTF8String,
           (unsigned long)@[ @1, @2, @3 ].count);

    // 2. A raw pthread.
    pthread_t t;
    void* ret = NULL;
    pthread_create(&t, NULL, thread_main, (void*)"hi");
    pthread_join(t, &ret);
    printf("2 pthread joined: %ld\n", (long)ret);

    // 3. GCD: a global queue and a semaphore.
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block int value = 0;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
      value = 7;
      dispatch_semaphore_signal(sem);
    });
    dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
    printf("3 dispatch_async: %d\n", value);

    // 4. dispatch_after on the main queue and the run loop.
    __block BOOL fired = NO;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 100 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
      fired = YES;
      CFRunLoopStop(CFRunLoopGetMain());
    });
    CFRunLoopRunInMode(kCFRunLoopDefaultMode, 2.0, false);
    printf("4 dispatch_after on main: %s\n", fired ? "fired" : "NOT fired");

    // 5. NSTimer on the run loop.
    __block int ticks = 0;
    [NSTimer scheduledTimerWithTimeInterval:0.05 repeats:YES block:^(NSTimer* timer) {
      if (++ticks == 3) [timer invalidate];
    }];
    NSDate* until = [NSDate dateWithTimeIntervalSinceNow:1.0];
    while (ticks < 3 && [until timeIntervalSinceNow] > 0)
      [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:until];
    printf("5 NSTimer ticks: %d\n", ticks);

    NSLog(@"6 NSLog from %@", NSProcessInfo.processInfo.processName);

    // 7. A serial queue (a workloop): async work, then sync on it from another queue.
    dispatch_queue_t q = dispatch_queue_create("test.serial", DISPATCH_QUEUE_SERIAL);
    __block int sum = 0;
    for (int i = 1; i <= 100; ++i) dispatch_async(q, ^{ sum += i; });
    dispatch_sync(q, ^{});
    __block int inner = 0;
    dispatch_sync(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
      dispatch_sync(q, ^{ inner = sum; });
    });
    printf("7 serial queue: sum %d inner %d\n", sum, inner);
    printf("done\n");
  }
  return 0;
}

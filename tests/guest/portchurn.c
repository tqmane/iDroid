// SPDX-License-Identifier: GPL-3.0-or-later

// Kernel objects that come and go must give their ports back: more threads, semaphores
// and short-lived processes than the kernel's port table has room for at once.
#include <mach/mach.h>
#include <mach/semaphore.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

static void* nothing(void* arg) { return arg; }

int main(void) {
  int bad = 0;

  // 1. Semaphores created and destroyed.
  int made = 0;
  for (int i = 0; i < 80000; ++i) {
    semaphore_t s = MACH_PORT_NULL;
    if (semaphore_create(mach_task_self(), &s, SYNC_POLICY_FIFO, 0) != KERN_SUCCESS || !s) break;
    if (i % 1000 == 0) {  // and they work
      semaphore_signal(s);
      if (semaphore_wait(s) != KERN_SUCCESS) break;
    }
    if (semaphore_destroy(mach_task_self(), s) != KERN_SUCCESS) break;
    ++made;
  }
  printf("semaphores: %d of 80000\n", made);
  bad += made != 80000;

  // 2. Threads started and joined.
  int joined = 0;
  for (int i = 0; i < 70000; ++i) {
    pthread_t t;
    void* r = NULL;
    if (pthread_create(&t, NULL, nothing, (void*)(long)(i + 1)) != 0) break;
    if (pthread_join(t, &r) != 0 || r != (void*)(long)(i + 1)) break;
    ++joined;
  }
  printf("threads: %d of 70000\n", joined);
  bad += joined != 70000;

  // 3. Processes that die with semaphores and threads they never gave back.
  int children = 0;
  for (int i = 0; i < 300; ++i) {
    pid_t pid = fork();
    if (pid == 0) {
      for (int k = 0; k < 300; ++k) {
        semaphore_t s = MACH_PORT_NULL;
        if (semaphore_create(mach_task_self(), &s, SYNC_POLICY_FIFO, 0) != KERN_SUCCESS) _exit(1);
      }
      _exit(0);
    }
    int st = 0;
    if (pid < 0 || waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) break;
    ++children;
  }
  printf("processes: %d of 300\n", children);
  bad += children != 300;

  printf(bad ? "FAILED\n" : "done\n");
  return 0;
}

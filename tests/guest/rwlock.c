// SPDX-License-Identifier: GPL-3.0-or-later

// pthread read-write locks under contention: lockers that have to wait do it in the kernel
// (psynch_rw_rdlock, psynch_rw_wrlock) and the last holder to leave wakes them
// (psynch_rw_unlock). Writers keep a counter that only they change, in two steps a reader
// must never see between; readers hold the lock together.
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <unistd.h>

static pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER;
static long a, b;
static atomic_int inside, most, torn, writers_in;

enum { kWriters = 4, kReaders = 8, kRounds = 3000 };

static void* writer(void* arg) {
  for (int i = 0; i < kRounds; ++i) {
    pthread_rwlock_wrlock(&lock);
    if (atomic_fetch_add(&writers_in, 1) != 0 || atomic_load(&inside) != 0) atomic_store(&torn, 1);
    ++a;
    if ((i & 63) == 0) usleep(100);
    ++b;
    atomic_fetch_sub(&writers_in, 1);
    pthread_rwlock_unlock(&lock);
    if ((i & 15) == 0) sched_yield();
  }
  return arg;
}

static void* reader(void* arg) {
  for (int i = 0; i < kRounds; ++i) {
    pthread_rwlock_rdlock(&lock);
    int n = atomic_fetch_add(&inside, 1) + 1;
    int m = atomic_load(&most);
    while (n > m && !atomic_compare_exchange_weak(&most, &m, n)) {}
    if (a != b || atomic_load(&writers_in) != 0) atomic_store(&torn, 1);
    if ((i & 31) == 0) usleep(50);
    atomic_fetch_sub(&inside, 1);
    pthread_rwlock_unlock(&lock);
  }
  return arg;
}

int main(void) {
  pthread_t t[kWriters + kReaders];
  for (int i = 0; i < kWriters + kReaders; ++i)
    pthread_create(&t[i], NULL, i < kWriters ? writer : reader, NULL);
  for (int i = 0; i < kWriters + kReaders; ++i) pthread_join(t[i], NULL);

  int bad = 0;
  if (a != (long)kWriters * kRounds || b != a) { printf("count %ld %ld\n", a, b); bad = 1; }
  if (torn) { printf("a reader and a writer held the lock together\n"); bad = 1; }
  if (most < 2) { printf("readers never held the lock together\n"); bad = 1; }

  // A writer waits out a reader that holds the lock, and a try does not wait.
  pthread_rwlock_rdlock(&lock);
  if (pthread_rwlock_trywrlock(&lock) == 0) { printf("trywrlock took a read-held lock\n"); bad = 1; }
  pthread_rwlock_unlock(&lock);

  printf(bad ? "FAILED\n" : "done\n");
  return 0;
}

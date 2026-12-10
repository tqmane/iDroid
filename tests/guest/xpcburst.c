// SPDX-License-Identifier: GPL-3.0-or-later

// The way a client talks to a daemon over XPC, many times over: a few messages that want
// no answer, then one that waits for its reply. Every message must be received: after the
// last one the client sends nothing more, so a message whose arrival goes unnoticed
// leaves both sides waiting forever. Other threads keep the processors busy meanwhile
// (the receiver's threads get preempted at any point).
#include <dispatch/dispatch.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <xpc/xpc.h>

static atomic_long g_round, g_received;
static atomic_int g_stop;

static void* spin(void* arg) {
  volatile unsigned long x = 0;
  while (!atomic_load(&g_stop)) ++x;
  return arg;
}

static void* watchdog(void* arg) {
  long last = -1;
  int quiet = 0;
  while (!atomic_load(&g_stop)) {
    sleep(1);
    long r = atomic_load(&g_round);
    quiet = r == last ? quiet + 1 : 0;
    last = r;
    if (quiet >= 8) {
      printf("stuck in round %ld: the receiver has %ld messages, no reply for 8 s\nFAILED\n", r,
             atomic_load(&g_received));
      fflush(stdout);
      _exit(1);
    }
  }
  return arg;
}

int main(int argc, char** argv) {
  long rounds = argc > 1 ? atol(argv[1]) : 20000;
  xpc_connection_t listener = xpc_connection_create(NULL, NULL);
  xpc_connection_set_event_handler(listener, ^(xpc_object_t peer) {
    if (xpc_get_type(peer) != XPC_TYPE_CONNECTION) return;
    xpc_connection_set_event_handler(peer, ^(xpc_object_t msg) {
      if (xpc_get_type(msg) != XPC_TYPE_DICTIONARY) return;
      long n = atomic_fetch_add(&g_received, 1) + 1;
      if (xpc_dictionary_get_bool(msg, "sync")) {
        xpc_object_t reply = xpc_dictionary_create_reply(msg);
        xpc_dictionary_set_int64(reply, "received", n);
        xpc_connection_send_message(peer, reply);
      }
    });
    xpc_connection_resume(peer);
  });
  xpc_connection_resume(listener);
  xpc_connection_t client = xpc_connection_create_from_endpoint(xpc_endpoint_create(listener));
  xpc_connection_set_event_handler(client, ^(xpc_object_t e) { (void)e; });
  xpc_connection_resume(client);

  pthread_t th;
  for (int i = 0; i < 6; ++i) pthread_create(&th, NULL, spin, NULL);
  pthread_create(&th, NULL, watchdog, NULL);

  long sent = 0, wrong = 0;
  for (long r = 0; r < rounds; ++r) {
    atomic_store(&g_round, r);
    for (long k = 0; k < r % 5; ++k) {
      xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
      xpc_dictionary_set_int64(m, "n", ++sent);
      xpc_connection_send_message(client, m);
    }
    xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_bool(m, "sync", true);
    ++sent;
    xpc_object_t reply = xpc_connection_send_message_with_reply_sync(client, m);
    if (xpc_get_type(reply) != XPC_TYPE_DICTIONARY || xpc_dictionary_get_int64(reply, "received") != sent) ++wrong;
    if (r % 7 == 0) usleep(200);  // sometimes the receiver gets to go idle in between
  }
  atomic_store(&g_stop, 1);
  printf("%ld rounds, %ld messages, %ld wrong replies\n", rounds, sent, wrong);
  printf(wrong ? "FAILED\n" : "done\n");
  return 0;
}

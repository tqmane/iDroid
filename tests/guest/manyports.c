// SPDX-License-Identifier: GPL-3.0-or-later

// A message on each of several thousand ports, sent faster than the receiver is told of
// them: every one must still be heard of (a dispatch source per port counts them). The
// kernel keeps a bounded list of ports with news for a process; what does not fit in it
// must not be forgotten.
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <stdatomic.h>
#include <stdio.h>
#include <unistd.h>

enum { kPorts = 4000 };
static mach_port_t g_ports[kPorts];
static atomic_int g_got;

int main(void) {
  dispatch_queue_t q = dispatch_queue_create("recv", DISPATCH_QUEUE_SERIAL);
  for (int i = 0; i < kPorts; ++i) {
    mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &g_ports[i]);
    mach_port_insert_right(mach_task_self(), g_ports[i], g_ports[i], MACH_MSG_TYPE_MAKE_SEND);
    mach_port_t port = g_ports[i];
    dispatch_source_t s = dispatch_source_create(DISPATCH_SOURCE_TYPE_MACH_RECV, port, 0, q);
    dispatch_source_set_event_handler(s, ^{
      struct { mach_msg_header_t h; mach_msg_trailer_t t; } m;
      while (mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, port, 0, MACH_PORT_NULL) == KERN_SUCCESS)
        atomic_fetch_add(&g_got, 1);
    });
    dispatch_resume(s);
  }
  usleep(300 * 1000);  // every source is registered
  int rounds = 5, sent = 0;
  for (int r = 0; r < rounds; ++r) {
    for (int i = 0; i < kPorts; ++i) {
      mach_msg_header_t h = {MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0), sizeof h, g_ports[i], MACH_PORT_NULL, 0, 100 + r};
      if (mach_msg(&h, MACH_SEND_MSG, sizeof h, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL) == KERN_SUCCESS) ++sent;
    }
    for (int w = 0; w < 100 && atomic_load(&g_got) < sent; ++w) usleep(50 * 1000);
    if (atomic_load(&g_got) < sent) break;
  }
  printf("%d sent, %d received\n", sent, atomic_load(&g_got));
  printf(sent == rounds * kPorts && atomic_load(&g_got) == sent ? "done\n" : "FAILED\n");
  return 0;
}

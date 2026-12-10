// SPDX-License-Identifier: GPL-3.0-or-later

// A send-once right given up unused: its port gets MACH_NOTIFY_SEND_ONCE (msgh_id 71),
// whether the right went by mach_port_deallocate or by mach_port_mod_refs. Core Animation's
// render server answers a commit's sync request this way, and UIKit reports a scene as
// created only once that answer has come.
#include <mach/mach.h>
#include <mach/notify.h>
#include <stdio.h>

// 0 when `port` holds a send-once notification, read within a second.
static int notified(mach_port_t port) {
  struct { mach_msg_header_t h; char rest[64]; } m = {0};
  kern_return_t kr = mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, port, 1000, MACH_PORT_NULL);
  if (kr != KERN_SUCCESS) { printf("no message: %#x\n", kr); return 1; }
  if (m.h.msgh_id != MACH_NOTIFY_SEND_ONCE) { printf("message id %d\n", m.h.msgh_id); return 1; }
  return 0;
}

static mach_port_t send_once_of(mach_port_t port) {
  mach_port_t right = MACH_PORT_NULL;
  mach_msg_type_name_t type = 0;
  kern_return_t kr = mach_port_extract_right(mach_task_self(), port, MACH_MSG_TYPE_MAKE_SEND_ONCE, &right, &type);
  if (kr != KERN_SUCCESS || type != MACH_MSG_TYPE_PORT_SEND_ONCE) printf("extract: %#x type %d\n", kr, type);
  return right;
}

int main(void) {
  int bad = 0;
  mach_port_t port = MACH_PORT_NULL;
  mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);

  // The right is a name of its own here (the task holds the receive right under another).
  mach_port_t once = send_once_of(port);
  bad |= mach_port_deallocate(mach_task_self(), once) != KERN_SUCCESS;
  bad |= notified(port);

  once = send_once_of(port);
  bad |= mach_port_mod_refs(mach_task_self(), once, MACH_PORT_RIGHT_SEND_ONCE, -1) != KERN_SUCCESS;
  bad |= notified(port);

  // One that is used sends its message and no notification.
  once = send_once_of(port);
  mach_msg_header_t h = {0};
  h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0);
  h.msgh_size = sizeof h;
  h.msgh_remote_port = once;
  h.msgh_id = 1234;
  bad |= mach_msg(&h, MACH_SEND_MSG, sizeof h, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL) != KERN_SUCCESS;
  struct { mach_msg_header_t h; char rest[64]; } m = {0};
  bad |= mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, port, 1000, MACH_PORT_NULL) != KERN_SUCCESS;
  bad |= m.h.msgh_id != 1234;
  bad |= mach_msg(&m.h, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, port, 100, MACH_PORT_NULL) != MACH_RCV_TIMED_OUT;

  printf(bad ? "FAILED\n" : "done\n");
  return 0;
}

// SPDX-License-Identifier: GPL-3.0-or-later

// XPC round trip inside one process: an anonymous listener answers; the client sends with
// an async reply handler, then a sync one.
#include <dispatch/dispatch.h>
#include <stdio.h>
#include <xpc/xpc.h>

int main(void) {
  xpc_connection_t listener = xpc_connection_create(NULL, NULL);
  xpc_connection_set_event_handler(listener, ^(xpc_object_t peer) {
    if (xpc_get_type(peer) != XPC_TYPE_CONNECTION) return;
    xpc_connection_set_event_handler(peer, ^(xpc_object_t msg) {
      if (xpc_get_type(msg) != XPC_TYPE_DICTIONARY) return;
      xpc_object_t reply = xpc_dictionary_create_reply(msg);
      xpc_dictionary_set_int64(reply, "v", xpc_dictionary_get_int64(msg, "v") + 1);
      xpc_connection_send_message(peer, reply);
    });
    xpc_connection_resume(peer);
  });
  xpc_connection_resume(listener);
  xpc_endpoint_t ep = xpc_endpoint_create(listener);
  xpc_connection_t client = xpc_connection_create_from_endpoint(ep);
  xpc_connection_set_event_handler(client, ^(xpc_object_t e) { printf("client event %p\n", e); });
  xpc_connection_resume(client);

  xpc_object_t m = xpc_dictionary_create(NULL, NULL, 0);
  xpc_dictionary_set_int64(m, "v", 41);
  xpc_object_t r = xpc_connection_send_message_with_reply_sync(client, m);
  int64_t sync_v = xpc_dictionary_get_int64(r, "v");
  printf("sync reply v=%lld\n", sync_v);

  __block int64_t async_v = 0;
  dispatch_semaphore_t s = dispatch_semaphore_create(0);
  xpc_connection_send_message_with_reply(client, m, dispatch_get_global_queue(0, 0), ^(xpc_object_t rr) {
    async_v = xpc_dictionary_get_int64(rr, "v");
    printf("async reply v=%lld\n", async_v);
    dispatch_semaphore_signal(s);
  });
  long t = dispatch_semaphore_wait(s, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC));
  printf(!t && sync_v == 42 && async_v == 42 ? "done\n" : "FAILED\n");
  return 0;
}

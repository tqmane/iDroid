// SPDX-License-Identifier: GPL-3.0-or-later

// P2 test: posix_spawn, wait, and a Mach message between two processes through a port
// the parent hands to the child as its bootstrap special port.
#include <mach/mach.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

typedef struct {
  mach_msg_header_t header;
  int value;
  char text[32];
  mach_msg_trailer_t trailer;
} msg_t;

static int child(void) {
  mach_port_t bs = MACH_PORT_NULL;
  kern_return_t kr = task_get_special_port(mach_task_self(), TASK_BOOTSTRAP_PORT, &bs);
  printf("child: pid %d ppid %d bootstrap %#x kr %d\n", getpid(), getppid(), bs, kr);
  msg_t m = {0};
  m.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
  m.header.msgh_size = sizeof m - sizeof m.trailer;
  m.header.msgh_remote_port = bs;
  m.header.msgh_id = 4242;
  m.value = getpid();
  strcpy(m.text, "hello across processes");
  kr = mach_msg(&m.header, MACH_SEND_MSG, m.header.msgh_size, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
  printf("child: send kr %#x\n", kr);
  return 7;
}

int main(int argc, char** argv) {
  setvbuf(stdout, NULL, _IONBF, 0);
  if (argc > 1 && !strcmp(argv[1], "child")) return child();

  mach_port_t port;
  mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
  mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);

  posix_spawnattr_t attr;
  posix_spawnattr_init(&attr);
  posix_spawnattr_setspecialport_np(&attr, port, TASK_BOOTSTRAP_PORT);
  pid_t pid = 0;
  char* cargv[] = {argv[0], "child", NULL};
  int r = posix_spawn(&pid, argv[0], NULL, &attr, cargv, environ);
  printf("parent: pid %d spawned %d (r %d)\n", getpid(), pid, r);

  msg_t m = {0};
  kern_return_t kr = mach_msg(&m.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof m, port, 5000, MACH_PORT_NULL);
  printf("parent: receive kr %#x id %d value %d text '%s'\n", kr, m.header.msgh_id, m.value, m.text);

  int status = 0;
  pid_t w = waitpid(pid, &status, 0);
  printf("parent: waitpid %d exited %d status %d\n", w, WIFEXITED(status), WEXITSTATUS(status));
  printf("done\n");
  return 0;
}

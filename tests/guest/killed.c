// SPDX-License-Identifier: GPL-3.0-or-later

// A child that is killed (SIGKILL: it never runs again) must be noticed: its parent's
// kqueue gets NOTE_EXIT and wait4 reports the signal.
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/event.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char** environ;

static int child_main(void) {
  while (1) pause();
  return 0;
}

int main(int argc, char** argv) {
  if (argc > 1 && !strcmp(argv[1], "child")) return child_main();
  int bad = 0;
  pid_t pid = 0;
  char* args[] = {argv[0], "child", NULL};
  if (posix_spawn(&pid, argv[0], NULL, NULL, args, environ) != 0) { printf("spawn failed\nFAILED\n"); return 0; }

  // (Among many children: launchd has hundreds.)
  enum { kOthers = 150 };
  static pid_t others[kOthers];
  for (int i = 0; i < kOthers; ++i) posix_spawn(&others[i], argv[0], NULL, NULL, args, environ);
  pid_t first = pid;
  if (posix_spawn(&pid, argv[0], NULL, NULL, args, environ) != 0) { printf("spawn failed\nFAILED\n"); return 0; }

  int kq = kqueue();
  struct kevent ev;
  EV_SET(&ev, pid, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, NULL);
  kevent(kq, &ev, 1, NULL, 0, NULL);
  usleep(200 * 1000);

  time_t t0 = time(NULL);
  kill(pid, SIGKILL);
  struct timespec to = {10, 0};
  int n = kevent(kq, NULL, 0, &ev, 1, &to);
  printf("kevent: %d event(s), NOTE_EXIT %s, after %ld s\n", n, n == 1 && (ev.fflags & NOTE_EXIT) ? "yes" : "no",
         (long)(time(NULL) - t0));
  bad += !(n == 1 && (ev.fflags & NOTE_EXIT));

  int st = 0;
  pid_t r = waitpid(pid, &st, WNOHANG);
  printf("waitpid: %s, signal %d\n", r == pid ? "reaped" : "not reaped", WIFSIGNALED(st) ? WTERMSIG(st) : 0);
  bad += !(r == pid && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);

  kill(first, SIGKILL);
  for (int i = 0; i < kOthers; ++i) kill(others[i], SIGKILL);
  int reaped = 0;
  for (int i = 0; i < 100 && reaped < kOthers + 1; ++i) {
    while (waitpid(-1, &st, WNOHANG) > 0) ++reaped;
    usleep(50 * 1000);
  }
  printf("the others: %d of %d reaped\n", reaped, kOthers + 1);
  bad += reaped != kOthers + 1;
  printf(bad ? "FAILED\n" : "done\n");
  return 0;
}

// SPDX-License-Identifier: GPL-3.0-or-later

// kill()'s permission check: a sender that is not root needs its real or effective UID to
// match the target's real or saved UID, except for SIGCONT within a session; a group signal
// passes over the members it may not signal, failing with EPERM if the group exists but none
// is signalled. A root parent makes the target and a UID-501
// actor. Every signal goes to a process made here, never to the runner, group 0 or all.
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

static int bad;

// kill(pid, sig) answers 0, or fails with `want` as errno.
static void expect(const char* what, pid_t pid, int sig, int want) {
  errno = 0;
  int r = kill(pid, sig);
  int got = r ? errno : 0;
  printf("%s: %d (errno %d)\n", what, r, got);
  if (got != want) bad = 1;
}

// A child that waits to be signalled; the alarm ends it if no signal comes.
static pid_t waiter(pid_t group) {
  pid_t pid = fork();
  if (pid == 0) {
    if (group >= 0) setpgid(0, group);
    alarm(30);
    for (;;) pause();
  }
  if (pid > 0 && group >= 0) setpgid(pid, group ? group : pid);
  return pid;
}

static void ends_by(const char* what, pid_t pid, int sig) {
  int st = 0;
  int ok = waitpid(pid, &st, 0) == pid && WIFSIGNALED(st) && WTERMSIG(st) == sig;
  printf("%s ends by signal %d: %d\n", what, sig, ok);
  if (!ok) bad = 1;
}

static void actor(pid_t target, pid_t zombie) {
  if (setgid(501) != 0 || setuid(501) != 0) _exit(2);
  expect("probe of a root process", target, 0, EPERM);
  expect("SIGKILL of a root process", target, SIGKILL, EPERM);
  expect("probe of a root group", -target, 0, EPERM);
  expect("SIGKILL of a root group", -target, SIGKILL, EPERM);
  expect("SIGCONT within the session", target, SIGCONT, 0);
  expect("missing process", 99999, 0, ESRCH);

  // An unreaped exited process takes a signal from anyone, once its parent has seen it end.
  for (int i = 0; i < 100 && kill(zombie, 0) != 0; ++i) usleep(50 * 1000);
  expect("probe of a root zombie", zombie, 0, 0);
  expect("SIGKILL of a root zombie", zombie, SIGKILL, 0);
  // Its group exists until it is reaped, with nobody in it to signal.
  expect("probe of a zombie's group", -zombie, 0, EPERM);
  expect("missing group", -99999, 0, ESRCH);

  pid_t own = waiter(-1);
  if (own < 0) _exit(3);
  expect("probe of an own child", own, 0, 0);
  expect("SIGKILL of an own child", own, SIGKILL, 0);
  ends_by("own child", own, SIGKILL);

  pid_t peer = waiter(target);
  if (peer < 0) _exit(3);
  expect("SIGKILL of a mixed group", -target, SIGKILL, 0);
  ends_by("own group member", peer, SIGKILL);

  if (setsid() < 0) _exit(4);
  expect("SIGCONT from another session", target, SIGCONT, EPERM);
  _exit(bad);
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  if (geteuid() != 0) {
    printf("not root\nFAILED\n");
    return 0;
  }
  pid_t target = waiter(0);
  pid_t zombie = target > 0 ? fork() : -1;
  if (zombie == 0) {
    setpgid(0, 0);
    _exit(0);
  }
  if (zombie > 0) setpgid(zombie, zombie);
  pid_t sender = zombie > 0 ? fork() : -1;
  if (sender == 0) actor(target, zombie);
  int st = 0;
  if (sender < 0 || waitpid(sender, &st, 0) != sender || !WIFEXITED(st) || WEXITSTATUS(st)) bad = 1;
  if (zombie > 0) waitpid(zombie, &st, 0);
  if (target > 0) {
    // Still running: none of the refused signals reached it.
    if (waitpid(target, &st, WNOHANG) != 0) {
      printf("target ended early\n");
      bad = 1;
    } else {
      expect("SIGKILL from root", target, SIGKILL, 0);
      ends_by("target", target, SIGKILL);
    }
  }
  printf(bad ? "FAILED\n" : "done\n");
  return 0;
}

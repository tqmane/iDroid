// SPDX-License-Identifier: GPL-3.0-or-later

// Verifies two behaviors required by git, Go os/exec, and BIND dig:
// 1. FD_CLOEXEC descriptors are closed across execve(), posix_spawn(), and
//    posix_spawn dup2(fd, fd) (matching XNU), while posix_spawn
//    addinherit_np(fd) clears FD_CLOEXEC.
// 2. sigwait() blocks until a matching signal arrives from pthread_kill()
//    or kill(getpid(), sig), writes the signal number, and returns 0.
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;

static int child_mode(const char* mode, const char* fd_arg) {
  int fd = fd_arg ? atoi(fd_arg) : -1;
  if (strcmp(mode, "expect-closed") == 0) {
    if (fd < 0) return 2;
    errno = 0;
    return fcntl(fd, F_GETFD) < 0 && errno == EBADF ? 0 : 10;
  }
  if (strcmp(mode, "expect-open") == 0) {
    if (fd < 0) return 2;
    int fl = fcntl(fd, F_GETFD);
    if (fl < 0 || (fl & FD_CLOEXEC)) return 11;
    return write(fd, "OK", 2) == 2 ? 0 : 12;
  }
  return 3;
}

static int test_exec_cloexec(const char* self_path) {
  int p[2];
  if (pipe(p) != 0) return 1;
  if (fcntl(p[1], F_SETFD, FD_CLOEXEC) != 0) {
    close(p[0]);
    close(p[1]);
    return 2;
  }
  char fd_str[32];
  snprintf(fd_str, sizeof fd_str, "%d", p[1]);
  pid_t pid = fork();
  if (pid < 0) {
    close(p[0]);
    close(p[1]);
    return 3;
  }
  if (pid == 0) {
    close(p[0]);
    char* argv[] = {(char*)self_path, (char*)"expect-closed", fd_str, NULL};
    execve(self_path, argv, environ);
    _exit(127);
  }
  close(p[1]);
  char buf[8];
  ssize_t n = read(p[0], buf, sizeof buf);
  close(p[0]);
  int st = 0;
  if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) return 4;
  return n == 0 ? 0 : 5;
}

static int test_spawn_cloexec(const char* self_path) {
  int p[2];
  if (pipe(p) != 0) return 1;
  if (fcntl(p[1], F_SETFD, FD_CLOEXEC) != 0) {
    close(p[0]);
    close(p[1]);
    return 2;
  }
  char fd_str[32];
  snprintf(fd_str, sizeof fd_str, "%d", p[1]);
  pid_t pid = -1;
  char* argv[] = {(char*)self_path, (char*)"expect-closed", fd_str, NULL};
  int rc = posix_spawn(&pid, self_path, NULL, NULL, argv, environ);
  close(p[1]);
  if (rc != 0) {
    close(p[0]);
    return 3;
  }
  char buf[8];
  ssize_t n = read(p[0], buf, sizeof buf);
  close(p[0]);
  int st = 0;
  if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) return 4;
  return n == 0 ? 0 : 5;
}

static int test_spawn_dup2_self_preserves_cloexec(const char* self_path) {
  int p[2];
  if (pipe(p) != 0) return 1;
  if (fcntl(p[1], F_SETFD, FD_CLOEXEC) != 0) {
    close(p[0]);
    close(p[1]);
    return 2;
  }
  posix_spawn_file_actions_t fa;
  if (posix_spawn_file_actions_init(&fa) != 0) {
    close(p[0]);
    close(p[1]);
    return 3;
  }
  int bad = 0;
  if (posix_spawn_file_actions_adddup2(&fa, p[1], p[1]) != 0) {
    bad = 4;
  } else {
    char fd_str[32];
    snprintf(fd_str, sizeof fd_str, "%d", p[1]);
    pid_t pid = -1;
    char* argv[] = {(char*)self_path, (char*)"expect-closed", fd_str, NULL};
    int rc = posix_spawn(&pid, self_path, &fa, NULL, argv, environ);
    close(p[1]);
    p[1] = -1;
    if (rc != 0) {
      bad = 5;
    } else {
      char buf[8] = {};
      ssize_t n = read(p[0], buf, sizeof buf);
      int st = 0;
      if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) bad = 6;
      else if (n != 0) bad = 7;
    }
  }
  posix_spawn_file_actions_destroy(&fa);
  close(p[0]);
  if (p[1] >= 0) close(p[1]);
  return bad;
}

static int test_spawn_inherit_clears_cloexec(const char* self_path) {
  int p[2];
  if (pipe(p) != 0) return 1;
  if (fcntl(p[1], F_SETFD, FD_CLOEXEC) != 0) {
    close(p[0]);
    close(p[1]);
    return 2;
  }
  posix_spawn_file_actions_t fa;
  if (posix_spawn_file_actions_init(&fa) != 0) {
    close(p[0]);
    close(p[1]);
    return 3;
  }
  int bad = 0;
  if (posix_spawn_file_actions_addinherit_np(&fa, p[1]) != 0) {
    bad = 4;
  } else {
    char fd_str[32];
    snprintf(fd_str, sizeof fd_str, "%d", p[1]);
    pid_t pid = -1;
    char* argv[] = {(char*)self_path, (char*)"expect-open", fd_str, NULL};
    int rc = posix_spawn(&pid, self_path, &fa, NULL, argv, environ);
    close(p[1]);
    p[1] = -1;
    if (rc != 0) {
      bad = 5;
    } else {
      char buf[8] = {};
      ssize_t n = read(p[0], buf, sizeof buf);
      int st = 0;
      if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) bad = 6;
      else if (n != 2 || memcmp(buf, "OK", 2) != 0) bad = 7;
    }
  }
  posix_spawn_file_actions_destroy(&fa);
  close(p[0]);
  if (p[1] >= 0) close(p[1]);
  return bad;
}

struct WaitCtx {
  sigset_t set;
  pthread_mutex_t mu;
  pthread_cond_t cv;
  int ready;
  int got_sig;
  int rc;
};

static void* sigwait_worker(void* arg) {
  struct WaitCtx* ctx = (struct WaitCtx*)arg;
  pthread_mutex_lock(&ctx->mu);
  ctx->ready = 1;
  pthread_cond_signal(&ctx->cv);
  pthread_mutex_unlock(&ctx->mu);
  int sig = 0;
  ctx->rc = sigwait(&ctx->set, &sig);
  ctx->got_sig = sig;
  return NULL;
}

static int run_sigwait_case(int send_sig, int use_pthread_kill) {
  sigset_t mask, oldmask;
  sigemptyset(&mask);
  sigaddset(&mask, send_sig);
  if (pthread_sigmask(SIG_BLOCK, &mask, &oldmask) != 0) return 1;

  struct WaitCtx ctx;
  memset(&ctx, 0, sizeof ctx);
  ctx.set = mask;
  pthread_mutex_init(&ctx.mu, NULL);
  pthread_cond_init(&ctx.cv, NULL);

  pthread_t thr;
  int bad = 0;
  if (pthread_create(&thr, NULL, sigwait_worker, &ctx) != 0) {
    bad = 2;
  } else {
    pthread_mutex_lock(&ctx.mu);
    while (!ctx.ready) pthread_cond_wait(&ctx.cv, &ctx.mu);
    pthread_mutex_unlock(&ctx.mu);
    usleep(50 * 1000);
    int krc = use_pthread_kill ? pthread_kill(thr, send_sig) : kill(getpid(), send_sig);
    if (krc != 0) bad = 3;
    pthread_join(thr, NULL);
    if (!bad && (ctx.rc != 0 || ctx.got_sig != send_sig)) bad = 4;
  }

  pthread_cond_destroy(&ctx.cv);
  pthread_mutex_destroy(&ctx.mu);
  pthread_sigmask(SIG_SETMASK, &oldmask, NULL);
  return bad;
}

int main(int argc, char** argv) {
  if (argc >= 2) return child_mode(argv[1], argc >= 3 ? argv[2] : NULL);

  char self_path[1024];
  uint32_t sz = sizeof self_path;
  if (_NSGetExecutablePath(self_path, &sz) != 0) {
    fprintf(stderr, "cloexec_sigwait: _NSGetExecutablePath failed\n");
    return 1;
  }
  int r;
  if ((r = test_exec_cloexec(self_path)) != 0) {
    fprintf(stderr, "cloexec_sigwait: test_exec_cloexec failed (%d)\n", r);
    return 1;
  }
  if ((r = test_spawn_cloexec(self_path)) != 0) {
    fprintf(stderr, "cloexec_sigwait: test_spawn_cloexec failed (%d)\n", r);
    return 1;
  }
  if ((r = test_spawn_dup2_self_preserves_cloexec(self_path)) != 0) {
    fprintf(stderr, "cloexec_sigwait: test_spawn_dup2_self_preserves_cloexec failed (%d)\n", r);
    return 1;
  }
  if ((r = test_spawn_inherit_clears_cloexec(self_path)) != 0) {
    fprintf(stderr, "cloexec_sigwait: test_spawn_inherit_clears_cloexec failed (%d)\n", r);
    return 1;
  }
  if ((r = run_sigwait_case(SIGUSR1, 1)) != 0) {
    fprintf(stderr, "cloexec_sigwait: pthread_kill sigwait failed (%d)\n", r);
    return 1;
  }
  if ((r = run_sigwait_case(SIGTERM, 0)) != 0) {
    fprintf(stderr, "cloexec_sigwait: kill(self, SIGTERM) sigwait failed (%d)\n", r);
    return 1;
  }
  printf("done\n");
  return 0;
}

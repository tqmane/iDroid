// SPDX-License-Identifier: GPL-3.0-or-later
//
// Minimal self-contained POSIX shell for running Debian/Procursus package maintainer scripts
// (preinst, postinst, prerm, postrm) on iOS/iPadOS before a full /var/jb/bin/sh (dash/bash)
// package is unpacked. Installed at /usr/libexec/idroid-sh and linked from /var/jb/bin/sh
// only while no bootstrap shell binary is present.

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <limits.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

#define MAX_VARS 256
#define MAX_ARGS 256
#define MAX_TOKS 4096

typedef struct {
  char *name;
  char *val;
} ShellVar;

static ShellVar g_vars[MAX_VARS];
static int g_nvars = 0;
static bool g_errexit = false;
static bool g_xtrace = false;
static int g_last_status = 0;
static bool g_should_exit = false;
static int g_exit_code = 0;

static char *g_script_arg0 = NULL;
static char **g_pos_args = NULL;
static int g_npos_args = 0;

static void wake_installd(void) {
  int fd = open("/private/var/mobile/Media/iDroidInbox/.wake", O_WRONLY | O_NONBLOCK | O_CLOEXEC);
  if (fd >= 0) {
    ssize_t wr = write(fd, "1", 1);
    (void)wr;
    close(fd);
  }
}

static char *xstrdup(const char *s) {
  char *p = strdup(s ? s : "");
  if (!p) _exit(2);
  return p;
}

static const char *get_var(const char *name) {
  for (int i = 0; i < g_nvars; ++i) {
    if (strcmp(g_vars[i].name, name) == 0) return g_vars[i].val;
  }
  return getenv(name);
}

static void set_var(const char *name, const char *val, bool export_env) {
  for (int i = 0; i < g_nvars; ++i) {
    if (strcmp(g_vars[i].name, name) == 0) {
      free(g_vars[i].val);
      g_vars[i].val = xstrdup(val);
      if (export_env || getenv(name) != NULL) setenv(name, val, 1);
      return;
    }
  }
  if (g_nvars < MAX_VARS) {
    g_vars[g_nvars].name = xstrdup(name);
    g_vars[g_nvars].val = xstrdup(val);
    ++g_nvars;
  }
  if (export_env || getenv(name) != NULL) setenv(name, val, 1);
}

static void unset_var(const char *name) {
  for (int i = 0; i < g_nvars; ++i) {
    if (strcmp(g_vars[i].name, name) == 0) {
      free(g_vars[i].name);
      free(g_vars[i].val);
      g_vars[i] = g_vars[--g_nvars];
      break;
    }
  }
  unsetenv(name);
}

typedef struct {
  char *data;
  size_t len;
  size_t cap;
} Buf;

static void buf_init(Buf *b) {
  b->cap = 64;
  b->len = 0;
  b->data = (char *)malloc(b->cap);
  if (!b->data) _exit(2);
  b->data[0] = '\0';
}

static void buf_putc(Buf *b, char c) {
  if (b->len + 2 > b->cap) {
    b->cap *= 2;
    b->data = (char *)realloc(b->data, b->cap);
    if (!b->data) _exit(2);
  }
  b->data[b->len++] = c;
  b->data[b->len] = '\0';
}

static void buf_puts(Buf *b, const char *s) {
  if (!s) return;
  while (*s) buf_putc(b, *s++);
}

static bool is_name_start(char c) { return isalpha((unsigned char)c) || c == '_'; }
static bool is_name_char(char c) { return isalnum((unsigned char)c) || c == '_'; }

static size_t expand_dollar(const char *s, size_t i, Buf *out) {
  // s[i] == '$'
  char numbuf[32];
  char c = s[i + 1];
  if (!c) {
    buf_putc(out, '$');
    return i + 1;
  }
  if (c == '?') {
    snprintf(numbuf, sizeof(numbuf), "%d", g_last_status);
    buf_puts(out, numbuf);
    return i + 2;
  }
  if (c == '$') {
    snprintf(numbuf, sizeof(numbuf), "%d", (int)getpid());
    buf_puts(out, numbuf);
    return i + 2;
  }
  if (c == '#') {
    snprintf(numbuf, sizeof(numbuf), "%d", g_npos_args);
    buf_puts(out, numbuf);
    return i + 2;
  }
  if (c == '0') {
    buf_puts(out, g_script_arg0 ? g_script_arg0 : "sh");
    return i + 2;
  }
  if (c >= '1' && c <= '9') {
    int idx = (c - '1');
    if (idx < g_npos_args) buf_puts(out, g_pos_args[idx]);
    return i + 2;
  }
  if (c == '@' || c == '*') {
    for (int k = 0; k < g_npos_args; ++k) {
      if (k > 0) buf_putc(out, ' ');
      buf_puts(out, g_pos_args[k]);
    }
    return i + 2;
  }
  if (c == '{') {
    size_t j = i + 2;
    while (s[j] && s[j] != '}') ++j;
    if (!s[j]) {
      buf_putc(out, '$');
      return i + 1;
    }
    size_t body_len = j - (i + 2);
    char *body = (char *)malloc(body_len + 1);
    if (!body) _exit(2);
    memcpy(body, s + i + 2, body_len);
    body[body_len] = '\0';

    char *colon_dash = strstr(body, ":-");
    const char *defval = NULL;
    if (colon_dash) {
      *colon_dash = '\0';
      defval = colon_dash + 2;
    }
    const char *v = NULL;
    if (strcmp(body, "?") == 0) {
      snprintf(numbuf, sizeof(numbuf), "%d", g_last_status);
      v = numbuf;
    } else if (strcmp(body, "#") == 0) {
      snprintf(numbuf, sizeof(numbuf), "%d", g_npos_args);
      v = numbuf;
    } else if (body[0] >= '1' && body[0] <= '9' && body[1] == '\0') {
      int idx = body[0] - '1';
      v = (idx < g_npos_args) ? g_pos_args[idx] : "";
    } else {
      v = get_var(body);
    }
    if (v && v[0]) {
      buf_puts(out, v);
    } else if (defval) {
      buf_puts(out, defval);
    }
    free(body);
    return j + 1;
  }
  if (is_name_start(c)) {
    size_t j = i + 1;
    while (is_name_char(s[j])) ++j;
    size_t nlen = j - (i + 1);
    char name[128];
    if (nlen >= sizeof(name)) nlen = sizeof(name) - 1;
    memcpy(name, s + i + 1, nlen);
    name[nlen] = '\0';
    const char *v = get_var(name);
    if (v) buf_puts(out, v);
    return j;
  }
  buf_putc(out, '$');
  return i + 1;
}

static char *expand_word(const char *raw) {
  Buf b;
  buf_init(&b);
  bool in_sq = false, in_dq = false;
  for (size_t i = 0; raw[i];) {
    char c = raw[i];
    if (c == '\\' && !in_sq) {
      if (raw[i + 1]) {
        buf_putc(&b, raw[i + 1]);
        i += 2;
      } else {
        ++i;
      }
      continue;
    }
    if (c == '\'' && !in_dq) {
      in_sq = !in_sq;
      ++i;
      continue;
    }
    if (c == '"' && !in_sq) {
      in_dq = !in_dq;
      ++i;
      continue;
    }
    if (c == '$' && !in_sq) {
      i = expand_dollar(raw, i, &b);
      continue;
    }
    if (c == '~' && i == 0 && !in_sq && !in_dq && (raw[1] == '\0' || raw[1] == '/')) {
      const char *home = get_var("HOME");
      buf_puts(&b, home ? home : "/var/root");
      ++i;
      continue;
    }
    buf_putc(&b, c);
    ++i;
  }
  return b.data;
}

typedef enum {
  TOK_WORD,
  TOK_SEMI,     // ;
  TOK_NL,       // \n
  TOK_AND,      // &&
  TOK_OR,       // ||
  TOK_PIPE,     // |
  TOK_DSSEMI,   // ;;
  TOK_LPAREN,   // (
  TOK_RPAREN,   // )
  TOK_REDIR     // >, >>, <, 2>, 2>>, 2>&1, >&2, >/dev/null etc.
} TokKind;

typedef struct {
  TokKind kind;
  char *text;
} Tok;

typedef struct {
  Tok *v;
  int n;
  int pos;
} Lex;

static void push_tok(Tok *arr, int *n, TokKind k, const char *s) {
  if (*n >= MAX_TOKS) return;
  arr[*n].kind = k;
  arr[*n].text = xstrdup(s);
  (*n)++;
}

static int tokenize(const char *src, Tok *out) {
  int n = 0;
  size_t i = 0;
  while (src[i]) {
    if (src[i] == '\\' && src[i + 1] == '\n') {
      i += 2;
      continue;
    }
    if (src[i] == ' ' || src[i] == '\t' || src[i] == '\r') {
      ++i;
      continue;
    }
    if (src[i] == '#') {
      while (src[i] && src[i] != '\n') ++i;
      continue;
    }
    if (src[i] == '\n') {
      push_tok(out, &n, TOK_NL, "\n");
      ++i;
      continue;
    }
    if (src[i] == ';' && src[i + 1] == ';') {
      push_tok(out, &n, TOK_DSSEMI, ";;");
      i += 2;
      continue;
    }
    if (src[i] == ';') {
      push_tok(out, &n, TOK_SEMI, ";");
      ++i;
      continue;
    }
    if (src[i] == '&' && src[i + 1] == '&') {
      push_tok(out, &n, TOK_AND, "&&");
      i += 2;
      continue;
    }
    if (src[i] == '|' && src[i + 1] == '|') {
      push_tok(out, &n, TOK_OR, "||");
      i += 2;
      continue;
    }
    if (src[i] == '|') {
      push_tok(out, &n, TOK_PIPE, "|");
      ++i;
      continue;
    }
    if (src[i] == '(') {
      push_tok(out, &n, TOK_LPAREN, "(");
      ++i;
      continue;
    }
    if (src[i] == ')') {
      push_tok(out, &n, TOK_RPAREN, ")");
      ++i;
      continue;
    }
    // Redirections: [012]?>, >>, >&[12], <
    if ((src[i] == '>' || src[i] == '<') ||
        ((src[i] == '0' || src[i] == '1' || src[i] == '2') && (src[i + 1] == '>' || src[i + 1] == '<'))) {
      Buf rb;
      buf_init(&rb);
      if (isdigit((unsigned char)src[i])) buf_putc(&rb, src[i++]);
      char op = src[i++];
      buf_putc(&rb, op);
      if (src[i] == op && op == '>') buf_putc(&rb, src[i++]);
      else if (src[i] == '&') {
        buf_putc(&rb, src[i++]);
        while (isdigit((unsigned char)src[i]) || src[i] == '-') buf_putc(&rb, src[i++]);
        push_tok(out, &n, TOK_REDIR, rb.data);
        free(rb.data);
        continue;
      }
      while (src[i] == ' ' || src[i] == '\t') ++i;
      buf_putc(&rb, ':');
      bool sq = false, dq = false;
      while (src[i]) {
        char c = src[i];
        if (!sq && !dq && (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ';' || c == '|' || c == '&' || c == ')' || c == '<' || c == '>')) break;
        if (c == '\\' && !sq && src[i + 1]) {
          buf_putc(&rb, c);
          buf_putc(&rb, src[i + 1]);
          i += 2;
          continue;
        }
        if (c == '\'' && !dq) sq = !sq;
        else if (c == '"' && !sq) dq = !dq;
        buf_putc(&rb, c);
        ++i;
      }
      push_tok(out, &n, TOK_REDIR, rb.data);
      free(rb.data);
      continue;
    }

    Buf wb;
    buf_init(&wb);
    bool sq = false, dq = false;
    while (src[i]) {
      char c = src[i];
      if (!sq && c == '\\' && src[i + 1] == '\n') {
        i += 2;
        continue;
      }
      if (!sq && !dq && (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ';' || c == '|' || c == '&' || c == '(' || c == ')' || c == '<' || c == '>')) {
        break;
      }
      if (c == '\\' && !sq && src[i + 1]) {
        buf_putc(&wb, c);
        buf_putc(&wb, src[i + 1]);
        i += 2;
        continue;
      }
      if (c == '\'' && !dq) sq = !sq;
      else if (c == '"' && !sq) dq = !dq;
      buf_putc(&wb, c);
      ++i;
    }
    push_tok(out, &n, TOK_WORD, wb.data);
    free(wb.data);
  }
  return n;
}

static bool resolve_executable(const char *cmd, char *out, size_t out_sz) {
  if (strchr(cmd, '/')) {
    if (access(cmd, X_OK) == 0) {
      snprintf(out, out_sz, "%s", cmd);
      return true;
    }
    return false;
  }
  const char *path_env = get_var("PATH");
  if (!path_env || !path_env[0]) {
    path_env = "/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/sbin:/var/jb/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/libexec";
  }
  char *copy = xstrdup(path_env);
  char *save = NULL;
  for (char *dir = strtok_r(copy, ":", &save); dir; dir = strtok_r(NULL, ":", &save)) {
    snprintf(out, out_sz, "%s/%s", dir[0] ? dir : ".", cmd);
    struct stat st;
    if (stat(out, &st) == 0 && S_ISREG(st.st_mode) && access(out, X_OK) == 0) {
      free(copy);
      return true;
    }
  }
  free(copy);
  return false;
}

static int mkdir_p(const char *path) {
  char tmp[PATH_MAX];
  snprintf(tmp, sizeof(tmp), "%s", path);
  size_t len = strlen(tmp);
  if (len == 0) return 0;
  if (len > 1 && tmp[len - 1] == '/') tmp[len - 1] = '\0';
  for (char *p = tmp + 1; *p; ++p) {
    if (*p == '/') {
      *p = '\0';
      mkdir(tmp, 0755);
      *p = '/';
    }
  }
  struct stat st;
  if (stat(tmp, &st) == 0 && S_ISDIR(st.st_mode)) return 0;
  if (mkdir(tmp, 0755) == 0 || errno == EEXIST) return 0;
  return 1;
}

static int rm_rf(const char *path, bool recursive, bool force) {
  struct stat st;
  if (lstat(path, &st) != 0) return force ? 0 : 1;
  if (S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode)) {
    if (!recursive) {
      if (rmdir(path) == 0) return 0;
      return force ? 0 : 1;
    }
    DIR *d = opendir(path);
    if (d) {
      struct dirent *de;
      while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[PATH_MAX];
        snprintf(child, sizeof(child), "%s/%s", path, de->d_name);
        rm_rf(child, true, force);
      }
      closedir(d);
    }
    if (rmdir(path) != 0 && !force) return 1;
    return 0;
  }
  if (unlink(path) != 0 && !force) return 1;
  return 0;
}

static int eval_test_expr(int argc, char **argv, int *pos);

static int eval_test_primary(int argc, char **argv, int *pos) {
  if (*pos >= argc) return 1;
  const char *tok = argv[*pos];
  if (strcmp(tok, "!") == 0) {
    (*pos)++;
    return eval_test_primary(argc, argv, pos) == 0 ? 1 : 0;
  }
  if (strcmp(tok, "(") == 0) {
    (*pos)++;
    int r = eval_test_expr(argc, argv, pos);
    if (*pos < argc && strcmp(argv[*pos], ")") == 0) (*pos)++;
    return r;
  }
  if (*pos + 2 < argc) {
    const char *op = argv[*pos + 1];
    const char *rhs = argv[*pos + 2];
    if (strcmp(op, "=") == 0 || strcmp(op, "==") == 0) {
      *pos += 3;
      return strcmp(tok, rhs) == 0 ? 0 : 1;
    }
    if (strcmp(op, "!=") == 0) {
      *pos += 3;
      return strcmp(tok, rhs) != 0 ? 0 : 1;
    }
    if (strcmp(op, "-eq") == 0 || strcmp(op, "-ne") == 0 || strcmp(op, "-lt") == 0 ||
        strcmp(op, "-le") == 0 || strcmp(op, "-gt") == 0 || strcmp(op, "-ge") == 0) {
      long a = strtol(tok, NULL, 10), b = strtol(rhs, NULL, 10);
      *pos += 3;
      if (strcmp(op, "-eq") == 0) return a == b ? 0 : 1;
      if (strcmp(op, "-ne") == 0) return a != b ? 0 : 1;
      if (strcmp(op, "-lt") == 0) return a < b ? 0 : 1;
      if (strcmp(op, "-le") == 0) return a <= b ? 0 : 1;
      if (strcmp(op, "-gt") == 0) return a > b ? 0 : 1;
      return a >= b ? 0 : 1;
    }
  }
  if (tok[0] == '-' && tok[1] && tok[2] == '\0' && *pos + 1 < argc) {
    const char *arg = argv[*pos + 1];
    struct stat st;
    switch (tok[1]) {
      case 'z': *pos += 2; return arg[0] == '\0' ? 0 : 1;
      case 'n': *pos += 2; return arg[0] != '\0' ? 0 : 1;
      case 'e': *pos += 2; return stat(arg, &st) == 0 ? 0 : 1;
      case 'f': *pos += 2; return (stat(arg, &st) == 0 && S_ISREG(st.st_mode)) ? 0 : 1;
      case 'd': *pos += 2; return (stat(arg, &st) == 0 && S_ISDIR(st.st_mode)) ? 0 : 1;
      case 'L': case 'h': *pos += 2; return (lstat(arg, &st) == 0 && S_ISLNK(st.st_mode)) ? 0 : 1;
      case 's': *pos += 2; return (stat(arg, &st) == 0 && st.st_size > 0) ? 0 : 1;
      case 'r': *pos += 2; return access(arg, R_OK) == 0 ? 0 : 1;
      case 'w': *pos += 2; return access(arg, W_OK) == 0 ? 0 : 1;
      case 'x': *pos += 2; return access(arg, X_OK) == 0 ? 0 : 1;
      default: break;
    }
  }
  (*pos)++;
  return tok[0] != '\0' ? 0 : 1;
}

static int eval_test_and(int argc, char **argv, int *pos) {
  int r = eval_test_primary(argc, argv, pos);
  while (*pos < argc && strcmp(argv[*pos], "-a") == 0) {
    (*pos)++;
    int r2 = eval_test_primary(argc, argv, pos);
    r = (r == 0 && r2 == 0) ? 0 : 1;
  }
  return r;
}

static int eval_test_expr(int argc, char **argv, int *pos) {
  int r = eval_test_and(argc, argv, pos);
  while (*pos < argc && strcmp(argv[*pos], "-o") == 0) {
    (*pos)++;
    int r2 = eval_test_and(argc, argv, pos);
    r = (r == 0 || r2 == 0) ? 0 : 1;
  }
  return r;
}

static int builtin_test(int argc, char **argv) {
  if (strcmp(argv[0], "[") == 0) {
    if (argc < 2 || strcmp(argv[argc - 1], "]") != 0) return 2;
    argc--;
  }
  if (argc <= 1) return 1;
  int pos = 1;
  return eval_test_expr(argc, argv, &pos);
}

static bool is_assignment_word(const char *s, size_t *eq_pos) {
  if (!is_name_start(s[0])) return false;
  size_t i = 1;
  while (is_name_char(s[i])) ++i;
  if (s[i] != '=') return false;
  *eq_pos = i;
  return true;
}

typedef struct {
  int target_fd;
  int saved_fd;
} SavedFd;

static bool apply_redirs(int nredirs, char **redirs, SavedFd *saved, int *nsaved) {
  *nsaved = 0;
  for (int i = 0; i < nredirs; ++i) {
    const char *r = redirs[i];
    int fd = (r[0] >= '0' && r[0] <= '2') ? (r[0] - '0') : (r[0] == '<' ? 0 : 1);
    const char *p = (r[0] >= '0' && r[0] <= '2') ? r + 1 : r;
    int sfd = dup(fd);
    if (sfd >= 0) {
      fcntl(sfd, F_SETFD, FD_CLOEXEC);
      saved[*nsaved].target_fd = fd;
      saved[*nsaved].saved_fd = sfd;
      (*nsaved)++;
    }
    if (strncmp(p, ">&", 2) == 0) {
      if (p[2] == '-') {
        close(fd);
      } else {
        int dst = atoi(p + 2);
        if (dup2(dst, fd) < 0) return false;
      }
      continue;
    }
    int flags = 0;
    const char *colon = strchr(p, ':');
    if (!colon) return false;
    if (p[0] == '<') flags = O_RDONLY;
    else if (p[0] == '>' && p[1] == '>') flags = O_WRONLY | O_CREAT | O_APPEND;
    else flags = O_WRONLY | O_CREAT | O_TRUNC;
    char *target = expand_word(colon + 1);
    int nfd = open(target, flags | O_CLOEXEC, 0644);
    free(target);
    if (nfd < 0) return false;
    if (nfd != fd) {
      if (dup2(nfd, fd) < 0) {
        close(nfd);
        return false;
      }
      close(nfd);
    }
  }
  return true;
}

static void restore_redirs(SavedFd *saved, int nsaved) {
  for (int i = nsaved - 1; i >= 0; --i) {
    dup2(saved[i].saved_fd, saved[i].target_fd);
    close(saved[i].saved_fd);
  }
}

static bool try_builtin(int argc, char **argv, int *status_out) {
  const char *cmd = argv[0];
  if (strcmp(cmd, ":") == 0 || strcmp(cmd, "true") == 0) {
    *status_out = 0;
    return true;
  }
  if (strcmp(cmd, "false") == 0) {
    *status_out = 1;
    return true;
  }
  if (strcmp(cmd, "exit") == 0 || strcmp(cmd, "return") == 0) {
    int code = argc > 1 ? atoi(argv[1]) : g_last_status;
    g_should_exit = true;
    g_exit_code = code & 255;
    *status_out = g_exit_code;
    return true;
  }
  if (strcmp(cmd, "[") == 0 || strcmp(cmd, "test") == 0) {
    *status_out = builtin_test(argc, argv);
    return true;
  }
  if (strcmp(cmd, "echo") == 0) {
    int i = 1;
    bool nl = true;
    if (i < argc && strcmp(argv[i], "-n") == 0) {
      nl = false;
      ++i;
    }
    for (; i < argc; ++i) {
      if (i > (nl ? 1 : 2)) fputc(' ', stdout);
      fputs(argv[i], stdout);
    }
    if (nl) fputc('\n', stdout);
    fflush(stdout);
    *status_out = 0;
    return true;
  }
  if (strcmp(cmd, "printf") == 0) {
    if (argc >= 2) {
      int argi = 2;
      for (const char *f = argv[1]; *f; ++f) {
        if (*f == '\\') {
          ++f;
          if (*f == 'n') fputc('\n', stdout);
          else if (*f == 't') fputc('\t', stdout);
          else if (*f == 'r') fputc('\r', stdout);
          else if (*f) fputc(*f, stdout);
          else break;
        } else if (*f == '%' && f[1] == 's') {
          ++f;
          if (argi < argc) fputs(argv[argi++], stdout);
        } else if (*f == '%' && f[1] == 'd') {
          ++f;
          if (argi < argc) fprintf(stdout, "%ld", strtol(argv[argi++], NULL, 10));
        } else if (*f == '%' && f[1] == '%') {
          ++f;
          fputc('%', stdout);
        } else {
          fputc(*f, stdout);
        }
      }
      fflush(stdout);
    }
    *status_out = 0;
    return true;
  }
  if (strcmp(cmd, "cd") == 0) {
    const char *dir = argc > 1 ? argv[1] : get_var("HOME");
    *status_out = (dir && chdir(dir) == 0) ? 0 : 1;
    return true;
  }
  if (strcmp(cmd, "export") == 0) {
    for (int i = 1; i < argc; ++i) {
      size_t eq = 0;
      if (is_assignment_word(argv[i], &eq)) {
        argv[i][eq] = '\0';
        set_var(argv[i], argv[i] + eq + 1, true);
        argv[i][eq] = '=';
      } else {
        const char *v = get_var(argv[i]);
        set_var(argv[i], v ? v : "", true);
      }
    }
    *status_out = 0;
    return true;
  }
  if (strcmp(cmd, "unset") == 0) {
    for (int i = 1; i < argc; ++i) unset_var(argv[i]);
    *status_out = 0;
    return true;
  }
  if (strcmp(cmd, "set") == 0) {
    for (int i = 1; i < argc; ++i) {
      if ((argv[i][0] == '-' || argv[i][0] == '+') && argv[i][1] != '-') {
        bool on = argv[i][0] == '-';
        for (size_t k = 1; argv[i][k]; ++k) {
          if (argv[i][k] == 'e') g_errexit = on;
          else if (argv[i][k] == 'x') g_xtrace = on;
        }
      }
    }
    *status_out = 0;
    return true;
  }
  if (strcmp(cmd, "shift") == 0) {
    int n = argc > 1 ? atoi(argv[1]) : 1;
    if (n < 0 || n > g_npos_args) {
      *status_out = 1;
    } else {
      g_pos_args += n;
      g_npos_args -= n;
      *status_out = 0;
    }
    return true;
  }
  if (strcmp(cmd, "umask") == 0) {
    if (argc > 1) umask((mode_t)strtol(argv[1], NULL, 8));
    *status_out = 0;
    return true;
  }
  if (strcmp(cmd, "which") == 0 || (strcmp(cmd, "command") == 0 && argc >= 3 && strcmp(argv[1], "-v") == 0)) {
    const char *target = strcmp(cmd, "which") == 0 ? (argc > 1 ? argv[1] : "") : argv[2];
    char resolved[PATH_MAX];
    if (target[0] && resolve_executable(target, resolved, sizeof(resolved))) {
      puts(resolved);
      fflush(stdout);
      *status_out = 0;
    } else {
      *status_out = 1;
    }
    return true;
  }
  // Builtin file helpers when coreutils is not installed yet in /var/jb/bin
  char resolved[PATH_MAX];
  if (!resolve_executable(cmd, resolved, sizeof(resolved))) {
    if (strcmp(cmd, "mkdir") == 0) {
      bool parents = false;
      int rc = 0;
      for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "-p") == 0) parents = true;
        else if (argv[i][0] == '-') continue;
        else rc |= parents ? mkdir_p(argv[i]) : (mkdir(argv[i], 0755) == 0 ? 0 : 1);
      }
      *status_out = rc;
      return true;
    }
    if (strcmp(cmd, "rm") == 0) {
      bool rec = false, force = false;
      int rc = 0;
      for (int i = 1; i < argc; ++i) {
        if (argv[i][0] == '-' && argv[i][1]) {
          for (size_t k = 1; argv[i][k]; ++k) {
            if (argv[i][k] == 'r' || argv[i][k] == 'R') rec = true;
            else if (argv[i][k] == 'f') force = true;
          }
        } else {
          rc |= rm_rf(argv[i], rec, force);
        }
      }
      *status_out = rc;
      return true;
    }
    if (strcmp(cmd, "ln") == 0) {
      bool sym = false, force = false;
      const char *src = NULL, *dst = NULL;
      for (int i = 1; i < argc; ++i) {
        if (argv[i][0] == '-' && argv[i][1]) {
          for (size_t k = 1; argv[i][k]; ++k) {
            if (argv[i][k] == 's') sym = true;
            else if (argv[i][k] == 'f' || argv[i][k] == 'n') force = true;
          }
        } else if (!src) src = argv[i];
        else dst = argv[i];
      }
      if (!src || !dst) {
        *status_out = 1;
      } else {
        if (force) unlink(dst);
        *status_out = (sym ? symlink(src, dst) : link(src, dst)) == 0 ? 0 : 1;
      }
      return true;
    }
    if (strcmp(cmd, "chmod") == 0) {
      int i = 1;
      while (i < argc && argv[i][0] == '-') ++i;
      if (i + 1 >= argc) {
        *status_out = 1;
      } else {
        mode_t mode = 0755;
        if (isdigit((unsigned char)argv[i][0])) mode = (mode_t)strtol(argv[i], NULL, 8);
        else if (strstr(argv[i], "+x")) mode = 0755;
        int rc = 0;
        for (int k = i + 1; k < argc; ++k) {
          if (chmod(argv[k], mode) != 0) rc = 1;
        }
        *status_out = rc;
      }
      return true;
    }
    if (strcmp(cmd, "chown") == 0) {
      int i = 1;
      while (i < argc && argv[i][0] == '-') ++i;
      if (i + 1 >= argc) {
        *status_out = 1;
      } else {
        uid_t uid = 0;
        gid_t gid = 0;
        if (strncmp(argv[i], "mobile", 6) == 0 || strncmp(argv[i], "501", 3) == 0) {
          uid = 501;
          gid = 501;
        }
        for (int k = i + 1; k < argc; ++k) (void)lchown(argv[k], uid, gid);
        *status_out = 0;
      }
      return true;
    }
    if (strcmp(cmd, "touch") == 0) {
      int rc = 0;
      for (int i = 1; i < argc; ++i) {
        if (argv[i][0] == '-') continue;
        int fd = open(argv[i], O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
        if (fd >= 0) close(fd);
        else rc = 1;
      }
      *status_out = rc;
      return true;
    }
    if (strcmp(cmd, "mv") == 0 && argc >= 3) {
      int i = 1;
      while (i < argc && argv[i][0] == '-') ++i;
      *status_out = (i + 1 < argc && rename(argv[i], argv[i + 1]) == 0) ? 0 : 1;
      return true;
    }
    if (strcmp(cmd, "cat") == 0) {
      char buf[4096];
      int rc = 0;
      if (argc == 1) {
        ssize_t n;
        while ((n = read(STDIN_FILENO, buf, sizeof(buf))) > 0) {
          ssize_t w = write(STDOUT_FILENO, buf, (size_t)n);
          (void)w;
        }
      } else {
        for (int i = 1; i < argc; ++i) {
          int fd = open(argv[i], O_RDONLY | O_CLOEXEC);
          if (fd < 0) { rc = 1; continue; }
          ssize_t n;
          while ((n = read(fd, buf, sizeof(buf))) > 0) {
            ssize_t w = write(STDOUT_FILENO, buf, (size_t)n);
            (void)w;
          }
          close(fd);
        }
      }
      *status_out = rc;
      return true;
    }
    if (strcmp(cmd, "sleep") == 0 && argc >= 2) {
      int secs = atoi(argv[1]);
      if (secs > 0) sleep((unsigned int)secs);
      *status_out = 0;
      return true;
    }
    if (strcmp(cmd, "uicache") == 0) {
      wake_installd();
      *status_out = 0;
      return true;
    }
  }
  return false;
}

typedef struct {
  char *words[MAX_ARGS];
  int nwords;
  char *redirs[32];
  int nredirs;
} SimpleCmd;

static int run_simple(SimpleCmd *sc, int in_fd, int out_fd, pid_t *spawned_pid) {
  *spawned_pid = -1;
  char *argv[MAX_ARGS];
  int argc = 0;

  int idx = 0;
  while (idx < sc->nwords) {
    size_t eq = 0;
    if (argc == 0 && is_assignment_word(sc->words[idx], &eq)) {
      char *exp = expand_word(sc->words[idx]);
      size_t eeq = 0;
      if (is_assignment_word(exp, &eeq)) {
        exp[eeq] = '\0';
        set_var(exp, exp + eeq + 1, false);
      }
      free(exp);
      ++idx;
      continue;
    }
    argv[argc++] = expand_word(sc->words[idx++]);
  }
  argv[argc] = NULL;

  if (argc == 0) return 0;

  if (g_xtrace) {
    fprintf(stderr, "+");
    for (int i = 0; i < argc; ++i) fprintf(stderr, " %s", argv[i]);
    fprintf(stderr, "\n");
  }

  SavedFd saved[48];
  int nsaved = 0;
  int pipe_saved_in = -1, pipe_saved_out = -1;
  if (in_fd != STDIN_FILENO) {
    pipe_saved_in = dup(STDIN_FILENO);
    dup2(in_fd, STDIN_FILENO);
  }
  if (out_fd != STDOUT_FILENO) {
    pipe_saved_out = dup(STDOUT_FILENO);
    dup2(out_fd, STDOUT_FILENO);
  }

  int status = 0;
  if (!apply_redirs(sc->nredirs, sc->redirs, saved, &nsaved)) {
    status = 1;
  } else if (!try_builtin(argc, argv, &status)) {
    char exe[PATH_MAX];
    if (!resolve_executable(argv[0], exe, sizeof(exe))) {
      fprintf(stderr, "sh: %s: not found\n", argv[0]);
      status = 127;
    } else {
      pid_t pid = -1;
      int rc = posix_spawn(&pid, exe, NULL, NULL, argv, environ);
      if (rc != 0) {
        fprintf(stderr, "sh: %s: %s\n", exe, strerror(rc));
        status = 126;
      } else {
        *spawned_pid = pid;
      }
    }
  }

  restore_redirs(saved, nsaved);
  if (pipe_saved_out >= 0) {
    dup2(pipe_saved_out, STDOUT_FILENO);
    close(pipe_saved_out);
  }
  if (pipe_saved_in >= 0) {
    dup2(pipe_saved_in, STDIN_FILENO);
    close(pipe_saved_in);
  }

  for (int i = 0; i < argc; ++i) free(argv[i]);
  return status;
}

static int exec_list(Lex *lx, const char * const *stops, bool check_errexit);

static void skip_newlines(Lex *lx) {
  while (lx->pos < lx->n && lx->v[lx->pos].kind == TOK_NL) lx->pos++;
}

static void skip_seps(Lex *lx) {
  while (lx->pos < lx->n && (lx->v[lx->pos].kind == TOK_NL || lx->v[lx->pos].kind == TOK_SEMI)) lx->pos++;
}

static bool at_stop_word(Lex *lx, const char * const *stops) {
  if (!stops || lx->pos >= lx->n || lx->v[lx->pos].kind != TOK_WORD) return false;
  for (int i = 0; stops[i]; ++i) {
    if (strcmp(lx->v[lx->pos].text, stops[i]) == 0) return true;
  }
  return false;
}

static int exec_if(Lex *lx) {
  lx->pos++;  // consume 'if' or 'elif'
  static const char * const kThen[] = {"then", NULL};
  int cond = exec_list(lx, kThen, false);
  if (lx->pos < lx->n && lx->v[lx->pos].kind == TOK_WORD && strcmp(lx->v[lx->pos].text, "then") == 0) lx->pos++;

  static const char * const kBodyStops[] = {"elif", "else", "fi", NULL};
  if (cond == 0) {
    int r = exec_list(lx, kBodyStops, g_errexit);
    // Skip remaining branches until matching 'fi'
    int depth = 1;
    while (lx->pos < lx->n && depth > 0) {
      if (lx->v[lx->pos].kind == TOK_WORD) {
        if (strcmp(lx->v[lx->pos].text, "if") == 0) depth++;
        else if (strcmp(lx->v[lx->pos].text, "fi") == 0) depth--;
      }
      lx->pos++;
    }
    return r;
  }

  // Skip true branch until elif/else/fi at depth 0
  int depth = 0;
  while (lx->pos < lx->n) {
    if (lx->v[lx->pos].kind == TOK_WORD) {
      const char *w = lx->v[lx->pos].text;
      if (strcmp(w, "if") == 0) depth++;
      else if (strcmp(w, "fi") == 0) {
        if (depth == 0) {
          lx->pos++;
          return 0;
        }
        depth--;
      } else if (depth == 0 && strcmp(w, "elif") == 0) {
        return exec_if(lx);
      } else if (depth == 0 && strcmp(w, "else") == 0) {
        lx->pos++;
        static const char * const kFi[] = {"fi", NULL};
        int r = exec_list(lx, kFi, g_errexit);
        if (lx->pos < lx->n && lx->v[lx->pos].kind == TOK_WORD && strcmp(lx->v[lx->pos].text, "fi") == 0) lx->pos++;
        return r;
      }
    }
    lx->pos++;
  }
  return 0;
}

static int exec_case(Lex *lx) {
  lx->pos++;  // 'case'
  if (lx->pos >= lx->n) return 1;
  char *subject = expand_word(lx->v[lx->pos++].text);
  skip_newlines(lx);
  if (lx->pos < lx->n && lx->v[lx->pos].kind == TOK_WORD && strcmp(lx->v[lx->pos].text, "in") == 0) lx->pos++;

  int status = 0;
  bool matched_done = false;
  while (lx->pos < lx->n) {
    skip_seps(lx);
    if (lx->pos >= lx->n) break;
    if (lx->v[lx->pos].kind == TOK_WORD && strcmp(lx->v[lx->pos].text, "esac") == 0) {
      lx->pos++;
      break;
    }
    if (lx->v[lx->pos].kind == TOK_LPAREN) lx->pos++;

    bool branch_match = false;
    while (lx->pos < lx->n && lx->v[lx->pos].kind != TOK_RPAREN) {
      if (lx->v[lx->pos].kind == TOK_WORD) {
        char *pat = expand_word(lx->v[lx->pos].text);
        if (!matched_done && fnmatch(pat, subject, 0) == 0) branch_match = true;
        free(pat);
      }
      lx->pos++;
      if (lx->pos < lx->n && lx->v[lx->pos].kind == TOK_PIPE) lx->pos++;
    }
    if (lx->pos < lx->n && lx->v[lx->pos].kind == TOK_RPAREN) lx->pos++;

    if (branch_match && !matched_done) {
      matched_done = true;
      static const char * const kEsac[] = {"esac", NULL};
      status = exec_list(lx, kEsac, g_errexit);
      if (lx->pos < lx->n && lx->v[lx->pos].kind == TOK_DSSEMI) lx->pos++;
    } else {
      int depth = 0;
      while (lx->pos < lx->n) {
        if (lx->v[lx->pos].kind == TOK_WORD) {
          if (strcmp(lx->v[lx->pos].text, "case") == 0) depth++;
          else if (strcmp(lx->v[lx->pos].text, "esac") == 0) {
            if (depth == 0) break;
            depth--;
          }
        } else if (depth == 0 && lx->v[lx->pos].kind == TOK_DSSEMI) {
          lx->pos++;
          break;
        }
        lx->pos++;
      }
    }
  }
  free(subject);
  return status;
}

static int exec_for(Lex *lx) {
  lx->pos++;  // 'for'
  if (lx->pos >= lx->n) return 1;
  char *varname = xstrdup(lx->v[lx->pos++].text);
  char *items[MAX_ARGS];
  int nitems = 0;
  skip_newlines(lx);
  if (lx->pos < lx->n && lx->v[lx->pos].kind == TOK_WORD && strcmp(lx->v[lx->pos].text, "in") == 0) {
    lx->pos++;
    while (lx->pos < lx->n && lx->v[lx->pos].kind == TOK_WORD && nitems < MAX_ARGS) {
      items[nitems++] = expand_word(lx->v[lx->pos++].text);
    }
  } else {
    for (int i = 0; i < g_npos_args && nitems < MAX_ARGS; ++i) items[nitems++] = xstrdup(g_pos_args[i]);
  }
  skip_seps(lx);
  if (lx->pos < lx->n && lx->v[lx->pos].kind == TOK_WORD && strcmp(lx->v[lx->pos].text, "do") == 0) lx->pos++;
  int body_start = lx->pos;

  int status = 0;
  static const char * const kDone[] = {"done", NULL};
  if (nitems == 0) {
    int depth = 1;
    while (lx->pos < lx->n && depth > 0) {
      if (lx->v[lx->pos].kind == TOK_WORD) {
        if (strcmp(lx->v[lx->pos].text, "do") == 0) depth++;
        else if (strcmp(lx->v[lx->pos].text, "done") == 0) depth--;
      }
      lx->pos++;
    }
  } else {
    for (int i = 0; i < nitems && !g_should_exit; ++i) {
      set_var(varname, items[i], false);
      lx->pos = body_start;
      status = exec_list(lx, kDone, g_errexit);
    }
    if (lx->pos < lx->n && lx->v[lx->pos].kind == TOK_WORD && strcmp(lx->v[lx->pos].text, "done") == 0) lx->pos++;
  }
  for (int i = 0; i < nitems; ++i) free(items[i]);
  free(varname);
  return status;
}

static int exec_command_unit(Lex *lx, int in_fd, int out_fd, pid_t *pid_out) {
  *pid_out = -1;
  if (lx->pos >= lx->n) return 0;
  if (lx->v[lx->pos].kind == TOK_WORD) {
    const char *w = lx->v[lx->pos].text;
    if (strcmp(w, "if") == 0) return exec_if(lx);
    if (strcmp(w, "case") == 0) return exec_case(lx);
    if (strcmp(w, "for") == 0) return exec_for(lx);
  }
  SimpleCmd sc;
  sc.nwords = 0;
  sc.nredirs = 0;
  while (lx->pos < lx->n) {
    TokKind k = lx->v[lx->pos].kind;
    if (k == TOK_WORD) {
      if (sc.nwords < MAX_ARGS) sc.words[sc.nwords++] = lx->v[lx->pos].text;
      lx->pos++;
    } else if (k == TOK_REDIR) {
      if (sc.nredirs < 32) sc.redirs[sc.nredirs++] = lx->v[lx->pos].text;
      lx->pos++;
    } else {
      break;
    }
  }
  if (sc.nwords == 0 && sc.nredirs == 0) return 0;
  return run_simple(&sc, in_fd, out_fd, pid_out);
}

static int exec_pipeline(Lex *lx) {
  bool negate = false;
  if (lx->pos < lx->n && lx->v[lx->pos].kind == TOK_WORD && strcmp(lx->v[lx->pos].text, "!") == 0) {
    negate = true;
    lx->pos++;
  }

  pid_t pids[16];
  int npids = 0;
  int prev_in = STDIN_FILENO;
  int last_status = 0;

  while (lx->pos < lx->n) {
    int peek = lx->pos;
    int depth = 0;
    bool has_pipe = false;
    while (peek < lx->n) {
      TokKind pk = lx->v[peek].kind;
      if (pk == TOK_WORD) {
        const char *pw = lx->v[peek].text;
        if (strcmp(pw, "if") == 0 || strcmp(pw, "case") == 0 || strcmp(pw, "for") == 0) depth++;
        else if (depth > 0 && (strcmp(pw, "fi") == 0 || strcmp(pw, "esac") == 0 || strcmp(pw, "done") == 0)) depth--;
      }
      if (depth == 0 && (pk == TOK_PIPE || pk == TOK_SEMI || pk == TOK_NL || pk == TOK_AND || pk == TOK_OR || pk == TOK_DSSEMI)) {
        has_pipe = (pk == TOK_PIPE);
        break;
      }
      peek++;
    }

    int pfd[2] = {-1, -1};
    int out_fd = STDOUT_FILENO;
    if (has_pipe) {
      if (pipe(pfd) != 0) return 1;
      fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
      fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
      out_fd = pfd[1];
    }

    pid_t pid = -1;
    last_status = exec_command_unit(lx, prev_in, out_fd, &pid);
    if (prev_in != STDIN_FILENO) close(prev_in);
    if (out_fd != STDOUT_FILENO) close(out_fd);

    if (pid > 0 && npids < 16) pids[npids++] = pid;

    if (has_pipe && lx->pos < lx->n && lx->v[lx->pos].kind == TOK_PIPE) {
      lx->pos++;
      skip_newlines(lx);
      prev_in = pfd[0];
      continue;
    }
    break;
  }

  for (int i = 0; i < npids; ++i) {
    int wst = 0;
    while (waitpid(pids[i], &wst, 0) < 0 && errno == EINTR) {}
    int code = WIFEXITED(wst) ? WEXITSTATUS(wst) : (WIFSIGNALED(wst) ? 128 + WTERMSIG(wst) : 1);
    if (i == npids - 1) last_status = code;
  }

  if (negate) last_status = (last_status == 0) ? 1 : 0;
  g_last_status = last_status;
  return last_status;
}

static int exec_list(Lex *lx, const char * const *stops, bool check_errexit) {
  int status = 0;
  while (lx->pos < lx->n && !g_should_exit) {
    skip_seps(lx);
    if (lx->pos >= lx->n) break;
    if (lx->v[lx->pos].kind == TOK_DSSEMI) break;
    if (at_stop_word(lx, stops)) break;

    bool negated_test = (lx->v[lx->pos].kind == TOK_WORD && strcmp(lx->v[lx->pos].text, "!") == 0);
    status = exec_pipeline(lx);

    bool part_of_and_or = false;
    while (lx->pos < lx->n && (lx->v[lx->pos].kind == TOK_AND || lx->v[lx->pos].kind == TOK_OR)) {
      part_of_and_or = true;
      TokKind op = lx->v[lx->pos++].kind;
      skip_newlines(lx);
      bool should_run = (op == TOK_AND) ? (status == 0) : (status != 0);
      if (should_run) {
        status = exec_pipeline(lx);
      } else {
        while (lx->pos < lx->n) {
          TokKind k = lx->v[lx->pos].kind;
          if (k == TOK_SEMI || k == TOK_NL || k == TOK_AND || k == TOK_OR || k == TOK_DSSEMI) break;
          lx->pos++;
        }
      }
    }

    if (check_errexit && g_errexit && status != 0 && !part_of_and_or && !negated_test) {
      g_should_exit = true;
      g_exit_code = status;
      break;
    }
  }
  return status;
}

static char *read_stream(FILE *fp) {
  Buf b;
  buf_init(&b);
  int c;
  while ((c = fgetc(fp)) != EOF) buf_putc(&b, (char)c);
  return b.data;
}

int main(int argc, char **argv) {
  if (!getenv("PATH")) {
    setenv("PATH", "/var/jb/usr/sbin:/var/jb/usr/bin:/var/jb/sbin:/var/jb/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/libexec", 1);
  }

  const char *cmd_string = NULL;
  const char *script_file = NULL;
  bool read_stdin = false;

  int i = 1;
  while (i < argc && argv[i][0] == '-' && argv[i][1] != '\0') {
    if (strcmp(argv[i], "--") == 0) { ++i; break; }
    for (size_t k = 1; argv[i][k]; ++k) {
      char flag = argv[i][k];
      if (flag == 'e') g_errexit = true;
      else if (flag == 'x') g_xtrace = true;
      else if (flag == 's') read_stdin = true;
      else if (flag == 'c') {
        if (i + 1 >= argc) {
          fprintf(stderr, "sh: -c requires an argument\n");
          return 2;
        }
        cmd_string = argv[++i];
        goto parsed_opts;
      }
    }
    ++i;
  }
parsed_opts:
  if (cmd_string) {
    g_script_arg0 = (i + 1 < argc) ? argv[i + 1] : argv[0];
    if (i + 2 < argc) {
      g_pos_args = &argv[i + 2];
      g_npos_args = argc - (i + 2);
    }
  } else if (!read_stdin && i < argc) {
    script_file = argv[i];
    g_script_arg0 = argv[i];
    g_pos_args = &argv[i + 1];
    g_npos_args = argc - (i + 1);
  } else {
    g_script_arg0 = argv[0];
  }

  char *source = NULL;
  if (cmd_string) {
    source = xstrdup(cmd_string);
  } else if (script_file) {
    FILE *fp = fopen(script_file, "rb");
    if (!fp) {
      fprintf(stderr, "sh: %s: %s\n", script_file, strerror(errno));
      return 127;
    }
    source = read_stream(fp);
    fclose(fp);
  } else {
    source = read_stream(stdin);
  }

  Tok *toks = (Tok *)calloc(MAX_TOKS, sizeof(Tok));
  if (!toks) return 2;
  int ntoks = tokenize(source, toks);
  Lex lx = {toks, ntoks, 0};
  int rc = exec_list(&lx, NULL, g_errexit);
  if (g_should_exit) rc = g_exit_code;

  for (int t = 0; t < ntoks; ++t) free(toks[t].text);
  free(toks);
  free(source);

  // Notify idroid-installd so any newly unpacked /var/jb/Applications/*.app is registered immediately.
  wake_installd();
  return rc & 255;
}

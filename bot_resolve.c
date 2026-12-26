/* bot_resolve.c - the resolver threads.  See bot_resolve.h. */
#include "bot_resolve.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum { JOB_FREE = 0, JOB_QUEUED, JOB_RUNNING, JOB_DONE };

typedef struct {
  int st;
  int cls;
  bool orphan;            /* running, and nobody wants the answer */
  uint64_t id;
  char host[BOT_RESOLVE_HOST_MAX];
  char port[BOT_RESOLVE_PORT_MAX];
  int rc;
  struct addrinfo *res;
  time_t done_at;
} job_t;

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cv = PTHREAD_COND_INITIALIZER;
static job_t g_jobs[BOT_RESOLVE_JOBS];
static uint64_t g_next_id;
static int g_started;     /* worker threads running; 0 = none yet (tried again at the next lookup) */
static int g_irc_running; /* IRC lookups inside getaddrinfo now */
static int g_wake[2] = {-1, -1};

bool bot_resolve_literal(const char *host) {
  unsigned char buf[16];
  return inet_pton(AF_INET, host, buf) == 1 || inet_pton(AF_INET6, host, buf) == 1;
}

int bot_resolve_numeric(const char *host, const char *port, struct addrinfo **res) {
  struct addrinfo hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = AI_NUMERICHOST;
  *res = NULL;
  return getaddrinfo(host, port, &hints, res);
}

/* Under g_mu: the next job a free worker may take.  The hub's go first, and an
 * IRC one only while one worker stays free for the hub. */
static job_t *pick(void) {
  job_t *irc = NULL;
  for (int i = 0; i < BOT_RESOLVE_JOBS; i++) {
    if (g_jobs[i].st != JOB_QUEUED) continue;
    if (g_jobs[i].cls == BOT_RESOLVE_HUB) return &g_jobs[i];
    if (!irc) irc = &g_jobs[i];
  }
  int quota = g_started > 1 ? g_started - 1 : 1;
  return irc && g_irc_running < quota ? irc : NULL;
}

static void wake_loop(void) {
  if (g_wake[1] >= 0) {
    ssize_t w = write(g_wake[1], "r", 1); /* full pipe: the loop is awake anyway */
    (void)w;
  }
}

static void *worker_main(void *arg) {
  (void)arg;
  for (;;) {
    pthread_mutex_lock(&g_mu);
    job_t *j;
    while ((j = pick()) == NULL) pthread_cond_wait(&g_cv, &g_mu);
    j->st = JOB_RUNNING;
    if (j->cls == BOT_RESOLVE_IRC) g_irc_running++;
    char host[BOT_RESOLVE_HOST_MAX], port[BOT_RESOLVE_PORT_MAX];
    memcpy(host, j->host, sizeof(host));
    memcpy(port, j->port, sizeof(port));
    pthread_mutex_unlock(&g_mu);

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    int rc = getaddrinfo(host, port, &hints, &res);
    if (rc != 0 && res) {
      freeaddrinfo(res);
      res = NULL;
    }

    pthread_mutex_lock(&g_mu);
    if (j->cls == BOT_RESOLVE_IRC) g_irc_running--;
    if (j->orphan) { /* cancelled while it ran: nobody will ask */
      if (res) freeaddrinfo(res);
      j->orphan = false;
      j->st = JOB_FREE;
    } else {
      j->rc = rc;
      j->res = res;
      j->done_at = time(NULL);
      j->st = JOB_DONE;
    }
    pthread_cond_broadcast(&g_cv); /* an IRC job may fit under the quota now */
    pthread_mutex_unlock(&g_mu);
    wake_loop();
  }
  return NULL;
}

static void cloexec_nonblock(int fd) {
  int f = fcntl(fd, F_GETFD, 0);
  if (f >= 0) (void)fcntl(fd, F_SETFD, f | FD_CLOEXEC);
  f = fcntl(fd, F_GETFL, 0);
  if (f >= 0) (void)fcntl(fd, F_SETFL, f | O_NONBLOCK);
}

/* Under g_mu, while no worker runs: the first lookup, or the next one after a
 * start that failed (out of threads or memory then is not for good).  The threads start with every signal blocked,
 * so SIGTERM / SIGHUP stay the main thread's (they interrupt its select()), and
 * detached: nothing ever joins them. */
static void start_threads(void) {
  int p[2];
  if (g_wake[0] < 0 && pipe(p) == 0) {
    cloexec_nonblock(p[0]);
    cloexec_nonblock(p[1]);
    g_wake[0] = p[0];
    g_wake[1] = p[1];
  }
  sigset_t all, old;
  sigfillset(&all);
  pthread_sigmask(SIG_BLOCK, &all, &old);
  pthread_attr_t at;
  bool have_attr = pthread_attr_init(&at) == 0;
  if (have_attr) (void)pthread_attr_setstacksize(&at, 1024 * 1024);
  for (int k = 0; k < BOT_RESOLVE_THREADS; k++) {
    pthread_t t;
    /* g_started counts before the thread can run: its first pick() reads it */
    g_started++;
    if (pthread_create(&t, have_attr ? &at : NULL, worker_main, NULL) != 0) {
      g_started--;
      break;
    }
    pthread_detach(t);
  }
  if (have_attr) pthread_attr_destroy(&at);
  pthread_sigmask(SIG_SETMASK, &old, NULL);
}

/* Under g_mu: answers nobody took in BOT_RESOLVE_KEEP_SECS are freed (a hub
 * removed from the list mid-lookup, for one). */
static void reap(time_t now) {
  for (int i = 0; i < BOT_RESOLVE_JOBS; i++) {
    job_t *j = &g_jobs[i];
    if (j->st == JOB_DONE && now - j->done_at > BOT_RESOLVE_KEEP_SECS) {
      if (j->res) freeaddrinfo(j->res);
      memset(j, 0, sizeof(*j));
    }
  }
}

uint64_t bot_resolve_start(int cls, const char *host, const char *port) {
  if (!host || !port || strlen(host) >= BOT_RESOLVE_HOST_MAX || strlen(port) >= BOT_RESOLVE_PORT_MAX)
    return 0;
  uint64_t id = 0;
  pthread_mutex_lock(&g_mu);
  if (g_started == 0) start_threads();
  reap(time(NULL));
  for (int i = 0; g_started > 0 && i < BOT_RESOLVE_JOBS; i++) {
    job_t *j = &g_jobs[i];
    if (j->st != JOB_FREE) continue;
    memset(j, 0, sizeof(*j));
    id = ++g_next_id;
    j->id = id;
    j->cls = cls == BOT_RESOLVE_HUB ? BOT_RESOLVE_HUB : BOT_RESOLVE_IRC;
    memcpy(j->host, host, strlen(host) + 1);
    memcpy(j->port, port, strlen(port) + 1);
    j->st = JOB_QUEUED;
    pthread_cond_broadcast(&g_cv);
    break;
  }
  pthread_mutex_unlock(&g_mu);
  return id;
}

int bot_resolve_take(uint64_t id, int *rc, struct addrinfo **res) {
  int ret = -1;
  if (!id) return -1;
  pthread_mutex_lock(&g_mu);
  for (int i = 0; i < BOT_RESOLVE_JOBS; i++) {
    job_t *j = &g_jobs[i];
    if (j->id != id || j->st == JOB_FREE || j->orphan) continue;
    if (j->st == JOB_DONE) {
      *rc = j->rc;
      *res = j->res;
      memset(j, 0, sizeof(*j));
      ret = 1;
    } else {
      ret = 0;
    }
    break;
  }
  pthread_mutex_unlock(&g_mu);
  return ret;
}

void bot_resolve_cancel(uint64_t id) {
  if (!id) return;
  pthread_mutex_lock(&g_mu);
  for (int i = 0; i < BOT_RESOLVE_JOBS; i++) {
    job_t *j = &g_jobs[i];
    if (j->id != id || j->st == JOB_FREE || j->orphan) continue;
    if (j->st == JOB_RUNNING) {
      j->orphan = true; /* its thread frees the answer and the slot */
    } else {
      if (j->st == JOB_DONE && j->res) freeaddrinfo(j->res);
      memset(j, 0, sizeof(*j));
    }
    break;
  }
  pthread_mutex_unlock(&g_mu);
}

void bot_resolve_fill_fds(fd_set *rfds, int *max_fd) {
  if (g_wake[0] < 0) return;
  FD_SET(g_wake[0], rfds);
  if (g_wake[0] > *max_fd) *max_fd = g_wake[0];
}

void bot_resolve_wake_drain(fd_set *rfds) {
  if (g_wake[0] < 0 || !FD_ISSET(g_wake[0], rfds)) return;
  char buf[64];
  while (read(g_wake[0], buf, sizeof(buf)) > 0) {
  }
}

/* bot_resolve.h - host-name lookups off the event loop (2.5.7, plan
 * docs/plans/2026-12-22_tls_and_hardening_plan.md section 3; closes RNET-1).
 *
 * getaddrinfo blocks (a dead DNS server holds it for tens of seconds), and the
 * IRC server dial and the hub dial both run on the bot's single event loop, so
 * a name's lookup goes to a worker thread, the way the hub's hub_resolve.c does
 * it: bot_resolve_start queues one, a worker thread calls getaddrinfo, and the
 * loop collects the answer with bot_resolve_take on a later pass.  The worker
 * wakes the loop through a pipe (bot_resolve_fill_fds / bot_resolve_wake_drain)
 * so an answer does not wait for the 1 s select tick.
 *
 *  - The threads start with the first lookup (a bot whose servers and hubs are
 *    all IP literals never starts one; IP literals are answered at once on the
 *    caller by bot_resolve_numeric, no thread).
 *  - A thread only ever sees a copy of one host name and port, and only ever
 *    produces the getaddrinfo answer.  It touches no bot state, takes no secret,
 *    logs nothing; the answer list is owned by whoever takes it.
 *  - Every job has an id.  bot_resolve_take(id) answers only for that id: a late
 *    answer for a job the caller cancelled or replaced is freed by the worker
 *    and never reaches anybody.
 *  - At least one worker is always free for the hub: IRC lookups may occupy at
 *    most BOT_RESOLVE_THREADS - 1 of them.  Workers are detached and block every
 *    signal (SIGTERM / SIGHUP stay the main thread's); a lookup that never
 *    returns costs one thread and nothing else, and does not delay exit().
 *  - All calls are made from the main thread. */
#ifndef BOT_RESOLVE_H
#define BOT_RESOLVE_H

#include <netdb.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/select.h>

enum { BOT_RESOLVE_IRC = 0, BOT_RESOLVE_HUB = 1 };

#define BOT_RESOLVE_JOBS 8       /* queued, running or waiting to be taken        */
#define BOT_RESOLVE_THREADS 3    /* workers; IRC lookups use at most one fewer    */
#define BOT_RESOLVE_HOST_MAX 256
#define BOT_RESOLVE_PORT_MAX 16
#define BOT_RESOLVE_KEEP_SECS 30 /* an answer nobody took is dropped after this   */
#define BOT_RESOLVE_WAIT_SECS 15 /* what the callers wait for an answer           */

/* True when host is an IPv4 or IPv6 literal (no lookup, no thread). */
bool bot_resolve_literal(const char *host);

/* getaddrinfo for an address literal: numeric only, cannot block.  Returns
 * getaddrinfo's code; *res is the caller's to freeaddrinfo. */
int bot_resolve_numeric(const char *host, const char *port, struct addrinfo **res);

/* Queue getaddrinfo(host, port, AF_UNSPEC, SOCK_STREAM) for the class cls.  The
 * job id (> 0); 0 when the queue is full or no thread could be started. */
uint64_t bot_resolve_start(int cls, const char *host, const char *port);

/* 1 = job id has finished: *rc is getaddrinfo's code, *res its list (NULL when
 * rc != 0), the caller's to freeaddrinfo, and the job is gone.  0 = still
 * running.  -1 = no such job (never started, cancelled, already taken or
 * dropped for age). */
int bot_resolve_take(uint64_t id, int *rc, struct addrinfo **res);

/* The caller no longer wants job id's answer.  A running lookup cannot be
 * stopped: its thread frees the answer when it ends. */
void bot_resolve_cancel(uint64_t id);

/* The event loop's wake pipe: fill_fds adds its read end to rfds (nothing
 * before the first lookup); wake_drain empties it after select. */
void bot_resolve_fill_fds(fd_set *rfds, int *max_fd);
void bot_resolve_wake_drain(fd_set *rfds);

#endif /* BOT_RESOLVE_H */

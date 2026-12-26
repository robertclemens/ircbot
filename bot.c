#include "bot.h"

#include <fcntl.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
#include <unistd.h>

volatile sig_atomic_t g_shutdown_flag = 0;

#ifdef IRC_TEST_HOOKS
/* Seconds the test has stepped this bot's clock by: the integer in
 * .ircbot.test_clock (negative = back), looked at once a second.  (time) in
 * parentheses is the real call: bot.h's time() is the hooked one.  Atomics,
 * as the resolver thread also reads the clock. */
static long test_clock_step(void) {
  static _Atomic time_t checked;
  static _Atomic long step;
  time_t real = (time)(NULL);
  if (real != atomic_load(&checked)) {
    atomic_store(&checked, real);
    FILE *f = fopen(".ircbot.test_clock", "r");
    long v = 0;
    if (f) {
      if (fscanf(f, "%ld", &v) != 1) v = 0;
      fclose(f);
    }
    atomic_store(&step, v);
  }
  return atomic_load(&step);
}
time_t bot_test_time(time_t *t) {
  time_t r = (time)(NULL) + test_clock_step();
  if (t) *t = r;
  return r;
}
#endif

/* Whatever was installed for each fatal signal before we get here - e.g. a
 * sanitizer runtime (ASan/UBSan installs its own SIGSEGV/SIGABRT handler as
 * a constructor, before main() runs) or a debugger. We chain to it after
 * logging so tools like that still get to produce their own diagnostics
 * instead of being silently replaced. */
static struct sigaction g_prev_segv, g_prev_abrt, g_prev_fpe, g_prev_bus,
    g_prev_ill;

void handle_signal(int signum) {
  (void)signum;
  g_shutdown_flag = 1;
}

static struct sigaction *prev_action_for(int signum) {
  switch (signum) {
    case SIGSEGV: return &g_prev_segv;
    case SIGABRT: return &g_prev_abrt;
    case SIGFPE:  return &g_prev_fpe;
    case SIGBUS:  return &g_prev_bus;
    case SIGILL:  return &g_prev_ill;
    default:      return NULL;
  }
}

/* Fatal signals (segfault, abort, etc.) otherwise kill the process via the
 * default action with zero application-level log output, leaving no trail
 * of why the bot went down. Record the signal number with only
 * async-signal-safe calls (open/write/close) - log_message() is unsafe here
 * since it uses vsnprintf/fopen/localtime, which could deadlock if the
 * signal landed while the crashing thread held an internal libc lock (e.g.
 * malloc's) - then chain to whatever handler was previously installed (see
 * prev_action_for() above), falling back to the default action so the OS
 * still produces its normal core-dump/exit behavior if nothing else claims
 * the signal. */
static void handle_fatal_signal(int signum, siginfo_t *info, void *ucontext) {
  char msg[96];
  int i = 0;
  /* time() is async-signal-safe; raw epoch seconds, no localtime here. */
  const char prefix[] = "[FATAL] t=";
  for (const char *c = prefix; *c; c++) msg[i++] = *c;
  char digits[24];
  int d = 0;
  long long tv = (long long)(time)(NULL); /* the real clock: no file read in a handler */
  if (tv <= 0) digits[d++] = '0';
  while (tv > 0) {
    digits[d++] = (char)('0' + (tv % 10));
    tv /= 10;
  }
  while (d > 0) msg[i++] = digits[--d];
  const char mid[] = " Caught signal ";
  for (const char *c = mid; *c; c++) msg[i++] = *c;
  int n = signum;
  if (n == 0) digits[d++] = '0';
  while (n > 0) {
    digits[d++] = (char)('0' + (n % 10));
    n /= 10;
  }
  while (d > 0) msg[i++] = digits[--d];
  msg[i++] = ' ';
  msg[i++] = '-';
  msg[i++] = ' ';
  const char suffix[] = "bot terminating.\n";
  for (const char *c = suffix; *c; c++) msg[i++] = *c;

  int fd = open(LOGFILE, O_WRONLY | O_CREAT | O_APPEND, 0600);
  if (fd >= 0) {
    ssize_t written = write(fd, msg, (size_t)i);
    (void)written;
    close(fd);
  }

  struct sigaction *prev = prev_action_for(signum);
  if (prev) {
    if ((prev->sa_flags & SA_SIGINFO) && prev->sa_sigaction) {
      prev->sa_sigaction(signum, info, ucontext);
    } else if (prev->sa_handler != SIG_DFL && prev->sa_handler != SIG_IGN &&
               prev->sa_handler != NULL) {
      prev->sa_handler(signum);
    }
  }
  /* Still here? Whatever was chained above didn't terminate us (or nothing
   * was chained - the normal case for a production build). Fall back to the
   * default action. */
  signal(signum, SIG_DFL);
  raise(signum);
}

void setup_signals(void) {
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = handle_signal;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0;
  sigaction(SIGINT, &sa, NULL);
  sigaction(SIGTERM, &sa, NULL);
  sa.sa_handler = SIG_IGN;
  sigaction(SIGPIPE, &sa, NULL);
  /* HM-6: a stray SIGHUP (a closed terminal, a tool that HUPs daemons) no
   * longer kills the bot without its orderly stop; nothing to reload */
  sigaction(SIGHUP, &sa, NULL);

  struct sigaction fsa;
  memset(&fsa, 0, sizeof(fsa));
  fsa.sa_sigaction = handle_fatal_signal;
  sigemptyset(&fsa.sa_mask);
  fsa.sa_flags = SA_SIGINFO;
  sigaction(SIGSEGV, &fsa, &g_prev_segv);
  sigaction(SIGABRT, &fsa, &g_prev_abrt);
  sigaction(SIGFPE, &fsa, &g_prev_fpe);
  sigaction(SIGBUS, &fsa, &g_prev_bus);
  sigaction(SIGILL, &fsa, &g_prev_ill);
}

/* ---- the clock set while the bot runs ----------------------------------
 * Every wait and age below is "time(NULL) - a stamp": after the wall clock is
 * set back (NTP after a cron start, a VM resume) that difference stays
 * negative until real time catches up, and the redial, ping / pong, IRC
 * watchdog, save and holds all stall for as long as the correction was; set
 * forward, they all expire at once.  Once per loop turn (right after select)
 * the wall clock is compared with the monotonic one; when they disagree by
 * CLOCK_STEP_MIN_S or more, every interval stamp is moved by the step, which
 * keeps each age and each remaining wait as it was.  The base is only moved
 * on a step, so steps under the limit add up until they count (no drift).
 * 0 means "never" and stays 0.  PAST stamps (something that happened) never end
 * later than now; FUTURE ones (a deadline or hold) keep their distance.
 * Deliberately NOT shifted: values that are wall-clock by meaning or go to
 * other nodes or to disk -- every LWW / config stamp (timestamp, ts, l_ts,
 * cfg_ts, *_ts, opt_flags_ts, net_id_ts, pool_net_ts, current_nick_ts,
 * actual_hostname_ts), ban `expires`, last_seen / last_used / act_pending
 * (activity reports), bot_start_time, the B2 replay cache (compared with the
 * sender's wall clock), upgrade ids, and anything on the monotonic clock
 * (floods, sendq, set_ms, the dial total).  Same list in ircbot.rs. */
#define CLOCK_STEP_MIN_S 3
#define SHIFT_FUTURE(t) do { if ((t) > 0) { (t) += (time_t)d; if ((t) < 1) (t) = 1; } } while (0)
#define SHIFT_PAST(t) do { SHIFT_FUTURE(t); if ((t) > now) (t) = now; } while (0)
void bot_clock_rebase(bot_state_t *state) {
  static bool seeded;
  static time_t base_wall;
  static long long base_mono;
  time_t now = time(NULL);
  long long m = flood_now_ms();
  if (!seeded) {
    seeded = true;
    base_wall = now;
    base_mono = m;
    return;
  }
  long long d = (long long)(now - base_wall) - (m - base_mono) / 1000;
  if (d > -CLOCK_STEP_MIN_S && d < CLOCK_STEP_MIN_S) return;
  base_wall = now;
  base_mono = m;
  /* hub link and dial */
  SHIFT_PAST(state->last_hub_activity);
  SHIFT_PAST(state->last_hub_ping_time);
  SHIFT_PAST(state->hub_connect_time);
  SHIFT_PAST(state->hub_link_up_at);
  SHIFT_PAST(state->rekey_sent_at);
  SHIFT_PAST(state->cfg_pull_at);
  SHIFT_PAST(state->last_presence_sent);
  SHIFT_PAST(state->bot_tree_ts);
  SHIFT_PAST(state->net_refused_logged);
  SHIFT_FUTURE(state->last_hub_connect_attempt); /* also set ahead as a hold */
  for (int i = 0; i < MAX_HUBS; i++) SHIFT_FUTURE(state->hub_net_refused[i]);
  SHIFT_PAST(state->upgrade_prepared);
  SHIFT_PAST(state->upgrade_alive);
  SHIFT_PAST(state->upgrade_report_since);
  hub_client_clock_shift(d, now);
  /* IRC link, nick, join gate, pool */
  SHIFT_PAST(state->last_irc_attempt);
  SHIFT_PAST(state->connection_time);
  SHIFT_PAST(state->last_pong_time);
  SHIFT_PAST(state->nick_release_time);
  SHIFT_PAST(state->last_nick_attempt);
  SHIFT_PAST(state->overlong_since);
  SHIFT_PAST(state->join_gate_since);
  SHIFT_PAST(state->join_gate_mask_at);
  SHIFT_PAST(state->join_gate_confirm_at);
  SHIFT_PAST(state->chan_state_sent_at);
  SHIFT_FUTURE(state->pool_dial_at);
  SHIFT_FUTURE(state->net_check_deadline);
  SHIFT_FUTURE(state->netproof_deadline);
  SHIFT_PAST(state->pool_idle_warned);
  SHIFT_PAST(state->last_op_request_sent);
  SHIFT_FUTURE(state->op_request_next_slot);
  SHIFT_PAST(state->last_chan_request_sent);
  SHIFT_PAST(state->last_auth_reply_any);
  SHIFT_PAST(state->last_config_write);
  SHIFT_PAST(state->enf_last_minute);
  SHIFT_PAST(state->flood_rep_window);
  SHIFT_PAST(state->flood_replay_at);
  for (int i = 0; i < MAX_SERVERS; i++) {
    server_block_t *b = &state->server_blocks[i];
    SHIFT_FUTURE(b->until);
    SHIFT_PAST(b->last_fail);
    SHIFT_PAST(b->last_dial);
  }
  for (int i = 0; i < NETPROOF_PEND; i++) SHIFT_FUTURE(state->netprobe_pend[i].until);
  irc_client_clock_shift(d, now);
  updater_clock_shift(d, now);
  /* channels */
  for (chan_t *c = state->chanlist; c != NULL; c = c->next) {
    SHIFT_PAST(c->last_who_request);
    SHIFT_PAST(c->last_join_attempt);
    SHIFT_PAST(c->last_op_request_time);
    for (int k = 0; k < CHAN_REQ_KIND_COUNT; k++) SHIFT_PAST(c->last_access_request[k]);
    for (int k = 0; k < OWN_REQ_SLOTS; k++) SHIFT_PAST(c->own_sent[k]);
    SHIFT_PAST(c->enf_last_limit);
    SHIFT_PAST(c->enf_last_cycle);
  }
  for (int i = 0; i < state->ban_track_count; i++) {
    SHIFT_PAST(state->ban_track[i].last_match);
    SHIFT_PAST(state->ban_track[i].set_at);
    SHIFT_PAST(state->ban_track[i].checked_at);
  }
  for (int i = 0; i < USER_CHAN_PENDING; i++) SHIFT_PAST(state->user_chan_pending[i].sent);
  for (int i = 0; i < MAX_UNBAN_JOBS; i++) SHIFT_PAST(state->unban_jobs[i].started);
  for (int i = 0; i < state->user_record_count; i++) SHIFT_PAST(state->user_records[i].last_auth_reply);
  for (int i = 0; i < MAX_OFFENCES; i++) SHIFT_PAST(state->offences[i].when);
  for (int i = 0; i < INVITE_CHECKS; i++) SHIFT_PAST(state->invite_checks[i].sent);
  for (int i = 0; i < CHAN_EVENT_TRACK; i++) SHIFT_PAST(state->chan_event.seen[i].when);
  for (int i = 0; i < CHAN_EVENT_WINDOW_MAX; i++) SHIFT_PAST(state->chan_event.window[i]);
  for (int i = 0; i < DCC_MAX_SESSIONS; i++) {
    SHIFT_PAST(state->dcc[i].phase_since);
    SHIFT_PAST(state->dcc[i].last_active);
  }
  for (int i = 0; i < MAX_ACTIVITY_QUERIES; i++) SHIFT_FUTURE(state->activity_queries[i].deadline);
  log_message(L_INFO, state, "[CLOCK] The system clock was set %s by %lld s; timers and ages are kept\n",
              d < 0 ? "back" : "forward", d < 0 ? -d : d);
}

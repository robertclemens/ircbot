/* Bot floods, the ignore table and quiet mode (irchub docs/modes.md §9.1).
 *
 *   cmd   per user record: sealed ~A2S commands about to run, PRIVMSG and
 *         DCC together.  Over N in the window: drop, with one "slow down"
 *         notice per window.  Over 3N: the user is ignored for ignoretime.
 *   msg   per host: PRIVMSG / NOTICE to the bot that are not commands --
 *         failed or malformed ~A2..., ~A2A, plain text.  Over N: host ignored.
 *   ctcp  per host: CTCP to the bot.  Over N: host ignored (no replies).
 *
 * Limits come from the D| record (`bflood cmd|msg|ctcp`, `ignoretime`) or the
 * built-ins 10:30, 5:60, 3:60 and 10 minutes (chancfg_get_flood / chancfg_get).
 * Authorised sources (trusted bots, hosts matching an active usermask) are
 * never counted or ignored by host.  The ignore table holds MAX_IGNORES
 * entries and is never persisted or shared (D34).  When it is full and its
 * oldest entry is under a minute old -- many hosts at once, a botnet -- the
 * bot goes quiet for ignoretime: it answers no unauthorised source at all,
 * logged once per episode.  Windows are judged on arrival, no timers.
 *
 * 2.5.7 (review BF-3): every ignore added or lifted, and quiet mode, goes to
 * a 2.5.7 hub as CMD_BOT_FLOOD (the hub's `flood list`; `flood clear` comes
 * back as CMD_FLOOD_CLEAR); at link-up the bot sends "reset" and then its
 * live table.  An older hub still gets the "ignore" chan event. */
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "bot.h"
#include "utf8_cut.h"

static bool host_key(const char *nuh, char *out, size_t out_size) {
  const char *bang = nuh ? strchr(nuh, '!') : NULL;
  const char *at = bang ? strchr(bang, '@') : NULL;
  if (!at || !at[1])
    return false;
  size_t n = 0;
  for (const char *p = at + 1; *p && n + 1 < out_size; p++, n++)
    out[n] = (char)tolower((unsigned char)*p);
  out[n] = '\0';
  return true;
}

static long long ignore_ms(const bot_state_t *state) {
  return (long long)chancfg_get(state, NULL, CS_IGNORETIME) * 60000LL;
}

/* A first managed channel we are in, to hang a console event on (a hub
 * older than 2.5.7, which reads no CMD_BOT_FLOOD). */
static void emit_ignore(bot_state_t *state, const char *target,
                        const char *detail) {
  for (chan_t *c = state->chanlist; c; c = c->next) {
    if (c->is_managed && c->status == C_IN) {
      hub_client_chan_event(state, c->name, "ignore", target, detail);
      return;
    }
  }
}

static const char *kind_word(char k) {
  return k == 'c' ? "cmd" : k == 'm' ? "msg" : k == 't' ? "ctcp" : "quiet";
}

/* The source an ignore key is reported as: the host, or for "u:<uuid>" the
 * user record's name (its uuid when the record is gone). */
static const char *key_source(const bot_state_t *state, const char *key) {
  if (strncmp(key, "u:", 2) != 0)
    return key;
  for (int i = 0; i < state->user_record_count && i < MAX_USER_RECORDS; i++)
    if (strcmp(state->user_records[i].uuid, key + 2) == 0 && state->user_records[i].name[0])
      return state->user_records[i].name;
  return key + 2;
}

/* An ignore added or extended: to a 2.5.7 hub as CMD_BOT_FLOOD, else (an
 * older hub) as the "ignore" chan event of `detail`. */
static void flood_added(bot_state_t *state, char kind, const char *source, int n, int s,
                        long long since_ms, long long until_ms, const char *detail) {
  if (state->hub_link_v2) {
    hub_client_flood_report(state, kind_word(kind), source, n, s, since_ms, until_ms);
    return;
  }
  if (detail)
    emit_ignore(state, source, detail);
}

static bool quiet_at(bot_state_t *state, long long now_ms) {
  if (state->quiet_until_ms && now_ms >= state->quiet_until_ms) {
    state->quiet_until_ms = 0;
    state->quiet_logged = false;
  }
  return state->quiet_until_ms != 0;
}

static const ignore_ent_t *ignore_find(const bot_state_t *state, const char *key,
                                       long long now_ms) {
  for (int i = 0; i < MAX_IGNORES; i++) {
    const ignore_ent_t *e = &state->ignores[i];
    if (e->key[0] && e->until_ms > now_ms && strcmp(e->key, key) == 0)
      return e;
  }
  return NULL;
}

/* Quiet mode begins (or is extended): a full ignore table or host tracker
 * with its oldest entry under QUIET_FILL_MS old. */
static void quiet_begin(bot_state_t *state, long long now_ms) {
  if (!state->quiet_until_ms)
    state->quiet_since_ms = now_ms;
  state->quiet_until_ms = now_ms + ignore_ms(state);
  flood_added(state, 'q', "*", MAX_IGNORES, (int)(QUIET_FILL_MS / 1000),
              state->quiet_since_ms, state->quiet_until_ms, NULL);
  if (!state->quiet_logged) {
    state->quiet_logged = true;
    log_message(L_INFO, state,
                "[FLOOD] Ignore table full within a minute: quiet mode for "
                "%ld min, no replies to unauthorised sources\n",
                (long)chancfg_get(state, NULL, CS_IGNORETIME));
  }
}

/* Put `key` in the table, with the kind and limit it tripped.  False when it
 * did not fit (quiet mode began). */
static bool ignore_add(bot_state_t *state, const char *key, char kind, int n, int s,
                       long long now_ms) {
  ignore_ent_t *slot = NULL, *oldest = NULL;
  for (int i = 0; i < MAX_IGNORES; i++) {
    ignore_ent_t *e = &state->ignores[i];
    if (e->key[0] && e->until_ms <= now_ms)
      e->key[0] = '\0'; /* expired */
    if (e->key[0] && strcmp(e->key, key) == 0) {
      slot = e; /* already there: extend */
      break;
    }
    if (!e->key[0]) {
      if (!slot)
        slot = e;
    } else if (!oldest || e->since_ms < oldest->since_ms) {
      oldest = e;
    }
  }
  if (!slot) {
    if (oldest && now_ms - oldest->since_ms <= QUIET_FILL_MS) {
      quiet_begin(state, now_ms);
      return false;
    }
    slot = oldest; /* full, but the oldest has had its time: replace it */
  }
  if (!slot)
    return false;
  if (strcmp(slot->key, key) != 0) {
    usnprintf(slot->key, sizeof(slot->key), "%s", key);
    slot->since_ms = now_ms;
  }
  slot->until_ms = now_ms + ignore_ms(state);
  slot->kind = kind;
  slot->n = n;
  slot->s = s;
  return true;
}

/* The tracker slot of `host` (made if new).  A new host takes a free slot,
 * else the slot idle longest once its windows (hold_ms) have expired (RBF-1).
 * With every slot live and the oldest touched within QUIET_FILL_MS: quiet
 * mode begins, as for a full ignore table, and NULL comes back. */
static host_flood_t *host_slot(bot_state_t *state, const char *host,
                               long long now_ms, long long hold_ms) {
  host_flood_t *free_slot = NULL, *oldest = NULL;
  for (int i = 0; i < MAX_HOST_TRACK; i++) {
    host_flood_t *h = &state->host_flood[i];
    if (!h->host[0]) {
      if (!free_slot)
        free_slot = h;
    } else if (strcmp(h->host, host) == 0) {
      h->last_ms = now_ms;
      return h;
    } else if (!oldest || h->last_ms < oldest->last_ms) {
      oldest = h;
    }
  }
  host_flood_t *h = free_slot;
  if (!h) {
    if (!oldest)
      return NULL;
    long long idle = now_ms - oldest->last_ms;
    if (idle < hold_ms && idle <= QUIET_FILL_MS) {
      quiet_begin(state, now_ms);
      return NULL;
    }
    h = oldest;
  }
  memset(h, 0, sizeof(*h));
  usnprintf(h->host, sizeof(h->host), "%s", host);
  h->last_ms = now_ms;
  return h;
}

/* Shared body of msg / ctcp. */
static int host_flood_at(bot_state_t *state, const char *nuh, bool authorised,
                         flood_kind_t kind, long long now_ms) {
  char host[FLOOD_HOST_MAX];
  if (authorised || !host_key(nuh, host, sizeof(host)))
    return BF_OK;
  if (quiet_at(state, now_ms) || ignore_find(state, host, now_ms))
    return BF_IGNORE;
  int n, s;
  if (!chancfg_get_flood(state, NULL, kind, &n, &s))
    return BF_OK; /* off */
  int on, os; /* the other kind's window length keeps its slot live too */
  long long hold_ms = (long long)s * 1000;
  if (chancfg_get_flood(state, NULL, kind == FL_BOT_MSG ? FL_BOT_CTCP : FL_BOT_MSG, &on, &os) &&
      (long long)os * 1000 > hold_ms)
    hold_ms = (long long)os * 1000;
  host_flood_t *h = host_slot(state, host, now_ms, hold_ms);
  if (!h)
    return BF_IGNORE; /* tracker full of live hosts: quiet mode began */
  flood_window_t *w = kind == FL_BOT_MSG ? &h->msg : &h->ctcp;
  if (!flood_window_hit(w, n, s, now_ms))
    return BF_OK;
  const char *what = kind == FL_BOT_MSG ? "msg" : "ctcp";
  log_message(L_INFO, state,
              "[FLOOD] %s flood (%d:%d) from %s: ignoring it for %ld min\n",
              what, n, s, host, (long)chancfg_get(state, NULL, CS_IGNORETIME));
  char k = kind == FL_BOT_MSG ? 'm' : 't';
  if (ignore_add(state, host, k, n, s, now_ms)) {
    char detail[96];
    usnprintf(detail, sizeof(detail), "%s flood %d:%d, ignored %ld min", what, n,
             s, (long)chancfg_get(state, NULL, CS_IGNORETIME));
    const ignore_ent_t *e = ignore_find(state, host, now_ms);
    flood_added(state, k, host, n, s, e ? e->since_ms : now_ms,
                e ? e->until_ms : now_ms + ignore_ms(state), detail);
  }
  return BF_IGNORE;
}

int botflood_msg_at(bot_state_t *state, const char *nuh, bool authorised,
                    long long now_ms) {
  return host_flood_at(state, nuh, authorised, FL_BOT_MSG, now_ms);
}

int botflood_ctcp_at(bot_state_t *state, const char *nuh, bool authorised,
                     long long now_ms) {
  return host_flood_at(state, nuh, authorised, FL_BOT_CTCP, now_ms);
}

int botflood_msg(bot_state_t *state, const char *nuh) {
  return botflood_msg_at(state, nuh, auth_is_authorised(state, nuh, NULL),
                         flood_now_ms());
}

int botflood_ctcp(bot_state_t *state, const char *nuh) {
  return botflood_ctcp_at(state, nuh, auth_is_authorised(state, nuh, NULL),
                          flood_now_ms());
}

bool botflood_host_ignored(bot_state_t *state, const char *nuh) {
  char host[FLOOD_HOST_MAX];
  if (!host_key(nuh, host, sizeof(host)))
    return false;
  /* the cheap lookups first; the auth glob only on a hit (review 2026-12-13
   * BF-2) */
  long long now = flood_now_ms();
  if (!(quiet_at(state, now) || ignore_find(state, host, now) != NULL))
    return false;
  return !auth_is_authorised(state, nuh, NULL);
}

int botflood_cmd_at(bot_state_t *state, const user_record_t *who,
                    long long now_ms, bool *notice) {
  if (notice)
    *notice = false;
  if (!who || !who->uuid[0])
    return BF_OK;
  char key[IGNORE_KEY_MAX];
  usnprintf(key, sizeof(key), "u:%s", who->uuid);
  if (ignore_find(state, key, now_ms))
    return BF_IGNORE;
  int n, s;
  if (!chancfg_get_flood(state, NULL, FL_BOT_CMD, &n, &s))
    return BF_OK;

  cmd_flood_t *slot = NULL, *free_slot = NULL, *oldest = NULL;
  for (int i = 0; i < MAX_USER_RECORDS; i++) {
    cmd_flood_t *f = &state->cmd_flood[i];
    if (!f->uuid[0]) {
      if (!free_slot)
        free_slot = f;
    } else if (strcmp(f->uuid, who->uuid) == 0) {
      slot = f;
      break;
    } else if (!oldest || f->last_ms < oldest->last_ms) {
      oldest = f;
    }
  }
  if (!slot) {
    slot = free_slot ? free_slot : oldest;
    memset(slot, 0, sizeof(*slot));
    usnprintf(slot->uuid, sizeof(slot->uuid), "%s", who->uuid);
  }
  slot->last_ms = now_ms;
  /* ignored through the slot itself when the ignore table had no room (BF-1) */
  if (slot->blocked_until_ms > now_ms)
    return BF_IGNORE;
  if (slot->w.count <= 0 || now_ms - slot->w.start_ms >= (long long)s * 1000) {
    slot->w.start_ms = now_ms;
    slot->w.count = 0;
    slot->notified = false;
  }
  slot->w.count++;
  if (slot->w.count > 3 * n) {
    bool stored = ignore_add(state, key, 'c', n, s, now_ms);
    if (!stored)
      slot->blocked_until_ms = now_ms + ignore_ms(state);
    slot->blocked_since_ms = now_ms;
    slot->limit_n = n;
    slot->limit_s = s;
    log_message(L_INFO, state,
                "[FLOOD] WARNING: user %s is sending commands at over 3x the "
                "limit (%d:%d): ignored for %ld min%s\n", who->name, n, s,
                (long)chancfg_get(state, NULL, CS_IGNORETIME),
                stored ? "" : " (ignore table full: held on the user's own slot)");
    slot->w.count = 0;
    slot->notified = false;
    return BF_IGNORE_NEW;
  }
  if (slot->w.count > n) {
    if (notice && !slot->notified)
      *notice = true;
    slot->notified = true;
    return BF_DROP;
  }
  return BF_OK;
}

int botflood_cmd(bot_state_t *state, const user_record_t *who, const char *nick) {
  bool notice;
  int r = botflood_cmd_at(state, who, flood_now_ms(), &notice);
  if (r == BF_DROP && notice && nick)
    irc_printf(state, "PRIVMSG %s :Slow down: too many commands, some were "
                      "dropped.\r\n", nick);
  if (r == BF_IGNORE_NEW && who) {
    char detail[96];
    usnprintf(detail, sizeof(detail), "command flood, ignored %ld min",
             (long)chancfg_get(state, NULL, CS_IGNORETIME));
    char key[IGNORE_KEY_MAX];
    usnprintf(key, sizeof(key), "u:%s", who->uuid);
    long long now = flood_now_ms();
    const ignore_ent_t *e = ignore_find(state, key, now);
    int n = 0, s = 0;
    chancfg_get_flood(state, NULL, FL_BOT_CMD, &n, &s);
    flood_added(state, 'c', who->name, n, s, e ? e->since_ms : now,
                e ? e->until_ms : now + ignore_ms(state), detail);
  }
  return r;
}

/* The user record a `flood clear` source names: by name (case-blind) or uuid. */
static const user_record_t *clear_user(const bot_state_t *state, const char *source) {
  for (int i = 0; i < state->user_record_count && i < MAX_USER_RECORDS; i++) {
    const user_record_t *u = &state->user_records[i];
    if (u->uuid[0] && (strcasecmp(u->name, source) == 0 || strcmp(u->uuid, source) == 0))
      return u;
  }
  return NULL;
}

void botflood_report_all(bot_state_t *state) {
  if (!state->hub_link_v2)
    return;
  long long now = flood_now_ms();
  /* the hub is about to get "reset" and the whole table: a fresh report
   * budget, but at most once per window so a flapping link cannot refill it
   * on every link-up (RBF-2) */
  time_t wall = time(NULL);
  if (wall - state->flood_replay_at >= FLOOD_REPORT_WINDOW_SECS) {
    state->flood_replay_at = wall;
    state->flood_rep_window = wall;
    state->flood_rep_count = 0;
  }
  hub_client_flood_report(state, "reset", "*", 0, 0, 0, 0);
  for (int i = 0; i < MAX_IGNORES; i++) {
    const ignore_ent_t *e = &state->ignores[i];
    if (e->key[0] && e->until_ms > now)
      hub_client_flood_report(state, kind_word(e->kind ? e->kind : 'm'),
                              key_source(state, e->key), e->n, e->s, e->since_ms, e->until_ms);
  }
  /* commands held on the user's own slot (the table had no room, BF-1) */
  for (int i = 0; i < MAX_USER_RECORDS; i++) {
    const cmd_flood_t *f = &state->cmd_flood[i];
    char key[IGNORE_KEY_MAX];
    usnprintf(key, sizeof(key), "u:%s", f->uuid);
    if (f->uuid[0] && f->blocked_until_ms > now && !ignore_find(state, key, now))
      hub_client_flood_report(state, "cmd", key_source(state, key), f->limit_n, f->limit_s,
                              f->blocked_since_ms, f->blocked_until_ms);
  }
  if (quiet_at(state, now))
    hub_client_flood_report(state, "quiet", "*", MAX_IGNORES, (int)(QUIET_FILL_MS / 1000),
                            state->quiet_since_ms, state->quiet_until_ms);
}

/* 8-4-4-4-12 hex with dashes, as a user record's uuid. */
static bool uuid_shaped(const char *s) {
  if (strlen(s) != 36)
    return false;
  for (int i = 0; i < 36; i++) {
    if (i == 8 || i == 13 || i == 18 || i == 23 ? s[i] != '-' : !isxdigit((unsigned char)s[i]))
      return false;
  }
  return true;
}

void botflood_clear(bot_state_t *state, const char *source) {
  size_t sl = source ? strlen(source) : 0;
  if (sl == 0 || sl > FLOOD_SRC_MAX)
    return;
  for (const char *p = source; *p; p++)
    if ((unsigned char)*p <= 0x20 || (unsigned char)*p >= 0x7f || *p == '|')
      return;
  if (strcmp(source, "*") == 0) {
    memset(state->ignores, 0, sizeof(state->ignores));
    memset(state->host_flood, 0, sizeof(state->host_flood));
    for (int i = 0; i < MAX_USER_RECORDS; i++) {
      cmd_flood_t *f = &state->cmd_flood[i];
      f->blocked_until_ms = 0;
      f->w.count = 0;
      f->notified = false;
    }
    state->quiet_until_ms = 0;
    state->quiet_logged = false;
    log_message(L_INFO, state, "[FLOOD] The hub cleared every ignore and quiet mode\n");
    if (state->hub_link_v2)
      hub_client_flood_report(state, "reset", "*", 0, 0, 0, 0);
    return;
  }
  long long now = flood_now_ms();
  char host[FLOOD_HOST_MAX];
  size_t k = 0;
  for (const char *p = source; *p && k + 1 < sizeof(host); p++)
    host[k++] = (char)tolower((unsigned char)*p);
  host[k] = '\0';
  const user_record_t *u = clear_user(state, source);
  char ukey[IGNORE_KEY_MAX] = "";
  if (u)
    usnprintf(ukey, sizeof(ukey), "u:%s", u->uuid);
  else if (uuid_shaped(source)) /* a deleted user: its ignore key is u:<uuid> (RBF-3) */
    usnprintf(ukey, sizeof(ukey), "u:%s", source);
  int dropped = 0;
  for (int i = 0; i < MAX_IGNORES; i++) {
    ignore_ent_t *e = &state->ignores[i];
    if (!e->key[0] || e->until_ms <= now)
      continue;
    if (strcmp(e->key, host) != 0 && !(ukey[0] && strcmp(e->key, ukey) == 0))
      continue;
    if (state->hub_link_v2)
      hub_client_flood_report(state, kind_word(e->kind ? e->kind : 'm'),
                              key_source(state, e->key), 0, 0, 0, 0);
    memset(e, 0, sizeof(*e));
    dropped++;
  }
  for (int i = 0; i < MAX_HOST_TRACK; i++)
    if (strcmp(state->host_flood[i].host, host) == 0)
      memset(&state->host_flood[i], 0, sizeof(state->host_flood[i]));
  const char *uuid = u ? u->uuid : ukey[0] ? ukey + 2 : NULL;
  if (uuid) {
    for (int i = 0; i < MAX_USER_RECORDS; i++) {
      cmd_flood_t *f = &state->cmd_flood[i];
      if (!f->uuid[0] || strcmp(f->uuid, uuid) != 0)
        continue;
      if (f->blocked_until_ms > now) {
        if (state->hub_link_v2 && !dropped)
          hub_client_flood_report(state, "cmd", u ? u->name : uuid, 0, 0, 0, 0);
        dropped++;
      }
      f->blocked_until_ms = 0;
      f->w.count = 0;
      f->notified = false;
    }
  }
  log_message(L_INFO, state, "[FLOOD] The hub cleared the ignores of %s: %d dropped\n",
              source, dropped);
}

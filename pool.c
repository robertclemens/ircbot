/* pool.c — the bot side of the hub's IRC server pool (2.5.4).
 *
 * Plan: irchub/docs/plans/2026-10-29_server_pool_plan.md §5.  A hub-managed
 * bot (hub_count > 0) dials only from the pool the hub sends (N|/S| lines,
 * cached in the .cnf); its local s| lines are dormant.  A standalone bot dials
 * its local s| list.  Either way irc_connect works over server_list[], which
 * servers_rebuild() fills from the right source. */
#include <errno.h>
#include "bot.h"
#include "utf8_cut.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* ---- records ---------------------------------------------------------- */

static pool_entry_t *pool_find(bot_state_t *state, const char *uuid) {
  for (int i = 0; i < state->pool_count; i++)
    if (strcmp(state->pool[i].s.uuid, uuid) == 0) return &state->pool[i];
  return NULL;
}

/* ---- J| / j| (2.5.7): a server's TLS setting ----------------------------- */

static pool_tlsrec_t *tlsrec_find(pool_tlsrec_t *a, int n, const char *uuid) {
  for (int i = 0; i < n; i++)
    if (strcmp(a[i].t.uuid, uuid) == 0) return &a[i];
  return NULL;
}

static const pool_tlsrec_t *tlsrec_cfind(const pool_tlsrec_t *a, int n, const char *uuid) {
  for (int i = 0; i < n; i++)
    if (strcmp(a[i].t.uuid, uuid) == 0) return &a[i];
  return NULL;
}

static bool tlsrec_put(pool_tlsrec_t *a, int *n, int cap, const pool_tls_t *t, time_t ts,
                       bool newer_only) {
  pool_tlsrec_t *e = tlsrec_find(a, *n, t->uuid);
  if (e) {
    if (newer_only ? ts < e->ts : false) return true;
  } else {
    if (*n >= cap) return false;
    e = &a[(*n)++];
  }
  e->t = *t;
  e->ts = ts;
  return true;
}

void pool_clear(bot_state_t *state) {
  state->pool_tls_count = 0;
  state->pool_count = 0;
  memset(&state->pool_net, 0, sizeof(state->pool_net));
  state->pool_net_ts = 0;
  state->pool_known = false;
}

/* 2026-12-23: a config from a 2.5.6 hub has N|/S| but never J|, so replacing the
 * pool must not empty the cached TLS settings: keep_begin saves them, keep_end
 * puts back those of servers still in the pool (never over a J| that arrived). */
static pool_tlsrec_t g_tls_keep[MAX_POOL_SERVERS + MAX_POOL_TOMBS];
static int g_tls_keep_n;

void pool_tls_keep_begin(const bot_state_t *state) {
  g_tls_keep_n = state->pool_tls_count;
  memcpy(g_tls_keep, state->pool_tls, sizeof(pool_tlsrec_t) * (size_t)g_tls_keep_n);
}

void pool_tls_keep_end(bot_state_t *state) {
  for (int i = 0; i < g_tls_keep_n; i++) {
    const pool_entry_t *e = pool_find(state, g_tls_keep[i].t.uuid);
    if (!e || e->s.deleted) continue;
    if (tlsrec_find(state->pool_tls, state->pool_tls_count, g_tls_keep[i].t.uuid)) continue;
    if (state->pool_tls_count >= MAX_POOL_SERVERS + MAX_POOL_TOMBS) break;
    state->pool_tls[state->pool_tls_count++] = g_tls_keep[i];
  }
  g_tls_keep_n = 0;
}

/* "<value>|<ts>": the value and the stamp; false without a stamp. */
static bool split_ts(const char *data, char *value, size_t cap, time_t *ts) {
  const char *bar = strrchr(data, '|');
  if (!bar) return false;
  size_t n = (size_t)(bar - data);
  if (n >= cap) return false;
  /* digits only (no sign, no leading space) and no overflow (review
   * 2026-12-13 PL-5) */
  if (bar[1] < '0' || bar[1] > '9') return false;
  char *end = NULL;
  errno = 0;
  long long v = strtoll(bar + 1, &end, 10);
  if (!end || *end || errno == ERANGE || v < 0) return false;
  memcpy(value, data, n);
  value[n] = '\0';
  *ts = (time_t)v;
  return true;
}

bool pool_ingest_line(bot_state_t *state, char tag, const char *data) {
  static char value[POOL_R_LINE_MAX]; /* the longest of N|/S|/R| */
  time_t ts;
  if (!split_ts(data, value, sizeof(value), &ts)) return false;
  if (tag == 'R') {
    /* The hubs' server order for this bot: computed, so no stamp to compare;
     * the newest one wins (pool_clear leaves it: an order outlives a pool
     * refresh that does not carry one). */
    static pool_order_t o;
    if (!pool_order_parse(value, &o)) return false;
    state->pool_order = o;
    state->pool_order_known = true;
    return true;
  }
  if (tag == 'N') {
    pool_net_t n;
    if (!pool_net_parse(value, &n)) return false;
    if (strcmp(n.net_id, POOL_DEFAULT_NET) != 0) return true; /* v1: one network */
    if (state->pool_known && ts < state->pool_net_ts) return true;
    state->pool_net = n;
    state->pool_net_ts = ts;
    state->pool_known = true;
    return true;
  }
  if (tag == 'J') {
    /* a newer or equal stamp replaces: the hub already settled any tie */
    pool_tls_t t;
    if (!pool_tls_parse(value, &t)) return false;
    return tlsrec_put(state->pool_tls, &state->pool_tls_count, MAX_POOL_SERVERS + MAX_POOL_TOMBS,
                      &t, ts, true);
  }
  if (tag != 'S') return false;
  pool_srv_t s;
  if (!pool_srv_parse(value, &s)) return false;
  pool_entry_t *e = pool_find(state, s.uuid);
  if (e) {
    if (ts < e->ts) return true;
  } else {
    if (state->pool_count >= MAX_POOL_SERVERS + MAX_POOL_TOMBS) return false;
    e = &state->pool[state->pool_count++];
  }
  e->s = s;
  e->ts = ts;
  return true;
}

/* j|<J value>|<ts> (.cnf only): the setting of a local server (hubless, or a
 * hub's dormant s| list), keyed by the derived uuid of host:port. */
bool pool_local_tls_ingest(bot_state_t *state, const char *data) {
  static char value[POOL_J_LINE_MAX];
  time_t ts;
  if (!split_ts(data, value, sizeof(value), &ts)) return false;
  pool_tls_t t;
  if (!pool_tls_parse(value, &t)) return false;
  return tlsrec_put(state->local_tls, &state->local_tls_count, MAX_SERVERS, &t, ts, false);
}

/* I| / U| (2.5.7 PL-2, HP-1): computed by this link's hub, kept in memory
 * only (never in the .cnf: config_write has no line for them).  An I| that
 * changes is logged; the proof (netproof_ok) reads it. */
bool pool_ingest_volatile(bot_state_t *state, char tag, const char *data) {
  static char value[POOL_I_LINE_MAX];
  time_t ts;
  if (!split_ts(data, value, sizeof(value), &ts)) return false;
  if (tag == 'U') {
    bool u = false;
    if (!pool_unplaced_parse(value, &u)) return false;
    state->pool_unplaced = u;
    state->pool_unplaced_known = true;
    return true;
  }
  if (tag != 'I') return false;
  pool_addr_t a;
  if (!pool_addr_parse(value, &a)) return false;
  bool same = state->hub_addr_known && memcmp(&a, &state->hub_addr, sizeof(a)) == 0;
  state->hub_addr = a;
  state->hub_addr_known = true;
  if (!same) {
    char txt[POOL_I_LINE_MAX + 64];
    pool_addr_text(&a, txt, sizeof(txt));
    log_message(L_INFO, state, "[POOL] The hub knows me at %s: a network proof must see one of "
                "these\n", txt);
  }
  return true;
}

void pool_addr_text(const pool_addr_t *a, char *out, size_t cap) {
  int w = usnprintf(out, cap, "%s%s%s%s, IRC source %s%s%s%s", a->ip, a->ip_name[0] ? " (" : "",
                    a->ip_name, a->ip_name[0] ? ")" : "", a->src[0] ? a->src : "none",
                    a->src_name[0] ? " (" : "", a->src_name, a->src_name[0] ? ")" : "");
  /* PL-2: a private hub link also offers the hub's public ip */
  if (a->pub[0] && w > 0 && (size_t)w < cap)
    usnprintf(out + w, cap - (size_t)w, ", hub public ip %s%s%s%s", a->pub,
              a->pub_name[0] ? " (" : "", a->pub_name, a->pub_name[0] ? ")" : "");
}

/* Why an empty order is empty, for the log (2.5.7 HP-1). */
const char *pool_order_empty_why(const bot_state_t *state) {
  if (!state->pool_unplaced_known) return "unplaced, no server has room under maxperhost";
  return state->pool_unplaced ? "unplaced (no server under maxperhost)"
                              : "waiting for a seat (every server of my order is at "
                                "maxperhost for this host for now)";
}

int pool_format_lines(const bot_state_t *state, char *buf, size_t cap) {
  size_t off = 0;
  char v[POOL_N_LINE_MAX > POOL_S_LINE_MAX ? POOL_N_LINE_MAX : POOL_S_LINE_MAX];
  if (state->pool_known) {
    if (pool_net_format(&state->pool_net, v, sizeof(v)) < 0) return -1;
    int w = usnprintf(buf + off, cap - off, "N|%s|%lld\n", v, (long long)state->pool_net_ts);
    if (w < 0 || (size_t)w >= cap - off) return -1;
    off += (size_t)w;
  }
  for (int i = 0; i < state->pool_count; i++) {
    if (pool_srv_format(&state->pool[i].s, v, sizeof(v)) < 0) return -1;
    int w = usnprintf(buf + off, cap - off, "S|%s|%lld\n", v, (long long)state->pool[i].ts);
    if (w < 0 || (size_t)w >= cap - off) return -1;
    off += (size_t)w;
  }
  for (int pass = 0; pass < 2; pass++) {
    const pool_tlsrec_t *a = pass == 0 ? state->pool_tls : state->local_tls;
    int n = pass == 0 ? state->pool_tls_count : state->local_tls_count;
    for (int i = 0; i < n; i++) {
      char jv[POOL_J_LINE_MAX];
      if (pool_tls_format(&a[i].t, jv, sizeof(jv)) < 0) return -1;
      int w = usnprintf(buf + off, cap - off, "%c|%s|%lld\n", pass == 0 ? 'J' : 'j', jv,
                        (long long)a[i].ts);
      if (w < 0 || (size_t)w >= cap - off) return -1;
      off += (size_t)w;
    }
  }
  if (state->pool_order_known) {
    static char ov[POOL_R_LINE_MAX];
    pool_order_t o = state->pool_order;
    if (pool_order_format(&o, ov, sizeof(ov)) < 0) return -1;
    int w = usnprintf(buf + off, cap - off, "R|%s|0\n", ov);
    if (w < 0 || (size_t)w >= cap - off) return -1;
    off += (size_t)w;
  }
  return (int)off;
}

static bool entry_eligible(const pool_entry_t *e) {
  return !e->s.deleted && e->s.state == POOL_OK &&
         strcmp(e->s.net_id, POOL_DEFAULT_NET) == 0;
}

int pool_eligible_count(const bot_state_t *state) {
  int n = 0;
  for (int i = 0; i < state->pool_count; i++) n += entry_eligible(&state->pool[i]);
  return n;
}

/* ---- dial list ---------------------------------------------------------- */

/* The dial string of an entry: always "host:port" (every entry has one). */
static void entry_dial(const pool_srv_t *s, char *out, size_t cap) {
  usnprintf(out, cap, "%s:%d", s->host, s->port);
}

/* Rendezvous score of (this bot, entry): with no R| order from the hubs,
 * every bot orders the pool its own way, so bots still spread out. */
static uint64_t hrw(const char *bot_uuid, const char *entry_uuid) {
  char in[160];
  int n = usnprintf(in, sizeof(in), "%s|%s", bot_uuid, entry_uuid);
  unsigned char h[EVP_MAX_MD_SIZE];
  unsigned int hl = 0;
  if (n < 0 || !EVP_Digest(in, (size_t)n, h, &hl, EVP_sha256(), NULL) || hl < 8) return 0;
  uint64_t v = 0;
  for (int i = 0; i < 8; i++) v = (v << 8) | h[i];
  return v;
}

typedef struct {
  const pool_entry_t *e;
  uint64_t score;
} ranked_t;

static int ranked_cmp(const void *a, const void *b) {
  const ranked_t *x = a, *y = b;
  if (x->score != y->score) return x->score > y->score ? -1 : 1;
  return strcmp(x->e->s.uuid, y->e->s.uuid);
}

/* Eligible entries in this bot's dial order: with an R| order from the hubs,
 * the entries it names in its order and no others (2.5.5: the order keeps
 * the host under maxperhost; a server added since waits for the next order,
 * and an empty order leaves the bot off IRC); without one, every entry in
 * HRW order. */
static int pool_ranked(const bot_state_t *state, ranked_t *out, int max) {
  int n = 0;
  for (int i = 0; i < state->pool_count && n < max; i++) {
    const pool_entry_t *e = &state->pool[i];
    if (!entry_eligible(e)) continue;
    int at = -1;
    for (int k = 0; state->pool_order_known && k < state->pool_order.n && at < 0; k++)
      if (strcmp(state->pool_order.ids[k], e->s.uuid) == 0) at = k;
    if (state->pool_order_known && at < 0) continue;
    out[n].e = e;
    out[n].score = at >= 0 ? UINT64_MAX - (uint64_t)at : hrw(state->bot_uuid, e->s.uuid) >> 1;
    n++;
  }
  qsort(out, (size_t)n, sizeof(out[0]), ranked_cmp);
  return n;
}

static void link_send(bot_state_t *state);

static int dial_count(char *const *list, int n, const char *dial) {
  int c = 0;
  for (int i = 0; i < n; i++)
    if (list[i] && strcasecmp(list[i], dial) == 0) c++;
  return c;
}

/* Slot identity across rebuilds: two pool slots by uuid, two local slots by
 * dial string.  A local slot and a pool slot (the hub's first pool landing
 * while the bot is on, or dialing, a local s| server) are the same server
 * only when their host:port is identical and names exactly one slot on each
 * side; anything else is no match, never a guess. */
static bool slot_same(const char *uuid_a, const char *dial_a, char *const *list_a, int n_a,
                      const char *uuid_b, const char *dial_b, char *const *list_b,
                      int n_b) {
  if (!dial_a || !dial_b) return false;
  if (uuid_a[0] && uuid_b[0]) return strcmp(uuid_a, uuid_b) == 0;
  if (strcasecmp(dial_a, dial_b) != 0) return false;
  if (!uuid_a[0] && !uuid_b[0]) return true;
  return dial_count(list_a, n_a, dial_a) == 1 && dial_count(list_b, n_b, dial_b) == 1;
}

/* A hub-managed bot that has never held a pool entry (a standalone bot just
 * given +hub, a hand-made .cnf): it dials its own s| list until a hub sends
 * S| lines, so a hub it cannot reach never keeps it off IRC (pool plan Q2).
 * Any S| at all, a tombstone included (an admin's server del ... force),
 * ends it for good. */
bool pool_local_fallback(const bot_state_t *state) {
  return state->hub_count > 0 && state->pool_count == 0 && state->local_server_count > 0;
}

void servers_rebuild(bot_state_t *state) {
  /* Old slots, to carry holds and the live link over. */
  static char old_uuid[MAX_SERVERS][POOL_UUID_LEN + 1];
  static server_block_t old_block[MAX_SERVERS];
  char *old_dial[MAX_SERVERS];
  int old_n = state->server_count;
  for (int i = 0; i < old_n; i++) {
    old_dial[i] = state->server_list[i];
    memcpy(old_uuid[i], state->dial_uuid[i], sizeof(old_uuid[i]));
    old_block[i] = state->server_blocks[i];
  }
  /* The live link's slot: registered, or still dialing / registering (an R|
   * order can land then, and the slot must survive it). */
  /* 2.5.5: irc_dialing too -- the non-blocking connect has no server_fd
   * yet; a pool landing in that window (first start: local s| dial, then
   * the hub's S| in the same second) left the link with no slot for good
   * (nightly 2026-11-27, `servers` showed no '*', the hub counted it on no
   * server). */
  int live_old = ((state->status & S_CONNECTED) || state->server_fd >= 0 || irc_dialing(state))
                     ? state->irc_server_idx
                     : -1;
  /* An index past the old list is no slot (a zeroed state, no servers yet):
   * otherwise "was on slot 0" fires "order" with nothing to be off (Rust's
   * None; botlink diff 2026-12-03, seen once field 5 went out ungated). */
  if (live_old >= old_n) live_old = -1;
  /* A pending `jump <server>` names a slot: follow its server, not its index. */
  int jump_old = state->jump_slot1 - 1;
  if (jump_old >= old_n) jump_old = -1;

  int n = 0;
  bool local = pool_local_fallback(state);
  if (local != state->pool_using_local) {
    if (local)
      log_message(L_INFO, state,
                  "[POOL] No server pool from a hub yet: dialing the %d local server%s (s|) "
                  "until one arrives\n",
                  state->local_server_count, state->local_server_count == 1 ? "" : "s");
    else if (state->hub_count > 0)
      log_message(L_INFO, state,
                  "[POOL] Server pool received from the hub: dialing it, local s| now dormant\n");
    state->pool_using_local = local;
  }
  if (state->hub_count > 0 && !local) {
    static ranked_t r[MAX_POOL_SERVERS + MAX_POOL_TOMBS];
    int rn = pool_ranked(state, r, MAX_POOL_SERVERS + MAX_POOL_TOMBS);
    for (int i = 0; i < rn && n < MAX_SERVERS; i++) {
      char dial[POOL_HOST_MAX + 8];
      entry_dial(&r[i].e->s, dial, sizeof(dial));
      char *d = strdup(dial);
      if (!d) break;
      state->server_list[n] = d;
      memcpy(state->dial_uuid[n], r[i].e->s.uuid, sizeof(state->dial_uuid[n]));
      n++;
    }
  } else {
    for (int i = 0; i < state->local_server_count && n < MAX_SERVERS; i++) {
      char *d = strdup(state->local_servers[i]);
      if (!d) break;
      state->server_list[n] = d;
      state->dial_uuid[n][0] = '\0';
      n++;
    }
  }
  state->server_list[n] = NULL;
  state->server_count = n;

  int live_new = -1, jump_new = -1;
  for (int i = 0; i < n; i++) {
    memset(&state->server_blocks[i], 0, sizeof(server_block_t));
    for (int j = 0; j < old_n; j++) {
      if (!slot_same(state->dial_uuid[i], state->server_list[i], state->server_list, n,
                     old_uuid[j], old_dial[j], old_dial, old_n))
        continue;
      state->server_blocks[i] = old_block[j];
      if (j == live_old) live_new = i;
      if (j == jump_old) jump_new = i;
      break;
    }
  }
  for (int i = n; i < MAX_SERVERS; i++) memset(&state->server_blocks[i], 0, sizeof(server_block_t));
  for (int j = 0; j < old_n; j++) free(old_dial[j]);

  /* A connected bot stays connected (plan D13); a link whose entry is gone
   * just has no slot for a refusal to land on. */
  state->irc_server_idx = live_new;
  state->current_server_index = live_new >= 0 ? live_new + 1 : 0;
  state->jump_slot1 = jump_new + 1; /* 0 when its server is gone */
  /* 2.5.5: why an up link is off the first server (CMD_BOT_IRC_LINK field
   * 5).  On it now: nothing.  A new first while up (an order recomputed
   * under a connected bot, which never moves on its own): "order". */
  if (strcmp(state->irc_link, "up") == 0 && (state->status & S_CONNECTED)) {
    char was[IRC_LINK_WHY_MAX + 1];
    usnprintf(was, sizeof(was), "%s", state->irc_link_why);
    const char *old_first = old_n > 0 ? old_uuid[0] : "";
    const char *new_first = n > 0 ? state->dial_uuid[0] : "";
    if (live_new == 0)
      state->irc_link_why[0] = '\0';
    else if (strcmp(old_first, new_first) != 0 || (live_old == 0 && live_new != 0))
      usnprintf(state->irc_link_why, sizeof(state->irc_link_why), "order");
    if (strcmp(was, state->irc_link_why) != 0) link_send(state);
  }
  /* A local slot matched to its pool entry: the hub learns which entry the
   * link is on (it was told "-" at the dial). */
  if (live_new >= 0 && state->dial_uuid[live_new][0] &&
      strcmp(state->irc_link_entry, state->dial_uuid[live_new]) != 0) {
    usnprintf(state->irc_link_entry, sizeof(state->irc_link_entry), "%s",
             state->dial_uuid[live_new]);
    link_send(state);
    /* 2.5.5 A2: the NETWORK= check ran against the local slot, which has no
     * entry to report on, so the hub never heard an `ok` and never learned
     * the name.  Decide again for the entry (a check still running reports
     * on it when it ends). */
    if (state->net_check == 2 && (state->status & S_CONNECTED)) netcheck_recheck(state);
  }

  bool idle = state->hub_count > 0 && n == 0;
  if (idle && !state->pool_idle) {
    state->pool_idle_warned = 0;
    if (!(state->status & S_CONNECTED)) {
      if (state->pool_known && state->pool_order_known && state->pool_order.n == 0)
        log_message(L_INFO, state,
                    "[POOL] Network %s: %s; off IRC until the hubs give an order\n",
                    POOL_DEFAULT_NET, pool_order_empty_why(state));
      else
        log_message(L_INFO, state,
                    state->pool_known
                        ? "[POOL] Network %s: no usable server, waiting for one\n"
                        : "[POOL] Waiting for the hub's server pool before connecting to IRC\n",
                    POOL_DEFAULT_NET);
      state->pool_idle_warned = time(NULL);
    }
  } else if (!idle && state->pool_idle) {
    log_message(L_INFO, state, "[POOL] Network %s: %d usable server%s again\n",
                POOL_DEFAULT_NET, n, n == 1 ? "" : "s");
  }
  state->pool_idle = idle;
  if (idle && !(state->status & S_CONNECTED)) pool_link_note(state, "idle", "");
}

const pool_entry_t *pool_entry_of_slot(const bot_state_t *state, int slot) {
  if (slot < 0 || slot >= state->server_count || !state->dial_uuid[slot][0]) return NULL;
  for (int i = 0; i < state->pool_count; i++)
    if (strcmp(state->pool[i].s.uuid, state->dial_uuid[slot]) == 0) return &state->pool[i];
  return NULL;
}

/* An entry this bot's R| order leaves out (2.5.5: maxperhost, or a server
 * added since the last order): never dialed, listed by `servers`. */
static bool entry_out_of_order(const bot_state_t *state, const pool_entry_t *e) {
  if (!state->pool_order_known) return false;
  for (int k = 0; k < state->pool_order.n; k++)
    if (strcmp(state->pool_order.ids[k], e->s.uuid) == 0) return false;
  return true;
}

bool pool_entry_outside_order(const bot_state_t *state, const char *host, int port) {
  for (int i = 0; i < state->pool_count; i++) {
    const pool_entry_t *e = &state->pool[i];
    /* port 0: `jump <host>` with no port -- any entry on that host the
     * order leaves out refuses it, whatever the pool's entry order */
    if (e->s.deleted || (port && e->s.port != port) || strcasecmp(e->s.host, host) != 0)
      continue;
    if (entry_out_of_order(state, e)) return true;
  }
  return false;
}

bool pool_entry_eligible(const pool_entry_t *e) { return entry_eligible(e); }

/* Pool entries the dial list leaves out (deleted excluded), for `servers`:
 * ineligible ones, and eligible ones outside this bot's R| order. */
int pool_unlisted(const bot_state_t *state, const pool_entry_t **out, int max) {
  int n = 0;
  for (int i = 0; i < state->pool_count && n < max; i++) {
    const pool_entry_t *e = &state->pool[i];
    if (e->s.deleted) continue;
    if (entry_eligible(e) && !entry_out_of_order(state, e)) continue;
    out[n++] = e;
  }
  return n;
}

/* ---- migration and going hubless ------------------------------------- */

/* 2.5.5 E1: a hub-managed bot whose offer went out (P|1) and that holds a
 * live S| dials the pool only, so its s| lines are dead weight: drop them.
 * Going hubless rebuilds s| from the pool (pool_go_hubless). */
static void pool_purge_local(bot_state_t *state) {
  if (state->hub_count == 0 || !state->pool_migrated || state->local_server_count == 0) return;
  bool live = false;
  for (int i = 0; i < state->pool_count && !live; i++) live = !state->pool[i].s.deleted;
  if (!live) return;
  int n = state->local_server_count;
  for (int i = 0; i < n; i++) {
    free(state->local_servers[i]);
    state->local_servers[i] = NULL;
  }
  state->local_server_count = 0;
  log_message(L_INFO, state, "[POOL] Dialing the hub's pool: dropped %d local server%s (s|)\n",
              n, n == 1 ? "" : "s");
  config_write_local_with_state_pass(state);
}

/* The local s| offer of a bot that has just met a pool hub (pool_hub_seen:
 * an N| on this link): a standalone bot given +hub, or one back from being
 * hubless.  Once per P|1.  Under opt 'h' the hub logs the hosts and takes
 * none (2.5.5 A1, D6). */
static bool pool_offer_local(bot_state_t *state) {
  state->pool_migrated = true;
  if (state->local_server_count == 0) {
    config_write_local_with_state_pass(state);
    return true;
  }
  /* Every local s| as an S| add stamped 0: it loses to anything a hub holds,
   * a deleted server above all (plan D15); the hub stamps an unknown one. */
  static char lines[MAX_SERVERS * (POOL_S_LINE_MAX + POOL_J_LINE_MAX)];
  size_t off = 0;
  int sent = 0;
  for (int i = 0; i < state->local_server_count; i++) {
    pool_srv_t s;
    memset(&s, 0, sizeof(s));
    if (!pool_hostport_parse(state->local_servers[i], s.host, sizeof(s.host), &s.port) ||
        !pool_srv_uuid(POOL_DEFAULT_NET, s.host, s.port, s.uuid)) {
      log_message(L_INFO, state, "[POOL] Local server '%s' is not a valid host[:port]; not offered\n",
                  state->local_servers[i]);
      continue;
    }
    usnprintf(s.net_id, sizeof(s.net_id), "%s", POOL_DEFAULT_NET);
    s.weight = 1;
    s.state = POOL_OK;
    char v[POOL_S_LINE_MAX];
    if (pool_srv_format(&s, v, sizeof(v)) < 0) continue;
    int w = usnprintf(lines + off, sizeof(lines) - off, "S|%s|0\n", v);
    if (w < 0 || (size_t)w >= sizeof(lines) - off) break;
    off += (size_t)w;
    sent++;
    /* its setting rides with it, stamped 0: the hub takes it only when it
     * holds no record for this server at all */
    const pool_tlsrec_t *lt = tlsrec_cfind(state->local_tls, state->local_tls_count, s.uuid);
    if (lt) {
      char jv[POOL_J_LINE_MAX];
      if (pool_tls_format(&lt->t, jv, sizeof(jv)) >= 0) {
        w = usnprintf(lines + off, sizeof(lines) - off, "J|%s|0\n", jv);
        if (w < 0 || (size_t)w >= sizeof(lines) - off) break;
        off += (size_t)w;
      }
    }
  }
  /* In frames of at most POOL_PUSH_CHUNK, split at line boundaries: the hub
   * reads one push into a MAX_BUFFER work buffer, and nothing may be cut. */
  for (size_t at = 0; at < off;) {
    size_t n = off - at;
    if (n > POOL_PUSH_CHUNK) {
      n = POOL_PUSH_CHUNK;
      while (n > 0 && lines[at + n - 1] != '\n') n--;
    }
    if (n == 0 || !hub_client_push_lines(state, lines + at, n)) {
      state->pool_migrated = false; /* the next config tries again */
      return false;
    }
    at += n;
  }
  log_message(L_INFO, state, "[POOL] Offered %d local server%s to the hub's pool\n", sent,
              sent == 1 ? "" : "s");
  config_write_local_with_state_pass(state);
  return true;
}

void pool_after_hub_config(bot_state_t *state) {
  /* pool_hub_seen, not pool_known: the cached pool proves nothing about this
   * link. */
  if (!state->pool_hub_seen || !state->hub_authenticated) return;
  if (!state->pool_migrated && !pool_offer_local(state)) return;
  pool_purge_local(state);
}

/* True when a server of the local list has this TLS-record uuid. */
static bool local_tls_listed(const bot_state_t *state, const char *uuid) {
  for (int j = 0; j < state->local_server_count; j++) {
    pool_srv_t ls;
    memset(&ls, 0, sizeof(ls));
    char u[POOL_UUID_LEN + 1];
    if (pool_hostport_parse(state->local_servers[j], ls.host, sizeof(ls.host), &ls.port) &&
        pool_srv_uuid(POOL_DEFAULT_NET, ls.host, ls.port, u) && strcmp(u, uuid) == 0)
      return true;
  }
  return false;
}

/* A full table: a dormant record (of a server no longer listed) makes room for the
 * record of `uuid`, so a `verify` of a kept server is never lost. */
static void local_tls_room(bot_state_t *state, const char *uuid) {
  if (state->local_tls_count < MAX_SERVERS || tlsrec_cfind(state->local_tls, state->local_tls_count, uuid))
    return;
  for (int k = 0; k < state->local_tls_count; k++) {
    if (local_tls_listed(state, state->local_tls[k].t.uuid)) continue;
    memmove(&state->local_tls[k], &state->local_tls[k + 1],
            (size_t)(state->local_tls_count - k - 1) * sizeof(state->local_tls[0]));
    state->local_tls_count--;
    break;
  }
}

void pool_go_hubless(bot_state_t *state) {
  static ranked_t r[MAX_POOL_SERVERS + MAX_POOL_TOMBS];
  if (state->pool_count == 0) {
    /* Never got a pool (an emptied one keeps its tombstones): the local list
     * is all it has. */
    state->pool_migrated = false;
    servers_rebuild(state);
    return;
  }
  /* PL-1: hubless, the hubs' R| order is void (an unplaced bot's is empty, a
   * placed one's leaves out servers it may use): drop it, so every eligible
   * entry is ranked by HRW, and none is persisted to the .cnf. */
  state->pool_order_known = false;
  memset(&state->pool_order, 0, sizeof(state->pool_order));
  int rn = pool_ranked(state, r, MAX_POOL_SERVERS + MAX_POOL_TOMBS);
  for (int i = 0; i < state->local_server_count; i++) free(state->local_servers[i]);
  state->local_server_count = 0;
  /* The server it is on first, then this bot's HRW order. */
  const char *live = (state->status & S_CONNECTED) && state->irc_server_idx >= 0 &&
                             state->irc_server_idx < state->server_count
                         ? state->dial_uuid[state->irc_server_idx]
                         : "";
  for (int pass = 0; pass < 2; pass++)
    for (int i = 0; i < rn && state->local_server_count < MAX_SERVERS; i++) {
      bool is_live = live[0] && strcmp(r[i].e->s.uuid, live) == 0;
      if ((pass == 0) != is_live) continue;
      char dial[POOL_HOST_MAX + 8];
      entry_dial(&r[i].e->s, dial, sizeof(dial));
      char *d = strdup(dial);
      if (!d) break;
      state->local_servers[state->local_server_count++] = d;
    }
  state->local_servers[state->local_server_count] = NULL;
  /* The pool is the hub's; without one it has nothing to keep it current.
   * N| stays: it is the network check standalone too. */
  /* the hub's settings stay with the servers (an unset one keeps its
   * "checking" default on 6697 and its warning) */
  for (int i = 0; i < state->pool_tls_count; i++) {
    if (state->pool_tls[i].t.deleted) continue;
    if (!local_tls_listed(state, state->pool_tls[i].t.uuid)) continue;
    local_tls_room(state, state->pool_tls[i].t.uuid);
    pool_tlsrec_t c = state->pool_tls[i];
    c.ts = lww_next_ts(0);
    tlsrec_put(state->local_tls, &state->local_tls_count, MAX_SERVERS, &c.t, c.ts, false);
  }
  state->pool_tls_count = 0;
  state->pool_count = 0;
  state->pool_migrated = false;
  log_message(L_INFO, state, "[POOL] Hubless: pool -> %d local server%s\n",
              state->local_server_count, state->local_server_count == 1 ? "" : "s");
  servers_rebuild(state);
}

/* ---- the TLS setting of a dial slot (2.5.7) ------------------------------ */

/* The record for slot idx: a pool entry's by its uuid, a local server's by the
 * uuid derived from host:port; the hub's record wins over a local one. */
void pool_slot_tls(const bot_state_t *state, int idx, const char *host, int port,
                   slot_tls_t *out) {
  memset(out, 0, sizeof(*out));
  char uuid[POOL_UUID_LEN + 1] = "";
  bool listed = idx >= 0 && idx < state->server_count;
  if (listed && state->dial_uuid[idx][0]) {
    usnprintf(uuid, sizeof(uuid), "%s", state->dial_uuid[idx]);
  } else if (host && pool_srv_uuid(POOL_DEFAULT_NET, host, port, uuid)) {
    /* a host name or a bracketed literal, as passed */
  } else if (listed && state->server_list[idx]) {
    /* a local slot dialed or shown with its brackets taken off ("2001:db8::1"):
     * the setting is stored under the uuid of the listed text "[v6]:port"
     * (2026-12-23 #3) */
    uuid[0] = '\0';
    char lh[POOL_HOST_MAX + 1];
    int lp = 0;
    if (!pool_hostport_parse(state->server_list[idx], lh, sizeof(lh), &lp) ||
        !pool_srv_uuid(POOL_DEFAULT_NET, lh, lp, uuid)) {
      /* a setting that cannot be looked up is never "off" or "checking" */
      out->have = true;
      out->mode = POOL_TLS_VERIFY;
      return;
    }
  } else if (host && host[0] != '[' && strchr(host, ':')) {
    char bh[POOL_HOST_MAX + 3];
    usnprintf(bh, sizeof(bh), "[%s]", host); /* a one-off IPv6 literal, brackets stripped */
    if (!pool_srv_uuid(POOL_DEFAULT_NET, bh, port, uuid)) uuid[0] = '\0';
  } else {
    uuid[0] = '\0';
  }
  const pool_tlsrec_t *r = NULL;
  if (uuid[0]) {
    r = tlsrec_cfind(state->pool_tls, state->pool_tls_count, uuid);
    if (r && r->t.deleted) r = NULL;
    if (!r) {
      r = tlsrec_cfind(state->local_tls, state->local_tls_count, uuid);
      if (r && r->t.deleted) r = NULL;
    }
  }
  if (r) {
    out->have = true;
    out->mode = r->t.mode;
    out->by_auto = r->t.by_auto;
    return;
  }
  /* no record: a server older than 2.5.7.  On the TLS default port it is
   * "checking" (TLS, any certificate, the result reported); elsewhere off */
  if (port == POOL_TLS_DEFAULT_PORT) {
    out->checking = true;
    out->mode = POOL_TLS_NOVERIFY;
  } else {
    out->mode = POOL_TLS_OFF;
  }
}

/* A small number that changes with the setting a dial slot has (never 0). */
unsigned char pool_tls_sig(const slot_tls_t *t) {
  return (unsigned char)(1 + (int)t->mode + 4 * (t->checking ? 1 : 0) + 8 * (t->have ? 1 : 0) +
                         16 * (t->by_auto ? 1 : 0));
}

const char *pool_slot_tls_word(const slot_tls_t *t) {
  if (t->checking) return "checking";
  return pool_tls_mode_name(t->mode);
}

/* A certificate-check result to the hub (CMD_SERVER_REPORT, kinds tlsok /
 * tlsbad / tlsnoca / tlserr / tlsneeds), for the pool entry the bot dialed.
 * Network empty; the detail is clean printable text (pool_tls_detail_format). */
static struct {
  char entry[POOL_UUID_LEN + 1]; /* "" = none */
  char payload[POOL_UUID_LEN + 24 + POOL_TLS_DETAIL_MAX + 8];
  bool sent;                     /* this hub link has it */
} g_tls_last;                    /* the last handshake's result, for the next hub link */

void tls_report(bot_state_t *state, const char *entry_uuid, const char *kind, const char *reason,
                const char *names) {
  if (!entry_uuid || !entry_uuid[0] || state->hub_count == 0 || !pool_tls_kind_ok(kind)) return;
  char detail[POOL_TLS_DETAIL_MAX + 1];
  if (pool_tls_detail_format(reason ? reason : "", names ? names : "", detail, sizeof(detail)) < 0)
    detail[0] = '\0';
  char payload[POOL_UUID_LEN + 24 + POOL_TLS_DETAIL_MAX + 8];
  usnprintf(payload, sizeof(payload), "%s|%s||%s", entry_uuid, kind, detail);
  bool sent = hub_client_send_server_report(state, payload);
  if (strcmp(kind, "tlsneeds") != 0) {
    usnprintf(g_tls_last.entry, sizeof(g_tls_last.entry), "%s", entry_uuid);
    usnprintf(g_tls_last.payload, sizeof(g_tls_last.payload), "%s", payload);
    g_tls_last.sent = sent;
  }
}

/* A new hub link: the hub (restarted, or another one) keeps check results in
 * memory only, and the bot may have dialed while no hub was up. */
void tls_report_hub_down(void) { g_tls_last.sent = false; }

/* Say it again while the bot is still on that server. */
static void tls_report_resend(bot_state_t *state) {
  if (g_tls_last.sent || !g_tls_last.entry[0] || !state->is_ssl ||
      strcmp(state->irc_link, "up") != 0 || strcmp(state->irc_link_entry, g_tls_last.entry) != 0)
    return;
  g_tls_last.sent = hub_client_send_server_report(state, g_tls_last.payload);
}

/* ---- +server / -server ------------------------------------------------ */

/* Two typed servers are one when host (case, one trailing dot) and port agree:
 * host, host:6667 and HOST.:6667 are the same entry (review PL-3).  Anything
 * that does not parse falls back to a plain case-insensitive compare. */
bool pool_local_same(const char *a, const char *b) {
  pool_srv_t x, y;
  memset(&x, 0, sizeof(x));
  memset(&y, 0, sizeof(y));
  if (!pool_hostport_parse(a, x.host, sizeof(x.host), &x.port) ||
      !pool_hostport_parse(b, y.host, sizeof(y.host), &y.port))
    return strcasecmp(a, b) == 0;
  size_t xl = strlen(x.host), yl = strlen(y.host);
  if (xl > 1 && x.host[xl - 1] == '.') x.host[--xl] = '\0';
  if (yl > 1 && y.host[yl - 1] == '.') y.host[--yl] = '\0';
  return x.port == y.port && strcasecmp(x.host, y.host) == 0;
}

static bool local_find(const bot_state_t *state, const char *hostport) {
  for (int i = 0; i < state->local_server_count; i++)
    if (pool_local_same(state->local_servers[i], hostport)) return true;
  return false;
}

/* A pool push from this bot: refused under opt h (the hub refuses it too). */
static bool pool_push_ok(const bot_state_t *state, char *err, size_t errcap) {
  if (is_opt_set(state, OPT_HUB_ONLY_MUTATIONS)) {
    usnprintf(err, errcap, "the server pool is managed on the hub (opt h); use the hub "
                          "console 'server add/del'");
    return false;
  }
  if (!state->pool_hub_seen || !state->hub_authenticated) {
    usnprintf(err, errcap, "no hub link with a server pool yet");
    return false;
  }
  return true;
}

static bool push_entry(bot_state_t *state, const pool_entry_t *e) {
  char v[POOL_S_LINE_MAX], line[POOL_S_LINE_MAX + 32];
  if (pool_srv_format(&e->s, v, sizeof(v)) < 0) return false;
  int w = usnprintf(line, sizeof(line), "S|%s|%lld\n", v, (long long)e->ts);
  return w > 0 && (size_t)w < sizeof(line) && hub_client_push_lines(state, line, (size_t)w);
}

/* False when the setting could not be stored (a bad name, or no room). */
static bool local_tls_set(bot_state_t *state, const char *host, int port, pool_tlsmode_t mode) {
  pool_tls_t t;
  memset(&t, 0, sizeof(t));
  if (!pool_srv_uuid(POOL_DEFAULT_NET, host, port, t.uuid)) return false;
  t.mode = mode;
  local_tls_room(state, t.uuid);
  pool_tlsrec_t *e = tlsrec_find(state->local_tls, state->local_tls_count, t.uuid);
  time_t prev = e ? e->ts : 0;
  return tlsrec_put(state->local_tls, &state->local_tls_count, MAX_SERVERS, &t, lww_next_ts(prev), false);
}

static void local_tls_drop(bot_state_t *state, const char *host, int port) {
  char uuid[POOL_UUID_LEN + 1];
  if (!pool_srv_uuid(POOL_DEFAULT_NET, host, port, uuid)) return;
  for (int i = 0; i < state->local_tls_count; i++)
    if (strcmp(state->local_tls[i].t.uuid, uuid) == 0) {
      state->local_tls[i] = state->local_tls[--state->local_tls_count];
      return;
    }
}

/* The wizard's / hubless local server: its setting as typed (NULL = off), always recorded. */
bool pool_local_tls_set_word(bot_state_t *state, const char *hostport, const char *word) {
  pool_srv_t s;
  memset(&s, 0, sizeof(s));
  pool_tlsmode_t mode = POOL_TLS_OFF;
  if (!pool_hostport_parse(hostport, s.host, sizeof(s.host), &s.port)) return false;
  if (word && *word && !pool_tls_mode_parse(word, &mode)) return false;
  return local_tls_set(state, s.host, s.port, mode);
}

static bool push_tls(bot_state_t *state, const pool_tls_t *t, time_t ts) {
  char v[POOL_J_LINE_MAX], line[POOL_J_LINE_MAX + 32];
  if (pool_tls_format(t, v, sizeof(v)) < 0) return false;
  int w = usnprintf(line, sizeof(line), "J|%s|%lld\n", v, (long long)ts);
  return w > 0 && (size_t)w < sizeof(line) && hub_client_push_lines(state, line, (size_t)w);
}

bool servers_add(bot_state_t *state, const char *hostport, char *err, size_t errcap) {
  return servers_add_tls(state, hostport, NULL, err, errcap);
}

bool servers_add_tls(bot_state_t *state, const char *hostport, const char *tls, char *err,
                     size_t errcap) {
  pool_tlsmode_t mode = POOL_TLS_OFF;
  if (tls && !pool_tls_mode_parse(tls, &mode)) {
    usnprintf(err, errcap, "'%s' is not verify, noverify or off", tls);
    return false;
  }
  pool_srv_t s;
  memset(&s, 0, sizeof(s));
  if (!pool_hostport_parse(hostport, s.host, sizeof(s.host), &s.port)) {
    usnprintf(err, errcap, "'%s' is not host[:port]", hostport);
    return false;
  }
  if (state->hub_count == 0) {
    if (local_find(state, hostport)) {
      if (!tls) {
        usnprintf(err, errcap, "'%s' is already listed", hostport);
        return false;
      }
      /* a TLS word on a listed server sets its setting (the TLS alert's hint) */
      if (!local_tls_set(state, s.host, s.port, mode)) {
        usnprintf(err, errcap, "the TLS settings table is full");
        return false;
      }
      pool_changed(state); /* also releases a hold set under the old setting (BB-6) */
      config_write_with_state_pass(state);
      return true;
    }
    if (state->local_server_count >= MAX_SERVERS) {
      usnprintf(err, errcap, "the server list is full (%d)", MAX_SERVERS);
      return false;
    }
    char *d = strdup(hostport);
    if (!d) { usnprintf(err, errcap, "out of memory"); return false; }
    /* always written: no setting typed = plain text, 6697 included */
    if (!local_tls_set(state, s.host, s.port, mode)) {
      free(d);
      usnprintf(err, errcap, "the TLS settings table is full");
      return false;
    }
    state->local_servers[state->local_server_count++] = d;
    state->local_servers[state->local_server_count] = NULL;
    servers_rebuild(state);
    config_write_with_state_pass(state);
    return true;
  }
  if (!pool_push_ok(state, err, errcap)) return false;
  usnprintf(s.net_id, sizeof(s.net_id), "%s", POOL_DEFAULT_NET);
  if (!pool_srv_uuid(s.net_id, s.host, s.port, s.uuid)) {
    usnprintf(err, errcap, "'%s' is not host[:port]", hostport);
    return false;
  }
  pool_entry_t *e = pool_find(state, s.uuid);
  if (e && !e->s.deleted) {
    usnprintf(err, errcap, "'%s' is already in the pool", hostport);
    return false;
  }
  if (!e && state->pool_count >= MAX_POOL_SERVERS + MAX_POOL_TOMBS) {
    usnprintf(err, errcap, "the pool is full");
    return false;
  }
  /* From the entry it revives, or all zero: never stack garbage. */
  pool_entry_t next = e ? *e : (pool_entry_t){0};
  next.s = s;
  next.s.weight = e ? e->s.weight : 1;
  next.s.max = e ? e->s.max : 0;
  next.s.state = POOL_OK;
  next.s.deleted = false;
  next.ts = lww_next_ts(e ? e->ts : 0);
  if (!push_entry(state, &next)) {
    usnprintf(err, errcap, "could not send it to the hub");
    return false;
  }
  {
    /* the setting follows the entry (S| then J|); the hub keeps it only when
     * it holds no live record, and says so by its next config */
    pool_tls_t t;
    memset(&t, 0, sizeof(t));
    usnprintf(t.uuid, sizeof(t.uuid), "%s", s.uuid);
    t.mode = mode;
    pool_tlsrec_t *old = tlsrec_find(state->pool_tls, state->pool_tls_count, s.uuid);
    time_t jts = lww_next_ts(old ? old->ts : 0);
    if (!push_tls(state, &t, jts)) {
      usnprintf(err, errcap, "could not send it to the hub");
      return false;
    }
    tlsrec_put(state->pool_tls, &state->pool_tls_count, MAX_POOL_SERVERS + MAX_POOL_TOMBS, &t, jts,
               false);
  }
  if (!e) e = &state->pool[state->pool_count++];
  *e = next;
  servers_rebuild(state);
  config_write_local_with_state_pass(state);
  return true;
}

bool servers_del(bot_state_t *state, const char *what, char *err, size_t errcap) {
  if (state->hub_count == 0) {
    for (int i = 0; i < state->local_server_count; i++) {
      if (!pool_local_same(state->local_servers[i], what)) continue;
      free(state->local_servers[i]);
      for (int j = i; j < state->local_server_count - 1; j++)
        state->local_servers[j] = state->local_servers[j + 1];
      state->local_servers[--state->local_server_count] = NULL;
      {
        pool_srv_t ls;
        memset(&ls, 0, sizeof(ls));
        if (pool_hostport_parse(what, ls.host, sizeof(ls.host), &ls.port))
          local_tls_drop(state, ls.host, ls.port);
      }
      servers_rebuild(state);
      config_write_with_state_pass(state);
      return true;
    }
    usnprintf(err, errcap, "server '%s' not found", what);
    return false;
  }
  if (!pool_push_ok(state, err, errcap)) return false;
  pool_entry_t *e = NULL;
  if (strlen(what) == POOL_UUID_LEN) e = pool_find(state, what);
  if (!e) {
    pool_srv_t s;
    if (pool_hostport_parse(what, s.host, sizeof(s.host), &s.port) &&
        pool_srv_uuid(POOL_DEFAULT_NET, s.host, s.port, s.uuid))
      e = pool_find(state, s.uuid);
  }
  if (!e || e->s.deleted) {
    usnprintf(err, errcap, "server '%s' is not in the pool", what);
    return false;
  }
  if (entry_eligible(e) && pool_eligible_count(state) <= 1) {
    usnprintf(err, errcap,
             "%s is the last usable server of network %s -- removing it could take all "
             "bots off IRC; add another first, or use the hub console 'server del %s force'",
             e->s.host, POOL_DEFAULT_NET, e->s.host);
    return false;
  }
  pool_entry_t next = *e;
  next.s.deleted = true;
  next.ts = lww_next_ts(e->ts);
  if (!push_entry(state, &next)) {
    usnprintf(err, errcap, "could not send it to the hub");
    return false;
  }
  *e = next;
  servers_rebuild(state);
  config_write_local_with_state_pass(state);
  return true;
}

void pool_changed(bot_state_t *state) {
  /* A new N| or a cleared entry may make a wrong-network server right: the
   * next connect checks it again. */
  for (int i = 0; i < state->server_count; i++)
    if (state->server_blocks[i].kind == SB_WRONG_NET)
      memset(&state->server_blocks[i], 0, sizeof(server_block_t));
  servers_rebuild(state);
  /* 2026-12-23 #8: a TLS hold belongs to the setting it was set under.  A slot
   * whose setting changed (the admin corrected tls=) is released; every other
   * hold, and the other fields of this one, stay. */
  for (int i = 0; i < state->server_count; i++) {
    server_block_t *b = &state->server_blocks[i];
    if (b->kind != SB_TLS && b->kind != SB_NEEDS_TLS) continue;
    char h[POOL_HOST_MAX + 1];
    int p = 0;
    if (!pool_hostport_parse(state->server_list[i], h, sizeof(h), &p)) continue;
    slot_tls_t now;
    pool_slot_tls(state, i, h, p, &now);
    if (pool_tls_sig(&now) == b->tls_sig) continue;
    b->kind = SB_NONE;
    b->until = 0;
    b->strikes = 0;
    b->reason[0] = '\0';
    b->tls_sig = 0;
  }
}

/* ---- the NETWORK= check (plan §5.4) ----------------------------------- */

void netcheck_arm(bot_state_t *state) {
  state->net_check = 1;
  state->net_check_deadline = time(NULL) + NETCHECK_WAIT;
}

bool netcheck_passed(const bot_state_t *state) { return state->net_check == 2; }

/* The server's own 004 name as a report field: a hostname's bytes only
 * ([A-Za-z0-9.-_]), never a '|' or ',' that would shift the hub's fields
 * (2.5.5 A3).  Anything else is sent empty (the hub shows the entry's host). */
bool server_name_ok(const char *s) {
  if (!s || strlen(s) > 255) return false;
  for (const char *p = s; *p; p++)
    if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
          *p == '.' || *p == '-' || *p == '_'))
      return false;
  return true;
}

static void netcheck_report(bot_state_t *state, const char *kind) {
  const pool_entry_t *e = pool_entry_of_slot(state, state->irc_server_idx);
  if (!e) return; /* a local server or a jump: no pool entry to report on */
  const char *srv = state->actual_server_name;
  if (!server_name_ok(srv)) {
    log_message(L_INFO, state, "[POOL] Server name '%.64s' is not a host name: reported "
                "without it\n", srv);
    srv = "";
  }
  char payload[POOL_UUID_LEN + POOL_NET_NAME_MAX + 300];
  usnprintf(payload, sizeof(payload), "%s|%s|%s|%s", e->s.uuid, kind, state->isup.network, srv);
  hub_client_send_server_report(state, payload);
}

static void netcheck_hold(bot_state_t *state);

/* ---- the link proof ------------------------------------------------------
 * The server says another NETWORK=, but it may be ours misconfigured.  Ask
 * the server which trusted bots it can see (ISON); up to NETPROOF_PEERS of
 * them get a sealed ~B2 NETPROBE <nonce> <our nick> (over the hub relay, else
 * IRC; 2.5.6 peers take it over IRC only).  A peer on a verified
 * server WHOISes us and answers NETPROBE-OK <nonce> <server it sees us on>:
 * our own server name there proves the two servers are one network (a relay
 * bridge can forward messages, but our client is in no WHOIS on a network it
 * is not on).  Proven: used for this connection, reported "linked"; never
 * persisted.  Not within NETPROOF_WAIT: the hold, as before. */

static bool netproof_start(bot_state_t *state) {
  if (state->hub_count == 0 || state->trusted_bot_count == 0) return false;
  unsigned char rnd[NETPROOF_NONCE_HEX / 2];
  if (RAND_bytes(rnd, sizeof(rnd)) != 1) return false;
  for (size_t i = 0; i < sizeof(rnd); i++)
    usnprintf(state->netproof_nonce + 2 * i, 3, "%02x", rnd[i]);
  char line[400] = "ISON";
  size_t len = 4;
  for (int i = 0; i < state->trusted_bot_count; i++) {
    char nick[MAX_NICK];
    auth_trusted_bot_nick(&state->trusted_bots[i], nick);
    size_t nl = strlen(nick);
    if (!nl || len + 1 + nl >= sizeof(line)) continue;
    line[len++] = ' ';
    memcpy(line + len, nick, nl + 1);
    len += nl;
  }
  if (len == 4) return false;
  state->netproof_ison_done = false;
  state->net_check = 3;
  state->netproof_deadline = time(NULL) + NETPROOF_WAIT;
  log_message(L_INFO, state, "[POOL] %s says NETWORK=%s, expected %s: proving the link "
              "through other bots\n", state->actual_server_name[0] ? state->actual_server_name : "server",
              state->isup.network, state->pool_net.name);
  irc_printf(state, "%s\r\n", line);
  return true;
}

/* 303 RPL_ISON while proving: the trusted bots this server sees. */
void netproof_ison(bot_state_t *state, char *nicks) {
  if (state->net_check != 3 || !nicks || state->netproof_ison_done) return;
  /* first 303 of this proof only: a server repeating 303 cannot make our
   * peers flood WHOIS and NETPROBE-OK (review 2026-12-17 RPL-1) */
  state->netproof_ison_done = true;
  char *sp = NULL;
  int sent = 0;
  for (char *n = strtok_r(nicks, " :", &sp); n && sent < NETPROOF_PEERS;
       n = strtok_r(NULL, " :", &sp)) {
    if (irc_casecmp(n, state->current_nick) == 0) continue;
    /* only a bot with a key is sent to (b2_vsend drops the rest silently):
     * count a probe only when one goes out (review 2026-12-13 PL-4) */
    const trusted_bot_t *tb = auth_trusted_bot_by_nick(state, n);
    if (!tb || !tb->has_pub || !tb->uuid[0]) continue;
    /* 2.5.7: over the hub relay when the peer is on a hub (else PRIVMSG).
     * Our mask here is not on the mesh yet -- held until this server passes
     * (2.5.5 F1) -- so a PRIVMSG from it is dropped as from a stranger after
     * any mask change.  The relay names us by uuid; our nick goes along for
     * the WHOIS, which is the proof (its server and, PL-2, the host the
     * hub knows for us). */
    bot_comms_send_command(state, n, "NETPROBE %s %s", state->netproof_nonce,
                           state->current_nick);
    sent++;
  }
  if (!sent)
    log_message(L_INFO, state, "[POOL] No trusted bot is visible from %s to prove it\n",
                state->actual_server_name);
}

/* Our own server's NETWORK= is the pool's (not merely proven linked: a
 * proof never vouches for another). */
static bool netcheck_ok_here(const bot_state_t *state) {
  return state->isup.network[0] && state->pool_known &&
         pool_net_matches(&state->pool_net, state->isup.network);
}

static bool nonce_ok(const char *s) {
  if (!s || strlen(s) != NETPROOF_NONCE_HEX) return false;
  for (const char *p = s; *p; p++)
    if (!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f'))) return false;
  return true;
}

/* A peer asks (over IRC, sealed): WHOIS it, if our own server is verified. */
void netproof_probe(bot_state_t *state, const char *from_nick, const char *nonce) {
  if (!from_nick || !nonce_ok(nonce) || state->net_check != 2 || !netcheck_ok_here(state))
    return;
  /* an overlong nick is refused, not cut: the WHOIS goes to the full nick
   * and a cut one would never match its 311/312 (RPL-8) */
  if (strlen(from_nick) >= sizeof(state->netprobe_pend[0].prober)) return;
  time_t now = time(NULL);
  int slot = -1;
  for (int i = 0; i < NETPROOF_PEND; i++) {
    if (state->netprobe_pend[i].until && now > state->netprobe_pend[i].until)
      memset(&state->netprobe_pend[i], 0, sizeof(state->netprobe_pend[i]));
    if (!state->netprobe_pend[i].until) {
      if (slot < 0) slot = i;
      continue;
    }
    /* one pending probe per prober and per nonce: a repeat is not
     * answered again (RPL-1) */
    if (irc_casecmp(state->netprobe_pend[i].prober, from_nick) == 0 ||
        strcmp(state->netprobe_pend[i].nonce, nonce) == 0)
      return;
  }
  if (slot < 0) return; /* busy: the prober asks others too */
  usnprintf(state->netprobe_pend[slot].nonce, sizeof(state->netprobe_pend[slot].nonce), "%s",
           nonce);
  usnprintf(state->netprobe_pend[slot].prober, sizeof(state->netprobe_pend[slot].prober), "%s",
           from_nick);
  state->netprobe_pend[slot].until = now + NETPROOF_WAIT;
  irc_printf(state, "WHOIS %s\r\n", from_nick);
}

void netproof_whois_user(bot_state_t *state, const char *nick, const char *user,
                         const char *host) {
  if (!nick || !user || !host) return;
  for (int i = 0; i < NETPROOF_PEND; i++) {
    if (!state->netprobe_pend[i].until ||
        irc_casecmp(state->netprobe_pend[i].prober, nick) != 0)
      continue;
    char seen[MAX_MASK_LEN];
    if (strlen(user) + strlen(host) + 1 >= sizeof(seen)) continue;
    usnprintf(seen, sizeof(seen), "%s@%s", user, host);
    bool ok = true; /* one token, no control bytes: it goes into a ~B2 line */
    for (const char *p = seen; *p && ok; p++) ok = (unsigned char)*p > 0x20 && *p != 0x7f;
    if (ok) usnprintf(state->netprobe_pend[i].seen, sizeof(state->netprobe_pend[i].seen), "%s", seen);
  }
}

/* 312 RPL_WHOISSERVER: answer a pending probe with the server we see. */
void netproof_whois_server(bot_state_t *state, const char *nick, const char *server) {
  if (!nick || !server) return;
  for (int i = 0; i < NETPROOF_PEND; i++) {
    if (!state->netprobe_pend[i].until ||
        irc_casecmp(state->netprobe_pend[i].prober, nick) != 0)
      continue;
    /* 2.5.5 F1: our own server and the ident@host we see it on, so the
     * prober (and its hub's log) can tell a relayed probe from a real one. */
    bot_comms_send_command_irc(state, nick, "NETPROBE-OK %s %s %s %s",
                               state->netprobe_pend[i].nonce, server,
                               server_name_ok(state->actual_server_name)
                                   ? state->actual_server_name : "?",
                               state->netprobe_pend[i].seen[0] ? state->netprobe_pend[i].seen
                                                               : "?");
    memset(&state->netprobe_pend[i], 0, sizeof(state->netprobe_pend[i]));
  }
}

/* The host part of a NETPROBE-OK "seen" (after its last '@'), or NULL. */
static const char *seen_host_part(const char *seen) {
  if (!seen) return NULL;
  const char *at = strrchr(seen, '@');
  return at ? at + 1 : NULL;
}

/* That host, bounded, into out: false when there is none, it is too long,
 * or it is '?' (the peer saw no 311).  Its shape is pool_addr_host_matches'
 * to judge (an IP literal or a DNS name, anything else never matches). */
static bool seen_host(const char *seen, char *out, size_t cap) {
  const char *h = seen_host_part(seen);
  if (!h) return false;
  size_t n = strnlen(h, cap);
  if (n == 0 || n >= cap || strcmp(h, "?") == 0) return false;
  memcpy(out, h, n + 1);
  return true;
}

/* An IRC-supplied text for the log: printable ASCII only, cut to cap. */
static void log_safe(const char *in, char *out, size_t cap) {
  size_t o = 0;
  for (const char *p = in ? in : "?"; *p && o + 1 < cap; p++)
    out[o++] = (*p > 0x20 && *p < 0x7f) ? *p : '?';
  out[o] = '\0';
  if (!o && cap > 1) usnprintf(out, cap, "?");
}

/* The vhost when it is an IP literal ("" otherwise). */
static const char *vhost_ip(const bot_state_t *state) {
  return pool_ip_ok(state->vhost) ? state->vhost : "";
}

/* A peer's answer: our own server, seen from a verified one, is the proof. */
void netproof_ok(bot_state_t *state, const char *nonce, const char *server, const char *by,
                 const char *by_server, const char *seen) {
  /* the nonce is our unanswered challenge: compared in constant time */
  if (state->net_check != 3 || !nonce_ok(nonce) ||
      strlen(state->netproof_nonce) != NETPROOF_NONCE_HEX ||
      CRYPTO_memcmp(nonce, state->netproof_nonce, NETPROOF_NONCE_HEX) != 0)
    return;
  if (!server || strcasecmp(server, state->actual_server_name) != 0) {
    log_message(L_INFO, state, "[POOL] %s sees me on %s, not %s: no proof\n", by,
                server ? server : "?", state->actual_server_name);
    return;
  }
  /* 2.5.7 PL-2: a rogue server can take our server's name (004), so the
   * peer must also see us at an address our hub learned outside IRC.  A
   * mismatch, a '?' or a cloak is no proof: the deadline holds us off. */
  if (state->hub_addr_known) {
    char host[POOL_DNS_NAME_MAX + 1];
    if (!seen_host(seen, host, sizeof(host)) ||
        !pool_addr_host_matches(&state->hub_addr, vhost_ip(state), host)) {
      char shown[64], txt[POOL_I_LINE_MAX + 64];
      log_safe(seen_host_part(seen), shown, sizeof(shown));
      pool_addr_text(&state->hub_addr, txt, sizeof(txt));
      log_message(L_INFO, state, "[POOL] WARNING: %s sees me as host %s, which matches none of "
                  "the addresses my hub knows for me (%s%s%s): no proof\n", by, shown, txt,
                  vhost_ip(state)[0] ? ", vhost " : "", vhost_ip(state));
      return;
    }
  } else if (!state->hub_addr_legacy_noted) {
    state->hub_addr_legacy_noted = true;
    log_message(L_INFO, state, "[POOL] No hub address yet: network proof uses the server name "
                "only\n");
  }
  state->net_check = 2;
  state->netproof_nonce[0] = '\0';
  log_message(L_INFO, state, "[POOL] %s says NETWORK=%s; linked to %s (proven by %s on %s, "
              "who sees me as %s): using it\n",
              state->actual_server_name, state->isup.network, state->pool_net.name, by,
              by_server && by_server[0] ? by_server : "?", seen && seen[0] ? seen : "?");
  netcheck_report(state, "linked");
  if (state->own_mask_held) hub_client_sync_hostmask(state);
}

static void netcheck_decide(bot_state_t *state) {
  const char *net = state->isup.network;
  const bool learned = state->pool_known && state->pool_net.name[0];
  if (!learned || (net[0] && pool_net_matches(&state->pool_net, net))) {
    state->net_check = 2;
    if (!learned && net[0] && state->hub_count == 0) {
      /* Standalone: learn the network locally, then lock it (plan D6). */
      memset(&state->pool_net, 0, sizeof(state->pool_net));
      usnprintf(state->pool_net.net_id, sizeof(state->pool_net.net_id), "%s", POOL_DEFAULT_NET);
      usnprintf(state->pool_net.label, sizeof(state->pool_net.label), "%s", POOL_DEFAULT_NET);
      usnprintf(state->pool_net.name, sizeof(state->pool_net.name), "%s", net);
      state->pool_net.pace_gap = POOL_PACE_GAP_DEFAULT;
      state->pool_net_ts = time(NULL);
      state->pool_known = true;
      log_message(L_INFO, state, "[POOL] Network learned: %s\n", net);
      config_write_local_with_state_pass(state);
    }
    /* ok, with the name the hub learns it from; no token while nothing is
     * learned is fine and says nothing (the hub would count "unverified" as
     * a strike against the entry). */
    if (net[0]) netcheck_report(state, "ok");
    if (state->own_mask_held) hub_client_sync_hostmask(state);
    return;
  }
  /* The wrong network, or none named once one is known: prove the link
   * first when trusted bots can vouch for it, else off at once. */
  if (net[0] && netproof_start(state)) return;
  netcheck_hold(state);
}

/* Off this server for WRONGNET_HOLD: its NETWORK= is not ours, unproven. */
static void netcheck_hold(bot_state_t *state) {
  const char *net = state->isup.network;
  int idx = state->irc_server_idx;
  log_message(L_INFO, state, "[POOL] %s says NETWORK=%s, expected %s: wrong network, "
              "disconnecting\n", state->actual_server_name[0] ? state->actual_server_name : "server",
              net[0] ? net : "(none)", state->pool_net.name);
  netcheck_report(state, net[0] ? "wrongnet" : "unverified");
  if (idx >= 0 && idx < state->server_count) {
    server_block_t *b = &state->server_blocks[idx];
    b->kind = SB_WRONG_NET;
    b->until = time(NULL) + WRONGNET_HOLD;
    usnprintf(b->reason, sizeof(b->reason), "%s", net[0] ? net : "(no NETWORK=)");
  }
  irc_printf(state, "QUIT :wrong network\r\n");
  irc_disconnect(state);
}

void netcheck_recheck(bot_state_t *state) { netcheck_decide(state); }

void netcheck_end_of_motd(bot_state_t *state) {
  if (state->net_check == 1) netcheck_decide(state);
}

void netcheck_tick(bot_state_t *state) {
  if (state->net_check == 1 && time(NULL) >= state->net_check_deadline) netcheck_decide(state);
  if (state->net_check == 3 && time(NULL) >= state->netproof_deadline) {
    log_message(L_INFO, state, "[POOL] No trusted bot proved %s linked within %d s\n",
                state->actual_server_name, NETPROOF_WAIT);
    state->netproof_nonce[0] = '\0';
    netcheck_hold(state);
  }
}

/* ---- the IRC link state to the hub (CMD_BOT_IRC_LINK) ------------------ */

static void link_send(bot_state_t *state) {
  if (!state->irc_link[0]) return;
  char payload[sizeof(((bot_state_t *)0)->irc_link_sent)];
  /* 4th field: the server's 005 NETWORK= (bot show), "-" until it is in;
   * a hub reading three fields stops before it. */
  /* 5th field (2.5.5): why an up link is off the order's first, "-" for
   * none. */
  const char *why = strcmp(state->irc_link, "up") == 0 && state->irc_link_why[0]
                        ? state->irc_link_why
                        : "-";
  usnprintf(payload, sizeof(payload), "%s|%s|%s|%s|%s", POOL_DEFAULT_NET,
           state->irc_link_entry[0] ? state->irc_link_entry : "-", state->irc_link,
           state->isup.network[0] ? state->isup.network : "-",
           why);
  if (strcmp(payload, state->irc_link_sent) == 0) return;
  if (hub_client_send_irc_link(state, payload))
    usnprintf(state->irc_link_sent, sizeof(state->irc_link_sent), "%s", payload);
}

void pool_link_note(bot_state_t *state, const char *link, const char *entry) {
  usnprintf(state->irc_link, sizeof(state->irc_link), "%s", link);
  if (strcmp(link, "up") == 0)
    usnprintf(state->irc_link_why, sizeof(state->irc_link_why), "%s", state->dial_why);
  else
    state->irc_link_why[0] = '\0';
  if (entry) usnprintf(state->irc_link_entry, sizeof(state->irc_link_entry), "%s", entry);
  link_send(state);
}

void pool_link_resend(bot_state_t *state) {
  link_send(state);
  tls_report_resend(state);
}

/* ---- the pick: the order, held slots out, the pace gap ------------------ */

/* The first slot to dial: slots are in dial order (servers_rebuild).  A slot
 * held by a ban or throttle is out; one dialed less than the R| pace gap ago
 * is out too (soonest says when it is back); one whose last attempt failed
 * lately goes after every other one.  -1 = nothing to dial now. */
int pool_pick_slot(bot_state_t *state, time_t now, time_t *soonest) {
  int gap = state->pool_order_known ? state->pool_order.gap : 0;
  int lagging = -1;
  *soonest = 0;
  for (int i = 0; i < state->server_count; i++) {
    const server_block_t *b = &state->server_blocks[i];
    if (b->kind == SB_BANNED_PERM) continue;
    time_t back = 0;
    if (b->kind != SB_NONE && b->until > now) back = b->until;
    if (gap > 0 && b->last_dial && now - b->last_dial < gap && b->last_dial + gap > back)
      back = b->last_dial + gap;
    if (back) {
      if (*soonest == 0 || back < *soonest) *soonest = back;
      continue;
    }
    if (b->last_fail && now - b->last_fail < POOL_FAIL_AVOID) {
      if (lagging < 0) lagging = i;
      continue;
    }
    return i;
  }
  return lagging;
}

/* The next free slot of the bot's own order after the one it is on, skipping
 * held servers and wrapping back to the first at the end; -1 = none (BB-7). */
int pool_next_slot(const bot_state_t *state, time_t now) {
  int n = state->server_count;
  if (n < 2 || state->irc_server_idx < 0 || state->irc_server_idx >= n) return -1;
  for (int k = 1; k < n; k++) {
    int i = (state->irc_server_idx + k) % n;
    const server_block_t *b = &state->server_blocks[i];
    if (b->kind == SB_BANNED_PERM) continue;
    if (b->kind != SB_NONE && b->until > now) continue;
    return i;
  }
  return -1;
}

/* Why this dial is not slot 0, the first server of the order (2.5.5,
 * CMD_BOT_IRC_LINK field 5): an operator's jump or a bot move, else what
 * held slot 0 at the pick.  "" = slot 0, or no order to be off. */
void pool_dial_why(bot_state_t *state, int pick, bool once, int jumped, time_t now) {
  const char *w = "";
  if (once || jumped >= 0) {
    w = once || !state->jump_why ? "jump" : state->jump_why;
    if (!once && jumped == 0) w = ""; /* moved or jumped onto the first */
  } else if (pick > 0 && state->hub_count > 0 && state->pool_order_known) {
    const server_block_t *b = &state->server_blocks[0];
    int gap = state->pool_order.gap;
    if (b->kind == SB_BANNED_PERM || ((b->kind == SB_BANNED || b->kind == SB_BANNED_TEMP) &&
                                      b->until > now))
      w = "banned";
    else if (b->kind == SB_THROTTLED && b->until > now)
      w = "throttled";
    else if (b->kind == SB_WRONG_NET && b->until > now)
      w = "wrongnet";
    else if (gap > 0 && b->last_dial && now - b->last_dial < gap)
      w = "paced";
    else if (b->last_fail && now - b->last_fail < POOL_FAIL_AVOID)
      w = "failed";
  }
  state->jump_why = NULL;
  usnprintf(state->dial_why, sizeof(state->dial_why), "%s", w);
}

/* ---- server rebalance force (CMD_BOT_MOVE) ------------------------------ */

/* bot move <bot> server <s>: go to that pool entry now (one bot, so no
 * burst); the R| order may move it back at its next rebalance. */
bool pool_move_to_entry(bot_state_t *state, const char *entry) {
  if (state->hub_count == 0 || !entry || !entry[0]) return false;
  int to = -1;
  for (int i = 0; i < state->server_count && to < 0; i++)
    if (strcmp(state->dial_uuid[i], entry) == 0 &&
        state->server_blocks[i].kind != SB_BANNED_PERM)
      to = i;
  int cur = state->irc_server_idx;
  if (to < 0 || ((state->status & S_CONNECTED) && cur == to)) return false;
  log_message(L_INFO, state, "[POOL] Moving to %s (bot move from the hub console)\n",
              state->server_list[to]);
  state->current_server_index = to;
  state->jump_slot1 = to + 1;
  state->jump_why = "move";
  if (state->status & S_CONNECTED) {
    irc_printf(state, "QUIT :Moving servers\r\n");
    irc_disconnect(state);
  }
  return true;
}

bool pool_move_to_first(bot_state_t *state) {
  if (state->hub_count == 0 || !state->pool_order_known || !(state->status & S_CONNECTED))
    return false;
  /* unplaced (2.5.5, an empty order): no server has room for this host under
   * maxperhost; a forced rebalance takes the bot off IRC until a new order */
  if (state->pool_order.n == 0) {
    log_message(L_INFO, state, "[POOL] Rebalance: %s, leaving IRC until a server has room\n",
                pool_order_empty_why(state));
    irc_printf(state, "QUIT :Leaving: server cap for this host\r\n");
    irc_disconnect(state);
    return true;
  }
  int cur = state->irc_server_idx;
  const char *on = cur >= 0 && cur < state->server_count ? state->dial_uuid[cur] : "";
  /* the first entry of the order this bot can dial */
  int to = -1;
  for (int k = 0; k < state->pool_order.n && to < 0; k++)
    for (int i = 0; i < state->server_count && to < 0; i++)
      if (strcmp(state->dial_uuid[i], state->pool_order.ids[k]) == 0) to = i;
  if (to < 0 || strcmp(on, state->dial_uuid[to]) == 0) return false;
  log_message(L_INFO, state, "[POOL] Rebalance: moving to %s, the first server of my order\n",
              state->server_list[to]);
  state->current_server_index = to;
  state->jump_slot1 = to + 1;
  state->jump_why = "move";
  irc_printf(state, "QUIT :Rebalancing servers\r\n");
  irc_disconnect(state);
  return true;
}

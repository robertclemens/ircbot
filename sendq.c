/* Output send queue and pacing (modes.md §10).
 *
 * Every line the bot sends to the IRC server goes through here (irc_printf ->
 * irc_send_line -> sendq_enqueue).  A token bucket lets `burst` lines out back
 * to back and then one per `interval_ms` (both live in state->sendq, from the
 * D| setting `sendq` B:I, default SENDQ_DEF_BURST : SENDQ_DEF_INTERVAL_MS) --
 * a bot answering a flood with a pile of KICK / MODE lines is otherwise
 * disconnected for "Excess Flood".  Interval 0 means unpaced: every queued
 * line is sent at once, with no credit gating; the lanes, the protection
 * dedupe and the MODE packing below still apply.
 *
 * Three lanes, always drained in this order:
 *   0 protocol    PONG, PING, registration (NICK USER PASS CAP), QUIT
 *   1 protection  MODE changes and KICK
 *   2 other       everything else (PRIVMSG, JOIN, WHO, ...)
 * Consecutive single-change MODE lines for one channel in lane 1 are packed
 * into one line, up to the server's 005 MODES= changes (default 3); KICKs go
 * one per line.  The queue holds at most MAX_SENDQ lines; when it is full the
 * oldest line of lane 2 is dropped (and, with lane 2 empty, the oldest of
 * lane 1 for a protocol or protection line, otherwise the new line itself).
 * A protection line identical to one already queued is not queued twice.
 *
 * A caller about to send several changes at once (a mode revert, one
 * enforcement pass) wraps them in sendq_hold() / sendq_release(): while held
 * nothing drains, so the MODE lines all wait in lane 1 and leave packed
 * instead of one change per line through the burst credit.
 *
 * No timer or thread of its own: sendq_drain() runs from irc_printf (credit
 * is usually there) and after every main-loop select(), whose timeout is
 * sendq_next_ms() (<= 1 s) while lines wait, so a line leaves on time. */
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "bot.h"
#include "utf8_cut.h"

static long long mono_ms(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    return (long long)time(NULL) * 1000;
  return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

void sendq_init(bot_state_t *state) {
  state->sendq.burst = SENDQ_DEF_BURST;
  state->sendq.interval_ms = SENDQ_DEF_INTERVAL_MS;
  sendq_clear(state);
}

/* Free a queued line, wiping it first: it can carry a channel key
 * (JOIN #c key, MODE +k) (SQ-2). */
static void line_free(char *s) {
  if (!s) return;
  secure_wipe(s, strlen(s));
  free(s);
}

/* Drop everything and refill the burst.  Called when the link goes away, so
 * a new connection starts with a full bucket and an empty queue. */
void sendq_clear(bot_state_t *state) {
  sendq_t *q = &state->sendq;
  for (int l = 0; l < SENDQ_LANES; l++) {
    for (int i = 0; i < q->count[l]; i++) {
      char **slot = &q->q[l][(q->head[l] + i) % MAX_SENDQ];
      line_free(*slot);
      *slot = NULL;
    }
    q->head[l] = 0;
    q->count[l] = 0;
  }
  q->total = 0;
  q->credit_ms = (long long)q->burst * q->interval_ms;
  q->last_ms = mono_ms();
}

/* New live limits (D| sendq changed).  Out-of-range values are clamped; the
 * stored credit is cut to the new cap, never raised. */
void sendq_set_limits(bot_state_t *state, int burst, int interval_ms) {
  sendq_t *q = &state->sendq;
  if (burst < SENDQ_MIN_BURST) burst = SENDQ_MIN_BURST;
  if (burst > SENDQ_MAX_BURST) burst = SENDQ_MAX_BURST;
  if (interval_ms < SENDQ_MIN_INTERVAL_MS) interval_ms = SENDQ_MIN_INTERVAL_MS;
  if (interval_ms > SENDQ_MAX_INTERVAL_MS) interval_ms = SENDQ_MAX_INTERVAL_MS;
  q->burst = burst;
  q->interval_ms = interval_ms;
  long long cap = (long long)burst * interval_ms;
  if (q->credit_ms > cap)
    q->credit_ms = cap;
}

static void refill(sendq_t *q) {
  long long now = mono_ms();
  long long cap = (long long)q->burst * q->interval_ms;
  if (now > q->last_ms)
    q->credit_ms += now - q->last_ms;
  q->last_ms = now;
  if (q->credit_ms > cap)
    q->credit_ms = cap;
}

bool sendq_ready(bot_state_t *state) {
  sendq_t *q = &state->sendq;
  if (q->total == 0)
    return false;
  refill(q);
  return q->credit_ms >= q->interval_ms; /* interval 0: always */
}

int sendq_next_ms(bot_state_t *state) {
  sendq_t *q = &state->sendq;
  if (q->total == 0)
    return -1;
  refill(q);
  if (q->credit_ms >= q->interval_ms)
    return 0;
  return (int)(q->interval_ms - q->credit_ms);
}

/* Is the line a MODE query (list or mode fetch) rather than a change? */
static bool mode_is_query(const char *line) {
  const char *p = line + 5; /* after "MODE " */
  const char *sp = strchr(p, ' ');
  if (!sp)
    return true; /* "MODE #chan" */
  sp++;
  /* "MODE #chan +b" with no argument lists the bans */
  const char *sp2 = strchr(sp, ' ');
  size_t mlen = sp2 ? (size_t)(sp2 - sp) : strcspn(sp, "\r\n");
  if (!sp2 || sp2[1] == '\r' || sp2[1] == '\n' || sp2[1] == '\0') {
    if (mlen == 2 && (sp[1] == 'b' || sp[1] == 'e' || sp[1] == 'I'))
      return true;
    if (mlen == 1 && (sp[0] == 'b' || sp[0] == 'e' || sp[0] == 'I'))
      return true;
  }
  return false;
}

static int sendq_lane_of(const char *line) {
  size_t vl = strcspn(line, " \r\n");
  if ((vl == 4 && (strncasecmp(line, "PONG", 4) == 0 ||
                   strncasecmp(line, "PING", 4) == 0 ||
                   strncasecmp(line, "NICK", 4) == 0 ||
                   strncasecmp(line, "USER", 4) == 0 ||
                   strncasecmp(line, "PASS", 4) == 0 ||
                   strncasecmp(line, "QUIT", 4) == 0)) ||
      (vl == 3 && strncasecmp(line, "CAP", 3) == 0))
    return SENDQ_LANE_PROTO;
  if (vl == 4 && strncasecmp(line, "KICK", 4) == 0)
    return SENDQ_LANE_PROT;
  if (vl == 4 && strncasecmp(line, "MODE", 4) == 0 && line[4] == ' ' &&
      !mode_is_query(line))
    return SENDQ_LANE_PROT;
  return SENDQ_LANE_REST;
}

static char *lane_pop(sendq_t *q, int lane) {
  char *s = q->q[lane][q->head[lane]];
  q->q[lane][q->head[lane]] = NULL;
  q->head[lane] = (q->head[lane] + 1) % MAX_SENDQ;
  q->count[lane]--;
  q->total--;
  return s;
}

/* Make room for one more line of `lane`.  False: the new line is the one
 * to drop. */
static bool make_room(bot_state_t *state, int lane) {
  sendq_t *q = &state->sendq;
  if (q->total < MAX_SENDQ)
    return true;
  int victim = -1;
  if (q->count[SENDQ_LANE_REST] > 0)
    victim = SENDQ_LANE_REST;
  else if (lane != SENDQ_LANE_REST && q->count[SENDQ_LANE_PROT] > 0)
    victim = SENDQ_LANE_PROT; /* the oldest protection line is the stale one */
  if (victim < 0)
    return false;
  line_free(lane_pop(q, victim));
  q->dropped++;
  return true;
}

/* What a protection line is about, as (mode letter, argument) pairs: a MODE
 * line has one per mode letter without its sign and with its argument (`o a`,
 * `h a`, `k key`, `l` without its value, `n`, `t`), a KICK has one pair, its
 * nick.  Two lines are about the same thing when they share a channel and a
 * pair; a packed `+ooo a b c` has three.  (BB-3) */
#define SQ_PAIRS 16
typedef struct {
  size_t head;                 /* length of "VERB #chan" */
  int n;
  char let[SQ_PAIRS];
  const char *arg[SQ_PAIRS];
  size_t alen[SQ_PAIRS];
} sq_about_t;

static bool sq_word(const char *l, size_t n, size_t *i, const char **w, size_t *wl) {
  while (*i < n && l[*i] == ' ') (*i)++;
  if (*i >= n) return false;
  *w = l + *i;
  size_t s = *i;
  while (*i < n && l[*i] != ' ') (*i)++;
  *wl = *i - s;
  return true;
}

static void sq_about(const char *l, size_t n, sq_about_t *o) {
  size_t i = 0, wl = 0;
  const char *w = NULL;
  o->n = 0;
  o->head = n;
  if (!sq_word(l, n, &i, &w, &wl)) return;
  bool is_mode = wl == 4 && strncmp(w, "MODE", 4) == 0;
  if (!sq_word(l, n, &i, &w, &wl)) return;
  o->head = (size_t)(w - l) + wl;
  const char *ms;
  size_t ml;
  if (!sq_word(l, n, &i, &ms, &ml)) return;
  if (!is_mode) {
    o->let[0] = '\0';
    o->arg[0] = ms;
    o->alen[0] = ml;
    o->n = 1;
    return;
  }
  bool plus = true;
  for (size_t k = 0; k < ml && o->n < SQ_PAIRS; k++) {
    char c = ms[k];
    if (c == '+' || c == '-') {
      plus = c == '+';
      continue;
    }
    const char *a = "";
    size_t al = 0;
    if (strchr("ovhbeIqak", c)) {
      if (!sq_word(l, n, &i, &a, &al)) { a = ""; al = 0; }
    } else if (c == 'l' && plus) {
      const char *skip; /* the limit is replaced by the newest: not part of the subject */
      size_t sl;
      (void)sq_word(l, n, &i, &skip, &sl);
    }
    o->let[o->n] = c;
    o->arg[o->n] = a;
    o->alen[o->n] = al;
    o->n++;
  }
  if (o->n == 0) { /* "MODE #c" alone */
    o->let[0] = '\0';
    o->arg[0] = "";
    o->alen[0] = 0;
    o->n = 1;
  }
}

static bool sq_same_subject(const char *a, size_t an, const char *b, size_t bn) {
  sq_about_t x, y;
  sq_about(a, an, &x);
  sq_about(b, bn, &y);
  if (x.head != y.head || memcmp(a, b, x.head) != 0) return false;
  for (int i = 0; i < x.n; i++)
    for (int j = 0; j < y.n; j++)
      if (x.let[i] == y.let[j] && x.alen[i] == y.alen[j] &&
          memcmp(x.arg[i], y.arg[j], x.alen[i]) == 0)
        return true;
  return false;
}

int sendq_enqueue(bot_state_t *state, const char *line, int len) {
  if (!line || len < 2)
    return -1;
  sendq_t *q = &state->sendq;
  int lane = sendq_lane_of(line);

  /* An IRC line is at most 512 bytes with CRLF; the server would cut it there
   * anyway.  Cutting here bounds what the queue can hold. */
  int body = len - 2;
  if (body > SENDQ_LINE_MAX) {
    /* never ends in half a UTF-8 character; one debug line, not a flood (SQ-1) */
    body = (int)utf8_cut(line, SENDQ_LINE_MAX);
    static time_t cut_said;
    time_t nowt = time(NULL);
    if (nowt != cut_said) {
      cut_said = nowt;
      int vl = (int)strcspn(line, " \r\n");
      log_message(L_DEBUG, state, "[SENDQ] A %.*s line over %d bytes was cut\n",
                  vl > 16 ? 16 : vl, line, SENDQ_LINE_MAX);
    }
  }
  /* The sweep asks for the same KICK / MODE again while the first is still
   * waiting for its turn: one copy in the queue is enough.  Only the NEWEST
   * line for the same channel and subject counts: `+o a`, `-o a`, `+o a` must
   * end as +o, so the third is not a copy of the first (BB-3). */
  if (lane == SENDQ_LANE_PROT) {
    for (int i = q->count[lane] - 1; i >= 0; i--) {
      const char *w = q->q[lane][(q->head[lane] + i) % MAX_SENDQ];
      if (!sq_same_subject(w, strcspn(w, "\r"), line, (size_t)body))
        continue;
      if (strncmp(w, line, (size_t)body) == 0 && w[body] == '\r')
        return len;
      break;
    }
  }
  if (!make_room(state, lane)) {
    q->dropped++;
    int vl = (int)strcspn(line, " \r\n");
    log_message(L_INFO, state, "[SENDQ] Queue full; dropped a %.*s line\n",
                vl > 16 ? 16 : vl, line);
    return -1;
  }
  char *copy = malloc((size_t)body + 3);
  if (!copy)
    return -1;
  memcpy(copy, line, (size_t)body);
  memcpy(copy + body, "\r\n", 3);
  q->q[lane][(q->head[lane] + q->count[lane]) % MAX_SENDQ] = copy;
  q->count[lane]++;
  q->total++;
  if (q->hold == 0)
    sendq_drain(state);
  return len;
}

void sendq_hold(bot_state_t *state) {
  state->sendq.hold++;
}

/* The outermost release drains what the hold kept back.  It can write to
 * the server and so drop the link, like any irc_printf. */
void sendq_release(bot_state_t *state) {
  if (state->sendq.hold > 0 && --state->sendq.hold == 0)
    sendq_drain(state);
}

/* --- MODE packing ------------------------------------------------------- */

typedef struct {
  char chan[MAX_CHAN];
  char sign;
  char letter;
  char arg[300];
  bool has_arg;
} mode_item_t;

/* "MODE <chan> <+|-><letter> [arg]\r\n" for a letter we know the argument
 * rule of.  Anything else is sent as it stands. */
static bool mode_item_parse(const char *line, mode_item_t *it) {
  if (strncasecmp(line, "MODE ", 5) != 0)
    return false;
  const char *p = line + 5;
  size_t cl = strcspn(p, " \r\n");
  if (cl == 0 || cl >= sizeof(it->chan) || p[cl] != ' ')
    return false;
  memcpy(it->chan, p, cl);
  it->chan[cl] = '\0';
  p += cl + 1;
  if ((p[0] != '+' && p[0] != '-') || p[1] == '\0' || p[1] == '\r' ||
      p[1] == '\n' || (p[2] != ' ' && p[2] != '\r'))
    return false; /* exactly one signed letter */
  it->sign = p[0];
  it->letter = p[1];
  const char *a = p + 2;
  if (*a == ' ')
    a++;
  size_t al = strcspn(a, " \r\n");
  if (a[al] == ' ')
    return false; /* more than one argument */
  bool needs;
  switch (it->letter) {
  case 'o': case 'v': case 'h': case 'b': case 'e': case 'I': case 'k':
    needs = true;
    break;
  case 'l':
    needs = (it->sign == '+');
    break;
  case 'i': case 'm': case 'n': case 'p': case 's': case 't':
    needs = false;
    break;
  default:
    return false;
  }
  if (needs != (al > 0))
    return false;
  if (al >= sizeof(it->arg))
    return false;
  memcpy(it->arg, a, al);
  it->arg[al] = '\0';
  it->has_arg = needs;
  return true;
}

/* Build the line to send from lane 1's head, packing following single-change
 * MODEs for the same channel.  Pops what it uses.  out ends in CRLF. */
static char *take_protection(bot_state_t *state, size_t *out_len) {
  sendq_t *q = &state->sendq;
  int lane = SENDQ_LANE_PROT;
  mode_item_t first;
  char *head = q->q[lane][q->head[lane]];
  if (!mode_item_parse(head, &first)) {
    secure_wipe(&first, sizeof(first));
    char *s = lane_pop(q, lane);
    *out_len = strlen(s);
    return s;
  }
  int limit = state->isup.modes;
  if (limit < 1) limit = ISUPPORT_MODES_DEFAULT;
  if (limit > ISUPPORT_MODES_MAX) limit = ISUPPORT_MODES_MAX;

  mode_item_t items[ISUPPORT_MODES_MAX];
  int n = 0;
  items[n++] = first;
  size_t est = 5 + strlen(first.chan) + 3 + strlen(first.arg) + 1;
  while (n < limit && n < q->count[lane]) {
    mode_item_t it;
    char *nxt = q->q[lane][(q->head[lane] + n) % MAX_SENDQ];
    /* the parsed copies can hold a channel key (+k): wiped on every path
     * (review 2026-12-17 RSQ-2) */
    if (!mode_item_parse(nxt, &it) ||
        irc_casecmp(it.chan, first.chan) != 0) {
      secure_wipe(&it, sizeof(it));
      break;
    }
    size_t add = 2 + strlen(it.arg) + 1;
    if (est + add > 400) {
      secure_wipe(&it, sizeof(it));
      break;
    }
    est += add;
    items[n++] = it;
    secure_wipe(&it, sizeof(it));
  }
  char *out = malloc(est + 16);
  if (!out) {
    secure_wipe(items, sizeof(items));
    secure_wipe(&first, sizeof(first));
    return NULL;
  }
  size_t o = (size_t)usnprintf(out, est + 16, "MODE %s ", first.chan);
  char cur = 0;
  for (int i = 0; i < n; i++) {
    if (items[i].sign != cur) {
      out[o++] = items[i].sign;
      cur = items[i].sign;
    }
    out[o++] = items[i].letter;
  }
  for (int i = 0; i < n; i++) {
    if (!items[i].has_arg)
      continue;
    out[o++] = ' ';
    size_t al = strlen(items[i].arg);
    memcpy(out + o, items[i].arg, al);
    o += al;
  }
  out[o++] = '\r';
  out[o++] = '\n';
  out[o] = '\0';
  secure_wipe(items, sizeof(items));
  secure_wipe(&first, sizeof(first));
  for (int i = 0; i < n; i++)
    line_free(lane_pop(q, lane));
  *out_len = o;
  return out;
}

int sendq_drain(bot_state_t *state) {
  sendq_t *q = &state->sendq;
  int sent = 0;
  if (q->total == 0)
    return 0;
  refill(q);
  while (q->total > 0 && q->credit_ms >= q->interval_ms) {
    if (!(state->status & S_CONNECTED)) {
      sendq_clear(state);
      return sent;
    }
    char *line = NULL;
    size_t len = 0;
    if (q->count[SENDQ_LANE_PROTO] > 0) {
      line = lane_pop(q, SENDQ_LANE_PROTO);
      len = strlen(line);
    } else if (q->count[SENDQ_LANE_PROT] > 0) {
      line = take_protection(state, &len);
    } else {
      line = lane_pop(q, SENDQ_LANE_REST);
      len = strlen(line);
    }
    if (!line)
      break;
    q->credit_ms -= q->interval_ms;
    int rc = irc_write_raw(state, line, (int)len);
    line_free(line);
    if (rc < 0)
      return sent; /* irc_write_raw disconnected and cleared the queue */
    sent++;
  }
  return sent;
}
